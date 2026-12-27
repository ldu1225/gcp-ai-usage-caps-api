"""Preflight CLI: environment readiness report without starting the server.

    python3 -m usage_caps_api.preflight --project HUB [--managed-projects a,b] \
        [--scope-type folder|organization --scope-ids 123,456] [--region R] [--dataset D] [--audit-project P] \
        [--vpc-network N --vpc-subnet S] [--runtime-sa EMAIL] [--enforcer-sa EMAIL] \
        [--format text|json|markdown|env] [--lang ko|en] [--categories apis,orgpolicy,...] \
        [--strict|--no-strict] [--install-mode] [--output FILE] [--env-file FILE] [--json-output FILE] [--config FILE]

Credentials: the gcloud identity the installer uses (GCP_ACCESS_TOKEN or `gcloud auth print-access-token`, which honours
CLOUDSDK_CORE_ACCOUNT and service-account impersonation); Application Default Credentials through google-auth only when
no gcloud token is available (--client adc forces ADC).

Exit codes: 0 ready (or warnings with --no-strict), 1 warnings only, 2 blocked, 3 the check could not run
(no credentials / invalid arguments). With --install-mode, failures that prepare.sh / deploy.sh fix automatically
(auto_fixable) do not count as blocking.
"""

from __future__ import annotations

import argparse
import copy
import json
import logging
import os
import re
import shutil
import subprocess
import sys

from . import config
from . import install_guide
from .cache import TTLCache
from .schema import SchemaRegistry
from .services.base import Ctx
from .services.readiness import remediation_script, run_readiness
from .services.readiness_core import CATEGORIES
from .store import DocStore, MemoryBackend

TAGS = {"pass": "[OK]  ", "warn": "[WARN]", "fail": "[FAIL]", "skip": "[SKIP]", "info": "[INFO]"}
TAGS_KO = {"pass": "[정상]", "warn": "[주의]", "fail": "[차단]", "skip": "[건너뜀]", "info": "[정보]"}
OVERALL_TEXT = {
    "ready": ("준비 완료", "READY"),
    "ready_with_warnings": ("경고와 함께 준비됨", "READY WITH WARNINGS"),
    "blocked": ("차단됨 - 조치 필요", "BLOCKED - action required"),
}
_SAFE_ENV_RE = re.compile(r"[^A-Za-z0-9_.:/,@=+-]")


class PreflightApp:
    """Minimal application object compatible with services.base.Ctx (no HTTP server)."""

    def __init__(self, cfg: dict, gcp):
        self.config = cfg
        self.environ = {}
        self.gcp = gcp
        self.registry = SchemaRegistry(gcp)
        self.cache = TTLCache(512)
        self.store = DocStore(MemoryBackend())


def _csv(raw) -> list[str]:
    return [x.strip() for x in str(raw or "").split(",") if x.strip()]


class _PreflightArgumentParser(argparse.ArgumentParser):
    """Exits 3 (matching docstring: could not run / invalid arguments) instead of 2 (blocked)."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(3, "%s: error: %s\n" % (self.prog, install_guide.mask(message)))


def build_parser() -> argparse.ArgumentParser:
    p = _PreflightArgumentParser(prog="python3 -m usage_caps_api.preflight",
                                 description="Environment readiness preflight for the GCP AI Usage Caps API.")
    p.add_argument("--project", required=True, help="hub (main) project id")
    p.add_argument("--managed-projects", "--link-projects", dest="managed", default="",
                   help="comma-separated managed (spoke) project ids")
    p.add_argument("--scope-type", choices=("projects", "folder", "organization"), default=None)
    p.add_argument("--scope-ids", default="", help="comma-separated numeric folder/organization ids")
    p.add_argument("--region", default=None, help="hub region (Cloud Run, GCS, Artifact Registry)")
    p.add_argument("--dataset", default=None, help="BigQuery audit dataset id")
    p.add_argument("--dataset-location", default=None, help="BigQuery audit dataset location (default: --region)")
    p.add_argument("--kms-key", default=None,
                   help="Cloud KMS key (projects/P/locations/L/keyRings/R/cryptoKeys/K) or 'auto' used for CMEK")
    p.add_argument("--audit-project", default=None, help="central audit dataset project (default: the hub)")
    p.add_argument("--central-dataset", action="store_true", help="use the hub as the central audit project (default)")
    p.add_argument("--per-project-datasets", action="store_true", help="legacy: one audit dataset per project")
    p.add_argument("--vpc-network", default=None)
    p.add_argument("--vpc-subnet", default=None)
    p.add_argument("--vpc-egress", default=None, choices=("all-traffic", "private-ranges-only"))
    p.add_argument("--runtime-sa", default=None, help="runtime (API) service account email")
    p.add_argument("--enforcer-sa", default=None, help="Enforcer Job service account email")
    p.add_argument("--service-name", default=None)
    p.add_argument("--org-id", default=None)
    p.add_argument("--quota-project", default=None, help="project billed for API reads (default: hub)")
    p.add_argument("--quota-contact-email", default=None,
                   help="QUOTA_CONTACT_EMAIL the deployment will use (given or kept from the running service)")
    p.add_argument("--deny-attachment", choices=("projects", "scope", "auto"), default=None)
    p.add_argument("--deny-overflow", choices=("true", "false"), default=None)
    p.add_argument("--deny-overflow-tag-key", default=None)
    p.add_argument("--enforcement-backend", choices=config.ENFORCEMENT_BACKENDS, default=None)
    p.add_argument("--usage-source", choices=config.USAGE_SOURCES, default=None,
                   help="usage log source: auto (default), bigquery, or logging (no BigQuery dataset/sinks/roles)")
    p.add_argument("--discovery-locations", default="", help="extra Discovery Engine locations (comma-separated)")
    p.add_argument("--config", default=None, help="optional YAML config file merged over the defaults")
    p.add_argument("--categories", default="", help="comma-separated subset of: %s" % ",".join(CATEGORIES))
    p.add_argument("--format", choices=("text", "json", "markdown", "env"), default="text")
    p.add_argument("--lang", choices=("ko", "en"), default="ko")
    p.add_argument("--strict", dest="strict", action="store_true", default=None,
                   help="exit 1 on warnings (default from readiness.strict)")
    p.add_argument("--no-strict", dest="strict", action="store_false")
    p.add_argument("--install-mode", action="store_true",
                   help="auto-fixable failures (APIs, sinks, grants done by the installer) are not blocking")
    p.add_argument("--grant-org-roles", action="store_true",
                   help="the installer will grant organization roles: check the installer identity can do it")
    p.add_argument("--spend-caps", action="store_true",
                   help="the installer runs with --spend-caps (billingbudgets API and billing-account grants are needed)")
    p.add_argument("--billing-account", default=None, help="billing account id used for project spend caps")
    p.add_argument("--no-realtime", action="store_true",
                   help="the installer runs without the real-time Pub/Sub pipeline (skip pubsub.topics.create check)")
    p.add_argument("--client", choices=("auto", "adc", "token"), default="auto")
    p.add_argument("--output", default=None, help="write the formatted report to FILE")
    p.add_argument("--env-file", default=None, help="also write PREFLIGHT_* shell variables to FILE")
    p.add_argument("--json-output", default=None,
                   help="also write the full JSON report to FILE (used by the installers' install report)")
    p.add_argument("--no-script", action="store_true", help="omit the remediation script from text output")
    p.add_argument("--verbose", action="store_true", help="also print details of passing checks")
    return p


def build_config(args) -> dict:
    cfg = copy.deepcopy(config.DEFAULTS)
    ms_explicit = False
    if args.config:
        if not os.path.isfile(args.config):
            raise FileNotFoundError("config file not found: %s" % args.config)
        layer = config._load_yaml_file(args.config)  # pylint: disable=protected-access
        if isinstance(layer.get("caps"), dict) and "metered_surfaces" in layer["caps"]:
            ms_explicit = True
        cfg = config.deep_merge(cfg, layer)
    ws, hub, caps = cfg["workspace"], cfg["hub"], cfg["caps"]
    ws["project_id"] = args.project.strip().lower()
    ws["scan_all_projects"] = False
    managed = [p.lower() for p in _csv(args.managed) if config.valid_project(p.lower())]
    if managed:
        ws["projects"] = managed
    if args.scope_type:
        ws["scope_type"] = args.scope_type
    if args.scope_ids:
        ws["scope_ids"] = [s for s in _csv(args.scope_ids) if config.SCOPE_ID_RE.match(s)]
    if args.dataset:
        ws["audit_dataset"] = args.dataset
    if args.central_dataset or not getattr(args, "per_project_datasets", False):
        ws["audit_project"] = ws["project_id"]
    if args.audit_project:
        ws["audit_project"] = args.audit_project.strip().lower()
    if args.quota_project:
        ws["quota_project_id"] = args.quota_project.strip().lower()
    else:
        # Always pin quota/billing project for global/org REST calls to the hub project (--project)
        # so a stale gcloud config default project cannot interfere.
        ws["quota_project_id"] = ws["project_id"]
    if args.discovery_locations:
        ws["discovery_engine_locations"] = [l.lower() for l in _csv(args.discovery_locations)
                                            if config.LOCATION_RE.match(l.lower())] or ["global"]
    for attr, key in (("region", "region"), ("vpc_network", "vpc_network"), ("vpc_subnet", "vpc_subnet"),
                      ("vpc_egress", "vpc_egress"), ("runtime_sa", "runtime_service_account"),
                      ("enforcer_sa", "enforcer_service_account"), ("service_name", "service_name"),
                      ("dataset_location", "dataset_location"), ("kms_key", "kms_key")):
        val = getattr(args, attr)
        if val:
            hub[key] = val.strip()
    if args.org_id and config.SCOPE_ID_RE.match(args.org_id.strip()):
        hub["org_id"] = args.org_id.strip()
    if args.deny_attachment:
        caps["deny_attachment"] = args.deny_attachment
    deny_ov = getattr(args, "deny_overflow", None) or os.environ.get("DENY_OVERFLOW")
    if deny_ov not in (None, ""):
        caps["deny_overflow"] = config._parse_bool(deny_ov)  # pylint: disable=protected-access
    deny_tkey = (getattr(args, "deny_overflow_tag_key", None) or os.environ.get("DENY_OVERFLOW_TAG_KEY") or "").strip()
    if deny_tkey:
        caps["deny_overflow_tag_key"] = deny_tkey
    if args.enforcement_backend:
        caps["enforcement_backend"] = args.enforcement_backend
    usage_src = getattr(args, "usage_source", None) or os.environ.get("USAGE_SOURCE")
    if usage_src in config.USAGE_SOURCES:
        caps["usage_source"] = usage_src
    if getattr(args, "spend_caps", False):
        caps["spend_caps_enabled"] = True
    acct = (getattr(args, "billing_account", None) or "").strip().upper()
    if re.match(r"^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", acct):
        ws.setdefault("billing", {})["account_id"] = acct
    qce = (getattr(args, "quota_contact_email", None) or "").strip()
    if qce and config.valid_email(qce):
        # WS2-03: check the value the deployment will really use (flag or inherited from the running service).
        cfg["quotas"]["contact_email"] = qce
    if getattr(args, "no_realtime", False):
        caps["realtime"] = False
    elif os.environ.get("REALTIME") not in (None, ""):
        caps["realtime"] = config._parse_bool(os.environ.get("REALTIME"))  # pylint: disable=protected-access
    cfg["storage"]["backend"] = "memory"
    return config.finalize(cfg, metered_surfaces_explicit=ms_explicit)


def installer_account(environ=None, gcloud_bin: str | None = None) -> str:
    """Account the installer runs as (for exact VPC-SC ingress remediation); '' when unknown.

    Honours service-account impersonation (CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT or
    gcloud auth/impersonate_service_account, last entry in a delegation chain) before the base account."""
    env = os.environ if environ is None else environ
    explicit = str(env.get("CAPS_INSTALLER_ACCOUNT") or "").strip()
    if explicit:
        return explicit
    gcloud = gcloud_bin if gcloud_bin is not None else (shutil.which("gcloud") or "")

    def _gcloud_val(prop: str) -> str:
        if not gcloud:
            return ""
        try:
            res = subprocess.run([gcloud, "config", "get-value", prop], capture_output=True, text=True,
                                 timeout=20, stdin=subprocess.DEVNULL, check=False)
        except Exception:  # pylint: disable=broad-except
            return ""
        lines = (res.stdout or "").strip().splitlines()
        val = lines[-1].strip() if res.returncode == 0 and lines else ""
        return "" if val == "(unset)" else val

    raw_imp = str(env.get("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT") or "").strip()
    if not raw_imp:
        raw_imp = _gcloud_val("auth/impersonate_service_account")
    if raw_imp:
        parts = [p.strip() for p in raw_imp.split(",") if p.strip()]
        if parts and "@" in parts[-1]:
            return parts[-1]
    core = str(env.get("CLOUDSDK_CORE_ACCOUNT") or "").strip()
    if core:
        return core
    acct = _gcloud_val("account")
    return acct if "@" in acct else ""


def make_gcp(mode: str, quota_project: str):
    """(client, label).

    auto (default): the SAME identity the installer uses, i.e. the gcloud identity (`gcloud auth print-access-token`
    honours CLOUDSDK_CORE_ACCOUNT, CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT and `auth/impersonate_service_account`),
    or GCP_ACCESS_TOKEN; Application Default Credentials (google-auth) only when no gcloud token is available. ADC is
    often a different principal (or stale) and would make the preflight check the wrong permissions.
    adc: google-auth ADC only. token: static token / gcloud only.
    """
    if mode == "auto":
        from .tokengcp import StaticTokenGcp
        client = StaticTokenGcp(max_workers=16, default_quota_project=quota_project)
        if client.credentials_ok():
            return client, "token"
    if mode in ("auto", "adc"):
        # In auto mode a missing/expired ADC is expected (e.g. a laptop with only `gcloud auth login`): probe quietly
        # instead of logging "credential refresh failed: RefreshError" and fall back to the gcloud access token.
        gcp_log = logging.getLogger("usage_caps_api.gcp")
        saved = gcp_log.level
        if mode == "auto":
            gcp_log.setLevel(logging.CRITICAL)
        try:
            import google.auth  # type: ignore  # noqa: F401
            import requests  # type: ignore  # noqa: F401
            from .gcp import Gcp
            client = Gcp(max_workers=16, default_quota_project=quota_project)
            client.auth_headers(quota_project)
            return client, "adc"
        except Exception:  # pylint: disable=broad-except
            if mode == "adc":
                raise
        finally:
            gcp_log.setLevel(saved)
    from .tokengcp import StaticTokenGcp
    return StaticTokenGcp(max_workers=16, default_quota_project=quota_project), "token"


def gcloud_identity_member(environ=None, gcloud_bin: str | None = None) -> str:
    """IAM member of the gcloud identity the installer runs as ('' when unknown): the impersonated service account
    (CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT or auth/impersonate_service_account, last of a delegation chain), else
    the active account (CLOUDSDK_CORE_ACCOUNT or core/account)."""
    import shutil
    import subprocess
    env = os.environ if environ is None else environ
    if env.get("GCP_ACCESS_TOKEN") or env.get("CLOUDSDK_AUTH_ACCESS_TOKEN"):
        return ""
    gcloud = gcloud_bin if gcloud_bin is not None else (shutil.which("gcloud") or "")

    def value(env_key: str, prop: str) -> str:
        val = str(env.get(env_key) or "").strip()
        if val or not gcloud:
            return val
        try:
            res = subprocess.run([gcloud, "config", "get-value", prop], capture_output=True, text=True, timeout=30,
                                 stdin=subprocess.DEVNULL, check=False)
        except (OSError, subprocess.SubprocessError):
            return ""
        out = (res.stdout or "").strip().splitlines()
        return out[-1].strip() if res.returncode == 0 and out and out[-1].strip() != "(unset)" else ""

    raw_imp = value("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "auth/impersonate_service_account")
    imp_parts = [p.strip() for p in raw_imp.split(",") if p.strip()]
    imp_email = imp_parts[-1] if imp_parts else ""
    email = imp_email or value("CLOUDSDK_CORE_ACCOUNT", "core/account")
    if not re.match(r"^[^\s@]+@[^\s@]+$", email or ""):
        return ""
    return ("serviceAccount:" if (imp_email or email.endswith(".gserviceaccount.com")) else "user:") + email


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

def _title(c: dict, lang: str) -> str:
    return c.get("title_ko") if lang == "ko" else c.get("title_en")


def format_text(report: dict, lang: str = "ko", *, script: bool = True, verbose: bool = False,
                install_mode: bool = False) -> str:
    report = install_guide.mask_obj(report)
    ko = lang == "ko"
    out = []
    hub = report.get("hub") or {}
    out.append("=" * 78)
    out.append(("GCP AI Usage Caps API - 환경 사전 점검 (Preflight)" if ko else
                "GCP AI Usage Caps API - Environment readiness preflight"))
    ds_label = (
        "logging (BigQuery 미사용)" if ko else "logging (No BigQuery)"
    ) if hub.get("usage_source") == "logging" else "%s (%s)" % (hub.get("audit_dataset"), hub.get("dataset_mode"))
    out.append("%s: %s (%s)   %s: %s   %s: %s" % (
        "허브" if ko else "Hub", hub.get("project_id"), hub.get("region"),
        "관리 프로젝트" if ko else "Managed projects", hub.get("managed_project_count"),
        "수집 소스" if hub.get("usage_source") == "logging" else ("데이터세트" if ko else "Dataset"), ds_label))
    out.append("=" * 78)
    for proj in report.get("projects") or []:
        out.append("")
        out.append("== %s [%s]%s" % (proj["project_id"], proj["role"],
                                     ("  org %s" % proj["organization_id"]) if proj.get("organization_id") else ""))
        for c in proj.get("checks") or []:
            out.extend(_check_lines(c, lang, verbose=verbose, install_mode=install_mode))
    cross = report.get("cross_project") or []
    if cross:
        out.append("")
        out.append("== %s" % ("프로젝트 간 / 전역 점검" if ko else "Cross-project / global checks"))
        for c in cross:
            out.extend(_check_lines(c, lang, project=c.get("project"), verbose=verbose, install_mode=install_mode))
    s = report.get("summary") or {}
    all_checks = [c for proj in (report.get("projects") or []) for c in (proj.get("checks") or [])] + list(
        report.get("cross_project") or [])
    auto_count = sum(1 for c in all_checks if c.get("status") in ("fail", "warn") and c.get("auto_fixable"))
    remaining_warns = sum(1 for c in all_checks if c.get("status") == "warn" and not c.get("auto_fixable"))
    out.append("")
    out.append("-" * 78)
    if install_mode and int(s.get("blocking_unfixable") or 0) == 0:
        eff_auto = auto_count or int(s.get("blocking") or 0)
        if eff_auto > 0:
            if ko:
                overall_str = "설치 가능 (설치 시 자동 조치 예정 %d건)" % eff_auto
                if remaining_warns:
                    overall_str += " — 경고 %d건" % remaining_warns
            else:
                overall_str = "READY TO INSTALL (%d item(s) will be handled automatically on install)" % eff_auto
                if remaining_warns:
                    overall_str += " — %d warning(s)" % remaining_warns
        else:
            eff_key = "ready_with_warnings" if remaining_warns else "ready"
            label = OVERALL_TEXT.get(eff_key, ("?", "?"))
            overall_str = label[0] if ko else label[1]
    else:
        label = OVERALL_TEXT.get(report.get("overall"), ("?", "?"))
        overall_str = label[0] if ko else label[1]
    out.append("%s: %s" % ("종합 결과" if ko else "Overall", overall_str))
    if ko:
        out.append("정상 %d / 주의 %d / 실패 %d / 건너뜀 %d / 정보 %d   (차단 %d, 자동조치불가 %d)" % (
            s.get("pass", 0), s.get("warn", 0), s.get("fail", 0), s.get("skip", 0), s.get("info", 0),
            s.get("blocking", 0), s.get("blocking_unfixable", 0)))
    else:
        out.append("OK %d / WARN %d / FAIL %d / SKIP %d / INFO %d   (blocking %d, not auto-fixable %d)" % (
            s.get("pass", 0), s.get("warn", 0), s.get("fail", 0), s.get("skip", 0), s.get("info", 0),
            s.get("blocking", 0), s.get("blocking_unfixable", 0)))
    adapt = report.get("adaptations") or {}
    if adapt:
        # Read-only run: nothing has been adapted yet, so the label is future tense ("will adapt").
        out.append("%s: %s" % ("설치 시 자동 대응 예정" if ko else "Installer will adapt",
                               ", ".join("%s=%s" % (k, v) for k, v in sorted(adapt.items()))))
    rem_script = (remediation_script(report, exclude_auto_fixable=True, lang=lang)
                  if (install_mode and all_checks) else (report.get("remediation_script") or ""))
    if script and rem_script and "Nothing to fix" not in rem_script:
        out.append("")
        out.append("-- %s --" % ("조치 스크립트 (검토 후 실행)" if ko else "Remediation script (review before running)"))
        out.append(rem_script.rstrip())
    blockers = blocking_items(report, install_mode=install_mode)
    if blockers:
        out.append("")
        out.append("-" * 78)
        out.append("%s (%d):" % ("설치를 막는 항목 - 직접 조치 필요" if ko else "Blocking - action required by you",
                                 len(blockers)))
        for pid, c in blockers:
            if ko:
                owner = install_guide.owner_label(owner_of_check(c["id"], c), "ko")
                out.append("  [차단] %s @%s  (%s, 담당자: %s)" % (_title(c, lang), pid, c["id"], owner))
            else:
                out.append("  [FAIL] %s @%s  (%s)" % (_title(c, lang), pid, c["id"]))
            guide = install_guide.guide_for_check(c, pid, hub, lang)
            for label, key in ((("원인", "Cause"), "cause"), (("영향", "Impact"), "impact")):
                if guide.get(key):
                    out.append("         %s: %s" % (label[0] if ko else label[1], guide[key]))
            # Exact commands of the check first, then the general guidance of the catalog (complete, copyable:
            # multi-line policy files are printed in full, never cut after the first line).
            out.append("         %s:" % ("조치" if ko else "Fix"))
            shown = set()
            for cmd in list((c.get("remediation") or {}).get("commands") or [])[:6] + list(guide.get("actions", [])[:6]):
                for ln in str(cmd).splitlines():
                    if not ln.strip() or ln in shown:
                        continue
                    shown.add(ln)
                    out.append("           %s" % ln)
            for v in guide.get("verify", [])[:1]:
                out.append("         %s: %s" % ("확인" if ko else "Verify", v.splitlines()[0]))
        out.append("  %s" % ("조치 후 같은 명령을 다시 실행하세요. 설치 리포트(install-report-*.md)에 그대로 복사할 수 있는 명령 블록, "
                           "담당자별 요청 메일 초안, 재실행 명령이 있습니다."
                           if ko else "After fixing, re-run the same command (the install report has mail drafts per "
                                      "owner and the exact re-run command)."))
    unknown = unverified_items(report)
    if unknown:
        out.append("")
        out.append("-" * 78)
        out.append("%s (%d):" % ("확인 불가 - 통과로 보지 마세요 (권한 부족 등으로 조회하지 못함)" if ko else
                                 "Could not verify - NOT a pass (the check could not read what it needs)", len(unknown)))
        for pid, c in unknown[:25]:
            out.append("  %s %s @%s  (%s)" % ("[확인 불가]" if ko else "[UNVERIFIED]", _title(c, lang), pid, c["id"]))
            if c.get("detail"):
                out.append("         %s" % install_guide._trim_detail(c["detail"], 500))  # pylint: disable=protected-access
            for cmd in ((c.get("remediation") or {}).get("commands") or [])[:2]:
                out.append("         $ %s" % cmd.splitlines()[0])
        if len(unknown) > 25:
            out.append("  ... +%d" % (len(unknown) - 25))
    out.append("")
    return install_guide.mask("\n".join(out))


def unverified_items(report: dict) -> list:
    """[(project, check)] of `skip` checks: conditions the preflight could not evaluate (missing permission, API
    disabled, VPC-SC). They are neither a pass nor a blocker; the report lists them so nobody reads them as OK."""
    items = []
    for proj in report.get("projects") or []:
        for c in proj.get("checks") or []:
            items.append((proj["project_id"], c))
    for c in report.get("cross_project") or []:
        items.append((c.get("project") or "", c))
    return [(pid, c) for pid, c in items if c.get("status") == "skip" and not (c.get("data") or {}).get("not_applicable")]


def blocking_items(report: dict, *, install_mode: bool = False) -> list:
    """[(project, check)] of failed blocking checks (only the ones the installer cannot fix with install_mode)."""
    items = []
    for proj in report.get("projects") or []:
        for c in proj.get("checks") or []:
            items.append((proj["project_id"], c))
    for c in report.get("cross_project") or []:
        items.append((c.get("project") or "", c))
    return [(pid, c) for pid, c in items if c.get("status") == "fail" and c.get("blocking", True)
            and not (install_mode and c.get("auto_fixable"))]


def owner_of_check(cid: str, check_item: dict | None = None) -> str:
    """Owner (install_guide.OWNERS key) of a failed readiness check: who has to act on it."""
    entry = install_guide.CATALOG.get(install_guide.catalog_for_check(cid, check_item)) or {}
    over = ((entry.get("product") or {}).get("caps") or {})
    return over.get("owner") or entry.get("owner") or "installer"


def _check_lines(c: dict, lang: str, project: str | None = None, verbose: bool = False,
                 install_mode: bool = False) -> list[str]:
    tags = TAGS_KO if lang == "ko" else TAGS
    if c["status"] == "skip" and not (c.get("data") or {}).get("not_applicable"):
        tag = "[확인 불가]" if lang == "ko" else "[UNVERIFIED]"
    elif install_mode and c["status"] in ("fail", "warn") and c.get("auto_fixable"):
        tag = "[자동 처리 예정]" if lang == "ko" else "[AUTO]"
    else:
        tag = tags.get(c["status"], "[?]")
    head = "  %s %s%s" % (tag, _title(c, lang), (" @%s" % project) if project else "")
    lines = [head + "  (%s)" % c["id"]]
    if c.get("detail") and (verbose or c["status"] != "pass"):
        lines.append("         %s" % c["detail"])
    if lang == "ko" and c["status"] == "fail":
        if c.get("auto_fixable"):
            lines.append("         담당자: 설치자 (설치 스크립트가 자동 조치)")
        else:
            lines.append("         담당자: %s" % install_guide.owner_label(owner_of_check(c["id"], c), "ko"))
    if c["status"] in ("fail", "warn") and not (install_mode and c.get("auto_fixable") and not verbose):
        for cmd in ((c.get("remediation") or {}).get("commands") or [])[:3]:
            first = cmd.splitlines()[0] if cmd else ""
            lines.append("         $ %s%s" % (first, " ..." if "\n" in cmd else ""))
    return lines


def format_markdown(report: dict, lang: str = "ko") -> str:
    report = install_guide.mask_obj(report)
    ko = lang == "ko"
    s = report.get("summary") or {}
    label = OVERALL_TEXT.get(report.get("overall"), ("?", "?"))
    out = ["# %s" % ("환경 사전 점검 결과" if ko else "Environment readiness report"), "",
           "- **%s**: %s" % ("종합" if ko else "Overall", label[0] if ko else label[1]),
           "- OK %d / WARN %d / FAIL %d / SKIP %d / INFO %d" % (s.get("pass", 0), s.get("warn", 0), s.get("fail", 0),
                                                                s.get("skip", 0), s.get("info", 0)), ""]

    def table(checks, with_project=False):
        rows = ["| %s | ID | %s |%s" % ("상태" if ko else "Status", "항목" if ko else "Check",
                                        " Project |" if with_project else ""),
                "|---|---|---|%s" % ("---|" if with_project else "")]
        for c in checks:
            title = _title(c, lang).replace("|", "/")
            detail = (c.get("detail") or "").replace("|", "/").replace("\n", " ")
            rows.append("| %s | `%s` | **%s** - %s |%s" % (c["status"].upper(), c["id"], title, detail,
                                                          (" %s |" % (c.get("project") or "")) if with_project else ""))
        return rows
    for proj in report.get("projects") or []:
        out += ["## %s (%s)" % (proj["project_id"], proj["role"]), ""] + table(proj.get("checks") or []) + [""]
    if report.get("cross_project"):
        out += ["## %s" % ("프로젝트 간 점검" if ko else "Cross-project checks"), ""]
        out += table(report["cross_project"], with_project=True) + [""]
    out += ["## %s" % ("조치 스크립트" if ko else "Remediation script"), "", "```bash",
            report.get("remediation_script", "").rstrip(), "```", ""]
    return install_guide.mask("\n".join(out))


def env_lines(report: dict) -> list[str]:
    """PREFLIGHT_* shell assignments consumed by scripts/prepare.sh and scripts/deploy.sh."""
    adapt = report.get("adaptations") or {}
    s = report.get("summary") or {}
    hub = report.get("hub") or {}
    values = {
        "PREFLIGHT_OVERALL": report.get("overall", ""),
        "PREFLIGHT_BLOCKING": s.get("blocking", 0),
        "PREFLIGHT_BLOCKING_UNFIXABLE": s.get("blocking_unfixable", 0),
        "PREFLIGHT_WARNINGS": s.get("warn", 0),
        "PREFLIGHT_UNVERIFIED": len(unverified_items(report)),
        "PREFLIGHT_DRS": 1 if adapt.get("drs") else 0,
        "PREFLIGHT_NO_INVOKER_IAM_CHECK": 1 if adapt.get("no_invoker_iam_check") else 0,
        "PREFLIGHT_INVOKER_IAM_REQUIRED": 1 if adapt.get("invoker_iam_required") else 0,
        "PREFLIGHT_ALLOW_UNAUTHENTICATED": 0 if adapt.get("allow_unauthenticated") is False else 1,
        "PREFLIGHT_INGRESS": adapt.get("ingress") or "",
        "PREFLIGHT_VPC_EGRESS_REQUIRED": 1 if adapt.get("vpc_egress_required") else 0,
        "PREFLIGHT_BINAUTHZ": adapt.get("binary_authorization") or "",
        "PREFLIGHT_DOCKER_BUILD": 1 if adapt.get("docker_build") else 0,
        "PREFLIGHT_VPCSC_RESTRICTED": ",".join(adapt.get("vpcsc_restricted") or []),
        "PREFLIGHT_ORG_ID": hub.get("organization_id") or "",
        "PREFLIGHT_PROJECT_NUMBER": hub.get("project_number") or "",
        "PREFLIGHT_MANAGED_PROJECTS": ",".join(p["project_id"] for p in report.get("projects") or []
                                               if p.get("role") == "managed"),
    }
    adopt_ds, adopt_sinks, sink_missing = "", [], []
    vertex = {"on": [], "off": [], "unknown": [], "na": []}
    for proj in report.get("projects") or []:
        for c in proj.get("checks") or []:
            data = c.get("data") or {}
            if c["id"] == "bq.ai_tables.discovered" and data.get("adopt") and not adopt_ds:
                adopt_ds = data["adopt"].get("install_flag", "").replace("--reuse-dataset ", "")
            if c["id"] == "logging.sink.bigquery":
                for a in data.get("adopt") or []:
                    if str(a.get("scope", "")).startswith("projects/"):
                        adopt_sinks.append("%s:%s" % (proj["project_id"], a.get("sink")))
                # Existing customer sinks into the SAME dataset: with --reuse-sinks only the logs they do not cover
                # are routed by our sink ("proj@log1+log2"; empty list = nothing to add).
                if data.get("foreign_same_destination"):
                    for name in data["foreign_same_destination"]:
                        adopt_sinks.append("%s:%s" % (proj["project_id"], name))
                    sink_missing.append("%s@%s" % (proj["project_id"],
                                                   "+".join(data.get("missing_logs_without_ours") or [])))
            if c["id"] == "logging.vertex_inference_logging":
                # Disabled -> prepare.sh enables it; unreadable (skip) -> prepare.sh tries and tolerates errors.
                if data.get("applicable") is False:
                    vertex["na"].append(proj["project_id"])
                elif data.get("enabled") is True:
                    vertex["on"].append(proj["project_id"])
                elif data.get("enabled") is False:
                    vertex["off"].append(proj["project_id"])
                else:
                    vertex["unknown"].append(proj["project_id"])
    values["PREFLIGHT_ADOPT_DATASET"] = adopt_ds
    values["PREFLIGHT_ADOPT_SINKS"] = ",".join(dict.fromkeys(adopt_sinks))
    values["PREFLIGHT_SINK_MISSING_LOGS"] = ",".join(dict.fromkeys(sink_missing))
    values["PREFLIGHT_VERTEX_LOGGING_DISABLED"] = ",".join(dict.fromkeys(vertex["off"]))
    values["PREFLIGHT_VERTEX_LOGGING_ENABLED"] = ",".join(dict.fromkeys(vertex["on"]))
    values["PREFLIGHT_VERTEX_LOGGING_UNKNOWN"] = ",".join(dict.fromkeys(vertex["unknown"]))
    values["PREFLIGHT_VERTEX_LOGGING_NA"] = ",".join(dict.fromkeys(vertex["na"]))
    return ["%s=%s" % (k, _SAFE_ENV_RE.sub("", install_guide.mask(str(v)))) for k, v in values.items()]


def exit_code(report: dict, *, strict: bool, install_mode: bool) -> int:
    s = report.get("summary") or {}
    blocking = s.get("blocking_unfixable", 0) if install_mode else s.get("blocking", 0)
    if blocking:
        return 2
    if install_mode and ("projects" in report or "cross_project" in report):
        # WS1-02: checks that prepare.sh / deploy.sh fix automatically (auto_fixable) do not trigger exit 1.
        remaining = [
            c for proj in (report.get("projects") or []) for c in (proj.get("checks") or [])
            if c.get("status") in ("warn", "fail") and not c.get("auto_fixable")
        ] + [
            c for c in (report.get("cross_project") or [])
            if c.get("status") in ("warn", "fail") and not c.get("auto_fixable")
        ]
        if remaining:
            return 1 if strict else 0
        return 0
    if s.get("warn") or s.get("fail"):
        return 1 if strict else 0
    return 0


def main(argv=None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 3
        return 0 if code == 0 else 3
    if not config.valid_project(args.project.strip().lower()):
        print("error: invalid --project", file=sys.stderr)
        return 3
    categories = _csv(args.categories) or None
    if categories and any(c not in CATEGORIES for c in categories):
        print("error: --categories must be a subset of %s" % ",".join(CATEGORIES), file=sys.stderr)
        return 3
    try:
        cfg = build_config(args)
    except (ValueError, OSError) as err:
        print("error: %s" % install_guide.mask(err), file=sys.stderr)
        return 3
    hub_project = cfg["workspace"]["project_id"]
    prev_core_project = os.environ.get("CLOUDSDK_CORE_PROJECT")
    prev_probe_org = os.environ.get("CAPS_API_PROBE_ORG_ROLES")
    os.environ["CLOUDSDK_CORE_PROJECT"] = hub_project
    if not args.grant_org_roles:
        os.environ["CAPS_API_PROBE_ORG_ROLES"] = "1"
    try:
        try:
            gcp, label = make_gcp(args.client, config.quota_project(cfg))
        except Exception as err:  # pylint: disable=broad-except
            print("error: Google credentials unavailable (%s). Run 'gcloud auth login' or set GCP_ACCESS_TOKEN."
                  % type(err).__name__, file=sys.stderr)
            return 3
        if label == "token" and not gcp.credentials_ok():
            print("error: no Google access token. Run 'gcloud auth login' (and 'gcloud auth application-default login') "
                  "or set GCP_ACCESS_TOKEN.", file=sys.stderr)
            return 3
        account = installer_account()
        if account:
            os.environ["CAPS_INSTALLER_ACCOUNT"] = account
        if args.grant_org_roles:
            os.environ["CAPS_API_GRANT_ORG_ROLES"] = "1"
        if label == "token" and not os.environ.get("CAPS_API_DEPLOYER_MEMBER"):
            member = gcloud_identity_member()
            if member:
                os.environ["CAPS_API_DEPLOYER_MEMBER"] = member
        if args.format == "text" and os.environ.get("CAPS_API_DEPLOYER_MEMBER"):
            sys.stdout.write("%s: %s\n" % ("점검 계정(설치 실행 계정)" if args.lang == "ko" else
                                            "Checking as (installer identity)",
                                            install_guide.mask(os.environ["CAPS_API_DEPLOYER_MEMBER"])))
        ctx = Ctx(PreflightApp(cfg, gcp), cfg, None)
        try:
            report = run_readiness(ctx, categories=categories)
        except Exception as err:  # pylint: disable=broad-except
            print("error: preflight failed: %s" % install_guide.mask(getattr(err, "message", type(err).__name__)),
                  file=sys.stderr)
            return 3
    finally:
        if prev_core_project is None:
            os.environ.pop("CLOUDSDK_CORE_PROJECT", None)
        else:
            os.environ["CLOUDSDK_CORE_PROJECT"] = prev_core_project
        if prev_probe_org is None:
            os.environ.pop("CAPS_API_PROBE_ORG_ROLES", None)
        else:
            os.environ["CAPS_API_PROBE_ORG_ROLES"] = prev_probe_org
    report["client"] = label
    safe_report = install_guide.mask_obj(report)
    _json_default = lambda obj: install_guide.mask(str(obj))  # noqa: E731
    strict = bool((cfg.get("readiness") or {}).get("strict", True)) if args.strict is None else args.strict
    if args.format == "json":
        text = json.dumps(safe_report, ensure_ascii=False, indent=2, default=_json_default)
    elif args.format == "markdown":
        text = format_markdown(safe_report, args.lang)
    elif args.format == "env":
        text = "\n".join(env_lines(safe_report)) + "\n"
    else:
        text = format_text(safe_report, args.lang, script=not args.no_script, verbose=args.verbose,
                           install_mode=args.install_mode)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    if args.env_file:
        with open(args.env_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(env_lines(safe_report)) + "\n")
        os.chmod(args.env_file, 0o600)
    if args.json_output:
        doc = dict(safe_report, _install_mode=bool(args.install_mode))
        with open(args.json_output, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, default=_json_default)
        os.chmod(args.json_output, 0o600)
    return exit_code(report, strict=strict, install_mode=args.install_mode)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
