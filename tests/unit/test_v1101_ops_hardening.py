"""Regression tests for v1.10.1 Ops / IaC / Config / Readiness hardening fixes."""

from __future__ import annotations

import copy
import http.server
import ipaddress
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest

import yaml

from tests.unit import support  # noqa: F401
from usage_caps_api import config, preflight
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import (
    readiness,
    readiness_core,
    readiness_iam,
    readiness_network,
    readiness_orgpolicy,
)

ROOT = pathlib.Path(__file__).resolve().parents[2]
HUB = "hub-proj"
SPOKE = "spoke-proj"
KMS_REG = "projects/hub-proj/locations/asia-northeast3/keyRings/kr/cryptoKeys/k-reg"
KMS_BQ = "projects/hub-proj/locations/us/keyRings/kr/cryptoKeys/k-bq"
KMS_OTHER = "projects/hub-proj/locations/asia-northeast3/keyRings/kr/cryptoKeys/k-other"


def _write_exe(path: str | pathlib.Path, content: str) -> str:
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


def _rt(path: str | pathlib.Path) -> str:
    return pathlib.Path(path).read_text(encoding="utf-8")


def _wt(path: str | pathlib.Path, content: str) -> None:
    pathlib.Path(path).write_text(content, encoding="utf-8")


def _service_json(env: dict, *, sa: str = "", kms_ann: str = "", url: str = "",
                  invoker_disabled: str = "") -> str:
    ann = {}
    if kms_ann:
        ann["run.googleapis.com/encryption-key"] = kms_ann
    svc_ann = {}
    if invoker_disabled:
        svc_ann["run.googleapis.com/invoker-iam-disabled"] = invoker_disabled
    spec: dict = {
        "containers": [{
            "env": [{"name": k, "value": v} for k, v in env.items()],
        }]
    }
    if sa:
        spec["serviceAccountName"] = sa
    doc: dict = {
        "metadata": {"annotations": svc_ann},
        "spec": {"template": {"metadata": {"annotations": ann}, "spec": spec}},
    }
    if url:
        doc["status"] = {"url": url}
    return json.dumps(doc)


def _base_env(tmp: str, bin_dir: str, **extra) -> dict[str, str]:
    env = {
        "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
        "HOME": tmp,
        "TMPDIR": tmp,
        "LANG": "C.UTF-8",
        "INSTALL_GUIDE": "0",
        "INSTALL_GUIDE_REPORT_DIR": tmp,
        "CAPS_API_PROPAGATION_DELAY": "0",
        "CAPS_API_PROPAGATION_ATTEMPTS": "1",
        "GCE_METADATA_HOST": "127.0.0.1:1",
    }
    for k, v in extra.items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = str(v)
    return env


def _make_stub_gcloud(bin_dir: str) -> None:
    _write_exe(
        os.path.join(bin_dir, "gcloud"),
        r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
log = os.environ.get("FAKE_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("gcloud " + " ".join(args) + "\n")
if args[:3] == ["config", "get-value", "project"]:
    print("hub-proj"); sys.exit(0)
if args[:3] == ["config", "get-value", "account"]:
    print("admin@example.com"); sys.exit(0)
if args[:2] == ["auth", "print-access-token"]:
    tok = os.environ.get("FAKE_ACCESS_TOKEN", "ya" + "29.fake-test-token")
    if not tok:
        sys.exit(1)
    print(tok); sys.exit(0)
if args[:2] == ["auth", "print-identity-token"]:
    tok = os.environ.get("FAKE_ID_TOKEN", "eyJ.fake.idtoken")
    if not tok:
        sys.exit(1)
    print(tok); sys.exit(0)
if args[:2] == ["projects", "describe"]:
    if "--format=value(projectNumber)" in args:
        print("111111111111"); sys.exit(0)
    print("organization 999888777"); sys.exit(0)
if args[:3] == ["services", "list"]:
    print(os.environ.get("FAKE_ENABLED_APIS", "")); sys.exit(0)
if args[:2] == ["services", "enable"]:
    fail_api = os.environ.get("FAKE_FAIL_API", "")
    if fail_api and fail_api in args:
        sys.stderr.write("PERMISSION_DENIED: %s\n" % fail_api)
        sys.exit(1)
    sys.exit(0)
if args[:3] == ["run", "services", "describe"]:
    sf = os.environ.get("FAKE_SERVICE_FILE", "")
    if sf and os.path.isfile(sf):
        print(open(sf, encoding="utf-8").read()); sys.exit(0)
    sys.exit(1)
if args[:3] == ["run", "services", "get-iam-policy"]:
    if os.environ.get("FAKE_IAM_FAIL") == "1":
        sys.exit(1)
    print(os.environ.get("FAKE_RUN_IAM_MEMBERS", "")); sys.exit(0)
if args[:3] == ["run", "services", "list"]:
    if os.environ.get("FAKE_SERVICE_FILE"):
        print("asia-northeast3")
    sys.exit(0)
if args[:3] == ["scheduler", "cmek-config", "describe"]:
    key = os.environ.get("FAKE_SCHED_KMS", "")
    if key:
        print(key); sys.exit(0)
    sys.exit(1)
if args[:3] == ["logging", "sinks", "describe"]:
    if os.environ.get("FAKE_AGG_SINK_EXISTS") == "1" and ("--folder" in " ".join(args) or "--organization" in " ".join(args)):
        print("name: sink"); sys.exit(0)
    sys.exit(1)
if args[:3] == ["secrets", "versions", "access"]:
    print(os.environ.get("FAKE_BOOT_KEY", "gcpai_boot_secret_1234567890")); sys.exit(0)
if args[:2] == ["secrets", "describe"]:
    if os.environ.get("FAKE_SECRET_EXISTS") == "1":
        sys.exit(0)
    sys.exit(1)
if args[:2] == ["secrets", "create"]:
    for a in args:
        if a.startswith("--replication-policy-file="):
            rf = a.split("=", 1)[1]
            out = os.environ.get("FAKE_REPL_DUMP")
            if out and os.path.isfile(rf):
                open(out, "w", encoding="utf-8").write(open(rf, encoding="utf-8").read())
    sys.exit(0)
if args[:3] == ["kms", "keys", "add-iam-policy-binding"]:
    fail_m = os.environ.get("FAKE_FAIL_KMS_MEMBER", "")
    if fail_m and any(fail_m in a for a in args):
        sys.stderr.write("INVALID_ARGUMENT: service agent missing\n")
        sys.exit(1)
    sys.exit(0)
if args[:2] == ["storage", "service-agent"]:
    print("service-111111111111@gs-project-accounts.iam.gserviceaccount.com"); sys.exit(0)
if args[:2] == ["auth", "list"]:
    print("admin@example.com"); sys.exit(0)
if "describe" in args:
    sys.exit(1)
sys.exit(0)
""",
    )
    _write_exe(os.path.join(bin_dir, "bq"), '#!/bin/sh\necho "bq $*" >> "$FAKE_LOG"\nexit 0\n')
    _write_exe(
        os.path.join(bin_dir, "curl"),
        r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
log = os.environ.get("FAKE_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("curl " + " ".join(args) + "\n")
hdr_dump = os.environ.get("FAKE_HDR_DUMP")
out = None
for i, a in enumerate(args):
    if a == "-o" and i + 1 < len(args):
        out = args[i + 1]
    if a == "-H" and i + 1 < len(args) and args[i + 1].startswith("@"):
        hf = args[i + 1][1:]
        if hdr_dump and os.path.isfile(hf):
            with open(hdr_dump, "a", encoding="utf-8") as fh:
                fh.write(open(hf, encoding="utf-8").read())
if out:
    open(out, "w", encoding="utf-8").write('{"publisherModelConfig":{"inferenceEventLoggingConfig":{"state":"ENABLED"}}}')
if "-w" in args:
    sys.stdout.write("200")
sys.exit(0)
""",
    )
    _write_exe(os.path.join(bin_dir, "sleep"), "#!/bin/sh\nexit 0\n")


class ConfigHardeningTests(unittest.TestCase):
    def test_cc_p0_1_logging_mode_excludes_gemini_enterprise_by_default(self):
        cfg = config.load_config(environ={"PROJECT_ID": HUB, "USAGE_SOURCE": "logging"})
        self.assertEqual(cfg["caps"]["metered_surfaces"], ["antigravity", "gemini_platform"])

        cfg_no_file = config.load_config(
            environ={"PROJECT_ID": HUB, "USAGE_SOURCE": "logging"},
            config_path="/nonexistent/config.yaml",
        )
        self.assertEqual(cfg_no_file["caps"]["metered_surfaces"], ["antigravity", "gemini_platform"])

        # Direct finalize() call on defaults + usage_source=logging
        raw = config.deep_merge(config.DEFAULTS, {"caps": {"usage_source": "logging"}})
        fin = config.finalize(raw)
        self.assertEqual(fin["caps"]["metered_surfaces"], ["antigravity", "gemini_platform"])

        # Invalid metered_surfaces reset in logging mode also excludes gemini_enterprise
        raw_bad = config.deep_merge(config.DEFAULTS, {"caps": {"usage_source": "logging", "metered_surfaces": ["bogus"]}})
        self.assertEqual(config.finalize(raw_bad)["caps"]["metered_surfaces"], ["antigravity", "gemini_platform"])

    def test_cc_p0_1_logging_mode_respects_explicit_override_and_other_modes(self):
        cfg_env = config.load_config(environ={
            "PROJECT_ID": HUB,
            "USAGE_SOURCE": "logging",
            "METERED_SURFACES": "antigravity,gemini_platform,gemini_enterprise",
        })
        self.assertEqual(cfg_env["caps"]["metered_surfaces"], ["antigravity", "gemini_platform", "gemini_enterprise"])

        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            yaml.safe_dump({"caps": {"usage_source": "logging", "metered_surfaces": ["gemini_enterprise"]}}, fh)
            path = fh.name
        try:
            cfg_yaml = config.load_config(environ={"PROJECT_ID": HUB}, config_path=path)
            self.assertEqual(cfg_yaml["caps"]["metered_surfaces"], ["gemini_enterprise"])
        finally:
            os.unlink(path)

        for mode in ("auto", "bigquery"):
            c = config.load_config(environ={"PROJECT_ID": HUB, "USAGE_SOURCE": mode})
            self.assertEqual(c["caps"]["metered_surfaces"], ["antigravity", "gemini_platform", "gemini_enterprise"])

        args = preflight.build_parser().parse_args(["--project", HUB, "--usage-source", "logging"])
        pcfg = preflight.build_config(args)
        self.assertEqual(pcfg["caps"]["metered_surfaces"], ["antigravity", "gemini_platform"])

    def test_ops_04_kms_key_env_takes_precedence_over_bigquery_kms_key(self):
        c1 = config.load_config(environ={"PROJECT_ID": HUB, "USAGE_SOURCE": "logging", "KMS_KEY": KMS_REG})
        self.assertEqual(c1["hub"]["kms_key"], KMS_REG)

        c2 = config.load_config(environ={"PROJECT_ID": HUB, "KMS_KEY": KMS_REG, "BIGQUERY_KMS_KEY": KMS_BQ})
        self.assertEqual(c2["hub"]["kms_key"], KMS_REG)

        c3 = config.load_config(environ={"PROJECT_ID": HUB, "BIGQUERY_KMS_KEY": KMS_BQ})
        self.assertEqual(c3["hub"]["kms_key"], KMS_BQ)

    def test_def_a_27_ipv6_special_ranges_rejected(self):
        for bad in (
            "64:ff9b::169.254.169.254",
            "64:ff9b::8.8.8.8",
            "64:ff9b:1::1",
            "fec0::1",
            "2001:20::1",
            "2002:7f00:1::1",
            "2001::1",
            "::ffff:127.0.0.1",
            "169.254.169.254",
        ):
            self.assertFalse(config._is_public_address(ipaddress.ip_address(bad)), bad)
        for good in ("2606:2800:220:1:248:1893:25c8:1946", "2001:4860:4860::8888", "1.1.1.1", "8.8.8.8"):
            self.assertTrue(config._is_public_address(ipaddress.ip_address(good)), good)

    def test_def_a_24_yaml_only_fields_validated_in_finalize(self):
        raw = config.deep_merge(config.DEFAULTS, {
            "server": {"cache_ttl_seconds": -5, "port": True},
            "workspace": {
                "audit_dataset": "bad dataset!",
                "audit_project": "NOT VALID",
                "scope_filter": "bogus",
                "scope_max_projects": 99999,
                "default_range_days": 0,
                "discovery_engine_locations": ["bad loc"],
                "billing": {"account_id": "invalid"},
                "projects": ["ok-proj", "BAD PROJ"],
            },
            "storage": {"backend": "s3"},
            "bigquery": {"max_bytes_billed": 5},
            "auth": {"public_base_url": "https://a.example.com\nEvil: 1", "allow_local_insecure": "true"},
            "caps": {
                "cap_scope": "weird",
                "service_account_caps": "weird",
                "reset_weekday": 99,
                "reset_day": 0,
                "cycle_days": 999,
                "cost_cap": float("inf"),
                "token_cap": -10,
                "change_budget_ratio": 5.0,
                "webhook_thresholds": [],
                "chargeback_allocation_mode": "unknown",
                "enforcement_job": "not-a-job",
                "currency": "dollars",
            },
            "pricing": {
                "source": "oracle",
                "currency": "123",
                "input_price_per_million": -1.0,
                "provisioned_throughput_cost": "free",
                "fx_sources": ["https://open.er-api.com/v6/latest/USD", "http://127.0.0.1/fx", "https://localhost/fx"],
            },
            "hub": {"org_id": "not-numeric", "customer_id": "bad"},
            "models": {"violation_block_scope": "galaxy", "policy_scopes": ["invalid"], "max_policy_values": 99999},
            "quotas": {"headroom_warn_pct": 0, "max_bulk_projects": 9999},
            "wtu": {"alignment_seconds": 1, "max_projects": 0},
            "readiness": {"max_projects": 9999, "cache_ttl_seconds": -1},
        })
        fin = config.finalize(raw)
        self.assertEqual(fin["server"]["cache_ttl_seconds"], 0)
        self.assertEqual(fin["server"]["port"], 8080)
        self.assertEqual(fin["workspace"]["audit_dataset"], "ge_analytics")
        self.assertEqual(fin["workspace"]["audit_project"], "")
        self.assertEqual(fin["workspace"]["scope_filter"], "none")
        self.assertEqual(fin["workspace"]["scope_max_projects"], 5000)
        self.assertEqual(fin["workspace"]["default_range_days"], 1)
        self.assertEqual(fin["workspace"]["discovery_engine_locations"], ["global"])
        self.assertEqual(fin["workspace"]["billing"]["account_id"], "")
        self.assertEqual(fin["workspace"]["projects"], ["ok-proj"])
        self.assertEqual(fin["storage"]["backend"], "auto")
        self.assertEqual(fin["bigquery"]["max_bytes_billed"], 10_000_000)
        self.assertEqual(fin["auth"]["public_base_url"], "")
        self.assertTrue(fin["auth"]["allow_local_insecure"])
        self.assertEqual(fin["caps"]["cap_scope"], "total")
        self.assertEqual(fin["caps"]["service_account_caps"], "explicit_only")
        self.assertEqual(fin["caps"]["reset_weekday"], 6)
        self.assertEqual(fin["caps"]["reset_day"], 1)
        self.assertEqual(fin["caps"]["cycle_days"], 366)
        self.assertEqual(fin["caps"]["cost_cap"], 0.0)
        self.assertEqual(fin["caps"]["token_cap"], 0)
        self.assertEqual(fin["caps"]["change_budget_ratio"], 1.0)
        self.assertEqual(fin["caps"]["webhook_thresholds"], [])  # explicit [] preserved
        self.assertEqual(fin["caps"]["chargeback_allocation_mode"], "credit_share")
        self.assertEqual(fin["caps"]["enforcement_job"], "")
        self.assertEqual(fin["caps"]["currency"], "USD")
        self.assertEqual(fin["pricing"]["source"], "auto")
        self.assertEqual(fin["pricing"]["currency"], "USD")
        self.assertEqual(fin["pricing"]["input_price_per_million"], 0.0)
        self.assertEqual(fin["pricing"]["provisioned_throughput_cost"], "on_demand")
        self.assertEqual(fin["pricing"]["fx_sources"], ["https://open.er-api.com/v6/latest/USD"])
        self.assertEqual(fin["hub"]["org_id"], "")
        self.assertEqual(fin["hub"]["customer_id"], "")
        self.assertEqual(fin["models"]["violation_block_scope"], "project")
        self.assertEqual(fin["models"]["policy_scopes"], ["projects"])
        self.assertEqual(fin["models"]["max_policy_values"], 5000)
        self.assertEqual(fin["quotas"]["headroom_warn_pct"], 1)
        self.assertEqual(fin["quotas"]["max_bulk_projects"], 200)
        self.assertEqual(fin["wtu"]["alignment_seconds"], 60)
        self.assertEqual(fin["wtu"]["max_projects"], 1)
        self.assertEqual(fin["readiness"]["max_projects"], 200)
        self.assertEqual(fin["readiness"]["cache_ttl_seconds"], 0)


class ReadinessHardeningTests(unittest.TestCase):
    def test_ops_03_logging_mode_filters_bigquery_from_vpcsc_and_orgpolicy(self):
        bq_calls = []

        class FakeRun:
            hub = HUB
            region = "asia-northeast3"
            dataset = "ge_analytics"
            dataset_project = HUB
            dataset_location = "asia-northeast3"
            central = True
            use_bigquery = False
            identity_mode = "bindings"
            caller = "admin@example.com"
            runtime_sa = f"ai-usage-caps-api@{HUB}.iam.gserviceaccount.com"
            enforcer_sa = f"ai-usage-caps-enforcer@{HUB}.iam.gserviceaccount.com"
            vpc_network = ""
            vpc_subnet = ""
            vpc_egress = ""

            def __init__(self):
                self._facts = {HUB: {}, SPOKE: {}}
                self.adaptations = {}

            def is_hub(self, p): return p == HUB
            def project_number(self, p): return "111" if p == HUB else "222"
            def org_of(self, p): return "999"
            def fact(self, p, k, d=None): return self._facts.setdefault(p, {}).get(k, d)
            def set_fact(self, p, k, v): self._facts.setdefault(p, {})[k] = v
            def adapt(self, k, v): self.adaptations[k] = v

            def try_call(self, method, url, **kw):
                bq_calls.append(url)
                return {}, None

            def dataset_meta(self, pid, ds):
                bq_calls.append(f"dataset_meta:{pid}:{ds}")
                return {"location": "US"}, None

        per = {
            "name": "accessPolicies/1/servicePerimeters/bq_only",
            "title": "bq_only",
            "policy": "1",
            "type": "PERIMETER_TYPE_REGULAR",
            "status": {
                "resources": ["projects/111"],
                "restrictedServices": ["bigquery.googleapis.com"],
                "vpcAccessibleServices": {"enableRestriction": True, "allowedServices": list(
                    s for s in readiness_network.HUB_SERVICES if s != "bigquery.googleapis.com"
                )},
            },
            "spec": {},
            "dry_run": False,
            "scoped": False,
        }
        run = FakeRun()
        run.set_fact("org:999", "perimeters", [per])
        run.set_fact("org:999", "perimeters_err", None)
        checks = readiness_network.vpcsc_checks(run, HUB)
        per_chk = next(c for c in checks if c["id"] == "vpcsc.perimeter")
        self.assertEqual(per_chk["status"], "info")
        self.assertEqual(per_chk["data"]["restricted_used"], [])
        self.assertNotIn("vpcsc_restricted", run.adaptations)
        acc_chk = next(c for c in checks if c["id"] == "vpcsc.accessible_services")
        self.assertEqual(acc_chk["status"], "pass")
        probe_chk = next(c for c in checks if c["id"] == "vpcsc.caller_access")
        self.assertEqual(probe_chk["status"], "pass")
        self.assertEqual(bq_calls, [])

        cross = readiness_network.cross_project_check(run, SPOKE)
        self.assertEqual(cross["status"], "pass")
        net = readiness_network.network_checks(run)
        self.assertEqual(net[0]["status"], "info")

        # readiness_orgpolicy._resource_locations must not call dataset_meta in logging mode
        pol = lambda name: ({"set": True, "allowed": ["asia-northeast3"], "denied": [], "all": "",
                             "enforced": False, "conditional": False, "conditional_rules": [],
                             "raw_allowed": ["in:asia-northeast3-locations"], "raw_denied": []}, None)
        loc_chks = readiness_orgpolicy._resource_locations(run, HUB, pol)
        self.assertEqual(loc_chks[0]["status"], "pass")
        self.assertEqual(bq_calls, [])

    def test_ops_08_vpcsc_regex_excludes_bare_prohibited_by_organization(self):
        for msg in (
            "Request is prohibited by organization policy",
            "Request is prohibited by organization's policy",
            "Request is prohibited by organization policy: constraints/run.allowedIngress",
        ):
            self.assertFalse(readiness_core.is_vpcsc(GcpError("denied", status=403, message=msg)), msg)
        for msg in (
            "Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: abc",
            "Blocked by VPC Service Controls",
            "SECURITY_POLICY_VIOLATED",
        ):
            self.assertTrue(readiness_core.is_vpcsc(GcpError("denied", status=403, message=msg)), msg)

    def test_ops_17_enforcer_bq_perms_and_deployer_pubsub_gating(self):
        perms = {p for p, *_ in readiness_iam.ENFORCER_PERMISSIONS}
        self.assertIn("bigquery.jobs.create", perms)
        self.assertIn("bigquery.tables.getData", perms)

        class FakeRun:
            hub = HUB
            central = True
            dataset_project = HUB
            projects = [HUB, SPOKE]
            on_cloud_run = False
            env = {}
            def __init__(self, use_bq, rt):
                self.use_bigquery = use_bq
                self.realtime = rt
            def is_hub(self, p): return p == HUB
            def call(self, method, url, json_body=None, project_hint=""):
                self.asked = list((json_body or {}).get("permissions") or [])
                return {"permissions": self.asked}

        r_bq = FakeRun(True, True)
        self.assertEqual(
            {p for p, *_ in readiness_iam._applicable(r_bq, HUB, readiness_iam.ENFORCER_PERMISSIONS)} &
            {"bigquery.jobs.create", "bigquery.tables.getData"},
            {"bigquery.jobs.create", "bigquery.tables.getData"},
        )
        r_log = FakeRun(False, False)
        self.assertEqual(
            {p for p, *_ in readiness_iam._applicable(r_log, HUB, readiness_iam.ENFORCER_PERMISSIONS)} &
            {"bigquery.jobs.create", "bigquery.tables.getData"},
            set(),
        )
        readiness_iam.deployer_permission_check(r_log, HUB)
        self.assertNotIn("pubsub.topics.create", r_log.asked)
        self.assertNotIn("bigquery.datasets.create", r_log.asked)
        readiness_iam.deployer_permission_check(r_bq, HUB)
        self.assertIn("pubsub.topics.create", r_bq.asked)

        args = preflight.build_parser().parse_args(["--project", HUB, "--no-realtime"])
        pcfg = preflight.build_config(args)
        self.assertIs(pcfg["caps"]["realtime"], False)

    def test_ops_17_external_deny_changes_caps_people_preview(self):
        from usage_caps_api.services import caps as caps_svc
        import datetime as dt

        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        people = [f"user{i}@example.com" for i in range(120)]
        doc = {
            "external_deny_changes": {
                "attachments": [f"cloudresourcemanager.googleapis.com/projects/{HUB}"],
                "people": people,
                "first_seen_at": now,
                "last_seen_at": now,
            }
        }

        class FakeStore:
            def load(self, name, fresh=False):
                return copy.deepcopy(doc), 1

        class FakeCtx:
            store = FakeStore()

        class FakeRun:
            enforcement_backend = "iam_deny"
            ctx = FakeCtx()

        items = readiness.external_deny_changes_check(FakeRun())
        self.assertEqual(len(items), 1)
        data = items[0]["data"]
        self.assertEqual(len(data["people"]), 50)
        self.assertEqual(data["people_total"], 120)
        self.assertTrue(data["people_truncated"])
        self.assertIn("120 previously applied denial(s)", items[0]["detail"])
        # Original document is not mutated.
        self.assertEqual(len(doc["external_deny_changes"]["people"]), 120)

        # Also honors upstream people_count > len(people) (e.g. caps.py truncation to 100).
        doc["external_deny_changes"]["people"] = people[:100]
        doc["external_deny_changes"]["people_count"] = 250
        doc["external_deny_changes"]["people_truncated"] = True
        items2 = readiness.external_deny_changes_check(FakeRun())
        self.assertEqual(len(items2[0]["data"]["people"]), 50)
        self.assertGreaterEqual(items2[0]["data"]["people_total"], 100)
        self.assertTrue(items2[0]["data"]["people_truncated"])


class InstallerOpsHardeningTests(unittest.TestCase):
    def test_ops_01_prepare_and_install_inherit_service_settings_and_guard_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_gcloud(bin_dir)
            sf = os.path.join(tmp, "svc.json")
            _wt(sf, _service_json({
                "AUDIT_DATASET_ID": "custom_ds",
                "AUDIT_PROJECT_ID": "audit-hub",
                "DATASET_MODE": "central",
                "SCAN_PROJECTS": "spoke-a,spoke-b",
                "KMS_KEY": KMS_REG,
            }))
            env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_SERVICE_FILE=sf)
            res = subprocess.run(
                ["bash", str(ROOT / "scripts/prepare.sh"), "--project", HUB, "--dry-run"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("audit-hub:custom_ds", res.stdout)
            self.assertIn("spoke-a", res.stdout)
            self.assertIn("spoke-b", res.stdout)
            self.assertIn(KMS_REG, res.stdout)
            self.assertNotIn("ge_analytics", res.stdout)

            # Scope mismatch stops install.sh BEFORE prepare.sh runs
            _wt(sf, _service_json({"SCOPE_TYPE": "folder", "SCOPE_IDS": "123456"}))
            _wt(log, "")
            res_inst = subprocess.run(
                ["bash", str(ROOT / "scripts/install.sh"), "--project", HUB, "--dry-run"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertNotEqual(res_inst.returncode, 0)
            self.assertIn("--scope-type folder --scope-ids 123456", res_inst.stderr)
            self.assertNotIn("Enabling APIs", res_inst.stdout)

            # Per-project dataset mode inherited by prepare.sh
            _wt(sf, _service_json({"DATASET_MODE": "per_project", "SCAN_PROJECTS": "spoke-a", "AUDIT_DATASET_ID": "ds_pp"}))
            res_pp = subprocess.run(
                ["bash", str(ROOT / "scripts/prepare.sh"), "--project", HUB, "--dry-run"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res_pp.returncode, 0, res_pp.stderr + res_pp.stdout)
            self.assertIn("hub-proj:ds_pp", res_pp.stdout)
            self.assertIn("spoke-a:ds_pp", res_pp.stdout)

    def test_ops_05_and_ops_15_ensure_cmek_pubsub_and_scheduler_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_gcloud(bin_dir)

            # 1) --no-realtime skips pubsub enable & grant
            env = _base_env(tmp, bin_dir, FAKE_LOG=log)
            res = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 f'parse_common_args --project {HUB} --kms-key {KMS_REG} --no-realtime --usage-source logging; '
                 f'finalize_args; DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            calls = _rt(log)
            self.assertNotIn("gcp-sa-pubsub", calls)
            self.assertNotIn("pubsub.googleapis.com", calls)
            self.assertIn("scheduler cmek-config update", calls)

            # 2) pubsub.googleapis.com enable failure warns instead of aborting
            _wt(log, "")
            env2 = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_FAIL_API="pubsub.googleapis.com", FAKE_FAIL_KMS_MEMBER="gcp-sa-pubsub")
            res2 = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 f'parse_common_args --project {HUB} --kms-key {KMS_REG} --usage-source logging; '
                 f'finalize_args; DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env2, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            self.assertIn("Pub/Sub service-agent CMEK grant skipped", res2.stderr)
            self.assertNotIn("gcp-sa-pubsub", _rt(log))

            # 3) Existing different Cloud Scheduler CMEK key is NOT overwritten
            _wt(log, "")
            env3 = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_SCHED_KMS=KMS_OTHER)
            res3 = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 f'parse_common_args --project {HUB} --kms-key {KMS_REG} --usage-source logging; '
                 f'finalize_args; DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env3, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res3.returncode, 0, res3.stderr + res3.stdout)
            self.assertIn("already uses a different CMEK key", res3.stderr)
            self.assertNotIn("scheduler cmek-config update", _rt(log))

            # 4) Same key (via project number) skips update without warning
            _wt(log, "")
            env4 = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_SCHED_KMS=KMS_REG.replace(HUB, "111111111111"))
            res4 = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 f'parse_common_args --project {HUB} --kms-key {KMS_REG} --usage-source logging; '
                 f'finalize_args; DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env4, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res4.returncode, 0, res4.stderr + res4.stdout)
            self.assertNotIn("scheduler cmek-config update", _rt(log))
            self.assertNotIn("warning:", res4.stderr)

    def test_ops_12_upgrade_preserves_public_base_url_custom_sas_and_realtime_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_gcloud(bin_dir)
            sf = os.path.join(tmp, "svc.json")
            _wt(sf, _service_json({
                "PROJECT_ID": HUB,
                "PUBLIC_BASE_URL": "https://caps.example.com",
                "RUNTIME_SERVICE_ACCOUNT": f"custom-api-sa@{HUB}.iam.gserviceaccount.com",
                "ENFORCER_SERVICE_ACCOUNT": f"custom-enf-sa@{HUB}.iam.gserviceaccount.com",
                "REALTIME": "true",
            }))
            env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_SERVICE_FILE=sf)
            res = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            deploy_line = next(l for l in res.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
            self.assertIn("PUBLIC_BASE_URL=https://caps.example.com,https://gcp-ai-usage-caps-api-111111111111.asia-northeast3.run.app", deploy_line)
            self.assertIn(f"--service-account=custom-api-sa@{HUB}.iam.gserviceaccount.com", deploy_line)
            self.assertIn(f"ENFORCER_SERVICE_ACCOUNT=custom-enf-sa@{HUB}.iam.gserviceaccount.com", deploy_line)
            self.assertIn("USAGE_EVENTS_TOPIC=", deploy_line)

            # Invalid MODEL_VIOLATION_ACTION rejected
            res_bad = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--model-violation-action", "evil", "--dry-run"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertNotEqual(res_bad.returncode, 0)
            self.assertIn("MODEL_VIOLATION_ACTION", res_bad.stderr)

            # Transient pubsub enable failure emits REALTIME=true (not latched to false)
            _wt(sf, _service_json({"PROJECT_ID": HUB, "USAGE_EVENTS_TOPIC": "t"}))
            _wt(log, "")
            env_fail = _base_env(
                tmp, bin_dir, FAKE_LOG=log, FAKE_SERVICE_FILE=sf,
                FAKE_FAIL_API="pubsub.googleapis.com", FAKE_RUN_IAM_MEMBERS="allUsers",
            )
            res_fail = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--skip-preflight",
                 "--image", "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.10.0-abc"],
                capture_output=True, text=True, env=env_fail, cwd=ROOT, timeout=60,
            )
            self.assertEqual(res_fail.returncode, 0, res_fail.stderr + res_fail.stdout)
            calls = _rt(log)
            self.assertIn("REALTIME=true", calls)
            self.assertNotIn("USAGE_EVENTS_TOPIC=", calls)

    def test_ops_11_teardown_inherits_service_and_requires_yes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_gcloud(bin_dir)
            sf = os.path.join(tmp, "svc.json")
            _wt(sf, _service_json({
                "SCAN_PROJECTS": "spoke-x,spoke-y",
                "AUDIT_PROJECT_ID": "audit-hub",
                "AUDIT_DATASET_ID": "custom_ds",
                "DATASET_MODE": "central",
                "BILLING_ACCOUNT_ID": "012345-6789AB-CDEF01",
                "RUNTIME_SERVICE_ACCOUNT": f"custom-api-sa@{HUB}.iam.gserviceaccount.com",
            }))
            env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_SERVICE_FILE=sf)

            # Default non-TTY fails without --yes
            res_no = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(res_no.returncode, 1)
            self.assertNotIn(" delete ", _rt(log) if os.path.exists(log) else "")

            # With --yes, inherits spokes, audit project, dataset, billing account, custom SA and prints full summary
            res_yes = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(res_yes.returncode, 0, res_yes.stderr + res_yes.stdout)
            calls = _rt(log)
            self.assertIn("logging sinks delete gcp-ai-usage-caps-api-ai-logs --project=spoke-x", calls)
            self.assertIn("logging sinks delete gcp-ai-usage-caps-api-ai-logs --project=spoke-y", calls)
            for needle in (
                "audit-hub:custom_ds",
                "ai-usage-caps-build@",
                "get-iam-policy audit-hub",
                "custom-api-sa@",
                "roles/billing.costsManager",
                "012345-6789AB-CDEF01",
                "roles delete gcpAiCapsSpendCapConfigurer",
                "roles delete gcpAiCapsVertexLoggingReader --organization=",
                "tags bindings delete",
                "tags values delete",
                "tags keys delete",
            ):
                self.assertIn(needle, res_yes.stdout, needle)

            # Folder scope + aggregated sink auto-detected from running service and deleted
            _wt(sf, _service_json({"SCOPE_TYPE": "folder", "SCOPE_IDS": "777888"}))
            _wt(log, "")
            pf_env = os.path.join(tmp, "pf.env")
            _wt(pf_env, "PREFLIGHT_MANAGED_PROJECTS=spoke-z\n")
            env_agg = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_SERVICE_FILE=sf,
                                FAKE_AGG_SINK_EXISTS="1", CAPS_API_PREFLIGHT_ENV=pf_env)
            res_agg = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--yes"],
                capture_output=True, text=True, env=env_agg, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(res_agg.returncode, 0, res_agg.stderr + res_agg.stdout)
            agg_calls = _rt(log)
            self.assertIn("logging sinks delete gcp-ai-usage-caps-api-ai-logs --folder=777888", agg_calls)
            self.assertIn("logging sinks delete gcp-ai-usage-caps-api-ai-logs --project=spoke-z", agg_calls)

    def test_cc_p2_4_preflight_client_token_and_temp_file_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            _make_stub_gcloud(bin_dir)
            for guide_on in ("0", "1"):
                sub_tmp = os.path.join(tmp, f"t{guide_on}")
                os.makedirs(sub_tmp)
                env = _base_env(sub_tmp, bin_dir, FAKE_ACCESS_TOKEN="", INSTALL_GUIDE=guide_on)
                res = subprocess.run(
                    ["bash", str(ROOT / "scripts/prepare.sh"), "--project", HUB],
                    capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
                )
                self.assertNotEqual(res.returncode, 0)
                leftovers = [p for p in os.listdir(sub_tmp) if p.startswith("caps-preflight.")]
                self.assertEqual(leftovers, [], f"guide={guide_on}: {leftovers}")

        common = (ROOT / "scripts/lib/common.sh").read_text(encoding="utf-8")
        self.assertIn("--client token --install-mode", common)

    def test_ops_17_no_bearer_token_in_curl_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            hdr_dump = os.path.join(tmp, "hdrs.txt")
            _make_stub_gcloud(bin_dir)
            secret_tok = "ya" + "29.super-secret-bearer-token-value"
            env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_HDR_DUMP=hdr_dump, FAKE_ACCESS_TOKEN=secret_tok)
            res = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; HUB={HUB}; DRY_RUN=0; '
                 f'VERTEX_LOGGING_ENDPOINT=https://aiplatform.googleapis.com/v1beta1; '
                 f'enable_vertex_inference_logging {HUB}; '
                 f'_ensure_service_identity 111111111111 pubsub.googleapis.com'],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            calls = _rt(log)
            self.assertIn("-H @", calls)
            self.assertNotIn(secret_tok, calls)
            self.assertIn(f"Authorization: Bearer {secret_tok}", _rt(hdr_dump))
            # Temp header files cleaned up
            self.assertEqual([p for p in os.listdir(tmp) if p.startswith("caps-hdr.")], [])

        # Static check: no active curl line passes -H "Authorization: Bearer ..."
        for rel in ("scripts/deploy.sh", "scripts/e2e_live.sh", "scripts/lib/common.sh", "terraform/main.tf"):
            for lineno, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
                stripped = line.strip()
                if stripped.startswith("#") or stripped.startswith("echo ") or stripped.startswith("local manual="):
                    continue
                if "curl " in stripped and "Authorization: Bearer" in stripped:
                    self.fail(f"Bearer token in curl argv at {rel}:{lineno}: {stripped}")

    def test_ops_10_and_ops_15_issue_api_key_id_token_and_regional_cmek_secret(self):
        received = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received["headers"] = {k.lower(): v for k, v in self.headers.items()}
                body = json.dumps({"key": "gcpai_aabbccddeeff_secret123", "id": "aabbccddeeff", "scopes": ["caps:read"]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bin_dir = os.path.join(tmp, "bin")
                log = os.path.join(tmp, "calls.log")
                repl_dump = os.path.join(tmp, "repl.json")
                _make_stub_gcloud(bin_dir)
                env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_REPL_DUMP=repl_dump, CAPS_API_ID_TOKEN="id-tok-xyz")

                # 1) Regional user-managed without CMEK + ID token header
                res = subprocess.run(
                    ["bash", str(ROOT / "scripts/issue_api_key.sh"), "--project", HUB, "--region", "us-central1",
                     "--api-url", f"http://127.0.0.1:{port}", "--name", "dash", "--store-secret", f"{HUB}/dash-key"],
                    capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                self.assertEqual(received["headers"].get("x-serverless-authorization"), "Bearer id-tok-xyz")
                self.assertTrue(received["headers"].get("authorization", "").startswith("Bearer gcpai_boot_"))
                calls = _rt(log)
                self.assertIn("--replication-policy=user-managed --locations=us-central1", calls)
                self.assertNotIn("--replication-policy automatic", calls)

                # 2) With --kms-key uses replication-policy-file with CMEK
                _wt(log, "")
                res2 = subprocess.run(
                    ["bash", str(ROOT / "scripts/issue_api_key.sh"), "--project", HUB, "--region", "asia-northeast3",
                     "--api-url", f"http://127.0.0.1:{port}", "--name", "dash2",
                     "--store-secret", f"{HUB}/dash-key-2", "--kms-key", KMS_REG],
                    capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
                )
                self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
                repl = json.loads(_rt(repl_dump))
                self.assertEqual(
                    repl["userManaged"]["replicas"][0],
                    {"location": "asia-northeast3", "customerManagedEncryption": {"kmsKeyName": KMS_REG}},
                )
                self.assertEqual([p for p in os.listdir(tmp) if p.startswith("caps-secret-repl.")], [])
        finally:
            srv.shutdown()
            srv.server_close()


class TerraformAndRepoHygieneTests(unittest.TestCase):
    def test_terraform_parity_and_validations(self):
        main_tf = (ROOT / "terraform/main.tf").read_text(encoding="utf-8")
        vars_tf = (ROOT / "terraform/variables.tf").read_text(encoding="utf-8")

        self.assertRegex(vars_tf, r'variable "scan_all_projects"[^}]*default\s*=\s*null')
        self.assertIn('!(var.scope_type == "projects" && length(local.managed_projects) > 0)', main_tf)
        self.assertRegex(vars_tf, r'variable "enable_cloudidentity_api"[^}]*default\s*=\s*false')
        self.assertRegex(vars_tf, r'variable "pricing_sync_schedule"[^}]*default\s*=\s*"17 3 \* \* \*"')
        self.assertRegex(vars_tf, r'variable "pricing_sync_time_zone"[^}]*default\s*=\s*"Etc/UTC"')
        self.assertIn('resource "google_storage_bucket" "state"', main_tf)
        state_idx = main_tf.index('resource "google_storage_bucket" "state"')
        state_block = main_tf[state_idx:state_idx + 400]
        self.assertRegex(state_block, r"location\s*=\s*var\.region")
        self.assertNotIn("location                    = local.dataset_location", state_block)
        self.assertIn('var.realtime_enforcement ? ["pubsub.googleapis.com"] : []', main_tf)
        self.assertIn('var.enable_cloudidentity_api ? ["cloudidentity.googleapis.com"] : []', main_tf)
        self.assertIn('var.enable_vertex_inference_logging ? ["aiplatform.googleapis.com"] : []', main_tf)
        self.assertIn('resource "google_organization_iam_custom_role" "vertex_logging_reader"', main_tf)
        self.assertRegex(main_tf, r"invoker_iam_enforced\s*=\s*!var\.allow_unauthenticated_edge && !var\.no_invoker_iam_check")
        self.assertIn('(var.vpc_network == "") == (var.vpc_subnet == "")', main_tf)
        self.assertIn("google_cloud_run_v2_service_iam_member.runtime_invoker", main_tf.split('resource "google_cloud_scheduler_job" "pricing_sync"', 1)[1])
        self.assertIn("default_kms_key_name", main_tf)
        self.assertIn("default_encryption_configuration", main_tf)
        self.assertIn("customer_managed_encryption", main_tf)
        self.assertIn("kms_key_name = var.kms_key != \"\" ? var.kms_key : null", main_tf)
        self.assertGreaterEqual(main_tf.count("encryption_key  = var.kms_key != \"\" ? var.kms_key : null"), 2)
        for env_key in ("DATASET_MODE", "REALTIME", "KMS_KEY", "BIGQUERY_KMS_KEY", "MODEL_PUBLISHERS",
                        "LONG_CONTEXT_THRESHOLD_TOKENS", "PROVISIONED_THROUGHPUT_COST"):
            self.assertIn(env_key, main_tf)

        tf = shutil.which("terraform") or str(pathlib.Path.home() / ".local/bin/terraform")
        if not pathlib.Path(tf).exists():
            self.skipTest("terraform binary not installed")
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(ROOT / "terraform/variables.tf", os.path.join(tmp, "variables.tf"))
            pathlib.Path(tmp, "check.tf").write_text(
                'locals {\n'
                '  run_url              = "https://svc-123.asia-northeast3.run.app"\n'
                '  invoker_iam_enforced = !var.allow_unauthenticated_edge && !var.no_invoker_iam_check\n'
                '  public_base_urls     = compact([for u in split(",", var.public_base_url) : trimsuffix(trimspace(u), "/")])\n'
                '  public_base_url      = length(local.public_base_urls) > 0 ? join(",", local.invoker_iam_enforced ? distinct(concat(local.public_base_urls, [local.run_url])) : local.public_base_urls) : local.run_url\n'
                '  primary_base_url     = local.invoker_iam_enforced ? local.run_url : (length(local.public_base_urls) > 0 ? local.public_base_urls[0] : local.run_url)\n'
                '  settings_bucket_raw  = lower(replace(replace("${var.project_id}-${var.service_name}-state", ":", "-"), ".", "-"))\n'
                '  settings_bucket_auto = length(local.settings_bucket_raw) <= 63 ? local.settings_bucket_raw : "${trim(substr(local.settings_bucket_raw, 0, 54), "-")}-${substr(md5(local.settings_bucket_raw), 0, 8)}"\n'
                '}\n'
                'output "primary" { value = local.primary_base_url }\n'
                'output "full" { value = local.public_base_url }\n'
                'output "bucket" { value = local.settings_bucket_auto }\n',
                encoding="utf-8",
            )
            subprocess.run([tf, "init", "-backend=false", "-input=false"], cwd=tmp, check=True, capture_output=True)
            for bad_var in (
                "project_id=p",
                "region=US",
                "service_name=Bad_Name",
                "scope_type=billing",
                "enforcement_backend=magic",
                "enforcement_mode=yolo",
                "deny_attachment=global",
                "model_violation_action=delete",
                "kms_key=not-a-key",
            ):
                r = subprocess.run(
                    [tf, "plan", "-input=false", "-var=project_id=demo-proj-1", "-var=container_image=img:1",
                     f"-var={bad_var}"],
                    cwd=tmp, capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(r.returncode, 0, f"Expected failure for {bad_var}")

            ok = subprocess.run(
                [tf, "apply", "-auto-approve", "-input=false",
                 "-var=project_id=very-long-demo-project-id-1234",
                 "-var=service_name=very-long-custom-service-name-123456789012345",
                 "-var=container_image=img:1",
                 "-var=allow_unauthenticated_edge=false",
                 "-var=no_invoker_iam_check=false",
                 "-var=public_base_url=https://caps.example.com"],
                cwd=tmp, capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            primary = subprocess.run([tf, "output", "-raw", "primary"], cwd=tmp, capture_output=True, text=True, check=True).stdout
            full = subprocess.run([tf, "output", "-raw", "full"], cwd=tmp, capture_output=True, text=True, check=True).stdout
            bucket = subprocess.run([tf, "output", "-raw", "bucket"], cwd=tmp, capture_output=True, text=True, check=True).stdout
            self.assertEqual(primary, "https://svc-123.asia-northeast3.run.app")
            self.assertEqual(full, "https://caps.example.com,https://svc-123.asia-northeast3.run.app")
            self.assertLessEqual(len(bucket), 63)

    def test_dockerignore_ci_docs_and_bash32_syntax(self):
        di = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        for pat in ("**/client_secret*.json", "**/*.pem", "**/*.key", "**/.env", "**/.env.*"):
            self.assertIn(pat, di)

        ci_raw = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIsInstance(yaml.safe_load(ci_raw), dict)
        self.assertIn("terraform fmt -check -recursive terraform", ci_raw)

        qs = (ROOT / "docs/quickstart.md").read_text(encoding="utf-8")
        self.assertIn("버전 1.12.2", qs)
        self.assertNotIn("버전 1.9.0", qs)
        # P2 A6-F3-01: no stale v2.11.0 ACP pin; pinned to paired ACP v2.13.3 and mentions install_all.sh.
        self.assertNotIn("v2.11.0", qs)
        self.assertIn("ACP_REF=v2.13.3", qs)
        self.assertIn("https://github.com/ldu1225/ai-control-plane/raw/v2.13.3/scripts/install.sh", qs)
        self.assertIn("install_all.sh", qs)

        cm = (ROOT / "docs/cost-methodology.md").read_text(encoding="utf-8")
        self.assertIn("로컬 실행에만", cm)

        inst = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
        self.assertIn("CAPS_API_REF=v1.12.2", inst)
        self.assertNotIn("CAPS_API_REF=v1.7.2", inst)

        self.assertFalse((ROOT / "~").exists())

        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\U00002700-\U000027BF\U00002600-\U000026FF\U0001F1E0-\U0001F1FF]")
        for rel in ("docs/quickstart.md", "docs/cost-methodology.md", "docs/operations-runbook.md"):
            self.assertEqual(emoji_re.findall((ROOT / rel).read_text(encoding="utf-8")), [], rel)

        bash4_re = re.compile(r"\b(declare\s+-A|mapfile|readarray|local\s+-n)\b|\$\{[A-Za-z_][A-Za-z0-9_]*(\^\^|,,|\^|,)\}")
        for script in list((ROOT / "scripts").glob("*.sh")) + list((ROOT / "scripts/lib").glob("*.sh")):
            text = script.read_text(encoding="utf-8")
            self.assertIsNone(bash4_re.search(text), f"Bash 4+ construct in {script.name}")


if __name__ == "__main__":
    unittest.main()
