"""Install result report + administrator hand-off guide (scripts/lib/guide.sh, usage_caps_api/install_guide.py).

Every install.sh / prepare.sh / deploy.sh run ends with install-report-YYYYMMDD-HHMM.md (or .json) in the starting
directory: on success, on blockers found by the readiness preflight and on any error in the middle of the install.
"""

from __future__ import annotations

import glob
import io
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path, isolates install reports)
from usage_caps_api import install_guide, preflight

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
HUB = "hub-proj"


def check(cid, status, title="t", detail="d", commands=(), auto_fixable=False, data=None):
    c = {"id": cid, "category": cid.split(".")[0], "status": status, "title_ko": title, "title_en": title,
         "detail": detail, "impact": [], "remediation": {"commands": list(commands)}, "auto_fixable": auto_fixable}
    if status == "fail":
        c["blocking"] = True
    if data:
        c["data"] = data
    return c


REPORT = {
    "hub": {"project_id": HUB, "region": "asia-northeast3", "project_number": "111111111111"},
    "projects": [{"project_id": HUB, "role": "hub", "checks": [
        check("orgpolicy.gcp.restrictNonCmekServices", "fail", "CMEK 필수", "storage, bigquery need CMEK"),
        check("vpcsc.perimeter", "fail", "VPC-SC 경계", "installer outside the perimeter",
              commands=["gcloud access-context-manager perimeters update corp --policy=1 "
                        "--set-ingress-policies=caps-installer-ingress-corp.yaml"]),
        check("iam.deployer.permissions", "fail", "배포자 권한", "missing", data={
            "missing_roles": ["roles/run.admin", "roles/iam.serviceAccountAdmin"]}),
        check("api.run.enabled", "fail", "Cloud Run API", "disabled", auto_fixable=True,
              commands=["gcloud services enable run.googleapis.com --project=hub-proj"]),
        check("logging.default_sink", "warn", "기본 싱크", "excludes AI logs"),
        check("project.exists", "pass", "프로젝트"),
    ]}],
    "cross_project": [],
    "summary": {"pass": 1, "warn": 1, "fail": 4, "skip": 0, "info": 0, "blocking": 4, "blocking_unfixable": 3},
    "overall": "blocked",
    "adaptations": {"drs": True, "docker_build": False},
    "remediation_script": "#!/bin/bash\n",
}


def write_state(tmp, events=(), args=(), entry="install", mode="install"):
    state = os.path.join(tmp, "state")
    os.makedirs(state, exist_ok=True)
    rows = [("meta", "product", "caps"), ("meta", "entry", entry), ("meta", "mode", mode),
            ("meta", "root", "/opt/gcp-ai-usage-caps-api")] + [("arg", a) for a in args] + list(events)
    with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write("\t".join(str(x).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")
                               for x in row) + "\n")
    return state


def reports(directory):
    return sorted(glob.glob(os.path.join(directory, "install-report-*")))


class PreflightIngestTest(unittest.TestCase):
    def test_preflight_blockers_owners_and_mail_drafts(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.json")
            with open(pf, "w", encoding="utf-8") as fh:
                json.dump(dict(REPORT, _install_mode=True), fh)
            state = write_state(tmp, [("ctx", "project", HUB), ("ctx", "account", "installer@example.org"),
                                      ("ctx", "region", "asia-northeast3"), ("pfjson", pf)],
                                args=["--project", HUB, "--managed-projects", "a-proj,b-proj"], mode="preflight")
            m = install_guide.build_model(install_guide.load_state(state), 2)
        ids = [b["id"] for b in m["blockers"]]
        self.assertEqual(ids, ["cmek_required", "vpcsc_perimeter", "caller_missing_roles"])
        self.assertEqual(m["status_text"], "[BLOCKED] 설치 불가(조치 필요 3)")
        owners = {b["id"]: b["owner"] for b in m["blockers"]}
        # The Caps installer can create CMEK keys itself (--kms-key auto): the installer acts, no mail.
        self.assertEqual(owners, {"cmek_required": "installer", "vpcsc_perimeter": "security_vpcsc",
                                  "caller_missing_roles": "project_owner"})
        self.assertEqual([x["owner"] for x in m["mails"]], ["security_vpcsc", "project_owner"])
        sec = m["mails"][0]["body"]
        self.assertIn("caps-installer-ingress-corp.yaml", sec)  # the preflight's exact command is kept
        self.assertIn("user:installer@example.org", sec)
        self.assertIn('--role="roles/run.admin"', m["mails"][1]["body"])
        self.assertTrue(any("Cloud Run API" in a for a in m["auto"]), m["auto"])  # auto-fixable: handled by install
        self.assertTrue(any("drs=True" in a for a in m["auto"]), m["auto"])
        self.assertEqual(len(m["warnings"]), 1)
        self.assertIn("--kms-key auto", m["resume"]["extra_hint"])
        cmd = m["resume"]["install"]
        ref = "v" + install_guide._package_version()
        url = install_guide.PRODUCTS["caps"]["install_url"].format(ref=ref)
        prefix = "CAPS_API_REF=%s bash <(curl -fsSL %s) " % (ref, url)
        self.assertTrue(cmd.startswith(prefix), cmd)
        # Without a verified org-permission check in REPORT, --grant-org-roles is never force-appended (P0-2).
        self.assertEqual(shlex.split(cmd[len(prefix):]),
                         ["--project", HUB, "--managed-projects", "a-proj,b-proj"])

    def test_preflight_text_is_korean_with_owners_and_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = preflight.format_text(REPORT, "ko", install_mode=True)
            self.assertIn("[차단] CMEK 필수", text)
            self.assertIn("담당자: 보안(VPC-SC) 담당", text)
            self.assertIn("담당자: 설치자 (설치 스크립트가 자동 조치)", text)
            self.assertIn("정상 1 / 주의 1 / 실패 4", text)
            self.assertNotIn("[FAIL]", text)
            en = preflight.format_text(REPORT, "en", install_mode=True)
            self.assertIn("[FAIL]", en)
            self.assertIn("OK 1 / WARN 1 / FAIL 4", en)
            # --json-output writes the full report next to the text output.
            out = os.path.join(tmp, "r.json")
            with mock.patch.object(preflight, "make_gcp", return_value=(object(), "fake")), \
                    mock.patch.object(preflight, "run_readiness", return_value=json.loads(json.dumps(REPORT))), \
                    mock.patch.object(preflight, "installer_account", return_value=""), \
                    redirect_stdout(io.StringIO()):
                rc = preflight.main(["--project", HUB, "--install-mode", "--json-output", out])
            self.assertEqual(rc, 2)
            with open(out, encoding="utf-8") as fh:
                doc = json.load(fh)
            self.assertTrue(doc["_install_mode"])
            self.assertEqual(doc["overall"], "blocked")


FAKE_GCLOUD = r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
line = " ".join(args)
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write("gcloud " + line + "\n")
if args[:3] == ["config", "get-value", "project"]:
    print("hub-proj"); sys.exit(0)
if args[:3] == ["config", "get-value", "account"]:
    print(os.environ.get("FAKE_ACCOUNT", "installer@example.org")); sys.exit(0)
if args[:3] == ["config", "get-value", "auth/impersonate_service_account"]:
    print(os.environ.get("FAKE_IMPERSONATE_SA", "")); sys.exit(0)
fail = os.environ.get("FAKE_FAIL", "")
if fail and line.startswith(fail):
    sys.stderr.write(os.environ.get("FAKE_ERR", "ERROR: failed") + "\n")
    sys.exit(1)
if args[:2] == ["projects", "describe"]:
    print("111111111111"); sys.exit(0)
if "describe" in args or args[:2] == ["projects", "get-iam-policy"]:
    sys.exit(1)
sys.exit(0)
"""
FAKE_BQ = r"""#!/usr/bin/env python3
import os, sys
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write("bq " + " ".join(sys.argv[1:]) + "\n")
sys.exit(1 if "show" in sys.argv else 0)
"""
# A stand-in for scripts/preflight.sh: writes a blocked readiness report to --json-output and exits 2.
FAKE_PREFLIGHT = r"""#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
  [[ "$1" == "--json-output" ]] && out="$2"
  echo "$1" >>"$FAKE_LOG.preflight-args"
  shift
done
printf '%s' "$FAKE_PF_JSON" >"$out"
echo "[차단] fake preflight"
exit "${FAKE_PF_RC:-2}"
"""


def stub_env(tmp, **extra):
    bin_dir = os.path.join(tmp, "bin")
    os.makedirs(bin_dir)
    for name, body in (("gcloud", FAKE_GCLOUD), ("bq", FAKE_BQ)):
        path = os.path.join(bin_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(path, 0o755)
    log = os.path.join(tmp, "calls.log")
    open(log, "w", encoding="utf-8").close()
    start = os.path.join(tmp, "start")
    os.makedirs(start)
    env = dict(os.environ, PATH=bin_dir + os.pathsep + os.environ.get("PATH", ""), FAKE_LOG=log,
               CAPS_API_SKIP_PREFLIGHT="", INSTALL_GUIDE_REPORT_DIR=start)
    for key in ("INSTALL_GUIDE_STATE", "INSTALL_GUIDE_OWNER_PID", "INSTALL_GUIDE_TEE_ACTIVE"):
        env.pop(key, None)
    env.update(extra)
    return env, log, start


def copy_tree(tmp):
    ws = os.path.join(tmp, "ws")
    shutil.copytree(os.path.join(ROOT, "scripts"), os.path.join(ws, "scripts"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(os.path.join(ROOT, "src"), os.path.join(ws, "src"), ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("Dockerfile", "requirements.txt", "config.yaml"):
        if os.path.exists(os.path.join(ROOT, name)):
            shutil.copy(os.path.join(ROOT, name), os.path.join(ws, name))
    return ws


class ScriptReportTest(unittest.TestCase):
    def run_script(self, ws, script, args, env, cwd):
        return subprocess.run(["bash", os.path.join(ws, "scripts", script)] + args, capture_output=True, text=True,
                              env=env, timeout=180, cwd=cwd)

    def test_install_preflight_only_writes_the_report_and_creates_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)
            with open(os.path.join(ws, "scripts", "preflight.sh"), "w", encoding="utf-8") as fh:
                fh.write(FAKE_PREFLIGHT)
            env, log, start = stub_env(tmp, FAKE_PF_JSON=json.dumps(dict(REPORT, _install_mode=True)))
            res = self.run_script(ws, "install.sh", ["--preflight-only", "--project", HUB], env, start)
            self.assertEqual(res.returncode, 2, res.stderr[-3000:])  # the preflight exit code is kept
            found = reports(start)
            self.assertEqual(len(found), 1, res.stderr[-3000:])
            with open(found[0], encoding="utf-8") as fh:
                text = fh.read()
            with open(log, encoding="utf-8") as fh:
                calls = fh.read()
            with open(log + ".preflight-args", encoding="utf-8") as fh:
                pf_args = fh.read().split()
        self.assertIn("--install-mode", pf_args)
        self.assertIn("[BLOCKED] 설치 불가(조치 필요 3)", text)
        for gid in ("cmek_required", "vpcsc_perimeter", "caller_missing_roles"):
            self.assertIn("`%s`" % gid, text)
        self.assertIn("받는 사람: 보안(VPC-SC) 담당", text)
        self.assertIn("아무 리소스도 만들거나 바꾸지 않았습니다", text)
        for verb in ("services enable", " create ", "add-iam-policy-binding", "run deploy", "builds submit"):
            self.assertNotIn(verb, calls)
        self.assertIn(found[0], res.stderr)

    def test_install_preflight_only_with_warnings_is_ready(self):
        # Live finding: preflight "ready with warnings" exits 1; that is a result, not an unclassified error.
        warn_checks = [check("logging.freshness.%d" % i, "warn", "경고 항목 %d" % i, "stale") for i in range(5)]
        report = dict(REPORT, projects=[{"project_id": HUB, "role": "hub", "checks": warn_checks}],
                      overall="ready_with_warnings", _install_mode=True,
                      summary={"pass": 0, "warn": 5, "fail": 0, "skip": 0, "info": 0, "blocking": 0,
                               "blocking_unfixable": 0})
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)
            with open(os.path.join(ws, "scripts", "preflight.sh"), "w", encoding="utf-8") as fh:
                fh.write(FAKE_PREFLIGHT)
            env, _, start = stub_env(tmp, FAKE_PF_JSON=json.dumps(report), FAKE_PF_RC="1")
            res = self.run_script(ws, "install.sh", ["--preflight-only", "--project", HUB], env, start)
            self.assertEqual(res.returncode, 1, res.stderr[-3000:])
            found = reports(start)
            self.assertEqual(len(found), 1, res.stderr[-3000:])
            with open(found[0], encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn("[WARN] 설치 가능(경고 5)", text)
        self.assertIn("막힌 항목이 없습니다.", text)
        self.assertNotIn("unknown", text)
        self.assertNotIn("분류되지 않은 오류", text + res.stderr)
        self.assertIn("## 5. 설치 명령", text)
        self.assertIn("· … 외 1건 (리포트 참고)", res.stderr)
        self.assertIn("설치 명령:", res.stderr)
        self.assertNotIn("조치 후 재실행", res.stderr)

    def test_mid_install_failure_is_classified_with_progress(self):
        err = ("ERROR: (gcloud.services.enable) FAILED_PRECONDITION: Billing account for project '111111111111' "
               "is not found. Billing must be enabled for activation of service(s) 'run.googleapis.com'.")
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)
            env, _, start = stub_env(tmp, FAKE_FAIL="services enable", FAKE_ERR=err)
            res = self.run_script(ws, "deploy.sh", ["--project", HUB, "--skip-preflight"], env, start)
            self.assertNotEqual(res.returncode, 0)
            found = reports(start)
            self.assertEqual(len(found), 1, res.stderr[-3000:])
            with open(found[0], encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn("[BLOCKED] 중단(조치 필요 1)", text)
        self.assertIn("`billing_disabled`", text)
        self.assertIn("gcloud billing projects link hub-proj", text)
        self.assertIn("받는 사람: 결제 관리자", text)
        self.assertIn("'1/9 Enabling hub APIs", text)
        self.assertIn("scripts/teardown.sh --project hub-proj", text)
        self.assertIn("scripts/deploy.sh --project hub-proj --skip-preflight", text)

    def test_dry_run_success_report_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)
            env, _, start = stub_env(tmp)
            res = self.run_script(ws, "deploy.sh", ["--project", HUB, "--skip-preflight", "--dry-run",
                                                    "--report-format", "json", "--lang", "en"], env, start)
            self.assertEqual(res.returncode, 0, res.stderr[-3000:])
            found = reports(start)
            self.assertEqual(len(found), 1)
            with open(found[0], encoding="utf-8") as fh:
                doc = json.load(fh)
        self.assertTrue(found[0].endswith(".json"))
        self.assertEqual(doc["product"], "caps")
        self.assertEqual(doc["mode"], "dry-run")
        self.assertEqual(doc["blockers"], [])
        self.assertIn("Dry run", doc["status_text"])


class ImpersonationIdentityReportTest(unittest.TestCase):
    """P2-A3-IMPERSONATION-IDENTITY: impersonated SA is reported as serviceAccount:<sa> across preflight and reports."""

    def test_preflight_helpers_and_run_caller_prefer_impersonated_sa(self):
        from usage_caps_api.services.readiness_core import Run
        sa = "viewer-sa@admin-proj.iam.gserviceaccount.com"
        env = {
            "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": f"hop@other.iam.gserviceaccount.com, {sa},",
            "CLOUDSDK_CORE_ACCOUNT": "base-user@example.org",
        }
        self.assertEqual(preflight.installer_account(env, gcloud_bin=""), sa)
        self.assertEqual(preflight.gcloud_identity_member(env, gcloud_bin=""), f"serviceAccount:{sa}")
        fake_ctx = mock.Mock(
            config={"hub": {}, "caps": {}},
            ws={},
            project=HUB,
            audit_dataset="ai_audit_logs",
            central_audit_project=HUB,
            quota_project=HUB,
        )
        run = Run(fake_ctx, [HUB], {"project"}, environ=env)
        self.assertEqual(run.caller, sa)

    def test_impersonated_sa_env_in_install_report_and_remediation(self):
        sa = "viewer-sa@admin-proj.iam.gserviceaccount.com"
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)
            with open(os.path.join(ws, "scripts", "preflight.sh"), "w", encoding="utf-8") as fh:
                fh.write(FAKE_PREFLIGHT)
            env, _, start = stub_env(
                tmp,
                FAKE_PF_JSON=json.dumps(dict(REPORT, _install_mode=True)),
                CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT=sa,
            )
            res = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "install.sh"), "--preflight-only", "--project", HUB],
                capture_output=True, text=True, env=env, timeout=180, cwd=start,
            )
            self.assertEqual(res.returncode, 2, res.stderr[-3000:])
            found = reports(start)
            self.assertEqual(len(found), 1, res.stderr[-3000:])
            with open(found[0], encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn(f"| 설치 계정 | serviceAccount:{sa} |", text)
        self.assertIn(f"serviceAccount:{sa}", text)
        self.assertIn(f'--member="serviceAccount:{sa}" --role="roles/run.admin"', text)
        self.assertNotIn("serviceAccount:serviceAccount:", text)
        self.assertNotIn("user:installer@example.org", text)

    def test_impersonated_sa_from_gcloud_config_in_install_report(self):
        sa = "cfg-viewer@admin-proj.iam.gserviceaccount.com"
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)
            with open(os.path.join(ws, "scripts", "preflight.sh"), "w", encoding="utf-8") as fh:
                fh.write(FAKE_PREFLIGHT)
            env, _, start = stub_env(
                tmp,
                FAKE_PF_JSON=json.dumps(dict(REPORT, _install_mode=True)),
                FAKE_IMPERSONATE_SA=sa,
            )
            env.pop("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", None)
            res = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "install.sh"), "--preflight-only", "--project", HUB],
                capture_output=True, text=True, env=env, timeout=180, cwd=start,
            )
            self.assertEqual(res.returncode, 2, res.stderr[-3000:])
            found = reports(start)
            self.assertEqual(len(found), 1, res.stderr[-3000:])
            with open(found[0], encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn(f"| 설치 계정 | serviceAccount:{sa} |", text)
        self.assertIn(f'--member="serviceAccount:{sa}"', text)
        self.assertNotIn("user:installer@example.org", text)

    def test_build_model_honours_impersonate_env_and_avoids_double_prefix(self):
        sa = "impersonated-sa@admin-proj.iam.gserviceaccount.com"
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.json")
            with open(pf, "w", encoding="utf-8") as fh:
                json.dump(dict(REPORT, _install_mode=True), fh)
            state = write_state(
                tmp,
                [("ctx", "project", HUB), ("ctx", "account", "base-user@example.org"),
                 ("ctx", "region", "asia-northeast3"), ("pfjson", pf)],
                args=["--project", HUB],
                mode="preflight",
            )
            with mock.patch.dict(os.environ, {"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": sa}):
                model = install_guide.build_model(install_guide.load_state(state), 2, "ko")
                md = install_guide.render_markdown(model, "ko")
        self.assertEqual(model["context"]["account"], f"serviceAccount:{sa}")
        self.assertIn(f"| 설치 계정 | serviceAccount:{sa} |", md)
        self.assertIn(f"serviceAccount:{sa}", md)
        self.assertNotIn("serviceAccount:serviceAccount:", md)
        self.assertNotIn("user:base-user@example.org", md)
        # auth_required remediation never tells user to `gcloud auth login serviceAccount:...`
        with tempfile.TemporaryDirectory() as tmp_auth:
            auth_state = write_state(
                tmp_auth,
                [("ctx", "project", HUB), ("ctx", "account", f"serviceAccount:{sa}"),
                 ("error", "no active gcloud account")],
                args=["--project", HUB],
            )
            auth_model = install_guide.build_model(install_guide.load_state(auth_state), 1, "ko")
        self.assertEqual(auth_model["blockers"][0]["id"], "auth_required")
        self.assertEqual(auth_model["blockers"][0]["actions"], ["gcloud auth login"])


class CrmDisabledClassificationTest(unittest.TestCase):
    """P2-A3-CRM-DISABLED-CLASSIFICATION: CRM SERVICE_DISABLED is classified as api_not_enabled, not project_inaccessible."""

    BLANK_PROJ = "blank-proj-001"
    CRM_DESCRIBE_ERR = (
        "ERROR: (gcloud.projects.describe) PERMISSION_DENIED: Cloud Resource Manager API has not been used in "
        "project blank-proj-001 before or it is disabled. Enable it by visiting "
        "https://console.developers.google.com/apis/api/cloudresourcemanager.googleapis.com/overview?project=blank-proj-001 "
        "then retry. If you enabled this API recently, wait a few minutes for the action to propagate.\n"
        "- '@type': type.googleapis.com/google.rpc.ErrorInfo\n"
        "  domain: googleapis.com\n"
        "  metadata:\n"
        "    consumer: projects/blank-proj-001\n"
        "    service: cloudresourcemanager.googleapis.com\n"
        "  reason: SERVICE_DISABLED\n"
    )
    CRM_GET_IAM_SHORT_ERR = (
        "ERROR: (gcloud.projects.get-iam-policy) PERMISSION_DENIED: Cloud Resource Manager API has not been used in "
        "project blank-proj-001 before or it is disabled."
    )

    def test_classify_crm_disabled_describe_and_get_iam_policy(self):
        for payload in (self.CRM_DESCRIBE_ERR, self.CRM_GET_IAM_SHORT_ERR):
            gid, params = install_guide.classify(payload)
            self.assertEqual(gid, "api_not_enabled", payload)
            self.assertEqual(params.get("apis"), "cloudresourcemanager.googleapis.com")
            self.assertEqual(params.get("project"), self.BLANK_PROJ)

    def test_deploy_projects_describe_crm_disabled_report_recommends_enable_not_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)
            env, _, start = stub_env(
                tmp,
                FAKE_FAIL="projects describe",
                FAKE_ERR=self.CRM_DESCRIBE_ERR,
                CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT="viewer@admin-proj.iam.gserviceaccount.com",
            )
            res = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "deploy.sh"), "--project", self.BLANK_PROJ, "--skip-preflight"],
                capture_output=True, text=True, env=env, timeout=180, cwd=start,
            )
            self.assertNotEqual(res.returncode, 0)
            found = reports(start)
            self.assertEqual(len(found), 1, res.stderr[-3000:])
            with open(found[0], encoding="utf-8") as fh:
                text = fh.read()
        self.assertIn("`api_not_enabled`", text)
        self.assertIn(f"gcloud services enable cloudresourcemanager.googleapis.com --project {self.BLANK_PROJ}", text)
        self.assertIn("| 설치 계정 | serviceAccount:viewer@admin-proj.iam.gserviceaccount.com |", text)
        self.assertNotIn("`project_inaccessible`", text)
        self.assertNotIn("roles/owner", text)

    def test_readiness_viewer_sa_blank_project_crm_disabled_and_genuine_404_distinction(self):
        from tests.unit.governance_fakes import GovernanceFakeGcp
        from tests.unit.support import build_test_app, make_test_config
        from usage_caps_api import auth
        from usage_caps_api.gcp import GcpError
        from usage_caps_api.services import base as svc_base, readiness

        cfg = make_test_config(workspace={"project_id": self.BLANK_PROJ, "projects": []})
        gcp = GovernanceFakeGcp()

        def crm_disabled_handler(method, url, params, body):
            if "cloudresourcemanager.googleapis.com" in url:
                raise GcpError(
                    "denied",
                    status=403,
                    reason="SERVICE_DISABLED",
                    message=(
                        "Cloud Resource Manager API has not been used in project blank-proj-001 before or it is "
                        "disabled. Enable it by visiting "
                        "https://console.developers.google.com/apis/api/cloudresourcemanager.googleapis.com/"
                        "overview?project=blank-proj-001 then retry."
                    ),
                )
            if "services:batchGet" in url:
                return {"services": [
                    {"config": {"name": "serviceusage.googleapis.com"}, "state": "ENABLED"},
                    {"config": {"name": "cloudresourcemanager.googleapis.com"}, "state": "DISABLED"},
                ]}
            raise GcpError("denied", status=403, message="permission denied")

        gcp.rest_handlers.insert(0, (lambda m, u, p, b: True, crm_disabled_handler))
        app, _ = build_test_app(cfg=cfg, gcp=gcp)
        ctx = svc_base.Ctx(
            app, app.config,
            auth.Caller(id="t", name="t", auth_type="job", scopes=frozenset(auth.ALL_SCOPES), rate_key="t"),
        )
        rep = readiness.run_readiness(ctx, categories=["project", "apis", "iam"])
        proj = next(p for p in rep["projects"] if p["project_id"] == self.BLANK_PROJ)
        exists_chk = next(c for c in proj["checks"] if c["id"] == "project.exists")
        self.assertEqual(exists_chk["status"], "fail")
        self.assertEqual(exists_chk["data"]["api_disabled"], "cloudresourcemanager.googleapis.com")
        self.assertIn(
            f"gcloud services enable cloudresourcemanager.googleapis.com --project {self.BLANK_PROJ}",
            exists_chk["remediation"]["commands"],
        )
        # Ingest into install_guide -> api_not_enabled, never project_inaccessible / roles/owner
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.json")
            with open(pf, "w", encoding="utf-8") as fh:
                json.dump(dict(rep, _install_mode=True), fh)
            state = write_state(
                tmp,
                [("ctx", "project", self.BLANK_PROJ), ("ctx", "region", "asia-northeast3"), ("pfjson", pf)],
                args=["--project", self.BLANK_PROJ, "--preflight-only"],
                mode="preflight",
            )
            model = install_guide.build_model(install_guide.load_state(state), 2, "ko")
            md = install_guide.render_markdown(model, "ko")
        self.assertEqual([b["id"] for b in model["blockers"]], ["api_not_enabled"])
        self.assertIn(f"gcloud services enable cloudresourcemanager.googleapis.com --project {self.BLANK_PROJ}", md)
        self.assertNotIn("`project_inaccessible`", md)
        self.assertNotIn("roles/owner", md)

        # Preflight text output also uses api_not_enabled guidance, not project_inaccessible.
        txt = preflight.format_text(rep, "ko", install_mode=True)
        self.assertIn(f"gcloud services enable cloudresourcemanager.googleapis.com --project {self.BLANK_PROJ}", txt)
        self.assertNotIn("roles/owner", txt)

        # Genuine 404 (not SERVICE_DISABLED) still maps to project_inaccessible.
        not_found_chk = check("project.exists", "fail", "프로젝트 존재/접근 확인",
                              "Project ghost-proj does not exist or the caller cannot read it (not_found).")
        self.assertEqual(install_guide.catalog_for_check("project.exists", not_found_chk), "project_inaccessible")

        # Gate-2 P2 regressions:
        # 1) Blank hub (crm_disabled=True) + unauthorized or VPC-SC spoke 403 must NEVER be misclassified as api_not_enabled.
        from usage_caps_api.services import readiness_core, readiness_project
        from usage_caps_api.gcp import GcpError

        class _BlankHubSpoke403Run:
            hub = "blank-hub-01"
            def api_enabled(self, pid, api):
                return False if (pid == self.hub and api == "cloudresourcemanager.googleapis.com") else None
            def fact(self, pid, key):
                return True if (pid == self.hub and key == "crm_disabled") else None
            def set_fact(self, pid, key, val):
                pass
            def ancestry(self, pid):
                return []
            def __init__(self, err):
                self._err = err
            def try_call(self, _m, url, **_kw):
                if "cloudbilling" in str(url):
                    return {"billingEnabled": True, "billingAccountName": "billingAccounts/012345-6789AB-CDEF01"}, None
                return None, self._err

        unauth_err = GcpError("denied", 403, "The caller does not have permission")
        checks_unauth = readiness_project.project_checks(_BlankHubSpoke403Run(unauth_err), "unauth-spoke-01")
        self.assertEqual(checks_unauth[0]["status"], "fail")
        self.assertEqual(install_guide.catalog_for_check("project.exists", checks_unauth[0]), "project_inaccessible")

        vpcsc_err = GcpError("denied", 403, "Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: abc")
        self.assertFalse(readiness_core.crm_disabled(_BlankHubSpoke403Run(vpcsc_err), "unauth-spoke-01", vpcsc_err))
        checks_vpcsc = readiness_project.project_checks(_BlankHubSpoke403Run(vpcsc_err), "unauth-spoke-01")
        self.assertEqual(checks_vpcsc[0]["status"], "fail")
        self.assertNotIn("api_disabled", checks_vpcsc[0].get("data") or {})

        # 2) Sentence-ending period must NOT be captured into extracted project ID!
        dot_msg = (
            "Cloud Resource Manager API has not been used in project blank-proj-001. "
            "Visit https://console.developers.google.com/apis/api/cloudresourcemanager.googleapis.com/overview?project=blank-proj-001."
        )
        dot_err = GcpError("denied", 403, dot_msg, reason="SERVICE_DISABLED")
        self.assertEqual(readiness_core.disabled_service_project(dot_err, "fallback-p"), "blank-proj-001")
        gid, params = install_guide.classify(dot_msg)
        self.assertEqual(gid, "api_not_enabled")
        self.assertEqual(params.get("project"), "blank-proj-001")


class DeployFirstCallBannerTest(unittest.TestCase):
    """P2-A4-BANNER-INVOKER-CURL: deploy.sh First call curl banner adapts to CLOUD_RUN_INVOKER_IAM."""

    def test_first_call_banner_under_invoker_iam_true_and_false(self):
        run_url = "https://gcp-ai-usage-caps-api-111111111111.asia-northeast3.run.app"
        with tempfile.TemporaryDirectory() as tmp:
            ws = copy_tree(tmp)

            # 1) CLOUD_RUN_INVOKER_IAM=true (requireInvokerIam + no allUsers)
            d_true = os.path.join(tmp, "case-true")
            os.makedirs(d_true)
            env_true, _, start_true = stub_env(
                d_true,
                PREFLIGHT_ALLOW_UNAUTHENTICATED="0",
                PREFLIGHT_NO_INVOKER_IAM_CHECK="0",
            )
            res_true = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight"],
                capture_output=True, text=True, env=env_true, timeout=180, cwd=start_true,
            )
            self.assertEqual(res_true.returncode, 0, res_true.stderr[-3000:])
            self.assertIn(
                f'curl -s {run_url}/v1/admin/readiness '
                '-H "X-Serverless-Authorization: Bearer $(gcloud auth print-identity-token)" '
                '-H "Authorization: Bearer $ADMIN"',
                res_true.stdout,
            )
            self.assertIn(f"--audiences={run_url}", res_true.stdout)
            self.assertIn("service accounts", res_true.stdout)

            # 2) CLOUD_RUN_INVOKER_IAM=false (default public edge)
            d_false = os.path.join(tmp, "case-false")
            os.makedirs(d_false)
            env_false, _, start_false = stub_env(d_false)
            res_false = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight"],
                capture_output=True, text=True, env=env_false, timeout=180, cwd=start_false,
            )
            self.assertEqual(res_false.returncode, 0, res_false.stderr[-3000:])
            self.assertIn(
                f'curl -s {run_url}/v1/admin/readiness -H "Authorization: Bearer $ADMIN"',
                res_false.stdout,
            )
            self.assertNotIn("X-Serverless-Authorization", res_false.stdout)

            # 3) CLOUD_RUN_INVOKER_IAM=false (--no-invoker-iam-check)
            d_nic = os.path.join(tmp, "case-nic")
            os.makedirs(d_nic)
            env_nic, _, start_nic = stub_env(d_nic, PREFLIGHT_NO_INVOKER_IAM_CHECK="1")
            res_nic = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight"],
                capture_output=True, text=True, env=env_nic, timeout=180, cwd=start_nic,
            )
            self.assertEqual(res_nic.returncode, 0, res_nic.stderr[-3000:])
            self.assertIn(
                f'curl -s {run_url}/v1/admin/readiness -H "Authorization: Bearer $ADMIN"',
                res_nic.stdout,
            )
            self.assertNotIn("X-Serverless-Authorization", res_nic.stdout)


if __name__ == "__main__":
    unittest.main()
