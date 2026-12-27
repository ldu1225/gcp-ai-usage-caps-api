"""Regression tests for QA WS1 fixes (WS1-01, WS1-02, WS1-03, WS1-05, WS1-06, WS1-07, WS1-18)."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stdout
from unittest import mock

import support  # noqa: F401
from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import build_test_app, make_test_config
from usage_caps_api import __version__, auth, enforce_job, install_guide, preflight
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import base as svc_base, caps, readiness
from usage_caps_api.tokengcp import StaticTokenGcp

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
HUB = "hub-proj"
SPOKE = "spoke-proj"
ORG = "123456789012"


def _ctx(app):
    return svc_base.Ctx(app, app.config, auth.Caller(id="t", name="t", auth_type="job",
                                                     scopes=frozenset(auth.ALL_SCOPES), rate_key="t"))


class WS101CrmDisabledAndAncestryFallbackTests(unittest.TestCase):
    def test_tokengcp_preserves_service_disabled_instead_of_bogus_429_quota_exceeded(self):
        client = StaticTokenGcp(token="fake-token")
        s403 = json.dumps({
            "error": {
                "code": 403,
                "status": "PERMISSION_DENIED",
                "message": "Cloud Resource Manager API has not been used in project hub-proj before or it is disabled.",
                "details": [{"reason": "SERVICE_DISABLED", "metadata": {"consumer": "projects/hub-proj"}}],
            }
        }).encode("utf-8")
        s429 = json.dumps({
            "error": {
                "code": 429,
                "status": "RESOURCE_EXHAUSTED",
                "message": "Quota exceeded for quota metric 'Read requests' and limit 'Read requests per minute' "
                           "of service 'cloudresourcemanager.googleapis.com' for consumer 'project_number:999'.",
            }
        }).encode("utf-8")
        calls = []

        def fake_open(req, timeout=30):
            calls.append(req.headers.get("X-goog-user-project"))
            if len(calls) == 1:
                raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, io.BytesIO(s403))
            raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, io.BytesIO(s429))

        with mock.patch.object(client._opener, "open", side_effect=fake_open):  # pylint: disable=protected-access
            with self.assertRaises(GcpError) as ctx:
                client.request("POST", "https://cloudresourcemanager.googleapis.com/v1/projects/hub-proj:getIamPolicy",
                               quota_project="hub-proj", json_body={})
        self.assertEqual(ctx.exception.status, 403)
        self.assertIn("has not been used", ctx.exception.message)
        self.assertNotIn("Quota exceeded", ctx.exception.message)
        self.assertEqual(calls, ["hub-proj", None])
        client.close()

    def test_ancestry_falls_back_to_crm_v3_parent_and_crm_disabled_skips_cleanly(self):
        cfg = make_test_config(workspace={"project_id": HUB, "projects": [SPOKE]})
        gcp = GovernanceFakeGcp()

        def handler(method, url, params, body):
            if "services:batchGet" in url:
                return {"services": [
                    {"config": {"name": "serviceusage.googleapis.com"}, "state": "ENABLED"},
                    {"config": {"name": "cloudresourcemanager.googleapis.com"}, "state": "DISABLED"},
                ]}
            if "/v3/projects/" in url:
                return {"name": "projects/123456", "state": "ACTIVE", "parent": "folders/777"}
            if "/v3/folders/777" in url:
                return {"name": "folders/777", "parent": "organizations/" + ORG}
            if ":getAncestry" in url or ":getIamPolicy" in url or ":testIamPermissions" in url:
                raise GcpError("unavailable", status=429,
                               message="Quota exceeded for quota metric 'Read' of service 'cloudresourcemanager.googleapis.com'")
            raise GcpError("not_found", status=404, message="not found")

        gcp.rest_handlers.insert(0, (lambda m, u, p, b: True, handler))
        app, _ = build_test_app(cfg=cfg, gcp=gcp)
        with mock.patch.dict(os.environ, {"CAPS_API_GRANT_ORG_ROLES": "1"}):
            rep = readiness.run_readiness(_ctx(app), categories=["project", "apis", "iam"])
        hub = next(p for p in rep["projects"] if p["project_id"] == HUB)
        # Ancestry resolved via CRM v3 folder walk even though CRM v1 :getAncestry failed!
        self.assertEqual(hub["organization_id"], ORG)
        anc = next(c for c in hub["checks"] if c["id"] == "project.ancestry")
        self.assertEqual(anc["status"], "pass")
        # IAM checks report accurate CRM-disabled skip instead of misleading Quota exceeded text.
        for cid in ("iam.deployer.permissions", "iam.runtime.permissions", "iam.enforcer.permissions"):
            c = next(x for x in hub["checks"] if x["id"] == cid)
            self.assertEqual(c["status"], "skip", c)
            self.assertIn("cloudresourcemanager.googleapis.com", c["detail"])
            self.assertNotIn("Quota exceeded", c["detail"])
            self.assertTrue(c["auto_fixable"])


class WS102WS103WS105WS106InstallGuideTests(unittest.TestCase):
    def _write_json(self, tmp, name, doc):
        p = os.path.join(tmp, name)
        with open(p, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return p

    def test_preflight_only_future_tense_auto_fixable_warnings_and_console_tag(self):
        rep = {
            "hub": {"project_id": HUB, "region": "asia-northeast3", "project_number": "111"},
            "projects": [{"project_id": HUB, "role": "hub", "checks": [
                {"id": "api.run.enabled", "category": "apis", "status": "fail", "blocking": True,
                 "title_ko": "run API 활성화", "title_en": "run enabled", "detail": "disabled",
                 "remediation": {"commands": []}, "auto_fixable": True},
                {"id": "api.cloudbuild.enabled", "category": "apis", "status": "warn",
                 "title_ko": "cloudbuild API 활성화", "title_en": "cloudbuild enabled", "detail": "disabled",
                 "remediation": {"commands": []}, "auto_fixable": True},
                {"id": "bq.dataset.exists", "category": "bigquery", "status": "warn",
                 "title_ko": "감사 로그 BigQuery 데이터세트", "title_en": "Audit dataset", "detail": "missing",
                 "remediation": {"commands": []}, "auto_fixable": True},
                {"id": "quotas.api", "category": "quotas", "status": "warn",
                 "title_ko": "Cloud Quotas API 접근", "title_en": "Cloud Quotas API", "detail": "denied",
                 "remediation": {"commands": []}, "auto_fixable": True},
            ]}],
            "cross_project": [
                {"id": "iam.deployer.org_permissions", "category": "iam", "status": "info", "project": "organizations/123",
                 "title_ko": "설치 실행 계정 조직 권한", "title_en": "Deployer organization permissions",
                 "detail": "can grant org roles", "remediation": {"commands": []}, "auto_fixable": False,
                 "data": {"org_id": "123", "can_grant_org_roles": True, "probe_only": True}},
            ],
            "summary": {"pass": 0, "warn": 3, "fail": 1, "skip": 0, "info": 0, "blocking": 1, "blocking_unfixable": 0},
            "overall": "ready_with_warnings",
            "adaptations": {"drs": True},
            "remediation_script": "#!/bin/bash\n",
        }
        # Console text uses [자동 처리 예정] instead of [차단]/[주의] for auto_fixable checks.
        txt = preflight.format_text(rep, "ko", install_mode=True)
        self.assertIn("[자동 처리 예정] run API 활성화", txt)
        self.assertIn("[자동 처리 예정] cloudbuild API 활성화", txt)
        self.assertEqual(preflight.exit_code(rep, strict=True, install_mode=True), 0)

        with tempfile.TemporaryDirectory() as tmp:
            pf = self._write_json(tmp, "pf.json", dict(rep, _install_mode=True))
            state = os.path.join(tmp, "state")
            os.makedirs(state)
            with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
                for row in (
                    ("meta", "product", "caps"), ("meta", "entry", "install"), ("meta", "mode", "preflight"),
                    ("meta", "root", "/tmp/caps"), ("ctx", "project", HUB), ("ctx", "managed_projects", SPOKE),
                    ("arg", "--project"), ("arg", HUB), ("arg", "--managed-projects"), ("arg", SPOKE),
                    ("pfjson", pf),
                ):
                    fh.write("\t".join(row) + "\n")
            m = install_guide.build_model(install_guide.load_state(state), 0)
            md = install_guide.render_markdown(m, "ko")
            box = install_guide.render_box(m, "/tmp/report.md", "ko")
        # All 4 auto_fixable checks + 1 adaptation went to `auto`, 0 warnings!
        self.assertEqual(m["warnings"], [])
        self.assertEqual(len(m["auto"]), 5)
        self.assertIn("자동 처리 예정", md)
        self.assertNotIn("자동으로 처리한 것", md)
        self.assertIn("설치 시 자동 처리 예정", md)
        self.assertIn("자동 처리 예정 (5)", box)
        # WS1-03: pinned release ref + --grant-org-roles
        ref = "v" + __version__
        self.assertIn("CAPS_API_REF=%s" % ref, m["resume"]["install"])
        self.assertIn("/raw/%s/scripts/install.sh" % ref, m["resume"]["install"])
        self.assertIn("--grant-org-roles", m["resume"]["install"])
        self.assertNotIn("/raw/main/", m["resume"]["install"])
        self.assertNotIn("/raw/main/", m["resume"]["preflight"])

    def test_post_install_refresh_replaces_stale_preflight_warnings_and_teardown_has_managed_projects(self):
        pre = {
            "hub": {"project_id": HUB, "region": "asia-northeast3"},
            "projects": [{"project_id": HUB, "role": "hub", "checks": [
                {"id": "api.run.enabled", "category": "apis", "status": "fail", "blocking": True,
                 "title_ko": "run API 활성화", "title_en": "run", "detail": "disabled",
                 "remediation": {"commands": []}, "auto_fixable": True},
                {"id": "logging.sink.bigquery", "category": "logging", "status": "warn",
                 "title_ko": "AI 로그 BigQuery 싱크", "title_en": "sink", "detail": "no sink yet",
                 "remediation": {"commands": []}, "auto_fixable": False},
            ]}],
            "cross_project": [
                {"id": "iam.deployer.org_permissions", "category": "iam", "status": "warn", "project": HUB,
                 "title_ko": "설치 실행 계정 조직 권한", "title_en": "org", "detail": "--grant-org-roles has no effect",
                 "remediation": {"commands": []}, "auto_fixable": False},
            ],
            "adaptations": {"drs": True},
        }
        post = {
            "hub": {"project_id": HUB, "region": "asia-northeast3"},
            "projects": [{"project_id": HUB, "role": "hub", "checks": [
                {"id": "api.run.enabled", "category": "apis", "status": "pass",
                 "title_ko": "run API 활성화", "title_en": "run", "detail": "enabled",
                 "remediation": {"commands": []}, "auto_fixable": False},
                {"id": "quotas.contact_email", "category": "quotas", "status": "warn",
                 "title_ko": "쿼터 증설 요청 연락처", "title_en": "contact", "detail": "empty",
                 "remediation": {"commands": []}, "auto_fixable": False},
            ]}],
            "cross_project": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            pre_p = self._write_json(tmp, "pre.json", dict(pre, _install_mode=True))
            post_p = self._write_json(tmp, "post.json", post)
            state = os.path.join(tmp, "state")
            os.makedirs(state)
            with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
                for row in (
                    ("meta", "product", "caps"), ("meta", "entry", "install"), ("meta", "mode", "install"),
                    ("meta", "ref", "v1.6.1"), ("meta", "root", "/tmp/caps"),
                    ("ctx", "project", HUB), ("ctx", "managed_projects", SPOKE),
                    ("arg", "--project"), ("arg", HUB), ("arg", "--managed-projects"), ("arg", SPOKE),
                    ("pfjson", pre_p), ("pfjson_post", post_p),
                ):
                    fh.write("\t".join(row) + "\n")
            m = install_guide.build_model(install_guide.load_state(state), 0)
        # Stale pre-install warnings (sink, --grant-org-roles) are gone; only real post-install warning remains.
        self.assertEqual(len(m["warnings"]), 1, m["warnings"])
        self.assertIn("쿼터 증설 요청 연락처", m["warnings"][0])
        self.assertTrue(any("run API 활성화" in a for a in m["auto"]), m["auto"])
        # WS1-06: teardown includes cd ~/gcp-ai-usage-caps-api and --managed-projects
        self.assertEqual(
            m["progress"]["teardown"],
            "cd ~/gcp-ai-usage-caps-api && scripts/teardown.sh --project %s --managed-projects %s" % (HUB, SPOKE),
        )


class WS107SpokeVertexEnableFailureWarningTests(unittest.TestCase):
    def test_prepare_warns_in_report_when_spoke_aiplatform_enable_fails(self):
        fake_gcloud = r"""#!/usr/bin/env python3
import sys
args = sys.argv[1:]
if args[:3] == ["config", "get-value", "account"]:
    print("installer@example.org"); sys.exit(0)
if args[:2] == ["services", "list"]:
    print("serviceusage.googleapis.com\ncloudresourcemanager.googleapis.com\niam.googleapis.com\nlogging.googleapis.com\nbigquery.googleapis.com\norgpolicy.googleapis.com\ncloudquotas.googleapis.com\nmonitoring.googleapis.com")
    sys.exit(0)
if args[:2] == ["services", "enable"] and "aiplatform.googleapis.com" in args and "--project=spoke-fail" in args:
    sys.stderr.write("ERROR: PERMISSION_DENIED on spoke-fail\n")
    sys.exit(1)
if args[:3] == ["auth", "print-access-token"]:
    print("fake-token"); sys.exit(0)
sys.exit(0)
"""
        fake_bq = "#!/usr/bin/env bash\nexit 0\n"
        fake_curl = "#!/usr/bin/env bash\nprintf '200'\nexit 0\n"
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir)
            for name, body in (("gcloud", fake_gcloud), ("bq", fake_bq), ("curl", fake_curl)):
                p = os.path.join(bin_dir, name)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(body)
                os.chmod(p, 0o755)
            pf = os.path.join(tmp, "pf.env")
            with open(pf, "w", encoding="utf-8") as fh:
                fh.write("PREFLIGHT_OVERALL=ready\nPREFLIGHT_VERTEX_LOGGING_ENABLED=%s\n"
                         "PREFLIGHT_VERTEX_LOGGING_NA=spoke-fail\n" % HUB)
            out_dir = os.path.join(tmp, "reports")
            os.makedirs(out_dir)
            env = dict(os.environ, PATH=bin_dir + os.pathsep + os.environ.get("PATH", ""),
                       CAPS_API_PREFLIGHT_ENV=pf, INSTALL_GUIDE_REPORT_DIR=out_dir, INSTALL_GUIDE_TEE="0")
            for k in ("INSTALL_GUIDE_STATE", "INSTALL_GUIDE_OWNER_PID", "INSTALL_GUIDE_TEE_ACTIVE"):
                env.pop(k, None)
            res = subprocess.run(
                ["bash", os.path.join(ROOT, "scripts", "prepare.sh"),
                 "--project", HUB, "--managed-projects", "spoke-fail", "--report-format", "json"],
                env=env, capture_output=True, text=True, check=False, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            files = [f for f in os.listdir(out_dir) if f.endswith(".json")]
            self.assertEqual(len(files), 1, files)
            with open(os.path.join(out_dir, files[0]), encoding="utf-8") as fh:
                rep = json.load(fh)
        self.assertTrue(
            any("spoke-fail" in w and "gcloud services enable aiplatform.googleapis.com --project=spoke-fail" in w
                for w in rep["warnings"]),
            rep["warnings"],
        )


class WS118EnforcerLeaseDeduplicationTests(unittest.TestCase):
    def test_trigger_enforcer_job_coalesces_when_lease_is_held(self):
        job_ref = "projects/%s/locations/asia-northeast3/jobs/gcp-ai-usage-caps-api-enforcer" % HUB
        cfg = make_test_config(caps={"enforcement_job": job_ref, "enforcement_mode": "auto"})
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        ctx = _ctx(app)
        # Active execution holds the lease.
        self.assertTrue(enforce_job.acquire_lease(app.store, "exec-active"))
        gcp.rest_calls.clear()
        res = caps._trigger_enforcer_job(ctx)  # pylint: disable=protected-access
        self.assertTrue(res["coalesced"])
        self.assertEqual(res["execution"], "exec-active")
        # Cloud Run Jobs :run was NOT called!
        self.assertFalse([c for c in gcp.rest_calls if ":run" in c[1]])
        # Holder was asked to run one more cycle.
        self.assertTrue(app.store.load(enforce_job.RERUN_DOC)[0]["pending"])

    def test_coalesced_noop_rerun_does_not_duplicate_caps_enforce_audit_log(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        real_cycle = caps.enforce_cycle
        calls = {"n": 0}

        def spy_cycle(ctx, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                # Simulate a concurrent trigger (scheduler / usage event / API) arriving mid-cycle.
                self.assertIsNotNone(enforce_job.request_rerun_if_held(app.store))
            return real_cycle(ctx, **kw)

        buf = io.StringIO()
        with mock.patch.object(caps, "enforce_cycle", side_effect=spy_cycle), redirect_stdout(buf):
            code = enforce_job.main(["--trigger", "scheduler"], app=app, environ={"CLOUD_RUN_EXECUTION": "exec-1"})
        self.assertEqual(code, 0)
        summary = json.loads(buf.getvalue().strip().splitlines()[-1])
        self.assertEqual(summary["cycles"], 2)
        audit_doc, _ = app.store.load("audit_local")
        enforce_entries = [e for e in (audit_doc.get("entries") or []) if e.get("action") == "caps.enforce"]
        # Cycle 1 wrote one audit entry; cycle 2 (coalesced no-op) did NOT write a duplicate!
        self.assertEqual(len(enforce_entries), 1, enforce_entries)


if __name__ == "__main__":
    unittest.main()
