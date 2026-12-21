"""Regression tests for v1.7.1 blank-project pilot Lessons Learned (P0-1 through P1-7).

Covers:
  - P0-1: Transient newly-enabled API propagation (SERVICE_DISABLED) retry with backoff across common.sh & deploy.sh,
          dry-run preservation, and bash 3.2 static compatibility.
  - P0-2: Read-only non-blocking org IAM permission probe on --preflight-only and safe resume_commands that never
          blindly force-append --grant-org-roles.
  - P0-3: api_not_enabled classifier prioritizing ErrorInfo.metadata.service / apis/api/<svc>, excluding non-service
          hosts (type.googleapis.com, console.developers.google.com, googleapis.com), and scoping to the failing step.
  - P1-4: Pinning CLOUDSDK_CORE_PROJECT and X-Goog-User-Project to the hub project (--project) across shell scripts,
          preflight.py, tokengcp.py, and gcp.py (overriding stale gcloud default / ADC quota projects).
  - P1-5: Reconciling --preflight-only inner summary & remediation script when blocking_unfixable == 0, and rendering
          Step-0 stopped install reports with future-tense auto_label.
  - P1-6: Artifact Registry image reuse for identical clean git commit SHA (<version>-<short-sha>), --rebuild /
          FORCE_REBUILD=1 override, dirty-tree fallback, downgrade check compatibility, and --help documentation.
  - P1-7: Organization-scoped mail draft & blocker labeling (조직: organizations/<ID> (허브 프로젝트: <HUB>)),
          word-boundary truncation preserving Korean [안내] summaries, and downgrading expected GCS initial-state
          HTTP 404 responses from WARNING to DEBUG.
"""

from __future__ import annotations

import glob
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

_UNIT_DIR = os.path.dirname(os.path.abspath(__file__))
if _UNIT_DIR not in sys.path:
    sys.path.insert(0, _UNIT_DIR)

import support  # noqa: F401, E402  (puts src/ on sys.path, isolates install reports)
import test_install_guide as tig  # noqa: E402
from usage_caps_api import __version__, gcp as gcp_mod, install_guide, preflight
from usage_caps_api.services import readiness_iam
from usage_caps_api.store import GcsBackend, StoreError
from usage_caps_api.tokengcp import StaticTokenGcp

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
HUB = "ge-user-cap-pilot"
ORG = "688016765268"


# ---------------------------------------------------------------------------
# P0-1: Transient SERVICE_DISABLED API propagation retry + bash 3.2 checks
# ---------------------------------------------------------------------------

class P01ApiPropagationRetryTests(unittest.TestCase):
    def _run_bash(self, script: str, env: dict):
        return subprocess.run(
            ["bash", "-c", script],
            capture_output=True,
            text=True,
            env=env,
            cwd=ROOT,
            timeout=60,
            stdin=subprocess.DEVNULL,
        )

    def test_run_retries_transient_service_disabled_and_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            counter = os.path.join(tmp, "count")
            gcloud = os.path.join(bindir, "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env python3\n"
                    "import os, sys\n"
                    "p = os.environ['COUNTER']\n"
                    "n = int(open(p).read()) if os.path.exists(p) else 0\n"
                    "n += 1\n"
                    "open(p, 'w').write(str(n))\n"
                    "if n < 3:\n"
                    "    sys.stderr.write('ERROR: (gcloud.run.services.update) PERMISSION_DENIED: '\n"
                    "                     'Cloud Run Admin API has not been used in project hub before '\n"
                    "                     'or it is disabled (SERVICE_DISABLED). If you enabled this API '\n"
                    "                     'recently, wait a few minutes and retry.\\n')\n"
                    "    sys.exit(1)\n"
                    "print('UPDATED')\n"
                    "sys.exit(0)\n"
                )
            os.chmod(gcloud, 0o755)
            state_dir = os.path.join(tmp, "state")
            os.makedirs(state_dir)
            open(os.path.join(state_dir, "events.tsv"), "w", encoding="utf-8").close()
            env = dict(
                os.environ,
                PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
                COUNTER=counter,
                CAPS_API_PROPAGATION_DELAY="0",
                INSTALL_GUIDE_STATE=state_dir,
            )
            res = self._run_bash(
                'set -euo pipefail; source scripts/lib/common.sh; DRY_RUN=0; '
                'run gcloud run services update svc --project=hub --region=asia-northeast3 --quiet',
                env,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("UPDATED", res.stdout)
            with open(counter, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "3")
            with open(os.path.join(state_dir, "events.tsv"), encoding="utf-8") as fh:
                events = fh.read()
            self.assertIn("auto\t신규 API 활성화 전파 지연: 2회 자동 재시도 후 성공", events)
            self.assertNotIn("\nwarn\t", "\n" + events)

    def test_run_does_not_retry_plain_permission_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            counter = os.path.join(tmp, "count")
            gcloud = os.path.join(bindir, "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env python3\n"
                    "import os, sys\n"
                    "p = os.environ['COUNTER']\n"
                    "n = int(open(p).read()) if os.path.exists(p) else 0\n"
                    "open(p, 'w').write(str(n + 1))\n"
                    "sys.stderr.write('ERROR: PERMISSION_DENIED: caller lacks run.services.update\\n')\n"
                    "sys.exit(1)\n"
                )
            os.chmod(gcloud, 0o755)
            env = dict(
                os.environ,
                PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
                COUNTER=counter,
                CAPS_API_PROPAGATION_DELAY="0",
                INSTALL_GUIDE="0",
            )
            res = self._run_bash(
                'source scripts/lib/common.sh; DRY_RUN=0; '
                'run gcloud run services update svc --project=hub --quiet',
                env,
            )
            self.assertNotEqual(res.returncode, 0)
            with open(counter, encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), "1")
            self.assertIn("run.services.update", res.stderr)

    def test_run_dry_run_untouched(self):
        env = dict(os.environ, INSTALL_GUIDE="0")
        res = self._run_bash(
            'source scripts/lib/common.sh; DRY_RUN=1; '
            'run gcloud run services update svc --project=hub',
            env,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "[dry-run] gcloud run services update svc --project=hub")

    def test_deploy_sh_retries_secrets_run_deploy_and_services_update_on_service_disabled(self):
        fake_gcloud = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
line = " ".join(args)
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write("gcloud " + line + "\n")
if args[:3] == ["config", "get-value", "account"]:
    print("installer@example.org"); sys.exit(0)
if args[:3] == ["config", "get-value", "project"]:
    print("stale-default"); sys.exit(0)
if args[:2] == ["projects", "describe"]:
    if "--format=value(projectNumber)" in args:
        print("970449462476"); sys.exit(0)
    print("organization 688016765268"); sys.exit(0)
if args[:3] == ["iam", "service-accounts", "describe"]:
    sys.exit(0)
if args[:3] == ["run", "services", "describe"] and "--format=value(status.url)" in args:
    print("https://gcp-ai-usage-caps-api-alt-uc.a.run.app"); sys.exit(0)
if args[:3] == ["artifacts", "docker", "images"] and "describe" in args:
    print("sha256:" + "a" * 64); sys.exit(0)
# Fail the first attempt of mutating calls with transient SERVICE_DISABLED propagation error.
state_file = os.environ["RETRY_STATE"]
seen = {}
if os.path.exists(state_file):
    with open(state_file, encoding="utf-8") as fh:
        seen = json.load(fh)
key = None
if args[:2] == ["secrets", "create"]:
    key = "secrets create"
elif args[:2] == ["run", "deploy"]:
    key = "run deploy"
elif args[:3] == ["run", "services", "update"] and "--no-invoker-iam-check" in args:
    key = "run services update invoker"
elif args[:3] == ["run", "services", "update"] and any(a.startswith("--update-env-vars=") for a in args):
    key = "run services update env"
elif args[:3] == ["run", "jobs", "create"]:
    key = "run jobs create"
elif args[:3] == ["pubsub", "topics", "create"]:
    key = "pubsub topics create"
if key:
    seen[key] = seen.get(key, 0) + 1
    with open(state_file, "w", encoding="utf-8") as fh:
        json.dump(seen, fh)
    if seen[key] == 1:
        sys.stderr.write(
            f"ERROR: (gcloud.{key.replace(' ', '.')}) PERMISSION_DENIED: API has not been used in project "
            "ge-user-cap-pilot before or it is disabled (SERVICE_DISABLED). "
            "If you enabled this API recently, wait a few minutes and retry.\n"
        )
        sys.exit(1)
if "describe" in args or args[:2] == ["projects", "get-iam-policy"]:
    sys.exit(1)
sys.exit(0)
"""
        with tempfile.TemporaryDirectory() as tmp:
            ws = tig.copy_tree(tmp)
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            for name, body in (
                ("gcloud", fake_gcloud),
                ("bq", "#!/usr/bin/env bash\nexit 0\n"),
                ("curl", "#!/usr/bin/env bash\nexit 0\n"),
            ):
                p = os.path.join(bindir, name)
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write(body)
                os.chmod(p, 0o755)
            log_path = os.path.join(tmp, "calls.log")
            retry_state = os.path.join(tmp, "retries.json")
            out_dir = os.path.join(tmp, "reports")
            os.makedirs(out_dir)
            env = dict(
                os.environ,
                PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
                FAKE_LOG=log_path,
                RETRY_STATE=retry_state,
                CAPS_API_PROPAGATION_DELAY="0",
                CAPS_API_SKIP_PREFLIGHT="1",
                INSTALL_GUIDE_REPORT_DIR=out_dir,
                INSTALL_GUIDE_TEE="0",
            )
            for k in ("INSTALL_GUIDE_STATE", "INSTALL_GUIDE_OWNER_PID", "INSTALL_GUIDE_TEE_ACTIVE"):
                env.pop(k, None)
            res = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "deploy.sh"), "--project", HUB, "--skip-preflight",
                 "--image", "asia-northeast3-docker.pkg.dev/ge-user-cap-pilot/ai-usage-caps/gcp-ai-usage-caps-api:1.7.1-test"],
                env=env,
                cwd=out_dir,
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            with open(retry_state, encoding="utf-8") as fh:
                counts = json.load(fh)
            for key in (
                "secrets create", "run deploy", "run services update invoker",
                "run services update env", "run jobs create", "pubsub topics create",
            ):
                self.assertEqual(counts.get(key), 2, (key, counts))

    def test_bash32_static_compatibility(self):
        """No bash 4+ syntax constructs in any shipped shell script."""
        forbidden = (
            (re.compile(r"\bdeclare\s+-[a-zA-Z]*[An]"), "declare -A / -n"),
            (re.compile(r"\b(?:mapfile|readarray)\b"), "mapfile / readarray"),
            (re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(\^\^|,,)"), "case modification ${var,,} / ${var^^}"),
            (re.compile(r"(?<!\|)\|\&"), "|& pipe stderr"),
            (re.compile(r"(?<!&)&>(?!&)"), "&> redirect"),
        )
        scripts = sorted(glob.glob(os.path.join(ROOT, "scripts", "*.sh"))
                         + glob.glob(os.path.join(ROOT, "scripts", "lib", "*.sh")))
        self.assertTrue(scripts)
        for path in scripts:
            with open(path, encoding="utf-8") as fh:
                for lineno, line in enumerate(fh, 1):
                    stripped = line.lstrip()
                    if stripped.startswith("#"):
                        continue
                    for rx, label in forbidden:
                        self.assertIsNone(
                            rx.search(line),
                            "%s:%d uses bash 4+ feature (%s): %s" % (os.path.relpath(path, ROOT), lineno, label, line.strip()),
                        )


# ---------------------------------------------------------------------------
# P0-2: Non-blocking org IAM probe + safe resume_commands
# ---------------------------------------------------------------------------

class P02OrgRolesRecommendationTests(unittest.TestCase):
    class _FakeRun:
        def __init__(self, env=None, org=ORG):
            self.on_cloud_run = False
            self.env = env or {}
            self.hub = HUB
            self.ws = {"scope_type": "projects"}
            self._org = org

        def org_of(self, pid):
            return self._org

        def ancestry(self, pid):
            if self._org:
                return [{"type": "project", "id": pid}, {"type": "organization", "id": self._org}]
            return [{"type": "project", "id": pid}]

        def fact(self, pid, key, default=None):
            return default

    def test_probe_only_lacking_org_perms_is_non_blocking_info(self):
        run = self._FakeRun(env={"CAPS_API_PROBE_ORG_ROLES": "1",
                                 "CAPS_API_DEPLOYER_MEMBER": "user:dulee@gcp.altostrat.com"})
        perms = {"resourcemanager.organizations.getIamPolicy", "resourcemanager.organizations.setIamPolicy"}
        with mock.patch.object(readiness_iam, "test_permissions", return_value=(set(), perms)):
            (item,) = readiness_iam.deployer_org_permission_check(run)
        self.assertEqual(item["status"], "info")
        self.assertNotIn("blocking", item)
        self.assertFalse(item["data"]["can_grant_org_roles"])
        self.assertTrue(item["data"]["probe_only"])
        self.assertEqual(item["project"], "organizations/" + ORG)

    def test_probe_only_holding_org_perms_records_capable_true(self):
        run = self._FakeRun(env={"CAPS_API_PROBE_ORG_ROLES": "1",
                                 "CAPS_API_DEPLOYER_MEMBER": "user:orgadmin@example.com"})
        perms = {"resourcemanager.organizations.getIamPolicy", "resourcemanager.organizations.setIamPolicy"}
        with mock.patch.object(readiness_iam, "test_permissions", return_value=(perms, perms)):
            (item,) = readiness_iam.deployer_org_permission_check(run)
        self.assertEqual(item["status"], "info")
        self.assertTrue(item["data"]["can_grant_org_roles"])
        self.assertTrue(item["data"]["probe_only"])

    def test_probe_only_unreadable_org_records_capable_none(self):
        run = self._FakeRun(env={"CAPS_API_PROBE_ORG_ROLES": "1"})
        with mock.patch.object(readiness_iam, "test_permissions",
                               side_effect=gcp_mod.GcpError("denied", status=403, message="denied")):
            (item,) = readiness_iam.deployer_org_permission_check(run)
        self.assertEqual(item["status"], "info")
        self.assertIsNone(item["data"]["can_grant_org_roles"])

    def test_resume_commands_matrix(self):
        def build_from_preflight(check_data, mode="preflight", args=None, exit_code=0):
            with tempfile.TemporaryDirectory() as tmp:
                cross = []
                if check_data is not None:
                    cross.append({
                        "id": "iam.deployer.org_permissions", "category": "iam", "status": "info",
                        "project": "organizations/" + ORG,
                        "title_ko": "설치 실행 계정 조직 권한", "title_en": "Deployer org perms",
                        "detail": "probe", "remediation": {"commands": []}, "auto_fixable": False,
                        "data": check_data,
                    })
                pf = os.path.join(tmp, "pf.json")
                with open(pf, "w", encoding="utf-8") as fh:
                    json.dump({
                        "hub": {"project_id": HUB, "region": "asia-northeast3", "organization_id": ORG},
                        "projects": [{"project_id": HUB, "role": "hub", "checks": []}],
                        "cross_project": cross,
                        "adaptations": {},
                        "_install_mode": True,
                    }, fh)
                state = tig.write_state(
                    tmp,
                    events=[("ctx", "project", HUB), ("pfjson", pf)],
                    args=args or ["--project", HUB],
                    mode=mode,
                )
                return install_guide.build_model(install_guide.load_state(state), exit_code, "ko")

        # (a) Preflight where caller lacks org IAM permissions -> MUST NOT append --grant-org-roles
        m_no = build_from_preflight({"can_grant_org_roles": False, "org_id": ORG, "probe_only": True})
        self.assertNotIn("--grant-org-roles", m_no["resume"]["install"])
        self.assertNotIn("--grant-org-roles", m_no["resume"]["preflight"])

        # (b) Preflight where org permissions could not be verified -> MUST NOT append --grant-org-roles
        m_unk = build_from_preflight({"can_grant_org_roles": None, "org_id": ORG, "probe_only": True})
        self.assertNotIn("--grant-org-roles", m_unk["resume"]["install"])

        # (c) Preflight with no org check at all -> MUST NOT append --grant-org-roles
        m_absent = build_from_preflight(None)
        self.assertNotIn("--grant-org-roles", m_absent["resume"]["install"])

        # (d) Preflight where org permissions WERE verified True -> safe to suggest --grant-org-roles
        m_yes = build_from_preflight({"can_grant_org_roles": True, "org_id": ORG, "probe_only": True})
        self.assertIn("--grant-org-roles", m_yes["resume"]["install"])

        # (e) Preflight with notify_only -> never appends --grant-org-roles even if capable
        m_notify = build_from_preflight(
            {"can_grant_org_roles": True, "org_id": ORG, "probe_only": True},
            args=["--project", HUB, "--enforcement-backend", "notify_only"],
        )
        self.assertNotIn("--grant-org-roles", m_notify["resume"]["install"])

        # (f) User explicitly ran install WITHOUT --grant-org-roles -> MUST NOT force-append it
        m_inst = build_from_preflight(
            {"can_grant_org_roles": True, "org_id": ORG, "probe_only": True},
            mode="install",
            args=["--project", HUB],
            exit_code=0,
        )
        self.assertNotIn("--grant-org-roles", m_inst["resume"]["install"])

        # (g) User ran install WITH --grant-org-roles and succeeded -> keeps --grant-org-roles
        m_inst_with = build_from_preflight(
            {"can_grant_org_roles": True, "org_id": ORG},
            mode="install",
            args=["--project", HUB, "--grant-org-roles"],
            exit_code=0,
        )
        self.assertIn("--grant-org-roles", m_inst_with["resume"]["install"])

    def test_blank_project_crm_disabled_preserves_explicit_grant_org_roles_without_auto_appending(self):
        """When CRM API is disabled on a blank project, hub.organization_id is None and iam.deployer.org_permissions
        is status='skip' (unknown, not confirmed no-org). Explicit --grant-org-roles must be preserved, while runs
        without --grant-org-roles must NOT auto-append it."""
        def run_case(args, check_status="skip", check_data=None, detail="cloudresourcemanager.googleapis.com is disabled"):
            with tempfile.TemporaryDirectory() as tmp:
                pf = os.path.join(tmp, "pf.json")
                with open(pf, "w", encoding="utf-8") as fh:
                    json.dump({
                        "hub": {"project_id": HUB, "region": "asia-northeast3", "organization_id": None},
                        "projects": [{"project_id": HUB, "role": "hub", "checks": []}],
                        "cross_project": [{
                            "id": "iam.deployer.org_permissions",
                            "category": "iam",
                            "status": check_status,
                            "project": HUB,
                            "title_ko": "설치 실행 계정 조직 권한",
                            "title_en": "Deployer organization permissions (--grant-org-roles)",
                            "detail": detail,
                            "remediation": {"commands": []},
                            "auto_fixable": False,
                            "data": check_data or {},
                        }],
                        "adaptations": {},
                        "_install_mode": True,
                    }, fh)
                state = tig.write_state(
                    tmp,
                    events=[("ctx", "project", HUB), ("pfjson", pf)],
                    args=args,
                    mode="preflight",
                )
                return install_guide.build_model(install_guide.load_state(state), 0, "ko")

        # Explicit --grant-org-roles on blank project with CRM disabled -> MUST be preserved
        m_explicit = run_case(["--project", HUB, "--grant-org-roles", "--preflight-only"])
        self.assertIn("--grant-org-roles", m_explicit["resume"]["install"])
        self.assertIn("--grant-org-roles", m_explicit["resume"]["preflight"])

        # Same blank project WITHOUT --grant-org-roles -> MUST NOT auto-append
        m_omitted = run_case(["--project", HUB, "--preflight-only"])
        self.assertNotIn("--grant-org-roles", m_omitted["resume"]["install"])
        self.assertNotIn("--grant-org-roles", m_omitted["resume"]["preflight"])

        # Confirmed no-org project (warn + can_grant_org_roles=False) WITH --grant-org-roles -> stripped
        m_no_org = run_case(
            ["--project", HUB, "--grant-org-roles", "--preflight-only"],
            check_status="warn",
            check_data={"can_grant_org_roles": False},
            detail="--grant-org-roles has no effect: ge-user-cap-pilot has no organization.",
        )
        self.assertNotIn("--grant-org-roles", m_no_org["resume"]["install"])
        self.assertNotIn("--grant-org-roles", m_no_org["resume"]["preflight"])


# ---------------------------------------------------------------------------
# P0-3: api_not_enabled classifier filtering & failing-step scoping
# ---------------------------------------------------------------------------

class P03ApiClassifierTests(unittest.TestCase):
    LIVE_GCLOUD_ERR = (
        "ERROR: (gcloud.run.services.update) PERMISSION_DENIED: Cloud Run Admin API has not been used in "
        "project ge-user-cap-pilot before or it is disabled. Enable it by visiting "
        "https://console.developers.google.com/apis/api/run.googleapis.com/overview?project=ge-user-cap-pilot "
        "then retry. If you enabled this API recently, wait a few minutes for the action to propagate.\n"
        "- '@type': type.googleapis.com/google.rpc.ErrorInfo\n"
        "  domain: googleapis.com\n"
        "  metadata:\n"
        "    activationUrl: https://console.developers.google.com/apis/api/run.googleapis.com/overview?project=ge-user-cap-pilot\n"
        "    consumer: projects/ge-user-cap-pilot\n"
        "    containerInfo: ge-user-cap-pilot\n"
        "    service: run.googleapis.com\n"
        "  reason: SERVICE_DISABLED\n"
    )

    def test_classify_extracts_errorinfo_service_and_filters_non_service_hosts(self):
        gid, params = install_guide.classify(self.LIVE_GCLOUD_ERR)
        self.assertEqual(gid, "api_not_enabled")
        self.assertEqual(params.get("apis"), "run.googleapis.com")
        self.assertNotIn("type.googleapis.com", params.get("apis", ""))
        self.assertNotIn("console.developers.google.com", params.get("apis", ""))

    def test_activation_url_fallback_and_non_service_blacklist(self):
        text = (
            "PERMISSION_DENIED: API is disabled. Enable at "
            "https://console.developers.google.com/apis/api/secretmanager.googleapis.com/overview?project=p "
            "('@type': type.googleapis.com/google.rpc.ErrorInfo, domain: googleapis.com)"
        )
        gid, params = install_guide.classify(text)
        self.assertEqual(gid, "api_not_enabled")
        self.assertEqual(params.get("apis"), "secretmanager.googleapis.com")

    def test_build_model_scopes_to_failing_command_not_earlier_step_apis(self):
        log_lines = [
            "==> 6/9 Container image (asia-northeast3-docker.pkg.dev/ge-user-cap-pilot/ai-usage-caps/svc:1.7.1)",
            "    Submitting build to cloudbuild.googleapis.com ...",
            "    Logs are available at [https://console.cloud.google.com/cloud-build/builds/1234]",
            "==> 7/9 Cloud Run API service & Enforcer Job",
            "    Deploying container to Cloud Run service ...",
        ] + self.LIVE_GCLOUD_ERR.strip().splitlines()
        with tempfile.TemporaryDirectory() as tmp:
            state = tig.write_state(
                tmp,
                events=[
                    ("ctx", "project", HUB),
                    ("step", "6/9 Container image"),
                    ("step", "7/9 Cloud Run API service & Enforcer Job"),
                    ("cmd", "1", "346", "exit 1"),
                ],
                args=["--project", HUB],
                mode="install",
            )
            with open(os.path.join(state, "run.log"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(log_lines) + "\n")
            m = install_guide.build_model(install_guide.load_state(state), 1, "ko")
        self.assertEqual(len(m["blockers"]), 1)
        b = m["blockers"][0]
        self.assertEqual(b["id"], "api_not_enabled")
        actions = "\n".join(b["actions"])
        self.assertIn("gcloud services enable run.googleapis.com --project ge-user-cap-pilot", actions)
        self.assertNotIn("type.googleapis.com", actions)
        self.assertNotIn("cloudbuild.googleapis.com", actions)
        self.assertNotIn("console.developers.google.com", actions)
        self.assertIn("gcloud.run.services.update", b["detail"])

    def test_build_model_preserves_gcloud_error_before_trailing_die_error_line(self):
        """When Step 7/9 prints a gcloud ERROR: block followed by a script die 'error:' line (as in deploy.sh),
        _failing_log_scope must retain the ERROR: block rather than dropping it and falling back to earlier steps."""
        die_msg = (
            "the service is not reachable: allUsers run.invoker was refused and --no-invoker-iam-check failed.\n"
            "  Ask an administrator for an exception to iam.allowedPolicyMemberDomains on ge-user-cap-pilot, "
            "or for run.services.update."
        )
        # Test both plain-text disabled message (no ErrorInfo metadata) and full ErrorInfo payload
        for err_lines in (
            [
                "ERROR: (gcloud.run.services.update) PERMISSION_DENIED: Cloud Run Admin API (run.googleapis.com) "
                "has not been used in project ge-user-cap-pilot before or it is disabled.",
            ],
            self.LIVE_GCLOUD_ERR.strip().splitlines(),
        ):
            log_lines = [
                "==> 6/9 Container image (asia-northeast3-docker.pkg.dev/ge-user-cap-pilot/ai-usage-caps/svc:1.7.1)",
                "    Submitting build to cloudbuild.googleapis.com ...",
                "==> 7/9 Cloud Run API service & Enforcer Job",
                "    Deploying container to Cloud Run service ...",
            ] + err_lines + [
                "error: " + die_msg,
            ]
            with tempfile.TemporaryDirectory() as tmp:
                state = tig.write_state(
                    tmp,
                    events=[
                        ("ctx", "project", HUB),
                        ("step", "6/9 Container image"),
                        ("step", "7/9 Cloud Run API service & Enforcer Job"),
                        ("error", die_msg),
                    ],
                    args=["--project", HUB],
                    mode="install",
                )
                with open(os.path.join(state, "run.log"), "w", encoding="utf-8") as fh:
                    fh.write("\n".join(log_lines) + "\n")
                m = install_guide.build_model(install_guide.load_state(state), 1, "ko")
            self.assertEqual(len(m["blockers"]), 1)
            b = m["blockers"][0]
            self.assertEqual(b["id"], "api_not_enabled")
            actions = "\n".join(b["actions"])
            self.assertIn("gcloud services enable run.googleapis.com --project ge-user-cap-pilot", actions)
            self.assertNotIn("cloudbuild.googleapis.com", actions)
            self.assertNotIn("type.googleapis.com", actions)

    def test_build_model_falls_back_to_last_step_lines_before_full_log_tail(self):
        """If a tool prints an error without an 'ERROR:' prefix before a trailing die 'error:' line, build_model
        must fall back to the current step's lines before full log_tail so Step 6/9 APIs never leak into Step 7/9."""
        log_lines = [
            "==> 6/9 Container image",
            "    Submitting build to cloudbuild.googleapis.com ...",
            "==> 7/9 Cloud Run API service & Enforcer Job",
            "    HTTP 403 SERVICE_DISABLED: run.googleapis.com is disabled on project ge-user-cap-pilot",
            "error: post-deploy step failed",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            state = tig.write_state(
                tmp,
                events=[
                    ("ctx", "project", HUB),
                    ("step", "6/9 Container image"),
                    ("step", "7/9 Cloud Run API service & Enforcer Job"),
                    ("error", "post-deploy step failed"),
                ],
                args=["--project", HUB],
                mode="install",
            )
            with open(os.path.join(state, "run.log"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(log_lines) + "\n")
            m = install_guide.build_model(install_guide.load_state(state), 1, "ko")
        self.assertEqual(len(m["blockers"]), 1)
        b = m["blockers"][0]
        self.assertEqual(b["id"], "api_not_enabled")
        actions = "\n".join(b["actions"])
        self.assertIn("gcloud services enable run.googleapis.com --project ge-user-cap-pilot", actions)
        self.assertNotIn("cloudbuild.googleapis.com", actions)


# ---------------------------------------------------------------------------
# P1-4: Pin CLOUDSDK_CORE_PROJECT & X-Goog-User-Project to hub project
# ---------------------------------------------------------------------------

class P14HubProjectPinningTests(unittest.TestCase):
    def test_shell_finalize_args_pins_cloudsdk_core_project_and_preflight_quota_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            gcloud = os.path.join(bindir, "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho stale-default\n")
            os.chmod(gcloud, 0o755)
            env = dict(
                os.environ,
                PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
                CLOUDSDK_CORE_PROJECT="acme-stale-proj",
                INSTALL_GUIDE="0",
            )
            script = (
                'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                'parse_common_args --project ge-user-cap-pilot; finalize_args; '
                'echo "PINNED=$CLOUDSDK_CORE_PROJECT"; '
                'DRY_RUN=1 preflight_args'
            )
            res = subprocess.run(["bash", "-c", script], env=env, cwd=ROOT, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = res.stdout.splitlines()
            self.assertIn("PINNED=ge-user-cap-pilot", lines)
            q_idx = lines.index("--quota-project")
            self.assertEqual(lines[q_idx + 1], "ge-user-cap-pilot")

    def test_preflight_build_config_and_tokengcp_pin_hub_quota_project(self):
        args = preflight.build_parser().parse_args(["--project", HUB])
        cfg = preflight.build_config(args)
        self.assertEqual(cfg["workspace"]["quota_project_id"], HUB)

        seen_headers = []
        client = StaticTokenGcp("tok", environ={}, gcloud_bin="", default_quota_project=HUB)

        class _Ok(io.BytesIO):
            status = 200
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_open(req, timeout=None):
            seen_headers.append({k.lower(): v for k, v in req.header_items()})
            return _Ok(b'{"accessPolicies": []}')

        with mock.patch.object(client._opener, "open", side_effect=fake_open):  # pylint: disable=protected-access
            client.request("GET", "https://accesscontextmanager.googleapis.com/v1/accessPolicies", quota_project="")
            client.request("GET", "https://aiplatform.googleapis.com/v1beta1/publishers/google/models", quota_project="")
        client.close()
        self.assertEqual(len(seen_headers), 2)
        for hdrs in seen_headers:
            self.assertEqual(hdrs.get("x-goog-user-project"), HUB)

    def test_gcp_auth_headers_overrides_stale_adc_quota_project(self):
        class _FakeCreds:
            valid = True

            def with_quota_project(self, qp):
                return self

            def apply(self, headers):
                headers["Authorization"] = "Bearer adc-tok"
                headers["x-goog-user-project"] = "acme-stale-proj"

        client = gcp_mod.Gcp(max_workers=2, default_quota_project=HUB)
        client._base = _FakeCreds()  # pylint: disable=protected-access
        hdrs = client.auth_headers(HUB)
        self.assertEqual(hdrs.get("X-Goog-User-Project"), HUB)
        self.assertNotIn("x-goog-user-project", hdrs)
        # Clearing quota_project ("") must strip stale ADC quota project completely.
        cleared = client.auth_headers("")
        self.assertFalse(any(k.lower() == "x-goog-user-project" for k in cleared), cleared)

    def test_preflight_main_sets_cloudsdk_core_project_during_run(self):
        observed = {}

        def fake_run(ctx, categories=None):
            observed["core_project"] = os.environ.get("CLOUDSDK_CORE_PROJECT")
            observed["probe_org"] = os.environ.get("CAPS_API_PROBE_ORG_ROLES")
            return {
                "hub": {"project_id": HUB, "region": "asia-northeast3"},
                "projects": [{"project_id": HUB, "role": "hub", "checks": []}],
                "cross_project": [],
                "summary": {"pass": 0, "warn": 0, "fail": 0, "skip": 0, "info": 0,
                            "blocking": 0, "blocking_unfixable": 0},
                "overall": "ready",
                "adaptations": {},
                "remediation_script": "# Nothing to fix.\n",
            }

        with mock.patch.dict(os.environ, {"CLOUDSDK_CORE_PROJECT": "acme-stale-proj"}, clear=False), \
                mock.patch.object(preflight, "make_gcp", return_value=(object(), "fake")), \
                mock.patch.object(preflight, "run_readiness", side_effect=fake_run), \
                mock.patch.object(preflight, "installer_account", return_value=""), \
                redirect_stdout(io.StringIO()):
            rc = preflight.main(["--project", HUB, "--install-mode"])
            restored = os.environ.get("CLOUDSDK_CORE_PROJECT")
        self.assertEqual(rc, 0)
        self.assertEqual(observed["core_project"], HUB)
        self.assertEqual(observed["probe_org"], "1")
        self.assertEqual(restored, "acme-stale-proj")


# ---------------------------------------------------------------------------
# P1-5: Reconcile --preflight-only inner summary & Step-0 future-tense label
# ---------------------------------------------------------------------------

class P15SummaryAndTenseTests(unittest.TestCase):
    def test_preflight_install_mode_zero_unfixable_aligns_summary_and_filters_remediation(self):
        auto_checks = [
            tig.check("api.svc%d.enabled" % i, "fail", "svc%d API 활성화" % i, "disabled",
                      commands=["gcloud services enable svc%d.googleapis.com --project=%s" % (i, HUB)],
                      auto_fixable=True)
            for i in range(10)
        ]
        warn_check = tig.check(
            "quotas.contact_email", "warn", "쿼터 증설 요청 연락처", "empty",
            commands=["# set --quota-contact-email"], auto_fixable=False,
        )
        rep = {
            "hub": {"project_id": HUB, "region": "asia-northeast3", "managed_project_count": 0,
                    "audit_dataset": "ge_analytics", "dataset_mode": "central"},
            "projects": [{"project_id": HUB, "role": "hub", "checks": auto_checks + [warn_check]}],
            "cross_project": [],
            "summary": {"pass": 12, "warn": 1, "fail": 10, "skip": 0, "info": 0,
                        "blocking": 10, "blocking_unfixable": 0},
            "overall": "blocked",
            "adaptations": {"drs": True},
            "remediation_script": "gcloud services enable svc0.googleapis.com\n",
        }
        ko_text = preflight.format_text(rep, "ko", install_mode=True)
        self.assertIn("종합 결과: 설치 가능 (설치 시 자동 조치 예정 10건)", ko_text)
        self.assertNotIn("종합 결과: 차단됨 - 조치 필요", ko_text)
        self.assertNotIn("gcloud services enable svc0.googleapis.com", ko_text)
        self.assertIn("# set --quota-contact-email", ko_text)

        en_text = preflight.format_text(rep, "en", install_mode=True)
        self.assertIn("READY TO INSTALL (10 item(s) will be handled automatically on install)", en_text)
        self.assertNotIn("BLOCKED - action required", en_text)
        self.assertNotIn("gcloud services enable svc0.googleapis.com", en_text)

    def test_step0_stop_uses_future_tense_auto_label_ko_and_en(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.json")
            with open(pf, "w", encoding="utf-8") as fh:
                json.dump({
                    "hub": {"project_id": HUB, "region": "asia-northeast3"},
                    "projects": [{"project_id": HUB, "role": "hub", "checks": [
                        tig.check("api.run.enabled", "fail", "run API 활성화", "disabled", auto_fixable=True),
                    ]}],
                    "cross_project": [
                        tig.check("iam.deployer.org_permissions", "fail", "설치 실행 계정 조직 권한", "lacks org perms",
                                  auto_fixable=False, data={"org_id": ORG, "can_grant_org_roles": False}),
                    ],
                    "adaptations": {"drs": True},
                    "_install_mode": True,
                }, fh)
            # Step 0 stop: mode="install", exit_code=1, NO step 1/9 (changes=False) -> progress.created == "none"
            state = tig.write_state(
                tmp,
                events=[
                    ("ctx", "project", HUB),
                    ("step", "0. Environment readiness preflight"),
                    ("stopped", "blockers"),
                    ("pfjson", pf),
                ],
                args=["--project", HUB, "--grant-org-roles"],
                mode="install",
            )
            st = install_guide.load_state(state)
            m_ko = install_guide.build_model(st, 1, "ko")
            md_ko = install_guide.render_markdown(m_ko, "ko")
            box_ko = install_guide.render_box(m_ko, "/tmp/r.md", "ko")
            self.assertEqual(m_ko["progress"]["created"], "none")
            self.assertIn("설치 시 자동으로 처리할 것", md_ko)
            self.assertIn("설치 시 자동으로 처리할 것", box_ko)
            self.assertNotIn("자동으로 처리한 것", md_ko)
            self.assertNotIn("자동으로 처리한 것", box_ko)
            self.assertNotIn("자동으로 조치", md_ko)

            m_en = install_guide.build_model(st, 1, "en")
            md_en = install_guide.render_markdown(m_en, "en")
            box_en = install_guide.render_box(m_en, "/tmp/r.md", "en")
            self.assertIn("Will be handled automatically on install", md_en)
            self.assertIn("Will be handled automatically on install", box_en)
            self.assertNotIn("Handled automatically", md_en)
            self.assertNotIn("Handled automatically", box_en)


# ---------------------------------------------------------------------------
# P1-6: Artifact Registry image reuse on clean git commit SHA & --rebuild
# ---------------------------------------------------------------------------

class P16ImageReuseTests(unittest.TestCase):
    FAKE_GCLOUD = r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
line = " ".join(args)
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write("gcloud " + line + "\n")
if args[:3] == ["config", "get-value", "account"]:
    print("installer@example.org"); sys.exit(0)
if args[:2] == ["projects", "describe"]:
    print("970449462476"); sys.exit(0)
if args[:3] == ["iam", "service-accounts", "describe"]:
    sys.exit(0)
if args[:4] == ["artifacts", "docker", "images", "describe"]:
    expected = os.environ.get("EXISTING_IMAGE_TAG", "")
    if expected and expected in line:
        print("sha256:" + "b" * 64)
        sys.exit(0)
    sys.exit(1)
if "describe" in args or args[:2] == ["projects", "get-iam-policy"]:
    sys.exit(1)
sys.exit(0)
"""

    def _make_git_ws(self, tmp):
        ws = tig.copy_tree(tmp)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@e",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@e")
        subprocess.run(["git", "init", "-q"], cwd=ws, env=env, check=True)
        subprocess.run(["git", "add", "."], cwd=ws, env=env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=ws, env=env, check=True)
        sha = subprocess.run(["git", "rev-parse", "--short=7", "HEAD"], cwd=ws,
                             capture_output=True, text=True, check=True).stdout.strip()
        return ws, sha

    def _run_deploy(self, tmp, ws, extra_args=(), extra_env=None):
        bindir = os.path.join(tmp, "bin")
        os.makedirs(bindir, exist_ok=True)
        for name, body in (
            ("gcloud", self.FAKE_GCLOUD),
            ("bq", "#!/usr/bin/env bash\nexit 0\n"),
            ("curl", "#!/usr/bin/env bash\nexit 0\n"),
        ):
            p = os.path.join(bindir, name)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.chmod(p, 0o755)
        log_path = os.path.join(tmp, "calls.log")
        open(log_path, "w", encoding="utf-8").close()
        out_dir = os.path.join(tmp, "out")
        os.makedirs(out_dir, exist_ok=True)
        env = dict(
            os.environ,
            PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
            FAKE_LOG=log_path,
            CAPS_API_SKIP_PREFLIGHT="1",
            INSTALL_GUIDE_REPORT_DIR=out_dir,
            INSTALL_GUIDE_TEE="0",
        )
        for k in ("INSTALL_GUIDE_STATE", "INSTALL_GUIDE_OWNER_PID", "INSTALL_GUIDE_TEE_ACTIVE", "FORCE_REBUILD"):
            env.pop(k, None)
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(
            ["bash", os.path.join(ws, "scripts", "deploy.sh"), "--project", HUB, "--skip-preflight"] + list(extra_args),
            env=env,
            cwd=out_dir,
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
        )
        with open(log_path, encoding="utf-8") as fh:
            calls = fh.read()
        return res, calls

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_clean_commit_reuses_existing_image_and_rebuild_forces_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws, sha = self._make_git_ws(tmp)
            expected_tag = ":%s-%s" % (__version__, sha)
            # 1) Clean repo + existing image in AR -> reuses without gcloud builds submit
            res, calls = self._run_deploy(tmp, ws, extra_env={"EXISTING_IMAGE_TAG": expected_tag})
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertNotIn("builds submit", calls)
            self.assertIn("reusing existing Artifact Registry image", res.stdout)
            self.assertIn(expected_tag, calls)

            # 2) --rebuild forces a fresh build
            res2, calls2 = self._run_deploy(tmp, ws, extra_args=["--rebuild"],
                                            extra_env={"EXISTING_IMAGE_TAG": expected_tag})
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            self.assertIn("builds submit", calls2)

            # 3) FORCE_REBUILD=1 forces a fresh build
            res3, calls3 = self._run_deploy(tmp, ws, extra_env={"EXISTING_IMAGE_TAG": expected_tag,
                                                                "FORCE_REBUILD": "1"})
            self.assertEqual(res3.returncode, 0, res3.stderr + res3.stdout)
            self.assertIn("builds submit", calls3)

            # 4) Dirty checkout falls back to timestamp build and never reuses SHA tag
            with open(os.path.join(ws, "Dockerfile"), "a", encoding="utf-8") as fh:
                fh.write("\n# local modification\n")
            res4, calls4 = self._run_deploy(tmp, ws, extra_env={"EXISTING_IMAGE_TAG": expected_tag})
            self.assertEqual(res4.returncode, 0, res4.stderr + res4.stdout)
            self.assertIn("builds submit", calls4)
            self.assertNotIn(expected_tag, res4.stdout)

    def test_downgrade_check_understands_sha_tagged_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            gcloud = os.path.join(bindir, "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/bin/sh\n"
                    'case "$*" in\n'
                    '  *"run services list"*) echo "asia-northeast3" ;;\n'
                    '  *"run services describe"*) echo "asia-northeast3-docker.pkg.dev/h/r/s:1.9.0-1d54f57" ;;\n'
                    'esac\nexit 0\n'
                )
            os.chmod(gcloud, 0o755)
            env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""), INSTALL_GUIDE="0")
            res = subprocess.run(
                ["bash", "-c",
                 'source scripts/lib/common.sh; HUB=h; SERVICE_NAME=s; REGION=asia-northeast3; DRY_RUN=0; '
                 'check_existing_deployment "1.7.1"'],
                env=env, cwd=ROOT, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("DOWNGRADE", res.stderr)
            self.assertIn("v1.9.0", res.stderr)

    def test_rebuild_documented_in_help(self):
        for script in ("install.sh", "deploy.sh", "prepare.sh"):
            res = subprocess.run(
                ["bash", os.path.join(ROOT, "scripts", script), "--help"],
                capture_output=True, text=True, timeout=30,
                env=dict(os.environ, INSTALL_GUIDE="0"),
            )
            self.assertEqual(res.returncode, 0, (script, res.stderr))
            self.assertIn("--rebuild", res.stdout, script)


# ---------------------------------------------------------------------------
# P1-7: Mail org labeling, clean truncation, and GCS 404 WARNING downgrade
# ---------------------------------------------------------------------------

class P17ReportPolishAndGcs404Tests(unittest.TestCase):
    def test_org_target_mail_draft_and_markdown_use_org_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = tig.write_state(
                tmp,
                events=[
                    ("ctx", "project", HUB),
                    ("ctx", "region", "asia-northeast3"),
                    ("ctx", "account", "dulee@gcp.altostrat.com"),
                    ("block", "caller_missing_org_roles", "lacks org perms",
                     "project=organizations/" + ORG, "org_id=" + ORG),
                    ("stopped", "blockers"),
                ],
                args=["--project", HUB, "--grant-org-roles"],
                mode="install",
            )
            st = install_guide.load_state(state)
            m_ko = install_guide.build_model(st, 1, "ko")
            md_ko = install_guide.render_markdown(m_ko, "ko")
            self.assertEqual(len(m_ko["mails"]), 1)
            subj_ko = m_ko["mails"][0]["subject"]
            body_ko = m_ko["mails"][0]["body"]
            self.assertIn("조직: organizations/%s (허브 프로젝트: %s)" % (ORG, HUB), subj_ko)
            self.assertIn("조직: organizations/%s (허브 프로젝트: %s)" % (ORG, HUB), body_ko)
            self.assertNotIn("프로젝트: organizations/", subj_ko)
            self.assertNotIn("프로젝트 organizations/", body_ko)
            self.assertIn("- **조직**: organizations/%s (허브 프로젝트: %s)" % (ORG, HUB), md_ko)

            m_en = install_guide.build_model(st, 1, "en")
            subj_en = m_en["mails"][0]["subject"]
            body_en = m_en["mails"][0]["body"]
            self.assertIn("organization: organizations/%s (hub project: %s)" % (ORG, HUB), subj_en)
            self.assertIn("organization organizations/%s (hub project: %s)" % (ORG, HUB), body_en)
            self.assertNotIn("project: organizations/", subj_en)

    def test_truncation_avoids_mid_word_chopping_and_preserves_korean_guide(self):
        vpcsc_msg = (
            "Could not read Access Context Manager perimeters of organization 688016765268 "
            "(roles/accesscontextmanager.policyReader on the organization): "
            "accesscontextmanager.googleapis.com is disabled on the project used for the request (enable it first)."
        )
        # Previously chopped at 240 chars ("enable it firs"); now preserved completely.
        trimmed = install_guide._trim_detail(vpcsc_msg)  # pylint: disable=protected-access
        self.assertEqual(trimmed, vpcsc_msg)
        self.assertNotIn("enable it firs", trimmed.replace("enable it first", ""))

        # Over-limit detail with Korean [안내] preserves the full Korean guidance and ends English prefix on a word boundary.
        long_with_ko = (
            "The installer identity lacks billing.accounts.setIamPolicy on billing account 012345-6789AB-CDEF01: "
            + ("additional verbose diagnostic context explaining prerequisites and role details " * 6)
            + "[안내] 설치 계정에 결제 계정 IAM 변경 권한이 없습니다. 결제 관리자에게 요청하세요."
        )
        res_ko = install_guide._trim_detail(long_with_ko, limit=260)  # pylint: disable=protected-access
        self.assertIn("[안내] 설치 계정에 결제 계정 IAM 변경 권한이 없습니다. 결제 관리자에게 요청하세요.", res_ko)
        self.assertLessEqual(len(res_ko), 260)
        self.assertIn("…", res_ko)

        # Over-limit pure-English string truncates on word boundary with '…' (no mid-word chop).
        long_en = " ".join(["word%02d" % i for i in range(120)])
        res_en = install_guide._trim_detail(long_en, limit=200)  # pylint: disable=protected-access
        self.assertTrue(res_en.endswith("…"))
        self.assertLessEqual(len(res_en), 200)
        last_word = res_en[:-1].split()[-1]
        self.assertRegex(last_word, r"^word\d{2}$")

    def test_gcs_missing_initial_state_objects_downgrade_404_from_warning_to_debug(self):
        class _Resp:
            def __init__(self, status, body):
                self.status_code = status
                self.content = json.dumps(body).encode("utf-8")
                self.headers = {}

            def json(self):
                return json.loads(self.content.decode("utf-8"))

        class _FakeSession:
            def __init__(self, bucket_status=200):
                self.bucket_status = bucket_status

            def request(self, method, url, **kwargs):
                if "/o/" in url:
                    return _Resp(404, {"error": {"code": 404, "status": "NOT_FOUND", "message": "No such object"}})
                return _Resp(self.bucket_status, {"name": "state-bkt"} if self.bucket_status == 200 else {
                    "error": {"code": 404, "status": "NOT_FOUND", "message": "Not Found"}
                })

        client = gcp_mod.Gcp(max_workers=2, default_quota_project=HUB)
        client.auth_headers = lambda qp: {"Authorization": "Bearer tok"}
        client._session = lambda: _FakeSession(bucket_status=200)  # pylint: disable=protected-access
        backend = GcsBackend(client, "state-bkt", "gcp-ai-usage-caps-api", lambda: HUB)

        # Missing initial state objects must NOT emit WARNING logs.
        with self.assertNoLogs("usage_caps_api.gcp", level="WARNING"):
            for doc_name in ("policy", "user_caps", "api_keys", "audit_local"):
                self.assertEqual(backend.load(doc_name), ({}, 0))
                self.assertEqual(backend.generation(doc_name), 0)

        # Verify expected 404 is still logged at DEBUG.
        with self.assertLogs("usage_caps_api.gcp", level="DEBUG") as cm:
            self.assertEqual(backend.load("policy"), ({}, 0))
        self.assertTrue(any("upstream not_found (expected)" in rec for rec in cm.output), cm.output)

        # Missing bucket itself MUST still log WARNING and raise StoreError.
        client._session = lambda: _FakeSession(bucket_status=404)  # pylint: disable=protected-access
        missing_bkt_backend = GcsBackend(client, "missing-bkt", "gcp-ai-usage-caps-api", lambda: HUB)
        with self.assertLogs("usage_caps_api.gcp", level="WARNING") as cm:
            with self.assertRaises(StoreError):
                missing_bkt_backend.load("policy")
        self.assertTrue(any("upstream error" in rec and "status=404" in rec for rec in cm.output), cm.output)


if __name__ == "__main__":
    unittest.main()
