"""Upgrade / re-run of the installer keeps what the running service already has.

deploy.sh replaces every environment variable of the Cloud Run service and the Enforcer job (--set-env-vars). A re-run
(an upgrade to a newer release) that omits a flag of the first install must not drop managed projects, --mode auto,
spend caps, the time zone or a Shared VPC egress, and --vpc-network none must clear Direct VPC egress (VPC-SC ingress
exceptions) without attaching the auto-created subnet again. Builds on a private pool run in the pool's region.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest

from tests.unit import support  # noqa: F401  (adds src/ to sys.path)
from tests.unit.test_readiness import HUB, ROOT, _stub_env  # noqa: E402

# gcloud stub: like test_readiness.FAKE_GCLOUD, but `run services describe` answers with the service in FAKE_SERVICE.
FAKE_GCLOUD_WITH_SERVICE = r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write("gcloud " + " ".join(args) + "\n")
if args[:3] == ["config", "get-value", "project"]:
    print("hub-proj"); sys.exit(0)
if args[:2] == ["projects", "describe"]:
    print("111111111111"); sys.exit(0)
if args[:2] == ["auth", "list"]:
    print("deployer@example.com"); sys.exit(0)
if args[:3] == ["run", "services", "describe"] and os.environ.get("CLOUDSDK_CORE_DISABLE_PROMPTS") != "1":
    # A real gcloud may prompt "enable run.googleapis.com and retry?" on a fresh project and hang.
    with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
        fh.write("INTERACTIVE_DESCRIBE\n")
if args[:3] == ["run", "services", "describe"] and os.environ.get("FAKE_SERVICE"):
    print(open(os.environ["FAKE_SERVICE"], encoding="utf-8").read()); sys.exit(0)
if "describe" in args or args[:2] == ["projects", "get-iam-policy"]:
    sys.exit(1)
sys.exit(0)
"""


def _service(env: dict) -> dict:
    return {"spec": {"template": {"spec": {"containers": [{
        "image": "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:latest",
        "env": [{"name": k, "value": v} for k, v in env.items()] + [
            {"name": "BOOTSTRAP_ADMIN_KEY", "valueFrom": {"secretKeyRef": {"name": "x", "key": "latest"}}}],
    }]}}}}


class UpgradeRerunTests(unittest.TestCase):
    def _deploy(self, args, service_env=None):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            gcloud = os.path.join(tmp, "bin", "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(FAKE_GCLOUD_WITH_SERVICE)
            os.chmod(gcloud, 0o755)
            if service_env is not None:
                path = os.path.join(tmp, "service.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(_service(service_env), fh)
                env["FAKE_SERVICE"] = path
            res = subprocess.run(["bash", os.path.join(ROOT, "scripts", "deploy.sh"), "--project", HUB, "--dry-run"]
                                 + args, capture_output=True, text=True, env=env, timeout=120, cwd=ROOT)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.stderr = res.stderr
        return res.stdout

    @staticmethod
    def _deploy_line(out):
        return next(line for line in out.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in line)

    def test_rerun_keeps_settings_of_the_running_service(self):
        out = self._deploy([], {
            "SCAN_PROJECTS": "spoke-a,spoke-b", "ENFORCEMENT_MODE": "auto", "WORKSPACE_TIMEZONE": "Asia/Seoul",
            "QUOTA_CONTACT_EMAIL": "ops@example.com", "CAP_SCOPE": "per_project",
            "MODEL_VIOLATION_ACTION": "block_service"})
        line = self._deploy_line(out)
        for pair in ("SCAN_PROJECTS=spoke-a,spoke-b", "ENFORCEMENT_MODE=auto", "WORKSPACE_TIMEZONE=Asia/Seoul",
                     "QUOTA_CONTACT_EMAIL=ops@example.com", "CAP_SCOPE=per_project"):
            self.assertIn(pair, line)
        # The model violation action is never inherited: an upgrade moves to the safe default (notify).
        self.assertNotIn("MODEL_VIOLATION_ACTION=block_service", line)
        self.assertIn("MODEL_VIOLATION_ACTION=notify", line)
        self.assertIn("keeping the settings of the running service", out)
        self.assertIn("--model-violation-action block_service", self.stderr)       # ... and the run says how to keep blocking
        # Managed projects kept: their role grants are re-applied as well.
        self.assertRegex(out, r"add-iam-policy-binding spoke-a .*roles/cloudquotas\.viewer")

    def test_org_roles_already_granted_is_exact(self):
        pairs = ["serviceAccount:e@x.iam.gserviceaccount.com|roles/iam.denyAdmin",
                 "serviceAccount:a@x.iam.gserviceaccount.com|roles/iam.denyReviewer"]
        full = [{"role": p.split("|")[1], "members": [p.split("|")[0]]} for p in pairs]
        cases = ((full, 0), (full[:1], 1), ([full[0], dict(full[1], condition={"expression": "false"})], 1), (None, 1))
        for bindings, want in cases:
            with self.subTest(bindings=bindings), tempfile.TemporaryDirectory() as tmp:
                body = "exit 1" if bindings is None else "echo '%s'" % json.dumps({"bindings": bindings})
                with open(os.path.join(tmp, "gcloud"), "w", encoding="utf-8") as fh:
                    fh.write("#!/bin/sh\n%s\n" % body)
                os.chmod(os.path.join(tmp, "gcloud"), 0o755)
                res = subprocess.run(["bash", "-c", 'source "$0"; org_roles_already_granted 123 "$@"',
                                      os.path.join(ROOT, "scripts", "lib", "common.sh")] + pairs, capture_output=True,
                                     text=True, env=dict(os.environ, PATH=tmp + ":" + os.environ["PATH"]), timeout=60)
                self.assertEqual(res.returncode, want, res.stderr)

    def test_flags_win_over_the_running_service(self):
        out = self._deploy(["--mode", "manual", "--managed-projects", "spoke-c", "--timezone", "UTC"], {
            "SCAN_PROJECTS": "spoke-a", "ENFORCEMENT_MODE": "auto", "WORKSPACE_TIMEZONE": "Asia/Seoul"})
        line = self._deploy_line(out)
        self.assertIn("SCAN_PROJECTS=spoke-c", line)
        self.assertIn("ENFORCEMENT_MODE=manual", line)
        self.assertIn("WORKSPACE_TIMEZONE=UTC", line)
        self.assertNotIn("spoke-a", line)

    def test_managed_projects_none_drops_them(self):
        line = self._deploy_line(self._deploy(["--managed-projects", "none"], {"SCAN_PROJECTS": "spoke-a"}))
        self.assertNotIn("SCAN_PROJECTS=", line)

    def test_vpc_network_none_clears_egress_and_never_reattaches(self):
        out = self._deploy(["--vpc-network", "none"], {
            "VPC_NETWORK": "ai-usage-caps-build", "VPC_SUBNET": "ai-usage-caps-run", "VPC_EGRESS": "all-traffic"})
        line = self._deploy_line(out)
        self.assertIn("--clear-network", line)
        self.assertNotIn("--network=", line)
        self.assertNotIn("VPC_NETWORK=", line)
        self.assertNotIn("subnets create", out)

    def test_rerun_keeps_shared_vpc_egress(self):
        net = "projects/host-proj/global/networks/shared"
        sub = "projects/host-proj/regions/asia-northeast3/subnetworks/run"
        line = self._deploy_line(self._deploy([], {"VPC_NETWORK": net, "VPC_SUBNET": sub, "VPC_EGRESS": "all-traffic"}))
        self.assertIn("--network=%s" % net, line)
        self.assertIn("--subnet=%s" % sub, line)
        self.assertNotIn("--clear-network", line)

    def test_folder_scope_needs_to_be_repeated(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            gcloud = os.path.join(tmp, "bin", "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(FAKE_GCLOUD_WITH_SERVICE)
            path = os.path.join(tmp, "service.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(_service({"SCOPE_TYPE": "folder", "SCOPE_IDS": "123456"}), fh)
            env["FAKE_SERVICE"] = path
            res = subprocess.run(["bash", os.path.join(ROOT, "scripts", "deploy.sh"), "--project", HUB, "--dry-run"],
                                 capture_output=True, text=True, env=env, timeout=120, cwd=ROOT)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("--scope-type folder --scope-ids 123456", res.stderr)

    def test_first_install_is_unchanged(self):
        out = self._deploy([])
        self.assertNotIn("keeping the settings of the running service", out)
        self.assertIn("ENFORCEMENT_MODE=manual", self._deploy_line(out))

    def test_service_env_lookup_never_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, log = _stub_env(tmp)
            gcloud = os.path.join(tmp, "bin", "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(FAKE_GCLOUD_WITH_SERVICE)
            os.chmod(gcloud, 0o755)
            env.pop("CLOUDSDK_CORE_DISABLE_PROMPTS", None)
            cmd = ('source scripts/lib/common.sh; init_defaults; parse_common_args --project %s; finalize_args; '
                   'load_current_service_env' % HUB)
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env, cwd=ROOT, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            with open(log, encoding="utf-8") as fh:
                calls = fh.read()
        self.assertIn("gcloud run services describe", calls)
        self.assertNotIn("INTERACTIVE_DESCRIBE", calls)

    def test_private_pool_build_runs_in_the_pool_region(self):
        pool = "projects/net-proj/locations/asia-northeast1/workerPools/pool-a"
        out = self._deploy(["--worker-pool", pool])
        build = next(line for line in out.splitlines() if "gcloud builds submit" in line)
        self.assertIn("--region=asia-northeast1", build)
        self.assertIn("--worker-pool=%s" % pool, build)

    def test_short_pool_name_builds_in_the_hub_region(self):
        out = self._deploy(["--worker-pool", "pool-a"])
        build = next(line for line in out.splitlines() if "gcloud builds submit" in line)
        self.assertIn("--region=asia-northeast3", build)
        self.assertIn("--worker-pool=projects/hub-proj/locations/asia-northeast3/workerPools/pool-a", build)


if __name__ == "__main__":
    unittest.main()
