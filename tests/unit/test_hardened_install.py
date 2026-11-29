"""Hardened enterprise installs: dataset location in the preflight, CMEK (--kms-key) planning and script wiring."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from unittest import mock

from tests.unit import support  # noqa: F401  (adds src/ to sys.path)
from tests.unit.test_readiness import HUB, ROOT, FakeCloud, _stub_env, make_ctx, one  # noqa: E402
from usage_caps_api import preflight  # noqa: E402
from usage_caps_api.services import readiness  # noqa: E402

AUTO_KEY = "projects/hub-proj/locations/asia-northeast3/keyRings/ai-usage-caps/cryptoKeys/ai-usage-caps-cmek"
CMEK_POLICY = {"spec": {"rules": [{"values": {"deniedValues": [
    "storage.googleapis.com", "bigquery.googleapis.com", "secretmanager.googleapis.com",
    "artifactregistry.googleapis.com", "run.googleapis.com", "pubsub.googleapis.com"]}}]}}


class _Env(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        os.environ.pop("K_SERVICE", None)
        os.environ.pop("CLOUD_RUN_JOB", None)

    def tearDown(self):
        self._env.stop()


class DatasetLocationPreflightTests(_Env):
    def test_planned_dataset_location_is_checked_against_resource_locations(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "gcp.resourceLocations")] = {
            "spec": {"rules": [{"values": {"allowedValues": ["in:asia-northeast3-locations"]}}]}}
        cloud.projects[HUB]["datasets"] = {}
        ok = readiness.run_readiness(make_ctx(cloud))
        self.assertEqual(one(ok, "orgpolicy.gcp.resourceLocations", HUB)["status"], "pass")
        bad = readiness.run_readiness(make_ctx(cloud, hub={"dataset_location": "US"}))
        c = one(bad, "orgpolicy.gcp.resourceLocations", HUB)
        self.assertEqual(c["status"], "fail")
        self.assertIn("BigQuery audit dataset location 'us'", c["detail"])
        self.assertIn("--dataset-location", c["detail"])

    def test_missing_dataset_message_uses_dataset_location(self):
        cloud = FakeCloud()
        cloud.projects[HUB]["datasets"] = {}
        report = readiness.run_readiness(make_ctx(cloud, hub={"region": "us-central1", "dataset_location": "US"}))
        c = one(report, "bq.dataset.exists", HUB)
        self.assertEqual(c["status"], "warn")
        self.assertIn("creates it in us", c["detail"])
        self.assertIn("--location=us ", c["remediation"]["commands"][0])

    def test_cli_accepts_dataset_location_and_kms_key(self):
        args = preflight.build_parser().parse_args([
            "--project", HUB, "--dataset-location", "US", "--kms-key", "auto"])
        self.assertEqual(args.dataset_location, "US")
        self.assertEqual(args.kms_key, "auto")


class QuietAdcProbeTests(unittest.TestCase):
    def test_auto_mode_falls_back_without_logging_a_credential_error(self):
        import logging

        from usage_caps_api import gcp as gcp_mod

        def boom(self, quota_project):
            logging.getLogger("usage_caps_api.gcp").error("credential refresh failed: RefreshError")
            raise gcp_mod.GcpError("credentials", message="RefreshError")

        with mock.patch.object(gcp_mod.Gcp, "auth_headers", boom), \
                self.assertNoLogs("usage_caps_api.gcp", level="ERROR"):
            client, label = preflight.make_gcp("auto", "hub-proj")
        self.assertEqual(label, "token")
        self.assertEqual(logging.getLogger("usage_caps_api.gcp").level, logging.NOTSET)


class CmekPreflightTests(_Env):
    def test_cmek_required_without_key_fails_with_kms_key_hint(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "gcp.restrictNonCmekServices")] = CMEK_POLICY
        report = readiness.run_readiness(make_ctx(cloud))
        c = one(report, "orgpolicy.gcp.restrictNonCmekServices", HUB)
        self.assertEqual(c["status"], "fail")
        self.assertIn("--kms-key auto", c["detail"])
        self.assertEqual(report["overall"], "blocked")

    def test_cmek_required_with_auto_key_is_handled_by_the_installer(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "gcp.restrictNonCmekServices")] = CMEK_POLICY
        report = readiness.run_readiness(make_ctx(cloud, hub={"kms_key": "auto"}))
        c = one(report, "orgpolicy.gcp.restrictNonCmekServices", HUB)
        self.assertEqual(c["status"], "warn")
        self.assertIn(AUTO_KEY, c["detail"])
        self.assertIn("Cloud Scheduler", c["detail"])
        self.assertNotEqual(report["overall"], "blocked")

    def test_cloudscheduler_in_the_cmek_policy_is_reported(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "gcp.restrictNonCmekServices")] = {
            "spec": {"rules": [{"values": {"deniedValues": ["cloudscheduler.googleapis.com"]}}]}}
        c = one(readiness.run_readiness(make_ctx(cloud)), "orgpolicy.gcp.restrictNonCmekServices", HUB)
        self.assertEqual(c["status"], "fail")
        self.assertEqual(c["data"]["services"], ["cloudscheduler.googleapis.com"])



class CmekScriptTests(unittest.TestCase):
    def _run(self, script, args, env):
        return subprocess.run(["bash", os.path.join(ROOT, "scripts", script)] + args, capture_output=True, text=True,
                              env=env, timeout=120, cwd=ROOT)

    def test_prepare_dry_run_creates_cmek_dataset(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            res = self._run("prepare.sh", ["--project", HUB, "--kms-key", "auto", "--dry-run"], env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("--default_kms_key=%s" % AUTO_KEY, res.stdout)
            self.assertIn("CMEK: Cloud KMS key(s)", res.stdout)
            self.assertIn("gcloud scheduler cmek-config update --location=asia-northeast3 --kms-key-name=%s" % AUTO_KEY,
                          res.stdout)

    def test_prepare_dry_run_multi_region_dataset_gets_its_own_auto_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            res = self._run("prepare.sh", ["--project", HUB, "--region", "us-central1", "--dataset-location", "US",
                                           "--kms-key", "auto", "--dry-run"], env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("--default_kms_key=projects/hub-proj/locations/us/keyRings/ai-usage-caps/cryptoKeys/"
                          "ai-usage-caps-cmek", res.stdout)
            self.assertIn("--location=US", res.stdout)

    def test_deploy_dry_run_wires_cmek_into_every_resource(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            res = self._run("deploy.sh", ["--project", HUB, "--kms-key", "auto", "--dry-run"], env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = res.stdout
            self.assertIn("--default-encryption-key=%s" % AUTO_KEY, out)        # GCS buckets
            self.assertIn("--kms-key=%s" % AUTO_KEY, out)                       # Artifact Registry
            self.assertIn("--topic-encryption-key=%s" % AUTO_KEY, out)          # Pub/Sub
            self.assertEqual(out.count("--key=%s" % AUTO_KEY), 2, out)          # Cloud Run service + job
            self.assertIn("BIGQUERY_KMS_KEY=%s" % AUTO_KEY, out)                # query result encryption

    def test_deploy_without_kms_key_has_no_cmek_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            res = self._run("deploy.sh", ["--project", HUB, "--dry-run"], env)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            for flag in ("--default-encryption-key", "--topic-encryption-key", "--key=", "BIGQUERY_KMS_KEY"):
                self.assertNotIn(flag, res.stdout)

    def test_invalid_kms_key_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            res = self._run("deploy.sh", ["--project", HUB, "--kms-key", "my-key", "--dry-run"], env)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("--kms-key must be", res.stderr)
            res = self._run("deploy.sh", ["--project", HUB, "--dataset-kms-key", AUTO_KEY, "--dry-run"], env)
            self.assertNotEqual(res.returncode, 0)

    def test_preflight_receives_dataset_location_and_kms_key(self):
        cmd = ('source scripts/lib/common.sh; init_defaults; parse_common_args --project %s --dataset-location US '
               '--kms-key auto; finalize_args; preflight_args' % HUB)
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            res = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env, cwd=ROOT, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.split("\n")
        self.assertEqual(lines[lines.index("--dataset-location") + 1], "US")
        self.assertEqual(lines[lines.index("--kms-key") + 1], "auto")

    def _build_check(self, extra, docker=False):
        cmd = ('source scripts/lib/common.sh; init_defaults; parse_common_args --project %s %s; finalize_args; '
               'check_build_path && echo BUILD_OK' % (HUB, extra))
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            bin_dir = env["PATH"].split(os.pathsep)[0]
            if docker:
                path = os.path.join(bin_dir, "docker")
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write("#!/bin/sh\nexit 0\n")
                os.chmod(path, 0o755)
            # Hide any real docker binary: keep only the stub dir and system dirs without docker.
            env["PATH"] = os.pathsep.join([bin_dir, "/usr/bin", "/bin"])
            env["PREFLIGHT_DOCKER_BUILD"] = "1"
            return subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env, cwd=ROOT, timeout=60)

    def test_worker_pool_policy_without_docker_fails_early_with_choices(self):
        if os.path.exists("/usr/bin/docker") or os.path.exists("/bin/docker"):
            self.skipTest("docker installed in a system directory")
        res = self._build_check("")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("cloudbuild.allowedWorkerPools", res.stderr)
        self.assertIn("Nothing was created", res.stderr)
        self.assertIn("gcloud builds worker-pools create caps-pool --region=asia-northeast3 --project=hub-proj",
                      res.stderr)
        self.assertIn("--image", res.stderr)

    def test_worker_pool_image_or_docker_pass_the_build_check(self):
        for extra, docker in (("--worker-pool projects/hub-proj/locations/asia-northeast3/workerPools/p", False),
                              ("--image asia-northeast3-docker.pkg.dev/p/r/i:1", False), ("", True)):
            res = self._build_check(extra, docker=docker)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("BUILD_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
