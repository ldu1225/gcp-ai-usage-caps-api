"""1.9.0 installer and Terraform: a new installation blocks batch prediction, an upgrade changes nothing, and a re-run
keeps `service_account_caps` and `block_batch_prediction` of the running service."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from tests.unit import support  # noqa: F401  (adds src/ to sys.path)
from tests.unit.test_install_upgrade_rerun import FAKE_GCLOUD_WITH_SERVICE, _service
from tests.unit.test_readiness import HUB, ROOT, _stub_env
from usage_caps_api import config

FAKE_GCLOUD = FAKE_GCLOUD_WITH_SERVICE.replace('''if "describe" in args or''', '''if args[:3] == ["storage", "buckets", "describe"] \
and os.environ.get("FAKE_BUCKET") and args[3].endswith("-state"):
    print(os.environ["FAKE_BUCKET"]); sys.exit(0)
if "describe" in args or''')


class DeployTests(unittest.TestCase):
    def deploy(self, *, service=None, bucket=None, env_extra=None, code=0):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            env.update(env_extra or {}, INSTALL_GUIDE_REPORT_DIR=tmp)
            gcloud = os.path.join(tmp, "bin", "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(FAKE_GCLOUD)
            os.chmod(gcloud, 0o755)
            if service is not None:
                env["FAKE_SERVICE"] = os.path.join(tmp, "service.json")
                with open(env["FAKE_SERVICE"], "w", encoding="utf-8") as fh:
                    json.dump(_service(service), fh)
            if bucket is not None:
                env["FAKE_BUCKET"] = json.dumps(bucket)
            res = subprocess.run(["bash", os.path.join(ROOT, "scripts", "deploy.sh"), "--project", HUB, "--dry-run"],
                                 capture_output=True, text=True, env=env, timeout=120, cwd=ROOT)
        self.assertEqual(res.returncode, code, res.stderr + res.stdout)
        if code:
            return res.stderr
        lines = [line for line in res.stdout.splitlines()
                 if "gcloud run deploy gcp-ai-usage-caps-api" in line or re.search(r"gcloud run jobs (create|update)", line)]
        self.assertEqual(len(lines), 2, "the service and the Enforcer Job")
        return res.stdout, lines

    def both(self, lines, pair, present=True):
        for line in lines:
            (self.assertIn if present else self.assertNotIn)(pair, line)

    def test_new_installation_blocks_batch_and_remembers_it(self):
        out, lines = self.deploy()
        self.both(lines, "BLOCK_BATCH_PREDICTION=true")
        self.assertIn("--update-labels=caps-block-batch-prediction=on", out)
        self.both(lines, "SERVICE_ACCOUNT_CAPS=", present=False)    # the application default is explicit_only

    def test_upgrade_from_1_8_2_changes_nothing(self):
        out, lines = self.deploy(service={"ENFORCEMENT_MODE": "auto", "SERVICE_ACCOUNT_SUBJECTS": "true"},
                                 bucket={"name": "b", "labels": {"team": "x"}})
        self.both(lines, "BLOCK_BATCH_PREDICTION", present=False)
        self.both(lines, "SERVICE_ACCOUNT_CAPS", present=False)
        self.assertNotIn("update-labels", out)

    def test_upgrade_whose_service_cannot_be_read(self):
        out, lines = self.deploy(bucket={"name": "b"})
        self.both(lines, "BLOCK_BATCH_PREDICTION", present=False)
        self.assertNotIn("update-labels", out)

    def test_upgrade_whose_bucket_cannot_be_read_is_not_taken_for_a_new_installation(self):
        out, lines = self.deploy(service={"ENFORCEMENT_MODE": "auto"})
        self.both(lines, "BLOCK_BATCH_PREDICTION", present=False)
        self.assertNotIn("update-labels", out)

    def test_interrupted_first_install_and_unreadable_service_keep_the_decision(self):
        _out, lines = self.deploy(bucket={"name": "b", "labels": {"caps-block-batch-prediction": "on"}})
        self.both(lines, "BLOCK_BATCH_PREDICTION=true")

    def test_rerun_keeps_the_running_values(self):
        _out, lines = self.deploy(service={"SERVICE_ACCOUNT_CAPS": "inherit", "BLOCK_BATCH_PREDICTION": "false"},
                                  bucket={"name": "b", "labels": {"caps-block-batch-prediction": "on"}})
        self.both(lines, "SERVICE_ACCOUNT_CAPS=inherit")
        self.both(lines, "BLOCK_BATCH_PREDICTION=false")

    def test_explicit_values_win_and_bad_values_stop_before_any_change(self):
        _out, lines = self.deploy(service={"BLOCK_BATCH_PREDICTION": "true"}, env_extra={"BLOCK_BATCH_PREDICTION": "0"},
                                  bucket={"name": "b"})
        self.both(lines, "BLOCK_BATCH_PREDICTION=false")
        self.assertIn("SERVICE_ACCOUNT_CAPS must be", self.deploy(env_extra={"SERVICE_ACCOUNT_CAPS": "all"}, code=1))
        self.assertIn("BLOCK_BATCH_PREDICTION must be",
                      self.deploy(env_extra={"BLOCK_BATCH_PREDICTION": "maybe"}, code=1))

    def test_a_broken_value_of_the_running_service_is_dropped(self):
        _out, lines = self.deploy(service={"SERVICE_ACCOUNT_CAPS": "x y", "BLOCK_BATCH_PREDICTION": "?"},
                                  bucket={"name": "b"})
        self.both(lines, "SERVICE_ACCOUNT_CAPS", present=False)
        self.both(lines, "BLOCK_BATCH_PREDICTION", present=False)


class ConfigTests(unittest.TestCase):
    def load(self, **env):
        return config.load_config(environ=dict({"PROJECT_ID": HUB}, **env))["caps"]

    def test_defaults_and_env(self):
        caps = self.load()
        self.assertEqual((caps.get("service_account_caps"), bool(caps.get("block_batch_prediction"))),
                         ("explicit_only", False))
        caps = self.load(SERVICE_ACCOUNT_CAPS="inherit", BLOCK_BATCH_PREDICTION="true")
        self.assertEqual((caps["service_account_caps"], caps["block_batch_prediction"]), ("inherit", True))


class TerraformTests(unittest.TestCase):
    def read(self, name):
        with open(os.path.join(ROOT, "terraform", name), encoding="utf-8") as fh:
            return fh.read()

    def test_the_new_installation_label_is_never_added_later(self):
        main = self.read("main.tf")
        bucket = main[main.index('resource "google_storage_bucket" "state"'):]
        bucket = bucket[:bucket.index("\n}\n")]
        self.assertIn('labels                      = { "caps-block-batch-prediction" = "on" }', bucket)
        self.assertIn('ignore_changes = [labels["caps-block-batch-prediction"]]', bucket)
        self.assertRegex(main, r"BLOCK_BATCH_PREDICTION\s+= local\.block_batch_prediction")
        self.assertRegex(main, r"SERVICE_ACCOUNT_CAPS\s+= var\.service_account_caps")
        self.assertRegex(self.read("variables.tf"), r'variable "block_batch_prediction" \{\s+type\s+= bool\s+default\s+= null')

    def test_ignore_changes_on_a_map_key_works_as_assumed(self):
        """The rule the design rests on, with the real binary and no cloud: an existing map without the key stays
        without it, a new one gets it."""
        terraform = shutil.which("terraform") or os.path.expanduser("~/.local/bin/terraform")
        if not os.path.exists(terraform):
            self.skipTest("terraform is not installed")
        old = 'resource "terraform_data" "old" { input = { "team" = "x" } }\n'
        new = re.sub(r"\{ input = .*", '''{
  input = { "team" = "x", "k" = "on" }
  lifecycle {
    ignore_changes = [input["k"]]
  }
}
''', old)
        new += new.replace('"old"', '"new"') + '\n'.join(
            'output "%s" { value = lookup(terraform_data.%s.output, "k", "off") }' % (n, n) for n in ("old", "new"))
        with tempfile.TemporaryDirectory() as tmp:
            def tf(*args):
                res = subprocess.run([terraform, *args], cwd=tmp, capture_output=True, text=True, timeout=120, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)
                return res.stdout
            for body in (old, new):
                with open(os.path.join(tmp, "main.tf"), "w", encoding="utf-8") as fh:
                    fh.write(body)
                tf("init", "-input=false")
                tf("apply", "-auto-approve", "-input=false")
            values = {k: v["value"] for k, v in json.loads(tf("output", "-json")).items()}
        self.assertEqual(values, {"old": "off", "new": "on"})


if __name__ == "__main__":
    unittest.main()
