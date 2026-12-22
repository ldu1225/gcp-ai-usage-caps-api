"""1.9.0 readiness: the report says what an operator would otherwise find out by an incident."""

from __future__ import annotations

import types
import unittest

from tests.unit.sa_caps_support import ALICE, APP, Env
from usage_caps_api.services import protection, readiness

JOB = "projects/test-ai-project/locations/us-central1/jobs/enf"


class ServiceAccountChecks(unittest.TestCase):
    def checks(self, *, backend="iam_deny", **kwargs) -> dict:
        env = Env(**kwargs)
        self.addCleanup(env.close)
        self.env = env
        run = types.SimpleNamespace(ctx=env.ctx(), enforcement_backend=backend, on_cloud_run=True)
        return {c["id"]: c for c in readiness.service_account_checks(run)}

    def test_upgraded_install(self):
        found = self.checks(policy={"cost_cap": 1})
        self.assertEqual({k: v["status"] for k, v in found.items()},
                         {"enforcement.batch_prediction": "warn", "enforcement.service_account_caps": "pass"})
        self.assertIn("block_batch_prediction", found["enforcement.batch_prediction"]["detail"])

    def test_new_install_and_inherit(self):
        found = self.checks(caps_cfg={"block_batch_prediction": True, "service_account_caps": "inherit"})
        self.assertEqual(found["enforcement.batch_prediction"]["status"], "info", "not checked by a run yet")
        self.assertEqual(found["enforcement.service_account_caps"]["status"], "warn")
        self.env.put_policy(block_batch_prediction=False)
        self.env.put_policy(block_batch_prediction=True, confirm_service_account_impact=True)
        run = types.SimpleNamespace(ctx=self.env.ctx(), enforcement_backend="iam_deny", on_cloud_run=True)
        found = {c["id"]: c for c in readiness.service_account_checks(run)}
        self.assertEqual(found["enforcement.batch_prediction"]["status"], "pass")

    def test_old_job_and_subjects_off(self):
        found = self.checks(subjects=False, caps_cfg={"enforcement_job": JOB})
        self.assertEqual(found["enforcement.enforcer_version"]["status"], "warn")
        self.assertEqual(found["enforcement.service_account_caps"]["status"], "info")
        self.assertIn("project hard cap stops every service account", found["enforcement.service_account_caps"]["detail"])

    def test_the_preflight_of_an_installation_says_nothing(self):
        env = Env()
        self.addCleanup(env.close)
        run = types.SimpleNamespace(ctx=env.ctx(), enforcement_backend="iam_deny", on_cloud_run=False)
        self.assertEqual(readiness.service_account_checks(run), [])

    def test_rules_that_wait_for_a_confirmation_are_listed(self):
        env = Env()
        self.addCleanup(env.close)
        env.store.mutate("user_caps", lambda d: d.update(rules={APP: {
            "type": "limit", "request_cap": 1, "settled": True, "confirmation_pending": True}}))
        run = types.SimpleNamespace(ctx=env.ctx(), enforcement_backend="iam_deny", on_cloud_run=True)
        found = {c["id"]: c for c in readiness.service_account_checks(run)}
        self.assertEqual(found["enforcement.unconfirmed_service_account_rules"]["data"], {"service_accounts": [APP]})

    def test_never_blocking_and_silent_without_iam(self):
        self.assertEqual(self.checks(backend="notify_only"), {})
        for item in self.checks().values():
            self.assertNotEqual(item["status"], "fail")
        self.assertTrue(protection.enforcer_status(self.env.ctx())["ready"])
        self.assertNotIn(ALICE, str(self.checks()))


if __name__ == "__main__":
    unittest.main()
