"""1.9.0: the rollback check finds everything that would hurt after going back to 1.8.x, and never guesses."""

from __future__ import annotations

import copy
import unittest

from tests.unit.sa_caps_support import ALICE, APP, CONFIRM, HUB, ORG, PLATFORM, Env, uri
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import caps, enforcers, groups, protection, rollback, spend_caps

AGENTS = "principalSet://agents.global.org-%s.system.id.goog/attribute.platformContainer/aiplatform/projects/" % ORG
NUMBER = "123456789012"     # of HUB


class RollbackCheckTests(unittest.TestCase):
    def make(self, **kwargs) -> Env:
        env = Env(**kwargs)
        self.addCleanup(env.close)
        return env

    def check(self, env: Env) -> tuple[bool, dict]:
        docs, iam, writes = copy.deepcopy(env.store._docs) if hasattr(env.store, "_docs") else None, \
            copy.deepcopy(env.gcp.deny_policies), env.gcp.writes
        out = rollback.rollback_check(env.ctx())
        self.assertEqual((env.gcp.deny_policies, env.gcp.writes), (iam, writes), "read-only")
        if docs is not None:
            self.assertEqual(env.store._docs, docs)
        for item in out["items"]:
            self.assertEqual(item["action"] is None, item["status"] == "ok" or item["id"] == "rules_that_stop_blocking")
        return out["safe"], {i["id"]: i["status"] for i in out["items"]}

    def test_an_untouched_upgrade_is_safe(self):
        env = self.make(mode="manual")
        env.use(ALICE, requests=1)
        env.enforce()
        safe, items = self.check(env)
        self.assertTrue(safe, items)

    def test_each_point_and_the_way_back_to_safe(self):
        env = self.make(attachment="org")
        env.use(ALICE, requests=5)
        env.put_cap(ALICE, type="limit", request_cap=2)
        env.enforce()
        env.put_policy(block_batch_prediction=True, **CONFIRM)
        env.put_cap(APP, type="block", **CONFIRM)
        env.protect(APP)
        spend_caps.put_project_cap(env.ctx({"amount": 1, "action": "hard_cap", "service_accounts": "exempt"},
                                           project_id=HUB))
        safe, items = self.check(env)
        self.assertFalse(safe)
        self.assertEqual({k: v for k, v in items.items() if k != "rules_that_stop_blocking"}, {
            "batch_permission": "unsafe", "deleted_account_entries": "ok", "protected_account_records": "unsafe",
            "default_caps_on_service_accounts": "unsafe", "project_caps_with_exempt": "unsafe"})
        env.put_policy(block_batch_prediction=False)
        caps.delete_user_cap(env.ctx(email=APP))
        env.put_policy(enforcement_mode="manual")
        spend_caps.put_project_cap(env.ctx(dict({"amount": 1, "action": "hard_cap", "service_accounts": "block"},
                                                **CONFIRM), project_id=HUB))
        safe, items = self.check(env)
        self.assertTrue(safe, items)

    def test_what_cannot_be_read_is_not_safe(self):
        env = self.make(mode="manual")
        env.gcp.fail = lambda _m, _u: GcpError("unavailable", 503, "x")
        safe, items = self.check(env)
        self.assertFalse(safe)
        self.assertEqual((items["batch_permission"], items["deleted_account_entries"]), ("unknown", "unknown"))
        env.gcp.fail = None
        env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts="broken"))
        safe, items = self.check(env)
        self.assertFalse(safe)
        self.assertEqual(items["protected_account_records"], "unknown")

    @staticmethod
    def delete_account(env: Env, *people):
        """What IAM does about a minute after an account is deleted: it renames the entry in every policy."""
        gone = {uri(p) for p in people}
        for pol in env.gcp.deny_policies.values():
            for rule in pol.get("rules") or []:
                for key in ("deniedPrincipals", "exceptionPrincipals"):
                    if rule["denyRule"].get(key):
                        rule["denyRule"][key] = ["deleted:%s?uid=123456789012345678901" % p if p in gone else p
                                                 for p in rule["denyRule"][key]]

    def test_an_entry_of_a_deleted_account_and_how_it_goes_away(self):
        """Gatekeeper #134: 1.8.x takes a policy with a `deleted:` entry for foreign."""
        ways = {
            "own block": lambda e: caps.block_user(e.ctx(dict({"reason": "x"}, **CONFIRM), email=APP)),
            "one project": lambda e: caps.block_user(e.ctx(dict({"reason": "x", "projects": [HUB]}, **CONFIRM), email=APP)),
            "block rule": lambda e: e.put_cap(APP, type="block", **CONFIRM),
            "limit": lambda e: e.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM),
            "group block": lambda e: groups.block_group(e.ctx(dict(
                {"reason": "x", "service_account_action": "block"}, **CONFIRM), group_id="g1")),
            "person": lambda e: caps.block_user(e.ctx({"reason": "x"}, email=ALICE))}
        for name, block in ways.items():
            for layout in ({}, {"attachment": "org"}, {"attachment": "org", "sharded": True}):
                with self.subTest(way=name, layout=layout):
                    env = self.make(**layout)
                    env.use(ALICE, requests=1)
                    env.use(APP, requests=5)
                    env.group("g1", [APP])
                    block(env)
                    env.enforce()
                    who = ALICE if name == "person" else APP
                    self.assertIn(who, env.denied())
                    env.put_policy(enforcement_mode="manual")
                    self.assertTrue(self.check(env)[0], "a living account is no problem")
                    self.delete_account(env, who)
                    safe, items = self.check(env)
                    self.assertEqual((safe, items["deleted_account_entries"]), (False, "unsafe"))
                    item = next(i for i in rollback.rollback_check(env.ctx())["items"] if i["id"] == "deleted_account_entries")
                    self.assertEqual(item["affected"], [who])
                    # The action of the item, step by step.
                    caps.unblock_user(env.ctx({}, email=who))
                    if name == "limit":     # the unblock already deleted a block rule
                        caps.delete_user_cap(env.ctx(email=who))
                    groups.update_members(env.ctx({"remove": [APP]}, group_id="g1"))
                    self.assertNotIn("deleted:", str(env.gcp.deny_policies))
                    env.enforce()
                    self.assertTrue(self.check(env)[0])

    def test_a_deleted_exception_of_a_project_cap(self):
        env = self.make(attachment="org", mode="manual")
        env.use(ALICE, requests=5)
        put = lambda *exc: spend_caps.put_project_cap(env.ctx(  # noqa: E731
            {"amount": 1, "action": "hard_cap", "exceptions": list(exc)}, project_id=HUB))
        put(ALICE)
        self.assertTrue(self.check(env)[0])
        self.delete_account(env, ALICE)
        self.assertIn("deleted:", str(env.gcp.deny_policies))
        self.assertEqual(self.check(env)[1]["deleted_account_entries"], "unsafe")
        put()
        self.assertNotIn("deleted:", str(env.gcp.deny_policies))
        self.assertTrue(self.check(env)[0])

    def test_an_old_copy_is_not_a_reading(self):
        """While IAM answers 429 a read-only client returns the last good copy; the answer must be "unknown"."""
        env = self.make(mode="manual")
        self.addCleanup(enforcers._QUOTA_PRESSURE.update, at=enforcers._QUOTA_PRESSURE["at"])     # shared by the process
        env.app.config["server"]["cache_ttl_seconds"] = 120
        env.use(ALICE, requests=1)
        caps.block_user(env.ctx({"reason": "x"}, email=ALICE))
        self.assertTrue(self.check(env)[0])
        self.delete_account(env, ALICE)
        env.gcp.fail = lambda _m, u: GcpError("rate_limited", 429, "x") if "denypolicies" in u else None
        safe, items = self.check(env)
        self.assertEqual((safe, items["batch_permission"], items["deleted_account_entries"]), (False, "unknown", "unknown"))

    def test_limits_1_8_cannot_express_are_listed_without_making_it_unsafe(self):
        env = self.make(mode="manual")
        env.put_cap(ALICE, type="limit", on_limit="block", service_caps={PLATFORM: {"cost_cap": 1}})
        out = rollback.rollback_check(env.ctx())
        item = next(i for i in out["items"] if i["id"] == "rules_that_stop_blocking")
        self.assertEqual((item["status"], item["affected"], out["safe"]), ("info", [ALICE], True))


class ExemptSetTests(unittest.TestCase):
    def exceptions(self, env: Env) -> list:
        return [p for u, p in env.gcp.deny_policies.items()
                if u.endswith(enforcers.PROJECT_CAP_POLICY_ID)][0]["rules"][0]["denyRule"]["exceptionPrincipals"]

    def test_the_three_sets_and_what_happens_when_the_number_cannot_be_read(self):
        env = Env(attachment="org")
        self.addCleanup(env.close)
        env.use(ALICE, requests=5)
        put = lambda mode, **k: spend_caps.put_project_cap(env.ctx(dict(  # noqa: E731
            {"amount": 1, "action": "hard_cap", "service_accounts": mode}, **k), project_id=HUB))
        put("exempt")
        found = self.exceptions(env)
        base = "principalSet://cloudresourcemanager.googleapis.com/"
        self.assertEqual({x for x in found if x.startswith("principalSet://")}, {
            base + "organizations/%s/type/ServiceAccount" % ORG,
            base + "organizations/%s/type/ServiceAgent" % ORG,
            base + "projects/%s/type/ServiceAgent" % NUMBER,
            AGENTS + NUMBER})
        original = spend_caps.project_number
        self.addCleanup(setattr, spend_caps, "project_number", original)

        def broken(*_a, **_k):
            raise GcpError("unavailable", 503, "x")

        spend_caps.project_number = broken
        spend_caps.enforce_project_caps(env.ctx(), dry_run=False)
        self.assertEqual(sorted(self.exceptions(env)), sorted(found), "a failed lookup must not stop the agents")
        with self.assertRaises(Exception) as caught:
            put("exempt")
        self.assertEqual(caught.exception.code, "upstream_error")
        spend_caps.project_number = original
        put("block", **CONFIRM)
        self.assertFalse([x for x in self.exceptions(env) if enforcers.is_account_set(x)])


if __name__ == "__main__":
    unittest.main()
