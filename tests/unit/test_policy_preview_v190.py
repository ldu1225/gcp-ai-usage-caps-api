"""1.9.0 invariant P3: the preview says exactly what the next run does, never less, and changes nothing."""

from __future__ import annotations

import copy
import unittest

from tests.unit.sa_caps_support import (AGY, ALICE, APP, BATCH, BOB, CONFIRM, GE, HUB, PLATFORM, RUNTIME, TEAM, Env,
                                        watch)
from usage_caps_api import auth
from usage_caps_api.app import ROUTER
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import caps, enforcers, groups, policy_preview, protection, spend_caps

LAYOUTS = ({"attachment": "projects"}, {"attachment": "org"}, {"attachment": "org", "sharded": True})


class _Base(unittest.TestCase):
    def make(self, **kwargs) -> Env:
        env = Env(**kwargs)
        self.addCleanup(env.close)
        violations = watch(env)
        self.addCleanup(lambda: self.assertEqual(violations, []))
        return env

    def preview(self, env: Env, **body) -> dict:
        """Runs the preview and proves that neither the store nor IAM changed."""
        docs = ("user_caps", "policy", "groups", spend_caps.PROJECT_CAPS_DOC, protection.PROTECTED_DOC, "audit_log",
                "webhook_state", "deny_layout")
        before = {d: copy.deepcopy(env.store.load(d, fresh=True)[0]) for d in docs}
        iam, writes = copy.deepcopy(env.gcp.deny_policies), env.gcp.writes
        out = policy_preview.preview_handler(env.ctx(body))
        self.assertEqual({d: env.store.load(d, fresh=True)[0] for d in docs}, before)
        self.assertEqual((env.gcp.deny_policies, env.gcp.writes), (iam, writes))
        return out

    @staticmethod
    def emails(out: dict, key: str) -> set:
        return {r["email"] for r in out[key]}


class PreviewEqualsRunTests(_Base):
    def test_new_default_cap(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                env = self.make(**layout)
                for who in (ALICE, APP, RUNTIME):
                    env.use(who, requests=10)
                env.use(BOB, requests=1)
                out = self.preview(env, cost_cap=1.0)
                self.assertTrue(out["determinate"], out["reasons"])
                self.assertEqual(self.emails(out, "would_suspend"), {ALICE})
                self.assertEqual(out["counts"]["suspend"], {"user": 1, "service_account": 0, "workforce": 0})
                self.assertEqual(self.emails(out, "protected_skipped"), {RUNTIME})
                row = out["would_suspend"][0]
                self.assertEqual((row["limit"], row["principal_type"], row["services"]), (1.0, "user", [AGY, PLATFORM]))
                self.assertGreater(row["cost"], 1.0)
                self.assertTrue(row["uid"])
                env.put_policy(cost_cap=1.0)
                env.enforce()
                self.assertEqual(env.denied_people(), {ALICE})

    def test_empty_preview_means_nobody_is_denied(self):
        env = self.make()
        env.use(ALICE, requests=1)
        out = self.preview(env, cost_cap=100.0)
        self.assertTrue(out["determinate"], out["reasons"])
        self.assertEqual((out["would_suspend"], out["would_restore"]), ([], []))
        env.put_policy(cost_cap=100.0)
        env.enforce()
        self.assertEqual(env.denied(), {})

    def test_inherit_names_the_accounts_and_the_confirmation(self):
        env = self.make(policy={"cost_cap": 1.0})
        for who in (ALICE, APP):
            env.use(who, requests=10)
        env.enforce()
        out = self.preview(env, service_account_caps="inherit")
        self.assertEqual(self.emails(out, "would_suspend"), {APP})
        self.assertTrue(out["confirmation"]["required"])
        self.assertIn(APP, str(out["confirmation"]))
        env.put_policy(service_account_caps="inherit", **CONFIRM)
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE, APP})
        back = self.preview(env, service_account_caps="explicit_only")
        self.assertEqual(self.emails(back, "would_restore"), {APP})
        self.assertEqual(back["counts"]["restore"]["service_account"], 1)

    def test_manual_to_auto_lists_everybody_in_review(self):
        env = self.make(mode="manual", policy={"cost_cap": 1.0})
        for who in (ALICE, APP):
            env.use(who, requests=10)
        out = self.preview(env, enforcement_mode="auto")
        self.assertEqual(self.emails(out, "would_suspend"), {ALICE})
        still_manual = self.preview(env, cost_cap=1.0)
        self.assertEqual({(r["email"], r["effect"]) for r in still_manual["would_suspend"]}, {(ALICE, "review_queue")})
        self.assertEqual(still_manual["counts"]["denied_next_run"]["user"], 0)

    def test_change_budget_shows_who_waits(self):
        env = self.make(caps_cfg={"change_budget_min": 1, "change_budget_ratio": 0.0})
        for who in (ALICE, BOB):
            env.use(who, requests=10)
        out = self.preview(env, cost_cap=1.0)
        self.assertEqual(len(out["would_suspend"]), 1)
        self.assertEqual(self.emails(out, "would_suspend") | self.emails(out, "deferred"), {ALICE, BOB})

    def test_notify_only_switch_restores_everybody(self):
        env = self.make(policy={"cost_cap": 1.0})
        env.use(ALICE, requests=10)
        env.enforce()
        out = self.preview(env, enforcement_backend="notify_only")
        self.assertEqual(self.emails(out, "would_restore"), {ALICE})
        self.assertEqual(out["would_suspend"], [])

    def test_added_service_extends(self):
        env = self.make(services=[AGY], policy={"request_cap": 2})
        env.use(ALICE, requests=3, service=AGY)
        env.enforce()
        out = self.preview(env, default_block_services=[AGY, GE])
        self.assertEqual([(r["email"], r["added_services"]) for r in out["would_extend"]], [(ALICE, [GE])])


class RuleChangePreviewTests(_Base):
    def both(self, env: Env, change: dict, apply):
        """Preview of a rule change, then the real write + a run: the same identities."""
        before = env.denied_people()
        out = self.preview(env, change=change)
        self.assertTrue(out["determinate"], out["reasons"])
        apply()
        env.enforce()
        after = env.denied_people()
        self.assertEqual(self.emails(out, "would_suspend"), after - before)
        self.assertEqual(self.emails(out, "would_restore"), before - after)
        return out

    def test_user_rule_set_and_removed(self):
        env = self.make()
        for who in (ALICE, APP):
            env.use(who, requests=3)
            body = dict({"type": "limit", "request_cap": 2, "on_limit": "block"}, **CONFIRM)
            out = self.both(env, {"target": "user", "id": who, "body": body}, lambda w=who, b=body: env.put_cap(w, **b))
            self.assertTrue(out["would_suspend"][0]["caused_by_change"])
            self.assertEqual(out["counts"]["caused_by_change"], 1)
        self.both(env, {"target": "user", "id": APP, "method": "DELETE"},
                  lambda: caps.delete_user_cap(env.ctx(email=APP)))

    def test_group_rule_blocks_and_project_cap(self):
        env = self.make()
        env.group("g1", [ALICE, APP])
        for who in (ALICE, APP):
            env.use(who, requests=5)
        body = dict({"type": "limit", "request_cap": 2, "on_limit": "block", "service_account_action": "block"}, **CONFIRM)
        self.both(env, {"target": "group", "id": "g1", "body": body},
                  lambda: groups.put_group_cap(env.ctx(body, group_id="g1")))
        self.both(env, {"target": "user_block", "id": BOB, "body": {"reason": "x"}},
                  lambda: caps.block_user(env.ctx({"reason": "x"}, email=BOB)))
        cap = dict({"amount": 1, "action": "hard_cap"}, **CONFIRM)
        out = self.preview(env, change={"target": "project", "id": HUB, "body": cap})
        self.assertEqual([p["project"] for p in out["would_block_projects"]], [HUB])
        self.assertTrue(out["would_block_projects"][0]["caused_by_change"])

    def test_what_happens_anyway_is_not_attributed_to_the_change(self):
        env = self.make(policy={"cost_cap": 1.0})
        env.use(ALICE, requests=10)
        env.use(BOB, requests=1)
        out = self.preview(env, change={"target": "user", "id": BOB, "body": {"type": "limit", "request_cap": 1}})
        self.assertEqual({r["email"]: r["caused_by_change"] for r in out["would_suspend"]}, {ALICE: False, BOB: True})
        self.assertEqual(out["counts"]["caused_by_change"], 1)

    def test_invalid_change_is_refused_like_the_real_write(self):
        env = self.make()
        for change in ({"target": "x", "id": "y"}, {"target": "user", "id": ""}, {"target": "user", "id": ALICE, "body": 3},
                       {"target": "user_block", "id": ALICE, "method": "DELETE"}, [],
                       {"target": "user", "id": ALICE, "body": {"type": "limit", "cost_cap": -1}}):
            with self.assertRaises(ApiError) as caught:
                self.preview(env, change=change)
            self.assertEqual(caught.exception.status, 400, change)
        with self.assertRaises(ApiError) as caught:
            self.preview(env, change={"target": "user", "id": RUNTIME, "body": {"type": "limit", "cost_cap": 1}})
        self.assertEqual(caught.exception.code, "protected_principal")


class IndeterminateTests(_Base):
    def test_incomplete_data_is_never_no_impact(self):
        env = self.make()
        out = self.preview(env, cost_cap=1.0)
        self.assertFalse(out["determinate"])
        self.assertIn("telemetry_empty", out["reasons"])
        env.use(ALICE, requests=10)
        env.gcp.fail = lambda _m, _u: GcpError("unavailable", 503, "x")
        out = self.preview(env, cost_cap=1.0)
        self.assertFalse(out["determinate"])
        self.assertIn("deny_state_unreadable", out["reasons"])

    def test_log_read_failure(self):
        env = self.make()
        env.use(ALICE, requests=10)
        original = type(env.gcp).request

        def request(self_, method, url, **kwargs):
            if "entries:list" in url:
                raise GcpError("unavailable", 503, "x")
            return original(self_, method, url, **kwargs)

        type(env.gcp).request = request
        self.addCleanup(setattr, type(env.gcp), "request", original)
        out = self.preview(env, cost_cap=1.0)
        self.assertFalse(out["determinate"])
        self.assertTrue([r for r in out["reasons"] if r.startswith("telemetry_")], out["reasons"])

    def test_unreadable_protected_list(self):
        env = self.make()
        env.use(APP, requests=10)
        env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts=["broken"]))
        docs = policy_preview.preview_handler(env.ctx({"service_account_caps": "inherit", "cost_cap": 1.0}))
        self.assertFalse(docs["determinate"])
        self.assertIn("protected_list_unreadable", docs["reasons"])

    def test_enforcer_not_ready(self):
        env = self.make(caps_cfg={"enforcement_job": "projects/test-ai-project/locations/us-central1/jobs/enf"})
        env.use(ALICE, requests=10)
        out = self.preview(env, cost_cap=1.0)
        self.assertFalse(out["determinate"])
        self.assertIn("enforcer_not_ready", out["reasons"])


class ScopeTests(_Base):
    def test_projects_and_batch(self):
        env = self.make()
        env.use(BATCH, requests=4, project=TEAM)
        body = dict({"type": "limit", "project_caps": {TEAM: {"request_cap": 2, "on_limit": "block"}}}, **CONFIRM)
        out = self.preview(env, change={"target": "user", "id": BATCH, "body": body})
        self.assertEqual([(r["scope"], r["projects"]) for r in out["would_suspend"]], [("projects", [TEAM])])


class ReuseTests(_Base):
    """IAM v2 allows about 5 reads per minute and Cloud Logging 60: previews in a row must leave them to enforcement."""

    def reads(self, env: Env, call) -> tuple[int, int]:
        seen, original = [], env.gcp.request

        def request(method, url, **kwargs):
            seen.append(url)
            return original(method, url, **kwargs)

        env.gcp.request = request
        try:
            call()
        finally:
            env.gcp.request = original
        return sum("entries:list" in u for u in seen), sum("denypolicies" in u for u in seen)

    def test_previews_share_what_they_read_until_something_changes(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                env = self.make(**layout)
                env.app.config["server"]["cache_ttl_seconds"] = 120
                env.use(ALICE, requests=5)
                env.use(BOB, requests=3)
                found = {}
                go = lambda name, **body: (lambda: found.update({name: self.preview(env, **body)}))  # noqa: E731
                logs, iam = self.reads(env, go("a", request_cap=4))
                self.assertTrue(logs and iam)
                self.assertEqual(self.reads(env, go("b", request_cap=2)), (0, 0))
                self.assertEqual([[r["email"] for r in found[k]["would_suspend"]] for k in "ab"], [[ALICE], [ALICE, BOB]],
                                 "only the reads are shared, not the answer")
                caps.block_user(env.ctx({"reason": "x"}, email=ALICE))
                _logs, iam = self.reads(env, go("c", request_cap=2))
                self.assertTrue(iam, "a block ends the reuse")
                self.assertEqual([r["email"] for r in found["c"]["would_suspend"]], [BOB])
                env.put_policy(request_cap=2)
                env.enforce()
                self.reads(env, go("d", request_cap=4))
                self.assertEqual([r["email"] for r in found["d"]["would_restore"]], [BOB], "so does an enforcement run")

    def test_project_cap_previews_share_them_too(self):
        """Red-team #143: a project cap preview read the cap policy twice and every user policy again."""
        def change(amount):
            return {"target": "project", "id": HUB, "body": {"amount": amount, "action": "hard_cap"}}

        def cap_reads(env, call):
            seen, original = [], env.gcp.request

            def request(method, url, **kwargs):
                if method == "GET" and "denypolicies" in url:
                    seen.append(url)
                return original(method, url, **kwargs)

            env.gcp.request = request
            try:
                call()
            finally:
                env.gcp.request = original
            return sum(u.endswith(enforcers.PROJECT_CAP_POLICY_ID) for u in seen), len(seen)

        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                env = self.make(**layout)
                env.app.config["server"]["cache_ttl_seconds"] = 120
                env.use(ALICE, requests=5)
                found = {}
                go = lambda name, amount: (lambda: found.update(  # noqa: E731
                    {name: self.preview(env, change=change(amount))["would_block_projects"]}))
                self.assertEqual(cap_reads(env, go("first", 1))[0], 1)
                self.assertEqual(cap_reads(env, go("later", 1)), (0, 0))
                self.assertEqual([p["already_enforced"] for p in found["later"]], [False])
                spend_caps.put_project_cap(env.ctx({"amount": 1, "action": "hard_cap"}, project_id=HUB))
                self.assertEqual(cap_reads(env, go("saved", 1))[0], 1, "a stored change ends the reuse")
                self.assertEqual(found["saved"], [], "nothing new: the cap is in force already")
                spend_caps.delete_project_cap(env.ctx(project_id=HUB))
                self.assertEqual(cap_reads(env, go("deleted", 1))[0], 1)
                self.assertEqual([p["already_enforced"] for p in found["deleted"]], [False])

    def test_enforcement_never_uses_what_a_preview_read(self):
        env = self.make()
        env.app.config["server"]["cache_ttl_seconds"] = 120
        env.use(ALICE, requests=3)
        self.preview(env, request_cap=4)
        env.use(ALICE, requests=3)
        env.put_policy(request_cap=4)
        env.enforce()
        self.assertIn(ALICE, env.denied())


class DenyReadsPerRequestTests(_Base):
    """IAM allows about 5 deny policy reads per minute, so each one costs an administrator time. With 4 projects no
    save may need more than in 1.8.2 (the second number, counted with the released 1.8.2 code)."""

    PROJECTS = [HUB, TEAM, "team-c-project", "team-d-project"]

    def count(self, env: Env, call) -> int:
        seen, original = [], env.gcp.request

        def request(method, url, **kwargs):
            if method == "GET" and "denypolicies" in url:
                seen.append(url)
            return original(method, url, **kwargs)

        env.app.cache.clear()
        env.gcp.request = request
        try:
            call()
        finally:
            env.gcp.request = original
        return len(seen)

    def test_reads_with_four_projects(self):
        env = self.make()
        env.app.config["workspace"]["projects"] = self.PROJECTS
        env.app.config["server"]["cache_ttl_seconds"] = 120
        env.use(ALICE, requests=3)
        env.use(BOB, requests=1)
        group = lambda fn, **body: (lambda: fn(env.ctx(body, group_id="g1")))  # noqa: E731
        cap = lambda **body: (lambda: spend_caps.put_project_cap(env.ctx(  # noqa: E731
            dict({"amount": 1, "action": "hard_cap"}, **body), project_id=HUB)))
        env.group("g1", [ALICE, BOB])
        steps = [
            ("group cap save", group(groups.put_group_cap, type="limit", request_cap=2), 8, 8),
            ("group cap change", group(groups.put_group_cap, type="limit", request_cap=50), 8, 8),
            ("group block", group(groups.block_group, reason="x"), 4, 4),
            ("group unblock", group(groups.unblock_group), 4, 4),
            ("group block again", group(groups.block_group, reason="x"), 4, 4),
            ("group delete", group(groups.delete_group), 8, 8)]
        for name, call, now, before in steps:
            self.assertEqual(self.count(env, call), now, name)
            self.assertLessEqual(now, before, name)
        self.assertEqual(env.denied(), {})
        self.assertEqual(self.count(env, cap()), 2, "project cap save (2 in 1.8.2)")

    def test_a_preview_outlasts_the_quota_minute(self):
        """With 5 reads per minute used up, the preview waits for the next minute instead of answering "unknown"."""
        env = self.make()
        env.app.config["server"]["cache_ttl_seconds"] = 120
        env.use(ALICE, requests=3)
        self.addCleanup(enforcers._QUOTA_PRESSURE.update, at=enforcers._QUOTA_PRESSURE["at"])
        waits, tries = enforcers.PREVIEW_QUOTA_WAIT_SECONDS, {}
        self.assertGreater(sum(waits), 60)
        self.assertLess(2 * (sum(waits) + len(waits) * enforcers.QUOTA_JITTER), 180, "two rounds fit into the console's timeout")

        def fail(_method, url):
            if "denypolicies" not in url:
                return None
            tries[url] = tries.get(url, 0) + 1
            return GcpError("rate_limited", 429, "x") if tries[url] <= len(waits) else None

        env.gcp.fail = fail
        out = self.preview(env, request_cap=2)
        self.assertTrue(out["determinate"], out["reasons"])
        self.assertEqual([r["email"] for r in out["would_suspend"]], [ALICE])

    def test_a_project_cap_that_asks_first(self):
        """The question whether service accounts are affected needs usage and documents, not deny policies."""
        env = self.make()
        env.app.config["workspace"]["projects"] = self.PROJECTS
        env.app.config["server"]["cache_ttl_seconds"] = 120
        env.use(APP, requests=5)
        save = lambda **extra: (lambda: spend_caps.put_project_cap(env.ctx(  # noqa: E731
            dict({"amount": 1, "action": "hard_cap"}, **extra), project_id=HUB)))

        def refused():
            with self.assertRaises(ApiError) as caught:
                save()()
            self.assertEqual(caught.exception.code, "service_account_confirmation_required")
            self.assertIn(APP, str(caught.exception.details))

        self.assertEqual(self.count(env, refused), 0)
        self.assertEqual(self.count(env, save(**CONFIRM)), 2)
        self.assertEqual(self.count(env, lambda: self.preview(env, change={
            "target": "user", "id": APP, "body": {"type": "limit", "request_cap": 2, "on_limit": "block"}})), 5,
            "a first preview reads every policy once: 4 projects and the project cap saved above")


class RateTests(unittest.TestCase):
    def test_previews_do_not_use_up_the_calls_of_other_actions(self):
        """Red-team #133: 20 previews made every enforcement run and group sync of the same key fail for a minute."""
        limiter = auth.RateLimiter()
        rate = ROUTER.resolve("POST", "/v1/caps/policy/preview")[1]["rate"]
        allowed = sum(limiter.allow("key:console", rate)[0] for _ in range(100))
        self.assertGreaterEqual(allowed, 60)
        self.assertLess(allowed, 100, "it reads telemetry, so it is not unlimited")
        for other in ("enforce", "write", "general"):
            self.assertTrue(limiter.allow("key:console", other)[0], other)


if __name__ == "__main__":
    unittest.main()
