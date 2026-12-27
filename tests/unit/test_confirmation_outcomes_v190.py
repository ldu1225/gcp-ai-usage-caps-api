"""1.9.0: the confirmation is decided by what a write lets the engine deny, not by which fields it names.

Each test here is a way in which a service account was, or could have been, stopped without anybody being asked."""

from __future__ import annotations

import datetime as dt
import unittest

from tests.unit.sa_caps_support import (AGY, ALICE, APP, BATCH, CONFIRM, GE, HUB, PLATFORM, TEAM, Env, uri, watch)
from tests.unit.support import make_audit_entry, make_vertex_entry
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (caps, enforcers, groups, policy_preview, protection, spend_caps, usage,
                                     user_model_rules)

ASK = "service_account_confirmation_required"


class _Base(unittest.TestCase):
    def make(self, **kwargs) -> Env:
        env = Env(**kwargs)
        self.addCleanup(env.close)
        violations = watch(env)
        self.addCleanup(lambda: self.assertEqual(violations, []))
        return env

    def asks(self, env: Env, call, *names):
        """`call(**extra)` is refused, changes nothing, and works with the confirmation."""
        docs = ("user_caps", "policy", "groups", spend_caps.PROJECT_CAPS_DOC, protection.PROTECTED_DOC,
                user_model_rules.RULES_DOC)
        before = {d: env.store.load(d, fresh=True)[0] for d in docs}
        iam = str(env.gcp.deny_policies)
        with self.assertRaises(ApiError) as caught:
            call()
        self.assertEqual(caught.exception.code, ASK, caught.exception.message)
        for name in names:
            self.assertIn(name, str(caught.exception.details))
        self.assertEqual({d: env.store.load(d, fresh=True)[0] for d in docs}, before)
        self.assertEqual(str(env.gcp.deny_policies), iam)
        return call(**CONFIRM)

    def cap(self, env, project=HUB, **body):
        return lambda **extra: spend_caps.put_project_cap(env.ctx(
            dict({"amount": 1, "action": "hard_cap"}, **body, **extra), project_id=project))


class ProjectCapTests(_Base):
    def test_dropping_an_exception_with_the_same_amount(self):
        env = self.make()
        env.use(APP, requests=5)
        self.asks(env, self.cap(env, exceptions=["serviceAccount:" + APP]))
        self.asks(env, self.cap(env, exceptions=[]), APP)

    def test_dropping_the_exception_of_an_idle_account(self):
        env = self.make()
        env.use(ALICE, requests=1)
        self.cap(env, exceptions=["serviceAccount:" + BATCH])(**CONFIRM)
        self.asks(env, self.cap(env, exceptions=[]), BATCH)

    def test_reset_lift(self):
        env = self.make()
        env.use(APP, requests=5)
        self.cap(env)(**CONFIRM)
        spend_caps.lift_project_cap(env.ctx({}, project_id=HUB))
        self.cap(env)()             # still lifted: nothing is stopped
        self.asks(env, self.cap(env, reset_lift=True), APP)

    def test_more_services_a_smaller_amount_and_exempt_to_block(self):
        env = self.make(attachment="org")
        env.use(APP, requests=5)
        self.cap(env, services=[AGY], amount=5)(**CONFIRM)
        self.asks(env, self.cap(env, services=[AGY, PLATFORM], amount=5), APP)
        self.asks(env, self.cap(env, services=[AGY, PLATFORM], amount=4), APP)
        self.cap(env, services=[AGY, PLATFORM], amount=4, service_accounts="exempt")()
        self.asks(env, self.cap(env, services=[AGY, PLATFORM], amount=4, service_accounts="block"), APP)
        self.cap(env, services=[AGY], amount=9)()       # only relaxes

    def test_nobody_is_asked_where_no_account_works(self):
        env = self.make()
        env.use(ALICE, requests=5)
        env.use(APP, requests=5, project=TEAM)
        self.cap(env)()

    def test_subjects_off_warns_that_accounts_stop_and_that_they_are_unknown(self):
        env = self.make(subjects=False)
        env.use(ALICE, requests=1)
        # L4-13: arming a public:all hard cap that stops all SAs requires explicit 409 confirmation even with subjects=False.
        with self.assertRaises(ApiError) as cm:
            self.cap(env)()
        self.assertEqual(cm.exception.code, "service_account_confirmation_required")
        self.cap(env)(**CONFIRM)
        warning = [w for w in env.last.warnings if w["code"] == "hard_cap_stops_service_accounts"]
        self.assertEqual(len(warning), 1)
        self.assertIn("unknown", warning[0]["message"])
        self.cap(env, action="notify")()
        self.assertFalse([w for w in env.last.warnings if w["code"] == "hard_cap_stops_service_accounts"])


class ProtectionTests(_Base):
    def test_removing_protection_wakes_a_stored_block(self):
        for name, seed in {
                "block": lambda env: caps.block_user(env.ctx(dict({"reason": "x"}, **CONFIRM), email=APP)),
                "rule": lambda env: env.put_cap(APP, type="limit", request_cap=1, on_limit="block", **CONFIRM),
                "model": lambda env: user_model_rules.put_user_rule(env.ctx(dict({
                    "mode": "deny_list", "models": ["m"], "on_violation": "block_service"}, **CONFIRM), email=APP)),
                "group": lambda env: env.group("g1", [ALICE, APP], type="limit", request_cap=1, on_limit="block",
                                               service_account_action="block", **CONFIRM)}.items():
            with self.subTest(record=name):
                env = self.make()
                seed(env)
                env.protect(APP)
                self.asks(env, lambda e=env, **k: protection.delete_protected(e.ctx(k or None, email=APP)), APP)

    def test_without_such_a_record_nothing_is_asked_and_the_query_parameter_works(self):
        env = self.make()
        env.put_cap(APP, type="limit", request_cap=1, on_limit="notify")
        env.protect(APP)
        env.unprotect(APP)
        env.put_cap(APP, type="block", **CONFIRM)
        env.protect(APP)
        out = protection.delete_protected(env.ctx(params={"confirm_service_account_impact": "true"}, email=APP))
        self.assertTrue(out["deleted"])


class OtherWriteTests(_Base):
    def test_removing_an_allow_rule_uncovers_a_group_block(self):
        env = self.make()
        env.group("g1", [ALICE, APP], type="limit", request_cap=1, on_limit="block", service_account_action="block",
                  **CONFIRM)
        env.put_cap(APP, type="allow")
        self.asks(env, lambda **k: caps.delete_user_cap(env.ctx(k or None, email=APP)), APP)

    def test_manual_to_auto_with_a_rule_from_1_8_2(self):
        env = self.make(mode="manual")
        env.store.mutate("user_caps", lambda d: d.update(rules={APP: {"type": "limit", "request_cap": 2}}))
        self.asks(env, lambda **k: env.put_policy(enforcement_mode="auto", **k), APP)

    def test_notify_only_to_iam_deny(self):
        env = self.make(caps_cfg={"enforcement_backend": "notify_only"})
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        self.asks(env, lambda **k: env.put_policy(enforcement_backend="iam_deny", **k), APP)

    def test_a_wider_global_service_list_does_not_widen_a_confirmed_rule(self):
        env = self.make()
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.put_policy(default_block_services=[AGY, PLATFORM, GE])
        env.use(APP, requests=3)
        env.enforce()
        self.assertEqual({s for v in env.denied()[APP].values() for s in v}, {AGY, PLATFORM})

    def test_a_rule_from_1_8_2_does_not_follow_a_wider_list_either(self):
        env = self.make()
        env.store.mutate("user_caps", lambda d: d.update(rules={APP: {"type": "limit", "request_cap": 2}}))
        env.put_policy(default_block_services=[AGY, PLATFORM, GE])      # nobody is asked: nothing grows
        env.use(APP, requests=3)
        env.enforce()
        self.assertEqual({s for v in env.denied()[APP].values() for s in v}, {AGY, PLATFORM})

    def test_the_preview_asks_the_same_question(self):
        env = self.make()
        env.use(APP, requests=5)
        self.cap(env, exceptions=["serviceAccount:" + APP])(**CONFIRM)
        out = policy_preview.preview_handler(env.ctx({"change": {"target": "project", "id": HUB, "body": {
            "amount": 1, "action": "hard_cap", "exceptions": []}}}))
        self.assertTrue(out["confirmation"]["required"])
        self.assertIn(APP, str(out["confirmation"]))


class UnblockTests(_Base):
    """Unblocking is what somebody reaches for while a service is down. It is never refused, and a rule from before
    1.9.0 that nobody confirmed does not undo it five minutes later."""

    LEGACY = {"type": "limit", "request_cap": 2}

    def stopped(self, how: str, *, rule=None, **kwargs) -> Env:
        env = self.make(**kwargs)
        env.use(ALICE, requests=1)
        env.use(APP, requests=3)
        if rule:
            env.store.mutate("user_caps", lambda d: d.update(rules={APP: dict(rule)}))
        if how == "user":
            caps.block_user(env.ctx(dict({"reason": "x"}, **CONFIRM), email=APP))
        elif how == "group":
            env.group("g1", [ALICE, APP])
            groups.block_group(env.ctx(dict({"reason": "x", "service_account_action": "block"}, **CONFIRM), group_id="g1"))
        env.enforce()
        self.assertIn(APP, env.denied())
        return env

    def unblock(self, env: Env, how: str) -> dict:
        if how == "group":
            return groups.unblock_group(env.ctx({}, group_id="g1"))
        return caps.unblock_user(env.ctx({}, email=APP))

    def test_first_call_works_and_lasts(self):
        for how in ("user", "group", "rule"):
            for layout in ({}, {"attachment": "org"}, {"sharded": True}):
                with self.subTest(how=how, layout=layout):
                    env = self.stopped(how, rule=self.LEGACY, **layout)
                    out = self.unblock(env, how)
                    self.assertEqual(out["rules_waiting_for_confirmation"], [APP])
                    self.assertNotIn(APP, env.denied())
                    for _ in range(2):
                        env.enforce()
                        self.assertNotIn(APP, env.denied())
                    self.assertTrue(env.rows()[APP]["confirmation_pending"])

    def test_with_everything_broken_around_it(self):
        for how in ("user", "group", "rule"):
            for broken in ("protected list", "telemetry", "iam once"):
                with self.subTest(how=how, broken=broken):
                    env = self.stopped(how, rule=self.LEGACY)
                    if broken == "protected list":
                        env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts="broken"))
                    elif broken == "telemetry":
                        env.gcp.log_entries.clear()
                    else:
                        env.gcp.fail = lambda m, _u: GcpError("unavailable", 503, "x") if m != "GET" else None
                    self.unblock(env, how)
                    env.gcp.fail = None
                    for _ in range(2):
                        env.enforce()
                    self.assertNotIn(APP, env.denied())

    def test_an_unblock_that_frees_nobody_changes_no_limit(self):
        for how in ("user", "group"):
            for used in (1, 3):
                with self.subTest(how=how, used=used):
                    env = self.make()
                    env.use(ALICE, requests=1)
                    env.use(APP, requests=used)
                    env.store.mutate("user_caps", lambda d: d.update(rules={APP: dict(self.LEGACY)}))
                    env.group("g1", [ALICE, APP])
                    if how == "group" or used < 2:
                        env.enforce()
                        before = env.denied()
                        out = self.unblock(env, how)
                        self.assertEqual(out["rules_waiting_for_confirmation"], [])
                        self.assertFalse(out["had_block"])
                        self.assertEqual(env.denied(), before)
                    env.use(APP, requests=3)
                    env.enforce()
                    self.assertIn(APP, env.denied(), "the limit still works")
                    self.assertFalse(env.rows()[APP]["confirmation_pending"])

    def test_a_group_unblock_that_did_not_reach_iam_says_so(self):
        """The answer is what IAM denies now, not what should be denied (red-team #126)."""
        broken = {
            "write fails": lambda m, _u: GcpError("unavailable", 503, "x") if m != "GET" else None,
            "nothing readable": lambda _m, u: GcpError("unavailable", 503, "x") if "denypolicies" in u else None}
        for how, fail in broken.items():
            for layout in ({}, {"attachment": "org"}, {"sharded": True}):
                with self.subTest(how=how, layout=layout):
                    env = self.stopped("group", **layout)
                    env.gcp.fail = fail
                    out = self.unblock(env, "group")
                    env.gcp.fail = None
                    self.assertFalse((out["enforcement"] or {}).get("applied"))
                    self.assertEqual(env.denied_people(), {ALICE, APP})
                    if how == "write fails":
                        self.assertEqual(set(out["members_still_blocked"]), {ALICE, APP})
                        self.assertEqual({r["source"] for r in out["still_blocked_details"]}, {"unblock_pending"})
                    else:
                        self.assertFalse(out["still_blocked_checked"], "an empty list must not look like a checked one")
                    env.enforce()
                    self.assertEqual(env.denied_people(), set(), "the next run lifts it, as the answer says")

    def test_a_group_unblock_with_an_enforcer_job_is_pending_until_the_job_ran(self):
        env = self.stopped("group")
        env.app.config["caps"]["enforcement_job"] = "projects/test-ai-project/locations/us-central1/jobs/enf"
        env.gcp.rest_handlers.append((lambda m, u, p, b: m == "POST" and u.endswith(":run"),
                                      {"name": "operations/run-1", "metadata": {"name": "executions/e1"}}))
        out = self.unblock(env, "group")
        self.assertEqual(out["enforcement"].get("mode"), "enforcer_job")
        self.assertEqual(set(out["members_still_blocked"]), env.denied_people())
        self.assertEqual({r["source"] for r in out["still_blocked_details"]}, {"unblock_pending"})

    def test_a_group_unblock_names_everybody_who_stays_denied(self):
        env = self.make(policy={"request_cap": 50})
        env.group("g1", [ALICE, APP, BATCH, "carol@company.com", "dan@company.com", "eve@company.com"])
        env.group("g2", ["dan@company.com"])
        env.group("g3", ["eve@company.com"], type="limit", request_cap=2, on_limit="block")
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.put_cap("carol@company.com", type="limit", request_cap=2)
        caps.block_user(env.ctx({"reason": "x"}, email=ALICE))
        groups.block_group(env.ctx({"reason": "x"}, group_id="g2"))
        for who in (APP, BATCH, "carol@company.com", "eve@company.com"):
            env.use(who, requests=3)
        groups.block_group(env.ctx(dict({"reason": "x", "service_account_action": "block"}, **CONFIRM), group_id="g1"))
        env.enforce()
        self.assertEqual(len(env.denied_people()), 6)
        out = self.unblock(env, "group")
        self.assertEqual(set(out["members_still_blocked"]), env.denied_people(), "the answer is what really stays")
        env.enforce()
        self.assertEqual({r["email"] for r in out["still_blocked_details"]}, env.denied_people(), "and what comes back")
        self.assertNotIn(BATCH, env.denied())
        self.assertTrue(out["still_blocked_checked"])
        self.assertEqual({r["email"].split("@")[0]: (r["source"], r["lift"]) for r in out["still_blocked_details"]}, {
            "alice": ("user_block", "POST /v1/users/%s/unblock" % ALICE),
            "app-backend": ("user_limit", "PUT /v1/caps/users/%s" % APP),
            "carol": ("user_limit", "PUT /v1/caps/users/carol@company.com"),
            "dan": ("group:g2", "POST /v1/groups/g2/unblock"),
            "eve": ("limit of group:g3", "PUT /v1/caps/groups/g3")})

    def test_a_project_unblock_frees_that_project_only(self):
        for fail in (False, True):
            with self.subTest(iam_fails=fail):
                env = self.stopped("rule", rule=self.LEGACY)
                if fail:
                    env.gcp.fail = lambda m, _u: GcpError("unavailable", 503, "x") if m != "GET" else None
                try:
                    caps.unblock_user(env.ctx({"projects": [HUB]}, email=APP))
                except GcpError:
                    self.assertTrue(fail)
                env.gcp.fail = None
                for _ in range(2):
                    env.enforce()
                    self.assertEqual(env.denied()[APP], {TEAM: {AGY, PLATFORM}})
                caps.unblock_user(env.ctx({"projects": [TEAM]}, email=APP))
                for _ in range(2):
                    env.enforce()
                    self.assertNotIn(APP, env.denied())

    def test_a_confirmed_rule_is_named_because_it_blocks_again(self):
        env = self.make()
        env.use(APP, requests=3)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.enforce()
        out = self.unblock(env, "user")
        self.assertEqual(out["rules_waiting_for_confirmation"], [])
        self.assertIn("blocks it again", out["hint"])
        self.assertNotIn(APP, env.denied())

    def test_lifting_a_project_cap_is_never_refused(self):
        env = self.make()
        env.use(APP, requests=5)
        self.cap(env)(**CONFIRM)
        env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts="broken"))
        env.gcp.log_entries.clear()
        spend_caps.lift_project_cap(env.ctx({}, project_id=HUB))
        self.assertFalse([u for u in env.gcp.deny_policies if u.endswith(enforcers.PROJECT_CAP_POLICY_ID)])


class PartReleaseTests(_Base):
    def test_a_release_that_failed_in_one_project_does_not_come_back_in_the_other(self):
        """Red-team #136: the write for somebody else added the denial again from the stored suspension."""
        def other_block(env):
            caps.block_user(env.ctx({"reason": "x"}, email=ALICE))

        def group_change(env):
            groups.update_members(env.ctx({"remove": [APP]}, group_id="g1"))

        for legacy in (False, True):
            for write in (other_block, group_change):
                with self.subTest(legacy=legacy, write=write.__name__):
                    env = self.make(policy={"request_cap": 2, "service_account_caps": "inherit"})
                    env.use(APP, requests=3)
                    env.use(ALICE, requests=1)
                    env.group("g1", [APP])
                    env.enforce()
                    self.assertEqual(set(env.denied()[APP]), {HUB, TEAM})
                    env.gcp.fail = lambda m, u: GcpError("error", 500, "x") if m != "GET" and TEAM in u else None
                    env.put_policy(service_account_caps="explicit_only")
                    env.enforce()
                    self.assertEqual(set(env.denied()[APP]), {TEAM}, "one part was released, the other failed")
                    env.gcp.fail = None
                    if legacy:
                        env.store.mutate("user_caps", lambda d: d["suspensions"].get(APP, {}).pop("holds", None))
                    self.assertIn(APP, env.store.load("user_caps", fresh=True)[0]["suspensions"])
                    write(env)
                    self.assertNotIn(HUB, env.denied().get(APP) or {})
                    env.enforce()
                    self.assertNotIn(APP, env.denied())


class GroupServicesTests(_Base):
    """The block list of a group rule must not choose what the default caps deny to a service account that this rule may
    not block (fuzz seed 204734)."""

    def run_with(self, **rule):
        env = self.make(policy={"request_cap": 2, "service_account_caps": "inherit", "default_block_services": [PLATFORM]})
        env.group("g1", [ALICE, APP], type="limit", cost_cap=1000, services=[AGY], **rule)
        for who in (ALICE, APP):
            env.use(who, requests=3)
        env.enforce()
        return {who: set().union(*env.denied()[who].values()) for who in (ALICE, APP)}

    def test_only_a_confirmed_rule_chooses_the_services(self):
        for rule, services in (({}, PLATFORM), ({"service_account_action": "notify"}, PLATFORM),
                               (dict({"service_account_action": "block", "on_limit": "review"}, **CONFIRM), PLATFORM),
                               (dict({"service_account_action": "block"}, **CONFIRM), AGY)):
            with self.subTest(rule=rule):
                self.assertEqual(self.run_with(**rule), {ALICE: {AGY}, APP: {services}})


class LiveCapPreviewTests(_Base):
    def preview(self, env, **body):
        return policy_preview.preview_handler(env.ctx({"change": {"target": "project", "id": HUB, "body": dict(
            {"amount": 1, "action": "hard_cap"}, **body, **CONFIRM)}}))["would_block_projects"]

    def test_a_wider_cap_that_is_already_enforced_is_shown(self):
        env = self.make(attachment="org")
        env.use(ALICE, requests=5)
        env.use(APP, requests=5)
        self.cap(env, services=[PLATFORM], service_accounts="exempt", exceptions=["serviceAccount:" + BATCH])(**CONFIRM)
        self.assertEqual(self.preview(env, services=[PLATFORM], service_accounts="exempt"), [])
        row = self.preview(env, services=[PLATFORM, AGY], service_accounts="exempt")[0]
        self.assertEqual((row["already_enforced"], row["added_services"], row["caused_by_change"]), (True, [AGY], True))
        row = self.preview(env, services=[PLATFORM], service_accounts="block")[0]
        self.assertTrue(row["stops_service_accounts"])
        row = self.preview(env, services=[PLATFORM], service_accounts="exempt", exceptions=[])[0]
        self.assertEqual(row["removed_exceptions"], [BATCH])


class CountingTests(_Base):
    def test_tokens_of_a_person_stay_with_the_person(self):
        env = self.make()
        now = dt.datetime.now(dt.timezone.utc)
        env.gcp.log_entries += [make_vertex_entry(insert_id="p", prompt=900_000, cand=100_000, ts=now),
                                make_vertex_entry(principal=APP, insert_id="s", prompt=900, cand=90, ts=now),
                                make_audit_entry(ALICE, ts=now)] + [make_audit_entry(APP, ts=now) for _ in range(99)]
        res = usage.collect_usage(env.ctx(), now - dt.timedelta(days=1), now + dt.timedelta(minutes=1), fresh=True)
        self.assertEqual({e: r["total_tokens"] for e, r in res.users.items()}, {ALICE: 1_000_000, APP: 990})


class DeletedAccountTests(_Base):
    def gone(self, env: Env):
        for pol in env.gcp.deny_policies.values():
            for rule in pol.get("rules") or []:
                rule["denyRule"]["deniedPrincipals"] = [
                    "deleted:" + p + "?uid=123456789012345678901" if p == uri(APP) else p
                    for p in rule["denyRule"]["deniedPrincipals"]]

    def block(self, env: Env):
        env.put_cap(APP, type="block", services=[AGY], **CONFIRM)
        env.enforce()
        old = "2026-12-01T00:00:00Z"
        env.store.mutate("user_caps", lambda d: d["rules"][APP].update(updated_at=old))
        self.gone(env)

    def test_use_of_another_service_does_not_look_like_a_new_account(self):
        env = self.make()
        self.block(env)
        env.use(APP, requests=1, service=PLATFORM)
        writes = env.gcp.writes
        for _ in range(3):
            env.enforce()
        self.assertEqual(env.gcp.writes, writes, "no endless rewrites")

    def test_a_new_account_with_the_same_name_is_denied_again(self):
        env = self.make()
        self.block(env)
        env.use(APP, requests=1, service=AGY)
        env.use(APP, requests=1, service=PLATFORM)
        env.enforce()
        named = {p for pol in env.gcp.deny_policies.values() for r in pol["rules"] for p in r["denyRule"]["deniedPrincipals"]}
        self.assertIn(uri(APP), named)


class LegacyRuleTests(_Base):
    """A rule for a service account from 1.8.2 that was exceeded while something else decided: a block of the account,
    a block of its group or a shared pool. It denied nothing of its own, so it must not start to."""

    def upgraded(self, live, **doc) -> Env:
        env = self.make()
        env.store.mutate("groups", lambda d: d.update(groups={"g1": {
            "id": "g1", "name": "g1", "members": [ALICE, APP], "priority": 100, "created_at": "2026-12-01T00:00:00Z"}}))
        env.store.mutate("user_caps", lambda d: d.update(dict({"rules": {APP: {"type": "limit", "request_cap": 2}}}, **doc)))
        env.use(APP, requests=3)
        env.gcp.on_write = None
        ctx = env.ctx()
        for project, services in live.items():
            point = enforcers.project_attachment(project)
            enforcers.DenyPolicyClient(ctx).create(point, "gcp-ai-caps-managed", enforcers.build_policy(
                {uri(APP): frozenset(services)}))
        self.assertEqual(env.denied().get(APP, {}), {p: set(s) for p, s in live.items()})
        watch(env, env.violations)
        return env

    BLOCK = {"services": [PLATFORM], "projects": None, "reason": "x"}

    def test_the_first_run_adds_nothing_and_says_so(self):
        both = {HUB: {PLATFORM}, TEAM: {PLATFORM}}
        pool = {"group_rules": {"g1": {"type": "limit", "pool": "shared", "request_cap": 1, "services": [PLATFORM]}},
                "suspensions": {APP: {"email": APP, "since": "2026-12-20T00:00:00Z", "until": None, "trigger": "auto",
                                      "projects": None, "reasons": ["group:g1"], "usage": {}}}}
        for name, live, doc in (
                ("group block", both, {"group_blocks": {"g1": self.BLOCK}}),
                ("group block in one project", {TEAM: {PLATFORM}}, {"group_blocks": {"g1": dict(self.BLOCK, projects=[TEAM])}}),
                ("own block in one project", {TEAM: {PLATFORM}}, {"blocks": {APP: dict(self.BLOCK, projects=[TEAM])}}),
                ("pool", both, pool)):
            with self.subTest(case=name):
                env = self.upgraded(live, **doc)
                for _ in range(2):
                    env.enforce()
                    self.assertEqual(env.denied().get(APP), live)
                row = env.rows()[APP]
                self.assertTrue(row["confirmation_pending"])
                self.assertEqual((row["rule"]["on_limit"], row["rule"]["confirmation_pending"]), ("notify", True))
                self.assertNotIn("settled", row["rule"])
                # Lasting: lifting the other block does not start the rule, saving the rule does, after asking.
                if name != "pool":
                    groups.unblock_group(env.ctx({}, group_id="g1")) if "group" in name else \
                        caps.unblock_user(env.ctx({}, email=APP))
                    env.enforce()
                    self.assertLessEqual({(p, s) for p, v in env.denied().get(APP, {}).items() for s in v},
                                         {(p, s) for p, v in live.items() for s in v})
                self.asks(env, lambda **k: env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **k), APP)
                env.enforce()
                self.assertEqual(env.denied()[APP][HUB], {AGY, PLATFORM})
                self.assertFalse(env.rows()[APP]["confirmation_pending"])

    def test_a_model_block_that_ends_with_the_upgrade(self):
        """The block came from a default model rule, which only alerts on service accounts now. The run that removes it
        must still see that it decided."""
        env = self.upgraded({TEAM: {PLATFORM}}, blocks={APP: dict(self.BLOCK, projects=[TEAM], source="model_policy")},
                            suspensions={APP: {"email": APP, "since": "2026-12-20T00:00:00Z", "until": None,
                                               "trigger": "auto", "projects": [TEAM], "reasons": ["tokens"], "usage": {}}})
        env.enforce()
        self.assertLessEqual({(p, s) for p, v in env.denied().get(APP, {}).items() for s in v}, {(TEAM, PLATFORM)})
        self.assertTrue(env.rows()[APP]["confirmation_pending"])

    def test_a_block_replaces_a_block_rule_and_ending_it_does_not_start_the_rule(self):
        want = {HUB: {AGY}, TEAM: {AGY, PLATFORM}}
        for projects, expected, after in ((None, {HUB: {AGY}, TEAM: {AGY}}, {}), ([HUB], want, {TEAM: {AGY, PLATFORM}})):
            for source in ("manual", "model_policy"):
                with self.subTest(projects=projects, source=source):
                    env = self.make()
                    env.store.mutate("user_caps", lambda d, ps=projects, src=source: d.update(
                        rules={APP: {"type": "block", "services": [AGY, PLATFORM], "projects": None}},
                        blocks={APP: {"services": [AGY], "projects": ps, "reason": "x", "source": src}}))
                    for _ in range(2):
                        env.enforce()
                        # No model rule stands behind the model block, so the first run ends it.
                        self.assertEqual(env.denied().get(APP, {}), expected if source == "manual" else after)
                    row = env.rows()[APP]
                    self.assertTrue(row["confirmation_pending"])
                    env.store.mutate("user_caps", lambda d: d.update(blocks={}))    # it expired or its rule only alerts now
                    for _ in range(2):
                        env.enforce()
                        self.assertEqual(env.denied().get(APP, {}), after)
                    view = caps.get_user_cap(env.ctx(email=APP))["rule"]
                    self.assertEqual((view["type"], view["services"], view["projects"], view["effective_projects"]),
                                     ("block", [AGY, PLATFORM], None, sorted(after)))
                    self.asks(env, lambda **k: env.put_cap(APP, type="block", services=[AGY, PLATFORM], **k), APP)
                    env.enforce()
                    self.assertEqual(env.denied()[APP], {HUB: {AGY, PLATFORM}, TEAM: {AGY, PLATFORM}})

    def test_a_suspension_keeps_its_services_when_the_list_changed_before_the_upgrade(self):
        live = {HUB: {GE, PLATFORM}, TEAM: {GE, PLATFORM}}
        env = self.upgraded(live, suspensions={APP: {"email": APP, "since": "2026-12-20T00:00:00Z", "until": None,
                                                     "trigger": "auto", "projects": None, "reasons": ["requests"],
                                                     "usage": {}}})
        env.store.mutate("policy", lambda d: d.update(policy={"default_block_services": [AGY]}))
        for _ in range(3):
            env.enforce()
            self.assertEqual(env.denied()[APP], live, "neither more nor less until it ends")
        self.assertFalse(env.rows()[APP]["confirmation_pending"])
        caps.unblock_user(env.ctx({}, email=APP))
        env.enforce()
        self.assertNotIn(APP, env.denied())

    def test_a_rule_that_decided_keeps_blocking(self):
        env = self.upgraded({})
        env.enforce()
        self.assertEqual(env.denied()[APP][HUB], {AGY, PLATFORM})
        self.assertFalse(env.rows()[APP]["confirmation_pending"])


class OldEnforcerTests(_Base):
    def test_a_lower_default_cap_needs_the_current_job(self):
        env = self.make(caps_cfg={"enforcement_job": "projects/test-ai-project/locations/us-central1/jobs/enf"},
                        policy={"cost_cap": 10})
        for body in ({"cost_cap": 5}, {"request_cap": 5}, {"project_defaults": {HUB: {"cost_cap": 1}}}):
            with self.assertRaises(ApiError) as caught:
                env.put_policy(**body)
            self.assertEqual(caught.exception.code, "enforcer_not_ready", body)
        self.assertEqual(caps.effective_policy(env.ctx())["cost_cap"], 10)


if __name__ == "__main__":
    unittest.main()
