"""1.9.0: what a limit does to a person and to a service account (invariants P2, P5, P6, P7, P8), and the upgrade.

`check_invariants` runs after every IAM write of every test here: it reads the raw deny policies and the raw stored
documents and fails when a service account is denied without a record that allows it."""

from __future__ import annotations

import unittest

from tests.unit.sa_caps_support import (AGY, ALICE, APP, BATCH, BOB, COMPUTE, CONFIRM, GE, HUB, PLATFORM, TEAM, Env,
                                        check_invariants, watch)
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import caps, groups, spend_caps, user_model_rules

LAYOUTS = ({"attachment": "projects"}, {"attachment": "org"}, {"attachment": "projects", "sharded": True},
           {"attachment": "org", "sharded": True})


class _Base(unittest.TestCase):
    def make(self, **kwargs) -> Env:
        env = Env(**kwargs)
        self.addCleanup(env.close)
        violations = watch(env)
        self.addCleanup(lambda: self.assertEqual(violations, []))
        return env

    def fails(self, code: str, fn, *args, **kwargs) -> ApiError:
        with self.assertRaises(ApiError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.message)
        return caught.exception


class DefaultCapTests(_Base):
    """P2: default caps and project defaults never deny a service account in explicit_only."""

    def test_default_caps_alert_on_service_accounts_and_deny_people_in_every_layout(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                env = self.make(policy={"cost_cap": 1.0, "request_cap": 3}, **layout)
                for who in (ALICE, APP, COMPUTE):
                    env.use(who, requests=10)
                env.enforce()
                self.assertEqual(env.denied_people(), {ALICE})
                row = env.rows()[APP]
                self.assertTrue(row["over_cap"], "the limit still applies and is reported")
                self.assertEqual(row["on_limit"], "notify")
                self.assertEqual(row["enforcement_status"], "none")

    def test_nothing_stored_means_explicit_only_for_an_upgraded_install(self):
        env = self.make(policy={"cost_cap": 1.0})
        self.assertEqual(caps.get_policy(env.ctx())["service_account_caps"], "explicit_only")

    def test_project_defaults(self):
        env = self.make(policy={"project_defaults": {HUB: {"cost_cap": 1.0}}})
        for who in (ALICE, APP):
            env.use(who, requests=10)
        env.enforce()
        self.assertEqual(set(env.denied()), {ALICE})

    def test_manual_mode_puts_people_in_review_only(self):
        env = self.make(mode="manual", policy={"cost_cap": 1.0})
        for who in (ALICE, APP):
            env.use(who, requests=10)
        plan = env.enforce()["plan"]
        self.assertEqual(plan["review"], [ALICE])
        self.assertEqual(env.denied(), {})

    def test_inherit_needs_confirmation_and_then_denies(self):
        env = self.make(policy={"cost_cap": 1.0})
        for who in (ALICE, APP):
            env.use(who, requests=10)
        err = self.fails("service_account_confirmation_required", env.put_policy, service_account_caps="inherit")
        self.assertIn(APP, str(err.details))
        env.put_policy(service_account_caps="inherit", **CONFIRM)
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE, APP})
        # Lowering a default while inherit is on reaches service accounts too: asked again.
        self.fails("service_account_confirmation_required", env.put_policy, cost_cap=0.5)
        env.put_policy(service_account_caps="explicit_only")
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE})

    def test_usage_event_path_alerts_only(self):
        from tests.unit.support import make_vertex_entry
        env = self.make(policy={"request_cap": 1})
        for who, key in ((APP, "principal"), (ALICE, "user")):
            env.event(make_vertex_entry(insert_id="e-" + who, **{key: who}))
        self.assertEqual(env.denied_people(), {ALICE})


class OnLimitTests(_Base):
    def test_each_action_for_a_person_and_an_account_in_both_modes(self):
        for mode in ("auto", "manual"):
            for who in (ALICE, APP):
                for action in ("notify", "review", "block", None):
                    with self.subTest(mode=mode, who=who, action=action):
                        env = self.make(mode=mode)
                        env.use(who, requests=3)
                        body = {"type": "limit", "request_cap": 2}
                        if action:
                            body["on_limit"] = action
                        env.put_cap(who, **dict(body, **CONFIRM))
                        plan = env.enforce()["plan"]
                        expect = action or ("notify" if who == APP else "block" if mode == "auto" else "review")
                        self.assertEqual(who in env.denied(), expect == "block")
                        self.assertEqual(who in plan["review"], expect == "review")
                        self.assertEqual(env.rows()[who]["on_limit"], expect)

    def test_replacing_a_blocking_rule_without_an_action_is_reported(self):
        env = self.make()
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.put_cap(APP, type="limit", request_cap=2)
        self.assertIn("on_limit_defaulted_to_notify", str(env.last.warnings))

    def test_notify_only_backend_always_wins(self):
        env = self.make(caps_cfg={"enforcement_backend": "notify_only"})
        env.use(ALICE, requests=3)
        env.put_cap(ALICE, type="limit", request_cap=2, on_limit="block")
        env.enforce()
        self.assertEqual(env.denied(), {})

    def test_actions_per_amount_do_not_influence_each_other(self):
        env = self.make()
        env.use(ALICE, requests=4, project=TEAM)
        env.use(ALICE, requests=4, project=HUB)
        env.put_cap(ALICE, type="limit", request_cap=2, on_limit="notify",
                    project_caps={TEAM: {"request_cap": 3, "on_limit": "block"}})
        env.enforce()
        self.assertEqual(set(env.denied()[ALICE]), {TEAM}, "only the project whose amount blocks")

    def test_service_caps_deny_one_service_only(self):
        env = self.make()
        env.use(ALICE, requests=4, service=PLATFORM)
        env.use(ALICE, requests=4, service=AGY)
        env.put_cap(ALICE, type="limit", on_limit="block",
                    service_caps={PLATFORM: {"request_cap": 3}, AGY: {"request_cap": 100}})
        env.enforce()
        self.assertEqual({s for v in env.denied()[ALICE].values() for s in v}, {PLATFORM})
        view = env.rows()[ALICE]["service_caps"]
        self.assertEqual({c["service"]: c["over_cap"] for c in view}, {PLATFORM: True, AGY: False})

    def test_metered_services_change_what_is_counted_for_that_rule_only(self):
        env = self.make()
        for who in (ALICE, BOB):
            env.use(who, requests=3, service=PLATFORM)
            env.use(who, requests=3, service=AGY)
        env.put_cap(ALICE, type="limit", request_cap=5, on_limit="block", metered_services=[AGY])
        env.put_cap(BOB, type="limit", request_cap=5, on_limit="block")
        env.enforce()
        self.assertEqual(env.denied_people(), {BOB})
        self.assertEqual(env.rows()[ALICE]["usage"]["requests"], 3, "the caps row shows what counts toward the limit")
        from usage_caps_api.services import usage
        ctx = env.ctx(params={"range": "30d"})
        report = {r["email"]: r["requests"] for r in usage.list_user_usage(ctx)["data"]}
        self.assertEqual((report[ALICE], report[BOB]), (6, 6), "a rule never changes the usage report")

    def test_response_never_shows_the_storage_form(self):
        env = self.make()
        env.put_cap(ALICE, type="limit", cost_cap=5, on_limit="notify")
        stored = env.store.load("user_caps")[0]["rules"][ALICE]
        self.assertEqual((stored["type"], stored["effective_type"]), ("allow", "limit"),
                         "a 1.8.x reader must not turn notify into a block")
        row = env.rows()[ALICE]
        self.assertEqual(row["rule"]["type"], "limit")
        self.assertNotIn("effective_type", str(row))
        listing = caps.list_user_caps(env.ctx())
        self.assertNotIn("effective_type", str(listing))

    def test_validation(self):
        env = self.make()
        for body in ({"on_limit": "stop"}, {"on_limit": True}, {"service_caps": {"unknown": {"cost_cap": 1}}},
                     {"service_caps": {PLATFORM: {"cost_cap": -1}}}, {"service_caps": []},
                     {"metered_services": ["x"]}, {"metered_services": "gemini_platform"},
                     {"project_caps": {TEAM: {"cost_cap": 1, "on_limit": "later"}}}):
            with self.subTest(body=body):
                with self.assertRaises(ApiError) as caught:
                    env.put_cap(ALICE, **dict({"type": "limit", "cost_cap": 5}, **body))
                self.assertEqual(caught.exception.status, 400)


class ConfirmationTests(_Base):
    """P7: every write that can deny a service account needs the flag; the refusal saves nothing."""

    def test_user_rule_block_and_model_rule(self):
        env = self.make()
        env.use(APP, requests=2)
        cases = {
            "rule": lambda **k: env.put_cap(APP, type="limit", cost_cap=1, on_limit="block", **k),
            "block_rule": lambda **k: env.put_cap(APP, type="block", **k),
            "service_cap": lambda **k: env.put_cap(APP, type="limit", service_caps={PLATFORM: {
                "cost_cap": 1, "on_limit": "block"}}, **k),
            "block": lambda **k: caps.block_user(env.ctx(dict({"reason": "x"}, **k), email=APP)),
            "model": lambda **k: user_model_rules.put_user_rule(env.ctx(dict({
                "mode": "deny_list", "models": ["gemini-test-pro"], "on_violation": "block_service"}, **k), email=APP)),
        }
        for name, call in cases.items():
            with self.subTest(path=name):
                before = [env.store.load(d)[0] for d in ("user_caps", user_model_rules.RULES_DOC)]
                err = self.fails("service_account_confirmation_required", call)
                self.assertEqual(err.status, 409)
                self.assertIn(APP, str(err.details))
                self.assertEqual([env.store.load(d)[0] for d in ("user_caps", user_model_rules.RULES_DOC)], before)
                call(**CONFIRM)
        self.fails("bad_request", env.put_cap, APP, type="limit", cost_cap=1, on_limit="block",
                   confirm_service_account_impact="yes")

    def test_people_and_harmless_rules_are_not_asked(self):
        env = self.make()
        env.put_cap(ALICE, type="limit", cost_cap=1, on_limit="block")
        env.put_cap(APP, type="limit", cost_cap=1, on_limit="notify")
        env.put_cap(APP, type="allow")

    def test_group_block_is_confirmed_per_account(self):
        env = self.make()
        env.group("g1", [ALICE, APP])
        body = {"type": "limit", "request_cap": 1, "on_limit": "block", "service_account_action": "block"}
        self.fails("service_account_confirmation_required", groups.put_group_cap, env.ctx(dict(body), group_id="g1"))
        groups.put_group_cap(env.ctx(dict(body, **CONFIRM), group_id="g1"))
        for who in (ALICE, APP, BATCH):
            env.use(who, requests=2)
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE, APP})
        # A later member joins without the flag: accepted, reported, not denied.
        res = groups.update_members(env.ctx({"add": [BATCH]}, group_id="g1"))
        self.assertIn(BATCH, res["unconfirmed_service_accounts"])
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE, APP})
        # Leaving drops the confirmation; coming back without the flag does not bring the block back.
        groups.update_members(env.ctx({"remove": [APP]}, group_id="g1"))
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE})
        groups.update_members(env.ctx({"add": [APP]}, group_id="g1"))
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE})
        groups.update_members(env.ctx(dict({"remove": [APP]}), group_id="g1"))
        groups.update_members(env.ctx(dict({"add": [APP]}, **CONFIRM), group_id="g1"))
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE, APP})

    def test_group_default_is_notify_and_skip_leaves_the_pool(self):
        env = self.make()
        env.group("pool", [ALICE, APP], type="limit", request_cap=5, pool="shared", on_limit="block")
        env.use(ALICE, requests=1)
        env.use(APP, requests=6)
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE}, "notify: the account's usage counts, it is not denied itself")
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 5, "pool": "shared", "on_limit": "block",
                                      "service_account_action": "skip"}, group_id="pool"))
        env.enforce()
        self.assertEqual(env.denied(), {}, "skip: the account's usage does not use up the pool of the people")

    def test_group_model_rule_only_notifies_for_accounts(self):
        env = self.make()
        env.group("g1", [ALICE, APP])
        groups.put_group_model_rule(env.ctx({"mode": "deny_list", "models": ["gemini-test-pro"], "on_violation": "block_service"},
                                            group_id="g1"))
        for who in (ALICE, APP):
            env.use(who, requests=2)
        user_model_rules.evaluate_all(env.ctx(), dry_run=False)
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE})

    def test_project_hard_cap(self):
        env = self.make()
        env.use(APP, requests=5)
        err = self.fails("service_account_confirmation_required", spend_caps.put_project_cap,
                         env.ctx({"amount": 1, "action": "hard_cap"}, project_id=HUB))
        self.assertIn(APP, str(err.details))
        self.assertEqual(env.store.load(spend_caps.PROJECT_CAPS_DOC)[0].get("projects") or {}, {})

    def test_enforcer_not_ready_refuses_what_an_old_job_would_misread(self):
        env = self.make(caps_cfg={"enforcement_job": "projects/test-ai-project/locations/us-central1/jobs/enf"})
        err = self.fails("enforcer_not_ready", env.put_cap, ALICE, type="limit", cost_cap=1, on_limit="notify")
        self.assertEqual(err.details["enforcer"]["reason"], "job_never_ran")
        self.assertEqual(env.store.load("user_caps")[0].get("rules") or {}, {})


class PolicyRevisionTests(_Base):
    def test_stale_revision_is_refused(self):
        env = self.make()
        rev = caps.get_policy(env.ctx())["policy_revision"]
        env.put_policy(cost_cap=5, if_policy_revision=rev)
        self.fails("policy_revision_mismatch", env.put_policy, cost_cap=1, if_policy_revision=rev)
        self.assertEqual(caps.get_policy(env.ctx())["cost_cap"], 5)


class UpgradeTests(_Base):
    """Documents as 1.8.2 left them."""

    def legacy(self, env: Env, **sections):
        def save(doc):
            for key, value in sections.items():
                doc.setdefault(key, {}).update(value)
        env.store.mutate("user_caps", save)

    def suspend_as_182(self, env: Env, *people):
        """Live denials + suspension records written by 1.8.2 for default caps."""
        from usage_caps_api.services import enforcers
        from tests.unit.sa_caps_support import uri
        env.gcp.on_write = None
        ctx = env.ctx()
        state = enforcers.read_state(ctx, fresh=True)
        enforcers.apply(ctx, state, {uri(p): frozenset([AGY, PLATFORM]) for p in people}, dry_run=False)
        self.legacy(env, suspensions={p: {"email": p, "since": "2026-12-20T00:00:00Z", "until": None, "trigger": "auto",
                                          "projects": None, "reasons": ["cost"], "usage": {}} for p in people})
        self.assertEqual(env.denied_people(), set(people))
        watch(env, env.violations)

    def test_account_held_by_a_default_cap_is_released_by_the_first_run_even_without_telemetry(self):
        for telemetry in (True, False):
            with self.subTest(telemetry=telemetry):
                env = self.make(policy={"cost_cap": 1.0})
                for who in (ALICE, APP):
                    env.use(who, requests=10)
                self.suspend_as_182(env, ALICE, APP)
                if not telemetry:
                    env.gcp.log_entries.clear()
                env.enforce()
                self.assertEqual(env.denied_people(), {ALICE})
                events = [e.get("action") for e in audit_events(env)]
                self.assertIn("service_account.released", events)

    def test_legacy_account_rule_follows_the_mode_and_is_never_read_as_an_explicit_block(self):
        rule = {APP: {"email": APP, "type": "limit", "request_cap": 2, "token_cap": None, "cost_cap": None,
                      "services": [AGY, PLATFORM], "reason": "", "updated_at": "2026-12-01T00:00:00Z"}}
        for mode, denied in (("manual", set()), ("auto", {APP})):
            with self.subTest(mode=mode):
                env = self.make(mode=mode)
                self.legacy(env, rules=rule)
                env.use(APP, requests=3)
                plan = env.enforce()["plan"]
                self.assertEqual(env.denied_people(), denied)
                self.assertEqual(APP in plan["review"], mode == "manual")
                check_invariants(env)

    def test_group_accounts_of_182_become_notify_and_the_round_trip_loses_nobody(self):
        env = self.make()
        env.store.mutate("groups", lambda d: d.update(groups={"g1": {
            "id": "g1", "name": "Team", "members": [ALICE, APP], "excluded": [], "priority": 100,
            "created_at": "2026-12-01T00:00:00Z"}}))
        self.legacy(env, group_rules={"g1": {"type": "limit", "request_cap": 1, "pool": "per_member",
                                             "services": [AGY, PLATFORM]}})
        for who in (ALICE, APP):
            env.use(who, requests=3)
        self.suspend_as_182(env, ALICE, APP)
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE})
        view = groups.get_group(env.ctx(group_id="g1"))
        self.assertEqual(sorted(view["members"]), sorted([ALICE, APP]))
        groups.patch_group(env.ctx({"members": view["members"]}, group_id="g1"))
        again = groups.get_group(env.ctx(group_id="g1"))
        self.assertEqual(sorted(again["members"]), sorted([ALICE, APP]))
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE})
        doc = env.store.load("groups")[0]["groups"]["g1"]
        self.assertNotIn(APP, doc["members"], "an older reader must not see the account as a member it may deny")

    def test_people_keep_their_plan(self):
        env = self.make(policy={"cost_cap": 1.0})
        self.legacy(env, rules={BOB: {"type": "limit", "request_cap": 2, "services": [AGY]}})
        env.use(ALICE, requests=10)
        env.use(BOB, requests=3)
        env.enforce()
        self.assertEqual(env.denied()[ALICE][HUB], {AGY, PLATFORM})
        self.assertEqual(env.denied()[BOB][HUB], {AGY})

    def test_turning_subjects_off_while_an_account_is_denied_releases_it(self):
        env = self.make()
        env.use(APP, requests=3)
        env.use(ALICE, requests=3)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.put_cap(ALICE, type="limit", request_cap=2)
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE, APP})
        from usage_caps_api import identity
        env.app.config["hub"]["service_account_subjects"] = False
        identity.configure(service_account_subjects=False, protected=identity.control_plane_accounts())
        res = env.enforce()
        self.assertFalse(res["plan"]["aborted"], res["plan"].get("abort_reason"))
        self.assertEqual(env.denied_people(), {ALICE})


class ServiceListChangeTests(_Base):
    """P5: adding a service while somebody is suspended reaches them; a mismatch that existed at the upgrade does not."""

    def test_added_service_is_extended_and_removed_service_is_lifted(self):
        env = self.make(services=[AGY], policy={"request_cap": 2})
        env.use(ALICE, requests=3, service=AGY)
        env.enforce()
        self.assertEqual(env.denied()[ALICE][HUB], {AGY})
        env.put_policy(default_block_services=[AGY, GE])
        plan = env.enforce()["plan"]
        self.assertEqual(plan["extend"], [ALICE])
        self.assertEqual(env.denied()[ALICE][HUB], {AGY, GE})
        env.put_policy(default_block_services=[GE])
        env.enforce()
        self.assertEqual(env.denied()[ALICE][HUB], {GE})

    def test_a_confirmed_group_member_follows_a_shorter_list_and_never_a_longer_one(self):
        env = self.make(services=[AGY, PLATFORM])
        env.group("g1", [APP], type="limit", request_cap=2, on_limit="block", service_account_action="block", **CONFIRM)
        env.use(APP, requests=3)
        env.enforce()
        self.assertEqual(env.denied()[APP][HUB], {AGY, PLATFORM})
        env.put_policy(default_block_services=[AGY])
        env.enforce()
        self.assertEqual(env.denied()[APP][HUB], {AGY})
        with self.assertRaises(ApiError):       # platform again: more than it can be denied now
            env.put_policy(default_block_services=[AGY, PLATFORM, GE])
        env.put_policy(default_block_services=[AGY, PLATFORM, GE], **CONFIRM)
        env.enforce()
        self.assertEqual(env.denied()[APP][HUB], {AGY, PLATFORM}, "only what was confirmed for the member")
        env.put_policy(default_block_services=[GE])
        env.enforce()
        self.assertNotIn(APP, env.denied())

    def test_mismatch_from_before_the_upgrade_is_reported_only(self):
        env = self.make(services=[AGY], policy={"request_cap": 2})
        env.use(ALICE, requests=3, service=AGY)
        env.enforce()
        env.store.mutate("user_caps", lambda d: d["suspensions"][ALICE].pop("services", None))
        env.store.mutate("policy", lambda d: d["policy"].update(default_block_services=[AGY, GE]))
        env.enforce()
        self.assertEqual(env.denied()[ALICE][HUB], {AGY})
        self.assertEqual(env.rows()[ALICE]["unapplied_services"], [GE])


class DegradedTests(_Base):
    def test_iam_outage_keeps_the_state_and_the_next_run_completes(self):
        env = self.make(policy={"cost_cap": 1.0})
        for who in (ALICE, APP):
            env.use(who, requests=10)
        env.gcp.fail = lambda method, _u: GcpError("unavailable", 503, "x") if method != "GET" else None
        env.enforce()
        self.assertEqual(env.denied(), {})
        env.gcp.fail = None
        env.enforce()
        self.assertEqual(env.denied_people(), {ALICE})

    def test_deleted_and_never_existing_accounts_do_not_stop_the_others(self):
        env = self.make()
        env.use(ALICE, requests=3)
        env.use(APP, requests=3)
        env.put_cap(ALICE, type="limit", request_cap=2)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.enforce()
        from tests.unit.sa_caps_support import uri
        plain, gone = uri(APP), "deleted:" + uri(APP) + "?uid=123456789012345678901"
        for pol in env.gcp.deny_policies.values():
            for rule in pol.get("rules") or []:
                rule["denyRule"]["deniedPrincipals"] = [gone if p == plain else p
                                                        for p in rule["denyRule"]["deniedPrincipals"]]
        env.use(BOB, requests=3)
        env.put_cap(BOB, type="limit", request_cap=2)
        res = env.enforce()
        self.assertFalse(res["plan"]["aborted"], res["plan"].get("abort_reason"))
        self.assertLessEqual({ALICE, BOB}, env.denied_people())


def audit_events(env: Env) -> list[dict]:
    from usage_caps_api.services import audit
    return audit.list_audit_logs(env.ctx(params={"limit": "200"}))["data"]


if __name__ == "__main__":
    unittest.main()
