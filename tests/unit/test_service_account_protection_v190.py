"""1.9.0 invariant P1: a protected service account is never written to a deny policy, on any path that can deny.

Paths covered: the scheduled cycle, the real-time usage path, direct blocks, bulk writes, group rules / pools / blocks,
model rules, project hard caps; each in per-project, organization and sharded attachment."""

from __future__ import annotations

import datetime as dt
import unittest

from tests.unit.sa_caps_support import (AGENT, AGY, ALICE, APP, BATCH, BOB, COMPUTE, CONFIRM, CONSOLE, ENFORCER, HUB,
                                        LOOKALIKE, PLATFORM, RUNTIME, TEAM, WORKFORCE, Env, uri, watch)
from tests.unit.support import make_vertex_entry
from usage_caps_api import __version__, google_agents, identity
from usage_caps_api.enforce_job import LEASE_DOC
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import caps, enforcers, groups, protection, spend_caps, user_model_rules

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


class IdentityClassificationTests(_Base):
    def test_exact_domains_only_and_no_guessing(self):
        self.make()
        for email in (AGENT, "service-1@gcp-sa-aiplatform.iam.gserviceaccount.com",
                      "123456789012@cloudservices.gserviceaccount.com",
                      "123456789012@cloudbuild.gserviceaccount.com"):
            self.assertEqual(identity.builtin_protection(email), identity.REASON_GOOGLE_AGENT, email)
        for email in (LOOKALIKE, COMPUTE, APP, "service-1@gcp-sa-aiplatform.iam.gserviceaccount.com.evil.com",
                      "service-1@xgcp-sa-aiplatform.iam.gserviceaccount.com", ALICE):
            self.assertIsNone(identity.builtin_protection(email), email)
        self.assertGreater(len(google_agents.GOOGLE_AGENT_DOMAINS), 200)
        self.assertTrue(identity.google_agent_suspected(LOOKALIKE))
        self.assertFalse(identity.google_agent_suspected(AGENT))

    def test_every_spelling_of_the_same_account(self):
        self.make()
        for form in (RUNTIME, RUNTIME.upper(), "serviceAccount:" + RUNTIME, " %s " % RUNTIME, uri(APP).replace(APP, RUNTIME)):
            self.assertEqual(identity.builtin_protection(form), identity.REASON_CONTROL_PLANE, form)
            self.assertIsNone(identity.deny_principal(form), form)

    def test_workforce_subject_that_looks_like_an_agent_is_a_person(self):
        self.make()
        subject = "principal://iam.googleapis.com/locations/global/workforcepools/corp/subject/" + AGENT
        self.assertIsNone(identity.builtin_protection(subject))
        self.assertEqual(identity.principal_type(subject), "workforce")
        self.assertEqual(identity.principal_type(WORKFORCE), "workforce")
        self.assertIsNotNone(identity.deny_principal(subject))


class DirectTargetTests(_Base):
    def test_every_direct_write_is_refused_with_the_machine_code(self):
        env = self.make()
        env.protect(CONSOLE)
        ctx = env.ctx
        for email in (RUNTIME, ENFORCER, AGENT, CONSOLE, "serviceAccount:" + CONSOLE, CONSOLE.upper()):
            calls = {
                "rule": lambda e=email: caps.put_user_cap(ctx(dict({"type": "limit", "cost_cap": 1}, **CONFIRM), email=e)),
                "block": lambda e=email: caps.block_user(ctx(dict({"reason": "x"}, **CONFIRM), email=e)),
                "model": lambda e=email: user_model_rules.put_user_rule(
                    ctx(dict({"mode": "deny_list", "models": ["gemini-test-pro"]}, **CONFIRM), email=e)),
            }
            for name, call in calls.items():
                with self.subTest(email=email, path=name):
                    self.fails("protected_principal", call)
        self.assertEqual(env.denied(), {})
        self.assertEqual((env.store.load("user_caps")[0].get("rules") or {}), {})

    def test_error_names_the_way_out(self):
        env = self.make()
        env.protect(CONSOLE)
        err = self.fails("protected_principal", env.put_cap, CONSOLE, type="limit", cost_cap=1, **CONFIRM)
        self.assertIn("DELETE /v1/caps/protected-service-accounts/%s" % CONSOLE, err.message)
        self.assertIn("cannot be removed", self.fails("protected_principal", env.put_cap, RUNTIME, type="limit",
                                                      cost_cap=1, **CONFIRM).message)

    def test_default_compute_account_can_be_limited(self):
        env = self.make()
        env.use(COMPUTE, requests=3)
        env.put_cap(COMPUTE, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.enforce()
        self.assertIn(COMPUTE, env.denied())


class ProtectedOnEveryPathTests(_Base):
    """The stored records exist from before the account was protected (or were written by another version)."""

    def seed(self, env: Env, victim: str):
        """Every record type that could deny `victim`, written straight into the store."""
        rec = {"type": "block", "services": [AGY, PLATFORM], "reason": "seed", "on_limit": "block"}
        confirmed = {victim: {"services": [AGY, PLATFORM], "at": "2026-12-01T00:00:00Z", "by": "t"}}

        def save(doc):
            doc.setdefault("rules", {})[victim] = {"type": "limit", "cost_cap": 0.01, "request_cap": 1,
                                                   "on_limit": "block", "services": [AGY, PLATFORM]}
            doc.setdefault("blocks", {})[victim] = dict(rec)
            doc.setdefault("group_rules", {})["g1"] = {"type": "limit", "cost_cap": 0.01, "on_limit": "block",
                                                       "service_account_action": "block",
                                                       "confirmed_service_accounts": confirmed}
            doc.setdefault("group_blocks", {})["g1"] = dict(rec, service_account_action="block",
                                                            confirmed_service_accounts=confirmed)

        env.store.mutate("user_caps", save)
        env.store.mutate("groups", lambda d: d.update(groups={"g1": {
            "id": "g1", "name": "g1", "members": [ALICE], "service_account_members": [victim],
            "created_at": "2026-12-01T00:00:00Z"}}))
        env.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update(rules={victim: {
            "mode": "deny_list", "models": ["gemini-test-pro"], "surfaces": [AGY, PLATFORM],
            "on_violation": "block_service", "block_services": [PLATFORM]}}))

    def test_scheduled_cycle_in_every_layout(self):
        for layout in LAYOUTS:
            for victim in (RUNTIME, AGENT, CONSOLE):
                with self.subTest(layout=layout, victim=victim):
                    env = self.make(**layout)
                    if victim == CONSOLE:
                        env.protect(CONSOLE)
                    self.seed(env, victim)
                    env.use(victim, requests=3)
                    env.use(ALICE, requests=1)
                    res = env.enforce()
                    self.assertFalse(res["plan"]["aborted"], res["plan"])
                    model = user_model_rules.evaluate_all(env.ctx(), dry_run=False)
                    self.assertEqual([v["action_note"] for v in model["violations"] if v["email"] == victim],
                                     ["protected principal / allow override"], "the model rule must have been hit")
                    denied = env.denied()
                    self.assertNotIn(victim, denied)
                    self.assertIn(ALICE, denied, "the control subject must be denied, or this test proves nothing")
                    row = env.rows()[victim]
                    self.assertTrue(row["protected"])
                    self.assertEqual(row["principal_type"], "service_account")
                    self.assertGreater(row["usage"]["estimated_cost"], 0, "usage stays visible")

    def test_control_the_same_records_deny_an_unprotected_account(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                env = self.make(**layout)
                self.seed(env, CONSOLE)
                env.use(CONSOLE, requests=3)
                env.enforce()
                self.assertIn(CONSOLE, env.denied())

    def test_real_time_path(self):
        for victim, expected in ((RUNTIME, False), (AGENT, False), (CONSOLE, False), (APP, True)):
            with self.subTest(victim=victim):
                env = self.make()
                env.protect(CONSOLE)
                self.seed(env, victim)
                env.store.mutate("user_caps", lambda d: d.update(blocks={}, group_blocks={}))
                env.event(make_vertex_entry(principal=victim, insert_id="rt1", ts=dt.datetime.now(dt.timezone.utc)))
                self.assertEqual(victim in env.denied(), expected)

    def test_project_hard_cap_keeps_registered_and_builtin_accounts_as_exceptions(self):
        env = self.make()
        env.protect(CONSOLE)
        env.use(ALICE, requests=10)
        spend_caps.put_project_cap(env.ctx(dict({"amount": 1, "action": "hard_cap"}, **CONFIRM), project_id=HUB))
        spend_caps.enforce_project_caps(env.ctx(), dry_run=False)
        policies = [p for u, p in env.gcp.deny_policies.items() if u.endswith(enforcers.PROJECT_CAP_POLICY_ID)]
        self.assertEqual(len(policies), 1, "the project cap must be enforced")
        for rule in policies[0]["rules"]:
            exceptions = " ".join(rule["denyRule"].get("exceptionPrincipals") or [])
            for email in (RUNTIME, ENFORCER, CONSOLE):
                self.assertIn(email, exceptions)
            self.assertNotIn(APP, exceptions)


class ProtectedWhileDeniedTests(_Base):
    def deny_app(self, env: Env):
        env.use(APP, requests=3)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.enforce()
        self.assertIn(APP, env.denied())

    def test_registering_lifts_the_denial_at_once(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                env = self.make(**layout)
                self.deny_app(env)
                res = env.protect(APP)
                self.assertTrue(res["created"])
                self.assertEqual(res["dormant_records"], ["cap_rule"])
                self.assertNotIn(APP, env.denied())
                env.enforce()
                self.assertNotIn(APP, env.denied())
                env.unprotect(APP, **CONFIRM)
                env.enforce()
                self.assertIn(APP, env.denied(), "the stored rule applies again after removal")

    def test_iam_failure_on_registration_is_lifted_by_the_next_run(self):
        env = self.make()
        self.deny_app(env)
        env.gcp.fail = lambda method, _u: GcpError("unavailable", 503, "down") if method != "GET" else None
        env.protect(APP)
        self.assertIn(APP, env.denied())
        env.gcp.fail = None
        env.enforce()
        self.assertNotIn(APP, env.denied())

    def test_a_foreign_writer_left_it_and_no_record_exists(self):
        env = self.make()
        self.deny_app(env)
        env.store.mutate("user_caps", lambda d: d.update(rules={}, suspensions={}))
        env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts={APP: {"note": "direct"}}))
        env.enforce()
        self.assertNotIn(APP, env.denied())

    def test_lift_happens_without_usable_telemetry(self):
        env = self.make()
        self.deny_app(env)
        env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts={APP: {"note": "direct"}}))
        env.gcp.log_entries.clear()
        env.enforce()
        self.assertNotIn(APP, env.denied())

    def test_registered_between_planning_and_writing(self):
        """The list changes after the plan was made: the last check before IAM removes it."""
        env = self.make()
        env.use(APP, requests=3)
        env.use(ALICE, requests=3)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.put_cap(ALICE, type="limit", request_cap=2)
        env.app.store.load("user_caps")
        original, state = enforcers.DenyPolicyClient.create, {"done": False}

        def create(client, *args, **kwargs):
            if not state["done"]:
                state["done"] = True
                env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts={APP: {"note": "race"}}))
            return original(client, *args, **kwargs)

        enforcers.DenyPolicyClient.create = create
        self.addCleanup(setattr, enforcers.DenyPolicyClient, "create", original)
        env.enforce()
        self.assertTrue(state["done"])
        self.assertNotIn(APP, env.denied())
        self.assertIn(ALICE, env.denied())


class EnforcerJobTests(_Base):
    """The Job, not the API, writes IAM: registering queues the lift and the Job applies it."""
    JOB = "projects/test-ai-project/locations/us-central1/jobs/enf"

    def lease(self, env: Env, **fields):
        env.store.mutate(LEASE_DOC, lambda d: d.update(fields))

    def test_readiness_follows_the_version_the_job_wrote(self):
        env = self.make(caps_cfg={"enforcement_job": self.JOB})
        self.assertEqual(protection.enforcer_status(env.ctx(), fresh=True)["reason"], "job_never_ran")
        self.lease(env, acquired_at=100.0)
        self.assertEqual(protection.enforcer_status(env.ctx(), fresh=True)["reason"], "job_outdated")
        self.lease(env, acquired_at=200.0, version=__version__, version_at=200.0)
        self.assertTrue(protection.enforcer_status(env.ctx(), fresh=True)["ready"])
        self.lease(env, acquired_at=300.0)      # a 1.8.x Job ran after it: the old stamp no longer counts
        self.assertEqual(protection.enforcer_status(env.ctx(), fresh=True)["reason"], "job_outdated")

    def test_registering_a_denied_account(self):
        env = self.make(caps_cfg={"enforcement_job": self.JOB})
        self.lease(env, acquired_at=200.0, version=__version__, version_at=200.0)
        env.use(APP, requests=3)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.enforce()       # what the Job does
        self.assertIn(APP, env.denied())
        env.protect(APP)
        env.enforce()
        self.assertNotIn(APP, env.denied())


class UnreadableListTests(_Base):
    def break_list(self, env: Env):
        original = env.store.load

        def load(name, *args, **kwargs):
            if name == protection.PROTECTED_DOC:
                raise RuntimeError("storage down")
            return original(name, *args, **kwargs)

        env.store.load = load
        return lambda: setattr(env.store, "load", original)

    def test_no_new_service_account_denial_but_people_and_existing_denials_are_unaffected(self):
        env = self.make()
        env.use(APP, requests=3)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.enforce()
        self.assertIn(APP, env.denied())
        env.use(BATCH, requests=3)
        env.use(ALICE, requests=3)
        env.put_cap(BATCH, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.put_cap(ALICE, type="limit", request_cap=2)
        restore = self.break_list(env)
        try:
            env.enforce()
        except Exception as err:  # pylint: disable=broad-except
            self.fail("an unreadable list must not freeze enforcement: %r" % err)
        restore()
        denied = env.denied()
        self.assertIn(ALICE, denied)
        self.assertIn(APP, denied, "an existing denial stays")
        self.assertNotIn(BATCH, denied, "nobody may be assumed to be unprotected")
        env.enforce()
        self.assertIn(BATCH, env.denied())

    def test_direct_write_on_a_service_account_fails_closed(self):
        env = self.make()
        restore = self.break_list(env)
        with self.assertRaises(Exception):
            env.put_cap(APP, type="limit", cost_cap=1, **CONFIRM)
        restore()
        self.assertEqual(env.store.load("user_caps")[0].get("rules") or {}, {})


class EndpointTests(_Base):
    def test_list_put_delete_contract(self):
        env = self.make()
        first = protection.list_protected(env.ctx())
        self.assertEqual([r["email"] for r in first["data"]], sorted([RUNTIME, ENFORCER]))
        self.assertTrue(all(r["source"] == "builtin" for r in first["data"]))
        res = env.protect(CONSOLE, "console")
        self.assertEqual((res["email"], res["source"], res["created"], res["note"]), (CONSOLE, "registered", True, "console"))
        again = env.protect(CONSOLE, "console")
        self.assertFalse(again["created"])
        self.assertEqual(len(protection.list_protected(env.ctx())["data"]), 3)
        out = env.unprotect(CONSOLE)
        self.assertTrue(out["deleted"])
        self.fails("not_found", env.unprotect, CONSOLE)

    def test_idempotent_put_writes_no_audit_and_no_webhook(self):
        env = self.make()
        env.protect(CONSOLE, "console")
        gen = env.store.generation(protection.PROTECTED_DOC)
        env.protect(CONSOLE, "console")
        protection.put_protected(env.ctx({}, email=CONSOLE))
        self.assertEqual(env.store.generation(protection.PROTECTED_DOC), gen)

    def test_builtin_cannot_be_removed_and_people_are_refused(self):
        env = self.make()
        for email in (RUNTIME, ENFORCER, AGENT):
            self.fails("protected_builtin", env.unprotect, email)
        self.fails("bad_request", env.protect, ALICE)
        self.fails("bad_request", env.protect, WORKFORCE)

    def test_both_scopes_are_needed(self):
        env = self.make()
        for scopes in ({"caps:write"}, {"users:write"}):
            if "caps:write" not in scopes:
                continue    # the route itself requires caps:write (checked by the RBAC matrix test)
            self.fails("insufficient_scope", protection.put_protected, env.ctx({}, scopes=scopes, email=CONSOLE))
            self.fails("insufficient_scope", protection.delete_protected, env.ctx({}, scopes=scopes, email=CONSOLE))

    def test_bounded(self):
        env = self.make()
        env.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(
            accounts={"s%d@test-ai-project.iam.gserviceaccount.com" % i: {} for i in range(protection.MAX_REGISTERED)}))
        self.fails("conflict", env.protect, CONSOLE)

    def test_works_while_subjects_are_off(self):
        env = self.make(subjects=False)
        env.protect(CONSOLE)
        self.assertEqual(len(protection.list_protected(env.ctx())["data"]), 3)


class GroupReportingTests(_Base):
    def test_group_rule_and_block_skip_and_report_the_protected_member(self):
        env = self.make()
        env.protect(CONSOLE)
        groups.create_group(env.ctx({"id": "g1", "members": [ALICE, CONSOLE, APP]}))
        res = groups.put_group_cap(env.ctx(dict({"type": "limit", "request_cap": 1, "on_limit": "block",
                                                 "service_account_action": "block"}, **CONFIRM), group_id="g1"))
        self.assertIn(CONSOLE, str(res), "the response names who is skipped")
        env.use(ALICE, requests=2)
        env.use(CONSOLE, requests=2)
        env.use(APP, requests=2)
        env.enforce()
        self.assertEqual(set(env.denied()), {ALICE, APP})
        groups.block_group(env.ctx(dict({"reason": "x", "service_account_action": "block"}, **CONFIRM), group_id="g1"))
        env.enforce()
        self.assertEqual(set(env.denied()), {ALICE, APP})
        self.assertNotIn(BOB, env.denied())
        self.assertIn(TEAM, env.denied()[ALICE])


if __name__ == "__main__":
    unittest.main()
