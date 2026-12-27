"""1.9.0: batch prediction permission, project hard caps that exempt service accounts, and how calls are counted."""

from __future__ import annotations

import copy
import datetime as dt
import unittest

from tests.unit.sa_caps_support import (AGENT, ALICE, APP, BOB, CONFIRM, CONSOLE, ENFORCER, HUB, ORG, PLATFORM, RUNTIME,
                                        TEAM, Env, uri, watch)
from tests.unit.support import make_audit_entry, make_vertex_entry
from usage_caps_api import identity
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import caps, enforcers, governance_cycle, limits, spend_caps, usage

BATCH_PERM = "aiplatform.googleapis.com/batchPredictionJobs.create"
PREDICT_PERM = "aiplatform.googleapis.com/endpoints.predict"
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


def platform_rules(env: Env) -> list[set]:
    """Denied permissions of every rule that blocks Gemini Platform, in user policies and project cap policies."""
    return [set(rule["denyRule"]["deniedPermissions"]) for pol in env.gcp.deny_policies.values()
            for rule in pol.get("rules") or [] if PREDICT_PERM in rule["denyRule"]["deniedPermissions"]]


class BatchPermissionTests(_Base):
    def blocked(self, **kwargs) -> Env:
        env = self.make(policy={"request_cap": 2}, **kwargs)
        env.use(ALICE, requests=3)
        env.enforce()
        self.assertIn(ALICE, env.denied())
        return env

    def test_off_by_default_and_never_written(self):
        env = self.blocked()
        self.assertFalse(caps.get_policy(env.ctx())["block_batch_prediction"])
        self.assertTrue(platform_rules(env))
        self.assertFalse(any(BATCH_PERM in perms for perms in platform_rules(env)))
        self.assertEqual(caps.get_policy(env.ctx())["batch_prediction_block"]["complete"], True)

    def test_on_and_off_rewrite_everything_in_every_layout(self):
        for layout in LAYOUTS:
            with self.subTest(layout=layout):
                env = self.blocked(**layout)
                spend_caps.put_project_cap(env.ctx(dict({"amount": 0.5, "action": "hard_cap"}, **CONFIRM), project_id=HUB))
                self.assertGreaterEqual(len(platform_rules(env)), 2, "a user policy and a project cap policy")
                out = env.put_policy(block_batch_prediction=True, **CONFIRM)
                self.assertTrue(all(BATCH_PERM in perms for perms in platform_rules(env)), platform_rules(env))
                self.assertTrue(out["batch_prediction_block"]["complete"], out["batch_prediction_block"])
                self.assertEqual(env.denied_people(), {ALICE}, "the same people, one more permission")
                env.use(BOB, requests=3)
                env.enforce()
                self.assertTrue(all(BATCH_PERM in perms for perms in platform_rules(env)), "new denials follow the setting")
                out = env.put_policy(block_batch_prediction=False)
                self.assertFalse(any(BATCH_PERM in perms for perms in platform_rules(env)))
                self.assertTrue(out["batch_prediction_block"]["complete"])
                self.assertEqual(env.denied_people(), {ALICE, BOB})

    def test_complete_only_after_everything_was_really_rewritten(self):
        env = self.blocked()
        env.put_policy(block_batch_prediction=True)
        env.gcp.fail = lambda method, _u: GcpError("unavailable", 503, "x") if method != "GET" else None
        out = env.put_policy(block_batch_prediction=False)
        self.assertFalse(out["batch_prediction_block"]["complete"], "a rollback to 1.8.x would not be safe yet")
        env.gcp.fail = None
        env.enforce()
        governance_cycle.run(env.ctx(), dry_run=False, trigger="scheduler")
        self.assertFalse(any(BATCH_PERM in perms for perms in platform_rules(env)))
        self.assertTrue(caps.get_policy(env.ctx())["batch_prediction_block"]["complete"])

    def test_a_reader_of_either_form_sees_the_same_denials(self):
        env = self.blocked()
        without = env.denied()
        env.put_policy(block_batch_prediction=True)
        ctx = env.ctx()
        state = enforcers.read_state(ctx, fresh=True)
        self.assertTrue(state.readable, "the policy with the batch permission is ours, not a foreign one")
        self.assertEqual(env.denied(), without)

    def test_needs_confirmation_when_an_account_is_blocked_and_a_current_enforcer(self):
        env = self.make()
        env.use(APP, requests=3)
        env.put_cap(APP, type="limit", request_cap=2, on_limit="block", **CONFIRM)
        env.enforce()
        err = self.fails("service_account_confirmation_required", env.put_policy, block_batch_prediction=True)
        self.assertIn(APP, str(err.details))
        env.put_policy(block_batch_prediction=True, **CONFIRM)
        old = self.make(caps_cfg={"enforcement_job": "projects/test-ai-project/locations/us-central1/jobs/enf"})
        self.fails("enforcer_not_ready", old.put_policy, block_batch_prediction=True)
        self.fails("bad_request", old.put_policy, block_batch_prediction="yes")


class ProjectCapTests(_Base):
    def policy_of(self, env: Env) -> dict:
        found = [p for u, p in env.gcp.deny_policies.items() if u.endswith(enforcers.PROJECT_CAP_POLICY_ID)]
        self.assertEqual(len(found), 1)
        return found[0]

    def put(self, env: Env, **body):
        return spend_caps.put_project_cap(env.ctx(dict({"amount": 1, "action": "hard_cap"}, **body), project_id=HUB))

    def test_exempt_uses_the_organization_set_and_stays_visible(self):
        env = self.make(attachment="org")
        env.use(ALICE, requests=5)
        env.use(APP, requests=5)
        self.put(env, service_accounts="exempt")
        exceptions = self.policy_of(env)["rules"][0]["denyRule"]["exceptionPrincipals"]
        self.assertIn("principalSet://cloudresourcemanager.googleapis.com/organizations/%s/type/ServiceAccount" % ORG,
                      exceptions)
        for sa in (RUNTIME, ENFORCER):
            self.assertIn(uri(APP).replace(APP, sa), exceptions)
        row = next(r for r in spend_caps.list_project_caps(env.ctx())["data"] if r["project_id"] == HUB)
        self.assertEqual(row["configured"]["service_accounts"], "exempt")
        self.assertEqual(row["configured"]["action"], "hard_cap", "the storage form is not shown")
        listed = {i["email"]: i for i in row["exempt_identities"]}
        self.assertEqual(listed[APP]["reason"], "service_accounts_exempt")
        self.assertGreater(listed[APP]["current_spend"], 1, "it spends past the cap, so its spend is shown")
        stored = env.store.load(spend_caps.PROJECT_CAPS_DOC)[0]["projects"][HUB]
        self.assertEqual((stored["action"], stored["effective_action"]), ("notify", "hard_cap"))

    def test_exempt_is_not_offered_without_an_organization(self):
        env = self.make()
        with self.assertRaises(ApiError) as caught:
            self.put(env, service_accounts="exempt")
        self.assertIn(caught.exception.status, (400, 422))
        self.assertEqual(env.store.load(spend_caps.PROJECT_CAPS_DOC)[0].get("projects") or {}, {})

    def test_block_needs_confirmation_only_when_it_adds_risk(self):
        env = self.make()
        env.use(APP, requests=5)
        self.fails("service_account_confirmation_required", self.put, env)
        self.put(env, **CONFIRM)
        self.assertNotIn(CONSOLE, str(self.policy_of(env)))
        self.put(env, amount=50)
        self.fails("service_account_confirmation_required", self.put, env, amount=1)

    def test_a_cap_saved_by_1_8_2_keeps_its_effect(self):
        env = self.make()
        env.use(ALICE, requests=5)
        other = AGENT.replace("123456789012", "999999999999")
        env.use(other, requests=1)      # L4-13: cross-project Google-managed service agents are unconditionally exempt
        env.use(APP, requests=1)        # customer SA stays blocked under legacy 1.8.2 record (no service_accounts key)
        env.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update(projects={HUB: {
            "project_id": HUB, "monthly_usd": 1.0, "amount": 1.0, "currency": "USD", "action": "hard_cap",
            "services": [PLATFORM], "exceptions": [], "updated_at": "2026-12-01T00:00:00Z"}}))
        spend_caps.enforce_project_caps(env.ctx(), dry_run=False)
        deny = self.policy_of(env)["rules"][0]["denyRule"]
        self.assertEqual(deny["deniedPrincipals"], ["principalSet://goog/public:all"])
        self.assertNotIn("type/ServiceAccount", str(deny))
        self.assertNotIn(APP, str(deny))
        self.assertIn(other, str(deny))
        row = next(r for r in spend_caps.list_project_caps(env.ctx())["data"] if r["project_id"] == HUB)
        self.assertIn(other, [i["email"] for i in row["exempt_identities"]])
        self.assertNotIn(APP, [i["email"] for i in row["exempt_identities"]])
        self.assertEqual(deny["deniedPermissions"], [PREDICT_PERM])


def audit(email, method, *, operation=None, code=None, subject=None, ts=None) -> dict:
    entry = make_audit_entry(email, ts=ts)
    entry["protoPayload"]["methodName"] = "google.cloud.aiplatform.v1.PredictionService." + method
    if operation:
        entry["operation"] = dict(operation, producer="aiplatform.googleapis.com")
    if code:
        entry["protoPayload"]["status"] = {"code": code, "message": "denied"}
    if subject:
        entry["protoPayload"]["authenticationInfo"] = {"principalSubject": subject}
    return entry


AGENT_IDENTITY = ("principal://agents.global.org-123456789012.system.id.goog/resources/aiplatform/projects/123456789012/"
                  "locations/us-central1/reasoningEngines/1234567890")


class CountingTests(_Base):
    def collect(self, env: Env):
        now = dt.datetime.now(dt.timezone.utc)
        return usage.collect_usage(env.ctx(), now - dt.timedelta(days=1), now + dt.timedelta(minutes=1), fresh=True)

    def test_a_streaming_call_is_one_call(self):
        first = usage.parse_audit_entry(audit(ALICE, "StreamGenerateContent", operation={"id": "7", "first": True}))
        last = usage.parse_audit_entry(audit(ALICE, "StreamGenerateContent", operation={"id": "7", "last": True}))
        plain = usage.parse_audit_entry(audit(ALICE, "GenerateContent"))
        self.assertEqual((first["requests"], last, plain["requests"]), (1, None, 1))
        for method in ("GetBatchPredictionJob", "CreateBatchPredictionJob", "GetReasoningEngine", "CountTokens"):
            self.assertIsNone(usage.parse_audit_entry(audit(ALICE, method)), method)

    def test_calls_without_a_token_count_are_reported_not_ignored(self):
        env = self.make()
        env.use(APP, requests=1)
        env.gcp.log_entries += [
            audit(APP, "ChatCompletions", operation={"id": "1", "first": True}),
            audit(APP, "ChatCompletions", operation={"id": "1", "last": True}),
            audit(APP, "Predict"), audit(APP, "Predict", code=7), audit(ALICE, "ChatCompletions")]
        res = self.collect(env)
        self.assertEqual(usage.unmetered_view(res, APP)["by_type"], {"openai_chat": 1, "predict": 1})
        self.assertEqual(usage.unmetered_view(res, ALICE)["total"], 1)
        self.assertEqual(usage.unmetered_view(res, project=HUB)["total"], 3)
        env.put_cap(APP, type="limit", cost_cap=100, on_limit="notify")
        row = env.rows()[APP]
        self.assertTrue(row["amount_incomplete"])
        self.assertEqual(row["unmetered_requests"]["total"], 2)
        self.assertEqual(row["usage"]["requests"], 1, "a request limit does not count them either")

    def test_unknown_is_not_zero(self):
        self.assertIsNone(usage.unmetered_view(usage.UsageResult("x"), ALICE))

    def test_a_call_logged_under_an_account_is_never_charged_to_a_person(self):
        env = self.make()
        now = dt.datetime.now(dt.timezone.utc)
        env.gcp.log_entries += [make_vertex_entry(principal=APP, insert_id="s1", ts=now),
                                make_vertex_entry(principal=AGENT, insert_id="s2", ts=now),
                                make_audit_entry(ALICE, ts=now)]
        res = self.collect(env)
        self.assertNotIn(ALICE, res.users)
        self.assertEqual((res.users[APP]["requests"], res.users[AGENT]["requests"]), (1, 1))

    def test_the_real_principal_shape(self):
        env = self.make()
        entry = make_vertex_entry(insert_id="s1")
        entry["jsonPayload"]["principal"] = {"id": APP, "type": "SERVICE_ACCOUNT"}
        env.gcp.log_entries.append(entry)
        self.assertEqual(self.collect(env).users[APP]["requests"], 1)

    def test_agent_identity_is_nobody_and_not_the_person_next_to_it(self):
        env = self.make()
        now = dt.datetime.now(dt.timezone.utc)
        named = make_vertex_entry(insert_id="s1", ts=now)
        named["jsonPayload"]["principal"] = {"id": AGENT_IDENTITY}
        env.gcp.log_entries += [named, make_audit_entry(ALICE, ts=now)]
        res = self.collect(env)
        self.assertNotIn(ALICE, res.users)
        # The same when the entry names nobody and only the audit log knows the agent.
        env.gcp.log_entries[:] = [make_vertex_entry(insert_id="s2", ts=now),
                                  audit("", "GenerateContent", subject=AGENT_IDENTITY, ts=now)]
        res = self.collect(env)
        self.assertEqual(res.users, {})
        self.assertEqual(identity.principal_type(AGENT_IDENTITY), "agent_identity")
        self.assertIsNone(identity.person_key(AGENT_IDENTITY))
        # A person and an agent in the same minute share it; the person is not charged for both calls.
        env.gcp.log_entries[:] = [make_vertex_entry(insert_id="s3", ts=now), make_vertex_entry(insert_id="s4", ts=now),
                                  audit("", "GenerateContent", subject=AGENT_IDENTITY, ts=now),
                                  make_audit_entry(ALICE, ts=now)]
        self.assertLess(self.collect(env).users[ALICE]["total_tokens"], 2 * 1500)


class RollbackFormTests(unittest.TestCase):
    """What 1.8.x reads from documents written by 1.9.0: never more denials than intended."""

    def test_rules_1_8_cannot_express_look_like_allow(self):
        for rule in ({"type": "limit", "cost_cap": 1, "on_limit": "notify"},
                     {"type": "limit", "cost_cap": 1, "on_limit": "review"},
                     {"type": "limit", "cost_cap": 1, "on_limit": "block", "service_caps": {PLATFORM: {"cost_cap": 1}}},
                     {"type": "limit", "cost_cap": 1, "metered_services": [PLATFORM]},
                     {"type": "limit", "project_caps": {TEAM: {"cost_cap": 1, "on_limit": "notify"}}}):
            stored = limits.encode_rule(copy.deepcopy(rule))
            self.assertEqual((stored["type"], stored["effective_type"]), ("allow", "limit"), rule)
            self.assertEqual(limits.decode_rule(stored), rule)
        for rule in ({"type": "limit", "cost_cap": 1}, {"type": "limit", "cost_cap": 1, "on_limit": "block"},
                     {"type": "block"}, {"type": "allow"}):
            self.assertEqual(limits.encode_rule(rule), rule, "1.8.x understands these")


if __name__ == "__main__":
    unittest.main()
