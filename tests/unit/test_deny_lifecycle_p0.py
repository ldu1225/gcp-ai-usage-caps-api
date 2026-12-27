"""P0 audit: every path that adds or removes a person from IAM Deny must fully restore at ALL attachment points
(hub + every spoke project), leave no orphan entry, never withhold an explicit admin lift because of telemetry (G3),
and be idempotent.

Covers: manual block / unblock (global, per project, with `until`), double unblock, cap removal / raise (policy, user
rule, group rule) restoring suspended users immediately, block rules (PUT/DELETE /v1/caps/users), group block /
member removal / group deletion, model rules (safe-by-default notify ceiling, finite expiry, leftover legacy blocks,
multiple released blocks), notify_only switch releasing stale entries (user policy + project cap policy), Enforcer Job
break-glass queue, concurrent writers (etag conflict rebase) and folder-scope orphan project entries.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import unittest
import unittest.mock

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import FakeOidcVerifier, LiveTestServer, build_test_app, make_inference_entry, make_test_config
from usage_caps_api import auth, config
from usage_caps_api.services import base as svc_base, caps, enforcers, usage_events, user_model_rules

ADMIN = "gcpai_boot_secret_1234567890"
HUB = "test-ai-project"
SPOKE = "team-b-project"


def _q(email: str) -> str:
    return email.replace("@", "%40")


def push(entry: dict) -> dict:
    return {"message": {"data": base64.b64encode(json.dumps(entry).encode("utf-8")).decode("ascii")}}


class _Base(unittest.TestCase):
    cfg_overrides: dict = {}

    def setUp(self):
        usage_events.reset()
        self.hooks = []

        def sender(url, raw, headers):
            self.hooks.append(json.loads(raw.decode("utf-8")))
            return 200

        base = {"workspace": {"projects": [SPOKE]},
                "caps": {"enforcement_mode": "auto", "change_budget_min": 20, "surge_guard_min": 50},
                "pricing": {"model_overrides": [{"model": "gemini-test-pro", "input": 1.0, "output": 10.0}]}}
        cfg = make_test_config(**config.deep_merge(base, self.cfg_overrides))
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp(), webhook_sender=sender)
        self.srv = LiveTestServer(self.app).__enter__()
        self.addCleanup(self.srv.__exit__, None, None, None)

    # -- helpers ---------------------------------------------------------------
    def req(self, method, path, body=None):
        return self.srv.request(method, path, token=ADMIN, body=body)[:2]

    def denied_at(self, project, policy_id=enforcers.DEFAULT_POLICY_ID):
        url = enforcers._policy_url("cloudresourcemanager.googleapis.com/projects/%s" % project, policy_id)  # pylint: disable=protected-access
        out = set()
        for rule in (self.gcp.deny_policies.get(url) or {}).get("rules") or []:
            out |= set((rule.get("denyRule") or {}).get("deniedPrincipals") or [])
        return out

    def is_denied(self, email, project=HUB):
        return any(p.endswith("/" + email) or p.endswith(":" + email) for p in self.denied_at(project))

    def denied_anywhere(self, email):
        for pol in self.gcp.deny_policies.values():
            for rule in pol.get("rules") or []:
                for p in (rule.get("denyRule") or {}).get("deniedPrincipals") or []:
                    if p.endswith("/" + email):
                        return True
        return False

    def spend(self, *emails, project=HUB):
        """Each listed user spends $1.50 (500k input + 100k output tokens of gemini-test-pro)."""
        now = dt.datetime.now(dt.timezone.utc)
        for i, em in enumerate(emails):
            self.gcp.log_entries.append(make_inference_entry(em, project=project, prompt=500_000, cand=100_000, ts=now,
                                                             insert_id="%s-%s-%d" % (em, project, i)))

    def enforce(self):
        st, run = self.req("POST", "/v1/caps/enforce", {"dryRun": False})
        self.assertEqual(st, 200, run)
        return run

    def suspend_over_policy_cap(self, email="a@company.com"):
        self.spend(email)
        st, _ = self.req("PUT", "/v1/caps/policy", {"cost_cap": 1.0})
        self.assertEqual(st, 200)
        run = self.enforce()
        self.assertIn(email, run["plan"]["suspend"])
        self.assertTrue(self.is_denied(email, HUB) and self.is_denied(email, SPOKE))
        return run

    def ctx(self):
        return svc_base.Ctx(self.app, self.app.config, auth.Caller(id="t", name="t", auth_type="job",
                                                                    scopes=frozenset(auth.ALL_SCOPES), rate_key="t"))

    def seed_deny(self, project, email, services=("antigravity",)):
        """Writes a managed deny entry directly (an orphan: no record references it)."""
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % project
        url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        cur = enforcers._state_of(ap, self.gcp.deny_policies[url]) if url in self.gcp.deny_policies else None  # pylint: disable=protected-access
        desired = dict(cur.by_principal) if cur else {}
        desired["principal://goog/subject/" + email] = frozenset(services)
        pol = enforcers.build_policy(desired)
        pol["etag"] = self.gcp.next_etag()
        self.gcp.deny_policies[url] = pol
        caps._invalidate_caps_caches(self.ctx())  # pylint: disable=protected-access


# ---------------------------------------------------------------------------
# Manual block / unblock
# ---------------------------------------------------------------------------

class ManualBlockLifecycleTests(_Base):
    def test_global_block_unblock_removes_every_attachment_and_is_idempotent(self):
        st, b = self.req("POST", "/v1/users/a%40company.com/block", {"reason": "x"})
        self.assertEqual(st, 200, b)
        self.assertTrue(self.is_denied("a@company.com", HUB))
        self.assertTrue(self.is_denied("a@company.com", SPOKE))
        st, u = self.req("POST", "/v1/users/a%40company.com/unblock", {})
        self.assertEqual((st, u["status"]), (200, "active"), u)
        self.assertFalse(self.denied_anywhere("a@company.com"))
        # Double unblock and unblock of a never-blocked person: 200, no IAM write needed, nothing re-added.
        st, u2 = self.req("POST", "/v1/users/a%40company.com/unblock", {})
        self.assertEqual((st, u2["status"]), (200, "active"))
        st, u3 = self.req("POST", "/v1/users/never%40company.com/unblock", {})
        self.assertEqual((st, u3["status"]), (200, "active"))
        self.assertFalse(self.denied_anywhere("a@company.com"))
        self.assertEqual(self.gcp.deny_policies, {})  # no orphan / empty managed policy left behind

    def test_project_block_and_project_unblock(self):
        st, _ = self.req("POST", "/v1/users/a%40company.com/block", {"projects": [SPOKE]})
        self.assertEqual(st, 200)
        self.assertFalse(self.is_denied("a@company.com", HUB))
        self.assertTrue(self.is_denied("a@company.com", SPOKE))
        st, u = self.req("POST", "/v1/users/a%40company.com/unblock", {"projects": [SPOKE]})
        self.assertEqual(st, 200, u)
        self.assertFalse(self.denied_anywhere("a@company.com"))
        # Full unblock after a project-scoped block also clears the spoke point (P0 regression).
        self.req("POST", "/v1/users/b%40company.com/block", {"projects": [SPOKE]})
        self.req("POST", "/v1/users/b%40company.com/unblock", {})
        self.assertFalse(self.denied_anywhere("b@company.com"))

    def test_block_with_until_expires_on_next_cycle_even_with_empty_telemetry(self):
        self.req("POST", "/v1/users/a%40company.com/block", {"until": "2099-01-01T00:00:00Z"})
        self.assertTrue(self.is_denied("a@company.com", SPOKE))

        def expire(doc):
            doc["blocks"]["a@company.com"]["until"] = "2000-01-01T00:00:00Z"
            return doc
        self.app.store.mutate("user_caps", expire)
        run = self.enforce()  # no usage logs at all -> G3 warns; an expired block still restores
        self.assertIn("a@company.com", run["plan"]["restore"])
        self.assertFalse(self.denied_anywhere("a@company.com"))
        self.assertNotIn("a@company.com", self.app.store.load("user_caps")[0].get("blocks") or {})

    def test_unblock_with_unreadable_extra_project_still_lifts_elsewhere(self):
        self.req("POST", "/v1/users/a%40company.com/block", {})
        self.assertTrue(self.is_denied("a@company.com", HUB))
        ctx = self.ctx()

        def save(doc):
            doc["blocks"]["a@company.com"]["projects"] = None
            return doc
        doc = self.app.store.mutate("user_caps", save)
        doc = dict(doc, blocks={})
        self.app.store.mutate("user_caps", lambda d: (d.update(blocks={}), d)[1])
        res = caps._reconcile_direct_change(ctx, caps.effective_policy(ctx), doc, force_unblock="a@company.com",  # pylint: disable=protected-access
                                            extra_projects={"gone-project-123"})
        self.assertTrue(res["applied"], res)
        self.assertFalse(self.denied_anywhere("a@company.com"))

    def test_record_naming_an_unmanaged_project_does_not_break_unblock_or_cycle(self):
        # A project removed from the managed list is still named in an old record: it must be ignored, not make the
        # invariant check refuse every write (nobody could be unblocked any more).
        self.app.store.mutate("user_caps", lambda d: (d.update(blocks={"old@company.com": {
            "email": "old@company.com", "services": ["antigravity"], "projects": ["old-removed-proj"],
            "until": None, "source": "manual"}}), d)[1])
        self.req("POST", "/v1/users/a%40company.com/block", {})
        self.assertTrue(self.is_denied("a@company.com", SPOKE))
        st, u = self.req("POST", "/v1/users/a%40company.com/unblock", {})
        self.assertEqual(st, 200, u)
        self.assertFalse(self.denied_anywhere("a@company.com"), u)
        run = self.enforce()
        self.assertNotEqual(run["result"], "failed", run)


# ---------------------------------------------------------------------------
# Cap removal / raise restores suspended users promptly
# ---------------------------------------------------------------------------

class CapRelaxRestoreTests(_Base):
    def test_policy_cap_removed_restores_immediately_even_without_telemetry(self):
        self.suspend_over_policy_cap()
        self.gcp.log_entries = []  # telemetry now empty -> G3 warn: usage-based restores are withheld ...
        st, pol = self.req("PUT", "/v1/caps/policy", {"cost_cap": 0})
        self.assertEqual(st, 200, pol)
        # ... but a person with no cap at all can never be over cap: restored immediately by the update itself.
        self.assertIn("enforcement", pol)
        self.assertFalse(self.denied_anywhere("a@company.com"))
        self.assertNotIn("a@company.com", self.app.store.load("user_caps")[0].get("suspensions") or {})

    def test_uncapped_restore_in_plan_is_not_withheld_by_g3(self):
        now = dt.datetime(2026, 11, 15, tzinfo=dt.timezone.utc)
        users = [{"email": "x@company.com", "status": "suspended", "blocked_services": ["antigravity"],
                  "over_cap": None, "utilization_pct": None, "rule": None, "uncapped": True,
                  "suspension": {"until": "2026-12-01T00:00:00Z"}},
                 {"email": "y@company.com", "status": "suspended", "blocked_services": ["antigravity"],
                  "over_cap": False, "utilization_pct": 10.0, "rule": None,
                  "suspension": {"until": "2026-12-01T00:00:00Z"}}]
        _, plan = caps.evaluate_gates_and_plan(users, deny_readable=True, telemetry_ok=False, telemetry_records=0,
                                               telemetry_truncated=False, policy={"enforcement_mode": "auto"},
                                               deny_meta={"attachments": ["p"], "current_principals": 2}, now=now)
        self.assertEqual(plan["restore"], ["x@company.com"])
        self.assertTrue(plan["withheld_restores"])  # y still has a cap: usage-based restore stays withheld

    def test_suspension_from_an_ended_period_restores(self):
        now = dt.datetime(2026, 11, 15, tzinfo=dt.timezone.utc)
        users = [{"email": "x@company.com", "status": "suspended", "blocked_services": ["antigravity"],
                  "over_cap": False, "utilization_pct": 0.0, "rule": None, "suspension_period_ended": True,
                  "suspension": {"until": "2026-12-01T00:00:00Z", "since": "2026-10-20T00:00:00Z"}}]
        _, plan = caps.evaluate_gates_and_plan(users, deny_readable=True, telemetry_ok=False, telemetry_records=0,
                                               telemetry_truncated=False, policy={"enforcement_mode": "auto"},
                                               deny_meta={"attachments": ["p"], "current_principals": 1}, now=now)
        self.assertEqual(plan["restore"], ["x@company.com"])

    def test_user_limit_rule_deleted_or_raised_restores_immediately(self):
        self.spend("a@company.com", "b@company.com")
        for em in ("a@company.com", "b@company.com"):
            st, _ = self.req("PUT", "/v1/caps/users/%s" % _q(em), {"type": "limit", "cost_cap": 1.0})
            self.assertEqual(st, 200)
        run = self.enforce()
        self.assertEqual(sorted(run["plan"]["suspend"]), ["a@company.com", "b@company.com"])
        st, d = self.req("DELETE", "/v1/caps/users/a%40company.com")
        self.assertEqual(st, 200, d)
        self.assertFalse(self.denied_anywhere("a@company.com"))
        st, r = self.req("PUT", "/v1/caps/users/b%40company.com", {"type": "limit", "cost_cap": 100.0})
        self.assertEqual(st, 200, r)
        self.assertFalse(self.denied_anywhere("b@company.com"))

    def test_lowering_a_cap_does_not_suspend_outside_the_cycle(self):
        self.spend("a@company.com")
        st, r = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "limit", "cost_cap": 1.0})
        self.assertEqual(st, 200)
        self.assertFalse(self.denied_anywhere("a@company.com"))  # restore-only reconcile never adds
        self.assertIn("a@company.com", self.enforce()["plan"]["suspend"])

    def test_group_per_member_cap_deleted_restores_in_manual_mode(self):
        self.req("POST", "/v1/groups", {"id": "eng", "members": ["a@company.com"]})
        self.spend("a@company.com")
        st, _ = self.req("PUT", "/v1/caps/groups/eng", {"type": "limit", "cost_cap": 1.0, "reconcile": False})
        self.assertEqual(st, 200)
        self.assertIn("a@company.com", self.enforce()["plan"]["suspend"])
        self.assertTrue(self.is_denied("a@company.com", SPOKE))
        st, _ = self.req("PUT", "/v1/caps/policy", {"enforcement_mode": "manual"})
        self.assertTrue(self.is_denied("a@company.com", SPOKE))  # still over cap: manual mode keeps the suspension
        st, d = self.req("DELETE", "/v1/caps/groups/eng")
        self.assertEqual(st, 200, d)
        self.assertFalse(self.denied_anywhere("a@company.com"))

    def test_allow_override_restores_immediately(self):
        self.suspend_over_policy_cap()
        st, r = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "allow"})
        self.assertEqual(st, 200, r)
        self.assertFalse(self.denied_anywhere("a@company.com"))


# ---------------------------------------------------------------------------
# Block rules via /v1/caps/users
# ---------------------------------------------------------------------------

class BlockRuleTests(_Base):
    def test_block_rule_applies_now_and_delete_lifts_now_without_telemetry(self):
        st, r = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "block", "projects": [SPOKE]})
        self.assertEqual(st, 200, r)
        self.assertTrue(self.is_denied("a@company.com", SPOKE))
        self.assertFalse(self.is_denied("a@company.com", HUB))
        st, d = self.req("DELETE", "/v1/caps/users/a%40company.com")
        self.assertEqual(st, 200, d)
        self.assertFalse(self.denied_anywhere("a@company.com"))

    def test_block_rule_replaced_by_limit_lifts_but_keeps_own_suspension(self):
        self.suspend_over_policy_cap()
        self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "block"})
        self.assertTrue(self.is_denied("a@company.com", HUB))
        st, _ = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "limit", "cost_cap": 1.0})
        self.assertEqual(st, 200)
        # still over its own cap: the cap suspension stays in force (no money leak)
        self.assertTrue(self.is_denied("a@company.com", HUB))


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------

class GroupLiftTests(_Base):
    def test_group_block_member_removal_and_unblock_clear_all_points(self):
        self.req("POST", "/v1/groups", {"id": "eng", "members": ["a@company.com", "b@company.com"]})
        st, _ = self.req("POST", "/v1/groups/eng/block", {"projects": [SPOKE]})
        self.assertEqual(st, 200)
        self.assertTrue(self.is_denied("a@company.com", SPOKE) and self.is_denied("b@company.com", SPOKE))
        self.req("POST", "/v1/groups/eng/members", {"remove": ["a@company.com"]})
        self.assertFalse(self.denied_anywhere("a@company.com"))
        self.assertTrue(self.is_denied("b@company.com", SPOKE))
        self.req("POST", "/v1/groups/eng/unblock", {})
        self.assertFalse(self.denied_anywhere("b@company.com"))
        self.req("POST", "/v1/groups/eng/unblock", {})  # idempotent
        self.assertEqual(self.gcp.deny_policies, {})

    def test_shared_pool_cap_deleted_restores_members(self):
        self.req("POST", "/v1/groups", {"id": "team", "members": ["a@company.com", "b@company.com"]})
        self.spend("a@company.com", "b@company.com")
        self.req("PUT", "/v1/caps/groups/team", {"type": "limit", "cost_cap": 1.0, "pool": "shared", "reconcile": False})
        run = self.enforce()
        self.assertIn("a@company.com", run["plan"]["suspend"])
        st, d = self.req("DELETE", "/v1/caps/groups/team")
        self.assertEqual(st, 200, d)
        self.assertFalse(self.denied_anywhere("a@company.com") or self.denied_anywhere("b@company.com"))


# ---------------------------------------------------------------------------
# Model rules: safe by default
# ---------------------------------------------------------------------------

class ModelRuleSafeDefaultTests(_Base):
    def test_default_deployment_never_blocks_on_model_rules(self):
        self.assertEqual(self.app.config["models"]["violation_action"], "notify")
        st, rule = self.req("PUT", "/v1/model-rules/default", {"mode": "deny_list", "models": ["claude-*"]})
        self.assertEqual(rule["rule"]["on_violation"], "notify")
        # even a rule that explicitly asks for block_service is capped at notify by the deployment ceiling
        st, _ = self.req("PUT", "/v1/users/dev%40company.com/model-rules",
                         {"mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service"})
        self.assertEqual(st, 200)
        bad = make_inference_entry("dev@company.com", model="claude-test-sonnet", insert_id="m1")
        st, ack, _ = self.srv.request("POST", "/v1/internal/usage-event", token=ADMIN, body=push(bad))
        self.assertNotEqual(ack["action"], "model_violation_blocked")
        self.assertEqual(self.gcp.deny_policies, {})
        st, vio = self.req("GET", "/v1/model-violations?email=dev@company.com")
        self.assertEqual(vio["data"][0]["action"], "notify")
        self.assertIn("models.violation_action=notify", vio["data"][0]["action_note"])

    def test_leftover_model_policy_block_is_released_by_cycle_when_blocking_disabled(self):
        # Legacy state written by an older version: global model_policy block without until + live deny entries.
        self.app.store.mutate("user_caps", lambda d: (d.update(blocks={"dev@company.com": {
            "email": "dev@company.com", "services": ["antigravity"], "projects": None, "until": None,
            "source": "model_policy", "updated_at": "2026-01-01T00:00:00Z"}}), d)[1])
        for p in (HUB, SPOKE):
            self.seed_deny(p, "dev@company.com")
        self.assertTrue(self.denied_anywhere("dev@company.com"))
        run = self.enforce()  # no telemetry at all
        self.assertFalse(self.denied_anywhere("dev@company.com"), run)
        self.assertNotIn("dev@company.com", self.app.store.load("user_caps")[0].get("blocks") or {})


class ModelRuleBlockingEnabledTests(_Base):
    cfg_overrides = {"models": {"violation_action": "block_service", "violation_block_minutes": 0,
                                "violation_block_scope": "all"}}

    def test_violation_block_always_has_expiry_and_multiple_releases_all_clear(self):
        st, rule = self.req("PUT", "/v1/model-rules/default", {"mode": "deny_list", "models": ["claude-*"]})
        self.assertEqual(rule["rule"]["on_violation"], "block_service")
        for i, em in enumerate(("u1@company.com", "u2@company.com", "u3@company.com")):
            e = make_inference_entry(em, model="claude-test-sonnet", insert_id="v%d" % i)
            st, ack, _ = self.srv.request("POST", "/v1/internal/usage-event", token=ADMIN, body=push(e))
            self.assertEqual(ack["action"], "model_violation_blocked", ack)
        blocks = self.app.store.load("user_caps")[0]["blocks"]
        for em in ("u1@company.com", "u2@company.com", "u3@company.com"):
            self.assertIsNotNone(blocks[em]["until"])  # violation_block_minutes=0 no longer means "forever"
            self.assertTrue(self.is_denied(em, HUB) and self.is_denied(em, SPOKE))
        st, d = self.req("DELETE", "/v1/model-rules/default")
        self.assertEqual(sorted(d["released_blocks"]), ["u1@company.com", "u2@company.com", "u3@company.com"])
        for em in ("u1@company.com", "u2@company.com", "u3@company.com"):
            self.assertFalse(self.denied_anywhere(em), em)  # all of them, not only the first one

    def test_legacy_block_without_until_gets_expiry(self):
        self.app.store.mutate("user_caps", lambda d: (d.update(blocks={"dev@company.com": {
            "email": "dev@company.com", "services": ["antigravity"], "projects": None, "until": None,
            "source": "model_policy", "updated_at": "2026-01-01T00:00:00Z"}}), d)[1])
        self.seed_deny(HUB, "dev@company.com")
        self.seed_deny(SPOKE, "dev@company.com")
        res = user_model_rules.sanitize_model_policy_blocks(self.ctx())
        self.assertEqual(res["expiry_set"], ["dev@company.com"])
        self.enforce()  # updated_at + 60 min is long past -> expired -> restored
        self.assertFalse(self.denied_anywhere("dev@company.com"))

    def test_group_deletion_releases_model_policy_blocks(self):
        self.req("POST", "/v1/groups", {"id": "eng", "members": ["g@company.com"]})
        st, _ = self.req("PUT", "/v1/groups/eng/model-rules", {"mode": "deny_list", "models": ["claude-*"]})
        self.assertEqual(st, 200)
        e = make_inference_entry("g@company.com", model="claude-test-sonnet", insert_id="g1")
        st, ack, _ = self.srv.request("POST", "/v1/internal/usage-event", token=ADMIN, body=push(e))
        self.assertEqual(ack["action"], "model_violation_blocked")
        st, d = self.req("DELETE", "/v1/groups/eng")
        self.assertEqual(st, 200, d)
        self.assertEqual(d.get("released_blocks"), ["g@company.com"])
        self.assertFalse(self.denied_anywhere("g@company.com"))

    def test_member_removed_from_group_with_model_rule_is_released(self):
        self.req("POST", "/v1/groups", {"id": "eng", "members": ["g@company.com", "h@company.com"]})
        self.req("PUT", "/v1/groups/eng/model-rules", {"mode": "deny_list", "models": ["claude-*"]})
        e = make_inference_entry("g@company.com", model="claude-test-sonnet", insert_id="g2")
        self.srv.request("POST", "/v1/internal/usage-event", token=ADMIN, body=push(e))
        self.assertTrue(self.denied_anywhere("g@company.com"))
        self.req("POST", "/v1/groups/eng/members", {"remove": ["g@company.com"]})
        self.assertFalse(self.denied_anywhere("g@company.com"))


# ---------------------------------------------------------------------------
# notify_only switch
# ---------------------------------------------------------------------------

class NotifyOnlySwitchTests(_Base):
    def test_switch_to_notify_only_releases_stale_user_entries(self):
        self.suspend_over_policy_cap()
        self.req("POST", "/v1/users/m%40company.com/block", {"projects": [SPOKE]})
        self.assertTrue(self.is_denied("m@company.com", SPOKE))
        st, pol = self.req("PUT", "/v1/caps/policy", {"enforcement_backend": "notify_only"})
        self.assertEqual(st, 200, pol)
        self.assertFalse(self.denied_anywhere("a@company.com"))
        self.assertFalse(self.denied_anywhere("m@company.com"))
        # subsequent notify_only cycles do not re-read / re-write IAM
        calls = len(self.gcp.rest_calls)
        self.enforce()
        self.assertFalse(any("denypolicies" in c[1] and c[0] != "GET" for c in self.gcp.rest_calls[calls:]))

    def test_notify_only_unblock_lifts_group_and_project_entries(self):
        self.req("POST", "/v1/groups", {"id": "eng", "members": ["a@company.com"]})
        self.req("POST", "/v1/groups/eng/block", {"projects": [SPOKE]})
        self.assertTrue(self.is_denied("a@company.com", SPOKE))
        # switch via config (env redeploy), not the API: the cycle still releases once
        self.app.config["caps"]["enforcement_backend"] = "notify_only"
        self.app.store.mutate("policy", lambda d: (d.setdefault("policy", {}).pop("enforcement_backend", None), d)[1])
        caps._invalidate_caps_caches(self.ctx())  # pylint: disable=protected-access
        self.enforce()
        self.assertFalse(self.denied_anywhere("a@company.com"))


class ProjectCapNotifyOnlyTests(_Base):
    cfg_overrides = {"workspace": {"billing": {"account_id": ""}}, "caps": {"spend_caps_enabled": False}}

    def test_stale_project_cap_policy_released_after_switch_to_notify_only(self):
        from tests.unit.support import make_vertex_entry
        self.gcp.log_entries.append(make_vertex_entry(user="alice@company.com", model="gemini-test-pro",
                                                      prompt=200_000, cand=100_000, project=HUB))
        st, body = self.req("PUT", "/v1/caps/projects/%s" % HUB,
                            {"monthly_usd": 0.10, "action": "hard_cap", "confirm_service_account_impact": True})
        self.assertEqual(st, 200, body)
        self.assertEqual(body["apply_result"]["state"], "ENFORCED")
        pcap = enforcers._policy_url("cloudresourcemanager.googleapis.com/projects/%s" % HUB,  # pylint: disable=protected-access
                                     enforcers.PROJECT_CAP_POLICY_ID)
        self.assertIn(pcap, self.gcp.deny_policies)
        self.req("PUT", "/v1/caps/policy", {"enforcement_backend": "notify_only"})
        st, d = self.req("DELETE", "/v1/caps/projects/%s" % HUB)
        self.assertEqual(st, 200, d)
        self.assertNotIn(pcap, self.gcp.deny_policies)


# ---------------------------------------------------------------------------
# Enforcer Job break-glass queue
# ---------------------------------------------------------------------------

class EnforcerJobQueueTests(_Base):
    cfg_overrides = {"caps": {"enforcement_job": "projects/test-ai-project/locations/us-central1/jobs/caps-enforcer"}}

    def setUp(self):
        super().setUp()
        self.gcp.rest_handlers.append((lambda m, u, p, b: m == "POST" and u.endswith(":run"),
                                       {"name": "operations/run-1", "metadata": {"name": "executions/e1"}}))

    def test_unblock_queued_and_applied_by_job_even_with_unhealthy_telemetry(self):
        ctx = self.ctx()
        caps.block_user(ctx.child(path_params={"email": "a@company.com"}, body={}),
                        deny_client=enforcers.DenyPolicyClient(ctx))
        self.assertTrue(self.is_denied("a@company.com", SPOKE))
        st, u = self.req("POST", "/v1/users/a%40company.com/unblock", {})
        self.assertEqual(u["enforcement"]["mode"], "enforcer_job")
        self.assertTrue(self.is_denied("a@company.com", SPOKE))  # API service only queued + triggered the job
        self.assertIn("a@company.com", self.app.store.load("user_caps")[0]["pending_breakglass_restores"]["all"])
        caps.enforce_cycle(self.ctx(), trigger="job", use_job_if_configured=False)  # the job (no telemetry)
        self.assertFalse(self.denied_anywhere("a@company.com"))
        self.assertNotIn("pending_breakglass_restores", self.app.store.load("user_caps")[0])


# ---------------------------------------------------------------------------
# Concurrency: etag conflict must rebase OUR change, not overwrite a concurrent writer
# ---------------------------------------------------------------------------

class ConcurrentWriterTests(_Base):
    def test_conflict_retry_keeps_concurrent_changes(self):
        ctx = self.ctx()
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        x, y, z = ("principal://goog/subject/%s@company.com" % n for n in ("x", "y", "z"))
        self.gcp.deny_policies[url] = dict(enforcers.build_policy({x: frozenset({"antigravity"})}), etag="e1")
        state = enforcers.read_state(ctx, attachments=[ap], fresh=True)
        # another instance writes in between: removes nobody, adds z
        self.gcp.deny_policies[url] = dict(enforcers.build_policy({x: frozenset({"antigravity"}),
                                                                   z: frozenset({"antigravity"})}), etag="e2")
        # we unblock x and block y based on the stale read
        res = enforcers.apply(ctx, state, {}, per_attachment={ap: {y: frozenset({"antigravity"})}})
        self.assertTrue(res["applied"], res)
        live = enforcers._state_of(ap, self.gcp.deny_policies[url]).by_principal  # pylint: disable=protected-access
        self.assertEqual(set(live), {y, z})  # x removed (ours), y added (ours), z kept (theirs)

    def test_conflict_retry_does_not_re_add_a_concurrently_unblocked_person(self):
        ctx = self.ctx()
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        x, y = ("principal://goog/subject/%s@company.com" % n for n in ("x", "y"))
        self.gcp.deny_policies[url] = dict(enforcers.build_policy({x: frozenset({"antigravity"})}), etag="e1")
        state = enforcers.read_state(ctx, attachments=[ap], fresh=True)
        self.gcp.deny_policies[url] = dict(enforcers.build_policy({}), etag="e2")  # x unblocked concurrently
        enforcers.apply(ctx, state, {}, per_attachment={ap: {x: frozenset({"antigravity"}),
                                                             y: frozenset({"antigravity"})}})
        live = enforcers._state_of(ap, self.gcp.deny_policies[url]).by_principal  # pylint: disable=protected-access
        self.assertEqual(set(live), {y})


# ---------------------------------------------------------------------------
# Status read performance (P1): fresh status reads must not hammer IAM v2 / back off ~30 s on 429
# ---------------------------------------------------------------------------

class _QuotaCtx:
    def __init__(self, responses):
        from usage_caps_api.cache import TTLCache
        self.responses = list(responses)
        self.calls = []

        class App:
            cache = TTLCache()
        self.app = App()
        self.config = {}

    def rest(self, method, url, **kw):
        from usage_caps_api.gcp import GcpError
        self.calls.append(url)
        r = self.responses.pop(0)
        if r == 429:
            raise GcpError("rate_limited", status=429, message="Quota exceeded")
        return r


class StatusReadPerformanceTests(_Base):
    AP = "cloudresourcemanager.googleapis.com/projects/proj-a1"
    PID = enforcers.DEFAULT_POLICY_ID

    def setUp(self):
        super().setUp()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        self.addCleanup(lambda: enforcers._QUOTA_PRESSURE.update(at=None))  # pylint: disable=protected-access

    def test_read_only_client_reuses_recent_read_under_quota_pressure(self):
        import time as _t
        ctx = _QuotaCtx([{"etag": "e1"}, {"etag": "e2"}, {"etag": "e3"}])
        ro = enforcers.DenyPolicyClient(ctx, read_only=True, sleep=lambda s: None)
        ro.get(self.AP, self.PID, fresh=True)
        self.assertEqual(ro.get(self.AP, self.PID, fresh=True)["etag"], "e2")  # no pressure: fresh stays live
        enforcers._QUOTA_PRESSURE["at"] = _t.monotonic()  # pylint: disable=protected-access
        self.assertEqual(ro.get(self.AP, self.PID, fresh=True)["etag"], "e2")  # pressure: reused (< 15 s)
        self.assertEqual(len(ctx.calls), 2)
        with unittest.mock.patch.object(enforcers.time, "monotonic", return_value=_t.monotonic() + 12):
            enforcers._QUOTA_PRESSURE["at"] = _t.monotonic() + 12  # pylint: disable=protected-access
            self.assertEqual(ro.get(self.AP, self.PID, fresh=True)["etag"], "e2")  # 12 s old: read-only reuses
            rw = enforcers.DenyPolicyClient(ctx, sleep=lambda s: None)
            self.assertEqual(rw.get(self.AP, self.PID, fresh=True)["etag"], "e3")  # enforcement floor is 10 s
        self.assertEqual(len(ctx.calls), 3)

    def test_read_only_429_returns_last_good_immediately(self):
        ctx = _QuotaCtx([{"etag": "e1"}, 429, 429, 429])
        slept = []
        ro = enforcers.DenyPolicyClient(ctx, read_only=True, sleep=slept.append)
        ro.get(self.AP, self.PID)
        ctx.app.cache.clear("deny_policy")  # e.g. TTL expired; last-good entry kept
        self.assertEqual(ro.get(self.AP, self.PID, fresh=True)["etag"], "e1")
        self.assertEqual(slept, [])  # no backoff on the read path
        self.assertEqual(len(ctx.calls), 2)

    def test_read_only_429_without_last_good_uses_short_backoff_then_raises(self):
        from usage_caps_api.gcp import GcpError
        ctx = _QuotaCtx([429, 429, 429])
        slept = []
        ro = enforcers.DenyPolicyClient(ctx, read_only=True, sleep=slept.append)
        with self.assertRaises(GcpError):
            ro.get(self.AP, self.PID, fresh=True)
        self.assertEqual(len(slept), len(enforcers.READ_ONLY_QUOTA_WAIT_SECONDS))
        self.assertLess(sum(slept), 5)

    def _deny_gets(self):
        return sum(1 for m, u, _, _ in self.gcp.rest_calls if m == "GET" and "denypolicies" in u)

    def test_fresh_status_polling_reuses_reads_and_unblock_is_visible_immediately(self):
        self.req("POST", "/v1/users/a%40company.com/block", {})
        st, row = self.req("GET", "/v1/caps/users/a%40company.com?fresh=true")
        self.assertEqual(row["status"], "blocked")
        enforcers._QUOTA_PRESSURE["at"] = __import__("time").monotonic()  # pylint: disable=protected-access
        before = self._deny_gets()
        self.req("GET", "/v1/caps/users?fresh=true")
        self.assertEqual(self._deny_gets(), before)  # under quota pressure: recent reads reused, no IAM GET storm
        self.req("POST", "/v1/users/a%40company.com/unblock", {})
        st, row = self.req("GET", "/v1/caps/users/a%40company.com?fresh=true")
        self.assertEqual(row["status"], "active", row)  # write -> invalidate -> current
        st, row = self.req("GET", "/v1/caps/users/a%40company.com")
        self.assertEqual(row["status"], "active", row)

    def test_status_with_degraded_telemetry_is_short_cached_and_invalidated_by_writes(self):
        from usage_caps_api.gcp import GcpError

        def deny_logs(m, u, p, b):
            raise GcpError("denied", status=403, message="Permission denied for all log views")
        self.gcp.rest_handlers.append((lambda m, u, p, b: "logging.googleapis.com/v2/entries:list" in u, deny_logs))
        self.req("GET", "/v1/caps/users")
        n = sum(1 for _, u, _, _ in self.gcp.rest_calls if "entries:list" in u)
        self.req("GET", "/v1/caps/users")
        self.assertEqual(sum(1 for _, u, _, _ in self.gcp.rest_calls if "entries:list" in u), n)  # cached
        self.req("POST", "/v1/users/a%40company.com/block", {})
        st, row = self.req("GET", "/v1/caps/users/a%40company.com")
        self.assertEqual(row["status"], "blocked", row)  # the write invalidated the degraded snapshot


    def test_fresh_status_read_on_429_returns_last_good_fast_and_flags_stale(self):
        import time as _t
        from usage_caps_api.gcp import GcpError
        self.req("POST", "/v1/users/a%40company.com/block", {})
        self.req("GET", "/v1/caps/users?fresh=true")  # warms last-good reads

        def quota(m, u, p, b):
            raise GcpError("rate_limited", status=429, message="RESOURCE_EXHAUSTED")
        self.gcp.rest_handlers.append((lambda m, u, p, b: m == "GET" and "denypolicies" in u, quota))
        self.app.cache.clear("deny_policy")
        t0 = _t.monotonic()
        st, page = self.req("GET", "/v1/caps/users?fresh=true")
        self.assertLess(_t.monotonic() - t0, 5.0)
        self.assertEqual(st, 200, page)
        self.assertTrue(page["deny_read"]["stale"], page["deny_read"])
        row = next(r for r in page["data"] if r["email"] == "a@company.com")
        self.assertEqual(row["status"], "blocked")  # block state still exact from the last good read

# ---------------------------------------------------------------------------
# Stale suspension records (live: zero-usage principals shown suspended/auto_cap with no deny entry)
# ---------------------------------------------------------------------------

class StaleSuspensionTests(_Base):
    def test_suspension_without_deny_entry_is_not_reported_and_is_cleaned(self):
        self.suspend_over_policy_cap()
        # The deny entries disappear (removed out of band / never landed) and usage is gone (zero usage).
        self.gcp.deny_policies.clear()
        self.gcp.log_entries = []
        caps._invalidate_caps_caches(self.ctx())  # pylint: disable=protected-access
        st, row = self.req("GET", "/v1/caps/users/a%40company.com?fresh=true")
        self.assertEqual(row["status"], "active", row)
        self.assertIsNone(row["block_source"])
        run = self.enforce()
        self.assertIn("a@company.com", run["plan"]["restore"])
        self.assertNotIn("a@company.com", self.app.store.load("user_caps")[0].get("suspensions") or {})
        self.assertFalse(self.denied_anywhere("a@company.com"))

    def test_still_over_cap_without_deny_entry_is_resuspended(self):
        self.suspend_over_policy_cap()
        self.gcp.deny_policies.clear()
        caps._invalidate_caps_caches(self.ctx())  # pylint: disable=protected-access
        run = self.enforce()
        self.assertIn("a@company.com", run["plan"]["suspend"])  # money safety: re-applied, not dropped
        self.assertTrue(self.is_denied("a@company.com", HUB))

    def test_principal_iam_cannot_resolve_gets_no_suspension_record(self):
        from usage_caps_api.gcp import GcpError
        ghost = "principal://goog/subject/ghost@company.com"

        def reject(m, u, p, b):
            raise GcpError("invalid", status=400,
                           message="principal specified by member (%s) was not found" % ghost)
        self.gcp.rest_handlers.append((lambda m, u, p, b: m in ("POST", "PUT") and "denypolicies" in u
                                       and ghost in json.dumps(b or {}), reject))
        self.spend("ghost@company.com", "a@company.com")
        self.req("PUT", "/v1/caps/policy", {"cost_cap": 1.0})
        run = self.enforce()
        self.assertIn("ghost@company.com", run["plan"]["suspend"])
        susps = self.app.store.load("user_caps")[0].get("suspensions") or {}
        self.assertIn("a@company.com", susps)
        self.assertNotIn("ghost@company.com", susps)
        self.assertFalse(self.denied_anywhere("ghost@company.com"))

    def test_zero_usage_user_is_never_auto_capped_by_a_positive_cap(self):
        self.req("PUT", "/v1/caps/users/idle%40company.com", {"type": "limit", "cost_cap": 0.01})
        self.spend("busy@company.com")
        self.req("PUT", "/v1/caps/policy", {"cost_cap": 1.0})
        run = self.enforce()
        self.assertNotIn("idle@company.com", run["plan"]["suspend"])
        st, row = self.req("GET", "/v1/caps/users/idle%40company.com")
        self.assertEqual(row["status"], "active")


# ---------------------------------------------------------------------------
# Live E2E round 2: cross-instance cache (D-1), group sequence transient suspended (D-6), precision (D-7)
# ---------------------------------------------------------------------------

class CrossInstanceStatusCacheTests(_Base):
    def test_write_on_another_instance_invalidates_cached_status(self):
        from usage_caps_api.store import DocStore
        from usage_caps_api.app import App
        b_app = App(environ={"BOOTSTRAP_ADMIN_KEY": ADMIN}, cfg=self.app.config, gcp=self.gcp,
                    store=DocStore(self.app.store.backend), verifier=FakeOidcVerifier())
        b_ctx = svc_base.Ctx(b_app, b_app.config, auth.Caller(id="b", name="b", auth_type="job",
                                                              scopes=frozenset(auth.ALL_SCOPES), rate_key="b"))
        self.req("POST", "/v1/users/a%40company.com/block", {})
        self.assertEqual(caps.get_user_cap_snapshot(b_ctx, "a@company.com")["status"], "blocked")  # B caches
        self.req("POST", "/v1/users/a%40company.com/unblock", {})  # written by instance A only
        b_app.store._gens.clear()  # pylint: disable=protected-access  # = the 2 s generation probe TTL elapsed
        snap = caps.get_user_cap_snapshot(b_ctx, "a@company.com")
        self.assertEqual(snap["status"], "active", snap)  # new key + live deny re-read, not B's stale caches

    def test_unchanged_documents_keep_serving_the_cache(self):
        self.req("GET", "/v1/caps/users")
        n = sum(1 for _, u, _, _ in self.gcp.rest_calls if "entries:list" in u)
        self.req("GET", "/v1/caps/users")
        self.assertEqual(sum(1 for _, u, _, _ in self.gcp.rest_calls if "entries:list" in u), n)


class GroupSequenceTransientSuspensionTests(_Base):
    def _members_clean(self, *emails):
        for em in emails:
            st, row = self.req("GET", "/v1/caps/users/%s?fresh=true" % _q(em))
            self.assertEqual(row["status"], "active", row)
            self.assertEqual(row["blocked_projects"], {}, row)
            self.assertFalse(self.denied_anywhere(em), em)

    def test_create_cap_block_unblock_delete_leaves_zero_usage_members_active(self):
        members = ["sa1@company.com", "sa2@company.com"]
        self.req("POST", "/v1/groups", {"id": "e2e", "members": members})
        self.req("PUT", "/v1/caps/groups/e2e", {"type": "limit", "cost_cap": 5.0})
        st, _ = self.req("POST", "/v1/groups/e2e/block", {"projects": [SPOKE]})
        self.assertEqual(st, 200)
        self.assertTrue(all(self.is_denied(m, SPOKE) for m in members))
        self.req("POST", "/v1/groups/e2e/unblock", {})
        self._members_clean(*members)
        self.enforce()
        self._members_clean(*members)
        self.req("DELETE", "/v1/groups/e2e")
        self.enforce()
        self._members_clean(*members)
        self.assertEqual(self.app.store.load("user_caps")[0].get("suspensions") or {}, {})

    def test_block_removed_while_a_cycle_is_running_is_lifted_by_that_cycle(self):
        # Enforcer Job execution #1 planned "block e2e members" from the records it read; the admin unblocked (and
        # execution #2 saw nothing to lift yet) before #1 wrote. #1 must lift right after its own write.
        self.req("POST", "/v1/groups", {"id": "e2e", "members": ["sa1@company.com"]})
        self.app.store.mutate("user_caps", lambda d: (d.setdefault("group_blocks", {}).update(
            {"e2e": {"group": "e2e", "services": None, "projects": [SPOKE], "until": None}}), d)[1])
        real_apply = enforcers.apply
        calls = {"n": 0}

        def racing_apply(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                self.app.store.mutate("user_caps", lambda d: (d.update(group_blocks={}), d)[1])
            return real_apply(*a, **kw)
        with unittest.mock.patch.object(enforcers, "apply", side_effect=racing_apply):
            run = caps.enforce_cycle(self.ctx(), trigger="job", use_job_if_configured=False)
        self.assertIn("sa1@company.com", run["plan"]["block"])
        self.assertTrue(any(c.get("action") == "post_apply_lift" for c in run["changes"]), run["changes"])
        self.assertFalse(self.denied_anywhere("sa1@company.com"))


class PrecisionAndLatencyHintTests(_Base):
    cfg_overrides = {"workspace": {"billing": {"account_id": ""}}, "caps": {"spend_caps_enabled": False}}

    def test_tiny_project_cap_amount_and_spend_keep_precision(self):
        from tests.unit.support import make_vertex_entry
        self.gcp.log_entries.append(make_vertex_entry(user="alice@company.com", model="gemini-test-pro",
                                                      prompt=3, cand=1, project=HUB))
        st, body = self.req("PUT", "/v1/caps/projects/%s" % HUB, {"monthly_usd": 0.00001, "action": "notify"})
        self.assertEqual(st, 200, body)
        st, listed = self.req("GET", "/v1/caps/projects?fresh=true")
        row = {r["project_id"]: r for r in listed["data"]}[HUB]
        cap = row["iam_deny_cap"]
        self.assertEqual(cap["amount"], 0.00001)
        self.assertGreater(cap["current_spend"], 0.0)  # 1.3e-05 USD, not rounded to 0.0

    def test_policy_exposes_enforcement_latency_hint(self):
        st, pol = self.req("GET", "/v1/caps/policy")
        self.assertEqual(pol["enforcement_latency_hint_seconds"], caps.ENFORCE_SCHEDULE_SECONDS + caps.IAM_PROPAGATION_SECONDS)
        self.assertEqual(pol["enforcement_latency"]["unblock_seconds"], caps.IAM_PROPAGATION_SECONDS)


# ---------------------------------------------------------------------------
# Orphans: entries without a record are restored on the next cycle
# ---------------------------------------------------------------------------

class OrphanEntryTests(_Base):
    def test_orphan_project_entry_without_record_is_restored(self):
        self.seed_deny(SPOKE, "ghost@company.com")
        run = self.enforce()  # empty telemetry; ghost has no record and no cap -> restore
        self.assertIn("ghost@company.com", run["plan"]["restore"])
        self.assertFalse(self.denied_anywhere("ghost@company.com"))


if __name__ == "__main__":
    unittest.main()
