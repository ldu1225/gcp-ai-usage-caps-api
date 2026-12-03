"""Phase 2 (P1) tests: group priority edge cases, immediate limit/priority reconciliation,
multi-group dimension cascading, real-time per-project shared pools, single-user endpoints,
and multi-project auto-discovery."""

from __future__ import annotations

import base64
import datetime as dt
import json
import unittest

from tests.unit import test_groups
from tests.unit.support import make_inference_entry, make_vertex_entry
from usage_caps_api import config
from usage_caps_api.services import scope as scope_svc, usage_events

HUB = test_groups.HUB
TEAM_B = test_groups.TEAM_B


class Phase2GroupPriorityAndReconcileTests(test_groups._GroupBase):  # pylint: disable=protected-access
    def setUp(self):
        super().setUp()
        self._seq = 0
        usage_events.reset()

    def _spend_agy(self, email: str, *, project: str = HUB, quota_type: str = "OVERAGE_QUOTA",
                   prompt: int = 500_000, cand: int = 100_000, iid: str | None = None):
        self._seq += 1
        entry = make_inference_entry(
            email, project=project, model="gemini-test-pro",
            prompt=prompt, cand=cand,
            ts=dt.datetime.now(dt.timezone.utc),
            insert_id=iid or ("p2-agy-%d" % self._seq),
        )
        entry["jsonPayload"]["metadata"]["quotaType"] = quota_type
        self.gcp.log_entries.append(entry)
        return entry

    def _spend_vertex(self, email: str, *, project: str = HUB, prompt: int = 500_000, cand: int = 100_000):
        self._seq += 1
        entry = make_vertex_entry(
            user=email, project=project, model="gemini-test-pro",
            prompt=prompt, cand=cand,
            ts=dt.datetime.now(dt.timezone.utc),
            insert_id="p2-vtx-%d" % self._seq,
        )
        self.gcp.log_entries.append(entry)
        return entry

    def _push_event(self, entry: dict):
        body = {"message": {"data": base64.b64encode(json.dumps(entry).encode()).decode()}}
        return self.req("POST", "/v1/internal/usage-event", body)

    # ------------------------------------------------------------------
    # Edge Case 1: Higher-priority group allow vs lower-priority group block
    # ------------------------------------------------------------------

    def test_edge1_higher_priority_group_allow_shields_from_lower_group_block(self):
        self.group("vip", ["alice@company.com", "carol@company.com"], priority=10)
        self.group("restricted", ["alice@company.com", "bob@company.com", "carol@company.com", "dave@company.com"],
                   priority=50)
        self.group("emergency", ["carol@company.com"], priority=5)

        st, r = self.req("PUT", "/v1/caps/groups/vip", {"type": "allow", "note": "exec allow"})
        self.assertEqual(st, 200, r)
        # Explicit user allow on dave shields dave from restricted block too.
        self.req("PUT", "/v1/caps/users/dave%40company.com", {"type": "allow"})

        # Lower-priority group block (priority 50) MUST NOT block alice (vip allow, priority 10) or dave (user allow).
        st, blk = self.req("POST", "/v1/groups/restricted/block", {"reason": "incident"})
        self.assertEqual(st, 200, blk)
        self.assertEqual(blk["members_blocked"], ["bob@company.com"])
        self.assertIn("alice@company.com", blk["members_not_affected"])
        self.assertIn("dave@company.com", blk["members_not_affected"])
        self.assertFalse(self.is_denied("alice@company.com"))
        self.assertFalse(self.is_denied("dave@company.com"))
        self.assertTrue(self.is_denied("bob@company.com"))

        st, alice_cap = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual(alice_cap["status"], "active")
        self.assertEqual(alice_cap["effective_source"], "group")
        self.assertEqual(alice_cap["matched_group_id"], "vip")
        self.assertEqual(alice_cap["matched_group_priority"], 10)
        self.assertEqual(alice_cap["compared_to_default"], "exempt")

        st, bob_cap = self.req("GET", "/v1/caps/users/bob%40company.com")
        self.assertEqual(bob_cap["status"], "blocked")
        self.assertEqual(bob_cap["block_source"], "group:restricted")
        self.assertEqual(bob_cap["effective_source"], "group")
        self.assertEqual(bob_cap["matched_group_id"], "restricted")
        self.assertEqual(bob_cap["compared_to_default"], "blocked")

        # Higher-priority group block (priority 5) DOES override lower-priority group allow (priority 10).
        st, em_blk = self.req("POST", "/v1/groups/emergency/block", {"reason": "sev0"})
        self.assertEqual(st, 200, em_blk)
        self.assertEqual(em_blk["members_blocked"], ["carol@company.com"])
        self.assertTrue(self.is_denied("carol@company.com"))
        st, carol_cap = self.req("GET", "/v1/caps/users/carol%40company.com")
        self.assertEqual(carol_cap["status"], "blocked")
        self.assertEqual(carol_cap["block_source"], "group:emergency")
        self.assertEqual(carol_cap["effective_source"], "group")
        self.assertEqual(carol_cap["matched_group_id"], "emergency")
        self.assertEqual(carol_cap["matched_group_priority"], 5)
        self.assertEqual(carol_cap["compared_to_default"], "blocked")

        # Explicit user block overrides higher-priority group allow (alice).
        st, ublk = self.req("POST", "/v1/users/alice%40company.com/block", {"reason": "compromised"})
        self.assertEqual(st, 200, ublk)
        self.assertTrue(self.is_denied("alice@company.com"))
        st, alice_cap2 = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual(alice_cap2["status"], "blocked")
        self.assertEqual(alice_cap2["effective_source"], "user")
        self.assertIsNone(alice_cap2["matched_group_id"])
        self.assertEqual(alice_cap2["compared_to_default"], "blocked")

        # Same-group emergency block on vip blocks vip members too.
        self.req("POST", "/v1/users/alice%40company.com/unblock", {})
        self.assertFalse(self.is_denied("alice@company.com"))
        st, vip_blk = self.req("POST", "/v1/groups/vip/block", {"reason": "same-group emergency"})
        self.assertEqual(st, 200, vip_blk)
        self.assertIn("alice@company.com", vip_blk["members_blocked"])
        self.assertTrue(self.is_denied("alice@company.com"))

    # ------------------------------------------------------------------
    # Edge Case 2: Priority change immediate reconciliation
    # ------------------------------------------------------------------

    def test_edge2_priority_change_reconciles_project_block_and_allow_immediately(self):
        # Even in manual enforcement mode, block/allow priority flips reconcile IAM Deny immediately!
        self.req("PUT", "/v1/caps/policy", {"enforcement_mode": "manual"})
        self.group("proj-block", ["alice@company.com"], priority=20)
        self.group("vip-allow", ["alice@company.com"], priority=50)
        self.req("POST", "/v1/groups/proj-block/block", {"projects": [TEAM_B], "reason": "freeze"})
        self.req("PUT", "/v1/caps/groups/vip-allow", {"type": "allow"})
        self.assertTrue(self.is_denied("alice@company.com", TEAM_B))
        self.assertFalse(self.is_denied("alice@company.com", HUB))

        # Promote vip-allow above proj-block (no membership change) -> IMMEDIATELY unblocked on TEAM_B!
        st, patched = self.req("PATCH", "/v1/groups/vip-allow", {"priority": 5})
        self.assertEqual(st, 200, patched)
        self.assertFalse(self.is_denied("alice@company.com", TEAM_B))
        st, cap = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual((cap["status"], cap["matched_group_id"], cap["compared_to_default"]),
                         ("active", "vip-allow", "exempt"))

        # Demote vip-allow below proj-block -> IMMEDIATELY blocked on TEAM_B again!
        st, patched2 = self.req("PATCH", "/v1/groups/vip-allow", {"priority": 100})
        self.assertEqual(st, 200, patched2)
        self.assertTrue(self.is_denied("alice@company.com", TEAM_B))
        self.assertFalse(self.is_denied("alice@company.com", HUB))

    def test_edge2_priority_change_reconciles_limits_immediately_in_auto_mode(self):
        self.req("PUT", "/v1/caps/policy", {"cost_cap": 50.0, "enforcement_mode": "auto"})
        self.group("strict", ["alice@company.com"], priority=10)
        self.group("generous", ["alice@company.com"], priority=50)
        self.spend("alice@company.com")  # $1.50
        self.req("PUT", "/v1/caps/groups/strict", {"type": "limit", "cost_cap": 1.0})
        self.req("PUT", "/v1/caps/groups/generous", {"type": "limit", "cost_cap": 100.0})
        self.assertTrue(self.is_denied("alice@company.com"))

        # Promote generous above strict (priority 5 < 10) -> IMMEDIATELY restores alice!
        st, p1 = self.req("PATCH", "/v1/groups/generous", {"priority": 5})
        self.assertEqual(st, 200, p1)
        self.assertFalse(self.is_denied("alice@company.com"))
        st, cap = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual(cap["status"], "active")
        self.assertEqual((cap["effective_source"], cap["matched_group_id"], cap["matched_group_priority"],
                          cap["compared_to_default"]), ("group", "generous", 5, "raised"))

        # Demote generous below strict (priority 80 > 10) -> IMMEDIATELY suspends alice!
        st, p2 = self.req("PATCH", "/v1/groups/generous", {"priority": 80})
        self.assertEqual(st, 200, p2)
        self.assertTrue(self.is_denied("alice@company.com"))
        st, cap2 = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual(cap2["status"], "suspended")
        self.assertEqual((cap2["matched_group_id"], cap2["compared_to_default"]), ("strict", "lowered"))

    # ------------------------------------------------------------------
    # Edge Case 3: Group limit raise/lower/delete immediate reconciliation
    # ------------------------------------------------------------------

    def test_edge3_group_limit_raise_lower_delete_and_reconcile_opt_out(self):
        self.req("PUT", "/v1/caps/policy", {"cost_cap": 10.0, "enforcement_mode": "auto"})
        self.group("eng", ["alice@company.com"])
        self.spend("alice@company.com")  # $1.50

        # Invalid reconcile flag -> 400
        st, _ = self.req("PUT", "/v1/caps/groups/eng", {"type": "limit", "cost_cap": 1.0, "reconcile": "yes"})
        self.assertEqual(st, 400)

        # Defer with reconcile=False -> over_cap, NOT yet denied
        st, r0 = self.req("PUT", "/v1/caps/groups/eng", {"type": "limit", "cost_cap": 1.0, "reconcile": False})
        self.assertEqual(st, 200, r0)
        self.assertFalse(self.is_denied("alice@company.com"))
        st, c0 = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual(c0["status"], "over_cap")

        # Default reconcile=True lowers cap -> IMMEDIATELY suspends
        st, r1 = self.req("PUT", "/v1/caps/groups/eng", {"type": "limit", "cost_cap": 1.0})
        self.assertEqual(st, 200, r1)
        self.assertTrue(self.is_denied("alice@company.com"))
        self.assertIn("alice@company.com", r1["enforcement"]["plan"]["suspend"])

        # Raising cap to unlimited (0) -> IMMEDIATELY restores
        st, r2 = self.req("PUT", "/v1/caps/groups/eng", {"type": "limit", "cost_cap": 0})
        self.assertEqual(st, 200, r2)
        self.assertFalse(self.is_denied("alice@company.com"))
        self.assertIn("alice@company.com", r2["enforcement"]["plan"]["restore"])
        st, c2 = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual((c2["status"], c2["limit"]["cost_cap"], c2["compared_to_default"]),
                         ("active", None, "raised"))

        # Lower again -> suspended -> DELETE group cap immediately restores (policy cap is $10 > $1.50)
        self.req("PUT", "/v1/caps/groups/eng", {"type": "limit", "cost_cap": 1.0})
        self.assertTrue(self.is_denied("alice@company.com"))
        st, d1 = self.req("DELETE", "/v1/caps/groups/eng")
        self.assertEqual(st, 200, d1)
        self.assertFalse(self.is_denied("alice@company.com"))

        # Manual mode never auto-suspends on limit change
        self.req("PUT", "/v1/caps/policy", {"enforcement_mode": "manual"})
        st, r3 = self.req("PUT", "/v1/caps/groups/eng", {"type": "limit", "cost_cap": 1.0})
        self.assertEqual(st, 200, r3)
        self.assertIsNone(r3["enforcement"])
        self.assertFalse(self.is_denied("alice@company.com"))

    # ------------------------------------------------------------------
    # Edge Case 4: Multi-group (priority, id) dimension cascading & metadata
    # ------------------------------------------------------------------

    def test_edge4_multi_group_dimension_cascading_unlimited_and_metadata(self):
        self.req("PUT", "/v1/caps/policy", {
            "cost_cap": 50.0,
            "token_cap": 500_000,
            "request_cap": 100,
            "project_defaults": {TEAM_B: {"cost_cap": 10.0, "token_cap": 200_000}},
            "enforcement_mode": "manual",
        })
        self.req("POST", "/v1/groups", {"id": "g-high", "name": "High Tier", "priority": 10,
                                        "members": ["alice@company.com"]})
        self.req("POST", "/v1/groups", {"id": "g-low", "name": "Low Tier", "priority": 200,
                                        "members": ["alice@company.com", "bob@company.com"]})
        # Same-priority tie-breaker: alpha < beta alphabetically
        self.req("POST", "/v1/groups", {"id": "alpha", "name": "Alpha", "priority": 50,
                                        "members": ["tie@company.com"]})
        self.req("POST", "/v1/groups", {"id": "beta", "name": "Beta", "priority": 50,
                                        "members": ["tie@company.com"]})

        self.req("PUT", "/v1/caps/groups/g-low", {
            "type": "limit",
            "cost_cap": 20.0,
            "token_cap": 100_000,
            "project_caps": {TEAM_B: {"cost_cap": 5.0}},
        })
        self.req("PUT", "/v1/caps/groups/g-high", {"type": "limit", "cost_cap": 200.0})
        self.req("PUT", "/v1/caps/groups/alpha", {"type": "limit", "cost_cap": 80.0})
        self.req("PUT", "/v1/caps/groups/beta", {"type": "limit", "cost_cap": 10.0})
        self.spend("alice@company.com", project=TEAM_B)

        # alice inherits cost_cap=200 from g-high, cascades token_cap=100k & TEAM_B cost_cap=5 from g-low,
        # and inherits request_cap=100 & TEAM_B token_cap=200k from global policy/project_defaults!
        st, alice = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertEqual(st, 200, alice)
        self.assertEqual(alice["limit"]["cost_cap"], 200.0)
        self.assertEqual(alice["limit"]["token_cap"], 100_000)
        self.assertEqual(alice["limit"]["request_cap"], 100)
        self.assertEqual(alice["effective_source"], "group")
        self.assertEqual(alice["matched_group_id"], "g-high")
        self.assertEqual(alice["matched_group_name"], "High Tier")
        self.assertEqual(alice["matched_group_priority"], 10)
        self.assertEqual(alice["compared_to_default"], "mixed")  # cost raised (50->200), tokens lowered (500k->100k)
        tb_row = next(p for p in alice["projects"] if p["project"] == TEAM_B)
        self.assertEqual(tb_row["limit"]["cost_cap"], 5.0)
        self.assertEqual(tb_row["limit"]["token_cap"], 200_000)
        self.assertEqual(tb_row["limit"]["source"], "group_project_cap")

        # Explicit 0 = unlimited overrides BOTH g-low AND global policy to unlimited ("raised").
        self.req("PUT", "/v1/caps/groups/g-high", {
            "type": "limit",
            "cost_cap": 0,
            "token_cap": 0,
            "request_cap": 0,
            "project_caps": {TEAM_B: {"cost_cap": 0, "token_cap": 0}},
        })
        st, alice_unl = self.req("GET", "/v1/caps/users/alice%40company.com")
        self.assertIsNone(alice_unl["limit"]["cost_cap"])
        self.assertIsNone(alice_unl["limit"]["token_cap"])
        self.assertIsNone(alice_unl["limit"]["request_cap"])
        self.assertEqual(alice_unl["compared_to_default"], "raised")
        tb_unl = next(p for p in alice_unl["projects"] if p["project"] == TEAM_B)
        self.assertIsNone(tb_unl["limit"]["cost_cap"])
        self.assertIsNone(tb_unl["limit"]["token_cap"])
        self.assertFalse(tb_unl["over_cap"])

        # Same-priority tie-breaker: alpha wins over beta.
        st, tie = self.req("GET", "/v1/caps/users/tie%40company.com")
        self.assertEqual((tie["matched_group_id"], tie["limit"]["cost_cap"], tie["compared_to_default"]),
                         ("alpha", 80.0, "raised"))

        # User-level override beats groups.
        self.req("PUT", "/v1/caps/users/bob%40company.com", {"type": "limit", "cost_cap": 50.0, "token_cap": 500_000,
                                                             "project_caps": {TEAM_B: {"cost_cap": 10.0}}})
        st, bob = self.req("GET", "/v1/caps/users/bob%40company.com")
        self.assertEqual((bob["effective_source"], bob["matched_group_id"], bob["compared_to_default"]),
                         ("user", None, "same"))

        # Zero-usage user with no rule hits fallback cleanly with all Phase 2 fields populated.
        self.group("empty-policy-grp", ["zero@company.com"], priority=99)
        st, zero = self.req("GET", "/v1/caps/users/zero%40company.com")
        self.assertEqual(st, 200, zero)
        self.assertEqual(zero["rule_source"], "policy")
        self.assertEqual(zero["effective_source"], "policy")
        self.assertIsNone(zero["matched_group_id"])
        self.assertEqual(zero["compared_to_default"], "same")
        self.assertEqual(zero["groups"], ["empty-policy-grp"])
        self.assertEqual(zero["group_pools"], [])
        self.assertIn("quota_breakdown", zero)

    # ------------------------------------------------------------------
    # Edge Case 5: Real-time Pub/Sub per-project shared group pools
    # ------------------------------------------------------------------

    def test_edge5_realtime_pubsub_per_project_shared_group_pool_and_project_caps(self):
        self.req("PUT", "/v1/caps/policy", {"enforcement_mode": "auto", "webhook_thresholds": [80, 100]})
        self.group("pp-pool", ["a@company.com", "b@company.com"])
        # Member a spends $1.50 in HUB and $1.50 in TEAM_B (still under $2.00 per project)
        self.spend("a@company.com", project=HUB)
        self.spend("a@company.com", project=TEAM_B)
        # Shared pool with scope="per_project", $2.00 per project
        self.req("PUT", "/v1/caps/groups/pp-pool", {
            "type": "limit", "pool": "shared", "scope": "per_project", "cost_cap": 2.0,
        })
        self.assertFalse(self.is_denied("a@company.com", HUB))
        self.assertFalse(self.is_denied("a@company.com", TEAM_B))

        # Member b makes a $1.50 call in TEAM_B -> pooled TEAM_B becomes $3.00 >= $2.00 (HUB stays $1.50 < $2.00)
        ev = make_inference_entry("b@company.com", project=TEAM_B, model="gemini-test-pro",
                                  prompt=500_000, cand=100_000, insert_id="rt-pp-1",
                                  ts=dt.datetime.now(dt.timezone.utc))
        self.gcp.log_entries.append(ev)
        st, res = self._push_event(ev)
        self.assertEqual(st, 200, res)
        self.assertEqual(res["action"], "enforcement_triggered")
        # Both members suspended ONLY on TEAM_B, NEVER on HUB!
        self.assertTrue(self.is_denied("a@company.com", TEAM_B))
        self.assertTrue(self.is_denied("b@company.com", TEAM_B))
        self.assertFalse(self.is_denied("a@company.com", HUB))
        self.assertFalse(self.is_denied("b@company.com", HUB))
        # Webhook fired with project == TEAM_B
        ex_evts = [e for e in self.events("group.cap_exceeded") if e["data"].get("project") == TEAM_B]
        self.assertTrue(ex_evts, self.events("group.cap_exceeded"))
        # Single-user cap snapshot reflects TEAM_B over_cap & group:pp-pool reason in projects[]
        st, b_cap = self.req("GET", "/v1/caps/users/b%40company.com")
        tb = next(p for p in b_cap["projects"] if p["project"] == TEAM_B)
        self.assertTrue(tb["over_cap"])
        self.assertIn("group:pp-pool", tb["over_cap_reasons"])
        self.assertEqual(tb["status"], "suspended")

    def test_edge5_realtime_pubsub_shared_pool_explicit_project_caps(self):
        usage_events.reset()
        self.req("PUT", "/v1/caps/policy", {"enforcement_mode": "auto", "webhook_thresholds": [100]})
        self.group("pc-pool", ["x@company.com", "y@company.com"])
        self.spend("x@company.com", project=TEAM_B)  # $1.50
        self.req("PUT", "/v1/caps/groups/pc-pool", {
            "type": "limit", "pool": "shared", "scope": "total", "cost_cap": 100.0,
            "project_caps": {TEAM_B: {"cost_cap": 2.0}},
        })
        ev = make_inference_entry("y@company.com", project=TEAM_B, model="gemini-test-pro",
                                  prompt=500_000, cand=100_000, insert_id="rt-pc-1",
                                  ts=dt.datetime.now(dt.timezone.utc))
        self.gcp.log_entries.append(ev)
        st, res = self._push_event(ev)
        self.assertEqual(st, 200, res)
        self.assertEqual(res["action"], "enforcement_triggered")
        self.assertTrue(self.is_denied("x@company.com", TEAM_B))
        self.assertTrue(self.is_denied("y@company.com", TEAM_B))
        self.assertFalse(self.is_denied("x@company.com", HUB))
        self.assertTrue(any(e["data"].get("group") == "pc-pool" and e["data"].get("project") == TEAM_B
                            for e in self.events("group.cap_exceeded")))

    # ------------------------------------------------------------------
    # Multi-project & single-user / group endpoint consistency (#17, #28)
    # ------------------------------------------------------------------

    def test_single_user_and_group_endpoints_quota_breakdown_surface_and_project_filters(self):
        self.req("PUT", "/v1/caps/policy", {"cost_cap": 50.0, "enforcement_mode": "manual"})
        self.req("POST", "/v1/groups", {"id": "devs", "name": "Developers", "priority": 25,
                                        "members": ["alice@company.com"]})
        self.req("POST", "/v1/groups", {"id": "idle-grp", "name": "Idle", "priority": 90,
                                        "members": ["nobody@company.com"]})
        self.req("PUT", "/v1/caps/groups/devs", {"type": "limit", "cost_cap": 150.0})

        self._spend_agy("alice@company.com", project=HUB, quota_type="REGULAR_QUOTA")
        self._spend_agy("alice@company.com", project=TEAM_B, quota_type="OVERAGE_QUOTA")
        self._spend_vertex("alice@company.com", project=TEAM_B)

        # GET /v1/usage/users/{email}?surface=...
        st, agy_only = self.req("GET", "/v1/usage/users/alice%40company.com?surface=antigravity")
        self.assertEqual(st, 200, agy_only)
        self.assertEqual(agy_only["user"]["requests"], 2)
        self.assertEqual(agy_only["user"]["surfaces"], ["antigravity"])
        self.assertEqual(agy_only["user"]["quota_breakdown"]["included_quota"]["requests"], 1)
        self.assertEqual(agy_only["user"]["quota_breakdown"]["overage"]["requests"], 1)
        self.assertEqual(agy_only["current_cap"]["effective_source"], "group")
        self.assertEqual(agy_only["current_cap"]["matched_group_id"], "devs")
        self.assertEqual(agy_only["current_cap"]["compared_to_default"], "raised")

        st, vtx_only = self.req("GET", "/v1/usage/users/alice%40company.com?surface=gemini_platform")
        self.assertEqual(st, 200, vtx_only)
        self.assertEqual(vtx_only["user"]["requests"], 1)
        self.assertEqual(vtx_only["user"]["surfaces"], ["gemini_platform"])

        st, bad = self.req("GET", "/v1/usage/users/alice%40company.com?surface=bogus")
        self.assertEqual(st, 400, bad)

        # ?project= on /v1/usage/users/{email} scopes usage to TEAM_B while current_cap still sees HUB + TEAM_B
        st, scoped = self.req("GET", "/v1/usage/users/alice%40company.com?project=" + TEAM_B)
        self.assertEqual(st, 200, scoped)
        self.assertEqual(scoped["user"]["projects"], [TEAM_B])
        self.assertEqual({p["project"] for p in scoped["current_cap"]["projects"]}, {HUB, TEAM_B})

        # GET /v1/users/{email}/projects (+ ?project= filter) includes quota_breakdown & enriched cap status
        st, up = self.req("GET", "/v1/users/alice%40company.com/projects")
        self.assertEqual(st, 200, up)
        self.assertEqual(up["quota_breakdown"]["included_quota"]["requests"], 1)
        self.assertEqual(up["quota_breakdown"]["overage"]["requests"], 2)
        by_p = {r["project"]: r for r in up["data"]}
        self.assertEqual(by_p[HUB]["quota_breakdown"]["included_quota"]["requests"], 1)
        self.assertEqual(by_p[TEAM_B]["quota_breakdown"]["overage"]["requests"], 2)
        for k in ("status", "over_cap", "over_cap_reasons", "enforcement_status"):
            self.assertIn(k, by_p[TEAM_B]["cap"])

        st, up_filt = self.req("GET", "/v1/users/alice%40company.com/projects?project=" + TEAM_B)
        self.assertEqual(st, 200, up_filt)
        self.assertEqual([r["project"] for r in up_filt["data"]], [TEAM_B])

        # GET /v1/users/{email}/groups includes Phase 2 metadata
        st, ug = self.req("GET", "/v1/users/alice%40company.com/groups")
        self.assertEqual(st, 200, ug)
        self.assertEqual((ug["effective_source"], ug["matched_group_id"], ug["matched_group_name"],
                          ug["matched_group_priority"], ug["compared_to_default"]),
                         ("group", "devs", "Developers", 25, "raised"))

        # GET /v1/usage/groups and /v1/caps/groups include quota_breakdown (even for zero-usage groups)
        st, gu_idle = self.req("GET", "/v1/usage/groups/idle-grp")
        self.assertEqual(st, 200, gu_idle)
        self.assertIn("quota_breakdown", gu_idle)
        self.assertEqual(gu_idle["quota_breakdown"]["included_quota"]["requests"], 0)

        st, gc = self.req("GET", "/v1/caps/groups/devs")
        self.assertEqual(st, 200, gc)
        self.assertEqual(gc["quota_breakdown"]["included_quota"]["requests"], 1)
        self.assertEqual(gc["quota_breakdown"]["overage"]["requests"], 2)
        self.assertEqual(gc["members"][0]["effective_source"], "group")
        self.assertEqual(gc["members"][0]["compared_to_default"], "raised")

    # ------------------------------------------------------------------
    # Multi-project auto-discovery & /v1/health managed_projects (#31)
    # ------------------------------------------------------------------

    def test_scan_all_projects_default_paginated_crm_and_health_managed_projects(self):
        self.assertTrue(config.DEFAULTS["workspace"]["scan_all_projects"])
        # Unauthenticated /v1/health omits managed_projects & hub SA details; authenticated includes them.
        st_pub, h_pub, _ = self.srv.request("GET", "/v1/health")
        self.assertEqual(st_pub, 200)
        self.assertNotIn("managed_projects", h_pub)
        self.assertNotIn("runtime_service_account", h_pub)
        st_auth, h_auth = self.req("GET", "/v1/health")
        self.assertEqual(st_auth, 200)
        self.assertEqual(h_auth["managed_projects"], [HUB, TEAM_B])
        self.assertIn("scan_all_projects", h_auth)
        self.assertEqual(h_auth["hub_project"], HUB)
        self.assertEqual(h_auth["runtime_service_account"], "ai-usage-caps-api@%s.iam.gserviceaccount.com" % HUB)
        self.assertEqual(h_auth["enforcer_service_account"], "ai-usage-caps-enforcer@%s.iam.gserviceaccount.com" % HUB)
        self.assertEqual(h_auth["audit_project"], HUB)
        self.assertTrue(h_auth["audit_dataset"])

        # Authenticated /v1/health?fresh=true clears cached CRM quick-search and scope discovery entries.
        self.srv.app.cache.set(("crm_quick_search", HUB, 300), ["stale-proj"], 1800)
        self.srv.app.cache.set(("scope_discovery", "organization", ("123",), 300), {"projects": []}, 1800)
        st_f, _ = self.req("GET", "/v1/health?fresh=true")
        self.assertEqual(st_f, 200)
        self.assertEqual(self.srv.app.cache.get(("crm_quick_search", HUB, 300)), (False, None))
        self.assertEqual(self.srv.app.cache.get(("scope_discovery", "organization", ("123",), 300)), (False, None))

        # crm_quick_search paginates beyond 25 projects up to scope_max_projects.
        class _Gcp:
            def __init__(self):
                self.calls = []

            def request(self, method, url, *, params=None, quota_project="", timeout=15):
                self.calls.append((method, url, dict(params or {})))
                tok = (params or {}).get("pageToken") or ""
                if not tok:
                    return ({
                        "projects": [{"projectId": "proj-%03d" % i, "state": "ACTIVE"} for i in range(30)]
                        + [{"projectId": "deleted-proj", "state": "DELETE_REQUESTED"}],
                        "nextPageToken": "page2",
                    }, {})
                return ({
                    "projects": [{"projectId": "proj-%03d" % i, "state": "ACTIVE"} for i in range(30, 45)],
                }, {})

        Gcp = type("Gcp", (_Gcp,), {})  # is_live checks type(app.gcp).__name__ == "Gcp"

        class _Cache:
            def get_or_compute(self, key, ttl, fn):
                return fn(), False

        class _App:
            gcp = Gcp()
            cache = _Cache()

        class _Ctx:
            app = _App()
            gcp = app.gcp
            config = config.deep_merge(config.DEFAULTS, {"workspace": {"project_id": HUB, "scope_max_projects": 40}})
            ws = config["workspace"]
            project = HUB
            quota_project = HUB

        found = scope_svc.crm_quick_search(_Ctx())
        self.assertEqual(len(found), 40)
        self.assertNotIn("deleted-proj", found)
        self.assertEqual(found[0], "proj-000")
        self.assertEqual(found[-1], "proj-039")
        self.assertEqual(len(_Ctx.app.gcp.calls), 2)

    def test_discover_cloud_identity_groups_and_reserved_id(self):
        # Group ID "discover" is reserved so it never collides with GET /v1/groups/discover.
        st_bad, _ = self.req("POST", "/v1/groups", {"id": "discover", "name": "Bad"})
        self.assertEqual(st_bad, 400)

        # Create one managed group linked to a Google Group.
        self.req("POST", "/v1/groups", {"id": "core-ai", "name": "Core AI", "google_group": "core-ai@company.com"})

        # Mock Cloud Identity responses on FakeGcp.request.
        orig_req = self.gcp.request

        def fake_ci_request(method, url, *, quota_project="", params=None, json_body=None, data=None, headers=None,
                            timeout=30, expect_json=True):
            if "memberships:searchDirectGroups" in url:
                return ({
                    "memberships": [{
                        "group": "groups/g111",
                        "groupKey": {"id": "core-ai@company.com"},
                        "displayName": "Core AI Team",
                        "labels": {"cloudidentity.googleapis.com/groups.discussion_forum": ""},
                    }],
                }, {})
            if url.endswith("/v1/groups") and (params or {}).get("parent") == "customers/C01234abc":
                return ({
                    "groups": [{
                        "name": "groups/g222",
                        "groupKey": {"id": "platform-eng@company.com"},
                        "displayName": "Platform Engineering",
                        "labels": {"cloudidentity.googleapis.com/groups.security": ""},
                    }],
                }, {})
            if "/groups/g111/memberships:searchTransitiveMemberships" in url:
                return ({"memberships": [{"preferredMemberKey": [{"id": "alice@company.com"}]}]}, {})
            if "/groups/g222/memberships:searchTransitiveMemberships" in url:
                return ({"memberships": [
                    {"preferredMemberKey": [{"id": "bob@company.com"}]},
                    {"preferredMemberKey": [{"id": "ai-usage-caps-api@%s.iam.gserviceaccount.com" % HUB}]},
                ]}, {})
            return orig_req(method, url, quota_project=quota_project, params=params, json_body=json_body,
                            data=data, headers=headers, timeout=timeout, expect_json=expect_json)

        self.gcp.request = fake_ci_request
        try:
            st, disc = self.req("GET", "/v1/groups/discover?customer_id=C01234abc")
            self.assertEqual(st, 200, disc)
            self.assertEqual(disc["total"], 2)
            by_email = {g["email"]: g for g in disc["data"]}
            self.assertTrue(by_email["core-ai@company.com"]["already_managed"])
            self.assertEqual(by_email["core-ai@company.com"]["group_id"], "core-ai")
            self.assertEqual(by_email["core-ai@company.com"]["members"], ["alice@company.com"])
            self.assertFalse(by_email["platform-eng@company.com"]["already_managed"])
            self.assertEqual(by_email["platform-eng@company.com"]["display_name"], "Platform Engineering")
            self.assertEqual(by_email["platform-eng@company.com"]["members"], ["bob@company.com"])
            self.assertEqual(by_email["platform-eng@company.com"]["member_count"], 1)

            st_inv, _ = self.req("GET", "/v1/groups/discover?customer_id=invalid!!")
            self.assertEqual(st_inv, 400)
        finally:
            self.gcp.request = orig_req


if __name__ == "__main__":
    unittest.main()
