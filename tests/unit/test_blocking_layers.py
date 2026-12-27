"""Exhaustive unit tests for the authoritative multi-layer `blocking_layers` explainer API.

Verifies `caps.compute_blocking_layers(...)` and the exposed `blocking_layers`, `blocking_layer_count`,
and `multi_layer_blocked` fields across:
  1. GET /v1/users/{email}/quota-status (both unscoped and scoped with ?project=<P>)
  2. GET /v1/caps/users/{email}
  3. GET /v1/caps/users (list rows with zero extra GCP RPCs)
  4. GET /v1/health (authenticated capabilities list)
"""

from __future__ import annotations

import datetime as dt
import os
import sys
import unittest

UNIT_DIR = os.path.dirname(os.path.abspath(__file__))
if UNIT_DIR not in sys.path:
    sys.path.insert(0, UNIT_DIR)

from test_v1104_sec_and_compound_fixes import (
    ALICE,
    BOB,
    CONSOLE_SA,
    ENFORCER_SA,
    HUB,
    MODEL_AGY,
    MODEL_CLAUDE,
    RUNTIME_SA,
    SPOKE_A,
    SPOKE_B,
    _cost_entry,
    _ctx,
    _enforce,
    _make_app,
)

from usage_caps_api import auth, config, identity
from usage_caps_api.services import (
    caps as caps_svc,
    groups as groups_svc,
    protection,
    spend_caps,
    user_model_rules,
    user_quota,
)
from tests.unit.support import LiveTestServer

GOOGLE_AGENT = "service-111111111111@gcp-sa-aiplatform-re.iam.gserviceaccount.com"
APP_SA = "app-worker@hub-ai-proj.iam.gserviceaccount.com"
VALID_LAYERS = {
    "user_manual_block",
    "user_block_rule",
    "group_block",
    "group_block_rule",
    "auto_suspension",
    "group_shared_pool",
    "model_policy_violation",
    "project_hard_cap",
}


class BlockingLayersTests(unittest.TestCase):
    def _assert_layer_schema(self, payload: dict):
        self.assertIn("blocking_layers", payload)
        self.assertIn("blocking_layer_count", payload)
        self.assertIn("multi_layer_blocked", payload)
        layers = payload["blocking_layers"]
        self.assertIsInstance(layers, list)
        self.assertEqual(payload["blocking_layer_count"], len(layers))
        self.assertEqual(payload["multi_layer_blocked"], len(layers) >= 2)
        for item in layers:
            self.assertEqual(set(item.keys()), {"layer", "source", "projects", "services", "until", "reason"})
            self.assertIn(item["layer"], VALID_LAYERS)
            self.assertIsInstance(item["source"], str)
            self.assertTrue(item["source"])
            self.assertTrue(item["projects"] is None or (isinstance(item["projects"], list) and len(item["projects"]) > 0))
            self.assertIsInstance(item["services"], list)
            self.assertTrue(len(item["services"]) > 0)
            self.assertTrue(set(item["services"]) <= set(config.VALID_SERVICES))
            self.assertTrue(item["until"] is None or isinstance(item["until"], str))
            self.assertIsInstance(item["reason"], str)
            self.assertTrue(item["reason"])

    def test_group_block_plus_project_hard_cap_lifecycle_across_all_endpoints(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app, body={"id": "group-c", "name": "Group C", "members": [ALICE]}))
        groups_svc.block_group(_ctx(app, path_params={"group_id": "group-c"}, body={
            "services": ["antigravity", "gemini_platform"],
            "reason": "Group C incident",
        }))
        # Spend on SPOKE_A triggers hard cap on SPOKE_A
        gcp.log_entries.append(_cost_entry(BOB, 150.0, project=SPOKE_A, surface="antigravity"))
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": SPOKE_A}, body={
            "amount": 100.0,
            "currency": "USD",
            "action": "hard_cap",
            "service_accounts": "block",
            "services": ["antigravity", "gemini_platform"],
            "apply": True,
            "confirm_service_account_impact": True,
        }))

        # Step 1: Alice is blocked by BOTH Group C AND Project A Hard Cap (even with 0 usage on SPOKE_A!)
        ucap = caps_svc.get_user_cap(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap)
        self.assertEqual(ucap["blocking_layer_count"], 2)
        self.assertTrue(ucap["multi_layer_blocked"])
        self.assertEqual([(l["layer"], l["source"]) for l in ucap["blocking_layers"]], [
            ("group_block", "group:group-c"),
            ("project_hard_cap", "project_cap:" + SPOKE_A),
        ])

        # List endpoint /v1/caps/users has identical blocking_layers with ZERO extra GCP RPCs
        listed = caps_svc.list_user_caps(_ctx(app, params={"fresh": "true"}))
        alice_row = next(r for r in listed["data"] if r["email"] == ALICE)
        self._assert_layer_schema(alice_row)
        self.assertEqual(alice_row["blocking_layers"], ucap["blocking_layers"])

        # Quota-status unscoped -> 2 layers
        qs_all = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(qs_all)
        self.assertEqual(qs_all["blocking_layer_count"], 2)
        self.assertTrue(qs_all["multi_layer_blocked"])

        # Quota-status scoped to SPOKE_A -> 2 layers (Group C global + SPOKE_A hard cap)
        qs_a = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                    params={"project": SPOKE_A, "fresh": "true"}))
        self._assert_layer_schema(qs_a)
        self.assertEqual(qs_a["blocking_layer_count"], 2)
        self.assertTrue(qs_a["multi_layer_blocked"])

        # Quota-status scoped to SPOKE_B -> ONLY 1 layer (Group C global; SPOKE_A cap does not apply to SPOKE_B)
        qs_b = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                    params={"project": SPOKE_B, "fresh": "true"}))
        self._assert_layer_schema(qs_b)
        self.assertEqual(qs_b["blocking_layer_count"], 1)
        self.assertFalse(qs_b["multi_layer_blocked"])
        self.assertEqual(qs_b["blocking_layers"][0]["layer"], "group_block")
        self.assertEqual(qs_b["blocking_layers"][0]["source"], "group:group-c")

        # Step 2: Lift Project A Hard Cap -> drops to 1 layer (group_block)
        spend_caps.lift_project_cap(_ctx(app, path_params={"project_id": SPOKE_A}, body={"reason": "approved"}))
        ucap2 = caps_svc.get_user_cap(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap2)
        self.assertEqual(ucap2["blocking_layer_count"], 1)
        self.assertFalse(ucap2["multi_layer_blocked"])
        self.assertEqual(ucap2["blocking_layers"][0]["layer"], "group_block")
        self.assertEqual(ucap2["blocking_layers"][0]["source"], "group:group-c")

        qs_a2 = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                     params={"project": SPOKE_A, "fresh": "true"}))
        self._assert_layer_schema(qs_a2)
        self.assertEqual(qs_a2["blocking_layer_count"], 1)
        self.assertFalse(qs_a2["multi_layer_blocked"])

        # Step 3: Unblock Group C -> drops to 0 layers []
        groups_svc.unblock_group(_ctx(app, path_params={"group_id": "group-c"}, body={"reason": "resolved"}))
        ucap3 = caps_svc.get_user_cap(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap3)
        self.assertEqual(ucap3["blocking_layers"], [])
        self.assertEqual(ucap3["blocking_layer_count"], 0)
        self.assertFalse(ucap3["multi_layer_blocked"])

        qs_a3 = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                     params={"project": SPOKE_A, "fresh": "true"}))
        self._assert_layer_schema(qs_a3)
        self.assertEqual(qs_a3["blocking_layers"], [])
        self.assertEqual(qs_a3["blocking_layer_count"], 0)
        self.assertFalse(qs_a3["multi_layer_blocked"])

    def test_protected_service_accounts_always_empty_blocking_layers(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=10.0, enforcement_mode="auto")
        protection.put_protected(_ctx(app, path_params={"email": CONSOLE_SA}, body={"note": "critical"}))
        gcp.log_entries.extend([
            _cost_entry(BOB, 200.0, project=HUB, surface="antigravity"),
            _cost_entry(CONSOLE_SA, 200.0, project=HUB, surface="antigravity"),
        ])
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": HUB}, body={
            "amount": 50.0,
            "action": "hard_cap",
            "service_accounts": "block",
            "apply": True,
            "confirm_service_account_impact": True,
        }))
        # Seed dormant user_caps records for protected SAs directly to verify compute_blocking_layers never leaks them
        def _seed_dormant(doc):
            doc.setdefault("blocks", {})[CONSOLE_SA] = {
                "email": CONSOLE_SA, "services": ["antigravity"], "projects": None,
                "reason": "dormant", "source": "manual",
            }
            doc.setdefault("rules", {})[RUNTIME_SA] = {
                "email": RUNTIME_SA, "type": "block", "services": ["antigravity"], "projects": None,
            }
            doc.setdefault("suspensions", {})[GOOGLE_AGENT] = {
                "email": GOOGLE_AGENT, "services": ["antigravity"], "projects": None, "reasons": ["cost"],
            }
            return doc

        app.store.mutate(caps_svc.USER_CAPS_DOC, _seed_dormant)

        for protected_sa in (RUNTIME_SA, ENFORCER_SA, GOOGLE_AGENT, CONSOLE_SA):
            with self.subTest(sa=protected_sa):
                ucap = caps_svc.get_user_cap(_ctx(app, path_params={"email": protected_sa}, params={"fresh": "true"}))
                self._assert_layer_schema(ucap)
                self.assertEqual(ucap["blocking_layers"], [])
                self.assertEqual(ucap["blocking_layer_count"], 0)
                self.assertFalse(ucap["multi_layer_blocked"])
                qs = user_quota.quota_status_handler(_ctx(app, path_params={"email": protected_sa},
                                                          params={"project": HUB, "fresh": "true"}))
                self._assert_layer_schema(qs)
                self.assertEqual(qs["blocking_layers"], [])
                self.assertEqual(qs["blocking_layer_count"], 0)
                self.assertFalse(qs["multi_layer_blocked"])

    def test_expired_notify_and_exempt_layers_never_appear(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_mode="auto")
        past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Expired manual block, expired block rule, expired suspension
        def _seed_expired(doc):
            doc["blocks"] = {
                ALICE: {"email": ALICE, "services": ["antigravity"], "projects": None,
                        "until": past, "reason": "expired manual", "source": "manual"},
            }
            doc["rules"] = {
                ALICE: {"email": ALICE, "type": "block", "services": ["antigravity"], "projects": None,
                        "until": past, "note": "expired rule"},
            }
            doc["suspensions"] = {
                ALICE: {"email": ALICE, "services": ["antigravity"], "projects": None,
                        "until": past, "reasons": ["cost"]},
            }
            return doc

        app.store.mutate(caps_svc.USER_CAPS_DOC, _seed_expired)

        # Project cap 1: action == "notify" (even though breached) -> MUST NOT appear
        # Project cap 2: action == "hard_cap" with Alice in exceptions and service_accounts == "exempt" -> MUST NOT appear for Alice or APP_SA
        gcp.log_entries.extend([
            _cost_entry(BOB, 200.0, project=SPOKE_A, surface="antigravity"),
            _cost_entry(BOB, 200.0, project=SPOKE_B, surface="antigravity"),
        ])
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": SPOKE_A}, body={
            "amount": 50.0, "action": "notify", "apply": True,
        }))
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": SPOKE_B}, body={
            "amount": 50.0, "action": "hard_cap", "service_accounts": "exempt",
            "exceptions": [ALICE], "apply": True,
        }))

        for target in (ALICE, APP_SA):
            ucap = caps_svc.get_user_cap(_ctx(app, path_params={"email": target}, params={"fresh": "true"}))
            self._assert_layer_schema(ucap)
            self.assertEqual(ucap["blocking_layers"], [], "Unexpected layer for %s: %s" % (target, ucap["blocking_layers"]))

        # Bob is NOT exempt on SPOKE_B -> DOES see SPOKE_B hard cap (and NOT SPOKE_A notify)
        bob_cap = caps_svc.get_user_cap(_ctx(app, path_params={"email": BOB}, params={"fresh": "true"}))
        self._assert_layer_schema(bob_cap)
        self.assertEqual([(l["layer"], l["source"]) for l in bob_cap["blocking_layers"]], [
            ("project_hard_cap", "project_cap:" + SPOKE_B),
        ])

    def test_all_remaining_layer_types_manual_rule_model_overlay_auto_and_shared_pool(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=20.0, enforcement_mode="auto")
        app.config["models"]["violation_action"] = "block_service"

        # Alice: user_manual_block (SPOKE_A/agy) + model_overlay (SPOKE_B/gp) + user_block_rule (HUB/agy)
        caps_svc.block_user(_ctx(app, path_params={"email": ALICE}, body={
            "projects": [SPOKE_A], "services": ["antigravity"], "reason": "manual a",
        }))
        caps_svc.put_user_cap(_ctx(app, path_params={"email": ALICE}, body={
            "type": "block", "projects": [HUB], "services": ["antigravity"], "note": "rule hub",
        }))
        user_model_rules.put_default_rule(_ctx(app, body={
            "mode": "deny_list", "models": [MODEL_CLAUDE],
            "on_violation": "block_service", "block_minutes": 60,
        }))
        gcp.log_entries.append(_cost_entry(ALICE, 1.0, project=SPOKE_B, surface="gemini_platform", model=MODEL_CLAUDE))
        user_model_rules.evaluate_all(_ctx(app), dry_run=False, trigger="test")

        ucap_a = caps_svc.get_user_cap(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap_a)
        self.assertEqual([(l["layer"], l["source"], l["projects"], l["services"]) for l in ucap_a["blocking_layers"]], [
            ("user_manual_block", "manual", [SPOKE_A], ["antigravity"]),
            ("user_block_rule", "user_rule", [HUB], ["antigravity"]),
            ("model_policy_violation", "model_policy", [SPOKE_B], ["gemini_platform"]),
        ])
        self.assertEqual(ucap_a["blocking_layer_count"], 3)
        self.assertTrue(ucap_a["multi_layer_blocked"])

        # Scoped quota-status isolates each layer cleanly by project
        qs_spoke_b = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                          params={"project": SPOKE_B, "fresh": "true"}))
        self._assert_layer_schema(qs_spoke_b)
        self.assertEqual([(l["layer"], l["source"]) for l in qs_spoke_b["blocking_layers"]], [
            ("model_policy_violation", "model_policy"),
        ])

        # Bob: auto_suspension + group_shared_pool + group_block_rule
        groups_svc.create_group(_ctx(app, body={"id": "g-pool", "name": "Pool", "members": [BOB]}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "g-pool"}, body={
            "type": "limit", "pool": "shared", "cost_cap": 10.0, "on_limit": "block",
        }))
        groups_svc.create_group(_ctx(app, body={"id": "g-brule", "name": "BRule", "members": [BOB]}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "g-brule"}, body={
            "type": "block", "services": ["antigravity"], "projects": [SPOKE_A], "note": "group rule block",
        }))
        gcp.log_entries.append(_cost_entry(BOB, 50.0, project=HUB, surface="gemini_platform", model=MODEL_AGY))
        _enforce(app)

        ucap_b = caps_svc.get_user_cap(_ctx(app, path_params={"email": BOB}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap_b)
        b_layers = {(l["layer"], l["source"]) for l in ucap_b["blocking_layers"]}
        self.assertIn(("group_block_rule", "group:g-brule"), b_layers)
        self.assertIn(("auto_suspension", "policy"), b_layers)
        self.assertIn(("group_shared_pool", "group:g-pool"), b_layers)
        self.assertTrue(ucap_b["multi_layer_blocked"])

    def test_list_user_caps_adds_zero_extra_gcp_rpcs_and_health_advertises_capability(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_mode="auto")
        for i in range(10):
            em = "user%d@example.com" % i
            gcp.log_entries.append(_cost_entry(em, 10.0, project=SPOKE_A, surface="antigravity"))
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": SPOKE_A}, body={
            "amount": 50.0, "action": "hard_cap", "apply": True,
        }))

        # Count ALL GCP requests (including CRM & Logging) during list_user_caps with warm caps_status cache -> 0 RPCs
        caps_svc.compute_caps_status(_ctx(app), fresh=True)
        rpc_log: list[tuple[str, str]] = []
        orig_request = gcp.request

        def _counting_request(method, url, **kwargs):
            rpc_log.append((method, url))
            return orig_request(method, url, **kwargs)

        gcp.request = _counting_request
        try:
            listed = caps_svc.list_user_caps(_ctx(app, params={}))
        finally:
            gcp.request = orig_request
        self.assertEqual(rpc_log, [], "list_user_caps performed extra GCP RPCs: %s" % rpc_log)
        self.assertEqual(len(listed["data"]), 10)
        for row in listed["data"]:
            self._assert_layer_schema(row)
            self.assertEqual(row["blocking_layer_count"], 1)
            self.assertEqual(row["blocking_layers"][0]["layer"], "project_hard_cap")

        # Authenticated /v1/health advertises blocking_layers capability
        app.environ["BOOTSTRAP_ADMIN_KEY"] = "boot_admin_secret_test_token_0123456789"
        app.authenticator = auth.Authenticator(app.store, app.config, environ=app.environ)
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("GET", "/v1/health", token=app.environ["BOOTSTRAP_ADMIN_KEY"])
            self.assertEqual(st, 200)
            self.assertIn("blocking_layers", body["capabilities"])

    def test_p0_1_project_hard_cap_until_uses_next_reset_not_now(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_mode="auto")
        gcp.log_entries.append(_cost_entry(BOB, 150.0, project=SPOKE_A, surface="antigravity"))
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": SPOKE_A}, body={
            "amount": 100.0, "action": "hard_cap", "apply": True,
        }))
        t1 = dt.datetime(2026, 12, 27, 6, 4, 46, tzinfo=dt.timezone.utc)
        t2 = dt.datetime(2026, 12, 27, 6, 4, 47, tzinfo=dt.timezone.utc)
        layers1 = caps_svc.compute_blocking_layers(_ctx(app), ALICE, now=t1)
        layers2 = caps_svc.compute_blocking_layers(_ctx(app), ALICE, now=t2)
        self.assertEqual(len(layers1), 1)
        self.assertEqual(layers1[0]["layer"], "project_hard_cap")
        self.assertEqual(layers1[0]["until"], "2027-01-01T00:00:00Z")
        self.assertEqual(layers1, layers2)

    def test_p1_1_repro1_notify_shared_pool_not_emitted_alongside_auto_suspension(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=50.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app, body={"id": "g-pool-notify", "name": "Notify Pool", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "g-pool-notify"}, body={
            "type": "limit", "pool": "shared", "cost_cap": 10.0, "on_limit": "notify",
        }))
        gcp.log_entries.append(_cost_entry(ALICE, 100.0, project=SPOKE_A, surface="antigravity"))
        _enforce(app)

        ucap = caps_svc.get_user_cap(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap)
        self.assertEqual([(l["layer"], l["source"]) for l in ucap["blocking_layers"]], [
            ("auto_suspension", "policy"),
        ])
        self.assertFalse(ucap["multi_layer_blocked"])

        qs = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                  params={"project": SPOKE_A, "fresh": "true"}))
        self._assert_layer_schema(qs)
        self.assertEqual([(l["layer"], l["source"]) for l in qs["blocking_layers"]], [
            ("auto_suspension", "policy"),
        ])
        self.assertFalse(qs["multi_layer_blocked"])

        # Even if a legacy pre-fix suspension record lacked source_holds and listed group:g-pool-notify in reasons
        def _seed_legacy(doc):
            s = dict((doc.get("suspensions") or {}).get(ALICE) or {})
            s.pop("source_holds", None)
            s["reasons"] = ["cost", "group:g-pool-notify"]
            doc.setdefault("suspensions", {})[ALICE] = s
            return doc

        app.store.mutate(caps_svc.USER_CAPS_DOC, _seed_legacy)
        layers_legacy = caps_svc.compute_blocking_layers(_ctx(app), ALICE)
        self.assertEqual([(l["layer"], l["source"]) for l in layers_legacy], [
            ("auto_suspension", "policy"),
        ])

    def test_p1_1_repro2_notify_personal_cap_and_explicit_only_sa_never_emit_auto_suspension(self):
        # Part A: Human with personal cap on_limit=notify + blocking shared pool -> ONLY group_shared_pool
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_mode="auto")
        caps_svc.put_user_cap(_ctx(app, path_params={"email": ALICE}, body={
            "type": "limit", "cost_cap": 10.0, "on_limit": "notify",
        }))
        groups_svc.create_group(_ctx(app, body={"id": "g-pool-blk", "name": "Blocking Pool", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "g-pool-blk"}, body={
            "type": "limit", "pool": "shared", "cost_cap": 20.0, "on_limit": "block",
        }))
        gcp.log_entries.append(_cost_entry(ALICE, 100.0, project=SPOKE_A, surface="antigravity"))
        _enforce(app)

        ucap_a = caps_svc.get_user_cap(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap_a)
        self.assertEqual([(l["layer"], l["source"]) for l in ucap_a["blocking_layers"]], [
            ("group_shared_pool", "group:g-pool-blk"),
        ])
        self.assertFalse(ucap_a["multi_layer_blocked"])

        # Part B: Service Account under default service_account_caps=explicit_only + global auto cost_cap=10
        # + blocking shared pool (service_account_action=block confirmed) -> ONLY group_shared_pool
        app2, gcp2 = _make_app(group_resolution="strictest", cost_cap=10.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app2, body={"id": "g-sa-pool", "name": "SA Pool", "members": [APP_SA]}))
        groups_svc.put_group_cap(_ctx(app2, path_params={"group_id": "g-sa-pool"}, body={
            "type": "limit", "pool": "shared", "cost_cap": 20.0, "on_limit": "block",
            "service_account_action": "block", "confirm_service_account_impact": True,
        }))
        gcp2.log_entries.append(_cost_entry(APP_SA, 50.0, project=SPOKE_A, surface="antigravity"))
        _enforce(app2)

        ucap_sa = caps_svc.get_user_cap(_ctx(app2, path_params={"email": APP_SA}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap_sa)
        self.assertEqual([(l["layer"], l["source"]) for l in ucap_sa["blocking_layers"]], [
            ("group_shared_pool", "group:g-sa-pool"),
        ])
        self.assertFalse(ucap_sa["multi_layer_blocked"])

        # Verify direct compute_blocking_layers without row agrees identically
        direct_sa = caps_svc.compute_blocking_layers(_ctx(app2), APP_SA)
        self.assertEqual([(l["layer"], l["source"]) for l in direct_sa], [
            ("group_shared_pool", "group:g-sa-pool"),
        ])

    def test_p1_1_repro3_cross_project_personal_cap_and_shared_pool_isolation(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=0.0, enforcement_mode="auto")
        caps_svc.put_user_cap(_ctx(app, path_params={"email": ALICE}, body={
            "type": "limit", "project_caps": {SPOKE_A: {"cost_cap": 10.0}},
        }))
        groups_svc.create_group(_ctx(app, body={"id": "g-pool-b", "name": "Pool B", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "g-pool-b"}, body={
            "type": "limit", "pool": "shared", "project_caps": {SPOKE_B: {"cost_cap": 10.0}}, "on_limit": "block",
        }))
        gcp.log_entries.extend([
            _cost_entry(ALICE, 50.0, project=SPOKE_A, surface="antigravity"),
            _cost_entry(ALICE, 50.0, project=SPOKE_B, surface="antigravity"),
        ])
        _enforce(app)

        # Unscoped: auto_suspension strictly on SPOKE_A, group_shared_pool strictly on SPOKE_B
        ucap = caps_svc.get_user_cap(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        self._assert_layer_schema(ucap)
        self.assertEqual([(l["layer"], l["source"], l["projects"]) for l in ucap["blocking_layers"]], [
            ("auto_suspension", "policy", [SPOKE_A]),
            ("group_shared_pool", "group:g-pool-b", [SPOKE_B]),
        ])
        self.assertTrue(ucap["multi_layer_blocked"])

        # ?project=SPOKE_A -> ONLY auto_suspension (NO group_shared_pool leak)
        qs_a = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                    params={"project": SPOKE_A, "fresh": "true"}))
        self._assert_layer_schema(qs_a)
        self.assertEqual([(l["layer"], l["source"], l["projects"]) for l in qs_a["blocking_layers"]], [
            ("auto_suspension", "policy", [SPOKE_A]),
        ])
        self.assertFalse(qs_a["multi_layer_blocked"])

        # ?project=SPOKE_B -> ONLY group_shared_pool (NO auto_suspension leak)
        qs_b = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                    params={"project": SPOKE_B, "fresh": "true"}))
        self._assert_layer_schema(qs_b)
        self.assertEqual([(l["layer"], l["source"], l["projects"]) for l in qs_b["blocking_layers"]], [
            ("group_shared_pool", "group:g-pool-b", [SPOKE_B]),
        ])
        self.assertFalse(qs_b["multi_layer_blocked"])

        # ?project=HUB -> [] (neither layer applies to HUB)
        qs_h = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                    params={"project": HUB, "fresh": "true"}))
        self._assert_layer_schema(qs_h)
        self.assertEqual(qs_h["blocking_layers"], [])

    def test_p2_1_layer_scope_empty_projects_list_never_emits_phantom_layer(self):
        ok1, p1, svcs1 = caps_svc._layer_scope({"projects": [], "services": ["antigravity"]}, ["antigravity"])  # pylint: disable=protected-access
        self.assertEqual((ok1, p1, svcs1), (False, [], ["antigravity"]))
        ok2, p2, svcs2 = caps_svc._layer_scope({"projects": [123, ""], "services": ["antigravity"]}, ["antigravity"])  # pylint: disable=protected-access
        self.assertEqual((ok2, p2, svcs2), (False, [], ["antigravity"]))

        app, _ = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_mode="auto")

        def _seed_empty_projs(doc):
            doc.setdefault("blocks", {})[ALICE] = {
                "email": ALICE, "projects": [], "services": ["antigravity"],
                "reason": "malformed empty projects", "source": "manual",
            }
            return doc

        app.store.mutate(caps_svc.USER_CAPS_DOC, _seed_empty_projs)
        layers = caps_svc.compute_blocking_layers(_ctx(app), ALICE)
        self.assertEqual(layers, [])

    def test_p2_2_list_user_caps_zero_gcp_rpcs_with_google_agent_on_cold_cache(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_mode="auto")
        gcp.log_entries.extend([
            _cost_entry(BOB, 120.0, project=SPOKE_A, surface="antigravity"),
            _cost_entry(GOOGLE_AGENT, 10.0, project=SPOKE_A, surface="antigravity"),
        ])
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": SPOKE_A}, body={
            "amount": 50.0, "action": "hard_cap", "apply": True,
        }))
        # Warm caps_status, then explicitly evict spend_caps project_number cache to simulate cold cache
        caps_svc.compute_caps_status(_ctx(app), fresh=True)
        app.cache.clear("spend_caps")
        # Also test legacy project_caps record without stored project_number
        def _strip_pnum(doc):
            rec = dict((doc.get("projects") or {}).get(SPOKE_A) or {})
            rec.pop("project_number", None)
            doc.setdefault("projects", {})[SPOKE_A] = rec
            return doc

        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, _strip_pnum)
        app.cache.clear("spend_caps")
        # Re-warm caps_status after project_caps generation bump
        caps_svc.compute_caps_status(_ctx(app), fresh=True)
        app.cache.clear("spend_caps")

        rpc_log: list[tuple[str, str]] = []
        orig_request = gcp.request

        def _counting_request(method, url, **kwargs):
            rpc_log.append((method, url))
            return orig_request(method, url, **kwargs)

        gcp.request = _counting_request
        try:
            listed = caps_svc.list_user_caps(_ctx(app, params={}))
        finally:
            gcp.request = orig_request
        self.assertEqual(rpc_log, [], "list_user_caps performed cold CRM/GCP RPCs with GOOGLE_AGENT: %s" % rpc_log)
        agent_row = next(r for r in listed["data"] if r["email"] == GOOGLE_AGENT)
        self._assert_layer_schema(agent_row)
        self.assertEqual(agent_row["blocking_layers"], [])


if __name__ == "__main__":
    unittest.main()
