"""Regression tests for v1.9.1 money-critical remediation (DEF-B-01 .. DEF-B-38).

Covers pricing, pricing_sync, chargeback, spend_caps, wtu, user_quota, usage, usage_events,
usage_facts, models_catalog, model_registry, model_access, surface_models, user_model_rules,
and quotas with concrete numeric assertions and zero real GCP IDs or emails.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import unittest
from unittest import mock

from tests.unit.support import (
    LiveTestServer,
    build_test_app,
    make_audit_entry,
    make_inference_entry,
    make_test_config,
    make_vertex_entry,
)
from usage_caps_api import auth, config
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError, iso_z
from usage_caps_api.services import (
    base as svc_base,
    caps,
    chargeback,
    enforcers,
    model_access,
    model_registry,
    models_catalog as mc,
    pricing,
    pricing_sync,
    quotas,
    spend_caps,
    surface_models,
    usage,
    usage_events,
    usage_facts,
    user_model_rules,
    user_quota,
    webhooks,
    wtu,
)

ADMIN = "gcpai_boot_secret_1234567890"
UTC = dt.timezone.utc


def _ctx(app, *, body=None, params=None, headers=None, scopes=None, **path):
    sc = frozenset(auth.ALL_SCOPES) if scopes is None else frozenset(scopes)
    caller = auth.Caller("tester", "Tester", "api_key", sc, "tester")
    return svc_base.Ctx(app, app.config, caller, params=params, path_params=path, body=body, headers=headers)


class PricingAndChargebackHardeningTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()

    def test_def_b01_chargeback_no_cross_subsidy_between_projects(self):
        """$10 Antigravity Gemini in proj-a + $100 Claude in proj-b -> proj-a $10/$10/$0, proj-b $100/$0/$100."""
        cfg = make_test_config(
            workspace={"projects": ["proj-a", "proj-b"]},
            caps={"credit_per_user_month": 10.0, "chargeback_allocation_mode": "credit_share"},
            pricing={
                "source": "manual",
                "model_overrides": [
                    {"model": "gemini-test-pro", "input": 10.0, "output": 10.0},
                    {"model": "claude-test-sonnet", "input": 100.0, "output": 100.0},
                ],
            },
        )
        app, gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        gcp.log_entries = [
            make_inference_entry("alice@company.com", project="proj-a", model="gemini-test-pro",
                                 prompt=1_000_000, cand=0, ts=now, insert_id="a1"),
            make_inference_entry("alice@company.com", project="proj-b", model="claude-test-sonnet",
                                 prompt=1_000_000, cand=0, ts=now, insert_id="b1"),
        ]
        rep = chargeback.billing_users_report(_ctx(app, params={"month": now.strftime("%Y-%m")}))
        by_p = {p["project"]: p for p in rep["by_project"]}
        self.assertEqual(by_p["proj-a"]["cost"], 10.0)
        self.assertEqual(by_p["proj-a"]["credit_applied"], 10.0)
        self.assertEqual(by_p["proj-a"]["chargeable"], 0.0)
        self.assertEqual(by_p["proj-b"]["cost"], 100.0)
        self.assertEqual(by_p["proj-b"]["credit_applied"], 0.0)
        self.assertEqual(by_p["proj-b"]["chargeable"], 100.0)
        self.assertEqual(rep["totals"]["cost"], 110.0)
        self.assertEqual(rep["totals"]["credit_applied"], 10.0)
        self.assertEqual(rep["totals"]["chargeable"], 100.0)

    def test_def_b09_chargeback_project_filter_never_doubles_credit(self):
        """Querying ?project=proj-a and ?project=proj-b separately must sum to exactly $10 credit, not $20."""
        cfg = make_test_config(
            workspace={"projects": ["proj-a", "proj-b"]},
            caps={"credit_per_user_month": 10.0},
            pricing={"source": "manual", "model_overrides": [{"model": "gemini-test-pro", "input": 10.0, "output": 0.0}]},
        )
        app, gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        gcp.log_entries = [
            make_inference_entry("alice@company.com", project="proj-a", model="gemini-test-pro",
                                 prompt=1_000_000, cand=0, ts=now, insert_id="a1"),
            make_inference_entry("alice@company.com", project="proj-b", model="gemini-test-pro",
                                 prompt=1_000_000, cand=0, ts=now, insert_id="b1"),
        ]
        m = now.strftime("%Y-%m")
        rep_all = chargeback.billing_users_report(_ctx(app, params={"month": m}))
        rep_a = chargeback.billing_users_report(_ctx(app, params={"month": m, "project": "proj-a"}))
        rep_b = chargeback.billing_users_report(_ctx(app, params={"month": m, "project": "proj-b"}))
        self.assertEqual(rep_all["totals"]["credit_applied"], 10.0)
        self.assertEqual(rep_a["totals"]["credit_applied"], 5.0)
        self.assertEqual(rep_b["totals"]["credit_applied"], 5.0)
        self.assertEqual(rep_a["totals"]["chargeable"] + rep_b["totals"]["chargeable"],
                         rep_all["totals"]["chargeable"])

    def test_def_b10_krw_zero_decimal_credit_and_cost_partial_and_overage_only(self):
        cfg = make_test_config(
            workspace={"projects": ["proj-a"]},
            caps={"credit_per_user_month": 10.0, "exclude_included_quota": True},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, gcp = build_test_app(cfg=cfg)
        app.store.mutate("pricing", lambda d: d.update(
            synced_at="2026-12-01T00:00:00Z",
            models={"gemini-test-pro": {"input": 10.0, "output": 10.0}},
            fx={"rates": {"KRW": {"rate": 1400.0, "as_of": "2026-12-01T00:00:00Z"}}},
        ) or d)
        now = dt.datetime.now(UTC)
        # Alice has ONLY overage rows in exclude_included_quota=True -> must NOT subtract $10 again!
        ov = make_inference_entry("alice@company.com", project="proj-a", model="gemini-test-pro",
                                  prompt=1_000_000, cand=0, ts=now, insert_id="ov1")
        ov["jsonPayload"]["metadata"]["quotaType"] = "OVERAGE_QUOTA"
        # Bob has an unpriced model -> cost_partial=True and unknown_users=1 on rollup
        unk = make_inference_entry("bob@company.com", project="proj-a", model="unpriced-x-9",
                                   prompt=500_000, cand=0, ts=now, insert_id="u1")
        gcp.log_entries = [ov, unk]
        rep = chargeback.billing_users_report(_ctx(app, params={"month": now.strftime("%Y-%m")}))
        alice = next(u for u in rep["data"] if u["email"] == "alice@company.com")
        self.assertEqual(alice["credit_applied"], 0.0)
        self.assertEqual(alice["chargeable"], 10.0)
        self.assertTrue(rep["totals"]["cost_partial"])
        self.assertEqual(rep["totals"]["unknown_users"], 1)
        self.assertTrue(rep["by_project"][0]["cost_partial"])
        # by_surface keeps known sum (10.0) instead of collapsing whole surface to None
        self.assertEqual(rep["by_project"][0]["by_surface"]["antigravity"]["cost"], 10.0)
        self.assertTrue(rep["by_project"][0]["by_surface"]["antigravity"]["cost_partial"])

        # KRW zero-decimal and FX-converted credit ($10 * 1400 = 14,000 KRW)
        self.assertEqual(chargeback.to_cents(1400.6, "KRW"), 1401)
        self.assertEqual(chargeback.money(1401, "KRW"), 1401.0)
        self.assertEqual(chargeback.to_cents(10.005, "USD"), 1001)
        caps.update_policy(_ctx(app, body={"currency": "KRW", "exclude_included_quota": False}))
        rep_krw = chargeback.billing_users_report(_ctx(app, params={"month": now.strftime("%Y-%m")}))
        alice_k = next(u for u in rep_krw["data"] if u["email"] == "alice@company.com")
        self.assertEqual(alice_k["cost"], 14000.0)
        self.assertEqual(alice_k["credit_applied"], 14000.0)
        self.assertEqual(alice_k["chargeable"], 0.0)

    def test_def_b03_b17_per_traffic_long_context_and_claude_5m_1h_cache_write(self):
        mc.learn_models(["gemini-test-pro", "claude-test-sonnet"])
        self.assertEqual(
            pricing.classify_sku("Claude Test Sonnet Prompt Caching Write 5m Token Count", "Vertex AI", "count")[:2],
            ("claude-test-sonnet", "cache_write_5m"),
        )
        self.assertEqual(
            pricing.classify_sku("Claude Test Sonnet Prompt Caching Write 1h Token Count", "Vertex AI", "count")[:2],
            ("claude-test-sonnet", "cache_write_1h"),
        )
        table = pricing.PriceTable(currency="USD", prices={
            "gemini-test-pro": {
                "input": 2.0, "output": 10.0, "cached": 0.5,
                "tiers": {
                    "long_context": {"input": 4.0, "output": 20.0, "cached": 1.0},
                    "batch": {"input": 1.0, "output": 5.0},
                    "batch_long_context": {"input": 2.0, "output": 10.0},
                    "flex": {"input": 0.0, "output": 0.0},  # DEF-B-31: $0 tier must not fall back
                },
            },
            "claude-test-sonnet": {
                "input": 3.0, "output": 15.0, "cached": 0.3,
                "cache_write": 3.75, "cache_write_5m": 3.75, "cache_write_1h": 6.0,
                "tiers": {
                    "long_context": {"input": 6.0, "output": 22.5, "cached": 0.6,
                                     "cache_write": 7.5, "cache_write_5m": 7.5, "cache_write_1h": 12.0},
                },
            },
        })
        pr = pricing.Pricing(source="auto", table=table, provisioned="zero")
        # DEF-B-31: $0 flex tier stays 0.0
        self.assertEqual(pr.rates("gemini-test-pro", "flex")["input"], 0.0)
        # Provisioned (zero) long prompt + batch long prompt must NOT be billed at on-demand long ($4/$20)
        agg = {
            "input_tokens": 1_000_000, "output_tokens": 200_000, "total_tokens": 1_200_000,
            "long_input_tokens": 1_000_000, "long_output_tokens": 200_000,
            "by_traffic": {
                "provisioned": {"input_tokens": 500_000, "output_tokens": 100_000,
                                "long_input_tokens": 500_000, "long_output_tokens": 100_000},
                "batch": {"input_tokens": 500_000, "output_tokens": 100_000,
                          "long_input_tokens": 500_000, "long_output_tokens": 100_000},
            },
        }
        cost, priced, _ = pricing.model_cost("gemini-test-pro", agg, pr)
        self.assertTrue(priced)
        # Only batch_long_context: 0.5 * 2.0 + 0.1 * 10.0 = $2.00
        self.assertAlmostEqual(cost, 2.0, places=6)

        # Claude 5m vs 1h cache write + long_cache_write_tokens
        c_agg = {
            "input_tokens": 1_000_000, "cached_tokens": 100_000, "cache_write_tokens": 300_000,
            "output_tokens": 0, "total_tokens": 1_000_000,
            "long_input_tokens": 400_000, "long_cache_write_tokens": 100_000,
            "extra": {"cache_write_5m_tokens": 200_000, "cache_write_1h_tokens": 100_000,
                      "long_cache_write_1h_tokens": 100_000},
        }
        # Long: 300k uncached * $6 + 100k cw_1h * $12 = 1.8 + 1.2 = 3.0
        # Std:  300k uncached * $3 + 100k cached * $0.3 + 200k cw_5m * $3.75 = 0.9 + 0.03 + 0.75 = 1.68
        ccost, cpriced, _ = pricing.model_cost("claude-test-sonnet", c_agg, pr)
        self.assertTrue(cpriced)
        self.assertAlmostEqual(ccost, 4.68, places=6)

    def test_def_b15_image_output_only_without_details_is_partial(self):
        table = pricing.PriceTable(currency="USD", prices={
            "gemini-test-image": {"input": 0.30, "image_output": 30.0},
        })
        pr = pricing.Pricing(source="auto", table=table)
        # No candidatesTokensDetails -> output would be $0 -> must be cost_partial=True!
        agg_no_det = {"input_tokens": 1_000_000, "output_tokens": 100_000, "total_tokens": 1_100_000}
        cost, partial = pricing.estimate_cost({"by_model": {"gemini-test-image": agg_no_det}}, pr)
        self.assertAlmostEqual(cost, 0.30, places=6)
        self.assertTrue(partial)
        self.assertEqual(pricing.cost_basis("gemini-test-image", agg_no_det, pr), "unpriced")
        # With image_output_tokens covering all output -> priced=True!
        agg_det = {"input_tokens": 1_000_000, "output_tokens": 100_000, "total_tokens": 1_100_000,
                   "extra": {"image_output_tokens": 100_000}}
        cost2, partial2 = pricing.estimate_cost({"by_model": {"gemini-test-image": agg_det}}, pr)
        self.assertAlmostEqual(cost2, 3.30, places=6)
        self.assertFalse(partial2)
        self.assertEqual(pricing.cost_basis("gemini-test-image", agg_det, pr), "official_sku")

    def test_def_b16_override_delimiter_aware_and_preserves_cache_write_no_dupes(self):
        cfg = make_test_config(pricing={
            "source": "auto", "currency": "USD",
            "model_overrides": [{"model": "gemini-test-flash", "input": 0.5, "output": 1.0,
                                 "cache_write": 0.75, "audio_input": 2.0}],
        })
        app, _ = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        pr = pricing.resolve_pricing(ctx)
        self.assertTrue(pr.price("gemini-test-flash")[2])
        self.assertTrue(pr.price("gemini-test-flash-001")[2])
        self.assertTrue(pr.price("gemini-test-flash-preview-05")[2])
        self.assertFalse(pr.price("gemini-test-flash-lite")[2])
        self.assertFalse(pr.price("gemini-test-flash-image")[2])
        self.assertFalse(pr.price("gemini-test-flash-tts")[2])
        self.assertEqual(pr.rates("gemini-test-flash")["cache_write"], 0.75)
        self.assertEqual(pr.modality_rate("gemini-test-flash", "audio_input"), 2.0)
        # /v1/pricing returns exactly 1 row for gemini-test-flash (no duplicate between table.prices and pr.models)
        resp = pricing_sync.get_pricing(_ctx(app, params={"model": "gemini-test-flash"}))
        self.assertEqual(len(resp["data"]), 1)
        self.assertEqual(resp["data"][0]["cache_write"], 0.75)
        self.assertEqual(resp["data"][0]["audio_input"], 2.0)

    def test_def_b18_pricing_sync_preserves_synced_at_and_fx_on_failure_and_probes_all_services(self):
        cfg = make_test_config(pricing={
            "source": "auto", "currency": "USD", "model_overrides": [],
            "catalog_services": ["Vertex AI", "Partner AI"],
            "fx_sources": ["https://fx.example.com/latest"],
        })
        app, gcp = build_test_app(cfg=cfg)
        caps.update_policy(_ctx(app, body={"currency": "KRW"}))
        old_ts = "2026-11-01T00:00:00Z"
        app.store.mutate("pricing", lambda d: d.update(
            synced_at=old_ts,
            models={"gemini-test-pro": {"input": 1.0, "output": 2.0}},
            fx={"base": "USD", "rates": {"KRW": {"rate": 1350.0, "as_of": old_ts, "source": "prev"}}, "updated_at": old_ts},
        ) or d)

        def all_fail(m, u, p, b):
            if u.endswith("/v1/services"):
                return {"services": [{"serviceId": "S1", "displayName": "Vertex AI"},
                                     {"serviceId": "S2", "displayName": "Partner AI"}]}
            raise GcpError("unavailable", status=503, message="down")

        gcp.rest_handlers.append((lambda m, u, p, b: "cloudbilling.googleapis.com/v1/services" in u, all_fail))
        with mock.patch.object(pricing_sync, "_fetch_pinned_https", side_effect=OSError("timeout")):
            out = pricing_sync.sync_pricing(_ctx(app))
        doc, _ = app.store.load("pricing", fresh=True)
        self.assertEqual(out["services_failed"], 2)
        self.assertEqual(doc["synced_at"], old_ts)
        self.assertEqual(doc["fx"]["rates"]["KRW"]["rate"], 1350.0)
        self.assertIn("gemini-test-pro", doc["models"])

        # Probe services[1:] when services[0] has no FX rate
        def second_has_fx(m, u, p, b):
            if u.endswith("/v1/services"):
                return {"services": [{"serviceId": "S1", "displayName": "Vertex AI"},
                                     {"serviceId": "S2", "displayName": "Partner AI"}]}
            if "/S1/skus" in u:
                return {"skus": []}
            if "/S2/skus" in u and (p or {}).get("currencyCode") == "KRW":
                return {"skus": [{"pricingInfo": [{"currencyConversionRate": 1420.5, "effectiveTime": "2026-12-10T00:00:00Z"}]}]}
            return {"skus": []}

        gcp.rest_handlers[-1] = (lambda m, u, p, b: "cloudbilling.googleapis.com/v1/services" in u, second_has_fx)
        pricing_sync.sync_pricing(_ctx(app))
        doc2, _ = app.store.load("pricing", fresh=True)
        self.assertEqual(doc2["fx"]["rates"]["KRW"]["rate"], 1420.5)


class SpendCapsAndWtuHardeningTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()

    def test_def_b02_refuse_initial_project_cap_create_when_project_number_missing(self):
        cfg = make_test_config(caps={"spend_caps_enabled": False, "enforcement_backend": "iam_deny"})
        app, gcp = build_test_app(cfg=cfg)
        gcp.log_entries.append(make_vertex_entry(user="alice@company.com", prompt=500_000, cand=100_000))
        with mock.patch.object(spend_caps, "project_number", side_effect=GcpError("unavailable", 503, "crm down")):
            res = spend_caps.put_project_cap(_ctx(app, body={"monthly_usd": 0.01, "action": "hard_cap",
                                                             "confirm_service_account_impact": True},
                                                  project_id="test-ai-project"))
        self.assertEqual(res["apply_result"]["status"], "failed")
        self.assertEqual(res["apply_result"]["error"], "project_number_unavailable")
        self.assertEqual(gcp.deny_policies, {})

    def test_def_b05_telemetry_degraded_central_audit_truncated_records_and_no_substring(self):
        ur = usage.UsageResult("test")
        ur.ok = True
        ur.records = 5
        ur.degraded = {"bigquery:my-ai-hub.ds.tbl"}
        # Substring "ai" must NOT match "my-ai-hub" when central_audit_project is empty
        self.assertFalse(spend_caps._telemetry_degraded_for(ur, "ai"))  # pylint: disable=protected-access
        # Central audit match MUST fail closed for spoke "team-a"
        self.assertTrue(spend_caps._telemetry_degraded_for(ur, "team-a", central_audit_project="my-ai-hub"))  # pylint: disable=protected-access
        ur.degraded = set()
        ur.truncated = True
        self.assertTrue(spend_caps._telemetry_degraded_for(ur, "team-a"))  # pylint: disable=protected-access
        ur.truncated = False
        ur.records = 0
        self.assertTrue(spend_caps._telemetry_degraded_for(ur, "team-a", enforced=True))  # pylint: disable=protected-access
        self.assertFalse(spend_caps._telemetry_degraded_for(ur, "team-a", enforced=False))  # pylint: disable=protected-access

    def test_def_b08_spend_caps_fx_missing_never_treats_usd_override_as_krw(self):
        cfg = make_test_config(pricing={
            "source": "static", "currency": "USD",
            "model_overrides": [{"model": "gemini-test-pro", "input": 3.0, "output": 15.0}],
        })
        app, _ = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        counters = {"test-ai-project": {"by_model": {"gemini-test-pro": {"input_tokens": 1_000_000, "output_tokens": 0, "total_tokens": 1_000_000}}}}
        spend = spend_caps._project_spend_in_currency(ctx, {"currency": "USD"}, counters, "KRW")  # pylint: disable=protected-access
        self.assertIsNone(spend["test-ai-project"])
        self.assertTrue(any(w.get("code") == "fx_rate_unavailable" for w in ctx.warnings))

    def test_def_b21_b34_delete_project_cap_deletes_budget_and_patch_includes_etag(self):
        cfg = make_test_config(
            workspace={"billing": {"account_id": "012345-6789AB-CDEF01"}},
            caps={"spend_caps_enabled": True},
        )
        app, gcp = build_test_app(cfg=cfg)
        deleted_urls = []

        def handle_delete(m, u, p, b):
            if m == "DELETE" and "billingbudgets.googleapis.com" in u:
                deleted_urls.append(u)
                bname = u.split("/v1/", 1)[1]
                gcp.budgets[:] = [x for x in gcp.budgets if x.get("name") != bname]
                return {}
            return None

        gcp.rest_handlers.append((lambda m, u, p, b: m == "DELETE" and "billingbudgets.googleapis.com" in u, handle_delete))
        spend_caps.put_project_cap(_ctx(app, body={"monthly_usd": 100.0}, project_id="test-ai-project"))
        self.assertEqual(len(gcp.budgets), 1)
        # Update -> PATCH body must include etag
        spend_caps.put_project_cap(_ctx(app, body={"monthly_usd": 200.0}, project_id="test-ai-project"))
        patches = [b for m, u, p, b in gcp.rest_calls if m == "PATCH" and "billingbudgets" in u]
        self.assertTrue(patches and patches[-1].get("etag"))
        # Delete -> deletes Cloud Billing Budget
        res = spend_caps.delete_project_cap(_ctx(app, project_id="test-ai-project"))
        self.assertTrue(res["deleted"])
        self.assertEqual(res["budget_delete"]["status"], "deleted")
        self.assertEqual(len(deleted_urls), 1)
        self.assertEqual(gcp.budgets, [])

    def test_def_b34_exempt_inherited_checked_and_rejected_in_cloud_billing(self):
        cfg = make_test_config(
            workspace={"billing": {"account_id": "012345-6789AB-CDEF01"}},
            caps={"spend_caps_enabled": True},
        )
        app, _ = build_test_app(cfg=cfg)
        with self.assertRaises(ApiError) as cm:
            spend_caps.put_project_cap(_ctx(app, body={"monthly_usd": 50.0, "service_accounts": "exempt"},
                                            project_id="test-ai-project"))
        self.assertEqual(cm.exception.code, "bad_request")

        # Mark pending rollback on trigger exception
        cfg2 = make_test_config(caps={"spend_caps_enabled": False,
                                      "enforcement_job": "projects/test-proj-1/locations/us-central1/jobs/enforcer-job"})
        app2, gcp2 = build_test_app(cfg=cfg2)
        gcp2.log_entries.append(make_vertex_entry(user="alice@company.com", prompt=500_000, cand=100_000))
        spend_caps.put_project_cap(_ctx(app2, body={"monthly_usd": 0.01, "apply": False,
                                                    "confirm_service_account_impact": True}, project_id="test-ai-project"))
        with mock.patch.object(caps, "_trigger_enforcer_job", side_effect=GcpError("unavailable", 503, "boom")):
            with self.assertRaises(GcpError):
                spend_caps.enforce_project_caps(_ctx(app2), use_job_if_configured=True)
        doc, _ = app2.store.load("project_caps", fresh=True)
        self.assertNotIn("pending_action", doc["projects"]["test-ai-project"])
        self.assertEqual(doc.get("active_deny_projects"), [])

    def test_rollback_pending_preserves_concurrent_active_deny_projects(self):
        cfg = make_test_config(caps={"spend_caps_enabled": False,
                                     "enforcement_job": "projects/test-proj-1/locations/us-central1/jobs/enforcer-job"})
        app, gcp = build_test_app(cfg=cfg)
        gcp.log_entries.append(make_vertex_entry(user="alice@company.com", prompt=500_000, cand=100_000))
        spend_caps.put_project_cap(_ctx(app, body={"monthly_usd": 0.01, "apply": False,
                                                   "confirm_service_account_impact": True}, project_id="test-ai-project"))
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update(active_deny_projects=["already-active"]) or d)

        def concurrent_add_then_fail(_ctx_arg):
            app.store.mutate(
                spend_caps.PROJECT_CAPS_DOC,
                lambda d: d.update(active_deny_projects=sorted(set(d.get("active_deny_projects") or ()) | {"concurrent-proj"})) or d,
            )
            raise GcpError("unavailable", 503, "job launch failed")

        with mock.patch.object(caps, "_trigger_enforcer_job", side_effect=concurrent_add_then_fail):
            with self.assertRaises(GcpError):
                spend_caps.enforce_project_caps(_ctx(app), use_job_if_configured=True)
        doc, _ = app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
        self.assertNotIn("pending_action", doc["projects"]["test-ai-project"])
        self.assertEqual(doc.get("active_deny_projects"), ["already-active", "concurrent-proj"])

        # Falsy job return also rolls back only added_active while preserving concurrent additions
        # (before falling through to inline direct apply).
        seen_after_rollback = []

        def concurrent_add_then_none(_ctx_arg):
            app.store.mutate(
                spend_caps.PROJECT_CAPS_DOC,
                lambda d: d.update(active_deny_projects=sorted(set(d.get("active_deny_projects") or ()) | {"concurrent-proj-2"})) or d,
            )
            return None

        def spy_apply(*a, **kw):
            snap_doc, _ = app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
            seen_after_rollback.append(list(snap_doc.get("active_deny_projects") or ()))
            return {"project": "test-ai-project", "status": "failed", "error": "stopped_in_test"}

        with mock.patch.object(caps, "_trigger_enforcer_job", side_effect=concurrent_add_then_none), \
                mock.patch.object(enforcers, "apply_project_cap", side_effect=spy_apply):
            spend_caps.enforce_project_caps(_ctx(app), use_job_if_configured=True)
        self.assertEqual(seen_after_rollback, [["already-active", "concurrent-proj", "concurrent-proj-2"]])
        doc2, _ = app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
        self.assertEqual(doc2.get("active_deny_projects"), ["already-active", "concurrent-proj", "concurrent-proj-2"])

        # CAS retry in mark_pending resets added_active so a concurrently added test-ai-project is not stripped.
        orig_save = app.store.backend.save
        retry_state = {"tripped": False}

        def conflict_once(name, d, gen):
            if name == spend_caps.PROJECT_CAPS_DOC and not retry_state["tripped"]:
                retry_state["tripped"] = True
                cur_doc, cur_gen = app.store.backend.load(name)
                cur_doc = dict(cur_doc)
                cur_doc["active_deny_projects"] = sorted(set(cur_doc.get("active_deny_projects") or ()) | {"test-ai-project"})
                orig_save(name, cur_doc, cur_gen)
                raise StoreConflict()
            return orig_save(name, d, gen)

        app.store.backend.save = conflict_once
        try:
            with mock.patch.object(caps, "_trigger_enforcer_job", side_effect=GcpError("unavailable", 503, "boom")):
                with self.assertRaises(GcpError):
                    spend_caps.enforce_project_caps(_ctx(app), use_job_if_configured=True)
        finally:
            app.store.backend.save = orig_save
        doc3, _ = app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
        self.assertIn("test-ai-project", doc3.get("active_deny_projects") or [])
        self.assertIn("concurrent-proj", doc3.get("active_deny_projects") or [])

    def test_rollback_pending_does_not_clobber_untouched_none_project_concurrent_state(self):
        cfg = make_test_config(
            workspace={"projects": ["proj-b"]},
            caps={"spend_caps_enabled": False,
                  "enforcement_job": "projects/test-proj-1/locations/us-central1/jobs/enforcer-job"},
        )
        app, gcp = build_test_app(cfg=cfg)
        # test-ai-project exceeds its cap (iam_op="create"); proj-b stays well under cap (iam_op="none").
        gcp.log_entries.append(make_vertex_entry(user="alice@company.com", project="test-ai-project",
                                                 prompt=500_000, cand=100_000))
        spend_caps.put_project_cap(_ctx(app, body={"monthly_usd": 0.01, "apply": False,
                                                   "confirm_service_account_impact": True}, project_id="test-ai-project"))
        spend_caps.put_project_cap(_ctx(app, body={"monthly_usd": 9999.0, "apply": False,
                                                   "confirm_service_account_impact": True}, project_id="proj-b"))

        def concurrent_run_b_then_fail(_ctx_arg):
            def run_b(d):
                projs = dict(d.get("projects") or {})
                pb = dict(projs["proj-b"])
                pb["enforced_period"] = "2026-12"
                pb["enforced_at"] = "2026-12-22T12:00:00Z"
                pb["pending_action"] = "enforce"
                projs["proj-b"] = pb
                d["projects"] = projs
                d["active_deny_projects"] = sorted(set(d.get("active_deny_projects") or ()) | {"proj-b"})
                return d
            app.store.mutate(spend_caps.PROJECT_CAPS_DOC, run_b)
            raise GcpError("unavailable", 503, "run A job launch failed")

        with mock.patch.object(caps, "_trigger_enforcer_job", side_effect=concurrent_run_b_then_fail):
            with self.assertRaises(GcpError):
                spend_caps.enforce_project_caps(_ctx(app), use_job_if_configured=True)
        doc, _ = app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
        self.assertEqual(doc.get("active_deny_projects"), ["proj-b"])
        self.assertNotIn("pending_action", doc["projects"]["test-ai-project"])
        pb_after = doc["projects"]["proj-b"]
        self.assertEqual(pb_after.get("enforced_period"), "2026-12")
        self.assertEqual(pb_after.get("enforced_at"), "2026-12-22T12:00:00Z")
        self.assertEqual(pb_after.get("pending_action"), "enforce")

    def test_def_b19_b33_wtu_exceeded_align_sum_microseconds_and_user_quota(self):
        # Microseconds parsing (16 digits)
        ref = dt.datetime(2026, 12, 10, 3, 0, tzinfo=UTC)
        self.assertEqual(wtu.parse_window_start(str(int(ref.timestamp() * 1_000_000))), ref)
        # Missing window_start_time does NOT stay active forever
        old_series = {"points": [{"interval": {"endTime": iso_z(ref - dt.timedelta(days=10))},
                                  "value": {"int64Value": "100"}}]}
        wins = wtu._windows([old_series], ref)  # pylint: disable=protected-access
        self.assertFalse(wins[0]["active"])
        # exceeded uses ALIGN_SUM
        app, gcp = build_test_app()
        aligners = {}

        def mon(m, u, p, b):
            flt = str((p or {}).get("filter") or "")
            mt = flt.split('"')[1] if '"' in flt else ""
            aligners[mt.rsplit("/", 1)[-1]] = (p or {}).get("aggregation.perSeriesAligner")
            if mt.endswith("/net_usage") and "plus_pp" in mt:
                return {"timeSeries": [{"metric": {"type": mt, "labels": {"window_start_time": str(int(ref.timestamp()))}},
                                        "resource": {"labels": {"location": "global"}},
                                        "points": [{"interval": {"endTime": iso_z(ref)}, "value": {"int64Value": "10"}}]}]}
            return {"timeSeries": []}

        gcp.rest_handlers.append((lambda m, u, p, b: "monitoring.googleapis.com" in u, mon))
        wtu.read_series(_ctx(app), "test-ai-project", now=ref)
        self.assertEqual(aligners.get("exceeded"), "ALIGN_SUM")
        self.assertEqual(aligners.get("net_usage"), "ALIGN_MAX")

        # user_quota: forwards fresh, reports model_policy block, forecasts token_cap
        snap = {
            "status": "blocked", "block_source": "model_policy", "restore_at": "2026-12-11T00:00:00Z",
            "utilization_pct": 40.0,
            "limit": {"token_cap": 1_000_000, "currency": "USD"},
            "usage": {"total_tokens": 500_000, "requests": 10},
            "period": {"start": iso_z(ref - dt.timedelta(hours=10)), "next_reset": iso_z(ref + dt.timedelta(hours=10))},
            "projects": [],
        }
        seen_fresh = []
        with mock.patch.object(caps, "get_user_cap_snapshot", return_value=snap), \
                mock.patch.object(wtu, "project_status",
                                  side_effect=lambda c, p, include_users=False, fresh=False: seen_fresh.append(fresh) or {"pools": [], "users": {"data": []}}), \
                mock.patch.object(user_quota, "utcnow", return_value=ref):
            qs = user_quota.quota_status_handler(_ctx(app, params={"fresh": "true"}, email="alice@company.com"))
        self.assertEqual(seen_fresh, [True])
        self.assertEqual(qs["headline"]["limiting_factor"], "model_policy")
        self.assertEqual(qs["personal_cap"]["forecast"]["unit"], "tokens")
        self.assertEqual(qs["personal_cap"]["forecast"]["projected_pct_at_reset"], 100.0)

    def test_def_b18_live_catalog_prices_non_usd_missing_fx_no_1_0_drop(self):
        mc.learn_models(["gemini-test-pro"])
        app, gcp = build_test_app(cfg=make_test_config(pricing={"source": "auto", "catalog_services": ["Vertex AI"]}))
        # 1400 KRW per 1M tokens -> 0.0014 KRW per token (> 0.0005 if wrongly treated as USD with fx=1.0!)
        skus = [{
            "name": "services/S1/skus/k1", "description": "Gemini Test Pro Input Text Token Count",
            "pricingInfo": [{"pricingExpression": {"usageUnit": "count", "usageUnitDescription": "count",
                                                   "baseUnitConversionFactor": 1_000_000,
                                                   "tieredRates": [{"unitPrice": {"units": "1400", "nanos": 0}}]}}],
        }]
        gcp.rest_handlers.append((lambda m, u, p, b: u.endswith("/v1/services"),
                                  {"services": [{"serviceId": "S1", "displayName": "Vertex AI"}]}))
        gcp.rest_handlers.append((lambda m, u, p, b: u.endswith("/skus"), {"skus": skus}))
        prices, rate, _ = pricing_sync.live_catalog_prices(_ctx(app), "KRW")
        self.assertIsNone(rate)
        self.assertIn("gemini-test-pro", prices)
        self.assertEqual(prices["gemini-test-pro"]["input"], 1400.0)

    def test_def_b34_exempt_identities_admins_and_exact_project_number(self):
        from usage_caps_api.services import protection
        app, _ = build_test_app()
        ur = usage.UsageResult("test")
        ur.ok = True
        ur.users = {
            "service-91234@gcp-sa-aiplatform.iam.gserviceaccount.com": {"by_project": {"test-ai-project": {"requests": 1}}},
            "service-123@gcp-sa-aiplatform.iam.gserviceaccount.com": {"by_project": {"test-ai-project": {"requests": 1}}},
        }
        pol = {"protected_admins": ["padmin@company.com"], "breakglass_admins": ["bg@company.com"]}
        prot = protection.load(_ctx(app))
        with mock.patch.object(spend_caps, "project_number", return_value="123"):
            items = spend_caps.exempt_identities(_ctx(app), pol, "test-ai-project", {"amount": 100}, ur, prot)
        by_em = {it["email"]: it["reason"] for it in items}
        self.assertEqual(by_em.get("padmin@company.com"), "protected_admin")
        self.assertEqual(by_em.get("bg@company.com"), "breakglass_admin")
        self.assertIn("service-123@gcp-sa-aiplatform.iam.gserviceaccount.com", by_em)
        # L4-13: cross-project Google-managed service agents are now explicitly exempted too, while exact project-number
        # matching still refuses substring collisions ('123' must not match '91234').
        self.assertIn("service-91234@gcp-sa-aiplatform.iam.gserviceaccount.com", by_em)
        self.assertTrue(spend_caps._matches_project_number_in_email("service-123@gcp-sa-aiplatform.iam.gserviceaccount.com", "123"))  # pylint: disable=protected-access
        self.assertFalse(spend_caps._matches_project_number_in_email("service-91234@gcp-sa-aiplatform.iam.gserviceaccount.com", "123"))  # pylint: disable=protected-access


import threading
from tests.unit.governance_fakes import GovernanceFakeGcp
from usage_caps_api.services import groups, models_catalog, operations
from usage_caps_api.store import StoreConflict

HUB = "test-ai-project"
SPOKE = "team-b-project"


def _ctx_mq(app, scopes=None, body=None, params=None, headers=None, **path):
    sc = frozenset(auth.ALL_SCOPES if scopes is None else scopes)
    caller = auth.Caller("u", "u", "api_key", sc, "u")
    return svc_base.Ctx(app, app.config, caller, body=body, params=params, headers=headers, path_params=path)


class VerifyModelAccess(unittest.TestCase):
    def setUp(self):
        cfg = make_test_config(workspace={"projects": [SPOKE]}, models={"violation_action": "block_service"})
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())

    def test_reconcile_respects_write_guards_and_no_force(self):
        ctx = _ctx_mq(self.app)
        self.gcp.org_policies[f"projects/{HUB}/policies/vertexai.allowedModels"] = {
            "name": f"projects/{HUB}/policies/vertexai.allowedModels",
            "spec": {"etag": "e1", "rules": [{"values": {"allowedValues": ["publishers/google/models/gemini-test-pro:predict"]}}]},
        }
        self.app.store.mutate(model_access.INTENT_DOC, lambda d: d.update(scopes={
            f"projects/{HUB}": {"mode": "allow_list", "models": ["nonexistent-*"], "actions": ["predict"], "inherit_from_parent": False},
            "projects/removed-proj": {"mode": "deny_list", "models": ["claude-*"], "actions": ["predict"], "inherit_from_parent": False},
            "folders/999": {"mode": "deny_list", "models": ["claude-*"], "actions": ["predict"], "inherit_from_parent": False},
        }) or d)
        res = model_access.reconcile(ctx)
        by_scope = {r["scope"]: r for r in res["results"]}
        self.assertEqual(by_scope[f"projects/{HUB}"]["status"], "failed")
        self.assertEqual(by_scope[f"projects/{HUB}"]["error"], "lockout_prevented")
        kept = self.gcp.org_policies[f"projects/{HUB}/policies/vertexai.allowedModels"]["spec"]["rules"][0]["values"]["allowedValues"]
        self.assertEqual(kept, ["publishers/google/models/gemini-test-pro:predict"])
        self.assertEqual(by_scope["projects/removed-proj"]["status"], "skipped")
        self.assertEqual(by_scope["folders/999"]["status"], "skipped")
        self.assertEqual(res["skipped"], 2)

        self.app.config["models"]["allow_org_policy_writes"] = False
        self.app.store.mutate(model_access.INTENT_DOC, lambda d: d.update(scopes={
            f"projects/{HUB}": {"mode": "deny_list", "models": ["claude-*"], "actions": ["predict"], "inherit_from_parent": False},
        }) or d)
        res2 = model_access.reconcile(_ctx_mq(self.app))
        self.assertEqual(res2["results"][0]["status"], "skipped")
        self.assertEqual(res2["applied"], 0)

    def test_parse_policy_preserves_conditional_rules(self):
        raw = {
            "name": f"projects/{HUB}/policies/vertexai.allowedModels",
            "spec": {"etag": "e1", "rules": [
                {"condition": {"expression": "resource.matchTag('env', 'dev')", "title": "dev"}, "allowAll": True},
                {"values": {"deniedValues": ["publishers/anthropic/models/claude-test-sonnet:predict"]}},
            ]},
        }
        parsed = model_access.parse_policy(raw)
        self.assertEqual(parsed["mode"], "deny_list")
        self.assertTrue(parsed["has_conditional_rules"])
        self.assertEqual(len(parsed["conditional_rules"]), 1)
        cond_only = {
            "name": f"projects/{HUB}/policies/vertexai.allowedModels",
            "spec": {"etag": "e2", "rules": [{"condition": {"expression": "true"}, "denyAll": True}]},
        }
        p2 = model_access.parse_policy(cond_only)
        self.assertEqual(p2["mode"], "conditional")
        self.assertEqual(model_access.decide(p2, "google", "gemini-test-pro")[0], "unknown")

    def test_impact_preview_filters_to_vertex_and_marks_folder_approximate(self):
        now = dt.datetime.now(UTC) - dt.timedelta(minutes=5)
        self.gcp.log_entries = [
            make_inference_entry("agy@company.com", project=HUB, model="claude-test-sonnet", ts=now, insert_id="a1"),
            make_vertex_entry(user="vx@company.com", project=HUB, model="claude-test-sonnet", publisher="anthropic", ts=now, insert_id="v1"),
        ]
        ctx = _ctx_mq(self.app)
        cat = model_registry.load_catalog(ctx)
        parsed_new = {"mode": "deny_all", "allowed_values": [], "denied_values": []}
        imp = model_access.impact_preview(ctx, f"projects/{HUB}", parsed_new, cat)
        self.assertEqual(imp["surface"], "gemini_platform")
        self.assertEqual(imp["affected_users"], 1)
        self.assertEqual(imp["denied_models_in_use"][0]["sample_users"], ["vx@company.com"])
        imp_f = model_access.impact_preview(ctx, "folders/123", parsed_new, cat)
        self.assertTrue(imp_f.get("scope_approximate"))


class VerifyModelRegistryAndCatalog(unittest.TestCase):
    def setUp(self):
        cfg = make_test_config(workspace={"projects": [SPOKE]})
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())

    def test_usage_by_model_group_by_surface_splits_dual_surface(self):
        now = dt.datetime.now(UTC) - dt.timedelta(minutes=5)
        self.gcp.log_entries = [
            make_inference_entry("a@company.com", project=HUB, model="gemini-test-pro", prompt=100, cand=50, ts=now, insert_id="a1"),
            make_vertex_entry(user="a@company.com", project=HUB, model="gemini-test-pro", publisher="google", prompt=1000, cand=500, ts=now, insert_id="v1"),
        ]
        res = model_registry.usage_by_model(_ctx_mq(self.app, params={"group_by": "surface"}))
        row = next(r for r in res["data"] if r["model"] == "gemini-test-pro")
        by_s = {g["key"]: g["total_tokens"] for g in row["groups"]}
        self.assertEqual(by_s, {"antigravity": 150, "gemini_platform": 1500})

    def test_load_catalog_retries_after_ttl_even_with_prior_errors(self):
        old_ts = (dt.datetime.now(UTC) - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.app.store.mutate(model_registry.CATALOG_DOC, lambda d: d.update(
            fetched_at=old_ts, errors={"other": "not_found"},
            models={"gemini-test-pro": {"id": "gemini-test-pro", "publisher": "google"}}) or d)
        cat = model_registry.load_catalog(_ctx_mq(self.app))
        self.assertIn("claude-test-sonnet", cat)

    def test_mutate_retry_no_duplicate_accumulators(self):
        orig_save = self.app.store.backend.save
        calls = {"n": 0}

        def flaky_save(name, doc, gen):
            calls["n"] += 1
            if name == model_registry.CATALOG_DOC and calls["n"] in (1, 3):
                raise StoreConflict()
            return orig_save(name, doc, gen)

        self.app.store.backend.save = flaky_save
        res = model_registry.discover(_ctx_mq(self.app))
        self.assertEqual(len(res["added"]), len(set(res["added"])))

    def test_catalog_thread_safety(self):
        errs = []

        def worker(i):
            try:
                models_catalog.learn_models(f"fam{i % 5}-model-{j}" for j in range(10))
                models_catalog.parse_sku(f"Fam{i % 5} Model 1 Input Token Count")
                model_registry.guess_publisher("gemini-test-pro")
            except Exception as e:  # pylint: disable=broad-except
                errs.append(e)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errs, [])


class VerifyUserModelRules(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        cfg = make_test_config(workspace={"projects": [SPOKE]}, models={"violation_action": "block_service"})
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())

    def test_surfaces_enforced_on_limits_and_dual_surface_access(self):
        now = dt.datetime.now(UTC)
        t_use = now - dt.timedelta(minutes=2)
        if t_use.date() != now.date():
            now = t_use + dt.timedelta(minutes=1)
        self.gcp.log_entries = [
            make_inference_entry("u@company.com", project=HUB, model="claude-test-sonnet", prompt=5000, cand=0, ts=t_use, insert_id="a1"),
            make_vertex_entry(user="u@company.com", project=SPOKE, model="claude-test-sonnet", publisher="anthropic", prompt=100, cand=0, ts=t_use, insert_id="v1"),
        ]
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="u@company.com", body={
            "mode": "deny_list", "models": ["claude-*"], "surfaces": ["gemini_platform"],
            "limits": [{"model": "*", "daily_tokens": 1000}], "on_violation": "block_service",
        }))
        ev = user_model_rules.evaluate_all(_ctx_mq(self.app), dry_run=True, now=now)
        types = [(v["type"], v.get("surface"), v.get("metric")) for v in ev["violations"]]
        self.assertIn(("model_denied", "gemini_platform", None), types)
        self.assertFalse(any(t[0] == "limit_exceeded" for t in types), types)

    def test_event_violations_surface_and_upper_bound(self):
        now = dt.datetime.now(UTC)
        rule = {"mode": "unrestricted", "surfaces": ["antigravity"], "limits": [{"model": "*", "rpm": 2}]}
        item_agy = {"model": "gemini-test-pro", "surface": "antigravity", "ts": now, "key": "k1", "total_tokens": 10}
        item_vx = {"model": "gemini-test-pro", "surface": "gemini_platform", "ts": now, "key": "k2", "total_tokens": 10}
        future_agy = {"model": "gemini-test-pro", "surface": "antigravity", "ts": now + dt.timedelta(seconds=30), "key": "k3", "total_tokens": 10}
        old_agy = {"model": "gemini-test-pro", "surface": "antigravity", "ts": now - dt.timedelta(seconds=30), "key": "k0", "total_tokens": 10}
        self.assertEqual(user_model_rules._event_violations(rule, item_agy, [item_vx, future_agy])[0], [])
        self.assertEqual(len(user_model_rules._event_violations(rule, item_agy, [old_agy, future_agy])[0]), 1)
        self.assertEqual(user_model_rules._event_violations(rule, item_vx, [old_agy, item_agy])[0], [])

    def test_require_block_authority_blocks_widening_allows_relaxing(self):
        prev = {
            "mode": "deny_list", "models": ["claude-*", "mistral-*"], "surfaces": ["antigravity"],
            "limits": [{"model": "*", "rpm": 5}], "on_violation": "block_service",
            "block_services": ["antigravity", "gemini_platform"], "block_minutes": 60, "until": None,
        }
        mod_ctx = _ctx_mq(self.app, scopes={"models:write"})
        ok_rule = dict(prev, models=["claude-*"], limits=[{"model": "*", "rpm": 10}],
                       block_services=["antigravity"], block_minutes=30)
        user_model_rules.require_block_authority(mod_ctx, ok_rule, prev)
        for bad in [
            dict(prev, models=["claude-*", "mistral-*", "llama-*"]),
            dict(prev, mode="allow_list", models=[]),
            dict(prev, limits=[{"model": "*", "rpm": 0}]),
            dict(prev, surfaces=["antigravity", "gemini_platform"]),
            dict(prev, block_minutes=120),
        ]:
            with self.assertRaises(ApiError) as cm:
                user_model_rules.require_block_authority(mod_ctx, bad, prev)
            self.assertEqual(cm.exception.code, "forbidden")

    def test_delete_default_rule_keeps_user_and_group_rule_blocks(self):
        user_model_rules.put_default_rule(_ctx_mq(self.app, body={"mode": "deny_list", "models": ["claude-*"]}))
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="strict@company.com", body={"mode": "deny_list", "models": ["claude-*"]}))
        groups.create_group(_ctx_mq(self.app, body={"id": "g1", "name": "G1", "members": ["grp@company.com"]}))
        groups.put_group_model_rule(_ctx_mq(self.app, group_id="g1", body={"mode": "deny_list", "models": ["claude-*"]}))
        now = dt.datetime.now(UTC)
        for em in ("def@company.com", "strict@company.com", "grp@company.com"):
            it = {"person": em, "project": HUB, "ts": now, "key": em, "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
            user_model_rules.check_event(_ctx_mq(self.app), it, [it])
        res = user_model_rules.delete_default_rule(_ctx_mq(self.app))
        self.assertEqual(res["released_blocks"], ["def@company.com"])
        blocks = self.app.store.load("user_caps")[0]["blocks"]
        self.assertIn("strict@company.com", blocks)
        self.assertIn("grp@company.com", blocks)

    def test_rate_limits_empty_allow_list_and_block_release(self):
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="u@company.com", body={
            "mode": "allow_list", "models": [], "force": True, "on_violation": "block_service",
            "limits": [{"model": "*", "rpm": 2}],
        }))
        res = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="u@company.com", body={
            "limits": [{"model": "*", "rpm": 10}],
        }))
        self.assertEqual(res["limits"][0]["rpm"], 10)
        self.app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update(violations=[{
            "id": "mv_lim_u", "email": "u@company.com", "type": "limit_exceeded",
            "metric": "rpm", "model": "*", "surface": "antigravity", "observed": 10, "limit": 10,
        }]) or d)
        self.app.store.mutate("user_caps", lambda d: d.update(blocks={
            "u@company.com": {"email": "u@company.com", "source": "model_policy", "services": ["antigravity"],
                              "projects": [HUB], "until": "2099-01-01T00:00:00Z", "violation_ids": ["mv_lim_u"]}
        }) or d)
        dres = user_model_rules.delete_user_rate_limits(_ctx_mq(self.app, email="u@company.com"))
        self.assertEqual(dres["released_blocks"], ["u@company.com"])

    def test_group_rule_changes_do_not_unblock_personal_or_other_group_blocks(self):
        # alice: personal blocking rule; dave: higher-priority team-b blocking rule; charlie: solely team-a.
        groups.create_group(_ctx_mq(self.app, body={
            "id": "team-b", "name": "Team B", "priority": 10, "members": ["dave@company.com"],
        }))
        groups.create_group(_ctx_mq(self.app, body={
            "id": "team-a", "name": "Team A", "priority": 20,
            "members": ["alice@company.com", "dave@company.com", "charlie@company.com"],
        }))
        groups.create_group(_ctx_mq(self.app, body={
            "id": "team-a-2", "name": "Team A2", "priority": 15, "members": ["sub@company.com"],
        }))
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="alice@company.com", body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        groups.put_group_model_rule(_ctx_mq(self.app, group_id="team-b", body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        groups.put_group_model_rule(_ctx_mq(self.app, group_id="team-a-2", body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        groups.put_group_model_rule(_ctx_mq(self.app, group_id="team-a", body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        now = dt.datetime.now(UTC)

        def trigger_claude(em: str, idx: int):
            it = {"person": em, "project": HUB, "ts": now + dt.timedelta(seconds=idx),
                  "key": f"{em}-{idx}", "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
            user_model_rules.check_event(_ctx_mq(self.app), it, [it])

        for i, em in enumerate(("alice@company.com", "dave@company.com", "charlie@company.com", "sub@company.com")):
            trigger_claude(em, i)
        # Also make sub a member of team-a (lower priority than team-a-2) to prove no substring collision on group:team-a.
        groups.update_members(_ctx_mq(self.app, group_id="team-a", body={"add": ["sub@company.com"]}))
        blocks0 = self.app.store.load("user_caps")[0]["blocks"]
        self.assertEqual(blocks0["alice@company.com"]["rule_sources"], ["user"])
        self.assertEqual(blocks0["dave@company.com"]["rule_sources"], ["group:team-b"])
        self.assertEqual(blocks0["charlie@company.com"]["rule_sources"], ["group:team-a"])
        self.assertEqual(blocks0["sub@company.com"]["rule_sources"], ["group:team-a-2"])

        # 1) Relax team-a rule to notify -> only charlie unblocked.
        rel_notify = groups.put_group_model_rule(_ctx_mq(self.app, group_id="team-a", body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "notify",
        }))
        self.assertEqual(rel_notify.get("released_blocks"), ["charlie@company.com"])
        blocks1 = self.app.store.load("user_caps")[0]["blocks"]
        self.assertNotIn("charlie@company.com", blocks1)
        for kept in ("alice@company.com", "dave@company.com", "sub@company.com"):
            self.assertIn(kept, blocks1)

        # 2) Re-enable team-a and re-block charlie; DELETE group model rule -> only charlie unblocked.
        groups.put_group_model_rule(_ctx_mq(self.app, group_id="team-a", body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        trigger_claude("charlie@company.com", 10)
        rel_del_rule = groups.delete_group_model_rule(_ctx_mq(self.app, group_id="team-a"))
        self.assertEqual(rel_del_rule.get("released_blocks"), ["charlie@company.com"])
        blocks2 = self.app.store.load("user_caps")[0]["blocks"]
        self.assertNotIn("charlie@company.com", blocks2)
        for kept in ("alice@company.com", "dave@company.com", "sub@company.com"):
            self.assertIn(kept, blocks2)

        # 3) Re-add team-a rule and re-block charlie; remove alice, dave, sub, charlie -> only charlie unblocked.
        groups.put_group_model_rule(_ctx_mq(self.app, group_id="team-a", body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        trigger_claude("charlie@company.com", 20)
        groups.update_members(_ctx_mq(self.app, group_id="team-a", body={
            "remove": ["alice@company.com", "dave@company.com", "charlie@company.com", "sub@company.com"],
        }))
        blocks3 = self.app.store.load("user_caps")[0]["blocks"]
        self.assertNotIn("charlie@company.com", blocks3)
        for kept in ("alice@company.com", "dave@company.com", "sub@company.com"):
            self.assertIn(kept, blocks3)

        # 4) Re-add members and re-block charlie; exclude alice & charlie -> only charlie unblocked.
        groups.update_members(_ctx_mq(self.app, group_id="team-a", body={
            "add": ["alice@company.com", "dave@company.com", "charlie@company.com", "sub@company.com"],
        }))
        trigger_claude("charlie@company.com", 30)
        groups.update_exclusions(_ctx_mq(self.app, group_id="team-a", body={
            "add": ["alice@company.com", "charlie@company.com"],
        }))
        blocks4 = self.app.store.load("user_caps")[0]["blocks"]
        self.assertNotIn("charlie@company.com", blocks4)
        for kept in ("alice@company.com", "dave@company.com", "sub@company.com"):
            self.assertIn(kept, blocks4)

        # 5) Unexclude, re-block charlie, DELETE group team-a -> only charlie unblocked.
        groups.update_exclusions(_ctx_mq(self.app, group_id="team-a", body={
            "remove": ["alice@company.com", "charlie@company.com"],
        }))
        trigger_claude("charlie@company.com", 40)
        rel_del_grp = groups.delete_group(_ctx_mq(self.app, group_id="team-a"))
        self.assertEqual(rel_del_grp.get("released_blocks"), ["charlie@company.com"])
        blocks5 = self.app.store.load("user_caps")[0]["blocks"]
        self.assertNotIn("charlie@company.com", blocks5)
        for kept in ("alice@company.com", "dave@company.com", "sub@company.com"):
            self.assertIn(kept, blocks5)

    def test_put_user_rate_limits_does_not_release_default_or_access_blocks(self):
        # 1) bob blocked by default deny_list stays blocked when adding a blocking rate limit (prev is None).
        user_model_rules.put_default_rule(_ctx_mq(self.app, body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        now = dt.datetime.now(UTC)
        it_bob = {"person": "bob@company.com", "project": HUB, "ts": now, "key": "bob-1",
                  "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_bob, [it_bob])
        self.assertIn("bob@company.com", self.app.store.load("user_caps")[0]["blocks"])

        res_add = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="bob@company.com", body={
            "limits": [{"model": "*", "rpm": 10}], "on_violation": "block_service",
        }))
        self.assertNotIn("released_blocks", res_add)
        self.assertIn("bob@company.com", self.app.store.load("user_caps")[0]["blocks"])

        # Clearing limits on bob (still inheriting default deny_list) must also keep bob blocked.
        res_clear = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="bob@company.com", body={
            "limits": [], "on_violation": "block_service",
        }))
        self.assertNotIn("released_blocks", res_clear)
        self.assertIn("bob@company.com", self.app.store.load("user_caps")[0]["blocks"])

        # Switching to on_violation=notify DOES release bob.
        res_notify = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="bob@company.com", body={
            "limits": [{"model": "*", "rpm": 10}], "on_violation": "notify",
        }))
        self.assertEqual(res_notify.get("released_blocks"), ["bob@company.com"])
        self.assertNotIn("bob@company.com", self.app.store.load("user_caps")[0]["blocks"])

        # prev is None + on_violation=notify releases an active default block.
        it_bob2 = {"person": "bob2@company.com", "project": HUB, "ts": now, "key": "bob2-1",
                   "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_bob2, [it_bob2])
        res_b2 = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="bob2@company.com", body={
            "limits": [{"model": "*", "rpm": 10}], "on_violation": "notify",
        }))
        self.assertEqual(res_b2.get("released_blocks"), ["bob2@company.com"])

        # 2) erin has personal blocking deny_list + rpm limit, blocked by model_denied -> clearing or relaxing limits
        #    must NOT release the access-violation block.
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="erin@company.com", body={
            "mode": "deny_list", "models": ["claude-*"],
            "limits": [{"model": "*", "rpm": 5}], "on_violation": "block_service",
        }))
        it_erin = {"person": "erin@company.com", "project": HUB, "ts": now, "key": "erin-1",
                   "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_erin, [it_erin])
        self.assertIn("erin@company.com", self.app.store.load("user_caps")[0]["blocks"])

        res_relax = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="erin@company.com", body={
            "limits": [{"model": "*", "rpm": 20}],
        }))
        self.assertNotIn("released_blocks", res_relax)
        self.assertIn("erin@company.com", self.app.store.load("user_caps")[0]["blocks"])

        res_empty = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="erin@company.com", body={
            "limits": [],
        }))
        self.assertNotIn("released_blocks", res_empty)
        self.assertIn("erin@company.com", self.app.store.load("user_caps")[0]["blocks"])

        # 3) frank has personal blocking deny_list + rpm=2 limit, blocked ONLY by limit_exceeded -> clearing limits
        #    DOES release frank.
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="frank@company.com", body={
            "mode": "deny_list", "models": ["claude-*"],
            "limits": [{"model": "*", "rpm": 2}], "on_violation": "block_service",
        }))
        it_f1 = {"person": "frank@company.com", "project": HUB, "ts": now, "key": "f-1",
                 "model": "gemini-test-pro", "surface": "antigravity", "total_tokens": 10}
        it_f2 = {"person": "frank@company.com", "project": HUB, "ts": now + dt.timedelta(seconds=1), "key": "f-2",
                 "model": "gemini-test-pro", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_f2, [it_f1, it_f2])
        self.assertIn("frank@company.com", self.app.store.load("user_caps")[0]["blocks"])
        res_f = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="frank@company.com", body={
            "limits": [],
        }))
        self.assertEqual(res_f.get("released_blocks"), ["frank@company.com"])
        self.assertNotIn("frank@company.com", self.app.store.load("user_caps")[0]["blocks"])

    def test_delete_user_rate_limits_and_merged_violations_and_block_minutes_guard(self):
        now = dt.datetime.now(UTC)
        # 1) DELETE /v1/rate-limits/users/{email} keeps access-violation block for personal deny_list (erin).
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="erin@company.com", body={
            "mode": "deny_list", "models": ["claude-*"],
            "limits": [{"model": "*", "rpm": 5}], "on_violation": "block_service",
        }))
        it_e = {"person": "erin@company.com", "project": HUB, "ts": now, "key": "del-erin-1",
                "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_e, [it_e])
        self.assertIn("erin@company.com", self.app.store.load("user_caps")[0]["blocks"])
        del_e = user_model_rules.delete_user_rate_limits(_ctx_mq(self.app, email="erin@company.com"))
        self.assertEqual(del_e["released_blocks"], [])
        self.assertIn("erin@company.com", self.app.store.load("user_caps")[0]["blocks"])

        # 2) DELETE /v1/rate-limits/users/{email} keeps default deny_list block (bob).
        user_model_rules.put_default_rule(_ctx_mq(self.app, body={
            "mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service",
        }))
        user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="bob@company.com", body={
            "limits": [{"model": "*", "rpm": 10}], "on_violation": "block_service",
        }))
        it_b = {"person": "bob@company.com", "project": HUB, "ts": now, "key": "del-bob-1",
                "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_b, [it_b])
        self.assertIn("bob@company.com", self.app.store.load("user_caps")[0]["blocks"])
        del_b = user_model_rules.delete_user_rate_limits(_ctx_mq(self.app, email="bob@company.com"))
        self.assertEqual(del_b["released_blocks"], [])
        self.assertIn("bob@company.com", self.app.store.load("user_caps")[0]["blocks"])

        # 3) mia: model_denied on HUB merged with rpm=2 on SPOKE -> violation_ids preserves both,
        #    so clearing limits via PUT or DELETE does NOT release mia.
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="mia@company.com", body={
            "mode": "deny_list", "models": ["claude-*"],
            "limits": [{"model": "*", "rpm": 2}], "on_violation": "block_service",
        }))
        it_m1 = {"person": "mia@company.com", "project": HUB, "ts": now, "key": "mia-1",
                 "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_m1, [it_m1])
        vids_before = list(self.app.store.load("user_caps")[0]["blocks"]["mia@company.com"]["violation_ids"])
        self.assertEqual(len(vids_before), 1)
        it_m2 = {"person": "mia@company.com", "project": SPOKE, "ts": now + dt.timedelta(seconds=1), "key": "mia-2",
                 "model": "gemini-test-pro", "surface": "antigravity", "total_tokens": 10}
        it_m3 = {"person": "mia@company.com", "project": SPOKE, "ts": now + dt.timedelta(seconds=2), "key": "mia-3",
                 "model": "gemini-test-pro", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_m3, [it_m2, it_m3])
        vids_after = list(self.app.store.load("user_caps")[0]["blocks"]["mia@company.com"]["violation_ids"])
        self.assertEqual(len(vids_after), 2)
        self.assertIn(vids_before[0], vids_after)
        res_mia_put = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="mia@company.com", body={"limits": []}))
        self.assertNotIn("released_blocks", res_mia_put)
        self.assertIn("mia@company.com", self.app.store.load("user_caps")[0]["blocks"])
        # Re-add rpm limit and verify DELETE also keeps mia blocked.
        user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="mia@company.com", body={
            "limits": [{"model": "*", "rpm": 2}],
        }))
        res_mia_del = user_model_rules.delete_user_rate_limits(_ctx_mq(self.app, email="mia@company.com"))
        self.assertEqual(res_mia_del["released_blocks"], [])
        self.assertIn("mia@company.com", self.app.store.load("user_caps")[0]["blocks"])

        # 4) zoe: blocked for model_denied with block_minutes=60 -> lowering block_minutes to 30 keeps block!
        user_model_rules.put_user_rule(_ctx_mq(self.app, email="zoe@company.com", body={
            "mode": "deny_list", "models": ["claude-*"],
            "limits": [{"model": "*", "rpm": 5}], "block_minutes": 60, "on_violation": "block_service",
        }))
        it_z = {"person": "zoe@company.com", "project": HUB, "ts": now, "key": "zoe-1",
                "model": "claude-test-sonnet", "surface": "antigravity", "total_tokens": 10}
        user_model_rules.check_event(_ctx_mq(self.app), it_z, [it_z])
        self.assertIn("zoe@company.com", self.app.store.load("user_caps")[0]["blocks"])
        res_zoe = user_model_rules.put_user_rate_limits(_ctx_mq(self.app, email="zoe@company.com", body={
            "limits": [{"model": "*", "rpm": 5}], "block_minutes": 30,
        }))
        self.assertNotIn("released_blocks", res_zoe)
        self.assertIn("zoe@company.com", self.app.store.load("user_caps")[0]["blocks"])


class VerifyQuotasAndSurface(unittest.TestCase):
    def setUp(self):
        cfg = make_test_config(workspace={"projects": [SPOKE]})
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())

    def test_merge_models_preserves_unknown_enum(self):
        cur = {"gemini-test-pro": "MODEL_ENABLED", "future-x": "MODEL_PREVIEW_FUTURE"}
        merged = surface_models.merge_models(cur, {"gemini-test-pro": "off"})
        self.assertEqual(merged, {"gemini-test-pro": "MODEL_DISABLED", "future-x": "MODEL_PREVIEW_FUTURE"})

    def test_usage_peaks_sums_per_minute_and_unclamped_utilization(self):
        metric = "aiplatform.googleapis.com/generate_content_requests_per_minute"
        self.gcp.add_quota(HUB, "GenReq", metric, [({"region": "us-central1", "base_model": "gemini-test-pro"}, 1000)])
        self.gcp.timeseries[HUB] = [
            {"metric": {"labels": {"quota_metric": metric, "base_model": "gemini-test-pro"}},
             "resource": {"labels": {"location": "us-central1"}},
             "points": [{"interval": {"endTime": "2026-12-22T10:00:00Z"}, "value": {"int64Value": "700"}}]},
            {"metric": {"labels": {"quota_metric": metric, "base_model": "gemini-test-pro"}},
             "resource": {"labels": {"location": "us-central1"}},
             "points": [{"interval": {"endTime": "2026-12-22T10:00:00Z"}, "value": {"int64Value": "600"}}]},
        ]
        rows, _ = quotas.project_limits(_ctx_mq(self.app), HUB)
        self.assertEqual(rows[0]["usage_peak"], 1300)
        self.assertEqual(rows[0]["utilization_pct"], 130.0)

    def test_status_from_pref_denied_without_detail(self):
        rec = {"kind": "increase", "requested_value": 5000, "previous_value": 1000}
        self.assertEqual(quotas._status_from_pref(rec, {"reconciling": False, "quotaConfig": {"grantedValue": "1000"}})[0], "denied")
        self.assertEqual(quotas._status_from_pref(rec, {"reconciling": False, "quotaConfig": {"grantedValue": "3000"}})[0], "partially_approved")
        self.assertEqual(quotas._status_from_pref(rec, {"reconciling": False, "quotaConfig": {"grantedValue": "5000"}})[0], "approved")

    def test_trim_requests_prunes_terminal_first(self):
        items = [{"id": f"p{i}", "status": "pending"} for i in range(5)] + \
                [{"id": f"t{i}", "status": "approved"} for i in range(10)] + \
                [{"id": f"pa{i}", "status": "partially_approved"} for i in range(3)]
        trimmed = quotas._trim_requests(items, limit=10)
        ids = {r["id"] for r in trimmed}
        self.assertTrue(all(f"p{i}" in ids for i in range(5)))
        self.assertTrue(all(f"pa{i}" in ids for i in range(3)))
        self.assertEqual(len(trimmed), 10)

    def test_patch_updatemask_omits_empty_fields_and_cancel_updates_op(self):
        metric = "aiplatform.googleapis.com/generate_content_requests_per_minute"
        self.gcp.add_quota(HUB, "GenReq", metric, [({"region": "us-central1", "base_model": "gemini-test-pro"}, 1000)])
        pref_name = f"projects/{HUB}/locations/global/quotaPreferences/p1"
        self.gcp.quota_prefs[pref_name] = {
            "name": pref_name, "quotaId": "GenReq",
            "dimensions": {"region": "us-central1", "base_model": "gemini-test-pro"},
            "quotaConfig": {"preferredValue": "1000", "grantedValue": "1000"},
            "reconciling": False,
        }
        rows, _ = quotas.project_limits(_ctx_mq(self.app), HUB)
        row = rows[0]
        self.gcp.rest_calls.clear()
        quotas._submit(_ctx_mq(self.app, headers={"Idempotency-Key": "k-dec"}), row, {"requested_value": 500})
        patch_call = next(c for c in self.gcp.rest_calls if c[0] == "PATCH")
        self.assertEqual(patch_call[2]["updateMask"], "quotaConfig.preferredValue")
        req = quotas._load_requests(_ctx_mq(self.app))[-1]
        quotas.cancel_request(_ctx_mq(self.app, request_id=req["id"]))
        op = operations._find(_ctx_mq(self.app), req["operation_id"])
        self.assertEqual(op["status"], "failed")
        self.assertEqual(op["result"]["status"], "cancelled")
        self.assertEqual(quotas._verify_quota(_ctx_mq(self.app), op), "failed")

    def test_pagination_truncated_warnings_surfaced(self):
        with mock.patch.object(self.gcp, "paginate", return_value=([], True)):
            _, warn = quotas.project_limits(_ctx_mq(self.app), HUB)
            self.assertEqual(warn.get("truncated"),
                             ["quota_infos_truncated", "quota_preferences_truncated", "quota_usage_truncated"])



import base64
import random
from usage_caps_api import identity, schema


def _ctx_u(app, params=None, path_params=None, body=None, scopes=None):
    sc = frozenset(scopes if scopes is not None else auth.ALL_SCOPES)
    caller = auth.Caller("u", "u", "api_key", sc, "u")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params=path_params or {}, body=body)


class VerifyDefBTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        identity.configure(service_account_subjects=False)

    def tearDown(self):
        usage_events.reset()
        identity.configure(service_account_subjects=False)

    def test_def_b_03_and_17_per_traffic_long_and_extra(self):
        self.assertIn("long_cache_write_tokens", usage.LONG_COUNTERS)
        entry = make_vertex_entry(
            user="alice@company.com", model="claude-test-sonnet", publisher="anthropic",
            claude={
                "input_tokens": 100_000, "cache_read_input_tokens": 80_000,
                "cache_creation_input_tokens": 50_000, "output_tokens": 1_000,
                "cache_creation": {"ephemeral_5m_input_tokens": 20_000, "ephemeral_1h_input_tokens": 30_000},
            },
        )
        entry["jsonPayload"]["trafficType"] = "BATCH"
        parsed = usage.parse_vertex_entry(entry, header_label="user", long_ctx=200_000)
        c = parsed["counts"]
        self.assertEqual(c["long_requests"], 1)
        self.assertEqual(c["long_input_tokens"], 230_000)
        self.assertEqual(c["long_cached_tokens"], 80_000)
        self.assertEqual(c["long_cache_write_tokens"], 50_000)
        self.assertEqual(c["extra"]["long_cache_write_5m_tokens"], 20_000)
        self.assertEqual(c["extra"]["long_cache_write_1h_tokens"], 30_000)
        bt = c["by_traffic"]["batch"]
        self.assertEqual(bt["long_cache_write_tokens"], 50_000)
        self.assertEqual(bt["extra"]["cache_write_5m_tokens"], 20_000)
        self.assertEqual(bt["extra"]["long_cache_write_1h_tokens"], 30_000)
        self.assertNotIn("latency_ms_sum", bt.get("extra", {}))
        # Short prompt must NOT get long_* keys in by_traffic
        short_e = make_vertex_entry(user="alice@company.com", prompt=100, cand=10)
        sc = usage.parse_vertex_entry(short_e, header_label="user", long_ctx=200_000)["counts"]
        for k in usage.LONG_COUNTERS:
            self.assertNotIn(k, sc["by_traffic"]["on_demand"])
        # Merge combines per-traffic long_* and extra
        dst = usage._new_counters()
        usage._add(dst, c)
        usage._add(dst, c)
        self.assertEqual(dst["by_traffic"]["batch"]["long_cache_write_tokens"], 100_000)
        self.assertEqual(dst["by_traffic"]["batch"]["extra"]["long_cache_write_5m_tokens"], 40_000)
        # Public traffic_view strips long_* and extra
        tv = usage.traffic_view(dst)
        self.assertEqual(set(tv["batch"]), set(usage.TRAFFIC_COUNTERS))

        # Gemini cacheTokensDetails optional tracking
        ge = make_vertex_entry(user="alice@company.com", prompt=100, cand=10)
        um = ge["jsonPayload"]["generateContentDetails"]["usageMetadata"]
        um["cachedContentTokenCount"] = 40
        um["cacheTokensDetails"] = [{"modality": "TEXT", "tokenCount": 40}]
        gp = usage.parse_vertex_entry(ge, header_label="user", long_ctx=200_000)["counts"]
        self.assertEqual(gp["extra"]["cached_text_input_tokens"], 40)
        self.assertEqual(gp["by_traffic"]["on_demand"]["extra"]["cached_text_input_tokens"], 40)

    def test_def_b_04_fresh_tail_errors_not_swallowed(self):
        cfg = make_test_config(caps={"usage_source": "auto"}, server={"cache_ttl_seconds": 0})
        app, gcp = build_test_app(cfg=cfg)
        agy_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "labels", "type": "STRUCT", "fields": [{"name": "user_id", "type": "STRING"}]},
            {"name": "jsonpayload_v1_inferenceresponselog", "type": "STRUCT", "fields": [
                {"name": "metadata", "type": "STRUCT", "fields": [
                    {"name": "totalTokenCount", "type": "INT64"},
                    {"name": "promptTokenCount", "type": "INT64"},
                    {"name": "candidatesTokenCount", "type": "INT64"},
                ]}]},
        ])
        src = schema.TableSource("test-ai-project", "ge_analytics", svc_base.AGY_SINK, agy_s)
        app.registry.resolve = lambda p, d, prefix, **kw: src if prefix == svc_base.AGY_SINK else None
        gcp.query_handlers.append((lambda sql, p, m: True, []))
        gcp.rest_handlers.append((lambda m, u, p, b: "entries:list" in u,
                                  lambda m, u, p, b: (_ for _ in ()).throw(GcpError("unavailable", 503, "boom"))))
        now = dt.datetime.now(UTC)
        ctx = _ctx_u(app)
        res = usage.collect_usage(ctx, now - dt.timedelta(hours=1), now, surfaces=["antigravity"], fresh=True)
        self.assertTrue(res.degraded, "fresh tail GcpError must mark degraded")
        self.assertTrue(any("api:logging.entries" in s for s in res.degraded))

    def test_def_b_06_wif_subject_sql(self):
        s_human = usage.subject_sql("email", include_service_accounts=False)
        self.assertIn("LOWER(email)", s_human)
        self.assertIn("workforcepools/%/subject/%", s_human)
        self.assertIn("principal://goog/subject/", s_human)
        self.assertIn(".gserviceaccount.com", s_human)
        s_sa = usage.subject_sql("email", include_service_accounts=True)
        self.assertIn("serviceaccounts/", s_sa)
        self.assertIn("workforcepools/%/subject/%", s_sa)
        # parse_audit_entry picks up WIF from principalSubject when principalEmail is empty
        wif = "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/u1"
        ae = make_audit_entry("")
        ae["protoPayload"]["authenticationInfo"] = {"principalSubject": wif}
        pa = usage.parse_audit_entry(ae)
        self.assertEqual(pa["email"], wif.lower())

    def test_def_b_08_usage_event_project_cap_fx(self):
        cfg = make_test_config(caps={"enforcement_mode": "manual"})
        app, gcp = build_test_app(cfg=cfg)
        # USD override: $1.25/1M in, $10/1M out. 200k in + 100k out = $1.25.
        # KRW FX rate = 1400 -> 1750 KRW. Project cap = 1500 KRW -> should trigger!
        app.store.mutate("pricing", lambda d: d.update(fx={"rates": {"KRW": {"rate": 1400.0}}}) or d)
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update(projects={
            "test-ai-project": {"project_id": "test-ai-project", "amount": 1500, "currency": "KRW",
                                "action": "hard_cap", "services": ["antigravity", "gemini_platform"]}
        }) or d)
        now = dt.datetime.now(UTC)
        e = make_inference_entry("alice@company.com", model="gemini-test-pro", prompt=200_000, cand=100_000,
                                 ts=now, insert_id="fx-1")
        gcp.log_entries.append(e)
        push = {"message": {"data": base64.b64encode(json.dumps(e).encode()).decode()}}
        res = usage_events.handle_usage_event(_ctx_u(app, body=push))
        self.assertEqual(res["action"], "enforcement_triggered", res)

    def test_def_b_11_and_22_attribution_and_coherent_split_fuzz(self):
        now = dt.datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
        # Failed & unmetered excluded, header_label subtracted
        inf = [
            {"project": "p1", "model": "m1", "minute": now, "user_label": "alice@company.com",
             "counts": usage.token_counts(prompt=100, cand=10, cached=0, total=110, requests=1, traffic="on_demand")},
            {"project": "p1", "model": "m1", "minute": now, "user_label": None,
             "counts": usage.token_counts(prompt=1000, cand=100, cached=0, total=1100, requests=1, traffic="on_demand")},
        ]
        aud = [
            {"project": "p1", "model": "m1", "minute": now, "email": "alice@company.com", "requests": 1, "failed": False, "unmetered": None},
            {"project": "p1", "model": "m1", "minute": now, "email": "bob@company.com", "requests": 1, "failed": False, "unmetered": None},
            {"project": "p1", "model": "m1", "minute": now, "email": "carol@company.com", "requests": 99, "failed": True, "unmetered": None},
            {"project": "p1", "model": "m1", "minute": now, "email": "dave@company.com", "requests": 99, "failed": False, "unmetered": "openai_chat"},
        ]
        out = list(usage.attribute_vertex(inf, aud, {}))
        by_who = {who: (kind, c["input_tokens"]) for who, kind, _, c in out}
        self.assertEqual(by_who, {"alice@company.com": ("header_label", 100), "bob@company.com": ("audit_correlated", 1000)})

        # _vertex_audit_only excludes failed
        app, _ = build_test_app(cfg=make_test_config())
        ao = usage._vertex_audit_only(_ctx_u(app), aud, email=None, rng=None)
        self.assertNotIn("carol@company.com", ao.users)

        # Fuzz _split_counts invariants
        rng = random.Random(42)
        for _ in range(500):
            n = rng.randint(2, 6)
            w = [rng.randint(1, 20) for _ in range(n)]
            req = rng.randint(1, 10)
            l_req = rng.randint(0, req)
            s_req = req - l_req
            l_unc, l_c, l_cw = rng.randint(0, 50), rng.randint(0, 50), rng.randint(0, 50)
            s_unc, s_c, s_cw = rng.randint(0, 50), rng.randint(0, 50), rng.randint(0, 50)
            if l_req == 0:
                l_unc = l_c = l_cw = 0
            if s_req == 0:
                s_unc = s_c = s_cw = 0
            l_out = rng.randint(0, 50) if l_req else 0
            s_out = rng.randint(0, 50) if s_req else 0
            inp = l_unc + l_c + l_cw + s_unc + s_c + s_cw
            out_t = l_out + s_out
            th = rng.randint(0, out_t)
            lcw5 = rng.randint(0, l_cw)
            lcw1 = rng.randint(0, l_cw - lcw5)
            cw5 = lcw5 + rng.randint(0, s_cw)
            cw1 = lcw1 + rng.randint(0, s_cw - (cw5 - lcw5))
            ls = rng.randint(0, req)
            lm = rng.randint(1, 5000) if ls else 0
            counts = usage.token_counts(
                prompt=inp, cand=out_t - th, cached=l_c + s_c, total=inp + out_t, thoughts=th,
                cache_write=l_cw + s_cw, requests=req, traffic="flex",
                long={"long_requests": l_req, "long_input_tokens": l_unc + l_c + l_cw,
                      "long_output_tokens": l_out, "long_cached_tokens": l_c, "long_cache_write_tokens": l_cw},
                extra={"cache_write_5m_tokens": cw5, "cache_write_1h_tokens": cw1,
                       "long_cache_write_5m_tokens": lcw5, "long_cache_write_1h_tokens": lcw1,
                       "text_input_tokens": inp, "text_output_tokens": out_t,
                       "latency_samples": ls, "latency_ms_sum": lm},
            )
            shares = usage._split_counts(counts, w)
            for k in usage.COUNTERS:
                self.assertEqual(sum(s[k] for s in shares), counts[k], k)
            for s in shares:
                self.assertLessEqual(s["cached_tokens"] + s["cache_write_tokens"], s["input_tokens"])
                self.assertEqual(s["input_tokens"] + s["output_tokens"], s["total_tokens"])
                self.assertLessEqual(s["thoughts_tokens"], s["output_tokens"])
                self.assertLessEqual(s["long_requests"], s["requests"])
                self.assertLessEqual(s["long_input_tokens"], s["input_tokens"])
                self.assertLessEqual(s["long_output_tokens"], s["output_tokens"])
                self.assertLessEqual(s["long_cached_tokens"], s["cached_tokens"])
                self.assertLessEqual(s["long_cached_tokens"], s["long_input_tokens"])
                self.assertLessEqual(s["long_cache_write_tokens"], s["cache_write_tokens"])
                self.assertLessEqual(s["long_cache_write_tokens"], s["long_input_tokens"] - s["long_cached_tokens"])
                bt = s["by_traffic"]["flex"]
                for k in usage.TRAFFIC_COUNTERS:
                    self.assertEqual(bt[k], s[k])
                ex = s.get("extra") or {}
                if ex.get("latency_ms_sum", 0) > 0:
                    self.assertGreater(ex.get("latency_samples", 0), 0)
                self.assertLessEqual(ex.get("long_cache_write_5m_tokens", 0) + ex.get("long_cache_write_1h_tokens", 0),
                                     s["long_cache_write_tokens"])
                self.assertLessEqual(ex.get("cache_write_5m_tokens", 0) + ex.get("cache_write_1h_tokens", 0),
                                     s["cache_write_tokens"])

    def test_def_b_12_included_quota_sql(self):
        s = schema.TableSchema.from_dicts([
            {"name": "labels", "type": "RECORD", "fields": [{"name": "regular_quota", "type": "STRING"}]},
            {"name": "jsonPayload", "type": "RECORD", "fields": [
                {"name": "metadata", "type": "RECORD", "fields": [{"name": "quotaType", "type": "STRING"}]},
            ]},
        ])
        sql = usage.included_quota_sql(s)
        self.assertIn("CASE WHEN", sql)
        self.assertNotIn(") OR IFNULL(REGEXP_CONTAINS", sql)
        self.assertIn(r':\s*"\s*(REGULAR_QUOTA)\s*"\s*[,}]', sql)

    def test_def_b_13_agy_included_long_context(self):
        e = make_inference_entry("alice@company.com", prompt=250_000, cand=10_000)
        e["jsonPayload"]["metadata"]["quotaType"] = "REGULAR_QUOTA"
        p = usage.parse_agy_entry(e, long_ctx=200_000)
        self.assertTrue(p["included_quota"])
        self.assertEqual(p["counts"]["long_requests"], 1)
        self.assertEqual(p["counts"]["by_traffic"]["included_quota"]["long_input_tokens"], 250_000)

    def test_def_b_14_utc_boundary_vertex_not_dropped(self):
        app, gcp = build_test_app(cfg=make_test_config(server={"cache_ttl_seconds": 0}))
        # Request started at 23:59:50 day 1, completed at 00:00:10 day 2
        e = make_vertex_entry(user="alice@company.com", prompt=100, cand=10,
                              ts=dt.datetime(2026, 12, 2, 0, 0, 10, tzinfo=UTC))
        e["jsonPayload"]["requestStartTime"] = "2026-12-01T23:59:50Z"
        gcp.log_entries = [e]
        d1 = usage_facts.list_facts(_ctx_u(app, {"granularity": "day", "start": "2026-12-01", "end": "2026-12-01"}))
        d2 = usage_facts.list_facts(_ctx_u(app, {"granularity": "day", "start": "2026-12-02", "end": "2026-12-02"}))
        self.assertEqual(d1["summary"]["total_requests"], 0)
        self.assertEqual(d2["summary"]["total_requests"], 1)

    def test_def_b_23_streaming_audit_dedup_and_failure_propagation(self):
        t0 = dt.datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
        t1 = dt.datetime(2026, 12, 1, 10, 0, 5, tzinfo=UTC)
        e_first = make_audit_entry("alice@company.com", ts=t0)
        e_first["protoPayload"]["methodName"] = "google.cloud.aiplatform.v1.PredictionService.StreamGenerateContent"
        e_first["operation"] = {"id": "op-1", "first": True}
        e_last = make_audit_entry("alice@company.com", ts=t1)
        e_last["protoPayload"]["methodName"] = "google.cloud.aiplatform.v1.PredictionService.StreamGenerateContent"
        e_last["operation"] = {"id": "op-1", "last": True}
        e_last["protoPayload"]["status"] = {"code": 8, "message": "resource exhausted"}
        # Direct parse_audit_entry still drops last by default
        self.assertIsNone(usage.parse_audit_entry(e_last))
        # Dedup propagates failure from last onto first
        items = [usage.parse_audit_entry(e_first, include_continuation=True),
                 usage.parse_audit_entry(e_last, include_continuation=True)]
        deduped = usage._dedup_audit_items(items)
        self.assertEqual(len(deduped), 1)
        self.assertTrue(deduped[0]["failed"])
        self.assertEqual(deduped[0]["ts"], t0)
        # Missing operation.first still deduplicates by op.id
        e_a = make_audit_entry("bob@company.com", ts=t0)
        e_a["operation"] = {"id": "op-2"}
        e_b = make_audit_entry("bob@company.com", ts=t1)
        e_b["operation"] = {"id": "op-2"}
        d2 = usage._dedup_audit_items([usage.parse_audit_entry(e_b, include_continuation=True),
                                       usage.parse_audit_entry(e_a, include_continuation=True)])
        self.assertEqual(len(d2), 1)
        self.assertEqual(d2[0]["ts"], t0)

    def test_def_b_25_central_ge_activity_does_not_hide_message(self):
        cfg = make_test_config(
            workspace={"project_id": "hub-proj-1", "projects": ["proj-alpha-1", "proj-beta-2"],
                       "audit_project": "hub-proj-1", "scan_all_projects": False},
            caps={"usage_source": "bigquery"},
        )
        app, gcp = build_test_app(cfg=cfg)
        act_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"}, {"name": "logName", "type": "STRING"},
            {"name": "jsonPayload", "type": "STRUCT", "fields": [{"name": "userIamPrincipal", "type": "STRING"}]},
        ])
        msg_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"}, {"name": "logName", "type": "STRING"},
            {"name": "jsonPayload", "type": "STRUCT", "fields": [{"name": "user", "type": "STRING"}]},
        ])
        act_src = schema.TableSource("hub-proj-1", "ge_analytics", svc_base.GE_ACTIVITY, act_s)
        msg_src = schema.TableSource("hub-proj-1", "ge_analytics", svc_base.GE_MESSAGE, msg_s)
        app.registry.resolve = lambda p, d, prefix, **kw: {
            svc_base.GE_ACTIVITY: act_src, svc_base.GE_MESSAGE: msg_src}.get(prefix)
        now = dt.datetime.now(UTC)
        gcp.query_handlers.append((
            lambda sql, p, m: "gemini_enterprise_user_activity" in sql,
            [{"email": "a@company.com", "project": "proj-alpha-1", "requests": 3, "last_ts": now, "hour": now.replace(minute=0, second=0, microsecond=0)}],
        ))
        gcp.query_handlers.append((
            lambda sql, p, m: "gen_ai_user_message" in sql,
            [{"email": "a@company.com", "project": "proj-alpha-1", "requests": 99, "last_ts": now, "hour": now.replace(minute=0, second=0, microsecond=0)},
             {"email": "b@company.com", "project": "proj-beta-2", "requests": 4, "last_ts": now, "hour": now.replace(minute=0, second=0, microsecond=0)}],
        ))
        res = usage._gemini_enterprise_usage(_ctx_u(app), now - dt.timedelta(hours=1), now)
        self.assertEqual(res.users["a@company.com"]["requests"], 3)
        self.assertEqual(res.users["b@company.com"]["requests"], 4)
        atoms, _ = usage_facts.gemini_enterprise_atoms(_ctx_u(app), now - dt.timedelta(hours=1), now)
        by_u = {a["person"]: a["counts"]["requests"] for a in atoms}
        self.assertEqual(by_u, {"a@company.com": 3, "b@company.com": 4})

    def test_def_b_28_agy_atoms_keeps_bq_on_tail_failure_and_idle_cutoff(self):
        cfg = make_test_config(workspace={"project_id": "hub-proj-1", "projects": ["spoke-proj-2"],
                                          "audit_project": "", "scan_all_projects": False},
                               caps={"usage_source": "auto"})
        app, gcp = build_test_app(cfg=cfg)
        agy_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"}, {"name": "logName", "type": "STRING"},
            {"name": "labels", "type": "STRUCT", "fields": [{"name": "user_id", "type": "STRING"}]},
            {"name": "jsonpayload_v1_inferenceresponselog", "type": "STRUCT", "fields": [
                {"name": "metadata", "type": "STRUCT", "fields": [{"name": "totalTokenCount", "type": "INT64"}]}]},
        ])
        s_hub = schema.TableSource("hub-proj-1", "ge_analytics", svc_base.AGY_SINK, agy_s)
        s_spk = schema.TableSource("spoke-proj-2", "ge_analytics", svc_base.AGY_SINK, agy_s)
        app.registry.resolve = lambda p, d, prefix, **kw: {"hub-proj-1": s_hub, "spoke-proj-2": s_spk}.get(p) if prefix == svc_base.AGY_SINK else None
        now = dt.datetime.now(UTC).replace(minute=30, second=0, microsecond=0)
        start = now - dt.timedelta(days=10)
        h_cur = now.replace(minute=0)
        gcp.query_handlers.append((lambda sql, p, m: "`hub-proj-1." in sql,
                                   [{"email": "a@company.com", "project": "hub-proj-1", "requests": 5, "tokens": 100,
                                     "hour": h_cur, "last_ts": now}]))
        gcp.query_handlers.append((lambda sql, p, m: "`spoke-proj-2." in sql, []))
        seen_filters = {}
        def handle_log(m, u, p, b):
            flt = b.get("filter", "")
            rn = b["resourceNames"][0]
            seen_filters[rn] = flt
            if rn == "projects/hub-proj-1":
                raise GcpError("unavailable", 503, "down")
            return {"entries": []}
        gcp.rest_handlers.append((lambda m, u, p, b: "entries:list" in u, handle_log))
        ctx = _ctx_u(app)
        with mock.patch.object(usage, "bq_settle_cutoff", return_value=now - dt.timedelta(minutes=15)):
            atoms, _, _ = usage_facts.antigravity_atoms(ctx, start, now + dt.timedelta(minutes=30), fresh=True)
        # hub's BQ atom was NOT stripped when logging failed
        self.assertEqual(len(atoms), 1)
        self.assertEqual(atoms[0]["counts"]["requests"], 5)
        self.assertIn("api:logging.entries:hub-proj-1", ctx.degraded)
        # idle spoke did NOT scan from start (10 days ago)
        self.assertNotIn(start.strftime("%Y-%m-%d"), seen_filters["projects/spoke-proj-2"])

    def test_def_b_29_exports_age_and_degraded_status(self):
        app, gcp = build_test_app(cfg=make_test_config(caps={"usage_source": "bigquery"}, server={"cache_ttl_seconds": 0}))
        old_day = (dt.datetime.now(UTC).date() - dt.timedelta(days=450)).isoformat()
        recent_old = (dt.datetime.now(UTC).date() - dt.timedelta(days=395)).isoformat()
        lst = usage_facts.list_exports(_ctx_u(app, {"after": old_day, "before": recent_old}))
        oldest_allowed = dt.datetime.now(UTC).date() - dt.timedelta(days=usage_facts.EXPORT_MAX_AGE_DAYS)
        for item in lst["data"]:
            d = dt.date.fromisoformat(item["period_start"][:10])
            self.assertGreaterEqual(d, oldest_allowed)
        # Outage -> all unavailable -> status partial with warning header
        yday = (dt.datetime.now(UTC).date() - dt.timedelta(days=2)).isoformat()
        ctx = _ctx_u(app, path_params={"export_id": "usage-facts-hourly-" + yday})
        raw = usage_facts.download_export(ctx)
        hdrs = dict(raw.headers)
        self.assertEqual(hdrs["X-Usage-Export-Status"], "partial")
        self.assertIn("X-Usage-Export-Warning", hdrs)

    def test_def_b_30_last_counted_and_empty_thresholds(self):
        u = usage.UsageResult("snap")
        t1 = dt.datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
        t2 = dt.datetime(2026, 12, 1, 10, 5, tzinfo=UTC)
        u.add_record("a@company.com", surface="antigravity", project="p1", model="m", requests=1, total=10, prompt=5, cand=5, cached=0, ts=t1)
        u.add_record("a@company.com", surface="gemini_platform", project="p1", model="m", requests=1, total=10, prompt=5, cand=5, cached=0, ts=t2)
        self.assertEqual(usage_events._last_counted(u, "a@company.com", "antigravity", "p1"), t1)
        self.assertEqual(usage_events._last_counted(u, "a@company.com", "gemini_platform", "p1"), t2)
        self.assertIsNone(usage_events._last_counted(u, "a@company.com", "antigravity", "p2"))

    def test_def_b_32_and_38_surface_model_fact_id(self):
        self.assertEqual(usage.merge_surface("antigravity", "gemini_platform"),
                         usage.merge_surface("gemini_platform", "antigravity"))
        self.assertEqual(usage.merge_surface("gemini_enterprise", "gemini_platform"), "gemini_platform")
        self.assertEqual(usage.merge_surface("gemini_platform", "gemini_enterprise"), "gemini_platform")
        # fact_id collision resistance
        b = dt.datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        self.assertNotEqual(usage_facts.fact_id("hour", b, {"app": None}),
                            usage_facts.fact_id("hour", b, {"app": ""}))
        self.assertNotEqual(usage_facts.fact_id("hour", b, {"a": "x|b=y", "c": "z"}),
                            usage_facts.fact_id("hour", b, {"a": "x", "b": "y|c=z"}))
        # model_rows defaults missing surface to None
        from usage_caps_api.services import pricing as pricing_svc
        mr = usage.model_rows({"m1": usage.token_counts(prompt=10, cand=5, cached=0, total=15)}, pricing_svc.Pricing())
        self.assertIsNone(mr[0]["surface"])
        # Docstring updated
        self.assertIn("default action: notify", usage_events.__doc__)

    def test_def_b_04_vertex_tail_and_24_bq_sql_and_27_fresh(self):
        cfg = make_test_config(caps={"usage_source": "auto"}, server={"cache_ttl_seconds": 0})
        app, gcp = build_test_app(cfg=cfg)
        vx_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "severity", "type": "STRING"},
            {"name": "resource", "type": "STRUCT", "fields": [
                {"name": "labels", "type": "STRUCT", "fields": [
                    {"name": "model_user_id", "type": "STRING"},
                    {"name": "resource_container", "type": "STRING"},
                ]}]},
            {"name": "jsonPayload", "type": "STRUCT", "fields": [
                {"name": "error", "type": "STRUCT", "fields": [
                    {"name": "code", "type": "STRING"},
                    {"name": "message", "type": "STRING"},
                    {"name": "status", "type": "STRING"},
                ]},
                {"name": "generateContentDetails", "type": "STRUCT", "fields": [
                    {"name": "usageMetadata", "type": "STRUCT", "fields": [
                        {"name": "promptTokenCount", "type": "INT64"},
                    ]}]},
                {"name": "rawPredictDetails", "type": "STRUCT", "fields": [
                    {"name": "usageMetadata", "type": "STRUCT", "fields": [
                        {"name": "input_tokens", "type": "INT64"},
                    ]}]},
            ]},
        ])
        vx_src = schema.TableSource("test-ai-project", "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, vx_s)
        fresh_calls = []
        def resolve(p, d, prefix, **kw):
            fresh_calls.append((prefix, kw.get("fresh")))
            return vx_src if prefix == svc_base.VERTEX_INFERENCE_SINK else None
        app.registry.resolve = resolve
        captured = []
        gcp.query_handlers.append((lambda sql, p, m: (captured.append(sql), True)[1], []))
        gcp.rest_handlers.append((lambda m, u, p, b: "entries:list" in u,
                                  lambda m, u, p, b: (_ for _ in ()).throw(GcpError("unavailable", 503, "boom"))))
        now = dt.datetime.now(UTC)
        res = usage.vertex_usage(_ctx_u(app), now - dt.timedelta(hours=1), now, fresh=True)
        self.assertTrue(res.degraded)
        self.assertIn((svc_base.VERTEX_INFERENCE_SINK, True), fresh_calls)
        self.assertIn((svc_base.AUDIT_DATA_ACCESS, True), fresh_calls)
        sql = captured[0]
        self.assertIn("IS NOT NULL", sql)
        self.assertIn("NULLIF(TRIM(", sql)
        self.assertIn("error`.`message`", sql)
        self.assertIn("error`.`status`", sql)
        self.assertIn("log_hour", sql)
        self.assertIn("long_cache_write_tokens", sql)

    def test_def_b_23_bq_audit_sql_without_op_first(self):
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, gcp = build_test_app(cfg=cfg)
        da_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "operation", "type": "STRUCT", "fields": [{"name": "id", "type": "STRING"}]},
            {"name": "protopayload_auditlog", "type": "STRUCT", "fields": [
                {"name": "serviceName", "type": "STRING"},
                {"name": "methodName", "type": "STRING"},
                {"name": "status", "type": "STRUCT", "fields": [{"name": "code", "type": "INT64"}]},
                {"name": "authenticationInfo", "type": "STRUCT", "fields": [
                    {"name": "principalEmail", "type": "STRING"},
                    {"name": "principalSubject", "type": "STRING"},
                ]},
            ]},
        ])
        da_src = schema.TableSource("test-ai-project", "ge_analytics", svc_base.AUDIT_DATA_ACCESS, da_s)
        captured = []
        gcp.query_handlers.append((lambda sql, p, m: (captured.append(sql), True)[1], []))
        now = dt.datetime.now(UTC)
        usage._bq_vertex_audit_one(_ctx_u(app), da_src, now - dt.timedelta(hours=1), now)
        sql = captured[0]
        self.assertIn("ROW_NUMBER()", sql)
        self.assertIn("LOGICAL_OR(", sql)
        self.assertIn("workforcepools/%/subject/%", sql)

    def test_def_b_26_agy_bq_per_row_output(self):
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, gcp = build_test_app(cfg=cfg)
        agy_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "labels", "type": "STRUCT", "fields": [{"name": "user_id", "type": "STRING"}]},
            {"name": "jsonpayload_v1_inferenceresponselog", "type": "STRUCT", "fields": [
                {"name": "metadata", "type": "STRUCT", "fields": [
                    {"name": "totalTokenCount", "type": "INT64"},
                    {"name": "promptTokenCount", "type": "INT64"},
                    {"name": "candidatesTokenCount", "type": "INT64"},
                    {"name": "thoughtsTokenCount", "type": "INT64"},
                ]}]},
        ])
        src = schema.TableSource("test-ai-project", "ge_analytics", svc_base.AGY_SINK, agy_s)
        captured = []
        now = dt.datetime.now(UTC)
        gcp.query_handlers.append((
            lambda sql, p, m: (captured.append(sql), True)[1],
            [{"email": "a@company.com", "model": "gemini-test-pro", "project": "test-ai-project",
              "requests": 2, "tokens": 200, "prompt_tokens": 300, "candidate_tokens": 100,
              "cached_tokens": 0, "thoughts_tokens": 20, "output_tokens": 170,
              "long_requests": 1, "long_input_tokens": 250, "long_output_tokens": 150,
              "long_cached_tokens": 0, "last_ts": now}],
        ))
        res = usage._bq_antigravity_one(_ctx_u(app), src, now - dt.timedelta(hours=1), now)
        self.assertIn("SUM(GREATEST(COALESCE(total, 0) - prompt, cand + thoughts, 0)) AS output_tokens", captured[0])
        self.assertNotIn("AND NOT included", captured[0])
        u = res.users["a@company.com"]
        self.assertGreaterEqual(u["output_tokens"], u["long_output_tokens"])
        self.assertEqual(u["output_tokens"], 170)

    def test_def_b_08_missing_fx_skips_delta(self):
        cfg = make_test_config(caps={"enforcement_mode": "manual"})
        app, gcp = build_test_app(cfg=cfg)
        # No FX rate for EUR, policy currency USD (override $1.25/1M in, $10/1M out) -> must not treat USD as EUR
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update(projects={
            "test-ai-project": {"project_id": "test-ai-project", "amount": 0.5, "currency": "EUR",
                                "action": "hard_cap", "services": ["antigravity"]}
        }) or d)
        now = dt.datetime.now(UTC)
        e = make_inference_entry("alice@company.com", model="gemini-test-pro", prompt=200_000, cand=100_000,
                                 ts=now, insert_id="fx-miss")
        push = {"message": {"data": base64.b64encode(json.dumps(e).encode()).decode()}}
        res = usage_events.handle_usage_event(_ctx_u(app, body=push))
        self.assertEqual(res["action"], "under_cap")

    def test_def_b_30_blocked_user_still_checks_project_cap_and_empty_thresholds(self):
        delivered = []
        cfg = make_test_config(caps={"cost_cap": 1.0, "enforcement_mode": "manual", "webhook_thresholds": []})
        app, gcp = build_test_app(cfg=cfg, webhook_sender=lambda u, r, h: (delivered.append(r), 200)[1])
        caps.update_policy(_ctx_u(app, body={"webhook_thresholds": []}))
        app.store.mutate("webhooks", lambda d: d.update(webhooks=[{
            "id": "wh1", "name": "h", "url": "https://portal.example.com/h",
            "events": ["cap.threshold_reached", "cap.exceeded"], "enabled": True, "secret": "s"}]) or d)
        now = dt.datetime.now(UTC)
        e = make_inference_entry("bob@company.com", model="gemini-test-pro", prompt=400_000, cand=800_000,
                                 ts=now, insert_id="empty-thr-1")
        push = {"message": {"data": base64.b64encode(json.dumps(e).encode()).decode()}}
        usage_events.handle_usage_event(_ctx_u(app, body=push))
        self.assertEqual(delivered, [], "explicit empty webhook_thresholds=[] must not fire default 80/100")

        # Already-blocked user still triggers project hard cap
        usage_events.reset()
        caps.block_user(_ctx_u(app, body={"reason": "test"}, path_params={"email": "bob@company.com"}))
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update(projects={
            "test-ai-project": {"project_id": "test-ai-project", "amount": 0.5, "currency": "USD",
                                "action": "hard_cap", "services": ["antigravity"]}
        }) or d)
        e2 = make_inference_entry("bob@company.com", model="gemini-test-pro", prompt=400_000, cand=800_000,
                                  ts=now + dt.timedelta(seconds=2), insert_id="blocked-pc-1")
        gcp.log_entries.append(e2)
        push2 = {"message": {"data": base64.b64encode(json.dumps(e2).encode()).decode()}}
        r2 = usage_events.handle_usage_event(_ctx_u(app, body=push2))
        self.assertEqual(r2["action"], "enforcement_triggered", r2)

    def test_def_b_32_get_user_projects_and_38_model_filter(self):
        app, gcp = build_test_app(cfg=make_test_config(server={"cache_ttl_seconds": 0}))
        now = dt.datetime.now(UTC) - dt.timedelta(minutes=5)
        gcp.log_entries = [
            make_inference_entry("alice@company.com", model="gemini-test-pro", prompt=100, cand=50, ts=now, insert_id="a1"),
            make_vertex_entry(user="alice@company.com", model="gemini-test-pro", prompt=200, cand=50, ts=now, insert_id="v1"),
            make_inference_entry("alice@company.com", model="gemini-test-flash", prompt=500, cand=100, ts=now, insert_id="a2"),
            make_vertex_entry(model="gemini-test-flash", prompt=900, cand=100, ts=now, insert_id="u1"),
        ]
        # DEF-B-32: get_user_projects splits gemini-test-pro by surface
        up = usage.get_user_projects(_ctx_u(app, path_params={"email": "alice@company.com"}))
        models = up["data"][0]["models"]
        pro_rows = [m for m in models if m["model"] == "gemini-test-pro"]
        self.assertEqual({m["surface"] for m in pro_rows}, {"antigravity", "gemini_platform"})
        # DEF-B-38: list_user_usage?model= slices user totals, summary, and unattributed
        filtered = usage.list_user_usage(_ctx_u(app, {"model": "gemini-test-pro"}))
        self.assertEqual(filtered["summary"]["total_requests"], 2)
        self.assertEqual(filtered["summary"]["total_tokens"], 400)
        self.assertEqual(filtered["summary"]["unattributed_requests"], 0)
        self.assertEqual(filtered["data"][0]["requests"], 2)



if __name__ == "__main__":
    unittest.main()
