"""Unit tests for automatic pricing, cached/output token cost estimation, and integer-cent chargeback."""

from __future__ import annotations

import datetime as dt
import unittest

from tests.unit.support import build_test_app, make_inference_entry
from usage_caps_api import auth
from usage_caps_api.services import base as svc_base, chargeback, models_catalog as mc, pricing


class PricingAndChargebackTests(unittest.TestCase):
    def test_sku_parsing_and_model_normalization(self):
        # Model names are learned from the live catalog / logs (no built-in list); fictional ids are used here.
        mc.learn_models(["gemini-test-pro"])
        hit = pricing.token_sku("Gemini Test Pro Input Token Count", "Vertex AI", "count", "1000000 tokens")
        self.assertEqual(hit, ("gemini-test-pro", "input", None))

        hit_cached = pricing.cached_token_sku("Gemini Test Pro Cached Input Token Count", "Vertex AI", "count")
        self.assertEqual(hit_cached, ("gemini-test-pro", "cached", None))

        # Batch and non-token media models excluded from standard online token pricing
        self.assertIsNone(pricing.token_sku("Gemini Test Pro Batch Input Token Count", "Vertex AI", "count"))
        self.assertIsNone(pricing.token_sku("Veo 3 Video Generation", "Vertex AI", "s"))
        self.assertEqual(mc.normalize_model_id("publishers/google/models/gemini-next-pro-preview"), "gemini-next-pro")

    def test_estimate_cost_with_prompt_cache_and_thinking_tokens(self):
        p = pricing.Pricing(
            currency="USD",
            source="manual",
            models=(("gemini-test-pro", 2.0, 10.0),),
            cached_models=(("gemini-test-pro", 0.5),),
        )
        # 1M prompt (400k cached, 600k uncached), 1.5M total -> 500k output/thinking tokens
        # Expected: 0.6 * 2.0 + 0.4 * 0.5 + 0.5 * 10.0 = 1.2 + 0.2 + 5.0 = $6.40
        rec = {
            "by_model": {
                "gemini-test-pro": {
                    "input_tokens": 1_000_000,
                    "cached_tokens": 400_000,
                    "output_tokens": 200_000,
                    "total_tokens": 1_500_000,
                }
            }
        }
        cost, partial = pricing.estimate_cost(rec, p)
        self.assertFalse(partial)
        self.assertAlmostEqual(cost, 6.4, places=6)

    def test_integer_cent_allocate_sums_exactly(self):
        parts = chargeback.allocate(100, [1.0, 1.0, 1.0])
        self.assertEqual(sum(parts), 100)
        self.assertEqual(parts, [34, 33, 33])

    def test_monthly_billing_report_user_project_rollup_invariant(self):
        from tests.unit.support import make_test_config
        app, fake_gcp = build_test_app(cfg=make_test_config(workspace={"projects": ["proj-a", "proj-b"]}))
        now = dt.datetime.now(dt.timezone.utc)
        month_str = now.strftime("%Y-%m")
        # Alice uses Gemini + Claude across two projects; Bob uses Gemini in one project
        fake_gcp.log_entries = [
            make_inference_entry("alice@company.com", project="proj-a", model="gemini-test-pro",
                                 prompt=2_000_000, cand=500_000, ts=now),
            make_inference_entry("alice@company.com", project="proj-b", model="claude-test-sonnet",
                                 prompt=1_000_000, cand=400_000, ts=now),
            make_inference_entry("bob@company.com", project="proj-a", model="gemini-test-pro",
                                 prompt=1_000_000, cand=100_000, ts=now),
        ]
        caller = auth.Caller("test", "test", "api_key", frozenset(["usage:read"]), "test")
        ctx = svc_base.Ctx(app, app.config, caller, params={"month": month_str})
        report = chargeback.billing_users_report(ctx)

        self.assertEqual(report["month"], month_str)
        self.assertEqual(report["currency"], "USD")
        self.assertEqual(report["total"], 2)
        user_sum = round(sum(u["chargeable"] for u in report["data"]), 2)
        proj_sum = round(sum(p["chargeable"] for p in report["by_project"]), 2)
        self.assertEqual(user_sum, report["totals"]["chargeable"])
        self.assertEqual(proj_sum, report["totals"]["chargeable"])
        # Alice's Gemini ($7.50) is covered by $10 free credit; her Claude ($9.00) is fully chargeable!
        alice = next(u for u in report["data"] if u["email"] == "alice@company.com")
        self.assertEqual(alice["credit_applied"], 7.5)
        self.assertEqual(alice["chargeable"], 9.0)

    def _report(self, entries, *, caps=None, params=None):
        from tests.unit.support import make_test_config
        cfg = make_test_config(workspace={"projects": ["proj-a"]}, caps=caps or {})
        app, fake_gcp = build_test_app(cfg=cfg)
        fake_gcp.log_entries = entries
        caller = auth.Caller("test", "test", "api_key", frozenset(["usage:read"]), "test")
        month_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")
        qparams = dict({"month": month_str}, **(params or {}))
        return chargeback.billing_users_report(svc_base.Ctx(app, app.config, caller, params=qparams))

    def test_license_credit_never_applies_to_gemini_platform_api_usage(self):
        from tests.unit.support import make_vertex_entry
        now = dt.datetime.now(dt.timezone.utc)
        # Carol calls Gemini only through the Gemini Platform API: 2M in x $1.25 + 500k out x $10 = $7.50, no credit.
        report = self._report([make_vertex_entry(project="proj-a", model="gemini-test-pro", user="carol@company.com",
                                                 prompt=2_000_000, cand=500_000, ts=now, insert_id="gp-1")])
        carol = next(u for u in report["data"] if u["email"] == "carol@company.com")
        self.assertEqual(carol["credit_applied"], 0.0)
        self.assertEqual(carol["chargeable"], 7.5)

    def test_no_second_credit_when_seat_included_quota_already_applied(self):
        now = dt.datetime.now(dt.timezone.utc)
        included = make_inference_entry("dan@company.com", project="proj-a", model="gemini-test-pro",
                                        prompt=4_000_000, cand=1_000_000, ts=now, insert_id="agy-inc")
        included["jsonPayload"]["metadata"]["quotaType"] = "REGULAR_QUOTA"
        overage = make_inference_entry("dan@company.com", project="proj-a", model="gemini-test-pro",
                                       prompt=2_000_000, cand=500_000, ts=now, insert_id="agy-over")
        # 1) exclude_included_quota=True (overage_only): included quota ($15) waived at source; $7.50 overage is NOT
        #    discounted a second time by the $10 license credit.
        report_excl = self._report([included, overage], caps={"exclude_included_quota": True})
        dan_excl = next(u for u in report_excl["data"] if u["email"] == "dan@company.com")
        self.assertEqual(dan_excl["cost"], 7.5)
        self.assertEqual(dan_excl["credit_applied"], 0.0)
        self.assertEqual(dan_excl["chargeable"], 7.5)
        self.assertEqual(dan_excl["quota_breakdown"]["mode"], "overage_only")
        self.assertEqual(dan_excl["quota_breakdown"]["included_quota"]["list_cost"], 15.0)
        self.assertEqual(dan_excl["quota_breakdown"]["included_quota"]["billed_cost"], 0.0)
        self.assertEqual(dan_excl["quota_breakdown"]["included_quota"]["waived_cost"], 15.0)
        self.assertEqual(dan_excl["quota_breakdown"]["overage"]["billed_cost"], 7.5)

        # 2) Default exclude_included_quota=False (bill_all): full $22.50 billed, single $10 license credit applied.
        report_all = self._report([included, overage])
        dan_all = next(u for u in report_all["data"] if u["email"] == "dan@company.com")
        self.assertEqual(dan_all["cost"], 22.5)
        self.assertEqual(dan_all["credit_applied"], 10.0)
        self.assertEqual(dan_all["chargeable"], 12.5)
        self.assertEqual(dan_all["quota_breakdown"]["mode"], "bill_all")
        self.assertEqual(dan_all["quota_breakdown"]["included_quota"]["billed_cost"], 15.0)
        self.assertEqual(dan_all["quota_breakdown"]["included_quota"]["waived_cost"], 0.0)
        self.assertEqual(dan_all["quota_breakdown"]["overage"]["billed_cost"], 7.5)


if __name__ == "__main__":
    unittest.main()
