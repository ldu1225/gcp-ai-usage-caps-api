"""v1.4.4 regressions: reviewer findings DEF-01 / DEF-02 / DEF-03 / NEW-02.

DEF-01  Antigravity Gemini 1P overage / pay-as-you-go requests were counted twice: once from the Antigravity log and
        once from the customer project's Gemini Platform `inference_request` copy (as project `unattributed`).
DEF-02  Antigravity requests served from the seat's included quota (REGULAR_QUOTA) were priced at list price.
DEF-03  A model bucket fed by Gemini Enterprise (no tokens) and Gemini Platform (tokens) took the surface of whichever
        row arrived first; GE-first made /v1/usage/facts drop the whole cost (null) and mislabelled /v1/usage/users.
NEW-02  Project caps ignored `services`: a cap on ["gemini_platform"] was tripped by Antigravity spend.
"""

from __future__ import annotations

import datetime as dt
import unittest

from tests.unit.support import (LiveTestServer, build_test_app, make_inference_entry, make_test_config,
                                make_vertex_entry)

from usage_caps_api import auth
from usage_caps_api.schema import TableSchema
from usage_caps_api.services import base as svc_base
from usage_caps_api.services import pricing as pricing_svc
from usage_caps_api.services import spend_caps, usage, usage_events, usage_facts

UTC = dt.timezone.utc
TOKEN = "gcpai_boot_secret_1234567890"
# gemini-test-pro: $1.25 / 1M input, $10 / 1M output (support.make_test_config)
AGY_COST = round(100_000 * 1.25 / 1e6 + 20_000 * 10.0 / 1e6, 6)   # 0.325


def _ctx(app, params=None):
    caller = auth.Caller("r", "r", "api_key", frozenset(["usage:read", "admin"]), "r")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params={})


def _agy_origin_vertex(ts, *, by="product", prompt=100_000, cand=20_000):
    """Gemini Platform copy of an Antigravity request: no user header, Google origin labels."""
    e = make_vertex_entry(prompt=prompt, cand=cand, ts=ts, insert_id="vx-agy-%s-%s" % (by, ts.timestamp()))
    if by == "product":
        e["labels"]["goog-originating-logical-product-id"] = "48c6cd67-05ce-4112-a170-ad8e0c7c136c"
    else:
        e["labels"]["goog-originating-service-id"] = "a153-a454-6272"
    return e


def _agy(email, ts, *, quota=None, prompt=100_000, cand=20_000, insert_id=None):
    e = make_inference_entry(email, prompt=prompt, cand=cand, ts=ts, insert_id=insert_id)
    if quota:
        e["jsonPayload"]["metadata"]["quotaType"] = quota   # real Antigravity log shape
    return e


class Def01AntigravityDoubleCountTests(unittest.TestCase):
    def setUp(self):
        self.app, self.gcp = build_test_app(cfg=make_test_config())
        self.ts = dt.datetime.now(UTC) - dt.timedelta(hours=1)

    def test_users_and_facts_count_the_overage_request_once(self):
        self.gcp.log_entries = [_agy("alice@company.com", self.ts, insert_id="agy-1"),
                                _agy_origin_vertex(self.ts, by="product")]
        users = usage.list_user_usage(_ctx(self.app))
        self.assertAlmostEqual(users["summary"]["total_estimated_cost"], AGY_COST, places=6)
        self.assertEqual(users["summary"]["unattributed_tokens"], 0)
        self.assertIsNone(users["summary"]["unattributed_estimated_cost"])
        facts = usage_facts.list_facts(_ctx(self.app, {"granularity": "day"}))
        self.assertAlmostEqual(facts["summary"]["total_list_cost"], AGY_COST, places=6)
        self.assertEqual(facts["summary"]["total_tokens"], 120_000)
        self.assertEqual({r["surface"] for r in facts["data"]}, {"antigravity"})

    def test_service_id_label_variant_is_also_excluded(self):
        self.gcp.log_entries = [_agy("alice@company.com", self.ts, insert_id="agy-1"),
                                _agy_origin_vertex(self.ts, by="service")]
        users = usage.list_user_usage(_ctx(self.app))
        self.assertAlmostEqual(users["summary"]["total_estimated_cost"], AGY_COST, places=6)
        self.assertEqual(users["summary"]["unattributed_tokens"], 0)

    def test_real_gemini_platform_unattributed_usage_is_kept(self):
        plain = make_vertex_entry(prompt=1000, cand=500, ts=self.ts, insert_id="vx-plain")
        self.gcp.log_entries = [_agy("alice@company.com", self.ts, insert_id="agy-1"),
                                _agy_origin_vertex(self.ts), plain]
        users = usage.list_user_usage(_ctx(self.app))
        self.assertEqual(users["summary"]["unattributed_tokens"], 1500)

    def test_platform_only_window_does_not_raise_inference_logs_missing(self):
        self.gcp.log_entries = [_agy_origin_vertex(self.ts)]
        ctx = _ctx(self.app)
        usage.list_user_usage(ctx)
        self.assertNotIn("inference_logs_missing", [w["code"] for w in ctx.warnings])

    def test_fail_safe_keeps_platform_copy_when_antigravity_unreadable(self):
        rows = [usage.parse_vertex_entry(_agy_origin_vertex(self.ts), header_label="user", long_ctx=200_000)]
        rows[0]["minute"] = usage._minute(rows[0]["ts"])
        ctx = _ctx(self.app)
        dropped = usage._build_vertex_usage(ctx, list(rows), [], False)
        kept = usage._build_vertex_usage(ctx, list(rows), [], False, keep_agy_origin=True)
        self.assertEqual(dropped.unattributed, {})
        self.assertEqual(kept.unattributed["test-ai-project"]["total_tokens"], 120_000)

    def test_realtime_push_ignores_platform_copy(self):
        item = usage_events.entry_usage(_agy_origin_vertex(self.ts), usage.DEFAULT_AGY_LOG, ["test-ai-project"],
                                        vertex_log_id=usage.DEFAULT_VERTEX_LOG,
                                        directory={}, header_label="user")
        self.assertIsNone(item)

    def test_bigquery_origin_condition_uses_sink_label_columns(self):
        schema = TableSchema.from_dicts([{"name": "labels", "type": "RECORD", "fields": [
            {"name": "goog_originating_logical_product_id", "type": "STRING"},
            {"name": "goog_originating_service_id", "type": "STRING"}]}])
        sql = usage.agy_origin_sql(schema)
        self.assertIn("goog_originating_logical_product_id", sql)
        self.assertIn("'48c6cd67-05ce-4112-a170-ad8e0c7c136c'", sql)
        self.assertIn("'a153-a454-6272'", sql)
        self.assertIsNone(usage.agy_origin_sql(TableSchema.from_dicts([{"name": "severity", "type": "STRING"}])))

    def test_origin_ids_are_configurable_and_sanitized(self):
        app, _ = build_test_app(cfg=make_test_config(caps={
            "antigravity_vertex_origin_product_ids": ["abc-123", "bad'; DROP"],
            "antigravity_vertex_origin_service_ids": []}))
        products, services = usage.agy_origin_ids(_ctx(app))
        self.assertEqual(products, ("abc-123",))
        self.assertEqual(services, ())
        self.assertTrue(usage.is_agy_origin({"goog_originating_logical_product_id": "abc-123"}, (products, services)))


class Def02IncludedQuotaTests(unittest.TestCase):
    def setUp(self):
        self.app, self.gcp = build_test_app(cfg=make_test_config())
        self.app_excl, self.gcp_excl = build_test_app(
            cfg=make_test_config(caps={"exclude_included_quota": True}))
        self.ts = dt.datetime.now(UTC) - dt.timedelta(hours=1)

    def test_regular_quota_billed_by_default_with_full_visibility(self):
        self.gcp.log_entries = [_agy("alice@company.com", self.ts, quota="REGULAR_QUOTA", insert_id="a1")]
        users = usage.list_user_usage(_ctx(self.app))
        row = users["data"][0]
        self.assertEqual(row["total_tokens"], 120_000)
        self.assertAlmostEqual(row["estimated_cost"], AGY_COST, places=6)
        self.assertEqual(row["by_model"][0]["cost_basis"], "override")
        self.assertIn("included_quota", row["by_model"][0]["by_traffic"])
        qb = row["quota_breakdown"]
        self.assertEqual(qb["mode"], "bill_all")
        self.assertFalse(qb["exclude_included_quota"])
        self.assertEqual(qb["included_quota"]["total_tokens"], 120_000)
        self.assertAlmostEqual(qb["included_quota"]["list_cost"], AGY_COST, places=6)
        self.assertAlmostEqual(qb["included_quota"]["billed_cost"], AGY_COST, places=6)
        self.assertEqual(qb["included_quota"]["waived_cost"], 0.0)
        self.assertEqual(qb["overage"]["total_tokens"], 0)
        self.assertEqual(qb["overage"]["billed_cost"], 0.0)

    def test_regular_quota_is_counted_but_not_priced_when_excluded(self):
        self.gcp_excl.log_entries = [_agy("alice@company.com", self.ts, quota="REGULAR_QUOTA", insert_id="a1")]
        users = usage.list_user_usage(_ctx(self.app_excl))
        row = users["data"][0]
        self.assertEqual(row["total_tokens"], 120_000)
        self.assertEqual(row["estimated_cost"], 0.0)
        self.assertEqual(row["by_model"][0]["cost_basis"], "included_quota")
        self.assertIn("included_quota", row["by_model"][0]["by_traffic"])
        qb = row["quota_breakdown"]
        self.assertEqual(qb["mode"], "overage_only")
        self.assertTrue(qb["exclude_included_quota"])
        self.assertAlmostEqual(qb["included_quota"]["list_cost"], AGY_COST, places=6)
        self.assertEqual(qb["included_quota"]["billed_cost"], 0.0)
        self.assertAlmostEqual(qb["included_quota"]["waived_cost"], AGY_COST, places=6)

    def test_only_overage_is_priced_when_mixed(self):
        entries = [
            _agy("alice@company.com", self.ts, quota="REGULAR_QUOTA", insert_id="a1"),
            _agy("alice@company.com", self.ts + dt.timedelta(minutes=1), quota="OVERAGE_QUOTA", insert_id="a2"),
        ]
        # Default (bill_all): both REGULAR_QUOTA and OVERAGE_QUOTA are billed at list price, with exact breakdown.
        self.gcp.log_entries = list(entries)
        users_all = usage.list_user_usage(_ctx(self.app))
        self.assertAlmostEqual(users_all["data"][0]["estimated_cost"], round(2 * AGY_COST, 6), places=6)
        self.assertEqual(users_all["data"][0]["total_tokens"], 240_000)
        qb_all = users_all["data"][0]["quota_breakdown"]
        self.assertAlmostEqual(qb_all["included_quota"]["billed_cost"], AGY_COST, places=6)
        self.assertAlmostEqual(qb_all["overage"]["billed_cost"], AGY_COST, places=6)

        # exclude_included_quota=True (overage_only): only OVERAGE_QUOTA is billed.
        self.gcp_excl.log_entries = list(entries)
        users = usage.list_user_usage(_ctx(self.app_excl))
        self.assertAlmostEqual(users["data"][0]["estimated_cost"], AGY_COST, places=6)
        self.assertEqual(users["data"][0]["total_tokens"], 240_000)
        qb = users["data"][0]["quota_breakdown"]
        self.assertEqual(qb["included_quota"]["billed_cost"], 0.0)
        self.assertAlmostEqual(qb["included_quota"]["waived_cost"], AGY_COST, places=6)
        self.assertAlmostEqual(qb["overage"]["billed_cost"], AGY_COST, places=6)
        facts = usage_facts.list_facts(_ctx(self.app_excl, {"granularity": "day"}))
        self.assertAlmostEqual(facts["summary"]["total_list_cost"], AGY_COST, places=6)

    def test_marker_can_be_disabled(self):
        app, gcp = build_test_app(cfg=make_test_config(caps={
            "antigravity_included_quota_values": [], "exclude_included_quota": True}))
        gcp.log_entries = [_agy("alice@company.com", self.ts, quota="REGULAR_QUOTA", insert_id="a1")]
        users = usage.list_user_usage(_ctx(app))
        self.assertAlmostEqual(users["data"][0]["estimated_cost"], AGY_COST, places=6)

    def test_bigquery_included_condition(self):
        # Real sink shape: jsonpayload_v1_inferenceresponselog.metadata.quotatype (STRING) + labels; the response
        # content column must never be scanned.
        schema = TableSchema.from_dicts([
            {"name": "labels", "type": "RECORD", "fields": [{"name": "user_id", "type": "STRING"}]},
            {"name": "jsonpayload_v1_inferenceresponselog", "type": "RECORD", "fields": [
                {"name": "metadata", "type": "RECORD", "fields": [{"name": "quotatype", "type": "STRING"}]},
                {"name": "output", "type": "RECORD", "fields": [{"name": "content", "type": "STRING"}]}]}])
        sql = usage.included_quota_sql(schema)
        self.assertIn("quotatype", sql)
        self.assertIn("IN ('REGULAR_QUOTA')", sql)
        self.assertNotIn("output", sql)
        self.assertNotIn("TO_JSON_STRING(t.`jsonpayload", sql)
        self.assertEqual(usage.included_quota_sql(schema, values=()), "FALSE")

    def test_response_content_never_triggers_included_quota(self):
        e = _agy("alice@company.com", self.ts, quota="OVERAGE_QUOTA", insert_id="a1")
        e["jsonPayload"]["output"] = {"candidates": [{"messages": [{"content": "REGULAR_QUOTA"}]}]}
        self.assertFalse(usage.is_included_quota_entry(e))

    def test_project_cap_spend_excludes_included_quota(self):
        res = usage.UsageResult("t")
        res.add_record("alice@company.com", surface="antigravity", project="p1", model="gemini-test-pro",
                       requests=1, total=120_000, prompt=100_000, cand=20_000, cached=0,
                       traffic=usage.INCLUDED_QUOTA_TRAFFIC)
        # Default (bill_all): included quota counts toward project spend.
        pricing_all = pricing_svc.resolve_pricing(_ctx(self.app), {})
        cost_all, _ = pricing_svc.estimate_cost(spend_caps._project_counters(res)["p1"], pricing_all)
        self.assertAlmostEqual(cost_all, AGY_COST, places=6)
        # When exclude_included_quota=True: included quota is $0.
        pricing_excl = pricing_svc.resolve_pricing(_ctx(self.app_excl), {"exclude_included_quota": True})
        cost_excl, _ = pricing_svc.estimate_cost(spend_caps._project_counters(res)["p1"], pricing_excl)
        self.assertEqual(cost_excl, 0.0)


class Def03SurfaceOrderTests(unittest.TestCase):
    def setUp(self):
        self.app, _ = build_test_app(cfg=make_test_config())
        self.pricing = pricing_svc.resolve_pricing(_ctx(self.app), {})
        self.ts = dt.datetime(2026, 11, 30, 4, 0, tzinfo=UTC)

    def _atoms(self):
        ge = usage_facts._atom(self.ts, "gemini_enterprise", "alice@company.com", "log_identity",
                               usage.token_counts(prompt=0, cand=0, cached=0, total=0), project="p1",
                               model="gemini-test-pro")
        gp = usage_facts._atom(self.ts, "gemini_platform", "alice@company.com", "log_identity",
                               usage.token_counts(prompt=100_000, cand=20_000, cached=0, total=120_000),
                               project="p1", model="gemini-test-pro")
        return ge, gp

    def test_facts_cost_is_order_independent(self):
        ge, gp = self._atoms()
        out = []
        for atoms in ([gp, ge], [ge, gp]):
            agg = next(iter(usage_facts.aggregate(atoms, "hour", ("user", "model")).values()))
            out.append(usage_facts.format_fact(agg, "hour", self.pricing, computed_at="x", include_billing=False))
        for row in out:
            self.assertAlmostEqual(row["list_cost"], AGY_COST, places=6)
            self.assertEqual(row["cost_basis"], "override")  # manual test prices; never "license"

    def test_users_merge_keeps_token_surface(self):
        r_ge, r_gp = usage.UsageResult("ge"), usage.UsageResult("gp")
        r_ge.add_record("alice@company.com", surface="gemini_enterprise", project="p1", model="gemini-test-pro",
                        requests=1, total=0, prompt=0, cand=0, cached=0)
        r_gp.add_record("alice@company.com", surface="gemini_platform", project="p1", model="gemini-test-pro",
                        requests=1, total=120_000, prompt=100_000, cand=20_000, cached=0)
        comb = usage.UsageResult("c")
        comb.merge(r_ge)
        comb.merge(r_gp)
        row = usage._format_user_row("alice@company.com", comb.users["alice@company.com"], self.pricing)
        self.assertEqual(row["by_model"][0]["surface"], "gemini_platform")
        self.assertEqual(row["by_model"][0]["cost_basis"], "override")
        self.assertAlmostEqual(row["estimated_cost"], AGY_COST, places=6)

    def test_licence_only_bucket_stays_license(self):
        ge, _ = self._atoms()
        agg = next(iter(usage_facts.aggregate([ge], "hour", ("user", "model")).values()))
        row = usage_facts.format_fact(agg, "hour", self.pricing, computed_at="x", include_billing=False)
        self.assertIsNone(row["list_cost"])
        self.assertEqual(row["cost_basis"], "license")


class New02ProjectCapServicesTests(unittest.TestCase):
    def _app(self):
        cfg = make_test_config(
            workspace={"billing": {"account_id": ""}},
            caps={"spend_caps_enabled": False, "enforcement_mode": "auto"},
            hub={"runtime_service_account": "ai-usage-caps-api@test-ai-project.iam.gserviceaccount.com",
                 "enforcer_service_account": "ai-usage-caps-enforcer@test-ai-project.iam.gserviceaccount.com"})
        app, gcp = build_test_app(cfg=cfg)
        # Antigravity only (~$0.325 overage) - no Gemini Platform usage at all.
        gcp.log_entries.append(_agy("alice@company.com", dt.datetime.now(UTC) - dt.timedelta(minutes=30),
                                    insert_id="agy-new02"))
        return app, gcp

    def test_gemini_platform_cap_is_not_tripped_by_antigravity(self):
        app, gcp = self._app()
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 0.30, "action": "hard_cap",
                                            "services": ["gemini_platform"],
                                            "confirm_service_account_impact": True}, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["state"], "CONFIGURED")
            self.assertEqual(body["apply_result"]["current_spend"], 0.0)
            self.assertFalse(any("gcp-ai-caps-project-cap" in u for u in gcp.deny_policies))
            st, listed, _ = srv.request("GET", "/v1/caps/projects", token=TOKEN)
            self.assertEqual(st, 200)

    def test_antigravity_cap_is_tripped_by_antigravity(self):
        app, gcp = self._app()
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 0.30, "action": "hard_cap",
                                            "services": ["antigravity"],
                                            "confirm_service_account_impact": True}, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["state"], "ENFORCED")
            self.assertAlmostEqual(body["apply_result"]["current_spend"], AGY_COST, places=6)
            self.assertTrue(any("gcp-ai-caps-project-cap" in u for u in gcp.deny_policies))

    def test_project_counters_scope_unattributed_by_surface(self):
        res = usage.UsageResult("t")
        res.add_unattributed("p1", "gemini-test-pro", usage.token_counts(prompt=1000, cand=0, cached=0, total=1000),
                             surface="gemini_platform")
        res.add_record("bob@company.com", surface="antigravity", project="p1", model="gemini-test-pro",
                       requests=1, total=2000, prompt=2000, cand=0, cached=0)
        all_c = spend_caps._project_counters(res)["p1"]
        gp_c = spend_caps._project_counters(res, {"p1": frozenset({"gemini_platform"})})["p1"]
        agy_c = spend_caps._project_counters(res, {"p1": frozenset({"antigravity"})})["p1"]
        self.assertEqual(all_c["total_tokens"], 3000)
        self.assertEqual(gp_c["total_tokens"], 1000)
        self.assertEqual(agy_c["total_tokens"], 2000)


if __name__ == "__main__":
    unittest.main()
