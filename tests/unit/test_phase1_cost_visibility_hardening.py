"""Phase 1 (v1.5.0) unit tests:
1. Bug #1: BigQuery `insertId` deduplication across all log tables (TableSource / MultiTableSource / usage / usage_facts).
2. Regular Quota vs Overage runtime policy toggle (`exclude_included_quota`, default=False bill_all) + full `quota_breakdown`
   visibility across `/v1/caps/policy`, `/v1/usage/users`, `/v1/usage/users/{email}`, `/v1/caps/users`,
   `/v1/caps/users/{email}`, `/v1/billing/users`, `/v1/usage/facts`, and real-time `usage_events`.
3. DEF-01 edge case: Direct-to-Vertex PayGo (`labels.client: antigravity*`) preservation vs BAIC 1P copy drop.
4. Bug #4: `GET /v1/billing/users?surface=` strict surface scoping + `by_surface` summaries + integer-cent invariant.
5. Bug #5: `spend_caps.current_period()` (`reset_timezone`/`reset_day`) + `put_project_cap()` preserving `services`/`exceptions`.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import unittest

from tests.unit.support import (LiveTestServer, build_test_app, make_inference_entry, make_test_config,
                                make_vertex_entry)

from usage_caps_api import auth, config, schema
from usage_caps_api.services import base as svc_base
from usage_caps_api.services import caps, chargeback, spend_caps, usage, usage_events, usage_facts

UTC = dt.timezone.utc
TOKEN = "gcpai_boot_secret_1234567890"
# gemini-test-pro: $1.25 / 1M input, $10 / 1M output -> 100k in + 20k out = $0.325
UNIT_COST = round(100_000 * 1.25 / 1e6 + 20_000 * 10.0 / 1e6, 6)  # 0.325


def _ctx(app, params=None, path_params=None, body=None):
    caller = auth.Caller("admin", "admin", "api_key",
                         frozenset(["usage:read", "caps:read", "caps:write", "users:write", "admin"]), "admin")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params=path_params or {}, body=body or {})


def _agy(email, ts, *, project="test-ai-project", model="gemini-test-pro", quota=None,
         prompt=100_000, cand=20_000, cached=0, insert_id=None):
    e = make_inference_entry(email, project=project, model=model, prompt=prompt, cand=cand, cached=cached,
                             ts=ts, insert_id=insert_id)
    if quota is not None:
        e["jsonPayload"]["metadata"]["quotaType"] = quota
    return e


class BigQueryInsertIdDedupeTests(unittest.TestCase):
    def _full_agy_schema(self, *, with_insert_id=True, with_recv=True):
        fields = [
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "labels", "type": "STRUCT", "fields": [
                {"name": "user_id", "type": "STRING"},
                {"name": "model_id", "type": "STRING"},
            ]},
            {"name": "jsonpayload_v1_inferenceresponselog", "type": "STRUCT", "fields": [
                {"name": "metadata", "type": "STRUCT", "fields": [
                    {"name": "totalTokenCount", "type": "INT64"},
                    {"name": "promptTokenCount", "type": "INT64"},
                    {"name": "candidatesTokenCount", "type": "INT64"},
                    {"name": "cachedContentTokenCount", "type": "INT64"},
                    {"name": "quotaType", "type": "STRING"},
                ]},
            ]},
        ]
        if with_insert_id:
            fields.append({"name": "insertId", "type": "STRING"})
        if with_recv:
            fields.append({"name": "receiveTimestamp", "type": "TIMESTAMP"})
        return schema.TableSchema.from_dicts(fields)

    def test_table_source_cte_dedupes_when_insert_id_present_and_preserves_nulls(self):
        src = schema.TableSource("central-audit", "ge_analytics", svc_base.AGY_SINK, self._full_agy_schema())
        cte = src.cte("s")
        self.assertIn("QUALIFY ", cte)
        self.assertIn("t.`insertId` IS NULL OR t.`insertId` = ''", cte)
        self.assertIn("ROW_NUMBER() OVER (PARTITION BY t.`insertId`, t.`timestamp`, t.`logName` ORDER BY t.`receiveTimestamp`) = 1", cte)

        # Without receiveTimestamp -> falls back to ordering by timestamp column
        src_no_recv = schema.TableSource("central-audit", "ge_analytics", svc_base.AGY_SINK,
                                         self._full_agy_schema(with_recv=False))
        cte2 = src_no_recv.cte("s")
        self.assertIn("ORDER BY t.`timestamp`) = 1", cte2)

        # Without insertId column -> no QUALIFY (offline/minimal schemas stay compatible)
        src_no_ins = schema.TableSource("central-audit", "ge_analytics", svc_base.AGY_SINK,
                                        self._full_agy_schema(with_insert_id=False))
        cte3 = src_no_ins.cte("s")
        self.assertNotIn("QUALIFY", cte3)

    def test_multi_table_source_cte_wraps_qualify_branches(self):
        s1 = schema.TableSource("proj-a", "ge_analytics", svc_base.AGY_SINK, self._full_agy_schema())
        s2 = schema.TableSource("proj-b", "ge_analytics", svc_base.AGY_SINK, self._full_agy_schema())
        mts = schema.MultiTableSource([s1, s2])
        cte = mts.cte("s")
        self.assertIn("UNION ALL", cte)
        self.assertEqual(cte.count("QUALIFY "), 2)
        self.assertIn("(SELECT * FROM `proj-a.ge_analytics.", cte)
        self.assertIn("(SELECT * FROM `proj-b.ge_analytics.", cte)

    def test_all_bq_log_queries_include_insert_id_dedupe(self):
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        agy_s = self._full_agy_schema()
        vx_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "receiveTimestamp", "type": "TIMESTAMP"},
            {"name": "insertId", "type": "STRING"},
            {"name": "logName", "type": "STRING"},
            {"name": "severity", "type": "STRING"},
            {"name": "resource", "type": "STRUCT", "fields": [
                {"name": "labels", "type": "STRUCT", "fields": [
                    {"name": "resource_container", "type": "STRING"},
                    {"name": "publisher", "type": "STRING"},
                    {"name": "model_user_id", "type": "STRING"},
                    {"name": "location", "type": "STRING"},
                ]},
            ]},
            {"name": "labels", "type": "STRUCT", "fields": [
                {"name": "goog_originating_logical_product_id", "type": "STRING"},
                {"name": "client", "type": "STRING"},
            ]},
            {"name": "jsonPayload", "type": "STRUCT", "fields": [
                {"name": "trafficType", "type": "STRING"},
                {"name": "generateContentDetails", "type": "STRUCT", "fields": [
                    {"name": "usageMetadata", "type": "STRUCT", "fields": [
                        {"name": "promptTokenCount", "type": "INT64"},
                        {"name": "candidatesTokenCount", "type": "INT64"},
                        {"name": "totalTokenCount", "type": "INT64"},
                    ]},
                ]},
            ]},
        ])
        da_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "insertId", "type": "STRING"},
            {"name": "logName", "type": "STRING"},
            {"name": "protopayload_auditlog", "type": "STRUCT", "fields": [
                {"name": "serviceName", "type": "STRING"},
                {"name": "methodName", "type": "STRING"},
                {"name": "resourceName", "type": "STRING"},
                {"name": "authenticationInfo", "type": "STRUCT", "fields": [
                    {"name": "principalEmail", "type": "STRING"},
                ]},
            ]},
        ])
        ge_s = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "insertId", "type": "STRING"},
            {"name": "logName", "type": "STRING"},
            {"name": "jsonPayload", "type": "STRUCT", "fields": [
                {"name": "userIamPrincipal", "type": "STRING"},
            ]},
        ])
        sources = {
            svc_base.AGY_SINK: schema.TableSource("test-ai-project", "ge_analytics", svc_base.AGY_SINK, agy_s),
            svc_base.VERTEX_INFERENCE_SINK: schema.TableSource("test-ai-project", "ge_analytics",
                                                               svc_base.VERTEX_INFERENCE_SINK, vx_s),
            svc_base.AUDIT_DATA_ACCESS: schema.TableSource("test-ai-project", "ge_analytics",
                                                           svc_base.AUDIT_DATA_ACCESS, da_s),
            svc_base.GE_ACTIVITY: schema.TableSource("test-ai-project", "ge_analytics", svc_base.GE_ACTIVITY, ge_s),
        }
        app.registry.resolve = lambda proj, ds, prefix, **kw: sources.get(prefix)
        fake_gcp.query_handlers.append((lambda sql, params, mod: True, []))

        usage.list_user_usage(_ctx(app))
        usage_facts.list_facts(_ctx(app, {"granularity": "day"}))

        self.assertGreaterEqual(len(fake_gcp.query_calls), 6)
        for sql, _, _ in fake_gcp.query_calls:
            self.assertIn("QUALIFY ", sql, sql)
            self.assertIn("ROW_NUMBER() OVER (PARTITION BY t.`insertId`", sql, sql)


class QuotaToggleAndBreakdownTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        now = dt.datetime.now(UTC)
        # Keep `ts` and `ts + 5m` inside the current UTC day/month (prevents 00:55-01:00 UTC midnight split
        # and day-1 00:00-01:00 UTC prior-month shift).
        self.ts = now.replace(hour=0, minute=0, second=0, microsecond=0) if now.hour == 0 else (now - dt.timedelta(hours=1))

    def test_config_defaults_and_env_overrides(self):
        cfg = config.load_config(environ={})
        self.assertFalse(cfg["caps"]["exclude_included_quota"])
        self.assertEqual(cfg["caps"]["antigravity_included_quota_values"], ["REGULAR_QUOTA"])

        cfg_env = config.load_config(environ={
            "EXCLUDE_INCLUDED_QUOTA": "true",
            "ANTIGRAVITY_INCLUDED_QUOTA_VALUES": "REGULAR_QUOTA, FREE_TIER",
        })
        self.assertTrue(cfg_env["caps"]["exclude_included_quota"])
        self.assertEqual(cfg_env["caps"]["antigravity_included_quota_values"], ["REGULAR_QUOTA", "FREE_TIER"])

    def test_runtime_policy_toggle_and_full_endpoint_breakdown_consistency(self):
        cfg = make_test_config(caps={"cost_cap": 0.50})
        app, fake_gcp = build_test_app(cfg=cfg)
        # Mixed user: 1 REGULAR_QUOTA ($0.325) + 1 OVERAGE_QUOTA ($0.325) = $0.65 total list price
        fake_gcp.log_entries = [
            _agy("alice@company.com", self.ts, quota="REGULAR_QUOTA", insert_id="r1"),
            _agy("alice@company.com", self.ts + dt.timedelta(minutes=5), quota="OVERAGE_QUOTA", insert_id="o1"),
        ]

        with LiveTestServer(app) as srv:
            # 1) Default GET /v1/caps/policy -> exclude_included_quota == False (bill_all)
            st, pol, _ = srv.request("GET", "/v1/caps/policy", token=TOKEN)
            self.assertEqual(st, 200)
            self.assertFalse(pol["exclude_included_quota"])
            self.assertEqual(pol["antigravity_included_quota_values"], ["REGULAR_QUOTA"])

            # 2) Bill-all mode: Alice costs $0.65 (> $0.50 cap -> over_cap!), quota_breakdown shows BOTH buckets
            st, u_list, _ = srv.request("GET", "/v1/usage/users", token=TOKEN)
            self.assertEqual(st, 200)
            self.assertFalse(u_list["pricing_source"]["exclude_included_quota"])
            self.assertEqual(u_list["pricing_source"]["included_quota_mode"], "bill_all")
            alice = u_list["data"][0]
            self.assertAlmostEqual(alice["estimated_cost"], 0.65, places=6)
            self.assertIn("included_quota", alice["by_model"][0]["by_traffic"])
            self.assertIn("overage", alice["by_model"][0]["by_traffic"])
            qb = alice["quota_breakdown"]
            self.assertEqual(qb["mode"], "bill_all")
            self.assertFalse(qb["exclude_included_quota"])
            self.assertEqual(qb["included_quota"]["requests"], 1)
            self.assertEqual(qb["included_quota"]["total_tokens"], 120_000)
            self.assertAlmostEqual(qb["included_quota"]["list_cost"], UNIT_COST, places=6)
            self.assertAlmostEqual(qb["included_quota"]["billed_cost"], UNIT_COST, places=6)
            self.assertEqual(qb["included_quota"]["waived_cost"], 0.0)
            self.assertEqual(qb["overage"]["requests"], 1)
            self.assertEqual(qb["overage"]["total_tokens"], 120_000)
            self.assertAlmostEqual(qb["overage"]["list_cost"], UNIT_COST, places=6)
            self.assertAlmostEqual(qb["overage"]["billed_cost"], UNIT_COST, places=6)
            self.assertEqual(u_list["summary"]["quota_breakdown"], qb)

            # Single-user usage, caps list, single-user cap (active + zero-usage), billing, and facts all align
            st, u_one, _ = srv.request("GET", "/v1/usage/users/alice@company.com", token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(u_one["user"]["quota_breakdown"], qb)
            self.assertEqual(u_one["current_cap"]["quota_breakdown"], qb)

            st, c_list, _ = srv.request("GET", "/v1/caps/users", token=TOKEN)
            self.assertEqual(st, 200)
            c_alice = c_list["data"][0]
            self.assertTrue(c_alice["over_cap"])
            self.assertAlmostEqual(c_alice["usage"]["estimated_cost"], 0.65, places=6)
            self.assertEqual(c_alice["quota_breakdown"], qb)

            st, c_zero, _ = srv.request("GET", "/v1/caps/users/nobody@company.com", token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(c_zero["quota_breakdown"]["mode"], "bill_all")
            self.assertEqual(c_zero["quota_breakdown"]["included_quota"]["total_tokens"], 0)

            st, facts_all, _ = srv.request("GET", "/v1/usage/facts?granularity=day", token=TOKEN)
            self.assertEqual(st, 200)
            f0 = facts_all["data"][0]
            self.assertEqual(f0["quota_type"], "mixed")
            self.assertAlmostEqual(f0["list_cost"], 0.65, places=6)
            self.assertAlmostEqual(sum(ln["cost"] for ln in f0["billing"]), f0["list_cost"], delta=1e-6)
            self.assertEqual(f0["quota_breakdown"], qb)

            # 3) Toggle runtime policy to exclude_included_quota=True -> caches invalidated IMMEDIATELY!
            st, pol2, _ = srv.request("PUT", "/v1/caps/policy",
                                      body={"exclude_included_quota": True}, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertTrue(pol2["exclude_included_quota"])

            # Without passing fresh=true, cache must already reflect overage_only ($0.325 < $0.50 cap -> active!)
            st, u_list2, _ = srv.request("GET", "/v1/usage/users", token=TOKEN)
            self.assertEqual(st, 200)
            self.assertTrue(u_list2["pricing_source"]["exclude_included_quota"])
            self.assertEqual(u_list2["pricing_source"]["included_quota_mode"], "overage_only")
            alice2 = u_list2["data"][0]
            self.assertAlmostEqual(alice2["estimated_cost"], UNIT_COST, places=6)
            qb2 = alice2["quota_breakdown"]
            self.assertEqual(qb2["mode"], "overage_only")
            self.assertTrue(qb2["exclude_included_quota"])
            self.assertAlmostEqual(qb2["included_quota"]["list_cost"], UNIT_COST, places=6)
            self.assertEqual(qb2["included_quota"]["billed_cost"], 0.0)
            self.assertAlmostEqual(qb2["included_quota"]["waived_cost"], UNIT_COST, places=6)
            self.assertAlmostEqual(qb2["overage"]["billed_cost"], UNIT_COST, places=6)

            st, c_one2, _ = srv.request("GET", "/v1/caps/users/alice@company.com", token=TOKEN)
            self.assertEqual(st, 200)
            self.assertFalse(c_one2["over_cap"])
            self.assertAlmostEqual(c_one2["usage"]["estimated_cost"], UNIT_COST, places=6)
            self.assertEqual(c_one2["quota_breakdown"], qb2)

            st, b_excl, _ = srv.request("GET", "/v1/billing/users", token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(b_excl["data"][0]["quota_breakdown"], qb2)
            self.assertEqual(b_excl["data"][0]["credit_applied"], 0.0)
            self.assertEqual(b_excl["data"][0]["chargeable"], 0.33)
            self.assertEqual(b_excl["totals"]["quota_breakdown"], qb2)

            st, facts_excl, _ = srv.request("GET", "/v1/usage/facts?granularity=day", token=TOKEN)
            self.assertEqual(st, 200)
            f1 = facts_excl["data"][0]
            self.assertEqual(f1["quota_type"], "mixed")
            self.assertAlmostEqual(f1["list_cost"], UNIT_COST, places=6)
            self.assertAlmostEqual(sum(ln["cost"] for ln in f1["billing"]), f1["list_cost"], delta=1e-6)
            self.assertEqual(f1["quota_breakdown"], qb2)

            # 4) Validation errors on bad types
            st, _, _ = srv.request("PUT", "/v1/caps/policy", body={"exclude_included_quota": "yes"}, token=TOKEN)
            self.assertEqual(st, 400)
            st, _, _ = srv.request("PUT", "/v1/caps/policy",
                                   body={"antigravity_included_quota_values": ["bad marker!"]}, token=TOKEN)
            self.assertEqual(st, 400)

    def test_realtime_usage_event_uses_runtime_policy_quota_values(self):
        app, fake_gcp = build_test_app(cfg=make_test_config(caps={"cost_cap": 0.10, "enforcement_mode": "manual"}))
        # Set runtime policy: exclude_included_quota=True and custom marker FREE_SEAT_QUOTA
        caps.update_policy(_ctx(app, body={
            "exclude_included_quota": True,
            "antigravity_included_quota_values": ["FREE_SEAT_QUOTA"],
        }))
        entry = _agy("bob@company.com", dt.datetime.now(UTC), quota="FREE_SEAT_QUOTA", insert_id="rt-1")
        push = {"message": {"data": base64.b64encode(json.dumps(entry).encode("utf-8")).decode("ascii")}}
        res = usage_events.handle_usage_event(_ctx(app, body=push))
        # Because FREE_SEAT_QUOTA is excluded ($0 < $0.10 cap), Bob stays under_cap!
        self.assertEqual(res["action"], "under_cap")

        # Now toggle exclude_included_quota=False -> same event is billed ($0.325 >= $0.10 cap -> over_cap!)
        caps.update_policy(_ctx(app, body={"exclude_included_quota": False}))
        entry2 = _agy("bob@company.com", dt.datetime.now(UTC) + dt.timedelta(seconds=2),
                      quota="FREE_SEAT_QUOTA", insert_id="rt-2")
        push2 = {"message": {"data": base64.b64encode(json.dumps(entry2).encode("utf-8")).decode("ascii")}}
        res2 = usage_events.handle_usage_event(_ctx(app, body=push2))
        self.assertEqual(res2["action"], "over_cap_manual_mode")

    def test_merge_quota_breakdowns_preserves_none_when_unpriced_mixed_with_zero_token_row(self):
        from usage_caps_api.services import pricing as pricing_svc
        unpriced = pricing_svc.Pricing(currency="USD", source="auto", table=None, exclude_included_quota=False)
        row_unpriced = pricing_svc.quota_breakdown({
            "by_model": {
                "unknown-future-model": {
                    "surface": "antigravity",
                    "requests": 2, "input_tokens": 200_000, "output_tokens": 40_000,
                    "cached_tokens": 0, "total_tokens": 240_000,
                    "by_traffic": {
                        "included_quota": {"requests": 1, "input_tokens": 100_000, "output_tokens": 20_000,
                                           "cached_tokens": 0, "cache_write_tokens": 0, "total_tokens": 120_000},
                        "overage": {"requests": 1, "input_tokens": 100_000, "output_tokens": 20_000,
                                    "cached_tokens": 0, "cache_write_tokens": 0, "total_tokens": 120_000},
                    },
                }
            }
        }, unpriced)
        row_zero = pricing_svc.empty_quota_breakdown(exclude_included_quota=False)

        merged_all = pricing_svc.merge_quota_breakdowns([row_unpriced, row_zero], exclude_included_quota=False)
        self.assertEqual(merged_all["included_quota"]["total_tokens"], 120_000)
        self.assertIsNone(merged_all["included_quota"]["list_cost"])
        self.assertIsNone(merged_all["included_quota"]["billed_cost"])
        self.assertEqual(merged_all["overage"]["total_tokens"], 120_000)
        self.assertIsNone(merged_all["overage"]["list_cost"])
        self.assertIsNone(merged_all["overage"]["billed_cost"])

        unpriced_excl = pricing_svc.Pricing(currency="USD", source="auto", table=None, exclude_included_quota=True)
        row_unpriced_excl = pricing_svc.quota_breakdown({
            "by_model": {
                "unknown-future-model": {
                    "surface": "antigravity",
                    "requests": 2, "input_tokens": 200_000, "output_tokens": 40_000,
                    "cached_tokens": 0, "total_tokens": 240_000,
                    "by_traffic": {
                        "included_quota": {"requests": 1, "input_tokens": 100_000, "output_tokens": 20_000,
                                           "cached_tokens": 0, "cache_write_tokens": 0, "total_tokens": 120_000},
                        "overage": {"requests": 1, "input_tokens": 100_000, "output_tokens": 20_000,
                                    "cached_tokens": 0, "cache_write_tokens": 0, "total_tokens": 120_000},
                    },
                }
            }
        }, unpriced_excl)
        row_zero_excl = pricing_svc.empty_quota_breakdown(exclude_included_quota=True)
        merged_excl = pricing_svc.merge_quota_breakdowns([row_unpriced_excl, row_zero_excl],
                                                         exclude_included_quota=True)
        self.assertIsNone(merged_excl["included_quota"]["list_cost"])
        self.assertEqual(merged_excl["included_quota"]["billed_cost"], 0.0)
        self.assertIsNone(merged_excl["overage"]["list_cost"])
        self.assertIsNone(merged_excl["overage"]["billed_cost"])


class Def01DirectToVertexPreservationTests(unittest.TestCase):
    def setUp(self):
        self.ts = dt.datetime.now(UTC) - dt.timedelta(hours=1)

    def test_is_agy_origin_preserves_direct_to_vertex_antigravity_client(self):
        # BAIC 1P Overage copy (NO labels.client: antigravity*) -> IS duplicate -> True
        baic_copy = {"goog-originating-logical-product-id": "48c6cd67-05ce-4112-a170-ad8e0c7c136c"}
        self.assertTrue(usage.is_agy_origin(baic_copy))

        # Direct-to-Vertex PayGo (auth_method=adc): has labels.client starting with "antigravity" -> NOT dropped!
        direct_cli = {
            "goog-originating-logical-product-id": "48c6cd67-05ce-4112-a170-ad8e0c7c136c",
            "client": "antigravity-cli",
        }
        direct_ide = {
            "goog-originating-service-id": "a153-a454-6272",
            "client": "Antigravity-IDE",
        }
        self.assertFalse(usage.is_agy_origin(direct_cli))
        self.assertFalse(usage.is_agy_origin(direct_ide))

        # Non-antigravity client with BAIC origin -> still treated as BAIC copy
        other_client = {
            "goog-originating-logical-product-id": "48c6cd67-05ce-4112-a170-ad8e0c7c136c",
            "client": "some-other-tool",
        }
        self.assertTrue(usage.is_agy_origin(other_client))

    def test_agy_origin_sql_guards_labels_client_antigravity(self):
        s_with_client = schema.TableSchema.from_dicts([
            {"name": "labels", "type": "RECORD", "fields": [
                {"name": "goog_originating_logical_product_id", "type": "STRING"},
                {"name": "client", "type": "STRING"},
            ]},
        ])
        sql = usage.agy_origin_sql(s_with_client)
        self.assertIn("goog_originating_logical_product_id", sql)
        self.assertIn("NOT STARTS_WITH(LOWER(IFNULL(t.`labels`.`client`, '')), 'antigravity')", sql)

        s_without_client = schema.TableSchema.from_dicts([
            {"name": "labels", "type": "RECORD", "fields": [
                {"name": "goog_originating_logical_product_id", "type": "STRING"},
            ]},
        ])
        sql2 = usage.agy_origin_sql(s_without_client)
        self.assertIn("goog_originating_logical_product_id", sql2)
        self.assertNotIn("STARTS_WITH", sql2)

    def test_end_to_end_direct_to_vertex_kept_while_baic_copy_dropped(self):
        app, fake_gcp = build_test_app(cfg=make_test_config())
        # 1) BAIC Antigravity call + its duplicate Vertex copy (no client: antigravity*)
        agy_log = _agy("alice@company.com", self.ts, insert_id="agy-1")
        baic_copy = make_vertex_entry(prompt=100_000, cand=20_000, ts=self.ts, insert_id="vx-copy")
        baic_copy["labels"]["goog-originating-logical-product-id"] = "48c6cd67-05ce-4112-a170-ad8e0c7c136c"
        # 2) Direct-to-Vertex PayGo call (client=antigravity-cli, NO businessaicode log!)
        direct_vx = make_vertex_entry(user="bob@company.com", prompt=100_000, cand=20_000,
                                      ts=self.ts + dt.timedelta(minutes=2), insert_id="vx-direct")
        direct_vx["labels"]["goog-originating-logical-product-id"] = "48c6cd67-05ce-4112-a170-ad8e0c7c136c"
        direct_vx["labels"]["client"] = "antigravity-cli"

        fake_gcp.log_entries = [agy_log, baic_copy, direct_vx]
        users = usage.list_user_usage(_ctx(app))
        by_email = {r["email"]: r for r in users["data"]}
        self.assertEqual(set(by_email), {"alice@company.com", "bob@company.com"})
        self.assertEqual(by_email["alice@company.com"]["total_tokens"], 120_000)
        self.assertEqual(by_email["bob@company.com"]["total_tokens"], 120_000)
        self.assertEqual(by_email["bob@company.com"]["surfaces"], ["gemini_platform"])
        self.assertEqual(users["summary"]["unattributed_tokens"], 0)
        self.assertEqual(users["telemetry"]["excluded_duplicate_requests"]["antigravity_origin"], 1)

        # Real-time push also keeps Direct-to-Vertex and drops BAIC copy
        self.assertIsNone(usage_events.entry_usage(baic_copy, usage.DEFAULT_AGY_LOG, ["test-ai-project"],
                                                   vertex_log_id=usage.DEFAULT_VERTEX_LOG, header_label="user"))
        kept_rt = usage_events.entry_usage(direct_vx, usage.DEFAULT_AGY_LOG, ["test-ai-project"],
                                           vertex_log_id=usage.DEFAULT_VERTEX_LOG, header_label="user")
        self.assertIsNotNone(kept_rt)
        self.assertEqual(kept_rt["person"], "bob@company.com")


class ChargebackSurfaceScopingTests(unittest.TestCase):
    def test_billing_users_surface_filter_scopes_projects_and_totals(self):
        cfg = make_test_config(workspace={"projects": ["proj-a", "proj-b"]})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        month_str = now.strftime("%Y-%m")
        # Alice uses Antigravity in proj-a ($9.00 Claude) AND Gemini Platform in proj-b ($7.50 Gemini) + proj-a ($3.75)
        fake_gcp.log_entries = [
            _agy("alice@company.com", now, project="proj-a", model="claude-test-sonnet",
                 prompt=1_000_000, cand=400_000, quota="OVERAGE_QUOTA", insert_id="agy-a"),
            make_vertex_entry(user="alice@company.com", project="proj-b", model="gemini-test-pro",
                              prompt=2_000_000, cand=500_000, ts=now, insert_id="vx-b"),
            make_vertex_entry(user="alice@company.com", project="proj-a", model="gemini-test-pro",
                              prompt=1_000_000, cand=250_000, ts=now, insert_id="vx-a"),
        ]

        with LiveTestServer(app) as srv:
            # 1) surface=all (default): includes both proj-a and proj-b, with by_surface on each project entry
            st, rep_all, _ = srv.request("GET", "/v1/billing/users?month=" + month_str, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(rep_all["surface"], "all")
            alice_all = rep_all["data"][0]
            self.assertEqual({p["project"] for p in alice_all["projects"]}, {"proj-a", "proj-b"})
            proj_a_entry = next(p for p in alice_all["projects"] if p["project"] == "proj-a")
            self.assertEqual(set(proj_a_entry["by_surface"]), {"antigravity", "gemini_platform"})
            self.assertEqual(proj_a_entry["by_surface"]["antigravity"]["cost"], 9.0)
            self.assertEqual(proj_a_entry["by_surface"]["gemini_platform"]["cost"], 3.75)
            # Invariant check
            self.assertEqual(round(sum(p["chargeable"] for p in rep_all["by_project"]), 2),
                             rep_all["totals"]["chargeable"])

            # 2) surface=antigravity: ONLY proj-a Antigravity appears — proj-b Gemini Platform NEVER leaks!
            st, rep_agy, _ = srv.request("GET", "/v1/billing/users?month=%s&surface=antigravity" % month_str,
                                         token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(rep_agy["surface"], "antigravity")
            alice_agy = rep_agy["data"][0]
            self.assertEqual([p["project"] for p in alice_agy["projects"]], ["proj-a"])
            self.assertEqual([p["project"] for p in rep_agy["by_project"]], ["proj-a"])
            self.assertEqual(alice_agy["cost"], 9.0)
            self.assertEqual(alice_agy["projects"][0]["cost"], 9.0)
            self.assertEqual(rep_agy["totals"]["chargeable"], 9.0)
            self.assertEqual(set(alice_agy["projects"][0]["by_surface"]), {"antigravity"})

            # 3) surface=gemini_platform: ONLY Gemini Platform across proj-a ($3.75) + proj-b ($7.50) = $11.25
            st, rep_gp, _ = srv.request("GET", "/v1/billing/users?month=%s&surface=gemini_platform" % month_str,
                                        token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(rep_gp["surface"], "gemini_platform")
            self.assertEqual(rep_gp["totals"]["chargeable"], 11.25)
            self.assertEqual({p["project"] for p in rep_gp["by_project"]}, {"proj-a", "proj-b"})

            # 4) Invalid surface -> 400
            st, _, _ = srv.request("GET", "/v1/billing/users?surface=invalid_surface", token=TOKEN)
            self.assertEqual(st, 400)


class SpendCapsFixesTests(unittest.TestCase):
    def test_current_period_uses_reset_timezone_and_reset_day(self):
        app, _ = build_test_app(cfg=make_test_config(workspace={"timezone": "UTC"}))
        ctx = _ctx(app)
        # 2026-11-30 16:00Z is 2026-12-01 01:00+09:00 in Asia/Seoul!
        now = dt.datetime(2026, 11, 30, 16, 0, tzinfo=UTC)
        period_kst, start_kst, _ = spend_caps.current_period(
            ctx, {"reset_timezone": "Asia/Seoul", "reset_day": 1, "reset_time": "00:00"}, now=now)
        self.assertEqual(period_kst, "2026-12")
        self.assertEqual(start_kst, dt.datetime(2026, 11, 30, 15, 0, tzinfo=UTC))

        # Reset day 15: on Dec 10 in KST, period started Nov 15 -> period key "2026-11"
        now2 = dt.datetime(2026, 12, 10, 0, 0, tzinfo=UTC)
        period_mid, start_mid, _ = spend_caps.current_period(
            ctx, {"reset_timezone": "Asia/Seoul", "reset_day": 15, "reset_time": "00:00"}, now=now2)
        self.assertEqual(period_mid, "2026-11")
        self.assertEqual(start_mid, dt.datetime(2026, 11, 14, 15, 0, tzinfo=UTC))

        # Legacy keys (timezone / reset_day_of_month) still supported as fallback
        period_leg, _, _ = spend_caps.current_period(
            ctx, {"timezone": "Asia/Seoul", "reset_day_of_month": 1}, now=now)
        self.assertEqual(period_leg, "2026-12")

    def test_put_project_cap_preserves_services_and_exceptions_when_omitted(self):
        cfg = make_test_config(
            workspace={"billing": {"account_id": ""}},
            caps={"spend_caps_enabled": False, "enforcement_mode": "auto"},
        )
        app, _ = build_test_app(cfg=cfg)
        with LiveTestServer(app) as srv:
            # 1) Create cap with explicit services + exceptions
            st, b1, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project", body={
                "monthly_usd": 100.0, "action": "hard_cap",
                "services": ["antigravity"],
                "exceptions": ["breakglass@company.com"],
                "confirm_service_account_impact": True,
            }, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(b1["configured"]["services"], ["antigravity"])
            self.assertEqual(b1["configured"]["exceptions"], ["principal://goog/subject/breakglass@company.com"])

            # 2) Update monthly_usd WITHOUT services/exceptions -> MUST preserve both!
            st, b2, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project", body={
                "monthly_usd": 250.0, "action": "hard_cap",
            }, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(b2["configured"]["amount"], 250.0)
            self.assertEqual(b2["configured"]["services"], ["antigravity"])
            self.assertEqual(b2["configured"]["exceptions"], ["principal://goog/subject/breakglass@company.com"])

            # 3) Dry-run omitting services/exceptions ALSO preserves them
            st, b3, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project", body={
                "monthly_usd": 300.0, "action": "hard_cap", "dryRun": True,
            }, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(b3["configured"]["services"], ["antigravity"])
            self.assertEqual(b3["configured"]["exceptions"], ["principal://goog/subject/breakglass@company.com"])

            # 4) Explicit exceptions: [] clears exceptions and explicit services updates services
            st, b4, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project", body={
                "monthly_usd": 250.0, "action": "hard_cap",
                "services": ["gemini_platform"],
                "exceptions": [],
                "confirm_service_account_impact": True,
            }, token=TOKEN)
            self.assertEqual(st, 200)
            self.assertEqual(b4["configured"]["services"], ["gemini_platform"])
            self.assertEqual(b4["configured"]["exceptions"], [])


if __name__ == "__main__":
    unittest.main()
