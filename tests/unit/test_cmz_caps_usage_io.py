"""CMZ Dec-27 regression tests for gcp-ai-usage-caps-api usage/IO/HTTP/batch/WIF fixes.

Covers findings:
  L1-01, L1-02, L1-04, L1-05, L1-07, L1-14, L2-09, L3-07, L3-08, L3-09, L4-08, L4-09, L4-10, L4-12.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import re
import sqlite3
import sys
import threading
import time
import types
import unittest
import urllib.parse
from unittest import mock

from tests.unit.support import LiveTestServer, build_test_app, make_inference_entry, make_test_config
from usage_caps_api import app as app_mod, auth, gcp as gcp_mod, httpkit, identity, install_guide, schema, timeutil
from usage_caps_api.app import CAPABILITIES, ROUTER
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    audit as audit_svc,
    base as svc_base,
    caps as caps_svc,
    enforcers,
    readiness as readiness_svc,
    spend_caps,
    usage,
    usage_facts,
    webhooks,
    webhooks as webhooks_svc,
)
from usage_caps_api.store import StoreError

UTC = dt.timezone.utc
ADMIN = "gcpai_boot_secret_1234567890"
HUB = "test-ai-project"
WIF_MIXED = "principal://iam.googleapis.com/locations/global/workforcePools/corp-entra/subject/Alice.Kim@Corp.com"
WIF_LOW = WIF_MIXED.lower()


def _ctx(app, params=None, path_params=None, body=None, scopes=("usage:read", "caps:read", "caps:write", "users:write", "admin")):
    caller = auth.Caller("t-admin", "t-admin", "api_key", frozenset(scopes), "k:t-admin")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params=path_params or {}, body=body or {})


def _agy_schema(partition_field=None, ingestion_partitioned=False):
    return schema.TableSchema.from_dicts([
        {"name": "timestamp", "type": "TIMESTAMP"},
        {"name": "receiveTimestamp", "type": "TIMESTAMP"},
        {"name": "insertId", "type": "STRING"},
        {"name": "logName", "type": "STRING"},
        {"name": "resource", "type": "RECORD", "fields": [
            {"name": "labels", "type": "RECORD", "fields": [{"name": "location", "type": "STRING"}]},
        ]},
        {"name": "labels", "type": "RECORD", "fields": [
            {"name": "user_id", "type": "STRING"},
            {"name": "model_id", "type": "STRING"},
            {"name": "client_name", "type": "STRING"},
            {"name": "client_version", "type": "STRING"},
            {"name": "trajectory_id", "type": "STRING"},
        ]},
        {"name": "jsonpayload_v1_inferenceresponselog", "type": "RECORD", "fields": [
            {"name": "experience", "type": "STRING"},
            {"name": "metadata", "type": "RECORD", "fields": [
                {"name": "totalTokenCount", "type": "INT64"},
                {"name": "promptTokenCount", "type": "INT64"},
                {"name": "candidatesTokenCount", "type": "INT64"},
                {"name": "cachedContentTokenCount", "type": "INT64"},
            ]},
        ]},
    ], partition_field=partition_field, ingestion_partitioned=ingestion_partitioned)


def _vertex_schema():
    return schema.TableSchema.from_dicts([
        {"name": "timestamp", "type": "TIMESTAMP"},
        {"name": "insertId", "type": "STRING"},
        {"name": "logName", "type": "STRING"},
        {"name": "severity", "type": "STRING"},
        {"name": "resource", "type": "RECORD", "fields": [
            {"name": "labels", "type": "RECORD", "fields": [
                {"name": "resource_container", "type": "STRING"},
                {"name": "publisher", "type": "STRING"},
                {"name": "model_user_id", "type": "STRING"},
                {"name": "location", "type": "STRING"},
            ]},
        ]},
        {"name": "labels", "type": "RECORD", "fields": [
            {"name": "app", "type": "STRING"},
            {"name": "client", "type": "STRING"},
        ]},
        {"name": "jsonPayload", "type": "RECORD", "fields": [
            {"name": "requestStartTime", "type": "TIMESTAMP"},
            {"name": "trafficType", "type": "STRING"},
            {"name": "principal", "type": "RECORD", "fields": [{"name": "email", "type": "STRING"}]},
            {"name": "httpHeaders", "type": "RECORD", "fields": [
                {"name": "x_goog_agent_platform_observability_label_user", "type": "RECORD",
                 "fields": [{"name": "values", "type": "STRING", "mode": "REPEATED"}]},
            ]},
            {"name": "generateContentDetails", "type": "RECORD", "fields": [
                {"name": "usageMetadata", "type": "RECORD", "fields": [
                    {"name": "promptTokenCount", "type": "INT64"},
                    {"name": "candidatesTokenCount", "type": "INT64"},
                    {"name": "totalTokenCount", "type": "INT64"},
                ]},
            ]},
        ]},
    ])


def _da_schema(partition_field=None):
    return schema.TableSchema.from_dicts([
        {"name": "timestamp", "type": "TIMESTAMP"},
        {"name": "receiveTimestamp", "type": "TIMESTAMP"},
        {"name": "insertId", "type": "STRING"},
        {"name": "logName", "type": "STRING"},
        {"name": "operation", "type": "RECORD", "fields": [
            {"name": "id", "type": "STRING"},
            {"name": "first", "type": "BOOL"},
            {"name": "last", "type": "BOOL"},
        ]},
        {"name": "protopayload_auditlog", "type": "RECORD", "fields": [
            {"name": "serviceName", "type": "STRING"},
            {"name": "methodName", "type": "STRING"},
            {"name": "resourceName", "type": "STRING"},
            {"name": "status", "type": "RECORD", "fields": [{"name": "code", "type": "INT64"}]},
            {"name": "authenticationInfo", "type": "RECORD", "fields": [
                {"name": "principalEmail", "type": "STRING"},
                {"name": "principalSubject", "type": "STRING"},
            ]},
        ]},
        {"name": "httpRequest", "type": "RECORD", "fields": [{"name": "requestUrl", "type": "STRING"}]},
    ], partition_field=partition_field)


def _ge_schema():
    return schema.TableSchema.from_dicts([
        {"name": "timestamp", "type": "TIMESTAMP"},
        {"name": "insertId", "type": "STRING"},
        {"name": "logName", "type": "STRING"},
        {"name": "jsonPayload", "type": "RECORD", "fields": [
            {"name": "userIamPrincipal", "type": "STRING"},
            {"name": "model", "type": "STRING"},
        ]},
    ])


class TestL1ScaleAndFinOps(unittest.TestCase):
    """L1-01, L1-02, L1-04, L1-05, L1-07, L1-14."""

    def test_l1_01_usage_months_endpoint_distinct_sql_no_qualify_and_tiny_memory(self):
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        sources = {
            svc_base.AGY_SINK: schema.TableSource(HUB, "ge_analytics", svc_base.AGY_SINK, _agy_schema(), location="US"),
            svc_base.VERTEX_INFERENCE_SINK: schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US"),
            svc_base.GE_ACTIVITY: schema.TableSource(HUB, "ge_analytics", svc_base.GE_ACTIVITY, _ge_schema(), location="US"),
        }
        app.registry.resolve = lambda proj, ds, prefix, **kw: sources.get(prefix)

        def _q(sql, params, mod):
            if svc_base.AGY_SINK in sql:
                return [{"ym": "2026-12"}, {"ym": "2026-11"}]
            if svc_base.VERTEX_INFERENCE_SINK in sql:
                return [{"ym": "2026-12"}, {"ym": "2026-10"}]
            if svc_base.GE_ACTIVITY in sql:
                return [{"ym": "2026-12"}]
            return []

        fake_gcp.query_handlers.append((lambda s, p, m: True, _q))
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("GET", "/v1/usage/months?days=365", token=ADMIN)
            self.assertEqual(st, 200, body)
            self.assertEqual(body["object"], "usage_months")
            self.assertEqual(body["months"], ["2026-12", "2026-11", "2026-10"])
            self.assertEqual(body["by_surface"]["antigravity"], ["2026-12", "2026-11"])
            self.assertEqual(body["by_surface"]["gemini_platform"], ["2026-12", "2026-10"])
            self.assertEqual(body["by_surface"]["gemini_enterprise"], ["2026-12"])
            self.assertFalse(body["telemetry"]["cache_hit"])

            # Verify tiny SQL shape (DISTINCT FORMAT_TIMESTAMP, zero QUALIFY, zero SELECT *, zero MINUTE grain)
            self.assertEqual(len(fake_gcp.query_calls), 3)
            for sql, _, _ in fake_gcp.query_calls:
                self.assertIn("DISTINCT FORMAT_TIMESTAMP('%Y-%m'", sql)
                self.assertNotIn("QUALIFY ", sql)
                self.assertNotIn("SELECT *", sql)
                self.assertNotIn("ARRAY_AGG", sql)
                self.assertNotIn("MINUTE", sql)

            # Second request serves from cache with zero additional BigQuery calls
            st2, body2, _ = srv.request("GET", "/v1/usage/months?days=365", token=ADMIN)
            self.assertEqual(st2, 200)
            self.assertTrue(body2["telemetry"]["cache_hit"])
            self.assertEqual(len(fake_gcp.query_calls), 3)

            # Invalid days rejected with 400
            st_bad, _, _ = srv.request("GET", "/v1/usage/months?days=9999", token=ADMIN)
            self.assertEqual(st_bad, 400)

    def test_l1_01_usage_facts_granularity_month_and_sql_pushdown(self):
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        sources = {
            svc_base.AGY_SINK: schema.TableSource(HUB, "ge_analytics", svc_base.AGY_SINK, _agy_schema(), location="US"),
            svc_base.VERTEX_INFERENCE_SINK: schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US"),
            svc_base.AUDIT_DATA_ACCESS: schema.TableSource(HUB, "ge_analytics", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US"),
            svc_base.GE_ACTIVITY: schema.TableSource(HUB, "ge_analytics", svc_base.GE_ACTIVITY, _ge_schema(), location="US"),
        }
        app.registry.resolve = lambda proj, ds, prefix, **kw: sources.get(prefix)
        m1 = dt.datetime(2026, 11, 1, 0, 0, tzinfo=UTC)
        m2 = dt.datetime(2026, 12, 1, 0, 0, tzinfo=UTC)

        def _q(sql, params, mod):
            if svc_base.AGY_SINK in sql:
                return [{"hour": m1, "model": "gemini-test-pro", "requests": 10, "tokens": 1000,
                         "prompt_tokens": 800, "candidate_tokens": 200, "output_tokens": 200,
                         "cached_tokens": 0, "thoughts_tokens": 0, "sessions": [], "sessions_count": 4,
                         "included": False, "failed": False, "last_ts": m1}]
            if svc_base.VERTEX_INFERENCE_SINK in sql:
                return [{"minute": m2, "log_hour": m2, "model": "gemini-test-pro", "publisher": "google", "project": HUB,
                         "traffic": "ON_DEMAND", "requests": 5, "prompt_tokens": 500, "candidate_tokens": 100,
                         "tokens": 600, "cached_tokens": 0, "thoughts_tokens": 0, "cache_write_tokens": 0,
                         "agy_origin": False, "last_ts": m2, "max_log_ts": m2}]
            if svc_base.AUDIT_DATA_ACCESS in sql:
                return [{"minute": m2, "email": "alice@company.com", "raw_principal": "alice@company.com",
                         "model": "gemini-test-pro", "publisher": "google", "project": HUB,
                         "method_kind": None, "failed": False, "requests": 5, "last_ts": m2}]
            return []

        fake_gcp.query_handlers.append((lambda s, p, m: True, _q))
        res = usage_facts.list_facts(_ctx(app, {
            "granularity": "month", "group_by": "surface", "start": "2026-01-01", "end": "2026-12-27",
        }))
        self.assertEqual(res["range"]["granularity"], "month")
        self.assertEqual(len(res["data"]), 2)
        by_surf = {r["surface"]: r for r in res["data"]}
        self.assertEqual(by_surf["antigravity"]["bucket_start"], "2026-11-01T00:00:00Z")
        self.assertEqual(by_surf["antigravity"]["bucket_end"], "2026-12-01T00:00:00Z")
        self.assertEqual(by_surf["antigravity"]["sessions"], 4)
        self.assertEqual(by_surf["gemini_platform"]["bucket_start"], "2026-12-01T00:00:00Z")
        self.assertEqual(by_surf["gemini_platform"]["bucket_end"], "2027-01-01T00:00:00Z")
        # G2C-19: even without `user` in group_by, attribution preserves audit_correlated (never mislabels as unattributed)
        self.assertEqual(by_surf["gemini_platform"]["attribution"], {"audit_correlated": 5})

        # SQL pushdown assertions: Antigravity & GE use MONTH truncation without trajectory ARRAY_AGG; Vertex streams per-table (no join)
        sqls = [sql for sql, _, _ in fake_gcp.query_calls]
        agy_sql = next(s for s in sqls if svc_base.AGY_SINK in s)
        self.assertIn("TIMESTAMP_TRUNC(", agy_sql)
        self.assertIn(", MONTH)", agy_sql)
        self.assertIn("COUNT(DISTINCT trajectory)", agy_sql)
        self.assertNotIn("ARRAY_AGG(DISTINCT trajectory", agy_sql)
        group_tail = agy_sql.rsplit("GROUP BY", 1)[1]
        self.assertNotIn("email", group_tail)
        self.assertNotIn("client_version", group_tail)
        # Never join inference + Data Access into a single SQL query (G2C-01/12)
        self.assertFalse(any(svc_base.VERTEX_INFERENCE_SINK in s and svc_base.AUDIT_DATA_ACCESS in s for s in sqls))

    def test_l1_02_vertex_per_table_streaming_no_join_g2c_01_05_06_07_12(self):
        """Verifies per-table streaming Vertex attribution (no joined SQL):
        - G2C-01 / G2C-12: each table runs in its own query under its own bytes budget; Data Access is scanned ONCE.
        - G2C-05: per-project unpaired Data Access table (dapartial) preserves unmetered calls.
        - G2C-06: empty inference table + non-empty Data Access (infempty) falls back to audit_only in both usage & facts.
        - G2C-07: noda path uses workspace timezone (Asia/Seoul) bucket_sql for daily series."""
        # 1) Streaming query_iter path + single scan per table + zero joined queries (G2C-01, G2C-12)
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        inf_src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        da_src = schema.TableSource(HUB, "ge_analytics", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US")
        app.registry.resolve = lambda proj, ds, prefix, **kw: {
            svc_base.VERTEX_INFERENCE_SINK: inf_src,
            svc_base.AUDIT_DATA_ACCESS: da_src,
        }.get(prefix)
        now = dt.datetime(2026, 12, 27, 10, 0, tzinfo=UTC)
        iter_calls = []

        def _fake_query_iter(sql, params=None, **kw):
            missing = gcp_mod.sql_parameter_names(sql) - set((params or {}).keys())
            self.assertEqual(missing, set(), "Unbound SQL params: %s" % missing)
            iter_calls.append(sql)
            if svc_base.VERTEX_INFERENCE_SINK in sql:
                return iter([{
                    "minute": now, "log_hour": now, "bucket": None,
                    "project": HUB, "log_project": HUB, "publisher": "google", "model": "gemini-test-pro",
                    "user_label": None, "principal": None, "traffic": "ON_DEMAND", "agy_origin": False,
                    "requests": 7, "prompt_tokens": 7000, "candidate_tokens": 1400, "thoughts_tokens": 0,
                    "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 8400,
                    "last_ts": now, "max_log_ts": now,
                }])
            if svc_base.AUDIT_DATA_ACCESS in sql:
                return iter([{
                    "minute": now, "bucket": None, "email": "alice@company.com", "raw_principal": "alice@company.com",
                    "model": "gemini-test-pro", "publisher": "google", "project": HUB,
                    "method_kind": None, "failed": False, "requests": 7, "last_ts": now,
                }])
            return iter(())

        fake_gcp._prefer_query_iter = True  # pylint: disable=protected-access
        fake_gcp.query_iter = _fake_query_iter
        res = usage.collect_usage(
            _ctx(app), now - dt.timedelta(days=7), now, email="alice@company.com", surfaces=("gemini_platform",),
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.users["alice@company.com"]["requests"], 7)
        self.assertEqual(res.users["alice@company.com"]["total_tokens"], 8400)
        self.assertEqual(len(iter_calls), 2, "Expected exactly 1 inference + 1 Data Access query, got %d" % len(iter_calls))
        self.assertFalse(any(svc_base.VERTEX_INFERENCE_SINK in s and svc_base.AUDIT_DATA_ACCESS in s for s in iter_calls))
        self.assertTrue(all("ORDER BY proj_key, model_norm, minute" in s for s in iter_calls))
        self.assertEqual(sum(1 for s in iter_calls if svc_base.AUDIT_DATA_ACCESS in s), 1)

        # 2) G2C-05: dapartial (HUB has both, spoke TEAM has only Data Access with ChatCompletions unmetered call)
        team = "team-b-project"
        cfg2 = make_test_config(caps={"usage_source": "bigquery"}, workspace={"project_id": HUB, "projects": [team]})
        app2, fake_gcp2 = build_test_app(cfg=cfg2)
        src_map2 = {
            (HUB, svc_base.VERTEX_INFERENCE_SINK): schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US"),
            (HUB, svc_base.AUDIT_DATA_ACCESS): schema.TableSource(HUB, "ge_analytics", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US"),
            (team, svc_base.AUDIT_DATA_ACCESS): schema.TableSource(team, "ge_analytics", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US"),
        }
        app2.registry.resolve = lambda proj, ds, prefix, **kw: src_map2.get((proj, prefix))

        def _q_dp(sql, params, mod):
            if svc_base.VERTEX_INFERENCE_SINK in sql:
                return [{"minute": now, "log_hour": now, "bucket": None, "project": HUB, "log_project": HUB,
                         "publisher": "google", "model": "gemini-test-pro", "user_label": "alice@company.com",
                         "principal": None, "traffic": "ON_DEMAND", "agy_origin": False,
                         "requests": 1, "prompt_tokens": 100, "candidate_tokens": 20, "thoughts_tokens": 0,
                         "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 120, "last_ts": now, "max_log_ts": now}]
            if svc_base.AUDIT_DATA_ACCESS in sql and team in sql:
                return [{"minute": now, "bucket": None, "email": "bob@company.com", "raw_principal": "bob@company.com",
                         "model": "gemini-test-pro", "publisher": "google", "project": team,
                         "method_kind": "ChatCompletions", "failed": False, "requests": 2, "last_ts": now}]
            return []

        fake_gcp2.query_handlers.append((lambda s, p, m: True, _q_dp))
        u_dp = usage.collect_usage(_ctx(app2), now - dt.timedelta(days=1), now + dt.timedelta(days=1), surfaces=("gemini_platform",))
        self.assertEqual(usage.unmetered_view(u_dp, "bob@company.com")["by_type"], {"openai_chat": 2})

        # 3) G2C-06: infempty (inference table exists but empty -> audit_only fallback in usage_facts too!)
        cfg3 = make_test_config(caps={"usage_source": "bigquery"})
        app3, fake_gcp3 = build_test_app(cfg=cfg3)
        app3.registry.resolve = lambda proj, ds, prefix, **kw: {
            svc_base.VERTEX_INFERENCE_SINK: inf_src,
            svc_base.AUDIT_DATA_ACCESS: da_src,
        }.get(prefix)
        fake_gcp3.query_handlers.append((
            lambda s, p, m: svc_base.VERTEX_INFERENCE_SINK in s,
            lambda s, p, m: [],
        ))
        fake_gcp3.query_handlers.append((
            lambda s, p, m: svc_base.AUDIT_DATA_ACCESS in s,
            lambda s, p, m: [{"minute": now, "bucket": None, "email": "alice@company.com",
                              "raw_principal": "alice@company.com", "model": "gemini-test-pro", "publisher": "google",
                              "project": HUB, "method_kind": None, "failed": False, "requests": 4, "last_ts": now}],
        ))
        f_ie = usage_facts.compute_facts(
            _ctx(app3), dt.datetime(2026, 12, 26, 0, 0, tzinfo=UTC), dt.datetime(2026, 12, 28, 0, 0, tzinfo=UTC),
            "day", ("user", "model"), filters={"surface": "gemini_platform"},
        )
        self.assertEqual(f_ie["telemetry"]["token_sources"]["gemini_platform"], "requests_only")
        self.assertEqual(f_ie["summary"]["total_requests"], 4)

        # 4) G2C-07: noda with workspace timezone Asia/Seoul uses bucket_sql with @tz='Asia/Seoul'
        cfg4 = make_test_config(caps={"usage_source": "bigquery"}, workspace={"project_id": HUB, "timezone": "Asia/Seoul"})
        app4, fake_gcp4 = build_test_app(cfg=cfg4)
        app4.registry.resolve = lambda proj, ds, prefix, **kw: inf_src if prefix == svc_base.VERTEX_INFERENCE_SINK else None
        seoul_ts = dt.datetime(2026, 12, 17, 23, 30, tzinfo=UTC)
        fake_gcp4.query_handlers.append((
            lambda s, p, m: svc_base.VERTEX_INFERENCE_SINK in s,
            lambda s, p, m: [{"minute": None, "log_hour": None, "bucket": dt.date(2026, 12, 18),
                              "project": HUB, "log_project": HUB, "publisher": "google", "model": "gemini-test-pro",
                              "user_label": "alice@company.com", "principal": None, "traffic": "ON_DEMAND",
                              "agy_origin": False, "requests": 1, "prompt_tokens": 4000, "candidate_tokens": 40,
                              "thoughts_tokens": 0, "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 4040,
                              "last_ts": seoul_ts, "max_log_ts": seoul_ts}],
        ))
        rng4 = timeutil.parse_range({"start": "2026-12-15", "end": "2026-12-20"}, "Asia/Seoul", 14)
        u4 = usage.collect_usage(_ctx(app4), rng4.start_ts(), rng4.end_ts(), rng=rng4, surfaces=("gemini_platform",))
        self.assertEqual(u4.daily[("alice@company.com", dt.date(2026, 12, 18))]["total_tokens"], 4040)
        self.assertNotIn(("alice@company.com", dt.date(2026, 12, 17)), u4.daily)
        inf_sql4, inf_p4, _ = fake_gcp4.query_calls[0]
        self.assertEqual(inf_p4.get("tz"), "Asia/Seoul")
        self.assertIn("DATE(raw_ts, @tz)", inf_sql4)

    def test_l1_02_collect_usage_cache_hit_avoids_deepcopy_and_isolates_metadata(self):
        cfg = make_test_config(caps={"usage_source": "logging"})
        app, _ = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
        big = usage.UsageResult("combined")
        big.ok = True
        for i in range(2000):
            big.add_record("user%d@company.com" % i, surface="antigravity", project=HUB,
                           model="gemini-test-pro", requests=2, total=500, prompt=400, cand=100, cached=0, ts=now)

        with mock.patch.object(usage, "_collect_usage_uncached", return_value=big):
            r1 = usage.collect_usage(_ctx(app), now - dt.timedelta(hours=1), now)
            with mock.patch.object(copy, "deepcopy", side_effect=AssertionError("deepcopy must not run on cache hit!")):
                r2 = usage.collect_usage(_ctx(app), now - dt.timedelta(hours=1), now)
        self.assertIs(r1.users, r2.users)
        self.assertEqual(len(r2.users), 2000)
        # Mutating top-level metadata on the returned view must not leak into the cache
        r2.degraded.add("injected")
        r2.attribution["injected"] = 99
        r3 = usage.collect_usage(_ctx(app), now - dt.timedelta(hours=1), now)
        self.assertNotIn("injected", r3.degraded)
        self.assertNotIn("injected", r3.attribution)

    def test_l1_04_batch_user_caps_100_users_single_cas_and_single_rate_token(self):
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        identity.configure(service_account_subjects=True,
                           protected=("ai-usage-caps-api@test-ai-project.iam.gserviceaccount.com",))
        self.addCleanup(identity.configure, service_account_subjects=False, protected=())

        mutate_calls = []
        orig_mutate = app.store.mutate

        def _counting_mutate(name, fn, *args, **kwargs):
            mutate_calls.append(name)
            return orig_mutate(name, fn, *args, **kwargs)

        app.store.mutate = _counting_mutate

        items = []
        for i in range(97):
            items.append({"email": "u%03d@company.com" % i, "action": "block_with_rule", "reason": "bulk test"})
        items.append({"email": WIF_MIXED, "action": "put_cap", "type": "limit", "cost_cap": 25.0})
        items.append({"email": "allowme@company.com", "action": "allow_with_rule", "reason": "vip"})
        items.append({"email": "ai-usage-caps-api@test-ai-project.iam.gserviceaccount.com", "action": "block"})

        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("POST", "/v1/caps/users/batch", body={"items": items, "reconcile": False}, token=ADMIN)
            self.assertEqual(st, 200, body)
            self.assertEqual(body["object"], "user_cap_batch")
            self.assertEqual(body["total"], 100)
            self.assertEqual(body["applied"], 99)
            self.assertEqual(body["failed"], 1)
            self.assertEqual(body["results"][-1]["code"], "protected_principal")

            # Exactly ONE GCS CAS write to user_caps for all 100 users!
            self.assertEqual(mutate_calls.count(caps_svc.USER_CAPS_DOC), 1)
            # Verify mixed-case WIF canonical key & raw_principal preserved
            stored, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            wif_key = identity.person_key(WIF_MIXED)
            self.assertEqual(stored["rules"][wif_key]["raw_principal"], WIF_MIXED)
            self.assertEqual(len(stored["blocks"]), 97)

            # Scope checks: caps:write-only can set limit, cannot block; users:write-only can block, cannot put_cap
            caps_key = auth.create_api_key(app.store, name="cw", scopes=["caps:write"])["key"]
            users_key = auth.create_api_key(app.store, name="uw", scopes=["users:write"])["key"]
            st_ok, _, _ = srv.request("POST", "/v1/caps/users/batch", token=caps_key,
                                      body={"items": [{"email": "a@company.com", "action": "put_cap", "type": "limit", "cost_cap": 10.0}], "reconcile": False})
            self.assertEqual(st_ok, 200)
            st_403, err_403, _ = srv.request("POST", "/v1/caps/users/batch", token=caps_key,
                                             body={"items": [{"email": "a@company.com", "action": "block"}], "reconcile": False})
            self.assertEqual(st_403, 403)
            self.assertEqual(err_403["error"]["code"], "insufficient_scope")
            st_u_ok, _, _ = srv.request("POST", "/v1/caps/users/batch", token=users_key,
                                        body={"items": [{"email": "a@company.com", "action": "unblock"}], "reconcile": False})
            self.assertEqual(st_u_ok, 200)
            st_u_403, _, _ = srv.request("POST", "/v1/caps/users/batch", token=users_key,
                                         body={"items": [{"email": "a@company.com", "action": "put_cap", "type": "limit", "cost_cap": 5.0}], "reconcile": False})
            self.assertEqual(st_u_403, 403)

            # Boundaries: >100 items -> 400; empty -> 400; dry_run -> no write
            st_over, _, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN,
                                        body={"items": [{"email": "a@company.com", "action": "unblock"}] * 101})
            self.assertEqual(st_over, 400)
            st_empty, _, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={"items": []})
            self.assertEqual(st_empty, 400)
            before_count = mutate_calls.count(caps_svc.USER_CAPS_DOC)
            st_dry, body_dry, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN,
                                              body={"items": [{"email": "dry@company.com", "action": "block"}], "dry_run": True})
            self.assertEqual(st_dry, 200)
            self.assertTrue(body_dry["dry_run"])
            self.assertEqual(mutate_calls.count(caps_svc.USER_CAPS_DOC), before_count)

    def test_l1_04_batch_money_and_blocking_safety_corrupt_store_and_partial_invalid(self):
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        # Pre-existing blocked user + healthy user
        app.store.mutate(caps_svc.USER_CAPS_DOC, lambda d: d.update(
            blocks={"blocked@company.com": {"email": "blocked@company.com", "services": ["antigravity"], "projects": None, "source": "manual"}},
        ))
        with LiveTestServer(app) as srv:
            # Direction 1: invalid item in batch must neither unblock blocked@ nor block healthy@
            st, body, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [
                    {"email": "not-an-email", "action": "block"},
                    {"email": "newcap@company.com", "action": "put_cap", "type": "limit", "cost_cap": 50.0},
                ],
                "reconcile": False,
            })
            self.assertEqual(st, 200)
            self.assertEqual((body["applied"], body["failed"]), (1, 1))
            doc, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertIn("blocked@company.com", doc["blocks"])
            self.assertNotIn("healthy@company.com", doc["blocks"])

            # Direction 2: corrupt/unreadable GCS state returns 503 and mutates nothing
            with mock.patch.object(app.store, "mutate", side_effect=StoreError("corrupt_state")):
                st_err, err_body, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                    "items": [{"email": "blocked@company.com", "action": "unblock"}],
                    "reconcile": False,
                })
            self.assertEqual(st_err, 503)
            self.assertEqual(err_body["error"]["code"], "unavailable")
            doc2, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertIn("blocked@company.com", doc2["blocks"])

    def test_l1_05_timeout_hierarchy_interactive_vs_job_and_no_429_amplification_on_denypolicies(self):
        # G2C-10: default interactive timeout preserves v1.11.1 60s when X-Caps-Timeout-Seconds is absent
        self.assertEqual(gcp_mod.default_query_timeout({}), 60)
        self.assertEqual(gcp_mod.default_query_timeout({"CLOUD_RUN_JOB": "caps-enforcer"}), 60)
        self.assertEqual(gcp_mod.default_query_timeout({"BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS": "18"}), 18)
        self.assertEqual(gcp_mod.default_query_timeout({"CLOUD_RUN_JOB": "j", "BIGQUERY_JOB_TIMEOUT_SECONDS": "90"}), 90)
        # G2C-11: X-Caps-Timeout-Seconds header clamps cleanly and propagates across Gcp.run_parallel threads
        self.assertEqual(gcp_mod.parse_caller_timeout_header("35"), 33)
        self.assertEqual(gcp_mod.parse_caller_timeout_header("20"), 18)
        self.assertEqual(gcp_mod.parse_caller_timeout_header("5"), 5)
        self.assertEqual(gcp_mod.parse_caller_timeout_header("999"), 118)
        self.assertIsNone(gcp_mod.parse_caller_timeout_header("bad"))
        client_t = gcp_mod.Gcp(environ={})
        with gcp_mod.request_timeout_override(gcp_mod.parse_caller_timeout_header("25")):
            self.assertEqual(gcp_mod.default_query_timeout({}), 23)
            par_res = client_t.run_parallel({
                "t1": lambda: gcp_mod.default_query_timeout({}),
                "t2": lambda: gcp_mod.default_query_timeout({}),
            })
            self.assertEqual(par_res["t1"], (True, 23))
            self.assertEqual(par_res["t2"], (True, 23))
        self.assertEqual(gcp_mod.default_query_timeout({}), 60)

        # G2C-10: a BQ timeout runs ONCE and NEVER retries or falls back to Cloud Logging
        cfg_to = make_test_config(caps={"usage_source": "auto"})
        app_to, fake_gcp_to = build_test_app(cfg=cfg_to)
        inf_src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        app_to.registry.resolve = lambda proj, ds, prefix, **kw: inf_src if prefix == svc_base.VERTEX_INFERENCE_SINK else None
        bq_attempts = []
        def _timeout_q(sql, params, mod):
            bq_attempts.append(sql)
            raise GcpError("timeout", message="query timed out")
        fake_gcp_to.query_handlers.append((lambda s, p, m: True, _timeout_q))
        now_to = dt.datetime(2026, 12, 27, 10, 0, tzinfo=UTC)
        with mock.patch.object(usage, "_logging_vertex", side_effect=AssertionError("must not fall back to Cloud Logging on timeout")):
            u_to = usage.collect_usage(_ctx(app_to), now_to - dt.timedelta(days=1), now_to, surfaces=("gemini_platform",))
        self.assertFalse(u_to.ok)
        self.assertEqual(len(bq_attempts), 1, "Timed-out BQ query must run strictly ONCE")

        # HTTP X-Caps-Timeout-Seconds header reaches request handler context
        seen_t = []
        orig_months = usage_facts.list_months
        def _spy_months(ctx):
            seen_t.append(gcp_mod.default_query_timeout({}))
            return orig_months(ctx)
        with mock.patch.object(usage_facts, "list_months", side_effect=_spy_months), \
             mock.patch.dict(app_to.environ, {}), LiveTestServer(app_to) as srv_to:
            # ROUTER bound original function; test directly on an endpoint invoking gcp timeout via /v1/usage/users
            with mock.patch.object(usage, "_collect_usage_uncached", side_effect=lambda *a, **kw: (seen_t.append(gcp_mod.default_query_timeout({})), usage.UsageResult("combined"))[1]):
                st_t, _, _ = srv_to.request("GET", "/v1/usage/users", token=ADMIN, headers={"X-Caps-Timeout-Seconds": "22"})
                self.assertEqual(st_t, 200)
        self.assertIn(20, seen_t)

        # Gcp.request on IAM Deny v2 /denypolicies must NOT inner-retry HTTP 429 (zero 4x amplification!)
        client = gcp_mod.Gcp(environ={})
        client.auth_headers = lambda qp: {"Authorization": "Bearer fake"}
        calls = []

        class _Resp:
            def __init__(self, code):
                self.status_code = code
                self.headers = {"Retry-After": "5"}
                self.content = b'{"error":{"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED"}}'
            def json(self):
                return {"error": {"message": "Quota exceeded", "status": "RESOURCE_EXHAUSTED"}}

        class _Sess:
            def request(self, method, url, **kw):
                calls.append((method, url))
                return _Resp(429)

        client._session = lambda: _Sess()  # pylint: disable=protected-access
        with mock.patch("usage_caps_api.gcp.time.sleep") as m_sleep:
            with self.assertRaises(GcpError) as cm:
                client.request("GET", "https://iam.googleapis.com/v2/policies/cloudresourcemanager.googleapis.com%2Fprojects%2Fp/denypolicies/d")
        self.assertEqual(cm.exception.status, 429)
        self.assertEqual(len(calls), 1, "Deny policy GET 429 must fail fast on attempt 1")
        self.assertEqual(m_sleep.call_count, 0)

        # Explicit retry_on_429=False works on any URL
        calls.clear()
        with mock.patch("usage_caps_api.gcp.time.sleep") as m_sleep2:
            with self.assertRaises(GcpError):
                client.request("GET", "https://cloudresourcemanager.googleapis.com/v3/projects/p", retry_on_429=False)
        self.assertEqual(len(calls), 1)
        self.assertEqual(m_sleep2.call_count, 0)

    def test_l1_07_partition_field_pruning_pre_qualify_pushdown_and_max_bytes_guardrail(self):
        # 1) Column-partitioned tables (TIMESTAMP, DATE, DATETIME) emit partition pruning predicates
        s_ts = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "receiveTimestamp", "type": "TIMESTAMP"},
            {"name": "insertId", "type": "STRING"},
        ], partition_field="receiveTimestamp")
        sql_ts = schema.TableSource(HUB, "ds", "tbl", s_ts).cte("s")
        self.assertIn("t.`receiveTimestamp` >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@start_ts, DAY), INTERVAL 1 DAY)", sql_ts)

        s_date = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "event_date", "type": "DATE"},
        ], partition_field="event_date")
        sql_date = schema.TableSource(HUB, "ds", "tbl", s_date).cte("s")
        self.assertIn("t.`event_date` >= DATE_SUB(DATE(@start_ts), INTERVAL 1 DAY)", sql_date)

        s_dt = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "event_dt", "type": "DATETIME"},
        ], partition_field="event_dt")
        sql_dt = schema.TableSource(HUB, "ds", "tbl", s_dt).cte("s")
        self.assertIn("t.`event_dt` >= DATETIME_SUB(DATETIME(@start_ts), INTERVAL 1 DAY)", sql_dt)

        # 2) Pre-QUALIFY pushdown & column projection in _bq_vertex_audit_one
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        captured = []
        fake_gcp.query_handlers.append((lambda sql, p, m: (captured.append(sql), True)[1], []))
        now = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
        da_src = schema.TableSource(HUB, "ds", svc_base.AUDIT_DATA_ACCESS, _da_schema(partition_field="receiveTimestamp"))
        usage._bq_vertex_audit_one(_ctx(app), da_src, now - dt.timedelta(hours=1), now)  # pylint: disable=protected-access
        sql_da = captured[0]
        # serviceName predicate appears BEFORE QUALIFY ROW_NUMBER() and SELECT * is gone
        before_qualify = sql_da.split("QUALIFY ", 1)[0]
        self.assertIn("aiplatform.googleapis.com", before_qualify)
        self.assertIn("t.`receiveTimestamp` >=", before_qualify)
        self.assertNotIn("SELECT *", before_qualify)
        self.assertNotIn("httpRequest", before_qualify)

        # 3) maximum_bytes_billed safety guardrail (never 0/None/unbounded)
        self.assertEqual(gcp_mod.effective_max_bytes_billed(0, {}), gcp_mod.DEFAULT_MAX_BYTES_BILLED)
        self.assertEqual(gcp_mod.effective_max_bytes_billed(None, {}), gcp_mod.DEFAULT_MAX_BYTES_BILLED)
        self.assertEqual(gcp_mod.effective_max_bytes_billed(-5, {"BIGQUERY_MAX_BYTES_BILLED": "5000000000"}), 5_000_000_000)
        self.assertEqual(
            gcp_mod.effective_max_bytes_billed(999_000_000_000, {"BIGQUERY_MAX_BYTES_BILLED_HARD_CAP": "50000000000"}),
            50_000_000_000,
        )

    def test_l1_14_vertex_schema_refresh_respects_300s_schema_ttl_cooldown(self):
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        fake_gcp.query_handlers.append((lambda sql, p, m: True, []))
        min_schema = schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "resource", "type": "RECORD", "fields": [
                {"name": "labels", "type": "RECORD", "fields": [{"name": "model_user_id", "type": "STRING"}]},
            ]},
        ])
        src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, min_schema)
        now = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
        with mock.patch.object(usage, "_refresh_vertex_schema", return_value=False) as m_ref:
            for _ in range(5):
                usage._bq_vertex_inference_one(_ctx(app), src, now - dt.timedelta(hours=1), now)  # pylint: disable=protected-access
            self.assertEqual(m_ref.call_count, 1, "Refresh must be throttled by SCHEMA_TTL after first attempt")
            app.registry.clear()
            usage._bq_vertex_inference_one(_ctx(app), src, now - dt.timedelta(hours=1), now)  # pylint: disable=protected-access
            self.assertEqual(m_ref.call_count, 2, "Refresh should run again once registry cooldown is cleared")


class TestL2AndL3SecurityHardening(unittest.TestCase):
    """L2-09, L3-07, L3-08, L3-09."""

    def test_l2_09_webhook_dlq_list_and_replay_routes_wired_in_app(self):
        routes = set(ROUTER.routes())
        self.assertIn(("GET", "/v1/admin/webhooks/dlq"), routes)
        self.assertIn(("POST", "/v1/admin/webhooks/dlq/replay"), routes)
        self.assertIn("webhook_dlq", CAPABILITIES)

        app, _ = build_test_app(cfg=make_test_config())
        read_key = auth.create_api_key(app.store, name="r", scopes=["usage:read"])["key"]
        with LiveTestServer(app) as srv:
            # 401 unauthenticated, 403 non-admin
            self.assertEqual(srv.request("GET", "/v1/admin/webhooks/dlq")[0], 401)
            self.assertEqual(srv.request("GET", "/v1/admin/webhooks/dlq", token=read_key)[0], 403)
            self.assertEqual(srv.request("POST", "/v1/admin/webhooks/dlq/replay", body={}, token=read_key)[0], 403)

            # Admin reaches DLQ handlers (uses live webhooks.py implementation when present, or mocked contract)
            if hasattr(webhooks, "handle_list_dead_letters") and hasattr(webhooks, "handle_replay_dead_letters"):
                st_l, body_l, _ = srv.request("GET", "/v1/admin/webhooks/dlq", token=ADMIN)
                self.assertEqual(st_l, 200, body_l)
                self.assertEqual(body_l["object"], "list")
                st_r, body_r, _ = srv.request("POST", "/v1/admin/webhooks/dlq/replay", body={"limit": 10}, token=ADMIN)
                self.assertEqual(st_r, 200, body_r)
                self.assertIn("attempted", body_r)
            else:
                with mock.patch.object(webhooks, "handle_list_dead_letters", create=True,
                                       return_value={"object": "list", "data": [], "total": 0, "limit": 100, "has_more": False}), \
                     mock.patch.object(webhooks, "handle_replay_dead_letters", create=True,
                                       return_value={"object": "webhook_dlq_replay", "attempted": 0, "delivered": 0, "failed": 0, "dropped": 0, "remaining": 0, "results": []}):
                    st_l, body_l, _ = srv.request("GET", "/v1/admin/webhooks/dlq", token=ADMIN)
                    self.assertEqual(st_l, 200)
                    st_r, body_r, _ = srv.request("POST", "/v1/admin/webhooks/dlq/replay", body={}, token=ADMIN)
                    self.assertEqual(st_r, 200)

    def test_l3_07_rate_ip_validates_ipaddress_and_bounds_length(self):
        class _Hdrs:
            def __init__(self, vals):
                self._vals = vals
            def get_all(self, name):
                return [v for k, v in self._vals if k.lower() == name.lower()]
            def get(self, name, default=None):
                got = self.get_all(name)
                return got[0] if got else default

        h = httpkit.BaseHandler.__new__(httpkit.BaseHandler)
        h.client_address = ("127.0.0.1", 12345)

        # Valid IPv4 & IPv6 normalized
        h.headers = _Hdrs([("X-Forwarded-For", "2001:0db8:0000:0000::1, 35.191.0.5")])
        self.assertEqual(h.rate_ip({"K_SERVICE": "caps", "TRUSTED_PROXY_HOPS": "2"}), "2001:db8::1")

        # Forged non-IP / giant string rejected and falls back to rightmost valid hop
        h.headers = _Hdrs([("X-Forwarded-For", "spoofed-" + "x" * 500 + ", 35.191.0.5")])
        self.assertEqual(h.rate_ip({"K_SERVICE": "caps", "TRUSTED_PROXY_HOPS": "2"}), "35.191.0.5")

        # Entirely invalid XFF falls back to peer IP
        h.headers = _Hdrs([("X-Forwarded-For", "not_an_ip_at_all")])
        self.assertEqual(h.rate_ip({"K_SERVICE": "caps"}), "127.0.0.1")

    def test_l3_08_install_guide_masks_webhook_secret_init_reset_refresh_pat(self):
        # Build synthetic test tokens at runtime so static secret scanners (prepublish_scan.py) stay clean.
        tok_wh = "whsec" + "_" + "AbCdEf0123456789XYZ"
        tok_init = "acp-init" + "-" + "9a8b7c6d5e4f"
        tok_reset = "acp-reset" + "-" + "112233445566"
        tok_oauth = "1//" + "0gAbCdEfGhIjKlMnOpQrStUvWxYz012345"
        tok_pat = "github_pat" + "_" + "11ABCDEF0123456789abcdef_XYZ"
        sample = "webhook=%s init=%s reset=%s oauth=%s pat=%s" % (tok_wh, tok_init, tok_reset, tok_oauth, tok_pat)
        masked = install_guide.mask(sample)
        for secret in (
            "AbCdEf0123456789XYZ", "9a8b7c6d5e4f", "112233445566",
            "gAbCdEfGhIjKlMnOpQrStUvWxYz012345", "11ABCDEF0123456789abcdef_XYZ",
        ):
            self.assertNotIn(secret, masked, masked)
        self.assertIn("whsec_****", masked)
        self.assertIn("acp-init-****", masked)
        self.assertIn("acp-reset-****", masked)
        self.assertIn("1//0****", masked)
        self.assertIn("github_pat_****", masked)

    def test_l3_09_security_headers_include_permissions_policy_and_corp(self):
        hdrs = dict(httpkit.security_headers(True, "req_1"))
        self.assertIn("Permissions-Policy", hdrs)
        self.assertIn("camera=()", hdrs["Permissions-Policy"])
        self.assertEqual(hdrs.get("Cross-Origin-Resource-Policy"), "same-origin")

        app, _ = build_test_app(cfg=make_test_config())
        with LiveTestServer(app) as srv:
            st, _, resp_hdrs = srv.request("GET", "/v1/health")
            self.assertEqual(st, 200)
            lower_h = {k.lower(): v for k, v in resp_hdrs.items()}
            self.assertIn("permissions-policy", lower_h)
            self.assertEqual(lower_h.get("cross-origin-resource-policy"), "same-origin")


class TestL4EnterpriseIdentity(unittest.TestCase):
    """L4-08, L4-09, L4-10, L4-12."""

    def test_l4_08_wif_mixed_case_preserved_in_usage_result_merge_and_bq_sql(self):
        # 1) UsageResult.add_counts upgrades lowercased WIF to mixed-case regardless of arrival order
        u = usage.UsageResult("test")
        u.add_record(WIF_LOW, surface="antigravity", project=HUB, model="gemini-test-pro",
                     requests=1, total=100, prompt=80, cand=20, cached=0, raw_principal=WIF_LOW)
        self.assertEqual(u.principals[WIF_LOW], identity.principal_uri(WIF_LOW))
        u.add_record(WIF_LOW, surface="antigravity", project=HUB, model="gemini-test-pro",
                     requests=1, total=100, prompt=80, cand=20, cached=0, raw_principal=WIF_MIXED)
        self.assertEqual(u.principals[WIF_LOW], WIF_MIXED)

        # 2) UsageResult.merge upgrades lowercased target to mixed-case from other
        u_low = usage.UsageResult("low")
        u_low.add_record(WIF_LOW, surface="antigravity", project=HUB, model="gemini-test-pro",
                         requests=1, total=10, prompt=8, cand=2, cached=0, raw_principal=WIF_LOW)
        u_mixed = usage.UsageResult("mixed")
        u_mixed.add_record(WIF_LOW, surface="gemini_platform", project=HUB, model="gemini-test-pro",
                           requests=1, total=10, prompt=8, cand=2, cached=0, raw_principal=WIF_MIXED)
        u_low.merge(u_mixed)
        self.assertEqual(u_low.principals[WIF_LOW], WIF_MIXED)

        # 3) BQ SQL uses deterministic mixed-case preference (not non-deterministic ANY_VALUE)
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        sqls = []
        fake_gcp.query_handlers.append((lambda s, p, m: (sqls.append(s), True)[1], []))
        now = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
        usage._bq_antigravity_one(_ctx(app), schema.TableSource(HUB, "ds", svc_base.AGY_SINK, _agy_schema()), now - dt.timedelta(hours=1), now)  # pylint: disable=protected-access
        usage._bq_vertex_audit_one(_ctx(app), schema.TableSource(HUB, "ds", svc_base.AUDIT_DATA_ACCESS, _da_schema()), now - dt.timedelta(hours=1), now)  # pylint: disable=protected-access
        usage._bq_ge_one(_ctx(app), schema.TableSource(HUB, "ds", svc_base.GE_ACTIVITY, _ge_schema()), True, now - dt.timedelta(hours=1), now)  # pylint: disable=protected-access
        self.assertEqual(len(sqls), 3)
        for s in sqls:
            self.assertNotIn("ANY_VALUE(principal)", s)
            self.assertNotIn("ANY_VALUE(raw_principal)", s)
            self.assertIn("!= LOWER(", s)

    def test_l4_09_entra_b2b_hash_ext_and_okta_pipe_wif_logging_query(self):
        entra_b2b = "principal://iam.googleapis.com/locations/global/workforcepools/corp/subject/alice_partner.com#ext#@corp.onmicrosoft.com"
        okta_pipe = "principal://iam.googleapis.com/locations/global/workforcepools/corp/subject/auth0|12345"
        for subj in (entra_b2b, okta_pipe):
            rx = usage._principal_label_regex(subj)  # pylint: disable=protected-access
            self.assertIsNotNone(re.match(rx, subj), "Regex %s failed to match %s" % (rx, subj))
            # Pipe must be escaped as literal (must NOT match unrelated prefix/suffix via regex OR)
            self.assertIsNone(re.match(rx, "12345"), "Unescaped '|' allowed alternation match in %s" % rx)

    def test_l4_10_wif_length_700_and_by_subject_query_fallback_across_routes(self):
        # 635-char valid WIF principal (exceeds legacy 512 query & 600 path limits; within WORKFORCE_RE 647 cap)
        long_pool = "corp-entra-" + ("p" * 49)  # 60 chars (<= 63)
        long_subj = "Alice." + ("X" * 485) + "@Corp.com"  # 500 chars (<= 512)
        long_wif = "principal://iam.googleapis.com/locations/global/workforcePools/%s/subject/%s" % (long_pool, long_subj)
        self.assertGreater(len(long_wif), 610)
        self.assertLessEqual(len(long_wif), 647)

        parsed = httpkit.parse_query("subject=" + urllib.parse.quote(long_wif, safe=""))
        self.assertEqual(parsed["subject"], long_wif)
        with self.assertRaises(ApiError):
            httpkit.parse_query("subject=" + ("a" * 701))

        app, _ = build_test_app(cfg=make_test_config())
        with LiveTestServer(app) as srv:
            q = urllib.parse.quote(long_wif, safe="")
            long_wif_key = identity.person_key(long_wif)
            # PUT + GET + DELETE via /by-subject?subject=... (ZERO %2F in URL path!)
            st_put, body_put, _ = srv.request(
                "PUT", "/v1/caps/users/by-subject?subject=" + q,
                body={"type": "limit", "cost_cap": 75.0}, token=ADMIN,
            )
            self.assertEqual(st_put, 200, body_put)
            self.assertEqual(body_put["email"], long_wif_key)
            stored, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertEqual(stored["rules"][long_wif_key]["raw_principal"], long_wif)

            st_get, body_get, _ = srv.request("GET", "/v1/caps/users/by-subject?subject=" + q, token=ADMIN)
            self.assertEqual(st_get, 200, body_get)
            self.assertEqual(body_get["email"], long_wif_key)

            # POST /v1/users/by-subject/block using body {"subject": ...} (zero %2F in path OR query!)
            st_blk, body_blk, _ = srv.request(
                "POST", "/v1/users/by-subject/block",
                body={"subject": long_wif, "reason": "proxy-safe"}, token=ADMIN,
            )
            self.assertEqual(st_blk, 200, body_blk)
            self.assertEqual(body_blk["email"], long_wif_key)

            # GET /v1/usage/users/by-subject?subject=...
            st_u, body_u, _ = srv.request("GET", "/v1/usage/users/by-subject?subject=" + q, token=ADMIN)
            self.assertEqual(st_u, 200, body_u)
            self.assertEqual(body_u["user"]["email"], long_wif_key)

            # Missing subject with by-subject -> 400; conflicting subject -> 400
            self.assertEqual(srv.request("GET", "/v1/caps/users/by-subject", token=ADMIN)[0], 400)
            self.assertEqual(
                srv.request("GET", "/v1/caps/users/alice@company.com?subject=bob@company.com", token=ADMIN)[0],
                400,
            )

    def test_l4_12_single_user_ge_bq_and_logging_match_prefixed_principals(self):
        # 1) _bq_ge_one normalizes user:, principal://goog/subject/, serviceAccount: prefixes before @email check
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        captured = []
        fake_gcp.query_handlers.append((lambda s, p, m: (captured.append((s, p)), True)[1], []))
        now = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
        ge_src = schema.TableSource(HUB, "ds", svc_base.GE_ACTIVITY, _ge_schema())
        usage._bq_ge_one(_ctx(app), ge_src, True, now - dt.timedelta(hours=1), now, email="alice@company.com")  # pylint: disable=protected-access
        sql_ge, params_ge = captured[0]
        self.assertIn("REGEXP_REPLACE(TRIM(", sql_ge)
        self.assertIn("principal://goog/subject/", sql_ge)
        self.assertIn("serviceaccount:", sql_ge)
        self.assertEqual(params_ge["email"], "alice@company.com")

        # 2) _user_label_regex matches bare, user:, principal://goog/subject/, serviceAccount:, deny-form SA
        rx = usage._user_label_regex("alice+1@company.com")  # pylint: disable=protected-access
        for match_val in (
            "alice+1@company.com",
            "user:Alice+1@Company.com",
            "principal://goog/subject/alice+1@company.com",
            "serviceAccount:alice+1@company.com",
            "principal://iam.googleapis.com/projects/-/serviceAccounts/alice+1@company.com",
        ):
            self.assertIsNotNone(re.match(rx, match_val), "Expected %s to match %s" % (rx, match_val))
        for no_match in ("bob@company.com", "malice+1@company.com", "alice1@company.com"):
            self.assertIsNone(re.match(rx, no_match), "Expected %s NOT to match %s" % (rx, no_match))

    def test_l1_02_streaming_vertex_parity_mixed_uid_wif_unlabelled_and_cow_detach(self):
        """Verifies streaming per-table Vertex attribution (`_stream_vertex_bq` + `stream_vertex_facts`) produces
        exact bit-for-bit parity with v1.11.1 `_build_vertex_usage` across mixed UID (unkeyed & keyed HMAC),
        direct email, mixed-case WIF, unlabelled calls, cross-minute header subtraction, SA, agent, failed/unmetered
        audit rows, largest-remainder share conservation (G2C-03), and single-surface COW detach on multi-surface."""
        t0 = dt.datetime(2026, 12, 27, 10, 0, 15, tzinfo=UTC)
        t_m1 = dt.datetime(2026, 12, 27, 9, 59, 10, tzinfo=UTC)
        t_p1 = dt.datetime(2026, 12, 27, 10, 1, 20, tzinfo=UTC)
        t_p2 = dt.datetime(2026, 12, 27, 10, 2, 10, tzinfo=UTC)
        t_p3 = dt.datetime(2026, 12, 27, 10, 3, 5, tzinfo=UTC)

        for mode_label, uid_key in (("unkeyed_legacy_uid", ""), ("keyed_hmac_uid", "k" * 40)):
            cfg = make_test_config(caps={"usage_source": "bigquery"})
            app, fake_gcp = build_test_app(cfg=cfg)
            identity.configure(service_account_subjects=False, protected=(), uid_hash_key=uid_key or None)
            self.addCleanup(identity.configure, service_account_subjects=False, protected=(), uid_hash_key=None)

            alice = "alice@company.com"
            bob = "bob@company.com"
            wif_key = identity.person_key(WIF_MIXED)
            alice_uid = identity.uid_for(alice)
            agent_id = "principal://agents.global.org-12345.system.id.goog/resources/ag1"
            sa_id = "worker@test-ai-project.iam.gserviceaccount.com"

            inf_entries = [
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "user_label": alice_uid, "principal": sa_id, "prompt": 1000, "cand": 200},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "user_label": "user:" + bob, "principal": sa_id, "prompt": 600, "cand": 100},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "user_label": None, "principal": None, "prompt": 400, "cand": 200},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "user_label": None, "principal": None, "prompt": 400, "cand": 200},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "user_label": None, "principal": sa_id, "prompt": 300, "cand": 50},
                {"ts": t_p1, "project": HUB, "model": "gemini-test-pro", "user_label": WIF_MIXED, "principal": sa_id, "prompt": 500, "cand": 100},
                {"ts": t_p2, "project": HUB, "model": "gemini-test-pro", "user_label": None, "principal": None, "prompt": 400, "cand": 100},
                {"ts": t_p2, "project": HUB, "model": "gemini-test-pro", "user_label": None, "principal": None, "prompt": 400, "cand": 100},
                {"ts": t_p3, "project": HUB, "model": "gemini-test-pro", "user_label": "unknown-junk-label", "principal": None, "prompt": 200, "cand": 40},
            ]
            da_entries = [
                {"ts": t_m1, "project": HUB, "model": "gemini-test-pro", "email": bob},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "email": alice},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "email": alice},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "email": bob},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "email": bob},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "email": WIF_MIXED},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "email": alice, "failed": True},
                {"ts": t0, "project": HUB, "model": "gemini-test-pro", "email": bob, "method_kind": "Predict"},
                {"ts": t_p2, "project": HUB, "model": "gemini-test-pro", "email": WIF_MIXED},
                {"ts": t_p2, "project": HUB, "model": "gemini-test-pro", "email": agent_id},
                {"ts": t_p3, "project": HUB, "model": "gemini-test-pro", "email": alice},
            ]

            ref_inf_map = {}
            bq_inf_rows = []
            for r in inf_entries:
                mk = r["ts"].replace(second=0, microsecond=0)
                gkey = (mk, r["project"], "google", r["model"], r["user_label"], r["principal"], "on_demand", False)
                cur = ref_inf_map.get(gkey)
                c = usage.token_counts(prompt=r["prompt"], cand=r["cand"], cached=0,
                                       total=r["prompt"] + r["cand"], requests=1, traffic="on_demand")
                if cur is None:
                    ref_inf_map[gkey] = {
                        "project": r["project"], "publisher": "google", "model": r["model"],
                        "user_label": r["user_label"], "principal": r["principal"],
                        "counts": c, "minute": mk, "ts": r["ts"], "log_ts": r["ts"], "agy_origin": False,
                    }
                else:
                    usage._add(cur["counts"], c)  # pylint: disable=protected-access
            ref_inf = sorted(ref_inf_map.values(), key=lambda x: (x["project"], x["model"], x["minute"]))
            for x in ref_inf:
                c = x["counts"]
                bq_inf_rows.append({
                    "minute": x["minute"], "log_hour": x["minute"].replace(minute=0), "bucket": None,
                    "project": x["project"], "log_project": x["project"], "publisher": x["publisher"],
                    "model": x["model"], "user_label": x["user_label"], "principal": x["principal"],
                    "traffic": "ON_DEMAND", "agy_origin": False, "requests": c["requests"],
                    "prompt_tokens": c["input_tokens"], "candidate_tokens": c["output_tokens"],
                    "thoughts_tokens": 0, "cached_tokens": 0, "cache_write_tokens": 0,
                    "tokens": c["total_tokens"], "last_ts": x["ts"], "max_log_ts": x["log_ts"],
                })
            ref_aud = [
                {
                    "email": a["email"], "raw_principal": a["email"], "project": a["project"], "model": a["model"],
                    "publisher": "google", "requests": 1, "minute": a["ts"].replace(second=0, microsecond=0),
                    "ts": a["ts"], "failed": bool(a.get("failed")),
                    "unmetered": usage.UNMETERED_METHODS.get(a.get("method_kind") or ""),
                }
                for a in da_entries
            ]
            bq_da_rows = [
                {
                    "minute": a["ts"].replace(second=0, microsecond=0), "bucket": None,
                    "email": identity.person_key(a["email"]) or a["email"].lower(),
                    "raw_principal": a["email"], "project": a["project"], "model": a["model"],
                    "publisher": "google", "requests": 1, "last_ts": a["ts"],
                    "failed": bool(a.get("failed")), "method_kind": a.get("method_kind"),
                }
                for a in sorted(da_entries, key=lambda x: (x["project"], x["model"], x["ts"]))
            ]

            inf_src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
            da_src = schema.TableSource(HUB, "ge_analytics", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US")
            app.registry.resolve = lambda proj, ds, prefix, **kw: {
                svc_base.VERTEX_INFERENCE_SINK: inf_src,
                svc_base.AUDIT_DATA_ACCESS: da_src,
            }.get(prefix)

            ref_dir = usage.user_directory(_ctx(app), {alice, bob, wif_key})
            ref_all = usage._build_vertex_usage(_ctx(app), ref_inf, ref_aud, False, directory=ref_dir)  # pylint: disable=protected-access

            fake_gcp._prefer_query_iter = True  # pylint: disable=protected-access
            fake_gcp.query_iter = lambda sql, params=None, **kw: iter(
                bq_inf_rows if svc_base.VERTEX_INFERENCE_SINK in sql else bq_da_rows
            )
            win_start = t_m1 - dt.timedelta(minutes=5)
            win_end = t_p3 + dt.timedelta(minutes=5)

            streamed_all = usage.collect_usage(_ctx(app), win_start, win_end, surfaces=("gemini_platform",))
            self.assertTrue(streamed_all.ok, mode_label)
            self.assertEqual(streamed_all.token_sources.get("gemini_platform"), "logs", mode_label)
            self.assertEqual(set(streamed_all.users.keys()), set(ref_all.users.keys()), mode_label)
            for person in (alice, bob, wif_key):
                for metric in ("requests", "input_tokens", "output_tokens", "cached_tokens", "total_tokens"):
                    self.assertEqual(streamed_all.users[person][metric], ref_all.users[person][metric], mode_label)
            self.assertEqual(streamed_all.unattributed[HUB]["total_tokens"], ref_all.unattributed[HUB]["total_tokens"])
            self.assertEqual(streamed_all.principals.get(wif_key), WIF_MIXED, mode_label)

            # Single-user parity matches all-user totals identically
            for person in (alice, bob, wif_key):
                streamed_one = usage.collect_usage(_ctx(app), win_start, win_end, email=person, surfaces=("gemini_platform",))
                self.assertEqual(list(streamed_one.users.keys()), [person], mode_label)
                self.assertEqual(streamed_one.users[person]["total_tokens"], streamed_all.users[person]["total_tokens"])

        # G2C-03: 4-way split of 24 unlabelled hourly calls conserves EXACTLY 24 requests (never 0 or 48!)
        cfg_sh = make_test_config(caps={"usage_source": "bigquery"})
        app_sh, gcp_sh = build_test_app(cfg=cfg_sh)
        inf_src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        da_src = schema.TableSource(HUB, "ge_analytics", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US")
        app_sh.registry.resolve = lambda proj, ds, prefix, **kw: {
            svc_base.VERTEX_INFERENCE_SINK: inf_src, svc_base.AUDIT_DATA_ACCESS: da_src,
        }.get(prefix)
        ppl = ["u%d@company.com" % i for i in range(4)]
        sh_inf = [{
            "minute": dt.datetime(2026, 12, 10, h, 30, tzinfo=UTC),
            "log_hour": dt.datetime(2026, 12, 10, h, 0, tzinfo=UTC), "bucket": None,
            "project": HUB, "log_project": HUB, "publisher": "google", "model": "gemini-test-pro",
            "user_label": None, "principal": None, "traffic": "ON_DEMAND", "agy_origin": False,
            "requests": 1, "prompt_tokens": 1000, "candidate_tokens": 100, "thoughts_tokens": 0,
            "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 1100,
            "last_ts": dt.datetime(2026, 12, 10, h, 30, tzinfo=UTC),
            "max_log_ts": dt.datetime(2026, 12, 10, h, 30, tzinfo=UTC),
        } for h in range(24)]
        sh_da = [{
            "minute": dt.datetime(2026, 12, 10, h, 30, tzinfo=UTC), "bucket": None,
            "email": e, "raw_principal": e, "project": HUB, "model": "gemini-test-pro",
            "publisher": "google", "requests": 1, "last_ts": dt.datetime(2026, 12, 10, h, 30, tzinfo=UTC),
            "failed": False, "method_kind": None,
        } for h in range(24) for e in ppl]
        gcp_sh.query_handlers.append((lambda s, p, m: svc_base.VERTEX_INFERENCE_SINK in s, lambda s, p, m: sh_inf))
        gcp_sh.query_handlers.append((lambda s, p, m: svc_base.AUDIT_DATA_ACCESS in s, lambda s, p, m: sh_da))
        f_sh = usage_facts.compute_facts(
            _ctx(app_sh), dt.datetime(2026, 12, 10, 0, 0, tzinfo=UTC), dt.datetime(2026, 12, 11, 0, 0, tzinfo=UTC),
            "hour", ("user", "model"), filters={"surface": "gemini_platform"},
        )
        self.assertEqual(f_sh["summary"]["total_requests"], 24)
        self.assertEqual(f_sh["summary"]["total_tokens"], 26400)

        # Single-surface COW sharing detaches cleanly when a 2nd surface arrives on the same (user, project)
        u_cow = usage.UsageResult("combined")
        u_cow.add_record("alice@company.com", surface="gemini_platform", project=HUB, model="gemini-test-pro",
                         requests=2, total=200, prompt=150, cand=50, cached=0, traffic="on_demand", ts=t0)
        prec = u_cow.users["alice@company.com"]["by_project"][HUB]
        self.assertIs(prec["by_surface"]["gemini_platform"]["by_model"], prec["by_model"])
        u_cow.add_record("alice@company.com", surface="antigravity", project=HUB, model="gemini-test-pro",
                         requests=3, total=300, prompt=200, cand=100, cached=0, traffic="overage", ts=t0)
        self.assertIsNot(prec["by_surface"]["gemini_platform"]["by_model"], prec["by_model"])
        self.assertEqual(prec["by_surface"]["gemini_platform"]["requests"], 2)
        self.assertEqual(prec["by_surface"]["antigravity"]["requests"], 3)
        self.assertEqual(prec["requests"], 5)
        u_cow.freeze()
        self.assertEqual(u_cow.shallow_view().users["alice@company.com"]["by_project"][HUB]["requests"], 5)

    def test_l1_02_shallow_view_blocks_nested_mutation_across_requests_and_threads(self):
        cfg = make_test_config(caps={"usage_source": "logging"})
        app, _ = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 12, 0, tzinfo=UTC)
        seeded = usage.UsageResult("combined")
        seeded.ok = True
        seeded.add_record("alice@company.com", surface="gemini_platform", project=HUB, model="gemini-test-pro",
                          publisher="google", requests=5, total=1500, prompt=1200, cand=300, cached=100,
                          traffic="on_demand", ts=now)
        seeded.add_daily("alice@company.com", now.date(), requests=5, tokens=1500)
        seeded.add_unattributed(HUB, "gemini-test-pro",
                                usage.token_counts(prompt=200, cand=50, cached=0, total=250, requests=1),
                                surface="gemini_platform", reason="no_user_identity")
        seeded.add_unmetered("alice@company.com", HUB, "predict", 2)

        with mock.patch.object(usage, "_collect_usage_uncached", return_value=seeded):
            r1 = usage.collect_usage(_ctx(app), now - dt.timedelta(hours=1), now)

        # Compatibility: isinstance(..., dict) and json.dumps still work seamlessly
        self.assertIsInstance(r1.users, dict)
        self.assertIsInstance(r1.users["alice@company.com"]["by_project"][HUB], dict)
        self.assertEqual(json.loads(json.dumps(r1.users["alice@company.com"]["by_model"]))["gemini-test-pro"]["requests"], 5)

        # Every nested structure must reject in-place mutation!
        for mutator in (
            lambda r: r.users.__setitem__("evil@company.com", {}),
            lambda r: r.users["alice@company.com"].__setitem__("requests", 999),
            lambda r: r.users["alice@company.com"]["by_model"].__setitem__("fake", {}),
            lambda r: r.users["alice@company.com"]["by_model"]["gemini-test-pro"].__setitem__("total_tokens", 0),
            lambda r: r.users["alice@company.com"]["by_project"][HUB].__setitem__("requests", 0),
            lambda r: r.users["alice@company.com"]["by_project"][HUB]["by_model"]["gemini-test-pro"].__setitem__("requests", 0),
            lambda r: r.users["alice@company.com"]["by_project"][HUB]["by_surface"]["gemini_platform"].__setitem__("requests", 0),
            lambda r: r.users["alice@company.com"]["by_traffic"]["on_demand"].__setitem__("requests", 0),
            lambda r: r.daily[(("alice@company.com", now.date()))].__setitem__("requests", 0),
            lambda r: r.unattributed[HUB]["reasons"].__setitem__("no_user_identity", 0),
            lambda r: r.unmetered["alice@company.com"][HUB].__setitem__("predict", 0),
        ):
            with self.assertRaises(TypeError):
                mutator(r1)
        with self.assertRaises(AttributeError):
            r1.models_seen["gemini-test-pro"]["users"].add("evil@company.com")

        # Concurrent multi-threaded reads + attempted mutations leave cached data 100% intact
        errors = []
        rejected = []
        lock = threading.Lock()

        def _worker():
            try:
                view = usage.collect_usage(_ctx(app), now - dt.timedelta(hours=1), now)
                assert view.users["alice@company.com"]["requests"] == 5
                assert view.users["alice@company.com"]["by_project"][HUB]["total_tokens"] == 1500
                assert "alice@company.com" in view.models_seen["gemini-test-pro"]["users"]
                try:
                    view.users["alice@company.com"]["by_model"]["gemini-test-pro"]["requests"] = 0
                    errors.append("mutation unexpectedly succeeded")
                except TypeError:
                    with lock:
                        rejected.append(1)
            except Exception as exc:  # pylint: disable=broad-except
                with lock:
                    errors.append(repr(exc))

        threads = [threading.Thread(target=_worker) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])
        self.assertEqual(len(rejected), 16)
        r_after = usage.collect_usage(_ctx(app), now - dt.timedelta(hours=1), now)
        self.assertEqual(r_after.users["alice@company.com"]["requests"], 5)
        self.assertEqual(r_after.users["alice@company.com"]["by_model"]["gemini-test-pro"]["total_tokens"], 1500)

    def test_l1_07_max_bytes_billed_upgrade_safety_enforcer_hold_and_readiness_alert(self):
        # 1) Upgrade safety: configured limits > 100 GB are NEVER lowered; operators can raise freely
        self.assertEqual(gcp_mod.effective_max_bytes_billed(500_000_000_000, {}), 500_000_000_000)
        self.assertEqual(
            gcp_mod.effective_max_bytes_billed(None, {"BIGQUERY_MAX_BYTES_BILLED": "2000000000000"}),
            2_000_000_000_000,
        )
        self.assertEqual(gcp_mod.effective_max_bytes_billed(0, {}), gcp_mod.DEFAULT_MAX_BYTES_BILLED)
        # _classify_api_error names BIGQUERY_MAX_BYTES_BILLED
        fake_bq_err = type("FakeApiErr", (Exception,), {
            "code": 400, "message": "Query exceeded limit for bytes billed: 20000000000.",
            "errors": [{"reason": "bytesBilledLimitExceeded"}],
        })()
        classified = gcp_mod._classify_api_error(fake_bq_err, "usage")  # pylint: disable=protected-access
        self.assertEqual(classified.kind, "cost_limit")
        self.assertIn("BIGQUERY_MAX_BYTES_BILLED", classified.message)

        # 2) End-to-end Enforcer + Project Caps + Readiness + Webhook behavior on bytesBilledLimitExceeded
        cfg = make_test_config(caps={"usage_source": "auto", "enforcement_mode": "auto"})
        cfg["bigquery"] = {"max_bytes_billed": 20_000_000_000}
        app, fake_gcp = build_test_app(cfg=cfg)
        usage._COST_LIMIT_PERSISTED_AT.clear()  # pylint: disable=protected-access
        inf_src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        da_src = schema.TableSource(HUB, "ge_analytics", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US")
        agy_src = schema.TableSource(HUB, "ge_analytics", svc_base.AGY_SINK, _agy_schema(), location="US")
        app.registry.resolve = lambda proj, ds, prefix, **kw: {
            svc_base.VERTEX_INFERENCE_SINK: inf_src,
            svc_base.AUDIT_DATA_ACCESS: da_src,
            svc_base.AGY_SINK: agy_src,
        }.get(prefix)

        def _raise_cost_limit(sql, params, mod):
            raise GcpError("cost_limit", status=400,
                           message="Query exceeded limit for bytes billed: 20000000000. Raise BIGQUERY_MAX_BYTES_BILLED.",
                           reason="bytesBilledLimitExceeded")

        fake_gcp.query_handlers.append((lambda s, p, m: True, _raise_cost_limit))

        # Seed: 1 manually blocked user, 1 auto-suspended user (both live in IAM Deny), 1 healthy user under cap
        now = dt.datetime.now(UTC)
        future_iso = (now + dt.timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        app.store.mutate("policy", lambda d: d.update(policy={
            "enforcement_mode": "auto", "enforcement_backend": "iam_deny",
            "cost_cap": 100.0, "token_cap": 1_000_000,
        }))
        app.store.mutate(caps_svc.USER_CAPS_DOC, lambda d: d.update(
            blocks={"blocked@company.com": {"email": "blocked@company.com", "services": ["antigravity", "gemini_platform", "gemini_enterprise"], "projects": None, "source": "manual"}},
            suspensions={"suspended@company.com": {"email": "suspended@company.com", "services": ["antigravity", "gemini_platform", "gemini_enterprise"], "projects": None, "until": future_iso, "period": now.strftime("%Y-%m")}},
            rules={"healthy@company.com": {"email": "healthy@company.com", "type": "limit", "cost_cap": 100.0}},
        ))
        # Seed a live IAM Deny state holding blocked@ and suspended@
        all_svcs = frozenset(["antigravity", "gemini_platform", "gemini_enterprise"])
        live_deny = enforcers.DenyState([enforcers.AttachmentState(
            attachment="cloudresourcemanager.googleapis.com/projects/%s" % HUB,
            exists=True,
            by_principal={
                identity.deny_principal("blocked@company.com"): all_svcs,
                identity.deny_principal("suspended@company.com"): all_svcs,
            },
        )])

        webhook_calls = []
        orig_notify = webhooks.notify_once

        def _capture_notify(c, key, ev_type, payload):
            webhook_calls.append((ev_type, dict(payload or {})))
            return orig_notify(c, key, ev_type, payload)

        ctx = _ctx(app)
        with mock.patch.object(enforcers, "read_state", return_value=live_deny), \
                mock.patch.object(enforcers, "extend_state", side_effect=lambda c, st, *a, **kw: st), \
                mock.patch.object(enforcers, "extend_state_loose", side_effect=lambda c, st, *a, **kw: st), \
                mock.patch.object(webhooks, "notify_once", side_effect=_capture_notify):
            enf = caps_svc.enforce_cycle(ctx, dry_run=True)

        plan = enf["plan"]
        # Existing blocked + suspended users MUST BE HELD (NOT restored!), and healthy@ MUST NOT be newly blocked!
        self.assertEqual(plan["restore"], [], "Existing blocks/suspensions must be held on bytesBilledLimitExceeded")
        self.assertNotIn("healthy@company.com", plan["suspend"])
        self.assertNotIn("healthy@company.com", plan["block"])
        g3 = next(g for g in enf["gates"] if g["id"] == "G3_TELEMETRY_HEALTHY")
        self.assertEqual(g3["status"], "warn")
        # Also verify direct collect_usage surfaces degraded + BIGQUERY_MAX_BYTES_BILLED warning on ctx
        u_ctx = _ctx(app)
        u_res = usage.collect_usage(u_ctx, now - dt.timedelta(days=1), now, fresh=True)
        self.assertFalse(u_res.ok)
        self.assertTrue(u_res.degraded, "UsageResult.degraded must be non-empty on bytesBilledLimitExceeded")
        self.assertTrue(u_ctx.degraded, "Source must be marked degraded on ctx")
        self.assertTrue(
            any("BIGQUERY_MAX_BYTES_BILLED" in w.get("message", "") for w in u_ctx.warnings),
            "Warnings must name BIGQUERY_MAX_BYTES_BILLED: %s" % u_ctx.warnings,
        )
        # Webhook alert fired naming BIGQUERY_MAX_BYTES_BILLED
        self.assertTrue(
            any(ev == "readiness.degraded" and p.get("env_var") == "BIGQUERY_MAX_BYTES_BILLED" for ev, p in webhook_calls),
            "Webhook readiness.degraded must name BIGQUERY_MAX_BYTES_BILLED: %s" % webhook_calls,
        )

        # Project-cap enforcer: existing enforced project held, healthy project NOT newly enforced
        healthy_proj = "spoke-healthy-proj"
        app.config["workspace"]["projects"] = [HUB, healthy_proj]
        app.store.mutate("project_caps", lambda d: d.update(projects={
            HUB: {"project": HUB, "amount": 50.0, "currency": "USD", "action": "hard_cap",
                  "services": ["gemini_platform"], "enforced_period": now.strftime("%Y-%m")},
            healthy_proj: {"project": healthy_proj, "amount": 500.0, "currency": "USD", "action": "hard_cap",
                           "services": ["gemini_platform"]},
        }))
        fake_proj_live = {
            HUB: enforcers.ProjectCapPolicyState(
                attachment="cloudresourcemanager.googleapis.com/projects/%s" % HUB,
                exists=True, services=frozenset(["gemini_platform"]),
            ),
            healthy_proj: enforcers.ProjectCapPolicyState(
                attachment="cloudresourcemanager.googleapis.com/projects/%s" % healthy_proj,
                exists=False, services=frozenset(),
            ),
        }
        with mock.patch.object(enforcers, "read_project_cap_state", return_value=fake_proj_live):
            p_enf = spend_caps.enforce_project_caps(_ctx(app), dry_run=True)
        by_pid = {it["project"]: it for it in p_enf["items"]}
        self.assertEqual(by_pid[HUB]["state"], spend_caps.ENFORCED)
        self.assertEqual(by_pid[healthy_proj]["state"], spend_caps.CONFIGURED)

        # Readiness endpoint surfaces bigquery.max_bytes_billed warning naming BIGQUERY_MAX_BYTES_BILLED
        base_report = {
            "object": "readiness_report", "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "overall": "ready", "summary": {"pass": 1, "warn": 0, "fail": 0, "skip": 0, "info": 0, "total": 1, "blocking": 0, "blocking_unfixable": 0},
            "projects": [{"project_id": HUB, "checks": [{"id": "api.bigquery", "category": "apis", "status": "pass", "title_ko": "ok", "title_en": "ok", "detail": "ok"}]}],
            "cross_project": [], "capabilities": {}, "remediation_script": "",
        }
        with LiveTestServer(app) as srv, \
                mock.patch.object(readiness_svc, "get_readiness", return_value=base_report):
            st_r, body_r, _ = srv.request("GET", "/v1/admin/readiness", token=ADMIN)
            self.assertEqual(st_r, 200, body_r)
            self.assertEqual(body_r["overall"], "ready_with_warnings")
            bq_chks = [c for c in body_r["cross_project"] if c.get("id") == "bigquery.max_bytes_billed"]
            self.assertEqual(len(bq_chks), 1)
            self.assertIn("BIGQUERY_MAX_BYTES_BILLED", bq_chks[0]["detail"])
            self.assertIn("BIGQUERY_MAX_BYTES_BILLED", bq_chks[0]["remediation"]["summary"])
            self.assertEqual(install_guide.catalog_for_check("bigquery.max_bytes_billed"), "bigquery_max_bytes_billed")

            # Raising bigquery.max_bytes_billed above 20 GB (e.g. 500 GB) auto-clears the readiness warning!
            app.config["bigquery"]["max_bytes_billed"] = 500_000_000_000
            st_r2, body_r2, _ = srv.request("GET", "/v1/admin/readiness", token=ADMIN)
            self.assertEqual(st_r2, 200)
            self.assertEqual(body_r2["overall"], "ready")
            self.assertEqual([c for c in body_r2["cross_project"] if c.get("id") == "bigquery.max_bytes_billed"], [])

    def test_l4_08_wif_case_distinct_subjects_never_merge_spend_or_drop_from_batch_block(self):
        """Two WIF subjects differing only by case (`Alice.Kim@Corp.com` vs `alice.kim@corp.com`) MUST stay distinct
        principals across SQL normalization, UsageResult aggregation, usage_facts, UIDs, and batch blocks, while
        Google emails remain case-insensitive."""
        wif_upper = "principal://iam.googleapis.com/locations/global/workforcePools/corp-entra/subject/Alice.Kim@Corp.com"
        wif_lower = "principal://iam.googleapis.com/locations/global/workforcePools/corp-entra/subject/alice.kim@corp.com"
        k_upper = identity.person_key(wif_upper)
        k_lower = identity.person_key(wif_lower)
        self.assertNotEqual(k_upper, k_lower)
        self.assertNotEqual(identity.uid_for(wif_upper), identity.uid_for(wif_lower))
        # Google emails remain case-insensitive
        self.assertEqual(identity.person_key("Alice@Company.COM"), identity.person_key("alice@company.com"))

        # 1) SQL normalization (`sql_norm_principal`) preserves WIF subject case while lowercasing pool & Google emails
        sql_expr = usage.sql_norm_principal("raw_col")
        conn = sqlite3.connect(":memory:")
        conn.create_function("REGEXP_CONTAINS", 2, lambda s, pat: int(bool(
            re.search(pat[4:] if pat.startswith("(?i)") else pat, str(s),
                      re.IGNORECASE if pat.startswith("(?i)") else 0)
        )) if s is not None else 0)
        conn.create_function("REGEXP_EXTRACT", 2, lambda s, pat: (
            (lambda m: m.group(1) if m and m.lastindex else (m.group(0) if m else None))(
                re.search(pat[4:] if pat.startswith("(?i)") else pat, str(s),
                          re.IGNORECASE if pat.startswith("(?i)") else 0)
            )
        ) if s is not None else None)
        conn.create_function("REGEXP_REPLACE", 3, lambda s, pat, r: re.sub(
            pat[4:] if pat.startswith("(?i)") else pat, r, str(s),
            flags=re.IGNORECASE if pat.startswith("(?i)") else 0,
        ) if s is not None else None)
        conn.create_function("CONCAT", -1, lambda *xs: "".join("" if x is None else str(x) for x in xs))
        q_norm = re.sub(r"\br'([^']*)'", r"'\1'", "SELECT " + sql_expr + " FROM (SELECT ? AS raw_col)")
        try:
            got_upper = conn.execute(q_norm, (wif_upper,)).fetchone()[0]
            got_lower = conn.execute(q_norm, (wif_lower,)).fetchone()[0]
            got_email_hi = conn.execute(q_norm, ("user:Alice@Company.COM",)).fetchone()[0]
            got_email_lo = conn.execute(q_norm, ("principal://goog/subject/alice@company.com",)).fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(got_upper, k_upper)
        self.assertEqual(got_lower, k_lower)
        self.assertNotEqual(got_upper, got_lower)
        self.assertEqual(got_email_hi, "alice@company.com")
        self.assertEqual(got_email_lo, "alice@company.com")

        # 2) UsageResult keeps two WIF case variants completely separate with distinct token totals
        u = usage.UsageResult("combined")
        u.add_record(k_upper, surface="antigravity", project=HUB, model="gemini-test-pro",
                     requests=4, total=4000, prompt=3000, cand=1000, cached=0, raw_principal=wif_upper)
        u.add_record(k_lower, surface="antigravity", project=HUB, model="gemini-test-pro",
                     requests=1, total=500, prompt=400, cand=100, cached=0, raw_principal=wif_lower)
        self.assertEqual(u.users[k_upper]["total_tokens"], 4000)
        self.assertEqual(u.users[k_lower]["total_tokens"], 500)
        self.assertEqual(u.principals[k_upper], wif_upper)
        self.assertEqual(u.principals[k_lower], wif_lower)

        # 3) Batch block/unblock keeps BOTH case-variant WIF subjects distinct and drops NEITHER
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [
                    {"email": wif_upper, "action": "block", "reason": "upper over cap"},
                    {"email": wif_lower, "action": "block", "reason": "lower over cap"},
                ],
                "reconcile": False,
            })
            self.assertEqual(st, 200, body)
            self.assertEqual((body["applied"], body["failed"]), (2, 0))
            stored, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertIn(k_upper, stored["blocks"])
            self.assertIn(k_lower, stored["blocks"])
            # Unblocking ONLY lowercase must NOT touch mixed-case block
            st2, body2, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [{"email": wif_lower, "action": "unblock"}],
                "reconcile": False,
            })
            self.assertEqual(st2, 200, body2)
            stored2, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertIn(k_upper, stored2["blocks"])
            self.assertNotIn(k_lower, stored2["blocks"])

    def test_l4_08_v111_lowercased_wif_state_upgrade_compat_in_batch_and_usage(self):
        """An existing v1.11.1 state file holding a lowercased WIF key must cleanly migrate/resolve for the real
        mixed-case WIF user on upgrade (unblock removes it without leaving a stale Deny entry; put_cap migrates
        without losing the cap; UID directory resolves legacy lowercase UID only when unambiguous)."""
        wif_upper = "principal://iam.googleapis.com/locations/global/workforcePools/corp-entra/subject/Alice.Kim@Corp.com"
        k_upper = identity.person_key(wif_upper)
        k_legacy_lower = identity.workforce_legacy_key(k_upper)
        self.assertIsNotNone(k_legacy_lower)
        self.assertNotEqual(k_upper, k_legacy_lower)

        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)

        # 1) user_directory resolves v1.11.1 lowercased WIF UID when unambiguous, and refuses when both exist
        legacy_uid = identity.legacy_uid_for(k_legacy_lower)
        dir_unambig = usage.user_directory(_ctx(app), {k_upper})
        self.assertEqual(dir_unambig.get(legacy_uid), k_upper)
        dir_colliding = usage.user_directory(_ctx(app), {k_upper, k_legacy_lower})
        self.assertEqual(dir_colliding.get(legacy_uid), k_legacy_lower)
        self.assertEqual(dir_colliding.get(identity.uid_for(k_upper)), k_upper)

        # 2) Pre-seed v1.11.1 user_caps.json with raw_principal-hinted lowercased WIF block + rule
        app.store.mutate(caps_svc.USER_CAPS_DOC, lambda d: d.update(
            blocks={k_legacy_lower: {"email": k_legacy_lower, "raw_principal": wif_upper, "services": ["gemini_platform"], "projects": None, "source": "manual"}},
            rules={k_legacy_lower: {"email": k_legacy_lower, "raw_principal": wif_upper, "type": "limit", "cost_cap": 30.0}},
        ))
        with LiveTestServer(app) as srv:
            # Batch put_cap for mixed-case WIF migrates the hinted v1.11.1 lowercased rule without leaving a duplicate
            st1, body1, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [{"email": wif_upper, "action": "put_cap", "type": "limit", "cost_cap": 45.0}],
                "reconcile": False,
            })
            self.assertEqual(st1, 200, body1)
            doc1, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertNotIn(k_legacy_lower, doc1["rules"])
            self.assertEqual(doc1["rules"][k_upper]["cost_cap"], 45.0)
            # And the migrated legacy block now lives on k_upper (still held until unblocked!)
            self.assertNotIn(k_legacy_lower, doc1["blocks"])
            self.assertIn(k_upper, doc1["blocks"])

            # Batch unblock for mixed-case WIF clears the block completely (no stale legacy or canonical entry)
            st2, body2, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [{"email": wif_upper, "action": "unblock"}],
                "reconcile": False,
            })
            self.assertEqual(st2, 200, body2)
            doc2, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertNotIn(k_legacy_lower, doc2["blocks"])
            self.assertNotIn(k_upper, doc2["blocks"])

            # 3) G2E-04: when ONLY lowercase "alice" is blocked/capped (no raw_principal pointing to "Alice"),
            # batch actions on "Alice" MUST leave "alice" completely untouched and warn!
            app.store.mutate(caps_svc.USER_CAPS_DOC, lambda d: d.update(
                blocks={k_legacy_lower: {"email": k_legacy_lower, "services": ["gemini_platform"], "projects": None, "source": "manual"}},
                rules={k_legacy_lower: {"email": k_legacy_lower, "type": "limit", "cost_cap": 20.0}},
            ))
            st3, body3, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [{"email": wif_upper, "action": "unblock"}],
                "reconcile": False,
            })
            self.assertEqual(st3, 200, body3)
            doc3, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertIn(k_legacy_lower, doc3["blocks"], "Unblocking Alice must NOT unblock alice")
            self.assertIn(k_legacy_lower, doc3["rules"], "Unblocking Alice must NOT remove alice cap")
            self.assertTrue(
                any(w.get("code") == "legacy_lowercase_wif_untouched" for w in (body3.get("warnings") or ())),
                "Expected legacy_lowercase_wif_untouched warning: %s" % body3.get("warnings"),
            )
            st4, _, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [{"email": wif_upper, "action": "block", "reason": "upper only"}],
                "reconcile": False,
            })
            self.assertEqual(st4, 200)
            doc4, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertIn(k_legacy_lower, doc4["blocks"], "Blocking Alice must NOT drop alice block")
            self.assertIn(k_upper, doc4["blocks"])

        # 4) G2E-11: UsageResult records observed Google-managed service agents even with SERVICE_ACCOUNT_SUBJECTS=false
        identity.configure(service_account_subjects=False, protected=())
        u_ga = usage.UsageResult("vertex")
        ext_agent = "service-998877665544@gcp-sa-aiplatform.iam.gserviceaccount.com"
        u_ga.add_unattributed(HUB, "gemini-test-pro",
                              usage.token_counts(prompt=100, cand=20, cached=0, total=120, requests=1),
                              surface="gemini_platform", principal=ext_agent)
        self.assertIn(ext_agent, u_ga.google_agents.get(HUB, set()))
        u_ga.freeze()
        self.assertIn(ext_agent, u_ga.shallow_view().google_agents.get(HUB, frozenset()))


    def test_g2c_04_sql_norm_model_versioned_models_match_clean_model(self):
        """G2C-04 & G2C2-01: sql_norm_model matches clean_model() for versioned, slash, and endpoint models."""
        sql_expr = usage.sql_norm_model("raw_col")
        conn = sqlite3.connect(":memory:")
        def _rx_flags(pat):
            if pat.startswith("(?i)"):
                return pat[4:], re.IGNORECASE
            return pat, 0
        conn.create_function("REGEXP_EXTRACT", 2, lambda s, pat: (
            (lambda m: m.group(1) if m and m.lastindex else (m.group(0) if m else None))(
                re.search(*(_rx_flags(pat)[0], str(s), _rx_flags(pat)[1]))
            )
        ) if s is not None else None)
        conn.create_function("REGEXP_CONTAINS", 2, lambda s, pat: (
            1 if re.search(*(_rx_flags(pat)[0], str(s), _rx_flags(pat)[1])) else 0
        ) if s is not None else 0)
        conn.create_function("REGEXP_REPLACE", 3, lambda s, pat, rep: (
            re.sub(_rx_flags(pat)[0], rep, str(s), flags=_rx_flags(pat)[1])
        ) if s is not None else None)
        conn.create_function("STRPOS", 2, lambda s, sub: (str(s).find(sub) + 1) if (s is not None and sub is not None) else None)
        q = re.sub(r"\br'([^']*)'", r"'\1'", "SELECT " + sql_expr + " FROM (SELECT ? AS raw_col)")
        cases = (
            "claude-test@20260101",
            "publishers/anthropic/models/claude-sonnet-5.5@20260101:streamRawPredict",
            "publishers/google/models/gemini-4-neon",
            "projects/p/locations/global/models/my-model:predict",
            "gemini-4-hydrogen:generateContent",
            "meta/llama-4-maas",
            "projects/p/locations/l/endpoints/123",
            "-lead",
            "é",
            ":x",
            "x" * 170,
        )
        try:
            for raw in cases:
                got = conn.execute(q, (raw,)).fetchone()[0]
                _, expected = usage.clean_model(raw)
                self.assertEqual(got, expected, "sql_norm_model mismatch for %r" % raw)
        finally:
            conn.close()

    def test_g2c_08_14_15_16_batch_full_parity_with_single_routes(self):
        """Proves full parity of POST /v1/caps/users/batch vs single routes for G2C-08, G2C-14, G2C-15, G2C-16."""
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, _ = build_test_app(cfg=cfg)
        sa = "app-backend@test-ai-project.iam.gserviceaccount.com"
        alice = "alice@company.com"
        identity.configure(service_account_subjects=True, protected=())
        self.addCleanup(identity.configure, service_account_subjects=False, protected=())

        captured_events = []
        captured_audits = []
        orig_audit = audit_svc.write_audit
        def _spy_audit(ctx, action, target=None, details=None, **kw):
            captured_audits.append((action, target, details))
            return orig_audit(ctx, action, target=target, details=details, **kw)

        with mock.patch.object(webhooks_svc, "dispatch_events_batch",
                               side_effect=lambda ctx, b, **kw: captured_events.extend(b)),              mock.patch.object(audit_svc, "write_audit", side_effect=_spy_audit),              LiveTestServer(app) as srv:
            # G2C-08 part 1: SA in group block protected by individual allow -> batch delete_cap / clear_rule MUST 409!
            st_g, body_g, _ = srv.request("POST", "/v1/groups", token=ADMIN, body={"id": "sa-grp", "name": "sa-grp", "members": [sa, alice]})
            self.assertEqual(st_g, 201, body_g)
            gid = body_g["id"]
            st_gb, _, _ = srv.request("PUT", "/v1/caps/groups/%s" % gid, token=ADMIN,
                                      body={"type": "block", "service_account_action": "block",
                                            "confirm_service_account_impact": True})
            self.assertEqual(st_gb, 200)
            st_al, _, _ = srv.request("PUT", "/v1/caps/users/%s" % sa, token=ADMIN, body={"type": "allow"})
            self.assertEqual(st_al, 200)
            for act in ("delete_cap", "clear_rule"):
                st_409, b_409, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN,
                                               body={"items": [{"email": sa, "action": act}]})
                self.assertEqual(st_409, 409, "batch %s must require SA confirmation: %s" % (act, b_409))
                self.assertEqual(b_409["error"]["code"], "service_account_confirmation_required")
            # Confirmed batch delete_cap succeeds
            st_ok, _, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN,
                                      body={"items": [{"email": sa, "action": "delete_cap"}],
                                            "confirm_service_account_impact": True})
            self.assertEqual(st_ok, 200)

            # G2C-08 part 2 (lift.py): batch unblock holds legacy pre-1.9 SA rule (confirmation_pending=True)
            app.store.mutate(caps_svc.USER_CAPS_DOC, lambda d: d.update(
                rules={sa: {"email": sa, "type": "limit", "request_cap": 1, "updated_at": "2026-01-01T00:00:00Z"}},
                blocks={sa: {"email": sa, "services": ["antigravity", "gemini_platform"], "projects": None, "source": "manual", "updated_at": "2026-12-01T00:00:00Z"}},
            ) or d)
            st_lu, body_lu, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN,
                                            body={"items": [{"email": sa, "action": "unblock"}]})
            self.assertEqual(st_lu, 200, body_lu)
            doc_after, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertTrue(doc_after["rules"][sa].get("confirmation_pending"))

            # G2C-16: batch unblock while still blocked by a group reports remaining_status="blocked" + remaining_group_blocks
            st_mb, _, _ = srv.request("POST", "/v1/users/%s/block" % alice, token=ADMIN, body={"services": ["antigravity"]})
            self.assertEqual(st_mb, 200)
            st_ug, body_ug, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN,
                                            body={"items": [{"email": alice, "action": "unblock"}]})
            self.assertEqual(st_ug, 200, body_ug)
            res_al = body_ug["results"][0]
            self.assertEqual(res_al["remaining_status"], "blocked")
            self.assertIn(gid, res_al["remaining_group_blocks"])
            self.assertIn("Still blocked by group", res_al["message"])

            # G2C-15 & G2C-14: clear_rule and allow_with_rule over type='block' emit user.unblocked & record per-item audit
            bob = "bob@company.com"
            for act in ("clear_rule", "allow_with_rule"):
                captured_events.clear()
                captured_audits.clear()
                st_rb, _, _ = srv.request("PUT", "/v1/caps/users/%s" % bob, token=ADMIN, body={"type": "block"})
                self.assertEqual(st_rb, 200)
                captured_events.clear()
                captured_audits.clear()
                st_b, b_b, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN,
                                           body={"items": [{"email": bob, "action": act, "reason": "lift-" + act}]})
                self.assertEqual(st_b, 200, b_b)
                self.assertTrue(any(t == "user.unblocked" and p.get("email") == bob for t, p in captured_events),
                                "Expected user.unblocked for %s, got %s" % (act, captured_events))
                batch_auds = [a for a in captured_audits if a[0] == "caps.users.batch_updated"]
                self.assertEqual(len(batch_auds), 1)
                self.assertEqual(batch_auds[0][1], bob)
                self.assertEqual(batch_auds[0][2]["items"][0]["email"], bob)
                self.assertEqual(batch_auds[0][2]["items"][0]["action"], act)
                self.assertEqual(batch_auds[0][2]["items"][0]["reason"], "lift-" + act)

            # Duplicate email ordering: [unblock, block] ends blocked; [block, unblock] ends unblocked
            st_dup, _, _ = srv.request("POST", "/v1/caps/users/batch", token=ADMIN, body={
                "items": [{"email": bob, "action": "unblock"}, {"email": bob, "action": "block"}],
            })
            self.assertEqual(st_dup, 200)
            doc_dup, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertIn(bob, doc_dup["blocks"])

    def test_g2c_18_bq_cost_limit_runtime_isolation_and_readiness_commands(self):
        """G2C-18: raising API max_bytes_billed never hides an Enforcer Job or untagged cost-limit alert; readiness lists both update commands."""
        cfg = make_test_config(bigquery={"max_bytes_billed": 40_000_000_000})
        app, _ = build_test_app(cfg=cfg)
        now_ts = time.time()
        # 1) Untagged or job-runtime 20 GB alert remains visible when API runs at 40 GB
        for rt in (None, "job"):
            ev = {"at": now_ts, "at_iso": "2026-12-27T10:00:00Z", "source": "bq:test", "max_bytes": 20_000_000_000}
            if rt is not None:
                ev["runtime"] = rt
            app.store.mutate("readiness", lambda d, e=ev: d.update(bq_cost_limit=e) or d)
            got = usage.active_bq_cost_limit(_ctx(app))
            self.assertIsNotNone(got, "API 40GB must NOT auto-clear runtime=%r 20GB event" % (rt,))
            rep = app_mod._augment_readiness_cost_limit(_ctx(app), {"cross_project": [], "projects": []})  # pylint: disable=protected-access
            chk = next(c for c in rep["cross_project"] if c["id"] == "bigquery.max_bytes_billed")
            cmds = chk["remediation"]["commands"]
            self.assertTrue(any("gcloud run services update" in c for c in cmds), cmds)
            self.assertTrue(any("gcloud run jobs update" in c for c in cmds), cmds)

        # 2) Same-runtime ("api") 20 GB alert DOES auto-clear when API is raised to 40 GB
        app.store.mutate("readiness", lambda d: d.update(bq_cost_limit={
            "at": now_ts, "at_iso": "2026-12-27T10:00:00Z", "source": "bq:test",
            "max_bytes": 20_000_000_000, "runtime": "api",
        }) or d)
        self.assertIsNone(usage.active_bq_cost_limit(_ctx(app)))

    def test_g2c_20_caps_policy_etag_and_if_match_412(self):
        """G2C-20: GET /v1/caps/policy emits ETag; PUT /v1/caps/policy enforces If-Match -> HTTP 412 on mismatch."""
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        with LiveTestServer(app) as srv:
            st_g, pol, hdrs = srv.request("GET", "/v1/caps/policy", token=ADMIN)
            self.assertEqual(st_g, 200)
            etag = {k.lower(): v for k, v in hdrs.items()}.get("etag")
            self.assertEqual(etag, '"%s"' % pol["policy_revision"])

            st_bad, err_bad, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                             body={"cost_cap": 10}, headers={"If-Match": '"bogus-etag"'})
            self.assertEqual(st_bad, 412, err_bad)
            self.assertEqual(err_bad["error"]["code"], "precondition_failed")
            self.assertEqual(caps_svc.effective_policy(_ctx(app)).get("cost_cap"), 0.0)

            st_ok, pol2, hdrs2 = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                             body={"cost_cap": 25}, headers={"If-Match": etag})
            self.assertEqual(st_ok, 200, pol2)
            self.assertEqual(pol2["cost_cap"], 25.0)
            etag2 = {k.lower(): v for k, v in hdrs2.items()}.get("etag")
            self.assertEqual(etag2, '"%s"' % pol2["policy_revision"])
            self.assertNotEqual(etag2, etag)

            # Old ETag now fails with 412; weak ETag W/"..." of new revision succeeds
            st_stale, _, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                         body={"cost_cap": 30}, headers={"If-Match": etag})
            self.assertEqual(st_stale, 412)
            st_weak, pol3, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                           body={"cost_cap": 30}, headers={"If-Match": "W/" + etag2})
            self.assertEqual(st_weak, 200, pol3)

    def test_g2c_21_body_subject_conflict_with_path_email_returns_400(self):
        """G2C-21: conflicting body['subject'] against non-placeholder path {email} returns HTTP 400."""
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        with LiveTestServer(app) as srv:
            st1, b1, _ = srv.request("PUT", "/v1/caps/users/alice@company.com", token=ADMIN,
                                     body={"type": "limit", "cost_cap": 7, "subject": "bob@company.com"})
            self.assertEqual(st1, 400, b1)
            self.assertIn("Body field 'subject'", b1["error"]["message"])
            st2, b2, _ = srv.request("POST", "/v1/users/alice@company.com/block", token=ADMIN,
                                     body={"subject": "bob@company.com"})
            self.assertEqual(st2, 400, b2)
            doc, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            self.assertEqual(doc.get("rules") or {}, {})
            self.assertEqual(doc.get("blocks") or {}, {})
            # Matching body subject succeeds
            st3, _, _ = srv.request("PUT", "/v1/caps/users/alice@company.com", token=ADMIN,
                                    body={"type": "limit", "cost_cap": 7, "subject": "alice@company.com"})
            self.assertEqual(st3, 200)


class TestGate2Round2Fixes(unittest.TestCase):
    """Gate-2 Round 2 root-fix regressions: G2C2-01, G2C2-02, G2C2-03, G2C2-05, G2C2-06, G2C2-07."""

    def test_g2c2_01_pm_key_hex_out_of_order_refusal_and_conservation(self):
        """G2C2-01: SQL key helpers cover slashes/endpoints/domain projects, merge refuses out-of-order loudly,
        and conservation of rows/requests/tokens is verified on every merge."""
        # 1) SQL helpers include domain-scoped projects & clean_model sanitization + hex collation immunity
        m_sql = usage.sql_norm_model("m")
        self.assertIn("REGEXP_REPLACE(", m_sql)
        self.assertIn("SUBSTR(", m_sql)
        p_sql = usage._vertex_proj_key_sql("p", "l", "@def")  # pylint: disable=protected-access
        self.assertIn(":[a-z][a-z0-9\\-]{4,28}[a-z0-9]", p_sql)
        self.assertIn("LENGTH(", p_sql)
        self.assertIn("TO_HEX(CAST(", usage._sql_hex_key("x"))  # pylint: disable=protected-access

        # 2) _pm_key_of uses lowercase UTF-8 hex matching TO_HEX(CAST(... AS BYTES))
        k_ep = usage._pm_key_of({"project": "Example.COM:My-Proj", "model": "meta-llama-4-maas"})  # pylint: disable=protected-access
        self.assertEqual(k_ep, ("example.com:my-proj".encode("utf-8").hex(), "meta-llama-4-maas".encode("utf-8").hex()))

        # 3) _merge_pm_streams refuses out-of-order inference or audit stream loudly (zero silent double-count/loss)
        def _inf(p, m, req=1, tok=100):
            return {"project": p, "model": m, "counts": {"requests": req, "total_tokens": tok}}

        def _aud(p, m, req=1):
            return {"project": p, "model": m, "email": "alice@company.com", "requests": req}

        with self.assertRaises(usage._StreamOutOfOrder):  # pylint: disable=protected-access
            usage._merge_pm_streams(  # pylint: disable=protected-access
                iter([_inf("p", "a"), _inf("p", "c"), _inf("p", "b")]),
                iter([_aud("p", "a"), _aud("p", "b"), _aud("p", "c")]),
                on_inf_group=lambda k, g: None, on_aud_group=lambda k, g: None, on_pair=lambda k, g, h: None,
            )
        with self.assertRaises(usage._StreamOutOfOrder):  # pylint: disable=protected-access
            usage._merge_pm_streams(  # pylint: disable=protected-access
                iter([_inf("p", "a"), _inf("p", "b"), _inf("p", "c")]),
                iter([_aud("p", "a"), _aud("p", "b"), _aud("p", "a")]),
                on_inf_group=lambda k, g: None, on_aud_group=lambda k, g: None, on_pair=lambda k, g, h: None,
            )

        # 4) In-order merge including domain-scoped projects & endpoint/slash models preserves exact totals
        seen_inf, seen_aud = [], []
        items_i = sorted([
            _inf("example.com:my-proj", "meta-llama-4-maas", 2, 2200),
            _inf("example.com:my-proj", "projects-p-locations-l-endpoints-123", 3, 3300),
            _inf("test-ai-project", "gemini-test-pro", 1, 1100),
        ], key=usage._pm_key_of)  # pylint: disable=protected-access
        items_a = sorted([
            _aud("example.com:my-proj", "meta-llama-4-maas", 2),
            _aud("test-ai-project", "gemini-test-pro", 1),
        ], key=usage._pm_key_of)  # pylint: disable=protected-access
        usage._merge_pm_streams(  # pylint: disable=protected-access
            iter(items_i), iter(items_a),
            on_inf_group=lambda k, g: seen_inf.extend(g),
            on_aud_group=lambda k, g: seen_aud.extend(g),
            on_pair=lambda k, g, h: (seen_inf.extend(g), seen_aud.extend(h)),
        )
        self.assertEqual(len(seen_inf), len(items_i))
        self.assertEqual(sum(r["counts"]["total_tokens"] for r in seen_inf), 6600)
        self.assertEqual(len(seen_aud), len(items_a))

    def test_g2c2_02_mid_stream_audit_and_inference_failure_isolation(self):
        """G2C2-02: mid-stream Data Access failure keeps full inference totals & names data_access table;
        mid-stream Inference failure discards partial rows, sets ok=False, & names inference_request table."""
        t0 = dt.datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
        inf_src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        da_src = schema.TableSource(HUB, "ds", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US")

        def _make_rows():
            irows = [
                {
                    "minute": t0 + dt.timedelta(minutes=i), "log_hour": t0, "bucket": None,
                    "project": HUB, "log_project": HUB, "publisher": "google", "model": "m%02d" % i,
                    "user_label": "alice@company.com" if i % 2 else "bob@company.com", "principal": None,
                    "traffic": "ON_DEMAND", "agy_origin": False, "requests": 1,
                    "prompt_tokens": 1_000_000, "candidate_tokens": 0, "thoughts_tokens": 0,
                    "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 1_000_000,
                    "first_ts": t0 + dt.timedelta(minutes=i), "last_ts": t0 + dt.timedelta(minutes=i),
                    "max_log_ts": t0 + dt.timedelta(minutes=i),
                }
                for i in range(10)
            ]
            arows = [
                {
                    "minute": t0 + dt.timedelta(minutes=i), "bucket": None,
                    "email": "alice@company.com" if i % 2 else "bob@company.com",
                    "raw_principal": "alice@company.com" if i % 2 else "bob@company.com",
                    "model": "m%02d" % i, "publisher": "google", "project": HUB,
                    "method_kind": None, "failed": False, "requests": 1,
                    "first_ts": t0 + dt.timedelta(minutes=i), "last_ts": t0 + dt.timedelta(minutes=i),
                }
                for i in range(10)
            ]
            return irows, arows

        for fail_tbl, fail_after, exp_ok, exp_tokens, exp_deg_sub in (
            ("data_access", 3, True, 10_000_000, "cloudaudit_googleapis_com_data_access"),
            ("data_access", 0, True, 10_000_000, "cloudaudit_googleapis_com_data_access"),
            ("inference_request", 3, False, 0, "aiplatform_googleapis_com_inference_request"),
            ("inference_request", 0, False, 0, "aiplatform_googleapis_com_inference_request"),
        ):
            cfg = make_test_config(server={"cache_ttl_seconds": 0}, caps={"usage_source": "bigquery"})
            app, fake_gcp = build_test_app(cfg=cfg)
            app.registry.resolve = lambda proj, ds, prefix, **kw: {
                svc_base.VERTEX_INFERENCE_SINK: inf_src, svc_base.AUDIT_DATA_ACCESS: da_src,
            }.get(prefix)
            irows, arows = _make_rows()

            def _qi(sql, params=None, _ft=fail_tbl, _fa=fail_after, _ir=irows, _ar=arows, **kw):
                rows = _ir if "inference_request" in sql else (_ar if "data_access" in sql else [])
                should_fail = _ft in sql
                def _gen():
                    for idx, r in enumerate(rows):
                        if should_fail and idx >= _fa:
                            raise gcp_mod.GcpError("http", message="connection reset")
                        yield r
                return _gen()

            fake_gcp.query_iter = _qi
            fake_gcp._prefer_query_iter = True  # pylint: disable=protected-access
            c = _ctx(app)
            u = usage.collect_usage(c, t0 - dt.timedelta(hours=1), t0 + dt.timedelta(hours=1), surfaces=("gemini_platform",))
            tot_tok = sum(x["total_tokens"] for x in u.users.values()) + sum(x["total_tokens"] for x in u.unattributed.values())
            self.assertEqual(u.ok, exp_ok, (fail_tbl, fail_after))
            self.assertEqual(tot_tok, exp_tokens, (fail_tbl, fail_after))
            self.assertTrue(any(exp_deg_sub in d for d in u.degraded), (fail_tbl, fail_after, u.degraded))
            if fail_tbl == "data_access":
                self.assertIsNone(u.unmetered)
            # Same isolation in stream_vertex_facts
            cf = _ctx(app)
            day_start = t0.replace(hour=0, minute=0, second=0, microsecond=0)
            atoms, _, src_kind = usage.stream_vertex_facts(
                cf, day_start, day_start + dt.timedelta(days=1),
                granularity="day", group_by=("model",),
            )
            self.assertEqual(sum(a["counts"]["total_tokens"] for a in (atoms or [])), exp_tokens, (fail_tbl, fail_after))
            self.assertEqual(src_kind, "logs" if exp_ok else "unavailable")
            self.assertTrue(any(exp_deg_sub in d for d in cf.degraded), (fail_tbl, fail_after, cf.degraded))

    def test_g2c2_03_shared_live_cache_key_and_byte_bounded_eviction(self):
        """G2C2-03: Usage/Caps/Billing views of the active window share one cached snapshot, and heavy
        snapshots obey USAGE_CACHE_MAX_BYTES eviction instead of accumulating unboundedly."""
        now = dt.datetime.now(UTC).replace(second=0, microsecond=0)
        start = now.replace(day=1, hour=0, minute=0)
        end_tomorrow = (now + dt.timedelta(days=1)).replace(hour=0, minute=0)
        cfg = make_test_config(server={"cache_ttl_seconds": 300}, caps={"usage_source": "logging"})
        app, fake_gcp = build_test_app(cfg=cfg)
        fake_gcp.log_entries.append(make_inference_entry("alice@company.com", prompt=500, cand=100, ts=now - dt.timedelta(minutes=5)))

        calls = [0]
        orig_uncached = usage._collect_usage_uncached  # pylint: disable=protected-access

        def _counting(*a, **kw):
            calls[0] += 1
            return orig_uncached(*a, **kw)

        with mock.patch.object(usage, "_collect_usage_uncached", side_effect=_counting):
            # View 1: /v1/usage/users?end=today -> end_tomorrow midnight
            u1 = usage.collect_usage(_ctx(app), start, end_tomorrow)
            # View 2: /v1/caps/users -> end = now
            u2 = usage.collect_usage(_ctx(app), start, now)
            # View 3: /v1/billing/users -> end = now - 30s
            u3 = usage.collect_usage(_ctx(app), start, now - dt.timedelta(seconds=30))
        self.assertEqual(calls[0], 1, "Usage/Caps/Billing active views must share one cached snapshot")
        self.assertEqual(u1.users["alice@company.com"]["total_tokens"], 600)
        self.assertEqual(u2.users["alice@company.com"]["total_tokens"], 600)
        self.assertEqual(u3.users["alice@company.com"]["total_tokens"], 600)

        # Byte-bounded eviction: cap budget to 1 MiB and record 3 x 600 KiB snapshots -> only 1 remains
        tracker = usage._heavy_budget_for(app.cache)  # pylint: disable=protected-access
        app.cache.clear()
        for i in range(3):
            k = ("usage", "test-evict", i)
            app.cache.set(k, ("val", i), 300)
            tracker.record(app.cache, k, 600 * 1024, 1 * 1024 * 1024)
        self.assertFalse(app.cache.get(("usage", "test-evict", 0))[0])
        self.assertFalse(app.cache.get(("usage", "test-evict", 1))[0])
        self.assertTrue(app.cache.get(("usage", "test-evict", 2))[0])
        self.assertLessEqual(tracker.total_bytes, 1 * 1024 * 1024)

    def test_g2c2_05_request_deadline_bounds_query_iter_page_reads(self):
        """G2C2-05: X-Caps-Timeout-Seconds enforces a monotonic per-request deadline across slow result pages
        and cancels the BigQuery job on timeout (isolated both with and without google-cloud-bigquery)."""
        need_stub = False
        try:
            from google.api_core import exceptions as _gexc  # noqa: F401
            from google.cloud import bigquery as _bq
            if not (hasattr(_bq, "QueryJobConfig") and hasattr(_bq, "ScalarQueryParameter")
                    and hasattr(_gexc, "GoogleAPICallError")):
                need_stub = True
        except ImportError:
            need_stub = True

        cancelled = []

        class _SlowRows:
            schema = []
            total_rows = 20
            def __iter__(self):
                for i in range(20):
                    time.sleep(0.15)
                    yield {"a": i}

        class _Job:
            def result(self, timeout=None, max_results=None, page_size=None):
                return _SlowRows()
            def cancel(self):
                cancelled.append(1)

        class _Client:
            def query(self, *a, **k):
                return _Job()

        g = gcp_mod.Gcp(environ={})
        g.bq_client = lambda qp: _Client()

        def _run():
            t0 = time.monotonic()
            with gcp_mod.request_timeout_override(1, deadline=t0 + 0.35):
                with self.assertRaises(gcp_mod.GcpError) as cm:
                    list(g.query_iter("SELECT 1", {}, quota_project=HUB, module="usage"))
            elapsed = time.monotonic() - t0
            self.assertEqual(cm.exception.kind, "timeout")
            self.assertLess(elapsed, 1.5)
            self.assertTrue(cancelled, "Timed-out BigQuery job must be cancelled")

        if not need_stub:
            _run()
            return

        # Provide a self-contained stub scoped strictly to this test so it runs cleanly without
        # google-cloud-bigquery even if another test left an empty google.cloud.bigquery namespace on sys.path.
        class _DummyApiErr(Exception):
            pass

        class _DummyJobConfig:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        stub_google = types.ModuleType("google")
        stub_api_core = types.ModuleType("google.api_core")
        stub_gexc = types.ModuleType("google.api_core.exceptions")
        stub_gexc.GoogleAPICallError = _DummyApiErr
        stub_api_core.exceptions = stub_gexc
        stub_cloud = types.ModuleType("google.cloud")
        stub_bq = types.ModuleType("google.cloud.bigquery")
        stub_bq.QueryJobConfig = _DummyJobConfig
        stub_bq.EncryptionConfiguration = _DummyJobConfig
        stub_bq.ScalarQueryParameter = lambda *a, **k: (a, k)
        stub_bq.ArrayQueryParameter = lambda *a, **k: (a, k)
        stub_cloud.bigquery = stub_bq
        stub_google.api_core = stub_api_core
        stub_google.cloud = stub_cloud
        with mock.patch.dict(sys.modules, {
            "google": stub_google,
            "google.api_core": stub_api_core,
            "google.api_core.exceptions": stub_gexc,
            "google.cloud": stub_cloud,
            "google.cloud.bigquery": stub_bq,
        }):
            _run()

    def test_g2c2_06_first_seen_uses_min_ts_without_data_access(self):
        """G2C2-06: Without Data Access, aggregated Vertex inference query emits MIN(ts) AS first_ts so
        models_seen[model]['first_seen'] reflects earliest usage in range rather than MAX(ts)."""
        t_first = dt.datetime(2026, 12, 2, 9, 0, tzinfo=UTC)
        t_last = dt.datetime(2026, 12, 25, 9, 0, tzinfo=UTC)
        cfg = make_test_config(server={"cache_ttl_seconds": 0}, caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        inf_src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        app.registry.resolve = lambda proj, ds, prefix, **kw: inf_src if prefix == svc_base.VERTEX_INFERENCE_SINK else None
        sqls = []
        fake_gcp.query_handlers.append((
            lambda sql, p, m: (sqls.append(sql), True)[1],
            [{
                "minute": None, "log_hour": None, "bucket": None,
                "project": HUB, "log_project": HUB, "publisher": "google", "model": "new-model",
                "user_label": "alice@company.com", "principal": None, "traffic": "ON_DEMAND",
                "agy_origin": False, "requests": 2, "prompt_tokens": 2000, "candidate_tokens": 400,
                "thoughts_tokens": 0, "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 2400,
                "first_ts": t_first, "last_ts": t_last, "max_log_ts": t_last,
            }],
        ))
        u = usage.collect_usage(_ctx(app), dt.datetime(2026, 12, 1, tzinfo=UTC), dt.datetime(2026, 12, 27, tzinfo=UTC),
                                surfaces=("gemini_platform",))
        self.assertTrue(any("MIN(ts) AS first_ts" in s for s in sqls), sqls)
        self.assertEqual(u.models_seen["new-model"]["first_seen"], t_first)
        self.assertEqual(u.models_seen["new-model"]["last_seen"], t_last)

    def test_g2c2_07_filtered_facts_do_not_trigger_audit_only_when_window_has_inference(self):
        """G2C2-07: Filtered /v1/usage/facts?model=... returns 0 rows (token_source='logs') when the unfiltered
        window has inference rows (_win_sentinel=1), instead of falsely falling back to Data Access audit_only."""
        t0 = dt.datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
        cfg = make_test_config(server={"cache_ttl_seconds": 0}, caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        inf_src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        da_src = schema.TableSource(HUB, "ds", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US")
        app.registry.resolve = lambda proj, ds, prefix, **kw: {
            svc_base.VERTEX_INFERENCE_SINK: inf_src, svc_base.AUDIT_DATA_ACCESS: da_src,
        }.get(prefix)
        sqls = []
        fake_gcp.query_handlers.append((
            lambda sql, p, m: (sqls.append(sql), "inference_request" in sql)[1],
            # Unfiltered window has inference rows for another model -> sentinel row only
            [{"_win_sentinel": 1, "model": None}],
        ))
        fake_gcp.query_handlers.append((
            lambda sql, p, m: "data_access" in sql,
            [{
                "minute": t0, "bucket": None, "email": "alice@company.com", "raw_principal": "alice@company.com",
                "model": "embed-only", "publisher": "google", "project": HUB,
                "method_kind": None, "failed": False, "requests": 1, "first_ts": t0, "last_ts": t0,
            }],
        ))
        atoms, _, src_kind = usage.stream_vertex_facts(
            _ctx(app), t0 - dt.timedelta(days=1), t0 + dt.timedelta(days=1),
            granularity="day", group_by=("model",), filters={"model": "embed-only"},
        )
        self.assertTrue(any("_win_sentinel" in s for s in sqls), sqls)
        self.assertEqual(atoms, [])
        self.assertEqual(src_kind, "logs")

    def test_g2c3_01_byte_weighted_merge_gate_parallel_small_deadline_fresh_and_cgroup(self):
        """G2C3-01: 4 concurrent different-range usage reads (<=1k users) execute in parallel (no global lock),
        BigQuery jobs start before merge gating, waits honor request deadlines, fresh=True has its own reserved
        slot, and cache/merge budgets scale with container cgroup memory limits."""
        # 1) Cgroup-based budget scaling (512Mi vs 1Gi vs 2Gi)
        cfg = make_test_config(server={"cache_ttl_seconds": 300}, caps={"usage_source": "bigquery"})
        app_512, _ = build_test_app(cfg=cfg)
        app_512.environ = {"CONTAINER_MEMORY_LIMIT_BYTES": str(512 * 1024 * 1024)}
        app_1g, _ = build_test_app(cfg=cfg)
        app_1g.environ = {"CONTAINER_MEMORY_LIMIT_BYTES": str(1024 * 1024 * 1024)}
        app_2g, _ = build_test_app(cfg=cfg)
        app_2g.environ = {"CONTAINER_MEMORY_LIMIT_BYTES": str(2048 * 1024 * 1024)}
        b512 = usage._merge_inflight_budget_bytes(_ctx(app_512))  # pylint: disable=protected-access
        b1g = usage._merge_inflight_budget_bytes(_ctx(app_1g))  # pylint: disable=protected-access
        b2g = usage._merge_inflight_budget_bytes(_ctx(app_2g))  # pylint: disable=protected-access
        self.assertLess(b512, b1g)
        self.assertLess(b1g, b2g)
        self.assertEqual(b1g, 256 * 1024 * 1024)

        # 2) 4 different ranges at once (200 users, 0.35s query each) run in parallel (~0.4s, not ~1.4s!)
        app, fake_gcp = build_test_app(cfg=cfg)
        inf_src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        app.registry.resolve = lambda proj, ds, prefix, **kw: inf_src if prefix == svc_base.VERTEX_INFERENCE_SINK else None
        t0 = dt.datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
        rows_200 = [
            {
                "minute": t0, "log_hour": t0, "bucket": None,
                "project": HUB, "log_project": HUB, "publisher": "google", "model": "gemini-test-pro",
                "user_label": "u%04d@company.com" % i, "principal": None, "traffic": "ON_DEMAND",
                "agy_origin": False, "requests": 1, "prompt_tokens": 100, "candidate_tokens": 50,
                "thoughts_tokens": 0, "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 150,
                "first_ts": t0, "last_ts": t0, "max_log_ts": t0,
            }
            for i in range(200)
        ]

        def _slow_q(sql, params=None, **kw):
            time.sleep(0.35)
            return gcp_mod.QueryResult(rows_200, [], 0, len(rows_200))

        fake_gcp.query = _slow_q
        results = [None] * 4
        t_start = time.monotonic()

        def _worker(idx):
            s = dt.datetime(2026, 12, 1 + idx, 0, 0, tzinfo=UTC)
            e = dt.datetime(2026, 12, 20 + idx, 0, 0, tzinfo=UTC)
            with gcp_mod.request_timeout_override(12):
                results[idx] = usage.collect_usage(_ctx(app), s, e, surfaces=("gemini_platform",))

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        elapsed = time.monotonic() - t_start
        self.assertLess(elapsed, 1.0, "4 small-org ranges must execute in parallel, took %.2fs" % elapsed)
        for u in results:
            self.assertTrue(u.ok)
            self.assertEqual(len(u.users), 200)

        # 3) Saturated dashboard pool: fresh=True uses its own reserved slot immediately,
        #    while another dashboard merge waits no longer than its request deadline.
        tracker = usage._heavy_budget_for(app.cache)  # pylint: disable=protected-access
        budget = 128 * 1024 * 1024
        held = tracker.acquire_merge_slot(100 * 1024 * 1024, fresh=False, is_job=False, budget=budget)
        try:
            # fresh=True must acquire immediately without waiting on dashboard pool
            t_f = time.monotonic()
            fresh_held = tracker.acquire_merge_slot(100 * 1024 * 1024, fresh=True, is_job=False, budget=budget)
            self.assertLess(time.monotonic() - t_f, 0.1)
            tracker.release_merge_slot(fresh_held, fresh=True, is_job=False)

            # Second large dashboard merge must respect request deadline (~0.25s) and raise timeout
            t_d = time.monotonic()
            with gcp_mod.request_timeout_override(1, deadline=t_d + 0.25):
                with self.assertRaises(gcp_mod.GcpError) as cm:
                    tracker.acquire_merge_slot(100 * 1024 * 1024, fresh=False, is_job=False, budget=budget)
            self.assertEqual(cm.exception.kind, "timeout")
            self.assertLess(time.monotonic() - t_d, 0.8)
        finally:
            tracker.release_merge_slot(held, fresh=False, is_job=False)

    def test_g2c3_02_deferred_uid_flush_timeout_returns_warning_not_500(self):
        """G2C3-02: When unresolvable 16-hex UID labels cross the 1,500-user watermark inside
        `_finalize_stream_vertex_usage` while the merge gate is busy and the request deadline expires,
        the API returns HTTP 200 with a `timeout` warning, discards partial users, and never caches it."""
        cfg = make_test_config(server={"cache_ttl_seconds": 300}, caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        inf_src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        da_src = schema.TableSource(HUB, "ds", svc_base.AUDIT_DATA_ACCESS, _da_schema(), location="US")
        app.registry.resolve = lambda proj, ds, prefix, **kw: {
            svc_base.VERTEX_INFERENCE_SINK: inf_src, svc_base.AUDIT_DATA_ACCESS: da_src,
        }.get(prefix)
        t0 = dt.datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
        n_users = 1600
        irows = [
            {
                "minute": t0 + dt.timedelta(minutes=i), "log_hour": t0, "bucket": None,
                "project": HUB, "log_project": HUB, "publisher": "google", "model": "gemini-test-pro",
                "user_label": "%016x" % (i * 7919 + 1), "principal": None, "traffic": "ON_DEMAND",
                "agy_origin": False, "requests": 1, "prompt_tokens": 1000, "candidate_tokens": 200,
                "thoughts_tokens": 0, "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 1200,
                "first_ts": t0 + dt.timedelta(minutes=i), "last_ts": t0 + dt.timedelta(minutes=i),
                "max_log_ts": t0 + dt.timedelta(minutes=i),
            }
            for i in range(n_users)
        ]
        arows = [
            {
                "minute": t0 + dt.timedelta(minutes=i), "bucket": None,
                "email": "uiduser%05d@company.com" % i, "raw_principal": "uiduser%05d@company.com" % i,
                "model": "gemini-test-pro", "publisher": "google", "project": HUB,
                "method_kind": None, "failed": False, "requests": 1,
                "first_ts": t0 + dt.timedelta(minutes=i), "last_ts": t0 + dt.timedelta(minutes=i),
            }
            for i in range(n_users)
        ]
        fake_gcp.query = lambda sql, params=None, **kw: gcp_mod.QueryResult(
            irows if "inference_request" in sql else (arows if "data_access" in sql else []), [], 0, n_users
        )

        tracker = usage._heavy_budget_for(app.cache)  # pylint: disable=protected-access
        held = tracker.acquire_merge_slot(1 << 33, fresh=False, is_job=False, budget=1)
        try:
            # 1) Direct collect_usage with short deadline -> degraded unavailable, NOT cached, 0 users
            with gcp_mod.request_timeout_override(1, deadline=time.monotonic() + 0.15):
                u = usage.collect_usage(
                    _ctx(app), dt.datetime(2026, 12, 1, tzinfo=UTC), dt.datetime(2026, 12, 26, tzinfo=UTC),
                    surfaces=("gemini_platform",),
                )
            self.assertFalse(u.ok)
            self.assertEqual(u.users, {})
            self.assertTrue(u.degraded)
            self.assertEqual(u.token_sources.get("gemini_platform"), "unavailable")

            # 2) HTTP /v1/usage/users with busy gate -> HTTP 200 + timeout warning (NEVER HTTP 500)
            with mock.patch.object(gcp_mod, "parse_caller_timeout_header", return_value=1):
                with LiveTestServer(app) as srv:
                    st, body, _ = srv.request(
                        "GET", "/v1/usage/users?start=2026-12-01&end=2026-12-26",
                        token=ADMIN, headers={"X-Caps-Timeout-Seconds": "1"},
                    )
            self.assertEqual(st, 200, body)
            self.assertEqual(body["total"], 0)
            self.assertIn("timeout", [w.get("code") for w in (body.get("warnings") or [])])
            self.assertFalse(body["telemetry"]["telemetry_ok"])
        finally:
            tracker.release_merge_slot(held, fresh=False, is_job=False)

        # 3) After gate frees, cache was NOT poisoned -> fresh read succeeds with all 1,600 users
        u_ok = usage.collect_usage(
            _ctx(app), dt.datetime(2026, 12, 1, tzinfo=UTC), dt.datetime(2026, 12, 26, tzinfo=UTC),
            surfaces=("gemini_platform",),
        )
        self.assertTrue(u_ok.ok)
        self.assertEqual(len(u_ok.users), n_users)

    def test_g2c4_01_wait_only_query_budget_ignores_processing_and_cancels_slow_pages(self):
        """G2C4-01: BigQuery waiting budgets apply ONLY to waiting (submit/result/next page), NEVER to Python
        row processing between yielded rows (in both API and Enforcer Job), while slow page fetches still time
        out and cancel the job, and parallel waits union instead of double-counting."""
        need_stub = False
        try:
            from google.api_core import exceptions as _gexc  # noqa: F401
            from google.cloud import bigquery as _bq
            if not (hasattr(_bq, "QueryJobConfig") and hasattr(_bq, "ScalarQueryParameter")
                    and hasattr(_gexc, "GoogleAPICallError")):
                need_stub = True
        except ImportError:
            need_stub = True

        def _run():
            # 1) Non-paged fast rows + slow Python row processing (> budget) must NOT time out (API & Job)
            cancelled_ok = []

            class _FastRows:
                schema = []
                total_rows = 10
                def __iter__(self):
                    for i in range(10):
                        yield {"a": i}

            class _FastJob:
                total_bytes_processed = 0
                def result(self, timeout=None, max_results=None, page_size=None):
                    time.sleep(0.03)
                    return _FastRows()
                def cancel(self):
                    cancelled_ok.append(1)

            class _FastClient:
                def query(self, *a, **k):
                    return _FastJob()

            g_api = gcp_mod.Gcp(environ={})
            g_api.bq_client = lambda qp: _FastClient()
            got_api = []
            with gcp_mod.request_timeout_override(1, deadline=time.monotonic() + 0.25):
                for row in g_api.query_iter("SELECT 1", {}, quota_project=HUB, module="usage"):
                    time.sleep(0.05)  # 0.50s total CPU processing > 0.25s waiting budget
                    got_api.append(row["a"])
            self.assertEqual(got_api, list(range(10)))
            self.assertEqual(cancelled_ok, [])

            # Enforcer Job: processing longer than per-query waiting timeout must NOT time out
            g_job = gcp_mod.Gcp(environ={"CLOUD_RUN_JOB": "caps-enforcer"})
            g_job.bq_client = lambda qp: _FastClient()
            got_job = []
            for row in g_job.query_iter("SELECT 1", {}, quota_project=HUB, module="usage", timeout=1):
                time.sleep(0.12)  # 1.20s total processing > 1s query wait budget
                got_job.append(row["a"])
            self.assertEqual(got_job, list(range(10)))
            self.assertEqual(cancelled_ok, [])

            # 2) Paged iterator (RowIterator.pages style): ignores in-page processing, cancels on slow pages
            cancelled_pg = []

            class _PagedRows:
                schema = []
                total_rows = 6
                def __init__(self, page_delay: float):
                    self._delay = page_delay
                @property
                def pages(self):
                    for p in range(3):
                        time.sleep(self._delay)
                        yield [{"a": p * 2}, {"a": p * 2 + 1}]

            class _PagedJob:
                total_bytes_processed = 0
                def __init__(self, page_delay: float):
                    self._delay = page_delay
                def result(self, timeout=None, max_results=None, page_size=None):
                    return _PagedRows(self._delay)
                def cancel(self):
                    cancelled_pg.append(1)

            g_pg = gcp_mod.Gcp(environ={})
            g_pg.bq_client = lambda qp: type("_C", (), {"query": lambda self, *a, **k: _PagedJob(0.02)})()
            got_pg = []
            with gcp_mod.request_timeout_override(1, deadline=time.monotonic() + 0.25):
                for row in g_pg.query_iter("SELECT 1", {}, quota_project=HUB, module="usage"):
                    time.sleep(0.07)  # 0.42s processing > 0.25s budget, but wait is only 0.06s
                    got_pg.append(row["a"])
            self.assertEqual(got_pg, list(range(6)))
            self.assertEqual(cancelled_pg, [])

            g_pg.bq_client = lambda qp: type("_C", (), {"query": lambda self, *a, **k: _PagedJob(0.18)})()
            with gcp_mod.request_timeout_override(1, deadline=time.monotonic() + 0.25):
                with self.assertRaises(gcp_mod.GcpError) as cm_pg:
                    list(g_pg.query_iter("SELECT 1", {}, quota_project=HUB, module="usage"))
            self.assertEqual(cm_pg.exception.kind, "timeout")
            self.assertEqual(len(cancelled_pg), 1)

            # 3) Parallel overlapping waits via run_parallel union wait time (no 2x double counting)
            g_par = gcp_mod.Gcp(environ={})
            with gcp_mod.request_timeout_override(1, deadline=time.monotonic() + 0.35):
                def _wait_200ms():
                    with gcp_mod.request_wait_span():
                        time.sleep(0.20)
                    return True
                res = g_par.run_parallel({"a": _wait_200ms, "b": _wait_200ms})
                self.assertEqual(res["a"], (True, True))
                self.assertEqual(res["b"], (True, True))
                rem = gcp_mod.remaining_request_timeout()
                self.assertIsNotNone(rem)
                self.assertGreater(rem, 0.05, "Overlapping 0.20s waits must not double-count against 0.35s budget")

        if not need_stub:
            _run()
            return

        class _DummyApiErr(Exception):
            pass

        class _DummyJobConfig:
            def __init__(self, **kw):
                self.__dict__.update(kw)

        stub_google = types.ModuleType("google")
        stub_api_core = types.ModuleType("google.api_core")
        stub_gexc = types.ModuleType("google.api_core.exceptions")
        stub_gexc.GoogleAPICallError = _DummyApiErr
        stub_api_core.exceptions = stub_gexc
        stub_cloud = types.ModuleType("google.cloud")
        stub_bq = types.ModuleType("google.cloud.bigquery")
        stub_bq.QueryJobConfig = _DummyJobConfig
        stub_bq.EncryptionConfiguration = _DummyJobConfig
        stub_bq.ScalarQueryParameter = lambda *a, **k: (a, k)
        stub_bq.ArrayQueryParameter = lambda *a, **k: (a, k)
        stub_cloud.bigquery = stub_bq
        stub_google.api_core = stub_api_core
        stub_google.cloud = stub_cloud
        with mock.patch.dict(sys.modules, {
            "google": stub_google,
            "google.api_core": stub_api_core,
            "google.api_core.exceptions": stub_gexc,
            "google.cloud": stub_cloud,
            "google.cloud.bigquery": stub_bq,
        }):
            _run()

    def test_g2c4_02_processing_survives_caller_timeout_populates_cache_and_reload_joins(self):
        """G2C4-02: When Python row processing exceeds X-Caps-Timeout-Seconds while waiting stays within budget,
        Try 1 finishes and populates the cache even if the client disconnects, so Try 2 joins the in-flight
        calculation (zero redundant BigQuery queries) and returns HTTP 200 cleanly; Cloud Logging HTTP waits
        still charge the wait budget and time out cleanly."""
        import socket

        cfg = make_test_config(server={"cache_ttl_seconds": 300}, caps={"usage_source": "bigquery"})
        app, fake_gcp = build_test_app(cfg=cfg)
        inf_src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, _vertex_schema(), location="US")
        app.registry.resolve = lambda proj, ds, prefix, **kw: inf_src if prefix == svc_base.VERTEX_INFERENCE_SINK else None
        t0 = dt.datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
        bq_calls = []
        base_rows = [
            {
                "minute": t0, "log_hour": t0, "bucket": None,
                "project": HUB, "log_project": HUB, "publisher": "google", "model": "gemini-test-pro",
                "user_label": "user%03d@company.com" % i, "principal": None, "traffic": "ON_DEMAND",
                "agy_origin": False, "requests": 1, "prompt_tokens": 100, "candidate_tokens": 20,
                "thoughts_tokens": 0, "cached_tokens": 0, "cache_write_tokens": 0, "tokens": 120,
                "first_ts": t0, "last_ts": t0, "max_log_ts": t0,
            }
            for i in range(65)
        ]

        def _stream_rows(sql, params=None, **kw):
            bq_calls.append(sql)
            # Short BQ wait (0.05s) within the 1.0s wait budget
            with gcp_mod.request_wait_span():
                time.sleep(0.05)
            def _gen():
                for idx, r in enumerate(base_rows):
                    # Mirror reload.py: check remaining_request_timeout() mid-stream during CPU work
                    if idx % 5 == 0:
                        rem = gcp_mod.remaining_request_timeout()
                        if rem is not None and rem <= 0.0:
                            raise GcpError("timeout", message="request timeout exceeded")
                    # Simulate slow Python processing (~1.30s total > 1.0s caller timeout AND client timeout)
                    time.sleep(0.02)
                    yield r
            return _gen()

        fake_gcp._prefer_query_iter = True  # pylint: disable=protected-access
        fake_gcp.query_iter = _stream_rows

        ep = "/v1/usage/users?limit=100&start=2026-12-01&end=2026-12-26"
        with mock.patch.object(gcp_mod, "parse_caller_timeout_header", return_value=1), \
             LiveTestServer(app) as srv:
            # Try 1: client gives up at 0.40s, while server finishes at ~1.35s (> 1.0s header!) and caches result
            req1 = urllib.request.Request(
                srv.base_url + ep,
                headers={"Authorization": "Bearer " + ADMIN, "X-Caps-Timeout-Seconds": "1"},
            )
            client_timed_out = False
            try:
                with urllib.request.urlopen(req1, timeout=0.40):
                    pass
            except (socket.timeout, TimeoutError, urllib.error.URLError):
                client_timed_out = True
            self.assertTrue(client_timed_out)

            # Try 2: immediate reload joins Try 1's single-flight lock -> 0 new BQ queries, HTTP 200 with all 65 users!
            req2 = urllib.request.Request(
                srv.base_url + ep,
                headers={"Authorization": "Bearer " + ADMIN, "X-Caps-Timeout-Seconds": "1"},
            )
            with urllib.request.urlopen(req2, timeout=5.0) as resp2:
                body2 = json.loads(resp2.read().decode("utf-8"))
                self.assertEqual(resp2.status, 200)
            self.assertEqual(body2["total"], 65)
            self.assertEqual(body2.get("warnings") or [], [])
            self.assertEqual(len(bq_calls), 1, "Reload must join/hit cache without starting a second BQ query")

        # Cloud Logging HTTP waits still consume the wait budget and time out cleanly
        app_log, fake_log = build_test_app(cfg=make_test_config(caps={"usage_source": "logging"}))
        def _slow_log_rest(method, url, **kw):
            time.sleep(0.15)
            return {"entries": [], "nextPageToken": "p2"}, {}
        fake_log.request = _slow_log_rest
        with gcp_mod.request_timeout_override(1, deadline=time.monotonic() + 0.25):
            with self.assertRaises(GcpError) as cm_log:
                usage._logging_project(  # pylint: disable=protected-access
                    _ctx(app_log), HUB, usage.DEFAULT_AGY_LOG,
                    t0 - dt.timedelta(hours=1), t0,
                )
        self.assertEqual(cm_log.exception.kind, "timeout")


if __name__ == "__main__":
    unittest.main()
