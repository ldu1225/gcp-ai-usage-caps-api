"""Regression tests for v1.10.1 money, pricing, usage, facts, events, chargeback, and WTU hardening."""

from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import json
import unittest
from unittest import mock

from tests.unit.support import (
    build_test_app,
    make_audit_entry,
    make_inference_entry,
    make_test_config,
    make_vertex_entry,
)
from usage_caps_api import auth, identity, schema, timeutil
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import (
    base as svc_base,
    caps as caps_svc,
    chargeback,
    model_registry,
    pricing as pricing_svc,
    pricing_sync,
    spend_caps,
    usage as usage_svc,
    usage_events,
    usage_facts,
    user_model_rules,
    wtu,
)
from usage_caps_api.store import DocStore, MemoryBackend

UTC = dt.timezone.utc
HUB = "test-hub-project"
SPOKE = "test-spoke-project"
ALICE = "alice@example.com"
BOB = "bob@example.com"
WIF_MIXED = "principal://iam.googleapis.com/locations/global/workforcePools/pool-a/subject/Alice.Smith"
WIF_LOW = identity.person_key(WIF_MIXED)


def _caller(scopes=("internal:pubsub", "admin")) -> auth.Caller:
    return auth.Caller("test-caller", "Test Caller", "oidc", frozenset(scopes), "test")


def _ctx(app, *, params=None, body=None, scopes=("internal:pubsub", "admin"), rng=None) -> svc_base.Ctx:
    return svc_base.Ctx(app, app.config, _caller(scopes), params=params, body=body, rng=rng)


def _push(entry: dict) -> dict:
    raw = json.dumps(entry).encode("utf-8")
    return {"message": {"data": base64.b64encode(raw).decode("ascii")}}


def _schema_with(fields: list[dict], *, ingestion_partitioned: bool = False) -> schema.TableSchema:
    return schema.TableSchema.from_dicts(fields, ingestion_partitioned=ingestion_partitioned)


class TestSharedRpmTpmWindow(unittest.TestCase):
    """CC-P0-5 (DEF-B-30): Multi-instance RPM/TPM tracking backed by DocStore only when rules exist."""

    def setUp(self):
        usage_events.reset()

    def test_zero_docstore_writes_when_no_rpm_tpm_rules(self):
        cfg = make_test_config(workspace={"project_id": HUB}, caps={"cost_cap": 1000.0})
        app, _ = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        # Add an allow_list rule and a daily limit rule (NO rpm/tpm) and an expired rpm rule
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {"mode": "allow_list", "models": ["*"], "limits": [{"model": "*", "daily_requests": 100}]},
            "rules": {
                BOB: {"mode": "unrestricted", "limits": [{"model": "*", "rpm": 2}]},
                ALICE: {"mode": "inherit", "limits": [{"model": "*", "rpm": 2}],
                        "until": "2026-12-23T11:59:00Z"},
            },
        }))
        writes: list[str] = []
        orig_mutate = app.store.mutate

        def spy_mutate(name, fn, attempts=8):
            writes.append(name)
            return orig_mutate(name, fn, attempts=attempts)

        app.store.mutate = spy_mutate
        with mock.patch.object(caps_svc, "utcnow", return_value=now):
            for i in range(5):
                e = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro",
                                         prompt=10, cand=10, ts=now + dt.timedelta(seconds=i), insert_id="ev-%d" % i)
                res = usage_events.handle_usage_event(_ctx(app, body=_push(e)))
                self.assertEqual(res["action"], "under_cap")
        self.assertNotIn(usage_events.RPM_WINDOW_DOC, writes)

    def test_multi_instance_rpm_triggers_across_reset_trackers_and_dedups_redelivery(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"cost_cap": 10000.0, "enforcement_mode": "manual"},
            models={"violation_action": "notify"},
        )
        app, _ = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {"mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                        "limits": [{"model": "gemini-test-pro", "rpm": 10}], "on_violation": "notify"},
        }))
        # Simulate 4 instances: reset local tracker between every event while sharing app.store.
        with mock.patch.object(caps_svc, "utcnow", return_value=now), \
             mock.patch.object(user_model_rules, "utcnow", return_value=now):
            for i in range(9):
                usage_events.reset()
                e = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro",
                                         prompt=10, cand=10, ts=now + dt.timedelta(seconds=i), insert_id="req-%d" % i)
                usage_events.handle_usage_event(_ctx(app, body=_push(e)))
            # Redeliver req-0 on a fresh instance -> still 9 unique requests (< rpm=10), no violation yet.
            usage_events.reset()
            dup = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro",
                                       prompt=10, cand=10, ts=now, insert_id="req-0")
            usage_events.handle_usage_event(_ctx(app, body=_push(dup)))
            doc_before, _ = app.store.load(user_model_rules.RULES_DOC)
            self.assertEqual(len(doc_before.get("violations") or []), 0)

            # 10th unique request on another fresh instance -> triggers RPM violation (10 >= 10)!
            usage_events.reset()
            e10 = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro",
                                       prompt=10, cand=10, ts=now + dt.timedelta(seconds=9), insert_id="req-9")
            usage_events.handle_usage_event(_ctx(app, body=_push(e10)))
            doc_after, _ = app.store.load(user_model_rules.RULES_DOC)
            viols = doc_after.get("violations") or []
            self.assertEqual(len(viols), 1)
            self.assertEqual(viols[0]["type"], "limit_exceeded")
            self.assertEqual(viols[0]["metric"], "rpm")
            self.assertEqual(viols[0]["observed"], 10)

    def test_multi_instance_tpm_and_pruning_and_bucket_overflow(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, _ = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        t0 = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)

        def _mk(i: int, ts: dt.datetime, tok: int = 100) -> dict:
            return {"person": ALICE, "key": "k-%d" % i, "ts": ts, "model": "gemini-test-pro",
                    "publisher": "google", "surface": "antigravity", "project": HUB,
                    "total_tokens": tok, "insert_id": "k-%d" % i, "log_project": HUB, "log_id": "log"}

        # Old entry (>120s ago) is pruned when a newer entry is written.
        usage_events._record_shared_rpm_tpm(ctx, _mk(0, t0), t0)  # pylint: disable=protected-access
        t_later = t0 + dt.timedelta(seconds=125)
        recent = usage_events._record_shared_rpm_tpm(ctx, _mk(1, t_later, tok=250), t_later)  # pylint: disable=protected-access
        self.assertEqual([it["key"] for it in recent], ["k-1"])
        doc, _ = app.store.load(usage_events.TRACKER.rpm_doc_name)
        self.assertNotIn("k-0", (doc.get("u") or {}).get(ALICE, {}))

        # Overflow rolls oldest entries into compact epoch-second buckets while preserving exact counts.
        with mock.patch.object(usage_events, "RPM_WINDOW_MAX_PER_USER", 3):
            for i in range(2, 7):
                recent = usage_events._record_shared_rpm_tpm(ctx, _mk(i, t_later + dt.timedelta(seconds=1), tok=50), t_later + dt.timedelta(seconds=2))  # pylint: disable=protected-access
        total_req = sum(int(it.get("requests") or 1) for it in recent)
        total_tok = sum(int(it.get("total_tokens") or 0) for it in recent)
        self.assertEqual(total_req, 6)
        self.assertEqual(total_tok, 250 + 5 * 50)
        doc2, _ = app.store.load(usage_events.TRACKER.rpm_doc_name)
        self.assertLessEqual(len(doc2["u"][ALICE]), 3)
        self.assertTrue(doc2.get("b", {}).get(ALICE))

    def test_cross_instance_confirm_items_and_concurrent_cas(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {"mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                        "limits": [{"model": "gemini-test-pro", "rpm": 2}], "on_violation": "block_service"},
        }))
        e1 = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro", ts=now, insert_id="iid-1")
        e2 = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro", ts=now + dt.timedelta(seconds=2), insert_id="iid-2")
        fake_gcp.log_entries.extend([e1, e2])

        # Instance 1 (untrusted Pub/Sub caller without users:write) receives e1
        with mock.patch.object(caps_svc, "utcnow", return_value=now), \
             mock.patch.object(user_model_rules, "utcnow", return_value=now):
            r1 = usage_events.handle_usage_event(_ctx(app, body=_push(e1), scopes=(auth.INTERNAL_SCOPE,)))
            self.assertEqual(r1["action"], "under_cap")
            # Instance 2 (fresh local tracker) receives e2 and confirms BOTH iid-1 and iid-2 from Cloud Logging!
            usage_events.reset()
            r2 = usage_events.handle_usage_event(_ctx(app, body=_push(e2), scopes=(auth.INTERNAL_SCOPE,)))
            self.assertEqual(r2["action"], "model_violation_blocked")

        # Concurrent writes preserve all unique keys via CAS retries.
        store2 = DocStore(MemoryBackend())
        app2, _ = build_test_app(cfg=cfg)
        app2.store = store2
        ctx2 = _ctx(app2)

        def write_one(idx: int):
            it = {"person": BOB, "key": "c-%d" % idx, "ts": now, "model": "gemini-test-pro",
                  "publisher": "google", "surface": "antigravity", "project": HUB, "total_tokens": 10}
            return usage_events._record_shared_rpm_tpm(ctx2, it, now)  # pylint: disable=protected-access

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(write_one, range(12)))
        doc, _ = store2.load(usage_events.TRACKER.rpm_doc_name)
        self.assertEqual(len(doc["u"][BOB]), 12)


class TestResolvePricingFxScaling(unittest.TestCase):
    """CC-P1-1 (DEF-B-08): FX-convert static model_overrides and manual defaults when currency != cfg_currency."""

    def test_scales_overrides_and_defaults_on_currency_mismatch(self):
        cfg = make_test_config(pricing={
            "currency": "USD",
            "source": "auto",
            "input_price_per_million": 2.0,
            "output_price_per_million": 8.0,
            "model_overrides": [
                {"model": "gemini-2.5-pro", "input": 3.0, "output": 15.0, "cached": 0.75, "image_output": 30.0},
                {"model": "gemini-2.5-flash", "input": 0.5, "output": 2.0},
            ],
        })
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-23T00:00:00Z",
            "models": {"gemini-2.5-pro": {"input": 1.25, "output": 10.0}},
            "fx": {"base": "USD", "rates": {
                "KRW": {"rate": 1400.0, "source": "test", "as_of": "2026-12-23T00:00:00Z"},
                "EUR": {"rate": 0.9, "source": "test", "as_of": "2026-12-23T00:00:00Z"},
            }},
        }))
        ctx = _ctx(app)
        pr = pricing_svc.resolve_pricing(ctx, {
            "currency": "KRW",
            "model_prices": [{"model": "gemini-2.5-flash", "input": 100.0, "output": 200.0}],
        })
        self.assertEqual(pr.currency, "KRW")
        # Static USD override scaled by 1400
        self.assertEqual(pr.price("gemini-2.5-pro"), (4200.0, 21000.0, True))
        self.assertEqual(pr.cached_price("gemini-2.5-pro", 4200.0), (1050.0, True))
        self.assertEqual(pr.modality_rate("gemini-2.5-pro", "image_output"), 42000.0)
        # Runtime policy.model_prices stays unscaled in KRW and wins over static override
        self.assertEqual(pr.price("gemini-2.5-flash"), (100.0, 200.0, True))
        # Manual mode fallback defaults also scaled (EUR -> 0.9x)
        pr_man = pricing_svc.resolve_pricing(ctx, {"currency": "EUR", "pricing_source": "manual"})
        self.assertAlmostEqual(pr_man.input_per_million, 1.8)
        self.assertAlmostEqual(pr_man.output_per_million, 7.2)

    def test_cross_currency_and_missing_fx_drops_with_warning(self):
        cfg = make_test_config(pricing={
            "currency": "EUR",
            "source": "manual",
            "input_price_per_million": 9.0,
            "output_price_per_million": 18.0,
            "model_overrides": [{"model": "m-a", "input": 9.0, "output": 27.0}],
        })
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-23T00:00:00Z",
            "models": {},
            "fx": {"base": "USD", "rates": {
                "EUR": {"rate": 0.9, "source": "test"},
                "KRW": {"rate": 1440.0, "source": "test"},
            }},
        }))
        ctx = _ctx(app)
        pr_krw = pricing_svc.resolve_pricing(ctx, {"currency": "KRW"})
        self.assertAlmostEqual(pr_krw.price("m-a")[0], 9.0 * (1440.0 / 0.9))
        self.assertAlmostEqual(pr_krw.input_per_million, 9.0 * (1440.0 / 0.9))

        # Missing JPY FX -> drops static overrides and zeroes fallback defaults with warning
        ctx_jpy = _ctx(app)
        pr_jpy = pricing_svc.resolve_pricing(ctx_jpy, {"currency": "JPY"})
        self.assertEqual(pr_jpy.price("m-a"), (0.0, 0.0, False))
        self.assertEqual(pr_jpy.input_per_million, 0.0)
        self.assertTrue(any(w["code"] == "fx_rate_unavailable" for w in ctx_jpy.warnings))

        # No overrides / 0 defaults with missing FX -> no spurious warning
        cfg_empty = make_test_config(pricing={"currency": "USD", "source": "manual", "model_overrides": [],
                                              "input_price_per_million": 0.0, "output_price_per_million": 0.0})
        app_e, _ = build_test_app(cfg=cfg_empty)
        ctx_e = _ctx(app_e)
        pricing_svc.resolve_pricing(ctx_e, {"currency": "JPY"})
        self.assertEqual(ctx_e.warnings, [])


class TestPartitionTimeSql(unittest.TestCase):
    """CC-P1-2: _PARTITIONTIME includes -1d cushion and OR _PARTITIONTIME IS NULL."""

    def test_ingestion_partitioned_predicate(self):
        s = _schema_with([{"name": "timestamp", "type": "TIMESTAMP"}], ingestion_partitioned=True)
        src = schema.TableSource(HUB, "ds", "tbl", s)
        cte = src.cte("s")
        self.assertIn(
            "((_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@start_ts, DAY), INTERVAL 1 DAY) "
            "AND _PARTITIONTIME < TIMESTAMP_ADD(@end_ts, INTERVAL 3 DAY)) OR _PARTITIONTIME IS NULL)",
            cte,
        )
        cte_w = src.cte("s", start="w_start", end="w_end")
        self.assertIn(
            "((_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@w_start, DAY), INTERVAL 1 DAY) "
            "AND _PARTITIONTIME < TIMESTAMP_ADD(@w_end, INTERVAL 3 DAY)) OR _PARTITIONTIME IS NULL)",
            cte_w,
        )
        self.assertIn("t.`timestamp` >= @w_start", cte_w)
        self.assertIn("t.`timestamp` < @w_end", cte_w)


class TestUsageEventsMonthlyProjectCap(unittest.TestCase):
    """CC-P1-4: Monthly project hard cap fetches p_start..now and missing cap surfaces."""

    def setUp(self):
        usage_events.reset()

    def test_weekly_period_fetches_monthly_window_and_triggers_hard_cap(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"period": "weekly", "cost_cap": 10000.0, "enforcement_mode": "auto",
                  "enforcement_backend": "iam_deny", "metered_surfaces": ["antigravity"]},
            pricing={"source": "manual", "model_overrides": [{"model": "gemini-test-pro", "input": 1000.0, "output": 1000.0}]},
        )
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update({
            "projects": {HUB: {"amount": 100.0, "currency": "USD", "action": "hard_cap",
                               "services": ["antigravity"]}},
        }))
        now = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        # Monthly usage already has $95 earlier in the month (95,000 tokens at $1000/1M)
        monthly = usage_svc.UsageResult("bigquery")
        monthly.ok = True
        monthly.add_record(BOB, surface="antigravity", project=HUB, model="gemini-test-pro",
                           requests=1, total=95_000, prompt=95_000, cand=0, cached=0,
                           ts=dt.datetime(2026, 12, 2, 10, 0, tzinfo=UTC))
        # Push event adds $6 (6,000 tokens) -> $101 >= $100
        ev = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro", prompt=6_000, cand=0, ts=now, insert_id="p1")
        fetch_calls = []

        def fake_collect(c, start, end, **kw):
            fetch_calls.append((c.params.get("project"), start, end, kw.get("surfaces")))
            return monthly if start == dt.datetime(2026, 12, 1, 0, 0, tzinfo=UTC) else usage_svc.UsageResult("empty")

        with mock.patch.object(caps_svc, "utcnow", return_value=now), \
             mock.patch.object(usage_svc, "collect_usage", side_effect=fake_collect), \
             mock.patch.object(caps_svc, "enforce_cycle", return_value={"result": "success"}), \
             mock.patch.object(spend_caps, "enforce_project_caps") as m_proj:
            res = usage_events.handle_usage_event(_ctx(app, body=_push(ev)))
        self.assertEqual(res["action"], "enforcement_triggered")
        m_proj.assert_called_once()
        self.assertTrue(any(p == HUB and s == dt.datetime(2026, 12, 1, 0, 0, tzinfo=UTC) for p, s, _, _ in fetch_calls))

    def test_handles_none_project_spend_and_missing_surface_fetch(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"period": "monthly", "cost_cap": 10000.0, "enforcement_mode": "auto",
                  "metered_surfaces": ["antigravity"]},
            pricing={"source": "manual", "model_overrides": [{"model": "gemini-test-pro", "input": 1000.0, "output": 1000.0}]},
        )
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update({
            "projects": {HUB: {"amount": 50.0, "currency": "USD", "action": "hard_cap",
                               "services": ["antigravity", "gemini_platform"]}},
        }))
        now = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=UTC)
        ev = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro", prompt=60_000, cand=0, ts=now, insert_id="p2")
        fetched_surfaces = []

        def fake_collect(c, start, end, **kw):
            fetched_surfaces.append(kw.get("surfaces"))
            u = usage_svc.UsageResult("bigquery")
            u.ok = True
            return u

        with mock.patch.object(caps_svc, "utcnow", return_value=now), \
             mock.patch.object(usage_svc, "collect_usage", side_effect=fake_collect), \
             mock.patch.object(spend_caps, "_project_spend_in_currency", return_value={HUB: None}), \
             mock.patch.object(caps_svc, "enforce_cycle", return_value={"result": "success"}), \
             mock.patch.object(spend_caps, "enforce_project_caps"):
            res = usage_events.handle_usage_event(_ctx(app, body=_push(ev)))
        # Even with base_spend=None, the $60 push delta triggers >= $50 without TypeError
        self.assertEqual(res["action"], "enforcement_triggered")
        self.assertIn(["antigravity", "gemini_platform"], fetched_surfaces)


class TestNonHubLoggingFailure(unittest.TestCase):
    """CC-P1-5: Non-hub failure when all queried projects fail raises first_err instead of returning ok=True."""

    def test_logging_antigravity_and_facts_raise_on_non_hub_failure(self):
        cfg = make_test_config(workspace={"project_id": HUB, "projects": [SPOKE]}, caps={"usage_source": "logging"})
        app, _ = build_test_app(cfg=cfg)
        ctx = _ctx(app, params={"project": SPOKE})
        start = dt.datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
        end = dt.datetime(2026, 12, 23, 1, 0, tzinfo=UTC)

        with mock.patch.object(usage_svc, "_logging_project", side_effect=GcpError("denied", status=403)):
            with self.assertRaises(GcpError) as cm:
                usage_svc._logging_antigravity(ctx, start, end)  # pylint: disable=protected-access
            self.assertEqual(cm.exception.kind, "denied")

            res = usage_svc.antigravity_usage(ctx, start, end)
            self.assertFalse(res.ok)
            self.assertEqual(res.token_sources.get("antigravity"), "unavailable")

            atoms, trunc, src_kind = usage_facts.antigravity_atoms(ctx, start, end)
            self.assertEqual((atoms, trunc, src_kind), ([], False, "unavailable"))


class TestUsageFactsTruncationGuard(unittest.TestCase):
    """CC-P1-6 (DEF-B-28): Truncated Cloud Logging tail must not delete settled BQ tail-hour atoms."""

    def test_truncated_tail_keeps_bq_atoms_and_marks_degraded(self):
        cfg = make_test_config(workspace={"project_id": HUB}, caps={"usage_source": "auto"})
        app, _ = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        start = dt.datetime(2026, 12, 23, 10, 0, tzinfo=UTC)
        end = dt.datetime(2026, 12, 23, 11, 30, tzinfo=UTC)
        s = _schema_with([{"name": "timestamp", "type": "TIMESTAMP"}])
        src = schema.TableSource(HUB, "ds", svc_base.AGY_SINK, s)
        bq_atom = usage_facts._atom(  # pylint: disable=protected-access
            dt.datetime(2026, 12, 23, 11, 0, tzinfo=UTC), "antigravity", ALICE, "log_identity",
            usage_svc.token_counts(prompt=100, cand=50, cached=0, total=150), project=HUB, model="gemini-test-pro",
        )
        log_entry = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro",
                                         prompt=1, cand=1, ts=dt.datetime(2026, 12, 23, 11, 25, tzinfo=UTC))

        with mock.patch.object(ctx, "audit_source", return_value=src), \
             mock.patch.object(usage_facts, "_agy_bq_one", return_value=[bq_atom]), \
             mock.patch.object(usage_svc, "bq_settle_cutoff", return_value=dt.datetime(2026, 12, 23, 11, 15, tzinfo=UTC)), \
             mock.patch.object(usage_svc, "_logging_project", return_value=([log_entry], True)):
            atoms, trunc, src_kind = usage_facts.antigravity_atoms(ctx, start, end, fresh=True)
        self.assertTrue(trunc)
        self.assertEqual(src_kind, "logs")
        self.assertEqual(len(atoms), 1)
        self.assertEqual(atoms[0]["counts"]["total_tokens"], 150)
        self.assertIn("api:logging.entries:%s" % HUB, ctx.degraded)


class TestFreshTailBackfillAndCache(unittest.TestCase):
    """CC-P1-7: Backfill [bq_end, end) on fresh=True tail failure and never cache degraded results."""

    def test_antigravity_and_vertex_backfill_and_no_degraded_cache(self):
        cfg = make_test_config(workspace={"project_id": HUB}, caps={"usage_source": "auto"},
                               server={"cache_ttl_seconds": 120})
        app, _ = build_test_app(cfg=cfg)
        start = dt.datetime(2026, 12, 23, 10, 0, tzinfo=UTC)
        cutoff = dt.datetime(2026, 12, 23, 11, 45, tzinfo=UTC)
        end = dt.datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
        s = _schema_with([{"name": "timestamp", "type": "TIMESTAMP"}])
        src_agy = schema.TableSource(HUB, "ds", svc_base.AGY_SINK, s)

        def fake_bq_agy(c, src, a, b, **kw):
            u = usage_svc.UsageResult("bigquery")
            u.ok = True
            u.token_sources["antigravity"] = "logs"
            tok = 1000 if a == start else 250
            u.add_record(ALICE, surface="antigravity", project=HUB, model="gemini-test-pro",
                         requests=1, total=tok, prompt=tok, cand=0, cached=0, ts=a)
            return u

        ctx = _ctx(app)
        with mock.patch.object(svc_base.Ctx, "audit_source", return_value=src_agy), \
             mock.patch.object(usage_svc, "bq_settle_cutoff", return_value=cutoff), \
             mock.patch.object(usage_svc, "_bq_antigravity", side_effect=fake_bq_agy) as m_bq, \
             mock.patch.object(usage_svc, "_logging_antigravity", side_effect=GcpError("unavailable", status=503)):
            res = usage_svc.antigravity_usage(ctx, start, end, fresh=True)
        self.assertTrue(res.ok)
        self.assertEqual(res.users[ALICE]["total_tokens"], 1250)
        self.assertIn("api:logging.entries", res.degraded)
        self.assertEqual(m_bq.call_count, 2)

        # Vertex tail failure backfills both inference and audit BQ tables
        src_v = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, s)
        src_d = schema.TableSource(HUB, "ds", svc_base.AUDIT_DATA_ACCESS, s)
        ctx_v = _ctx(app)
        with mock.patch.object(svc_base.Ctx, "audit_source",
                               side_effect=lambda pref, **kw: src_v if pref == svc_base.VERTEX_INFERENCE_SINK else src_d), \
             mock.patch.object(usage_svc, "bq_settle_cutoff", return_value=cutoff), \
             mock.patch.object(usage_svc, "_bq_vertex_inference",
                               side_effect=lambda c, sc, a, b: [{"k": "head" if a == start else "tail"}]), \
             mock.patch.object(usage_svc, "_bq_vertex_audit",
                               side_effect=lambda c, sc, a, b: [{"a": "head" if a == start else "tail"}]), \
             mock.patch.object(usage_svc, "_logging_vertex", side_effect=GcpError("timeout")):
            inf, aud, _ = usage_svc._fetch_vertex_raw(ctx_v, start, end, fresh=True)  # pylint: disable=protected-access
        self.assertEqual([r["k"] for r in inf], ["head", "tail"])
        self.assertEqual([r["a"] for r in aud], ["head", "tail"])
        self.assertIn("api:logging.entries", ctx_v.degraded)

        # collect_usage: clean result is cached; degraded fresh=True must NOT overwrite it
        clean = usage_svc.UsageResult("combined")
        clean.ok = True
        clean.add_record(ALICE, surface="antigravity", project=HUB, model="gemini-test-pro",
                         requests=1, total=500, prompt=500, cand=0, cached=0)
        degraded = usage_svc.UsageResult("combined")
        degraded.ok = True
        degraded.degraded.add("api:logging.entries")
        degraded.add_record(ALICE, surface="antigravity", project=HUB, model="gemini-test-pro",
                            requests=1, total=100, prompt=100, cand=0, cached=0)
        with mock.patch.object(usage_svc, "_collect_usage_uncached", side_effect=[clean, degraded]):
            r1 = usage_svc.collect_usage(_ctx(app), start, end, surfaces=["antigravity"])
            r2 = usage_svc.collect_usage(_ctx(app), start, end, surfaces=["antigravity"], fresh=True)
            r3 = usage_svc.collect_usage(_ctx(app), start, end, surfaces=["antigravity"])
        self.assertEqual(r1.users[ALICE]["total_tokens"], 500)
        self.assertEqual(r2.users[ALICE]["total_tokens"], 100)
        self.assertEqual(r3.users[ALICE]["total_tokens"], 500)

        # Degraded fresh=False result is never cached
        app2, _ = build_test_app(cfg=cfg)
        with mock.patch.object(usage_svc, "_collect_usage_uncached", side_effect=[degraded, clean]) as m_u:
            d1 = usage_svc.collect_usage(_ctx(app2), start, end, surfaces=["antigravity"])
            c2 = usage_svc.collect_usage(_ctx(app2), start, end, surfaces=["antigravity"])
        self.assertEqual(m_u.call_count, 2)
        self.assertTrue(d1.degraded)
        self.assertEqual(c2.users[ALICE]["total_tokens"], 500)


class TestMixedCaseWifRawPrincipal(unittest.TestCase):
    """CC-P1-8: Preserve case-sensitive WIF subjects from gemini_platform and gemini_enterprise."""

    def test_vertex_and_ge_preserve_raw_principal(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, fake_gcp = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        now = dt.datetime(2026, 12, 23, 12, 0, tzinfo=UTC)

        # 1) Vertex header_label with mixed-case WIF
        v_hdr = usage_svc.parse_vertex_entry(
            make_vertex_entry(project=HUB, user=WIF_MIXED, ts=now),
            header_label="user", long_ctx=200000,
        )
        v_hdr["minute"] = usage_svc._minute(now)  # pylint: disable=protected-access
        u_hdr = usage_svc._build_vertex_usage(ctx, [v_hdr], [], False)  # pylint: disable=protected-access
        self.assertEqual(u_hdr.principals.get(WIF_LOW), WIF_MIXED)

        # 2) Vertex audit_correlated and parse_audit_entry
        aud_raw = make_audit_entry("", project=HUB, ts=now)
        aud_raw["protoPayload"]["authenticationInfo"] = {"principalSubject": WIF_MIXED}
        aud_parsed = usage_svc.parse_audit_entry(aud_raw)
        self.assertEqual(aud_parsed["raw_principal"], WIF_MIXED)
        v_un = usage_svc.parse_vertex_entry(
            make_vertex_entry(project=HUB, ts=now),
            header_label="user", long_ctx=200000,
        )
        v_un["minute"] = usage_svc._minute(now)  # pylint: disable=protected-access
        u_corr = usage_svc._build_vertex_usage(ctx, [v_un], [aud_parsed], False)  # pylint: disable=protected-access
        self.assertEqual(u_corr.principals.get(WIF_LOW), WIF_MIXED)

        # 3) _vertex_audit_only
        u_ao = usage_svc._vertex_audit_only(ctx, [aud_parsed], email=None, rng=None)  # pylint: disable=protected-access
        self.assertEqual(u_ao.principals.get(WIF_LOW), WIF_MIXED)

        # 4) _bq_ge_one emits raw_principal in SQL and UsageResult.principals
        ge_schema = _schema_with([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "jsonPayload", "type": "RECORD", "fields": [{"name": "userIamPrincipal", "type": "STRING"}]},
        ])
        ge_src = schema.TableSource(HUB, "ds", svc_base.GE_ACTIVITY, ge_schema)
        captured_sql = []

        def fake_q(sql, params, mod):
            captured_sql.append(sql)
            return [{"email": WIF_LOW, "raw_principal": WIF_MIXED, "model": None, "project": HUB,
                     "requests": 3, "last_ts": now}]

        fake_gcp.query_handlers.append((lambda sql, p, m: True, fake_q))
        u_ge = usage_svc._bq_ge_one(ctx, ge_src, True, now - dt.timedelta(hours=1), now + dt.timedelta(hours=1))  # pylint: disable=protected-access
        self.assertIn("AS raw_principal", captured_sql[0])
        self.assertEqual(u_ge.principals.get(WIF_LOW), WIF_MIXED)


class TestAuditSourceOptionalErrors(unittest.TestCase):
    """CC-P2-5 (DEF-B-27): audit_source(optional=True) suppresses ONLY not_found."""

    def test_warns_on_all_non_not_found_kinds(self):
        kinds = ("credentials", "network", "cost_limit", "http", "invalid", "denied", "timeout", "unavailable")
        for kind in kinds:
            for audit_proj in (HUB, ""):
                cfg = make_test_config(workspace={"project_id": HUB, "audit_project": audit_proj})
                app, _ = build_test_app(cfg=cfg)
                app.registry.resolve = mock.Mock(side_effect=GcpError(kind, message=kind))
                ctx = _ctx(app)
                self.assertIsNone(ctx.audit_source(svc_base.AGY_SINK, optional=True))
                self.assertTrue(ctx.degraded, (kind, audit_proj))
                self.assertTrue(any(w["code"] == kind for w in ctx.warnings), (kind, audit_proj))

        cfg = make_test_config(workspace={"project_id": HUB, "audit_project": ""})
        app, _ = build_test_app(cfg=cfg)
        app.registry.resolve = mock.Mock(side_effect=GcpError("not_found", status=404))
        ctx = _ctx(app)
        self.assertIsNone(ctx.audit_source(svc_base.AGY_SINK, optional=True))
        self.assertEqual(ctx.degraded, set())
        self.assertEqual(ctx.warnings, [])


class TestTokenSourcesParityAndAbsentSurfaces(unittest.TestCase):
    """CC-P2-6: token_sources parity, warn_logging_scale on vertex logging, and absent_surfaces."""

    def test_logging_mode_token_sources_and_scale_warning(self):
        cfg = make_test_config(workspace={"project_id": HUB}, caps={"usage_source": "logging"})
        app, _ = build_test_app(cfg=cfg)
        start = dt.datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
        end = dt.datetime(2026, 12, 23, 1, 0, tzinfo=UTC)
        with mock.patch.object(usage_svc, "_logging_project", side_effect=GcpError("unavailable", status=503)), \
             mock.patch.object(usage_svc, "warn_logging_scale") as m_warn:
            res = usage_svc.collect_usage(_ctx(app), start, end)
        self.assertEqual(res.token_sources.get("gemini_enterprise"), "unavailable")
        self.assertEqual(res.token_sources.get("antigravity"), "unavailable")
        self.assertEqual(res.token_sources.get("gemini_platform"), "unavailable")
        self.assertEqual(res.absent_surfaces, set())
        # Called by both antigravity_usage and _fetch_vertex_raw in logging mode
        self.assertGreaterEqual(m_warn.call_count, 2)

    def test_absent_bq_tables_vs_dataset_error(self):
        cfg = make_test_config(workspace={"project_id": HUB, "audit_project": HUB},
                               caps={"usage_source": "bigquery"})
        app, _ = build_test_app(cfg=cfg)
        start = dt.datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
        end = dt.datetime(2026, 12, 23, 1, 0, tzinfo=UTC)
        app.registry.resolve = mock.Mock(return_value=None)
        res = usage_svc.collect_usage(_ctx(app), start, end)
        self.assertEqual(res.absent_surfaces, {"antigravity", "gemini_platform", "gemini_enterprise"})
        self.assertEqual(res.degraded, set())

        # Dataset error (cost_limit) -> NOT marked absent
        app2, _ = build_test_app(cfg=cfg)
        app2.registry.resolve = mock.Mock(side_effect=GcpError("cost_limit", message="bytes"))
        res2 = usage_svc.collect_usage(_ctx(app2), start, end)
        self.assertEqual(res2.absent_surfaces, set())
        self.assertTrue(res2.degraded)

        # merge() discards surface from absent_surfaces when another shard provides logs
        a = usage_svc.UsageResult("a")
        a.absent_surfaces.add("antigravity")
        b = usage_svc.UsageResult("b")
        b.token_sources["antigravity"] = "logs"
        a.merge(b)
        self.assertNotIn("antigravity", a.absent_surfaces)


class TestVertexTimeseriesAndAuditDedup(unittest.TestCase):
    """CC-P2-7 (DEF-B-14) & CC-P2-8: midnight-crossing timeseries and op_last SQL dedup."""

    def test_midnight_crossing_vertex_row_bucketed_by_log_ts(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, _ = build_test_app(cfg=cfg)
        rng = timeutil.parse_range({"start": "2026-12-23", "end": "2026-12-23"}, "UTC", 1)
        row = {
            "project": HUB, "publisher": "google", "model": "gemini-test-pro",
            "counts": usage_svc.token_counts(prompt=100, cand=50, cached=0, total=150),
            "traffic": "on_demand", "user_label": ALICE, "principal": None,
            "ts": dt.datetime(2026, 12, 22, 23, 59, 50, tzinfo=UTC),
            "log_ts": dt.datetime(2026, 12, 23, 0, 0, 10, tzinfo=UTC),
            "minute": dt.datetime(2026, 12, 22, 23, 59, tzinfo=UTC),
        }
        res = usage_svc._build_vertex_usage(_ctx(app), [row], [], False, rng=rng)  # pylint: disable=protected-access
        self.assertEqual(res.daily.get((ALICE, dt.date(2026, 12, 23))), {"requests": 1, "total_tokens": 150})

    def test_bq_vertex_audit_drops_trailing_only_op_last(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, fake_gcp = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        base_fields = [
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "protopayload_auditlog", "type": "RECORD", "fields": [
                {"name": "serviceName", "type": "STRING"},
                {"name": "methodName", "type": "STRING"},
                {"name": "resourceName", "type": "STRING"},
                {"name": "authenticationInfo", "type": "RECORD", "fields": [
                    {"name": "principalEmail", "type": "STRING"},
                ]},
            ]},
        ]
        sqls = []
        fake_gcp.query_handlers.append((lambda sql, p, m: True, lambda sql, p, m: (sqls.append(sql), [])[1]))
        start = dt.datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
        end = dt.datetime(2026, 12, 23, 1, 0, tzinfo=UTC)

        s_both = _schema_with(base_fields + [{"name": "operation", "type": "RECORD", "fields": [
            {"name": "id", "type": "STRING"}, {"name": "first", "type": "BOOL"}, {"name": "last", "type": "BOOL"},
        ]}])
        usage_svc._bq_vertex_audit_one(ctx, schema.TableSource(HUB, "ds", "da", s_both), start, end)  # pylint: disable=protected-access
        self.assertIn("LOGICAL_OR(IFNULL(t.`operation`.`last`, FALSE))", sqls[0])
        self.assertIn("NOT LOGICAL_OR(IFNULL(t.`operation`.`first`, FALSE))", sqls[0])
        self.assertIn("AS raw_principal", sqls[0])

        s_no_last = _schema_with(base_fields + [{"name": "operation", "type": "RECORD", "fields": [
            {"name": "id", "type": "STRING"}, {"name": "first", "type": "BOOL"},
        ]}])
        usage_svc._bq_vertex_audit_one(ctx, schema.TableSource(HUB, "ds", "da", s_no_last), start, end)  # pylint: disable=protected-access
        self.assertNotIn("`operation`.`last`", sqls[1])


class TestOverrideSuffixAndMeteredExtras(unittest.TestCase):
    """CC-P2-9 (DEF-B-16) & CC-P2-11: anchored override suffix & metered modality/TTL subtraction."""

    def test_override_suffix_blocks_specialized_preview_exp_variants(self):
        pr = pricing_svc.Pricing(models=(("gemini-2.5-flash", 0.1, 0.4),))
        for should_match in (
            "gemini-2.5-flash",
            "gemini-2.5-flash-001",
            "gemini-2.5-flash-preview",
            "gemini-2.5-flash-preview-04-17",
            "gemini-2.5-flash-exp-0827",
            "gemini-2.5-flash-experimental-01",
            "gemini-2.5-flash-latest",
            "gemini-2.5-flash@001",
        ):
            self.assertEqual(pr.price(should_match), (0.1, 0.4, True), should_match)
        for must_not_match in (
            "gemini-2.5-flash-preview-tts",
            "gemini-2.5-flash-exp-image-generation",
            "gemini-2.5-flash-preview-native-audio-dialog",
            "gemini-2.5-flash-lite",
            "gemini-2.5-flash-image",
        ):
            self.assertEqual(pr.price(must_not_match)[2], False, must_not_match)

    def test_metered_row_modality_and_cache_write_ttl_do_not_bleed(self):
        tbl = pricing_svc.PriceTable("USD", {
            "gemini-2.5-flash": {"input": 0.30, "output": 2.50, "image_output": 30.00,
                                 "cache_write": 1.0, "cache_write_5m": 5.0, "cache_write_1h": 10.0},
        })
        pr = pricing_svc.Pricing(currency="USD", source="auto", table=tbl)
        # Metered row: $0.03, 100 in, 1000 image_output_tokens
        m_counts = usage_svc.token_counts(prompt=100, cand=1000, cached=0, total=1100, traffic="overage",
                                          extra={"image_output_tokens": 1000})
        m_counts = usage_svc._with_metering(m_counts, 30_000_000, 0, False)  # pylint: disable=protected-access
        self.assertEqual(m_counts["extra"].get("image_output_tokens"), 1000)
        self.assertEqual(m_counts["extra"].get("metered_image_output_tokens"), 1000)
        # Unmetered row: 100 in, 1000 text output (no image_output_tokens)
        u_counts = usage_svc.token_counts(prompt=100, cand=1000, cached=0, total=1100, traffic="overage")
        agg = usage_svc._new_counters()  # pylint: disable=protected-access
        usage_svc._add(agg, m_counts)  # pylint: disable=protected-access
        usage_svc._add(agg, u_counts)  # pylint: disable=protected-access
        cost, priced, _ = pricing_svc.model_cost("gemini-2.5-flash", agg, pr)
        self.assertTrue(priced)
        self.assertAlmostEqual(cost, 0.03 + (100 * 0.30 + 1000 * 2.50) / 1e6, places=8)

        # Cache write 5m/1h TTL also does not bleed onto unmetered generic cache_write
        mc2 = usage_svc.token_counts(prompt=1000, cand=0, cached=0, cache_write=1000, total=1000, traffic="overage",
                                     extra={"cache_write_1h_tokens": 1000})
        mc2 = usage_svc._with_metering(mc2, 10_000_000, 0, False)  # pylint: disable=protected-access
        uc2 = usage_svc.token_counts(prompt=1000, cand=0, cached=0, cache_write=1000, total=1000, traffic="overage")
        agg2 = usage_svc._new_counters()  # pylint: disable=protected-access
        usage_svc._add(agg2, mc2)  # pylint: disable=protected-access
        usage_svc._add(agg2, uc2)  # pylint: disable=protected-access
        cost2, _, _ = pricing_svc.model_cost("gemini-2.5-flash", agg2, pr)
        self.assertAlmostEqual(cost2, 0.01 + 1000 * 1.0 / 1e6, places=8)


class TestPoolServiceCapsLowerBoundAndCacheKey(unittest.TestCase):
    """CC-P2-10 & CC-P2-3: shared pool service_caps, base_cost=None lower bound, cache key quota values."""

    def setUp(self):
        usage_events.reset()

    def test_pool_service_caps_and_notify_vs_block_isolation(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny", "cost_cap": 0.0},
            pricing={"source": "manual", "model_overrides": [{"model": "gemini-test-pro", "input": 1000.0, "output": 1000.0}]},
        )
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate("groups", lambda d: d.update({
            "groups": {"g1": {"id": "g1", "name": "G1", "members": [ALICE], "priority": 1}},
        }))
        # Pool with antigravity notify cap=1 (exceeded) and gemini_platform block cap=100 (NOT exceeded)
        app.store.mutate(caps_svc.USER_CAPS_DOC, lambda d: d.update({
            "group_rules": {"g1": {
                "type": "limit", "pool": "shared", "scope": "total",
                "service_caps": {
                    "antigravity": {"cost_cap": 1.0, "on_limit": "notify"},
                    "gemini_platform": {"cost_cap": 100.0, "on_limit": "block"},
                },
            }},
        }))
        now = dt.datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
        ev = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro", prompt=5_000, cand=0, ts=now, insert_id="g-ev1")
        with mock.patch.object(caps_svc, "utcnow", return_value=now), \
             mock.patch.object(caps_svc, "enforce_cycle", return_value={"result": "success"}) as m_enf:
            r1 = usage_events.handle_usage_event(_ctx(app, body=_push(ev)))
        self.assertEqual(r1["action"], "over_cap_alert_only")
        m_enf.assert_not_called()

        # Now change antigravity service_cap to block -> triggers enforcement
        usage_events.reset()
        app.store.mutate(caps_svc.USER_CAPS_DOC, lambda d: d["group_rules"]["g1"]["service_caps"]["antigravity"].update(on_limit="block"))
        ev2 = make_inference_entry(ALICE, project=HUB, model="gemini-test-pro", prompt=5_000, cand=0, ts=now + dt.timedelta(seconds=5), insert_id="g-ev2")
        with mock.patch.object(caps_svc, "utcnow", return_value=now), \
             mock.patch.object(caps_svc, "enforce_cycle", return_value={"result": "success"}) as m_enf2:
            r2 = usage_events.handle_usage_event(_ctx(app, body=_push(ev2)))
        self.assertEqual(r2["action"], "enforcement_triggered")
        m_enf2.assert_called_once()

    def test_base_cost_none_uses_priced_delta_lower_bound(self):
        pr = pricing_svc.Pricing(models=(("gemini-test-pro", 1000.0, 1000.0),))
        pr_un = pricing_svc.Pricing(source="manual")
        self.assertEqual(usage_events._combine_cost(None, 50.0, pr), 50.0)  # pylint: disable=protected-access
        self.assertIsNone(usage_events._combine_cost(None, None, pr))  # pylint: disable=protected-access
        self.assertIsNone(usage_events._combine_cost(None, 50.0, pr_un))  # pylint: disable=protected-access
        self.assertEqual(usage_events._combine_cost(10.0, 5.0, pr), 15.0)  # pylint: disable=protected-access

    def test_collect_usage_cache_key_includes_included_quota_values(self):
        cfg = make_test_config(workspace={"project_id": HUB}, server={"cache_ttl_seconds": 120})
        app, _ = build_test_app(cfg=cfg)
        start = dt.datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
        end = dt.datetime(2026, 12, 23, 1, 0, tzinfo=UTC)

        def ok_res(*a, **kw):
            u = usage_svc.UsageResult("combined")
            u.ok = True
            return u

        with mock.patch.object(usage_svc, "_collect_usage_uncached", side_effect=ok_res) as m_u:
            usage_svc.collect_usage(_ctx(app), start, end, surfaces=["antigravity"])
            usage_svc.collect_usage(_ctx(app), start, end, surfaces=["antigravity"])
            self.assertEqual(m_u.call_count, 1)
            app.store.mutate("policy", lambda d: d.update(
                policy={"antigravity_included_quota_values": ["CUSTOM_QUOTA"]},
            ))
            usage_svc.collect_usage(_ctx(app), start, end, surfaces=["antigravity"])
            self.assertEqual(m_u.call_count, 2)


class TestWtuClockHardening(unittest.TestCase):
    """CC-P2-12: clock_version check, clock_base staleness for extrapolated pools, limit <= 0 guard."""

    def test_from_last_known_requires_clock_version(self):
        now = dt.datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
        known = {"pools": {
            "plus|global": {"edition": "plus", "location": "global", "window_start": "2026-12-20T00:00:00Z"},
            "standard|global": {"edition": "standard", "location": "global", "window_start": "2026-12-20T00:00:00Z",
                                "clock_version": wtu.CLOCK_VERSION},
        }}
        out = wtu._from_last_known(HUB, known, now)  # pylint: disable=protected-access
        self.assertEqual([p["edition"] for p in out], ["standard"])

    def test_extrapolated_active_pool_becomes_stale_after_two_weeks(self):
        now = dt.datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
        old_base = now - dt.timedelta(days=16)
        new_ws = now - dt.timedelta(days=1)
        pools = [
            {"edition": "plus", "location": "global", "active": True, "clock_source": "extrapolated",
             "clock_base": old_base.strftime("%Y-%m-%dT%H:%M:%SZ"),
             "window_start": (now - dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "clock_weight_wtu": 10_000_000, "usage_wtu": 1},
            {"edition": "standard", "location": "global", "active": True, "clock_source": "live",
             "clock_base": new_ws.strftime("%Y-%m-%dT%H:%M:%SZ"),
             "window_start": new_ws.strftime("%Y-%m-%dT%H:%M:%SZ"),
             "clock_weight_wtu": 500_000, "usage_wtu": 500_000},
        ]
        chosen = wtu._select_pool(pools, {}, now=now, anchor="plus|global")  # pylint: disable=protected-access
        self.assertEqual(chosen["edition"], "standard")

        # _build_entries emits clock_base for pool entries
        st = wtu.settings({})
        series = [{
            "metric": {"type": wtu.METRIC_PREFIX + wtu.CANDIDATE_POOL_TIERS[0] + "/net_usage",
                       "labels": {"window_start_time": new_ws.strftime("%Y-%m-%dT%H:%M:%SZ")}},
            "resource": {"labels": {"location": "global"}},
            "points": [{"interval": {"endTime": now.strftime("%Y-%m-%dT%H:%M:%SZ")}, "value": {"int64Value": "100"}}],
        }]
        entries = wtu._build_entries(series, "pool", now, st)  # pylint: disable=protected-access
        self.assertEqual(entries[0]["clock_base"], new_ws.strftime("%Y-%m-%dT%H:%M:%SZ"))

    def test_clock_limit_zero_prevents_tiny_window_hijack(self):
        t0 = dt.datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        now = t0 + dt.timedelta(days=2)
        tiny_early = [{"_start": t0 + dt.timedelta(hours=1), "usage": 50.0, "active": True}]
        # Running window gone, limit=0, tiny 50-WTU window must NOT hijack known clock t0
        self.assertEqual(wtu._clock(tiny_early, 0.0, t0, now), t0)  # pylint: disable=protected-access
        # Post-expiry with limit=0 and tiny 50-WTU window next to known_usage=1_000_000 must NOT hijack
        now_exp = t0 + dt.timedelta(days=8)
        tiny_next = [{"_start": t0 + dt.timedelta(days=7, hours=1), "usage": 50.0, "active": True}]
        self.assertEqual(wtu._clock(tiny_next, 0.0, t0, now_exp, known_usage=1_000_000.0), t0)  # pylint: disable=protected-access


class TestP3MoneyCleanups(unittest.TestCase):
    """P3: chargeback sub-minor-unit credit, pricing configured/override/cost_basis, pricing_sync, mod_cached, surface."""

    def test_chargeback_sub_minor_unit_credit_allocation(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"credit_per_user_month": 10.0, "chargeback_allocation_mode": "credit_share"},
            pricing={"source": "manual", "model_overrides": [{"model": "gemini-test-pro", "input": 1.0, "output": 1.0}]},
        )
        app, _ = build_test_app(cfg=cfg)
        u = usage_svc.UsageResult("bigquery")
        u.ok = True
        now = dt.datetime(2026, 12, 10, 0, 0, tzinfo=UTC)
        # $0.004 Antigravity Gemini across 100 projects = $0.40 total
        for i in range(100):
            u.add_record(ALICE, surface="antigravity", project="p-%03d" % i, model="gemini-test-pro",
                         requests=1, total=4_000, prompt=4_000, cand=0, cached=0, ts=now)
        with mock.patch.object(usage_svc, "collect_usage", return_value=u):
            rep = chargeback.billing_users_report(_ctx(app, params={"month": "2026-12"}))
        self.assertEqual(rep["totals"]["cost"], 0.40)
        self.assertEqual(rep["totals"]["credit_applied"], 0.40)
        self.assertEqual(rep["totals"]["chargeable"], 0.0)

    def test_pricing_zero_override_server_reported_empty_catalog_paths_and_aliases(self):
        # $0 override sets configured=True
        pr_zero = pricing_svc.Pricing(models=(("free-model", 0.0, 0.0),))
        self.assertTrue(pr_zero.configured)
        rec_free = {"by_model": {"free-model": usage_svc.token_counts(prompt=100, cand=100, cached=0, total=200)}}
        self.assertEqual(pricing_svc.estimate_cost(rec_free, pr_zero), (0.0, False))

        # Server-reported USD row priced even when catalog is empty
        empty_usd = pricing_svc.Pricing(currency="USD", source="auto", table=pricing_svc.PriceTable("USD", {}))
        m_cnt = usage_svc._with_metering(  # pylint: disable=protected-access
            usage_svc.token_counts(prompt=100, cand=100, cached=0, total=200, traffic="overage"),
            30_000_000, 0, False,
        )
        self.assertEqual(pricing_svc.estimate_cost({"by_model": {"m": m_cnt}}, empty_usd), (0.03, False))
        self.assertEqual(pricing_svc.cost_basis("m", m_cnt, empty_usd), "server_reported")
        self.assertEqual(len(pricing_svc.cost_lines("m", m_cnt, empty_usd)), 1)

        # KRW without FX cannot price server-reported USD rows
        empty_krw = pricing_svc.Pricing(currency="KRW", source="auto", table=pricing_svc.PriceTable("KRW", {}))
        self.assertEqual(pricing_svc.estimate_cost({"by_model": {"m": m_cnt}}, empty_krw), (None, False))
        self.assertEqual(pricing_svc.cost_basis("m", m_cnt, empty_krw), "unpriced")

        # _override strips publishers/.../models/ and checks table.aliases
        tbl = pricing_svc.PriceTable("USD", {}, aliases={"alias-model": "gemini-2.5-pro"})
        pr_ov = pricing_svc.Pricing(
            models=(("gemini-2.5-pro", 2.0, 10.0),),
            cached_models=(("gemini-2.5-pro", 0.5),),
            override_details=(("gemini-2.5-pro", (("image_output", 25.0),)),),
            table=tbl,
        )
        self.assertEqual(pr_ov.price("publishers/google/models/gemini-2.5-pro"), (2.0, 10.0, True))
        self.assertEqual(pr_ov.price("models/gemini-2.5-pro-001"), (2.0, 10.0, True))
        self.assertEqual(pr_ov.price("alias-model"), (2.0, 10.0, True))
        self.assertEqual(pr_ov.cached_price("publishers/google/models/gemini-2.5-pro", 2.0), (0.5, True))
        self.assertEqual(pr_ov.modality_rate("alias-model", "image_output"), 25.0)

        # Zero-token included_quota with estimatedPaygCostUsd > 0 returns "included_quota" when waived
        inc_zero = usage_svc._with_metering(  # pylint: disable=protected-access
            usage_svc.token_counts(prompt=0, cand=0, cached=0, total=0, traffic="included_quota"),
            20_000_000, 0, True,
        )
        pr_waive = pricing_svc.Pricing(currency="USD", source="auto", exclude_included_quota=True,
                                       table=pricing_svc.PriceTable("USD", {"m": {"input": 1.0, "output": 2.0}}))
        self.assertEqual(pricing_svc.cost_basis("m", inc_zero, pr_waive), "included_quota")

    def test_pricing_sync_empty_services_preserves_synced_at(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-01T00:00:00Z",
            "models": {"gemini-2.5-pro": {"input": 1.25, "output": 10.0}},
        }))
        with mock.patch.object(pricing_sync, "learn_families", return_value=0), \
             mock.patch.object(pricing_sync, "list_catalog_services", return_value=[]):
            out = pricing_sync.sync_pricing(_ctx(app))
        self.assertEqual(out["synced_at"], "2026-12-01T00:00:00Z")
        doc, _ = app.store.load("pricing")
        self.assertEqual(doc["synced_at"], "2026-12-01T00:00:00Z")
        self.assertIn("gemini-2.5-pro", doc["models"])

    def test_refresh_vertex_schema_triggered_when_mod_cached_missing_and_surface_defaults(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, fake_gcp = build_test_app(cfg=cfg)
        fake_gcp.query_handlers.append((lambda sql, p, m: True, []))
        # Minimal vertex schema missing mod_cached
        s = _schema_with([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "resource", "type": "RECORD", "fields": [
                {"name": "labels", "type": "RECORD", "fields": [{"name": "model_user_id", "type": "STRING"}]},
            ]},
        ])
        src = schema.TableSource(HUB, "ds", svc_base.VERTEX_INFERENCE_SINK, s)
        now = dt.datetime(2026, 12, 23, 0, 0, tzinfo=UTC)
        with mock.patch.object(usage_svc, "_refresh_vertex_schema", return_value=False) as m_ref:
            usage_svc._bq_vertex_inference_one(_ctx(app), src, now, now + dt.timedelta(hours=1))  # pylint: disable=protected-access
        m_ref.assert_called_once()

        # Missing surface is NOT defaulted to "antigravity"
        rec_no_surf = {"by_model": {"m": {"requests": 1, "total_tokens": 10}}, "by_project": {}, "by_surface": {}}
        sliced = user_model_rules._slice_rec_for_surfaces(usage_svc, rec_no_surf, {"antigravity"})  # pylint: disable=protected-access
        self.assertEqual(sliced["by_model"], {})

        u = usage_svc.UsageResult("test")
        u.ok = True
        u.users[ALICE] = {
            "requests": 1, "total_tokens": 10,
            "by_model": {"m": {"requests": 1, "total_tokens": 10}},
            "by_project": {HUB: {"requests": 1, "total_tokens": 10,
                                 "by_model": {"m": {"requests": 1, "total_tokens": 10}}}},
        }
        with mock.patch.object(usage_svc, "collect_usage", return_value=u), \
             mock.patch.object(model_registry, "load_catalog", return_value={}):
            res = model_registry.usage_by_model(_ctx(app, params={"group_by": "surface"}))
        self.assertIsNone(res["data"][0]["surface"])
        self.assertEqual(res["data"][0]["groups"][0]["key"], "unknown")


if __name__ == "__main__":
    unittest.main()
