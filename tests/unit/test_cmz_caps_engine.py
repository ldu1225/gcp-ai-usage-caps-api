"""CMZ regression suite for gcp-ai-usage-caps-api engine findings (fix-caps-engine).

Covers all 18 assigned findings:
L2-01, L2-02, L2-03, L1-03, L1-06, L1-12, L1-13, L2-04, L2-05, L2-09, L3-08,
L2-10, L2-15, L4-04, L4-08, L4-09, L4-11, L4-13, L4-14.
Also verifies both-direction money/blocking safety (missing/corrupt data neither
unblocks blocked users nor newly blocks healthy users).
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.error
from unittest import mock

from tests.unit.support import (
    FakeGcp,
    build_test_app,
    make_inference_entry,
    make_test_config,
    make_vertex_entry,
)
from usage_caps_api import auth, enforce_job, identity, store, timeutil
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    base as svc_base,
    caps,
    deny_capacity,
    enforcers,
    groups,
    limits,
    model_registry,
    models_catalog,
    pricing as pricing_svc,
    protection,
    rollback,
    spend_caps,
    usage as usage_svc,
    usage_events,
    user_model_rules,
    webhooks,
)

UTC = dt.timezone.utc
HUB = "test-ai-project"
ALICE = "alice@company.com"
BOB = "bob@company.com"


def _ctx(app, *, body=None, params=None, headers=None, scopes=None, **path):
    sc = frozenset(auth.ALL_SCOPES if scopes is None else scopes)
    caller = auth.Caller("admin", "admin", "api_key", sc, "admin")
    return svc_base.Ctx(app, app.config, caller, body=body, params=params, headers=headers, path_params=path)


def _push_body(entry: dict) -> dict:
    return {"message": {"data": base64.b64encode(json.dumps(entry).encode("utf-8")).decode("ascii")}}


class TestCmzCapsEngine(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access

    def tearDown(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access

    # ------------------------------------------------------------------
    # L2-01 (P0): Project Hard Cap month-end rollover deadlock & false $0 webhook
    # ------------------------------------------------------------------
    def test_l2_01_project_cap_month_rollover_lifts_without_false_zero_webhook(self):
        cfg = make_test_config(caps={"spend_caps_enabled": False, "enforcement_backend": "iam_deny"})
        app, fake_gcp = build_test_app(cfg=cfg)
        nov = dt.datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
        dec = dt.datetime(2026, 12, 1, 0, 5, 0, tzinfo=UTC)

        # Enforce project hard cap in November (bundled_fallback prices gemini-4-carbon in auto mode).
        cfg = make_test_config(
            caps={"spend_caps_enabled": False, "enforcement_backend": "iam_deny"},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        fake_gcp.log_entries.append(make_vertex_entry(
            user=ALICE, project=HUB, model="gemini-4-carbon", prompt=1_000_000, cand=500_000, ts=nov,
        ))
        fired: list[tuple[str, dict]] = []

        def fake_dispatch(_ctx, event_type, payload, **_kw):
            fired.append((event_type, dict(payload)))
            return {"delivered": 1}

        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        pcap_url = enforcers._policy_url(ap, enforcers.PROJECT_CAP_POLICY_ID)  # pylint: disable=protected-access

        with mock.patch.object(caps, "utcnow", return_value=nov), \
             mock.patch.object(spend_caps, "current_period", return_value=("2026-11", dt.datetime(2026, 11, 1, tzinfo=UTC), nov)), \
             mock.patch.object(webhooks, "dispatch_event", side_effect=fake_dispatch):
            res = spend_caps.put_project_cap(_ctx(
                app,
                body={"monthly_usd": 0.50, "action": "hard_cap", "confirm_service_account_impact": True},
                project_id=HUB,
            ))
            self.assertEqual(res["apply_result"]["state"], "ENFORCED")
            self.assertIn(pcap_url, fake_gcp.deny_policies)

        # Case A: Same-period zero records (telemetry outage/lag) -> MUST hold without firing $0 webhook or overwriting period.
        fired.clear()
        empty_ok = usage_svc.UsageResult("test")
        empty_ok.ok = True
        empty_ok.records = 0
        with mock.patch.object(caps, "utcnow", return_value=nov + dt.timedelta(hours=1)), \
             mock.patch.object(spend_caps, "current_period", return_value=("2026-11", dt.datetime(2026, 11, 1, tzinfo=UTC), nov + dt.timedelta(hours=1))), \
             mock.patch.object(webhooks, "dispatch_event", side_effect=fake_dispatch):
            same_res = spend_caps.enforce_project_caps(_ctx(app), dry_run=False, usage_res=empty_ok)
            self.assertIn(pcap_url, fake_gcp.deny_policies)
            self.assertEqual(same_res["items"][0]["state"], "ENFORCED")
            self.assertEqual([e for e, _ in fired if e == "project_cap.enforced"], [])

        # Case B: Month rolls over to December with records == 0 (new empty month) -> MUST cleanly lift expired cap!
        fired.clear()
        with mock.patch.object(caps, "utcnow", return_value=dec), \
             mock.patch.object(spend_caps, "current_period", return_value=("2026-12", dt.datetime(2026, 12, 1, tzinfo=UTC), dec)), \
             mock.patch.object(webhooks, "dispatch_event", side_effect=fake_dispatch):
            roll_res = spend_caps.enforce_project_caps(_ctx(app), dry_run=False, usage_res=empty_ok)
        self.assertNotIn(pcap_url, fake_gcp.deny_policies)
        self.assertEqual(roll_res["items"][0]["status"], "applied")
        self.assertEqual(roll_res["items"][0]["op"], "delete")
        self.assertEqual(roll_res["items"][0]["state"], "CONFIGURED")
        self.assertEqual([e for e, _ in fired if e == "project_cap.enforced"], [])
        doc, _ = app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
        self.assertNotIn("enforced_period", doc["projects"][HUB])
        self.assertNotIn("enforced_id", doc["projects"][HUB])
        self.assertEqual(doc.get("active_deny_projects") or [], [])

    # ------------------------------------------------------------------
    # L2-02 (P0): Missing pricing / FX holds blocked users AND never newly blocks healthy users
    # ------------------------------------------------------------------
    def test_l2_02_cost_cap_missing_pricing_and_fx_holds_blocked_never_blocks_healthy(self):
        cfg = make_test_config(
            caps={"enforcement_mode": "auto", "cost_cap": 1000.0},
            pricing={"source": "auto", "currency": "KRW", "bundled_fallback": False, "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)

        # Seed active cost-cap suspension for Alice (already denied in IAM), while Bob is healthy (not blocked).
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        fake_gcp.deny_policies[user_url] = enforcers.build_policy(
            {identity.principal_uri(ALICE): frozenset(["gemini_platform"])}
        )
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
            "suspensions": {
                ALICE: {
                    "source": "auto",
                    "reasons": ["cost"],
                    "blocked_at": (now - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "until": (now + dt.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "services": ["gemini_platform"],
                }
            }
        }) or d)

        # Both Alice and Bob have usage (records > 0), but pricing store has NO KRW FX rate!
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", prompt=100_000, cand=50_000, ts=now),
            make_vertex_entry(user=BOB, project=HUB, model="gemini-4-carbon", prompt=500_000, cand=200_000, ts=now),
        ])

        # Legacy cap_check path MUST return over=None when cost is None for a cost_cap.
        legacy = caps.cap_check(150_000, 1, 0, 0, cost=None, cost_cap=1000.0)
        self.assertIsNone(legacy[0])

        # Project-scoped empty slice with unconfigured pricing must also yield over=None (not 0.0 -> False).
        unconf_pricing = pricing_svc.Pricing(currency="KRW", source="auto", table=None)
        p_check = limits.Check(
            scope=HUB, dimension="cost_cap", limit=1000.0, action="block",
            source="policy", metered=frozenset(["gemini_platform"]), services=frozenset(["gemini_platform"]),
        )
        limits.run_checks([p_check], None, slice_user=usage_svc.slice_user,
                          cost_of=lambda r: pricing_svc.estimate_cost(r, unconf_pricing))
        self.assertIsNone(p_check.value)
        self.assertIsNone(p_check.over)

        # Full enforce_cycle: BOTH directions of safety!
        # 1) Alice (already blocked) MUST stay blocked (never fail-open auto-unblocked).
        # 2) Bob (healthy, never blocked) MUST NOT be newly blocked.
        caps.enforce_cycle(_ctx(app), dry_run=False)
        pol = fake_gcp.deny_policies.get(user_url) or {}
        denied_uris = {
            u for r in (pol.get("rules") or [])
            for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])
        }
        self.assertIn(identity.principal_uri(ALICE), denied_uris)
        self.assertNotIn(identity.principal_uri(BOB), denied_uris)

    # ------------------------------------------------------------------
    # L2-03 (P0): Store rejects valid non-dict JSON instead of coercing to {}
    # ------------------------------------------------------------------
    def test_l2_03_store_rejects_non_dict_json_both_backends(self):
        non_dict_payloads = ["null", "[]", '"corrupted"', "0", "true"]

        with tempfile.TemporaryDirectory() as tmp:
            fb = store.FileBackend(tmp)
            for idx, payload in enumerate(non_dict_payloads):
                name = "bad_%d" % idx
                with open(os.path.join(tmp, name + ".json"), "w", encoding="utf-8") as fh:
                    fh.write(payload)
                with self.assertRaises(store.StoreError, msg="FileBackend accepted %s" % payload):
                    fb.load(name)

        class _FakeGcsClient:
            def __init__(self, body_bytes: bytes):
                self._body = body_bytes

            def request(self, _method, _url, **_kw):
                return self._body, {"x-goog-generation": "42"}

        for payload in non_dict_payloads:
            gb = store.GcsBackend(_FakeGcsClient(payload.encode("utf-8")), "bucket", "prefix", lambda: None)
            with self.assertRaises(store.StoreError, msg="GcsBackend accepted %s" % payload):
                gb.load("user_caps")

    # ------------------------------------------------------------------
    # L1-03 (P0): Debounced RPM GCS flushes, O(1) indices, non-blocking warm snapshot
    # ------------------------------------------------------------------
    def test_l1_03_usage_events_debounced_rpm_o1_index_nonblocking_snapshot(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 100}], "on_violation": "block_service",
            },
        }) or d)

        rpm_mutates = 0
        orig_mutate = app.store.mutate

        def counting_mutate(name, fn, *args, **kwargs):
            nonlocal rpm_mutates
            if name.startswith(usage_events.RPM_WINDOW_DOC):
                rpm_mutates += 1
            return orig_mutate(name, fn, *args, **kwargs)

        app.store.mutate = counting_mutate

        # Send 25 concurrent burst events inside 1 flush window -> group-commit coalesces into <=2 GCS writes
        # (NOT 25!) AND every event is durably persisted BEFORE handle_usage_event returns 200!
        with mock.patch.object(usage_events, "RPM_FLUSH_INTERVAL_SECONDS", 0.15), \
             mock.patch.object(caps, "utcnow", return_value=now), \
             mock.patch.object(user_model_rules, "utcnow", return_value=now):
            errors: list[Exception] = []

            def _send(idx: int):
                try:
                    entry = make_inference_entry(
                        ALICE, project=HUB, model="gemini-4-carbon",
                        ts=now + dt.timedelta(milliseconds=idx * 5), insert_id="burst-%d" % idx,
                    )
                    usage_events.handle_usage_event(_ctx(app, body=_push_body(entry)))
                except Exception as exc:  # pylint: disable=broad-except
                    errors.append(exc)

            threads = [threading.Thread(target=_send, args=(i,)) for i in range(25)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)
            self.assertEqual(errors, [])

        self.assertLessEqual(rpm_mutates, 2, "concurrent burst must group-commit, not 1 GCS write per event")
        doc, _ = app.store.load(usage_events.TRACKER.rpm_doc_name, fresh=True)
        self.assertEqual(len(doc["u"][ALICE]), 25)

        # O(1) per-person and per-project indices exist and return exact subsets without full scan.
        self.assertEqual(len(usage_events.TRACKER.items_for_people([ALICE])), 25)
        self.assertEqual(len(usage_events.TRACKER.items_for_project(HUB)), 25)
        self.assertEqual(usage_events.TRACKER.items_for_project("other-project"), [])

        # Non-blocking warm snapshot refresh: stale warm snap returns immediately while background thread refreshes.
        stale_at = now - dt.timedelta(seconds=usage_events.SNAPSHOT_TTL.total_seconds() + 5)
        usage_events.TRACKER.snap = usage_events.TRACKER._build_snap(  # pylint: disable=protected-access
            stale_at, {"users": [{"email": ALICE, "requests": 1}]}, {"usage": None},
        )
        self.assertIn(ALICE, usage_events.TRACKER.snap["users_by_email"])
        gate = threading.Event()
        entered = threading.Event()

        def slow_compute(_ctx_arg):
            entered.set()
            gate.wait(timeout=2.0)
            return {"users": [{"email": ALICE, "requests": 2}]}, {"usage": None}

        with mock.patch.object(caps, "compute_caps_status", side_effect=slow_compute):
            t0 = time.monotonic()
            snap = usage_events.TRACKER.snapshot(_ctx(app), now)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.25, "warm refresh blocked caller behind snap_lock")
            self.assertEqual(snap["users_by_email"][ALICE]["requests"], 1)
            self.assertTrue(entered.wait(timeout=1.0))
            gate.set()

    # ------------------------------------------------------------------
    # L1-06 (P1): Parallel tag bindings & incremental checkpoint preservation
    # ------------------------------------------------------------------
    def test_l1_06_deny_capacity_parallel_tags_and_checkpoint_preservation(self):
        projects = ["proj-%02d" % i for i in range(16)]
        cfg = make_test_config(
            workspace={"project_id": projects[0], "projects": projects[1:], "org_id": "123456789012"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)

        def slow_crm_handler(method, url, params, body):
            if "tagKeys/namespaced" in url:
                return {"name": "tagKeys/9001"}
            if "/tagValues" in url and method == "GET":
                return {"tagValues": [{"shortName": p, "name": "tagValues/91%02d" % i} for i, p in enumerate(projects)]}
            if "/projects/" in url and method == "GET":
                pid = url.rsplit("/projects/", 1)[-1]
                idx = projects.index(pid) if pid in projects else 0
                return {"name": "projects/%d" % (100000000000 + idx), "projectId": pid}
            if "tagBindings" in url:
                time.sleep(0.035)
                if method == "GET":
                    return {"tagBindings": []}
                if method == "POST":
                    parent = (body or {}).get("parent", "")
                    return {"name": "operations/op-1", "done": True, "response": {"name": "tagBindings/" + parent}}
            return None

        fake_gcp.rest_handlers.append((lambda m, u, p, b: "cloudresourcemanager.googleapis.com" in u, slow_crm_handler))
        t0 = time.monotonic()
        tagged = deny_capacity.ensure_tags(_ctx(app), projects)
        elapsed = time.monotonic() - t0
        # 16 projects * (GET + POST) * 35ms serial = ~1.12s; parallel 8 workers completes well under 0.55s!
        self.assertLess(elapsed, 0.55, "ensure_tags appears serial (%.2fs)" % elapsed)
        self.assertEqual(len(tagged), 16)

        # Incremental checkpoint preservation when a later project fails mid-run!
        app2, fake_gcp2 = build_test_app(cfg=cfg)
        calls = {"n": 0}
        calls_lock = threading.Lock()

        def partial_fail_handler(method, url, params, body):
            if "tagKeys/namespaced" in url:
                return {"name": "tagKeys/9001"}
            if "/tagValues" in url and method == "GET":
                return {"tagValues": [{"shortName": p, "name": "tagValues/91%02d" % i} for i, p in enumerate(projects)]}
            if "/projects/" in url and method == "GET":
                pid = url.rsplit("/projects/", 1)[-1]
                idx = projects.index(pid) if pid in projects else 0
                return {"name": "projects/%d" % (100000000000 + idx), "projectId": pid}
            if "tagBindings" in url:
                with calls_lock:
                    calls["n"] += 1
                    cur = calls["n"]
                if method == "GET":
                    return {"tagBindings": []}
                if method == "POST":
                    parent = (body or {}).get("parent", "")
                    if "100000000014" in parent:
                        time.sleep(0.06)
                        raise RuntimeError("simulated mid-run crash")
                    return {"name": "operations/op-%d" % cur, "done": True, "response": {"name": "tagBindings/" + parent}}
            return None

        fake_gcp2.rest_handlers.append((lambda m, u, p, b: "cloudresourcemanager.googleapis.com" in u, partial_fail_handler))
        with self.assertRaises(RuntimeError):
            deny_capacity.ensure_tags(_ctx(app2), projects, checkpoint_batch=4)
        persisted = deny_capacity.layout_doc(_ctx(app2))
        # Completed bindings MUST have been incrementally checkpointed / flushed on crash instead of lost!
        self.assertGreaterEqual(len(persisted.get("tags") or {}), 4)

    # ------------------------------------------------------------------
    # L1-12 (P1): Direct enforce_cycle lease guard, heartbeat renewal, webhook dedupe
    # ------------------------------------------------------------------
    def test_l1_12_direct_enforce_cycle_lease_heartbeat_and_webhook_dedupe(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto", "request_cap": 1})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        fake_gcp.log_entries.append(make_vertex_entry(user=ALICE, project=HUB, ts=now))

        # Another active holder owns the lease -> direct enforce_cycle MUST skip (non-overlapping)!
        t_start = time.time()
        self.assertTrue(enforce_job.acquire_lease(app.store, "other-worker", now=t_start))
        res = caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertFalse(res.get("executed"))
        self.assertEqual(res.get("result"), "coalesced")

        # renew_lease extends active lease and detects theft.
        before_doc, _ = app.store.load(enforce_job.LEASE_DOC, fresh=True)
        self.assertTrue(enforce_job.renew_lease(app.store, "other-worker", now=t_start + 100.0))
        after_doc, _ = app.store.load(enforce_job.LEASE_DOC, fresh=True)
        self.assertGreater(after_doc["expires_at"], before_doc["expires_at"])
        self.assertFalse(enforce_job.renew_lease(app.store, "wrong-holder", now=t_start + 110.0))

        # Heartbeat daemon thread starts, renews, and stops cleanly via context manager.
        with enforce_job._LeaseHeartbeat(app.store, "other-worker", interval=0.05) as hb:  # pylint: disable=protected-access
            time.sleep(0.14)
        self.assertGreaterEqual(hb.renewals, 1)
        self.assertFalse(hb.lost.is_set())

        # Webhook transition deduplication: identical dedupe_key delivered only once across retries/cycles.
        sent: list[dict] = []

        def fake_sender(_url, body, _headers):
            sent.append(json.loads(body.decode("utf-8")))
            return 200

        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [{
                "id": "wh_dedupe1", "name": "Ops", "url": "https://hooks.example.com/ops",
                "events": ["user.blocked"], "enabled": True, "secret": "whsec_test_1234",
            }]
        }) or d)
        item = ("user.blocked", {"email": ALICE, "trigger": "scheduled_cycle"}, "cycle:block:alice:2026-12:v1")
        with mock.patch.object(webhooks, "_default_sender", side_effect=fake_sender):
            r1 = webhooks.dispatch_events_batch(_ctx(app), [item])
            r2 = webhooks.dispatch_events_batch(_ctx(app), [item])
        self.assertTrue(r1[0][0]["delivered"])
        self.assertTrue(r2[0][0].get("deduplicated"))
        self.assertFalse(r2[0][0]["delivered"])
        self.assertEqual(len(sent), 1)

    # ------------------------------------------------------------------
    # L1-13 (P2): >25-project projects-mode gap surfaced + strict_coverage + exception limit + pageSize=500
    # ------------------------------------------------------------------
    def test_l1_13_over_25_projects_surface_omitted_and_strict_coverage(self):
        projects = ["proj-%02d" % i for i in range(27)]
        cfg = make_test_config(workspace={"project_id": projects[0], "projects": projects[1:], "org_id": ""})
        app, fake_gcp = build_test_app(cfg=cfg)
        ctx = _ctx(app)

        st = enforcers.read_state(ctx, fresh=True)
        self.assertEqual(len(st.attachments), enforcers.MAX_PROJECT_DENY_ATTACHMENTS)
        self.assertEqual(len(st.omitted_project_ids), 2)
        self.assertTrue(any(w.get("code") == "incomplete_deny_coverage" for w in ctx.warnings))

        # strict_coverage=True refuses partial enforcement when projects are omitted.
        app.store.mutate(caps.POLICY_DOC, lambda d: d.update({
            "policy": {"enforcement_mode": "auto", "request_cap": 1, "strict_coverage": True},
        }) or d)
        fake_gcp.log_entries.append(make_vertex_entry(user=ALICE, project=projects[0], ts=dt.datetime.now(UTC)))
        res = caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertEqual(res.get("omitted_projects"), 2)
        g1 = next(g for g in (res.get("gates") or []) if g.get("id") == "G1_POLICY_READABLE")
        self.assertEqual(len(g1.get("omitted_project_ids") or []), 2)
        self.assertEqual(g1["status"], "fail")
        self.assertIn("remediation", g1)
        self.assertTrue((res.get("plan") or {}).get("aborted"))
        self.assertEqual(fake_gcp.deny_policies, {})

        # apply_project_cap rejects >2500 exceptionPrincipals before sending failing RPC (and warns at >=200).
        too_many = frozenset("principal://goog/subject/u%d@company.com" % i for i in range(2505))
        pc_res = enforcers.apply_project_cap(ctx, projects[0], ["gemini_platform"], too_many, dry_run=False)
        self.assertEqual(pc_res["status"], "failed")
        self.assertEqual(pc_res["error"], "project_cap_exception_limit_exceeded")
        self.assertIn("remediation", pc_res)

        # _measure_foreign_principals requests pageSize=500.
        captured_params: list[dict] = []

        def list_policies_handler(method, url, params, _body):
            if method == "GET" and "/denypolicies" in url and not url.endswith(enforcers.DEFAULT_POLICY_ID):
                captured_params.append(dict(params or {}))
                return {"policies": []}
            return None

        fake_gcp.rest_handlers.append((lambda m, u, p, b: "/denypolicies" in u and m == "GET", list_policies_handler))
        deny_capacity._measure_foreign_principals(  # pylint: disable=protected-access
            ctx, "cloudresourcemanager.googleapis.com/projects/%s" % projects[0], enforcers.DEFAULT_POLICY_ID,
        )
        self.assertTrue(captured_params and captured_params[0].get("pageSize") == 500)

    # ------------------------------------------------------------------
    # L2-04 (P1): Mixed-model partial cost no bypass + configurable fallback + bundled Day-1 catalog
    # ------------------------------------------------------------------
    def test_l2_04_mixed_model_partial_cost_no_bypass_and_bundled_fallback(self):
        # 1) Bundled offline fallback loads current-gen models (ZERO 2.5/3.5/3.8) when catalog is empty.
        self.assertTrue(pricing_svc.BUNDLED_FALLBACK_PRICES)
        for model_key in pricing_svc.BUNDLED_FALLBACK_PRICES:
            for legacy in ("2.5", "3.5", "3.8"):
                self.assertNotIn(legacy, model_key, "legacy model %s in bundled fallback" % model_key)

        cfg = make_test_config(pricing={"source": "auto", "currency": "USD", "model_overrides": []})
        app, fake_gcp = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        tbl = pricing_svc.build_price_table(ctx, "USD")
        self.assertTrue(tbl.fallback)
        self.assertIn("gemini-4-neon", tbl.prices)
        self.assertIn("gemini-helium", tbl.prices)
        self.assertEqual(tbl.prices["gemini-helium"]["source"], "bundled_fallback")

        # Live/synced catalog immediately supersedes bundled fallback.
        app.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-27T00:00:00Z",
            "models": {"gemini-4-carbon": {"input": 0.50, "output": 3.00}},
        }) or d)
        tbl_synced = pricing_svc.build_price_table(_ctx(app), "USD")
        self.assertFalse(tbl_synced.fallback)
        self.assertEqual(tbl_synced.prices["gemini-4-carbon"]["source"], "official_sku")

        # 2) Mixed-model usage (known $0.0015 + 100M tokens unknown 'zeta-unknown-9'):
        #    NEVER discard partial=True -> blocked user is HELD, healthy user is NOT newly blocked!
        pricing = pricing_svc.resolve_pricing(_ctx(app))
        mixed_rec = {
            "requests": 2, "total_tokens": 100_001_000,
            "by_model": {
                "gemini-4-carbon": {"requests": 1, "input_tokens": 600, "output_tokens": 400, "total_tokens": 1000},
                "zeta-unknown-9": {"requests": 1, "input_tokens": 50_000_000, "output_tokens": 50_000_000, "total_tokens": 100_000_000},
            },
            "by_surface": {"gemini_platform": {
                "requests": 2, "total_tokens": 100_001_000,
                "by_model": {
                    "gemini-4-carbon": {"requests": 1, "input_tokens": 600, "output_tokens": 400, "total_tokens": 1000},
                    "zeta-unknown-9": {"requests": 1, "input_tokens": 50_000_000, "output_tokens": 50_000_000, "total_tokens": 100_000_000},
                },
            }},
        }
        est, is_partial = pricing_svc.estimate_cost(mixed_rec, pricing)
        self.assertIsNotNone(est)
        self.assertTrue(is_partial)
        self.assertEqual(pricing_svc.unpriced_models(mixed_rec, pricing), ["zeta-unknown-9"])

        chk = limits.Check(
            scope=limits.ALL, dimension="cost_cap", limit=1.0, action="block",
            source="policy", metered=frozenset(["gemini_platform"]), services=frozenset(["gemini_platform"]),
        )
        limits.run_checks([chk], mixed_rec, slice_user=usage_svc.slice_user,
                          cost_of=lambda r: pricing_svc.estimate_cost(r, pricing))
        self.assertTrue(chk.partial)
        self.assertFalse(chk.over, "partial cost below cap with no same-period prior block must not falsely block")

        # Same period when a previously-priced model loses its price (`zeta-unknown-9`) -> MUST hold!
        chk_hold = limits.Check(
            scope=limits.ALL, dimension="cost_cap", limit=1.0, action="block",
            source="policy", metered=frozenset(["gemini_platform"]), services=frozenset(["gemini_platform"]),
        )
        limits.run_checks(
            [chk_hold], mixed_rec, slice_user=usage_svc.slice_user,
            cost_of=lambda r: pricing_svc.estimate_cost(r, pricing),
            recorded_cost_of=lambda _c: {"cost": 1.50, "priced_models": ["zeta-unknown-9"]},
            models_of=lambda part: (pricing_svc.priced_models(part, pricing), pricing_svc.unpriced_models(part, pricing)),
            same_period=True, is_rolling=False,
        )
        self.assertTrue(chk_hold.partial)
        self.assertTrue(chk_hold.over)

        # When known portion ALREADY exceeds cap ($0.01 >= $0.001), over MUST be True!
        chk_small = limits.Check(
            scope=limits.ALL, dimension="cost_cap", limit=0.001, action="block",
            source="policy", metered=frozenset(["gemini_platform"]), services=frozenset(["gemini_platform"]),
        )
        limits.run_checks([chk_small], mixed_rec, slice_user=usage_svc.slice_user,
                          cost_of=lambda r: pricing_svc.estimate_cost(r, pricing))
        self.assertTrue(chk_small.over)

        # 3) Configurable unknown-model fallback rate IS honored under source='auto'.
        cfg_fb = make_test_config(pricing={
            "source": "auto", "currency": "USD",
            "input_price_per_million": 2.0, "output_price_per_million": 8.0, "model_overrides": [],
        })
        app_fb, _ = build_test_app(cfg=cfg_fb)
        p_fb = pricing_svc.resolve_pricing(_ctx(app_fb))
        pin, pout, ok_flag = p_fb.price("zeta-unknown-9")
        self.assertEqual((pin, pout, ok_flag), (2.0, 8.0, True))

        # 4) spend_caps._project_spend_in_currency preserves partial_out!
        partial_pids: set[str] = set()
        spend_map = spend_caps._project_spend_in_currency(  # pylint: disable=protected-access
            _ctx(app), {"currency": "USD"}, {HUB: mixed_rec}, "USD", partial_out=partial_pids,
        )
        self.assertIn(HUB, partial_pids)
        self.assertIsNotNone(spend_map[HUB])

    # ------------------------------------------------------------------
    # L2-05 (P1): models_catalog TIERS includes helium & current-gen tiers
    # ------------------------------------------------------------------
    def test_l2_05_models_catalog_parses_helium_and_gen4_tiers(self):
        parsed = models_catalog.parse_sku("Gemini Helium Text Input Token", service="Vertex AI")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["key"], "gemini-helium")
        for sku_desc, expected in (
            ("Gemini 4 Neon Input Text Token", "gemini-4-neon"),
            ("Gemini 4 Hydrogen Output Text Token", "gemini-4-hydrogen"),
            ("Gemini 4 Carbon Text Input Token", "gemini-4-carbon"),
        ):
            hit = models_catalog.parse_sku(sku_desc, service="Vertex AI")
            self.assertIsNotNone(hit, sku_desc)
            self.assertEqual(hit["key"], expected)

    # ------------------------------------------------------------------
    # L2-09 (P1) & L3-08: Persistent GCS Webhook DLQ + replay + HTTPError URL redaction
    # ------------------------------------------------------------------
    def test_l2_09_and_l3_08_webhook_dlq_replay_and_http_error_url_redaction(self):
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [{
                "id": "wh_dlq1", "name": "Pager", "url": "https://hooks.example.com/alerts?token=supersecret",
                "events": ["user.blocked"], "enabled": True, "secret": "whsec_dlq_secret_1",
            }]
        }) or d)

        # 1) Delivery failure -> critical one-shot event lands in GCS DLQ.
        def fail_sender(_url, _body, _headers):
            raise urllib.error.HTTPError(
                "https://hooks.example.com/alerts", 500, "Internal Server Error", None, None,
            )

        with mock.patch.object(webhooks, "_default_sender", side_effect=fail_sender), \
             mock.patch.object(webhooks, "RETRY_BACKOFF_SECONDS", ()):
            res = webhooks.dispatch_event(_ctx(app), "user.blocked", {"email": ALICE, "trigger": "manual"})
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].get("status"), 500)

        dlq_list = webhooks.list_dead_letters(app.store)
        self.assertEqual(dlq_list["total"], 1)
        entry_id = dlq_list["data"][0]["id"]
        self.assertEqual(dlq_list["data"][0]["event"], "user.blocked")
        # Secret query string must never appear in DLQ view!
        self.assertNotIn("supersecret", json.dumps(dlq_list))

        # 2) Admin handler list & replay succeed once endpoint recovers!
        listed_http = webhooks.handle_list_dead_letters(_ctx(app))
        self.assertEqual(listed_http["total"], 1)

        replayed_bodies: list[dict] = []

        def ok_sender(_url, body, _headers):
            replayed_bodies.append(json.loads(body.decode("utf-8")))
            return 200

        with mock.patch.object(webhooks, "_default_sender", side_effect=ok_sender):
            rep = webhooks.handle_replay_dead_letters(_ctx(app, body={"ids": [entry_id]}))
        self.assertEqual(rep["delivered"], 1)
        self.assertEqual(rep["failed"], 0)
        self.assertEqual(rep["remaining"], 0)
        self.assertEqual(len(replayed_bodies), 1)
        self.assertEqual(webhooks.list_dead_letters(app.store)["total"], 0)

        # 3) L3-08: open_pinned_https redacts query/userinfo in HTTPError.filename/url!
        fake_resp = mock.MagicMock()
        fake_resp.status = 403
        fake_resp.reason = "Forbidden"
        fake_resp.headers = {}

        fake_conn = mock.MagicMock()
        fake_conn.sock = None
        fake_conn.getresponse.return_value = fake_resp

        secret_url = "https://hooks.example.com/hook?api_key=leak_me_not&token=topsecret"
        with mock.patch.object(webhooks.config, "resolve_public_ips", return_value=(["93.184.216.34"], "")), \
             mock.patch.object(webhooks, "_PinnedHTTPSConnection", return_value=fake_conn):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                webhooks.open_pinned_https(secret_url, method="POST", body=b"{}")
        err_text = "%s %s" % (caught.exception.url, caught.exception)
        self.assertNotIn("topsecret", err_text)
        self.assertNotIn("leak_me_not", err_text)
        self.assertIn("https://hooks.example.com/***", err_text)

    # ------------------------------------------------------------------
    # L2-10 (P1): Rolling-window auto-restore resolves permanent deadlock safely
    # ------------------------------------------------------------------
    def test_l2_10_rolling_window_aged_out_auto_restores_without_deadlock(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto", "token_cap": 1000})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access

        app.store.mutate(caps.POLICY_DOC, lambda d: d.update({
            "policy": {"enforcement_mode": "auto", "window": "rolling", "period": "daily", "token_cap": 1000},
        }) or d)

        def _seed_susp(hours_ago: float):
            fake_gcp.deny_policies[user_url] = enforcers.build_policy(
                {identity.principal_uri(ALICE): frozenset(["gemini_platform"])}, etag="etag-roll-1",
            )
            app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
                "suspensions": {
                    ALICE: {
                        "source": "auto",
                        "reasons": ["tokens"],
                        "since": (now - dt.timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "until": None,
                        "services": ["gemini_platform"],
                    }
                }
            }) or d)

        # Case A: Not yet aged out (only 6h < 24h) with records=0 -> MUST HOLD (prevents premature unblock!).
        _seed_susp(hours_ago=6)
        with mock.patch.object(caps, "utcnow", return_value=now):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertIn(user_url, fake_gcp.deny_policies)

        # Case B: Aged out (26h > 24h), healthy zero-record rolling window -> MUST auto-restore!
        _seed_susp(hours_ago=26)
        with mock.patch.object(caps, "utcnow", return_value=now):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertNotIn(user_url, fake_gcp.deny_policies)
        doc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertNotIn(ALICE, doc.get("suspensions") or {})

    # ------------------------------------------------------------------
    # L2-15 (P2): timeutil logs warning on unknown TZ fallback & maps legacy aliases
    # ------------------------------------------------------------------
    def test_l2_15_timeutil_logs_warning_on_unknown_tz_and_maps_legacy_aliases(self):
        with self.assertLogs("usage_caps_api.timeutil", level="WARNING") as logs:
            z = timeutil.get_zone("Mars/Olympus_Mons")
        self.assertEqual(z, UTC)
        self.assertTrue(any("Mars/Olympus_Mons" in msg for msg in logs.output))

        rok = timeutil.get_zone("ROK")
        self.assertEqual(rok.utcoffset(dt.datetime(2026, 12, 27)), dt.timedelta(hours=9))
        us_east = timeutil.get_zone("US/Eastern")
        self.assertNotEqual(us_east, UTC)

    # ------------------------------------------------------------------
    # L4-04 (P2): model_registry uses regional Vertex AI endpoint when configured
    # ------------------------------------------------------------------
    def test_l4_04_model_registry_regional_vertex_endpoint(self):
        cfg = make_test_config(models={"catalog_location": "asia-northeast3", "publishers": ["google"]})
        app, fake_gcp = build_test_app(cfg=cfg)
        url = model_registry.publisher_models_url(_ctx(app), "google")
        self.assertEqual(url, "https://asia-northeast3-aiplatform.googleapis.com/v1beta1/publishers/google/models")

        called_urls: list[str] = []

        def regional_handler(method, req_url, _params, _body):
            if "aiplatform.googleapis.com" in req_url:
                called_urls.append(req_url)
                return {"publisherModels": [{"name": "publishers/google/models/gemini-4-neon"}]}
            return None

        fake_gcp.rest_handlers.append((lambda m, u, p, b: "aiplatform.googleapis.com" in u, regional_handler))
        found = model_registry.discover(_ctx(app))
        self.assertGreaterEqual(found.get("discovered", 0), 1)
        self.assertTrue(any(u.startswith("https://asia-northeast3-aiplatform.googleapis.com/") for u in called_urls))

        # Regional vertex_logging_endpoint also routes Model Garden discovery to that region.
        cfg_vle = make_test_config(caps={"vertex_logging_endpoint": "https://europe-west4-aiplatform.googleapis.com/v1beta1"})
        app_vle, _ = build_test_app(cfg=cfg_vle)
        self.assertEqual(
            model_registry.publisher_models_url(_ctx(app_vle), "google"),
            "https://europe-west4-aiplatform.googleapis.com/v1beta1/publishers/google/models",
        )

        # Explicit global stays global.
        cfg_global = make_test_config(models={"catalog_location": "global"})
        app_g, _ = build_test_app(cfg=cfg_global)
        self.assertEqual(
            model_registry.publisher_models_url(_ctx(app_g), "google"),
            "https://aiplatform.googleapis.com/v1beta1/publishers/google/models",
        )

    # ------------------------------------------------------------------
    # L4-08 (P1) + #314: Case-sensitive WIF subjects (never merge/drop) + v1.11.1 upgrade compat
    # ------------------------------------------------------------------
    def test_l4_08_groups_preserve_wif_casing_while_deduping_google_emails(self):
        cfg = make_test_config()
        app, fake_gcp = build_test_app(cfg=cfg)
        wif_upper = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/User.Alice@Example.COM"
        wif_lower = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/user.alice@example.com"
        res = groups.create_group(_ctx(app, body={
            "id": "entra-team",
            "name": "Entra Team",
            "members": [wif_upper, wif_lower, "Bob.Smith@Company.COM", "bob.smith@company.com"],
        }))
        k_upper = identity.person_key(wif_upper)
        k_lower = identity.person_key(wif_lower)
        # Distinct case WIF subjects MUST stay separate (never merged or dropped); Google emails stay case-insensitive.
        self.assertNotEqual(k_upper, k_lower)
        self.assertNotEqual(identity.uid_for(wif_upper), identity.uid_for(wif_lower))
        self.assertNotEqual(
            webhooks.threshold_dedupe_key(wif_upper, "2026-12-01", 80),
            webhooks.threshold_dedupe_key(wif_lower, "2026-12-01", 80),
        )
        self.assertIn(k_upper, res["effective_members"])
        self.assertIn(k_lower, res["effective_members"])
        self.assertEqual(res["effective_members"].count("bob.smith@company.com"), 1)
        self.assertEqual((res.get("raw_principals") or {}).get(k_upper), wif_upper)

        # Blocking the group MUST write BOTH case-distinct WIF principals into IAM Deny!
        gid = res["id"]
        groups.block_group(_ctx(app, body={"reason": "test", "services": ["gemini_platform"]}, group_id=gid))
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        pol = fake_gcp.deny_policies.get(user_url) or {}
        denied_uris = {
            u for r in (pol.get("rules") or [])
            for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])
        }
        self.assertIn(wif_upper, denied_uris)
        self.assertIn(wif_lower, denied_uris)

    def test_l4_08_v1111_lowercased_wif_state_upgrades_without_cap_loss_or_stale_deny(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        wif_real = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/Alice.Smith"
        wif_real_key = identity.person_key(wif_real)
        wif_legacy_key = identity.workforce_legacy_key(wif_real_key)
        wif_legacy_deny = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/alice.smith"
        self.assertIsNotNone(wif_legacy_key)

        # Simulate an upgraded v1.11.1 user_caps.json holding a lowercased WIF rule + stale lowercase Deny entry!
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        fake_gcp.deny_policies[user_url] = enforcers.build_policy(
            {wif_legacy_deny: frozenset(["gemini_platform"])}, etag="etag-v1111",
        )
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
            "rules": {
                wif_legacy_key: {
                    "email": wif_legacy_key, "type": "limit", "request_cap": 1,
                    "on_limit": "block", "services": ["gemini_platform"],
                }
            },
            "suspensions": {
                wif_legacy_key: {
                    "email": wif_legacy_key, "source": "auto", "reasons": ["requests"],
                    "since": (now - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "until": (now + dt.timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "services": ["gemini_platform"],
                }
            },
        }) or d)

        # Live telemetry reports the real mixed-case WIF subject Alice.Smith exceeding request_cap=1!
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=wif_real, project=HUB, model="gemini-4-carbon", ts=now),
            make_vertex_entry(user=wif_real, project=HUB, model="gemini-4-carbon", ts=now + dt.timedelta(seconds=1)),
        ])

        caps.enforce_cycle(_ctx(app), dry_run=False)
        pol = fake_gcp.deny_policies.get(user_url) or {}
        denied_uris = {
            u for r in (pol.get("rules") or [])
            for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])
        }
        # Real mixed-case principal MUST inherit the cap & be denied; stale lowercased Deny entry MUST be removed!
        self.assertIn(wif_real, denied_uris)
        self.assertNotIn(wif_legacy_deny, denied_uris)
        doc_after, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertIn(wif_real_key, doc_after.get("rules") or {})
        self.assertNotIn(wif_legacy_key, doc_after.get("rules") or {})
        self.assertIn(wif_real_key, doc_after.get("suspensions") or {})
        self.assertNotIn(wif_legacy_key, doc_after.get("suspensions") or {})

    # ------------------------------------------------------------------
    # L4-09 (P1): identity allows Entra B2B #EXT# and Okta/Auth0 pipe |
    # ------------------------------------------------------------------
    def test_l4_09_identity_allows_entra_ext_hash_and_okta_pipe(self):
        self.assertIn("#", identity.LABEL_SAFE_PUNCT)
        self.assertIn("|", identity.LABEL_SAFE_PUNCT)
        entra_b2b = "alice_partner.example#EXT#@tenant.example"
        okta_sub = "auth0|507f1f77bcf86cd799439011"
        self.assertIsNotNone(re.fullmatch(identity.principal_label_regex(entra_b2b), entra_b2b))
        self.assertIsNotNone(re.fullmatch(identity.principal_label_regex(okta_sub), okta_sub))
        wif_entra = "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/" + entra_b2b
        wif_okta = "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/" + okta_sub
        self.assertEqual(identity.principal_uri(wif_entra), wif_entra)
        self.assertEqual(identity.principal_uri(wif_okta), wif_okta)

    # ------------------------------------------------------------------
    # L4-11 (P1): groups filter nested sub-groups & warn on >5000 truncation
    # ------------------------------------------------------------------
    def test_l4_11_groups_filters_nested_subgroups_and_warns_5000_truncation(self):
        cfg = make_test_config()
        app, fake_gcp = build_test_app(cfg=cfg)
        ctx = _ctx(app)

        def ci_handler(method, url, _params, _body):
            if "searchTransitiveMemberships" in url:
                return {
                    "memberships": [
                        {"member": "groups/nested-sub-1", "preferredMemberKey": [{"id": "nested-team@company.com"}]},
                        {"member": "users/1", "preferredMemberKey": [{"id": "u1@company.com"}]},
                        {"member": "users/2", "preferredMemberKey": [{"id": "u2@company.com"}]},
                        {"member": "users/3", "preferredMemberKey": [{"id": "u3@company.com"}]},
                        {"member": "users/4", "preferredMemberKey": [{"id": "u4@company.com"}]},
                    ],
                }
            return None

        fake_gcp.rest_handlers.append((lambda m, u, p, b: "cloudidentity.googleapis.com" in u, ci_handler))
        meta: dict = {}
        with mock.patch.object(groups, "MAX_MEMBERS", 3):
            members = groups._ci_members_for_resource(ctx, "groups/root-1", "root@company.com", meta=meta)  # pylint: disable=protected-access
        self.assertNotIn("nested-team@company.com", members)
        self.assertEqual(len(members), 3)
        self.assertTrue(meta.get("truncated"))
        self.assertTrue(any(w.get("code") == "group_membership_truncated" for w in ctx.warnings))

    # ------------------------------------------------------------------
    # L4-13 (P1): Project hard caps exempt org/cross-project Google agents & 409 with subjects=false
    # ------------------------------------------------------------------
    def test_l4_13_project_hard_cap_exempts_org_cross_project_agents_and_409_when_subjects_off(self):
        # Part A: With ORG_ID configured:
        # - On <=25 projects with default service_accounts='block', uses v1.11.1-compatible per-project ServiceAgent
        #   sets (target + peer workspace projects) so rollback to v1.11.1 stays readable/liftable (G2E-03).
        # - With explicit org_service_agent_exception=True (or >25 projects / service_accounts='exempt'), includes
        #   organizations/{org}/type/ServiceAgent (never organizations/{org}/type/ServiceAccount when block).
        cfg_org = make_test_config(workspace={"project_id": HUB, "projects": ["peer-proj-1"], "org_id": "123456789012"})
        app_org, _ = build_test_app(cfg=cfg_org)
        with mock.patch.object(spend_caps, "_project_number_or_none",
                               side_effect=lambda _c, p: "111" if p == HUB else "222"):
            excs_compat = spend_caps._protected_exceptions(  # pylint: disable=protected-access
                _ctx(app_org), {}, project=HUB, exempt_accounts=False,
            )
            excs_org = spend_caps._protected_exceptions(  # pylint: disable=protected-access
                _ctx(app_org), {"org_service_agent_exception": True}, project=HUB, exempt_accounts=False,
            )
        self.assertIn("principalSet://cloudresourcemanager.googleapis.com/projects/111/type/ServiceAgent", excs_compat)
        self.assertIn("principalSet://cloudresourcemanager.googleapis.com/projects/222/type/ServiceAgent", excs_compat)
        self.assertNotIn(
            "principalSet://cloudresourcemanager.googleapis.com/organizations/123456789012/type/ServiceAgent",
            excs_compat,
        )
        self.assertIn(
            "principalSet://cloudresourcemanager.googleapis.com/organizations/123456789012/type/ServiceAgent",
            excs_org,
        )
        self.assertNotIn(
            "principalSet://cloudresourcemanager.googleapis.com/organizations/123456789012/type/ServiceAccount",
            excs_org,
        )

        # Part B: Without ORG_ID -> cross-project Google service agent observed in usage is exempted, customer SA is not.
        cfg_no_org = make_test_config(workspace={"project_id": HUB, "org_id": ""})
        app_no, _ = build_test_app(cfg=cfg_no_org)
        cross_agent = "service-999999999999@gcp-sa-aiplatform.iam.gserviceaccount.com"
        cust_sa = "app-worker@test-ai-project.iam.gserviceaccount.com"
        ur = usage_svc.UsageResult("test")
        ur.ok = True
        ur.users = {
            cross_agent: {"by_project": {HUB: {"requests": 2}}},
            cust_sa: {"by_project": {HUB: {"requests": 2}}},
        }
        excs_no = spend_caps._protected_exceptions(  # pylint: disable=protected-access
            _ctx(app_no), {}, project=HUB, exempt_accounts=False, usage_res=ur,
        )
        self.assertIn(identity.principal_uri(cross_agent), excs_no)
        self.assertNotIn(identity.principal_uri(cust_sa), excs_no)

        # Part C: Under default SERVICE_ACCOUNT_SUBJECTS=false, PUT project hard cap MUST return 409 without confirm!
        with mock.patch.dict(os.environ, {"SERVICE_ACCOUNT_SUBJECTS": "false"}):
            with self.assertRaises(ApiError) as caught:
                spend_caps.put_project_cap(_ctx(
                    app_no, body={"monthly_usd": 10.0, "action": "hard_cap"}, project_id=HUB,
                ))
            self.assertEqual(caught.exception.code, "service_account_confirmation_required")
            self.assertEqual(caught.exception.status, 409)

    # ------------------------------------------------------------------
    # L4-14 (P2): Protection hardens deletion of core platform SAs & env-pinned SAs
    # ------------------------------------------------------------------
    def test_l4_14_protection_hardens_core_platform_sa_and_pinned_env(self):
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        acp_sa = "ai-control-plane-sa@test-ai-project.iam.gserviceaccount.com"
        pinned_sa = "console-core@test-ai-project.iam.gserviceaccount.com"

        # Registering ai-control-plane-sa auto-locks it; plain DELETE MUST fail with 409 protected_locked.
        reg = protection.put_protected(_ctx(app, body={"note": "AI Control Plane"}, email=acp_sa))
        self.assertTrue(reg["created"])
        with self.assertRaises(ApiError) as caught:
            protection.delete_protected(_ctx(app, email=acp_sa))
        self.assertEqual(caught.exception.code, "protected_principal")
        self.assertEqual(caught.exception.status, 409)
        self.assertTrue((caught.exception.details or {}).get("locked"))

        # Explicit unlock header allows deliberate removal.
        removed = protection.delete_protected(_ctx(
            app, email=acp_sa, headers={"X-Confirm-Remove-Protected-SA": "true"},
        ))
        self.assertTrue(removed["deleted"])

        # Env-pinned PROTECTED_SERVICE_ACCOUNTS / CONSOLE_SERVICE_ACCOUNT is immutable and always protected.
        with mock.patch.dict(os.environ, {"CONSOLE_SERVICE_ACCOUNT": pinned_sa}):
            snap = protection.load(_ctx(app), fresh=True)
            self.assertEqual(snap.reason(pinned_sa), identity.REASON_CONTROL_PLANE)
            with self.assertRaises(ApiError) as pinned_err:
                protection.delete_protected(_ctx(
                    app, email=pinned_sa, headers={"X-Confirm-Remove-Protected-SA": "true"},
                ))
            self.assertEqual(pinned_err.exception.code, "protected_builtin")

    # ==================================================================
    # Gate-2 Round 1 Regression Tests (G2E-01 through G2E-12)
    # ==================================================================

    # ------------------------------------------------------------------
    # G2E-01 (P0): Official verified bundled fallback prices & provenance schema
    # ------------------------------------------------------------------
    def test_g2e_01_bundled_fallback_schema_provenance_and_official_prices(self):
        # 1) Every bundled row carries source_url, retrieved_at, unit, tier & positive input/output.
        raw_path = os.path.join(
            os.path.dirname(pricing_svc.__file__), "fallback_prices.json",
        )
        with open(raw_path, "r", encoding="utf-8") as fh:
            raw_catalog = json.load(fh)
        as_of, prices, meta = pricing_svc.validate_fallback_catalog(raw_catalog)
        self.assertRegex(as_of, r"^\d{4}-\d{2}-\d{2}$")
        self.assertTrue(prices)
        for model_key, info in meta.items():
            self.assertTrue(str(info.get("source_url") or "").startswith("https://"), model_key)
            self.assertRegex(str(info.get("retrieved_at") or ""), r"^\d{4}-\d{2}-\d{2}$", model_key)
            self.assertEqual(info.get("unit"), "usd_per_1m_tokens", model_key)
            self.assertTrue(str(info.get("tier") or "").strip(), model_key)

        # Unconfirmed models MUST NOT be present with invented prices.
        self.assertNotIn("gemini-4-hydrogen-fast", prices)
        self.assertNotIn("gpt-6.1-sol", prices)

        # Schema validator rejects rows missing source_url or retrieved_at.
        with self.assertRaises(ValueError):
            pricing_svc.validate_fallback_catalog({
                "gemini-4-neon": {"input": 3.0, "output": 15.0, "unit": "usd_per_1m_tokens", "tier": "standard_global"}
            })
        with self.assertRaises(ValueError):
            pricing_svc.validate_fallback_catalog({
                "gemini-4-neon": {
                    "input": 3.0, "output": 15.0, "source_url": "https://cloud.google.com/pricing",
                    "unit": "usd_per_1m_tokens", "tier": "standard_global",
                }
            })

        # 2) Exact Gate-2 reproduction: auto pricing, USD, no synced catalog, cost_cap=50.
        #    - Alice: claude-opus-5-5, 1M input + 0.8M output -> official $4 + $16 = $20.00 (< $50) -> NOT blocked!
        #    - Bob: gemini-4-argon, 5M input + 6M output -> official $20 + $120 = $140.00 (>= $50) -> BLOCKED!
        cfg = make_test_config(
            caps={"enforcement_mode": "auto", "cost_cap": 50.0},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="claude-opus-5-5",
                              prompt=1_000_000, cand=800_000, ts=now),
            make_vertex_entry(user=BOB, project=HUB, model="gemini-4-argon",
                              prompt=5_000_000, cand=6_000_000, ts=now),
        ])
        caps.enforce_cycle(_ctx(app), dry_run=False)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        pol = fake_gcp.deny_policies.get(user_url) or {}
        denied_uris = {
            u for r in (pol.get("rules") or [])
            for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])
        }
        self.assertNotIn(identity.principal_uri(ALICE), denied_uris)
        self.assertIn(identity.principal_uri(BOB), denied_uris)

    # ------------------------------------------------------------------
    # G2E-02 (P1): Partial-cost rollover, raised cap & rolling window release; same-period holds
    # ------------------------------------------------------------------
    def test_g2e_02_partial_cost_releases_rollover_raise_and_rolling_holds_same_period(self):
        cfg = make_test_config(
            caps={"enforcement_mode": "auto", "cost_cap": 1.0},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        nov = dt.datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
        dec2 = dt.datetime(2026, 12, 2, 12, 0, 0, tzinfo=UTC)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        pcap_url = enforcers._policy_url(ap, enforcers.PROJECT_CAP_POLICY_ID)  # pylint: disable=protected-access
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access

        # Helper usage with 15 unpriced tokens (plus tiny priced dust) -> cost_partial=True, spend ~$0.00006.
        def _unpriced_usage(who: str):
            ur = usage_svc.UsageResult("test")
            ur.ok = True
            ur.records = 2
            ur.users = {
                who: {
                    "requests": 2, "total_tokens": 20, "input_tokens": 10, "output_tokens": 10, "cached_tokens": 0,
                    "by_model": {
                        "zeta-unknown-9": {"requests": 1, "input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                        "gemini-4-neon": {"requests": 1, "input_tokens": 2, "output_tokens": 3, "total_tokens": 5},
                    },
                    "by_project": {
                        HUB: {
                            "requests": 2, "total_tokens": 20, "input_tokens": 10, "output_tokens": 10,
                            "by_model": {
                                "zeta-unknown-9": {"requests": 1, "input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                                "gemini-4-neon": {"requests": 1, "input_tokens": 2, "output_tokens": 3, "total_tokens": 5},
                            },
                        }
                    },
                    "by_surface": {
                        "gemini_platform": {
                            "requests": 2, "total_tokens": 20, "input_tokens": 10, "output_tokens": 10,
                            "by_model": {
                                "zeta-unknown-9": {"requests": 1, "input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                                "gemini-4-neon": {"requests": 1, "input_tokens": 2, "output_tokens": 3, "total_tokens": 5},
                            },
                            "by_project": {
                                HUB: {
                                    "requests": 2, "total_tokens": 20, "input_tokens": 10, "output_tokens": 10,
                                    "by_model": {
                                        "zeta-unknown-9": {"requests": 1, "input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
                                        "gemini-4-neon": {"requests": 1, "input_tokens": 2, "output_tokens": 3, "total_tokens": 5},
                                    },
                                }
                            },
                        }
                    },
                }
            }
            return ur

        # 1) Project cap $1 enforced in Nov -> on Dec 2 an exempt agent uses 15 unpriced tokens -> MUST RELEASE!
        spend_caps.put_project_cap(
            _ctx(app, body={"monthly_usd": 1.0, "action": "hard_cap", "confirm_service_account_impact": True},
                 project_id=HUB)
        )
        fake_gcp.deny_policies[pcap_url] = enforcers.build_project_cap_policy(
            frozenset(["gemini_platform"]), frozenset(), etag="etag-nov",
        )
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: (
            d["projects"][HUB].update({
                "enforced_period": "2026-11",
                "enforced_at": "2026-11-20T12:00:00Z",
                "enforced_id": "nov1",
                "enforced_spend": 1.50,
            }),
            d.__setitem__("active_deny_projects", [HUB]),
        ) and d or d)
        agent = "service-123456789012@gcp-sa-aiplatform.iam.gserviceaccount.com"
        with mock.patch.object(caps, "utcnow", return_value=dec2), \
             mock.patch.object(spend_caps, "current_period",
                               return_value=("2026-12", dt.datetime(2026, 12, 1, tzinfo=UTC), dec2)):
            res_roll = spend_caps.enforce_project_caps(_ctx(app), dry_run=False, usage_res=_unpriced_usage(agent))
        self.assertNotIn(pcap_url, fake_gcp.deny_policies)
        self.assertEqual(res_roll["items"][0]["op"], "delete")
        self.assertEqual(res_roll["items"][0]["state"], "CONFIGURED")

        # 2) Same period (Nov), UNCHANGED project cap $1 where previously-priced model lost its price -> MUST HOLD!
        fake_gcp.deny_policies[pcap_url] = enforcers.build_project_cap_policy(
            frozenset(["gemini_platform"]), frozenset(), etag="etag-nov2",
        )
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: (
            d["projects"][HUB].update({
                "enforced_period": "2026-11",
                "enforced_at": "2026-11-20T12:00:00Z",
                "enforced_id": "nov2",
                "enforced_spend": 1.50,
                "enforced_priced_models": ["zeta-unknown-9"],
            }),
            d.__setitem__("active_deny_projects", [HUB]),
        ) and d or d)
        with mock.patch.object(caps, "utcnow", return_value=nov + dt.timedelta(hours=1)), \
             mock.patch.object(spend_caps, "current_period",
                               return_value=("2026-11", dt.datetime(2026, 11, 1, tzinfo=UTC), nov + dt.timedelta(hours=1))):
            res_hold = spend_caps.enforce_project_caps(_ctx(app), dry_run=False, usage_res=_unpriced_usage(agent))
        self.assertIn(pcap_url, fake_gcp.deny_policies)
        self.assertEqual(res_hold["items"][0]["state"], "ENFORCED")

        # 3) Same period (Nov), admin raises project cap from $1 -> $1000 with unpriced tokens -> MUST RELEASE!
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d["projects"][HUB].update({
            "amount": 1000.0, "monthly_usd": 1000.0,
        }) or d)
        with mock.patch.object(caps, "utcnow", return_value=nov + dt.timedelta(hours=2)), \
             mock.patch.object(spend_caps, "current_period",
                               return_value=("2026-11", dt.datetime(2026, 11, 1, tzinfo=UTC), nov + dt.timedelta(hours=2))):
            res_raise = spend_caps.enforce_project_caps(_ctx(app), dry_run=False, usage_res=_unpriced_usage(agent))
        self.assertNotIn(pcap_url, fake_gcp.deny_policies)
        self.assertEqual(res_raise["items"][0]["op"], "delete")

        # 4) User cap raised $1 -> $1000 in same period (previously-priced model lost price -> unchanged $1 holds)!
        fake_gcp.deny_policies[user_url] = enforcers.build_policy(
            {identity.principal_uri(ALICE): frozenset(["gemini_platform"])}, etag="etag-u1",
        )
        u_skey = limits.cost_scope_key(limits.ALL, None, ["antigravity", "gemini_platform"])
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
            "suspensions": {
                ALICE: {
                    "email": ALICE, "since": "2026-11-20T10:00:00Z", "until": "2026-12-01T00:00:00Z",
                    "trigger": "auto", "reasons": ["cost"], "services": ["gemini_platform"],
                    "usage": {"estimated_cost": 1.50},
                    "recorded_cost_scopes": {u_skey: {"cost": 1.50, "priced_models": ["zeta-unknown-9"]}},
                }
            }
        }) or d)
        fake_gcp.log_entries.clear()
        fake_gcp.log_entries.append(
            make_vertex_entry(user=ALICE, project=HUB, model="zeta-unknown-9", prompt=10, cand=5, ts=nov)
        )
        with mock.patch.object(caps, "utcnow", return_value=nov):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertIn(user_url, fake_gcp.deny_policies, "same-period unchanged user cap must stay blocked")

        # Raise user cap to $1000 -> MUST RELEASE!
        app.store.mutate(caps.POLICY_DOC, lambda d: d.update({
            "policy": {"enforcement_mode": "auto", "cost_cap": 1000.0},
        }) or d)
        with mock.patch.object(caps, "utcnow", return_value=nov + dt.timedelta(minutes=5)):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertNotIn(user_url, fake_gcp.deny_policies, "raised user cap must release even with unpriced tokens")

        # 5) 7-day rolling suspension on Day 8 with 15 unpriced tokens -> MUST RELEASE!
        day1 = dt.datetime(2026, 12, 1, 10, 0, 0, tzinfo=UTC)
        day8 = dt.datetime(2026, 12, 9, 10, 0, 0, tzinfo=UTC)
        app.store.mutate(caps.POLICY_DOC, lambda d: d.update({
            "policy": {"enforcement_mode": "auto", "window": "rolling", "period": "weekly", "cost_cap": 1.0},
        }) or d)
        fake_gcp.deny_policies[user_url] = enforcers.build_policy(
            {identity.principal_uri(ALICE): frozenset(["gemini_platform"])}, etag="etag-roll7",
        )
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
            "suspensions": {
                ALICE: {
                    "email": ALICE, "since": day1.strftime("%Y-%m-%dT%H:%M:%SZ"), "until": None,
                    "trigger": "auto", "reasons": ["cost"], "services": ["gemini_platform"],
                    "usage": {"estimated_cost": 1.50}, "recorded_cost": 1.50,
                }
            }
        }) or d)
        fake_gcp.log_entries.clear()
        fake_gcp.log_entries.append(
            make_vertex_entry(user=ALICE, project=HUB, model="zeta-unknown-9", prompt=10, cand=5, ts=day8)
        )
        with mock.patch.object(caps, "utcnow", return_value=day8):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertNotIn(user_url, fake_gcp.deny_policies, "aged-out 7-day rolling suspension must release")

    # ------------------------------------------------------------------
    # G2E-03 (P1): Rollback to v1.11.1 compatibility + rollback_check safety gates
    # ------------------------------------------------------------------
    def test_g2e_03_project_cap_v1111_rollback_compat_and_rollback_check(self):
        cfg = make_test_config(
            workspace={"project_id": HUB, "org_id": "123456789012"},
            caps={"enforcement_mode": "manual"},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        spend_caps.put_project_cap(
            _ctx(app, body={"monthly_usd": 1.0, "action": "hard_cap", "confirm_service_account_impact": True},
                 project_id=HUB)
        )
        now = dt.datetime.now(UTC)
        fake_gcp.log_entries.append(
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon",
                              prompt=500_000, cand=500_000, ts=now)
        )
        spend_caps.enforce_project_caps(_ctx(app), dry_run=False)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        pcap_url = enforcers._policy_url(ap, enforcers.PROJECT_CAP_POLICY_ID)  # pylint: disable=protected-access
        pol = fake_gcp.deny_policies.get(pcap_url)
        self.assertIsNotNone(pol)
        excs = set()
        for r in pol.get("rules") or ():
            excs.update(((r.get("denyRule") or {}).get("exceptionPrincipals") or ()))
        # Default service_accounts='block' on <=25 projects MUST NOT write organizations/N/type/ServiceAgent!
        self.assertFalse(any(enforcers.is_org_service_agent_set(x) for x in excs))
        self.assertTrue(any(enforcers.is_service_agent_set(x) for x in excs))
        chk_ok = rollback.rollback_check(_ctx(app))
        self.assertTrue(chk_ok["safe"], chk_ok)

        # If a live policy DOES carry organizations/<ORG>/type/ServiceAgent -> rollback_check MUST report safe=False!
        org_agent_exc = enforcers.organization_service_agents("123456789012")
        fake_gcp.deny_policies[pcap_url] = enforcers.build_project_cap_policy(
            frozenset(["gemini_platform"]), frozenset([org_agent_exc]), etag="etag-org-sa",
        )
        chk_org = rollback.rollback_check(_ctx(app))
        self.assertFalse(chk_org["safe"])
        item_pc = next(i for i in chk_org["items"] if i["id"] == "project_caps_with_exempt")
        self.assertEqual(item_pc["status"], "unsafe")
        self.assertIn(HUB, item_pc["affected"])
        self.assertIn("lift", item_pc["action"])

        # Mixed-case WIF entry stored/denied -> rollback_check MUST report safe=False with remediation!
        fake_gcp.deny_policies.pop(pcap_url, None)
        wif_mixed = "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/Alice.Mixed"
        caps.block_user(_ctx(app, body={"services": ["gemini_platform"], "reason": "test"}, email=wif_mixed))
        chk_wif = rollback.rollback_check(_ctx(app))
        self.assertFalse(chk_wif["safe"])
        item_wif = next(i for i in chk_wif["items"] if i["id"] == "mixed_case_workforce_entries")
        self.assertEqual(item_wif["status"], "unsafe")
        self.assertIn(identity.person_key(wif_mixed), item_wif["affected"])

    # ------------------------------------------------------------------
    # G2E-04 (P1): Direct admin actions on WIF "Alice" never touch distinct WIF "alice"
    # ------------------------------------------------------------------
    def test_g2e_04_wif_case_collision_direct_writes_never_touch_other_subject(self):
        cfg = make_test_config()
        app, fake_gcp = build_test_app(cfg=cfg)
        wif_lower = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/alice"
        wif_upper = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/Alice"
        k_lower = identity.person_key(wif_lower)
        k_upper = identity.person_key(wif_upper)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access

        # 1) Block "alice" only (stamped with raw_principal on v1.12 write!).
        caps.block_user(_ctx(app, body={"services": ["gemini_platform"], "reason": "lower"}, email=wif_lower))
        doc0, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(doc0["blocks"][k_lower].get("raw_principal"), wif_lower)

        # 2) Unblock "Alice" (never blocked) -> MUST NOT unblock "alice"!
        caps.unblock_user(_ctx(app, body={"reason": "noop"}, email=wif_upper))
        doc1, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertIn(k_lower, doc1["blocks"])
        pol1 = fake_gcp.deny_policies.get(user_url) or {}
        denied1 = {u for r in (pol1.get("rules") or []) for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])}
        self.assertIn(wif_lower, denied1)

        # 3) Block "Alice" -> BOTH "alice" and "Alice" MUST stay denied!
        caps.block_user(_ctx(app, body={"services": ["gemini_platform"], "reason": "upper"}, email=wif_upper))
        pol2 = fake_gcp.deny_policies.get(user_url) or {}
        denied2 = {u for r in (pol2.get("rules") or []) for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])}
        self.assertIn(wif_lower, denied2)
        self.assertIn(wif_upper, denied2)

        # 4) Legacy unhinted lowercase cap for "alice" -> PUT & DELETE cap for "Alice" MUST NOT touch "alice"!
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.setdefault("rules", {}).update({
            k_lower: {"email": k_lower, "type": "limit", "cost_cap": 10.0}
        }) or d)
        ctx_put = _ctx(app, body={"type": "limit", "cost_cap": 20.0}, email=wif_upper)
        caps.put_user_cap(ctx_put)
        self.assertTrue(any(w.get("code") == "legacy_lowercase_wif_present" for w in ctx_put.warnings))
        doc3, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertIn(k_lower, doc3["rules"])
        self.assertEqual(doc3["rules"][k_lower]["cost_cap"], 10.0)
        self.assertEqual(doc3["rules"][k_upper]["cost_cap"], 20.0)

        caps.delete_user_cap(_ctx(app, email=wif_upper))
        doc4, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertIn(k_lower, doc4["rules"])
        self.assertNotIn(k_upper, doc4["rules"])

        # 5) GET /v1/caps/users?email=<Alice> preserves case (does not lowercase WIF filter).
        listed = caps.list_user_caps(_ctx(app, params={"email": wif_upper}))
        self.assertEqual([r["email"] for r in listed["data"]], [k_upper])

    # ------------------------------------------------------------------
    # G2E-05 (P1): v1.11.1 user_model_rules upgrade for mixed-case WIF users
    # ------------------------------------------------------------------
    def test_g2e_05_v1111_user_model_rules_upgrade_for_mixed_case_wif(self):
        cfg = make_test_config(
            caps={"enforcement_mode": "auto"},
            models={"violation_action": "block_service"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        wif_real = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/Alice.Model"
        wif_real_key = identity.person_key(wif_real)
        wif_legacy_key = identity.workforce_legacy_key(wif_real_key)
        wif_lower_uri = "principal://iam.googleapis.com/locations/global/workforcePools/corppool/subject/alice.model"

        # Seed v1.11.1 unhinted lowercased deny_list rule with block_service.
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "rules": {
                wif_legacy_key: {
                    "mode": "deny_list", "models": ["gemini-4-carbon"],
                    "surfaces": ["gemini_platform"], "on_violation": "block_service",
                }
            }
        }) or d)

        # Read paths resolve legacy key for Alice.Model!
        st = user_model_rules.load_rules(_ctx(app), observed_keys=(wif_real_key,))
        rule, src = user_model_rules.effective_rule(st, wif_real_key, now)
        self.assertIsNotNone(rule)
        self.assertEqual(src, "user")
        self.assertEqual(rule["mode"], "deny_list")

        got = user_model_rules.get_user_rule(_ctx(app, email=wif_real))
        self.assertIsNotNone(got.get("rule"))
        self.assertEqual(got["rule"]["mode"], "deny_list")

        # evaluate_all detects violation and denies Alice.Model in IAM!
        fake_gcp.log_entries.append(
            make_vertex_entry(user=wif_real, project=HUB, model="gemini-4-carbon", prompt=100, cand=50, ts=now)
        )
        ev_res = user_model_rules.evaluate_all(_ctx(app), now=now)
        self.assertGreaterEqual(len(ev_res.get("violations") or []), 1)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        pol = fake_gcp.deny_policies.get(user_url) or {}
        denied_uris = {u for r in (pol.get("rules") or []) for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])}
        self.assertIn(wif_real, denied_uris)

        # DELETE resolves legacy rule cleanly (no 404).
        del_res = user_model_rules.delete_user_rule(_ctx(app, email=wif_real))
        self.assertTrue(del_res.get("deleted"))

        # Control: a v1.12 rule explicitly created for lowercase alice.model MUST NEVER be stolen by Alice.Model!
        user_model_rules.put_user_rule(
            _ctx(app, body={"mode": "deny_list", "models": ["gemini-4-carbon"], "on_violation": "notify"},
                 email=wif_lower_uri)
        )
        got_upper = user_model_rules.get_user_rule(_ctx(app, email=wif_real))
        self.assertIsNone(got_upper.get("rule"))
        with self.assertRaises(ApiError) as caught:
            user_model_rules.delete_user_rule(_ctx(app, email=wif_real))
        self.assertEqual(caught.exception.code, "not_found")

    # ------------------------------------------------------------------
    # G2E-06 (P1): Multi-instance RPM burst detection via synchronous in-request group commit
    # ------------------------------------------------------------------
    def test_g2e_06_multi_instance_rpm_burst_timer_and_shutdown_flush(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app, _fake_gcp = build_test_app(cfg=cfg)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 30}], "on_violation": "block_service",
            },
        }) or d)

        # Part A: Exact Gate-2 repro — 100 concurrent reqs in 1s across 5 simulated instances sharing ONE store!
        # No background timer; every request group-commits inside the request so frozen CPU has zero effect.
        t0 = dt.datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
        instances = [usage_events.RealtimeTracker() for _ in range(5)]
        blocked_count = [0]
        errors: list[Exception] = []
        try:
            with mock.patch.object(usage_events, "RPM_FLUSH_INTERVAL_SECONDS", 0.15), \
                 mock.patch.object(caps, "utcnow", return_value=t0 + dt.timedelta(milliseconds=500)), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=t0 + dt.timedelta(milliseconds=500)):
                def _run_req(idx: int):
                    try:
                        inst = instances[idx % 5]
                        ts = t0 + dt.timedelta(milliseconds=idx * 10)
                        entry = make_inference_entry(
                            ALICE, project=HUB, model="gemini-4-carbon", ts=ts, insert_id="multi-%d" % idx,
                        )
                        ack = usage_events.handle_usage_event(_ctx(app, body=_push_body(entry)), tracker=inst)
                        if ack.get("action") == "model_violation_blocked":
                            blocked_count[0] += 1
                    except Exception as exc:  # pylint: disable=broad-except
                        errors.append(exc)

                threads = [threading.Thread(target=_run_req, args=(i,)) for i in range(100)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=5.0)
            self.assertEqual(errors, [])
            self.assertGreaterEqual(blocked_count[0], 1, "5-instance 100-req/1s burst MUST suspend user")
            rdoc = usage_events.load_shared_rpm_window(_ctx(app), t0 + dt.timedelta(milliseconds=500))
            self.assertEqual(len((rdoc.get("u") or {}).get(ALICE) or {}), 100, "zero events lost")
        finally:
            for inst in instances:
                inst.close()
            usage_events.reset()

        # Part B: 30 reqs in 0.2s over 5 instances (6/inst) followed by total silence (frozen CPU) ->
        # group-commit commits all 30 inside the requests and suspends BOB with ZERO background timers!
        instances_b = [usage_events.RealtimeTracker() for _ in range(5)]
        t1 = dt.datetime(2026, 12, 27, 12, 5, 0, tzinfo=UTC)
        try:
            with mock.patch.object(usage_events, "RPM_FLUSH_INTERVAL_SECONDS", 0.15), \
                 mock.patch.object(caps, "utcnow", return_value=t1 + dt.timedelta(milliseconds=200)), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=t1 + dt.timedelta(milliseconds=200)):
                threads_b = [
                    threading.Thread(
                        target=lambda idx=i: usage_events.handle_usage_event(
                            _ctx(app, body=_push_body(make_inference_entry(
                                BOB, project=HUB, model="gemini-4-carbon",
                                ts=t1 + dt.timedelta(milliseconds=idx * 5), insert_id="tail-%d" % idx,
                            ))),
                            tracker=instances_b[idx % 5],
                        )
                    )
                    for i in range(30)
                ]
                for th in threads_b:
                    th.start()
                for th in threads_b:
                    th.join(timeout=5.0)
            cdoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
            self.assertIn(BOB, cdoc.get("blocks") or {}, "group-commit MUST suspend BOB without background timers")
            rdoc = usage_events.load_shared_rpm_window(_ctx(app), t1 + dt.timedelta(milliseconds=200))
            self.assertEqual(len((rdoc.get("u") or {}).get(BOB) or {}), 30)
        finally:
            for inst in instances_b:
                inst.close()
            usage_events.reset()

    # ------------------------------------------------------------------
    # G2E-07 (P1): Direct enforce_cycle rerun loop, short 90s lease TTL, 429 on coalesced push
    # ------------------------------------------------------------------
    def test_g2e_07_direct_enforce_cycle_rerun_short_ttl_and_429_coalesced(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto", "request_cap": 1})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", ts=now),
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", ts=now + dt.timedelta(seconds=1)),
        ])

        # (a) Overlapping cap-raise while cycle #1 is mid-flight -> cycle #1 runs follow-up cycle #2 & unblocks!
        cycle_calls = 0
        orig_body = caps._enforce_cycle_body  # pylint: disable=protected-access

        def hooked_body(ctx_arg, **kw):
            nonlocal cycle_calls
            cycle_calls += 1
            res = orig_body(ctx_arg, **kw)
            if cycle_calls == 1:
                # Admin raises cap while cycle #1 still holds the lease -> overlapping call coalesces & sets rerun!
                app.store.mutate(caps.POLICY_DOC, lambda d: d.update({
                    "policy": {"enforcement_mode": "auto", "request_cap": 100},
                }) or d)
                overlap = caps.enforce_cycle(_ctx(app), dry_run=False)
                self.assertEqual(overlap["result"], "coalesced")
                self.assertFalse(overlap["executed"])
            return res

        with mock.patch.object(caps, "_enforce_cycle_body", side_effect=hooked_body):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertEqual(cycle_calls, 2, "direct enforce_cycle MUST honour rerun and execute follow-up cycle")
        self.assertNotIn(user_url, fake_gcp.deny_policies, "user MUST be unblocked after follow-up cycle")

        # (b) Crashed direct holder lease expires in DIRECT_LEASE_TTL_SECONDS (90s < 2 min, NOT 11 min!).
        self.assertLessEqual(enforce_job.DIRECT_LEASE_TTL_SECONDS, 90)
        t_crash = 1_700_000_000.0
        with mock.patch.object(enforce_job.time, "time", return_value=t_crash):
            self.assertTrue(
                enforce_job.acquire_lease(app.store, "dead-direct", ttl_seconds=enforce_job.DIRECT_LEASE_TTL_SECONDS)
            )
        with mock.patch.object(enforce_job.time, "time", return_value=t_crash + 95.0):
            self.assertTrue(
                enforce_job.acquire_lease(app.store, "next-direct", ttl_seconds=enforce_job.DIRECT_LEASE_TTL_SECONDS)
            )
        enforce_job.release_lease(app.store, "next-direct")

        # (c) Realtime Pub/Sub push event hitting coalesced enforcement MUST return HTTP 429 (NOT 200 ack)!
        app.store.mutate(caps.POLICY_DOC, lambda d: d.update({
            "policy": {"enforcement_mode": "auto", "request_cap": 1},
        }) or d)
        enforce_job.acquire_lease(app.store, "active-holder", ttl_seconds=enforce_job.DIRECT_LEASE_TTL_SECONDS)
        try:
            usage_events.reset()
            entry = make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon", ts=now, insert_id="coal-1")
            with mock.patch.object(caps, "utcnow", return_value=now):
                with self.assertRaises(ApiError) as caught:
                    usage_events.handle_usage_event(_ctx(app, body=_push_body(entry)))
            self.assertEqual(caught.exception.status, 429)
            self.assertEqual(caught.exception.code, "rate_limited")
        finally:
            enforce_job.release_lease(app.store, "active-holder")
            usage_events.reset()

    # ------------------------------------------------------------------
    # G2E-08 (P2): Stale overnight snapshot forces refresh; ZERO false prior-period webhooks
    # ------------------------------------------------------------------
    def test_g2e_08_stale_overnight_snapshot_forces_refresh_no_false_webhooks(self):
        self.assertEqual(usage_events.SNAPSHOT_MAX_STALE, dt.timedelta(seconds=120))
        cfg = make_test_config(
            caps={"enforcement_mode": "manual", "period": "daily", "window": "calendar", "cost_cap": 1.0,
                  "webhook_thresholds": [80, 100]},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        dec10_20 = dt.datetime(2026, 12, 10, 20, 0, 0, tzinfo=UTC)
        dec11_09 = dt.datetime(2026, 12, 11, 9, 0, 0, tzinfo=UTC)
        fired: list[tuple[str, dict]] = []

        def capture_once(_ctx_arg, _dkey, ev_name, payload, **_kw):
            fired.append((ev_name, payload))
            return True

        # Seed Dec 10 usage at ~65% of $1.00 cap -> warm snapshot at Dec 10 20:00.
        fake_gcp.log_entries.append(
            make_inference_entry(ALICE, project=HUB, model="gemini-4-neon",
                                 prompt=50_000, cand=33_333, ts=dec10_20 - dt.timedelta(minutes=5),
                                 insert_id="dec10-a")
        )
        with mock.patch.object(caps, "utcnow", return_value=dec10_20):
            usage_events.TRACKER.snapshot(_ctx(app), dec10_20, force=True)

        # Overnight idle -> first request on Dec 11 at 09:00 (~$0.325 of $1.00 = 32.5% on Dec 11).
        # Clear FakeGcp's unfiltered log list to reflect Dec 11's fresh 00:00Z window in Cloud Logging.
        # Stale Dec 10 snapshot MUST NOT be served; MUST refresh synchronously and emit ZERO Dec 10 80% webhooks!
        fake_gcp.log_entries.clear()
        dec11_entry = make_inference_entry(
            ALICE, project=HUB, model="gemini-4-neon",
            prompt=25_000, cand=16_667, ts=dec11_09, insert_id="dec11-a",
        )
        with mock.patch.object(caps, "utcnow", return_value=dec11_09), \
             mock.patch.object(webhooks, "_dispatch_once", side_effect=capture_once):
            usage_events.handle_usage_event(_ctx(app, body=_push_body(dec11_entry)))

        self.assertEqual(fired, [], "overnight stale snapshot must not emit false Dec 10 threshold webhook")
        self.assertEqual(usage_events.TRACKER.snap["at"], dec11_09)

    # ------------------------------------------------------------------
    # G2E-09 (P2): Lease loss between evaluation and write halts ALL IAM & state writes
    # ------------------------------------------------------------------
    def test_g2e_09_lease_loss_between_eval_and_write_blocks_all_iam_and_state_writes(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto", "request_cap": 1})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", ts=now),
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", ts=now + dt.timedelta(seconds=1)),
        ])

        lost_ev = threading.Event()
        orig_eval = caps.evaluate_cycle
        user_caps_mutates = 0
        orig_mutate = app.store.mutate

        def eval_then_lose_lease(*args, **kwargs):
            res = orig_eval(*args, **kwargs)
            # Simulate another holder stealing the lease right between evaluation and IAM write!
            lost_ev.set()
            return res

        def counting_mutate(name, fn, *args, **kwargs):
            nonlocal user_caps_mutates
            if name == caps.USER_CAPS_DOC:
                user_caps_mutates += 1
            return orig_mutate(name, fn, *args, **kwargs)

        app.store.mutate = counting_mutate
        with mock.patch.object(caps, "evaluate_cycle", side_effect=eval_then_lose_lease):
            res = caps.enforce_cycle(_ctx(app), dry_run=False, lease_held=True, lease_lost=lost_ev)

        self.assertEqual(res["result"], "lease_lost")
        self.assertFalse(res["executed"])
        self.assertEqual(fake_gcp.deny_policies, {}, "ZERO IAM writes may happen after lease_lost")
        self.assertEqual(user_caps_mutates, 0, "ZERO USER_CAPS_DOC writes may happen after lease_lost")

        # Direct DenyPolicyClient write check also raises LeaseLostError before any REST call.
        client = enforcers.DenyPolicyClient(_ctx(app), lease_lost=lost_ev)
        with self.assertRaises(enforcers.LeaseLostError):
            client.create("cloudresourcemanager.googleapis.com/projects/%s" % HUB, "p1", {})

    # ------------------------------------------------------------------
    # G2E-10 (P2): Bundled fallback estimates labelled on caps endpoints (incl. cached) & webhooks
    # ------------------------------------------------------------------
    def test_g2e_10_fallback_pricing_labelled_in_caps_endpoints_and_webhooks(self):
        cfg = make_test_config(
            caps={"enforcement_mode": "auto", "cost_cap": 1.0, "webhook_thresholds": [80, 100]},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        fake_gcp.log_entries.append(
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon",
                              prompt=300_000, cand=100_000, ts=now)
        )
        spend_caps.put_project_cap(
            _ctx(app, body={"monthly_usd": 1.0, "action": "hard_cap", "confirm_service_account_impact": True},
                 project_id=HUB)
        )

        # First read AND second (cached) read of /v1/caps/users, /v1/caps/users/{email}, /v1/caps/projects.
        for _attempt in range(2):
            users_page = caps.list_user_caps(_ctx(app))
            self.assertEqual(users_page["cost_basis"], "bundled_fallback")
            self.assertTrue(users_page["pricing_fallback"])
            self.assertEqual(users_page["data"][0]["cost_basis"], "bundled_fallback")
            self.assertTrue(users_page["data"][0]["pricing_fallback"])

            one_user = caps.get_user_cap(_ctx(app, email=ALICE))
            self.assertEqual(one_user["cost_basis"], "bundled_fallback")
            self.assertTrue(one_user["pricing_fallback"])

            proj_page = spend_caps.list_project_caps(_ctx(app))
            self.assertEqual(proj_page["cost_basis"], "bundled_fallback")
            self.assertTrue(proj_page["pricing_fallback"])
            p_item = next(p for p in proj_page["data"] if p["project_id"] == HUB)
            self.assertEqual(p_item["cost_basis"], "bundled_fallback")
            self.assertTrue(p_item["pricing_fallback"])

        # Webhooks (user.blocked, cap.exceeded, project_cap.enforced) also carry cost_basis & pricing_fallback!
        captured_events: list[tuple[str, dict]] = []

        def cap_batch(_ctx_arg, events, **_kw):
            for item in events:
                if len(item) == 3 and isinstance(item[1], str) and isinstance(item[2], dict):
                    captured_events.append((item[1], item[2]))
                elif len(item) >= 2 and isinstance(item[0], str) and isinstance(item[1], dict):
                    captured_events.append((item[0], item[1]))
            return {}

        def cap_once(_ctx_arg, _key, ev_name, payload, **_kw):
            captured_events.append((ev_name, payload))
            return True

        with mock.patch.object(webhooks, "has_subscribers", return_value=True), \
             mock.patch.object(webhooks, "dispatch_batch_once", side_effect=cap_batch), \
             mock.patch.object(webhooks, "dispatch_events_batch", side_effect=cap_batch), \
             mock.patch.object(webhooks, "notify_once", side_effect=cap_once):
            caps.enforce_cycle(_ctx(app), dry_run=False)
            spend_caps.enforce_project_caps(_ctx(app), dry_run=False)

        by_ev = {ev: body for ev, body in captured_events}
        for ev_name in ("user.blocked", "cap.exceeded", "project_cap.enforced"):
            self.assertIn(ev_name, by_ev, "missing webhook %s in %s" % (ev_name, list(by_ev)))
            self.assertEqual(by_ev[ev_name].get("cost_basis"), "bundled_fallback", ev_name)
            self.assertTrue(by_ev[ev_name].get("pricing_fallback"), ev_name)

    # ------------------------------------------------------------------
    # G2E-11 (P2): Default SERVICE_ACCOUNT_SUBJECTS=false without ORG_ID exempts Google agents
    # ------------------------------------------------------------------
    def test_g2e_11_no_org_default_subjects_false_exempts_cross_project_google_agents(self):
        cfg = make_test_config(workspace={"project_id": HUB, "projects": ["peer-proj"], "org_id": ""})
        app, _fake_gcp = build_test_app(cfg=cfg)
        ext_agent = "service-888888888888@gcp-sa-aiplatform.iam.gserviceaccount.com"
        cust_sa = "worker@peer-proj.iam.gserviceaccount.com"
        ur = usage_svc.UsageResult("test")
        ur.ok = True
        ur.records = 2
        ur.users = {}  # SERVICE_ACCOUNT_SUBJECTS=false -> no SAs in users!
        ur.google_agents = {HUB: {ext_agent, cust_sa}}

        with mock.patch.dict(os.environ, {"SERVICE_ACCOUNT_SUBJECTS": "false"}), \
             mock.patch.object(spend_caps, "_project_number_or_none",
                               side_effect=lambda _c, p: "111" if p == HUB else "222"):
            excs = spend_caps._protected_exceptions(  # pylint: disable=protected-access
                _ctx(app), {}, project=HUB, exempt_accounts=False, usage_res=ur,
            )
        # Observed cross-project Google agent AND peer workspace ServiceAgent set are BOTH exempted; customer SA is NOT!
        self.assertIn(identity.principal_uri(ext_agent), excs)
        self.assertIn("principalSet://cloudresourcemanager.googleapis.com/projects/222/type/ServiceAgent", excs)
        self.assertNotIn(identity.principal_uri(cust_sa), excs)

    # ------------------------------------------------------------------
    # G2E-12 (P2): DLQ replay preserves original timestamp, sets replayed=true & atomic claim
    # ------------------------------------------------------------------
    def test_g2e_12_dlq_replay_preserves_original_timestamp_marks_replayed_and_atomic_claim(self):
        cfg = make_test_config()
        app, _ = build_test_app(cfg=cfg)
        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [{
                "id": "wh_g2e12", "name": "Receiver", "url": "https://hooks.example.com/events",
                "events": ["user.blocked"], "enabled": True, "secret": "whsec_g2e12",
            }]
        }) or d)

        t_orig = "2026-12-27T10:00:00Z"
        t_replay = "2026-12-27T11:30:00Z"

        def fail_sender(_url, _body, _headers):
            raise urllib.error.HTTPError("https://hooks.example.com/events", 503, "Unavailable", None, None)

        with mock.patch.object(webhooks, "_default_sender", side_effect=fail_sender), \
             mock.patch.object(webhooks, "RETRY_BACKOFF_SECONDS", ()), \
             mock.patch.object(webhooks, "now_iso", return_value=t_orig):
            webhooks.dispatch_event(_ctx(app), "user.blocked", {"email": ALICE, "trigger": "manual"})

        dlq = webhooks.list_dead_letters(app.store)
        self.assertEqual(dlq["total"], 1)
        self.assertEqual(dlq["data"][0]["created_at"], t_orig)
        self.assertEqual(dlq["data"][0]["failed_at"], t_orig)

        # Replay at t_replay -> envelope keeps original created_at as timestamp, marks replayed=True & failed_at,
        # sends X-Webhook-Replayed: true header, and concurrent replay delivers ONLY ONCE!
        delivered: list[tuple[dict, dict]] = []
        send_started = threading.Event()
        allow_finish = threading.Event()

        def slow_ok_sender(_url, body, headers):
            send_started.set()
            allow_finish.wait(timeout=2.0)
            delivered.append((json.loads(body.decode("utf-8")), dict(headers)))
            return 200

        results: list[dict] = []
        with mock.patch.object(webhooks, "_default_sender", side_effect=slow_ok_sender), \
             mock.patch.object(webhooks, "now_iso", return_value=t_replay):
            t1 = threading.Thread(target=lambda: results.append(webhooks.replay_dead_letters(app.store)))
            t1.start()
            self.assertTrue(send_started.wait(timeout=1.0))
            # Concurrent replay while t1 holds the atomic claim MUST skip the claimed entry!
            r2 = webhooks.replay_dead_letters(app.store)
            allow_finish.set()
            t1.join(timeout=3.0)

        self.assertEqual(len(delivered), 1, "concurrent replay MUST NOT double-deliver")
        self.assertEqual(results[0]["delivered"], 1)
        self.assertEqual(r2["delivered"], 0)
        self.assertEqual(r2["attempted"], 0)
        env, hdrs = delivered[0]
        self.assertEqual(env["timestamp"], t_orig)
        self.assertTrue(env.get("replayed"))
        self.assertEqual(env.get("failed_at"), t_orig)
        self.assertEqual(env.get("replayed_at"), t_replay)
        self.assertEqual(hdrs.get("X-Webhook-Replayed"), "true")

    # ==================================================================
    # Gate-2 Round 2 Regression Tests (G2E2-01 through G2E2-06 + #382)
    # ==================================================================

    # ------------------------------------------------------------------
    # G2E2-01 & G2E2-02: Group-commit with internal:pubsub, 1/3/8s Logging delays,
    # 5 instances, frozen CPU, duplicates, fast path for non-RPM users, scheduled backstop
    # ------------------------------------------------------------------
    def test_g2e2_01_and_02_group_commit_pubsub_confirm_delays_frozen_cpu_and_backstop(self):
        # 1) Zero background timer attribute exists (removed per #379).
        self.assertFalse(hasattr(usage_events.TRACKER, "_rpm_timer"))

        # 2) Users WITHOUT a realtime RPM/TPM rule return immediately with 0 rpm_tpm_window writes!
        cfg_plain = make_test_config(workspace={"project_id": HUB}, caps={"enforcement_mode": "manual", "cost_cap": 10000.0})
        app_plain, _ = build_test_app(cfg=cfg_plain)
        t_plain = dt.datetime(2026, 12, 27, 13, 0, 0, tzinfo=UTC)
        rpm_w = [0]
        orig_mp = app_plain.store.mutate
        app_plain.store.mutate = lambda n, fn, *a, **kw: (rpm_w.__setitem__(0, rpm_w[0] + (1 if n.startswith(usage_events.RPM_WINDOW_DOC) else 0)), orig_mp(n, fn, *a, **kw))[1]
        t_start = time.monotonic()
        with mock.patch.object(caps, "utcnow", return_value=t_plain), \
             mock.patch.object(user_model_rules, "utcnow", return_value=t_plain):
            ack_plain = usage_events.handle_usage_event(_ctx(
                app_plain, body=_push_body(make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon", ts=t_plain, insert_id="no-rpm-1")),
                scopes=(auth.INTERNAL_SCOPE,),
            ))
        self.assertEqual(ack_plain["action"], "under_cap")
        self.assertEqual(rpm_w[0], 0)
        self.assertLess(time.monotonic() - t_start, 0.25)

        # 3) Real internal:pubsub caller + 5 instances + 100 reqs in 1s + Logging delays of 1s, 3s, 8s + duplicates!
        for delay_s in (1, 3, 8):
            cfg = make_test_config(
                workspace={"project_id": HUB},
                caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
                models={"violation_action": "block_service"},
            )
            app, fake_gcp = build_test_app(cfg=cfg)
            user_d = "delay%d@company.com" % delay_s
            app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
                "default": {
                    "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                    "limits": [{"model": "gemini-4-carbon", "rpm": 30}], "on_violation": "block_service",
                },
            }) or d)
            t0 = dt.datetime(2026, 12, 27, 14, delay_s, 0, tzinfo=UTC)
            entries = [
                make_inference_entry(
                    user_d, project=HUB, model="gemini-4-carbon",
                    ts=t0 + dt.timedelta(milliseconds=i * 10), insert_id="d%d-%d" % (delay_s, i),
                )
                for i in range(100)
            ]
            # Cloud Logging has NOT indexed these entries yet (delay_s = 1, 3, or 8 s)!
            fake_gcp.log_entries.clear()
            instances = [usage_events.RealtimeTracker() for _ in range(5)]
            got_429: list[int] = []
            try:
                with mock.patch.object(usage_events, "RPM_FLUSH_INTERVAL_SECONDS", 0.08), \
                     mock.patch.object(caps, "utcnow", return_value=t0 + dt.timedelta(seconds=1)), \
                     mock.patch.object(user_model_rules, "utcnow", return_value=t0 + dt.timedelta(seconds=1)):
                    def _push_one(idx: int):
                        try:
                            usage_events.handle_usage_event(
                                _ctx(app, body=_push_body(entries[idx]), scopes=(auth.INTERNAL_SCOPE,)),
                                tracker=instances[idx % 5],
                            )
                        except ApiError as err:
                            if err.status == 429:
                                got_429.append(idx)
                            else:
                                raise

                    threads = [threading.Thread(target=_push_one, args=(i,)) for i in range(100)]
                    for th in threads:
                        th.start()
                    for th in threads:
                        th.join(timeout=5.0)

                # Must NOT prematurely write off as "unverified" — must hold via 429 Retry-After: 10!
                self.assertTrue(got_429, "delay=%ds: over-limit unconfirmed events must return 429" % delay_s)
                rdoc, _ = app.store.load(user_model_rules.RULES_DOC, fresh=True)
                self.assertEqual(rdoc.get("violations") or [], [], "delay=%ds: must NOT mark unverified at 1s" % delay_s)

                # Duplicate redelivery BEFORE Cloud Logging catches up still returns 429 and does NOT double-count!
                retry_idx = got_429[0]
                with mock.patch.object(caps, "utcnow", return_value=t0 + dt.timedelta(seconds=min(delay_s, 1) + 0.2)), \
                     mock.patch.object(user_model_rules, "utcnow", return_value=t0 + dt.timedelta(seconds=min(delay_s, 1) + 0.2)):
                    with self.assertRaises(ApiError) as dup_err:
                        usage_events.handle_usage_event(
                            _ctx(app, body=_push_body(entries[retry_idx]), scopes=(auth.INTERNAL_SCOPE,)),
                            tracker=instances[retry_idx % 5],
                        )
                    self.assertEqual(dup_err.exception.status, 429)
                wdoc = usage_events.load_shared_rpm_window(_ctx(app), t0 + dt.timedelta(seconds=2))
                self.assertEqual(len((wdoc.get("u") or {}).get(user_d) or {}), 100)

                # At t0 + 10s (after Pub/Sub Retry-After=10, > delay_s=1/3/8s), Cloud Logging now returns all entries!
                fake_gcp.log_entries.extend(entries)
                t_retry = t0 + dt.timedelta(seconds=10)
                with mock.patch.object(caps, "utcnow", return_value=t_retry), \
                     mock.patch.object(user_model_rules, "utcnow", return_value=t_retry):
                    ack_ok = usage_events.handle_usage_event(
                        _ctx(app, body=_push_body(entries[retry_idx]), scopes=(auth.INTERNAL_SCOPE,)),
                        tracker=instances[retry_idx % 5],
                    )
                self.assertEqual(ack_ok["action"], "model_violation_blocked", "delay=%ds must block at 10s" % delay_s)
                cdoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
                self.assertIn(user_d, cdoc.get("blocks") or {})
            finally:
                for inst in instances:
                    inst.close()
                usage_events.reset()

        # 4) Scheduled cycle backstop (evaluate_all) catches RPM window violations when confirmed in Cloud Logging,
        #    and refuses to block forged entries absent from Cloud Logging!
        cfg_bs = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app_bs, fake_gcp_bs = build_test_app(cfg=cfg_bs)
        t_bs = dt.datetime(2026, 12, 27, 15, 0, 0, tzinfo=UTC)
        app_bs.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 5}], "on_violation": "block_service",
            },
        }) or d)
        bs_entries = [
            make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon",
                                 ts=t_bs + dt.timedelta(seconds=i), insert_id="bs-%d" % i)
            for i in range(6)
        ]
        # Seed rpm_tpm_window directly (as if flushed before crash/SIGTERM).
        for ent in bs_entries:
            norm = usage_events.make_normalizer(_ctx(app_bs))(ent)
            usage_events._record_shared_rpm_tpm(_ctx(app_bs), norm, t_bs + dt.timedelta(seconds=6), force_flush=True)  # pylint: disable=protected-access
        # Without Cloud Logging entries (forged push): scheduled cycle MUST NOT block ALICE!
        user_model_rules.evaluate_all(_ctx(app_bs), now=t_bs + dt.timedelta(seconds=10))
        cdoc_f, _ = app_bs.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertNotIn(ALICE, cdoc_f.get("blocks") or {})
        # Once Cloud Logging confirms entries: scheduled backstop BLOCKS ALICE!
        fake_gcp_bs.log_entries.extend(bs_entries)
        ev_bs = user_model_rules.evaluate_all(_ctx(app_bs), now=t_bs + dt.timedelta(seconds=15))
        self.assertIn(ALICE, ev_bs.get("blocked") or [])

    # ------------------------------------------------------------------
    # G2E2-03 + Coordinator Wrong-Price Correction Decision:
    # Scoped recorded cost (service/project/window), rolling release, corrected price releases
    # ------------------------------------------------------------------
    def test_g2e2_03_scoped_recorded_cost_rolling_release_and_wrong_price_correction(self):
        # (a) Gemini Platform service cap ($1 -> $5) must NOT compare all-services cost ($7.80) against platform cap!
        cfg = make_test_config(
            caps={"enforcement_mode": "auto", "cost_cap": 0.0},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        caps.put_user_cap(_ctx(app, body={
            "type": "limit",
            "service_caps": {"gemini_platform": {"cost_cap": 1.0, "on_limit": "block"}},
        }, email=ALICE))
        # Platform usage: ~$1.30 on gemini-4-carbon (50k in + 55k out = $0.20 + $1.10 = $1.30)
        # Antigravity usage: ~$6.50 on gemini-4-carbon (250k in + 275k out = $1.00 + $5.50 = $6.50 -> total $7.80!)
        # Plus 15 unpriced tokens on platform!
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", prompt=50_000, cand=55_000, ts=now),
            make_vertex_entry(user=ALICE, project=HUB, model="zeta-unknown-9", prompt=10, cand=5, ts=now),
            make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon", prompt=250_000, cand=275_000, ts=now, insert_id="ag-1"),
        ])
        with mock.patch.object(caps, "utcnow", return_value=now):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertIn(user_url, fake_gcp.deny_policies)
        doc_s, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        plat_key = limits.cost_scope_key(limits.ALL, "gemini_platform", ["gemini_platform"])
        self.assertAlmostEqual(doc_s["suspensions"][ALICE]["recorded_cost_scopes"][plat_key]["cost"], 1.30, places=2)
        self.assertEqual(doc_s["suspensions"][ALICE]["recorded_cost_scopes"][plat_key]["priced_models"], ["gemini-4-carbon"])

        # Now raise Gemini Platform cap from $1 -> $5 (even if gemini-4-carbon loses its price, $1.30 < $5 -> RELEASES!)
        caps.put_user_cap(_ctx(app, body={
            "type": "limit",
            "service_caps": {"gemini_platform": {"cost_cap": 5.0, "on_limit": "block"}},
        }, email=ALICE))
        with mock.patch.object(caps, "utcnow", return_value=now + dt.timedelta(minutes=5)):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertNotIn(user_url, fake_gcp.deny_policies, "raising platform cap $1->$5 must release (not compare $7.80 total)")

        # (b) 30-day rolling window: blocked day 1; usage falls under cap on day 32 with 15 unpriced tokens -> RELEASES!
        day1 = dt.datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
        day32 = dt.datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
        app_r, fake_gcp_r = build_test_app(cfg=make_test_config(
            caps={"enforcement_mode": "auto", "window": "rolling", "period": "monthly", "cost_cap": 1.0},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        ))
        fake_gcp_r.deny_policies[user_url] = enforcers.build_policy(
            {identity.principal_uri(ALICE): frozenset(["gemini_platform"])}, etag="roll-30",
        )
        all_key = limits.cost_scope_key(limits.ALL, None, ["antigravity", "gemini_enterprise", "gemini_platform"])
        app_r.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
            "suspensions": {
                ALICE: {
                    "email": ALICE, "since": day1.strftime("%Y-%m-%dT%H:%M:%SZ"), "until": None,
                    "trigger": "auto", "reasons": ["cost"], "services": ["gemini_platform"],
                    "recorded_cost_scopes": {all_key: {"cost": 5.0, "priced_models": ["zeta-unknown-9"]}},
                }
            }
        }) or d)
        fake_gcp_r.log_entries.append(
            make_vertex_entry(user=ALICE, project=HUB, model="zeta-unknown-9", prompt=10, cand=5, ts=day32)
        )
        with mock.patch.object(caps, "utcnow", return_value=day32):
            caps.enforce_cycle(_ctx(app_r), dry_run=False)
        self.assertNotIn(user_url, fake_gcp_r.deny_policies, "rolling 30d window must release on day 32")

        # (c) Wrong price corrected in SAME month while unrelated unpriced tokens exist -> BOTH user & project RELEASE!
        app_c, fake_gcp_c = build_test_app(cfg=make_test_config(
            caps={"enforcement_mode": "auto", "cost_cap": 1.0},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        ))
        # Seed inflated price ($100/M) -> enforces user & project cap ($1.00) on 10k in + 10k out = $2.00!
        app_c.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-15T00:00:00Z",
            "models": {"gemini-4-carbon": {"input": 100.0, "output": 100.0}},
        }) or d)
        spend_caps.put_project_cap(
            _ctx(app_c, body={"monthly_usd": 1.0, "action": "hard_cap", "confirm_service_account_impact": True}, project_id=HUB)
        )
        fake_gcp_c.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", prompt=10_000, cand=10_000, ts=now),
            make_vertex_entry(user=ALICE, project=HUB, model="zeta-unknown-9", prompt=10, cand=5, ts=now),
        ])
        pcap_url = enforcers._policy_url(ap, enforcers.PROJECT_CAP_POLICY_ID)  # pylint: disable=protected-access
        with mock.patch.object(caps, "utcnow", return_value=now):
            caps.enforce_cycle(_ctx(app_c), dry_run=False)
            spend_caps.enforce_project_caps(_ctx(app_c), dry_run=False)
        self.assertIn(user_url, fake_gcp_c.deny_policies)
        self.assertIn(pcap_url, fake_gcp_c.deny_policies)

        # Correct the wrong price to $4/$20 -> real cost is $0.24 (< $1.00), gemini-4-carbon is STILL priced ->
        # BOTH user and project MUST RELEASE despite zeta-unknown-9's 15 unpriced tokens!
        app_c.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-15T01:00:00Z",
            "models": {"gemini-4-carbon": {"input": 4.0, "output": 20.0}},
        }) or d)
        app_c.cache.clear()
        with mock.patch.object(caps, "utcnow", return_value=now + dt.timedelta(hours=1)):
            caps.enforce_cycle(_ctx(app_c), dry_run=False)
            spend_caps.enforce_project_caps(_ctx(app_c), dry_run=False)
        self.assertNotIn(user_url, fake_gcp_c.deny_policies, "corrected price must release user cap")
        self.assertNotIn(pcap_url, fake_gcp_c.deny_policies, "corrected price must release project cap")

    # ------------------------------------------------------------------
    # G2E2-04: Shared group pool uses identical recorded block cost rule
    # ------------------------------------------------------------------
    def test_g2e2_04_shared_pool_uses_same_recorded_cost_rule(self):
        cfg = make_test_config(
            caps={"enforcement_mode": "auto", "cost_cap": 0.0},
            pricing={"source": "auto", "currency": "USD", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        app.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-15T00:00:00Z",
            "models": {
                "gemini-4-carbon": {"input": 4.0, "output": 20.0},
                "gemini-4-neon": {"input": 3.0, "output": 15.0},
            },
        }) or d)
        groups.create_group(_ctx(app, body={"id": "pool-team", "name": "Pool Team", "members": [ALICE, BOB]}))
        groups.put_group_cap(_ctx(app, body={
            "type": "limit", "mode": "shared_pool", "cost_cap": 1.0,
        }, group_id="pool-team"))
        # Alice spends $1.60 on gemini-4-carbon + Bob spends $0.05 on gemini-4-neon -> pool exceeds $1.00!
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", prompt=100_000, cand=60_000, ts=now),
            make_vertex_entry(user=BOB, project=HUB, model="gemini-4-neon", prompt=5_000, cand=2_000, ts=now),
        ])
        with mock.patch.object(caps, "utcnow", return_value=now):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertIn(user_url, fake_gcp.deny_policies)

        # Same month: main model (gemini-4-carbon) loses its price while gemini-4-neon stays priced -> MUST HOLD!
        app.store.mutate("pricing", lambda d: d.update({
            "synced_at": "2026-12-15T01:00:00Z",
            "models": {"gemini-4-neon": {"input": 3.0, "output": 15.0}},
        }) or d)
        app.cache.clear()
        with mock.patch.object(caps, "utcnow", return_value=now + dt.timedelta(hours=1)):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertIn(user_url, fake_gcp.deny_policies, "shared pool must hold when main model loses price in same month")

        # Raise pool cap to $10.00 -> MUST RELEASE!
        groups.put_group_cap(_ctx(app, body={
            "type": "limit", "mode": "shared_pool", "cost_cap": 10.0,
        }, group_id="pool-team"))
        with mock.patch.object(caps, "utcnow", return_value=now + dt.timedelta(hours=2)):
            caps.enforce_cycle(_ctx(app), dry_run=False)
        self.assertNotIn(user_url, fake_gcp.deny_policies, "raising shared pool cap must release")

    # ------------------------------------------------------------------
    # G2E2-05: Admin cap raise during 3rd direct cycle is NEVER dropped
    # ------------------------------------------------------------------
    def test_g2e2_05_admin_raise_during_third_direct_cycle_never_dropped(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto", "request_cap": 1})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        ap = "cloudresourcemanager.googleapis.com/projects/%s" % HUB
        user_url = enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        u1, u2, u3 = "u1@company.com", "u2@company.com", "u3@company.com"
        for em in (u1, u2, u3):
            fake_gcp.log_entries.extend([
                make_vertex_entry(user=em, project=HUB, model="gemini-4-carbon", ts=now),
                make_vertex_entry(user=em, project=HUB, model="gemini-4-carbon", ts=now + dt.timedelta(seconds=1)),
            ])
        # Initial cycle suspends all 3 users.
        caps.enforce_cycle(_ctx(app), dry_run=False)
        pol0 = fake_gcp.deny_policies.get(user_url) or {}
        denied0 = {u for r in (pol0.get("rules") or []) for u in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])}
        self.assertEqual(denied0, {identity.principal_uri(u) for u in (u1, u2, u3)})

        # Raise u1 during cycle 1, u2 during cycle 2, AND u3 during cycle 3 (all overlapping -> coalesced).
        cycle_n = [0]
        orig_body = caps._enforce_cycle_body  # pylint: disable=protected-access
        raises = [u1, u2, u3]

        def hooked_body(ctx_arg, **kw):
            cycle_n[0] += 1
            res = orig_body(ctx_arg, **kw)
            if cycle_n[0] <= 3:
                target_u = raises[cycle_n[0] - 1]
                app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.setdefault("rules", {}).update({
                    target_u: {"email": target_u, "type": "limit", "request_cap": 100},
                }) or d)
                ov = caps.enforce_cycle(_ctx(app), trigger="caps.user.updated", dry_run=False)
                self.assertEqual(ov["result"], "coalesced")
            return res

        with mock.patch.object(caps, "_enforce_cycle_body", side_effect=hooked_body):
            caps.enforce_cycle(_ctx(app), trigger="api", dry_run=False)

        self.assertGreaterEqual(cycle_n[0], 4, "must run cycle 4 for admin raise during cycle 3")
        self.assertNotIn(user_url, fake_gcp.deny_policies, "ALL 3 users (incl. 3rd) MUST be released!")
        self.assertFalse(enforce_job.peek_rerun(app.store)["pending"], "rerun must be cleared on exit")

    # ------------------------------------------------------------------
    # G2E2-06 + #382: Separate rerun object, 0 lease writes on coalesced events,
    # 30s throttle retained, and v1.11.1 legacy LEASE_DOC.rerun honoured on rolling upgrade
    # ------------------------------------------------------------------
    def test_g2e2_06_coalesced_events_throttle_separate_rerun_doc_and_v1111_legacy_rerun(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto", "request_cap": 1})
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        fake_gcp.log_entries.extend([
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", ts=now),
            make_vertex_entry(user=ALICE, project=HUB, model="gemini-4-carbon", ts=now + dt.timedelta(seconds=1)),
        ])
        enforce_job.acquire_lease(app.store, "active-holder", ttl_seconds=enforce_job.DIRECT_LEASE_TTL_SECONDS)

        lease_writes = [0]
        rerun_writes = [0]
        orig_mutate = app.store.mutate

        def spy_mutate(name, fn, *a, **kw):
            if name == enforce_job.LEASE_DOC:
                lease_writes[0] += 1
            elif name == enforce_job.RERUN_DOC:
                rerun_writes[0] += 1
            return orig_mutate(name, fn, *a, **kw)

        app.store.mutate = spy_mutate
        usage_events.reset()
        try:
            got_429 = 0
            with mock.patch.object(caps, "utcnow", return_value=now):
                for i in range(200):
                    entry = make_inference_entry(
                        ALICE, project=HUB, model="gemini-4-carbon",
                        ts=now + dt.timedelta(milliseconds=i * 10), insert_id="ov-%d" % i,
                    )
                    try:
                        usage_events.handle_usage_event(_ctx(app, body=_push_body(entry)))
                    except ApiError as err:
                        self.assertEqual(err.status, 429)
                        got_429 += 1
            self.assertEqual(got_429, 200)
            self.assertEqual(lease_writes[0], 0, "ZERO writes to enforcer_lease during 200 coalesced events")
            self.assertEqual(rerun_writes[0], 1, "AT MOST ONE write to enforcer_rerun across 200 events")
            self.assertTrue(enforce_job.peek_rerun(app.store)["pending"])
        finally:
            app.store.mutate = orig_mutate
            enforce_job.release_lease(app.store, "active-holder")
            enforce_job.consume_rerun_doc(app.store)
            usage_events.reset()

        # #382 rolling-upgrade compatibility: a v1.11.1 peer writing `rerun=True` in `enforcer_lease` directly
        # MUST still be honoured by both `_consume_rerun` and `release_or_rerun`!
        st_leg = store.DocStore(store.MemoryBackend())
        self.assertTrue(enforce_job.acquire_lease(st_leg, "new-holder", now=1000))
        st_leg.mutate(enforce_job.LEASE_DOC, lambda d: d.update(rerun=True) or d)
        self.assertTrue(enforce_job._consume_rerun(st_leg, "new-holder", now=1001))  # pylint: disable=protected-access
        self.assertFalse(st_leg.load(enforce_job.LEASE_DOC, fresh=True)[0].get("rerun"))
        st_leg.mutate(enforce_job.LEASE_DOC, lambda d: d.update(rerun=True) or d)
        self.assertTrue(enforce_job.release_or_rerun(st_leg, "new-holder", now=1002))
        self.assertFalse(enforce_job.release_or_rerun(st_leg, "new-holder", now=1003))
        self.assertIsNone(st_leg.load(enforce_job.LEASE_DOC, fresh=True)[0].get("holder"))

    # ------------------------------------------------------------------
    # G2E3-01 (P2): Per-instance RPM shards stay within GCS 1 write/s/object limit across 5 & 20 instances,
    # return HTTP 429 on flush failure without double-counting, safely GC expired shards via ifGenerationMatch,
    # cap parallel peer reads, and still read legacy v1.11.1 `rpm_tpm_window` during rolling upgrades.
    # ------------------------------------------------------------------
    def test_g2e3_01_per_instance_shards_rate_limit_429_gc_cap_and_legacy_rolling_upgrade(self):
        class _RateLimitedBackend(store.MemoryBackend):
            """Simulates GCS: per-object 1 write/s limit, CAS, list_prefix, conditional delete, and latency."""
            backend = "gcs"
            durable = True

            def __init__(self, read_s: float = 0.005, write_s: float = 0.010, min_write_gap_s: float = 1.0):
                super().__init__()
                self.read_s = read_s
                self.write_s = write_s
                self.min_write_gap_s = min_write_gap_s
                self._last_write_mono: dict[str, float] = {}
                self.rate_limited_writes: list[str] = []
                self.write_counts: dict[str, int] = {}
                self.read_counts: dict[str, int] = {}
                self.list_calls = 0
                self.fail_writes_for: set[str] = set()
                self.fail_lists = False

            def load(self, name: str):
                if self.read_s > 0:
                    time.sleep(self.read_s)
                with self._lock:
                    self.read_counts[name] = self.read_counts.get(name, 0) + 1
                return super().load(name)

            def save(self, name: str, doc: dict, generation: int) -> int:
                if self.write_s > 0:
                    time.sleep(self.write_s)
                with self._lock:
                    if name in self.fail_writes_for:
                        raise store.StoreConflict()
                    now_m = time.monotonic()
                    last_m = self._last_write_mono.get(name)
                    if last_m is not None and (now_m - last_m) < self.min_write_gap_s:
                        self.rate_limited_writes.append(name)
                        raise store.StoreConflict()
                    _, cur = self._docs.get(name, ({}, 0))
                    if cur != generation:
                        raise store.StoreConflict()
                    self._docs[name] = (copy.deepcopy(doc), generation + 1)
                    self._updated[name] = time.time()
                    self._last_write_mono[name] = time.monotonic()
                    self.write_counts[name] = self.write_counts.get(name, 0) + 1
                    return generation + 1

            def list_prefix(self, prefix: str, *, max_results: int = 200):
                if self.read_s > 0:
                    time.sleep(self.read_s)
                with self._lock:
                    self.list_calls += 1
                    if self.fail_lists:
                        raise store.StoreError("simulated list failure")
                return super().list_prefix(prefix, max_results=max_results)

        # Part A: 5 instances x 10 workers under a STRICT 1.0 write/sec/object limit -> 0 rate-limit errors,
        # 0 legacy `rpm_tpm_window` writes, 0 events acked before persisted, 0 missing events, user suspended!
        rl_backend = _RateLimitedBackend(read_s=0.005, write_s=0.010, min_write_gap_s=1.0)
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        shared_store = store.DocStore(rl_backend)
        app, fake_gcp = build_test_app(cfg=cfg)
        app.store = shared_store
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 30}], "on_violation": "block_service",
            },
        }) or d)
        t_start = dt.datetime.now(UTC)
        entries = [
            make_inference_entry(
                ALICE, project=HUB, model="gemini-4-carbon",
                ts=t_start + dt.timedelta(milliseconds=i * 10), insert_id="rl-%d" % i,
            )
            for i in range(50)
        ]
        fake_gcp.log_entries.extend(entries)
        instances = [usage_events.RealtimeTracker() for _ in range(5)]
        acked_not_persisted: list[str] = []
        errs: list[Exception] = []
        blocked = [0]
        try:
            def _send_rl(idx: int):
                try:
                    # Stagger second half slightly so each instance executes 2 consecutive flushes across the 1.2s gap.
                    if idx >= 25:
                        time.sleep(0.15)
                    inst = instances[idx % 5]
                    res = usage_events.handle_usage_event(
                        _ctx(app, body=_push_body(entries[idx]), scopes=(auth.INTERNAL_SCOPE,)),
                        tracker=inst,
                    )
                    if res.get("action") == "model_violation_blocked":
                        blocked[0] += 1
                    # Immediately verify event is ALREADY persisted in this instance's shard upon HTTP 200!
                    own_doc, _ = rl_backend.load(inst.rpm_doc_name)
                    if ("rl-%d" % idx) not in ((own_doc.get("u") or {}).get(ALICE) or {}):
                        acked_not_persisted.append("rl-%d" % idx)
                except Exception as exc:  # pylint: disable=broad-except
                    errs.append(exc)

            threads = [threading.Thread(target=_send_rl, args=(i,)) for i in range(50)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=10.0)
            self.assertEqual(errs, [], "zero 429/errors expected under normal 1.2s per-instance pacing")
            rpm_rl = [n for n in rl_backend.rate_limited_writes if n.startswith(usage_events.RPM_WINDOW_DOC)]
            self.assertEqual(rpm_rl, [], "zero RPM shard writes may exceed 1/s per object")
            self.assertNotIn(user_model_rules.RULES_DOC, rl_backend.rate_limited_writes,
                             "concurrent RPM breach across instances must not stampede user_model_rules")
            self.assertEqual(rl_backend.write_counts.get(usage_events.RPM_WINDOW_DOC, 0), 0,
                             "must never write to legacy shared rpm_tpm_window")
            self.assertEqual(acked_not_persisted, [], "0% events may be acknowledged before persisted")
            self.assertGreaterEqual(blocked[0], 1, "user must be suspended across 5 sharded instances")
            merged = usage_events.load_shared_rpm_window(_ctx(app), dt.datetime.now(UTC))
            self.assertEqual(len((merged.get("u") or {}).get(ALICE) or {}), 50, "0 events missing at end of run")
        finally:
            for inst in instances:
                inst.close()

        # Part B: Flush failure returns HTTP 429 (NEVER 200) and Pub/Sub retry does NOT double-count!
        app_f, fg_f = build_test_app(cfg=cfg)
        fb_f = _RateLimitedBackend(read_s=0.0, write_s=0.0, min_write_gap_s=0.0)
        app_f.store = store.DocStore(fb_f)
        app_f.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 2}], "on_violation": "notify",
            },
        }) or d)
        inst_a = usage_events.RealtimeTracker()
        inst_b = usage_events.RealtimeTracker()
        t_f = dt.datetime(2026, 12, 27, 16, 0, 0, tzinfo=UTC)
        e_fail = make_inference_entry(BOB, project=HUB, model="gemini-4-carbon", ts=t_f, insert_id="retry-1")
        try:
            # 1) Shard write fails -> MUST raise HTTP 429 with Retry-After and leave zero ghost entries!
            fb_f.fail_writes_for.add(inst_a.rpm_doc_name)
            with mock.patch.object(caps, "utcnow", return_value=t_f), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=t_f):
                with self.assertRaises(ApiError) as err429:
                    usage_events.handle_usage_event(_ctx(app_f, body=_push_body(e_fail)), tracker=inst_a)
                self.assertEqual(err429.exception.status, 429)
                self.assertTrue(any(k.lower() == "retry-after" for k, _ in (err429.exception.headers or [])))
            self.assertEqual(inst_a.items_for_people([BOB]), [], "failed 429 must not pollute local seen state")

            # 2) Recover and redeliver same event to BOTH inst_a AND inst_b -> counted ONCE (not 2, no rpm=2 violation!)
            fb_f.fail_writes_for.clear()
            with mock.patch.object(caps, "utcnow", return_value=t_f + dt.timedelta(seconds=2)), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=t_f + dt.timedelta(seconds=2)):
                r_a = usage_events.handle_usage_event(_ctx(app_f, body=_push_body(e_fail)), tracker=inst_a)
                r_b = usage_events.handle_usage_event(_ctx(app_f, body=_push_body(e_fail)), tracker=inst_b)
            self.assertEqual(r_a["action"], "under_cap")
            self.assertEqual(r_b["action"], "under_cap")
            rdoc_f, _ = app_f.store.load(user_model_rules.RULES_DOC, fresh=True)
            self.assertEqual(rdoc_f.get("violations") or [], [], "redelivery across 2 shards must count ONCE")

            # 3) Write succeeds then list_prefix fails -> HTTP 429 -> redelivery on inst_a does 0 extra writes & counts ONCE!
            e_list = make_inference_entry(BOB, project=HUB, model="gemini-4-carbon",
                                          ts=t_f + dt.timedelta(seconds=3), insert_id="retry-list-1")
            fb_f.fail_lists = True
            with mock.patch.object(caps, "utcnow", return_value=t_f + dt.timedelta(seconds=15)), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=t_f + dt.timedelta(seconds=15)):
                with self.assertRaises(ApiError) as err_list:
                    usage_events.handle_usage_event(_ctx(app_f, body=_push_body(e_list)), tracker=inst_a)
                self.assertEqual(err_list.exception.status, 429)
            writes_before_retry = fb_f.write_counts.get(inst_a.rpm_doc_name, 0)
            fb_f.fail_lists = False
            with mock.patch.object(caps, "utcnow", return_value=t_f + dt.timedelta(seconds=16)), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=t_f + dt.timedelta(seconds=16)):
                usage_events.handle_usage_event(_ctx(app_f, body=_push_body(e_list)), tracker=inst_a)
            self.assertEqual(fb_f.write_counts.get(inst_a.rpm_doc_name, 0), writes_before_retry,
                             "already-persisted event retry after list failure must do 0 extra writes")
            merged_f = usage_events.load_shared_rpm_window(_ctx(app_f), t_f + dt.timedelta(seconds=16))
            self.assertEqual(sorted((merged_f.get("u") or {}).get(BOB, {}).keys()), ["retry-1", "retry-list-1"])
        finally:
            inst_a.close()
            inst_b.close()

        # Part C: Rolling upgrade reads legacy v1.11.1 `rpm_tpm_window` + v1.12 shards and NEVER deletes legacy doc!
        app_u, _ = build_test_app(cfg=cfg)
        t_u = dt.datetime(2026, 12, 27, 17, 0, 0, tzinfo=UTC)
        app_u.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 3}], "on_violation": "notify",
            },
        }) or d)
        # Seed legacy v1.11.1 single object with 2 events for ALICE.
        app_u.store.mutate(usage_events.RPM_WINDOW_DOC, lambda d: d.update({
            "v": 1,
            "u": {ALICE: {
                "leg-1": {"t": usage_events._epoch(t_u), "m": "gemini-4-carbon", "s": "antigravity", "k": 100},
                "leg-2": {"t": usage_events._epoch(t_u + dt.timedelta(seconds=1)), "m": "gemini-4-carbon", "s": "antigravity", "k": 100},
            }},
        }) or d)
        inst_u = usage_events.RealtimeTracker()
        try:
            e_new = make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon",
                                         ts=t_u + dt.timedelta(seconds=2), insert_id="new-3")
            with mock.patch.object(caps, "utcnow", return_value=t_u + dt.timedelta(seconds=2)), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=t_u + dt.timedelta(seconds=2)):
                usage_events.handle_usage_event(_ctx(app_u, body=_push_body(e_new)), tracker=inst_u)
            rdoc_u, _ = app_u.store.load(user_model_rules.RULES_DOC, fresh=True)
            viols_u = rdoc_u.get("violations") or []
            self.assertEqual(len(viols_u), 1, "legacy 2 + new 1 must trigger rpm=3 during rolling upgrade")
            self.assertEqual(viols_u[0]["observed"], 3)
        finally:
            inst_u.close()

        # Part D: Safe conditional GC (never deletes live, own, legacy, or concurrently-updated shards) + read cap!
        gc_backend = _RateLimitedBackend(read_s=0.0, write_s=0.0, min_write_gap_s=0.0)
        app_gc, _ = build_test_app(cfg=cfg)
        app_gc.store = store.DocStore(gc_backend)
        now_wall = time.time()
        # Seed: legacy doc (aged), 1 live peer, 1 expired peer, 1 raced expired peer (gen bumps before delete), 10 extra live peers.
        for name, inst_id, age_s in (
            (usage_events.RPM_WINDOW_DOC, None, 500.0),
            ("rpm_tpm_window_a11e000000000001", "a11e000000000001", 10.0),
            ("rpm_tpm_window_dead000000000001", "dead000000000001", 400.0),
            ("rpm_tpm_window_face000000000001", "face000000000001", 400.0),
        ):
            app_gc.store.mutate(
                name,
                lambda d, iid=inst_id: d.update({"v": 2, **({"inst": iid} if iid else {}), "u": {}}) or d,
            )
            gc_backend._updated[name] = now_wall - age_s  # pylint: disable=protected-access
        orig_del = gc_backend.delete

        def _racing_delete(name: str, *, generation: int | None = None) -> bool:
            if name == "rpm_tpm_window_face000000000001":
                # Simulate owner reviving the shard right before our conditional DELETE executes!
                doc_r, gen_r = gc_backend.load(name)
                gc_backend.save(name, dict(doc_r, revived=True), gen_r)
            return orig_del(name, generation=generation)

        gc_backend.delete = _racing_delete
        reader_tr = usage_events.RealtimeTracker()
        app_gc.store.mutate(
            reader_tr.rpm_doc_name,
            lambda d: d.update({"v": 2, "inst": reader_tr.instance_id, "u": {}}) or d,
        )
        gc_backend._updated[reader_tr.rpm_doc_name] = now_wall - 400.0  # even if idle, NEVER delete own shard!
        try:
            usage_events.load_shared_rpm_window(
                _ctx(app_gc), dt.datetime.now(UTC), tracker=reader_tr, own_doc={"v": 2, "u": {}},
                run_gc=True, force_gc=True,
            )
            remaining = {e["name"] for e in gc_backend.list_prefix(usage_events.RPM_WINDOW_DOC)}
            self.assertNotIn("rpm_tpm_window_dead000000000001", remaining, "abandoned >300s shard must be deleted")
            self.assertIn("rpm_tpm_window_a11e000000000001", remaining, "live peer shard must NOT be deleted")
            self.assertIn("rpm_tpm_window_face000000000001", remaining, "revived shard (412) must NOT be deleted")
            self.assertIn(reader_tr.rpm_doc_name, remaining, "own shard must NOT be deleted")
            self.assertIn(usage_events.RPM_WINDOW_DOC, remaining, "legacy v1.11.1 doc must NOT be deleted")

            # Cap test: 10 newest live peer shards with RPM_SHARD_MAX_READ=4 -> at most 4 peer GETs!
            gc_backend._updated["rpm_tpm_window_face000000000001"] = now_wall - 25.0  # pylint: disable=protected-access
            gc_backend._updated["rpm_tpm_window_a11e000000000001"] = now_wall - 20.0  # pylint: disable=protected-access
            for idx in range(10):
                inst_h = "ca000000000000%02x" % idx
                sname = "rpm_tpm_window_" + inst_h
                app_gc.store.mutate(sname, lambda d, i=idx, ih=inst_h: d.update({"v": 2, "inst": ih, "u": {ALICE: {"k%d" % i: {
                    "t": usage_events._epoch(dt.datetime.now(UTC)), "m": "gemini-4-carbon", "s": "antigravity", "k": 10,
                }}}}) or d)
                gc_backend._updated[sname] = now_wall - (10 - idx) * 0.5  # higher idx = strictly more recent
            gc_backend.read_counts.clear()
            app_gc.store.clear_cache()
            with mock.patch.object(usage_events, "RPM_SHARD_MAX_READ", 4):
                capped = usage_events.load_shared_rpm_window(
                    _ctx(app_gc), dt.datetime.now(UTC), tracker=reader_tr, own_doc={"v": 2, "u": {}},
                )
            peer_reads = sum(v for k, v in gc_backend.read_counts.items() if k.startswith("rpm_tpm_window_"))
            self.assertLessEqual(peer_reads, 4, "peer shard reads must respect RPM_SHARD_MAX_READ cap")
            # Most-recent 4 shards (idx 6, 7, 8, 9) were chosen!
            self.assertEqual(set((capped.get("u") or {}).get(ALICE, {}).keys()), {"k6", "k7", "k8", "k9"})

            # Second read with unchanged generations elides all 4 GETs via DocStore.load_at_generation!
            gc_backend.read_counts.clear()
            with mock.patch.object(usage_events, "RPM_SHARD_MAX_READ", 4):
                usage_events.load_shared_rpm_window(
                    _ctx(app_gc), dt.datetime.now(UTC), tracker=reader_tr, own_doc={"v": 2, "u": {}},
                )
            self.assertEqual(sum(gc_backend.read_counts.values()), 0, "unchanged generations must elide GCS GETs")
        finally:
            reader_tr.close()

        # Part E: FileBackend & GcsBackend list_prefix / conditional delete / load_at_generation contracts!
        with tempfile.TemporaryDirectory() as tmp:
            fb = store.FileBackend(tmp)
            fs = store.DocStore(fb)
            fs.mutate("rpm_tpm_window_aa00000000000001", lambda d: d.update({"x": 1}) or d)
            fs.mutate("user_caps", lambda d: d.update({"x": 2}) or d)
            listed = fs.list_prefix("rpm_tpm_window")
            self.assertEqual([e["name"] for e in listed], ["rpm_tpm_window_aa00000000000001"])
            with self.assertRaises(store.StoreConflict):
                fs.delete("rpm_tpm_window_aa00000000000001", generation=listed[0]["generation"] + 999)
            self.assertTrue(fs.delete("rpm_tpm_window_aa00000000000001", generation=listed[0]["generation"]))
            self.assertEqual(fs.list_prefix("rpm_tpm_window"), [])

        class _FakeGcsRest:
            def __init__(self):
                self.calls: list[tuple] = []

            def request(self, method, url, *, quota_project="", params=None, data=None, headers=None,
                        expect_json=True, allow_not_found=False, **_kw):
                self.calls.append((method, url, dict(params or {})))
                if method == "GET" and url.endswith("/o"):
                    return {
                        "items": [
                            {"name": "pfx/rpm_tpm_window_0011223344556677.json", "generation": "42",
                             "updated": "2026-12-27T17:00:00Z"},
                            {"name": "pfx/rpm_tpm_window.json", "generation": "7",
                             "updated": "2026-12-27T16:59:00Z"},
                            {"name": "pfx/ignored.txt", "generation": "1"},
                        ],
                    }, {}
                if method == "DELETE":
                    if (params or {}).get("ifGenerationMatch") == "99":
                        raise GcpError("precondition", status=412, message="gen mismatch")
                    return b"", {}
                raise AssertionError("unexpected call: %s %s" % (method, url))

        fg_rest = _FakeGcsRest()
        gb = store.GcsBackend(fg_rest, "state-bkt", "pfx", lambda: HUB)
        g_listed = gb.list_prefix("rpm_tpm_window")
        self.assertEqual([(e["name"], e["generation"]) for e in g_listed], [
            ("rpm_tpm_window_0011223344556677", 42),
            ("rpm_tpm_window", 7),
        ])
        with self.assertRaises(store.StoreConflict):
            gb.delete("rpm_tpm_window_0011223344556677", generation=99)
        self.assertTrue(gb.delete("rpm_tpm_window_0011223344556677", generation=42))
        self.assertTrue(any(m == "DELETE" and p.get("ifGenerationMatch") == "42" for m, _, p in fg_rest.calls))

    # ------------------------------------------------------------------
    # G2E3-02 (P3): Legacy v1.11.1 Job holding `enforcer_lease` sees `enforcer_lease.rerun = True`
    # (at most 1 write during rolling upgrade / rollback), while steady-state v1.12+ Jobs cause ZERO
    # writes to `enforcer_lease` on overlapping triggers!
    # ------------------------------------------------------------------
    def test_g2e3_02_legacy_v1111_job_sees_rerun_mark_with_zero_v112_lease_contention(self):
        # 1) Legacy v1.11.1 Job holds lease (acquired_at=1000, version="1.11.1", NO rerun_doc_at)
        st = store.DocStore(store.MemoryBackend())
        st.mutate(enforce_job.LEASE_DOC, lambda d: d.update({
            "holder": "job-v1111", "expires_at": 1600.0, "acquired_at": 1000.0,
            "rerun": False, "version": "1.11.1", "version_at": 1000.0,
        }) or d)
        lease_writes = [0]
        orig_mut = st.mutate

        def _spy(name, fn, *a, **kw):
            if name == enforce_job.LEASE_DOC:
                lease_writes[0] += 1
            return orig_mut(name, fn, *a, **kw)

        st.mutate = _spy
        for i in range(25):
            self.assertEqual(enforce_job.request_rerun_if_held(st, now=1010.0 + i), "job-v1111")
            self.assertFalse(enforce_job.acquire_lease(st, "peer-%d" % i, now=1010.0 + i))
        # Legacy Job sees enforcer_lease.rerun == True AND new peers see enforcer_rerun.pending == True,
        # with AT MOST ONE write to enforcer_lease across 50 overlapping triggers!
        self.assertTrue(st.load(enforce_job.LEASE_DOC, fresh=True)[0]["rerun"])
        self.assertTrue(enforce_job.peek_rerun(st)["pending"])
        self.assertEqual(lease_writes[0], 1, "at most 1 enforcer_lease write even for legacy v1.11.1 holder")

        # 2) Steady-state v1.12+ Job holds lease (rerun_doc_at == acquired_at) -> ZERO enforcer_lease writes!
        st2 = store.DocStore(store.MemoryBackend())
        self.assertTrue(enforce_job.acquire_lease(st2, "job-v1120", now=2000.0))
        doc2 = st2.load(enforce_job.LEASE_DOC, fresh=True)[0]
        self.assertEqual(doc2["rerun_doc_at"], doc2["acquired_at"])
        lease_writes2 = [0]
        orig_mut2 = st2.mutate
        st2.mutate = lambda n, fn, *a, **kw: (lease_writes2.__setitem__(0, lease_writes2[0] + (1 if n == enforce_job.LEASE_DOC else 0)), orig_mut2(n, fn, *a, **kw))[1]
        for i in range(25):
            self.assertEqual(enforce_job.request_rerun_if_held(st2, now=2010.0 + i), "job-v1120")
            self.assertFalse(enforce_job.acquire_lease(st2, "peer-%d" % i, now=2010.0 + i))
        self.assertEqual(lease_writes2[0], 0, "steady-state v1.12+ holder must have ZERO enforcer_lease writes")
        self.assertFalse(st2.load(enforce_job.LEASE_DOC, fresh=True)[0]["rerun"])
        self.assertTrue(enforce_job.peek_rerun(st2)["pending"])

        # 3) Rollback scenario: v1.12 ran at t=900 (stamped rerun_doc_at=900), then v1.11.1 took lease at t=1000
        #    (updated acquired_at=1000, left stale rerun_doc_at=900) -> detected as legacy holder!
        st3 = store.DocStore(store.MemoryBackend())
        st3.mutate(enforce_job.LEASE_DOC, lambda d: d.update({
            "holder": "job-rolled-back-v1111", "expires_at": 1600.0, "acquired_at": 1000.0,
            "rerun": False, "version": "1.11.1", "version_at": 1000.0, "rerun_doc_at": 900.0,
        }) or d)
        self.assertEqual(enforce_job.request_rerun_if_held(st3, now=1010.0), "job-rolled-back-v1111")
        self.assertTrue(st3.load(enforce_job.LEASE_DOC, fresh=True)[0]["rerun"])

    # ------------------------------------------------------------------
    # G2E4-01 (P2): Strict 16-hex shard name + document `inst` check + server-time-only age comparison
    # (never deletes foreign backups or live shards even under +/-10 minute local clock skew!)
    # ------------------------------------------------------------------
    def test_g2e4_01_shard_gc_foreign_doc_guard_inst_check_and_clock_skew_plus_minus_10m(self):
        import email.utils
        import urllib.parse

        class _ServerClockGcsHttp:
            """Fake GCS REST server with its own authoritative server clock, generations, Date header, and CAS."""
            def __init__(self, server_epoch: float):
                self.server_epoch = server_epoch
                self.objs: dict[str, tuple[bytes, int, float]] = {}  # obj -> (bytes, gen, updated_epoch)

            def _date_hdr(self) -> str:
                return email.utils.formatdate(self.server_epoch, usegmt=True)

            def _iso(self, ep: float) -> str:
                return dt.datetime.fromtimestamp(ep, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

            def put_raw(self, obj: str, payload: dict, updated_epoch: float) -> int:
                raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                _, g, _ = self.objs.get(obj, (b"", 0, 0.0))
                self.objs[obj] = (raw, g + 1, updated_epoch)
                return g + 1

            def request(self, method, url, *, quota_project="", params=None, data=None, headers=None,
                        expect_json=True, allow_not_found=False, **_kw):
                hdrs = {"Date": self._date_hdr()}
                if method == "GET" and "/o" not in url:
                    return {"name": "state-bkt"}, hdrs
                if method == "GET" and url.endswith("/o"):
                    pfx = (params or {}).get("prefix", "")
                    items = [
                        {"name": k, "generation": str(g), "updated": self._iso(u)}
                        for k, (_, g, u) in self.objs.items() if k.startswith(pfx)
                    ]
                    return {"items": items}, hdrs
                if method == "GET":
                    obj = urllib.parse.unquote(url.split("/o/", 1)[1])
                    if obj not in self.objs:
                        raise GcpError("not_found", status=404, message="404")
                    raw, g, _ = self.objs[obj]
                    return raw, dict(hdrs, **{"x-goog-generation": str(g)})
                if method == "POST":
                    obj = (params or {}).get("name")
                    want_gen = int((params or {}).get("ifGenerationMatch") or 0)
                    _, cur_g, _ = self.objs.get(obj, (b"", 0, 0.0))
                    if cur_g != want_gen:
                        raise GcpError("precondition", status=412, message="gen mismatch")
                    self.objs[obj] = (data, cur_g + 1, self.server_epoch)
                    return {"generation": str(cur_g + 1), "updated": self._iso(self.server_epoch)}, hdrs
                if method == "DELETE":
                    obj = urllib.parse.unquote(url.split("/o/", 1)[1])
                    if obj not in self.objs:
                        raise GcpError("not_found", status=404, message="404")
                    _, cur_g, _ = self.objs[obj]
                    if (params or {}).get("ifGenerationMatch") is not None:
                        if int(params["ifGenerationMatch"]) != cur_g:
                            raise GcpError("precondition", status=412, message="gen mismatch")
                    del self.objs[obj]
                    return b"", hdrs
                raise AssertionError("unexpected: %s %s" % (method, url))

        srv_dt = dt.datetime(2026, 12, 27, 19, 0, 0, tzinfo=UTC)
        srv_epoch = srv_dt.timestamp()
        gcs_http = _ServerClockGcsHttp(srv_epoch)
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        # Seed foreign & expired objects in bucket
        gcs_http.put_raw("pfx/rpm_tpm_window_backup.json", {"backup": True, "u": {}}, srv_epoch - 600.0)
        gcs_http.put_raw("pfx/rpm_tpm_window_0123456789abcdef_bak.json", {"backup": True}, srv_epoch - 600.0)
        # Exact 16-hex name, aged >300s, but foreign JSON without matching `inst` / `v=2` -> MUST NOT delete!
        gcs_http.put_raw("pfx/rpm_tpm_window_deadbeefcafebabe.json", {"custom_admin_note": "keep"}, srv_epoch - 600.0)
        # Exact 16-hex name, aged >300s, mismatched `inst` -> MUST NOT delete!
        gcs_http.put_raw("pfx/rpm_tpm_window_aaaa1111bbbb2222.json", {"v": 2, "inst": "0000000000000000", "u": {}}, srv_epoch - 600.0)
        # Legacy v1.11.1 doc, aged >300s -> MUST NOT delete!
        gcs_http.put_raw("pfx/rpm_tpm_window.json", {"v": 1, "u": {}}, srv_epoch - 600.0)
        # Genuine expired v2 shard with matching `inst` -> MUST be deleted!
        gcs_http.put_raw("pfx/rpm_tpm_window_1111222233334444.json", {"v": 2, "inst": "1111222233334444", "u": {}}, srv_epoch - 600.0)

        # Busy Instance B writes 20 events at server time T (live!)
        app_b, shared_gcp = build_test_app(cfg=cfg)
        app_b.store = store.DocStore(store.GcsBackend(gcs_http, "state-bkt", "pfx", lambda: HUB))
        app_b.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 21}], "on_violation": "block_service",
            },
        }) or d)
        inst_b = usage_events.RealtimeTracker()
        b_entries = [
            make_inference_entry(
                ALICE, project=HUB, model="gemini-4-carbon",
                ts=srv_dt - dt.timedelta(seconds=20 - i), insert_id="skew-b-%d" % i,
            )
            for i in range(20)
        ]
        shared_gcp.log_entries.extend(b_entries)
        try:
            with mock.patch.object(caps, "utcnow", return_value=srv_dt), \
                 mock.patch.object(user_model_rules, "utcnow", return_value=srv_dt):
                for ent in b_entries:
                    usage_events._record_shared_rpm_tpm(  # pylint: disable=protected-access
                        _ctx(app_b), usage_events.make_normalizer(_ctx(app_b))(ent), srv_dt,
                        force_flush=True, tracker=inst_b,
                    )
            b_obj = "pfx/%s.json" % inst_b.rpm_doc_name
            self.assertIn(b_obj, gcs_http.objs)

            # (a) Instance A has clock +10 MINUTES AHEAD (local = server + 600s)!
            app_a, _ = build_test_app(cfg=cfg, gcp=shared_gcp)
            app_a.store = store.DocStore(store.GcsBackend(gcs_http, "state-bkt", "pfx", lambda: HUB))
            inst_a = usage_events.RealtimeTracker()
            skew_plus_10m = srv_dt + dt.timedelta(minutes=10)
            e21 = make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon",
                                       ts=srv_dt + dt.timedelta(seconds=1), insert_id="skew-a-21")
            # First test with e21 NOT in Cloud Logging yet: +10m clock skew must return 429 (NOT premature unverified!)
            try:
                with mock.patch.object(time, "time", return_value=srv_epoch + 600.0), \
                     mock.patch.object(caps, "utcnow", return_value=skew_plus_10m), \
                     mock.patch.object(user_model_rules, "utcnow", return_value=skew_plus_10m):
                    with self.assertRaises(ApiError) as hold429:
                        usage_events.handle_usage_event(
                            _ctx(app_a, body=_push_body(e21), scopes=(auth.INTERNAL_SCOPE,)),
                            tracker=inst_a,
                        )
                    self.assertEqual(hold429.exception.status, 429,
                                     "+10m clock skew must NOT prematurely write off event as unverified")

                # Instance B's live shard MUST still exist, foreign docs MUST still exist, genuine expired shard deleted!
                self.assertIn(b_obj, gcs_http.objs, "+10m skewed instance MUST NOT delete busy Instance B's live shard")
                self.assertIn("pfx/rpm_tpm_window_backup.json", gcs_http.objs, "foreign backup must NOT be deleted")
                self.assertIn("pfx/rpm_tpm_window_0123456789abcdef_bak.json", gcs_http.objs, "non-16hex suffix must NOT be deleted")
                self.assertIn("pfx/rpm_tpm_window_deadbeefcafebabe.json", gcs_http.objs, "foreign JSON without inst must NOT be deleted")
                self.assertIn("pfx/rpm_tpm_window_aaaa1111bbbb2222.json", gcs_http.objs, "mismatched inst must NOT be deleted")
                self.assertIn("pfx/rpm_tpm_window.json", gcs_http.objs, "legacy v1.11.1 doc must NOT be deleted")
                self.assertNotIn("pfx/rpm_tpm_window_1111222233334444.json", gcs_http.objs, "expired v2 shard with matching inst MUST be deleted")

                # Now Cloud Logging indexes e21 -> +10m skewed Instance A counts all 21/21 events and suspends ALICE!
                shared_gcp.log_entries.append(e21)
                with mock.patch.object(time, "time", return_value=srv_epoch + 601.0), \
                     mock.patch.object(caps, "utcnow", return_value=skew_plus_10m + dt.timedelta(seconds=1)), \
                     mock.patch.object(user_model_rules, "utcnow", return_value=skew_plus_10m + dt.timedelta(seconds=1)):
                    ack21 = usage_events.handle_usage_event(
                        _ctx(app_a, body=_push_body(e21), scopes=(auth.INTERNAL_SCOPE,)),
                        tracker=inst_a,
                    )
                self.assertEqual(ack21["action"], "model_violation_blocked",
                                 "+10m skewed instance MUST count all 21 events and suspend ALICE")
            finally:
                inst_a.close()

            # (b) Instance C has clock -10 MINUTES BEHIND (local = server - 600s)!
            # Seed another genuinely expired v2 shard (updated = srv_epoch - 400s): even with local clock -10m behind,
            # server Date header proves age = 400s >= 300s so it IS cleaned up, while live B shard is kept and counted!
            gcs_http.put_raw("pfx/rpm_tpm_window_5555666677778888.json", {"v": 2, "inst": "5555666677778888", "u": {}}, srv_epoch - 400.0)
            app_c, _ = build_test_app(cfg=cfg, gcp=shared_gcp)
            app_c.store = store.DocStore(store.GcsBackend(gcs_http, "state-bkt", "pfx", lambda: HUB))
            inst_c = usage_events.RealtimeTracker()
            skew_minus_10m = srv_dt - dt.timedelta(minutes=10)
            e22 = make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon",
                                       ts=srv_dt + dt.timedelta(seconds=2), insert_id="skew-c-22")
            try:
                with mock.patch.object(time, "time", return_value=srv_epoch - 600.0), \
                     mock.patch.object(caps, "utcnow", return_value=skew_minus_10m), \
                     mock.patch.object(user_model_rules, "utcnow", return_value=skew_minus_10m):
                    items_c = usage_events._record_shared_rpm_tpm(  # pylint: disable=protected-access
                        _ctx(app_c), usage_events.make_normalizer(_ctx(app_c))(e22), skew_minus_10m,
                        force_flush=True, tracker=inst_c,
                    )
                self.assertEqual(len(items_c), 22, "-10m skewed instance must count all 22 events across shards")
                self.assertIn(b_obj, gcs_http.objs)
                self.assertNotIn("pfx/rpm_tpm_window_5555666677778888.json", gcs_http.objs,
                                 "-10m skewed instance still cleans truly expired shards using server Date time")
            finally:
                inst_c.close()
        finally:
            inst_b.close()

    # ------------------------------------------------------------------
    # G2E4-03 (P3, code half): Compact v2 string-table encoding (~4.5x smaller JSON) + batch-scoped people filter
    # ------------------------------------------------------------------
    def test_g2e4_03_compact_v2_shard_size_and_batch_scoped_merge(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, _ = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        now = dt.datetime(2026, 12, 27, 19, 10, 0, tzinfo=UTC)
        tr = usage_events.RealtimeTracker()
        try:
            pending = {}
            for i in range(1000):
                who = ALICE if i < 20 else ("u%03d@company.com" % (i % 50))
                iid = "cmp-%d" % i
                pending[iid] = (who, {
                    "t": usage_events._epoch(now - dt.timedelta(seconds=i % 60)),
                    "m": "gemini-4-carbon", "s": "antigravity", "k": 1000,
                    "p": "google", "pr": HUB, "i": iid, "lp": HUB,
                    "li": "businessaicode.googleapis.com%2Finference_response",
                })
            doc = usage_events._flush_own_rpm_shard(ctx, tr.rpm_doc_name, tr.instance_id, pending, now)  # pylint: disable=protected-access
            self.assertIsInstance(doc.get("t"), list)
            raw_bytes = len(json.dumps(doc, separators=(",", ":")).encode("utf-8"))
            self.assertLess(raw_bytes, 60 * 1024, "1,000 events must serialize well under 60 KB (compact v2)")

            # Batch-scoped read for {ALICE} returns ONLY ALICE (not the other 49 users), while people=None returns all!
            scoped = usage_events.load_shared_rpm_window(ctx, now, people={ALICE})
            self.assertEqual(set((scoped.get("u") or {}).keys()), {ALICE})
            self.assertEqual(len(scoped["u"][ALICE]), 20)
            full = usage_events.load_shared_rpm_window(ctx, now)
            self.assertGreaterEqual(len(full["u"]), 50)
        finally:
            tr.close()

    # ------------------------------------------------------------------
    # G2E4-04 (P3): Partial peer read failure retries once, logs visible WARNING, and scheduled backstop catches
    # ------------------------------------------------------------------
    def test_g2e4_04_partial_peer_read_retries_once_warns_and_scheduled_backstop_catches(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 19, 20, 0, tzinfo=UTC)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 8}], "on_violation": "block_service",
            },
        }) or d)
        # Seed 4 peer shards with 2 events each (total 8 -> meets rpm=8)
        peer_names = ["rpm_tpm_window_000000000000000%d" % i for i in range(1, 5)]
        all_entries = []
        for idx, sname in enumerate(peer_names):
            inst_id = sname.rsplit("_", 1)[1]
            pending = {}
            for j in range(2):
                ent = make_inference_entry(
                    ALICE, project=HUB, model="gemini-4-carbon",
                    ts=now - dt.timedelta(seconds=idx * 2 + j), insert_id="p4-%d-%d" % (idx, j),
                )
                all_entries.append(ent)
                norm = usage_events.make_normalizer(_ctx(app))(ent)
                pending[norm["key"]] = (ALICE, usage_events._encode_rpm_item(norm))  # pylint: disable=protected-access
            usage_events._flush_own_rpm_shard(_ctx(app), sname, inst_id, pending, now)  # pylint: disable=protected-access
        fake_gcp.log_entries.extend(all_entries)

        # Case 1: 3 of 4 peers fail ONCE (transient 503) and succeed on retry -> all 8 events read, no incomplete_peers!
        fail_once = {peer_names[0], peer_names[1], peer_names[2]}
        orig_load = app.store.backend.load

        def _flaky_once(name: str):
            if name in fail_once:
                fail_once.remove(name)
                raise store.StoreError("simulated transient 503")
            return orig_load(name)

        app.store.backend.load = _flaky_once
        app.store.clear_cache()
        merged_ok = usage_events.load_shared_rpm_window(_ctx(app), now)
        self.assertEqual(len((merged_ok.get("u") or {}).get(ALICE) or {}), 8)
        self.assertNotIn("incomplete_peers", merged_ok)

        # Case 2: 3 of 4 peers fail persistently -> emits visible WARNING & flags incomplete_peers == 3
        fail_always = {peer_names[0], peer_names[1], peer_names[2]}

        def _fail_3(name: str):
            if name in fail_always:
                raise store.StoreError("simulated persistent 503")
            return orig_load(name)

        app.store.backend.load = _fail_3
        app.store.clear_cache()
        with self.assertLogs("usage_caps_api.usage_events", level="WARNING") as cm_warn:
            merged_part = usage_events.load_shared_rpm_window(_ctx(app), now)
        self.assertEqual(merged_part.get("incomplete_peers"), 3)
        self.assertEqual(len((merged_part.get("u") or {}).get(ALICE) or {}), 2)
        self.assertTrue(any("partial read: 3 of 4" in line for line in cm_warn.output), cm_warn.output)

        # Once peers recover, scheduled evaluate_all checks again and suspends ALICE!
        app.store.backend.load = orig_load
        app.store.clear_cache()
        ev_res = user_model_rules.evaluate_all(_ctx(app), now=now + dt.timedelta(seconds=5))
        self.assertIn(ALICE, ev_res.get("blocked") or [])

    # ------------------------------------------------------------------
    # G2E4-05 (P3): Failed `user_caps` write MUST NOT mark violation `actioned` so next run blocks the user!
    # ------------------------------------------------------------------
    def test_g2e4_05_user_caps_write_failure_does_not_mark_actioned_and_next_run_blocks(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 19, 30, 0, tzinfo=UTC)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "deny_list", "models": ["claude-test-sonnet"], "surfaces": ["antigravity"],
                "limits": [], "on_violation": "block_service",
            },
        }) or d)
        fake_gcp.log_entries.append(
            make_inference_entry(ALICE, project=HUB, model="claude-test-sonnet", ts=now, insert_id="deny-1")
        )
        # Inject a one-shot storage failure on `user_caps` mutate during evaluate_all!
        orig_mutate = app.store.mutate
        fail_caps = [True]

        def _fail_user_caps_once(name, fn, *a, **kw):
            if name == caps.USER_CAPS_DOC and fail_caps[0]:
                fail_caps[0] = False
                raise store.StoreError("simulated user_caps write failure")
            return orig_mutate(name, fn, *a, **kw)

        app.store.mutate = _fail_user_caps_once
        with mock.patch.object(user_model_rules, "utcnow", return_value=now), \
             mock.patch.object(caps, "utcnow", return_value=now):
            with self.assertRaises(store.StoreError):
                user_model_rules.evaluate_all(_ctx(app), now=now)
        # Violation MUST NOT be marked actioned while block failed to save!
        rdoc_after_fail, _ = app.store.load(user_model_rules.RULES_DOC, fresh=True)
        self.assertEqual(rdoc_after_fail.get("actioned") or {}, {},
                         "failed user_caps write must NOT mark violation as actioned")
        self.assertEqual(rdoc_after_fail.get("violations") or [], [])
        cdoc_after_fail, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertNotIn(ALICE, cdoc_after_fail.get("blocks") or {})

        # Next scheduled run retries cleanly and BLOCKS ALICE!
        with mock.patch.object(user_model_rules, "utcnow", return_value=now + dt.timedelta(minutes=1)), \
             mock.patch.object(caps, "utcnow", return_value=now + dt.timedelta(minutes=1)):
            ev_retry = user_model_rules.evaluate_all(_ctx(app), now=now + dt.timedelta(minutes=1))
        self.assertIn(ALICE, ev_retry.get("blocked") or [])
        cdoc_ok, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertIn(ALICE, cdoc_ok.get("blocks") or {})
        rdoc_ok, _ = app.store.load(user_model_rules.RULES_DOC, fresh=True)
        self.assertTrue(rdoc_ok.get("actioned"), "actioned is recorded once block succeeds")

    # ------------------------------------------------------------------
    # G2E5-01 (P2): Forged future event (+10m / +1d) clamped to server_time + 60s; never clears other users' counts
    # or drops innocent events in the same flush batch!
    # ------------------------------------------------------------------
    def test_g2e5_01_forged_future_event_clamped_and_never_clears_other_users_rpm(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                "limits": [{"model": "gemini-4-carbon", "rpm": 30}], "on_violation": "block_service",
            },
        }) or d)
        now = dt.datetime.now(UTC)
        inst_a = usage_events.RealtimeTracker()
        inst_b = usage_events.RealtimeTracker()
        try:
            # 1) Same-batch check: innocent ALICE event + future BOB event (+10m) BOTH saved, BOB's ts clamped <= now+60s!
            enc_ok = usage_events._encode_rpm_item({  # pylint: disable=protected-access
                "key": "ok-1", "ts": now, "model": "gemini-4-carbon", "surface": "antigravity",
                "total_tokens": 10, "insert_id": "ok-1",
            })
            enc_fut = usage_events._encode_rpm_item({  # pylint: disable=protected-access
                "key": "fut-1", "ts": now + dt.timedelta(seconds=600), "model": "gemini-4-carbon",
                "surface": "antigravity", "total_tokens": 10, "insert_id": "fut-1",
            })
            doc_batch = usage_events._flush_own_rpm_shard(  # pylint: disable=protected-access
                _ctx(app), inst_a.rpm_doc_name, inst_a.instance_id,
                {"ok-1": (ALICE, enc_ok), "fut-1": (BOB, enc_fut)}, now,
            )
            self.assertIn(ALICE, doc_batch.get("u") or {}, "innocent event in same batch must NOT be dropped")
            self.assertIn(BOB, doc_batch.get("u") or {}, "future event clamped (not dropping batch)")
            bob_ev = usage_events._unpack_rpm_event("fut-1", doc_batch["u"][BOB]["fut-1"], doc_batch.get("t"))  # pylint: disable=protected-access
            self.assertLessEqual(bob_ev["t"], usage_events._epoch(now) + usage_events.RPM_FUTURE_SKEW_SECONDS + 0.5)

            # 2) Two-instance Pub/Sub flow on a clean app: ALICE sends 20 to A, Mallory sends forged +10m event
            #    (NOT in Logging) to A, ALICE sends 15 to B -> ALICE's 20 events survive and ALICE is blocked at 35 of 30!
            app2, fake_gcp2 = build_test_app(cfg=cfg)
            app2.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
                "default": {
                    "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
                    "limits": [{"model": "gemini-4-carbon", "rpm": 30}], "on_violation": "block_service",
                },
            }) or d)
            inst_a2 = usage_events.RealtimeTracker()
            try:
                with mock.patch.object(usage_events, "RPM_FLUSH_INTERVAL_SECONDS", 0.01):
                    for i in range(20):
                        e = make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon",
                                                 ts=now + dt.timedelta(milliseconds=i), insert_id="g2e5-a-%d" % i)
                        fake_gcp2.log_entries.append(e)
                        usage_events.handle_usage_event(
                            _ctx(app2, body=_push_body(e), scopes=(auth.INTERNAL_SCOPE,)), tracker=inst_a2,
                        )
                    # Forged future event (+10m, NOT in Cloud Logging) from another user
                    forged = make_inference_entry("mallory@company.com", project=HUB, model="gemini-4-carbon",
                                                  ts=now + dt.timedelta(minutes=10), insert_id="forged-future-1")
                    usage_events.handle_usage_event(
                        _ctx(app2, body=_push_body(forged), scopes=(auth.INTERNAL_SCOPE,)), tracker=inst_a2,
                    )
                    # ALICE sends 15 more to inst_b -> MUST block!
                    blocked_any = False
                    for i in range(15):
                        e = make_inference_entry(ALICE, project=HUB, model="gemini-4-carbon",
                                                 ts=now + dt.timedelta(seconds=1, milliseconds=i),
                                                 insert_id="g2e5-b-%d" % i)
                        fake_gcp2.log_entries.append(e)
                        res = usage_events.handle_usage_event(
                            _ctx(app2, body=_push_body(e), scopes=(auth.INTERNAL_SCOPE,)), tracker=inst_b,
                        )
                        if res.get("action") == "model_violation_blocked":
                            blocked_any = True
                    self.assertTrue(blocked_any, "forged +10m event from Mallory must NOT prevent ALICE from being blocked")
                    cdoc, _ = app2.store.load(caps.USER_CAPS_DOC, fresh=True)
                    self.assertIn(ALICE, cdoc.get("blocks") or {})
            finally:
                inst_a2.close()
        finally:
            inst_a.close()
            inst_b.close()

    # ------------------------------------------------------------------
    # G2E5-02 (P2): Compare-and-skip in `save_blocks` prevents 20 concurrent instances from stampeding `user_caps`
    # ------------------------------------------------------------------
    def test_g2e5_02_save_blocks_compare_and_skip_limits_concurrent_user_caps_writes(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        shared_backend = store.MemoryBackend()
        apps = []
        shared_gcp = None
        for _ in range(10):
            a, fg = build_test_app(cfg=cfg) if shared_gcp is None else build_test_app(cfg=cfg, gcp=shared_gcp)
            if shared_gcp is None:
                shared_gcp = fg
            a.store = store.DocStore(shared_backend)
            apps.append(a)
        rule = {
            "mode": "unrestricted", "models": [], "surfaces": ["antigravity"],
            "limits": [{"model": "gemini-4-carbon", "rpm": 5}], "on_violation": "block_service",
        }
        apps[0].store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({"default": rule}) or d)

        user_caps_saves = [0]
        orig_save = shared_backend.save

        def _count_save(name, doc, gen):
            res = orig_save(name, doc, gen)
            if name == caps.USER_CAPS_DOC:
                user_caps_saves[0] += 1
            return res

        shared_backend.save = _count_save
        now = dt.datetime(2026, 12, 27, 19, 40, 0, tzinfo=UTC)
        # 10 separate instances simultaneously call apply_violations for the same RPM breach (with 1-10s clock jitter
        # in `until` so we also verify slight `until` differences don't trigger redundant writes!).
        barrier = threading.Barrier(10)
        errors: list[Exception] = []

        def _race(idx: int):
            try:
                t_i = now + dt.timedelta(seconds=idx % 4)
                found = [{
                    "email": ALICE, "rule": rule, "rule_source": "default",
                    "violations": [{"type": "limit_exceeded", "metric": "rpm", "model": "gemini-4-carbon",
                                    "surface": "antigravity", "projects": [HUB], "limit": 5, "observed": 10}],
                    "surface_hits": {"antigravity"}, "window_id": "2026-12-27T19:40", "unverified": None,
                }]
                barrier.wait(timeout=5.0)
                with mock.patch.object(user_model_rules, "utcnow", return_value=t_i), \
                     mock.patch.object(caps, "utcnow", return_value=t_i):
                    user_model_rules.apply_violations(_ctx(apps[idx]), found, trigger="usage_event", population=1)
            except Exception as exc:  # pylint: disable=broad-except
                errors.append(exc)

        threads = [threading.Thread(target=_race, args=(i,)) for i in range(10)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=10.0)
        self.assertEqual(errors, [])
        # At most 1 save for blocks + 1 save for applied_denies (never 10 redundant block writes!).
        self.assertLessEqual(user_caps_saves[0], 2,
                             "compare-and-skip must avoid N concurrent user_caps writes (got %d)" % user_caps_saves[0])

    # ------------------------------------------------------------------
    # G2E5-03 (P3): Failed `user_model_rules` mark write after `user_caps` save -> next retry finishes IAM + webhooks
    # exactly once (and third run does zero duplicate IAM/webhooks)!
    # ------------------------------------------------------------------
    def test_g2e5_03_failed_rules_mark_retries_iam_and_webhooks_exactly_once(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 19, 50, 0, tzinfo=UTC)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "deny_list", "models": ["claude-test-sonnet"], "surfaces": ["antigravity"],
                "limits": [], "on_violation": "block_service",
            },
        }) or d)
        fake_gcp.log_entries.append(
            make_inference_entry(ALICE, project=HUB, model="claude-test-sonnet", ts=now, insert_id="mark-fail-1")
        )
        sent_events: list[str] = []

        def _capture_single(_ctx_arg, event, _data, **_kw):
            sent_events.append(event)
            return []

        def _capture_batch(_ctx_arg, items, **_kw):
            for ev_name, _data in items:
                sent_events.append(ev_name)
            return []

        # Fail the FIRST write to `user_model_rules` (after `user_caps` block was already saved!)
        orig_mutate = app.store.mutate
        fail_rules = [True]

        def _fail_rules_once(name, fn, *a, **kw):
            if name == user_model_rules.RULES_DOC and fail_rules[0]:
                fail_rules[0] = False
                raise store.StoreError("simulated user_model_rules 503")
            return orig_mutate(name, fn, *a, **kw)

        app.store.mutate = _fail_rules_once
        with mock.patch.object(user_model_rules, "utcnow", return_value=now), \
             mock.patch.object(caps, "utcnow", return_value=now), \
             mock.patch.object(webhooks, "dispatch_event", side_effect=_capture_single), \
             mock.patch.object(webhooks, "dispatch_events_batch", side_effect=_capture_batch):
            with self.assertRaises(store.StoreError):
                user_model_rules.evaluate_all(_ctx(app), now=now)
            # Block exists in user_caps, but IAM was NOT yet applied and ZERO webhooks were sent.
            self.assertIn(ALICE, app.store.load(caps.USER_CAPS_DOC, fresh=True)[0].get("blocks") or {})
            self.assertEqual(fake_gcp.deny_policies, {}, "IAM must not have been applied on failed run")
            self.assertEqual(sent_events, [], "zero webhooks sent on failed run")

            # Run 2 (rules store recovered): finishes IAM update + dispatches model_violation & blocked ONCE!
            user_model_rules.evaluate_all(_ctx(app), now=now + dt.timedelta(seconds=30))
            denied_principals = [
                p for pol in fake_gcp.deny_policies.values()
                for r in (pol.get("rules") or [])
                for p in ((r.get("denyRule") or {}).get("deniedPrincipals") or [])
            ]
            self.assertTrue(any(ALICE in p for p in denied_principals), "retry must apply IAM Deny immediately")
            self.assertEqual(sent_events.count("user.model_violation"), 1)
            self.assertEqual(sent_events.count("user.blocked"), 1)

            # Run 3: already marked actioned -> ZERO duplicate webhooks!
            user_model_rules.evaluate_all(_ctx(app), now=now + dt.timedelta(seconds=60))
            self.assertEqual(sent_events.count("user.model_violation"), 1)
            self.assertEqual(sent_events.count("user.blocked"), 1)

    # ------------------------------------------------------------------
    # G2E6-01 (P3): Late denied-model log entries arriving across 5 scheduled runs emit `user.model_violation`
    # and `user.blocked` ONLY ONCE (matching v1.11.1), while keeping the user blocked.
    # ------------------------------------------------------------------
    def test_g2e6_01_late_denied_model_logs_send_model_violation_once_across_five_runs(self):
        cfg = make_test_config(
            workspace={"project_id": HUB},
            caps={"enforcement_mode": "auto", "cost_cap": 10000.0},
            models={"violation_action": "block_service"},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 20, 0, 0, tzinfo=UTC)
        app.store.mutate(user_model_rules.RULES_DOC, lambda d: d.update({
            "default": {
                "mode": "deny_list", "models": ["claude-test-sonnet"], "surfaces": ["antigravity"],
                "limits": [], "on_violation": "block_service",
            },
        }) or d)
        sent_events: list[str] = []

        def _cap_single(_c, ev, _d, **_kw):
            sent_events.append(ev)
            return []

        def _cap_batch(_c, items, **_kw):
            for ev, _d in items:
                sent_events.append(ev)
            return []

        with mock.patch.object(webhooks, "dispatch_event", side_effect=_cap_single), \
             mock.patch.object(webhooks, "dispatch_events_batch", side_effect=_cap_batch):
            for run_idx in range(5):
                t_run = now + dt.timedelta(seconds=run_idx * 30)
                # One new late-arriving denied-model log entry arrives before each scheduled run.
                fake_gcp.log_entries.append(
                    make_inference_entry(ALICE, project=HUB, model="claude-test-sonnet",
                                         ts=t_run, insert_id="late-deny-%d" % run_idx)
                )
                with mock.patch.object(user_model_rules, "utcnow", return_value=t_run), \
                     mock.patch.object(caps, "utcnow", return_value=t_run):
                    user_model_rules.evaluate_all(_ctx(app), now=t_run)

        self.assertEqual(sent_events.count("user.model_violation"), 1,
                         "late denied-model logs across 5 runs must emit user.model_violation once, got %r" % sent_events)
        self.assertEqual(sent_events.count("user.blocked"), 1,
                         "late denied-model logs across 5 runs must emit user.blocked once, got %r" % sent_events)
        self.assertIn(ALICE, app.store.load(caps.USER_CAPS_DOC, fresh=True)[0].get("blocks") or {})

    # ------------------------------------------------------------------
    # Fresh-container monotonic clock (time.monotonic() near 0.0):
    # _rpm_last_gc, _rpm_cap_warn_at, and _rpm_last_flush must use None sentinels
    # so fresh Cloud Run instances run initial GC, log shard-cap warnings, and
    # preserve flush pacing even when time.monotonic() starts at 0.0 / 0.5s.
    # ------------------------------------------------------------------
    def test_ci_freshclock_rpm_monotonic_sentinels_none(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, _ = build_test_app(cfg=cfg)
        now = dt.datetime(2026, 12, 27, 21, 0, 0, tzinfo=UTC)
        now_ep = now.timestamp()
        tr = usage_events.RealtimeTracker()
        self.assertIsNone(tr._rpm_last_gc)  # pylint: disable=protected-access
        self.assertIsNone(tr._rpm_cap_warn_at)  # pylint: disable=protected-access
        self.assertIsNone(tr._rpm_last_flush)  # pylint: disable=protected-access

        class _FakeStore:
            def server_time(self):
                return now_ep

            def list_prefix(self, _prefix, **_kw):
                return [
                    {"name": "rpm_tpm_window_1111222233334444", "generation": 1, "updated": now_ep - 600.0},
                    {"name": "rpm_tpm_window_2222333344445555", "generation": 1, "updated": now_ep - 5.0},
                    {"name": "rpm_tpm_window_3333444455556666", "generation": 1, "updated": now_ep - 4.0},
                ]

            def load_at_generation(self, name, _gen, **_kw):
                inst = name.rsplit("_", 1)[-1]
                return ({"v": 2, "inst": inst, "u": {}}, 1)

            def load(self, name, **_kw):
                return self.load_at_generation(name, 1)

            def delete(self, _name, **_kw):
                return True

        app.store = _FakeStore()
        gc_calls: list[list[dict]] = []
        clock_val = [0.25]
        try:
            with mock.patch.object(usage_events.time, "monotonic", side_effect=lambda: clock_val[0]), \
                 mock.patch.object(usage_events, "_gc_expired_rpm_shards",
                                   side_effect=lambda _s, peers, **_kw: gc_calls.append(list(peers))), \
                 mock.patch.object(usage_events, "RPM_SHARD_MAX_READ", 1), \
                 self.assertLogs("usage_caps_api.usage_events", level="WARNING") as cm:
                # 1st read at monotonic=0.25s (< 60s): BOTH initial GC and cap warning MUST fire!
                usage_events.load_shared_rpm_window(_ctx(app), now, tracker=tr, run_gc=True)
                self.assertEqual(len(gc_calls), 1, "initial shard GC must run even when monotonic() < 60s")
                self.assertEqual(tr._rpm_last_gc, 0.25)  # pylint: disable=protected-access
                self.assertEqual(tr._rpm_cap_warn_at, 0.25)  # pylint: disable=protected-access
                self.assertEqual(sum(1 for m in cm.output if "exceeds read cap" in m), 1)

                # 2nd read at monotonic=10.0s (< 60s later): BOTH GC and cap warning MUST be throttled!
                clock_val[0] = 10.0
                usage_events.load_shared_rpm_window(_ctx(app), now, tracker=tr, run_gc=True)
                self.assertEqual(len(gc_calls), 1, "GC must remain throttled within 60s")
                self.assertEqual(sum(1 for m in cm.output if "exceeds read cap" in m), 1)

                # 3rd read at monotonic=61.0s (>= 60s later): BOTH GC and cap warning fire again!
                clock_val[0] = 61.0
                usage_events.load_shared_rpm_window(_ctx(app), now, tracker=tr, run_gc=True)
                self.assertEqual(len(gc_calls), 2, "GC must run again once >= 60s elapsed")
                self.assertEqual(sum(1 for m in cm.output if "exceeds read cap" in m), 2)
        finally:
            tr.close()

        # Also verify auth.Authenticator._known_at uses None sentinel so a fresh container (monotonic < 10s)
        # under cheap=True lockout still loads API_KEYS_DOC once and admits a valid stored API key.
        auth_store = store.DocStore(store.MemoryBackend())
        rec = auth.create_api_key(auth_store, name="freshclock-key", scopes=["caps:read"], created_by="test")
        raw_key = rec["key"]
        fresh_auth = auth.Authenticator(auth_store, cfg, environ={})
        self.assertIsNone(fresh_auth._known_at)  # pylint: disable=protected-access
        with mock.patch.object(auth.time, "monotonic", return_value=0.5):
            caller = fresh_auth._verify_api_key(raw_key, cheap=True)  # pylint: disable=protected-access
        self.assertEqual(caller.id, "key:" + rec["id"])
        self.assertEqual(fresh_auth._known_at, 0.5)  # pylint: disable=protected-access


if __name__ == "__main__":
    unittest.main()
