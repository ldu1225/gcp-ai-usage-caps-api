"""Regression tests for v1.9.1 Caps API core/auth/security/config/store/job/webhook/OpenAPI hardening.

Covers audit_A.md Section 1.3 and DEF-A-01..DEF-A-27 (excluding DEF-A-15 rollback.py and DEF-A-17 wtu.py).
All offline using synthetic IDs/emails and no live GCP calls.
"""

from __future__ import annotations

import datetime as dt
import email.utils
import http.client
import importlib.util
import io
import json
import os
import pathlib
import socket
import threading
import time
import urllib.error
import urllib.request
import unittest
from contextlib import redirect_stdout
from unittest import mock

import yaml

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import FakeGcp, FakeOidcVerifier, LiveTestServer, build_test_app, make_test_config
from usage_caps_api import auth, config, enforce_job, gcp as gcp_mod, httpkit, identity, schema, timeutil
from usage_caps_api.app import App, BOOL_QUERY_PARAMS, validate_bool_params
from usage_caps_api.gcp import GcpError, QueryResult
from usage_caps_api.httpkit import ApiError, Router, parse_bool_param
from usage_caps_api.services import (audit, base as svc_base, caps, governance_cycle, model_access, operations,
                                     vertex_logging, webhooks)
from usage_caps_api.store import DocStore, MemoryBackend
from usage_caps_api.tokengcp import StaticTokenGcp

ROOT = pathlib.Path(__file__).resolve().parents[2]
ADMIN = "gcpai_boot_secret_1234567890"
HUB = "test-ai-project"

try:
    from zoneinfo import ZoneInfo
    HAS_ZONEINFO = True
except ImportError:
    HAS_ZONEINFO = False

try:
    import requests as _requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


def _admin_ctx(app, *, params=None, path_params=None, body=None, headers=None):
    caller = auth.Caller("admin", "Admin", "bootstrap", frozenset(auth.ALL_SCOPES), "key:bootstrap")
    return svc_base.Ctx(app, app.config, caller, params=params, path_params=path_params, body=body, headers=headers)


def _load_caps_client():
    spec = importlib.util.spec_from_file_location("caps_client_v191", ROOT / "examples/python/caps_client.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DefA01EnforceJobLeaseAndExitTests(unittest.TestCase):
    def test_governance_cycle_runs_while_lease_is_held(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        observed_holder = {}

        def spy_gov(ctx, **kw):
            lease, _ = app.store.load(enforce_job.LEASE_DOC, fresh=True)
            observed_holder["holder"] = lease.get("holder")
            observed_holder["expires_at"] = lease.get("expires_at")
            return {"model_rules": {"ok": True}}

        buf = io.StringIO()
        with mock.patch.object(governance_cycle, "run", side_effect=spy_gov), redirect_stdout(buf):
            rc = enforce_job.main(["--trigger", "scheduler"], app=app, environ={"CLOUD_RUN_EXECUTION": "exec-gov"})
        self.assertEqual(rc, enforce_job.EXIT_OK)
        self.assertEqual(observed_holder.get("holder"), "exec-gov")
        self.assertGreater(observed_holder.get("expires_at", 0), time.time())
        after, _ = app.store.load(enforce_job.LEASE_DOC, fresh=True)
        self.assertIsNone(after.get("holder"))

    def test_governance_critical_failure_returns_exit_failed_and_releases_lease(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        for bad_gov in (
            {"model_rules": {"ok": False, "error": "unavailable"}},
            {"model_rules": {"ok": True}, "project_caps": {"ok": True, "failed": 2, "result": "failed"}},
        ):
            buf = io.StringIO()
            with mock.patch.object(governance_cycle, "run", return_value=bad_gov), redirect_stdout(buf):
                rc = enforce_job.main(["--trigger", "scheduler"], app=app, environ={"CLOUD_RUN_EXECUTION": "exec-fail"})
            self.assertEqual(rc, enforce_job.EXIT_FAILED, bad_gov)
            after, _ = app.store.load(enforce_job.LEASE_DOC, fresh=True)
            self.assertIsNone(after.get("holder"))

    def test_governance_non_critical_failure_keeps_exit_ok(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        gov = {"model_rules": {"ok": True}, "project_caps": {"ok": True}, "wtu_monitor": {"ok": False, "error": "denied"}}
        buf = io.StringIO()
        with mock.patch.object(governance_cycle, "run", return_value=gov), redirect_stdout(buf):
            rc = enforce_job.main(["--trigger", "scheduler"], app=app, environ={"CLOUD_RUN_EXECUTION": "exec-ok"})
        self.assertEqual(rc, enforce_job.EXIT_OK)

    def test_rerun_requested_during_governance_triggers_second_cycle(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        calls = {"n": 0}

        def spy_gov(ctx, **kw):
            calls["n"] += 1
            if calls["n"] == 1:
                self.assertEqual(enforce_job.request_rerun_if_held(app.store), "exec-rerun")
            return {"model_rules": {"ok": True}}

        buf = io.StringIO()
        with mock.patch.object(governance_cycle, "run", side_effect=spy_gov), redirect_stdout(buf):
            rc = enforce_job.main(["--trigger", "admin"], app=app, environ={"CLOUD_RUN_EXECUTION": "exec-rerun"})
        self.assertEqual(rc, enforce_job.EXIT_OK)
        summary = json.loads(buf.getvalue().strip().splitlines()[-1])
        self.assertEqual(summary["cycles"], 2)


class DefA02ExcludedProjectsAndAuditSourceTests(unittest.TestCase):
    def test_excluded_projects_removed_from_all_projects_and_rejected_by_filter(self):
        cfg = make_test_config(workspace={
            "project_id": HUB,
            "projects": ["spoke-good", "spoke-skip"],
            "excluded_projects": ["spoke-skip"],
        })
        app, _ = build_test_app(cfg=cfg)
        ctx = _admin_ctx(app)
        self.assertEqual(ctx.all_projects, [HUB, "spoke-good"])
        with self.assertRaises(ApiError) as cm:
            _ = _admin_ctx(app, params={"project": "spoke-skip"}).projects
        self.assertEqual(cm.exception.code, "bad_request")

    def test_excluding_all_projects_returns_none_for_bounded_central_audit(self):
        cfg = make_test_config(workspace={
            "project_id": HUB,
            "audit_project": HUB,
            "scan_all_projects": False,
            "excluded_projects": [HUB],
        })
        app, _ = build_test_app(cfg=cfg)
        called = []
        app.registry.resolve = lambda *a, **k: (called.append(a), None)[1]
        self.assertEqual(_admin_ctx(app).all_projects, [])
        self.assertIsNone(_admin_ctx(app).audit_source(svc_base.VERTEX_INFERENCE_SINK))
        self.assertEqual(called, [])

    def test_optional_audit_source_warns_on_denied_timeout_unavailable_but_not_not_found(self):
        for kind in ("denied", "timeout", "unavailable"):
            cfg = make_test_config(workspace={"project_id": HUB, "audit_project": HUB})
            app, _ = build_test_app(cfg=cfg)
            app.registry.resolve = mock.Mock(side_effect=GcpError(kind, message=kind))
            ctx = _admin_ctx(app)
            self.assertIsNone(ctx.audit_source(svc_base.AGY_SINK, optional=True))
            self.assertTrue(ctx.degraded, kind)
            self.assertTrue(any(w["code"] == kind for w in ctx.warnings), kind)

        cfg = make_test_config(workspace={"project_id": HUB, "audit_project": HUB})
        app, _ = build_test_app(cfg=cfg)
        app.registry.resolve = mock.Mock(side_effect=GcpError("not_found", status=404))
        ctx = _admin_ctx(app)
        self.assertIsNone(ctx.audit_source(svc_base.AGY_SINK, optional=True))
        self.assertEqual(ctx.degraded, set())
        self.assertEqual(ctx.warnings, [])

        # Per-project mode also marks degraded on denied/timeout/unavailable for optional=True
        cfg_pp = make_test_config(workspace={"project_id": HUB, "projects": ["spoke-a"], "audit_project": ""})
        app_pp, _ = build_test_app(cfg=cfg_pp)
        app_pp.registry.resolve = mock.Mock(side_effect=GcpError("denied", status=403))
        ctx_pp = _admin_ctx(app_pp)
        self.assertIsNone(ctx_pp.audit_source(svc_base.AGY_SINK, optional=True))
        self.assertIn("bigquery:%s.ge_analytics" % HUB, ctx_pp.degraded)
        self.assertIn("bigquery:spoke-a.ge_analytics", ctx_pp.degraded)


class DefA03ConfigYamlAndDefA04OpenApiTests(unittest.TestCase):
    def test_config_yaml_includes_gemini_platform(self):
        raw = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
        self.assertIn("Gemini Platform", raw["pricing"]["catalog_services"])
        loaded = config.load_config(environ={})
        self.assertIn("Gemini Platform", loaded["pricing"]["catalog_services"])

    def test_openapi_yaml_matches_code_contracts_and_keeps_version_190(self):
        spec = yaml.safe_load((ROOT / "openapi.yaml").read_text(encoding="utf-8"))
        self.assertEqual(spec["info"]["version"], "1.10.2")
        health_ver = spec["paths"]["/v1/health"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["version"]["example"]
        self.assertEqual(health_ver, "1.10.2")

        for path in ("/v1/projects/{project_id}/vertex-logging/enable", "/v1/vertex-logging/enable"):
            desc = spec["paths"][path]["post"]["description"]
            self.assertNotIn("caps:write", desc, path)
            self.assertIn("admin", desc, path)

        def param_names(path, method):
            out = set()
            for p in spec["paths"][path][method].get("parameters") or []:
                if "$ref" in p:
                    ref_name = p["$ref"].split("/")[-1]
                    out.add(spec["components"]["parameters"][ref_name]["name"])
                else:
                    out.add(p["name"])
            return out

        self.assertIn("fresh", param_names("/v1/projects/{project_id}/vertex-logging", "get"))
        self.assertTrue({"limit", "cursor"}.issubset(param_names("/v1/antigravity/models", "get")))
        self.assertIn("project", param_names("/v1/antigravity/models", "put"))
        self.assertTrue({"limit", "cursor", "include_usage"}.issubset(
            param_names("/v1/projects/{project_id}/rate-limits", "get")))
        self.assertIn("granularity", param_names("/v1/usage/groups", "get"))
        self.assertIn("granularity", param_names("/v1/usage/groups/{group_id}", "get"))
        self.assertIn("granularity", param_names("/v1/users/{email}/projects", "get"))
        self.assertTrue({"dryRun", "dry_run"}.issubset(
            param_names("/v1/model-access/{scope_type}/{scope_id}", "put")))
        self.assertTrue({"If-Match", "dryRun", "dry_run"}.issubset(
            param_names("/v1/model-access/{scope_type}/{scope_id}", "delete")))
        self.assertIn("internal:pubsub", spec["paths"]["/v1/internal/pricing/sync"]["post"]["description"])


class DefA05GcpQuotaRetryTests(unittest.TestCase):
    @unittest.skipUnless(HAS_REQUESTS, "requests not installed")
    def test_quota_project_retry_network_and_timeout_wrapped_as_gcp_error(self):
        client = gcp_mod.Gcp(max_workers=1)
        resp_403 = mock.Mock(status_code=403)
        resp_403.json.return_value = {
            "error": {
                "details": [{"reason": "SERVICE_DISABLED", "metadata": {"consumer": "projects/bad-qp"}}]
            }
        }
        for exc, expected_kind in (
            (_requests.exceptions.Timeout("boom"), "timeout"),
            (_requests.exceptions.ConnectionError("reset"), "network"),
        ):
            sess = mock.Mock()
            sess.request.side_effect = [resp_403, exc]
            with mock.patch.object(client, "auth_headers", return_value={"Authorization": "Bearer x"}), \
                    mock.patch.object(client, "_session", return_value=sess):
                with self.assertRaises(GcpError) as cm:
                    client.request("GET", "https://cloudresourcemanager.googleapis.com/v3/projects/p",
                                   quota_project="bad-qp")
            self.assertEqual(cm.exception.kind, expected_kind)


class DefA06A07A08A18WebhookTests(unittest.TestCase):
    def test_notified_pruned_by_oldest_timestamp_not_alphabetically(self):
        base = dt.datetime(2026, 1, 1, 0, 0, tzinfo=dt.timezone.utc)
        sent = {}
        # "zzz_oldest_..." is alphabetically last but chronologically oldest
        for i in range(1000):
            sent["zzz_oldest_%04d" % i] = (base + dt.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        # "aaa_newest_..." is alphabetically first but chronologically newest
        for i in range(4005):
            sent["aaa_newest_%04d" % i] = (base + dt.timedelta(days=10, seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        webhooks._prune_notified(sent)  # pylint: disable=protected-access
        self.assertEqual(len(sent), 4005)
        self.assertTrue(all(k.startswith("aaa_newest_") for k in sent))

    def test_partial_delivery_retries_only_failed_webhook_and_reads_fresh(self):
        app, _ = build_test_app(cfg=make_test_config())
        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [
                {"id": "wh_111111111111", "name": "ok", "url": "https://ok.example.com/h",
                 "events": ["user.blocked"], "enabled": True, "secret": "whsec_1"},
                {"id": "wh_222222222222", "name": "flaky", "url": "https://flaky.example.com/h",
                 "events": ["user.blocked"], "enabled": True, "secret": "whsec_2"},
            ],
            "notified": {},
        }))
        seen = []
        flaky_status = [500, 200]
        lock = threading.Lock()

        def sender(url, body, headers):
            wid = headers["X-Webhook-Id"]
            with lock:
                seen.append(wid)
                if wid == "wh_222222222222":
                    return flaky_status.pop(0)
            return 200

        app.webhook_sender = sender
        ctx = _admin_ctx(app)

        # 1st attempt: wh_1 succeeds, wh_2 fails -> returns False, wh_1 recorded per-webhook, full key NOT stamped
        self.assertFalse(webhooks.notify_once(ctx, "ev1", "user.blocked", {"email": "a@example.com"}))
        doc1, _ = app.store.load(webhooks.WEBHOOKS_DOC, fresh=True)
        self.assertNotIn("user.blocked|ev1", doc1["notified"])
        self.assertIn("user.blocked|ev1|wh:wh_111111111111", doc1["notified"])

        # 2nd attempt: only wh_2 is called (wh_1 is NOT duplicated); full key stamped and marker cleaned
        self.assertTrue(webhooks.notify_once(ctx, "ev1", "user.blocked", {"email": "a@example.com"}))
        doc2, _ = app.store.load(webhooks.WEBHOOKS_DOC, fresh=True)
        self.assertIn("user.blocked|ev1", doc2["notified"])
        self.assertNotIn("user.blocked|ev1|wh:wh_111111111111", doc2["notified"])
        self.assertEqual(seen.count("wh_111111111111"), 1)
        self.assertEqual(seen.count("wh_222222222222"), 2)

        # 3rd attempt: deduped
        self.assertFalse(webhooks.notify_once(ctx, "ev1", "user.blocked", {"email": "a@example.com"}))
        self.assertEqual(len(seen), 3)

    def test_dispatch_once_loads_fresh_on_non_memory_store(self):
        class Shared(MemoryBackend):
            backend = "gcs"
            durable = True

        backend = Shared()
        store_a = DocStore(backend, read_ttl=60.0)
        store_b = DocStore(backend, read_ttl=60.0)
        app_a = App(cfg=make_test_config(), gcp=FakeGcp(), store=store_a, environ={})
        app_b = App(cfg=make_test_config(), gcp=FakeGcp(), store=store_b, environ={})
        store_a.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [{"id": "wh_aaaaaaaaaaaa", "name": "h", "url": "https://ok.example.com/h",
                          "events": ["user.blocked"], "enabled": True, "secret": "whsec_1"}],
            "notified": {},
        }))
        app_a.webhook_sender = lambda u, b, h: 200
        app_b.webhook_sender = lambda u, b, h: 200
        # Warm store_b cache with webhooks doc before instance A notifies
        store_b.load(webhooks.WEBHOOKS_DOC)
        self.assertTrue(webhooks.notify_once(_admin_ctx(app_a), "k-fresh", "user.blocked", {}))
        # Instance B must load fresh and see it already recorded
        self.assertFalse(webhooks.notify_once(_admin_ctx(app_b), "k-fresh", "user.blocked", {}))

    def test_open_pinned_https_falls_back_across_addresses_and_blocks_redirects(self):
        attempts = []

        class FakeResp:
            def __init__(self, status, body=b'{"ok":true}'):
                self.status = status
                self.reason = "OK" if status == 200 else "Found"
                self.headers = http.client.HTTPMessage()
                self._body = body
                self.closed = False

            def read(self, amt=None):
                return self._body if amt is None else self._body[:amt]

            def close(self):
                self.closed = True

        class FakeConn:
            def __init__(self, host, pinned_ip, **kwargs):
                self.host = host
                self.pinned_ip = pinned_ip
                self.sock = mock.Mock()
                self.closed = False

            def connect(self):
                attempts.append((self.host, self.pinned_ip))
                if ":" in self.pinned_ip:
                    raise OSError("network unreachable")

            def request(self, method, path, body=None, headers=None):
                pass

            def getresponse(self):
                return FakeResp(200)

            def close(self):
                self.closed = True

        with mock.patch.object(config, "resolve_public_ips", return_value=(["2606:2800:220:1::1", "93.184.216.34"], None)), \
                mock.patch.object(webhooks, "_PinnedHTTPSConnection", FakeConn):
            with webhooks.open_pinned_https("https://hooks.example.com/fx", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.read(16), b'{"ok":true}')
        self.assertEqual(attempts, [
            ("hooks.example.com", "2606:2800:220:1::1"),
            ("hooks.example.com", "93.184.216.34"),
        ])

        class RedirectConn(FakeConn):
            def connect(self):
                pass

            def getresponse(self):
                return FakeResp(302)

        with mock.patch.object(config, "resolve_public_ips", return_value=(["93.184.216.34"], None)), \
                mock.patch.object(webhooks, "_PinnedHTTPSConnection", RedirectConn):
            with self.assertRaises(ValueError) as cm:
                webhooks.open_pinned_https("https://hooks.example.com/fx", timeout=5)
        self.assertIn("redirect blocked", str(cm.exception))

    def test_dispatch_event_runs_concurrently_and_preserves_order(self):
        app, _ = build_test_app(cfg=make_test_config())
        hooks = [
            {"id": "wh_%012d" % i, "name": "h%d" % i, "url": "https://h%d.example.com/x" % i,
             "events": ["user.blocked"], "enabled": True, "secret": "whsec_%d" % i}
            for i in range(4)
        ]
        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({"webhooks": hooks}))
        barrier = threading.Barrier(4, timeout=3.0)

        def sender(url, body, headers):
            barrier.wait()
            return 200

        app.webhook_sender = sender
        res = webhooks.dispatch_event(_admin_ctx(app), "user.blocked", {"email": "a@example.com"})
        self.assertEqual([r["webhook_id"] for r in res], ["wh_%012d" % i for i in range(4)])
        self.assertTrue(all(r["delivered"] for r in res))


class DefA09A10A22A23HttpAndAppTests(unittest.TestCase):
    def test_unauth_health_skips_store_and_deducts_anon_rate_once(self):
        app, _ = build_test_app(cfg=make_test_config())
        app.limiter = auth.RateLimiter(limits=dict(auth.RATE_LIMITS, general=3))
        orig_load = app.store.load
        app.store.load = mock.Mock(side_effect=RuntimeError("GCS down"))
        try:
            with LiveTestServer(app) as srv:
                for _ in range(3):
                    st, body, _ = srv.request("GET", "/v1/health")
                    self.assertEqual(st, 200, body)
                    self.assertEqual(body["status"], "ok")
                st4, _, _ = srv.request("GET", "/v1/health")
                self.assertEqual(st4, 429)
            app.store.load.assert_not_called()
        finally:
            app.store.load = orig_load

    def test_bool_query_params_validation_and_yes_on_parsing(self):
        for name in ("dryRun", "all", "include_usage", "include_members", "reconcile",
                     "confirm_service_account_impact"):
            self.assertIn(name, BOOL_QUERY_PARAMS)
            with self.assertRaises(ApiError):
                validate_bool_params({name: "maybe"})
        for truthy in ("1", "true", "TRUE", "yes", "on"):
            p = {"fresh": truthy}
            validate_bool_params(p)
            self.assertEqual(p["fresh"], "true")
            self.assertTrue(parse_bool_param({"fresh": truthy}, "fresh"))
        for falsy in ("0", "false", "no", "off"):
            p = {"fresh": falsy}
            validate_bool_params(p)
            self.assertEqual(p["fresh"], "false")
            self.assertFalse(parse_bool_param({"fresh": falsy}, "fresh", default=True))

    def test_router_consistent_trailing_slash_rejection(self):
        r = Router()
        r.route("GET", "/v1/health")(lambda ctx: "ok")
        r.route("GET", "/v1/users/{email}")(lambda ctx: "ok")
        self.assertEqual(r.resolve("GET", "/v1/health")[0](None), "ok")
        self.assertEqual(r.resolve("GET", "/v1/users/a@example.com")[2], {"email": "a@example.com"})
        for bad in ("/v1/health/", "/v1/users/a@example.com/", "/v1//users/a@example.com"):
            with self.assertRaises(ApiError) as cm:
                r.resolve("GET", bad)
            self.assertEqual(cm.exception.code, "not_found", bad)

    def test_missing_content_type_rejected_on_non_empty_body(self):
        app, _ = build_test_app(cfg=make_test_config())
        with LiveTestServer(app) as srv:
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("PUT", "/v1/caps/policy", body=b'{"cost_cap":10}',
                         headers={"Authorization": "Bearer " + ADMIN})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 400)
            conn.close()
            # Empty body without Content-Type stays allowed
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("POST", "/v1/caps/enforce", body=b"",
                         headers={"Authorization": "Bearer " + ADMIN})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            conn.close()


class DefA11BootstrapKeyTests(unittest.TestCase):
    def test_bootstrap_key_with_two_dots_authenticates_before_oidc_and_short_key_warns(self):
        store = DocStore(MemoryBackend())
        dotted = "boot.secret.value.not"
        two_dots = "bootpart1.bootpart2.bootpart3"
        verifier = FakeOidcVerifier({})
        a = auth.Authenticator(store, {"auth": {}}, verifier=verifier, environ={"BOOTSTRAP_ADMIN_KEY": two_dots})
        caller = a.authenticate({"Authorization": "Bearer " + two_dots}, "127.0.0.1", "/v1/caps/policy")
        self.assertEqual(caller.auth_type, "bootstrap")
        self.assertEqual(verifier.calls, [])
        with self.assertRaises(ApiError):
            a.authenticate({"Authorization": "Bearer " + dotted}, "127.0.0.1", "/v1/caps/policy")

        with self.assertLogs("usage_caps_api.auth", level="WARNING") as logs:
            auth.Authenticator(store, {"auth": {}}, verifier=verifier, environ={"BOOTSTRAP_ADMIN_KEY": "short"})
        self.assertTrue(any("BOOTSTRAP_ADMIN_KEY" in m for m in logs.output))


class DefA12RequestRerunSkipsWriteTests(unittest.TestCase):
    def test_request_rerun_if_held_skips_save_when_idle_or_already_marked(self):
        backend = MemoryBackend()
        save_calls = []
        orig_save = backend.save

        def counting_save(*a, **k):
            save_calls.append(a[0])
            return orig_save(*a, **k)

        backend.save = counting_save
        st = DocStore(backend)
        self.assertIsNone(enforce_job.request_rerun_if_held(st, now=1000))
        self.assertEqual(save_calls, [])

        self.assertTrue(enforce_job.acquire_lease(st, "h1", now=1000))
        save_calls.clear()
        self.assertEqual(enforce_job.request_rerun_if_held(st, now=1010), "h1")
        self.assertEqual(len(save_calls), 1)
        # Second request while rerun already True skips another write
        self.assertEqual(enforce_job.request_rerun_if_held(st, now=1020), "h1")
        self.assertEqual(len(save_calls), 1)
        # Expired lease returns None with zero writes
        self.assertIsNone(enforce_job.request_rerun_if_held(st, now=2000))
        self.assertEqual(len(save_calls), 1)


class DefA13GovernanceReconcileAndDefA14OperationsTests(unittest.TestCase):
    def test_last_reconcile_not_updated_on_failure_and_updated_on_success(self):
        app, _ = build_test_app(cfg=make_test_config(), gcp=GovernanceFakeGcp())
        ctx = _admin_ctx(app)
        with mock.patch.object(model_access, "reconcile", side_effect=RuntimeError("boom")):
            out = governance_cycle.run(ctx, dry_run=False)
        self.assertFalse(out["model_access_reconcile"]["ok"])
        self.assertNotIn("last_reconcile", app.store.load(governance_cycle.STATE_DOC, fresh=True)[0])

        with mock.patch.object(model_access, "reconcile", return_value={
            "results": [{"scope": "projects/p", "status": "failed"}], "applied": 0
        }):
            out2 = governance_cycle.run(ctx, dry_run=False)
        self.assertEqual(out2["model_access_reconcile"].get("failed"), 1)
        self.assertNotIn("last_reconcile", app.store.load(governance_cycle.STATE_DOC, fresh=True)[0])

        with mock.patch.object(model_access, "reconcile", return_value={"results": [], "applied": 0}):
            out3 = governance_cycle.run(ctx, dry_run=False)
        self.assertTrue(out3["model_access_reconcile"]["ok"])
        self.assertIn("last_reconcile", app.store.load(governance_cycle.STATE_DOC, fresh=True)[0])

    def test_operations_verifier_exception_does_not_mark_succeeded_and_simulation_skips_store(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _admin_ctx(app)
        ctx.simulation = True
        sim_op = operations.create(ctx, "model_access.update", target="projects/p", detail="sim")
        self.assertEqual(sim_op["status"], "propagating")
        self.assertEqual(app.store.load(operations.OPERATIONS_DOC, fresh=True)[0], {})

        real_ctx = _admin_ctx(app)
        created = operations.create(real_ctx, "model_access.update", target="projects/p", detail="real")
        past_due = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        operations.update(real_ctx, created["id"], expected_effective_by=past_due)

        with mock.patch.dict(operations.VERIFIERS, {"model_access": mock.Mock(side_effect=RuntimeError("transient"))}), \
                self.assertLogs("usage_caps_api.operations", level="WARNING"):
            got = operations.get_operation(_admin_ctx(app, path_params={"operation_id": created["id"]}))
        self.assertEqual(got["status"], "propagating")


class DefA16TimeutilDstTests(unittest.TestCase):
    @unittest.skipUnless(HAS_ZONEINFO, "zoneinfo not available")
    def test_calendar_start_does_not_jump_backwards_across_dst_fallback(self):
        tz = ZoneInfo("America/New_York")
        # 2026-11-01 fall-back: 01:00-01:59 repeats; 01:30 EDT == 05:30 UTC
        t_before = dt.datetime(2026, 11, 1, 5, 45, tzinfo=dt.timezone.utc).astimezone(tz)  # 01:45 EDT (fold=0)
        t_after = dt.datetime(2026, 11, 1, 6, 15, tzinfo=dt.timezone.utc).astimezone(tz)   # 01:15 EST (fold=1)
        self.assertEqual(t_before.fold, 0)
        self.assertEqual(t_after.fold, 1)
        s_before = timeutil.calendar_start("daily", t_before, at="01:30").astimezone(dt.timezone.utc)
        s_after = timeutil.calendar_start("daily", t_after, at="01:30").astimezone(dt.timezone.utc)
        self.assertEqual(s_before, dt.datetime(2026, 11, 1, 5, 30, tzinfo=dt.timezone.utc))
        self.assertEqual(s_after, s_before)


class DefA19StoreCacheAndLockTests(unittest.TestCase):
    def test_clear_cache_clears_gens_and_concurrent_loads_deduplicate(self):
        class SlowBackend(MemoryBackend):
            backend = "gcs"
            durable = True

            def __init__(self):
                super().__init__()
                self.load_count = 0
                self.entered = threading.Event()
                self.release = threading.Event()

            def load(self, name):
                self.load_count += 1
                self.entered.set()
                self.release.wait(timeout=2.0)
                return super().load(name)

        b = SlowBackend()
        b.save("policy", {"v": 1}, 0)
        ds = DocStore(b, read_ttl=60.0)
        results = []

        def worker():
            results.append(ds.load("policy"))

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        self.assertTrue(b.entered.wait(timeout=2.0))
        t2.start()
        time.sleep(0.05)
        b.release.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        self.assertEqual(b.load_count, 1)
        self.assertEqual(len(results), 2)
        self.assertIn("policy", ds._gens)  # pylint: disable=protected-access
        ds.clear_cache("policy")
        self.assertNotIn("policy", ds._gens)  # pylint: disable=protected-access


class DefA20SchemaTests(unittest.TestCase):
    def test_list_tables_validates_identifiers_and_build_expr_handles_root_repeated(self):
        reg = schema.SchemaRegistry(FakeGcp())
        with self.assertRaises(ValueError):
            reg.list_tables("bad`project", "ge_analytics", quota_project=HUB, max_bytes=1000)
        with self.assertRaises(ValueError):
            reg.list_tables(HUB, "bad-dataset", quota_project=HUB, max_bytes=1000)

        s = schema.TableSchema.from_dicts([
            {"name": "items", "type": "STRUCT", "mode": "REPEATED", "fields": [
                {"name": "name", "type": "STRING"},
            ]},
            {"name": "tags", "type": "STRING", "mode": "REPEATED"},
        ])
        self.assertEqual(schema.build_expr("t", s, "items.name"),
                         ("JSON_VALUE(TO_JSON_STRING(t.`items`), '$[0].name')", "STRING"))
        self.assertEqual(schema.build_expr("t", s, "items[2].name"),
                         ("JSON_VALUE(TO_JSON_STRING(t.`items`), '$[2].name')", "STRING"))
        self.assertEqual(schema.build_expr("t", s, "tags"),
                         ("JSON_VALUE(TO_JSON_STRING(t.`tags`), '$[0]')", "STRING"))


class DefA21EnvironAndKmsKeyTests(unittest.TestCase):
    def test_environ_and_kms_key_respected_over_os_environ(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            env = {"GCP_API_EXTRA_HOSTS": "emulator.internal.example"}
            # StaticTokenGcp & check_api_url respect isolated environ
            gcp_mod.check_api_url("https://emulator.internal.example:8443/v1/x", env)
            with self.assertRaises(GcpError):
                gcp_mod.check_api_url("https://emulator.internal.example:8443/v1/x", {})
            st = StaticTokenGcp("tok", environ=env, gcloud_bin="")
            with mock.patch.object(st, "_opener") as opener:
                opener.open.side_effect = urllib.error.HTTPError(
                    "https://emulator.internal.example/v1/x", 404, "Not Found", http.client.HTTPMessage(), None
                )
                with self.assertRaises(GcpError) as cm:
                    st.request("GET", "https://emulator.internal.example/v1/x")
                self.assertEqual(cm.exception.kind, "not_found")
                opener.open.assert_called_once()

            # vertex_logging._endpoint respects ctx.app.environ
            cfg = make_test_config(caps={"vertex_logging_endpoint": "https://aiplatform.googleapis.com/v1beta1"})
            app = App(cfg=cfg, gcp=FakeGcp(), store=DocStore(MemoryBackend()),
                      environ={"GCP_API_EXTRA_HOSTS": "localhost"})
            app.config["caps"]["vertex_logging_endpoint"] = "http://localhost:8085/v1beta1"
            self.assertEqual(vertex_logging._endpoint(_admin_ctx(app)), "http://localhost:8085/v1beta1")  # pylint: disable=protected-access

            # App wires hub.kms_key into Gcp
            kms = "projects/test-ai-project/locations/us/keyRings/r/cryptoKeys/k"
            cfg_kms = make_test_config(hub={"kms_key": kms})
            app_kms = App(cfg=cfg_kms, store=DocStore(MemoryBackend()), environ={})
            self.assertEqual(app_kms.gcp._kms_key, kms)  # pylint: disable=protected-access
            try:
                app_kms.gcp.pool.shutdown(wait=False)
                app_kms.gcp.subpool.shutdown(wait=False)
            except Exception:
                pass


class DefA24ConfigFinalizeAndDefA25AuditLogNameTests(unittest.TestCase):
    def test_finalize_validates_yaml_fields(self):
        bad = make_test_config()
        bad["caps"]["enforcement_mode"] = "bogus"
        bad["caps"]["enforcement_backend"] = "bogus"
        bad["workspace"]["scope_type"] = "bogus"
        bad["models"]["violation_action"] = "destroy"
        bad["caps"]["metered_surfaces"] = ["vertex_ai", "bogus"]
        bad["caps"]["vertex_logging_endpoint"] = "https://attacker.example/v1beta1"
        bad["caps"]["deny_shard_bytes"] = 200000
        bad["caps"]["deny_resource_bytes"] = 100000
        bad["caps"]["audit_log_name"] = 'bad" OR severity=ERROR'
        bad["server"]["port"] = 70000
        with self.assertLogs("usage_caps_api.config", level="WARNING"):
            fin = config.finalize(bad, environ={})
        self.assertEqual(fin["caps"]["enforcement_mode"], "manual")
        self.assertEqual(fin["caps"]["enforcement_backend"], "iam_deny")
        self.assertEqual(fin["workspace"]["scope_type"], "projects")
        self.assertEqual(fin["models"]["violation_action"], "notify")
        self.assertEqual(fin["caps"]["metered_surfaces"], ["gemini_platform"])
        self.assertEqual(fin["caps"]["vertex_logging_endpoint"], "https://aiplatform.googleapis.com/v1beta1")
        self.assertEqual(fin["caps"]["deny_shard_bytes"], 100000)
        self.assertEqual(fin["caps"]["audit_log_name"], "gcp-ai-usage-caps-audit")
        self.assertEqual(fin["server"]["port"], 8080)

    def test_audit_rejects_invalid_audit_log_name(self):
        app, gcp = build_test_app(cfg=make_test_config())
        app.config["caps"]["audit_log_name"] = 'x" OR true'
        ctx = _admin_ctx(app)
        with self.assertLogs("usage_caps_api.audit", level="WARNING"):
            audit.write_audit(ctx, "test.action", target="t1")
        writes = [b for m, u, p, b in gcp.rest_calls if "entries:write" in u]
        self.assertEqual(writes[-1]["logName"], "projects/%s/logs/gcp-ai-usage-caps-audit" % HUB)


class DefA26CapsClientTests(unittest.TestCase):
    def test_caps_client_https_details_http_date_redirect_and_docstring(self):
        mod = _load_caps_client()
        self.assertIn("notify by default", mod.__doc__)
        self.assertNotIn("block-first by default", mod.__doc__)
        with self.assertRaises(ValueError):
            mod.CapsClient("http://caps.example.com", "gcpai_x")
        with self.assertRaises(ValueError):
            mod.CapsClient("file:///etc/passwd", "gcpai_x")
        client = mod.CapsClient("https://caps.example.com", "gcpai_x")

        # HTTP-date Retry-After in the future
        future = email.utils.format_datetime(dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=12), usegmt=True)
        delay = client._retry_delay(future, 0)  # pylint: disable=protected-access
        self.assertGreaterEqual(delay, 5.0)
        self.assertLessEqual(delay, 15.0)

        # Redirect blocked
        handler = mod._NoRedirectHandler()  # pylint: disable=protected-access
        with self.assertRaises(mod.CapsApiError) as cm_red:
            handler.redirect_request(mock.Mock(), mock.Mock(), 302, "Found", {}, "https://evil.example/")
        self.assertEqual(cm_red.exception.code, "redirect_blocked")

        # Error details preserved
        err_body = json.dumps({"error": {
            "type": "conflict_error", "code": "service_account_confirmation_required",
            "message": "confirm", "details": {"service_accounts": ["bot@p.iam.gserviceaccount.com"]},
        }}).encode("utf-8")
        http_err = urllib.error.HTTPError("https://caps.example.com/v1/x", 409, "Conflict",
                                          http.client.HTTPMessage(), io.BytesIO(err_body))
        with mock.patch.object(client._opener, "open", side_effect=http_err):  # pylint: disable=protected-access
            with self.assertRaises(mod.CapsApiError) as cm_err:
                client.request("PUT", "/v1/caps/policy", body={"cost_cap": 1})
        self.assertEqual(cm_err.exception.details, {"service_accounts": ["bot@p.iam.gserviceaccount.com"]})


class DefA27IdentityTests(unittest.TestCase):
    def test_principal_type_and_is_human_for_other_none_and_groups(self):
        self.assertEqual(identity.principal_type(None), identity.OTHER)
        self.assertEqual(identity.principal_type("group:eng@example.com"), identity.OTHER)
        self.assertEqual(identity.principal_type("not-a-principal"), identity.OTHER)
        self.assertEqual(identity.principal_type("alice@example.com"), "user")
        self.assertFalse(identity.is_human("group:eng@example.com"))
        self.assertFalse(identity.is_human("domain:example.com"))
        self.assertFalse(identity.is_human("bot@proj-1.iam.gserviceaccount.com"))
        self.assertTrue(identity.is_human("alice@example.com"))
        self.assertTrue(identity.is_human("user:alice@example.com"))


if __name__ == "__main__":
    unittest.main()
