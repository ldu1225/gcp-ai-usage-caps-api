"""v1.4.7 regressions: 4 high-impact reviewer findings.

REV-01  Publisher-qualified model limits (`google/*`, `anthropic/*`) never fired because limit_violations() omitted
        `publisher` when calling _pattern_hit(), and cold-start containers hadn't loaded model_catalog hints.
REV-02  notify_threshold_once() / notify_once() stamped dedupe_key BEFORE delivery, so a 5-second portal outage
        dropped cap-exceeded/block alerts forever instead of retrying on the next cycle.
REV-03  Project monthly hard cap (`public:all`) omitted the official GCP project ServiceAgent principalSet exception,
        risking cascading 403s on Google-managed features (BigQuery ML, Gemini Platform pipelines).
REV-04  During a Cloud Run metadata outage (`K_SERVICE` set, runtime_service_account() is None), external OIDC SAs
        in oidc_allowed_service_accounts could receive INTERNAL_SCOPE.
"""

from __future__ import annotations

import datetime as dt
import unittest
from unittest import mock

from tests.unit.support import build_test_app, make_inference_entry, make_test_config, make_vertex_entry

from usage_caps_api import auth, config
from usage_caps_api.services import base as svc_base
from usage_caps_api.services import enforcers, model_registry, spend_caps, user_model_rules, webhooks

UTC = dt.timezone.utc


def _put(store, name, data):
    def _set(d):
        d.clear()
        d.update(data)
    store.mutate(name, _set)


def _ctx(app, params=None):
    caller = auth.Caller("r", "r", "api_key", frozenset(["usage:read", "caps:write", "models:write", "admin"]), "r")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params={})


class Rev01PublisherModelLimitsTests(unittest.TestCase):
    def setUp(self):
        self._saved_hints = dict(model_registry._PUBLISHER_HINTS)
        model_registry._PUBLISHER_HINTS.clear()

    def tearDown(self):
        model_registry._PUBLISHER_HINTS.clear()
        model_registry._PUBLISHER_HINTS.update(self._saved_hints)

    def test_limit_violations_matches_google_and_anthropic_wildcard_with_publisher(self):
        rule = {
            "mode": "unrestricted",
            "limits": [
                {"model": "google/*", "rpm": 1},
                {"model": "anthropic/*", "monthly_cost": 15.0},
            ],
        }
        stats = {
            "gemini-2.5-pro": {"publisher": "google", "minute_requests": 2, "minute_tokens": 500, "month_cost": 1.0},
            "claude-sonnet-4-5": {"publisher": "anthropic", "minute_requests": 0, "month_cost": 18.5},
            "llama-3": {"publisher": "meta", "minute_requests": 50, "month_cost": 99.0},
        }
        viols = user_model_rules.limit_violations(rule, stats)
        by_pat = {v["model_pattern"]: v for v in viols}
        self.assertEqual(set(by_pat), {"google/*", "anthropic/*"})
        self.assertEqual(by_pat["google/*"]["metric"], "rpm")
        self.assertEqual(by_pat["google/*"]["models"], ["gemini-2.5-pro"])
        self.assertEqual(by_pat["anthropic/*"]["metric"], "monthly_cost")
        self.assertEqual(by_pat["anthropic/*"]["observed"], 18.5)

    def test_limit_violations_backwards_compatible_without_publisher_key(self):
        rule = {"mode": "unrestricted", "limits": [{"model": "claude-*", "rpm": 2}]}
        stats = {"claude-sonnet-4-5": {"minute_requests": 3, "minute_tokens": 100}}
        viols = user_model_rules.limit_violations(rule, stats)
        self.assertEqual(len(viols), 1)
        self.assertEqual(viols[0]["observed"], 3)

    def test_evaluate_all_enforces_publisher_monthly_and_daily_limits(self):
        cfg = make_test_config()
        cfg["pricing"]["model_overrides"].append({"model": "claude-sonnet-4-5", "input": 3.0, "output": 15.0, "cached": 0.3})
        app, gcp = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        _put(app.store, user_model_rules.RULES_DOC, {
            "default": None,
            "rules": {"alice@company.com": {
                "mode": "unrestricted",
                "action": "notify",
                "surfaces": ["gemini_platform", "antigravity"],
                "limits": [{"model": "anthropic/*", "daily_requests": 1, "monthly_cost": 1.0}],
            }},
            "group_rules": {},
            "violations": [],
            "actioned": {},
        })
        ts = dt.datetime.now(UTC) - dt.timedelta(minutes=5)
        e = make_vertex_entry(model="claude-sonnet-4-5", publisher="anthropic", user="alice@company.com",
                              prompt=500_000, cand=100_000, ts=ts, insert_id="vx-claude-1")
        gcp.log_entries = [e]
        res = user_model_rules.evaluate_all(ctx, dry_run=True, trigger="test")
        metrics = {v.get("metric") for v in res["violations"] if v.get("model") == "anthropic/*"}
        self.assertIn("daily_requests", metrics)
        self.assertIn("monthly_cost", metrics)

    def test_check_event_enforces_publisher_rpm_limit_and_cold_start_catalog_hint(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _ctx(app)
        # Seed persisted catalog (like a cold-start container that hasn't hit GET /v1/models yet).
        _put(app.store, model_registry.CATALOG_DOC, {
            "models": {"gemini-2.5-pro": {"id": "gemini-2.5-pro", "publisher": "google", "surfaces": ["antigravity"]}},
            "observed": {},
        })
        _put(app.store, user_model_rules.RULES_DOC, {
            "default": None,
            "rules": {"alice@company.com": {
                "mode": "unrestricted",
                "action": "notify",
                "surfaces": ["antigravity", "gemini_platform"],
                "limits": [{"model": "google/*", "rpm": 1}],
            }},
            "group_rules": {},
            "violations": [],
            "actioned": {},
        })
        now = dt.datetime.now(UTC)
        # Case A: explicit publisher on item (Gemini Platform event)
        item_a = {"person": "alice@company.com", "project": "test-ai-project", "ts": now, "key": "k1",
                  "model": "gemini-2.5-pro", "publisher": "google", "surface": "gemini_platform", "total_tokens": 100}
        res_a = user_model_rules.check_event(ctx, item_a, [item_a])
        self.assertIsNotNone(res_a)
        self.assertTrue(any(v.get("model") == "google/*" and v.get("metric") == "rpm"
                            for v in res_a["violations"]))

        # Case B: bare Antigravity model (publisher=None) on a cold container -> resolved from persisted catalog
        model_registry._PUBLISHER_HINTS.clear()
        _put(app.store, user_model_rules.RULES_DOC, {
            "default": None,
            "rules": {"bob@company.com": {
                "mode": "unrestricted",
                "action": "notify",
                "surfaces": ["antigravity"],
                "limits": [{"model": "google/*", "rpm": 1}],
            }},
            "group_rules": {},
            "violations": [],
            "actioned": {},
        })
        item_b = {"person": "bob@company.com", "project": "test-ai-project", "ts": now, "key": "k2",
                  "model": "gemini-2.5-pro", "publisher": None, "surface": "antigravity", "total_tokens": 100}
        res_b = user_model_rules.check_event(ctx, item_b, [item_b])
        self.assertIsNotNone(res_b)
        self.assertTrue(any(v.get("model") == "google/*" and v.get("metric") == "rpm"
                            for v in res_b["violations"]))

    def test_users_affected_by_model_evaluates_publisher_pattern(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _ctx(app)
        _put(app.store, user_model_rules.RULES_DOC, {
            "default": None,
            "rules": {"intern@company.com": {"mode": "deny_list", "models": ["anthropic/*"], "surfaces": ["gemini_platform"]}},
            "group_rules": {},
            "violations": [],
            "actioned": {},
        })
        out = user_model_rules.users_affected_by_model(ctx, "claude-sonnet-4-5", publisher="anthropic")
        self.assertEqual(out, [{"scope": "user", "email": "intern@company.com", "decision": "denied"}])


class Rev02WebhookRetryOnFailureTests(unittest.TestCase):
    def _setup_hook(self, events):
        app, _ = build_test_app(cfg=make_test_config())
        _put(app.store, webhooks.WEBHOOKS_DOC, {
            "webhooks": [{
                "id": "wh_111111111111", "name": "portal", "url": "https://portal.example.com/hook",
                "events": list(events), "enabled": True, "secret": "whsec_test",
            }],
            "notified": {},
        })
        return app, _ctx(app)

    def test_notify_threshold_once_retries_after_timeout_or_500_then_dedupes(self):
        app, ctx = self._setup_hook(["cap.exceeded"])
        outcomes = [TimeoutError("portal restarting"), 500, 200, 200]
        calls = []

        def fake_sender(url, body, headers):
            calls.append(headers["X-Webhook-Event"])
            nxt = outcomes.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        app.webhook_sender = fake_sender
        kw = dict(email="alice@company.com", period_start="2026-12-01", threshold_pct=100,
                  utilization_pct=110.0, usage={"total_tokens": 1000}, limit={"token_cap": 900})

        # 1st attempt: TimeoutError -> returns False, NOT recorded
        self.assertFalse(webhooks.notify_threshold_once(ctx, **kw))
        doc, _ = app.store.load(webhooks.WEBHOOKS_DOC)
        self.assertEqual(doc.get("notified"), {})

        # 2nd attempt: HTTP 500 -> returns False, NOT recorded
        self.assertFalse(webhooks.notify_threshold_once(ctx, **kw))
        doc, _ = app.store.load(webhooks.WEBHOOKS_DOC)
        self.assertEqual(doc.get("notified"), {})

        # 3rd attempt: HTTP 200 -> returns True, recorded
        self.assertTrue(webhooks.notify_threshold_once(ctx, **kw))
        doc, _ = app.store.load(webhooks.WEBHOOKS_DOC)
        self.assertIn("alice@company.com|2026-12-01|100", doc.get("notified") or {})

        # 4th attempt: already delivered -> deduped (returns False, no outbound call)
        self.assertFalse(webhooks.notify_threshold_once(ctx, **kw))
        self.assertEqual(len(calls), 3)

    def test_notify_once_retries_after_failure_then_dedupes(self):
        app, ctx = self._setup_hook(["user.blocked"])
        outcomes = [503, 200]
        calls = []

        def fake_sender(url, body, headers):
            calls.append(headers["X-Webhook-Event"])
            return outcomes.pop(0)

        app.webhook_sender = fake_sender
        self.assertFalse(webhooks.notify_once(ctx, "k1", "user.blocked", {"email": "a@b.com"}))
        self.assertTrue(webhooks.notify_once(ctx, "k1", "user.blocked", {"email": "a@b.com"}))
        self.assertFalse(webhooks.notify_once(ctx, "k1", "user.blocked", {"email": "a@b.com"}))
        self.assertEqual(len(calls), 2)

    def test_notify_once_still_marks_when_no_webhooks_subscribed(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _ctx(app)
        # CC-P1-14: skip webhooks.json mutation completely when 0 webhooks subscribe to the event.
        self.assertFalse(webhooks.notify_once(ctx, "k-empty", "user.blocked", {"email": "a@b.com"}))
        doc, _ = app.store.load(webhooks.WEBHOOKS_DOC, fresh=True)
        self.assertNotIn("notified", doc)


class Rev03ServiceAgentExceptionTests(unittest.TestCase):
    def test_project_cap_includes_service_agent_and_parses_as_non_foreign(self):
        app, gcp = build_test_app(cfg=make_test_config())
        ctx = _ctx(app)
        sa_uri = "principalSet://cloudresourcemanager.googleapis.com/projects/123456789012/type/ServiceAgent"
        with mock.patch.object(spend_caps, "project_number", return_value="123456789012"):
            excs = spend_caps._protected_exceptions(ctx, {"protected_admins": ["admin@company.com"]},
                                                    project="test-ai-project")
        self.assertIn(sa_uri, excs)
        self.assertTrue(enforcers._valid_exception_uri(sa_uri))
        self.assertFalse(enforcers._valid_exception_uri(
            "principalSet://cloudresourcemanager.googleapis.com/projects/not-a-num/type/ServiceAgent"))
        pol = enforcers.build_project_cap_policy(["gemini_platform"], excs)
        rule_exc = pol["rules"][0]["denyRule"]["exceptionPrincipals"]
        self.assertIn(sa_uri, rule_exc)
        st = enforcers._project_cap_state_of("cloudresourcemanager.googleapis.com%2Fprojects%2Ftest-ai-project", pol)
        self.assertFalse(st.foreign, "ServiceAgent principalSet must not flag the policy as foreign")
        self.assertIn(sa_uri, st.exceptions)

    def test_project_cap_falls_back_safely_when_project_number_unavailable(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _ctx(app)
        with mock.patch.object(spend_caps, "project_number", side_effect=RuntimeError("crm unavailable")):
            excs = spend_caps._protected_exceptions(ctx, {"protected_admins": ["admin@company.com"]},
                                                    project="test-ai-project")
        self.assertIn("principal://goog/subject/admin@company.com", excs)
        self.assertFalse(any("ServiceAgent" in u for u in excs))


class Rev04CloudRunOidcFailClosedTests(unittest.TestCase):
    def test_external_oidc_sa_never_gets_internal_scope_during_cloud_run_metadata_outage(self):
        cfg = config.load_config(environ={
            "PROJECT_ID": "hub-proj",
            "PUBLIC_BASE_URL": "https://api-123.asia-northeast3.run.app",
            "OIDC_ALLOWED_SERVICE_ACCOUNTS": "external-caller@other-proj.iam.gserviceaccount.com",
        })
        app, _ = build_test_app(cfg=cfg)
        # Cloud Run environment where metadata server fails and RUNTIME_SERVICE_ACCOUNT is not set
        app.authenticator.environ = {"K_SERVICE": "gcp-ai-usage-caps-api"}

        class FakeVerifier:
            def verify(self, tok, auds):
                return "external-caller@other-proj.iam.gserviceaccount.com"

        app.authenticator.verifier = FakeVerifier()
        with mock.patch.object(auth, "runtime_service_account", return_value=None):
            caller = app.authenticator._verify_oidc("a.b.c", "/v1/internal/usage-event")
        self.assertFalse(caller.has_scope(auth.INTERNAL_SCOPE),
                         "External OIDC SA must NOT get INTERNAL_SCOPE when Cloud Run metadata fails")


if __name__ == "__main__":
    unittest.main()
