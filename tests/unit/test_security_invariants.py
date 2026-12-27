"""Permanent auto-discovery route security, malformed-state, and hygiene meta-tests.

Introspects EVERY route registered in `usage_caps_api.app.ROUTER` dynamically (never hardcodes a drifting list):
  1. Every route except `GET /v1/health` requires explicit scopes and returns 401 unauthenticated.
  2. Every route rejects forged `Authorization: Bearer <hdr>.<payload>.SIGNATURE_REMOVED_BY_GOOGLE` alongside
     `X-Serverless-Authorization` OR `x-goog-iap-jwt-assertion` with 401.
  3. A `usage:read`-only API key receives 403 (`insufficient_scope`) on EVERY non-`usage:read` route.
  4. Every `POST`/`PUT`/`PATCH` route rejects JSON `NaN`/`Infinity`/`-Infinity` with 400 (never 500).
  5. Every persisted state document loader survives in-place truthy malformed nested JSON (`123`, `["bad"]`, `"bad"`)
     with ZERO `TypeError`/`AttributeError`/`ValueError` crashes (while `protected_service_accounts` fails closed!).
  6. Zero emojis in `src/` and `openapi.yaml`.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import os
import pathlib
import re
import sys
import unittest
import urllib.error
import urllib.request

UNIT_DIR = os.path.dirname(os.path.abspath(__file__))
if UNIT_DIR not in sys.path:
    sys.path.insert(0, UNIT_DIR)

from governance_fakes import GovernanceFakeGcp
from support import FakeOidcVerifier, LiveTestServer, make_test_config

from usage_caps_api import auth, enforce_job, identity
from usage_caps_api.app import ROUTER, App
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    audit,
    base as svc_base,
    cap_requests,
    caps as caps_svc,
    deny_capacity,
    enforcers,
    governance_cycle,
    groups as groups_svc,
    model_access,
    model_registry,
    operations,
    pricing as pricing_svc,
    pricing_sync,
    protection,
    quotas,
    readiness,
    spend_caps,
    usage as usage_svc,
    usage_events,
    user_model_rules,
    webhooks,
    wtu,
)
from usage_caps_api.store import DocStore, MemoryBackend

ROOT = pathlib.Path(__file__).resolve().parents[2]
ADMIN_KEY = "boot_admin_secret_test_token_0123456789"
RUNTIME_SA = "runtime-sa@test-ai-project.iam.gserviceaccount.com"
ENFORCER_SA = "enforcer-sa@test-ai-project.iam.gserviceaccount.com"
HUB = "test-ai-project"
ALICE = "alice@example.com"

_EMOJI_RE = re.compile(r"[\U0001F000-\U0001FFFF\u2600-\u27BF\uFE0F]")


def _all_registered_routes() -> list[tuple[str, str, dict]]:
    out: list[tuple[str, str, dict]] = []
    for (method, path), (_fn, opts) in sorted(ROUTER._exact.items()):  # pylint: disable=protected-access
        out.append((method, path, dict(opts)))
    for rt in ROUTER._dynamic:  # pylint: disable=protected-access
        out.append((rt.method, rt.pattern, dict(rt.opts)))
    return out


def _sample_path(pattern: str) -> str:
    repl = {
        "email": ALICE,
        "group_id": "eng-team",
        "project_id": HUB,
        "key_id": "0123456789ab",
        "webhook_id": "wh_0123456789ab",
        "model_id": "gemini-test-pro",
        "scope_type": "projects",
        "scope_id": HUB,
        "app_id": HUB + "~global~corp-assistant",
        "limit_id": "rl_0123456789abcdef",
        "request_id": "qr_0123456789abcdef",
        "operation_id": "op_0123456789abcdef",
        "export_id": "usage-facts-hourly-2026-12-26",
    }
    out = pattern
    for k, v in repl.items():
        out = out.replace("{" + k + "}", v)
    return out


def _b64u(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _forged_stripped_jwt() -> str:
    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    hdr = _b64u({"alg": "RS256", "typ": "JWT"})
    pl = _b64u({
        "iss": "https://accounts.google.com",
        "email": RUNTIME_SA,
        "email_verified": True,
        "aud": "https://caps.example.com",
        "iat": now_ts - 10,
        "exp": now_ts + 300,
    })
    return "%s.%s.SIGNATURE_REMOVED_BY_GOOGLE" % (hdr, pl)


def _raw_http(base_url: str, method: str, path: str, *, raw_body: bytes | None = None,
              headers: dict | None = None) -> tuple[int, str]:
    req = urllib.request.Request(base_url + path, data=raw_body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def _make_meta_app(*, cloud_run_invoker: bool = False) -> App:
    usage_events.reset()
    gcp = GovernanceFakeGcp()
    cfg = make_test_config(
        workspace={"project_id": HUB, "projects": ["team-b-project"]},
        auth={
            "public_base_url": "https://caps.example.com",
            "oidc_allowed_service_accounts": [RUNTIME_SA],
            "oidc_internal_service_accounts": ["pubsub@test-ai-project.iam.gserviceaccount.com"],
            "cloud_run_invoker_iam": cloud_run_invoker,
        },
        hub={
            "runtime_service_account": RUNTIME_SA,
            "enforcer_service_account": ENFORCER_SA,
            "service_account_subjects": True,
        },
    )
    env = {
        "BOOTSTRAP_ADMIN_KEY": ADMIN_KEY,
        "RUNTIME_SERVICE_ACCOUNT": RUNTIME_SA,
        "ENFORCER_SERVICE_ACCOUNT": ENFORCER_SA,
    }
    if cloud_run_invoker:
        env["K_SERVICE"] = "gcp-ai-usage-caps-api"
        env["CLOUD_RUN_INVOKER_IAM"] = "true"
    store = DocStore(MemoryBackend(), read_ttl=0)
    return App(environ=env, cfg=cfg, gcp=gcp, store=store, verifier=FakeOidcVerifier(),
               webhook_sender=lambda _u, _r, _h: 200)


class _UnlimitedRateLimiter(auth.RateLimiter):
    """Prevents auth-fail / write IP rate buckets from masking 401/403/400 assertions across 100+ routes."""

    def is_exhausted(self, key: str, category: str):
        return False, 0

    def check(self, key: str, category: str):
        return None


class AutoDiscoveryRouteSecurityTests(unittest.TestCase):
    def tearDown(self):
        identity.configure()
        usage_events.reset()

    def test_every_route_auth_scope_dual_header_and_nan_invariants(self):
        routes = _all_registered_routes()
        self.assertGreater(len(routes), 100, "Expected auto-discovered routes from ROUTER")

        app = _make_meta_app(cloud_run_invoker=True)
        app.limiter = _UnlimitedRateLimiter()
        usage_read_key = auth.create_api_key(app.store, name="meta-usage-read", scopes=["usage:read"])["key"]
        forged_jwt = _forged_stripped_jwt()

        with LiveTestServer(app) as srv:
            for method, pattern, opts in routes:
                path = _sample_path(pattern)
                self.assertNotIn("{", path, "Unresolved path placeholder in _sample_path(%r) -> %r" % (pattern, path))
                is_health = (method == "GET" and pattern == "/v1/health")
                body_bytes = b"{}" if method in ("POST", "PUT", "PATCH") else None
                base_hdrs = {"Content-Type": "application/json"} if body_bytes is not None else {}

                # 1. Explicit scope metadata and unauthenticated 401 on every route except GET /v1/health
                if is_health:
                    self.assertTrue(opts.get("public"))
                else:
                    self.assertFalse(opts.get("public"), "Unexpected public route: %s %s" % (method, pattern))
                    req_scope = opts.get("scope")
                    self.assertTrue(req_scope, "Missing explicit scope on route: %s %s" % (method, pattern))
                    st, txt = _raw_http(srv.base_url, method, path, raw_body=body_bytes, headers=base_hdrs)
                    self.assertEqual(st, 401, "Expected 401 unauthenticated on %s %s, got %s: %s"
                                     % (method, pattern, st, txt[:200]))

                # 2. Forged stripped JWT alongside X-Serverless-Authorization OR x-goog-iap-jwt-assertion -> 401
                for dual_hdr in ("X-Serverless-Authorization", "x-goog-iap-jwt-assertion"):
                    hdrs = dict(base_hdrs, Authorization="Bearer " + forged_jwt)
                    hdrs[dual_hdr] = "Bearer external-jwt"
                    st, txt = _raw_http(srv.base_url, method, path, raw_body=body_bytes, headers=hdrs)
                    self.assertEqual(
                        st, 401,
                        "Forged stripped JWT with %s was not rejected 401 on %s %s (got %s: %s)"
                        % (dual_hdr, method, pattern, st, txt[:200]),
                    )

                # 3. usage:read-only key receives 403 on EVERY non-usage:read route
                if not is_health:
                    req_scope = opts.get("scope")
                    req_set = {req_scope} if isinstance(req_scope, str) else set(req_scope or ())
                    if "usage:read" not in req_set:
                        hdrs = dict(base_hdrs, Authorization="Bearer " + usage_read_key)
                        st, txt = _raw_http(srv.base_url, method, path, raw_body=body_bytes, headers=hdrs)
                        self.assertEqual(
                            st, 403,
                            "usage:read key did not get 403 on %s %s (got %s: %s)"
                            % (method, pattern, st, txt[:200]),
                        )
                        parsed = json.loads(txt)
                        self.assertEqual((parsed.get("error") or {}).get("code"), "insufficient_scope")

                # 4. Every POST/PUT/PATCH route rejects JSON NaN / Infinity / -Infinity with 400 (never 500)
                if method in ("POST", "PUT", "PATCH"):
                    for bad_json in (b'{"v": NaN}', b'{"v": Infinity}', b'{"v": -Infinity}'):
                        hdrs = {"Authorization": "Bearer " + ADMIN_KEY, "Content-Type": "application/json"}
                        st, txt = _raw_http(srv.base_url, method, path, raw_body=bad_json, headers=hdrs)
                        self.assertEqual(
                            st, 400,
                            "Expected 400 for %r on %s %s, got %s: %s"
                            % (bad_json, method, pattern, st, txt[:200]),
                        )


class MalformedStateLoaderInvariantsTests(unittest.TestCase):
    def tearDown(self):
        identity.configure()
        usage_events.reset()

    def _persist_raw(self, app: App, doc_name: str, payload: dict):
        def _mut(doc):
            doc.clear()
            doc.update(payload)
            return doc
        app.store.mutate(doc_name, _mut)
        app.store.clear_cache(doc_name)

    def _ctx(self, app: App) -> svc_base.Ctx:
        caller = auth.Caller("admin", "Admin", "bootstrap", frozenset(auth.ALL_SCOPES), "key:admin")
        return svc_base.Ctx(app, app.config, caller, params={}, path_params={}, body={})

    def test_all_state_document_loaders_survive_truthy_malformed_nested_json(self):
        app = _make_meta_app()
        ctx = self._ctx(app)
        malformed_values = (123, ["bad"], "bad")

        for bad in malformed_values:
            with self.subTest(bad_value=bad):
                # Corrupt every non-protected state document in-place with truthy wrong-typed nested values
                corrupt_specs = {
                    "api_keys": {"keys": bad},
                    "webhooks": {"webhooks": bad, "notified": bad, "notified_claims": bad},
                    "policy": {"policy": bad},
                    "user_caps": {
                        "rules": bad, "blocks": bad, "suspensions": bad,
                        "group_blocks": bad, "group_rules": bad,
                        "applied_denies": bad, "external_deny_changes": bad,
                        "breakglass": bad, "unresolvable": bad,
                    },
                    "groups": {"groups": bad},
                    "project_caps": {"projects": bad, "active_deny_projects": bad},
                    "cap_requests": {"requests": bad},
                    "user_model_rules": {"default": bad, "rules": bad, "group_rules": bad,
                                         "actioned": bad, "violations": bad},
                    "quota_requests": {"requests": bad, "idempotency": bad},
                    "model_catalog": {"models": bad, "observed": bad, "errors": bad, "publishers": bad},
                    "model_policies": {"policies": bad},
                    "audit_local": {"entries": bad},
                    "operations": {"operations": bad},
                    "deny_layout": {"shards": bad, "overflow": bad, "ancestors": bad},
                    "deny_ledger": {"attachments": bad, "lifts": bad},
                    "wtu_state": {"projects": bad},
                    "readiness": {"report": bad, "stored_at": bad},
                    "pricing": {"models": bad, "fx": bad},
                    "rpm_tpm_window": {"u": bad, "b": bad},
                    "enforcer_lease": {
                        "holder": bad, "expires_at": bad, "acquired_at": bad,
                        "version": bad, "version_at": bad, "rerun": bad,
                    },
                    "batch_permission": {
                        "setting": bad, "complete": bad,
                        "policies_with_permission": bad, "checked_at": bad,
                    },
                    "governance_cycle": {"last_reconcile": bad, "last_readiness_check": bad},
                    "user_directory": {"uids": bad},
                }
                for name, payload in corrupt_specs.items():
                    self._persist_raw(app, name, payload)
                app.store.clear_cache()

                # Exercise every single loader -> ZERO TypeError / AttributeError / ValueError
                self.assertEqual(auth.list_api_keys(app.store), [])
                with self.assertRaises(ApiError) as cm_key:
                    app.authenticator.authenticate({"Authorization": "Bearer gcpai_aabbccddeeff_secret"},
                                                   "127.0.0.1", "/v1/caps/policy")
                self.assertEqual(cm_key.exception.status, 401)

                self.assertEqual(webhooks.list_webhooks(ctx)["data"], [])
                self.assertFalse(webhooks.has_subscribers(ctx, ("user.blocked",)))
                self.assertIsInstance(caps_svc.effective_policy(ctx), dict)
                self.assertIsInstance(caps_svc.get_policy(ctx), dict)
                self.assertIsInstance(caps_svc.list_user_caps(ctx), dict)
                self.assertIsInstance(caps_svc.get_user_cap_snapshot(ctx, ALICE, fresh=True), dict)
                self.assertIsInstance(caps_svc.compute_blocking_layers(ctx, ALICE), list)
                self.assertEqual(groups_svc.load_groups(ctx), {})
                self.assertEqual(groups_svc.list_groups(ctx)["data"], [])
                self.assertIsInstance(spend_caps.list_project_caps(ctx), dict)
                self.assertEqual(spend_caps.active_enforced_project_ids(ctx), [])
                self.assertEqual(spend_caps.active_project_cap_blocks_for_user(ctx, ALICE, [HUB]), {})
                self.assertEqual(cap_requests.list_requests(ctx)["data"], [])
                self.assertEqual(user_model_rules.load_rules(ctx)["rules"], {})
                self.assertIsInstance(user_model_rules.list_user_rules(ctx), dict)
                self.assertEqual(user_model_rules.list_violations(ctx)["data"], [])
                self.assertEqual(quotas.list_requests(ctx)["data"], [])
                self.assertIsInstance(model_registry.load_catalog(ctx, allow_discovery=False), dict)
                self.assertIsInstance(model_registry.list_models(ctx), dict)
                self.assertIsInstance(model_access.list_policies(ctx), dict)
                self.assertEqual(audit.list_audit_logs(ctx)["data"], [])
                self.assertEqual(operations.list_operations(ctx)["data"], [])
                self.assertIsInstance(deny_capacity.layout_doc(ctx), dict)
                self.assertIsInstance(deny_capacity.capacity_summary(ctx), dict)
                self.assertEqual(enforcers.ledger_points(ctx), [])
                self.assertEqual(enforcers.lift_markers(ctx), {})
                self.assertIsInstance(wtu.project_status(ctx, HUB), dict)
                self.assertEqual(readiness._cached(ctx), (None, None))  # pylint: disable=protected-access
                self.assertIsInstance(pricing_sync.get_pricing(ctx), dict)
                self.assertIsInstance(pricing_svc.resolve_pricing(ctx, caps_svc.effective_policy(ctx)),
                                      pricing_svc.Pricing)
                self.assertIsInstance(usage_events._record_shared_rpm_tpm(  # pylint: disable=protected-access
                    ctx,
                    {"person": ALICE, "key": "k1", "ts": dt.datetime.now(dt.timezone.utc),
                     "model": "gemini-test-pro", "surface": "antigravity", "total_tokens": 10},
                    dt.datetime.now(dt.timezone.utc),
                ), list)
                self.assertIsInstance(enforcers.batch_state(ctx), dict)
                self.assertIsInstance(usage_svc.user_directory(ctx, {ALICE}), dict)
                usage_svc.remember_people(ctx, [ALICE])
                self.assertIsInstance(governance_cycle.notify_readiness_daily(ctx), dict)
                self.assertIsInstance(governance_cycle.run(ctx, dry_run=False, trigger="test"), dict)
                # Exercise enforcer_lease with a configured enforcement_job too
                job_cfg = dict(ctx.config, caps=dict(ctx.config.get("caps") or {},
                                                     enforcement_job="projects/test-ai-project/locations/us-central1/jobs/caps-enforcer"))
                job_ctx = svc_base.Ctx(app, job_cfg, ctx.caller, params={}, path_params={}, body={})
                self.assertIsInstance(protection.enforcer_status(job_ctx, fresh=True), dict)
                res_rerun = enforce_job.request_rerun_if_held(app.store)
                self.assertTrue(res_rerun is None or isinstance(res_rerun, str))
                self.assertIsInstance(enforce_job.acquire_lease(app.store, "holder-test"), bool)

                # protected_service_accounts MUST STILL FAIL CLOSED on malformed nested values!
                self._persist_raw(app, protection.PROTECTED_DOC, {"accounts": bad})
                with self.assertRaises(protection.ProtectedListUnavailable):
                    protection.list_protected(ctx)
                self.assertTrue(protection.load_for_run(ctx, fresh=True).unreadable)
                # Reset protected_service_accounts to clean empty dict before next subTest iteration
                self._persist_raw(app, protection.PROTECTED_DOC, {"accounts": {}})


class HygieneInvariantsTests(unittest.TestCase):
    def test_zero_emojis_in_src_and_openapi(self):
        targets = [p for p in (ROOT / "src").rglob("*") if p.is_file() and p.suffix in (".py", ".yaml", ".yml", ".json")]
        targets.append(ROOT / "openapi.yaml")
        hits: list[str] = []
        for path in sorted(targets):
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), 1):
                m = _EMOJI_RE.search(line)
                if m:
                    hits.append("%s:%d U+%04X" % (path.relative_to(ROOT), lineno, ord(m.group(0))))
        self.assertEqual(hits, [], "Emoji characters found in src/ or openapi.yaml: %s" % hits[:20])


if __name__ == "__main__":
    unittest.main()
