"""Permanent unit regression tests for Caps API Security (SEC-P0-01 .. SEC-P3-04) and
Compound Precedence (CMP-P0-01 .. CMP-P2-05) root-cause fixes."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import unittest
import urllib.parse

UNIT_DIR = os.path.dirname(os.path.abspath(__file__))
if UNIT_DIR not in sys.path:
    sys.path.insert(0, UNIT_DIR)

from support import FakeGcp, make_test_config

from usage_caps_api import auth, config, httpkit, identity
from usage_caps_api.app import App
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    audit,
    base as svc_base,
    cap_requests,
    caps as caps_svc,
    deny_capacity,
    enforcers,
    groups as groups_svc,
    model_registry,
    operations,
    pricing_sync,
    protection,
    quotas,
    readiness,
    readiness_iam,
    spend_caps,
    usage_events,
    user_model_rules,
    user_quota,
    webhooks,
    wtu,
)
from usage_caps_api.store import DocStore, MemoryBackend, dict_field, list_field

ROOT = pathlib.Path(__file__).resolve().parents[2]
HUB = "hub-ai-proj"
SPOKE_A = "spoke-a-proj"
SPOKE_B = "spoke-b-proj"
ORG_ID = "123456789012"
RUNTIME_SA = "caps-runtime@hub-ai-proj.iam.gserviceaccount.com"
ENFORCER_SA = "caps-enforcer@hub-ai-proj.iam.gserviceaccount.com"
CONSOLE_SA = "portal-console@hub-ai-proj.iam.gserviceaccount.com"
ALICE = "alice@example.com"
BOB = "bob@example.com"
MODEL_AGY = "gemini-test-pro"
MODEL_CLAUDE = "claude-test-sonnet"


def _b64u(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _stripped_jwt(claims: dict) -> str:
    hdr = _b64u({"alg": "RS256", "typ": "JWT"})
    pl = _b64u(claims)
    return "%s.%s.SIGNATURE_REMOVED_BY_GOOGLE" % (hdr, pl)


def _cost_entry(email: str, cost_usd: float, *, project: str = HUB,
                surface: str = "antigravity", model: str = MODEL_AGY,
                ts: dt.datetime | None = None) -> dict:
    """Creates a Cloud Logging entry costing exactly `cost_usd` USD (MODEL_AGY output=$10/1M)."""
    when = (ts or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cand = int(round(cost_usd * 100_000))
    if surface == "antigravity":
        uid = ("serviceAccount:" + email) if identity.is_service_account(email) else ("user:" + email)
        return {
            "logName": "projects/%s/logs/businessaicode.googleapis.com%%2Finference_response" % project,
            "timestamp": when,
            "labels": {"user_id": uid, "model_id": model},
            "jsonPayload": {
                "metadata": {
                    "promptTokenCount": 0,
                    "candidatesTokenCount": cand,
                    "cachedContentTokenCount": 0,
                    "totalTokenCount": cand,
                }
            },
        }
    pub = "anthropic" if "claude" in model.lower() else "google"
    return {
        "logName": "projects/%s/logs/aiplatform.googleapis.com%%2Finference_request" % project,
        "timestamp": when,
        "labels": {},
        "resource": {
            "type": "aiplatform.googleapis.com/PublisherModel",
            "labels": {
                "resource_container": project,
                "location": "us-central1",
                "publisher": pub,
                "model_user_id": model,
            },
        },
        "jsonPayload": {
            "requestStartTime": when,
            "trafficType": "ON_DEMAND",
            "httpHeaders": {"x-goog-agent-platform-observability-label-user": email},
            "generateContentDetails": {
                "usageMetadata": {
                    "promptTokenCount": 0,
                    "candidatesTokenCount": cand,
                    "cachedContentTokenCount": 0,
                    "totalTokenCount": cand,
                }
            },
        },
    }


class MultiProjectFakeGcp(FakeGcp):
    def __init__(self):
        super().__init__()
        self.project_numbers = {HUB: "111111111111", SPOKE_A: "222222222222", SPOKE_B: "333333333333"}

    def request(self, method, url, *, quota_project="", params=None, json_body=None,
                data=None, headers=None, timeout=30, expect_json=True):
        if "cloudresourcemanager.googleapis.com/v3/projects/" in url and method == "GET":
            pid = url.rsplit("/projects/", 1)[-1].split("?", 1)[0]
            num = self.project_numbers.get(pid, "222222222222")
            return {"name": "projects/%s" % num, "projectId": pid, "state": "ACTIVE"}, {}
        if "logging.googleapis.com/v2/entries:list" in url:
            rnames = (json_body or {}).get("resourceNames") or []
            projs = {rn.split("/", 1)[1] for rn in rnames if rn.startswith("projects/")}
            flt = str((json_body or {}).get("filter") or "")
            out = []
            for e in self.log_entries:
                ln = e.get("logName") or ""
                if projs and not any(ln.startswith("projects/%s/" % p) for p in projs):
                    continue
                if "businessaicode.googleapis.com" in flt and "businessaicode.googleapis.com" not in ln:
                    continue
                if "aiplatform.googleapis.com" in flt and "aiplatform.googleapis.com" not in ln:
                    continue
                if "discoveryengine.googleapis.com" in flt and "discoveryengine.googleapis.com" not in ln:
                    continue
                out.append(e)
            return {"entries": copy.deepcopy(out)}, {}
        return super().request(method, url, quota_project=quota_project, params=params,
                               json_body=json_body, data=data, headers=headers,
                               timeout=timeout, expect_json=expect_json)


def _make_app(*, group_resolution="strictest", cost_cap=80.0, enforcement_mode="auto",
              enforcement_job="", projects=(HUB, SPOKE_A, SPOKE_B)):
    gcp = MultiProjectFakeGcp()
    cfg = make_test_config(
        workspace={"project_id": HUB, "projects": list(projects), "org_id": ORG_ID, "scan_all_projects": False},
        hub={"runtime_service_account": RUNTIME_SA, "enforcer_service_account": ENFORCER_SA,
             "org_id": ORG_ID, "service_account_subjects": True},
        caps={
            "cost_cap": cost_cap,
            "currency": "USD",
            "enforcement_mode": enforcement_mode,
            "enforcement_backend": "iam_deny",
            "deny_attachment": "projects",
            "group_resolution": group_resolution,
            "metered_surfaces": ["antigravity", "gemini_platform"],
            "default_block_services": ["antigravity", "gemini_platform"],
            "enforcement_job": enforcement_job,
            "usage_source": "logging",
        },
    )
    store = DocStore(MemoryBackend(), read_ttl=0)
    env = dict(os.environ, SERVICE_ACCOUNT_SUBJECTS="true",
               RUNTIME_SERVICE_ACCOUNT=RUNTIME_SA, ENFORCER_SERVICE_ACCOUNT=ENFORCER_SA)
    app = App(cfg=cfg, store=store, gcp=gcp, environ=env)
    return app, gcp


def _ctx(app: App, *, scopes=None, body=None, params=None, path_params=None, headers=None, caller_id="admin"):
    caller = auth.Caller(
        id=caller_id, name=caller_id, auth_type="api_key",
        scopes=frozenset(auth.ALL_SCOPES if scopes is None else scopes),
        rate_key="key:" + caller_id,
    )
    return svc_base.Ctx(app, app.config, caller, params=params or {}, body=body or {},
                        path_params=path_params or {}, headers=headers or {})


def _denied_map(gcp: MultiProjectFakeGcp, prefix="gcp-ai-caps-managed") -> dict[str, dict[str, set[str]]]:
    out: dict[str, dict[str, set[str]]] = {}
    for url, pol in gcp.deny_policies.items():
        if "/denypolicies/" not in url:
            continue
        ap_enc = url.split("/v2/policies/", 1)[1].split("/denypolicies/", 1)[0]
        pid = url.rsplit("/denypolicies/", 1)[-1]
        if not (pid == prefix or pid.startswith(prefix + "-s")):
            continue
        ap = urllib.parse.unquote(ap_enc)
        for rule in pol.get("rules") or []:
            deny = (rule or {}).get("denyRule") or {}
            svcs = {enforcers.PERMISSION_TO_SERVICE[p] for p in (deny.get("deniedPermissions") or [])
                    if p in enforcers.PERMISSION_TO_SERVICE}
            for principal in deny.get("deniedPrincipals") or []:
                out.setdefault(ap, {}).setdefault(principal, set()).update(svcs)
    return out


def _proj_cap_pol(gcp: MultiProjectFakeGcp, project: str) -> dict | None:
    return gcp.deny_policies.get(enforcers._policy_url(enforcers.project_attachment(project), enforcers.PROJECT_CAP_POLICY_ID))


def _enforce(app: App):
    caps_svc.enforce_cycle(_ctx(app), trigger="test", dry_run=False, use_job_if_configured=False)
    spend_caps.enforce_project_caps(_ctx(app), dry_run=False, trigger="test", use_job_if_configured=False)


# ---------------------------------------------------------------------------
# Security Regressions (SEC-P0-01 .. SEC-P3-04)
# ---------------------------------------------------------------------------

class SecurityRegressionTests(unittest.TestCase):
    def test_sec_p0_01_rejects_stripped_oidc_on_dual_auth_headers(self):
        store = DocStore(MemoryBackend(), read_ttl=0)
        now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
        claims = {
            "iss": "https://accounts.google.com",
            "email": RUNTIME_SA,
            "email_verified": True,
            "aud": "https://caps.example.com",
            "iat": now_ts - 10,
            "exp": now_ts + 300,
        }
        tok = _stripped_jwt(claims)
        cfg = make_test_config(
            auth={"public_base_url": "https://caps.example.com", "oidc_allowed_service_accounts": [RUNTIME_SA]},
            hub={"runtime_service_account": RUNTIME_SA},
        )
        env = {"K_SERVICE": "gcp-ai-usage-caps-api", "CLOUD_RUN_INVOKER_IAM": "true"}
        a = auth.Authenticator(store, cfg, environ=env)

        # Without dual-auth headers, Cloud Run Invoker IAM stripped token is accepted.
        caller = a.authenticate({"Authorization": "Bearer " + tok}, "127.0.0.1", "/v1/caps/policy")
        self.assertEqual(caller.auth_type, "oidc")
        self.assertEqual(caller.id, RUNTIME_SA)

        # With X-Serverless-Authorization or x-goog-iap-jwt-assertion (any case), MUST reject!
        for hdr_name in ("X-Serverless-Authorization", "x-serverless-authorization",
                         "X-Goog-IAP-JWT-Assertion", "x-goog-iap-jwt-assertion"):
            with self.subTest(header=hdr_name):
                with self.assertRaises(ApiError) as cm:
                    a.authenticate({"Authorization": "Bearer " + tok, hdr_name: "Bearer external-jwt"},
                                   "127.0.0.1", "/v1/caps/policy")
                self.assertEqual(cm.exception.status, 401)

    def test_sec_p0_01_stripped_token_rejects_nan_infinity_and_http_audience(self):
        now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
        # Non-HTTPS audience rejected
        tok_http = _stripped_jwt({
            "iss": "https://accounts.google.com", "email": RUNTIME_SA, "email_verified": True,
            "aud": "http://caps.example.com", "iat": now_ts - 5, "exp": now_ts + 60,
        })
        with self.assertRaises(ValueError):
            auth.verify_cloud_run_stripped_token(tok_http, ["http://caps.example.com"])
        # NaN exp rejected
        raw_pl = '{"iss":"https://accounts.google.com","email":"%s","email_verified":true,"aud":"https://caps.example.com","iat":%d,"exp":NaN}' % (RUNTIME_SA, now_ts)
        tok_nan = "%s.%s.SIGNATURE_REMOVED_BY_GOOGLE" % (
            _b64u({"alg": "RS256", "typ": "JWT"}),
            base64.urlsafe_b64encode(raw_pl.encode("utf-8")).decode("ascii").rstrip("="),
        )
        with self.assertRaises(ValueError):
            auth.verify_cloud_run_stripped_token(tok_nan, ["https://caps.example.com"])

    def test_sec_p1_02_malformed_nested_json_state_loaders_never_crash(self):
        self.assertEqual(dict_field({"a": 123}, "a", doc_name="t"), {})
        self.assertEqual(dict_field({"a": ["x"]}, "a", doc_name="t"), {})
        self.assertEqual(list_field({"a": 123}, "a", doc_name="t"), [])
        self.assertEqual(list_field({"a": {"k": 1}}, "a", doc_name="t"), [])

        app, _ = _make_app()
        ctx = _ctx(app)

        def _persist_corrupt(doc_name: str, payload: dict):
            def _mut(doc):
                doc.clear()
                doc.update(payload)
                return doc
            app.store.mutate(doc_name, _mut)
            loaded, _ = app.store.load(doc_name, fresh=True)
            self.assertEqual(loaded, payload, "Corrupted payload failed to persist for %s" % doc_name)

        # Corrupt every persisted state document in-place with wrong nested JSON types (G2-P1-01)
        for doc_name, payload in (
            ("api_keys", {"keys": 123}),
            ("webhooks", {"webhooks": 123, "notified": ["bad"], "notified_claims": 123}),
            ("project_caps", {"projects": ["bad"], "active_deny_projects": 999}),
            ("pricing", {"models": ["bad"], "fx": ["bad"]}),
            ("cap_requests", {"requests": 123}),
            ("user_model_rules", {"rules": ["bad"], "group_rules": 123, "actioned": ["bad"], "violations": 99}),
            ("quota_requests", {"requests": 123, "idempotency": ["bad"]}),
            ("model_catalog", {
                "models": {"m1": 123, "m2": {"publisher": "google", "available_surfaces": 123}},
                "observed": {"m1": 123, "m3": {"surfaces": 123, "projects": 123, "users_seen": "bad"}},
                "errors": ["bad"],
                "publishers": 123,
            }),
            ("audit_local", {"entries": 123}),
            ("operations", {"operations": 123}),
            ("deny_ledger", {"attachments": 123, "lifts": ["bad"]}),
            ("deny_layout", {"shards": ["bad"], "overflow": 123}),
            ("wtu_state", {"projects": ["bad"]}),
            ("readiness", {"report": {"overall": "ready"}, "stored_at": "not-a-float"}),
            ("groups", {"groups": {"g1": {"id": "g1", "name": "G1", "priority": "bad",
                                          "members": 123, "excluded": 456, "synced_members": 789}}}),
            ("user_caps", {"rules": 123, "blocks": ["bad"], "suspensions": 123,
                           "group_blocks": ["bad"], "group_rules": 123, "external_deny_changes": 123}),
            ("rpm_tpm_window", {"u": 123, "b": ["bad"]}),
        ):
            _persist_corrupt(doc_name, payload)
        app.store.clear_cache()

        # None of these may raise TypeError / AttributeError / ValueError
        self.assertEqual(auth.list_api_keys(app.store), [])
        with self.assertRaises(ApiError) as cm_auth:
            app.authenticator.authenticate({"Authorization": "Bearer gcpai_aabbccddeeff_secret"},
                                           "127.0.0.1", "/v1/caps/policy")
        self.assertEqual(cm_auth.exception.status, 401)
        _persist_corrupt("api_keys", {"keys": [{"id": "aabbccddeeff", "salt": "aa", "hash": "bb", "scopes": 123}]})
        self.assertIsInstance(auth.list_api_keys(app.store), list)
        with self.assertRaises(ApiError) as cm_rev:
            auth.revoke_api_key(app.store, "deadbeef")
        self.assertEqual(cm_rev.exception.status, 404)
        self.assertEqual(webhooks.list_webhooks(ctx)["data"], [])
        self.assertEqual(spend_caps._decoded(["bad"]), {})
        self.assertIsInstance(spend_caps.list_project_caps(ctx), dict)
        self.assertIsInstance(pricing_sync.get_pricing(ctx), dict)
        self.assertEqual(cap_requests.list_requests(ctx)["data"], [])
        self.assertEqual(user_model_rules.load_rules(ctx)["rules"], {})
        self.assertEqual(quotas.list_requests(ctx)["data"], [])
        self.assertEqual(audit.list_audit_logs(ctx)["data"], [])
        self.assertIsInstance(model_registry.load_catalog(ctx, allow_discovery=False), dict)
        self.assertIsInstance(model_registry.list_models(ctx), dict)
        fake_u = type("U", (), {
            "models_seen": {"m1": {"publisher": "google", "surfaces": ["antigravity"],
                                   "projects": [HUB], "users": [ALICE], "requests": 1}},
        })()
        self.assertIsInstance(model_registry.record_observed(ctx, fake_u), list)
        self.assertEqual(operations.list_operations(ctx)["data"], [])
        self.assertEqual(enforcers.ledger_points(ctx), [])
        self.assertEqual(enforcers.lift_markers(ctx), {})
        self.assertIsInstance(deny_capacity.layout_doc(ctx), dict)
        self.assertIsInstance(wtu.project_status(ctx, HUB), dict)
        self.assertEqual(readiness._cached(ctx), (None, None))
        for bad_ts in (float("nan"), float("inf"), float("-inf"), True, ["bad"]):
            _persist_corrupt("readiness", {"report": {"overall": "ready"}, "stored_at": bad_ts})
            self.assertEqual(readiness._cached(ctx), (None, None))
        self.assertIsInstance(groups_svc.list_groups(ctx), dict)
        # Valid group + corrupted user_caps for mutators
        _persist_corrupt("groups", {"groups": {"g1": {"id": "g1", "name": "G1", "members": [ALICE], "excluded": []}}})
        self.assertIsInstance(groups_svc.unblock_group(_ctx(app, path_params={"group_id": "g1"}, body={})), dict)
        _persist_corrupt("user_caps", {"group_blocks": ["bad"], "group_rules": 123, "blocks": ["bad"], "suspensions": 123, "rules": ["bad"]})
        self.assertIsInstance(groups_svc.block_group(_ctx(app, path_params={"group_id": "g1"}, body={"reason": "x"})), dict)
        _persist_corrupt("user_caps", {"group_blocks": ["bad"], "group_rules": 123, "blocks": ["bad"], "suspensions": 123, "rules": ["bad"]})
        self.assertIsInstance(groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "g1"},
                                                            body={"type": "limit", "cost_cap": 10})), dict)
        _persist_corrupt("user_caps", {"group_blocks": ["bad"], "group_rules": 123, "blocks": ["bad"], "suspensions": 123, "rules": ["bad"]})
        with self.assertRaises(ApiError) as cm_del:
            groups_svc.delete_group_cap(_ctx(app, path_params={"group_id": "g1"}))
        self.assertEqual(cm_del.exception.status, 404)
        self.assertIsInstance(usage_events._record_shared_rpm_tpm(
            ctx,
            {"person": ALICE, "key": "k1", "ts": dt.datetime.now(dt.timezone.utc),
             "model": MODEL_AGY, "surface": "antigravity", "total_tokens": 10},
            dt.datetime.now(dt.timezone.utc),
        ), list)
        # Protected SA list fails closed (ProtectedListUnavailable / StoreError) on malformed accounts
        _persist_corrupt("protected_service_accounts", {"accounts": 123})
        with self.assertRaises(protection.ProtectedListUnavailable):
            protection.list_protected(ctx)
        self.assertTrue(protection.load_for_run(ctx, fresh=True).unreadable)

    def test_sec_p2_04_terraform_and_deploy_iam_polp(self):
        main_tf = (ROOT / "terraform/main.tf").read_text(encoding="utf-8")
        vars_tf = (ROOT / "terraform/variables.tf").read_text(encoding="utf-8")
        deploy_sh = (ROOT / "scripts/deploy.sh").read_text(encoding="utf-8")

        self.assertNotIn("roles/discoveryengine.editor", main_tf)
        self.assertNotIn("roles/discoveryengine.editor", deploy_sh)
        self.assertIn("gcpAiCapsDiscoveryEngineConfig", main_tf)
        self.assertIn("discoveryengine.engines.get", main_tf)
        self.assertIn("discoveryengine.engines.list", main_tf)
        self.assertIn("discoveryengine.engines.update", main_tf)
        self.assertIn("discoveryengine.devToolsConfigs.get", main_tf)
        common_sh = (ROOT / "scripts/lib/common.sh").read_text(encoding="utf-8")
        self.assertIn("discoveryengine.devToolsConfigs.get", common_sh)
        self.assertIn('gcloud iam roles update "$DISCOVERY_ENGINE_ROLE_ID"', common_sh)
        self.assertIn('variable "grant_org_policy_admin"', vars_tf)
        self.assertIn('variable "enable_quota_writes"', vars_tf)
        self.assertIn("--grant-org-policy-admin", common_sh)
        self.assertIn("roles/cloudquotas.viewer", main_tf)
        self.assertIn("roles/cloudquotas.viewer", deploy_sh)
        # G2-P2-01: readiness_iam recognizes project & org gcpAiCapsDiscoveryEngineConfig and recommends it
        expected_de_perms = {
            "discoveryengine.engines.get",
            "discoveryengine.engines.list",
            "discoveryengine.engines.update",
            "discoveryengine.devToolsConfigs.get",
        }
        self.assertEqual(
            readiness_iam._role_permissions("projects/p/roles/gcpAiCapsDiscoveryEngineConfig"),
            expected_de_perms,
        )
        self.assertEqual(
            readiness_iam._role_permissions("organizations/123456/roles/gcpAiCapsDiscoveryEngineConfig"),
            expected_de_perms,
        )
        rt_de_roles = {r for p, r, *_ in readiness_iam.RUNTIME_PERMISSIONS if p.startswith("discoveryengine.")}
        self.assertEqual(rt_de_roles, {readiness_iam.DISCOVERY_ENGINE_CONFIG})
        # Verify _grant_commands emits custom role create + bind (never broad roles/discoveryengine.editor)
        fake_run = type("R", (), {"org_of": lambda _s, _p: ORG_ID})()
        de_cmds = readiness_iam._grant_commands(
            fake_run, HUB, "serviceAccount:" + RUNTIME_SA,
            ["projects/%s/roles/gcpAiCapsDiscoveryEngineConfig" % HUB],
        )
        self.assertTrue(any("gcloud iam roles create gcpAiCapsDiscoveryEngineConfig" in c and
                            "discoveryengine.devToolsConfigs.get" in c for c in de_cmds), de_cmds)
        self.assertTrue(any("projects/%s/roles/gcpAiCapsDiscoveryEngineConfig" % HUB in c and
                            "add-iam-policy-binding" in c for c in de_cmds), de_cmds)
        self.assertFalse(any("roles/discoveryengine.editor" in c for c in de_cmds), de_cmds)
        # G2-P1-02 / G2-P1-04: deploy.sh filters roles/run.invoker, guards empty members, and checks allUsers/allAuthenticatedUsers
        self.assertIn("--filter='bindings.role=roles/run.invoker'", deploy_sh)
        self.assertIn('[[ -n "$_inv_members" ]]', deploy_sh)
        self.assertIn("grep -Fqx -e 'allUsers' -e 'allAuthenticatedUsers'", deploy_sh)

    def test_sec_p2_05_prepublish_scan_exists_and_catches_leaks(self):
        script = ROOT / "scripts/prepublish_scan.py"
        self.assertTrue(script.exists())
        proc = subprocess.run([sys.executable, str(script)], cwd=ROOT, capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        # Verify synthetic leak detection directly via module import
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import prepublish_scan
            bad_text = "token = " + "gcpai_" + "1234567890ab_" + "secretvalue1234567890\n"
            hits, _ = prepublish_scan.check_text("src/leak.py", bad_text)
            self.assertTrue(any("Caps API key" in msg for msg in hits), hits)
            hits_wh, _ = prepublish_scan.check_text("src/leak.py", "whsec_" + "a" * 32)
            self.assertTrue(any("webhook signing secret" in msg for msg in hits_wh), hits_wh)
        finally:
            sys.path.pop(0)

    def test_sec_p3_03_and_p3_04_https_nan_push_and_domain_project_re(self):
        # SEC-P3-03: request_is_https rejects X-Forwarded-Proto off Cloud Run without TRUST_PROXY_HTTPS
        self.assertFalse(httpkit.request_is_https({"X-Forwarded-Proto": "https"}, environ={}))
        self.assertTrue(httpkit.request_is_https({"X-Forwarded-Proto": "https"}, environ={"TRUST_PROXY_HTTPS": "true"}))
        self.assertTrue(httpkit.request_is_https({}, environ={"K_SERVICE": "caps"}))
        # SEC-P3-04a: decode_push rejects NaN/Infinity in Pub/Sub message payload
        bad_payload = base64.b64encode(b'{"jsonPayload":{"x":NaN}}').decode("ascii")
        self.assertIsNone(usage_events.decode_push({"message": {"data": bad_payload}}))
        # SEC-P3-04b: tightened DOMAIN_PROJECT_RE rejects malformed domain:project strings
        self.assertTrue(config.valid_project("example.com:my-proj-1"))
        self.assertTrue(config.valid_project("my-proj-123"))
        self.assertFalse(config.valid_project("a..:..b"))
        self.assertFalse(config.valid_project("a:b:c"))
        self.assertFalse(config.valid_project("foo:../bar"))
        self.assertFalse(config.valid_project("-bad.com:my-proj"))


# ---------------------------------------------------------------------------
# Compound Precedence Regressions (CMP-P0-01 .. CMP-P2-05)
# ---------------------------------------------------------------------------

class CompoundPrecedenceRegressionTests(unittest.TestCase):
    def test_cmp_p0_01_narrow_block_never_bypasses_spend_caps_on_other_projects(self):
        # Non-exact priority path + narrow manual block on SPOKE_A
        app1, gcp1 = _make_app(group_resolution="priority", cost_cap=50.0, enforcement_mode="auto")
        caps_svc.block_user(_ctx(app1, path_params={"email": ALICE},
                                 body={"projects": [SPOKE_A], "services": ["antigravity"], "reason": "narrow"}))
        gcp1.log_entries.append(_cost_entry(ALICE, 200.0, project=SPOKE_B, surface="gemini_platform"))
        _enforce(app1)
        d1 = _denied_map(gcp1)
        alice_uri = identity.deny_principal(ALICE)
        self.assertIn(alice_uri, d1.get(enforcers.project_attachment(SPOKE_B), {}))

        # Exact strictest path + narrow type="block" rule on SPOKE_A
        app2, gcp2 = _make_app(group_resolution="strictest", cost_cap=50.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app2, body={"id": "g-std", "name": "Std", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app2, path_params={"group_id": "g-std"},
                                      body={"type": "limit", "cost_cap": 50.0, "on_limit": "block"}))
        caps_svc.put_user_cap(_ctx(app2, path_params={"email": ALICE},
                                   body={"type": "block", "projects": [SPOKE_A], "services": ["antigravity"]}))
        gcp2.log_entries.append(_cost_entry(ALICE, 200.0, project=SPOKE_B, surface="gemini_platform"))
        _enforce(app2)
        d2 = _denied_map(gcp2)
        self.assertIn(alice_uri, d2.get(enforcers.project_attachment(SPOKE_B), {}))

    def test_cmp_p0_02_narrow_block_unions_instead_of_overwriting_broader_block_or_suspension(self):
        alice_uri = identity.deny_principal(ALICE)
        # Group block rule [agy, gp] + group manual block [agy] MUST union to [agy, gp]
        app1, gcp1 = _make_app(group_resolution="strictest", cost_cap=500.0)
        groups_svc.create_group(_ctx(app1, body={"id": "ga", "name": "A", "members": [ALICE], "priority": 10}))
        groups_svc.create_group(_ctx(app1, body={"id": "gb", "name": "B", "members": [ALICE], "priority": 20}))
        groups_svc.put_group_cap(_ctx(app1, path_params={"group_id": "ga"},
                                      body={"type": "block", "services": ["antigravity", "gemini_platform"]}))
        groups_svc.block_group(_ctx(app1, path_params={"group_id": "gb"}, body={"services": ["antigravity"]}))
        _enforce(app1)
        svcs1 = set().union(*(m.get(alice_uri, set()) for m in _denied_map(gcp1).values()))
        self.assertEqual(svcs1, {"antigravity", "gemini_platform"})

        # Auto-suspension [agy, gp] + narrow manual block [agy] MUST keep [agy, gp]
        app2, gcp2 = _make_app(group_resolution="priority", cost_cap=50.0)
        gcp2.log_entries.append(_cost_entry(ALICE, 80.0, project=HUB, surface="antigravity"))
        _enforce(app2)
        caps_svc.block_user(_ctx(app2, path_params={"email": ALICE}, body={"services": ["antigravity"]}))
        svcs2 = set().union(*(m.get(alice_uri, set()) for m in _denied_map(gcp2).values()))
        self.assertEqual(svcs2, {"antigravity", "gemini_platform"})

    def test_cmp_p0_03_project_unblock_preserves_global_group_block_direct_and_job(self):
        alice_uri = identity.deny_principal(ALICE)
        spoke_a_ap = enforcers.project_attachment(SPOKE_A)

        for job in ("", "projects/hub-ai-proj/locations/us-central1/jobs/caps-enforcer"):
            with self.subTest(enforcer_job=bool(job)):
                app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0, enforcement_job=job)
                if job:
                    gcp.rest_handlers.append((lambda m, u, p, b: ":run" in u,
                                              {"name": "op", "metadata": {"name": "exec-1"}}))
                groups_svc.create_group(_ctx(app, body={"id": "glim", "name": "L", "members": [ALICE], "priority": 10}))
                groups_svc.create_group(_ctx(app, body={"id": "gblk", "name": "B", "members": [ALICE], "priority": 20}))
                groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "glim"},
                                              body={"type": "limit", "cost_cap": 20.0, "on_limit": "block"}))
                gcp.log_entries.append(_cost_entry(ALICE, 40.0, project=SPOKE_A, surface="antigravity"))
                _enforce(app)
                groups_svc.block_group(_ctx(app, path_params={"group_id": "gblk"},
                                            body={"services": ["antigravity", "gemini_platform"]}))
                if job:
                    _enforce(app)
                caps_svc.unblock_user(_ctx(app, path_params={"email": ALICE}, body={"projects": [SPOKE_A]}))
                if job:
                    _enforce(app)
                self.assertIn(alice_uri, _denied_map(gcp).get(spoke_a_ap, {}))

    def test_cmp_p0_04_degraded_telemetry_never_fabricates_phantom_suspension_from_blocks(self):
        alice_uri = identity.deny_principal(ALICE)
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0)
        # Empty telemetry (G3 warn / degraded)
        groups_svc.create_group(_ctx(app, body={"id": "ga", "name": "A", "members": [ALICE], "priority": 10}))
        groups_svc.create_group(_ctx(app, body={"id": "gb", "name": "B", "members": [ALICE], "priority": 20}))
        groups_svc.block_group(_ctx(app, path_params={"group_id": "ga"}, body={"services": ["antigravity"]}))
        groups_svc.block_group(_ctx(app, path_params={"group_id": "gb"},
                                    body={"services": ["antigravity", "gemini_platform"]}))
        _enforce(app)
        doc, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
        self.assertNotIn(ALICE, doc.get("suspensions") or {})
        groups_svc.unblock_group(_ctx(app, path_params={"group_id": "ga"}, body={}))
        self.assertIn(alice_uri, _denied_map(gcp).get(enforcers.project_attachment(HUB), {}))
        groups_svc.unblock_group(_ctx(app, path_params={"group_id": "gb"}, body={}))
        self.assertEqual(_denied_map(gcp), {})

    def test_cmp_p1_01_strictest_narrow_notify_group_preserves_global_default_auto_block(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=80.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app, body={"id": "gp-notify", "name": "GP", "members": [BOB]}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "gp-notify"}, body={
            "type": "limit", "cost_cap": 30.0, "on_limit": "notify", "metered_services": ["gemini_platform"],
        }))
        gcp.log_entries.append(_cost_entry(BOB, 120.0, project=HUB, surface="antigravity"))
        _enforce(app)
        bob_uri = identity.deny_principal(BOB)
        self.assertTrue(any(bob_uri in m for m in _denied_map(gcp).values()))

        # G2-P1-05: per_project narrow notify group MUST NOT relax the $80 global TOTAL auto-block into per_project!
        app2, gcp2 = _make_app(group_resolution="strictest", cost_cap=80.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app2, body={"id": "gp-pp-notify", "name": "GP PP", "members": [BOB]}))
        groups_svc.put_group_cap(_ctx(app2, path_params={"group_id": "gp-pp-notify"}, body={
            "type": "limit", "scope": "per_project", "cost_cap": 30.0,
            "on_limit": "notify", "metered_services": ["gemini_platform"],
        }))
        # $50 on SPOKE_A + $50 on SPOKE_B = $100 total on antigravity (> $80 global total cap, each < $80 per project)
        gcp2.log_entries.extend([
            _cost_entry(BOB, 50.0, project=SPOKE_A, surface="antigravity"),
            _cost_entry(BOB, 50.0, project=SPOKE_B, surface="antigravity"),
        ])
        _enforce(app2)
        self.assertTrue(any(bob_uri in m for m in _denied_map(gcp2).values()),
                        "per_project narrow notify group relaxed $80 total global auto-block!")

        # Conversely, spending $35 on gemini_platform in SPOKE_A alone triggers only notify (not blocked)
        app3, gcp3 = _make_app(group_resolution="strictest", cost_cap=80.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app3, body={"id": "gp-pp-notify", "name": "GP PP", "members": [BOB]}))
        groups_svc.put_group_cap(_ctx(app3, path_params={"group_id": "gp-pp-notify"}, body={
            "type": "limit", "scope": "per_project", "cost_cap": 30.0,
            "on_limit": "notify", "metered_services": ["gemini_platform"],
        }))
        gcp3.log_entries.append(_cost_entry(BOB, 35.0, project=SPOKE_A, surface="gemini_platform"))
        _enforce(app3)
        self.assertFalse(any(bob_uri in m for m in _denied_map(gcp3).values()))

    def test_cmp_p1_02_caps_write_only_cannot_lift_active_group_block_rule(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=500.0)
        groups_svc.create_group(_ctx(app, body={"id": "gblk", "name": "Blk", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "gblk"},
                                      body={"type": "block", "services": ["antigravity", "gemini_platform"]}))
        _enforce(app)
        with self.assertRaises(ApiError) as cm:
            caps_svc.put_user_cap(_ctx(app, path_params={"email": ALICE},
                                       body={"type": "limit", "cost_cap": 999999.0}, scopes=["caps:write"]))
        self.assertEqual(cm.exception.status, 403)
        self.assertEqual(cm.exception.code, "insufficient_scope")
        self.assertTrue(any(identity.deny_principal(ALICE) in m for m in _denied_map(gcp).values()))

    def test_cmp_p1_03_cap_requests_all_five_compound_guards(self):
        # 16A: cannot lower Pareto blocking stratum ($50) via $40 approval above $30 notify stratum
        app1, _ = _make_app(group_resolution="strictest", cost_cap=80.0)
        groups_svc.create_group(_ctx(app1, body={"id": "gb", "name": "B", "members": [ALICE], "priority": 10}))
        groups_svc.create_group(_ctx(app1, body={"id": "gc", "name": "C", "members": [ALICE], "priority": 20}))
        groups_svc.put_group_cap(_ctx(app1, path_params={"group_id": "gb"}, body={
            "type": "limit", "cost_cap": 30.0, "on_limit": "notify", "metered_services": ["gemini_platform"],
        }))
        groups_svc.put_group_cap(_ctx(app1, path_params={"group_id": "gc"}, body={
            "type": "limit", "cost_cap": 50.0, "on_limit": "block", "metered_services": ["antigravity", "gemini_platform"],
        }))
        r1 = cap_requests.create_request(_ctx(app1, body={
            "email": ALICE, "requested": {"cost_cap": 40.0}, "reason": "need 40",
        }))
        with self.assertRaises(ApiError) as cm1:
            cap_requests.approve_request(_ctx(app1, path_params={"request_id": r1["id"]}, body={}))
        self.assertEqual(cm1.exception.status, 400)

        # 16B: promoting from group rule preserves metered_services & scope
        app2, _ = _make_app(group_resolution="priority", cost_cap=80.0)
        groups_svc.create_group(_ctx(app2, body={"id": "ggp", "name": "GP", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app2, path_params={"group_id": "ggp"}, body={
            "type": "limit", "cost_cap": 30.0, "on_limit": "notify",
            "metered_services": ["gemini_platform"], "scope": "per_project",
        }))
        r2 = cap_requests.create_request(_ctx(app2, body={
            "email": ALICE, "requested": {"cost_cap": 60.0}, "reason": "raise gp",
        }))
        res2 = cap_requests.approve_request(_ctx(app2, path_params={"request_id": r2["id"]}, body={}))
        self.assertEqual(res2["rule"]["metered_services"], ["gemini_platform"])
        self.assertEqual(res2["rule"]["scope"], "per_project")

        # 16C: reject 409 on active group type="block" rule
        app3, _ = _make_app(group_resolution="strictest", cost_cap=80.0)
        groups_svc.create_group(_ctx(app3, body={"id": "gblk", "name": "Blk", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app3, path_params={"group_id": "gblk"},
                                      body={"type": "block", "services": ["antigravity"]}))
        r3 = cap_requests.create_request(_ctx(app3, body={
            "email": ALICE, "requested": {"cost_cap": 120.0}, "reason": "bypass",
        }))
        with self.assertRaises(ApiError) as cm3:
            cap_requests.approve_request(_ctx(app3, path_params={"request_id": r3["id"]}, body={}))
        self.assertEqual((cm3.exception.status, cm3.exception.code), (409, "user_block_rule_active"))

        # 16D: reject 409 on active manual block
        app4, _ = _make_app(cost_cap=80.0)
        caps_svc.block_user(_ctx(app4, path_params={"email": ALICE}, body={"services": ["antigravity"]}))
        r4 = cap_requests.create_request(_ctx(app4, body={
            "email": ALICE, "requested": {"cost_cap": 120.0}, "reason": "manual active",
        }))
        with self.assertRaises(ApiError) as cm4:
            cap_requests.approve_request(_ctx(app4, path_params={"request_id": r4["id"]}, body={}))
        self.assertEqual((cm4.exception.status, cm4.exception.code), (409, "user_block_rule_active"))

        # 16E: reject 400 on active group type="allow"
        app5, _ = _make_app(group_resolution="priority", cost_cap=80.0)
        groups_svc.create_group(_ctx(app5, body={"id": "gvip", "name": "VIP", "members": [ALICE]}))
        groups_svc.put_group_cap(_ctx(app5, path_params={"group_id": "gvip"}, body={"type": "allow"}))
        r5 = cap_requests.create_request(_ctx(app5, body={
            "email": ALICE, "requested": {"cost_cap": 100.0}, "reason": "downgrade",
        }))
        with self.assertRaises(ApiError) as cm5:
            cap_requests.approve_request(_ctx(app5, path_params={"request_id": r5["id"]}, body={}))
        self.assertEqual(cm5.exception.status, 400)

    def test_cmp_p1_04_model_violation_overwrites_expired_manual_and_uses_structured_overlay(self):
        app, gcp = _make_app(cost_cap=500.0)
        app.config["models"]["violation_action"] = "block_service"
        past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def seed(doc):
            doc["blocks"] = {
                ALICE: {"email": ALICE, "services": ["antigravity"], "projects": [SPOKE_A],
                        "until": past, "reason": "expired", "source": "manual", "updated_at": past},
                BOB: {"email": BOB, "services": ["antigravity"], "projects": [SPOKE_A],
                      "until": None, "reason": "manual", "source": "manual", "updated_at": past},
            }
            return doc

        app.store.mutate(caps_svc.USER_CAPS_DOC, seed)
        user_model_rules.put_default_rule(_ctx(app, body={
            "mode": "deny_list", "models": [MODEL_CLAUDE],
            "on_violation": "block_service", "block_minutes": 60,
        }))
        gcp.log_entries.extend([
            _cost_entry(ALICE, 1.0, project=SPOKE_B, surface="gemini_platform", model=MODEL_CLAUDE),
            _cost_entry(BOB, 1.0, project=SPOKE_B, surface="gemini_platform", model=MODEL_CLAUDE),
        ])
        user_model_rules.evaluate_all(_ctx(app), dry_run=False, trigger="test")
        d = _denied_map(gcp)
        alice_uri, bob_uri = identity.deny_principal(ALICE), identity.deny_principal(BOB)
        # Alice's expired manual block was overwritten -> denied on SPOKE_B / gemini_platform
        self.assertEqual(d.get(enforcers.project_attachment(SPOKE_B), {}).get(alice_uri), {"gemini_platform"})
        # Bob's disjoint manual block (SPOKE_A/agy) + model overlay (SPOKE_B/gp) has ZERO Cartesian escalation
        self.assertEqual(d.get(enforcers.project_attachment(SPOKE_A), {}).get(bob_uri), {"antigravity"})
        self.assertEqual(d.get(enforcers.project_attachment(SPOKE_B), {}).get(bob_uri), {"gemini_platform"})
        # After overlay expires (+2h), Bob reverts to manual SPOKE_A/agy only
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=2)
        doc_now, _ = app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
        eff_bob_future = caps_svc.effective_block_record(doc_now["blocks"][BOB], future)
        self.assertEqual(eff_bob_future["holds"], {SPOKE_A: ["antigravity"]})
        # Deleting default model rule strips Bob's overlay while preserving his manual block
        user_model_rules.delete_default_rule(_ctx(app))
        d_after = _denied_map(gcp)
        self.assertEqual(d_after.get(enforcers.project_attachment(SPOKE_A), {}).get(bob_uri), {"antigravity"})
        self.assertNotIn(bob_uri, d_after.get(enforcers.project_attachment(SPOKE_B), {}))

    def test_cmp_p1_05_strictest_pareto_remaining_limit_actions_and_forecast(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=80.0, enforcement_mode="auto")
        groups_svc.create_group(_ctx(app, body={"id": "gb", "name": "B", "members": [ALICE], "priority": 10}))
        groups_svc.create_group(_ctx(app, body={"id": "gc", "name": "C", "members": [ALICE], "priority": 20}))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "gb"}, body={
            "type": "limit", "cost_cap": 30.0, "on_limit": "notify", "metered_services": ["gemini_platform"],
        }))
        groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "gc"}, body={
            "type": "limit", "cost_cap": 50.0, "on_limit": "block", "metered_services": ["antigravity", "gemini_platform"],
        }))
        gcp.log_entries.extend([
            _cost_entry(ALICE, 40.0, project=HUB, surface="antigravity"),
            _cost_entry(ALICE, 5.0, project=HUB, surface="gemini_platform"),
        ])
        snap = caps_svc.get_user_cap_snapshot(_ctx(app), ALICE, fresh=True)
        self.assertEqual(snap["remaining"]["cost"], 5.0)
        self.assertEqual(snap["limit_actions"]["cost_cap"]["on_limit"], "block")
        self.assertEqual(len(snap["limit_actions"]["cost_cap"]["strata"]), 2)
        qs = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE}, params={"fresh": "true"}))
        # Projected exhaustion must NOT be immediate (45 < 50, NOT 45 >= 30)!
        fc = qs["personal_cap"]["forecast"]
        if fc["projected_pct_at_reset"] is not None:
            self.assertLess(fc["projected_pct_at_reset"], 150.0)

    def test_cmp_p2_01_and_p2_02_project_cap_visibility_and_immediate_protected_sa_exempt(self):
        app, gcp = _make_app(group_resolution="strictest", cost_cap=80.0, enforcement_mode="auto")
        caps_svc.put_user_cap(_ctx(app, path_params={"email": ALICE}, body={"type": "allow"}))
        gcp.log_entries.extend([
            _cost_entry(ALICE, 150.0, project=SPOKE_A, surface="antigravity"),
            _cost_entry(CONSOLE_SA, 150.0, project=SPOKE_A, surface="gemini_platform"),
        ])
        spend_caps.put_project_cap(_ctx(app, path_params={"project_id": SPOKE_A}, body={
            "amount": 100.0, "currency": "USD", "action": "hard_cap", "service_accounts": "block",
            "services": ["antigravity", "gemini_platform"], "apply": True,
            "confirm_service_account_impact": True,
        }))
        # CMP-P2-01: Alice has type="allow", yet SPOKE_A hard cap blocks her -> surfaced in quota-status and caps/users
        qs = user_quota.quota_status_handler(_ctx(app, path_params={"email": ALICE},
                                                  params={"project": SPOKE_A, "fresh": "true"}))
        self.assertTrue(qs["project_cap_enforced"])
        self.assertEqual(qs["status"], "blocked")
        self.assertEqual(qs["block"]["source"], "project_cap:" + SPOKE_A)
        ucap = caps_svc.get_user_cap_snapshot(_ctx(app), ALICE, fresh=True)
        self.assertTrue(ucap["project_cap_enforced"])
        self.assertEqual(ucap["status"], "blocked")
        self.assertEqual(ucap["block_source"], "project_cap:" + SPOKE_A)

        # CMP-P2-02: Registering CONSOLE_SA as protected IMMEDIATELY adds it to enforced gcp-ai-caps-project-cap!
        pol_before = _proj_cap_pol(gcp, SPOKE_A)
        self.assertNotIn(identity.principal_uri(CONSOLE_SA),
                         set(pol_before["rules"][0]["denyRule"].get("exceptionPrincipals") or []))
        protection.put_protected(_ctx(app, path_params={"email": CONSOLE_SA}, body={"note": "console"}))
        pol_after = _proj_cap_pol(gcp, SPOKE_A)
        self.assertIn(identity.principal_uri(CONSOLE_SA),
                      set(pol_after["rules"][0]["denyRule"].get("exceptionPrincipals") or []))

    def test_cmp_p2_05_group_allow_never_exempts_shared_pool_in_priority_or_strictest(self):
        alice_uri = identity.deny_principal(ALICE)
        for mode in ("priority", "strictest"):
            with self.subTest(group_resolution=mode):
                app, gcp = _make_app(group_resolution=mode, cost_cap=500.0, enforcement_mode="auto")
                groups_svc.create_group(_ctx(app, body={"id": "gvip", "name": "VIP", "members": [ALICE], "priority": 10}))
                groups_svc.create_group(_ctx(app, body={"id": "gpool", "name": "Pool", "members": [ALICE], "priority": 20}))
                groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "gvip"}, body={"type": "allow"}))
                groups_svc.put_group_cap(_ctx(app, path_params={"group_id": "gpool"}, body={
                    "type": "limit", "pool": "shared", "cost_cap": 30.0, "on_limit": "block",
                }))
                gcp.log_entries.append(_cost_entry(ALICE, 50.0, project=HUB, surface="antigravity"))
                _enforce(app)
                self.assertTrue(any(alice_uri in m for m in _denied_map(gcp).values()))

                # G2-P0-01: Unrelated direct change (blocking Bob) MUST NOT wipe Alice's shared-pool suspension!
                caps_svc.block_user(_ctx(app, path_params={"email": BOB}, body={"reason": "unrelated"}))
                self.assertTrue(any(alice_uri in m for m in _denied_map(gcp).values()),
                                "Unrelated direct change wiped Alice's holds-based shared-pool suspension!")

                # Legacy non-holds suspension path MUST ALSO survive unrelated direct change under group allow
                def _strip_holds(doc):
                    s = dict((doc.get("suspensions") or {}).get(ALICE) or {})
                    s.pop("holds", None)
                    s["projects"] = None
                    s["services"] = ["antigravity", "gemini_platform"]
                    doc.setdefault("suspensions", {})[ALICE] = s
                    return doc
                app.store.mutate(caps_svc.USER_CAPS_DOC, _strip_holds)
                caps_svc.unblock_user(_ctx(app, path_params={"email": BOB}, body={"reason": "unrelated-lift"}))
                self.assertTrue(any(alice_uri in m for m in _denied_map(gcp).values()),
                                "Unrelated direct change wiped Alice's legacy shared-pool suspension!")

                # User-level allow STILL lifts Alice's shared-pool suspension immediately
                caps_svc.put_user_cap(_ctx(app, path_params={"email": ALICE}, body={"type": "allow"}))
                self.assertFalse(any(alice_uri in m for m in _denied_map(gcp).values()),
                                 "User-level allow failed to lift Alice's shared-pool suspension!")


if __name__ == "__main__":
    unittest.main()
