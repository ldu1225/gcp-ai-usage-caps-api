"""Enterprise B security & auth regression tests (v1.10.2).

Covers:
1. Cloud Run Invoker IAM (SIGNATURE_REMOVED_BY_GOOGLE) fail-closed handling
2. OIDC least privilege & configurability (OIDC_DEFAULT_SCOPES, OIDC_SA_SCOPES,
   oidc_internal_service_accounts direct allowlist, removal of unsafe not-K_SERVICE fallback)
3. vertex-logging/enable restricted to scope="admin"
4. API key revocation immediacy under auth-fail lockout & 500 active key rotation ceiling/pruning
5. ALB rate limiter (TRUSTED_PROXY_HOPS + get_all), rightmost X-Forwarded-Proto HSTS,
   OIDC lockout CPU protection, and _CachingCertRequest unknown-kid force refresh
6. Log injection sanitization (httpkit access logs & gcp.log_safe) & hardened JSON send_error()
7. Webhook URL strictness (empty userinfo, backslash, whitespace) & name control-char rejection
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import socket
import sys
import time
import types
import unittest
from unittest import mock

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import FakeOidcVerifier, LiveTestServer, build_test_app, make_test_config
from usage_caps_api import auth, config, gcp as gcp_mod, httpkit, store
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import usage_events

ADMIN = "gcpai_boot_secret_1234567890"


def _b64url(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _make_jwt(claims: dict, *, header: dict | None = None, sig: str = "fakesig") -> str:
    hdr = {"alg": "RS256", "kid": "kid-1", "typ": "JWT"} if header is None else header
    return "%s.%s.%s" % (_b64url(hdr), _b64url(claims), sig)


def _valid_claims(email: str, aud: str = "https://caps-api.example.com", **overrides) -> dict:
    now = int(time.time())
    c = {
        "iss": "https://accounts.google.com",
        "aud": aud,
        "email": email,
        "email_verified": True,
        "iat": now - 5,
        "exp": now + 300,
    }
    c.update(overrides)
    return c


class _MultiHeaders:
    """Minimal HTTPMessage-like headers supporting get() and get_all()."""

    def __init__(self, pairs: list[tuple[str, str]]):
        self._pairs = list(pairs)

    def get(self, name: str, default=None):
        low = name.lower()
        for k, v in self._pairs:
            if k.lower() == low:
                return v
        return default

    def get_all(self, name: str, failobj=None):
        low = name.lower()
        vals = [v for k, v in self._pairs if k.lower() == low]
        return vals if vals else failobj


# ---------------------------------------------------------------------------
# 1. Cloud Run Invoker IAM (SIGNATURE_REMOVED_BY_GOOGLE) fail-closed tests
# ---------------------------------------------------------------------------

class CloudRunInvokerIamStrippedTokenTests(unittest.TestCase):
    SA = "pubsub-push@test-ai-project.iam.gserviceaccount.com"
    ROOT_URL = "https://caps-123.asia-northeast3.run.app"

    def _make_auth(self, *, environ: dict, auth_cfg: dict | None = None, verifier=None):
        cfg = make_test_config(auth=dict({
            "public_base_url": self.ROOT_URL,
            "oidc_internal_service_accounts": [self.SA],
            "oidc_allowed_service_accounts": [],
        }, **(auth_cfg or {})))
        st = store.DocStore(store.MemoryBackend())
        return auth.Authenticator(st, cfg, verifier=verifier or FakeOidcVerifier({}), environ=environ)

    def test_stripped_token_rejected_when_invoker_iam_false_or_off_cloud_run(self):
        tok = _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL), sig=auth.CLOUD_RUN_STRIPPED_SIG)
        # Even if a verifier somehow held this token, fail-closed MUST reject before verifier.verify()!
        permissive_verifier = FakeOidcVerifier({tok: self.SA})

        for env, auth_extra, label in (
            ({"K_SERVICE": "caps"}, {"cloud_run_invoker_iam": False}, "K_SERVICE set, flag false"),
            ({"K_SERVICE": "caps", "CLOUD_RUN_INVOKER_IAM": "false"}, {"cloud_run_invoker_iam": True}, "env false overrides cfg"),
            ({"CLOUD_RUN_INVOKER_IAM": "true"}, {"cloud_run_invoker_iam": True}, "K_SERVICE unset off Cloud Run"),
            ({}, {}, "both unset"),
        ):
            with self.subTest(label=label):
                a = self._make_auth(environ=env, auth_cfg=auth_extra, verifier=permissive_verifier)
                with self.assertRaises(ApiError) as cm:
                    a.authenticate({"Authorization": "Bearer " + tok}, "127.0.0.1", "/v1/internal/usage-event")
                self.assertEqual(cm.exception.code, "unauthenticated")
        self.assertEqual(permissive_verifier.calls, [])

    def test_stripped_token_accepted_when_k_service_and_invoker_iam_true(self):
        for iss in ("https://accounts.google.com", "accounts.google.com"):
            with self.subTest(iss=iss):
                tok = _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, iss=iss), sig=auth.CLOUD_RUN_STRIPPED_SIG)
                cfg = config.load_config(environ={
                    "PROJECT_ID": "test-ai-project",
                    "PUBLIC_BASE_URL": self.ROOT_URL + ",https://caps-alt.a.run.app",
                    "OIDC_INTERNAL_SERVICE_ACCOUNTS": self.SA,
                    "CLOUD_RUN_INVOKER_IAM": "true",
                })
                self.assertTrue(cfg["auth"]["cloud_run_invoker_iam"])
                a = auth.Authenticator(store.DocStore(store.MemoryBackend()), cfg,
                                       verifier=FakeOidcVerifier({}),
                                       environ={"K_SERVICE": "caps", "CLOUD_RUN_INVOKER_IAM": "true"})
                caller = a.authenticate({"Authorization": "Bearer " + tok}, "127.0.0.1", "/v1/internal/usage-event")
                self.assertEqual(caller.id, self.SA)
                self.assertEqual(caller.auth_type, "oidc")
                self.assertEqual(caller.scopes, frozenset({auth.INTERNAL_SCOPE}))

    def test_stripped_token_rejects_bad_claims_and_unallowlisted_sa(self):
        now = int(time.time())
        a = self._make_auth(environ={"K_SERVICE": "caps", "CLOUD_RUN_INVOKER_IAM": "true"})

        bad_tokens = [
            ("alg_none", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL), header={"alg": "none"}, sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("alg_hs256", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL), header={"alg": "HS256"}, sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("bad_typ", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL), header={"alg": "RS256", "typ": "at+jwt"}, sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("bad_iss", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, iss="https://evil.example.com"), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("path_aud", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL + "/v1/internal/usage-event"), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("slash_aud", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL + "/"), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("wrong_aud", _make_jwt(_valid_claims(self.SA, aud="https://other.run.app"), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("list_aud", _make_jwt(_valid_claims(self.SA, aud=[self.ROOT_URL]), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("expired", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, exp=now - 30), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("bool_exp", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, exp=True), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("future_iat", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, iat=now + 60, exp=now + 300), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("ancient_iat", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, iat=100, exp=now + 300), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("iat_gt_exp", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, iat=now + 10, exp=now + 5), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("missing_iat", _make_jwt({k: v for k, v in _valid_claims(self.SA, aud=self.ROOT_URL).items() if k != "iat"}, sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("future_nbf", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, nbf=now + 60), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("unverified_false", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, email_verified=False), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("unverified_int1", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, email_verified=1), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("unverified_str", _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL, email_verified="true"), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("bad_email", _make_jwt(_valid_claims("no-at-sign", aud=self.ROOT_URL), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
            ("ctrl_email", _make_jwt(_valid_claims("a\nb@example.com", aud=self.ROOT_URL), sig=auth.CLOUD_RUN_STRIPPED_SIG)),
        ]
        for label, tok in bad_tokens:
            with self.subTest(label=label):
                with self.assertRaises(ApiError) as cm:
                    a.authenticate({"Authorization": "Bearer " + tok}, "127.0.0.1", "/v1/internal/usage-event")
                self.assertEqual(cm.exception.code, "unauthenticated", label)

        # Valid claims but unallowlisted SA -> 403 forbidden
        rogue_tok = _make_jwt(_valid_claims("rogue@other.iam.gserviceaccount.com", aud=self.ROOT_URL),
                              sig=auth.CLOUD_RUN_STRIPPED_SIG)
        with self.assertRaises(ApiError) as cm:
            a.authenticate({"Authorization": "Bearer " + rogue_tok}, "127.0.0.1", "/v1/internal/usage-event")
        self.assertEqual(cm.exception.code, "forbidden")

    def test_normal_signed_jwt_still_verified_when_invoker_iam_enabled(self):
        tok = _make_jwt(_valid_claims(self.SA, aud=self.ROOT_URL), sig="real_rsa_signature_bytes")
        verifier = FakeOidcVerifier({tok: self.SA})
        a = self._make_auth(environ={"K_SERVICE": "caps", "CLOUD_RUN_INVOKER_IAM": "true"}, verifier=verifier)
        caller = a.authenticate({"Authorization": "Bearer " + tok}, "127.0.0.1", "/v1/internal/usage-event")
        self.assertEqual(caller.id, self.SA)
        self.assertEqual(len(verifier.calls), 1)


# ---------------------------------------------------------------------------
# 2. OIDC Least Privilege & Configurability Tests
# ---------------------------------------------------------------------------

class OidcLeastPrivilegeTests(unittest.TestCase):
    def test_valid_auth_scopes_match_all_scopes(self):
        self.assertEqual(config.VALID_AUTH_SCOPES, auth.ALL_SCOPES)

    def test_internal_sa_only_gets_internal_pubsub_and_zero_write_scopes(self):
        push_sa = "pubsub-push@hub.iam.gserviceaccount.com"
        cfg = config.load_config(environ={
            "PROJECT_ID": "hub-proj",
            "PUBLIC_BASE_URL": "https://caps.example.com",
            "OIDC_INTERNAL_SERVICE_ACCOUNTS": push_sa,
        })
        app, _ = build_test_app(
            cfg=cfg,
            gcp=GovernanceFakeGcp(),
            verifier=FakeOidcVerifier({"h.p.s": push_sa}),
        )
        caller = app.authenticator._verify_oidc("h.p.s", "/v1/internal/usage-event")
        self.assertEqual(caller.scopes, frozenset({auth.INTERNAL_SCOPE}))
        self.assertFalse(caller.has_scope("caps:write"))
        self.assertFalse(caller.has_scope("caps:read"))
        self.assertFalse(caller.has_scope("usage:read"))

        with LiveTestServer(app) as srv:
            # Cannot read policy or write caps
            st, body, _ = srv.request("PUT", "/v1/caps/policy", token="h.p.s",
                                      body={"enforcement_backend": "notify_only"})
            self.assertEqual(st, 403, body)
            self.assertEqual(body["error"]["code"], "insufficient_scope")
            st, _, _ = srv.request("GET", "/v1/caps/policy", token="h.p.s")
            self.assertEqual(st, 403)
            # CAN call internal usage-event
            usage_events.reset()
            st, _, _ = srv.request("POST", "/v1/internal/usage-event", token="h.p.s", body={"message": {}})
            self.assertNotIn(st, (401, 403))

    def test_oidc_default_scopes_and_oidc_sa_scopes_env_vars(self):
        finops_sa = "finops@hub.iam.gserviceaccount.com"
        reader_sa = "reader@hub.iam.gserviceaccount.com"
        portal_sa = "portal@hub.iam.gserviceaccount.com"
        push_sa = "push@hub.iam.gserviceaccount.com"
        cfg = config.load_config(environ={
            "PROJECT_ID": "hub-proj",
            "PUBLIC_BASE_URL": "https://caps.example.com",
            "OIDC_ALLOWED_SERVICE_ACCOUNTS": f"{portal_sa},{finops_sa}",
            "OIDC_DEFAULT_SCOPES": "usage:read,internal:pubsub,bogus_scope",
            "OIDC_SA_SCOPES": f"{finops_sa}=usage:read+caps:read,{reader_sa}=caps:read,{push_sa}=usage:read",
            "OIDC_INTERNAL_SERVICE_ACCOUNTS": push_sa,
        })
        self.assertEqual(cfg["auth"]["oidc_default_scopes"], ["usage:read"])
        self.assertEqual(cfg["auth"]["oidc_sa_scopes"], {
            finops_sa: ["usage:read", "caps:read"],
            reader_sa: ["caps:read"],
            push_sa: ["usage:read"],
        })

        a = auth.Authenticator(
            store.DocStore(store.MemoryBackend()), cfg,
            verifier=FakeOidcVerifier({
                "t.portal.s": portal_sa,
                "t.finops.s": finops_sa,
                "t.reader.s": reader_sa,
                "t.push.s": push_sa,
            }),
            environ={},
        )
        # portal_sa gets OIDC_DEFAULT_SCOPES (usage:read only, no caps:write, no internal:pubsub!)
        c_portal = a._verify_oidc("t.portal.s", "/v1/usage/users")
        self.assertEqual(c_portal.scopes, frozenset({"usage:read"}))
        # finops_sa gets OIDC_SA_SCOPES override
        c_finops = a._verify_oidc("t.finops.s", "/v1/caps/policy")
        self.assertEqual(c_finops.scopes, frozenset({"usage:read", "caps:read"}))
        # reader_sa is authorized directly via OIDC_SA_SCOPES without being in OIDC_ALLOWED_SERVICE_ACCOUNTS
        c_reader = a._verify_oidc("t.reader.s", "/v1/caps/policy")
        self.assertEqual(c_reader.scopes, frozenset({"caps:read"}))
        # push_sa is in both OIDC_SA_SCOPES and OIDC_INTERNAL_SERVICE_ACCOUNTS -> union
        c_push = a._verify_oidc("t.push.s", "/v1/internal/usage-event")
        self.assertEqual(c_push.scopes, frozenset({"usage:read", auth.INTERNAL_SCOPE}))

    def test_oidc_default_scopes_empty_strips_all_defaults(self):
        portal_sa = "portal@hub.iam.gserviceaccount.com"
        for val in ("", "none", "NONE"):
            with self.subTest(val=val):
                cfg = config.load_config(environ={
                    "PROJECT_ID": "hub-proj",
                    "PUBLIC_BASE_URL": "https://caps.example.com",
                    "OIDC_ALLOWED_SERVICE_ACCOUNTS": portal_sa,
                    "OIDC_DEFAULT_SCOPES": val,
                })
                self.assertEqual(cfg["auth"]["oidc_default_scopes"], [])
                a = auth.Authenticator(store.DocStore(store.MemoryBackend()), cfg,
                                       verifier=FakeOidcVerifier({"t.p.s": portal_sa}), environ={})
                caller = a._verify_oidc("t.p.s", "/v1/caps/policy")
                self.assertEqual(caller.scopes, frozenset())

    def test_unsafe_not_k_service_internal_pubsub_fallback_removed(self):
        external_sa = "external@other.iam.gserviceaccount.com"
        cfg = config.load_config(environ={
            "PROJECT_ID": "hub-proj",
            "PUBLIC_BASE_URL": "https://caps.example.com",
            "OIDC_ALLOWED_SERVICE_ACCOUNTS": external_sa,
        })
        # Off Cloud Run (K_SERVICE unset), RUNTIME_SERVICE_ACCOUNT unset, oidc_internal_service_accounts empty:
        a = auth.Authenticator(store.DocStore(store.MemoryBackend()), cfg,
                               verifier=FakeOidcVerifier({"t.ext.s": external_sa}), environ={})
        with mock.patch.object(auth, "runtime_service_account", return_value=None):
            caller = a._verify_oidc("t.ext.s", "/v1/internal/usage-event")
        self.assertFalse(caller.has_scope(auth.INTERNAL_SCOPE))


# ---------------------------------------------------------------------------
# 3. vertex-logging/enable admin-only scope tests
# ---------------------------------------------------------------------------

class VertexLoggingAdminOnlyScopeTests(unittest.TestCase):
    def test_vertex_logging_enable_requires_admin_not_caps_write(self):
        app, _ = build_test_app(cfg=make_test_config(), gcp=GovernanceFakeGcp())
        caps_writer = auth.create_api_key(
            app.store, name="caps-writer",
            scopes=["usage:read", "caps:read", "caps:write", "users:write", "models:write", "quotas:write"],
        )["key"]
        admin_key = auth.create_api_key(app.store, name="admin", scopes=["admin"])["key"]

        with LiveTestServer(app) as srv:
            # Non-admin (even with caps:write + all other non-admin scopes) -> 403 insufficient_scope
            for path, body in (
                ("/v1/projects/test-ai-project/vertex-logging/enable", {"dryRun": True}),
                ("/v1/vertex-logging/enable", {"projects": ["*"], "dryRun": True}),
            ):
                st, err, _ = srv.request("POST", path, token=caps_writer, body=body)
                self.assertEqual(st, 403, (path, err))
                self.assertEqual(err["error"]["code"], "insufficient_scope")

                # Admin succeeds
                st2, ok, _ = srv.request("POST", path, token=admin_key, body=body)
                self.assertEqual(st2, 200, (path, ok))

            # Read-only GET still works with usage:read
            st3, _, _ = srv.request("GET", "/v1/projects/test-ai-project/vertex-logging", token=caps_writer)
            self.assertEqual(st3, 200)


# ---------------------------------------------------------------------------
# 4. API key revocation immediacy under lockout & 500-key rotation ceiling
# ---------------------------------------------------------------------------

class ApiKeyRevocationAndRotationTests(unittest.TestCase):
    def test_revoked_key_rejected_within_generation_ttl_even_under_lockout(self):
        class SharedBackend:
            backend = "gcs"
            durable = True
            location = "gs://test-bucket/state"

            def __init__(self):
                self.docs = {}
                self.gens = {}
                self.gen_calls = 0
                self.load_calls = 0

            def generation(self, name):
                self.gen_calls += 1
                return self.gens.get(name, 0)

            def load(self, name):
                self.load_calls += 1
                return json.loads(json.dumps(self.docs.get(name, {}))), self.gens.get(name, 0)

            def save(self, name, doc, expected_gen):
                cur = self.gens.get(name, 0)
                if cur != expected_gen:
                    raise store.StoreConflict("conflict")
                self.docs[name] = json.loads(json.dumps(doc))
                self.gens[name] = cur + 1
                return self.gens[name]

        backend = SharedBackend()
        store_a = store.DocStore(backend, read_ttl=60.0)
        store_b = store.DocStore(backend, read_ttl=60.0)
        auth_b = auth.Authenticator(store_b, {"auth": {}}, environ={})

        created = auth.create_api_key(store_a, name="rot-key", scopes=["usage:read"])
        raw_key = created["key"]
        key_id = created["id"]

        # Instance B caches active key (read_ttl=60s)
        caller = auth_b._verify_api_key(raw_key, cheap=False)
        self.assertEqual(caller.id, "key:" + key_id)

        # Instance A revokes the key; expire B's 2s generation memo (still well inside 60s read_ttl)
        auth.revoke_api_key(store_a, key_id, revoked_by="admin")
        store_b._gens.clear()

        # Unknown key_id under cheap=True lockout MUST NOT call backend.generation or backend.load!
        gen_before = backend.gen_calls
        load_before = backend.load_calls
        with self.assertRaises(ApiError):
            auth_b._verify_api_key("gcpai_deadbeefcafe_wrong_secret_value_123456", cheap=True)
        self.assertEqual(backend.gen_calls, gen_before)
        self.assertEqual(backend.load_calls, load_before)

        # Known key_id with WRONG secret under cheap=True lockout ALSO skips backend.generation!
        with self.assertRaises(ApiError):
            auth_b._verify_api_key(f"gcpai_{key_id}_wrong_secret_value_123456", cheap=True)
        self.assertEqual(backend.gen_calls, gen_before)

        # Known key_id with REAL (now-revoked) secret under cheap=True lockout MUST probe generation and reject!
        with self.assertRaises(ApiError) as cm:
            auth_b._verify_api_key(raw_key, cheap=True)
        self.assertEqual(cm.exception.code, "unauthenticated")
        self.assertIn("revoked", cm.exception.message.lower())
        self.assertGreater(backend.gen_calls, gen_before)

    def test_500_active_key_ceiling_and_oldest_inactive_pruning(self):
        st = store.DocStore(store.MemoryBackend())
        base = dt.datetime(2026, 1, 1, 0, 0, tzinfo=dt.timezone.utc)

        # Seed 500 active keys
        def seed_active(doc):
            doc["keys"] = [
                {
                    "id": "%012x" % i,
                    "name": "k-%d" % i,
                    "prefix": "gcpai_%012x_aaaa..." % i,
                    "scopes": ["usage:read"],
                    "salt": "0" * 32,
                    "hash": "0" * 64,
                    "created_at": (base + dt.timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "created_by": "system",
                    "expires_at": None,
                    "revoked_at": None,
                    "revoked_by": None,
                    "last_used_at": None,
                }
                for i in range(500)
            ]
        st.mutate(auth.API_KEYS_DOC, seed_active)

        # 501st active key refused
        with self.assertRaises(ApiError) as cm:
            auth.create_api_key(st, name="overflow", scopes=["usage:read"])
        self.assertEqual(cm.exception.code, "bad_request")
        self.assertIn("500", cm.exception.message)

        # Mark key 0 revoked (oldest) and key 1 expired (second oldest)
        def mark_inactive(doc):
            doc["keys"][0]["revoked_at"] = (base + dt.timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
            doc["keys"][1]["expires_at"] = (base + dt.timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        st.mutate(auth.API_KEYS_DOC, mark_inactive)

        # Now creating a new key succeeds and prunes the OLDEST inactive record (key 0), keeping total == 500
        k_new1 = auth.create_api_key(st, name="rot-1", scopes=["usage:read"])
        doc, _ = st.load(auth.API_KEYS_DOC)
        ids = [k["id"] for k in doc["keys"]]
        self.assertEqual(len(ids), 500)
        self.assertIn(k_new1["id"], ids)
        self.assertNotIn("%012x" % 0, ids)   # oldest revoked pruned first
        self.assertIn("%012x" % 1, ids)      # newer expired retained until needed

        # Creating one more key prunes key 1 (expired)
        k_new2 = auth.create_api_key(st, name="rot-2", scopes=["usage:read"])
        doc, _ = st.load(auth.API_KEYS_DOC)
        ids = [k["id"] for k in doc["keys"]]
        self.assertEqual(len(ids), 500)
        self.assertIn(k_new2["id"], ids)
        self.assertNotIn("%012x" % 1, ids)

        # Automated rotation loop: 505 create + revoke cycles never brick issuance
        st2 = store.DocStore(store.MemoryBackend())
        last_active = None
        for i in range(505):
            k = auth.create_api_key(st2, name="auto-%d" % i, scopes=["usage:read"])
            if last_active is not None:
                auth.revoke_api_key(st2, last_active["id"])
            last_active = k
        doc2, _ = st2.load(auth.API_KEYS_DOC)
        self.assertEqual(len(doc2["keys"]), 500)
        self.assertIn(last_active["id"], [k["id"] for k in doc2["keys"]])


# ---------------------------------------------------------------------------
# 5. ALB Rate Limiter, HSTS, OIDC Lockout CPU & Cert Kid Force-Refresh
# ---------------------------------------------------------------------------

class AlbRateLimitHstsOidcLockoutCertTests(unittest.TestCase):
    def test_trusted_proxy_hops_and_duplicate_xff_coalescing(self):
        cfg = config.load_config(environ={"TRUSTED_PROXY_HOPS": "2"})
        self.assertEqual(cfg["server"]["trusted_proxy_hops"], 2)
        self.assertEqual(config.load_config(environ={"TRUSTED_PROXY_HOPS": "0"})["server"]["trusted_proxy_hops"], 1)
        self.assertEqual(config.load_config(environ={"TRUSTED_PROXY_HOPS": "99"})["server"]["trusted_proxy_hops"], 10)

        h = httpkit.BaseHandler.__new__(httpkit.BaseHandler)
        h.client_address = ("10.0.0.1", 12345)
        h.headers = _MultiHeaders([
            ("X-Forwarded-For", "198.51.100.99, 203.0.113.42"),
            ("X-Forwarded-For", "35.191.0.5"),
        ])
        self.assertEqual(h.rate_ip({"K_SERVICE": "caps"}), "35.191.0.5")
        self.assertEqual(h.rate_ip({"K_SERVICE": "caps", "TRUSTED_PROXY_HOPS": "2"}), "203.0.113.42")
        self.assertEqual(h.rate_ip({"K_SERVICE": "caps"}, trusted_proxy_hops=2), "203.0.113.42")
        # Short header fallback
        h.headers = _MultiHeaders([("X-Forwarded-For", "35.191.0.5")])
        self.assertEqual(h.rate_ip({"K_SERVICE": "caps", "TRUSTED_PROXY_HOPS": "2"}), "35.191.0.5")

    def test_alb_two_clients_behind_shared_lb_do_not_cross_lockout(self):
        cfg = make_test_config(server={"trusted_proxy_hops": 2})
        app, _ = build_test_app(cfg=cfg)
        app.environ = dict(app.environ, K_SERVICE="caps", TRUSTED_PROXY_HOPS="2")
        app.limiter = auth.RateLimiter(limits=dict(auth.RATE_LIMITS, auth_fail=2))
        bad = "gcpai_000000000000_invalid_secret_value_00000"
        with LiveTestServer(app) as srv:
            # Client A (203.0.113.10) behind ALB (35.191.0.1) exhausts auth_fail
            for i in range(2):
                st, _, _ = srv.request("GET", "/v1/usage/users", token=bad,
                                       headers={"X-Forwarded-For": f"10.0.0.{i}, 203.0.113.10, 35.191.0.1"})
                self.assertEqual(st, 401)
            st, _, _ = srv.request("GET", "/v1/usage/users", token=bad,
                                   headers={"X-Forwarded-For": "203.0.113.10, 35.191.0.1"})
            self.assertEqual(st, 429)
            # Client B (198.51.100.20) behind the SAME ALB (35.191.0.1) is NOT locked out!
            st_b, _, _ = srv.request("GET", "/v1/usage/users", token=bad,
                                     headers={"X-Forwarded-For": "198.51.100.20, 35.191.0.1"})
            self.assertEqual(st_b, 401)

    def test_request_is_https_rightmost_proto_coalescing_and_cloud_run_hsts(self):
        # Off Cloud Run without TRUST_PROXY_HTTPS, X-Forwarded-Proto MUST NOT be trusted (SEC-P3-03).
        self.assertFalse(httpkit.request_is_https(_MultiHeaders([("X-Forwarded-Proto", "https")]), environ={}))
        self.assertFalse(httpkit.request_is_https(_MultiHeaders([("X-Forwarded-Proto", "http, https")]), environ={}))
        # With TRUST_PROXY_HTTPS or K_SERVICE, spoofed leftmost "http" + proxy rightmost "https" -> True.
        for env_trust in ({"TRUST_PROXY_HTTPS": "true"}, {"K_SERVICE": "caps"}):
            self.assertTrue(httpkit.request_is_https(
                _MultiHeaders([("X-Forwarded-Proto", "http, https")]), environ=env_trust,
            ))
            self.assertTrue(httpkit.request_is_https(
                _MultiHeaders([("X-Forwarded-Proto", "http"), ("X-Forwarded-Proto", "https")]), environ=env_trust,
            ))
            # Rightmost explicitly "http" -> False (even on Cloud Run or with TRUST_PROXY_HTTPS)
            self.assertFalse(httpkit.request_is_https(
                _MultiHeaders([("X-Forwarded-Proto", "https, http")]), environ=env_trust,
            ))
            self.assertFalse(httpkit.request_is_https(
                _MultiHeaders([("X-Forwarded-Proto", "http")]), environ=env_trust,
            ))
        # On Cloud Run with missing or non-http proto -> True (HSTS emitted)
        self.assertTrue(httpkit.request_is_https(_MultiHeaders([]), environ={"K_SERVICE": "caps"}))
        self.assertTrue(httpkit.request_is_https(
            _MultiHeaders([("X-Forwarded-Proto", "unknown")]), environ={"K_SERVICE": "caps"},
        ))
        # Off Cloud Run without proto -> False
        self.assertFalse(httpkit.request_is_https(_MultiHeaders([]), environ={}))

        # End-to-end HSTS header check via LiveTestServer on Cloud Run
        app, _ = build_test_app(cfg=make_test_config())
        app.environ = dict(app.environ, K_SERVICE="caps")
        with LiveTestServer(app) as srv:
            st, _, hdrs = srv.request("GET", "/v1/health")
            self.assertEqual(st, 200)
            self.assertIn("max-age=", hdrs.get("Strict-Transport-Security", ""))

    def test_oidc_lockout_fast_rejects_unallowlisted_email_before_rsa_verify(self):
        good_sa = "portal@test-ai-project.iam.gserviceaccount.com"
        rogue_sa = "rogue@attacker.iam.gserviceaccount.com"
        good_tok = _make_jwt(_valid_claims(good_sa), sig="valid_sig")
        rogue_tok = _make_jwt(_valid_claims(rogue_sa), sig="forged_sig")
        expired_good_tok = _make_jwt(_valid_claims(good_sa, exp=int(time.time()) - 60), sig="old_sig")

        verifier = FakeOidcVerifier({good_tok: good_sa, rogue_tok: rogue_sa})
        cfg = make_test_config(auth={
            "public_base_url": "https://caps-api.example.com",
            "oidc_allowed_service_accounts": [good_sa],
        })
        app, _ = build_test_app(cfg=cfg, verifier=verifier)
        app.limiter = auth.RateLimiter(limits=dict(auth.RATE_LIMITS, auth_fail=2))

        with LiveTestServer(app) as srv:
            # First 2 attempts drain auth_fail
            for _ in range(2):
                st, _, _ = srv.request("GET", "/v1/caps/policy", token=rogue_tok)
                self.assertEqual(st, 403)
            calls_before = len(verifier.calls)

            # Locked! Unallowlisted OIDC JWT, malformed JWT, and expired JWT MUST NOT call verifier.verify()!
            for bad_tok in (rogue_tok, "not.valid.jwt", expired_good_tok):
                st, body, _ = srv.request("GET", "/v1/caps/policy", token=bad_tok)
                self.assertEqual(st, 429, (bad_tok, body))
            self.assertEqual(len(verifier.calls), calls_before,
                             "RS256 verifier must NOT run for fast-rejected OIDC tokens during lockout")

            # Legitimate allowlisted OIDC SA from same IP STILL runs verifier and succeeds!
            st, _, _ = srv.request("GET", "/v1/caps/policy", token=good_tok)
            self.assertEqual(st, 200)
            self.assertEqual(len(verifier.calls), calls_before + 1)

    def test_caching_cert_request_unknown_kid_force_refresh_is_rate_limited(self):
        class FakeResp:
            def __init__(self, kids_dict: dict):
                self.status = 200
                self.data = json.dumps(kids_dict).encode("utf-8")

        fetch_count = {"n": 0}
        cert_versions = [
            FakeResp({"old-kid": "PEM-OLD"}),
            FakeResp({"old-kid": "PEM-OLD", "new-kid": "PEM-NEW"}),
            FakeResp({"old-kid": "PEM-OLD", "new-kid": "PEM-NEW", "third-kid": "PEM-3"}),
        ]

        def fake_inner(url, method="GET", **kwargs):
            idx = min(fetch_count["n"], len(cert_versions) - 1)
            fetch_count["n"] += 1
            return cert_versions[idx]

        req = auth._CachingCertRequest(ttl_seconds=3600, min_refresh_interval=60.0, inner=fake_inner)
        # Prime cache
        r1 = req(auth.GOOGLE_CERTS_URL)
        self.assertEqual(fetch_count["n"], 1)
        self.assertIs(req(auth.GOOGLE_CERTS_URL), r1)  # served from cache

        # Known kid -> MUST NOT invalidate cache
        self.assertFalse(req.invalidate_for_unknown_kid(kid="old-kid"))
        self.assertIs(req(auth.GOOGLE_CERTS_URL), r1)
        self.assertEqual(fetch_count["n"], 1)

        # Unknown kid -> invalidates once and fetches new certs!
        verifier = auth.GoogleOidcVerifier()
        verifier._request = req

        def fake_verify_token(token, request, audience=None, certs_url=None, clock_skew_in_seconds=0):
            resp = request(certs_url)
            certs = json.loads(resp.data.decode("utf-8"))
            hdr = auth._decode_jwt_segment(token.split(".")[0])
            if hdr["kid"] not in certs:
                raise ValueError("Could not find cert for kid %s" % hdr["kid"])
            return {
                "iss": "https://accounts.google.com",
                "email_verified": True,
                "email": "rotated@hub.iam.gserviceaccount.com",
            }

        fake_oauth2 = types.ModuleType("google.oauth2")
        fake_id_token = types.ModuleType("google.oauth2.id_token")
        fake_id_token.verify_token = fake_verify_token
        fake_oauth2.id_token = fake_id_token
        fake_google = types.ModuleType("google")
        fake_google.oauth2 = fake_oauth2

        with mock.patch.dict(sys.modules, {
            "google": fake_google,
            "google.oauth2": fake_oauth2,
            "google.oauth2.id_token": fake_id_token,
        }):
            tok_new = _make_jwt(_valid_claims("rotated@hub.iam.gserviceaccount.com"),
                                header={"alg": "RS256", "kid": "new-kid"})
            email = verifier.verify(tok_new, ["https://caps.example.com"])
            self.assertEqual(email, "rotated@hub.iam.gserviceaccount.com")
            self.assertEqual(fetch_count["n"], 2)

            # Second unknown kid within 60s -> rate-limited, NO extra fetch!
            tok_third = _make_jwt(_valid_claims("rotated@hub.iam.gserviceaccount.com"),
                                  header={"alg": "RS256", "kid": "third-kid"})
            with self.assertRaises(ValueError):
                verifier.verify(tok_third, ["https://caps.example.com"])
            self.assertEqual(fetch_count["n"], 2)


# ---------------------------------------------------------------------------
# 6. Log Injection Sanitization & Hardened JSON send_error()
# ---------------------------------------------------------------------------

class LogInjectionAndHardenedSendErrorTests(unittest.TestCase):
    def test_gcp_log_safe_strips_crlf_unicode_seps_and_ansi_csi(self):
        raw = "bad\r\n2026-12-23 INFO [fake] ok\x1b[31mRED\x1b[?25l\u2028line2\u2029line3\x00\x7f'secret' bob@co.com"
        cleaned = gcp_mod.log_safe(raw)
        for forbidden in ("\r", "\n", "\x1b", "[31m", "[?25l", "\u2028", "\u2029", "\x00", "\x7f", "secret", "bob@co.com"):
            self.assertNotIn(forbidden, cleaned, "Leaked %r in %r" % (forbidden, cleaned))
        self.assertIn("<email>", cleaned)
        self.assertIn("'?'", cleaned)

    def test_access_log_strips_ansi_and_control_chars_from_method_and_path(self):
        app, _ = build_test_app(cfg=make_test_config())
        with self.assertLogs("usage_caps_api.http", level="INFO") as logs:
            with LiveTestServer(app) as srv:
                srv.httpd.daemon_threads = False
                with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
                    sock.sendall(b"BAD\x1b[32mMETH /v1/health\x1b[31mINJ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    raw_resp = b""
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        raw_resp += chunk
        self.assertIn(b"405", raw_resp.splitlines()[0])
        joined = "\n".join(logs.output)
        self.assertNotIn("\x1b", joined)
        self.assertNotIn("[32m", joined)
        self.assertNotIn("[31m", joined)

    def test_send_error_emits_json_and_security_headers_instead_of_html(self):
        app, _ = build_test_app(cfg=make_test_config())
        app.environ = dict(app.environ, K_SERVICE="caps")
        with LiveTestServer(app) as srv:
            for req_bytes, expected_status in (
                (b"GET /v1/health HTTP/9.9\r\nHost: localhost\r\n\r\n", 505),
                (b"GARBAGE_LINE_ONLY\r\n\r\n", 400),
            ):
                with self.subTest(expected_status=expected_status):
                    with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
                        sock.sendall(req_bytes)
                        raw_resp = b""
                        while True:
                            chunk = sock.recv(4096)
                            if not chunk:
                                break
                            raw_resp += chunk
                    head_raw, _, body_raw = raw_resp.partition(b"\r\n\r\n")
                    lines = head_raw.decode("iso-8859-1").split("\r\n")
                    self.assertIn(f" {expected_status} ", lines[0])
                    hdrs = {}
                    for ln in lines[1:]:
                        k, _, v = ln.partition(":")
                        hdrs[k.strip().lower()] = v.strip()
                    self.assertIn("application/json", hdrs.get("content-type", ""))
                    self.assertNotIn("text/html", hdrs.get("content-type", ""))
                    self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                    self.assertEqual(hdrs.get("x-frame-options"), "DENY")
                    self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
                    self.assertIn("default-src 'none'", hdrs.get("content-security-policy", ""))
                    self.assertTrue(hdrs.get("x-request-id", "").startswith("req_"))
                    self.assertIn("max-age=", hdrs.get("strict-transport-security", ""))
                    parsed = json.loads(body_raw.decode("utf-8"))
                    self.assertIn("error", parsed)
                    self.assertNotIn("GARBAGE_LINE_ONLY", body_raw.decode("utf-8"))


# ---------------------------------------------------------------------------
# 7. Webhook URL & Name Strictness
# ---------------------------------------------------------------------------

class WebhookUrlAndNameStrictnessTests(unittest.TestCase):
    def test_valid_https_url_rejects_empty_userinfo_backslash_and_whitespace(self):
        bad_urls = [
            "https://@93.184.216.34/hook",
            "https://:@93.184.216.34/hook",
            "https://@hooks.example.com/hook",
            "https://93.184.216.34\\/hook",
            "https://hooks.example.com/a\\b",
            "https://hooks.example.com/my hook",
            "https://hooks.example.com/hook ",
            " https://hooks.example.com/hook",
            "https://hooks.example.com/\thook",
            "https://hooks.example.com/\u00a0hook",
        ]
        for url in bad_urls:
            self.assertFalse(config.valid_https_url(url, check_dns=False), "Should reject URL: %r" % (url,))
        self.assertTrue(config.valid_https_url("https://hooks.example.com/v1/hook?k=v", check_dns=False))
        self.assertTrue(config.valid_https_url("https://hooks.example.com:8443/v1/hook", check_dns=False))

    def test_create_webhook_rejects_control_chars_in_name(self):
        app, _ = build_test_app(cfg=make_test_config())
        with mock.patch.object(config, "resolve_public_ips", return_value=(["93.184.216.34"], None)), \
                LiveTestServer(app) as srv:
            for bad_name in ("line1\nline2", "tab\there", "nul\x00byte", "esc\x1b[31m", "del\x7fchar", "a" * 130 + "\r"):
                st, err, _ = srv.request("POST", "/v1/admin/webhooks", token=ADMIN, body={
                    "url": "https://hooks.example.com/ok",
                    "name": bad_name,
                })
                self.assertEqual(st, 400, (bad_name, err))
            st, ok, _ = srv.request("POST", "/v1/admin/webhooks", token=ADMIN, body={
                "url": "https://hooks.example.com/ok",
                "name": "Enterprise Portal Alerts",
            })
            self.assertEqual(st, 201, ok)
            self.assertEqual(ok["name"], "Enterprise Portal Alerts")


if __name__ == "__main__":
    unittest.main()
