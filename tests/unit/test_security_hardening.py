"""Regression tests for zero-impact security hardening patches (Caps API H-2, M-1, M-6)."""

from __future__ import annotations

import pathlib
import unittest

from tests.unit import support  # noqa: F401
from usage_caps_api import auth, identity, store
from usage_caps_api.httpkit import ApiError


class IdentityServiceAccountSymmetryTest(unittest.TestCase):
    def tearDown(self):
        identity.configure(service_account_subjects=False, protected=())

    def test_invalid_service_account_rejected_across_all_input_forms(self):
        identity.configure(service_account_subjects=True, protected=())
        bad_sas = [
            "a@p.iam.gserviceaccount.com",                  # local part < 5 chars
            "bad space@p.iam.gserviceaccount.com",          # whitespace
            "bad/slash@p.iam.gserviceaccount.com",          # slash
            "bad$char@p.iam.gserviceaccount.com",           # invalid char
            "UPPER_BAD_!@p.iam.gserviceaccount.com",        # invalid char
        ]
        for sa in bad_sas:
            for form in (
                sa,
                "serviceAccount:" + sa,
                identity.SA_PRINCIPAL_PREFIX + sa,
            ):
                with self.subTest(form=form):
                    p = identity.parse(form)
                    self.assertIsNotNone(p)
                    self.assertEqual(p.kind, identity.OTHER, f"Should reject malformed SA: {form}")
                    self.assertIsNone(identity.person_key(form))

    def test_valid_service_account_accepted_across_all_input_forms(self):
        identity.configure(service_account_subjects=True, protected=())
        good = "caps-tester@my-project-123.iam.gserviceaccount.com"
        for form in (good, "serviceAccount:" + good, identity.SA_PRINCIPAL_PREFIX + good):
            with self.subTest(form=form):
                p = identity.parse(form)
                self.assertEqual(p.kind, identity.SERVICE_ACCOUNT)
                self.assertEqual(p.key, good)
                self.assertEqual(identity.person_key(form), good)


class MultiInstanceApiKeyRevocationTest(unittest.TestCase):
    def test_revoked_key_rejected_immediately_when_generation_advances(self):
        class SharedBackend:
            backend = "gcs"
            durable = True
            location = "gs://test-bucket/state"

            def __init__(self):
                self.docs = {}
                self.gens = {}

            def generation(self, name):
                return self.gens.get(name, 0)

            def load(self, name):
                return dict(self.docs.get(name, {})), self.gens.get(name, 0)

            def save(self, name, doc, expected_gen):
                cur = self.gens.get(name, 0)
                if cur != expected_gen:
                    raise store.ConflictError("conflict")
                self.docs[name] = dict(doc)
                self.gens[name] = cur + 1
                return self.gens[name]

        backend = SharedBackend()
        # Two separate Cloud Run instances with long read TTL (60s) and generation probe check
        store_a = store.DocStore(backend, read_ttl=60.0)
        store_b = store.DocStore(backend, read_ttl=60.0)
        auth_b = auth.Authenticator(store_b, {"auth": {}}, {})

        created = auth.create_api_key(store_a, name="test-client", scopes=["usage:read"], created_by="admin")
        raw_key = created["key"]
        # Instance B caches active key
        caller = auth_b._verify_api_key(raw_key)
        self.assertEqual(caller.id, "key:" + created["id"])

        # Instance A revokes the key; clear instance B's 2s gen probe memo to simulate probe expiry inside 60s read TTL
        auth.revoke_api_key(store_a, created["id"], revoked_by="admin")
        store_b._gens.clear()

        with self.assertRaises(ApiError) as cm:
            auth_b._verify_api_key(raw_key)
        self.assertEqual(cm.exception.code, "unauthenticated")


class BuildIgnoreFilesTest(unittest.TestCase):
    def test_dockerignore_and_gcloudignore_exist_and_exclude_secrets(self):
        root = pathlib.Path(__file__).resolve().parents[2]
        dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")
        gcloudignore = (root / ".gcloudignore").read_text(encoding="utf-8")
        for needle in ("config.local.yaml", ".env", "terraform/", "*.tfstate"):
            self.assertIn(needle, dockerignore)
            self.assertIn(needle, gcloudignore)
        for kept in ("!Dockerfile", "!requirements.txt", "!config.yaml", "!openapi.yaml", "!src/"):
            self.assertIn(kept, dockerignore)


if __name__ == "__main__":
    unittest.main()
