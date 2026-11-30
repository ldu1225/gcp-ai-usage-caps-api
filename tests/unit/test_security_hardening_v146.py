"""v1.4.6 second-pass security hardening regressions.

SEC-01  Failed authentication attempts bypassed RateLimiter and called store.load("api_keys") on every request.
SEC-02  On Cloud Run, spoofed leftmost X-Forwarded-For entries must not bypass IP-based rate limiting.
SEC-03  /v1/openapi.yaml and /v1/openapi.json skipped rate limiting.
SEC-04  HEAD /v1/health and HEAD /healthz returned 405 instead of 200 (breaks standard uptime probes).
SEC-05  Webhook delivery must refuse HTTP 3xx redirects (no redirect to metadata / internal IPs).
"""

from __future__ import annotations

import http.client
import unittest
from unittest import mock

from tests.unit.support import LiveTestServer, build_test_app, make_test_config
from usage_caps_api import auth
from usage_caps_api.services import webhooks

ADMIN = "gcpai_boot_secret_1234567890"


class Sec01AuthFailRateLimitTests(unittest.TestCase):
    def test_invalid_keys_hit_429_and_stop_touching_store(self):
        app, _ = build_test_app(cfg=make_test_config())
        app.limiter = auth.RateLimiter(limits=dict(auth.RATE_LIMITS, auth_fail=3))
        load_calls = []
        orig_load = app.store.load

        def counting_load(name):
            if name == auth.API_KEYS_DOC:
                load_calls.append(name)
            return orig_load(name)

        app.store.load = counting_load
        bad = "gcpai_000000000000_invalid_secret_value_00000"
        with LiveTestServer(app) as srv:
            for _ in range(3):
                st, _, _ = srv.request("GET", "/v1/usage/users", token=bad)
                self.assertEqual(st, 401)
            self.assertEqual(len(load_calls), 3)
            # 4th attempt MUST be rejected with 429 BEFORE calling store.load("api_keys")!
            st, body, hdrs = srv.request("GET", "/v1/usage/users", token=bad)
            self.assertEqual(st, 429)
            self.assertEqual(body["error"]["code"], "rate_limited")
            self.assertTrue(int(hdrs.get("Retry-After", "0")) >= 1)
            self.assertEqual(len(load_calls), 3, "blocked IP must not hit store.load")

    def test_spoofed_leftmost_xff_cannot_bypass_auth_fail_on_cloud_run(self):
        app, _ = build_test_app(cfg=make_test_config())
        app.environ = dict(app.environ, K_SERVICE="caps")
        app.limiter = auth.RateLimiter(limits=dict(auth.RATE_LIMITS, auth_fail=2))
        bad = "gcpai_000000000000_invalid_secret_value_00000"
        with LiveTestServer(app) as srv:
            # Attacker rotates leftmost spoofed IP while GFE appends real IP 203.0.113.9 on the right.
            for i in range(2):
                st, _, _ = srv.request("GET", "/v1/usage/users", token=bad,
                                       headers={"X-Forwarded-For": f"10.0.0.{i}, 203.0.113.9"})
                self.assertEqual(st, 401)
            st, _, _ = srv.request("GET", "/v1/usage/users", token=bad,
                                   headers={"X-Forwarded-For": "198.51.100.77, 203.0.113.9"})
            self.assertEqual(st, 429)
            # A different real caller IP (203.0.113.10) is NOT blocked by 203.0.113.9's failures.
            st2, _, _ = srv.request("GET", "/v1/usage/users", token=ADMIN,
                                    headers={"X-Forwarded-For": "203.0.113.10"})
            self.assertEqual(st2, 200)


class Sec03OpenApiRateLimitTests(unittest.TestCase):
    def test_openapi_endpoint_is_rate_limited(self):
        app, _ = build_test_app(cfg=make_test_config())
        app.limiter = auth.RateLimiter(limits=dict(auth.RATE_LIMITS, general=2))
        with LiveTestServer(app) as srv:
            for _ in range(2):
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                conn.request("GET", "/v1/openapi.yaml")
                self.assertEqual(conn.getresponse().status, 200)
                conn.close()
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("GET", "/v1/openapi.yaml")
            self.assertEqual(conn.getresponse().status, 429)
            conn.close()


class Sec04HeadHealthProbeTests(unittest.TestCase):
    def test_head_health_returns_200_empty_body_with_security_headers(self):
        app, _ = build_test_app(cfg=make_test_config())
        with LiveTestServer(app) as srv:
            for path in ("/healthz", "/v1/health"):
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
                conn.request("HEAD", path)
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200, path)
                self.assertEqual(body, b"", path)
                self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
                conn.close()
            # HEAD on non-health routes stays rejected with 405
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            conn.request("HEAD", "/v1/usage/users")
            self.assertEqual(conn.getresponse().status, 405)
            conn.close()


class Sec05WebhookRedirectGuardTests(unittest.TestCase):
    def test_no_redirect_handler_blocks_302_to_metadata(self):
        handler = webhooks._NoRedirectHandler()
        with self.assertRaises(ValueError):
            handler.redirect_request(mock.Mock(), mock.Mock(), 302, "Found", {},
                                     "http://169.254.169.254/computeMetadata/v1/")


if __name__ == "__main__":
    unittest.main()
