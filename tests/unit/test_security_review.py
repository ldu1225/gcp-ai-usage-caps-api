"""Regression tests of the enterprise security review (fix/security-hardening).

SR-01  A deeply nested JSON body made the parser raise RecursionError: HTTP 500 and a stack trace in the log.
SR-02  The audit entry of a new webhook held the full URL. Audit entries are readable with `caps:read`, webhooks only
       with `admin`, and webhook URLs of chat / automation services carry their credential in the path or query.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from tests.unit.support import LiveTestServer, build_test_app, make_test_config
from usage_caps_api import auth, config, httpkit
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import webhooks

ADMIN = "gcpai_boot_secret_1234567890"
HOOK_URL = "https://hooks.example.com/services/T000/B000/s3cr3t-token?key=also-secret"


class Sr01NestedJsonTests(unittest.TestCase):
    def test_parser_reports_a_bad_request(self):
        for raw in (b"[" * 100000 + b"]" * 100000, b'{"a":' * 40000 + b"1" + b"}" * 40000):
            with self.assertRaises(ApiError) as caught:
                httpkit.parse_json_object(raw)
            self.assertEqual(caught.exception.status, 400)

    def test_endpoint_answers_400_not_500(self):
        app, _ = build_test_app(cfg=make_test_config())
        depth = 20000                                   # 120 KiB, below the 256 KiB body limit
        raw = b'{"a":' * depth + b"1" + b"}" * depth
        with LiveTestServer(app) as srv:
            import urllib.error
            import urllib.request
            req = urllib.request.Request(srv.base_url + "/v1/caps/policy", data=raw, method="PUT",
                                         headers={"Authorization": "Bearer " + ADMIN,
                                                  "Content-Type": "application/json"})
            with self.assertLogs("usage_caps_api.http", level="INFO") as logs:
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(req, timeout=10)
            self.assertEqual(caught.exception.code, 400)
            body = json.loads(caught.exception.read().decode("utf-8"))
            self.assertEqual(body["error"]["code"], "bad_request")
            self.assertFalse([r for r in logs.records if r.exc_info], "no stack trace is logged for a client error")


class Sr02WebhookAuditUrlTests(unittest.TestCase):
    def test_audit_url_keeps_scheme_and_host_only(self):
        self.assertEqual(webhooks.audit_url(HOOK_URL), "https://hooks.example.com/***")
        self.assertEqual(webhooks.audit_url("https://example.com"), "https://example.com")
        self.assertEqual(webhooks.audit_url("https://example.com/"), "https://example.com")
        self.assertEqual(webhooks.audit_url("https://example.com:8443/hook"), "https://example.com:8443/***")
        self.assertEqual(webhooks.audit_url("https://example.com?token=abc"), "https://example.com/***")
        self.assertEqual(webhooks.audit_url("https://[2001:db8::1]/a"), "https://[2001:db8::1]/***")
        self.assertEqual(webhooks.audit_url("not a url"), "***")
        self.assertEqual(webhooks.audit_url(None), "***")

    def test_caps_read_key_cannot_read_the_webhook_url_from_the_audit_log(self):
        app, _ = build_test_app(cfg=make_test_config())
        reader = auth.create_api_key(app.store, name="auditor", scopes=["caps:read"])["key"]
        with mock.patch.object(config, "resolve_public_ips", return_value=(["93.184.216.34"], None)), \
                LiveTestServer(app) as srv:
            st, created, _ = srv.request("POST", "/v1/admin/webhooks", token=ADMIN,
                                         body={"url": HOOK_URL, "events": ["user.blocked"]})
            self.assertEqual(st, 201)
            self.assertEqual(created["url"], HOOK_URL)          # the administrator still gets the URL it registered
            # The read-only key may not list webhooks ...
            st, _, _ = srv.request("GET", "/v1/admin/webhooks", token=reader)
            self.assertEqual(st, 403)
            # ... and the audit log it may read names the host only.
            st, logs, _ = srv.request("GET", "/v1/audit-logs", token=reader)
            self.assertEqual(st, 200)
            entries = [e for e in logs["data"] if e.get("action") == "webhook.created"]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["details"]["url"], "https://hooks.example.com/***")
            self.assertEqual(entries[0]["details"]["events"], ["user.blocked"])
            text = json.dumps(logs)
            self.assertNotIn("s3cr3t-token", text)
            self.assertNotIn("also-secret", text)
        # Neither does the copy written to Cloud Logging.
        cloud = [c for c in app.gcp.rest_calls if "entries:write" in c[1]]
        self.assertTrue(cloud)
        self.assertNotIn("s3cr3t-token", json.dumps([c[3] for c in cloud]))


if __name__ == "__main__":
    unittest.main()
