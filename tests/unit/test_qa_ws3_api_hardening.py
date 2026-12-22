"""QA WS3 P2/P3 regressions (auth lockout, validation, status codes, enums, webhooks, spec) and WS2-03 / WS2-04."""

from __future__ import annotations

import datetime as dt
import os
import re
import socket
import subprocess
import unittest
from unittest import mock

import yaml

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import LiveTestServer, build_test_app, make_test_config
from usage_caps_api import config
from usage_caps_api.services import webhooks

ADMIN = "gcpai_boot_secret_1234567890"
HUB = "test-ai-project"
SPOKE = "team-b-project"
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


class _Srv(unittest.TestCase):
    cfg_extra: dict = {}

    def setUp(self):
        cfg = make_test_config(**config.deep_merge({"workspace": {"projects": [SPOKE]}}, self.cfg_extra))
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        self.srv = LiveTestServer(self.app).__enter__()
        self.addCleanup(self.srv.__exit__, None, None, None)

    def req(self, method, path, body=None, token=ADMIN):
        return self.srv.request(method, path, token=token, body=body)[:2]

    def key(self, scopes=("caps:read",)):
        st, k = self.req("POST", "/v1/admin/api-keys", {"name": "qa", "scopes": list(scopes)})
        self.assertEqual(st, 201, k)
        return k["key"]


class AuthLockoutTests(_Srv):
    """WS3-04: 30 bad keys from one IP must not lock out a valid key from the same egress IP."""

    def test_valid_key_still_works_while_the_ip_is_locked_for_invalid_keys(self):
        good = self.key()
        bad = "gcpai_000000000000_" + "x" * 43
        codes = [self.req("GET", "/v1/caps/policy", token=bad)[0] for _ in range(35)]
        self.assertIn(429, codes)                         # invalid attempts are throttled ...
        self.assertEqual(self.req("GET", "/v1/caps/policy", token=bad)[0], 429)
        st, _ = self.req("GET", "/v1/caps/policy", token=good)
        self.assertEqual(st, 200)                         # ... a valid key is not


class ValidationTests(_Srv):
    def test_past_expires_at_is_rejected(self):                                         # WS3-06
        past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        st, out = self.req("POST", "/v1/admin/api-keys", {"name": "x", "scopes": ["usage:read"], "expires_at": past})
        self.assertEqual(st, 400, out)
        self.assertIn("future", out["error"]["message"])

    def test_note_too_long_or_with_control_chars_is_rejected(self):                     # WS3-08
        st, _ = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "limit", "cost_cap": 5, "note": "n" * 201})
        self.assertEqual(st, 400)
        st, _ = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "limit", "cost_cap": 5, "note": "a\u0000b"})
        self.assertEqual(st, 400)
        st, _ = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "limit", "cost_cap": 5,
                                                                   "projects": ["not-managed-proj"]})
        self.assertEqual(st, 400)
        st, out = self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "limit", "cost_cap": 5,
                                                                     "projects": [SPOKE]})
        self.assertEqual(st, 200)
        self.assertTrue(any(w["code"] == "projects_ignored_for_limit" for w in out.get("warnings") or []))

    def test_group_name_and_id_are_not_silently_rewritten(self):
        st, _ = self.req("POST", "/v1/groups", {"id": "grp-a", "name": "n" * 121})
        self.assertEqual(st, 400)
        st, _ = self.req("POST", "/v1/groups", {"id": "BAD"})
        self.assertEqual(st, 400)
        st, _ = self.req("POST", "/v1/groups", {"id": "good-1", "name": "Good"})
        self.assertEqual(st, 201)

    def test_required_fields_and_currency_case(self):
        st, _ = self.req("PUT", "/v1/rate-limits/users/a%40company.com", {})
        self.assertEqual(st, 400)
        st, _ = self.req("PUT", "/v1/users/a%40company.com/model-rules", {"limits": [{"rpm": 5}]})
        self.assertEqual(st, 400)
        st, _ = self.req("PUT", "/v1/caps/projects/%s" % HUB, {"amount": 10, "currency": "us"})
        self.assertEqual(st, 400)


class StatusCodeAndEnumTests(_Srv):
    def test_unmanaged_project_is_403_everywhere(self):                                 # WS3-02
        for path in ("/v1/users/a%40company.com/quota-status?project=bogus-proj",
                     "/v1/admin/readiness?project=not-managed",
                     "/v1/projects/bogus-proj/vertex-logging"):
            st, out = self.req("GET", path)
            self.assertEqual(st, 403, (path, out))

    def test_export_outside_the_window_is_404(self):
        st, _ = self.req("GET", "/v1/usage/exports/usage-facts-hourly-1999-01-01/download")
        self.assertEqual(st, 404)

    def test_enum_and_boolean_typos_are_400(self):                                      # WS3-03
        for path in ("/v1/models?surface=bogus", "/v1/models?stage=bogus", "/v1/models?used=maybe",
                     "/v1/model-violations?type=bogus", "/v1/operations?kind=bogus", "/v1/operations?status=bogus",
                     "/v1/usage/users?include=bogus", "/v1/usage/users?fresh=maybe",
                     "/v1/caps/users?multi_project=maybe", "/v1/rate-limits?near_limit=abc",
                     "/v1/wtu/pools?include=bogus"):
            st, out = self.req("GET", path)
            self.assertEqual(st, 400, (path, out))
        st, _ = self.req("GET", "/v1/caps/users?fresh=true")
        self.assertEqual(st, 200)

    def test_unauthenticated_request_is_401_before_parameter_validation(self):
        st, _ = self.srv.request("GET", "/v1/caps/users?fresh=maybe")[:2]
        self.assertEqual(st, 401)

    def test_wtu_check_reports_which_project_failed_and_why(self):                      # WS3-12
        from usage_caps_api.gcp import GcpError

        def denied(m, u, p, b):
            raise GcpError("denied", status=403, message="permission denied")
        self.gcp.rest_handlers.append((lambda m, u, p, b: "monitoring.googleapis.com" in u and SPOKE in u, denied))
        st, out = self.req("POST", "/v1/wtu/check")
        self.assertEqual(st, 200, out)
        if out.get("failed"):
            self.assertTrue(out["failures"])
            self.assertEqual(out["failures"][0]["project_id"], SPOKE)
            self.assertEqual(out["failures"][0]["error"], "denied")
            self.assertIn("monitoring.viewer", out["failures"][0]["detail"])
        else:
            self.assertEqual(out.get("failures"), [])


class OpenApiServedTests(_Srv):
    cfg_extra = {"auth": {"public_base_url": "https://caps-123.asia-northeast3.run.app"}}

    def test_served_spec_carries_the_deployment_url(self):                              # WS3-05
        for path in ("/v1/openapi.yaml", "/v1/openapi.json"):
            raw = self.srv.request("GET", path)
            text = raw[1] if isinstance(raw[1], str) else str(raw[1])
            self.assertIn("https://caps-123.asia-northeast3.run.app", text, path)
            self.assertNotIn("your-api-service.run.app", text)


class SpecConsistencyTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "openapi.yaml"), encoding="utf-8") as fh:
            self.spec = yaml.safe_load(fh)

    def test_webhook_event_enum_matches_code(self):                                     # WS3-10
        body = self.spec["paths"]["/v1/admin/webhooks"]["post"]["requestBody"]["content"]["application/json"]
        enum = body["schema"]["properties"]["events"]["items"]["enum"]
        self.assertEqual(sorted(enum), sorted(webhooks.SUPPORTED_EVENTS))
        self.assertEqual(len(enum), 26)

    def test_default_model_rule_may_be_null(self):                                      # WS3-01
        schema = self.spec["paths"]["/v1/model-rules/default"]["get"]["responses"]["200"]["content"][
            "application/json"]["schema"]
        variants = schema["properties"]["rule"]["oneOf"]
        self.assertIn({"type": "null"}, variants)

    def test_openapi_json_path_documented(self):
        self.assertIn("/v1/openapi.json", self.spec["paths"])


class WebhookSsrfTests(unittest.TestCase):
    def test_numeric_shorthand_hosts_and_odd_ports_are_rejected(self):                  # WS3-09
        for url in ("https://127.1/", "https://0177.0.0.1/", "https://0x7f.0.0.1/", "https://2130706433/",
                    "https://example.com:22/", "https://example.com:8080/x"):
            self.assertFalse(config.valid_https_url(url), url)
        for url in ("https://example.com/hook", "https://example.com:443/x", "https://example.com:8443/x",
                    "https://8.8.8.8/x"):
            self.assertTrue(config.valid_https_url(url), url)

    def test_registration_resolves_and_rejects_private_targets(self):
        real = socket.getaddrinfo

        def gai_for(ip):
            def gai(host, *a, **k):
                if host in ("127.0.0.1", "localhost", "::1"):
                    return real(host, *a, **k)      # the test client's own connection
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]
            return gai
        app, _ = build_test_app(cfg=make_test_config())
        with LiveTestServer(app) as srv:
            with mock.patch("socket.getaddrinfo", side_effect=gai_for("169.254.169.254")):
                st, out = srv.request("POST", "/v1/admin/webhooks", token=ADMIN,
                                      body={"url": "https://169.254.169.254.nip.io/x"})[:2]
            self.assertEqual(st, 400, out)
            with mock.patch("socket.getaddrinfo", side_effect=gai_for("93.184.216.34")):
                st, out = srv.request("POST", "/v1/admin/webhooks", token=ADMIN,
                                      body={"url": "https://hooks.example.com/x"})[:2]
            self.assertEqual(st, 201, out)

    def test_delivery_connects_to_the_checked_address_only(self):
        """DNS rebinding: the address checked is the address connected to (no second lookup)."""
        lookups = []

        def gai(host, *a, **k):
            lookups.append(host)
            ip = "93.184.216.34" if len(lookups) == 1 else "127.0.0.1"   # rebinds after the first lookup
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]
        connected = []

        def fake_conn(addr, timeout=None, *a, **k):
            connected.append(addr)
            raise OSError("stop here")
        with mock.patch("socket.getaddrinfo", side_effect=gai), \
                mock.patch("socket.create_connection", side_effect=fake_conn):
            with self.assertRaises(OSError):
                webhooks._default_sender("https://hooks.example.com/x", b"{}", {})  # pylint: disable=protected-access
        self.assertEqual(connected, [("93.184.216.34", 443)])
        self.assertEqual(len(lookups), 1)

    def test_delivery_refuses_private_resolution(self):
        priv = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
        with mock.patch("socket.getaddrinfo", return_value=priv):
            with self.assertRaises(ValueError):
                webhooks._default_sender("https://hooks.example.com/x", b"{}", {})  # pylint: disable=protected-access


class InstallerQaTests(unittest.TestCase):
    def test_preflight_gets_the_inherited_quota_contact_email(self):                    # WS2-03
        script = r'''
set -euo pipefail
source "%s/scripts/lib/common.sh"
init_defaults
HUB=hub-proj; REGION=asia-northeast3; DATASET=ds; SERVICE_NAME=caps; PREFLIGHT_LANG=ko; DENY_ATTACHMENT=auto
API_SA=a@b.iam.gserviceaccount.com; ENFORCER_SA=e@b.iam.gserviceaccount.com; MANAGED_PROJECTS=""; SCOPE_TYPE=projects
load_current_service_env() { CURRENT_SERVICE_ENV=$'QUOTA_CONTACT_EMAIL=admin@example.com\nOTHER=1'; }
preflight_args
''' % ROOT
        out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout.split("\n")
        i = out.index("--quota-contact-email")
        self.assertEqual(out[i + 1], "admin@example.com")
        from usage_caps_api import preflight
        args = preflight.build_parser().parse_args(["--project", "hub-proj", "--quota-contact-email", "admin@example.com"])
        self.assertEqual(preflight.build_config(args)["quotas"]["contact_email"], "admin@example.com")

    def test_deploy_uses_an_immutable_version_tag_not_latest(self):                     # WS2-04
        with open(os.path.join(ROOT, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotRegex(text, r"\$\{SERVICE_NAME\}:latest")
        self.assertIn("IMAGE_TAG=", text)
        self.assertIn("image_summary.digest", text)
        self.assertTrue(re.search(r'IMAGE="\$\{PREBUILT_IMAGE:-.*:\$\{IMAGE_TAG\}\}"', text))


if __name__ == "__main__":
    unittest.main()
