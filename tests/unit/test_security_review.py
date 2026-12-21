"""Regression tests of the enterprise security review (fix/security-hardening).

SR-01  A deeply nested JSON body made the parser raise RecursionError: HTTP 500 and a stack trace in the log.
SR-02  The audit entry of a new webhook held the full URL. Audit entries are readable with `caps:read`, webhooks only
       with `admin`, and webhook URLs of chat / automation services carry their credential in the path or query.
SR-03  (CD-02) `/v1/internal/usage-event` suspended a user on the content of the pushed message alone: a forged message
       from the push identity (or from anybody who may publish to the topic) suspended any user.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import unittest
from unittest import mock

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import (FakeOidcVerifier, LiveTestServer, build_test_app, make_inference_entry,
                                make_test_config, make_vertex_entry)
from usage_caps_api import auth, config, httpkit
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import usage_events, webhooks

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
        import urllib.error
        import urllib.request
        # Keep LiveTestServer inside assertLogs so server shutdown joins the handler thread before checking records.
        with self.assertLogs("usage_caps_api.http", level="INFO") as logs:
            with LiveTestServer(app) as srv:
                srv.httpd.daemon_threads = False
                req = urllib.request.Request(srv.base_url + "/v1/caps/policy", data=raw, method="PUT",
                                             headers={"Authorization": "Bearer " + ADMIN,
                                                      "Content-Type": "application/json"})
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    urllib.request.urlopen(req, timeout=10)
                body = json.loads(caught.exception.read().decode("utf-8"))
        self.assertEqual(caught.exception.code, 400)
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


PUSH_SA = "pubsub-push@test-ai-project.iam.gserviceaccount.com"
PUSH_TOKEN = "push.oidc.token"
EVENT = "/v1/internal/usage-event"


def push(entry: dict) -> dict:
    return {"message": {"data": base64.b64encode(json.dumps(entry).encode("utf-8")).decode("ascii"),
                        "messageId": "1"}}


class Sr03UsageEventConfirmationTests(unittest.TestCase):
    """The Pub/Sub push identity holds `internal:pubsub` only; it may not block users (403 on the block endpoint)."""

    def setUp(self):
        usage_events.reset()
        self.hooks = []

        def sender(url, raw, headers):
            self.hooks.append(json.loads(raw.decode("utf-8")))
            return 200

        cfg = make_test_config(models={"violation_action": "block_service"},
                               auth={"oidc_allowed_service_accounts": [PUSH_SA],
                                     "oidc_internal_service_accounts": [PUSH_SA]})
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp(), webhook_sender=sender,
                                            verifier=FakeOidcVerifier({PUSH_TOKEN: PUSH_SA}))

        def add_hook(doc):
            doc["webhooks"] = [{"id": "wh_000000000001", "name": "portal", "url": "https://portal.example.com/hook",
                                "events": list(webhooks.SUPPORTED_EVENTS), "enabled": True, "secret": "whsec_test"}]
            return doc
        self.app.store.mutate("webhooks", add_hook)

    def denied(self) -> set:
        out = set()
        for pol in self.gcp.deny_policies.values():
            for rule in pol.get("rules") or []:
                out |= set((rule.get("denyRule") or {}).get("deniedPrincipals") or [])
        return out

    def status_of(self, srv, email: str) -> str:
        return srv.request("GET", "/v1/caps/users/" + email.replace("@", "%40"), token=ADMIN)[1]["status"]

    def events(self, name: str) -> list:
        return [h for h in self.hooks if h["event"] == name]

    def deny_claude(self, srv, **extra):
        st, rule, _ = srv.request("PUT", "/v1/model-rules/default", token=ADMIN,
                                  body=dict({"mode": "deny_list", "models": ["claude-*"]}, **extra))
        self.assertEqual(st, 200, rule)
        self.assertEqual(rule["rule"]["on_violation"], "block_service")

    def test_push_identity_cannot_block_directly(self):
        with LiveTestServer(self.app) as srv:
            st, _, _ = srv.request("POST", "/v1/users/victim%40company.com/block", token=PUSH_TOKEN, body={})
            self.assertEqual(st, 403)

    def test_forged_entry_does_not_suspend_and_is_redelivered_then_notified_once(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            forged = make_inference_entry("victim@company.com", model="claude-test-sonnet", insert_id="forged-1")
            self.assertEqual(self.gcp.log_entries, [])                  # Cloud Logging never saw this request
            st, body, hdrs = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
            self.assertEqual(st, 429, body)                             # held: Pub/Sub redelivers
            self.assertEqual(hdrs.get("Retry-After"), str(usage_events.CONFIRM_RETRY_AFTER))
            self.assertEqual(self.denied(), set())
            self.assertNotEqual(self.status_of(srv, "victim@company.com"), "blocked")
            self.assertEqual(self.events("user.model_violation"), [])
            self.assertEqual(self.events("user.blocked"), [])

            # Past the grace period the violation is reported, without a suspension, once per user/model/day.
            with mock.patch.object(usage_events, "CONFIRM_GRACE", dt.timedelta(0)):
                st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
                self.assertEqual(st, 200, ack)
                self.assertNotEqual(ack["action"], "model_violation_blocked")
                for n in range(2, 5):
                    more = make_inference_entry("victim@company.com", model="claude-test-sonnet",
                                                insert_id="forged-%d" % n)
                    st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(more))
                    self.assertEqual(st, 200, ack)
            self.assertEqual(self.denied(), set())
            self.assertNotEqual(self.status_of(srv, "victim@company.com"), "blocked")
            self.assertEqual(self.events("user.blocked"), [])
            viol = self.events("user.model_violation")
            self.assertEqual(len(viol), 1)
            self.assertEqual(viol[0]["data"]["action"], "notify")
            self.assertIn("not confirmed", viol[0]["data"]["action_note"])

    def test_old_forged_entry_is_not_retried_forever(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
            forged = make_inference_entry("victim@company.com", model="claude-test-sonnet", insert_id="old-1", ts=old)
            st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
            self.assertEqual(st, 200, ack)
            self.assertEqual(self.denied(), set())

    def test_genuine_entry_still_suspends_in_real_time(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            real = make_inference_entry("dev@company.com", model="claude-test-sonnet", insert_id="real-1")
            self.gcp.log_entries.append(real)
            st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(real))
            self.assertEqual(st, 200, ack)
            self.assertEqual(ack["action"], "model_violation_blocked")
            self.assertTrue(any("dev@company.com" in p for p in self.denied()))
            self.assertEqual(self.status_of(srv, "dev@company.com"), "blocked")
            viol = self.events("user.model_violation")
            self.assertEqual(len(viol), 1)
            self.assertEqual(viol[0]["data"]["action"], "block_service")
            self.assertEqual(len(self.events("user.blocked")), 1)
            # The read-back names the log, the insertId and the project of the pushed entry.
            reads = [c for c in self.gcp.rest_calls if "entries:list" in c[1] and "insertId" in str((c[3] or {}).get("filter"))]
            self.assertEqual(len(reads), 1)
            self.assertIn('insertId=("real-1")', reads[0][3]["filter"])
            self.assertEqual(reads[0][3]["resourceNames"], ["projects/test-ai-project"])

    def test_entry_delivered_before_cloud_logging_returns_it_suspends_on_redelivery(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            real = make_inference_entry("dev@company.com", model="claude-test-sonnet", insert_id="late-1")
            st, _, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(real))
            self.assertEqual(st, 429)
            self.gcp.log_entries.append(real)                           # now queryable
            st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(real))
            self.assertEqual(ack["action"], "model_violation_blocked")
            self.assertTrue(any("dev@company.com" in p for p in self.denied()))

    def test_real_insert_id_with_forged_person_or_model_does_not_suspend(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            stored = make_inference_entry("dev@company.com", model="gemini-test-pro", insert_id="real-2")
            self.gcp.log_entries.append(stored)
            other_person = make_inference_entry("victim@company.com", model="claude-test-sonnet", insert_id="real-2")
            other_model = make_inference_entry("dev@company.com", model="claude-test-sonnet", insert_id="real-2")
            with mock.patch.object(usage_events, "CONFIRM_GRACE", dt.timedelta(0)):
                for forged in (other_person, other_model):
                    usage_events.reset()
                    st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
                    self.assertEqual(st, 200, ack)
                    self.assertNotEqual(ack["action"], "model_violation_blocked")
            self.assertEqual(self.denied(), set())
            self.assertEqual(self.events("user.blocked"), [])

    def test_entry_of_another_log_or_project_is_not_a_confirmation(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            forged = make_inference_entry("victim@company.com", model="claude-test-sonnet", insert_id="x-1")
            elsewhere = dict(forged, logName="projects/attacker-project/logs/businessaicode.googleapis.com%2Finference_response")
            custom = dict(forged, logName="projects/test-ai-project/logs/my-own-log")
            self.gcp.rest_handlers.append((lambda m, u, p, b: "entries:list" in u and "insertId" in str((b or {}).get("filter")),
                                           {"entries": [elsewhere, custom]}))
            st, _, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
            self.assertEqual(st, 429)
            self.assertEqual(self.denied(), set())

    def test_entry_without_insert_id_or_with_filter_characters_is_never_confirmed(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            for iid in (None, 'a" OR insertId!="', "a b", "x" * 300):
                forged = make_inference_entry("victim@company.com", model="claude-test-sonnet", insert_id=iid)
                self.gcp.log_entries.append(forged)                     # even if the fake log "has" it
                st, _, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
                self.assertEqual(st, 429, iid)
            self.assertEqual(self.denied(), set())
            self.assertFalse([c for c in self.gcp.rest_calls
                              if "entries:list" in c[1] and "insertId" in str((c[3] or {}).get("filter"))])

    def test_cloud_logging_failure_holds_the_event(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            real = make_inference_entry("dev@company.com", model="claude-test-sonnet", insert_id="real-3")
            self.gcp.log_entries.append(real)

            def boom(m, u, p, b):
                raise GcpError("unavailable", status=503, message="backend error")
            self.gcp.rest_handlers.append((lambda m, u, p, b: "entries:list" in u and "insertId" in str((b or {}).get("filter")), boom))
            st, _, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(real))
            self.assertEqual(st, 429)
            self.assertEqual(self.denied(), set())
            self.gcp.rest_handlers.pop()
            st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(real))
            self.assertEqual(ack["action"], "model_violation_blocked")

    def test_rate_limit_counts_confirmed_entries_only(self):
        with LiveTestServer(self.app) as srv:
            st, rule, _ = srv.request("PUT", "/v1/model-rules/default", token=ADMIN, body={
                "mode": "unrestricted", "limits": [{"model": "*", "rpm": 3}]})
            self.assertEqual(st, 200, rule)
            # Forged burst for the victim: nothing of it is in Cloud Logging.
            for n in range(5):
                forged = make_inference_entry("victim@company.com", insert_id="burst-%d" % n)
                st, _, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
                self.assertIn(st, (200, 429))
            self.assertEqual(self.denied(), set())
            # One real request of the victim plus the forged burst is still one request per minute.
            one = make_inference_entry("victim@company.com", insert_id="genuine-0")
            self.gcp.log_entries.append(one)
            with mock.patch.object(usage_events, "CONFIRM_GRACE", dt.timedelta(0)):
                st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(one))
            self.assertEqual(st, 200, ack)
            self.assertNotEqual(ack["action"], "model_violation_blocked")
            self.assertEqual(self.denied(), set())
            # A genuine burst of another user is blocked in real time.
            acks = []
            for n in range(4):
                real = make_inference_entry("dev@company.com", insert_id="dev-%d" % n)
                self.gcp.log_entries.append(real)
                acks.append(srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(real))[1].get("action"))
            self.assertEqual(acks[:3], ["under_cap", "under_cap", "model_violation_blocked"], acks)
            self.assertTrue(any("dev@company.com" in p for p in self.denied()))
            self.assertFalse(any("victim@company.com" in p for p in self.denied()))

    def test_gemini_platform_entry_is_confirmed_in_its_own_log(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            forged = make_vertex_entry(model="claude-test-sonnet", publisher="anthropic", user="victim@company.com",
                                       insert_id="vx-forged", claude={"input_tokens": 10, "output_tokens": 5})
            st, _, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
            self.assertEqual(st, 429)
            real = make_vertex_entry(model="claude-test-sonnet", publisher="anthropic", user="dev@company.com",
                                     insert_id="vx-real", claude={"input_tokens": 10, "output_tokens": 5})
            self.gcp.log_entries.append(real)
            st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(real))
            self.assertEqual(ack["action"], "model_violation_blocked", ack)
            self.assertTrue(any("dev@company.com" in p for p in self.denied()))
            self.assertFalse(any("victim@company.com" in p for p in self.denied()))

    def test_read_back_budget_caps_cloud_logging_reads(self):
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            with mock.patch.object(usage_events, "CONFIRM_READS_PER_MINUTE", 3):
                for n in range(8):
                    forged = make_inference_entry("victim%d@company.com" % n, model="claude-test-sonnet",
                                                  insert_id="flood-%d" % n)
                    st, _, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(forged))
                    self.assertEqual(st, 429)
            reads = [c for c in self.gcp.rest_calls
                     if "entries:list" in c[1] and "insertId" in str((c[3] or {}).get("filter"))]
            self.assertEqual(len(reads), 3)
            self.assertEqual(self.denied(), set())

    def test_caller_that_may_block_users_is_not_read_back(self):
        # users:write / admin can call POST /v1/users/{email}/block anyway: no escalation, behaviour unchanged.
        with LiveTestServer(self.app) as srv:
            self.deny_claude(srv)
            bad = make_inference_entry("dev@company.com", model="claude-test-sonnet", insert_id="adm-1")
            st, ack, _ = srv.request("POST", EVENT, token=ADMIN, body=push(bad))
            self.assertEqual(ack["action"], "model_violation_blocked")

    def test_notify_rule_needs_no_read_back(self):
        with LiveTestServer(self.app) as srv:
            st, rule, _ = srv.request("PUT", "/v1/model-rules/default", token=ADMIN, body={
                "mode": "deny_list", "models": ["claude-*"], "on_violation": "notify"})
            self.assertEqual(st, 200, rule)
            bad = make_inference_entry("dev@company.com", model="claude-test-sonnet", insert_id="n-1")
            st, ack, _ = srv.request("POST", EVENT, token=PUSH_TOKEN, body=push(bad))
            self.assertEqual(st, 200, ack)
            self.assertEqual(len(self.events("user.model_violation")), 1)
            self.assertFalse([c for c in self.gcp.rest_calls
                              if "entries:list" in c[1] and "insertId" in str((c[3] or {}).get("filter"))])


if __name__ == "__main__":
    unittest.main()
