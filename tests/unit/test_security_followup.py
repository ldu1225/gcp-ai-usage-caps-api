"""Regression tests of the security review follow-up (fix/security-hardening): the Low / Info items.

CD-03  `models:write` / `quotas:write` alone introduced a rule that suspends users (`on_violation: block_service`).
CD-04  `GET /v1/groups/discover` accepted any `customer_id` and returned member addresses to `caps:read` keys.
CD-06  A rate from the secondary FX source was accepted when it was merely positive.
CD-07  A failed Cloud Logging audit write was logged at DEBUG; CLI key changes and the pricing sync were not audited.
CD-08  Upstream error text was returned to the API client.
D-06   The `uid` was an unkeyed hash; UID_HASH_KEY makes it a keyed HMAC (opt-in), legacy values stay resolvable.
D-13   No central host allowlist for authenticated requests; `VERTEX_LOGGING_ENDPOINT` accepted any https host;
       identifier patterns accepted a trailing newline.
D-14   The container base image was referenced by tag.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import re
import unittest
from contextlib import redirect_stdout
from unittest import mock

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import LiveTestServer, build_test_app, make_test_config
from usage_caps_api import auth, cli, config, gcp as gcp_mod, identity
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import audit, pricing_sync, usage as usage_svc, usage_events, vertex_logging, webhooks
from usage_caps_api.tokengcp import StaticTokenGcp

ADMIN = "gcpai_boot_secret_1234567890"
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def key(app, *scopes: str) -> str:
    return auth.create_api_key(app.store, name="-".join(scopes), scopes=list(scopes))["key"]


class Cd03BlockAuthorityTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        self.app, self.gcp = build_test_app(cfg=make_test_config(), gcp=GovernanceFakeGcp())
        self.models = key(self.app, "models:read", "models:write")
        self.quotas = key(self.app, "quotas:read", "quotas:write")
        self.models_users = key(self.app, "models:write", "users:write")
        self.quotas_users = key(self.app, "quotas:write", "users:write")

    def assertForbidden(self, st, body):
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "forbidden")
        self.assertIn("users:write", body["error"]["message"])
        self.assertIn("block_service", body["error"]["message"])

    def test_models_write_alone_cannot_introduce_a_blocking_rule(self):
        rule = {"mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service"}
        with LiveTestServer(self.app) as srv:
            for path in ("/v1/model-rules/default", "/v1/users/dev%40company.com/model-rules"):
                st, body, _ = srv.request("PUT", path, token=self.models, body=rule)
                self.assertForbidden(st, body)
            st, got, _ = srv.request("GET", "/v1/model-rules/default", token=self.models)
            self.assertIsNone(got["rule"])                                  # nothing was stored
            # The same rule with `notify` needs no more than models:write.
            st, body, _ = srv.request("PUT", "/v1/model-rules/default", token=self.models,
                                      body=dict(rule, on_violation="notify"))
            self.assertEqual(st, 200, body)
            # notify -> block_service is the same step up.
            st, body, _ = srv.request("PUT", "/v1/model-rules/default", token=self.models, body=rule)
            self.assertForbidden(st, body)
            # With users:write as well (or admin) it is allowed.
            st, body, _ = srv.request("PUT", "/v1/model-rules/default", token=self.models_users, body=rule)
            self.assertEqual(st, 200, body)
            self.assertEqual(body["rule"]["on_violation"], "block_service")
            st, body, _ = srv.request("PUT", "/v1/users/dev%40company.com/model-rules", token=ADMIN, body=rule)
            self.assertEqual(st, 200, body)

    def test_existing_blocking_rule_stays_editable_with_the_endpoint_scope(self):
        rule = {"mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service"}
        with LiveTestServer(self.app) as srv:
            self.assertEqual(srv.request("PUT", "/v1/model-rules/default", token=ADMIN, body=rule)[0], 200)
            # DEF-B-20: widening a blocking deny_list requires users:write.
            st, body, _ = srv.request("PUT", "/v1/model-rules/default", token=self.models,
                                      body=dict(rule, models=["claude-*", "mistral-*"], note="wider"))
            self.assertForbidden(st, body)
            st, body, _ = srv.request("PUT", "/v1/model-rules/default", token=self.models_users,
                                      body=dict(rule, models=["claude-*", "mistral-*"], note="wider"))
            self.assertEqual(st, 200, body)
            self.assertEqual(body["rule"]["on_violation"], "block_service")
            self.assertEqual(body["rule"]["models"], ["claude-*", "mistral-*"])
            # Keeping / narrowing the blocking rule, relaxing to notify, and deleting stay allowed with models:write.
            st, body, _ = srv.request("PUT", "/v1/model-rules/default", token=self.models,
                                      body=dict(rule, models=["claude-*"], note="narrower"))
            self.assertEqual(st, 200, body)
            st, body, _ = srv.request("PUT", "/v1/model-rules/default", token=self.models,
                                      body=dict(rule, on_violation="notify"))
            self.assertEqual(st, 200, body)
            self.assertEqual(srv.request("DELETE", "/v1/model-rules/default", token=self.models)[0], 200)

    def test_deployment_default_block_service_counts_as_introducing_it(self):
        app, _ = build_test_app(cfg=make_test_config(models={"violation_action": "block_service"}),
                                gcp=GovernanceFakeGcp())
        models = key(app, "models:write")
        with LiveTestServer(app) as srv:
            body = {"mode": "deny_list", "models": ["claude-*"]}            # on_violation omitted -> block_service
            st, err, _ = srv.request("PUT", "/v1/model-rules/default", token=models, body=body)
            self.assertForbidden(st, err)
            st, ok, _ = srv.request("PUT", "/v1/model-rules/default", token=models,
                                    body=dict(body, on_violation="notify"))
            self.assertEqual(st, 200, ok)

    def test_quotas_write_alone_cannot_introduce_blocking_rate_limits(self):
        limits = {"limits": [{"model": "*", "rpm": 5}]}
        with LiveTestServer(self.app) as srv:
            path = "/v1/rate-limits/users/dev%40company.com"
            st, body, _ = srv.request("PUT", path, token=self.quotas, body=dict(limits, on_violation="block_service"))
            self.assertForbidden(st, body)
            st, body, _ = srv.request("PUT", path, token=self.quotas, body=limits)       # deployment default: notify
            self.assertEqual(st, 200, body)
            self.assertEqual(body["on_violation"], "notify")
            st, body, _ = srv.request("PUT", path, token=self.quotas_users,
                                      body=dict(limits, on_violation="block_service"))
            self.assertEqual(st, 200, body)
            # Once the user's rule blocks, quotas:write may keep changing the limits.
            st, body, _ = srv.request("PUT", path, token=self.quotas, body={"limits": [{"model": "*", "rpm": 9}]})
            self.assertEqual(st, 200, body)
            self.assertEqual(body["on_violation"], "block_service")
            self.assertEqual(body["limits"][0]["rpm"], 9)
            self.assertEqual(srv.request("DELETE", path, token=self.quotas)[0], 200)

    def test_group_model_rule(self):
        rule = {"mode": "deny_list", "models": ["claude-*"], "on_violation": "block_service"}
        with LiveTestServer(self.app) as srv:
            st, grp, _ = srv.request("POST", "/v1/groups", token=ADMIN,
                                     body={"id": "team-a", "name": "Team A", "members": ["dev@company.com"]})
            self.assertEqual(st, 201, grp)
            st, body, _ = srv.request("PUT", "/v1/groups/team-a/model-rules", token=self.models, body=rule)
            self.assertForbidden(st, body)
            st, body, _ = srv.request("PUT", "/v1/groups/team-a/model-rules", token=self.models_users, body=rule)
            self.assertEqual(st, 200, body)
            # DEF-B-20: adding an uncovered model pattern to a blocking deny_list requires users:write.
            st, body, _ = srv.request("PUT", "/v1/groups/team-a/model-rules", token=self.models,
                                      body=dict(rule, models=["mistral-*"]))
            self.assertForbidden(st, body)
            st, body, _ = srv.request("PUT", "/v1/groups/team-a/model-rules", token=self.models_users,
                                      body=dict(rule, models=["mistral-*"]))
            self.assertEqual(st, 200, body)
            # Non-widening note update stays allowed with models:write.
            st, body, _ = srv.request("PUT", "/v1/groups/team-a/model-rules", token=self.models,
                                      body=dict(rule, models=["mistral-*"], note="same-scope"))
            self.assertEqual(st, 200, body)


class Cd04GroupDiscoveryTests(unittest.TestCase):
    OWN = "C01234abc"

    def build(self, **hub):
        app, gcp = build_test_app(cfg=make_test_config(hub=hub) if hub else make_test_config())
        calls = []

        def groups(method, url, params, body):
            calls.append(dict(params or {}))
            return {"groups": [{"name": "groups/g222", "groupKey": {"id": "platform-eng@company.com"},
                                "displayName": "Platform Engineering"}]}
        gcp.rest_handlers.append((lambda m, u, p, b: u.endswith("cloudidentity.googleapis.com/v1/groups"), groups))
        gcp.rest_handlers.append((lambda m, u, p, b: "memberships:searchDirectGroups" in u, {"memberships": []}))
        gcp.rest_handlers.append((lambda m, u, p, b: "/groups/g222/memberships:searchTransitiveMemberships" in u,
                                  {"memberships": [{"preferredMemberKey": [{"id": "bob@company.com"}]},
                                                   {"preferredMemberKey": [{"id": "carol@company.com"}]}]}))
        gcp.rest_handlers.append((lambda m, u, p, b: "cloudresourcemanager.googleapis.com/v3/organizations/" in u,
                                  {"name": "organizations/123456789", "directoryCustomerId": self.OWN}))
        return app, calls

    def test_foreign_customer_id_is_refused_when_the_deployment_customer_is_pinned(self):
        app, calls = self.build(customer_id=self.OWN)
        with LiveTestServer(app) as srv:
            st, err, _ = srv.request("GET", "/v1/groups/discover?customer_id=C09999zzz", token=ADMIN)
            self.assertEqual(st, 403, err)
            self.assertEqual(err["error"]["code"], "forbidden")
            self.assertEqual(calls, [])                                     # refused before any directory call
            st, ok, _ = srv.request("GET", "/v1/groups/discover?customer_id=" + self.OWN, token=ADMIN)
            self.assertEqual(st, 200, ok)
            st, ok, _ = srv.request("GET", "/v1/groups/discover", token=ADMIN)
            self.assertEqual(st, 200, ok)
            self.assertEqual(ok["customer_id"], self.OWN)
            self.assertEqual([c.get("parent") for c in calls], ["customers/" + self.OWN] * 2)

    def test_foreign_customer_id_is_refused_when_the_organization_names_the_customer(self):
        app, calls = self.build(org_id="123456789")
        with LiveTestServer(app) as srv:
            st, err, _ = srv.request("GET", "/v1/groups/discover?customer_id=C09999zzz", token=ADMIN)
            self.assertEqual(st, 403, err)
            self.assertEqual(calls, [])
            st, ok, _ = srv.request("GET", "/v1/groups/discover?customer_id=" + self.OWN, token=ADMIN)
            self.assertEqual(st, 200, ok)

    def test_malformed_customer_id_is_a_bad_request(self):
        app, _ = self.build(customer_id=self.OWN)
        with LiveTestServer(app) as srv:
            for raw in ("invalid!!", "C01234abc%0Ax", "customers/C01234abc"):
                st, err, _ = srv.request("GET", "/v1/groups/discover?customer_id=" + raw, token=ADMIN)
                self.assertEqual(st, 400, raw)

    def test_member_addresses_need_users_write(self):
        app, _ = self.build(customer_id=self.OWN)
        reader = key(app, "caps:read")
        manager = key(app, "users:write")
        with LiveTestServer(app) as srv:
            st, low, _ = srv.request("GET", "/v1/groups/discover", token=reader)
            self.assertEqual(st, 200, low)                                  # the route keeps its scope
            row = low["data"][0]
            self.assertEqual(row["email"], "platform-eng@company.com")
            self.assertEqual(row["display_name"], "Platform Engineering")
            self.assertEqual(row["members"], [])                            # field kept, value empty
            self.assertEqual(row["member_count"], 2)
            self.assertNotIn("bob@company.com", json.dumps(low))
            for token in (manager, ADMIN):
                st, full, _ = srv.request("GET", "/v1/groups/discover", token=token)
                self.assertEqual(full["data"][0]["members"], ["bob@company.com", "carol@company.com"])

    def test_env_pins_the_customer(self):
        cfg = config.load_config({"PROJECT_ID": "test-ai-project", "CLOUD_IDENTITY_CUSTOMER_ID": self.OWN})
        self.assertEqual(cfg["hub"]["customer_id"], self.OWN)
        cfg = config.load_config({"PROJECT_ID": "test-ai-project", "CLOUD_IDENTITY_CUSTOMER_ID": "nope\n"})
        self.assertEqual(cfg["hub"]["customer_id"], "")


class Cd06FxSanityTests(unittest.TestCase):
    NOW = "2026-12-18T00:00:00Z"

    def test_bounds(self):
        self.assertIsNone(pricing_sync.fx_rate_problem(1400.0, None, self.NOW))
        self.assertIsNone(pricing_sync.fx_rate_problem(0.31, None, self.NOW))
        for bad in (0.0, -1.0, 1e-9, 1e12, float("nan"), float("inf"), "1400", None, True):
            self.assertIsNotNone(pricing_sync.fx_rate_problem(bad, None, self.NOW), bad)

    def test_change_band_against_the_stored_rate(self):
        prev = {"rate": 1400.0, "as_of": "2026-12-17T00:00:00Z"}
        self.assertIsNone(pricing_sync.fx_rate_problem(1450.0, prev, self.NOW))
        self.assertIsNone(pricing_sync.fx_rate_problem(2799.0, prev, self.NOW))
        self.assertEqual(pricing_sync.fx_rate_problem(14.0, prev, self.NOW), "change_too_large")
        self.assertEqual(pricing_sync.fx_rate_problem(140000.0, prev, self.NOW), "change_too_large")
        # A stored rate older than the band's age limit no longer pins the value.
        stale = {"rate": 1400.0, "as_of": "2026-06-01T00:00:00Z"}
        self.assertIsNone(pricing_sync.fx_rate_problem(14.0, stale, self.NOW))

    def _sync(self, served_rate: float, stored_rate: float | None):
        app, gcp = build_test_app(cfg=make_test_config(pricing={"fx_sources": ["https://fx.example.com/latest/USD"]}))
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if stored_rate is not None:
            def seed(doc):
                doc["fx"] = {"base": "USD", "rates": {"KRW": {"rate": stored_rate, "source": "cloud_billing_catalog",
                                                              "as_of": now}}, "updated_at": now}
                return doc
            app.store.mutate("pricing", seed)

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        opened = []

        def fake_open(url, headers=None, timeout=10, **_kw):
            del headers, timeout, _kw
            opened.append(url)
            return Resp(json.dumps({"rates": {"KRW": served_rate}}).encode("utf-8"))

        with mock.patch.object(config, "valid_https_url", return_value=True), \
                mock.patch.object(webhooks, "open_pinned_https", side_effect=fake_open), \
                LiveTestServer(app) as srv:
            st, pol, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN, body={"currency": "KRW"})
            self.assertEqual(st, 200, pol)
            with self.assertLogs("usage_caps_api.pricing_sync", level="INFO") as logs:
                pricing_sync.LOG.info("marker")
                st, res, _ = srv.request("POST", "/v1/internal/pricing/sync", token=ADMIN, body={})
            self.assertEqual(st, 200, res)
            st, entries, _ = srv.request("GET", "/v1/audit-logs?action=pricing.synced", token=ADMIN)
        self.assertEqual(opened, ["https://fx.example.com/latest/USD"])
        doc, _ = app.store.load("pricing", fresh=True)
        return res, (doc.get("fx") or {}).get("rates") or {}, logs, entries["data"]

    def test_implausible_secondary_rate_keeps_the_previous_one_and_warns(self):
        res, rates, logs, audits = self._sync(served_rate=14.0, stored_rate=1400.0)
        self.assertEqual(rates["KRW"]["rate"], 1400.0)
        self.assertEqual(rates["KRW"]["source"], "cloud_billing_catalog")
        self.assertEqual(res["fx_rejected"], [{"currency": "KRW", "source_host": "fx.example.com",
                                               "reason": "change_too_large"}])
        warned = [r for r in logs.records if r.levelname == "WARNING" and "rejected" in r.getMessage()]
        self.assertEqual(len(warned), 1)
        self.assertIn("KRW", warned[0].getMessage())
        self.assertEqual(audits[0]["details"]["fx_rejected"][0]["reason"], "change_too_large")

    def test_out_of_range_secondary_rate_is_not_stored_at_all(self):
        res, rates, _, _ = self._sync(served_rate=1e12, stored_rate=None)
        self.assertNotIn("KRW", rates)
        self.assertEqual(res["fx_rejected"][0]["reason"], "out_of_range")

    def test_plausible_secondary_rate_is_stored(self):
        res, rates, logs, _ = self._sync(served_rate=1450.0, stored_rate=1400.0)
        self.assertEqual(rates["KRW"]["rate"], 1450.0)
        self.assertEqual(rates["KRW"]["source"], "https://fx.example.com/latest/USD")
        self.assertEqual(res["fx_rejected"], [])
        self.assertFalse([r for r in logs.records if r.levelname == "WARNING" and "rejected" in r.getMessage()])


class Cd07AuditTests(unittest.TestCase):
    def setUp(self):
        audit.reset_warning_throttle()
        self.addCleanup(audit.reset_warning_throttle)

    def test_failed_cloud_logging_write_is_a_warning_without_the_entry(self):
        app, gcp = build_test_app(cfg=make_test_config())

        def boom(m, u, p, b):
            raise GcpError("denied", status=403, message="Permission logging.logEntries.create denied on s3cr3t")
        gcp.rest_handlers.append((lambda m, u, p, b: "entries:write" in u, boom))
        with LiveTestServer(app) as srv:
            with self.assertLogs("usage_caps_api.audit", level="DEBUG") as logs:
                st, created, _ = srv.request("POST", "/v1/admin/api-keys", token=ADMIN,
                                             body={"name": "portal-key", "scopes": ["usage:read"]})
                self.assertEqual(st, 201, created)                          # the request itself still succeeds
                st, _, _ = srv.request("DELETE", "/v1/admin/api-keys/" + created["id"], token=ADMIN)
                self.assertEqual(st, 200)
            st, page, _ = srv.request("GET", "/v1/audit-logs", token=ADMIN)
        warnings = [r for r in logs.records if r.levelname == "WARNING"]
        self.assertEqual(len(warnings), 1)                                  # throttled: one line per minute
        text = warnings[0].getMessage()
        self.assertIn("api_key.created", text)
        self.assertIn("denied", text)
        self.assertIn("403", text)
        for secret in ("portal-key", "s3cr3t", created["key"], created["id"]):
            self.assertNotIn(secret, text)
        self.assertEqual({e["action"] for e in page["data"]}, {"api_key.created", "api_key.revoked"})  # local buffer

    def test_throttle_reports_the_number_of_suppressed_failures(self):
        app, gcp = build_test_app(cfg=make_test_config())
        gcp.rest_handlers.append((lambda m, u, p, b: "entries:write" in u,
                                  lambda m, u, p, b: (_ for _ in ()).throw(GcpError("unavailable", status=503))))
        from usage_caps_api.services import base as svc_base
        ctx = svc_base.Ctx(app, app.config, None)
        with self.assertLogs("usage_caps_api.audit", level="WARNING") as logs:
            for _ in range(4):
                self.assertFalse(audit.write_audit(ctx, "test.action"))
            with mock.patch.object(audit, "WARN_INTERVAL_SECONDS", 0.0):
                audit.write_audit(ctx, "test.action")
        self.assertEqual(len(logs.records), 2)
        self.assertIn("suppressed_since_last_warning=3", logs.records[1].getMessage())

    def test_cli_key_changes_are_audited(self):
        app, gcp = build_test_app()
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(cli.main(["keys", "create", "--name", "cli-test", "--scopes", "usage:read"], app=app), 0)
        created = json.loads(buf.getvalue())
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["keys", "revoke", created["id"]], app=app), 0)
            self.assertEqual(cli.main(["keys", "list"], app=app), 0)        # reading is not audited
        doc, _ = app.store.load(audit.LOCAL_AUDIT_DOC, fresh=True)
        entries = doc["entries"]
        self.assertEqual([e["action"] for e in entries], ["api_key.created", "api_key.revoked"])
        for e in entries:
            self.assertEqual(e["actor"], "cli")
            self.assertEqual(e["auth_type"], "cli")
            self.assertEqual(e["target"], created["id"])
            self.assertNotIn(created["key"], json.dumps(e))
        self.assertEqual(entries[0]["details"]["name"], "cli-test")
        self.assertEqual(entries[0]["details"]["scopes"], ["usage:read"])
        cloud = [c for c in gcp.rest_calls if "entries:write" in c[1]]
        self.assertEqual(len(cloud), 2)
        self.assertNotIn(created["key"], json.dumps([c[3] for c in cloud]))

    def test_failed_cli_command_is_not_audited(self):
        app, _ = build_test_app()
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["keys", "revoke", "0123456789ab"], app=app), 1)
        doc, _ = app.store.load(audit.LOCAL_AUDIT_DOC, fresh=True)
        self.assertEqual(doc.get("entries") or [], [])

    def test_pricing_sync_is_audited(self):
        app, _ = build_test_app(cfg=make_test_config())
        with LiveTestServer(app) as srv:
            st, res, _ = srv.request("POST", "/v1/internal/pricing/sync", token=ADMIN, body={})
            self.assertEqual(st, 200, res)
            st, page, _ = srv.request("GET", "/v1/audit-logs?action=pricing.synced", token=ADMIN)
        self.assertEqual(len(page["data"]), 1)
        entry = page["data"][0]
        self.assertEqual(entry["actor"], "bootstrap-admin")
        self.assertEqual(entry["target"], "pricing")
        self.assertEqual(entry["details"]["models_synced"], res["models_synced"])
        self.assertEqual(entry["details"]["services_failed"], res["services_failed"])


class Cd08UpstreamMessageTests(unittest.TestCase):
    LEAK = "Policy for folders/998877 conflicts with constraint set by owner-secret@other-org.example"

    def setUp(self):
        self.app, self.gcp = build_test_app(
            cfg=make_test_config(quotas={"contact_email": "cloud-admin@company.com"}), gcp=GovernanceFakeGcp())

    def assertNoLeak(self, body):
        text = json.dumps(body)
        for part in ("998877", "owner-secret", "other-org", "conflicts with constraint"):
            self.assertNotIn(part, text)

    def test_org_policy_rejection_returns_a_fixed_message(self):
        real = self.gcp._orgpolicy

        def orgpolicy(method, url, params, body):
            if method in ("POST", "PATCH"):
                raise GcpError("invalid", status=400, message=self.LEAK, reason="INVALID_ARGUMENT")
            return real(method, url, params, body)
        self.gcp._orgpolicy = orgpolicy
        with LiveTestServer(self.app) as srv:
            with self.assertLogs("usage_caps_api.model_access", level="WARNING") as logs:
                st, err, _ = srv.request("PUT", "/v1/model-access/projects/test-ai-project", token=ADMIN,
                                         body={"mode": "deny_list", "models": ["claude-test-sonnet"]})
            self.assertEqual(st, 422, err)
            self.assertEqual(err["error"]["code"], "unprocessable")
            self.assertIn("INVALID_ARGUMENT", err["error"]["message"])      # the status code is still reported
            self.assertNoLeak(err)
            self.assertIn("998877", logs.output[0])                         # the detail is in the server log
            self.assertNotIn("owner-secret@other-org.example", logs.output[0])   # with addresses scrubbed

            st, res, _ = srv.request("POST", "/v1/model-access/bulk-apply", token=ADMIN, body={
                "scopes": ["projects/test-ai-project"], "mode": "deny_list", "models": ["claude-test-sonnet"]})
            self.assertEqual(res["results"][0]["status"], "failed", res)
            self.assertEqual(res["results"][0]["error"], "unprocessable")
            self.assertNoLeak(res)

    def test_unclassified_upstream_failure_in_bulk_apply_is_reported_by_code(self):
        from usage_caps_api.services import model_access

        def boom(*a, **k):
            raise GcpError("unavailable", status=503, message=self.LEAK)
        with mock.patch.object(model_access, "apply_policy", side_effect=boom), LiveTestServer(self.app) as srv:
            st, res, _ = srv.request("POST", "/v1/model-access/bulk-apply", token=ADMIN, body={
                "scopes": ["projects/test-ai-project"], "mode": "deny_list", "models": ["claude-test-sonnet"]})
        self.assertEqual(res["results"][0]["status"], "failed", res)
        self.assertEqual(res["results"][0]["error"], "unavailable")
        self.assertNoLeak(res)

    def test_quota_rejection_returns_a_fixed_message(self):
        self.gcp.add_quota("test-ai-project", "GenerateContentRequestsPerMinutePerProjectPerModel",
                           "aiplatform.googleapis.com/generate_content_requests_per_minute_per_project_per_base_model",
                           [({"base_model": "gemini-test-pro", "region": "global"}, 1000)])
        real = self.gcp._quotas

        def quotas(method, url, params, body):
            if method in ("POST", "PATCH"):
                raise GcpError("invalid", status=400, message=self.LEAK, reason="FAILED_PRECONDITION")
            return real(method, url, params, body)
        self.gcp._quotas = quotas
        with LiveTestServer(self.app) as srv:
            rows = srv.request("GET", "/v1/projects/test-ai-project/rate-limits", token=ADMIN)[1]
            self.assertTrue(rows["data"], rows)
            body = {"project_id": "test-ai-project", "limit_id": rows["data"][0]["id"], "requested_value": 5000,
                    "justification": "Launch of internal coding assistant to 2,000 engineers"}
            st, err, _ = srv.request("POST", "/v1/quota-requests", token=ADMIN, body=body)
            self.assertEqual(st, 422, err)
            self.assertEqual(err["error"]["code"], "unprocessable")
            self.assertIn("FAILED_PRECONDITION", err["error"]["message"])
            self.assertNoLeak(err)

    def test_reason_suffix_only_for_code_like_reasons(self):
        self.assertEqual(gcp_mod.upstream_reason_suffix(GcpError("invalid", reason="INVALID_ARGUMENT")),
                         " (INVALID_ARGUMENT)")
        for reason in ("", "two words", "a,b", "x" * 80, "projects/secret"):
            self.assertEqual(gcp_mod.upstream_reason_suffix(GcpError("invalid", reason=reason)), "")


class D06UidKeyTests(unittest.TestCase):
    KEY = "k" * 40

    def setUp(self):
        self.addCleanup(identity.configure)

    def test_default_uid_is_unchanged(self):
        identity.configure()
        # Value fixed by the released algorithm: stored directories and header labels depend on it.
        self.assertEqual(identity.uid_for("Dev@Company.com"), identity.legacy_uid_for("dev@company.com"))
        import hashlib
        self.assertEqual(identity.uid_for("dev@company.com"),
                         hashlib.sha256(b"dev@company.comgcp-ai-caps-uid-v1").hexdigest()[:16])
        self.assertEqual(identity.uid_candidates("dev@company.com"), (identity.uid_for("dev@company.com"),))

    def test_keyed_uid_differs_per_key_and_is_not_the_legacy_value(self):
        identity.configure(uid_hash_key=self.KEY)
        a = identity.uid_for("dev@company.com")
        self.assertRegex(a, r"\A[0-9a-f]{16}\Z")
        self.assertNotEqual(a, identity.legacy_uid_for("dev@company.com"))
        self.assertEqual(a, identity.uid_for(" DEV@company.com "))
        identity.configure(uid_hash_key="z" * 40)
        self.assertNotEqual(a, identity.uid_for("dev@company.com"))

    def test_short_key_is_ignored_with_a_warning(self):
        with self.assertLogs("usage_caps_api.identity", level="WARNING") as logs:
            identity.configure(uid_hash_key="short")
        self.assertEqual(identity.uid_for("dev@company.com"), identity.legacy_uid_for("dev@company.com"))
        self.assertNotIn("short", logs.output[0])

    def test_app_reads_the_key_and_legacy_labels_still_resolve(self):
        from usage_caps_api.app import App
        from usage_caps_api.services import base as svc_base
        from usage_caps_api.store import DocStore, MemoryBackend
        store = DocStore(MemoryBackend())
        legacy = identity.legacy_uid_for("dev@company.com")
        store.mutate("user_directory", lambda d: d.update(uids={legacy: "dev@company.com"}))   # written before the key
        app = App(environ={"UID_HASH_KEY": self.KEY}, cfg=make_test_config(), gcp=GovernanceFakeGcp(), store=store)
        ctx = svc_base.Ctx(app, app.config, None)
        keyed = identity.uid_for("dev@company.com")
        self.assertNotEqual(keyed, legacy)
        usage_svc.remember_people(ctx, {"new@company.com"})
        directory = usage_svc.user_directory(ctx, extra={"dev@company.com"})
        self.assertEqual(usage_svc.resolve_user_label(legacy, directory), "dev@company.com")
        self.assertEqual(usage_svc.resolve_user_label(keyed, directory), "dev@company.com")
        self.assertEqual(usage_svc.resolve_user_label(identity.uid_for("new@company.com"), directory),
                         "new@company.com")
        self.assertEqual(usage_svc.resolve_user_label(identity.legacy_uid_for("new@company.com"), directory),
                         "new@company.com")
        # Another App without the key goes back to the legacy value (the setting is per process).
        App(environ={}, cfg=make_test_config(), gcp=GovernanceFakeGcp(), store=DocStore(MemoryBackend()))
        self.assertEqual(identity.uid_for("dev@company.com"), legacy)


class D13HostAllowlistTests(unittest.TestCase):
    def test_allowed_and_refused_urls(self):
        for url in ("https://logging.googleapis.com/v2/entries:list",
                    "https://us-central1-aiplatform.googleapis.com/v1beta1/x",
                    "https://aiplatform-myendpoint.p.googleapis.com/v1/x",
                    "https://www.googleapis.com/oauth2/v1/certs",
                    "https://storage.googleapis.com:443/storage/v1/b"):
            self.assertTrue(gcp_mod.api_url_allowed(url, {}), url)
        for url in ("http://logging.googleapis.com/v2/x",
                    "https://logging.googleapis.com.evil.example/v2/x",
                    "https://evilgoogleapis.com/x",
                    "https://googleapis.com/x",
                    "https://logging.googleapis.com@evil.example/x",
                    "https://user:pw@logging.googleapis.com/x",
                    "https://logging.googleapis.com:8443/x",
                    "https://evil.example/logging.googleapis.com",
                    "https://169.254.169.254/computeMetadata/v1/",
                    "https://metadata.google.internal/x",
                    "https://localhost/x", "http://localhost:8085/x",
                    "https://logging.googleapis.com/v2/x\n",
                    "https://logging.googleapis.com\\@evil.example/x",
                    "ftp://logging.googleapis.com/x", "//logging.googleapis.com/x", "", None):
            self.assertFalse(gcp_mod.api_url_allowed(url, {}), url)

    def test_extra_hosts_are_an_explicit_opt_in(self):
        env = {"GCP_API_EXTRA_HOSTS": "localhost, logging.internal.example"}
        self.assertTrue(gcp_mod.api_url_allowed("http://localhost:8085/v1/x", env))        # emulator
        self.assertTrue(gcp_mod.api_url_allowed("https://logging.internal.example:8443/v2/x", env))
        self.assertFalse(gcp_mod.api_url_allowed("http://logging.internal.example/v2/x", env))   # http: loopback only
        self.assertFalse(gcp_mod.api_url_allowed("https://other.example/v2/x", env))
        self.assertFalse(gcp_mod.api_url_allowed("https://sub.logging.internal.example/x", env))  # exact names

    def test_gcp_request_refuses_before_touching_credentials(self):
        client = gcp_mod.Gcp(max_workers=1)
        with mock.patch.object(gcp_mod.Gcp, "auth_headers", side_effect=AssertionError("credentials used")) as creds, \
                self.assertLogs("usage_caps_api.gcp", level="ERROR"):
            with self.assertRaises(GcpError) as caught:
                client.request("GET", "https://attacker.example/v1beta1/projects/p:fetch", quota_project="p")
        self.assertEqual(caught.exception.kind, "invalid")
        creds.assert_not_called()

    def test_static_token_client_refuses_before_sending_the_token(self):
        client = StaticTokenGcp("tok-123", environ={}, gcloud_bin="")
        with mock.patch.object(client, "_opener") as opener, self.assertLogs("usage_caps_api.gcp", level="ERROR"):
            with self.assertRaises(GcpError):
                client.request("GET", "https://attacker.example/v1/a", quota_project="")
        opener.open.assert_not_called()

    def test_vertex_logging_endpoint(self):
        ok = ("https://aiplatform.googleapis.com/v1beta1", "https://us-central1-aiplatform.googleapis.com/v1beta1",
              "https://asia-northeast3-aiplatform.googleapis.com/v1beta1",
              "https://aiplatform-psc1.p.googleapis.com/v1beta1")
        bad = ("https://attacker.example/v1beta1", "https://aiplatform.googleapis.com.attacker.example/v1beta1",
               "http://aiplatform.googleapis.com/v1beta1", "https://aiplatform.googleapis.com/v1beta1\n",
               "https://aiplatform.googleapis.com:8443/v1beta1", "https://logging.googleapis.com/v1beta1",
               "https://aiplatform.googleapis.com/v1", "https://x@aiplatform.googleapis.com/v1beta1", None)
        for url in ok:
            self.assertTrue(config.valid_vertex_logging_endpoint(url, {}), url)
        for url in bad:
            self.assertFalse(config.valid_vertex_logging_endpoint(url, {}), url)
        env = {"GCP_API_EXTRA_HOSTS": "localhost"}
        self.assertTrue(config.valid_vertex_logging_endpoint("http://localhost:8085/v1beta1", env))
        self.assertFalse(config.valid_vertex_logging_endpoint("http://localhost:8085/v1beta1", {}))

    def test_env_endpoint_outside_the_api_host_is_ignored_with_a_warning(self):
        with self.assertLogs("usage_caps_api.config", level="WARNING") as logs:
            cfg = config.load_config({"PROJECT_ID": "test-ai-project",
                                      "VERTEX_LOGGING_ENDPOINT": "https://attacker.example/v1beta1"})
        self.assertEqual(cfg["caps"]["vertex_logging_endpoint"], "https://aiplatform.googleapis.com/v1beta1")
        self.assertTrue(any("VERTEX_LOGGING_ENDPOINT" in line for line in logs.output))
        cfg = config.load_config({"PROJECT_ID": "test-ai-project",
                                  "VERTEX_LOGGING_ENDPOINT": "https://us-central1-aiplatform.googleapis.com/v1beta1"})
        self.assertEqual(cfg["caps"]["vertex_logging_endpoint"], "https://us-central1-aiplatform.googleapis.com/v1beta1")

    def test_configured_endpoint_outside_the_api_host_falls_back_to_the_default(self):
        class Ctx:
            config = {"caps": {"vertex_logging_endpoint": "https://attacker.example/v1beta1"}}
        self.assertEqual(vertex_logging._endpoint(Ctx()), vertex_logging.V1BETA1)
        Ctx.config = {"caps": {"vertex_logging_endpoint": "https://us-central1-aiplatform.googleapis.com/v1beta1/"}}
        self.assertEqual(vertex_logging._endpoint(Ctx()), "https://us-central1-aiplatform.googleapis.com/v1beta1")

    def test_identifier_patterns_reject_a_trailing_newline(self):
        from usage_caps_api import schema, store, timeutil
        from usage_caps_api.services import (groups, model_registry, operations, quotas, scope as scope_svc,
                                             usage_facts, wtu)
        cases = [
            (config.PROJECT_RE, "my-project-1"), (config.DATASET_RE, "ai_audit"), (config.TABLE_RE, "table_1"),
            (config.SCOPE_ID_RE, "123456"), (config.LOCATION_RE, "us-central1"), (config.LOG_NAME_RE, "a%2Fb"),
            (config.MODEL_ID_RE, "gemini-test-pro"), (config.CURRENCY_RE, "KRW"),
            (config.ACCOUNT_RE, "0A1B2C-3D4E5F-6A7B8C"), (config.DENY_POLICY_ID_RE, "gcp-ai-caps-managed"),
            (config.COLUMN_SEGMENT_RE, "col_a"), (identity.EMAIL_RE, "dev@company.com"),
            (identity.WORKFORCE_RE, "principal://iam.googleapis.com/locations/global/workforcePools/pool-1/subject/a"),
            (auth.KEY_ID_RE, "0123456789ab"), (store.NAME_RE, "user_caps"), (timeutil.DATE_RE, "2026-12-18"),
            (timeutil.TZ_RE, "Asia/Seoul"), (timeutil.RESET_TIME_RE, "09:30"), (schema.FILTER_PROJECT_RE, "proj-1"),
            (groups.GROUP_ID_RE, "team-a"), (groups._GROUP_EMAIL_RE, "team@company.com"),
            (groups._CUSTOMER_ID_RE, "C01234abc"), (model_registry.PUBLISHER_RE, "anthropic"),
            (model_registry.MODEL_ID_RE, "claude-test-sonnet"), (model_registry.PATTERN_RE, "claude-*"),
            (model_registry.RESOURCE_RE, "publishers/google/models/gemini-test-pro"),
            (operations.OPERATION_ID_RE, "op_0123456789abcdef"), (quotas.REQUEST_ID_RE, "qr_0123456789abcdef"),
            (quotas.LIMIT_ID_RE, "rl_0123456789abcdef"), (webhooks.WEBHOOK_ID_RE, "wh_0123456789ab"),
            (scope_svc._FOLDER_RE, "folders/123"), (scope_svc._NUMBER_RE, "projects/123"),
            (usage_facts.EXPORT_ID_RE, "usage-facts-hourly-2026-12-18"), (wtu._LOCATION_RE, "global"),
            (usage_svc._SAFE_MODEL_RE, "gemini-test-pro"), (usage_svc._ORIGIN_ID_RE, "origin_1"),
            (usage_svc._QUOTA_VALUE_RE, "INCLUDED"),
        ]
        for pattern, good in cases:
            self.assertTrue(pattern.match(good), (pattern.pattern, good))
            self.assertFalse(pattern.match(good + "\n"), pattern.pattern)

    def test_validators_reject_a_trailing_newline(self):
        self.assertTrue(config.valid_project("my-project-1"))
        self.assertFalse(config.valid_project("my-project-1\n"))


class D14BaseImageTests(unittest.TestCase):
    def test_base_image_is_pinned_by_digest(self):
        with open(os.path.join(ROOT, "Dockerfile"), encoding="utf-8") as fh:
            froms = [line.strip() for line in fh if line.strip().upper().startswith("FROM ")]
        self.assertEqual(len(froms), 1)
        self.assertRegex(froms[0], r"\AFROM python:3\.12-slim@sha256:[0-9a-f]{64}\Z")


if __name__ == "__main__":
    unittest.main()
