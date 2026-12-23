"""Unit and end-to-end HTTP tests for v1.10.2 Enterprise B portal contracts, scope escalation, and Python SDK.

Covers:
1. Scope escalation & SR-03 bypass prevention (`caps.put_user_cap`, `caps.delete_user_cap`,
   `groups.put_group_cap`, `groups.delete_group_cap` requiring `users:write` for incoming/existing block/allow).
2. Zero-usage group member cap resolution & unlimited `utilization_pct=None`.
3. Scoped `GET /v1/users/{email}/quota-status?project=<P>` (both `personal_cap` and `wtu.pools`).
4. Unmanaged `?project=<unknown>` consistency (403 forbidden on `/v1/caps/users`, `/v1/quota-requests`, exports).
5. Strict `GET /v1/usage/exports` date parsing, project-scoped `X-Usage-Export-Id`, and `X-Usage-Export-Warning`.
6. Chargeback `fresh=true` forwarding and `None` (not `0.0`) rollups when all rows have unknown pricing.
7. Cap requests (protected SA early 409, approve replay shape, reject/cancel zero-write replay, caller-scoped
   `decision_idempotency_key`) and `POST /v1/caps/policy/preview` honoring `if_policy_revision`.
8. Enterprise B Python SDK (`examples/python/caps_client.py`): `X-Serverless-Authorization`, NDJSON streaming,
   `paginate` headers/`max_pages`/cursor-progress guard, `CapsApiError.request_id`, safe transient retries, and
   all v1.9-v1.10.2 portal helper wrappers.
"""

from __future__ import annotations

import datetime as dt
import email.message
import importlib.util
import io
import json
import os
import unittest
from unittest import mock
import urllib.error

import yaml

from tests.unit.sa_caps_support import ALICE, APP, BOB, CONFIRM, HUB, PLATFORM, RUNTIME, TEAM, Env
from tests.unit.support import (
    FakeGcp,
    LiveTestServer,
    build_test_app,
    make_inference_entry,
    make_test_config,
    make_vertex_entry,
)
from usage_caps_api import auth, config
from usage_caps_api.httpkit import ApiError, RawResponse, iso_z
from usage_caps_api.services import (
    base as svc_base,
    cap_requests,
    caps,
    chargeback,
    groups,
    policy_preview,
    quotas,
    usage_facts,
    user_quota,
)

ADMIN = "gcpai_boot_secret_1234567890"
UTC = dt.timezone.utc


def _load_caps_client():
    sdk_path = os.path.join(config.repo_root(), "examples", "python", "caps_client.py")
    spec = importlib.util.spec_from_file_location("caps_client_sdk_v1102", sdk_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


SDK = _load_caps_client()


def _q(email_str: str) -> str:
    return email_str.replace("@", "%40")


def _ctx(app, params=None, path_params=None, body=None, scopes=None, headers=None, caller_id="admin"):
    caller = auth.Caller(caller_id, caller_id, "api_key", frozenset(scopes or auth.ALL_SCOPES), "key:" + caller_id)
    return svc_base.Ctx(app, app.config, caller, params=params, path_params=path_params, body=body, headers=headers)


class ScopeEscalationTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.addCleanup(self.env.close)
        self.srv = LiveTestServer(self.env.app)
        self.srv.__enter__()
        self.addCleanup(self.srv.__exit__, None, None, None)
        self.k_caps_w = auth.create_api_key(self.env.store, name="caps-only", scopes=["caps:write", "caps:read"])["key"]
        self.k_both = auth.create_api_key(
            self.env.store, name="caps-and-users", scopes=["caps:write", "caps:read", "users:write"]
        )["key"]
        self.k_read = auth.create_api_key(self.env.store, name="caps-read", scopes=["caps:read"])["key"]

    def test_user_cap_block_and_allow_require_users_write(self):
        # 1) Incoming type=block and type=allow rejected for caps:write-only
        for rtype in ("block", "allow"):
            st, body, _ = self.srv.request(
                "PUT", "/v1/caps/users/%s" % _q(ALICE), token=self.k_caps_w, body={"type": rtype}
            )
            self.assertEqual(st, 403, (rtype, body))
            self.assertEqual(body["error"]["code"], "insufficient_scope")
        self.assertEqual(self.env.denied(), {})

        # 2) Incoming type=limit works with caps:write-only, and DELETE of limit rule works too
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/users/%s" % _q(ALICE), token=self.k_caps_w, body={"type": "limit", "cost_cap": 25.0}
        )
        self.assertEqual(st, 200, body)
        st, body, _ = self.srv.request("DELETE", "/v1/caps/users/%s" % _q(ALICE), token=self.k_caps_w)
        self.assertEqual(st, 200, body)

        # 3) Existing type=block cannot be overwritten or deleted by caps:write-only
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/users/%s" % _q(ALICE), token=self.k_both, body={"type": "block", "note": "incident"}
        )
        self.assertEqual(st, 200, body)
        self.assertIn(ALICE, self.env.denied())

        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/users/%s" % _q(ALICE), token=self.k_caps_w, body={"type": "limit", "cost_cap": 999.0}
        )
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")
        self.assertIn(ALICE, self.env.denied())

        st, body, _ = self.srv.request("DELETE", "/v1/caps/users/%s" % _q(ALICE), token=self.k_caps_w)
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")
        self.assertIn(ALICE, self.env.denied())

        # Both scopes (or admin) can delete it
        st, body, _ = self.srv.request("DELETE", "/v1/caps/users/%s" % _q(ALICE), token=self.k_both)
        self.assertEqual(st, 200, body)
        self.assertNotIn(ALICE, self.env.denied())

        # 4) Existing type=allow cannot be overwritten or deleted by caps:write-only
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/users/%s" % _q(BOB), token=self.k_both, body={"type": "allow"}
        )
        self.assertEqual(st, 200, body)
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/users/%s" % _q(BOB), token=self.k_caps_w, body={"type": "limit", "cost_cap": 10.0}
        )
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")
        st, body, _ = self.srv.request("DELETE", "/v1/caps/users/%s" % _q(BOB), token=self.k_caps_w)
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")

        # 5) SA target with caps:write-only + type=block must return 403 insufficient_scope (not 409 SA confirm)
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/users/%s" % _q(APP), token=self.k_caps_w, body={"type": "block"}
        )
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")

    def test_group_cap_block_allow_and_group_incident_override_require_users_write(self):
        st, _, _ = self.srv.request(
            "POST", "/v1/groups", token=self.k_both, body={"id": "eng-sec", "members": [ALICE, BOB]}
        )
        self.assertEqual(st, 201)

        # 1) Incoming group type=block / type=allow rejected for caps:write-only
        for rtype in ("block", "allow"):
            st, body, _ = self.srv.request(
                "PUT", "/v1/caps/groups/eng-sec", token=self.k_caps_w, body={"type": rtype}
            )
            self.assertEqual(st, 403, (rtype, body))
            self.assertEqual(body["error"]["code"], "insufficient_scope")

        # 2) Group type=limit + delete allowed with caps:write-only
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/groups/eng-sec", token=self.k_caps_w, body={"type": "limit", "cost_cap": 50.0}
        )
        self.assertEqual(st, 200, body)
        st, body, _ = self.srv.request("DELETE", "/v1/caps/groups/eng-sec", token=self.k_caps_w)
        self.assertEqual(st, 200, body)

        # 3) Existing group type=block cannot be replaced or deleted by caps:write-only
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/groups/eng-sec", token=self.k_both, body={"type": "block"}
        )
        self.assertEqual(st, 200, body)
        self.assertEqual(self.env.denied_people(), {ALICE, BOB})

        # caps:write-only cannot override group block with user type=allow either!
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/users/%s" % _q(ALICE), token=self.k_caps_w, body={"type": "allow"}
        )
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")
        self.assertIn(ALICE, self.env.denied())

        # caps:write-only cannot replace or delete group block
        st, body, _ = self.srv.request(
            "PUT", "/v1/caps/groups/eng-sec", token=self.k_caps_w, body={"type": "limit", "cost_cap": 100.0}
        )
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")
        st, body, _ = self.srv.request("DELETE", "/v1/caps/groups/eng-sec", token=self.k_caps_w)
        self.assertEqual(st, 403, body)
        self.assertEqual(body["error"]["code"], "insufficient_scope")
        self.assertEqual(self.env.denied_people(), {ALICE, BOB})

        # users:write + caps:write can delete it
        st, body, _ = self.srv.request("DELETE", "/v1/caps/groups/eng-sec", token=self.k_both)
        self.assertEqual(st, 200, body)
        self.assertEqual(self.env.denied(), {})

    def test_read_only_policy_preview_of_block_still_works_with_caps_read(self):
        self.env.use(ALICE, requests=2)
        st, body, _ = self.srv.request(
            "POST",
            "/v1/caps/policy/preview",
            token=self.k_read,
            body={"change": {"target": "user", "id": ALICE, "method": "PUT", "body": {"type": "block"}}},
        )
        self.assertEqual(st, 200, body)
        self.assertEqual([r["email"] for r in body["would_suspend"]], [ALICE])
        self.assertEqual(self.env.denied(), {})


class ZeroUsageAndScopedQuotaStatusTests(unittest.TestCase):
    def test_zero_usage_group_member_and_unlimited_utilization_pct(self):
        env = Env()
        self.addCleanup(env.close)
        env.group("eng-test", ["grp_zero@company.com"], type="limit", cost_cap=42.0)

        # Normal path: zero usage group member gets group rule and 0.0 utilization
        snap = caps.get_user_cap_snapshot(env.ctx(), "grp_zero@company.com")
        self.assertEqual(snap["rule_source"], "group:eng-test")
        self.assertEqual(snap["effective_source"], "group")
        self.assertEqual(snap["matched_group_id"], "eng-test")
        self.assertEqual(snap["limit"]["cost_cap"], 42.0)
        self.assertEqual(snap["utilization_pct"], 0.0)

        # Fallback path when payload["users"] does not contain the user: MUST still resolve group rule!
        real_compute = caps.compute_caps_status

        def compute_without_user(ctx, **kw):
            payload, internal = real_compute(ctx, **kw)
            payload["users"] = [u for u in payload["users"] if u["email"] != "grp_zero@company.com"]
            internal["state"] = {}  # even unexpanded state must resolve via groups.resolve_effective_rule()
            return payload, internal

        with mock.patch.object(caps, "compute_caps_status", side_effect=compute_without_user):
            snap_fb = caps.get_user_cap_snapshot(env.ctx(), "grp_zero@company.com")
        self.assertEqual(snap_fb["rule_source"], "group:eng-test")
        self.assertEqual(snap_fb["effective_source"], "group")
        self.assertEqual(snap_fb["matched_group_id"], "eng-test")
        self.assertEqual(snap_fb["limit"]["cost_cap"], 42.0)
        self.assertEqual(snap_fb["utilization_pct"], 0.0)
        self.assertEqual(snap_fb["groups"], ["eng-test"])

        # Unlimited user with zero usage -> utilization_pct MUST be None (not 0.0)
        snap_unlim = caps.get_user_cap_snapshot(env.ctx(), "unlimited@company.com")
        self.assertIsNone(snap_unlim["limit"]["cost_cap"])
        self.assertIsNone(snap_unlim["limit"]["token_cap"])
        self.assertIsNone(snap_unlim["limit"]["request_cap"])
        self.assertIsNone(snap_unlim["utilization_pct"])

        # User with explicit allow rule -> utilization_pct is None
        env.put_cap(BOB, type="allow")
        snap_allow = caps.get_user_cap_snapshot(env.ctx(), BOB)
        self.assertIsNone(snap_allow["utilization_pct"])

        # Per-project policy with zero usage -> utilization_pct is None
        env.put_policy(cap_scope="per_project", cost_cap=10.0)
        snap_pp = caps.get_user_cap_snapshot(env.ctx(), "pp_zero@company.com")
        self.assertEqual(snap_pp["limit"]["applies"], "per_project")
        self.assertIsNone(snap_pp["utilization_pct"])

    def test_quota_status_scoped_to_explicit_project(self):
        env = Env(policy={"cap_scope": "per_project", "cost_cap": 10.0})
        self.addCleanup(env.close)
        # Alice uses HUB heavily (10 reqs = $3.25) and TEAM lightly (2 reqs = $0.65)
        env.use(ALICE, requests=10, project=HUB)
        env.use(ALICE, requests=2, project=TEAM)
        # Override TEAM cap to $20.0
        env.put_cap(ALICE, type="limit", scope="per_project", cost_cap=10.0, project_caps={TEAM: {"cost_cap": 20.0}})

        seen_wtu_projects = []

        def fake_wtu_status(ctx, project, include_users=True, fresh=False):
            seen_wtu_projects.append(project)
            return {
                "pools": [{
                    "edition": "plus",
                    "license_tier": "ENTERPRISE_PLUS",
                    "location": "global",
                    "active": True,
                    "usage_wtu": 100 if project == TEAM else 900,
                    "limit_wtu": 1000,
                    "remaining_wtu": 900 if project == TEAM else 100,
                    "utilization_pct": 10.0 if project == TEAM else 90.0,
                }],
                "users": {"available": False, "data": []},
            }

        with mock.patch("usage_caps_api.services.wtu.project_status", side_effect=fake_wtu_status):
            qs = user_quota.quota_status_handler(env.ctx(params={"project": TEAM}, email=ALICE))

        # Strictly ONLY TEAM queried for WTU (never HUB anchor or other used project)
        self.assertEqual(seen_wtu_projects, [TEAM])
        self.assertEqual([p["project_id"] for p in qs["wtu"]["pools"]], [TEAM])
        # personal_cap strictly scoped to TEAM ($20 cap, 2 requests = $0.65 -> 3.25%)
        self.assertEqual(qs["personal_cap"]["limit"]["cost_cap"], 20.0)
        self.assertEqual(qs["personal_cap"]["usage"]["requests"], 2)
        self.assertAlmostEqual(qs["personal_cap"]["utilization_pct"], 3.25, places=2)

        # Unscoped call still includes HUB (anchor + used) and TEAM (used)
        seen_wtu_projects.clear()
        with mock.patch("usage_caps_api.services.wtu.project_status", side_effect=fake_wtu_status):
            qs_all = user_quota.quota_status_handler(env.ctx(email=ALICE))
        self.assertEqual(set(seen_wtu_projects), {HUB, TEAM})
        self.assertEqual(len(qs_all["wtu"]["pools"]), 2)

        # Block scoped only to HUB does NOT show Alice as blocked when querying ?project=TEAM
        caps.block_user(env.ctx({"projects": [HUB], "reason": "hub only"}, email=ALICE))
        with mock.patch("usage_caps_api.services.wtu.project_status", side_effect=fake_wtu_status):
            qs_team = user_quota.quota_status_handler(env.ctx(params={"project": TEAM, "fresh": "true"}, email=ALICE))
        self.assertIsNone(qs_team["block"])
        self.assertEqual(qs_team["status"], "active")


class UnmanagedProjectConsistencyTests(unittest.TestCase):
    def test_caps_users_quota_requests_and_exports_reject_unmanaged_project_with_403(self):
        app, _ = build_test_app(cfg=make_test_config())
        today = dt.datetime.now(UTC).date().isoformat()
        with LiveTestServer(app) as srv:
            for path in (
                "/v1/caps/users?project=unmanaged-proj-x",
                "/v1/quota-requests?project=unmanaged-proj-x",
                "/v1/usage/exports/usage-facts-hourly-%s/download?project=unmanaged-proj-x" % today,
            ):
                st, body, _ = srv.request("GET", path, token=ADMIN)
                self.assertEqual(st, 403, (path, body))
                self.assertEqual(body["error"]["code"], "forbidden")

            # Invalid syntax still returns 400
            for path in ("/v1/caps/users?project=BAD_PROJ!!!", "/v1/quota-requests?project=BAD_PROJ!!!"):
                st, body, _ = srv.request("GET", path, token=ADMIN)
                self.assertEqual(st, 400, (path, body))

            # Valid managed project and project=all succeed
            for path in (
                "/v1/caps/users?project=test-ai-project",
                "/v1/caps/users?project=all",
                "/v1/quota-requests?project=test-ai-project",
                "/v1/quota-requests?project=all",
            ):
                st, body, _ = srv.request("GET", path, token=ADMIN)
                self.assertEqual(st, 200, (path, body))


class UsageExportsStrictnessTests(unittest.TestCase):
    def setUp(self):
        self.cfg = make_test_config(
            workspace={"project_id": HUB, "projects": [TEAM]},
            caps={"usage_source": "logging"},
            server={"cache_ttl_seconds": 0},
        )
        self.app, self.gcp = build_test_app(cfg=self.cfg)
        self.yday = dt.datetime.now(UTC).date() - dt.timedelta(days=2)
        self.ts_yday = dt.datetime.combine(self.yday, dt.time(10, 0), tzinfo=UTC)
        self.gcp.log_entries.append(
            make_inference_entry(ALICE, project=HUB, model="gemini-test-pro", ts=self.ts_yday, insert_id="e1")
        )
        self.gcp.log_entries.append(
            make_inference_entry(BOB, project=TEAM, model="gemini-test-pro", ts=self.ts_yday, insert_id="e2")
        )

    def test_list_exports_rejects_malformed_dates(self):
        bad_dates = [
            "2026-11-01garbage",
            "2026-11-05T99:99:99Z",
            "2026-11-05T12:00:00Zgarbage",
            "2026-02-30",
            "20261101",
            "not-a-date",
        ]
        for bad in bad_dates:
            for key in ("after", "before"):
                with self.assertRaises(ApiError, msg=(key, bad)) as cm:
                    usage_facts.list_exports(_ctx(self.app, params={key: bad}))
                self.assertEqual(cm.exception.status, 400)
                self.assertEqual(cm.exception.code, "bad_request")

        # Valid YYYY-MM-DD and RFC 3339 still work
        d0 = (dt.datetime.now(UTC).date() - dt.timedelta(days=3)).isoformat()
        d1 = (dt.datetime.now(UTC).date() - dt.timedelta(days=1)).isoformat()
        res = usage_facts.list_exports(_ctx(self.app, params={"after": d0 + "T00:00:00Z", "before": d1}))
        self.assertEqual(res["range"]["after"], d0)
        self.assertEqual(res["range"]["before"], d1)

    def test_download_export_project_id_header_and_partial_warnings(self):
        eid = "usage-facts-hourly-%s" % self.yday.isoformat()
        # Settled past day, healthy -> complete, no warning header
        out = usage_facts.download_export(_ctx(self.app, path_params={"export_id": eid}))
        hdrs = dict(out.headers)
        self.assertEqual(hdrs["X-Usage-Export-Id"], eid)
        self.assertEqual(hdrs["X-Usage-Export-Status"], "complete")
        self.assertNotIn("X-Usage-Export-Warning", hdrs)
        rows = [json.loads(ln) for ln in out.text.splitlines() if ln]
        self.assertEqual({r["project"] for r in rows}, {HUB, TEAM})

        # Filtered by project -> X-Usage-Export-Id includes project and rows strictly filtered
        out_p = usage_facts.download_export(_ctx(self.app, params={"project": TEAM}, path_params={"export_id": eid}))
        hdrs_p = dict(out_p.headers)
        self.assertEqual(hdrs_p["X-Usage-Export-Id"], "%s:%s" % (eid, TEAM))
        rows_p = [json.loads(ln) for ln in out_p.text.splitlines() if ln]
        self.assertEqual({r["project"] for r in rows_p}, {TEAM})

        # Today's unsettled UTC day -> status=partial AND X-Usage-Export-Warning emitted!
        today_eid = "usage-facts-hourly-%s" % dt.datetime.now(UTC).date().isoformat()
        out_today = usage_facts.download_export(_ctx(self.app, path_params={"export_id": today_eid}))
        hdrs_t = dict(out_today.headers)
        self.assertEqual(hdrs_t["X-Usage-Export-Status"], "partial")
        self.assertIn("window_unsettled", hdrs_t.get("X-Usage-Export-Warning", ""))

    def test_openapi_documents_export_warning_and_is_valid_31(self):
        oas_path = os.path.join(config.repo_root(), "openapi.yaml")
        with open(oas_path, encoding="utf-8") as fh:
            spec = yaml.safe_load(fh)
        self.assertTrue(str(spec["openapi"]).startswith("3.1"))
        dl = spec["paths"]["/v1/usage/exports/{export_id}/download"]["get"]
        self.assertIn("X-Usage-Export-Warning", dl["responses"]["200"]["headers"])
        param_names = {p["name"] for p in dl["parameters"]}
        self.assertIn("project", param_names)
        bill_params = {p["name"] for p in spec["paths"]["/v1/billing/users"]["get"]["parameters"]}
        self.assertIn("fresh", bill_params)


class ChargebackContractTests(unittest.TestCase):
    def test_fresh_forwarded_and_all_unknown_pricing_returns_null(self):
        cfg = make_test_config(
            workspace={"project_id": HUB, "projects": [TEAM]},
            caps={"usage_source": "logging"},
            server={"cache_ttl_seconds": 300},
        )
        app, gcp = build_test_app(cfg=cfg)
        now = dt.datetime.now(UTC)
        month = now.strftime("%Y-%m")
        # Unknown model (no price in config)
        gcp.log_entries.append(
            make_vertex_entry(user=ALICE, project=HUB, model="totally-unpriced-model-x", prompt=1000, cand=500,
                              ts=now - dt.timedelta(minutes=5), insert_id="u1")
        )

        rep1 = chargeback.billing_users_report(_ctx(app, params={"month": month}))
        self.assertEqual(len(rep1["data"]), 1)
        self.assertIsNone(rep1["data"][0]["cost"])
        self.assertIsNone(rep1["data"][0]["credit_applied"])
        self.assertIsNone(rep1["data"][0]["chargeable"])
        self.assertEqual(len(rep1["by_project"]), 1)
        self.assertIsNone(rep1["by_project"][0]["cost"])
        self.assertIsNone(rep1["by_project"][0]["credit_applied"])
        self.assertIsNone(rep1["by_project"][0]["chargeable"])
        self.assertIsNone(rep1["totals"]["cost"])
        self.assertIsNone(rep1["totals"]["credit_applied"])
        self.assertIsNone(rep1["totals"]["chargeable"])
        self.assertTrue(rep1["totals"]["cost_partial"])
        self.assertEqual(rep1["totals"]["unknown_users"], 1)

        # Add a second entry while cache is warm; without fresh -> cached (1 req), with fresh=true -> 2 reqs!
        gcp.log_entries.append(
            make_vertex_entry(user=ALICE, project=HUB, model="totally-unpriced-model-x", prompt=1000, cand=500,
                              ts=now - dt.timedelta(minutes=2), insert_id="u2")
        )
        rep_cached = chargeback.billing_users_report(_ctx(app, params={"month": month}))
        self.assertEqual(rep_cached["totals"]["requests"], 1)
        rep_fresh = chargeback.billing_users_report(_ctx(app, params={"month": month, "fresh": "true"}))
        self.assertEqual(rep_fresh["totals"]["requests"], 2)
        self.assertIsNone(rep_fresh["totals"]["cost"])

        # Add a priced model in TEAM -> TEAM has float cost, HUB still None, totals has known subtotal + cost_partial=True
        gcp.log_entries.append(
            make_vertex_entry(user=BOB, project=TEAM, model="gemini-test-pro", prompt=100_000, cand=20_000,
                              ts=now - dt.timedelta(minutes=1), insert_id="u3")
        )
        rep_mix = chargeback.billing_users_report(_ctx(app, params={"month": month, "fresh": "true"}))
        by_p = {p["project"]: p for p in rep_mix["by_project"]}
        self.assertIsNone(by_p[HUB]["cost"])
        self.assertIsInstance(by_p[TEAM]["cost"], float)
        self.assertGreater(by_p[TEAM]["cost"], 0.0)
        self.assertEqual(rep_mix["totals"]["cost"], by_p[TEAM]["cost"])
        self.assertTrue(rep_mix["totals"]["cost_partial"])


class CapRequestsAndPolicyPreviewTests(unittest.TestCase):
    def test_protected_sa_rejected_early_on_create(self):
        env = Env()
        self.addCleanup(env.close)
        # Built-in protected SA
        with self.assertRaises(ApiError) as cm:
            cap_requests.create_request(env.ctx({
                "email": RUNTIME,
                "requested": {"cost_cap": 100.0},
                "reason": "increase for control plane",
            }))
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(cm.exception.code, "protected_principal")

        # Registered protected SA
        env.protect(APP, note="critical app")
        with self.assertRaises(ApiError) as cm2:
            cap_requests.create_request(env.ctx({
                "email": APP,
                "requested": {"cost_cap": 100.0},
                "reason": "increase for protected app",
            }))
        self.assertEqual(cm2.exception.status, 409)
        self.assertEqual(cm2.exception.code, "protected_principal")
        self.assertEqual(cap_requests.list_requests(env.ctx())["total"], 0)

        # SA protected AFTER request creation still fails on approve with 409 protected_principal
        env.unprotect(APP)
        cr_late = cap_requests.create_request(env.ctx({
            "email": APP,
            "requested": {"cost_cap": 100.0},
            "reason": "before protection",
        }))
        env.protect(APP, note="protected later")
        with self.assertRaises(ApiError) as cm3:
            cap_requests.approve_request(env.ctx({}, request_id=cr_late["id"]))
        self.assertEqual(cm3.exception.status, 409)
        self.assertEqual(cm3.exception.code, "protected_principal")

    def test_approve_replay_shape_caller_scoped_idem_and_zero_write_reject_cancel(self):
        env = Env(policy={"cost_cap": 10.0})
        self.addCleanup(env.close)

        # 1) Approve replay returns rule + idempotent_replay=True, and caller-scopes decision_idempotency_key
        cr1 = cap_requests.create_request(env.ctx({
            "email": ALICE,
            "requested": {"cost_cap": 50.0},
            "reason": "sprint launch",
        }))
        ctx_a = _ctx(env.app, path_params={"request_id": cr1["id"]}, body={"note": "approved"},
                     headers={"idempotency-key": "dec-key-1"}, caller_id="approver-a")
        first = cap_requests.approve_request(ctx_a)
        self.assertIsNotNone(first.get("rule"))
        self.assertEqual(first["rule"]["cost_cap"], 50.0)

        # Replay by same caller -> consistent shape with rule + idempotent_replay=True, 0 store writes
        mutate_calls = []
        orig_mutate = env.store.mutate

        def tracked_mutate(name, fn, *args, **kwargs):
            mutate_calls.append(name)
            return orig_mutate(name, fn, *args, **kwargs)

        with mock.patch.object(env.store, "mutate", side_effect=tracked_mutate):
            replay = cap_requests.approve_request(ctx_a)
        self.assertTrue(replay["idempotent_replay"])
        self.assertIsNotNone(replay.get("rule"))
        self.assertEqual(replay["rule"]["cost_cap"], 50.0)
        self.assertEqual(mutate_calls, [])

        # Different caller reusing SAME Idempotency-Key -> NOT a replay, must fail 409 cap_request_already_decided
        ctx_b = _ctx(env.app, path_params={"request_id": cr1["id"]}, body={"note": "approved"},
                     headers={"idempotency-key": "dec-key-1"}, caller_id="approver-b")
        with self.assertRaises(ApiError) as cm:
            cap_requests.approve_request(ctx_b)
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(cm.exception.code, "cap_request_already_decided")

        # 2) Reject & cancel idempotent replay: 0 GCS writes (both Phase 0 and inside mutate via _SkipCapReqWrite)
        cr2 = cap_requests.create_request(env.ctx({
            "email": BOB,
            "requested": {"cost_cap": 50.0},
            "reason": "test reject",
        }))
        ctx_rej = _ctx(env.app, path_params={"request_id": cr2["id"]}, body={"note": "no"},
                       headers={"idempotency-key": "rej-1"}, caller_id="approver-a")
        rej1 = cap_requests.reject_request(ctx_rej)
        self.assertEqual(rej1["status"], "rejected")

        # Count actual backend save() calls on replay
        saves = []
        orig_save = env.store.backend.save

        def tracked_save(name, doc, gen):
            saves.append(name)
            return orig_save(name, doc, gen)

        with mock.patch.object(env.store.backend, "save", side_effect=tracked_save):
            rej_replay = cap_requests.reject_request(ctx_rej)
        self.assertTrue(rej_replay["idempotent_replay"])
        self.assertEqual(saves, [])

        # Force Phase 1 (skip Phase 0 by patching load once) -> _SkipCapReqWrite still prevents backend save!
        orig_load = env.store.load
        load_calls = {"n": 0}

        def stale_phase0(name, fresh=False):
            load_calls["n"] += 1
            if name == cap_requests.CAP_REQUESTS_DOC and load_calls["n"] == 1:
                return {"requests": []}, 0
            return orig_load(name, fresh=fresh)

        with mock.patch.object(env.store, "load", side_effect=stale_phase0), \
             mock.patch.object(env.store.backend, "save", side_effect=tracked_save):
            rej_replay2 = cap_requests.reject_request(ctx_rej)
        self.assertTrue(rej_replay2["idempotent_replay"])
        self.assertEqual(saves, [])

        # Different caller on reject with same key -> 409 cap_request_already_decided
        ctx_rej_b = _ctx(env.app, path_params={"request_id": cr2["id"]}, body={"note": "no"},
                         headers={"idempotency-key": "rej-1"}, caller_id="approver-b")
        with self.assertRaises(ApiError) as cm_rb:
            cap_requests.reject_request(ctx_rej_b)
        self.assertEqual(cm_rb.exception.code, "cap_request_already_decided")

        # Cancel idempotent replay -> 0 saves
        cr3 = cap_requests.create_request(env.ctx({
            "email": "carol@company.com",
            "requested": {"cost_cap": 50.0},
            "reason": "test cancel",
        }))
        ctx_can = _ctx(env.app, path_params={"request_id": cr3["id"]}, body={"note": "never mind"},
                       headers={"idempotency-key": "can-1"}, caller_id="user-portal")
        can1 = cap_requests.cancel_request(ctx_can)
        self.assertEqual(can1["status"], "cancelled")
        with mock.patch.object(env.store.backend, "save", side_effect=tracked_save):
            can_replay = cap_requests.cancel_request(ctx_can)
        self.assertTrue(can_replay["idempotent_replay"])
        self.assertEqual(saves, [])

    def test_policy_preview_honors_if_policy_revision(self):
        env = Env(policy={"cost_cap": 10.0})
        self.addCleanup(env.close)
        env.use(ALICE, requests=5)
        rev = caps.policy_revision(env.ctx(), fresh=True)

        # Matching revision succeeds
        out = policy_preview.preview_handler(env.ctx({"cost_cap": 1.0, "if_policy_revision": rev}))
        self.assertEqual(out["object"], "policy_preview")
        self.assertEqual(out["policy_revision"], rev)

        # Mismatched revision -> 409 policy_revision_mismatch
        with self.assertRaises(ApiError) as cm:
            policy_preview.preview_handler(env.ctx({"cost_cap": 1.0, "if_policy_revision": "0000000000000000"}))
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(cm.exception.code, "policy_revision_mismatch")

        # Non-string revision -> 400 bad_request
        with self.assertRaises(ApiError) as cm2:
            policy_preview.preview_handler(env.ctx({"cost_cap": 1.0, "if_policy_revision": 12345}))
        self.assertEqual(cm2.exception.status, 400)


class _FakeHttpResp(io.BytesIO):
    def __init__(self, payload: bytes, headers: dict[str, str], status: int = 200):
        super().__init__(payload)
        self.status = status
        msg = email.message.Message()
        for k, v in headers.items():
            msg[k] = v
        self.headers = msg

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class PythonSdkEnterpriseBTests(unittest.TestCase):
    def test_serverless_auth_header_request_id_and_transient_retries(self):
        seen_audiences = []
        seen_headers = []

        def provider(aud: str) -> str:
            seen_audiences.append(aud)
            return "Bearer fake-google-id-token"

        client = SDK.CapsClient(
            "https://caps.example.com/prefix",
            api_key="gcpai_abc123_secret0123456789012345",
            id_token_provider=provider,
            max_retries=2,
        )

        # 1) GET retries transient 503 and succeeds on 2nd attempt, sending X-Serverless-Authorization
        calls = {"n": 0}

        def fake_open(req, timeout=60):
            calls["n"] += 1
            seen_headers.append(dict(req.header_items()))
            if calls["n"] == 1:
                hdrs = email.message.Message()
                hdrs["X-Request-Id"] = "req-503-1"
                raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", hdrs, io.BytesIO(b'{"error":{"code":"unavailable","message":"try again"}}'))
            return _FakeHttpResp(b'{"ok":true}', {"Content-Type": "application/json", "X-Request-Id": "req-ok-2"})

        with mock.patch.object(client._opener, "open", side_effect=fake_open), \
             mock.patch("time.sleep", lambda _: None):
            out = client.request("GET", "/v1/health")
        self.assertEqual(out, {"ok": True})
        self.assertEqual(calls["n"], 2)
        self.assertEqual(seen_audiences, ["https://caps.example.com", "https://caps.example.com"])
        self.assertEqual(seen_headers[0]["X-serverless-authorization"], "Bearer fake-google-id-token")
        self.assertEqual(seen_headers[0]["Authorization"], "Bearer gcpai_abc123_secret0123456789012345")

        # 2) Unkeyed POST must NOT retry 503; CapsApiError preserves request_id
        calls["n"] = 0

        def fail_503(req, timeout=60):
            calls["n"] += 1
            hdrs = email.message.Message()
            hdrs["X-Request-Id"] = "req-post-503"
            raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", hdrs, io.BytesIO(b'{"error":{"code":"unavailable","message":"boom"}}'))

        with mock.patch.object(client._opener, "open", side_effect=fail_503), \
             mock.patch("time.sleep", lambda _: None):
            with self.assertRaises(SDK.CapsApiError) as cm:
                client.request("POST", "/v1/users/a%40co.com/block", body={"reason": "x"})
        self.assertEqual(calls["n"], 1)
        self.assertEqual(cm.exception.status, 503)
        self.assertEqual(cm.exception.request_id, "req-post-503")

        # 3) Keyed POST (Idempotency-Key) DOES retry transient 502/504
        calls["n"] = 0

        def keyed_502_then_ok(req, timeout=60):
            calls["n"] += 1
            if calls["n"] == 1:
                hdrs = email.message.Message()
                hdrs["X-Request-Id"] = "req-502"
                raise urllib.error.HTTPError(req.full_url, 502, "Bad Gateway", hdrs, io.BytesIO(b"bad gateway"))
            return _FakeHttpResp(b'{"id":"cr_1"}', {"Content-Type": "application/json"})

        with mock.patch.object(client._opener, "open", side_effect=keyed_502_then_ok), \
             mock.patch("time.sleep", lambda _: None):
            out2 = client.request("POST", "/v1/cap-requests", body={"email": ALICE}, headers={"Idempotency-Key": "k1"})
        self.assertEqual(out2, {"id": "cr_1"})
        self.assertEqual(calls["n"], 2)

        # 4) Static serverless_auth_token fallback works too
        c_static = SDK.CapsClient("https://caps.example.com", api_key="k", serverless_auth_token="static-tok")
        hdrs_built = c_static._build_headers()
        self.assertEqual(hdrs_built["X-Serverless-Authorization"], "Bearer static-tok")

    def test_paginate_headers_max_pages_and_cursor_guard(self):
        client = SDK.CapsClient("https://caps.example.com", api_key="k")

        # 1) Custom headers forwarded + clean termination
        got_headers = []
        pages = [
            {"data": [{"id": 1}], "has_more": True, "next_cursor": "c1"},
            {"data": [{"id": 2}], "has_more": False, "next_cursor": None},
        ]

        def fake_req(method, path, params=None, body=None, headers=None):
            got_headers.append(headers)
            return pages.pop(0)

        with mock.patch.object(client, "request", side_effect=fake_req):
            items = list(client.paginate("/v1/groups", headers={"X-Custom": "1"}))
        self.assertEqual(items, [{"id": 1}, {"id": 2}])
        self.assertEqual(got_headers, [{"X-Custom": "1"}, {"X-Custom": "1"}])

        # 2) Stalled cursor (repeated or empty next_cursor with has_more=True) -> pagination_stalled
        for bad_pages in (
            [{"data": [{"id": 1}], "has_more": True, "next_cursor": None}],
            [
                {"data": [{"id": 1}], "has_more": True, "next_cursor": "same"},
                {"data": [{"id": 2}], "has_more": True, "next_cursor": "same"},
            ],
        ):
            seq = list(bad_pages)
            with mock.patch.object(client, "request", side_effect=lambda *a, **k: seq.pop(0)):
                with self.assertRaises(SDK.CapsApiError) as cm:
                    list(client.paginate("/v1/groups"))
            self.assertEqual(cm.exception.code, "pagination_stalled")

        # 3) max_pages cap
        counter = {"i": 0}

        def endless(*a, **k):
            counter["i"] += 1
            return {"data": [{"id": counter["i"]}], "has_more": True, "next_cursor": "cur-%d" % counter["i"]}

        with mock.patch.object(client, "request", side_effect=endless):
            with self.assertRaises(SDK.CapsApiError) as cm2:
                list(client.paginate("/v1/groups", max_pages=3))
        self.assertEqual(cm2.exception.code, "pagination_limit_exceeded")
        self.assertEqual(counter["i"], 3)

    def test_end_to_end_live_server_ndjson_and_all_v1102_helpers(self):
        env = Env(policy={"cost_cap": 10.0})
        self.addCleanup(env.close)
        yday = dt.datetime.now(UTC).date() - dt.timedelta(days=2)
        ts_yday = dt.datetime.combine(yday, dt.time(11, 0), tzinfo=UTC)
        env.use(ALICE, requests=2, project=HUB, ts=ts_yday)
        env.use(BOB, requests=2, project=TEAM, ts=ts_yday)
        # Also use in current window for billing & quota-status
        env.use(ALICE, requests=3, project=HUB)
        env.use(APP, requests=2, project=HUB)

        with LiveTestServer(env.app) as srv:
            c = SDK.CapsClient(
                srv.base_url,
                api_key=ADMIN,
                allow_insecure_http=True,
                id_token_provider=lambda aud: "eyJ.test.tok",
            )

            # Health convenience helper
            h = c.health()
            self.assertEqual(h["status"], "ok")

            # Protected SA cap request MUST return 409 protected_principal even when SERVICE_ACCOUNT_SUBJECTS=false
            with mock.patch.dict(os.environ, {"SERVICE_ACCOUNT_SUBJECTS": "false"}):
                with self.assertRaises(SDK.CapsApiError) as cm_prot:
                    c.create_cap_request("service-123456789012@gcp-sa-aiplatform.iam.gserviceaccount.com",
                                         requested={"cost_cap": 999.0}, reason="should fail 409")
                self.assertEqual(cm_prot.exception.status, 409)
                self.assertEqual(cm_prot.exception.code, "protected_principal")

            # Policy, preview, update with if_policy_revision, rollback_check
            pol = c.get_policy()
            rev = pol["policy_revision"]
            prev = c.preview_policy(cost_cap=20.0, if_policy_revision=rev)
            self.assertEqual(prev["object"], "policy_preview")
            upd = c.update_policy(cost_cap=20.0, if_policy_revision=rev)
            self.assertEqual(upd["cost_cap"], 20.0)
            rb = c.rollback_check()
            self.assertEqual(rb["object"], "rollback_check")

            # Quota status
            qs = c.quota_status(ALICE, project=HUB, fresh=True)
            self.assertEqual(qs["object"], "user_quota_status")

            # Cap requests lifecycle (create, list, approve, reject, cancel)
            cr1 = c.create_cap_request(ALICE, requested={"cost_cap": 80.0}, reason="heavy month")
            cr2 = c.create_cap_request(BOB, requested={"cost_cap": 80.0}, reason="reject me")
            cr3 = c.create_cap_request("carol@company.com", requested={"cost_cap": 80.0}, reason="cancel me")
            listed_crs = c.list_cap_requests()
            self.assertEqual({r["id"] for r in listed_crs}, {cr1["id"], cr2["id"], cr3["id"]})
            app_res = c.approve_cap_request(cr1["id"], note="ok")
            self.assertEqual(app_res["status"], "approved")
            self.assertIsNotNone(app_res["rule"])
            rej_res = c.reject_cap_request(cr2["id"], note="nope")
            self.assertEqual(rej_res["status"], "rejected")
            can_res = c.cancel_cap_request(cr3["id"], note="withdrawn")
            self.assertEqual(can_res["status"], "cancelled")

            # Billing users
            bill = c.billing_users(fresh=True)
            self.assertIn("by_project", bill)
            self.assertIn("totals", bill)

            # NDJSON export download (multi-line, both list and streaming, AND raw request() never crashes!)
            eid = "usage-facts-hourly-%s" % yday.isoformat()
            ndjson_rows = c.download_export(eid)
            self.assertGreaterEqual(len(ndjson_rows), 2)
            self.assertEqual(c.last_response_headers.get("X-Usage-Export-Id"), eid)
            stream_rows = list(c.download_export(eid, project=TEAM, stream=True))
            self.assertEqual({r["project"] for r in stream_rows}, {TEAM})
            self.assertEqual(c.last_response_headers.get("X-Usage-Export-Id"), "%s:%s" % (eid, TEAM))
            # Direct request() on NDJSON also parses without JSONDecodeError
            direct_rows = c.request("GET", "/v1/usage/exports/%s/download" % eid)
            self.assertIsInstance(direct_rows, list)
            self.assertGreaterEqual(len(direct_rows), 2)

            # Groups, put_group_cap, delete_group with confirm_service_account_impact
            c.request("POST", "/v1/groups", body={"id": "sdk-grp", "members": [ALICE, APP]})
            grps = c.list_groups()
            self.assertIn("sdk-grp", [g["id"] for g in grps])
            gcap = c.put_group_cap("sdk-grp", type="limit", cost_cap=50.0)
            self.assertEqual(gcap["group"], "sdk-grp")
            gdel = c.delete_group("sdk-grp", confirm_service_account_impact=True)
            self.assertTrue(gdel["deleted"])

            # WTU pools, project cap, protected SAs, block_user with confirm_service_account_impact
            wtu_res = c.list_wtu_pools()
            self.assertEqual(wtu_res["object"], "list")
            pcap = c.put_project_cap(HUB, amount=500.0, action="hard_cap", confirm_service_account_impact=True)
            self.assertEqual(pcap["project_id"], HUB)
            prot = c.list_protected_service_accounts()
            self.assertEqual(prot["object"], "list")
            blk = c.block_user(APP, reason="test sa block", confirm_service_account_impact=True)
            self.assertEqual(blk["status"], "blocked")

            # Error preserves X-Request-Id from real LiveTestServer
            with self.assertRaises(SDK.CapsApiError) as cm_err:
                c.quota_status(ALICE, project="unmanaged-proj-x")
            self.assertEqual(cm_err.exception.status, 403)
            self.assertTrue(cm_err.exception.request_id)


if __name__ == "__main__":
    unittest.main()
