"""Regression tests for v1.10.1 enforcement, concurrency, preview, and hardening fixes (CC-P0/P1/P2 + DEF-E-27)."""

from __future__ import annotations

import copy
import datetime as dt
import http.client
import json
import os
import threading
import time
import unittest
from unittest import mock

import yaml

from tests.unit.sa_caps_support import (
    AGY,
    ALICE,
    APP,
    BOB,
    CONFIRM,
    GE,
    HUB,
    PLATFORM,
    TEAM,
    Env,
)
from tests.unit.support import FakeGcp, build_test_app, make_inference_entry, make_test_config
from usage_caps_api import auth, enforce_job, identity
from usage_caps_api.app import App
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    base as svc_base,
    cap_requests,
    caps,
    deny_capacity,
    deny_layout as dl,
    enforcers,
    groups,
    limits,
    policy_preview,
    pricing as pricing_svc,
    protection,
    sa_exposure,
    sa_impact,
    spend_caps,
    usage as usage_svc,
    webhooks,
)
from usage_caps_api.store import DocStore, GcsBackend, MemoryBackend

ORG = "123456789012"
WIF_ALICE_MIXED = "principal://iam.googleapis.com/locations/global/workforcePools/corp-pool/subject/Alice.Smith"
WIF_BOB_MIXED = "principal://iam.googleapis.com/locations/global/workforcePools/corp-pool/subject/Bob.Jones"
WIF_ALICE_KEY = identity.person_key(WIF_ALICE_MIXED)
WIF_BOB_KEY = identity.person_key(WIF_BOB_MIXED)
VALID_JOB = "projects/test-ai-project/locations/us-central1/jobs/caps-enforcer"


def _admin_ctx(app, *, body=None, params=None, path_params=None, headers=None, caller_id="admin-1"):
    caller = auth.Caller(
        id=caller_id,
        name=caller_id,
        auth_type="api_key",
        scopes=frozenset(auth.ALL_SCOPES),
        rate_key=caller_id,
    )
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params=path_params or {},
                        body=body, headers=headers or {})


class CC_P0_1_PolicyPreviewTests(unittest.TestCase):
    def test_logging_mode_ignores_ge_missing(self):
        cfg = make_test_config(caps={"usage_source": "logging"})
        app, _ = build_test_app(cfg=cfg)
        ctx = _admin_ctx(app)
        ures = usage_svc.UsageResult("logging")
        ures.ok = True
        ures.records = 3
        ures.token_sources = {AGY: "logs", PLATFORM: "logs", GE: "unavailable"}
        met = caps.Metering([AGY, PLATFORM, GE], ures)
        users = [{"limit_actions": {"request_cap": {"on_limit": "block"}}, "projects": [], "service_caps": []}]
        reasons = policy_preview._telemetry_reasons({"usage": ures, "metering": met}, users, ctx=ctx)  # pylint: disable=protected-access
        self.assertNotIn("telemetry_missing:" + GE, reasons)

    def test_usage_source_dict_logging_also_ignores_ge(self):
        cfg = make_test_config()
        cfg["usage"] = {"source": "logging"}
        app, _ = build_test_app(cfg=cfg)
        ctx = _admin_ctx(app)
        ures = usage_svc.UsageResult("logging")
        ures.ok = True
        ures.records = 1
        ures.token_sources = {GE: "unavailable"}
        met = caps.Metering([GE], ures)
        users = [{"limit_actions": {"request_cap": {"on_limit": "block"}}}]
        reasons = policy_preview._telemetry_reasons({"usage": ures, "metering": met}, users, ctx=ctx)  # pylint: disable=protected-access
        self.assertNotIn("telemetry_missing:" + GE, reasons)

    def test_counts_requests_scoped_to_ge_metering(self):
        ures = usage_svc.UsageResult("bigquery")
        ures.ok = True
        ures.records = 5
        ures.token_sources = {AGY: "logs", PLATFORM: "logs", GE: "unavailable"}
        ures.absent_surfaces = set()
        met = caps.Metering([AGY, PLATFORM, GE], ures)

        # service_caps.antigravity.request_cap must NOT trigger telemetry_missing:gemini_enterprise
        chk_agy = limits.Check("*", "request_cap", 10, "block", "user", frozenset([AGY]), frozenset([AGY]), service=AGY)
        u_agy = {"_checks": [chk_agy], "limit_actions": {"request_cap": {"on_limit": "block"}},
                 "service_caps": [{"service": AGY, "limit": {"request_cap": 10}}]}
        r_agy = policy_preview._telemetry_reasons({"usage": ures, "metering": met}, [u_agy])  # pylint: disable=protected-access
        self.assertNotIn("telemetry_missing:" + GE, r_agy)

        # metered_services=["gemini_platform"] must NOT trigger telemetry_missing:gemini_enterprise
        chk_gp = limits.Check("*", "request_cap", 10, "block", "user", frozenset([PLATFORM]), frozenset([PLATFORM]))
        u_gp = {"_checks": [chk_gp], "limit_actions": {"request_cap": {"on_limit": "block"}},
                "rule": {"type": "limit", "request_cap": 10, "metered_services": [PLATFORM]}}
        r_gp = policy_preview._telemetry_reasons({"usage": ures, "metering": met}, [u_gp])  # pylint: disable=protected-access
        self.assertNotIn("telemetry_missing:" + GE, r_gp)

        # Non-check user row with service_caps on antigravity only
        u_sc_agy = {"limit_actions": {}, "projects": [], "service_caps": [{"service": AGY, "limit": {"request_cap": 5}}]}
        self.assertNotIn("telemetry_missing:" + GE,
                         policy_preview._telemetry_reasons({"usage": ures, "metering": met}, [u_sc_agy]))  # pylint: disable=protected-access

        # Rule metering gemini_enterprise WITH genuine unavailable GE (not in absent_surfaces) DOES trigger
        chk_ge = limits.Check("*", "request_cap", 10, "block", "user", frozenset([GE]), frozenset([GE]), service=GE)
        u_ge = {"_checks": [chk_ge], "limit_actions": {}}
        self.assertIn("telemetry_missing:" + GE,
                      policy_preview._telemetry_reasons({"usage": ures, "metering": met}, [u_ge]))  # pylint: disable=protected-access

    def test_absent_optional_bq_table_vs_genuine_failure(self):
        cfg = make_test_config(caps={"usage_source": "bigquery"})
        app, _ = build_test_app(cfg=cfg)
        ctx = _admin_ctx(app)
        ures = usage_svc.UsageResult("bigquery")
        ures.ok = True
        ures.records = 4
        ures.token_sources = {PLATFORM: "logs", AGY: "unavailable", GE: "unavailable"}
        ures.absent_surfaces = {AGY, GE}
        met = caps.Metering([AGY, PLATFORM, GE], ures)
        chk_ge = limits.Check("*", "request_cap", 10, "block", "user", frozenset([GE]), frozenset([GE]), service=GE)
        reasons = policy_preview._telemetry_reasons({"usage": ures, "metering": met}, [{"_checks": [chk_ge]}], ctx=ctx)  # pylint: disable=protected-access
        self.assertEqual(reasons, [])

        # Source is None with zero degraded/warnings -> cleanly absent
        ures_none = usage_svc.UsageResult("bigquery")
        ures_none.ok = True
        ures_none.records = 4
        ures_none.token_sources = {PLATFORM: "logs"}
        self.assertEqual(
            policy_preview._telemetry_reasons({"usage": ures_none, "metering": caps.Metering([AGY, PLATFORM], ures_none)}, [], ctx=ctx),  # pylint: disable=protected-access
            [],
        )

        # Genuine degradation / warning for AGY -> telemetry_missing:antigravity
        ctx_err = _admin_ctx(app)
        ctx_err.warn_error("bigquery:test-ai-project.ds", GcpError("denied", 403, "nope"), "Antigravity BigQuery usage")
        ures_bad = usage_svc.UsageResult("bigquery")
        ures_bad.ok = True
        ures_bad.records = 4
        ures_bad.token_sources = {PLATFORM: "logs", AGY: "unavailable"}
        ures_bad.absent_surfaces = set()
        r_bad = policy_preview._telemetry_reasons(
            {"usage": ures_bad, "metering": caps.Metering([AGY, PLATFORM], ures_bad)}, [], ctx=ctx_err
        )  # pylint: disable=protected-access
        self.assertIn("telemetry_missing:" + AGY, r_bad)


class CC_P0_2_And_P1_10_DenyRebaseAndLedgerTests(unittest.TestCase):
    def test_post_ledger_keeps_non_empty_noop_rebased_shard_and_base(self):
        app, _ = build_test_app(cfg=make_test_config(caps={"deny_attachment": "projects"}))
        ctx = _admin_ctx(app)
        ap = "cloudresourcemanager.googleapis.com/projects/test-ai-project"
        base = enforcers.DEFAULT_POLICY_ID
        shard = base + "-s1"
        live_rules = {(frozenset([AGY]), None): {"principal://goog/subject/a@example.com"}}
        deny_capacity._mutate(ctx, lambda d: d.update(active=True, shards={ap: [shard]}, hosts=[ap]))  # pylint: disable=protected-access
        enforcers.ledger_update(ctx, add=[ap])

        results = [
            {"attachment": ap, "policy_id": shard, "op": "none", "status": "skipped",
             "want": live_rules, "rebased_live": live_rules},
            {"attachment": ap, "policy_id": base, "op": "none", "status": "skipped",
             "want": live_rules, "rebased_live": live_rules, "count": 1},
        ]
        deny_capacity._post_ledger(ctx, [], results, base, scope_points=set())  # pylint: disable=protected-access
        doc = deny_capacity.layout_doc(ctx)
        self.assertIn(shard, doc["shards"].get(ap, []))
        self.assertIn(ap, doc["hosts"])
        self.assertIn(ap, enforcers.ledger_points(ctx))

        # Truly empty none/skipped IS removed from ledger
        empty_results = [{"attachment": ap, "policy_id": shard, "op": "none", "status": "skipped", "count": 0}]
        deny_capacity._post_ledger(ctx, [], empty_results, base, scope_points=set())  # pylint: disable=protected-access
        self.assertNotIn(ap, deny_capacity.layout_doc(ctx).get("shards") or {})

    def test_legacy_apply_keeps_ledger_on_non_empty_noop_409_rebase(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _admin_ctx(app)
        ap = "cloudresourcemanager.googleapis.com/projects/test-ai-project"
        alice_uri = "principal://goog/subject/alice@company.com"
        desired = {alice_uri: frozenset([AGY])}
        pre_state = enforcers.DenyState([enforcers.AttachmentState(ap, exists=False)])
        enforcers.ledger_update(ctx, add=[ap])

        class _Client(enforcers.DenyPolicyClient):
            def create(self, _ap, _pid, _pol):
                raise GcpError("conflict", 409, "already exists")

            def get(self, _ap, _pid, *, fresh=False):
                return enforcers.build_policy(desired, etag="e2")

        res = enforcers.apply(ctx, pre_state, desired, client=_Client(ctx, sleep=lambda _s: None))
        self.assertEqual(res["items"][0]["status"], "skipped")
        self.assertEqual(res["items"][0]["op"], "none")
        self.assertEqual(res["items"][0]["count"], 1)
        self.assertIn(ap, enforcers.ledger_points(ctx))

    def test_write_one_404_rebases_and_does_not_resurrect_deleted_shard(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _admin_ctx(app)
        ap = "cloudresourcemanager.googleapis.com/projects/test-ai-project"
        pid = enforcers.DEFAULT_POLICY_ID
        a = "principal://goog/subject/a@company.com"
        b = "principal://goog/subject/b@company.com"
        k = (frozenset([AGY]), None)
        op = {"attachment": ap, "policy_id": pid, "op": "update", "have": {k: {a, b}}, "want": {k: {b}}, "etag": "e1"}

        created = []

        class _Client(enforcers.DenyPolicyClient):
            def update(self, _ap, _pid, _pol):
                raise GcpError("not_found", 404, "deleted by peer")

            def create(self, _ap, _pid, pol):
                created.append(pol)
                return {"done": True, "error": None, "response": {"etag": "e2"}}

            def get(self, _ap, _pid, *, fresh=False):
                return None

        res = deny_capacity._write_one(ctx, _Client(ctx, sleep=lambda _s: None), op, "", "d", {})  # pylint: disable=protected-access
        self.assertEqual(created, [])
        self.assertEqual((res["status"], res["op"], res["want"]), ("skipped", "none", {}))

    def test_write_one_triple_level_rebase_on_concurrent_partial_unblock(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _admin_ctx(app)
        ap = "cloudresourcemanager.googleapis.com/projects/test-ai-project"
        pid = enforcers.DEFAULT_POLICY_ID
        a = "principal://goog/subject/a@company.com"
        # Writer A had {agy, gp} and unblocks gp (leaving {agy}). Peer B already unblocked agy (live: {gp}).
        op = {
            "attachment": ap, "policy_id": pid, "op": "update",
            "have": {(frozenset([AGY, PLATFORM]), None): {a}},
            "want": {(frozenset([AGY]), None): {a}},
            "etag": "e1",
        }
        calls = []

        class _Client(enforcers.DenyPolicyClient):
            def __init__(self):
                super().__init__(ctx, sleep=lambda _s: None)
                self.batch = False

            def update(self, _ap, _pid, _pol):
                calls.append("update")
                raise GcpError("precondition", 412, "etag mismatch")

            def delete(self, _ap, _pid, *, etag=None):
                calls.append("delete")
                return {"done": True, "error": None, "response": {}}

            def get(self, _ap, _pid, *, fresh=False):
                return enforcers.build_policy({a: frozenset([PLATFORM])}, etag="e2")

        res = deny_capacity._write_one(ctx, _Client(), op, "", "d", {})  # pylint: disable=protected-access
        self.assertEqual(calls, ["update", "delete"])
        self.assertEqual((res["status"], res["op"], res["want"]), ("applied", "delete", {}))


class CC_P0_3_P1_3_P2_16_SpendCapsTests(unittest.TestCase):
    def test_telemetry_degraded_fails_closed_on_logging_and_surface_names(self):
        ur = usage_svc.UsageResult("combined")
        ur.ok = True
        ur.records = 10
        for src in ("api:logging.entries", "antigravity", "gemini_platform", "gemini_enterprise",
                    "bigquery", "logging", "mystery_source"):
            ur.degraded = {src}
            self.assertTrue(spend_caps._telemetry_degraded_for(ur, "proj-a"), src)  # pylint: disable=protected-access
        ur.degraded = {"bigquery:proj-b.audit_ds.tbl"}
        self.assertFalse(spend_caps._telemetry_degraded_for(ur, "proj-a", central_audit_project="hub-audit"))  # pylint: disable=protected-access
        self.assertTrue(spend_caps._telemetry_degraded_for(ur, "proj-a", central_audit_project="proj-b"))  # pylint: disable=protected-access
        ur.degraded = {"logging:proj-b"}
        self.assertFalse(spend_caps._telemetry_degraded_for(ur, "proj-a"))  # pylint: disable=protected-access

    def test_missing_fx_and_unpriced_model_return_none_and_hold_enforced_cap(self):
        cfg = make_test_config(pricing={
            "source": "static", "currency": "USD",
            "model_overrides": [{"model": "gemini-known", "input": 1.0, "output": 2.0}],
        })
        app, _ = build_test_app(cfg=cfg)
        ctx = _admin_ctx(app)
        counters_known = {"test-ai-project": {"requests": 1, "total_tokens": 1000,
                                              "by_model": {"gemini-known": {"input_tokens": 1000, "total_tokens": 1000}}}}
        self.assertIsNone(spend_caps._project_spend_in_currency(ctx, {"currency": "USD"}, counters_known, "KRW")["test-ai-project"])  # pylint: disable=protected-access

        counters_unpriced = {"test-ai-project": {"requests": 1, "total_tokens": 1000,
                                                 "by_model": {"gemini-brand-new": {"input_tokens": 1000, "total_tokens": 1000}}}}
        self.assertIsNone(spend_caps._project_spend_in_currency(ctx, {"currency": "USD"}, counters_unpriced, "USD")["test-ai-project"])  # pylint: disable=protected-access

        # Enforced project cap MUST stay ENFORCED (degraded=True) when FX is missing or model is unpriced
        now = dt.datetime.now(dt.timezone.utc)
        period = now.strftime("%Y-%m")
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update({
            "projects": {"test-ai-project": {
                "project_id": "test-ai-project", "amount": 100000, "currency": "KRW",
                "action": "hard_cap", "services": [PLATFORM], "enforced_period": period,
            }},
            "active_deny_projects": ["test-ai-project"],
        }))
        ur = usage_svc.UsageResult("bigquery")
        ur.ok = True
        ur.records = 1
        ur.users["alice@company.com"] = {
            "by_project": {"test-ai-project": {"requests": 1, "total_tokens": 1000,
                                               "by_model": {"gemini-known": {"input_tokens": 1000, "total_tokens": 1000}}}}
        }
        ap = enforcers.project_attachment("test-ai-project")
        live_st = enforcers.ProjectCapPolicyState(
            ap, exists=True, services=frozenset([PLATFORM]),
            exceptions=frozenset(["principalSet://cloudresourcemanager.googleapis.com/projects/12345/type/ServiceAgent"]),
            etag="e1",
        )
        with mock.patch.object(enforcers, "read_project_cap_state", return_value={"test-ai-project": live_st}):
            res = spend_caps.enforce_project_caps(ctx, dry_run=True, usage_res=ur)
        item = res["items"][0]
        self.assertTrue(item["degraded"])
        self.assertEqual(item["state"], spend_caps.ENFORCED)
        self.assertNotEqual(item["op"], "delete")

    def test_update_to_exempt_requires_project_number_when_agent_set_missing(self):
        cfg = make_test_config(hub={"org_id": ORG}, pricing={"source": "static", "currency": "USD", "input_price_per_million": 1.0, "output_price_per_million": 1.0})
        app, _ = build_test_app(cfg=cfg)
        ctx = _admin_ctx(app)
        now = dt.datetime.now(dt.timezone.utc)
        period = now.strftime("%Y-%m")
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update({
            "projects": {"test-ai-project": spend_caps.encode_cap({
                "project_id": "test-ai-project", "amount": 1.0, "currency": "USD",
                "action": "hard_cap", "service_accounts": "exempt", "services": [PLATFORM], "enforced_period": period,
            })},
        }))
        ur = usage_svc.UsageResult("logs")
        ur.ok = True
        ur.records = 1
        ur.users["a@company.com"] = {"by_project": {"test-ai-project": {
            "requests": 1, "total_tokens": 2_000_000,
            "by_model": {"gemini-x": {"input_tokens": 2_000_000, "total_tokens": 2_000_000}},
        }}}
        ap = enforcers.project_attachment("test-ai-project")
        # Live policy exists with ServiceAgent set ONLY (missing Agent Engine identity set)
        live_st = enforcers.ProjectCapPolicyState(
            ap, exists=True, services=frozenset([PLATFORM]),
            exceptions=frozenset(["principalSet://cloudresourcemanager.googleapis.com/projects/999/type/ServiceAgent"]),
            etag="e1",
        )
        with mock.patch.object(enforcers, "read_project_cap_state", return_value={"test-ai-project": live_st}), \
             mock.patch.object(spend_caps, "_project_number_or_none", return_value=None):
            res = spend_caps.enforce_project_caps(ctx, dry_run=True, usage_res=ur)
        self.assertEqual(res["items"][0]["status"], "failed")
        self.assertEqual(res["items"][0]["error"], "project_number_unavailable")

        # When live_exc already covers BOTH ServiceAgent and Agent Engine identity sets, update proceeds
        live_both = enforcers.ProjectCapPolicyState(
            ap, exists=True, services=frozenset([PLATFORM]),
            exceptions=frozenset([
                "principalSet://cloudresourcemanager.googleapis.com/projects/999/type/ServiceAgent",
                enforcers.project_agent_identities(ORG, "999"),
            ]),
            etag="e1",
        )
        with mock.patch.object(enforcers, "read_project_cap_state", return_value={"test-ai-project": live_both}), \
             mock.patch.object(spend_caps, "_project_number_or_none", return_value=None):
            res_ok = spend_caps.enforce_project_caps(ctx, dry_run=True, usage_res=ur)
        self.assertEqual(res_ok["items"][0]["status"], "dry_run")

    def test_list_project_caps_hoists_resolve_pricing(self):
        cfg = make_test_config(workspace={"projects": ["proj-1", "proj-2", "proj-3", "proj-4"]})
        app, _ = build_test_app(cfg=cfg)
        ctx = _admin_ctx(app)
        app.store.mutate(spend_caps.PROJECT_CAPS_DOC, lambda d: d.update({
            "projects": {f"proj-{i}": {"project_id": f"proj-{i}", "amount": 100.0, "currency": "USD",
                                       "action": "hard_cap", "exceptions": ["e1@co.com", "e2@co.com", "e3@co.com"]}
                         for i in range(1, 5)},
        }))
        ur = usage_svc.UsageResult("logs")
        ur.ok = True
        ur.records = 12
        for em in ("e1@co.com", "e2@co.com", "e3@co.com"):
            ur.users[em] = {"by_project": {f"proj-{i}": {"requests": 1, "total_tokens": 10, "by_model": {}}
                                           for i in range(1, 5)}}
        calls = {"n": 0}
        real_rp = pricing_svc.resolve_pricing

        def counting_rp(*a, **kw):
            calls["n"] += 1
            return real_rp(*a, **kw)

        with mock.patch.object(usage_svc, "collect_usage", return_value=ur), \
             mock.patch.object(enforcers, "read_project_cap_state", return_value={}), \
             mock.patch.object(spend_caps, "_project_number_or_none", return_value="12345"), \
             mock.patch.object(pricing_svc, "resolve_pricing", side_effect=counting_rp):
            spend_caps.list_project_caps(ctx)
        self.assertEqual(calls["n"], 1)


class CC_P0_4_And_P2_13_14_15_CapRequestsTests(unittest.TestCase):
    def _setup_app(self):
        cfg = make_test_config(caps={"cost_cap": 10.0, "period": "monthly", "enforcement_mode": "manual"})
        app, _ = build_test_app(cfg=cfg)
        return app

    def test_slow_approve_rolled_forward_does_not_revert_or_reemit(self):
        app = self._setup_app()
        t0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.timezone.utc)
        delivered = []
        app.webhook_sender = lambda u, b, h: (delivered.append(json.loads(b)), 200)[1]
        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [{"id": "wh_aaaaaaaaaaaa", "name": "t", "url": "https://h.example.com",
                          "events": ["cap_request.decided"], "enabled": True, "secret": "s"}],
        }))
        with mock.patch.object(cap_requests, "utcnow", return_value=t0):
            req = cap_requests.create_request(_admin_ctx(app, body={
                "email": ALICE, "requested": {"cost_cap": 50.0}, "reason": "need more",
            }, caller_id="req-1"))
        rid = req["id"]

        real_put = caps.put_user_cap

        def slow_put(sub_ctx, **kw):
            out = real_put(sub_ctx, **kw)
            # Simulate >120s stall: peer recovers stale journal and rolls request forward to approved!
            t_late = t0 + dt.timedelta(seconds=cap_requests.CLAIM_TTL_SECONDS + 5)
            rec = cap_requests.recover_stale_journals(_admin_ctx(app, caller_id="peer"), now=t_late)
            self.assertEqual(rec["rolled_forward"], 1)
            return out

        with mock.patch.object(cap_requests, "utcnow", return_value=t0 + dt.timedelta(seconds=1)), \
             mock.patch.object(caps, "put_user_cap", side_effect=slow_put):
            res = cap_requests.approve_request(_admin_ctx(app, path_params={"request_id": rid},
                                                          body={"duration": "period_end"}, caller_id="approver-1"))
        self.assertEqual(res["status"], "approved")
        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc["rules"][ALICE]["cost_cap"], 50.0)
        self.assertEqual(len(delivered), 1)

    def test_approve_except_never_reverts_when_already_approved(self):
        app = self._setup_app()
        t0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.timezone.utc)
        with mock.patch.object(cap_requests, "utcnow", return_value=t0):
            req = cap_requests.create_request(_admin_ctx(app, body={
                "email": ALICE, "requested": {"cost_cap": 80.0}, "reason": "burst",
            }))
        rid = req["id"]
        real_put = caps.put_user_cap

        def put_then_boom(sub_ctx, **kw):
            real_put(sub_ctx, **kw)
            cap_requests.recover_stale_journals(
                _admin_ctx(app), now=t0 + dt.timedelta(seconds=cap_requests.CLAIM_TTL_SECONDS + 10)
            )
            raise RuntimeError("post-write response network drop")

        with mock.patch.object(cap_requests, "utcnow", return_value=t0 + dt.timedelta(seconds=1)), \
             mock.patch.object(caps, "put_user_cap", side_effect=put_then_boom):
            with self.assertRaises(RuntimeError):
                cap_requests.approve_request(_admin_ctx(app, path_params={"request_id": rid}))
        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc["rules"][ALICE]["cost_cap"], 80.0)

    def test_approve_409_on_concurrent_admin_edit(self):
        app = self._setup_app()
        t0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.timezone.utc)
        caps.put_user_cap(_admin_ctx(app, path_params={"email": ALICE}, body={"type": "limit", "cost_cap": 20.0}))
        with mock.patch.object(cap_requests, "utcnow", return_value=t0):
            req = cap_requests.create_request(_admin_ctx(app, body={
                "email": ALICE, "requested": {"cost_cap": 60.0}, "reason": "more",
            }))
        rid = req["id"]
        real_put = caps.put_user_cap
        raced = {"done": False}

        def race_put(sub_ctx, **kw):
            if not raced["done"]:
                raced["done"] = True
                # Concurrent admin replaces alice's rule with a block
                real_put(_admin_ctx(app, path_params={"email": ALICE}, body={"type": "block", "reason": "sec"}))
            return real_put(sub_ctx, **kw)

        with mock.patch.object(cap_requests, "utcnow", return_value=t0 + dt.timedelta(seconds=1)), \
             mock.patch.object(caps, "put_user_cap", side_effect=race_put):
            with self.assertRaises(ApiError) as cm:
                cap_requests.approve_request(_admin_ctx(app, path_params={"request_id": rid}))
        self.assertEqual(cm.exception.status, 409)
        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc["rules"][ALICE]["type"], "block")

    def test_permanent_approval_clears_until_and_supersedes_pending(self):
        app = self._setup_app()
        t0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.timezone.utc)
        with mock.patch.object(cap_requests, "utcnow", return_value=t0):
            r1 = cap_requests.create_request(_admin_ctx(app, body={
                "email": ALICE, "requested": {"cost_cap": 30.0}, "reason": "temp", "duration": "period_end",
            }))
            a1 = cap_requests.approve_request(_admin_ctx(app, path_params={"request_id": r1["id"]}))
        self.assertEqual(a1["restore_status"], "pending")
        self.assertIsNotNone(a1["restore_at"])

        with mock.patch.object(cap_requests, "utcnow", return_value=t0 + dt.timedelta(hours=1)):
            r2 = cap_requests.create_request(_admin_ctx(app, body={
                "email": ALICE, "requested": {"cost_cap": 50.0}, "reason": "perm", "duration": "permanent",
            }))
            a2 = cap_requests.approve_request(_admin_ctx(app, path_params={"request_id": r2["id"]}))
        self.assertEqual(a2["duration"], "permanent")
        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertIsNone(udoc["rules"][ALICE].get("until"))
        got1 = cap_requests.get_request(_admin_ctx(app, path_params={"request_id": r1["id"]}))
        self.assertEqual(got1["restore_status"], "skipped_admin_modified")

    def test_create_idempotency_scoped_by_caller_and_ttl_and_status_docs(self):
        self.assertIn(cap_requests.CAP_REQUESTS_DOC, caps._STATUS_DOCS)  # pylint: disable=protected-access
        app = self._setup_app()
        t0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.timezone.utc)
        with mock.patch.object(cap_requests, "utcnow", return_value=t0):
            r1 = cap_requests.create_request(_admin_ctx(
                app, body={"email": ALICE, "requested": {"cost_cap": 30.0}, "reason": "r1"},
                headers={"idempotency-key": "same-key"}, caller_id="caller-a",
            ))
            # Different caller can reuse same key without 409!
            r2 = cap_requests.create_request(_admin_ctx(
                app, body={"email": BOB, "requested": {"cost_cap": 40.0}, "reason": "r2"},
                headers={"idempotency-key": "same-key"}, caller_id="caller-b",
            ))
            self.assertNotEqual(r1["id"], r2["id"])
            # Same caller replay within TTL returns idempotent_replay=True with 0 mutations
            with mock.patch.object(app.store, "mutate", wraps=app.store.mutate) as m_spy:
                rep = cap_requests.create_request(_admin_ctx(
                    app, body={"email": ALICE, "requested": {"cost_cap": 30.0}, "reason": "r1"},
                    headers={"idempotency-key": "same-key"}, caller_id="caller-a",
                ))
            self.assertTrue(rep["idempotent_replay"])
            self.assertEqual(rep["id"], r1["id"])
            self.assertEqual(m_spy.call_count, 0)

        # Cancel r1 and advance past TTL -> same caller can reuse key for a new request
        cap_requests.cancel_request(_admin_ctx(app, path_params={"request_id": r1["id"]}, caller_id="caller-a"))
        with mock.patch.object(cap_requests, "utcnow",
                               return_value=t0 + dt.timedelta(seconds=cap_requests.IDEM_TTL_SECONDS + 10)):
            r3 = cap_requests.create_request(_admin_ctx(
                app, body={"email": ALICE, "requested": {"cost_cap": 99.0}, "reason": "r3"},
                headers={"idempotency-key": "same-key"}, caller_id="caller-a",
            ))
        self.assertNotEqual(r3["id"], r1["id"])
        self.assertFalse(r3.get("idempotent_replay"))

    def test_restore_expired_batches_user_caps_and_scopes_inline(self):
        app = self._setup_app()
        t0 = dt.datetime(2026, 6, 1, 10, 0, tzinfo=dt.timezone.utc)
        for i in range(10):
            em = f"u{i}@company.com"
            with mock.patch.object(cap_requests, "utcnow", return_value=t0):
                req = cap_requests.create_request(_admin_ctx(app, body={
                    "email": em, "requested": {"cost_cap": 50.0}, "reason": "r",
                }))
                cap_requests.approve_request(_admin_ctx(app, path_params={"request_id": req["id"]}))
        t_after = dt.datetime(2026, 7, 2, 0, 0, tzinfo=dt.timezone.utc)
        # Creating a request for u0 only restores u0 (leaving u1..u9 pending)
        with mock.patch.object(cap_requests, "utcnow", return_value=t_after):
            cap_requests.create_request(_admin_ctx(app, body={
                "email": "u0@company.com", "requested": {"cost_cap": 60.0}, "reason": "next",
            }))
        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertNotIn("u0@company.com", udoc.get("rules") or {})
        self.assertIn("u1@company.com", udoc.get("rules") or {})

        # Full restore_expired restores remaining 9 users in ONE user_caps mutation
        muts = []
        real_mut = app.store.mutate

        def spy(name, fn, *a, **kw):
            if name == caps.USER_CAPS_DOC:
                muts.append(name)
            return real_mut(name, fn, *a, **kw)

        with mock.patch.object(app.store, "mutate", side_effect=spy):
            res = cap_requests.restore_expired(_admin_ctx(app), now=t_after)
        self.assertEqual(res["restored"], 9)
        self.assertEqual(len(muts), 1)


class CC_P1_8_9_11_12_And_P2_EnforceTests(unittest.TestCase):
    def test_mixed_case_wif_preserved_across_direct_write_and_extra_principals(self):
        app, gcp = build_test_app(cfg=make_test_config(caps={"enforcement_mode": "auto"}))
        ctx = _admin_ctx(app, path_params={"email": WIF_ALICE_MIXED}, body={"services": [AGY], "reason": "test"})
        caps.block_user(ctx)
        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc["blocks"][WIF_ALICE_KEY]["raw_principal"], WIF_ALICE_MIXED)
        ap = enforcers.project_attachment("test-ai-project")
        pol = enforcers.DenyPolicyClient(_admin_ctx(app)).get(ap, enforcers.DEFAULT_POLICY_ID, fresh=True)
        denied = pol["rules"][0]["denyRule"]["deniedPrincipals"]
        self.assertEqual(denied, [WIF_ALICE_MIXED])

        # Unblocking Bob (or blocking Bob with lowercase key) MUST NOT lowercase Alice's live WIF URI!
        caps.block_user(_admin_ctx(app, path_params={"email": WIF_BOB_KEY}, body={"services": [AGY]}))
        caps.unblock_user(_admin_ctx(app, path_params={"email": WIF_BOB_KEY}, body={}))
        pol2 = enforcers.DenyPolicyClient(_admin_ctx(app)).get(ap, enforcers.DEFAULT_POLICY_ID, fresh=True)
        self.assertEqual(pol2["rules"][0]["denyRule"]["deniedPrincipals"], [WIF_ALICE_MIXED])

        # Even if raw_principal is absent from state, live deny_state preserves exact casing AND extra_principals works
        live_state = enforcers.DenyState([
            enforcers.AttachmentState(ap, exists=True, by_principal={WIF_ALICE_MIXED: frozenset([AGY])})
        ])
        state = {"blocks": {WIF_ALICE_KEY: {"services": [AGY], "projects": None},
                            WIF_BOB_KEY: {"services": [GE], "projects": None}},
                 "rules": {}, "suspensions": {}}
        desired = caps._desired_by_attachment(  # pylint: disable=protected-access
            _admin_ctx(app), caps.effective_policy(_admin_ctx(app)), state, live_state,
            extra_principals={WIF_BOB_KEY: WIF_BOB_MIXED},
        )
        self.assertIn(WIF_ALICE_MIXED, desired[ap])
        self.assertIn(WIF_BOB_MIXED, desired[ap])

    def test_incomplete_coverage_surfaced_in_g1_payload_run_summary_and_job_summarize(self):
        projects = [f"proj-{i:03d}" for i in range(30)]
        app, _ = build_test_app(cfg=make_test_config(
            workspace={"project_id": projects[0], "projects": projects},
            caps={"deny_attachment": "projects", "enforcement_mode": "manual"},
        ))
        ctx = _admin_ctx(app)
        ur = usage_svc.UsageResult("logs")
        ur.ok = True
        ur.records = 1
        ur.token_sources = {AGY: "logs", PLATFORM: "logs"}
        with mock.patch.object(usage_svc, "collect_usage", return_value=ur):
            payload, _ = caps.compute_caps_status(ctx, fresh=True)
        self.assertTrue(payload["incomplete_coverage"])
        self.assertEqual(payload["omitted_projects"], 5)
        g1 = next(g for g in payload["gates"] if g["id"] == "G1_POLICY_READABLE")
        self.assertEqual(g1["status"], "warn")
        self.assertIn("5", g1["detail"])
        self.assertTrue(g1["incomplete_coverage"])
        self.assertEqual(g1["omitted_projects"], 5)

        with mock.patch.object(usage_svc, "collect_usage", return_value=ur):
            run_out = caps.enforce_cycle(ctx, dry_run=False, use_job_if_configured=False)
        self.assertTrue(run_out["incomplete_coverage"])
        self.assertEqual(run_out["omitted_projects"], 5)
        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertTrue(udoc["last_run"]["incomplete_coverage"])
        self.assertEqual(udoc["last_run"]["omitted_projects"], 5)
        summ = enforce_job.summarize(run_out)
        self.assertTrue(summ["incompleteCoverage"])
        self.assertEqual(summ["omittedProjects"], 5)

    def test_legacy_apply_allows_3000_union_across_10_projects_of_300(self):
        projects = [f"proj-{i:02d}" for i in range(10)]
        app, _ = build_test_app(cfg=make_test_config(
            workspace={"project_id": projects[0], "projects": projects},
            caps={"deny_attachment": "projects"},
        ))
        ctx = _admin_ctx(app)
        per_ap = {}
        atts = []
        for i, p in enumerate(projects):
            ap = enforcers.project_attachment(p)
            atts.append(enforcers.AttachmentState(ap, exists=False))
            per_ap[ap] = {f"principal://goog/subject/u{i}_{j}@company.com": frozenset([AGY]) for j in range(300)}
        state = enforcers.DenyState(atts)
        res = enforcers.apply(ctx, state, {}, dry_run=True, per_attachment=per_ap)
        self.assertEqual(res["violations"], [])

    def test_enforce_cycle_delegates_immediately_and_does_not_hold_write_lock(self):
        app, _ = build_test_app(cfg=make_test_config(caps={"enforcement_job": VALID_JOB, "enforcement_mode": "auto"}))
        ctx = _admin_ctx(app)
        with mock.patch.object(caps, "_trigger_enforcer_job", return_value={"job": VALID_JOB, "execution": "e1"}) as trig, \
             mock.patch.object(caps, "prepare_cycle", side_effect=AssertionError("must not call prepare_cycle")), \
             mock.patch.object(caps, "evaluate_cycle", side_effect=AssertionError("must not call evaluate_cycle")):
            out = caps.enforce_cycle(ctx, dry_run=False, use_job_if_configured=True)
        self.assertEqual(trig.call_count, 1)
        self.assertEqual(out["result"], "job_started")

        # dry_run=True must NOT acquire _WRITE_LOCK (even while another thread holds it!)
        app2, _ = build_test_app(cfg=make_test_config())
        ur = usage_svc.UsageResult("logs")
        ur.ok = True
        ur.records = 1
        with caps._WRITE_LOCK:  # pylint: disable=protected-access
            with mock.patch.object(usage_svc, "collect_usage", return_value=ur):
                res_box = {}

                def run_dry():
                    res_box["out"] = caps.enforce_cycle(_admin_ctx(app2), dry_run=True)

                th = threading.Thread(target=run_dry)
                th.start()
                th.join(timeout=5.0)
                self.assertFalse(th.is_alive(), "dry_run blocked on _WRITE_LOCK")
                self.assertEqual(res_box["out"]["result"], "dry_run")

    def test_store_compact_json_and_monotonic_epoch_prevents_stale_cache_regression(self):
        # Compact GCS JSON
        captured = {}

        class _FakeGcp:
            def request(self, method, url, **kw):
                captured["body"] = kw["data"]
                return {"generation": "2"}, {}

        gb = GcsBackend(_FakeGcp(), "bkt", "pref", lambda: "qp")
        gb.save("user_caps", {"b": 1, "a": {"x": 2, "y": [1, 2, 3]}}, 1)
        self.assertEqual(captured["body"], b'{"a":{"x":2,"y":[1,2,3]},"b":1}')

        # Concurrent load(gen=1) must NOT overwrite mutate(gen=2)
        entered = threading.Event()
        release = threading.Event()

        class _RacingBackend(MemoryBackend):
            backend = "gcs"
            durable = True

            def __init__(self):
                super().__init__()
                self.intercept = False

            def load(self, name):
                doc, gen = super().load(name)
                if self.intercept:
                    self.intercept = False
                    entered.set()
                    release.wait(timeout=5.0)
                return doc, gen

        rb = _RacingBackend()
        rb._docs["api_keys"] = ({"revoked": False}, 10)  # pylint: disable=protected-access
        st = DocStore(rb, read_ttl=60.0)
        rb.intercept = True
        t_load = threading.Thread(target=lambda: st.load("api_keys"))
        t_load.start()
        self.assertTrue(entered.wait(timeout=5.0))
        # Simulate another thread finishing backend save + mutate while t_load holds stale gen=10
        rb._docs["api_keys"] = ({"revoked": True}, 11)  # pylint: disable=protected-access
        st.mutate("api_keys", lambda d: d.update(revoked=True, v=2))  # gen=12
        release.set()
        t_load.join(timeout=5.0)
        cached_doc, cached_gen = st.load("api_keys")
        self.assertEqual(cached_gen, 12)
        self.assertTrue(cached_doc["revoked"])

    def test_invalidate_caps_caches_clears_preview(self):
        app, _ = build_test_app(cfg=make_test_config(server={"cache_ttl_seconds": 60}))
        app.cache.set(("preview", "usage", "k"), "val", 60)
        caps._invalidate_caps_caches(_admin_ctx(app))  # pylint: disable=protected-access
        self.assertEqual(app.cache.get(("preview", "usage", "k")), (False, None))

    def test_webhook_thresholds_empty_list_preserved(self):
        app, _ = build_test_app(cfg=make_test_config(caps={"webhook_thresholds": []}))
        ctx = _admin_ctx(app)
        view = caps.public_policy_view(ctx, caps.effective_policy(ctx))
        self.assertEqual(view["webhook_thresholds"], [])

    def test_applied_denies_services_empty_noop_and_live_doc_prune_and_truncation(self):
        doc = {
            "applied_denies": {
                "policy_id": "gcp-ai-caps-managed",
                "deny_attachment": "projects",
                "by_person": {ALICE: {"ap1": [AGY, PLATFORM]}},
            }
        }
        changed = caps._prune_applied_denies_in_doc(doc, people=(ALICE,), target_services=[])  # pylint: disable=protected-access
        self.assertFalse(changed)
        self.assertEqual(doc["applied_denies"]["by_person"][ALICE], {"ap1": [AGY, PLATFORM]})

        # _update_applied_denies_after_direct preserves concurrently added block in live doc
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _admin_ctx(app)
        ap = enforcers.project_attachment("test-ai-project")
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
            "blocks": {BOB: {"services": [AGY], "projects": None}},
            "applied_denies": {
                "policy_id": enforcers.DEFAULT_POLICY_ID,
                "deny_attachment": "projects",
                "by_person": {BOB: {ap: [AGY]}},
            },
        }))
        stale_state = {"blocks": {}, "rules": {}, "suspensions": {}}
        ds = enforcers.DenyState([enforcers.AttachmentState(ap, exists=True)])
        caps._update_applied_denies_after_direct(  # pylint: disable=protected-access
            ctx, stale_state, ds, {}, {"items": [{"attachment": ap, "status": "applied"}], "violations": []},
            affected_people=(ALICE,),
        )
        live, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertIn(BOB, live["applied_denies"]["by_person"])

        # external_deny_changes capped at 100 in doc, 50 in webhook payload
        big_people = {f"u{i:04d}@company.com" for i in range(250)}
        d_ext: dict = {}
        now = dt.datetime(2026, 6, 1, 12, 0, tzinfo=dt.timezone.utc)
        run_obj, to_notify = caps._record_external_deny_changes_in_doc(d_ext, ctx, {ap: big_people}, now=now)  # pylint: disable=protected-access
        self.assertEqual(len(run_obj["people"]), caps.MAX_EXTERNAL_CHANGE_PEOPLE)
        self.assertEqual(run_obj["people_count"], 250)
        self.assertTrue(run_obj["people_truncated"])
        self.assertEqual(len(d_ext["external_deny_changes"]["people"]), caps.MAX_EXTERNAL_CHANGE_PEOPLE)
        self.assertEqual(len(to_notify[0][2]["people"]), caps.MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE)
        self.assertEqual(to_notify[0][2]["count"], 250)
        self.assertTrue(to_notify[0][2]["people_truncated"])

    def test_webhooks_claim_before_deliver_deterministic_id_zero_hook_skip_and_ipv6_ipv4_interleave(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _admin_ctx(app)
        # 0 webhooks -> 0 mutate calls
        with mock.patch.object(app.store, "mutate", wraps=app.store.mutate) as spy:
            self.assertFalse(webhooks.notify_once(ctx, "k0", "user.blocked", {"x": 1}))
        self.assertEqual(spy.call_count, 0)

        # Claim-before-deliver blocks concurrent duplicate & releases on failure; deterministic id/Idempotency-Key
        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [{"id": "wh_111111111111", "name": "h", "url": "https://h.example.com",
                          "events": ["user.blocked"], "enabled": True, "secret": "s"}],
            "notified": {},
        }))
        in_flight = threading.Event()
        release = threading.Event()
        seen_calls = []

        def slow_fail(url, body, headers):
            seen_calls.append((json.loads(body), dict(headers)))
            in_flight.set()
            release.wait(timeout=5.0)
            return 500

        app.webhook_sender = slow_fail
        r_a = {}
        t_a = threading.Thread(target=lambda: r_a.update(v=webhooks.notify_once(ctx, "k-race", "user.blocked", {"a": 1})))
        t_a.start()
        self.assertTrue(in_flight.wait(timeout=5.0))
        # Concurrent caller must see claim and NOT send a second HTTP POST
        self.assertFalse(webhooks.notify_once(ctx, "k-race", "user.blocked", {"a": 1}))
        self.assertEqual(len(seen_calls), 1)
        release.set()
        t_a.join(timeout=5.0)
        self.assertFalse(r_a["v"])

        # Retry succeeds and carries identical deterministic event id & Idempotency-Key
        app.webhook_sender = lambda u, b, h: (seen_calls.append((json.loads(b), dict(h))), 200)[1]
        self.assertTrue(webhooks.notify_once(ctx, "k-race", "user.blocked", {"a": 1}))
        self.assertEqual(len(seen_calls), 2)
        self.assertEqual(seen_calls[0][0]["id"], seen_calls[1][0]["id"])
        self.assertEqual(seen_calls[0][1]["Idempotency-Key"], seen_calls[1][1]["Idempotency-Key"])

        # Interleave IPv6/IPv4 within MAX_PINNED_ADDRS
        tried = []

        class _Conn:
            def __init__(self, host, pinned_ip, **kw):
                self.ip = pinned_ip
                self.sock = None

            def connect(self):
                tried.append(self.ip)
                raise OSError("refused")

            def close(self):
                pass

        addrs = ["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "93.184.216.34", "93.184.216.35"]
        with mock.patch("usage_caps_api.config.resolve_public_ips", return_value=(addrs, None)), \
             mock.patch.object(webhooks, "_PinnedHTTPSConnection", _Conn):
            with self.assertRaises(OSError):
                webhooks.open_pinned_https("https://hooks.example.com/x")
        self.assertEqual(tried, ["2001:db8::1", "93.184.216.34", "2001:db8::2", "93.184.216.35"])

    def test_p2_1_group_delete_preview_sa_impact_hint_sa_exposure_and_order(self):
        env = Env(mode="auto", services=[AGY, PLATFORM])
        self.addCleanup(env.close)
        groups.create_group(env.ctx({"id": "g-high", "name": "g-high", "priority": 1, "members": [APP]}))
        groups.create_group(env.ctx({"id": "g-low", "name": "g-low", "priority": 10, "members": [APP]}))
        env.use(APP, requests=10)
        groups.put_group_cap(env.ctx(
            dict({"type": "limit", "request_cap": 100, "on_limit": "block", "service_account_action": "block"}, **CONFIRM),
            group_id="g-high",
        ))
        groups.put_group_cap(env.ctx(
            dict({"type": "limit", "request_cap": 5, "on_limit": "block", "service_account_action": "block"}, **CONFIRM),
            group_id="g-low",
        ))
        # Preview group_delete works
        prev = policy_preview.preview_handler(env.ctx({"change": {"target": "group_delete", "id": "g-high"}}))
        self.assertIn(APP, [r["email"] for r in prev["would_suspend"]])
        self.assertTrue(prev["confirmation"]["required"])

        # 409 message mentions ?confirm_service_account_impact=true
        with self.assertRaises(ApiError) as cm:
            groups.delete_group(env.ctx(group_id="g-high"))
        self.assertEqual(cm.exception.code, "service_account_confirmation_required")
        self.assertIn("?confirm_service_account_impact=true", cm.exception.message)

        # delete_group deletes user_caps/model_rules BEFORE groups doc
        order = []
        real_mut = env.store.mutate

        def spy(name, fn, *a, **kw):
            order.append(name)
            return real_mut(name, fn, *a, **kw)

        with mock.patch.object(env.store, "mutate", side_effect=spy):
            groups.delete_group(env.ctx(params={"confirm_service_account_impact": "true"}, group_id="g-high"))
        self.assertLess(order.index(caps.USER_CAPS_DOC), order.index(groups.GROUPS_DOC))
        self.assertLess(order.index("user_model_rules"), order.index(groups.GROUPS_DOC))

        # sa_exposure: narrowing metered_services or adding looser per-project cap under tighter * is NOT a false 409
        env2 = Env(mode="auto", services=[AGY, PLATFORM])
        self.addCleanup(env2.close)
        groups.create_group(env2.ctx({"id": "g-wide", "name": "g-wide", "priority": 1, "members": [APP]}))
        groups.create_group(env2.ctx({"id": "g-narrow", "name": "g-narrow", "priority": 10, "members": [APP]}))
        groups.put_group_cap(env2.ctx(
            dict({"type": "limit", "request_cap": 10, "metered_services": [AGY, PLATFORM],
                  "on_limit": "block", "service_account_action": "block"}, **CONFIRM),
            group_id="g-wide",
        ))
        groups.put_group_cap(env2.ctx(
            dict({"type": "limit", "request_cap": 10, "metered_services": [AGY],
                  "project_caps": {HUB: {"request_cap": 50, "on_limit": "block"}},
                  "on_limit": "block", "service_account_action": "block"}, **CONFIRM),
            group_id="g-narrow",
        ))
        before_exp = sa_exposure.Exposure(env2.ctx())
        # Deleting g-wide falls back to g-narrow (strictly narrower metered_services=[AGY] + looser project cap 50):
        # sa_exposure._grown_accounts must NOT falsely flag 409!
        groups.delete_group(env2.ctx(group_id="g-wide"))
        self.assertEqual(sa_exposure._grown_accounts(before_exp, sa_exposure.Exposure(env2.ctx())), {})  # pylint: disable=protected-access
        # Deleting a group to fall back to a TIGHTER per-project cap (5 < 10) MUST trigger 409
        groups.create_group(env2.ctx({"id": "g-tight", "name": "g-tight", "priority": 20, "members": [APP]}))
        groups.put_group_cap(env2.ctx(
            dict({"type": "limit", "project_caps": {HUB: {"request_cap": 5, "on_limit": "block"}},
                  "metered_services": [AGY], "on_limit": "block", "service_account_action": "block"}, **CONFIRM),
            group_id="g-tight",
        ))
        with self.assertRaises(ApiError) as cm2:
            groups.delete_group(env2.ctx(group_id="g-narrow"))
        self.assertEqual(cm2.exception.code, "service_account_confirmation_required")

    def test_p2_17_protection_includes_ancestor_folder_denials(self):
        app, _ = build_test_app(cfg=make_test_config(workspace={"projects": ["p-child", "p-other"]}))
        ctx = _admin_ctx(app)
        app.store.mutate(protection.PROTECTED_DOC, lambda d: d.update(accounts=["broken"]))
        folder_ap = "cloudresourcemanager.googleapis.com/folders/777"
        child_ap = enforcers.project_attachment("p-child")
        other_ap = enforcers.project_attachment("p-other")
        sa_uri = identity.principal_uri(APP)
        deny_capacity._mutate(ctx, lambda d: d.update(hierarchy={"p-child": {"ancestors": [folder_ap], "at": 9999999999}}))  # pylint: disable=protected-access
        state = enforcers.DenyState([
            enforcers.AttachmentState(folder_ap, exists=True, by_principal={sa_uri: frozenset([AGY])}),
            enforcers.AttachmentState(child_ap, exists=False),
            enforcers.AttachmentState(other_ap, exists=False),
        ])
        _, per, _ = protection.filter_desired(ctx, state, {}, {
            child_ap: {sa_uri: frozenset([AGY, PLATFORM])},
            other_ap: {sa_uri: frozenset([AGY])},
        })
        self.assertEqual(per[child_ap][sa_uri], frozenset([AGY]))
        self.assertNotIn(sa_uri, per[other_ap])

    def test_p2_18_pack_host_condition_intersection_and_max_rules_guard(self):
        a = "principal://goog/subject/a@co.com"
        b = "principal://goog/subject/b@co.com"
        lk = (frozenset([AGY, PLATFORM]), ("projects", frozenset(["p1", "p2"])))
        cur = dl.Host(attachment="org/1", shards={"base": dl.Shard(policy_id="base", exists=True, rules={lk: {a, b}})})
        # At max_rules=1, expanding a to {p1, p2, p3} pins live {p1, p2} subset and leaves {p3} unpacked
        desired = {
            (frozenset([AGY, PLATFORM]), ("projects", frozenset(["p1", "p2", "p3"]))): {a},
            lk: {b},
        }
        unpacked = []
        packed = dl.pack_host(desired, cur, "base", tag_key="1/t", max_rules=1, unpacked=unpacked)
        self.assertEqual(sum(len(r) for r in packed.values()), 1)
        self.assertIn(a, packed["base"][lk])
        self.assertTrue(any(p == a and any(k[1] == ("projects", frozenset(["p3"])) for k in ks) for p, ks in unpacked))

        # Splitting a's services to {AGY} while b stays on {AGY, PLATFORM} at max_rules=1 must not exceed 1 rule
        desired_split = {
            (frozenset([AGY]), ("projects", frozenset(["p1", "p2"]))): {a},
            lk: {b},
        }
        unpacked2 = []
        packed2 = dl.pack_host(desired_split, cur, "base", tag_key="1/t", max_rules=1, unpacked=unpacked2)
        self.assertEqual(sum(len(r) for r in packed2.values()), 1)

    def test_def_e27_and_p2_1_openapi_schema(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(root, "openapi.yaml"), "r", encoding="utf-8") as fh:
            spec = yaml.safe_load(fh)
        cap_upd = spec["components"]["schemas"]["CapPolicyUpdate"]["properties"]
        self.assertIn("cycle_days", cap_upd)
        self.assertEqual((cap_upd["cycle_days"]["type"], cap_upd["cycle_days"]["minimum"], cap_upd["cycle_days"]["maximum"]),
                         ("integer", 1, 92))
        self.assertIn("cycle_start", cap_upd)
        self.assertEqual(cap_upd["cycle_start"]["type"], "string")
        all_of = spec["paths"]["/v1/caps/policy/preview"]["post"]["requestBody"]["content"]["application/json"]["schema"]["allOf"]
        target_enum = all_of[1]["properties"]["change"]["properties"]["target"]["enum"]
        self.assertIn("group_delete", target_enum)

    def test_obs_5_preview_scopes_project_degraded_and_unrelated_pricing_incomplete(self):
        # Unrelated policy keys (group_resolution) do not touch project caps, while project target & currency do.
        self.assertFalse(policy_preview._touches_project_caps({"group_resolution": "strictest"}, None))
        self.assertFalse(policy_preview._touches_project_caps({}, {"target": "group_delete", "id": "g1", "method": "DELETE"}))
        self.assertTrue(policy_preview._touches_project_caps({}, {"target": "project", "id": "p1", "method": "PUT"}))
        self.assertTrue(policy_preview._touches_project_caps({"currency": "KRW"}, None))
        self.assertTrue(policy_preview._touches_project_caps({}, None))


if __name__ == "__main__":
    unittest.main()
