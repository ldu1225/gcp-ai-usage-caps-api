"""Permanent unit regression tests for Caps API Notification P1 & P2 fixes (NTF-P1-01 .. NTF-P1-07,
NTF-P2-01 .. NTF-P2-07, NTF-P2-12)."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import io
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
from contextlib import redirect_stdout
from unittest import mock

UNIT_DIR = os.path.dirname(os.path.abspath(__file__))
if UNIT_DIR not in sys.path:
    sys.path.insert(0, UNIT_DIR)

import support as caps_support  # noqa: E402
from usage_caps_api import auth, config, enforce_job  # noqa: E402
from usage_caps_api.app import App  # noqa: E402
from usage_caps_api.gcp import GcpError  # noqa: E402
from usage_caps_api.services import (  # noqa: E402
    base as svc_base,
    cap_requests,
    caps as caps_svc,
    enforcers,
    governance_cycle,
    groups as groups_svc,
    model_registry,
    protection,
    readiness,
    spend_caps,
    usage_events,
    user_model_rules,
    webhooks,
)

ADMIN_TOKEN = "gcpai_boot_secret_1234567890"


def _admin_caller() -> auth.Caller:
    return auth.Caller(
        id="key:notif_admin",
        name="Notification Test Admin",
        auth_type="api_key",
        scopes=frozenset(auth.ALL_SCOPES),
        rate_key="key:notif_admin",
    )


def _verify_hmac(secret: str, headers: dict, raw_body: bytes) -> bool:
    ts = headers.get("X-Webhook-Timestamp", "")
    sig = headers.get("X-Signature-256", "")
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        ("%s." % ts).encode("ascii") + raw_body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(sig, expected)


def _make_env(*, cfg_overrides=None, sender=None, gcp=None):
    usage_events.reset()
    cfg = caps_support.make_test_config(**(cfg_overrides or {}))
    delivered: list[dict] = []
    lock = threading.Lock()

    def default_sender(url, body, headers):
        ev = json.loads(body.decode("utf-8"))
        with lock:
            delivered.append({
                "url": url,
                "headers": dict(headers),
                "raw": body,
                "json": ev,
                "at": time.monotonic(),
            })
        return 200

    app, fake_gcp = caps_support.build_test_app(
        cfg=cfg,
        gcp=gcp,
        webhook_sender=sender or default_sender,
    )
    ctx = svc_base.Ctx(app, app.config, _admin_caller())
    return app, fake_gcp, ctx, delivered


def _register_hook(ctx, url="https://hooks.customer.example/caps", events=None, name="primary", fmt=None):
    body = {"url": url, "name": name}
    if events is not None:
        body["events"] = events
    if fmt is not None:
        body["format"] = fmt
    with mock.patch.object(config, "resolve_public_ips", return_value=(["93.184.216.34"], None)):
        return webhooks.create_webhook(ctx.child(body=body))


class NtfP1NotificationFixesTests(unittest.TestCase):
    def setUp(self):
        self._orig_backoff = webhooks.RETRY_BACKOFF_SECONDS
        webhooks.RETRY_BACKOFF_SECONDS = (0.01, 0.02)

    def tearDown(self):
        webhooks.RETRY_BACKOFF_SECONDS = self._orig_backoff

    # -----------------------------------------------------------------------
    # NTF-P1-01: Safety gates (G1-G7), abort audit, Job exit code, IAM failure
    # -----------------------------------------------------------------------
    def test_ntf_p1_01_g1_abort_audit_webhook_and_job_exit_code(self):
        app, gcp, ctx, delivered = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto", "token_cap": 100}})
        _register_hook(ctx)
        gcp.rest_handlers.append((
            lambda m, u, p, b: m == "GET" and "/denypolicies" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="no deny viewer")),
        ))
        gcp.log_entries.append(caps_support.make_inference_entry("u1@example.com", prompt=500, cand=500))

        res = caps_svc.enforce_cycle(ctx, trigger="scheduler", dry_run=False)
        self.assertEqual(res["result"], "aborted")

        # Audit entry MUST be written on G1 abort
        audit_doc, _ = app.store.load("audit_local", fresh=True)
        enforce_audits = [e for e in (audit_doc.get("entries") or []) if e.get("action") == "caps.enforce"]
        self.assertEqual(len(enforce_audits), 1)
        self.assertEqual(enforce_audits[0]["details"]["result"], "aborted")
        self.assertTrue(enforce_audits[0]["details"]["aborted"])
        self.assertIn("G1_POLICY_READABLE", enforce_audits[0]["details"]["failed_gates"])

        # Gate webhook MUST fire once and dedupe on repeated run the same day
        gate_evs = [d["json"] for d in delivered if d["json"]["event"] == "enforcement.gate_triggered"]
        self.assertEqual(len(gate_evs), 1)
        self.assertEqual(gate_evs[0]["data"]["gate"], "G1_POLICY_READABLE")
        self.assertEqual(gate_evs[0]["data"]["status"], "fail")
        self.assertTrue(gate_evs[0]["data"]["aborted"])

        before_repeat = len(delivered)
        caps_svc.enforce_cycle(ctx, trigger="scheduler", dry_run=False)
        repeat_gates = [d for d in delivered[before_repeat:] if d["json"]["event"] == "enforcement.gate_triggered"]
        self.assertEqual(repeat_gates, [])

        # enforce_job returns EXIT_FAILED (1) on hard G1 abort in apply mode, EXIT_OK (0) on --dry-run
        buf_apply = io.StringIO()
        with redirect_stdout(buf_apply):
            rc_apply = enforce_job.main(["--trigger", "scheduler"], app=app, environ={})
        self.assertEqual(rc_apply, enforce_job.EXIT_FAILED)
        out_line = json.loads(buf_apply.getvalue().strip().splitlines()[-1])
        self.assertEqual(out_line["severity"], "ERROR")
        self.assertTrue(out_line["aborted"])

        buf_dry = io.StringIO()
        with redirect_stdout(buf_dry):
            rc_dry = enforce_job.main(["--dry-run", "--trigger", "scheduler"], app=app, environ={})
        self.assertEqual(rc_dry, enforce_job.EXIT_OK)

    def test_ntf_p1_01_g7_g4_g3_and_iam_apply_failure_webhooks(self):
        # G7 Surge Guard
        app7, gcp7, ctx7, del7 = _make_env(cfg_overrides={
            "caps": {"enforcement_mode": "auto", "token_cap": 100, "surge_guard_min": 2, "surge_guard_ratio": 0.5}
        })
        _register_hook(ctx7)
        for i in range(4):
            gcp7.log_entries.append(caps_support.make_inference_entry(f"s{i}@example.com", prompt=500, cand=500))
        caps_svc.enforce_cycle(ctx7, trigger="scheduler", dry_run=False)
        g7_evs = [d["json"]["data"] for d in del7 if d["json"]["event"] == "enforcement.gate_triggered"]
        self.assertTrue(any(e["gate"] == "G7_SURGE_GUARD" and e["surge_held"] == 4 for e in g7_evs), g7_evs)

        # G4 Change Budget
        app4, gcp4, ctx4, del4 = _make_env(cfg_overrides={
            "caps": {"enforcement_mode": "auto", "token_cap": 100, "surge_guard_min": 100,
                     "change_budget_min": 1, "change_budget_ratio": 0.1}
        })
        _register_hook(ctx4)
        for i in range(3):
            gcp4.log_entries.append(caps_support.make_inference_entry(f"b{i}@example.com", prompt=500, cand=500))
        caps_svc.enforce_cycle(ctx4, trigger="scheduler", dry_run=False)
        g4_evs = [d["json"]["data"] for d in del4 if d["json"]["event"] == "enforcement.gate_triggered"]
        self.assertTrue(any(e["gate"] == "G4_CHANGE_BUDGET" and e["deferred"] == 2 for e in g4_evs), g4_evs)

        # G3 Telemetry Degraded -> emits gate webhook, but job exits EXIT_OK (warn, not hard abort)
        app3, gcp3, ctx3, del3 = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto", "token_cap": 100}})
        _register_hook(ctx3)
        gcp3.rest_handlers.append((
            lambda m, u, p, b: "logging.googleapis.com" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="logs denied")),
        ))
        caps_svc.enforce_cycle(ctx3, trigger="scheduler", dry_run=False)
        g3_evs = [d["json"]["data"] for d in del3 if d["json"]["event"] == "enforcement.gate_triggered"]
        self.assertTrue(any(e["gate"] == "G3_TELEMETRY_HEALTHY" and e["status"] == "warn" for e in g3_evs), g3_evs)
        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            rc3 = enforce_job.main(["--trigger", "scheduler"], app=app3, environ={})
        self.assertEqual(rc3, enforce_job.EXIT_OK)

        # Empty healthy workspace must NOT emit noisy G3 gate alert
        app_empty, _gcp_e, ctx_e, del_e = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto"}})
        _register_hook(ctx_e)
        caps_svc.enforce_cycle(ctx_e, trigger="scheduler", dry_run=False)
        self.assertEqual([d for d in del_e if d["json"]["event"] == "enforcement.gate_triggered"], [])

        # IAM apply failure -> enforcement.failed
        app_f, gcp_f, ctx_f, del_f = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto", "token_cap": 100}})
        _register_hook(ctx_f)
        gcp_f.log_entries.append(caps_support.make_inference_entry("fail@example.com", prompt=500, cand=500))
        gcp_f.rest_handlers.append((
            lambda m, u, p, b: m == "POST" and "/denypolicies" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="iam denied")),
        ))
        res_f = caps_svc.enforce_cycle(ctx_f, trigger="scheduler", dry_run=False)
        self.assertEqual(res_f["result"], "failed")
        fail_evs = [d["json"]["data"] for d in del_f if d["json"]["event"] == "enforcement.failed"]
        self.assertEqual(len(fail_evs), 1)
        self.assertEqual(fail_evs[0]["scope"], "user_caps")
        self.assertIn("denied", fail_evs[0]["errors"])

    # -----------------------------------------------------------------------
    # NTF-P1-02 & NTF-P1-03: Project caps warnings, notify action, delete lift,
    # same-month re-enforcement, and failed-lift rollback
    # -----------------------------------------------------------------------
    def test_ntf_p1_02_and_03_project_caps_full_lifecycle(self):
        app, gcp, ctx, delivered = _make_env(cfg_overrides={
            "workspace": {"project_id": "proj-hard", "projects": ["proj-hard", "proj-notify"], "org_id": "123456789012"},
            "caps": {"enforcement_mode": "auto", "period": "monthly"},
        })
        _register_hook(ctx)

        # 1) Hard cap at 85% -> emits project_cap.threshold_reached (80%)
        spend_caps.put_project_cap(ctx.child(path_params={"project_id": "proj-hard"}, body={
            "amount": 100.0, "currency": "USD", "action": "hard_cap", "service_accounts": "exempt",
        }))
        gcp.log_entries.append(caps_support.make_inference_entry("alice@example.com", project="proj-hard", prompt=0, cand=8_500_000))
        before = len(delivered)
        spend_caps.enforce_project_caps(ctx, dry_run=False, projects_filter=["proj-hard"])
        ev_85 = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in ev_85], ["project_cap.threshold_reached"])
        self.assertEqual(ev_85[0]["data"]["threshold_pct"], 80)
        self.assertEqual(ev_85[0]["data"]["action"], "hard_cap")

        # 2) Notify-only project cap at 120% -> emits 80% + 100% project_cap.threshold_reached, NO IAM Deny
        spend_caps.put_project_cap(ctx.child(path_params={"project_id": "proj-notify"}, body={
            "amount": 100.0, "currency": "USD", "action": "notify",
        }))
        gcp.log_entries.append(caps_support.make_inference_entry("alice@example.com", project="proj-notify", prompt=0, cand=12_000_000))
        before = len(delivered)
        spend_caps.enforce_project_caps(ctx, dry_run=False, projects_filter=["proj-notify"])
        ev_notify = [d["json"] for d in delivered[before:]]
        self.assertEqual([(e["event"], e["data"]["threshold_pct"]) for e in ev_notify], [
            ("project_cap.threshold_reached", 80),
            ("project_cap.threshold_reached", 100),
        ])
        self.assertEqual(ev_notify[1]["data"]["enforcement_status"], "notify_only")
        self.assertFalse(any("proj-notify" in k for k in gcp.deny_policies))

        # Re-run -> deduped cleanly
        before = len(delivered)
        spend_caps.enforce_project_caps(ctx, dry_run=False, projects_filter=["proj-notify"])
        self.assertEqual(delivered[before:], [])

        # 3) Hard cap crosses 120% -> enforced + project_cap.enforced
        gcp.log_entries.append(caps_support.make_inference_entry("alice@example.com", project="proj-hard", prompt=0, cand=3_500_000))
        before = len(delivered)
        spend_caps.enforce_project_caps(ctx, dry_run=False, projects_filter=["proj-hard"])
        ev_120 = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in ev_120], ["project_cap.enforced"])
        self.assertEqual(ev_120[0]["data"]["enforcement_status"], "enforced")

        # 4) DELETE actively enforced cap -> removes IAM Deny & emits project_cap.lifted (reason="deleted")
        before = len(delivered)
        spend_caps.delete_project_cap(ctx.child(path_params={"project_id": "proj-hard"}))
        ev_del = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in ev_del], ["project_cap.lifted"])
        self.assertEqual(ev_del[0]["data"]["reason"], "deleted")
        self.assertFalse(any("gcp-ai-caps-project-cap" in k for k in gcp.deny_policies))

        # 5) Re-create in SAME month (within same second!) -> enforces AND fires project_cap.enforced again
        before = len(delivered)
        spend_caps.put_project_cap(ctx.child(path_params={"project_id": "proj-hard"}, body={
            "amount": 110.0, "currency": "USD", "action": "hard_cap", "service_accounts": "exempt",
        }))
        ev_reenf = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in ev_reenf], ["project_cap.enforced"])
        # Repeat run -> deduped
        before = len(delivered)
        spend_caps.enforce_project_caps(ctx, dry_run=False, projects_filter=["proj-hard"])
        self.assertEqual(delivered[before:], [])

        # 6) Lift fails in IAM -> rolls back lifted_period, returns status="failed", emits NO project_cap.lifted
        gcp.rest_handlers.append((
            lambda m, u, p, b: m == "DELETE" and "gcp-ai-caps-project-cap" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="iam denied")),
        ))
        before = len(delivered)
        lift_res = spend_caps.lift_project_cap(ctx.child(path_params={"project_id": "proj-hard"}))
        ev_fail = [d["json"]["event"] for d in delivered[before:]]
        self.assertEqual(lift_res["status"], "failed")
        self.assertEqual(lift_res["state"], spend_caps.ENFORCED)
        self.assertNotIn("project_cap.lifted", ev_fail)
        self.assertIn("enforcement.failed", ev_fail)
        pdoc, _ = app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
        self.assertIsNone(pdoc["projects"]["proj-hard"].get("lifted_period"))
        self.assertIsNotNone(pdoc["projects"]["proj-hard"].get("enforced_period"))

    def test_ntf_p1_02_usage_events_project_cap_threshold_and_cross_path_dedupe(self):
        app, gcp, ctx, delivered = _make_env(cfg_overrides={
            "workspace": {"project_id": "proj-ev", "projects": ["proj-ev"]},
            "caps": {"enforcement_mode": "auto", "period": "monthly"},
        })
        _register_hook(ctx)
        spend_caps.put_project_cap(ctx.child(path_params={"project_id": "proj-ev"}, body={
            "amount": 100.0, "currency": "USD", "action": "notify",
        }))
        # Push a real-time Pub/Sub usage event worth $120 (12M output tokens on gemini-test-pro)
        entry = caps_support.make_inference_entry("alice@example.com", project="proj-ev", prompt=0, cand=12_000_000)
        import base64
        pub_body = {"message": {"data": base64.b64encode(json.dumps(entry).encode("utf-8")).decode("ascii")}}
        usage_events.handle_usage_event(ctx.child(body=pub_body))
        ev_rt = [(d["json"]["event"], d["json"]["data"].get("threshold_pct")) for d in delivered
                 if d["json"]["event"] == "project_cap.threshold_reached"]
        self.assertEqual(ev_rt, [("project_cap.threshold_reached", 80), ("project_cap.threshold_reached", 100)])

        # Scheduled enforce_project_caps afterward MUST dedupe with 0 duplicate alerts
        gcp.log_entries.append(entry)
        before = len(delivered)
        spend_caps.enforce_project_caps(ctx, dry_run=False, projects_filter=["proj-ev"])
        self.assertEqual([d for d in delivered[before:] if d["json"]["event"] == "project_cap.threshold_reached"], [])

    # -----------------------------------------------------------------------
    # NTF-P1-04 & NTF-P1-05: Direct overrides, group mutations, no false positives
    # -----------------------------------------------------------------------
    def test_ntf_p1_04_direct_override_and_group_webhooks(self):
        app, gcp, ctx, delivered = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto"}})
        _register_hook(ctx)

        # User PUT type=block -> user.blocked
        before = len(delivered)
        caps_svc.put_user_cap(ctx.child(path_params={"email": "u2@example.com"}, body={"type": "block", "note": "ov"}))
        evs = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in evs], ["user.blocked"])
        self.assertEqual(evs[0]["data"]["trigger"], "user_cap_override")
        self.assertEqual(evs[0]["data"]["principal_type"], "user")
        self.assertTrue(evs[0]["data"]["enforcement_applied"])

        # User DELETE lifting type=block -> user.unblocked
        before = len(delivered)
        caps_svc.delete_user_cap(ctx.child(path_params={"email": "u2@example.com"}))
        evs = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in evs], ["user.unblocked"])
        self.assertEqual(evs[0]["data"]["trigger"], "user_cap_deleted")

        # User PUT type=block then replace with type=limit -> user.unblocked
        caps_svc.put_user_cap(ctx.child(path_params={"email": "u3@example.com"}, body={"type": "block"}))
        before = len(delivered)
        caps_svc.put_user_cap(ctx.child(path_params={"email": "u3@example.com"}, body={"type": "limit", "token_cap": 1000}))
        self.assertEqual([d["json"]["event"] for d in delivered[before:]], ["user.unblocked"])

        # Group PATCH members & excluded -> group.membership_changed
        groups_svc.create_group(ctx.child(body={"id": "eng", "members": ["a@example.com"]}))
        before = len(delivered)
        groups_svc.patch_group(ctx.child(path_params={"group_id": "eng"}, body={"members": ["a@example.com", "b@example.com"]}))
        evs = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in evs], ["group.membership_changed"])
        self.assertEqual(evs[0]["data"]["added"], ["b@example.com"])
        self.assertEqual(evs[0]["data"]["removed"], [])

        before = len(delivered)
        groups_svc.patch_group(ctx.child(path_params={"group_id": "eng"}, body={"excluded": ["b@example.com"]}))
        evs = [d["json"] for d in delivered[before:]]
        self.assertEqual([e["event"] for e in evs], ["group.membership_changed"])
        self.assertEqual(evs[0]["data"]["removed"], ["b@example.com"])

        # PUT /v1/caps/groups/eng type=block -> group.blocked, DELETE /v1/caps/groups/eng -> group.unblocked
        before = len(delivered)
        groups_svc.put_group_cap(ctx.child(path_params={"group_id": "eng"}, body={"type": "block"}))
        self.assertEqual([d["json"]["event"] for d in delivered[before:]], ["group.blocked"])
        before = len(delivered)
        groups_svc.delete_group_cap(ctx.child(path_params={"group_id": "eng"}))
        self.assertEqual([d["json"]["event"] for d in delivered[before:]], ["group.unblocked"])

        # DELETE blocked group -> group.unblocked
        groups_svc.put_group_cap(ctx.child(path_params={"group_id": "eng"}, body={"type": "block"}))
        before = len(delivered)
        groups_svc.delete_group(ctx.child(path_params={"group_id": "eng"}))
        self.assertEqual([d["json"]["event"] for d in delivered[before:]], ["group.unblocked"])

    def test_ntf_p1_05_no_false_positive_blocks_on_notify_only_or_iam_failure(self):
        # 1) notify_only backend -> 0 user.blocked / group.blocked
        app_no, _gcp_no, ctx_no, del_no = _make_env(cfg_overrides={"caps": {"enforcement_backend": "notify_only"}})
        _register_hook(ctx_no)
        caps_svc.block_user(ctx_no.child(path_params={"email": "u1@example.com"}, body={"reason": "test"}))
        caps_svc.put_user_cap(ctx_no.child(path_params={"email": "u2@example.com"}, body={"type": "block"}))
        groups_svc.create_group(ctx_no.child(body={"id": "g1", "members": ["u1@example.com"]}))
        groups_svc.block_group(ctx_no.child(path_params={"group_id": "g1"}, body={"reason": "test"}))
        groups_svc.put_group_cap(ctx_no.child(path_params={"group_id": "g1"}, body={"type": "block"}))
        self.assertEqual([d["json"]["event"] for d in del_no], [])

        # 2) IAM failure on block_user, block_group, and user_model_rules -> 0 user.blocked / group.blocked
        app_f, gcp_f, ctx_f, del_f = _make_env(cfg_overrides={
            "caps": {"enforcement_mode": "auto"},
            "models": {"violation_action": "block_service"},
        })
        _register_hook(ctx_f)
        gcp_f.rest_handlers.append((
            lambda m, u, p, b: m == "POST" and "/denypolicies" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="iam denied")),
        ))
        caps_svc.block_user(ctx_f.child(path_params={"email": "f1@example.com"}, body={"reason": "test"}))
        groups_svc.create_group(ctx_f.child(body={"id": "gf", "members": ["f2@example.com"]}))
        groups_svc.block_group(ctx_f.child(path_params={"group_id": "gf"}, body={"reason": "test"}))
        self.assertNotIn("user.blocked", [d["json"]["event"] for d in del_f])
        self.assertNotIn("group.blocked", [d["json"]["event"] for d in del_f])

        user_model_rules.put_user_rule(ctx_f.child(
            path_params={"email": "viol@example.com"},
            body={"mode": "deny_list", "models": ["claude-test-sonnet"], "on_violation": "block_service"},
        ))
        gcp_f.log_entries.append(caps_support.make_inference_entry("viol@example.com", model="claude-test-sonnet", prompt=100, cand=100))
        before = len(del_f)
        with mock.patch.object(caps_svc, "_reconcile_direct_change", side_effect=RuntimeError("iam_down")):
            user_model_rules.evaluate_all(ctx_f, dry_run=False, trigger="scheduler")
        viol_evs = [(d["json"]["event"], d["json"]["data"].get("enforcement_applied")) for d in del_f[before:]]
        self.assertIn(("user.model_violation", False), viol_evs)
        self.assertFalse(any(e == "user.blocked" for e, _ in viol_evs))

    # -----------------------------------------------------------------------
    # NTF-P1-06: Unified shared group pool per_project / service_caps & dedupe
    # -----------------------------------------------------------------------
    def test_ntf_p1_06_group_pool_per_project_and_cross_path_dedupe(self):
        app, gcp, ctx, delivered = _make_env(cfg_overrides={
            "workspace": {"project_id": "proj-a", "projects": ["proj-a", "proj-b"]},
            "caps": {"enforcement_mode": "manual", "period": "monthly"},
        })
        _register_hook(ctx)
        groups_svc.create_group(ctx.child(body={"id": "eng", "members": ["a@example.com", "b@example.com"]}))
        groups_svc.put_group_cap(ctx.child(path_params={"group_id": "eng"}, body={
            "type": "limit", "pool": "shared", "scope": "per_project", "token_cap": 100_000,
        }))

        # Project A breaches via real-time usage_event first
        import base64
        entry_a = caps_support.make_inference_entry("a@example.com", project="proj-a", prompt=90_000, cand=20_000)
        usage_events.handle_usage_event(ctx.child(body={
            "message": {"data": base64.b64encode(json.dumps(entry_a).encode("utf-8")).decode("ascii")}
        }))
        rt_pool_evs = [(d["json"]["event"], d["json"]["data"].get("project"), d["json"]["data"].get("threshold_pct"))
                       for d in delivered if d["json"]["event"].startswith("group.cap_")]
        self.assertEqual(rt_pool_evs, [
            ("group.cap_threshold_reached", "proj-a", 80),
            ("group.cap_exceeded", "proj-a", 100),
        ])

        # Scheduled enforce_cycle with proj-a in logs MUST emit 0 duplicates for proj-a!
        gcp.log_entries.append(entry_a)
        before = len(delivered)
        caps_svc.enforce_cycle(ctx, trigger="scheduler", dry_run=False)
        self.assertEqual([d for d in delivered[before:] if d["json"]["event"].startswith("group.cap_")], [])

        # Project B now breaches -> MUST emit BOTH 80% and 100% for proj-b (never dropped!)
        gcp.log_entries.append(caps_support.make_inference_entry("b@example.com", project="proj-b", prompt=95_000, cand=20_000))
        before = len(delivered)
        caps_svc.enforce_cycle(ctx, trigger="scheduler", dry_run=False)
        p2_evs = [(d["json"]["event"], d["json"]["data"].get("project"), d["json"]["data"].get("threshold_pct"))
                  for d in delivered[before:] if d["json"]["event"].startswith("group.cap_")]
        self.assertEqual(p2_evs, [
            ("group.cap_threshold_reached", "proj-b", 80),
            ("group.cap_exceeded", "proj-b", 100),
        ])

    # -----------------------------------------------------------------------
    # NTF-P1-07: Webhooks after IAM apply, retries, concurrency & circuit breaker
    # -----------------------------------------------------------------------
    def test_ntf_p1_07_ordering_retries_and_circuit_breaker(self):
        # 1) Verify enforcers.apply runs BEFORE threshold webhooks
        order: list[str] = []

        def order_sender(url, body, headers):
            order.append("webhook:" + headers["X-Webhook-Event"])
            return 200

        app, gcp, ctx, _ = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto", "token_cap": 100}},
                                     sender=order_sender)
        _register_hook(ctx)
        gcp.log_entries.append(caps_support.make_inference_entry("ord@example.com", prompt=500, cand=500))
        real_apply = enforcers.apply

        def spy_apply(*a, **kw):
            order.append("iam_apply")
            return real_apply(*a, **kw)

        with mock.patch.object(enforcers, "apply", side_effect=spy_apply):
            caps_svc.enforce_cycle(ctx, trigger="scheduler", dry_run=False)
        self.assertIn("iam_apply", order)
        wh_positions = [i for i, x in enumerate(order) if x.startswith("webhook:")]
        self.assertTrue(wh_positions)
        self.assertLess(order.index("iam_apply"), min(wh_positions), order)

        # 2) Bounded retry on transient 503 / TimeoutError, NO retry on 400 or redirect ValueError
        outcomes = [503, TimeoutError("blip"), 200]
        calls = {"n": 0}

        def retry_sender(url, body, headers):
            calls["n"] += 1
            nxt = outcomes.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        app_r, _gcp_r, ctx_r, _ = _make_env(sender=retry_sender)
        _register_hook(ctx_r, events=["user.blocked"])
        res_r = webhooks.dispatch_event(ctx_r, "user.blocked", {"email": "r@example.com"})
        self.assertTrue(res_r[0]["delivered"])
        self.assertEqual(calls["n"], 3)

        calls["n"] = 0
        outcomes[:] = [ValueError("webhook redirect blocked (HTTP 302)")]
        res_nr = webhooks.dispatch_event(ctx_r, "user.blocked", {"email": "r@example.com"})
        self.assertFalse(res_nr[0]["delivered"])
        self.assertEqual(res_nr[0]["error"], "redirect_blocked")
        self.assertEqual(calls["n"], 1)

        calls["n"] = 0
        outcomes[:] = [400]
        res_400 = webhooks.dispatch_event(ctx_r, "user.blocked", {"email": "r@example.com"})
        self.assertFalse(res_400[0]["delivered"])
        self.assertEqual(res_400[0]["error"], "http_400")
        self.assertEqual(calls["n"], 1)

        # 3) Circuit breaker in dispatch_events_batch: 15 events, h1 dead, h2 healthy
        counts = {"h1": 0, "h2": 0}
        lock = threading.Lock()

        def cb_sender(url, body, headers):
            with lock:
                if "h1" in url:
                    counts["h1"] += 1
                    raise TimeoutError("h1 hung")
                counts["h2"] += 1
            return 200

        app_cb, _gcp_cb, ctx_cb, _ = _make_env(sender=cb_sender)
        _register_hook(ctx_cb, url="https://h1.customer.example/wh", events=["user.blocked"], name="h1")
        _register_hook(ctx_cb, url="https://h2.customer.example/wh", events=["user.blocked"], name="h2")
        batch = [("user.blocked", {"email": f"u{i}@example.com"}) for i in range(20)]
        res_cb = webhooks.dispatch_events_batch(ctx_cb, batch, retries=1, breaker_threshold=2)
        self.assertEqual(counts["h2"], 20)
        # h1 must be short-circuited well before 20 * 2 = 40 attempts!
        self.assertLess(counts["h1"], 25)
        skipped_h1 = sum(1 for row in res_cb for r in row if r["webhook_id"] and r.get("error") == "circuit_open")
        self.assertGreater(skipped_h1, 0)


class NtfP2NotificationFixesTests(unittest.TestCase):
    def setUp(self):
        self._orig_backoff = webhooks.RETRY_BACKOFF_SECONDS
        webhooks.RETRY_BACKOFF_SECONDS = (0.01, 0.02)

    def tearDown(self):
        webhooks.RETRY_BACKOFF_SECONDS = self._orig_backoff

    # -----------------------------------------------------------------------
    # NTF-P2-01: _extract_period_start & pruning across all key formats
    # -----------------------------------------------------------------------
    def test_ntf_p2_01_extract_period_start_and_pruning(self):
        samples = {
            "alice@example.com|2026-12-01T00:00:00Z|80": "2026-12-01T00:00:00Z",
            "group.cap_exceeded|eng|2026-12-01T00:00:00Z|100": "2026-12-01T00:00:00Z",
            "group.cap_exceeded|eng|proj-a|2026-12-01T00:00:00Z|100": "2026-12-01T00:00:00Z",
            "group.cap_exceeded|eng|proj-a|svc:antigravity|2026-12-01T00:00:00Z|100": "2026-12-01T00:00:00Z",
            "wtu.pool_threshold_reached|proj-a|plus|global|2026-12-20T00:00:00Z|90": "2026-12-20T00:00:00Z",
            "project_cap.threshold_reached|proj-a|2026-12|2026-12-01T00:00:00Z|80|100:USD": "2026-12-01T00:00:00Z",
        }
        for key, want in samples.items():
            self.assertEqual(webhooks._extract_period_start(key), want, key)

        sent = {
            "group.cap_exceeded|eng|proj-a|2026-11-01T00:00:00Z|100": "2026-11-15T00:00:00Z",
            "wtu.pool_threshold_reached|proj-a|plus|global|2026-11-10T00:00:00Z|90": "2026-11-15T00:00:00Z",
            "group.cap_exceeded|eng|proj-a|2026-12-01T00:00:00Z|100": "2026-12-05T00:00:00Z",
        }
        webhooks._prune_notified(sent, active_period_starts={"2026-12-01T00:00:00Z"})
        self.assertEqual(list(sent.keys()), ["group.cap_exceeded|eng|proj-a|2026-12-01T00:00:00Z|100"])

    # -----------------------------------------------------------------------
    # NTF-P2-02: Payload fields & cap.exceeded without 100 in thresholds
    # -----------------------------------------------------------------------
    def test_ntf_p2_02_payload_fields_and_cap_exceeded_guarantee(self):
        app, gcp, ctx, delivered = _make_env(cfg_overrides={
            "caps": {"enforcement_mode": "manual", "period": "monthly", "token_cap": 100_000,
                     "webhook_thresholds": [50, 80, 90]},
        })
        _register_hook(ctx)
        gcp.log_entries.append(caps_support.make_inference_entry("bob@example.com", prompt=100_000, cand=20_000))
        caps_svc.enforce_cycle(ctx, trigger="scheduler", dry_run=False)
        evs = [(d["json"]["event"], d["json"]["data"]) for d in delivered]
        self.assertIn("cap.exceeded", [e for e, _ in evs])
        for _ev, data in evs:
            self.assertEqual(data.get("principal_type"), "user")
            self.assertEqual(data.get("on_limit"), "review")
            self.assertIn("matched_group_id", data)

        # Explicit empty [] stays disabled
        app_e, gcp_e, ctx_e, del_e = _make_env(cfg_overrides={
            "caps": {"enforcement_mode": "manual", "token_cap": 100, "webhook_thresholds": []},
        })
        _register_hook(ctx_e)
        gcp_e.log_entries.append(caps_support.make_inference_entry("quiet@example.com", prompt=500, cand=500))
        caps_svc.enforce_cycle(ctx_e, trigger="scheduler", dry_run=False)
        self.assertEqual([d for d in del_e if d["json"]["event"].startswith("cap.")], [])

    # -----------------------------------------------------------------------
    # NTF-P2-03: cap_request.restored webhook
    # -----------------------------------------------------------------------
    def test_ntf_p2_03_cap_request_restored_emits_for_restored_and_skipped(self):
        app, _gcp, ctx, delivered = _make_env(cfg_overrides={"caps": {"period": "monthly", "token_cap": 100_000}})
        _register_hook(ctx)

        cr1 = cap_requests.create_request(ctx.child(body={
            "email": "dev1@example.com", "requested": {"token_cap": 300_000}, "duration": "period_end", "reason": "sprint",
        }))
        cap_requests.approve_request(ctx.child(path_params={"request_id": cr1["id"]}, body={"note": "ok"}))

        cr2 = cap_requests.create_request(ctx.child(body={
            "email": "dev2@example.com", "requested": {"token_cap": 300_000}, "duration": "period_end", "reason": "sprint",
        }))
        cap_requests.approve_request(ctx.child(path_params={"request_id": cr2["id"]}, body={"note": "ok"}))
        # Admin modifies dev2's rule -> restore should be skipped_admin_modified
        caps_svc.put_user_cap(ctx.child(path_params={"email": "dev2@example.com"},
                                        body={"type": "limit", "token_cap": 500_000}))

        before = len(delivered)
        future = dt.datetime(2027, 2, 1, 0, 1, tzinfo=dt.timezone.utc)
        res = cap_requests.restore_expired(ctx, now=future)
        self.assertEqual(res, {"restored": 1, "skipped": 1})
        rest_evs = {d["json"]["data"]["email"]: d["json"]["data"]
                    for d in delivered[before:] if d["json"]["event"] == "cap_request.restored"}
        self.assertEqual(set(rest_evs), {"dev1@example.com", "dev2@example.com"})
        self.assertEqual(rest_evs["dev1@example.com"]["restore_status"], "restored")
        self.assertEqual(rest_evs["dev2@example.com"]["restore_status"], "skipped_admin_modified")

        # Repeat restore -> idempotent (0 new webhooks)
        before2 = len(delivered)
        cap_requests.restore_expired(ctx, now=future)
        self.assertEqual(delivered[before2:], [])

    # -----------------------------------------------------------------------
    # NTF-P2-04 & NTF-P2-05: Daily readiness check & lifecycle lower bound
    # -----------------------------------------------------------------------
    def test_ntf_p2_04_daily_readiness_check_in_governance_cycle(self):
        app, _gcp, ctx, delivered = _make_env()
        # 0 subscribers -> skipped without calling readiness.get_readiness
        with mock.patch.object(readiness, "get_readiness") as spy:
            r0 = governance_cycle.notify_readiness_daily(ctx)
        self.assertEqual(r0, {"skipped": "no_subscribers"})
        self.assertEqual(spy.call_count, 0)

        # Register readiness.degraded subscriber -> fires once, skips within 24h
        _register_hook(ctx, events=["readiness.degraded"])
        fake_rep = {"overall": "blocked", "summary": {"fail": 1}, "generated_at": "2026-12-26T00:00:00Z", "cached": False}
        t0 = dt.datetime(2026, 12, 26, 12, 0, 0, tzinfo=dt.timezone.utc)
        with mock.patch.object(readiness, "get_readiness", return_value=fake_rep) as spy:
            r1 = governance_cycle.notify_readiness_daily(ctx, now=t0)
            r2 = governance_cycle.notify_readiness_daily(ctx, now=t0 + dt.timedelta(hours=2))
        self.assertEqual(r1, {"checked": 1, "notified": 1})
        self.assertEqual(r2, {"skipped": "recent"})
        self.assertEqual(spy.call_count, 1)
        self.assertEqual([d["json"]["event"] for d in delivered], ["readiness.degraded"])

    def test_ntf_p2_05_model_lifecycle_lower_bound(self):
        app, _gcp, ctx, delivered = _make_env()
        _register_hook(ctx, events=["model.lifecycle_notice"])
        today = dt.datetime.now(dt.timezone.utc).date()
        ancient = (today - dt.timedelta(days=400)).isoformat()
        recent_past = (today - dt.timedelta(days=10)).isoformat()
        upcoming = (today + dt.timedelta(days=45)).isoformat()
        far_future = (today + dt.timedelta(days=200)).isoformat()
        app.store.mutate(model_registry.CATALOG_DOC, lambda d: d.update({
            "models": {
                "m-ancient": {"publisher": "google", "shutdown_date": ancient},
                "m-recent": {"publisher": "google", "shutdown_date": recent_past},
                "m-upcoming": {"publisher": "google", "deprecation_date": upcoming},
                "m-far": {"publisher": "google", "deprecation_date": far_future},
            }
        }) or d)
        res = governance_cycle.notify_model_lifecycle(ctx)
        self.assertEqual(res["notified"], 2)
        notified_models = {d["json"]["data"]["model"] for d in delivered}
        self.assertEqual(notified_models, {"m-recent", "m-upcoming"})

    # -----------------------------------------------------------------------
    # NTF-P2-06: PATCH, secret rotation, /test ping, delivery metadata & chat formats
    # -----------------------------------------------------------------------
    def test_ntf_p2_06_patch_rotate_test_ping_status_and_chat_format(self):
        app, _gcp, ctx, delivered = _make_env()
        with caps_support.LiveTestServer(app) as srv, \
             mock.patch.object(config, "resolve_public_ips", return_value=(["93.184.216.34"], None)):
            # 1) Create Slack-auto-detected webhook
            st, wh, _ = srv.request("POST", "/v1/admin/webhooks", token=ADMIN_TOKEN, body={
                "name": "slack-ops",
                "url": "https://hooks.slack.com/services/T0/B0/SECRET",
                "events": ["user.blocked"],
            })
            self.assertEqual(st, 201)
            wh_id = wh["id"]
            secret1 = wh["secret"]
            self.assertEqual(wh["format"], "generic")

            # 2) POST /v1/admin/webhooks/{id}/test -> signed webhook.test with "text" field & metadata persisted
            st, ping, _ = srv.request("POST", "/v1/admin/webhooks/%s/test" % wh_id, token=ADMIN_TOKEN, body={})
            self.assertEqual(st, 200)
            self.assertTrue(ping["delivered"])
            self.assertEqual(ping["status"], 200)
            self.assertEqual(ping["format"], "slack")
            self.assertIsInstance(ping["latency_ms"], int)
            self.assertEqual(len(delivered), 1)
            self.assertEqual(delivered[0]["json"]["event"], "webhook.test")
            self.assertIn("text", delivered[0]["json"])
            self.assertTrue(_verify_hmac(secret1, delivered[0]["headers"], delivered[0]["raw"]))

            # GET exposes delivery health, NEVER secret
            st, listed, _ = srv.request("GET", "/v1/admin/webhooks", token=ADMIN_TOKEN)
            self.assertEqual(st, 200)
            row = listed["data"][0]
            self.assertNotIn("secret", row)
            self.assertEqual(row["last_status"], 200)
            self.assertIsNone(row["last_error"])
            self.assertIsNotNone(row["last_attempt_at"])

            # 3) PATCH updates format/events/enabled and rotates secret (returned ONCE)
            st, patched, _ = srv.request("PATCH", "/v1/admin/webhooks/%s" % wh_id, token=ADMIN_TOKEN, body={
                "events": ["user.blocked", "enforcement.gate_triggered"],
                "format": "google_chat",
                "rotate_secret": True,
            })
            self.assertEqual(st, 200)
            secret2 = patched["secret"]
            self.assertTrue(secret2.startswith("whsec_"))
            self.assertNotEqual(secret1, secret2)
            self.assertEqual(patched["format"], "google_chat")

            # Audit log MUST NOT leak secret1 or secret2
            audit_doc, _ = app.store.load("audit_local", fresh=True)
            audit_dump = json.dumps(audit_doc)
            self.assertNotIn(secret1, audit_dump)
            self.assertNotIn(secret2, audit_dump)

            # Subsequent delivery signs with secret2 and neutralizes <> mention syntax
            webhooks.dispatch_event(ctx, "user.blocked", {
                "email": "<!channel>@example.com", "services": ["antigravity"], "projects": "all", "trigger": "manual",
            })
            last_ev = delivered[-1]
            self.assertTrue(_verify_hmac(secret2, last_ev["headers"], last_ev["raw"]))
            self.assertFalse(_verify_hmac(secret1, last_ev["headers"], last_ev["raw"]))
            self.assertIn("text", last_ev["json"])
            self.assertNotIn("<!channel>", last_ev["json"]["text"])

            # Non-admin scope rejected with 403 on PATCH and /test
            ro_key = auth.create_api_key(app.store, name="ro", scopes=["caps:read"])["key"]
            st_p, _, _ = srv.request("PATCH", "/v1/admin/webhooks/%s" % wh_id, token=ro_key, body={"enabled": False})
            st_t, _, _ = srv.request("POST", "/v1/admin/webhooks/%s/test" % wh_id, token=ro_key, body={})
            self.assertEqual(st_p, 403)
            self.assertEqual(st_t, 403)

    # -----------------------------------------------------------------------
    # NTF-P2-07: Protected SA auto-lift user.unblocked & unresolvable/withheld alerts
    # -----------------------------------------------------------------------
    def test_ntf_p2_07_protected_sa_lift_and_principal_alerts(self):
        app, gcp, ctx, delivered = _make_env(cfg_overrides={
            "hub": {"service_account_subjects": True},
            "caps": {"enforcement_mode": "auto"},
        })
        _register_hook(ctx)
        sa1 = "clean-bot@test-ai-project.iam.gserviceaccount.com"
        sa2 = "blocked-bot@test-ai-project.iam.gserviceaccount.com"

        # Registering an UNBLOCKED SA emits only protected_service_account.registered
        before = len(delivered)
        protection.put_protected(ctx.child(path_params={"email": sa1}, body={"note": "ok"}))
        self.assertEqual([d["json"]["event"] for d in delivered[before:]], ["protected_service_account.registered"])

        # Registering an actively BLOCKED SA lifts IAM deny AND emits user.unblocked (protected_registration)
        caps_svc.block_user(ctx.child(path_params={"email": sa2},
                                      body={"reason": "inc", "confirm_service_account_impact": True}))
        before = len(delivered)
        protection.put_protected(ctx.child(path_params={"email": sa2}, body={"note": "must run"}))
        evs = [(d["json"]["event"], d["json"]["data"].get("trigger")) for d in delivered[before:]]
        self.assertIn(("user.unblocked", "protected_registration"), evs)
        self.assertIn(("protected_service_account.registered", None), evs)

        # Unresolvable principals -> enforcement.gate_triggered (gate=PRINCIPAL_NOT_FOUND)
        before = len(delivered)
        caps_svc._report_unresolvable(ctx, {"missing": ["principal://goog/subject/deleted@example.com"]},
                                      trigger="scheduler")
        unres_evs = [d["json"]["data"] for d in delivered[before:] if d["json"]["event"] == "enforcement.gate_triggered"]
        self.assertEqual(len(unres_evs), 1)
        self.assertEqual(unres_evs[0]["gate"], "PRINCIPAL_NOT_FOUND")
        self.assertEqual(unres_evs[0]["principals"], ["deleted@example.com"])

        # Self-protection withheld -> enforcement.gate_triggered (gate=SELF_PROTECTION)
        before = len(delivered)
        caps_svc._notify_withheld_principals(ctx, [sa1], trigger="scheduler",
                                             now=dt.datetime(2026, 12, 26, 12, 0, tzinfo=dt.timezone.utc))
        wh_evs = [d["json"]["data"] for d in delivered[before:] if d["json"]["event"] == "enforcement.gate_triggered"]
        self.assertEqual(len(wh_evs), 1)
        self.assertEqual(wh_evs[0]["gate"], "SELF_PROTECTION")
        self.assertEqual(wh_evs[0]["principals"], [sa1])

    # -----------------------------------------------------------------------
    # NTF-P2-12: Unified monthly dedupe & schema for cloud_billing project caps
    # -----------------------------------------------------------------------
    def test_ntf_p2_12_billing_budget_monthly_dedupe_and_unified_schema(self):
        app, _gcp, ctx, delivered = _make_env(cfg_overrides={
            "workspace": {"billing": {"account_id": "012345-6789AB-CDEF01"}},
            "caps": {"spend_caps_enabled": True},
        })
        _register_hook(ctx, events=["project_cap.enforced"])
        live_resp = {
            "ok": True,
            "items": {
                "test-ai-project": {
                    "output_state": spend_caps.ENFORCED,
                    "budget": "billingAccounts/012345-6789AB-CDEF01/budgets/b1",
                    "amount": 500.0,
                    "currency": "USD",
                }
            },
        }
        day1 = ("2026-12", dt.datetime(2026, 12, 1, 0, 0, tzinfo=dt.timezone.utc),
                dt.datetime(2027, 1, 1, 0, 0, tzinfo=dt.timezone.utc))
        with mock.patch.object(spend_caps, "read_live_caps", return_value=live_resp), \
             mock.patch.object(spend_caps, "current_period", return_value=day1):
            r1 = governance_cycle.notify_enforced_project_caps(ctx)
            # Second call later in the same month MUST dedupe (not fire daily for 30 days!)
            r2 = governance_cycle.notify_enforced_project_caps(ctx)
        self.assertEqual(r1["notified"], 1)
        self.assertEqual(r2["notified"], 0)
        self.assertEqual(len(delivered), 1)
        data = delivered[0]["json"]["data"]
        for field in ("project_id", "mode", "period", "amount", "currency", "enforcement_status"):
            self.assertIn(field, data)
        self.assertEqual(data["mode"], "cloud_billing")
        self.assertEqual(data["period"], "2026-12")
        self.assertEqual(data["enforcement_status"], "enforced")

    # -----------------------------------------------------------------------
    # G2-P2-02: Unblock IAM failure suppresses false-positive webhooks &
    # put_project_cap edit removing live deny policy emits project_cap.lifted
    # -----------------------------------------------------------------------
    def test_g2_p2_02_unblock_iam_failure_and_project_cap_edit_lift_webhooks(self):
        # 1) unblock_user on IAM 403 failure MUST NOT emit user.unblocked
        app1, gcp1, ctx1, del1 = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto"}})
        _register_hook(ctx1)
        caps_svc.block_user(ctx1.child(path_params={"email": "u1@example.com"}, body={"reason": "inc"}))
        gcp1.rest_handlers.append((
            lambda m, u, p, b: m in ("PUT", "DELETE") and "/denypolicies" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="iam denied")),
        ))
        before = len(del1)
        caps_svc.unblock_user(ctx1.child(path_params={"email": "u1@example.com"}, body={"reason": "lift"}))
        self.assertNotIn("user.unblocked", [d["json"]["event"] for d in del1[before:]])

        # 2) unblock_group on IAM 403 failure MUST NOT emit group.unblocked;
        #    on success MUST include enforcement_applied and enforcement_mode
        app2, gcp2, ctx2, del2 = _make_env(cfg_overrides={"caps": {"enforcement_mode": "auto"}})
        _register_hook(ctx2)
        groups_svc.create_group(ctx2.child(body={"id": "g1", "members": ["u1@example.com"]}))
        groups_svc.block_group(ctx2.child(path_params={"group_id": "g1"}, body={"reason": "inc"}))
        fail_iam = [True]
        gcp2.rest_handlers.append((
            lambda m, u, p, b: fail_iam[0] and m in ("PUT", "DELETE") and "/denypolicies" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="iam denied")),
        ))
        before = len(del2)
        groups_svc.unblock_group(ctx2.child(path_params={"group_id": "g1"}, body={"reason": "lift"}))
        self.assertNotIn("group.unblocked", [d["json"]["event"] for d in del2[before:]])

        # Re-block and unblock cleanly -> emits group.unblocked with enforcement metadata
        fail_iam[0] = False
        groups_svc.block_group(ctx2.child(path_params={"group_id": "g1"}, body={"reason": "inc2"}))
        before = len(del2)
        groups_svc.unblock_group(ctx2.child(path_params={"group_id": "g1"}, body={"reason": "lift2"}))
        ub_evs = [d["json"]["data"] for d in del2[before:] if d["json"]["event"] == "group.unblocked"]
        self.assertEqual(len(ub_evs), 1)
        self.assertTrue(ub_evs[0]["enforcement_applied"])
        self.assertEqual(ub_evs[0]["enforcement_mode"], "direct")

        # 3) put_project_cap raising enforced $100 -> $200 emits project_cap.lifted (reason=cap_updated)
        app3, gcp3, ctx3, del3 = _make_env(cfg_overrides={
            "workspace": {"project_id": "proj-ed", "projects": ["proj-ed"], "org_id": "123456789012"},
            "caps": {"enforcement_mode": "auto", "period": "monthly"},
        })
        _register_hook(ctx3)
        gcp3.log_entries.append(caps_support.make_inference_entry("u1@example.com", project="proj-ed", prompt=0, cand=12_000_000))
        spend_caps.put_project_cap(ctx3.child(path_params={"project_id": "proj-ed"}, body={
            "amount": 100.0, "currency": "USD", "action": "hard_cap", "service_accounts": "exempt", "apply": True,
        }))
        before = len(del3)
        spend_caps.put_project_cap(ctx3.child(path_params={"project_id": "proj-ed"}, body={
            "amount": 200.0, "currency": "USD", "action": "hard_cap", "service_accounts": "exempt", "apply": True,
        }))
        lifted_raise = [d["json"]["data"] for d in del3[before:] if d["json"]["event"] == "project_cap.lifted"]
        self.assertEqual(len(lifted_raise), 1)
        self.assertEqual(lifted_raise[0]["reason"], "cap_updated")
        self.assertEqual(lifted_raise[0]["project_id"], "proj-ed")

        # 4) put_project_cap switching enforced hard_cap -> notify emits project_cap.lifted (reason=cap_updated)
        spend_caps.put_project_cap(ctx3.child(path_params={"project_id": "proj-ed"}, body={
            "amount": 100.0, "currency": "USD", "action": "hard_cap", "service_accounts": "exempt", "apply": True,
        }))
        before = len(del3)
        spend_caps.put_project_cap(ctx3.child(path_params={"project_id": "proj-ed"}, body={
            "amount": 100.0, "currency": "USD", "action": "notify", "service_accounts": "exempt", "apply": True,
        }))
        lifted_notify = [d["json"]["data"] for d in del3[before:] if d["json"]["event"] == "project_cap.lifted"]
        self.assertEqual(len(lifted_notify), 1)
        self.assertEqual(lifted_notify[0]["reason"], "cap_updated")

        # 5) put_project_cap raising enforced cap when IAM DELETE fails (403) MUST NOT emit project_cap.lifted
        spend_caps.put_project_cap(ctx3.child(path_params={"project_id": "proj-ed"}, body={
            "amount": 100.0, "currency": "USD", "action": "hard_cap", "service_accounts": "exempt", "apply": True,
        }))
        gcp3.rest_handlers.append((
            lambda m, u, p, b: m == "DELETE" and "gcp-ai-caps-project-cap" in u,
            lambda m, u, p, b: (_ for _ in ()).throw(GcpError("denied", status=403, message="iam denied")),
        ))
        before = len(del3)
        spend_caps.put_project_cap(ctx3.child(path_params={"project_id": "proj-ed"}, body={
            "amount": 200.0, "currency": "USD", "action": "hard_cap", "service_accounts": "exempt", "apply": True,
        }))
        self.assertNotIn("project_cap.lifted", [d["json"]["event"] for d in del3[before:]])


if __name__ == "__main__":
    unittest.main()
