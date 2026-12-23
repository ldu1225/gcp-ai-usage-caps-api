"""v1.9.1 enforcement remediation regression tests (DEF-C-01..DEF-C-18, DEF-A-15) + MBB/chaos checks."""

from __future__ import annotations

import datetime as dt
import json
import os
import random
import re
import unittest
from unittest import mock

from tests.unit.sa_caps_support import AGY, ALICE, APP, BATCH, BOB, CONFIRM, HUB, ORG, PLATFORM, TEAM, Env, uri
from tests.unit.support import FakeGcp, build_test_app, make_test_config
from tests.unit.test_deny_capacity_scale import ORG_AP, TAG_KEY, ScaleFakeGcp, scale_config, wf
from usage_caps_api import auth, identity
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    base as svc_base, caps, deny_capacity, deny_layout as dl, enforcers, groups, limits,
    policy_preview, protection, rollback, sa_exposure, spend_caps, usage as usage_svc, usage_events,
)

UTC = dt.timezone.utc
GE = "gemini_enterprise"
SA_APP_URI = "principal://iam.googleapis.com/projects/-/serviceAccounts/" + APP
SA_BATCH_URI = "principal://iam.googleapis.com/projects/-/serviceAccounts/" + BATCH


def _admin_ctx(app, *, body=None, params=None, path_params=None):
    caller = auth.Caller("admin", "Admin", "api_key", frozenset(auth.ALL_SCOPES), "admin")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params=path_params or {}, body=body or {})


class DefC01GuardPolicyTests(unittest.TestCase):
    """DEF-C-01: guard_policy preserves existing SA denials on shard/MBB moves and batch toggles when list unreadable,
    and propagates actual written set back to _execute_ops / legacy MBB so cov_count is never falsely incremented."""

    def setUp(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        self.addCleanup(lambda: enforcers._QUOTA_PRESSURE.update(at=None))  # pylint: disable=protected-access

    def _break_protected(self, store):
        orig = store.load

        def load(name, *a, **kw):
            if name == protection.PROTECTED_DOC:
                raise RuntimeError("gcs down")
            return orig(name, *a, **kw)

        store.load = load
        self.addCleanup(setattr, store, "load", orig)

    def test_batch_toggle_unreadable_keeps_predict_denial(self):
        cfg = make_test_config(hub={"service_account_subjects": True})
        app, gcp = build_test_app(cfg=cfg, gcp=FakeGcp())
        ctx = _admin_ctx(app)
        ap = enforcers.project_attachment(HUB)
        pid = enforcers.DEFAULT_POLICY_ID
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        # Seed live denial with endpoints.predict only (no batch permission).
        pol0 = enforcers.build_policy({SA_APP_URI: frozenset([PLATFORM])}, batch=False)
        gcp.deny_policies[enforcers._policy_url(ap, pid)] = dict(pol0, etag="e1")  # pylint: disable=protected-access
        self._break_protected(app.store)

        pol_want = enforcers.build_policy({SA_APP_URI: frozenset([PLATFORM]),
                                           "principal://goog/subject/" + ALICE: frozenset([PLATFORM])},
                                          etag="e1", batch=True)
        clean, removed = protection.guard_policy(client, ap, pid, pol_want)
        self.assertIn(SA_APP_URI, removed)
        sa_perms = set()
        alice_perms = set()
        for r in clean["rules"]:
            dr = r["denyRule"]
            if SA_APP_URI in dr["deniedPrincipals"]:
                sa_perms.update(dr["deniedPermissions"])
            if "principal://goog/subject/" + ALICE in dr["deniedPrincipals"]:
                alice_perms.update(dr["deniedPermissions"])
        self.assertEqual(sa_perms, {enforcers.SERVICE_PERMISSIONS[PLATFORM]})
        self.assertEqual(alice_perms, {enforcers.SERVICE_PERMISSIONS[PLATFORM], enforcers.BATCH_PERMISSION})

    def test_shard_move_unreadable_preserves_existing_sa_and_blocks_widening(self):
        cfg = scale_config()
        cfg["hub"]["service_account_subjects"] = True
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p1 = enforcers.project_attachment(HUB)
        p2 = enforcers.project_attachment(TEAM)
        base = enforcers.DEFAULT_POLICY_ID
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)

        # SA_APP_URI currently denied on p1 base shard; SA_BATCH_URI is NOT denied.
        sh_old = dl.Shard(policy_id=base, exists=True, etag="e1",
                          rules={(frozenset([AGY]), None): {SA_APP_URI}})
        phys = {p1: dl.Host(attachment=p1, shards={base: sh_old})}
        st = enforcers.DenyState([enforcers.AttachmentState(p1, exists=True, by_principal={SA_APP_URI: frozenset([AGY])})],
                                 physical=phys)
        client.known_sa_coverage = enforcers.build_sa_coverage(ctx, st, physical=phys)
        self._break_protected(app.store)

        # Destination shard p1/-s1 does not exist yet -> guard must keep SA_APP_URI, strip SA_BATCH_URI.
        pol_new = dl.build_shard_policy(
            {(frozenset([AGY]), None): {SA_APP_URI, SA_BATCH_URI}},
            tag_key=TAG_KEY, display="d",
            permissions={s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER},
            service_order=enforcers.SERVICE_ORDER,
        )
        clean, removed = protection.guard_policy(client, p1, base + "-s1", pol_new)
        kept = {p for r in clean["rules"] for p in r["denyRule"]["deniedPrincipals"]}
        self.assertEqual(kept, {SA_APP_URI})
        self.assertEqual(removed, {SA_BATCH_URI})

        # Widening SA_APP_URI to unrelated project p2 must be stripped!
        pol_p2 = dl.build_shard_policy(
            {(frozenset([AGY]), None): {SA_APP_URI}},
            tag_key=TAG_KEY, display="d",
            permissions={s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER},
            service_order=enforcers.SERVICE_ORDER,
        )
        clean2, removed2 = protection.guard_policy(client, p2, base, pol_p2)
        self.assertEqual(clean2["rules"], [])
        self.assertEqual(removed2, {SA_APP_URI})

    def test_execute_ops_does_not_increment_cov_when_guard_strips_destination(self):
        cfg = scale_config()
        cfg["hub"]["service_account_subjects"] = True
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p1 = enforcers.project_attachment(HUB)
        base = enforcers.DEFAULT_POLICY_ID
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)

        # Seed base shard with SA_APP_URI on fake GCP.
        pol_old = dl.build_shard_policy(
            {(frozenset([AGY]), None): {SA_APP_URI}},
            tag_key=TAG_KEY, display="d",
            permissions={s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER},
            service_order=enforcers.SERVICE_ORDER,
        )
        client.create(p1, base, pol_old)
        phys = {p1: deny_capacity.read_host(ctx, client, p1, base, [], fresh=True)}
        # Do NOT populate known_sa_coverage, forcing guard_policy to strip SA_APP_URI from -s1 create.
        self._break_protected(app.store)
        ops = [
            {"attachment": p1, "policy_id": base, "op": "delete",
             "have": {(frozenset([AGY]), None): {SA_APP_URI}}, "want": {},
             "etag": phys[p1].shards[base].etag},
            {"attachment": p1, "policy_id": base + "-s1", "op": "create",
             "have": {}, "want": {(frozenset([AGY]), None): {SA_APP_URI}}, "etag": None},
        ]
        results = deny_capacity._execute_ops(  # pylint: disable=protected-access
            ctx, client, ops, TAG_KEY, base=base, physical=phys, scope_points={p1},
        )[0]
        # Because guard stripped SA_APP_URI from -s1, cov_count stayed 1 and deleting `base` MUST be deferred!
        base_res = next(r for r in results if r["policy_id"] == base)
        self.assertEqual(base_res["status"], "deferred", results)
        # Base policy must still exist on fake GCP (no false unblock!).
        self.assertIsNotNone(client.get(p1, base, fresh=True))


class DefC02ShrinkageAndCascadeTests(unittest.TestCase):
    """DEF-C-02: plan_layout and pack_host pin already-blocked sticky users on shrinkage; pack_held cascades."""

    def test_plan_layout_pins_sticky_users_and_holds_only_new(self):
        p1 = enforcers.project_attachment("proj-a")
        sticky = {wf(i) for i in range(10)}
        new = {wf(i) for i in range(10, 15)}
        cur = {p1: dl.Host(attachment=p1, shards={
            "gcp-ai-caps-managed": dl.Shard("gcp-ai-caps-managed", exists=True,
                                            rules={(frozenset([AGY]), None): set(sticky)})
        })}
        logical = {p1: {p: frozenset([AGY]) for p in sticky | new}}
        res = dl.plan_layout(dl.PlanInput(
            logical=logical, targets={p1: frozenset(["proj-a"])}, hierarchy={},
            current=cur, capacity={p1: 6}, tag_key="", require_tagged=True,
        ))
        placed = set().union(*res.hosts.get(p1, {}).values()) if res.hosts.get(p1) else set()
        self.assertTrue(sticky <= placed, "all sticky users must remain pinned")
        self.assertEqual(placed & new, set(), "new users must not be placed over shrunk cap")
        self.assertEqual({p for p, _, _ in res.held}, new)

    def test_pack_host_pins_sticky_users_on_rule_and_byte_shrinkage(self):
        sticky_rules = {
            (frozenset([AGY]), ("projects", frozenset(["proj-%d" % i]))): {wf(i)}
            for i in range(5)
        }
        cur = dl.Host(attachment=ORG_AP, shards={
            "gcp-ai-caps-managed": dl.Shard("gcp-ai-caps-managed", exists=True, rules=dict(sticky_rules))
        })
        desired = dict(sticky_rules)
        desired[(frozenset([AGY]), ("projects", frozenset(["proj-99"])))] = {wf(99)}
        unpacked = []
        packed = dl.pack_host(desired, cur, "gcp-ai-caps-managed", tag_key=TAG_KEY,
                              max_principals=25, max_bytes=45000, max_rules=3, unpacked=unpacked)
        all_placed = {p for rmap in packed.values() for ps in rmap.values() for p in ps}
        self.assertEqual(all_placed, {wf(i) for i in range(5)})
        self.assertEqual([p for p, _ in unpacked], [wf(99)])

    def test_pack_held_cascades_downward_to_project_host(self):
        cfg = scale_config(projects=("proj-a",), deny_attachment="auto")
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p_ap = enforcers.project_attachment("proj-a")
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        # Seed org with tiny rule cap (1) and 2 distinct service rules so the 2nd unpacks on ORG and cascades to proj-a.
        deny_capacity._mutate(ctx, lambda d: d.update(  # pylint: disable=protected-access
            hierarchy={"proj-a": {"ancestors": [ORG_AP], "at": 9999999999}},
            foreign_rules={ORG_AP: dl.IAM_RESOURCE_RULE_LIMIT - 1},
            active=True,
        ))
        desired_org = {wf(1): frozenset([AGY]), wf(2): frozenset([PLATFORM])}
        st = enforcers.read_state(ctx, attachments=[ORG_AP], client=client, fresh=True)
        # With plan_layout returning both on ORG (e.g. if ORG packed 1 rule), apply_layout cascades wf(2) to proj-a.
        fake_plan = dl.PlanResult(
            hosts={ORG_AP: {(frozenset([AGY]), None): {wf(1)}, (frozenset([PLATFORM]), None): {wf(2)}}},
            held=[], spilled={}, untagged=set(),
        )
        with mock.patch.object(dl, "plan_layout", return_value=fake_plan):
            res = deny_capacity.apply_layout(ctx, st, {}, {ORG_AP: desired_org}, dry_run=False, client=client)
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["layout"]["held"], [])
        self.assertEqual(fake.principals_at(ORG_AP) + fake.principals_at(p_ap), 2)


class DefC03MaxWavesTests(unittest.TestCase):
    """DEF-C-03: max_waves exhaustion appends remaining pending ops as deferred with error='mbb_max_waves'."""

    def test_max_waves_exhaustion_marks_pending_deferred(self):
        cfg = scale_config()
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p1 = enforcers.project_attachment(HUB)
        base = enforcers.DEFAULT_POLICY_ID
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        u1 = wf(1)
        ops = [
            {"attachment": p1, "policy_id": base, "op": "delete",
             "have": {(frozenset([AGY]), None): {u1}}, "want": {}, "etag": "e1"},
            {"attachment": p1, "policy_id": base + "-s1", "op": "create",
             "have": {}, "want": {(frozenset([AGY]), None): {u1}}, "etag": None},
        ]
        phys = {p1: dl.Host(attachment=p1, shards={
            base: dl.Shard(base, exists=True, etag="e1", rules={(frozenset([AGY]), None): {u1}})
        })}
        # Simulate max_waves=1 by patching built-in max only inside deny_capacity during wave sizing.
        orig_max = max

        def tiny_max(*args, **kwargs):
            if args and args[0] == 32 and len(args) == 2:
                return 0
            return orig_max(*args, **kwargs)

        with mock.patch("builtins.max", side_effect=tiny_max):
            results = deny_capacity._execute_ops(  # pylint: disable=protected-access
                ctx, client, ops, TAG_KEY, base=base, physical=phys, scope_points={p1},
            )[0]
        self.assertEqual(len(results), 2)
        self.assertTrue(all(r["status"] == "deferred" and r["error"] == "mbb_max_waves" for r in results), results)


class DefC04AndC05AndC06Tests(unittest.TestCase):
    """DEF-C-04 (>25 projects warning), DEF-C-05 (rebase/phantom/pre-write ledger), DEF-C-06 (empty folder hierarchy)."""

    def test_c04_over_25_projects_emits_warning_and_incomplete_flag(self):
        discovered = [HUB] + ["org-proj-%02d" % i for i in range(40)]
        cfg = make_test_config(workspace={"project_id": HUB, "projects": ["org-proj-00"]},
                               caps={"deny_attachment": "projects"})
        app, gcp = build_test_app(cfg=cfg, gcp=FakeGcp())
        with mock.patch.object(svc_base.Ctx, "all_projects", new_callable=mock.PropertyMock, return_value=discovered):
            ctx = _admin_ctx(app)
            with self.assertLogs("usage_caps_api.enforcers", level="WARNING") as cm:
                st = enforcers.read_state(ctx)
            self.assertTrue(any("omitted" in m for m in cm.output))
            self.assertTrue(st.incomplete_coverage)
            self.assertEqual(st.omitted_projects, 39)
            self.assertTrue(any(w["code"] == "incomplete_deny_coverage" for w in ctx.warnings))
            # Backward compat: only hub + explicit org-proj-00 selected.
            self.assertEqual({enforcers.attachment_project(a.attachment) for a in st.attachments}, {HUB, "org-proj-00"})

    def test_c05_write_one_rebases_delta_on_412(self):
        cfg = scale_config()
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p1 = enforcers.project_attachment(HUB)
        base = enforcers.DEFAULT_POLICY_ID
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        u_bob, u_alice, u_carol = wf(1), wf(2), wf(3)
        rk = (frozenset([AGY]), None)
        perms = {s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER}
        # Initial live: {bob}.
        client.create(p1, base, dl.build_shard_policy({rk: {u_bob}}, tag_key=TAG_KEY, display="d",
                                                      permissions=perms, service_order=enforcers.SERVICE_ORDER))
        etag1 = client.get(p1, base, fresh=True)["etag"]
        # Concurrent writer replaces {bob} with {carol} before our write (which adds alice on top of {bob}).
        client.update(p1, base, dl.build_shard_policy({rk: {u_carol}}, tag_key=TAG_KEY, display="d", etag=etag1,
                                                      permissions=perms, service_order=enforcers.SERVICE_ORDER))
        op = {"attachment": p1, "policy_id": base, "op": "update",
              "have": {rk: {u_bob}}, "want": {rk: {u_bob, u_alice}}, "etag": etag1}
        res = deny_capacity._write_one(ctx, client, op, TAG_KEY, "d", {})  # pylint: disable=protected-access
        self.assertEqual(res["status"], "applied", res)
        live = client.get(p1, base, fresh=True)
        sh, _ = deny_capacity.parse_shard(live, base, TAG_KEY, enforcers._deny_form)  # pylint: disable=protected-access
        # Must preserve concurrent writer's removal of bob AND addition of carol, plus our addition of alice!
        self.assertEqual(sh.principals(), {u_alice, u_carol})

    def test_c05_phantom_shard_check_preserves_concurrently_created_shard(self):
        cfg = scale_config()
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p1 = enforcers.project_attachment(HUB)
        base = enforcers.DEFAULT_POLICY_ID
        s1 = base + "-s1"
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        perms = {s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER}
        # Another process created s1 live in IAM and recorded it in deny_layout, while our initial physical snapshot
        # did not see s1.
        client.create(p1, s1, dl.build_shard_policy({(frozenset([AGY]), None): {wf(1)}}, tag_key=TAG_KEY,
                                                    display="d", permissions=perms, service_order=enforcers.SERVICE_ORDER))
        deny_capacity._mutate(ctx, lambda d: d.update(shards={p1: [s1]}, active=True))  # pylint: disable=protected-access
        stale_phys = {p1: dl.Host(attachment=p1, shards={base: dl.Shard(base, exists=False)})}
        deny_capacity._post_ledger(ctx, [], [], base, physical=stale_phys, scope_points={p1}, client=client)  # pylint: disable=protected-access
        doc = deny_capacity.layout_doc(ctx)
        self.assertIn(s1, (doc.get("shards") or {}).get(p1) or [], "live concurrent shard must NOT be evicted")

    def test_c05_pre_write_ledger_failure_aborts_create(self):
        cfg = scale_config()
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p1 = enforcers.project_attachment(HUB)
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        st = enforcers.read_state(ctx, attachments=[p1], client=client, fresh=True)
        orig_mutate = app.store.mutate

        def fail_ledger(name, fn, *a, **kw):
            if name in (deny_capacity.LAYOUT_DOC, enforcers.LEDGER_DOC):
                raise RuntimeError("store down")
            return orig_mutate(name, fn, *a, **kw)

        app.store.mutate = fail_ledger
        self.addCleanup(setattr, app.store, "mutate", orig_mutate)
        res = deny_capacity.apply_layout(ctx, st, {}, {p1: {wf(1): frozenset([AGY])}}, dry_run=False, client=client)
        self.assertFalse(res["applied"])
        self.assertEqual(fake.write_log, [], "no orphan IAM shard may be created when pre-write ledger fails")
        self.assertTrue(all(it["error"] == "ledger_update_failed" for it in res["items"]))

        # Same for legacy enforcers.apply
        res_leg = enforcers.apply(ctx, st, {}, per_attachment={p1: {wf(1): frozenset([AGY])}}, client=client)
        self.assertFalse(res_leg["applied"])
        self.assertEqual(fake.write_log, [])

    def test_c06_empty_folder_hierarchy_does_not_bypass_mbb(self):
        cfg = scale_config(projects=("proj-child",))
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        folder_ap = "cloudresourcemanager.googleapis.com/folders/999"
        child_ap = enforcers.project_attachment("proj-child")
        base = enforcers.DEFAULT_POLICY_ID
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        u1 = wf(1)
        perms = {s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER}
        client.create(folder_ap, base, dl.build_shard_policy(
            {(frozenset([AGY]), None): {u1}}, tag_key=TAG_KEY, display="d",
            permissions=perms, service_order=enforcers.SERVICE_ORDER))
        etag_f = client.get(folder_ap, base, fresh=True)["etag"]
        phys = {
            folder_ap: dl.Host(folder_ap, shards={base: dl.Shard(base, exists=True, etag=etag_f,
                                                                 rules={(frozenset([AGY]), None): {u1}})}),
            child_ap: dl.Host(child_ap, shards={}),
        }
        ops = [
            {"attachment": folder_ap, "policy_id": base, "op": "delete",
             "have": {(frozenset([AGY]), None): {u1}}, "want": {}, "etag": etag_f},
            {"attachment": child_ap, "policy_id": base, "op": "create",
             "have": {}, "want": {(frozenset([AGY]), None): {u1}}, "etag": None},
        ]
        # Fail child create -> folder delete MUST be deferred even with empty subtree!
        orig_req = fake.request

        def fail_child(m, u, **kw):
            if m == "POST" and "proj-child" in u:
                raise GcpError("denied", status=403, message="no perms")
            return orig_req(m, u, **kw)

        fake.request = fail_child
        results = deny_capacity._execute_ops(  # pylint: disable=protected-access
            ctx, client, ops, TAG_KEY, base=base, physical=phys, subtree={}, scope_points={folder_ap},
        )[0]
        f_res = next(r for r in results if r["attachment"] == folder_ap)
        self.assertEqual(f_res["status"], "deferred", results)
        self.assertIsNotNone(client.get(folder_ap, base, fresh=True))


class DefC07ToC18AndA15Tests(unittest.TestCase):
    """Regression tests for DEF-C-07..DEF-C-18 and DEF-A-15."""

    def setUp(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        self.addCleanup(lambda: enforcers._QUOTA_PRESSURE.update(at=None))  # pylint: disable=protected-access

    def test_c07_augment_skips_already_loaded_hosts(self):
        cfg = scale_config(projects=("proj-a", "proj-b"))
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p_a = enforcers.project_attachment("proj-a")
        p_b = enforcers.project_attachment("proj-b")
        deny_capacity._mutate(ctx, lambda d: d.update(  # pylint: disable=protected-access
            hosts=[ORG_AP], shards={ORG_AP: [enforcers.DEFAULT_POLICY_ID + "-s1"]}, active=True,
        ))
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        st1 = enforcers.read_state(ctx, attachments=[p_a], client=client, fresh=True)
        org_gets_1 = sum(1 for m, u, _, _ in fake.rest_calls if m == "GET" and "organizations%2F" in u)
        self.assertGreater(org_gets_1, 0)
        # extend_state with fresh=True must NOT re-read ORG_AP (already in st1.physical)!
        st2 = enforcers.extend_state(ctx, st1, [p_b], client=client, fresh=True)
        org_gets_2 = sum(1 for m, u, _, _ in fake.rest_calls if m == "GET" and "organizations%2F" in u)
        self.assertEqual(org_gets_2, org_gets_1)
        # Explicit force_reread=True DOES re-read ORG_AP.
        deny_capacity.augment(ctx, st2, client, fresh=True, force_reread=True)
        org_gets_3 = sum(1 for m, u, _, _ in fake.rest_calls if m == "GET" and "organizations%2F" in u)
        self.assertGreater(org_gets_3, org_gets_2)

    def test_c08_unblock_user_combined_projects_services_suspension_and_rule(self):
        env = Env(mode="auto")
        self.addCleanup(env.close)
        # 1) Block with projects=[HUB, TEAM], services=[AGY, PLATFORM]; unblock projects=[HUB], services=[PLATFORM].
        caps.block_user(env.ctx({"projects": [HUB, TEAM], "services": [AGY, PLATFORM]}, email=ALICE))
        res = caps.unblock_user(env.ctx({"projects": [HUB], "services": [PLATFORM]}, email=ALICE))
        self.assertEqual(res["status"], "blocked")
        denied = env.denied().get(ALICE) or {}
        self.assertEqual(denied.get(HUB), {AGY})
        self.assertEqual(denied.get(TEAM), {AGY, PLATFORM})

        # 2) Services-only unblock on suspension-only user narrows instead of deleting.
        env.store.mutate("user_caps", lambda d: d.setdefault("suspensions", {}).update({
            BOB: {"email": BOB, "services": [AGY, PLATFORM], "projects": None, "until": "2099-01-01T00:00:00Z",
                  "since": "2026-01-01T00:00:00Z", "trigger": "auto", "reasons": ["cost"]},
        }))
        res_b = caps.unblock_user(env.ctx({"services": [PLATFORM]}, email=BOB))
        self.assertEqual(res_b["status"], "blocked")
        self.assertEqual(res_b["blocked_services"], [AGY])
        susp_b = (env.store.load("user_caps")[0].get("suspensions") or {}).get(BOB)
        self.assertIsNotNone(susp_b)
        self.assertEqual(susp_b["services"], [AGY])

        # 3) Services-only unblock when BOTH blocks[email] and type="block" rule exist updates BOTH.
        env.put_cap(ALICE, type="block", services=[AGY, PLATFORM])
        caps.block_user(env.ctx({"services": [AGY, PLATFORM]}, email=ALICE))
        caps.unblock_user(env.ctx({"services": [PLATFORM]}, email=ALICE))
        doc = env.store.load("user_caps")[0]
        self.assertEqual(doc["blocks"][ALICE]["services"], [AGY])
        self.assertEqual(doc["rules"][ALICE]["services"], [AGY])

        # 4) Narrowing a suspension by projects keeps status != active.
        env.store.mutate("user_caps", lambda d: d.setdefault("suspensions", {}).update({
            "carol@company.com": {"email": "carol@company.com", "services": [AGY], "projects": [HUB, TEAM],
                                  "until": "2099-01-01T00:00:00Z", "since": "2026-01-01T00:00:00Z",
                                  "trigger": "auto", "reasons": ["cost"]},
        }))
        res_c = caps.unblock_user(env.ctx({"projects": [HUB]}, email="carol@company.com"))
        self.assertEqual(res_c["status"], "blocked")
        self.assertEqual(res_c["blocked_projects"], [TEAM])

    def test_c09_legacy_deferred_blocks_respected_and_scoped_unreadable_aborts(self):
        cfg = make_test_config(workspace={"project_id": HUB, "projects": [TEAM]},
                               caps={"change_budget_min": 1, "change_budget_ratio": 0.0})
        app, gcp = build_test_app(cfg=cfg, gcp=FakeGcp())
        ctx = _admin_ctx(app)
        # Seed 2 manual blocks directly (bypassing block_user immediate apply) so enforce_cycle must defer 1 via G4.
        app.store.mutate("user_caps", lambda d: d.setdefault("blocks", {}).update({
            ALICE: {"email": ALICE, "services": [AGY], "projects": None, "until": None},
            BOB: {"email": BOB, "services": [AGY], "projects": None, "until": None},
        }))
        res = caps.enforce_cycle(ctx, dry_run=False)
        self.assertEqual(res["result"], "success")
        self.assertEqual(len(res["plan"]["block"]), 1)
        self.assertEqual(len(res["plan"]["deferred"]), 1)
        st = enforcers.read_state(ctx, fresh=True)
        # Only 1 of the 2 users may actually be written!
        self.assertEqual(len(st.services_by_person), 1, st.services_by_person)

        # Scoped attachment unreadable during extend_state inside enforce_cycle step 4 aborts.
        app2, gcp2 = build_test_app(cfg=make_test_config(
            workspace={"project_id": HUB, "projects": [TEAM], "scope_type": "organization",
                       "scope_ids": [ORG]},
            caps={"deny_attachment": "scope", "enforcement_mode": "auto"},
        ), gcp=FakeGcp())
        ctx2 = _admin_ctx(app2)
        orig_ext = enforcers.extend_state

        def bad_scoped_ext(c, s, pts, **kw):
            if any(TEAM in p for p in pts):
                return enforcers.DenyState(list(s.attachments) + [
                    enforcers.AttachmentState(enforcers.project_attachment(TEAM), error="unavailable")
                ])
            return orig_ext(c, s, pts, **kw)

        app2.store.mutate("user_caps", lambda d: d.update(
            pending_breakglass_restores={"all": [], "projects": {ALICE: [TEAM]}, "groups": {}, "extra_projects": []}
        ))
        # Seed TEAM as unreadable only in step 4 extend_state.
        with mock.patch.object(enforcers, "extend_state", side_effect=bad_scoped_ext):
            res2 = caps.enforce_cycle(ctx2, dry_run=False)
        self.assertEqual(res2["result"], "aborted")
        self.assertFalse(res2["executed"])

    def test_c10_zero_ratios_preserved(self):
        cfg = make_test_config(caps={"change_budget_min": 2, "change_budget_ratio": 0.0,
                                     "surge_guard_min": 2, "surge_guard_ratio": 0.0})
        app, _ = build_test_app(cfg=cfg, gcp=FakeGcp())
        ctx = _admin_ctx(app)
        view = caps.get_policy(ctx)
        self.assertEqual(view["change_budget_ratio"], 0.0)
        self.assertEqual(view["surge_guard_ratio"], 0.0)
        # With 100 users, ratio=0.0 means budget=2 (not ceil(0.2*100)=20) and surge triggers at 2 (not 50).
        users = [
            {"email": "u%d@company.com" % i, "status": "over_cap" if i < 3 else "active",
             "over_cap": i < 3, "utilization_pct": 120.0 if i < 3 else 10.0,
             "blocked_services": [], "rule": None, "suspension": None}
            for i in range(100)
        ]
        pol = {"enforcement_backend": "iam_deny", "enforcement_mode": "auto",
               "change_budget_min": 2, "change_budget_ratio": 0.0,
               "surge_guard_min": 2, "surge_guard_ratio": 0.0}
        gates, plan = caps.evaluate_gates_and_plan(
            users, deny_readable=True, telemetry_ok=True, telemetry_records=10,
            telemetry_truncated=False, policy=pol, deny_meta={"attachments": ["p1"], "current_principals": 0},
        )
        self.assertEqual(plan["change_budget"], 2)
        g7 = next(g for g in gates if g["id"] == "G7_SURGE_GUARD")
        self.assertEqual(g7["status"], "warn")
        self.assertEqual(len(plan["surge_held"]), 3)

    def test_c11_g2_any_determinate_fails_on_indeterminate_rows(self):
        pol = {"enforcement_backend": "iam_deny", "enforcement_mode": "auto"}
        # All capped users have over_cap=None (e.g. telemetry unreadable) -> G2 fails.
        users = [{"email": ALICE, "status": "active", "over_cap": None, "uncapped": False,
                  "on_limit": "block", "blocked_services": [], "rule": None, "suspension": None}]
        gates, plan = caps.evaluate_gates_and_plan(
            users, deny_readable=True, telemetry_ok=False, telemetry_records=0,
            telemetry_truncated=False, policy=pol, deny_meta={"attachments": ["p1"]},
        )
        g2 = next(g for g in gates if g["id"] == "G2_ANY_DETERMINATE")
        self.assertEqual(g2["status"], "fail")
        self.assertTrue(plan["aborted"])
        # Uncapped user is still determinate -> G2 passes.
        users_ok = [{"email": ALICE, "status": "active", "over_cap": None, "uncapped": True,
                     "on_limit": None, "blocked_services": [], "rule": None, "suspension": None}]
        gates2, plan2 = caps.evaluate_gates_and_plan(
            users_ok, deny_readable=True, telemetry_ok=False, telemetry_records=0,
            telemetry_truncated=False, policy=pol, deny_meta={"attachments": ["p1"]},
        )
        self.assertEqual(next(g for g in gates2 if g["id"] == "G2_ANY_DETERMINATE")["status"], "pass")
        self.assertFalse(plan2["aborted"])

    def test_c12_rebuild_propagates_ancestor_foreign(self):
        cfg = scale_config(projects=("proj-a",))
        app, _ = build_test_app(cfg=cfg, gcp=ScaleFakeGcp())
        ctx = _admin_ctx(app)
        p_a = enforcers.project_attachment("proj-a")
        doc = {"hierarchy": {"proj-a": {"ancestors": [ORG_AP]}}, "hosts": [ORG_AP], "shards": {}, "active": True}
        phys = {
            p_a: dl.Host(p_a, shards={enforcers.DEFAULT_POLICY_ID: dl.Shard(enforcers.DEFAULT_POLICY_ID, exists=False)}),
            ORG_AP: dl.Host(ORG_AP, shards={}, foreign=True),
        }
        rebuilt = deny_capacity.rebuild(ctx, enforcers.DenyState([enforcers.AttachmentState(p_a)]), phys, doc)
        self.assertTrue(rebuilt.attachments[0].foreign)
        self.assertFalse(rebuilt.readable)

    def test_c13_separate_429_retry_counters(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, _ = build_test_app(cfg=cfg, gcp=FakeGcp())
        ctx = _admin_ctx(app)
        ap = enforcers.project_attachment(HUB)
        pid = enforcers.DEFAULT_POLICY_ID
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        # Legacy _execute: 6 consecutive 429s then success (previously failed at 5!).
        calls = {"n": 0}

        def rest_fn(method, url, **kw):
            if method == "POST":
                calls["n"] += 1
                if calls["n"] <= 6:
                    raise GcpError("unavailable", status=429, message="rate limit")
                return {"done": True, "response": {"etag": "ok"}}
            raise GcpError("not_found", status=404, message="missing")

        with mock.patch.object(ctx, "rest", side_effect=rest_fn):
            st = enforcers.AttachmentState(ap)
            item = {"attachment": ap, "op": "create", "add": [SA_APP_URI], "remove": [], "count": 1, "foreign": False, "error": None}
            res = enforcers._execute(client, cfg, pid, st, item,  # pylint: disable=protected-access
                                     {"principal://goog/subject/" + ALICE: frozenset([AGY])}, [ap])
        self.assertEqual(res["status"], "applied", res)
        self.assertEqual(calls["n"], 7)

        # apply_project_cap: 4 x 429 + 3 x 412 then success (separate counters: 4 < 10 and 3 < 5).
        pc_calls = {"n": 0}

        def pc_rest(method, url, **kw):
            if method == "GET":
                raise GcpError("not_found", status=404, message="missing")
            if method == "POST":
                pc_calls["n"] += 1
                if pc_calls["n"] <= 4:
                    raise GcpError("unavailable", status=429, message="quota")
                if pc_calls["n"] <= 7:
                    raise GcpError("conflict", status=409, message="conflict")
                return {"done": True, "response": {"etag": "pc-ok"}}
            return {}

        with mock.patch.object(ctx, "rest", side_effect=pc_rest):
            pc_res = enforcers.apply_project_cap(ctx, HUB, [AGY], client=client)
        self.assertEqual(pc_res["status"], "applied", pc_res)
        self.assertEqual(pc_calls["n"], 8)

    def test_c14_update_policy_revision_before_mutations_and_simultaneous_toggle(self):
        env = Env(mode="manual")
        self.addCleanup(env.close)
        # Seed unsettled legacy SA limit rule.
        env.store.mutate("user_caps", lambda d: d.setdefault("rules", {}).update({
            APP: {"email": APP, "type": "limit", "request_cap": 10},
        }))
        # Wrong if_policy_revision must fail WITHOUT mutating batch_permission or freezing SA rules.
        with self.assertRaises(ApiError) as cm:
            caps.update_policy(env.ctx({"block_batch_prediction": True, "if_policy_revision": "deadbeef00000000",
                                        **CONFIRM}))
        self.assertEqual(cm.exception.code, "policy_revision_mismatch")
        self.assertEqual(env.store.load(enforcers.BATCH_STATE_DOC)[0], {})
        self.assertNotIn("settled", env.store.load("user_caps")[0]["rules"][APP])

        # Simultaneous notify_only -> iam_deny + block_batch_prediction=True calls _rewrite_for_batch.
        caps.update_policy(env.ctx({"enforcement_backend": "notify_only"}))
        with mock.patch.object(caps, "_rewrite_for_batch", return_value={"applied": True}) as m_rw:
            out = caps.update_policy(env.ctx({"enforcement_backend": "iam_deny",
                                              "block_batch_prediction": True, **CONFIRM}))
        m_rw.assert_called_once()
        self.assertEqual(out.get("enforcement"), {"applied": True})

    def test_c15_multifolder_layout_above(self):
        f1 = "cloudresourcemanager.googleapis.com/folders/1"
        f2 = "cloudresourcemanager.googleapis.com/folders/2"
        lay = limits.Layout(
            [f1, f2], enforcers.attachment_project, enforcers.project_attachment,
            managed=("p1", "p2"), hierarchy={"p1": [f1], "p2": [f2]},
        )
        live = {f1: frozenset([AGY]), f2: frozenset()}
        self.assertEqual(lay.covered(live, "p1"), frozenset([AGY]))
        self.assertEqual(lay.covered(live, "p2"), frozenset())
        self.assertFalse(lay.new_denials(live, {"p1": frozenset([AGY])}))
        self.assertTrue(lay.new_denials(live, {"p2": frozenset([AGY])}))
        self.assertEqual(lay.only_lifts(live, {"p1": frozenset([AGY])}), {"p1": frozenset([AGY])})

    def test_c16_unblock_group_noop_and_clear_breakglass_empty_entry(self):
        env = Env(mode="auto")
        self.addCleanup(env.close)
        env.group("g1", [ALICE])
        # Seed shared-pool suspension for ALICE without any group_block.
        env.store.mutate("user_caps", lambda d: d.setdefault("suspensions", {}).update({
            ALICE: {"email": ALICE, "services": [AGY], "projects": None, "until": "2099-01-01T00:00:00Z",
                    "since": "2026-01-01T00:00:00Z", "trigger": "auto", "reasons": ["group:g1"]},
        }))
        out = groups.unblock_group(env.ctx({}, group_id="g1"))
        self.assertFalse(out["had_block"])
        self.assertIn(ALICE, env.store.load("user_caps")[0].get("suspensions") or {},
                      "noop unblock_group must NOT drop shared-pool suspension")

        # _clear_breakglass preserves empty-list group_restores for other users.
        ctx = env.ctx()
        caps._queue_breakglass(ctx, group_restores={ALICE: [], BOB: ["g1"]})  # pylint: disable=protected-access
        caps._clear_breakglass(ctx, [], {}, {BOB: ["g1"]})  # pylint: disable=protected-access
        bg = env.store.load("user_caps")[0].get("pending_breakglass_restores") or {}
        self.assertIn(ALICE, bg.get("groups") or {})
        self.assertEqual(bg["groups"][ALICE], [])
        self.assertNotIn(BOB, bg.get("groups") or {})

    def test_c17_preview_and_exposure_and_customer_id(self):
        env = Env(mode="auto")
        self.addCleanup(env.close)
        ctx = env.ctx()
        # 1) DenyReads includes deny_layout generation.
        env.app.config["server"]["cache_ttl_seconds"] = 120
        dr1 = policy_preview.DenyReads.of(ctx)
        self.assertIsNotNone(dr1)
        env.store.mutate(deny_capacity.LAYOUT_DOC, lambda d: d.update(active=True))
        dr2 = policy_preview.DenyReads.of(ctx)
        self.assertNotEqual(dr1._prefix, dr2._prefix)  # pylint: disable=protected-access

        # 2) _telemetry_reasons detects request_cap inside project_caps, service_caps, and group_pools when GE is unavailable.
        ures = usage_svc.UsageResult("logs")
        ures.ok = True
        ures.records = 1
        ures.token_sources = {GE: "unavailable"}
        ures.absent_surfaces = set()
        met = caps.Metering([GE], ures)
        for sample_users, sample_pools in (
            ([{"limit_actions": {}, "projects": [{"limit": {"request_cap": 5}}], "service_caps": []}], {}),
            ([{"limit_actions": {}, "projects": [], "service_caps": [{"limit": {"request_cap": 5}}]}], {}),
            ([{"limit_actions": {}, "projects": [], "service_caps": [], "group_pools": ["g1"]}],
             {"g1": {"limit": {"request_cap": 5}, "members": [ALICE]}}),
        ):
            reasons = policy_preview._telemetry_reasons({"usage": ures, "metering": met, "group_pools": sample_pools}, sample_users)  # pylint: disable=protected-access
            self.assertIn("telemetry_missing:" + GE, reasons)

        # 3) sa_exposure.Exposure._compute includes shared pools even when rule.type == "block".
        env.group("poolg", [APP])
        env.store.mutate("user_caps", lambda d: (
            d.setdefault("rules", {}).update({APP: {"type": "block", "services": [AGY], "projects": None}}),
            d.setdefault("group_rules", {}).update({
                "poolg": {"type": "limit", "pool": "shared", "request_cap": 1, "on_limit": "block",
                          "services": [PLATFORM], "service_account_action": "block",
                          "confirmed_service_accounts": {APP: {"services": [PLATFORM], "at": "2026-01-01T00:00:00Z", "by": "t"}}},
            }),
        ))
        holds = sa_exposure.Exposure(env.ctx()).holds(APP)
        self.assertEqual(holds.get("*"), frozenset([AGY, PLATFORM]))

        # 4) groups._configured_customer_id does not memoize transient CRM failure as "".
        cfg_c = make_test_config(hub={"org_id": ORG}, server={"cache_ttl_seconds": 120})
        app_c, gcp_c = build_test_app(cfg=cfg_c, gcp=FakeGcp())
        attempts = {"n": 0}

        def crm_rest(m, u, p, b):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise GcpError("unavailable", status=503, message="transient")
            return {"directoryCustomerId": "C01234abc"}

        gcp_c.rest_handlers.append((lambda m, u, p, b: "/organizations/" in u, crm_rest))
        self.assertEqual(groups._configured_customer_id(_admin_ctx(app_c)), "")  # pylint: disable=protected-access
        self.assertEqual(groups._configured_customer_id(_admin_ctx(app_c)), "C01234abc")  # pylint: disable=protected-access

    def test_c18_public_user_cap_final_learn_truncation_comment_webhook(self):
        # 1) _public_user_cap pops _explicit and produces JSON-serializable output.
        pub = caps._public_user_cap({  # pylint: disable=protected-access
            "email": ALICE, "blocked_services": [], "blocked_projects": {}, "projects": [],
            "_explicit": {"*": frozenset([AGY])}, "_enforcement_backend": "iam_deny",
        })
        self.assertNotIn("_explicit", pub)
        json.dumps(pub)

        # 2) Learned shard_principals persisted even on final attempt.
        cfg = scale_config()
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = _admin_ctx(app)
        p1 = enforcers.project_attachment(HUB)
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        orig_req = fake.request

        def too_big(m, u, **kw):
            if m == "POST" and "/denypolicies" in u:
                raise GcpError("invalid", status=400, message="The size of the policy is too large")
            return orig_req(m, u, **kw)

        fake.request = too_big
        st = enforcers.read_state(ctx, attachments=[p1], client=client, fresh=True)
        people = {wf(i): frozenset([AGY]) for i in range(100)}
        deny_capacity.apply_layout(ctx, st, {}, {p1: people}, dry_run=False, client=client,
                                   _attempt=deny_capacity.MAX_APPLY_ATTEMPTS)
        self.assertLess(deny_capacity.shard_limit(ctx), 400)

        # 3) Pagination truncation emits warning and returns None in _measure_foreign_principals.
        fake2 = FakeGcp()
        app2, _ = build_test_app(cfg=cfg, gcp=fake2)
        ctx2 = _admin_ctx(app2)
        fake2.rest_handlers.append((lambda m, u, p, b: True, lambda m, u, p, b: {"policies": [], "nextPageToken": "more"}))
        with self.assertLogs("usage_caps_api.deny_capacity", level="WARNING") as cm:
            cnt, _, _, _ = deny_capacity._measure_foreign_principals(ctx2, p1, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access
        self.assertIsNone(cnt)
        self.assertTrue(any("truncated" in m for m in cm.output))
        self.assertTrue(any(w["code"] == "pagination_truncated" for w in ctx2.warnings))

        # 4) Stale comment fixed (15 min, not 24 h) and zero emojis in docs/enforcement-logic.md.
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        with open(os.path.join(root, "src/usage_caps_api/services/deny_capacity.py"), encoding="utf-8") as fh:
            dc_src = fh.read()
        self.assertIn("cached 15 min", dc_src)
        self.assertNotIn("cached 24 h", dc_src)
        with open(os.path.join(root, "docs/enforcement-logic.md"), encoding="utf-8") as fh:
            doc_src = fh.read()
        self.assertIn("batchPredictionJobs.create", doc_src)
        self.assertIn("300 KiB", doc_src)
        self.assertIn("500", doc_src)
        self.assertNotRegex(doc_src, r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")

        # 5) user.blocked webhook skipped for unresolvable principals.
        events = []
        app3, gcp3 = build_test_app(
            cfg=make_test_config(caps={"enforcement_mode": "auto", "request_cap": 1}),
            gcp=FakeGcp(),
        )
        ctx3 = _admin_ctx(app3)
        orig_apply = enforcers.apply

        def apply_missing(*a, **kw):
            return {"items": [{"attachment": p1, "op": "create", "status": "applied", "missing": ["principal://goog/subject/" + ALICE]}],
                    "applied": True, "violations": [], "missing": ["principal://goog/subject/" + ALICE]}

        from tests.unit.support import make_inference_entry
        gcp3.log_entries.append(make_inference_entry(ALICE, insert_id="m1", ts=dt.datetime.now(UTC)))
        with mock.patch.object(enforcers, "apply", side_effect=apply_missing), \
             mock.patch("usage_caps_api.services.webhooks.dispatch_event", side_effect=lambda c, ev, d: events.append((ev, d))):
            caps.enforce_cycle(ctx3, dry_run=False)
        self.assertFalse(any(ev == "user.blocked" for ev, _ in events), events)

    def test_a15_rollback_reuses_reads_for_project_caps(self):
        env = Env(mode="manual")
        self.addCleanup(env.close)
        env.use(ALICE, requests=2)
        spend_caps.put_project_cap(env.ctx({"amount": 1, "action": "hard_cap"}, project_id=HUB))
        env.gcp.rest_calls.clear()
        rollback.rollback_check(env.ctx())
        pc_gets = [u for m, u, _, _ in env.gcp.rest_calls if m == "GET" and enforcers.PROJECT_CAP_POLICY_ID in u]
        self.assertEqual(len(pc_gets), 1, "project cap policy must be read once, not duplicated: %s" % pc_gets)


class RandomizedMbbChaosTests(unittest.TestCase):
    """Randomized MBB/shrinkage/chaos check for DEF-C-01..03 invariants."""

    def test_randomized_shrinkage_never_drops_sticky_users(self):
        rng = random.Random(20261222)
        for trial in range(40):
            n_sticky = rng.randint(1, 20)
            n_new = rng.randint(0, 10)
            sticky = {wf(i) for i in range(n_sticky)}
            new = {wf(100 + i) for i in range(n_new)}
            p1 = enforcers.project_attachment("proj-rand")
            svcs_map = {p: frozenset([rng.choice([AGY, PLATFORM])]) for p in sticky | new}
            cur_rules: dict = {}
            for p in sticky:
                cur_rules.setdefault((svcs_map[p], None), set()).add(p)
            cur_host = dl.Host(p1, shards={"gcp-ai-caps-managed": dl.Shard("gcp-ai-caps-managed", exists=True, rules=cur_rules)})
            shrunk_cap = rng.randint(0, n_sticky)
            shrunk_rules = rng.randint(0, 2)
            plan = dl.plan_layout(dl.PlanInput(
                logical={p1: svcs_map}, targets={p1: frozenset(["proj-rand"])}, hierarchy={},
                current={p1: cur_host}, capacity={p1: shrunk_cap}, rule_capacity={p1: shrunk_rules},
                tag_key="", require_tagged=True,
            ))
            unpacked = []
            packed = dl.pack_host(plan.hosts.get(p1) or {}, cur_host, "gcp-ai-caps-managed", tag_key="",
                                  max_principals=25, max_bytes=rng.randint(400, 45000), max_rules=shrunk_rules,
                                  unpacked=unpacked)
            live_after = {p for rmap in packed.values() for ps in rmap.values() for p in ps}
            self.assertTrue(sticky <= live_after, "trial %d dropped sticky users: %s" % (trial, sticky - live_after))

    def test_randomized_unreadable_guard_mbb_no_false_unblock(self):
        rng = random.Random(191001)
        for trial in range(15):
            cfg = scale_config()
            cfg["hub"]["service_account_subjects"] = True
            fake = ScaleFakeGcp()
            app, _ = build_test_app(cfg=cfg, gcp=fake)
            ctx = _admin_ctx(app)
            p1 = enforcers.project_attachment(HUB)
            base = enforcers.DEFAULT_POLICY_ID
            client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
            sas = ["principal://iam.googleapis.com/projects/-/serviceAccounts/sa-acct-%d@test-ai-project.iam.gserviceaccount.com" % i
                   for i in range(4)]
            perms = {s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER}
            batch_on = rng.choice([False, True])
            client.batch = batch_on
            # Split SAs across base and -s1 randomly.
            init_a = {sas[0], sas[1]}
            init_b = {sas[2]}
            client.create(p1, base, dl.build_shard_policy({(frozenset([PLATFORM]), None): init_a}, tag_key=TAG_KEY,
                                                          display="d", permissions=perms, service_order=enforcers.SERVICE_ORDER))
            client.create(p1, base + "-s1", dl.build_shard_policy({(frozenset([PLATFORM]), None): init_b}, tag_key=TAG_KEY,
                                                                  display="d", permissions=perms, service_order=enforcers.SERVICE_ORDER))
            phys = {p1: deny_capacity.read_host(ctx, client, p1, base, [base + "-s1"], fresh=True)}
            st = enforcers.DenyState([enforcers.AttachmentState(p1, exists=True)], physical=phys)
            if rng.choice([True, False]):
                client.known_sa_coverage = enforcers.build_sa_coverage(ctx, st, physical=phys)
            # Break protected list right before execution.
            orig_load = app.store.load
            app.store.load = lambda n, *a, **kw: (_ for _ in ()).throw(RuntimeError("down")) if n == protection.PROTECTED_DOC else orig_load(n, *a, **kw)
            # Move sas[0] -> -s2, sas[1] stays on base, sas[2] -> base, sas[3] is brand new (must NOT be denied!).
            ops = [
                {"attachment": p1, "policy_id": base, "op": "update",
                 "have": {(frozenset([PLATFORM]), None): init_a},
                 "want": {(frozenset([PLATFORM]), None): {sas[1], sas[2], sas[3]}},
                 "etag": phys[p1].shards[base].etag},
                {"attachment": p1, "policy_id": base + "-s1", "op": "delete",
                 "have": {(frozenset([PLATFORM]), None): init_b}, "want": {},
                 "etag": phys[p1].shards[base + "-s1"].etag},
                {"attachment": p1, "policy_id": base + "-s2", "op": "create",
                 "have": {}, "want": {(frozenset([PLATFORM]), None): {sas[0]}}, "etag": None},
            ]
            # Check invariant at every single write via fake.request wrapper? Simply check final live state!
            deny_capacity._execute_ops(ctx, client, ops, TAG_KEY, base=base, physical=phys, scope_points={p1})  # pylint: disable=protected-access
            denied_predict = set()
            denied_any = set()
            for pid_chk in (base, base + "-s1", base + "-s2"):
                pol = client.get(p1, pid_chk, fresh=True)
                if not pol:
                    continue
                for r in pol.get("rules") or ():
                    dr = r["denyRule"]
                    for u in dr.get("deniedPrincipals") or ():
                        denied_any.add(u)
                        if enforcers.SERVICE_PERMISSIONS[PLATFORM] in (dr.get("deniedPermissions") or ()):
                            denied_predict.add(u)
                        self.assertNotIn(enforcers.BATCH_PERMISSION, dr.get("deniedPermissions") or () if u in sas else [],
                                         "trial %d newly added batch perm while protected list unreadable" % trial)
            self.assertTrue((init_a | init_b) <= denied_predict, "trial %d dropped existing SA denial" % trial)
            self.assertNotIn(sas[3], denied_any, "trial %d newly denied SA while protected list unreadable" % trial)
            app.store.load = orig_load


if __name__ == "__main__":
    unittest.main()
