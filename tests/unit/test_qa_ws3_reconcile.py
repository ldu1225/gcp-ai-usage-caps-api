"""QA WS3-07 / WS3-13 regressions: reconciliation reads every attachment point it manages, removes managed deny rules
no current record justifies (orphans left by concurrent Enforcer runs), concurrent runs are single-flight (lease with
coalesced reruns), writes retry 412 / 429 with a live re-read, and status reports an honest 'restoring' state.

Live repro (hub-proj, deny_attachment=auto with an organization): project-scoped group block -> unblock -> user
block -> unblock, several Enforcer Job executions at once. Two deny rules survived in projects/<p> policy
gcp-ai-caps-managed while every status said active/none, and POST /v1/caps/enforce planned restore=[] because the
project attachment point was never read again.
"""

from __future__ import annotations

import io
import json
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import build_test_app, make_test_config
from usage_caps_api import auth, enforce_job
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import base as svc_base, caps, enforcers, usage_events
from usage_caps_api.store import DocStore, MemoryBackend

HUB = "test-ai-project"
SPOKE = "team-b-project"
ORG = "123456789012"
ORG_AP = "cloudresourcemanager.googleapis.com/organizations/%s" % ORG
SPOKE_AP = "cloudresourcemanager.googleapis.com/projects/%s" % SPOKE


def _ctx(app):
    return svc_base.Ctx(app, app.config, auth.Caller(id="t", name="t", auth_type="job",
                                                     scopes=frozenset(auth.ALL_SCOPES), rate_key="t"))


class _OrgBase(unittest.TestCase):
    """deny_attachment=auto with an organization: global rules on organizations/<id>, project-scoped rules on
    projects/<id> (exactly the live configuration)."""

    def setUp(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        cfg = make_test_config(workspace={"project_id": HUB, "projects": [SPOKE]}, hub={"org_id": ORG},
                               caps={"deny_attachment": "auto", "enforcement_mode": "auto",
                                     "change_budget_min": 20, "surge_guard_min": 50})
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        self.no_sleep = mock.patch.object(enforcers.DenyPolicyClient, "__init__",
                                          _patched_init(enforcers.DenyPolicyClient.__init__))
        self.no_sleep.start()
        self.addCleanup(self.no_sleep.stop)

    def url(self, ap):
        return enforcers._policy_url(ap, enforcers.DEFAULT_POLICY_ID)  # pylint: disable=protected-access

    def denied(self, ap):
        pol = self.gcp.deny_policies.get(self.url(ap)) or {}
        return {p for r in pol.get("rules") or [] for p in (r.get("denyRule") or {}).get("deniedPrincipals") or []}

    def seed(self, ap, email, services=("antigravity",)):
        st = enforcers._state_of(ap, self.gcp.deny_policies[self.url(ap)]) if self.url(ap) in self.gcp.deny_policies \
            else None  # pylint: disable=protected-access
        desired = dict(st.by_principal) if st else {}
        desired["principal://goog/subject/" + email] = frozenset(services)
        self.gcp.deny_policies[self.url(ap)] = dict(enforcers.build_policy(desired), etag=self.gcp.next_etag())
        caps._invalidate_caps_caches(_ctx(self.app))  # pylint: disable=protected-access

    def block(self, email, projects=None, services=("antigravity",)):
        body = {"services": list(services)}
        if projects:
            body["projects"] = projects
        return caps.block_user(_ctx(self.app).child(path_params={"email": email}, body=body))

    def unblock(self, email, body=None):
        return caps.unblock_user(_ctx(self.app).child(path_params={"email": email}, body=body or {}))


def _patched_init(orig):
    def init(self, ctx, *a, **kw):
        kw.setdefault("sleep", lambda s: None)
        orig(self, ctx, *a, **kw)
    return init


class ProjectPointReconcileTests(_OrgBase):
    def test_orphan_on_project_point_without_any_record_is_found_and_removed_by_enforce(self):
        # The exact live end state: a managed rule on projects/<spoke> and no record at all (status said active/none).
        self.seed(SPOKE_AP, "tester@company.com")
        self.seed(SPOKE_AP, "tester2@company.com", ("gemini_platform",))
        run = caps.enforce_cycle(_ctx(self.app), trigger="api", dry_run=False)
        # Empty telemetry -> G3 warn; a rule no record justifies is not a usage-based restore, so it is not withheld.
        self.assertIn("tester@company.com", run["plan"]["restore"], run["plan"])
        self.assertIn("tester2@company.com", run["plan"]["restore"])
        self.assertEqual(self.denied(SPOKE_AP), set())
        g1 = next(g for g in run["gates"] if g["id"] == "G1_POLICY_READABLE")
        self.assertIn("3 attachment point", g1["detail"])  # org + every managed project (was: 1)

    def test_dry_run_plans_the_orphan_restore(self):
        self.seed(SPOKE_AP, "tester@company.com")
        st, out = None, caps.enforce_cycle(_ctx(self.app), trigger="api", dry_run=True)
        self.assertIn("tester@company.com", out["plan"]["restore"], st)
        self.assertTrue(self.denied(SPOKE_AP))  # dry run changes nothing

    def test_project_block_unblock_converges_even_when_the_lift_missed_the_project_point(self):
        self.block("tester@company.com", projects=[SPOKE])
        self.assertTrue(any("tester@company.com" in p for p in self.denied(SPOKE_AP)))
        self.assertIn(SPOKE_AP, enforcers.ledger_points(_ctx(self.app)))
        # A concurrent unblock removed the record, but its IAM write was lost (stale writer / 429 on the lift read).
        self.app.store.mutate("user_caps", lambda d: (d.get("blocks", {}).pop("tester@company.com", None), d)[1])
        caps._invalidate_caps_caches(_ctx(self.app))  # pylint: disable=protected-access
        # Status is honest: still denied on the spoke, without a record -> restoring (pending removal), not "none".
        snap = caps.get_user_cap_snapshot(_ctx(self.app), "tester@company.com", fresh=True)
        self.assertEqual(snap["enforcement_status"], "restoring", snap)
        self.assertEqual(snap["restore_propagation"]["state"], "pending_removal")
        # A replayed unblock (no record left) still removes the rule: the ledger point is read.
        res = self.unblock("tester@company.com")
        self.assertEqual(self.denied(SPOKE_AP), set(), res)
        self.assertTrue(res["had_block"])  # a live entry was lifted -> a real change

    def test_stale_concurrent_writer_re_adding_an_unblocked_person_is_undone_by_the_next_run(self):
        """Race: Enforcer run A plans from a snapshot taken while the project block existed; run B handles the
        unblock first; A's (rebased) write lands after it and re-adds the person. The next run removes it."""
        ctx = _ctx(self.app)
        stale = enforcers.read_state(ctx, attachments=[ORG_AP, SPOKE_AP], fresh=True)  # run A's IAM snapshot
        self.block("tester@company.com", projects=[SPOKE])                             # A saw this record
        self.unblock("tester@company.com", {"projects": [SPOKE]})                     # run B
        self.assertEqual(self.denied(SPOKE_AP), set())
        # run A writes its stale desired state (person still blocked on the spoke)
        uri = enforcers.identity.deny_principal("tester@company.com")
        enforcers.apply(ctx, stale, {}, per_attachment={ORG_AP: {}, SPOKE_AP: {uri: frozenset({"antigravity"})}})
        self.assertTrue(self.denied(SPOKE_AP))  # the orphan the live test found
        caps._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
        caps.enforce_cycle(_ctx(self.app), trigger="scheduler", dry_run=False)
        self.assertEqual(self.denied(SPOKE_AP), set())
        snap = caps.get_user_cap_snapshot(_ctx(self.app), "tester@company.com", fresh=True)
        self.assertEqual((snap["status"], snap["blocked_projects"]), ("active", {}))

    def test_group_scoped_block_unblock_leaves_no_rule_on_the_project(self):
        st, g = 0, caps  # noqa: F841 - keep linters quiet about unused helpers
        from usage_caps_api.services import groups
        ctx = _ctx(self.app)
        groups.create_group(ctx.child(body={"id": "qa-grp", "name": "QA",
                                            "members": ["tester@company.com", "tester2@company.com"]}))
        groups.block_group(ctx.child(path_params={"group_id": "qa-grp"},
                                     body={"services": ["gemini_platform"], "projects": [SPOKE]}))
        self.assertEqual(len(self.denied(SPOKE_AP)), 2)
        out = groups.unblock_group(_ctx(self.app).child(path_params={"group_id": "qa-grp"}, body={}))
        self.assertEqual(out["members_still_blocked"], [])
        self.assertEqual(self.denied(SPOKE_AP), set())
        self.assertIsNotNone(out["restore_propagation"])
        again = groups.unblock_group(_ctx(self.app).child(path_params={"group_id": "qa-grp"}, body={}))
        self.assertFalse(again["had_block"])
        self.assertIsNone(again["restore_propagation"])

    def test_ledger_point_leaves_once_the_managed_policy_is_gone(self):
        self.block("tester@company.com", projects=[SPOKE])
        self.assertIn(SPOKE_AP, enforcers.ledger_points(_ctx(self.app)))
        self.unblock("tester@company.com")
        self.assertNotIn(SPOKE_AP, enforcers.ledger_points(_ctx(self.app)))

    def test_unreadable_reconcile_point_does_not_fail_g1_for_everyone(self):
        def boom(m, u, p, b):
            raise GcpError("denied", status=403, message="denied")
        self.gcp.rest_handlers.append((lambda m, u, p, b: m == "GET" and "projects%2F" + SPOKE in u
                                       and "denypolicies" in u, boom))
        run = caps.enforce_cycle(_ctx(self.app), trigger="api", dry_run=True)
        g1 = next(g for g in run["gates"] if g["id"] == "G1_POLICY_READABLE")
        self.assertEqual(g1["status"], "pass", g1)
        self.assertFalse(run["plan"]["aborted"])


class WriteRetryTests(_OrgBase):
    def test_repeated_412_is_retried_with_a_live_reread_until_it_lands(self):
        ctx = _ctx(self.app)
        self.block("a@company.com", projects=[SPOKE])
        url = self.url(SPOKE_AP)
        fails = {"n": 3}

        def flaky(m, u, p, b):
            fails["n"] -= 1
            raise GcpError("precondition", status=412, message="etag mismatch")
        self.gcp.rest_handlers.insert(0, (lambda m, u, p, b: m == "PUT" and u == url and fails["n"] > 0, flaky))
        res = self.block("b@company.com", projects=[SPOKE])
        self.assertTrue(res["enforcement"]["applied"], res)
        self.assertEqual(len(self.denied(SPOKE_AP)), 2)
        self.assertEqual(fails["n"], 0)
        del ctx

    def test_429_on_a_write_backs_off_and_retries(self):
        url = self.url(ORG_AP)
        fails = {"n": 2}

        def quota(m, u, p, b):
            fails["n"] -= 1
            raise GcpError("unavailable", status=429, message="Quota exceeded")
        self.gcp.rest_handlers.insert(0, (lambda m, u, p, b: m == "POST" and u.startswith(url.rsplit("/", 1)[0])
                                          and fails["n"] > 0, quota))
        res = self.block("c@company.com")
        self.assertTrue(res["enforcement"]["applied"], res)
        self.assertTrue(any("c@company.com" in p for p in self.denied(ORG_AP)))


class EnforcerLeaseTests(unittest.TestCase):
    def test_lease_single_flight_with_coalesced_rerun(self):
        store = DocStore(MemoryBackend())
        self.assertTrue(enforce_job.acquire_lease(store, "A", now=1000))
        self.assertFalse(enforce_job.acquire_lease(store, "B", now=1001))   # held: B asks A to rerun
        self.assertTrue(store.load(enforce_job.RERUN_DOC)[0]["pending"])
        self.assertTrue(enforce_job.release_or_rerun(store, "A", now=1002))  # A runs one more cycle
        self.assertFalse(enforce_job.release_or_rerun(store, "A", now=1003))  # nothing pending: released
        self.assertTrue(enforce_job.acquire_lease(store, "B", now=1004))

    def test_expired_lease_is_taken_over(self):
        store = DocStore(MemoryBackend())
        self.assertTrue(enforce_job.acquire_lease(store, "A", now=1000))
        self.assertTrue(enforce_job.acquire_lease(store, "B", now=1000 + enforce_job.LEASE_TTL_SECONDS + 1))
        self.assertFalse(enforce_job.release_or_rerun(store, "A", now=2000))  # A no longer owns it
        self.assertEqual(store.load(enforce_job.LEASE_DOC)[0]["holder"], "B")

    def _app(self):
        cfg = make_test_config(caps={"enforcement_mode": "auto"})
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        return app, gcp

    def _main(self, app, env):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = enforce_job.main(["--trigger", "admin"], app=app, environ=env)
        return code, json.loads(buf.getvalue().strip().splitlines()[-1])

    def test_execution_finding_the_lease_held_exits_cleanly_without_touching_iam(self):
        app, gcp = self._app()
        enforce_job.acquire_lease(app.store, "other-execution")
        gcp.rest_calls.clear()
        code, summary = self._main(app, {"CLOUD_RUN_EXECUTION": "exec-2"})
        self.assertEqual((code, summary["result"]), (0, "coalesced"))
        self.assertFalse([c for c in gcp.rest_calls if "denypolicies" in c[1]])
        self.assertTrue(app.store.load(enforce_job.RERUN_DOC)[0]["pending"])

    def test_trigger_arriving_during_a_run_makes_the_holder_run_again(self):
        app, _ = self._app()
        real = caps.enforce_cycle
        calls = {"n": 0}

        def cycle(*a, **kw):
            calls["n"] += 1
            if calls["n"] == 1:   # a block / unblock starts another execution while this cycle runs
                self.assertFalse(enforce_job.acquire_lease(app.store, "exec-late", now=time.time()))
            return real(*a, **kw)
        with mock.patch.object(caps, "enforce_cycle", side_effect=cycle):
            code, summary = self._main(app, {"CLOUD_RUN_EXECUTION": "exec-1"})
        self.assertEqual(code, 0, summary)
        self.assertEqual(summary["cycles"], 2)
        lease = app.store.load(enforce_job.LEASE_DOC)[0]
        self.assertFalse(lease.get("holder"))
        self.assertFalse(app.store.load(enforce_job.RERUN_DOC)[0].get("pending"))

    def test_crashing_cycle_releases_the_lease(self):
        app, _ = self._app()
        with mock.patch.object(caps, "enforce_cycle", side_effect=RuntimeError("boom")):
            code, _ = self._main(app, {"CLOUD_RUN_EXECUTION": "exec-1"})
        self.assertNotEqual(code, 0)
        self.assertFalse(app.store.load(enforce_job.LEASE_DOC)[0].get("holder"))


class RestoringStatusTests(_OrgBase):
    def test_status_reports_restoring_with_expected_time_after_unblock(self):
        self.block("tester@company.com")
        res = self.unblock("tester@company.com")
        prop = res["restore_propagation"]
        self.assertEqual(prop["state"], "propagating")
        self.assertTrue(prop["expected_effective_by"] and prop["max_effective_by"])
        snap = caps.get_user_cap_snapshot(_ctx(self.app), "tester@company.com", fresh=True)
        self.assertEqual((snap["status"], snap["enforcement_status"]), ("active", "restoring"), snap)
        self.assertEqual(snap["restore_propagation"]["state"], "propagating")
        # ... and "none" once the propagation window is over
        later = time.time() + caps.UNBLOCK_PROPAGATION_MAX_SECONDS + 5
        with mock.patch.object(caps, "utcnow", return_value=caps.dt.datetime.fromtimestamp(later, caps.dt.timezone.utc)):
            caps._invalidate_caps_caches(_ctx(self.app))  # pylint: disable=protected-access
            snap2 = caps.get_user_cap_snapshot(_ctx(self.app), "tester@company.com", fresh=True)
        self.assertEqual(snap2["enforcement_status"], "none")
        self.assertIsNone(snap2["restore_propagation"])

    def test_noop_unblock_has_no_propagation_and_no_event(self):
        sent = []
        with mock.patch.object(caps.webhooks, "dispatch_event", side_effect=lambda *a, **k: sent.append(a[1])):
            res = self.unblock("never@company.com")
        self.assertFalse(res["had_block"])
        self.assertIsNone(res["restore_propagation"])
        self.assertNotIn("user.unblocked", sent)

    def test_latency_hint_exposes_max_unblock_seconds(self):
        pol = caps.get_policy(_ctx(self.app))
        hint = pol.get("enforcement_latency") or pol.get("latency") or {}
        if not hint:
            hint = caps._latency_hint(_ctx(self.app))  # pylint: disable=protected-access
        self.assertEqual(hint["max_unblock_seconds"], caps.UNBLOCK_PROPAGATION_MAX_SECONDS)


if __name__ == "__main__":
    unittest.main()
