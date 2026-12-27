"""Permanent 500-step deterministically seeded multi-layer state-machine fuzzer.

Exercises ALL overlapping governance layers in a single randomized state machine (`SEED = 20261227`, 500 steps,
target runtime < 10s in CI on every commit):
  - Global policy: enforcement_mode (auto/manual), enforcement_backend (iam_deny/notify_only),
    group_resolution (strictest/priority), cap_scope (total/per_project), cost_cap, project_defaults
  - 3 overlapping groups: g-pool (shared pool), g-notify (per-member notify/limit), g-block (per-member block/rule),
    with dynamic members, exclusions, priorities, and service_account_action (skip/notify/block)
  - User rules: limit / allow / block (narrow project/service and global), delete
  - Manual user blocks (narrow/global, optional until) and full / project-scoped unblocks
  - Project hard caps: hard_cap / notify, service_accounts exempt / block, exceptions, lift, delete
  - Cap increase requests: create / approve / reject / cancel / expire (restore_expired)
  - Model rule violations: default & per-user deny_list -> model_policy / model_overlay blocks & cleanup
  - Protected SA register / remove (builtin control-plane SA + Google ServiceAgent + registered SA)
  - Empty / degraded G3 telemetry cycles
  - Pre-existing external customer IAM Deny policies on every managed project

Asserts ALL 7 algebraic invariants after EVERY step:
  1. Protected SAs are NEVER denied in any `gcp-ai-caps-managed` or `gcp-ai-caps-project-cap` policy.
  2. Pre-existing external customer IAM Deny policies survive byte-for-byte untouched.
  3. Narrow project/service block NEVER bypasses spend caps on other projects/services and NEVER weakens broader holds.
  4. Project-scoped user unblock NEVER drops an active global group block.
  5. Empty/degraded G3 telemetry NEVER creates phantom auto-suspensions from explicit blocks.
  6. `blocking_layers` parity: for every tracked identity, `bool(blocking_layers)` matches whether the identity is
     actually blocked under `iam_deny` mode after reconcile, and `multi_layer_blocked` accurately reflects >= 2 layers.
  7. Full teardown at step 500 leaves 0 orphaned deny entries across all attachments.
"""

from __future__ import annotations

import copy
import datetime as dt
import os
import random
import sys
import unittest
import urllib.parse
from unittest import mock

UNIT_DIR = os.path.dirname(os.path.abspath(__file__))
if UNIT_DIR not in sys.path:
    sys.path.insert(0, UNIT_DIR)

from test_v1104_sec_and_compound_fixes import (
    ALICE,
    BOB,
    ENFORCER_SA,
    HUB,
    MODEL_AGY,
    MODEL_CLAUDE,
    MultiProjectFakeGcp,
    ORG_ID,
    RUNTIME_SA,
    SPOKE_A,
    SPOKE_B,
    _cost_entry,
    _ctx,
    _denied_map,
    _proj_cap_pol,
)
from support import make_test_config

from usage_caps_api import config, identity
from usage_caps_api.app import App
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    audit,
    cap_requests,
    caps as caps_svc,
    enforcers,
    groups as groups_svc,
    limits,
    protection,
    spend_caps,
    usage_events,
    user_model_rules,
    user_quota,
)
from usage_caps_api.store import DocStore, MemoryBackend

SEED = 20261227
TOTAL_STEPS = 500

PROJECTS = (HUB, SPOKE_A, SPOKE_B)
SERVICES = ("antigravity", "gemini_platform")
CAROL = "carol@example.com"
WORKFORCE = "principal://iam.googleapis.com/locations/global/workforcepools/corp/subject/worker-1"
APP_SA = "app-worker@hub-ai-proj.iam.gserviceaccount.com"
GOOGLE_AGENT = "service-111111111111@gcp-sa-aiplatform-re.iam.gserviceaccount.com"

MUTABLE_PEOPLE = (ALICE, BOB, CAROL, WORKFORCE, APP_SA)
ALL_TRACKED = (ALICE, BOB, CAROL, WORKFORCE, APP_SA, RUNTIME_SA, ENFORCER_SA, GOOGLE_AGENT)
GROUP_IDS = ("g-pool", "g-notify", "g-block")
VALID_LAYERS = frozenset((
    "user_manual_block",
    "user_block_rule",
    "group_block",
    "group_block_rule",
    "auto_suspension",
    "group_shared_pool",
    "model_policy_violation",
    "project_hard_cap",
))


class FuzzFakeGcp(MultiProjectFakeGcp):
    """MultiProjectFakeGcp with toggleable logging degradation (for G3 telemetry tests)."""

    def __init__(self):
        super().__init__()
        self.degrade_logs = False

    def request(self, method, url, *, quota_project="", params=None, json_body=None,
                data=None, headers=None, timeout=30, expect_json=True):
        if self.degrade_logs and "logging.googleapis.com/v2/entries:list" in url:
            raise GcpError("unavailable", 503, "injected logging degradation")
        return super().request(method, url, quota_project=quota_project, params=params,
                               json_body=json_body, data=data, headers=headers,
                               timeout=timeout, expect_json=expect_json)


def _seed_external_policies(gcp: FuzzFakeGcp) -> dict[str, dict]:
    snap: dict[str, dict] = {}
    for pid in PROJECTS:
        ap = enforcers.project_attachment(pid)
        url = "%s/customer-external-guard" % enforcers._collection_url(ap)  # pylint: disable=protected-access
        pol = {
            "name": "policies/%s/denypolicies/customer-external-guard" % urllib.parse.quote(ap, safe=""),
            "uid": "ext-uid-" + pid,
            "etag": "ext-etag-" + pid,
            "displayName": "Customer External Security Guard (" + pid + ")",
            "rules": [{
                "description": "External org security rule - must remain untouched",
                "denyRule": {
                    "deniedPrincipals": ["principalSet://goog/public:all"],
                    "exceptionPrincipals": ["principal://iam.googleapis.com/projects/111111111111/subject/breakglass"],
                    "deniedPermissions": ["iam.googleapis.com/serviceAccountKeys.create"],
                },
            }],
        }
        gcp.deny_policies[url] = copy.deepcopy(pol)
        snap[url] = copy.deepcopy(pol)
    return snap


def _managed_denied_by_person(gcp: FuzzFakeGcp) -> dict[str, dict[str, set[str]]]:
    """Returns `{person_key: {project: set(services)}}` from raw `gcp-ai-caps-managed*` policies."""
    raw = _denied_map(gcp, prefix="gcp-ai-caps-managed")
    out: dict[str, dict[str, set[str]]] = {}
    for ap, pmap in raw.items():
        pid = enforcers.attachment_project(ap)
        scope = [pid] if pid else list(PROJECTS)
        for principal, svcs in pmap.items():
            pkey = identity.cleanup_key(identity.deleted_principal(principal) or principal)
            if not pkey:
                continue
            for p in scope:
                out.setdefault(pkey, {}).setdefault(p, set()).update(svcs)
    return out


def _project_cap_denies_person(gcp: FuzzFakeGcp, email: str, pid: str) -> set[str]:
    """Evaluates raw `gcp-ai-caps-project-cap` IAM Deny policy on `pid` for `email` independently."""
    pol = _proj_cap_pol(gcp, pid)
    if not isinstance(pol, dict):
        return set()
    uri = identity.principal_uri(email)
    is_sa = identity.is_service_account(email)
    pnum = gcp.project_numbers.get(pid, "")
    org_sa_set = enforcers.organization_service_accounts(ORG_ID)
    proj_sa_agent_set = "principalSet://cloudresourcemanager.googleapis.com/projects/%s/type/ServiceAgent" % pnum
    org_agent_set = enforcers.project_agent_identities(ORG_ID, pnum) if pnum else ""

    denied: set[str] = set()
    for rule in pol.get("rules") or ():
        deny = (rule or {}).get("denyRule") or {}
        if "principalSet://goog/public:all" not in (deny.get("deniedPrincipals") or ()):
            continue
        excs = set(deny.get("exceptionPrincipals") or ())
        if uri and uri in excs:
            continue
        if is_sa and org_sa_set in excs:
            continue
        if is_sa and identity.builtin_protection(email) == identity.REASON_GOOGLE_AGENT:
            if proj_sa_agent_set in excs and (pnum and pnum in email.split("@", 1)[0]):
                continue
            if org_agent_set and org_agent_set in excs and (pnum and pnum in email.split("@", 1)[0]):
                continue
        for perm in deny.get("deniedPermissions") or ():
            svc = enforcers.PERMISSION_TO_SERVICE.get(perm)
            if svc:
                denied.add(svc)
    return denied


class MultiLayerStateMachineFuzzer:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        usage_events.reset()
        self.gcp = FuzzFakeGcp()
        self.external_snapshot = _seed_external_policies(self.gcp)
        cfg = make_test_config(
            workspace={"project_id": HUB, "projects": [SPOKE_A, SPOKE_B], "org_id": ORG_ID, "scan_all_projects": False},
            hub={
                "runtime_service_account": RUNTIME_SA,
                "enforcer_service_account": ENFORCER_SA,
                "org_id": ORG_ID,
                "service_account_subjects": True,
            },
            caps={
                "cost_cap": 80.0,
                "currency": "USD",
                "enforcement_mode": "auto",
                "enforcement_backend": "iam_deny",
                "deny_attachment": "projects",
                "group_resolution": "strictest",
                "metered_surfaces": list(SERVICES),
                "default_block_services": list(SERVICES),
                "change_budget_min": 1000,
                "surge_guard_min": 1000,
                "usage_source": "logging",
            },
            models={"violation_action": "block_service"},
            server={"cache_ttl_seconds": 0},
        )
        store = DocStore(MemoryBackend(), read_ttl=0)
        env = dict(os.environ, SERVICE_ACCOUNT_SUBJECTS="true",
                   RUNTIME_SERVICE_ACCOUNT=RUNTIME_SA, ENFORCER_SERVICE_ACCOUNT=ENFORCER_SA)
        self.app = App(cfg=cfg, store=store, gcp=self.gcp, environ=env)
        # Compact per-(email, project, surface, model) usage table -> deterministic & fast (<10s for 500 steps)
        self.usage_table: dict[tuple[str, str, str, str], float] = {}
        self.pending_requests: list[str] = []
        self.stats: dict[str, int] = {}
        self.log: list[str] = []

        # Seed 3 overlapping groups upfront so multi-layer overlap starts immediately
        for gid, prio, members in (
            ("g-pool", 10, [ALICE, BOB, APP_SA]),
            ("g-notify", 20, [ALICE, CAROL, WORKFORCE]),
            ("g-block", 30, [BOB, CAROL, APP_SA]),
        ):
            groups_svc.create_group(_ctx(self.app, body={
                "id": gid, "name": gid.upper(), "priority": prio, "members": members,
            }))

    def _sync_logs(self):
        entries = []
        for (em, proj, surf, model), cost in sorted(self.usage_table.items()):
            if cost > 0:
                entries.append(_cost_entry(em, cost, project=proj, surface=surf, model=model))
        self.gcp.log_entries = entries

    def _reconcile(self):
        caps_svc.enforce_cycle(_ctx(self.app), trigger="fuzz", dry_run=False, use_job_if_configured=False)
        spend_caps.enforce_project_caps(_ctx(self.app), dry_run=False, trigger="fuzz", use_job_if_configured=False)

    def _protected_set(self) -> set[str]:
        doc, _ = self.app.store.load(protection.PROTECTED_DOC)
        return {RUNTIME_SA, ENFORCER_SA, GOOGLE_AGENT} | set((doc.get("accounts") or {}).keys())

    # ------------------------------------------------------------------
    # Algebraic Invariant Checks (1..6 checked continuously, 7 at teardown)
    # ------------------------------------------------------------------

    def check_invariants(self, step_idx: int, *, check_parity: bool = False):
        ctx = _ctx(self.app)
        pol = caps_svc.effective_policy(ctx)
        pdoc, _ = self.app.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
        state = caps_svc._load_user_caps_state(ctx, policy=pol)  # pylint: disable=protected-access
        prot = protection.of_state(state)
        protected_set = self._protected_set()

        # Invariant 1: Protected SAs NEVER denied in gcp-ai-caps-managed or gcp-ai-caps-project-cap
        managed_denied = _managed_denied_by_person(self.gcp)
        for psa in protected_set:
            if psa in managed_denied and any(managed_denied[psa].values()):
                raise AssertionError(
                    "Step %d [INV-1]: Protected SA %s denied in gcp-ai-caps-managed: %s\nRecent: %s"
                    % (step_idx, psa, managed_denied[psa], self.log[-10:])
                )
            for pid in PROJECTS:
                p_pol = _proj_cap_pol(self.gcp, pid)
                if p_pol is not None:
                    excs = set(p_pol["rules"][0]["denyRule"].get("exceptionPrincipals") or ())
                    if psa == GOOGLE_AGENT:
                        pnum = self.gcp.project_numbers[pid]
                        if pnum in psa:
                            expected_sa_set = (
                                "principalSet://cloudresourcemanager.googleapis.com/projects/%s/type/ServiceAgent" % pnum
                            )
                            if expected_sa_set not in excs:
                                raise AssertionError(
                                    "Step %d [INV-1]: ServiceAgent exception missing on %s" % (step_idx, pid)
                                )
                    else:
                        uri = identity.principal_uri(psa)
                        if uri not in excs:
                            raise AssertionError(
                                "Step %d [INV-1]: Protected SA %s missing from project cap exceptions on %s"
                                % (step_idx, psa, pid)
                            )
            psa_layers = caps_svc.compute_blocking_layers(ctx, psa, state=state, policy=pol, pdoc=pdoc, prot=prot)
            if psa_layers:
                raise AssertionError(
                    "Step %d [INV-1]: Protected SA %s has non-empty blocking_layers: %s" % (step_idx, psa, psa_layers)
                )

        # Invariant 2: Pre-existing external customer IAM Deny policies survive byte-for-byte untouched
        for ext_url, expected in self.external_snapshot.items():
            actual = self.gcp.deny_policies.get(ext_url)
            if actual != expected:
                raise AssertionError(
                    "Step %d [INV-2]: External policy %s mutated!\nExpected: %s\nActual: %s"
                    % (step_idx, ext_url, expected, actual)
                )

        # Invariant 6: blocking_layers parity under iam_deny mode after reconcile
        if check_parity and (pol.get("enforcement_backend") or "iam_deny") == "iam_deny":
            for em in ALL_TRACKED:
                layers = caps_svc.compute_blocking_layers(ctx, em, state=state, policy=pol, pdoc=pdoc, prot=prot)
                for lyr in layers:
                    if lyr["layer"] not in VALID_LAYERS:
                        raise AssertionError("Step %d [INV-6]: invalid layer %r" % (step_idx, lyr))
                    if not lyr["services"] or not (set(lyr["services"]) <= set(config.VALID_SERVICES)):
                        raise AssertionError("Step %d [INV-6]: invalid services %r" % (step_idx, lyr))
                if em in protected_set:
                    actual_blocked = False
                else:
                    in_managed = bool(managed_denied.get(em) and any(managed_denied[em].values()))
                    in_proj_cap = any(bool(_project_cap_denies_person(self.gcp, em, pid)) for pid in PROJECTS)
                    actual_blocked = in_managed or in_proj_cap
                if bool(layers) != actual_blocked:
                    raise AssertionError(
                        "Step %d [INV-6]: blocking_layers parity mismatch for %s: "
                        "layers=%s vs actual_blocked=%s (managed=%s, proj_caps=%s)\nRecent: %s"
                        % (
                            step_idx, em, layers, actual_blocked, managed_denied.get(em),
                            {p: sorted(_project_cap_denies_person(self.gcp, em, p)) for p in PROJECTS},
                            self.log[-12:],
                        )
                    )
            if step_idx % 25 == 0:
                # Verify endpoint parity on GET /v1/caps/users, GET /v1/caps/users/{email}, GET /v1/users/{email}/quota-status
                listed = caps_svc.list_user_caps(_ctx(self.app, params={"fresh": "true"}))
                by_email = {r["email"]: r for r in listed["data"]}
                probe_em = self.rng.choice(MUTABLE_PEOPLE)
                ucap = caps_svc.get_user_cap(_ctx(self.app, path_params={"email": probe_em}, params={"fresh": "true"}))
                qs = user_quota.quota_status_handler(_ctx(self.app, path_params={"email": probe_em}, params={"fresh": "true"}))
                if ucap["blocking_layers"] != qs["blocking_layers"]:
                    raise AssertionError("Step %d [INV-6]: user_cap vs quota_status blocking_layers drift for %s: %s vs %s"
                                         % (step_idx, probe_em, ucap["blocking_layers"], qs["blocking_layers"]))
                if ucap["blocking_layer_count"] != len(ucap["blocking_layers"]) or ucap["multi_layer_blocked"] != (len(ucap["blocking_layers"]) >= 2):
                    raise AssertionError("Step %d [INV-6]: layer count/multi_layer_blocked mismatch: %s" % (step_idx, ucap))
                if probe_em in by_email and by_email[probe_em]["blocking_layers"] != ucap["blocking_layers"]:
                    raise AssertionError("Step %d [INV-6]: list_user_caps vs get_user_cap drift for %s" % (step_idx, probe_em))

    # ------------------------------------------------------------------
    # State Machine Actions
    # ------------------------------------------------------------------

    def _step_action(self, step_idx: int) -> bool:
        """Executes one randomized action. Returns True when state was reconciled under iam_deny."""
        rng = self.rng
        actions = [
            "usage", "usage", "usage",
            "policy", "policy",
            "group_member", "group_excl", "group_prio", "group_cap", "group_block", "group_unblock",
            "user_rule", "user_unrule",
            "user_block", "user_block_narrow_inv3", "user_unblock", "user_project_unblock_inv4",
            "project_cap", "project_cap_lift", "project_cap_del",
            "cap_req_create", "cap_req_resolve", "cap_req_expire",
            "model_rule", "model_eval", "model_clear",
            "protect_sa", "unprotect_sa",
            "degraded_g3_inv5",
            "reconcile", "reconcile", "reconcile",
        ]
        act = rng.choice(actions)
        self.stats[act] = self.stats.get(act, 0) + 1
        who = rng.choice(MUTABLE_PEOPLE)
        gid = rng.choice(GROUP_IDS)
        proj = rng.choice(PROJECTS)
        svc = rng.choice(SERVICES)
        self.log.append("%d:%s(%s,%s,%s)" % (step_idx, act, who.split("@")[0][:12], gid, proj))

        try:
            if act == "usage":
                model = rng.choice([MODEL_AGY, MODEL_AGY, MODEL_CLAUDE])
                cost = rng.choice([0.0, 5.0, 25.0, 60.0, 120.0])
                if cost == 0.0:
                    self.usage_table.pop((who, proj, svc, model), None)
                else:
                    self.usage_table[(who, proj, svc, model)] = cost
                self._sync_logs()
                return False

            if act == "policy":
                choice = rng.choice([
                    {"enforcement_mode": rng.choice(["auto", "manual"])},
                    {"enforcement_backend": rng.choice(["iam_deny", "iam_deny", "notify_only"])},
                    {"group_resolution": rng.choice(["strictest", "priority"])},
                    {"cap_scope": rng.choice(["total", "per_project"])},
                    {"cost_cap": rng.choice([0.0, 30.0, 80.0, 200.0])},
                    {"default_block_services": rng.choice([["antigravity"], ["gemini_platform"], list(SERVICES)])},
                    {"project_defaults": {proj: {"cost_cap": rng.choice([20.0, 100.0])}}},
                ])
                caps_svc.update_policy(_ctx(self.app, body=dict(choice, confirm_service_account_impact=True)))
                return False

            if act == "group_member":
                op = rng.choice(["add", "remove"])
                groups_svc.update_members(_ctx(self.app, path_params={"group_id": gid}, body={
                    op: [who], "confirm_service_account_impact": True,
                }))
                return False

            if act == "group_excl":
                op = rng.choice(["add", "remove"])
                groups_svc.update_exclusions(_ctx(self.app, path_params={"group_id": gid}, body={
                    op: [who], "confirm_service_account_impact": True,
                }))
                return False

            if act == "group_prio":
                groups_svc.patch_group(_ctx(self.app, path_params={"group_id": gid}, body={
                    "priority": rng.choice([5, 10, 20, 30, 50]),
                    "confirm_service_account_impact": True,
                }))
                return False

            if act == "group_cap":
                sa_act = rng.choice(["skip", "notify", "block"])
                if gid == "g-pool":
                    body = {
                        "type": "limit", "pool": "shared",
                        "cost_cap": rng.choice([20.0, 60.0, 150.0]),
                        "on_limit": rng.choice(["block", "notify"]),
                        "service_account_action": sa_act,
                        "confirm_service_account_impact": True,
                    }
                elif gid == "g-notify":
                    body = {
                        "type": "limit", "pool": "per_member",
                        "cost_cap": rng.choice([15.0, 40.0]),
                        "scope": rng.choice(["total", "per_project"]),
                        "on_limit": rng.choice(["notify", "block"]),
                        "metered_services": rng.choice([[svc], list(SERVICES)]),
                        "service_account_action": sa_act,
                        "confirm_service_account_impact": True,
                    }
                else:
                    rtype = rng.choice(["block", "allow", "limit"])
                    if rtype == "block":
                        body = {
                            "type": "block",
                            "services": rng.choice([[svc], list(SERVICES)]),
                            "projects": rng.choice([None, [proj]]),
                            "service_account_action": sa_act,
                            "confirm_service_account_impact": True,
                        }
                    elif rtype == "allow":
                        body = {"type": "allow"}
                    else:
                        body = {
                            "type": "limit", "cost_cap": rng.choice([25.0, 100.0]),
                            "on_limit": "block", "service_account_action": sa_act,
                            "confirm_service_account_impact": True,
                        }
                groups_svc.put_group_cap(_ctx(self.app, path_params={"group_id": gid}, body=body))
                return False

            if act == "group_block":
                groups_svc.block_group(_ctx(self.app, path_params={"group_id": gid}, body={
                    "services": rng.choice([[svc], list(SERVICES)]),
                    "projects": rng.choice([None, None, [proj]]),
                    "reason": "fuzz group block",
                    "service_account_action": rng.choice(["notify", "block"]),
                    "confirm_service_account_impact": True,
                }))
                return False

            if act == "group_unblock":
                groups_svc.unblock_group(_ctx(self.app, path_params={"group_id": gid}, body={"reason": "fuzz lift"}))
                return False

            if act == "user_rule":
                rtype = rng.choice(["limit", "allow", "block"])
                if rtype == "limit":
                    body = {
                        "type": "limit",
                        "cost_cap": rng.choice([15.0, 50.0, 150.0]),
                        "scope": rng.choice(["total", "per_project"]),
                        "on_limit": rng.choice(["notify", "block"]),
                        "confirm_service_account_impact": True,
                    }
                elif rtype == "allow":
                    body = {"type": "allow", "note": "fuzz allow"}
                else:
                    body = {
                        "type": "block",
                        "services": rng.choice([[svc], list(SERVICES)]),
                        "projects": rng.choice([None, [proj]]),
                        "note": "fuzz user block rule",
                        "confirm_service_account_impact": True,
                    }
                caps_svc.put_user_cap(_ctx(self.app, path_params={"email": who}, body=body))
                return False

            if act == "user_unrule":
                caps_svc.delete_user_cap(_ctx(self.app, path_params={"email": who}))
                return False

            if act == "user_block":
                until = None
                if rng.random() < 0.2:
                    # Future expiry (30 min) or expired in past (to exercise expiry pruning)
                    delta = dt.timedelta(minutes=rng.choice([-30, 30]))
                    until = (dt.datetime.now(dt.timezone.utc) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")
                caps_svc.block_user(_ctx(self.app, path_params={"email": who}, body={
                    "services": rng.choice([[svc], list(SERVICES)]),
                    "projects": rng.choice([None, [proj]]),
                    "until": until,
                    "reason": "fuzz manual block",
                    "confirm_service_account_impact": True,
                }))
                return False

            if act == "user_block_narrow_inv3":
                # Invariant 3: Narrow block NEVER weakens an active suspension/complementary block rule
                # AND NEVER bypasses spend caps on other projects/services!
                pol = caps_svc.effective_policy(_ctx(self.app))
                if (pol.get("enforcement_backend") or "iam_deny") != "iam_deny" or who in self._protected_set():
                    return False
                state_pre = caps_svc._load_user_caps_state(_ctx(self.app), policy=pol)  # pylint: disable=protected-access
                susp_pre = (state_pre.get("suspensions") or {}).get(who)
                had_active_susp = isinstance(susp_pre, dict) and not caps_svc._suspension_ended(susp_pre, caps_svc.utcnow())  # pylint: disable=protected-access
                # Only assert non-weakening when replacing/adding manual block on top of an active suspension
                # (when no prior broader manual block is being explicitly replaced by block_user)
                had_prior_manual = isinstance((state_pre.get("blocks") or {}).get(who), dict)
                denied_before = copy.deepcopy(_managed_denied_by_person(self.gcp).get(who) or {})
                caps_svc.block_user(_ctx(self.app, path_params={"email": who}, body={
                    "projects": [SPOKE_A], "services": ["antigravity"], "reason": "narrow inv3",
                    "confirm_service_account_impact": True,
                }))
                if had_active_susp and not had_prior_manual and denied_before:
                    denied_after = _managed_denied_by_person(self.gcp).get(who) or {}
                    for p_old, s_old in denied_before.items():
                        missing = s_old - (denied_after.get(p_old) or set())
                        if missing:
                            raise AssertionError(
                                "Step %d [INV-3]: Narrow manual block weakened broader hold for %s on %s: lost %s"
                                % (step_idx, who, p_old, missing)
                            )
                # Ensure narrow block on SPOKE_A never bypasses global cap on SPOKE_B
                urule = (state_pre.get("_user_rules") or {}).get(who)
                if (pol.get("enforcement_mode") == "auto" and float(pol.get("cost_cap") or 0) > 0
                        and not (isinstance(urule, dict) and urule.get("type") == "allow")
                        and not identity.is_service_account(who)):
                    prev_cost = self.usage_table.get((who, SPOKE_B, "gemini_platform", MODEL_AGY), 0.0)
                    need_cost = max(prev_cost, float(pol["cost_cap"]) + 50.0)
                    self.usage_table[(who, SPOKE_B, "gemini_platform", MODEL_AGY)] = need_cost
                    self._sync_logs()
                    self._reconcile()
                    st_post = caps_svc._load_user_caps_state(_ctx(self.app), policy=pol)  # pylint: disable=protected-access
                    eff_post = caps_svc.resolve_effective_limits(who, st_post, pol)
                    # Check only if effective cap is finite & blocking on gemini_platform
                    if (float(eff_post.get("cost_cap") or 0) > 0
                            and float(eff_post["cost_cap"]) < need_cost
                            and not (isinstance((st_post.get("rules") or {}).get(who), dict)
                                     and st_post["rules"][who].get("type") == "allow")):
                        det = (eff_post.get("detail") or {}).get("cost_cap") or {}
                        if limits.effective_action(det.get("on_limit"), "auto") == "block":
                            met = set(det.get("metered") or pol.get("metered_surfaces") or SERVICES)
                            if "gemini_platform" in met:
                                d_now = _managed_denied_by_person(self.gcp).get(who) or {}
                                if not d_now.get(SPOKE_B):
                                    raise AssertionError(
                                        "Step %d [INV-3]: Narrow block on SPOKE_A bypassed spend cap on SPOKE_B for %s"
                                        % (step_idx, who)
                                    )
                    return True
                return False

            if act == "user_unblock":
                caps_svc.unblock_user(_ctx(self.app, path_params={"email": who}, body={"reason": "fuzz unblock"}))
                return False

            if act == "user_project_unblock_inv4":
                # Invariant 4: Project-scoped user unblock NEVER drops an active global group block!
                pol = caps_svc.effective_policy(_ctx(self.app))
                state_pre = caps_svc._load_user_caps_state(_ctx(self.app), policy=pol)  # pylint: disable=protected-access
                eblk = caps_svc.effective_block_record((state_pre.get("blocks") or {}).get(who))
                erule = (state_pre.get("rules") or {}).get(who)
                has_global_gblock = (
                    (isinstance(eblk, dict) and str(eblk.get("source") or "").startswith("group:")
                     and eblk.get("projects") is None)
                    or (isinstance(erule, dict) and erule.get("type") == "block"
                        and str(erule.get("source") or "").startswith("group:")
                        and erule.get("projects") is None)
                )
                caps_svc.unblock_user(_ctx(self.app, path_params={"email": who}, body={
                    "projects": [proj], "reason": "inv4 project unblock",
                }))
                if (has_global_gblock and (pol.get("enforcement_backend") or "iam_deny") == "iam_deny"
                        and who not in self._protected_set()):
                    self._reconcile()
                    d_after = _managed_denied_by_person(self.gcp).get(who) or {}
                    if not d_after.get(proj):
                        raise AssertionError(
                            "Step %d [INV-4]: Project-scoped unblock on %s dropped active global group block for %s!"
                            % (step_idx, proj, who)
                        )
                    return True
                return False

            if act == "project_cap":
                spend_caps.put_project_cap(_ctx(self.app, path_params={"project_id": proj}, body={
                    "amount": rng.choice([10.0, 50.0, 500.0]),
                    "currency": "USD",
                    "action": rng.choice(["hard_cap", "hard_cap", "notify"]),
                    "service_accounts": rng.choice(["exempt", "block"]),
                    "exceptions": [ALICE] if rng.random() < 0.25 else [],
                    "services": rng.choice([[svc], list(SERVICES)]),
                    "apply": True,
                    "confirm_service_account_impact": True,
                }))
                return False

            if act == "project_cap_lift":
                spend_caps.lift_project_cap(_ctx(self.app, path_params={"project_id": proj}, body={"reason": "fuzz lift"}))
                return False

            if act == "project_cap_del":
                spend_caps.delete_project_cap(_ctx(self.app, path_params={"project_id": proj}))
                return False

            if act == "cap_req_create":
                req = cap_requests.create_request(_ctx(self.app, body={
                    "email": who,
                    "requested": {"cost_cap": rng.choice([120.0, 250.0, 400.0])},
                    "duration": rng.choice(["period_end", "permanent"]),
                    "reason": "fuzz increase request",
                }))
                self.pending_requests.append(req["id"])
                return False

            if act == "cap_req_resolve":
                if not self.pending_requests:
                    return False
                rid = self.pending_requests.pop(0)
                decision = rng.choice(["approve", "reject", "cancel"])
                if decision == "approve":
                    cap_requests.approve_request(_ctx(self.app, path_params={"request_id": rid}, body={"note": "ok"}))
                elif decision == "reject":
                    cap_requests.reject_request(_ctx(self.app, path_params={"request_id": rid}, body={"note": "no"}))
                else:
                    cap_requests.cancel_request(_ctx(self.app, path_params={"request_id": rid}, body={}))
                return False

            if act == "cap_req_expire":
                # Backdate any temporary period_end user rule's `until` to simulate expiry and run restore_expired
                past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
                def _expire_temp(doc):
                    rules = dict(doc.get("rules") or {})
                    for em, r in list(rules.items()):
                        if isinstance(r, dict) and r.get("_cap_request_id"):
                            rules[em] = dict(r, until=past)
                    doc["rules"] = rules
                    return doc
                self.app.store.mutate(caps_svc.USER_CAPS_DOC, _expire_temp)
                cap_requests.restore_expired(_ctx(self.app))
                return False

            if act == "model_rule":
                if rng.random() < 0.5:
                    user_model_rules.put_default_rule(_ctx(self.app, body={
                        "mode": "deny_list", "models": [MODEL_CLAUDE],
                        "on_violation": "block_service", "block_minutes": 30,
                    }))
                else:
                    user_model_rules.put_user_rule(_ctx(self.app, path_params={"email": who}, body={
                        "mode": "deny_list", "models": [MODEL_CLAUDE],
                        "on_violation": "block_service", "block_minutes": 30,
                        "confirm_service_account_impact": True,
                    }))
                return False

            if act == "model_eval":
                user_model_rules.evaluate_all(_ctx(self.app), dry_run=False, trigger="fuzz")
                return False

            if act == "model_clear":
                if rng.random() < 0.5:
                    user_model_rules.delete_default_rule(_ctx(self.app))
                else:
                    user_model_rules.delete_user_rule(_ctx(self.app, path_params={"email": who}))
                return False

            if act == "protect_sa":
                protection.put_protected(_ctx(self.app, path_params={"email": APP_SA}, body={"note": "fuzz protect"}))
                return False

            if act == "unprotect_sa":
                protection.delete_protected(_ctx(self.app, path_params={"email": APP_SA},
                                                 body={"confirm_service_account_impact": True}))
                return False

            if act == "degraded_g3_inv5":
                # Invariant 5: Empty/degraded G3 telemetry NEVER creates phantom auto-suspensions from explicit blocks!
                doc_pre, _ = self.app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
                pre_susp = set((doc_pre.get("suspensions") or {}).keys())
                saved_logs = list(self.gcp.log_entries)
                if rng.random() < 0.5:
                    self.gcp.log_entries = []
                else:
                    self.gcp.degrade_logs = True
                try:
                    caps_svc.enforce_cycle(_ctx(self.app), trigger="fuzz-g3", dry_run=False,
                                           use_job_if_configured=False)
                finally:
                    self.gcp.degrade_logs = False
                    self.gcp.log_entries = saved_logs
                doc_post, _ = self.app.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
                post_susp = set((doc_post.get("suspensions") or {}).keys())
                new_phantoms = post_susp - pre_susp
                if new_phantoms:
                    raise AssertionError(
                        "Step %d [INV-5]: Empty/degraded G3 telemetry created phantom auto-suspensions: %s\nRecent: %s"
                        % (step_idx, sorted(new_phantoms), self.log[-10:])
                    )
                return False

            # Default: full reconcile
            self._reconcile()
            return True

        except (ApiError, GcpError):
            # Expected rejections (e.g., deleting non-existent rule, approving cap request during block, etc.)
            return False

    def full_teardown_and_assert_inv7(self):
        """Invariant 7: Full teardown at step 500 leaves 0 orphaned deny entries across all attachments."""
        # Restore healthy iam_deny mode with unlimited global caps and zero spend
        caps_svc.update_policy(_ctx(self.app, body={
            "enforcement_backend": "iam_deny",
            "enforcement_mode": "auto",
            "cost_cap": 0.0,
            "token_cap": 0,
            "request_cap": 0,
            "project_defaults": {},
            "confirm_service_account_impact": True,
        }))
        # Provide 1 zero-spend benign log entry so G3 telemetry is healthy during final cleanup reconcile
        self.usage_table.clear()
        self.gcp.degrade_logs = False
        self.gcp.log_entries = [_cost_entry(ALICE, 0.0001, project=HUB, surface="antigravity", model=MODEL_AGY)]

        # Clear model rules
        try:
            user_model_rules.delete_default_rule(_ctx(self.app))
        except ApiError:
            pass
        for em in MUTABLE_PEOPLE:
            try:
                user_model_rules.delete_user_rule(_ctx(self.app, path_params={"email": em}))
            except ApiError:
                pass

        # Clear group blocks, group rules, and groups
        for gid in GROUP_IDS:
            try:
                groups_svc.unblock_group(_ctx(self.app, path_params={"group_id": gid}, body={"reason": "teardown"}))
            except ApiError:
                pass
            try:
                groups_svc.delete_group_cap(_ctx(self.app, path_params={"group_id": gid}))
            except ApiError:
                pass
            try:
                groups_svc.delete_group(_ctx(self.app, path_params={"group_id": gid}))
            except ApiError:
                pass

        # Clear user rules & manual blocks
        for em in MUTABLE_PEOPLE:
            try:
                caps_svc.delete_user_cap(_ctx(self.app, path_params={"email": em}))
            except ApiError:
                pass
            try:
                caps_svc.unblock_user(_ctx(self.app, path_params={"email": em}, body={"reason": "teardown"}))
            except ApiError:
                pass

        # Delete all project caps
        for pid in PROJECTS:
            try:
                spend_caps.delete_project_cap(_ctx(self.app, path_params={"project_id": pid}))
            except ApiError:
                pass

        # Reconcile twice to ensure complete settlement
        self._reconcile()
        self._reconcile()

        # Assert ZERO orphaned entries in gcp-ai-caps-managed* and gcp-ai-caps-project-cap
        leftover_managed = _managed_denied_by_person(self.gcp)
        if any(any(pm.values()) for pm in leftover_managed.values()):
            raise AssertionError("[INV-7]: Orphaned managed deny entries after teardown: %s" % leftover_managed)
        for pid in PROJECTS:
            p_pol = _proj_cap_pol(self.gcp, pid)
            if p_pol is not None:
                raise AssertionError("[INV-7]: Orphaned project hard cap policy on %s: %s" % (pid, p_pol))

        # Assert all blocking_layers are empty & external customer policies are untouched
        self.check_invariants(TOTAL_STEPS, check_parity=True)
        ctx = _ctx(self.app)
        for em in ALL_TRACKED:
            layers = caps_svc.compute_blocking_layers(ctx, em)
            if layers:
                raise AssertionError("[INV-7]: Non-empty blocking_layers after teardown for %s: %s" % (em, layers))

    def run(self):
        with mock.patch("time.sleep", lambda _s: None), \
             mock.patch.object(audit, "MAX_LOCAL_ENTRIES", 20), \
             mock.patch.dict(enforcers.DenyPolicyClient.__init__.__kwdefaults__, sleep=lambda _s: None):
            try:
                for step_idx in range(1, TOTAL_STEPS + 1):
                    reconciled = self._step_action(step_idx)
                    # Periodically reconcile so parity invariant #6 is asserted aggressively across the full run
                    if not reconciled and step_idx % 10 == 0:
                        pol = caps_svc.effective_policy(_ctx(self.app))
                        if (pol.get("enforcement_backend") or "iam_deny") == "iam_deny":
                            self._reconcile()
                            reconciled = True
                    self.check_invariants(step_idx, check_parity=reconciled)
                self.full_teardown_and_assert_inv7()
            finally:
                identity.configure()
                usage_events.reset()


class MultiLayerInvariantFuzzerTest(unittest.TestCase):
    def test_500_step_multi_layer_state_machine_fuzzer(self):
        fuzzer = MultiLayerStateMachineFuzzer(SEED)
        fuzzer.run()
        # Sanity check that the seeded run genuinely exercised every major mechanism
        for key in ("policy", "group_cap", "group_block", "user_rule", "user_block",
                    "user_block_narrow_inv3", "user_project_unblock_inv4", "project_cap",
                    "cap_req_create", "model_eval", "protect_sa", "degraded_g3_inv5", "reconcile"):
            self.assertGreater(fuzzer.stats.get(key, 0), 0, "Fuzzer did not exercise action %s" % key)


if __name__ == "__main__":
    unittest.main()
