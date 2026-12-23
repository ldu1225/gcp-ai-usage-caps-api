"""Unit, fuzz, concurrency, readiness, and installer tests for v1.9.1 customer features:

1. Multi-group strictest limit (`group_resolution`: "priority" | "strictest") — REQ-2.F3
2. Warning levels via API (`user_warning_thresholds` & `user_quota._level`)
3. Cap increase requests (`/v1/cap-requests*`, atomic approve/idempotency, `period_end` restore, webhooks, rollback) — REQ-6.F2
4. No-BigQuery mode (`--usage-source logging`, readiness, installer upgrade preservation, Terraform gating)
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import hmac
import json
import os
import random
import re
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.sa_caps_support import (
    AGY,
    ALICE,
    APP,
    BOB,
    CONFIRM,
    HUB,
    PLATFORM,
    RUNTIME,
    TEAM,
    Env,
)
from tests.unit.support import (
    FakeGcp,
    LiveTestServer,
    build_test_app,
    make_inference_entry,
    make_test_config,
)
from tests.unit.test_install_upgrade_rerun import FAKE_GCLOUD_WITH_SERVICE, _service
from tests.unit.test_readiness import (
    FakeCloud,
    HUB as R_HUB,
    ROOT,
    RUNTIME as R_RUNTIME,
    SPOKE as R_SPOKE,
    green_project,
)
from usage_caps_api import auth, config, identity, preflight
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import (
    audit,
    base as svc_base,
    cap_requests,
    caps,
    enforcers,
    groups,
    limits,
    policy_preview,
    readiness,
    rollback,
    usage_events,
    user_quota,
    webhooks,
)

ADMIN = "gcpai_boot_secret_1234567890"
CAROL = "carol@company.com"
DAVE = "dave@company.com"


def _q(email: str) -> str:
    return email.replace("@", "%40")


def _reference_priority_resolve(policy: dict, user_rule: dict | None, grp_pairs: list[tuple[str, dict]]) -> dict:
    """Independent reference implementation of pre-1.9.1 priority resolution for fuzz equivalence checks.

    Walks [user_rule, group_0, group_1, ...], stopping at any `allow`/`block` rule; for every dimension
    (top-level, service_caps, project_caps), the first non-None value wins (explicit 0 = unlimited)."""
    chain: list[dict] = []
    if isinstance(user_rule, dict):
        if user_rule.get("type") in ("allow", "block"):
            chain = []
        else:
            chain.append(user_rule)
    if not (isinstance(user_rule, dict) and user_rule.get("type") in ("allow", "block")):
        for _, gr in grp_pairs:
            if not isinstance(gr, dict):
                continue
            if gr.get("type") in ("allow", "block"):
                break
            if gr.get("type") == "limit":
                chain.append(gr)
    out = {
        "cost_cap": None, "token_cap": None, "request_cap": None,
        "service_caps": {}, "project_caps": {}, "scope": None,
    }
    for r in chain:
        for d in ("cost_cap", "token_cap", "request_cap"):
            if out[d] is None and r.get(d) is not None:
                out[d] = float(r[d]) if d == "cost_cap" else int(r[d])
        if out["scope"] is None and r.get("scope") is not None:
            out["scope"] = r["scope"]
        for s, sc in (r.get("service_caps") or {}).items():
            if not isinstance(sc, dict):
                continue
            slot = out["service_caps"].setdefault(s, {})
            for d in ("cost_cap", "token_cap", "request_cap"):
                if slot.get(d) is None and sc.get(d) is not None:
                    slot[d] = float(sc[d]) if d == "cost_cap" else int(sc[d])
        for p, pc in (r.get("project_caps") or {}).items():
            if not isinstance(pc, dict):
                continue
            slot = out["project_caps"].setdefault(p, {})
            for d in ("cost_cap", "token_cap", "request_cap"):
                if slot.get(d) is None and pc.get(d) is not None:
                    slot[d] = float(pc[d]) if d == "cost_cap" else int(pc[d])
    out["cost_cap"] = float(policy.get("cost_cap") or 0) if out["cost_cap"] is None else out["cost_cap"]
    out["token_cap"] = int(policy.get("token_cap") or 0) if out["token_cap"] is None else out["token_cap"]
    out["request_cap"] = int(policy.get("request_cap") or 0) if out["request_cap"] is None else out["request_cap"]
    out["scope"] = out["scope"] or policy.get("cap_scope") or "total"
    return out


# ===========================================================================
# 1. Multi-Group Strictest Limit (REQ-2.F3)
# ===========================================================================

class Feature1MultiGroupStrictestTests(unittest.TestCase):
    def make(self, **kwargs) -> Env:
        env = Env(**kwargs)
        self.addCleanup(env.close)
        return env

    def test_policy_group_resolution_default_validation_and_revision(self):
        env = self.make(mode="manual")
        pol = caps.get_policy(env.ctx())
        self.assertEqual(pol["group_resolution"], "priority")
        rev0 = pol["policy_revision"]

        with self.assertRaises(ApiError) as err:
            env.put_policy(group_resolution="min")
        self.assertEqual(err.exception.status, 400)

        with self.assertRaises(ApiError) as err:
            env.put_policy(group_resolution=123)
        self.assertEqual(err.exception.status, 400)

        updated = env.put_policy(group_resolution="strictest")
        self.assertEqual(updated["group_resolution"], "strictest")
        self.assertNotEqual(updated["policy_revision"], rev0)

        back = env.put_policy(group_resolution="priority")
        self.assertEqual(back["group_resolution"], "priority")

    def test_strictest_lowest_positive_across_dimensions_service_and_project_caps(self):
        env = self.make(mode="auto", policy={"cost_cap": 500, "token_cap": 0, "request_cap": 0})
        groups.create_group(env.ctx({"id": "ga", "members": [ALICE], "priority": 10}))
        groups.create_group(env.ctx({"id": "gb", "members": [ALICE], "priority": 20}))
        groups.put_group_cap(env.ctx({
            "type": "limit",
            "cost_cap": 100.0,
            "token_cap": 0,
            "request_cap": 50,
            "service_caps": {"antigravity": {"cost_cap": 40.0, "request_cap": 100}},
            "project_caps": {HUB: {"cost_cap": 80.0}},
        }, group_id="ga"))
        groups.put_group_cap(env.ctx({
            "type": "limit",
            "cost_cap": 0,
            "token_cap": 500_000,
            "request_cap": 20,
            "service_caps": {
                "antigravity": {"cost_cap": 25.0, "token_cap": 100_000},
                "gemini_platform": {"request_cap": 10},
            },
            "project_caps": {
                HUB: {"cost_cap": 30.0, "request_cap": 5},
                TEAM: {"cost_cap": 15.0},
            },
        }, group_id="gb"))
        env.use(ALICE, requests=1, service=AGY, project=HUB)

        # Priority mode: only ga applies.
        row_p = env.rows()[ALICE]
        self.assertEqual(row_p["rule_source"], "group:ga")
        self.assertEqual(row_p["limit"]["cost_cap"], 100.0)
        self.assertIsNone(row_p["limit"]["token_cap"])
        self.assertEqual(row_p["limit"]["request_cap"], 50)

        # Switch to strictest: lowest positive across ga and gb (0 = group sets no limit).
        env.put_policy(group_resolution="strictest")
        row_s = env.rows()[ALICE]
        self.assertEqual(row_s["rule_source"], "group:ga+group:gb")
        self.assertEqual(row_s["limit"]["cost_cap"], 100.0)
        self.assertEqual(row_s["limit"]["token_cap"], 500_000)
        self.assertEqual(row_s["limit"]["request_cap"], 20)

        # Verify service_caps and project_caps directly through resolve_effective_limits too.
        pol = caps.effective_policy(env.ctx())
        st = caps._load_user_caps_state(env.ctx(), policy=pol)
        eff = caps.resolve_effective_limits(ALICE, st, pol)
        self.assertEqual(eff["service_caps"]["antigravity"]["cost_cap"], 25.0)
        self.assertEqual(eff["service_caps"]["antigravity"]["token_cap"], 100_000)
        self.assertEqual(eff["service_caps"]["antigravity"]["request_cap"], 100)
        self.assertEqual(eff["service_caps"]["gemini_platform"]["request_cap"], 10)
        self.assertEqual(eff["project_caps"][HUB]["cost_cap"], 30.0)
        self.assertEqual(eff["project_caps"][HUB]["request_cap"], 5)
        self.assertEqual(eff["project_caps"][TEAM]["cost_cap"], 15.0)
        self.assertEqual(eff["contributing_groups"], ["ga", "gb"])

        # quota-status resolves the same strictest rule and names both groups.
        qs = user_quota.quota_status_handler(env.ctx(email=ALICE))
        self.assertEqual(qs["personal_cap"]["rule_source"], "group:ga+group:gb")
        self.assertEqual(qs["personal_cap"]["limit"]["request_cap"], 20)
        self.assertEqual(qs["personal_cap"]["limit"]["cost_cap"], 100.0)
        self.assertEqual(qs["personal_cap"]["limit"]["token_cap"], 500_000)

        # Push path (usage_events) sees the same strictest project cap (HUB request_cap=5).
        now = dt.datetime.now(dt.timezone.utc)
        for i in range(4):
            env.use(ALICE, requests=1, service=AGY, project=HUB, ts=now)
        res = env.event(make_inference_entry(ALICE, project=HUB, prompt=10_000, cand=5_000, ts=now, insert_id="push-1"))
        self.assertIn(res["action"], ("enforcement_triggered", "suspended", "over_cap_enforced", "over_cap"))
        self.assertIn(HUB, env.denied().get(ALICE, {}))

    def test_strictest_group_block_wins_and_group_allow_never_lifts(self):
        env = self.make(mode="auto", policy={"request_cap": 0})
        groups.create_group(env.ctx({"id": "g-allow", "members": [ALICE, BOB], "priority": 10}))
        groups.create_group(env.ctx({"id": "g-limit", "members": [ALICE], "priority": 20}))
        groups.create_group(env.ctx({"id": "g-pool", "members": [BOB], "priority": 25}))
        groups.put_group_cap(env.ctx({"type": "allow"}, group_id="g-allow"))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 2}, group_id="g-limit"))
        groups.put_group_cap(env.ctx({"type": "limit", "pool": "shared", "request_cap": 2}, group_id="g-pool"))
        env.use(ALICE, requests=5, project=HUB)
        env.use(BOB, requests=5, project=HUB)

        # Priority mode: g-allow (priority 10) wins for ALICE (blocks g-limit) and exempts BOB from g-pool.
        env.enforce()
        self.assertNotIn(ALICE, env.denied())
        self.assertNotIn(BOB, env.denied())

        # Strictest mode: group allow does NOT lift another group's limit OR shared pool!
        env.put_policy(group_resolution="strictest")
        env.enforce()
        self.assertIn(ALICE, env.denied())
        self.assertEqual(env.rows()[ALICE]["rule_source"], "group:g-limit")
        self.assertIn(BOB, env.denied())

        # Group block wins over both group allow and group limit, and two group blocks merge without weakening either.
        groups.create_group(env.ctx({"id": "g-blk1", "members": [CAROL], "priority": 50}))
        groups.create_group(env.ctx({"id": "g-blk2", "members": [CAROL], "priority": 60}))
        groups.update_members(env.ctx({"add": [CAROL]}, group_id="g-allow"))
        groups.block_group(env.ctx({"services": [AGY], "projects": [HUB], "reason": "r1"}, group_id="g-blk1"))
        groups.block_group(env.ctx({"services": [PLATFORM], "projects": [TEAM], "reason": "r2"}, group_id="g-blk2"))
        env.enforce()
        self.assertIn(HUB, env.denied().get(CAROL, {}))
        self.assertIn(TEAM, env.denied().get(CAROL, {}))
        self.assertIn(AGY, env.denied()[CAROL][HUB])
        self.assertIn(PLATFORM, env.denied()[CAROL][TEAM])
        row_c = env.rows()[CAROL]
        self.assertEqual(row_c["status"], "blocked")
        self.assertIn("group:g-blk1", row_c["block_source"])
        self.assertIn("group:g-blk2", row_c["block_source"])

    def test_strictest_user_rule_protected_and_shared_pools_preserved(self):
        env = self.make(mode="auto", policy={"group_resolution": "strictest", "request_cap": 0})
        groups.create_group(env.ctx({"id": "g-tight", "members": [ALICE, BOB, APP], "priority": 10}))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 2}, group_id="g-tight"))
        # User's own higher limit still wins over group's tighter limit.
        env.put_cap(ALICE, type="limit", request_cap=20)
        # User's own allow still lifts group limit.
        env.put_cap(BOB, type="allow")
        # Protected SA stays protected even in a blocking group.
        env.protect(APP)
        env.use(ALICE, requests=5)
        env.use(BOB, requests=5)
        env.use(APP, requests=5)
        env.enforce()
        self.assertEqual(env.rows()[ALICE]["rule_source"], "user")
        self.assertEqual(env.rows()[ALICE]["limit"]["request_cap"], 20)
        self.assertNotIn(ALICE, env.denied())
        self.assertNotIn(BOB, env.denied())
        self.assertNotIn(APP, env.denied())

    def test_strictest_most_severe_on_limit_and_sa_confirmation_rules(self):
        env = self.make(mode="auto", policy={"group_resolution": "strictest", "request_cap": 0})
        # Winning group has notify while looser group has block -> only winning groups supply on_limit -> NOT blocked.
        groups.create_group(env.ctx({"id": "g-tight-notify", "members": [ALICE], "priority": 10}))
        groups.create_group(env.ctx({"id": "g-loose-block", "members": [ALICE], "priority": 20}))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 2, "on_limit": "notify"}, group_id="g-tight-notify"))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 100, "on_limit": "block"}, group_id="g-loose-block"))
        env.use(ALICE, requests=5)
        env.enforce()
        self.assertNotIn(ALICE, env.denied())

        # Tie at winning value 2: g-tie-block wins severity over g-tight-notify -> BLOCKED!
        groups.create_group(env.ctx({"id": "g-tie-block", "members": [ALICE], "priority": 30}))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 2, "on_limit": "block"}, group_id="g-tie-block"))
        env.enforce()
        self.assertIn(ALICE, env.denied())

        # Service account: unconfirmed group cap (service_account_action defaults to notify) NEVER blocks SA!
        groups.create_group(env.ctx({"id": "g-sa-unconfirmed", "members": [APP], "priority": 10}))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 2, "on_limit": "block"},
                                     group_id="g-sa-unconfirmed"))
        env.use(APP, requests=5)
        env.enforce()
        self.assertNotIn(APP, env.denied())

    def test_strictest_non_dominated_strata_metered_surfaces_on_limit_and_services(self):
        """Regression tests for verifier-caps #61 finding #4 (4a metered_services, 4b on_limit, 4c denied services)."""
        # 4a) Distinct metered_services: lower cap on antigravity ($100) MUST NOT drop higher cap on gemini_platform ($200).
        env = self.make(mode="auto", policy={"group_resolution": "strictest", "cost_cap": 0})
        groups.create_group(env.ctx({"id": "g-gp", "members": [ALICE], "priority": 10}))
        groups.create_group(env.ctx({"id": "g-agy", "members": [ALICE], "priority": 20}))
        groups.put_group_cap(env.ctx({"type": "limit", "cost_cap": 2.0, "metered_services": [PLATFORM]}, group_id="g-gp"))
        groups.put_group_cap(env.ctx({"type": "limit", "cost_cap": 1.0, "metered_services": [AGY]}, group_id="g-agy"))
        # Spend ~$3.25 on gemini_platform (10 reqs * $0.325) and $0 on antigravity.
        env.use(ALICE, requests=10, service=PLATFORM, project=HUB)
        row = env.rows()[ALICE]
        self.assertEqual(row["limit"]["cost_cap"], 1.0)  # lowest cap shown as headline
        self.assertEqual(row["rule_source"], "group:g-gp+group:g-agy")  # all contributing groups listed
        self.assertTrue(row["over_cap"])
        env.enforce()
        self.assertIn(ALICE, env.denied())
        # quota-status & preview agree
        qs = user_quota.quota_status_handler(env.ctx(email=ALICE))
        self.assertEqual(qs["personal_cap"]["rule_source"], "group:g-gp+group:g-agy")
        self.assertEqual(qs["personal_cap"]["level"], "exhausted")

        # 4b) Distinct on_limit: lower notify cap ($1) MUST NOT drop higher block cap ($2).
        env2 = self.make(mode="auto", policy={"group_resolution": "strictest", "cost_cap": 0})
        groups.create_group(env2.ctx({"id": "g-block", "members": [BOB], "priority": 10}))
        groups.create_group(env2.ctx({"id": "g-notify", "members": [BOB], "priority": 20}))
        groups.put_group_cap(env2.ctx({"type": "limit", "cost_cap": 2.0, "on_limit": "block"}, group_id="g-block"))
        groups.put_group_cap(env2.ctx({"type": "limit", "cost_cap": 1.0, "on_limit": "notify"}, group_id="g-notify"))
        # Spend $1.30 (4 * 0.325): over notify ($1), under block ($2) -> over_cap=True, NOT denied!
        env2.use(BOB, requests=4, service=PLATFORM, project=HUB)
        row_mid = env2.rows()[BOB]
        self.assertEqual(row_mid["limit"]["cost_cap"], 1.0)
        self.assertEqual(row_mid["rule_source"], "group:g-block+group:g-notify")
        self.assertTrue(row_mid["over_cap"])
        env2.enforce()
        self.assertNotIn(BOB, env2.denied())
        # Spend another $1.95 (total $3.25 >= $2.00): g-block MUST block BOB!
        env2.use(BOB, requests=6, service=PLATFORM, project=HUB)
        env2.enforce()
        self.assertIn(BOB, env2.denied())

        # SA exposure still sees g-block even when g-notify has a lower numeric cap!
        env3 = self.make(mode="auto")
        groups.create_group(env3.ctx({"id": "g-notify", "members": [APP], "priority": 10}))
        groups.create_group(env3.ctx({"id": "g-block", "members": [APP], "priority": 20}))
        groups.put_group_cap(env3.ctx({"type": "limit", "cost_cap": 1.0, "on_limit": "notify"}, group_id="g-notify"))
        groups.put_group_cap(env3.ctx(dict({"type": "limit", "cost_cap": 2.0, "service_account_action": "block"},
                                           **CONFIRM), group_id="g-block"))
        with self.assertRaises(ApiError) as err:
            env3.put_policy(group_resolution="strictest")
        self.assertEqual((err.exception.status, err.exception.code), (409, "service_account_confirmation_required"))

        # 4c) Distinct blocked services: lower cap blocking AGY MUST NOT drop higher cap blocking PLATFORM.
        env4 = self.make(mode="auto", policy={"group_resolution": "strictest", "request_cap": 0})
        groups.create_group(env4.ctx({"id": "g-svca", "members": [CAROL], "priority": 10}))
        groups.create_group(env4.ctx({"id": "g-svcp", "members": [CAROL], "priority": 20}))
        groups.put_group_cap(env4.ctx({"type": "limit", "request_cap": 2, "services": [AGY], "on_limit": "block"},
                                      group_id="g-svca"))
        groups.put_group_cap(env4.ctx({"type": "limit", "request_cap": 5, "services": [PLATFORM], "on_limit": "block"},
                                      group_id="g-svcp"))
        env4.use(CAROL, requests=3, service=AGY, project=HUB)
        env4.enforce()
        self.assertEqual(env4.denied()[CAROL][HUB], {AGY})
        env4.use(CAROL, requests=3, service=AGY, project=HUB)  # total 6 >= 5
        env4.enforce()
        self.assertEqual(env4.denied()[CAROL][HUB], {AGY, PLATFORM})

        # Round-2 #66 Finding #1 regression: sub-1e-9 close floats (10.0000000004 vs 10.0000000006) MUST NOT
        # mutually dominate and empty `surviving` (IndexError); strictly smaller value wins cleanly across all paths!
        env5 = self.make(mode="auto", policy={"group_resolution": "strictest", "cost_cap": 0})
        groups.create_group(env5.ctx({"id": "g-close-1", "members": [ALICE], "priority": 10}))
        groups.create_group(env5.ctx({"id": "g-close-2", "members": [ALICE], "priority": 20}))
        groups.put_group_cap(env5.ctx({"type": "limit", "cost_cap": 10.0000000004}, group_id="g-close-1"))
        groups.put_group_cap(env5.ctx({"type": "limit", "cost_cap": 10.0000000006}, group_id="g-close-2"))
        env5.use(ALICE, requests=1, service=PLATFORM, project=HUB)
        row5 = env5.rows()[ALICE]
        self.assertEqual(row5["limit"]["cost_cap"], 10.0000000004)
        self.assertEqual(row5["rule_source"], "group:g-close-1")
        env5.enforce()
        prev5 = policy_preview.preview(env5.ctx(), {"group_resolution": "strictest"})
        self.assertTrue(prev5["determinate"])
        qs5 = user_quota.quota_status_handler(env5.ctx(email=ALICE))
        self.assertEqual(qs5["personal_cap"]["limit"]["cost_cap"], 10.0000000004)

    def test_switching_to_strictest_seen_by_preview_asks_first_and_safety_gates(self):
        # 1) Preview & safety gates (G7 surge guard) see newly suspended users.
        env = self.make(mode="auto", caps_cfg={"surge_guard_min": 2, "surge_guard_ratio": 0.5})
        groups.create_group(env.ctx({"id": "g-loose", "members": [ALICE, BOB], "priority": 10}))
        groups.create_group(env.ctx({"id": "g-tight", "members": [ALICE, BOB], "priority": 20}))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 100}, group_id="g-loose"))
        groups.put_group_cap(env.ctx({"type": "limit", "request_cap": 2}, group_id="g-tight"))
        env.use(ALICE, requests=5)
        env.use(BOB, requests=5)

        prev = policy_preview.preview(env.ctx(), {"group_resolution": "strictest"})
        self.assertTrue(prev["determinate"])
        # G7 trips (2/2 users newly suspended), holding them in prev["held"] with caused_by_change=True.
        gates_by_id = {g["id"]: g for g in prev["gates"]} if isinstance(prev["gates"], list) else prev["gates"]
        g7 = next(v for k, v in gates_by_id.items() if "G7" in k or "surge" in k.lower())
        self.assertIn(g7["status"], ("warn", "fail"))
        self.assertEqual(prev["counts"]["caused_by_change"], 2)
        self.assertTrue(all(r.get("held_reason") == "surge_guard" and r.get("caused_by_change") for r in prev["held"]))
        affected = [r["email"] for r in (prev["would_suspend"] + prev["held"]) if r.get("caused_by_change")]
        self.assertEqual(sorted(affected), sorted([ALICE, BOB]))

        # 2) asks_first exposure catches SA that gains blocking exposure under strictest!
        env2 = self.make(mode="auto")
        groups.create_group(env2.ctx({"id": "g-allow", "members": [APP], "priority": 10}))
        groups.create_group(env2.ctx({"id": "g-sa-blk", "members": [APP], "priority": 20}))
        groups.put_group_cap(env2.ctx({"type": "allow"}, group_id="g-allow"))
        # Confirm blocking SA on g-sa-blk (masked by g-allow in priority mode, exposed in strictest!).
        groups.put_group_cap(env2.ctx(dict({"type": "limit", "request_cap": 2, "service_account_action": "block"},
                                           **CONFIRM), group_id="g-sa-blk"))
        with self.assertRaises(ApiError) as err:
            env2.put_policy(group_resolution="strictest")
        self.assertEqual(err.exception.status, 409)
        self.assertEqual(err.exception.code, "service_account_confirmation_required")
        # Preview also surfaces confirmation.required.
        prev2 = policy_preview.preview(env2.ctx(), {"group_resolution": "strictest"})
        self.assertTrue(prev2["confirmation"]["required"])
        # Confirming succeeds!
        out = env2.put_policy(group_resolution="strictest", **CONFIRM)
        self.assertEqual(out["group_resolution"], "strictest")

    def test_fuzz_strictest_bound_monotonicity_and_priority_equivalence(self):
        rng = random.Random(20261223)
        services = ("antigravity", "gemini_platform")
        projects = (HUB, TEAM)

        def rand_dim(allow_zero=True):
            pick = rng.choice(["none", "zero", "pos", "pos"])
            if pick == "none":
                return None
            if pick == "zero" and allow_zero:
                return 0
            return rng.choice([5, 10, 25, 50, 100, 250])

        def rand_limit_rule():
            r = {"type": "limit"}
            for d in ("cost_cap", "token_cap", "request_cap"):
                v = rand_dim()
                if v is not None:
                    r[d] = float(v) if d == "cost_cap" else int(v)
            if rng.random() < 0.6:
                r["service_caps"] = {}
                for s in services:
                    if rng.random() < 0.7:
                        sub = {}
                        for d in ("cost_cap", "token_cap", "request_cap"):
                            v = rand_dim(allow_zero=True)
                            if v is not None:
                                sub[d] = float(v) if d == "cost_cap" else int(v)
                        if sub:
                            r["service_caps"][s] = sub
            if rng.random() < 0.6:
                r["project_caps"] = {}
                for p in projects:
                    if rng.random() < 0.7:
                        sub = {}
                        for d in ("cost_cap", "token_cap", "request_cap"):
                            v = rand_dim(allow_zero=True)
                            if v is not None:
                                sub[d] = float(v) if d == "cost_cap" else int(v)
                        if sub:
                            r["project_caps"][p] = sub
            r["on_limit"] = rng.choice([None, "notify", "review", "block"])
            return r

        for trial in range(250):
            pol = {
                "cost_cap": float(rng.choice([0, 100, 500])),
                "token_cap": int(rng.choice([0, 200, 1000])),
                "request_cap": int(rng.choice([0, 50, 200])),
                "cap_scope": rng.choice(["total", "per_project"]),
                "enforcement_mode": "auto",
                "default_block_services": list(services),
                "metered_surfaces": list(services),
            }
            n_groups = rng.randint(1, 5)
            grp_pairs = []
            for idx in range(n_groups):
                gid = "g%d" % idx
                if rng.random() < 0.15:
                    grp_pairs.append((gid, {"type": "allow"}))
                else:
                    grp_pairs.append((gid, rand_limit_rule()))

            defaults = {"cost_cap": pol["cost_cap"], "token_cap": pol["token_cap"], "request_cap": pol["request_cap"]}
            limit_groups = [("group:" + gid, r) for gid, r in grp_pairs if r.get("type") == "limit"]

            # 1) Strictest invariant: without user_rule, never exceeds min(positive group values) on any dimension.
            strict = limits.merge_strictest(
                None, limit_groups, defaults=defaults, default_action=None,
                default_scope=pol["cap_scope"], project_defaults={}, mode="auto",
                default_services=services, metered_surfaces=services,
            )
            for d in ("cost_cap", "token_cap", "request_cap"):
                positives = [float(r[d]) for _, r in limit_groups if r.get(d) is not None and float(r[d]) > 0]
                if positives:
                    self.assertAlmostEqual(float(strict[d]), min(positives), places=6,
                                           msg="trial=%d dim=%s" % (trial, d))
                else:
                    self.assertAlmostEqual(float(strict[d]), float(pol[d]), places=6,
                                           msg="trial=%d dim=%s fallback" % (trial, d))
            for s in services:
                for d in ("cost_cap", "token_cap", "request_cap"):
                    positives = [float((r.get("service_caps") or {}).get(s, {}).get(d))
                                 for _, r in limit_groups
                                 if (r.get("service_caps") or {}).get(s, {}).get(d) is not None
                                 and float((r.get("service_caps") or {}).get(s, {}).get(d)) > 0]
                    got = float((strict["service_caps"].get(s) or {}).get(d) or 0)
                    if positives:
                        self.assertAlmostEqual(got, min(positives), places=6,
                                               msg="trial=%d svc=%s dim=%s" % (trial, s, d))
                    else:
                        self.assertEqual(got, 0.0, msg="trial=%d svc=%s dim=%s" % (trial, s, d))
            for p in projects:
                for d in ("cost_cap", "token_cap", "request_cap"):
                    positives = [float((r.get("project_caps") or {}).get(p, {}).get(d))
                                 for _, r in limit_groups
                                 if (r.get("project_caps") or {}).get(p, {}).get(d) is not None
                                 and float((r.get("project_caps") or {}).get(p, {}).get(d)) > 0]
                    got = float((strict["project_caps"].get(p) or {}).get(d) or 0)
                    if positives:
                        self.assertAlmostEqual(got, min(positives), places=6,
                                               msg="trial=%d proj=%s dim=%s" % (trial, p, d))
                    else:
                        self.assertEqual(got, 0.0, msg="trial=%d proj=%s dim=%s" % (trial, p, d))

            # 2) Monotonicity: adding another group with a positive cap never raises any effective cap.
            extra_grp = ("group:g_extra", {"type": "limit", "cost_cap": 7.0, "token_cap": 7, "request_cap": 7})
            strict2 = limits.merge_strictest(
                None, limit_groups + [extra_grp], defaults=defaults, default_action=None,
                default_scope=pol["cap_scope"], project_defaults={}, mode="auto",
                default_services=services, metered_surfaces=services,
            )
            for d in ("cost_cap", "token_cap", "request_cap"):
                if float(strict[d]) > 0:
                    self.assertLessEqual(float(strict2[d]), float(strict[d]))
                self.assertLessEqual(float(strict2[d]), 7.0)

            # 3) Priority mode equivalence against pre-1.9.1 reference resolver (with & without user_rule).
            user_rule = rand_limit_rule() if rng.random() < 0.4 else None
            state_p = {
                "_user_rules": {ALICE: user_rule} if user_rule else {},
                "_group_rules_all": {gid: r for gid, r in grp_pairs},
                "_membership": {ALICE: [gid for gid, _ in grp_pairs]},
            }
            actual_p = caps.resolve_effective_limits(ALICE, state_p, dict(pol, group_resolution="priority"))
            ref_p = _reference_priority_resolve(pol, user_rule, grp_pairs)
            for key in ("cost_cap", "token_cap", "request_cap", "scope"):
                self.assertEqual(actual_p[key], ref_p[key], msg="trial=%d key=%s" % (trial, key))
            for s in services:
                for d in ("cost_cap", "token_cap", "request_cap"):
                    got_s = float((actual_p["service_caps"].get(s) or {}).get(d) or 0)
                    exp_s = float((ref_p["service_caps"].get(s) or {}).get(d) or 0)
                    self.assertAlmostEqual(got_s, exp_s, places=6, msg="trial=%d prio svc=%s dim=%s" % (trial, s, d))
            for p in projects:
                for d in ("cost_cap", "token_cap", "request_cap"):
                    got_p = float((actual_p["project_caps"].get(p) or {}).get(d) or 0)
                    exp_p = float((ref_p["project_caps"].get(p) or {}).get(d) or 0)
                    self.assertAlmostEqual(got_p, exp_p, places=6, msg="trial=%d prio proj=%s dim=%s" % (trial, p, d))


# ===========================================================================
# 2. Warning Levels via API
# ===========================================================================

class Feature2WarningLevelsApiTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        cfg = make_test_config(
            workspace={"projects": [TEAM]},
            caps={"enforcement_mode": "manual", "request_cap": 100, "user_warning_thresholds": [75, 90]},
            pricing={"model_overrides": [{"model": "gemini-test-pro", "input": 1.0, "output": 10.0}]},
        )
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        self.srv = LiveTestServer(self.app).__enter__()
        self.addCleanup(self.srv.__exit__, None, None, None)

    def req(self, method, path, body=None):
        return self.srv.request(method, path, token=ADMIN, body=body)[:2]

    def test_policy_get_put_user_warning_thresholds_validation_and_reset(self):
        st, pol = self.req("GET", "/v1/caps/policy")
        self.assertEqual(st, 200)
        self.assertEqual(pol["user_warning_thresholds"], [75, 90])

        # Sorted & deduped.
        st, pol = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": [90, 70, 70]})
        self.assertEqual(st, 200, pol)
        self.assertEqual(pol["user_warning_thresholds"], [70, 90])

        # Single threshold accepted.
        st, pol = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": [70]})
        self.assertEqual(st, 200, pol)
        self.assertEqual(pol["user_warning_thresholds"], [70])

        # Five thresholds accepted.
        st, pol = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": [95, 20, 60, 40, 80]})
        self.assertEqual(st, 200, pol)
        self.assertEqual(pol["user_warning_thresholds"], [20, 40, 60, 80, 95])

        # Reset with [] and with null -> returns config default [75, 90].
        st, pol = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": []})
        self.assertEqual((st, pol["user_warning_thresholds"]), (200, [75, 90]))
        st, pol = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": [60]})
        self.assertEqual(pol["user_warning_thresholds"], [60])
        st, pol = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": None})
        self.assertEqual((st, pol["user_warning_thresholds"]), (200, [75, 90]))

        # Invalid values -> 400.
        for bad in ([0], [101], [-10], [10, 20, 30, 40, 50, 60], [True], [70.5], "70", {"a": 1}):
            st, err = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": bad})
            self.assertEqual(st, 400, (bad, err))

    def test_level_helper_and_quota_status_with_single_and_multi_thresholds(self):
        # Single threshold [70]: 70% MUST be "warning", NOT "critical"!
        self.assertEqual(user_quota._level(69.9, False, [70]), "ok")
        self.assertEqual(user_quota._level(70.0, False, [70]), "warning")
        self.assertEqual(user_quota._level(99.9, False, [70]), "warning")
        self.assertEqual(user_quota._level(100.0, False, [70]), "exhausted")
        self.assertEqual(user_quota._level(10.0, True, [70]), "exhausted")

        # Two thresholds [60, 85]
        self.assertEqual(user_quota._level(59.9, False, [60, 85]), "ok")
        self.assertEqual(user_quota._level(60.0, False, [60, 85]), "warning")
        self.assertEqual(user_quota._level(84.9, False, [60, 85]), "warning")
        self.assertEqual(user_quota._level(85.0, False, [60, 85]), "critical")
        self.assertEqual(user_quota._level(100.0, False, [60, 85]), "exhausted")

        # Five thresholds [20, 40, 60, 80, 95]
        self.assertEqual(user_quota._level(19.0, False, [20, 40, 60, 80, 95]), "ok")
        self.assertEqual(user_quota._level(20.0, False, [20, 40, 60, 80, 95]), "warning")
        self.assertEqual(user_quota._level(94.9, False, [20, 40, 60, 80, 95]), "warning")
        self.assertEqual(user_quota._level(95.0, False, [20, 40, 60, 80, 95]), "critical")

        # End-to-end GET /v1/users/{email}/quota-status with 70 requests out of 100 (70%).
        now = dt.datetime.now(dt.timezone.utc)
        for i in range(70):
            self.gcp.log_entries.append(make_inference_entry(ALICE, project=HUB, prompt=100, cand=100, ts=now,
                                                             insert_id="qs-%d" % i))
        st, _ = self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": [70]})
        self.assertEqual(st, 200)
        st, qs = self.req("GET", "/v1/users/%s/quota-status" % _q(ALICE))
        self.assertEqual(st, 200, qs)
        self.assertEqual(qs["personal_cap"]["utilization_pct"], 70.0)
        self.assertEqual(qs["personal_cap"]["level"], "warning")
        self.assertEqual(qs["level"], "warning")
        self.assertEqual(qs["warning_thresholds"], [70])

        # Raising threshold to [75, 90] drops 70% back to "ok".
        self.req("PUT", "/v1/caps/policy", {"user_warning_thresholds": None})
        st, qs2 = self.req("GET", "/v1/users/%s/quota-status" % _q(ALICE))
        self.assertEqual((st, qs2["personal_cap"]["level"]), (200, "ok"))


# ===========================================================================
# 3. Cap Increase Requests (REQ-6.F2)
# ===========================================================================

class Feature3CapIncreaseRequestsTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        self.hooks: list[tuple[dict, bytes, dict]] = []

        def sender(url, raw, headers):
            self.hooks.append((json.loads(raw.decode("utf-8")), raw, dict(headers)))
            return 200

        cfg = make_test_config(
            workspace={"projects": [TEAM]},
            hub={"service_account_subjects": True, "runtime_service_account": RUNTIME},
            caps={"enforcement_mode": "auto", "cost_cap": 100.0, "period": "monthly", "window": "calendar",
                  "change_budget_min": 50, "surge_guard_min": 50},
            pricing={"model_overrides": [{"model": "gemini-test-pro", "input": 1.0, "output": 10.0}]},
            server={"cache_ttl_seconds": 0},
        )
        self.app, self.gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp(), webhook_sender=sender)
        self.app.store.mutate("webhooks", lambda d: d.update(webhooks=[{
            "id": "wh_000000000001", "name": "portal", "url": "https://portal.example.com/hook",
            "events": list(webhooks.SUPPORTED_EVENTS), "enabled": True, "secret": "whsec_capreq",
        }]) or d)
        self.srv = LiveTestServer(self.app).__enter__()
        self.addCleanup(self.srv.__exit__, None, None, None)

    def req(self, method, path, body=None, token=ADMIN, headers=None):
        return self.srv.request(method, path, token=token, body=body, headers=headers)[:2]

    def hook_events(self, name):
        return [h for h in self.hooks if h[0]["event"] == name]

    def _key(self, *scopes):
        return auth.create_api_key(self.app.store, name="k-" + "-".join(scopes), scopes=list(scopes))["key"]

    def test_full_lifecycle_scopes_filters_pagination_and_validation(self):
        k_users = self._key("users:write")
        k_caps_r = self._key("caps:read")
        k_caps_w = self._key("caps:write")
        k_usage = self._key("usage:read")

        # Forbidden scopes
        self.assertEqual(self.req("POST", "/v1/cap-requests",
                                  {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "need more"},
                                  token=k_caps_r)[0], 403)
        self.assertEqual(self.req("POST", "/v1/cap-requests",
                                  {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "need more"},
                                  token=k_usage)[0], 403)

        # Validation errors -> 400
        for bad in (
            {"email": "bad-email", "requested": {"cost_cap": 200}, "reason": "ok"},
            {"email": ALICE, "requested": {}, "reason": "ok"},
            {"email": ALICE, "requested": {"cost_cap": 0}, "reason": "ok"},
            {"email": ALICE, "requested": {"cost_cap": -5}, "reason": "ok"},
            {"email": ALICE, "requested": {"cost_cap": 200}, "reason": ""},
            {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "x" * 501},
            {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "ok", "duration": "weekly"},
        ):
            self.assertEqual(self.req("POST", "/v1/cap-requests", bad, token=k_users)[0], 400, bad)

        # Create with users:write -> 201
        st, cr1 = self.req("POST", "/v1/cap-requests",
                           {"email": ALICE, "requested": {"cost_cap": 250}, "reason": "Q4 eval batch"},
                           token=k_users)
        self.assertEqual(st, 201, cr1)
        self.assertEqual(cr1["status"], "open")
        self.assertEqual(cr1["duration"], "period_end")
        self.assertEqual(cr1["current"]["cost_cap"], 100.0)

        # Duplicate open request for same person -> 409 cap_request_open
        st, dup = self.req("POST", "/v1/cap-requests",
                           {"email": ALICE, "requested": {"cost_cap": 300}, "reason": "another"},
                           token=k_caps_w)
        self.assertEqual((st, dup["error"]["code"]), (409, "cap_request_open"))

        # Second person with caps:write -> 201
        st, cr2 = self.req("POST", "/v1/cap-requests",
                           {"email": BOB, "requested": {"request_cap": 500}, "reason": "load test",
                            "duration": "permanent"},
                           token=k_caps_w)
        self.assertEqual(st, 201, cr2)

        # List + summary + filter + pagination (caps:read)
        st, page = self.req("GET", "/v1/cap-requests?limit=1", token=k_caps_r)
        self.assertEqual(st, 200, page)
        self.assertEqual(page["open_count"], 2)
        self.assertEqual(page["summary"]["open"], 2)
        self.assertEqual(len(page["data"]), 1)
        self.assertTrue(page["has_more"])
        st, page2 = self.req("GET", "/v1/cap-requests?limit=1&cursor=%s" % page["next_cursor"], token=k_caps_r)
        self.assertEqual((st, len(page2["data"]), page2["has_more"]), (200, 1, False))

        st, got = self.req("GET", "/v1/cap-requests/%s" % cr1["id"], token=k_caps_r)
        self.assertEqual((st, got["id"]), (200, cr1["id"]))
        self.assertEqual(self.req("GET", "/v1/cap-requests/cr_0000000000000000", token=k_caps_r)[0], 404)

        # Approve/reject require caps:write (users:write -> 403)
        self.assertEqual(self.req("POST", "/v1/cap-requests/%s/approve" % cr1["id"], {}, token=k_users)[0], 403)
        self.assertEqual(self.req("POST", "/v1/cap-requests/%s/reject" % cr1["id"], {}, token=k_users)[0], 403)

        # Cancel works with users:write, and frees person to open a new request
        st, cancelled = self.req("POST", "/v1/cap-requests/%s/cancel" % cr1["id"], {"note": "no longer needed"},
                                 token=k_users)
        self.assertEqual((st, cancelled["status"]), (200, "cancelled"))
        self.assertEqual(self.req("POST", "/v1/cap-requests/%s/reject" % cr1["id"], {}, token=k_caps_w)[0], 409)

        # Reject cr2 with caps:write
        st, rejected = self.req("POST", "/v1/cap-requests/%s/reject" % cr2["id"], {"note": "too high"},
                                token=k_caps_w)
        self.assertEqual((st, rejected["status"], rejected["note"]), (200, "rejected", "too high"))

        # Filter by status and email
        st, f_res = self.req("GET", "/v1/cap-requests?status=rejected&email=%s" % _q(BOB), token=k_caps_r)
        self.assertEqual((st, len(f_res["data"]), f_res["open_count"]), (200, 1, 0))

        # ALICE can open a new request after cancellation
        st, cr3 = self.req("POST", "/v1/cap-requests",
                           {"email": ALICE, "requested": {"cost_cap": 180}, "reason": "retry"}, token=k_users)
        self.assertEqual(st, 201, cr3)

    def test_idempotency_key_atomic_create_and_decide(self):
        body = {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "batch job"}
        st1, r1 = self.req("POST", "/v1/cap-requests", body, headers={"Idempotency-Key": "idem-create-1"})
        self.assertEqual(st1, 201, r1)
        self.assertEqual(len(self.hook_events("cap_request.created")), 1)

        # Replay with identical payload -> 200, same id, no duplicate webhook!
        st2, r2 = self.req("POST", "/v1/cap-requests", body, headers={"Idempotency-Key": "idem-create-1"})
        self.assertEqual((st2, r2["id"], r2["idempotent_replay"]), (200, r1["id"], True))
        self.assertEqual(len(self.hook_events("cap_request.created")), 1)

        # Same Idempotency-Key with different payload -> 409 conflict
        st3, err = self.req("POST", "/v1/cap-requests",
                            {"email": ALICE, "requested": {"cost_cap": 300}, "reason": "batch job"},
                            headers={"Idempotency-Key": "idem-create-1"})
        self.assertEqual((st3, err["error"]["code"]), (409, "conflict"))

        # Decision idempotency on approve
        st4, a1 = self.req("POST", "/v1/cap-requests/%s/approve" % r1["id"],
                           {"approved": {"cost_cap": 180}, "note": "ok"},
                           headers={"Idempotency-Key": "idem-approve-1"})
        self.assertEqual((st4, a1["status"]), (200, "approved"))
        self.assertEqual(len(self.hook_events("cap_request.decided")), 1)

        st5, a2 = self.req("POST", "/v1/cap-requests/%s/approve" % r1["id"],
                           {"approved": {"cost_cap": 180}, "note": "ok"},
                           headers={"Idempotency-Key": "idem-approve-1"})
        self.assertEqual((st5, a2["idempotent_replay"], a2["status"]), (200, True, "approved"))
        self.assertEqual(len(self.hook_events("cap_request.decided")), 1)

        # Different approve payload with same Idempotency-Key -> 409
        st6, err2 = self.req("POST", "/v1/cap-requests/%s/approve" % r1["id"],
                             {"approved": {"cost_cap": 220}, "note": "ok"},
                             headers={"Idempotency-Key": "idem-approve-1"})
        self.assertEqual((st6, err2["error"]["code"]), (409, "conflict"))

    def test_approve_preserves_rule_releases_suspension_and_blocks_lowering(self):
        # Give ALICE a rich existing user rule AND suspend her by exceeding request_cap=2 in HUB.
        st, _ = self.req("PUT", "/v1/caps/users/%s" % _q(ALICE), {
            "type": "limit",
            "cost_cap": 100.0,
            "token_cap": 500_000,
            "request_cap": 2,
            "scope": "per_project",
            "project_caps": {TEAM: {"cost_cap": 50.0}},
            "service_caps": {"antigravity": {"request_cap": 20}},
            "on_limit": "block",
            "note": "original-rule",
        })
        self.assertEqual(st, 200)
        now = dt.datetime.now(dt.timezone.utc)
        for i in range(3):
            self.gcp.log_entries.append(make_inference_entry(ALICE, project=HUB, prompt=1000, cand=500, ts=now,
                                                             insert_id="susp-%d" % i))
        st, enf = self.req("POST", "/v1/caps/enforce", {"dryRun": False})
        self.assertEqual(st, 200, enf)
        st, u = self.req("GET", "/v1/caps/users/%s" % _q(ALICE))
        self.assertEqual(u["status"], "suspended", enf)

        st, cr = self.req("POST", "/v1/cap-requests", {
            "email": ALICE,
            "requested": {"cost_cap": 300.0, "request_cap": 50},
            "reason": "unblock sprint",
        })
        self.assertEqual(st, 201)

        # Lowering below current cap -> 400, request stays open!
        st, low = self.req("POST", "/v1/cap-requests/%s/approve" % cr["id"],
                           {"approved": {"cost_cap": 80.0}})
        self.assertEqual((st, low["error"]["code"]), (400, "bad_request"))
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr["id"])[1]["status"], "open")

        # Approve with adjusted amount (250 instead of 300, request_cap 25) -> preserves all other fields & unblocks!
        st, app_res = self.req("POST", "/v1/cap-requests/%s/approve" % cr["id"],
                               {"approved": {"cost_cap": 250.0, "request_cap": 25}, "note": "approved partial"})
        self.assertEqual(st, 200, app_res)
        self.assertEqual(app_res["status"], "approved")
        self.assertEqual(app_res["approved"], {"cost_cap": 250.0, "request_cap": 25})
        rule = app_res["rule"]
        self.assertEqual(rule["cost_cap"], 250.0)
        self.assertEqual(rule["request_cap"], 25)
        self.assertEqual(rule["token_cap"], 500_000)
        self.assertEqual(rule["scope"], "per_project")
        self.assertEqual(rule["project_caps"][TEAM]["cost_cap"], 50.0)
        self.assertEqual(rule["service_caps"]["antigravity"]["request_cap"], 20)
        self.assertEqual(rule["on_limit"], "block")
        # Suspension released!
        st, u2 = self.req("GET", "/v1/caps/users/%s" % _q(ALICE))
        self.assertEqual(u2["status"], "active")

        # User with explicit allow rule cannot be lowered by cap request approve -> 400.
        self.req("PUT", "/v1/caps/users/%s" % _q(BOB), {"type": "allow"})
        _, cr_b = self.req("POST", "/v1/cap-requests",
                           {"email": BOB, "requested": {"cost_cap": 500}, "reason": "test"})
        st_b, _ = self.req("POST", "/v1/cap-requests/%s/approve" % cr_b["id"], {})
        self.assertEqual(st_b, 400)
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_b["id"])[1]["status"], "open")

    def test_approve_respects_protected_sa_and_sa_confirmation(self):
        # 1) Protected SA -> 409 protected_principal, request stays open.
        st, cr_p = self.req("POST", "/v1/cap-requests",
                            {"email": RUNTIME, "requested": {"cost_cap": 500}, "reason": "runtime"})
        self.assertEqual(st, 201, cr_p)
        st, err = self.req("POST", "/v1/cap-requests/%s/approve" % cr_p["id"], {})
        self.assertEqual((st, err["error"]["code"]), (409, "protected_principal"))
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_p["id"])[1]["status"], "open")

        # 2) SA with existing blocking limit rule -> requires confirm_service_account_impact!
        st, _ = self.req("PUT", "/v1/caps/users/%s" % _q(APP),
                         dict({"type": "limit", "cost_cap": 100, "on_limit": "block"}, **CONFIRM))
        self.assertEqual(st, 200)
        st, cr_sa = self.req("POST", "/v1/cap-requests",
                             {"email": APP, "requested": {"cost_cap": 300}, "reason": "scale up"})
        self.assertEqual(st, 201)
        st, err2 = self.req("POST", "/v1/cap-requests/%s/approve" % cr_sa["id"], {})
        self.assertEqual((st, err2["error"]["code"]), (409, "service_account_confirmation_required"))
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_sa["id"])[1]["status"], "open")

        st, ok = self.req("POST", "/v1/cap-requests/%s/approve" % cr_sa["id"], dict(CONFIRM))
        self.assertEqual((st, ok["status"]), (200, "approved"))

    def test_concurrent_double_approve_and_failed_cap_write_rollback(self):
        # 1) Two approvers racing simultaneously: exactly one wins, put_user_cap runs ONCE.
        st, cr = self.req("POST", "/v1/cap-requests",
                          {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "race test"})
        self.assertEqual(st, 201)
        rid = cr["id"]

        put_calls = []
        orig_put = caps.put_user_cap

        def slow_put(sub_ctx, **kwargs):
            put_calls.append(sub_ctx.path_params.get("email"))
            return orig_put(sub_ctx, **kwargs)

        barrier = threading.Barrier(2)
        results = []
        lock = threading.Lock()

        def worker(idx):
            caller = auth.Caller("approver-%d" % idx, "A%d" % idx, "key", frozenset(auth.ALL_SCOPES), "k%d" % idx)
            c = svc_base.Ctx(self.app, self.app.config, caller, path_params={"request_id": rid}, body={})
            barrier.wait()
            try:
                out = cap_requests.approve_request(c)
                with lock:
                    results.append(("ok", out["status"]))
            except ApiError as err:
                with lock:
                    results.append(("err", err.status, err.code))

        with mock.patch.object(caps, "put_user_cap", side_effect=slow_put):
            t1 = threading.Thread(target=worker, args=(1,))
            t2 = threading.Thread(target=worker, args=(2,))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

        self.assertEqual(len(put_calls), 1, "put_user_cap must run exactly once")
        self.assertEqual(sorted(results), [("err", 409, "cap_request_already_decided"), ("ok", "approved")])

        # 2) Failed put_user_cap never leaves request approved; retry succeeds.
        st, cr2 = self.req("POST", "/v1/cap-requests",
                           {"email": BOB, "requested": {"cost_cap": 200}, "reason": "fail test"})
        self.assertEqual(st, 201)
        with mock.patch.object(caps, "put_user_cap", side_effect=RuntimeError("simulated store outage")):
            st_fail, _ = self.req("POST", "/v1/cap-requests/%s/approve" % cr2["id"], {})
        self.assertEqual(st_fail, 500)
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr2["id"])[1]["status"], "open")
        # Retry succeeds cleanly!
        st_ok, ok_res = self.req("POST", "/v1/cap-requests/%s/approve" % cr2["id"], {})
        self.assertEqual((st_ok, ok_res["status"]), (200, "approved"))

        # 3) Failure during finalize reverts the written user cap rule AND leaves request open!
        self.req("PUT", "/v1/caps/users/%s" % _q(CAROL), {"type": "limit", "cost_cap": 120.0})
        st, cr3 = self.req("POST", "/v1/cap-requests",
                           {"email": CAROL, "requested": {"cost_cap": 300}, "reason": "finalize fail"})
        self.assertEqual(st, 201)
        orig_mutate = self.app.store.mutate
        calls = {"n": 0}

        def fail_on_finalize(name, fn, *args, **kwargs):
            if name == cap_requests.CAP_REQUESTS_DOC:
                calls["n"] += 1
                if calls["n"] == 3:  # 1=claim, 2=save_journal, 3=finalize
                    raise RuntimeError("finalize boom")
            return orig_mutate(name, fn, *args, **kwargs)

        with mock.patch.object(self.app.store, "mutate", side_effect=fail_on_finalize):
            st_f, _ = self.req("POST", "/v1/cap-requests/%s/approve" % cr3["id"], {})
        self.assertEqual(st_f, 500)
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr3["id"])[1]["status"], "open")
        udoc, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc["rules"][CAROL]["cost_cap"], 120.0)

    def test_period_end_restores_previous_rule_chained_and_skips_admin_modified(self):
        # Case A: User with NO previous own rule -> temporary rule deleted after reset.
        st, cr_a = self.req("POST", "/v1/cap-requests",
                            {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "temp"})
        self.assertEqual(st, 201)
        st, app_a = self.req("POST", "/v1/cap-requests/%s/approve" % cr_a["id"], {})
        self.assertEqual((st, app_a["restore_status"]), (200, "pending"))
        restore_at = dt.datetime.fromisoformat(app_a["restore_at"].replace("Z", "+00:00"))

        # Case B: User WITH previous own rule -> chained TWO period_end requests (120 -> 200 -> 350) restore 120!
        self.req("PUT", "/v1/caps/users/%s" % _q(BOB),
                 {"type": "limit", "cost_cap": 120.0, "token_cap": 777_000, "note": "bob-orig"})
        _, cr_b1 = self.req("POST", "/v1/cap-requests",
                            {"email": BOB, "requested": {"cost_cap": 200}, "reason": "bump 1"})
        self.req("POST", "/v1/cap-requests/%s/approve" % cr_b1["id"], {})
        _, cr_b2 = self.req("POST", "/v1/cap-requests",
                            {"email": BOB, "requested": {"cost_cap": 350}, "reason": "bump 2"})
        self.req("POST", "/v1/cap-requests/%s/approve" % cr_b2["id"], {})

        # Case C: Admin modifies CAROL's rule after approve -> reset MUST NOT overwrite admin's rule!
        self.req("PUT", "/v1/caps/users/%s" % _q(CAROL), {"type": "limit", "cost_cap": 110.0})
        _, cr_c = self.req("POST", "/v1/cap-requests",
                           {"email": CAROL, "requested": {"cost_cap": 220}, "reason": "bump c"})
        self.req("POST", "/v1/cap-requests/%s/approve" % cr_c["id"], {})
        self.req("PUT", "/v1/caps/users/%s" % _q(CAROL),
                 {"type": "limit", "cost_cap": 400.0, "note": "admin-override"})

        # Run enforcement cycle AFTER restore_at.
        after = restore_at + dt.timedelta(seconds=5)
        caller = auth.Caller("admin", "Admin", "bootstrap", frozenset(auth.ALL_SCOPES), "boot")
        ctx = svc_base.Ctx(self.app, self.app.config, caller)
        with mock.patch.object(caps, "utcnow", return_value=after):
            caps.prepare_cycle(ctx, now=after)

        udoc, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        rules = udoc.get("rules") or {}
        # Case A: temporary rule removed -> falls back to global policy.
        self.assertNotIn(ALICE, rules)
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_a["id"])[1]["restore_status"], "restored")
        # Case B: true original own rule restored (cost_cap=120, token_cap=777000, note="bob-orig")!
        self.assertIn(BOB, rules)
        self.assertEqual(rules[BOB]["cost_cap"], 120.0)
        self.assertEqual(rules[BOB]["token_cap"], 777_000)
        self.assertEqual(rules[BOB]["note"], "bob-orig")
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_b2["id"])[1]["restore_status"], "restored")
        # Case C: admin's 400.0 rule untouched!
        self.assertEqual(rules[CAROL]["cost_cap"], 400.0)
        self.assertEqual(rules[CAROL]["note"], "admin-override")
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_c["id"])[1]["restore_status"],
                         "skipped_admin_modified")

    def test_webhooks_hmac_size_bound_and_rollback_check(self):
        # 1) HMAC-SHA256 signature verification on cap_request.created & cap_request.decided.
        st, cr = self.req("POST", "/v1/cap-requests",
                          {"email": ALICE, "requested": {"cost_cap": 200}, "reason": "sig test"})
        self.assertEqual(st, 201)
        st, _ = self.req("POST", "/v1/cap-requests/%s/approve" % cr["id"], {"note": "approved"})
        self.assertEqual(st, 200)
        for ev_name in ("cap_request.created", "cap_request.decided"):
            ev_list = self.hook_events(ev_name)
            self.assertEqual(len(ev_list), 1, ev_name)
            env_json, raw, hdrs = ev_list[0]
            ts = hdrs["X-Webhook-Timestamp"]
            expected = "sha256=" + hmac.new(b"whsec_capreq", ts.encode("ascii") + b"." + raw,
                                            hashlib.sha256).hexdigest()
            self.assertEqual(hdrs["X-Signature-256"], expected)
            self.assertEqual(hdrs["X-Webhook-Event"], ev_name)
            self.assertEqual(env_json["data"]["id"], cr["id"])

        # 2) Document size bounding keeps ALL open and pending-restore records while trimming oldest closed ones.
        items = []
        for i in range(8):
            items.append({"id": "cr_closed_%d" % i, "email": "c%d@company.com" % i, "status": "rejected",
                          "created_at": "2026-11-0%dT00:00:00Z" % (i + 1), "decided_at": "2026-11-0%dT01:00:00Z" % (i + 1)})
        for i in range(3):
            items.append({"id": "cr_open_%d" % i, "email": "o%d@company.com" % i, "status": "open",
                          "created_at": "2026-10-0%dT00:00:00Z" % (i + 1)})
        for i in range(2):
            items.append({"id": "cr_pend_%d" % i, "email": "p%d@company.com" % i, "status": "approved",
                          "duration": "period_end", "restore_status": "pending",
                          "created_at": "2026-10-1%dT00:00:00Z" % (i + 1)})
        trimmed = cap_requests._trim_requests(items, 6)
        kept_ids = {r["id"] for r in trimmed}
        self.assertEqual(len(trimmed), 6)
        # All 3 open + all 2 pending-restore MUST survive, plus only the newest 1 closed record!
        for i in range(3):
            self.assertIn("cr_open_%d" % i, kept_ids)
        for i in range(2):
            self.assertIn("cr_pend_%d" % i, kept_ids)
        self.assertIn("cr_closed_7", kept_ids)

        # 3) Rollback check flags pending_cap_request_restores and group_resolution_strictest, clears when resolved.
        env = Env(mode="manual")
        self.addCleanup(env.close)
        env.put_cap(BOB, type="limit", cost_cap=100.0)
        cr_rb = cap_requests.create_request(env.ctx({
            "email": BOB, "requested": {"cost_cap": 200}, "reason": "rb check", "duration": "period_end",
        }))
        app_rb = cap_requests.approve_request(env.ctx({}, request_id=cr_rb["id"]))
        env.put_policy(group_resolution="strictest")
        rb = rollback.rollback_check(env.ctx())
        self.assertFalse(rb["safe"])
        by_id = {i["id"]: i for i in rb["items"]}
        self.assertEqual(by_id["pending_cap_request_restores"]["status"], "unsafe")
        self.assertEqual(by_id["pending_cap_request_restores"]["affected"], [BOB])
        self.assertEqual(by_id["group_resolution_strictest"]["status"], "unsafe")

        # Resolve both -> safe again!
        after = dt.datetime.fromisoformat(app_rb["restore_at"].replace("Z", "+00:00")) + dt.timedelta(seconds=5)
        cap_requests.restore_expired(env.ctx(), now=after)
        env.put_policy(group_resolution="priority")
        rb2 = rollback.rollback_check(env.ctx())
        self.assertTrue(rb2["safe"], rb2["items"])

    def test_kill_point_after_every_store_write_in_approve(self):
        """Hard-kill (BaseException bypassing except Exception) after each store write in approve_request."""
        class _HardKill(BaseException):
            pass

        def make_ctx(body=None, headers=None, **path):
            caller = auth.Caller("approver-1", "Approver", "key", frozenset(auth.ALL_SCOPES), "k1")
            return svc_base.Ctx(self.app, self.app.config, caller, path_params=path, body=body, headers=headers or {})

        def run_with_kill_after(write_index: int, fn):
            """Lets `write_index` (1-based) store.mutate calls commit, then kills the process immediately after."""
            orig_mutate = self.app.store.mutate
            count = {"n": 0}

            def wrapper(name, mut_fn, *args, **kwargs):
                res = orig_mutate(name, mut_fn, *args, **kwargs)
                count["n"] += 1
                if count["n"] == write_index:
                    raise _HardKill("killed right after store write #%d (%s)" % (write_index, name))
                return res

            with mock.patch.object(self.app.store, "mutate", side_effect=wrapper):
                with self.assertRaises(_HardKill):
                    fn()

        base_now = dt.datetime(2026, 11, 15, 10, 0, 0, tzinfo=dt.timezone.utc)
        after_ttl = base_now + dt.timedelta(seconds=cap_requests.CLAIM_TTL_SECONDS + 10)
        after_reset = dt.datetime(2026, 12, 1, 0, 1, 0, tzinfo=dt.timezone.utc)

        # Case 1: Kill after write #1 (claim) and write #2 (save_journal, BEFORE put_user_cap) — with & without prev rule.
        for kill_at in (1, 2):
            for has_prev in (True, False):
                with self.subTest(kill_at=kill_at, has_prev=has_prev):
                    self.hooks.clear()
                    em = "kp%d_%s@company.com" % (kill_at, "prev" if has_prev else "none")
                    if has_prev:
                        self.req("PUT", "/v1/caps/users/%s" % _q(em),
                                 {"type": "limit", "cost_cap": 120.0, "token_cap": 555_000, "note": "orig"})
                    st, cr = self.req("POST", "/v1/cap-requests",
                                      {"email": em, "requested": {"cost_cap": 250.0}, "reason": "kp"})
                    self.assertEqual(st, 201)
                    rid = cr["id"]
                    with mock.patch.object(cap_requests, "utcnow", return_value=base_now):
                        run_with_kill_after(
                            kill_at,
                            lambda: cap_requests.approve_request(
                                make_ctx({}, headers={"idempotency-key": "idem-kp-%d-%s" % (kill_at, has_prev)},
                                         request_id=rid)),
                        )
                    # Before put_user_cap: no decided webhook, rule untouched.
                    self.assertEqual(len(self.hook_events("cap_request.decided")), 0)
                    # Recover after CLAIM_TTL -> drops stale claim/journal, leaves open.
                    rec_out = cap_requests.recover_stale_journals(make_ctx(), request_id=rid, now=after_ttl)
                    self.assertEqual(rec_out, {"rolled_forward": 0, "dropped": 1})
                    self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % rid)[1]["status"], "open")
                    # Retry approve succeeds cleanly -> 1 decision, 1 webhook, right cap before & after reset.
                    with mock.patch.object(cap_requests, "utcnow", return_value=after_ttl):
                        app_res = cap_requests.approve_request(
                            make_ctx({}, headers={"idempotency-key": "idem-kp-%d-%s" % (kill_at, has_prev)},
                                     request_id=rid))
                    self.assertEqual(app_res["status"], "approved")
                    self.assertEqual(len(self.hook_events("cap_request.decided")), 1)
                    udoc, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
                    self.assertEqual(udoc["rules"][em]["cost_cap"], 250.0)
                    # After reset -> restores exact original rule (or removes temp rule).
                    caps.prepare_cycle(make_ctx(), now=after_reset)
                    udoc2, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
                    if has_prev:
                        self.assertEqual(udoc2["rules"][em]["cost_cap"], 120.0)
                        self.assertEqual(udoc2["rules"][em]["token_cap"], 555_000)
                        self.assertEqual(udoc2["rules"][em]["note"], "orig")
                    else:
                        self.assertNotIn(em, udoc2.get("rules") or {})
                    self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % rid)[1]["restore_status"], "restored")

        # Case 2: Kill after write #3 (put_user_cap committed, BEFORE finalize) across ALL recovery entry points!
        for entry in ("approve_idem", "approve_no_idem", "reject", "cancel", "cycle_before_reset", "cycle_after_reset"):
            for has_prev in (True, False):
                with self.subTest(entry=entry, has_prev=has_prev):
                    self.hooks.clear()
                    em = "kp3_%s_%s@company.com" % (entry, "p" if has_prev else "n")
                    if has_prev:
                        self.req("PUT", "/v1/caps/users/%s" % _q(em),
                                 {"type": "limit", "cost_cap": 125.0, "token_cap": 444_000, "note": "keep-me"})
                    st, cr = self.req("POST", "/v1/cap-requests",
                                      {"email": em, "requested": {"cost_cap": 275.0}, "reason": "kp3"})
                    self.assertEqual(st, 201)
                    rid = cr["id"]
                    idem = "idem-kp3-%s-%s" % (entry, has_prev)
                    with mock.patch.object(cap_requests, "utcnow", return_value=base_now):
                        # Write #1=claim, #2=save_journal, #3=user_caps (put_user_cap) -> HARD KILL before #4 finalize!
                        run_with_kill_after(
                            3,
                            lambda: cap_requests.approve_request(
                                make_ctx({}, headers={"idempotency-key": idem}, request_id=rid)),
                        )
                    self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % rid)[1]["status"], "open")
                    self.assertEqual(len(self.hook_events("cap_request.decided")), 0)

                    # Trigger recovery via each distinct entry point after CLAIM_TTL!
                    if entry == "approve_idem":
                        with mock.patch.object(cap_requests, "utcnow", return_value=after_ttl):
                            rep = cap_requests.approve_request(
                                make_ctx({}, headers={"idempotency-key": idem}, request_id=rid))
                        self.assertTrue(rep["idempotent_replay"])
                        self.assertEqual(rep["status"], "approved")
                    elif entry == "approve_no_idem":
                        with mock.patch.object(cap_requests, "utcnow", return_value=after_ttl):
                            with self.assertRaises(ApiError) as err:
                                cap_requests.approve_request(make_ctx({}, request_id=rid))
                        self.assertEqual((err.exception.status, err.exception.code), (409, "cap_request_already_decided"))
                    elif entry == "reject":
                        with mock.patch.object(cap_requests, "utcnow", return_value=after_ttl):
                            with self.assertRaises(ApiError) as err:
                                cap_requests.reject_request(make_ctx({"note": "too late"}, request_id=rid))
                        self.assertEqual((err.exception.status, err.exception.code), (409, "cap_request_already_decided"))
                    elif entry == "cancel":
                        with mock.patch.object(cap_requests, "utcnow", return_value=after_ttl):
                            with self.assertRaises(ApiError) as err:
                                cap_requests.cancel_request(make_ctx({}, request_id=rid))
                        self.assertEqual((err.exception.status, err.exception.code), (409, "cap_request_already_decided"))
                    elif entry == "cycle_before_reset":
                        caps.prepare_cycle(make_ctx(), now=after_ttl)
                    elif entry == "cycle_after_reset":
                        caps.prepare_cycle(make_ctx(), now=after_reset)

                    # Exactly ONE approved decision & webhook!
                    decided = self.hook_events("cap_request.decided")
                    self.assertEqual(len(decided), 1)
                    self.assertEqual(decided[0][0]["data"]["status"], "approved")
                    req_now = self.req("GET", "/v1/cap-requests/%s" % rid)[1]
                    self.assertEqual(req_now["status"], "approved")

                    if entry != "cycle_after_reset":
                        # Before reset: raised cap is active!
                        udoc_mid, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
                        self.assertEqual(udoc_mid["rules"][em]["cost_cap"], 275.0)
                        # Run reset cycle -> restores exact original rule (NEVER lost!).
                        caps.prepare_cycle(make_ctx(), now=after_reset)

                    udoc_end, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
                    if has_prev:
                        self.assertEqual(udoc_end["rules"][em]["cost_cap"], 125.0)
                        self.assertEqual(udoc_end["rules"][em]["token_cap"], 444_000)
                        self.assertEqual(udoc_end["rules"][em]["note"], "keep-me")
                    else:
                        self.assertNotIn(em, udoc_end.get("rules") or {})
                    self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % rid)[1]["restore_status"], "restored")
                    # Re-running recovery/cycle never emits a duplicate webhook!
                    caps.prepare_cycle(make_ctx(), now=after_reset + dt.timedelta(minutes=5))
                    self.assertEqual(len(self.hook_events("cap_request.decided")), 1)

        # Case 3: Kill after write #3, then admin edits user's rule BEFORE recovery -> drops claim/journal, preserves admin rule!
        self.hooks.clear()
        em_adm = "kp3_admin_edit@company.com"
        self.req("PUT", "/v1/caps/users/%s" % _q(em_adm), {"type": "limit", "cost_cap": 110.0})
        _, cr_adm = self.req("POST", "/v1/cap-requests",
                             {"email": em_adm, "requested": {"cost_cap": 210.0}, "reason": "adm race"})
        with mock.patch.object(cap_requests, "utcnow", return_value=base_now):
            run_with_kill_after(3, lambda: cap_requests.approve_request(make_ctx({}, request_id=cr_adm["id"])))
        self.req("PUT", "/v1/caps/users/%s" % _q(em_adm), {"type": "limit", "cost_cap": 500.0, "note": "admin-set"})
        rec_adm = cap_requests.recover_stale_journals(make_ctx(), request_id=cr_adm["id"], now=after_ttl)
        self.assertEqual(rec_adm, {"rolled_forward": 0, "dropped": 1})
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_adm["id"])[1]["status"], "open")
        self.assertEqual(len(self.hook_events("cap_request.decided")), 0)
        udoc_adm, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc_adm["rules"][em_adm]["cost_cap"], 500.0)

        # Case 4: Kill after write #4 (put_user_cap audit write, still before finalize) AND write #5 (finalize committed)!
        for kill_idx, expect_immediate_status in ((4, "open"), (5, "approved")):
            with self.subTest(case4_kill_idx=kill_idx):
                em4 = "kp%d_final@company.com" % kill_idx
                self.req("PUT", "/v1/caps/users/%s" % _q(em4), {"type": "limit", "cost_cap": 130.0, "note": "orig4"})
                _, cr4 = self.req("POST", "/v1/cap-requests",
                                  {"email": em4, "requested": {"cost_cap": 260.0}, "reason": "kp4"})
                with mock.patch.object(cap_requests, "utcnow", return_value=base_now):
                    run_with_kill_after(kill_idx, lambda: cap_requests.approve_request(
                        make_ctx({}, headers={"idempotency-key": "idem-kp-%d" % kill_idx}, request_id=cr4["id"])))
                self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr4["id"])[1]["status"],
                                 expect_immediate_status)
                caps.prepare_cycle(make_ctx(), now=after_reset)
                self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr4["id"])[1]["status"], "approved")
                udoc4, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
                self.assertEqual(udoc4["rules"][em4]["cost_cap"], 130.0)
                self.assertEqual(udoc4["rules"][em4]["note"], "orig4")
                self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr4["id"])[1]["restore_status"], "restored")

    def test_kill_point_after_every_store_write_in_restore_expired(self):
        """Hard-kill after each store write in restore_expired: dying after user_caps restore still reports `restored`."""
        class _HardKill(BaseException):
            pass

        caller = auth.Caller("admin", "Admin", "bootstrap", frozenset(auth.ALL_SCOPES), "boot")
        ctx = svc_base.Ctx(self.app, self.app.config, caller)

        # Writes in restore_expired: 1=mark_started(cap_requests), 2=apply_all_restores(user_caps),
        # 3=mark_done(cap_requests), 4=audit_local(cap_request.restored).
        for kill_at in (1, 2, 3, 4):
            for has_prev in (True, False):
                with self.subTest(kill_at=kill_at, has_prev=has_prev):
                    em = "rkp%d_%s@company.com" % (kill_at, "prev" if has_prev else "none")
                    if has_prev:
                        self.req("PUT", "/v1/caps/users/%s" % _q(em),
                                 {"type": "limit", "cost_cap": 140.0, "token_cap": 333_000, "note": "r-orig"})
                    _, cr = self.req("POST", "/v1/cap-requests",
                                     {"email": em, "requested": {"cost_cap": 280.0}, "reason": "rkp"})
                    _, app_r = self.req("POST", "/v1/cap-requests/%s/approve" % cr["id"], {})
                    after = dt.datetime.fromisoformat(app_r["restore_at"].replace("Z", "+00:00")) + dt.timedelta(seconds=5)

                    orig_mutate = self.app.store.mutate
                    count = {"n": 0}

                    def wrapper(name, mut_fn, *args, **kwargs):
                        res = orig_mutate(name, mut_fn, *args, **kwargs)
                        count["n"] += 1
                        if count["n"] == kill_at:
                            raise _HardKill("killed after restore write #%d (%s)" % (kill_at, name))
                        return res

                    with mock.patch.object(self.app.store, "mutate", side_effect=wrapper):
                        with self.assertRaises(_HardKill):
                            cap_requests.restore_expired(ctx, now=after)

                    # Next cycle recovers cleanly and MUST report `restored` (NOT `skipped_admin_modified`!).
                    res2 = cap_requests.restore_expired(ctx, now=after + dt.timedelta(seconds=30))
                    if kill_at in (1, 2):
                        self.assertEqual(res2, {"restored": 1, "skipped": 0})
                    else:
                        self.assertEqual(res2, {"restored": 0, "skipped": 0})
                    self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr["id"])[1]["restore_status"], "restored")
                    udoc, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
                    if has_prev:
                        self.assertEqual(udoc["rules"][em]["cost_cap"], 140.0)
                        self.assertEqual(udoc["rules"][em]["token_cap"], 333_000)
                        self.assertEqual(udoc["rules"][em]["note"], "r-orig")
                    else:
                        self.assertNotIn(em, udoc.get("rules") or {})

        # Contrast: admin manually deletes temp rule BEFORE restore_expired runs (no previous rule) -> skipped_admin_modified!
        em_del = "rkp_admin_del@company.com"
        _, cr_d = self.req("POST", "/v1/cap-requests",
                           {"email": em_del, "requested": {"cost_cap": 280.0}, "reason": "admin del"})
        _, app_d = self.req("POST", "/v1/cap-requests/%s/approve" % cr_d["id"], {})
        self.req("DELETE", "/v1/caps/users/%s" % _q(em_del))
        after_d = dt.datetime.fromisoformat(app_d["restore_at"].replace("Z", "+00:00")) + dt.timedelta(seconds=5)
        res_d = cap_requests.restore_expired(ctx, now=after_d)
        self.assertEqual(res_d, {"restored": 0, "skipped": 1})
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr_d["id"])[1]["restore_status"],
                         "skipped_admin_modified")

    def test_verifier_caps_round1_cap_requests_regressions(self):
        """Regression tests for verifier-caps #61 findings #1, #2, #3 + cap_requests P3 notes."""
        from usage_caps_api.services import audit as audit_svc

        # Finding #1: Approving a cap request when user has an active `type="block"` rule MUST fail (409
        # user_block_rule_active) and MUST NOT overwrite or lift the block!
        em1 = "blocked_user@company.com"
        st, _ = self.req("PUT", "/v1/caps/users/%s" % _q(em1), {"type": "block", "reason": "security hold"})
        self.assertEqual(st, 200)
        st, cr1 = self.req("POST", "/v1/cap-requests",
                           {"email": em1, "requested": {"cost_cap": 200.0}, "reason": "need access"})
        self.assertEqual(st, 201)
        st, err1 = self.req("POST", "/v1/cap-requests/%s/approve" % cr1["id"], {})
        self.assertEqual((st, err1["error"]["code"]), (409, "user_block_rule_active"))
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr1["id"])[1]["status"], "open")
        udoc1, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(limits.decode_rule(udoc1["rules"][em1])["type"], "block")

        # Finding #2 + P3 Note 3: Chaining a second `period_end` cap request AFTER `restore_at` has passed (before
        # `prepare_cycle` runs) MUST NOT lose original rule, AND snapshots between `restore_at` and `prepare_cycle`
        # MUST already show the saved previous rule!
        em2 = "chain_after_reset@company.com"
        # Ensure enforcer_status is ready so `on_limit="notify"` rule can be saved.
        self.req("POST", "/v1/caps/enforce", {"dryRun": False})
        st, _ = self.req("PUT", "/v1/caps/users/%s" % _q(em2),
                         {"type": "limit", "cost_cap": 80.0, "on_limit": "notify", "note": "perm-80"})
        self.assertEqual(st, 200)
        dec10 = dt.datetime(2026, 12, 10, 12, 0, 0, tzinfo=dt.timezone.utc)
        jan1_0005 = dt.datetime(2027, 1, 1, 0, 5, 0, tzinfo=dt.timezone.utc)
        feb1_0005 = dt.datetime(2027, 2, 1, 0, 5, 0, tzinfo=dt.timezone.utc)

        with mock.patch.object(cap_requests, "utcnow", return_value=dec10), \
                mock.patch.object(caps, "utcnow", return_value=dec10):
            st, r1 = self.req("POST", "/v1/cap-requests",
                              {"email": em2, "requested": {"cost_cap": 150.0}, "reason": "dec bump"})
            self.assertEqual(st, 201)
            st, a1 = self.req("POST", "/v1/cap-requests/%s/approve" % r1["id"], {})
            self.assertEqual((st, a1["restore_at"]), (200, "2027-01-01T00:00:00Z"))

        # P3 Note 3: At Jan 1 00:05 BEFORE prepare_cycle or any write runs, read-only snapshot & quota-status
        # already reflect the saved $80 previous rule (not global policy $100)!
        with mock.patch.object(caps, "utcnow", return_value=jan1_0005), \
                mock.patch.object(user_quota, "utcnow", return_value=jan1_0005):
            st, snap = self.req("GET", "/v1/caps/users/%s" % _q(em2))
            self.assertEqual((st, snap["limit"]["cost_cap"], snap["rule_source"]), (200, 80.0, "user"))
            st, qs = self.req("GET", "/v1/users/%s/quota-status" % _q(em2))
            self.assertEqual((st, qs["personal_cap"]["limit"]["cost_cap"]), (200, 80.0))

        # Finding #2: Create + approve r2 at Jan 1 00:05 BEFORE prepare_cycle runs!
        with mock.patch.object(cap_requests, "utcnow", return_value=jan1_0005), \
                mock.patch.object(caps, "utcnow", return_value=jan1_0005):
            st, r2 = self.req("POST", "/v1/cap-requests",
                              {"email": em2, "requested": {"cost_cap": 200.0}, "reason": "jan bump"})
            self.assertEqual((st, r2["current"]["cost_cap"]), (201, 80.0))
            st, a2 = self.req("POST", "/v1/cap-requests/%s/approve" % r2["id"], {})
            self.assertEqual((st, a2["restore_at"]), (200, "2027-02-01T00:00:00Z"))

        caller = auth.Caller("admin", "Admin", "bootstrap", frozenset(auth.ALL_SCOPES), "boot")
        ctx = svc_base.Ctx(self.app, self.app.config, caller)
        caps.prepare_cycle(ctx, now=jan1_0005)
        udoc_jan, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(limits.decode_rule(udoc_jan["rules"][em2])["cost_cap"], 200.0)
        caps.prepare_cycle(ctx, now=feb1_0005)
        udoc_feb, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        restored2 = limits.decode_rule(udoc_feb["rules"].get(em2))
        self.assertIsNotNone(restored2, "Original $80 notify rule MUST NOT be lost!")
        self.assertEqual(restored2["cost_cap"], 80.0)
        self.assertEqual(restored2["on_limit"], "notify")
        self.assertEqual(restored2["note"], "perm-80")

        # Finding #3: Exception inside REAL `put_user_cap` AFTER `USER_CAPS_DOC` was mutated (skipping sa_exposure
        # simulation!) MUST detect that `$200` landed, revert `USER_CAPS_DOC` back to `$80`, and release claim!
        em3 = "audit_boom@company.com"
        self.req("PUT", "/v1/caps/users/%s" % _q(em3), {"type": "limit", "cost_cap": 80.0, "note": "orig-80"})
        _, cr3 = self.req("POST", "/v1/cap-requests",
                          {"email": em3, "requested": {"cost_cap": 200.0}, "reason": "boom test"})
        orig_audit = audit_svc.write_audit
        saw_post_write = {"value": None}

        def fail_cap_audit(c, action, *args, **kwargs):
            if action == "caps.user.updated" and not getattr(c, "simulation", False):
                # Prove USER_CAPS_DOC really already holds the $200 write right before throwing!
                d_now, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
                saw_post_write["value"] = (d_now.get("rules") or {}).get(em3, {}).get("cost_cap")
                raise RuntimeError("audit write failed after user_caps mutation")
            return orig_audit(c, action, *args, **kwargs)

        with mock.patch.object(audit_svc, "write_audit", side_effect=fail_cap_audit):
            st3, _ = self.req("POST", "/v1/cap-requests/%s/approve" % cr3["id"], {})
        self.assertEqual(st3, 500)
        self.assertEqual(saw_post_write["value"], 200.0, "Failure must trigger AFTER real USER_CAPS_DOC write!")
        self.assertEqual(self.req("GET", "/v1/cap-requests/%s" % cr3["id"])[1]["status"], "open")
        udoc3, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc3["rules"][em3]["cost_cap"], 80.0)
        self.assertEqual(udoc3["rules"][em3]["note"], "orig-80")
        # Clean retry succeeds!
        st3_ok, res3 = self.req("POST", "/v1/cap-requests/%s/approve" % cr3["id"], {})
        self.assertEqual((st3_ok, res3["status"]), (200, "approved"))

        # Finding #3b: If revert ALSO fails when post-write error happens, `_claim` + `_journal` MUST be kept
        # (never wiped!) so crash recovery preserves `$80` and rolls forward cleanly!
        em3b = "audit_and_revert_boom@company.com"
        self.req("PUT", "/v1/caps/users/%s" % _q(em3b), {"type": "limit", "cost_cap": 80.0, "note": "orig-80b"})
        _, cr3b = self.req("POST", "/v1/cap-requests",
                           {"email": em3b, "requested": {"cost_cap": 200.0}, "reason": "double boom"})
        with mock.patch.object(audit_svc, "write_audit", side_effect=fail_cap_audit), \
                mock.patch.object(cap_requests, "_revert_user_rule", return_value=False):
            st3b, _ = self.req("POST", "/v1/cap-requests/%s/approve" % cr3b["id"], {})
        self.assertEqual(st3b, 500)
        cdoc3b, _ = self.app.store.load(cap_requests.CAP_REQUESTS_DOC, fresh=True)
        raw_cr3b = next(r for r in cdoc3b["requests"] if r["id"] == cr3b["id"])
        self.assertIn("_claim", raw_cr3b)
        self.assertIn("_journal", raw_cr3b)
        # Crash recovery after CLAIM_TTL rolls forward with `$80` preserved and restores `$80` at reset!
        now_later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=cap_requests.CLAIM_TTL_SECONDS + 30)
        rec3b = cap_requests.recover_stale_journals(ctx, request_id=cr3b["id"], now=now_later)
        self.assertEqual(rec3b, {"rolled_forward": 1, "dropped": 0})
        got3b = self.req("GET", "/v1/cap-requests/%s" % cr3b["id"])[1]
        self.assertEqual(got3b["status"], "approved")
        after3b = dt.datetime.fromisoformat(got3b["restore_at"].replace("Z", "+00:00")) + dt.timedelta(seconds=5)
        cap_requests.restore_expired(ctx, now=after3b)
        udoc3b, _ = self.app.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc3b["rules"][em3b]["cost_cap"], 80.0)
        self.assertEqual(udoc3b["rules"][em3b]["note"], "orig-80b")

        # P3 Note 4: Approving a cap request for a user with no own rule in a soft group (`on_limit="notify"`)
        # under `enforcement_mode="auto"` MUST keep `on_limit="notify"`, NOT silently escalate to `"block"`!
        em4 = "soft_group_user@company.com"
        st, _ = self.req("POST", "/v1/groups", {"id": "g-soft", "members": [em4], "priority": 10})
        self.assertEqual(st, 201)
        st, _ = self.req("PUT", "/v1/caps/groups/g-soft",
                         {"type": "limit", "cost_cap": 100.0, "on_limit": "notify"})
        self.assertEqual(st, 200)
        _, cr4 = self.req("POST", "/v1/cap-requests",
                          {"email": em4, "requested": {"cost_cap": 200.0}, "reason": "soft raise"})
        st4, a4 = self.req("POST", "/v1/cap-requests/%s/approve" % cr4["id"], {})
        self.assertEqual(st4, 200, a4)
        self.assertEqual(a4["rule"]["on_limit"], "notify")
        self.assertEqual(a4["rule"]["cost_cap"], 200.0)


# ===========================================================================
# 4. No-BigQuery Mode (--usage-source logging)
# ===========================================================================

class Feature4NoBigQueryModeTests(unittest.TestCase):
    def test_health_usage_source_capabilities_and_config_validation(self):
        cfg = make_test_config(caps={"usage_source": "logging"})
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        with LiveTestServer(app) as srv:
            # Unauthenticated health stays minimal
            st, pub, _ = srv.request("GET", "/v1/health")
            self.assertEqual(st, 200)
            self.assertNotIn("usage_source", pub)
            # Authenticated health exposes usage_source & v1.9.1 capabilities
            st, authed, _ = srv.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st, 200, authed)
            self.assertEqual(authed["usage_source"], "logging")
            for cap_name in ("group_resolution", "user_warning_thresholds", "cap_requests", "usage_source"):
                self.assertIn(cap_name, authed["capabilities"])

        # Invalid caps.usage_source and caps.group_resolution safely reset to defaults ("auto", "priority").
        sanitized = config.finalize(config.deep_merge(config.DEFAULTS, {
            "caps": {"usage_source": "invalid", "group_resolution": "invalid"},
        }))
        self.assertEqual(sanitized["caps"]["usage_source"], "auto")
        self.assertEqual(sanitized["caps"]["group_resolution"], "priority")

    def test_preflight_and_readiness_logging_mode_skips_bigquery_and_warns(self):
        # preflight CLI parses --usage-source logging
        args = preflight.build_parser().parse_args(
            ["--project", R_HUB, "--managed-projects", R_SPOKE, "--usage-source", "logging"])
        cfg = preflight.build_config(args)
        self.assertEqual(cfg["caps"]["usage_source"], "logging")

        # Cloud environment with ZERO BigQuery (API disabled, no dataset, no BQ sinks, no BQ roles/perms)
        from usage_caps_api.services import readiness_iam
        non_bq_deployer_perms = {
            p for table in (readiness_iam.DEPLOYER_HUB, readiness_iam.DEPLOYER_MANAGED, readiness_iam.DEPLOYER_OPTIONAL)
            for p, _ in table if not p.startswith("bigquery.")
        }
        cloud = FakeCloud()
        for pid in (R_HUB, R_SPOKE):
            cloud.projects[pid]["services"].discard("bigquery.googleapis.com")
            cloud.projects[pid]["datasets"] = {}
            cloud.projects[pid]["sinks"] = [
                s for s in cloud.projects[pid]["sinks"]
                if not str(s.get("destination", "")).startswith("bigquery.googleapis.com/")
            ]
            cloud.projects[pid]["iam"]["bindings"] = [
                b for b in cloud.projects[pid]["iam"]["bindings"]
                if not str(b.get("role", "")).startswith("roles/bigquery.")
            ]
            cloud.projects[pid]["granted"] = set(non_bq_deployer_perms)

        cfg_r = make_test_config(
            workspace={"project_id": R_HUB, "projects": [R_SPOKE]},
            hub={"runtime_service_account": R_RUNTIME,
                 "enforcer_service_account": "ai-usage-caps-enforcer@hub-proj.iam.gserviceaccount.com"},
            caps={"usage_source": "logging"},
        )
        caller = auth.Caller("admin", "Admin", "bootstrap", frozenset(auth.ALL_SCOPES), "boot")
        app_r = preflight.PreflightApp(cfg_r, cloud)
        rep = readiness.run_readiness(svc_base.Ctx(app_r, cfg_r, caller))
        self.assertEqual(rep["hub"]["usage_source"], "logging")
        self.assertEqual(rep["hub"]["dataset_mode"], "disabled")
        self.assertIsNone(rep["hub"]["audit_dataset"])

        all_checks = list(rep["cross_project"]) + [c for p in rep["projects"] for c in p["checks"]]
        bq_fails = [c for c in all_checks
                    if c["status"] == "fail" and ("bigquery" in c["id"] or c["category"] == "bigquery")]
        self.assertEqual(bq_fails, [], "No BigQuery checks should fail in logging mode: %s" % bq_fails)
        self.assertNotIn("blocking", rep["overall"])
        self.assertEqual(rep["summary"]["fail"], 0, [c for c in all_checks if c["status"] == "fail"])

        # config.usage_source warning lists all 3 limitations
        us_chk = next(c for c in rep["cross_project"] if c["id"] == "config.usage_source")
        self.assertEqual(us_chk["status"], "warn")
        self.assertIn("Gemini Enterprise", us_chk["detail"])
        self.assertIn("retention", us_chk["detail"])
        self.assertIn("15", us_chk["detail"])
        self.assertFalse(us_chk["data"]["exceeds_project_limit"])

        # >15 projects sets exceeds_project_limit=True in config.usage_source warning
        many_spokes = ["spoke-%02d" % i for i in range(1, 17)]
        for sp in many_spokes:
            cloud.projects[sp] = copy.deepcopy(cloud.projects[R_SPOKE])
        cfg_many = make_test_config(
            workspace={"project_id": R_HUB, "projects": many_spokes},
            hub={"runtime_service_account": R_RUNTIME,
                 "enforcer_service_account": "ai-usage-caps-enforcer@hub-proj.iam.gserviceaccount.com"},
            caps={"usage_source": "logging"},
        )
        app_many = preflight.PreflightApp(cfg_many, cloud)
        rep_many = readiness.run_readiness(svc_base.Ctx(app_many, cfg_many, caller), categories=["config"])
        us_many = next(c for c in rep_many["cross_project"] if c["id"] == "config.usage_source")
        self.assertTrue(us_many["data"]["exceeds_project_limit"])
        self.assertIn(">15", us_many["detail"])

    def _run_script(self, script_rel: str, args: list[str], service_env: dict | None = None, include_bq: bool = False):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            os.makedirs(bin_dir)
            fake_log = os.path.join(tmp, "fake.log")
            gcloud = os.path.join(bin_dir, "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(FAKE_GCLOUD_WITH_SERVICE)
            os.chmod(gcloud, 0o755)
            # Symlink essential POSIX/python tools into bin_dir so PATH has NO `bq` binary when include_bq=False.
            for tool in ("bash", "python3", "sed", "awk", "grep", "tr", "cut", "head", "tail", "sort", "uniq",
                         "cat", "mktemp", "rm", "mkdir", "chmod", "date", "env", "uname", "wc", "dirname",
                         "basename", "cp", "mv", "tee", "git", "curl", "sleep"):
                for d in ("/usr/bin", "/bin", "/usr/local/bin"):
                    cand = os.path.join(d, tool)
                    if os.path.exists(cand) and not os.path.exists(os.path.join(bin_dir, tool)):
                        os.symlink(cand, os.path.join(bin_dir, tool))
                        break
            if include_bq:
                bq_path = os.path.join(bin_dir, "bq")
                with open(bq_path, "w", encoding="utf-8") as fh:
                    fh.write("#!/bin/sh\necho bq $@ >> \"$FAKE_LOG\"\nexit 0\n")
                os.chmod(bq_path, 0o755)
            env = {
                "PATH": bin_dir,
                "HOME": tmp,
                "TMPDIR": tmp,
                "FAKE_LOG": fake_log,
                "LANG": "C.UTF-8",
            }
            if service_env is not None:
                svc_path = os.path.join(tmp, "service.json")
                with open(svc_path, "w", encoding="utf-8") as fh:
                    json.dump(_service(service_env), fh)
                env["FAKE_SERVICE"] = svc_path
            res = subprocess.run(
                ["bash", os.path.join(ROOT, script_rel)] + args,
                capture_output=True, text=True, env=env, timeout=120, cwd=ROOT,
            )
            if os.path.exists(fake_log):
                with open(fake_log, encoding="utf-8") as fh:
                    calls = fh.read()
            else:
                calls = ""
        return res, calls

    def test_installer_logging_mode_no_bq_cli_and_upgrade_preservation(self):
        # 1) prepare.sh --usage-source logging works WITHOUT `bq` CLI on PATH, creates no BQ dataset/sinks, warns clearly.
        res, calls = self._run_script(
            "scripts/prepare.sh",
            ["--project", R_HUB, "--managed-projects", R_SPOKE, "--usage-source", "logging", "--dry-run"],
            include_bq=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        combined = res.stdout + res.stderr
        self.assertNotIn("bigquery.googleapis.com", combined)
        self.assertNotIn("bq mk", combined)
        self.assertNotIn("bigquery.googleapis.com/projects/", combined)
        self.assertIn("Gemini Enterprise", combined)
        self.assertIn("15", combined)
        self.assertNotIn("bq ", calls)

        # 2) prepare.sh warns loudly when >15 projects in logging mode.
        spokes_16 = ",".join("spoke-%02d" % i for i in range(1, 17))
        res16, _ = self._run_script(
            "scripts/prepare.sh",
            ["--project", R_HUB, "--managed-projects", spokes_16, "--usage-source", "logging", "--dry-run"],
            include_bq=False,
        )
        self.assertEqual(res16.returncode, 0, res16.stderr + res16.stdout)
        self.assertIn(">15", res16.stdout + res16.stderr)

        # 3) deploy.sh --usage-source logging skips BQ API & BQ roles and passes USAGE_SOURCE=logging to BOTH service AND job!
        res_d, _ = self._run_script(
            "scripts/deploy.sh",
            ["--project", R_HUB, "--managed-projects", R_SPOKE, "--usage-source", "logging", "--dry-run"],
            include_bq=False,
        )
        self.assertEqual(res_d.returncode, 0, res_d.stderr + res_d.stdout)
        self.assertNotIn("bigquery.googleapis.com", res_d.stdout)
        self.assertNotIn("roles/bigquery.", res_d.stdout)
        svc_line = next(l for l in res_d.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
        job_line = next(l for l in res_d.stdout.splitlines() if "gcloud run jobs " in l and "gcp-ai-usage-caps-api-enforcer" in l)
        self.assertIn("USAGE_SOURCE=logging", svc_line)
        self.assertIn("USAGE_SOURCE=logging", job_line)

        # 4) Upgrade re-run omitting --usage-source preserves USAGE_SOURCE=logging from existing service (without `bq` CLI)!
        # Both prepare.sh --dry-run AND deploy.sh --dry-run must inherit USAGE_SOURCE=logging (verifier-caps #61 finding #5).
        res_prep_up, _ = self._run_script(
            "scripts/prepare.sh",
            ["--project", R_HUB, "--managed-projects", R_SPOKE, "--dry-run"],
            service_env={"USAGE_SOURCE": "logging", "SCAN_PROJECTS": R_SPOKE},
            include_bq=False,
        )
        self.assertEqual(res_prep_up.returncode, 0, res_prep_up.stderr + res_prep_up.stdout)
        self.assertNotIn("bigquery.googleapis.com", res_prep_up.stdout)
        self.assertNotIn("bq mk", res_prep_up.stdout)

        res_up, _ = self._run_script(
            "scripts/deploy.sh",
            ["--project", R_HUB, "--dry-run"],
            service_env={"USAGE_SOURCE": "logging", "SCAN_PROJECTS": R_SPOKE},
            include_bq=False,
        )
        self.assertEqual(res_up.returncode, 0, res_up.stderr + res_up.stdout)
        self.assertNotIn("bigquery.googleapis.com", res_up.stdout)
        self.assertNotIn("roles/bigquery.", res_up.stdout)
        svc_up = next(l for l in res_up.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
        job_up = next(l for l in res_up.stdout.splitlines() if "gcloud run jobs " in l and "gcp-ai-usage-caps-api-enforcer" in l)
        self.assertIn("USAGE_SOURCE=logging", svc_up)
        self.assertIn("USAGE_SOURCE=logging", job_up)

        # 5) Invalid --usage-source value fails cleanly.
        res_bad, _ = self._run_script(
            "scripts/deploy.sh",
            ["--project", R_HUB, "--usage-source", "bogus", "--dry-run"],
            include_bq=False,
        )
        self.assertNotEqual(res_bad.returncode, 0)

    def test_terraform_usage_source_gating_and_env_wiring(self):
        with open(os.path.join(ROOT, "terraform", "variables.tf"), encoding="utf-8") as fh:
            vars_tf = fh.read()
        with open(os.path.join(ROOT, "terraform", "main.tf"), encoding="utf-8") as fh:
            main_tf = fh.read()
        with open(os.path.join(ROOT, "terraform", "outputs.tf"), encoding="utf-8") as fh:
            out_tf = fh.read()

        self.assertIn('variable "usage_source"', vars_tf)
        self.assertRegex(vars_tf, r'contains\(\["auto",\s*"bigquery",\s*"logging"\],\s*var\.usage_source\)')
        self.assertIn('use_bigquery', main_tf)
        self.assertIn('var.usage_source != "logging"', main_tf)
        self.assertIn('USAGE_SOURCE', main_tf)
        # BigQuery dataset, sinks, APIs, and BQ IAM roles are gated on local.use_bigquery
        self.assertIn('dataset_projects = local.use_bigquery', main_tf)
        self.assertIn('for_each               = local.use_bigquery', main_tf)
        self.assertIn('local.use_bigquery ? ["bigquery.googleapis.com"] : []', main_tf)
        self.assertIn('local.use_bigquery ? ["roles/bigquery.dataViewer", "roles/bigquery.jobUser"] : []', main_tf)
        self.assertIn('output "usage_source"', out_tf)


# ===========================================================================
# 5. External IAM Deny Change Detection (detection only)
# ===========================================================================

class Feature5ExternalDenyChangeDetectionTests(unittest.TestCase):
    def _admin_caller(self):
        return auth.Caller("admin", "Admin", "bootstrap", frozenset(auth.ALL_SCOPES), "boot")

    def _ctx(self, app, *, body=None, params=None, path_params=None):
        return svc_base.Ctx(app, app.config, self._admin_caller(),
                            body=body or {}, params=params or {}, path_params=path_params or {})

    def _register_external_webhook(self, app, name: str = "ext-hook"):
        def _add(doc):
            doc["webhooks"] = [{
                "id": "wh_aabbccddeeff",
                "name": name,
                "url": "https://hooks.example.com/external-change",
                "events": ["enforcement.external_change"],
                "enabled": True,
                "secret": "whsec_ext_test_secret",
                "created_at": "2026-12-01T00:00:00Z",
                "created_by": "admin",
            }]
            return doc
        app.store.mutate(webhooks.WEBHOOKS_DOC, _add)

    def _seed_usage(self, gcp: FakeGcp, entries: list[dict]):
        gcp.log_entries = list(entries)

    def test_two_hubs_12_alternating_cycles_detection_health_audit_webhook_readiness_and_distinct_policy_id(self):
        """Two real hubs (real enforcers code) sharing ONE FakeGcp IAM store for the same project + DENY_POLICY_ID.

        Runs 12 alternating cycles (A -> B -> A -> B ...):
        - Hub A suspends alice; Hub B has no caps and deletes the shared policy every cycle.
        - Hub A detects external_deny_changes on Cycles 2..12 (NOT Cycle 1), preserves first_seen_at,
          updates last_seen_at, emits warning deny_policy_changed_outside, exposes external_deny_changes on
          run result, /v1/health enforcement.last_run, and caps.enforce audit log, fires enforcement.external_change
          webhook ONCE within 24h (and again after +24h), and triggers readiness warn within 24h (clears after 24h).
        - Hub B NEVER gets a false alarm across all 12 cycles.
        - Giving Hub B a distinct DENY_POLICY_ID ends the conflict with 0 detections.
        """
        shared_proj = "shared-ai-proj"
        ap_shared = enforcers.project_attachment(shared_proj)
        shared_gcp = FakeGcp()
        base_now = dt.datetime(2026, 12, 10, 10, 0, 0, tzinfo=dt.timezone.utc)
        clock = {"now": base_now}

        # Alice has > $10 spend in shared-ai-proj (gemini-test-pro: 1M in = $1.25, 1.5M out = $15.00 -> $16.25)
        self._seed_usage(shared_gcp, [
            make_inference_entry(ALICE, project=shared_proj, prompt=1_000_000, cand=1_500_000,
                                 ts=base_now - dt.timedelta(minutes=5)),
        ])

        cfg_a = make_test_config(
            workspace={"project_id": shared_proj, "projects": []},
            caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                  "deny_policy_id": "gcp-ai-caps-managed", "cost_cap": 10.0,
                  "default_block_services": ["antigravity", "gemini_platform", "gemini_enterprise"]},
        )
        cfg_b = make_test_config(
            workspace={"project_id": shared_proj, "projects": []},
            caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                  "deny_policy_id": "gcp-ai-caps-managed", "cost_cap": 0.0},
        )
        app_a, _ = build_test_app(cfg=cfg_a, gcp=shared_gcp)
        app_b, _ = build_test_app(cfg=cfg_b, gcp=shared_gcp)
        self._register_external_webhook(app_a, "hub-a-hook")
        self._register_external_webhook(app_b, "hub-b-hook")

        delivered_a: list[dict] = []
        delivered_b: list[dict] = []

        def _fake_deliver(ctx, hooks, event_type, payload, sender=None, **_kw):
            if event_type == "enforcement.external_change":
                target = delivered_a if ctx.app is app_a else delivered_b
                target.append({"event": event_type, "data": copy.deepcopy(payload)})
            return [{"webhook_id": h["id"], "status": 200, "delivered": True} for h in hooks]

        with mock.patch.object(caps, "utcnow", side_effect=lambda: clock["now"]), \
                mock.patch.object(webhooks, "_deliver_hooks", side_effect=_fake_deliver), \
                LiveTestServer(app_a) as srv_a, LiveTestServer(app_b) as srv_b:

            first_seen_expected = None
            last_seen_expected = None
            for i in range(12):
                clock["now"] = base_now + dt.timedelta(minutes=5 * i)
                st_a, res_a, _ = srv_a.request("POST", "/v1/caps/enforce", token=ADMIN, body={"dryRun": False})
                self.assertEqual(st_a, 200, res_a)
                self.assertEqual(res_a["result"], "success", res_a)
                # Hub A's deny policy is present right after Hub A runs
                self.assertTrue(any(shared_proj in u and u.endswith("/gcp-ai-caps-managed")
                                    for u in shared_gcp.deny_policies))

                if i == 0:
                    # Cycle 1: first run after suspension -> ZERO false alarm
                    self.assertNotIn("external_deny_changes", res_a)
                    self.assertFalse(any(w.get("code") == "deny_policy_changed_outside"
                                         for w in (res_a.get("warnings") or [])))
                else:
                    # Cycles 2..12: Hub B deleted the policy -> Hub A MUST detect every time!
                    ext = res_a.get("external_deny_changes")
                    self.assertIsNotNone(ext, f"Cycle {i + 1} missed external change: {res_a}")
                    self.assertEqual(ext["people"], [ALICE])
                    self.assertEqual(ext["attachments"], [ap_shared])
                    if i == 1:
                        first_seen_expected = ext["first_seen_at"]
                        self.assertEqual(ext["first_seen_at"], ext["last_seen_at"])
                    else:
                        self.assertEqual(ext["first_seen_at"], first_seen_expected)
                    last_seen_expected = ext["last_seen_at"]
                    self.assertEqual(ext["last_seen_at"], clock["now"].strftime("%Y-%m-%dT%H:%M:%SZ"))
                    warn_codes = [w.get("code") for w in (res_a.get("warnings") or [])]
                    self.assertIn("deny_policy_changed_outside", warn_codes)

                # Hub B runs 1 minute later and deletes the policy (no caps in Hub B)
                clock["now"] = base_now + dt.timedelta(minutes=5 * i + 1)
                st_b, res_b, _ = srv_b.request("POST", "/v1/caps/enforce", token=ADMIN, body={"dryRun": False})
                self.assertEqual(st_b, 200, res_b)
                self.assertEqual(res_b["result"], "success", res_b)
                # Policy is deleted by Hub B
                self.assertFalse(any(shared_proj in u and u.endswith("/gcp-ai-caps-managed")
                                     for u in shared_gcp.deny_policies))
                # Hub B NEVER gets a false alarm
                self.assertNotIn("external_deny_changes", res_b)
                self.assertFalse(any(w.get("code") == "deny_policy_changed_outside"
                                     for w in (res_b.get("warnings") or [])))

            # /v1/health enforcement.last_run on Hub A has external_deny_changes; Hub B does not
            st_ha, health_a, _ = srv_a.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st_ha, 200)
            lr_a = health_a["enforcement"]["last_run"]
            self.assertEqual(lr_a["external_deny_changes"], {
                "people": [ALICE],
                "attachments": [ap_shared],
                "first_seen_at": first_seen_expected,
                "last_seen_at": last_seen_expected,
            })
            st_hb, health_b, _ = srv_b.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st_hb, 200)
            self.assertNotIn("external_deny_changes", health_b["enforcement"]["last_run"])

            # caps.enforce audit log on Hub A carries external_deny_changes on Cycles 2..12, not Cycle 1
            st_aud, aud_a, _ = srv_a.request("GET", "/v1/audit-logs?action=caps.enforce&limit=50", token=ADMIN)
            self.assertEqual(st_aud, 200)
            enforce_entries = [e for e in aud_a["data"] if e["action"] == "caps.enforce"]
            with_ext = [e for e in enforce_entries if (e.get("details") or {}).get("external_deny_changes")]
            without_ext = [e for e in enforce_entries if not (e.get("details") or {}).get("external_deny_changes")]
            self.assertEqual(len(with_ext), 11)
            self.assertEqual(len(without_ext), 1)

            # Webhook enforcement.external_change fired ONCE per attachment in 24h for Hub A, 0 for Hub B
            self.assertEqual(len(delivered_a), 1)
            self.assertEqual(len(delivered_b), 0)
            self.assertEqual(delivered_a[0]["data"]["attachment"], ap_shared)
            self.assertEqual(delivered_a[0]["data"]["policy_id"], "gcp-ai-caps-managed")
            self.assertEqual(delivered_a[0]["data"]["people"], [ALICE])
            self.assertEqual(delivered_a[0]["data"]["first_seen_at"], first_seen_expected)

            # Readiness warns within 24h with exact remediation (one project = one hub / exclude / different DENY_POLICY_ID)
            rep_24h = readiness.run_readiness(self._ctx(app_a), categories=["enforcement"])
            ext_chks = [c for c in rep_24h["cross_project"] if c["id"] == "enforcement.external_deny_changes"]
            self.assertEqual(len(ext_chks), 1)
            self.assertEqual(ext_chks[0]["status"], "warn")
            self.assertIn("one project", ext_chks[0]["detail"].lower())
            self.assertIn("exclude", ext_chks[0]["detail"].lower())
            self.assertIn("DENY_POLICY_ID", ext_chks[0]["detail"])
            self.assertEqual(ext_chks[0]["data"]["attachments"], [ap_shared])

            # Hub B readiness has NO enforcement.external_deny_changes warning
            rep_b = readiness.run_readiness(self._ctx(app_b), categories=["enforcement"])
            self.assertEqual([c for c in rep_b["cross_project"] if c["id"] == "enforcement.external_deny_changes"], [])

            # After >= 24h with no new detection, readiness warning clears
            clock["now"] = dt.datetime.fromisoformat(last_seen_expected.replace("Z", "+00:00")) + dt.timedelta(hours=24, seconds=5)
            rep_after = readiness.run_readiness(self._ctx(app_a), categories=["enforcement"])
            self.assertEqual([c for c in rep_after["cross_project"] if c["id"] == "enforcement.external_deny_changes"], [])

            # Run Cycle 13 after >= 24h (Hub B had deleted policy at end of Cycle 12): webhook fires a 2nd time!
            self._seed_usage(shared_gcp, [
                make_inference_entry(ALICE, project=shared_proj, prompt=1_000_000, cand=1_500_000,
                                     ts=clock["now"] - dt.timedelta(minutes=5)),
            ])
            st_13, res_13, _ = srv_a.request("POST", "/v1/caps/enforce", token=ADMIN, body={"dryRun": False})
            self.assertEqual(st_13, 200, res_13)
            self.assertIn("external_deny_changes", res_13)
            self.assertEqual(len(delivered_a), 2)

            # Fix: Hub B switches to a distinct DENY_POLICY_ID -> 4 alternating cycles have 0 interference & 0 detections
            cfg_b2 = make_test_config(
                workspace={"project_id": shared_proj, "projects": []},
                caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                      "deny_policy_id": "gcp-ai-caps-hub-b", "cost_cap": 0.0},
            )
            app_b2, _ = build_test_app(cfg=cfg_b2, gcp=shared_gcp)
            with LiveTestServer(app_b2) as srv_b2:
                for k in range(4):
                    clock["now"] = clock["now"] + dt.timedelta(minutes=5)
                    st_b2, res_b2, _ = srv_b2.request("POST", "/v1/caps/enforce", token=ADMIN, body={"dryRun": False})
                    self.assertEqual(st_b2, 200)
                    self.assertNotIn("external_deny_changes", res_b2)
                    clock["now"] = clock["now"] + dt.timedelta(minutes=1)
                    st_a2, res_a2, _ = srv_a.request("POST", "/v1/caps/enforce", token=ADMIN, body={"dryRun": False})
                    self.assertEqual(st_a2, 200)
                    self.assertNotIn("external_deny_changes", res_a2)

    def test_partial_service_and_project_removal_direct_block_and_skip_noop_audit(self):
        """Partial service removal, partial project removal, direct-block detection, and skip_noop_audit."""
        p_a, p_b = "proj-alpha", "proj-beta"
        ap_a, ap_b = enforcers.project_attachment(p_a), enforcers.project_attachment(p_b)
        gcp = FakeGcp()
        t0 = dt.datetime(2026, 12, 10, 12, 0, 0, tzinfo=dt.timezone.utc)
        clock = {"now": t0}
        self._seed_usage(gcp, [
            make_inference_entry(CAROL, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0 - dt.timedelta(minutes=5)),
        ])
        cfg = make_test_config(
            workspace={"project_id": p_a, "projects": [p_b]},
            caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                  "cost_cap": 10.0, "default_block_services": ["antigravity", "gemini_platform", "gemini_enterprise"]},
        )
        app, _ = build_test_app(cfg=cfg, gcp=gcp)
        self._register_external_webhook(app)
        delivered: list[dict] = []

        def _fake_deliver(ctx, hooks, event_type, payload, sender=None, **_kw):
            if event_type == "enforcement.external_change":
                delivered.append(copy.deepcopy(payload))
            return [{"webhook_id": h["id"], "status": 200, "delivered": True} for h in hooks]

        with mock.patch.object(caps, "utcnow", side_effect=lambda: clock["now"]), \
                mock.patch.object(webhooks, "_deliver_hooks", side_effect=_fake_deliver):
            # 1) Direct manual block for Alice on both projects (no enforce_cycle yet!)
            caps.block_user(self._ctx(app, path_params={"email": ALICE},
                                      body={"services": ["antigravity", "gemini_platform"]}))
            # External actor removes ONLY gemini_platform on proj-beta
            url_b = enforcers._policy_url(ap_b, "gcp-ai-caps-managed")  # pylint: disable=protected-access
            pol_b = copy.deepcopy(gcp.deny_policies[url_b])
            pol_b["rules"] = [r for r in pol_b["rules"]
                              if enforcers.SERVICE_PERMISSIONS["gemini_platform"] not in r["denyRule"]["deniedPermissions"]]
            gcp.deny_policies[url_b] = pol_b

            # Cycle 1: detects Alice missing gemini_platform ONLY on proj-beta (also suspends Carol for first time -> no alarm for Carol)
            clock["now"] = t0 + dt.timedelta(minutes=5)
            r1 = caps.enforce_cycle(self._ctx(app), dry_run=False, skip_noop_audit=True)
            self.assertEqual(r1["external_deny_changes"]["people"], [ALICE])
            self.assertEqual(r1["external_deny_changes"]["attachments"], [ap_b])
            self.assertEqual(len(delivered), 1)
            self.assertEqual(delivered[0]["attachment"], ap_b)

            # 2) Rule-block for Bob on both projects + external actor deletes proj-alpha completely
            caps.put_user_cap(self._ctx(app, path_params={"email": BOB},
                                        body={"type": "block", "services": ["antigravity"], "projects": [p_a, p_b]}))
            url_a = enforcers._policy_url(ap_a, "gcp-ai-caps-managed")  # pylint: disable=protected-access
            del gcp.deny_policies[url_a]

            clock["now"] = t0 + dt.timedelta(minutes=10)
            r2 = caps.enforce_cycle(self._ctx(app), dry_run=False, skip_noop_audit=True)
            self.assertEqual(r2["external_deny_changes"]["people"], sorted([ALICE, BOB, CAROL]))
            self.assertEqual(r2["external_deny_changes"]["attachments"], [ap_a])
            # Separate attachment -> fires webhook once for ap_a (does NOT re-fire for ap_b)
            self.assertEqual(len(delivered), 2)
            self.assertEqual(delivered[1]["attachment"], ap_a)

            # 3) Partial service removal on Carol's auto-suspension (drop only gemini_enterprise on proj-a)
            pol_a = copy.deepcopy(gcp.deny_policies[url_a])
            pol_a["rules"] = [r for r in pol_a["rules"]
                              if enforcers.SERVICE_PERMISSIONS["gemini_enterprise"] not in r["denyRule"]["deniedPermissions"]]
            gcp.deny_policies[url_a] = pol_a
            clock["now"] = t0 + dt.timedelta(minutes=15)
            r3 = caps.enforce_cycle(self._ctx(app), dry_run=False, skip_noop_audit=True)
            self.assertEqual(r3["external_deny_changes"]["people"], [CAROL])
            self.assertEqual(r3["external_deny_changes"]["attachments"], [ap_a])
            # Verify caps.enforce audit record WAS written even with skip_noop_audit=True
            logs = audit.list_audit_logs(self._ctx(app, params={"action": "caps.enforce", "limit": "20"}))["data"]
            self.assertTrue(any(
                (e.get("details") or {}).get("external_deny_changes", {}).get("people") == [CAROL]
                for e in logs
            ))

    def test_no_false_alarms_all_required_edge_cases(self):
        """Covers all 8 zero-false-alarm invariants + 1.9.0 upgrade/rollback + clean-run identity."""
        p_a, p_b = "proj-one", "proj-two"
        ap_a, ap_b = enforcers.project_attachment(p_a), enforcers.project_attachment(p_b)
        t0 = dt.datetime(2026, 12, 10, 14, 0, 0, tzinfo=dt.timezone.utc)
        clock = {"now": t0}

        def _make_hub(extra_caps=None, projects=None, gcp=None):
            gcp = gcp or FakeGcp()
            caps_cfg = {
                "enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                "cost_cap": 10.0, "default_block_services": ["antigravity"],
            }
            if extra_caps:
                caps_cfg.update(extra_caps)
            cfg = make_test_config(workspace={"project_id": p_a, "projects": list(projects or [])}, caps=caps_cfg)
            app, _ = build_test_app(cfg=cfg, gcp=gcp)
            return app, gcp

        with mock.patch.object(caps, "utcnow", side_effect=lambda: clock["now"]):
            # --- Case 1: First run after new suspension, block, rule-block, added service, added project ---
            app, gcp = _make_hub()
            self._seed_usage(gcp, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            r = caps.enforce_cycle(self._ctx(app), dry_run=False)
            self.assertNotIn("external_deny_changes", r)
            self.assertNotIn("warnings", r)  # Clean run omits both keys
            # Add a second service to default_block_services -> next run extends, NO false alarm!
            caps.update_policy(self._ctx(app, body={"default_block_services": ["antigravity", "gemini_platform"]}))
            r = caps.enforce_cycle(self._ctx(app), dry_run=False)
            self.assertNotIn("external_deny_changes", r)
            # Add a new managed project p_b -> next run writes p_b, NO false alarm!
            app.config["workspace"]["projects"] = [p_b]
            r = caps.enforce_cycle(self._ctx(app), dry_run=False)
            self.assertNotIn("external_deny_changes", r)
            self.assertIn(enforcers._policy_url(ap_b, "gcp-ai-caps-managed"), gcp.deny_policies)  # pylint: disable=protected-access

            # --- Case 2: Denials still being written (pending LRO + delegated enforcer_job) ---
            app2, gcp2 = _make_hub()
            self._seed_usage(gcp2, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            orig_req = gcp2.request
            pending_mode = {"on": True}

            def _pending_req(method, url, **kw):
                if pending_mode["on"] and "iam.googleapis.com/v2/" in url and method in ("POST", "PUT"):
                    # Simulate LRO still running (not done, not yet visible in GET)
                    return {"name": "policies/x/denypolicies/y/operations/op1", "done": False}, {}
                if pending_mode["on"] and "operations/op1" in url and method == "GET":
                    return {"name": "policies/x/denypolicies/y/operations/op1", "done": False}, {}
                return orig_req(method, url, **kw)

            gcp2.request = _pending_req
            fast_client = enforcers.DenyPolicyClient(self._ctx(app2), sleep=lambda _: None, polls=1)
            r_p1 = caps.enforce_cycle(self._ctx(app2), dry_run=False, deny_client=fast_client)
            self.assertNotIn("external_deny_changes", r_p1)
            self.assertEqual(r_p1["deny_apply"]["items"][0]["status"], "pending")
            # Still pending on next cycle -> ZERO false alarm!
            r_p2 = caps.enforce_cycle(self._ctx(app2), dry_run=False, deny_client=fast_client)
            self.assertNotIn("external_deny_changes", r_p2)
            # Now LRO completes -> settles into applied_denies, still 0 false alarm
            pending_mode["on"] = False
            r_p3 = caps.enforce_cycle(self._ctx(app2), dry_run=False, deny_client=fast_client)
            self.assertNotIn("external_deny_changes", r_p3)
            # Now external deletion IS detected!
            gcp2.deny_policies.clear()
            r_p4 = caps.enforce_cycle(self._ctx(app2), dry_run=False, deny_client=fast_client)
            self.assertEqual(r_p4["external_deny_changes"]["people"], [ALICE])

            # Delegated enforcer_job: block_user queues job, first job run has 0 false alarm
            app2j, gcp2j = _make_hub(extra_caps={"enforcement_job": "projects/%s/locations/us-central1/jobs/enf" % p_a})
            gcp2j.rest_handlers.append((lambda m, u, p, b: m == "POST" and ":run" in u,
                                        lambda m, u, p, b: {"name": "op-job", "metadata": {"name": "exec-1"}}))
            caps.block_user(self._ctx(app2j, path_params={"email": BOB}, body={"services": ["antigravity"]}))
            r_job1 = caps.enforce_cycle(self._ctx(app2j), dry_run=False, use_job_if_configured=False)
            self.assertNotIn("external_deny_changes", r_job1)
            # Unblock queued to job, immediately re-blocked queued to job -> job runs -> 0 false alarm!
            caps.unblock_user(self._ctx(app2j, path_params={"email": BOB}, body={}))
            gcp2j.deny_policies.clear()  # Simulate job ran lift before re-block
            caps.block_user(self._ctx(app2j, path_params={"email": BOB}, body={"services": ["antigravity"]}))
            r_job2 = caps.enforce_cycle(self._ctx(app2j), dry_run=False, use_job_if_configured=False)
            self.assertNotIn("external_deny_changes", r_job2)

            # --- Case 3: Failed apply (503), deferred (G4), surge-held (G7), unresolvable principal ---
            app3, gcp3 = _make_hub(extra_caps={"change_budget_min": 1, "change_budget_ratio": 0.0,
                                               "surge_guard_min": 50})
            self._seed_usage(gcp3, [
                make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0),
                make_inference_entry(BOB, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0),
            ])
            # Failed IAM write on Cycle 1
            fail_write = {"on": True}
            orig3 = gcp3.request

            def _fail_req(method, url, **kw):
                if fail_write["on"] and "iam.googleapis.com/v2/" in url and method in ("POST", "PUT"):
                    raise GcpError("unavailable", status=503, message="backend down")
                return orig3(method, url, **kw)

            gcp3.request = _fail_req
            c3 = enforcers.DenyPolicyClient(self._ctx(app3), sleep=lambda _: None)
            r_f1 = caps.enforce_cycle(self._ctx(app3), dry_run=False, deny_client=c3)
            self.assertEqual(r_f1["result"], "failed")
            self.assertNotIn("external_deny_changes", r_f1)
            # Recovery cycle: G4 suspends 1, defers 1 -> 0 false alarm!
            fail_write["on"] = False
            r_f2 = caps.enforce_cycle(self._ctx(app3), dry_run=False, deny_client=c3)
            self.assertNotIn("external_deny_changes", r_f2)
            self.assertEqual(len(r_f2["plan"]["deferred"]), 1)
            # Next cycle applies the deferred user -> 0 false alarm!
            r_f3 = caps.enforce_cycle(self._ctx(app3), dry_run=False, deny_client=c3)
            self.assertNotIn("external_deny_changes", r_f3)

            # Surge-held (G7) -> 0 false alarms
            app3s, gcp3s = _make_hub(extra_caps={"surge_guard_min": 2, "surge_guard_ratio": 0.5})
            self._seed_usage(gcp3s, [
                make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0),
                make_inference_entry(BOB, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0),
            ])
            r_s1 = caps.enforce_cycle(self._ctx(app3s), dry_run=False)
            self.assertTrue(r_s1["plan"]["surge_held"])
            self.assertNotIn("external_deny_changes", r_s1)
            r_s2 = caps.enforce_cycle(self._ctx(app3s), dry_run=False)
            self.assertNotIn("external_deny_changes", r_s2)

            # Unresolvable principal -> 0 false alarms
            app3u, gcp3u = _make_hub()
            self._seed_usage(gcp3u, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            orig3u = gcp3u.request
            alice_uri = identity.deny_principal(ALICE)

            def _missing_req(method, url, **kw):
                if "iam.googleapis.com/v2/" in url and method in ("POST", "PUT"):
                    raise GcpError("invalid", status=400,
                                   message="principal specified by member (%s) was not found" % alice_uri)
                return orig3u(method, url, **kw)

            gcp3u.request = _missing_req
            r_u1 = caps.enforce_cycle(self._ctx(app3u), dry_run=False)
            self.assertNotIn("external_deny_changes", r_u1)
            r_u2 = caps.enforce_cycle(self._ctx(app3u), dry_run=False)
            self.assertNotIn("external_deny_changes", r_u2)

            # Deleted-and-recreated account (`_forget_recreated`) -> 0 false alarms!
            app3r, gcp3r = _make_hub()
            self._seed_usage(gcp3r, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            caps.enforce_cycle(self._ctx(app3r), dry_run=False)
            # IAM marks Alice's entry as `deleted:principal://...?uid=999` and Alice calls again >15m later
            url_3r = enforcers._policy_url(ap_a, "gcp-ai-caps-managed")  # pylint: disable=protected-access
            pol_3r = copy.deepcopy(gcp3r.deny_policies[url_3r])
            for rule in pol_3r["rules"]:
                rule["denyRule"]["deniedPrincipals"] = [
                    "deleted:%s?uid=999999" % p for p in rule["denyRule"]["deniedPrincipals"]
                ]
            gcp3r.deny_policies[url_3r] = pol_3r
            clock["now"] = t0 + dt.timedelta(minutes=30)
            self._seed_usage(gcp3r, [
                make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0 + dt.timedelta(minutes=25)),
            ])
            r_rec = caps.enforce_cycle(self._ctx(app3r), dry_run=False)
            self.assertNotIn("external_deny_changes", r_rec)
            clock["now"] = t0

            # --- Case 4: Shard (-s1) & attachment moves (upward to org + downward overflow) ---
            app4, gcp4 = _make_hub(projects=[p_b])
            self._seed_usage(gcp4, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            r_m1 = caps.enforce_cycle(self._ctx(app4), dry_run=False)
            self.assertNotIn("external_deny_changes", r_m1)
            # Simulate upward coverage: projects/p_a is empty, organizations/123456 covers Alice
            org_ap = "cloudresourcemanager.googleapis.com/organizations/123456"
            live_pts = {ALICE: {org_ap: frozenset(["antigravity"])}}
            lay_up = limits.Layout({org_ap}, enforcers.attachment_project, enforcers.project_attachment, (p_a, p_b))
            self.assertTrue(caps._is_covered_in_live(live_pts, ALICE, ap_a, "antigravity", lay_up))  # pylint: disable=protected-access
            # Simulate downward overflow: organizations/123456 empty, BOTH projects cover Alice
            live_down = {ALICE: {ap_a: frozenset(["antigravity"]), ap_b: frozenset(["antigravity"])}}
            self.assertTrue(caps._is_covered_in_live(live_down, ALICE, org_ap, "antigravity", lay_up))  # pylint: disable=protected-access
            # If only 1 of 2 projects covers Alice -> NOT covered (detects partial downward deletion!)
            live_partial = {ALICE: {ap_a: frozenset(["antigravity"])}}
            self.assertFalse(caps._is_covered_in_live(live_partial, ALICE, org_ap, "antigravity", lay_up))  # pylint: disable=protected-access
            # Shard move: move Alice's entry into shard -s1 and record shard ledger -> read_state folds shard back in -> 0 false alarm!
            url_base = enforcers._policy_url(ap_a, "gcp-ai-caps-managed")  # pylint: disable=protected-access
            url_s1 = enforcers._policy_url(ap_a, "gcp-ai-caps-managed-s1")  # pylint: disable=protected-access
            gcp4.deny_policies[url_s1] = copy.deepcopy(gcp4.deny_policies.pop(url_base))
            app4.store.mutate("deny_layout", lambda d: d.update(
                {"shards": {ap_a: ["gcp-ai-caps-managed-s1"]}, "hosts": []}) or d)
            r_sh = caps.enforce_cycle(self._ctx(app4), dry_run=False)
            self.assertNotIn("external_deny_changes", r_sh)

            # --- Case 5: Released by us (unblock, cap relax, period reset, allow, notify_only toggle) ---
            app5, gcp5 = _make_hub(projects=[p_b])
            self._seed_usage(gcp5, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            caps.enforce_cycle(self._ctx(app5), dry_run=False)
            # Toggle iam_deny -> notify_only -> iam_deny: 0 false alarms!
            caps.update_policy(self._ctx(app5, body={"enforcement_backend": "notify_only"}))
            caps.update_policy(self._ctx(app5, body={"enforcement_backend": "iam_deny"}))
            r_t1 = caps.enforce_cycle(self._ctx(app5), dry_run=False)
            self.assertNotIn("external_deny_changes", r_t1)
            # Cap relax (raise cap above spend -> restore_only + next full cycle): 0 false alarms!
            caps.update_policy(self._ctx(app5, body={"cost_cap": 100.0}))
            r_t2 = caps.enforce_cycle(self._ctx(app5), dry_run=False)
            self.assertNotIn("external_deny_changes", r_t2)
            # Lower cap back, suspend, then period reset (advance to next month): 0 false alarms!
            caps.update_policy(self._ctx(app5, body={"cost_cap": 10.0}))
            caps.enforce_cycle(self._ctx(app5), dry_run=False)
            clock["now"] = dt.datetime(2027, 1, 2, 0, 5, 0, tzinfo=dt.timezone.utc)
            r_t3 = caps.enforce_cycle(self._ctx(app5), dry_run=False)
            self.assertNotIn("external_deny_changes", r_t3)
            clock["now"] = t0

            # --- Case 6: Unreadable (503), foreign=True, 429 stale read ---
            app6, gcp6 = _make_hub()
            self._seed_usage(gcp6, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            caps.enforce_cycle(self._ctx(app6), dry_run=False)
            # Foreign policy (unexpected rule/condition) -> G1 aborts, 0 false alarm
            url_6 = enforcers._policy_url(ap_a, "gcp-ai-caps-managed")  # pylint: disable=protected-access
            gcp6.deny_policies[url_6] = {
                "etag": "e-foreign",
                "rules": [{"denyRule": {"deniedPrincipals": ["principalSet://goog/public:all"],
                                        "deniedPermissions": ["iam.googleapis.com/roles.delete"]}}],
            }
            r_for = caps.enforce_cycle(self._ctx(app6), dry_run=False)
            self.assertEqual(r_for["result"], "aborted")
            self.assertNotIn("external_deny_changes", r_for)
            # 429 stale read (policy deleted externally, but read returns stale last-good or marked stale) -> skipped
            del gcp6.deny_policies[url_6]
            stale_doc, _ = app6.store.load(caps.USER_CAPS_DOC)
            det_stale = caps._detect_external_deny_changes(  # pylint: disable=protected-access
                self._ctx(app6), stale_doc, caps._load_user_caps_state(self._ctx(app6), now=t0),  # pylint: disable=protected-access
                enforcers.DenyState([enforcers.AttachmentState(ap_a, exists=False)]),
                {ap_a: {identity.deny_principal(ALICE): frozenset(["antigravity"])}},
                stale_aps={ap_a},
                layout=limits.Layout({ap_a}, enforcers.attachment_project, enforcers.project_attachment, (p_a,)),
                deferred_blocks=set(), plan={"restore": []}, bg_all=[], bg_proj={}, bg_groups={},
                recreated=set(), now=t0,
            )
            self.assertEqual(det_stale, {})

            # --- Case 7: DENY_ATTACHMENT & DENY_POLICY_ID changes -> 0 false alarms ---
            app7, gcp7 = _make_hub()
            self._seed_usage(gcp7, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            caps.enforce_cycle(self._ctx(app7), dry_run=False)
            gcp7.deny_policies.clear()
            # Change DENY_POLICY_ID -> baseline invalidates cleanly, 0 false alarm!
            app7.config["caps"]["deny_policy_id"] = "gcp-ai-caps-v2"
            r_pid = caps.enforce_cycle(self._ctx(app7), dry_run=False)
            self.assertNotIn("external_deny_changes", r_pid)
            # Change DENY_ATTACHMENT -> baseline invalidates cleanly, 0 false alarm!
            gcp7.deny_policies.clear()
            app7.config["caps"]["deny_attachment"] = "auto"
            r_att = caps.enforce_cycle(self._ctx(app7), dry_run=False)
            self.assertNotIn("external_deny_changes", r_att)

            # --- Case 8: Upgrade from 1.9.0 (no applied_denies) + rollback_check safe ---
            app8, gcp8 = _make_hub()
            self._seed_usage(gcp8, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            # Seed a 1.9.0-style user_caps.json (suspension + block, NO applied_denies, NO live IAM policy!)
            app8.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
                "suspensions": {ALICE: {"email": ALICE, "since": "2026-12-01T00:00:00Z",
                                        "until": "2027-01-01T00:00:00Z", "trigger": "auto",
                                        "projects": None, "services": ["antigravity"]}},
                "blocks": {BOB: {"email": BOB, "services": ["antigravity"], "projects": None,
                                 "source": "manual", "updated_at": "2026-12-01T00:00:00Z"}},
            }) or d)
            r_up = caps.enforce_cycle(self._ctx(app8), dry_run=False)
            self.assertNotIn("external_deny_changes", r_up)
            # Rollback check is NOT blocked by applied_denies or external_deny_changes
            caps.update_policy(self._ctx(app8, body={"enforcement_mode": "manual"}))
            rb = rollback.rollback_check(self._ctx(app8))
            self.assertTrue(rb["safe"], rb)

    def test_fuzz_normal_operation_zero_false_alarms(self):
        """Randomized 100-cycle state-machine fuzz of normal hub operations: ZERO false alarms allowed."""
        rng = random.Random(20261223)
        p_a, p_b = "fuzz-proj-a", "fuzz-proj-b"
        gcp = FakeGcp()
        cfg = make_test_config(
            workspace={"project_id": p_a, "projects": [p_b]},
            caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                  "cost_cap": 10.0, "default_block_services": ["antigravity", "gemini_platform"],
                  "change_budget_min": 2, "surge_guard_min": 10},
        )
        app, _ = build_test_app(cfg=cfg, gcp=gcp)
        self._register_external_webhook(app)
        delivered: list[dict] = []

        def _fake_deliver(ctx, hooks, event_type, payload, sender=None, **_kw):
            if event_type == "enforcement.external_change":
                delivered.append(payload)
            return [{"webhook_id": h["id"], "status": 200, "delivered": True} for h in hooks]

        users = [ALICE, BOB, CAROL, DAVE]
        svcs_all = ["antigravity", "gemini_platform", "gemini_enterprise"]
        clock = {"now": dt.datetime(2026, 12, 1, 8, 0, 0, tzinfo=dt.timezone.utc)}
        inject = {"mode": None}
        orig_req = gcp.request

        def _chaos_req(method, url, **kw):
            if inject["mode"] == "fail" and "iam.googleapis.com/v2/" in url and method in ("POST", "PUT", "DELETE"):
                raise GcpError("unavailable", status=503, message="transient")
            if inject["mode"] == "pending" and "iam.googleapis.com/v2/" in url and method in ("POST", "PUT"):
                return {"name": "policies/x/denypolicies/y/operations/op-fuzz", "done": False}, {}
            if inject["mode"] == "pending" and "op-fuzz" in url and method == "GET":
                return {"name": "policies/x/denypolicies/y/operations/op-fuzz", "done": False}, {}
            return orig_req(method, url, **kw)

        gcp.request = _chaos_req
        # Seed two groups
        groups.create_group(self._ctx(app, body={"id": "g-fuzz-1", "name": "G1", "members": [ALICE, BOB], "priority": 10}))
        groups.create_group(self._ctx(app, body={"id": "g-fuzz-2", "name": "G2", "members": [BOB, CAROL], "priority": 20}))

        with mock.patch.object(caps, "utcnow", side_effect=lambda: clock["now"]), \
                mock.patch.object(webhooks, "_deliver_hooks", side_effect=_fake_deliver):
            fast_client = enforcers.DenyPolicyClient(self._ctx(app), sleep=lambda _: None, polls=0)
            for step in range(100):
                inject["mode"] = None
                clock["now"] = clock["now"] + dt.timedelta(minutes=5)
                # Random usage entries for current period
                entries = []
                for u in users:
                    if rng.random() < 0.6:
                        proj = rng.choice([p_a, p_b])
                        cand = rng.choice([100_000, 1_500_000])
                        entries.append(make_inference_entry(u, project=proj, prompt=200_000, cand=cand,
                                                            ts=clock["now"] - dt.timedelta(minutes=1)))
                gcp.log_entries = entries

                # Perform 1-2 random normal admin actions
                for _ in range(rng.randint(1, 2)):
                    op = rng.choice([
                        "block_user", "unblock_user_full", "unblock_user_partial", "rule_block",
                        "rule_allow", "rule_limit", "rule_delete", "policy_cap", "policy_svcs",
                        "policy_mode", "policy_backend", "group_block", "group_unblock",
                        "group_excl", "period_reset", "noop",
                    ])
                    u = rng.choice(users)
                    try:
                        if op == "block_user":
                            svcs = rng.sample(svcs_all, rng.randint(1, 3))
                            projs = rng.choice([None, [p_a], [p_b], [p_a, p_b]])
                            caps.block_user(self._ctx(app, path_params={"email": u},
                                                      body={"services": svcs, "projects": projs}),
                                            deny_client=fast_client)
                        elif op == "unblock_user_full":
                            caps.unblock_user(self._ctx(app, path_params={"email": u}, body={}),
                                              deny_client=fast_client)
                        elif op == "unblock_user_partial":
                            body = {}
                            if rng.random() < 0.5:
                                body["projects"] = [rng.choice([p_a, p_b])]
                            else:
                                body["services"] = [rng.choice(svcs_all)]
                            caps.unblock_user(self._ctx(app, path_params={"email": u}, body=body),
                                              deny_client=fast_client)
                        elif op == "rule_block":
                            caps.put_user_cap(self._ctx(app, path_params={"email": u}, body={
                                "type": "block", "services": rng.sample(svcs_all, rng.randint(1, 2)),
                                "projects": rng.choice([None, [p_a], [p_b]]),
                            }))
                        elif op == "rule_allow":
                            caps.put_user_cap(self._ctx(app, path_params={"email": u}, body={"type": "allow"}))
                        elif op == "rule_limit":
                            caps.put_user_cap(self._ctx(app, path_params={"email": u}, body={
                                "type": "limit", "cost_cap": rng.choice([5.0, 10.0, 50.0]),
                            }))
                        elif op == "rule_delete":
                            caps.delete_user_cap(self._ctx(app, path_params={"email": u}))
                        elif op == "policy_cap":
                            caps.update_policy(self._ctx(app, body={
                                "cost_cap": rng.choice([5.0, 10.0, 30.0]),
                                "change_budget_min": rng.choice([1, 2, 10]),
                            }))
                        elif op == "policy_svcs":
                            caps.update_policy(self._ctx(app, body={
                                "default_block_services": rng.sample(svcs_all, rng.randint(1, 3)),
                            }))
                        elif op == "policy_mode":
                            caps.update_policy(self._ctx(app, body={
                                "enforcement_mode": rng.choice(["auto", "manual"]),
                            }))
                        elif op == "policy_backend":
                            caps.update_policy(self._ctx(app, body={
                                "enforcement_backend": rng.choice(["iam_deny", "notify_only"]),
                            }))
                        elif op == "group_block":
                            gid = rng.choice(["g-fuzz-1", "g-fuzz-2"])
                            groups.block_group(self._ctx(app, path_params={"group_id": gid}, body={
                                "services": rng.sample(svcs_all, rng.randint(1, 2)),
                                "projects": rng.choice([None, [p_a]]),
                            }), deny_client=fast_client)
                        elif op == "group_unblock":
                            gid = rng.choice(["g-fuzz-1", "g-fuzz-2"])
                            groups.unblock_group(self._ctx(app, path_params={"group_id": gid}, body={}),
                                                 deny_client=fast_client)
                        elif op == "group_excl":
                            gid = rng.choice(["g-fuzz-1", "g-fuzz-2"])
                            groups.update_exclusions(self._ctx(app, path_params={"group_id": gid},
                                                               body={"add": [u]} if rng.random() < 0.5 else {"remove": [u]}))
                        elif op == "period_reset":
                            clock["now"] = clock["now"] + dt.timedelta(days=32)
                    except ApiError:
                        pass

                # Occasionally inject transient write failure or pending LRO on the cycle itself
                roll = rng.random()
                if roll < 0.08:
                    inject["mode"] = "fail"
                elif roll < 0.16:
                    inject["mode"] = "pending"

                res = caps.enforce_cycle(self._ctx(app), dry_run=False, deny_client=fast_client)
                self.assertNotIn("external_deny_changes", res, f"FALSE ALARM on fuzz step {step}: {res}")
                self.assertFalse(
                    any(w.get("code") == "deny_policy_changed_outside" for w in (res.get("warnings") or [])),
                    f"FALSE WARNING on fuzz step {step}: {res.get('warnings')}",
                )

            inject["mode"] = None
            doc_final, _ = app.store.load(caps.USER_CAPS_DOC)
            self.assertIsNone(caps.active_external_deny_changes(doc_final, now=clock["now"]))
            self.assertEqual(delivered, [])

    def test_verifier_r1_regressions_overflow_stale_webhook_retry_group_narrow_and_readiness_cache(self):
        """Regression tests for all 4 verifier-caps #81 findings (P1 #1-#3 + P2 #4)."""
        p_a, p_b = "proj-ovf-a", "proj-ovf-b"
        ap_a, ap_b = enforcers.project_attachment(p_a), enforcers.project_attachment(p_b)
        folder_ap = "cloudresourcemanager.googleapis.com/folders/555"
        org_ap = "cloudresourcemanager.googleapis.com/organizations/123456789012"
        t0 = dt.datetime(2026, 12, 12, 9, 0, 0, tzinfo=dt.timezone.utc)
        clock = {"now": t0}

        with mock.patch.object(caps, "utcnow", side_effect=lambda: clock["now"]):
            # --- Finding 1 (P1): 429 stale-cache fallback on upward OR downward overflow host ---
            # Even when the stale read was on a physical overflow host (`folders/555` or `projects/proj-ovf-a`),
            # the whole run must skip external change detection AND treat no attachment as settled.
            cfg1 = make_test_config(
                workspace={"project_id": p_a, "projects": [p_b]},
                caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                      "cost_cap": 10.0, "default_block_services": ["antigravity"]},
            )
            app1, gcp1 = build_test_app(cfg=cfg1, gcp=FakeGcp())
            ctx1 = self._ctx(app1)
            # Upward overflow stale host: `folders/555` in stale_aps while logical missing is on `projects/proj-ovf-a`
            doc_up = {
                "suspensions": {ALICE: {"email": ALICE, "since": "2026-12-10T00:00:00Z",
                                        "until": "2027-01-01T00:00:00Z", "trigger": "auto",
                                        "projects": None, "services": ["antigravity"]}},
                "applied_denies": {"policy_id": "gcp-ai-caps-managed", "deny_attachment": "projects",
                                   "at": "2026-12-12T08:00:00Z",
                                   "by_person": {ALICE: {ap_a: ["antigravity"]}}},
            }
            det_up = caps._detect_external_deny_changes(  # pylint: disable=protected-access
                ctx1, doc_up, caps._state_from_doc(doc_up),  # pylint: disable=protected-access
                enforcers.DenyState([enforcers.AttachmentState(ap_a, exists=False)]),
                {ap_a: {identity.deny_principal(ALICE): frozenset(["antigravity"])}},
                stale_aps={folder_ap},
                layout=limits.Layout({ap_a}, enforcers.attachment_project, enforcers.project_attachment, (p_a,)),
                deferred_blocks=set(), plan={"restore": []}, bg_all=[], bg_proj={}, bg_groups={},
                recreated=set(), now=t0,
            )
            self.assertEqual(det_up, {})
            # Downward overflow stale host: `projects/proj-ovf-a` in stale_aps while logical is `organizations/...`
            cfg1o = make_test_config(
                workspace={"project_id": p_a, "projects": [p_b]},
                caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                      "deny_attachment": "auto", "cost_cap": 10.0, "default_block_services": ["antigravity"]},
            )
            app1o, _ = build_test_app(cfg=cfg1o, gcp=FakeGcp())
            doc_dn = {
                "suspensions": doc_up["suspensions"],
                "applied_denies": {"policy_id": "gcp-ai-caps-managed", "deny_attachment": "auto",
                                   "at": "2026-12-12T08:00:00Z",
                                   "by_person": {ALICE: {org_ap: ["antigravity"]}}},
            }
            det_dn = caps._detect_external_deny_changes(  # pylint: disable=protected-access
                self._ctx(app1o), doc_dn, caps._state_from_doc(doc_dn),  # pylint: disable=protected-access
                enforcers.DenyState([enforcers.AttachmentState(org_ap, exists=False)]),
                {org_ap: {identity.deny_principal(ALICE): frozenset(["antigravity"])}},
                stale_aps={ap_a},
                layout=limits.Layout({org_ap}, enforcers.attachment_project, enforcers.project_attachment, (p_a, p_b)),
                deferred_blocks=set(), plan={"restore": []}, bg_all=[], bg_proj={}, bg_groups={},
                recreated=set(), now=t0,
            )
            self.assertEqual(det_dn, {})
            # Stale run must NOT settle ANY attachment
            settled, _ = caps._settled_attachments(  # pylint: disable=protected-access
                {"items": [{"attachment": ap_a, "op": "create", "status": "applied"}], "violations": []},
                [ap_a], stale_aps={folder_ap},
            )
            self.assertEqual(settled, set())

            # --- Finding 2 (P1): Failed & partial-failure webhook delivery retries without silencing or duplicating ---
            gcp2 = FakeGcp()
            self._seed_usage(gcp2, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000, ts=t0)])
            cfg2 = make_test_config(
                workspace={"project_id": p_a, "projects": []},
                caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                      "cost_cap": 10.0, "default_block_services": ["antigravity"]},
            )
            app2, _ = build_test_app(cfg=cfg2, gcp=gcp2)
            # Register TWO webhooks subscribed to enforcement.external_change
            app2.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({"webhooks": [
                {"id": "wh_111111111111", "name": "h1", "url": "https://hooks.example.com/1",
                 "events": ["enforcement.external_change"], "enabled": True, "secret": "whsec_1"},
                {"id": "wh_222222222222", "name": "h2", "url": "https://hooks.example.com/2",
                 "events": ["enforcement.external_change"], "enabled": True, "secret": "whsec_2"},
            ]}) or d)
            hook_status = {"wh_111111111111": 500, "wh_222222222222": 500}
            attempts: dict[str, int] = {"wh_111111111111": 0, "wh_222222222222": 0}
            delivered_ok: dict[str, int] = {"wh_111111111111": 0, "wh_222222222222": 0}

            def _flaky_deliver(ctx, hooks, event_type, payload, sender=None, **_kw):
                res_list = []
                for h in hooks:
                    wid = h["id"]
                    if event_type == "enforcement.external_change":
                        attempts[wid] += 1
                        ok = hook_status[wid] == 200
                        if ok:
                            delivered_ok[wid] += 1
                        res_list.append({"webhook_id": wid, "status": hook_status[wid], "delivered": ok})
                    else:
                        res_list.append({"webhook_id": wid, "status": 200, "delivered": True})
                return res_list

            with mock.patch.object(webhooks, "_deliver_hooks", side_effect=_flaky_deliver):
                # Cycle 1: initial apply
                caps.enforce_cycle(self._ctx(app2), dry_run=False)
                # Cycle 2: both fail 500 -> neither silenced
                gcp2.deny_policies.clear()
                clock["now"] = t0 + dt.timedelta(minutes=5)
                caps.enforce_cycle(self._ctx(app2), dry_run=False)
                self.assertEqual(attempts, {"wh_111111111111": 1, "wh_222222222222": 1})
                self.assertEqual(delivered_ok, {"wh_111111111111": 0, "wh_222222222222": 0})
                # Cycle 3: partial failure (wh_1=200, wh_2=500) -> wh_1 succeeds, wh_2 still pending
                hook_status["wh_111111111111"] = 200
                gcp2.deny_policies.clear()
                clock["now"] = t0 + dt.timedelta(minutes=10)
                caps.enforce_cycle(self._ctx(app2), dry_run=False)
                self.assertEqual(attempts, {"wh_111111111111": 2, "wh_222222222222": 2})
                self.assertEqual(delivered_ok, {"wh_111111111111": 1, "wh_222222222222": 0})
                # Cycle 4: wh_2 recovers (200) -> ONLY wh_2 is retried (wh_1 NOT duplicated!), now both complete
                hook_status["wh_222222222222"] = 200
                gcp2.deny_policies.clear()
                clock["now"] = t0 + dt.timedelta(minutes=15)
                caps.enforce_cycle(self._ctx(app2), dry_run=False)
                self.assertEqual(attempts, {"wh_111111111111": 2, "wh_222222222222": 3})
                self.assertEqual(delivered_ok, {"wh_111111111111": 1, "wh_222222222222": 1})
                # Cycle 5 (within 24h): neither hook called again!
                gcp2.deny_policies.clear()
                clock["now"] = t0 + dt.timedelta(minutes=20)
                caps.enforce_cycle(self._ctx(app2), dry_run=False)
                self.assertEqual(attempts, {"wh_111111111111": 2, "wh_222222222222": 3})
                # Cycle 6 (continuous conflict crossing +24h after completion while ap_first stays T0+5m!):
                # Keep incident alive at +23h so ap_first stays T0+5m, then hit +24h20m -> BOTH fire a 2nd time!
                gcp2.deny_policies.clear()
                clock["now"] = t0 + dt.timedelta(hours=23)
                self._seed_usage(gcp2, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000,
                                                             ts=clock["now"] - dt.timedelta(minutes=2))])
                caps.enforce_cycle(self._ctx(app2), dry_run=False)
                self.assertEqual(delivered_ok, {"wh_111111111111": 1, "wh_222222222222": 1})
                gcp2.deny_policies.clear()
                clock["now"] = t0 + dt.timedelta(hours=24, minutes=20)
                self._seed_usage(gcp2, [make_inference_entry(ALICE, project=p_a, prompt=1_000_000, cand=1_500_000,
                                                             ts=clock["now"] - dt.timedelta(minutes=2))])
                caps.enforce_cycle(self._ctx(app2), dry_run=False)
                self.assertEqual(delivered_ok, {"wh_111111111111": 2, "wh_222222222222": 2})

            # --- Finding 3 (P1): block_group / put_group_cap narrowing with pending LRO + re-widen in job mode ---
            clock["now"] = t0
            gcp3 = FakeGcp()
            cfg3 = make_test_config(
                workspace={"project_id": p_a, "projects": [p_b]},
                caps={"enforcement_mode": "auto", "enforcement_backend": "iam_deny",
                      "default_block_services": ["antigravity", "gemini_platform", "gemini_enterprise"]},
            )
            app3, _ = build_test_app(cfg=cfg3, gcp=gcp3)
            groups.create_group(self._ctx(app3, body={"id": "team1", "name": "Team 1", "members": [ALICE]}))
            groups.block_group(self._ctx(app3, path_params={"group_id": "team1"}, body={
                "services": ["antigravity", "gemini_platform", "gemini_enterprise"],
                "projects": [p_a, p_b],
            }))
            r_g1 = caps.enforce_cycle(self._ctx(app3), dry_run=False)
            self.assertNotIn("external_deny_changes", r_g1)
            # Narrow block_group while LRO lands on IAM but wait() returns pending (done=False)!
            orig3 = gcp3.request
            pend3 = {"on": True}

            def _land_but_pending(method, url, **kw):
                res, hdrs = orig3(method, url, **kw)
                if pend3["on"] and "iam.googleapis.com/v2/" in url and method in ("POST", "PUT", "DELETE"):
                    return {"name": "policies/x/denypolicies/y/operations/op-narrow", "done": False}, hdrs
                return res, hdrs

            gcp3.request = _land_but_pending
            gcp3.rest_handlers.append((lambda m, u, p, b: "op-narrow" in u and m == "GET",
                                       lambda m, u, p, b: {"name": "policies/x/denypolicies/y/operations/op-narrow", "done": False}))
            fast3 = enforcers.DenyPolicyClient(self._ctx(app3), sleep=lambda _: None, polls=1)
            groups.block_group(self._ctx(app3, path_params={"group_id": "team1"}, body={
                "services": ["antigravity"], "projects": [p_a],
            }), deny_client=fast3)
            # Re-widen in job mode (queued, IAM still has narrowed state) -> next enforce_cycle must NOT false-alarm!
            pend3["on"] = False
            app3.config["caps"]["enforcement_job"] = "projects/%s/locations/us-central1/jobs/enf" % p_a
            gcp3.rest_handlers.append((lambda m, u, p, b: m == "POST" and ":run" in u,
                                       lambda m, u, p, b: {"name": "op-job", "metadata": {"name": "exec-2"}}))
            groups.block_group(self._ctx(app3, path_params={"group_id": "team1"}, body={
                "services": ["antigravity", "gemini_platform", "gemini_enterprise"],
                "projects": [p_a, p_b],
            }))
            r_g2 = caps.enforce_cycle(self._ctx(app3), dry_run=False, use_job_if_configured=False)
            self.assertNotIn("external_deny_changes", r_g2)

            # Same check for put_group_cap (block rule narrowed under pending LRO, then re-widened in job mode)
            app3.config["caps"]["enforcement_job"] = ""
            groups.unblock_group(self._ctx(app3, path_params={"group_id": "team1"}, body={}))
            groups.put_group_cap(self._ctx(app3, path_params={"group_id": "team1"}, body={
                "type": "block", "services": ["antigravity", "gemini_platform"], "projects": [p_a, p_b],
            }))
            caps.enforce_cycle(self._ctx(app3), dry_run=False)
            pend3["on"] = True
            with mock.patch.object(enforcers, "DEFAULT_POLLS", 0):
                groups.put_group_cap(self._ctx(app3, path_params={"group_id": "team1"}, body={
                    "type": "block", "services": ["antigravity"], "projects": [p_a],
                }))
            pend3["on"] = False
            app3.config["caps"]["enforcement_job"] = "projects/%s/locations/us-central1/jobs/enf" % p_a
            groups.put_group_cap(self._ctx(app3, path_params={"group_id": "team1"}, body={
                "type": "block", "services": ["antigravity", "gemini_platform"], "projects": [p_a, p_b],
            }))
            r_g3 = caps.enforce_cycle(self._ctx(app3), dry_run=False, use_job_if_configured=False)
            self.assertNotIn("external_deny_changes", r_g3)

            # --- Finding 4 (P2): readiness external_deny_changes_check bypasses 15s DocStore cache ---
            from usage_caps_api.store import DocStore, MemoryBackend
            backend = MemoryBackend()
            store_api = DocStore(backend, read_ttl=15.0)
            store_job = DocStore(backend, read_ttl=0.0)
            app4, _ = build_test_app(cfg=cfg2, gcp=FakeGcp())
            app4.store = store_api
            # API warms its 15s read cache with clean USER_CAPS_DOC
            store_api.load(caps.USER_CAPS_DOC)
            # Separate Enforcer Job writes external_deny_changes directly to backing store
            store_job.mutate(caps.USER_CAPS_DOC, lambda d: d.update({
                "external_deny_changes": {
                    "people": [ALICE],
                    "attachments": [ap_a],
                    "first_seen_at": t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "last_seen_at": t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "by_attachment": {ap_a: {
                        "first_seen_at": t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "last_seen_at": t0.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "people": [ALICE],
                        "notify_seq": 1,
                    }},
                },
            }) or d)
            # Readiness MUST bypass 15s cache (`fresh=True`) and immediately surface the warn check!
            rep4 = readiness.run_readiness(self._ctx(app4), categories=["enforcement"])
            ext4 = [c for c in rep4["cross_project"] if c["id"] == "enforcement.external_deny_changes"]
            self.assertEqual(len(ext4), 1, rep4["cross_project"])
            self.assertEqual(ext4[0]["status"], "warn")


if __name__ == "__main__":
    unittest.main()
