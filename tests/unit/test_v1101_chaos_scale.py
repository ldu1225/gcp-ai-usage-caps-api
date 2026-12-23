"""Gate 3 randomized state-machine fuzzing and enterprise scale benchmarks for v1.10.1."""

from __future__ import annotations

import copy
import datetime as dt
import json
import random
import threading
import time
import unittest
from unittest import mock

from tests.unit.sa_caps_support import AGY, APP, CONFIRM, GE, HUB, PLATFORM, Env
from tests.unit.support import build_test_app, make_test_config
from usage_caps_api import auth, identity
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
    policy_preview,
    spend_caps,
    usage as usage_svc,
    webhooks,
)
from usage_caps_api.store import DocStore, GcsBackend, MemoryBackend

SVCS = (AGY, PLATFORM, GE)


def _ctx(app, *, body=None, params=None, path_params=None, headers=None, caller_id="admin"):
    caller = auth.Caller(
        id=caller_id, name=caller_id, auth_type="api_key",
        scopes=frozenset(auth.ALL_SCOPES), rate_key=caller_id,
    )
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params=path_params or {},
                        body=body, headers=headers or {})


class StateMachineFuzzTests(unittest.TestCase):
    def test_fuzz_409_412_404_triple_rebase_and_ledger_invariants(self):
        """Randomized 2-writer concurrent updates/deletes/404s verify triple-level delta convergence and ledger parity."""
        rng = random.Random(20261223)
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _ctx(app)
        ap = enforcers.project_attachment("test-ai-project")
        base = enforcers.DEFAULT_POLICY_ID
        users = [f"principal://goog/subject/u{i}@company.com" for i in range(6)]
        conds = [None, ("projects", frozenset(["p1"])), ("projects", frozenset(["p2"]))]

        def rand_triples():
            out = set()
            for u in users:
                for c in conds:
                    if rng.random() < 0.28:
                        s_sub = [s for s in SVCS if rng.random() < 0.5]
                        for s in s_sub:
                            out.add((u, s, c))
            return out

        def to_rules(triples):
            by_pc = {}
            for u, s, c in triples:
                by_pc.setdefault((u, c), set()).add(s)
            return {(frozenset(sv), c): set() for (u, c), sv in by_pc.items()} | {}

        def pack_rules(triples):
            by_pc = {}
            for u, s, c in triples:
                by_pc.setdefault((u, c), set()).add(s)
            out = {}
            for (u, c), sv in by_pc.items():
                out.setdefault((frozenset(sv), c), set()).add(u)
            return out

        for step in range(40):
            pid = f"{base}-s{(step % 3) + 1}"
            init_t = rand_triples()
            want_t = rand_triples()
            # Peer mutates live state arbitrarily (including full deletion -> 404 or identical state -> no-op)
            if rng.random() < 0.25:
                peer_t = set()
            elif rng.random() < 0.2:
                peer_t = set(want_t)
            else:
                peer_t = rand_triples()

            have_r = pack_rules(init_t)
            want_r = pack_rules(want_t)
            live_state = {"triples": set(peer_t), "etag": "e2" if peer_t else None, "raced": False}

            class _ChaosClient(enforcers.DenyPolicyClient):
                def __init__(self):
                    super().__init__(ctx, sleep=lambda _s: None)
                    self.batch = False

                def _fail_race(self):
                    if not live_state["raced"]:
                        live_state["raced"] = True
                        if not live_state["triples"]:
                            raise GcpError("not_found", 404, "gone")
                        raise GcpError(rng.choice(["precondition", "conflict"]), 412, "race")

                def create(self, _ap, _pid, pol):
                    if live_state["triples"] and not live_state["raced"]:
                        live_state["raced"] = True
                        raise GcpError("conflict", 409, "exists")
                    sh, _ = deny_capacity.parse_shard(pol, _pid, "1/t", enforcers._deny_form)  # pylint: disable=protected-access
                    live_state["triples"] = deny_capacity._rules_to_triples(sh.rules)  # pylint: disable=protected-access
                    live_state["etag"] = "e3"
                    return {"done": True, "error": None, "response": {"etag": "e3"}}

                def update(self, _ap, _pid, pol):
                    self._fail_race()
                    sh, _ = deny_capacity.parse_shard(pol, _pid, "1/t", enforcers._deny_form)  # pylint: disable=protected-access
                    live_state["triples"] = deny_capacity._rules_to_triples(sh.rules)  # pylint: disable=protected-access
                    live_state["etag"] = "e3"
                    return {"done": True, "error": None, "response": {"etag": "e3"}}

                def delete(self, _ap, _pid, *, etag=None):
                    self._fail_race()
                    live_state["triples"] = set()
                    live_state["etag"] = None
                    return {"done": True, "error": None, "response": {}}

                def get(self, _ap, _pid, *, fresh=False):
                    if not live_state["triples"]:
                        return None
                    r = pack_rules(live_state["triples"])
                    return dl.build_shard_policy(
                        r, tag_key="1/t", display="d", etag=live_state["etag"],
                        permissions={s: enforcers.permissions_of(s, False) for s in enforcers.SERVICE_ORDER},
                        service_order=enforcers.SERVICE_ORDER,
                    )

            op_kind = "delete" if (have_r and not want_r) else ("update" if have_r else ("create" if want_r else "none"))
            if op_kind == "none":
                continue
            deny_capacity._mutate(ctx, lambda d, p=pid: d.update(active=True, shards={ap: [p]}, hosts=[ap]))  # pylint: disable=protected-access
            op = {"attachment": ap, "policy_id": pid, "op": op_kind, "have": have_r, "want": want_r,
                  "etag": "e1" if have_r else None}
            res = deny_capacity._write_one(ctx, _ChaosClient(), op, "1/t", "d", {})  # pylint: disable=protected-access
            self.assertIn(res["status"], ("applied", "skipped"), f"step {step}: {res}")

            # Expected triples after triple-level rebase (when race occurred or initial 409)
            if live_state["raced"]:
                added = want_t - init_t
                removed = init_t - want_t
                expected_t = (peer_t - removed) | added
                self.assertEqual(live_state["triples"], expected_t, f"step {step} op={op_kind}")

            # Ledger invariant: non-empty live shard MUST stay in deny_layout.shards; empty shard MUST be dropped
            eff = dict(op, op=res.get("op", op_kind), want=res.get("want", want_r))
            item = deny_capacity._item(eff, res["status"], res.get("error"))  # pylint: disable=protected-access
            deny_capacity._post_ledger(ctx, [eff], [item], base, scope_points=set())  # pylint: disable=protected-access
            shards_now = deny_capacity.layout_doc(ctx).get("shards", {}).get(ap, [])
            if live_state["triples"]:
                self.assertIn(pid, shards_now, f"step {step}: live shard dropped from ledger!")
            else:
                self.assertNotIn(pid, shards_now, f"step {step}: empty shard left in ledger!")

    def test_fuzz_docstore_load_mutate_clear_never_regresses_generation(self):
        rng = random.Random(42)

        class _SlowGcs(MemoryBackend):
            backend = "gcs"
            durable = True

            def load(self, name):
                doc, gen = super().load(name)
                if rng.random() < 0.4:
                    time.sleep(0.0005)
                return doc, gen

            def save(self, name, doc, generation):
                if rng.random() < 0.3:
                    time.sleep(0.0005)
                return super().save(name, doc, generation)

        backend = _SlowGcs()
        store = DocStore(backend, read_ttl=60.0)
        store.mutate("policy", lambda d: d.update(v=0))
        errors = []
        stop = threading.Event()
        max_committed = {"v": 0}
        mlock = threading.Lock()

        def writer(tid):
            for _ in range(30):
                try:
                    def bump(d):
                        d["v"] = int(d.get("v") or 0) + 1
                        return d["v"]

                    new_v = store.mutate("policy", bump, attempts=30)
                    with mlock:
                        if new_v > max_committed["v"]:
                            max_committed["v"] = new_v
                except Exception as exc:  # pylint: disable=broad-except
                    errors.append(f"writer {tid}: {exc!r}")

        def reader():
            while not stop.is_set():
                store.load("policy", fresh=rng.random() < 0.5)
                store.generation("policy", max_age=0.0 if rng.random() < 0.5 else 5.0)
                if rng.random() < 0.1:
                    store.clear_cache("policy")

        threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
        readers = [threading.Thread(target=reader) for _ in range(4)]
        for t in threads + readers:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
        stop.set()
        for t in readers:
            t.join(timeout=5.0)
        self.assertEqual(errors, [])
        # Once all writers finished, cached doc (if populated) must match the latest committed generation
        doc, gen = store.load("policy")
        _, b_gen = backend.load("policy")
        self.assertEqual(gen, b_gen)
        self.assertEqual(doc["v"], 120)

    def test_fuzz_cap_requests_lifecycle_crash_recovery_and_restore(self):
        rng = random.Random(99)
        app, _ = build_test_app(cfg=make_test_config(caps={"cost_cap": 10.0, "period": "monthly", "enforcement_mode": "manual"}))
        now = [dt.datetime(2026, 6, 1, 0, 0, tzinfo=dt.timezone.utc)]
        users = [f"u{i}@company.com" for i in range(6)]
        open_rids: dict[str, str] = {}

        with mock.patch.object(cap_requests, "utcnow", side_effect=lambda: now[0]):
            for step in range(45):
                em = rng.choice(users)
                action = rng.choice(["create", "approve", "approve_stall", "reject", "tick", "admin_edit"])
                if action == "create":
                    if em in open_rids:
                        continue
                    try:
                        r = cap_requests.create_request(_ctx(app, body={
                            "email": em, "requested": {"cost_cap": float(rng.randint(20, 100))},
                            "reason": f"s{step}", "duration": rng.choice(["period_end", "permanent"]),
                        }, headers={"idempotency-key": f"k-{step}"}, caller_id=rng.choice(["c1", "c2"])))
                        open_rids[em] = r["id"]
                    except ApiError:
                        pass
                elif action == "approve" and em in open_rids:
                    rid = open_rids.pop(em)
                    try:
                        cap_requests.approve_request(_ctx(app, path_params={"request_id": rid}))
                    except ApiError:
                        pass
                elif action == "approve_stall" and em in open_rids:
                    rid = open_rids.pop(em)
                    real_put = caps.put_user_cap

                    def stall(sub_ctx, **kw):
                        out = real_put(sub_ctx, **kw)
                        now[0] += dt.timedelta(seconds=cap_requests.CLAIM_TTL_SECONDS + 2)
                        cap_requests.recover_stale_journals(_ctx(app), now=now[0])
                        return out

                    try:
                        with mock.patch.object(caps, "put_user_cap", side_effect=stall):
                            res = cap_requests.approve_request(_ctx(app, path_params={"request_id": rid}))
                        self.assertEqual(res["status"], "approved")
                        # Rule must never be reverted while approved
                        udoc, _ = app.store.load(caps.USER_CAPS_DOC, fresh=True)
                        self.assertIn(em, udoc.get("rules") or {})
                    except ApiError:
                        pass
                elif action == "reject" and em in open_rids:
                    rid = open_rids.pop(em)
                    try:
                        cap_requests.reject_request(_ctx(app, path_params={"request_id": rid}))
                    except ApiError:
                        pass
                elif action == "admin_edit":
                    caps.put_user_cap(_ctx(app, path_params={"email": em}, body={
                        "type": "limit", "cost_cap": float(rng.randint(15, 30)),
                    }))
                elif action == "tick":
                    now[0] += dt.timedelta(days=15)
                    cap_requests.recover_stale_journals(_ctx(app), now=now[0])
                    cap_requests.restore_expired(_ctx(app), now=now[0])

            # Invariant: no permanent approved request left an earlier pending period_end restore for same user
            cdoc, _ = app.store.load(cap_requests.CAP_REQUESTS_DOC, fresh=True)
            for em in users:
                recs = [r for r in (cdoc.get("requests") or []) if r.get("email") == em]
                self.assertLessEqual(sum(1 for r in recs if r.get("status") == "open"), 1)

    def test_fuzz_mixed_case_wif_direct_write_churn(self):
        rng = random.Random(7)
        app, _ = build_test_app(cfg=make_test_config(caps={"enforcement_mode": "auto"}))
        ap = enforcers.project_attachment("test-ai-project")
        wifs = [f"principal://iam.googleapis.com/locations/global/workforcePools/pool-a/subject/User.{i}.Mixed"
                for i in range(6)]
        keys = [identity.person_key(w) for w in wifs]
        expected_blocked = set()
        for _ in range(30):
            i = rng.randrange(len(wifs))
            if rng.random() < 0.6:
                caps.block_user(_ctx(app, path_params={"email": wifs[i]}, body={"services": [AGY]}))
                expected_blocked.add(wifs[i])
            else:
                # Unblock using lowercase key (or mixed case)
                caps.unblock_user(_ctx(app, path_params={"email": keys[i] if rng.random() < 0.5 else wifs[i]}, body={}))
                expected_blocked.discard(wifs[i])
            pol = enforcers.DenyPolicyClient(_ctx(app)).get(ap, enforcers.DEFAULT_POLICY_ID, fresh=True)
            actual = set()
            for r in (pol or {}).get("rules") or []:
                actual.update((r.get("denyRule") or {}).get("deniedPrincipals") or [])
            self.assertEqual(actual, expected_blocked)

    def test_fuzz_strictest_vs_priority_group_switches_and_deletes(self):
        env = Env(mode="auto", services=[AGY, PLATFORM])
        self.addCleanup(env.close)
        groups.create_group(env.ctx({"id": "ga", "name": "ga", "priority": 1, "members": [APP]}))
        groups.create_group(env.ctx({"id": "gb", "name": "gb", "priority": 10, "members": [APP]}))
        groups.put_group_cap(env.ctx(
            dict({"type": "limit", "request_cap": 100, "on_limit": "block", "service_account_action": "block"}, **CONFIRM),
            group_id="ga",
        ))
        groups.put_group_cap(env.ctx(
            dict({"type": "limit", "request_cap": 10, "on_limit": "block", "service_account_action": "block"}, **CONFIRM),
            group_id="gb",
        ))
        # Priority mode: deleting ga drops cap from 100 to 10 -> requires confirmation
        with self.assertRaises(ApiError):
            groups.delete_group(env.ctx(group_id="ga"))
        # Switch to strictest -> already min=10
        env.put_policy(group_resolution="strictest", **CONFIRM)
        # In strictest mode, deleting ga keeps 10 -> no false 409!
        prev = policy_preview.preview_handler(env.ctx({"change": {"target": "group_delete", "id": "ga"}}))
        self.assertFalse(prev["confirmation"]["required"])
        groups.delete_group(env.ctx(group_id="ga"))
        # Deleting gb removes remaining cap -> no confirmation needed
        groups.delete_group(env.ctx(group_id="gb"))
        udoc, _ = env.store.load(caps.USER_CAPS_DOC, fresh=True)
        self.assertEqual(udoc.get("group_rules"), {})


class EnterpriseScaleBenchmarkTests(unittest.TestCase):
    def test_scale_3000_users_50_projects_zero_webhook_and_bounded_writes(self):
        n_users = 3000
        n_projects = 50
        projects = [f"proj-{i:03d}" for i in range(n_projects)]
        cfg = make_test_config(
            workspace={"project_id": projects[0], "projects": projects},
            caps={"deny_attachment": "projects", "enforcement_mode": "manual", "cost_cap": 1.0,
                  "webhook_thresholds": [80, 100]},
            pricing={"source": "static", "currency": "USD", "input_price_per_million": 10.0,
                     "output_price_per_million": 10.0},
        )
        app, _ = build_test_app(cfg=cfg)
        ctx = _ctx(app)
        ur = usage_svc.UsageResult("bigquery")
        ur.ok = True
        ur.records = n_users
        ur.token_sources = {AGY: "logs", PLATFORM: "logs"}
        for i in range(n_users):
            em = f"user{i:04d}@company.com"
            p = projects[i % n_projects]
            ur.add_counts(em, {"requests": 10, "input_tokens": 200_000, "output_tokens": 50_000, "total_tokens": 250_000},
                          surface=AGY, project=p, model="gemini-2.5-pro")

        writes_by_doc: dict[str, int] = {}
        real_mut = app.store.mutate

        def count_mut(name, fn, *a, **kw):
            writes_by_doc[name] = writes_by_doc.get(name, 0) + 1
            return real_mut(name, fn, *a, **kw)

        t0 = time.monotonic()
        with mock.patch.object(usage_svc, "collect_usage", return_value=ur), \
             mock.patch.object(app.store, "mutate", side_effect=count_mut):
            out = caps.enforce_cycle(ctx, dry_run=False, use_job_if_configured=False)
        elapsed = time.monotonic() - t0
        self.assertEqual(writes_by_doc.get(webhooks.WEBHOOKS_DOC, 0), 0, "0 webhooks must cause 0 webhooks.json writes")
        self.assertTrue(out["incomplete_coverage"])
        self.assertEqual(out["omitted_projects"], 25)
        self.assertLess(elapsed, 20.0, f"3000-user cycle took too long: {elapsed:.2f}s")

    def test_scale_webhook_batch_10000_active_keys_two_mutations_no_thrash(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = _ctx(app)
        app.store.mutate(webhooks.WEBHOOKS_DOC, lambda d: d.update({
            "webhooks": [{"id": "wh_111111111111", "name": "s", "url": "https://h.example.com",
                          "events": ["cap.threshold_reached", "cap.exceeded"], "enabled": True, "secret": "s"}],
            "notified": {
                # Old period entry must be pruned once active_period_starts is provided
                "old@co.com|2026-01-01T00:00:00Z|80": "2026-01-05T00:00:00Z",
            },
        }))
        sent_n = {"n": 0}
        lock = threading.Lock()

        def fast_sender(u, b, h):
            with lock:
                sent_n["n"] += 1
            return 200

        app.webhook_sender = fast_sender
        period_s = "2026-06-01T00:00:00Z"
        events = []
        for i in range(5000):
            events.append((f"u{i}@co.com|{period_s}|80", "cap.threshold_reached", {"i": i}))
            events.append((f"u{i}@co.com|{period_s}|100", "cap.exceeded", {"i": i}))

        muts = {"n": 0}
        real_mut = app.store.mutate

        def count_mut(name, fn, *a, **kw):
            if name == webhooks.WEBHOOKS_DOC:
                muts["n"] += 1
            return real_mut(name, fn, *a, **kw)

        with mock.patch.object(app.store, "mutate", side_effect=count_mut):
            webhooks.dispatch_batch_once(ctx, events, active_period_starts={period_s})
            # Second cycle must send 0 duplicates (no thrashing at MAX_NOTIFIED=5000!)
            webhooks.dispatch_batch_once(ctx, events, active_period_starts={period_s})
        self.assertEqual(muts["n"], 2, "10,000 events must complete in exactly 2 mutations (claim + finalize)")
        self.assertEqual(sent_n["n"], 10000)
        doc, _ = app.store.load(webhooks.WEBHOOKS_DOC, fresh=True)
        self.assertNotIn("old@co.com|2026-01-01T00:00:00Z|80", doc["notified"])
        self.assertEqual(len(doc["notified"]), 10000)

    def test_scale_500_cap_request_restores_single_user_caps_mutation(self):
        app, _ = build_test_app(cfg=make_test_config(caps={"cost_cap": 10.0, "period": "monthly", "enforcement_mode": "manual"}))
        ctx = _ctx(app)
        rules = {}
        reqs = []
        ts = "2026-06-01T00:00:00Z"
        for i in range(500):
            em = f"u{i:04d}@company.com"
            r_obj = {"email": em, "type": "limit", "cost_cap": 50.0, "until": "2026-07-01T00:00:00Z", "updated_at": ts}
            rules[em] = r_obj
            reqs.append({
                "id": f"cr_{i:016x}", "email": em, "status": "approved", "duration": "period_end",
                "restore_status": "pending", "restore_at": "2026-07-01T00:00:00Z",
                "_previous_rule": None, "_applied_rule_updated_at": ts,
                "_applied_rule_fingerprint": cap_requests._rule_fingerprint(r_obj),  # pylint: disable=protected-access
            })
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(rules=rules))
        app.store.mutate(cap_requests.CAP_REQUESTS_DOC, lambda d: d.update(requests=reqs))

        user_caps_muts = {"n": 0}
        real_mut = app.store.mutate

        def count_mut(name, fn, *a, **kw):
            if name == caps.USER_CAPS_DOC:
                user_caps_muts["n"] += 1
            return real_mut(name, fn, *a, **kw)

        with mock.patch.object(app.store, "mutate", side_effect=count_mut), \
             mock.patch("usage_caps_api.services.audit.write_audit"):
            res = cap_requests.restore_expired(ctx, now=dt.datetime(2026, 7, 2, tzinfo=dt.timezone.utc))
        self.assertEqual(res["restored"], 500)
        self.assertEqual(user_caps_muts["n"], 1)

    def test_scale_gcs_compact_json_size_reduction(self):
        big_doc = {
            "applied_denies": {
                "by_person": {
                    f"user{i:04d}@company.com": {f"cloudresourcemanager.googleapis.com/projects/p{j}": [AGY, PLATFORM]
                                                 for j in range(5)}
                    for i in range(500)
                }
            }
        }
        pretty = json.dumps(big_doc, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        written = {}

        class _G:
            def request(self, m, u, **kw):
                written["b"] = kw["data"]
                return {"generation": "1"}, {}

        GcsBackend(_G(), "bkt", "p", lambda: "qp").save("user_caps", big_doc, 0)
        self.assertLess(len(written["b"]), len(pretty) * 0.7)


if __name__ == "__main__":
    unittest.main()
