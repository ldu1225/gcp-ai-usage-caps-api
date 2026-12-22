"""1.9.0 randomized state machine for P1, P2, P3, P7 and P8.

Random sequences of usage, policy, rule, group, block, protection, project cap and batch changes run in three attachment
modes, with injected IAM failures (429, 409, 500, 503, on reads and writes) and crashes right after an IAM write.

- P1, P7/P8 (with P2: explicit_only means default caps are no reason): checked on every IAM write (`watch`).
- A write without the confirmation flag never adds a denial the documents allow for a service account; judged by the
  test's own reading of the documents (`allowed_denials`), not by the code that asks.
- After the faults end and the runs settle: nothing is left that no record allows, somebody who must be denied by a
  plain blocking rule is denied, and another run writes nothing.
- P3: a determinate preview of "no change" names exactly the identities the next run newly denies and releases."""

from __future__ import annotations

import os
import random
import unittest

from tests.unit.sa_caps_support import (AGENT, AGY, ALICE, APP, BATCH, BOB, COMPUTE, CONSOLE, HUB, PLATFORM, RUNTIME,
                                        TEAM, WORKFORCE, Env, allowed_denials, check_invariants, watch)
from tests.unit.support import make_vertex_entry
from usage_caps_api import identity
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import caps, groups, policy_preview, spend_caps, user_model_rules

SEEDS = int(os.environ.get("CAPS_FUZZ_SEEDS", "45"))
FIRST = int(os.environ.get("CAPS_FUZZ_FIRST", "0"))
STEPS = 28
WHO = [ALICE, BOB, WORKFORCE, APP, BATCH, COMPUTE, CONSOLE, RUNTIME, AGENT]
FAULTS = [("rate_limited", 429), ("conflict", 409), ("unavailable", 503), ("error", 500)]


class Crash(BaseException):
    """The process dies here; nothing after this line of the run happens."""


class Machine:
    def __init__(self, seed: int):
        rng = self.rng = random.Random(seed)
        self.env = Env(mode=rng.choice(["auto", "auto", "auto", "manual"]),
                       attachment=rng.choice(["projects", "org"]), sharded=rng.random() < 0.34)
        self.violations = watch(self.env)
        self.checked = self.env.gcp.on_write
        self.log: list = []
        self.crash_after = None
        self.previews = 0
        self.confirmed = False
        self.env.gcp.on_write = self.on_write

    def on_write(self):
        self.checked()
        if self.crash_after is not None:
            self.crash_after -= 1
            if self.crash_after <= 0:
                self.crash_after = None
                raise Crash()

    # -- random parts ------------------------------------------------------
    def amounts(self) -> dict:
        rng = self.rng
        out = {rng.choice(["cost_cap", "request_cap"]): rng.choice([1, 2, 3])}
        if rng.random() < 0.6:
            out["on_limit"] = rng.choice(["notify", "review", "block", "block"])
        return out

    def limit(self) -> dict:
        rng = self.rng
        body = dict({"type": "limit"}, **self.amounts())
        if rng.random() < 0.3:
            body["service_caps"] = {rng.choice([AGY, PLATFORM]): self.amounts()}
        if rng.random() < 0.3:
            body["project_caps"] = {rng.choice([HUB, TEAM]): self.amounts()}
        if rng.random() < 0.2:
            body["metered_services"] = [rng.choice([AGY, PLATFORM])]
        if rng.random() < 0.3:
            body["services"] = [rng.choice([AGY, PLATFORM])]
        return body

    def confirm(self, body: dict) -> dict:
        self.confirmed = self.rng.random() < 0.7
        return dict(body, confirm_service_account_impact=True) if self.confirmed else body

    def step(self):
        rng, env = self.rng, self.env
        kind = rng.choice(["use"] * 6 + ["policy", "rule", "rule", "rule", "unrule", "block", "unblock", "group", "member",
                                         "group_rule", "group_block", "group_unblock", "protect", "unprotect", "project",
                                         "unproject", "event", "model", "preview", "enforce", "enforce", "enforce"])
        who, gid = rng.choice(WHO), rng.choice(["g1", "g2"])
        self.log.append((kind, who, gid))
        self.confirmed = kind in ("model", "event", "enforce", "preview")    # these create blocks from confirmed rules
        if kind == "use":
            env.use(who, requests=rng.randint(1, 4), project=rng.choice([HUB, TEAM]), service=rng.choice([AGY, PLATFORM]))
        elif kind == "policy":
            body = rng.choice([
                {"cost_cap": rng.choice([0, 1, 2])}, {"request_cap": rng.choice([0, 2, 4])},
                {"service_account_caps": rng.choice(["inherit", "explicit_only", "explicit_only"])},
                {"enforcement_mode": rng.choice(["auto", "manual"])},
                {"default_block_services": rng.choice([[AGY], [PLATFORM], [AGY, PLATFORM]])},
                {"project_defaults": {rng.choice([HUB, TEAM]): {"request_cap": rng.choice([1, 3])}}},
                {"block_batch_prediction": rng.random() < 0.5}])
            caps.update_policy(env.ctx(self.confirm(body)))
        elif kind == "rule":
            body = rng.choice([self.limit(), self.limit(), self.limit(), {"type": "allow"}, {"type": "block"}])
            caps.put_user_cap(env.ctx(self.confirm(body), email=who))
        elif kind == "unrule":
            caps.delete_user_cap(env.ctx(email=who))
        elif kind == "block":
            body = {"reason": "x"}
            if rng.random() < 0.4:
                body["projects"] = [rng.choice([HUB, TEAM])]
            caps.block_user(env.ctx(self.confirm(body), email=who))
        elif kind == "unblock":
            caps.unblock_user(env.ctx({}, email=who))
        elif kind == "group":
            groups.create_group(env.ctx({"id": gid, "members": sorted(rng.sample(WHO, 4)), "priority": rng.choice([5, 50])}))
        elif kind == "member":
            groups.update_members(env.ctx(self.confirm({rng.choice(["add", "remove"]): [who]}), group_id=gid))
        elif kind == "group_rule":
            body = dict(self.limit(), pool=rng.choice(["shared", "per_member"]),
                        service_account_action=rng.choice(["notify", "skip", "block", "block"]))
            groups.put_group_cap(env.ctx(self.confirm(body), group_id=gid))
        elif kind == "group_block":
            groups.block_group(env.ctx(self.confirm({"reason": "x", "service_account_action": rng.choice(
                ["notify", "block"])}), group_id=gid))
        elif kind == "group_unblock":
            groups.unblock_group(env.ctx({}, group_id=gid))
        elif kind == "protect":
            env.protect(rng.choice([CONSOLE, APP]))
        elif kind == "unprotect":
            env.unprotect(rng.choice([CONSOLE, APP]), **self.confirm({}))
        elif kind == "project":
            spend_caps.put_project_cap(env.ctx(self.confirm({"amount": rng.choice([1, 50]), "action": "hard_cap"}),
                                               project_id=rng.choice([HUB, TEAM])))
        elif kind == "unproject":
            spend_caps.delete_project_cap(env.ctx(project_id=rng.choice([HUB, TEAM])))
        elif kind == "event":
            env.seq += 1
            env.event(make_vertex_entry(insert_id="v%d" % env.seq, prompt=100_000, cand=20_000,
                                        **{"principal" if identity.is_service_account(who) else "user": who}))
        elif kind == "model":
            user_model_rules.put_user_rule(env.ctx(self.confirm({
                "mode": "deny_list", "models": ["gemini-test-pro"], "on_violation": "block_service",
                "block_services": [PLATFORM]}), email=who))
            user_model_rules.evaluate_all(env.ctx(), dry_run=False)
        elif kind == "preview":
            self.compare_preview()
        else:
            env.enforce()

    # -- checks ------------------------------------------------------------
    def compare_preview(self):
        """P3 for "no change": without faults, the next run does what the preview says."""
        env = self.env
        env.gcp.fail, self.crash_after = None, None
        out = policy_preview.preview_handler(env.ctx({}))
        if not out["determinate"]:
            return
        before = env.denied_pairs()
        env.enforce()
        after = env.denied_pairs()
        said = {(r["email"], p, s) for key in ("would_suspend", "would_extend") for r in out[key]
                if r.get("effect") == "denied_next_run" and r["action"] != "model_rule"
                for p in (r["projects"] if r["scope"] == "projects" else (HUB, TEAM))
                for s in (r["added_services"] if key == "would_extend" and r["added_services"] else r["services"])}
        added, removed = after - before, before - after
        if not added <= said:
            raise AssertionError("P3: the run denied what the preview did not name: %s" % sorted(added - said))
        if {e for e, _p, _s in said} - {e for e, _p, _s in after}:
            raise AssertionError("P3: the preview named somebody the run did not deny: %s"
                                 % sorted({e for e, _p, _s in said} - {e for e, _p, _s in after}))
        released = {r["email"] for r in out["would_restore"]}
        if {e for e, _p, _s in removed} - released - {r["email"] for r in out["would_extend"]}:
            raise AssertionError("P3: released without being named: %s" % sorted({e for e, _p, _s in removed} - released))
        self.previews += 1

    def settle(self):
        env = self.env
        env.gcp.fail, self.crash_after = None, None
        for _ in range(3):
            env.enforce()
        writes = env.gcp.writes
        env.enforce()
        if env.gcp.writes != writes:
            raise AssertionError("a settled state must not cause IAM writes")
        check_invariants(env, "after settling")
        doc, _ = env.store.load("user_caps")
        rows, denied = env.rows(), env.denied()
        for email, rule in (doc.get("rules") or {}).items():
            row = rows.get(email)
            if row is None or row["protected"]:
                continue
            need = float(rule.get("request_cap") or 0)
            plain = {"service_caps", "project_caps", "metered_services"}
            if rule.get("type") == "limit" and rule.get("on_limit") == "block" and need and \
                    not any(rule.get(k) for k in plain) and row["usage"]["requests"] >= need and email not in denied:
                raise AssertionError("%s is over an amount that blocks and is not denied" % email)
        for email in (doc.get("blocks") or {}):
            if email in rows and not rows[email]["protected"] and email not in denied and \
                    (rows[email].get("rule") or {}).get("type") != "allow":
                raise AssertionError("%s has a block and is not denied" % email)

    def run(self):
        rng, env = self.rng, self.env
        for _ in range(STEPS):
            faulty = rng.random() < 0.25
            if faulty:
                kind, status = rng.choice(FAULTS)
                chance, reads = rng.choice([0.3, 1.0]), rng.random() < 0.3
                env.gcp.fail = lambda method, _u, k=kind, s=status, c=chance, r=reads: (
                    GcpError(k, s, "injected") if (method != "GET" or r) and rng.random() < c else None)
            elif rng.random() < 0.1:
                self.crash_after = rng.randint(1, 3)
            before = {em: allowed_denials(env, em) for em in WHO if identity.is_service_account(em)}
            try:
                self.step()
            except (ApiError, GcpError) as err:
                self.log.append(("refused", getattr(err, "code", None) or err.kind))
            except Crash:
                self.log.append(("crash",))
            env.gcp.fail, self.crash_after = None, None
            grown = {em: allowed_denials(env, em) - old for em, old in before.items() if allowed_denials(env, em) - old}
            if grown and not self.confirmed:
                raise AssertionError("P7: nobody was asked, but these can be denied more now: %s" % grown)
        self.settle()


class RandomizedTests(unittest.TestCase):
    def test_state_machine(self):
        previews = denied_accounts = 0
        for seed in range(FIRST, FIRST + SEEDS):
            with self.subTest(seed=seed):
                machine = Machine(seed)
                try:
                    machine.run()
                    self.assertEqual(machine.violations, [])
                except AssertionError as err:
                    raise AssertionError("seed %d: %s\n%s" % (seed, err, machine.log)) from err
                finally:
                    machine.env.close()
                previews += machine.previews
                denied_accounts += sum(1 for e in machine.env.denied() if e and identity.is_service_account(e))
        if SEEDS >= 40:
            self.assertGreater(previews, 5, "P3 must really be compared")
            self.assertGreater(denied_accounts, 5, "service accounts must be denied in some of the runs")


if __name__ == "__main__":
    unittest.main()
