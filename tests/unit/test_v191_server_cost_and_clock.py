"""Shared WTU reset clock, Google-reported cost per log row and failed calls (offline)."""

from __future__ import annotations

import base64
import datetime as dt
import json
import random
import unittest
from unittest import mock

from tests.unit.support import LiveTestServer, build_test_app, make_inference_entry
from tests.unit.test_groups import HUB, _GroupBase
from tests.unit.test_wtu import ADMIN, POOL, PREFIX, WtuTestBase, _series
from usage_caps_api import auth
from usage_caps_api.httpkit import iso_z
from usage_caps_api.services import base, pricing, usage, usage_events, usage_facts, wtu

UTC = dt.timezone.utc
HOUR = dt.timedelta(hours=1)
WEEK = dt.timedelta(days=7)
T0 = dt.datetime(2026, 12, 16, 5, 0, tzinfo=UTC)          # Wed 14:00 KST
MODEL = "gemini-4-argon"
RATES = {"input": 4.0, "cached": 0.2, "output": 20.0, "source": "official_sku"}
LIST_COST = (12009 - 9748) * 4e-6 + 9748 * 0.2e-6 + 178 * 20e-6


def price(currency="USD", fx=None, **kw):
    scale = (fx or {}).get("rate", 1.0)
    rates = {k: v * scale if isinstance(v, float) else v for k, v in RATES.items()}
    return pricing.Pricing(currency=currency, table=pricing.PriceTable(currency=currency, prices={MODEL: rates}, fx=fx), **kw)


def row(usd=None, wtu_=None, status="OK", tokens=True, user="alice@company.com", quota="REGULAR_QUOTA", iid="a1"):
    meta = {}
    if status is not None:
        meta["status"] = status
    if quota:
        meta["quotaType"] = quota
    if tokens:
        meta.update(promptTokenCount="12009", cachedContentTokenCount="9748", candidatesTokenCount="70",
                    thoughtsTokenCount="108", totalTokenCount="12187")
    if usd is not None:
        meta["estimatedPaygCostUsd"] = usd
    if wtu_ is not None:
        meta["quotaUnitsConsumedWtu"] = str(wtu_)
    return {"logName": "projects/test-ai-project/logs/businessaicode.googleapis.com%2Finference_response",
            "insertId": iid, "timestamp": "2026-12-21T04:38:41Z",
            "labels": {"user_id": user, "model_id": MODEL}, "jsonPayload": {"metadata": meta}}


def result(*rows):
    res = usage.UsageResult("logging")
    for e in rows:
        it = usage.parse_agy_entry(e, 200000)
        res.add_counts(it["person"], it["counts"], surface="antigravity", project="test-ai-project", model=it["model"],
                       ts=it["ts"])
    return res


class ClockTests(WtuTestBase):
    """Everybody's cap resets with the main window: side windows never move it."""

    def set_state(self, projects):
        self.app.store.mutate("wtu_state", lambda d: d.update(projects=projects))

    def run_clock(self, windows, hours, *, start=2, project="test-ai-project"):
        self.set_state({})
        self.pool_windows = [(T0 + o * HOUR, [(T0 + (max(o, 0) + 1) * HOUR, u)]) for o, u in windows]
        seen = []
        for h in range(start, hours):
            now = T0 + h * HOUR
            wtu.monitor(self.ctx(), now=now)
            w = wtu.cycle_window(self.ctx(), {"period": "wtu_cycle"}, now, fallback=dict)
            if not seen or seen[-1][1] != w["start"]:
                seen.append((h, w["start"], w["next_reset"]))
        return seen

    def test_side_windows_never_move_the_shared_reset(self):
        expected = [(30, T0, T0 + WEEK), (168, T0 + WEEK, T0 + 2 * WEEK)]
        for name, extra in (("none", []), ("after", [(28, 50)]), ("before", [(-28, 50)]),
                            ("both", [(-28, 50), (3, 50), (40, 50), (150, 50)])):
            with self.subTest(name):
                self.assertEqual(self.run_clock([(0, 300000)] + extra, 24 * 9, start=30), expected)

    def test_new_main_window_takes_over_only_after_the_old_one_ended(self):
        seen = self.run_clock([(0, 300000), (28, 200000), (170, 250000)], 24 * 9, start=30)
        self.assertEqual(seen[0][1], T0)
        self.assertEqual(seen[1][:2], (168, T0 + WEEK))                  # rolled: nothing real started yet
        self.assertEqual(seen[2][1], T0 + 170 * HOUR)                    # the pool's real new window
        self.assertEqual(len(seen), 3)

    def test_cycles_never_run_backwards_whatever_windows_appear(self):
        rnd = random.Random(191)
        for case in range(25):
            wins, t = [], 0
            while t < 24 * 21:                                           # three consecutive real cycles + noise
                wins.append((t, rnd.randint(100000, 900000)))
                t += 168 + rnd.randint(0, 30)
            wins += [(rnd.randint(-24, 24 * 21), rnd.randint(1, 900)) for _ in range(rnd.randint(0, 12))]
            seen = self.run_clock(sorted(wins), 24 * 21, start=2)
            starts = [s for _, s, _ in seen]
            real = {T0 + o * HOUR for o, u in wins if u >= 100000}
            with self.subTest(case=case, wins=sorted(wins)):
                self.assertEqual(starts, sorted(starts))
                for h, s, reset in seen:
                    self.assertEqual(reset - s, WEEK)
                    self.assertTrue(s in real or s - WEEK in real or h <= 3, "clock on a side window")

    def test_legacy_state_that_holds_a_side_window_is_not_trusted(self):
        self.pool_windows = [(T0 - 28 * HOUR, [(T0, 50)]), (T0, [(T0 + HOUR, 300000)])]
        self.set_state({"test-ai-project": {"pools": {"plus|global": {
            "edition": "plus", "location": "global", "window_start": iso_z(T0 - 28 * HOUR)}}}})
        w = wtu.cycle_window(self.ctx(), {"period": "wtu_cycle"}, T0 + 30 * HOUR, fallback=dict)
        self.assertEqual(w["start"], T0)

    def test_side_pool_in_another_location_never_takes_the_clock(self):
        side = _series(POOL, "net_usage", [(T0 + 60 * HOUR, 50)], T0 + 59 * HOUR, location="us")
        orig = self._monitoring

        def both(method, url, params, body):
            res = orig(method, url, params, body)
            if PREFIX + POOL + "/net_usage" in str((params or {}).get("filter")):
                res["timeSeries"].append(side)
            return res
        self.gcp.rest_handlers[-1] = (self.gcp.rest_handlers[-1][0], both)
        seen = self.run_clock([(0, 300000)], 24 * 9, start=61)
        self.assertEqual([s for _, s, _ in seen], [T0, T0 + WEEK])

    def test_anchor_change_between_locations_never_goes_backwards(self):
        """Seen live: `us` idle for a cycle while `global` was used, then `us` again."""
        rnd = random.Random(12)
        for case in range(20):
            pools = {"us": [], "global": []}
            for loc, wins in pools.items():
                t = rnd.randint(0, 60)
                while t < 24 * 40:
                    if rnd.random() < 0.6:
                        wins.append((t, rnd.randint(20000, 900000)))
                    t += 168 + rnd.randint(0, 40)
            self.set_state({})

            def answer(method, url, params, body, pools=pools):
                flt = str((params or {}).get("filter"))
                if PREFIX + POOL + "/limit" in flt:
                    return {"timeSeries": [_series(POOL, "limit", [(T0, 1000000)], None, location=x) for x in pools]}
                if PREFIX + POOL + "/net_usage" not in flt:
                    return {"timeSeries": []}
                return {"timeSeries": [_series(POOL, "net_usage", [(T0 + (o + 1) * HOUR, u)], T0 + o * HOUR, location=loc)
                                       for loc, wins in pools.items() for o, u in wins
                                       if (o + 1) * HOUR + T0 >= clock[0] - 170 * HOUR]}
            clock = [T0]
            self.gcp.rest_handlers[-1] = (self.gcp.rest_handlers[-1][0], answer)
            last = None
            for h in range(2, 24 * 40, 3):
                clock[0] = now = T0 + h * HOUR
                wtu.monitor(self.ctx(), now=now)
                start = wtu.cycle_window(self.ctx(), {"period": "wtu_cycle"}, now, fallback=dict).get("start")
                if start is None:
                    continue
                if last is not None:
                    self.assertGreaterEqual(start, last, (case, h, pools))
                last = start

    def test_dead_anchor_pool_is_given_up_for_a_live_one(self):
        old = T0 - dt.timedelta(days=90)
        rec = {"edition": "plus", "location": "us", "window_start": iso_z(old), "last_sample_at": iso_z(old),
               "clock_version": 2, "main_usage_wtu": 50000000, "limit_wtu": 75000000}
        self.set_state({"test-ai-project": {"pools": {"plus|us": rec}, "clock_anchor": "plus|us"}})
        self.pool_windows = [(T0, [(T0 + HOUR, 300000)])]
        starts = []
        for h in range(2, 24 * 8, 6):
            wtu.monitor(self.ctx(), now=T0 + h * HOUR)
            starts.append(wtu.cycle_window(self.ctx(), {"period": "wtu_cycle"}, T0 + h * HOUR, fallback=dict)["start"])
        self.assertEqual(starts, sorted(starts))
        self.assertEqual(starts[-1], T0 + WEEK)
        doc, _ = self.app.store.load("wtu_state")
        self.assertEqual(doc["projects"]["test-ai-project"]["clock_anchor"], "plus|global")

    def test_reclassified_side_window_never_looks_back(self):
        day = dt.timedelta(days=1)
        wins = [{"_start": T0 + d * day, "_reset": T0 + d * day + WEEK, "usage": u, "active": True, "_points": []}
                for d, u in ((0.5, 150e6), (6.5, 5e6), (6.7, 200e6))]
        got = wtu._clock(wins, 1e9, wins[1]["_start"], T0 + 6.75 * day)  # pylint: disable=protected-access
        self.assertEqual(got, wins[2]["_start"])

    def test_monitor_anchor_follows_the_policy_edition(self):
        from usage_caps_api.services import caps
        seen = []
        orig = wtu._select_pool  # pylint: disable=protected-access

        def spy(pools, policy, *a, **k):
            seen.append(policy.get("wtu_edition"))
            return orig(pools, policy, *a, **k)
        pol = dict(caps.effective_policy(self.ctx()), wtu_edition="standard")
        with mock.patch.object(caps, "effective_policy", return_value=pol), mock.patch.object(wtu, "_select_pool", spy):
            wtu.monitor(self.ctx())
        self.assertEqual(set(seen), {"standard"})

    def test_monitoring_outage_keeps_the_same_clock(self):
        self.run_clock([(0, 300000), (28, 50)], 60, start=30)
        self.fail_monitoring = True
        for h, start in ((100, T0), (169, T0 + WEEK), (400, T0 + 2 * WEEK)):
            w = wtu.cycle_window(self.ctx(), {"period": "wtu_cycle"}, T0 + h * HOUR, fallback=dict)
            self.assertEqual(w["start"], start)

    def test_reset_event_fires_once_per_cycle(self):
        self.run_clock([(0, 300000), (28, 50), (169, 200000), (190, 50)], 24 * 9)
        resets = self.events("wtu.pool_reset")
        self.assertEqual(len(resets), 1)
        self.assertIn(iso_z(T0 + 169 * HOUR), str(resets[0]))


class ServerCostTests(unittest.TestCase):
    def test_reported_amount_is_the_cost(self):
        rec = result(row(usd=0.0117, wtu_=5850)).users["alice@company.com"]
        self.assertEqual(pricing.estimate_cost(rec, price()), (0.0117, False))
        self.assertEqual(pricing.cost_basis(MODEL, rec["by_model"][MODEL], price()), "server_reported")
        self.assertEqual(pricing.provider_metering(rec),
                         {"requests": 1, "total_tokens": 12187, "wtu": 5850, "cost_usd": 0.0117})
        lines = pricing.cost_lines(MODEL, rec["by_model"][MODEL], price())
        self.assertEqual([ln["component"] for ln in lines], ["server_reported"])

    def test_mixed_rows_add_reported_and_list_price(self):
        rec = result(row(usd=0.0117, wtu_=5850), row(iid="a2")).users["alice@company.com"]
        self.assertAlmostEqual(pricing.estimate_cost(rec, price())[0], 0.0117 + LIST_COST, places=6)
        self.assertEqual(pricing.cost_basis(MODEL, rec["by_model"][MODEL], price()), "official_sku")
        qb = pricing.quota_breakdown(rec, price())
        self.assertAlmostEqual(qb["included_quota"]["list_cost"], 0.0117 + LIST_COST, places=6)

    def test_unusable_amounts_fall_back_to_list_price(self):
        for bad in ("", "abc", 0, -1, "NaN", "inf", True, None):
            with self.subTest(bad=bad):
                rec = result(row(usd=bad)).users["alice@company.com"]
                self.assertAlmostEqual(pricing.estimate_cost(rec, price())[0], LIST_COST, places=6)

    def test_contract_price_and_manual_source_win(self):
        rec = result(row(usd=9.9, wtu_=1)).users["alice@company.com"]
        contract = price(models=((MODEL, 1.0, 1.0),))
        self.assertAlmostEqual(pricing.estimate_cost(rec, contract)[0], (12009 + 178) / 1e6, places=6)
        self.assertEqual(pricing.cost_basis(MODEL, rec["by_model"][MODEL], contract), "override")
        manual = pricing.Pricing(source="manual", input_per_million=2.0, output_per_million=2.0)
        self.assertLess(pricing.estimate_cost(rec, manual)[0], 1)

    def test_other_currency_uses_the_exchange_rate_or_list_price(self):
        rec = result(row(usd=0.0117, wtu_=5850)).users["alice@company.com"]
        self.assertAlmostEqual(pricing.estimate_cost(rec, price("KRW", {"rate": 1400.0}))[0], 0.0117 * 1400, places=6)
        self.assertAlmostEqual(pricing.estimate_cost(rec, price("KRW"))[0], LIST_COST, places=6)

    def test_included_quota_waiver_and_overage_split(self):
        rec = result(row(usd=0.01, wtu_=5000), row(usd=0.03, wtu_=15000, quota="OVERAGE_QUOTA", iid="b")
                     ).users["alice@company.com"]
        self.assertEqual(pricing.estimate_cost(rec, price())[0], 0.04)
        waived = price(exclude_included_quota=True)
        self.assertEqual(pricing.estimate_cost(rec, waived)[0], 0.03)
        qb = pricing.quota_breakdown(rec, waived)
        self.assertEqual((qb["included_quota"]["waived_cost"], qb["overage"]["billed_cost"]), (0.01, 0.03))

    def test_basis_matches_the_amount_in_edge_cases(self):
        rec = result(row(usd=0.03, wtu_=15000)).users["alice@company.com"]
        empty = pricing.Pricing(table=pricing.PriceTable("USD", {}))
        self.assertEqual(pricing.estimate_cost(rec, empty)[0], 0.03)
        self.assertEqual(pricing.cost_basis(MODEL, rec["by_model"][MODEL], empty), "server_reported")
        empty_krw = pricing.Pricing(currency="KRW", table=pricing.PriceTable("KRW", {}))
        self.assertEqual(pricing.estimate_cost(rec, empty_krw)[0], None)
        self.assertEqual(pricing.cost_basis(MODEL, rec["by_model"][MODEL], empty_krw), "unpriced")
        mixed = result(row(), row(usd=0.03, wtu_=15000, quota="OVERAGE_QUOTA", iid="b")).users["alice@company.com"]
        waived = price(exclude_included_quota=True)
        self.assertEqual(pricing.estimate_cost(mixed, waived)[0], 0.03)
        self.assertEqual(pricing.cost_basis(MODEL, mixed["by_model"][MODEL], waived), "server_reported")
        self.assertEqual(pricing.cost_basis(MODEL, mixed["by_model"][MODEL], price()), "official_sku")
        zero = result(row(usd=0.05, wtu_=25000, tokens=False, quota="OVERAGE_QUOTA")).users["alice@company.com"]
        self.assertEqual(pricing.estimate_cost(zero, price()), (0.05, False))
        self.assertEqual(pricing.cost_basis(MODEL, zero["by_model"][MODEL], price()), "server_reported")
        qb = pricing.quota_breakdown(zero, price())
        self.assertEqual(qb["overage"]["billed_cost"], 0.05)
        self.assertEqual(pricing.merge_quota_breakdowns([qb, qb])["overage"]["billed_cost"], 0.1)

    def test_breakdown_always_adds_up_to_the_estimate(self):
        rnd = random.Random(33)
        for case in range(150):
            rows = [row(usd=rnd.choice([None, 0, round(rnd.uniform(0.001, 1), 9)]), tokens=rnd.random() < 0.9,
                        quota=rnd.choice(["REGULAR_QUOTA", "OVERAGE_QUOTA"]), iid=str(i),
                        status=rnd.choice(["OK", "OK", "ERROR"])) for i in range(rnd.randint(1, 9))]
            rec = result(*rows).users["alice@company.com"]
            for p in (price(), price(exclude_included_quota=True), price(models=((MODEL, 1.0, 2.0),))):
                cost = pricing.estimate_cost(rec, p)[0] or 0
                qb = pricing.quota_breakdown(rec, p)
                parts = (qb["included_quota"]["billed_cost"] or 0) + (qb["overage"]["billed_cost"] or 0)
                self.assertAlmostEqual(cost, parts, places=5, msg=str((case, rows)))
                lines = sum(ln["cost"] for ln in pricing.cost_lines(MODEL, rec["by_model"][MODEL], p))
                self.assertAlmostEqual(cost, lines, places=5)

    def test_model_without_a_catalog_price_is_priced_by_the_reported_amount(self):
        e = row(usd=0.5, wtu_=250000)
        e["labels"]["model_id"] = "brand-new-model"
        rec = result(e).users["alice@company.com"]
        self.assertEqual(pricing.estimate_cost(rec, price()), (0.5, False))
        e2 = row(iid="n2")
        e2["labels"]["model_id"] = "brand-new-model"
        self.assertEqual(pricing.estimate_cost(result(e, e2).users["alice@company.com"], price()), (0.5, True))

    def test_merge_slices_and_bigquery_rows_give_the_same_cost(self):
        rnd = random.Random(7)
        for _ in range(40):
            rows, expected = [], 0.0
            for i in range(rnd.randint(1, 12)):
                usd = rnd.choice([None, round(rnd.uniform(0.001, 2), 9)])
                expected += LIST_COST if usd is None else usd
                rows.append(row(usd=usd, wtu_=None if usd is None else 7, iid=str(i)))
            cut = rnd.randint(0, len(rows))
            merged = result(*rows[:cut])
            merged.merge(result(*rows[cut:]))
            rec = merged.users["alice@company.com"]
            self.assertAlmostEqual(pricing.estimate_cost(rec, price())[0], expected, places=5)
            self.assertAlmostEqual(pricing.estimate_cost(rec["by_project"]["test-ai-project"], price())[0], expected, places=5)
            agg = {}
            for e in rows:                                               # what the BigQuery GROUP BY returns
                c = usage.parse_agy_entry(e, 200000)["counts"]
                metered = bool(c.get("extra"))
                a = agg.setdefault(metered, dict.fromkeys(("requests", "prompt_tokens", "candidate_tokens", "cached_tokens",
                                                           "thoughts_tokens", "output_tokens", "tokens", "cost_nano", "wtu"), 0))
                for k, v in (("requests", 1), ("prompt_tokens", 12009), ("candidate_tokens", 70), ("cached_tokens", 9748),
                             ("thoughts_tokens", 108), ("output_tokens", 178), ("tokens", 12187),
                             ("cost_nano", c.get("extra", {}).get(pricing.METERED_COST, 0))):
                    a[k] += v
            bq = usage.UsageResult("bigquery")
            for a in agg.values():
                bq.add_counts("alice@company.com", usage.agy_row_counts(a, included=True), surface="antigravity",
                              project="p", model=MODEL)
            self.assertAlmostEqual(pricing.estimate_cost(bq.users["alice@company.com"], price())[0], expected, places=5)


class FailedCallTests(unittest.TestCase):
    def test_failed_calls_are_visible_but_not_counted(self):
        res = result(row(usd=0.0117, wtu_=5850), row(status="ERROR", tokens=False, quota=None, iid="e1"),
                     row(status="ERROR", iid="e2"))
        rec = res.users["alice@company.com"]
        self.assertEqual((rec["requests"], rec["total_tokens"], rec["extra"]["failed_requests"]), (1, 12187, 2))
        self.assertNotIn("overage", rec["by_traffic"])
        self.assertEqual(pricing.estimate_cost(rec, price())[0], 0.0117)
        out = usage._format_user_row("alice@company.com", rec, price())  # pylint: disable=protected-access
        self.assertEqual((out["failed_requests"], out["requests"], out["provider_metering"]["wtu"]), (2, 1, 5850))

    def test_people_with_only_failed_calls_are_listed_but_not_counted(self):
        app, _ = build_test_app()
        res = result(row(usd=0.0117, wtu_=5850), row(status="ERROR", tokens=False, quota=None, user="bob@company.com", iid="b"))
        res.ok = True
        with mock.patch.object(usage, "collect_usage", return_value=res), LiveTestServer(app) as srv:
            st, users, _ = srv.request("GET", "/v1/usage/users", token=ADMIN)
            self.assertEqual(st, 200, users)
            st, bill, _ = srv.request("GET", "/v1/billing/users", token=ADMIN)
            self.assertEqual(st, 200, bill)
        self.assertEqual((len(users["data"]), users["summary"]["active_users"]), (2, 1))
        self.assertEqual([u["email"] for u in bill["data"]], ["alice@company.com"])
        self.assertEqual([p["active_users"] for p in bill["by_project"]], [1])

    def test_missing_status_and_metered_rows_stay_counted(self):
        for e in (row(status=None), row(status=""), row(status="ok"), row(status="CANCELLED", usd=0.01, wtu_=5000)):
            self.assertEqual(result(e).users["alice@company.com"]["requests"], 1)

    def test_push_events_ignore_failed_calls(self):
        log = "businessaicode.googleapis.com%2Finference_response"
        good = usage_events.entry_usage(row(usd=0.0117, wtu_=5850), log, ["test-ai-project"])
        self.assertEqual(good["counts"]["extra"][pricing.METERED_COST], 11700000)
        self.assertIsNone(usage_events.entry_usage(row(status="ERROR", tokens=False), log, ["test-ai-project"]))

    def test_bigquery_failed_rows(self):
        c = usage.agy_row_counts({"failed": True, "requests": 9, "prompt_tokens": 5}, included=False)
        self.assertEqual((c["requests"], c["total_tokens"], c["extra"]), (0, 0, {"failed_requests": 9}))

    def test_facts_carry_failed_requests_and_reported_cost(self):
        atoms = []
        for e in (row(usd=0.0117, wtu_=5850), row(status="ERROR", tokens=False, quota=None, iid="e1")):
            it = usage.parse_agy_entry(e, 200000)
            atoms.append(usage_facts._atom(it["ts"], "antigravity", it["person"], "log_identity", it["counts"],  # pylint: disable=protected-access
                                           project="p", model=it["model"]))
        facts = usage_facts.aggregate(atoms, "day", ("user", "model"))
        out = usage_facts.format_fact(next(iter(facts.values())), "day", price(), computed_at="x", include_billing=True)
        self.assertEqual((out["requests"], out["failed_requests"], out["list_cost"], out["cost_basis"]),
                         (1, 1, 0.0117, "server_reported"))
        self.assertAlmostEqual(sum(ln["cost"] for ln in out["billing"]), out["list_cost"], places=9)


class AllowRulePushTests(_GroupBase):
    """An `allow` rule lifts personal limits, not the pool of another group and not the hard cap of the project."""

    cfg_overrides = dict(_GroupBase.cfg_overrides, spend_caps={"enabled": False})     # caps from logs, no Cloud Billing

    def push(self, email):
        usage_events.reset()
        e = make_inference_entry(email, project=HUB, prompt=500_000, cand=100_000, insert_id="push%d" % len(self.gcp.log_entries),
                                 ts=dt.datetime.now(UTC) + dt.timedelta(seconds=len(self.gcp.log_entries)))
        self.gcp.log_entries.append(e)
        ctx = base.Ctx(self.app, self.app.config, auth.Caller("ps", "ps", "oidc", frozenset([auth.INTERNAL_SCOPE, "admin"]),
                                                              "ps"),
                       body={"message": {"data": base64.b64encode(json.dumps(e).encode()).decode()}})
        return usage_events.handle_usage_event(ctx)["action"]

    def test_project_hard_cap_applies_to_people_with_an_allow_rule(self):
        self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "allow"})
        self.assertEqual(self.push("a@company.com"), "allowed")
        st, r = self.req("PUT", "/v1/caps/projects/" + HUB,
                         {"amount": 2.0, "currency": "USD", "action": "hard_cap",
                          "confirm_service_account_impact": True})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.push("a@company.com"), "enforcement_triggered")

    def test_shared_pool_of_another_group_in_strictest_mode(self):
        st, r = self.req("PUT", "/v1/caps/policy", {"group_resolution": "strictest"})
        self.assertEqual(st, 200, r)
        self.group("free", ["a@company.com"])
        self.group("pool", ["a@company.com"])
        self.req("PUT", "/v1/caps/groups/free", {"type": "allow"})
        st, r = self.req("PUT", "/v1/caps/groups/pool", {"type": "limit", "cost_cap": 1.0, "pool": "shared"})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.push("a@company.com"), "enforcement_triggered")
        self.assertTrue(self.is_denied("a@company.com"))

    def test_own_allow_rule_stays_exempt_from_pools(self):
        self.group("pool", ["a@company.com"])
        self.req("PUT", "/v1/caps/users/a%40company.com", {"type": "allow"})
        self.req("PUT", "/v1/caps/groups/pool", {"type": "limit", "cost_cap": 1.0, "pool": "shared"})
        for mode in ("priority", "strictest"):
            self.req("PUT", "/v1/caps/policy", {"group_resolution": mode})
            self.assertEqual(self.push("a@company.com"), "allowed")


if __name__ == "__main__":
    unittest.main()
