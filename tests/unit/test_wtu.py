"""WTU pool telemetry, wtu_cycle cap windows, self-service quota status and WTU webhooks (offline)."""

from __future__ import annotations

import datetime as dt
import json
import unittest

from tests.unit.support import LiveTestServer, build_test_app, make_test_config
from usage_caps_api import auth
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import iso_z
from usage_caps_api.services import base as svc_base, usage_events, wtu

ADMIN = "gcpai_boot_secret_1234567890"
PREFIX = "discoveryengine.googleapis.com/quota/ratev2/"
POOL = "agentic_wtu_tier_enterprise_plus_pp_weekly_regional"
USER = "agentic_wtu_tier_enterprise_plus_ppu_weekly_regional"


def _pt(t: dt.datetime, v: float) -> dict:
    return {"interval": {"startTime": iso_z(t), "endTime": iso_z(t)}, "value": {"int64Value": str(int(v))}}


def _series(tier: str, suffix: str, points, ws: dt.datetime | None, user: str | None = None,
            location: str = "global") -> dict:
    """Real-shaped series: metric labels carry regional_location / window_start_time; resource location is global."""
    mlabels = {"regional_location": location, "window_size": "7d", "method": "",
               "limit_name": "AgenticWtuTierEnterprisePlusPPWeeklyRegional"}
    if ws is not None:
        mlabels["window_start_time"] = str(int(ws.timestamp()))
    rlabels = {"project_id": "test-ai-project", "location": "global"}
    if user:
        rlabels["ge_user"] = user
    return {"metric": {"type": PREFIX + tier + "/" + suffix, "labels": mlabels},
            "resource": {"type": "discoveryengine.googleapis.com/Location", "labels": rlabels},
            "points": [_pt(t, v) for t, v in sorted(points, key=lambda tv: tv[0], reverse=True)]}


class WtuTestBase(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        self.hooks = []

        def sender(url, raw, headers):
            self.hooks.append(json.loads(raw.decode("utf-8")))
            return 200

        cfg = make_test_config(wtu={"support_contact": "ai-help@company.com"})
        self.app, self.gcp = build_test_app(cfg=cfg, webhook_sender=sender)
        from usage_caps_api.services import webhooks as wh

        def add_hook(doc):
            doc["webhooks"] = [{"id": "wh_000000000001", "name": "portal", "url": "https://portal.example.com/hook",
                                "events": list(wh.SUPPORTED_EVENTS), "enabled": True, "secret": "whsec_test"}]
            return doc
        self.app.store.mutate("webhooks", add_hook)
        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.set_windows(self.now - dt.timedelta(hours=48))
        self.limit = 1000000
        self.fail_monitoring = False
        self.gcp.rest_handlers.append((lambda m, u, p, b: "monitoring.googleapis.com/v3/" in u, self._monitoring))

    def set_windows(self, ws: dt.datetime):
        """Two overlapping pool windows (as Gemini Enterprise publishes them): W1 starts at ws, W2 28 h later."""
        self.ws = ws
        h = lambda n: ws + dt.timedelta(hours=n)  # noqa: E731
        self.pool_windows = [
            (ws, [(h(18), 250000), (h(38), 300000), (h(48), 400000)]),
            (h(28), [(h(38), 100000), (h(48), 200000)]),
        ]

    def _monitoring(self, method, url, params, body):
        if self.fail_monitoring:
            raise GcpError("unavailable", status=503, message="down")
        flt = str((params or {}).get("filter") or "")
        mt = flt.split('"')[1] if '"' in flt else ""
        if mt == PREFIX + POOL + "/net_usage":
            return {"timeSeries": [_series(POOL, "net_usage", pts, ws) for ws, pts in self.pool_windows]}
        if mt == PREFIX + POOL + "/limit":
            return {"timeSeries": [_series(POOL, "limit", [(self.now - dt.timedelta(days=3), self.limit)], None)]}
        if mt == PREFIX + USER + "/net_usage":
            return {"timeSeries": [_series(USER, "net_usage", [(self.now - dt.timedelta(hours=5), 60000),
                                                               (self.now, 90000)], self.ws, user="alice@company.com")]}
        if mt == PREFIX + USER + "/limit":
            return {"timeSeries": [_series(USER, "limit", [(self.now, 100000)], None, user="alice@company.com")]}
        if "_pppu_" in mt:
            raise GcpError("not_found", status=404, message="Cannot find metric(s)")
        return {"timeSeries": []}

    def ctx(self):
        return svc_base.Ctx(self.app, self.app.config, auth.Caller(id="t", name="t", auth_type="job",
                                                                   scopes=frozenset(auth.ALL_SCOPES), rate_key="t"))

    def events(self, name):
        return [h for h in self.hooks if h["event"] == name]


class WtuParsingTests(unittest.TestCase):
    def test_window_start_formats(self):
        ref = dt.datetime(2026, 12, 10, 3, 0, tzinfo=dt.timezone.utc)
        for raw in (str(int(ref.timestamp())), str(int(ref.timestamp() * 1000)), "2026-12-10T03:00:00Z"):
            self.assertEqual(wtu.parse_window_start(raw), ref, raw)
        self.assertIsNone(wtu.parse_window_start(""))
        self.assertIsNone(wtu.parse_window_start("not-a-time"))

    def test_classify_metric(self):
        self.assertEqual(wtu.classify_metric(PREFIX + POOL + "/net_usage"),
                         {"tier": POOL, "suffix": "net_usage", "edition": "plus", "scope": "pool"})
        self.assertEqual(wtu.classify_metric(PREFIX + USER + "/limit")["scope"], "user")
        self.assertEqual(wtu.classify_metric(
            PREFIX + "agentic_wtu_tier_enterprise_standard_ppu_weekly_regional/exceeded")["edition"], "standard")
        self.assertIsNone(wtu.classify_metric("serviceruntime.googleapis.com/quota/rate/net_usage"))
        self.assertIsNone(wtu.classify_metric(PREFIX + POOL + "/usage"))


class WtuPoolTests(WtuTestBase):
    def test_pool_status_reset_clock_and_forecast(self):
        with LiveTestServer(self.app) as srv:
            st, out, _ = srv.request("GET", "/v1/wtu/pools/test-ai-project", token=ADMIN)
        self.assertEqual(st, 200, out)
        self.assertEqual(out["object"], "wtu_pool_status")
        pool = out["primary"]
        self.assertEqual(pool["license_tier"], "ENTERPRISE_PLUS")
        self.assertEqual(pool["usage_wtu"], 600000)
        self.assertEqual(pool["limit_wtu"], 1000000)
        self.assertEqual(pool["utilization_pct"], 60.0)
        self.assertEqual(pool["window_start"], iso_z(self.ws))
        self.assertEqual(pool["next_reset"], iso_z(self.ws + dt.timedelta(days=7)))
        self.assertEqual(pool["active_windows"], 2)
        self.assertEqual(pool["full_refill_at"], iso_z(self.ws + dt.timedelta(hours=28, days=7)))
        self.assertEqual([r["wtu"] for r in pool["refill_schedule"]], [400000, 200000])
        self.assertAlmostEqual(pool["burn_rate_wtu_per_hour"], 350000 / 24.0, delta=1)
        self.assertTrue(pool["at_risk"])                      # runs dry in ~27 h, first refill in ~5 days
        self.assertEqual(pool["clock_source"], "live")
        self.assertIsNone(out["users"])

    def test_list_pools_with_users(self):
        with LiveTestServer(self.app) as srv:
            st, out, _ = srv.request("GET", "/v1/wtu/pools?include=users", token=ADMIN)
        self.assertEqual(st, 200, out)
        self.assertEqual(out["summary"]["at_risk_pools"], 1)
        self.assertEqual(out["summary"]["earliest_reset"], iso_z(self.ws + dt.timedelta(days=7)))
        users = out["data"][0]["users"]
        self.assertTrue(users["available"])
        self.assertEqual(users["data"][0]["user"], "alice@company.com")
        self.assertEqual(users["data"][0]["utilization_pct"], 90.0)

    def test_unmanaged_project_rejected(self):
        with LiveTestServer(self.app) as srv:
            st, out, _ = srv.request("GET", "/v1/wtu/pools/other-project-x", token=ADMIN)
        self.assertEqual(st, 403, out)

    def test_idle_expired_window_counts_as_refilled(self):
        self.set_windows(self.now - dt.timedelta(days=10))
        status = wtu.project_status(self.ctx(), "test-ai-project", fresh=True)
        pool = status["primary"]
        self.assertEqual(pool["usage_wtu"], 0)
        self.assertFalse(pool["active"])
        self.assertIsNone(pool["next_reset"])
        self.assertEqual(pool["limit_wtu"], 1000000)          # limit from the 30-day lookback
        self.assertEqual(pool["last_window_ended_at"], iso_z(self.now - dt.timedelta(days=10, hours=-28 - 168)))

    def test_as_of_point_in_time_view(self):
        as_of = iso_z(self.ws + dt.timedelta(hours=40))
        with LiveTestServer(self.app) as srv:
            st, out, _ = srv.request("GET", "/v1/wtu/pools/test-ai-project?as_of=" + as_of, token=ADMIN)
            self.assertEqual(st, 200, out)
            self.assertEqual(out["primary"]["usage_wtu"], 400000)    # 300k (W1) + 100k (W2) at ws+40h
            st, _, _ = srv.request("GET", "/v1/wtu/pools/test-ai-project?as_of=2020-01-01T00:00:00Z", token=ADMIN)
            self.assertEqual(st, 400)

    def test_regional_location_label_wins(self):
        self.pool_windows = [(self.ws, [(self.now, 5000)])]
        orig = self._monitoring

        def eu(method, url, params, body):
            res = orig(method, url, params, body)
            for s in res.get("timeSeries") or []:
                s["metric"]["labels"]["regional_location"] = "eu"
            return res
        self.gcp.rest_handlers[-1] = (self.gcp.rest_handlers[-1][0], eu)
        pool = wtu.project_status(self.ctx(), "test-ai-project", fresh=True)["primary"]
        self.assertEqual(pool["location"], "eu")


class WtuCycleCapTests(WtuTestBase):
    def test_policy_wtu_cycle_aligns_window_to_pool(self):
        with LiveTestServer(self.app) as srv:
            st, pol, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                     body={"period": "wtu_cycle", "cost_cap": 10, "wtu_edition": "plus"})
            self.assertEqual(st, 200, pol)
            self.assertEqual(pol["period"], "wtu_cycle")
            self.assertEqual(pol["current_window"]["start"], iso_z(self.ws))
            self.assertEqual(pol["current_window"]["next_reset"], iso_z(self.ws + dt.timedelta(days=7)))
            self.assertEqual(pol["current_window"]["source"], "wtu_live")
            self.assertEqual(pol["current_window"]["anchor_project"], "test-ai-project")
            st, cap, _ = srv.request("GET", "/v1/caps/users/alice%40company.com", token=ADMIN)
            self.assertEqual(st, 200, cap)
            self.assertEqual(cap["period"]["next_reset"], iso_z(self.ws + dt.timedelta(days=7)))

    def test_wtu_cycle_falls_back_to_calendar_week(self):
        self.fail_monitoring = True
        with LiveTestServer(self.app) as srv:
            st, pol, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN, body={"period": "wtu_cycle"})
        self.assertEqual(st, 200, pol)
        self.assertEqual(pol["current_window"]["source"], "fallback_weekly")
        self.assertIsNotNone(pol["current_window"]["next_reset"])

    def test_invalid_wtu_policy_fields(self):
        with LiveTestServer(self.app) as srv:
            st, _, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN, body={"wtu_edition": "ultra"})
            self.assertEqual(st, 400)
            st, _, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN, body={"wtu_anchor_project": "not-managed-1"})
            self.assertEqual(st, 400)
            st, _, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN, body={"period": "fortnightly"})
            self.assertEqual(st, 400)


class UserQuotaStatusTests(WtuTestBase):
    def test_quota_status_limiting_factor_and_warning(self):
        with LiveTestServer(self.app) as srv:
            srv.request("PUT", "/v1/caps/policy", token=ADMIN, body={"period": "wtu_cycle", "cost_cap": 10})
            st, out, _ = srv.request("GET", "/v1/users/alice%40company.com/quota-status", token=ADMIN)
        self.assertEqual(st, 200, out)
        self.assertEqual(out["object"], "user_quota_status")
        self.assertTrue(out["wtu"]["personal_available"])
        self.assertEqual(out["headline"]["limiting_factor"], "personal_wtu")
        self.assertEqual(out["headline"]["percent_used"], 90.0)
        self.assertEqual(out["level"], "critical")
        self.assertTrue(out["tips"])
        self.assertEqual(out["personal_cap"]["period_type"], "wtu_cycle")
        self.assertEqual(out["wtu"]["pools"][0]["next_reset"], iso_z(self.ws + dt.timedelta(days=7)))
        self.assertIsNone(out["block"])
        self.assertEqual(out["contact"], "ai-help@company.com")

    def test_blocked_user_gets_reason_restore_and_contact(self):
        with LiveTestServer(self.app) as srv:
            st, _, _ = srv.request("POST", "/v1/users/bob%40company.com/block", token=ADMIN,
                                   body={"reason": "security review"})
            self.assertEqual(st, 200)
            st, out, _ = srv.request("GET", "/v1/users/bob%40company.com/quota-status?fresh=true", token=ADMIN)
        self.assertEqual(st, 200, out)
        self.assertEqual(out["level"], "exhausted")
        self.assertTrue(out["block"]["blocked"])
        self.assertEqual(out["block"]["limit_hit"], "manual_block")
        self.assertEqual(out["block"]["contact"], "ai-help@company.com")
        self.assertTrue(out["messages"])


class WtuMonitorTests(WtuTestBase):
    def test_monitor_forecast_reset_and_last_known_clock(self):
        ctx = self.ctx()
        res = wtu.monitor(ctx)
        self.assertEqual(res["checked"], 1)
        self.assertEqual(len(self.events("wtu.pool_exhaustion_forecast")), 1)
        self.assertEqual(self.events("wtu.pool_threshold_reached"), [])   # 60 % < 75 %
        wtu.monitor(ctx)                                                   # deduplicated
        self.assertEqual(len(self.events("wtu.pool_exhaustion_forecast")), 1)

        # The pool refilled: a new window started -> wtu.pool_reset; 80 % in the new window -> 75 % threshold.
        self.ws = self.now - dt.timedelta(hours=1)
        self.pool_windows = [(self.ws, [(self.now, 800000)])]
        self.app.cache.clear(wtu.CACHE_NS)
        wtu.monitor(ctx)
        resets = self.events("wtu.pool_reset")
        self.assertEqual(len(resets), 1)
        self.assertIn(iso_z(self.ws), json.dumps(resets[0]))
        self.assertEqual(len(self.events("wtu.pool_threshold_reached")), 1)

        # Monitoring outage: the persisted clock is still served (source last_known).
        self.fail_monitoring = True
        status = wtu.project_status(ctx, "test-ai-project", fresh=True)
        self.assertEqual(status["source"], "last_known")
        self.assertEqual(status["primary"]["next_reset"], iso_z(self.ws + dt.timedelta(days=7)))

    def test_check_endpoint(self):
        with LiveTestServer(self.app) as srv:
            st, out, _ = srv.request("POST", "/v1/wtu/check", token=ADMIN, body={})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["object"], "wtu_check")
        self.assertEqual(out["checked"], 1)


if __name__ == "__main__":
    unittest.main()
