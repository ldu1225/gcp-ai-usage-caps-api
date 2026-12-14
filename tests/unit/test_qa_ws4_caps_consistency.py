"""QA WS4-05 (by_model vs by_surface parity) and WS4-02 (wtu_cycle window time zone) regressions."""

from __future__ import annotations

import datetime as dt
import unittest
from unittest import mock

from tests.unit.support import build_test_app, make_test_config
from usage_caps_api import auth
from usage_caps_api.services import base as svc_base, caps, pricing as pricing_svc, usage, wtu


def _counts(req, tok):
    c = usage._new_counters()  # pylint: disable=protected-access
    c.update(requests=req, total_tokens=tok, input_tokens=tok)
    return c


class ByModelSurfaceParityTests(unittest.TestCase):
    def test_model_used_on_two_surfaces_is_split_so_each_surface_adds_up(self):
        res = usage.UsageResult("ok")
        p = "test-ai-project"
        # live shape: gemini-3.1-pro-preview via Antigravity AND via Gemini Platform for the same person
        res.add_counts("d@company.com", _counts(15, 158333), surface="antigravity", project=p,
                       model="gemini-3.1-pro-preview")
        res.add_counts("d@company.com", _counts(117, 5942), surface="gemini_platform", project=p,
                       model="gemini-3.1-pro-preview")
        res.add_counts("d@company.com", _counts(372, 40246497), surface="antigravity", project=p,
                       model="gemini-4-argon")
        row = usage._format_user_row("d@company.com", res.users["d@company.com"],  # pylint: disable=protected-access
                                     pricing_svc.Pricing(currency="USD"))
        for surf in ("antigravity", "gemini_platform"):
            rows = [m for m in row["by_model"] if m["surface"] == surf]
            self.assertEqual(sum(m["requests"] for m in rows), row["by_surface"][surf]["requests"], surf)
            self.assertEqual(sum(m["total_tokens"] for m in rows), row["by_surface"][surf]["total_tokens"], surf)
        self.assertEqual(sum(m["requests"] for m in row["by_model"]), row["requests"])
        self.assertEqual(len([m for m in row["by_model"] if m["model"] == "gemini-3.1-pro-preview"]), 2)


class WtuCycleTimezoneTests(unittest.TestCase):
    def test_wtu_cycle_window_reports_the_policy_time_zone(self):
        app, _ = build_test_app(cfg=make_test_config())
        ctx = svc_base.Ctx(app, app.config, auth.Caller("a", "a", "api_key", frozenset(auth.ALL_SCOPES), "a"))
        now = dt.datetime(2026, 12, 14, 15, 54, tzinfo=dt.timezone.utc)
        pool = {"window_start": "2026-12-10T15:05:35Z", "clock_source": "refilled", "edition": "plus",
                "location": "global", "active": True}
        with mock.patch.object(wtu, "project_status", return_value={"pools": [pool]}), \
                mock.patch.object(wtu, "_select_pool", return_value=pool):
            win = wtu.cycle_window(ctx, {"period": "wtu_cycle", "reset_timezone": "Asia/Seoul"}, now)
            self.assertEqual(win["timezone"], "Asia/Seoul")
            self.assertEqual(win["next_reset_iso"], "2026-12-17T15:05:35Z")
            view = caps.public_policy_view(ctx, {"period": "wtu_cycle", "reset_timezone": "Asia/Seoul"}, now)
        self.assertEqual(view["current_window"]["timezone"], "Asia/Seoul")


if __name__ == "__main__":
    unittest.main()
