"""Regression tests for v1.7.2 timezone alignment & runtime workspace_timezone sync.

Covers:
1. Authenticated GET /v1/health exposes `workspace_timezone`; unauthenticated /v1/health stays minimal.
2. PUT /v1/caps/policy validates, persists, and clears `workspace_timezone`, returns it on GET/PUT,
   records it in `caps.policy.updated` audit details, and immediately invalidates caches.
3. Ctx.tz_name uses per-Ctx memoization + app.cache (zero extra GCS/store round-trips), invalidates
   on PUT /v1/caps/policy and GET /v1/health?fresh=true, and propagates automatically to /v1/health,
   /v1/usage/*, /v1/caps/*, /v1/billing/users, and enforce_job.py.
4. Smart region->timezone default (`default_timezone_for_region` in common.sh + deploy.sh) on fresh
   install and legacy services without WORKSPACE_TIMEZONE, preserving explicit --timezone UTC / env
   and existing Cloud Run WORKSPACE_TIMEZONE, and syncing both Cloud Run service and Enforcer Job.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from tests.unit import support  # noqa: F401
from tests.unit.support import (
    FakeGcp,
    LiveTestServer,
    build_test_app,
    make_inference_entry,
    make_test_config,
)
from tests.unit.test_install_upgrade_rerun import FAKE_GCLOUD_WITH_SERVICE, _service
from tests.unit.test_readiness import HUB, ROOT, _stub_env

from usage_caps_api import __version__, auth, config, enforce_job
from usage_caps_api.app import App
from usage_caps_api.services import base as svc_base, caps, chargeback
from usage_caps_api.store import DocStore, MemoryBackend

ADMIN = "gcpai_boot_admin_secret_test_token_0123456789"


class _CountingBackend(MemoryBackend):
    """Non-memory-kind backend that simulates GCS caching semantics and counts backend.load calls."""

    backend = "gcs"
    durable = True

    def __init__(self):
        super().__init__()
        self.load_counts: dict[str, int] = {}

    def load(self, name: str):
        self.load_counts[name] = self.load_counts.get(name, 0) + 1
        return super().load(name)


class HealthAndPolicyTimezoneTests(unittest.TestCase):
    def test_health_exposes_workspace_timezone_only_when_authenticated(self):
        cfg = make_test_config(workspace={"timezone": "Asia/Seoul"})
        app, _ = build_test_app(cfg=cfg, bootstrap_key=ADMIN)
        with LiveTestServer(app) as srv:
            st_pub, body_pub, _ = srv.request("GET", "/v1/health")
            self.assertEqual(st_pub, 200, body_pub)
            self.assertEqual(body_pub["version"], __import__("usage_caps_api").__version__)
            self.assertEqual(set(body_pub.keys()), {"status", "service", "version", "timestamp"})
            self.assertNotIn("workspace_timezone", body_pub)

            st_auth, body_auth, _ = srv.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st_auth, 200, body_auth)
            self.assertEqual(body_auth["version"], __version__)
            self.assertEqual(body_auth["workspace_timezone"], "Asia/Seoul")

    def test_put_policy_workspace_timezone_validation_persistence_audit_and_clear(self):
        cfg = make_test_config(workspace={"timezone": "UTC"})
        app, _ = build_test_app(cfg=cfg, bootstrap_key=ADMIN)
        ro_key = auth.create_api_key(app.store, name="ro", scopes=["caps:read", "usage:read"])["key"]

        with LiveTestServer(app) as srv:
            # Initial GET /v1/caps/policy defaults to config workspace.timezone
            st, pol0, _ = srv.request("GET", "/v1/caps/policy", token=ADMIN)
            self.assertEqual(st, 200, pol0)
            self.assertEqual(pol0["workspace_timezone"], "UTC")
            self.assertEqual(pol0["reset_timezone"], "UTC")

            # Scope enforcement: caps:read cannot PUT /v1/caps/policy
            st, err, _ = srv.request("PUT", "/v1/caps/policy", token=ro_key,
                                     body={"workspace_timezone": "Asia/Seoul"})
            self.assertEqual(st, 403, err)

            # Invalid IANA names & non-strings -> 400 bad_request
            for bad in ("Mars/Olympus", "KST", "../etc/passwd", "Asia/Seoul;id", 123, True, ["Asia/Seoul"]):
                st, err, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                         body={"workspace_timezone": bad})
                self.assertEqual(st, 400, (bad, err))
                self.assertEqual(err["error"]["code"], "bad_request")

            # Valid update persists in policy.json, returns effective workspace_timezone, updates /v1/health
            st, pol1, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                      body={"workspace_timezone": "Asia/Seoul"})
            self.assertEqual(st, 200, pol1)
            self.assertEqual(pol1["workspace_timezone"], "Asia/Seoul")
            self.assertEqual(pol1["reset_timezone"], "Asia/Seoul")
            self.assertEqual(pol1["current_window"]["timezone"], "Asia/Seoul")

            # Persisted in policy.json document
            stored_doc, _ = app.store.load(caps.POLICY_DOC)
            self.assertEqual((stored_doc.get("policy") or {}).get("workspace_timezone"), "Asia/Seoul")

            # Authenticated /v1/health immediately reflects updated workspace_timezone
            st, h1, _ = srv.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st, 200, h1)
            self.assertEqual(h1["workspace_timezone"], "Asia/Seoul")

            # Audit log records workspace_timezone in caps.policy.updated details
            st, logs, _ = srv.request("GET", "/v1/audit-logs?action=caps.policy.updated", token=ADMIN)
            self.assertEqual(st, 200, logs)
            matching = [e for e in logs.get("data") or [] if e.get("action") == "caps.policy.updated"]
            self.assertTrue(matching, logs)
            self.assertIn("workspace_timezone", matching[0]["details"]["fields"])
            self.assertEqual(matching[0]["details"]["workspace_timezone"], "Asia/Seoul")

            # Empty string clears override back to env/config default ("UTC")
            st, pol2, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                      body={"workspace_timezone": ""})
            self.assertEqual(st, 200, pol2)
            self.assertEqual(pol2["workspace_timezone"], "UTC")
            self.assertEqual(pol2["reset_timezone"], "UTC")

            st, h2, _ = srv.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st, 200, h2)
            self.assertEqual(h2["workspace_timezone"], "UTC")

            # Audit log after clearing records effective fallback ("UTC")
            st, logs2, _ = srv.request("GET", "/v1/audit-logs?action=caps.policy.updated", token=ADMIN)
            self.assertEqual(st, 200, logs2)
            latest = [e for e in logs2.get("data") or [] if e.get("action") == "caps.policy.updated"][0]
            self.assertEqual(latest["details"]["workspace_timezone"], "UTC")


class TimezoneCachingAndPropagationTests(unittest.TestCase):
    def test_zero_extra_gcs_roundtrips_and_cross_instance_fresh_invalidation(self):
        backend = _CountingBackend()
        store_a = DocStore(backend, read_ttl=60.0)
        store_b = DocStore(backend, read_ttl=60.0)
        cfg = make_test_config(workspace={"timezone": "UTC"})
        app_a = App(environ={"BOOTSTRAP_ADMIN_KEY": ADMIN}, cfg=cfg, gcp=FakeGcp(), store=store_a)
        app_b = App(environ={"BOOTSTRAP_ADMIN_KEY": ADMIN}, cfg=cfg, gcp=FakeGcp(), store=store_b)

        # Repeated ctx.tz_name calls within one Ctx and across requests make at most 1 backend.load("policy")
        ctx1 = svc_base.Ctx(app_a, app_a.config, None)
        self.assertEqual(ctx1.tz_name, "UTC")
        self.assertEqual(ctx1.tz_name, "UTC")
        self.assertEqual(ctx1.tz_name, "UTC")
        loads_after_first = backend.load_counts.get("policy", 0)
        self.assertEqual(loads_after_first, 1)

        ctx2 = svc_base.Ctx(app_a, app_a.config, None)
        self.assertEqual(ctx2.tz_name, "UTC")
        self.assertEqual(backend.load_counts.get("policy", 0), 1)

        # Warm instance B cache too
        ctx_b0 = svc_base.Ctx(app_b, app_b.config, None)
        self.assertEqual(ctx_b0.tz_name, "UTC")

        # Update via PUT /v1/caps/policy on Instance A -> immediately visible on Instance A
        with LiveTestServer(app_a) as srv_a, LiveTestServer(app_b) as srv_b:
            st, pol, _ = srv_a.request("PUT", "/v1/caps/policy", token=ADMIN,
                                       body={"workspace_timezone": "Asia/Seoul"})
            self.assertEqual(st, 200, pol)
            self.assertEqual(pol["workspace_timezone"], "Asia/Seoul")

            st, ha, _ = srv_a.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st, 200, ha)
            self.assertEqual(ha["workspace_timezone"], "Asia/Seoul")

            # Instance B still had cached read until ?fresh=true clears policy + tz cache
            st, hb_fresh, _ = srv_b.request("GET", "/v1/health?fresh=true", token=ADMIN)
            self.assertEqual(st, 200, hb_fresh)
            self.assertEqual(hb_fresh["workspace_timezone"], "Asia/Seoul")

    def test_runtime_workspace_timezone_propagates_to_usage_caps_billing_and_enforcer(self):
        cfg = make_test_config(
            workspace={"timezone": "UTC"},
            caps={"usage_source": "logging", "enforcement_mode": "manual", "enforcement_backend": "notify_only"},
        )
        gcp = FakeGcp()
        # 2026-12-18T16:30:00Z == 2026-12-19 01:30 KST (different calendar day in UTC vs Asia/Seoul!)
        event_ts = dt.datetime(2026, 12, 18, 16, 30, 0, tzinfo=dt.timezone.utc)
        gcp.log_entries.append(make_inference_entry(
            "alice@company.com", model="gemini-test-pro", prompt=500, cand=200, ts=event_ts,
        ))
        app, _ = build_test_app(cfg=cfg, gcp=gcp, bootstrap_key=ADMIN)

        with LiveTestServer(app) as srv:
            # Before override: range.timezone == "UTC", event lands on 2026-12-18 bucket,
            # and /v1/billing/users?month=2026-12 queries starting at 2026-12-01T00:00:00Z.
            st, u_utc, _ = srv.request(
                "GET", "/v1/usage/users/alice%40company.com?start=2026-12-18&end=2026-12-19&fresh=true",
                token=ADMIN,
            )
            self.assertEqual(st, 200, u_utc)
            self.assertEqual(u_utc["range"]["timezone"], "UTC")
            ts_utc = {row["date"]: row["requests"] for row in u_utc["timeseries"]}
            self.assertEqual(ts_utc["2026-12-18"], 1)
            self.assertEqual(ts_utc["2026-12-19"], 0)

            app.cache.clear("usage")
            gcp.rest_calls.clear()
            st, b_utc, _ = srv.request("GET", "/v1/billing/users?month=2026-12", token=ADMIN)
            self.assertEqual(st, 200, b_utc)
            billing_utc_filters = [
                (body or {}).get("filter", "") for _m, url, _p, body in gcp.rest_calls
                if "entries:list" in url
            ]
            self.assertTrue(any('timestamp>="2026-12-01T00:00:00Z"' in f for f in billing_utc_filters),
                            billing_utc_filters)

            # Switch runtime workspace_timezone to Asia/Seoul via PUT /v1/caps/policy
            st, pol, _ = srv.request("PUT", "/v1/caps/policy", token=ADMIN,
                                     body={"workspace_timezone": "Asia/Seoul", "period": "daily"})
            self.assertEqual(st, 200, pol)
            self.assertEqual(pol["workspace_timezone"], "Asia/Seoul")
            self.assertEqual(pol["current_window"]["timezone"], "Asia/Seoul")

            # /v1/usage/users and /v1/usage/users/{email}: range.timezone == "Asia/Seoul" and event shifts to 2026-12-19!
            st, u_list, _ = srv.request(
                "GET", "/v1/usage/users?start=2026-12-18&end=2026-12-19&fresh=true", token=ADMIN,
            )
            self.assertEqual(st, 200, u_list)
            self.assertEqual(u_list["range"]["timezone"], "Asia/Seoul")

            st, u_kst, _ = srv.request(
                "GET", "/v1/usage/users/alice%40company.com?start=2026-12-18&end=2026-12-19&fresh=true",
                token=ADMIN,
            )
            self.assertEqual(st, 200, u_kst)
            self.assertEqual(u_kst["range"]["timezone"], "Asia/Seoul")
            ts_kst = {row["date"]: row["requests"] for row in u_kst["timeseries"]}
            self.assertEqual(ts_kst["2026-12-18"], 0)
            self.assertEqual(ts_kst["2026-12-19"], 1)

            # /v1/usage/models and /v1/usage/groups also receive range.timezone == "Asia/Seoul"
            st, m_kst, _ = srv.request(
                "GET", "/v1/usage/models?start=2026-12-18&end=2026-12-19", token=ADMIN,
            )
            self.assertEqual(st, 200, m_kst)
            self.assertEqual(m_kst["range"]["timezone"], "Asia/Seoul")

            st, g_kst, _ = srv.request(
                "GET", "/v1/usage/groups?start=2026-12-18&end=2026-12-19", token=ADMIN,
            )
            self.assertEqual(st, 200, g_kst)
            self.assertEqual(g_kst["range"]["timezone"], "Asia/Seoul")

            # /v1/caps/users uses Asia/Seoul in period.timezone
            st, c_kst, _ = srv.request("GET", "/v1/caps/users?fresh=true", token=ADMIN)
            self.assertEqual(st, 200, c_kst)
            self.assertEqual(c_kst["period"]["timezone"], "Asia/Seoul")

            # /v1/billing/users uses Asia/Seoul month bounds: 2026-12-01 00:00 KST == 2026-11-30T15:00:00Z!
            gcp.rest_calls.clear()
            st, b_kst, _ = srv.request("GET", "/v1/billing/users?month=2026-12", token=ADMIN)
            self.assertEqual(st, 200, b_kst)
            billing_kst_filters = [
                (body or {}).get("filter", "") for _m, url, _p, body in gcp.rest_calls
                if "entries:list" in url
            ]
            self.assertTrue(any('timestamp>="2026-11-30T15:00:00Z"' in f for f in billing_kst_filters),
                            billing_kst_filters)

        # Verify enforce_job.py propagates policy.workspace_timezone via ctx.tz_name
        seen_tz = []
        orig_enforce = caps.enforce_cycle

        def _spy_enforce(ctx, **kwargs):
            seen_tz.append(ctx.tz_name)
            return orig_enforce(ctx, **kwargs)

        with mock.patch.object(caps, "enforce_cycle", side_effect=_spy_enforce), \
                mock.patch("sys.stdout", new=io.StringIO()):
            rc = enforce_job.main(["--dry-run", "--trigger", "scheduler"], app=app, environ={})
        self.assertEqual(rc, enforce_job.EXIT_OK)
        self.assertEqual(seen_tz, ["Asia/Seoul"])


class RegionTimezoneDefaultScriptTests(unittest.TestCase):
    def _deploy(self, args, service_env=None, extra_env=None):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            env.pop("WORKSPACE_TIMEZONE", None)
            if extra_env:
                env.update(extra_env)
            gcloud = os.path.join(tmp, "bin", "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write(FAKE_GCLOUD_WITH_SERVICE)
            os.chmod(gcloud, 0o755)
            if service_env is not None:
                path = os.path.join(tmp, "service.json")
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(_service(service_env), fh)
                env["FAKE_SERVICE"] = path
            res = subprocess.run(
                ["bash", os.path.join(ROOT, "scripts", "deploy.sh"), "--project", HUB, "--dry-run"] + args,
                capture_output=True, text=True, env=env, timeout=120, cwd=ROOT,
            )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        return res.stdout

    @staticmethod
    def _service_line(out: str) -> str:
        return next(line for line in out.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in line)

    @staticmethod
    def _enforcer_line(out: str) -> str:
        return next(line for line in out.splitlines() if "gcloud run jobs " in line and "gcp-ai-usage-caps-api-enforcer" in line)

    def test_default_timezone_for_region_mappings_and_iana_validity(self):
        cases = [
            ("asia-northeast3", "Asia/Seoul"),
            ("ASIA-NORTHEAST3", "Asia/Seoul"),
            ("asia-northeast1", "Asia/Tokyo"),
            ("asia-northeast2", "Asia/Tokyo"),
            ("asia-east1", "Asia/Taipei"),
            ("asia-east2", "Asia/Hong_Kong"),
            ("asia-southeast1", "Asia/Singapore"),
            ("asia-southeast2", "Asia/Jakarta"),
            ("asia-south1", "Asia/Kolkata"),
            ("asia-south2", "Asia/Kolkata"),
            ("australia-southeast1", "Australia/Sydney"),
            ("australia-southeast2", "Australia/Sydney"),
            ("europe-west2", "Europe/London"),
            ("europe-west1", "Europe/Berlin"),
            ("europe-west3", "Europe/Berlin"),
            ("europe-west4", "Europe/Berlin"),
            ("europe-west6", "Europe/Berlin"),
            ("europe-west8", "Europe/Berlin"),
            ("europe-west9", "Europe/Berlin"),
            ("europe-west10", "Europe/Berlin"),
            ("europe-west12", "Europe/Berlin"),
            ("europe-central2", "Europe/Berlin"),
            ("europe-southwest1", "Europe/Berlin"),
            ("us-central1", "America/Chicago"),
            ("us-east1", "America/New_York"),
            ("us-west1", "America/Los_Angeles"),
            ("me-central1", "UTC"),
            ("unknown-region9", "UTC"),
            ("", "UTC"),
        ]
        script = "set -euo pipefail; source scripts/lib/common.sh\n" + "\n".join(
            f'printf "%s=%s\\n" "{reg}" "$(default_timezone_for_region "{reg}")"' for reg, _ in cases
        )
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, cwd=ROOT, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        got = dict(line.split("=", 1) for line in res.stdout.splitlines() if "=" in line)
        for reg, expected in cases:
            self.assertEqual(got.get(reg), expected, f"region={reg}")
            self.assertTrue(config.valid_timezone(expected), f"not valid IANA: {expected}")

    def test_fresh_install_defaults_timezone_from_region_on_service_and_enforcer(self):
        out_seoul = self._deploy([])  # default --region asia-northeast3
        self.assertIn("WORKSPACE_TIMEZONE=Asia/Seoul", self._service_line(out_seoul))
        self.assertIn("WORKSPACE_TIMEZONE=Asia/Seoul", self._enforcer_line(out_seoul))

        out_tokyo = self._deploy(["--region", "asia-northeast1"])
        self.assertIn("WORKSPACE_TIMEZONE=Asia/Tokyo", self._service_line(out_tokyo))
        self.assertIn("WORKSPACE_TIMEZONE=Asia/Tokyo", self._enforcer_line(out_tokyo))

        out_fallback = self._deploy(["--region", "me-central1"])
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._service_line(out_fallback))
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._enforcer_line(out_fallback))

    def test_explicit_timezone_utc_flag_and_env_are_preserved(self):
        out_flag = self._deploy(["--region", "asia-northeast3", "--timezone", "UTC"])
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._service_line(out_flag))
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._enforcer_line(out_flag))
        self.assertNotIn("WORKSPACE_TIMEZONE=Asia/Seoul", self._service_line(out_flag))

        out_env = self._deploy(["--region", "asia-northeast3"], extra_env={"WORKSPACE_TIMEZONE": "UTC"})
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._service_line(out_env))
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._enforcer_line(out_env))

    def test_existing_service_timezone_preserved_and_legacy_unset_defaults_from_region(self):
        # Existing service already has WORKSPACE_TIMEZONE=UTC -> keep UTC (do not overwrite with Asia/Seoul)
        out_existing = self._deploy([], service_env={"WORKSPACE_TIMEZONE": "UTC"})
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._service_line(out_existing))
        self.assertIn("WORKSPACE_TIMEZONE=UTC", self._enforcer_line(out_existing))
        self.assertNotIn("WORKSPACE_TIMEZONE=Asia/Seoul", self._service_line(out_existing))

        # Legacy existing service had no WORKSPACE_TIMEZONE -> fill from region default (Asia/Seoul)
        out_legacy = self._deploy([], service_env={"ENFORCEMENT_MODE": "auto"})
        self.assertIn("WORKSPACE_TIMEZONE=Asia/Seoul", self._service_line(out_legacy))
        self.assertIn("WORKSPACE_TIMEZONE=Asia/Seoul", self._enforcer_line(out_legacy))


if __name__ == "__main__":
    unittest.main()
