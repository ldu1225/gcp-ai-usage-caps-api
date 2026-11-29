"""Live-campaign regressions (agent C): exact usage counts while the BigQuery sink fills, adopted same-dataset sinks,
portable dataset grant commands."""

import datetime as dt
import os
import subprocess
import unittest
from unittest import mock

from usage_caps_api import preflight
from usage_caps_api.services import readiness_data, usage

UTC = dt.timezone.utc
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


class _Src:
    label = "bq:hub.ds.aiplatform_googleapis_com_inference_request"
    project = "hub-proj"


class _Ctx:
    def __init__(self, projects, central=True, settle=900):
        self.projects = list(projects)
        self.project = projects[0]
        self.central_audit_project = "hub-proj" if central else ""
        self.config = {"caps": {"usage_source": "auto", "bq_settle_seconds": settle}}
        self.sources = []

    def audit_source(self, kind, optional=False):
        return _Src() if kind == usage.VERTEX_INFERENCE_SINK else None

    def run(self, tasks):
        out = {}
        for k, fn in tasks.items():
            try:
                out[k] = (True, fn())
            except Exception as err:  # noqa: BLE001
                out[k] = (False, err)
        return out

    def add_source(self, label):
        self.sources.append(label)

    def warn_error(self, *a, **k):
        pass


def _row(project, ts):
    return {"project": project, "ts": ts, "log_ts": ts, "model": "m", "counts": {"requests": 1}}


class SettledHorizonTests(unittest.TestCase):
    """Log Router streams rows into BigQuery late and out of order. Fresh reads must stay exact at every moment."""

    def _simulate(self, entries, streamed, now, projects=("hub-proj",), central=True):
        """entries: [(project, ts)] in Cloud Logging; streamed: subset already in BigQuery."""

        def fake_bq(ctx, src, start, end):
            return [_row(p, t) for p, t in streamed if start <= t < end]

        def fake_logging(ctx, start, end, need_audit=True, ranges=None):
            ranges = ranges if ranges is not None else {p: (start, end) for p in ctx.projects}
            rows = [_row(p, t) for p, t in entries if p in ranges and ranges[p][0] <= t < ranges[p][1]]
            return rows, [], False

        ctx = _Ctx(projects, central=central)
        start, end = now - dt.timedelta(days=1), now + dt.timedelta(days=1)
        with mock.patch.object(usage, "_bq_vertex_inference", fake_bq), \
                mock.patch.object(usage, "_logging_vertex", fake_logging):
            inf, _, _ = usage._fetch_vertex_raw(ctx, start, end, fresh=True)
        return sum(r["counts"]["requests"] for r in inf or [])

    def test_out_of_order_streaming_never_drops_or_doubles(self):
        now = dt.datetime.now(UTC)
        old = [("hub-proj", now - dt.timedelta(hours=2, minutes=i)) for i in range(5)]  # settled, in BQ
        recent = [("hub-proj", now - dt.timedelta(seconds=s)) for s in (90, 60, 30)]     # still streaming
        entries = old + recent
        # live observation: the NEWEST recent row reached BigQuery first, then the others
        for streamed_recent in ([], recent[2:], recent[1:], recent):
            self.assertEqual(self._simulate(entries, old + streamed_recent, now), len(entries), streamed_recent)

    def test_spoke_without_table_and_hub_with_table_per_project_mode(self):
        now = dt.datetime.now(UTC)
        hub_old = [("hub-proj", now - dt.timedelta(hours=1))]
        spoke = [("spoke-proj", now - dt.timedelta(seconds=40)), ("spoke-proj", now - dt.timedelta(seconds=20))]

        with mock.patch.object(usage, "_sources_of", lambda src: [_Src()]):
            n = self._simulate(hub_old + spoke, hub_old, now, projects=("hub-proj", "spoke-proj"), central=False)
        self.assertEqual(n, 3)

    def test_cutoff_is_clamped_and_minute_aligned(self):
        ctx = _Ctx(["p1"], settle=900)
        now = dt.datetime(2026, 11, 29, 7, 30, 45, tzinfo=UTC)
        start, end = dt.datetime(2026, 11, 1, tzinfo=UTC), dt.datetime(2026, 12, 1, tzinfo=UTC)
        self.assertEqual(usage.bq_settle_cutoff(ctx, start, end, now=now), dt.datetime(2026, 11, 29, 7, 15, tzinfo=UTC))
        self.assertEqual(usage.bq_settle_cutoff(ctx, now - dt.timedelta(minutes=5), end, now=now),
                         now - dt.timedelta(minutes=5))  # whole window inside the horizon -> Cloud Logging only
        past_end = dt.datetime(2026, 11, 2, tzinfo=UTC)
        self.assertEqual(usage.bq_settle_cutoff(ctx, start, past_end, now=now), past_end)


class DatasetGrantCommandTests(unittest.TestCase):
    def test_remediation_uses_dcl_grant_not_allowlisted_iam(self):
        cmd = readiness_data.dataset_writer_grant_cmd("serviceAccount:w@x.iam.gserviceaccount.com", "p-1", "ds", "US")
        self.assertNotIn("add-iam-policy-binding", cmd)
        self.assertIn("--location=US", cmd)
        self.assertIn("GRANT `roles/bigquery.dataEditor` ON SCHEMA `p-1.ds`", cmd)
        self.assertIn('"serviceAccount:w@x.iam.gserviceaccount.com"', cmd)

    def test_installer_helper_matches(self):
        out = subprocess.run(["bash", "-c", "source scripts/lib/common.sh; dataset_writer_cmd serviceAccount:a@b.com p1 d1"],
                             cwd=ROOT, capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, "bq query --project_id=p1 --nouse_legacy_sql 'GRANT `roles/bigquery.dataEditor` ON SCHEMA "
                              "`p1.d1` TO \"serviceAccount:a@b.com\"'")


class ReuseSameDatasetSinkTests(unittest.TestCase):
    """--reuse-dataset P:D --reuse-sinks with a customer sink already routing Gemini Platform logs into P:D."""

    CUSTOMER_FILTER = ('log_id("aiplatform.googleapis.com/inference_request") OR (log_id("cloudaudit.googleapis.com/'
                       'data_access") AND protoPayload.serviceName="aiplatform.googleapis.com")')

    def _report(self, with_our_sink: bool):
        from tests.unit import test_readiness as tr
        cloud = tr.FakeCloud()
        sinks = cloud.projects[tr.SPOKE]["sinks"]
        customer = {"name": "customer-ai-logs", "filter": self.CUSTOMER_FILTER, "writerIdentity": "serviceAccount:w@x.com",
                    "destination": "bigquery.googleapis.com/projects/%s/datasets/ge_analytics" % tr.HUB}
        if with_our_sink:
            sinks.insert(2, customer)        # our sink (full filter) from an earlier run stays at index 3
        else:
            sinks[2] = customer
        case = tr.ReadinessEngineTests("test_all_green_environment_is_ready")
        report = case.run_report(cloud)
        return tr, report, dict(line.split("=", 1) for line in preflight.env_lines(report))

    def test_env_lists_only_logs_the_customer_sink_misses(self):
        tr, report, env = self._report(with_our_sink=False)
        data = tr.one(report, "logging.sink.bigquery", tr.SPOKE)["data"]
        self.assertEqual(data["foreign_same_destination"], ["customer-ai-logs"])
        self.assertIn("spoke-proj:customer-ai-logs", env["PREFLIGHT_ADOPT_SINKS"])
        entry = [e for e in env["PREFLIGHT_SINK_MISSING_LOGS"].split(",") if e.startswith("spoke-proj@")][0]
        missing = entry.split("@", 1)[1].split("+")
        self.assertIn("businessaicode.googleapis.com/inference_response", missing)
        self.assertNotIn("aiplatform.googleapis.com/inference_request", missing)
        self.assertNotIn("cloudaudit.googleapis.com/data_access", missing)

    def test_our_previous_sink_does_not_hide_missing_logs(self):
        _, _, env = self._report(with_our_sink=True)
        entry = [e for e in env["PREFLIGHT_SINK_MISSING_LOGS"].split(",") if e.startswith("spoke-proj@")][0]
        self.assertIn("businessaicode.googleapis.com/inference_response", entry)

    def _ensure(self, missing_env: str, adopt: str):
        script = (
            'source scripts/lib/common.sh; init_defaults; REUSE_SINKS=1; DRY_RUN=1; AI_SINK=gcp-ai-usage-caps-api-ai-logs; '
            'AI_LOG_FILTER=FULL; PREFLIGHT_ADOPT_SINKS="%s"; PREFLIGHT_SINK_MISSING_LOGS="%s"; '
            'probe() { return 1; }; ensure_bq_sink p1 p1 existing_ai_logs' % (adopt, missing_env))
        return subprocess.run(["/bin/bash", "-c", script], cwd=ROOT, capture_output=True, text=True, check=True).stdout

    def test_installer_routes_only_missing_logs_into_same_dataset(self):
        out = self._ensure("p1@businessaicode.googleapis.com/inference_response", "p1:customer-ai-logs")
        self.assertIn('--log-filter=log_id("businessaicode.googleapis.com/inference_response")', out)
        self.assertNotIn("inference_request", out)
        self.assertNotIn("FULL", out)

    def test_installer_skips_when_customer_sink_covers_everything(self):
        out = self._ensure("p1@", "p1:customer-ai-logs")
        self.assertNotIn("sinks create", out)
        self.assertIn("adopted", out)

    def test_other_destination_adoption_unchanged(self):
        out = self._ensure("", "p1:corp-ai-export")
        self.assertNotIn("sinks create", out)
        self.assertIn("adopting existing AI log sink", out)


class E2EHarnessJobStartedTests(unittest.TestCase):
    def test_waits_for_enforcer_job_before_checking_deny(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("e2e_live_test_c", os.path.join(ROOT, "scripts", "e2e_live_test.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        run = mod.Run.__new__(mod.Run)
        states = iter(["over_cap", "over_cap", "suspended"])
        run.user_cap = lambda: {"status": next(states)}
        with mock.patch.object(mod.time, "sleep", lambda s: None):
            self.assertEqual(run.wait_suspended({"result": "job_started"})["status"], "suspended")
        states3 = iter(["over_cap", "blocked"])
        run.user_cap = lambda: {"status": next(states3)}
        with mock.patch.object(mod.time, "sleep", lambda s: None):
            self.assertEqual(run.wait_suspended({"result": "job_started"})["status"], "blocked")
        states2 = iter(["over_cap"])
        run.user_cap = lambda: {"status": next(states2)}
        self.assertEqual(run.wait_suspended({"result": "success"})["status"], "over_cap")  # in-process: no wait


if __name__ == "__main__":
    unittest.main()
