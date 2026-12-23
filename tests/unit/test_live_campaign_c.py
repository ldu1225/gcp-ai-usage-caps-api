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

    def audit_source(self, kind, optional=False, fresh=False):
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
            self.assertEqual(run.wait_suspended({"result": "job_started"}, want=("suspended", "blocked"))["status"],
                             "blocked")
        states2 = iter(["over_cap"])
        run.user_cap = lambda: {"status": next(states2)}
        self.assertEqual(run.wait_suspended({"result": "success"})["status"], "over_cap")  # in-process: no wait


class SpendCapCurrencyAndScopeTests(unittest.TestCase):
    """Non-USD billing accounts (live: KRW personal account) and the outside-workspace guard."""

    def _app(self, currency="KRW"):
        from tests.unit.support import build_test_app, make_test_config
        cfg = make_test_config(workspace={"billing": {"account_id": "012345-6789AB-CDEF01"}},
                               caps={"spend_caps_enabled": True})
        app, fake = build_test_app(cfg=cfg)
        fake.rest_handlers.append((lambda m, u, p, b: "cloudbilling.googleapis.com/v1/billingAccounts/" in u,
                                   {"currencyCode": currency}))
        return app, fake

    def test_krw_cap_created_in_billing_currency_and_usd_refused_with_hint(self):
        from tests.unit.support import LiveTestServer
        app, fake = self._app("KRW")
        tok = "gcpai_boot_secret_1234567890"
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project", body={"monthly_usd": 1}, token=tok)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "currency_mismatch")
            self.assertIn('"currency": "KRW"', body["apply_result"]["message"])
            self.assertEqual(fake.budgets, [])
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"amount": 100.4, "currency": "krw"}, token=tok)
            self.assertEqual(st, 200, body)
            self.assertEqual(body["apply_result"]["status"], "created")
            self.assertEqual(body["configured"]["currency"], "KRW")
            self.assertIsNone(body["configured"]["monthly_usd"])
            spec = fake.budgets[0]["amount"]["specifiedAmount"]
            self.assertEqual(spec, {"currencyCode": "KRW", "units": "100", "nanos": 0})
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"amount": 100, "currency": "KRW"}, token=tok)
            self.assertEqual(body["apply_result"]["status"], "unchanged")
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"amount": 5000, "currency": "KRW"}, token=tok)
            self.assertEqual(body["apply_result"]["status"], "updated")
            self.assertEqual(fake.budgets[0]["amount"]["specifiedAmount"]["units"], "5000")
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"amount": 5, "currency": "dollars"}, token=tok)
            self.assertEqual(st, 400)

    def test_usd_accounts_keep_monthly_usd(self):
        from tests.unit.support import LiveTestServer
        app, fake = self._app("USD")
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project", body={"monthly_usd": 12.5},
                                      token="gcpai_boot_secret_1234567890")
            self.assertEqual(body["apply_result"]["status"], "created")
            self.assertEqual(fake.budgets[0]["amount"]["specifiedAmount"],
                             {"currencyCode": "USD", "units": "12", "nanos": 500000000})

    def test_outside_workspace_is_422_and_not_persisted(self):
        from tests.unit.support import LiveTestServer
        app, fake = self._app("USD")
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/someone-elses-project", body={"monthly_usd": 1},
                                      token="gcpai_boot_secret_1234567890")
            self.assertEqual(st, 422)
            doc, _ = app.store.load("project_caps")
            self.assertNotIn("someone-elses-project", doc.get("projects") or {})
            self.assertEqual(fake.budgets, [])


class DenyReadQuotaTests(unittest.TestCase):
    """IAM v2 deny-policy reads hitting 429 RESOURCE_EXHAUSTED (live: G1 aborted POST /v1/caps/enforce)."""

    AP = "cloudresourcemanager.googleapis.com/projects/proj-a1"
    PID = "gcp-ai-caps-managed"

    def setUp(self):
        from usage_caps_api.services import enforcers
        self.enf = enforcers
        enforcers._QUOTA_PRESSURE["at"] = None
        self.addCleanup(lambda: enforcers._QUOTA_PRESSURE.update(at=None))

    def _client(self, responses, waits=(1, 2, 4), *, read_only=False):
        from usage_caps_api.cache import TTLCache
        from usage_caps_api.gcp import GcpError
        calls, slept = [], []

        class App:
            cache = TTLCache()

        class Ctx:
            app = App()
            config = {}

            def rest(self, method, url, **kw):
                calls.append(url)
                r = responses.pop(0)
                if r == 429:
                    raise GcpError("rate_limited", status=429, message="Quota exceeded")
                return r

        client = self.enf.DenyPolicyClient(Ctx(), sleep=slept.append, quota_waits=waits, read_only=read_only)
        return client, calls, slept

    def test_backoff_then_success(self):
        client, calls, slept = self._client([429, 429, {"etag": "e1", "rules": []}])
        self.assertEqual(client.get(self.AP, self.PID, fresh=True)["etag"], "e1")
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(slept), 2)
        self.assertTrue(slept[0] < slept[1])  # exponential (+ jitter)

    def test_exhausted_quota_falls_back_to_last_good_read(self):
        client, calls, slept = self._client([{"etag": "e1", "rules": []}, 429, 429, 429, 429], waits=(1, 2, 4))
        self.assertEqual(client.get(self.AP, self.PID)["etag"], "e1")
        self.assertEqual(client.get(self.AP, self.PID, fresh=True)["etag"], "e1")  # 4 x 429 -> last good

    def test_exhausted_quota_without_last_good_still_raises(self):
        from usage_caps_api.gcp import GcpError
        client, _, _ = self._client([429, 429], waits=(1,))
        with self.assertRaises(GcpError):
            client.get(self.AP, self.PID, fresh=True)

    def test_fresh_is_live_normally_but_floored_under_quota_pressure(self):
        # Status polling (read_only=True) reuses recent cache under quota pressure;
        # enforcement/write clients (read_only=False) ALWAYS read live on fresh=True (FUZZ-7).
        ro, ro_calls, _ = self._client([{"etag": "e1"}, {"etag": "e2"}, {"etag": "e3"}], read_only=True)
        ro.get(self.AP, self.PID, fresh=True)
        self.assertEqual(ro.get(self.AP, self.PID, fresh=True)["etag"], "e2")  # no pressure: live read
        self.enf._QUOTA_PRESSURE["at"] = __import__("time").monotonic()
        self.assertEqual(ro.get(self.AP, self.PID, fresh=True)["etag"], "e2")  # pressure + read_only: reused (<15s)
        self.assertEqual(len(ro_calls), 2)

        rw, rw_calls, _ = self._client([{"etag": "e1"}, {"etag": "e2"}, {"etag": "e3"}], read_only=False)
        rw.get(self.AP, self.PID, fresh=True)
        self.assertEqual(rw.get(self.AP, self.PID, fresh=True)["etag"], "e2")
        self.enf._QUOTA_PRESSURE["at"] = __import__("time").monotonic()
        self.assertEqual(rw.get(self.AP, self.PID, fresh=True)["etag"], "e3")  # write client fresh=True MUST stay live
        self.assertEqual(len(rw_calls), 3)

    def test_fresh_read_is_live_on_a_freshly_started_container(self):
        # Cloud Run sandboxes start with a monotonic clock near 0; "no 429 yet" must not look like quota pressure.
        from unittest import mock
        with mock.patch.object(self.enf.time, "monotonic", return_value=5.0):
            client, calls, _ = self._client([{"etag": "e1"}, {"etag": "e2"}])
            client.get(self.AP, self.PID, fresh=True)
            self.assertEqual(client.get(self.AP, self.PID, fresh=True)["etag"], "e2")
        self.assertEqual(len(calls), 2)


class FreshContainerClockTests(unittest.TestCase):
    """Cloud Run sandboxes start with time.monotonic() near 0: "never happened" must not be modelled as monotonic 0."""

    def test_api_key_last_used_is_recorded_on_a_freshly_started_container(self):
        from unittest import mock
        from tests.unit.support import build_test_app
        from usage_caps_api import auth
        app, _ = build_test_app()

        def seed(doc):
            doc["keys"] = [{"id": "k_fresh", "name": "fresh"}]
        app.store.mutate(auth.API_KEYS_DOC, seed)
        with mock.patch.object(auth.time, "monotonic", return_value=5.0):
            app.authenticator._touch_last_used("k_fresh")  # pylint: disable=protected-access
        doc, _ = app.store.load(auth.API_KEYS_DOC)
        self.assertTrue(doc["keys"][0].get("last_used_at"))

class SpendCapInstallRoleTests(unittest.TestCase):
    """Live: costsManager alone -> budgets with spendCap are PERMISSION_DENIED; the capped project needs
    billing.resourcebudgets.configureSpendCap."""

    def test_deploy_dry_run_grants_spend_cap_role_on_hub_and_managed_projects(self):
        import tempfile
        from tests.unit import test_readiness as tr
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = tr._stub_env(tmp)
            res = subprocess.run(["bash", os.path.join(ROOT, "scripts", "deploy.sh"), "--project", tr.HUB,
                                  "--managed-projects", "spoke-a", "--spend-caps", "--billing-account",
                                  "0128D2-60A51B-174CE1", "--dry-run"], capture_output=True, text=True, env=env,
                                 timeout=120, cwd=ROOT)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = res.stdout
            self.assertIn("roles/billing.costsManager", out)
            for pid in (tr.HUB, "spoke-a"):
                self.assertIn("gcloud iam roles create gcpAiCapsSpendCapConfigurer --project=%s" % pid, out)
                self.assertIn("--role=projects/%s/roles/gcpAiCapsSpendCapConfigurer" % pid, out)
            self.assertIn("billing.resourcebudgets.configureSpendCap", out)

    def test_no_spend_cap_role_without_flag(self):
        import tempfile
        from tests.unit import test_readiness as tr
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = tr._stub_env(tmp)
            res = subprocess.run(["bash", os.path.join(ROOT, "scripts", "deploy.sh"), "--project", tr.HUB, "--dry-run"],
                                 capture_output=True, text=True, env=env, timeout=120, cwd=ROOT)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertNotIn("gcpAiCapsSpendCapConfigurer", res.stdout)

    def test_denied_apply_explains_both_permissions(self):
        from tests.unit.support import LiveTestServer, build_test_app, make_test_config
        from usage_caps_api.gcp import GcpError
        cfg = make_test_config(workspace={"billing": {"account_id": "012345-6789AB-CDEF01"}},
                               caps={"spend_caps_enabled": True})
        app, fake = build_test_app(cfg=cfg)

        def deny(m, u, p, b):
            raise GcpError("denied", status=403, message="The caller does not have permission")
        fake.rest_handlers.append((lambda m, u, p, b: m == "POST" and u.endswith("/budgets"), deny))
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project", body={"monthly_usd": 1},
                                      token="gcpai_boot_secret_1234567890")
        res = body["apply_result"]
        self.assertEqual(res["status"], "failed")
        self.assertIn("billing.resourcebudgets.configureSpendCap on project test-ai-project", res["required_permissions"])
        self.assertIn("gcpAiCapsSpendCapConfigurer", res["remediation"])


class HubInferenceLoggingRetryTests(unittest.TestCase):
    """Live (new hub, aiplatform just enabled): setPublisherModelConfig answered a plain 403 PERMISSION_DENIED to the
    Owner; the installer gave up after one try and left Gemini Platform token logging off."""

    def _run(self, project, codes):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "n")
            seq = os.path.join(tmp, "codes")
            with open(seq, "w") as fh:
                fh.write("\n".join(codes) + "\n")
            curl = os.path.join(tmp, "curl")
            with open(curl, "w") as fh:
                fh.write("""#!/bin/bash
out=""; for a in "$@"; do [[ "$prev" == "-o" ]] && out="$a"; prev="$a"; done
if [[ " $* " == *fetchPublisherModelConfig* ]]; then echo '{}' > "$out"; printf 404; exit 0; fi
n=$(cat %s 2>/dev/null || echo 0); n=$((n+1)); echo $n > %s
code=$(sed -n "${n}p" %s); echo '{"error":{"status":"PERMISSION_DENIED","message":"Permission denied"}}' > "$out"
printf "%%s" "${code:-200}"
""" % (state, state, seq))
            os.chmod(curl, 0o755)
            gcloud = os.path.join(tmp, "gcloud")
            with open(gcloud, "w") as fh:
                fh.write("#!/bin/bash\necho tok\n")
            os.chmod(gcloud, 0o755)
            script = ("source scripts/lib/common.sh; sleep() { :; }; HUB=hub-proj; DRY_RUN=0; "
                      "VERTEX_LOGGING_ENDPOINT=https://aiplatform.googleapis.com/v1beta1; "
                      "enable_vertex_inference_logging %s; cat %s" % (project, state))
            res = subprocess.run(["/bin/bash", "-c", script], cwd=ROOT, capture_output=True, text=True,
                                 env=dict(os.environ, PATH=tmp + ":" + os.environ["PATH"]))
            return res.stdout + res.stderr, res.stdout.strip().splitlines()[-1]

    def test_hub_retries_plain_403_until_enabled(self):
        out, calls = self._run("hub-proj", ["403", "403", "200"])
        self.assertIn("inference request metadata logging ENABLED", out)
        self.assertEqual(calls, "3")

    def test_spoke_plain_403_is_not_retried(self):
        out, calls = self._run("spoke-a", ["403", "200"])
        self.assertIn("permission denied", out)
        self.assertEqual(calls, "1")


if __name__ == "__main__":
    unittest.main()
