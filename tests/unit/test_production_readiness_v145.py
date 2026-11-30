"""v1.4.5 production-readiness regressions.

REL-01  The installer printed the bootstrap admin key (terminal scrollback / CI logs / screen shares).
REL-02  SIGTERM deadlocked the server: `httpd.shutdown()` was called on the thread running `serve_forever()`.
REL-03  The stated version drifted between README, OpenAPI, the package and the changelog.
REL-04  Example client: non-integer `Retry-After` raised ValueError; some path parameters were not URL-encoded.
REL-05  The installer could not be pinned to a release tag.
REL-06  DEF-01 exclusions were invisible: nothing told an operator how many Gemini Platform copies were dropped.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import os
import pathlib
import re
import signal
import subprocess
import sys
import unittest

from tests.unit.support import build_test_app, make_inference_entry, make_test_config, make_vertex_entry

import usage_caps_api
from usage_caps_api import auth
from usage_caps_api.services import base as svc_base
from usage_caps_api.services import usage, usage_facts

ROOT = pathlib.Path(__file__).resolve().parents[2]
UTC = dt.timezone.utc


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class Rel01InstallerNeverPrintsKeysTests(unittest.TestCase):
    PRINTERS = re.compile(r"^\s*(echo|info|warn|printf|die|ok)\b")

    def test_deploy_never_echoes_the_bootstrap_key(self):
        offenders = [line for line in _read("scripts/deploy.sh").splitlines()
                     if "GENERATED_KEY" in line and self.PRINTERS.match(line) and "gcloud secrets" not in line]
        self.assertEqual(offenders, [], "deploy.sh must not print the bootstrap admin key")

    def test_summary_points_to_secret_manager(self):
        text = _read("scripts/deploy.sh")
        self.assertIn("gcloud secrets versions access latest --secret=${BOOT_SECRET}", text)
        self.assertIn("never printed", text)


_SERVER_UNDER_SIGNAL = r"""
import http.server
from unittest import mock
from usage_caps_api import app as m


class FakeApp:
    config = {"server": {"host": "127.0.0.1", "port": 0}}
    store = mock.Mock(kind="memory")

    def make_handler(self):
        return http.server.BaseHTTPRequestHandler


real_server = m.Server


def make_server(*args, **kwargs):
    httpd = real_server(*args, **kwargs)
    # serve_forever() calls this on every loop turn: READY is only printed once the signal handlers are installed.
    httpd.service_actions = lambda: print("READY", flush=True)
    return httpd


m.App, m.Server, m._configure_logging = FakeApp, make_server, lambda: None
m.run_server()
print("STOPPED", flush=True)
"""


class Rel02GracefulShutdownTests(unittest.TestCase):
    def _run_and_signal(self, signum) -> tuple[int | None, str]:
        """Runs run_server() in a child process, signals it once it serves, returns (exit code, output).

        A child process is required: a handler that deadlocks serve_forever() cannot be recovered in-process, and
        the test must fail (not hang) when that regression comes back."""
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        proc = subprocess.Popen([sys.executable, "-c", _SERVER_UNDER_SIGNAL], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, env=env)
        try:
            first = proc.stdout.readline()
            self.assertEqual(first.strip(), "READY", "server did not start: %r" % first)
            proc.send_signal(signum)
            try:
                out, _ = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return None, ""
            return proc.returncode, out
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdout.close()

    def test_sigterm_stops_the_server_without_deadlock(self):
        code, out = self._run_and_signal(signal.SIGTERM)
        self.assertIsNotNone(code, "SIGTERM handler deadlocked serve_forever() (no exit within 10s)")
        self.assertEqual(code, 0, out)
        self.assertIn("STOPPED", out)

    def test_sigint_stops_the_server_without_deadlock(self):
        code, out = self._run_and_signal(signal.SIGINT)
        self.assertIsNotNone(code, "SIGINT handler deadlocked serve_forever() (no exit within 10s)")
        self.assertEqual(code, 0, out)
        self.assertIn("STOPPED", out)


class Rel03VersionConsistencyTests(unittest.TestCase):
    def test_every_stated_version_matches_the_package(self):
        v = usage_caps_api.__version__
        self.assertRegex(v, r"^\d+\.\d+\.\d+$")
        self.assertEqual(re.search(r"(?m)^  version: (\S+)$", _read("openapi.yaml")).group(1), v)
        self.assertEqual(re.search(r"(?m)^## \[(\d+\.\d+\.\d+)\]", _read("CHANGELOG.md")).group(1), v)
        for readme in ("README.md", "README.en.md"):
            text = _read(readme)
            self.assertEqual(set(re.findall(r"badge/API-(\d+\.\d+\.\d+)-", text)), {v}, readme)
            self.assertEqual(set(re.findall(r"API (?:버전|version) (\d+\.\d+\.\d+)", text)), {v}, readme)


def _load_client():
    spec = importlib.util.spec_from_file_location("caps_client_example", ROOT / "examples/python/caps_client.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Rel04ExampleClientTests(unittest.TestCase):
    def setUp(self):
        self.mod = _load_client()
        self.client = self.mod.CapsClient("https://caps.example.com", "gcpai_x")

    def test_retry_after_accepts_any_header_shape(self):
        delay = self.client._retry_delay
        self.assertEqual(delay("3", 0), 3.0)
        self.assertEqual(delay("1.5", 0), 1.5)
        self.assertEqual(delay(None, 2), 4.0)
        self.assertEqual(delay("Wed, 21 Oct 2026 07:28:00 GMT", 1), 2.0)
        self.assertEqual(delay("-5", 1), 2.0)
        self.assertEqual(delay("nan", 1), 2.0)
        self.assertEqual(delay("9999", 0), 30.0)

    def test_path_parameters_cannot_change_the_route(self):
        seen = []

        def fake_request(method, path, **_kw):
            seen.append(path)
            return {"status": "done", "done": True}

        self.client.request = fake_request
        evil = "x/../../admin/api-keys?a=1#f"
        c = self.client
        c.vertex_logging_status(evil)
        c.enable_vertex_logging(evil)
        c.get_model(evil)
        c.get_model_access(evil, evil)
        c.set_model_access(evil, evil, mode="allow")
        c.allow_model(evil, evil, evil)
        c.restrict_model(evil, evil, evil)
        c.quota_request(evil)
        c.user_usage(evil)
        c.user_projects(evil)
        self.assertEqual(len(seen), 10)
        for path in seen:
            self.assertNotIn("/..", path, path)
            self.assertNotIn("?", path, path)
            self.assertNotIn("#", path, path)
            self.assertNotIn("admin/api-keys", path, path)
            self.assertIn("x%2F..%2F..%2Fadmin%2Fapi-keys%3Fa%3D1%23f", path, path)

    def test_source_has_no_unencoded_id_interpolation(self):
        text = _read("examples/python/caps_client.py")
        for raw in ("% project_id", "% (scope_type, scope_id", "+ request_id)", "+ operation_id)"):
            self.assertNotIn(raw, text)


class Rel05InstallerPinTests(unittest.TestCase):
    def test_install_script_honours_caps_api_ref(self):
        text = _read("scripts/install.sh")
        self.assertIn('REPO_REF="${CAPS_API_REF:-main}"', text)
        self.assertIn('--branch "$REPO_REF"', text)
        self.assertIn('"$REPO_URL" "$REPO_REF"', text)
        self.assertNotIn('"$REPO_URL" main', text)

    def test_readmes_document_pinning(self):
        for readme in ("README.md", "README.en.md"):
            self.assertIn("CAPS_API_REF=v", _read(readme), readme)


def _ctx(app, params=None):
    caller = auth.Caller("r", "r", "api_key", frozenset(["usage:read", "admin"]), "r")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params={})


def _agy_copy(ts, n=0):
    e = make_vertex_entry(prompt=100_000, cand=20_000, ts=ts, insert_id="vx-agy-%d" % n)
    e["labels"]["goog-originating-logical-product-id"] = "48c6cd67-05ce-4112-a170-ad8e0c7c136c"
    return e


class Rel06ExclusionVisibilityTests(unittest.TestCase):
    def setUp(self):
        self.app, self.gcp = build_test_app(cfg=make_test_config())
        self.ts = dt.datetime.now(UTC) - dt.timedelta(hours=1)

    def test_users_and_facts_report_excluded_copies(self):
        self.gcp.log_entries = [make_inference_entry("alice@company.com", prompt=100_000, cand=20_000, ts=self.ts,
                                                     insert_id="agy-1"),
                                _agy_copy(self.ts, 1), _agy_copy(self.ts, 2)]
        users = usage.list_user_usage(_ctx(self.app))
        self.assertEqual(users["telemetry"]["excluded_duplicate_requests"], {"antigravity_origin": 2})
        facts = usage_facts.list_facts(_ctx(self.app, {"granularity": "day"}))
        self.assertEqual(facts["telemetry"]["excluded_duplicate_requests"], {"antigravity_origin": 2})

    def test_zero_when_nothing_is_excluded(self):
        self.gcp.log_entries = [make_vertex_entry(prompt=1000, cand=500, ts=self.ts, insert_id="vx-plain")]
        users = usage.list_user_usage(_ctx(self.app))
        self.assertEqual(users["telemetry"]["excluded_duplicate_requests"], {"antigravity_origin": 0})

    def test_openapi_documents_the_field(self):
        self.assertEqual(_read("openapi.yaml").count("excluded_duplicate_requests:"), 2)


class RepositoryHygieneTests(unittest.TestCase):
    def test_security_policy_and_ci_exist(self):
        self.assertTrue((ROOT / "SECURITY.md").is_file())
        self.assertTrue((ROOT / ".github/workflows/ci.yml").is_file())

    def test_dockerfile_has_no_stale_version_tag(self):
        self.assertNotRegex(_read("Dockerfile"), r"gcp-ai-usage-caps-api:\d+\.\d+\.\d+")


if __name__ == "__main__":
    unittest.main()
