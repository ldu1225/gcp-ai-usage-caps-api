"""Installer identity and environment regressions found by live installs (Agent D campaign):

- the preflight must check the SAME identity the installer uses (gcloud, incl. service-account impersonation), not ADC;
- missing installer roles stop the install before anything is created, with exact grant commands for that identity;
- billing not linked -> the exact `gcloud billing projects link` command with the caller's open billing account;
- projects without an organization: IAM Deny / org policy cannot work, the installer switches to notify_only;
- service-account installers bill API quota to the hub (Cloud Build / Pub/Sub / Scheduler use the caller's project);
- Cloud Shell with an unwritable ~/.config/gcloud; `gcloud services list` failures no longer end the installer silently.
"""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

import support  # noqa: F401  (isolates install reports)
from usage_caps_api import preflight
from usage_caps_api.services import readiness_iam, readiness_project

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


class MakeGcpIdentityTest(unittest.TestCase):
    def test_auto_prefers_the_gcloud_identity(self):
        with mock.patch("usage_caps_api.tokengcp.StaticTokenGcp.credentials_ok", return_value=True):
            client, label = preflight.make_gcp("auto", "hub")
        self.assertEqual(label, "token")
        client.pool.shutdown(wait=False)
        client.subpool.shutdown(wait=False)

    def test_auto_falls_back_to_adc_without_gcloud_token(self):
        import sys
        import types
        fake = mock.Mock()
        # Deterministic without google-auth / requests installed locally (the fallback imports them first).
        google_pkg = types.ModuleType("google")
        google_auth = types.ModuleType("google.auth")
        google_pkg.auth = google_auth
        mods = {"google": sys.modules.get("google", google_pkg),
                "google.auth": sys.modules.get("google.auth", google_auth),
                "requests": sys.modules.get("requests", types.ModuleType("requests"))}
        with mock.patch.dict(sys.modules, mods), \
                mock.patch("usage_caps_api.tokengcp.StaticTokenGcp.credentials_ok", return_value=False), \
                mock.patch("usage_caps_api.gcp.Gcp", return_value=fake):
            client, label = preflight.make_gcp("auto", "hub")
        self.assertEqual(label, "adc")
        self.assertIs(client, fake)


class GcloudIdentityMemberTest(unittest.TestCase):
    def test_impersonated_service_account(self):
        env = {"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": "a@x.iam.gserviceaccount.com,inst@adm.iam.gserviceaccount.com",
               "CLOUDSDK_CORE_ACCOUNT": "me@example.com"}
        self.assertEqual(preflight.gcloud_identity_member(env, gcloud_bin=""),
                         "serviceAccount:inst@adm.iam.gserviceaccount.com")

    def test_user_and_static_token(self):
        self.assertEqual(preflight.gcloud_identity_member({"CLOUDSDK_CORE_ACCOUNT": "me@example.com"}, gcloud_bin=""),
                         "user:me@example.com")
        self.assertEqual(preflight.gcloud_identity_member({"GCP_ACCESS_TOKEN": "t", "CLOUDSDK_CORE_ACCOUNT": "me@x.com"},
                                                          gcloud_bin=""), "")
        self.assertEqual(preflight.gcloud_identity_member({}, gcloud_bin=""), "")


class _Run:
    """Minimal readiness RunContext stand-in."""

    def __init__(self, env=None, org="", ancestry=None, hub="hub-proj"):
        self.on_cloud_run = False
        self.env = env or {}
        self._org = org
        self._ancestry = ancestry
        self.hub = hub
        self.enforcement_backend = "iam_deny"
        self.deny_attachment = "projects"
        self.enforcer_sa = "ai-usage-caps-enforcer@hub-proj.iam.gserviceaccount.com"
        self.calls = []
        self.responses = {}

    def is_hub(self, pid):
        return pid == self.hub

    def org_of(self, pid):
        return self._org

    def ancestry(self, pid):
        return self._ancestry

    def try_call(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        for key, val in self.responses.items():
            if key in url:
                return val, None
        return None, mock.Mock(kind="denied")


class DeployerPermissionTest(unittest.TestCase):
    def test_missing_required_roles_block_with_exact_member(self):
        run = _Run(env={"CAPS_API_DEPLOYER_MEMBER": "serviceAccount:inst@adm.iam.gserviceaccount.com"})
        granted = {"serviceusage.services.enable", "resourcemanager.projects.getIamPolicy",
                   "resourcemanager.projects.setIamPolicy", "iam.serviceAccounts.create"}
        asked = [p for p, _ in readiness_iam.DEPLOYER_HUB] + [p for p, _ in readiness_iam.DEPLOYER_OPTIONAL]
        with mock.patch.object(readiness_iam, "test_permissions", return_value=(granted, set(asked))):
            item = readiness_iam.deployer_permission_check(run, "hub-proj")
        self.assertEqual(item["status"], "fail")
        self.assertTrue(item["blocking"])
        self.assertFalse(item["auto_fixable"])
        self.assertIn("bigquery.datasets.create", item["detail"])
        cmds = item["remediation"]["commands"]
        self.assertTrue(any("--member=serviceAccount:inst@adm.iam.gserviceaccount.com --role=roles/bigquery.admin" in c
                            for c in cmds), cmds)
        self.assertFalse(any("YOUR_ACCOUNT" in c for c in cmds))

    def test_unknown_identity_keeps_placeholder(self):
        run = _Run()
        self.assertEqual(readiness_iam.deployer_member(run), "user:YOUR_ACCOUNT")
        run.env = {"CAPS_API_DEPLOYER_MEMBER": "user:bad value"}
        self.assertEqual(readiness_iam.deployer_member(run), "user:YOUR_ACCOUNT")


class DeployerOrgPermissionTest(unittest.TestCase):
    def _run(self, **env):
        run = _Run(env=dict({"CAPS_API_GRANT_ORG_ROLES": "1",
                             "CAPS_API_DEPLOYER_MEMBER": "serviceAccount:inst@adm.iam.gserviceaccount.com"}, **env),
                   org="123456789012")
        run.ws = {"scope_type": "projects"}
        return run

    def test_missing_org_set_iam_policy_blocks_with_exact_command(self):
        run = self._run()
        perms = {"resourcemanager.organizations.getIamPolicy", "resourcemanager.organizations.setIamPolicy"}
        with mock.patch.object(readiness_iam, "test_permissions", return_value=(set(), perms)):
            (item,) = readiness_iam.deployer_org_permission_check(run)
        self.assertEqual(item["status"], "fail")
        self.assertTrue(item["blocking"])
        self.assertFalse(item["auto_fixable"])
        self.assertEqual(item["project"], "organizations/123456789012")
        self.assertIn("gcloud organizations add-iam-policy-binding 123456789012 "
                      "--member=serviceAccount:inst@adm.iam.gserviceaccount.com "
                      "--role=roles/resourcemanager.organizationAdmin", item["remediation"]["commands"][0])

    def test_granted_or_not_requested(self):
        run = self._run()
        perms = {"resourcemanager.organizations.getIamPolicy", "resourcemanager.organizations.setIamPolicy"}
        with mock.patch.object(readiness_iam, "test_permissions", return_value=(perms, perms)):
            (item,) = readiness_iam.deployer_org_permission_check(run)
        self.assertEqual(item["status"], "pass")
        run.env = {}
        self.assertEqual(readiness_iam.deployer_org_permission_check(run), [])


class NoOrganizationTest(unittest.TestCase):
    def test_org_only_roles_are_explained_not_bound_to_a_placeholder(self):
        run = _Run(org="", ancestry=[{"type": "project", "id": "p"}])
        cmds = readiness_iam._grant_commands(run, "p", "serviceAccount:x@p.iam.gserviceaccount.com",  # pylint: disable=protected-access
                                             ["roles/iam.denyAdmin", "roles/logging.viewer"])
        self.assertTrue(cmds[0].startswith("# roles/iam.denyAdmin cannot be granted"), cmds)
        self.assertNotIn("ORGANIZATION_ID", " ".join(cmds))
        self.assertIn("gcloud projects add-iam-policy-binding p", cmds[1])

    def test_unreadable_ancestry_keeps_org_command(self):
        run = _Run(org="", ancestry=None)
        cmds = readiness_iam._grant_commands(run, "p", "serviceAccount:x@p.iam.gserviceaccount.com",  # pylint: disable=protected-access
                                             ["roles/iam.denyAdmin"])
        self.assertIn("gcloud organizations add-iam-policy-binding ORGANIZATION_ID", cmds[0])

    def test_enforcer_check_warns_without_organization(self):
        run = _Run(org="", ancestry=[{"type": "project", "id": "p"}])
        item = readiness_iam.enforcer_permission_check(run, "p")
        self.assertEqual(item["status"], "warn")
        self.assertIn("no organization", item["detail"])
        self.assertIn("notify_only", item["detail"])


class BillingLinkCommandTest(unittest.TestCase):
    def test_single_open_account_gives_exact_command(self):
        run = _Run()
        run.responses["/billingAccounts"] = {"billingAccounts": [
            {"name": "billingAccounts/012345-6789AB-CDEF01", "open": True},
            {"name": "billingAccounts/0AAAAA-BBBBBB-CCCCCC", "open": False}]}
        cmds, note = readiness_project._billing_link_commands(run, "p")  # pylint: disable=protected-access
        self.assertEqual(cmds, ["gcloud billing projects link p --billing-account=012345-6789AB-CDEF01"])
        self.assertIn("012345-6789AB-CDEF01", note)
        # billingAccounts.list rejects a server-side "open=true" filter (INVALID_ARGUMENT): none is sent.
        self.assertNotIn("filter", run.calls[0][2].get("params") or {})

    def test_no_visible_account_keeps_placeholder_and_list_command(self):
        cmds, _ = readiness_project._billing_link_commands(_Run(), "p")  # pylint: disable=protected-access
        self.assertIn("gcloud billing accounts list --filter=open=true", cmds)
        self.assertIn("gcloud billing projects link p --billing-account=ACCOUNT_ID", cmds)


class BlockingSummaryTest(unittest.TestCase):
    def test_text_ends_with_the_blockers_the_user_must_fix(self):
        report = {"hub": {}, "summary": {"blocking": 2, "blocking_unfixable": 1}, "overall": "blocked",
                  "projects": [{"project_id": "p", "role": "hub", "checks": [
                      {"id": "project.billing", "status": "fail", "blocking": True, "auto_fixable": False,
                       "title_en": "Cloud Billing linked", "title_ko": "결제",
                       "remediation": {"commands": ["gcloud billing projects link p --billing-account=X"]}},
                      {"id": "api.run.enabled", "status": "fail", "blocking": True, "auto_fixable": True,
                       "title_en": "run enabled", "title_ko": "run", "remediation": {"commands": []}}]}]}
        text = preflight.format_text(report, "en", install_mode=True)
        tail = text[text.index("Blocking - action required by you"):]
        self.assertIn("project.billing", tail)
        self.assertIn("gcloud billing projects link p --billing-account=X", tail)
        self.assertNotIn("api.run.enabled", tail)


class TokenClientNetworkRetryTest(unittest.TestCase):
    def test_transient_urlerror_is_retried(self):
        import json as _json
        import urllib.error
        from usage_caps_api.tokengcp import StaticTokenGcp

        class _Ok:
            status = 200
            headers = {}

            def read(self):
                return _json.dumps({"ok": True}).encode()

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        client = StaticTokenGcp("tok", environ={}, gcloud_bin="")
        calls = []

        def fake_open(req, timeout=0):
            calls.append(req.full_url)
            if len(calls) == 1:
                raise urllib.error.URLError(OSError("temporary failure in name resolution"))
            return _Ok()

        with mock.patch.object(client._opener, "open", side_effect=fake_open), \
                mock.patch("usage_caps_api.tokengcp.time.sleep"):  # pylint: disable=protected-access
            payload, _ = client.request("GET", "https://orgpolicy.googleapis.com/v2/x", quota_project="")
        self.assertEqual(payload, {"ok": True})
        self.assertEqual(len(calls), 2)
        client.pool.shutdown(wait=False)
        client.subpool.shutdown(wait=False)


class NotifyOnlyStatusTest(unittest.TestCase):
    def test_notify_only_block_is_not_reported_as_enforced(self):
        from usage_caps_api.services import caps
        row = {"email": "a@x.com", "blocked_services": [], "blocked_projects": {}, "projects": [{"project": "p"}],
               "_desired_blocked_services": ["gemini_platform"], "_desired_blocked_projects": {},
               "_enforcement_backend": "notify_only"}
        out = caps._public_user_cap(row)  # pylint: disable=protected-access
        self.assertEqual(out["enforcement_status"], "notify_only")
        self.assertEqual(out["blocked_services"], ["gemini_platform"])
        self.assertEqual(out["projects"][0]["enforcement_status"], "notify_only")
        row["_enforcement_backend"] = "iam_deny"
        row.pop("enforcement_status", None)
        self.assertEqual(caps._public_user_cap(dict(row, _desired_blocked_services=["gemini_platform"]))  # pylint: disable=protected-access
                         ["enforcement_status"], "propagating")


class FreshCapsStatusTest(unittest.TestCase):
    def test_fresh_bypasses_the_state_read_cache(self):
        from usage_caps_api.services import caps

        class _Stop(Exception):
            pass

        for fresh, expected in ((True, 1), (False, 0)):
            ctx = mock.Mock()
            with mock.patch.object(caps, "effective_policy", side_effect=_Stop):
                with self.assertRaises(_Stop):
                    caps._compute_caps_status_uncached(ctx, fresh=fresh)  # pylint: disable=protected-access
            self.assertEqual(ctx.store.clear_cache.call_count, expected)


class LiveDenyWithoutSuspensionRecordTest(unittest.TestCase):
    """IAM Deny live for an over-cap person before (or without) the suspension record -> status suspended."""

    def test_over_cap_deny_without_record_is_suspended(self):
        from tests.unit import test_groups

        class _Case(test_groups._GroupBase):  # pylint: disable=protected-access
            def runTest(self):
                pass

        case = _Case()
        case.setUp()
        try:
            case.group("team", ["a@company.com", "b@company.com"])
            case.spend("a@company.com", "b@company.com")
            st, _ = case.req("PUT", "/v1/caps/groups/team",
                             {"type": "limit", "cost_cap": 1.0, "pool": "shared", "reconcile": False})
            self.assertEqual(st, 200)
            st, run = case.req("POST", "/v1/caps/enforce", {"dryRun": False})
            self.assertIn("a@company.com", run["plan"]["suspend"])

            def drop(doc):
                doc["suspensions"] = {}
                return doc
            case.app.store.mutate("user_caps", drop)
            st, a = case.req("GET", "/v1/caps/users/a%40company.com?fresh=true")
            self.assertEqual(a["status"], "suspended", a)
            self.assertEqual(a["block_source"], "auto_cap")
            self.assertIn("group:team", a["over_cap_reasons"])
        finally:
            for fn, args, kwargs in reversed(case._cleanups):  # pylint: disable=protected-access
                fn(*args, **kwargs)


def _shim(tmp: str, name: str, body: str) -> None:
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/bash\n" + body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)


def _bash(script: str, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, timeout=60, cwd=ROOT)


class InstallerShellTest(unittest.TestCase):
    def _env(self, tmp, **extra):
        env = {"PATH": tmp + ":/usr/bin:/bin", "HOME": tmp, "TMPDIR": tmp}
        env.update(extra)
        return env

    def test_no_org_switches_to_notify_only_unless_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            _shim(tmp, "gcloud", "exit 0\n")
            src = "source scripts/lib/common.sh; init_defaults; HUB=p; ORG_ID=''; PREFLIGHT_OVERALL=ready; "
            res = _bash(src + "adapt_no_org; echo BACKEND=$ENFORCEMENT_BACKEND", self._env(tmp))
            self.assertIn("BACKEND=notify_only", res.stdout, res.stderr)
            self.assertIn("has no organization", res.stdout)
            res = _bash(src + "adapt_no_org; echo BACKEND=$ENFORCEMENT_BACKEND", self._env(tmp, ENFORCEMENT_BACKEND="iam_deny"))
            self.assertIn("BACKEND=iam_deny", res.stdout)
            self.assertIn("cannot work without an organization", res.stderr)
            res = _bash("source scripts/lib/common.sh; init_defaults; HUB=p; ORG_ID=123; adapt_no_org; "
                        "echo BACKEND=$ENFORCEMENT_BACKEND", self._env(tmp))
            self.assertIn("BACKEND=iam_deny", res.stdout)

    def test_service_account_installer_uses_hub_quota_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            _shim(tmp, "gcloud", 'echo "(unset)"\n')
            src = "source scripts/lib/common.sh; HUB=hub-proj; use_hub_quota_project; echo Q=${CLOUDSDK_BILLING_QUOTA_PROJECT:-none}"
            res = _bash(src, self._env(tmp, CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT="inst@adm.iam.gserviceaccount.com"))
            self.assertIn("Q=hub-proj", res.stdout, res.stderr)
            res = _bash(src, self._env(tmp, CLOUDSDK_CORE_ACCOUNT="me@example.com"))
            self.assertIn("Q=none", res.stdout, res.stderr)
            res = _bash(src, self._env(tmp, CLOUDSDK_CORE_ACCOUNT="ci@p.iam.gserviceaccount.com"))
            self.assertIn("Q=hub-proj", res.stdout, res.stderr)

    def test_enable_apis_survives_failing_services_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            _shim(tmp, "gcloud", 'if [[ "$1 $2" == "services list" ]]; then echo boom >&2; exit 1; fi\n'
                                 'echo "$@" >> "$HOME/calls"; exit 0\n')
            res = _bash("set -euo pipefail; source scripts/lib/common.sh; enable_apis p 'run.googleapis.com' ''; echo DONE",
                        self._env(tmp))
            self.assertIn("DONE", res.stdout, res.stderr)
            with open(os.path.join(tmp, "calls"), encoding="utf-8") as fh:
                self.assertIn("services enable run.googleapis.com --project=p", fh.read())

    def _unwritable_gcloud(self, tmp):
        # Fails like a root-owned ~/.config/gcloud unless CLOUDSDK_CONFIG points elsewhere.
        _shim(tmp, "gcloud", 'if [[ -z "${CLOUDSDK_CONFIG:-}" ]]; then\n'
                             '  echo "Unable to write file [$HOME/.config/gcloud/.metricsUUID]: [Errno 13] Permission denied" >&2; exit 1\n'
                             'fi\n'
                             'if [[ "$*" == "config get-value project" ]]; then echo "(unset)"; fi\nexit 0\n')

    def test_unwritable_gcloud_config_outside_cloud_shell_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._unwritable_gcloud(tmp)
            res = _bash("bash scripts/install.sh --project hub-proj", self._env(tmp))
            self.assertEqual(res.returncode, 1)
            self.assertIn("gcloud cannot write its config directory", res.stderr)
            self.assertIn("sudo chown -R", res.stderr)

    def test_unwritable_gcloud_config_in_cloud_shell_falls_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._unwritable_gcloud(tmp)
            res = _bash("bash scripts/install.sh", self._env(tmp, GOOGLE_CLOUD_SHELL="true"))
            self.assertIn("using " + tmp, res.stderr)
            # it got past the gcloud check to argument validation (no project anywhere)
            self.assertIn("no hub project: pass --project HUB_PROJECT_ID", res.stderr)

    def test_existing_non_git_install_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            _shim(tmp, "gcloud", "exit 0\n")
            target = os.path.join(tmp, "existing")
            os.makedirs(target)
            res = _bash('bash <(cat scripts/install.sh) --project hub-proj',
                        self._env(tmp, CAPS_API_INSTALL_DIR=target))
            self.assertEqual(res.returncode, 1)
            self.assertIn("exists but is not a git checkout", res.stderr)


if __name__ == "__main__":
    unittest.main()
