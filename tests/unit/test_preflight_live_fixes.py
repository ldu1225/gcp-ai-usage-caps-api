"""Regressions found by running the preflight and the installer against real Google Cloud projects (2026-12-18).

Every case replays a response shape or a situation that was observed live and that the fake-only tests had not
modelled. The live evidence (commands, logs, install reports) is referenced in docs/install-environment-guide.md,
section "실환경 검증".
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path, isolates install reports)
import test_install_guide as tig
import test_preflight_hardening as tph
import test_readiness as tr
from usage_caps_api import install_guide
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import readiness, readiness_core, readiness_project

ROOT = tr.ROOT
HUB = tr.HUB

# The SERVICE_DISABLED message exactly as Google returned it on a brand-new project (project ID, not number).
LIVE_DISABLED = ("Cloud Run Admin API has not been used in project %s before or it is disabled. Enable it by visiting "
                 "https://console.developers.google.com/apis/api/run.googleapis.com/overview?project=%s then retry. "
                 "If you enabled this API recently, wait a few minutes for the action to propagate to our systems "
                 "and retry." % (HUB, HUB))


class FreshProjectCloud(tph.Cloud):
    """A project on which the given APIs were never enabled: reads of their resources answer SERVICE_DISABLED (403),
    not 404 - what a first install really sees."""

    def __init__(self, disabled):
        super().__init__()
        self.disabled = tuple(disabled)
        for svc in self.disabled:
            self.projects[HUB]["services"].discard(svc)

    def request(self, method, url, **kw):
        for svc in self.disabled:
            host = svc.split(".")[0]
            if ("//%s.googleapis.com/" % host) in url or ("-%s.googleapis.com/" % host) in url:
                raise GcpError("denied", status=403, reason="SERVICE_DISABLED",
                               message=LIVE_DISABLED.replace("run.googleapis.com", svc))
        return super().request(method, url, **kw)


class FreshProjectTest(tph.EngineCase):
    """First install on an empty project: nothing that merely does not exist yet may be reported as undecided."""

    def test_resources_of_disabled_apis_are_not_deployed_yet_not_unverified(self):
        cloud = FreshProjectCloud(["run.googleapis.com", "cloudscheduler.googleapis.com", "pubsub.googleapis.com"])
        report = self.report(cloud)
        for cid in ("enforcement.cloudrun.service", "enforcement.cloudrun.job", "enforcement.scheduler",
                    "enforcement.pubsub.topic", "enforcement.pubsub.subscription"):
            item = tr.one(report, cid, HUB)
            self.assertEqual(item["status"], "info", (cid, item["detail"]))
            self.assertIn("Not deployed yet", item["detail"])

    def test_denied_read_of_an_enabled_api_stays_unverified(self):
        cloud = tph.Cloud()
        cloud.deny = ("run.googleapis.com/v2/projects/%s/locations/asia-northeast3/services/" % HUB,)
        item = tr.one(self.report(cloud), "enforcement.cloudrun.service", HUB)
        self.assertEqual(item["status"], "skip")

    def test_known_region_on_a_project_without_cloud_run_is_not_an_open_question(self):
        item = tr.one(self.report(FreshProjectCloud(["run.googleapis.com"])), "config.region", HUB)
        self.assertEqual(item["status"], "info")
        self.assertEqual(item["data"]["verified"], "known_list")
        self.assertIn("알려진 Cloud Run 리전", item["detail"])

    def test_unknown_region_on_a_project_without_cloud_run_stays_unverified(self):
        report = self.report(FreshProjectCloud(["run.googleapis.com"]), hub={"region": "asia-northeast9"})
        item = tr.one(report, "config.region", HUB)
        self.assertEqual(item["status"], "skip")
        self.assertIn("확인 불가", item["detail"])
        self.assertIn("멈춥니다", item["detail"])

    def test_known_region_list_matches_the_shell_copy(self):
        with open(os.path.join(ROOT, "scripts", "lib", "common.sh"), encoding="utf-8") as fh:
            line = next(l for l in fh if l.startswith("CAPS_KNOWN_RUN_REGIONS="))
        self.assertEqual(set(line.split('"')[1].split()), set(readiness_project.KNOWN_RUN_REGIONS))
        self.assertIn("asia-northeast3", readiness_project.KNOWN_RUN_REGIONS)
        self.assertNotIn("asia-northeast9", readiness_project.KNOWN_RUN_REGIONS)

    def test_model_catalog_on_a_project_without_aiplatform_is_information_not_a_warning(self):
        item = tr.one(self.report(FreshProjectCloud(["aiplatform.googleapis.com"])), "surface.gemini_platform.models")
        self.assertEqual(item["status"], "info")

    def test_enable_command_names_the_real_project_not_a_placeholder(self):
        err = GcpError("denied", status=403, reason="SERVICE_DISABLED", message=LIVE_DISABLED)
        item = readiness_core.skipped("x.y", "config", "제목", "title", err, what="something")
        cmds = "\n".join((item.get("remediation") or {}).get("commands") or item.get("commands") or [])
        self.assertIn("--project=%s" % HUB, cmds)
        self.assertNotIn("QUOTA_PROJECT", cmds)

    def test_older_message_with_a_project_number_still_resolves(self):
        m = readiness_core._PROJECT_NUMBER_RE.search("API has not been used in project 123456789012 before or it is")
        self.assertEqual(m.group(1), "123456789012")


class OrgPermissionGuideTest(tph.EngineCase):
    """--grant-org-roles by an installer that cannot set the organization IAM policy (live: impersonated installer
    service account with project roles only)."""

    def blocked(self):
        os.environ["CAPS_API_GRANT_ORG_ROLES"] = "1"
        cloud = tph.Cloud()
        cloud.deny = (":testIamPermissions",)
        report = self.report(cloud)
        items = [c for _, c in readiness._all_checks(report) if c["id"] == "iam.deployer.org_permissions"]
        return report, items

    def test_catalog_entry_is_the_organization_one(self):
        self.assertEqual(install_guide.catalog_for_check("iam.deployer.org_permissions"), "caller_missing_org_roles")
        self.assertEqual(install_guide.catalog_for_check("iam.deployer.permissions"), "caller_missing_roles")

    def test_guidance_names_the_organization_administrator_and_no_placeholder(self):
        c = {"id": "iam.deployer.org_permissions", "detail": "d", "title_ko": "t",
             "data": {"identity": "serviceAccount:inst@p.iam.gserviceaccount.com", "org_id": "123456789012"}}
        guide = install_guide.guide_for_check(c, "organizations/123456789012", {}, "ko")
        text = "\n".join([guide["cause"], guide["impact"]] + guide["actions"] + guide["verify"])
        self.assertEqual(guide["owner_label"], "조직 관리자")
        self.assertIn("--grant-org-roles 를 빼고", text)
        self.assertIn("gcloud organizations get-iam-policy 123456789012", text)
        self.assertIn("serviceAccount:inst@p.iam.gserviceaccount.com", text)
        # The live output had a project binding command with the organization id, roles/owner and <ACCOUNT>.
        self.assertNotIn("gcloud projects add-iam-policy-binding", text)
        self.assertNotIn("roles/owner", text)
        self.assertNotRegex(text, r"<[A-Z_]+>")

    def test_rerun_command_drops_the_flag_this_account_cannot_use(self):
        st = {"meta": {"entry": "install"}, "args": ["--project", HUB, "--grant-org-roles", "--preflight-only"]}
        cmds = install_guide.resume_commands(st, "caps", [{"id": "caller_missing_org_roles"}])
        self.assertNotIn("--grant-org-roles", cmds["install"])
        self.assertIn("--project %s" % HUB, cmds["install"])
        # Without verified org permissions or on an install run without the flag, never force-append --grant-org-roles.
        cmds = install_guide.resume_commands({"meta": {"entry": "install", "mode": "install"}, "args": ["--project", HUB]}, "caps", [])
        self.assertNotIn("--grant-org-roles", cmds["install"])
        # On a preflight run where org IAM permissions were positively verified, recommending --grant-org-roles is safe.
        cmds = install_guide.resume_commands(
            {"meta": {"entry": "install", "mode": "preflight"}, "args": ["--project", HUB], "org_grant_capable": True},
            "caps", [],
        )
        self.assertIn("--grant-org-roles", cmds["install"])


class PartialPerimeterReadTest(tph.EngineCase):
    def test_one_unreadable_access_policy_makes_membership_unverified(self):
        """Two access policies, one unreadable: the project is in no perimeter that could be read, which says nothing
        about the policy that could not be read."""
        from usage_caps_api.services import readiness_network

        class Run:
            hub = HUB

            def __init__(self):
                self.facts = {}

            def fact(self, key, name, default=None):
                return self.facts.get((key, name), default)

            def set_fact(self, key, name, value):
                self.facts[(key, name)] = value

            def paginate(self, url, items_key, **kw):
                if url.endswith("/accessPolicies"):
                    return [{"name": "accessPolicies/1"}, {"name": "accessPolicies/2"}], False
                if "/accessPolicies/2/" in url:
                    raise GcpError("denied", status=403, message="The caller does not have permission")
                return [{"name": "accessPolicies/1/servicePerimeters/other", "title": "other",
                         "status": {"resources": ["projects/999"], "restrictedServices": ["storage.googleapis.com"]}}], False

            def parallel(self, tasks):
                out = {}
                for name, fn in tasks.items():
                    try:
                        out[name] = (True, fn())
                    except Exception as err:  # pylint: disable=broad-except
                        out[name] = (False, err)
                return out

            def project_number(self, pid):
                return "123"

            def org_of(self, pid):
                return "55"

            def is_hub(self, pid):
                return True

        run = Run()
        items = readiness_network.vpcsc_checks(run, HUB)
        self.assertEqual(items[0]["id"], "vpcsc.perimeter")
        self.assertEqual(items[0]["status"], "skip")
        self.assertTrue(run.fact(HUB, "perimeter_unknown"))


class HelpIsNotAnInstallTest(tph.ScriptCase):
    def test_help_writes_no_install_report(self):
        for script in ("prepare.sh", "deploy.sh", "teardown.sh", "install.sh"):
            with tempfile.TemporaryDirectory() as tmp:
                env = dict(os.environ, INSTALL_GUIDE_REPORT_DIR=tmp, HOME=tmp)
                res = subprocess.run(["bash", os.path.join(ROOT, "scripts", script), "--help"], env=env, cwd=tmp,
                                     capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
                self.assertEqual(res.returncode, 0, (script, res.stderr[-500:]))
                self.assertNotIn("설치 결과", res.stdout + res.stderr, script)
                self.assertEqual([f for f in os.listdir(tmp) if f.startswith("install-report")], [], script)


class ScriptTextTest(unittest.TestCase):
    """Customer-facing lines of the progress log that need an action are also in Korean, and the hints do not contain
    the words the failure classifier keys on (a hint must never change how the real error is classified)."""

    def read(self, rel):
        with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
            return fh.read()

    def test_blocking_not_active_notice_is_bilingual_with_a_verify_command(self):
        text = self.read("scripts/deploy.sh")
        self.assertIn("BLOCKING IS NOT ACTIVE YET", text)
        self.assertIn("차단은 아직 꺼져 있습니다", text)
        self.assertIn("gcloud organizations get-iam-policy ${ORG_ID}", text)

    def test_hints_do_not_feed_the_classifier(self):
        text = self.read("scripts/lib/common.sh")
        start = text.index("[안내] 필수 API ${api}")
        hint = text[start:text.index('"', start)]
        for gid, rx in install_guide.RULES:
            self.assertIsNone(rx.search(hint), "the API hint matches rule %s" % gid)
        start = text.index("[안내] BigQuery 데이터세트 ${project}:${dataset}")
        hint = text[start:text.index('"', start)]
        for gid, rx in install_guide.RULES:
            if gid in ("org_policy_denied", "resource_location_denied"):
                continue  # the hint names the constraint to look at on purpose (that is the right class)
            self.assertIsNone(rx.search(hint), "the dataset hint matches rule %s" % gid)

    def test_region_is_confirmed_live_before_the_first_regional_resource(self):
        install = self.read("scripts/install.sh")
        self.assertLess(install.index("confirm_region_live"), install.index('scripts/prepare.sh" ${FORWARD_ARGS'))
        deploy = self.read("scripts/deploy.sh")
        self.assertLess(deploy.index("confirm_region_live"), deploy.index('log "2/9 Service accounts'))


class TeardownStrictOptInTest(tph.ScriptCase):
    def test_teardown_without_terminal_announces_the_coming_change(self):
        with open(os.path.join(ROOT, "scripts", "teardown.sh"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("확인 없이 진행합니다", text)
        self.assertIn("CAPS_API_TEARDOWN_REQUIRE_YES", text)
        self.assertIn("--yes 를 추가하세요", text)


class VertexLoggingEndpointValidationTest(unittest.TestCase):
    """Security audit follow-up (section 4): common.sh must restrict VERTEX_LOGGING_ENDPOINT to the aiplatform.googleapis.com
    host family (matching the application config) so bearer tokens are never sent to arbitrary hosts."""

    def _validate(self, value: str):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            gcloud = os.path.join(bindir, "gcloud")
            with open(gcloud, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(gcloud, 0o755)
            script = (
                'set -euo pipefail\n'
                'source "%s/scripts/lib/common.sh"\n'
                'init_defaults\n'
                'parse_common_args --project demo-proj-1\n'
                'finalize_args\n'
                'echo OK\n'
            ) % ROOT
            env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
                       VERTEX_LOGGING_ENDPOINT=value, INSTALL_GUIDE="0", INSTALL_GUIDE_TEE="0")
            return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=15)

    def test_accepts_global_regional_and_psc_aiplatform_endpoints(self):
        valid = (
            "https://aiplatform.googleapis.com/v1beta1",
            "https://us-central1-aiplatform.googleapis.com/v1beta1",
            "https://asia-northeast3-aiplatform.googleapis.com/v1beta1",
            "https://asia-northeast3-aiplatform.googleapis.com:443/v1beta1",
            "https://aiplatform-psc1.p.googleapis.com/v1beta1",
            "https://us-central1-aiplatform-psc1.p.googleapis.com/v1beta1",
        )
        for url in valid:
            res = self._validate(url)
            self.assertEqual(res.returncode, 0, (url, res.stdout, res.stderr))
            self.assertIn("OK", res.stdout, url)

    def test_rejects_non_aiplatform_or_malformed_endpoints(self):
        invalid = (
            "https://attacker.example/v1beta1",
            "https://aiplatform.googleapis.com.attacker.example/v1beta1",
            "https://evil-aiplatform.googleapis.com.evil.com/v1beta1",
            "https://logging.googleapis.com/v1beta1",
            "https://aiplatform.googleapis.com:8443/v1beta1",
            "http://aiplatform.googleapis.com/v1beta1",
            "https://x@aiplatform.googleapis.com/v1beta1",
            "https://aiplatform.googleapis.com/v1",
            "https://-aiplatform.googleapis.com/v1beta1",
            "https://aiplatform-.p.googleapis.com/v1beta1",
            "https://aiplatform.googleapis.com/v1beta1\n",
            "https://AIPLATFORM.googleapis.com/v1beta1",
        )
        for url in invalid:
            res = self._validate(url)
            self.assertNotEqual(res.returncode, 0, "should have rejected: %r" % (url,))
            self.assertIn("VERTEX_LOGGING_ENDPOINT", res.stderr, url)


class SecondRoundLiveFixesTest(tph.EngineCase):
    """Regressions from second-round live GCP runs (2026-12-18):
    1. svc-caps-pf-after-verbatim: `inheritFromParent: true` + `allowedValues: [run.googleapis.com]` on a denylist
       blocked every other API in the project.
    2. ing-caps-install: when `run.googleapis.com` was enabled yet locations listing failed, a known region like
       asia-northeast3 was falsely reported as 'not in the list of regions this release knows'.
    """

    def test_required_api_denied_leads_with_allow_all_and_warns_about_denylist(self):
        actions = "\n".join(install_guide.CATALOG["required_api_denied"]["actions"])
        self.assertIn("allowAll: true", actions)
        self.assertIn("allowedValues:", actions)
        self.assertLess(actions.index("allowAll: true"), actions.index("allowedValues:"))
        self.assertIn("금지 목록 정책에 쓰면", actions)

    def test_known_region_with_unreadable_list_does_not_claim_unknown(self):
        cloud = tph.Cloud()
        cloud.deny = ("run.googleapis.com/v1/projects/%s/locations" % HUB,)
        item = tr.one(self.report(cloud, hub={"region": "asia-northeast3"}), "config.region", HUB)
        self.assertEqual(item["status"], "skip")
        self.assertIn("known Cloud Run region", item["detail"])
        self.assertNotIn("not in the list of regions this release knows", item["detail"])
        self.assertNotIn("목록에 없고", item["detail"])


if __name__ == "__main__":
    unittest.main()
