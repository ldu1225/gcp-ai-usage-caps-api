"""Preflight / installer hardening for constrained customer environments (offline: fake Google Cloud + fake gcloud).

Each test is one environment condition from docs/install-environment-guide.md: the condition must be detected before
anything is created, reported in Korean with the owner and the exact fix, never silently skipped and never claimed
as "handled automatically" when it is not.
"""

from __future__ import annotations

import json
import os
import pty
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import support  # noqa: F401  (puts src/ on sys.path, isolates install reports)
import test_install_guide as tig
import test_readiness as tr
from usage_caps_api import install_guide, preflight
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import readiness, readiness_orgpolicy
from usage_caps_api.services.readiness_core import CATEGORIES, Run

ROOT = tr.ROOT
HUB, SPOKE = tr.HUB, tr.SPOKE
ENFORCED = {"spec": {"rules": [{"enforce": True}]}}


def allow(*values):
    return {"spec": {"rules": [{"values": {"allowedValues": list(values)}}]}}


class Cloud(tr.FakeCloud):
    """FakeCloud + the endpoints the hardening checks read: service accounts and billing-account permissions."""

    def __init__(self):
        super().__init__()
        self.service_accounts: set[str] = set()
        self.sa_error: GcpError | None = None
        self.billing_perms: list[str] | None = None  # None = endpoint unreadable
        self.deny: tuple[str, ...] = ()

    def request(self, method, url, **kw):
        for needle in self.deny:
            if needle in url:
                raise GcpError("denied", status=403, message="The caller does not have permission")
        if "iam.googleapis.com/v1/projects/" in url and "/serviceAccounts/" in url:
            self.calls.append((method, url, None, None))
            if self.sa_error is not None:
                raise self.sa_error
            email = url.rsplit("/", 1)[-1]
            if email in self.service_accounts:
                return {"email": email}, {}
            raise GcpError("not_found", status=404, message="Unknown service account")
        if "cloudbilling.googleapis.com/v1/billingAccounts/" in url and url.endswith(":testIamPermissions"):
            if self.billing_perms is None:
                raise GcpError("denied", status=403, message="The caller does not have permission")
            asked = list((kw.get("json_body") or {}).get("permissions") or [])
            return {"permissions": [p for p in asked if p in self.billing_perms]}, {}
        return super().request(method, url, **kw)


class EngineCase(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        for key in ("K_SERVICE", "CLOUD_RUN_JOB", "CAPS_API_GRANT_ORG_ROLES"):
            os.environ.pop(key, None)

    def tearDown(self):
        self._env.stop()

    def report(self, cloud, **overrides):
        return readiness.run_readiness(tr.make_ctx(cloud, **overrides))


class ConditionalApiTest(EngineCase):
    """billingbudgets.googleapis.com is enabled by deploy.sh only with --spend-caps."""

    def test_billingbudgets_is_not_promised_without_spend_caps(self):
        cloud = Cloud()
        cloud.projects[HUB]["services"].discard("billingbudgets.googleapis.com")
        item = tr.one(self.report(cloud), "api.billingbudgets.enabled", HUB)
        self.assertEqual(item["status"], "info")
        self.assertFalse(item["auto_fixable"])
        self.assertIn("--spend-caps", item["detail"])
        self.assertIn("필요하지 않습니다", item["detail"])

    def test_billingbudgets_is_auto_enabled_with_spend_caps(self):
        cloud = Cloud()
        cloud.projects[HUB]["services"].discard("billingbudgets.googleapis.com")
        item = tr.one(self.report(cloud, caps={"spend_caps_enabled": True}), "api.billingbudgets.enabled", HUB)
        self.assertEqual(item["status"], "warn")
        self.assertTrue(item["auto_fixable"])

    def test_cli_and_installer_pass_spend_caps_to_the_preflight(self):
        args = preflight.build_parser().parse_args(
            ["--project", HUB, "--spend-caps", "--billing-account", "0a0a0a-1B1B1B-2C2C2C"])
        cfg = preflight.build_config(args)
        self.assertTrue(cfg["caps"]["spend_caps_enabled"])
        self.assertEqual(cfg["workspace"]["billing"]["account_id"], "0A0A0A-1B1B1B-2C2C2C")
        with open(os.path.join(ROOT, "scripts", "lib", "common.sh"), encoding="utf-8") as fh:
            common = fh.read()
        self.assertIn('[[ "${SPEND_CAPS:-false}" == "true" ]] && args+=(--spend-caps)', common)


class ServiceAccountCreationTest(EngineCase):
    def test_enforced_and_accounts_missing_blocks_with_exact_fix(self):
        for constraint in ("iam.disableServiceAccountCreation", "iam.managed.disableServiceAccountCreation"):
            cloud = Cloud()
            cloud.org_policies[(HUB, constraint)] = ENFORCED
            report = self.report(cloud)
            item = tr.one(report, "orgpolicy.iam.disableServiceAccountCreation", HUB)
            self.assertEqual(item["status"], "fail", constraint)
            self.assertTrue(item["blocking"])
            self.assertFalse(item["auto_fixable"])
            self.assertIn(tr.RUNTIME, item["data"]["missing_service_accounts"])
            self.assertIn("gcloud iam service-accounts create ai-usage-caps-api --project=hub-proj",
                          item["remediation"]["commands"])
            self.assertEqual(report["overall"], "blocked")
            guide = install_guide.guide_for_check(item, HUB, report["hub"], "ko")
            self.assertEqual(guide["id"], "sa_creation_disabled")
            self.assertEqual(guide["owner"], "org_policy_admin")
            self.assertIn(tr.ENFORCER, guide["cause"])
            self.assertIn("gcloud iam service-accounts create ai-usage-caps-enforcer --project hub-proj",
                          "\n".join(guide["actions"]))
            self.assertTrue(guide["verify"])

    def test_enforced_but_accounts_exist_is_not_a_problem(self):
        cloud = Cloud()
        cloud.org_policies[(HUB, "iam.disableServiceAccountCreation")] = ENFORCED
        cloud.service_accounts = {tr.RUNTIME, tr.ENFORCER, "ai-usage-caps-build@hub-proj.iam.gserviceaccount.com"}
        item = tr.one(self.report(cloud), "orgpolicy.iam.disableServiceAccountCreation", HUB)
        self.assertEqual(item["status"], "info")

    def test_only_build_account_missing_warns(self):
        cloud = Cloud()
        cloud.org_policies[(HUB, "iam.disableServiceAccountCreation")] = ENFORCED
        cloud.service_accounts = {tr.RUNTIME, tr.ENFORCER}
        item = tr.one(self.report(cloud), "orgpolicy.iam.disableServiceAccountCreation", HUB)
        self.assertEqual(item["status"], "warn")
        self.assertIn("--image", item["detail"])

    def test_unreadable_accounts_are_unverified_not_passed(self):
        cloud = Cloud()
        cloud.org_policies[(HUB, "iam.disableServiceAccountCreation")] = ENFORCED
        cloud.sa_error = GcpError("denied", status=403, message="Permission iam.serviceAccounts.get denied")
        report = self.report(cloud)
        item = tr.one(report, "orgpolicy.iam.disableServiceAccountCreation", HUB)
        self.assertEqual(item["status"], "skip")
        self.assertIn("확인 불가", item["detail"])
        self.assertIn((HUB, item), preflight.unverified_items(report))
        text = preflight.format_text(report, "ko", install_mode=True)
        self.assertIn("[확인 불가] 서비스 계정 생성 금지", text)
        self.assertIn("확인 불가 - 통과로 보지 마세요", text)

    def test_not_enforced_passes_without_reading_accounts(self):
        cloud = Cloud()
        item = tr.one(self.report(cloud), "orgpolicy.iam.disableServiceAccountCreation", HUB)
        self.assertEqual(item["status"], "pass")
        self.assertFalse([c for c in cloud.calls if "/serviceAccounts/" in c[1]])


class HygieneConstraintsTest(EngineCase):
    """Enforced constraints the product complies with are reported as info with the reason (never a false warning)."""

    def test_default_service_account_and_build_account_constraints(self):
        cloud = Cloud()
        names = ("iam.automaticIamGrantsForDefaultServiceAccounts", "cloudbuild.useComputeServiceAccount",
                 "cloudbuild.disableCreateDefaultServiceAccount", "iam.managed.disableServiceAccountKeyCreation",
                 "storage.uniformBucketLevelAccess", "storage.publicAccessPrevention")
        for name in names:
            cloud.org_policies[(HUB, name)] = ENFORCED
        report = self.report(cloud)
        for name in names:
            item = tr.one(report, "orgpolicy.%s" % name, HUB)
            self.assertEqual(item["status"], "info", name)
            self.assertIn("영향 없음", item["detail"])
        self.assertIn("ai-usage-caps-build",
                      tr.one(report, "orgpolicy.cloudbuild.useComputeServiceAccount", HUB)["detail"])
        self.assertEqual(report["overall"], "ready")

    def test_the_build_really_names_its_own_service_account(self):
        # The reason given above is a fact of the build config written by cloud_build_image.
        with open(os.path.join(ROOT, "scripts", "lib", "common.sh"), encoding="utf-8") as fh:
            common = fh.read()
        self.assertIn('serviceAccount: "projects/${HUB}/serviceAccounts/${build_sa}"', common)
        self.assertIn('build_sa_id="ai-usage-caps-build"', common)
        with open(os.path.join(ROOT, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            deploy = fh.read()
        self.assertIn("--uniform-bucket-level-access --public-access-prevention", deploy)
        self.assertNotIn("service-accounts keys", deploy + common)  # no service account key is ever created


class CmekKeyProjectTest(EngineCase):
    NAME = "gcp.restrictCmekCryptoKeyProjects"

    def test_key_project_outside_the_allowed_list_blocks(self):
        cloud = Cloud()
        cloud.org_policies[(HUB, self.NAME)] = allow("under:projects/security-keys")
        report = self.report(cloud, hub={"kms_key": "auto"})
        item = tr.one(report, "orgpolicy.%s" % self.NAME, HUB)
        self.assertEqual(item["status"], "fail")
        self.assertEqual(item["data"]["key_project"], HUB)
        guide = install_guide.guide_for_check(item, HUB, report["hub"], "ko")
        self.assertEqual(guide["id"], "cmek_key_project_denied")
        self.assertIn("under:projects/security-keys", guide["cause"])
        self.assertIn("under:projects/hub-proj", "\n".join(guide["actions"]))

    def test_allowed_by_project_number_or_organization(self):
        for value in ("under:projects/%s" % tr.NUMBERS[HUB], "under:organizations/%s" % tr.ORG, "under:folders/10"):
            cloud = Cloud()
            cloud.org_policies[(HUB, self.NAME)] = allow(value)
            item = tr.one(self.report(cloud, hub={"kms_key": "auto"}), "orgpolicy.%s" % self.NAME, HUB)
            self.assertEqual(item["status"], "pass", value)

    def test_external_key_project_under_a_folder_cannot_be_decided(self):
        cloud = Cloud()
        cloud.org_policies[(HUB, self.NAME)] = allow("under:folders/55")
        key = "projects/kms-proj/locations/asia-northeast3/keyRings/r/cryptoKeys/k"
        item = tr.one(self.report(cloud, hub={"kms_key": key}), "orgpolicy.%s" % self.NAME, HUB)
        self.assertEqual(item["status"], "skip")
        self.assertIn("확인 불가", item["detail"])

    def test_without_kms_key_it_is_information_only(self):
        cloud = Cloud()
        cloud.org_policies[(HUB, self.NAME)] = allow("under:projects/security-keys")
        item = tr.one(self.report(cloud), "orgpolicy.%s" % self.NAME, HUB)
        self.assertEqual(item["status"], "info")


class VpcPeeringTest(EngineCase):
    def _run(self, cloud):
        ctx = tr.make_ctx(cloud)
        return Run(ctx, [HUB, SPOKE], set(CATEGORIES))

    def test_restricted_peering_matters_only_inside_a_perimeter(self):
        cloud = Cloud()
        cloud.org_policies[(HUB, "compute.restrictVpcPeering")] = allow("under:organizations/1")
        run = self._run(cloud)
        self.assertEqual(readiness_orgpolicy.vpc_peering_check(run)["status"], "info")
        run = self._run(cloud)
        run.adapt("vpcsc_restricted", ["storage.googleapis.com", "cloudbuild.googleapis.com"])
        item = readiness_orgpolicy.vpc_peering_check(run)
        self.assertEqual(item["status"], "warn")
        self.assertIn("--worker-pool", item["detail"])
        self.assertEqual(install_guide.catalog_for_check(item["id"]), "vpc_peering_restricted")

    def test_unrestricted_peering_reports_nothing(self):
        self.assertIsNone(readiness_orgpolicy.vpc_peering_check(self._run(Cloud())))


class RegionTest(EngineCase):
    def test_malformed_region_blocks(self):
        report = self.report(Cloud(), hub={"region": "asia-northeast-3"})
        item = tr.one(report, "config.region", HUB)
        self.assertEqual(item["status"], "fail")
        self.assertTrue(item["blocking"])
        self.assertEqual(install_guide.catalog_for_check("config.region"), "region_invalid")
        guide = install_guide.guide_for_check(item, HUB, report["hub"], "ko")
        self.assertIn("asia-northeast-3", guide["cause"])
        self.assertIn("gcloud run regions list", "\n".join(guide["actions"]))

    def test_well_formed_but_unknown_region_blocks_with_suggestions(self):
        item = tr.one(self.report(Cloud(), hub={"region": "asia-northeast9"}), "config.region", HUB)
        self.assertEqual(item["status"], "fail")
        self.assertIn("asia-northeast3", item["detail"])

    def test_region_list_unreadable_is_unverified_not_passed(self):
        cloud = Cloud()
        cloud.deny = ("run.googleapis.com/v1/projects/hub-proj/locations",)
        item = tr.one(self.report(cloud), "config.region", HUB)
        self.assertEqual(item["status"], "skip")
        self.assertIn("확인 불가", item["detail"])

    def test_known_region_passes(self):
        self.assertEqual(tr.one(self.report(Cloud()), "config.region", HUB)["status"], "pass")


class CrossOrganizationTest(EngineCase):
    def test_spoke_in_another_organization_warns_with_that_orgs_commands(self):
        cloud = Cloud()
        cloud.projects[SPOKE]["ancestry"] = [{"resourceId": {"type": "project", "id": SPOKE}},
                                             {"resourceId": {"type": "organization", "id": "888"}}]
        cloud.projects[SPOKE]["parent"] = "organizations/888"
        item = tr.one(self.report(cloud), "project.cross_org", SPOKE)
        self.assertEqual(item["status"], "warn")
        self.assertIn("타 조직", item["title_ko"])
        cmds = "\n".join(item["remediation"]["commands"])
        self.assertIn("gcloud organizations add-iam-policy-binding 888", cmds)
        self.assertIn("roles/iam.denyAdmin", cmds)

    def test_same_organization_reports_nothing(self):
        self.assertEqual(tr.find(self.report(Cloud()), "project.cross_org"), [])


class DataAccessExemptionTest(EngineCase):
    def test_exempted_members_are_reported(self):
        cloud = Cloud()
        cloud.projects[HUB]["iam"]["auditConfigs"] = [{"service": "allServices", "auditLogConfigs": [
            {"logType": "DATA_READ", "exemptedMembers": ["user:exec@example.com"]}, {"logType": "DATA_WRITE"}]}]
        item = tr.one(self.report(cloud), "logging.audit_config.aiplatform", HUB)
        self.assertEqual(item["status"], "warn")
        self.assertIn("exemptedMembers", item["detail"])
        self.assertNotIn("exec@example.com", item["detail"])  # no member email in the report
        self.assertFalse(item["auto_fixable"])

    def test_organization_level_exemption_is_found(self):
        cloud = Cloud()
        cloud.org_iam = dict(cloud.org_iam, auditConfigs=[{"service": "aiplatform.googleapis.com", "auditLogConfigs": [
            {"logType": "DATA_READ", "exemptedMembers": ["group:devs@example.com"]}]}])
        self.assertEqual(tr.one(self.report(cloud), "logging.audit_config.aiplatform", SPOKE)["status"], "warn")


class BillingAccountPermissionTest(EngineCase):
    CAPS = {"caps": {"spend_caps_enabled": True}, "workspace": {"billing": {"account_id": "0A0A0A-1B1B1B-2C2C2C"}}}

    def test_no_check_without_spend_caps(self):
        self.assertEqual(tr.find(self.report(Cloud()), "iam.billing_account.permissions"), [])

    def test_missing_billing_permission_warns_with_the_grant_for_the_billing_admin(self):
        cloud = Cloud()
        cloud.billing_perms = []
        item = tr.one(self.report(cloud, **self.CAPS), "iam.billing_account.permissions")
        self.assertEqual(item["status"], "warn")
        self.assertIn("gcloud billing accounts add-iam-policy-binding 0A0A0A-1B1B1B-2C2C2C",
                      item["remediation"]["commands"][0])
        self.assertIn("roles/billing.costsManager", item["remediation"]["commands"][0])

    def test_unreadable_billing_account_is_unverified(self):
        item = tr.one(self.report(Cloud(), **self.CAPS), "iam.billing_account.permissions")
        self.assertEqual(item["status"], "skip")

    def test_permission_present_passes(self):
        cloud = Cloud()
        cloud.billing_perms = ["billing.accounts.getIamPolicy", "billing.accounts.setIamPolicy"]
        self.assertEqual(tr.one(self.report(cloud, **self.CAPS), "iam.billing_account.permissions")["status"], "pass")

    def test_spend_caps_without_billing_account_warns(self):
        item = tr.one(self.report(Cloud(), caps={"spend_caps_enabled": True}), "iam.billing_account.permissions")
        self.assertEqual(item["status"], "warn")
        self.assertIn("--billing-account", item["detail"])


class UnverifiedTest(EngineCase):
    def test_unreadable_org_policies_are_listed_as_unverified_everywhere(self):
        cloud = Cloud()
        cloud.orgpolicy_error = GcpError("denied", status=403, message="Permission orgpolicy.policy.get denied")
        report = self.report(cloud)
        self.assertEqual(tr.one(report, "orgpolicy.read", HUB)["status"], "skip")
        text = preflight.format_text(report, "ko", install_mode=True)
        self.assertIn("[확인 불가] 조직 정책 조회", text)
        self.assertNotIn("[건너뜀] 조직 정책 조회", text)
        env = dict(line.split("=", 1) for line in preflight.env_lines(report))
        self.assertGreaterEqual(int(env["PREFLIGHT_UNVERIFIED"]), 1)
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.json")
            with open(pf, "w", encoding="utf-8") as fh:
                json.dump(dict(report, _install_mode=True), fh, default=str)
            state = tig.write_state(tmp, events=[("pfjson", pf)], mode="preflight")
            model = install_guide.build_model(install_guide.load_state(state), 0, "ko")
            md = install_guide.render_markdown(model, "ko")
        self.assertTrue(any("조직 정책 조회" in u for u in model["unverified"]))
        self.assertIn("확인 불가 항목 (통과로 보지 마세요)", md)
        self.assertIn("확인 불가", install_guide.render_box(model, "", "ko"))

    def test_no_organization_is_not_applicable_rather_than_unverified(self):
        cloud = Cloud()
        for pid in (HUB, SPOKE):
            cloud.projects[pid]["ancestry"] = [{"resourceId": {"type": "project", "id": pid}}]
            cloud.projects[pid]["parent"] = ""
        report = self.report(cloud)
        ids = [c["id"] for _, c in preflight.unverified_items(report)]
        self.assertNotIn("orgpolicy.customConstraints", ids)


def pf_check(cid, status, title, auto_fixable=False, detail="d", data=None):
    return tig.check(cid, status, title=title, detail=detail, auto_fixable=auto_fixable, data=data)


def pf_report(checks, adaptations=None):
    return {"hub": {"project_id": HUB, "region": "asia-northeast3", "project_number": "111111111111"},
            "projects": [{"project_id": HUB, "role": "hub", "checks": checks}], "cross_project": [],
            "adaptations": adaptations or {}, "_install_mode": True}


class InstallReportTest(unittest.TestCase):
    def _model(self, tmp, pre, post=None, mode="install", exit_code=0):
        events = []
        for name, doc, kind in (("pre.json", pre, "pfjson"), ("post.json", post, "pfjson_post")):
            if doc is None:
                continue
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            events.append((kind, path))
        state = tig.write_state(tmp, events=events, args=["--project", HUB], mode=mode)
        return install_guide.build_model(install_guide.load_state(state), exit_code, "ko")

    def test_item_still_open_after_install_is_a_warning_only_never_also_auto(self):
        """QA: billingbudgets.googleapis.com was listed under BOTH '자동으로 처리한 것' and '경고'."""
        title = "billingbudgets API 활성화"
        pre = pf_report([pf_check("api.billingbudgets.enabled", "warn", title, auto_fixable=True),
                         pf_check("api.run.enabled", "fail", "run API 활성화", auto_fixable=True)])
        post = dict(pf_report([pf_check("api.billingbudgets.enabled", "warn", title, auto_fixable=True),
                               pf_check("api.run.enabled", "pass", "run API 활성화")]), _install_mode=False)
        with tempfile.TemporaryDirectory() as tmp:
            model = self._model(tmp, pre, post)
        self.assertFalse([a for a in model["auto"] if "billingbudgets" in a], model["auto"])
        self.assertEqual(len([w for w in model["warnings"] if "billingbudgets" in w]), 1, model["warnings"])
        self.assertTrue([a for a in model["auto"] if "run API" in a])  # really handled: still listed as handled

    def test_preflight_only_report_never_uses_past_tense(self):
        pre = pf_report([pf_check("api.run.enabled", "fail", "run API 활성화", auto_fixable=True)],
                        adaptations={"drs": True})
        with tempfile.TemporaryDirectory() as tmp:
            model = self._model(tmp, pre, mode="preflight")
            md = install_guide.render_markdown(model, "ko")
            box = install_guide.render_box(model, "", "ko")
        for text in (md, box, "\n".join(model["auto"])):
            self.assertNotIn("자동으로 처리한 것", text)
            self.assertNotIn("자동으로 조치", text)
        self.assertIn("자동 처리 예정", md)
        self.assertIn("사전 점검 자동 대응 예정: drs=True", model["auto"])
        self.assertIn("아무 리소스도 만들거나 바꾸지 않았습니다", md)

    def test_preflight_text_adaptations_are_future_tense(self):
        report = dict(tig.REPORT, adaptations={"drs": True})
        text = preflight.format_text(report, "ko", install_mode=True)
        self.assertIn("설치 시 자동 대응 예정: drs=True", text)
        self.assertNotIn("설치 자동 대응:", text)

    def test_blockers_in_text_output_have_cause_impact_fix_verify_rerun(self):
        text = preflight.format_text(tig.REPORT, "ko", install_mode=True)
        tail = text[text.index("설치를 막는 항목"):]
        for word in ("원인:", "영향:", "조치:", "확인:", "담당자:", "다시 실행"):
            self.assertIn(word, tail)

    def test_restrict_service_usage_blocker_names_the_real_constraint(self):
        c = pf_check("orgpolicy.gcp.restrictServiceUsage", "fail", "서비스 사용 제한",
                     data={"denied_required": ["run.googleapis.com", "bigquery.googleapis.com"]})
        with tempfile.TemporaryDirectory() as tmp:
            model = self._model(tmp, pf_report([c]), mode="preflight", exit_code=2)
        blocker = model["blockers"][0]
        self.assertEqual(blocker["id"], "required_api_denied")
        actions = "\n".join(blocker["actions"])
        self.assertIn("policies/gcp.restrictServiceUsage", actions)
        self.assertIn("      - run.googleapis.com", actions)
        self.assertNotIn("<CONSTRAINT>", actions + blocker["cause"] + "".join(blocker["verify"]))
        self.assertEqual(blocker["owner"], "org_policy_admin")
        self.assertTrue(model["mails"])

    def test_generic_org_policy_blocker_is_filled_from_the_check_id(self):
        c = pf_check("orgpolicy.run.allowedBinaryAuthorizationPolicies", "fail", "Binary Authorization 강제")
        guide = install_guide.guide_for_check(c, HUB, {"region": "asia-northeast3"}, "ko")
        self.assertIn("run.allowedBinaryAuthorizationPolicies", guide["cause"])
        self.assertNotIn("<CONSTRAINT", "\n".join(guide["actions"] + guide["verify"]))


class DenialClassificationTest(unittest.TestCase):
    """Errors that appear in the middle of an install are classified, with the owner and the exact commands."""

    def test_custom_constraint_denial(self):
        text = ("ERROR: (gcloud.run.deploy) FAILED_PRECONDITION: Operation denied by org policy on resource "
                "'projects/hub-proj/locations/asia-northeast3/services/x': ['customConstraints/custom.runNoPublicIngress']")
        gid, params = install_guide.classify(text)
        self.assertEqual(gid, "custom_constraint_denied")
        self.assertEqual(params["constraint"], "custom.runNoPublicIngress")
        entry = install_guide._entry(gid, "caps")
        values = install_guide._derived(dict(params, project=HUB))
        actions = "\n".join(install_guide.fill(a, values) for a in entry["actions"])
        self.assertIn("gcloud org-policies describe-custom-constraint custom.runNoPublicIngress", actions)
        self.assertEqual(entry["owner"], "org_policy_admin")

    def test_service_account_creation_denial(self):
        gid, _ = install_guide.classify("ERROR: (gcloud.iam.service-accounts.create) FAILED_PRECONDITION: Service "
                                        "account creation is not allowed on this project. constraints/"
                                        "iam.disableServiceAccountCreation")
        self.assertEqual(gid, "sa_creation_disabled")

    def test_restrict_service_usage_denial(self):
        gid, params = install_guide.classify("Request is disallowed by organization's constraints/"
                                             "gcp.restrictServiceUsage constraint for 'run.googleapis.com'")
        self.assertEqual(gid, "required_api_denied")
        self.assertEqual(params["constraint"], "constraints/gcp.restrictServiceUsage")

    def test_other_new_classes(self):
        self.assertEqual(install_guide.classify("violates constraints/gcp.restrictCmekCryptoKeyProjects")[0],
                         "cmek_key_project_denied")
        self.assertEqual(install_guide.classify("Constraint constraints/compute.restrictVpcPeering violated")[0],
                         "vpc_peering_restricted")
        self.assertEqual(install_guide.classify("error: preflight could not run (exit 3; see the error above)")[0],
                         "preflight_unavailable")
        self.assertEqual(install_guide.classify("error: bq CLI is required (it creates the BigQuery dataset")[0],
                         "tool_missing")

    def test_every_catalog_entry_is_complete_and_korean(self):
        for gid, entry in install_guide.CATALOG.items():
            self.assertIn(entry["owner"], install_guide.OWNERS, gid)
            self.assertTrue(entry["actions"], gid)
            self.assertTrue(entry["verify"], gid)
            for key in ("title", "cause", "impact"):
                if entry[key][0] == "{message}":
                    continue  # the check's own message is shown
                self.assertTrue(any("\uac00" <= ch <= "\ud7a3" for ch in entry[key][0]), "%s.%s" % (gid, key))


# ----------------------------------------------------------------------------------------------- shell scripts
def run_bash(script, env, cwd=None, stdin=subprocess.DEVNULL):
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env, cwd=cwd, timeout=180,
                          stdin=stdin)


class ScriptCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp.name
        self.ws = tig.copy_tree(self.tmp)
        self.env, self.log, self.start = tig.stub_env(self.tmp)
        for key in ("GCP_ACCESS_TOKEN", "CLOUDSDK_AUTH_ACCESS_TOKEN", "CAPS_API_PREFLIGHT_ENV",
                    "GOOGLE_APPLICATION_CREDENTIALS"):
            self.env.pop(key, None)
        self.env["GCE_METADATA_HOST"] = "127.0.0.1:1"

    def tearDown(self):
        self._tmp.cleanup()

    def calls(self):
        with open(self.log, encoding="utf-8") as fh:
            return fh.read()

    def script(self, name, args, **kw):
        return subprocess.run(["bash", os.path.join(self.ws, "scripts", name)] + args, capture_output=True, text=True,
                              env=self.env, timeout=180, cwd=self.start, stdin=kw.get("stdin", subprocess.DEVNULL))

    def assert_nothing_created(self):
        for verb in ("services enable", " create ", "add-iam-policy-binding", "run deploy", "builds submit",
                     " delete "):
            self.assertNotIn(verb, self.calls())


class TeardownFlagsTest(ScriptCase):
    def test_yes_and_short_y_are_accepted(self):
        for flag in ("--yes", "-y"):
            open(self.log, "w", encoding="utf-8").close()
            res = self.script("teardown.sh", ["--project", HUB, flag])
            self.assertEqual(res.returncode, 0, res.stderr[-2000:])
            self.assertIn("run services delete gcp-ai-usage-caps-api", self.calls())
            self.assertIn("제거 완료 요약", res.stdout)
            self.assertNotIn("Unknown option", res.stderr)

    def test_non_interactive_run_without_yes_requires_confirmation_by_default(self):
        res = self.script("teardown.sh", ["--project", HUB])
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("--yes", res.stderr)
        self.assertNotIn(" delete ", self.calls())
        # Legacy opt-out keeps non-interactive automation working when explicitly set.
        saved = self.env.get("CAPS_API_TEARDOWN_REQUIRE_YES")
        self.env["CAPS_API_TEARDOWN_REQUIRE_YES"] = "0"
        try:
            res2 = self.script("teardown.sh", ["--project", HUB])
        finally:
            if saved is None:
                self.env.pop("CAPS_API_TEARDOWN_REQUIRE_YES", None)
            else:
                self.env["CAPS_API_TEARDOWN_REQUIRE_YES"] = saved
        self.assertEqual(res2.returncode, 0, res2.stderr[-2000:])
        self.assertIn("확인 없이 진행합니다", res2.stdout)
        self.assertIn("run services delete gcp-ai-usage-caps-api", self.calls())

    def test_existing_flags_still_work_with_yes(self):
        res = self.script("teardown.sh", ["--project", HUB, "--managed-projects", "spoke-proj", "--keep-log-sinks",
                                          "--region", "us-central1", "--yes"])
        self.assertEqual(res.returncode, 0, res.stderr[-2000:])
        calls = self.calls()
        self.assertIn("logging sinks delete gcp-ai-usage-caps-api-usage-events --project=spoke-proj", calls)
        self.assertNotIn("logging sinks delete gcp-ai-usage-caps-api-ai-logs", calls)
        self.assertIn("--region=us-central1", calls)

    def test_dry_run_deletes_nothing_and_never_asks(self):
        res = self.script("teardown.sh", ["--project", HUB, "--dry-run"])
        self.assertEqual(res.returncode, 0, res.stderr[-2000:])
        self.assertNotIn(" delete ", self.calls())
        self.assertIn("[dry-run] gcloud run services delete", res.stdout)
        self.assertIn("드라이런", res.stdout)

    def test_unknown_flag_is_still_rejected(self):
        res = self.script("teardown.sh", ["--project", HUB, "--yess"])
        self.assertEqual(res.returncode, 2)
        self.assertNotIn(" delete ", self.calls())

    def _with_terminal(self, answer):
        master, slave = pty.openpty()
        try:
            proc = subprocess.Popen(["bash", os.path.join(self.ws, "scripts", "teardown.sh"), "--project", HUB],
                                    stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env,
                                    cwd=self.start, text=True)
            os.write(master, (answer + "\n").encode())
            out, err = proc.communicate(timeout=120)
        finally:
            os.close(master)
            os.close(slave)
        return proc.returncode, out, err

    def test_terminal_prompt_wrong_answer_cancels_before_deleting(self):
        rc, _, err = self._with_terminal("some-other-project")
        self.assertEqual(rc, 1)
        self.assertIn("아무것도 삭제하지 않았습니다", err)
        self.assertNotIn(" delete ", self.calls())

    def test_terminal_prompt_project_id_confirms(self):
        rc, out, err = self._with_terminal(HUB)
        self.assertEqual(rc, 0, err[-2000:])
        self.assertIn("run services delete gcp-ai-usage-caps-api", self.calls())

    def test_summary_lists_what_is_kept_with_exact_commands(self):
        res = self.script("teardown.sh", ["--project", HUB, "--yes"])
        out = res.stdout
        for needle in ("gcloud organizations remove-iam-policy-binding",
                       "--member=serviceAccount:ai-usage-caps-enforcer@hub-proj.iam.gserviceaccount.com "
                       "--role=roles/iam.denyAdmin",
                       "gcloud iam service-accounts delete ai-usage-caps-api@hub-proj.iam.gserviceaccount.com",
                       "gcloud secrets delete gcp-ai-usage-caps-api-bootstrap-key --project=hub-proj",
                       "gcloud artifacts repositories delete ai-usage-caps --location=asia-northeast3",
                       "gs://hub-proj-gcp-ai-usage-caps-api-state", "bq rm -r -f -d hub-proj:ge_analytics",
                       "IAM Deny 정책", "gcpAiCapsVertexLoggingReader"):
            self.assertIn(needle, out)
        # The teardown must not delete what it says it keeps.
        calls = self.calls()
        for kept in ("service-accounts delete", "secrets delete", "repositories delete", "storage rm", "bq rm",
                     "remove-iam-policy-binding"):
            self.assertNotIn(kept, calls)


class InputValidationTest(ScriptCase):
    def test_project_number_instead_of_id(self):
        res = self.script("install.sh", ["--project", "123456789012", "--preflight-only"])
        self.assertEqual(res.returncode, 1)
        self.assertIn("프로젝트 번호가 아니라 프로젝트 ID", res.stderr)
        self.assertIn("gcloud projects describe 123456789012 --format='value(projectId)'", res.stderr)
        self.assert_nothing_created()

    def test_malformed_region_is_rejected_before_anything_runs(self):
        for region in ("asia-northeast-3", "seoul", "asia-northeast3-a", "US"):
            res = self.script("install.sh", ["--project", HUB, "--region", region])
            self.assertEqual(res.returncode, 1, region)
            self.assertIn("리전 이름 형식이 아닙니다", res.stderr)
        self.assert_nothing_created()

    def test_valid_regions_are_accepted(self):
        script = ('source "%s/scripts/lib/common.sh"; usage() { exit 2; }; init_defaults; '
                  'parse_common_args --project hub-proj --region "$R"; finalize_args; echo "REGION=$REGION"' % self.ws)
        for region in ("asia-northeast3", "us-central1", "europe-west4", "northamerica-northeast1", "me-central2",
                       "Asia-Northeast3"):
            res = run_bash(script, dict(self.env, R=region))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("REGION=%s" % region.lower(), res.stdout)


class PreflightCannotRunTest(ScriptCase):
    def test_expired_session_stops_the_install_before_anything_is_created(self):
        # The stub gcloud prints no access token: the preflight exits 3 ("could not run"). v1.6.3 continued "with
        # runtime fallbacks" and failed later with a raw gcloud error.
        res = self.script("install.sh", ["--project", HUB])
        self.assertEqual(res.returncode, 1, res.stderr[-3000:])
        self.assertIn("사전 점검을 실행하지 못했습니다", res.stderr)
        self.assertIn("gcloud auth login", res.stderr)
        self.assert_nothing_created()
        found = tig.reports(self.start)
        self.assertEqual(len(found), 1)
        with open(found[0], encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("`preflight_unavailable`", text)
        self.assertIn("아무것도 만들지 않았습니다", text)

    def test_skip_preflight_blockers_keeps_the_old_escape_hatch(self):
        res = self.script("prepare.sh", ["--project", HUB, "--skip-preflight-blockers", "--skip-data-access-logs",
                                         "--no-vertex-inference-logging"])
        self.assertIn("continuing because --skip-preflight-blockers was given", res.stderr)
        self.assertIn("services enable", self.calls())


class LocalEnvironmentTest(ScriptCase):
    def _env_check(self, mode, path_dir, extra=""):
        script = ('source "%s/scripts/lib/common.sh"; %s PATH="%s"; check_local_env %s; echo ENV_OK'
                  % (self.ws, extra, path_dir, mode))
        return run_bash(script, self.env)

    def _bin(self, name, body):
        d = os.path.join(self.tmp, "only-%s" % name.replace(" ", "_"))
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.chmod(path, 0o755)
        return d

    def test_python3_missing_stops_instead_of_skipping_the_preflight(self):
        empty = os.path.join(self.tmp, "empty-bin")
        os.makedirs(empty)
        res = self._env_check("preflight", empty)
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("ENV_OK", res.stdout)
        self.assertIn("python3 가 없어", res.stderr)
        self.assertNotIn("skipping preflight", res.stderr)

    def test_old_python3_is_rejected_with_the_found_version(self):
        d = self._bin("python3", '#!/bin/sh\ncase "$*" in *print*) echo 3.6 ;; *) exit 1 ;; esac\n')
        res = self._env_check("preflight", d + ":/usr/bin:/bin")
        self.assertEqual(res.returncode, 1)
        self.assertIn("현재 3.6, 필요 3.9 이상", res.stderr)

    def test_bq_missing_stops_an_install_but_not_a_read_only_check(self):
        d = self._bin("python3", "#!/bin/sh\nexit 0\n")
        res = self._env_check("install", d)
        self.assertEqual(res.returncode, 1)
        self.assertIn("bq 명령이 없습니다", res.stderr)
        self.assertIn("gcloud components install bq", res.stderr)
        self.assertEqual(self._env_check("preflight", d).returncode, 0)
        self.assertEqual(self._env_check("deploy", d).returncode, 0)  # deploy.sh does not use bq

    def test_non_interactive_runs_disable_gcloud_prompts(self):
        script = ('source "%s/scripts/lib/common.sh"; unset CLOUDSDK_CORE_DISABLE_PROMPTS; check_local_env preflight; '
                  'echo "PROMPTS=${CLOUDSDK_CORE_DISABLE_PROMPTS:-unset}"' % self.ws)
        self.assertIn("PROMPTS=1", run_bash(script, self.env).stdout)

    def test_old_gcloud_without_no_invoker_iam_check_stops_with_upgrade_hint(self):
        check = 'source "%s/scripts/lib/common.sh"; DRY_RUN=0; check_gcloud_run_flag --no-invoker-iam-check; echo FLAG_OK'
        old = self._bin("gcloud", "#!/bin/sh\necho 'gcloud run deploy --allow-unauthenticated --ingress'\n")
        res = run_bash(check % self.ws, dict(self.env, PATH=old + ":/usr/bin:/bin"))
        self.assertEqual(res.returncode, 1)
        self.assertIn("gcloud components update", res.stderr)
        self.assertIn("버전이 낮아", res.stderr)
        new = os.path.join(self.tmp, "new-gcloud")
        os.makedirs(new)
        with open(os.path.join(new, "gcloud"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\necho '  --[no-]invoker-iam-check  Optionally disable invoker IAM checks'\n")
        os.chmod(os.path.join(new, "gcloud"), 0o755)
        res = run_bash(check % self.ws, dict(self.env, PATH=new + ":/usr/bin:/bin"))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("FLAG_OK", res.stdout)


class ExistingDeploymentTest(ScriptCase):
    GCLOUD = r"""#!/bin/sh
case "$*" in
  *"run services list"*) echo "$FAKE_REGIONS" ;;
  *"run services describe"*) echo "$FAKE_IMAGE" ;;
esac
exit 0
"""

    def _check(self, regions, image="", version="1.6.3", **extra):
        d = os.path.join(self.tmp, "gc-%d" % len(os.listdir(self.tmp)))
        os.makedirs(d)
        with open(os.path.join(d, "gcloud"), "w", encoding="utf-8") as fh:
            fh.write(self.GCLOUD)
        os.chmod(os.path.join(d, "gcloud"), 0o755)
        script = ('source "%s/scripts/lib/common.sh"; HUB=hub-proj; SERVICE_NAME=gcp-ai-usage-caps-api; '
                  'REGION=asia-northeast3; DRY_RUN=0; check_existing_deployment "%s"; echo CONTINUE' % (self.ws, version))
        env = dict(self.env, PATH=d + os.pathsep + self.env["PATH"], FAKE_REGIONS=regions, FAKE_IMAGE=image, **extra)
        return run_bash(script, env)

    def test_service_in_another_region_stops_the_rerun(self):
        res = self._check("us-central1")
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("CONTINUE", res.stdout)
        self.assertIn("이미 us-central1 리전에", res.stderr)
        self.assertIn("--region us-central1", res.stderr)
        self.assertIn("scripts/teardown.sh --project hub-proj --region us-central1 --yes", res.stderr)

    def test_second_region_can_be_forced_and_same_region_continues(self):
        self.assertIn("CONTINUE", self._check("us-central1", CAPS_API_ALLOW_SECOND_REGION="1").stdout)
        self.assertIn("CONTINUE", self._check("asia-northeast3").stdout)
        self.assertIn("CONTINUE", self._check("").stdout)  # first install

    def test_downgrade_is_announced_but_a_rollback_is_allowed(self):
        image = "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.7.0-20261201-010203"
        res = self._check("asia-northeast3", image=image)
        self.assertIn("CONTINUE", res.stdout)
        self.assertIn("다운그레이드입니다", res.stderr)
        self.assertIn("v1.7.0", res.stderr)
        for same_or_older in ("1.6.3-20261201-010203", "1.6.2-20261101-010203"):
            res = self._check("asia-northeast3", image=image.rsplit(":", 1)[0] + ":" + same_or_older)
            self.assertNotIn("DOWNGRADE", res.stderr)

    def test_both_installers_run_the_guard_before_changing_anything(self):
        with open(os.path.join(ROOT, "scripts", "install.sh"), encoding="utf-8") as fh:
            install = fh.read()
        self.assertLess(install.index("check_existing_deployment"), install.index('"${ROOT_DIR}/scripts/prepare.sh"'))
        with open(os.path.join(ROOT, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            deploy = fh.read()
        self.assertLess(deploy.index("check_existing_deployment"), deploy.index('log "1/9'))


class OfflineInstallTest(ScriptCase):
    def test_blocked_download_explains_the_offline_procedure(self):
        # Streamed installer (bash <(curl ...)): no local checkout, so it clones; the repository is unreachable.
        with open(os.path.join(self.ws, "scripts", "install.sh"), encoding="utf-8") as fh:
            body = fh.read()
        env = dict(self.env, CAPS_API_REPO_URL="file://%s/no-such-repo.git" % self.tmp,
                   CAPS_API_INSTALL_DIR=os.path.join(self.tmp, "target"), GIT_TERMINAL_PROMPT="0")
        res = subprocess.run(["bash", "-s", "--", "--project", HUB], input=body, capture_output=True, text=True, env=env,
                             timeout=120, cwd=self.start)
        self.assertEqual(res.returncode, 1)
        self.assertIn("오프라인 절차", res.stderr)
        self.assertIn("scripts/package_release.sh", res.stderr)
        self.assertIn("sha256sum -c SHA256SUMS", res.stderr)
        self.assert_nothing_created()

    @unittest.skipUnless(shutil.which("git") and (shutil.which("sha256sum") or shutil.which("shasum")), "needs git")
    def test_release_bundle_has_a_checksum_and_installs_without_git(self):
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main"]
        for cmd in (git + ["init", "-q"], git + ["add", "-A"], git + ["commit", "-q", "-m", "release"]):
            subprocess.run(cmd, cwd=self.ws, check=True, capture_output=True)
        out = os.path.join(self.tmp, "dist")
        res = subprocess.run(["bash", os.path.join(self.ws, "scripts", "package_release.sh"), "--out", out],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)
        files = sorted(os.listdir(out))
        self.assertEqual(len(files), 2)
        self.assertIn("SHA256SUMS", files)
        tool = ["sha256sum", "-c", "SHA256SUMS"] if shutil.which("sha256sum") else ["shasum", "-a", "256", "-c",
                                                                                    "SHA256SUMS"]
        self.assertEqual(subprocess.run(tool, cwd=out, capture_output=True).returncode, 0)
        tarball = [f for f in files if f.endswith(".tar.gz")][0]
        subprocess.run(["tar", "-xzf", tarball], cwd=out, check=True)
        tree = os.path.join(out, tarball[:-len(".tar.gz")])
        self.assertFalse(os.path.exists(os.path.join(tree, ".git")))
        # The extracted tree runs as a local checkout: no git, no curl, no download.
        res = subprocess.run(["bash", os.path.join(tree, "scripts", "install.sh"), "--project", HUB, "--dry-run"],
                             capture_output=True, text=True, env=dict(self.env, PATH=self.env["PATH"]), timeout=180,
                             cwd=self.start)
        self.assertEqual(res.returncode, 0, res.stderr[-3000:])
        self.assertNotIn("Cloning", res.stdout + res.stderr)
        self.assertIn("[dry-run]", res.stdout)

    def test_dirty_checkout_is_not_packaged(self):
        if not shutil.which("git"):
            self.skipTest("needs git")
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
        for cmd in (git + ["init", "-q"], git + ["add", "-A"], git + ["commit", "-q", "-m", "release"]):
            subprocess.run(cmd, cwd=self.ws, check=True, capture_output=True)
        with open(os.path.join(self.ws, "Dockerfile"), "a", encoding="utf-8") as fh:
            fh.write("# local change\n")
        res = subprocess.run(["bash", os.path.join(self.ws, "scripts", "package_release.sh"), "--out",
                              os.path.join(self.tmp, "dist")], capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 1)
        self.assertIn("커밋되지 않은 변경", res.stderr)


if __name__ == "__main__":
    unittest.main()
