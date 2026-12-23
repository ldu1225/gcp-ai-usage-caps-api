"""VPC Service Controls behaviour of the installer preflight (live-verified scenarios B1-B3)."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from unittest import mock

from tests.unit import support  # noqa: F401  (adds src/ to sys.path)
from tests.unit.test_readiness import HUB, NUMBERS, SPOKE, FakeCloud, find, make_ctx, one

from usage_caps_api import preflight  # noqa: E402
from usage_caps_api.gcp import GcpError  # noqa: E402
from usage_caps_api.services import readiness  # noqa: E402

VPCSC_ERR = ("Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: abc",
             "SECURITY_POLICY_VIOLATED")
SERVICES = ["serviceusage.googleapis.com", "logging.googleapis.com", "bigquery.googleapis.com",
            "storage.googleapis.com", "pubsub.googleapis.com"]


class PerimeterCloud(FakeCloud):
    """Hub (and optionally the spoke) inside one perimeter; the workstation may be outside of it."""

    def __init__(self, *, caller_blocked: bool, spoke_inside: bool = True):
        super().__init__()
        self.caller_blocked = caller_blocked
        resources = ["projects/%s" % NUMBERS[HUB]] + (["projects/%s" % NUMBERS[SPOKE]] if spoke_inside else [])
        self.perimeters = [{"name": "accessPolicies/77/servicePerimeters/caps_perim", "title": "caps_perim",
                            "status": {"resources": resources, "restrictedServices": list(SERVICES)}}]
        self.probes = []

    def _route(self, method, url, params, body):
        if "/services?pageSize=1" in url or url.startswith("https://serviceusage.googleapis.com/v1/projects/") and \
                url.endswith("filter=state:ENABLED"):
            self.probes.append(url)
            if self.caller_blocked:
                raise GcpError("denied", status=403, message=VPCSC_ERR[0], reason=VPCSC_ERR[1])
            return {"services": []}
        return super()._route(method, url, params, body)


class CallerAccessTests(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"CAPS_INSTALLER_ACCOUNT": "admin@example.com"}, clear=False)
        self._env.start()
        os.environ.pop("K_SERVICE", None)
        os.environ.pop("CLOUD_RUN_JOB", None)

    def tearDown(self):
        self._env.stop()

    def test_workstation_outside_perimeter_blocks_install_with_exact_remediation(self):
        cloud = PerimeterCloud(caller_blocked=True)
        report = readiness.run_readiness(make_ctx(cloud))
        c = one(report, "vpcsc.caller_access", HUB)
        self.assertEqual(c["status"], "fail")
        self.assertTrue(c["blocking"])
        self.assertFalse(c["auto_fixable"])
        self.assertEqual(c["data"]["probe_service"], "serviceusage.googleapis.com")
        self.assertIn("stops now without creating anything", c["detail"])
        cmds = "\n".join(c["remediation"]["commands"])
        self.assertIn("gcloud access-context-manager levels create caps_installer --policy=77", cmds)
        self.assertIn("perimeters update caps_perim --policy=77 "
                      "--add-access-levels=accessPolicies/77/accessLevels/caps_installer", cmds)
        self.assertIn("ipSubnetworks", cmds)
        self.assertIn("user:admin@example.com", cmds)
        self.assertIn("ingressFrom", cmds)
        # Spoke in the same perimeter: same remediation, emitted once in the script.
        self.assertEqual(one(report, "vpcsc.caller_access", SPOKE)["status"], "fail")
        self.assertEqual(report["remediation_script"].count("levels create caps_installer"), 1)
        self.assertEqual(report["overall"], "blocked")
        self.assertGreaterEqual(report["summary"]["blocking_unfixable"], 1)
        self.assertEqual(preflight.exit_code(report, strict=False, install_mode=True), 2)
        # The probe always runs live (never served from the memo of another read).
        self.assertGreaterEqual(len(cloud.probes), 2)

    def test_workstation_allowed_by_access_level_passes(self):
        report = readiness.run_readiness(make_ctx(PerimeterCloud(caller_blocked=False)))
        c = one(report, "vpcsc.caller_access", HUB)
        self.assertEqual(c["status"], "pass")
        self.assertNotIn("caps_installer", report["remediation_script"])

    def test_service_account_installer_gets_service_account_member(self):
        os.environ["CAPS_INSTALLER_ACCOUNT"] = "ci@build.iam.gserviceaccount.com"
        report = readiness.run_readiness(make_ctx(PerimeterCloud(caller_blocked=True)))
        cmds = "\n".join(one(report, "vpcsc.caller_access", HUB)["remediation"]["commands"])
        self.assertIn("serviceAccount:ci@build.iam.gserviceaccount.com", cmds)

    def test_not_evaluated_inside_cloud_run(self):
        os.environ["K_SERVICE"] = "gcp-ai-usage-caps-api"
        report = readiness.run_readiness(make_ctx(PerimeterCloud(caller_blocked=True)))
        self.assertEqual(find(report, "vpcsc.caller_access"), [])

    def test_project_outside_perimeter_has_no_probe(self):
        report = readiness.run_readiness(make_ctx(PerimeterCloud(caller_blocked=True, spoke_inside=False)))
        self.assertEqual(find(report, "vpcsc.caller_access", SPOKE), [])
        self.assertEqual(one(report, "vpcsc.caller_access", HUB)["status"], "fail")

    def test_installer_account_from_env(self):
        with mock.patch.dict(os.environ, {"CAPS_INSTALLER_ACCOUNT": "", "CLOUDSDK_CORE_ACCOUNT": "a@b.com"}):
            self.assertEqual(preflight.installer_account(), "a@b.com")


class PrivatePoolScriptTests(unittest.TestCase):
    """deploy.sh builds on an auto-created Cloud Build private pool when the hub is inside a VPC-SC perimeter."""

    def _bash(self, body: str, restricted: str) -> subprocess.CompletedProcess:
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with tempfile.TemporaryDirectory() as tmp:
            fake = os.path.join(tmp, "gcloud")
            with open(fake, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\necho \"gcloud $*\" >> \"%s/calls\"\nexit 1\n" % tmp)
            os.chmod(fake, 0o755)
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", ""), DRY_RUN="1",
                       PREFLIGHT_VPCSC_RESTRICTED=restricted)
            script = ("set -euo pipefail; source '%s/scripts/lib/common.sh'; HUB=hub-p; REGION=asia-northeast3; %s"
                      % (root, body))
            return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, env=env, timeout=60,
                                  check=False)

    def test_pool_created_when_storage_or_cloudbuild_restricted(self):
        res = self._bash("vpcsc_needs_private_pool && ensure_vpcsc_worker_pool; echo POOL=$WORKER_POOL",
                         "logging.googleapis.com,storage.googleapis.com")
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout
        self.assertIn("gcloud compute networks create ai-usage-caps-build --subnet-mode=custom", out)
        self.assertIn("--purpose=VPC_PEERING", out)
        self.assertIn("gcloud services vpc-peerings connect --service=servicenetworking.googleapis.com", out)
        self.assertIn("gcloud builds worker-pools create ai-usage-caps-pool --region=asia-northeast3", out)
        self.assertIn("--peered-network=projects/hub-p/global/networks/ai-usage-caps-build", out)
        self.assertIn("POOL=projects/hub-p/locations/asia-northeast3/workerPools/ai-usage-caps-pool", out)

    def test_no_pool_without_perimeter_or_unrelated_restrictions(self):
        for restricted in ("", "logging.googleapis.com,bigquery.googleapis.com"):
            res = self._bash("if vpcsc_needs_private_pool; then echo NEED; else echo NONE; fi", restricted)
            self.assertEqual(res.stdout.strip(), "NONE", restricted)

    def test_deploy_and_teardown_wire_the_pool(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(root, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            deploy = fh.read()
        self.assertLess(deploy.index("ensure_vpcsc_worker_pool"), deploy.index("cloud_build_image"))
        with open(os.path.join(root, "scripts", "teardown.sh"), encoding="utf-8") as fh:
            tear = fh.read()
        self.assertIn("worker-pools delete \"$CAPS_BUILD_POOL\"", tear)


class ScopedPolicyTests(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"CAPS_INSTALLER_ACCOUNT": "admin@example.com"}, clear=False)
        self._env.start()
        os.environ.pop("K_SERVICE", None)

    def tearDown(self):
        self._env.stop()

    def test_scoped_policy_without_org_level_policy_warns(self):
        class Scoped(PerimeterCloud):
            org_policy = False

            def _route(self, method, url, params, body):
                if url.endswith("/v1/accessPolicies"):
                    pols = [{"name": "accessPolicies/77", "scopes": ["folders/10"]}]
                    if self.org_policy:
                        pols.append({"name": "accessPolicies/1"})
                    return {"accessPolicies": pols}
                if url.endswith("/v1/accessPolicies/1/servicePerimeters"):
                    return {}
                return super()._route(method, url, params, body)

        cloud = Scoped(caller_blocked=False)
        c = one(readiness.run_readiness(make_ctx(cloud)), "vpcsc.scoped_policy_enforcement", HUB)
        self.assertEqual(c["status"], "warn")
        self.assertIn("policies create --organization=", c["remediation"]["commands"][0])
        cloud.org_policy = True
        self.assertEqual(find(readiness.run_readiness(make_ctx(cloud)), "vpcsc.scoped_policy_enforcement"), [])


class VpcEgressTests(PrivatePoolScriptTests):
    """Cloud Run in a perimeter must egress through the hub VPC (live: public egress = outside the perimeter)."""

    def test_pool_created_when_storage_or_cloudbuild_restricted(self):  # inherited test not repeated here
        pass

    def test_no_pool_without_perimeter_or_unrelated_restrictions(self):
        pass

    def test_deploy_and_teardown_wire_the_pool(self):
        pass

    def test_run_subnet_with_private_google_access_and_all_traffic(self):
        res = self._bash("vpcsc_needs_vpc_egress && ensure_vpcsc_run_subnet; echo NET=$VPC_NETWORK SUB=$VPC_SUBNET "
                         "EG=$VPC_EGRESS", "logging.googleapis.com")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("gcloud compute networks subnets create ai-usage-caps-run --network=ai-usage-caps-build "
                      "--region=asia-northeast3 --range=10.250.0.0/24 --enable-private-ip-google-access", res.stdout)
        self.assertIn("NET=ai-usage-caps-build SUB=ai-usage-caps-run EG=all-traffic", res.stdout)

    def test_no_auto_network_outside_perimeter_or_opt_out(self):
        res = self._bash("if vpcsc_needs_vpc_egress; then echo NEED; else echo NONE; fi", "")
        self.assertEqual(res.stdout.strip(), "NONE")
        res = self._bash("CAPS_VPCSC_AUTO_NETWORK=false; if vpcsc_needs_vpc_egress; then echo NEED; else echo NONE; fi",
                         "logging.googleapis.com")
        self.assertEqual(res.stdout.strip(), "NONE")

    def test_deploy_wires_subnet_before_env_and_flags(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(root, "scripts", "deploy.sh"), encoding="utf-8") as fh:
            deploy = fh.read()
        self.assertLess(deploy.index("ensure_vpcsc_run_subnet"), deploy.index("ENV_PAIRS=("))
        self.assertLess(deploy.index("ensure_vpcsc_run_subnet"), deploy.index("VPC_FLAGS=("))

    def test_readiness_flags_missing_vpc_egress_in_perimeter(self):
        with mock.patch.dict(os.environ, {"CAPS_INSTALLER_ACCOUNT": "a@example.com"}):
            os.environ.pop("K_SERVICE", None)
            report = readiness.run_readiness(make_ctx(PerimeterCloud(caller_blocked=False)))
            c = one(report, "network.vpc.subnet", HUB)
            self.assertEqual(c["status"], "fail")
            self.assertTrue(c["auto_fixable"])
            self.assertIn("Direct VPC egress", one(report, "vpcsc.perimeter", HUB)["detail"])
            ok = readiness.run_readiness(make_ctx(PerimeterCloud(caller_blocked=False),
                                                  hub={"vpc_network": "corp", "vpc_subnet": "corp-sub"}))
            self.assertEqual(one(ok, "network.vpc.subnet", HUB)["status"], "pass")


class HubOrgEgressTests(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"CAPS_INSTALLER_ACCOUNT": "admin@example.com"}, clear=False)
        self._env.start()
        os.environ.pop("K_SERVICE", None)

    def tearDown(self):
        self._env.stop()

    def _cloud(self, egress=None):
        cloud = PerimeterCloud(caller_blocked=False)
        cloud.perimeters[0]["status"]["restrictedServices"] += ["orgpolicy.googleapis.com", "iam.googleapis.com"]
        if egress is not None:
            cloud.perimeters[0]["status"]["egressPolicies"] = egress
        return cloud

    def test_hub_perimeter_without_org_egress_warns_with_yaml(self):
        report = readiness.run_readiness(make_ctx(self._cloud()))
        c = one(report, "vpcsc.hub_org_egress")
        self.assertEqual(c["status"], "warn")
        cmds = "\n".join(c["remediation"]["commands"])
        self.assertIn("egressFrom", cmds)
        self.assertIn('- "*"', cmds)
        self.assertIn("serviceName: orgpolicy.googleapis.com", cmds)
        self.assertIn("--set-egress-policies=vpcsc-egress-hub-org-%s.yaml" % HUB, cmds)

    def test_existing_egress_rule_passes(self):
        from tests.unit.test_readiness import ENFORCER, RUNTIME
        partial = [{"egressFrom": {"identities": ["serviceAccount:%s" % RUNTIME, "serviceAccount:%s" % ENFORCER]},
                    "egressTo": {"resources": ["*"], "operations": [{"serviceName": "orgpolicy.googleapis.com"}]}}]
        self.assertEqual(one(readiness.run_readiness(make_ctx(self._cloud(partial))), "vpcsc.hub_org_egress")["status"], "warn")
        rule = [{"egressFrom": {"identities": ["serviceAccount:%s" % RUNTIME, "serviceAccount:%s" % ENFORCER]},
                 "egressTo": {"resources": ["*"], "operations": [
                     {"serviceName": "orgpolicy.googleapis.com"},
                     {"serviceName": "logging.googleapis.com"},
                     {"serviceName": "iam.googleapis.com"},
                 ]}}]
        report = readiness.run_readiness(make_ctx(self._cloud(rule)))
        self.assertEqual(one(report, "vpcsc.hub_org_egress")["status"], "pass")

    def test_org_level_only_denials_are_a_warning_not_a_blocker(self):
        from usage_caps_api.services import readiness_network as net
        from usage_caps_api.services.readiness_core import Run
        ctx = make_ctx(self._cloud())
        run = Run(ctx, [HUB, SPOKE], {"vpcsc"})
        run.identity_mode = "caller"
        run.set_fact(HUB, "perimeter", {"name": "accessPolicies/77/servicePerimeters/caps_perim", "title": "caps",
                                        "policy": "77", "status": {"restrictedServices": ["orgpolicy.googleapis.com"]}})
        run.note_vpcsc("", "orgpolicy.googleapis.com", "/v2/organizations/1/customConstraints")
        run.note_vpcsc("", "logging.googleapis.com", "/v2/folders/2/sinks")
        c = net.denials_check(run)
        self.assertEqual(c["status"], "warn")
        self.assertIn("egressFrom", "\n".join(c["remediation"]["commands"]))
        run.note_vpcsc(HUB, "storage.googleapis.com", "/storage/v1/b/x/o/y")
        self.assertEqual(net.denials_check(run)["status"], "fail")


class HubInsideSpokeOutsideTests(unittest.TestCase):
    """B2: hub in a perimeter, managed project outside."""

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"CAPS_INSTALLER_ACCOUNT": "admin@example.com"}, clear=False)
        self._env.start()
        os.environ.pop("K_SERVICE", None)

    def tearDown(self):
        self._env.stop()

    def _cloud(self, egress=None, ingress=None):
        cloud = PerimeterCloud(caller_blocked=False, spoke_inside=False)
        st = cloud.perimeters[0]["status"]
        st["restrictedServices"] += ["aiplatform.googleapis.com", "iam.googleapis.com"]
        st["egressPolicies"] = egress or []
        st["ingressPolicies"] = ingress or []
        return cloud

    def test_partial_rules_fail_with_exact_missing_yaml(self):
        from tests.unit.test_readiness import ENFORCER, RUNTIME
        org_only = [{"egressFrom": {"identities": ["serviceAccount:%s" % RUNTIME, "serviceAccount:%s" % ENFORCER]},
                     "egressTo": {"resources": ["*"], "operations": [{"serviceName": "logging.googleapis.com"}]}}]
        c = one(readiness.run_readiness(make_ctx(self._cloud(egress=org_only))), "vpcsc.cross_project", SPOKE)
        self.assertEqual(c["status"], "fail")
        self.assertEqual(sorted(c["data"]["yaml"]), ["hub_egress", "hub_ingress_sink_writer"])
        cmds = "\n".join(c["remediation"]["commands"])
        self.assertIn("service-%s@gcp-sa-logging.iam.gserviceaccount.com" % NUMBERS[SPOKE], cmds)
        self.assertIn("accessLevel: \"*\"", cmds)
        self.assertIn("--set-ingress-policies=vpcsc-ingress-sinks-%s.yaml" % SPOKE, cmds)
        self.assertIn("--set-egress-policies=vpcsc-egress-hub-to-%s.yaml" % SPOKE, cmds)

    def test_complete_rules_pass(self):
        from tests.unit.test_readiness import ENFORCER, RUNTIME
        sas = ["serviceAccount:%s" % RUNTIME, "serviceAccount:%s" % ENFORCER]
        egress = [{"egressFrom": {"identities": sas},
                   "egressTo": {"resources": ["projects/%s" % NUMBERS[SPOKE]], "operations": [{"serviceName": "*"}]}}]
        writer = "serviceAccount:service-%s@gcp-sa-logging.iam.gserviceaccount.com" % NUMBERS[SPOKE]
        ingress = [{"ingressFrom": {"identities": [writer], "sources": [{"accessLevel": "*"}]},
                    "ingressTo": {"resources": ["projects/%s" % NUMBERS[HUB]],
                                  "operations": [{"serviceName": "bigquery.googleapis.com"},
                                                 {"serviceName": "pubsub.googleapis.com"}]}}]
        c = one(readiness.run_readiness(make_ctx(self._cloud(egress=egress, ingress=ingress))),
                "vpcsc.cross_project", SPOKE)
        self.assertEqual(c["status"], "pass", c["detail"])


class E2EAsyncEnforcerTests(unittest.TestCase):
    """Deployed APIs enforce through the Enforcer Job (result=job_started): the E2E waits for the suspension."""

    def test_wait_suspended_polls_after_job_started(self):
        from tests.unit.test_e2e_script import _load_script
        mod = _load_script()
        run = mod.Run.__new__(mod.Run)
        states = iter([{"status": "over_cap"}, {"status": "blocked"}, {"status": "suspended",
                                                                         "blocked_services": ["aiplatform"]}])
        run.user_cap = lambda: next(states)
        with mock.patch.object(mod.time, "sleep", lambda _s: None):
            snap = run.wait_suspended({"result": "job_started"})
        self.assertEqual(snap["status"], "suspended")

    def test_wait_suspended_returns_immediately_for_inline_enforcement(self):
        from tests.unit.test_e2e_script import _load_script
        mod = _load_script()
        run = mod.Run.__new__(mod.Run)
        calls = []
        run.user_cap = lambda: calls.append(1) or {"status": "suspended"}
        self.assertEqual(run.wait_suspended({"result": "applied"})["status"], "suspended")
        self.assertEqual(len(calls), 1)

    def test_setup_enables_inference_logging_as_operator(self):
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        with open(os.path.join(root, "scripts", "e2e_live.sh"), encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn(":setPublisherModelConfig", text)
        self.assertIn('enable_inference_logging "$pid"', text)


if __name__ == "__main__":
    unittest.main()
