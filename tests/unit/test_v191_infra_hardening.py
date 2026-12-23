"""Offline Terraform parity, CI, .gcloudignore, docs, and infra hardening tests for v1.9.1."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
TF_DIR = ROOT / "terraform"


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _extract_hcl_block(text: str, header: str) -> str:
    """Return the full top-level HCL block starting with `header {`."""
    idx = text.find(header)
    if idx < 0:
        raise AssertionError(f"HCL block not found: {header}")
    brace = text.index("{", idx)
    depth = 0
    for pos in range(brace, len(text)):
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[idx : pos + 1]
    raise AssertionError(f"Unclosed HCL block: {header}")


class TestCapsTerraformHardening(unittest.TestCase):
    """Covers DEF-D-01, DEF-D-02, DEF-D-03, DEF-D-17 and offline D02 parity."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.main_tf = _read("terraform/main.tf")
        cls.vars_tf = _read("terraform/variables.tf")
        cls.outputs_tf = _read("terraform/outputs.tf")
        cls.common_sh = _read("scripts/lib/common.sh")

    def test_deletion_protection_variable_and_cloud_run_resources(self) -> None:
        var_block = _extract_hcl_block(self.vars_tf, 'variable "deletion_protection"')
        self.assertRegex(var_block, r"type\s*=\s*bool")
        self.assertRegex(var_block, r"default\s*=\s*false")

        svc_block = _extract_hcl_block(self.main_tf, 'resource "google_cloud_run_v2_service" "api"')
        self.assertRegex(svc_block, r"deletion_protection\s*=\s*var\.deletion_protection")

        job_block = _extract_hcl_block(self.main_tf, 'resource "google_cloud_run_v2_job" "enforcer"')
        self.assertRegex(job_block, r"deletion_protection\s*=\s*var\.deletion_protection")

    def test_vertex_logging_endpoint_validation_strict_googleapis(self) -> None:
        var_block = _extract_hcl_block(self.vars_tf, 'variable "vertex_logging_endpoint"')
        m = re.search(r'regex\("([^"]+)"\s*,\s*var\.vertex_logging_endpoint\)', var_block)
        self.assertIsNotNone(m, "vertex_logging_endpoint regex validation missing")
        pattern = m.group(1).replace("\\\\", "\\")
        # Must not be the old permissive pattern that accepted arbitrary hosts.
        self.assertNotIn("[A-Za-z0-9.-]+", pattern)
        rx = re.compile(pattern)
        for ok in (
            "https://aiplatform.googleapis.com/v1beta1",
            "https://us-central1-aiplatform.googleapis.com/v1beta1",
            "https://asia-northeast3-aiplatform.googleapis.com/v1beta1",
            "https://aiplatform-psc1.p.googleapis.com/v1beta1",
            "https://us-central1-aiplatform-psc1.p.googleapis.com/v1beta1",
            "https://aiplatform.googleapis.com:443/v1beta1",
        ):
            self.assertIsNotNone(rx.fullmatch(ok), f"Expected valid endpoint: {ok}")
        for bad in (
            "https://attacker.example/v1beta1",
            "https://aiplatform.googleapis.com.attacker.example/v1beta1",
            "http://aiplatform.googleapis.com/v1beta1",
            "https://aiplatform.googleapis.com:8443/v1beta1",
            "https://logging.googleapis.com/v1beta1",
            "https://aiplatform.googleapis.com/v1",
            "https://x@aiplatform.googleapis.com/v1beta1",
            "https://AIPLATFORM.googleapis.com/v1beta1",
            "https://aiplatform.googleapis.com/v1beta1/",
            "https://-aiplatform.googleapis.com/v1beta1",
        ):
            self.assertIsNone(rx.fullmatch(bad), f"Expected invalid endpoint rejected: {bad}")

    def test_vertex_inference_logging_local_exec_header_retry_and_depends_on(self) -> None:
        block = _extract_hcl_block(self.main_tf, 'resource "terraform_data" "vertex_inference_logging"')
        self.assertIn("X-Goog-User-Project: $PROJECT", block)
        self.assertRegex(block, r"for\s+try\s+in\s+1\s+2\s+3\s+4\s+5\s+6")
        self.assertIn("sleep 20", block)
        self.assertIn("google_project_service.apis", block)
        self.assertIn("google_project_service.managed_apis", block)
        self.assertIn("trap 'rm -f \"$out\"' EXIT", block)
        # Must not echo ACCESS_TOKEN in logs or triggers.
        self.assertNotIn("echo \"$ACCESS_TOKEN\"", block)
        self.assertNotRegex(block, r"triggers_replace\s*=\s*\{[^}]*access_token")

        m = re.search(r"command\s*=\s*<<-EOT\n(.*?)\n\s*EOT", block, re.S)
        self.assertIsNotNone(m)
        script = m.group(1).replace("%%", "%")
        res = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)

        # Execute the local-exec snippet with stubbed curl & sleep to verify header, retry on 403, and 409 handling.
        import os, stat
        with tempfile.TemporaryDirectory() as tmp:
            log = pathlib.Path(tmp) / "calls.log"
            cnt = pathlib.Path(tmp) / "count"
            curl = pathlib.Path(tmp) / "curl"
            curl.write_text(
                "#!/usr/bin/env bash\n"
                f'echo "$*" >> "{log}"\n'
                f'n=0; [ -f "{cnt}" ] && n="$(cat "{cnt}")"; n=$((n + 1)); echo "$n" > "{cnt}"\n'
                'out=""\n'
                'while [ $# -gt 0 ]; do\n'
                '  if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi\n'
                '  shift\n'
                'done\n'
                'if [ "$n" -eq 1 ]; then echo "transient" > "$out"; printf "403"; exit 0; fi\n'
                'echo "{}" > "$out"; printf "200"\n',
                encoding="utf-8",
            )
            curl.chmod(curl.stat().st_mode | stat.S_IXUSR)
            slp = pathlib.Path(tmp) / "sleep"
            slp.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            slp.chmod(slp.stat().st_mode | stat.S_IXUSR)
            env = dict(
                os.environ,
                PATH=f"{tmp}:{os.environ.get('PATH', '')}",
                ACCESS_TOKEN="tok-dummy",
                SET_URL="https://aiplatform.googleapis.com/v1beta1/projects/demo-proj:setPublisherModelConfig",
                PROJECT="demo-proj",
            )
            run = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertEqual(cnt.read_text(encoding="utf-8").strip(), "2")
            calls = log.read_text(encoding="utf-8")
            self.assertIn("X-Goog-User-Project: demo-proj", calls)
            self.assertNotIn("tok-dummy", run.stdout + run.stderr)

    def test_depends_on_project_service_apis_for_fresh_projects(self) -> None:
        hub_resources = [
            'resource "google_service_account" "api_sa"',
            'resource "google_service_account" "enforcer_sa"',
            'resource "google_project_iam_member" "api_roles"',
            'resource "google_project_iam_member" "enforcer_roles"',
            'resource "google_project_iam_member" "audit_project_readers"',
            'resource "google_folder_iam_member" "scope_roles"',
            'resource "google_organization_iam_member" "scope_roles"',
            'resource "google_organization_iam_member" "org_roles"',
            'resource "google_billing_account_iam_member" "api_billing_costs_manager"',
            'resource "google_storage_bucket" "state"',
            'data "google_bigquery_dataset" "reused"',
            'resource "google_secret_manager_secret_iam_member" "api_bootstrap"',
        ]
        for hdr in hub_resources:
            blk = _extract_hcl_block(self.main_tf, hdr)
            self.assertIn("google_project_service.apis", blk, f"{hdr} missing apis depends_on")

        managed_resources = [
            'resource "google_project_iam_member" "api_managed_roles"',
            'resource "google_project_iam_member" "enforcer_managed_roles"',
            'resource "google_project_iam_custom_role" "spend_cap_configurer"',
            'resource "google_project_iam_custom_role" "vertex_logging_reader"',
            'resource "google_logging_project_sink" "ai_logs_bq"',
            'resource "google_logging_project_sink" "usage_events"',
            'resource "google_project_iam_audit_config" "vertex_data_access"',
            'resource "terraform_data" "vertex_inference_logging"',
        ]
        for hdr in managed_resources:
            blk = _extract_hcl_block(self.main_tf, hdr)
            self.assertIn("google_project_service.apis", blk, f"{hdr} missing apis depends_on")
            self.assertIn("google_project_service.managed_apis", blk, f"{hdr} missing managed_apis depends_on")

    def test_oidc_audience_uses_primary_url_when_public_base_url_is_comma_separated(self) -> None:
        self.assertIn("primary_base_url", self.main_tf)
        self.assertIn('split(",", var.public_base_url)', self.main_tf)

        push_blk = _extract_hcl_block(self.main_tf, 'resource "google_pubsub_subscription" "usage_events_push"')
        self.assertIn('audience              = "${local.primary_base_url}/v1/internal/usage-event"', push_blk)
        self.assertNotIn("${local.public_base_url}/v1/internal/usage-event", push_blk)

        sched_blk = _extract_hcl_block(self.main_tf, 'resource "google_cloud_scheduler_job" "pricing_sync"')
        self.assertIn('audience              = "${local.primary_base_url}/v1/internal/pricing/sync"', sched_blk)
        self.assertNotIn("${local.public_base_url}/v1/internal/pricing/sync", sched_blk)

        # Env var still preserves the full comma-separated list for dual-URL validation.
        self.assertRegex(self.main_tf, r"PUBLIC_BASE_URL\s*=\s*local\.public_base_url")

    def test_outputs_and_core_variables_present(self) -> None:
        outputs = set(re.findall(r'^output\s+"([^"]+)"', self.outputs_tf, re.M))
        for expected in (
            "api_url",
            "openapi_url",
            "api_service_account",
            "enforcer_service_account",
            "enforcer_job_name",
            "state_bucket",
            "org_iam_commands",
            "managed_projects",
            "audit_dataset",
            "ai_log_sink_writers",
            "usage_event_sink_writers",
            "bootstrap_admin_key_command",
        ):
            self.assertIn(expected, outputs)

        variables = set(re.findall(r'^variable\s+"([^"]+)"', self.vars_tf, re.M))
        for expected in (
            "project_id",
            "container_image",
            "region",
            "service_name",
            "deletion_protection",
            "vertex_logging_endpoint",
            "public_base_url",
            "deny_policy_id",
            "deny_overflow",
            "deny_shard_principals",
            "deny_shard_bytes",
            "deny_resource_bytes",
            "deny_capacity_reserve",
            "service_account_subjects",
            "service_account_caps",
            "block_batch_prediction",
        ):
            self.assertIn(expected, variables)

    def test_terraform_cli_fmt_and_variable_validations(self) -> None:
        tf = shutil.which("terraform") or str(pathlib.Path.home() / ".local/bin/terraform")
        if not pathlib.Path(tf).exists():
            self.skipTest("terraform binary not installed")
        fmt = subprocess.run([tf, "fmt", "-check", "-diff", str(TF_DIR)], capture_output=True, text=True, check=False)
        self.assertEqual(fmt.returncode, 0, f"terraform fmt drift:\n{fmt.stdout}\n{fmt.stderr}")

        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(TF_DIR / "variables.tf", pathlib.Path(tmp) / "variables.tf")
            (pathlib.Path(tmp) / "check.tf").write_text(
                'locals {\n'
                '  public_base_urls = compact([for u in split(",", var.public_base_url) : trimsuffix(trimspace(u), "/")])\n'
                '  public_base_url  = length(local.public_base_urls) > 0 ? join(",", local.public_base_urls) : "https://d.run.app"\n'
                '  primary_base_url = length(local.public_base_urls) > 0 ? local.public_base_urls[0] : "https://d.run.app"\n'
                '}\n'
                'output "primary" { value = local.primary_base_url }\n'
                'output "full" { value = local.public_base_url }\n'
                'output "dp" { value = var.deletion_protection }\n',
                encoding="utf-8",
            )
            init = subprocess.run([tf, "init", "-backend=false", "-input=false"], cwd=tmp, capture_output=True, text=True, check=False)
            self.assertEqual(init.returncode, 0, init.stderr)
            val = subprocess.run([tf, "validate"], cwd=tmp, capture_output=True, text=True, check=False)
            self.assertEqual(val.returncode, 0, val.stdout + val.stderr)

            bad = subprocess.run(
                [tf, "plan", "-input=false", "-var=project_id=demo-proj-1", "-var=container_image=i",
                 "-var=vertex_logging_endpoint=https://attacker.example/v1beta1"],
                cwd=tmp, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad.returncode, 0, "arbitrary vertex_logging_endpoint should be rejected")

            apply_res = subprocess.run(
                [tf, "apply", "-auto-approve", "-input=false", "-var=project_id=demo-proj-1", "-var=container_image=i",
                 "-var=vertex_logging_endpoint=https://us-central1-aiplatform.googleapis.com/v1beta1",
                 "-var=public_base_url=https://a.example.com/, https://b.example.com/"],
                cwd=tmp, capture_output=True, text=True, check=False,
            )
            self.assertEqual(apply_res.returncode, 0, apply_res.stderr)
            out_primary = subprocess.run([tf, "output", "-raw", "primary"], cwd=tmp, capture_output=True, text=True, check=True)
            out_dp = subprocess.run([tf, "output", "-raw", "dp"], cwd=tmp, capture_output=True, text=True, check=True)
            self.assertEqual(out_primary.stdout, "https://a.example.com")
            self.assertEqual(out_dp.stdout, "false")


class TestCapsBuildIgnoreCiAndDocs(unittest.TestCase):
    """Covers .gcloudignore allowlist, CI secret scan, DEF-D-04, and DEF-D-30."""

    def test_gcloudignore_is_strict_allowlist(self) -> None:
        text = _read(".gcloudignore")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        self.assertIn("#!include:.gitignore", lines)
        self.assertIn("/*", lines)
        for kept in ("!/Dockerfile", "!/.dockerignore", "!/requirements.txt", "!/config.yaml", "!/openapi.yaml", "!/src/"):
            self.assertIn(kept, lines)
        for denied in ("config.local.yaml", ".env", "terraform/", "*.tfstate", "client_secret*.json", "*.pem", "*.key", "install-report-*"):
            self.assertIn(denied, text)
        self.assertNotIn("~/", lines)

    def test_ci_workflow_valid_yaml_and_scans_oauth_tokens(self) -> None:
        raw = _read(".github/workflows/ci.yml")
        data = yaml.safe_load(raw)
        self.assertIn("jobs", data)
        self.assertIn("secrets", data["jobs"])
        for needle in ("GOCSPX-", r"ya29\.", "gcpai_e2e_"):
            self.assertIn(needle, raw)

    def test_docs_fix_def_d_04_and_def_d_30_and_zero_emojis(self) -> None:
        runbook = _read("docs/operations-runbook.md")
        self.assertIn("의도적으로 제외되어 있으므로", runbook)
        self.assertIn("파생 컨테이너 이미지", runbook)
        self.assertIn("17 3 * * *", runbook)

        checklist = _read("docs/preflight-checklist.md")
        self.assertIn("gcloud/정적 토큰 시도 후 ADC 폴백", checklist)
        self.assertNotIn("`auto`(ADC 시도 후 토큰)", checklist)

        mp = _read("docs/multi-project-deployment.md")
        self.assertNotIn("(기본 UTC, 예: `Asia/Seoul`)", mp)
        self.assertNotIn("처음 만들어질 때 **한 번만** 출력됩니다", mp)
        self.assertIn("`notify_only`로 자동 전환됩니다", mp)

        e2e = _read("docs/live-e2e-test.md")
        self.assertNotIn("최신 GA flash 계열 모델", e2e)
        self.assertNotIn("최대 7분까지 대기", e2e)
        self.assertIn("600초", e2e)

        qs = _read("docs/quickstart.md")
        self.assertNotIn("ai-control-plane/raw/main/scripts/install.sh", qs)
        self.assertIn("ACP_REF=", qs)

        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\U00002700-\U000027BF\U00002600-\U000026FF\U0001F1E0-\U0001F1FF]")
        for rel in (
            "docs/operations-runbook.md",
            "docs/preflight-checklist.md",
            "docs/multi-project-deployment.md",
            "docs/live-e2e-test.md",
            "docs/quickstart.md",
        ):
            self.assertEqual(emoji_re.findall(_read(rel)), [], f"Emoji found in {rel}")

# ============================================================================
# Readiness / preflight / install_guide regressions (DEF-D-09..15, 21, 22, 29)
# ============================================================================

import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

_CAPS_ROOT = str(ROOT)
for _p in (_CAPS_ROOT, os.path.join(_CAPS_ROOT, "tests", "unit"), os.path.join(_CAPS_ROOT, "src")):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

import support  # noqa: F401,E402
import test_readiness as tr  # noqa: E402
from usage_caps_api import install_guide, preflight  # noqa: E402
from usage_caps_api.gcp import GcpError  # noqa: E402
from usage_caps_api.services import (  # noqa: E402
    readiness,
    readiness_core,
    readiness_data,
    readiness_iam,
    readiness_network,
    readiness_orgpolicy,
    readiness_project,
)


def _norm(rules):
    return readiness_core.normalize_policy({"spec": {"rules": rules}})


class DefD09LocMatchTests(unittest.TestCase):
    def test_multi_region_does_not_match_single_region(self):
        self.assertIs(readiness_core.loc_match("us", "in:us-central1-locations"), False)
        self.assertIs(readiness_core.loc_match("us", "us-central1"), False)
        self.assertIs(readiness_core.loc_match("asia", "in:asia-northeast3-locations"), False)
        self.assertIs(readiness_core.loc_match("eu", "in:europe-west1-locations"), False)
        self.assertIs(readiness_core.loc_match("us-central1", "us-central1-a"), False)
        self.assertIs(readiness_core.loc_match("us-central1", "in:us-central1-a-locations"), False)
        # Reverse: region/zone inside enclosing group matches.
        self.assertIs(readiness_core.loc_match("us-central1", "in:us-locations"), True)
        self.assertIs(readiness_core.loc_match("us-central1", "in:northamerica-locations"), True)
        self.assertIs(readiness_core.loc_match("us-central1-a", "in:us-central1-locations"), True)
        self.assertIs(readiness_core.loc_match("us", "in:us-locations"), True)
        self.assertIs(readiness_core.loc_match("us", "us"), True)
        self.assertIs(readiness_core.loc_match("", "in:us-locations"), False)

    def test_eu_vs_europe_separation(self):
        eu_regions = (
            "europe-west1", "europe-west3", "europe-west4", "europe-north1", "europe-north2",
            "europe-west8", "europe-west9", "europe-west10", "europe-west12",
            "europe-southwest1", "europe-central2",
        )
        for r in eu_regions:
            self.assertIs(readiness_core.loc_match(r, "in:eu-locations"), True, r)
            self.assertIs(readiness_core.loc_match(r, "in:europe-locations"), True, r)
        self.assertIs(readiness_core.loc_match("europe-west1-b", "in:eu-locations"), True)
        self.assertIs(readiness_core.loc_match("eu", "in:eu-locations"), True)
        self.assertIs(readiness_core.loc_match("eu", "in:europe-locations"), True)
        # Non-EU European regions (UK London, Switzerland Zurich).
        for non_eu in ("europe-west2", "europe-west2-a", "europe-west6", "europe-west6-b"):
            self.assertIs(readiness_core.loc_match(non_eu, "in:eu-locations"), False, non_eu)
            self.assertIs(readiness_core.loc_match(non_eu, "in:europe-locations"), True, non_eu)


class DefD10OrgPolicyTests(unittest.TestCase):
    def _run_org(self, policies, *, hub_overrides=None):
        cloud = tr.FakeCloud()
        cloud.org_policies.update(policies)
        ctx = tr.make_ctx(cloud, hub=hub_overrides or {})
        run = readiness_core.Run(ctx, [tr.HUB, tr.SPOKE], set(readiness_core.CATEGORIES))
        checks = readiness_orgpolicy.orgpolicy_checks(run, tr.HUB)
        return run, {c["id"]: c for c in checks}

    def test_allowed_ingress_deny_list_only(self):
        run, by_id = self._run_org({
            (tr.HUB, "run.allowedIngress"): {"spec": {"rules": [{"values": {"deniedValues": ["all"]}}]}},
        })
        c = by_id["orgpolicy.run.allowedIngress"]
        self.assertEqual(c["status"], "warn")
        self.assertEqual(run.adaptation("ingress"), "internal-and-cloud-load-balancing")

        run2, by_id2 = self._run_org({
            (tr.HUB, "run.allowedIngress"): {"spec": {"rules": [
                {"values": {"deniedValues": ["all", "internal-and-cloud-load-balancing"]}}
            ]}},
        })
        self.assertEqual(by_id2["orgpolicy.run.allowedIngress"]["status"], "warn")
        self.assertEqual(run2.adaptation("ingress"), "internal")

        _, by_id3 = self._run_org({
            (tr.HUB, "run.allowedIngress"): {"spec": {"rules": [
                {"values": {"deniedValues": ["all", "internal-and-cloud-load-balancing", "internal"]}}
            ]}},
        })
        self.assertEqual(by_id3["orgpolicy.run.allowedIngress"]["status"], "fail")

    def test_vpc_egress_binauthz_worker_pools_respect_deny(self):
        # allowedVPCEgress deny-list only denying private-ranges-only -> requires VPC egress.
        run, by_id = self._run_org({
            (tr.HUB, "run.allowedVPCEgress"): {"spec": {"rules": [{"values": {"deniedValues": ["private-ranges-only"]}}]}},
        })
        self.assertEqual(by_id["orgpolicy.run.allowedVPCEgress"]["status"], "fail")
        self.assertTrue(run.adaptation("vpc_egress_required"))

        # allowedVPCEgress denying all-traffic -> warn (or fail when vpc_egress=all-traffic).
        _, by_id_warn = self._run_org({
            (tr.HUB, "run.allowedVPCEgress"): {"spec": {"rules": [{"values": {"deniedValues": ["all-traffic"]}}]}},
        })
        self.assertEqual(by_id_warn["orgpolicy.run.allowedVPCEgress"]["status"], "warn")
        _, by_id_conflict = self._run_org({
            (tr.HUB, "run.allowedVPCEgress"): {"spec": {"rules": [{"values": {"deniedValues": ["all-traffic"]}}]}},
        }, hub_overrides={"vpc_egress": "all-traffic"})
        self.assertEqual(by_id_conflict["orgpolicy.run.allowedVPCEgress"]["status"], "fail")
        _, by_id_fail = self._run_org({
            (tr.HUB, "run.allowedVPCEgress"): {"spec": {"rules": [{"denyAll": True}]}},
        })
        self.assertEqual(by_id_fail["orgpolicy.run.allowedVPCEgress"]["status"], "fail")

        # allowedBinaryAuthorizationPolicies denyAll / all allowed also denied / deny-list only.
        _, ba_deny = self._run_org({
            (tr.HUB, "run.allowedBinaryAuthorizationPolicies"): {"spec": {"rules": [{"denyAll": True}]}},
        })
        self.assertEqual(ba_deny["orgpolicy.run.allowedBinaryAuthorizationPolicies"]["status"], "fail")
        _, ba_overlap = self._run_org({
            (tr.HUB, "run.allowedBinaryAuthorizationPolicies"): {"spec": {"rules": [
                {"values": {"allowedValues": ["default"], "deniedValues": ["default"]}}
            ]}},
        })
        self.assertEqual(ba_overlap["orgpolicy.run.allowedBinaryAuthorizationPolicies"]["status"], "fail")
        _, ba_list = self._run_org({
            (tr.HUB, "run.allowedBinaryAuthorizationPolicies"): {"spec": {"rules": [
                {"values": {"deniedValues": ["default"]}}
            ]}},
        })
        self.assertEqual(ba_list["orgpolicy.run.allowedBinaryAuthorizationPolicies"]["status"], "warn")

        # cloudbuild.allowedWorkerPools deny-list only.
        run_wp, wp_default = self._run_org({
            (tr.HUB, "cloudbuild.allowedWorkerPools"): {"spec": {"rules": [{"values": {"deniedValues": ["default"]}}]}},
        })
        self.assertEqual(wp_default["orgpolicy.cloudbuild.allowedWorkerPools"]["status"], "warn")
        self.assertTrue(run_wp.adaptation("docker_build"))

        run_wp2, wp_spec = self._run_org({
            (tr.HUB, "cloudbuild.allowedWorkerPools"): {"spec": {"rules": [
                {"values": {"deniedValues": ["projects/p/locations/r/workerPools/bad"]}}
            ]}},
        })
        self.assertEqual(wp_spec["orgpolicy.cloudbuild.allowedWorkerPools"]["status"], "warn")
        self.assertFalse(run_wp2.adaptation("docker_build"))

    def test_conditional_rules_not_treated_as_unconditional(self):
        pol = _norm([
            {"condition": {"expression": "resource.matchTag('123/env', 'prod')"}, "denyAll": True},
        ])
        self.assertTrue(pol["conditional"])
        self.assertEqual(pol["all"], "")
        self.assertEqual(pol["denied"], [])
        self.assertIsNone(readiness_core.loc_verdict("us-central1", pol))

        _, by_id = self._run_org({
            (tr.HUB, "run.allowedIngress"): {"spec": {"rules": [
                {"condition": {"expression": "resource.matchTag('123/env', 'prod')"},
                 "values": {"deniedValues": ["all"]}},
            ]}},
            (tr.HUB, "gcp.resourceLocations"): {"spec": {"rules": [
                {"condition": {"expression": "resource.matchTag('123/env', 'prod')"},
                 "values": {"allowedValues": ["in:us-locations"]}},
            ]}},
        })
        ing = by_id["orgpolicy.run.allowedIngress"]
        self.assertEqual(ing["status"], "warn")
        self.assertTrue(ing["data"]["conditional"])
        self.assertIn("conditional", ing["detail"].lower())
        loc = by_id["orgpolicy.gcp.resourceLocations"]
        self.assertEqual(loc["status"], "warn")
        self.assertTrue(loc["data"]["conditional"])


class DefD11VpcscNetworkTests(unittest.TestCase):
    def test_egress_to_any_requires_all_services_and_methods(self):
        sas = ["serviceAccount:" + tr.RUNTIME, "serviceAccount:" + tr.ENFORCER]
        single = [{"egressFrom": {"identities": sas},
                   "egressTo": {"resources": ["*"], "operations": [{"serviceName": "orgpolicy.googleapis.com"}]}}]
        self.assertFalse(readiness_network._egress_to_any(single, sas))
        self.assertFalse(readiness_network._egress_to_any(single, sas, ["orgpolicy.googleapis.com", "iam.googleapis.com"]))
        self.assertTrue(readiness_network._egress_to_any(single, sas, ["orgpolicy.googleapis.com"]))

        no_ops = [{"egressFrom": {"identities": sas}, "egressTo": {"resources": ["*"]}}]
        self.assertFalse(readiness_network._egress_to_any(no_ops, sas))

        wildcard = [{"egressFrom": {"identities": sas},
                     "egressTo": {"resources": ["*"], "operations": [{"serviceName": "*"}]}}]
        self.assertTrue(readiness_network._egress_to_any(wildcard, sas))

    def test_rules_cover_method_selectors_and_separate_sa_rules(self):
        rt = "serviceAccount:" + tr.RUNTIME
        enf = "serviceAccount:" + tr.ENFORCER
        narrow = [{"egressFrom": {"identities": [rt]},
                   "egressTo": {"resources": ["projects/222"], "operations": [
                       {"serviceName": "logging.googleapis.com",
                        "methodSelectors": [{"method": "google.logging.v2.ConfigServiceV2.ListSinks"}]}
                   ]}}]
        self.assertFalse(readiness_network._rules_cover(narrow, "egressFrom", "egressTo", [rt],
                                                        ["logging.googleapis.com"], "222"))
        wide = [{"egressFrom": {"identities": [rt]},
                 "egressTo": {"resources": ["projects/222"], "operations": [
                     {"serviceName": "logging.googleapis.com", "methodSelectors": [{"method": "*"}]}
                 ]}}]
        self.assertTrue(readiness_network._rules_cover(wide, "egressFrom", "egressTo", [rt],
                                                       ["logging.googleapis.com"], "222"))
        sep = [
            {"egressFrom": {"identities": [rt]},
             "egressTo": {"resources": ["projects/222"], "operations": [{"serviceName": "*"}]}},
            {"egressFrom": {"identities": [enf]},
             "egressTo": {"resources": ["projects/222"], "operations": [{"serviceName": "iam.googleapis.com"}]}},
        ]
        self.assertTrue(readiness_network._rules_cover(sep, "egressFrom", "egressTo", [rt, enf],
                                                       ["iam.googleapis.com"], "222"))
        self.assertFalse(readiness_network._rules_cover(sep, "egressFrom", "egressTo", [rt, enf],
                                                        ["iam.googleapis.com", "logging.googleapis.com"], "222"))

    def test_distinct_perimeters_check_managed_egress_and_unique_writer(self):
        cloud = tr.FakeCloud()
        unique_writer = "serviceAccount:service-222222222222-999@gcp-sa-logging.iam.gserviceaccount.com"
        cloud.projects[tr.SPOKE]["sinks"][2]["writerIdentity"] = unique_writer
        cloud.projects[tr.SPOKE]["sinks"][3]["writerIdentity"] = unique_writer
        sas = ["serviceAccount:" + tr.RUNTIME, "serviceAccount:" + tr.ENFORCER]
        cloud.perimeters = [
            {
                "name": "accessPolicies/77/servicePerimeters/hub_p", "title": "hub-p",
                "status": {
                    "resources": ["projects/" + tr.NUMBERS[tr.HUB]],
                    "restrictedServices": ["bigquery.googleapis.com"],
                    "egressPolicies": [{"egressFrom": {"identities": sas},
                                        "egressTo": {"resources": ["projects/" + tr.NUMBERS[tr.SPOKE]],
                                                     "operations": [{"serviceName": "*"}]}}],
                    "ingressPolicies": [{"ingressFrom": {"identities": [
                        "serviceAccount:service-%s@gcp-sa-logging.iam.gserviceaccount.com" % tr.NUMBERS[tr.SPOKE]],
                        "sources": [{"accessLevel": "*"}]},
                        "ingressTo": {"resources": ["projects/" + tr.NUMBERS[tr.HUB]],
                                      "operations": [{"serviceName": "bigquery.googleapis.com"}]}}],
                },
            },
            {
                "name": "accessPolicies/77/servicePerimeters/spoke_p", "title": "spoke-p",
                "status": {
                    "resources": ["projects/" + tr.NUMBERS[tr.SPOKE]],
                    "restrictedServices": ["bigquery.googleapis.com"],
                    "ingressPolicies": [{"ingressFrom": {"identities": sas, "sources": [{"accessLevel": "*"}]},
                                         "ingressTo": {"resources": ["projects/" + tr.NUMBERS[tr.SPOKE]],
                                                       "operations": [{"serviceName": "*"}]}}],
                    "egressPolicies": [],
                },
            },
        ]
        report = readiness.run_readiness(tr.make_ctx(cloud))
        c = tr.one(report, "vpcsc.cross_project", tr.SPOKE)
        self.assertEqual(c["status"], "fail")
        self.assertIn("managed_egress_sink_writer", c["data"]["yaml"])
        self.assertIn("hub_ingress_sink_writer", c["data"]["yaml"])
        self.assertIn(unique_writer, c["data"]["yaml"]["managed_egress_sink_writer"])
        self.assertFalse(c["data"].get("unique_writer_unknown"))

        cloud.perimeters[0]["status"]["ingressPolicies"][0]["ingressFrom"]["identities"] = [unique_writer]
        cloud.perimeters[1]["status"]["egressPolicies"] = [{
            "egressFrom": {"identities": [unique_writer]},
            "egressTo": {"resources": ["projects/" + tr.NUMBERS[tr.HUB]],
                         "operations": [{"serviceName": "bigquery.googleapis.com"}]},
        }]
        report2 = readiness.run_readiness(tr.make_ctx(cloud))
        self.assertEqual(tr.one(report2, "vpcsc.cross_project", tr.SPOKE)["status"], "pass")

        cloud.projects[tr.SPOKE]["sinks"] = cloud.projects[tr.SPOKE]["sinks"][:2]
        report3 = readiness.run_readiness(tr.make_ctx(cloud))
        c3 = tr.one(report3, "vpcsc.cross_project", tr.SPOKE)
        self.assertTrue(c3["data"].get("unique_writer_unknown"))
        self.assertIn("unique writer identity", c3["detail"].lower())

    def test_accessible_services_sees_vpc_egress_required_no_race(self):
        cloud = tr.FakeCloud()
        cloud.org_policies[(tr.HUB, "run.allowedVPCEgress")] = {
            "spec": {"rules": [{"values": {"allowedValues": ["all-traffic"]}}]},
        }
        cloud.perimeters = [{
            "name": "accessPolicies/77/servicePerimeters/hub_p", "title": "hub-p",
            "status": {
                "resources": ["projects/" + tr.NUMBERS[tr.HUB]],
                "restrictedServices": ["logging.googleapis.com"],
                "vpcAccessibleServices": {"enableRestriction": True, "allowedServices": ["logging.googleapis.com"]},
            },
        }]
        orig_org = readiness_orgpolicy.orgpolicy_checks

        def slow_org(run, pid):
            time.sleep(0.05)
            return orig_org(run, pid)

        with mock.patch.object(readiness_orgpolicy, "orgpolicy_checks", side_effect=slow_org):
            report = readiness.run_readiness(tr.make_ctx(cloud))
        c = tr.one(report, "vpcsc.accessible_services", tr.HUB)
        self.assertEqual(c["status"], "warn")

        run = readiness_core.Run(tr.make_ctx(cloud), [tr.HUB], set(readiness_core.CATEGORIES))
        errs = []

        def writer():
            try:
                for i in range(200):
                    run.adapt("k_%d" % (i % 10), i)
            except Exception as e:  # pylint: disable=broad-except
                errs.append(e)

        def reader():
            try:
                for i in range(200):
                    run.adaptation("k_%d" % (i % 10))
                    run.adaptations_copy()
            except Exception as e:  # pylint: disable=broad-except
                errs.append(e)

        threads = [threading.Thread(target=writer), threading.Thread(target=reader)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errs, [])


class DefD12DisabledServiceTests(unittest.TestCase):
    def test_filters_type_googleapis_com(self):
        err_only_type = GcpError(
            "denied", status=403, reason="SERVICE_DISABLED",
            message='{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "SERVICE_DISABLED", '
                    '"domain": "googleapis.com"}',
        )
        svc = readiness_core.disabled_service(err_only_type)
        self.assertNotEqual(svc, "type.googleapis.com")
        self.assertEqual(svc, "a required API")
        item = readiness_core.skipped("x", "apis", "t", "t", err_only_type)
        self.assertEqual(item["remediation"]["commands"], [])

        err_with_real = GcpError(
            "denied", status=403, reason="SERVICE_DISABLED",
            message='{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "SERVICE_DISABLED", '
                    '"metadata": {"service": "secretmanager.googleapis.com"}}',
        )
        self.assertEqual(readiness_core.disabled_service(err_with_real), "secretmanager.googleapis.com")


class DefD13EnforcerSkipCommandsTests(unittest.TestCase):
    def test_enforcer_skip_preserves_remediation_commands(self):
        class FakeRun:
            enforcement_backend = "iam_deny"
            deny_attachment = "projects"
            enforcer_sa = "enforcer@test-proj.iam.gserviceaccount.com"
            enforcer_sa_configured = True
            central = False
            projects = ["test-proj"]
            dataset_project = "test-proj"
            def is_hub(self, pid): return pid == "test-proj"
            def iam_policy(self, pid):
                return ({"bindings": [
                    {"role": "roles/logging.viewer", "members": ["serviceAccount:" + self.enforcer_sa]},
                    {"role": "roles/logging.privateLogViewer", "members": ["serviceAccount:" + self.enforcer_sa]},
                    {"role": "roles/bigquery.jobUser", "members": ["serviceAccount:" + self.enforcer_sa]},
                    {"role": "roles/bigquery.dataViewer", "members": ["serviceAccount:" + self.enforcer_sa]},
                ]}, None)
            def ancestry(self, pid): return [{"type": "organization", "id": "555555"}]
            def org_of(self, pid): return "555555"
            def try_call(self, method, url, json_body=None):
                return None, GcpError("denied", status=403, message="org denied")
            def set_fact(self, pid, key, val): pass

        chk = readiness_iam.enforcer_permission_check(FakeRun(), "test-proj")
        self.assertEqual(chk["status"], "skip")
        cmds = chk["remediation"]["commands"]
        self.assertTrue(any("roles/iam.denyAdmin" in c and "555555" in c for c in cmds), cmds)


class DefD14SecretMaskingTests(unittest.TestCase):
    def test_write_report_json_stays_valid_with_quoted_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = os.path.join(tmp, "state")
            out_dir = os.path.join(tmp, "out")
            os.makedirs(state)
            os.makedirs(out_dir)
            payload = 'fail {"api_key": "supersecretvalue123", "refresh_token": "1//0gfakeRefreshToken99"}'
            with open(os.path.join(state, "events.tsv"), "w", encoding="utf-8") as fh:
                fh.write("meta\tproduct\tcaps\nmeta\tmode\tinstall\nmeta\tentry\tinstall\n")
                fh.write("error\t%s\n" % payload)
            path, _ = install_guide.write_report(state, 1, fmt="json", lang="en", out_dir=out_dir)
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
            parsed = json.loads(raw)
            self.assertNotIn("supersecretvalue123", raw)
            self.assertNotIn("0gfakeRefreshToken99", raw)
            self.assertIsInstance(parsed, dict)

    def test_expanded_secret_patterns_and_mask_args(self):
        pem_priv = "-----" + "BEGIN PRIVATE KEY" + "-----"
        pem_rsa = "-----" + "BEGIN RSA PRIVATE KEY" + "-----"
        samples = [
            ("GOCSPX" + "-AbCdEf1234567890", "AbCdEf1234567890"),
            ("ghp" + "_AbCdEf1234567890xyz", "AbCdEf1234567890xyz"),
            ("refresh_token=tok_refresh_12345", "tok_refresh_12345"),
            ("id_token: eyJhbGciOiJSUzI1NiJ9.payload.sig", "eyJhbGciOiJSUzI1NiJ9"),
            (f"{pem_priv}MIIEvQIBADANBgkqhki", "MIIEvQIBADANBgkqhki"),
            (f"{pem_rsa}\nMIIEvQIBADAN\nBgkqhki\nERROR: boom", "MIIEvQIBADAN"),
            ("--admin-key secretadmin123", "secretadmin123"),
            ("--bootstrap-key=secretboot123", "secretboot123"),
            ("--kms-secret secretkms123", "secretkms123"),
        ]
        for text, leak in samples:
            masked = install_guide.mask(text)
            self.assertNotIn(leak, masked, text)
        self.assertIn("ERROR: boom", install_guide.mask(f"{pem_rsa}\nMIIEvQIBADAN\nERROR: boom"))

        args = install_guide.mask_args([
            "--kms-key", "projects/p/locations/l/keyRings/r/cryptoKeys/k",
            "--dataset-kms-key=projects/p/locations/l/keyRings/r/cryptoKeys/k2",
            "--kms-secret", "secretval1",
            "--kms-secret=secretval2",
            "--admin-key", "secretval3",
            "--bootstrap-key=secretval4",
        ])
        self.assertIn("projects/p/locations/l/keyRings/r/cryptoKeys/k", args)
        self.assertIn("--dataset-kms-key=projects/p/locations/l/keyRings/r/cryptoKeys/k2", args)
        joined = " ".join(args)
        for leak in ("secretval1", "secretval2", "secretval3", "secretval4"):
            self.assertNotIn(leak, joined)

    def test_preflight_masks_all_outputs_and_files(self):
        secret_tok = "GOCSPX-LeakCheckToken98765"
        secret_key = "gcpai_abcdef1234567890"
        secret_gh = "ghp_LeakCheckGitHub12345"
        report = {
            "hub": {"project_id": tr.HUB, "region": "asia-northeast3", "project_number": "111",
                    "audit_dataset": "ge_analytics", "dataset_mode": "central", "managed_project_count": 0},
            "projects": [{"project_id": tr.HUB, "role": "hub", "checks": [
                {"id": "x.fail", "category": "config", "status": "fail", "blocking": True, "auto_fixable": False,
                 "title_ko": "t", "title_en": "t",
                 "detail": 'err "api_key": "%s" %s' % (secret_key, secret_tok),
                 "remediation": {"commands": ["echo --admin-key %s" % secret_gh]}},
                {"id": "x.skip", "category": "config", "status": "skip", "auto_fixable": False,
                 "title_ko": "u", "title_en": "u", "detail": "token " + secret_tok,
                 "remediation": {"commands": []}},
            ]}],
            "cross_project": [],
            "adaptations": {"binary_authorization": "projects/p/" + secret_tok},
            "summary": {"pass": 0, "warn": 0, "fail": 1, "skip": 1, "info": 0, "blocking": 1, "blocking_unfixable": 1},
            "overall": "blocked",
            "remediation_script": "echo " + secret_key + "\n",
        }
        for leak in (secret_tok, secret_key, secret_gh):
            self.assertNotIn(leak, preflight.format_text(report, "en"))
            self.assertNotIn(leak, preflight.format_markdown(report, "en"))
        self.assertNotIn(secret_tok, "\n".join(preflight.env_lines(report)))

        with tempfile.TemporaryDirectory() as tmp:
            out_file = os.path.join(tmp, "out.json")
            env_file = os.path.join(tmp, "pf.env")
            json_file = os.path.join(tmp, "pf.json")
            with mock.patch.object(preflight, "make_gcp", return_value=(object(), "fake")), \
                    mock.patch.object(preflight, "run_readiness", return_value=json.loads(json.dumps(report))), \
                    mock.patch.object(preflight, "installer_account", return_value=""), \
                    redirect_stdout(io.StringIO()):
                preflight.main(["--project", tr.HUB, "--format", "json", "--output", out_file,
                                "--env-file", env_file, "--json-output", json_file])
            for fp in (out_file, env_file, json_file):
                with open(fp, encoding="utf-8") as fh:
                    raw = fh.read()
                for leak in (secret_tok, secret_key, secret_gh):
                    self.assertNotIn(leak, raw, fp)
                if fp.endswith(".json"):
                    json.loads(raw)


class DefD15PreflightExitCodesTests(unittest.TestCase):
    def test_argparse_errors_exit_3(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(preflight.main([]), 3)
            self.assertEqual(preflight.main(["--project", tr.HUB, "--unknown-flag"]), 3)
            self.assertEqual(preflight.main(["--project", tr.HUB, "--format", "bogus"]), 3)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(preflight.main(["--help"]), 0)

    def test_config_oserror_exits_3_masked(self):
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = preflight.main(["--project", tr.HUB, "--config", "/nonexistent/GOCSPX-SecretPath99999/cfg.yaml"])
        self.assertEqual(rc, 3)
        self.assertNotIn("GOCSPX-SecretPath99999", err_buf.getvalue())


class DefD21HubApisParityTests(unittest.TestCase):
    def test_cloudidentity_optional(self):
        by_svc = {svc: lvl for svc, lvl, _, _ in readiness_project.HUB_APIS}
        self.assertEqual(by_svc["cloudidentity.googleapis.com"], "optional")


class DefD22ReadinessLogicTests(unittest.TestCase):
    def test_vertex_models_check_runs_after_api_checks(self):
        seen_api_state = []
        orig = readiness.surf_mod.vertex_models_check

        def spy(run):
            seen_api_state.append(run.api_enabled(run.hub, "aiplatform.googleapis.com"))
            return orig(run)

        with mock.patch.object(readiness.surf_mod, "vertex_models_check", side_effect=spy):
            readiness.run_readiness(tr.make_ctx(tr.FakeCloud()))
        self.assertEqual(seen_api_state, [True])

    def test_external_audit_project_none_verdict_warns_not_pass(self):
        cloud = tr.FakeCloud()
        cloud.projects["ext-audit"] = tr.green_project(tr.HUB, hub=False)
        cloud.org_policies[("ext-audit", "gcp.resourceLocations")] = {
            "spec": {"rules": [{"values": {"allowedValues": ["in:kr-locations"]}}]},
        }
        report = readiness.run_readiness(tr.make_ctx(cloud, workspace={"audit_project": "ext-audit"}))
        c = tr.one(report, "orgpolicy.gcp.resourceLocations", "ext-audit")
        self.assertEqual(c["status"], "warn")

    def test_scope_permission_checks_caller_mode_and_empty_org(self):
        calls = []

        class FakeRun:
            deny_attachment = "scope"
            ws = {"scope_type": "folder", "scope_ids": ["777777"]}
            hub = "test-hub"
            runtime_sa = "runtime@test-hub.iam.gserviceaccount.com"
            enforcer_sa = "enforcer@test-hub.iam.gserviceaccount.com"
            identity_mode = "caller"
            def org_of(self, pid): return ""
            def try_call(self, method, url, json_body=None):
                calls.append(url)
                if ":testIamPermissions" in url:
                    raise AssertionError("must not call testIamPermissions for enforcer_sa in caller mode")
                return ({"bindings": []}, None)

        items = readiness_iam.scope_permission_checks(FakeRun())
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["status"], "fail")
        self.assertFalse(any("testIamPermissions" in u for u in calls))
        for cmd in items[0]["remediation"]["commands"]:
            self.assertNotIn("organizations add-iam-policy-binding 777777", cmd)

    def test_cmek_key_project_resolves_external_project_number(self):
        cloud = tr.FakeCloud()
        cloud.projects["kms-ext"] = dict(tr.green_project(tr.HUB, hub=False), number="888888888888")
        cloud.org_policies[(tr.HUB, "gcp.restrictCmekCryptoKeyProjects")] = {
            "spec": {"rules": [{"values": {"allowedValues": ["under:projects/888888888888"]}}]},
        }
        key = "projects/kms-ext/locations/asia-northeast3/keyRings/r/cryptoKeys/k"
        report = readiness.run_readiness(tr.make_ctx(cloud, hub={"kms_key": key}))
        self.assertEqual(tr.one(report, "orgpolicy.gcp.restrictCmekCryptoKeyProjects", tr.HUB)["status"], "pass")

        key_missing = "projects/kms-unknown/locations/asia-northeast3/keyRings/r/cryptoKeys/k"
        report2 = readiness.run_readiness(tr.make_ctx(cloud, hub={"kms_key": key_missing}))
        self.assertEqual(tr.one(report2, "orgpolicy.gcp.restrictCmekCryptoKeyProjects", tr.HUB)["status"], "skip")

    def test_sink_covers_negation_and_service_name_and_exact_writer_match(self):
        log_da = "cloudaudit.googleapis.com/data_access"
        log_vx = "aiplatform.googleapis.com/inference_request"
        self.assertFalse(readiness_data._covers({"filter": 'NOT log_id("%s")' % log_vx}, log_vx))
        self.assertFalse(readiness_data._covers({"filter": '-log_id("%s")' % log_vx}, log_vx))
        self.assertFalse(readiness_data._covers({"filter": 'NOT (log_id("%s") OR log_id("a/b"))' % log_vx}, log_vx))
        self.assertTrue(readiness_data._covers({"filter": 'NOT log_id("a/b") AND log_id("%s")' % log_vx}, log_vx))
        self.assertFalse(readiness_data._covers(
            {"filter": 'log_id("%s") AND protoPayload.serviceName="bigquery.googleapis.com"' % log_da}, log_da))
        self.assertTrue(readiness_data._covers(
            {"filter": 'log_id("%s") AND protoPayload.serviceName="aiplatform.googleapis.com"' % log_da}, log_da))
        self.assertTrue(readiness_data._covers({"filter": 'log_id("%s")' % log_da}, log_da))
        self.assertFalse(readiness_data._covers(
            {"filter": 'log_id("%s") AND protoPayload.serviceName!="aiplatform.googleapis.com"' % log_da}, log_da))

        self.assertFalse(readiness_data._access_matches_writer(
            {"role": "WRITER", "userByEmail": "evil-w@example.iam.gserviceaccount.com"},
            "w@example.iam.gserviceaccount.com"))
        self.assertFalse(readiness_data._access_matches_writer(
            {"role": "WRITER", "iamMember": "serviceAccount:evil-w@example.iam.gserviceaccount.com"},
            "w@example.iam.gserviceaccount.com"))
        self.assertFalse(readiness_data._access_matches_writer(
            {"role": "WRITER", "iamMember": "user:w@example.iam.gserviceaccount.com"},
            "w@example.iam.gserviceaccount.com"))
        self.assertTrue(readiness_data._access_matches_writer(
            {"role": "WRITER", "userByEmail": "w@example.iam.gserviceaccount.com"},
            "w@example.iam.gserviceaccount.com"))
        self.assertTrue(readiness_data._access_matches_writer(
            {"role": "roles/bigquery.dataEditor", "iamMember": "serviceAccount:w@example.iam.gserviceaccount.com"},
            "w@example.iam.gserviceaccount.com"))


class DefD29ClassifierTests(unittest.TestCase):
    def test_prohibited_by_organization_policy_not_vpcsc(self):
        gid, _ = install_guide.classify("Request is prohibited by organization policy")
        self.assertEqual(gid, "org_policy_denied")
        gid2, _ = install_guide.classify("Request is prohibited by organization's policy")
        self.assertEqual(gid2, "org_policy_denied")
        gid3, _ = install_guide.classify("Request is prohibited by organization policy: constraints/run.allowedIngress")
        self.assertEqual(gid3, "ingress_internal_only")
        gid4, _ = install_guide.classify(
            "Request is prohibited by organization's policy. vpcServiceControlsUniqueIdentifier: abc")
        self.assertEqual(gid4, "vpcsc_perimeter")

    def test_classify_lines_excludes_korean_ok_warn_and_uppercase_warning(self):
        lines = [
            "  [정상] 권한 확인 (permission denied not applicable)",
            "  [주의] quota exceeded warning",
            "WARNING: PERMISSION_DENIED on optional check",
            "  [WARN] RESOURCE_EXHAUSTED hint",
        ]
        self.assertEqual(install_guide.classify_lines(lines), ("unknown", {}))

    def test_ingest_preflight_keeps_non_blocking_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.json")
            doc = {
                "_install_mode": True,
                "hub": {"project_id": tr.HUB},
                "projects": [{"project_id": tr.HUB, "checks": [
                    {"id": "iam.enforcer.permissions", "status": "fail", "blocking": False, "auto_fixable": False,
                     "title_ko": "Enforcer 권한", "detail": "missing denyAdmin",
                     "remediation": {"commands": []}},
                ]}],
                "cross_project": [],
            }
            with open(pf, "w", encoding="utf-8") as fh:
                json.dump(doc, fh)
            st = {"meta": {"mode": "preflight"}, "ctx": {}, "auto": [], "warn": [], "blocks": []}
            install_guide.ingest_preflight_report(st, pf)
            self.assertEqual(st["blocks"], [])
            self.assertEqual(len(st["warn"]), 1)
            self.assertIn("Enforcer 권한", st["warn"][0])

# ============================================================================
# Installer & script regressions (DEF-D-07, 08, 16, 18, 19, 20, 21, 23, 27, 28)
# ============================================================================

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

CAPS_ROOT = str(ROOT)
if CAPS_ROOT not in sys.path:
    sys.path.insert(0, CAPS_ROOT)
if os.path.join(CAPS_ROOT, "src") not in sys.path:
    sys.path.insert(0, os.path.join(CAPS_ROOT, "src"))

from usage_caps_api.services import readiness_project

HUB = "hub-proj"
ORG = "123456789012"
OTHER_ORG = "987654321098"
KMS_REGION = "projects/hub-proj/locations/asia-northeast3/keyRings/kr/cryptoKeys/k-region"
KMS_BQ = "projects/hub-proj/locations/asia-northeast3/keyRings/kr/cryptoKeys/k-bq"


def _write_exe(path: str, body: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, 0o755)


def _base_env(tmp: str, bin_dir: str, **extra) -> dict:
    env = {
        "PATH": bin_dir + os.pathsep + os.path.dirname(sys.executable) + ":/usr/bin:/bin",
        "HOME": tmp,
        "TMPDIR": tmp,
        "INSTALL_GUIDE": "0",
        "INSTALL_GUIDE_TEE": "0",
        "INSTALL_GUIDE_REPORT_DIR": tmp,
        "CAPS_API_SKIP_PREFLIGHT": "",
        "CAPS_API_PROPAGATION_DELAY": "0",
    }
    env.update(extra)
    return env


def _service_json(env_map: dict, secrets: dict | None = None, annotations: dict | None = None,
                  image: str = "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.9.0-abcdef0") -> str:
    env_list = [{"name": k, "value": v} for k, v in env_map.items()]
    env_list.append({"name": "BOOTSTRAP_ADMIN_KEY", "valueFrom": {"secretKeyRef": {"name": "boot", "key": "latest"}}})
    for k, (sname, skey) in (secrets or {}).items():
        env_list.append({"name": k, "valueFrom": {"secretKeyRef": {"name": sname, "key": skey}}})
    tpl = {"spec": {"containers": [{"image": image, "env": env_list}]}}
    if annotations:
        tpl["metadata"] = {"annotations": annotations}
    return json.dumps({"spec": {"template": tpl}})


FAKE_GCLOUD_DEPLOY = r"""#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
line = " ".join(args)
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as fh:
    fh.write("gcloud " + line + "\n")
if args[:3] == ["config", "get-value", "account"]:
    print("deployer@example.com"); sys.exit(0)
if args[:3] == ["config", "get-value", "project"]:
    print("hub-proj"); sys.exit(0)
if args[:2] == ["projects", "get-ancestors"]:
    anc = os.environ.get("FAKE_ANCESTORS", "")
    if anc:
        sys.stdout.write(anc)
        if not anc.endswith("\n"):
            sys.stdout.write("\n")
    sys.exit(0)
if args[:2] == ["projects", "describe"]:
    if any("projectNumber" in a for a in args):
        print("111111111111"); sys.exit(0)
    parent = os.environ.get("FAKE_PARENT", "")
    if parent:
        print(parent); sys.exit(0)
    sys.exit(0)
if args[:3] == ["run", "services", "describe"] and os.environ.get("FAKE_SERVICE_FILE"):
    if any("status.url" in a for a in args):
        print(os.environ.get("FAKE_STATUS_URL", "")); sys.exit(0)
    print(open(os.environ["FAKE_SERVICE_FILE"], encoding="utf-8").read()); sys.exit(0)
if args[:4] == ["run", "services", "update", "--help"]:
    h = os.environ.get("FAKE_RUN_UPDATE_HELP", "")
    if h:
        print(h)
    sys.exit(0)
if args[:3] == ["run", "deploy", "--help"]:
    h = os.environ.get("FAKE_RUN_DEPLOY_HELP", "")
    if h:
        print(h)
    sys.exit(0)
if args[:3] == ["iam", "service-accounts", "describe"]:
    sys.exit(0)
if args[:2] == ["services", "enable"]:
    fail_api = os.environ.get("FAKE_FAIL_ENABLE_API", "")
    if fail_api and fail_api in args:
        sys.stderr.write("ERROR: failed to enable " + fail_api + "\n")
        sys.exit(1)
    sys.exit(0)
if args[:3] == ["artifacts", "docker", "images"] and "describe" in args:
    print("sha256:" + "a" * 64); sys.exit(0)
if args[:3] == ["run", "services", "get-iam-policy"]:
    if os.environ.get("FAKE_ALLUSERS") == "1":
        print("allUsers")
    sys.exit(0)
if "describe" in args or args[:2] == ["projects", "get-iam-policy"]:
    sys.exit(1)
sys.exit(0)
"""


def _make_stub(tmp: str, **extra):
    bin_dir = os.path.join(tmp, "bin")
    _write_exe(os.path.join(bin_dir, "gcloud"), FAKE_GCLOUD_DEPLOY)
    _write_exe(os.path.join(bin_dir, "bq"), '#!/bin/sh\necho "bq $*" >> "$FAKE_LOG"\nexit 0\n')
    _write_exe(os.path.join(bin_dir, "curl"), '#!/bin/sh\necho "curl $*" >> "$FAKE_LOG"\nexit 0\n')
    log = os.path.join(tmp, "calls.log")
    open(log, "w", encoding="utf-8").close()
    env = _base_env(tmp, bin_dir, FAKE_LOG=log, **extra)
    return env, log


def _run_deploy(tmp: str, args: list[str], service: dict | None = None, secrets=None,
                annotations=None, dry_run: bool = True, **extra):
    env, log = _make_stub(tmp, **extra)
    if service is not None or annotations is not None or secrets is not None:
        sf = os.path.join(tmp, "svc.json")
        with open(sf, "w", encoding="utf-8") as fh:
            fh.write(_service_json(service or {}, secrets=secrets, annotations=annotations))
        env["FAKE_SERVICE_FILE"] = sf
    cmd = ["bash", os.path.join(CAPS_ROOT, "scripts", "deploy.sh"), "--project", HUB]
    if dry_run:
        cmd.append("--dry-run")
    cmd += args
    res = subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=120)
    calls = open(log, encoding="utf-8").read()
    return res, calls


def _deploy_line(text: str) -> str:
    return next(l for l in text.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)


class DefD07VpcAutoNetworkTests(unittest.TestCase):
    def test_auto_network_false_keeps_existing_manual_vpc(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, _ = _run_deploy(
                tmp, [],
                service={"VPC_NETWORK": "corp-net", "VPC_SUBNET": "corp-sub", "VPC_EGRESS": "private-ranges-only"},
                CAPS_VPCSC_AUTO_NETWORK="false",
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            line = _deploy_line(res.stdout)
            self.assertIn("--network=corp-net", line)
            self.assertIn("--subnet=corp-sub", line)
            self.assertIn("--vpc-egress=private-ranges-only", line)
            self.assertNotIn("--clear-network", line)
            self.assertIn("VPC_NETWORK=corp-net", line)

    def test_auto_network_false_disables_auto_subnet_without_clear_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.env")
            with open(pf, "w", encoding="utf-8") as fh:
                fh.write("PREFLIGHT_VPCSC_RESTRICTED=logging.googleapis.com\n")
            res, _ = _run_deploy(
                tmp, [],
                service={"ENFORCEMENT_MODE": "manual"},
                CAPS_VPCSC_AUTO_NETWORK="false",
                CAPS_API_PREFLIGHT_ENV=pf,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertNotIn("subnets create", res.stdout)
            self.assertNotIn("--clear-network", res.stdout)

    def test_explicit_vpc_none_still_clears_network(self):
        for flag in ("--vpc-network", "--vpc-subnet"):
            with tempfile.TemporaryDirectory() as tmp:
                res, _ = _run_deploy(
                    tmp, [flag, "none"],
                    service={"VPC_NETWORK": "corp-net", "VPC_SUBNET": "corp-sub"},
                )
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                line = _deploy_line(res.stdout)
                self.assertIn("--clear-network", line)
                self.assertNotIn("--network=", line)
                self.assertNotIn("VPC_NETWORK=", line)


class DefD08AggregatedSinkTests(unittest.TestCase):
    def _run_prepare(self, tmp, args, **extra):
        env, log = _make_stub(tmp, **extra)
        res = subprocess.run(
            ["bash", os.path.join(CAPS_ROOT, "scripts", "prepare.sh"), "--project", HUB] + args,
            capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=120,
        )
        return res, open(log, encoding="utf-8").read()

    def test_prepare_creates_hub_sink_when_hub_outside_folder_or_unknown(self):
        hub_sink_snippet = (
            "gcloud logging sinks create gcp-ai-usage-caps-api-ai-logs "
            "bigquery.googleapis.com/projects/hub-proj/datasets/ge_analytics --project=hub-proj"
        )
        for label, anc in (
            ("outside", "hub-proj\tproject\n222\tfolder\n%s\torganization\n" % ORG),
            ("unknown", ""),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                res, _ = self._run_prepare(
                    tmp, ["--scope-type", "folder", "--scope-ids", "111", "--aggregated-sink", "--dry-run"],
                    FAKE_ANCESTORS=anc,
                )
                self.assertEqual(res.returncode, 0, (label, res.stderr))
                self.assertIn(hub_sink_snippet, res.stdout, (label, res.stdout))
                self.assertNotIn("skipping duplicate per-project sink on hub hub-proj", res.stdout, label)

    def test_prepare_skips_hub_sink_when_hub_inside_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, _ = self._run_prepare(
                tmp, ["--scope-type", "folder", "--scope-ids", "111,333", "--aggregated-sink", "--dry-run"],
                FAKE_ANCESTORS="hub-proj\tproject\n333\tfolder\n%s\torganization\n" % ORG,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("skipping duplicate per-project sink on hub hub-proj", res.stdout)
            self.assertNotIn(
                "gcloud logging sinks create gcp-ai-usage-caps-api-ai-logs "
                "bigquery.googleapis.com/projects/hub-proj/datasets/ge_analytics --project=hub-proj",
                res.stdout,
            )

    def test_prepare_org_mismatch_and_live_unknown_create_hub_sink(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, _ = self._run_prepare(
                tmp, ["--scope-type", "organization", "--scope-ids", ORG, "--aggregated-sink", "--dry-run"],
                FAKE_ANCESTORS="hub-proj\tproject\n%s\torganization\n" % OTHER_ORG,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("creating per-project sink on hub hub-proj", res.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _make_stub(tmp, FAKE_ANCESTORS="")
            res = subprocess.run(
                ["bash", "-c",
                 'set -euo pipefail; source scripts/lib/common.sh; HUB=hub-proj; SCOPE_TYPE=organization; '
                 'SCOPE_ID_ARR=(123456789012); ORG_ID=""; PREFLIGHT_ORG_ID=""; DRY_RUN=0; '
                 'if hub_in_aggregated_scope; then echo IN; else echo OUT; fi'],
                capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "OUT")

    def test_deploy_step9_pubsub_skips_auto_discovered_projects_under_aggregated_sink(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf = os.path.join(tmp, "pf.env")
            with open(pf, "w", encoding="utf-8") as fh:
                fh.write("PREFLIGHT_MANAGED_PROJECTS=auto-p1,auto-p2\n")
            res, _ = _run_deploy(
                tmp,
                ["--scope-type", "organization", "--scope-ids", ORG, "--aggregated-sink",
                 "--managed-projects", "explicit-p1"],
                CAPS_API_PREFLIGHT_ENV=pf,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            pubsub_lines = [l for l in res.stdout.splitlines() if "usage-events" in l and "logging sinks" in l]
            joined = "\n".join(pubsub_lines)
            self.assertIn("--project=hub-proj", joined)
            self.assertIn("--project=explicit-p1", joined)
            self.assertNotIn("--project=auto-p1", joined)
            self.assertNotIn("--project=auto-p2", joined)


class DefD16E2ELiveScriptTests(unittest.TestCase):
    def test_detect_org_id_survives_orgless_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            _write_exe(os.path.join(bin_dir, "gcloud"), "#!/bin/sh\nexit 0\n")
            env = _base_env(tmp, bin_dir, PROJECT_ID=HUB, E2E_STATE_DIR=os.path.join(tmp, "st"))
            script = open(os.path.join(CAPS_ROOT, "scripts", "e2e_live.sh"), encoding="utf-8").read()
            head = script.split('case "${1:-}" in')[0]
            res = subprocess.run(
                ["bash", "-c", head + '\nout=$(detect_org_id)\necho "ORG=[$out]"\n'],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "ORG=[]")

    def test_key_file_permissions_0600_and_no_cli_admin_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = os.path.join(tmp, "ws")
            os.makedirs(os.path.join(ws, "scripts"))
            shutil.copy(os.path.join(CAPS_ROOT, "scripts", "e2e_live.sh"), os.path.join(ws, "scripts", "e2e_live.sh"))
            argv_file = os.path.join(tmp, "argv.json")
            with open(os.path.join(ws, "scripts", "e2e_live_test.py"), "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, sys\n"
                    "open(%r, 'w').write(json.dumps({'argv': sys.argv[1:], 'key': os.environ.get('CAPS_ADMIN_KEY')}))\n"
                    % argv_file
                )
            st_dir = os.path.join(tmp, "e2e-state")
            empty_bin = os.path.join(tmp, "empty-bin")
            os.makedirs(empty_bin)
            env = _base_env(tmp, empty_bin, PROJECT_ID=HUB, E2E_STATE_DIR=st_dir)
            res = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "e2e_live.sh"), "run"],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            key_file = os.path.join(st_dir, "admin-key")
            self.assertEqual(stat.S_IMODE(os.stat(key_file).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(st_dir).st_mode), 0o700)
            rec = json.load(open(argv_file, encoding="utf-8"))
            self.assertNotIn("--admin-key", rec["argv"])
            self.assertTrue(rec["key"].startswith("gcpai_e2e_"))
            self.assertNotIn(rec["key"], " ".join(rec["argv"]))

            os.chmod(key_file, 0o644)
            res2 = subprocess.run(
                ["bash", os.path.join(ws, "scripts", "e2e_live.sh"), "run"],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(stat.S_IMODE(os.stat(key_file).st_mode), 0o600)

    def test_cleanup_removes_iam_bindings_before_deleting_sa_and_cleans_owned_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "log")
            _write_exe(os.path.join(bin_dir, "gcloud"), '#!/bin/sh\necho "gcloud $*" >> "%s"\nexit 0\n' % log)
            _write_exe(os.path.join(bin_dir, "curl"), '#!/bin/sh\necho "curl $*" >> "%s"\nexit 0\n' % log)
            st_dir = os.path.join(tmp, "e2e-state")
            os.makedirs(os.path.join(st_dir, "state"))
            open(os.path.join(st_dir, "admin-key"), "w", encoding="utf-8").write("gcpai_e2e_secret\n")
            open(os.path.join(st_dir, "server.log"), "w", encoding="utf-8").write("log\n")
            open(os.path.join(st_dir, "state", "policy.json"), "w", encoding="utf-8").write("{}\n")
            open(os.path.join(st_dir, "keep-me.txt"), "w", encoding="utf-8").write("user\n")
            env = _base_env(tmp, bin_dir, PROJECT_ID=HUB, SCAN_PROJECTS="spoke-a", E2E_STATE_DIR=st_dir)
            res = subprocess.run(
                ["bash", os.path.join(CAPS_ROOT, "scripts", "e2e_live.sh"), "cleanup"],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = open(log, encoding="utf-8").read().splitlines()
            rm_hub = next(i for i, l in enumerate(lines) if "projects remove-iam-policy-binding hub-proj" in l
                          and "roles/aiplatform.user" in l)
            rm_spoke = next(i for i, l in enumerate(lines) if "projects remove-iam-policy-binding spoke-a" in l
                            and "roles/aiplatform.user" in l)
            del_sa = next(i for i, l in enumerate(lines) if "iam service-accounts delete" in l)
            self.assertLess(rm_hub, del_sa)
            self.assertLess(rm_spoke, del_sa)
            self.assertFalse(os.path.exists(os.path.join(st_dir, "admin-key")))
            self.assertFalse(os.path.exists(os.path.join(st_dir, "server.log")))
            self.assertFalse(os.path.exists(os.path.join(st_dir, "state")))
            self.assertTrue(os.path.exists(os.path.join(st_dir, "keep-me.txt")))

            os.remove(os.path.join(st_dir, "keep-me.txt"))
            res2 = subprocess.run(
                ["bash", os.path.join(CAPS_ROOT, "scripts", "e2e_live.sh"), "cleanup"],
                capture_output=True, text=True, env=env, timeout=30,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertFalse(os.path.exists(st_dir))


class DefD18PreflightOrderingTests(unittest.TestCase):
    def test_deploy_preflight_receives_inherited_settings_and_no_duplicate_describe(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, calls = _run_deploy(
                tmp, [],
                service={
                    "SCAN_PROJECTS": "spoke-a,spoke-b",
                    "SPEND_CAPS_ENABLED": "true",
                    "BILLING_ACCOUNT_ID": "012345-6789AB-CDEF01",
                    "VPC_NETWORK": "corp-net",
                    "VPC_SUBNET": "corp-sub",
                    "VPC_EGRESS": "all-traffic",
                    "DENY_OVERFLOW": "false",
                    "DENY_OVERFLOW_TAG_KEY": "%s/custom-tag" % ORG,
                    "QUOTA_CONTACT_EMAIL": "ops@example.com",
                    "AUDIT_PROJECT_ID": "audit-proj",
                    "AUDIT_DATASET_ID": "custom_ds",
                    "KMS_KEY": KMS_REGION,
                },
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            pf_line = next(l for l in res.stdout.splitlines() if "[dry-run] scripts/preflight.sh" in l)
            for token in (
                "--managed-projects spoke-a,spoke-b",
                "--spend-caps",
                "--billing-account 012345-6789AB-CDEF01",
                "--vpc-network corp-net --vpc-subnet corp-sub",
                "--vpc-egress all-traffic",
                "--deny-overflow false",
                "--deny-overflow-tag-key %s/custom-tag" % ORG,
                "--quota-contact-email ops@example.com",
                "--audit-project audit-proj",
                "--dataset custom_ds",
                "--kms-key %s" % KMS_REGION,
            ):
                self.assertIn(token, pf_line, pf_line)
            desc_calls = [l for l in calls.splitlines() if "run services describe" in l and "--format=json" in l]
            self.assertEqual(len(desc_calls), 1, desc_calls)

    def test_preflight_args_queries_service_once_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, log = _make_stub(tmp)
            res = subprocess.run(
                ["bash", "-c",
                 'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 'parse_common_args --project hub-proj; finalize_args; DRY_RUN=0; '
                 'preflight_args >/dev/null'],
                capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            desc = [l for l in open(log, encoding="utf-8").read().splitlines() if "run services describe" in l]
            self.assertEqual(len(desc), 1, desc)

    def test_preflight_args_standalone_inherits_effective_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, log = _make_stub(tmp)
            sf = os.path.join(tmp, "svc.json")
            with open(sf, "w", encoding="utf-8") as fh:
                fh.write(_service_json({
                    "SCAN_PROJECTS": "spoke-x",
                    "SPEND_CAPS_ENABLED": "true",
                    "VPC_NETWORK": "net-x",
                    "VPC_SUBNET": "sub-x",
                    "QUOTA_CONTACT_EMAIL": "ops@example.com",
                }))
            env["FAKE_SERVICE_FILE"] = sf
            res = subprocess.run(
                ["bash", "-c",
                 'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 'parse_common_args --project hub-proj; finalize_args; DRY_RUN=0; preflight_args'],
                capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            lines = res.stdout.splitlines()
            self.assertIn("spoke-x", lines)
            self.assertIn("--spend-caps", lines)
            self.assertIn("net-x", lines)
            self.assertIn("ops@example.com", lines)
            desc = [l for l in open(log, encoding="utf-8").read().splitlines() if "run services describe" in l]
            self.assertEqual(len(desc), 1, desc)


class DefD19EnvDelimiterAndPreservationTests(unittest.TestCase):
    def test_pipe_delimiter_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, _ = _run_deploy(tmp, ["--quota-contact-email", "ops@example.com|EVIL=1"])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("|", res.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            res, _ = _run_deploy(tmp, ["--vpc-network", "net|bad", "--vpc-subnet", "sub"])
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("delimiter", res.stderr)

    def test_preserves_missing_vars_extra_env_and_secrets_while_filtering_reserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, _ = _run_deploy(
                tmp, [],
                service={
                    "VERTEX_LOGGING_ENDPOINT": "https://us-central1-aiplatform.googleapis.com/v1beta1",
                    "BIGQUERY_KMS_KEY": KMS_BQ,
                    "AUDIT_PROJECT_ID": "audit-proj",
                    "AUDIT_DATASET_ID": "custom_ds",
                    "DATASET_MODE": "central",
                    "SCAN_ALL_PROJECTS": "false",
                    "REALTIME": "false",
                    "CAP_CURRENCY": "KRW",
                    "EXCLUDED_PROJECTS": "skip-proj-a,skip-proj-b",
                    "CUSTOM_USER_FLAG": "hello",
                    "BAD_PIPE_VAR": "a|b",
                    "MODEL_VIOLATION_ACTION": "block_service",
                    "DENY_SHARD_PRINCIPALS": "notanumber",
                    "K_SERVICE": "gcp-ai-usage-caps-api",
                    "PORT": "8080",
                    "PYTHONPATH": "/app/src",
                },
                secrets={"WEBHOOK_HMAC_SECRET": ("wh-hmac", "2")},
                annotations={"run.googleapis.com/encryption-key": KMS_REGION},
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            line = _deploy_line(res.stdout)
            for expected in (
                "VERTEX_LOGGING_ENDPOINT=https://us-central1-aiplatform.googleapis.com/v1beta1",
                "KMS_KEY=%s" % KMS_REGION,
                "BIGQUERY_KMS_KEY=%s" % KMS_BQ,
                "--key=%s" % KMS_REGION,
                "AUDIT_PROJECT_ID=audit-proj",
                "AUDIT_DATASET_ID=custom_ds",
                "DATASET_MODE=central",
                "SCAN_ALL_PROJECTS=false",
                "REALTIME=false",
                "CAP_CURRENCY=KRW",
                "EXCLUDED_PROJECTS=skip-proj-a,skip-proj-b",
                "CUSTOM_USER_FLAG=hello",
                "MODEL_VIOLATION_ACTION=notify",
                "--set-secrets=BOOTSTRAP_ADMIN_KEY=gcp-ai-usage-caps-api-bootstrap-key:latest,WEBHOOK_HMAC_SECRET=wh-hmac:2",
            ):
                self.assertIn(expected, line, line)
            for forbidden in (
                "BAD_PIPE_VAR=",
                "MODEL_VIOLATION_ACTION=block_service",
                "DENY_SHARD_PRINCIPALS=notanumber",
                "K_SERVICE=",
                "PORT=",
                "PYTHONPATH=",
                "USAGE_EVENTS_TOPIC=",
            ):
                self.assertNotIn(forbidden, line, line)

    def test_preserves_per_project_mode_and_legacy_no_realtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, _ = _run_deploy(
                tmp, [],
                service={"PROJECT_ID": HUB, "DATASET_MODE": "per_project"},
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            line = _deploy_line(res.stdout)
            self.assertIn("DATASET_MODE=per_project", line)
            self.assertNotIn("AUDIT_PROJECT_ID=", line)
            self.assertNotIn("USAGE_EVENTS_TOPIC=", line)
            self.assertIn("skipped (--no-realtime)", res.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            res, _ = _run_deploy(
                tmp, ["--realtime", "--central-dataset"],
                service={"PROJECT_ID": HUB, "DATASET_MODE": "per_project", "REALTIME": "false"},
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            line = _deploy_line(res.stdout)
            self.assertIn("USAGE_EVENTS_TOPIC=", line)
            self.assertIn("DATASET_MODE=central", line)

    def test_cmek_upgrade_derives_dataset_location_from_inherited_bq_kms_key(self):
        kms_reg = "projects/hub-proj/locations/us-central1/keyRings/kr/cryptoKeys/k-reg"
        kms_us = "projects/hub-proj/locations/us/keyRings/kr/cryptoKeys/k-bq"
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _make_stub(tmp)
            sf = os.path.join(tmp, "svc.json")
            with open(sf, "w", encoding="utf-8") as fh:
                fh.write(_service_json({"KMS_KEY": kms_reg, "BIGQUERY_KMS_KEY": kms_us}))
            env["FAKE_SERVICE_FILE"] = sf
            guide_state = os.path.join(tmp, "guide")
            os.makedirs(guide_state)
            env["INSTALL_GUIDE_STATE"] = guide_state
            # Live ensure_cmek (DRY_RUN=0) without --dataset-location must derive DATASET_LOCATION=us and pass.
            res = subprocess.run(
                ["bash", "-c",
                 'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 'parse_common_args --project hub-proj --region us-central1; finalize_args; '
                 'load_current_service_env; inherit_service_settings; '
                 'echo "LOC=$DATASET_LOCATION"; '
                 'preflight_args | tr "\\n" " "; echo ""; '
                 'DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("LOC=us", res.stdout)
            self.assertIn("--dataset-location us", res.stdout)
            with open(os.path.join(guide_state, "events.tsv"), encoding="utf-8") as fh:
                events = fh.read()
            self.assertIn("ctx\tdataset_location\tus", events)

            # Standalone preflight_args (before inherit_service_settings) also derives --dataset-location us.
            res_pf = subprocess.run(
                ["bash", "-c",
                 'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 'parse_common_args --project hub-proj --region us-central1; finalize_args; '
                 'DRY_RUN=0; preflight_args'],
                capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
            )
            self.assertEqual(res_pf.returncode, 0, res_pf.stderr)
            lines = res_pf.stdout.splitlines()
            idx = lines.index("--dataset-location")
            self.assertEqual(lines[idx + 1], "us")

            # Explicit --dataset-location us-central1 is NOT overwritten, so ensure_cmek detects mismatch.
            res_exp = subprocess.run(
                ["bash", "-c",
                 'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 'parse_common_args --project hub-proj --region us-central1 --dataset-location us-central1; '
                 'finalize_args; load_current_service_env; inherit_service_settings; '
                 'DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
            )
            self.assertNotEqual(res_exp.returncode, 0)
            self.assertIn("the BigQuery dataset key is in us but the dataset location is us-central1", res_exp.stderr)


class ResolveProjectsExcludedFilterTests(unittest.TestCase):
    def test_resolve_projects_never_readds_excluded_projects_in_scope_mode(self):
        from usage_caps_api.services import scope as scope_svc

        cloud = tr.FakeCloud()
        # Folder scope mode with excluded spoke-excluded.
        ctx = tr.make_ctx(cloud)
        ctx.ws["projects"] = ["spoke-kept", "spoke-excluded"]
        ctx.ws["scope_type"] = "folder"
        ctx.ws["scope_ids"] = ["10"]
        ctx.ws["excluded_projects"] = ["spoke-excluded"]

        discovered = {"projects": [{"id": "spoke-kept"}, {"id": "spoke-excluded"}], "truncated": False, "errors": []}
        # 1) discover() returns excluded project -> resolve_projects must filter it out.
        with mock.patch.object(scope_svc, "discover", return_value=discovered):
            self.assertEqual(ctx.all_projects, [tr.HUB, "spoke-kept"])
            projs, _ = readiness.resolve_projects(ctx)
            self.assertEqual(projs, [tr.HUB, "spoke-kept"])
            self.assertNotIn("spoke-excluded", projs)

        # 2) discover() returns None -> _walk_scope() fallback must also filter excluded_projects.
        with mock.patch.object(scope_svc, "discover", return_value=None), \
                mock.patch.object(scope_svc, "_walk_scope", return_value=discovered):
            projs2, _ = readiness.resolve_projects(ctx)
            self.assertEqual(projs2, [tr.HUB, "spoke-kept"])
            self.assertNotIn("spoke-excluded", projs2)

        # 3) Fallback when ctx.all_projects raises must also filter excluded_projects.
        with mock.patch.object(type(ctx), "all_projects", new_callable=mock.PropertyMock, side_effect=RuntimeError("boom")), \
                mock.patch.object(scope_svc, "scope_spec", return_value=None):
            projs3, _ = readiness.resolve_projects(ctx)
            self.assertEqual(projs3, [tr.HUB, "spoke-kept"])
            self.assertNotIn("spoke-excluded", projs3)


class DefD20DeployFallbacksAndSemverTests(unittest.TestCase):
    def test_allusers_fallback_warns_when_gcloud_lacks_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, calls = _run_deploy(
                tmp,
                ["--skip-preflight", "--image",
                 "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.9.0-test"],
                dry_run=False,
                FAKE_ALLUSERS="0",
                FAKE_RUN_UPDATE_HELP="gcloud run services update --ingress --memory",
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("does not support --no-invoker-iam-check", res.stderr)
            self.assertNotIn("run services update gcp-ai-usage-caps-api", calls)

    def test_pubsub_enable_failure_skips_step9_with_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            res, calls = _run_deploy(
                tmp,
                ["--skip-preflight", "--image",
                 "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.9.0-test"],
                dry_run=False,
                FAKE_ALLUSERS="1",
                FAKE_FAIL_ENABLE_API="pubsub.googleapis.com",
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("skipping real-time Pub/Sub pipeline", res.stderr)
            self.assertNotIn("pubsub topics create", calls)
            self.assertNotIn("USAGE_EVENTS_TOPIC=", calls)

    def test_check_existing_deployment_handles_prerelease_tags(self):
        cases = [
            ("1.9.0-rc1-20261201-010203", "1.9.0", False),
            ("1.9.0-rc.1-1d54f57", "1.9.0-rc.2", False),
            ("1.9.0-1d54f57", "1.9.0-rc1", True),
            ("1.9.0-rc2-1d54f57", "1.9.0-rc1", True),
            ("1.9.0-rc10-1d54f57", "1.9.0-rc2", True),
            ("1.9.0-rc1-1d54f57@sha256:" + "a" * 64, "1.8.9", True),
        ]
        for tag, mine, expect_warn in cases:
            with tempfile.TemporaryDirectory() as tmp:
                bin_dir = os.path.join(tmp, "bin")
                _write_exe(
                    os.path.join(bin_dir, "gcloud"),
                    "#!/bin/sh\n"
                    'case "$*" in\n'
                    '  *"run services list"*) echo "asia-northeast3" ;;\n'
                    '  *"run services describe"*) echo "asia-northeast3-docker.pkg.dev/h/r/s:%s" ;;\n'
                    "esac\nexit 0\n" % tag,
                )
                env = _base_env(tmp, bin_dir)
                res = subprocess.run(
                    ["bash", "-c",
                     'source scripts/lib/common.sh; HUB=h; SERVICE_NAME=s; REGION=asia-northeast3; DRY_RUN=0; '
                     'check_existing_deployment "%s"' % mine],
                    capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                if expect_warn:
                    self.assertIn("DOWNGRADE", res.stderr, (tag, mine))
                else:
                    self.assertNotIn("DOWNGRADE", res.stderr, (tag, mine, res.stderr))


class DefD21DeployScriptHubApisParityTests(unittest.TestCase):
    def test_deploy_hub_required_matches_readiness_project(self):
        deploy_text = open(os.path.join(CAPS_ROOT, "scripts", "deploy.sh"), encoding="utf-8").read()
        req_m = re.search(r'^HUB_REQUIRED="([^"]+)"', deploy_text, re.M)
        opt_m = re.search(r'^HUB_OPTIONAL="([^"]+)"', deploy_text, re.M)
        self.assertIsNotNone(req_m)
        self.assertIsNotNone(opt_m)
        deploy_req = set(req_m.group(1).split())
        deploy_opt = set(opt_m.group(1).split())
        readiness_req = {svc for svc, level, _, _ in readiness_project.HUB_APIS if level == "required"}
        self.assertEqual(deploy_req, readiness_req)
        self.assertIn("cloudidentity.googleapis.com", deploy_opt)


class DefD23CallerServiceAccountTests(unittest.TestCase):
    def test_trims_whitespace_and_trailing_comma(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            _write_exe(os.path.join(bin_dir, "gcloud"), 'echo "(unset)"\n')
            for val, expected in (
                (" a@p.iam.gserviceaccount.com , b@p.iam.gserviceaccount.com  ", "b@p.iam.gserviceaccount.com"),
                ("  single@p.iam.gserviceaccount.com , ", "single@p.iam.gserviceaccount.com"),
            ):
                env = _base_env(tmp, bin_dir, CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT=val)
                res = subprocess.run(
                    ["bash", "-c", "source scripts/lib/common.sh; caller_service_account"],
                    capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout, expected)
            env = _base_env(tmp, bin_dir, CLOUDSDK_CORE_ACCOUNT="  ci@p.iam.gserviceaccount.com  ")
            res = subprocess.run(
                ["bash", "-c", "source scripts/lib/common.sh; caller_service_account"],
                capture_output=True, text=True, env=env, cwd=CAPS_ROOT, timeout=30,
            )
            self.assertEqual(res.stdout, "ci@p.iam.gserviceaccount.com")


class DefD27PackageReleaseRelativeOutTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_relative_out_from_outside_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            os.makedirs(os.path.join(repo, "scripts"))
            os.makedirs(os.path.join(repo, "src", "usage_caps_api"))
            shutil.copy(os.path.join(CAPS_ROOT, "scripts", "package_release.sh"),
                        os.path.join(repo, "scripts", "package_release.sh"))
            with open(os.path.join(repo, "src", "usage_caps_api", "__init__.py"), "w", encoding="utf-8") as fh:
                fh.write('__version__ = "1.9.1"\n')
            git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
            for cmd in (git + ["init", "-q"], git + ["add", "-A"], git + ["commit", "-q", "-m", "init"]):
                subprocess.run(cmd, cwd=repo, check=True, capture_output=True)
            caller = os.path.join(tmp, "caller")
            os.makedirs(caller)
            res = subprocess.run(
                ["bash", os.path.join(repo, "scripts", "package_release.sh"), "--out", "rel-out/sub"],
                cwd=caller, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            target = os.path.join(caller, "rel-out", "sub")
            self.assertTrue(os.path.isfile(os.path.join(target, "gcp-ai-usage-caps-api-1.9.1.tar.gz")))
            self.assertTrue(os.path.isfile(os.path.join(target, "SHA256SUMS")))
            self.assertFalse(os.path.exists(os.path.join(repo, "rel-out")))
            tool = ["sha256sum", "-c", "SHA256SUMS"] if shutil.which("sha256sum") else ["shasum", "-a", "256", "-c", "SHA256SUMS"]
            self.assertEqual(subprocess.run(tool, cwd=target, capture_output=True).returncode, 0)

            res_empty = subprocess.run(
                ["bash", os.path.join(repo, "scripts", "package_release.sh"), "--out", ""],
                cwd=caller, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res_empty.returncode, 2)


class DefD28GuideScanAndFlushTests(unittest.TestCase):
    def test_scan_flags_handles_trailing_missing_value(self):
        for args, exp_fmt, exp_lang in (
            ("--report-format", "md", "ko"),
            ("--lang", "md", "ko"),
            ("--project hub-proj --report-format", "md", "ko"),
            ("--report-format --lang en", "md", "en"),
            ("--report-format json --lang", "json", "ko"),
        ):
            res = subprocess.run(
                ["bash", "-c",
                 'set -euo pipefail; source scripts/lib/guide.sh; '
                 'guide__scan_flags %s; echo "$INSTALL_GUIDE_FORMAT:$INSTALL_GUIDE_LANG"' % args],
                capture_output=True, text=True, cwd=CAPS_ROOT, timeout=30,
                env={"PATH": "/usr/bin:/bin", "INSTALL_GUIDE": "0"},
            )
            self.assertEqual(res.returncode, 0, (args, res.stderr))
            self.assertEqual(res.stdout.strip(), "%s:%s" % (exp_fmt, exp_lang), args)

    def test_tee_flushes_final_stderr_before_report_across_exec(self):
        with tempfile.TemporaryDirectory() as tmp:
            child = os.path.join(tmp, "child.sh")
            captured = os.path.join(tmp, "captured.log")
            _write_exe(
                child,
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'source "%s/scripts/lib/guide.sh"\n'
                'guide_init caps deploy --project hub-proj\n'
                'guide_report() { cp "${INSTALL_GUIDE_STATE}/run.log" "%s"; }\n'
                'echo "FINAL_STDOUT_MARKER"\n'
                'echo "FINAL_STDERR_MARKER" >&2\n'
                "exit 1\n" % (CAPS_ROOT, captured),
            )
            parent = os.path.join(tmp, "parent.sh")
            _write_exe(
                parent,
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'source "%s/scripts/lib/guide.sh"\n'
                'guide_init caps install --project hub-proj\n'
                'exec bash "%s"\n' % (CAPS_ROOT, child),
            )
            env = {
                "PATH": os.path.dirname(sys.executable) + ":/usr/bin:/bin",
                "TMPDIR": tmp,
                "INSTALL_GUIDE": "1",
                "INSTALL_GUIDE_TEE": "1",
                "INSTALL_GUIDE_REPORT_DIR": tmp,
            }
            res = subprocess.run(["bash", parent], capture_output=True, text=True, env=env, timeout=15)
            self.assertEqual(res.returncode, 1)
            self.assertIn("FINAL_STDOUT_MARKER", res.stdout)
            self.assertIn("FINAL_STDERR_MARKER", res.stderr)
            log_text = open(captured, encoding="utf-8").read()
            self.assertIn("FINAL_STDOUT_MARKER", log_text)
            self.assertIn("FINAL_STDERR_MARKER", log_text)


if __name__ == "__main__":
    unittest.main()
