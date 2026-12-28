"""CMZ regression tests for Caps API infra, Terraform, Docker, CI, scripts, OpenAPI, and docs.

Covers: L2-08, L2-15, L3-06, L3-07, L4-05, L5-04, L5-05, L5-06, L5-11, L5-12, L5-14.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import unicodedata
import unittest

import yaml

from tests.unit import support  # noqa: F401
from tests.unit.test_v1102_iac_cmek_teardown import HUB, _base_env, _make_stub_bins, _rt
from usage_caps_api.services import webhooks as wh_svc

ROOT = pathlib.Path(__file__).resolve().parents[2]
TF_DIR = ROOT / "terraform"
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF\U00002700-\U000027BF\U00002600-\U000026FF\U0001F1E0-\U0001F1FF]")
LEGACY_MODEL_RE = re.compile(r"\bgemini-(?:1\.5|2\.0|2\.5|3\.0|3\.5|3\.8)\b", re.I)


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _extract_hcl_block(text: str, header: str) -> str:
    idx = text.find(header)
    if idx < 0:
        raise AssertionError(f"HCL block not found: {header}")
    brace = text.index("{", idx)
    depth = 0
    for pos in range(brace, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return text[idx : pos + 1]
    raise AssertionError(f"Unclosed HCL block: {header}")


def _gh_slug(heading: str) -> str:
    s = heading.strip().lower()
    s = re.sub(r"`+", "", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    out: list[str] = []
    for ch in s:
        cat = unicodedata.category(ch)
        if ch in (" ", "-"):
            out.append("-")
        elif ch == "_" or cat[0] in ("L", "N"):
            out.append(ch)
    return "".join(out)


class TestL208BucketLifecycleAndPreexisting(unittest.TestCase):
    """L2-08: 30-day + 500-version GCS retention and pre-existing bucket versioning/lifecycle."""

    def test_terraform_state_bucket_lifecycle_is_30d_and_500_versions(self) -> None:
        blk = _extract_hcl_block(_read("terraform/main.tf"), 'resource "google_storage_bucket" "state"')
        self.assertRegex(blk, r"age\s*=\s*30")
        self.assertRegex(blk, r"num_newer_versions\s*=\s*500")
        self.assertRegex(blk, r'with_state\s*=\s*"ARCHIVED"')
        self.assertNotRegex(blk, r"num_newer_versions\s*=\s*50\b")
        # G2E4-02: dedicated 1-day noncurrent expiry strictly for per-instance RPM/TPM shards (`rpm_tpm_window_`).
        self.assertRegex(blk, r"days_since_noncurrent_time\s*=\s*1")
        self.assertIn('matches_prefix             = ["gcp-ai-usage-caps-api/rpm_tpm_window_"]', blk)
        # Verify the trailing-underscore prefix matches ONLY per-instance shards and zero other state docs.
        rpm_pfx = "gcp-ai-usage-caps-api/rpm_tpm_window_"
        for other_doc in (
            "policy", "user_caps", "project_caps", "api_keys", "webhooks", "webhook_dlq",
            "pricing", "audit_local", "groups", "enforcer_lease", "enforcer_rerun",
            "rpm_tpm_window",  # legacy v1.11.1 object keeps normal 30d/500v retention
        ):
            self.assertFalse(f"gcp-ai-usage-caps-api/{other_doc}.json".startswith(rpm_pfx), other_doc)
        self.assertTrue("gcp-ai-usage-caps-api/rpm_tpm_window_0123456789abcdef.json".startswith(rpm_pfx))

    def test_deploy_applies_versioning_and_lifecycle_on_preexisting_bucket(self) -> None:
        deploy_sh = _read("scripts/deploy.sh")
        self.assertNotIn("json(lifecycle)", deploy_sh, "gcloud storage buckets describe uses lifecycle_config, not lifecycle (G2C-09)")

        # Build realistic `gcloud storage buckets describe --format=json` payloads in an isolated child Python process
        # so gcloud's `lib/third_party` (which contains an empty `google.cloud.bigquery` namespace package) NEVER
        # pollutes `sys.path` or `sys.modules` of the parent unittest runner (#423/#425).
        def _gcloud_describe_batch(cfgs: list) -> list[str]:
            sdk_lib = "/usr/lib/google-cloud-sdk/lib"
            if os.path.isdir(sdk_lib):
                script = (
                    "import io, json, sys\n"
                    f"sys.path[:0] = [{sdk_lib!r}, {sdk_lib + '/third_party'!r}]\n"
                    "from googlecloudsdk.command_lib.storage import storage_url\n"
                    "from googlecloudsdk.command_lib.storage.resources import (\n"
                    "    full_resource_formatter as fmt_mod,\n"
                    "    gcs_resource_reference as gcs_ref,\n"
                    "    resource_util,\n"
                    ")\n"
                    "from googlecloudsdk.core.resource import resource_printer\n"
                    "out = []\n"
                    "for lc_cfg in json.loads(sys.stdin.read()):\n"
                    "    bucket = gcs_ref.GcsBucketResource(\n"
                    "        storage_url.storage_url_from_string('gs://hub-proj-gcp-ai-usage-caps-api-state'),\n"
                    "        lifecycle_config=lc_cfg,\n"
                    "    )\n"
                    "    disp = resource_util.get_display_dict_for_resource(\n"
                    "        bucket, fmt_mod.BucketDisplayTitlesAndDefaults, display_raw_keys=False\n"
                    "    )\n"
                    "    buf = io.StringIO()\n"
                    "    resource_printer.Print(disp, 'json', out=buf, single=True)\n"
                    "    out.append(buf.getvalue())\n"
                    "print(json.dumps(out))\n"
                )
                import sys
                proc = subprocess.run(
                    [sys.executable, "-c", script],
                    input=json.dumps(cfgs),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return json.loads(proc.stdout)
            out: list[str] = []
            for lc_cfg in cfgs:
                doc = {
                    "name": "hub-proj-gcp-ai-usage-caps-api-state",
                    "storage_url": "gs://hub-proj-gcp-ai-usage-caps-api-state/",
                }
                if lc_cfg is not None:
                    doc["lifecycle_config"] = lc_cfg
                out.append(json.dumps(doc))
            return out

        target_rule = {"action": {"type": "Delete"}, "condition": {"age": 30, "numNewerVersions": 500, "isLive": False}}
        target_rpm = {"action": {"type": "Delete"}, "condition": {"daysSinceNoncurrentTime": 1, "isLive": False, "matchesPrefix": ["gcp-ai-usage-caps-api/rpm_tpm_window_"]}}
        custom_rpm = {"action": {"type": "Delete"}, "condition": {"daysSinceNoncurrentTime": 1, "isLive": False, "matchesPrefix": ["custom/state/rpm_tpm_window_"]}}
        legacy_rule = {"action": {"type": "Delete"}, "condition": {"numNewerVersions": 50, "isLive": False}}
        cust_storage_rule = {"action": {"type": "SetStorageClass", "storageClass": "NEARLINE"}, "condition": {"age": 90}}
        cust_nc_delete = {"action": {"type": "Delete"}, "condition": {"age": 365, "isLive": False}}
        cust_delete_no_islive = {"action": {"type": "Delete"}, "condition": {"age": 365}}
        cust_delete_prefix = {"action": {"type": "Delete"}, "condition": {"age": 400, "matchesPrefix": ["user_caps"]}}

        raw_cfgs = [
            None,
            {},
            {"rule": [legacy_rule]},
            {"rule": [target_rule]},
            {"rule": [target_rpm, target_rule]},
            {"rule": [cust_storage_rule]},
            {"rule": [cust_nc_delete]},
            {"rule": [cust_delete_no_islive]},
            {"rule": [cust_delete_prefix]},
            None,
        ]
        rendered = _gcloud_describe_batch(raw_cfgs)

        cases = [
            ("empty_none_real_sdk", rendered[0], False, [target_rule, target_rpm], "", None),
            ("empty_dict_real_sdk", rendered[1], False, [target_rule, target_rpm], "", None),
            ("legacy_50_upgrade_real_sdk", rendered[2], False, [target_rule, target_rpm], "", None),
            ("upgrade_prior_single_30d_rule", rendered[3], False, [target_rule, target_rpm], "", None),
            ("already_has_both_rules_noop", rendered[4], False, None, "already has the 30-day / 500-version and 1-day", None),
            ("merge_non_conflicting_customer_rule", rendered[5], False, [cust_storage_rule, target_rule, target_rpm], "", None),
            ("preserve_customer_noncurrent_delete", rendered[6], False, None, "custom Delete lifecycle retention", None),
            ("preserve_customer_delete_without_islive", rendered[7], False, None, "custom Delete lifecycle retention", None),
            ("preserve_customer_delete_with_prefix", rendered[8], False, None, "custom Delete lifecycle retention", None),
            ("custom_settings_gcs_prefix", rendered[9], False, [target_rule, custom_rpm], "", "/custom/state/"),
            ("fail_closed_when_describe_unreadable", "{}", True, None, "skipping --lifecycle-file", None),
        ]
        img = "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.11.1"
        for label, lc_json, lc_fail, want_rules, want_warn, custom_prefix in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                bin_dir = os.path.join(tmp, "bin")
                log = os.path.join(tmp, "calls.log")
                lc_dump = os.path.join(tmp, "lc.json")
                _make_stub_bins(bin_dir)
                extra_env: dict[str, str] = {}
                if custom_prefix is not None:
                    extra_env["SETTINGS_GCS_PREFIX"] = custom_prefix
                env = _base_env(
                    tmp,
                    bin_dir,
                    FAKE_LOG=log,
                    FAKE_LIFECYCLE_DUMP=lc_dump,
                    FAKE_BUCKETS_EXIST="1",
                    FAKE_BUCKET_LIFECYCLE_JSON=lc_json,
                    FAKE_BUCKET_LIFECYCLE_FAIL="1" if lc_fail else "0",
                    **extra_env,
                )
                r = subprocess.run(
                    [
                        "bash",
                        str(ROOT / "scripts/deploy.sh"),
                        "--project",
                        HUB,
                        "--skip-preflight",
                        "--image",
                        img,
                        "--usage-source",
                        "logging",
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    cwd=ROOT,
                    timeout=60,
                )
                self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
                calls = _rt(log)
                self.assertNotIn("gcloud storage buckets create gs://hub-proj-gcp-ai-usage-caps-api-state", calls)
                self.assertIn("gcloud storage buckets update gs://hub-proj-gcp-ai-usage-caps-api-state --versioning", calls)
                if want_rules is None:
                    self.assertFalse(os.path.exists(lc_dump), f"{label} must NOT overwrite customer/unreadable lifecycle")
                    self.assertNotIn("--lifecycle-file=", calls)
                    if want_warn:
                        self.assertIn(want_warn, r.stderr + r.stdout)
                else:
                    self.assertTrue(os.path.exists(lc_dump), f"{label} expected --lifecycle-file write")
                    lc = json.loads(_rt(lc_dump))
                    self.assertEqual(lc, {"rule": want_rules})


class TestL215AndL306SupplyChainAndTzdata(unittest.TestCase):
    """L2-15 & L3-06: Dockerfile tzdata + digest pin + non-root + --require-hashes lockfile; CI SHA pins; requirements-dev pins."""

    def test_dockerfile_pinned_nonroot_and_installs_tzdata(self) -> None:
        df = _read("Dockerfile")
        froms = [ln.strip() for ln in df.splitlines() if ln.strip().upper().startswith("FROM ")]
        self.assertEqual(len(froms), 1)
        self.assertRegex(froms[0], r"\AFROM python:3\.12-slim@sha256:[0-9a-f]{64}\Z")
        self.assertIn("USER 10001:10001", df)
        self.assertIn("COPY requirements-lock.txt /app/requirements-lock.txt", df)
        self.assertIn("--require-hashes -r /app/requirements-lock.txt", df)
        self.assertIn("!/requirements-lock.txt", _read(".gcloudignore"))
        self.assertIn("!requirements-lock.txt", _read(".dockerignore"))

        lock_path = ROOT / "requirements-lock.txt"
        self.assertTrue(lock_path.is_file(), "requirements-lock.txt must exist")
        lock_text = lock_path.read_text(encoding="utf-8")
        # Parse every package stanza and confirm exact pin + at least one sha256 hash.
        stanzas: dict[str, list[str]] = {}
        cur_pkg: str | None = None
        for raw_ln in lock_text.splitlines():
            s = raw_ln.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("--hash="):
                self.assertIsNotNone(cur_pkg, f"Orphan hash line: {s}")
                self.assertRegex(s, r"^--hash=sha256:[0-9a-f]{64}(\s*\\)?$")
                stanzas[cur_pkg].append(s)
            else:
                m = re.match(r"^([A-Za-z0-9_.-]+)==([0-9][A-Za-z0-9._+-]*)", s)
                self.assertIsNotNone(m, f"Unpinned line in requirements-lock.txt: {s}")
                cur_pkg = m.group(1).lower()
                stanzas.setdefault(cur_pkg, [])
        self.assertGreaterEqual(len(stanzas), 20, "Lockfile should include transitive dependencies")
        for pkg, hashes in stanzas.items():
            self.assertGreaterEqual(len(hashes), 1, f"Package {pkg} missing --hash=sha256 in requirements-lock.txt")
        self.assertIn("tzdata", stanzas, "tzdata must be hash-locked in requirements-lock.txt")
        for ln in _read("requirements.txt").splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                req_pkg = s.split("==", 1)[0].lower()
                self.assertIn(req_pkg, stanzas, f"Direct runtime dep {req_pkg} missing from requirements-lock.txt")

    def test_ci_workflow_pins_all_github_actions_to_40_char_sha_with_version_comment(self) -> None:
        raw = _read(".github/workflows/ci.yml")
        data = yaml.safe_load(raw)
        self.assertIsInstance(data, dict)
        self.assertIn("pip install --require-hashes -r requirements-lock.txt", raw)
        uses_lines = [ln.strip() for ln in raw.splitlines() if re.search(r"^\s*-?\s*uses:\s*", ln)]
        self.assertGreaterEqual(len(uses_lines), 3)
        for ln in uses_lines:
            self.assertRegex(
                ln,
                r"uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}\s+#\s*v[0-9]+\.[0-9]+\.[0-9]+",
                f"Unpinned GitHub Action reference: {ln}",
            )

    def test_requirements_dev_exact_pinned_and_compatible_with_requirements(self) -> None:
        req = {}
        for ln in _read("requirements.txt").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            name, ver = s.split("==", 1)
            req[name.lower()] = ver
        dev_lines = [ln.strip() for ln in _read("requirements-dev.txt").splitlines() if ln.strip() and not ln.strip().startswith("#")]
        self.assertGreaterEqual(len(dev_lines), 2)
        for ln in dev_lines:
            self.assertNotIn(">=", ln, f"Unpinned >= range in requirements-dev.txt: {ln}")
            self.assertRegex(ln, r"^[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9._-]*$", f"Not exact-pinned: {ln}")
            name, ver = ln.split("==", 1)
            if name.lower() in req:
                self.assertEqual(ver, req[name.lower()], f"Version conflict for {name}: {ver} vs {req[name.lower()]}")


class TestL307AndL405TerraformAndCommonSh(unittest.TestCase):
    """L3-07 proxy-hop ingress guard & L4-05 Scheduler CMEK + Cloud Build least-privilege IAM."""

    def test_terraform_proxy_hops_ingress_precondition_and_docs(self) -> None:
        vars_tf = _read("terraform/variables.tf")
        main_tf = _read("terraform/main.tf")

        ing_blk = _extract_hcl_block(vars_tf, 'variable "ingress"')
        self.assertIn("INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", ing_blk)
        self.assertIn("TRUSTED_PROXY_HOPS", ing_blk)

        hops_blk = _extract_hcl_block(vars_tf, 'variable "trusted_proxy_hops"')
        self.assertIn("INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", hops_blk)
        self.assertRegex(hops_blk, r"default\s*=\s*1")

        svc_blk = _extract_hcl_block(main_tf, 'resource "google_cloud_run_v2_service" "api"')
        self.assertIn('var.trusted_proxy_hops <= 1 || var.ingress != "INGRESS_TRAFFIC_ALL"', svc_blk)
        self.assertIn("TRUSTED_PROXY_HOPS", main_tf)

        tf = shutil.which("terraform") or str(pathlib.Path.home() / ".local/bin/terraform")
        if not pathlib.Path(tf).exists():
            self.skipTest("terraform binary not installed")
        fmt = subprocess.run([tf, "fmt", "-check", "-recursive", str(TF_DIR)], capture_output=True, text=True, check=False)
        self.assertEqual(fmt.returncode, 0, fmt.stdout + fmt.stderr)

        # Verify variable validation + precondition behavior via real terraform CLI (no cloud providers required).
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(TF_DIR / "variables.tf", pathlib.Path(tmp) / "variables.tf")
            (pathlib.Path(tmp) / "check.tf").write_text(
                'resource "terraform_data" "proxy_guard" {\n'
                '  input = var.trusted_proxy_hops\n'
                '  lifecycle {\n'
                '    precondition {\n'
                '      condition     = var.trusted_proxy_hops <= 1 || var.ingress != "INGRESS_TRAFFIC_ALL"\n'
                '      error_message = "requires INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"\n'
                '    }\n'
                '  }\n'
                '}\n',
                encoding="utf-8",
            )
            init = subprocess.run([tf, "init", "-backend=false", "-input=false"], cwd=tmp, capture_output=True, text=True, check=False)
            self.assertEqual(init.returncode, 0, init.stderr)
            val = subprocess.run([tf, "validate"], cwd=tmp, capture_output=True, text=True, check=False)
            self.assertEqual(val.returncode, 0, val.stdout + val.stderr)
            bad = subprocess.run(
                [tf, "plan", "-input=false", "-var=project_id=demo-proj-1", "-var=container_image=img:1",
                 "-var=trusted_proxy_hops=2", "-var=ingress=INGRESS_TRAFFIC_ALL"],
                cwd=tmp, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad.returncode, 0, "trusted_proxy_hops=2 with INGRESS_TRAFFIC_ALL must fail")
            ok = subprocess.run(
                [tf, "plan", "-input=false", "-var=project_id=demo-proj-1", "-var=container_image=img:1",
                 "-var=trusted_proxy_hops=2", "-var=ingress=INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"],
                cwd=tmp, capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

    def test_terraform_scheduler_cmek_config_local_exec_and_depends_on(self) -> None:
        main_tf = _read("terraform/main.tf")
        cmek_blk = _extract_hcl_block(main_tf, 'resource "terraform_data" "scheduler_cmek_config"')
        self.assertIn("cloudscheduler.googleapis.com/v1/projects/${var.project_id}/locations/${var.region}/cmekConfig", cmek_blk)
        self.assertIn("google_kms_crypto_key_iam_member.cmek_hub_agents", cmek_blk)
        self.assertNotIn('echo "$ACCESS_TOKEN"', cmek_blk)

        for job_hdr in (
            'resource "google_cloud_scheduler_job" "enforcer_schedule"',
            'resource "google_cloud_scheduler_job" "pricing_sync"',
        ):
            jblk = _extract_hcl_block(main_tf, job_hdr)
            self.assertIn("terraform_data.scheduler_cmek_config", jblk)

        m = re.search(r"command\s*=\s*<<-EOT\n(.*?)\n\s*EOT", cmek_blk, re.S)
        self.assertIsNotNone(m)
        script = m.group(1).replace("$$", "$").replace("%%", "%")
        syn = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True, check=False)
        self.assertEqual(syn.returncode, 0, syn.stderr)

        # Case 1: Empty cmekConfig -> PATCHes with retry on 403 and succeeds.
        # Case 2: Existing different key -> preserves existing key, does NOT PATCH.
        for case, get_body, expect_patch in (
            ("empty_then_patch", "{}", True),
            ("existing_other_key", '{"kmsKeyName":"projects/other/locations/asia-northeast3/keyRings/r/cryptoKeys/k"}', False),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                log = pathlib.Path(tmp) / "curl.log"
                cnt = pathlib.Path(tmp) / "patch.cnt"
                curl = pathlib.Path(tmp) / "curl"
                curl.write_text(
                    "#!/usr/bin/env bash\n"
                    f'echo "$*" >> "{log}"\n'
                    'out=""; method="GET"\n'
                    'while [ $# -gt 0 ]; do\n'
                    '  if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi\n'
                    '  if [ "$1" = "-X" ]; then method="$2"; shift 2; continue; fi\n'
                    '  shift\n'
                    'done\n'
                    'if [ "$method" = "GET" ]; then\n'
                    f"  printf '%s' '{get_body}' > \"$out\"; printf '200'; exit 0\n"
                    'fi\n'
                    f'n=0; [ -f "{cnt}" ] && n="$(cat "{cnt}")"; n=$((n + 1)); echo "$n" > "{cnt}"\n'
                    'if [ "$n" -eq 1 ]; then echo "kms propagating" > "$out"; printf "403"; exit 0; fi\n'
                    'echo \'{"done":true}\' > "$out"; printf "200"\n',
                    encoding="utf-8",
                )
                curl.chmod(curl.stat().st_mode | stat.S_IXUSR)
                slp = pathlib.Path(tmp) / "sleep"
                slp.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                slp.chmod(slp.stat().st_mode | stat.S_IXUSR)
                env = dict(
                    os.environ,
                    PATH=f"{tmp}:{os.environ.get('PATH', '')}",
                    ACCESS_TOKEN="tok-secret",
                    CMEK_URL="https://cloudscheduler.googleapis.com/v1/projects/hub-proj/locations/asia-northeast3/cmekConfig",
                    PROJECT="hub-proj",
                    PROJECT_NUMBER="111111111111",
                    REGION="asia-northeast3",
                    KMS_KEY="projects/hub-proj/locations/asia-northeast3/keyRings/kr/cryptoKeys/k-hub",
                )
                run = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, check=False)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertNotIn("tok-secret", run.stdout + run.stderr)
                calls = log.read_text(encoding="utf-8")
                if expect_patch:
                    self.assertIn("-X PATCH", calls)
                    self.assertEqual(cnt.read_text(encoding="utf-8").strip(), "2")
                else:
                    self.assertNotIn("-X PATCH", calls)

    def test_cloud_build_image_grants_deployer_actas_and_serverless_ar_reader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_bins(bin_dir)
            env = _base_env(
                tmp,
                bin_dir,
                FAKE_LOG=log,
                FAKE_ACCOUNT="deployer@example.com",
            )
            cmd = (
                f'source "{ROOT}/scripts/lib/common.sh"\n'
                'HUB="hub-proj"; REGION="asia-northeast3"; SERVICE_NAME="gcp-ai-usage-caps-api"\n'
                f'ROOT_DIR="{ROOT}"; AR_REPO="ai-usage-caps"; WORKER_POOL=""; DRY_RUN=0\n'
                'IMAGE="asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:test"\n'
                'PROJECT_NUMBER="111111111111"\n'
                'cloud_build_image\n'
            )
            r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, env=env, cwd=ROOT, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            calls = _rt(log)
            self.assertIn(
                "gcloud iam service-accounts add-iam-policy-binding ai-usage-caps-build@hub-proj.iam.gserviceaccount.com "
                "--project=hub-proj --member=user:deployer@example.com --role=roles/iam.serviceAccountUser",
                calls,
            )
            self.assertIn(
                "gcloud artifacts repositories add-iam-policy-binding ai-usage-caps --location=asia-northeast3 "
                "--project=hub-proj --member=serviceAccount:service-111111111111@serverless-robot-prod.iam.gserviceaccount.com "
                "--role=roles/artifactregistry.reader",
                calls,
            )


class TestL504L505L506DocsAndOpenApi(unittest.TestCase):
    """L5-04, L5-05, L5-06, L5-11, L5-12, L5-14."""

    def test_l504_webhook_docs_cover_all_33_events_retries_dlq_formats_and_patch_test(self) -> None:
        self.assertEqual(len(wh_svc.SUPPORTED_EVENTS), 33)
        wh_doc = _read("docs/webhooks.md")
        readme_ko = _read("README.md")
        readme_en = _read("README.en.md")
        runbook = _read("docs/operations-runbook.md")
        sec = _read("docs/security.md")

        for ev in wh_svc.SUPPORTED_EVENTS:
            self.assertIn(ev, wh_doc, f"docs/webhooks.md missing event {ev}")
            self.assertIn(ev, readme_ko, f"README.md missing event {ev}")
            self.assertIn(ev, readme_en, f"README.en.md missing event {ev}")

        for stale in ("23종", "23 event types", "All 29 events", "위 29개", "no retries", "재시도 없음", "시크릿 교체 API는 없습니다"):
            for name, text in (
                ("docs/webhooks.md", wh_doc),
                ("README.md", readme_ko),
                ("README.en.md", readme_en),
                ("docs/operations-runbook.md", runbook),
                ("docs/security.md", sec),
            ):
                self.assertNotIn(stale, text, f"Stale webhook claim {stale!r} still in {name}")

        for doc_name, text in (("docs/webhooks.md", wh_doc), ("README.md", readme_ko), ("README.en.md", readme_en)):
            for needle in (
                "/v1/admin/webhooks/dlq",
                "/v1/admin/webhooks/dlq/replay",
                "PATCH /v1/admin/webhooks/{webhook_id}",
                "/test",
                "google_chat",
                "slack",
                "teams",
                "generic",
            ):
                self.assertIn(needle, text, f"{doc_name} missing {needle}")

    def test_l505_dual_header_auth_headers_and_new_routes_in_openapi_and_readmes(self) -> None:
        oas_text = _read("openapi.yaml")
        spec = yaml.safe_load(oas_text)
        schemes = (spec.get("components") or {}).get("securitySchemes") or {}
        self.assertIn("ServerlessInvokerAuth", schemes)
        self.assertEqual(schemes["ServerlessInvokerAuth"].get("name"), "X-Serverless-Authorization")

        paths = spec.get("paths") or {}
        for p, method in (
            ("/v1/usage/months", "get"),
            ("/v1/caps/users/batch", "post"),
            ("/v1/admin/webhooks/dlq", "get"),
            ("/v1/admin/webhooks/dlq/replay", "post"),
            ("/v1/openapi.json", "get"),
            ("/v1/groups/discover", "get"),
            ("/v1/admin/webhooks/{webhook_id}", "patch"),
            ("/v1/admin/webhooks/{webhook_id}/test", "post"),
        ):
            self.assertIn(p, paths, f"openapi.yaml missing path {p}")
            self.assertIn(method, paths[p], f"openapi.yaml missing {method.upper()} {p}")

        # Verify granularity=month on /v1/usage/facts
        facts_params = {p["name"]: p for p in paths["/v1/usage/facts"]["get"]["parameters"]}
        self.assertIn("month", facts_params["granularity"]["schema"]["enum"])

        for name, text in (
            ("openapi.yaml", oas_text),
            ("README.md", _read("README.md")),
            ("README.en.md", _read("README.en.md")),
            ("docs/security.md", _read("docs/security.md")),
        ):
            for hdr in ("X-Serverless-Authorization", "If-Match", "X-Request-Id"):
                self.assertIn(hdr, text, f"{name} missing {hdr}")

        for name, text in (("README.md", _read("README.md")), ("README.en.md", _read("README.en.md"))):
            for ep in (
                "/v1/openapi.json",
                "/v1/usage/months",
                "/v1/caps/users/batch",
                "/v1/groups/discover",
                "/v1/admin/webhooks/{webhook_id}",
                "/v1/admin/webhooks/{webhook_id}/test",
                "/v1/admin/webhooks/dlq",
                "/v1/admin/webhooks/dlq/replay",
                "by-subject",
            ):
                self.assertIn(ep, text, f"{name} §14 missing {ep}")

    def test_l506_teardown_docs_match_require_yes_and_cleanup_flags(self) -> None:
        for name, text in (
            ("README.md", _read("README.md")),
            ("README.en.md", _read("README.en.md")),
            ("docs/quickstart.md", _read("docs/quickstart.md")),
            ("docs/install-environment-guide.md", _read("docs/install-environment-guide.md")),
        ):
            self.assertNotIn("터미널이 아닌 실행은 이전처럼 확인 없이 진행", text, name)
            self.assertNotIn("non-interactive runs proceed as before", text, name)
            for flag in ("CAPS_API_TEARDOWN_REQUIRE_YES=1", "--yes", "--delete-data", "--delete-iam", "--delete-all"):
                self.assertIn(flag, text, f"{name} missing {flag}")

    def test_l511_cli_help_flag_parity_and_standalone_install_help(self) -> None:
        common_sh = _read("scripts/lib/common.sh")
        m_help = re.search(r"COMMON_FLAGS_HELP='(.*?)'\n", common_sh, re.S)
        self.assertIsNotNone(m_help)
        help_text = m_help.group(1)

        m_parse = re.search(r"parse_common_args\(\)\s*\{(.*?)\n\}", common_sh, re.S)
        self.assertIsNotNone(m_parse)
        case_flags = set(re.findall(r"--[a-z][a-z0-9-]+", m_parse.group(1)))
        missing = sorted(f for f in case_flags if f not in help_text)
        self.assertEqual(missing, [], f"Flags parsed in parse_common_args() missing from COMMON_FLAGS_HELP: {missing}")

        # Standalone zero-clone simulation: copy install.sh alone to /tmp and run --help.
        with tempfile.TemporaryDirectory() as tmp:
            standalone = pathlib.Path(tmp) / "install.sh"
            shutil.copy(ROOT / "scripts/install.sh", standalone)
            r = subprocess.run(["bash", str(standalone), "--help"], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("Run scripts/prepare.sh --help", r.stdout)
            for flag in ("--project", "--managed-projects", "--realtime", "--no-realtime", "--enable-vertex-inference-logging", "--kms-key", "--usage-source"):
                self.assertIn(flag, r.stdout, f"install.sh --help missing {flag}")

    def test_l512_zero_broken_markdown_anchors_and_valid_readme_ref(self) -> None:
        runbook = _read("docs/operations-runbook.md")
        self.assertNotIn("README §4 예시", runbook)
        self.assertIn("README §7.3 예시", runbook)

        broken: list[str] = []
        for p in sorted(list(ROOT.glob("README*.md")) + list((ROOT / "docs").glob("*.md"))):
            text = p.read_text(encoding="utf-8")
            in_code = False
            slugs: set[str] = set()
            counts: dict[str, int] = {}
            for ln in text.splitlines():
                if ln.strip().startswith("```"):
                    in_code = not in_code
                    continue
                if in_code:
                    continue
                m = re.match(r"^#{1,6}\s+(.+?)\s*$", ln)
                if m:
                    base = _gh_slug(m.group(1))
                    idx = counts.get(base, 0)
                    counts[base] = idx + 1
                    slugs.add(base if idx == 0 else f"{base}-{idx}")
            for i, ln in enumerate(text.splitlines(), 1):
                for m in re.finditer(r"\[[^\]]+\]\(#([^)]+)\)", ln):
                    anch = m.group(1)
                    if anch not in slugs:
                        broken.append(f"{p.relative_to(ROOT)}:{i} -> #{anch}")
        self.assertEqual(broken, [], f"Broken internal markdown anchors: {broken}")

    def test_l514_zero_legacy_models_zero_emojis_and_valid_shell_syntax(self) -> None:
        targets = (
            list(ROOT.glob("README*.md"))
            + [ROOT / "CHANGELOG.md"]
            + list((ROOT / "docs").glob("*.md"))
            + [ROOT / "openapi.yaml", ROOT / "Dockerfile", ROOT / ".github/workflows/ci.yml"]
            + list(TF_DIR.glob("*.tf"))
            + list((ROOT / "scripts").glob("*.sh"))
            + list((ROOT / "scripts/lib").glob("*.sh"))
        )
        for p in targets:
            text = p.read_text(encoding="utf-8")
            self.assertEqual(EMOJI_RE.findall(text), [], f"Emoji found in {p.relative_to(ROOT)}")
            self.assertIsNone(LEGACY_MODEL_RE.search(text), f"Legacy model reference found in {p.relative_to(ROOT)}")

        for sh in list((ROOT / "scripts").glob("*.sh")) + list((ROOT / "scripts/lib").glob("*.sh")):
            r = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"bash -n failed on {sh.name}: {r.stderr}")

    def test_gate2_terraform_service_agents_bq_cmek_and_guardrail_vars(self) -> None:
        main_tf = _read("terraform/main.tf")
        vars_tf = _read("terraform/variables.tf")

        # All Google-managed service agents must come from data/service_identity resources (never hand-constructed strings).
        self.assertNotIn("@gcp-sa-pubsub.iam.gserviceaccount.com", main_tf)
        self.assertNotIn("@bigquery-encryption.iam.gserviceaccount.com", main_tf)
        self.assertNotIn("@gs-project-accounts.iam.gserviceaccount.com", main_tf)
        self.assertIn('data "google_bigquery_default_service_account" "cmek"', main_tf)
        self.assertIn('data "google_storage_project_service_account" "cmek"', main_tf)
        self.assertIn("google_project_service_identity.pubsub[0].email", main_tf)

        # BigQuery scan/timeout guardrails exposed in Terraform and passed to both API & Enforcer Job via common_env.
        for vname, env_name in (
            ("bigquery_max_bytes_billed", "BIGQUERY_MAX_BYTES_BILLED"),
            ("bigquery_interactive_timeout_seconds", "BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS"),
            ("bigquery_job_timeout_seconds", "BIGQUERY_JOB_TIMEOUT_SECONDS"),
        ):
            self.assertIn(f'variable "{vname}"', vars_tf)
            self.assertIn(env_name, main_tf)

        # BigQuery CMEK location mismatch precondition exists on google_bigquery_dataset.audit & API service.
        audit_blk = _extract_hcl_block(main_tf, 'resource "google_bigquery_dataset" "audit"')
        self.assertIn("local.dataset_kms_location_ok", audit_blk)
        self.assertIn('"eu" = "europe"', main_tf)
        self.assertIn('"us" = "us"', main_tf)
        self.assertIn('local.dataset_kms_key_loc == "global"', main_tf)

        # G2C2-03 memory default = 1Gi in Terraform variables.tf
        mem_blk = _extract_hcl_block(vars_tf, 'variable "memory"')
        self.assertRegex(mem_blk, r'default\s*=\s*"1Gi"')

        # CI must install google-cloud-bigquery (via requirements-lock.txt) and verify import so BQ tests never silently skip.
        ci_yml = _read(".github/workflows/ci.yml")
        self.assertIn("import google.cloud.bigquery", ci_yml)
        self.assertIn("google-cloud-bigquery==", _read("requirements-lock.txt"))

        tf = shutil.which("terraform") or str(pathlib.Path.home() / ".local/bin/terraform")
        if pathlib.Path(tf).exists():
            with tempfile.TemporaryDirectory() as tmp:
                shutil.copy(TF_DIR / "variables.tf", pathlib.Path(tmp) / "variables.tf")
                # Mirror the exact locals + preconditions from terraform/main.tf so real `terraform plan` evaluates
                # G2C2-04 (EU<->europe, US<->us, global, regional) and G2C2-09 (reuse_dataset validation).
                (pathlib.Path(tmp) / "bq_check.tf").write_text(
                    'locals {\n'
                    '  dataset_location    = var.dataset_location != "" ? var.dataset_location : var.region\n'
                    '  dataset_kms_key_eff = var.dataset_kms_key != "" ? var.dataset_kms_key : var.kms_key\n'
                    '  bq_kms_location_map = {\n'
                    '    "us" = "us"\n'
                    '    "eu" = "europe"\n'
                    '  }\n'
                    '  dataset_kms_expected_loc = lookup(local.bq_kms_location_map, lower(local.dataset_location), lower(local.dataset_location))\n'
                    '  dataset_kms_key_loc      = local.dataset_kms_key_eff != "" ? lower(regex("/locations/([^/]+)/", local.dataset_kms_key_eff)[0]) : ""\n'
                    '  dataset_kms_location_ok  = local.dataset_kms_key_eff == "" || local.dataset_kms_key_loc == "global" || local.dataset_kms_key_loc == local.dataset_kms_expected_loc\n'
                    '}\n'
                    'resource "terraform_data" "bq_cmek_guard" {\n'
                    '  input = local.dataset_kms_key_eff\n'
                    '  lifecycle {\n'
                    '    precondition {\n'
                    '      condition     = local.dataset_kms_location_ok\n'
                    '      error_message = "BigQuery CMEK key location mismatch (expected ${local.dataset_kms_expected_loc})"\n'
                    '    }\n'
                    '  }\n'
                    '}\n',
                    encoding="utf-8",
                )
                init = subprocess.run([tf, "init", "-backend=false", "-no-color"], cwd=tmp, capture_output=True, text=True, check=False)
                self.assertEqual(init.returncode, 0, init.stdout + init.stderr)

                def _plan(*extra_vars: str) -> subprocess.CompletedProcess[str]:
                    cmd = [
                        tf, "plan", "-no-color",
                        "-var", "project_id=hub-proj",
                        "-var", "container_image=us-central1-docker.pkg.dev/hub-proj/repo/img:1",
                    ]
                    for v in extra_vars:
                        cmd.extend(["-var", v])
                    return subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, check=False)

                # G2C2-04: EU <-> europe, US <-> us, global, regional; mismatches still fail.
                for label, extra in (
                    ("eu_europe_upper", ("region=europe-west1", "dataset_location=EU", "kms_key=projects/hub-proj/locations/europe-west1/keyRings/r/cryptoKeys/k", "dataset_kms_key=projects/hub-proj/locations/europe/keyRings/r/cryptoKeys/k")),
                    ("eu_europe_lower", ("region=europe-west1", "dataset_location=eu", "kms_key=projects/hub-proj/locations/europe-west1/keyRings/r/cryptoKeys/k", "dataset_kms_key=projects/hub-proj/locations/europe/keyRings/r/cryptoKeys/k")),
                    ("us_us", ("region=us-central1", "dataset_location=US", "kms_key=projects/hub-proj/locations/us-central1/keyRings/r/cryptoKeys/k", "dataset_kms_key=projects/hub-proj/locations/us/keyRings/r/cryptoKeys/k")),
                    ("eu_global_key", ("region=europe-west1", "dataset_location=EU", "kms_key=projects/hub-proj/locations/europe-west1/keyRings/r/cryptoKeys/k", "dataset_kms_key=projects/hub-proj/locations/global/keyRings/r/cryptoKeys/k")),
                    ("regional_exact", ("region=asia-northeast3", "kms_key=projects/hub-proj/locations/asia-northeast3/keyRings/r/cryptoKeys/k")),
                    ("reuse_dataset_standard", ("reuse_dataset=hub-proj-1:existing_ds",)),
                    ("reuse_dataset_domain_scoped", ("reuse_dataset=example.com:hub-proj:existing_ds",)),
                ):
                    with self.subTest(plan_ok=label):
                        res = _plan(*extra)
                        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

                for label, extra, want_err in (
                    ("us_with_regional_key", ("region=us-central1", "dataset_location=US", "kms_key=projects/hub-proj/locations/us-central1/keyRings/r/cryptoKeys/k"), "expected us"),
                    ("eu_with_regional_key", ("region=europe-west1", "dataset_location=EU", "kms_key=projects/hub-proj/locations/europe-west1/keyRings/r/cryptoKeys/k"), "expected europe"),
                    ("eu_with_us_key", ("region=europe-west1", "dataset_location=EU", "dataset_kms_key=projects/hub-proj/locations/us/keyRings/r/cryptoKeys/k"), "expected europe"),
                    ("reuse_dataset_invalid", ("reuse_dataset=not-a-valid-pair",), "reuse_dataset must be PROJECT:DATASET"),
                    ("reuse_dataset_too_long", ("reuse_dataset=hub-proj-1:" + ("a" * 1025),), "reuse_dataset must be PROJECT:DATASET"),
                ):
                    with self.subTest(plan_fail=label):
                        res = _plan(*extra)
                        self.assertNotEqual(res.returncode, 0, f"Expected failure for {label}")
                        self.assertIn(want_err, res.stdout + res.stderr)

        # Shell parity check for G2C2-04: common.sh bq_kms_location_for & kms_key_for ("EU" -> "europe", "US" -> "us").
        r_sh = subprocess.run(
            [
                "bash", "-c",
                'source scripts/lib/common.sh; HUB=hub-proj; KMS_KEY=auto; '
                'printf "%s|%s|%s|%s\n" '
                '"$(bq_kms_location_for EU)" "$(bq_kms_location_for US)" '
                '"$(bq_kms_location_for asia-northeast3)" "$(kms_key_for EU)"',
            ],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r_sh.returncode, 0, r_sh.stderr)
        self.assertEqual(
            r_sh.stdout.strip(),
            "europe|us|asia-northeast3|projects/hub-proj/locations/europe/keyRings/ai-usage-caps/cryptoKeys/ai-usage-caps-cmek",
        )

    def test_gate2_deploy_memory_default_1gi_upgrade_raise_and_preserve_higher(self) -> None:
        """G2C2-03 infra: 1Gi default on API & Job, upgrade 512Mi -> 1Gi with clear message, never lower >=1Gi."""
        img = "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.11.1"
        svc_doc = lambda mem: json.dumps({"spec": {"template": {"spec": {"containers": [{"resources": {"limits": {"memory": mem}}, "env": [{"name": "USAGE_SOURCE", "value": "logging"}]}]}}}})
        job_doc = lambda mem: json.dumps({"spec": {"template": {"spec": {"template": {"spec": {"containers": [{"resources": {"limits": {"memory": mem}}}]}}}}}})

        cases = [
            ("fresh_install_1gi", None, None, "1Gi", "1Gi", ""),
            ("upgrade_512mi_to_1gi", svc_doc("512Mi"), job_doc("512Mi"), "1Gi", "1Gi", "raising Cloud Run API service"),
            ("preserve_higher_customer_2gi_4gi", svc_doc("2Gi"), job_doc("4Gi"), "2Gi", "4Gi", "keeping existing Cloud Run API service"),
            ("preserve_1024mi_and_1536mi", svc_doc("1024Mi"), job_doc("1536Mi"), "1024Mi", "1536Mi", "keeping existing Cloud Run Enforcer Job"),
        ]
        for label, s_json, j_json, want_api_mem, want_job_mem, want_msg in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                bin_dir = os.path.join(tmp, "bin")
                log = os.path.join(tmp, "calls.log")
                _make_stub_bins(bin_dir)
                extra_env: dict[str, str] = {"FAKE_LOG": log}
                if s_json is not None:
                    sf = os.path.join(tmp, "svc.json")
                    pathlib.Path(sf).write_text(s_json, encoding="utf-8")
                    extra_env["FAKE_SERVICE_FILE"] = sf
                if j_json is not None:
                    jf = os.path.join(tmp, "job.json")
                    pathlib.Path(jf).write_text(j_json, encoding="utf-8")
                    extra_env["FAKE_JOB_FILE"] = jf
                env = _base_env(tmp, bin_dir, **extra_env)
                r = subprocess.run(
                    [
                        "bash", str(ROOT / "scripts/deploy.sh"),
                        "--project", HUB, "--skip-preflight", "--image", img, "--usage-source", "logging",
                    ],
                    capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
                )
                self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
                calls = _rt(log)
                dep_lines = [ln for ln in calls.splitlines() if ln.startswith("gcloud run deploy ")]
                job_lines = [ln for ln in calls.splitlines() if ln.startswith("gcloud run jobs create ") or ln.startswith("gcloud run jobs update ")]
                self.assertEqual(len(dep_lines), 1, dep_lines)
                self.assertEqual(len(job_lines), 1, job_lines)
                self.assertIn(f"--memory={want_api_mem}", dep_lines[0], dep_lines[0])
                self.assertIn(f"--memory={want_job_mem}", job_lines[0], job_lines[0])
                if want_msg:
                    self.assertIn(want_msg, r.stdout + r.stderr)

    def test_gate2_docs_openapi_and_changelog_sync(self) -> None:
        oas_text = _read("openapi.yaml")
        spec = yaml.safe_load(oas_text)

        # G2C-17: X-Request-Id is server-generated (not echoed).
        self.assertNotIn("echoed back on every response", oas_text)
        self.assertNotIn("에코/자동 생성", _read("README.md"))
        self.assertNotIn("echoes or generates **`X-Request-Id`**", _read("README.en.md"))
        self.assertNotIn("전달 시 보존", _read("docs/security.md"))

        # G2C-22: DLQ replay limit maximum aligns with server MAX_DLQ_ENTRIES (500).
        replay_props = spec["paths"]["/v1/admin/webhooks/dlq/replay"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        self.assertEqual(replay_props["limit"]["maximum"], 500)
        dlq_item_props = spec["paths"]["/v1/admin/webhooks/dlq"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["data"]["items"]["properties"]
        self.assertIn("created_at", dlq_item_props)
        self.assertIn("last_replayed_at", dlq_item_props)

        # G2E-10: bundled_fallback & pricing_fallback documented in OpenAPI + cost-methodology.md.
        self.assertIn("bundled_fallback", spec["components"]["schemas"]["ModelUsage"]["properties"]["cost_basis"]["enum"])
        self.assertIn("bundled_fallback", spec["components"]["schemas"]["PricingSource"]["properties"])
        self.assertIn("pricing_fallback", spec["components"]["schemas"]["ProjectSpendCapRow"]["properties"])
        self.assertIn("cost_basis", spec["components"]["schemas"]["UserCap"]["properties"])
        self.assertIn("pricing_fallback", spec["components"]["schemas"]["UserCap"]["properties"])
        caps_users_props = spec["paths"]["/v1/caps/users"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertIn("cost_basis", caps_users_props)
        self.assertIn("pricing_fallback", caps_users_props)
        self.assertIn("bundled_fallback", _read("docs/cost-methodology.md"))
        self.assertIn("pricing_fallback", _read("docs/cost-methodology.md"))

        # G2E-12: DLQ replay metadata and mandatory id dedupe in docs/webhooks.md + openapi.yaml.
        wh_doc = _read("docs/webhooks.md")
        for token in ("replayed", "failed_at", "replayed_at", "X-Webhook-Replayed", "원본"):
            self.assertIn(token, wh_doc)
        self.assertIn("X-Webhook-Replayed", oas_text)

        # 409 confirmation upgrade note across CHANGELOG, OpenAPI, service-accounts, runbook.
        self.assertIn("confirm_service_account_impact", _read("CHANGELOG.md"))
        self.assertIn("SERVICE_ACCOUNT_SUBJECTS=false", _read("CHANGELOG.md"))
        self.assertNotIn("With SERVICE_ACCOUNT_SUBJECTS=false nothing is asked", oas_text)
        self.assertNotIn("SERVICE_ACCOUNT_SUBJECTS=false`이면 묻지 않습니다", _read("docs/service-accounts.md"))
        self.assertIn("confirm_service_account_impact", _read("docs/operations-runbook.md"))

        # G2C-10 / G2C-18 / G2C2-03 / G2E4-02 / G2E4-03: BigQuery env vars, 1Gi sizing, RPM lifecycle & instance limit documented.
        runbook = _read("docs/operations-runbook.md")
        for tok in (
            "BIGQUERY_MAX_BYTES_BILLED",
            "BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS",
            "BIGQUERY_JOB_TIMEOUT_SECONDS",
            "X-Caps-Timeout-Seconds",
            "1Gi",
            "2Gi",
            "max_instances",
        ):
            self.assertIn(tok, runbook)
            self.assertIn(tok, _read("README.md"))
            self.assertIn(tok, _read("README.en.md"))
        self.assertIn("rpm_tpm_window_", runbook)
        self.assertIn("rpm_tpm_window_", _read("CHANGELOG.md"))
        self.assertIn("up to 20 saturated instances", _read("terraform/variables.tf"))

        # R2-06: No Cloud Run reserved *z health/readiness paths in OpenAPI or docs.
        self.assertEqual([p for p in spec["paths"] if p.rstrip("/").endswith("z")], [])
        for p in list(ROOT.glob("README*.md")) + list((ROOT / "docs").glob("*.md")):
            self.assertNotRegex(p.read_text(encoding="utf-8"), r"/(?:readyz|healthz|livez)\b", p.name)

    def test_live_caps_tf_01_state_bucket_force_destroy_and_dep_01_invoker_banner(self) -> None:
        """LIVE-CAPS-TF-01 (opt-in state_bucket_force_destroy) & LIVE-CAPS-DEP-01 (Invoker IAM First call hint)."""
        main_tf = _read("terraform/main.tf")
        vars_tf = _read("terraform/variables.tf")
        tfvars_ex = _read("terraform/terraform.tfvars.example")
        changelog = _read("CHANGELOG.md")
        deploy_sh = _read("scripts/deploy.sh")

        state_blk = _extract_hcl_block(main_tf, 'resource "google_storage_bucket" "state"')
        self.assertRegex(state_blk, r"force_destroy\s*=\s*var\.state_bucket_force_destroy")

        var_blk = _extract_hcl_block(vars_tf, 'variable "state_bucket_force_destroy"')
        self.assertRegex(var_blk, r"type\s*=\s*bool")
        self.assertRegex(var_blk, r"default\s*=\s*false")
        self.assertIn("state_bucket_force_destroy", tfvars_ex)
        self.assertIn("state_bucket_force_destroy", changelog)

        # LIVE-CAPS-DEP-01: user accounts reject --audiences on print-identity-token; runnable curl omits it
        # while the note explicitly documents --audiences=${RUN_URL} for service accounts only.
        self.assertIn(r'X-Serverless-Authorization: Bearer \$(gcloud auth print-identity-token)\"', deploy_sh)
        self.assertIn("for service accounts", deploy_sh)
        self.assertIn("--audiences=${RUN_URL}", deploy_sh)

        # Mock terraform test verifying default false and opt-in true on google_storage_bucket.state.force_destroy.
        tf = shutil.which("terraform") or str(pathlib.Path.home() / ".local/bin/terraform")
        if pathlib.Path(tf).exists():
            with tempfile.TemporaryDirectory() as tmp:
                dst = pathlib.Path(tmp) / "tf"
                shutil.copytree(TF_DIR, dst, ignore=shutil.ignore_patterns(".terraform*", "*.tfstate*"))
                # Substitute unknown mock SA emails on for_each state_bucket_reader so terraform test plan succeeds offline.
                patched = (dst / "main.tf").read_text(encoding="utf-8")
                patched = patched.replace(
                    "for_each = toset([local.api_sa_member, local.enforcer_sa_member])",
                    'for_each = toset(["serviceAccount:api@mock.iam.gserviceaccount.com", "serviceAccount:enf@mock.iam.gserviceaccount.com"])',
                )
                (dst / "main.tf").write_text(patched, encoding="utf-8")
                (dst / "force_destroy.tftest.hcl").write_text(
                    'mock_provider "google" {}\n'
                    'mock_provider "google-beta" {}\n'
                    'variables {\n'
                    '  project_id      = "hub-proj"\n'
                    '  container_image = "europe-west1-docker.pkg.dev/hub-proj/repo/img:1.12.0"\n'
                    '  region          = "europe-west1"\n'
                    '}\n'
                    'run "default_false" {\n'
                    '  command = plan\n'
                    '  assert {\n'
                    '    condition     = google_storage_bucket.state.force_destroy == false\n'
                    '    error_message = "state bucket force_destroy must default to false"\n'
                    '  }\n'
                    '}\n'
                    'run "opt_in_true" {\n'
                    '  command = plan\n'
                    '  variables {\n'
                    '    state_bucket_force_destroy = true\n'
                    '  }\n'
                    '  assert {\n'
                    '    condition     = google_storage_bucket.state.force_destroy == true\n'
                    '    error_message = "state bucket force_destroy must honor state_bucket_force_destroy=true"\n'
                    '  }\n'
                    '}\n',
                    encoding="utf-8",
                )
                init = subprocess.run([tf, "init", "-backend=false", "-no-color"], cwd=dst, capture_output=True, text=True, check=False)
                self.assertEqual(init.returncode, 0, init.stdout + init.stderr)
                t_res = subprocess.run([tf, "test", "-no-color"], cwd=dst, capture_output=True, text=True, check=False)
                self.assertEqual(t_res.returncode, 0, t_res.stdout + t_res.stderr)


if __name__ == "__main__":
    unittest.main()
