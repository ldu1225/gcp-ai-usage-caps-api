"""Regression tests for v1.10.2 Enterprise B Landing-Zone IaC, CMEK, Invoker IAM, and Teardown fixes."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from tests.unit import support  # noqa: F401
from tests.unit.test_readiness import HUB, SPOKE, FakeCloud, make_ctx, one
from usage_caps_api.services import readiness

ROOT = pathlib.Path(__file__).resolve().parents[2]
KMS_HUB = "projects/hub-proj/locations/asia-northeast3/keyRings/kr/cryptoKeys/k-hub"
KMS_CENTRAL = "projects/kms-host-proj/locations/asia-northeast3/keyRings/kr/cryptoKeys/k-central"
KMS_CENTRAL_US = "projects/kms-host-proj/locations/us/keyRings/kr/cryptoKeys/k-us"
DIGEST = "sha256:" + "a1b2c3d4" * 8
API_SA = f"ai-usage-caps-api@{HUB}.iam.gserviceaccount.com"
ENF_SA = f"ai-usage-caps-enforcer@{HUB}.iam.gserviceaccount.com"
BUILD_SA = f"ai-usage-caps-build@{HUB}.iam.gserviceaccount.com"


def _write_exe(path: str | pathlib.Path, content: str) -> str:
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)
    return str(p)


def _rt(path: str | pathlib.Path) -> str:
    return pathlib.Path(path).read_text(encoding="utf-8") if os.path.exists(path) else ""


def _wt(path: str | pathlib.Path, content: str) -> None:
    pathlib.Path(path).write_text(content, encoding="utf-8")


def _service_json(env: dict, *, url: str = "", invoker_disabled: str = "") -> str:
    svc_ann = {}
    if invoker_disabled:
        svc_ann["run.googleapis.com/invoker-iam-disabled"] = invoker_disabled
    doc: dict = {
        "metadata": {"annotations": svc_ann},
        "spec": {
            "template": {
                "metadata": {"annotations": {}},
                "spec": {"containers": [{"env": [{"name": k, "value": v} for k, v in env.items()]}]},
            }
        },
    }
    if url:
        doc["status"] = {"url": url}
    return json.dumps(doc)


def _base_env(tmp: str, bin_dir: str, **extra) -> dict[str, str]:
    env = {
        "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
        "HOME": tmp,
        "TMPDIR": tmp,
        "LANG": "C.UTF-8",
        "INSTALL_GUIDE": "0",
        "INSTALL_GUIDE_REPORT_DIR": tmp,
        "CAPS_API_PROPAGATION_DELAY": "0",
        "CAPS_API_PROPAGATION_ATTEMPTS": "2",
        "CAPS_KMS_PROPAGATION_DELAY": "0",
        "CAPS_KMS_PROPAGATION_ATTEMPTS": "4",
        "GCE_METADATA_HOST": "127.0.0.1:1",
    }
    for k, v in extra.items():
        if v is None:
            env.pop(k, None)
        else:
            env[k] = str(v)
    return env


def _make_stub_bins(bin_dir: str) -> None:
    _write_exe(
        os.path.join(bin_dir, "gcloud"),
        r"""#!/usr/bin/env python3
import json, os, sys

args = sys.argv[1:]
log = os.environ.get("FAKE_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("gcloud " + " ".join(args) + "\n")

def flag_val(name):
    for i, a in enumerate(args):
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
        if a == name and i + 1 < len(args):
            return args[i + 1]
    return ""

# Fail-N-times counter helper
counter_dir = os.environ.get("FAKE_COUNTER_DIR", "")
def bump(key):
    if not counter_dir:
        return 1
    os.makedirs(counter_dir, exist_ok=True)
    p = os.path.join(counter_dir, key.replace("/", "_").replace(":", "_"))
    n = int(open(p).read()) + 1 if os.path.exists(p) else 1
    open(p, "w").write(str(n))
    return n

if args[:3] == ["config", "get-value", "project"]:
    print(os.environ.get("FAKE_CONFIG_PROJECT", "hub-proj")); sys.exit(0)
if args[:3] == ["config", "get-value", "account"]:
    print(os.environ.get("FAKE_ACCOUNT", "admin@example.com")); sys.exit(0)
if args[:3] == ["config", "get-value", "auth/impersonate_service_account"]:
    print(os.environ.get("FAKE_IMPERSONATE_SA", "")); sys.exit(0)
if args[:2] == ["auth", "print-access-token"]:
    print(os.environ.get("FAKE_ACCESS_TOKEN", "ya" + "29.fake")); sys.exit(0)
if args[:2] == ["auth", "print-identity-token"]:
    tok = os.environ.get("FAKE_ID_TOKEN", "eyJ.fake.id")
    if not tok:
        sys.exit(1)
    print(tok); sys.exit(0)
if args[:2] == ["auth", "list"]:
    print(os.environ.get("FAKE_ACCOUNT", "admin@example.com")); sys.exit(0)
if args[:2] == ["projects", "describe"]:
    pid = args[2] if len(args) > 2 else ""
    if "--format=value(projectNumber)" in args:
        nums = {"hub-proj": "111111111111", "spoke-proj": "222222222222", "audit-proj": "333333333333"}
        print(nums.get(pid, "444444444444")); sys.exit(0)
    org = os.environ.get("FAKE_ORG_ID", "999888777")
    if org:
        print(f"organization {org}")
    sys.exit(0)
if args[:2] == ["projects", "get-ancestors"]:
    org = os.environ.get("FAKE_ORG_ID", "999888777")
    if org:
        print(f"{org} organization")
    sys.exit(0)
if args[:3] == ["services", "list"]:
    print(os.environ.get("FAKE_ENABLED_APIS", "")); sys.exit(0)
if args[:2] == ["services", "enable"]:
    fail_api = os.environ.get("FAKE_FAIL_API", "")
    if fail_api and fail_api in args:
        sys.stderr.write(f"PERMISSION_DENIED: {fail_api}\n"); sys.exit(1)
    sys.exit(0)
if args[:3] == ["run", "services", "list"]:
    regs = os.environ.get("FAKE_SERVICE_REGIONS", "")
    if regs:
        print("\n".join(r.strip() for r in regs.split(",") if r.strip()))
    sys.exit(0)
if args[:3] == ["run", "services", "describe"]:
    reg = flag_val("--region")
    want_reg = os.environ.get("FAKE_SERVICE_REGION", "")
    if want_reg and reg != want_reg:
        sys.exit(1)
    sf = os.environ.get("FAKE_SERVICE_FILE", "")
    if sf and os.path.isfile(sf):
        print(open(sf, encoding="utf-8").read()); sys.exit(0)
    sys.exit(1)
if args[:3] == ["run", "jobs", "describe"]:
    jf = os.environ.get("FAKE_JOB_FILE", "")
    if jf and os.path.isfile(jf):
        print(open(jf, encoding="utf-8").read()); sys.exit(0)
    sys.exit(1)
if args[:3] == ["run", "services", "get-iam-policy"]:
    if os.environ.get("FAKE_RUN_IAM_FAIL") == "1":
        sys.stderr.write("PERMISSION_DENIED: run.services.getIamPolicy\n"); sys.exit(1)
    print(os.environ.get("FAKE_RUN_IAM_MEMBERS", "")); sys.exit(0)
if args[:3] == ["run", "services", "update"]:
    if "--help" in args:
        print("--no-invoker-iam-check"); sys.exit(0)
    if "--no-invoker-iam-check" in args and os.environ.get("FAKE_FAIL_NO_INVOKER_UPDATE") == "1":
        sys.stderr.write("FAILED_PRECONDITION: run.managed.requireInvokerIam violated\n"); sys.exit(1)
    sys.exit(0)
if args[:2] == ["run", "deploy"]:
    if "--help" in args:
        print("--no-invoker-iam-check"); sys.exit(0)
    fail_n = int(os.environ.get("FAKE_DEPLOY_KMS_FAIL_N", "0"))
    if fail_n > 0 and bump("run_deploy") <= fail_n:
        sys.stderr.write("PERMISSION_DENIED: service agent lacks cloudkms.cryptoKeyVersions.useToDecrypt on cryptoKey\n")
        sys.exit(1)
    sys.exit(0)
if args[:3] == ["pubsub", "subscriptions", "describe"]:
    sys.exit(0 if os.environ.get("FAKE_SUB_EXISTS") == "1" else 1)
if args[:3] == ["artifacts", "docker", "images"] and len(args) > 3 and args[3] == "describe":
    dig = os.environ.get("FAKE_IMAGE_DIGEST", "")
    if dig:
        print(dig); sys.exit(0)
    sys.exit(1)
if args[:3] == ["storage", "buckets", "update"]:
    lc = flag_val("--lifecycle-file")
    dump = os.environ.get("FAKE_LIFECYCLE_DUMP", "")
    if lc and dump and os.path.isfile(lc):
        open(dump, "w", encoding="utf-8").write(open(lc, encoding="utf-8").read())
    sys.exit(0)
if args[:3] == ["storage", "buckets", "create"]:
    fail_n = int(os.environ.get("FAKE_GCS_KMS_FAIL_N", "0"))
    if fail_n > 0 and bump("gcs_create") <= fail_n:
        msg = os.environ.get("FAKE_GCS_ERR", "FAILED_PRECONDITION: KMS cryptoKey encrypter permission denied")
        sys.stderr.write(msg + "\n"); sys.exit(1)
    sys.exit(0)
if args[:3] == ["storage", "buckets", "describe"]:
    if os.environ.get("FAKE_BUCKETS_EXIST") != "1":
        sys.exit(1)
    fmt = flag_val("--format")
    if fmt == "json":
        if os.environ.get("FAKE_BUCKET_LIFECYCLE_FAIL") == "1":
            sys.stderr.write("PERMISSION_DENIED: storage.buckets.get\n"); sys.exit(1)
        default_doc = '{"name":"hub-proj-gcp-ai-usage-caps-api-state","storage_url":"gs://hub-proj-gcp-ai-usage-caps-api-state/"}'
        print(os.environ.get("FAKE_BUCKET_LIFECYCLE_JSON", default_doc))
    elif "lifecycle" in fmt and "lifecycle_config" not in fmt and "--raw" not in args:
        # Mirror real gcloud storage buckets describe (SDK 596.x): non-raw field is lifecycle_config, so json(lifecycle) prints null.
        print("null")
    elif "lifecycle_config" in fmt:
        if os.environ.get("FAKE_BUCKET_LIFECYCLE_FAIL") == "1":
            sys.stderr.write("PERMISSION_DENIED: storage.buckets.get\n"); sys.exit(1)
        print(os.environ.get("FAKE_BUCKET_LIFECYCLE_JSON", "null"))
    sys.exit(0)
if args[:3] == ["artifacts", "repositories", "describe"]:
    sys.exit(0 if os.environ.get("FAKE_AR_EXISTS") == "1" else 1)
if args[:2] == ["secrets", "describe"]:
    sys.exit(0 if os.environ.get("FAKE_SECRET_EXISTS") == "1" else 1)
if args[:2] == ["secrets", "create"]:
    fail_n = int(os.environ.get("FAKE_SECRET_KMS_FAIL_N", "0"))
    if fail_n > 0 and bump("secret_create") <= fail_n:
        sys.stderr.write("PERMISSION_DENIED: secretmanager service agent lacks cloudkms permission\n"); sys.exit(1)
    sys.exit(0)
if args[:3] == ["secrets", "versions", "access"]:
    print(os.environ.get("FAKE_BOOT_KEY", "gcpai_boot_1234567890")); sys.exit(0)
if args[:2] == ["storage", "service-agent"]:
    print("service-111111111111@gs-project-accounts.iam.gserviceaccount.com"); sys.exit(0)
if args[:3] == ["scheduler", "cmek-config", "describe"]:
    k = os.environ.get("FAKE_SCHED_KMS", "")
    if k:
        print(k); sys.exit(0)
    sys.exit(1)
if args[:3] == ["kms", "keys", "get-iam-policy"]:
    if os.environ.get("FAKE_KMS_GET_FAIL") == "1":
        sys.stderr.write("PERMISSION_DENIED: getIamPolicy\n"); sys.exit(1)
    pf = os.environ.get("FAKE_KMS_POLICY_FILE", "")
    if pf and os.path.isfile(pf):
        print(open(pf, encoding="utf-8").read()); sys.exit(0)
    sys.exit(0)
if args[:3] == ["kms", "keys", "add-iam-policy-binding"]:
    mode = os.environ.get("FAKE_KMS_ADD_MODE", "ok")
    if mode == "perm_denied":
        sys.stderr.write("ERROR: PERMISSION_DENIED: caller does not have cloudkms.cryptoKeys.setIamPolicy permission\n")
        sys.exit(1)
    if mode == "invalid":
        sys.stderr.write("ERROR: INVALID_ARGUMENT: bad member\n"); sys.exit(1)
    sys.exit(0)

# Generic IAM get/remove policy map for teardown tests
iam_map_file = os.environ.get("FAKE_IAM_MAP_FILE", "")
if iam_map_file and "get-iam-policy" in args:
    idx = args.index("get-iam-policy")
    kind = " ".join(args[:idx])
    target = args[idx + 1]
    data = json.load(open(iam_map_file, encoding="utf-8"))
    key = f"{kind}:{target}"
    if key in data:
        val = data[key]
        if val == "__FAIL__":
            sys.stderr.write(f"PERMISSION_DENIED: cannot read {key}\n"); sys.exit(1)
        print(json.dumps(val)); sys.exit(0)
    print(json.dumps({"bindings": []})); sys.exit(0)

if "remove-iam-policy-binding" in args:
    fail_spec = os.environ.get("FAKE_REMOVE_IAM_FAIL", "")
    if fail_spec:
        member = flag_val("--member")
        role = flag_val("--role")
        for tok in fail_spec.split(","):
            if tok and (tok in " ".join(args) or tok == f"{member}|{role}"):
                sys.stderr.write(f"PERMISSION_DENIED: remove {tok}\n"); sys.exit(1)
    sys.exit(0)

if args[:4] == ["resource-manager", "tags", "keys", "describe"]:
    tk = os.environ.get("FAKE_TAG_KEY_NAME", "")
    if tk:
        print(tk); sys.exit(0)
    sys.exit(1)
if args[:4] == ["resource-manager", "tags", "values", "list"]:
    tvs = os.environ.get("FAKE_TAG_VALUES", "")
    if tvs:
        print("\n".join(tvs.split(",")))
    sys.exit(0)
if args[:4] == ["resource-manager", "tags", "bindings", "list"]:
    parent = flag_val("--parent")
    bm = os.environ.get("FAKE_TAG_BINDINGS_FILE", "")
    if bm and os.path.isfile(bm):
        d = json.load(open(bm, encoding="utf-8"))
        for v in d.get(parent, []):
            print(v)
    sys.exit(0)
if args[:3] == ["iam", "policies", "list"]:
    att = flag_val("--attachment-point")
    pm = os.environ.get("FAKE_DENY_POLICIES_FILE", "")
    if pm and os.path.isfile(pm):
        d = json.load(open(pm, encoding="utf-8"))
        for v in d.get(att, []):
            print(v)
    sys.exit(0)
if args[:3] == ["iam", "roles", "describe"]:
    if os.environ.get("FAKE_ROLES_EXIST") != "1":
        sys.exit(1)
    fmt = flag_val("--format")
    if "includedPermissions" in fmt:
        perms = os.environ.get("FAKE_ROLE_PERMS", "")
        if perms:
            print(perms)
    sys.exit(0)
if args[:3] == ["iam", "service-accounts", "describe"]:
    sys.exit(0 if os.environ.get("FAKE_SAS_EXIST") == "1" else 1)
if "describe" in args:
    sys.exit(1)
sys.exit(0)
""",
    )
    _write_exe(
        os.path.join(bin_dir, "bq"),
        r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
log = os.environ.get("FAKE_LOG")
if log:
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("bq " + " ".join(args) + "\n")
if "show" in args and "--encryption_service_account" in args:
    print("bq-333333333333@bigquery-encryption.iam.gserviceaccount.com")
    sys.exit(0)
if "show" in args and "--format=prettyjson" in args:
    ds_file = os.environ.get("FAKE_BQ_META_FILE", "")
    if ds_file and os.path.isfile(ds_file):
        d = json.load(open(ds_file, encoding="utf-8"))
        target = args[-1]
        if target in d:
            print(json.dumps(d[target])); sys.exit(0)
    sys.exit(1)
sys.exit(0)
""",
    )
    _write_exe(
        os.path.join(bin_dir, "curl"),
        r"""#!/usr/bin/env python3
import sys
args = sys.argv[1:]
out = None
for i, a in enumerate(args):
    if a == "-o" and i + 1 < len(args):
        out = args[i + 1]
if out:
    open(out, "w", encoding="utf-8").write('{"publisherModelConfig":{"inferenceEventLoggingConfig":{"state":"ENABLED"}}}')
if "-w" in args:
    sys.stdout.write("200")
sys.exit(0)
""",
    )
    _write_exe(os.path.join(bin_dir, "sleep"), "#!/bin/sh\nexit 0\n")


class InvokerIamAndSupplyChainTests(unittest.TestCase):
    def test_deploy_root_oidc_audience_and_invoker_iam_env_variants(self):
        run_url = f"https://gcp-ai-usage-caps-api-111111111111.asia-northeast3.run.app"
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_bins(bin_dir)

            # 1) Default public edge -> CLOUD_RUN_INVOKER_IAM=false, root OIDC audiences
            env = _base_env(tmp, bin_dir, FAKE_LOG=log)
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            deploy_line = next(l for l in r.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
            self.assertIn("CLOUD_RUN_INVOKER_IAM=false", deploy_line)
            self.assertIn("--allow-unauthenticated", deploy_line)
            sched_line = next(l for l in r.stdout.splitlines() if "scheduler jobs create http gcp-ai-usage-caps-api-pricing-sync" in l)
            self.assertIn(f"--oidc-token-audience={run_url} ", sched_line + " ")
            self.assertNotIn(f"--oidc-token-audience={run_url}/v1/", sched_line)
            sub_line = next(l for l in r.stdout.splitlines() if "pubsub subscriptions create gcp-ai-usage-caps-api-usage-events-push" in l)
            self.assertIn(f"--push-auth-token-audience={run_url} ", sub_line + " ")
            self.assertNotIn(f"--push-auth-token-audience={run_url}/v1/", sub_line)
            # Lifecycle rule on new state bucket
            self.assertIn("--lifecycle-file=", r.stdout)

            # 2a) Invoker IAM enforced WITHOUT external --invoker-members -> CLOUD_RUN_INVOKER_IAM=true
            env_inv = _base_env(
                tmp, bin_dir, FAKE_LOG=log,
                PREFLIGHT_ALLOW_UNAUTHENTICATED="0", PREFLIGHT_NO_INVOKER_IAM_CHECK="0",
            )
            r2a = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight"],
                capture_output=True, text=True, env=env_inv, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r2a.returncode, 0, r2a.stderr + r2a.stdout)
            deploy_line2a = next(l for l in r2a.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
            self.assertIn("CLOUD_RUN_INVOKER_IAM=true", deploy_line2a)
            self.assertIn("--no-allow-unauthenticated", deploy_line2a)

            # 2b) External --invoker-members granted roles/run.invoker under private Invoker IAM ->
            # keeps CLOUD_RUN_INVOKER_IAM=true so Pub/Sub push & Pricing Sync OIDC keep working (G2-P1-04;
            # auth.py blocks dual-header X-Serverless-Authorization spoofing fail-closed).
            r2 = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight",
                 "--invoker-members", "serviceAccount:portal@ext.iam.gserviceaccount.com, user:ops@example.com,serviceAccount:portal@ext.iam.gserviceaccount.com"],
                capture_output=True, text=True, env=env_inv, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            deploy_line2 = next(l for l in r2.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
            self.assertIn("CLOUD_RUN_INVOKER_IAM=true", deploy_line2)
            self.assertIn("--no-allow-unauthenticated", deploy_line2)
            self.assertEqual(r2.stdout.count("--member=serviceAccount:portal@ext.iam.gserviceaccount.com --role=roles/run.invoker"), 1)
            self.assertEqual(r2.stdout.count("--member=user:ops@example.com --role=roles/run.invoker"), 1)

            # 3) --no-invoker-iam-check -> CLOUD_RUN_INVOKER_IAM=false
            env_nic = _base_env(tmp, bin_dir, FAKE_LOG=log, PREFLIGHT_NO_INVOKER_IAM_CHECK="1")
            r3 = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight"],
                capture_output=True, text=True, env=env_nic, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr + r3.stdout)
            deploy_line3 = next(l for l in r3.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
            self.assertIn("CLOUD_RUN_INVOKER_IAM=false", deploy_line3)
            self.assertIn("--no-invoker-iam-check", deploy_line3)

            # 4) --invoker-members rejects allUsers, allAuthenticatedUsers, and bogus values
            for bad in ("allUsers", "allAuthenticatedUsers", "not-a-member", "user:bad;rm", "user:noat"):
                rb = subprocess.run(
                    ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run", "--invoker-members", bad],
                    capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
                )
                self.assertNotEqual(rb.returncode, 0, f"Expected failure for {bad}")

    def test_deploy_live_digest_pin_lifecycle_sub_update_and_stale_allusers_guard(self):
        run_url = f"https://gcp-ai-usage-caps-api-111111111111.asia-northeast3.run.app"
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            lc_dump = os.path.join(tmp, "lc.json")
            cdir = os.path.join(tmp, "cnt")
            _make_stub_bins(bin_dir)
            img = "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.10.2-abc1234"
            expected_digest_img = f"asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api@{DIGEST}"

            # Stale allUsers detected on a private deploy -> downgrades CLOUD_RUN_INVOKER_IAM=false;
            # also tests digest pinning, 50-version lifecycle rule, sub update root audience, and KMS retry on secret/deploy.
            env = _base_env(
                tmp, bin_dir, FAKE_LOG=log, FAKE_LIFECYCLE_DUMP=lc_dump, FAKE_COUNTER_DIR=cdir,
                FAKE_IMAGE_DIGEST=DIGEST, FAKE_SUB_EXISTS="1",
                FAKE_RUN_IAM_MEMBERS="allUsers",
                PREFLIGHT_ALLOW_UNAUTHENTICATED="0", PREFLIGHT_NO_INVOKER_IAM_CHECK="0",
                FAKE_SECRET_KMS_FAIL_N="1", FAKE_DEPLOY_KMS_FAIL_N="1",
            )
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--skip-preflight",
                 "--image", img, "--kms-key", KMS_HUB, "--usage-source", "logging"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            calls = _rt(log)
            self.assertIn(f"gcloud run deploy gcp-ai-usage-caps-api --project={HUB} --region=asia-northeast3 --image={expected_digest_img}", calls)
            self.assertIn(f"gcloud run jobs create gcp-ai-usage-caps-api-enforcer --project={HUB} --region=asia-northeast3 --image={expected_digest_img}", calls)
            self.assertIn(f"--push-auth-token-audience={run_url}\n", calls)
            self.assertNotIn(f"--push-auth-token-audience={run_url}/v1/", calls)
            self.assertIn("CLOUD_RUN_INVOKER_IAM=false", calls)
            lc = json.loads(_rt(lc_dump))
            self.assertEqual(lc, {"rule": [
                {"action": {"type": "Delete"}, "condition": {"age": 30, "numNewerVersions": 500, "isLive": False}},
                {"action": {"type": "Delete"}, "condition": {"daysSinceNoncurrentTime": 1, "isLive": False, "matchesPrefix": ["gcp-ai-usage-caps-api/rpm_tpm_window_"]}},
            ]})
            # Secret + deploy both retried once for KMS propagation
            self.assertGreaterEqual(calls.count("gcloud secrets create "), 2)
            self.assertGreaterEqual(calls.count("gcloud run deploy "), 2)
            # Temp lifecycle file cleaned up
            self.assertEqual([p for p in os.listdir(tmp) if p.startswith("caps-state-lifecycle.")], [])

    def test_deploy_fresh_private_install_and_named_invoker_do_not_downgrade_invoker_iam(self):
        """G2-P1-02 + G2-P1-04 + G2-P1-03:
        1) Empty get-iam-policy on fresh private deploy MUST NOT falsely downgrade CLOUD_RUN_INVOKER_IAM=false.
        2) Named external invoker member in roles/run.invoker MUST NOT downgrade CLOUD_RUN_INVOKER_IAM=false.
        3) Existing gcpAiCapsDiscoveryEngineConfig missing discoveryengine.devToolsConfigs.get triggers gcloud iam roles update."""
        img = "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/gcp-ai-usage-caps-api:1.10.4"
        for label, iam_members, expect_downgrade in (
            ("fresh_empty", "", False),
            ("named_invoker", "serviceAccount:portal@ext.iam.gserviceaccount.com", False),
            ("stale_all_auth", "allAuthenticatedUsers", True),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                bin_dir = os.path.join(tmp, "bin")
                log = os.path.join(tmp, "calls.log")
                _make_stub_bins(bin_dir)
                env = _base_env(
                    tmp, bin_dir, FAKE_LOG=log,
                    FAKE_RUN_IAM_MEMBERS=iam_members,
                    FAKE_ROLES_EXIST="1",
                    FAKE_ROLE_PERMS="discoveryengine.engines.get;discoveryengine.engines.list;discoveryengine.engines.update",
                    PREFLIGHT_ALLOW_UNAUTHENTICATED="0",
                    PREFLIGHT_NO_INVOKER_IAM_CHECK="0",
                )
                r = subprocess.run(
                    ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--skip-preflight",
                     "--image", img, "--usage-source", "logging"],
                    capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
                )
                self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
                calls = _rt(log)
                self.assertIn("--filter=bindings.role=roles/run.invoker", calls)
                if expect_downgrade:
                    self.assertIn("CLOUD_RUN_INVOKER_IAM=false", calls)
                else:
                    self.assertNotIn("CLOUD_RUN_INVOKER_IAM=false", calls)
                # G2-P1-03: existing custom role missing devToolsConfigs.get gets updated on upgrade
                self.assertIn("gcloud iam roles update gcpAiCapsDiscoveryEngineConfig", calls)
                self.assertIn("discoveryengine.devToolsConfigs.get", calls)

    def test_deploy_allusers_and_no_invoker_failure_mentions_both_constraints(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_bins(bin_dir)
            env = _base_env(
                tmp, bin_dir, FAKE_LOG=log,
                FAKE_RUN_IAM_MEMBERS="", FAKE_FAIL_NO_INVOKER_UPDATE="1",
            )
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--skip-preflight",
                 "--image", "asia-northeast3-docker.pkg.dev/hub-proj/ai-usage-caps/svc:1.0"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("iam.allowedPolicyMemberDomains", r.stderr)
            self.assertIn("run.managed.requireInvokerIam", r.stderr)

    def test_deploy_upgrade_does_not_leak_stale_cloud_run_invoker_iam(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            sf = os.path.join(tmp, "svc.json")
            _wt(sf, _service_json({"PROJECT_ID": HUB, "CLOUD_RUN_INVOKER_IAM": "true"}))
            _make_stub_bins(bin_dir)
            env = _base_env(tmp, bin_dir, FAKE_SERVICE_FILE=sf)
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            deploy_line = next(l for l in r.stdout.splitlines() if "gcloud run deploy gcp-ai-usage-caps-api" in l)
            self.assertIn("CLOUD_RUN_INVOKER_IAM=false", deploy_line)
            self.assertNotIn("CLOUD_RUN_INVOKER_IAM=true", deploy_line)

    def test_deploy_rejects_private_ranges_only_when_vpc_egress_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            _make_stub_bins(bin_dir)
            env = _base_env(tmp, bin_dir, PREFLIGHT_VPC_EGRESS_REQUIRED="1")
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/deploy.sh"), "--project", HUB, "--dry-run", "--skip-preflight",
                 "--vpc-network", "corp", "--vpc-subnet", "sub", "--vpc-egress", "private-ranges-only"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("all-traffic", r.stderr)

    def test_prepare_calls_use_hub_quota_project_for_sa_installer(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            _make_stub_bins(bin_dir)
            env = _base_env(
                tmp, bin_dir,
                FAKE_ACCOUNT="installer@admin-proj.iam.gserviceaccount.com",
            )
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/prepare.sh"), "--project", HUB, "--skip-preflight",
                 "--usage-source", "logging", "--skip-data-access-logs", "--skip-vertex-logging"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertIn("API quota is billed to the hub hub-proj", r.stdout)


class IssueApiKeyRetryTests(unittest.TestCase):
    def test_retries_with_id_token_on_non_json_401_403_and_skips_on_json(self):
        state = {"calls": 0, "mode": "html403", "headers": []}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                state["calls"] += 1
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                state["headers"].append(hdrs)
                if state["mode"] == "html403" and "x-serverless-authorization" not in hdrs:
                    body = b"<html><title>Error 403</title>Forbidden</html>"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if state["mode"] == "text401" and "x-serverless-authorization" not in hdrs:
                    body = b"Unauthorized"
                    self.send_response(401)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if state["mode"] == "json401":
                    body = b'{"error":{"code":"unauthorized","message":"bad key"}}'
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = json.dumps({"key": "gcpai_aabbccddeeff_secret", "id": "k1", "scopes": ["caps:read"]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                bin_dir = os.path.join(tmp, "bin")
                log = os.path.join(tmp, "calls.log")
                _make_stub_bins(bin_dir)

                for mode in ("html403", "text401"):
                    state.update(calls=0, mode=mode, headers=[])
                    _wt(log, "")
                    env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_RUN_IAM_FAIL="1", FAKE_ID_TOKEN="tok-retry-123")
                    r = subprocess.run(
                        ["bash", str(ROOT / "scripts/issue_api_key.sh"), "--project", HUB,
                         "--api-url", f"http://127.0.0.1:{port}", "--name", "portal"],
                        capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
                    )
                    self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
                    self.assertEqual(state["calls"], 2)
                    self.assertNotIn("x-serverless-authorization", state["headers"][0])
                    self.assertEqual(state["headers"][1].get("x-serverless-authorization"), "Bearer tok-retry-123")
                    self.assertIn(f"print-identity-token --audiences=http://127.0.0.1:{port}", _rt(log))

                # JSON 401 -> no retry
                state.update(calls=0, mode="json401", headers=[])
                _wt(log, "")
                env_j = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_RUN_IAM_FAIL="1", FAKE_ID_TOKEN="tok-unused")
                rj = subprocess.run(
                    ["bash", str(ROOT / "scripts/issue_api_key.sh"), "--project", HUB,
                     "--api-url", f"http://127.0.0.1:{port}", "--name", "portal"],
                    capture_output=True, text=True, env=env_j, cwd=ROOT, timeout=30,
                )
                self.assertNotEqual(rj.returncode, 0)
                self.assertEqual(state["calls"], 1)
                self.assertNotIn("print-identity-token", _rt(log))

                # Non-JSON 403 when identity token cannot be minted -> clear hint
                state.update(calls=0, mode="html403", headers=[])
                env_empty = _base_env(tmp, bin_dir, FAKE_RUN_IAM_FAIL="1", FAKE_ID_TOKEN="")
                re_ = subprocess.run(
                    ["bash", str(ROOT / "scripts/issue_api_key.sh"), "--project", HUB,
                     "--api-url", f"http://127.0.0.1:{port}", "--name", "portal"],
                    capture_output=True, text=True, env=env_empty, cwd=ROOT, timeout=30,
                )
                self.assertNotEqual(re_.returncode, 0)
                self.assertIn("roles/run.invoker", re_.stderr)
                self.assertEqual([p for p in os.listdir(tmp) if p.startswith("caps-issue-err.")], [])
        finally:
            srv.shutdown()
            srv.server_close()


class CmekHardeningTests(unittest.TestCase):
    def test_grant_key_skips_pregranted_and_warns_on_central_kms_perm_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            pf = os.path.join(tmp, "kms-pol.json")
            _make_stub_bins(bin_dir)
            member = "serviceAccount:service-111111111111@gs-project-accounts.iam.gserviceaccount.com"
            _wt(pf, json.dumps({
                "bindings": [{"role": "roles/cloudkms.cryptoKeyEncrypterDecrypter", "members": [member]}]
            }))

            # 1) Already granted via get-iam-policy -> skip add-iam-policy-binding
            env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_KMS_POLICY_FILE=pf, FAKE_KMS_ADD_MODE="perm_denied")
            r = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; source scripts/lib/common.sh; HUB={HUB}; _grant_key {KMS_CENTRAL} {member}'],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertNotIn("add-iam-policy-binding", _rt(log))
            self.assertIn("already holds", r.stdout)

            # 2) Separate KMS host project + unreadable get-iam-policy + PERMISSION_DENIED -> warn & fail-fast (1 attempt)
            _wt(log, "")
            env2 = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_KMS_GET_FAIL="1", FAKE_KMS_ADD_MODE="perm_denied")
            r2 = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; source scripts/lib/common.sh; HUB={HUB}; _grant_key {KMS_CENTRAL} {member}'],
                capture_output=True, text=True, env=env2, cwd=ROOT, timeout=30,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            self.assertIn("warning: permission denied granting", r2.stderr)
            self.assertIn("kms-host-proj", r2.stderr)
            self.assertEqual(_rt(log).count("add-iam-policy-binding"), 1)

            # 3) Hub-owned KMS key + PERMISSION_DENIED -> still dies
            env3 = _base_env(tmp, bin_dir, FAKE_KMS_GET_FAIL="1", FAKE_KMS_ADD_MODE="perm_denied")
            r3 = subprocess.run(
                ["bash", "-c", f'set -euo pipefail; source scripts/lib/common.sh; HUB={HUB}; _grant_key {KMS_HUB} {member}'],
                capture_output=True, text=True, env=env3, cwd=ROOT, timeout=30,
            )
            self.assertNotEqual(r3.returncode, 0)
            self.assertIn("roles/cloudkms.admin", r3.stderr)

    def test_ensure_cmek_skips_hub_cloudkms_api_for_central_key_and_enables_bq_on_audit_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            _make_stub_bins(bin_dir)

            # Central KMS project + separate audit project
            env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_KMS_GET_FAIL="1", FAKE_KMS_ADD_MODE="perm_denied")
            r = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 f'parse_common_args --project {HUB} --kms-key {KMS_CENTRAL} --dataset-kms-key {KMS_CENTRAL_US} '
                 f'--dataset-location us --audit-project audit-proj --no-realtime; finalize_args; DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            calls = _rt(log)
            self.assertNotIn("cloudkms.googleapis.com", calls)
            self.assertIn("skipping enabling cloudkms.googleapis.com", r.stdout)
            en_idx = calls.index("services enable bigquery.googleapis.com --project=audit-proj")
            bq_idx = calls.index("bq --headless --project_id=audit-proj show --encryption_service_account")
            self.assertLess(en_idx, bq_idx)

            # Hub-owned KMS key -> DOES enable cloudkms.googleapis.com on HUB
            _wt(log, "")
            env2 = _base_env(tmp, bin_dir, FAKE_LOG=log)
            r2 = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; init_defaults; '
                 f'parse_common_args --project {HUB} --kms-key {KMS_HUB} --no-realtime --usage-source logging; '
                 f'finalize_args; DRY_RUN=0; ensure_cmek'],
                capture_output=True, text=True, env=env2, cwd=ROOT, timeout=60,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            self.assertIn("cloudkms.googleapis.com", _rt(log))

    def test_run_retry_exec_retries_kms_propagation_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            cdir = os.path.join(tmp, "cnt")
            _make_stub_bins(bin_dir)

            # Succeeds on 3rd attempt when KMS_KEY is set
            env = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_COUNTER_DIR=cdir, FAKE_GCS_KMS_FAIL_N="2")
            r = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; KMS_KEY={KMS_HUB}; '
                 f'run gcloud storage buckets create gs://test-bkt --project={HUB}'],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            self.assertEqual(_rt(log).count("storage buckets create"), 3)

            # Bounded: fails after 4 attempts (CAPS_KMS_PROPAGATION_ATTEMPTS=4)
            shutil.rmtree(cdir)
            _wt(log, "")
            env_b = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_COUNTER_DIR=cdir, FAKE_GCS_KMS_FAIL_N="99")
            rb = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; KMS_KEY={KMS_HUB}; '
                 f'run gcloud storage buckets create gs://test-bkt --project={HUB}'],
                capture_output=True, text=True, env=env_b, cwd=ROOT, timeout=30,
            )
            self.assertNotEqual(rb.returncode, 0)
            self.assertEqual(_rt(log).count("storage buckets create"), 4)

            # Does NOT retry when KMS_KEY is unset
            shutil.rmtree(cdir)
            _wt(log, "")
            env_no = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_COUNTER_DIR=cdir, FAKE_GCS_KMS_FAIL_N="5")
            rn = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; KMS_KEY=""; '
                 f'run gcloud storage buckets create gs://test-bkt --project={HUB}'],
                capture_output=True, text=True, env=env_no, cwd=ROOT, timeout=30,
            )
            self.assertNotEqual(rn.returncode, 0)
            self.assertEqual(_rt(log).count("storage buckets create"), 1)

            # Does NOT retry unrelated PERMISSION_DENIED (no KMS mention)
            shutil.rmtree(cdir)
            _wt(log, "")
            env_un = _base_env(
                tmp, bin_dir, FAKE_LOG=log, FAKE_COUNTER_DIR=cdir, FAKE_GCS_KMS_FAIL_N="5",
                FAKE_GCS_ERR="PERMISSION_DENIED: caller lacks storage.buckets.create",
            )
            ru = subprocess.run(
                ["bash", "-c",
                 f'set -euo pipefail; source scripts/lib/common.sh; KMS_KEY={KMS_HUB}; '
                 f'run gcloud storage buckets create gs://test-bkt --project={HUB}'],
                capture_output=True, text=True, env=env_un, cwd=ROOT, timeout=30,
            )
            self.assertNotEqual(ru.returncode, 0)
            self.assertEqual(_rt(log).count("storage buckets create"), 1)


class ReadinessOrgPolicyHardeningTests(unittest.TestCase):
    def setUp(self):
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        os.environ.pop("K_SERVICE", None)
        os.environ.pop("CLOUD_RUN_JOB", None)
        os.environ.pop("REALTIME", None)

    def tearDown(self):
        self._env.stop()

    def test_strips_is_prefix_on_cmek_and_service_usage(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "gcp.restrictNonCmekServices")] = {
            "spec": {"rules": [{"values": {"deniedValues": ["is:storage.googleapis.com", "IS:run.googleapis.com"]}}]}
        }
        cloud.org_policies[(HUB, "gcp.restrictServiceUsage")] = {
            "spec": {"rules": [{"values": {"deniedValues": ["is:iam.googleapis.com"]}}]}
        }
        report = readiness.run_readiness(make_ctx(cloud), categories=["project", "orgpolicy"])
        cmek = one(report, "orgpolicy.gcp.restrictNonCmekServices", HUB)
        self.assertEqual(cmek["status"], "fail")
        self.assertEqual(cmek["data"]["services"], ["run.googleapis.com", "storage.googleapis.com"])
        su = one(report, "orgpolicy.gcp.restrictServiceUsage", HUB)
        self.assertEqual(su["status"], "fail")
        self.assertIn("iam.googleapis.com", su["data"]["denied_required"])

    def test_discards_pubsub_when_no_realtime(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "gcp.restrictNonCmekServices")] = {
            "spec": {"rules": [{"values": {"deniedValues": ["pubsub.googleapis.com"]}}]}
        }
        # Default (realtime on) -> fail
        r_on = readiness.run_readiness(make_ctx(cloud), categories=["project", "orgpolicy"])
        self.assertEqual(one(r_on, "orgpolicy.gcp.restrictNonCmekServices", HUB)["status"], "fail")
        # no_realtime -> info (not applicable)
        r_off = readiness.run_readiness(make_ctx(cloud, caps={"realtime": False}), categories=["project", "orgpolicy"])
        self.assertEqual(one(r_off, "orgpolicy.gcp.restrictNonCmekServices", HUB)["status"], "info")
        # On Cloud Run with USAGE_EVENTS_TOPIC unset and REALTIME unset -> info
        with mock.patch.dict(os.environ, {"K_SERVICE": "gcp-ai-usage-caps-api"}):
            r_cr = readiness.run_readiness(make_ctx(cloud, hub={"usage_events_topic": ""}), categories=["project", "orgpolicy"])
        self.assertEqual(one(r_cr, "orgpolicy.gcp.restrictNonCmekServices", HUB)["status"], "info")

    def test_logging_cmek_never_downgraded_to_warn_with_kms_key(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "gcp.restrictNonCmekServices")] = {
            "spec": {"rules": [{"values": {"deniedValues": ["is:logging.googleapis.com", "storage.googleapis.com"]}}]}
        }
        report = readiness.run_readiness(make_ctx(cloud, hub={"kms_key": "auto"}), categories=["project", "orgpolicy"])
        c = one(report, "orgpolicy.gcp.restrictNonCmekServices", HUB)
        self.assertEqual(c["status"], "fail")
        self.assertTrue(c.get("blocking"))
        self.assertIn("gcloud logging settings update", c["detail"])
        self.assertEqual(c["data"]["unmanaged_services"], ["logging.googleapis.com"])

    def test_central_mode_checks_audit_project_cmek_when_not_hub(self):
        # 1) AUDIT_PROJECT is a managed project in run.projects (SPOKE)
        cloud = FakeCloud()
        cloud.org_policies[(SPOKE, "gcp.restrictNonCmekServices")] = {
            "spec": {"rules": [{"values": {"deniedValues": ["is:bigquery.googleapis.com"]}}]}
        }
        r1 = readiness.run_readiness(make_ctx(cloud, workspace={"audit_project": SPOKE}), categories=["project", "orgpolicy"])
        c1 = one(r1, "orgpolicy.gcp.restrictNonCmekServices", SPOKE)
        self.assertEqual(c1["status"], "fail")
        r1_ok = readiness.run_readiness(
            make_ctx(cloud, workspace={"audit_project": SPOKE}, hub={"kms_key": KMS_CENTRAL}),
            categories=["project", "orgpolicy"],
        )
        self.assertEqual(one(r1_ok, "orgpolicy.gcp.restrictNonCmekServices", SPOKE)["status"], "warn")

        # 2) AUDIT_PROJECT is external (not in run.projects)
        ext = "ext-audit-proj"
        cloud2 = FakeCloud()
        cloud2.org_policies[(ext, "gcp.restrictNonCmekServices")] = {
            "spec": {"rules": [{"values": {"deniedValues": ["bigquery.googleapis.com"]}}]}
        }
        r2 = readiness.run_readiness(make_ctx(cloud2, workspace={"audit_project": ext}), categories=["project", "orgpolicy"])
        c2 = one(r2, "orgpolicy.gcp.restrictNonCmekServices.audit_project", HUB)
        self.assertEqual(c2["status"], "fail")
        self.assertEqual(c2["data"]["project"], ext)

    def test_vpc_egress_rejects_private_ranges_only_when_all_traffic_required(self):
        cloud = FakeCloud()
        cloud.org_policies[(HUB, "run.allowedVPCEgress")] = {
            "spec": {"rules": [{"values": {"allowedValues": ["all-traffic"]}}]}
        }
        r_bad = readiness.run_readiness(
            make_ctx(cloud, hub={"vpc_network": "corp", "vpc_subnet": "sub", "vpc_egress": "private-ranges-only"}),
            categories=["project", "orgpolicy"],
        )
        c_bad = one(r_bad, "orgpolicy.run.allowedVPCEgress", HUB)
        self.assertEqual(c_bad["status"], "fail")
        self.assertIn("private-ranges-only", c_bad["detail"])
        r_ok = readiness.run_readiness(
            make_ctx(cloud, hub={"vpc_network": "corp", "vpc_subnet": "sub", "vpc_egress": "all-traffic"}),
            categories=["project", "orgpolicy"],
        )
        self.assertEqual(one(r_ok, "orgpolicy.run.allowedVPCEgress", HUB)["status"], "warn")


class TeardownCompletenessTests(unittest.TestCase):
    def test_auto_discovers_region_and_rejects_ambiguous_multi_region(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            sf = os.path.join(tmp, "svc.json")
            _wt(sf, _service_json({"SCAN_PROJECTS": "spoke-proj"}))
            _make_stub_bins(bin_dir)

            # Single non-default region -> auto-discovered, inherits spoke-proj
            env = _base_env(
                tmp, bin_dir, FAKE_LOG=log,
                FAKE_SERVICE_REGIONS="us-central1", FAKE_SERVICE_REGION="us-central1", FAKE_SERVICE_FILE=sf,
            )
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            calls = _rt(log)
            self.assertIn("auto-discovered gcp-ai-usage-caps-api in region us-central1", r.stdout)
            self.assertIn("run services delete gcp-ai-usage-caps-api --region=us-central1", calls)
            self.assertNotIn("--region=asia-northeast3", calls)
            self.assertIn("logging sinks delete gcp-ai-usage-caps-api-ai-logs --project=spoke-proj", calls)
            # Default preserves data & IAM
            self.assertNotIn("storage rm -r", calls)
            self.assertNotIn("service-accounts delete", calls)
            # Manual summary lists new items
            self.assertIn("scheduler cmek-config update --location=us-central1 --clear-kms-key", r.stdout)
            self.assertIn("quotas preferences list", r.stdout)
            self.assertIn("vertexai.allowedModels", r.stdout)

            # Multiple regions without --region -> refused
            _wt(log, "")
            env_m = _base_env(tmp, bin_dir, FAKE_LOG=log, FAKE_SERVICE_REGIONS="us-central1,europe-west1")
            rm = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--yes"],
                capture_output=True, text=True, env=env_m, cwd=ROOT, timeout=30, stdin=subprocess.DEVNULL,
            )
            self.assertNotEqual(rm.returncode, 0)
            self.assertIn("multiple", rm.stderr)
            self.assertNotIn(" delete ", _rt(log))

    def test_delete_data_deletes_caps_dataset_and_preserves_customer_or_reused_dataset(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            bq_meta = os.path.join(tmp, "bq.json")
            _make_stub_bins(bin_dir)

            # Caps-owned dataset -> deleted
            _wt(bq_meta, json.dumps({f"{HUB}:ge_analytics": {"description": "AI telemetry logs for GCP AI Usage & Spend Caps API"}}))
            env = _base_env(
                tmp, bin_dir, FAKE_LOG=log, FAKE_BQ_META_FILE=bq_meta,
                FAKE_BUCKETS_EXIST="1", FAKE_AR_EXISTS="1", FAKE_SECRET_EXISTS="1",
            )
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--delete-data", "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            calls = _rt(log)
            self.assertIn(f"storage rm -r gs://{HUB}-gcp-ai-usage-caps-api-state", calls)
            self.assertIn(f"storage rm -r gs://{HUB}-gcp-ai-usage-caps-api-build", calls)
            self.assertIn("artifacts repositories delete ai-usage-caps", calls)
            self.assertIn(f"secrets delete gcp-ai-usage-caps-api-bootstrap-key --project={HUB}", calls)
            self.assertIn(f"bq --headless rm -r -f -d {HUB}:ge_analytics", calls)
            self.assertNotIn("service-accounts delete", calls)

            # Customer-owned dataset -> preserved
            _wt(log, "")
            _wt(bq_meta, json.dumps({f"{HUB}:ge_analytics": {"description": "Finance enterprise warehouse"}}))
            r2 = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--delete-data", "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr + r2.stdout)
            self.assertNotIn("bq --headless rm", _rt(log))
            self.assertIn("preserving BigQuery dataset", r2.stderr)

            # --reuse-dataset -> preserved even if description matches
            _wt(log, "")
            _wt(bq_meta, json.dumps({f"{HUB}:shared_ds": {"description": "GCP AI Usage & Spend Caps API"}}))
            r3 = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--reuse-dataset", f"{HUB}:shared_ds",
                 "--delete-data", "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(r3.returncode, 0, r3.stderr + r3.stdout)
            self.assertNotIn("bq --headless rm", _rt(log))

    def test_delete_iam_removes_bindings_before_sa_and_refuses_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            iam_file = os.path.join(tmp, "iam.json")
            tb_file = os.path.join(tmp, "tb.json")
            dp_file = os.path.join(tmp, "dp.json")
            pf_env = os.path.join(tmp, "pf.env")
            _wt(pf_env, "PREFLIGHT_MANAGED_PROJECTS=spoke-proj\n")
            _make_stub_bins(bin_dir)

            iam_map = {
                f"projects:{HUB}": {
                    "bindings": [
                        {"role": "roles/browser", "members": [f"serviceAccount:{API_SA}", f"serviceAccount:{ENF_SA}"]},
                        {"role": "roles/logging.logWriter", "members": [f"serviceAccount:{BUILD_SA}"]},
                        {"role": "roles/viewer", "members": [f"serviceAccount:{API_SA}"], "condition": {"title": "c", "expression": "true"}},
                    ]
                },
                "projects:spoke-proj": {
                    "bindings": [{"role": "roles/browser", "members": [f"serviceAccount:{ENF_SA}"]}]
                },
                "resource-manager folders:555": {
                    "bindings": [{"role": "roles/browser", "members": [f"serviceAccount:{API_SA}"]}]
                },
                "organizations:999888777": {
                    "bindings": [{"role": "roles/iam.denyAdmin", "members": [f"serviceAccount:{ENF_SA}"]}]
                },
                "resource-manager tags keys:tagKeys/100": {
                    "bindings": [{"role": "roles/resourcemanager.tagAdmin", "members": [f"serviceAccount:{ENF_SA}"]}]
                },
            }
            _wt(iam_file, json.dumps(iam_map))
            _wt(tb_file, json.dumps({"//cloudresourcemanager.googleapis.com/projects/222222222222": ["tagValues/200"]}))
            _wt(dp_file, json.dumps({
                f"cloudresourcemanager.googleapis.com%2Fprojects%2F{HUB}": [
                    f"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F{HUB}/denypolicies/gcp-ai-caps-managed",
                    f"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F{HUB}/denypolicies/gcp-ai-caps-managed-s2",
                    f"policies/cloudresourcemanager.googleapis.com%2Fprojects%2F{HUB}/denypolicies/customer-own-deny",
                ]
            }))

            # 1) All binding removals succeed -> deletes all 3 SAs AFTER bindings, uses resource-manager folders, skips customer deny
            env = _base_env(
                tmp, bin_dir, FAKE_LOG=log, FAKE_IAM_MAP_FILE=iam_file,
                FAKE_TAG_KEY_NAME="tagKeys/100", FAKE_TAG_VALUES="tagValues/200",
                FAKE_TAG_BINDINGS_FILE=tb_file, FAKE_DENY_POLICIES_FILE=dp_file,
                FAKE_ROLES_EXIST="1", FAKE_SAS_EXIST="1", CAPS_API_PREFLIGHT_ENV=pf_env,
                FAKE_BUCKETS_EXIST="1", FAKE_AR_EXISTS="1", FAKE_SECRET_EXISTS="1",
            )
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB,
                 "--scope-type", "folder", "--scope-ids", "555", "--delete-all", "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            calls = _rt(log)
            self.assertNotIn("gcloud folders ", calls)
            self.assertIn("gcloud resource-manager folders remove-iam-policy-binding 555", calls)
            self.assertIn(f"--member=serviceAccount:{API_SA} --role=roles/viewer --all", calls)
            self.assertIn("tags bindings delete --tag-value=tagValues/200", calls)
            self.assertIn("tags values delete tagValues/200", calls)
            self.assertIn("tags keys delete tagKeys/100", calls)
            self.assertIn("iam policies delete gcp-ai-caps-managed ", calls)
            self.assertIn("iam policies delete gcp-ai-caps-managed-s2 ", calls)
            self.assertNotIn("customer-own-deny", calls)
            self.assertIn("iam roles delete gcpAiCapsTagBinder --organization=999888777", calls)
            # Every binding removal precedes SA deletion
            last_remove = calls.rfind("remove-iam-policy-binding")
            first_sa_del = calls.find("iam service-accounts delete")
            self.assertGreater(last_remove, 0)
            self.assertGreater(first_sa_del, last_remove)
            for sa in (API_SA, ENF_SA, BUILD_SA):
                self.assertIn(f"iam service-accounts delete {sa}", calls)

            # 2) Binding removal failure for ENF_SA -> refuses to delete ENF_SA, exits 1
            _wt(log, "")
            env_f = dict(env, FAKE_REMOVE_IAM_FAIL=f"serviceAccount:{ENF_SA}|roles/iam.denyAdmin")
            rf = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB,
                 "--scope-type", "folder", "--scope-ids", "555", "--delete-iam", "--yes"],
                capture_output=True, text=True, env=env_f, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(rf.returncode, 1)
            calls_f = _rt(log)
            self.assertNotIn(f"iam service-accounts delete {ENF_SA}", calls_f)
            self.assertIn(f"iam service-accounts delete {API_SA}", calls_f)
            self.assertIn(f"iam service-accounts delete {BUILD_SA}", calls_f)
            self.assertIn("refusing to delete service account", rf.stderr)

            # 3) get-iam-policy failure on org -> refuses to delete API_SA and ENF_SA, exits 1
            _wt(log, "")
            iam_fail = dict(iam_map)
            iam_fail["organizations:999888777"] = "__FAIL__"
            _wt(iam_file, json.dumps(iam_fail))
            rf2 = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB,
                 "--scope-type", "folder", "--scope-ids", "555", "--delete-iam", "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(rf2.returncode, 1)
            calls_f2 = _rt(log)
            self.assertNotIn(f"iam service-accounts delete {API_SA}", calls_f2)
            self.assertNotIn(f"iam service-accounts delete {ENF_SA}", calls_f2)
            self.assertIn(f"iam service-accounts delete {BUILD_SA}", calls_f2)


class TerraformAndHygieneTests(unittest.TestCase):
    def test_terraform_invoker_iam_root_audience_and_cmek_iam(self):
        main_tf = _rt(ROOT / "terraform/main.tf")
        vars_tf = _rt(ROOT / "terraform/variables.tf")

        self.assertIn('CLOUD_RUN_INVOKER_IAM          = local.cloud_run_invoker_iam_trust ? "true" : "false"', main_tf)
        self.assertIn("cloud_run_invoker_iam_trust = local.invoker_iam_enforced", main_tf)
        self.assertNotIn("length(var.invoker_members) == 0", main_tf)
        self.assertRegex(vars_tf, r'variable "grant_org_policy_admin"[^}]*default\s*=\s*false')
        self.assertRegex(vars_tf, r'variable "enable_quota_writes"[^}]*default\s*=\s*false')
        self.assertNotIn("roles/discoveryengine.editor", main_tf)
        self.assertIn('"discoveryengine.devToolsConfigs.get"', main_tf)
        self.assertNotIn('${local.primary_base_url}/v1/internal/usage-event', main_tf)
        self.assertNotIn('${local.primary_base_url}/v1/internal/pricing/sync', main_tf)
        self.assertGreaterEqual(main_tf.count("audience              = local.primary_base_url"), 2)
        self.assertIn('resource "google_cloud_run_v2_service_iam_member" "extra_invokers"', main_tf)
        self.assertRegex(vars_tf, r'variable "invoker_members"[^}]*default\s*=\s*\[\]')
        self.assertRegex(vars_tf, r'variable "manage_kms_iam"[^}]*default\s*=\s*true')
        for token in (
            'resource "google_project_service_identity" "cmek"',
            'data "google_storage_project_service_account" "cmek"',
            'data "google_bigquery_default_service_account" "cmek"',
            'resource "google_kms_crypto_key_iam_member" "cmek_hub_agents"',
            'resource "google_kms_crypto_key_iam_member" "cmek_bq_agents"',
            "kms_key_in_hub",
            "secretmanager.googleapis.com",
            "artifactregistry.googleapis.com",
            "run.googleapis.com",
            "cloudscheduler.googleapis.com",
        ):
            self.assertIn(token, main_tf, token)

        tf = shutil.which("terraform") or str(pathlib.Path.home() / ".local/bin/terraform")
        if not pathlib.Path(tf).exists():
            self.skipTest("terraform binary not installed")
        fmt = subprocess.run([tf, "fmt", "-check", "-recursive", str(ROOT / "terraform")], capture_output=True, text=True)
        self.assertEqual(fmt.returncode, 0, fmt.stdout + fmt.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(ROOT / "terraform/variables.tf", os.path.join(tmp, "variables.tf"))
            pathlib.Path(tmp, "check.tf").write_text(
                'locals {\n'
                '  invoker_iam_enforced        = !var.allow_unauthenticated_edge && !var.no_invoker_iam_check\n'
                '  cloud_run_invoker_iam_trust = local.invoker_iam_enforced\n'
                '  kms_key_in_hub              = (var.kms_key != "" && startswith(var.kms_key, "projects/${var.project_id}/"))\n'
                '  manage_kms_iam              = var.manage_kms_iam && var.kms_key != ""\n'
                '}\n'
                'output "inv" { value = local.invoker_iam_enforced ? "true" : "false" }\n'
                'output "trust" { value = local.cloud_run_invoker_iam_trust ? "true" : "false" }\n'
                'output "in_hub" { value = local.kms_key_in_hub }\n'
                'output "mgr" { value = local.manage_kms_iam }\n',
                encoding="utf-8",
            )
            subprocess.run([tf, "init", "-backend=false", "-input=false"], cwd=tmp, check=True, capture_output=True)
            for bad in ('["allUsers"]', '["allAuthenticatedUsers"]', '["not-a-member"]'):
                rb = subprocess.run(
                    [tf, "plan", "-input=false", "-var=project_id=demo-proj-1", "-var=container_image=img:1",
                     f"-var=invoker_members={bad}"],
                    cwd=tmp, capture_output=True, text=True,
                )
                self.assertNotEqual(rb.returncode, 0, f"Expected failure for invoker_members={bad}")
            ok = subprocess.run(
                [tf, "apply", "-auto-approve", "-input=false",
                 "-var=project_id=demo-proj-1", "-var=container_image=img:1",
                 "-var=allow_unauthenticated_edge=false", "-var=no_invoker_iam_check=false",
                 f"-var=kms_key={KMS_CENTRAL}",
                 '-var=invoker_members=["serviceAccount:portal@ext.iam.gserviceaccount.com"]'],
                cwd=tmp, capture_output=True, text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(subprocess.run([tf, "output", "-raw", "inv"], cwd=tmp, capture_output=True, text=True, check=True).stdout, "true")
            self.assertEqual(subprocess.run([tf, "output", "-raw", "trust"], cwd=tmp, capture_output=True, text=True, check=True).stdout, "true")
            self.assertEqual(subprocess.run([tf, "output", "-raw", "in_hub"], cwd=tmp, capture_output=True, text=True, check=True).stdout, "false")
            self.assertEqual(subprocess.run([tf, "output", "-raw", "mgr"], cwd=tmp, capture_output=True, text=True, check=True).stdout, "true")
            ok_public = subprocess.run(
                [tf, "apply", "-auto-approve", "-input=false",
                 "-var=project_id=demo-proj-1", "-var=container_image=img:1",
                 "-var=allow_unauthenticated_edge=true", "-var=no_invoker_iam_check=false",
                 "-var=invoker_members=[]"],
                cwd=tmp, capture_output=True, text=True,
            )
            self.assertEqual(ok_public.returncode, 0, ok_public.stderr)
            self.assertEqual(subprocess.run([tf, "output", "-raw", "trust"], cwd=tmp, capture_output=True, text=True, check=True).stdout, "false")

    def test_bash32_and_zero_emojis_in_owned_files(self):
        bash4_re = re.compile(r"\b(declare\s+-A|mapfile|readarray|local\s+-n)\b|\$\{[A-Za-z_][A-Za-z0-9_]*(\^\^|,,|\^|,)\}")
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\U00002700-\U000027BF\U00002600-\U000026FF\U0001F1E0-\U0001F1FF]")
        owned = (
            "scripts/deploy.sh",
            "scripts/prepare.sh",
            "scripts/teardown.sh",
            "scripts/issue_api_key.sh",
            "scripts/lib/common.sh",
            "src/usage_caps_api/services/readiness_orgpolicy.py",
            "terraform/main.tf",
            "terraform/variables.tf",
        )
        for rel in owned:
            text = _rt(ROOT / rel)
            self.assertEqual(emoji_re.findall(text), [], f"Emoji in {rel}")
            if rel.endswith(".sh"):
                self.assertIsNone(bash4_re.search(text), f"Bash 4+ syntax in {rel}")
                syn = subprocess.run(["bash", "-n", str(ROOT / rel)], capture_output=True, text=True)
                self.assertEqual(syn.returncode, 0, f"bash -n failed on {rel}: {syn.stderr}")

    def test_scan_all_projects_defaults_false_with_explicit_managed_projects(self):
        dep = _rt(ROOT / "scripts/deploy.sh")
        self.assertIn('if [[ "$SCOPE_TYPE" == "projects" && -n "$MANAGED_CSV" ]]; then', dep)
        self.assertIn('EFFECTIVE_SCAN_ALL_PROJECTS="false"', dep)
        main_tf = _rt(ROOT / "terraform/main.tf")
        vars_tf = _rt(ROOT / "terraform/variables.tf")
        self.assertIn('!(var.scope_type == "projects" && length(local.managed_projects) > 0)', main_tf)
        self.assertRegex(vars_tf, r'variable "scan_all_projects"[^}]*default\s*=\s*null')

    def test_teardown_multi_hub_preserves_shared_org_tag_roles_and_deny(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = os.path.join(tmp, "bin")
            log = os.path.join(tmp, "calls.log")
            iam_file = os.path.join(tmp, "iam.json")
            tb_file = os.path.join(tmp, "tb.json")
            dp_file = os.path.join(tmp, "dp.json")
            pf_env = os.path.join(tmp, "pf.env")
            _wt(pf_env, "PREFLIGHT_MANAGED_PROJECTS=spoke-proj\n")
            _make_stub_bins(bin_dir)

            # Scenario A: Sibling hub ("other-hub") still holds TagKey + org denyAdmin binding (even without
            # direct org binding on gcpAiCapsVertexLoggingReader, simulating a sibling folder-scoped hub).
            other_enf = "serviceAccount:ai-usage-caps-enforcer@other-hub.iam.gserviceaccount.com"
            iam_map = {
                f"projects:{HUB}": {
                    "bindings": [{"role": "roles/browser", "members": [f"serviceAccount:{API_SA}", f"serviceAccount:{ENF_SA}"]}]
                },
                "projects:spoke-proj": {
                    "bindings": [{"role": "roles/browser", "members": [f"serviceAccount:{ENF_SA}"]}]
                },
                "organizations:999888777": {
                    "bindings": [{"role": "roles/iam.denyAdmin", "members": [f"serviceAccount:{ENF_SA}", other_enf]}]
                },
                "resource-manager tags keys:tagKeys/100": {
                    "bindings": [{"role": "roles/resourcemanager.tagAdmin", "members": [f"serviceAccount:{ENF_SA}", other_enf]}]
                },
            }
            _wt(iam_file, json.dumps(iam_map))
            _wt(tb_file, json.dumps({"//cloudresourcemanager.googleapis.com/projects/222222222222": ["tagValues/200"]}))
            _wt(dp_file, json.dumps({
                "cloudresourcemanager.googleapis.com%2Forganizations%2F999888777": [
                    "policies/cloudresourcemanager.googleapis.com%2Forganizations%2F999888777/denypolicies/gcp-ai-caps-managed",
                ]
            }))
            env = _base_env(
                tmp, bin_dir, FAKE_LOG=log, FAKE_IAM_MAP_FILE=iam_file,
                FAKE_TAG_KEY_NAME="tagKeys/100", FAKE_TAG_VALUES="tagValues/200",
                FAKE_TAG_BINDINGS_FILE=tb_file, FAKE_DENY_POLICIES_FILE=dp_file,
                FAKE_ROLES_EXIST="1", FAKE_SAS_EXIST="1", CAPS_API_PREFLIGHT_ENV=pf_env,
            )
            r = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--delete-all", "--yes"],
                capture_output=True, text=True, env=env, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
            calls = _rt(log)
            # Hub A's own bindings & SAs removed, but ALL shared org assets preserved!
            self.assertIn(f"iam service-accounts delete {API_SA}", calls)
            self.assertIn(f"iam service-accounts delete {ENF_SA}", calls)
            self.assertNotIn("tags values delete", calls)
            self.assertNotIn("tags keys delete", calls)
            self.assertNotIn("iam policies delete gcp-ai-caps-managed --attachment-point=cloudresourcemanager.googleapis.com%2Forganizations%2F999888777", calls)
            self.assertNotIn("iam roles delete gcpAiCapsVertexLoggingReader --organization=999888777", calls)
            self.assertNotIn("iam roles delete gcpAiCapsTagBinder --organization=999888777", calls)

            # Scenario B: TagKey get-iam-policy unreadable (PERMISSION_DENIED) -> fail-closed (keeps TagKey!)
            _wt(log, "")
            iam_unreadable = dict(iam_map)
            iam_unreadable["resource-manager tags keys:tagKeys/100"] = "__FAIL__"
            _wt(iam_file, json.dumps(iam_unreadable))
            env_u = _base_env(
                tmp, bin_dir, FAKE_LOG=log, FAKE_IAM_MAP_FILE=iam_file,
                FAKE_TAG_KEY_NAME="tagKeys/100", FAKE_TAG_VALUES="tagValues/200",
                FAKE_TAG_BINDINGS_FILE=tb_file, FAKE_DENY_POLICIES_FILE=dp_file,
                FAKE_ROLES_EXIST="1", FAKE_SAS_EXIST="1", CAPS_API_PREFLIGHT_ENV=pf_env,
            )
            ru = subprocess.run(
                ["bash", str(ROOT / "scripts/teardown.sh"), "--project", HUB, "--delete-all", "--yes"],
                capture_output=True, text=True, env=env_u, cwd=ROOT, timeout=60, stdin=subprocess.DEVNULL,
            )
            self.assertEqual(ru.returncode, 1, ru.stderr + ru.stdout)
            calls_u = _rt(log)
            self.assertNotIn("tags values delete", calls_u)
            self.assertNotIn("tags keys delete", calls_u)
            self.assertIn("UNREADABLE", ru.stdout)

    def test_gcp_get_429_retries_with_backoff_and_post_does_not(self):
        from usage_caps_api import gcp as gcp_mod

        class _FakeResp:
            def __init__(self, status_code, payload, headers=None):
                self.status_code = status_code
                self._payload = payload
                self.content = json.dumps(payload).encode("utf-8")
                self.headers = headers or {}
            def json(self):
                return self._payload

        client = gcp_mod.Gcp(environ={})
        client.auth_headers = lambda qp="": {"Authorization": "Bearer test"}
        calls = []

        class _FakeSess:
            def __init__(self, seq):
                self._seq = list(seq)
            def request(self, method, url, **kwargs):
                calls.append((method, url))
                return self._seq.pop(0)

        # GET retries 429 twice and succeeds on 3rd attempt
        sess_get = _FakeSess([
            _FakeResp(429, {"error": {"message": "Quota exceeded", "status": "RESOURCE_EXHAUSTED"}}, {"Retry-After": "0.1"}),
            _FakeResp(429, {"error": {"message": "Quota exceeded", "status": "RESOURCE_EXHAUSTED"}}),
            _FakeResp(200, {"name": "ok"}),
        ])
        client._session = lambda: sess_get
        with mock.patch("usage_caps_api.gcp.time.sleep") as m_sleep:
            res, _ = client.request("GET", "https://cloudresourcemanager.googleapis.com/v3/projects/p")
        self.assertEqual(res, {"name": "ok"})
        self.assertEqual(len(calls), 3)
        self.assertEqual(m_sleep.call_count, 2)

        # POST does NOT blind-retry 429
        calls.clear()
        sess_post = _FakeSess([
            _FakeResp(429, {"error": {"message": "Quota exceeded", "status": "RESOURCE_EXHAUSTED"}}),
            _FakeResp(200, {"name": "should-not-reach"}),
        ])
        client._session = lambda: sess_post
        with mock.patch("usage_caps_api.gcp.time.sleep") as m_sleep2:
            with self.assertRaises(gcp_mod.GcpError) as cm:
                client.request("POST", "https://iam.googleapis.com/v2/policies/p/denypolicies", json_body={})
        self.assertEqual(cm.exception.status, 429)
        self.assertEqual(len(calls), 1)
        self.assertEqual(m_sleep2.call_count, 0)


if __name__ == "__main__":
    unittest.main()
