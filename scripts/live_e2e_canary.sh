#!/usr/bin/env bash
# Standalone Live End-to-End Canary Verification Script for gcp-ai-usage-caps-api
#
# Provisions fresh blank Hub + Spoke A + Spoke B projects under a caller-supplied GCP organization and billing
# account, runs the REAL installer (scripts/install.sh -> scripts/prepare.sh + scripts/deploy.sh), verifies
# live health, readiness, multi-layer `blocking_layers`, real `gemini-helium` 200 -> 403 -> 200 enforcement,
# signed HTTPS webhooks, and external customer IAM Deny coexistence, tears down in strict reverse order via
# scripts/teardown.sh --delete-all --yes + project deletion, and proves zero leftovers, zero pre-existing
# mutations, and zero new deleted:serviceAccount: IAM tombstones.
#
# Usage:
#   scripts/live_e2e_canary.sh --org-id ORG_ID --billing-account BILLING_ID [options]
#
# Required options:
#   --org-id ID                  GCP Organization ID (numeric, e.g. 123456789012)
#   --billing-account ID         Cloud Billing Account ID (XXXXXX-XXXXXX-XXXXXX)
#
# Optional options:
#   --region REGION              Cloud Run / BigQuery hub region (default: asia-northeast3)
#   --folder-id ID               Optional parent folder ID for canary projects (default: org root)
#   --model MODEL                Vertex AI model for live 200->403->200 probe (default: gemini-helium)
#   --location LOC               Vertex AI endpoint location for model calls (default: global)
#   --prefix PREFIX              Project ID prefix, 3-15 chars [a-z0-9-] (default: caps-canary)
#   --service-name NAME          Cloud Run service name (default: gcp-ai-usage-caps-api)
#   --webhook-url URL            Optional HTTPS receiver URL for signed webhook verification
#   --work-dir DIR               Directory for snapshots, manifest, and reports (default: mktemp dir)
#   --dry-run                    Validate arguments, script syntax, and gcloud auth; print plan without mutating GCP
#   --keep-on-fail               Preserve canary projects if a verification step fails (for debugging)
#   -h, --help                   Show this help message
set -euo pipefail
umask 077
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ORG_ID=""
BILLING_ACCOUNT=""
REGION="asia-northeast3"
FOLDER_ID=""
MODEL="gemini-helium"
LOCATION="global"
PREFIX="caps-canary"
SERVICE_NAME="gcp-ai-usage-caps-api"
WEBHOOK_URL=""
WORK_DIR=""
DRY_RUN=0
KEEP_ON_FAIL=0

usage() {
  sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

log()  { printf '\n[CANARY] %s\n' "$*"; }
info() { printf '  %s\n' "$*"; }
warn() { printf '  [WARN] %s\n' "$*" >&2; }
die()  { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

need_val() {
  [[ $# -ge 2 && -n "${2:-}" && "${2:0:2}" != "--" ]] || die "option $1 requires a value"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --org-id) need_val "$@"; ORG_ID="$2"; shift 2 ;;
    --billing-account) need_val "$@"; BILLING_ACCOUNT="$2"; shift 2 ;;
    --region) need_val "$@"; REGION="$2"; shift 2 ;;
    --folder-id) need_val "$@"; FOLDER_ID="$2"; shift 2 ;;
    --model) need_val "$@"; MODEL="$2"; shift 2 ;;
    --location) need_val "$@"; LOCATION="$2"; shift 2 ;;
    --prefix) need_val "$@"; PREFIX="$2"; shift 2 ;;
    --service-name) need_val "$@"; SERVICE_NAME="$2"; shift 2 ;;
    --webhook-url) need_val "$@"; WEBHOOK_URL="$2"; shift 2 ;;
    --work-dir) need_val "$@"; WORK_DIR="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --keep-on-fail) KEEP_ON_FAIL=1; shift ;;
    -h|--help) usage 0 ;;
    *) die "unknown option: $1 (run with --help for usage)" ;;
  esac
done

# ---------------------------------------------------------------------------
# Strict Argument Validation (Zero Hardcoded Defaults for Org / Billing)
# ---------------------------------------------------------------------------

[[ -n "$ORG_ID" ]] || die "--org-id is required (no hardcoded organization ID)"
[[ "$ORG_ID" =~ ^[0-9]{6,20}$ ]] || die "invalid --org-id '${ORG_ID}' (expected 6-20 digits)"

[[ -n "$BILLING_ACCOUNT" ]] || die "--billing-account is required (no hardcoded billing account ID)"
BILLING_ACCOUNT="$(printf '%s' "$BILLING_ACCOUNT" | tr '[:lower:]' '[:upper:]')"
[[ "$BILLING_ACCOUNT" =~ ^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$ ]] || \
  die "invalid --billing-account '${BILLING_ACCOUNT}' (expected XXXXXX-XXXXXX-XXXXXX)"

[[ "$REGION" =~ ^[a-z]+-[a-z]+[0-9]{1,2}$ ]] || die "invalid --region '${REGION}'"
if [[ -n "$FOLDER_ID" && ! "$FOLDER_ID" =~ ^[0-9]{4,20}$ ]]; then
  die "invalid --folder-id '${FOLDER_ID}' (expected numeric folder ID)"
fi
[[ "$PREFIX" =~ ^[a-z][a-z0-9-]{2,14}$ ]] || die "invalid --prefix '${PREFIX}' (expected 3-15 lowercase alphanumeric/hyphen chars)"
[[ "$SERVICE_NAME" =~ ^[a-z][a-z0-9-]{2,48}$ ]] || die "invalid --service-name '${SERVICE_NAME}'"
[[ "$MODEL" =~ ^[A-Za-z0-9._-]{2,80}$ ]] || die "invalid --model '${MODEL}'"
[[ "$LOCATION" =~ ^[a-z0-9-]{2,32}$ ]] || die "invalid --location '${LOCATION}'"
if [[ -n "$WEBHOOK_URL" && ! "$WEBHOOK_URL" =~ ^https://[^[:space:]]+$ ]]; then
  die "invalid --webhook-url '${WEBHOOK_URL}' (must be an https:// URL)"
fi

# Verify installer/teardown scripts exist and pass bash -n syntax validation
REQUIRED_SCRIPTS=(
  "scripts/install.sh"
  "scripts/prepare.sh"
  "scripts/deploy.sh"
  "scripts/teardown.sh"
  "scripts/lib/common.sh"
)
for rel in "${REQUIRED_SCRIPTS[@]}"; do
  [[ -f "${ROOT_DIR}/${rel}" ]] || die "required script missing: ${rel}"
  bash -n "${ROOT_DIR}/${rel}" || die "syntax error in ${rel}"
done

STAMP="$(date -u +%y%m%d)-$(python3 -c 'import secrets; print(secrets.token_hex(2))' 2>/dev/null || printf '%04x' "$$")"
HUB_PROJECT="${PREFIX}-h-${STAMP}"
SPOKE_A="${PREFIX}-a-${STAMP}"
SPOKE_B="${PREFIX}-b-${STAMP}"
CANARY_SA_ID="canary-probe-sa"
CANARY_SA="${CANARY_SA_ID}@${HUB_PROJECT}.iam.gserviceaccount.com"
EXTERNAL_DENY_ID="customer-ext-guard-${STAMP}"
WEBHOOK_SVC_NAME="canary-webhook-rx"
WEBHOOK_SA_ID="canary-webhook-rx-sa"
WEBHOOK_SA="${WEBHOOK_SA_ID}@${HUB_PROJECT}.iam.gserviceaccount.com"

# Check gcloud CLI & authentication state
GCLOUD_OK=0
ACTIVE_ACCOUNT=""
if command -v gcloud >/dev/null 2>&1; then
  ACTIVE_ACCOUNT="$(gcloud config get-value account 2>/dev/null || true)"
  if [[ -n "$ACTIVE_ACCOUNT" && "$ACTIVE_ACCOUNT" != "(unset)" ]]; then
    if gcloud auth print-access-token >/dev/null 2>&1; then
      GCLOUD_OK=1
    fi
  fi
fi

# ---------------------------------------------------------------------------
# Dry-Run Mode (Zero GCP Mutations)
# ---------------------------------------------------------------------------

if [[ "$DRY_RUN" == "1" ]]; then
  log "DRY-RUN MODE: arguments and scripts validated (0 GCP mutations will be performed)"
  info "Repository root : ${ROOT_DIR}"
  info "Organization ID : ${ORG_ID}"
  info "Billing Account : ${BILLING_ACCOUNT}"
  info "Parent scope    : ${FOLDER_ID:+folder/${FOLDER_ID}}${FOLDER_ID:-organization/${ORG_ID}}"
  info "Region          : ${REGION}"
  info "Model / Loc     : ${MODEL} (${LOCATION})"
  info "Canary Projects : hub=${HUB_PROJECT}, spoke_a=${SPOKE_A}, spoke_b=${SPOKE_B}"
  info "Keep on fail    : ${KEEP_ON_FAIL}"
  if [[ "$GCLOUD_OK" == "1" ]]; then
    info "gcloud auth     : OK (${ACTIVE_ACCOUNT})"
  elif command -v gcloud >/dev/null 2>&1; then
    warn "gcloud auth not active (live execution requires: gcloud auth login ...)"
  else
    warn "gcloud CLI not found in PATH (live execution requires gcloud CLI)"
  fi
  info "Script syntax   : OK (${#REQUIRED_SCRIPTS[@]} scripts verified with bash -n)"
  cat <<PLAN

Execution Plan:
  Phase 0: Capture immutable pre_snapshot.json (org IAM bindings & tombstones, org deny policies, prefix projects)
  Phase 1: Record append-before-create manifest.jsonl; create blank ${HUB_PROJECT}, ${SPOKE_A}, ${SPOKE_B};
           link billing ${BILLING_ACCOUNT}; create ${CANARY_SA}; seed external IAM Deny ${EXTERNAL_DENY_ID} on ${SPOKE_A}
           (polling IAM v2 LRO to completion with X-Goog-User-Project and SERVICE_DISABLED retry)
  Phase 2: Run real installer:
           SERVICE_ACCOUNT_SUBJECTS=true bash scripts/install.sh \\
             --project ${HUB_PROJECT} --managed-projects ${SPOKE_A},${SPOKE_B} \\
             --org-id ${ORG_ID} --region ${REGION} --grant-org-roles --enable-data-access-logs --mode auto
           + deploy ephemeral webhook receiver (${WEBHOOK_SVC_NAME}) with dedicated SA, min/max-instances=1,
             and allUsers -> --no-invoker-iam-check fallback
  Phase 3: Live verification matrix:
           3.1 GET /v1/health (unauth + authenticated capabilities includes blocking_layers)
           3.2 GET /v1/admin/readiness & POST /v1/admin/readiness/run (no blockers)
           3.3 Real ${MODEL} baseline inference call as ${CANARY_SA} on ${SPOKE_A} -> HTTP 200
           3.4 Multi-layer blocking_layers: Group C block + ${SPOKE_A} project hard cap ->
               blocking_layer_count==2, multi_layer_blocked==true across /v1/caps/users/{sa}, /v1/caps/users,
               and /v1/users/{sa}/quota-status?project=${SPOKE_A}; ?project=${SPOKE_B} isolation (1 layer);
               live ${MODEL} -> HTTP 403
           3.5 Lift ${SPOKE_A} hard cap -> wait for Enforcer Job IAM Deny removal + propagation ->
               blocking_layer_count==1 (group_block), live ${MODEL} still HTTP 403
           3.6 Unblock Group C -> blocking_layers==[], blocking_layer_count==0, live ${MODEL} -> HTTP 200
           3.7 Signed HTTPS webhook registration + /test + HMAC-SHA256 signature verification
           3.8 External customer IAM Deny ${EXTERNAL_DENY_ID} byte-for-byte coexistence check on ${SPOKE_A}
  Phase 4: Strict reverse-order teardown (unless --keep-on-fail on failure):
           bash scripts/teardown.sh --project ${HUB_PROJECT} --managed-projects ${SPOKE_A},${SPOKE_B} \\
             --org-id ${ORG_ID} --region ${REGION} --delete-all --yes
           + delete external deny policy, webhook receiver & SA, canary SA bindings/SA
           + verify teardown.sh succeeded and 0 test-project SA org IAM bindings remain BEFORE deleting projects
             (${SPOKE_B} -> ${SPOKE_A} -> ${HUB_PROJECT})
  Phase 5: Capture post_snapshot.json and prove:
           test_leftovers == [], pre_existing_mutations == [] (including org_iam_bindings),
           new_deleted_sa_tombstones == 0
PLAN
  exit 0
fi

# ---------------------------------------------------------------------------
# Live Execution Preconditions
# ---------------------------------------------------------------------------

command -v gcloud >/dev/null 2>&1 || die "gcloud CLI is required for live canary execution"
command -v python3 >/dev/null 2>&1 || die "python3 is required for live canary execution"
command -v curl >/dev/null 2>&1 || die "curl is required for live canary execution"
[[ "$GCLOUD_OK" == "1" ]] || die "gcloud is not authenticated; run gcloud auth login first"

if [[ -z "$WORK_DIR" ]]; then
  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/caps-live-canary.XXXXXX")"
else
  mkdir -p "$WORK_DIR"
fi
chmod 700 "$WORK_DIR"

PRE_SNAPSHOT="${WORK_DIR}/pre_snapshot.json"
POST_SNAPSHOT="${WORK_DIR}/post_snapshot.json"
MANIFEST="${WORK_DIR}/manifest.jsonl"
EXT_POLICY_SNAPSHOT="${WORK_DIR}/external_deny_pre.json"
REPORT_JSON="${WORK_DIR}/canary_report.json"
: > "$MANIFEST"

CANARY_FAILED=0
TEARDOWN_RAN=0
WEBHOOK_RECEIVER_DEPLOYED=0
WEBHOOK_SA_CREATED=0
API_URL=""
ADMIN_KEY=""

# Match scripts/lib/common.sh bucket_name() for locating the Hub Cloud Build staging bucket
canary_bucket_name() {
  local base="$1" suffix="$2" name hash
  name="$(printf '%s-%s' "${base//[.:]/-}" "$suffix" | tr '[:upper:]' '[:lower:]')"
  if [[ ${#name} -le 63 ]]; then
    printf '%s' "$name"
    return 0
  fi
  hash="$(printf '%s' "$name" | cksum | awk '{print $1}')"
  printf '%s-%s' "${name:0:$((62 - ${#hash}))}" "$hash"
}

append_manifest() {
  # Append-before-create contract: record every resource BEFORE mutating GCP.
  local rtype="$1" rid="$2" meta="${3:-{}}"
  python3 - "$MANIFEST" "$rtype" "$rid" "$meta" <<'PY'
import datetime as dt, json, sys
path, rtype, rid, meta_raw = sys.argv[1:5]
rec = {
    "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "type": rtype,
    "id": rid,
    "meta": json.loads(meta_raw),
}
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True) + "\n")
PY
}

# Retry wrapper for transient API-enable propagation (SERVICE_DISABLED) & fresh SA propagation on blank projects
retry_api_propagation() {
  local desc="$1"
  shift
  local attempt=1 max_attempts=8 err_file rc
  err_file="$(mktemp "${WORK_DIR}/cmd-err.XXXXXX")"
  while :; do
    rc=0
    : > "$err_file"
    "$@" 2>"$err_file" || rc=$?
    if [[ $rc -eq 0 ]]; then
      rm -f "$err_file"
      return 0
    fi
    if [[ $attempt -lt $max_attempts ]] && grep -Eqi \
        'SERVICE_DISABLED|has not been used in project|is disabled|NOT_FOUND|does not exist|RESOURCE_EXHAUSTED|UNAVAILABLE|DEADLINE_EXCEEDED' \
        "$err_file"; then
      local wait_s=$((attempt * 10))
      [[ $wait_s -gt 30 ]] && wait_s=30
      warn "transient propagation error during '${desc}' (attempt ${attempt}/${max_attempts}); retrying in ${wait_s}s"
      sleep "$wait_s"
      attempt=$((attempt + 1))
      continue
    fi
    cat "$err_file" >&2
    rm -f "$err_file"
    return "$rc"
  done
}

# Secret-safe curl wrapper: writes Authorization header to a 0600 temp file under umask 077 (never CLI argv)
curl_auth_json() {
  local method="$1" url="$2" quota_proj="$3" body_file="${4:-}" out_file="$5"
  local cfg_file tok
  cfg_file="$(mktemp "${WORK_DIR}/curl-auth.XXXXXX")"
  chmod 600 "$cfg_file"
  tok="$(gcloud auth print-access-token)"
  {
    printf 'header = "Authorization: Bearer %s"\n' "$tok"
    if [[ -n "$quota_proj" ]]; then
      printf 'header = "X-Goog-User-Project: %s"\n' "$quota_proj"
    fi
    if [[ -n "$body_file" ]]; then
      printf 'header = "Content-Type: application/json"\n'
    fi
  } > "$cfg_file"
  local rc=0
  if [[ -n "$body_file" ]]; then
    curl -fsS -X "$method" -K "$cfg_file" --data-binary "@${body_file}" "$url" -o "$out_file" || rc=$?
  else
    curl -fsS -X "$method" -K "$cfg_file" "$url" -o "$out_file" || rc=$?
  fi
  rm -f "$cfg_file"
  return "$rc"
}

# Poll an IAM v2 long-running operation JSON file to completion (done == true), failing on LRO error
poll_iam_v2_lro() {
  local lro_file="$1" quota_proj="$2" timeout_s="${3:-180}"
  local op_name
  op_name="$(python3 - "$lro_file" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    d = {}
if d.get("done") is True:
    if d.get("error"):
        sys.stderr.write("IAM v2 LRO error: %s\n" % json.dumps(d["error"]))
        sys.exit(2)
    print("__DONE__")
else:
    print(str(d.get("name") or ""))
PY
  )"
  if [[ "$op_name" == "__DONE__" ]]; then
    return 0
  fi
  [[ -n "$op_name" ]] || die "IAM v2 response did not include an operation name or done=true"

  local start_ts now_ts poll_out state
  start_ts="$(date +%s)"
  poll_out="$(mktemp "${WORK_DIR}/iam-lro-poll.XXXXXX")"
  while :; do
    now_ts="$(date +%s)"
    if (( now_ts - start_ts >= timeout_s )); then
      rm -f "$poll_out"
      die "timed out waiting for IAM v2 LRO ${op_name} after ${timeout_s}s"
    fi
    if curl_auth_json "GET" "https://iam.googleapis.com/v2/${op_name}" "$quota_proj" "" "$poll_out" 2>/dev/null; then
      state="$(python3 - "$poll_out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
if d.get("done") is True:
    if d.get("error"):
        sys.stderr.write("IAM v2 LRO failed: %s\n" % json.dumps(d["error"]))
        print("ERROR")
    else:
        print("DONE")
else:
    print("PENDING")
PY
      )"
      if [[ "$state" == "DONE" ]]; then
        rm -f "$poll_out"
        return 0
      elif [[ "$state" == "ERROR" ]]; then
        rm -f "$poll_out"
        return 1
      fi
    fi
    sleep 3
  done
}

capture_snapshot() {
  local out_path="$1"
  python3 - "$out_path" "$ORG_ID" "$PREFIX" <<'PY'
import json, subprocess, sys

out_path, org_id, prefix = sys.argv[1:4]

def run_json(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if p.returncode != 0 or not p.stdout.strip():
        return None
    try:
        return json.loads(p.stdout)
    except ValueError:
        return None

org_iam = run_json(["gcloud", "organizations", "get-iam-policy", org_id, "--format=json"])
if org_iam is None:
    sys.stderr.write("Failed to read organization IAM policy for org %s\n" % org_id)
    sys.exit(1)
tombstones = sorted({
    m
    for b in (org_iam.get("bindings") or [])
    for m in (b.get("members") or [])
    if isinstance(m, str) and m.startswith("deleted:serviceAccount:")
})
org_bindings_norm = sorted(
    (
        b.get("role", ""),
        sorted(b.get("members") or []),
        json.dumps(b.get("condition"), sort_keys=True) if b.get("condition") else "",
    )
    for b in (org_iam.get("bindings") or [])
)
projects = run_json([
    "gcloud", "projects", "list",
    "--filter=projectId:%s* AND lifecycleState:ACTIVE" % prefix,
    "--format=json",
]) or []
proj_ids = sorted(p.get("projectId", "") for p in projects if isinstance(p, dict) and p.get("projectId"))

org_deny = run_json([
    "gcloud", "iam", "policies", "list",
    "--attachment-point=cloudresourcemanager.googleapis.com/organizations/%s" % org_id,
    "--kind=denypolicies",
    "--format=json",
]) or []
org_deny_names = sorted(p.get("name", "") for p in org_deny if isinstance(p, dict) and p.get("name"))

snap = {
    "org_id": org_id,
    "prefix": prefix,
    "deleted_sa_tombstones": tombstones,
    "org_iam_bindings": org_bindings_norm,
    "prefix_active_projects": proj_ids,
    "org_deny_policies": org_deny_names,
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(snap, fh, indent=2, sort_keys=True)
PY
}

# Check whether any org IAM binding still references a service account from any canary project
org_has_canary_sa_bindings() {
  python3 - "$ORG_ID" "$HUB_PROJECT" "$SPOKE_A" "$SPOKE_B" <<'PY'
import json, subprocess, sys

org_id = sys.argv[1]
suffixes = tuple("@%s.iam.gserviceaccount.com" % p for p in sys.argv[2:5])
p = subprocess.run(
    ["gcloud", "organizations", "get-iam-policy", org_id, "--format=json"],
    capture_output=True, text=True, check=False,
)
if p.returncode != 0 or not p.stdout.strip():
    sys.stderr.write("Could not read org IAM policy to verify zero lingering test SA bindings\n")
    sys.exit(2)
policy = json.loads(p.stdout)
lingering = []
for b in (policy.get("bindings") or []):
    role = b.get("role", "")
    for m in (b.get("members") or []):
        if isinstance(m, str) and any(s in m for s in suffixes):
            lingering.append({"role": role, "member": m})
if lingering:
    print(json.dumps(lingering, indent=2, sort_keys=True))
    sys.exit(1)
sys.exit(0)
PY
}

# ---------------------------------------------------------------------------
# Phase 4: Strict Reverse-Order Teardown & Phase 5: Post-Snapshot Proof
# ---------------------------------------------------------------------------

teardown_all() {
  local exit_rc=$?
  if [[ "$TEARDOWN_RAN" == "1" ]]; then
    [[ "$CANARY_FAILED" == "0" ]] || exit 1
    return
  fi
  TEARDOWN_RAN=1
  if [[ "$exit_rc" -ne 0 ]]; then
    CANARY_FAILED=1
  fi
  if [[ "$CANARY_FAILED" == "1" && "$KEEP_ON_FAIL" == "1" ]]; then
    warn "--keep-on-fail set and canary failed; preserving projects for inspection in ${WORK_DIR}"
    exit 1
  fi

  log "Phase 4: Strict reverse-order teardown"
  local teardown_sh_ok=1
  if gcloud projects describe "$HUB_PROJECT" >/dev/null 2>&1; then
    info "Running real scripts/teardown.sh --delete-all --yes"
    if ! bash "${ROOT_DIR}/scripts/teardown.sh" \
        --project "$HUB_PROJECT" \
        --managed-projects "${SPOKE_A},${SPOKE_B}" \
        --org-id "$ORG_ID" \
        --region "$REGION" \
        --service-name "$SERVICE_NAME" \
        --delete-all \
        --yes; then
      warn "scripts/teardown.sh returned non-zero; marking Gate-6 failure and refusing blind hub deletion"
      teardown_sh_ok=0
      CANARY_FAILED=1
    fi
  fi

  if [[ "$WEBHOOK_RECEIVER_DEPLOYED" == "1" ]]; then
    info "Deleting ephemeral webhook receiver ${WEBHOOK_SVC_NAME}"
    gcloud run services delete "$WEBHOOK_SVC_NAME" --project="$HUB_PROJECT" --region="$REGION" --quiet >/dev/null 2>&1 || true
  fi
  if [[ "$WEBHOOK_SA_CREATED" == "1" ]]; then
    info "Deleting ephemeral webhook receiver SA ${WEBHOOK_SA}"
    gcloud iam service-accounts delete "$WEBHOOK_SA" --project="$HUB_PROJECT" --quiet >/dev/null 2>&1 || true
  fi

  info "Deleting seeded external IAM Deny policy ${EXTERNAL_DENY_ID} on ${SPOKE_A}"
  local sp_num enc_ap del_out
  sp_num="$(gcloud projects describe "$SPOKE_A" --format='value(projectNumber)' 2>/dev/null || true)"
  if [[ -n "$sp_num" ]]; then
    enc_ap="cloudresourcemanager.googleapis.com%2Fprojects%2F${sp_num}"
    del_out="$(mktemp "${WORK_DIR}/ext-del-lro.XXXXXX")"
    if curl_auth_json "DELETE" \
        "https://iam.googleapis.com/v2/policies/${enc_ap}/denypolicies/${EXTERNAL_DENY_ID}" \
        "$SPOKE_A" "" "$del_out" >/dev/null 2>&1; then
      poll_iam_v2_lro "$del_out" "$SPOKE_A" 120 >/dev/null 2>&1 || true
    fi
    rm -f "$del_out"
  fi

  info "Removing canary test SA bindings BEFORE deleting ${CANARY_SA}"
  for pid in "$SPOKE_B" "$SPOKE_A" "$HUB_PROJECT"; do
    gcloud projects remove-iam-policy-binding "$pid" \
      --member="serviceAccount:${CANARY_SA}" --role="roles/aiplatform.user" \
      --condition=None --quiet >/dev/null 2>&1 || true
  done
  gcloud iam service-accounts delete "$CANARY_SA" --project="$HUB_PROJECT" --quiet >/dev/null 2>&1 || true

  # Gate-6 safety invariant: NEVER delete canary projects if teardown.sh failed OR any test-project SA org
  # IAM binding still exists (deleting a project with active org bindings creates permanent tombstones!).
  local org_sa_rc=0
  org_has_canary_sa_bindings || org_sa_rc=$?
  if [[ "$teardown_sh_ok" != "1" || "$org_sa_rc" -ne 0 ]]; then
    warn "ABORTING canary project deletion (teardown_sh_ok=${teardown_sh_ok}, org_sa_check_rc=${org_sa_rc}) to guarantee ZERO deleted:serviceAccount: tombstones"
    CANARY_FAILED=1
  else
    # Strict reverse order of creation: Spoke B -> Spoke A -> Hub
    for pid in "$SPOKE_B" "$SPOKE_A" "$HUB_PROJECT"; do
      if gcloud projects describe "$pid" >/dev/null 2>&1; then
        info "Deleting canary project ${pid}"
        if ! gcloud projects delete "$pid" --quiet >/dev/null 2>&1; then
          warn "failed to delete project ${pid}"
          CANARY_FAILED=1
        fi
      fi
    done
  fi

  if [[ -f "${PRE_SNAPSHOT:-}" ]]; then
    log "Phase 5: Capturing post_snapshot.json and proving cleanup invariants"
    if ! capture_snapshot "$POST_SNAPSHOT"; then
      warn "Failed to capture post_snapshot.json!"
      CANARY_FAILED=1
    elif ! python3 - "$PRE_SNAPSHOT" "$POST_SNAPSHOT" "$HUB_PROJECT" "$SPOKE_A" "$SPOKE_B" <<'PY'
import json, sys

pre = json.load(open(sys.argv[1], encoding="utf-8"))
post = json.load(open(sys.argv[2], encoding="utf-8"))
created = set(sys.argv[3:6])
sa_suffixes = tuple("@%s.iam.gserviceaccount.com" % p for p in sys.argv[3:6])

test_leftovers = sorted(created & set(post.get("prefix_active_projects") or []))
pre_existing_projects = set(pre.get("prefix_active_projects") or []) - created
post_existing_projects = set(post.get("prefix_active_projects") or []) - created
pre_existing_mutations = []
if pre_existing_projects != post_existing_projects:
    pre_existing_mutations.append({
        "field": "prefix_active_projects",
        "before": sorted(pre_existing_projects),
        "after": sorted(post_existing_projects),
    })
if pre.get("org_deny_policies") != post.get("org_deny_policies"):
    pre_existing_mutations.append({
        "field": "org_deny_policies",
        "before": pre.get("org_deny_policies"),
        "after": post.get("org_deny_policies"),
    })
if pre.get("org_iam_bindings") != post.get("org_iam_bindings"):
    pre_existing_mutations.append({
        "field": "org_iam_bindings",
        "before_count": len(pre.get("org_iam_bindings") or []),
        "after_count": len(post.get("org_iam_bindings") or []),
    })
lingering_test_sa_org_bindings = []
for b in (post.get("org_iam_bindings") or []):
    role = b[0] if isinstance(b, list) and len(b) > 0 else ""
    members = b[1] if isinstance(b, list) and len(b) > 1 and isinstance(b[1], list) else []
    for m in members:
        if isinstance(m, str) and any(s in m for s in sa_suffixes):
            lingering_test_sa_org_bindings.append({"role": role, "member": m})
new_tombstones = sorted(set(post.get("deleted_sa_tombstones") or []) - set(pre.get("deleted_sa_tombstones") or []))

result = {
    "test_leftovers": test_leftovers,
    "pre_existing_mutations": pre_existing_mutations,
    "lingering_test_sa_org_bindings": lingering_test_sa_org_bindings,
    "new_deleted_sa_tombstones": len(new_tombstones),
    "new_tombstone_members": new_tombstones,
}
print(json.dumps(result, indent=2, sort_keys=True))
if test_leftovers or pre_existing_mutations or lingering_test_sa_org_bindings or new_tombstones:
    sys.exit(1)
PY
    then
      warn "Cleanup invariant verification FAILED!"
      CANARY_FAILED=1
    else
      info "Cleanup invariants PROVEN: test_leftovers==[], pre_existing_mutations==[], lingering_test_sa_org_bindings==[], new_deleted_sa_tombstones==0"
    fi
  else
    warn "PRE_SNAPSHOT missing (${PRE_SNAPSHOT:-unset}); skipping Phase 5 diff"
    CANARY_FAILED=1
  fi

  [[ "$CANARY_FAILED" == "0" ]] || exit 1
}

# ---------------------------------------------------------------------------
# Phase 0: Immutable Pre-Snapshot (registered BEFORE trap so Phase 5 always has PRE_SNAPSHOT)
# ---------------------------------------------------------------------------

log "Phase 0: Capturing immutable pre_snapshot.json (${PRE_SNAPSHOT})"
capture_snapshot "$PRE_SNAPSHOT"
chmod 444 "$PRE_SNAPSHOT"

trap teardown_all EXIT

# ---------------------------------------------------------------------------
# Phase 1: Blank Hub + Spoke A + Spoke B Provisioning (append-before-create)
# ---------------------------------------------------------------------------

log "Phase 1: Provisioning fresh blank projects (${HUB_PROJECT}, ${SPOKE_A}, ${SPOKE_B})"
PARENT_FLAG=(--organization="$ORG_ID")
if [[ -n "$FOLDER_ID" ]]; then
  PARENT_FLAG=(--folder="$FOLDER_ID")
fi

for pid in "$HUB_PROJECT" "$SPOKE_A" "$SPOKE_B"; do
  append_manifest "project" "$pid" "{\"region\":\"${REGION}\"}"
  gcloud projects create "$pid" "${PARENT_FLAG[@]}" --name="Caps Canary ${pid}" --quiet
  gcloud billing projects link "$pid" --billing-account="$BILLING_ACCOUNT" --quiet
  gcloud services enable aiplatform.googleapis.com iam.googleapis.com iamcredentials.googleapis.com \
    logging.googleapis.com cloudresourcemanager.googleapis.com serviceusage.googleapis.com \
    --project="$pid" --quiet
done

append_manifest "service_account" "$CANARY_SA" "{\"project\":\"${HUB_PROJECT}\"}"
retry_api_propagation "create canary SA ${CANARY_SA}" \
  gcloud iam service-accounts create "$CANARY_SA_ID" \
    --project="$HUB_PROJECT" --display-name="Caps Canary Probe Identity" --quiet
for pid in "$HUB_PROJECT" "$SPOKE_A" "$SPOKE_B"; do
  retry_api_propagation "grant roles/aiplatform.user on ${pid}" \
    gcloud projects add-iam-policy-binding "$pid" \
      --member="serviceAccount:${CANARY_SA}" --role="roles/aiplatform.user" \
      --condition=None --quiet >/dev/null
done
retry_api_propagation "grant roles/iam.serviceAccountTokenCreator on ${CANARY_SA}" \
  gcloud iam service-accounts add-iam-policy-binding "$CANARY_SA" --project="$HUB_PROJECT" \
    --member="user:${ACTIVE_ACCOUNT}" --role="roles/iam.serviceAccountTokenCreator" --quiet >/dev/null

# Seed pre-existing external customer IAM Deny policy on Spoke A BEFORE install.sh runs
SPOKE_A_NUM="$(gcloud projects describe "$SPOKE_A" --format='value(projectNumber)')"
append_manifest "external_deny_policy" "$EXTERNAL_DENY_ID" "{\"project\":\"${SPOKE_A}\",\"project_number\":\"${SPOKE_A_NUM}\"}"
ENC_SPOKE_A_AP="cloudresourcemanager.googleapis.com%2Fprojects%2F${SPOKE_A_NUM}"
EXT_BODY_FILE="$(mktemp "${WORK_DIR}/ext-deny-body.XXXXXX")"
EXT_LRO_FILE="$(mktemp "${WORK_DIR}/ext-deny-lro.XXXXXX")"
cat > "$EXT_BODY_FILE" <<'JSON'
{"displayName":"Canary Pre-Existing Customer Guard","rules":[{"description":"Pre-existing customer rule","denyRule":{"deniedPrincipals":["principalSet://goog/public:all"],"deniedPermissions":["iam.googleapis.com/serviceAccountKeys.create"]}}]}
JSON
retry_api_propagation "create external IAM Deny ${EXTERNAL_DENY_ID} on ${SPOKE_A}" \
  curl_auth_json "POST" \
    "https://iam.googleapis.com/v2/policies/${ENC_SPOKE_A_AP}/denypolicies?policyId=${EXTERNAL_DENY_ID}" \
    "$SPOKE_A" "$EXT_BODY_FILE" "$EXT_LRO_FILE"
poll_iam_v2_lro "$EXT_LRO_FILE" "$SPOKE_A" 180
rm -f "$EXT_BODY_FILE" "$EXT_LRO_FILE"
retry_api_propagation "read seeded external IAM Deny ${EXTERNAL_DENY_ID} on ${SPOKE_A}" \
  curl_auth_json "GET" \
    "https://iam.googleapis.com/v2/policies/${ENC_SPOKE_A_AP}/denypolicies/${EXTERNAL_DENY_ID}" \
    "$SPOKE_A" "" "$EXT_POLICY_SNAPSHOT"

# ---------------------------------------------------------------------------
# Phase 2: Real Installer Execution (scripts/install.sh -> prepare.sh + deploy.sh)
# ---------------------------------------------------------------------------

log "Phase 2: Running real scripts/install.sh on ${HUB_PROJECT} -> ${SPOKE_A}, ${SPOKE_B}"
SERVICE_ACCOUNT_SUBJECTS=true \
  INSTALL_GUIDE_REPORT_DIR="$WORK_DIR" \
  bash "${ROOT_DIR}/scripts/install.sh" \
    --project "$HUB_PROJECT" \
    --managed-projects "${SPOKE_A},${SPOKE_B}" \
    --org-id "$ORG_ID" \
    --region "$REGION" \
    --service-name "$SERVICE_NAME" \
    --grant-org-roles \
    --enable-data-access-logs \
    --mode auto

API_URL="$(gcloud run services describe "$SERVICE_NAME" --project="$HUB_PROJECT" --region="$REGION" --format='value(status.url)')"
[[ -n "$API_URL" ]] || die "failed to resolve deployed Cloud Run URL for ${SERVICE_NAME}"
ADMIN_KEY="$(gcloud secrets versions access latest --secret="${SERVICE_NAME}-bootstrap-key" --project="$HUB_PROJECT")"
[[ -n "$ADMIN_KEY" ]] || die "failed to read bootstrap admin key secret"

# ---------------------------------------------------------------------------
# Phase 2b: Optional Ephemeral Signed HTTPS Webhook Receiver (inside Hub)
# ---------------------------------------------------------------------------

WEBHOOK_PROBE_TOKEN=""
if [[ -z "$WEBHOOK_URL" ]]; then
  log "Phase 2b: Deploying ephemeral HTTPS webhook HMAC verifier (${WEBHOOK_SVC_NAME}) in ${HUB_PROJECT}"
  WEBHOOK_PROBE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  RX_DIR="${WORK_DIR}/webhook_rx"
  mkdir -p "$RX_DIR"
  cat > "${RX_DIR}/app.py" <<'PYAPP'
import http.server, json, os

PROBE_TOKEN = os.environ.get("PROBE_TOKEN", "")
LAST = {}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(n).decode("utf-8", errors="replace")
        LAST.clear()
        LAST.update({
            "signature": self.headers.get("X-Signature-256", ""),
            "timestamp": self.headers.get("X-Webhook-Timestamp", ""),
            "event": self.headers.get("X-Webhook-Event", ""),
            "webhook_id": self.headers.get("X-Webhook-Id", ""),
            "raw_body": raw,
        })
        out = b'{"received":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        if self.headers.get("X-Probe-Token") != PROBE_TOKEN:
            self.send_response(403)
            self.end_headers()
            return
        out = json.dumps(LAST).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, fmt, *args):
        return

if __name__ == "__main__":
    http.server.HTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
PYAPP
  cat > "${RX_DIR}/Dockerfile" <<'DOCKER'
FROM python:3.12-slim
WORKDIR /app
COPY app.py /app/app.py
CMD ["python3", "/app/app.py"]
DOCKER

  # Dedicated runtime service account (never default Compute SA, honoring iam.automaticIamGrantsForDefaultServiceAccounts)
  append_manifest "service_account" "$WEBHOOK_SA" "{\"project\":\"${HUB_PROJECT}\"}"
  retry_api_propagation "create webhook receiver SA ${WEBHOOK_SA}" \
    gcloud iam service-accounts create "$WEBHOOK_SA_ID" \
      --project="$HUB_PROJECT" --display-name="Caps Canary Webhook Receiver" --quiet
  WEBHOOK_SA_CREATED=1

  # Build image with the installer's least-privilege Cloud Build SA (ai-usage-caps-build@HUB) into AR repo ai-usage-caps
  BUILD_SA="ai-usage-caps-build@${HUB_PROJECT}.iam.gserviceaccount.com"
  BUILD_BUCKET="$(canary_bucket_name "$HUB_PROJECT" "${SERVICE_NAME}-build")"
  RX_IMAGE="${REGION}-docker.pkg.dev/${HUB_PROJECT}/ai-usage-caps/${WEBHOOK_SVC_NAME}:latest"
  RX_CB_YAML="${WORK_DIR}/webhook_rx_cloudbuild.yaml"
  cat > "$RX_CB_YAML" <<YAML
steps:
- name: gcr.io/cloud-builders/docker
  args: ["build", "-t", "${RX_IMAGE}", "."]
images: ["${RX_IMAGE}"]
serviceAccount: "projects/${HUB_PROJECT}/serviceAccounts/${BUILD_SA}"
options:
  logging: CLOUD_LOGGING_ONLY
YAML
  retry_api_propagation "build ephemeral webhook receiver image ${RX_IMAGE}" \
    gcloud builds submit "$RX_DIR" \
      --config="$RX_CB_YAML" \
      --gcs-source-staging-dir="gs://${BUILD_BUCKET}/webhook-rx-source" \
      --project="$HUB_PROJECT" --region="$REGION" --quiet >/dev/null
  rm -f "$RX_CB_YAML"

  # Pass PROBE_TOKEN via 0600 env-vars file (never CLI argv) and pin --min-instances=1 --max-instances=1
  RX_ENV_FILE="$(mktemp "${WORK_DIR}/webhook-rx-env.XXXXXX.yaml")"
  chmod 600 "$RX_ENV_FILE"
  printf 'PROBE_TOKEN: "%s"\n' "$WEBHOOK_PROBE_TOKEN" > "$RX_ENV_FILE"
  append_manifest "cloud_run_service" "$WEBHOOK_SVC_NAME" "{\"project\":\"${HUB_PROJECT}\",\"region\":\"${REGION}\"}"
  WEBHOOK_RECEIVER_DEPLOYED=1
  if ! gcloud run deploy "$WEBHOOK_SVC_NAME" --image="$RX_IMAGE" --project="$HUB_PROJECT" --region="$REGION" \
      --service-account="$WEBHOOK_SA" --min-instances=1 --max-instances=1 \
      --env-vars-file="$RX_ENV_FILE" --allow-unauthenticated --quiet >/dev/null 2>&1; then
    gcloud run deploy "$WEBHOOK_SVC_NAME" --image="$RX_IMAGE" --project="$HUB_PROJECT" --region="$REGION" \
      --service-account="$WEBHOOK_SA" --min-instances=1 --max-instances=1 \
      --env-vars-file="$RX_ENV_FILE" --no-invoker-iam-check --quiet >/dev/null
  fi
  rm -f "$RX_ENV_FILE"

  # Explicitly verify allUsers run.invoker binding (matching scripts/deploy.sh): gcloud run deploy --allow-unauthenticated
  # exits 0 even when domain restricted sharing refuses allUsers, leaving the service returning 403 unless updated!
  if ! gcloud run services get-iam-policy "$WEBHOOK_SVC_NAME" --project="$HUB_PROJECT" --region="$REGION" \
       --flatten='bindings[].members' --filter='bindings.role=roles/run.invoker' \
       --format='value(bindings.members)' 2>/dev/null | tr ';,' '\n\n' | grep -Fqx 'allUsers'; then
    info "allUsers run.invoker was refused on ${WEBHOOK_SVC_NAME}; applying --no-invoker-iam-check fallback"
    gcloud run services update "$WEBHOOK_SVC_NAME" --project="$HUB_PROJECT" --region="$REGION" \
      --no-invoker-iam-check --quiet >/dev/null
  fi

  RX_URL="$(gcloud run services describe "$WEBHOOK_SVC_NAME" --project="$HUB_PROJECT" --region="$REGION" --format='value(status.url)')"
  WEBHOOK_URL="${RX_URL%/}/hook"
fi

# ---------------------------------------------------------------------------
# Phase 3: Live Verification Matrix (secrets passed via environment, NEVER CLI argv)
# ---------------------------------------------------------------------------

log "Phase 3: Executing live verification matrix against ${API_URL}"
CANARY_ADMIN_KEY="$ADMIN_KEY" \
CANARY_WEBHOOK_PROBE_TOKEN="$WEBHOOK_PROBE_TOKEN" \
python3 - "$API_URL" "$HUB_PROJECT" "$SPOKE_A" "$SPOKE_B" \
  "$CANARY_SA" "$MODEL" "$LOCATION" "$EXT_POLICY_SNAPSHOT" "$ENC_SPOKE_A_AP" \
  "$EXTERNAL_DENY_ID" "$WEBHOOK_URL" "$REPORT_JSON" <<'PY'
import datetime as dt
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

(api_url, hub_proj, spoke_a, spoke_b, canary_sa, model, location,
 ext_snap_path, enc_spoke_a_ap, ext_deny_id, webhook_url, report_path) = sys.argv[1:13]

admin_key = os.environ["CANARY_ADMIN_KEY"]
webhook_probe_token = os.environ.get("CANARY_WEBHOOK_PROBE_TOKEN", "")

HEADER_USER = "x-goog-agent-platform-observability-label-user"
results = []

def record(name, ok, detail=""):
    results.append({"check": name, "ok": bool(ok), "detail": detail})
    print("  [%s] %s %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)
    if not ok:
        raise RuntimeError("Canary check failed: %s (%s)" % (name, detail))

def api(method, path, body=None, auth_key=admin_key):
    hdrs = {"Content-Type": "application/json"}
    if auth_key:
        hdrs["Authorization"] = "Bearer " + auth_key
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(api_url.rstrip("/") + path, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            return err.code, json.loads(raw or "{}")
        except ValueError:
            return err.code, {"raw": raw[:400]}

def sa_token():
    last_err = None
    for attempt in range(4):
        try:
            out = subprocess.run(
                ["gcloud", "auth", "print-access-token", "--impersonate-service-account=" + canary_sa],
                capture_output=True, text=True, check=True, timeout=60,
            )
            lines = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
            if lines:
                return lines[-1]
            last_err = RuntimeError("empty impersonation token output")
        except (subprocess.SubprocessError, OSError) as err:
            last_err = err
        time.sleep(min(5 * (attempt + 1), 15))
    raise RuntimeError("sa_token impersonation failed after retries: %s" % last_err)

def call_model(project_id):
    host = "aiplatform.googleapis.com" if location == "global" else "%s-aiplatform.googleapis.com" % location
    url = "https://%s/v1/projects/%s/locations/%s/publishers/google/models/%s:generateContent" % (
        host, project_id, location, model,
    )
    payload = {
        "contents": [{"role": "user", "parts": [{"text": "Reply with OK"}]}],
        "generationConfig": {"maxOutputTokens": 8},
    }
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST", headers={
        "Authorization": "Bearer " + sa_token(),
        "X-Goog-User-Project": project_id,
        "Content-Type": "application/json",
        HEADER_USER: canary_sa,
    })
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            resp.read()
            return resp.status
    except urllib.error.HTTPError as err:
        return err.code

def poll_model(project_id, want_code, timeout_s=360):
    t0 = time.time()
    last = 0
    last_err = ""
    while time.time() - t0 < timeout_s:
        try:
            last = call_model(project_id)
            last_err = ""
        except (RuntimeError, urllib.error.URLError, TimeoutError, OSError) as err:
            last = 0
            last_err = str(err)[:160]
        if last == want_code:
            return True, round(time.time() - t0, 1), last
        time.sleep(15)
    detail = "%s (%s)" % (last, last_err) if last_err else str(last)
    return False, round(time.time() - t0, 1), detail

def poll_project_cap_policy_removed(project_id, timeout_s=240):
    t0 = time.time()
    last_state = None
    while time.time() - t0 < timeout_s:
        st, body = api("GET", "/v1/caps/projects?fresh=true")
        if st == 200:
            row = next((r for r in (body.get("data") or []) if r.get("project_id") == project_id), None)
            iam_cap = (row or {}).get("iam_deny_cap") or {}
            last_state = (iam_cap.get("state"), iam_cap.get("policy_exists"), iam_cap.get("enforcement_status"))
            if iam_cap.get("policy_exists") is False:
                return True, round(time.time() - t0, 1), last_state
        time.sleep(10)
    return False, round(time.time() - t0, 1), last_state

# 3.1 /v1/health (unauth + authenticated)
st_pub, h_pub = api("GET", "/v1/health", auth_key=None)
record("health.unauthenticated", st_pub == 200 and "storage" not in h_pub, "status=%s" % st_pub)
st_auth, h_auth = api("GET", "/v1/health")
record("health.authenticated_blocking_layers_capability",
       st_auth == 200 and "blocking_layers" in (h_auth.get("capabilities") or []),
       "version=%s" % h_auth.get("version"))

# 3.2 /v1/admin/readiness
st_rd, rd = api("POST", "/v1/admin/readiness/run", {})
record("admin.readiness", st_rd == 200 and rd.get("overall") != "blocked",
       "overall=%s" % rd.get("overall"))

# 3.3 Real gemini-helium baseline 200 on Spoke A
ok_200, dt_200, code_200 = poll_model(spoke_a, 200, timeout_s=180)
record("model.baseline_200", ok_200, "model=%s http=%s elapsed=%ss" % (model, code_200, dt_200))

# 3.4 Multi-layer blocking_layers: Group C block + Spoke A Project Hard Cap
enc_sa = urllib.parse.quote(canary_sa, safe="@")
st_gc, _ = api("POST", "/v1/groups", {"id": "canary-grp-c", "name": "Canary Group C", "members": [canary_sa]})
record("group.create", st_gc in (200, 201), "status=%s" % st_gc)
st_gb, _ = api("POST", "/v1/groups/canary-grp-c/block", {
    "services": ["gemini_platform"],
    "reason": "Canary Group C block",
    "service_account_action": "block",
    "confirm_service_account_impact": True,
})
record("group.block", st_gb == 200, "status=%s" % st_gb)

# Wait for baseline log ingestion then enforce Spoke A hard cap
time.sleep(20)
st_pc, _ = api("PUT", "/v1/caps/projects/%s" % spoke_a, {
    "amount": 0.0,
    "currency": "USD",
    "action": "hard_cap",
    "service_accounts": "block",
    "services": ["gemini_platform"],
    "apply": True,
    "confirm_service_account_impact": True,
})
record("project_cap.enforce_spoke_a", st_pc == 200, "status=%s" % st_pc)

st_u2, u2 = api("GET", "/v1/caps/users/%s?fresh=true" % enc_sa)
st_l2, l2 = api("GET", "/v1/caps/users?fresh=true")
list_row = next((r for r in (l2.get("data") or []) if r.get("email") == canary_sa), None)
st_q2a, q2a = api("GET", "/v1/users/%s/quota-status?project=%s&fresh=true" % (enc_sa, spoke_a))
st_q2b, q2b = api("GET", "/v1/users/%s/quota-status?project=%s&fresh=true" % (enc_sa, spoke_b))

record("blocking_layers.two_layers",
       st_u2 == 200 and st_q2a == 200
       and u2.get("blocking_layer_count") == 2 and u2.get("multi_layer_blocked") is True
       and q2a.get("blocking_layer_count") == 2 and q2a.get("multi_layer_blocked") is True,
       "layers=%s" % [l.get("layer") for l in (u2.get("blocking_layers") or [])])
record("blocking_layers.list_users_parity",
       st_l2 == 200 and isinstance(list_row, dict)
       and list_row.get("blocking_layer_count") == 2 and list_row.get("multi_layer_blocked") is True
       and list_row.get("blocking_layers") == u2.get("blocking_layers"),
       "list_layers=%s" % [l.get("layer") for l in ((list_row or {}).get("blocking_layers") or [])])
record("blocking_layers.spoke_b_isolation",
       st_q2b == 200 and q2b.get("blocking_layer_count") == 1 and q2b.get("multi_layer_blocked") is False
       and (q2b.get("blocking_layers") or [{}])[0].get("layer") == "group_block",
       "spoke_b_layers=%s" % [l.get("layer") for l in (q2b.get("blocking_layers") or [])])

ok_403, dt_403, code_403 = poll_model(spoke_a, 403, timeout_s=360)
record("model.enforced_403", ok_403, "model=%s http=%s elapsed=%ss" % (model, code_403, dt_403))

# 3.5 Lift Spoke A hard cap -> wait for Enforcer Job IAM Deny removal + propagation -> 1 layer remains, still 403
st_lf, _ = api("POST", "/v1/caps/projects/%s/lift" % spoke_a, {"reason": "canary lift"})
record("project_cap.lift_spoke_a", st_lf == 200, "status=%s" % st_lf)
ok_rm, dt_rm, rm_state = poll_project_cap_policy_removed(spoke_a, timeout_s=240)
record("project_cap.iam_deny_removed", ok_rm, "state=%s elapsed=%ss" % (rm_state, dt_rm))
st_u1, u1 = api("GET", "/v1/caps/users/%s?fresh=true" % enc_sa)
record("blocking_layers.one_layer_after_lift",
       st_u1 == 200 and u1.get("blocking_layer_count") == 1 and u1.get("multi_layer_blocked") is False
       and (u1.get("blocking_layers") or [{}])[0].get("layer") == "group_block",
       "layers=%s" % [l.get("layer") for l in (u1.get("blocking_layers") or [])])
# Allow IAM Deny removal propagation settle, then verify group_block ALONE still holds HTTP 403
time.sleep(60)
ok_still_403, dt_s403, code_still_403 = poll_model(spoke_a, 403, timeout_s=120)
record("model.still_403_under_group_block", ok_still_403,
       "http=%s elapsed=%ss" % (code_still_403, dt_s403))

# 3.6 Unblock Group C -> 0 layers, model returns to 200
st_gu, _ = api("POST", "/v1/groups/canary-grp-c/unblock", {"reason": "canary unblock"})
record("group.unblock", st_gu == 200, "status=%s" % st_gu)
st_u0, u0 = api("GET", "/v1/caps/users/%s?fresh=true" % enc_sa)
record("blocking_layers.zero_layers_after_unblock",
       st_u0 == 200 and u0.get("blocking_layers") == [] and u0.get("blocking_layer_count") == 0
       and u0.get("multi_layer_blocked") is False,
       "count=%s" % u0.get("blocking_layer_count"))
ok_back, dt_back, code_back = poll_model(spoke_a, 200, timeout_s=360)
record("model.restored_200", ok_back, "model=%s http=%s elapsed=%ss" % (model, code_back, dt_back))

# 3.7 Signed HTTPS webhooks + HMAC-SHA256 signature verification
st_wh, wh = api("POST", "/v1/admin/webhooks", {
    "name": "canary-signed-hook",
    "url": webhook_url,
    "events": ["user.blocked", "user.unblocked", "project_cap.enforced", "project_cap.lifted"],
})
record("webhooks.create_signed", st_wh == 201 and bool(wh.get("secret")), "id=%s" % wh.get("id"))
st_wt, wt = api("POST", "/v1/admin/webhooks/%s/test" % wh["id"], {})
record("webhooks.test_delivery", st_wt == 200 and bool(wt.get("delivered")), "resp=%s" % wt)
if webhook_probe_token:
    rx_last_url = webhook_url.rsplit("/hook", 1)[0] + "/last"
    req_rx = urllib.request.Request(rx_last_url, headers={"X-Probe-Token": webhook_probe_token})
    with urllib.request.urlopen(req_rx, timeout=30) as rx_resp:
        received = json.loads(rx_resp.read().decode("utf-8"))
    ts = str(received.get("timestamp") or "")
    raw_body = str(received.get("raw_body") or "")
    got_sig = str(received.get("signature") or "")
    expected_sig = "sha256=" + hmac.new(
        str(wh["secret"]).encode("utf-8"),
        ("%s.%s" % (ts, raw_body)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    record("webhooks.hmac_sha256_verified", bool(got_sig) and hmac.compare_digest(got_sig, expected_sig),
           "event=%s" % received.get("event"))
api("DELETE", "/v1/admin/webhooks/%s" % wh["id"])

# 3.8 External customer IAM Deny coexistence (byte-for-byte rules & uid match)
op_tok = subprocess.run(["gcloud", "auth", "print-access-token"], capture_output=True, text=True, check=True).stdout.strip()
ext_req = urllib.request.Request(
    "https://iam.googleapis.com/v2/policies/%s/denypolicies/%s" % (enc_spoke_a_ap, ext_deny_id),
    headers={
        "Authorization": "Bearer " + op_tok,
        "X-Goog-User-Project": spoke_a,
    },
)
with urllib.request.urlopen(ext_req, timeout=30) as resp:
    ext_after = json.loads(resp.read().decode("utf-8"))
ext_before = json.load(open(ext_snap_path, encoding="utf-8"))
record("external_deny.byte_for_byte_coexistence",
       ext_before.get("uid") == ext_after.get("uid")
       and ext_before.get("displayName") == ext_after.get("displayName")
       and ext_before.get("rules") == ext_after.get("rules"),
       "policy=%s" % ext_deny_id)

with open(report_path, "w", encoding="utf-8") as fh:
    json.dump({"generated_at": dt.datetime.now(dt.timezone.utc).isoformat(), "checks": results}, fh, indent=2)
PY

log "Live E2E canary verification PASSED; report saved to ${REPORT_JSON}"
