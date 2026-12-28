#!/usr/bin/env bash
# Deploy the hub: Cloud Run API service, Enforcer Job, GCS state bucket, bootstrap key, ONE real-time Pub/Sub topic fed
# by a Log Router sink in EVERY managed project (Antigravity inference_response + Gemini Platform inference_request), Cloud
# Scheduler safety net + daily OIDC pricing sync, and least-privilege grants for the runtime (API) and enforcer service
# accounts on the hub AND every managed project (or at folder/org level), including the one-permission custom role
# gcpAiCapsVertexLoggingReader (aiplatform.endpoints.fetchPublisherModelConfig) for the runtime.
#
# Optional runtime settings are read from the environment (or flags) and passed only when set: ENFORCEMENT_BACKEND
# (default iam_deny), CAP_SCOPE, VERTEX_USER_HEADER_LABEL, METERED_SURFACES, MODEL_VIOLATION_BLOCK_SCOPE,
# MODEL_PUBLISHERS, LONG_CONTEXT_THRESHOLD_TOKENS, PROVISIONED_THROUGHPUT_COST; PRICING_SYNC_SCHEDULE /
# PRICING_SYNC_TIME_ZONE tune the pricing job.
#
# Adapts automatically to the readiness preflight (run first; nothing is created when it reports blockers):
#   domain restricted sharing      -> --no-invoker-iam-check instead of --allow-unauthenticated
#   run.managed.requireInvokerIam  -> keeps the invoker check (allUsers when allowed)
#   run.allowedIngress             -> --ingress=<allowed value>
#   run.allowedVPCEgress           -> --network/--subnet --vpc-egress=all-traffic (needs --vpc-network/--vpc-subnet)
#   Binary Authorization           -> --binary-authorization=<policy>
#   cloudbuild.allowedWorkerPools  -> --worker-pool or local Docker build
#   VPC-SC perimeter (storage/AR/cloudbuild restricted) -> auto-created Cloud Build private pool (unless --worker-pool/--image)
#   VPC-SC perimeter (any used service restricted)       -> auto subnet + Direct VPC egress all-traffic (unless --vpc-network)
set -euo pipefail
export CLOUDSDK_CORE_DISABLE_PROMPTS=1

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/common.sh
source "${ROOT_DIR}/scripts/lib/common.sh"
export INSTALL_GUIDE_REPORT_DIR="${INSTALL_GUIDE_REPORT_DIR:-$PWD}"
guide_init caps deploy "$@"

usage() {
  cat <<HELP
Usage: scripts/deploy.sh --project HUB [--managed-projects A,B] [options]

${COMMON_FLAGS_HELP}
HELP
  exit "${1:-0}"
}

init_defaults
parse_common_args "$@"
finalize_args
check_local_env deploy
[[ "$DRY_RUN" == "1" ]] && guide_mode dry-run
# Upgrade / re-run: keep the managed projects, mode, spend caps, time zone, VPC egress, ... of the running service
# BEFORE preflight so readiness checks evaluate the effective deployment configuration.
load_current_service_env
inherit_service_settings
run_preflight
check_build_path
if [[ -z "$WORKSPACE_TIMEZONE" && "${WORKSPACE_TIMEZONE_EXPLICIT:-0}" != "1" ]]; then
  WORKSPACE_TIMEZONE="$(default_timezone_for_region "$REGION")"
  info "using default time zone ${WORKSPACE_TIMEZONE} for region ${REGION} (pass --timezone to override)"
fi
load_project_arrays
warn_logging_usage_source
guide_ctx managed_projects "$(IFS=,; echo "${MANAGED_ARR[*]+"${MANAGED_ARR[*]}"}")"
detect_org_id
adapt_no_org

PROJECT_NUMBER="${PREFLIGHT_PROJECT_NUMBER:-}"
if [[ -z "$PROJECT_NUMBER" ]]; then
  _pnum_err="$(mktemp "${TMPDIR:-/tmp}/caps-pnum.XXXXXX")"
  PROJECT_NUMBER="$(gcloud projects describe "$HUB" --format='value(projectNumber)' 2>"$_pnum_err" || true)"
  if [[ ! "$PROJECT_NUMBER" =~ ^[0-9]+$ ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      PROJECT_NUMBER="PROJECT_NUMBER"
    else
      _pnum_detail="$(cat "$_pnum_err" 2>/dev/null || true)"
      rm -f "$_pnum_err"
      [[ -n "$_pnum_detail" ]] && printf '%s\n' "$_pnum_detail" >&2
      die "cannot read the project number of ${HUB} ('gcloud projects describe ${HUB}' failed): check the project id and your access, then re-run"
    fi
  fi
  rm -f "$_pnum_err"
  unset _pnum_err _pnum_detail
elif [[ ! "$PROJECT_NUMBER" =~ ^[0-9]+$ ]]; then
  [[ "$DRY_RUN" == "1" ]] && PROJECT_NUMBER="PROJECT_NUMBER" \
    || die "cannot read the project number of ${HUB} ('gcloud projects describe ${HUB}' failed): check the project id and your access, then re-run"
fi
AR_REPO="ai-usage-caps"
# WS2-04 / P1-6: every build gets an immutable version tag instead of the mutable :latest, so the service / Enforcer
# Job revision always names the exact image it runs (traceability and rollback); clean git checkouts use
# <release>-<short-sha> so an idempotent re-run of the exact same commit reuses the existing Artifact Registry image
# unless --rebuild / FORCE_REBUILD=1 is passed. The image digest is recorded in the log and the install report.
APP_VERSION="$(sed -n 's/^__version__ = "\([0-9A-Za-z.+-]*\)"$/\1/p' "${ROOT_DIR}/src/usage_caps_api/__init__.py" 2>/dev/null | head -1)"
check_existing_deployment "${APP_VERSION:-}"
GIT_CLEAN_SHA="$(git_clean_short_sha "$ROOT_DIR")"
if [[ -n "$GIT_CLEAN_SHA" && "${FORCE_REBUILD:-0}" != "1" ]]; then
  IMAGE_TAG="${APP_VERSION:-unknown}-${GIT_CLEAN_SHA}"
else
  IMAGE_TAG="${APP_VERSION:-unknown}-$(date -u +%Y%m%d-%H%M%S)"
fi
IMAGE_TAG="${IMAGE_TAG//+/-}"
IMAGE="${PREBUILT_IMAGE:-${REGION}-docker.pkg.dev/${HUB}/${AR_REPO}/${SERVICE_NAME}:${IMAGE_TAG}}"
IMAGE_DIGEST=""
STATE_BUCKET="$(bucket_name "$HUB" "${SERVICE_NAME}-state")"
ENFORCER_JOB="${SERVICE_NAME}-enforcer"
ENFORCER_JOB_REF="projects/${HUB}/locations/${REGION}/jobs/${ENFORCER_JOB}"
RUN_URL="https://${SERVICE_NAME}-${PROJECT_NUMBER}.${REGION}.run.app"
BOOT_SECRET="${SERVICE_NAME}-bootstrap-key"
SUB_REF="projects/${HUB}/subscriptions/${SUB}"
API_MEMBER="serviceAccount:${API_SA}"
ENFORCER_MEMBER="serviceAccount:${ENFORCER_SA}"

# Least-privilege role sets.
# Viewer roles let GET /v1/admin/readiness check the subnet/router, Pub/Sub, Scheduler and Cloud Run it depends on.
# Cloud Quotas defaults to viewer (opt-in --enable-quota-writes grants roles/cloudquotas.admin); Discovery Engine uses
# the minimal gcpAiCapsDiscoveryEngineConfig custom role instead of a broad predefined editor role.
QUOTA_API_ROLE="roles/cloudquotas.viewer"
[[ "${ENABLE_QUOTA_WRITES:-0}" == "1" ]] && QUOTA_API_ROLE="roles/cloudquotas.admin"
API_HUB_ROLES="roles/browser roles/logging.viewer roles/logging.privateLogViewer roles/logging.logWriter roles/serviceusage.serviceUsageConsumer roles/monitoring.viewer ${QUOTA_API_ROLE} roles/compute.networkViewer roles/pubsub.viewer roles/cloudscheduler.viewer roles/run.viewer"
ENFORCER_HUB_ROLES="roles/browser roles/logging.viewer roles/logging.privateLogViewer roles/logging.logWriter roles/serviceusage.serviceUsageConsumer roles/cloudquotas.viewer roles/monitoring.viewer"
API_MANAGED_ROLES="roles/browser roles/logging.viewer roles/logging.privateLogViewer roles/monitoring.viewer ${QUOTA_API_ROLE} roles/serviceusage.serviceUsageConsumer"
ENFORCER_MANAGED_ROLES="roles/browser roles/logging.viewer roles/logging.privateLogViewer roles/cloudquotas.viewer roles/monitoring.viewer"
if [[ "$USAGE_SOURCE" != "logging" ]]; then
  API_HUB_ROLES="${API_HUB_ROLES} roles/bigquery.dataViewer roles/bigquery.jobUser"
  ENFORCER_HUB_ROLES="${ENFORCER_HUB_ROLES} roles/bigquery.dataViewer roles/bigquery.jobUser"
  if [[ "$DATASET_MODE" == "per_project" ]]; then
    API_MANAGED_ROLES="${API_MANAGED_ROLES} roles/bigquery.dataViewer"
    ENFORCER_MANAGED_ROLES="${ENFORCER_MANAGED_ROLES} roles/bigquery.dataViewer"
  fi
fi

log "1/9 Enabling hub APIs (${HUB})"
HUB_REQUIRED="run.googleapis.com artifactregistry.googleapis.com storage.googleapis.com secretmanager.googleapis.com iam.googleapis.com iamcredentials.googleapis.com cloudresourcemanager.googleapis.com serviceusage.googleapis.com logging.googleapis.com bigquery.googleapis.com orgpolicy.googleapis.com cloudquotas.googleapis.com monitoring.googleapis.com aiplatform.googleapis.com"
HUB_REQUIRED_EFFECTIVE="$HUB_REQUIRED"
if [[ "$USAGE_SOURCE" == "logging" ]]; then
  HUB_REQUIRED_EFFECTIVE=""
  for _api in $HUB_REQUIRED; do
    [[ "$_api" == "bigquery.googleapis.com" ]] && continue
    HUB_REQUIRED_EFFECTIVE="${HUB_REQUIRED_EFFECTIVE:+${HUB_REQUIRED_EFFECTIVE} }${_api}"
  done
fi
HUB_OPTIONAL="cloudbuild.googleapis.com cloudscheduler.googleapis.com cloudbilling.googleapis.com accesscontextmanager.googleapis.com cloudidentity.googleapis.com"
[[ "$REALTIME" == "1" ]] && HUB_OPTIONAL="${HUB_OPTIONAL} pubsub.googleapis.com"
[[ "$SPEND_CAPS" == "true" ]] && HUB_OPTIONAL="${HUB_OPTIONAL} billingbudgets.googleapis.com"
enable_apis "$HUB" "$HUB_REQUIRED_EFFECTIVE" "$HUB_OPTIONAL"
confirm_region_live
use_hub_quota_project
ensure_cmek

log "2/9 Service accounts & hub roles"
probe gcloud iam service-accounts describe "$API_SA" --project="$HUB" || \
  run gcloud iam service-accounts create "$API_SA_ID" --display-name="GCP AI Usage Caps API runtime" --project="$HUB"
probe gcloud iam service-accounts describe "$ENFORCER_SA" --project="$HUB" || \
  run gcloud iam service-accounts create "$ENFORCER_SA_ID" --display-name="GCP AI Usage Caps Enforcer Job" --project="$HUB"
wait_for_sa "$API_SA" "$HUB"
wait_for_sa "$ENFORCER_SA" "$HUB"
for role in $API_HUB_ROLES; do grant_project_role "$HUB" "$API_MEMBER" "$role"; done
for role in $ENFORCER_HUB_ROLES; do grant_project_role "$HUB" "$ENFORCER_MEMBER" "$role"; done
ensure_vertex_reader_role "$HUB" "$API_MEMBER"
ensure_discovery_engine_role "$HUB" "$API_MEMBER"
if [[ "$USAGE_SOURCE" != "logging" && "$DATASET_MODE" == "central" && "$AUDIT_PROJECT" != "$HUB" ]]; then
  grant_project_role "$AUDIT_PROJECT" "$API_MEMBER" "roles/bigquery.dataViewer"
  grant_project_role "$AUDIT_PROJECT" "$ENFORCER_MEMBER" "roles/bigquery.dataViewer"
fi

log "3/9 Managed project roles (${#MANAGED_ARR[@]} project(s)${SCOPE_IDS:+, scope ${SCOPE_TYPE} ${SCOPE_IDS}})"
if [[ "$SCOPE_TYPE" != "projects" && "$GRANT_ORG_ROLES" == "1" ]]; then
  VERTEX_READER_ORG_ROLE=""
  DISCOVERY_ENGINE_ORG_ROLE=""
  [[ -n "$ORG_ID" ]] && ensure_vertex_reader_org_role "$ORG_ID"
  [[ -n "$ORG_ID" ]] && ensure_discovery_engine_org_role "$ORG_ID"
  for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
    for role in $API_MANAGED_ROLES ${VERTEX_READER_ORG_ROLE} ${DISCOVERY_ENGINE_ORG_ROLE}; do
      if [[ "$SCOPE_TYPE" == "folder" ]]; then grant_folder_role "$sid" "$API_MEMBER" "$role"
      else grant_org_role "$sid" "$API_MEMBER" "$role"; fi
    done
    for role in $ENFORCER_MANAGED_ROLES; do
      if [[ "$SCOPE_TYPE" == "folder" ]]; then grant_folder_role "$sid" "$ENFORCER_MEMBER" "$role"
      else grant_org_role "$sid" "$ENFORCER_MEMBER" "$role"; fi
    done
  done
  if [[ -z "$VERTEX_READER_ORG_ROLE" ]]; then
    for pid in ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"}; do ensure_vertex_reader_role "$pid" "$API_MEMBER"; done
  fi
  if [[ -z "$DISCOVERY_ENGINE_ORG_ROLE" ]]; then
    for pid in ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"}; do ensure_discovery_engine_role "$pid" "$API_MEMBER"; done
  fi
else
  for pid in ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"}; do
    for role in $API_MANAGED_ROLES; do grant_project_role "$pid" "$API_MEMBER" "$role"; done
    for role in $ENFORCER_MANAGED_ROLES; do grant_project_role "$pid" "$ENFORCER_MEMBER" "$role"; done
    ensure_vertex_reader_role "$pid" "$API_MEMBER"
    ensure_discovery_engine_role "$pid" "$API_MEMBER"
  done
fi

log "4/9 Organization roles (IAM Deny v2; org policy admin opt-in via --grant-org-policy-admin)"
ORG_ROLES_PENDING=0
ORG_ROLE_PAIRS=("${ENFORCER_MEMBER}|roles/iam.denyAdmin" "${API_MEMBER}|roles/iam.denyReviewer")
if [[ "${GRANT_ORG_POLICY_ADMIN:-0}" == "1" ]]; then
  ORG_ROLE_PAIRS+=("${API_MEMBER}|roles/orgpolicy.policyAdmin")
fi
[[ -n "${DENY_OVERFLOW:-}" ]] && DENY_OVERFLOW="$(_norm_bool "$DENY_OVERFLOW" 2>/dev/null || printf '%s' "$DENY_OVERFLOW")"
OVERFLOW_SETUP_ACTIVE=0
[[ "$ENFORCEMENT_BACKEND" == "iam_deny" && "${DENY_OVERFLOW:-true}" != "false" ]] && OVERFLOW_SETUP_ACTIVE=1
resolve_deny_overflow_tag_key "${ORG_ID:-ORGANIZATION_ID}"
if [[ "$GRANT_ORG_ROLES" == "1" && -n "$ORG_ID" ]]; then
  for pair in "${ORG_ROLE_PAIRS[@]}"; do grant_org_role "$ORG_ID" "${pair%%|*}" "${pair#*|}"; done
  if [[ "$OVERFLOW_SETUP_ACTIVE" == "1" ]]; then
    ensure_deny_overflow_setup "$ORG_ID" "$ENFORCER_MEMBER" "$HUB" "$API_MEMBER"
  fi
elif [[ "$DRY_RUN" == "1" && -z "$ORG_ID" && -z "${PREFLIGHT_OVERALL:-}" ]]; then
  if [[ "$GRANT_ORG_ROLES" == "1" ]]; then
    info "organization ID could not be resolved offline during --dry-run (pass --org-id ID to preview exact ID):"
    for pair in "${ORG_ROLE_PAIRS[@]}"; do grant_org_role "ORGANIZATION_ID" "${pair%%|*}" "${pair#*|}"; done
    if [[ "$OVERFLOW_SETUP_ACTIVE" == "1" ]]; then
      ensure_deny_overflow_setup "ORGANIZATION_ID" "$ENFORCER_MEMBER" "$HUB" "$API_MEMBER"
    fi
  else
    info "organization ID not resolved during --dry-run (pass --org-id ID to preview exact org-role commands)."
  fi
elif [[ -z "$ORG_ID" ]]; then
  info "skipped: ${HUB} has no organization, so Deny Admin / Deny Reviewer / Organization Policy Administrator cannot be"
  info "granted anywhere (enforcement backend: ${ENFORCEMENT_BACKEND})."
elif [[ "$DRY_RUN" != "1" ]] && org_roles_already_granted "$ORG_ID" "${ORG_ROLE_PAIRS[@]}"; then
  info "Deny Admin / Deny Reviewer / Organization Policy Administrator are already granted on organization ${ORG_ID}; nothing to do. [한국어] 차단에 필요한 조직 역할이 이미 있습니다."
else
  ORG_ROLES_PENDING=1
  info "Deny Admin / Deny Reviewer / Organization Policy Administrator can only be granted on an organization."
  info "Have an Organization Admin run (or re-run with --grant-org-roles):"
  for pair in "${ORG_ROLE_PAIRS[@]}"; do
    info "  gcloud organizations add-iam-policy-binding ${ORG_ID:-ORGANIZATION_ID} --member=${pair%%|*} --role=${pair#*|} --condition=None"
  done
  if [[ "$OVERFLOW_SETUP_ACTIVE" == "1" ]]; then
    info "  # more than 2,500 people per project (tag-conditioned overflow to the organization):"
    info "  gcloud resource-manager tags keys create ${DENY_TAG_SHORT} --parent=organizations/${DENY_TAG_ORG}"
    info "  gcloud resource-manager tags keys add-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=${ENFORCER_MEMBER} --role=roles/resourcemanager.tagAdmin"
    info "  gcloud resource-manager tags keys add-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=${ENFORCER_MEMBER} --role=roles/resourcemanager.tagUser"
    info "  gcloud resource-manager tags keys add-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=${API_MEMBER} --role=roles/resourcemanager.tagViewer"
    info "  gcloud iam roles create ${TAG_BINDER_ROLE_ID} --organization=${ORG_ID:-ORGANIZATION_ID} --title=\"GCP AI Caps tag binder\" --permissions=${TAG_BINDER_PERMISSIONS} --stage=GA"
    info "  gcloud organizations add-iam-policy-binding ${ORG_ID:-ORGANIZATION_ID} --member=${ENFORCER_MEMBER} --role=organizations/${ORG_ID:-ORGANIZATION_ID}/roles/${TAG_BINDER_ROLE_ID} --condition=None"
  fi
fi
if [[ "$SPEND_CAPS" == "true" && -n "$BILLING_ACCOUNT" ]]; then
  grant_billing_account_role "$BILLING_ACCOUNT" "$API_MEMBER" "roles/billing.costsManager" || true
  # The spend cap itself is authorized on each capped project (billing.resourcebudgets.configureSpendCap).
  for pid in "${ALL_ARR[@]}"; do ensure_spend_cap_role "$pid" "$API_MEMBER"; done
fi

log "5/9 GCS state bucket & bootstrap Admin API key"
BATCH_LABEL="caps-block-batch-prediction"
_state_bucket_created=0
if ! probe gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="$HUB"; then
  run gcloud storage buckets create "gs://${STATE_BUCKET}" --project="$HUB" --location="$REGION" \
    --uniform-bucket-level-access --public-access-prevention ${CMEK_BUCKET_FLAGS[@]+"${CMEK_BUCKET_FLAGS[@]}"}
  _state_bucket_created=1
  # A new installation also blocks batch prediction for people blocked on Gemini Platform. The label keeps this decision
  # for a later run: one that finishes an interrupted first install, or cannot read the running service. An upgrade of an
  # installation from before 1.9.0 has no label and stays as it is.
  if [[ -z "$CURRENT_SERVICE_ENV" ]]; then
    run gcloud storage buckets update "gs://${STATE_BUCKET}" --update-labels="${BATCH_LABEL}=on" \
      || warn "could not label gs://${STATE_BUCKET}; check block_batch_prediction in GET /v1/caps/policy after the install"
    BLOCK_BATCH_PREDICTION="${BLOCK_BATCH_PREDICTION:-true}"
  fi
elif [[ -z "$BLOCK_BATCH_PREDICTION" && "$(state_bucket_label "$BATCH_LABEL")" == "on" ]]; then
  BLOCK_BATCH_PREDICTION="true"
fi
# Ensure object versioning and noncurrent lifecycle retention on BOTH newly created and pre-existing state buckets:
#   1) age >= 30 days AND >= 500 newer versions for durable state docs (e.g. 5-min user_caps.json -> >= 30d RPO)
#   2) daysSinceNoncurrentTime >= 1 (no version floor) ONLY on <prefix>/rpm_tpm_window_ (trailing underscore) so
#      high-frequency 1.2s per-instance RPM/TPM shards and finished revisions do not accumulate GBs of archived
#      versions while leaving legacy v1.11.1 rpm_tpm_window.json and every other state document untouched.
# On pre-existing buckets, inspect existing lifecycle rules first so customer-defined rules are NEVER silently
# overwritten: upgrade legacy Caps 50-version-only (or prior single-rule 30d/500v) configs, merge alongside non-Delete
# customer rules (such as SetStorageClass), and preserve any customer-defined Delete rule (with or without
# isLive/matchesPrefix) untouched (or fail closed with a warning if unreadable).
_state_prefix="${SETTINGS_GCS_PREFIX:-$(current_service_env SETTINGS_GCS_PREFIX)}"
_state_prefix="${_state_prefix#/}"
_state_prefix="${_state_prefix%/}"
[[ -n "$_state_prefix" ]] || _state_prefix="gcp-ai-usage-caps-api"
_rpm_prefix="${_state_prefix}/rpm_tpm_window_"
_target_state_lc="$(python3 -c 'import json,sys; p=sys.argv[1]; print(json.dumps({"rule":[{"action":{"type":"Delete"},"condition":{"age":30,"numNewerVersions":500,"isLive":False}},{"action":{"type":"Delete"},"condition":{"daysSinceNoncurrentTime":1,"isLive":False,"matchesPrefix":[p]}}]}, separators=(",",":")))' "$_rpm_prefix")"
if [[ "$_state_bucket_created" == "1" ]]; then
  run gcloud storage buckets update "gs://${STATE_BUCKET}" --versioning
  _state_lc="$(mktemp "${TMPDIR:-/tmp}/caps-state-lifecycle.XXXXXX")"
  printf '%s' "$_target_state_lc" >"$_state_lc"
  run_quiet gcloud storage buckets update "gs://${STATE_BUCKET}" --lifecycle-file="$_state_lc" \
    || warn "could not set state bucket lifecycle rules (30d/500v + 1d noncurrent on ${_rpm_prefix}) on gs://${STATE_BUCKET}"
  rm -f "$_state_lc"
  unset _state_lc
else
  run_quiet gcloud storage buckets update "gs://${STATE_BUCKET}" --versioning \
    || warn "could not verify/enable object versioning on pre-existing bucket gs://${STATE_BUCKET}"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] inspect lifecycle rules on pre-existing gs://${STATE_BUCKET} and apply/merge 30-day / 500-version + 1-day ${_rpm_prefix} noncurrent rules (preserving customer rules)"
  else
    _lc_desc=""
    _lc_desc_rc=0
    # gcloud storage buckets describe names the field `lifecycle_config` (not `lifecycle`); `--format=json` returns a
    # JSON object even when no lifecycle rules exist (whereas `--format='json(lifecycle_config)'` prints `null`).
    _lc_desc="$(gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="$HUB" --format=json </dev/null 2>/dev/null)" || _lc_desc_rc=$?
    if [[ $_lc_desc_rc -ne 0 ]]; then
      warn "could not read existing lifecycle rules on pre-existing bucket gs://${STATE_BUCKET}; skipping --lifecycle-file to avoid overwriting customer rules"
    else
      _lc_plan="$(printf '%s' "$_lc_desc" | python3 -c '
import json, sys

rpm_prefix = sys.argv[1]
raw = sys.stdin.read().strip()
if not raw:
    print("UNREADABLE")
    sys.exit(0)
try:
    doc = json.loads(raw)
except Exception:
    print("UNREADABLE")
    sys.exit(0)
if not isinstance(doc, dict):
    print("UNREADABLE")
    sys.exit(0)

if "lifecycle_config" in doc:
    lc = doc.get("lifecycle_config")
elif "lifecycle" in doc:
    lc = doc.get("lifecycle")
else:
    lc = None
if lc is None:
    rules = []
elif isinstance(lc, dict):
    rules = lc.get("rule") or []
else:
    print("UNREADABLE")
    sys.exit(0)
if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
    print("UNREADABLE")
    sys.exit(0)

target_state = {"action": {"type": "Delete"}, "condition": {"age": 30, "numNewerVersions": 500, "isLive": False}}
target_rpm = {"action": {"type": "Delete"}, "condition": {"daysSinceNoncurrentTime": 1, "isLive": False, "matchesPrefix": [rpm_prefix]}}
legacy_50 = {"action": {"type": "Delete"}, "condition": {"numNewerVersions": 50, "isLive": False}}
caps_targets = [target_state, target_rpm]
caps_known = [legacy_50, target_state, target_rpm]

def is_customer_delete(r):
    # Any customer Delete rule (with or without isLive, matchesPrefix, matchesSuffix, etc.) could be overlapped or
    # shortened by adding a bucket-wide 30-day or prefix-scoped Delete rule (omitting isLive matches both live & noncurrent).
    act = r.get("action") or {}
    if not isinstance(act, dict):
        return False
    return str(act.get("type") or "").strip().lower() == "delete"

if not rules:
    print("APPLY\t" + json.dumps({"rule": caps_targets}, separators=(",", ":")))
    sys.exit(0)

if len(rules) == len(caps_targets) and all(t in rules for t in caps_targets):
    print("KEEP_ALREADY")
    sys.exit(0)

non_caps = [r for r in rules if r not in caps_known]
if not non_caps:
    # Only Caps-managed rules exist (e.g. legacy 50v or prior 30d/500v without 1d RPM rule): safe to upgrade.
    print("APPLY\t" + json.dumps({"rule": caps_targets}, separators=(",", ":")))
    sys.exit(0)

if any(is_customer_delete(r) for r in non_caps):
    # Customer defines their own Delete lifecycle policy (bucket-wide or prefix-scoped): never add an overlapping rule.
    print("KEEP_CUSTOMER_RETENTION")
    sys.exit(0)

if all(t in rules for t in caps_targets) and legacy_50 not in rules:
    print("KEEP_ALREADY")
    sys.exit(0)

# Customer has only non-Delete rules (e.g. SetStorageClass, AbortIncompleteMultipartUpload): preserve all and merge.
merged = list(non_caps)
merged.extend(caps_targets)
print("MERGE\t" + json.dumps({"rule": merged}, separators=(",", ":")))
' "$_rpm_prefix" 2>/dev/null || printf 'UNREADABLE')"
      _lc_action="${_lc_plan%%	*}"
      _lc_json=""
      [[ "$_lc_plan" == *$'\t'* ]] && _lc_json="${_lc_plan#*	}"
      case "$_lc_action" in
        APPLY|MERGE)
          _state_lc="$(mktemp "${TMPDIR:-/tmp}/caps-state-lifecycle.XXXXXX")"
          printf '%s' "$_lc_json" >"$_state_lc"
          if run_quiet gcloud storage buckets update "gs://${STATE_BUCKET}" --lifecycle-file="$_state_lc"; then
            [[ "$_lc_action" == "MERGE" ]] && info "merged 30-day / 500-version + 1-day ${_rpm_prefix} noncurrent lifecycle rules with existing customer lifecycle rule(s) on gs://${STATE_BUCKET}"
          else
            warn "could not set state bucket lifecycle rules (30d/500v + 1d noncurrent on ${_rpm_prefix}) on gs://${STATE_BUCKET}"
          fi
          rm -f "$_state_lc"
          unset _state_lc
          ;;
        KEEP_ALREADY)
          info "pre-existing bucket gs://${STATE_BUCKET} already has the 30-day / 500-version and 1-day ${_rpm_prefix} noncurrent lifecycle rules"
          ;;
        KEEP_CUSTOMER_RETENTION)
          warn "pre-existing bucket gs://${STATE_BUCKET} already defines custom Delete lifecycle retention rule(s); preserving existing lifecycle policy unchanged (verify >= 30-day / 500-version RPO for user_caps.json and 1-day noncurrent expiry on ${_rpm_prefix})"
          ;;
        *)
          warn "could not parse existing lifecycle rules on pre-existing bucket gs://${STATE_BUCKET}; skipping --lifecycle-file to avoid overwriting customer rules"
          ;;
      esac
      unset _lc_plan _lc_action _lc_json
    fi
    unset _lc_desc _lc_desc_rc
  fi
fi
unset _target_state_lc _state_bucket_created _state_prefix _rpm_prefix
for member in "$API_MEMBER" "$ENFORCER_MEMBER"; do
  _retry_iam_grant gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" --member="$member" \
    --role="roles/storage.objectAdmin" || die "could not grant ${member} roles/storage.objectAdmin on gs://${STATE_BUCKET}"
  # storage.buckets.get: lets the runtime tell "no object yet" (day one) from "bucket missing" without a 403.
  _retry_iam_grant gcloud storage buckets add-iam-policy-binding "gs://${STATE_BUCKET}" --member="$member" \
    --role="roles/storage.legacyBucketReader" || warn "could not grant ${member} roles/storage.legacyBucketReader on gs://${STATE_BUCKET}"
done
GENERATED_KEY=""
if ! probe gcloud secrets describe "$BOOT_SECRET" --project="$HUB"; then
  if [[ "$DRY_RUN" != "1" ]]; then
    GENERATED_KEY="gcpai_$(python3 -c 'import secrets; print(secrets.token_hex(6) + "_" + secrets.token_urlsafe(32))')"
    REPL_FILE=""
    SECRET_CREATE_FLAGS=(--data-file=- --project="$HUB")
    if [[ -n "$REGION_KMS_KEY" ]]; then
      # CMEK needs a replication policy file (--kms-key-name only applies to automatic replication).
      REPL_FILE="$(mktemp "${TMPDIR:-/tmp}/caps-repl.XXXXXX")"
      printf '{"userManaged":{"replicas":[{"location":"%s","customerManagedEncryption":{"kmsKeyName":"%s"}}]}}' \
        "$REGION" "$REGION_KMS_KEY" >"$REPL_FILE"
      SECRET_CREATE_FLAGS+=(--replication-policy-file="$REPL_FILE")
    else
      SECRET_CREATE_FLAGS+=(--replication-policy=user-managed --locations="$REGION")
    fi
    _sec_attempt=1
    _sec_max="${CAPS_API_PROPAGATION_ATTEMPTS:-4}"
    _sec_delay="${CAPS_API_PROPAGATION_DELAY:-10}"
    _sec_kms_attempt=1
    _sec_kms_max="${CAPS_KMS_PROPAGATION_ATTEMPTS:-6}"
    _sec_kms_delay="${CAPS_KMS_PROPAGATION_DELAY:-10}"
    _sec_err="$(mktemp "${TMPDIR:-/tmp}/caps-secret.XXXXXX")"
    while :; do
      _sec_rc=0
      : >"$_sec_err"
      printf '%s' "$GENERATED_KEY" | gcloud secrets create "$BOOT_SECRET" "${SECRET_CREATE_FLAGS[@]}" \
        >/dev/null 2>"$_sec_err" || _sec_rc=$?
      if [[ $_sec_rc -eq 0 ]]; then
        [[ $_sec_attempt -eq 1 ]] || guide_auto "신규 API 활성화 전파 지연: $((_sec_attempt - 1))회 자동 재시도 후 성공 (gcloud secrets create)"
        [[ $_sec_kms_attempt -eq 1 ]] || guide_auto "CMEK KMS IAM 전파 지연: $((_sec_kms_attempt - 1))회 자동 재시도 후 성공 (gcloud secrets create)"
        break
      fi
      if [[ $_sec_attempt -lt $_sec_max ]] && _is_api_propagation_err "$_sec_err"; then
        warn "transient API propagation error (SERVICE_DISABLED) on 'gcloud secrets create' (attempt ${_sec_attempt}/${_sec_max}); retrying in $((_sec_attempt * _sec_delay))s..."
        sleep $((_sec_attempt * _sec_delay))
        _sec_attempt=$((_sec_attempt + 1))
        continue
      fi
      if [[ $_sec_kms_attempt -lt $_sec_kms_max ]] && _is_kms_propagation_err "$_sec_err"; then
        _sec_wait=$((_sec_kms_attempt * _sec_kms_delay))
        [[ $_sec_wait -gt 60 ]] && _sec_wait=60
        warn "transient KMS IAM propagation error on 'gcloud secrets create' (attempt ${_sec_kms_attempt}/${_sec_kms_max}); retrying in ${_sec_wait}s..."
        sleep "$_sec_wait"
        _sec_kms_attempt=$((_sec_kms_attempt + 1))
        continue
      fi
      [[ -s "$_sec_err" ]] && cat "$_sec_err" >&2
      rm -f "$_sec_err" ${REPL_FILE:+"$REPL_FILE"}
      exit "$_sec_rc"
    done
    unset _sec_kms_attempt _sec_kms_max _sec_kms_delay _sec_wait
    rm -f "$_sec_err" ${REPL_FILE:+"$REPL_FILE"}
    # Never print the key: terminal scrollback, CI logs and screen shares outlive the install.
    info "Bootstrap Admin API key created and stored in Secret Manager '${BOOT_SECRET}' (not printed)"
  else
    echo "[dry-run] create secret $BOOT_SECRET"
  fi
fi
_retry_iam_grant gcloud secrets add-iam-policy-binding "$BOOT_SECRET" --project="$HUB" \
  --member="$API_MEMBER" --role="roles/secretmanager.secretAccessor" \
  || die "could not grant ${API_MEMBER} roles/secretmanager.secretAccessor on ${BOOT_SECRET}"

if [[ -z "$VPC_NETWORK" ]] && vpcsc_needs_vpc_egress; then
  ensure_vpcsc_run_subnet
fi

log "6/9 Container image (${IMAGE})"
REUSED_IMAGE=0
if [[ -n "$PREBUILT_IMAGE" ]]; then
  info "using prebuilt image ${PREBUILT_IMAGE}"
else
  if [[ "${DRY_RUN:-0}" != "1" && -n "$GIT_CLEAN_SHA" && "${FORCE_REBUILD:-0}" != "1" ]]; then
    _existing_digest="$(gcloud artifacts docker images describe "$IMAGE" --format='value(image_summary.digest)' \
      </dev/null 2>/dev/null || true)"
    if [[ "$_existing_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
      IMAGE_DIGEST="$_existing_digest"
      REUSED_IMAGE=1
      info "reusing existing Artifact Registry image ${IMAGE} (digest ${IMAGE_DIGEST}, clean commit ${GIT_CLEAN_SHA}; pass --rebuild to force rebuild)"
    fi
  fi
  if [[ "$REUSED_IMAGE" != "1" ]]; then
    probe gcloud artifacts repositories describe "$AR_REPO" --location="$REGION" --project="$HUB" || \
      run gcloud artifacts repositories create "$AR_REPO" --repository-format=docker --location="$REGION" --project="$HUB" \
        ${CMEK_AR_FLAGS[@]+"${CMEK_AR_FLAGS[@]}"}
    if [[ -z "$WORKER_POOL" ]] && vpcsc_needs_private_pool; then
      ensure_vpcsc_worker_pool
    fi
    if [[ "${PREFLIGHT_DOCKER_BUILD:-0}" == "1" && -z "$WORKER_POOL" ]]; then
      command -v docker >/dev/null || [[ "$DRY_RUN" == "1" ]] || die "Cloud Build default pool is not allowed and Docker is unavailable: pass --worker-pool or --image"
      run gcloud auth configure-docker "${REGION}-docker.pkg.dev" --quiet
      run docker build --platform linux/amd64 -t "$IMAGE" "$ROOT_DIR"
      run docker push "$IMAGE"
    else
      cloud_build_image
    fi
  fi
fi
if [[ -z "$IMAGE_DIGEST" && "${DRY_RUN:-0}" != "1" && "$IMAGE" != *"@sha256:"* ]]; then
  IMAGE_DIGEST="$(gcloud artifacts docker images describe "$IMAGE" --format='value(image_summary.digest)' \
    </dev/null 2>/dev/null || true)"
  [[ "$IMAGE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || IMAGE_DIGEST=""
elif [[ "$IMAGE" == *"@sha256:"* ]]; then
  IMAGE_DIGEST="${IMAGE##*@}"
fi
DEPLOY_IMAGE="$IMAGE"
if [[ "$IMAGE_DIGEST" =~ ^sha256:[0-9a-f]{64}$ && "$IMAGE" != *"@sha256:"* ]]; then
  _img_no_tag="$IMAGE"
  if [[ "${_img_no_tag##*/}" == *:* ]]; then
    _img_no_tag="${_img_no_tag%:*}"
  fi
  DEPLOY_IMAGE="${_img_no_tag}@${IMAGE_DIGEST}"
  unset _img_no_tag
fi
if [[ -n "$IMAGE_DIGEST" ]]; then
  info "image ${IMAGE} (digest ${IMAGE_DIGEST})"
  [[ "$DEPLOY_IMAGE" != "$IMAGE" ]] && info "deploying by immutable digest ${DEPLOY_IMAGE}"
  if [[ "$REUSED_IMAGE" == "1" ]]; then
    guide_auto "container image ${IMAGE} (digest ${IMAGE_DIGEST}) reused for clean commit ${GIT_CLEAN_SHA} and deployed to the service and the Enforcer Job"
  else
    guide_auto "container image ${IMAGE} (digest ${IMAGE_DIGEST}) deployed to the service and the Enforcer Job"
  fi
else
  info "image ${IMAGE}"
fi

PUBSUB_AVAILABLE=1
if [[ "${DRY_RUN:-0}" != "1" && " ${FAILED_OPTIONAL_APIS:-} " == *" ${HUB}:pubsub.googleapis.com "* ]]; then
  PUBSUB_AVAILABLE=0
fi

# Preserve custom PUBLIC_BASE_URL from env or the running service while ensuring RUN_URL stays accepted for
# internal Cloud Scheduler / Pub/Sub OIDC audience verification.
EFFECTIVE_PUBLIC_BASE_URL="${RUN_URL%/}"
if [[ -n "${PUBLIC_BASE_URL:-}" ]]; then
  _pbu_out=""
  _pbu_has_run=0
  _pbu_old_ifs="$IFS"; IFS=','
  for _pbu_item in $PUBLIC_BASE_URL; do
    _pbu_item="$(trim "$_pbu_item")"
    _pbu_item="${_pbu_item%/}"
    [[ -n "$_pbu_item" ]] || continue
    [[ "$_pbu_item" == "${RUN_URL%/}" ]] && _pbu_has_run=1
    [[ ",${_pbu_out}," == *",${_pbu_item},"* ]] || _pbu_out="${_pbu_out:+${_pbu_out},}${_pbu_item}"
  done
  IFS="$_pbu_old_ifs"
  if [[ -n "$_pbu_out" ]]; then
    [[ "$_pbu_has_run" == "1" ]] || _pbu_out="${_pbu_out},${RUN_URL%/}"
    EFFECTIVE_PUBLIC_BASE_URL="$_pbu_out"
  fi
fi

# Edge access adapted to organization policies (computed before ENV_PAIRS so CLOUD_RUN_INVOKER_IAM is accurate).
RUN_FLAGS=()
CLOUD_RUN_INVOKER_IAM_VAL="false"
if [[ "${PREFLIGHT_NO_INVOKER_IAM_CHECK:-0}" == "1" ]]; then
  check_gcloud_run_flag --no-invoker-iam-check
  RUN_FLAGS+=(--no-invoker-iam-check)
elif [[ "${PREFLIGHT_ALLOW_UNAUTHENTICATED:-1}" == "0" ]]; then
  RUN_FLAGS+=(--no-allow-unauthenticated)
  CLOUD_RUN_INVOKER_IAM_VAL="true"
  info "invoker IAM is required and allUsers is not allowed: callers need Google ID tokens with roles/run.invoker"
else
  RUN_FLAGS+=(--allow-unauthenticated)
fi
[[ -n "${PREFLIGHT_INGRESS:-}" ]] && RUN_FLAGS+=("--ingress=${PREFLIGHT_INGRESS}")
[[ -n "${PREFLIGHT_BINAUTHZ:-}" ]] && RUN_FLAGS+=("--binary-authorization=${PREFLIGHT_BINAUTHZ}")
RUN_FLAGS+=(${CMEK_RUN_FLAGS[@]+"${CMEK_RUN_FLAGS[@]}"})

# Env vars use a custom delimiter (^|^) because SCAN_PROJECTS / SCOPE_IDS contain commas.
MANAGED_CSV="$(IFS=,; echo "${MANAGED_ARR[*]+"${MANAGED_ARR[*]}"}")"
EFFECTIVE_SCAN_ALL_PROJECTS="${SCAN_ALL_PROJECTS:-}"
if [[ -z "$EFFECTIVE_SCAN_ALL_PROJECTS" ]]; then
  if [[ "$SCOPE_TYPE" == "projects" && -n "$MANAGED_CSV" ]]; then
    EFFECTIVE_SCAN_ALL_PROJECTS="false"
  else
    EFFECTIVE_SCAN_ALL_PROJECTS="true"
  fi
fi
ENV_PAIRS=(
  "PROJECT_ID=${HUB}" "HUB_REGION=${REGION}" "SERVICE_NAME=${SERVICE_NAME}"
  "AUDIT_DATASET_ID=${DATASET}" "DATASET_MODE=${DATASET_MODE}" "SETTINGS_BUCKET=${STATE_BUCKET}" "PUBLIC_BASE_URL=${EFFECTIVE_PUBLIC_BASE_URL}"
  "RUNTIME_SERVICE_ACCOUNT=${API_SA}" "ENFORCER_SERVICE_ACCOUNT=${ENFORCER_SA}"
  "ENFORCEMENT_BACKEND=${ENFORCEMENT_BACKEND}" "ENFORCEMENT_MODE=${MODE}" "ENFORCEMENT_JOB=${ENFORCER_JOB_REF}"
  "USAGE_SOURCE=${USAGE_SOURCE}" "CLOUD_RUN_INVOKER_IAM=${CLOUD_RUN_INVOKER_IAM_VAL}"
  "DENY_ATTACHMENT=${DENY_ATTACHMENT}" "SPEND_CAPS_ENABLED=${SPEND_CAPS}"
  "MODEL_VIOLATION_ACTION=${MODEL_VIOLATION_ACTION}" "SCAN_ALL_PROJECTS=${EFFECTIVE_SCAN_ALL_PROJECTS}"
)
[[ -n "$MANAGED_CSV" ]] && ENV_PAIRS+=("SCAN_PROJECTS=${MANAGED_CSV}")
[[ "$SCOPE_TYPE" != "projects" ]] && ENV_PAIRS+=("SCOPE_TYPE=${SCOPE_TYPE}" "SCOPE_IDS=${SCOPE_IDS// /}")
[[ -n "$AUDIT_PROJECT" ]] && ENV_PAIRS+=("AUDIT_PROJECT_ID=${AUDIT_PROJECT}")
[[ -n "$ORG_ID" ]] && ENV_PAIRS+=("ORG_ID=${ORG_ID}")
[[ -n "$VPC_NETWORK" ]] && ENV_PAIRS+=("VPC_NETWORK=${VPC_NETWORK}" "VPC_SUBNET=${VPC_SUBNET}" "VPC_EGRESS=${VPC_EGRESS:-all-traffic}")
if [[ "$REALTIME" == "1" && "$PUBSUB_AVAILABLE" == "1" ]]; then
  ENV_PAIRS+=("USAGE_EVENTS_TOPIC=${TOPIC}" "USAGE_EVENTS_SUBSCRIPTION=${SUB_REF}")
elif [[ "$REALTIME" != "1" ]]; then
  ENV_PAIRS+=("REALTIME=false")
else
  # Transient pubsub.googleapis.com failure: emit REALTIME=true so the next upgrade retries instead of
  # permanently latching REALTIME=0 via the legacy-no-realtime fallback.
  ENV_PAIRS+=("REALTIME=true")
fi
[[ -n "$QUOTA_CONTACT_EMAIL" ]] && ENV_PAIRS+=("QUOTA_CONTACT_EMAIL=${QUOTA_CONTACT_EMAIL}")
[[ -n "${REGION_KMS_KEY:-}" ]] && ENV_PAIRS+=("KMS_KEY=${REGION_KMS_KEY}")
[[ "$USAGE_SOURCE" != "logging" && -n "${DATASET_KMS_KEY_EFFECTIVE:-}" ]] && ENV_PAIRS+=("BIGQUERY_KMS_KEY=${DATASET_KMS_KEY_EFFECTIVE}")
[[ -n "$BILLING_ACCOUNT" ]] && ENV_PAIRS+=("BILLING_ACCOUNT_ID=${BILLING_ACCOUNT}")
# A re-run without --timezone keeps the time zone the running service already has (inherit_service_settings);
# fresh installs (or legacy services without WORKSPACE_TIMEZONE) infer a default via default_timezone_for_region.
# Optional v1.2 runtime settings (costs = log token counts x Cloud Billing Catalog SKU prices; no billing export).
for var in CAP_SCOPE VERTEX_USER_HEADER_LABEL METERED_SURFACES MODEL_VIOLATION_BLOCK_SCOPE MODEL_PUBLISHERS \
           LONG_CONTEXT_THRESHOLD_TOKENS PROVISIONED_THROUGHPUT_COST VERTEX_LOGGING_ENDPOINT \
           SERVICE_ACCOUNT_SUBJECTS SERVICE_ACCOUNT_CAPS BLOCK_BATCH_PREDICTION OIDC_ALLOWED_SERVICE_ACCOUNTS OIDC_INTERNAL_SERVICE_ACCOUNTS WORKSPACE_TIMEZONE \
           DENY_POLICY_ID DENY_OVERFLOW DENY_OVERFLOW_TAG_KEY DENY_SHARD_PRINCIPALS DENY_SHARD_BYTES \
           DENY_RESOURCE_BYTES DENY_CAPACITY_RESERVE; do
  if [[ -n "${!var:-}" ]]; then ENV_PAIRS+=("${var}=${!var// /}"); fi
done
for _ep in ${EXTRA_ENV_PAIRS[@]+"${EXTRA_ENV_PAIRS[@]}"}; do
  ENV_PAIRS+=("$_ep")
done
for _ep in "${ENV_PAIRS[@]}"; do
  validate_env_pair "$_ep"
done
ENV_VARS="^|^$(IFS='|'; echo "${ENV_PAIRS[*]}")"
SECRETS_SPEC="BOOTSTRAP_ADMIN_KEY=${BOOT_SECRET}:latest"
if [[ -n "${CURRENT_SERVICE_SECRETS:-}" ]]; then
  while IFS= read -r _sline; do
    [[ -n "$_sline" && "${_sline%%=*}" != "BOOTSTRAP_ADMIN_KEY" ]] || continue
    [[ "$_sline" =~ ^[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_/-]+:[A-Za-z0-9_]+$ ]] || continue
    SECRETS_SPEC="${SECRETS_SPEC},${_sline}"
  done <<<"$CURRENT_SERVICE_SECRETS"
fi

VPC_FLAGS=()
SERVICE_VPC_FLAGS=()
if [[ -n "$VPC_NETWORK" ]]; then
  if [[ "${PREFLIGHT_VPC_EGRESS_REQUIRED:-0}" == "1" && "${VPC_EGRESS:-}" == "private-ranges-only" ]]; then
    die "organization policy run.allowedVPCEgress requires --vpc-egress=all-traffic (conflicts with --vpc-egress=private-ranges-only)"
  fi
  VPC_FLAGS=("--network=${VPC_NETWORK}" "--subnet=${VPC_SUBNET}" "--vpc-egress=${VPC_EGRESS:-all-traffic}")
  SERVICE_VPC_FLAGS=("${VPC_FLAGS[@]}")
elif [[ "${PREFLIGHT_VPC_EGRESS_REQUIRED:-0}" == "1" ]]; then
  die "organization policy run.allowedVPCEgress requires --vpc-network and --vpc-subnet"
elif [[ "${CLEAR_VPC_NETWORK:-0}" == "1" ]] && probe gcloud run services describe "$SERVICE_NAME" --project="$HUB" --region="$REGION"; then
  SERVICE_VPC_FLAGS=("--clear-network")
  info "clearing Direct VPC egress on existing Cloud Run service ${SERVICE_NAME} (--clear-network)"
fi

log "7/9 Cloud Run API service & Enforcer Job"
API_MEMORY="$(resolve_cloud_run_memory "${CURRENT_SERVICE_MEMORY:-}" "Cloud Run API service ${SERVICE_NAME}")"
_deploy_caps_service() {
  gcloud run deploy "$SERVICE_NAME" \
    --project="$HUB" --region="$REGION" --image="$DEPLOY_IMAGE" \
    --service-account="$API_SA" "${RUN_FLAGS[@]}" ${SERVICE_VPC_FLAGS[@]+"${SERVICE_VPC_FLAGS[@]}"} \
    --set-env-vars="$ENV_VARS" \
    --set-secrets="$SECRETS_SPEC" \
    --cpu=1 --memory="$API_MEMORY" --max-instances=5 --quiet
}
if [[ "${DRY_RUN:-0}" == "1" ]]; then
  run gcloud run deploy "$SERVICE_NAME" \
    --project="$HUB" --region="$REGION" --image="$DEPLOY_IMAGE" \
    --service-account="$API_SA" "${RUN_FLAGS[@]}" ${SERVICE_VPC_FLAGS[@]+"${SERVICE_VPC_FLAGS[@]}"} \
    --set-env-vars="$ENV_VARS" \
    --set-secrets="$SECRETS_SPEC" \
    --cpu=1 --memory="$API_MEMORY" --max-instances=5 --quiet
else
  _deploy_err="$(mktemp "${TMPDIR:-/tmp}/caps-deploy.XXXXXX")"
  _deploy_attempt=1
  _deploy_max="${CAPS_API_PROPAGATION_ATTEMPTS:-4}"
  _deploy_delay="${CAPS_API_PROPAGATION_DELAY:-10}"
  _deploy_kms_attempt=1
  _deploy_kms_max="${CAPS_KMS_PROPAGATION_ATTEMPTS:-6}"
  _deploy_kms_delay="${CAPS_KMS_PROPAGATION_DELAY:-10}"
  _deploy_net_retried=0
  while :; do
    _deploy_rc=0
    : >"$_deploy_err"
    _deploy_caps_service 2>"$_deploy_err" || _deploy_rc=$?
    if [[ $_deploy_rc -eq 0 ]]; then
      [[ -s "$_deploy_err" ]] && cat "$_deploy_err" >&2
      [[ $_deploy_attempt -eq 1 ]] || guide_auto "신규 API 활성화 전파 지연: $((_deploy_attempt - 1))회 자동 재시도 후 성공 (gcloud run deploy)"
      [[ $_deploy_kms_attempt -eq 1 ]] || guide_auto "CMEK KMS IAM 전파 지연: $((_deploy_kms_attempt - 1))회 자동 재시도 후 성공 (gcloud run deploy)"
      break
    fi
    if grep -qi "Failed to prepare network interface" "$_deploy_err"; then
      if [[ $_deploy_net_retried -eq 0 ]]; then
        _deploy_net_retried=1
        warn "Cloud Run reported transient 'Failed to prepare network interface'; retrying once in 15s..."
        sleep 15
        continue
      fi
      rm -f "$_deploy_err"
      die "Cloud Run deploy failed preparing network interface. If using VPC-SC Ingress exceptions (no VPC egress), re-run with --vpc-network none."
    fi
    if [[ $_deploy_attempt -lt $_deploy_max ]] && _is_api_propagation_err "$_deploy_err"; then
      warn "transient API propagation error (SERVICE_DISABLED) on 'gcloud run deploy' (attempt ${_deploy_attempt}/${_deploy_max}); retrying in $((_deploy_attempt * _deploy_delay))s..."
      sleep $((_deploy_attempt * _deploy_delay))
      _deploy_attempt=$((_deploy_attempt + 1))
      continue
    fi
    if [[ $_deploy_kms_attempt -lt $_deploy_kms_max ]] && _is_kms_propagation_err "$_deploy_err"; then
      _deploy_wait=$((_deploy_kms_attempt * _deploy_kms_delay))
      [[ $_deploy_wait -gt 60 ]] && _deploy_wait=60
      warn "transient KMS IAM propagation error on 'gcloud run deploy' (attempt ${_deploy_kms_attempt}/${_deploy_kms_max}); retrying in ${_deploy_wait}s..."
      sleep "$_deploy_wait"
      _deploy_kms_attempt=$((_deploy_kms_attempt + 1))
      continue
    fi
    cat "$_deploy_err" >&2
    rm -f "$_deploy_err"
    exit "$_deploy_rc"
  done
  rm -f "$_deploy_err"
  unset _deploy_kms_attempt _deploy_kms_max _deploy_kms_delay _deploy_wait
fi
# Fail-closed guard: if CLOUD_RUN_INVOKER_IAM=true was set, verify the deployed service does not still carry a stale
# allUsers or allAuthenticatedUsers roles/run.invoker binding (which would allow unauthenticated callers to bypass
# Cloud Run signature validation; dual-header X-Serverless-Authorization spoofing by named invokers is blocked in auth.py).
if [[ "${DRY_RUN:-0}" != "1" && "$CLOUD_RUN_INVOKER_IAM_VAL" == "true" ]]; then
  _inv_members="$(gcloud run services get-iam-policy "$SERVICE_NAME" --project="$HUB" --region="$REGION" \
    --flatten='bindings[].members' --filter='bindings.role=roles/run.invoker' \
    --format='value(bindings.members)' 2>/dev/null | tr ';,' '\n\n' | sed '/^$/d' || true)"
  if [[ -n "$_inv_members" ]] && printf '%s\n' "$_inv_members" | grep -Fqx -e 'allUsers' -e 'allAuthenticatedUsers'; then
    warn "stale allUsers/allAuthenticatedUsers invoker binding detected on ${SERVICE_NAME}; downgrading CLOUD_RUN_INVOKER_IAM to false (fail-closed)"
    CLOUD_RUN_INVOKER_IAM_VAL="false"
    run_quiet gcloud run services update "$SERVICE_NAME" --project="$HUB" --region="$REGION" \
      --update-env-vars="^|^CLOUD_RUN_INVOKER_IAM=false" --quiet || true
  fi
  unset _inv_members
fi
# --allow-unauthenticated is only a request: when domain restricted sharing refuses the allUsers binding (or the
# preflight could not read that policy), gcloud prints "Setting IAM policy failed" and the service answers 403 to
# every caller. Verify the binding and fall back to --no-invoker-iam-check (the API still requires an API key or a
# Google OIDC token).
if [[ "${DRY_RUN:-0}" != "1" && " ${RUN_FLAGS[*]} " == *" --allow-unauthenticated "* ]]; then
  if ! gcloud run services get-iam-policy "$SERVICE_NAME" --project="$HUB" --region="$REGION" \
       --flatten='bindings[].members' --filter='bindings.role=roles/run.invoker' \
       --format='value(bindings.members)' 2>/dev/null | tr ';,' '\n\n' | grep -Fqx 'allUsers'; then
    info "allUsers run.invoker was refused (domain restricted sharing?); disabling the Cloud Run invoker IAM check instead"
    if check_gcloud_run_flag --no-invoker-iam-check "services update" warn; then
      run_quiet gcloud run services update "$SERVICE_NAME" --project="$HUB" --region="$REGION" --no-invoker-iam-check --quiet \
        || die "the service is not reachable: allUsers run.invoker was refused and --no-invoker-iam-check failed.
  This happens when both iam.allowedPolicyMemberDomains (domain restricted sharing) and run.managed.requireInvokerIam are enforced on ${HUB}, or when the caller lacks run.services.update.
  Ask an administrator for an exception to iam.allowedPolicyMemberDomains or run.managed.requireInvokerIam on ${HUB}, or grant callers roles/run.invoker with --invoker-members and present Google ID tokens."
    else
      warn "allUsers run.invoker was refused on ${SERVICE_NAME}, and this gcloud does not support --no-invoker-iam-check. Update gcloud and run: gcloud run services update ${SERVICE_NAME} --project=${HUB} --region=${REGION} --no-invoker-iam-check (or request an iam.allowedPolicyMemberDomains / run.managed.requireInvokerIam exception)."
    fi
  fi
fi
if [[ "${DRY_RUN:-0}" != "1" ]]; then
  ACTUAL_URL="$(gcloud run services describe "$SERVICE_NAME" --project="$HUB" --region="$REGION" --format='value(status.url)' 2>/dev/null || true)"
  ACTUAL_URL="${ACTUAL_URL%/}"
  if [[ -n "$ACTUAL_URL" && ",${EFFECTIVE_PUBLIC_BASE_URL}," != *",${ACTUAL_URL},"* ]]; then
    EFFECTIVE_PUBLIC_BASE_URL="${EFFECTIVE_PUBLIC_BASE_URL},${ACTUAL_URL}"
    validate_env_pair "PUBLIC_BASE_URL=${EFFECTIVE_PUBLIC_BASE_URL}"
    info "Cloud Run reports secondary URL ${ACTUAL_URL}; allowing both in PUBLIC_BASE_URL for OIDC audience checks"
    run_quiet gcloud run services update "$SERVICE_NAME" --project="$HUB" --region="$REGION" \
      --update-env-vars="^|^PUBLIC_BASE_URL=${EFFECTIVE_PUBLIC_BASE_URL}" --quiet
  fi
fi
JOB_VERB="create"
CURRENT_JOB_MEMORY=""
if [[ "${DRY_RUN:-0}" == "1" ]]; then
  probe gcloud run jobs describe "$ENFORCER_JOB" --region="$REGION" --project="$HUB" && JOB_VERB="update"
else
  _job_desc=""
  if _job_desc="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run jobs describe "$ENFORCER_JOB" --region="$REGION" --project="$HUB" --format=json </dev/null 2>/dev/null)"; then
    JOB_VERB="update"
    CURRENT_JOB_MEMORY="$(printf '%s' "$_job_desc" | python3 -c '
import json, sys
try:
    j = json.load(sys.stdin)
except Exception:
    sys.exit(0)
containers = ((((j.get("spec") or {}).get("template") or {}).get("spec") or {}).get("template") or {}).get("spec", {}).get("containers") \
    or ((j.get("template") or {}).get("template") or {}).get("containers") or []
c0 = containers[0] if containers and isinstance(containers[0], dict) else {}
mem = ((c0.get("resources") or {}).get("limits") or {}).get("memory")
if isinstance(mem, str) and mem.strip() and "\n" not in mem and "\r" not in mem:
    print(mem.strip())
' 2>/dev/null || true)"
  fi
  unset _job_desc
fi
JOB_MEMORY="$(resolve_cloud_run_memory "${CURRENT_JOB_MEMORY:-}" "Cloud Run Enforcer Job ${ENFORCER_JOB}")"
JOB_FLAGS=()
JOB_VPC_FLAGS=(${VPC_FLAGS[@]+"${VPC_FLAGS[@]}"})
if [[ -z "$VPC_NETWORK" && "${CLEAR_VPC_NETWORK:-0}" == "1" && "$JOB_VERB" == "update" ]]; then
  JOB_VPC_FLAGS=("--clear-network")
  info "clearing Direct VPC egress on existing Enforcer job ${ENFORCER_JOB} (--clear-network)"
fi
[[ -n "${PREFLIGHT_BINAUTHZ:-}" ]] && JOB_FLAGS+=("--binary-authorization=${PREFLIGHT_BINAUTHZ}")
JOB_FLAGS+=(${CMEK_RUN_FLAGS[@]+"${CMEK_RUN_FLAGS[@]}"})
run gcloud run jobs "$JOB_VERB" "$ENFORCER_JOB" \
  --project="$HUB" --region="$REGION" --image="$DEPLOY_IMAGE" \
  --service-account="$ENFORCER_SA" --command="python3" --args="-m,usage_caps_api.enforce_job" \
  ${JOB_VPC_FLAGS[@]+"${JOB_VPC_FLAGS[@]}"} ${JOB_FLAGS[@]+"${JOB_FLAGS[@]}"} \
  --cpu=1 --memory="$JOB_MEMORY" \
  --set-env-vars="${ENV_VARS}|PYTHONPATH=/app/src" --max-retries=0 --task-timeout=600s --quiet
for role in roles/run.jobsExecutor roles/run.viewer; do
  _retry_iam_grant gcloud run jobs add-iam-policy-binding "$ENFORCER_JOB" --region="$REGION" --project="$HUB" \
    --member="$API_MEMBER" --role="$role" || warn "could not grant ${role} on job ${ENFORCER_JOB} to ${API_MEMBER}"
done
_retry_iam_grant gcloud run services add-iam-policy-binding "$SERVICE_NAME" --region="$REGION" --project="$HUB" \
  --member="$API_MEMBER" --role="roles/run.invoker" || warn "could not grant roles/run.invoker on ${SERVICE_NAME} to ${API_MEMBER}"
if [[ -n "${INVOKER_MEMBERS:-}" ]]; then
  while IFS= read -r _inv_m; do
    [[ -n "$_inv_m" ]] || continue
    _retry_iam_grant gcloud run services add-iam-policy-binding "$SERVICE_NAME" --region="$REGION" --project="$HUB" \
      --member="$_inv_m" --role="roles/run.invoker" --quiet \
      || warn "could not grant roles/run.invoker on ${SERVICE_NAME} to ${_inv_m}"
  done < <(split_csv "$INVOKER_MEMBERS")
  unset _inv_m
fi

log "8/9 Cloud Scheduler: safety net (every 5 min) + daily official SKU pricing sync"
SCHED_JOB="${SERVICE_NAME}-enforce-schedule"
SCHED_VERB="create"
SCHED_HEADERS=(--headers="Content-Type=application/json")
if probe gcloud scheduler jobs describe "$SCHED_JOB" --location="$REGION" --project="$HUB"; then
  SCHED_VERB="update"
  SCHED_HEADERS=(--update-headers="Content-Type=application/json")
fi
retry_transient gcloud scheduler jobs "$SCHED_VERB" http "$SCHED_JOB" \
  --project="$HUB" --location="$REGION" \
  --schedule="*/5 * * * *" --uri="https://run.googleapis.com/v2/${ENFORCER_JOB_REF}:run" \
  --http-method=POST --message-body="{}" "${SCHED_HEADERS[@]}" \
  --oauth-service-account-email="$API_SA" \
  || warn "Cloud Scheduler job not ${SCHED_VERB}d (see the error above); enforcement still runs in real time and on demand. Re-run the installer to retry."
# POST /v1/internal/pricing/sync with a Google OIDC token of the runtime SA (audience = exact root RUN_URL so Cloud
# Run Invoker IAM accepts it): refreshes Cloud Billing Catalog token prices and FX rates once a day.
PRICING_JOB="${SERVICE_NAME}-pricing-sync"
PRICING_URI="${RUN_URL}/v1/internal/pricing/sync"
PRICING_VERB="create"
PRICING_HEADERS=(--headers="Content-Type=application/json")
if probe gcloud scheduler jobs describe "$PRICING_JOB" --location="$REGION" --project="$HUB"; then
  PRICING_VERB="update"
  PRICING_HEADERS=(--update-headers="Content-Type=application/json")
fi
retry_transient gcloud scheduler jobs "$PRICING_VERB" http "$PRICING_JOB" \
  --project="$HUB" --location="$REGION" \
  --schedule="$PRICING_SYNC_SCHEDULE" --time-zone="$PRICING_SYNC_TIME_ZONE" --uri="$PRICING_URI" \
  --http-method=POST --message-body="{}" "${PRICING_HEADERS[@]}" \
  --oidc-service-account-email="$API_SA" --oidc-token-audience="${RUN_URL}" --attempt-deadline=180s \
  || warn "pricing sync scheduler not ${PRICING_VERB}d; run it on demand: POST ${PRICING_URI} with an admin API key"

log "9/9 Real-time pipeline: ONE hub topic, a Pub/Sub sink in every project"
if [[ "$REALTIME" == "1" && "$PUBSUB_AVAILABLE" != "1" ]]; then
  warn "skipping real-time Pub/Sub pipeline: pubsub.googleapis.com could not be enabled on ${HUB} (falling back to the 5-minute scheduler)"
elif [[ "$REALTIME" == "1" ]]; then
  probe gcloud pubsub topics describe "$TOPIC" --project="$HUB" || run gcloud pubsub topics create "$TOPIC" --project="$HUB" \
    ${CMEK_TOPIC_FLAGS[@]+"${CMEK_TOPIC_FLAGS[@]}"}
  if [[ "$AGGREGATED_SINK" == "1" && "$SCOPE_TYPE" != "projects" && ${#MANAGED_ARR[@]} -gt ${#PREP_MANAGED_ARR[@]} ]]; then
    info "aggregated ${SCOPE_TYPE} sink mode: skipping Pub/Sub sink creation on $(( ${#MANAGED_ARR[@]} - ${#PREP_MANAGED_ARR[@]} )) auto-discovered scope project(s); touching hub ${HUB} + explicit --managed-projects only"
  fi
  for pid in "${PREP_ALL_ARR[@]}"; do
    ensure_pubsub_sink "$pid"
  done
  # Only needed for projects created before 2021-04-08; the agent may not exist yet in a brand-new project.
  if [[ "$DRY_RUN" != "1" ]]; then
    _ps_tok="$(gcloud auth print-access-token 2>/dev/null || true)"
    (
      _ps_hdr="$(_write_bearer_header_file "$_ps_tok")"
      trap 'rm -f "$_ps_hdr"' EXIT
      curl -sS -o /dev/null --max-time 30 -X POST -H "@${_ps_hdr}" \
        -H "X-Goog-User-Project: ${HUB}" \
        "https://serviceusage.googleapis.com/v1beta1/projects/${PROJECT_NUMBER}/services/pubsub.googleapis.com:generateServiceIdentity" \
        >/dev/null 2>&1 || true
    )
    unset _ps_tok
  fi
  _retry_iam_grant gcloud iam service-accounts add-iam-policy-binding "$API_SA" --project="$HUB" \
    --member="serviceAccount:service-${PROJECT_NUMBER}@gcp-sa-pubsub.iam.gserviceaccount.com" \
    --role="roles/iam.serviceAccountTokenCreator" \
    || warn "could not grant TokenCreator to the Pub/Sub service agent (only needed for projects created before 2021-04-08)"
  if ! probe gcloud pubsub subscriptions describe "$SUB" --project="$HUB"; then
    run gcloud pubsub subscriptions create "$SUB" --project="$HUB" --topic="$TOPIC" \
      --push-endpoint="${RUN_URL}/v1/internal/usage-event" \
      --push-auth-service-account="$API_SA" \
      --push-auth-token-audience="${RUN_URL}" \
      --ack-deadline=60 --min-retry-delay=10s --max-retry-delay=60s
  else
    # Re-runs repair the push endpoint (e.g. after a service URL change).
    run_quiet gcloud pubsub subscriptions update "$SUB" --project="$HUB" \
      --push-endpoint="${RUN_URL}/v1/internal/usage-event" --push-auth-service-account="$API_SA" \
      --push-auth-token-audience="${RUN_URL}"
  fi
else
  info "skipped (--no-realtime): the 5-minute scheduler enforces caps"
fi

# WS1-05: refresh readiness after deployment so the install result report reflects the actual post-install state
# instead of stale pre-install warnings (APIs that were enabled, dataset/sinks that were created, org roles granted).
# Note: install.sh passes --skip-preflight to deploy.sh (with CAPS_API_PREFLIGHT_ENV set) so deploy.sh skips the
# pre-install preflight; still run the post-install refresh unless the user opted out of preflight altogether.
if [[ "${DRY_RUN:-0}" != "1" && -z "${CAPS_API_SKIP_PREFLIGHT:-}" \
      && ( "${SKIP_PREFLIGHT:-0}" != "1" || -n "${CAPS_API_PREFLIGHT_ENV:-}" ) ]] \
    && guide__on && command -v python3 >/dev/null 2>&1; then
  _post_pf_args=()
  while IFS= read -r _post_line; do _post_pf_args+=("$_post_line"); done < <(preflight_args)
  _post_pf_json="${INSTALL_GUIDE_STATE}/postflight-$$.json"
  if PYTHONPATH="${ROOT_DIR}/src${PYTHONPATH:+:$PYTHONPATH}" python3 -m usage_caps_api.preflight \
      "${_post_pf_args[@]}" --no-strict --format json --output "$_post_pf_json" >/dev/null 2>&1 \
      && [[ -s "$_post_pf_json" ]]; then
    guide__emit pfjson_post "$_post_pf_json"
  fi
fi

echo ""
echo "=================================================================="
if [[ "$DRY_RUN" == "1" ]]; then
  echo " Plan complete (dry-run: nothing was created or changed)"
else
  echo " Deployment Complete!"
fi
echo " Hub:         ${HUB} (${REGION})   Managed projects: ${#MANAGED_ARR[@]}"
echo " API URL:     ${RUN_URL}"
echo " OpenAPI 3.1: ${RUN_URL}/v1/openapi.yaml"
echo " Readiness:   GET ${RUN_URL}/v1/admin/readiness"
if [[ -n "$GENERATED_KEY" ]]; then
  echo " Bootstrap Admin API Key: created in Secret Manager '${BOOT_SECRET}' (never printed)"
fi
echo " Admin key (read it only when needed; do not paste it into chats, tickets or agent prompts):"
echo "   ADMIN=\$(gcloud secrets versions access latest --secret=${BOOT_SECRET} --project=${HUB})"
echo " Issue a key per consumer app (console, portal, agent):"
echo "   bash scripts/issue_api_key.sh --project ${HUB} --region ${REGION} --name <app> [--store-secret PROJECT/SECRET]"
if [[ "${ORG_ROLES_PENDING:-0}" == "1" && "$ENFORCEMENT_BACKEND" == "iam_deny" ]]; then
  echo ""
  echo " !! BLOCKING IS NOT ACTIVE YET: usage, costs, caps and alerts work, but IAM Deny blocking (HTTP 403) and model"
  echo " !! org policies need organization roles. Re-run with --grant-org-roles, or have an Organization Admin run:"
  echo " !! [안내] 차단은 아직 꺼져 있습니다: 사용량·비용·한도·알림은 동작하지만, 한도 초과 사용자 차단(IAM Deny, HTTP 403)과"
  echo " !!        모델 조직 정책에는 조직 수준 역할이 필요합니다. 조직 IAM 권한이 있는 계정으로 --grant-org-roles 를 붙여 다시"
  echo " !!        실행하거나, 조직 관리자에게 아래 명령 실행을 요청하세요(실행 후 재설치 불필요, 몇 분 뒤 자동 반영):"
  for pair in "${ORG_ROLE_PAIRS[@]}"; do
    echo "      gcloud organizations add-iam-policy-binding ${ORG_ID} --member=${pair%%|*} --role=${pair#*|} --condition=None"
  done
  if [[ "$OVERFLOW_SETUP_ACTIVE" == "1" ]]; then
    echo "      # more than 2,500 people per project (tag-conditioned overflow to the organization):"
    echo "      gcloud resource-manager tags keys create ${DENY_TAG_SHORT} --parent=organizations/${DENY_TAG_ORG}"
    echo "      gcloud resource-manager tags keys add-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=${ENFORCER_MEMBER} --role=roles/resourcemanager.tagAdmin"
    echo "      gcloud resource-manager tags keys add-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=${ENFORCER_MEMBER} --role=roles/resourcemanager.tagUser"
    echo "      gcloud resource-manager tags keys add-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=${API_MEMBER} --role=roles/resourcemanager.tagViewer"
    echo "      gcloud iam roles create ${TAG_BINDER_ROLE_ID} --organization=${ORG_ID} --title=\"GCP AI Caps tag binder\" --permissions=${TAG_BINDER_PERMISSIONS} --stage=GA"
    echo "      gcloud organizations add-iam-policy-binding ${ORG_ID} --member=${ENFORCER_MEMBER} --role=organizations/${ORG_ID}/roles/${TAG_BINDER_ROLE_ID} --condition=None"
  fi
  echo "    확인(verify): gcloud organizations get-iam-policy ${ORG_ID} --flatten='bindings[].members' --filter='bindings.members:ai-usage-caps' --format='table(bindings.role,bindings.members)'"
  echo ""
fi
echo " First call:"
if [[ "${CLOUD_RUN_INVOKER_IAM_VAL:-false}" == "true" ]]; then
  echo "   curl -s ${RUN_URL}/v1/admin/readiness -H \"X-Serverless-Authorization: Bearer \$(gcloud auth print-identity-token)\" -H \"Authorization: Bearer \$ADMIN\""
  echo "   # Note: for service accounts (or impersonation), pass --audiences=${RUN_URL} to print-identity-token (user accounts reject --audiences)."
else
  echo "   curl -s ${RUN_URL}/v1/admin/readiness -H \"Authorization: Bearer \$ADMIN\""
fi
if [[ -n "${PREFLIGHT_INGRESS:-}" ]]; then
  echo " Ingress:     --ingress=${PREFLIGHT_INGRESS} (organization policy run.allowedIngress). Calls from the internet get"
  echo "              HTTP 404. Call the API from a VM / GKE / Cloud Run in a VPC network of ${HUB} (Shared VPC"
  echo "              or VPC Service Controls perimeter included; a VM without an external IP needs Private Google"
  echo "              Access on its subnet)."
  if [[ "$PREFLIGHT_INGRESS" == "internal-and-cloud-load-balancing" ]]; then
    echo "              Internet clients: put an external Application Load Balancer with a serverless NEG in front."
  fi
  echo "              Pub/Sub push, Cloud Scheduler and the Enforcer Job in ${HUB} keep working."
fi
echo "=================================================================="
