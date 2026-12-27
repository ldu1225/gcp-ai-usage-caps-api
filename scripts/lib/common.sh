#!/usr/bin/env bash
# Shared helpers for prepare.sh / deploy.sh / install.sh / teardown.sh (hub-and-spoke install).
#
# Topology: ONE hub project hosts the Cloud Run API, the Enforcer Job, GCS state, Pub/Sub and Scheduler; MANY managed
# projects (--managed-projects, or --scope-type folder|organization --scope-ids) are governed from it. By default every
# managed project routes its AI logs into ONE central BigQuery dataset in the hub (--central-dataset); the legacy
# per-project datasets stay available with --per-project-datasets.
#
# Every helper is idempotent (describe -> create|update) and honours DRY_RUN=1 (prints "[dry-run] <command>").
# shellcheck disable=SC2034  # variables are consumed by the sourcing scripts

# Install result report + administrator hand-off guide (guide_* functions; no-ops until guide_init runs).
if [[ -f "$(dirname "${BASH_SOURCE[0]}")/guide.sh" ]]; then
  # shellcheck source=guide.sh
  source "$(dirname "${BASH_SOURCE[0]}")/guide.sh"
else
  for _guide_fn in guide_init guide_ctx guide_mode guide_auto guide_warn guide_error guide_step guide_mark_changes \
      guide_stopped_by_blockers guide_block guide_block_json guide_add_cleanup guide_report guide_warn_hook guide_exit_intended; do
    eval "${_guide_fn}() { :; }"
  done
  guide_count() { printf '0'; }
  guide_preflight_exit() { exit 0; }
  guide__on() { return 1; }
  unset _guide_fn
fi

log()  { printf '\n==> %s\n' "$*"; guide_step "$*"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '    warning: %s\n' "$*" >&2; guide_warn_hook "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; guide_error "$*"; exit 1; }

# _is_api_propagation_err FILE: true when FILE holds a transient newly-enabled API propagation error.
_is_api_propagation_err() {
  grep -Eqi 'SERVICE_DISABLED|has not been used in project|If you enabled this API recently' "$1" 2>/dev/null
}

# _is_kms_propagation_err FILE: true when CMEK is active and FILE holds a transient KMS IAM propagation error
# (PERMISSION_DENIED / FAILED_PRECONDITION / 403 / 412 mentioning KMS/cryptoKey/encrypter/permission).
_is_kms_propagation_err() {
  [[ -n "${KMS_KEY:-}" || -n "${REGION_KMS_KEY:-}" || -n "${DATASET_KMS_KEY_EFFECTIVE:-}" ]] || return 1
  grep -Eqi 'PERMISSION_DENIED|FAILED_PRECONDITION|status[= ]*403|status[= ]*412|HTTP 403|HTTP 412' "$1" 2>/dev/null || return 1
  grep -Eqi 'cloudkms|kms|cryptokey|encrypter|decrypter|kmskeyname|encryption[[:space:]_-]?key|cmek|service[[:space:]-]agent.*permission|permission.*service[[:space:]-]agent' "$1" 2>/dev/null
}

# _is_cmek_resource_cmd CMD...: true when CMD creates/updates a CMEK-encrypted resource (excludes KMS IAM binds).
_is_cmek_resource_cmd() {
  case "${1:-}" in
    bq) return 0 ;;
    gcloud)
      case "${2:-} ${3:-}" in
        "storage buckets"|"secrets create"|"secrets versions"|"artifacts repositories"|"pubsub topics"|"run deploy"|"run services"|"run jobs"|"scheduler cmek-config"|"scheduler jobs")
          return 0 ;;
      esac
      ;;
  esac
  return 1
}

# _run_retry_exec QUIET CMD...: runs CMD; on transient newly-enabled API propagation errors (SERVICE_DISABLED /
# "has not been used in project" / "If you enabled this API recently"), retries with linear backoff (10s, 20s, 30s;
# up to 4 attempts total). During CMEK resource creation (GCS/BQ/Secret/AR/PubSub/Run/Scheduler), also retries
# transient KMS IAM propagation errors with bounded backoff (capped at 60s per step, default up to 6 attempts).
# Dry-run prints "[dry-run] CMD" untouched.
_run_retry_exec() {
  local quiet="$1"
  shift
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] $*"
    return 0
  fi
  local can_retry=0 cmek_retry=0
  if [[ "${1:-}" == "gcloud" && "${2:-} ${3:-}" != "services enable" ]]; then
    can_retry=1
  elif [[ "${1:-}" == "bq" ]]; then
    can_retry=1
  fi
  if [[ "$can_retry" != "1" ]]; then
    if [[ "$quiet" == "1" ]]; then
      "$@" >/dev/null
    else
      "$@"
    fi
    return $?
  fi
  _is_cmek_resource_cmd "$@" && cmek_retry=1
  local max_attempts="${CAPS_API_PROPAGATION_ATTEMPTS:-4}"
  local base_delay="${CAPS_API_PROPAGATION_DELAY:-10}"
  local kms_max="${CAPS_KMS_PROPAGATION_ATTEMPTS:-6}"
  local kms_delay="${CAPS_KMS_PROPAGATION_DELAY:-10}"
  local attempt=1 kms_attempt=1 rc=0 err delay
  err="$(mktemp "${TMPDIR:-/tmp}/caps-api-retry.XXXXXX")"
  while :; do
    rc=0
    : >"$err"
    if [[ "$quiet" == "1" ]]; then
      "$@" >/dev/null 2>"$err" || rc=$?
    else
      "$@" 2>"$err" || rc=$?
    fi
    if [[ $rc -eq 0 ]]; then
      [[ -s "$err" ]] && cat "$err" >&2
      rm -f "$err"
      [[ $attempt -eq 1 ]] || guide_auto "신규 API 활성화 전파 지연: $((attempt - 1))회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
      [[ $kms_attempt -eq 1 ]] || guide_auto "CMEK KMS IAM 전파 지연: $((kms_attempt - 1))회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
      return 0
    fi
    if [[ $attempt -lt $max_attempts ]] && _is_api_propagation_err "$err"; then
      delay=$((attempt * base_delay))
      warn "transient API propagation error (SERVICE_DISABLED) on '${1-} ${2-} ${3-}' (attempt ${attempt}/${max_attempts}); retrying in ${delay}s..."
      sleep "$delay"
      attempt=$((attempt + 1))
      continue
    fi
    if [[ "$cmek_retry" == "1" && $kms_attempt -lt $kms_max ]] && _is_kms_propagation_err "$err"; then
      delay=$((kms_attempt * kms_delay))
      [[ $delay -gt 60 ]] && delay=60
      warn "transient KMS IAM propagation error on '${1-} ${2-} ${3-}' (attempt ${kms_attempt}/${kms_max}); retrying in ${delay}s..."
      sleep "$delay"
      kms_attempt=$((kms_attempt + 1))
      continue
    fi
    [[ -s "$err" ]] && cat "$err" >&2
    rm -f "$err"
    return "$rc"
  done
}

run() { _run_retry_exec 0 "$@"; }

# Like run, but discards the command's stdout when it really runs (the dry-run echo stays visible).
run_quiet() { _run_retry_exec 1 "$@"; }

# Runs a command quietly (no dry-run echo) and returns its status; used for idempotency probes.
# Disable gcloud prompts (e.g. "API [compute.googleapis.com] not enabled... enable? (y/N)") and detach stdin
# so a probe can never hang waiting for terminal input.
probe() { CLOUDSDK_CORE_DISABLE_PROMPTS=1 "$@" </dev/null >/dev/null 2>&1; }

trim() { local s="$1"; s="${s#"${s%%[![:space:]]*}"}"; s="${s%"${s##*[![:space:]]}"}"; printf '%s' "$s"; }

# split_csv "a, b ,c" -> prints one item per line (empty items dropped)
split_csv() {
  local item
  local -a items=()
  IFS=',' read -r -a items <<<"${1:-}"
  for item in ${items[@]+"${items[@]}"}; do
    item="$(trim "$item")"
    [[ -n "$item" ]] && printf '%s\n' "$item"
  done
  return 0
}

# ---------------------------------------------------------------------------
# Argument parsing shared by every script (unknown flags are errors; flags of the other scripts are accepted so
# install.sh can forward one command line to prepare.sh and deploy.sh).
# ---------------------------------------------------------------------------
init_defaults() {
  PROJECT_ID=""
  MANAGED_PROJECTS=""
  SCOPE_TYPE="projects"
  SCOPE_IDS=""
  REGION="asia-northeast3"
  REGION_EXPLICIT=0
  INVOKER_MEMBERS=""
  SERVICE_NAME="gcp-ai-usage-caps-api"
  DATASET="ge_analytics"
  DATASET_LOCATION=""
  DATASET_MODE="central"
  AUDIT_PROJECT=""
  REUSE_DATASET=""
  REUSE_SINKS=0
  AGGREGATED_SINK=0
  ENABLE_DATA_ACCESS_LOGS=1
  ORG_ID=""
  GRANT_ORG_ROLES=0
  GRANT_ORG_POLICY_ADMIN=0
  ENABLE_QUOTA_WRITES=0
  BILLING_ACCOUNT=""
  SPEND_CAPS="false"
  MODE="manual"
  # *_EXPLICIT: the flag was given on this run (a re-run keeps the running service's value otherwise).
  MODE_EXPLICIT=0
  SCOPE_TYPE_EXPLICIT=0
  DENY_ATTACHMENT_EXPLICIT=0
  MANAGED_PROJECTS_CLEAR=0
  CLEAR_VPC_NETWORK=0
  DATASET_EXPLICIT=0
  DATASET_LOCATION_EXPLICIT=0
  DATASET_MODE_EXPLICIT=0
  AUDIT_PROJECT_EXPLICIT=0
  REALTIME_EXPLICIT=0
  KMS_KEY_EXPLICIT=0
  REALTIME=1
  VPC_NETWORK=""
  VPC_SUBNET=""
  VPC_EGRESS=""
  WORKER_POOL=""
  PREBUILT_IMAGE=""
  FORCE_REBUILD="${FORCE_REBUILD:-0}"
  [[ "$FORCE_REBUILD" == "true" ]] && FORCE_REBUILD=1
  KMS_KEY=""
  DATASET_KMS_KEY=""
  QUOTA_CONTACT_EMAIL=""
  MODEL_VIOLATION_ACTION="notify"
  DENY_ATTACHMENT="projects"
  SKIP_PREFLIGHT=0
  SKIP_PREFLIGHT_BLOCKERS=0
  KEEP_LOG_SINKS=0
  DRY_RUN=0
  PREFLIGHT_LANG="${CAPS_API_LANG:-ko}"
  # v1.2: Gemini Platform inference request metadata logging (token source of Gemini Platform usage), enabled by prepare.sh on
  # every project unless ENABLE_VERTEX_INFERENCE_LOGGING=false / --no-vertex-inference-logging.
  ENABLE_VERTEX_INFERENCE_LOGGING="${ENABLE_VERTEX_INFERENCE_LOGGING:-true}"
  VERTEX_LOGGING_ENDPOINT_EXPLICIT=0
  [[ -n "${VERTEX_LOGGING_ENDPOINT:-}" ]] && VERTEX_LOGGING_ENDPOINT_EXPLICIT=1
  VERTEX_LOGGING_ENDPOINT="${VERTEX_LOGGING_ENDPOINT:-https://aiplatform.googleapis.com/v1beta1}"
  SCAN_ALL_PROJECTS_EXPLICIT=0
  [[ -n "${SCAN_ALL_PROJECTS:-}" ]] && SCAN_ALL_PROJECTS_EXPLICIT=1
  SCAN_ALL_PROJECTS="${SCAN_ALL_PROJECTS:-}"
  SERVICE_ACCOUNT_SUBJECTS="${SERVICE_ACCOUNT_SUBJECTS:-}"
  # explicit_only (default when unset): default caps only alert on service accounts. inherit: they block them.
  SERVICE_ACCOUNT_CAPS="${SERVICE_ACCOUNT_CAPS:-}"
  # true: a block on Gemini Platform also denies creating batch prediction jobs. deploy.sh turns it on for a new
  # installation only; an upgrade never changes it.
  BLOCK_BATCH_PREDICTION="${BLOCK_BATCH_PREDICTION:-}"
  # Optional runtime settings passed to Cloud Run only when set (environment or flags).
  ENFORCEMENT_BACKEND_EXPLICIT=0
  [[ -n "${ENFORCEMENT_BACKEND:-}" ]] && ENFORCEMENT_BACKEND_EXPLICIT=1
  ENFORCEMENT_BACKEND="${ENFORCEMENT_BACKEND:-iam_deny}"
  USAGE_SOURCE_EXPLICIT=0
  [[ -n "${USAGE_SOURCE:-}" ]] && USAGE_SOURCE_EXPLICIT=1
  USAGE_SOURCE="${USAGE_SOURCE:-auto}"
  CAP_SCOPE="${CAP_SCOPE:-}"
  VERTEX_USER_HEADER_LABEL="${VERTEX_USER_HEADER_LABEL:-}"
  METERED_SURFACES="${METERED_SURFACES:-}"
  MODEL_VIOLATION_BLOCK_SCOPE="${MODEL_VIOLATION_BLOCK_SCOPE:-}"
  MODEL_PUBLISHERS="${MODEL_PUBLISHERS:-}"
  LONG_CONTEXT_THRESHOLD_TOKENS="${LONG_CONTEXT_THRESHOLD_TOKENS:-}"
  PROVISIONED_THROUGHPUT_COST="${PROVISIONED_THROUGHPUT_COST:-}"
  WORKSPACE_TIMEZONE_EXPLICIT=0
  [[ -n "${WORKSPACE_TIMEZONE:-}" ]] && WORKSPACE_TIMEZONE_EXPLICIT=1
  WORKSPACE_TIMEZONE="${WORKSPACE_TIMEZONE:-}"
  DENY_POLICY_ID="${DENY_POLICY_ID:-}"
  DENY_OVERFLOW="${DENY_OVERFLOW:-}"
  DENY_OVERFLOW_TAG_KEY="${DENY_OVERFLOW_TAG_KEY:-}"
  DENY_SHARD_PRINCIPALS="${DENY_SHARD_PRINCIPALS:-}"
  DENY_SHARD_BYTES="${DENY_SHARD_BYTES:-}"
  DENY_RESOURCE_BYTES="${DENY_RESOURCE_BYTES:-}"
  DENY_CAPACITY_RESERVE="${DENY_CAPACITY_RESERVE:-}"
  PRICING_SYNC_SCHEDULE="${PRICING_SYNC_SCHEDULE:-17 3 * * *}"
  PRICING_SYNC_TIME_ZONE="${PRICING_SYNC_TIME_ZONE:-Etc/UTC}"
  CURRENT_SERVICE_ENV=""
  CURRENT_SERVICE_SECRETS=""
  CURRENT_SERVICE_KMS_KEY=""
  CURRENT_SERVICE_SA=""
  CURRENT_SERVICE_ENV_LOADED=0
  SERVICE_SETTINGS_INHERITED=0
  PUBLIC_BASE_URL_EXPLICIT=0
  [[ -n "${PUBLIC_BASE_URL:-}" ]] && PUBLIC_BASE_URL_EXPLICIT=1
  PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-}"
  API_SA_ID_EXPLICIT=0
  [[ -n "${API_SA_ID:-}" ]] && API_SA_ID_EXPLICIT=1
  API_SA_ID="${API_SA_ID:-ai-usage-caps-api}"
  ENFORCER_SA_ID_EXPLICIT=0
  [[ -n "${ENFORCER_SA_ID:-}" ]] && ENFORCER_SA_ID_EXPLICIT=1
  ENFORCER_SA_ID="${ENFORCER_SA_ID:-ai-usage-caps-enforcer}"
  EXTRA_ENV_PAIRS=()
}

COMMON_FLAGS_HELP='Common options (accepted by prepare.sh, deploy.sh, install.sh, teardown.sh):
  --project HUB                 Hub (main) project hosting the API, Enforcer Job, state, Pub/Sub, Scheduler
  --managed-projects A,B        Managed (spoke) projects governed by the hub (alias: --link-projects). A re-run without
                                it keeps the managed projects of the running service; "none" drops them
  --scope-type folder|organization --scope-ids ID[,ID]
                                Govern every project under folders / an organization (discovered by preflight)
  --aggregated-sink             With --scope-type: one folder/org-level sink (includeChildren) instead of per-project
  --region REGION               Hub region (default asia-northeast3)
  --timezone TZ                 IANA time zone for usage days and reports, e.g. Asia/Seoul (default: inferred
                                from --region, e.g. asia-northeast3 -> Asia/Seoul, fallback UTC; env
                                WORKSPACE_TIMEZONE). Use the AI Control Plane workspace time zone
  --service-name NAME           Cloud Run service name (default gcp-ai-usage-caps-api)
  --dataset NAME                Audit dataset id (default ge_analytics)
  --dataset-location LOC        BigQuery location (default: --region)
  --central-dataset             (default) ONE dataset in the hub; sinks of every project write into it
  --audit-project P             Central dataset project (default: the hub)
  --per-project-datasets        Legacy: a dataset in every project
  --reuse-dataset P:D           Adopt an existing dataset (no dataset is created)
  --reuse-sinks                 Adopt existing sinks detected by preflight instead of creating ours
  --enable-data-access-logs     (default) Merge Gemini Platform DATA_READ/DATA_WRITE audit configs into every project
  --skip-data-access-logs       Do not modify project Data Access auditConfigs (aliases: --no-data-access-logs)
  --org-id ID                   Organization id (default: detected)
  --grant-org-roles             Grant org-level roles (Deny Admin/Reviewer; folder/org roles)
  --grant-org-policy-admin      Opt-in: also grant roles/orgpolicy.policyAdmin on the organization (for model org policies)
  --enable-quota-writes         Opt-in: grant roles/cloudquotas.admin instead of roles/cloudquotas.viewer (for quota writes)
  --invoker-members M1,M2       Comma-separated IAM members granted roles/run.invoker on the Caps API service
                                (e.g. serviceAccount:portal@proj.iam.gserviceaccount.com)
  --deny-attachment projects|scope|auto
  --billing-account ID          Billing account (project spend caps)   --spend-caps   Enable spend caps
  --mode manual|auto            Default cap enforcement mode
  --realtime / --no-realtime    Enable (default) or disable the real-time Pub/Sub usage event pipeline
  --vpc-network N --vpc-subnet S [--vpc-egress all-traffic|private-ranges-only]
  --worker-pool projects/P/locations/R/workerPools/W   --image IMAGE (prebuilt, skip build)
  --rebuild                     Force rebuilding the container image even when an image for this clean git commit
                                already exists in Artifact Registry (env FORCE_REBUILD=1)
  --kms-key auto|projects/P/locations/L/keyRings/R/cryptoKeys/K
                                CMEK (gcp.restrictNonCmekServices): encrypt the dataset, buckets, secret, Artifact
                                Registry repository, Pub/Sub topic and Cloud Run service/job with Cloud KMS. "auto"
                                creates key ring ai-usage-caps / key ai-usage-caps-cmek in the hub region (and in
                                --dataset-location when it differs); the installer grants the service agents access
  --dataset-kms-key KEY         CMEK key for the BigQuery dataset when it must differ from --kms-key (other location)
  --quota-contact-email EMAIL   Contact for quota increase requests
  --model-violation-action ACT  Default notify (block_service = opt-in model-rule IAM Deny blocks)
  --enable-vertex-inference-logging
                                Explicitly enable aiplatform.googleapis.com and Gemini Platform inference request
                                metadata logging (default behavior on hub and managed projects)
  --no-vertex-inference-logging / --skip-vertex-logging
                                Do not auto-enable aiplatform.googleapis.com or Gemini Platform inference request
                                metadata logging (default: enabled on hub and every managed project; env
                                ENABLE_VERTEX_INFERENCE_LOGGING=false)
  --enforcement-backend iam_deny|notify_only   (env ENFORCEMENT_BACKEND, default iam_deny)
  --usage-source auto|bigquery|logging         (env USAGE_SOURCE, default auto; logging = No-BigQuery mode: skips
                                               BigQuery API, dataset, sinks and roles; caveats: no Gemini Enterprise
                                               per-user request counts, history limited to Cloud Logging retention,
                                               >15 managed projects unsupported)
  --cap-scope total|per_project --metered-surfaces A,B --vertex-user-header-label L
  --model-violation-block-scope project|all    Optional runtime settings (also read from the same-named env vars)
  --skip-preflight              Do not run the readiness preflight
  --skip-preflight-blockers     Continue even when preflight reports blockers
  --keep-log-sinks              (teardown.sh) Keep BigQuery AI log sinks when tearing down
  --dry-run                     Print commands without changing anything
  --lang ko|en                  Language of the preflight output and the install report (default ko)
  --report-format md|json       Install report format (default md). Every install.sh/prepare.sh/deploy.sh run ends
                                with install-report-YYYYMMDD-HHMM.md in the current directory: status, what was handled
                                automatically, blockers with owner and exact fix, mail drafts per owner, re-run command
  -h, --help'

need_value() { [[ $# -ge 2 && -n "${2:-}" && "${2:0:2}" != "--" ]] || die "option $1 needs a value"; }

parse_common_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --project) need_value "$@"; PROJECT_ID="$2"; shift 2 ;;
      --managed-projects|--link-projects) need_value "$@"; MANAGED_PROJECTS="$2"; shift 2 ;;
      --scope-type) need_value "$@"; SCOPE_TYPE="$2"; SCOPE_TYPE_EXPLICIT=1; shift 2 ;;
      --scope-ids) need_value "$@"; SCOPE_IDS="$2"; shift 2 ;;
      --aggregated-sink) AGGREGATED_SINK=1; shift ;;
      --region) need_value "$@"; REGION="$2"; REGION_EXPLICIT=1; shift 2 ;;
      --invoker-members) need_value "$@"; INVOKER_MEMBERS="$2"; shift 2 ;;
      --timezone) need_value "$@"; WORKSPACE_TIMEZONE="$2"; WORKSPACE_TIMEZONE_EXPLICIT=1; shift 2 ;;
      --service-name) need_value "$@"; SERVICE_NAME="$2"; shift 2 ;;
      --dataset) need_value "$@"; DATASET="$2"; DATASET_EXPLICIT=1; shift 2 ;;
      --dataset-location) need_value "$@"; DATASET_LOCATION="$2"; DATASET_LOCATION_EXPLICIT=1; shift 2 ;;
      --central-dataset) DATASET_MODE="central"; DATASET_MODE_EXPLICIT=1; shift ;;
      --per-project-datasets) DATASET_MODE="per_project"; DATASET_MODE_EXPLICIT=1; shift ;;
      --audit-project) need_value "$@"; AUDIT_PROJECT="$2"; DATASET_MODE="central"; DATASET_MODE_EXPLICIT=1; AUDIT_PROJECT_EXPLICIT=1; shift 2 ;;
      --reuse-dataset) need_value "$@"; REUSE_DATASET="$2"; DATASET_MODE="central"; DATASET_MODE_EXPLICIT=1; AUDIT_PROJECT_EXPLICIT=1; DATASET_EXPLICIT=1; shift 2 ;;
      --reuse-sinks) REUSE_SINKS=1; shift ;;
      --enable-data-access-logs) ENABLE_DATA_ACCESS_LOGS=1; shift ;;
      --skip-data-access-logs|--no-data-access-logs) ENABLE_DATA_ACCESS_LOGS=0; shift ;;
      --org-id) need_value "$@"; ORG_ID="$2"; shift 2 ;;
      --grant-org-roles) GRANT_ORG_ROLES=1; shift ;;
      --grant-org-policy-admin) GRANT_ORG_POLICY_ADMIN=1; shift ;;
      --enable-quota-writes) ENABLE_QUOTA_WRITES=1; shift ;;
      --deny-attachment) need_value "$@"; DENY_ATTACHMENT="$2"; DENY_ATTACHMENT_EXPLICIT=1; shift 2 ;;
      --billing-account) need_value "$@"; BILLING_ACCOUNT="$2"; shift 2 ;;
      --spend-caps) SPEND_CAPS="true"; shift ;;
      --mode) need_value "$@"; MODE="$2"; MODE_EXPLICIT=1; shift 2 ;;
      --no-realtime) REALTIME=0; REALTIME_EXPLICIT=1; shift ;;
      --realtime) REALTIME=1; REALTIME_EXPLICIT=1; shift ;;
      --vpc-network) need_value "$@"; VPC_NETWORK="$2"; shift 2 ;;
      --vpc-subnet) need_value "$@"; VPC_SUBNET="$2"; shift 2 ;;
      --vpc-egress) need_value "$@"; VPC_EGRESS="$2"; shift 2 ;;
      --worker-pool) need_value "$@"; WORKER_POOL="$2"; shift 2 ;;
      --image) need_value "$@"; PREBUILT_IMAGE="$2"; shift 2 ;;
      --rebuild) FORCE_REBUILD=1; shift ;;
      --kms-key) need_value "$@"; KMS_KEY="$2"; KMS_KEY_EXPLICIT=1; shift 2 ;;
      --dataset-kms-key) need_value "$@"; DATASET_KMS_KEY="$2"; shift 2 ;;
      --quota-contact-email) need_value "$@"; QUOTA_CONTACT_EMAIL="$2"; shift 2 ;;
      --model-violation-action) need_value "$@"; MODEL_VIOLATION_ACTION="$2"; shift 2 ;;
      --enable-vertex-inference-logging) ENABLE_VERTEX_INFERENCE_LOGGING="true"; shift ;;
      --no-vertex-inference-logging|--skip-vertex-logging) ENABLE_VERTEX_INFERENCE_LOGGING="false"; shift ;;
      --enforcement-backend) need_value "$@"; ENFORCEMENT_BACKEND="$2"; ENFORCEMENT_BACKEND_EXPLICIT=1; shift 2 ;;
      --usage-source) need_value "$@"; USAGE_SOURCE="$2"; USAGE_SOURCE_EXPLICIT=1; shift 2 ;;
      --cap-scope) need_value "$@"; CAP_SCOPE="$2"; shift 2 ;;
      --metered-surfaces) need_value "$@"; METERED_SURFACES="$2"; shift 2 ;;
      --vertex-user-header-label) need_value "$@"; VERTEX_USER_HEADER_LABEL="$2"; shift 2 ;;
      --model-violation-block-scope) need_value "$@"; MODEL_VIOLATION_BLOCK_SCOPE="$2"; shift 2 ;;
      --skip-preflight) SKIP_PREFLIGHT=1; shift ;;
      --skip-preflight-blockers) SKIP_PREFLIGHT_BLOCKERS=1; shift ;;
      --keep-log-sinks) KEEP_LOG_SINKS=1; shift ;;
      --lang) need_value "$@"; PREFLIGHT_LANG="$2"; shift 2 ;;
      --report-format) need_value "$@"; shift 2 ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) GUIDE_SKIP_REPORT=1; usage 0 ;;   # printing the help is not an install: no install report
      *) echo "Unknown option: $1" >&2; GUIDE_SKIP_REPORT=1; usage 2 ;;
    esac
  done
}

# Smart region -> IANA time zone default for fresh installs when --timezone / WORKSPACE_TIMEZONE is not set.
# Pure bash 3.2 case syntax (macOS default bash compatible).
default_timezone_for_region() {
  local reg
  reg="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$reg" in
    asia-northeast3) printf '%s\n' "Asia/Seoul" ;;
    asia-northeast1|asia-northeast2) printf '%s\n' "Asia/Tokyo" ;;
    asia-east1) printf '%s\n' "Asia/Taipei" ;;
    asia-east2) printf '%s\n' "Asia/Hong_Kong" ;;
    asia-southeast1) printf '%s\n' "Asia/Singapore" ;;
    asia-southeast2) printf '%s\n' "Asia/Jakarta" ;;
    asia-south1|asia-south2) printf '%s\n' "Asia/Kolkata" ;;
    australia-southeast1|australia-southeast2) printf '%s\n' "Australia/Sydney" ;;
    europe-west2) printf '%s\n' "Europe/London" ;;
    europe-west1|europe-west3|europe-west4|europe-west6|europe-west8|europe-west9|europe-west10|europe-west12|europe-central2|europe-southwest1)
      printf '%s\n' "Europe/Berlin" ;;
    europe-north1) printf '%s\n' "Europe/Helsinki" ;;
    us-west1|us-west2) printf '%s\n' "America/Los_Angeles" ;;
    us-west3|us-west4) printf '%s\n' "America/Denver" ;;
    us-central1|us-south1) printf '%s\n' "America/Chicago" ;;
    us-east1|us-east4|us-east5|northamerica-northeast1|northamerica-northeast2)
      printf '%s\n' "America/New_York" ;;
    southamerica-east1) printf '%s\n' "America/Sao_Paulo" ;;
    *) printf '%s\n' "UTC" ;;
  esac
}

_norm_bool() {
  case "$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|on) printf '%s\n' "true" ;;
    0|false|no|off) printf '%s\n' "false" ;;
    *) return 1 ;;
  esac
}

_CAPS_KMS_KEY_RE='^projects/[a-z][a-z0-9.:-]{4,99}/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]{1,63}/cryptoKeys/[A-Za-z0-9_-]{1,63}$'
_CAPS_VERTEX_LOGGING_ENDPOINT_RE='^https://([[:lower:][:digit:]]+(-[[:lower:][:digit:]]+)*-)?aiplatform(-[[:lower:][:digit:]]+(-[[:lower:][:digit:]]+)*\.p)?\.googleapis\.com(:443)?/v1beta1$'
_CAPS_IAM_EMAIL_MEMBER_RE='^(user|serviceAccount|group):[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
_CAPS_IAM_DOMAIN_MEMBER_RE='^domain:[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
_CAPS_IAM_PRINCIPAL_MEMBER_RE='^(principal|principalSet)://[A-Za-z0-9._:/@%+-]+$'

# _is_inheritable_env VALUE: values join into ^|^-delimited --set-env-vars; reject delimiter or quotes.
_is_inheritable_env() { [[ -n "$1" && "$1" != *"|"* && "$1" != *"'"* && "$1" != *'"'* ]]; }

# validate_env_pair KEY=VALUE: refuses '|' (the ^|^ delimiter of --set-env-vars) or newlines.
validate_env_pair() {
  local pair="$1" key="${1%%=*}"
  [[ "$pair" != *"|"* ]] || die "environment variable ${key} contains '|', which conflicts with the Cloud Run --set-env-vars delimiter (^|^)"
  [[ "$pair" != *$'\n'* && "$pair" != *$'\r'* ]] || die "environment variable ${key} contains a newline, which is not supported in --set-env-vars"
}

# Validates arguments and derives HUB / dataset / service-account variables.
finalize_args() {
  command -v gcloud >/dev/null || die "gcloud CLI is required"
  if [[ -z "$PROJECT_ID" ]]; then
    PROJECT_ID="$(gcloud config get-value project 2>/dev/null || true)"
  fi
  [[ -n "$PROJECT_ID" && "$PROJECT_ID" != "(unset)" ]] \
    || die "no hub project: pass --project HUB_PROJECT_ID (gcloud has no default project either; 'gcloud config set project HUB_PROJECT_ID' also works)"
  if [[ "$PROJECT_ID" =~ ^[0-9]+$ ]]; then
    die "invalid --project: ${PROJECT_ID} is a project NUMBER; pass the project ID.
  [안내] --project 에는 프로젝트 번호가 아니라 프로젝트 ID 를 넣어야 합니다. 아래 명령으로 ID 를 확인한 뒤 다시 실행하세요:
    gcloud projects describe ${PROJECT_ID} --format='value(projectId)'"
  fi
  [[ "$PROJECT_ID" =~ ^[a-z][a-z0-9.:-]{4,99}$ ]] || die "invalid --project: $PROJECT_ID
  [안내] 프로젝트 ID 형식이 아닙니다(소문자로 시작, 소문자·숫자·하이픈 6~30자). 표시 이름이 아니라 ID 를 넣으세요:
    gcloud projects list --format='table(projectId,name,projectNumber)'"
  REGION="$(printf '%s' "$REGION" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  [[ "$REGION" =~ ^[a-z]+(-[a-z]+)+[0-9]{1,2}$ ]] || die "invalid --region: '${REGION}' is not a region name (for example asia-northeast3 or us-central1; zones such as asia-northeast3-a and multi-regions such as US are not regions).
  [안내] --region 값이 리전 이름 형식이 아닙니다(예: asia-northeast3). 사용할 수 있는 리전 목록:
    gcloud run regions list --format='value(locationId)'"
  # --managed-projects none: drop the managed projects the running service has (a re-run keeps them otherwise).
  if [[ "$(printf '%s' "$MANAGED_PROJECTS" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')" == "none" ]]; then
    MANAGED_PROJECTS=""
    MANAGED_PROJECTS_CLEAR=1
  fi
  [[ "$PROJECT_ID" != *:* ]] \
    || die "domain-scoped project ids (${PROJECT_ID}) cannot host the API (bucket, image and service names); use a standard project as --project (it can still govern domain-scoped projects)"
  [[ "$SERVICE_NAME" =~ ^[a-z]([-a-z0-9]{0,47}[a-z0-9])?$ ]] \
    || die "--service-name must be lowercase letters, digits and hyphens, start with a letter, end with a letter or digit, at most 49 characters"
  case "$SCOPE_TYPE" in projects|folder|organization) ;; *) die "--scope-type must be folder or organization" ;; esac
  if [[ "$SCOPE_TYPE" != "projects" && -z "$SCOPE_IDS" ]]; then
    die "--scope-type $SCOPE_TYPE needs --scope-ids"
  fi
  [[ -z "$SCOPE_IDS" || "$SCOPE_IDS" =~ ^[0-9,[:space:]]+$ ]] || die "--scope-ids must be numeric ids"
  [[ "$DATASET" =~ ^[A-Za-z0-9_]+$ && ${#DATASET} -le 1024 ]] || die "invalid --dataset"
  [[ -z "$ORG_ID" || "$ORG_ID" =~ ^[0-9]+$ ]] || die "--org-id must be numeric"
  case "$DENY_ATTACHMENT" in projects|scope|auto) ;; *) die "--deny-attachment must be projects, scope, or auto" ;; esac
  case "$MODE" in manual|auto) ;; *) die "--mode must be manual or auto" ;; esac
  case "$VPC_EGRESS" in ""|all-traffic|private-ranges-only) ;; *) die "--vpc-egress must be all-traffic or private-ranges-only" ;; esac
  case "$ENFORCEMENT_BACKEND" in iam_deny|notify_only) ;; *) die "--enforcement-backend / ENFORCEMENT_BACKEND must be iam_deny or notify_only" ;; esac
  USAGE_SOURCE="$(printf '%s' "$USAGE_SOURCE" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$USAGE_SOURCE" in auto|bigquery|logging) ;; *) die "--usage-source / USAGE_SOURCE must be auto, bigquery, or logging" ;; esac
  case "$ENABLE_VERTEX_INFERENCE_LOGGING" in true|false|1|0) ;; *) die "ENABLE_VERTEX_INFERENCE_LOGGING must be true or false" ;; esac
  [[ "$ENABLE_VERTEX_INFERENCE_LOGGING" == "1" ]] && ENABLE_VERTEX_INFERENCE_LOGGING="true"
  [[ "$ENABLE_VERTEX_INFERENCE_LOGGING" == "0" ]] && ENABLE_VERTEX_INFERENCE_LOGGING="false"
  case "$CAP_SCOPE" in ""|total|per_project) ;; *) die "--cap-scope / CAP_SCOPE must be total or per_project" ;; esac
  case "$MODEL_VIOLATION_ACTION" in notify|block_service) ;; *) die "--model-violation-action / MODEL_VIOLATION_ACTION must be notify or block_service" ;; esac
  case "$MODEL_VIOLATION_BLOCK_SCOPE" in ""|project|all) ;; *) die "--model-violation-block-scope must be project or all" ;; esac
  case "$PROVISIONED_THROUGHPUT_COST" in ""|on_demand|zero) ;; *) die "PROVISIONED_THROUGHPUT_COST must be on_demand or zero" ;; esac
  [[ -z "$WORKSPACE_TIMEZONE" || "$WORKSPACE_TIMEZONE" =~ ^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$ ]] \
    || die "--timezone / WORKSPACE_TIMEZONE must be an IANA time zone such as Asia/Seoul or UTC"
  [[ -z "$METERED_SURFACES" || "$METERED_SURFACES" =~ ^[a-z_,[:space:]]+$ ]] || die "invalid --metered-surfaces"
  [[ -z "$MODEL_PUBLISHERS" || "$MODEL_PUBLISHERS" =~ ^[a-z0-9,[:space:]-]+$ ]] || die "invalid MODEL_PUBLISHERS"
  [[ -z "$VERTEX_USER_HEADER_LABEL" || "$VERTEX_USER_HEADER_LABEL" =~ ^[A-Za-z0-9_-]{1,40}$ ]] || die "invalid --vertex-user-header-label"
  [[ -z "$LONG_CONTEXT_THRESHOLD_TOKENS" || "$LONG_CONTEXT_THRESHOLD_TOKENS" =~ ^[0-9]{1,9}$ ]] || die "LONG_CONTEXT_THRESHOLD_TOKENS must be an integer"
  if [[ -n "$DENY_POLICY_ID" ]]; then
    [[ "$DENY_POLICY_ID" != "gcp-ai-caps-project-cap" && "$DENY_POLICY_ID" =~ ^gcp-ai-caps-[a-z0-9]([a-z0-9-]{0,45}[a-z0-9])?$ ]] \
      || die "DENY_POLICY_ID must match gcp-ai-caps-* (<= 59 chars, not gcp-ai-caps-project-cap)"
  fi
  if [[ -n "$DENY_OVERFLOW" ]]; then
    DENY_OVERFLOW="$(_norm_bool "$DENY_OVERFLOW")" || die "DENY_OVERFLOW must be true or false"
  fi
  if [[ -n "$BLOCK_BATCH_PREDICTION" ]]; then
    BLOCK_BATCH_PREDICTION="$(_norm_bool "$BLOCK_BATCH_PREDICTION")" || die "BLOCK_BATCH_PREDICTION must be true or false"
  fi
  if [[ -n "${SCAN_ALL_PROJECTS:-}" ]]; then
    SCAN_ALL_PROJECTS="$(_norm_bool "$SCAN_ALL_PROJECTS")" || die "SCAN_ALL_PROJECTS must be true or false"
  fi
  [[ -z "$SERVICE_ACCOUNT_CAPS" || "$SERVICE_ACCOUNT_CAPS" == "explicit_only" || "$SERVICE_ACCOUNT_CAPS" == "inherit" ]] \
    || die "SERVICE_ACCOUNT_CAPS must be explicit_only or inherit"
  [[ -z "$DENY_OVERFLOW_TAG_KEY" || "$DENY_OVERFLOW_TAG_KEY" =~ ^[0-9]{1,30}/[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$ ]] \
    || die "DENY_OVERFLOW_TAG_KEY must be <org_id>/<tag_short_name>"
  [[ -z "$DENY_SHARD_PRINCIPALS" || ( "$DENY_SHARD_PRINCIPALS" =~ ^[0-9]{1,4}$ && "$DENY_SHARD_PRINCIPALS" -ge 25 && "$DENY_SHARD_PRINCIPALS" -le 2500 ) ]] \
    || die "DENY_SHARD_PRINCIPALS must be an integer between 25 and 2500"
  [[ -z "$DENY_SHARD_BYTES" || ( "$DENY_SHARD_BYTES" =~ ^[0-9]{1,6}$ && "$DENY_SHARD_BYTES" -ge 8000 && "$DENY_SHARD_BYTES" -le 250000 ) ]] \
    || die "DENY_SHARD_BYTES must be an integer between 8000 and 250000"
  [[ -z "$DENY_RESOURCE_BYTES" || ( "$DENY_RESOURCE_BYTES" =~ ^[0-9]{1,6}$ && "$DENY_RESOURCE_BYTES" -ge 50000 && "$DENY_RESOURCE_BYTES" -le 350000 ) ]] \
    || die "DENY_RESOURCE_BYTES must be an integer between 50000 and 350000"
  [[ -z "$DENY_CAPACITY_RESERVE" || ( "$DENY_CAPACITY_RESERVE" =~ ^[0-9]{1,4}$ && "$DENY_CAPACITY_RESERVE" -ge 0 && "$DENY_CAPACITY_RESERVE" -le 2500 ) ]] \
    || die "DENY_CAPACITY_RESERVE must be an integer between 0 and 2500"
  # The installer sends the caller's bearer token to VERTEX_LOGGING_ENDPOINT (enable_vertex_inference_logging) and
  # passes it to the deployed service, whose config accepts only the Vertex AI API host family: enforce the same host
  # rule here so a misconfigured or untrusted host fails before any token is sent.
  [[ "$VERTEX_LOGGING_ENDPOINT" =~ $_CAPS_VERTEX_LOGGING_ENDPOINT_RE ]] \
    || die "VERTEX_LOGGING_ENDPOINT must be https://[REGION-]aiplatform.googleapis.com/v1beta1 (or a Private Service Connect aiplatform-*.p.googleapis.com endpoint)"
  local _vpc_net_norm _vpc_sub_norm
  _vpc_net_norm="$(trim "$VPC_NETWORK" | tr '[:upper:]' '[:lower:]')"
  _vpc_sub_norm="$(trim "$VPC_SUBNET" | tr '[:upper:]' '[:lower:]')"
  if [[ "$_vpc_net_norm" == "none" || "$_vpc_sub_norm" == "none" ]]; then
    VPC_NETWORK=""
    VPC_SUBNET=""
    CLEAR_VPC_NETWORK=1
    CAPS_VPCSC_AUTO_NETWORK="false"
  fi
  if [[ -n "$VPC_NETWORK" && -z "$VPC_SUBNET" ]] || [[ -z "$VPC_NETWORK" && -n "$VPC_SUBNET" ]]; then
    die "--vpc-network and --vpc-subnet go together (or pass --vpc-network none to clear)"
  fi
  local _chk_var
  for _chk_var in QUOTA_CONTACT_EMAIL VPC_NETWORK VPC_SUBNET MODEL_VIOLATION_ACTION AUDIT_PROJECT \
                  SERVICE_ACCOUNT_SUBJECTS OIDC_ALLOWED_SERVICE_ACCOUNTS OIDC_INTERNAL_SERVICE_ACCOUNTS; do
    [[ -n "${!_chk_var:-}" ]] && validate_env_pair "${_chk_var}=${!_chk_var}"
  done
  [[ -z "$KMS_KEY" || "$KMS_KEY" == "auto" || "$KMS_KEY" =~ $_CAPS_KMS_KEY_RE ]] \
    || die "--kms-key must be 'auto' or projects/P/locations/L/keyRings/R/cryptoKeys/K"
  [[ -z "$DATASET_KMS_KEY" || "$DATASET_KMS_KEY" =~ $_CAPS_KMS_KEY_RE ]] \
    || die "--dataset-kms-key must be projects/P/locations/L/keyRings/R/cryptoKeys/K"
  [[ -z "$DATASET_KMS_KEY" || -n "$KMS_KEY" ]] || die "--dataset-kms-key needs --kms-key"
  if [[ -n "${INVOKER_MEMBERS:-}" ]]; then
    local _im _im_norm="" _im_seen=" "
    while IFS= read -r _im; do
      [[ -n "$_im" ]] || continue
      if [[ "$_im" == "allUsers" || "$_im" == "allAuthenticatedUsers" ]]; then
        die "--invoker-members cannot contain ${_im} (public edge access is controlled automatically)"
      fi
      if [[ ! "$_im" =~ $_CAPS_IAM_EMAIL_MEMBER_RE \
         && ! "$_im" =~ $_CAPS_IAM_DOMAIN_MEMBER_RE \
         && ! "$_im" =~ $_CAPS_IAM_PRINCIPAL_MEMBER_RE ]]; then
        die "invalid IAM member in --invoker-members: '${_im}' (expected user:..., serviceAccount:..., group:..., domain:..., principal://..., or principalSet://...)"
      fi
      if [[ "$_im_seen" != *" ${_im} "* ]]; then
        _im_seen="${_im_seen}${_im} "
        _im_norm="${_im_norm:+${_im_norm},}${_im}"
      fi
    done < <(split_csv "$INVOKER_MEMBERS")
    INVOKER_MEMBERS="$_im_norm"
  fi
  HUB="$PROJECT_ID"
  # Pin gcloud's active project for all subprocesses so a stale gcloud config default project cannot interfere with
  # global/organization API calls (Access Context Manager, Org Policy, Vertex AI global endpoint, etc.).
  export CLOUDSDK_CORE_PROJECT="$HUB"
  if [[ -n "$WORKER_POOL" && "$WORKER_POOL" != projects/* ]]; then
    WORKER_POOL="projects/${HUB}/locations/${REGION}/workerPools/${WORKER_POOL}"
  fi
  DATASET_LOCATION="${DATASET_LOCATION:-$REGION}"
  if [[ -n "$REUSE_DATASET" ]]; then
    [[ "$REUSE_DATASET" =~ ^([a-z][a-z0-9.:-]{4,99}):([A-Za-z0-9_]+)$ && ${#BASH_REMATCH[2]} -le 1024 ]] \
      || die "--reuse-dataset must be PROJECT:DATASET"
    AUDIT_PROJECT="${BASH_REMATCH[1]}"
    DATASET="${BASH_REMATCH[2]}"
  fi
  if [[ "$DATASET_MODE" == "central" ]]; then
    AUDIT_PROJECT="${AUDIT_PROJECT:-$HUB}"
  else
    AUDIT_PROJECT=""
  fi
  API_SA_ID="${API_SA_ID:-ai-usage-caps-api}"
  ENFORCER_SA_ID="${ENFORCER_SA_ID:-ai-usage-caps-enforcer}"
  [[ "$API_SA_ID" =~ ^[a-z][-a-z0-9]{4,28}[a-z0-9]$ ]] \
    || die "API_SA_ID must be 6-30 lowercase letters, digits or hyphens, starting with a letter and ending with a letter or digit"
  [[ "$ENFORCER_SA_ID" =~ ^[a-z][-a-z0-9]{4,28}[a-z0-9]$ ]] \
    || die "ENFORCER_SA_ID must be 6-30 lowercase letters, digits or hyphens, starting with a letter and ending with a letter or digit"
  API_SA="${API_SA_ID}@$(sa_domain "$HUB")"
  ENFORCER_SA="${ENFORCER_SA_ID}@$(sa_domain "$HUB")"
  AI_SINK="${SERVICE_NAME}-ai-logs"
  TOPIC="${SERVICE_NAME}-usage-events"
  USAGE_SINK="${SERVICE_NAME}-usage-events"
  SUB="${SERVICE_NAME}-usage-events-push"
  ROOT_DIR="${ROOT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
  guide_caps_context
}

# guide_caps_context: values the install report fills into its remediation commands.
guide_caps_context() {
  guide__on || return 0
  guide_ctx project "$HUB"
  guide_ctx region "$REGION"
  guide_ctx dataset_location "$DATASET_LOCATION"
  guide_ctx service "$SERVICE_NAME"
  guide_ctx managed_projects "$MANAGED_PROJECTS"
  local sa acct
  sa="$(caller_service_account)"
  if [[ -n "$sa" && "$sa" == *@* ]]; then
    guide_ctx account "serviceAccount:${sa}"
    guide_ctx member "serviceAccount:${sa}"
  else
    acct="$(trim "${CLOUDSDK_CORE_ACCOUNT:-}")"
    [[ -n "$acct" ]] || acct="$(gcloud config get-value account 2>/dev/null | tail -n 1 | tr -d '[:space:]' || true)"
    acct="$(trim "$acct")"
    [[ "$acct" == "(unset)" ]] && acct=""
    [[ "$acct" == *@* ]] && guide_ctx account "$acct"
  fi
  return 0
}

# Managed project list: explicit --managed-projects plus projects resolved by preflight under folder/org scope.
managed_list() {
  local p seen=" ${HUB} "
  {
    split_csv "$MANAGED_PROJECTS"
    split_csv "${PREFLIGHT_MANAGED_PROJECTS:-}"
  } | while IFS= read -r p; do
    p="$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]')"
    [[ "$p" =~ ^[a-z][a-z0-9.:-]{4,99}$ ]] || { warn "skipping invalid project id '$p'"; continue; }
    if [[ "$seen" != *" $p "* ]]; then
      seen="${seen}${p} "
      printf '%s\n' "$p"
    fi
  done
}

# Hub first, then managed projects.
all_projects() {
  printf '%s\n' "$HUB"
  managed_list
}

managed_csv() { managed_list | paste -sd, - ; }

# Materializes MANAGED_ARR / ALL_ARR / PREP_MANAGED_ARR / PREP_ALL_ARR (hub first) so loops never share stdin with
# gcloud (bash 3.2 compatible). Under --aggregated-sink with folder/org scope, PREP_* contains only HUB plus projects
# explicitly passed via --managed-projects so auto-discovered scope projects are never mutated unexpectedly.
load_project_arrays() {
  local p
  MANAGED_ARR=()
  while IFS= read -r p; do
    MANAGED_ARR+=("$p")
  done < <(managed_list)
  ALL_ARR=("$HUB" ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"})
  SCOPE_ID_ARR=()
  while IFS= read -r p; do
    SCOPE_ID_ARR+=("$p")
  done < <(split_csv "$SCOPE_IDS")
  PREP_MANAGED_ARR=()
  if [[ "${AGGREGATED_SINK:-0}" == "1" && "${SCOPE_TYPE:-projects}" != "projects" ]]; then
    if [[ -n "${MANAGED_PROJECTS:-}" ]]; then
      local prep_seen=" ${HUB} "
      while IFS= read -r p; do
        p="$(printf '%s' "$p" | tr '[:upper:]' '[:lower:]')"
        [[ "$p" =~ ^[a-z][a-z0-9.:-]{4,99}$ ]] || continue
        if [[ "$prep_seen" != *" ${p} "* ]]; then
          prep_seen="${prep_seen}${p} "
          PREP_MANAGED_ARR+=("$p")
        fi
      done < <(split_csv "$MANAGED_PROJECTS")
    fi
  else
    PREP_MANAGED_ARR=(${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"})
  fi
  PREP_ALL_ARR=("$HUB" ${PREP_MANAGED_ARR[@]+"${PREP_MANAGED_ARR[@]}"})
}

# hub_in_aggregated_scope: returns 0 when HUB is confirmed inside one of SCOPE_ID_ARR for SCOPE_TYPE
# (folder|organization), or 1 when HUB is outside or ancestry cannot be confirmed in live mode.
# In --dry-run with organization scope and unreadable ancestry (offline stub), assumes HUB belongs to the target
# organization unless ORG_ID / PREFLIGHT_ORG_ID / ancestry reports a different organization.
hub_in_aggregated_scope() {
  local stype="${SCOPE_TYPE:-projects}" anc="" aid="" atype="" sid="" ptype="" pid="" hub_org=""
  [[ "$stype" == "folder" || "$stype" == "organization" ]] || return 1
  anc="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud projects get-ancestors "$HUB" \
    --format='value(id,type)' </dev/null 2>/dev/null || true)"
  if [[ -n "$anc" ]]; then
    while read -r aid atype; do
      [[ "$atype" == "$stype" && -n "$aid" ]] || continue
      for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
        [[ "$aid" == "$sid" ]] && return 0
      done
    done <<<"$anc"
    return 1
  fi
  read -r ptype pid < <(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud projects describe "$HUB" \
    --format='value(parent.type,parent.id)' </dev/null 2>/dev/null || true) || true
  if [[ "$ptype" == "$stype" && -n "$pid" ]]; then
    for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
      [[ "$pid" == "$sid" ]] && return 0
    done
    return 1
  fi
  if [[ "$stype" == "organization" ]]; then
    hub_org="${ORG_ID:-${PREFLIGHT_ORG_ID:-}}"
    if [[ -n "$hub_org" ]]; then
      for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
        [[ "$hub_org" == "$sid" ]] && return 0
      done
      return 1
    fi
    [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  fi
  return 1
}

# ---------------------------------------------------------------------------
# Upgrades / re-runs keep what the running service already has
# ---------------------------------------------------------------------------
# deploy.sh replaces EVERY environment variable of the service and the Enforcer job (--set-env-vars), so a re-run that
# omits a flag of the first install would silently drop it (managed projects, --mode auto, spend caps, time zone,
# Shared VPC egress, ...). load_current_service_env reads the plain env vars of the running service once (NAME=VALUE
# lines; empty on a first install or when the service cannot be read) and inherit_service_settings applies every
# setting this run does not give. Flags always win.
CURRENT_SERVICE_ENV=""
CURRENT_SERVICE_SECRETS=""
CURRENT_SERVICE_KMS_KEY=""
CURRENT_SERVICE_MEMORY=""
CURRENT_SERVICE_ENV_LOADED=0
SERVICE_SETTINGS_INHERITED=0
EXTRA_ENV_PAIRS=()
load_current_service_env() {
  # Never interactive: on a fresh project run.googleapis.com is not enabled yet and gcloud would otherwise wait on
  # "enable and retry? (y/N)" forever (live rehearsal finding).
  CURRENT_SERVICE_ENV_LOADED=1
  CURRENT_SERVICE_ENV=""
  CURRENT_SERVICE_SECRETS=""
  CURRENT_SERVICE_KMS_KEY=""
  CURRENT_SERVICE_SA=""
  CURRENT_SERVICE_MEMORY=""
  local raw line kind rest
  raw="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run services describe "$SERVICE_NAME" --project="$HUB" \
      --region="$REGION" --format=json </dev/null 2>/dev/null | python3 -c '
import json, sys
try:
    svc = json.load(sys.stdin)
except Exception:
    sys.exit(0)
tpl = (svc.get("spec") or {}).get("template") or {}
ann = (tpl.get("metadata") or {}).get("annotations") or {}
kms = ann.get("run.googleapis.com/encryption-key")
if isinstance(kms, str) and kms and "\n" not in kms and "\r" not in kms:
    print("KMS:" + kms)
sa = (tpl.get("spec") or {}).get("serviceAccountName")
if isinstance(sa, str) and sa and "\n" not in sa and "\r" not in sa:
    print("SA:" + sa)
containers = (tpl.get("spec") or {}).get("containers") or (svc.get("template") or {}).get("containers") or []
c0 = containers[0] if containers and isinstance(containers[0], dict) else {}
mem = ((c0.get("resources") or {}).get("limits") or {}).get("memory")
if isinstance(mem, str) and mem.strip() and "\n" not in mem and "\r" not in mem:
    print("MEM:" + mem.strip())
for env in (c0.get("env") or []):
    if not isinstance(env, dict):
        continue
    name = env.get("name")
    if not isinstance(name, str) or not name or "\n" in name or "\r" in name:
        continue
    val = env.get("value")
    if isinstance(val, str) and "\n" not in val and "\r" not in val:
        print("ENV:%s=%s" % (name, val))
        continue
    sref = (env.get("valueFrom") or {}).get("secretKeyRef")
    if isinstance(sref, dict) and name != "BOOTSTRAP_ADMIN_KEY":
        sname, skey = sref.get("name"), sref.get("key")
        if isinstance(sname, str) and sname and isinstance(skey, str) and skey:
            if "\n" not in sname and "\r" not in sname and "\n" not in skey and "\r" not in skey:
                print("SEC:%s=%s:%s" % (name, sname, skey))
' 2>/dev/null || true)"
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    kind="${line%%:*}"
    rest="${line#*:}"
    case "$kind" in
      ENV) CURRENT_SERVICE_ENV="${CURRENT_SERVICE_ENV:+${CURRENT_SERVICE_ENV}$'\n'}${rest}" ;;
      SEC) CURRENT_SERVICE_SECRETS="${CURRENT_SERVICE_SECRETS:+${CURRENT_SERVICE_SECRETS}$'\n'}${rest}" ;;
      KMS) CURRENT_SERVICE_KMS_KEY="$rest" ;;
      SA) CURRENT_SERVICE_SA="$rest" ;;
      MEM) CURRENT_SERVICE_MEMORY="$rest" ;;
    esac
  done <<<"$raw"
  return 0
}

# resolve_cloud_run_memory CURRENT_MEM LABEL: returns at least 1Gi (default), upgrading a lower legacy value (such as
# 512Mi) with a clear message and NEVER lowering a customer-configured value >= 1Gi (e.g. 2Gi, 4Gi, 1536Mi).
resolve_cloud_run_memory() {
  local current="${1:-}" label="${2:-Cloud Run container}" min_mem="1Gi" out status chosen
  if [[ -z "$current" ]]; then
    printf '%s' "$min_mem"
    return 0
  fi
  out="$(python3 -c '
import re, sys
cur = sys.argv[1].strip()
UNITS = {
    "": 1,
    "Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4, "Pi": 1024**5, "Ei": 1024**6,
    "k": 1000, "K": 1000, "M": 1000**2, "G": 1000**3, "T": 1000**4, "P": 1000**5, "E": 1000**6,
}
m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([A-Za-z]*)", cur)
if not m or m.group(2) not in UNITS:
    print("KEEP_UNKNOWN\t" + cur)
    sys.exit(0)
cur_bytes = int(float(m.group(1)) * UNITS[m.group(2)])
min_bytes = 1024 ** 3  # 1Gi
if cur_bytes < min_bytes:
    print("RAISE\t1Gi")
elif cur_bytes > min_bytes:
    print("KEEP_HIGHER\t" + cur)
else:
    print("KEEP_SAME\t" + cur)
' "$current" 2>/dev/null || printf 'KEEP_UNKNOWN\t%s' "$current")"
  status="${out%%	*}"
  chosen="${out#*	}"
  case "$status" in
    RAISE)
      info "raising ${label} memory from ${current} to ${chosen} (new default for multi-view 10k-user / 200-project workloads)" >&2
      ;;
    KEEP_HIGHER)
      info "keeping existing ${label} memory ${chosen} (>= 1Gi default)" >&2
      ;;
  esac
  printf '%s' "$chosen"
}

# state_bucket_label NAME: value of a label of the state bucket, empty when there is none or it cannot be read.
state_bucket_label() {
  CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="$HUB" --format=json \
      </dev/null 2>/dev/null | python3 -c '
import json, sys
try:
    labels = json.load(sys.stdin).get("labels")
except Exception:
    sys.exit(0)
value = (labels or {}).get(sys.argv[1]) if isinstance(labels, dict) else None
print(value if isinstance(value, str) else "")
' "$1" 2>/dev/null || true
}

# check_existing_deployment: read-only guards for a re-run, BEFORE anything is changed (deploy.sh).
#   1) another region: the service already runs in a different region and not in --region. A second deployment would
#      share the state bucket and double the schedulers; stop and say how to re-run in the same region or move.
#      CAPS_API_ALLOW_SECOND_REGION=1 continues.
#   2) downgrade: the running image tag (<version>-<UTC timestamp>, deploy.sh IMAGE_TAG) is newer than this checkout.
#      A rollback is a legitimate operation, so this only warns (loudly, and in the install report).
check_existing_deployment() {
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  local regions="" r others="" here=0 image="" running="" mine="${1:-}"
  regions="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run services list --project="$HUB" \
      --filter="metadata.name=${SERVICE_NAME}" --format='value(region)' </dev/null 2>/dev/null | tr ';,' '\n\n' || true)"
  for r in $regions; do
    [[ "$r" =~ ^[a-z]+(-[a-z]+)+[0-9]{1,2}$ ]] || continue
    if [[ "$r" == "$REGION" ]]; then here=1; else others="${others:+${others}, }${r}"; fi
  done
  if [[ "$here" == "0" && -n "$others" && -z "${CAPS_API_ALLOW_SECOND_REGION:-}" ]]; then
    guide_stopped_by_blockers
    guide_block invalid_input "service ${SERVICE_NAME} already runs in ${others}, not in ${REGION}" \
      "message=${SERVICE_NAME} is already deployed in ${others}; --region ${REGION} would create a second deployment"
    die "${SERVICE_NAME} is already deployed in ${others} (project ${HUB}); --region ${REGION} would create a SECOND deployment. Nothing was changed.
  [안내] 이 프로젝트에는 이미 ${others} 리전에 ${SERVICE_NAME} 이(가) 배포되어 있습니다. 다른 리전으로 다시 실행하면 서비스가 두 개가 되어
  상태 버킷을 공유하고 스케줄러가 중복 실행됩니다. 아무것도 변경하지 않았습니다. 다음 중 하나를 선택하세요:
    1) 업그레이드/재실행: 같은 명령에 --region ${others%%,*} 를 지정
    2) 리전 이전: 먼저 기존 배포 제거  scripts/teardown.sh --project ${HUB} --region ${others%%,*} --yes  → 이 명령 다시 실행
    3) 의도적으로 두 리전에 배포: CAPS_API_ALLOW_SECOND_REGION=1 을 붙여 다시 실행 (--service-name 을 다르게 주는 것을 권장)
  확인: gcloud run services list --project=${HUB} --filter=metadata.name=${SERVICE_NAME} --format='value(region)'"
  fi
  [[ "$here" == "1" && -n "$mine" ]] || return 0
  image="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run services describe "$SERVICE_NAME" --project="$HUB" --region="$REGION" \
      --format='value(spec.template.spec.containers[0].image)' </dev/null 2>/dev/null | head -n 1 || true)"
  running="$(printf '%s' "$image" | sed -n \
    -e 's/@sha256:[0-9a-fA-F]\{64\}$//' \
    -e 's/^.*:\([0-9][0-9A-Za-z.+-]*\)-[0-9]\{8\}-[0-9]\{6\}$/\1/p' \
    -e 's/^.*:\([0-9][0-9A-Za-z.+-]*\)-[0-9a-f]\{7,12\}$/\1/p' | head -n 1)"
  [[ -n "$running" ]] || return 0
  if python3 - "$running" "$mine" <<'PYVER' 2>/dev/null
import re, sys
def key(v):
    base = v.split("+", 1)[0]
    if "-" in base:
        core, pre = base.split("-", 1)
        is_release = 0
        pre_parts = tuple(
            (0, int(p)) if p.isdigit() else (1, p.lower())
            for p in re.findall(r"[0-9]+|[A-Za-z]+", pre)
        )
    else:
        core, is_release, pre_parts = base, 1, ()
    nums = tuple(int(x) for x in re.findall(r"[0-9]+", core)[:4])
    nums = nums + (0,) * (4 - len(nums))
    return (nums, is_release, pre_parts)
sys.exit(0 if key(sys.argv[1]) > key(sys.argv[2]) else 1)
PYVER
  then
    warn "DOWNGRADE: the running service is v${running} and this installer is v${mine}. Continuing replaces it with the OLDER version; settings and data written by v${running} may not be understood by v${mine}. [안내] 다운그레이드입니다: 실행 중인 서비스는 v${running}, 지금 설치하려는 버전은 v${mine} 입니다. 의도한 롤백이 아니라면 중단(Ctrl+C)하고 CAPS_API_REF=v${running} 로 다시 실행하세요."
  fi
  return 0
}

# current_service_env NAME: the value NAME has on the running service (empty when unset or unreadable).
current_service_env() {
  [[ -n "$CURRENT_SERVICE_ENV" ]] || return 0
  printf '%s\n' "$CURRENT_SERVICE_ENV" | awk -v k="$1" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }'
}

# org_roles_already_granted ORG_ID "member|role"...: true only when every pair is bound on the organization without a
# condition. Read-only; an unreadable policy counts as "not granted", so the instructions are still printed.
org_roles_already_granted() {
  local org="$1" policy=""
  shift
  [[ $# -gt 0 ]] || return 1
  policy="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud organizations get-iam-policy "$org" --format=json </dev/null 2>/dev/null || true)"
  [[ -n "$policy" ]] || return 1
  printf '%s' "$policy" | python3 -c '
import json, sys
try:
    policy = json.load(sys.stdin)
    have = {(m, b.get("role")) for b in policy.get("bindings") or [] if not b.get("condition") for m in b.get("members") or []}
except Exception:
    sys.exit(1)
sys.exit(0 if all(tuple(p.split("|", 1)) in have for p in sys.argv[1:]) else 1)
' "$@"
}

# Env keys managed by deploy.sh / inherit_service_settings (plus Cloud Run reserved vars).
# Unrecognized plain env vars on the running service are preserved verbatim in EXTRA_ENV_PAIRS; keys listed here
# are handled explicitly (e.g. MODEL_VIOLATION_ACTION resets to notify, invalid typed DENY_*/SERVICE_ACCOUNT_CAPS
# values are dropped, and cleared flags stay cleared).
_CAPS_MANAGED_ENV_KEYS="PROJECT_ID HUB_REGION SERVICE_NAME AUDIT_DATASET_ID AUDIT_PROJECT_ID DATASET_MODE SETTINGS_BUCKET PUBLIC_BASE_URL RUNTIME_SERVICE_ACCOUNT ENFORCER_SERVICE_ACCOUNT ENFORCEMENT_BACKEND ENFORCEMENT_MODE ENFORCEMENT_JOB DENY_ATTACHMENT SPEND_CAPS_ENABLED MODEL_VIOLATION_ACTION SCAN_ALL_PROJECTS SCAN_PROJECTS SCOPE_TYPE SCOPE_IDS ORG_ID VPC_NETWORK VPC_SUBNET VPC_EGRESS USAGE_EVENTS_TOPIC USAGE_EVENTS_SUBSCRIPTION REALTIME QUOTA_CONTACT_EMAIL BIGQUERY_KMS_KEY KMS_KEY BILLING_ACCOUNT_ID CAP_SCOPE VERTEX_USER_HEADER_LABEL METERED_SURFACES MODEL_VIOLATION_BLOCK_SCOPE MODEL_PUBLISHERS LONG_CONTEXT_THRESHOLD_TOKENS PROVISIONED_THROUGHPUT_COST VERTEX_LOGGING_ENDPOINT SERVICE_ACCOUNT_SUBJECTS SERVICE_ACCOUNT_CAPS BLOCK_BATCH_PREDICTION OIDC_ALLOWED_SERVICE_ACCOUNTS OIDC_INTERNAL_SERVICE_ACCOUNTS WORKSPACE_TIMEZONE DENY_POLICY_ID DENY_OVERFLOW DENY_OVERFLOW_TAG_KEY DENY_SHARD_PRINCIPALS DENY_SHARD_BYTES DENY_RESOURCE_BYTES DENY_CAPACITY_RESERVE USAGE_SOURCE CLOUD_RUN_INVOKER_IAM PYTHONPATH BOOTSTRAP_ADMIN_KEY K_SERVICE K_REVISION K_CONFIGURATION PORT"

# Preserves USAGE_SOURCE from an existing Cloud Run deployment during prepare.sh / install.sh upgrades before bq checks.
inherit_usage_source_if_unset() {
  [[ "${USAGE_SOURCE_EXPLICIT:-0}" != "1" ]] || return 0
  if [[ -z "$CURRENT_SERVICE_ENV" && "${CURRENT_SERVICE_ENV_LOADED:-0}" != "1" ]]; then
    load_current_service_env
    CURRENT_SERVICE_ENV_LOADED=1
  fi
  local v
  v="$(current_service_env USAGE_SOURCE)"
  if [[ "$v" == "auto" || "$v" == "bigquery" || "$v" == "logging" ]]; then
    USAGE_SOURCE="$v"
  fi
  return 0
}

warn_logging_usage_source() {
  [[ "${USAGE_SOURCE:-auto}" == "logging" ]] || return 0
  warn "USAGE_SOURCE=logging (No-BigQuery mode): BigQuery dataset, sinks, API and roles are skipped. Caveats: (1) Gemini Enterprise per-user request counts are unavailable; (2) history is limited to Cloud Logging bucket retention (default 30 days); (3) >15 projects are not supported in logging mode (Cloud Logging Read API 60 QPM limit). [안내] BigQuery 미사용(logging) 모드 제약: (1) Gemini Enterprise 사용자별 요청 수 집계 불가, (2) Cloud Logging 보존 기간(기본 30일)으로 이력 제한, (3) 15개 초과 프로젝트 미지원."
  if [[ ${#ALL_ARR[@]} -gt 15 ]]; then
    warn "USAGE_SOURCE=logging configured with ${#ALL_ARR[@]} projects (>15): more than 15 projects are not supported in logging mode. Reduce managed projects to <=15 or switch to --usage-source auto|bigquery."
  fi
  return 0
}

inherit_service_settings() {
  SERVICE_SETTINGS_INHERITED=1
  EXTRA_ENV_PAIRS=()
  [[ -n "$CURRENT_SERVICE_ENV" || -n "${CURRENT_SERVICE_KMS_KEY:-}" || -n "${CURRENT_SERVICE_SA:-}" ]] || return 0
  local v var kept=()
  v="$(current_service_env SCOPE_TYPE)"
  if [[ "$SCOPE_TYPE_EXPLICIT" != "1" && ( "$v" == "folder" || "$v" == "organization" ) ]]; then
    die "the running service ${SERVICE_NAME} governs ${v} $(current_service_env SCOPE_IDS). Re-run with the same scope
  (--scope-type ${v} --scope-ids $(current_service_env SCOPE_IDS)) or with --scope-type projects to drop it."
  fi
  if [[ -z "$MANAGED_PROJECTS" && "$MANAGED_PROJECTS_CLEAR" != "1" && "$SCOPE_TYPE" == "projects" ]]; then
    v="$(current_service_env SCAN_PROJECTS)"
    if [[ "$v" =~ ^[a-z0-9.:,-]+$ ]]; then MANAGED_PROJECTS="$v"; kept+=("managed projects ${v}"); fi
  fi
  if [[ "${DATASET_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env AUDIT_DATASET_ID)"
    if [[ -n "$v" && "$v" =~ ^[A-Za-z0-9_]+$ && ${#v} -le 1024 && "$v" != "$DATASET" ]]; then
      DATASET="$v"; kept+=("--dataset ${v}")
    fi
  fi
  if [[ "${DATASET_MODE_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env DATASET_MODE)"
    if [[ "$v" == "per_project" && "$DATASET_MODE" != "per_project" ]]; then
      DATASET_MODE="per_project"; AUDIT_PROJECT=""; kept+=("--per-project-datasets")
    elif [[ "$v" == "central" && "$DATASET_MODE" != "central" ]]; then
      DATASET_MODE="central"; AUDIT_PROJECT="${AUDIT_PROJECT:-$HUB}"
    fi
  fi
  if [[ "$DATASET_MODE" == "central" && "${AUDIT_PROJECT_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env AUDIT_PROJECT_ID)"
    if [[ -n "$v" && "$v" =~ ^[a-z][a-z0-9.:-]{4,99}$ && "$v" != "$AUDIT_PROJECT" ]]; then
      AUDIT_PROJECT="$v"; kept+=("--audit-project ${v}")
    fi
  fi
  if [[ "${VERTEX_LOGGING_ENDPOINT_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env VERTEX_LOGGING_ENDPOINT)"
    if [[ -n "$v" && "$v" =~ $_CAPS_VERTEX_LOGGING_ENDPOINT_RE && "$v" != "$VERTEX_LOGGING_ENDPOINT" ]]; then
      VERTEX_LOGGING_ENDPOINT="$v"; kept+=("VERTEX_LOGGING_ENDPOINT=${v}")
    fi
  fi
  if [[ -z "$KMS_KEY" ]]; then
    v="$(current_service_env KMS_KEY)"
    [[ -n "$v" ]] || v="${CURRENT_SERVICE_KMS_KEY:-}"
    if [[ "$v" == "auto" || "$v" =~ $_CAPS_KMS_KEY_RE ]]; then
      KMS_KEY="$v"; kept+=("--kms-key ${v}")
    fi
  fi
  if [[ -z "$DATASET_KMS_KEY" && "${KMS_KEY_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env BIGQUERY_KMS_KEY)"
    if [[ "$v" =~ $_CAPS_KMS_KEY_RE ]]; then
      DATASET_KMS_KEY="$v"
      [[ "$v" != "$KMS_KEY" ]] && kept+=("--dataset-kms-key ${v}")
      if [[ "${DATASET_LOCATION_EXPLICIT:-0}" != "1" ]]; then
        local _dloc
        _dloc="$(kms_location "$DATASET_KMS_KEY")"
        if [[ -n "$_dloc" && "$_dloc" != "$(printf '%s' "$DATASET_LOCATION" | tr '[:upper:]' '[:lower:]')" ]]; then
          DATASET_LOCATION="$_dloc"
          kept+=("--dataset-location ${_dloc}")
          guide_ctx dataset_location "$DATASET_LOCATION"
        fi
      fi
    fi
  fi
  if [[ "${SCAN_ALL_PROJECTS_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env SCAN_ALL_PROJECTS)"
    if [[ -n "$v" ]] && v="$(_norm_bool "$v" 2>/dev/null)"; then
      SCAN_ALL_PROJECTS="$v"
      [[ "$v" != "true" ]] && kept+=("SCAN_ALL_PROJECTS=${v}")
    fi
  fi
  if [[ "${PUBLIC_BASE_URL_EXPLICIT:-0}" != "1" && -z "${PUBLIC_BASE_URL:-}" ]]; then
    v="$(current_service_env PUBLIC_BASE_URL)"
    if _is_inheritable_env "$v" && [[ "$v" =~ ^https://[^[:space:]]+(,https://[^[:space:]]+)*$ ]]; then
      PUBLIC_BASE_URL="$v"
      kept+=("PUBLIC_BASE_URL=${v}")
    fi
  fi
  local _hub_sa_dom _sa_local
  _hub_sa_dom="$(sa_domain "$HUB")"
  if [[ "${API_SA_ID_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env RUNTIME_SERVICE_ACCOUNT)"
    [[ -n "$v" ]] || v="${CURRENT_SERVICE_SA:-}"
    if [[ "$v" == *"@${_hub_sa_dom}" ]]; then
      _sa_local="${v%@*}"
      if [[ "$_sa_local" =~ ^[a-z][-a-z0-9]{4,28}[a-z0-9]$ && "$_sa_local" != "$API_SA_ID" ]]; then
        API_SA_ID="$_sa_local"
        API_SA="$v"
        kept+=("API_SA_ID=${API_SA_ID}")
      fi
    fi
  fi
  if [[ "${ENFORCER_SA_ID_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env ENFORCER_SERVICE_ACCOUNT)"
    if [[ "$v" == *"@${_hub_sa_dom}" ]]; then
      _sa_local="${v%@*}"
      if [[ "$_sa_local" =~ ^[a-z][-a-z0-9]{4,28}[a-z0-9]$ && "$_sa_local" != "$ENFORCER_SA_ID" ]]; then
        ENFORCER_SA_ID="$_sa_local"
        ENFORCER_SA="$v"
        kept+=("ENFORCER_SA_ID=${ENFORCER_SA_ID}")
      fi
    fi
  fi
  if [[ "${REALTIME_EXPLICIT:-0}" != "1" ]]; then
    v="$(current_service_env REALTIME)"
    if [[ -n "$v" ]] && v="$(_norm_bool "$v" 2>/dev/null)"; then
      if [[ "$v" == "false" && "$REALTIME" != "0" ]]; then
        REALTIME=0; kept+=("--no-realtime")
      fi
    elif [[ -n "$(current_service_env PROJECT_ID)" && -z "$(current_service_env USAGE_EVENTS_TOPIC)" && "$REALTIME" != "0" ]]; then
      REALTIME=0; kept+=("--no-realtime")
    fi
  fi
  v="$(current_service_env ENFORCEMENT_MODE)"
  if [[ "$MODE_EXPLICIT" != "1" && ( "$v" == "manual" || "$v" == "auto" ) && "$v" != "$MODE" ]]; then
    MODE="$v"; kept+=("--mode ${v}")
  fi
  v="$(current_service_env ENFORCEMENT_BACKEND)"
  if [[ "$ENFORCEMENT_BACKEND_EXPLICIT" != "1" && ( "$v" == "iam_deny" || "$v" == "notify_only" ) && "$v" != "$ENFORCEMENT_BACKEND" ]]; then
    ENFORCEMENT_BACKEND="$v"; kept+=("--enforcement-backend ${v}")
  fi
  v="$(current_service_env USAGE_SOURCE)"
  if [[ "${USAGE_SOURCE_EXPLICIT:-0}" != "1" && ( "$v" == "auto" || "$v" == "bigquery" || "$v" == "logging" ) && "$v" != "$USAGE_SOURCE" ]]; then
    USAGE_SOURCE="$v"; kept+=("--usage-source ${v}")
  fi
  v="$(current_service_env DENY_ATTACHMENT)"
  if [[ "$DENY_ATTACHMENT_EXPLICIT" != "1" && ( "$v" == "projects" || "$v" == "scope" || "$v" == "auto" ) && "$v" != "$DENY_ATTACHMENT" ]]; then
    DENY_ATTACHMENT="$v"; kept+=("--deny-attachment ${v}")
  fi
  # MODEL_VIOLATION_ACTION is deliberately NOT inherited: an upgrade moves to the safe default (notify) unless this run
  # passes --model-violation-action block_service explicitly. Say so: rules that blocked until now only notify afterwards.
  if [[ "$(current_service_env MODEL_VIOLATION_ACTION)" == "block_service" && "$MODEL_VIOLATION_ACTION" != "block_service" ]]; then
    warn "model rules of this deployment block today (MODEL_VIOLATION_ACTION=block_service) and will only notify after this run. To keep blocking, re-run with: --model-violation-action block_service [한국어] 지금은 모델 규칙 위반을 차단하지만 이번 실행 뒤에는 알림만 보냅니다. 차단을 유지하려면 --model-violation-action block_service 를 붙여 실행하세요."
  fi
  v="$(current_service_env BILLING_ACCOUNT_ID)"
  if [[ -z "$BILLING_ACCOUNT" && "$v" =~ ^[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{6}$ ]]; then
    BILLING_ACCOUNT="$v"; kept+=("--billing-account ${v}")
  fi
  if [[ "$SPEND_CAPS" != "true" && "$(current_service_env SPEND_CAPS_ENABLED)" == "true" ]]; then
    SPEND_CAPS="true"; kept+=("--spend-caps")
  fi
  v="$(current_service_env QUOTA_CONTACT_EMAIL)"
  if [[ -z "$QUOTA_CONTACT_EMAIL" ]] && _is_inheritable_env "$v"; then QUOTA_CONTACT_EMAIL="$v"; kept+=("--quota-contact-email"); fi
  # Shared VPC / Direct VPC egress of an earlier run (unless this run passes --vpc-network, or none to clear it).
  if [[ -z "$VPC_NETWORK" && "${CLEAR_VPC_NETWORK:-0}" != "1" ]]; then
    local net sub egress
    net="$(current_service_env VPC_NETWORK)"; sub="$(current_service_env VPC_SUBNET)"; egress="$(current_service_env VPC_EGRESS)"
    if _is_inheritable_env "$net" && _is_inheritable_env "$sub"; then
      VPC_NETWORK="$net"; VPC_SUBNET="$sub"
      [[ -z "$VPC_EGRESS" && ( "$egress" == "all-traffic" || "$egress" == "private-ranges-only" ) ]] && VPC_EGRESS="$egress"
      kept+=("--vpc-network ${net} --vpc-subnet ${sub} (pass --vpc-network none to clear)")
    fi
  fi
  for var in WORKSPACE_TIMEZONE CAP_SCOPE VERTEX_USER_HEADER_LABEL METERED_SURFACES MODEL_VIOLATION_BLOCK_SCOPE \
             MODEL_PUBLISHERS LONG_CONTEXT_THRESHOLD_TOKENS PROVISIONED_THROUGHPUT_COST SERVICE_ACCOUNT_SUBJECTS \
             SERVICE_ACCOUNT_CAPS BLOCK_BATCH_PREDICTION \
             OIDC_ALLOWED_SERVICE_ACCOUNTS OIDC_INTERNAL_SERVICE_ACCOUNTS \
             DENY_POLICY_ID DENY_OVERFLOW DENY_OVERFLOW_TAG_KEY DENY_SHARD_PRINCIPALS DENY_SHARD_BYTES \
             DENY_RESOURCE_BYTES DENY_CAPACITY_RESERVE; do
    [[ -z "${!var:-}" ]] || continue
    v="$(current_service_env "$var")"
    _is_inheritable_env "$v" || continue
    case "$var" in
      WORKSPACE_TIMEZONE)
        [[ "$v" =~ ^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$ ]] || continue ;;
      DENY_POLICY_ID)
        [[ "$v" != "gcp-ai-caps-project-cap" && "$v" =~ ^gcp-ai-caps-[a-z0-9]([a-z0-9-]{0,45}[a-z0-9])?$ ]] || continue ;;
      DENY_OVERFLOW_TAG_KEY)
        [[ "$v" =~ ^[0-9]{1,30}/[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$ ]] || continue ;;
      DENY_OVERFLOW|BLOCK_BATCH_PREDICTION)
        v="$(_norm_bool "$v")" || continue ;;
      SERVICE_ACCOUNT_CAPS)
        [[ "$v" == "explicit_only" || "$v" == "inherit" ]] || continue ;;
      DENY_SHARD_PRINCIPALS)
        [[ "$v" =~ ^[0-9]{1,4}$ && "$v" -ge 25 && "$v" -le 2500 ]] || continue ;;
      DENY_SHARD_BYTES)
        [[ "$v" =~ ^[0-9]{1,6}$ && "$v" -ge 8000 && "$v" -le 250000 ]] || continue ;;
      DENY_RESOURCE_BYTES)
        [[ "$v" =~ ^[0-9]{1,6}$ && "$v" -ge 50000 && "$v" -le 350000 ]] || continue ;;
      DENY_CAPACITY_RESERVE)
        [[ "$v" =~ ^[0-9]{1,4}$ && "$v" -ge 0 && "$v" -le 2500 ]] || continue ;;
    esac
    printf -v "$var" '%s' "$v"
    kept+=("${var}=${v}")
  done
  if [[ -n "$CURRENT_SERVICE_ENV" ]]; then
    local _line _k _v
    while IFS= read -r _line; do
      [[ -n "$_line" && "$_line" == *=* ]] || continue
      _k="${_line%%=*}"
      _v="${_line#*=}"
      [[ "$_k" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
      [[ " ${_CAPS_MANAGED_ENV_KEYS} " == *" ${_k} "* ]] && continue
      if ! _is_inheritable_env "$_v"; then
        warn "skipping inherited env var ${_k} (empty or contains '|', single quote, or double quote)"
        continue
      fi
      EXTRA_ENV_PAIRS+=("${_k}=${_v}")
      kept+=("${_k}=${_v}")
    done <<<"$CURRENT_SERVICE_ENV"
  fi
  if [[ ${#kept[@]} -gt 0 ]]; then
    log "keeping the settings of the running service ${SERVICE_NAME} (flags on this run win):"
    for v in "${kept[@]}"; do info "  ${v}"; done
    guide_caps_context
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
PREFLIGHT_KEYS_RE='^PREFLIGHT_[A-Z_]+$'

# Loads PREFLIGHT_* assignments from FILE without sourcing it (values are filtered to a safe charset).
load_preflight_env() {
  local file="$1" key val
  [[ -f "$file" ]] || return 0
  if [[ "${CAPS_API_PREFLIGHT_OWNER_PID:-}" == "$$" && -n "${CAPS_API_PREFLIGHT_OWNED:-}" && -f "${CAPS_API_PREFLIGHT_OWNED:-}" ]]; then
    guide_add_cleanup '[[ "${CAPS_API_PREFLIGHT_OWNER_PID:-}" == "$$" ]] && rm -f "${CAPS_API_PREFLIGHT_OWNED:-}"'
  fi
  while IFS='=' read -r key val; do
    [[ "$key" =~ $PREFLIGHT_KEYS_RE ]] || continue
    val="$(printf '%s' "$val" | tr -cd 'A-Za-z0-9_.:/,@=+-')"
    printf -v "$key" '%s' "$val"
    export "${key?}"
  done <"$file"
  return 0
}

preflight_args() {
  local p_managed="${MANAGED_PROJECTS:-}" SPEND_CAPS="${SPEND_CAPS:-false}" BILLING_ACCOUNT="${BILLING_ACCOUNT:-}"
  local p_vpc_net="${VPC_NETWORK:-}" p_vpc_sub="${VPC_SUBNET:-}" p_vpc_egress="${VPC_EGRESS:-}"
  local p_backend="${ENFORCEMENT_BACKEND:-iam_deny}" p_deny_att="${DENY_ATTACHMENT:-projects}"
  local p_usage_source="${USAGE_SOURCE:-auto}"
  local p_kms="${KMS_KEY:-}" p_audit="${AUDIT_PROJECT:-}" p_ds_mode="${DATASET_MODE:-central}"
  local p_dataset="${DATASET:-}" p_ds_loc="${DATASET_LOCATION:-}" p_realtime="${REALTIME:-1}"
  local d_ov="${DENY_OVERFLOW:-}" d_tkey="${DENY_OVERFLOW_TAG_KEY:-}" qce="${QUOTA_CONTACT_EMAIL:-}"
  # When called before inherit_service_settings (e.g. install.sh --preflight-only or standalone preflight_args),
  # read the running service at most once so preflight evaluates the effective deployment settings without
  # redundant describe calls. deploy.sh sets SERVICE_SETTINGS_INHERITED=1 beforehand.
  if [[ "${SERVICE_SETTINGS_INHERITED:-0}" != "1" ]]; then
    if [[ -z "$CURRENT_SERVICE_ENV" && "${CURRENT_SERVICE_ENV_LOADED:-0}" != "1" && "${DRY_RUN:-0}" != "1" ]]; then
      load_current_service_env
      CURRENT_SERVICE_ENV_LOADED=1
    fi
    if [[ -n "$CURRENT_SERVICE_ENV" || -n "${CURRENT_SERVICE_KMS_KEY:-}" ]]; then
      local _pv
      if [[ -z "$p_managed" && "${MANAGED_PROJECTS_CLEAR:-0}" != "1" && "$SCOPE_TYPE" == "projects" ]]; then
        _pv="$(current_service_env SCAN_PROJECTS)"
        [[ "$_pv" =~ ^[a-z0-9.:,-]+$ ]] && p_managed="$_pv"
      fi
      if [[ "$SPEND_CAPS" != "true" && "$(current_service_env SPEND_CAPS_ENABLED)" == "true" ]]; then
        SPEND_CAPS="true"
      fi
      if [[ -z "$BILLING_ACCOUNT" ]]; then
        _pv="$(current_service_env BILLING_ACCOUNT_ID)"
        [[ "$_pv" =~ ^[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{6}$ ]] && BILLING_ACCOUNT="$_pv"
      fi
      if [[ -z "$p_vpc_net" && "${CLEAR_VPC_NETWORK:-0}" != "1" ]]; then
        local _pnet _psub _peg
        _pnet="$(current_service_env VPC_NETWORK)"; _psub="$(current_service_env VPC_SUBNET)"; _peg="$(current_service_env VPC_EGRESS)"
        if _is_inheritable_env "$_pnet" && _is_inheritable_env "$_psub"; then
          p_vpc_net="$_pnet"; p_vpc_sub="$_psub"
          [[ -z "$p_vpc_egress" && ( "$_peg" == "all-traffic" || "$_peg" == "private-ranges-only" ) ]] && p_vpc_egress="$_peg"
        fi
      fi
      if [[ "${ENFORCEMENT_BACKEND_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env ENFORCEMENT_BACKEND)"
        [[ "$_pv" == "iam_deny" || "$_pv" == "notify_only" ]] && p_backend="$_pv"
      fi
      if [[ "${USAGE_SOURCE_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env USAGE_SOURCE)"
        [[ "$_pv" == "auto" || "$_pv" == "bigquery" || "$_pv" == "logging" ]] && p_usage_source="$_pv"
      fi
      if [[ "${DENY_ATTACHMENT_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env DENY_ATTACHMENT)"
        [[ "$_pv" == "projects" || "$_pv" == "scope" || "$_pv" == "auto" ]] && p_deny_att="$_pv"
      fi
      if [[ -z "$p_kms" ]]; then
        _pv="$(current_service_env KMS_KEY)"
        [[ -n "$_pv" ]] || _pv="${CURRENT_SERVICE_KMS_KEY:-}"
        [[ "$_pv" == "auto" || "$_pv" =~ $_CAPS_KMS_KEY_RE ]] && p_kms="$_pv"
      fi
      if [[ -z "${DATASET_KMS_KEY:-}" && "${KMS_KEY_EXPLICIT:-0}" != "1" && "${DATASET_LOCATION_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env BIGQUERY_KMS_KEY)"
        if [[ "$_pv" =~ $_CAPS_KMS_KEY_RE ]]; then
          local _p_dloc
          _p_dloc="$(kms_location "$_pv")"
          [[ -n "$_p_dloc" ]] && p_ds_loc="$_p_dloc"
        fi
      fi
      if [[ "${DATASET_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env AUDIT_DATASET_ID)"
        [[ -n "$_pv" && "$_pv" =~ ^[A-Za-z0-9_]+$ && ${#_pv} -le 1024 ]] && p_dataset="$_pv"
      fi
      if [[ "${DATASET_MODE_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env DATASET_MODE)"
        [[ "$_pv" == "per_project" ]] && { p_ds_mode="per_project"; p_audit=""; }
        [[ "$_pv" == "central" ]] && p_ds_mode="central"
      fi
      if [[ "$p_ds_mode" == "central" && "${AUDIT_PROJECT_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env AUDIT_PROJECT_ID)"
        [[ -n "$_pv" && "$_pv" =~ ^[a-z][a-z0-9.:-]{4,99}$ ]] && p_audit="$_pv"
      fi
      [[ -z "$d_ov" ]] && d_ov="$(current_service_env DENY_OVERFLOW)"
      [[ -z "$d_tkey" ]] && d_tkey="$(current_service_env DENY_OVERFLOW_TAG_KEY)"
      [[ -z "$qce" ]] && qce="$(current_service_env QUOTA_CONTACT_EMAIL)"
      if [[ "${REALTIME_EXPLICIT:-0}" != "1" ]]; then
        _pv="$(current_service_env REALTIME)"
        if [[ -n "$_pv" ]] && _pv="$(_norm_bool "$_pv" 2>/dev/null)"; then
          [[ "$_pv" == "false" ]] && p_realtime="0"
        elif [[ -n "$(current_service_env PROJECT_ID)" && -z "$(current_service_env USAGE_EVENTS_TOPIC)" ]]; then
          p_realtime="0"
        fi
      fi
    fi
  fi
  local -a args=(--project "$HUB" --quota-project "$HUB" --region "$REGION" --dataset "$p_dataset"
                 --service-name "$SERVICE_NAME" --lang "$PREFLIGHT_LANG" --deny-attachment "$p_deny_att"
                 --enforcement-backend "$p_backend" --usage-source "$p_usage_source")
  [[ -n "$p_ds_loc" ]] && args+=(--dataset-location "$p_ds_loc")
  [[ -n "$p_kms" ]] && args+=(--kms-key "$p_kms")
  [[ -n "$p_managed" ]] && args+=(--managed-projects "$p_managed")
  [[ "$SCOPE_TYPE" != "projects" ]] && args+=(--scope-type "$SCOPE_TYPE" --scope-ids "$SCOPE_IDS")
  [[ -n "$p_audit" ]] && args+=(--audit-project "$p_audit")
  [[ "$p_ds_mode" == "per_project" ]] && args+=(--per-project-datasets)
  [[ -n "$p_vpc_net" ]] && args+=(--vpc-network "$p_vpc_net" --vpc-subnet "$p_vpc_sub")
  [[ -n "$p_vpc_egress" ]] && args+=(--vpc-egress "$p_vpc_egress")
  [[ -n "$ORG_ID" ]] && args+=(--org-id "$ORG_ID")
  [[ "${GRANT_ORG_ROLES:-0}" == "1" ]] && args+=(--grant-org-roles)
  [[ -n "$d_ov" ]] && d_ov="$(_norm_bool "$d_ov" 2>/dev/null || true)"
  [[ "$d_ov" == "true" || "$d_ov" == "false" ]] && args+=(--deny-overflow "$d_ov")
  [[ "$d_tkey" =~ ^[0-9]{1,30}/[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$ ]] && args+=(--deny-overflow-tag-key "$d_tkey")
  # The preflight must judge the SAME install: billingbudgets.googleapis.com and the billing-account grant are only
  # part of it with --spend-caps (otherwise the report claimed "handled automatically" for an API never enabled).
  [[ "${SPEND_CAPS:-false}" == "true" ]] && args+=(--spend-caps)
  [[ "$p_realtime" == "0" ]] && args+=(--no-realtime)
  [[ "${BILLING_ACCOUNT:-}" =~ ^[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{6}$ ]] && args+=(--billing-account "$BILLING_ACCOUNT")
  [[ "$qce" =~ ^[^[:space:]\|\'\"]+@[^[:space:]\|\'\"]+$ ]] && args+=(--quota-contact-email "$qce")
  args+=(--runtime-sa "$API_SA" --enforcer-sa "$ENFORCER_SA")
  printf '%s\n' "${args[@]}"
}

# run_preflight: readiness check BEFORE anything is created. Stops on blockers that the installer cannot fix itself
# (unless --skip-preflight-blockers). The PREFLIGHT_* adaptations (DRS, invoker IAM, ingress, VPC egress, Binary
# Authorization, Docker build, adoptable datasets/sinks, resolved scope projects) are exported for later steps and
# reused by the next script through CAPS_API_PREFLIGHT_ENV.
run_preflight() {
  if [[ -n "${CAPS_API_PREFLIGHT_ENV:-}" && -f "${CAPS_API_PREFLIGHT_ENV}" ]]; then
    load_preflight_env "$CAPS_API_PREFLIGHT_ENV"
    return 0
  fi
  if [[ "$SKIP_PREFLIGHT" == "1" || -n "${CAPS_API_SKIP_PREFLIGHT:-}" ]]; then
    info "preflight skipped (--skip-preflight)"
    return 0
  fi
  local -a args=()
  local line rc=0 env_file
  while IFS= read -r line; do args+=("$line"); done < <(preflight_args)
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] scripts/preflight.sh ${args[*]} --install-mode --env-file <tmp>"
    return 0
  fi
  check_local_env preflight
  log "0. Environment readiness preflight (환경 사전 점검) - nothing is created before it passes"
  if guide__on; then
    env_file="$(mktemp "${INSTALL_GUIDE_STATE}/caps-preflight.XXXXXX")"
    chmod 600 "$env_file" 2>/dev/null || true
  else
    env_file="$(mktemp "${TMPDIR:-/tmp}/caps-preflight.XXXXXX")"
    chmod 600 "$env_file" 2>/dev/null || true
    export CAPS_API_PREFLIGHT_OWNED="$env_file"
    export CAPS_API_PREFLIGHT_OWNER_PID="$$"
    guide_add_cleanup '[[ "${CAPS_API_PREFLIGHT_OWNER_PID:-}" == "$$" ]] && rm -f "${CAPS_API_PREFLIGHT_OWNED:-}"'
    if [[ -z "$(trap -p EXIT 2>/dev/null || true)" ]]; then
      trap '[[ "${CAPS_API_PREFLIGHT_OWNER_PID:-}" == "$$" ]] && rm -f "${CAPS_API_PREFLIGHT_OWNED:-}"' EXIT
    fi
  fi
  local -a json_args=()
  if guide__on; then
    # The full report (JSON) feeds the install report: blockers with owner and exact fix, adaptations, warnings.
    json_args=(--json-output "${INSTALL_GUIDE_STATE}/preflight-$$.json")
  fi
  PYTHONPATH="${ROOT_DIR}/src${PYTHONPATH:+:$PYTHONPATH}" python3 -m usage_caps_api.preflight "${args[@]}" \
    --client token --install-mode --no-strict --env-file "$env_file" ${json_args[@]+"${json_args[@]}"} || rc=$?
  [[ ${#json_args[@]} -eq 0 || ! -s "${json_args[1]}" ]] || guide__emit pfjson "${json_args[1]}"
  load_preflight_env "$env_file"
  export CAPS_API_PREFLIGHT_ENV="$env_file"
  case "$rc" in
    0|1) return 0 ;;
    2)
      if [[ "$SKIP_PREFLIGHT_BLOCKERS" == "1" ]]; then
        warn "preflight reported blockers; continuing because --skip-preflight-blockers was given"
        return 0
      fi
      guide_stopped_by_blockers
      die "preflight found blockers that the installer cannot fix (see [FAIL]/[차단] above). Nothing was created or changed.
  Fix them (the remediation script above lists the commands) and re-run, or add --skip-preflight-blockers.
  [안내] 사전 점검에서 설치를 막는 항목이 발견되어 아무 리소스도 만들지 않았습니다. 위 [차단] 항목을 조치한 뒤 다시 실행하세요." ;;
    *)
      # The check itself did not run (expired gcloud session, invalid arguments, internal error). Continuing would
      # only move the same problem into the middle of the install, with a raw gcloud error and half-created resources.
      if [[ "$SKIP_PREFLIGHT_BLOCKERS" == "1" ]]; then
        warn "preflight could not run (exit ${rc}); continuing because --skip-preflight-blockers was given"
        return 0
      fi
      guide_block preflight_unavailable "preflight exit ${rc}" "message=preflight exit ${rc} (see the error above)"
      guide_stopped_by_blockers
      die "preflight could not run (exit ${rc}; see the error above). Nothing was created or changed.
  [안내] 사전 점검을 실행하지 못했습니다(종료 코드 ${rc}). 아무 리소스도 만들지 않았습니다. 가장 흔한 원인과 조치:
    1) gcloud 로그인 만료:   gcloud auth login   →  확인: gcloud auth print-access-token >/dev/null && echo OK
    2) 서비스 계정/사칭 실행: 해당 계정으로 토큰이 발급되는지 확인 (gcloud auth print-access-token)
    3) 인자 오류: 위 'error:' 줄의 안내대로 수정
  조치 후 같은 명령을 다시 실행하세요. 점검 없이 강행하려면(권장하지 않음) --skip-preflight 를 붙입니다." ;;
  esac
}

# ---------------------------------------------------------------------------
# Local environment (the machine that runs the installer)
# ---------------------------------------------------------------------------
# check_local_env MODE: MODE install (prepare.sh / deploy.sh / install.sh: needs python3 >= 3.9 and bq) or preflight
# (read-only check: python3 only). Stops BEFORE anything is created with what is missing and how to get it, instead
# of skipping the preflight (python3) or failing in the middle of the install (bq, old gcloud).
#   python3 >= 3.9: the preflight and the install report are Python (str.removeprefix is used); the container image
#                   runs Python 3.12 and the test suite runs on 3.13; 3.9-3.11 are syntax-compatible but untested.
#   non-interactive runs (CI, pipes): gcloud prompts are disabled so a prompt can never hang the install.
CAPS_MIN_PYTHON="3.9"
check_local_env() {
  local mode="${1:-install}" pyv=""
  if ! command -v python3 >/dev/null 2>&1; then
    guide_block tool_missing "python3 not found" "message=python3 not found"
    guide_stopped_by_blockers
    die "python3 is required (python3 ${CAPS_MIN_PYTHON} or newer) and was not found. Nothing was created or changed.
  [안내] python3 가 없어 사전 점검과 설치 리포트를 실행할 수 없습니다. 아무것도 만들지 않았습니다.
    - 권장: Google Cloud Shell 에서 실행 (python3, gcloud, bq 포함)
    - 또는 Python ${CAPS_MIN_PYTHON} 이상 설치 후 'python3 --version' 으로 확인하고 다시 실행"
  fi
  if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
    pyv="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true)"
    guide_block tool_missing "python3 ${pyv} is too old" "message=python3 ${pyv} < ${CAPS_MIN_PYTHON}"
    guide_stopped_by_blockers
    die "python3 ${CAPS_MIN_PYTHON} or newer is required (found ${pyv:-unknown}). Nothing was created or changed.
  [안내] python3 버전이 낮습니다(현재 ${pyv:-확인 불가}, 필요 ${CAPS_MIN_PYTHON} 이상). Google Cloud Shell 에서 실행하거나 Python 을 올린 뒤 다시 실행하세요."
  fi
  if [[ "$mode" == "install" && "${DRY_RUN:-0}" != "1" && "${USAGE_SOURCE:-auto}" != "logging" ]] && ! command -v bq >/dev/null 2>&1; then
    guide_block tool_missing "bq not found" "message=bq CLI not found"
    guide_stopped_by_blockers
    die "bq CLI is required (it creates the BigQuery dataset and its access entries) and was not found. Nothing was created or changed.
  [안내] bq 명령이 없습니다(BigQuery 데이터세트 생성·권한 부여에 사용). 아무것도 만들지 않았습니다. 조치:
    gcloud components install bq        # 패키지 관리자로 설치한 gcloud: sudo apt-get install google-cloud-cli-bq
  확인: bq version   → 다시 실행"
  fi
  if [[ "$mode" == "install" ]] && ! command -v curl >/dev/null 2>&1; then
    warn "curl not found: Gemini Platform inference request logging cannot be enabled by the installer (the manual command is printed). [안내] curl 이 없어 추론 요청 로깅 자동 활성화를 건너뜁니다."
  fi
  if [[ ! -t 0 ]]; then
    export CLOUDSDK_CORE_DISABLE_PROMPTS=1
  fi
  return 0
}

# check_gcloud_run_flag FLAG [SUBCMD] [MODE]: checks whether this gcloud knows a 'gcloud run <SUBCMD>' flag
# (read from local help text: offline, no API call). SUBCMD defaults to "deploy"; MODE defaults to "die"
# (pass "warn" to emit a warning and return 1 without aborting, e.g. in the post-deploy allUsers fallback).
check_gcloud_run_flag() {
  local flag="$1" subcmd="${2:-deploy}" mode="${3:-die}" help msg
  local -a sub_arr=()
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  read -r -a sub_arr <<<"$subcmd"
  help="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run "${sub_arr[@]}" --help 2>/dev/null </dev/null || true)"
  # No help text at all (stubbed or broken gcloud): cannot tell, let the deploy step report it.
  [[ -n "$help" ]] || return 0
  if [[ "$help" != *"${flag#--no-}"* ]]; then
    msg="this Google Cloud CLI does not support ${flag} ('gcloud run ${subcmd} ${flag}'), which the install needs under domain restricted sharing.
  [안내] 설치된 gcloud 버전이 낮아 '${flag}' 옵션을 지원하지 않습니다(도메인 제한 공유 환경에서 필요). 조치:
    gcloud components update            # 패키지 관리자 설치본: sudo apt-get install --only-upgrade google-cloud-cli
  확인: gcloud run ${subcmd} --help | grep -- '${flag#--no-}'   → 같은 명령 다시 실행 (Cloud Shell 은 최신 버전입니다)"
    if [[ "$mode" == "warn" ]]; then
      warn "${msg}"
      return 1
    fi
    guide_block tool_missing "gcloud does not support ${flag}" "message=gcloud run ${subcmd} does not support ${flag}"
    guide_stopped_by_blockers
    die "${msg}"
  fi
  return 0
}

# ---------------------------------------------------------------------------
# APIs
# ---------------------------------------------------------------------------
# enable_apis PROJECT "required apis..." "optional apis..."
# Enables in one batch, falls back to per-API enablement; a required API that cannot be enabled aborts, optional ones
# only warn (their features use built-in fallbacks).
enable_apis() {
  local project="$1" required="$2" optional="${3:-}" api
  local -a req=() opt=()
  read -r -a req <<<"$required"
  read -r -a opt <<<"$optional"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    run gcloud services enable ${req[@]+"${req[@]}"} ${opt[@]+"${opt[@]}"} --project="$project"
    return 0
  fi
  local enabled err
  local -a req_todo=() opt_todo=()
  # `|| true`: under set -e + pipefail a failing `gcloud services list` used to end the installer silently here.
  enabled=" $(gcloud services list --enabled --project="$project" --format='value(config.name)' 2>/dev/null | tr '\n' ' ' || true) "
  for api in ${req[@]+"${req[@]}"}; do [[ "$enabled" == *" ${api} "* ]] || req_todo+=("$api"); done
  for api in ${opt[@]+"${opt[@]}"}; do
    if [[ "$enabled" == *" ${api} "* ]]; then
      FAILED_OPTIONAL_APIS=" ${FAILED_OPTIONAL_APIS:-} "
      FAILED_OPTIONAL_APIS="${FAILED_OPTIONAL_APIS// ${project}:${api} / }"
    else
      opt_todo+=("$api")
    fi
  done
  if [[ ${#req_todo[@]} -gt 0 ]] && ! gcloud services enable "${req_todo[@]}" --project="$project" --quiet >/dev/null 2>&1; then
    for api in "${req_todo[@]}"; do
      err="$(gcloud services enable "$api" --project="$project" --quiet 2>&1 >/dev/null)" \
        || die "could not enable required API ${api} on ${project}: $(printf '%s' "$err" | tail -n 3 | tr '\n' ' ')
  (billing must be linked, and the installer needs serviceusage.services.enable, e.g. roles/serviceusage.serviceUsageAdmin)
  [안내] 필수 API ${api} 를 ${project} 에서 켜지 못했습니다. 위 gcloud 오류 문구로 원인을 구분하세요(설치 리포트가 원인별 담당자와 명령을 다시 정리합니다):
    - 결제 계정 미연결: gcloud billing projects link ${project} --billing-account=<결제 계정 ID>   (확인: gcloud billing projects describe ${project})
    - 설치 계정 권한 부족: 프로젝트 소유자에게 roles/serviceusage.serviceUsageAdmin 요청
    - 조직 정책이 이 API 사용을 금지: 조직 정책 관리자에게 이 프로젝트 예외 요청
    조치 후 같은 명령을 다시 실행하세요(이어서 진행합니다)."
    done
  fi
  if [[ ${#opt_todo[@]} -gt 0 ]]; then
    if gcloud services enable "${opt_todo[@]}" --project="$project" --quiet >/dev/null 2>&1; then
      for api in "${opt_todo[@]}"; do
        FAILED_OPTIONAL_APIS=" ${FAILED_OPTIONAL_APIS:-} "
        FAILED_OPTIONAL_APIS="${FAILED_OPTIONAL_APIS// ${project}:${api} / }"
      done
    else
      for api in "${opt_todo[@]}"; do
        if gcloud services enable "$api" --project="$project" --quiet >/dev/null 2>&1; then
          FAILED_OPTIONAL_APIS=" ${FAILED_OPTIONAL_APIS:-} "
          FAILED_OPTIONAL_APIS="${FAILED_OPTIONAL_APIS// ${project}:${api} / }"
        else
          FAILED_OPTIONAL_APIS=" ${FAILED_OPTIONAL_APIS:-} ${project}:${api} "
          warn "could not enable ${api} on ${project}; continuing with its fallback"
        fi
      done
    fi
  fi
  return 0
}

# Cloud Run regions as listed live on 2026-12-18 (same list as readiness_project.KNOWN_RUN_REGIONS).
CAPS_KNOWN_RUN_REGIONS="africa-south1 asia-east1 asia-east2 asia-northeast1 asia-northeast2 asia-northeast3 asia-south1 asia-south2 asia-southeast1 asia-southeast2 asia-southeast3 australia-southeast1 australia-southeast2 europe-central2 europe-north1 europe-north2 europe-southwest1 europe-west1 europe-west10 europe-west12 europe-west2 europe-west3 europe-west4 europe-west6 europe-west8 europe-west9 me-central1 me-central2 me-west1 northamerica-northeast1 northamerica-northeast2 northamerica-south1 southamerica-east1 southamerica-west1 us-central1 us-east1 us-east4 us-east5 us-south1 us-west1 us-west2 us-west3 us-west4"

# confirm_region_live: a real install only. The preflight cannot list the Cloud Run regions of a brand-new project
# (run.googleapis.com is not enabled yet), so a region it does not know passes as "could not verify". Before anything
# regional is created (the dataset is the first), enable Cloud Run on the hub and read the real list: a region that is
# not offered stops here with the closest names. Known regions skip the extra calls; an unreadable list only warns.
# Live finding: on a project where run.googleapis.com is not enabled, `gcloud run regions list` asks "Would you like
# to enable and retry? (y/N)" and waits for an answer. With stderr discarded the question is invisible and the
# installer looks frozen, so every read-only probe runs with prompts disabled and stdin closed.
_run_regions_noprompt() {
  CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run regions list --project "$HUB" --format='value(locationId)' 2>/dev/null </dev/null \
    | tr -d '\r' | grep -E '^[a-z]+(-[a-z]+)+[0-9]+$' || true
}

confirm_region_live() {
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  [[ " ${CAPS_KNOWN_RUN_REGIONS} " == *" ${REGION} "* ]] && return 0
  local list near
  list="$(_run_regions_noprompt)"
  if [[ "$(printf '%s\n' "$list" | sed '/^$/d' | wc -l | tr -d '[:space:]')" -lt 5 ]]; then
    gcloud services enable run.googleapis.com --project="$HUB" --quiet >/dev/null 2>&1 || true
    # Live finding: right after the API is enabled the list still answers "API not enabled" for a while, so one
    # immediate read let a mistyped region through to the dataset step. Read again for up to ~90 seconds.
    local _try
    for _try in 1 2 3 4 5 6 7 8 9; do
      list="$(_run_regions_noprompt)"
      [[ "$(printf '%s\n' "$list" | sed '/^$/d' | wc -l | tr -d '[:space:]')" -ge 5 ]] && break
      sleep 10
    done
  fi
  if [[ "$(printf '%s\n' "$list" | sed '/^$/d' | wc -l | tr -d '[:space:]')" -lt 5 ]]; then
    warn "region '${REGION}' is not in the list of Cloud Run regions this release knows and the live list could not be read; continuing [안내] '${REGION}' 리전을 확인하지 못했습니다(이 릴리스가 아는 목록에 없고 실제 목록 조회 실패). 오타라면 다음 단계에서 멈춥니다. 확인: gcloud run regions list --project ${HUB}"
    return 0
  fi
  printf '%s\n' "$list" | grep -qx "$REGION" && return 0
  near="$(printf '%s\n' "$list" | grep -E "^${REGION%%-*}-" | head -n 6 | paste -sd, - || true)"
  guide_block region_invalid "region ${REGION} is not a Cloud Run location of ${HUB}" "region=${REGION}" "suggest_region=${near%%,*}" 2>/dev/null || true
  guide_stopped_by_blockers 2>/dev/null || true
  die "region '${REGION}' is not a Cloud Run region of ${HUB}${near:+ (available e.g.: ${near})}. Nothing regional was created.
  [안내] '${REGION}' 은(는) 이 프로젝트에서 Cloud Run 을 배포할 수 있는 리전이 아닙니다(오타 또는 미지원 리전)${near:+. 사용 가능한 예: ${near}}. 리전 리소스는 아직 만들지 않았습니다.
    - 조치: 같은 명령의 --region 값을 고쳐 다시 실행 (예: --region ${near%%,*})
    - 확인: gcloud run regions list --project ${HUB} --format='value(locationId)'"
}

# ---------------------------------------------------------------------------
# IAM
# ---------------------------------------------------------------------------
_retry_iam_grant() {
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    run_quiet "$@"
    return $?
  fi
  local attempt=1
  while [[ $attempt -le 7 ]]; do
    if "$@" >/dev/null 2>&1; then
      [[ $attempt -eq 1 ]] || guide_auto "IAM 전파 지연: $((attempt - 1))회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
      return 0
    fi
    sleep $((attempt * 3))
    attempt=$((attempt + 1))
  done
  return 1
}

# wait_for_sa EMAIL PROJECT: a just-created service account can take up to ~60 s to become visible to IAM.
# retry_transient CMD... : runs CMD up to 4 times (15s/30s/45s back-off) and prints the last error. For calls that
# fail transiently right after an API was enabled, e.g. the first Cloud Scheduler job of a project fails with
# "ABORTED: Failed to perform tenant project creation" while the next one succeeds.
retry_transient() {
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    run_quiet "$@"
    return $?
  fi
  local attempt=1 err
  err="$(mktemp "${TMPDIR:-/tmp}/caps-retry.XXXXXX")"
  while :; do
    if "$@" >/dev/null 2>"$err"; then
      rm -f "$err"
      [[ $attempt -eq 1 ]] || guide_auto "일시 오류: $((attempt - 1))회 자동 재시도 후 성공 (${1-} ${2-} ${3-})"
      return 0
    fi
    [[ $attempt -ge 4 ]] && break
    sleep $((attempt * 15))
    attempt=$((attempt + 1))
  done
  tail -n 3 "$err" >&2
  rm -f "$err"
  return 1
}

wait_for_sa() {
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  local i
  for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
    probe gcloud iam service-accounts describe "$1" --project="$2" && return 0
    sleep 5
  done
  warn "service account $1 is not visible after 60s; continuing with retries"
  return 0
}

grant_project_role() {  # grant_project_role PROJECT MEMBER ROLE
  _retry_iam_grant gcloud projects add-iam-policy-binding "$1" --member="$2" --role="$3" --condition=None --quiet \
    || warn "could not grant $3 to $2 on $1 (ask a project owner to run it)"
}

grant_org_role() {  # grant_org_role ORG MEMBER ROLE
  _retry_iam_grant gcloud organizations add-iam-policy-binding "$1" --member="$2" --role="$3" --condition=None --quiet \
    || warn "could not grant $3 to $2 on organization $1"
}

grant_folder_role() {  # grant_folder_role FOLDER MEMBER ROLE
  _retry_iam_grant gcloud resource-manager folders add-iam-policy-binding "$1" --member="$2" --role="$3" --condition=None \
    --quiet || warn "could not grant $3 to $2 on folder $1"
}

grant_billing_account_role() {  # grant_billing_account_role BILLING_ACCOUNT MEMBER ROLE
  local acct="$1" member="$2" role="$3"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] grant ${role} to ${member} on billingAccounts/${acct}"
    return 0
  fi
  if gcloud billing accounts add-iam-policy-binding "$acct" --member="$member" --role="$role" --quiet >/dev/null 2>&1; then
    return 0
  fi
  # Newer gcloud versions send IAM policy version 3, which Cloud Billing v1 rejects with INVALID_ARGUMENT.
  # Fall back to the Cloud Billing v1 REST :getIamPolicy / :setIamPolicy endpoints directly.
  if command -v python3 >/dev/null; then
    local token
    token="$(gcloud auth print-access-token 2>/dev/null || true)"
    if [[ -n "$token" ]] && BILLING_ACCESS_TOKEN="$token" HUB_QUOTA_PROJECT="${HUB:-}" python3 - "$acct" "$member" "$role" <<'PY'
import json, os, sys, urllib.error, urllib.request
acct, member, role = sys.argv[1], sys.argv[2], sys.argv[3]
base = "https://cloudbilling.googleapis.com/v1/billingAccounts/" + acct
hdrs = {"Authorization": "Bearer " + os.environ["BILLING_ACCESS_TOKEN"], "Content-Type": "application/json"}
if os.environ.get("HUB_QUOTA_PROJECT"):
    hdrs["X-Goog-User-Project"] = os.environ["HUB_QUOTA_PROJECT"]
try:
    with urllib.request.urlopen(urllib.request.Request(base + ":getIamPolicy", headers=hdrs), timeout=20) as r:
        pol = json.loads(r.read().decode("utf-8"))
except urllib.error.URLError:
    sys.exit(1)
bindings = list(pol.get("bindings") or [])
for b in bindings:
    if b.get("role") == role:
        members = list(b.get("members") or [])
        if member in members:
            sys.exit(0)
        members.append(member)
        b["members"] = members
        break
else:
    bindings.append({"role": role, "members": [member]})
pol["bindings"] = bindings
body = json.dumps({"policy": pol}).encode("utf-8")
try:
    req = urllib.request.Request(base + ":setIamPolicy", data=body, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=20):
        sys.exit(0)
except urllib.error.URLError:
    sys.exit(1)
PY
    then
      return 0
    fi
  fi
  warn "Could not grant ${role} on billing account ${acct}; grant it manually (requires Billing Account Admin) for /v1/caps/projects"
  return 1
}

# adapt_no_org: a project without an organization cannot use IAM Deny (roles/iam.denyAdmin can only be granted on an
# organization, iam.denypolicies.create is not allowed in custom roles and Owner does not hold it) nor org-policy model
# governance. Unless the operator chose a backend explicitly, switch to notify_only and say so. Uses ORG_ID (after
# detect_org_id), ENFORCEMENT_BACKEND, ENFORCEMENT_BACKEND_EXPLICIT.
adapt_no_org() {
  [[ -n "$ORG_ID" ]] && return 0
  [[ "${DRY_RUN:-0}" == "1" && -z "${PREFLIGHT_OVERALL:-}" ]] && return 0
  info "${HUB} has no organization: IAM Deny blocking and org-policy model governance (vertexai.allowedModels) are"
  info "not available (Deny Admin / Organization Policy Administrator can only be granted on an organization)."
  if [[ "$ENFORCEMENT_BACKEND" == "iam_deny" && "${ENFORCEMENT_BACKEND_EXPLICIT:-0}" != "1" ]]; then
    ENFORCEMENT_BACKEND="notify_only"
    info "ENFORCEMENT_BACKEND=notify_only selected automatically: caps, usage, alerts and webhooks work; blocks are recorded"
    info "and notified but not enforced by IAM Deny. Move the project under an organization and re-run to enable blocking."
  elif [[ "$ENFORCEMENT_BACKEND" == "iam_deny" ]]; then
    warn "ENFORCEMENT_BACKEND=iam_deny was requested but cannot work without an organization; blocks will fail"
  fi
  return 0
}

detect_org_id() {
  [[ -n "$ORG_ID" ]] && return 0
  if [[ -n "${PREFLIGHT_ORG_ID:-}" ]]; then
    ORG_ID="$PREFLIGHT_ORG_ID"
    return 0
  fi
  local ptype="" pid=""
  read -r ptype pid < <(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud projects describe "$HUB" --format='value(parent.type,parent.id)' </dev/null 2>/dev/null || true) || true
  if [[ "$ptype" == "organization" && -n "$pid" ]]; then
    ORG_ID="$pid"
    return 0
  fi
  ORG_ID="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud projects get-ancestors "$HUB" --format='value(id,type)' </dev/null 2>/dev/null \
    | awk '$2=="organization"{print $1; exit}' || true)"
  return 0
}

# ---------------------------------------------------------------------------
# BigQuery & Log Router
# ---------------------------------------------------------------------------
AI_LOG_FILTER='log_id("businessaicode.googleapis.com/inference_response") OR log_id("aiplatform.googleapis.com/inference_request") OR (log_id("cloudaudit.googleapis.com/data_access") AND protoPayload.serviceName="aiplatform.googleapis.com") OR log_id("discoveryengine.googleapis.com/gemini_enterprise_user_activity") OR log_id("discoveryengine.googleapis.com/gen_ai_user_message")'
REALTIME_FILTER='log_id("businessaicode.googleapis.com/inference_response") OR log_id("aiplatform.googleapis.com/inference_request")'

ensure_dataset() {  # ensure_dataset PROJECT DATASET LOCATION
  local project="$1" dataset="$2" location="$3"
  if probe bq --headless --project_id="$project" show --dataset "${project}:${dataset}"; then
    info "dataset ${project}:${dataset} exists (adopted)"
    return 0
  fi
  local -a kms=()
  [[ -n "${DATASET_KMS_KEY_EFFECTIVE:-}" ]] && kms=(--default_kms_key="$DATASET_KMS_KEY_EFFECTIVE")
  run bq --headless --project_id="$project" mk --dataset --location="$location" ${kms[@]+"${kms[@]}"} \
    --description="AI telemetry logs for GCP AI Usage & Spend Caps API" "${project}:${dataset}" \
    || die "could not create dataset ${project}:${dataset} in ${location} (location policy? use --dataset-location or --reuse-dataset)
  [안내] BigQuery 데이터세트 ${project}:${dataset} 를 ${location} 에 만들지 못했습니다. 위 bq 오류가 위치 제한 위반이면 조직 정책(리소스 위치 제한)이 이 위치를 막은 것입니다.
    - 위 bq 오류가 잘못된 위치 값(Invalid value for location)이면 리전 이름 오타입니다: --region 값을 고쳐 다시 실행 (목록: 이 프로젝트에서 Cloud Run API 를 켠 뒤 gcloud run regions list --project ${project})
    - 허용된 위치로 다시 실행: 같은 명령에 --region <허용 리전> (또는 --dataset-location <허용 위치>)
    - 허용 위치 확인: gcloud resource-manager org-policies describe gcp.resourceLocations --project ${project} --effective
    - 이미 있는 데이터세트를 쓰려면: --reuse-dataset PROJECT:DATASET"
}

# dataset_writer_cmd MEMBER PROJECT DATASET -> portable copy-paste grant (BigQuery DCL; stored as a dataset ACL entry).
# 'bq add-iam-policy-binding' is avoided: on datasets it fails with "This feature requires allowlisting" in many projects.
dataset_writer_cmd() {
  printf "bq query --project_id=%s --nouse_legacy_sql 'GRANT \`roles/bigquery.dataEditor\` ON SCHEMA \`%s.%s\` TO \"%s\"'" \
    "$2" "$2" "$3" "$1"
}

# Dataset-level WRITER (BigQuery Data Editor) for one principal; project IAM is not touched.
grant_dataset_writer() {  # grant_dataset_writer PROJECT DATASET MEMBER
  local project="$1" dataset="$2" member="$3" file rc=0
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] grant ${member} roles/bigquery.dataEditor (dataset WRITER) on ${project}:${dataset}"
    return 0
  fi
  file="$(mktemp)"
  if ! bq --headless --project_id="$project" show --format=prettyjson "${project}:${dataset}" >"$file" 2>/dev/null; then
    rm -f "$file"
    warn "cannot read ${project}:${dataset} to grant ${member}; run: $(dataset_writer_cmd "$member" "$project" "$dataset")"
    return 0
  fi
  python3 - "$file" "$member" <<'PYACL' || rc=$?
import json, sys
path, member = sys.argv[1], sys.argv[2].strip()
email = member.split(":", 1)[-1].lower()
key = "groupByEmail" if member.lower().startswith("group:") else "userByEmail"
raw = open(path, encoding="utf-8", errors="replace").read()
dataset = json.loads(raw[raw.index("{"):])
access = dataset.setdefault("access", [])
if any((a.get(key) or "").lower() == email and a.get("role") in ("WRITER", "OWNER") for a in access):
    sys.exit(3)
access.append({"role": "WRITER", key: email})
json.dump(dataset, open(path, "w", encoding="utf-8"))
PYACL
  if [[ $rc -eq 0 ]]; then
    _retry_iam_grant bq --headless --project_id="$project" update --source "$file" "${project}:${dataset}" \
      || warn "could not grant ${member} WRITER on ${project}:${dataset}; run: $(dataset_writer_cmd "$member" "$project" "$dataset")"
  fi
  rm -f "$file"
  return 0
}

sink_writer() {  # sink_writer SINK_SCOPE_FLAG... -> prints writerIdentity
  gcloud logging sinks describe "$@" --format='value(writerIdentity)' 2>/dev/null || true
}

# _sink_missing_logs SRC: prints the "+"-separated log ids that adopted same-dataset sinks of SRC do NOT route
# (from PREFLIGHT_SINK_MISSING_LOGS "proj@log1+log2,..."); returns 1 when SRC has no such sink.
_sink_missing_logs() {
  local src="$1" item
  local IFS=','
  for item in ${PREFLIGHT_SINK_MISSING_LOGS:-}; do
    if [[ "${item%%@*}" == "$src" ]]; then
      printf '%s' "${item#*@}"
      return 0
    fi
  done
  return 1
}

# _filter_for_logs "log1+log2" -> Log Router filter routing exactly those AI log ids.
_filter_for_logs() {
  local out="" lid part
  local IFS='+'
  for lid in $1; do
    case "$lid" in ""|*[!A-Za-z0-9_.%/-]*) continue ;; esac  # (no [[ =~ ]]: bash 3.2 escapes IFS chars in regexes)
    if [[ "$lid" == "cloudaudit.googleapis.com/data_access" ]]; then
      part="(log_id(\"${lid}\") AND protoPayload.serviceName=\"aiplatform.googleapis.com\")"
    else
      part="log_id(\"${lid}\")"
    fi
    out="${out:+${out} OR }${part}"
  done
  printf '%s' "$out"
}

# _grant_adopted_sink_writers SRC DEST_PROJECT DATASET: adopted sinks of SRC that write into the reused dataset need
# WRITER there, otherwise their logs are dropped silently.
_grant_adopted_sink_writers() {
  local src="$1" dproject="$2" dataset="$3" item name writer dest
  local -a items=()
  IFS=',' read -r -a items <<<"${PREFLIGHT_ADOPT_SINKS:-}"
  for item in ${items[@]+"${items[@]}"}; do
    [[ "${item%%:*}" == "$src" ]] || continue
    name="${item#*:}"
    [[ "$DRY_RUN" == "1" ]] && { grant_dataset_writer "$dproject" "$dataset" "serviceAccount:<writer-of-${name}@${src}>"; continue; }
    dest="$(gcloud logging sinks describe "$name" --project="$src" --format='value(destination)' 2>/dev/null || true)"
    [[ "${dest%/}" == "bigquery.googleapis.com/projects/${dproject}/datasets/${dataset}" ]] || continue
    writer="$(sink_writer "$name" --project="$src")"
    [[ -n "$writer" ]] && grant_dataset_writer "$dproject" "$dataset" "$writer"
  done
  return 0
}

# _warn_duplicate_tables PROJECT DATASET: a log stored BOTH as date-sharded tables (customer sink defaults) and as a
# partitioned table (our sink before it adopted the customer sink) is a duplicate copy; the API reads one of them.
# Data is never deleted automatically: print the command instead.
_warn_duplicate_tables() {
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  local dups
  dups="$(bq --headless --project_id="$1" ls --format=json --max_results=1000 "$1:$2" 2>/dev/null | python3 -c '
import json, re, sys
try:
    names = [t["tableReference"]["tableId"] for t in json.load(sys.stdin)]
except Exception:
    sys.exit(0)
shard_prefixes = {m.group(1) for m in (re.match(r"^(.+)_[0-9]{8}$", n) for n in names) if m}
print(" ".join(n for n in names if n in shard_prefixes))' 2>/dev/null || true)"
  local t
  for t in $dups; do
    warn "$1:$2.${t} duplicates the date-sharded ${t}_YYYYMMDD tables of the adopted sink (written by ${AI_SINK} before adoption). Remove the copy: bq rm -f -t $1:$2.${t}"
  done
  return 0
}

# ensure_bq_sink SOURCE_PROJECT DEST_PROJECT DATASET
ensure_bq_sink() {
  local src="$1" dproject="$2" dataset="$3" dest writer filter="$AI_LOG_FILTER" missing=""
  dest="bigquery.googleapis.com/projects/${dproject}/datasets/${dataset}"
  if [[ "$REUSE_SINKS" == "1" ]]; then
    if missing="$(_sink_missing_logs "$src")"; then
      _grant_adopted_sink_writers "$src" "$dproject" "$dataset"
      if [[ -z "$missing" ]]; then
        info "${src}: existing sink(s) already route every AI log into ${dproject}:${dataset}; adopted, ${AI_SINK} not created"
        if probe gcloud logging sinks describe "$AI_SINK" --project="$src"; then
          run gcloud logging sinks delete "$AI_SINK" --project="$src" --quiet
          info "${src}: removed our duplicate ${AI_SINK} (same dataset, same logs)"
        fi
        _warn_duplicate_tables "$dproject" "$dataset"
        return 0
      fi
      filter="$(_filter_for_logs "$missing")"
      info "${src}: adopting existing sink(s) into ${dproject}:${dataset}; ${AI_SINK} routes only the logs they miss: ${missing//+/, }"
      _warn_duplicate_tables "$dproject" "$dataset"
    elif [[ ",${PREFLIGHT_ADOPT_SINKS:-}," == *",${src}:"* ]]; then
      info "${src}: adopting existing AI log sink(s) detected by preflight (${PREFLIGHT_ADOPT_SINKS}); not creating ${AI_SINK}"
      return 0
    fi
  fi
  if probe gcloud logging sinks describe "$AI_SINK" --project="$src"; then
    run gcloud logging sinks update "$AI_SINK" "$dest" --project="$src" --log-filter="$filter" --quiet
  else
    run gcloud logging sinks create "$AI_SINK" "$dest" --project="$src" --log-filter="$filter" \
      --use-partitioned-tables --quiet
  fi
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    grant_dataset_writer "$dproject" "$dataset" "serviceAccount:<writer-of-${AI_SINK}@${src}>"
    return 0
  fi
  writer="$(sink_writer "$AI_SINK" --project="$src")"
  if [[ -n "$writer" ]]; then
    grant_dataset_writer "$dproject" "$dataset" "$writer"
  else
    warn "${src}: could not read the writer identity of ${AI_SINK}; grant it BigQuery Data Editor on ${dproject}:${dataset}"
  fi
  info "${src}: sink ${AI_SINK} -> ${dproject}:${dataset}"
}

# ensure_aggregated_bq_sink SCOPE_TYPE SCOPE_ID DEST_PROJECT DATASET (folder/organization, includeChildren)
ensure_aggregated_bq_sink() {
  local stype="$1" sid="$2" dproject="$3" dataset="$4" dest flag writer
  dest="bigquery.googleapis.com/projects/${dproject}/datasets/${dataset}"
  flag="--folder=${sid}"
  [[ "$stype" == "organization" ]] && flag="--organization=${sid}"
  if probe gcloud logging sinks describe "$AI_SINK" "$flag"; then
    run gcloud logging sinks update "$AI_SINK" "$dest" "$flag" --log-filter="$AI_LOG_FILTER" --quiet
  else
    run gcloud logging sinks create "$AI_SINK" "$dest" "$flag" --include-children --log-filter="$AI_LOG_FILTER" \
      --use-partitioned-tables --quiet
  fi
  if [[ "${DRY_RUN:-0}" != "1" ]]; then
    writer="$(sink_writer "$AI_SINK" "$flag")"
    if [[ -n "$writer" ]]; then
      grant_dataset_writer "$dproject" "$dataset" "$writer"
    else
      warn "could not read the writer identity of ${AI_SINK} (${stype} ${sid}); grant it BigQuery Data Editor on ${dproject}:${dataset}"
    fi
  else
    grant_dataset_writer "$dproject" "$dataset" "serviceAccount:<writer-of-${AI_SINK}@${stype}/${sid}>"
  fi
  return 0
}

# ensure_pubsub_sink SOURCE_PROJECT: routes Antigravity inference_response and Gemini Platform inference_request logs to the
# ONE hub topic (an existing sink is updated to the current filter).
ensure_pubsub_sink() {
  local src="$1" dest writer
  dest="pubsub.googleapis.com/projects/${HUB}/topics/${TOPIC}"
  if probe gcloud logging sinks describe "$USAGE_SINK" --project="$src"; then
    run gcloud logging sinks update "$USAGE_SINK" "$dest" --project="$src" --log-filter="$REALTIME_FILTER" --quiet
  else
    run gcloud logging sinks create "$USAGE_SINK" "$dest" --project="$src" --log-filter="$REALTIME_FILTER" --quiet
  fi
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] grant <writer-of-${USAGE_SINK}@${src}> roles/pubsub.publisher on projects/${HUB}/topics/${TOPIC}"
    return 0
  fi
  writer="$(sink_writer "$USAGE_SINK" --project="$src")"
  if [[ -n "$writer" ]]; then
    _retry_iam_grant gcloud pubsub topics add-iam-policy-binding "$TOPIC" --project="$HUB" --member="$writer" \
      --role="roles/pubsub.publisher" --quiet \
      || warn "could not grant roles/pubsub.publisher to ${writer} on ${TOPIC}"
  fi
}

# enable_data_access_logs PROJECT: merges aiplatform.googleapis.com DATA_READ + DATA_WRITE (+ ADMIN_READ) into the
# project's auditConfigs via get-iam-policy / set-iam-policy (etag-protected, retried); never removes existing configs.
enable_data_access_logs() {
  local project="$1" file changed attempt
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] enable Gemini Platform Data Access audit logs (ADMIN_READ, DATA_READ, DATA_WRITE) on ${project} (merge into existing auditConfigs)"
    return 0
  fi
  for attempt in 1 2 3 4; do
    file="$(mktemp)"
    if ! gcloud projects get-iam-policy "$project" --format=json >"$file" 2>/dev/null || [[ ! -s "$file" ]]; then
      rm -f "$file"
      warn "cannot read the IAM policy of ${project}; Data Access audit logs not changed"
      return 0
    fi
    changed="$(python3 - "$file" <<'PYAUDIT'
import json, sys
path = sys.argv[1]
policy = json.load(open(path))
configs = policy.setdefault("auditConfigs", [])
entry = next((c for c in configs if c.get("service") == "aiplatform.googleapis.com"), None)
if entry is None:
    entry = {"service": "aiplatform.googleapis.com", "auditLogConfigs": []}
    configs.append(entry)
present = {c.get("logType") for c in entry.setdefault("auditLogConfigs", [])}
changed = False
for log_type in ("ADMIN_READ", "DATA_READ", "DATA_WRITE"):
    if log_type not in present:
        entry["auditLogConfigs"].append({"logType": log_type})
        changed = True
json.dump(policy, open(path, "w"))
print("yes" if changed else "no")
PYAUDIT
)"
    if [[ "$changed" != "yes" ]]; then
      rm -f "$file"
      info "${project}: Gemini Platform Data Access audit logs already enabled"
      return 0
    fi
    if gcloud projects set-iam-policy "$project" "$file" --quiet >/dev/null 2>&1; then
      rm -f "$file"
      info "${project}: Gemini Platform Data Access audit logs enabled (existing auditConfigs kept)"
      return 0
    fi
    rm -f "$file"
    sleep $((attempt * 2))
  done
  warn "could not update Data Access audit logs on ${project} (concurrent IAM change or permission)"
}

# ---------------------------------------------------------------------------
# Gemini Platform inference request metadata logging (aiplatform.googleapis.com/inference_request)
# ---------------------------------------------------------------------------
# There is no gcloud command and no Terraform resource (hashicorp/terraform-provider-google#30642) for this setting:
# it is the v1beta1 project-level PublisherModelConfig, written with setPublisherModelConfig and read with
# fetchPublisherModelConfig. Identical writes return 409 ALREADY_EXISTS (= already enabled).
VERTEX_LOGGING_BODY='{"publisherModelConfig":{"inferenceEventLoggingConfig":{"state":"ENABLED"}}}'
VERTEX_READER_ROLE_ID="gcpAiCapsVertexLoggingReader"
VERTEX_READER_PERMISSION="aiplatform.endpoints.fetchPublisherModelConfig"

vertex_logging_cost_note() {
  info "Cost note: every Gemini Platform request then writes ONE small metadata entry (model, token counts, latency; no"
  info "prompts/responses) to Cloud Logging in the project that served it. Cloud Logging ingestion/storage pricing"
  info "applies (_Default bucket, 30-day retention) plus the copy routed to BigQuery by ${AI_SINK:-the AI log sink}."
  info "Disable with --no-vertex-inference-logging (Gemini Platform token usage is then not measured)."
}

# _csv_has LIST ITEM -> 0 when ITEM is in the comma-separated LIST
_csv_has() { [[ ",${1}," == *",${2},"* ]]; }

# _write_bearer_header_file TOKEN -> prints path to a 0600 temp file with 'Authorization: Bearer <TOKEN>'.
# Keeps bearer tokens out of curl's argv (/proc/<pid>/cmdline); uses printf builtin. Caller must rm -f it.
_write_bearer_header_file() {
  local tok="$1" f
  f="$(umask 077 && mktemp "${TMPDIR:-/tmp}/caps-hdr.XXXXXX")"
  chmod 600 "$f" 2>/dev/null || true
  printf 'Authorization: Bearer %s\n' "$tok" >"$f"
  printf '%s' "$f"
}

# enable_vertex_inference_logging PROJECT: fetch -> skip when ENABLED -> setPublisherModelConfig (409 tolerated).
# Never aborts the installer: permission, VPC-SC or disabled-API errors only warn (with the copy-paste command).
enable_vertex_inference_logging() {
  local project="$1" fetch_url set_url token out code hdr
  fetch_url="${VERTEX_LOGGING_ENDPOINT}/projects/${project}:fetchPublisherModelConfig"
  set_url="${VERTEX_LOGGING_ENDPOINT}/projects/${project}:setPublisherModelConfig"
  local manual="curl -sS -X POST -H \"Authorization: Bearer \$(gcloud auth print-access-token)\" -H \"X-Goog-User-Project: ${project}\" -H \"Content-Type: application/json\" \"${set_url}\" -d '${VERTEX_LOGGING_BODY}'"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] curl -sS -X GET -H \"Authorization: Bearer \$(gcloud auth print-access-token)\" -H \"X-Goog-User-Project: ${project}\" \"${fetch_url}\"  # skip when inferenceEventLoggingConfig.state=ENABLED"
    echo "[dry-run] ${manual}  # setPublisherModelConfig (409 = already enabled)"
    return 0
  fi
  command -v curl >/dev/null || { warn "curl not found; enable Gemini Platform inference logging on ${project} manually: ${manual}"; return 0; }
  token="$(gcloud auth print-access-token 2>/dev/null || true)"
  [[ -n "$token" ]] || { warn "no access token (gcloud auth print-access-token); enable on ${project} manually: ${manual}"; return 0; }
  out="$(mktemp)"
  code="$(hdr="$(_write_bearer_header_file "$token")"; trap 'rm -f "$hdr"' EXIT; curl -sS -o "$out" -w '%{http_code}' --max-time 30 -H "@${hdr}" \
    -H "X-Goog-User-Project: ${project}" "$fetch_url" 2>/dev/null || echo 000)"
  if [[ "$code" == "200" ]] && grep -Eq '"state"[[:space:]]*:[[:space:]]*"ENABLED"' "$out"; then
    rm -f "$out"
    info "${project}: Gemini Platform inference request metadata logging already ENABLED"
    return 0
  fi
  local try
  for try in 1 2 3 4 5 6; do
    code="$(hdr="$(_write_bearer_header_file "$token")"; trap 'rm -f "$hdr"' EXIT; curl -sS -o "$out" -w '%{http_code}' --max-time 60 -X POST -H "@${hdr}" \
      -H "X-Goog-User-Project: ${project}" -H "Content-Type: application/json" "$set_url" -d "$VERTEX_LOGGING_BODY" 2>/dev/null || echo 000)"
    # Just enabled by this installer (hub or spoke auto-enabled in step 5): for a minute or two the API answers 403
    # either SERVICE_DISABLED or a plain PERMISSION_DENIED for setPublisherModelConfig even for an Owner (seen live on
    # a new project). Retry on any 403 when just enabled, otherwise only on the service-disabled wording.
    if [[ "$code" == "403" && $try -lt 6 ]] && { [[ "$project" == "${HUB:-}" || "${VERTEX_API_JUST_ENABLED:-0}" == "1" ]] \
       || grep -Eq 'SERVICE_DISABLED|has not been used|it is disabled' "$out" 2>/dev/null; }; then
      sleep 20
      continue
    fi
    break
  done
  case "$code" in
    2??) info "${project}: Gemini Platform inference request metadata logging ENABLED (effective within a few minutes)" ;;
    409) info "${project}: Gemini Platform inference request metadata logging already ENABLED (409)" ;;
    *)
      if grep -Eq 'SERVICE_DISABLED|has not been used|it is disabled' "$out" 2>/dev/null; then
        warn "${project}: aiplatform.googleapis.com is disabled; Gemini Platform usage/cost/caps will NOT be measured on ${project}. Enable it and re-run the installer (or run): gcloud services enable aiplatform.googleapis.com --project=${project} && ${manual}"
      elif grep -Eq 'VPC Service Controls|SECURITY_POLICY_VIOLATED' "$out" 2>/dev/null; then
        warn "${project}: blocked by VPC Service Controls (aiplatform.googleapis.com); Gemini Platform usage/cost/caps will NOT be measured until an ingress rule is added and you run: ${manual}"
      elif [[ "$code" == "403" ]]; then
        warn "${project}: permission denied enabling Gemini Platform inference logging (needs aiplatform.endpoints.setPublisherModelConfig, e.g. roles/aiplatform.user); Gemini Platform usage/cost/caps will NOT be measured until you run: ${manual}"
      else
        warn "${project}: could not enable Gemini Platform inference logging (HTTP ${code}); Gemini Platform usage/cost/caps will NOT be measured until you run: ${manual}"
      fi ;;
  esac
  rm -f "$out"
  return 0
}

# ensure_vertex_reader_role PROJECT MEMBER: one-permission custom role (fetchPublisherModelConfig) bound to MEMBER so
# the runtime can report the logging state. No read-only predefined role is documented to contain this permission.
ensure_vertex_reader_role() {
  local project="$1" member="$2" deleted=""
  if ! probe gcloud iam roles describe "$VERTEX_READER_ROLE_ID" --project="$project"; then
    run_quiet gcloud iam roles create "$VERTEX_READER_ROLE_ID" --project="$project" \
      --title="GCP AI Caps Vertex logging reader" \
      --description="Read Gemini Platform inference request logging state (GCP AI Usage Caps API)" \
      --permissions="$VERTEX_READER_PERMISSION" --stage=GA --quiet \
      || run_quiet gcloud iam roles undelete "$VERTEX_READER_ROLE_ID" --project="$project" --quiet \
      || { warn "could not create custom role ${VERTEX_READER_ROLE_ID} on ${project} (needs iam.roles.create); the vertex logging status shows as unreadable"; return 0; }
  elif [[ "${DRY_RUN:-0}" != "1" ]]; then
    deleted="$(gcloud iam roles describe "$VERTEX_READER_ROLE_ID" --project="$project" --format='value(deleted)' 2>/dev/null || true)"
    if [[ "$deleted" == "True" || "$deleted" == "true" ]]; then
      run_quiet gcloud iam roles undelete "$VERTEX_READER_ROLE_ID" --project="$project" --quiet || true
    fi
  fi
  grant_project_role "$project" "$member" "projects/${project}/roles/${VERTEX_READER_ROLE_ID}"
}

# Cloud Billing spend caps: besides roles/billing.costsManager on the billing account, creating / changing a budget with
# a spendCap needs billing.resourcebudgets.configureSpendCap ON THE CAPPED PROJECT (only Owner / Editor have it among
# predefined project roles; roles/billing.costsManager does not). A three-permission project custom role is used.
SPEND_CAP_ROLE_ID="gcpAiCapsSpendCapConfigurer"
SPEND_CAP_PERMISSIONS="billing.resourcebudgets.configureSpendCap,billing.resourcebudgets.read,billing.resourcebudgets.write"

# ensure_spend_cap_role PROJECT MEMBER
ensure_spend_cap_role() {
  local project="$1" member="$2" deleted=""
  if ! probe gcloud iam roles describe "$SPEND_CAP_ROLE_ID" --project="$project"; then
    run_quiet gcloud iam roles create "$SPEND_CAP_ROLE_ID" --project="$project" \
      --title="GCP AI Caps spend cap configurer" \
      --description="Configure Cloud Billing spend caps for this project (GCP AI Usage Caps API)" \
      --permissions="$SPEND_CAP_PERMISSIONS" --stage=GA --quiet \
      || run_quiet gcloud iam roles undelete "$SPEND_CAP_ROLE_ID" --project="$project" --quiet \
      || { warn "could not create custom role ${SPEND_CAP_ROLE_ID} on ${project}: PUT /v1/caps/projects/${project} will fail with 'denied' (grant ${member} a role with billing.resourcebudgets.configureSpendCap there)"; return 0; }
  elif [[ "${DRY_RUN:-0}" != "1" ]]; then
    deleted="$(gcloud iam roles describe "$SPEND_CAP_ROLE_ID" --project="$project" --format='value(deleted)' 2>/dev/null || true)"
    if [[ "$deleted" == "True" || "$deleted" == "true" ]]; then
      run_quiet gcloud iam roles undelete "$SPEND_CAP_ROLE_ID" --project="$project" --quiet || true
    fi
  fi
  grant_project_role "$project" "$member" "projects/${project}/roles/${SPEND_CAP_ROLE_ID}"
}

# ensure_vertex_reader_org_role ORG: organization-level variant for folder/organization scope grants; sets
# VERTEX_READER_ORG_ROLE (empty when the role cannot be created).
ensure_vertex_reader_org_role() {
  local org="$1" deleted=""
  VERTEX_READER_ORG_ROLE=""
  if ! probe gcloud iam roles describe "$VERTEX_READER_ROLE_ID" --organization="$org"; then
    run_quiet gcloud iam roles create "$VERTEX_READER_ROLE_ID" --organization="$org" \
      --title="GCP AI Caps Vertex logging reader" \
      --description="Read Gemini Platform inference request logging state (GCP AI Usage Caps API)" \
      --permissions="$VERTEX_READER_PERMISSION" --stage=GA --quiet \
      || run_quiet gcloud iam roles undelete "$VERTEX_READER_ROLE_ID" --organization="$org" --quiet \
      || { warn "could not create organization custom role ${VERTEX_READER_ROLE_ID} on ${org} (needs roles/iam.organizationRoleAdmin)"; return 0; }
  elif [[ "${DRY_RUN:-0}" != "1" ]]; then
    deleted="$(gcloud iam roles describe "$VERTEX_READER_ROLE_ID" --organization="$org" --format='value(deleted)' 2>/dev/null || true)"
    if [[ "$deleted" == "True" || "$deleted" == "true" ]]; then
      run_quiet gcloud iam roles undelete "$VERTEX_READER_ROLE_ID" --organization="$org" --quiet || true
    fi
  fi
  VERTEX_READER_ORG_ROLE="organizations/${org}/roles/${VERTEX_READER_ROLE_ID}"
}

# Minimal Discovery Engine custom role (replaces broad roles/discoveryengine.editor): read/patch Engine.modelConfigs
# and read devToolsConfigs without datastore or engine create/delete permissions.
DISCOVERY_ENGINE_ROLE_ID="gcpAiCapsDiscoveryEngineConfig"
DISCOVERY_ENGINE_PERMISSIONS="discoveryengine.engines.get,discoveryengine.engines.list,discoveryengine.engines.update,discoveryengine.devToolsConfigs.get"

# ensure_discovery_engine_role PROJECT MEMBER
ensure_discovery_engine_role() {
  local project="$1" member="$2" deleted="" cur_perms="" perm="" needs_update=0
  if ! probe gcloud iam roles describe "$DISCOVERY_ENGINE_ROLE_ID" --project="$project"; then
    run_quiet gcloud iam roles create "$DISCOVERY_ENGINE_ROLE_ID" --project="$project" \
      --title="GCP AI Caps Discovery Engine model config updater" \
      --description="Read and update Discovery Engine modelConfigs and devToolsConfigs without datastore create/delete permissions (GCP AI Usage Caps API)" \
      --permissions="$DISCOVERY_ENGINE_PERMISSIONS" --stage=GA --quiet \
      || run_quiet gcloud iam roles undelete "$DISCOVERY_ENGINE_ROLE_ID" --project="$project" --quiet \
      || { warn "could not create custom role ${DISCOVERY_ENGINE_ROLE_ID} on ${project} (needs iam.roles.create); Gemini Enterprise engine model config updates will be unavailable"; return 0; }
  elif [[ "${DRY_RUN:-0}" != "1" ]]; then
    deleted="$(gcloud iam roles describe "$DISCOVERY_ENGINE_ROLE_ID" --project="$project" --format='value(deleted)' 2>/dev/null || true)"
    if [[ "$deleted" == "True" || "$deleted" == "true" ]]; then
      run_quiet gcloud iam roles undelete "$DISCOVERY_ENGINE_ROLE_ID" --project="$project" --quiet || true
    fi
  fi
  if [[ "${DRY_RUN:-0}" != "1" ]]; then
    cur_perms="$(gcloud iam roles describe "$DISCOVERY_ENGINE_ROLE_ID" --project="$project" --format='value(includedPermissions)' 2>/dev/null || true)"
    if [[ -n "$cur_perms" ]]; then
      for perm in ${DISCOVERY_ENGINE_PERMISSIONS//,/ }; do
        if [[ ";${cur_perms//,/;};" != *";${perm};"* ]]; then
          needs_update=1
          break
        fi
      done
      if [[ "$needs_update" == "1" ]]; then
        run_quiet gcloud iam roles update "$DISCOVERY_ENGINE_ROLE_ID" --project="$project" \
          --permissions="$DISCOVERY_ENGINE_PERMISSIONS" --stage=GA --quiet \
          || warn "could not update permissions on custom role ${DISCOVERY_ENGINE_ROLE_ID} on ${project}"
      fi
    fi
  fi
  grant_project_role "$project" "$member" "projects/${project}/roles/${DISCOVERY_ENGINE_ROLE_ID}"
}

# ensure_discovery_engine_org_role ORG: organization-level variant for folder/organization scope grants; sets
# DISCOVERY_ENGINE_ORG_ROLE (empty when the role cannot be created).
ensure_discovery_engine_org_role() {
  local org="$1" deleted="" cur_perms="" perm="" needs_update=0
  DISCOVERY_ENGINE_ORG_ROLE=""
  if ! probe gcloud iam roles describe "$DISCOVERY_ENGINE_ROLE_ID" --organization="$org"; then
    run_quiet gcloud iam roles create "$DISCOVERY_ENGINE_ROLE_ID" --organization="$org" \
      --title="GCP AI Caps Discovery Engine model config updater" \
      --description="Read and update Discovery Engine modelConfigs and devToolsConfigs without datastore create/delete permissions (GCP AI Usage Caps API)" \
      --permissions="$DISCOVERY_ENGINE_PERMISSIONS" --stage=GA --quiet \
      || run_quiet gcloud iam roles undelete "$DISCOVERY_ENGINE_ROLE_ID" --organization="$org" --quiet \
      || { warn "could not create organization custom role ${DISCOVERY_ENGINE_ROLE_ID} on ${org} (needs roles/iam.organizationRoleAdmin)"; return 0; }
  elif [[ "${DRY_RUN:-0}" != "1" ]]; then
    deleted="$(gcloud iam roles describe "$DISCOVERY_ENGINE_ROLE_ID" --organization="$org" --format='value(deleted)' 2>/dev/null || true)"
    if [[ "$deleted" == "True" || "$deleted" == "true" ]]; then
      run_quiet gcloud iam roles undelete "$DISCOVERY_ENGINE_ROLE_ID" --organization="$org" --quiet || true
    fi
  fi
  if [[ "${DRY_RUN:-0}" != "1" ]]; then
    cur_perms="$(gcloud iam roles describe "$DISCOVERY_ENGINE_ROLE_ID" --organization="$org" --format='value(includedPermissions)' 2>/dev/null || true)"
    if [[ -n "$cur_perms" ]]; then
      for perm in ${DISCOVERY_ENGINE_PERMISSIONS//,/ }; do
        if [[ ";${cur_perms//,/;};" != *";${perm};"* ]]; then
          needs_update=1
          break
        fi
      done
      if [[ "$needs_update" == "1" ]]; then
        run_quiet gcloud iam roles update "$DISCOVERY_ENGINE_ROLE_ID" --organization="$org" \
          --permissions="$DISCOVERY_ENGINE_PERMISSIONS" --stage=GA --quiet \
          || warn "could not update permissions on organization custom role ${DISCOVERY_ENGINE_ROLE_ID} on ${org}"
      fi
    fi
  fi
  DISCOVERY_ENGINE_ORG_ROLE="organizations/${org}/roles/${DISCOVERY_ENGINE_ROLE_ID}"
}

# ---------------------------------------------------------------------------
# Large-scale IAM Deny (more than one deny policy / more than 2,500 people per resource)
# ---------------------------------------------------------------------------
# One deny policy is rejected long before 2,500 principals (policy size) and every resource is capped at 2,500
# principals across all its deny policies (fixed quota). The engine shards policies and spills extra people to the
# folder / organization in rules whose condition matches only their project's tag <org>/gcp-ai-caps=<project>.
# ensure_deny_overflow_setup ORG MEMBER HUB: creates the tag key, lets MEMBER create its values and bind them to
# projects (and nothing else), and asks for a higher IAM policy read/write quota on the hub.
DENY_OVERFLOW_TAG_SHORT="gcp-ai-caps"
TAG_BINDER_ROLE_ID="gcpAiCapsTagBinder"
TAG_BINDER_PERMISSIONS="resourcemanager.hierarchyNodes.createTagBinding,resourcemanager.hierarchyNodes.deleteTagBinding,resourcemanager.hierarchyNodes.listTagBindings,resourcemanager.projects.get"
resolve_deny_overflow_tag_key() {
  local fallback_org="$1"
  if [[ -n "${DENY_OVERFLOW_TAG_KEY:-}" && "${DENY_OVERFLOW_TAG_KEY}" == */* ]]; then
    DENY_TAG_ORG="${DENY_OVERFLOW_TAG_KEY%%/*}"
    DENY_TAG_SHORT="${DENY_OVERFLOW_TAG_KEY#*/}"
  else
    DENY_TAG_ORG="$fallback_org"
    DENY_TAG_SHORT="$DENY_OVERFLOW_TAG_SHORT"
  fi
}

ensure_deny_overflow_setup() {
  local org="$1" member="$2" hub="$3" api_member="${4:-}" key="" deleted="" cur_perms="" perm="" needs_update=0
  resolve_deny_overflow_tag_key "$org"
  local tag_org="$DENY_TAG_ORG" tag_short="$DENY_TAG_SHORT"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] ensure tag key ${tag_org}/${tag_short}, tagAdmin+tagUser on it for ${member}${api_member:+, tagViewer on it for ${api_member}}, and ${TAG_BINDER_ROLE_ID} on organization ${org} for ${member}"
    return 0
  fi
  key="$(gcloud resource-manager tags keys describe "${tag_org}/${tag_short}" --format='value(name)' 2>/dev/null || true)"
  if [[ -z "$key" ]]; then
    run_quiet gcloud resource-manager tags keys create "$tag_short" --parent="organizations/${tag_org}" \
      --description="GCP AI Usage Caps API: scopes overflow deny rules to one project" --quiet || true
    key="$(gcloud resource-manager tags keys describe "${tag_org}/${tag_short}" --format='value(name)' 2>/dev/null || true)"
  fi
  if [[ -z "$key" ]]; then
    warn "could not create tag key ${tag_org}/${tag_short} (needs roles/resourcemanager.tagAdmin on the organization): deny entries beyond 2,500 people per project cannot spill to the organization"
    return 0
  fi
  for role in roles/resourcemanager.tagAdmin roles/resourcemanager.tagUser; do
    _retry_iam_grant gcloud resource-manager tags keys add-iam-policy-binding "$key" --member="$member" --role="$role" \
      --quiet || warn "could not grant ${role} on ${key} to ${member}"
  done
  if [[ -n "$api_member" ]]; then
    _retry_iam_grant gcloud resource-manager tags keys add-iam-policy-binding "$key" --member="$api_member" \
      --role="roles/resourcemanager.tagViewer" --quiet \
      || warn "could not grant roles/resourcemanager.tagViewer on ${key} to ${api_member}"
  fi
  if ! probe gcloud iam roles describe "$TAG_BINDER_ROLE_ID" --organization="$org"; then
    run_quiet gcloud iam roles create "$TAG_BINDER_ROLE_ID" --organization="$org" \
      --title="GCP AI Caps tag binder" \
      --description="Bind the ${tag_short} tag to managed projects and read their ancestry (GCP AI Usage Caps API)" \
      --permissions="$TAG_BINDER_PERMISSIONS" --stage=GA --quiet \
      || run_quiet gcloud iam roles undelete "$TAG_BINDER_ROLE_ID" --organization="$org" --quiet \
      || { warn "could not create organization custom role ${TAG_BINDER_ROLE_ID} (needs roles/iam.organizationRoleAdmin)"; return 0; }
  else
    deleted="$(gcloud iam roles describe "$TAG_BINDER_ROLE_ID" --organization="$org" --format='value(deleted)' 2>/dev/null || true)"
    if [[ "$deleted" == "True" || "$deleted" == "true" ]]; then
      run_quiet gcloud iam roles undelete "$TAG_BINDER_ROLE_ID" --organization="$org" --quiet || true
    fi
  fi
  cur_perms="$(gcloud iam roles describe "$TAG_BINDER_ROLE_ID" --organization="$org" --format='value(includedPermissions)' 2>/dev/null || true)"
  if [[ -n "$cur_perms" ]]; then
    for perm in ${TAG_BINDER_PERMISSIONS//,/ }; do
      if [[ ";${cur_perms//,/;};" != *";${perm};"* ]]; then
        needs_update=1
        break
      fi
    done
    if [[ "$needs_update" == "1" ]]; then
      run_quiet gcloud iam roles update "$TAG_BINDER_ROLE_ID" --organization="$org" \
        --permissions="$TAG_BINDER_PERMISSIONS" --stage=GA --quiet \
        || warn "could not update permissions on custom role ${TAG_BINDER_ROLE_ID}"
    fi
  fi
  grant_org_role "$org" "$member" "organizations/${org}/roles/${TAG_BINDER_ROLE_ID}"
  # IAM policy API default: 10 reads + 10 writes per minute per caller project. Sharded enforcement needs more.
  local q
  local -a quota_email_flag=()
  [[ -n "${QUOTA_CONTACT_EMAIL:-}" ]] && quota_email_flag=(--email="${QUOTA_CONTACT_EMAIL}")
  for q in ReadPolicyRequestsPerMinutePerCredentialProject WritePolicyRequestsPerMinutePerCredentialProject; do
    run_quiet gcloud beta quotas preferences create --service=iam.googleapis.com --quota-id="$q" \
      --preferred-value=120 --project="$hub" --preference-id="gcp-ai-caps-$(echo "$q" | tr 'A-Z' 'a-z' | cut -c1-40)" \
      ${quota_email_flag[@]+"${quota_email_flag[@]}"} \
      --justification="IAM deny policy sharding for more than 2,500 people (GCP AI Usage Caps API)" --quiet \
      || info "optional: raise iam.googleapis.com ${q} to 120 on ${hub} (Cloud Console > IAM & Admin > Quotas)"
  done
}

# ---------------------------------------------------------------------------
# Service-account installers
# ---------------------------------------------------------------------------
# caller_service_account -> prints the service account gcloud acts as (impersonated, or service-account credentials);
# empty for user accounts.
caller_service_account() {
  local sa="$(trim "${CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT:-}")"
  [[ -n "$sa" ]] || sa="$(gcloud config get-value auth/impersonate_service_account 2>/dev/null | tail -n 1 || true)"
  sa="$(trim "$sa")"
  [[ "$sa" == "(unset)" ]] && sa=""
  while [[ "$sa" == *, ]]; do sa="$(trim "${sa%,}")"; done
  sa="$(trim "${sa##*,}")"
  if [[ -z "$sa" ]]; then
    sa="$(trim "${CLOUDSDK_CORE_ACCOUNT:-}")"
    [[ -n "$sa" ]] || sa="$(gcloud config get-value account 2>/dev/null | tail -n 1 || true)"
    sa="$(trim "$sa")"
    [[ "$sa" == *.gserviceaccount.com ]] || sa=""
  fi
  printf '%s' "$sa"
}

# caller_iam_member -> prints IAM member ("serviceAccount:..." or "user:...") for the active gcloud identity.
caller_iam_member() {
  local sa acct
  sa="$(caller_service_account)"
  if [[ -n "$sa" ]]; then
    printf 'serviceAccount:%s' "$sa"
    return 0
  fi
  acct="$(trim "${CLOUDSDK_CORE_ACCOUNT:-}")"
  [[ -n "$acct" ]] || acct="$(gcloud config get-value account 2>/dev/null | tail -n 1 || true)"
  acct="$(trim "$acct")"
  [[ -n "$acct" && "$acct" != "(unset)" && "$acct" == *"@"* ]] || return 0
  if [[ "$acct" == *.gserviceaccount.com ]]; then
    printf 'serviceAccount:%s' "$acct"
  else
    printf 'user:%s' "$acct"
  fi
}

# use_hub_quota_project: with service-account credentials Google bills and quota-checks client-project APIs (Cloud
# Build, Pub/Sub, Cloud Scheduler, ...) against the service account's OWN project, so an installer service account
# that lives in a separate admin project fails with "SERVICE_DISABLED ... in project <admin project>". Once the hub
# APIs are enabled, route quota to the hub (needs serviceusage.services.use there, part of Service Usage Admin).
use_hub_quota_project() {
  [[ -n "${CLOUDSDK_BILLING_QUOTA_PROJECT:-}" || "${DRY_RUN:-0}" == "1" ]] && return 0
  local sa
  sa="$(caller_service_account)"
  [[ -n "$sa" ]] || return 0
  export CLOUDSDK_BILLING_QUOTA_PROJECT="$HUB"
  info "installer identity is service account ${sa}: API quota is billed to the hub ${HUB}"
}

# ---------------------------------------------------------------------------
# Container build (Cloud Build with a dedicated least-privilege service account)
# ---------------------------------------------------------------------------
# New projects no longer give Cloud Build's default service account (the Compute Engine default SA) Editor, and many
# organizations enforce iam.automaticIamGrantsForDefaultServiceAccounts, so `gcloud builds submit --tag` fails with
# "...-compute@developer.gserviceaccount.com does not have storage.objects.get access". The build therefore runs as
# ai-usage-caps-build@HUB with only: read on its own source staging bucket, push to the ai-usage-caps repository,
# and write build logs. Uses: HUB REGION SERVICE_NAME ROOT_DIR IMAGE AR_REPO WORKER_POOL DRY_RUN.

# bucket_name BASE SUFFIX -> a valid GCS bucket name (<= 63 chars; long names keep a stable hash suffix).
bucket_name() {
  local base="$1" suffix="$2" name hash
  name="$(printf '%s-%s' "${base//[.:]/-}" "$suffix" | tr '[:upper:]' '[:lower:]')"
  if [[ ${#name} -le 63 ]]; then
    printf '%s' "$name"
    return 0
  fi
  hash="$(printf '%s' "$name" | cksum | awk '{print $1}')"
  printf '%s-%s' "${name:0:$((62 - ${#hash}))}" "$hash"
}

# git_clean_short_sha DIR -> prints short commit SHA (7-12 hex chars) ONLY when DIR is a clean git checkout
# (no staged/unstaged changes and no non-ignored untracked files); prints nothing for tarballs or dirty trees.
git_clean_short_sha() {
  local dir="${1:-$ROOT_DIR}" sha status
  command -v git >/dev/null 2>&1 || return 0
  git -C "$dir" rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 0
  status="$(git -C "$dir" status --porcelain 2>/dev/null || true)"
  [[ -z "$status" ]] || return 0
  sha="$(git -C "$dir" rev-parse --short=7 HEAD 2>/dev/null || true)"
  [[ "$sha" =~ ^[0-9a-f]{7,12}$ ]] && printf '%s' "$sha"
  return 0
}

cloud_build_image() {
  local build_sa_id="ai-usage-caps-build" build_sa build_bucket config attempt rc
  build_sa="${build_sa_id}@$(sa_domain "$HUB")"
  build_bucket="$(bucket_name "$HUB" "${SERVICE_NAME}-build")"
  if ! probe gcloud iam service-accounts describe "$build_sa" --project="$HUB"; then
    run gcloud iam service-accounts create "$build_sa_id" --display-name="GCP AI Usage Caps image build" \
      --project="$HUB" --quiet
  fi
  wait_for_sa "$build_sa" "$HUB"
  if ! probe gcloud storage buckets describe "gs://${build_bucket}" --project="$HUB"; then
    run gcloud storage buckets create "gs://${build_bucket}" --project="$HUB" --location="$REGION" \
      --uniform-bucket-level-access --public-access-prevention ${CMEK_BUCKET_FLAGS[@]+"${CMEK_BUCKET_FLAGS[@]}"} --quiet
    local lifecycle
    lifecycle="$(mktemp "${TMPDIR:-/tmp}/caps-lifecycle.XXXXXX")"
    printf '%s' '{"rule":[{"action":{"type":"Delete"},"condition":{"age":7}}]}' >"$lifecycle"
    run_quiet gcloud storage buckets update "gs://${build_bucket}" --lifecycle-file="$lifecycle" >/dev/null 2>&1 || true
    rm -f "$lifecycle"
  fi
  _retry_iam_grant gcloud storage buckets add-iam-policy-binding "gs://${build_bucket}" \
    --member="serviceAccount:${build_sa}" --role="roles/storage.objectViewer" \
    || warn "could not grant ${build_sa} read access on gs://${build_bucket}"
  _retry_iam_grant gcloud artifacts repositories add-iam-policy-binding "$AR_REPO" --location="$REGION" \
    --project="$HUB" --member="serviceAccount:${build_sa}" --role="roles/artifactregistry.writer" --quiet \
    || warn "could not grant ${build_sa} roles/artifactregistry.writer on ${AR_REPO}"
  grant_project_role "$HUB" "serviceAccount:${build_sa}" "roles/logging.logWriter"
  # Ensure the active deployer can actAs the dedicated Cloud Build SA (required under least-privilege CI/CD
  # deployers without project-wide roles/iam.serviceAccountUser) and ensure the Cloud Run service agent can
  # pull the built image from Artifact Registry (required under iam.automaticIamGrantsForDefaultServiceAccounts).
  local deployer_member pnum
  deployer_member="$(caller_iam_member)"
  if [[ -n "$deployer_member" && "$deployer_member" != "serviceAccount:${build_sa}" ]]; then
    _retry_iam_grant gcloud iam service-accounts add-iam-policy-binding "$build_sa" --project="$HUB" \
      --member="$deployer_member" --role="roles/iam.serviceAccountUser" --quiet \
      || warn "could not grant ${deployer_member} roles/iam.serviceAccountUser on ${build_sa}"
  fi
  pnum="${PROJECT_NUMBER:-${PREFLIGHT_PROJECT_NUMBER:-}}"
  if [[ ! "$pnum" =~ ^[0-9]+$ && "${DRY_RUN:-0}" != "1" ]]; then
    pnum="$(_project_number "$HUB")"
  fi
  if [[ "$pnum" =~ ^[0-9]+$ || ( "${DRY_RUN:-0}" == "1" && -n "$pnum" ) ]]; then
    [[ "${DRY_RUN:-0}" == "1" ]] || _ensure_service_identity "$pnum" run.googleapis.com
    _retry_iam_grant gcloud artifacts repositories add-iam-policy-binding "$AR_REPO" --location="$REGION" \
      --project="$HUB" --member="serviceAccount:service-${pnum}@serverless-robot-prod.iam.gserviceaccount.com" \
      --role="roles/artifactregistry.reader" --quiet \
      || warn "could not grant service-${pnum}@serverless-robot-prod.iam.gserviceaccount.com roles/artifactregistry.reader on ${AR_REPO}"
  fi

  config="$(mktemp "${TMPDIR:-/tmp}/caps-cloudbuild.XXXXXX")"
  cat >"$config" <<YAML
steps:
- name: gcr.io/cloud-builders/docker
  args: ["build", "-t", "${IMAGE}", "."]
images: ["${IMAGE}"]
serviceAccount: "projects/${HUB}/serviceAccounts/${build_sa}"
options:
  logging: CLOUD_LOGGING_ONLY
YAML
  local -a flags=(--config="$config" --gcs-source-staging-dir="gs://${build_bucket}/source" --project="$HUB"
                  --region="$REGION" --quiet)
  if [[ -n "$WORKER_POOL" ]]; then
    # A build runs in the region of its private pool (which may differ from the hub region).
    local pool_region="$REGION"
    [[ "$WORKER_POOL" =~ ^projects/[^/]+/locations/([a-z0-9-]+)/workerPools/[^/]+$ ]] && pool_region="${BASH_REMATCH[1]}"
    flags=(--config="$config" --gcs-source-staging-dir="gs://${build_bucket}/source" --project="$HUB"
           --region="$pool_region" --quiet --worker-pool="$WORKER_POOL")
  fi
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    run gcloud builds submit "$ROOT_DIR" "${flags[@]}"
    rm -f "$config"
    return 0
  fi
  # A just-created service account / binding can take a minute to be usable by Cloud Build: retry.
  for attempt in 1 2 3 4; do
    rc=0
    gcloud builds submit "$ROOT_DIR" "${flags[@]}" || rc=$?
    [[ $rc -eq 0 ]] && break
    if [[ $attempt -lt 4 ]]; then
      warn "Cloud Build failed (attempt ${attempt}/4; new service accounts and IAM bindings can take a minute); retrying in $((attempt * 20))s"
      guide_auto "Cloud Build 실패 -> IAM 전파 대기 후 자동 재시도 (${attempt}/4)"
      sleep $((attempt * 20))
    fi
  done
  rm -f "$config"
  if [[ $rc -ne 0 ]]; then
    guide_block cloud_build_failed "gcloud builds submit failed ${attempt} time(s)"
    guide_stopped_by_blockers
    die "container build failed. Check the build log above; or build elsewhere and pass --image IMAGE (or --worker-pool for a private pool)"
  fi
}

# ---------------------------------------------------------------------------
# Cloud Build private pool for hubs inside a VPC Service Controls perimeter
# ---------------------------------------------------------------------------
# VPC-SC protects Cloud Build only for private pools: default-pool workers run outside the perimeter, so they cannot
# read the source staged in the hub bucket or push to the hub Artifact Registry once storage / artifactregistry /
# cloudbuild are restricted. When the preflight reports such a perimeter (PREFLIGHT_VPCSC_RESTRICTED) and neither
# --worker-pool nor --image is given, deploy.sh creates (idempotently) a dedicated VPC network, a Service Networking
# peering and a private pool in the hub (public egress kept for the python base image and PyPI).
CAPS_BUILD_NETWORK="${CAPS_BUILD_NETWORK:-ai-usage-caps-build}"
CAPS_BUILD_RANGE="${CAPS_BUILD_RANGE:-ai-usage-caps-build-range}"
CAPS_BUILD_POOL="${CAPS_BUILD_POOL:-ai-usage-caps-pool}"
CAPS_RUN_SUBNET="${CAPS_RUN_SUBNET:-ai-usage-caps-run}"

# Cloud Run egress inside a perimeter. Live finding: without VPC egress, Cloud Run reaches Google APIs from Google
# public addresses (e.g. 2600:1900::/28) that VPC-SC evaluates as OUTSIDE the perimeter (NO_MATCHING_ACCESS_LEVEL),
# so the API cannot even read its own GCS state, BigQuery or Cloud Logging. With Direct VPC egress (all-traffic) on a
# subnet of the hub with Private Google Access the calls originate from the hub VPC network, i.e. inside the
# perimeter. Default googleapis.com domains are kept (restricted.googleapis.com would block Cloud Billing Catalog
# pricing, which VPC-SC does not support). Outbound webhooks / FX need Cloud NAT on that network (readiness network.nat).
vpcsc_needs_vpc_egress() {
  [[ "${CAPS_VPCSC_AUTO_NETWORK:-true}" != "false" && -n "${PREFLIGHT_VPCSC_RESTRICTED:-}" ]]
}

ensure_vpcsc_network() {
  enable_apis "$HUB" "compute.googleapis.com" ""
  probe gcloud compute networks describe "$CAPS_BUILD_NETWORK" --project="$HUB" || \
    run_quiet gcloud compute networks create "$CAPS_BUILD_NETWORK" --subnet-mode=custom --project="$HUB" --quiet
}

ensure_vpcsc_run_subnet() {
  local net="$CAPS_BUILD_NETWORK" subnet="$CAPS_RUN_SUBNET" cidr created=0
  info "hub ${HUB} is inside a VPC Service Controls perimeter: Cloud Run uses Direct VPC egress (all-traffic) on"
  info "${net}/${subnet} (Private Google Access) so its Google API calls originate inside the perimeter"
  ensure_vpcsc_network
  if probe gcloud compute networks subnets describe "$subnet" --region="$REGION" --project="$HUB"; then
    run_quiet gcloud compute networks subnets update "$subnet" --region="$REGION" --project="$HUB" \
      --enable-private-ip-google-access --quiet 2>/dev/null || true
  else
    for cidr in ${CAPS_RUN_SUBNET_RANGES:-10.250.0.0/24 172.31.250.0/24 192.168.250.0/24}; do
      if run_quiet gcloud compute networks subnets create "$subnet" --network="$net" --region="$REGION" \
          --range="$cidr" --enable-private-ip-google-access --project="$HUB" --quiet 2>/dev/null; then
        created=1
        break
      fi
    done
    [[ "$created" == "1" ]] || die "could not create subnet ${subnet} in ${net}/${REGION} for Cloud Run VPC egress. Create
  a subnet with Private Google Access in the perimeter and pass --vpc-network N --vpc-subnet S."
  fi
  VPC_NETWORK="$net"
  VPC_SUBNET="$subnet"
  VPC_EGRESS="${VPC_EGRESS:-all-traffic}"
}

vpcsc_needs_private_pool() {
  local restricted="${PREFLIGHT_VPCSC_RESTRICTED:-}" svc
  [[ -n "$restricted" ]] || return 1
  for svc in cloudbuild.googleapis.com storage.googleapis.com artifactregistry.googleapis.com; do
    _csv_has "$restricted" "$svc" && return 0
  done
  return 1
}

ensure_vpcsc_worker_pool() {
  local net="$CAPS_BUILD_NETWORK" range="$CAPS_BUILD_RANGE" pool="$CAPS_BUILD_POOL" out
  info "hub ${HUB} is inside a VPC Service Controls perimeter: building on Cloud Build private pool ${pool}"
  enable_apis "$HUB" "compute.googleapis.com servicenetworking.googleapis.com cloudbuild.googleapis.com" ""
  ensure_vpcsc_network
  probe gcloud compute addresses describe "$range" --global --project="$HUB" || \
    run gcloud compute addresses create "$range" --global --purpose=VPC_PEERING --prefix-length=24 \
      --network="$net" --project="$HUB" --quiet
  if [[ "${DRY_RUN:-0}" == "1" ]] || ! gcloud services vpc-peerings list --network="$net" --project="$HUB" \
      --format='value(peering)' 2>/dev/null | grep -q .; then
    run gcloud services vpc-peerings connect --service=servicenetworking.googleapis.com --ranges="$range" \
      --network="$net" --project="$HUB" --quiet \
      || die "could not peer ${net} with Service Networking for the Cloud Build private pool (organization policy
  compute.restrictVpcPeering? roles/servicenetworking.networksAdmin?). Fix it, or pass --worker-pool / --image."
  fi
  if ! probe gcloud builds worker-pools describe "$pool" --region="$REGION" --project="$HUB"; then
    out="$(mktemp "${TMPDIR:-/tmp}/caps-pool.XXXXXX")"
    if ! run gcloud builds worker-pools create "$pool" --region="$REGION" --project="$HUB" \
        --peered-network="projects/${HUB}/global/networks/${net}" --worker-machine-type=e2-standard-2 \
        --worker-disk-size=100 --quiet 2>"$out"; then
      cat "$out" >&2
      rm -f "$out"
      die "could not create the Cloud Build private pool ${pool} in ${REGION}. Create one in the perimeter and pass
  --worker-pool projects/${HUB}/locations/${REGION}/workerPools/NAME, or build elsewhere and pass --image IMAGE."
    fi
    rm -f "$out"
  fi
  WORKER_POOL="projects/${HUB}/locations/${REGION}/workerPools/${pool}"
}

# sa_domain PROJECT -> the service-account email domain (domain-scoped "example.com:proj" -> proj.example.com.iam...)
sa_domain() {
  local project="$1"
  if [[ "$project" == *:* ]]; then
    printf '%s.%s.iam.gserviceaccount.com' "${project#*:}" "${project%%:*}"
  else
    printf '%s.iam.gserviceaccount.com' "$project"
  fi
}

# ---------------------------------------------------------------------------
# CMEK (gcp.restrictNonCmekServices): --kms-key auto|KEY [--dataset-kms-key KEY]
# ---------------------------------------------------------------------------
CMEK_RING="ai-usage-caps"
CMEK_KEY_ID="ai-usage-caps-cmek"
CMEK_ROLE="roles/cloudkms.cryptoKeyEncrypterDecrypter"

# bq_kms_location_for LOCATION -> Cloud KMS location corresponding to a BigQuery location (shared mapping with
# terraform/main.tf: US -> us, EU -> europe; single regions map 1:1).
bq_kms_location_for() {
  local loc
  loc="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$loc" in
    us) printf 'us' ;;
    eu) printf 'europe' ;;
    *)  printf '%s' "$loc" ;;
  esac
}

# kms_key_for LOCATION -> the key used for resources in LOCATION ("" when CMEK is off).
kms_key_for() {
  local loc
  loc="$(bq_kms_location_for "$1")"
  [[ -z "$KMS_KEY" ]] && return 0
  if [[ "$KMS_KEY" == "auto" ]]; then
    printf 'projects/%s/locations/%s/keyRings/%s/cryptoKeys/%s' "$HUB" "$loc" "$CMEK_RING" "$CMEK_KEY_ID"
  else
    printf '%s' "$KMS_KEY"
  fi
}

# kms_project KEY -> the project segment of a key resource name.
kms_project() { local p="${1#projects/}"; printf '%s' "${p%%/*}"; }

# kms_location KEY -> the location segment of a key resource name.
kms_location() { local k="${1#*/locations/}"; printf '%s' "${k%%/*}"; }

# cmek_vars: REGION_KMS_KEY, DATASET_KMS_KEY_EFFECTIVE and the per-resource flag arrays (empty when CMEK is off).
cmek_vars() {
  REGION_KMS_KEY="$(kms_key_for "$REGION")"
  DATASET_KMS_KEY_EFFECTIVE="${DATASET_KMS_KEY:-$(kms_key_for "$DATASET_LOCATION")}"
  CMEK_BUCKET_FLAGS=()
  CMEK_AR_FLAGS=()
  CMEK_RUN_FLAGS=()
  CMEK_TOPIC_FLAGS=()
  if [[ -n "$REGION_KMS_KEY" ]]; then
    CMEK_BUCKET_FLAGS=(--default-encryption-key="$REGION_KMS_KEY")
    CMEK_AR_FLAGS=(--kms-key="$REGION_KMS_KEY")
    CMEK_RUN_FLAGS=(--key="$REGION_KMS_KEY")
    CMEK_TOPIC_FLAGS=(--topic-encryption-key="$REGION_KMS_KEY")
  fi
  return 0
}

# _project_number PROJECT
_project_number() { gcloud projects describe "$1" --format='value(projectNumber)' 2>/dev/null || true; }

# _ensure_service_identity PROJECT_NUMBER SERVICE: creates the Google-managed service agent (idempotent).
_ensure_service_identity() {
  local tok hdr
  tok="$(gcloud auth print-access-token 2>/dev/null || true)"
  local -a hdrs=()
  [[ -n "${HUB:-}" ]] && hdrs+=(-H "X-Goog-User-Project: ${HUB}")
  (
    hdr="$(_write_bearer_header_file "$tok")"
    trap 'rm -f "$hdr"' EXIT
    curl -sS -o /dev/null --max-time 60 -X POST -H "@${hdr}" ${hdrs[@]+"${hdrs[@]}"} \
      "https://serviceusage.googleapis.com/v1beta1/projects/$1/services/$2:generateServiceIdentity" >/dev/null 2>&1 || true
  )
}

# _ensure_kms_key KEY: creates the key ring and key of an "auto" key when missing.
_ensure_kms_key() {
  local key="$1" project loc ring kid
  project="${key#projects/}"; project="${project%%/*}"
  loc="$(kms_location "$key")"
  ring="${key#*/keyRings/}"; ring="${ring%%/*}"
  kid="${key##*/cryptoKeys/}"
  if ! probe gcloud kms keyrings describe "$ring" --location="$loc" --project="$project"; then
    run gcloud kms keyrings create "$ring" --location="$loc" --project="$project" --quiet \
      || die "could not create Cloud KMS key ring ${ring} in ${loc} (needs roles/cloudkms.admin; location policy?)"
  fi
  if ! probe gcloud kms keys describe "$kid" --keyring="$ring" --location="$loc" --project="$project"; then
    run gcloud kms keys create "$kid" --keyring="$ring" --location="$loc" --project="$project" \
      --purpose=encryption --rotation-period=90d \
      --next-rotation-time="$(python3 -c 'import datetime;print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ"))')" \
      --quiet || die "could not create Cloud KMS key ${key}"
  fi
}

# _key_has_binding KEY MEMBER -> returns 0 when MEMBER already holds an unconditional CMEK_ROLE binding on KEY.
_key_has_binding() {
  local key="$1" member="$2" loc ring kid project policy=""
  project="$(kms_project "$key")"
  loc="$(kms_location "$key")"; ring="${key#*/keyRings/}"; ring="${ring%%/*}"; kid="${key##*/cryptoKeys/}"
  policy="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud kms keys get-iam-policy "$kid" --keyring="$ring" \
    --location="$loc" --project="$project" --format=json </dev/null 2>/dev/null || true)"
  [[ -n "$policy" ]] || return 1
  printf '%s' "$policy" | python3 -c '
import json, sys
role, member = sys.argv[1], sys.argv[2]
try:
    pol = json.load(sys.stdin)
except Exception:
    sys.exit(1)
for b in pol.get("bindings") or []:
    if b.get("condition"):
        continue
    if b.get("role") == role and member in (b.get("members") or []):
        sys.exit(0)
sys.exit(1)
' "$CMEK_ROLE" "$member"
}

_LAST_KMS_GRANT_ERR=""

# _try_grant_key KEY MEMBER -> returns 0 on success (or already bound), non-zero on failure.
_try_grant_key() {
  local key="$1" member="$2" loc ring kid project err_file attempt=1 rc=0 hub_num="${PREFLIGHT_PROJECT_NUMBER:-}"
  _LAST_KMS_GRANT_ERR=""
  project="$(kms_project "$key")"
  loc="$(kms_location "$key")"; ring="${key#*/keyRings/}"; ring="${ring%%/*}"; kid="${key##*/cryptoKeys/}"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    run_quiet gcloud kms keys add-iam-policy-binding "$kid" --keyring="$ring" --location="$loc" \
      --project="$project" --member="$member" --role="$CMEK_ROLE" --quiet
    return $?
  fi
  if _key_has_binding "$key" "$member"; then
    info "${member} already holds ${CMEK_ROLE} on ${key}; skipping bind"
    return 0
  fi
  err_file="$(mktemp "${TMPDIR:-/tmp}/caps-kms-iam.XXXXXX")"
  while [[ $attempt -le 7 ]]; do
    rc=0
    : >"$err_file"
    gcloud kms keys add-iam-policy-binding "$kid" --keyring="$ring" --location="$loc" \
      --project="$project" --member="$member" --role="$CMEK_ROLE" --quiet >/dev/null 2>"$err_file" || rc=$?
    if [[ $rc -eq 0 ]]; then
      rm -f "$err_file"
      [[ $attempt -eq 1 ]] || guide_auto "IAM 전파 지연: $((attempt - 1))회 자동 재시도 후 성공 (gcloud kms keys)"
      return 0
    fi
    _LAST_KMS_GRANT_ERR="$(cat "$err_file" 2>/dev/null || true)"
    if [[ "$project" != "$HUB" && ( -z "$hub_num" || "$project" != "$hub_num" ) ]] \
        && printf '%s' "$_LAST_KMS_GRANT_ERR" | grep -Eqi 'PERMISSION_DENIED|does not have permission|permission.*denied' \
        && ! printf '%s' "$_LAST_KMS_GRANT_ERR" | grep -Eqi 'does not exist|not found'; then
      break
    fi
    if [[ $attempt -lt 7 ]]; then
      sleep $((attempt * 3))
    fi
    attempt=$((attempt + 1))
  done
  rm -f "$err_file"
  return 1
}

# _grant_key KEY MEMBER: skips if already granted; on a separate KMS host project, PERMISSION_DENIED warns clearly
# instead of aborting so central KMS pre-grants work without granting the installer roles/cloudkms.admin.
_grant_key() {
  local key="$1" member="$2" project loc ring kid hub_num="${PREFLIGHT_PROJECT_NUMBER:-}"
  if _try_grant_key "$key" "$member"; then
    return 0
  fi
  project="$(kms_project "$key")"
  loc="$(kms_location "$key")"; ring="${key#*/keyRings/}"; ring="${ring%%/*}"; kid="${key##*/cryptoKeys/}"
  if [[ "$project" != "$HUB" && ( -z "$hub_num" || "$project" != "$hub_num" ) ]] \
      && printf '%s' "${_LAST_KMS_GRANT_ERR:-}" | grep -Eqi 'PERMISSION_DENIED|does not have permission|permission.*denied'; then
    warn "permission denied granting ${CMEK_ROLE} on ${key} (separate KMS project ${project}) to ${member}; continuing assuming a central KMS administrator pre-granted this service agent. If CMEK resource creation fails, have the KMS admin run: gcloud kms keys add-iam-policy-binding ${kid} --keyring=${ring} --location=${loc} --project=${project} --member=${member} --role=${CMEK_ROLE}"
    return 0
  fi
  die "could not grant ${CMEK_ROLE} on ${key} to ${member} (needs roles/cloudkms.admin on the key)"
}

# ensure_cmek: Cloud KMS key(s) + encrypter/decrypter grants for every service agent that encrypts hub resources
# (Cloud Storage, Secret Manager, Artifact Registry, Pub/Sub, Cloud Run) and for the BigQuery encryption service
# account of every dataset project. Idempotent; no-op without --kms-key.
ensure_cmek() {
  cmek_vars
  [[ -z "$KMS_KEY" ]] && return 0
  log "CMEK: Cloud KMS key(s) and service agent grants (${REGION_KMS_KEY})"
  local num="" key bq_sa gcs_sa p cmek_apis cmek_opt_apis="" pubsub_cmek_ok=0
  local need_hub_kms_api=0 rk_proj="" dk_proj="" hub_num="${PREFLIGHT_PROJECT_NUMBER:-}"
  local -a ds_projects=()
  rk_proj="$(kms_project "$REGION_KMS_KEY")"
  if [[ "${USAGE_SOURCE:-auto}" != "logging" ]]; then
    dk_proj="$(kms_project "$DATASET_KMS_KEY_EFFECTIVE")"
  fi
  if [[ -z "$hub_num" && "${DRY_RUN:-0}" != "1" ]] && { [[ "$rk_proj" =~ ^[0-9]+$ ]] || [[ "$dk_proj" =~ ^[0-9]+$ ]]; }; then
    hub_num="$(_project_number "$HUB")"
    [[ "$hub_num" =~ ^[0-9]+$ ]] && PREFLIGHT_PROJECT_NUMBER="$hub_num"
  fi
  if [[ "$KMS_KEY" == "auto" || "$rk_proj" == "$HUB" || ( -n "$hub_num" && "$rk_proj" == "$hub_num" ) ]]; then
    need_hub_kms_api=1
  elif [[ -n "$dk_proj" ]] && { [[ "$dk_proj" == "$HUB" || ( -n "$hub_num" && "$dk_proj" == "$hub_num" ) ]]; }; then
    need_hub_kms_api=1
  fi
  cmek_apis="storage.googleapis.com secretmanager.googleapis.com artifactregistry.googleapis.com run.googleapis.com"
  if [[ "$need_hub_kms_api" == "1" ]]; then
    cmek_apis="cloudkms.googleapis.com ${cmek_apis}"
  else
    local key_projs="$rk_proj"
    [[ -n "$dk_proj" && "$dk_proj" != "$rk_proj" ]] && key_projs="${key_projs}, ${dk_proj}"
    info "CMEK key(s) belong to separate KMS project(s) (${key_projs}); skipping enabling cloudkms.googleapis.com on ${HUB}"
  fi
  [[ "${USAGE_SOURCE:-auto}" != "logging" ]] && cmek_apis="${cmek_apis} bigquery.googleapis.com"
  [[ "${REALTIME:-1}" == "1" ]] && cmek_opt_apis="pubsub.googleapis.com"
  enable_apis "$HUB" "$cmek_apis" "$cmek_opt_apis"
  if [[ "$DRY_RUN" == "1" ]]; then
    if [[ "${USAGE_SOURCE:-auto}" == "logging" ]]; then
      echo "[dry-run] ensure Cloud KMS key ${REGION_KMS_KEY} and grant ${CMEK_ROLE} to the GCS, Secret Manager, Artifact Registry, Pub/Sub, Cloud Run and Cloud Scheduler service agents (BigQuery skipped: usage_source=logging)"
    else
      echo "[dry-run] ensure Cloud KMS key ${REGION_KMS_KEY} (+ ${DATASET_KMS_KEY_EFFECTIVE}) and grant ${CMEK_ROLE} to the GCS, Secret Manager, Artifact Registry, Pub/Sub, Cloud Run, Cloud Scheduler and BigQuery service agents"
    fi
    echo "[dry-run] gcloud scheduler cmek-config update --location=${REGION} --kms-key-name=${REGION_KMS_KEY} --project=${HUB}"
    return 0
  fi
  if [[ "$KMS_KEY" == "auto" ]]; then
    _ensure_kms_key "$REGION_KMS_KEY"
    [[ "${USAGE_SOURCE:-auto}" != "logging" && -z "$DATASET_KMS_KEY" && "$DATASET_KMS_KEY_EFFECTIVE" != "$REGION_KMS_KEY" ]] && _ensure_kms_key "$DATASET_KMS_KEY_EFFECTIVE"
  fi
  local rloc dloc
  rloc="$(kms_location "$REGION_KMS_KEY")"
  [[ "$rloc" == "$(printf '%s' "$REGION" | tr '[:upper:]' '[:lower:]')" ]] \
    || warn "--kms-key is in ${rloc}, the hub region is ${REGION}: Cloud Storage, Artifact Registry, Secret Manager and Cloud Run need a key in ${REGION}"
  if [[ "${USAGE_SOURCE:-auto}" != "logging" ]]; then
    local expected_dloc
    dloc="$(kms_location "$DATASET_KMS_KEY_EFFECTIVE")"
    expected_dloc="$(bq_kms_location_for "$DATASET_LOCATION")"
    [[ "$dloc" == "$expected_dloc" || "$dloc" == "global" ]] \
      || die "the BigQuery dataset key is in ${dloc} but the dataset location is ${DATASET_LOCATION} (expected Cloud KMS location ${expected_dloc} or global): pass --dataset-kms-key with a key in ${expected_dloc} (or --kms-key auto)"
  fi
  num="${PREFLIGHT_PROJECT_NUMBER:-$(_project_number "$HUB")}"
  [[ "$num" =~ ^[0-9]+$ ]] || die "cannot read the project number of ${HUB}"
  PREFLIGHT_PROJECT_NUMBER="${PREFLIGHT_PROJECT_NUMBER:-$num}"
  if [[ "${REALTIME:-1}" == "1" && " ${FAILED_OPTIONAL_APIS:-} " != *" ${HUB}:pubsub.googleapis.com "* ]]; then
    pubsub_cmek_ok=1
  fi
  for svc in secretmanager.googleapis.com artifactregistry.googleapis.com run.googleapis.com; do
    _ensure_service_identity "$num" "$svc"
  done
  [[ "$pubsub_cmek_ok" == "1" ]] && _ensure_service_identity "$num" pubsub.googleapis.com
  # The command prints the email surrounded by blank lines/indentation (it also creates the agent on first use).
  gcs_sa="$(gcloud storage service-agent --project="$HUB" 2>/dev/null \
    | grep -Eo '[a-z0-9.-]+@gs-project-accounts\.iam\.gserviceaccount\.com' | head -n 1 || true)"
  [[ -n "$gcs_sa" ]] || gcs_sa="service-${num}@gs-project-accounts.iam.gserviceaccount.com"
  for member in "serviceAccount:${gcs_sa}" \
                "serviceAccount:service-${num}@gcp-sa-secretmanager.iam.gserviceaccount.com" \
                "serviceAccount:service-${num}@gcp-sa-artifactregistry.iam.gserviceaccount.com" \
                "serviceAccount:service-${num}@serverless-robot-prod.iam.gserviceaccount.com"; do
    _grant_key "$REGION_KMS_KEY" "$member"
  done
  if [[ "${REALTIME:-1}" != "1" ]]; then
    info "Pub/Sub service-agent CMEK grant skipped (--no-realtime)"
  elif [[ "$pubsub_cmek_ok" != "1" ]]; then
    warn "pubsub.googleapis.com could not be enabled; Pub/Sub service-agent CMEK grant skipped"
  else
    _try_grant_key "$REGION_KMS_KEY" "serviceAccount:service-${num}@gcp-sa-pubsub.iam.gserviceaccount.com" \
      || warn "could not grant ${CMEK_ROLE} on ${REGION_KMS_KEY} to the Pub/Sub service agent; real-time Pub/Sub CMEK may fail"
  fi
  # Cloud Scheduler (gcp.restrictNonCmekServices may list cloudscheduler.googleapis.com): a per-location CMEK config
  # makes every job in the hub region CMEK-protected. Without it job creation is refused by the policy.
  if gcloud services enable cloudscheduler.googleapis.com --project="$HUB" --quiet >/dev/null 2>&1; then
    local existing_sched_kms="" region_kms_by_num="${REGION_KMS_KEY/#projects\/${HUB}\//projects/${num}/}"
    existing_sched_kms="$(gcloud scheduler cmek-config describe --location="$REGION" --project="$HUB" \
      --format='value(kmsKeyName)' </dev/null 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
    if [[ -n "$existing_sched_kms" && "$existing_sched_kms" != "$REGION_KMS_KEY" && "$existing_sched_kms" != "$region_kms_by_num" ]]; then
      warn "Cloud Scheduler in ${REGION} (project ${HUB}) already uses a different CMEK key (${existing_sched_kms}); skipping overwrite with ${REGION_KMS_KEY}. To replace it manually: gcloud scheduler cmek-config update --location=${REGION} --kms-key-name=${REGION_KMS_KEY} --project=${HUB}"
    elif [[ -n "$existing_sched_kms" ]]; then
      info "Cloud Scheduler CMEK config (${REGION}) already uses ${existing_sched_kms}"
    else
      _ensure_service_identity "$num" cloudscheduler.googleapis.com
      _grant_key "$REGION_KMS_KEY" "serviceAccount:service-${num}@gcp-sa-cloudscheduler.iam.gserviceaccount.com"
      local sched_try sched_ok=0
      # The key grant of a just-created service agent can take a minute: retry.
      for sched_try in 1 2 3 4 5; do
        if gcloud scheduler cmek-config update --location="$REGION" --kms-key-name="$REGION_KMS_KEY" --project="$HUB" \
            --quiet >/dev/null 2>&1; then
          sched_ok=1
          break
        fi
        sleep $((sched_try * 10))
      done
      if [[ "$sched_ok" == "1" ]]; then
        info "Cloud Scheduler CMEK config (${REGION}) -> ${REGION_KMS_KEY}"
      else
        warn "could not set the Cloud Scheduler CMEK config in ${REGION}; if cloudscheduler.googleapis.com requires CMEK run: gcloud scheduler cmek-config update --location=${REGION} --kms-key-name=${REGION_KMS_KEY} --project=${HUB}"
      fi
    fi
  else
    warn "cloudscheduler.googleapis.com could not be enabled; Scheduler CMEK config skipped"
  fi
  if [[ "${USAGE_SOURCE:-auto}" != "logging" ]]; then
    if [[ "$DATASET_MODE" == "central" ]]; then
      ds_projects=("$AUDIT_PROJECT")
    else
      ds_projects=(${ALL_ARR[@]+"${ALL_ARR[@]}"})
    fi
    for p in ${ds_projects[@]+"${ds_projects[@]}"}; do
      if [[ -n "$p" && "$p" != "$HUB" ]]; then
        enable_apis "$p" "" "bigquery.googleapis.com"
      fi
      bq_sa="$(bq --headless --project_id="$p" show --encryption_service_account 2>/dev/null | grep -Eo '[a-z0-9.-]+@bigquery-encryption\.iam\.gserviceaccount\.com' | head -n 1 || true)"
      if [[ -z "$bq_sa" ]]; then
        bq_sa="bq-$(_project_number "$p")@bigquery-encryption.iam.gserviceaccount.com"
      fi
      _grant_key "$DATASET_KMS_KEY_EFFECTIVE" "serviceAccount:${bq_sa}"
    done
    info "CMEK keys: hub ${REGION_KMS_KEY}; BigQuery ${DATASET_KMS_KEY_EFFECTIVE}"
  else
    info "CMEK keys: hub ${REGION_KMS_KEY} (BigQuery skipped: usage_source=logging)"
  fi
}

# check_build_path: cloudbuild.allowedWorkerPools forbids the default Cloud Build pool. Fail BEFORE anything is created
# when there is neither --worker-pool, --image nor a local Docker daemon, with the commands that unblock the install.
check_build_path() {
  [[ "${PREFLIGHT_DOCKER_BUILD:-0}" == "1" ]] || return 0
  [[ -n "$WORKER_POOL" || -n "$PREBUILT_IMAGE" ]] && return 0
  [[ "${DRY_RUN:-0}" == "1" ]] && return 0
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    info "cloudbuild.allowedWorkerPools: the default Cloud Build pool is not allowed; building with local Docker"
    return 0
  fi
  die "organization policy cloudbuild.allowedWorkerPools does not allow the default Cloud Build pool, and no local
  Docker daemon is available to build the image. Nothing was created. Choose one and re-run:
    1) a private worker pool allowed by the policy (create one if needed):
         gcloud builds worker-pools create caps-pool --region=${REGION} --project=${HUB}
       then add: --worker-pool projects/${HUB}/locations/${REGION}/workerPools/caps-pool
    2) a prebuilt image (built elsewhere from this repository's Dockerfile and pushed to Artifact Registry):
         --image ${REGION}-docker.pkg.dev/PROJECT/REPOSITORY/gcp-ai-usage-caps-api:TAG
    3) run the installer where Docker is available (for example Google Cloud Shell)."
}
