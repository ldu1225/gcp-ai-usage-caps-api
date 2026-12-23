#!/usr/bin/env bash
# Live end-to-end test helper for one real Google Cloud project (your own test project; PROJECT_ID is required).
#
#   scripts/e2e_live.sh setup     # APIs, test service account, IAM grants (idempotent)
#   scripts/e2e_live.sh server    # run the API locally with your ADC credentials (foreground)
#   scripts/e2e_live.sh run       # run scripts/e2e_live_test.py against the API (local or Cloud Run)
#   scripts/e2e_live.sh all       # setup + local server in the background + run + stop the server
#   scripts/e2e_live.sh cleanup   # remove the managed deny policy entries for the test SA and delete the SA
#
# Environment (all optional):
#   PROJECT_ID=<your-test-project>  E2E_LOCATION=global  E2E_MODEL=<model-id>  PORT=8080
#   CAPS_API_URL=https://...run.app (use a deployed API instead of the local server)
#   CAPS_ADMIN_KEY=gcpai_...        (admin API key; generated for the local server when unset)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ID="${PROJECT_ID:?PROJECT_ID is required (your own test project)}"
PORT="${PORT:-8080}"
SA_NAME="${E2E_SA_NAME:-caps-e2e-tester}"
SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
STATE_DIR="${E2E_STATE_DIR:-$HOME/.caps-e2e}"
KEY_FILE="$STATE_DIR/admin-key"
CAPS_API_URL="${CAPS_API_URL:-http://127.0.0.1:${PORT}}"

ensure_admin_key() {
  mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR" 2>/dev/null || true
  if [[ -z "${CAPS_ADMIN_KEY:-}" ]]; then
    if [[ ! -s "$KEY_FILE" ]]; then
      (umask 077; python3 -c "import secrets;print('gcpai_e2e_'+secrets.token_hex(24))" > "$KEY_FILE")
    fi
    chmod 600 "$KEY_FILE"
    CAPS_ADMIN_KEY="$(cat "$KEY_FILE")"
  fi
  export CAPS_ADMIN_KEY
}

log() { printf '==> %s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }

operator() { gcloud config get-value account 2>/dev/null; }

detect_org_id() {
  if [[ -n "${ORG_ID:-}" ]]; then
    printf '%s\n' "$ORG_ID"
    return 0
  fi
  local ptype="" pid=""
  read -r ptype pid < <(gcloud projects describe "$PROJECT_ID" --format='value(parent.type,parent.id)' 2>/dev/null || true) || true
  if [[ "$ptype" == "organization" && -n "$pid" ]]; then
    printf '%s\n' "$pid"
    return 0
  fi
  gcloud projects get-ancestors "$PROJECT_ID" --format='value(id,type)' 2>/dev/null \
    | awk '$2=="organization"{print $1; exit}' || true
}

# Gemini Platform inference request metadata logging, enabled as the operator (roles/aiplatform.admin above). The
# deployed API's runtime only has fetchPublisherModelConfig (read), so when aiplatform.googleapis.com was enabled
# after the install (here, by this setup) the API cannot turn logging on itself (POST .../vertex-logging/enable ->
# denied) and the E2E step "Inference request metadata logging enabled" failed.
enable_inference_logging() {
  local pid="$1" url token code attempt out
  url="https://aiplatform.googleapis.com/v1beta1/projects/${pid}:setPublisherModelConfig"
  out="$(mktemp "${TMPDIR:-/tmp}/caps-e2e.XXXXXX")"
  for attempt in 1 2 3 4 5 6; do
    token="$(gcloud auth print-access-token 2>/dev/null || true)"
    code="$(
      hdr="$(umask 077 && mktemp "${TMPDIR:-/tmp}/caps-e2e-hdr.XXXXXX")"
      trap 'rm -f "$hdr"' EXIT
      chmod 600 "$hdr" 2>/dev/null || true
      printf 'Authorization: Bearer %s\n' "$token" >"$hdr"
      curl -sS -o "$out" -w '%{http_code}' --max-time 60 -X POST -H "@${hdr}" \
        -H "x-goog-user-project: ${pid}" -H "Content-Type: application/json" "$url" \
        -d '{"publisherModelConfig":{"inferenceEventLoggingConfig":{"state":"ENABLED"}}}' 2>/dev/null || echo 000
    )"
    case "$code" in
      2??|409) log "Gemini Platform inference request metadata logging ENABLED on ${pid}"; rm -f "$out"; return 0 ;;
    esac
    sleep $((attempt * 10))   # API just enabled / IAM grant still propagating
  done
  warn "could not enable inference request metadata logging on ${pid} (HTTP ${code}): $(head -c 300 "$out")"
  rm -f "$out"
  return 0
}

retry_iam() {
  local attempt=1
  while [[ $attempt -le 5 ]]; do
    if "$@" >/dev/null 2>&1; then
      return 0
    fi
    sleep $((attempt * 3))
    attempt=$((attempt + 1))
  done
  "$@" >/dev/null
}

all_e2e_projects() {
  printf '%s\n' "$PROJECT_ID"
  if [[ -n "${SCAN_PROJECTS:-}" ]]; then
    printf '%s\n' "$SCAN_PROJECTS" | tr ',;' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' \
      | awk -v hub="$PROJECT_ID" 'NF && $0 != hub && !seen[$0]++'
  fi
}

cmd_setup() {
  ensure_admin_key
  command -v gcloud >/dev/null || { echo "gcloud CLI is required" >&2; exit 1; }
  local who org_id pid
  who="$(operator)"
  org_id="$(detect_org_id)"
  log "Hub project ${PROJECT_ID}, operator ${who}${org_id:+, org ${org_id}}"
  while IFS= read -r pid; do
    log "Enabling APIs on ${pid}"
    gcloud services enable aiplatform.googleapis.com iam.googleapis.com iamcredentials.googleapis.com \
      logging.googleapis.com cloudresourcemanager.googleapis.com serviceusage.googleapis.com \
      --project "$pid" --quiet
  done < <(all_e2e_projects)
  if ! gcloud iam service-accounts describe "$SA_EMAIL" --project "$PROJECT_ID" >/dev/null 2>&1; then
    log "Creating test service account ${SA_EMAIL}"
    gcloud iam service-accounts create "$SA_NAME" --project "$PROJECT_ID" \
      --display-name "Caps API live E2E test identity" --quiet
  fi
  while IFS= read -r pid; do
    log "Granting roles/aiplatform.user to ${SA_EMAIL} on ${pid}"
    retry_iam gcloud projects add-iam-policy-binding "$pid" --member "serviceAccount:${SA_EMAIL}" \
      --role roles/aiplatform.user --condition=None --quiet
  done < <(all_e2e_projects)
  log "Allowing ${who} to impersonate the test identity (roles/iam.serviceAccountTokenCreator)"
  retry_iam gcloud iam service-accounts add-iam-policy-binding "$SA_EMAIL" --project "$PROJECT_ID" \
    --member "user:${who}" --role roles/iam.serviceAccountTokenCreator --quiet
  if [[ -n "$org_id" ]]; then
    log "Granting roles/iam.denyAdmin to ${who} on organization ${org_id} (IAM Deny Admin is org-level)"
    gcloud organizations add-iam-policy-binding "$org_id" --member "user:${who}" --role roles/iam.denyAdmin \
      --condition=None --quiet >/dev/null || warn "could not grant roles/iam.denyAdmin on org ${org_id} (ask an Org IAM Admin)"
  else
    warn "No parent organization detected for ${PROJECT_ID}; IAM Deny v2 requires an organization-backed project with roles/iam.denyAdmin"
  fi
  while IFS= read -r pid; do
    log "Granting the operator the project roles the local API needs on ${pid}"
    for role in roles/logging.viewer roles/logging.privateLogViewer roles/aiplatform.admin \
                roles/serviceusage.serviceUsageConsumer roles/iam.securityReviewer; do
      gcloud projects add-iam-policy-binding "$pid" --member "user:${who}" --role "$role" \
        --condition=None --quiet >/dev/null || warn "could not grant ${role} on ${pid} (ask a project IAM admin)"
    done
  done < <(all_e2e_projects)
  while IFS= read -r pid; do
    enable_inference_logging "$pid"
  done < <(all_e2e_projects)
  if ! gcloud auth application-default print-access-token >/dev/null 2>&1; then
    warn "No Application Default Credentials. Run: gcloud auth application-default login"
  fi
  log "Setup complete. IAM changes can take 1-2 minutes to propagate."
}

cmd_server() {
  ensure_admin_key
  cd "$ROOT"
  local py="${E2E_PYTHON:-}"
  if [[ -z "$py" ]]; then
    if [[ ! -d "$STATE_DIR/venv" ]]; then
      log "Creating virtualenv with runtime requirements"
      python3 -m venv "$STATE_DIR/venv"
      "$STATE_DIR/venv/bin/pip" install -q -r requirements.txt
    fi
    py="$STATE_DIR/venv/bin/python"
  fi
  local state_path="$STATE_DIR/state"
  if [[ -f "$state_path" ]]; then
    rm -f "$state_path"
  fi
  gcloud auth application-default set-quota-project "$PROJECT_ID" >/dev/null 2>&1 || true
  log "Starting API on ${CAPS_API_URL} for ${PROJECT_ID}${SCAN_PROJECTS:+ (managed: ${SCAN_PROJECTS})} (Ctrl+C to stop)"
  PROJECT_ID="$PROJECT_ID" QUOTA_PROJECT_ID="$PROJECT_ID" \
  SCAN_ALL_PROJECTS="${SCAN_ALL_PROJECTS:-false}" SCAN_PROJECTS="${SCAN_PROJECTS:-}" \
  ORG_ID="${ORG_ID:-$(detect_org_id)}" \
  USAGE_SOURCE="${USAGE_SOURCE:-logging}" STORAGE_BACKEND=file \
  STORAGE_FILE_PATH="$state_path" ALLOW_LOCAL_INSECURE=false BOOTSTRAP_ADMIN_KEY="$CAPS_ADMIN_KEY" \
  SERVICE_ACCOUNT_SUBJECTS=true ENFORCEMENT_BACKEND=iam_deny PUBLIC_BASE_URL="$CAPS_API_URL" HOST=127.0.0.1 PORT="$PORT" \
  PYTHONPATH="$ROOT/src" exec "$py" -m usage_caps_api.app
}

cmd_run() {
  ensure_admin_key
  cd "$ROOT"
  CAPS_ADMIN_KEY="$CAPS_ADMIN_KEY" python3 scripts/e2e_live_test.py --api-url "$CAPS_API_URL" --project "$PROJECT_ID" \
    --test-sa "$SA_EMAIL" ${E2E_LOCATION:+--location "$E2E_LOCATION"} ${E2E_MODEL:+--model "$E2E_MODEL"} \
    --report "${E2E_REPORT:-$ROOT/e2e-report-${PROJECT_ID}-$(date +%Y%m%d-%H%M%S).md}" "$@"
}

SERVER_PID=""
cleanup_server() {
  if [[ -n "${SERVER_PID:-}" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}

cmd_all() {
  cmd_setup
  ( cmd_server ) > "$STATE_DIR/server.log" 2>&1 &
  SERVER_PID=$!
  trap cleanup_server EXIT
  log "Waiting for the local API (log: $STATE_DIR/server.log)"
  local ready=0
  for _ in $(seq 1 60); do
    if curl -fsS "$CAPS_API_URL/v1/health" >/dev/null 2>&1; then
      ready=1
      break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      echo "ERROR: local API exited prematurely. Server log:" >&2
      tail -n 40 "$STATE_DIR/server.log" >&2 || true
      exit 1
    fi
    sleep 2
  done
  if [[ "$ready" != "1" ]]; then
    echo "ERROR: local API did not become healthy in time. Server log:" >&2
    tail -n 40 "$STATE_DIR/server.log" >&2 || true
    exit 1
  fi
  cmd_run "$@"
}

cmd_cleanup() {
  local pid
  if [[ -z "${CAPS_ADMIN_KEY:-}" && -s "$KEY_FILE" ]]; then
    CAPS_ADMIN_KEY="$(cat "$KEY_FILE")"
  fi
  if [[ -n "${CAPS_ADMIN_KEY:-}" ]]; then
    log "Removing the test identity from the managed deny policy (if present) via the API"
    (
      hdr="$(umask 077 && mktemp "${TMPDIR:-/tmp}/caps-e2e-hdr.XXXXXX")"
      trap 'rm -f "$hdr"' EXIT
      chmod 600 "$hdr" 2>/dev/null || true
      printf 'Authorization: Bearer %s\n' "$CAPS_ADMIN_KEY" >"$hdr"
      curl -fsS -X POST -H "@${hdr}" -H "Content-Type: application/json" \
        -d '{"reason":"e2e cleanup"}' "$CAPS_API_URL/v1/users/${SA_EMAIL}/unblock" >/dev/null 2>&1
    ) || warn "API not reachable; remove ${SA_EMAIL} from deny policy gcp-ai-caps-managed manually if needed"
  else
    warn "No CAPS_ADMIN_KEY available; skipping API unblock (remove ${SA_EMAIL} from deny policy gcp-ai-caps-managed manually if needed)"
  fi
  while IFS= read -r pid; do
    log "Removing roles/aiplatform.user binding for ${SA_EMAIL} on ${pid}"
    gcloud projects remove-iam-policy-binding "$pid" --member "serviceAccount:${SA_EMAIL}" \
      --role roles/aiplatform.user --condition=None --quiet >/dev/null 2>&1 || \
      warn "could not remove roles/aiplatform.user for ${SA_EMAIL} on ${pid} (may already be absent)"
  done < <(all_e2e_projects)
  log "Deleting ${SA_EMAIL}"
  gcloud iam service-accounts delete "$SA_EMAIL" --project "$PROJECT_ID" --quiet || true
  if [[ -n "$STATE_DIR" && "$STATE_DIR" != "/" && -d "$STATE_DIR" ]]; then
    rm -f "$KEY_FILE" "$STATE_DIR/server.log"
    rm -rf "$STATE_DIR/state"
    rmdir "$STATE_DIR" 2>/dev/null || true
  fi
}

case "${1:-}" in
  setup) shift; cmd_setup "$@" ;;
  server) shift; cmd_server "$@" ;;
  run) shift; cmd_run "$@" ;;
  all) shift; cmd_all "$@" ;;
  cleanup) shift; cmd_cleanup "$@" ;;
  *) sed -n '2,14p' "$0"; exit 1 ;;
esac
