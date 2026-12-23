#!/usr/bin/env bash
# Prepare the hub and every managed project for log collection (idempotent, adoptive of existing resources):
#   0. readiness preflight (stops before creating anything when blocked)
#   1. enable APIs per project (per-API fallback)
#   2. ONE central audit dataset in the hub (default), an adopted dataset (--reuse-dataset), or legacy per-project
#      datasets (--per-project-datasets)
#   3. a Log Router sink in EVERY project (or one folder/org aggregated sink) routing AI logs to that dataset; each
#      writer identity gets BigQuery Data Editor on the destination dataset only
#   4. Gemini Platform Data Access audit logs (default on; --skip-data-access-logs to skip), merged without clobbering auditConfigs
#   5. Gemini Platform inference request metadata logging (per-request Gemini Platform token counts) on every project via the
#      v1beta1 setPublisherModelConfig REST call (default on; --no-vertex-inference-logging or
#      ENABLE_VERTEX_INFERENCE_LOGGING=false to skip). Already-enabled projects are skipped; 409 is tolerated.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/common.sh
source "${ROOT_DIR}/scripts/lib/common.sh"
export INSTALL_GUIDE_REPORT_DIR="${INSTALL_GUIDE_REPORT_DIR:-$PWD}"
guide_init caps prepare "$@"

usage() {
  cat <<HELP
Usage: scripts/prepare.sh --project HUB [--managed-projects A,B] [options]

${COMMON_FLAGS_HELP}
HELP
  exit "${1:-0}"
}

init_defaults
parse_common_args "$@"
finalize_args
# Upgrade / re-run: inherit dataset, audit project, dataset mode, KMS key, managed projects, usage source, and
# guard SCOPE_TYPE mismatches BEFORE preflight and BEFORE mutating datasets or log sinks (OPS-01).
load_current_service_env
inherit_service_settings
check_local_env install
[[ "$DRY_RUN" == "1" ]] && guide_mode dry-run

run_preflight
load_project_arrays
warn_logging_usage_source

# Under --aggregated-sink with folder/org scope, never mutate every auto-discovered org/folder project:
# touch only $HUB plus projects explicitly passed via --managed-projects (PREP_* materialized by load_project_arrays).
if [[ "$AGGREGATED_SINK" == "1" && "$SCOPE_TYPE" != "projects" && ${#MANAGED_ARR[@]} -gt ${#PREP_MANAGED_ARR[@]} ]]; then
  info "aggregated ${SCOPE_TYPE} sink mode: skipping per-project API/logging mutations on $(( ${#MANAGED_ARR[@]} - ${#PREP_MANAGED_ARR[@]} )) auto-discovered scope project(s); touching hub ${HUB} + explicit --managed-projects only"
fi

HUB_PREP_REQUIRED="serviceusage.googleapis.com cloudresourcemanager.googleapis.com iam.googleapis.com logging.googleapis.com orgpolicy.googleapis.com cloudquotas.googleapis.com monitoring.googleapis.com aiplatform.googleapis.com"
[[ "$USAGE_SOURCE" != "logging" ]] && HUB_PREP_REQUIRED="${HUB_PREP_REQUIRED} bigquery.googleapis.com"
HUB_PREP_OPTIONAL="accesscontextmanager.googleapis.com cloudbilling.googleapis.com"
MANAGED_REQUIRED="serviceusage.googleapis.com cloudresourcemanager.googleapis.com iam.googleapis.com logging.googleapis.com orgpolicy.googleapis.com cloudquotas.googleapis.com"
MANAGED_OPTIONAL="monitoring.googleapis.com"
[[ "$USAGE_SOURCE" != "logging" && "$DATASET_MODE" == "per_project" ]] && MANAGED_REQUIRED="${MANAGED_REQUIRED} bigquery.googleapis.com"

log "1. Enabling APIs (hub ${HUB} + managed projects)"
enable_apis "$HUB" "$HUB_PREP_REQUIRED" "$HUB_PREP_OPTIONAL"
use_hub_quota_project
for pid in ${PREP_MANAGED_ARR[@]+"${PREP_MANAGED_ARR[@]}"}; do
  enable_apis "$pid" "$MANAGED_REQUIRED" "$MANAGED_OPTIONAL"
done

ensure_cmek

log "2. Audit dataset (${DATASET_MODE})"
if [[ "$USAGE_SOURCE" == "logging" ]]; then
  info "skipped (--usage-source logging: no BigQuery dataset is created or required)"
elif [[ "$DATASET_MODE" == "central" ]]; then
  if [[ -n "$REUSE_DATASET" ]]; then
    info "adopting existing dataset ${AUDIT_PROJECT}:${DATASET} (--reuse-dataset); nothing is created"
    if [[ "$DRY_RUN" != "1" ]] && ! probe bq --project_id="$AUDIT_PROJECT" show --dataset "${AUDIT_PROJECT}:${DATASET}"; then
      die "--reuse-dataset ${AUDIT_PROJECT}:${DATASET} cannot be read"
    fi
  else
    ensure_dataset "$AUDIT_PROJECT" "$DATASET" "$DATASET_LOCATION"
  fi
else
  for pid in "${ALL_ARR[@]}"; do
    ensure_dataset "$pid" "$DATASET" "$DATASET_LOCATION"
  done
fi

log "3. Log Router sinks -> BigQuery"
if [[ "$USAGE_SOURCE" == "logging" ]]; then
  info "skipped (--usage-source logging: no BigQuery Log Router sinks are created)"
elif [[ "$AGGREGATED_SINK" == "1" && "$SCOPE_TYPE" != "projects" && "$DATASET_MODE" == "central" ]]; then
  for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
    ensure_aggregated_bq_sink "$SCOPE_TYPE" "$sid" "$AUDIT_PROJECT" "$DATASET"
  done
  if hub_in_aggregated_scope; then
    info "skipping duplicate per-project sink on hub ${HUB} (already captured by ${SCOPE_TYPE} aggregated sink --include-children)"
  else
    info "hub ${HUB} is outside (or not confirmed inside) ${SCOPE_TYPE} scope ${SCOPE_IDS}; creating per-project sink on hub ${HUB} so hub logs are not missed"
    ensure_bq_sink "$HUB" "$AUDIT_PROJECT" "$DATASET"
  fi
else
  for pid in "${ALL_ARR[@]}"; do
    if [[ "$DATASET_MODE" == "central" ]]; then
      ensure_bq_sink "$pid" "$AUDIT_PROJECT" "$DATASET"
    else
      ensure_bq_sink "$pid" "$pid" "$DATASET"
    fi
  done
fi

log "4. Gemini Platform Data Access audit logs"
if [[ "$ENABLE_DATA_ACCESS_LOGS" == "1" ]]; then
  for pid in "${PREP_ALL_ARR[@]}"; do
    enable_data_access_logs "$pid"
  done
else
  info "skipped (--skip-data-access-logs; pass --enable-data-access-logs to merge DATA_READ/DATA_WRITE for aiplatform.googleapis.com)"
fi

log "5. Gemini Platform inference request metadata logging (aiplatform.googleapis.com/inference_request -> setPublisherModelConfig)"
if [[ "$ENABLE_VERTEX_INFERENCE_LOGGING" == "true" ]]; then
  vertex_logging_cost_note
  for pid in "${PREP_ALL_ARR[@]}"; do
    if _csv_has "${PREFLIGHT_VERTEX_LOGGING_ENABLED:-}" "$pid"; then
      info "${pid}: already ENABLED (preflight)"
      continue
    fi
    _vertex_just_enabled=0
    # WS1-07: managed (spoke) projects often start with aiplatform.googleapis.com disabled. Enabling the API itself is
    # free; auto-enable it (unless --skip-vertex-logging / --no-vertex-inference-logging was passed) so Gemini Platform
    # inference_request metadata logging is turned on immediately instead of silently skipping the project.
    if [[ "$pid" != "$HUB" ]]; then
      _need_aiplatform=0
      if _csv_has "${PREFLIGHT_VERTEX_LOGGING_NA:-}" "$pid"; then
        _need_aiplatform=1
      elif [[ "${DRY_RUN:-0}" != "1" ]] && ! _csv_has "${PREFLIGHT_VERTEX_LOGGING_DISABLED:-}" "$pid"; then
        if [[ -z "$(gcloud services list --enabled --project="$pid" --filter="config.name:aiplatform.googleapis.com" --format="value(config.name)" 2>/dev/null || true)" ]]; then
          _need_aiplatform=1
        fi
      fi
      if [[ "$_need_aiplatform" == "1" ]]; then
        info "${pid}: aiplatform.googleapis.com is disabled; enabling automatically (free) for Gemini Platform inference logging"
        if [[ "${DRY_RUN:-0}" == "1" ]]; then
          run gcloud services enable aiplatform.googleapis.com --project="$pid" --quiet
        elif gcloud services enable aiplatform.googleapis.com --project="$pid" --quiet >/dev/null 2>&1; then
          _vertex_just_enabled=1
          guide_auto "${pid}: aiplatform.googleapis.com 자동 활성화 (Gemini Platform 추론 요청 로깅 측정)"
        else
          warn "${pid}: could not enable aiplatform.googleapis.com (Gemini Platform usage, cost and caps will NOT be measured on ${pid}). Enable it and re-run the installer (or pass --skip-vertex-logging): gcloud services enable aiplatform.googleapis.com --project=${pid}"
          continue
        fi
      fi
    fi
    _csv_has "${PREFLIGHT_VERTEX_LOGGING_DISABLED:-}" "$pid" && info "${pid}: disabled according to preflight; enabling"
    VERTEX_API_JUST_ENABLED="$_vertex_just_enabled" enable_vertex_inference_logging "$pid"
  done
else
  info "skipped (ENABLE_VERTEX_INFERENCE_LOGGING=false / --skip-vertex-logging): Gemini Platform token usage, cost and caps are NOT measured."
  info "Enable later per project: POST /v1/projects/{project}/vertex-logging/enable (or POST /v1/vertex-logging/enable)"
fi

echo ""
echo "==> Preparation complete."
if [[ "$USAGE_SOURCE" == "logging" ]]; then
  echo "    Usage source: logging (No BigQuery dataset or sinks created)"
elif [[ "$DATASET_MODE" == "central" ]]; then
  echo "    Central dataset: ${AUDIT_PROJECT}:${DATASET}  (deploy with AUDIT_PROJECT_ID=${AUDIT_PROJECT})"
else
  echo "    Per-project datasets: <project>:${DATASET}"
fi
