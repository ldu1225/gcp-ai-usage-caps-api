#!/usr/bin/env bash
# Tear down the hub deployment and the per-project sinks it created in every managed project.
# Keeps data: BigQuery datasets and the GCS state bucket are preserved; IAM Deny policies are left to the API
# (DELETE /v1/caps/... or the Enforcer) so blocked users are never silently unblocked by a teardown.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/common.sh
source "${ROOT_DIR}/scripts/lib/common.sh"

usage() {
  cat <<HELP
Usage: scripts/teardown.sh --project HUB [--managed-projects A,B] [--scope-type folder|organization --scope-ids ID
                           --aggregated-sink] [--region REGION] [--service-name NAME] [--keep-log-sinks] [--dry-run]
                           [-y|--yes]

Removes: Scheduler jobs, Pub/Sub push subscription & topic, Cloud Run service & Enforcer Job, the real-time Pub/Sub
sinks and (unless --keep-log-sinks) the BigQuery AI log sinks in the hub and every managed project.

  -y, --yes     Do not ask for confirmation (same flag as the AI Control Plane teardown). In a terminal the script
                asks you to type the hub project id before it deletes anything; without a terminal (CI, pipes) it
                refuses to delete unless --yes is passed (set CAPS_API_TEARDOWN_REQUIRE_YES=0 to opt back into the
                legacy non-interactive behaviour without --yes).
  --dry-run     Print what would be removed and change nothing (never asks).

제거: Cloud Scheduler 작업, Pub/Sub 구독·토픽, Cloud Run 서비스·Enforcer Job, 실시간 Pub/Sub 싱크,
      (--keep-log-sinks 가 없으면) 허브와 모든 관리 프로젝트의 BigQuery AI 로그 싱크.
보존: BigQuery 데이터세트, GCS 버킷, 서비스 계정과 IAM 바인딩(조직 수준 포함), 비밀, 이미지 저장소, 커스텀 역할,
      IAM Deny 정책, 감사 로그 설정, CMEK 키. 실행이 끝나면 각각의 정리 명령을 출력합니다.
HELP
  exit "${1:-0}"
}

# -y / --yes is a teardown-only flag (parse_common_args is shared with the installers and rejects unknown flags).
YES=0
TEARDOWN_ARGS=()
for _arg in "$@"; do
  case "$_arg" in
    -y|--yes) YES=1 ;;
    *) TEARDOWN_ARGS+=("$_arg") ;;
  esac
done
unset _arg

init_defaults
parse_common_args ${TEARDOWN_ARGS[@]+"${TEARDOWN_ARGS[@]}"}
finalize_args

# Confirmation, consistent with the AI Control Plane teardown (-y|--yes skips it; --dry-run never asks). Without a
# terminal the script proceeds as it always did, so existing non-interactive callers keep working.
if [[ "$YES" != "1" && "$DRY_RUN" != "1" ]]; then
  if [[ -t 0 ]]; then
    echo "허브 프로젝트 ${PROJECT_ID} 의 ${SERVICE_NAME} 배포(Cloud Run 서비스·Enforcer Job·Scheduler·Pub/Sub·로그 싱크)를 삭제합니다."
    echo "This removes the ${SERVICE_NAME} deployment of hub project ${PROJECT_ID}. Datasets, buckets and IAM are kept."
    read -r -p "계속하려면 프로젝트 ID 를 입력하세요 / Type the project id to continue: " _answer || _answer=""
    if [[ "$_answer" != "$PROJECT_ID" ]]; then
      echo "취소했습니다: 아무것도 삭제하지 않았습니다. (확인 없이 실행하려면 --yes)" >&2
      exit 1
    fi
    unset _answer
  elif [[ "${CAPS_API_TEARDOWN_REQUIRE_YES:-1}" == "1" ]]; then
    echo "error: no terminal to confirm on and CAPS_API_TEARDOWN_REQUIRE_YES=1 (default): pass --yes to remove ${SERVICE_NAME} from ${PROJECT_ID} (or --dry-run to see what would be removed, or CAPS_API_TEARDOWN_REQUIRE_YES=0 for legacy non-interactive behaviour). Nothing was removed." >&2
    echo "  [안내] 터미널이 없는 실행(CI·파이프)이라 확인 없이 삭제하지 않습니다. 삭제하려면 --yes, 삭제 대상만 보려면 --dry-run 을 붙여 다시 실행하세요(기존 자동화 호환이 필요하면 CAPS_API_TEARDOWN_REQUIRE_YES=0). 아무것도 삭제하지 않았습니다." >&2
    exit 1
  else
    echo "    notice: no terminal, proceeding without confirmation (CAPS_API_TEARDOWN_REQUIRE_YES=0). Add --yes to your automation now."
    echo "    [안내] 터미널이 아니므로 확인 없이 진행합니다(기존 자동화 호환). 자동화 스크립트에는 지금 --yes 를 추가하세요: CAPS_API_TEARDOWN_REQUIRE_YES=0 없이 실행하면 중단됩니다."
  fi
fi

# Inherit topology and naming from the running service when flags were omitted so teardown does not orphan spoke
# or aggregated sinks or report the wrong dataset/service accounts (OPS-11).
load_current_service_env
if [[ -n "$CURRENT_SERVICE_ENV" || -n "${CURRENT_SERVICE_SA:-}" ]]; then
  _td_v=""
  if [[ "${SCOPE_TYPE_EXPLICIT:-0}" != "1" && -z "$SCOPE_IDS" ]]; then
    _td_st="$(current_service_env SCOPE_TYPE)"
    _td_sids="$(current_service_env SCOPE_IDS)"
    if [[ ( "$_td_st" == "folder" || "$_td_st" == "organization" ) && -n "$_td_sids" && "$_td_sids" =~ ^[0-9,[:space:]]+$ ]]; then
      SCOPE_TYPE="$_td_st"
      SCOPE_IDS="$_td_sids"
    fi
  fi
  if [[ -z "$MANAGED_PROJECTS" && "${MANAGED_PROJECTS_CLEAR:-0}" != "1" ]]; then
    _td_v="$(current_service_env SCAN_PROJECTS)"
    [[ "$_td_v" =~ ^[a-z0-9.:,-]+$ ]] && MANAGED_PROJECTS="$_td_v"
  fi
  if [[ "${DATASET_EXPLICIT:-0}" != "1" ]]; then
    _td_v="$(current_service_env AUDIT_DATASET_ID)"
    [[ -n "$_td_v" && "$_td_v" =~ ^[A-Za-z0-9_]+$ && ${#_td_v} -le 1024 ]] && DATASET="$_td_v"
  fi
  if [[ "${DATASET_MODE_EXPLICIT:-0}" != "1" ]]; then
    _td_v="$(current_service_env DATASET_MODE)"
    if [[ "$_td_v" == "per_project" ]]; then
      DATASET_MODE="per_project"
      AUDIT_PROJECT=""
    elif [[ "$_td_v" == "central" ]]; then
      DATASET_MODE="central"
    fi
  fi
  if [[ "$DATASET_MODE" == "central" && "${AUDIT_PROJECT_EXPLICIT:-0}" != "1" ]]; then
    _td_v="$(current_service_env AUDIT_PROJECT_ID)"
    [[ -n "$_td_v" && "$_td_v" =~ ^[a-z][a-z0-9.:-]{4,99}$ ]] && AUDIT_PROJECT="$_td_v"
  fi
  if [[ -z "$ORG_ID" ]]; then
    _td_v="$(current_service_env ORG_ID)"
    [[ "$_td_v" =~ ^[0-9]+$ ]] && ORG_ID="$_td_v"
  fi
  if [[ -z "$BILLING_ACCOUNT" ]]; then
    _td_v="$(current_service_env BILLING_ACCOUNT_ID)"
    [[ "$_td_v" =~ ^[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{6}$ ]] && BILLING_ACCOUNT="$_td_v"
  fi
  if [[ -z "$DENY_OVERFLOW_TAG_KEY" ]]; then
    _td_v="$(current_service_env DENY_OVERFLOW_TAG_KEY)"
    [[ "$_td_v" =~ ^[0-9]{1,30}/[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$ ]] && DENY_OVERFLOW_TAG_KEY="$_td_v"
  fi
  _td_dom="$(sa_domain "$HUB")"
  if [[ "${API_SA_ID_EXPLICIT:-0}" != "1" ]]; then
    _td_v="$(current_service_env RUNTIME_SERVICE_ACCOUNT)"
    [[ -n "$_td_v" ]] || _td_v="${CURRENT_SERVICE_SA:-}"
    if [[ "$_td_v" == *"@${_td_dom}" && "${_td_v%@*}" =~ ^[a-z][-a-z0-9]{4,28}[a-z0-9]$ ]]; then
      API_SA_ID="${_td_v%@*}"; API_SA="$_td_v"
    fi
  fi
  if [[ "${ENFORCER_SA_ID_EXPLICIT:-0}" != "1" ]]; then
    _td_v="$(current_service_env ENFORCER_SERVICE_ACCOUNT)"
    if [[ "$_td_v" == *"@${_td_dom}" && "${_td_v%@*}" =~ ^[a-z][-a-z0-9]{4,28}[a-z0-9]$ ]]; then
      ENFORCER_SA_ID="${_td_v%@*}"; ENFORCER_SA="$_td_v"
    fi
  fi
  unset _td_v _td_st _td_sids _td_dom
fi
if [[ "$SCOPE_TYPE" != "projects" && "$AGGREGATED_SINK" != "1" && "$KEEP_LOG_SINKS" != "1" ]]; then
  # Probe whether an aggregated sink exists on the inherited/configured folder or organization scope.
  _td_probe_sid=""
  while IFS= read -r _td_probe_sid; do
    [[ -n "$_td_probe_sid" ]] || continue
    if [[ "$SCOPE_TYPE" == "folder" ]]; then
      probe gcloud logging sinks describe "$AI_SINK" --folder="$_td_probe_sid" && { AGGREGATED_SINK=1; break; }
    else
      probe gcloud logging sinks describe "$AI_SINK" --organization="$_td_probe_sid" && { AGGREGATED_SINK=1; break; }
    fi
  done < <(split_csv "$SCOPE_IDS")
  unset _td_probe_sid
fi
if [[ "$SCOPE_TYPE" != "projects" ]]; then
  # Resolve every project under the folder/org scope (read-only preflight) so their sinks are removed too.
  SKIP_PREFLIGHT_BLOCKERS=1
  DRY_RUN_SAVED="$DRY_RUN"; DRY_RUN=0
  run_preflight
  DRY_RUN="$DRY_RUN_SAVED"
fi
load_project_arrays

# teardown_summary: what was removed, what is deliberately kept, and the exact commands to remove the rest.
teardown_summary() {
  local build_sa="ai-usage-caps-build@$(sa_domain "$HUB")" state_bucket build_bucket org="${ORG_ID:-}" sa pid
  state_bucket="$(bucket_name "$HUB" "${SERVICE_NAME}-state")"
  build_bucket="$(bucket_name "$HUB" "${SERVICE_NAME}-build")"
  if [[ -z "$org" ]]; then
    detect_org_id || true
    org="${ORG_ID:-}"
  fi
  local mode="삭제했습니다"
  [[ "$DRY_RUN" == "1" ]] && mode="삭제할 예정입니다(드라이런: 아무것도 바꾸지 않음)"
  cat <<SUMMARY

==> Teardown complete (BigQuery datasets and the GCS state bucket were preserved).
==> 제거 완료 요약 (${HUB}, ${REGION})

[${mode}]
  - Cloud Scheduler 작업 ${SERVICE_NAME}-enforce-schedule, ${SERVICE_NAME}-pricing-sync
  - Pub/Sub 구독 ${SUB}, 토픽 ${TOPIC}
  - Cloud Run 서비스 ${SERVICE_NAME}, Job ${SERVICE_NAME}-enforcer
  - 로그 싱크 ${USAGE_SINK}$([[ "$KEEP_LOG_SINKS" == "1" ]] && printf ' (%s 는 --keep-log-sinks 로 보존)' "$AI_SINK" || printf ', %s' "$AI_SINK") : ${#ALL_ARR[@]}개 프로젝트
  - (있었다면) VPC-SC 용 Cloud Build 프라이빗 풀 ${CAPS_BUILD_POOL} 과 네트워크 ${CAPS_BUILD_NETWORK}

[보존했습니다 - 필요하면 아래 명령으로 직접 삭제]
  1) 데이터: BigQuery 데이터세트 ${AUDIT_PROJECT:-$HUB}:${DATASET} (로그), GCS 상태 버킷 gs://${state_bucket} (정책·API 키 해시)
       bq rm -r -f -d ${AUDIT_PROJECT:-$HUB}:${DATASET}
       gcloud storage rm -r gs://${state_bucket}
  2) 빌드 버킷·이미지 저장소·부트스트랩 비밀
       gcloud storage rm -r gs://${build_bucket}
       gcloud artifacts repositories delete ai-usage-caps --location=${REGION} --project=${HUB}
       gcloud secrets delete ${SERVICE_NAME}-bootstrap-key --project=${HUB}
  3) 서비스 계정 (삭제하면 아래 4)의 바인딩은 'deleted:' 로 남으므로 4)를 먼저 실행하세요)
       gcloud iam service-accounts delete ${API_SA} --project=${HUB}
       gcloud iam service-accounts delete ${ENFORCER_SA} --project=${HUB}
       gcloud iam service-accounts delete ${build_sa} --project=${HUB}
  4) IAM 바인딩: 프로젝트(허브와 관리 프로젝트)와 조직/폴더 수준 역할은 자동으로 회수하지 않습니다
       # 프로젝트별로 부여된 역할 확인 후 회수
SUMMARY
  for pid in "${ALL_ARR[@]}"; do
    for sa in "$API_SA" "$ENFORCER_SA"; do
      echo "       gcloud projects get-iam-policy ${pid} --flatten='bindings[].members' --filter='bindings.members:serviceAccount:${sa}' --format='value(bindings.role)'"
    done
  done
  echo "       # 빌드 서비스 계정 바인딩 (${HUB}):"
  echo "       gcloud projects get-iam-policy ${HUB} --flatten='bindings[].members' --filter='bindings.members:serviceAccount:${build_sa}' --format='value(bindings.role)'"
  if [[ -n "${AUDIT_PROJECT:-}" && "$AUDIT_PROJECT" != "$HUB" ]]; then
    echo "       # 별도 감사 데이터세트 프로젝트 바인딩 (${AUDIT_PROJECT}):"
    for sa in "$API_SA" "$ENFORCER_SA"; do
      echo "       gcloud projects get-iam-policy ${AUDIT_PROJECT} --flatten='bindings[].members' --filter='bindings.members:serviceAccount:${sa}' --format='value(bindings.role)'"
    done
  fi
  echo "       gcloud projects remove-iam-policy-binding <PROJECT> --member=serviceAccount:<SA> --role=<ROLE> --condition=None"
  echo "       # 조직 수준 (--grant-org-roles 로 부여한 경우): Deny Admin / Deny Reviewer / Organization Policy Administrator"
  local o="${org:-<ORGANIZATION_ID>}"
  resolve_deny_overflow_tag_key "$o"
  echo "       gcloud organizations remove-iam-policy-binding ${o} --member=serviceAccount:${ENFORCER_SA} --role=roles/iam.denyAdmin --condition=None"
  echo "       gcloud organizations remove-iam-policy-binding ${o} --member=serviceAccount:${API_SA} --role=roles/iam.denyReviewer --condition=None"
  echo "       gcloud organizations remove-iam-policy-binding ${o} --member=serviceAccount:${API_SA} --role=roles/orgpolicy.policyAdmin --condition=None"
  echo "       gcloud organizations remove-iam-policy-binding ${o} --member=serviceAccount:${API_SA} --role=organizations/${o}/roles/${VERTEX_READER_ROLE_ID} --condition=None"
  echo "       gcloud organizations remove-iam-policy-binding ${o} --member=serviceAccount:${ENFORCER_SA} --role=organizations/${o}/roles/${TAG_BINDER_ROLE_ID} --condition=None"
  echo "       # 결제 계정 수준 (--spend-caps --billing-account 로 부여한 경우):"
  echo "       gcloud billing accounts remove-iam-policy-binding ${BILLING_ACCOUNT:-<BILLING_ACCOUNT_ID>} --member=serviceAccount:${API_SA} --role=roles/billing.costsManager"
  echo "       # 대규모 차단 태그 키 바인딩·값·키 정리 (${DENY_TAG_ORG}/${DENY_TAG_SHORT}):"
  echo "       gcloud resource-manager tags keys remove-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=serviceAccount:${ENFORCER_SA} --role=roles/resourcemanager.tagAdmin"
  echo "       gcloud resource-manager tags keys remove-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=serviceAccount:${ENFORCER_SA} --role=roles/resourcemanager.tagUser"
  echo "       gcloud resource-manager tags keys remove-iam-policy-binding ${DENY_TAG_ORG}/${DENY_TAG_SHORT} --member=serviceAccount:${API_SA} --role=roles/resourcemanager.tagViewer"
  echo "       gcloud resource-manager tags values list --parent=${DENY_TAG_ORG}/${DENY_TAG_SHORT} --format='value(name)'"
  echo "       gcloud resource-manager tags bindings list --parent=//cloudresourcemanager.googleapis.com/projects/<PROJECT_NUMBER>"
  echo "       gcloud resource-manager tags bindings delete --tag-value=<TAG_VALUE_NAME> --parent=//cloudresourcemanager.googleapis.com/projects/<PROJECT_NUMBER>"
  echo "       gcloud resource-manager tags values delete <TAG_VALUE_NAME>"
  echo "       gcloud resource-manager tags keys delete ${DENY_TAG_ORG}/${DENY_TAG_SHORT}"
  if [[ "$SCOPE_TYPE" != "projects" ]]; then
    echo "       # 폴더/조직 스코프에 부여한 역할: 아래로 확인 후 회수"
    for sa in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
      if [[ "$SCOPE_TYPE" == "folder" ]]; then
        echo "       gcloud resource-manager folders get-iam-policy ${sa} --flatten='bindings[].members' --filter='bindings.members:ai-usage-caps' --format='table(bindings.role,bindings.members)'"
      else
        echo "       gcloud organizations get-iam-policy ${sa} --flatten='bindings[].members' --filter='bindings.members:ai-usage-caps' --format='table(bindings.role,bindings.members)'"
      fi
    done
  fi
  [[ -z "$org" ]] && echo "       (조직 ID 를 확인하지 못했습니다: gcloud projects get-ancestors ${HUB} 로 확인하세요. 조직이 없는 프로젝트라면 조직 수준 바인딩은 없습니다.)"
  cat <<SUMMARY
  5) IAM Deny 정책(차단 중인 사용자): 제거 스크립트는 차단을 풀지 않습니다. 차단을 해제하려면 삭제 전에 API(DELETE /v1/caps/...)로
     해제하거나, 프로젝트·폴더·조직에 남은 정책(샤드·오버플로 포함)을 직접 삭제하세요
       gcloud iam policies list --kind=denypolicies --attachment-point=cloudresourcemanager.googleapis.com%2Fprojects%2F${HUB} --format='value(name)'
       gcloud iam policies list --kind=denypolicies --attachment-point=cloudresourcemanager.googleapis.com%2Forganizations%2F${o} --format='value(name)'
SUMMARY
  for pid in ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"}; do
    echo "       gcloud iam policies list --kind=denypolicies --attachment-point=cloudresourcemanager.googleapis.com%2Fprojects%2F${pid} --format='value(name)'"
  done
  if [[ "$SCOPE_TYPE" == "folder" ]]; then
    for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
      echo "       gcloud iam policies list --kind=denypolicies --attachment-point=cloudresourcemanager.googleapis.com%2Ffolders%2F${sid} --format='value(name)'"
    done
  fi
  cat <<SUMMARY
  6) 커스텀 역할 ${VERTEX_READER_ROLE_ID}, ${SPEND_CAP_ROLE_ID} (각 프로젝트), ${VERTEX_READER_ROLE_ID} / ${TAG_BINDER_ROLE_ID} (조직; 삭제한 역할 ID 는 한동안 다시 만들 수 없어 보존합니다)
       gcloud iam roles delete ${VERTEX_READER_ROLE_ID} --project=<PROJECT>
       gcloud iam roles delete ${SPEND_CAP_ROLE_ID} --project=<PROJECT>
       gcloud iam roles delete ${VERTEX_READER_ROLE_ID} --organization=${o}
       gcloud iam roles delete ${TAG_BINDER_ROLE_ID} --organization=${o}
  7) 그대로 유지되는 설정: Gemini Platform 데이터 액세스 감사 로그(auditConfigs), 추론 요청 메타데이터 로깅(ENABLED;
     끄려면 setPublisherModelConfig 로 state DISABLED), 활성화한 API, CMEK 키(--kms-key auto 로 만든 키 링은 삭제할 수 없음)
  8) Cloud Billing 지출 한도 예산('GCP AI Cap: <project>'): 결제 > 예산 및 알림에서 삭제 (삭제 전까지 하드 캡이 유지됨)
SUMMARY
}

del() { run "$@" --quiet 2>/dev/null || true; }

log "Removing hub resources of ${SERVICE_NAME} in ${HUB} (${REGION})"
del gcloud scheduler jobs delete "${SERVICE_NAME}-enforce-schedule" --location="$REGION" --project="$HUB"
del gcloud scheduler jobs delete "${SERVICE_NAME}-pricing-sync" --location="$REGION" --project="$HUB"
del gcloud pubsub subscriptions delete "$SUB" --project="$HUB"

log "Removing per-project sinks (${#ALL_ARR[@]} project(s))"
for pid in "${ALL_ARR[@]}"; do
  del gcloud logging sinks delete "$USAGE_SINK" --project="$pid"
  if [[ "$KEEP_LOG_SINKS" != "1" ]]; then
    del gcloud logging sinks delete "$AI_SINK" --project="$pid"
  fi
done
if [[ "$AGGREGATED_SINK" == "1" && "$SCOPE_TYPE" != "projects" && "$KEEP_LOG_SINKS" != "1" ]]; then
  for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
    if [[ "$SCOPE_TYPE" == "folder" ]]; then
      del gcloud logging sinks delete "$AI_SINK" --folder="$sid"
    else
      del gcloud logging sinks delete "$AI_SINK" --organization="$sid"
    fi
  done
fi

del gcloud pubsub topics delete "$TOPIC" --project="$HUB"
del gcloud run jobs delete "${SERVICE_NAME}-enforcer" --region="$REGION" --project="$HUB"
del gcloud run services delete "$SERVICE_NAME" --region="$REGION" --project="$HUB"
# Cloud Build private pool + peering created for hubs inside a VPC-SC perimeter (absent otherwise: no-ops).
if probe gcloud builds worker-pools describe "$CAPS_BUILD_POOL" --region="$REGION" --project="$HUB" --quiet; then
  log "Removing the Cloud Build private pool ${CAPS_BUILD_POOL} and its network ${CAPS_BUILD_NETWORK}"
  del gcloud builds worker-pools delete "$CAPS_BUILD_POOL" --region="$REGION" --project="$HUB"
fi
if probe gcloud compute networks describe "$CAPS_BUILD_NETWORK" --project="$HUB" --quiet; then
  # The Cloud Run service/job are deleted above; their Direct VPC egress addresses are released asynchronously.
  for attempt in 1 2 3 4 5 6; do
    probe gcloud compute networks subnets describe "$CAPS_RUN_SUBNET" --region="$REGION" --project="$HUB" --quiet || break
    del gcloud compute networks subnets delete "$CAPS_RUN_SUBNET" --region="$REGION" --project="$HUB"
    probe gcloud compute networks subnets describe "$CAPS_RUN_SUBNET" --region="$REGION" --project="$HUB" --quiet || break
    [[ "$DRY_RUN" == "1" ]] && break
    sleep 30
  done
  del gcloud services vpc-peerings delete --service=servicenetworking.googleapis.com --network="$CAPS_BUILD_NETWORK" \
    --project="$HUB"
  del gcloud compute addresses delete "$CAPS_BUILD_RANGE" --global --project="$HUB"
  del gcloud compute networks delete "$CAPS_BUILD_NETWORK" --project="$HUB"
  probe gcloud compute networks describe "$CAPS_BUILD_NETWORK" --project="$HUB" --quiet && \
    warn "network ${CAPS_BUILD_NETWORK} is still in use (Service Networking releases the peering a while after the pool is deleted); re-run teardown later"
fi

teardown_summary
