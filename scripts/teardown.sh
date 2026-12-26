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
                           --aggregated-sink] [--region REGION] [--service-name NAME] [--keep-log-sinks]
                           [--delete-data] [--delete-iam] [--delete-all] [--dry-run] [-y|--yes]

Removes: Scheduler jobs, Pub/Sub push subscription & topic, Cloud Run service & Enforcer Job, the real-time Pub/Sub
sinks and (unless --keep-log-sinks) the BigQuery AI log sinks in the hub and every managed project.
If --region is omitted, the existing Cloud Run service's region is auto-discovered.

  --delete-data Also delete GCS state/build buckets, Artifact Registry repo (ai-usage-caps), the BigQuery audit dataset
                (ONLY if its description confirms it was created by Caps API and --reuse-dataset was not passed), and
                the bootstrap secret.
  --delete-iam  Remove ALL project/folder/org/billing/resource IAM bindings BEFORE deleting service accounts (refuses
                to delete an SA if any binding cannot be verified or removed, preventing deleted:serviceAccount:
                tombstones), plus Caps-managed org deny-overflow TagBindings/TagValues/TagKey, Caps-managed IAM Deny
                policies, and Caps custom roles.
  --delete-all  Implies both --delete-data and --delete-iam.
  -y, --yes     Do not ask for confirmation (same flag as the AI Control Plane teardown). In a terminal the script
                asks you to type the hub project id before it deletes anything; without a terminal (CI, pipes) it
                refuses to delete unless --yes is passed (set CAPS_API_TEARDOWN_REQUIRE_YES=0 to opt back into the
                legacy non-interactive behaviour without --yes).
  --dry-run     Print what would be removed and change nothing (never asks).

제거: Cloud Scheduler 작업, Pub/Sub 구독·토픽, Cloud Run 서비스·Enforcer Job, 실시간 Pub/Sub 싱크,
      (--keep-log-sinks 가 없으면) 허브와 모든 관리 프로젝트의 BigQuery AI 로그 싱크.
      (--delete-data / --delete-iam / --delete-all 지정 시 해당 데이터·IAM 리소스도 함께 정리)
보존(기본): BigQuery 데이터세트, GCS 버킷, 서비스 계정과 IAM 바인딩(조직 수준 포함), 비밀, 이미지 저장소, 커스텀 역할,
      IAM Deny 정책, 감사 로그 설정, CMEK 키. 실행이 끝나면 남은 항목의 정리 명령을 출력합니다.
HELP
  exit "${1:-0}"
}

# Teardown-only flags (parse_common_args is shared with the installers and rejects unknown flags).
YES=0
DELETE_DATA=0
DELETE_IAM=0
INHERITED_STATE_BUCKET=""
TEARDOWN_ARGS=()
for _arg in "$@"; do
  case "$_arg" in
    -y|--yes) YES=1 ;;
    --delete-data) DELETE_DATA=1 ;;
    --delete-iam) DELETE_IAM=1 ;;
    --delete-all) DELETE_DATA=1; DELETE_IAM=1 ;;
    *) TEARDOWN_ARGS+=("$_arg") ;;
  esac
done
unset _arg

init_defaults
parse_common_args ${TEARDOWN_ARGS[@]+"${TEARDOWN_ARGS[@]}"}
finalize_args

# Auto-discover the existing service's region when --region was not explicitly passed so running on a non-default
# region (e.g. us-central1) never silently no-ops against the default asia-northeast3.
if [[ "${REGION_EXPLICIT:-0}" != "1" ]]; then
  _td_regions="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud run services list --project="$HUB" \
    --filter="metadata.name=${SERVICE_NAME}" --format='value(region)' </dev/null 2>/dev/null | tr ';,' '\n\n' || true)"
  _td_seen=" " _td_list="" _td_count=0 _td_first=""
  for _td_r in $_td_regions; do
    [[ "$_td_r" =~ ^[a-z]+(-[a-z]+)+[0-9]{1,2}$ ]] || continue
    if [[ "$_td_seen" != *" ${_td_r} "* ]]; then
      _td_seen="${_td_seen}${_td_r} "
      _td_list="${_td_list:+${_td_list}, }${_td_r}"
      _td_count=$((_td_count + 1))
      [[ -z "$_td_first" ]] && _td_first="$_td_r"
    fi
  done
  if [[ $_td_count -gt 1 ]]; then
    die "multiple ${SERVICE_NAME} deployments found in ${HUB} (regions: ${_td_list}); pass --region REGION to choose which one to remove. Nothing was removed."
  elif [[ $_td_count -eq 1 && "$_td_first" != "$REGION" ]]; then
    info "auto-discovered ${SERVICE_NAME} in region ${_td_first} (pass --region to override)"
    REGION="$_td_first"
    guide_ctx region "$REGION"
  fi
  unset _td_regions _td_seen _td_list _td_count _td_first _td_r
fi

# Confirmation, consistent with the AI Control Plane teardown (-y|--yes skips it; --dry-run never asks). Without a
# terminal the script refuses to delete unless --yes is passed (CAPS_API_TEARDOWN_REQUIRE_YES=0 restores legacy mode).
if [[ "$YES" != "1" && "$DRY_RUN" != "1" ]]; then
  if [[ -t 0 ]]; then
    echo "허브 프로젝트 ${PROJECT_ID} (${REGION}) 의 ${SERVICE_NAME} 배포(Cloud Run 서비스·Enforcer Job·Scheduler·Pub/Sub·로그 싱크)를 삭제합니다."
    if [[ "$DELETE_DATA" == "1" || "$DELETE_IAM" == "1" ]]; then
      _td_extra=""
      [[ "$DELETE_DATA" == "1" ]] && _td_extra="data (buckets/AR/Caps BQ dataset/bootstrap secret)"
      [[ "$DELETE_IAM" == "1" ]] && _td_extra="${_td_extra:+${_td_extra} and }IAM (bindings/tags/deny policies/custom roles/service accounts)"
      echo "This removes the ${SERVICE_NAME} deployment of hub project ${PROJECT_ID} (${REGION}) AND ${_td_extra}."
      unset _td_extra
    else
      echo "This removes the ${SERVICE_NAME} deployment of hub project ${PROJECT_ID} (${REGION}). Datasets, buckets and IAM are kept."
    fi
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
  if [[ -z "${DENY_POLICY_ID:-}" ]]; then
    _td_v="$(current_service_env DENY_POLICY_ID)"
    [[ "$_td_v" =~ ^gcp-ai-caps-[a-z0-9]([a-z0-9-]{0,45}[a-z0-9])?$ ]] && DENY_POLICY_ID="$_td_v"
  fi
  _td_v="$(current_service_env SETTINGS_BUCKET)"
  [[ "$_td_v" =~ ^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$ ]] && INHERITED_STATE_BUCKET="$_td_v"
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

STATE_BUCKET="${INHERITED_STATE_BUCKET:-$(bucket_name "$HUB" "${SERVICE_NAME}-state")}"
BUILD_BUCKET="$(bucket_name "$HUB" "${SERVICE_NAME}-build")"
BOOT_SECRET="${SERVICE_NAME}-bootstrap-key"
AR_REPO="ai-usage-caps"
BUILD_SA="ai-usage-caps-build@$(sa_domain "$HUB")"
DENY_POLICY_ID_EFF="${DENY_POLICY_ID:-gcp-ai-caps-managed}"
CAPS_DATASET_DESC_MARKER="GCP AI Usage & Spend Caps API"
FAILED_BINDING_SAS=" "
IAM_CLEANUP_INCOMPLETE=0

_mark_sa_binding_failed() {
  local sa="$1"
  [[ -n "$sa" ]] || return 0
  if [[ "$FAILED_BINDING_SAS" != *" ${sa} "* ]]; then
    FAILED_BINDING_SAS="${FAILED_BINDING_SAS}${sa} "
  fi
}

_sa_binding_failed() {
  [[ "$FAILED_BINDING_SAS" == *" ${1} "* ]]
}

# _remove_iam_bindings_for_resource KIND TARGET LABEL SA1 [SA2 ...]
# Reads the IAM policy of TARGET once, removes every unconditional (--condition=None) and conditional (--all)
# binding for the named service accounts, and marks any SA whose policy could not be read or removed as failed so
# the SA is NEVER deleted while a binding might remain (zero deleted:serviceAccount: tombstones).
_remove_iam_bindings_for_resource() {
  local kind="$1" target="$2" label="$3"
  shift 3
  local -a sas=("$@")
  local -a cmd=()
  case "$kind" in
    project)  cmd=(gcloud projects) ;;
    folder)   cmd=(gcloud resource-manager folders) ;;
    org)      cmd=(gcloud organizations) ;;
    billing)  cmd=(gcloud billing accounts) ;;
    bucket)   cmd=(gcloud storage buckets) ;;
    secret)   cmd=(gcloud secrets) ;;
    ar)       cmd=(gcloud artifacts repositories) ;;
    tagkey)   cmd=(gcloud resource-manager tags keys) ;;
    *) return 0 ;;
  esac
  local -a extra_flags=()
  if [[ "$kind" == "secret" ]]; then
    extra_flags=(--project="$HUB")
  elif [[ "$kind" == "ar" ]]; then
    extra_flags=(--location="$REGION" --project="$HUB")
  fi
  local sa
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    for sa in "${sas[@]}"; do
      echo "[dry-run] inspect and remove IAM bindings for serviceAccount:${sa} on ${label}"
    done
    return 0
  fi
  local policy="" rc=0
  policy="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 "${cmd[@]}" get-iam-policy "$target" \
    ${extra_flags[@]+"${extra_flags[@]}"} --format=json </dev/null 2>/dev/null)" || rc=$?
  if [[ $rc -ne 0 || -z "$policy" ]]; then
    warn "cannot read IAM policy on ${label}; refusing to delete matching service account(s) to avoid tombstones"
    for sa in "${sas[@]}"; do _mark_sa_binding_failed "$sa"; done
    return 1
  fi
  local matches="" member role has_cond
  matches="$(printf '%s' "$policy" | python3 -c '
import json, sys
targets = {"serviceAccount:" + s for s in sys.argv[1:] if s}
try:
    pol = json.load(sys.stdin)
except Exception:
    sys.exit(2)
seen = {}
for b in pol.get("bindings") or []:
    role = b.get("role") or ""
    if not role:
        continue
    cond = 1 if b.get("condition") else 0
    for m in b.get("members") or []:
        if m in targets:
            key = (m, role)
            seen[key] = max(seen.get(key, 0), cond)
for (m, role), cond in sorted(seen.items()):
    print("%s\t%s\t%d" % (m, role, cond))
' "${sas[@]}")" || rc=$?
  if [[ $rc -ne 0 ]]; then
    warn "failed to parse IAM policy on ${label}; refusing to delete matching service account(s) to avoid tombstones"
    for sa in "${sas[@]}"; do _mark_sa_binding_failed "$sa"; done
    return 1
  fi
  [[ -n "$matches" ]] || return 0
  local any_fail=0
  while IFS=$'\t' read -r member role has_cond; do
    [[ -n "$member" && -n "$role" ]] || continue
    local -a cond_flag=()
    if [[ "$kind" == "billing" ]]; then
      cond_flag=()
    elif [[ "$has_cond" == "1" ]]; then
      cond_flag=(--all)
    else
      cond_flag=(--condition=None)
    fi
    if ! CLOUDSDK_CORE_DISABLE_PROMPTS=1 "${cmd[@]}" remove-iam-policy-binding "$target" \
        ${extra_flags[@]+"${extra_flags[@]}"} --member="$member" --role="$role" \
        ${cond_flag[@]+"${cond_flag[@]}"} --quiet </dev/null >/dev/null 2>&1; then
      warn "failed to remove IAM binding ${role} for ${member} on ${label}"
      _mark_sa_binding_failed "${member#serviceAccount:}"
      any_fail=1
    else
      info "removed IAM binding ${role} for ${member} on ${label}"
    fi
  done <<<"$matches"
  return "$any_fail"
}

_delete_caps_bq_dataset() {
  local ds_proj="$1" ds_id="$2"
  [[ -n "$ds_proj" && -n "$ds_id" ]] || return 0
  if [[ -n "${REUSE_DATASET:-}" ]]; then
    info "preserving adopted BigQuery dataset ${ds_proj}:${ds_id} (--reuse-dataset)"
    return 0
  fi
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] bq --headless rm -r -f -d ${ds_proj}:${ds_id}  # only if created by Caps API"
    return 0
  fi
  local meta=""
  meta="$(bq --headless --project_id="$ds_proj" show --format=prettyjson "${ds_proj}:${ds_id}" 2>/dev/null || true)"
  [[ -n "$meta" ]] || return 0
  local is_caps="no"
  is_caps="$(printf '%s' "$meta" | python3 -c '
import json, sys
raw = sys.stdin.read()
marker = sys.argv[1]
try:
    idx = raw.index("{")
    doc = json.loads(raw[idx:])
except Exception:
    print("no"); sys.exit(0)
desc = str(doc.get("description") or "")
print("yes" if marker in desc else "no")
' "$CAPS_DATASET_DESC_MARKER" 2>/dev/null || printf 'no')"
  if [[ "$is_caps" == "yes" ]]; then
    run bq --headless rm -r -f -d "${ds_proj}:${ds_id}" || warn "could not delete BigQuery dataset ${ds_proj}:${ds_id}"
  else
    warn "preserving BigQuery dataset ${ds_proj}:${ds_id}: description does not identify it as created by Caps API ('${CAPS_DATASET_DESC_MARKER}'). Delete manually if safe: bq rm -r -f -d ${ds_proj}:${ds_id}"
  fi
}

_delete_caps_deny_policies() {
  local att_point="$1" label="$2"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] list and delete Caps-managed IAM Deny policies (${DENY_POLICY_ID_EFF}*, gcp-ai-caps-project-cap) on ${label}"
    return 0
  fi
  local names="" full short
  names="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud iam policies list --kind=denypolicies \
    --attachment-point="$att_point" --format='value(name)' </dev/null 2>/dev/null || true)"
  [[ -n "$names" ]] || return 0
  while IFS= read -r full; do
    [[ -n "$full" ]] || continue
    short="${full##*/}"
    if [[ "$short" == "$DENY_POLICY_ID_EFF" || "$short" == "${DENY_POLICY_ID_EFF}-"* || "$short" == "gcp-ai-caps-project-cap" ]]; then
      if run_quiet gcloud iam policies delete "$short" --attachment-point="$att_point" --kind=denypolicies --quiet; then
        info "deleted IAM Deny policy ${short} on ${label}"
      else
        warn "could not delete IAM Deny policy ${short} on ${label}"
      fi
    fi
  done <<<"$names"
}

_cleanup_deny_overflow_tags() {
  local org="$1"
  [[ -n "$org" ]] || return 0
  resolve_deny_overflow_tag_key "$org"
  local tag_ns="${DENY_TAG_ORG}/${DENY_TAG_SHORT}"
  if [[ "${DRY_RUN:-0}" == "1" ]]; then
    echo "[dry-run] remove IAM bindings, TagBindings, TagValues, and TagKey for ${tag_ns}"
    return 0
  fi
  local tag_key_name=""
  tag_key_name="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud resource-manager tags keys describe "$tag_ns" \
    --format='value(name)' </dev/null 2>/dev/null || true)"
  [[ -n "$tag_key_name" ]] || return 0
  _remove_iam_bindings_for_resource tagkey "$tag_key_name" "tag key ${tag_ns}" "$API_SA" "$ENFORCER_SA" || true
  # Multi-hub safety (fail-closed): if tags keys get-iam-policy fails/is unreadable OR another principal still
  # binds this shared TagKey, keep its TagValues and TagKey intact (only this hub's own IAM bindings above are removed).
  local tag_pol="" other_tag_members=""
  tag_pol="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud resource-manager tags keys get-iam-policy "$tag_key_name" \
    --format=json </dev/null 2>/dev/null || true)"
  other_tag_members="$(python3 -c '
import json, sys
try:
    pol = json.loads(sys.argv[1])
    if not isinstance(pol, dict):
        raise ValueError("not dict")
except Exception:
    print("UNREADABLE")
    sys.exit(0)
own = {f"serviceaccount:{s.lower()}" for s in sys.argv[2:] if s}
others = sorted({
    str(m) for b in (pol.get("bindings") or [])
    for m in (b.get("members") or [])
    if str(m).lower() not in own
})
if others:
    print(",".join(others[:5]))
' "$tag_pol" "$API_SA" "$ENFORCER_SA" 2>/dev/null || echo "UNREADABLE")"
  if [[ -n "$other_tag_members" ]]; then
    info "shared org tag key ${tag_ns} is still bound or unreadable (${other_tag_members}); keeping TagValues and TagKey"
    return 0
  fi
  local values="" tv pid pnum sid bindings="" bv
  values="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud resource-manager tags values list --parent="$tag_key_name" \
    --format='value(name)' </dev/null 2>/dev/null || true)"
  if [[ -n "$values" ]]; then
    for pid in "${ALL_ARR[@]}"; do
      pnum="$(_project_number "$pid")"
      [[ "$pnum" =~ ^[0-9]+$ ]] || continue
      bindings="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud resource-manager tags bindings list \
        --parent="//cloudresourcemanager.googleapis.com/projects/${pnum}" \
        --format='value(tagValue)' </dev/null 2>/dev/null || true)"
      [[ -n "$bindings" ]] || continue
      while IFS= read -r bv; do
        [[ -n "$bv" ]] || continue
        if printf '%s\n' "$values" | grep -qxF "$bv"; then
          run_quiet gcloud resource-manager tags bindings delete --tag-value="$bv" \
            --parent="//cloudresourcemanager.googleapis.com/projects/${pnum}" --quiet \
            || warn "could not delete tag binding ${bv} on project ${pid}"
        fi
      done <<<"$bindings"
    done
    if [[ "$SCOPE_TYPE" == "folder" ]]; then
      for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
        bindings="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud resource-manager tags bindings list \
          --parent="//cloudresourcemanager.googleapis.com/folders/${sid}" \
          --format='value(tagValue)' </dev/null 2>/dev/null || true)"
        [[ -n "$bindings" ]] || continue
        while IFS= read -r bv; do
          [[ -n "$bv" ]] || continue
          if printf '%s\n' "$values" | grep -qxF "$bv"; then
            run_quiet gcloud resource-manager tags bindings delete --tag-value="$bv" \
              --parent="//cloudresourcemanager.googleapis.com/folders/${sid}" --quiet \
              || warn "could not delete tag binding ${bv} on folder ${sid}"
          fi
        done <<<"$bindings"
      done
    fi
    while IFS= read -r tv; do
      [[ -n "$tv" ]] || continue
      run_quiet gcloud resource-manager tags values delete "$tv" --quiet \
        || warn "could not delete tag value ${tv}"
    done <<<"$values"
  fi
  run_quiet gcloud resource-manager tags keys delete "$tag_key_name" --quiet \
    || warn "could not delete tag key ${tag_ns} (may still have tag bindings on other resources)"
}

# teardown_summary: what was removed, what is deliberately kept, and the exact commands to remove the rest.
teardown_summary() {
  local build_sa="$BUILD_SA" state_bucket="$STATE_BUCKET" build_bucket="$BUILD_BUCKET" org="${ORG_ID:-}" sa pid
  if [[ -z "$org" ]]; then
    detect_org_id || true
    org="${ORG_ID:-}"
  fi
  local mode="삭제했습니다"
  [[ "$DRY_RUN" == "1" ]] && mode="삭제할 예정입니다(드라이런: 아무것도 바꾸지 않음)"
  if [[ "$DELETE_DATA" == "1" && "$DELETE_IAM" == "1" ]]; then
    echo ""
    echo "==> Teardown complete (--delete-all: data and IAM cleanup requested)."
  elif [[ "$DELETE_DATA" == "1" ]]; then
    echo ""
    echo "==> Teardown complete (--delete-data: buckets/AR/Caps dataset/bootstrap secret cleanup requested; IAM was preserved)."
  elif [[ "$DELETE_IAM" == "1" ]]; then
    echo ""
    echo "==> Teardown complete (--delete-iam: IAM cleanup requested; BigQuery datasets and the GCS state bucket were preserved)."
  else
    echo ""
    echo "==> Teardown complete (BigQuery datasets and the GCS state bucket were preserved)."
  fi
  cat <<SUMMARY
==> 제거 완료 요약 (${HUB}, ${REGION})

[${mode}]
  - Cloud Scheduler 작업 ${SERVICE_NAME}-enforce-schedule, ${SERVICE_NAME}-pricing-sync
  - Pub/Sub 구독 ${SUB}, 토픽 ${TOPIC}
  - Cloud Run 서비스 ${SERVICE_NAME}, Job ${SERVICE_NAME}-enforcer
  - 로그 싱크 ${USAGE_SINK}$([[ "$KEEP_LOG_SINKS" == "1" ]] && printf ' (%s 는 --keep-log-sinks 로 보존)' "$AI_SINK" || printf ', %s' "$AI_SINK") : ${#ALL_ARR[@]}개 프로젝트
  - (있었다면) VPC-SC 용 Cloud Build 프라이빗 풀 ${CAPS_BUILD_POOL} 과 네트워크 ${CAPS_BUILD_NETWORK}
SUMMARY
  if [[ "$DELETE_DATA" == "1" ]]; then
    echo "  - (--delete-data) GCS 버킷 gs://${state_bucket}, gs://${build_bucket}, Artifact Registry ${AR_REPO}, 부트스트랩 비밀 ${BOOT_SECRET}, Caps 생성 BigQuery 데이터세트 ${AUDIT_PROJECT:-$HUB}:${DATASET}"
  fi
  if [[ "$DELETE_IAM" == "1" ]]; then
    echo "  - (--delete-iam) IAM 바인딩(프로젝트/폴더/조직/결제/보존 리소스), deny-overflow 태그 키·값·바인딩, Caps IAM Deny 정책, 커스텀 역할, 바인딩이 모두 회수된 서비스 계정"
    if [[ "$IAM_CLEANUP_INCOMPLETE" == "1" ]]; then
      echo "  ! 주의: 일부 IAM 바인딩을 확인·회수하지 못해 툼스톤(deleted:serviceAccount:) 방지를 위해 해당 서비스 계정은 삭제하지 않았습니다."
    fi
  fi
  cat <<SUMMARY

[보존했습니다 / 수동 확인 명령 - 필요하면 아래 명령으로 직접 정리]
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
  4) IAM 바인딩: 기본 모드에서는 프로젝트(허브와 관리 프로젝트)와 조직/폴더 수준 역할을 자동으로 회수하지 않습니다 (--delete-iam 으로 자동 회수)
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
  echo "       gcloud organizations remove-iam-policy-binding ${o} --member=serviceAccount:${API_SA} --role=organizations/${o}/roles/${DISCOVERY_ENGINE_ROLE_ID} --condition=None"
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
  6) 커스텀 역할 ${VERTEX_READER_ROLE_ID}, ${DISCOVERY_ENGINE_ROLE_ID}, ${SPEND_CAP_ROLE_ID} (각 프로젝트), ${VERTEX_READER_ROLE_ID} / ${DISCOVERY_ENGINE_ROLE_ID} / ${TAG_BINDER_ROLE_ID} (조직; 삭제한 역할 ID 는 한동안 다시 만들 수 없어 보존합니다)
       gcloud iam roles delete ${VERTEX_READER_ROLE_ID} --project=<PROJECT>
       gcloud iam roles delete ${DISCOVERY_ENGINE_ROLE_ID} --project=<PROJECT>
       gcloud iam roles delete ${SPEND_CAP_ROLE_ID} --project=<PROJECT>
       gcloud iam roles delete ${VERTEX_READER_ROLE_ID} --organization=${o}
       gcloud iam roles delete ${DISCOVERY_ENGINE_ROLE_ID} --organization=${o}
       gcloud iam roles delete ${TAG_BINDER_ROLE_ID} --organization=${o}
  7) 그대로 유지되는 설정: Gemini Platform 데이터 액세스 감사 로그(auditConfigs), 추론 요청 메타데이터 로깅(ENABLED;
     끄려면 setPublisherModelConfig 로 state DISABLED), 활성화한 API, CMEK 키(--kms-key auto 로 만든 키 링은 삭제할 수 없음),
     공유 KMS 키의 서비스 에이전트 바인딩(roles/cloudkms.cryptoKeyEncrypterDecrypter; 다른 워크로드와 공유하지 않을 때만 회수),
     기존 재사용 데이터세트(${AUDIT_PROJECT:-$HUB}:${DATASET})에 남은 로그 싱크 작성자 ACL
  8) Cloud Billing 지출 한도 예산('GCP AI Cap: <project>'): 결제 > 예산 및 알림에서 삭제 (삭제 전까지 하드 캡이 유지됨)
  9) Cloud Scheduler CMEK 설정 해제 (${REGION}, CMEK 사용 시; 리전 내 모든 스케줄러 작업에 적용됨):
       gcloud scheduler cmek-config update --location=${REGION} --clear-kms-key --project=${HUB}
  10) Cloud Quotas 선호 설정(QuotaPreference, 대규모 Deny 샤딩용으로 생성된 gcp-ai-caps-* 항목; gcloud 에는 delete 가 없어
      목록 확인 후 Cloud Console > IAM 및 관리자 > 할당량에서 조정/삭제):
       gcloud beta quotas preferences list --project=${HUB}
  11) 모델 거버넌스 조직 정책 (vertexai.allowedModels, API로 설정한 경우; 삭제 전까지 모델 제한이 유지됨):
       gcloud org-policies describe vertexai.allowedModels --project=${HUB}
       gcloud org-policies delete vertexai.allowedModels --project=${HUB}
SUMMARY
  for pid in ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"}; do
    echo "       gcloud org-policies delete vertexai.allowedModels --project=${pid}"
  done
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

if [[ "$DELETE_DATA" == "1" ]]; then
  log "Removing data resources (--delete-data)"
  if [[ "$DRY_RUN" == "1" ]] || probe gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="$HUB"; then
    del gcloud storage rm -r "gs://${STATE_BUCKET}"
  fi
  if [[ "$DRY_RUN" == "1" ]] || probe gcloud storage buckets describe "gs://${BUILD_BUCKET}" --project="$HUB"; then
    del gcloud storage rm -r "gs://${BUILD_BUCKET}"
  fi
  if [[ "$DRY_RUN" == "1" ]] || probe gcloud artifacts repositories describe "$AR_REPO" --location="$REGION" --project="$HUB"; then
    del gcloud artifacts repositories delete "$AR_REPO" --location="$REGION" --project="$HUB"
  fi
  if [[ "$DATASET_MODE" == "per_project" ]]; then
    for pid in "${ALL_ARR[@]}"; do
      _delete_caps_bq_dataset "$pid" "$DATASET"
    done
  else
    _delete_caps_bq_dataset "${AUDIT_PROJECT:-$HUB}" "$DATASET"
  fi
  if [[ "$DRY_RUN" == "1" ]] || probe gcloud secrets describe "$BOOT_SECRET" --project="$HUB"; then
    del gcloud secrets delete "$BOOT_SECRET" --project="$HUB"
  fi
fi

if [[ "$DELETE_IAM" == "1" ]]; then
  log "Removing IAM bindings, deny-overflow tags, Caps deny policies, custom roles, and service accounts (--delete-iam)"
  [[ -n "${ORG_ID:-}" ]] || detect_org_id || true
  # 1) Remove IAM bindings on hub, managed projects, separate audit project, scope folders/orgs, org, billing account,
  #    and any preserved hub data resources BEFORE deleting service accounts (prevents deleted:serviceAccount: tombstones).
  _remove_iam_bindings_for_resource project "$HUB" "project ${HUB}" "$API_SA" "$ENFORCER_SA" "$BUILD_SA" || true
  for pid in ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"}; do
    _remove_iam_bindings_for_resource project "$pid" "project ${pid}" "$API_SA" "$ENFORCER_SA" || true
  done
  if [[ -n "${AUDIT_PROJECT:-}" && "$AUDIT_PROJECT" != "$HUB" ]]; then
    _audit_in_all=0
    for pid in ${MANAGED_ARR[@]+"${MANAGED_ARR[@]}"}; do
      [[ "$pid" == "$AUDIT_PROJECT" ]] && { _audit_in_all=1; break; }
    done
    if [[ "$_audit_in_all" != "1" ]]; then
      _remove_iam_bindings_for_resource project "$AUDIT_PROJECT" "project ${AUDIT_PROJECT}" "$API_SA" "$ENFORCER_SA" || true
    fi
    unset _audit_in_all
  fi
  _org_already_checked=0
  if [[ "$SCOPE_TYPE" == "folder" || "$SCOPE_TYPE" == "organization" ]]; then
    for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
      if [[ "$SCOPE_TYPE" == "folder" ]]; then
        _remove_iam_bindings_for_resource folder "$sid" "folder ${sid}" "$API_SA" "$ENFORCER_SA" || true
      else
        _remove_iam_bindings_for_resource org "$sid" "organization ${sid}" "$API_SA" "$ENFORCER_SA" || true
        [[ "$sid" == "${ORG_ID:-}" ]] && _org_already_checked=1
      fi
    done
  fi
  if [[ -n "${ORG_ID:-}" && "$_org_already_checked" != "1" ]]; then
    _remove_iam_bindings_for_resource org "$ORG_ID" "organization ${ORG_ID}" "$API_SA" "$ENFORCER_SA" || true
  fi
  unset _org_already_checked
  if [[ -n "${BILLING_ACCOUNT:-}" ]]; then
    _remove_iam_bindings_for_resource billing "$BILLING_ACCOUNT" "billing account ${BILLING_ACCOUNT}" "$API_SA" || true
  fi
  if [[ "$DELETE_DATA" != "1" ]]; then
    if [[ "$DRY_RUN" == "1" ]] || probe gcloud storage buckets describe "gs://${STATE_BUCKET}" --project="$HUB"; then
      _remove_iam_bindings_for_resource bucket "gs://${STATE_BUCKET}" "bucket gs://${STATE_BUCKET}" "$API_SA" "$ENFORCER_SA" || true
    fi
    if [[ "$DRY_RUN" == "1" ]] || probe gcloud storage buckets describe "gs://${BUILD_BUCKET}" --project="$HUB"; then
      _remove_iam_bindings_for_resource bucket "gs://${BUILD_BUCKET}" "bucket gs://${BUILD_BUCKET}" "$BUILD_SA" || true
    fi
    if [[ "$DRY_RUN" == "1" ]] || probe gcloud secrets describe "$BOOT_SECRET" --project="$HUB"; then
      _remove_iam_bindings_for_resource secret "$BOOT_SECRET" "secret ${BOOT_SECRET}" "$API_SA" || true
    fi
    if [[ "$DRY_RUN" == "1" ]] || probe gcloud artifacts repositories describe "$AR_REPO" --location="$REGION" --project="$HUB"; then
      _remove_iam_bindings_for_resource ar "$AR_REPO" "artifact registry ${AR_REPO}" "$BUILD_SA" || true
    fi
  fi
  # 2) Remove org deny-overflow TagKey IAM bindings, TagBindings, TagValues, and TagKey.
  if [[ -n "${ORG_ID:-}" ]]; then
    _cleanup_deny_overflow_tags "$ORG_ID"
  fi
  # 3) Delete Caps-managed IAM Deny policies only (foreign customer deny policies are untouched).
  for pid in "${ALL_ARR[@]}"; do
    _delete_caps_deny_policies "cloudresourcemanager.googleapis.com%2Fprojects%2F${pid}" "project ${pid}"
  done
  if [[ "$SCOPE_TYPE" == "folder" ]]; then
    for sid in ${SCOPE_ID_ARR[@]+"${SCOPE_ID_ARR[@]}"}; do
      _delete_caps_deny_policies "cloudresourcemanager.googleapis.com%2Ffolders%2F${sid}" "folder ${sid}"
    done
  fi
  if [[ -n "${ORG_ID:-}" ]]; then
    _org_pol=""
    _other_enforcers=""
    if [[ "$DRY_RUN" != "1" ]]; then
      _org_pol="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud organizations get-iam-policy "$ORG_ID" \
        --format=json </dev/null 2>/dev/null || true)"
      _other_enforcers="$(python3 -c '
import json, sys
try:
    pol = json.loads(sys.argv[1])
except Exception:
    print("UNREADABLE")
    sys.exit(0)
own = {f"serviceaccount:{s.lower()}" for s in sys.argv[2:] if s}
found = []
for b in (pol.get("bindings") or []):
    if b.get("role") == "roles/iam.denyAdmin":
        for m in (b.get("members") or []):
            ml = str(m).lower()
            if ml.startswith("serviceaccount:ai-usage-caps-enforcer@") and ml not in own:
                found.append(str(m))
print(",".join(sorted(set(found))[:5]))
' "$_org_pol" "$ENFORCER_SA" 2>/dev/null || echo "UNREADABLE")"
    fi
    if [[ -n "$_other_enforcers" ]]; then
      info "other Caps API hub enforcer(s) still hold roles/iam.denyAdmin on organization ${ORG_ID} (${_other_enforcers}); skipping org-level Deny policy deletion"
    else
      _delete_caps_deny_policies "cloudresourcemanager.googleapis.com%2Forganizations%2F${ORG_ID}" "organization ${ORG_ID}"
    fi
    unset _org_pol _other_enforcers
  fi
  # 4) Delete Caps custom roles (after bindings referencing them have been removed).
  for pid in "${ALL_ARR[@]}"; do
    for _rid in "$VERTEX_READER_ROLE_ID" "$DISCOVERY_ENGINE_ROLE_ID" "$SPEND_CAP_ROLE_ID"; do
      if [[ "$DRY_RUN" == "1" ]] || probe gcloud iam roles describe "$_rid" --project="$pid"; then
        del gcloud iam roles delete "$_rid" --project="$pid"
      fi
    done
  done
  if [[ -n "${ORG_ID:-}" ]]; then
    _org_pol_roles=""
    [[ "$DRY_RUN" != "1" ]] && _org_pol_roles="$(CLOUDSDK_CORE_DISABLE_PROMPTS=1 gcloud organizations get-iam-policy "$ORG_ID" \
      --format=json </dev/null 2>/dev/null || true)"
    for _rid in "$VERTEX_READER_ROLE_ID" "$DISCOVERY_ENGINE_ROLE_ID" "$TAG_BINDER_ROLE_ID"; do
      _full_role="organizations/${ORG_ID}/roles/${_rid}"
      _role_in_use=""
      if [[ "$DRY_RUN" != "1" ]]; then
        _role_in_use="$(python3 -c '
import json, sys
try:
    pol = json.loads(sys.argv[1])
    if not isinstance(pol, dict):
        raise ValueError("not dict")
except Exception:
    print("UNREADABLE")
    sys.exit(0)
role = sys.argv[2]
own = {f"serviceaccount:{s.lower()}" for s in sys.argv[3:] if s}
members = []
for b in (pol.get("bindings") or []):
    brole = b.get("role")
    for m in (b.get("members") or []):
        ml = str(m).lower()
        if ml in own:
            continue
        # Direct org binding on this custom role, OR any sibling Caps API hub SA bound at org level
        # (sibling folder-scoped hubs bind org custom roles on folders rather than directly on the org).
        if brole == role or ml.startswith("serviceaccount:ai-usage-caps-api@") or ml.startswith("serviceaccount:ai-usage-caps-enforcer@"):
            members.append(str(m))
if members:
    print(",".join(sorted(set(members))[:5]))
' "$_org_pol_roles" "$_full_role" "$API_SA" "$ENFORCER_SA" "$BUILD_SA" 2>/dev/null || echo "UNREADABLE")"
      fi
      if [[ -n "$_role_in_use" ]]; then
        info "shared org custom role ${_full_role} is still bound in org IAM policy (${_role_in_use}); keeping it"
      elif [[ "$DRY_RUN" == "1" ]] || probe gcloud iam roles describe "$_rid" --organization="$ORG_ID"; then
        del gcloud iam roles delete "$_rid" --organization="$ORG_ID"
      fi
    done
    unset _org_pol_roles _full_role _role_in_use
  fi
  unset _rid
  # 5) Delete service accounts ONLY when every IAM binding for that SA was verified/removed cleanly.
  for _sa in "$API_SA" "$ENFORCER_SA" "$BUILD_SA"; do
    if _sa_binding_failed "$_sa"; then
      warn "refusing to delete service account ${_sa}: one or more IAM bindings could not be verified or removed (deleting now would leave deleted:serviceAccount:${_sa} tombstones). Remove remaining bindings and run: gcloud iam service-accounts delete ${_sa} --project=${HUB}"
      IAM_CLEANUP_INCOMPLETE=1
    elif [[ "$DRY_RUN" == "1" ]] || probe gcloud iam service-accounts describe "$_sa" --project="$HUB"; then
      if ! run gcloud iam service-accounts delete "$_sa" --project="$HUB" --quiet; then
        warn "could not delete service account ${_sa}"
        IAM_CLEANUP_INCOMPLETE=1
      fi
    fi
  done
  unset _sa
fi

teardown_summary
[[ "$IAM_CLEANUP_INCOMPLETE" == "0" ]] || exit 1
