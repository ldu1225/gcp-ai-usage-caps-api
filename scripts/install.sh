#!/usr/bin/env bash
# GCP AI Usage & Spend Caps API: One-Click Installer (hub-and-spoke)
#
# Run directly in Google Cloud Shell (or macOS/Linux):
#
#   1) Single hub project:
#      bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
#        --project HUB_PROJECT
#
#   2) Hub governing managed projects (central dataset in the hub, real-time Pub/Sub, org roles):
#      bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
#        --project HUB_PROJECT --managed-projects PROJECT_B,PROJECT_C --grant-org-roles --enable-data-access-logs
#
#   3) Every project under a folder:
#      ... --project HUB_PROJECT --scope-type folder --scope-ids 123456789 --aggregated-sink --grant-org-roles
#
#   4) Readiness check only (creates nothing; exit 0 ready, 1 warnings, 2 blocked, 3 could not run):
#      ... --preflight-only --project HUB_PROJECT --managed-projects PROJECT_B
#
#   5) Log collection setup only (datasets + sinks + Data Access logs):
#      ... --prepare-only --project HUB_PROJECT --managed-projects PROJECT_B
set -euo pipefail
# Every run ends with an install report (install-report-YYYYMMDD-HHMM.md) in the directory it was started from.
export INSTALL_GUIDE_REPORT_DIR="${INSTALL_GUIDE_REPORT_DIR:-$PWD}"

REPO_URL="${CAPS_API_REPO_URL:-https://github.com/ldu1225/gcp-ai-usage-caps-api.git}"
INSTALL_DIR="${CAPS_API_INSTALL_DIR:-$HOME/gcp-ai-usage-caps-api}"
# Branch or release tag to install. Production installs should pin a release: CAPS_API_REF=v1.12.0
REPO_REF="${CAPS_API_REF:-main}"

show_help() {
  cat <<'HELP'
GCP AI Usage & Spend Caps API - One-Click Installer (hub-and-spoke)

Usage:
  scripts/install.sh --project HUB_PROJECT [--managed-projects A,B] [options]

Installer options:
  --preflight-only          Only run the environment readiness check (nothing is created) and write the install
                            report with every blocker, its owner and request mail drafts: exit 0 ready, 1 warnings,
                            2 blocked (needs someone), 3 could not run. Failures the installer fixes itself (APIs, sinks,
                            grants) are listed as handled automatically, not as blockers
  --prepare-only            Only enable APIs, create/adopt the dataset, sinks, Data Access logs and Gemini Platform
                            inference request metadata logging (--skip-vertex-logging / --no-vertex-inference-logging to skip)
  --rebuild                 Force rebuilding the container image even when an image for this clean git commit already
                            exists in Artifact Registry (env FORCE_REBUILD=1)
  --report-format md|json   Install report format (default md); --lang ko|en its language (default ko)

Common options (self-contained for zero-clone curl runs; also accepted by prepare.sh / deploy.sh):
  --project HUB                 Hub (main) project hosting the API, Enforcer Job, state, Pub/Sub, Scheduler
  --managed-projects A,B        Managed (spoke) projects governed by the hub (alias: --link-projects; "none" clears)
  --scope-type folder|organization --scope-ids ID[,ID] [--aggregated-sink]
                                Govern every project under folders or an organization
  --region REGION               Hub region (default asia-northeast3)
  --timezone TZ                 IANA time zone (default inferred from --region, e.g. Asia/Seoul)
  --service-name NAME           Cloud Run service name (default gcp-ai-usage-caps-api)
  --dataset NAME [--dataset-location LOC] [--central-dataset|--per-project-datasets|--audit-project P]
  --reuse-dataset P:D           Adopt an existing BigQuery dataset; --reuse-sinks adopts existing log sinks
  --usage-source auto|bigquery|logging
                                Usage log source (default auto; logging = No-BigQuery mode, <=15 projects)
  --enable-data-access-logs / --skip-data-access-logs (--no-data-access-logs)
  --enable-vertex-inference-logging / --no-vertex-inference-logging (--skip-vertex-logging)
  --org-id ID                   Organization ID (default: auto-detected)
  --grant-org-roles             Grant org-level roles (Deny Admin/Reviewer; folder/org roles)
  --grant-org-policy-admin      Opt-in: also grant roles/orgpolicy.policyAdmin on the organization
  --enable-quota-writes         Opt-in: grant roles/cloudquotas.admin instead of roles/cloudquotas.viewer
  --invoker-members M1,M2       Additional IAM members granted roles/run.invoker on the Caps API service
  --deny-attachment projects|scope|auto
  --enforcement-backend iam_deny|notify_only
  --mode manual|auto            Default cap enforcement mode
  --realtime / --no-realtime    Enable (default) or disable the real-time Pub/Sub usage event pipeline
  --spend-caps --billing-account ID
                                Enable project-level Cloud Billing hard spend caps (also checked by preflight)
  --vpc-network N --vpc-subnet S [--vpc-egress all-traffic|private-ranges-only]
  --worker-pool projects/P/locations/R/workerPools/W
  --image IMAGE                 Prebuilt container image URI (skips build)
  --kms-key auto|projects/P/locations/L/keyRings/R/cryptoKeys/K [--dataset-kms-key KEY]
  --quota-contact-email EMAIL   Contact email for Cloud Quotas increase requests
  --model-violation-action notify|block_service
  --cap-scope total|per_project --metered-surfaces A,B --vertex-user-header-label L
  --model-violation-block-scope project|all
  --skip-preflight / --skip-preflight-blockers / --dry-run
  -h, --help

Full option and environment details: README.md (section 12) and docs/install-environment-guide.md
HELP
  exit "${1:-0}"
}

for arg in "$@"; do
  [[ "$arg" == "-h" || "$arg" == "--help" ]] && show_help 0
done

# gcloud must be usable before anything else: a gcloud config directory it cannot write (for example a root-owned
# ~/.config/gcloud left behind in Cloud Shell) makes EVERY gcloud command fail with "Unable to write file ...".
check_gcloud_usable() {
  command -v gcloud >/dev/null || { echo "error: gcloud CLI is required (https://cloud.google.com/sdk/docs/install)" >&2; exit 1; }
  local err cfg
  if err="$(gcloud config get-value account 2>&1 >/dev/null)"; then
    return 0
  fi
  cfg="${CLOUDSDK_CONFIG:-$HOME/.config/gcloud}"
  if printf '%s' "$err" | grep -Eq 'Unable to (write|create)|Permission denied|Read-only file system'; then
    if [[ "${GOOGLE_CLOUD_SHELL:-}" == "true" && -z "${CAPS_API_GCLOUD_CONFIG_FALLBACK:-}" ]]; then
      # Cloud Shell credentials come from the Cloud Shell metadata server, so a private config directory works.
      export CAPS_API_GCLOUD_CONFIG_FALLBACK=1
      CLOUDSDK_CONFIG="$(mktemp -d "${TMPDIR:-/tmp}/caps-gcloud-config.XXXXXX")"
      export CLOUDSDK_CONFIG
      cp -R "$cfg/." "$CLOUDSDK_CONFIG/" 2>/dev/null || true
      echo "==> warning: gcloud cannot write its config directory ${cfg} (not owned by $(id -un)); using ${CLOUDSDK_CONFIG}" >&2
      echo "    for this run. Permanent fix: sudo chown -R $(id -un) ${cfg}" >&2
      gcloud config get-value account >/dev/null 2>&1 && return 0
    fi
    echo "error: gcloud cannot write its config directory ${cfg}: $(printf '%s' "$err" | tail -n 1)" >&2
    echo "       Fix the ownership and re-run:  sudo chown -R $(id -un) ${cfg}" >&2
    echo "       (or point CLOUDSDK_CONFIG to a writable directory and run 'gcloud auth login' there)" >&2
    exit 1
  fi
  echo "error: gcloud does not work: $(printf '%s' "$err" | tail -n 1)" >&2
  exit 1
}
check_gcloud_usable

# Detect local checkout vs curl-streamed execution
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
LOCAL_ROOT=""
if [[ -n "$SCRIPT_PATH" && -f "$SCRIPT_PATH" ]]; then
  CANDIDATE="$(cd "$(dirname "$SCRIPT_PATH")/.." 2>/dev/null && pwd || true)"
  if [[ -n "$CANDIDATE" && -f "$CANDIDATE/scripts/deploy.sh" ]]; then
    LOCAL_ROOT="$CANDIDATE"
  fi
fi

if [[ -z "$LOCAL_ROOT" ]]; then
  offline_hint() {
    cat >&2 <<'HINT'
  [안내] 이 컴퓨터에서 GitHub 에 접속할 수 없거나(사내망·프록시) 'curl | bash' 가 금지된 환경이라면 오프라인 절차로 설치하세요:
    1) 인터넷이 되는 PC 에서 릴리스 tarball 과 체크섬 생성:
         git clone --depth 1 --branch <릴리스 태그> https://github.com/ldu1225/gcp-ai-usage-caps-api.git
         cd gcp-ai-usage-caps-api && bash scripts/package_release.sh      # dist/*.tar.gz 와 SHA256SUMS 생성
    2) 두 파일을 설치할 컴퓨터로 옮긴 뒤 검증하고 풀기:
         sha256sum -c SHA256SUMS && tar -xzf gcp-ai-usage-caps-api-*.tar.gz
    3) 풀린 디렉터리에서 실행 (git, curl 불필요):
         cd gcp-ai-usage-caps-api-* && bash scripts/install.sh --project HUB_PROJECT --preflight-only
  자세한 내용: docs/install-environment-guide.md (오프라인/사내망 설치 절차)
HINT
  }
  command -v git >/dev/null || {
    echo "error: git is required to download the installer (or use the offline tarball)" >&2
    echo "  [안내] git 이 없어 설치 스크립트를 내려받을 수 없습니다. git 을 설치하거나 아래 오프라인 절차를 쓰세요." >&2
    offline_hint
    exit 1
  }
  if [[ -d "$INSTALL_DIR/.git" ]]; then
    if [[ -n "$(git -C "$INSTALL_DIR" status --porcelain --untracked-files=no 2>/dev/null)" && -z "${CAPS_API_FORCE_UPDATE:-}" ]]; then
      echo "error: $INSTALL_DIR has local changes. Commit or stash them, set CAPS_API_FORCE_UPDATE=1 to discard them," >&2
      echo "       or set CAPS_API_INSTALL_DIR to another directory." >&2
      exit 1
    fi
    echo "==> Updating gcp-ai-usage-caps-api in $INSTALL_DIR (${REPO_REF})"
    git -C "$INSTALL_DIR" fetch --depth 1 --quiet "$REPO_URL" "$REPO_REF" || {
      echo "error: could not fetch ${REPO_REF} from ${REPO_URL} (network / proxy / unknown ref)" >&2
      echo "  [안내] ${REPO_URL} 에서 ${REPO_REF} 을(를) 받지 못했습니다(네트워크·프록시 차단 또는 없는 태그). 아무것도 변경하지 않았습니다." >&2
      offline_hint
      exit 1
    }
    git -C "$INSTALL_DIR" reset --hard --quiet FETCH_HEAD
  elif [[ -e "$INSTALL_DIR" ]]; then
    echo "error: $INSTALL_DIR exists but is not a git checkout of gcp-ai-usage-caps-api." >&2
    echo "       Move it away or set CAPS_API_INSTALL_DIR to another directory." >&2
    exit 1
  else
    echo "==> Cloning gcp-ai-usage-caps-api (${REPO_REF}) into $INSTALL_DIR"
    git -c advice.detachedHead=false clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$INSTALL_DIR" || {
      echo "error: could not clone ${REPO_REF} from ${REPO_URL} (network / proxy / unknown ref)" >&2
      echo "  [안내] ${REPO_URL} 에서 ${REPO_REF} 을(를) 받지 못했습니다(네트워크·프록시 차단 또는 없는 태그). 아무것도 변경하지 않았습니다." >&2
      offline_hint
      exit 1
    }
  fi
  chmod +x "$INSTALL_DIR/scripts/"*.sh
  exec "$INSTALL_DIR/scripts/install.sh" "$@"
fi

ROOT_DIR="$LOCAL_ROOT"
# shellcheck source=lib/common.sh
source "${ROOT_DIR}/scripts/lib/common.sh"
# Install result report + administrator hand-off guide: written when the install ends, whatever the outcome
# (prepare.sh and deploy.sh, which this script runs, add to the same report).
guide_init caps install "$@"

usage() { show_help "${1:-0}"; }

PREPARE_ONLY=0
PREFLIGHT_ONLY=0
FORWARD_ARGS=()
for arg in "$@"; do
  case "$arg" in
    --prepare-only) PREPARE_ONLY=1 ;;
    --preflight-only) PREFLIGHT_ONLY=1 ;;
    *) FORWARD_ARGS+=("$arg") ;;
  esac
done

# Validate the forwarded command line once and run the preflight ONCE for both prepare.sh and deploy.sh.
init_defaults
parse_common_args ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"}
finalize_args

if [[ "$PREFLIGHT_ONLY" == "1" ]]; then
  guide_mode preflight
  check_local_env preflight
  ARGS=()
  while IFS= read -r line; do ARGS+=("$line"); done < <(preflight_args)
  # --install-mode: failures prepare.sh / deploy.sh fix themselves are not blockers of the install.
  ARGS+=(--install-mode)
  PF_JSON=""
  if guide__on; then
    PF_JSON="${INSTALL_GUIDE_STATE}/preflight-only.json"
    ARGS+=(--json-output "$PF_JSON")
  fi
  PF_RC=0
  "${ROOT_DIR}/scripts/preflight.sh" "${ARGS[@]}" || PF_RC=$?
  [[ -z "$PF_JSON" || ! -s "$PF_JSON" ]] || guide__emit pfjson "$PF_JSON"
  # 0 ready, 1 warnings, 2 blocked are results of the check; only 3 (could not run) is an error of the run.
  [[ "$PF_RC" == "3" ]] || guide_exit_intended "$PF_RC"
  exit "$PF_RC"
fi
[[ "$DRY_RUN" == "1" ]] && guide_mode dry-run
# Upgrade / re-run: inherit dataset, audit project, dataset mode, KMS key, managed projects, usage source, and
# guard SCOPE_TYPE mismatches BEFORE preflight and BEFORE prepare.sh runs (OPS-01).
load_current_service_env
inherit_service_settings
check_local_env install

run_preflight
if [[ "$PREPARE_ONLY" != "1" ]]; then
  check_build_path
  # Re-run guard (read-only): the service already deployed in ANOTHER region stops here, before prepare.sh changes anything.
  check_existing_deployment ""
fi
if [[ -n "${CAPS_API_PREFLIGHT_ENV:-}" ]]; then
  export CAPS_API_PREFLIGHT_ENV
fi

# A region the preflight could not confirm (new project: Cloud Run API still off) is checked against the real list now,
# before prepare.sh creates the first regional resource.
[[ "$PREPARE_ONLY" == "1" ]] || confirm_region_live
"${ROOT_DIR}/scripts/prepare.sh" ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"} --skip-preflight
if [[ "$PREPARE_ONLY" == "1" ]]; then
  exit 0
fi
exec "${ROOT_DIR}/scripts/deploy.sh" ${FORWARD_ARGS[@]+"${FORWARD_ARGS[@]}"} --skip-preflight
