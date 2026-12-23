# shellcheck shell=bash
# Install result report + administrator hand-off guide (설치 결과 리포트 + 관리자 핸드오프 가이드).
# Sourced by scripts/lib/common.sh; the report itself is built by install_guide.py (stdlib python3).
#
# The entry script calls `guide_init PRODUCT ENTRY "$@"` once. Every process of one install (install.sh, the scripts
# it runs or execs, per-project child runs) appends events to ONE state directory (INSTALL_GUIDE_STATE, exported):
#   guide_auto TEXT            something the installer handled by itself (adapted, granted, retried, ...)
#   guide_warn TEXT            a warning the install continued past
#   guide_block ID DETAIL K=V  a blocker of the catalog in install_guide.py (K=V fill its remediation templates)
#   guide_error TEXT           the message of die()
#   guide_step TEXT            a step header of log() ("3/8 ..." means resources may have been created)
# The process that created the state directory (the owner; `exec` keeps it) writes the report from its EXIT trap -
# on success, on blockers and on any error - into the directory the installer was started from, prints its path and
# a short terminal summary. Nothing here changes the exit code of the script.
#
# Environment: INSTALL_GUIDE=0 turns it off; INSTALL_GUIDE_REPORT_DIR (default: the starting directory);
# INSTALL_GUIDE_FORMAT md|json (--report-format); INSTALL_GUIDE_LANG ko|en (--lang); INSTALL_GUIDE_TEE=0 keeps the
# output out of the report's log capture (used only for the last 40 lines of an unclassified error).

GUIDE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
GUIDE_PY=""
for _guide_py in "${GUIDE_LIB_DIR}/install_guide.py" "${GUIDE_LIB_DIR}/../../src/usage_caps_api/install_guide.py"; do
  if [[ -f "$_guide_py" ]]; then
    GUIDE_PY="$_guide_py"
    break
  fi
done
unset _guide_py
GUIDE_OWNER=0
GUIDE_CLEANUPS=()

guide__esc() {
  local s="${1-}"
  s="${s//\\/\\\\}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  printf '%s' "$s"
}

guide__on() { [[ -n "${INSTALL_GUIDE_STATE:-}" && -d "${INSTALL_GUIDE_STATE}" ]]; }

guide__emit() {
  guide__on || return 0
  local line="" f first=1
  for f in "$@"; do
    if [[ "$first" == "1" ]]; then line="$(guide__esc "$f")"; first=0; else line+=$'\t'"$(guide__esc "$f")"; fi
  done
  printf '%s\n' "$line" >>"${INSTALL_GUIDE_STATE}/events.tsv" 2>/dev/null || true
  return 0
}

# guide__scan_flags ARGS...: --report-format md|json and --lang ko|en (also --flag=value) for the report.
guide__scan_flags() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --report-format)
        if [[ $# -ge 2 && "${2:0:2}" != "--" ]]; then
          INSTALL_GUIDE_FORMAT="$2"
          shift 2
        else
          shift
        fi
        ;;
      --report-format=*) INSTALL_GUIDE_FORMAT="${1#*=}"; shift ;;
      --lang)
        if [[ $# -ge 2 && "${2:0:2}" != "--" ]]; then
          INSTALL_GUIDE_LANG="$2"
          shift 2
        else
          shift
        fi
        ;;
      --lang=*) INSTALL_GUIDE_LANG="${1#*=}"; shift ;;
      *) shift ;;
    esac
  done
  case "${INSTALL_GUIDE_FORMAT:-md}" in md|json) ;; *) INSTALL_GUIDE_FORMAT="md" ;; esac
  case "${INSTALL_GUIDE_LANG:-ko}" in ko|en) ;; *) INSTALL_GUIDE_LANG="ko" ;; esac
  export INSTALL_GUIDE_FORMAT="${INSTALL_GUIDE_FORMAT:-md}" INSTALL_GUIDE_LANG="${INSTALL_GUIDE_LANG:-ko}"
}

# guide_init PRODUCT ENTRY ARGS...: PRODUCT acp|caps, ENTRY install|deploy|prepare, ARGS the original arguments
# (kept for the re-run command; secret values are masked in the report).
guide_init() {
  local product="$1" entry="$2"
  shift 2
  guide__scan_flags "$@"
  trap 'guide__exit' EXIT
  [[ "${INSTALL_GUIDE:-1}" != "0" && -n "$GUIDE_PY" ]] && command -v python3 >/dev/null 2>&1 || return 0
  if ! guide__on; then
    INSTALL_GUIDE_STATE="$(mktemp -d "${TMPDIR:-/tmp}/install-guide.XXXXXX" 2>/dev/null)" || return 0
    chmod 700 "$INSTALL_GUIDE_STATE" 2>/dev/null || true
    export INSTALL_GUIDE_STATE
    export INSTALL_GUIDE_OWNER_PID="$$"
    export INSTALL_GUIDE_REPORT_DIR="${INSTALL_GUIDE_REPORT_DIR:-$PWD}"
    export INSTALL_GUIDE_TEE_FDS=0
    : >"${INSTALL_GUIDE_STATE}/events.tsv"
    guide__emit meta product "$product"
    guide__emit meta entry "$entry"
    guide__emit meta started "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || true)"
    guide__emit meta root "$(cd "${GUIDE_LIB_DIR}/../.." 2>/dev/null && pwd)"
    guide__emit meta mode install
    [[ -n "${CAPS_API_REF:-}" ]] && guide__emit meta ref "${CAPS_API_REF}"
    local a
    for a in "$@"; do guide__emit arg "$a"; done
  fi
  [[ "${INSTALL_GUIDE_OWNER_PID:-}" == "$$" ]] && GUIDE_OWNER=1
  trap 'guide__err "$?" "$LINENO" "$BASH_COMMAND"' ERR
  if [[ "$GUIDE_OWNER" == "1" && "${INSTALL_GUIDE_TEE:-1}" != "0" && -z "${INSTALL_GUIDE_TEE_ACTIVE:-}" ]] \
      && command -v tee >/dev/null 2>&1; then
    export INSTALL_GUIDE_TEE_ACTIVE=1
    if exec 8>&1 9>&2; then
      export INSTALL_GUIDE_TEE_FDS=1
      exec > >(exec 1>&8 8>&- 9>&-; tee -a "${INSTALL_GUIDE_STATE}/run.log" || true; : >"${INSTALL_GUIDE_STATE}/out.done" 2>/dev/null || true) \
           2> >(exec 1>&9 8>&- 9>&-; tee -a "${INSTALL_GUIDE_STATE}/run.log" || true; : >"${INSTALL_GUIDE_STATE}/err.done" 2>/dev/null || true)
    else
      export INSTALL_GUIDE_TEE_FDS=0
      exec > >(tee -a "${INSTALL_GUIDE_STATE}/run.log") 2> >(tee -a "${INSTALL_GUIDE_STATE}/run.log" >&2)
    fi
  fi
  return 0
}

guide_ctx() { guide__emit ctx "$1" "${2-}"; }
guide_mode() { guide__emit meta mode "$1"; }
guide_auto() { guide__emit auto "$*"; }
guide_warn() { guide__emit warn "$*"; }
guide_error() { guide__emit error "$*"; }
guide_step() { guide__emit step "$*"; }
guide_mark_changes() { guide__emit changes 1; }
guide_stopped_by_blockers() { guide__emit stopped blockers; }
# guide_block ID DETAIL [KEY=VALUE...]
guide_block() {
  local id="$1" detail="${2-}"
  shift 2 || shift $#
  guide__emit block "$id" "$detail" "project=${PROJECT_ID:-${HUB:-}}" "$@"
}
guide_block_json() { guide__emit blockj "$1"; }
guide_add_cleanup() { GUIDE_CLEANUPS+=("$1"); }
# guide_warn_hook TEXT (from warn()): a warning of the run, except retry notices (the retry outcome is what counts).
guide_warn_hook() {
  case "$*" in
    *retrying*|*"retry once"*|*"(attempt "*) return 0 ;;
  esac
  guide__emit warn "$*"
}
# guide_count KIND: number of recorded events of KIND (block, warn, auto).
guide_count() {
  guide__on || { printf '0'; return 0; }
  local n
  n="$(grep -c -E "^(${1})"$'\t' "${INSTALL_GUIDE_STATE}/events.tsv" 2>/dev/null || true)"
  printf '%s' "${n:-0}"
}
# guide_preflight_exit: read-only check finished: exit 2 with blockers, 1 with warnings only, 0 when ready.
guide_preflight_exit() {
  local rc=0
  if [[ "$(guide_count 'block|blockj')" != "0" ]]; then
    rc=2
  elif [[ "$(guide_count warn)" != "0" ]]; then
    rc=1
  fi
  guide_exit_intended "$rc"
  exit "$rc"
}
# guide_exit_intended RC: the coming exit RC is a result (read-only check: 1 warnings, 2 blocked), not an error.
guide_exit_intended() { guide__emit meta exit_intended "$1"; }

guide__err() {
  local rc="$1" line="$2" cmd="$3"
  guide__emit cmd "$rc" "$line" "${cmd:0:400}"
}

guide__flush_tee() {
  [[ "$GUIDE_OWNER" == "1" && "${INSTALL_GUIDE_TEE_ACTIVE:-}" == "1" ]] || return 0
  INSTALL_GUIDE_TEE_ACTIVE=0
  if [[ "${INSTALL_GUIDE_TEE_FDS:-0}" == "1" ]]; then
    INSTALL_GUIDE_TEE_FDS=0
    exec 1>&8 2>&9 8>&- 9>&- || true
    local _i=0
    while [[ $_i -lt 50 ]] && { [[ ! -f "${INSTALL_GUIDE_STATE}/out.done" ]] || [[ ! -f "${INSTALL_GUIDE_STATE}/err.done" ]]; }; do
      sleep 0.05 2>/dev/null || sleep 1
      _i=$((_i + 1))
    done
  else
    sleep 0.3 2>/dev/null || true
  fi
}

guide_report() {
  local rc="${1:-0}"
  guide__on || return 0
  [[ -n "$GUIDE_PY" ]] || return 0
  guide__flush_tee
  python3 "$GUIDE_PY" report --state "$INSTALL_GUIDE_STATE" --exit-code "$rc" \
    --format "${INSTALL_GUIDE_FORMAT:-md}" --lang "${INSTALL_GUIDE_LANG:-ko}" \
    --out-dir "${INSTALL_GUIDE_REPORT_DIR:-}" || true
}

guide__exit() {
  local rc=$?
  set +e
  trap - ERR
  # GUIDE_SKIP_REPORT=1: the run only printed the help or rejected an unknown option. That is not an install, so no
  # report is written (live finding: `prepare.sh --help` used to end with "설치 결과: 완료" and a report file).
  if [[ "$GUIDE_OWNER" == "1" ]] && guide__on; then
    guide__flush_tee
    if [[ "${GUIDE_SKIP_REPORT:-0}" != "1" ]]; then
      guide_report "$rc"
    fi
  fi
  local c
  for c in ${GUIDE_CLEANUPS[@]+"${GUIDE_CLEANUPS[@]}"}; do
    eval "$c" >/dev/null 2>&1
  done
  if [[ "$GUIDE_OWNER" == "1" ]] && guide__on; then
    rm -rf "${INSTALL_GUIDE_STATE}" 2>/dev/null
  fi
  exit "$rc"
}
