#!/usr/bin/env bash
# Issue / list / revoke scoped API keys on YOUR OWN gcp-ai-usage-caps-api deployment.
#
# Every customer deploys the API in its own hub project; scripts/deploy.sh creates a per-deployment bootstrap admin
# key in that hub's Secret Manager (<service-name>-bootstrap-key). This script uses that bootstrap key to issue
# least-privilege keys for each consumer (portal, console, Gemini Enterprise agent, CI ...). Keys are valid only on
# the API that issued them - never share keys across companies or teams.
#
#   bash scripts/issue_api_key.sh --project HUB --name caps-dashboard
#   bash scripts/issue_api_key.sh --project HUB --name ge-agent --scopes usage:read,caps:read --expires 2027-06-30T00:00:00Z
#   bash scripts/issue_api_key.sh --project HUB --name caps-dashboard --store-secret CONSOLE_PROJECT/caps-dashboard-api-key
#   bash scripts/issue_api_key.sh --project HUB --list
#   bash scripts/issue_api_key.sh --project HUB --revoke KEY_ID
#
# Options
#   --project HUB            hub project where YOUR Caps API runs (required)
#   --region REGION          Cloud Run region (default asia-northeast3)
#   --service-name NAME      Cloud Run service name (default gcp-ai-usage-caps-api)
#   --api-url URL            API URL (default: resolved from Cloud Run)
#   --name NAME              key label (required for issuing), e.g. the consumer app
#   --scopes A,B             default: usage:read,caps:read,caps:write,users:write,models:read,models:write
#                            (never grants `admin` unless asked explicitly)
#   --expires RFC3339        optional expiry
#   --store-secret P/S       store the new key in Secret Manager secret S of project P instead of printing it
#                            (creates the secret with user-managed regional replication, plus CMEK if configured)
#   --secret-region REGION   replication region for --store-secret (default: --region)
#   --kms-key KEY            optional Cloud KMS key resource name for --store-secret CMEK encryption
#   --use-id-token           send a Cloud Run IAM Google ID token via X-Serverless-Authorization (auto-detected when
#                            requireInvokerIam is active and allUsers is not granted; override with CAPS_API_ID_TOKEN)
set -euo pipefail

HUB="" REGION="asia-northeast3" SERVICE_NAME="gcp-ai-usage-caps-api" API_URL="" NAME="" EXPIRES="" STORE="" MODE="issue"
SCOPES="usage:read,caps:read,caps:write,users:write,models:read,models:write"
KEY_ID="" SECRET_REGION="" SECRET_KMS_KEY="" USE_ID_TOKEN=0 ID_TOKEN="${CAPS_API_ID_TOKEN:-}"

die() { echo "error: $*" >&2; exit 1; }
need() { [[ $# -ge 2 && -n "$2" && "$2" != --* ]] || die "$1 needs a value"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --project) need "$@"; HUB="$2"; shift 2 ;;
    --region) need "$@"; REGION="$2"; shift 2 ;;
    --service-name) need "$@"; SERVICE_NAME="$2"; shift 2 ;;
    --api-url) need "$@"; API_URL="$2"; shift 2 ;;
    --name) need "$@"; NAME="$2"; shift 2 ;;
    --scopes) need "$@"; SCOPES="$2"; shift 2 ;;
    --expires) need "$@"; EXPIRES="$2"; shift 2 ;;
    --store-secret) need "$@"; STORE="$2"; shift 2 ;;
    --secret-region) need "$@"; SECRET_REGION="$2"; shift 2 ;;
    --kms-key) need "$@"; SECRET_KMS_KEY="$2"; shift 2 ;;
    --use-id-token) USE_ID_TOKEN=1; shift ;;
    --list) MODE="list"; shift ;;
    --revoke) need "$@"; MODE="revoke"; KEY_ID="$2"; shift 2 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[[ -n "$HUB" ]] || die "--project HUB (the project running YOUR Caps API) is required"
[[ "$MODE" != "issue" || -n "$NAME" ]] || die "--name is required to issue a key"
if [[ -n "$STORE" && ! "$STORE" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]/[A-Za-z0-9_-]{1,255}$ ]]; then
  die "--store-secret must be PROJECT/SECRET"
fi
if [[ -n "$SECRET_REGION" && ! "$SECRET_REGION" =~ ^[a-z]+(-[a-z]+)+[0-9]{1,2}$ ]]; then
  die "invalid --secret-region (expected a GCP region such as asia-northeast3)"
fi
if [[ -n "$SECRET_KMS_KEY" && ! "$SECRET_KMS_KEY" =~ ^projects/[a-z][a-z0-9.:-]{4,99}/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+$ ]]; then
  die "--kms-key must be projects/P/locations/L/keyRings/R/cryptoKeys/K"
fi

RUN_URL=""
INVOKER_IAM_DISABLED=""
HUB_KMS_KEY=""
if [[ -z "$API_URL" || ( "$API_URL" == https://* && -z "$ID_TOKEN" ) || ( -n "$STORE" && "${STORE%%/*}" == "$HUB" && -z "$SECRET_KMS_KEY" ) ]]; then
  SVC_META="$(gcloud run services describe "$SERVICE_NAME" --project "$HUB" --region "$REGION" \
    --format json 2>/dev/null | python3 -c '
import json, sys
try:
    svc = json.load(sys.stdin)
except Exception:
    sys.exit(0)
url = (svc.get("status") or {}).get("url") or ""
tpl = (svc.get("spec") or {}).get("template") or {}
svc_ann = (svc.get("metadata") or {}).get("annotations") or {}
tpl_ann = (tpl.get("metadata") or {}).get("annotations") or {}
disabled = (svc_ann.get("run.googleapis.com/invoker-iam-disabled")
            or tpl_ann.get("run.googleapis.com/invoker-iam-disabled") or "")
if isinstance(svc.get("invokerIamDisabled"), bool) and svc["invokerIamDisabled"]:
    disabled = "true"
kms = ""
for c in (tpl.get("spec") or {}).get("containers") or []:
    for e in c.get("env") or []:
        if e.get("name") == "KMS_KEY" and isinstance(e.get("value"), str) and e["value"]:
            kms = e["value"]; break
if not kms:
    kms = tpl_ann.get("run.googleapis.com/encryption-key") or ""
print("URL:" + str(url))
print("DISABLED:" + str(disabled).lower())
print("KMS:" + str(kms))
' 2>/dev/null || true)"
  while IFS= read -r _mline; do
    case "$_mline" in
      URL:*) RUN_URL="${_mline#URL:}" ;;
      DISABLED:*) INVOKER_IAM_DISABLED="${_mline#DISABLED:}" ;;
      KMS:*) HUB_KMS_KEY="${_mline#KMS:}" ;;
    esac
  done <<<"$SVC_META"
  unset _mline SVC_META
fi
if [[ -z "$API_URL" ]]; then
  API_URL="$RUN_URL"
  if [[ -z "$API_URL" ]]; then
    API_URL="$(gcloud run services describe "$SERVICE_NAME" --project "$HUB" --region "$REGION" \
      --format 'value(status.url)' 2>/dev/null)" || true
  fi
  [[ -n "$API_URL" ]] || die "could not resolve the ${SERVICE_NAME} URL in ${HUB}/${REGION} (pass --api-url)"
fi
[[ "$API_URL" == https://* || "$API_URL" =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?$ ]] \
  || die "API URL must start with https:// (http:// only for a local 127.0.0.1 test server)"

_fetch_id_token() {
  local aud="${1:-${RUN_URL:-$API_URL}}"
  aud="$(python3 -c 'import sys,urllib.parse; p=urllib.parse.urlsplit(sys.argv[1]); print(p.scheme+"://"+p.netloc if p.scheme and p.netloc else sys.argv[1].rstrip("/"))' "$aud" 2>/dev/null || printf '%s' "${aud%/}")"
  gcloud auth print-identity-token --audiences="$aud" 2>/dev/null \
    || gcloud auth print-identity-token 2>/dev/null || true
}

# When Cloud Run invoker IAM is active (run.managed.requireInvokerIam + DRS, i.e. neither invoker-iam-disabled nor
# allUsers run.invoker), pass the Google ID token in X-Serverless-Authorization so Cloud Run verifies it and forwards
# Authorization: Bearer <bootstrap_key> untouched to the API.
if [[ "$API_URL" == https://* && -z "$ID_TOKEN" ]]; then
  NEED_ID_TOKEN="$USE_ID_TOKEN"
  if [[ "$NEED_ID_TOKEN" != "1" && -n "$RUN_URL" && "$INVOKER_IAM_DISABLED" != "true" ]]; then
    IAM_MEMBERS=""
    if IAM_MEMBERS="$(gcloud run services get-iam-policy "$SERVICE_NAME" --project "$HUB" --region "$REGION" \
      --format 'value(bindings.members)' 2>/dev/null)"; then
      if ! printf '%s' "$IAM_MEMBERS" | tr ';,' '\n\n' | grep -qx 'allUsers'; then
        NEED_ID_TOKEN=1
      fi
    fi
    unset IAM_MEMBERS
  fi
  if [[ "$NEED_ID_TOKEN" == "1" ]]; then
    ID_TOKEN="$(_fetch_id_token)"
  fi
  unset NEED_ID_TOKEN
fi

BOOT_KEY="$(gcloud secrets versions access latest --secret "${SERVICE_NAME}-bootstrap-key" --project "$HUB" 2>/dev/null)" \
  || die "cannot read ${SERVICE_NAME}-bootstrap-key in ${HUB} (need roles/secretmanager.secretAccessor)"

_call_api_keys() {
  BOOT_KEY="$BOOT_KEY" ID_TOKEN="$ID_TOKEN" API_URL="$API_URL" MODE="$MODE" NAME="$NAME" SCOPES="$SCOPES" \
    EXPIRES="$EXPIRES" KEY_ID="$KEY_ID" ERR_FILE="$1" python3 - <<'PY'
import json, os, sys, urllib.error, urllib.parse, urllib.request

base = os.environ["API_URL"].rstrip("/") + "/v1/admin/api-keys"
headers = {"Authorization": "Bearer " + os.environ["BOOT_KEY"], "Content-Type": "application/json"}
has_id_token = bool(os.environ.get("ID_TOKEN"))
if has_id_token:
    headers["X-Serverless-Authorization"] = "Bearer " + os.environ["ID_TOKEN"]
mode = os.environ["MODE"]
if mode == "issue":
    body = {"name": os.environ["NAME"][:120],
            "scopes": [s.strip() for s in os.environ["SCOPES"].split(",") if s.strip()]}
    if os.environ.get("EXPIRES"):
        body["expires_at"] = os.environ["EXPIRES"]
    req = urllib.request.Request(base, data=json.dumps(body).encode(), method="POST", headers=headers)
elif mode == "revoke":
    req = urllib.request.Request(base + "/" + urllib.parse.quote(os.environ["KEY_ID"], safe=""), method="DELETE",
                                 headers=headers)
else:
    req = urllib.request.Request(base, method="GET", headers=headers)
try:
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.load(resp)
except urllib.error.HTTPError as err:
    raw = err.read()
    text = raw.decode("utf-8", "replace")
    msg = "API returned HTTP %d: %s" % (err.code, text[:300])
    is_json_obj = False
    try:
        is_json_obj = isinstance(json.loads(text), dict)
    except Exception:
        is_json_obj = False
    if err.code in (401, 403) and not has_id_token and not is_json_obj:
        if os.environ.get("ERR_FILE"):
            with open(os.environ["ERR_FILE"], "w", encoding="utf-8") as fh:
                fh.write(msg)
        sys.exit(75)
    sys.exit(msg)
except Exception as err:  # noqa: BLE001
    sys.exit("API call failed: %s" % err)
if mode == "issue":
    key = data.get("key") or ""
    if not key.startswith("gcpai_"):
        sys.exit("API returned no key")
    print(json.dumps({"key": key, "id": data.get("id"), "scopes": data.get("scopes")}))
elif mode == "list":
    for k in data.get("data") or data.get("keys") or (data if isinstance(data, list) else []):
        print("%-28s %-28s %-8s %s" % (k.get("id"), k.get("name"), k.get("status") or ("revoked" if k.get("revoked_at") or k.get("revoked") else "active"),
                                       ",".join(k.get("scopes") or [])))
else:
    print("revoked %s" % os.environ["KEY_ID"])
PY
}

_API_ERR_FILE="$(mktemp "${TMPDIR:-/tmp}/caps-issue-err.XXXXXX")"
_API_RC=0
OUT="$(_call_api_keys "$_API_ERR_FILE")" || _API_RC=$?
if [[ $_API_RC -eq 75 ]]; then
  # Non-JSON 401/403 without an ID token (e.g. Cloud Run invoker IAM edge when caller lacks run.services.getIamPolicy).
  ID_TOKEN="$(_fetch_id_token)"
  if [[ -n "$ID_TOKEN" ]]; then
    _API_RC=0
    OUT="$(_call_api_keys "$_API_ERR_FILE")" || _API_RC=$?
  else
    _orig_err="$(cat "$_API_ERR_FILE" 2>/dev/null || true)"
    rm -f "$_API_ERR_FILE"
    unset BOOT_KEY ID_TOKEN
    die "${_orig_err} (Cloud Run invoker IAM may require a Google ID token via X-Serverless-Authorization; ensure you hold roles/run.invoker and pass CAPS_API_ID_TOKEN or --use-id-token)"
  fi
fi
rm -f "$_API_ERR_FILE"
unset _API_ERR_FILE
if [[ $_API_RC -ne 0 ]]; then
  unset BOOT_KEY ID_TOKEN
  exit "$_API_RC"
fi
unset _API_RC BOOT_KEY ID_TOKEN

if [[ "$MODE" != "issue" ]]; then
  echo "$OUT"
  exit 0
fi

KEY="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["key"], end="")' <<<"$OUT")"
META="$(python3 -c 'import json,sys; d=json.load(sys.stdin); print("id=%s scopes=%s" % (d["id"], ",".join(d["scopes"] or [])))' <<<"$OUT")"
if [[ -n "$STORE" ]]; then
  SP="${STORE%%/*}" SN="${STORE#*/}"
  SEC_LOC="${SECRET_REGION:-$REGION}"
  SEC_KMS="$SECRET_KMS_KEY"
  if [[ -z "$SEC_KMS" && "$SP" == "$HUB" && -n "$HUB_KMS_KEY" ]]; then
    SEC_KMS="$HUB_KMS_KEY"
  fi
  if ! gcloud secrets describe "$SN" --project "$SP" >/dev/null 2>&1; then
    if [[ -n "$SEC_KMS" ]]; then
      REPL_FILE="$(umask 077 && mktemp "${TMPDIR:-/tmp}/caps-secret-repl.XXXXXX")"
      chmod 600 "$REPL_FILE" 2>/dev/null || true
      python3 -c 'import json,sys; print(json.dumps({"userManaged":{"replicas":[{"location":sys.argv[1],"customerManagedEncryption":{"kmsKeyName":sys.argv[2]}}]}}))' \
        "$SEC_LOC" "$SEC_KMS" >"$REPL_FILE"
      _sc_rc=0
      gcloud secrets create "$SN" --project "$SP" --replication-policy-file="$REPL_FILE" >/dev/null || _sc_rc=$?
      rm -f "$REPL_FILE"
      [[ $_sc_rc -eq 0 ]] || exit "$_sc_rc"
    else
      gcloud secrets create "$SN" --project "$SP" --replication-policy=user-managed --locations="$SEC_LOC" >/dev/null
    fi
  fi
  printf '%s' "$KEY" | gcloud secrets versions add "$SN" --project "$SP" --data-file=- >/dev/null
  echo "Issued key on ${API_URL} (${META}) and stored it in Secret Manager ${SP}/${SN}. The key was not printed."
else
  echo "Issued key on ${API_URL} (${META}). Shown once - store it now (Secret Manager recommended):"
  echo "$KEY"
fi
