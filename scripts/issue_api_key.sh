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
set -euo pipefail

HUB="" REGION="asia-northeast3" SERVICE_NAME="gcp-ai-usage-caps-api" API_URL="" NAME="" EXPIRES="" STORE="" MODE="issue"
SCOPES="usage:read,caps:read,caps:write,users:write,models:read,models:write"
KEY_ID=""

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
    --list) MODE="list"; shift ;;
    --revoke) need "$@"; MODE="revoke"; KEY_ID="$2"; shift 2 ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[[ -n "$HUB" ]] || die "--project HUB (the project running YOUR Caps API) is required"
[[ "$MODE" != "issue" || -n "$NAME" ]] || die "--name is required to issue a key"
if [[ -n "$STORE" && ! "$STORE" =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]/[A-Za-z0-9_-]{1,255}$ ]]; then
  die "--store-secret must be PROJECT/SECRET"
fi

if [[ -z "$API_URL" ]]; then
  API_URL="$(gcloud run services describe "$SERVICE_NAME" --project "$HUB" --region "$REGION" \
    --format 'value(status.url)' 2>/dev/null)" || true
  [[ -n "$API_URL" ]] || die "could not resolve the ${SERVICE_NAME} URL in ${HUB}/${REGION} (pass --api-url)"
fi
[[ "$API_URL" == https://* || "$API_URL" =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?$ ]] \
  || die "API URL must start with https:// (http:// only for a local 127.0.0.1 test server)"

BOOT_KEY="$(gcloud secrets versions access latest --secret "${SERVICE_NAME}-bootstrap-key" --project "$HUB" 2>/dev/null)" \
  || die "cannot read ${SERVICE_NAME}-bootstrap-key in ${HUB} (need roles/secretmanager.secretAccessor)"

OUT="$(BOOT_KEY="$BOOT_KEY" API_URL="$API_URL" MODE="$MODE" NAME="$NAME" SCOPES="$SCOPES" EXPIRES="$EXPIRES" \
  KEY_ID="$KEY_ID" python3 - <<'PY'
import json, os, sys, urllib.parse, urllib.request

base = os.environ["API_URL"].rstrip("/") + "/v1/admin/api-keys"
headers = {"Authorization": "Bearer " + os.environ["BOOT_KEY"], "Content-Type": "application/json"}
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
    sys.exit("API returned HTTP %d: %s" % (err.code, err.read().decode("utf-8", "replace")[:300]))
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
)"
unset BOOT_KEY

if [[ "$MODE" != "issue" ]]; then
  echo "$OUT"
  exit 0
fi

KEY="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["key"], end="")' <<<"$OUT")"
META="$(python3 -c 'import json,sys; d=json.load(sys.stdin); print("id=%s scopes=%s" % (d["id"], ",".join(d["scopes"] or [])))' <<<"$OUT")"
if [[ -n "$STORE" ]]; then
  SP="${STORE%%/*}" SN="${STORE#*/}"
  gcloud secrets describe "$SN" --project "$SP" >/dev/null 2>&1 \
    || gcloud secrets create "$SN" --project "$SP" --replication-policy automatic >/dev/null
  printf '%s' "$KEY" | gcloud secrets versions add "$SN" --project "$SP" --data-file=- >/dev/null
  echo "Issued key on ${API_URL} (${META}) and stored it in Secret Manager ${SP}/${SN}. The key was not printed."
else
  echo "Issued key on ${API_URL} (${META}). Shown once - store it now (Secret Manager recommended):"
  echo "$KEY"
fi
