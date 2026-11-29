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

Removes: Scheduler jobs, Pub/Sub push subscription & topic, Cloud Run service & Enforcer Job, the real-time Pub/Sub
sinks and (unless --keep-log-sinks) the BigQuery AI log sinks in the hub and every managed project.
HELP
  exit "${1:-0}"
}

init_defaults
parse_common_args "$@"
finalize_args
if [[ "$SCOPE_TYPE" != "projects" ]]; then
  # Resolve every project under the folder/org scope (read-only preflight) so their sinks are removed too.
  SKIP_PREFLIGHT_BLOCKERS=1
  DRY_RUN_SAVED="$DRY_RUN"; DRY_RUN=0
  run_preflight
  DRY_RUN="$DRY_RUN_SAVED"
fi
load_project_arrays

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

echo "==> Teardown complete (BigQuery datasets and the GCS state bucket were preserved)."
echo "    IAM grants of ${API_SA} / ${ENFORCER_SA} remain; remove them with 'gcloud projects remove-iam-policy-binding'"
echo "    (and 'gcloud organizations remove-iam-policy-binding' for org roles) if the service accounts are deleted."
echo "    Gemini Platform inference request metadata logging stays ENABLED (there is no DELETE; set state DISABLED with"
echo "    setPublisherModelConfig to stop it) and the custom role ${VERTEX_READER_ROLE_ID} remains in each project"
echo "    ('gcloud iam roles delete ${VERTEX_READER_ROLE_ID} --project=P')."
echo "    The custom role ${SPEND_CAP_ROLE_ID} (--spend-caps) also remains in each project."
echo "    Cloud Billing spend cap budgets created by PUT /v1/caps/projects (display name 'GCP AI Cap: <project>') are kept:"
echo "    delete them in Cloud Billing > Budgets & alerts (the hard cap keeps pausing Gemini Platform until removed)."
