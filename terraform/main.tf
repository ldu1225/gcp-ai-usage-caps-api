# GCP AI Usage & Spend Caps API - hub-and-spoke deployment
#
# ONE hub project (var.project_id) hosts:
# - Cloud Run v2 Service: headless M2M REST API (API key + Google OIDC auth, zero UI)
# - Cloud Run v2 Job (`<service>-enforcer`): runs `python -m usage_caps_api.enforce_job` as its own service account,
#   the ONLY identity granted organization-level `roles/iam.denyAdmin`
# - GCS bucket: private, versioned JSON document store (policies, hashed API keys, webhooks, pricing, readiness)
# - ONE central BigQuery dataset (default) receiving a Log Router sink from EVERY managed project
# - ONE Pub/Sub topic + push subscription fed by a Pub/Sub sink in EVERY managed project (real-time usage events)
# - Cloud Scheduler: 5-minute enforcement safety net + daily pricing sync
#
# MANY managed projects (var.managed_projects; or folder/organization scope via var.scope_type/var.scope_ids):
# - Log Router sinks (BigQuery -> central dataset, Pub/Sub -> hub topic), writer identities granted on the hub only
# - least-privilege roles for the runtime and enforcer service accounts (or folder/org-level grants)
# - optional Gemini Platform Data Access audit logs (google_project_iam_audit_config)
# - Gemini Platform inference request metadata logging (var.enable_vertex_inference_logging, local-exec REST call) and the
#   one-permission custom role gcpAiCapsVertexLoggingReader for the runtime service account
#
# Existing resources are adopted instead of duplicated: var.reuse_dataset = "PROJECT:DATASET" reads the dataset with a
# data source and only adds sinks/grants. Run `scripts/preflight.sh` first to detect adoptable datasets and sinks.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.0.0, < 8.0.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.0.0, < 8.0.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.5.0, < 4.0.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

# Only for google_project_service_identity (the Pub/Sub service agent does not exist yet in a brand-new project).
provider "google-beta" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {
  project_id = var.project_id
}

locals {
  api_sa_member        = "serviceAccount:${google_service_account.api_sa.email}"
  enforcer_sa_member   = "serviceAccount:${google_service_account.enforcer_sa.email}"
  quota_project        = var.quota_project_id != "" ? var.quota_project_id : var.project_id
  settings_bucket_raw  = lower(replace(replace("${var.project_id}-${var.service_name}-state", ":", "-"), ".", "-"))
  settings_bucket_auto = length(local.settings_bucket_raw) <= 63 ? local.settings_bucket_raw : "${trim(substr(local.settings_bucket_raw, 0, 54), "-")}-${substr(md5(local.settings_bucket_raw), 0, 8)}"
  settings_bucket      = var.settings_bucket_name != "" ? var.settings_bucket_name : local.settings_bucket_auto
  bootstrap_secret     = var.bootstrap_admin_key_secret != "" ? var.bootstrap_admin_key_secret : "${var.service_name}-bootstrap-key"
  dataset_location     = var.dataset_location != "" ? var.dataset_location : var.region
  dataset_kms_key_eff  = var.dataset_kms_key != "" ? var.dataset_kms_key : var.kms_key
  # Official BigQuery dataset location -> Cloud KMS multi-region location mapping (Google Cloud CMEK docs).
  # Single regions map 1:1 (e.g. asia-northeast3 -> asia-northeast3); BigQuery API/Terraform also accepts `global`.
  bq_kms_location_map = {
    "us" = "us"
    "eu" = "europe"
  }
  dataset_kms_expected_loc    = lookup(local.bq_kms_location_map, lower(local.dataset_location), lower(local.dataset_location))
  dataset_kms_key_loc         = local.dataset_kms_key_eff != "" ? lower(regex("/locations/([^/]+)/", local.dataset_kms_key_eff)[0]) : ""
  dataset_kms_location_ok     = local.dataset_kms_key_eff == "" || local.dataset_kms_key_loc == "global" || local.dataset_kms_key_loc == local.dataset_kms_expected_loc
  manage_kms_iam              = var.manage_kms_iam && var.kms_key != ""
  manage_ds_kms_iam           = var.manage_kms_iam && local.use_bigquery && local.dataset_kms_key_eff != ""
  kms_key_in_hub              = (var.kms_key != "" && startswith(var.kms_key, "projects/${var.project_id}/")) || (local.use_bigquery && local.dataset_kms_key_eff != "" && startswith(local.dataset_kms_key_eff, "projects/${var.project_id}/"))
  cmek_bq_projects            = local.manage_ds_kms_iam ? toset(distinct(concat(local.dataset_projects, [var.project_id]))) : toset([])
  run_url                     = "https://${var.service_name}-${data.google_project.this.number}.${var.region}.run.app"
  invoker_iam_enforced        = !var.allow_unauthenticated_edge && !var.no_invoker_iam_check
  cloud_run_invoker_iam_trust = local.invoker_iam_enforced
  public_base_urls            = compact([for u in split(",", var.public_base_url) : trimsuffix(trimspace(u), "/")])
  public_base_url             = length(local.public_base_urls) > 0 ? join(",", local.invoker_iam_enforced ? distinct(concat(local.public_base_urls, [local.run_url])) : local.public_base_urls) : local.run_url
  primary_base_url            = local.invoker_iam_enforced ? local.run_url : (length(local.public_base_urls) > 0 ? local.public_base_urls[0] : local.run_url)
  enforcer_job_name           = "${var.service_name}-enforcer"
  enforcer_job_ref            = "projects/${var.project_id}/locations/${var.region}/jobs/${local.enforcer_job_name}"
  usage_topic_name            = "${var.service_name}-usage-events"
  usage_sub_id                = "${var.service_name}-usage-events-push"
  usage_sub_ref               = "projects/${var.project_id}/subscriptions/${local.usage_sub_id}"

  # Hub-and-spoke topology ---------------------------------------------------------------------------------------
  use_bigquery     = var.usage_source != "logging"
  managed_projects = [for p in distinct(concat(var.managed_projects, var.linked_projects)) : p if p != var.project_id]
  sink_projects    = concat([var.project_id], local.managed_projects)
  reuse            = local.use_bigquery && var.reuse_dataset != ""
  reuse_parts      = local.reuse ? split(":", var.reuse_dataset) : ["", ""]
  dataset_id       = local.reuse ? local.reuse_parts[length(local.reuse_parts) - 1] : var.audit_dataset_id
  central          = local.reuse || var.central_dataset
  audit_project    = local.use_bigquery ? (local.reuse ? join(":", slice(local.reuse_parts, 0, length(local.reuse_parts) - 1)) : (var.central_dataset ? (var.audit_project_id != "" ? var.audit_project_id : var.project_id) : "")) : ""
  # Projects whose dataset this configuration creates (none when an existing dataset is adopted or usage_source=logging).
  dataset_projects = local.use_bigquery && var.create_audit_sink && !local.reuse ? (local.central ? [local.audit_project] : local.sink_projects) : []
  sink_destination = { for p in local.sink_projects : p => (local.central ? local.audit_project : p) }
  scope_grants     = var.grant_scope_roles && contains(["folder", "organization"], var.scope_type)

  required_apis = concat([
    "logging.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "run.googleapis.com",
    "storage.googleapis.com",
    "secretmanager.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbilling.googleapis.com",
    "serviceusage.googleapis.com",
    "cloudscheduler.googleapis.com",
    "orgpolicy.googleapis.com",
    "cloudquotas.googleapis.com",
    "monitoring.googleapis.com",
    "aiplatform.googleapis.com",
  ], var.realtime_enforcement ? ["pubsub.googleapis.com"] : [], var.enable_cloudidentity_api ? ["cloudidentity.googleapis.com"] : [], local.use_bigquery ? ["bigquery.googleapis.com"] : [], var.spend_caps_enabled ? ["billingbudgets.googleapis.com"] : [], local.kms_key_in_hub ? ["cloudkms.googleapis.com"] : [])

  managed_apis = concat([
    "logging.googleapis.com",
    "iam.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "serviceusage.googleapis.com",
    "orgpolicy.googleapis.com",
    "cloudquotas.googleapis.com",
    "monitoring.googleapis.com",
  ], var.enable_vertex_inference_logging ? ["aiplatform.googleapis.com"] : [], local.use_bigquery && !local.central ? ["bigquery.googleapis.com"] : [])

  api_quota_role = var.enable_quota_writes ? "roles/cloudquotas.admin" : "roles/cloudquotas.viewer"

  api_roles = concat([
    "roles/browser",
    "roles/logging.viewer",
    "roles/logging.privateLogViewer",
    "roles/logging.logWriter",
    "roles/serviceusage.serviceUsageConsumer",
    "roles/monitoring.viewer",
    local.api_quota_role,
    # readiness checks of the subnet/router, Pub/Sub, Scheduler and Cloud Run
    "roles/compute.networkViewer",
    "roles/pubsub.viewer",
    "roles/cloudscheduler.viewer",
    "roles/run.viewer",
  ], local.use_bigquery ? ["roles/bigquery.dataViewer", "roles/bigquery.jobUser"] : [])

  enforcer_roles = [
    "roles/browser",
    "roles/logging.viewer",
    "roles/logging.privateLogViewer",
    "roles/logging.logWriter",
    "roles/serviceusage.serviceUsageConsumer",
    "roles/cloudquotas.viewer",
    "roles/monitoring.viewer",
  ]
  enforcer_hub_roles = concat(local.enforcer_roles, local.use_bigquery ? ["roles/bigquery.dataViewer", "roles/bigquery.jobUser"] : [])

  api_managed_roles = concat([
    "roles/browser",
    "roles/logging.viewer",
    "roles/logging.privateLogViewer",
    "roles/monitoring.viewer",
    local.api_quota_role,
    "roles/serviceusage.serviceUsageConsumer",
  ], local.use_bigquery && !local.central ? ["roles/bigquery.dataViewer"] : [])

  enforcer_managed_roles = concat([
    "roles/browser",
    "roles/logging.viewer",
    "roles/logging.privateLogViewer",
    "roles/cloudquotas.viewer",
    "roles/monitoring.viewer",
  ], local.use_bigquery && !local.central ? ["roles/bigquery.dataViewer"] : [])

  # Organization-only roles: Deny Admin (enforcer), Deny Reviewer (API). Organization Policy Administrator
  # (constraints/vertexai.allowedModels writes) is opt-in via var.grant_org_policy_admin (default false).
  org_role_grants = merge(
    {
      "enforcer|roles/iam.denyAdmin" = local.enforcer_sa_member
      "api|roles/iam.denyReviewer"   = local.api_sa_member
    },
    var.grant_org_policy_admin ? {
      "api|roles/orgpolicy.policyAdmin" = local.api_sa_member
    } : {},
  )

  managed_api_pairs = var.enable_managed_apis ? {
    for pair in setproduct(local.managed_projects, local.managed_apis) : "${pair[0]}|${pair[1]}" => { project = pair[0], service = pair[1] }
  } : {}
  api_managed_pairs = var.grant_managed_roles && !local.scope_grants ? {
    for pair in setproduct(local.managed_projects, local.api_managed_roles) : "${pair[0]}|${pair[1]}" => { project = pair[0], role = pair[1] }
  } : {}
  enforcer_managed_pairs = var.grant_managed_roles && !local.scope_grants ? {
    for pair in setproduct(local.managed_projects, local.enforcer_managed_roles) : "${pair[0]}|${pair[1]}" => { project = pair[0], role = pair[1] }
  } : {}
  scope_role_pairs = local.scope_grants ? merge(
    { for pair in setproduct(var.scope_ids, local.api_managed_roles) : "api|${pair[0]}|${pair[1]}" => { id = pair[0], role = pair[1], member = local.api_sa_member } },
    { for pair in setproduct(var.scope_ids, local.enforcer_managed_roles) : "enforcer|${pair[0]}|${pair[1]}" => { id = pair[0], role = pair[1], member = local.enforcer_sa_member } },
  ) : {}

  ai_log_filter = join(" OR ", [
    "log_id(\"businessaicode.googleapis.com/inference_response\")",
    "log_id(\"aiplatform.googleapis.com/inference_request\")",
    "(log_id(\"cloudaudit.googleapis.com/data_access\") AND protoPayload.serviceName=\"aiplatform.googleapis.com\")",
    "log_id(\"discoveryengine.googleapis.com/gemini_enterprise_user_activity\")",
    "log_id(\"discoveryengine.googleapis.com/gen_ai_user_message\")",
  ])

  # Real-time usage events: Antigravity inference responses + Gemini Platform inference request metadata.
  realtime_filter = join(" OR ", [
    "log_id(\"businessaicode.googleapis.com/inference_response\")",
    "log_id(\"aiplatform.googleapis.com/inference_request\")",
  ])

  vertex_logging_reader_role_id   = "gcpAiCapsVertexLoggingReader"
  vertex_reader_org_active        = var.create_vertex_logging_reader_role && local.scope_grants && var.organization_id != ""
  vertex_reader_projects          = var.create_vertex_logging_reader_role ? toset(concat([var.project_id], var.grant_managed_roles && !local.vertex_reader_org_active ? local.managed_projects : [])) : toset([])
  discovery_engine_role_id        = "gcpAiCapsDiscoveryEngineConfig"
  discovery_engine_org_active     = var.create_discovery_engine_config_role && local.scope_grants && var.organization_id != ""
  discovery_engine_config_project = var.create_discovery_engine_config_role ? toset(concat([var.project_id], var.grant_managed_roles && !local.discovery_engine_org_active ? local.managed_projects : [])) : toset([])

  deny_overflow_active       = var.grant_org_roles && var.organization_id != "" && var.enforcement_backend == "iam_deny" && var.deny_overflow
  deny_overflow_tag_parts    = var.deny_overflow_tag_key != "" ? split("/", var.deny_overflow_tag_key) : []
  deny_overflow_tag_org      = length(local.deny_overflow_tag_parts) == 2 ? local.deny_overflow_tag_parts[0] : var.organization_id
  deny_overflow_tag_short    = length(local.deny_overflow_tag_parts) == 2 ? local.deny_overflow_tag_parts[1] : "gcp-ai-caps"
  deny_overflow_tag_key_name = var.create_deny_overflow_tag_key ? (length(google_tags_tag_key.deny_overflow) > 0 ? google_tags_tag_key.deny_overflow[0].name : "") : (var.existing_deny_overflow_tag_key != "" ? trimprefix(var.existing_deny_overflow_tag_key, "tagKeys/") : (length(data.google_tags_tag_key.existing_deny_overflow) > 0 ? data.google_tags_tag_key.existing_deny_overflow[0].name : ""))
  tag_binder_role_name       = var.create_tag_binder_role ? (length(google_organization_iam_custom_role.tag_binder) > 0 ? google_organization_iam_custom_role.tag_binder[0].name : "") : "organizations/${var.organization_id}/roles/gcpAiCapsTagBinder"

  common_env = {
    HOST                           = "0.0.0.0"
    PROJECT_ID                     = var.project_id
    SCAN_PROJECTS                  = join(",", local.managed_projects)
    SCAN_ALL_PROJECTS              = (var.scan_all_projects != null ? var.scan_all_projects : !(var.scope_type == "projects" && length(local.managed_projects) > 0)) ? "true" : "false"
    QUOTA_PROJECT_ID               = var.quota_project_id
    AUDIT_DATASET_ID               = local.use_bigquery ? local.dataset_id : ""
    AUDIT_PROJECT_ID               = local.audit_project
    DATASET_MODE                   = local.central ? "central" : "per_project"
    USAGE_SOURCE                   = var.usage_source
    CLOUD_RUN_INVOKER_IAM          = local.cloud_run_invoker_iam_trust ? "true" : "false"
    SCOPE_TYPE                     = var.scope_type
    SCOPE_IDS                      = join(",", var.scope_ids)
    BILLING_ACCOUNT_ID             = var.billing_account_id
    WORKSPACE_TIMEZONE             = var.workspace_timezone
    SETTINGS_BUCKET                = google_storage_bucket.state.name
    PUBLIC_BASE_URL                = local.public_base_url
    OIDC_ALLOWED_SERVICE_ACCOUNTS  = join(",", var.oidc_allowed_service_accounts)
    OIDC_INTERNAL_SERVICE_ACCOUNTS = join(",", var.oidc_internal_service_accounts)
    HUB_REGION                     = var.region
    SERVICE_NAME                   = var.service_name
    RUNTIME_SERVICE_ACCOUNT        = google_service_account.api_sa.email
    ENFORCER_SERVICE_ACCOUNT       = google_service_account.enforcer_sa.email
    ORG_ID                         = var.organization_id
    VPC_NETWORK                    = var.vpc_network
    VPC_SUBNET                     = var.vpc_subnet
    VPC_EGRESS                     = var.vpc_network != "" ? var.vpc_egress : ""
    ENFORCEMENT_BACKEND            = var.enforcement_backend
    ENFORCEMENT_MODE               = var.enforcement_mode
    DENY_ATTACHMENT                = var.deny_attachment
    DENY_POLICY_ID                 = var.deny_policy_id
    DENY_OVERFLOW                  = var.deny_overflow ? "true" : "false"
    DENY_OVERFLOW_TAG_KEY          = var.deny_overflow_tag_key
    DENY_SHARD_PRINCIPALS          = tostring(var.deny_shard_principals)
    DENY_SHARD_BYTES               = tostring(var.deny_shard_bytes)
    DENY_RESOURCE_BYTES            = tostring(var.deny_resource_bytes)
    DENY_CAPACITY_RESERVE          = tostring(var.deny_capacity_reserve)
    ENFORCEMENT_JOB                = local.enforcer_job_ref
    USAGE_EVENTS_TOPIC             = var.realtime_enforcement ? local.usage_topic_name : ""
    USAGE_EVENTS_SUBSCRIPTION      = var.realtime_enforcement ? local.usage_sub_ref : ""
    REALTIME                       = var.realtime_enforcement ? "true" : "false"
    KMS_KEY                        = var.kms_key
    BIGQUERY_KMS_KEY               = local.use_bigquery ? local.dataset_kms_key_eff : ""
    SPEND_CAPS_ENABLED             = var.spend_caps_enabled ? "true" : "false"
    CAP_CURRENCY                   = var.cap_currency
    QUOTA_CONTACT_EMAIL            = var.quota_contact_email
    MODEL_VIOLATION_ACTION         = var.model_violation_action
    CAP_SCOPE                      = var.cap_scope
    VERTEX_USER_HEADER_LABEL       = var.vertex_user_header_label
    METERED_SURFACES               = join(",", var.metered_surfaces)
    MODEL_VIOLATION_BLOCK_SCOPE    = var.model_violation_block_scope
    MODEL_PUBLISHERS               = join(",", var.model_publishers)
    LONG_CONTEXT_THRESHOLD_TOKENS  = var.long_context_threshold_tokens != null ? tostring(var.long_context_threshold_tokens) : ""
    PROVISIONED_THROUGHPUT_COST    = var.provisioned_throughput_cost
    VERTEX_LOGGING_ENDPOINT        = var.vertex_logging_endpoint
    SERVICE_ACCOUNT_SUBJECTS       = var.service_account_subjects ? "true" : "false"
    SERVICE_ACCOUNT_CAPS           = var.service_account_caps
    BLOCK_BATCH_PREDICTION         = local.block_batch_prediction ? "true" : "false"
    TRUSTED_PROXY_HOPS             = var.trusted_proxy_hops > 1 ? tostring(var.trusted_proxy_hops) : ""

    # Optional BigQuery scan/timeout guardrails (applied to both API service and Enforcer Job).
    BIGQUERY_MAX_BYTES_BILLED            = var.bigquery_max_bytes_billed != null ? tostring(var.bigquery_max_bytes_billed) : ""
    BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS = var.bigquery_interactive_timeout_seconds != null ? tostring(var.bigquery_interactive_timeout_seconds) : ""
    BIGQUERY_JOB_TIMEOUT_SECONDS         = var.bigquery_job_timeout_seconds != null ? tostring(var.bigquery_job_timeout_seconds) : ""
  }

  # On for an installation created with 1.9.0 or later, unchanged (off) for one that is upgraded: the label is written
  # when the state bucket is created and never afterwards (ignore_changes below). An explicit variable value wins, and
  # `block_batch_prediction` saved through PUT /v1/caps/policy wins over both.
  batch_label = "caps-block-batch-prediction"
  block_batch_prediction = (
    var.block_batch_prediction != null ? var.block_batch_prediction :
    lookup(coalesce(google_storage_bucket.state.labels, {}), local.batch_label, "off") == "on"
  )
}

# 1. Enable required Google Cloud APIs (hub + managed projects)
resource "google_project_service" "apis" {
  for_each           = toset(local.required_apis)
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_project_service" "managed_apis" {
  for_each           = local.managed_api_pairs
  project            = each.value.project
  service            = each.value.service
  disable_on_destroy = false
}

# 1b. Optional CMEK service identities and CryptoKey Encrypter/Decrypter IAM grants (when manage_kms_iam = true and
# kms_key is set). Cloud Scheduler per-location CMEK config is configured by terraform_data.scheduler_cmek_config
# below when var.kms_key != "" and var.manage_scheduler_cmek = true.
resource "google_project_service_identity" "cmek" {
  for_each = local.manage_kms_iam ? toset([
    "secretmanager.googleapis.com",
    "artifactregistry.googleapis.com",
    "run.googleapis.com",
    "cloudscheduler.googleapis.com",
  ]) : toset([])
  provider   = google-beta
  project    = var.project_id
  service    = each.value
  depends_on = [google_project_service.apis]
}

data "google_storage_project_service_account" "cmek" {
  count      = local.manage_kms_iam ? 1 : 0
  project    = var.project_id
  depends_on = [google_project_service.apis]
}

data "google_bigquery_default_service_account" "cmek" {
  for_each   = local.cmek_bq_projects
  project    = each.value
  depends_on = [google_project_service.apis, google_project_service.managed_apis]
}

resource "google_kms_crypto_key_iam_member" "cmek_hub_agents" {
  for_each = local.manage_kms_iam ? toset(concat(
    ["gcs", "secretmanager", "artifactregistry", "run", "cloudscheduler"],
    var.realtime_enforcement ? ["pubsub"] : [],
  )) : toset([])
  crypto_key_id = var.kms_key
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member = lookup({
    gcs              = "serviceAccount:${data.google_storage_project_service_account.cmek[0].email_address}"
    secretmanager    = "serviceAccount:${google_project_service_identity.cmek["secretmanager.googleapis.com"].email}"
    artifactregistry = "serviceAccount:${google_project_service_identity.cmek["artifactregistry.googleapis.com"].email}"
    run              = "serviceAccount:${google_project_service_identity.cmek["run.googleapis.com"].email}"
    cloudscheduler   = "serviceAccount:${google_project_service_identity.cmek["cloudscheduler.googleapis.com"].email}"
    pubsub           = var.realtime_enforcement ? "serviceAccount:${google_project_service_identity.pubsub[0].email}" : ""
  }, each.value)
}

resource "google_kms_crypto_key_iam_member" "cmek_bq_agents" {
  for_each      = local.cmek_bq_projects
  crypto_key_id = local.dataset_kms_key_eff
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_bigquery_default_service_account.cmek[each.value].email}"
}

# 2. Dedicated Least-Privilege Service Accounts (API vs Enforcer Job separation)
resource "google_service_account" "api_sa" {
  account_id   = var.api_service_account_id
  display_name = "GCP AI Usage Caps API runtime"
  description  = "Read/query runtime identity for headless GCP AI Usage & Spend Caps API"
  project      = var.project_id
  depends_on   = [google_project_service.apis]
}

resource "google_service_account" "enforcer_sa" {
  account_id   = var.enforcer_service_account_id
  display_name = "GCP AI Usage Caps Enforcer Job"
  description  = "Dedicated Cloud Run Job identity holding IAM Deny Admin for spend cap enforcement"
  project      = var.project_id
  depends_on   = [google_project_service.apis]
}

resource "google_project_iam_member" "api_roles" {
  for_each   = toset(local.api_roles)
  project    = var.project_id
  role       = each.value
  member     = local.api_sa_member
  depends_on = [google_project_service.apis]
}

resource "google_project_iam_member" "enforcer_roles" {
  for_each   = toset(local.enforcer_hub_roles)
  project    = var.project_id
  role       = each.value
  member     = local.enforcer_sa_member
  depends_on = [google_project_service.apis]
}

# Central dataset hosted outside the hub: read access for both identities.
resource "google_project_iam_member" "audit_project_readers" {
  for_each = local.use_bigquery && local.central && local.audit_project != var.project_id ? {
    api      = local.api_sa_member
    enforcer = local.enforcer_sa_member
  } : {}
  project    = local.audit_project
  role       = "roles/bigquery.dataViewer"
  member     = each.value
  depends_on = [google_project_service.apis]
}

# Managed projects: least-privilege roles on EVERY managed project ...
resource "google_project_iam_member" "api_managed_roles" {
  for_each   = local.api_managed_pairs
  project    = each.value.project
  role       = each.value.role
  member     = local.api_sa_member
  depends_on = [google_project_service.apis, google_project_service.managed_apis]
}

resource "google_project_iam_member" "enforcer_managed_roles" {
  for_each   = local.enforcer_managed_pairs
  project    = each.value.project
  role       = each.value.role
  member     = local.enforcer_sa_member
  depends_on = [google_project_service.apis, google_project_service.managed_apis]
}

# ... or once on the governed folders / organization (var.grant_scope_roles).
resource "google_folder_iam_member" "scope_roles" {
  for_each   = var.scope_type == "folder" ? local.scope_role_pairs : {}
  folder     = "folders/${each.value.id}"
  role       = each.value.role
  member     = each.value.member
  depends_on = [google_project_service.apis]
}

resource "google_organization_iam_member" "scope_roles" {
  for_each   = var.scope_type == "organization" ? local.scope_role_pairs : {}
  org_id     = each.value.id
  role       = each.value.role
  member     = each.value.member
  depends_on = [google_project_service.apis]
}

# Organization-only roles (Deny Admin ONLY for the Enforcer Job; Deny Reviewer + Org Policy Admin for the API)
resource "google_organization_iam_member" "org_roles" {
  for_each   = var.grant_org_roles && var.organization_id != "" ? local.org_role_grants : {}
  org_id     = var.organization_id
  role       = split("|", each.key)[1]
  member     = each.value
  depends_on = [google_project_service.apis]
}

# Large-scale deny: one deny policy holds only ~500-850 principals and a resource 2,500 across all deny policies. The
# Enforcer shards policies and spills extra people to the organization in rules conditioned on this tag
# (<org>/gcp-ai-caps=<project>), so they are denied only in their own project.
resource "google_tags_tag_key" "deny_overflow" {
  count       = local.deny_overflow_active && var.create_deny_overflow_tag_key ? 1 : 0
  parent      = "organizations/${local.deny_overflow_tag_org}"
  short_name  = local.deny_overflow_tag_short
  description = "GCP AI Usage Caps API: scopes overflow deny rules to one project"
  depends_on  = [google_project_service.apis]
}

data "google_tags_tag_key" "existing_deny_overflow" {
  count      = local.deny_overflow_active && !var.create_deny_overflow_tag_key && var.existing_deny_overflow_tag_key == "" ? 1 : 0
  parent     = "organizations/${local.deny_overflow_tag_org}"
  short_name = local.deny_overflow_tag_short
  depends_on = [google_project_service.apis]
}

resource "google_tags_tag_key_iam_member" "deny_overflow_enforcer" {
  for_each   = local.deny_overflow_active ? toset(["roles/resourcemanager.tagAdmin", "roles/resourcemanager.tagUser"]) : toset([])
  tag_key    = local.deny_overflow_tag_key_name
  role       = each.value
  member     = local.enforcer_sa_member
  depends_on = [google_project_service.apis]
}

resource "google_tags_tag_key_iam_member" "deny_overflow_api" {
  count      = local.deny_overflow_active ? 1 : 0
  tag_key    = local.deny_overflow_tag_key_name
  role       = "roles/resourcemanager.tagViewer"
  member     = local.api_sa_member
  depends_on = [google_project_service.apis]
}

resource "google_organization_iam_custom_role" "tag_binder" {
  count       = local.deny_overflow_active && var.create_tag_binder_role ? 1 : 0
  org_id      = var.organization_id
  role_id     = "gcpAiCapsTagBinder"
  title       = "GCP AI Caps tag binder"
  description = "Bind the ${local.deny_overflow_tag_short} tag to managed projects and read their ancestry (GCP AI Usage Caps API)"
  permissions = [
    "resourcemanager.hierarchyNodes.createTagBinding",
    "resourcemanager.hierarchyNodes.deleteTagBinding",
    "resourcemanager.hierarchyNodes.listTagBindings",
    "resourcemanager.projects.get",
  ]
  depends_on = [google_project_service.apis]
}

resource "google_organization_iam_member" "tag_binder" {
  count      = local.deny_overflow_active ? 1 : 0
  org_id     = var.organization_id
  role       = local.tag_binder_role_name
  member     = local.enforcer_sa_member
  depends_on = [google_project_service.apis]
}

# Optional Billing Account role for project-level Cloud Billing hard spend caps (requires roles/billing.admin)
resource "google_billing_account_iam_member" "api_billing_costs_manager" {
  count              = var.grant_billing_roles && var.spend_caps_enabled && var.billing_account_id != "" ? 1 : 0
  billing_account_id = var.billing_account_id
  role               = "roles/billing.costsManager"
  member             = local.api_sa_member
  depends_on         = [google_project_service.apis]
}

# Spend caps are authorized on each capped project: billing.resourcebudgets.configureSpendCap (not in costsManager).
resource "google_project_iam_custom_role" "spend_cap_configurer" {
  for_each    = var.grant_billing_roles && var.spend_caps_enabled && var.billing_account_id != "" ? toset(concat([var.project_id], var.grant_managed_roles ? local.managed_projects : [])) : toset([])
  project     = each.value
  role_id     = "gcpAiCapsSpendCapConfigurer"
  title       = "GCP AI Caps spend cap configurer"
  description = "Configure Cloud Billing spend caps for this project (GCP AI Usage Caps API)"
  permissions = ["billing.resourcebudgets.configureSpendCap", "billing.resourcebudgets.read", "billing.resourcebudgets.write"]
  depends_on  = [google_project_service.apis, google_project_service.managed_apis]
}

resource "google_project_iam_member" "api_spend_cap_configurer" {
  for_each = google_project_iam_custom_role.spend_cap_configurer
  project  = each.value.project
  role     = each.value.name
  member   = local.api_sa_member
}

# 3. Private Versioned GCS State Bucket
resource "google_storage_bucket" "state" {
  name                        = local.settings_bucket
  project                     = var.project_id
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.state_bucket_force_destroy
  labels                      = { "caps-block-batch-prediction" = "on" }

  dynamic "encryption" {
    for_each = var.kms_key != "" ? [1] : []
    content {
      default_kms_key_name = var.kms_key
    }
  }

  versioning {
    enabled = true
  }

  lifecycle {
    ignore_changes = [labels["caps-block-batch-prediction"]]
  }

  # Retain noncurrent versions for at least 30 days AND at least 500 newer versions so 5-minute user_caps.json
  # writes preserve >= 30 days of RPO (instead of ~4.1 hours under a 50-version-only rule).
  lifecycle_rule {
    condition {
      age                = 30
      num_newer_versions = 500
      with_state         = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  # Expire noncurrent versions of ephemeral per-instance RPM/TPM window shards (`rpm_tpm_window_<16hex>.json`)
  # after 1 day without a version-count floor so 1.2s flushes and finished revisions do not accumulate GBs of
  # archived versions. Trailing underscore keeps legacy v1.11.1 `rpm_tpm_window.json` and all other state docs
  # under the normal 30-day / 500-version retention rule.
  lifecycle_rule {
    condition {
      days_since_noncurrent_time = 1
      matches_prefix             = ["gcp-ai-usage-caps-api/rpm_tpm_window_"]
      with_state                 = "ARCHIVED"
    }
    action {
      type = "Delete"
    }
  }

  depends_on = [google_project_service.apis, google_kms_crypto_key_iam_member.cmek_hub_agents]
}

resource "google_storage_bucket_iam_member" "api_state_rw" {
  bucket = google_storage_bucket.state.name
  role   = "roles/storage.objectAdmin"
  member = local.api_sa_member
}

resource "google_storage_bucket_iam_member" "enforcer_state_rw" {
  bucket = google_storage_bucket.state.name
  role   = "roles/storage.objectAdmin"
  member = local.enforcer_sa_member
}

# storage.buckets.get: the runtime tells "no object yet" from "bucket missing" without a 403.
resource "google_storage_bucket_iam_member" "state_bucket_reader" {
  for_each = toset([local.api_sa_member, local.enforcer_sa_member])
  bucket   = google_storage_bucket.state.name
  role     = "roles/storage.legacyBucketReader"
  member   = each.value
}

# 4. Audit dataset(s) + AI Log Router sinks from every project
data "google_bigquery_dataset" "reused" {
  count      = local.reuse ? 1 : 0
  project    = local.audit_project
  dataset_id = local.dataset_id
  depends_on = [google_project_service.apis]
}

resource "google_bigquery_dataset" "audit" {
  for_each                   = toset(local.dataset_projects)
  dataset_id                 = local.dataset_id
  project                    = each.value
  location                   = local.dataset_location
  description                = "AI telemetry logs for GCP AI Usage & Spend Caps API"
  delete_contents_on_destroy = false
  dynamic "default_encryption_configuration" {
    for_each = local.dataset_kms_key_eff != "" ? [1] : []
    content {
      kms_key_name = local.dataset_kms_key_eff
    }
  }
  lifecycle {
    precondition {
      condition     = local.dataset_kms_location_ok
      error_message = "BigQuery CMEK key location (${local.dataset_kms_key_loc}) does not match dataset_location (${local.dataset_location}; expected Cloud KMS location ${local.dataset_kms_expected_loc} or global). Set dataset_kms_key to a Cloud KMS key in ${local.dataset_kms_expected_loc}."
    }
  }
  depends_on = [
    google_project_service.apis,
    google_project_service.managed_apis,
    google_kms_crypto_key_iam_member.cmek_bq_agents,
  ]
}

resource "google_logging_project_sink" "ai_logs_bq" {
  for_each               = local.use_bigquery && var.create_audit_sink ? toset(local.sink_projects) : toset([])
  name                   = "${var.service_name}-ai-logs"
  project                = each.value
  destination            = "bigquery.googleapis.com/projects/${local.sink_destination[each.value]}/datasets/${local.dataset_id}"
  filter                 = local.ai_log_filter
  unique_writer_identity = true
  bigquery_options {
    use_partitioned_tables = true
  }
  depends_on = [
    google_project_service.apis,
    google_project_service.managed_apis,
    google_bigquery_dataset.audit,
    data.google_bigquery_dataset.reused,
  ]
}

resource "google_bigquery_dataset_iam_member" "sink_writer" {
  for_each   = google_logging_project_sink.ai_logs_bq
  project    = local.sink_destination[each.key]
  dataset_id = local.dataset_id
  role       = "roles/bigquery.dataEditor"
  member     = each.value.writer_identity
}

# Optional: Gemini Platform Data Access audit logs in every project (per-user Gemini Platform usage). This resource is
# authoritative for the aiplatform.googleapis.com audit config only; other services' configs are untouched.
resource "google_project_iam_audit_config" "vertex_data_access" {
  for_each = var.enable_data_access_logs ? toset(local.sink_projects) : toset([])
  project  = each.value
  service  = "aiplatform.googleapis.com"
  audit_log_config {
    log_type = "ADMIN_READ"
  }
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "DATA_WRITE"
  }
  depends_on = [google_project_service.apis, google_project_service.managed_apis]
}

# Gemini Platform inference request metadata logging (aiplatform.googleapis.com/inference_request): the only log-based
# source of per-request Gemini Platform token counts. There is NO native Terraform resource for the project-level
# PublisherModelConfig (hashicorp/terraform-provider-google#30642), so each project is enabled with the v1beta1
# setPublisherModelConfig REST method through a local-exec (bash + curl on the machine running terraform; the access
# token of the provider credentials is passed via the environment and never written to state). An identical write
# returns 409 ALREADY_EXISTS (= already enabled). The setting has no DELETE: destroying this resource leaves logging on.
data "google_client_config" "current" {}

resource "terraform_data" "vertex_inference_logging" {
  for_each = var.enable_vertex_inference_logging ? toset(local.sink_projects) : toset([])
  input    = each.value

  triggers_replace = {
    project  = each.value
    endpoint = var.vertex_logging_endpoint
  }

  provisioner "local-exec" {
    interpreter = ["/bin/bash", "-c"]
    environment = {
      ACCESS_TOKEN = data.google_client_config.current.access_token
      SET_URL      = "${var.vertex_logging_endpoint}/projects/${self.input}:setPublisherModelConfig"
      PROJECT      = self.input
    }
    command = <<-EOT
      set -uo pipefail
      out="$(mktemp)"
      trap 'rm -f "$out"' EXIT
      code="000"
      for try in 1 2 3 4 5 6; do
        code="$(
          hdr="$(umask 077 && mktemp)"
          trap 'rm -f "$hdr"' EXIT
          chmod 600 "$hdr" 2>/dev/null || true
          printf 'Authorization: Bearer %s\n' "$ACCESS_TOKEN" >"$hdr"
          curl -sS -o "$out" -w '%%{http_code}' --max-time 60 -X POST \
            -H "@$hdr" -H "X-Goog-User-Project: $PROJECT" \
            -H "Content-Type: application/json" "$SET_URL" \
            -d '{"publisherModelConfig":{"inferenceEventLoggingConfig":{"state":"ENABLED"}}}' || echo 000
        )"
        case "$code" in
          2??|409) break ;;
          403)
            if grep -Eq 'VPC Service Controls|SECURITY_POLICY_VIOLATED' "$out" 2>/dev/null; then
              break
            fi
            if [ "$try" -lt 6 ]; then
              sleep 20
              continue
            fi ;;
          429|5??|000)
            if [ "$try" -lt 6 ]; then
              sleep 20
              continue
            fi ;;
          *) break ;;
        esac
      done
      case "$code" in
        2??) echo "$PROJECT: Gemini Platform inference request metadata logging ENABLED" ;;
        409) echo "$PROJECT: Gemini Platform inference request metadata logging already ENABLED (409)" ;;
        *)
          if grep -Eq 'SERVICE_DISABLED|has not been used|it is disabled' "$out"; then
            echo "warning: $PROJECT: aiplatform.googleapis.com is disabled (Gemini Platform unused); logging not enabled" >&2
          else
            echo "error: $PROJECT: setPublisherModelConfig failed (HTTP $code): $(head -c 400 "$out")" >&2
            exit 1
          fi ;;
      esac
    EOT
  }

  depends_on = [google_project_service.apis, google_project_service.managed_apis]
}

# One-permission custom role so the runtime can read the logging state (readiness + GET /v1/projects/{p}/vertex-logging).
resource "google_project_iam_custom_role" "vertex_logging_reader" {
  for_each    = local.vertex_reader_projects
  project     = each.value
  role_id     = local.vertex_logging_reader_role_id
  title       = "GCP AI Caps Vertex logging reader"
  description = "Read Gemini Platform inference request logging state (GCP AI Usage Caps API)"
  permissions = ["aiplatform.endpoints.fetchPublisherModelConfig"]
  stage       = "GA"
  depends_on  = [google_project_service.apis, google_project_service.managed_apis]
}

resource "google_project_iam_member" "api_vertex_logging_reader" {
  for_each = google_project_iam_custom_role.vertex_logging_reader
  project  = each.value.project
  role     = each.value.id
  member   = local.api_sa_member
}

# Organization-level variant when grant_scope_roles=true (matches scripts/deploy.sh ensure_vertex_reader_org_role).
resource "google_organization_iam_custom_role" "vertex_logging_reader" {
  count       = local.vertex_reader_org_active ? 1 : 0
  org_id      = var.organization_id
  role_id     = local.vertex_logging_reader_role_id
  title       = "GCP AI Caps Vertex logging reader"
  description = "Read Gemini Platform inference request logging state (GCP AI Usage Caps API)"
  permissions = ["aiplatform.endpoints.fetchPublisherModelConfig"]
  stage       = "GA"
  depends_on  = [google_project_service.apis]
}

resource "google_folder_iam_member" "scope_vertex_logging_reader" {
  for_each   = local.vertex_reader_org_active && var.scope_type == "folder" ? toset(var.scope_ids) : toset([])
  folder     = "folders/${each.value}"
  role       = google_organization_iam_custom_role.vertex_logging_reader[0].id
  member     = local.api_sa_member
  depends_on = [google_project_service.apis]
}

resource "google_organization_iam_member" "scope_vertex_logging_reader" {
  for_each   = local.vertex_reader_org_active && var.scope_type == "organization" ? toset(var.scope_ids) : toset([])
  org_id     = each.value
  role       = google_organization_iam_custom_role.vertex_logging_reader[0].id
  member     = local.api_sa_member
  depends_on = [google_project_service.apis]
}

# Minimal custom role for Gemini Enterprise engine modelConfigs reads/patches and devToolsConfig reads (least privilege instead of broad predefined editor).
resource "google_project_iam_custom_role" "discovery_engine_config" {
  for_each    = local.discovery_engine_config_project
  project     = each.value
  role_id     = local.discovery_engine_role_id
  title       = "GCP AI Caps Discovery Engine model config updater"
  description = "Read and update Discovery Engine modelConfigs and devToolsConfigs without datastore create/delete permissions (GCP AI Usage Caps API)"
  permissions = [
    "discoveryengine.engines.get",
    "discoveryengine.engines.list",
    "discoveryengine.engines.update",
    "discoveryengine.devToolsConfigs.get",
  ]
  stage      = "GA"
  depends_on = [google_project_service.apis, google_project_service.managed_apis]
}

resource "google_project_iam_member" "api_discovery_engine_config" {
  for_each = google_project_iam_custom_role.discovery_engine_config
  project  = each.value.project
  role     = each.value.id
  member   = local.api_sa_member
}

resource "google_organization_iam_custom_role" "discovery_engine_config" {
  count       = local.discovery_engine_org_active ? 1 : 0
  org_id      = var.organization_id
  role_id     = local.discovery_engine_role_id
  title       = "GCP AI Caps Discovery Engine model config updater"
  description = "Read and update Discovery Engine modelConfigs and devToolsConfigs without datastore create/delete permissions (GCP AI Usage Caps API)"
  permissions = [
    "discoveryengine.engines.get",
    "discoveryengine.engines.list",
    "discoveryengine.engines.update",
    "discoveryengine.devToolsConfigs.get",
  ]
  stage      = "GA"
  depends_on = [google_project_service.apis]
}

resource "google_folder_iam_member" "scope_discovery_engine_config" {
  for_each   = local.discovery_engine_org_active && var.scope_type == "folder" ? toset(var.scope_ids) : toset([])
  folder     = "folders/${each.value}"
  role       = google_organization_iam_custom_role.discovery_engine_config[0].id
  member     = local.api_sa_member
  depends_on = [google_project_service.apis]
}

resource "google_organization_iam_member" "scope_discovery_engine_config" {
  for_each   = local.discovery_engine_org_active && var.scope_type == "organization" ? toset(var.scope_ids) : toset([])
  org_id     = each.value
  role       = google_organization_iam_custom_role.discovery_engine_config[0].id
  member     = local.api_sa_member
  depends_on = [google_project_service.apis]
}

# 5. Headless Cloud Run v2 API Service
resource "google_cloud_run_v2_service" "api" {
  name                 = var.service_name
  location             = var.region
  project              = var.project_id
  ingress              = var.ingress
  invoker_iam_disabled = var.no_invoker_iam_check
  deletion_protection  = var.deletion_protection

  dynamic "binary_authorization" {
    for_each = var.binary_authorization_policy != "" ? [1] : []
    content {
      policy = var.binary_authorization_policy
    }
  }

  template {
    service_account = google_service_account.api_sa.email
    encryption_key  = var.kms_key != "" ? var.kms_key : null

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    dynamic "vpc_access" {
      for_each = var.vpc_network != "" ? [1] : []
      content {
        egress = var.vpc_egress == "private-ranges-only" ? "PRIVATE_RANGES_ONLY" : "ALL_TRAFFIC"
        network_interfaces {
          network    = var.vpc_network
          subnetwork = var.vpc_subnet
        }
      }
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = var.cpu
          memory = var.memory
        }
      }

      dynamic "env" {
        for_each = { for k, v in local.common_env : k => v if v != "" }
        content {
          name  = env.key
          value = env.value
        }
      }

      env {
        name = "BOOTSTRAP_ADMIN_KEY"
        value_source {
          secret_key_ref {
            secret  = local.bootstrap_secret
            version = "latest"
          }
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = (var.vpc_network == "") == (var.vpc_subnet == "")
      error_message = "vpc_network and vpc_subnet must both be set or both be empty."
    }
    precondition {
      condition     = var.trusted_proxy_hops <= 1 || var.ingress != "INGRESS_TRAFFIC_ALL"
      error_message = "trusted_proxy_hops >= 2 (TRUSTED_PROXY_HOPS >= 2) requires restricting ingress (for example INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER) so direct *.run.app clients cannot spoof X-Forwarded-For."
    }
    precondition {
      condition     = !local.use_bigquery || (local.reuse && var.dataset_location == "") || local.dataset_kms_location_ok
      error_message = "BigQuery CMEK key location (${local.dataset_kms_key_loc}) does not match dataset_location (${local.dataset_location}; expected Cloud KMS location ${local.dataset_kms_expected_loc} or global). Set dataset_kms_key to a Cloud KMS key in ${local.dataset_kms_expected_loc}."
    }
  }

  depends_on = [
    google_project_service.apis,
    google_project_iam_member.api_roles,
    google_storage_bucket_iam_member.api_state_rw,
    google_secret_manager_secret_iam_member.api_bootstrap,
    google_secret_manager_secret_version.bootstrap,
    google_kms_crypto_key_iam_member.cmek_hub_agents,
    google_kms_crypto_key_iam_member.cmek_bq_agents,
  ]
}

# Bootstrap admin API key: generated and stored in Secret Manager unless var.bootstrap_admin_key_secret names an
# existing secret. User-managed replication in the hub region (gcp.resourceLocations rejects automatic replication).
# Read it with the bootstrap_admin_key_command output.
resource "random_password" "bootstrap" {
  count   = var.bootstrap_admin_key_secret == "" ? 1 : 0
  length  = 43
  special = false
}

resource "google_secret_manager_secret" "bootstrap" {
  count     = var.bootstrap_admin_key_secret == "" ? 1 : 0
  project   = var.project_id
  secret_id = "${var.service_name}-bootstrap-key"
  replication {
    user_managed {
      replicas {
        location = var.region
        dynamic "customer_managed_encryption" {
          for_each = var.kms_key != "" ? [1] : []
          content {
            kms_key_name = var.kms_key
          }
        }
      }
    }
  }
  depends_on = [google_project_service.apis, google_kms_crypto_key_iam_member.cmek_hub_agents]
}

resource "google_secret_manager_secret_version" "bootstrap" {
  count       = var.bootstrap_admin_key_secret == "" ? 1 : 0
  secret      = google_secret_manager_secret.bootstrap[0].id
  secret_data = "gcpai_${random_password.bootstrap[0].result}"
}

resource "google_secret_manager_secret_iam_member" "api_bootstrap" {
  project    = var.project_id
  secret_id  = local.bootstrap_secret
  role       = "roles/secretmanager.secretAccessor"
  member     = local.api_sa_member
  depends_on = [google_project_service.apis, google_secret_manager_secret.bootstrap]
}

# Public edge (the application still enforces Bearer API key / OIDC). Skipped when domain restricted sharing forbids
# allUsers: set no_invoker_iam_check = true instead (scripts/preflight.sh reports which one applies).
resource "google_cloud_run_v2_service_iam_member" "public_edge" {
  count    = var.allow_unauthenticated_edge && !var.no_invoker_iam_check ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.api.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

resource "google_cloud_run_v2_service_iam_member" "runtime_invoker" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.api.name
  role     = "roles/run.invoker"
  member   = local.api_sa_member
}

resource "google_cloud_run_v2_service_iam_member" "extra_invokers" {
  for_each = toset(var.invoker_members)
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.api.name
  role     = "roles/run.invoker"
  member   = each.value
}

# 6. Dedicated Cloud Run v2 Enforcer Job (IAM Deny v2)
resource "google_cloud_run_v2_job" "enforcer" {
  name                = local.enforcer_job_name
  location            = var.region
  project             = var.project_id
  deletion_protection = var.deletion_protection

  dynamic "binary_authorization" {
    for_each = var.binary_authorization_policy != "" ? [1] : []
    content {
      policy = var.binary_authorization_policy
    }
  }

  template {
    task_count = 1
    template {
      service_account = google_service_account.enforcer_sa.email
      encryption_key  = var.kms_key != "" ? var.kms_key : null
      max_retries     = 0
      timeout         = "600s"

      dynamic "vpc_access" {
        for_each = var.vpc_network != "" ? [1] : []
        content {
          egress = var.vpc_egress == "private-ranges-only" ? "PRIVATE_RANGES_ONLY" : "ALL_TRAFFIC"
          network_interfaces {
            network    = var.vpc_network
            subnetwork = var.vpc_subnet
          }
        }
      }

      containers {
        image   = var.container_image
        command = ["python3"]
        args    = ["-m", "usage_caps_api.enforce_job"]

        resources {
          limits = {
            cpu    = var.cpu
            memory = var.memory
          }
        }

        dynamic "env" {
          for_each = { for k, v in merge(local.common_env, { PYTHONPATH = "/app/src" }) : k => v if v != "" }
          content {
            name  = env.key
            value = env.value
          }
        }
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_project_iam_member.enforcer_roles,
    google_storage_bucket_iam_member.enforcer_state_rw,
    google_kms_crypto_key_iam_member.cmek_hub_agents,
    google_kms_crypto_key_iam_member.cmek_bq_agents,
  ]
}

resource "google_cloud_run_v2_job_iam_member" "api_job_executor" {
  for_each = toset(["roles/run.jobsExecutor", "roles/run.viewer"])
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_job.enforcer.name
  role     = each.value
  member   = local.api_sa_member
}

# 7. Real-time Pub/Sub Usage Event Pipeline -> POST /v1/internal/usage-event
#    ONE topic in the hub; a Pub/Sub sink in EVERY project publishes into it.
resource "google_pubsub_topic" "usage_events" {
  count        = var.realtime_enforcement ? 1 : 0
  name         = local.usage_topic_name
  project      = var.project_id
  kms_key_name = var.kms_key != "" ? var.kms_key : null
  depends_on   = [google_project_service.apis, google_kms_crypto_key_iam_member.cmek_hub_agents]
}

resource "google_logging_project_sink" "usage_events" {
  for_each               = var.realtime_enforcement ? toset(local.sink_projects) : toset([])
  name                   = local.usage_topic_name
  project                = each.value
  destination            = "pubsub.googleapis.com/projects/${var.project_id}/topics/${google_pubsub_topic.usage_events[0].name}"
  filter                 = local.realtime_filter
  unique_writer_identity = true
  depends_on             = [google_project_service.apis, google_project_service.managed_apis]
}

resource "google_pubsub_topic_iam_member" "usage_sink_pub" {
  for_each = google_logging_project_sink.usage_events
  project  = var.project_id
  topic    = google_pubsub_topic.usage_events[0].name
  role     = "roles/pubsub.publisher"
  member   = each.value.writer_identity
}

# The Pub/Sub service agent is created lazily; make sure it exists before granting it (new projects).
resource "google_project_service_identity" "pubsub" {
  count      = var.realtime_enforcement ? 1 : 0
  provider   = google-beta
  project    = var.project_id
  service    = "pubsub.googleapis.com"
  depends_on = [google_project_service.apis]
}

resource "google_service_account_iam_member" "pubsub_token_creator" {
  count              = var.realtime_enforcement ? 1 : 0
  service_account_id = google_service_account.api_sa.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_project_service_identity.pubsub[0].email}"
  depends_on         = [google_project_service.apis, google_project_service_identity.pubsub]
}

resource "google_pubsub_subscription" "usage_events_push" {
  count                      = var.realtime_enforcement ? 1 : 0
  name                       = local.usage_sub_id
  project                    = var.project_id
  topic                      = google_pubsub_topic.usage_events[0].name
  ack_deadline_seconds       = 60
  message_retention_duration = "600s"

  retry_policy {
    minimum_backoff = "10s"
    maximum_backoff = "60s"
  }

  push_config {
    push_endpoint = "${local.run_url}/v1/internal/usage-event"
    oidc_token {
      service_account_email = google_service_account.api_sa.email
      audience              = local.primary_base_url
    }
  }

  depends_on = [
    google_cloud_run_v2_service.api,
    google_service_account_iam_member.pubsub_token_creator,
    google_cloud_run_v2_service_iam_member.runtime_invoker,
  ]
}

# 8. Cloud Scheduler Regional CMEK Config (optional, when var.kms_key != "") + Safety Net (every 5 min) + Daily Pricing Sync
# There is no native google_cloud_scheduler_cmek_config resource in hashicorp/google; configure per-location CMEK via
# the Cloud Scheduler REST API (projects/{project}/locations/{region}/cmekConfig) before creating scheduler jobs so
# constraints/gcp.restrictNonCmekServices restricting cloudscheduler.googleapis.com succeeds on fresh projects.
resource "terraform_data" "scheduler_cmek_config" {
  count = var.kms_key != "" && var.manage_scheduler_cmek ? 1 : 0
  input = {
    project = var.project_id
    region  = var.region
    kms_key = var.kms_key
  }

  triggers_replace = {
    project = var.project_id
    region  = var.region
    kms_key = var.kms_key
  }

  provisioner "local-exec" {
    interpreter = ["/bin/bash", "-c"]
    environment = {
      ACCESS_TOKEN   = data.google_client_config.current.access_token
      CMEK_URL       = "https://cloudscheduler.googleapis.com/v1/projects/${var.project_id}/locations/${var.region}/cmekConfig"
      PROJECT        = var.project_id
      PROJECT_NUMBER = data.google_project.this.number
      REGION         = var.region
      KMS_KEY        = var.kms_key
    }
    command = <<-EOT
      set -uo pipefail
      out="$(mktemp)"
      trap 'rm -f "$out"' EXIT
      _call() {
        local method="$1" url="$2" body="$${3:-}"
        hdr="$(umask 077 && mktemp)"
        trap 'rm -f "$hdr"' RETURN
        chmod 600 "$hdr" 2>/dev/null || true
        printf 'Authorization: Bearer %s\n' "$ACCESS_TOKEN" >"$hdr"
        if [ -n "$body" ]; then
          curl -sS -o "$out" -w '%%{http_code}' --max-time 60 -X "$method" \
            -H "@$hdr" -H "X-Goog-User-Project: $PROJECT" \
            -H "Content-Type: application/json" "$url" -d "$body" || echo 000
        else
          curl -sS -o "$out" -w '%%{http_code}' --max-time 60 -X "$method" \
            -H "@$hdr" -H "X-Goog-User-Project: $PROJECT" "$url" || echo 000
        fi
      }
      # 1) Inspect existing regional CMEK config so we never silently overwrite another workload's key.
      code="$(_call GET "$CMEK_URL")"
      existing=""
      if [ "$code" = "200" ]; then
        existing="$(python3 -c 'import json,sys; print(json.load(sys.stdin).get("kmsKeyName","").strip())' <"$out" 2>/dev/null || true)"
      fi
      kms_by_num="$${KMS_KEY/#projects\/$${PROJECT}\//projects/$${PROJECT_NUMBER}/}"
      if [ -n "$existing" ] && [ "$existing" != "$KMS_KEY" ] && [ "$existing" != "$kms_by_num" ]; then
        echo "warning: Cloud Scheduler in $REGION (project $PROJECT) already uses a different CMEK key ($existing); skipping overwrite with $KMS_KEY." >&2
        exit 0
      fi
      if [ -n "$existing" ]; then
        echo "Cloud Scheduler CMEK config ($REGION) already uses $existing"
        exit 0
      fi
      # 2) Configure regional CMEK with retries for Cloud KMS IAM propagation.
      payload="$(python3 -c 'import json,os; print(json.dumps({"kmsKeyName": os.environ["KMS_KEY"]}))')"
      code="000"
      for try in 1 2 3 4 5 6; do
        code="$(_call PATCH "$${CMEK_URL}?updateMask=kmsKeyName" "$payload")"
        case "$code" in
          2??) break ;;
          400|403|429|5??|000)
            if [ "$try" -lt 6 ]; then
              sleep 15
              continue
            fi ;;
          *) break ;;
        esac
      done
      case "$code" in
        2??)
          op_name="$(python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("name","") if not d.get("done", True) else "")' <"$out" 2>/dev/null || true)"
          if [ -n "$op_name" ] && [[ "$op_name" == *"/operations/"* ]]; then
            for poll in 1 2 3 4 5 6; do
              pcode="$(_call GET "https://cloudscheduler.googleapis.com/v1/$${op_name}")"
              if [ "$pcode" = "200" ]; then
                done_state="$(python3 -c 'import json,sys; d=json.load(sys.stdin); print("err" if d.get("error") else ("done" if d.get("done") else "wait"))' <"$out" 2>/dev/null || echo "wait")"
                [ "$done_state" = "done" ] && break
                if [ "$done_state" = "err" ]; then
                  echo "error: Cloud Scheduler CMEK config operation failed: $(head -c 400 "$out")" >&2
                  exit 1
                fi
              fi
              sleep 5
            done
          fi
          echo "Cloud Scheduler CMEK config ($REGION) -> $KMS_KEY" ;;
        *)
          echo "error: Cloud Scheduler cmekConfig PATCH failed (HTTP $code): $(head -c 400 "$out")" >&2
          exit 1 ;;
      esac
    EOT
  }

  depends_on = [
    google_project_service.apis,
    google_project_service_identity.cmek,
    google_kms_crypto_key_iam_member.cmek_hub_agents,
  ]
}

resource "google_cloud_scheduler_job" "enforcer_schedule" {
  count            = var.enforcement_schedule != "" ? 1 : 0
  name             = "${var.service_name}-enforce-schedule"
  project          = var.project_id
  region           = var.region
  description      = "Periodic safety net and period-reset spend cap enforcement"
  schedule         = var.enforcement_schedule
  time_zone        = var.workspace_timezone
  attempt_deadline = "180s"

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/${local.enforcer_job_ref}:run"
    body        = base64encode("{}")
    headers     = { "Content-Type" = "application/json" }
    oauth_token {
      service_account_email = google_service_account.api_sa.email
      scope                 = "https://www.googleapis.com/auth/cloud-platform"
    }
  }

  depends_on = [
    google_project_service.apis,
    google_cloud_run_v2_job_iam_member.api_job_executor,
    google_kms_crypto_key_iam_member.cmek_hub_agents,
    terraform_data.scheduler_cmek_config,
  ]
}

resource "google_cloud_scheduler_job" "pricing_sync" {
  count            = var.pricing_sync_schedule != "" ? 1 : 0
  name             = "${var.service_name}-pricing-sync"
  project          = var.project_id
  region           = var.region
  description      = "Daily official Cloud Billing Catalog token price & FX sync"
  schedule         = var.pricing_sync_schedule
  time_zone        = var.pricing_sync_time_zone
  attempt_deadline = "180s"

  http_target {
    http_method = "POST"
    uri         = "${local.run_url}/v1/internal/pricing/sync"
    body        = base64encode("{}")
    headers     = { "Content-Type" = "application/json" }
    oidc_token {
      service_account_email = google_service_account.api_sa.email
      audience              = local.primary_base_url
    }
  }

  depends_on = [
    google_project_service.apis,
    google_cloud_run_v2_service.api,
    google_cloud_run_v2_service_iam_member.runtime_invoker,
    google_kms_crypto_key_iam_member.cmek_hub_agents,
    terraform_data.scheduler_cmek_config,
  ]
}
