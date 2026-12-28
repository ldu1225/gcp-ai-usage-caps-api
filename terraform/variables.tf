variable "project_id" {
  type        = string
  description = "Primary GCP project ID hosting the API service."
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid standard GCP project ID (6-30 lowercase letters, digits, or hyphens, starting with a letter and ending with a letter or digit)."
  }
}

variable "region" {
  type        = string
  default     = "asia-northeast3"
  description = "Cloud Run and Cloud Scheduler region."
  validation {
    condition     = can(regex("^[a-z]+(-[a-z]+)+[0-9]{1,2}$", var.region))
    error_message = "region must be a valid GCP region name (for example asia-northeast3 or us-central1)."
  }
}

variable "service_name" {
  type        = string
  default     = "gcp-ai-usage-caps-api"
  description = "Cloud Run service name prefix."
  validation {
    condition     = can(regex("^[a-z]([-a-z0-9]{0,47}[a-z0-9])?$", var.service_name))
    error_message = "service_name must be lowercase letters, digits, and hyphens, start with a letter, end with a letter or digit, and be at most 49 characters."
  }
}

variable "container_image" {
  type        = string
  description = "Container image URI (e.g. asia-northeast3-docker.pkg.dev/PROJECT/repo/gcp-ai-usage-caps-api:latest)."
}

variable "api_service_account_id" {
  type    = string
  default = "ai-usage-caps-api"
}

variable "enforcer_service_account_id" {
  type    = string
  default = "ai-usage-caps-enforcer"
}

variable "managed_projects" {
  type        = list(string)
  default     = []
  description = "Managed (spoke) projects governed by the hub: each gets AI log sinks (BigQuery + Pub/Sub) and runtime/enforcer role bindings."
}

variable "linked_projects" {
  type        = list(string)
  default     = []
  description = "Deprecated alias of managed_projects (merged)."
}

variable "enable_cloudidentity_api" {
  type        = bool
  default     = false
  description = "Optional: enable cloudidentity.googleapis.com on the hub project (required only for GET /v1/groups/discover; matches DEF-D-21 optional handling in deploy.sh)."
}

variable "scan_all_projects" {
  type        = bool
  default     = null
  description = "Whether the API scans all accessible projects via CRM discovery. Defaults to false when scope_type='projects' and managed_projects is non-empty (preventing cross-BU IAM Deny probing/429s when grant_org_roles=true), otherwise true."
}

variable "enable_managed_apis" {
  type        = bool
  default     = true
  description = "Enable logging/iam/cloudresourcemanager/serviceusage/orgpolicy/cloudquotas/monitoring on every managed project."
}

variable "grant_managed_roles" {
  type        = bool
  default     = true
  description = "Grant least-privilege runtime/enforcer roles on every managed project (ignored when grant_scope_roles applies)."
}

variable "grant_scope_roles" {
  type        = bool
  default     = false
  description = "With scope_type folder/organization: grant the managed-project roles once on the folders/organization instead."
}

variable "scope_type" {
  type        = string
  default     = "projects"
  description = "Workspace project scope: projects | folder | organization."
  validation {
    condition     = contains(["projects", "folder", "organization"], var.scope_type)
    error_message = "scope_type must be one of: projects, folder, organization."
  }
}

variable "scope_ids" {
  type        = list(string)
  default     = []
  description = "Numeric folder or organization IDs when scope_type is folder or organization."
}

variable "audit_dataset_id" {
  type    = string
  default = "ge_analytics"
}

variable "audit_project_id" {
  type        = string
  default     = ""
  description = "Central audit dataset project (default: the hub project when central_dataset = true)."
}

variable "central_dataset" {
  type        = bool
  default     = true
  description = "ONE dataset (in audit_project_id or the hub) receives the sinks of every project; false = legacy per-project datasets."
}

variable "reuse_dataset" {
  type        = string
  default     = ""
  description = "Adopt an existing dataset \"PROJECT:DATASET\" (read with a data source; not created or managed)."
  validation {
    condition = var.reuse_dataset == "" || (
      can(regex("^[a-z][a-z0-9.:-]{4,99}:[A-Za-z0-9_]+$", var.reuse_dataset)) &&
      length(split(":", var.reuse_dataset)[length(split(":", var.reuse_dataset)) - 1]) <= 1024
    )
    error_message = "reuse_dataset must be PROJECT:DATASET."
  }
}

variable "enable_data_access_logs" {
  type        = bool
  default     = false
  description = "Enable Gemini Platform (aiplatform.googleapis.com) ADMIN_READ/DATA_READ/DATA_WRITE audit logs on the hub and every managed project."
}

variable "dataset_location" {
  type    = string
  default = ""
}

variable "create_audit_sink" {
  type    = bool
  default = true
}

variable "usage_source" {
  type        = string
  default     = "auto"
  description = "Usage log source: auto (BigQuery + Cloud Logging tail), bigquery, or logging (No-BigQuery mode; skips BigQuery API, dataset, sinks and roles; caveats: Gemini Enterprise per-user counts unavailable, history limited to Cloud Logging retention, >15 projects unsupported)."
  validation {
    condition     = contains(["auto", "bigquery", "logging"], var.usage_source)
    error_message = "usage_source must be one of: auto, bigquery, logging."
  }
}

variable "quota_project_id" {
  type    = string
  default = ""
}

variable "billing_account_id" {
  type        = string
  default     = ""
  description = "Billing account ID (XXXXXX-XXXXXX-XXXXXX) for project-level Google Cloud Spend Caps."
}

variable "settings_bucket_name" {
  type    = string
  default = ""
}

variable "workspace_timezone" {
  type    = string
  default = "Asia/Seoul"
}

variable "public_base_url" {
  type        = string
  default     = ""
  description = "Public base URL (or comma-separated dual Cloud Run URLs) for OIDC token audience validation (defaults to Cloud Run URL)."
}

variable "oidc_allowed_service_accounts" {
  type        = list(string)
  default     = []
  description = "External GCP service accounts permitted to call the API with OIDC Bearer tokens."
}

variable "oidc_internal_service_accounts" {
  type        = list(string)
  default     = []
  description = "Additional GCP service accounts allowed to call /v1/internal/* (e.g. custom Pub/Sub push or Cloud Scheduler SAs)."
}

variable "grant_billing_roles" {
  type        = bool
  default     = false
  description = "Grant roles/billing.costsManager on billing_account_id to the API runtime SA (requires roles/billing.admin on the billing account; needed for project hard spend caps)."
}

variable "bootstrap_admin_key_secret" {
  type        = string
  default     = ""
  description = "Existing Secret Manager secret holding BOOTSTRAP_ADMIN_KEY. Empty (default): a key is generated and stored in <service_name>-bootstrap-key."
}

variable "allow_unauthenticated_edge" {
  type        = bool
  default     = true
  description = "Allow external HTTPS portal calls to reach Cloud Run (the API enforces Bearer API Key / OIDC auth)."
}

variable "ingress" {
  type        = string
  default     = "INGRESS_TRAFFIC_ALL"
  description = "Cloud Run ingress setting (INGRESS_TRAFFIC_ALL, INGRESS_TRAFFIC_INTERNAL_ONLY, or INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER). Security requirement: raising trusted_proxy_hops / TRUSTED_PROXY_HOPS >= 2 MUST restrict ingress to INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER (or INGRESS_TRAFFIC_INTERNAL_ONLY) so direct *.run.app clients cannot spoof X-Forwarded-For."
  validation {
    condition     = contains(["INGRESS_TRAFFIC_ALL", "INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"], var.ingress)
    error_message = "ingress must be one of: INGRESS_TRAFFIC_ALL, INGRESS_TRAFFIC_INTERNAL_ONLY, INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER."
  }
}

variable "trusted_proxy_hops" {
  type        = number
  default     = 1
  description = "Number of trusted reverse-proxy hops appended to X-Forwarded-For (TRUSTED_PROXY_HOPS, 1..10; 1 = Cloud Run GFE only, 2 = External HTTPS Load Balancer + GFE). Raising trusted_proxy_hops >= 2 requires setting ingress = \"INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER\" (enforced by precondition) so direct *.run.app callers cannot spoof X-Forwarded-For to bypass per-IP rate limits."
  validation {
    condition     = var.trusted_proxy_hops >= 1 && var.trusted_proxy_hops <= 10 && floor(var.trusted_proxy_hops) == var.trusted_proxy_hops
    error_message = "trusted_proxy_hops must be an integer between 1 and 10."
  }
}

variable "deletion_protection" {
  type        = bool
  default     = false
  description = "Prevent Terraform from destroying the Cloud Run API service and Enforcer Job. Defaults to false so terraform destroy succeeds."
}

variable "min_instances" {
  type    = number
  default = 0
}

variable "max_instances" {
  type        = number
  default     = 5
  description = "Maximum Cloud Run API service instances (default 5). With real-time per-user RPM/TPM rules active on 1 vCPU / 1Gi, up to 20 saturated instances run comfortably within the 1.2s flush cadence (~0.20s CPU, +32.5 MiB); per-flush peer shard reads cap at 64 (scheduled Enforcer Job reads up to 200)."
}

variable "cpu" {
  type    = string
  default = "1"
}

variable "memory" {
  type        = string
  default     = "1Gi"
  description = "Memory limit for both the Cloud Run API service and the Enforcer Job (default 1Gi; use 2Gi for ~1M-row single-project concentration or heavy unmapped-UID workloads)."
}

variable "enforcement_backend" {
  type    = string
  default = "iam_deny"
  validation {
    condition     = contains(["iam_deny", "notify_only"], var.enforcement_backend)
    error_message = "enforcement_backend must be one of: iam_deny, notify_only."
  }
}

variable "enforcement_mode" {
  type    = string
  default = "manual"
  validation {
    condition     = contains(["manual", "auto"], var.enforcement_mode)
    error_message = "enforcement_mode must be one of: manual, auto."
  }
}

variable "deny_attachment" {
  type    = string
  default = "projects"
  validation {
    condition     = contains(["projects", "scope", "auto"], var.deny_attachment)
    error_message = "deny_attachment must be one of: projects, scope, auto."
  }
}

variable "deny_policy_id" {
  type        = string
  default     = "gcp-ai-caps-managed"
  description = "Base IAM Deny v2 policy ID (prefix gcp-ai-caps-, max 59 chars to leave room for -s<N> shards, not gcp-ai-caps-project-cap)."
  validation {
    condition     = can(regex("^gcp-ai-caps-[a-z0-9]([a-z0-9-]{0,45}[a-z0-9])?$", var.deny_policy_id)) && var.deny_policy_id != "gcp-ai-caps-project-cap"
    error_message = "deny_policy_id must start with 'gcp-ai-caps-', be at most 59 characters, and not equal 'gcp-ai-caps-project-cap'."
  }
}

variable "deny_overflow" {
  type        = bool
  default     = true
  description = "Enable tag-conditioned overflow to folders/organization (and downward in scope/auto mode) beyond 2,500 principals or ~300 KiB per resource."
}

variable "deny_overflow_tag_key" {
  type        = string
  default     = ""
  description = "Optional custom namespaced tag key (<org_id>/<short_name>) for overflow deny conditions. Defaults to <organization_id>/gcp-ai-caps."
  validation {
    condition     = var.deny_overflow_tag_key == "" || can(regex("^[0-9]{1,30}/[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$", var.deny_overflow_tag_key))
    error_message = "deny_overflow_tag_key must be empty or '<numeric_org_id>/<tag_short_name>'."
  }
}

variable "deny_shard_principals" {
  type        = number
  default     = 400
  description = "Target max principals per IAM Deny policy shard (25..2500)."
  validation {
    condition     = var.deny_shard_principals >= 25 && var.deny_shard_principals <= 2500
    error_message = "deny_shard_principals must be between 25 and 2500."
  }
}

variable "deny_shard_bytes" {
  type        = number
  default     = 45000
  description = "Target max estimated JSON bytes per IAM Deny policy shard (8000..250000)."
  validation {
    condition     = var.deny_shard_bytes >= 8000 && var.deny_shard_bytes <= 250000
    error_message = "deny_shard_bytes must be between 8000 and 250000."
  }
}

variable "deny_resource_bytes" {
  type        = number
  default     = 280000
  description = "Proactive total serialized byte budget across all deny policies on one resource (50000..350000, below GCP's ~300 KiB limit)."
  validation {
    condition     = var.deny_resource_bytes >= 50000 && var.deny_resource_bytes <= 350000
    error_message = "deny_resource_bytes must be between 50000 and 350000."
  }
}

variable "deny_capacity_reserve" {
  type        = number
  default     = 0
  description = "Optional principals reserved per resource for non-managed/foreign deny policies (0..2500)."
  validation {
    condition     = var.deny_capacity_reserve >= 0 && var.deny_capacity_reserve <= 2500
    error_message = "deny_capacity_reserve must be between 0 and 2500."
  }
}

variable "create_deny_overflow_tag_key" {
  type        = bool
  default     = true
  description = "Create the org-wide deny overflow TagKey. Set false when the tag key already exists in the organization (avoids 409 ALREADY_EXISTS and prevents destroy from deleting a shared org tag key)."
}

variable "existing_deny_overflow_tag_key" {
  type        = string
  default     = ""
  description = "Optional existing TagKey resource name ('tagKeys/<id>') or numeric ID when create_deny_overflow_tag_key = false. If empty, looked up by short name via data.google_tags_tag_key."
  validation {
    condition     = var.existing_deny_overflow_tag_key == "" || can(regex("^(tagKeys/)?[0-9]+$", var.existing_deny_overflow_tag_key))
    error_message = "existing_deny_overflow_tag_key must be empty, a numeric ID, or 'tagKeys/<numeric_id>'."
  }
}

variable "create_tag_binder_role" {
  type        = bool
  default     = true
  description = "Create the org-level custom role gcpAiCapsTagBinder. Set false if the role already exists in the organization."
}

variable "organization_id" {
  type        = string
  default     = ""
  description = "Numeric GCP organization ID (required for org-level IAM Deny Admin/Reviewer grants)."
}

variable "grant_org_roles" {
  type        = bool
  default     = false
  description = "Grant organization-only roles: Deny Admin (enforcer) and Deny Reviewer (API). Organization Policy Administrator is separately opt-in via grant_org_policy_admin."
}

variable "grant_org_policy_admin" {
  type        = bool
  default     = false
  description = "Opt-in (default false): when grant_org_roles = true, also grant organization-wide roles/orgpolicy.policyAdmin to the API runtime SA (required only for managing constraints/vertexai.allowedModels via the API)."
}

variable "enable_quota_writes" {
  type        = bool
  default     = false
  description = "Opt-in (default false): grant roles/cloudquotas.admin instead of roles/cloudquotas.viewer on the hub and managed projects (required only for quota adjustment writes via /v1/quotas)."
}

variable "vpc_network" {
  type        = string
  default     = ""
  description = "Direct VPC egress network for Cloud Run (required when run.allowedVPCEgress is enforced)."
}

variable "vpc_subnet" {
  type        = string
  default     = ""
  description = "Subnet (same region, Private Google Access on) for Direct VPC egress."
}

variable "vpc_egress" {
  type        = string
  default     = "all-traffic"
  description = "all-traffic | private-ranges-only"
  validation {
    condition     = contains(["all-traffic", "private-ranges-only"], var.vpc_egress)
    error_message = "vpc_egress must be all-traffic or private-ranges-only."
  }
}

variable "no_invoker_iam_check" {
  type        = bool
  default     = false
  description = "Disable the Cloud Run invoker IAM check instead of granting allUsers (domain restricted sharing)."
}

variable "invoker_members" {
  type        = list(string)
  default     = []
  description = "Additional IAM members granted roles/run.invoker on the Caps API Cloud Run service (e.g. serviceAccount:portal@proj.iam.gserviceaccount.com). Do not pass allUsers or allAuthenticatedUsers here; public edge access is controlled by allow_unauthenticated_edge / no_invoker_iam_check."
  validation {
    condition = alltrue([
      for m in var.invoker_members :
      m != "allUsers" && m != "allAuthenticatedUsers" && (
        can(regex("^(user|serviceAccount|group):[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$", m)) ||
        can(regex("^domain:[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$", m)) ||
        can(regex("^(principal|principalSet)://[A-Za-z0-9._:/@%+-]+$", m))
      )
    ])
    error_message = "invoker_members entries must be valid IAM members (user:..., serviceAccount:..., group:..., domain:..., principal://..., or principalSet://...) and cannot be allUsers or allAuthenticatedUsers."
  }
}

variable "binary_authorization_policy" {
  type        = string
  default     = ""
  description = "Binary Authorization policy name required by run.allowedBinaryAuthorizationPolicies (e.g. default)."
}

variable "quota_contact_email" {
  type        = string
  default     = ""
  description = "Contact email for Cloud Quotas increase requests (QuotaPreference)."
}

variable "model_violation_action" {
  type        = string
  default     = "notify"
  description = "Model-rule violation action ceiling: notify (default, safe) or block_service (opt-in IAM Deny blocks)."
  validation {
    condition     = contains(["notify", "block_service"], var.model_violation_action)
    error_message = "model_violation_action must be one of: notify, block_service."
  }
}

variable "kms_key" {
  type        = string
  default     = ""
  description = "Optional regional Cloud KMS crypto key resource name (projects/P/locations/L/keyRings/R/cryptoKeys/K) for CMEK encryption of the GCS state bucket, bootstrap secret, Pub/Sub topic, Cloud Run service/job, and (unless dataset_kms_key is set) BigQuery dataset."
  validation {
    condition     = var.kms_key == "" || can(regex("^projects/[a-z][a-z0-9.:-]{4,99}/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+$", var.kms_key))
    error_message = "kms_key must be empty or projects/P/locations/L/keyRings/R/cryptoKeys/K."
  }
}

variable "dataset_kms_key" {
  type        = string
  default     = ""
  description = "Optional Cloud KMS crypto key resource name for the BigQuery audit dataset when dataset_location differs from region (defaults to kms_key)."
  validation {
    condition     = var.dataset_kms_key == "" || can(regex("^projects/[a-z][a-z0-9.:-]{4,99}/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+$", var.dataset_kms_key))
    error_message = "dataset_kms_key must be empty or projects/P/locations/L/keyRings/R/cryptoKeys/K."
  }
}

variable "manage_kms_iam" {
  type        = bool
  default     = true
  description = "When kms_key (or dataset_kms_key) is set, create the Google-managed service identities and grant roles/cloudkms.cryptoKeyEncrypterDecrypter to the GCS, BigQuery, Secret Manager, Artifact Registry, Pub/Sub, Cloud Run, and Cloud Scheduler service agents. Set false when a central KMS administrator pre-grants the key(s)."
}

variable "manage_scheduler_cmek" {
  type        = bool
  default     = true
  description = "When kms_key is set, configure Cloud Scheduler's regional CMEK setting for var.region via the Cloud Scheduler cmekConfig REST API (equivalent to `gcloud scheduler cmek-config update`). Preserves an existing different regional CMEK key without overwriting it. Set false if a central KMS/platform team manages Cloud Scheduler regional CMEK separately."
}

variable "model_publishers" {
  type        = list(string)
  default     = []
  description = "Optional MODEL_PUBLISHERS list scanned for the live Model Garden catalog (empty = application default)."
}

variable "long_context_threshold_tokens" {
  type        = number
  default     = null
  description = "Optional LONG_CONTEXT_THRESHOLD_TOKENS override (>= 1000; null = application default 200000)."
  validation {
    condition     = var.long_context_threshold_tokens == null ? true : var.long_context_threshold_tokens >= 1000
    error_message = "long_context_threshold_tokens must be null or at least 1000."
  }
}

variable "provisioned_throughput_cost" {
  type        = string
  default     = ""
  description = "Optional PROVISIONED_THROUGHPUT_COST: on_demand | zero (empty = application default)."
  validation {
    condition     = contains(["", "on_demand", "zero"], var.provisioned_throughput_cost)
    error_message = "provisioned_throughput_cost must be empty, on_demand, or zero."
  }
}

variable "realtime_enforcement" {
  type    = bool
  default = true
}

variable "spend_caps_enabled" {
  type    = bool
  default = false
}

variable "cap_currency" {
  type    = string
  default = "USD"
}

variable "enforcement_schedule" {
  type    = string
  default = "*/5 * * * *"
}

variable "pricing_sync_schedule" {
  type        = string
  default     = "17 3 * * *"
  description = "Cron schedule for the daily official SKU pricing sync (matches scripts/lib/common.sh default)."
}

variable "pricing_sync_time_zone" {
  type        = string
  default     = "Etc/UTC"
  description = "Time zone for the daily pricing sync scheduler job (matches scripts/lib/common.sh default)."
}

# v1.2 -------------------------------------------------------------------------------------------------------------
# Costs = log token counts x official Cloud Billing Catalog SKU prices (no Cloud Billing export variables anymore).

variable "enable_vertex_inference_logging" {
  type        = bool
  default     = true
  description = "Enable Gemini Platform inference request metadata logging (aiplatform.googleapis.com/inference_request, the per-request Gemini Platform token source) on the hub and every managed project. No native Terraform resource exists (hashicorp/terraform-provider-google#30642), so a terraform_data local-exec calls the v1beta1 setPublisherModelConfig REST method with curl (needs bash + curl where terraform runs, and aiplatform.endpoints.setPublisherModelConfig for the Terraform identity). Cloud Logging ingestion/storage pricing applies to the entries."
}

variable "vertex_logging_endpoint" {
  type        = string
  default     = "https://aiplatform.googleapis.com/v1beta1"
  description = "v1beta1 Gemini Platform endpoint used to enable inference request metadata logging (https://[REGION-]aiplatform.googleapis.com/v1beta1 or a Private Service Connect aiplatform-*.p.googleapis.com endpoint)."
  validation {
    condition     = can(regex("^https://([a-z0-9]+(-[a-z0-9]+)*-)?aiplatform(-[a-z0-9]+(-[a-z0-9]+)*\\.p)?\\.googleapis\\.com(:443)?/v1beta1$", var.vertex_logging_endpoint))
    error_message = "vertex_logging_endpoint must be https://[REGION-]aiplatform.googleapis.com/v1beta1 (or a Private Service Connect aiplatform-*.p.googleapis.com endpoint, optional :443)."
  }
}

variable "create_vertex_logging_reader_role" {
  type        = bool
  default     = true
  description = "Create the one-permission custom role gcpAiCapsVertexLoggingReader (aiplatform.endpoints.fetchPublisherModelConfig) in the hub and every managed project and grant it to the runtime service account (readiness + GET /v1/projects/{p}/vertex-logging). Import existing roles created by scripts/deploy.sh instead of recreating them."
}

variable "create_discovery_engine_config_role" {
  type        = bool
  default     = true
  description = "Create the minimal custom role gcpAiCapsDiscoveryEngineConfig (discoveryengine.engines.get, discoveryengine.engines.list, discoveryengine.engines.update, discoveryengine.devToolsConfigs.get) in the hub and every managed project instead of granting broad roles/discoveryengine.editor."
}

variable "cap_scope" {
  type        = string
  default     = ""
  description = "Optional CAP_SCOPE: total | per_project (empty = application default)."
  validation {
    condition     = contains(["", "total", "per_project"], var.cap_scope)
    error_message = "cap_scope must be empty, total or per_project."
  }
}

variable "vertex_user_header_label" {
  type        = string
  default     = ""
  description = "Optional VERTEX_USER_HEADER_LABEL: custom request header label carrying the end user in Gemini Platform inference request logs."
}

variable "metered_surfaces" {
  type        = list(string)
  default     = []
  description = "Optional METERED_SURFACES (e.g. [\"antigravity\", \"gemini_platform\", \"gemini_enterprise\"]); empty = application default."
}

variable "model_violation_block_scope" {
  type        = string
  default     = ""
  description = "Optional MODEL_VIOLATION_BLOCK_SCOPE: project | all (empty = application default)."
  validation {
    condition     = contains(["", "project", "all"], var.model_violation_block_scope)
    error_message = "model_violation_block_scope must be empty, project or all."
  }
}

variable "service_account_subjects" {
  type        = bool
  default     = false
  description = "Treat service accounts as policy subjects (usage attribution from the inference log principal, caps, rules, IAM Deny). The hub runtime and enforcer service accounts and Google-managed service agents are never blocked."
}

variable "service_account_caps" {
  type        = string
  default     = "explicit_only"
  description = "What default caps do to service accounts: explicit_only (alert only; a block needs a rule, group or manual block that names the account and was confirmed) or inherit (default caps block them like people). A value saved through PUT /v1/caps/policy wins."

  validation {
    condition     = contains(["explicit_only", "inherit"], var.service_account_caps)
    error_message = "service_account_caps must be explicit_only or inherit."
  }
}

variable "block_batch_prediction" {
  type        = bool
  default     = null
  description = "Whether a block on Gemini Platform also denies creating batch prediction jobs (aiplatform.googleapis.com/batchPredictionJobs.create). null: on for a new installation, unchanged for an upgraded one. A value saved through PUT /v1/caps/policy wins."
}

variable "bigquery_max_bytes_billed" {
  type        = number
  default     = null
  description = "Optional BIGQUERY_MAX_BYTES_BILLED per-query BigQuery scan guardrail in bytes (>= 10000000; null = application default 20000000000 = 20 GB). Applied to both the Cloud Run API service and the Enforcer Job."
  validation {
    condition     = var.bigquery_max_bytes_billed == null ? true : (var.bigquery_max_bytes_billed >= 10000000 && floor(var.bigquery_max_bytes_billed) == var.bigquery_max_bytes_billed)
    error_message = "bigquery_max_bytes_billed must be null or an integer >= 10000000 (10 MB)."
  }
}

variable "bigquery_interactive_timeout_seconds" {
  type        = number
  default     = null
  description = "Optional BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS per-query BigQuery timeout for interactive API requests (5..120 seconds; null = application default, overridden per request when caller sends X-Caps-Timeout-Seconds)."
  validation {
    condition     = var.bigquery_interactive_timeout_seconds == null ? true : (var.bigquery_interactive_timeout_seconds >= 5 && var.bigquery_interactive_timeout_seconds <= 120 && floor(var.bigquery_interactive_timeout_seconds) == var.bigquery_interactive_timeout_seconds)
    error_message = "bigquery_interactive_timeout_seconds must be null or an integer between 5 and 120."
  }
}

variable "bigquery_job_timeout_seconds" {
  type        = number
  default     = null
  description = "Optional BIGQUERY_JOB_TIMEOUT_SECONDS per-query BigQuery timeout for the Cloud Run Enforcer Job (5..300 seconds; null = application default 60)."
  validation {
    condition     = var.bigquery_job_timeout_seconds == null ? true : (var.bigquery_job_timeout_seconds >= 5 && var.bigquery_job_timeout_seconds <= 300 && floor(var.bigquery_job_timeout_seconds) == var.bigquery_job_timeout_seconds)
    error_message = "bigquery_job_timeout_seconds must be null or an integer between 5 and 300."
  }
}

variable "state_bucket_force_destroy" {
  type        = bool
  default     = false
  description = "Allow Terraform destroy to delete the GCS state bucket even when it contains policy/cap/key state objects. Keep false in production to protect governance state; set true only for ephemeral, PoC, or test environments."
}
