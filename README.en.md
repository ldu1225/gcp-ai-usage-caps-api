<p align="center">
  <img src="docs/assets/banner.svg" alt="GCP AI Usage &amp; Spend Caps API" width="100%">
</p>

<p align="center">
  <a href="openapi.yaml"><img alt="OpenAPI 3.1" src="https://img.shields.io/badge/OpenAPI-3.1-0B1F3A"></a>
  <img alt="API 1.12.2" src="https://img.shields.io/badge/API-1.12.2-1A73E8">
  <img alt="Python 3.12" src="https://img.shields.io/badge/Python-3.12-0B1F3A">
  <img alt="Cloud Run" src="https://img.shields.io/badge/runtime-Cloud%20Run-1A73E8">
  <img alt="Terraform" src="https://img.shields.io/badge/IaC-Terraform-0B1F3A">
  <img alt="Tests" src="https://img.shields.io/badge/tests-offline-34A853">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-0B1F3A">
</p>

<p align="center"><a href="README.md">한국어</a> | <b>English</b></p>

# GCP AI Usage & Spend Caps API

**GCP AI Usage & Spend Caps API** is a headless, machine-to-machine admin API that **measures, caps and enforces** the use of Google Cloud **Antigravity**, **Gemini Platform** and **Gemini Enterprise** **per user, per group and per project**. Install it once in a **hub (main) project** and it governs every managed project; an existing enterprise AI portal only needs REST calls and a webhook receiver to govern Google Cloud AI the same way it governs other AI services. Cost is computed from token counts in logs multiplied by official SKU prices, so no billing data access is required, and blocks are enforced with IAM Deny v2 so they cannot be bypassed.

> [!TIP]
> **New here?** The [quickstart guide](docs/quickstart.md) (Korean, with an English summary) walks through choosing the hub project, prerequisites, the install and connecting the internal dashboard ([`ai-control-plane`](https://github.com/ldu1225/ai-control-plane)), the customer console ([`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console)) or your own portal.

> [!IMPORTANT]
> **Cost = token counts from logs x official Cloud Billing Catalog SKU prices.** The Cloud Billing export to BigQuery is NOT used and NOT required. Amounts are list-price (or contract-price) estimates; credits, committed-use discounts and taxes are excluded. See [Cost methodology](docs/cost-methodology.md).

> [!TIP]
> **Key differentiator — 100% proxy-free metering, user attribution and non-bypassable blocking for direct Gemini Platform API calls (`vertexai=True` / `aiplatform.googleapis.com`).**
> Every Gemini (`generateContent` / `streamGenerateContent`) and partner Claude (`rawPredict` / `streamRawPredict`) call made via `google-genai` SDK (`vertexai=True`), REST, or an internal AI portal using **OAuth / ADC (personal Google accounts or service accounts)** is metered from Cloud Logging (`inference_request`) and enforced with **IAM Deny v2 (`HTTP 403`)** per user, per group, and per project — no gateway proxy required. By contrast, AI Studio API keys (`vertexai=False`, `generativelanguage.googleapis.com`) and Express Mode / standard API keys carry no per-user IAM identity and cannot be attributed or blocked per person; see the full matrix and bypass-prevention guardrail in [7. Gemini Platform API Call Modes: Logging, Attribution & Blocking](#7-gemini-platform-api-call-modes-logging-attribution--blocking).

> [!NOTE]
> **There is no built-in model list.** The catalog is live Model Garden plus models actually observed in logs. Notations such as `<model-id>` and `<publisher>/*` in this document are placeholders; always use the IDs returned by `GET /v1/models`.

---

## Table of contents

1. [Key capabilities](#1-key-capabilities)
2. [Architecture](#2-architecture)
3. [How enforcement actually works](#3-how-enforcement-actually-works)
4. [Groups](#4-groups)
5. [Multi-project users](#5-multi-project-users)
6. [Cost methodology](#6-cost-methodology)
7. [Gemini Platform API call modes: logging, attribution & blocking](#7-gemini-platform-api-call-modes-logging-attribution--blocking)
8. [Model governance](#8-model-governance)
9. [Rate limits and quotas](#9-rate-limits-and-quotas)
10. [Webhooks](#10-webhooks)
11. [Environment preflight](#11-environment-preflight)
12. [Installation (one-click, Terraform)](#12-installation-one-click-terraform)
13. [API quick start (curl, Python)](#13-api-quick-start-curl-python)
14. [Full endpoint reference](#14-full-endpoint-reference)
15. [Authentication and scopes](#15-authentication-and-scopes)
16. [Differences from typical AI vendor admin APIs](#16-differences-from-typical-ai-vendor-admin-apis)
17. [Limitations](#17-limitations)
18. [Development and tests](#18-development-and-tests)
19. [Documentation](#19-documentation)

---

## 1. Key capabilities

| Area | Capabilities | What the portal gets |
|---|---|---|
| **Usage and cost** | Requests, input / output / cached / thinking tokens and estimated cost per user, group, project, model and traffic tier; monthly chargeback; unattributed usage reported separately | Per-user usage reports and departmental cost allocation |
| **Spend caps** | User caps, **group caps (shared pool or per member)**, global policy, project hard caps. Cost, tokens or requests; total or per project; automatic period reset | Automatic suspension on overspend (only in the over-cap project) |
| **Block / unblock** | User and group blocks via IAM Deny v2, per service (`antigravity`, `gemini_platform`, `gemini_enterprise`) and per project, optional expiry | Immediate, non-bypassable blocking during incidents |
| **Model governance** | Dynamic model catalog (Model Garden plus observed models), allow / deny per project, folder or organization (Org Policy `vertexai.allowedModels`), Gemini Enterprise app model settings | Policies such as "this team may only use Google models" |
| **User and group model rules** | Allow / deny lists, per-model RPM, TPM, token and cost limits. **Notify-only by default** (`MODEL_VIOLATION_ACTION=notify`) | Webhook on violation; blocked in the affected project only when `block_service` is explicitly enabled |
| **Rate limits and quotas** | RPM / TPM limits, usage and headroom per model and region, decreases, **quota increase requests submitted via API** with status tracking | Quota shortages handled from the portal |
| **Environment preflight** | VPC-SC, Org Policy, enabled APIs, reuse of existing BigQuery datasets and log sinks, presence of Gemini Enterprise apps, IAM, Deny capacity and more | Safe installation in any customer environment |
| **Multi-project hub** | One hub governs a project list, a folder or an organization; users and projects are N:M | Central operations with per-project limits |
| **Groups** | Policy subjects with the same capabilities as users, Google Group sync, exclusions, priority | Policies that follow the org chart |
| **Webhooks** | 33 event types, HMAC-SHA256 signed, exponential-backoff retries, circuit breaker, persistent DLQ & replay, 4 formats (`generic`/`slack`/`google_chat`/`teams`), `PATCH` secret rotation & `/test` | Portal & chat notifications plus failure-recovery workflows |
| **Audit** | Every API call, block and policy change is audited | Compliance evidence |

**Design principles**

* **Hub-and-spoke**: one main project governs every managed project.
* **Log-based, no billing export**: usage from Cloud Logging, prices from the public Cloud Billing Catalog API.
* **Nothing hardcoded**: model lists, model families and prices are learned from Model Garden, logs and the SKU catalog.
* **Respect existing infrastructure**: existing BigQuery datasets and log sinks are adopted; only missing pieces are created.
* **Safety first**: dry runs, impact previews, lockout prevention, etag concurrency control, safety gates G1-G7, change budgets.
* **Lightweight**: standard-library Python, no UI.

## 2. Architecture

<p align="center"><img src="docs/assets/architecture.svg" alt="Hub-and-spoke architecture: Cloud Run API in the hub project, logs from managed projects, aggregated sink, BigQuery, Pub/Sub, IAM Deny v2" width="100%"></p>

| Component | Location | Role |
|---|---|---|
| Cloud Run API | Hub | REST `/v1`, authentication and scopes, usage queries, policy management, real-time event intake (`/v1/internal/usage-event`) |
| Enforcer (Cloud Run Job) | Hub | Cap evaluation, safety gates, IAM Deny updates, period-reset restores, hourly Google Group sync |
| Cloud Scheduler | Hub | 5-minute enforcement safety net, daily price sync (OIDC) |
| Pub/Sub | Hub | Pushes inference logs from the aggregated sink to the API within seconds |
| BigQuery | Hub | Central dataset of managed-project logs (history) |
| Cloud Storage | Hub | State store (caps, groups, rules, audit, API key hashes) |
| Secret Manager | Hub | Bootstrap admin API key |
| Aggregated log sink | Project, folder or organization | Routes Antigravity, Gemini Platform (`aiplatform.googleapis.com/inference_request`, Data Access audit logs) and Gemini Enterprise logs to the hub |
| Cloud Billing Catalog API | Google | Official SKU list prices (daily). **Billing Export is not used** |
| IAM Deny v2 | Project, folder or organization | Enforcement through one managed deny policy per attachment point |
| Org Policy | Project, folder or organization | Model allow / deny with `vertexai.allowedModels` |
| Cloud Quotas API | Managed projects | Limit queries, decreases and increase requests |
| Cloud Identity | Google Workspace / Cloud Identity | Google Group membership sync |
| Webhooks | Customer portal | HMAC-SHA256 signed event delivery |

See [docs/architecture.md](docs/architecture.md) for components and data flows, and [docs/multi-project-deployment.md](docs/multi-project-deployment.md) for multi-project installation.

## 3. How enforcement actually works

<p align="center"><img src="docs/assets/enforcement-flow.svg" alt="Enforcement flow: inference log, detection, pricing, policy resolution, safety gates, IAM Deny v2, 403, restore at period reset" width="100%"></p>

1. **Log-based detection**: every inference request is logged in the managed project's Cloud Logging; the aggregated sink forwards it to Pub/Sub in the hub (seconds) and to BigQuery. If Pub/Sub is interrupted, Cloud Scheduler re-evaluates everything **every 5 minutes** (safety net).
2. **Pricing**: token counts x official Cloud Billing Catalog SKU prices (input, output, cache, long context, traffic tiers). **The Cloud Billing export is not used.**
3. **Policy resolution**: the effective rule is determined per person: user rule > group rule (by priority) > global policy. Group shared pools are evaluated **in addition** to personal caps ([section 4](#4-groups)).
4. **Safety gates G1-G7**: deny policies readable, decidable usage data, telemetry health, change budget, Deny capacity, surge guard. If any gate signals risk, automatic blocking is halted or deferred.
5. **IAM Deny v2 write**: the user principal is added to one managed deny policy per attachment point (managed project, or folder / organization). If only one project is over its cap, only that project is affected.
6. **Propagation and 403**: IAM Deny typically propagates within **1-2 minutes**; subsequent requests on that service and project receive 403. In-flight requests complete.
7. **Notifications**: `cap.threshold_reached` / `cap.exceeded` at 80% / 100% (`group.cap_*` for group pools), `user.blocked` / `group.blocked` on block.
8. **Automatic restore**: at the next period reset (daily / weekly / monthly) deny entries are removed automatically and `user.unblocked` is sent. Manual blocks and suspensions for other reasons are kept.
9. **Lifting takes time too**: after an unblock (manual, group, raised cap) access usually returns within 1-2 minutes, at most ~5 minutes. Meanwhile the status API reports `enforcement_status: "restoring"` with `restore_propagation.expected_effective_by` / `max_effective_by`, so portals should show "unblock propagating (up to 5 min)" rather than "unblocked". Deny entries no record justifies (orphans left by concurrent runs) are removed by the next enforcement run, which reads every managed attachment point ([docs/enforcement-logic.md §3.4-3.5](docs/enforcement-logic.md)).

With `enforcement_mode: auto` users are suspended immediately; with `manual` only a review plan (`plan`) and notifications are produced. See [docs/enforcement-logic.md](docs/enforcement-logic.md).

### 3.1 Large-scale blocking (more than 2,500 people in one project, 1.8.0)

A single Google Cloud deny policy hits its size limit at roughly 500-850 principals, and one resource holds at most 2,500 principals across all deny policies (fixed quota, measured live). The engine handles this automatically; there is nothing for the customer to configure.

| Situation | Engine behavior |
|---|---|
| Hundreds of people on one attachment point | Splits the policy into shards (`gcp-ai-caps-managed`, `-s1` ...). One person's rules stay in one shard so they are not double counted |
| More than 2,500 people in one project (e.g. 2,502 of 5,000 over cap) | 2,500 are written on the project; the rest go to the parent folder or organization with the condition `resource.matchTag('<org>/gcp-ai-caps', '<project>')`, so they are blocked **only in that project**. Other projects are unaffected |
| Organization-wide blocking (`DENY_ATTACHMENT=auto`, organization attachment) beyond 2,500 | 2,500 on the organization; the rest on the folders below (project tag condition) and on the managed project resources themselves (no condition), so they stay blocked in every managed project |
| The same person overflows from several projects | One rule with an OR condition, using a single ancestor slot |
| Customer-owned deny policies already exist on the resource | Learned from the usage reported by IAM `QUOTA_EXCEEDED` and excluded from capacity |
| Moving between hosts (e.g. overflow back to the project) | Writes the new location first, then deletes the old one (no blocking gap) |

Capacity is 2,500 per project plus 2,500 per ancestor (folder, organization). With organization attachment it is 2,500 on the organization plus the weakest path below it (2,500 per folder, 2,500 per project): 7,500 when every project is in a folder, 5,000 when projects sit directly under the organization. Beyond that is the limit of the Google Cloud resource hierarchy itself. Check it via `enforcement_capacity` in `GET /v1/caps/policy`. The organization tag key `gcp-ai-caps` and the Enforcer's tag permissions are created by the `--grant-org-roles` install (Terraform does the same). For bulk changes the installer requests raising the IAM policy API quota (default 10 per minute) to 120 per minute.

## 4. Groups

Groups are first-class policy subjects with **the same capabilities as users** (spend caps, blocks, model rules, exceptions, usage roll-up). A group's **effective members** = explicit `members` + (optionally) members synced from a Google Group - `excluded` people.

<p align="center"><img src="docs/assets/policy-resolution.svg" alt="Policy resolution order: user rule, group rules by priority, global policy. Exclusions, user-level allow, shared pools" width="100%"></p>

### 4.1 Semantics

| Topic | Behavior |
|---|---|
| **Resolution order** | User rule > group rule (lowest `priority` first, then group id) > global policy / default rule |
| **Priority** | `priority` 0-100000, default 100, **lower wins**. A person in several groups follows the first group that has a rule |
| **Exclusions (exceptions)** | People listed in `excluded` are removed from the group's effective members; the group policy never applies to them |
| **User-level allow** | A user `type=allow` rule overrides group blocks and shared-pool suspensions |
| **Per-member caps** (`pool=per_member`, default) | Each member inherits the group cap like a personal rule (when they have no user rule) |
| **Shared pool** (`pool=shared`) | One cap on the pooled usage of all effective members, evaluated **in addition** to each member's own cap. At 100% every member without a user-level allow is suspended (only in the over-cap projects for `scope=per_project` or `project_caps`) |
| **Group block** | `POST /v1/groups/{group_id}/block` - all or selected managed projects, services, optional expiry. Members with their own personal block keep it |
| **Group model rules** | Same body as user model rules. Resolution: user > group > default rule |
| **Effect of member removal** | Group policies are never copied into user records; they are derived on every evaluation. Removing a member, adding an exclusion or deleting a group rule takes effect **immediately**, and suspensions that existed only because of the group are lifted. Personal blocks and personal cap suspensions are kept |
| **Google Group sync** | Members (including nested groups) are synced hourly through the Cloud Identity API; on demand with `POST /v1/groups/{group_id}/sync`. Service accounts are filtered out |

> [!IMPORTANT]
> Google Group sync requires the **Cloud Identity API** (`cloudidentity.googleapis.com`) enabled in the hub project and the **Groups Reader** admin role granted to the runtime service account in the Google Admin console (Account > Admin roles). On failure the group's `sync_error` field records the reason.

User cap responses (`GET /v1/caps/users/{email}`) include `rule_source` (`user` | `group:<id>` | `policy`), `groups`, `group_pools` and `block_source` (`manual` | `group:<id>` | `rule` | `auto_cap`), so the portal can always show who blocked a person and why.

### 4.2 Group API examples

```bash
# 1) Create a group (explicit members + Google Group sync, priority 10)
curl -s -X POST "$BASE/v1/groups" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"id":"eng","name":"Engineering","priority":10,
       "members":["alice@company.com","bob@company.com"],
       "google_group":"eng-all@company.com"}'

# 2) Add / remove members
curl -s -X POST "$BASE/v1/groups/eng/members" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"add":["carol@company.com"],"remove":["bob@company.com"]}'

# 3) Add an exclusion - the eng group policy never applies to this person
curl -s -X POST "$BASE/v1/groups/eng/exclusions" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"add":["cto@company.com"]}'

# 4-a) Shared-pool group cap: $5,000 per month for all of eng combined
curl -s -X PUT "$BASE/v1/caps/groups/eng" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"type":"limit","pool":"shared","cost_cap":5000,"scope":"total","note":"Q4 eng budget"}'

# 4-b) Per-member cap: $50 per month for each intern, applied per project
curl -s -X PUT "$BASE/v1/caps/groups/interns" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"type":"limit","pool":"per_member","cost_cap":50,"scope":"per_project"}'

# 5) Group cap status (pool usage, remaining budget, member status)
curl -s "$BASE/v1/caps/groups" -H "Authorization: Bearer $KEY"

# 6) Block a group (Gemini Platform in team-b-prod only, with expiry) / unblock
curl -s -X POST "$BASE/v1/groups/interns/block" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"services":["gemini_platform"],"projects":["team-b-prod"],"reason":"security review","until":"2026-12-01T00:00:00Z"}'
curl -s -X POST "$BASE/v1/groups/interns/unblock" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"reason":"review complete"}'

# 7) Group model rule: interns may only use Google models (notify on violation; block + notify when MODEL_VIOLATION_ACTION=block_service)
curl -s -X PUT "$BASE/v1/groups/interns/model-rules" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"mode":"allow_list","models":["google/*"]}'

# 8) Usage per group (date range)
curl -s "$BASE/v1/usage/groups?start=2026-11-01&end=2026-11-30" -H "Authorization: Bearer $KEY"

# 9) Groups of one person and the source of each effective policy
curl -s "$BASE/v1/users/alice%40company.com/groups" -H "Authorization: Bearer $KEY"

# 10) Sync the Google Group now
curl -s -X POST "$BASE/v1/groups/eng/sync" -H "Authorization: Bearer $KEY"
```

The `members_still_blocked` field of `POST /v1/groups/{group_id}/unblock` lists members that remain blocked for other reasons, such as a personal block. See the [operations runbook](docs/operations-runbook.md) and the [enforcement engine](docs/enforcement-logic.md).

## 5. Multi-project users

<p align="center"><img src="docs/assets/multi-project.svg" alt="One user assigned to several projects: per-project usage and caps, only the over-cap project is suspended" width="100%"></p>

Usage is always aggregated per **(user, project)**; one user can be assigned to several managed projects (N:M).

| Setting | Where | Meaning |
|---|---|---|
| `cap_scope: total` (default) | Policy / user and group rule `scope` | One cap across all projects |
| `cap_scope: per_project` | Policy / user and group rule `scope` | The same cap applied separately in each project |
| `project_caps` | User and group rules | `{project_id: {cost_cap, token_cap, request_cap}}` - evaluated in addition to the total cap |
| `project_defaults` | Policy | Default per-project caps for every user |
| `metered_surfaces` | Policy | Services counted toward caps (all three by default) |

Exceeding a cap in one project suspends the user **only in that project** (`plan.suspend_projects`). Exceeding the total cap, a global block or a total shared pool applies to every managed project.

```bash
# Policy: $100 per month per project for everyone; team-b-prod default cap $30
curl -s -X PUT "$BASE/v1/caps/policy" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"cost_cap":100,"period":"monthly","enforcement_mode":"auto","cap_scope":"per_project",
       "project_defaults":{"team-b-prod":{"cost_cap":30}}}'

# User rule: $200 total plus per-project limits
curl -s -X PUT "$BASE/v1/caps/users/alice%40company.com" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"type":"limit","cost_cap":200,"scope":"total",
       "project_caps":{"team-a-prod":{"cost_cap":150},"team-b-prod":{"cost_cap":50}}}'

# Every project the user works in (usage, cost, models, per-project cap status, direct IAM bindings)
curl -s "$BASE/v1/users/alice%40company.com/projects?start=2026-11-01&end=2026-11-30&include=iam" -H "Authorization: Bearer $KEY"
```

See [docs/multi-project-deployment.md](docs/multi-project-deployment.md).

## 6. Cost methodology

**Cost = token counts from logs x official Cloud Billing Catalog SKU prices** (or contract price overrides).

| SKU dimension | Tokens | Notes |
|---|---|---|
| Input | input - cache read - cache write | Includes tool-use prompts |
| Output | output + thinking tokens | Thinking tokens billed at output price |
| Cache read | Context cache hits | Falls back to input price (conservative) |
| Cache write | Partner model prompt-cache creation | Falls back to input price |
| Long context | Requests whose prompt exceeds the threshold (default 200,000) | `LONG_CONTEXT_THRESHOLD_TOKENS` |
| Flex / Priority / Batch | Requests whose log `trafficType` is that tier | Falls back to standard price |
| Audio / image / video | Per-modality tokens from Gemini Platform `usageMetadata` | Matching SKU (`Audio Input`, `Image Output`, ...); Gemini-TTS uses Cloud Text-to-Speech SKUs |
| Provisioned Throughput | Requests served by PT | `on_demand` (default) or `zero` |

* Every usage response contains `pricing_source` (`method=log_token_counts_x_official_sku_prices`, `billing_export=not_used`, sync time). `GET /v1/pricing` shows per-model prices with **SKU resource names**.
* Gemini Enterprise is a per-seat product; only request counts are tracked (`cost_basis=license`).
* Models without a SKU are never priced by guesswork; they are marked `cost_basis=unpriced`, `cost_partial=true`.

See [docs/cost-methodology.md](docs/cost-methodology.md) for formulas, currency conversion and worked examples.

### 6.1 Ledger-style collection: `/v1/usage/facts` · `/v1/usage/exports` (v1.4.0)

For collectors (Airflow etc.) that load per-user cost and usage on a schedule. Sources, attribution and pricing are the
same as `/v1/usage/users`, and totals for the same window match exactly.

| Item | Details |
|---|---|
| Buckets | `granularity=hour` (up to 31 days), `day` (up to 400 days), or `month` (up to 732 days), UTC. `start_time`/`end_time` (RFC 3339) or `start`/`end` (dates). Use `GET /v1/usage/months` for lightweight active-month discovery |
| Dimensions (`group_by`, any combination) | `user`, `surface`, `project`, `model`, `location`, `client`, `app`, `agent`, `traffic`, `reasoning_level` (default `user,surface,project,model`) |
| Idempotency key | `fact_id` = deterministic hash of (granularity, bucket, dimension values). Upsert by `fact_id`; restated buckets overwrite older values, and `revision` changes when numbers change |
| Tokens | `requests`, `input_tokens`, `uncached_input_tokens`, `cached_tokens`, `cache_write_tokens` (+`_5m`/`_1h`), `output_tokens`, `thoughts_tokens`, `total_tokens`, `long_context_*`, `by_modality{text,image,audio,video,document}`, `by_traffic` |
| Cost | `list_cost` (list or contract price x tokens; audio / image / video tokens at their modality SKUs), `currency`, `cost_basis`, `billing[]` = SKU lines `{sku_id, tier, component, quantity{value, unit:"tokens"}, unit_price_per_1m, cost}` (omit with `include=none`) |
| Other | `principal_type`, `attribution`, `sessions` (Antigravity conversations), `latency_ms_avg` (Gemini Platform), `client_versions`, `agent_names` |
| Freshness | `data_refreshed_at` (when logs were read) and `data_complete_through` (settled time after ~15 min log delivery delay); also added to `telemetry` of existing usage responses |

File feed: `GET /v1/usage/exports?after=2026-11-21&before=2026-11-28` lists one file per UTC day and
`GET /v1/usage/exports/usage-facts-hourly-2026-11-27/download` returns JSONL (one hourly fact per line, every
dimension). Today's file is `status=partial`; download again later and upsert by `fact_id`.

```bash
curl -s -H "Authorization: Bearer $KEY" \
  "$API/v1/usage/facts?granularity=hour&start_time=2026-11-27T00:00:00Z&end_time=2026-11-28T00:00:00Z&group_by=user,model,location&limit=1000"
```

Dimension sources: `location` = `resource.labels.location`, `client` = Antigravity `labels.client_name`, `app` =
Gemini Platform request label `labels.app` or the Gemini Enterprise app (engine) id, `agent` = Gemini Enterprise
`agentInfo.agent`, `reasoning_level` = Antigravity `experience` suffix, modality = Gemini Platform
`usageMetadata.*TokensDetails`. Values that are not in the logs (web search counts, Gemini Enterprise tokens, display
names) are not provided.

## 7. Gemini Platform API call modes: logging, attribution & blocking

Without deploying an internal LLM proxy or gateway, direct Gemini Platform traffic sent via **`vertexai=True` (`aiplatform.googleapis.com`) + OAuth / IAM (ADC)** is metered from **inference request metadata logs** (`aiplatform.googleapis.com/inference_request`) and enforced with **IAM Deny v2 (`aiplatform.googleapis.com/endpoints.predict`)** returning `HTTP 403`.

### 7.1 Support matrix by call mode (`vertexai=True` vs API Key vs AI Studio)

| Call mode | Endpoint | Token & cost logging | Per-user attribution | Per-user block (IAM Deny) | Project monthly hard cap |
|---|---|---|---|---|---|
| **1. `vertexai=True` + personal Google account (OAuth/ADC)** | `aiplatform.googleapis.com` | **Yes** (`inference_request`) | **Yes** (`--enable-data-access-logs` correlation or header label) | **Yes** (`403` for that user only) | **Yes** (`403`) |
| **2. `vertexai=True` + per-workload service account (SA/ADC)** | `aiplatform.googleapis.com` | **Yes** (`inference_request`) | **Yes** (`log_identity` per SA when `SERVICE_ACCOUNT_SUBJECTS=true`) | **Yes** (`403` for that SA only) | **Yes** (`403`) |
| **3. `vertexai=True` + shared internal portal SA** | `aiplatform.googleapis.com` | **Yes** (`inference_request`) | **Yes** (100% exact `header_label` when portal sends `x-goog-agent-platform-observability-label-user`) | **Partial** (IAM only sees the shared SA; enforce per-user denial in the portal via `user.suspended` webhook or `GET /v1/users/{email}`) | **Yes** (`403`) |
| **4. `vertexai=True` + standard GCP project API key** | `aiplatform.googleapis.com` | **Yes** (project-level total) | **No** (per GCP behavior, `DATA_READ` audit logs attribute all calls to one bound SA) | **No** (no individual IAM principal; only the bound SA or entire project can be denied) | **Yes** (`403`) |
| **5. `vertexai=True` + Express Mode API key** (`@gmail.com` only) | `aiplatform.googleapis.com` (projectless) | **No** (projectless endpoint) | **No** (no customer-accessible `DATA_READ` audit logs) | **No** | **No** |
| **6. `vertexai=False` + AI Studio API key (`AIza...`)** | `generativelanguage.googleapis.com` | **No** (different service) | **No** (bypasses IAM) | **No** | **No** |

> **Why can't API keys be tracked or blocked per person?**
> - **AI Studio keys (`vertexai=False`)** route to `generativelanguage.googleapis.com`, not `aiplatform.googleapis.com`, and do not use IAM principals.
> - **Standard GCP project API keys (`vertexai=True, api_key=...`)** authenticate every call through a single bound service account, so individual employees cannot be distinguished in audit logs or targeted by per-user IAM Deny rules. (Google Cloud documentation likewise recommends **ADC / IAM** over API keys for production and per-caller audit attribution.)
> - **Express Mode API keys** are `@gmail.com`-only projectless endpoints that do not write customer-accessible audit logs.

### 7.2 Attribution precedence and enabling inference logs

`aiplatform.googleapis.com/inference_request` must be enabled per project (enabled by default in `prepare.sh`). Calls are attributed to a person or service account in this order:

| Order | Method | Accuracy | `telemetry.attribution` key |
|---|---|---|---|
| 1 | Request header `x-goog-agent-platform-observability-label-user: <email or uid>` | Exact (real-time) | `header_label` |
| 2 | Service account in log `principal` when `SERVICE_ACCOUNT_SUBJECTS=true` | Exact | `log_identity` |
| 3 | Data Access audit log (`--enable-data-access-logs`) correlation (same project, model and minute; proportional to request counts) | Approximate | `audit_correlated` |
| 4 | None available: kept per project as `unattributed` (never dropped, and **always included in project monthly caps**) | Exact per project | `unattributed` |

Antigravity logs carry the user identity directly and are always counted as `log_identity`.

```bash
# Inference log status / enable for one project / enable for all (default dryRun=true)
curl -s "$BASE/v1/projects/team-a-prod/vertex-logging" -H "Authorization: Bearer $ADMIN"
curl -s -X POST "$BASE/v1/projects/team-a-prod/vertex-logging/enable" -H "Authorization: Bearer $ADMIN" \
  -H "Content-Type: application/json" -d '{"dryRun":false}'
curl -s -X POST "$BASE/v1/vertex-logging/enable" -H "Authorization: Bearer $ADMIN" \
  -H "Content-Type: application/json" -d '{"projects":["*"],"dryRun":false}'
```

### 7.3 `google-genai` SDK (`vertexai=True`) and REST examples

**1) `google-genai` Python SDK (recommended — `vertexai=True` + ADC, per-request user header without recreating the client)**

```python
from google import genai
from google.genai import types

# Direct Gemini Platform calls authenticated via OAuth / ADC (personal account or service account)
client = genai.Client(vertexai=True, project="team-a-prod", location="global")

def generate(user_email: str, prompt: str) -> str:
    resp = client.models.generate_content(
        model="<model-id>",  # pick from GET /v1/models
        contents=prompt,
        config=types.GenerateContentConfig(
            http_options=types.HttpOptions(
                # Signed-in portal user (shared SA): exact real-time token & cost attribution
                headers={"x-goog-agent-platform-observability-label-user": user_email},
            ),
        ),
    )
    return resp.text
```

**2) Direct REST call (Gemini `generateContent` / Claude partner model `rawPredict`)**

```python
import google.auth, google.auth.transport.requests, requests

PROJECT, LOCATION = "team-a-prod", "global"
MODEL_ID = "<model-id>"                      # pick from GET /v1/models
creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
creds.refresh(google.auth.transport.requests.Request())

def generate(user_email: str, prompt: str) -> dict:
    url = (f"https://aiplatform.googleapis.com/v1/projects/{PROJECT}/locations/{LOCATION}"
           f"/publishers/google/models/{MODEL_ID}:generateContent")
    headers = {
        "Authorization": f"Bearer {creds.token}",
        # Signed-in portal user: the Caps API attributes tokens and cost to this person exactly.
        "x-goog-agent-platform-observability-label-user": user_email,
    }
    body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
    return requests.post(url, headers=headers, json=body, timeout=60).json()

# Partner model calls (rawPredict / streamRawPredict) take the same header.
```

The header suffix can be changed with `VERTEX_USER_HEADER_LABEL` (default `user`), and the logging configuration endpoint can be overridden with `VERTEX_LOGGING_ENDPOINT`. The surface id is `gemini_platform`; the legacy id `vertex_ai` is still accepted as an alias.

### 7.4 Per-user blocking on shared-SA portals & enterprise bypass prevention

* **Direct personal ADC calls (local dev, notebooks, CLI)**: IAM Deny v2 directly blocks **only that user with `HTTP 403`** when they exceed a cap — no portal or proxy required.
* **Shared-SA internal portals**: Attach `x-goog-agent-platform-observability-label-user` so the Caps API meters per employee, evaluates caps, and fires the signed `user.suspended` webhook. Because IAM only sees the backend SA, the portal rejects requests for suspended users based on the webhook or `GET /v1/users/{email}` (while IAM Deny v2 independently enforces the project-wide monthly hard cap with `HTTP 403`).
* **Preventing AI Studio / API key bypass (enterprise best practice)**: Enforce Org Policy **`constraints/gcp.restrictServiceUsage`** to disallow `generativelanguage.googleapis.com` (and unnecessary `apikeys.googleapis.com`) on managed projects so that corporate calls use `aiplatform.googleapis.com` with OAuth / ADC, the path this API covers. Section 7.6 lists what is measured and blocked on it.

### 7.5 GCP inference metadata log (`inference_request`) method coverage

* **Full token & cost metering**: Gemini `generateContent` / `streamGenerateContent` (including image output) and Anthropic Claude `rawPredict` / `streamRawPredict` across On-Demand, Flex, Priority, and Provisioned Throughput.
* **Not logged by GCP `inference_request`**: OpenAI-compatible `chatCompletions`, `embedContent`, `predict` (e.g., Imagen), fine-tuned models, and custom containers (tracked as `requests_only` when Data Access audit logs are enabled). Batch prediction appears in neither log.

### 7.6 What is measured and what can be blocked

| Call | Amount measured | Blocked |
|---|---|---|
| Gemini `generateContent`, streaming | Yes | Yes |
| OpenAI-compatible chat, embeddings through `predict` | No, only counted in `unmetered_requests` | Yes |
| Batch prediction | No | Only with `block_batch_prediction` on |
| Creating cached content, tuning jobs, evaluation | No | No |

A blocked person can still call through a service account on which they have Token Creator; that usage is logged under the service account. The full table and Agent Engine behaviour: [docs/service-accounts.md](docs/service-accounts.md).

## 8. Model governance

| Layer | Mechanism | API |
|---|---|---|
| Catalog | Live Model Garden plus models observed in logs; `model.first_seen` / `model.catalog_changed` webhooks | `/v1/models` |
| Project, folder, organization (Gemini Platform) | Org Policy `vertexai.allowedModels` (patterns expanded against the live catalog, 500-value check, hourly re-expansion) | `/v1/model-access/...` |
| Gemini Enterprise apps | Merge-safe PATCH of app model settings (`not_applicable` when no app exists) | `/v1/gemini-enterprise/apps/...` |
| Antigravity | Read authorized models (writes are console-only: `409 console_required`) | `/v1/antigravity/models` |
| **Users and groups** | Allow / deny lists plus per-model RPM, TPM, daily / monthly token and cost limits. On violation: **webhook notification** (default); with `MODEL_VIOLATION_ACTION=block_service`, a service block in the affected project plus a webhook | `/v1/model-rules/...`, `/v1/users/{email}/model-rules`, `/v1/groups/{group_id}/model-rules` |

Model rules resolve **user > group (by priority) > default rule**. Publishers are never guessed from names; policies use `<publisher>/<model-id>` or `<publisher>/*`. See [docs/model-governance.md](docs/model-governance.md).

> **Partner models (e.g. Anthropic Claude) first-time enablement**: Official Cloud Billing Catalog SKU pricing sync (`/v1/pricing`) and log-based metering/blocking work automatically with no extra approval. However, before calling a third-party partner model such as `claude-opus-5-5` for the **first time in a new GCP project**, a project administrator must complete the one-time **Enable / Request Access** EULA flow in Google Cloud Console (**Gemini Platform → Model Garden**); otherwise direct inference returns `HTTP 404`.

## 9. Rate limits and quotas

* Generative AI quotas (per model and region) and 24-hour peak usage and headroom for every managed project.
* Decreases (caps) are applied immediately (`force` is required below the observed peak).
* Increases are **submitted directly to Google Cloud via the API**: single or multiple projects, `Idempotency-Key`, status tracking (`pending`, `approved`, `partially_approved`, `denied`), cancellation and webhooks.
* Per-user RPM / TPM limits (`/v1/rate-limits/users/{email}`) are detected from logs and enforced by blocking.

### 9.1 Gemini Enterprise WTU pools, reset clocks and per-user quota status

Antigravity (Gemini Enterprise AI developer tools) draws from a **weekly WTU (Weighted Token Unit) pool** per project,
edition and location that refills on a 7-day sliding window (`reset = window_start_time + 7 days`).

| Capability | Endpoint / setting | What it does |
|---|---|---|
| Pool status | `GET /v1/wtu/pools`, `GET /v1/wtu/pools/{project_id}` | Reads `discoveryengine.googleapis.com/quota/ratev2/agentic_wtu_tier_*` (`net_usage`, `limit`, `exceeded`) and sums every overlapping active quota window: usage, limit, utilization, license tier (Plus / Standard), the **next refill time and refill schedule** (`refill_schedule`); `?as_of=` gives a point-in-time view |
| Exhaustion forecast | `burn_rate_wtu_per_hour`, `projected_exhaustion_at`, `at_risk` | Burn rate from the current window; flags pools that **run dry before they reset** |
| Per-user WTU | `?include=users` | Per-user windows when Google publishes the per-user (`pppu` / `ppu`, single-user Nx cap) metrics |
| Durable clocks | `wtu_state` document | Last-known window persisted and extrapolated in 7-day steps during Monitoring outages or idle pools |
| Pool-aligned caps | `PUT /v1/caps/policy {"period":"wtu_cycle"}` | Every person's cap resets **together with the anchor project's pool** (no drifting per-user refill times); suspended users are restored by the next cycle after the reset; falls back to the calendar week while no clock is known |
| Self-service status | `GET /v1/users/{email}/quota-status` | Personal cap, WTU pool, personal WTU, reset times and forecast in one call, plus `limiting_factor`, warning level (`ok/warning/critical/exhausted`, default 75/90 %), tips and, when blocked, the reason, restore time and contact |
| Alerts | `wtu.pool_threshold_reached`, `wtu.pool_exhaustion_forecast`, `wtu.pool_reset` | Once per window from the governance cycle (every 5 minutes) and `POST /v1/wtu/check` |

No new permissions are needed (`roles/monitoring.viewer` is already granted by the installer). Tune the `wtu:` section of
`config.yaml` (`pool_thresholds`, `user_warning_thresholds`, `support_contact`, ...).

## 10. Webhooks

HMAC-SHA256 signatures (`X-Signature-256`, `X-Webhook-Timestamp`), per-event deduplication, **33 event types**, 4 payload formats (`generic`, `slack`, `google_chat`, `teams`, with automatic host detection), **exponential-backoff retries** on transient failures (`429`/`5xx`/network) with a per-webhook batch **circuit breaker**, a **persistent GCS Dead-Letter Queue (DLQ)** with inspection and replay (`GET /v1/admin/webhooks/dlq`, `POST /v1/admin/webhooks/dlq/replay`), **`PATCH /v1/admin/webhooks/{webhook_id}`** secret rotation (`rotate_secret: true`), and **`POST /v1/admin/webhooks/{webhook_id}/test`** live ping testing:

| Category | Events (33 total) |
|---|---|
| Caps (5) | `cap.threshold_reached`, `cap.exceeded`, `project_cap.threshold_reached`, `project_cap.enforced`, `project_cap.lifted` |
| Users (4) | `user.blocked`, `user.unblocked`, `user.model_violation`, `usage.unmetered_requests` |
| Cap requests (3) | `cap_request.created`, `cap_request.decided`, `cap_request.restored` |
| Protected SAs (2) | `protected_service_account.registered`, `protected_service_account.removed` |
| Groups (5) | `group.cap_threshold_reached`, `group.cap_exceeded`, `group.blocked`, `group.unblocked`, `group.membership_changed` |
| Models (4) | `model.access_changed`, `model.lifecycle_notice`, `model.first_seen`, `model.catalog_changed` |
| Quotas (3) | `rate_limit.threshold_reached`, `quota_request.created`, `quota_request.updated` |
| WTU pools (3) | `wtu.pool_threshold_reached`, `wtu.pool_exhaustion_forecast`, `wtu.pool_reset` |
| Enforcement & environment (4) | `enforcement.external_change`, `enforcement.gate_triggered`, `enforcement.failed`, `readiness.degraded` |

See [docs/webhooks.md](docs/webhooks.md) for payloads, retry/DLQ semantics, chat formats, and signature verification.

## 11. Environment preflight

Every customer environment is different: BigQuery may already exist, Gemini Enterprise apps may be absent, the projects may sit inside a VPC-SC perimeter. **Before anything is created**, the installer runs an exhaustive check, adapts automatically where it can, and stops with remediation commands where it cannot.

| Category | Main checks |
|---|---|
| project | Project existence and state, organization / folder hierarchy, billing link |
| apis | Required and optional APIs per hub / spoke (including the Cloud Identity API) and the features affected when disabled |
| orgpolicy | Resource locations, domain-restricted sharing, Cloud Run ingress / VPC egress, CMEK enforcement, custom constraints, current `vertexai.allowedModels` |
| vpcsc | Project perimeters, dry-run perimeters, hub-spoke perimeter mismatches (with ingress / egress rules), observed VPC-SC denials |
| network | Private Google Access, Cloud NAT (webhook egress), restricted.googleapis.com DNS |
| bigquery | Dataset existence and location, **recommendation to reuse existing AI log tables**, freshness |
| logging | Project / folder / org sinks (**reuse of existing sinks**), writer permissions, Data Access audit logs, Gemini Platform inference request logging |
| surfaces | Gemini Platform model access, **presence of Gemini Enterprise apps**, Antigravity configuration and logs |
| iam | Runtime / enforcer / deployer permissions (minimal roles and commands when missing) |
| enforcement | Existing IAM Deny policies, capacity and conflicts; Pub/Sub, Scheduler, Cloud Run state |
| quotas | Cloud Quotas API, quota request contact |

```bash
# Preflight only (creates nothing)
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --preflight-only --project HUB_PROJECT --managed-projects TEAM_A,TEAM_B

# While running
curl -s "$BASE/v1/admin/readiness?refresh=true" -H "Authorization: Bearer $ADMIN"
```

Every installer run (success, preflight blockers or an error in the middle) leaves **`install-report-YYYYMMDD-HHMM.md`** in the starting directory: status, what was handled automatically, each blocker with cause, impact, owner (installer, project owner, organization policy admin, VPC-SC admin, network admin, billing admin), the exact fix and how to verify it, **request mail drafts grouped by owner**, the re-run command (secrets masked) and how far the run got (`scripts/teardown.sh`). `--preflight-only` writes the same report (exit 0 ready, 1 warnings, 2 blocked, 3 could not run); failures the installer fixes itself (APIs, sinks, grants) are listed as handled automatically, not as blockers. `--report-format json` and `--lang en` are supported; `INSTALL_GUIDE=0` turns it off.

See [docs/preflight-checklist.md](docs/preflight-checklist.md) for every check. For constrained environments (organization policies, VPC Service Controls, split permissions, no GitHub access) read [docs/install-environment-guide.md](docs/install-environment-guide.md) first (Korean): local requirements, least-privilege roles, per-constraint behaviour, the offline install procedure (release tarball + checksum) and unsupported environments. Conditions the preflight could not read are reported as `[UNVERIFIED]`, never as a pass.

## 12. Installation (one-click, Terraform)

### 12.1 One-click (Cloud Shell recommended)

```bash
# Hub governing several projects (central BigQuery, real-time Pub/Sub, org roles, Data Access logs)
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --project HUB_PROJECT \
  --managed-projects TEAM_A_PROJECT,TEAM_B_PROJECT \
  --org-id 123456789012 --grant-org-roles \
  --enable-data-access-logs \
  --quota-contact-email cloud-admin@company.com

# Govern every project under a folder (aggregated sink)
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --project HUB_PROJECT --scope-type folder --scope-ids 987654321 --aggregated-sink --grant-org-roles

# Reuse an existing BigQuery dataset / sinks
... --reuse-dataset LOGGING_PROJECT:existing_ai_logs --reuse-sinks
```

Install order: **1. Preflight**, **2. prepare** (APIs, dataset, sinks, audit logs, auto-enabling `aiplatform.googleapis.com` (free) and Gemini Platform inference request metadata logging on hub and managed projects), **3. deploy** (service accounts, Cloud Run, Job, Pub/Sub, Scheduler, Secret). The installer prints the API URL and the bootstrap admin key (stored in Secret Manager). Skip inference logging (and spoke `aiplatform.googleapis.com` auto-enablement) with `--skip-vertex-logging` / `--no-vertex-inference-logging`. If automatic setup fails due to permissions or you enable `aiplatform.googleapis.com` manually later, re-run the installer (or call `POST /v1/projects/{project}/vertex-logging/enable`).

```bash
# Simplest install: one project (a brand-new empty project works as is; it only needs a linked billing account)
# --grant-org-roles: also grants the organization roles IAM Deny blocking (403) and model org policies need (requires an
# Organization Admin). Without it usage, costs, caps and alerts work but blocking stays off; the summary prints the
# commands for your Organization Admin.
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) --project HUB_PROJECT --grant-org-roles

# Read the admin key again at any time (it stays in Secret Manager across re-runs and interrupted installs)
ADMIN=$(gcloud secrets versions access latest --secret=gcp-ai-usage-caps-api-bootstrap-key --project=HUB_PROJECT)
curl -s "$BASE/v1/admin/readiness" -H "Authorization: Bearer $ADMIN"
```

- **Empty project**: no API needs to be enabled beforehand. The installer enables them, and builds the image with a dedicated least-privilege service account (`ai-usage-caps-build`) and a bucket in the hub region, so it works without the Compute Engine default service account and under `iam.automaticIamGrantsForDefaultServiceAccounts`.
- **Existing project**: re-running the same command is safe (idempotent). Existing datasets, sinks and service accounts are reused and the admin key is not rotated.
- **Resource location policy** (`gcp.resourceLocations`): the secret, buckets and the build stay in `--region` (default `asia-northeast3`); the dataset goes to `--dataset-location` (default `--region`, e.g. `--region us-central1 --dataset-location US`). The preflight checks both locations against the policy.
- **Hardened organizations**: domain restricted sharing (`--no-invoker-iam-check` automatically), `cloudbuild.allowedWorkerPools` (`--worker-pool`, local Docker, or `--image`), `run.allowedVPCEgress` (`--vpc-network/--vpc-subnet --vpc-egress all-traffic`; webhooks need Cloud NAT), `run.allowedIngress` (call from inside the VPC or through an external load balancer), **CMEK required** (`gcp.restrictNonCmekServices` -> `--kms-key auto`, including Cloud Scheduler) and **VPC Service Controls** (the preflight stops outside the perimeter with the exact access level / ingress rule; inside a perimeter the installer adds a private Cloud Build pool and Private Google Access VPC egress). Details: [docs/multi-project-deployment.md §6.1](docs/multi-project-deployment.md) and [docs/preflight-checklist.md](docs/preflight-checklist.md).
- **Permissions**: Owner on the hub project, or exactly these predefined roles on the hub (verified live with an installer service account on blank hub + managed projects): `roles/serviceusage.serviceUsageAdmin`, `roles/resourcemanager.projectIamAdmin`, `roles/iam.serviceAccountAdmin`, `roles/iam.serviceAccountUser`, `roles/run.admin`, `roles/secretmanager.admin`, `roles/storage.admin`, `roles/artifactregistry.admin`, `roles/cloudbuild.builds.editor`, `roles/bigquery.user`, `roles/logging.configWriter`, `roles/pubsub.admin`, `roles/cloudscheduler.admin`, plus `roles/iam.roleAdmin` (logging-state reader custom role) and `roles/aiplatform.user` (Gemini Platform inference request logging); without the last two the installer warns and skips those steps. Every managed project needs `roles/serviceusage.serviceUsageAdmin`, `roles/resourcemanager.projectIamAdmin`, `roles/logging.configWriter` (and the last two for the same steps). Adding `--grant-org-roles` also requires `roles/resourcemanager.organizationAdmin` on the organization (plus `roles/resourcemanager.folderIamAdmin` and `roles/iam.organizationRoleAdmin` for folder/organization scopes). The preflight checks the installer identity first and stops before creating anything when a role is missing, printing the exact `add-iam-policy-binding` command for that identity; otherwise omit `--grant-org-roles` and hand the printed org commands to an organization admin.
- **Installer service account**: run as a service account with `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT=SA_EMAIL` (you need `roles/iam.serviceAccountTokenCreator` on it). The preflight checks that same identity (not your Application Default Credentials), and API quota is billed to the hub, so the service account may live in another project.
- **Project without an organization**: IAM Deny blocking and org-policy model governance cannot work (`roles/iam.denyAdmin` and `roles/orgpolicy.policyAdmin` can only be granted on an organization, their permissions are not allowed in custom roles and Owner does not hold them). The preflight says so, and the installer selects `ENFORCEMENT_BACKEND=notify_only`: usage, caps, alerts, webhooks and hub groups work; blocks are recorded and notified but not enforced. Google Group sync needs Google Workspace / Cloud Identity.
- **Billing**: the hub must have a linked billing account. Otherwise the preflight stops before creating anything and prints the exact `gcloud billing projects link HUB --billing-account=ID` command (with your open billing account when you can see exactly one).
- **Service accounts**: install with `SERVICE_ACCOUNT_SUBJECTS=true` to meter service accounts one by one and put limits on them. Default caps only alert on them; only an account that you name and confirm is blocked. A project hard cap stops the service accounts of the project whatever this setting is. Details: [docs/service-accounts.md](docs/service-accounts.md)
- If an install stops halfway, fix the cause and **run the same command again**; it picks up where it left off. For a clean git checkout whose commit image already exists in Artifact Registry, the image is reused without rebuilding (pass `--rebuild` or `FORCE_REBUILD=1` to force a fresh build).

> [!WARNING]
> `roles/orgpolicy.policyAdmin` (model policy writes) and `roles/iam.denyAdmin` (blocking) **can only be granted at the organization level.** Use `--grant-org-roles` or hand the printed commands to an organization administrator. Google Group sync additionally needs the Groups Reader role in the Google Admin console ([section 4](#4-groups)).

**Pin a release (recommended for production)**: the default is the `main` branch. Production installs should pin a verified release tag.

```bash
CAPS_API_REF=v1.12.2 bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/v1.12.2/scripts/install.sh) \
  --project HUB_PROJECT --grant-org-roles
```

The bootstrap admin key is never printed; it only exists in Secret Manager (`<service>-bootstrap-key`). See [`SECURITY.md`](SECURITY.md) for key rotation, revocation and vulnerability reporting.

### 12.2 Terraform

```bash
cd terraform && cp terraform.tfvars.example terraform.tfvars   # project_id, managed_projects, org_id ...
terraform init && terraform apply
```

Main variables: `managed_projects`, `central_dataset`, `reuse_dataset`, `enable_data_access_logs`, `enable_vertex_inference_logging`, `vpc_network` / `vpc_subnet` / `vpc_egress`, `quota_contact_email`, `model_violation_action`, `pricing_sync_schedule` (default `0 3 * * *`).

### 12.3 Main environment variables

| Variable | Default | Meaning |
|---|---|---|
| `WORKSPACE_TIMEZONE` | Region default (`asia-northeast3` -> `Asia/Seoul`, fallback `UTC`) | Default IANA time zone for usage date ranges, reports, and reset windows. Inferred from `--region` on fresh install (override with `--timezone`), and can also be updated at runtime via `PUT /v1/caps/policy` (`workspace_timezone`) |
| `CAP_SCOPE` | `total` | `total` or `per_project` |
| `METERED_SURFACES` | all three | Services counted toward caps (`antigravity`, `gemini_platform`, `gemini_enterprise`) |
| `VERTEX_USER_HEADER_LABEL` | `user` | Gemini Platform user header label suffix |
| `VERTEX_LOGGING_ENDPOINT` | `https://aiplatform.googleapis.com/v1beta1` | Override of the inference-logging configuration endpoint. Only `https://[REGION-]aiplatform.googleapis.com/v1beta1` is accepted (another host must also be listed in `GCP_API_EXTRA_HOSTS`; otherwise a warning is logged and the default is used) |
| `GCP_API_EXTRA_HOSTS` | (none) | Additional hosts the service account token may be sent to (comma-separated exact host names). By default only `*.googleapis.com` is allowed. For emulators or a private endpoint only |
| `CLOUD_IDENTITY_CUSTOMER_ID` | (none) | Pins the Cloud Identity customer `GET /v1/groups/discover` may read (for example `C012345ab`). Without it the request is compared with the customer of the `ORG_ID` organization |
| `UID_HASH_KEY` | (none) | When set (a per-deployment secret of at least 32 characters), the `uid` returned by the API is an HMAC-SHA256 under this key. The API service and the enforcer job need the same value, and turning it on changes every `uid` |
| `MODEL_VIOLATION_ACTION` | `notify` | Violation-action ceiling for all model rules: `notify` (alert only) or `block_service` (IAM Deny blocks, explicit opt-in) |
| `MODEL_VIOLATION_BLOCK_SCOPE` | `project` | Model-rule violation block scope: `project` or `all` |
| `MODEL_PUBLISHERS` | `google` plus partner publishers | **Publisher list** queried in Model Garden (not a model list) |
| `LONG_CONTEXT_THRESHOLD_TOKENS` | `200000` | Long-context tier threshold |
| `PROVISIONED_THROUGHPUT_COST` | `on_demand` | `on_demand` or `zero` |
| `CAP_CURRENCY` | `USD` | Cap and cost currency (converted with Catalog exchange rates) |
| `SERVICE_ACCOUNT_SUBJECTS` | `false` | Meters service accounts one by one and makes them subjects of limits, rules and blocks (`principal://iam.googleapis.com/projects/-/serviceAccounts/EMAIL`). The accounts of this API and Google service agents are never blocked |
| `SERVICE_ACCOUNT_CAPS` | `explicit_only` | What default caps do to service accounts. `explicit_only`: alert only. `inherit`: block them like people. The stored policy wins |
| `BLOCK_BATCH_PREDICTION` | `true` for a new install, kept on an upgrade | A block on Gemini Platform also stops creating batch prediction jobs. The stored policy wins |

### 12.4 Uninstall

`scripts/teardown.sh --project HUB_PROJECT --managed-projects ...` (cleans up sinks in every project; `--keep-log-sinks` keeps them).

- **Confirmation and non-interactive (CI) safety**: In a terminal it asks you to type the hub project ID (`-y`/`--yes` skips the prompt; `--dry-run` never asks). Without a terminal (CI, pipes), **`CAPS_API_TEARDOWN_REQUIRE_YES=1` (default)** refuses to delete and exits with status 1 unless `--yes` is passed (set `CAPS_API_TEARDOWN_REQUIRE_YES=0` only for temporary legacy automation compatibility).
- **Optional full-cleanup flags** (by default data and IAM are preserved and manual cleanup commands are printed):
  - `--delete-data`: Also deletes GCS state/build buckets, the Artifact Registry repository (`ai-usage-caps`), the BigQuery audit dataset (only if its description confirms it was created by Caps API and `--reuse-dataset` was not used), and the bootstrap secret.
  - `--delete-iam`: Removes all project/folder/organization/billing/resource IAM bindings BEFORE deleting service accounts (refusing to delete an SA if any binding cannot be verified or removed, preventing `deleted:serviceAccount:` tombstones), plus Caps-managed org deny-overflow TagBindings/TagValues/TagKey, Caps-managed IAM Deny policies, and Caps custom roles.
  - `--delete-all`: Implies both `--delete-data` and `--delete-iam`.
- **Multi-hub fail-closed safety guards**: If the organization IAM policy or shared TagKey IAM policy is unreadable, or another Caps API hub/principal still holds bindings on the organization, teardown preserves shared org TagKeys/TagValues, shared org custom roles, and org-level IAM Deny policies so sibling hubs are never disrupted.

Use the same scope flags as the install (`--scope-type folder --scope-ids ID --aggregated-sink`) so the aggregated sink and the
Pub/Sub sinks of every project under the scope are removed too. Cloud Billing spend cap budgets created by
`PUT /v1/caps/projects/{project_id}` (display name `GCP AI Cap: <project>`) are kept; delete them in Cloud Billing > Budgets.

**Projects added to a folder / organization scope later** are discovered automatically: the Enforcer Job on its next run
(5 minutes), the API within 30 minutes. The aggregated sink already routes their logs. Re-run the same install command once
to enable Gemini Platform inference request logging and the real-time Pub/Sub sink there (the runtime service account
cannot enable logging itself; until then Gemini Platform token usage is not measured there, and caps are enforced by the
5-minute scheduler instead of in real time).

## 13. API quick start (curl, Python)

> [!IMPORTANT]
> **Every customer runs its own API server and issues its own keys.** Deploy this API in your own hub project (section 12); the deployment's bootstrap admin key (hub Secret Manager `gcp-ai-usage-caps-api-bootstrap-key`) lets you **issue a least-privilege key per consumer app**. Never use an API URL or key from another company or team; a key only works on the API that issued it.
>
> ```bash
> # one key per consumer (console, portal, Gemini Enterprise agent, ...); plaintext shown once, only a hash is stored
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --name ge-agent --scopes usage:read,caps:read
> # store straight into Secret Manager without printing
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --name caps-dashboard --store-secret <CONSOLE_PROJECT>/caps-dashboard-api-key
> # list / revoke immediately
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --list
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --revoke <KEY_ID>
> ```
>
> Need a standalone web console built purely on this API? Deploy [`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console) into your own project.

```bash
BASE=https://gcp-ai-usage-caps-api-<HUB_PROJECT_NUMBER>.<REGION>.run.app   # your own API URL
ADMIN=$(gcloud secrets versions access latest --secret=gcp-ai-usage-caps-api-bootstrap-key --project=<HUB_PROJECT>)

# Least-privilege key for the portal (plaintext returned once; only a hash is stored)
curl -s -X POST "$BASE/v1/admin/api-keys" -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"name":"ai-portal","scopes":["usage:read","caps:read","caps:write","users:write","models:read","models:write","quotas:read","quotas:write"]}'
KEY=gcpai_...     # key from the response above

# Usage per user (this month)
curl -s "$BASE/v1/usage/users?start=2026-11-01&end=2026-11-30&limit=50" -H "Authorization: Bearer $KEY"

# Cost evidence: official SKU price table
curl -s "$BASE/v1/pricing" -H "Authorization: Bearer $KEY"

# Global cap $100 per month, automatic enforcement
curl -s -X PUT "$BASE/v1/caps/policy" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"cost_cap":100,"period":"monthly","enforcement_mode":"auto"}'

# Immediate block (Antigravity only, all projects)
curl -s -X POST "$BASE/v1/users/alice%40company.com/block" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"services":["antigravity"],"reason":"security review"}'

# All managed projects: deny a partner publisher's models (preview first)
curl -s -X POST "$BASE/v1/model-access/bulk-apply" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"scopes":["projects/*"],"mode":"deny_list","models":["partner-publisher/*"],"dryRun":true}'

# Quota increase request (submitted to Google Cloud immediately)
curl -s -X POST "$BASE/v1/quota-requests" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"project_id":"team-a-prod","quota_id":"GenerateContentRequestsPerMinutePerProjectPerBaseModel","model":"<model-id>","location":"us-central1","requested_value":5000,"justification":"Coding assistant rollout","contact_email":"cloud-admin@company.com"}'
```

```python
from caps_client import CapsClient            # examples/python/caps_client.py (standard library only)

c = CapsClient(BASE, api_key=KEY)
top = c.list_user_usage(start="2026-11-01", end="2026-11-30")[:10]
c.set_user_model_rule("intern@company.com", mode="deny_list", models=["partner-publisher/*"])
print(c.pricing()["pricing_source"])          # {"method": "log_token_counts_x_official_sku_prices", "billing_export": "not_used", ...}

# Groups: use the generic request() method
c.request("POST", "/v1/groups", body={"id": "eng", "priority": 10, "members": ["alice@company.com"]})
c.request("PUT", "/v1/caps/groups/eng", body={"type": "limit", "pool": "shared", "cost_cap": 5000})
print(c.request("GET", "/v1/users/alice%40company.com/groups")["effective_cap_rule_source"])
```

Error format: `{"error": {"type": "invalid_request_error", "code": "lockout_prevented", "message": "..."}}` (the same structure as widely used admin API error formats)

## 14. Full endpoint reference

Full specification: [`openapi.yaml`](openapi.yaml) (OpenAPI 3.1, API version 1.12.2, also served at `GET /v1/openapi.yaml`)

| Area | Method | Path | Scope |
|---|---|---|---|
| System | GET | `/v1/health` | Public (details when authenticated) |
| System | GET | `/v1/openapi.yaml`, `/v1/openapi.json` | Public |
| Usage | GET | `/v1/usage/users` | `usage:read` |
| Usage | GET | `/v1/usage/users/{email}` | `usage:read` |
| Usage | GET | `/v1/usage/months` | `usage:read` |
| Usage | GET | `/v1/users/{email}/projects` | `usage:read` |
| WTU pools | GET | `/v1/users/{email}/quota-status` | `usage:read` or `caps:read` |
| WTU pools | GET | `/v1/wtu/pools` | `quotas:read` or `caps:read` |
| WTU pools | GET | `/v1/wtu/pools/{project_id}` | `quotas:read` or `caps:read` |
| WTU pools | POST | `/v1/wtu/check` | `caps:write` or `admin` |
| Usage | GET | `/v1/billing/users` | `usage:read` |
| Usage | GET | `/v1/usage/facts` | `usage:read` |
| Usage | GET | `/v1/usage/exports` | `usage:read` |
| Usage | GET | `/v1/usage/exports/{export_id}/download` | `usage:read` |
| Usage | GET | `/v1/usage/models` | `usage:read` or `models:read` |
| Usage | GET | `/v1/pricing` | `usage:read` or `models:read` |
| Cap policy | GET, PUT | `/v1/caps/policy` | `caps:read` / `caps:write` |
| Policy preview | POST | `/v1/caps/policy/preview` | `caps:read` / `caps:write` |
| Rollback check | GET | `/v1/caps/rollback-check` | `caps:read` |
| Cap increase requests | POST, GET | `/v1/cap-requests` | `users:write` or `caps:write` / `caps:read` |
| Cap increase requests | GET | `/v1/cap-requests/{request_id}` | `caps:read` |
| Cap increase requests | POST | `/v1/cap-requests/{request_id}/approve`, `/reject` | `caps:write` |
| Cap increase requests | POST | `/v1/cap-requests/{request_id}/cancel` | `users:write` or `caps:write` |
| Protected service accounts | GET | `/v1/caps/protected-service-accounts` | `caps:read` |
| Protected service accounts | PUT, DELETE | `/v1/caps/protected-service-accounts/{email}` | `caps:write` + `users:write` |
| User caps | GET | `/v1/caps/users` | `caps:read` |
| User caps | POST | `/v1/caps/users/batch` | `caps:write` or `users:write` (per-item checks, up to 100 items) |
| User caps | GET, PUT, DELETE | `/v1/caps/users/{email}` | `caps:read` / `caps:write` |
| User caps | POST | `/v1/caps/enforce` | `caps:write` |
| User blocks | POST | `/v1/users/{email}/block` | `users:write` |
| User blocks | POST | `/v1/users/{email}/unblock` | `users:write` |
| Groups | GET, POST | `/v1/groups` | GET: `caps:read` or `users:write` / POST: `users:write` |
| Groups | GET | `/v1/groups/discover` | `caps:read` (metadata) / `users:write` (includes member emails) |
| Groups | GET, PATCH, DELETE | `/v1/groups/{group_id}` | GET: `caps:read` or `users:write` / changes: `users:write` |
| Groups | POST | `/v1/groups/{group_id}/members` | `users:write` |
| Groups | POST | `/v1/groups/{group_id}/exclusions` | `users:write` |
| Groups | POST | `/v1/groups/{group_id}/sync` | `users:write` |
| Groups | POST | `/v1/groups/{group_id}/block` | `users:write` |
| Groups | POST | `/v1/groups/{group_id}/unblock` | `users:write` |
| Groups | GET, PUT, DELETE | `/v1/groups/{group_id}/model-rules` | `models:read` / `models:write` |
| Group caps | GET | `/v1/caps/groups` | `caps:read` |
| Group caps | GET, PUT, DELETE | `/v1/caps/groups/{group_id}` | `caps:read` / `caps:write` |
| Group usage | GET | `/v1/usage/groups` | `usage:read` |
| Group usage | GET | `/v1/usage/groups/{group_id}` | `usage:read` |
| Groups | GET | `/v1/users/{email}/groups` | `usage:read` or `caps:read` |
| Project caps | GET | `/v1/caps/projects` | `caps:read` |
| Project caps | PUT | `/v1/caps/projects/{project_id}` | `caps:write` |
| Project caps | DELETE | `/v1/caps/projects/{project_id}` | `caps:write` |
| Project caps | POST | `/v1/caps/projects/{project_id}/lift` | `caps:write` |
| Models | GET | `/v1/models` | `models:read` |
| Models | POST | `/v1/models/sync` | `models:write` |
| Models | GET | `/v1/models/{model_id}` | `models:read` |
| Models | GET | `/v1/models/{model_id}/access` | `models:read` |
| Model access | GET | `/v1/model-access` | `models:read` |
| Model access | POST | `/v1/model-access/bulk-apply` | `models:write` |
| Model access | POST | `/v1/model-access/reconcile` | `models:write` |
| Model access | GET, PUT, DELETE | `/v1/model-access/{scope_type}/{scope_id}` | `models:read` / `models:write` |
| Model access | POST | `/v1/model-access/{scope_type}/{scope_id}/preview` | `models:read` |
| Model access | POST | `/v1/model-access/{scope_type}/{scope_id}/models/{model_id}/allow` | `models:write` |
| Model access | POST | `/v1/model-access/{scope_type}/{scope_id}/models/{model_id}/restrict` | `models:write` |
| Surface models | GET | `/v1/gemini-enterprise/apps` | `models:read` |
| Surface models | POST | `/v1/gemini-enterprise/apps/bulk-models` | `models:write` |
| Surface models | GET, PATCH | `/v1/gemini-enterprise/apps/{app_id}/models` | `models:read` / `models:write` |
| Surface models | GET, PUT | `/v1/antigravity/models` | `models:read` / `models:write` |
| Model rules | GET | `/v1/model-rules` | `models:read` |
| Model rules | GET, PUT, DELETE | `/v1/model-rules/default` | `models:read` / `models:write` |
| Model rules | POST | `/v1/model-rules/evaluate` | `models:write` |
| Model rules | GET | `/v1/model-violations` | `models:read` |
| Model rules | GET, PUT, DELETE | `/v1/users/{email}/model-rules` | `models:read` / `models:write` |
| Rate limits | GET | `/v1/rate-limits` | `quotas:read` |
| Rate limits | GET, PUT, DELETE | `/v1/rate-limits/users/{email}` | `quotas:read` / `quotas:write` |
| Rate limits | GET | `/v1/projects/{project_id}/rate-limits` | `quotas:read` |
| Rate limits | GET, PATCH | `/v1/projects/{project_id}/rate-limits/{limit_id}` | `quotas:read` / `quotas:write` |
| Quota requests | GET, POST | `/v1/quota-requests` | `quotas:read` / `quotas:write` |
| Quota requests | GET | `/v1/quota-requests/{request_id}` | `quotas:read` |
| Quota requests | POST | `/v1/quota-requests/{request_id}/cancel` | `quotas:write` |
| Gemini Platform logging | GET | `/v1/projects/{project_id}/vertex-logging` | `usage:read` or `admin` |
| Gemini Platform logging | POST | `/v1/projects/{project_id}/vertex-logging/enable` | `admin` |
| Gemini Platform logging | POST | `/v1/vertex-logging/enable` | `admin` |
| Preflight | GET | `/v1/admin/readiness` | `admin` |
| Preflight | POST | `/v1/admin/readiness/run` | `admin` |
| Preflight | GET | `/v1/projects/{project_id}/capabilities` | one of `models:read`, `quotas:read`, `caps:read` |
| Operations | GET | `/v1/operations` | one of `models:read`, `quotas:read`, `caps:read` |
| Operations | GET | `/v1/operations/{operation_id}` | one of `models:read`, `quotas:read`, `caps:read` |
| Audit | GET | `/v1/audit-logs` | `caps:read` or `admin` |
| Admin | GET, POST | `/v1/admin/api-keys` | `admin` |
| Admin | DELETE | `/v1/admin/api-keys/{key_id}` | `admin` |
| Admin | GET, POST | `/v1/admin/webhooks` | `admin` |
| Admin | PATCH, DELETE | `/v1/admin/webhooks/{webhook_id}` | `admin` (update / rotate secret, or delete) |
| Admin | POST | `/v1/admin/webhooks/{webhook_id}/test` | `admin` |
| Admin | GET | `/v1/admin/webhooks/dlq` | `admin` |
| Admin | POST | `/v1/admin/webhooks/dlq/replay` | `admin` |
| Internal | POST | `/v1/internal/usage-event` | OIDC (`internal:pubsub`) or `admin` |
| Internal | POST | `/v1/internal/pricing/sync` | OIDC (`internal:pubsub`) or `admin` |

> [!TIP]
> **Workforce Identity (Entra ID / Okta) `%2F`-free path fallback**: Behind enterprise proxies, WAFs, or API Gateways that block encoded `%2F` slashes in URL path segments, every `{email}` route accepts the literal placeholder `by-subject` (or `_`) paired with query parameter `?subject=<principal>` (or JSON body field `"subject"` on write methods), supporting mixed-case WIF URIs up to 700 characters. Example: `GET /v1/caps/users/by-subject?subject=principal://...`, `POST /v1/users/by-subject/block?subject=...`.

## 15. Authentication and scopes

* **API keys**: `gcpai_<id>_<secret>`, only a salted SHA-256 hash is stored, scoped, expirable and revocable, shown once at creation. `Authorization: Bearer <key>`.
* **Cloud Run Invoker IAM dual-header auth (`X-Serverless-Authorization`)**: Under `constraints/run.managed.requireInvokerIam` (`CLOUD_RUN_INVOKER_IAM=true`), callers using API keys must send a Google OIDC ID token (for a principal holding `roles/run.invoker`, with audience matching `PUBLIC_BASE_URL`) in **`X-Serverless-Authorization: Bearer <id_token>`** alongside **`Authorization: Bearer gcpai_...`** (`examples/python/caps_client.py` supports this via `id_token_provider`). For security (SEC-P0-01), stripped OIDC signatures (`SIGNATURE_REMOVED_BY_GOOGLE`) in `Authorization` are strictly rejected whenever `X-Serverless-Authorization` or `X-Goog-IAP-JWT-Assertion` is present.
* **OIDC**: Cloud Scheduler, Pub/Sub and in-cloud servers call with Google ID tokens (allowed service-account list and audience are verified).
* **Concurrency, tracing & timeout headers**: Policy writes support **`If-Match: <etag>`** optimistic concurrency (`412` on mismatch), every response carries a server-generated **`X-Request-Id`** (`req_<16 hex>`) correlation header (caller-supplied values are not echoed), and interactive API calls accept **`X-Caps-Timeout-Seconds`** to bound external waiting time only (BigQuery job/page waits, Cloud Logging waits, and merge-gate waits — not in-process row processing, so a large view can take longer than the header value; ignored by the Enforcer Job).
* **BigQuery guardrails**: `BIGQUERY_MAX_BYTES_BILLED` (per-query byte cap, default 20 GB / min 10 MB), `BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS` (interactive API timeout), and `BIGQUERY_JOB_TIMEOUT_SECONDS` (Enforcer Job timeout, default 60 s) can be tuned on both the Cloud Run API service and Enforcer Job or pinned via Terraform variables (`bigquery_max_bytes_billed`, `bigquery_interactive_timeout_seconds`, `bigquery_job_timeout_seconds`).
* **Cloud Run memory & instance sizing (`1Gi` / `max_instances=5` defaults)**: Both `scripts/deploy.sh` and Terraform (`memory = "1Gi"`, `max_instances = 5`) default to **`1Gi`** for the Cloud Run API service and the Enforcer Job (measured peak RSS for 4 concurrent views on `1Gi`: 100 users ~94 MiB, 1,000 users ~144 MiB, 10,000 users x 200 projects ~602-635 MiB [v1.11.1: 2,152 MiB], Enforcer Job ~388 MiB; **manually overriding memory down to `512Mi` is still too small for 10,000 users with 4 concurrent views (~517 MiB peak), so keep at least the `1Gi` default — or `2Gi` for extra headroom — on large workspaces**). The runtime auto-scales `USAGE_CACHE_MAX_BYTES` and `USAGE_MERGE_BUDGET_BYTES` from the container cgroup limit (overridable via `CONTAINER_MEMORY_LIMIT_BYTES`). When real-time per-user RPM/TPM rules are active on 1 vCPU / `1Gi`, up to 20 saturated instances run comfortably within the 1.2s flush cadence (5 inst: ~0.037s CPU / +8.3 MiB; 20 inst: ~0.20s CPU / +32.5 MiB), and per-flush peer shard reads cap at `64` (scheduled Enforcer Job backstop reads up to `200` — see [docs/operations-runbook.md §9.1.2](docs/operations-runbook.md)). `deploy.sh` upgrades raise legacy `512Mi` defaults to `1Gi` with a clear log message and never lower customer settings `>= 1Gi`.
* **Rate limits**: per endpoint class (`general`, `write`, `enforce`, `usage_event`).

| Scope | Grants |
|---|---|
| `usage:read` | Usage, chargeback, group usage, prices |
| `caps:read` / `caps:write` | Read / change policy, user, group and project caps; run enforcement |
| `users:write` | Block / unblock users; create, update and delete groups; members, exclusions, sync; group block / unblock |
| `models:read` / `models:write` | Model catalog, model access policies, surface models, user and group model rules |
| `quotas:read` / `quotas:write` | Rate limits and quotas; decreases and increase requests |
| `admin` | API keys, webhooks, preflight, Gemini Platform logging enablement, everything |

* **Two least-privilege service accounts**: API runtime and enforcer are separated. Prompt and response bodies are never stored; only metadata and token counts are used.
* **No billing data access**: no read access to Billing Export tables is needed.
* SSRF-safe webhook delivery and audit logs. See [docs/security.md](docs/security.md).

## 16. Differences from typical AI vendor admin APIs

| Capability | Typical AI vendor admin API | **This API (Google Cloud)** |
|---|---|---|
| Usage granularity | Organization / project / API key | **User and group** plus project / model / service / traffic tier |
| Cost | From the billing system | **Log token counts x official SKU list prices** (no Billing Export, estimate) |
| Price evidence | Pricing page | `GET /v1/pricing` (with SKU resource names, synced daily) |
| Model list | Static list | Live Model Garden plus **models observed in logs**, per-project access decisions |
| New-model detection | Not supported | `model.first_seen`, `model.catalog_changed` webhooks |
| Model allow / deny | Per project or workspace | Project / folder / organization Org Policy + Gemini Enterprise apps + **user and group rules** |
| Rate limit adjustment | Decrease limits | Decrease limits + **per-user RPM / TPM** |
| Quota increase | Usage tiers or sales contact | **Submit with `POST /v1/quota-requests` and track the review** |
| Spend limits | Organization / project budgets | User, group (shared pool or per member) and global caps (total or per project) + project hard caps |
| Blocking | Revoke API key (immediate) | IAM Deny v2, per project possible (**1-2 min propagation**), non-bypassable |
| Group policies | Partial | Google Group sync, exclusions, priority, shared pools |
| Webhooks | Limited | 33 event types, HMAC-signed, retries, DLQ replay, 4 formats |

## 17. Limitations

| Item | Detail | Mitigation |
|---|---|---|
| Cost is an estimate | List (or contract) price x tokens; credits, committed-use and negotiated discounts (without override), taxes, grounding / media charges not included | Contract price overrides, reconcile with the monthly invoice |
| Gemini Platform user attribution | The inference log principal is usually a service account; a portal header or Data Access audit logs are needed to reach a person | Exact header attribution, proportional audit-log attribution, per-project `unattributed` |
| Gemini Platform inference log coverage | Only `generateContent` / `streamGenerateContent` and partner model `rawPredict` / `streamRawPredict`; must be enabled per project | Other calls counted as audit-log requests only (`requests_only`) |
| API Key / AI Studio calls | AI Studio (`generativelanguage.googleapis.com`, `vertexai=False`) and Express Mode API keys are not logged or blocked; standard project API keys (`vertexai=True, api_key=...`) attribute all calls to one bound SA (project caps apply, per-user attribution/blocking do not) | Use `vertexai=True` + OAuth/ADC; enforce Org Policy `constraints/gcp.restrictServiceUsage` to block `generativelanguage.googleapis.com` and unnecessary `apikeys.googleapis.com` ([Section 7](#7-gemini-platform-api-call-modes-logging-attribution--blocking)) |
| Cloud Logging cost | Ingestion / retention of inference and audit logs is charged to customer projects | `_Default` exclusion filters, keep only the hub sink |
| Time to block | IAM Deny v2 propagates in **1-2 minutes**; in-flight requests complete | Detection in seconds (Pub/Sub) or at most 5 minutes |
| IAM Deny capacity | One deny policy holds roughly 500-850 principals (policy size); one resource holds 2,500 across all deny policies (fixed quota) | Since 1.8.0 policies are sharded automatically and people beyond 2,500 go to the folder / organization in rules conditioned on the project tag (`<org>/gcp-ai-caps=<project>`), so they are denied only in that project. Capacity = 2,500 per project + 2,500 per ancestor level. Warning from 80% of the capacity, only the excess is deferred (G6) |
| Per-user model limits | No native GCP mechanism | Detected from logs, blocked per project and service |
| Antigravity authorized models | No API write (console only) | `409 console_required` plus user rules |
| Org Policy | No wildcards, 500 values, propagation takes minutes | Patterns expanded against the live catalog and re-expanded hourly |
| Group sync | Requires the Cloud Identity API and the Groups Reader role; up to 5,000 members per group and 500 groups | Check `sync_error`, run `sync` manually |
| Quota increases | Reviewed by Google (hours to days) | Status tracking, webhooks |
| Gemini Enterprise | Per-seat product, only request counts tracked | `cost_basis=license` |
| Organization roles | Org Policy admin and Deny admin can only be granted at org level | `--grant-org-roles` |
| Real-time event `503` | When over-cap events arrive within 30 seconds of each other, `/v1/internal/usage-event` returns `503` on purpose (Pub/Sub redelivers) | Not an outage. Exclude this path from 5xx alerts |
| Antigravity double-count exclusion | The copy is identified by Google origin labels on the Gemini Platform log. Without those labels nothing is excluded | Check `telemetry.excluded_duplicate_requests` in responses; adjust `caps.antigravity_vertex_origin_*` |

## 18. Development and tests

```bash
pip install -r requirements-dev.txt     # (optional) full OpenAPI schema validation
./scripts/test.sh                        # offline unit and integration tests + script syntax + OpenAPI 3.1 validation
PYTHONPATH=src ALLOW_LOCAL_INSECURE=true STORAGE_BACKEND=file PROJECT_ID=my-hub python3 src/server.py
```

All tests run offline without GCP (fake Org Policy, Cloud Quotas, Discovery Engine, IAM Deny, Logging, Model Garden, Cloud Billing Catalog, Cloud Identity).

### 18.1 Live end-to-end verification

Verifies in a real project that exceeding a cap really results in HTTP 403 (user cap, group shared pool, group block,
unblock and restore, with propagation latencies in a report). A dedicated test service account is used as the subject,
so no human account is blocked.

```bash
export PROJECT_ID=<your-hub-project>
scripts/e2e_live.sh all        # setup + local API + verification + report (e2e-report-*.md)
```

Procedure and troubleshooting: [docs/live-e2e-test.md](docs/live-e2e-test.md)

## 19. Documentation

The detailed documents are written in Korean with English summaries.

| Document | Content |
|---|---|
| [docs/quickstart.md](docs/quickstart.md) | Quickstart (Korean): choosing the hub, prerequisites, install, connecting the internal dashboard, customer console and your own portal |
| [docs/architecture.md](docs/architecture.md) | Components, data flows, user attribution, groups, state store |
| [docs/enforcement-logic.md](docs/enforcement-logic.md) | Enforcement engine (IAM Deny v2 attachment points, G1-G7, per-project blocks, groups, restore rules) |
| [docs/service-accounts.md](docs/service-accounts.md) | Limits on service accounts, confirmation, preview, what is measured and blocked, upgrading to 1.9.0 and rolling back |
| [docs/cost-methodology.md](docs/cost-methodology.md) | Cost methodology (formulas, SKU dimensions, tiers, currency, overrides, examples) |
| [docs/multi-project-deployment.md](docs/multi-project-deployment.md) | Hub-and-spoke installation, user-project N:M, per-project caps, IAM, Terraform |
| [docs/model-governance.md](docs/model-governance.md) | Dynamic catalog, model policies, user and group model rules, quota API |
| [docs/webhooks.md](docs/webhooks.md) | Events, payloads, signature verification |
| [docs/preflight-checklist.md](docs/preflight-checklist.md) | Every preflight check and its remediation |
| [docs/operations-runbook.md](docs/operations-runbook.md) | Operations and incident response (price sync, inference logs, lifting group blocks, group sync) |
| [docs/security.md](docs/security.md) | Security model, permissions, threat analysis |
| [docs/entra-id-wif-guide.md](docs/entra-id-wif-guide.md) | Microsoft Entra ID (WIF) integration, verified platform limits, 205-group overage results, and Graph group sync (`scripts/sync_entra_group.py`) |
| [docs/live-e2e-test.md](docs/live-e2e-test.md) | Live end-to-end verification (real 403 enforcement check) |
| [CHANGELOG.md](CHANGELOG.md) | Release history (including the 1.3.0 breaking change) |
| [openapi.yaml](openapi.yaml) | Full OpenAPI 3.1 specification |
