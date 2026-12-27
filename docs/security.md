# 보안 가이드 (Security)

> **English summary** — The API is headless (machine-to-machine). Callers authenticate with scoped API keys
> (`gcpai_<id>_<secret>`, stored only as a per-key salted SHA-256 hash, compared in constant time) or Google-signed
> RS256 OIDC ID tokens (Cloud Scheduler, Pub/Sub push, allowlisted service accounts). A bootstrap admin key lives in
> Secret Manager and is hashed in memory at startup. Two dedicated service accounts split duties: the runtime SA reads
> and governs; only the Enforcer Job SA holds organization-level `roles/iam.denyAdmin`. The product stores policy and
> metadata only (principals, token counts, models, costs) — never prompts or responses — but the Log Router copies whole
> log entries into the audit dataset, so that dataset must be access-controlled. This document covers scopes, roles,
> data handling, audit logging, the webhook SSRF guard, rate limiting, network exposure options and a threat model.

---

## 목차

1. [인증 모델](#1-인증-모델)
2. [권한(스코프) 모델](#2-권한스코프-모델)
3. [최소 권한 역할](#3-최소-권한-역할)
4. [처리하는 데이터](#4-처리하는-데이터)
5. [감사 로깅](#5-감사-로깅)
6. [웹훅 SSRF 방어와 서명](#6-웹훅-ssrf-방어와-서명)
7. [레이트 리밋과 요청 제한](#7-레이트-리밋과-요청-제한)
8. [네트워크 노출 옵션](#8-네트워크-노출-옵션)
9. [위협 모델](#9-위협-모델)
10. [보안 점검 체크리스트](#10-보안-점검-체크리스트)

---

## 1. 인증 모델

모든 요청은 `Authorization: Bearer <token>` 헤더를 사용합니다(`GET /v1/health`만 인증 선택). 토큰에 점이 2개 있고
`gcpai_`로 시작하지 않으면 OIDC JWT로, 그 외는 API 키(또는 부트스트랩 키)로 처리합니다
([`auth.py`](../src/usage_caps_api/auth.py)).

```mermaid
flowchart TD
    R["Authorization: Bearer token"] --> Q{"JWT 형태이고 gcpai_ 접두사 아님?"}
    Q -->|"예"| O["OIDC 검증: RS256, iss=accounts.google.com, email_verified, audience"]
    O --> L{"email이 허용 목록 또는 런타임 SA?"}
    L -->|"예"| C1["Caller auth_type=oidc"]
    L -->|"아니오"| F1["403 forbidden"]
    Q -->|"아니오"| B{"부트스트랩 키 해시 일치?"}
    B -->|"예"| C2["Caller auth_type=bootstrap (모든 스코프)"]
    B -->|"아니오"| K["gcpai_id_secret 파싱 → salt+SHA-256 비교 → 폐기/만료 확인"]
    K --> C3["Caller auth_type=api_key (키의 스코프)"]
```

### 1.1 API 키

| 항목 | 구현 |
|---|---|
| 형식 | `gcpai_<key_id>_<secret>` — `key_id`는 12자리 hex(`secrets.token_hex(6)`), `secret`은 `secrets.token_urlsafe(32)` |
| 저장 | GCS 상태 버킷 `api_keys.json`에 키별 랜덤 salt(`token_hex(16)`) + `SHA-256("<salt>:<secret>")`만 저장. 평문은 **생성 응답에서 한 번만** 반환 |
| 비교 | `hmac.compare_digest` (상수 시간) |
| 수명 | 선택적 `expires_at`(RFC 3339), 폐기(`revoked_at`/`revoked_by`), `last_used_at`(최대 5분 간격 갱신) |
| 한도 | 최대 500개 |
| 관리 | `GET/POST /v1/admin/api-keys`, `DELETE /v1/admin/api-keys/{key_id}`(`admin`), CLI `python -m usage_caps_api.cli keys create/list/revoke` |
| 표시 | 목록에는 `prefix`(`gcpai_<id>_<앞 4자>...`)만 노출 |

> [!NOTE]
> salted SHA-256은 키 자체가 256비트 수준의 무작위 값이므로 사전/무차별 대입에 대해 충분합니다(사람이 고른 비밀번호용
> 느린 해시가 필요한 경우가 아님). 그래도 `api_keys.json`이 노출되지 않도록 버킷 접근을 최소화하세요.

### 1.2 Google OIDC (서비스 간 호출)

| 검증 항목 | 내용 |
|---|---|
| 알고리즘 | 헤더 `alg`가 `RS256`이 아니면 거부, 토큰 길이 ≤ 8192 |
| 서명 | `google.oauth2.id_token.verify_token`, Google 인증서(`https://www.googleapis.com/oauth2/v1/certs`, 1시간 캐시), 시계 오차 10초 |
| 발급자 | `accounts.google.com` 또는 `https://accounts.google.com` |
| 이메일 | `email_verified == true` 필수 |
| audience | `PUBLIC_BASE_URL + 요청 경로`, `PUBLIC_BASE_URL`, `PUBLIC_BASE_URL + "/"` 중 하나 — `PUBLIC_BASE_URL` 미설정 시 OIDC 전면 거부 |
| 허용 주체 | `OIDC_ALLOWED_SERVICE_ACCOUNTS`(`auth.oidc_allowed_service_accounts`) + `OIDC_INTERNAL_SERVICE_ACCOUNTS`(`auth.oidc_internal_service_accounts`) + 자기 런타임 SA(환경변수 `RUNTIME_SERVICE_ACCOUNT`, 없으면 Cloud Run 메타데이터 서버의 기본 SA) |
| 부여 스코프 | `OIDC_ALLOWED_SERVICE_ACCOUNTS` 주체: `OIDC_DEFAULT_SCOPES`(`auth.oidc_default_scopes`) 및 SA별 `OIDC_SA_SCOPES` 매핑. `OIDC_INTERNAL_SERVICE_ACCOUNTS` 전용 주체: **`internal:pubsub`만** 부여(`oidc_default_scopes` 미부여). 런타임 SA: `caps:write`, `caps:read`, `usage:read`, `internal:pubsub` 보장 |
| `internal:pubsub` 부여 대상 | (1) 런타임 SA, (2) 환경변수 `OIDC_INTERNAL_SERVICE_ACCOUNTS` / `config.yaml`의 `auth.oidc_internal_service_accounts`에 명시된 SA만 |

사용처: Pub/Sub 푸시(`/v1/internal/usage-event`, 런타임 SA 서명), Cloud Scheduler 가격 동기화
(`/v1/internal/pricing/sync`, Terraform — 런타임 SA 서명), 허용된 외부 GCP 워크로드(일반 API만).

> [!NOTE]
> 외부 SA를 `OIDC_ALLOWED_SERVICE_ACCOUNTS`에 넣어도 `/v1/internal/*`은 호출할 수 없습니다. 별도 푸시/스케줄러 SA가
> 내부 엔드포인트를 호출해야 한다면 환경변수 `OIDC_INTERNAL_SERVICE_ACCOUNTS`(또는 `config.yaml`의
> `auth.oidc_internal_service_accounts`)에 명시하세요. `OIDC_INTERNAL_SERVICE_ACCOUNTS`에만 등록된 SA는
> `OIDC_ALLOWED_SERVICE_ACCOUNTS`에 넣지 않아도 인증되며 **`internal:pubsub` 스코프만** 부여받습니다(불필요한
> `caps:write` 노출 차단). 일반 OIDC 호출자의 스코프는 `OIDC_DEFAULT_SCOPES` 및 SA별 `OIDC_SA_SCOPES`로
> 최소화할 수 있습니다.

`internal:pubsub`을 가진 주체는 푸시 메시지의 **내용**을 정합니다. 토픽에 게시할 수 있는 주체가 넣은 메시지도 Pub/Sub이
같은 OIDC 토큰으로 전달합니다. 그래서 `/v1/internal/usage-event`는 푸시된 로그 항목만으로 사용자를 정지하지 않습니다
(`services/usage_events.py` `confirm_items`, `services/user_model_rules.py` `check_event`):

| 상황 | 동작 |
|---|---|
| 모델 규칙 위반이고 규칙이 `on_violation: block_service`, 호출자에게 `users:write`/`admin`이 없음(Pub/Sub 푸시) | 위반 근거가 된 항목(해당 이벤트 + RPM/TPM이면 최근 1분 창의 항목)을 Cloud Logging에서 `insertId`로 다시 읽습니다. 같은 관리 대상 프로젝트의 같은 로그에 있고 같은 사용자의 항목일 때만 인정하며, 모델·프로젝트·토큰 수는 **다시 읽은 항목**의 값으로 판정합니다 |
| 다시 읽은 항목으로도 위반 | 기존과 같이 즉시 정지 + 알림(`model_violation_blocked`) |
| Cloud Logging이 항목을 돌려주지 않음 / 읽기 실패 / `insertId` 없음 | 정지하지 않고 `429`(Retry-After 10초)로 응답해 Pub/Sub이 재전송. 처음 본 시각(또는 항목 타임스탬프)에서 120초가 지나면 위반을 `notify`로 기록·알림(사용자·유형·모델·일 단위 1회)하고 정지하지 않음 |
| 호출자가 `users:write` 또는 `admin` 보유 | 재조회 없이 기존 동작(이 호출자는 `POST /v1/users/{email}/block`으로 직접 정지할 수 있음) |
| 규칙이 `notify`이거나 배포가 `models.violation_action=notify` | 재조회 없음(정지가 일어나지 않음) |

재조회는 인스턴스당 분당 30회로 제한됩니다(초과분은 "읽기 실패"와 같이 처리). 지출 캡 경로는 푸시 내용으로 정지하지
않습니다: 캡 초과로 보이면 집행 주기를 시작할 뿐이고, 집행 주기는 사용량을 사용량 소스에서 다시 집계합니다. 임계치 웹훅
(`cap.threshold_reached`, `cap.exceeded`, `group.cap_*`)은 푸시 내용으로 계산되므로 위조 메시지로 알림이 발생할 수는 있습니다.

> [!NOTE]
> 재조회가 막는 것은 "Cloud Logging에 없는 요청"을 근거로 한 정지입니다. 관리 대상 프로젝트에 로그 항목을 **쓸 수 있는**
> 주체(`logging.logEntries.create`)가 추론 로그와 같은 이름의 로그에 항목을 써 넣는 경우는 구분하지 못합니다(정기 집행
> 주기도 같은 로그를 읽습니다). 관리 대상 프로젝트의 로그 쓰기 권한과 토픽 게시 권한을 최소화하세요.

### 1.3 부트스트랩 관리자 키

- `deploy.sh`가 `gcpai_…` 형식 키를 생성해 Secret Manager `<service>-bootstrap-key`에 저장하고, Cloud Run에
  `BOOTSTRAP_ADMIN_KEY`(`:latest`)로 주입합니다. 런타임 SA에만 `roles/secretmanager.secretAccessor`.
- 서버는 기동 시 무작위 salt로 **메모리에서만** 해시하고 평문을 보관하지 않습니다. 모든 스코프(`admin` 포함)를 갖습니다.
- 운영 안정화 후 전용 `admin` 키를 발급하고 부트스트랩 키는 비상용으로만 사용하거나 제거하세요
  ([operations-runbook.md §7.3](operations-runbook.md#73-부트스트랩-관리자-키)).

### 1.4 로컬 개발 우회

`ALLOW_LOCAL_INSECURE=true`일 때만 루프백 주소에서, 프록시 헤더(`X-Forwarded-For`, `Forwarded`, `X-Real-IP`)가 없는
요청을 인증 없이 허용합니다. Cloud Run(`K_SERVICE` 존재)에서는 **설정 로드 단계에서 거부**되어 기동하지 않습니다.

### 1.5 Cloud Run Invoker IAM 이중 헤더 인증 (`X-Serverless-Authorization`)

조직 정책 `constraints/run.managed.requireInvokerIam`과 도메인 제한 공유(DRS)가 함께 적용되어
`CLOUD_RUN_INVOKER_IAM=true`로 배포된 환경에서는 Cloud Run 엣지가 `roles/run.invoker`를 보유한 주체의 Google OIDC ID
토큰을 먼저 검증합니다. 이때 API 키(`gcpai_...`)를 사용하는 포털·클라이언트는 두 헤더를 함께 보내야 합니다:

- `X-Serverless-Authorization: Bearer <Google OIDC ID 토큰>` (대상 `audience` = `PUBLIC_BASE_URL`, Cloud Run 엣지가 검증)
- `Authorization: Bearer gcpai_<id>_<secret>` (Cloud Run이 수정 없이 전달하며, Caps API가 스코프를 검증)

보안 보장(SEC-P0-01): `X-Serverless-Authorization` 또는 `X-Goog-IAP-JWT-Assertion` 헤더가 요청에 포함된 경우,
Cloud Run은 `Authorization` 헤더를 검증하지 않고 그대로 전달하므로 Caps API는 `Authorization` 안의 서명 제거
토큰(`SIGNATURE_REMOVED_BY_GOOGLE`)을 **항상 거부**합니다(이름 있는 `run.invoker` 호출자의 OIDC 사칭 차단).
Python 클라이언트(`examples/python/caps_client.py`)는 `id_token_provider` 인자로 이 이중 헤더를 자동 지원합니다.

## 2. 권한(스코프) 모델

| 스코프 | 대표 엔드포인트 |
|---|---|
| `usage:read` | `GET /v1/usage/users`, `/v1/usage/users/{email}`, `/v1/usage/months`, `/v1/usage/facts`, `/v1/usage/exports…`, `/v1/usage/groups…`(그룹 사용량), `/v1/users/{email}/projects`, `/v1/billing/users`, `/v1/usage/models`(또는 `models:read`), `/v1/pricing`(또는 `models:read`), `/v1/projects/{id}/vertex-logging`(또는 `admin`) |
| `caps:read` | `GET /v1/caps/policy`, `/v1/caps/users`, `/v1/caps/projects`, `/v1/caps/groups…`, `GET /v1/groups…`(또는 `users:write`), `GET /v1/users/{email}/groups`(또는 `usage:read`), `/v1/audit-logs`(또는 `admin`), `/v1/operations` |
| `caps:write` | `PUT /v1/caps/policy`, `PUT/DELETE /v1/caps/users/{email}`, `POST /v1/caps/users/batch`(항목별 `caps:write`/`users:write` 검증), `PUT/DELETE /v1/caps/groups/{id}`(그룹 지출 캡), `POST /v1/caps/enforce`, `PUT /v1/caps/projects/{id}`, `POST /v1/caps/projects/{id}/lift` |
| `users:write` | `POST /v1/users/{email}/block`, `/unblock` (선택 `projects`), `POST /v1/caps/users/batch`(차단/해제·오버라이드 항목). 그룹 관리: `POST/PATCH/DELETE /v1/groups…`, `POST /v1/groups/{id}/members`, `/exclusions`, `/block`, `/unblock`, `/sync`. 그룹 조회 `GET /v1/groups…`(또는 `caps:read`) |
| `models:read` | `GET /v1/models…`, `/v1/model-access…`, `/v1/gemini-enterprise/apps…`, `/v1/antigravity/models`, `/v1/model-rules…`, `/v1/model-violations`, `GET /v1/groups/{id}/model-rules`, 정책 미리보기 |
| `models:write` | `POST /v1/models/sync`, `PUT/DELETE /v1/model-access/{scope_type}/{scope_id}`, `bulk-apply`, `reconcile`, GE 앱 모델 변경, 모델 규칙 쓰기·평가, `PUT/DELETE /v1/groups/{id}/model-rules` |
| `quotas:read` | `GET /v1/rate-limits…`, `/v1/projects/{id}/rate-limits…`, `/v1/quota-requests…` |
| `quotas:write` | `PATCH /v1/projects/{id}/rate-limits/{limit_id}`, `POST /v1/quota-requests`, `/cancel`, 사용자 레이트 리밋 쓰기 |
| `admin` | 위 모든 스코프 포함 + `/v1/admin/api-keys`, `/v1/admin/webhooks` (`GET`/`POST`/`PATCH`/`DELETE`/`/test`/`/dlq`/`/dlq/replay`), `/v1/admin/readiness`, `POST /v1/projects/{id}/vertex-logging/enable`, `POST /v1/vertex-logging/enable` |
| `internal:pubsub` (OIDC 전용, 키에 부여 불가) | `POST /v1/internal/usage-event`, `/v1/internal/pricing/sync` (또는 `admin`) — 런타임 SA와 `auth.oidc_internal_service_accounts`만 보유 |

스코프를 넘나드는 세 가지 규칙(코드: `caps._require_override_scope`, `user_model_rules.require_block_authority`, `groups.discover_cloud_identity_groups`):

- **직접 차단·예외 오버라이드(`type: block` / `type: allow`)는 `users:write`도 필요합니다.**
  `PUT/DELETE /v1/caps/users/{email}`과 `PUT/DELETE /v1/caps/groups/{id}`는 지출 한도(`type: limit`)만 다룰 때
  `caps:write`로 충분하지만, 들어오는 규칙 또는 기존 규칙이 `type: block`이나 `type: allow`이면 즉시 IAM Deny 정책을
  변경하므로 `users:write`(또는 `admin`)가 추가로 필요하며 없으면 `403 insufficient_scope`를 반환합니다.

- **사용자 정지를 유발하는 설정은 `users:write`도 필요합니다.** 모델 규칙(`PUT /v1/model-rules/default`,
  `/v1/users/{email}/model-rules`, `/v1/groups/{id}/model-rules`)과 사용자 레이트 리밋(`PUT /v1/rate-limits/users/{email}`)에서
  `on_violation: block_service`를 **새로** 설정하려면(규칙이 없었거나 `notify`였던 대상) 엔드포인트 스코프에 더해
  `users:write` 또는 `admin`이 있어야 하며, 없으면 `403 forbidden`입니다. 배포 기본값이 `models.violation_action=block_service`
  일 때 `on_violation`을 생략한 요청도 여기에 해당합니다. 이미 `block_service`인 규칙의 다른 필드 변경, `notify` 규칙,
  조회·삭제는 엔드포인트 스코프만으로 그대로 동작합니다. 따라서 `models:write`/`quotas:write`만 가진 키는 **이미
  `block_service`인 규칙의 대상 모델·한도를 바꿀 수는 있습니다**(그 규칙을 만든 쪽이 `users:write`를 가졌던 것).
  `POST /v1/model-rules/evaluate`(`models:write`)는 저장된 규칙을 평가할 뿐 규칙을 바꾸지 않습니다.
- **`GET /v1/groups/discover`의 멤버 주소는 `users:write`(또는 `admin`)에만 반환됩니다.** `caps:read`만 있는 키는 그룹
  메타데이터와 `member_count`를 받고 `members`는 빈 목록입니다. `customer_id` 파라미터는 이 배포의 Cloud Identity 고객
  (`CLOUD_IDENTITY_CUSTOMER_ID` = `hub.customer_id`, 없으면 `ORG_ID` 조직의 `directoryCustomerId`)과 다르면 `403`으로
  거부합니다. 둘 다 알 수 없는 배포에서는 대조할 값이 없어 파라미터를 그대로 사용하므로, 조직 없이 쓰는 배포는
  `CLOUD_IDENTITY_CUSTOMER_ID`를 설정하세요.
- `POST /v1/caps/projects/{id}/lift`(`caps:write`)는 결제 예산 방식에서 대상 프로젝트가 현재 관리 범위(`all_projects`)에
  있는지 확인하지 않습니다. 이 제품이 만든 예산(프로젝트·서비스 필터 일치)만 해제하며, 관리 범위에서 빠진 프로젝트의
  캡을 해제할 수 없게 되는 것을 피하려는 동작입니다(`services/spend_caps.py` `lift_project_cap`, `_not_owned`).

키 발급 시 업무별로 최소 스코프만 부여하세요. 예: 사용량 대시보드 `usage:read`, 사내 포털 `usage:read,caps:read,
caps:write,users:write`, 모델 관리 도구 `models:read,models:write`.

## 3. 최소 권한 역할

두 개의 전용 서비스 계정으로 권한을 분리합니다(상세 표:
[multi-project-deployment.md §3](multi-project-deployment.md#3-서비스-계정별프로젝트별-iam-부여)).

| 주체 | 핵심 권한 | 의도적으로 **없는** 권한 |
|---|---|---|
| 런타임 SA `ai-usage-caps-api` | 로그·BigQuery 읽기(`logging.viewer`, `privateLogViewer`, `bigquery.dataViewer`, `jobUser`), 감사 로그 쓰기(`logging.logWriter`), 쿼터(`cloudquotas.admin`), GE 앱(`discoveryengine.editor`), 조직 `iam.denyReviewer`(읽기만), 조직 `orgpolicy.policyAdmin`(모델 거버넌스), 1권한 커스텀 역할 `gcpAiCapsVertexLoggingReader`(`aiplatform.endpoints.fetchPublisherModelConfig`) | IAM Deny 정책 쓰기(`iam.denyAdmin`), 프로젝트 IAM 변경, SA 키, **결제 계정·Billing Export 데이터 읽기**(단가는 공개 Cloud Billing Catalog API), Gemini Platform 로그 설정 쓰기(`setPublisherModelConfig` — 필요 시 별도 부여), Google Admin의 그룹 쓰기 권한 |
| 집행 SA `ai-usage-caps-enforcer` | 조직 `iam.denyAdmin`, 로그·BigQuery 읽기 | 조직 정책 쓰기, 쿼터, Discovery Engine |
| 싱크 writer identity | 감사 **데이터세트에만** WRITER, 허브 토픽에만 publisher | 프로젝트 수준 BigQuery 권한 |
| Pub/Sub 서비스 에이전트 | 런타임 SA에 대한 `iam.serviceAccountTokenCreator`(푸시 OIDC) | — |

- 위 표의 런타임 SA 역할 외에 허브 프로젝트에는 사전 점검(readiness)용 읽기 역할 `roles/browser`,
  `roles/monitoring.viewer`, `roles/serviceusage.serviceUsageConsumer`, `roles/compute.networkViewer`,
  `roles/pubsub.viewer`, `roles/cloudscheduler.viewer`, `roles/run.viewer`가 부여됩니다(`terraform/main.tf`의
  `api_roles`). 집행 Job 실행을 위해 런타임 SA는 해당 Job에 `roles/run.jobsExecutor`·`roles/run.viewer`를 가집니다.
- 선택 기능: Cloud Billing 예산 기반 지출 캡(`spend_caps_enabled` + `billing_account_id` + `grant_billing_roles`)을
  켜면 런타임 SA에 결제 계정의 `roles/billing.costsManager`가 추가됩니다. 기본값에서는 결제 계정 권한이 없습니다.
- SA 키를 만들지 않습니다(`iam.disableServiceAccountKeyCreation` 강제 환경과 호환).
- 상태 버킷: 균일 버킷 수준 접근, 공개 액세스 차단, 버전 관리. 두 SA에만 `roles/storage.objectAdmin`(버킷 범위).
- IAM Deny 정책은 제품이 관리하는 정책 ID(`gcp-ai-caps-` 접두사, 기본 `gcp-ai-caps-managed`)만 다루며, 다른 정책이나
  알 수 없는 규칙이 있으면 "foreign"으로 보고 건드리지 않습니다. 거부 권한은 서비스별 3개
  (`businessaicode.googleapis.com/locations.generateContent`, `aiplatform.googleapis.com/endpoints.predict`,
  `discoveryengine.googleapis.com/assistants.assist`)로 한정됩니다.

### 3.1 Google Group 동기화 (Cloud Identity API)

그룹에 `google_group`(그룹 이메일)을 지정하면 멤버를 Google Group에서 가져옵니다(수동 `POST /v1/groups/{id}/sync`, 거버넌스 주기에서 시간 단위 자동 동기화).

| 항목 | 내용 |
|---|---|
| 필요 API | 허브 프로젝트에서 **Cloud Identity API**(`cloudidentity.googleapis.com`) 사용 설정 |
| 필요 권한 | 런타임 SA에 Google Admin 콘솔의 **Groups Reader** 관리자 역할 부여 (Admin 콘솔 > 계정 > 관리자 역할 > Groups Reader > 관리자 할당 > 서비스 계정) |
| 접근 범위 | **읽기 전용**. `groups:lookup`, `memberships:searchTransitiveMemberships`(중첩 그룹 포함), 실패 시 직접 멤버십 목록으로 대체. 그룹을 만들거나 수정하지 않음 |
| 가져오는 데이터 | 멤버의 이메일(`preferredMemberKey`)만. 이름·프로필 등 다른 디렉터리 속성은 읽지 않음 |
| 필터 | 서비스 계정(`*.gserviceaccount.com`)과 그룹 자신은 제외, 그룹당 최대 5,000명 |
| 저장 | `groups.json`의 `synced_members`, `synced_at`, `sync_error` |

> [!NOTE]
> Google Group 동기화를 쓰지 않으면(명시적 `members`만 사용) Cloud Identity API와 Groups Reader 역할은 필요 없습니다. 권한이 없으면 동기화는 실패하고 `sync_error`에 오류가 기록되며, 기존 동기화 멤버는 그대로 유지됩니다.

### 3.2 실제 배포에서 확인한 값 (검증 환경, v1.6.3 배포, 2026-12-18 읽기 조회)

`gcloud projects get-iam-policy`, `gcloud organizations get-iam-policy`와 리소스별 `get-iam-policy`로 읽은 두 서비스 계정의
바인딩입니다(허브 1개 + 관리 대상 프로젝트 1개 구성). 조건부 바인딩과 사용자 관리 키는 없었습니다. 결제 계정의 IAM은
조회하지 않았습니다(이 배포는 지출 캡이 꺼져 있음).

| 주체 | 범위 | 부여된 역할 | 판정 |
|---|---|---|---|
| 런타임 SA | 허브 프로젝트 | `browser`, `logging.viewer`, `logging.privateLogViewer`, `logging.logWriter`, `monitoring.viewer`, `bigquery.dataViewer`, `bigquery.jobUser`, `serviceusage.serviceUsageConsumer`, `compute.networkViewer`, `pubsub.viewer`, `cloudscheduler.viewer`, `run.viewer` | 읽기와 감사 로그 쓰기. 위 표와 일치 |
| 런타임 SA | 허브 프로젝트 | `cloudquotas.admin` | 쿼터 조회·요청 기능용. 쿼터 기능을 쓰지 않으면 `cloudquotas.viewer`로 충분 |
| 런타임 SA | 허브 프로젝트 | `discoveryengine.editor` | Gemini Enterprise 앱의 모델 설정 변경용. 넓음: 그 기능에 필요한 권한만 담은 커스텀 역할로 좁힐 수 있음 |
| 런타임 SA | 허브 프로젝트 | 커스텀 `gcpAiCapsVertexLoggingReader` | 권한 1개(`aiplatform.endpoints.fetchPublisherModelConfig`): 추론 로그 설정 조회 |
| 런타임 SA | 관리 대상 프로젝트 | `browser`, `logging.viewer`, `logging.privateLogViewer`, `monitoring.viewer`, `bigquery.dataViewer`, `serviceusage.serviceUsageConsumer`, `cloudquotas.admin`, `discoveryengine.editor`, 커스텀 `gcpAiCapsVertexLoggingReader` | 허브와 같은 기준 |
| 런타임 SA | 조직 | `iam.denyReviewer` | 거부 정책 읽기 |
| 런타임 SA | 조직 | `orgpolicy.policyAdmin` | 모델 조직 정책 쓰기용. **조직의 모든 조직 정책을 바꿀 수 있는 역할**이므로 모델 거버넌스를 쓰지 않으면 제거하고 `ALLOW_ORG_POLICY_WRITES=false`로 두세요 |
| 런타임 SA | 상태 버킷 | `storage.objectAdmin`, `storage.legacyBucketReader` | 버킷 범위 |
| 런타임 SA | 부트스트랩 키 시크릿 | `secretmanager.secretAccessor` | 시크릿 범위 |
| 런타임 SA | 집행 Job | `run.jobsExecutor`, `run.viewer` | Job 범위 |
| 집행 SA | 조직 | `iam.denyAdmin` | 거부 정책 쓰기. 이 계정만 보유 |
| 집행 SA | 허브 프로젝트 | `browser`, `logging.viewer`, `logging.privateLogViewer`, `logging.logWriter`, `monitoring.viewer`, `bigquery.dataViewer`, `bigquery.jobUser`, `serviceusage.serviceUsageConsumer`, `cloudquotas.viewer` | 읽기와 로그 쓰기 |
| 집행 SA | 관리 대상 프로젝트 | `browser`, `logging.viewer`, `logging.privateLogViewer`, `monitoring.viewer`, `bigquery.dataViewer`, `cloudquotas.viewer` | 읽기 |
| 집행 SA | 상태 버킷 | `storage.objectAdmin`, `storage.legacyBucketReader` | 버킷 범위 |
| Pub/Sub 서비스 에이전트 | 런타임 SA | `iam.serviceAccountTokenCreator` | 푸시 구독의 OIDC 토큰 발급 |
| Cloud Logging 서비스 에이전트(허브, 관리 대상 프로젝트) | 사용량 이벤트 토픽 | `pubsub.publisher` | 토픽 수준 게시자는 이 둘뿐. 프로젝트 수준 Pub/Sub 권한을 가진 주체도 게시할 수 있음 |
| `allUsers` | API Cloud Run 서비스 | `run.invoker` | 기본 배포(공개 엣지 + API 키 인증, [8장](#8-네트워크-노출-옵션)) |

같은 조회에서 확인한 것: 푸시 구독은 `/v1/internal/usage-event`로 보내며 런타임 SA의 OIDC 토큰과 audience를 사용합니다.
실시간 사용량 이벤트의 Cloud Logging 재조회([1.2](#12-google-oidc-서비스-간-호출))에 쓰는 `entries:list` 필터
(`logName="…" AND insertId=("…")`)는 Gemini Platform 추론 로그에서 실제 항목 1건을 돌려주었고, 반환된 `logName`이 코드가
비교하는 형식(`projects/PROJECT/logs/aiplatform.googleapis.com%2Finference_request`)과 같았습니다. Antigravity 추론 로그는
조회 기간(14일)에 항목이 없어 확인하지 못했습니다.

## 4. 처리하는 데이터

### 4.1 제품이 읽고 저장하는 것

| 데이터 | 출처 | 저장 위치 |
|---|---|---|
| 사용자 주체(이메일/워크포스 주체), 모델 ID, 서피스, 요청 수, 토큰 수(`promptTokenCount`, `candidatesTokenCount`, 캐시 토큰 등), 트래픽 유형, 타임스탬프, 추정 비용 | Cloud Logging / BigQuery 로그의 **메타데이터 필드** (Gemini Platform은 추론 요청 메타데이터 로그 `usageMetadata`·`trafficType`·커스텀 헤더 라벨) | 응답 시 계산. 정지·위반 기록(사용량 수치 포함)은 `user_caps.json`, `user_model_rules.json` |
| `uid` → 사용자 매핑 (헤더 라벨에 이메일 대신 `uid`를 보낼 때 해석용) | 사용량·캡 규칙에서 관측된 사용자 | `user_directory.json` |
| 공식 SKU 단가·환율 | 공개 Cloud Billing Catalog API | `pricing.json` |
| 캡 정책, 차단/해제, 모델 정책 의도, 쿼터 요청, 작업 | API 호출 | GCS 상태 버킷 |
| API 키 해시, 웹훅 구독(URL, **서명 시크릿**) | 관리 API | `api_keys.json`, `webhooks.json` |
| 감사 이벤트(행위자, 대상, 세부) | 모든 변경 작업 | Cloud Logging + `audit_local.json`(최근 2,000건) |

> [!IMPORTANT]
> 제품 코드는 **프롬프트·응답 본문을 읽거나 저장하지 않습니다**. 사용량 파서는 `usageMetadata`의 토큰 수와 모델·주체
> 같은 메타데이터만 추출합니다(`services/usage.py`, `services/usage_events.py`). 실시간 푸시 메시지도 처리 후 저장하지
> 않으며 메모리 트래커에만 잠시 유지됩니다. Gemini Platform 추론 요청 **메타데이터** 로그는 요청/응답 본문을 기록하지 않습니다.
> 결제 계정 데이터(Billing Export)는 읽지 않습니다.

> [!NOTE]
> 포털이 보내는 헤더 `x-goog-agent-platform-observability-label-user`의 값은 고객 프로젝트의 Cloud Logging에 기록됩니다.
> 이메일 노출을 줄이려면 이 API가 반환하는 가명 `uid`(16자리 해시)를 값으로 보내세요(이 API가 이미 아는 사용자만 해석됨).
>
> 기본 `uid`는 이메일과 소스에 있는 상수의 SHA-256이라 **이메일을 아는 사람은 누구나 계산할 수 있습니다**(식별자일 뿐
> 비밀이 아님). 환경변수 `UID_HASH_KEY`(배포별 비밀, 32자 이상, Secret Manager 권장)를 설정하면 `uid`가
> `HMAC-SHA256(key, email)` 앞 16자로 바뀌어 키 없이는 계산할 수 없습니다(`identity.py` `uid_for`). 설정 시 주의:
> (1) API 응답의 `uid` 값이 모두 바뀌므로 `uid`를 저장해 둔 클라이언트는 다시 받아야 합니다. (2) 기존 `uid`를 헤더
> 라벨로 보내는 게이트웨이와 이미 기록된 로그는 계속 해석됩니다(기존 값도 입력으로 인정). (3) API 서비스와 집행 Job에
> 같은 값을 넣어야 합니다. (4) 설치 스크립트·Terraform에는 이 변수를 주입하는 옵션이 아직 없습니다(수동 설정).
> 32자 미만이면 경고를 남기고 기존 방식으로 동작합니다.

### 4.2 고객 환경에 남는 것 (제품 외부)

- Log Router 싱크(`<service>-ai-logs`)는 필터에 맞는 **로그 항목 전체**를 감사 BigQuery 데이터세트로 복사합니다.
  어떤 필드가 포함되는지는 Google 로그 스키마에 따릅니다(예: `discoveryengine.googleapis.com/gen_ai_user_message`,
  `cloudaudit.googleapis.com/data_access`, `aiplatform.googleapis.com/inference_request`). 이 데이터세트는 민감 데이터로
  취급하고 접근을 제한하세요(런타임/집행 SA는 `bigquery.dataViewer`만 보유).
- Pub/Sub 토픽에는 Antigravity `inference_response`와 Gemini Platform `inference_request` 로그 항목이 흐릅니다. Terraform 구독은 메시지 보존 600초입니다.
- Gemini Platform 추론 요청 메타데이터 로깅은 teardown 후에도 켜진 상태로 남습니다(Cloud Logging 요금 지속 — 필요 시 프로젝트별로 끄기).
- Enforcer Job 표준 출력 요약은 이메일을 `<email>`로 치환합니다.

## 5. 감사 로깅

- API를 통한 변경 작업은 `write_audit()`로 기록됩니다: Cloud Logging 로그 `projects/<HUB>/logs/<caps.audit_log_name>`
  (기본 `gcp-ai-usage-caps-audit`, 심각도 `NOTICE`, `jsonPayload`) + 상태 버킷 링 버퍼(`audit_local.json`, 최근 2,000건).
- 한계(코드 기준): (1) 링 버퍼는 2,000건을 넘으면 오래된 항목부터 밀려납니다. (2) Cloud Logging 기록은 best-effort이며
  실패해도 요청은 성공합니다. 실패는 서버 로그에 **WARNING**으로 남습니다(`usage_caps_api.audit`, 문구
  `Cloud Logging audit write failed action=… kind=… status=…`; 액션 이름과 오류 종류만 담고 감사 항목 내용은 담지 않음.
  분당 1줄로 제한하고 그 사이 실패 횟수를 `suppressed_since_last_warning`으로 표시). 이 문구로 로그 기반 알림을 만들어
  기록 실패를 감시하고, 장기·무결성 보관이 필요하면 감사 로그를 보존 잠금 버킷/싱크로 보내세요.
- CLI(`python -m usage_caps_api.cli keys create/revoke`)로 한 키 발급·폐기도 HTTP 엔드포인트와 같은 `api_key.created`/
  `api_key.revoked` 항목을 남깁니다(`actor`·`auth_type`이 `cli`, `details.operator`는 명령을 실행한 OS 사용자 이름. 키
  평문은 기록하지 않음). 가격 동기화(`POST /v1/internal/pricing/sync`)는 `pricing.synced` 항목을 남깁니다(스캔·실패
  서비스 수, 모델 수, 통화, 거부된 환율).
- `webhook.created` 항목의 `details.url`은 스킴과 호스트만 남깁니다(`https://host/***`). 감사 로그는 `caps:read`로
  읽을 수 있지만 웹훅 목록은 `admin` 전용이고, 웹훅 URL의 경로·쿼리에는 수신 서비스의 자격 증명이 들어 있을 수 있기 때문입니다.
- 감사 항목을 수정·삭제하는 API는 없습니다(`GET /v1/audit-logs`만 제공).
- 필드: `id`(`aud_…`), `timestamp`, `action`, `actor`(키 ID `key:<id>` / OIDC 이메일 / `bootstrap-admin` / `system`),
  `auth_type`, `target`, `details`.
- 대표 액션: `api_key.created`, `api_key.revoked`, `webhook.created`, `webhook.updated`, `webhook.tested`, `webhook.deleted`, `webhook.dlq_replayed`, `user.blocked`,
  `user.unblocked`, `caps.enforce`, `caps.project.lifted`, `model_policy.updated`, `ge_models.updated`,
  `ge_models.bulk_updated`, `user_model_rule.violation`, `quota_request.created`, `quota_request.status_changed`,
  `quota_request.cancelled`, `group.created`, `group.deleted`, `group.members.updated`, `group.exclusions.updated`,
  `group.synced`, `group.sync_failed`, `group.blocked`, `group.unblocked`, `caps.group.updated`, `caps.group.deleted`,
  `group_model_rule.updated`, `group_model_rule.deleted`, `pricing.synced`.
- 조회: `GET /v1/audit-logs`(`caps:read` 또는 `admin`). 장기 보관은 Cloud Logging 버킷 보존 기간/싱크로 설정하세요.
- 추가로 Google Cloud 자체 감사 로그(Admin Activity)에 IAM Deny·조직 정책·쿼터 변경이 런타임/집행 SA 이름으로 남습니다.

## 6. 웹훅 SSRF 방어와 서명

| 단계 | 검사 (`config.valid_https_url`) |
|---|---|
| 등록 시 (`POST /v1/admin/webhooks`) | `https` 스킴만, 길이 ≤ 2048, 제어 문자 금지, URL 내 사용자 정보(`user:pass@`) 금지, 호스트 `localhost`/`metadata.google.internal`/`*.local`/`*.internal`/`*.localhost` 금지, IP 리터럴이면 사설·루프백·링크로컬·예약·멀티캐스트 금지, 축약·8진·16진 IPv4 표기 금지, 점 없는 호스트명 금지. 등록 시점에도 DNS를 해석해 비공인 주소면 거부(해석 불가 호스트는 경고와 함께 등록) |
| 전송 시 | 위 검사 + DNS를 한 번 해석해 **모든 주소가 공인 IP**일 때만 진행(`config.resolve_public_ips`) |
| 연결 | 검사한 IP로 **직접 연결**(`_PinnedHTTPSConnection`: 검사와 연결 사이에 DNS를 다시 조회하지 않음). TLS 인증서는 원래 호스트 이름으로 검증 |
| 리디렉션 | HTTP 3xx 응답은 따라가지 않고 전송 실패로 처리 |
| 전송 · 재시도 · DLQ | 시도당 타임아웃 5초. 일시 오류(`429`/`5xx`/네트워크) 시 지수 백오프 재시도(단건 2회 / 배치 1회) 및 배치 서킷 브레이커(연속 2회 실패 시 `circuit_open`). 실패한 주요 단발 이벤트는 영구 DLQ에 저장되어 `GET /v1/admin/webhooks/dlq`·`POST /v1/admin/webhooks/dlq/replay`로 조회·재전송 가능. 4종 포맷(`generic`, `slack`, `google_chat`, `teams`) 지원 |

서명: `X-Signature-256: sha256=HMAC_SHA256(secret, "{X-Webhook-Timestamp}.{body}")`. 시크릿(`whsec_...`)은 생성 또는
`PATCH /v1/admin/webhooks/{webhook_id}` (`{"rotate_secret": true}`) 시 한 번만 반환되고 GET에는 노출되지 않습니다.
연결·서명 검증 테스트는 `POST /v1/admin/webhooks/{webhook_id}/test`를 사용하세요. 검증 코드는
[operations-runbook.md §6](operations-runbook.md#6-웹훅-서명-검증), 33종 이벤트 형식은 [webhooks.md](webhooks.md).

> [!CAUTION]
> 남은 위험: 웹훅 시크릿은 HMAC 서명에 쓰이는 대칭 키라서 상태 버킷(`webhooks.json`)에 평문으로 저장됩니다. 버킷 접근을
> 두 서비스 계정과 운영 관리자로 제한하세요. 재전송 방지는 수신 측 책임입니다: 서명에 포함된 `X-Webhook-Timestamp`의
> 허용 오차와 이벤트 ID(`evt_…`) 중복 제거를 수신 측에서 구현해야 합니다. 추가 방어로 Cloud Run egress를 VPC + Cloud NAT로
> 보내고 방화벽으로 사설 대역·메타데이터 서버(169.254.169.254) 송신을 차단하는 구성을 권장합니다.
>
> 환율 보조 소스(`pricing.fx_sources`, 기본 `https://open.er-api.com/v6/latest/USD`; Cloud Billing Catalog에서 환율을
> 얻지 못할 때만 사용, `services/pricing_sync.py` `_fetch_pinned_https`)도 웹훅과 동일한 `webhooks.open_pinned_https`
> 경로를 사용해 URL·DNS 공인 IP 검사 뒤 해석된 IP로 직접 연결(IP 고정, DNS 리바인딩 차단, 리디렉션 금지, 서비스 계정
> 토큰 미전송, 응답 512 KiB 제한)합니다. 이 소스에서 받은 환율은 타당성 검사를 통과해야 저장됩니다(`pricing_sync.fx_rate_problem`): 1 USD당 0.01~5,000,000 범위, 그리고 30일 안에 저장된 직전 환율의
> 0.5배~2배 이내. 실패하면 직전 값을 그대로 두고 WARNING 로그와 동기화 응답·감사 항목의 `fx_rejected`에 남깁니다. 직전
> 값이 없으면 범위 검사만 적용됩니다. Cloud Billing Catalog에서 받은 환율에는 이 검사를 적용하지 않습니다.

## 7. 레이트 리밋과 요청 제한

- 호출자별(`key:<id>`, `oidc:<email>`) 토큰 버킷: `general` 300/분, `write` 60/분, `enforce` 20/분,
  `preview` 60/분, `usage_event` 6000/분. 초과 시 `429 rate_limited` + `Retry-After`.
- `/v1/internal/usage-event`는 두 경우에 `429` + `Retry-After`로 Pub/Sub 재전송을 요청합니다: 집행 스로틀(30초)과,
  정지로 이어질 모델 규칙 위반이 Cloud Logging에서 아직 확인되지 않은 경우(최대 120초, §1.2).
- 버킷은 **인스턴스 메모리**에 있으므로 실효 한도는 인스턴스 수(기본 최대 5)에 비례합니다. 엄격한 전역 제한이 필요하면
  앞단(API Gateway/Cloud Armor)에서 추가하세요.
- 인증 실패 잠금: 잘못된 자격 증명이 한 IP에서 분당 30회(`auth_fail`)를 넘으면 그 IP의 **잘못된** 자격 증명 요청은
  `429`로 거부되고 키 문서를 다시 읽지 않습니다. 같은 IP의 유효한 키는 계속 동작합니다. Cloud Run에서는 IP를
  `X-Forwarded-For`의 마지막 항목(Google 프런트엔드가 덧붙인 값)으로 판단합니다. 인증 헤더가 없는 요청은 IP별 `general`
  버킷을 사용합니다.
- 요청 본문 최대 256 KiB, 쿼리 파라미터 최대 64개(키 64자·값 700자 — 647자 이상 WIF 주체 수용), 경로 파라미터 최대 700자, Pub/Sub 푸시 데이터 최대 60 KiB. 본문은 JSON
  객체만 허용하며 `NaN`/`Infinity` 상수와 과도하게 중첩된 JSON은 `400`으로 거부합니다. `Content-Length` 없는 청크 본문은 거부합니다.
- 낙관적 동시성 및 추적 헤더: 정책 수정 시 `If-Match: <etag>` 조건부 헤더(불일치 시 `412`)를 지원하며, 모든 응답에 서버가 생성한 `X-Request-Id`(`req_<16 hex>`) 추적 ID를 반환합니다(호출자가 보낸 `X-Request-Id` 헤더는 신뢰·에코하지 않고 항상 새 서버 ID를 발급).
- 응답 보안 헤더(모든 응답): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()`,
  `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store`, `X-Request-Id`,
  HTTPS(`X-Forwarded-Proto: https`)에서 `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- 처리되지 않은 예외는 `500 internal`과 고정 메시지만 반환하고 스택은 서버 로그에만 남깁니다.
- 조직 정책·Cloud Quotas가 요청을 거부했을 때(`422 unprocessable`) 응답에는 고정 문구와 상위 API의 상태 코드
  (`INVALID_ARGUMENT` 등)만 넣고, 상위 API의 오류 문장은 서버 로그(`usage_caps_api.model_access`, `usage_caps_api.quotas`,
  이메일·따옴표 안 문자열은 가림)에만 남깁니다. 일괄 적용(`bulk-apply`) 결과의 실패 항목도 같습니다.
- 서비스 계정 토큰을 싣는 모든 요청(`Gcp.request`, 설치·사전 점검용 `StaticTokenGcp.request`)은 자격 증명을 붙이기 전에
  대상 URL을 검사합니다(`gcp.check_api_url`): `https`, 포트 443, 사용자 정보 없음, 호스트가 `*.googleapis.com`. 그 밖의
  호스트(에뮬레이터, googleapis.com 밖 이름의 사설 엔드포인트)는 환경변수 `GCP_API_EXTRA_HOSTS`(쉼표로 구분한 정확한
  호스트 이름)에 적어야 하며, 평문 `http`는 그 호스트가 루프백 이름일 때만 허용됩니다. `VERTEX_LOGGING_ENDPOINT`는
  `https://[REGION-]aiplatform.googleapis.com/v1beta1` 형태만 받고, 그 밖의 값은 경고와 함께 기본값을 씁니다. 웹훅·환율
  소스·공개 가격 페이지는 이 경로를 쓰지 않으며 §6의 검사를 따릅니다.
- 식별자 검증 정규식은 문자열 끝(`\Z`)에 고정되어 끝에 붙은 개행을 허용하지 않습니다.

## 8. 네트워크 노출 옵션

| 옵션 | 설정 | 효과 | 사용 시점 |
|---|---|---|---|
| 공개 엣지 + 앱 인증 (기본) | `--allow-unauthenticated` / TF `allow_unauthenticated_edge=true` | Cloud Run은 누구나 도달, API가 모든 요청을 키/OIDC로 인증 | 일반 |
| Invoker IAM 검사 해제 | `--no-invoker-iam-check` / TF `no_invoker_iam_check=true` | `allUsers` 바인딩 없이 도달 가능, 앱 인증 유지 | 도메인 제한 공유(DRS)로 `allUsers` 불가 시 (사전 점검이 자동 선택) |
| Invoker IAM 필수 | `--no-allow-unauthenticated` (`run.managed.requireInvokerIam` + DRS) | Google ID 토큰 + `roles/run.invoker` 보유자만 도달 | 조직 정책 강제 시. API 키 호출자는 `X-Serverless-Authorization: Bearer <id_token>` + `Authorization: Bearer gcpai_...` 이중 헤더 전송(§1.5), 또는 외부 HTTPS LB + IAP 경유 |
| 인그레스 제한 | `--ingress=internal-and-cloud-load-balancing` / `internal` (TF `ingress`) | 외부 직접 접근 차단, LB 또는 VPC 내부만 | `run.allowedIngress` 또는 사내망 전용 |
| Direct VPC egress | `--vpc-network/--vpc-subnet --vpc-egress` | 송신을 VPC로, PGA·Cloud NAT 필요 | `run.allowedVPCEgress`, 송신 통제 |
| VPC 서비스 제어 | 경계 + ingress/egress 규칙 | Google API 데이터 유출 방지 | 규제 환경 ([preflight-checklist.md §7](preflight-checklist.md#7-vpc-서비스-제어vpc-sc-경계-간-ingressegress-가이드)) |
| Binary Authorization | `--binary-authorization=<정책>` | 승인된 이미지만 실행 | 조직 정책 강제 시 |

## 9. 위협 모델

| 위협 | 시나리오 | 통제 | 잔여 위험 / 권장 |
|---|---|---|---|
| API 키 유출 | 포털 설정·로그에서 키 노출 | 스코프 최소화, 만료일, 폐기, `last_used_at`, 감사 로그, 해시 저장 | 키별 용도 분리, 정기 교체, 유출 시 즉시 `DELETE /v1/admin/api-keys/{id}` |
| 상태 버킷 접근 | 버킷 읽기 권한자가 키 해시·웹훅 시크릿 획득 | 해시만 저장, 버킷 범위 IAM, 균일 접근·공개 차단 | 웹훅 시크릿은 평문 → 버킷 IAM을 두 SA로 제한, 데이터 액세스 감사 로그 활성화 |
| OIDC 위조/오용 | 다른 audience용 토큰 재사용, 허용되지 않은 SA, 외부 SA의 내부 엔드포인트 호출(가짜 사용 이벤트 주입) | RS256·발급자·`email_verified`·audience·허용 목록 검증. `internal:pubsub`은 런타임 SA와 `OIDC_INTERNAL_SERVICE_ACCOUNTS`(`auth.oidc_internal_service_accounts`)에만 부여(기본 스코프 미부여) | 허용 SA 스코프는 `OIDC_DEFAULT_SCOPES`·`OIDC_SA_SCOPES`로 최소 권한 제한 권장; 신뢰 워크로드만 등록 |
| 위조 사용 이벤트로 사용자 정지 | `internal:pubsub` 주체(또는 토픽 게시 권한자)가 다른 사용자의 금지 모델 호출·과다 호출 로그 항목을 꾸며 푸시 | 정지 전 Cloud Logging `insertId` 재조회, 다시 읽은 항목으로 판정, 확인 불가 시 재전송 요청 후 알림만(§1.2) | 관리 대상 프로젝트에 로그를 쓸 수 있는 주체는 구분 불가. 위조 메시지로 임계치·미확인 위반 **알림**은 발생 가능. `auth.oidc_default_scopes`에 `users:write`를 넣으면 푸시 주체도 재조회 없이 신뢰되므로 넣지 말 것 |
| 대량 오차단 (가용성) | 텔레메트리·가격 급변으로 다수 사용자 자동 정지 | 안전 게이트 G1–G7(서지 가드, 변경 예산), 기본 `manual` 모드, 드라이런 | Break-glass 절차 숙지 ([operations-runbook.md §4](operations-runbook.md#4-긴급-해제--break-glass)) |
| 권한 남용 (집행 SA) | 집행 SA 탈취 시 조직 전체 deny 정책 변경 | `iam.denyAdmin`은 집행 SA만, SA 키 없음, Job 실행은 런타임 SA·스케줄러만 | 조직 정책/감사 로그로 SA 사용 모니터링 |
| 그룹을 통한 대량 차단 | `users:write` 키로 대규모 그룹 차단, 또는 Google Group 멤버 변경으로 그룹 정책 대상이 갑자기 확대 | 그룹 차단·멤버십 변경 감사 로그, `group.blocked`·`group.membership_changed` 웹훅, 사용자 수준 `allow`가 그룹 차단보다 우선, 그룹 해제는 그룹 때문에 생긴 차단만 제거 | `users:write` 키 최소화, Google Group 관리 권한자 관리, 웹훅으로 멤버십 변경 모니터링 |
| 조직 정책 오변경 | 모델 거버넌스 API로 잘못된 `vertexai.allowedModels` 적용 | 미리보기(`/preview`), `dryRun`, 감사 로그, 의도(intent) 저장·재조정 | `models:write` 키 최소화, `ALLOW_ORG_POLICY_WRITES=false`로 쓰기 차단 가능 |
| SSRF (웹훅) | 내부 주소로 웹훅 등록 | HTTPS·호스트·IP·DNS 검사 | 리디렉션·DNS 리바인딩 → VPC egress + 방화벽 |
| 로그 데이터 노출 | 감사 데이터세트에 로그 전체 복사 | 데이터세트 수준 writer 권한, SA는 읽기만 | 데이터세트 IAM 최소화, 보존 기간·CMEK 고려 |
| 서비스 거부 | 과도한 요청 | 호출자별 레이트 리밋, 본문 크기 제한, 최대 인스턴스 5 | 인스턴스별 버킷 → 앞단 WAF/Cloud Armor |
| 재전송 (웹훅) | 캡처한 웹훅 재전송 | 타임스탬프 포함 서명, 이벤트 ID | 수신 측 허용 오차·`evt_` ID 중복 제거 구현 |
| 공급망 | 변조된 이미지 배포 | Artifact Registry, 선택적 Binary Authorization, 고정 이미지(`--image`). 컨테이너는 비루트 사용자(UID 10001)로 실행, 직접·전이 런타임 의존성(`tzdata` 포함) 전체를 `requirements-lock.txt`에 SHA-256 해시 고정(`pip --require-hashes`)하고 CI GitHub Actions를 40자 커밋 SHA로 고정 | 베이스 이미지는 다이제스트로 고정(`Dockerfile`의 `python:3.12-slim@sha256:...`; 갱신 방법은 파일 주석). 다이제스트는 저절로 갱신되지 않으므로 베이스 이미지 보안 패치를 받으려면 주기적으로 다이제스트를 올리고 CI 취약점 스캔을 병행 권장 |
| 사용량 귀속 위조 | Gemini Platform 호출 권한이 있는 사용자가 헤더 `x-goog-agent-platform-observability-label-user`에 다른 사람의 이메일/`uid`를 넣어 호출 → 그 사람의 사용량으로 집계되어 캡 소진·정지 유발 | 헤더 라벨은 호출자가 넣는 값이며 인증된 주체와 대조하지 않음(`services/usage.py` `resolve_user_label`). 정지는 안전 게이트·감사 로그·수동 해제 대상 | 관리 대상 프로젝트의 `aiplatform.endpoints.predict` 권한을 포털(게이트웨이) 서비스 계정으로 제한하고, 사용자에게 직접 부여하지 않음 |
| 스코프 교차 | `quotas:write`/`models:write`만 가진 키가 `on_violation: block_service` 규칙을 만들어 `users:write` 없이 사용자 정지를 유발 (`models.violation_action=block_service`일 때) | `block_service`를 새로 설정하려면 `users:write`/`admin` 필요(§2), 감사 로그, 웹훅 | 이미 `block_service`인 규칙의 대상 모델·한도는 `models:write`/`quotas:write`만으로 넓힐 수 있음 → 이 두 스코프도 정지 범위에 영향을 주는 권한으로 취급해 발급 |
| 디렉터리 열람 | `caps:read` 키로 `GET /v1/groups/discover` 호출 → 런타임 SA(Groups Reader)가 볼 수 있는 Cloud Identity 그룹 조회 | 읽기 전용, 스코프 필요. 멤버 주소는 `users:write`/`admin`에만, 다른 고객의 `customer_id`는 `403`(§2) | `caps:read` 키는 그룹 이름·이메일·멤버 수는 볼 수 있음. 배포의 고객 ID를 알 수 없으면 `customer_id` 대조가 적용되지 않으므로 `CLOUD_IDENTITY_CUSTOMER_ID` 또는 `ORG_ID` 설정 |
| 토큰의 타 호스트 전송 | 잘못된 엔드포인트 설정이나 코드 변경으로 서비스 계정 토큰이 Google API가 아닌 호스트로 전송 | 중앙 호스트 허용 목록(`*.googleapis.com`, §7), `VERTEX_LOGGING_ENDPOINT` 호스트 검증, 리디렉션 미추적 | `GCP_API_EXTRA_HOSTS`에 넣은 호스트는 토큰을 받게 되므로 에뮬레이터·검증된 사설 엔드포인트만 등록 |
| 부트스트랩 키·공개 메타데이터 | 부트스트랩 관리자 키 유출 시 전체 권한. 인증 없는 `GET /v1/health`가 서비스 이름·버전을 반환하고 `/openapi.yaml`·`/openapi.json`(및 `/v1/…`)은 인증 없이 제공됨 | 부트스트랩 키는 Secret Manager에만 있고 서버는 해시만 메모리에 둠. 인증 없는 health 응답은 상태·서비스·버전·시각뿐(상세는 인증 필요) | 부트스트랩 키는 만료가 없고 스코프를 줄일 수 없음 → 전용 `admin` 키 발급 후 제거(§1.3). 버전·API 명세 노출이 문제되는 환경은 앞단(LB/IAP)에서 해당 경로를 제한 |

## 10. 보안 점검 체크리스트

- [ ] 부트스트랩 키를 비상용으로 격리하고 업무용 키는 최소 스코프 + 만료일로 발급
- [ ] `OIDC_ALLOWED_SERVICE_ACCOUNTS`에는 신뢰 워크로드만 등록, `PUBLIC_BASE_URL`·`RUNTIME_SERVICE_ACCOUNT` 설정 확인,
      `OIDC_INTERNAL_SERVICE_ACCOUNTS`(`auth.oidc_internal_service_accounts`)는 내부 엔드포인트가 꼭 필요한 SA만 등록하고 `OIDC_DEFAULT_SCOPES`/`OIDC_SA_SCOPES`를 최소 권한으로 설정
- [ ] 상태 버킷·감사 데이터세트 IAM이 런타임/집행 SA(+운영 관리자)로 제한되어 있음
- [ ] 조직 역할 `iam.denyAdmin`은 집행 SA에만, `iam.denyReviewer`·`orgpolicy.policyAdmin`은 런타임 SA에만 부여
- [ ] 외부 포털 노출 방식(공개 엣지 / LB / IAP)을 결정하고 readiness `orgpolicy.run.*` 결과와 일치
- [ ] 웹훅 수신 측이 서명·타임스탬프·`evt_` ID 중복 제거를 검증
- [ ] `GET /v1/audit-logs` 또는 Cloud Logging 알림으로 `api_key.created`, `user.blocked`, `model_policy.updated` 모니터링
- [ ] 상태 버킷 정기 백업 ([operations-runbook.md §8](operations-runbook.md#8-gcs-상태-버킷-백업복구))

관련 문서: [multi-project-deployment.md](multi-project-deployment.md) · [operations-runbook.md](operations-runbook.md) ·
[webhooks.md](webhooks.md) · [preflight-checklist.md](preflight-checklist.md)
