# 운영 런북 (Day-2 Operations)

> **English summary** — Day-2 procedures for the hub deployment: health checks (`GET /v1/health`, readiness report,
> Enforcer Job executions, daily price sync), verifying enforcement (IAM Deny v2 typically propagates in ~1–2 minutes),
> emergency unblock / break-glass (order matters: unblock while `enforcement_backend=iam_deny`, or delete the managed
> deny policy after switching to `notify_only`), protected principals and `allow` overrides, a symptom → cause → fix
> troubleshooting table (missing usage data, Gemini Platform `requests_only`, high `unattributed`, unpriced models, VPC-SC
> denials, permission denied on Org Policy / Cloud Quotas / deny policies, IAM v2 read quota, Pub/Sub push failures,
> Scheduler, stuck quota requests, model policy drift, Gemini Enterprise `not_applicable`), webhook signature
> verification with a Python sample, API key rotation, GCS state bucket backup/restore, upgrade/rollback, and §10 on
> cost & attribution operations (official SKU price sync — no Cloud Billing export —, enabling Gemini Platform inference
> request logging, reading `telemetry.attribution`, handling unattributed usage, new-model tracking), and §11 on user
> group operations (lifting a group block, exclusions and user-level allows, Google Group sync troubleshooting,
> diagnosing who or what blocked a person), and §12 on operating cost drivers, parameterized cost formula with links to
> official Google Cloud pricing pages, and No-BigQuery (`--usage-source logging`) mode operations.

---

## 목차

1. [일상 점검 (Health)](#1-일상-점검-health)
2. [Readiness 보고서 읽는 법](#2-readiness-보고서-읽는-법)
3. [집행(차단) 동작 검증](#3-집행차단-동작-검증)
4. [긴급 해제 / Break-glass](#4-긴급-해제--break-glass)
5. [문제 해결 표](#5-문제-해결-표)
6. [웹훅 서명 검증](#6-웹훅-서명-검증)
7. [API 키 교체](#7-api-키-교체)
8. [GCS 상태 버킷 백업·복구](#8-gcs-상태-버킷-백업복구)
9. [업그레이드·롤백](#9-업그레이드롤백)
10. [비용·단가·사용자 귀속 운영](#10-비용단가사용자-귀속-운영)
11. [그룹 운영](#11-그룹-운영)
12. [운영 비용 (Operating Cost) 및 No-BigQuery 모드](#12-운영-비용-operating-cost-및-no-bigquery-모드)

공통 변수(예시):

```bash
HUB=hub-prj; REGION=asia-northeast3; SVC=gcp-ai-usage-caps-api
API=$(gcloud run services describe $SVC --region $REGION --project $HUB --format='value(status.url)')
ADMIN_KEY=gcpai_xxxxxxxxxxxx_yyyyyyyy...   # admin 스코프 키
```

---

## 1. 일상 점검 (Health)

| 점검 | 명령 | 정상 기준 |
|---|---|---|
| API 생존 | `curl -s $API/v1/health` | `{"status":"ok", "version": ...}` (인증 불필요) |
| 상세 상태 | `curl -s -H "Authorization: Bearer $ADMIN_KEY" $API/v1/health` | `workspace_configured: true`, `storage.durable: true`(GCS), `usage_source`(`auto`/`bigquery`/`logging`), `enforcement.mode/backend`, `enforcement.last_run` 최근 시각 |
| 환경 준비도 | `curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/admin/readiness" \| jq '.overall,.summary'` | `ready` 또는 예상된 `ready_with_warnings` |
| Enforcer Job 실행 이력 | `gcloud run jobs executions list --job $SVC-enforcer --region $REGION --project $HUB --limit 5` | 5분 간격 성공 실행 |
| 스케줄러 | `gcloud scheduler jobs describe $SVC-enforce-schedule --location $REGION --project $HUB --format='value(state,lastAttemptTime,status)'` | `ENABLED`, 최근 시도 성공 |
| **단가 동기화** | `curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/pricing" \| jq '.pricing_source'` / `gcloud scheduler jobs describe $SVC-pricing-sync --location $REGION --project $HUB` | `catalog_synced_at`이 24시간 이내, `official_sku_models > 0`, `billing_export: "not_used"` |
| **Gemini Platform 토큰 출처** | `curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/usage/users?limit=1" \| jq '.telemetry'` | `token_sources.gemini_platform = "logs"`, `attribution.unattributed`가 전체 대비 작음 |
| 실시간 구독 적체 | Cloud Monitoring `pubsub.googleapis.com/subscription/num_undelivered_messages` (구독 `$SVC-usage-events-push`) | 0 근처 |
| 감사 로그 | `curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/audit-logs"` | 예상하지 못한 `api_key.created`, `user.blocked` 등 없음 |

Enforcer Job은 실행마다 PII가 제거된 JSON 요약 한 줄을 stdout으로 남깁니다(이메일은 `<email>`로 치환).
종료 코드: `0` 성공(적용·변경 없음·드라이런·안전 게이트로 정상 중단), `1` 실패(IAM 변경 실패/업스트림 오류),
`2` 구성 오류(워크스페이스 미설정, 잘못된 인자, Cloud Run Job에서 GCS 저장소 없음).

```bash
gcloud logging read "resource.type=cloud_run_job AND resource.labels.job_name=$SVC-enforcer" \
  --project $HUB --limit 20 --format='value(timestamp,textPayload,jsonPayload)'
```

## 2. Readiness 보고서 읽는 법

1. `overall`과 `summary.blocking` / `summary.blocking_unfixable`을 먼저 봅니다.
2. `fail` → `warn` 순으로 `projects[].checks[]`와 `cross_project[]`를 확인합니다. 각 체크의 `impact`가 영향받는
   기능(`usage`, `caps_enforcement`, `model_governance`, `quota_management`, `realtime`, …)입니다.
3. `skip`은 오류가 아니라 **판단 불가**입니다. `detail`의 사유(권한, API 비활성, VPC-SC)를 해결하면 다시 평가됩니다.
4. `capabilities[project]`로 서피스별 사용 가능 여부(`gemini_platform`, `gemini_enterprise`, `antigravity`)와
   `org_policy_writable`, `quotas_api`, `deny_writable`을 확인합니다.
5. `remediation_script`를 내려받아 검토 후 실행합니다.

```bash
curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/admin/readiness?refresh=true" \
  | jq -r '[.projects[] as $p | $p.checks[] | select(.status=="fail" or .status=="warn")
           | "\(.status)\t\($p.project_id)\t\(.id)\t\(.title_en)"] | .[]'
```

체크 ID별 의미와 조치는 [preflight-checklist.md](preflight-checklist.md)를 참고하세요. 캐시 TTL은
`readiness.cache_ttl_seconds`(기본 900초)입니다.

## 3. 집행(차단) 동작 검증

```mermaid
sequenceDiagram
    participant Op as 운영자
    participant API as Cloud Run API
    participant Job as Enforcer Job
    participant IAM as IAM Deny v2
    participant U as 사용자
    Op->>API: POST /v1/caps/enforce {"dryRun": true}
    API-->>Op: plan / gates (G1-G7) 미리보기
    Op->>API: POST /v1/users/{email}/block {"services":["gemini_platform"]}
    API->>Job: ENFORCEMENT_JOB 설정 시 Job 실행
    Job->>IAM: gcp-ai-caps-managed 정책 갱신
    Note over IAM,U: 전파 보통 1~2분
    U->>IAM: aiplatform endpoints.predict 호출
    IAM-->>U: 403 PERMISSION_DENIED
    Op->>API: POST /v1/users/{email}/unblock
```

1. **드라이런**: `POST /v1/caps/enforce {"dryRun": true}`(기본값도 `true`) — 계획(`plan`)과 안전 게이트(`gates`
   G1–G7)를 확인합니다. 게이트 상세는 [enforcement-logic.md](enforcement-logic.md).
2. **테스트 사용자 차단**: `POST /v1/users/test.user@example.com/block` `{"services":["gemini_platform"],"reason":"drill"}`.
   응답의 `enforcement.applied`(또는 `mode: enforcer_job`)를 확인합니다.
3. **Deny 정책 확인** (deny 읽기 권한 필요):

   ```bash
   gcloud iam policies get gcp-ai-caps-managed \
     --attachment-point=cloudresourcemanager.googleapis.com/projects/team-a \
     --kind=denypolicies --format=json | jq '.rules[].denyRule'
   ```

   서비스별 거부 권한: Antigravity `businessaicode.googleapis.com/locations.generateContent`, Gemini Platform
   `aiplatform.googleapis.com/endpoints.predict`, Gemini Enterprise `discoveryengine.googleapis.com/assistants.assist`.
4. **전파 대기**: IAM Deny는 보통 **1–2분** 안에 적용됩니다(환경에 따라 더 걸릴 수 있음). 즉시 확인되지 않아도
   2–3분 뒤 다시 시도하세요.
5. **해제**: `POST /v1/users/test.user@example.com/unblock` → 정책에서 주체가 빠졌는지 다시 확인.

> [!NOTE]
> 정책 ID는 `caps.deny_policy_id`(`DENY_POLICY_ID`, 기본 `gcp-ai-caps-managed`)이고, 부착 지점은
> `deny_attachment=projects`면 관리 프로젝트마다, `scope`면 폴더/조직입니다. 부착 지점(리소스)당 거부 주체 한도는 모든 Deny 정책 합계 2,500명이며, 1.8.0부터 넘친 인원은 상위 폴더·조직의 프로젝트 태그 조건 규칙으로, 조직·폴더 부착(`auto`/`scope`)이면 아래 폴더와 관리 프로젝트 리소스로 자동 배치됩니다(`GET /v1/caps/policy`의 `enforcement_capacity`로 확인). 리소스 하나에 2,000명이 넘으면 `enforcement.deny_policies`가 경고합니다.

## 4. 긴급 해제 / Break-glass

> [!IMPORTANT]
> `enforcement_backend=notify_only`로 바꾸면 **새로운 차단(주체 추가)은 모두 중단**됩니다. 단,
> `POST /v1/users/{email}/unblock`으로 사용자의 **모든 서비스**를 해제하면 notify_only에서도 그 사용자의 기존 IAM deny
> 항목이 제거됩니다(`caps._reconcile_direct_change`의 break-glass 경로, 응답
> `enforcement.note: "Existing IAM deny entry removed (break-glass unblock in notify_only mode)."`). 다른 사용자의
> deny 항목은 그대로 유지됩니다.

> [!WARNING]
> notify_only의 해제 경로는 Enforcer Job을 거치지 않고 **API(런타임 SA)가 직접** deny 정책을 수정합니다. 표준 배포에서
> 런타임 SA는 `roles/iam.denyReviewer`만 가지므로 쓰기가 거부될 수 있습니다. 응답의 `enforcement.applied`가 `false`이거나
> `error`가 있으면 아래 4.2의 `gcloud` 삭제로 처리하세요. 서비스 **일부만** 해제(`{"services":[...]}` 후 남은 서비스가
> 있음)하는 경우에는 notify_only에서 IAM이 바뀌지 않습니다.

### 4.1 상황별 절차

| 상황 | 절차 |
|---|---|
| 자동 차단이 오작동하는 것 같다 (추가 차단만 막고 싶음) | `PUT /v1/caps/policy {"enforcement_mode":"manual"}` — 자동 정지 중단, 수동 block/unblock은 계속 IAM에 반영 |
| 신규 차단을 전부 멈추고 소수만 풀어야 함 | `PUT /v1/caps/policy {"enforcement_backend":"notify_only"}` → `POST /v1/users/{email}/unblock`(서비스 지정 없이) 반복 → 응답 `enforcement.applied` 확인 |
| 소수 사용자를 즉시 풀어야 함 (집행 유지) | backend `iam_deny` 그대로 `POST /v1/users/{email}/unblock`. 서비스 일부만: `{"services":["gemini_platform"]}` |
| 특정 사용자를 앞으로도 절대 차단하면 안 됨 | `PUT /v1/caps/users/{email} {"type":"allow"}` (캡 자동 정지·임계값 웹훅 제외) + 모델 규칙 보호: `MODEL_PROTECTED_PRINCIPALS` / `models.protected_principals` |
| 전원을 즉시 풀고 집행을 멈춰야 함 (break-glass) | 아래 4.2 |

### 4.2 전체 Break-glass

```bash
# 1) 신규 차단 중단 (재생성 방지)
curl -s -X PUT -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"enforcement_backend":"notify_only","enforcement_mode":"manual"}' "$API/v1/caps/policy"

# 2-a) 대상이 적으면: 사용자별 전체 해제 (notify_only에서도 해당 사용자의 deny 항목 제거)
curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/users/alice@example.com/unblock" | jq .enforcement

# 2-b) 전원/즉시: 관리 deny 정책을 부착 지점마다 직접 삭제 (roles/iam.denyAdmin 보유자, 예: 조직 보안 관리자)
for P in team-a team-b; do
  gcloud iam policies delete gcp-ai-caps-managed \
    --attachment-point=cloudresourcemanager.googleapis.com/projects/$P --kind=denypolicies --quiet
done
# deny_attachment=scope라면: --attachment-point=cloudresourcemanager.googleapis.com/folders/FOLDER_ID (또는 organizations/ORG_ID)

# 3) 1~2분 후 사용자 접근 확인
```

복구(정상화) 순서:

1. 상태의 차단 기록 정리: `GET /v1/caps/users`에서 `blocked`/`suspended` 사용자를 확인하고, 계속 차단할 사람만 남깁니다
   (notify_only 상태의 unblock도 상태 문서를 갱신합니다).
2. `PUT /v1/caps/policy {"enforcement_backend":"iam_deny"}` — 다음 집행 주기에 남은 차단 대상으로 정책이 재생성됩니다.
3. `POST /v1/caps/enforce {"dryRun": true}`로 계획을 확인한 뒤 `enforcement_mode`를 원래 값으로 되돌립니다.

> [!TIP]
> 보호 주체(`models.protected_principals`)는 **모델 규칙 위반**에 대해 차단 대신 알림만 보냅니다. 지출 캡 자동 정지에서
> 제외하려면 캡 규칙 `type: "allow"`를 사용하세요. 둘 다 [enforcement-logic.md](enforcement-logic.md) §6에 정리되어 있습니다.

## 5. 문제 해결 표

| 증상 | 가능한 원인 | 확인 | 조치 |
|---|---|---|---|
| 사용량이 0 / 특정 서피스 데이터 없음 | 싱크 없음·비활성·writer 권한 없음, `_Default` 제외 필터, Gemini Platform Data Access 로그 꺼짐, Antigravity Metadata logging 꺼짐, 서비스가 데이터세트를 잘못 가리킴 | readiness `logging.sink.bigquery`, `logging.sink.writer_access`, `logging.sink.disabled`, `logging.default_sink`, `logging.audit_config.aiplatform`, `surface.antigravity.metadata_logging`, `bq.freshness.*`; Cloud Run 환경변수 `AUDIT_PROJECT_ID`/`AUDIT_DATASET_ID` | `prepare.sh` 재실행(싱크·권한), `--enable-data-access-logs`, 콘솔에서 Metadata logging 켜기, 환경변수 수정. 새 싱크는 **생성 이후** 로그만 라우팅합니다 |
| Gemini Platform 요청 수는 있는데 토큰·비용이 0 (`token_sources.gemini_platform = "requests_only"`, 경고 `inference_logs_missing`) | 추론 요청 메타데이터 로그 꺼짐, 또는 싱크 필터에 `aiplatform.googleapis.com/inference_request` 없음(1.1 이하에서 채택한 싱크) | readiness `logging.vertex_inference_logging`, `logging.sink.bigquery`의 `data.missing`, `GET /v1/projects/{id}/vertex-logging` | `POST /v1/projects/{id}/vertex-logging/enable` 또는 `prepare.sh` 재실행. 레거시 싱크는 readiness가 제시하는 `gcloud logging sinks update ... --log-filter=...`로 필터 보강. 켠 **이후** 요청부터 토큰이 집계됩니다 |
| `telemetry.attribution.unattributed`가 큼 / `summary.unattributed_*` 증가 | 포털이 Gemini Platform 호출에 헤더 라벨을 안 붙임, 헤더 값이 알 수 없는 uid, Data Access 감사 로그 꺼짐, 배치·서비스 계정 워크로드 | `telemetry.unattributed_projects`, `GET /v1/usage/models?group_by=project`의 `unattributed_*`, 차지백 `unattributed[].reasons` (`service_account` / `no_user_identity`) | §10.3 참고: 헤더 추가(이메일 권장), `--enable-data-access-logs`, 서비스 계정 워크로드는 프로젝트 비용으로 처리 |
| `estimated_cost`가 `null` / `cost_partial: true` / `cost_basis: "unpriced"` | 단가 동기화 안 됨, 해당 모델 SKU가 아직 Catalog에 없음, 모델 ID와 SKU 이름 불일치 | `GET /v1/pricing` (`catalog_synced_at`, `model_key` 목록), `GET /v1/pricing?model=<model-id>` | `POST /v1/internal/pricing/sync`(관리자 키) 실행, Scheduler `$SVC-pricing-sync` 확인. 불일치는 `pricing.model_aliases`, 계약 단가는 `pricing.model_overrides`. **추측 단가로 채우지 않습니다** |
| `GET /v1/models`가 비어 있거나 Model Garden 모델이 없음 | Model Garden 조회 실패(권한·VPC-SC·네트워크), 아직 로그 관측 없음 — **내장 목록 없음**(정상 설계) | 응답 `catalog.errors`, `catalog.model_garden_models`, readiness `surface.gemini_platform.models` | 원인 해결 후 `POST /v1/models/sync`. 로그에서 모델이 사용되면 `source: observed`로 자동 등록 |
| `vpcsc.denials` / API 호출이 `SECURITY_POLICY_VIOLATED`, "VPC Service Controls" 오류 | 허브와 관리 프로젝트가 다른 경계, 경계 밖 호출자(포털·설치 PC) | readiness `vpcsc.perimeter`, `vpcsc.cross_project`, `vpcsc.denials`의 `data.denials` | `vpcsc.cross_project`가 생성한 ingress/egress YAML을 기존 규칙과 병합 적용, 포털에는 액세스 수준/ingress 규칙 ([preflight-checklist.md §7](preflight-checklist.md#7-vpc-서비스-제어vpc-sc-경계-간-ingressegress-가이드)) |
| 모델 접근 정책 변경 시 `403`/`forbidden`, `org_policy_writable=false` | 런타임 SA에 조직 수준 `roles/orgpolicy.policyAdmin` 없음, `orgpolicy.googleapis.com` 비활성, `ALLOW_ORG_POLICY_WRITES=false`, 조직 없는 프로젝트 | `iam.runtime.permissions`의 `data.missing`, `api.orgpolicy.enabled`, `capabilities.org_policy_writable` | 조직 관리자가 `roles/orgpolicy.policyAdmin` 부여 (조직 전용 역할) |
| 쿼터 조회/요청 `403` ("lacks cloudquotas.quotas.update") | `roles/cloudquotas.admin` 없음, API 비활성 | `quotas.api` | `gcloud projects add-iam-policy-binding P --member=serviceAccount:ai-usage-caps-api@HUB.iam.gserviceaccount.com --role=roles/cloudquotas.admin`, API 활성화 |
| 차단이 적용되지 않음 / `deny_policy_unreadable`, G1 게이트 실패 | 집행 SA에 조직 `roles/iam.denyAdmin` 없음, 런타임 SA에 `roles/iam.denyReviewer` 없음 | `iam.enforcer.permissions`, `enforcement.deny_policies`, `GET /v1/health`의 `enforcement.last_run` | 조직 역할 부여([multi-project-deployment.md §3.3](multi-project-deployment.md#33-조직-전용-역할)). 조직이 없으면 `notify_only` |
| 차단이 주기적으로 풀림 / 경고 `deny_policy_changed_outside`, readiness `enforcement.external_deny_changes`, 웹훅 `enforcement.external_change` | 두 개 이상의 허브(예: 별도 설치본·`scan-all` 허브)가 같은 프로젝트를 동일한 `DENY_POLICY_ID`로 동시에 관리하거나, 외부 콘솔·스크립트가 관리 Deny 정책을 삭제·수정함 | `GET /v1/health`의 `enforcement.last_run.external_deny_changes`, `GET /v1/audit-logs`(`caps.enforce`), `GET /v1/admin/readiness`의 `enforcement.external_deny_changes` | **한 프로젝트 = 한 허브** 원칙을 지킵니다: 겹치는 프로젝트를 한쪽 허브의 제외 목록(`EXCLUDED_PROJECTS` / `--exclude-projects`)에 추가하거나, 허브마다 서로 다른 `DENY_POLICY_ID`를 설정합니다 |
| `RESOURCE_EXHAUSTED` / 429 on `iam.googleapis.com/v2` | IAM v2 deny 읽기 한도(quota 프로젝트당 **분당 5회**) 초과 — 관리 프로젝트가 많거나 readiness를 자주 강제 실행 | Enforcer 로그, `enforcement.deny_policies` `skip`("preserve the IAM v2 read quota") | `?refresh=true` 남용 자제, `deny_attachment=scope`로 부착 지점 축소, 별도 `QUOTA_PROJECT_ID`, IAM 쿼터 증설 요청. Enforcer는 쿼터 오류 시 20초·40초 대기 후 재시도 |
| Pub/Sub 푸시가 계속 실패 (`401`/`403`) | `PUBLIC_BASE_URL`과 OIDC audience 불일치, 푸시 SA가 허용 목록에 없음, Pub/Sub 서비스 에이전트에 TokenCreator 없음, 인그레스 제한 | `enforcement.pubsub.subscription`(엔드포인트가 `/v1/internal/usage-event`인지), Cloud Run 요청 로그 | audience는 `<PUBLIC_BASE_URL>/v1/internal/usage-event`(또는 base URL) 이어야 함. 푸시 SA = 런타임 SA(자동 허용, `RUNTIME_SERVICE_ACCOUNT` 설정 확인). 다른 SA를 쓰면 `OIDC_ALLOWED_SERVICE_ACCOUNTS`와 `auth.oidc_internal_service_accounts` **둘 다**에 추가(그렇지 않으면 `403 forbidden` — `internal:pubsub` 없음). `service-<허브 번호>@gcp-sa-pubsub.iam.gserviceaccount.com`에 런타임 SA `roles/iam.serviceAccountTokenCreator` |
| 푸시는 `200`인데 반영 안 됨 | 응답 `action`이 `ignored`(`invalid_payload`, `not_matching_inference_entry`, `status_unavailable`), `over_cap_manual_mode`, `over_cap_notify_only`, `allowed` | Cloud Run 로그의 응답 본문 | 의도된 동작인지 확인. 메시지 데이터는 60KB 이하 base64 JSON이어야 함. 수동 모드면 자동 정지 안 함 |
| 스케줄러가 실행되지 않음 | 작업 없음(API 비활성으로 생성 실패), `PAUSED`, 런타임 SA에 Job `roles/run.jobsExecutor` 없음, 리전에 Scheduler 미지원 | `enforcement.scheduler`, `gcloud scheduler jobs describe`, `enforcement.cloudrun.job` | `gcloud scheduler jobs resume $SVC-enforce-schedule --location $REGION`, 수동 테스트 `gcloud scheduler jobs run ...`, `deploy.sh` 재실행. 임시로 `gcloud run jobs execute $SVC-enforcer --region $REGION --wait` |
| 쿼터 증설 요청이 `pending`에서 멈춤 | Google 검토 대기(수 시간~수 일), 연락처 없음, 증설 불가 쿼터 | `GET /v1/quota-requests/{id}`(실시간 갱신), `status_detail`, rate-limit 행의 `increase_eligible`/`ineligibility_reason`, `quotas.contact_email` | 기다리거나 `QUOTA_CONTACT_EMAIL` 설정 후 재요청. 집행 주기마다 대기 요청 50건까지 자동 갱신. 취소: `POST /v1/quota-requests/{id}/cancel` |
| 모델 정책 드리프트 (콘솔에서 누군가 `vertexai.allowedModels` 수정) | 의도(intent)와 실제 조직 정책 불일치, 새 모델 버전 등장 | `GET /v1/model-access/{scope_type}/{scope_id}`, `orgpolicy.vertexai.allowedModels`의 `data` | `POST /v1/model-access/reconcile {"dryRun": true}` → 확인 후 `{"dryRun": false}`. 거버넌스 주기가 매시간 자동 재조정. 조직 정책 반영은 보통 수 분(최대 ~15분) |
| Gemini Enterprise 기능이 `not_applicable` | 그 프로젝트에 GE 앱이 없거나 `discoveryengine` API 비활성 (정상) | `surface.gemini_enterprise`, `capabilities.gemini_enterprise.reason` (`no_apps` / `api_disabled` / `unreadable`) | 앱이 필요하면 콘솔에서 생성. `unreadable`이면 런타임 SA `roles/discoveryengine.viewer` 이상 |
| Antigravity 모델 설정 쓰기 `409 console_required` | Google이 `UpdateDevToolsConfig`를 콘솔로 제한 | 응답의 `console_url` | 콘솔에서 변경 |
| 웹훅 수신 측 서명 검증 실패 | 원문 바이트가 아닌 재직렬화 JSON으로 검증, 타임스탬프 미포함, 다른 웹훅의 시크릿 사용, 시크릿 분실 | 아래 §6, `POST /v1/admin/webhooks/{id}/test` | §6 코드 사용. 시크릿 교체·재발급은 `PATCH /v1/admin/webhooks/{id}` (`{"rotate_secret": true}`) 후 `/test`로 검증 |
| 웹훅이 도착하지 않음 | 공개 HTTPS(443/8443)가 아님(사설/루프백/메타데이터 주소 거부), 5초 타임아웃, 비 2xx 응답, 배치 서킷 오픈(`circuit_open`), VPC egress에 Cloud NAT 없음 | API 로그 `webhook delivery failed`, `GET /v1/admin/webhooks` (`last_status`/`last_error`), `GET /v1/admin/webhooks/dlq`, readiness `network.nat` | 2xx를 5초 안에 응답하고 처리는 비동기로. 단건은 2회·배치는 1회 지수 백오프 재시도(및 서킷 브레이커) 후 실패한 주요 단발 이벤트는 영구 DLQ에 보관되므로, 장애 복구 뒤 `POST /v1/admin/webhooks/dlq/replay`로 재전송 |
| 그룹 해제 후에도 일부 멤버가 차단됨 | 개인 수동 차단, 개인 캡 초과 정지, 차단 규칙, 다른 그룹의 차단 | 해제 응답의 `members_still_blocked`, `GET /v1/caps/users/{email}`의 `block_source` | 개인 차단은 `POST /v1/users/{email}/unblock`. §11.1 |
| Google Group 멤버가 그룹에 반영되지 않음 (`sync_error` 값 존재) | Cloud Identity API 비활성, 런타임 SA에 Groups Reader 관리자 역할 없음, 그룹 이메일 오타 | `GET /v1/groups/{id}`의 `sync_error`, `synced_at` | §11.3 |
| `429 rate_limited` | 호출자별 토큰 버킷 초과 (`general` 300/분, `write` 60/분, `enforce` 20/분, `preview` 60/분, `usage_event` 6000/분) | 응답 `Retry-After` 헤더 | 백오프 후 재시도, 호출자별 키 분리 |

## 6. 웹훅 서명 검증

발신 측 구현([`services/webhooks.py`](../src/usage_caps_api/services/webhooks.py)):

| 헤더 | 값 |
|---|---|
| `X-Webhook-Id` | 웹훅 구독 ID (`wh_<12 hex>`) — 이벤트 ID가 아님 |
| `X-Webhook-Event` | 이벤트 이름 (예: `user.blocked`) |
| `X-Webhook-Timestamp` | Unix 초 (문자열) |
| `X-Signature-256` | `"sha256=" + hex(HMAC_SHA256(secret, f"{timestamp}.{body}"))` |
| `Content-Type` / `User-Agent` | `application/json; charset=utf-8` / `GcpAiUsageCapsApi-Webhook/1.0` |

```python
import hashlib
import hmac
import json
import time

TOLERANCE_SECONDS = 300  # 재전송(replay) 방지 허용 오차 — 운영 정책에 맞게 조정


def verify_webhook(secret: str, headers: dict, raw_body: bytes) -> dict:
    """Returns the parsed envelope when the signature is valid, else raises ValueError.

    raw_body must be the exact bytes received (do NOT re-serialize the JSON before verifying).
    """
    ts = headers.get("X-Webhook-Timestamp", "")
    received = headers.get("X-Signature-256", "")
    if not ts.isdigit() or abs(time.time() - int(ts)) > TOLERANCE_SECONDS:
        raise ValueError("stale or missing timestamp")
    message = ts.encode("ascii") + b"." + raw_body
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, received):
        raise ValueError("bad signature")
    envelope = json.loads(raw_body.decode("utf-8"))
    if envelope.get("event") != headers.get("X-Webhook-Event"):
        raise ValueError("event header mismatch")
    return envelope  # {"id": "evt_...", "event": ..., "timestamp": ISO-8601, "data": {...}}
```

- 서명 대상은 **수신한 원문 바이트**입니다. 프레임워크가 JSON을 파싱/재직렬화한 값으로 검증하면 실패합니다
  (발신 측은 `separators=(",", ":")`, `ensure_ascii=False`로 직렬화).
- 중복 처리에는 본문의 `id`(`evt_…`)를 사용하세요. 이벤트 페이로드 상세는 [webhooks.md](webhooks.md).

## 7. API 키 교체

키 형식: `gcpai_<key_id 12 hex>_<secret>`. 저장소에는 키별 랜덤 salt + SHA-256 해시만 보관되며 평문은 생성 응답에서
**한 번만** 반환됩니다. 사용 가능한 스코프: `usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`,
`models:write`, `quotas:read`, `quotas:write`, `admin`(모든 스코프 포함). 최대 500개.

### 7.1 REST (`admin` 스코프)

```bash
# 1) 새 키 발급 (만료일 권장)
curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"portal-2026q4","scopes":["usage:read","caps:read","caps:write","users:write"],"expires_at":"2027-03-31T00:00:00Z"}' \
  "$API/v1/admin/api-keys"          # 201, 응답의 "key"를 즉시 보관

# 2) 클라이언트 교체 후, 기존 키의 last_used_at이 멈췄는지 확인 (갱신은 최대 5분 단위)
curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/admin/api-keys" | jq '.data[] | {id,name,status,last_used_at}'

# 3) 기존 키 폐기
curl -s -X DELETE -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/admin/api-keys/<old_key_id>"
```

발급·폐기는 감사 로그(`api_key.created`, `api_key.revoked`)에 기록됩니다.

### 7.2 CLI (`python -m usage_caps_api.cli`)

CLI는 API 서버와 같은 설정(`config.yaml` + 환경변수)으로 저장소에 직접 접근합니다. GCS 상태 버킷을 쓰려면
`SETTINGS_BUCKET`(및 필요 시 `SETTINGS_GCS_PREFIX`, `PROJECT_ID`)과 버킷 쓰기 권한이 있는 자격 증명이 필요합니다.

```bash
export PYTHONPATH=src PROJECT_ID=$HUB SETTINGS_BUCKET=$HUB-$SVC-state
python3 -m usage_caps_api.cli keys create --name "enterprise-portal" \
  --scopes usage:read,caps:read,caps:write,users:write --expires-at 2027-03-31T00:00:00Z
python3 -m usage_caps_api.cli keys list
python3 -m usage_caps_api.cli keys revoke <key_id>
```

### 7.3 부트스트랩 관리자 키

`deploy.sh`가 Secret Manager `<service>-bootstrap-key`에 저장하고 Cloud Run에 `BOOTSTRAP_ADMIN_KEY`(`:latest`)로
주입합니다. 서버는 기동 시 메모리에서만 해시합니다.

```bash
# 교체: 새 버전 추가 후 새 리비전 배포 (기존 인스턴스는 이전 값을 유지하므로 재배포 필요)
printf '%s' "gcpai_$(python3 -c 'import secrets;print(secrets.token_hex(6)+"_"+secrets.token_urlsafe(32))')" \
  | gcloud secrets versions add $SVC-bootstrap-key --data-file=- --project $HUB
gcloud run services update $SVC --region $REGION --project $HUB \
  --update-secrets=BOOTSTRAP_ADMIN_KEY=$SVC-bootstrap-key:latest
```

> [!TIP]
> 운영 안정화 후에는 전용 `admin` 키를 발급하고, 부트스트랩 키는 비상용으로만 보관(또는
> `--remove-secrets=BOOTSTRAP_ADMIN_KEY`로 제거)하는 것을 권장합니다.

## 8. GCS 상태 버킷 백업·복구

버킷 `<HUB>-<service>-state`는 **객체 버전 관리**가 켜져 있습니다. Terraform과 `deploy.sh` 모두 신규·기존 버킷에 두 가지 비활성 버전 수명 주기 규칙을 일관 적용합니다(고객의 기존 `Delete` 규칙이 있으면 덮어쓰지 않고 보존):
- **일반 상태 문서**: 30일 이상 경과하고 최신 버전이 500개를 초과한 비활성 버전만 정리(5분 주기 `user_caps.json` 쓰기에서도 30일 이상 RPO 유지).
- **실시간 RPM/TPM 인스턴스 샤드 (`<prefix>/rpm_tpm_window_`)**: `daysSinceNoncurrentTime: 1`(버전 수 하한 없음, 비활성 버전 전용)로 1.2초 주기 플러시 및 종료된 리비전의 과거 버전이 누적되는 것을 방지(끝 밑줄로 구버전 `rpm_tpm_window.json` 및 다른 모든 상태 문서는 일반 30일/500버전 보존 규칙 유지).

문서는 `gs://<bucket>/<prefix>/<name>.json`(기본 prefix `gcp-ai-usage-caps-api`)에 저장됩니다.

| 문서 | 내용 |
|---|---|
| `policy.json` | 전역 지출 캡 정책 |
| `user_caps.json` | 사용자별 캡 규칙, 차단/해제, 정지 기록, 마지막 실행, 그룹 캡 규칙(`group_rules`)·그룹 차단(`group_blocks`) |
| `project_caps.json` | 프로젝트 지출 캡 |
| `api_keys.json` | API 키 salt + 해시 |
| `webhooks.json` | 웹훅 구독(시크릿 포함), 알림 dedupe 원장 |
| `pricing.json` | 공식 Cloud Billing Catalog SKU 단가표(차원·티어·SKU 이름)·환율, `synced_at` |
| `audit_local.json` | 최근 감사 이벤트 2,000건 |
| `model_policies.json`, `model_catalog.json`, `user_model_rules.json` | 모델 거버넌스 의도·카탈로그(Model Garden `models` + 로그 관측 `observed`)·사용자 모델 규칙 |
| `user_directory.json` | 헤더 라벨 `uid` → 사용자 매핑 |
| `groups.json` | 그룹 정의(`members`, `excluded`, `google_group`, `synced_members`, `sync_error`, `priority`) |
| `quota_requests.json`, `cap_requests.json`, `operations.json`, `governance_cycle.json`, `readiness.json` | 쿼터 요청, 사용자 한도 상향 요청(`period_end` 복원 메타데이터 포함), 비동기 작업, 거버넌스 주기 상태, readiness 캐시 |

```bash
BUCKET=gs://$HUB-$SVC-state
# 정기 백업 (별도 버킷, 가능하면 다른 프로젝트/리전)
gcloud storage cp -r "$BUCKET/gcp-ai-usage-caps-api" "gs://my-backup-bucket/caps-state/$(date -u +%Y%m%dT%H%M%SZ)/"

# 특정 문서의 이전 버전 조회·복구
gcloud storage ls -a "$BUCKET/gcp-ai-usage-caps-api/user_caps.json"
gcloud storage cp "$BUCKET/gcp-ai-usage-caps-api/user_caps.json#<GENERATION>" "$BUCKET/gcp-ai-usage-caps-api/user_caps.json"
```

> [!WARNING]
> `webhooks.json`에는 서명용 웹훅 시크릿이 평문으로, `api_keys.json`에는 키 해시가 들어 있습니다. 백업 버킷도 같은
> 수준(균일 접근, 공개 차단, 최소 권한)으로 보호하세요. 복구 후에는 `POST /v1/caps/enforce {"dryRun": true}`로
> 계획이 기대와 같은지 확인하세요(복구된 차단 기록이 다음 집행 주기에 IAM에 반영됩니다).

## 9. 업그레이드·롤백

### 9.1 스크립트 설치

```bash
# 0) 백업 (§8) + 현재 리비전 기록
gcloud run services describe $SVC --region $REGION --project $HUB --format='value(status.latestReadyRevisionName)'

# 1) 최신 코드로 동일 옵션 재실행 (install.sh는 $HOME/gcp-ai-usage-caps-api를 origin/main으로 갱신)
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --project $HUB --managed-projects team-a,team-b [기존과 동일한 모든 옵션]
#    또는 로컬 체크아웃: git pull && scripts/deploy.sh --project $HUB --managed-projects ... [동일 옵션]

# 2) 검증
curl -s $API/v1/health | jq .version
curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/admin/readiness?refresh=true" | jq .overall
gcloud run jobs execute $SVC-enforcer --region $REGION --project $HUB --wait
```

- 재실행 시 사전 점검이 먼저 돌고, 새 버전이 요구하는 API·권한을 자동으로 보완합니다.
- **관리 프로젝트 전체 목록과 기존 옵션**(`--mode`, `--usage-source`, `--vpc-*`, `--reuse-dataset` 등)을 반드시 동일하게 전달하세요. `--usage-source`를 생략하고 업그레이드하면 기존 Cloud Run 서비스의 `USAGE_SOURCE` 설정을 자동 계승합니다.
- **호환성 주의 (프로젝트 하드캡 409 확인 강화)**: `PUT /v1/caps/projects/{project_id}`에서 `action: "hard_cap"` 및 `service_accounts: "block"`(기본값)으로 프로젝트 하드캡을 **신규 생성하거나 더 엄격하게 변경**(한도 하향, 서비스 추가, 예외/해제 제거)할 때는 `SERVICE_ACCOUNT_SUBJECTS=false` 환경에서도 **`confirm_service_account_impact: true`**가 필요합니다(미포함 시 HTTP `409 service_account_confirmation_required`). 기존 설정을 그대로 다시 저장하거나 한도를 상향하는 호출은 확인 없이 `200`으로 통과합니다.

### 9.1.1 BigQuery 쿼리 보호 한도 및 타임아웃 조정

대규모 워크스페이스에서 사용량 집계 쿼리가 스캔 바이트 상한(`BIGQUERY_MAX_BYTES_BILLED`, 기본 20 GB) 또는 타임아웃에 도달하면 **API 서비스와 Enforcer Job 모두**에 동일한 값을 설정해야 합니다(API만 올리면 Enforcer Job은 계속 이전 상한에 걸릴 수 있습니다).

| 환경변수 | Terraform 변수 | 기본값 | 설명 |
|---|---|---|---|
| `BIGQUERY_MAX_BYTES_BILLED` | `bigquery_max_bytes_billed` | `20000000000` (20 GB) | 쿼리당 BigQuery 스캔 바이트 상한(최소 `10000000` = 10 MB) |
| `BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS` | `bigquery_interactive_timeout_seconds` | `60` (범위 `5..120`) | 인터랙티브 API 외부 대기 타임아웃(초). 호출자가 `X-Caps-Timeout-Seconds` 헤더를 보내면 요청 단위로 우선 적용(안전 범위 내 클램프). BigQuery 작업·페이지 대기, Cloud Logging 대기, 병합 게이트 대기 등 외부 대기 시간만 차감하며 인프로세스 행 처리는 차감하지 않으므로 대형 뷰는 헤더 값보다 오래 걸릴 수 있음 |
| `BIGQUERY_JOB_TIMEOUT_SECONDS` | `bigquery_job_timeout_seconds` | `60` (범위 `5..300`) | Cloud Run Enforcer Job 외부 대기 타임아웃(초; `X-Caps-Timeout-Seconds` 헤더는 무시) |

```bash
# API 서비스와 Enforcer Job 모두 갱신 (스크립트 설치 시 deploy.sh 재실행에서도 자동 보존)
gcloud run services update "$SVC" --region "$REGION" --project "$HUB" \
  --update-env-vars "BIGQUERY_MAX_BYTES_BILLED=100000000000,BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS=60"
gcloud run jobs update "${SVC}-enforcer" --region "$REGION" --project "$HUB" \
  --update-env-vars "BIGQUERY_MAX_BYTES_BILLED=100000000000,BIGQUERY_JOB_TIMEOUT_SECONDS=120"
```

Terraform 배포 환경에서는 `bigquery_max_bytes_billed`, `bigquery_interactive_timeout_seconds`, `bigquery_job_timeout_seconds` 변수를 `terraform.tfvars`에 지정해야 다음 `terraform apply` 때 수동 변경 값이 덮어씌워지지 않습니다.

### 9.1.2 Cloud Run 메모리 사이징 (기본값 `1Gi`)

`scripts/deploy.sh`와 `terraform/variables.tf`(`memory = "1Gi"`)는 Cloud Run API 서비스와 Enforcer Job 모두에 기본 **`1Gi`** 메모리를 할당합니다. 기존 `512Mi` 설치에서 `deploy.sh`로 업그레이드하면 안내 메시지와 함께 자동으로 `1Gi`로 상향되며, 운영자가 이미 더 큰 값(예: `2Gi`, `4Gi`)을 설정해 둔 경우에는 절대 낮추지 않고 기존 값을 유지합니다.

> [!WARNING]
> **`512Mi` 수동 고정 시 주의**: 고객이 Terraform(`memory = "512Mi"`)이나 `gcloud run ... --memory=512Mi`로 메모리를 `512Mi`에 직접 고정한 경우, **10,000 사용자 규모의 4개 뷰 동시 조회 시 피크 메모리가 약 517 MiB에 도달해 `512Mi` 컨테이너에서는 부족할 수 있습니다.** 대규모(10,000 사용자 이상) 워크스페이스에서는 반드시 기본값 `1Gi` 이상을 유지하세요.

실측 프로세스 RSS 기준 (200 프로젝트, 테이블당 240,000행 기준):

| 워크로드 시나리오 | 실측 피크 RSS | 권장 메모리 |
|---|---|---|
| 100 사용자, 4개 서로 다른 기간 뷰 동시 조회 (`1Gi`) | ~94 MiB (v1.11.1: 105 MiB) | `1Gi` (기본) |
| 1,000 사용자, 4개 서로 다른 기간 뷰 동시 조회 (`1Gi`) | ~144 MiB (v1.11.1: 310 MiB) | `1Gi` (기본) |
| 10,000 사용자, 단일 사용량 조회 / 미등록 16-hex UID / 2개 프로젝트 990,000행 | ~217-261 MiB (v1.11.1: 1,158 MiB) | `1Gi` (기본) |
| 10,000 사용자, Enforcer Job / 캡 상태 단독 계산 (caps view) | ~388 MiB | `1Gi` (기본) |
| 10,000 사용자, 4개 서로 다른 기간 뷰 연속 조회 (`1Gi`) | ~425-428 MiB | `1Gi` (기본) |
| 10,000 사용자, 4개 서로 다른 기간 뷰 동시 조회 (`1Gi`) | ~602-635 MiB (v1.11.1: 2,152 MiB) | `1Gi` (기본; `512Mi` 수동 고정 불가, 여유 확보 시 `2Gi`) |

```bash
# 초대형 워크로드에서 2Gi로 상향 (deploy.sh 재실행 시 자동 보존)
gcloud run services update "$SVC" --region "$REGION" --project "$HUB" --memory=2Gi
gcloud run jobs update "${SVC}-enforcer" --region "$REGION" --project "$HUB" --memory=2Gi
```

#### 메모리 캐시·병합 예산 환경변수 (cgroup 자동 조정)

런타임은 Linux cgroup v2(`/sys/fs/cgroup/memory.max`) 또는 v1(`/sys/fs/cgroup/memory/memory.limit_in_bytes`)에서 컨테이너 메모리 한도를 자동 감지해 인메모리 스냅샷 캐시와 동시 대시보드 병합 예산을 조정합니다(`fresh=true` 및 Enforcer Job 읽기는 대시보드 풀과 분리된 전용 슬롯을 사용). 필요 시 아래 환경변수로 직접 조정할 수 있습니다(바이트 단위, `deploy.sh` 재실행 시 자동 보존):

| 환경변수 | 기본값 (자동 조정) | 최소값 / 범위 | 설명 |
|---|---|---|---|
| `CONTAINER_MEMORY_LIMIT_BYTES` | cgroup 자동 감지 (미감지 시 미적용) | `>= 67108864` (64 MiB) | cgroup 대신 사용할 컨테이너 메모리 한도(바이트) 수동 지정(테스트·비표준 런타임용) |
| `USAGE_CACHE_MAX_BYTES` | cgroup 연동: `<= 640 MiB` → `max(64 MiB, 22%)` (~112 MiB @ `512Mi`), `> 640 MiB` → `clamp(25%, 128..512 MiB)` (`256 MiB` @ `1Gi`, `512 MiB` @ `2Gi+`); cgroup 미감지 시 `128 MiB` | `>= 1048576` (1 MiB) | 동결된 `UsageResult` 인메모리 스냅샷 캐시 총 바이트 상한(`config.yaml`의 `server.usage_cache_max_bytes`보다 우선) |
| `USAGE_MERGE_BUDGET_BYTES` | cgroup 연동: `<= 640 MiB` → `max(64 MiB, 22%)`, `<= 1536 MiB` → `max(128 MiB, 25%)` (`256 MiB` @ `1Gi`), `> 1536 MiB` → `clamp(30%, 256..768 MiB)` (`614 MiB` @ `2Gi`); cgroup 미감지 시 `160 MiB` | `>= 1048576` (1 MiB) | 동시 대시보드 인메모리 병합의 바이트 가중 예산(소규모 `< 1,500` 사용자 워크스페이스는 대기 없음; 대기 시간은 요청 타임아웃으로 제한) |

#### 실시간 RPM/TPM 규칙 사용 시 Cloud Run 인스턴스 수 상한 (`max_instances`)

실시간 사용자별 RPM/TPM 규칙이 활성화된 경우 각 인스턴스는 자체 컴팩트 샤드(`rpm_tpm_window_<16hex>.json`, 포화 시 약 224 KB)에 1.2초 주기로 플러시한 뒤 활성 피어 샤드를 함께 읽어 합산합니다. 1 vCPU / `1Gi` 기준 포화 부하(인스턴스당 40 req/s, 2분 창 4,800건) 실측 결과:

| 동시 포화 인스턴스 수 | 플러시당 CPU 시간 | 프로세스 메모리 증가 | 권장 사항 |
|---|---|---|---|
| **5개 (기본값)** | ~0.037 s | +8.3 MiB | **권장 기본값** (`--max-instances=5` / `max_instances = 5`, 10배 이상 여유) |
| **최대 20개** | ~0.20 s | +32.5 MiB | 1 vCPU / `1Gi` 환경의 **안정적 실시간 권장 상한** (`<= 20`) |
| **21~64개** | ~0.66 s (65개 기준) | +104 MiB | 확장 가능(피어 샤드 읽기 상한 `RPM_SHARD_MAX_READ = 64` 이내); 필요 시 CPU 증설 권장 |
| **65개 이상** | 64개 상한 적용 (초과분 생략) | +104 MiB | 실시간 단일 플러시는 최신 64개 피어만 합산(초과 인스턴스는 경고 후 5분 주기 Enforcer Job 백스톱이 최대 200개까지 합산) |

실시간 RPM/TPM 규칙을 쓰지 않는 환경에서는 샤드 읽기·쓰기가 전혀 발생하지 않으므로 위 제약이 적용되지 않습니다.

### 9.2 Terraform

1. 새 이미지 빌드·푸시 → `container_image`를 새 태그(가능하면 고정 태그/다이제스트)로 변경.
2. v1.0에서 올라오는 경우 [multi-project-deployment.md §8.2](multi-project-deployment.md#82-v10--현재-버전-상태-이전-count--for_each)의
   `terraform state mv` 수행.
3. `terraform plan`으로 삭제/재생성 리소스가 없는지 확인 → `terraform apply`.

### 9.3 롤백

> [!WARNING]
> 이전 버전(`v1.11.1` 또는 `1.8.x`)으로 되돌릴 때는 반드시 먼저 `GET /v1/caps/rollback-check`를 실행하고, `safe: true`가 될 때까지 표시된 조치를 하세요. 특히 `v1.12.0`에서 `v1.11.1`로 롤백할 때 **관리 프로젝트가 25개를 초과하는 환경의 프로젝트 하드캡(`organizations/{org}/type/ServiceAgent` 예외 사용)**과 **대소문자가 섞인 Workforce Identity(`principal://...`) 차단/규칙**은 `v1.11.1`이 해제하지 못하므로 롤백 전에 먼저 해제해야 합니다. 건너뛰면 집행 전체가 멈추거나, 막힌 프로젝트·사용자를 풀 수 없거나, 서비스 계정이 차단될 수 있습니다. 항목별 이유는 [service-accounts.md 11장](service-accounts.md#11-18x로-되돌리기)에 있습니다.

```bash
# API 서비스: 이전 리비전으로 트래픽 전환
gcloud run services update-traffic $SVC --region $REGION --project $HUB --to-revisions=<PREVIOUS_REVISION>=100
# Enforcer Job: 이전 이미지 다이제스트로 되돌리기
gcloud run jobs update $SVC-enforcer --region $REGION --project $HUB --image=<PREVIOUS_IMAGE_DIGEST>
```

상태 문서 형식이 바뀐 경우를 대비해 §8 백업에서 필요한 문서만 복구합니다.

### 9.4 1.1 → 1.2 업그레이드 체크리스트

1. 환경변수 `BILLING_PROJECT_ID`/`BILLING_DATASET_ID`/`BILLING_TABLE_ID` 삭제(무시됨). Terraform `billing_project_id`/`billing_dataset_id`/`billing_table_id` 변수 삭제.
2. `prepare.sh` 재실행 → Gemini Platform 추론 요청 로그 활성화 + 싱크 필터에 `inference_request` 추가(채택 싱크는 readiness 안내 명령으로 수정).
3. `deploy.sh` 재실행 → `$SVC-pricing-sync` 스케줄러, `gcpAiCapsVertexLoggingReader` 역할.
4. `POST /v1/internal/pricing/sync` 1회 실행 후 `GET /v1/pricing` 확인.
5. 포털: Gemini Platform 호출에 사용자 헤더 라벨 추가, 하드코딩된 모델 ID 제거, `Model.source`(`model_garden`|`observed`) 처리 확인.

## 10. 비용·단가·사용자 귀속 운영

> [!IMPORTANT]
> 비용은 **로그 토큰 수 × 공식 Cloud Billing Catalog SKU 단가**입니다. Cloud Billing Export는 사용하지 않으며 설정할 것도 없습니다. 산정 방식 전체는 [cost-methodology.md](cost-methodology.md).

### 10.1 단가 동기화 (매일)

| 항목 | 내용 |
|---|---|
| 스케줄 | Cloud Scheduler `$SVC-pricing-sync` → `POST /v1/internal/pricing/sync` (OIDC, `deploy.sh` 기본 `17 3 * * *` `Etc/UTC` [`PRICING_SYNC_SCHEDULE`/`PRICING_SYNC_TIME_ZONE`], Terraform 기본 `0 3 * * *` 워크스페이스 TZ [`pricing_sync_schedule`]) |
| 결과 | GCS `pricing.json`: 모델 키별 `input/output/cached/cache_write`, `tiers`(long_context·flex·priority·batch), `skus`(SKU 리소스 이름), 환율 `fx` |
| 확인 | `GET /v1/pricing` → `pricing_source.catalog_synced_at`, `official_sku_models`; 특정 모델 `?model=<model-id>` |
| 수동 실행 | `curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/internal/pricing/sync"` → `services_scanned`, `models_synced`, `models_with_tiers`, `families_learned`, `currencies_synced` |
| 실패 시 | 이전 동기화 값을 계속 사용(6시간 캐시). VPC egress 환경에서 비 USD 통화의 공개 환율 조회가 실패하면 Cloud NAT 확인(`network.nat`) |

```bash
gcloud scheduler jobs run $SVC-pricing-sync --location $REGION --project $HUB       # 즉시 실행
curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/pricing" | jq '.pricing_source, (.data | length)'
```

계약 단가가 있으면 `pricing.model_overrides: [{model, input, output, cached}]`(1M 토큰당, 캡 통화 기준, 모델 ID 접두사 일치)를 사용합니다. 적용 후 응답의 `cost_basis`가 `override`로 바뀝니다.

> [!IMPORTANT]
> `config.local.yaml`은 로컬 비밀 유출을 막기 위해 `.gcloudignore`·`.dockerignore`·`Dockerfile`에서 의도적으로 제외되어 있으므로 **로컬 실행(`python3 src/server.py`)에만** 적용됩니다. 저장소 루트에 `config.local.yaml`만 두고 `deploy.sh`나 Cloud Build로 재배포하면 컨테이너 이미지에 포함되지 않아 계약 단가가 반영되지 않습니다. Cloud Run에서는 아래 두 방법 중 하나로 API 서비스(`$SVC`)와 Enforcer Job(`$SVC-enforcer`) **모두**에 같은 이미지를 배포하세요(단, `/app` 디렉터리에 시크릿 볼륨을 마운트하면 기존 `/app` 파일이 가려지므로 사용하지 마세요).
> 1. **파생 컨테이너 이미지(권장)**: 기본 이미지 위에 단가만 담은 `config.local.yaml`을 복사(`FROM <base-image>` + `COPY config.local.yaml /app/config.local.yaml`)해 비공개 Artifact Registry에 빌드·푸시한 뒤 `scripts/deploy.sh --image <derived-image>`(또는 Terraform `container_image`)로 배포합니다.
> 2. **`config.yaml` 직접 편집(단가만, 비밀 키 금지)**: 비공개 포크/복사본의 `config.yaml`에 `pricing.model_overrides`를 넣고 다시 빌드·배포합니다.

### 10.2 Gemini Platform 추론 요청 로그 켜기·확인

```bash
# 상태 (모든 관리 프로젝트)
for P in team-a team-b; do
  curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/projects/$P/vertex-logging" | jq -c '{project, enabled, state, error}'
done
# 일괄 활성화: 먼저 dryRun(기본 true) → 실제 적용
curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"projects":["*"]}' "$API/v1/vertex-logging/enable" | jq '.data[] | {project, action}'
curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"projects":["*"],"dryRun":false}' "$API/v1/vertex-logging/enable"
```

* API로 활성화하려면 런타임 SA에 각 프로젝트의 `aiplatform.endpoints.setPublisherModelConfig`가 필요합니다(기본 부여 안 됨, 기본은 조회용 `gcpAiCapsVertexLoggingReader`만). 권한이 없으면 `action: failed, error: denied` → `prepare.sh` 재실행 또는 readiness가 제시하는 curl을 관리자 권한으로 실행하세요.
* 한 번에 최대 `quotas.max_projects_per_call`(기본 50)개, 초과분은 `skipped_over_limit`.
* 활성화 후 몇 분 뒤부터 로그가 생성되며, 과거 요청은 소급되지 않습니다.

### 10.3 `telemetry.attribution` 읽기 · 귀속 불가 사용량 처리

| 키 | 의미 | 기대 |
|---|---|---|
| `log_identity` | 로그 자체에 사람이 기록된 요청 (Antigravity, 감사 로그, GE) | 대부분 |
| `header_label` | 포털 헤더 `x-goog-agent-platform-observability-label-user`로 정확 귀속된 Gemini Platform 요청 | Gemini Platform의 대부분 |
| `audit_correlated` | 헤더가 없어 같은 분(±1)의 Data Access 감사 호출자에게 비례 배분 | 적을수록 좋음 |
| `unattributed` | 귀속 불가 → 프로젝트 `unattributed`로 보존 | 0에 가깝게 |

처리 절차:

1. **어디서 생기나**: `telemetry.unattributed_projects`, `GET /v1/usage/models?group_by=project`의 `unattributed_requests/tokens`, `GET /v1/billing/users?month=YYYY-MM`의 `unattributed[]`(`reasons`: `service_account` — 서비스 계정 호출, `no_user_identity` — 주체 정보 없음).
2. **포털 호출이면**: Gemini Platform 호출 코드에 헤더를 추가합니다(README §7.3 예시). 값은 이메일을 권장합니다(uid는 이 API가 이미 아는 사용자만 해석). 헤더 이름 접미사를 바꿨다면 `VERTEX_USER_HEADER_LABEL`과 일치시켜야 합니다.
3. **감사 로그 상관을 쓰려면**: `logging.audit_config.aiplatform`이 `pass`인지 확인(`prepare.sh --enable-data-access-logs`). 같은 프로젝트·모델·분에 사람 호출자가 있어야 배분됩니다.
4. **배치·파이프라인(서비스 계정)**: 사람에게 귀속할 수 없는 정상 사용입니다. 차지백에서는 프로젝트 비용으로 처리하고, 사용자 캡에는 포함되지 않음을 이해관계자에게 알립니다.
5. **보고**: 프로젝트 합계 = 사용자 합계 + `unattributed`. 고객 보고서에는 두 값을 분리해 표기하세요.

### 10.4 신규 모델 추적

* `model.first_seen` 웹훅을 포털에 등록해 새 모델 사용을 당일 검토합니다(사용자 규칙·프로젝트 정책 반영 여부).
* `GET /v1/models?source=observed` — Model Garden에 없지만 사용된 모델(프리뷰·파트너·튜닝 모델 등). publisher가 비어 있으면 정책 지정 시 `publisher/model-id`를 사용하세요.
* `GET /v1/usage/models` 행의 `cost_basis: unpriced`이면 SKU가 아직 게시되지 않은 모델입니다 — 다음 단가 동기화에서 자동 반영되며, 급하면 `pricing.model_overrides`.
* `model.catalog_changed`의 `delisted`는 Model Garden에서 사라진 모델입니다(카탈로그에는 `lifecycle.delisted_at`과 함께 유지, 패턴 확장에서는 제외).


## 11. 그룹 운영

그룹 동작 원리(해석 순서, 공유 풀, 복구 규칙)는 [enforcement-logic.md §9](enforcement-logic.md#9-그룹-groups)를 참고하세요. 아래 예시는 다음 변수를 가정합니다.

```bash
BASE=$API                      # API URL
KEY=gcpai_xxxxxxxxxxxx_yyyy... # users:write, caps:read, caps:write 스코프 키 (또는 admin)
```

### 11.1 그룹 차단 해제

```bash
# 1) 그룹 차단 해제
curl -s -X POST "$BASE/v1/groups/contractors/unblock" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"reason":"review complete"}' \
  | jq '{status, had_block, members_still_blocked, enforcement}'

# 2) 여전히 차단된 멤버가 있으면 원인 확인
curl -s "$BASE/v1/caps/users/erin%40example.com" -H "Authorization: Bearer $KEY" | jq '{status, block_source, rule_source, groups}'

# 3) 개인 차단(block_source: manual / rule / auto_cap)은 사용자 단위로 해제
curl -s -X POST "$BASE/v1/users/erin%40example.com/unblock" -H "Authorization: Bearer $KEY"
```

* 그룹 해제는 **그 그룹 때문에만** 존재하던 차단·정지를 제거합니다. 개인 수동 차단, 개인 캡 초과 정지, 다른 그룹(`block_source: group:<다른 id>`)의 차단은 남으며 `members_still_blocked`에 나열됩니다. `still_blocked_details`에는 멤버별 이유(`source`), 풀 수 있는 호출(`lift`), 지금 막혀 있는지 다음 실행에서 막히는지(`when`)가 있습니다. IAM 변경이 실패했거나 Enforcer Job이 아직 처리하지 않아 지금도 막혀 있는 멤버는 `source`가 `unblock_pending`이며, 다음 실행에서 풀립니다. 상태를 읽지 못했으면 `still_blocked_checked`가 `false`입니다.
* `type=block` 그룹 캡 규칙도 unblock으로 함께 제거됩니다. 공유 풀 캡으로 인한 정지를 풀려면 캡을 올리거나(`PUT /v1/caps/groups/{id}`) 삭제(`DELETE /v1/caps/groups/{id}`)합니다. 기간 리셋 시에는 자동 복구됩니다.
* IAM Deny 전파에는 보통 1–2분이 걸립니다.

### 11.2 특정 사람을 그룹 정책에서 빼기

| 방법 | 효과 | 명령 |
|---|---|---|
| 그룹 예외(exclusion) | 그 그룹의 **모든 정책**(캡, 차단, 모델 규칙)이 그 사람에게 적용되지 않음. Google Group 동기화 멤버에도 유효 | `POST /v1/groups/{id}/exclusions {"add":[...]}` |
| 사용자 수준 allow | 모든 그룹 차단보다 우선하고 캡 자동 정지·임계값 웹훅에서 제외. 다른 그룹 멤버십에도 적용 | `PUT /v1/caps/users/{email} {"type":"allow"}` |

```bash
# 예외 추가 (되돌리기: {"remove":[...]})
curl -s -X POST "$BASE/v1/groups/contractors/exclusions" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"add":["dave@example.com"]}' | jq '{effective_removed, enforcement}'

# 사용자 수준 allow (caps:write)
curl -s -X PUT "$BASE/v1/caps/users/dave%40example.com" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"type":"allow","note":"break-glass for on-call"}'
```

그룹에 집행 중인 정책(그룹 차단, `block`/`allow` 규칙, 공유 풀 캡)이 있으면 예외·멤버 변경은 즉시 IAM Deny에 반영되고 `group.membership_changed` 웹훅이 발송됩니다. 자신의 수동 차단은 예외나 allow로 사라지지 않으니 필요하면 `POST /v1/users/{email}/unblock`도 실행하세요.

### 11.3 Google Group 동기화 문제 해결

```bash
# 상태 확인: sync_error 가 null 이어야 정상
curl -s "$BASE/v1/groups/data-science" -H "Authorization: Bearer $KEY" | jq '{google_group, synced_at, sync_error}'

# 즉시 재동기화 (자동 동기화는 거버넌스 주기에서 1시간마다)
curl -s -X POST "$BASE/v1/groups/data-science/sync" -H "Authorization: Bearer $KEY" | jq .
# 성공: {"synced": true, "members": 42, "added": [...], "removed": [...]}
# 실패: {"synced": false, "error": "...", "hint": "Enable the Cloud Identity API and grant ..."}
```

| 확인 항목 | 조치 |
|---|---|
| Cloud Identity API | 허브 프로젝트에서 `gcloud services enable cloudidentity.googleapis.com --project $HUB` |
| Groups Reader 역할 | Google Admin 콘솔 > 계정 > 관리자 역할 > **Groups Reader** > 관리자 할당에서 런타임 SA(`ai-usage-caps-api@<HUB>.iam.gserviceaccount.com`) 지정 ([security.md §3.1](security.md#31-google-group-동기화-cloud-identity-api)) |
| 그룹 이메일 | `PATCH /v1/groups/{id} {"google_group":"..."}`로 수정. 그룹을 찾을 수 없으면 `sync_error: not_found` |
| 중첩 그룹 | `memberships:searchTransitiveMemberships`로 하위 그룹 멤버까지 가져옵니다. 이 호출이 실패하면 직접 멤버 목록으로 대체되어 **중첩 그룹 멤버가 빠질 수 있습니다** |
| 빠진 멤버 | 서비스 계정(`*.gserviceaccount.com`)은 항상 제외됩니다. 그룹당 최대 5,000명 |

동기화가 실패해도 마지막으로 성공한 `synced_members`는 유지됩니다. 실패는 감사 로그 `group.sync_failed`에 기록됩니다.

### 11.4 누가/무엇이 이 사람을 차단했나

```bash
# 그룹 관점: 소속 그룹, 예외, 적용 중인 규칙 출처
curl -s "$BASE/v1/users/erin%40example.com/groups" -H "Authorization: Bearer $KEY" \
  | jq '{groups: [.groups[] | {id, priority, via, block: (.block != null)}], excluded_from,
         effective_cap_rule_source, effective_block_source, effective_model_rule_source, shared_pools}'

# 캡 관점: 상태와 출처
curl -s "$BASE/v1/caps/users/erin%40example.com" -H "Authorization: Bearer $KEY" \
  | jq '{status, status_scope, rule_source, block_source, groups, group_pools, blocked_services, blocked_projects}'
```

| 값 | 의미 | 해제 방법 |
|---|---|---|
| `block_source: manual` | 개인 수동 차단 | `POST /v1/users/{email}/unblock` |
| `block_source: group:<id>` | 그룹 차단 또는 그룹 `type=block` 캡 규칙 상속 | `POST /v1/groups/{id}/unblock`, 예외 추가, 또는 사용자 수준 allow |
| `block_source: rule` | 개인 `type=block` 캡 규칙 | 규칙 삭제/변경(`DELETE /v1/caps/users/{email}`) 또는 `POST /v1/users/{email}/unblock` |
| `block_source: auto_cap` | 캡 초과 자동 정지(개인 캡 또는 공유 풀 그룹 캡) | 캡 상향, 기간 리셋 자동 복구, 또는 `POST /v1/users/{email}/unblock` |
| `rule_source: user` / `policy` / `group:<id>` / `group:<id1>+group:<id2>` | 적용 중인 캡 규칙이 사용자 규칙 / 전역 정책 / 단일 그룹 규칙 / `strictest` 복수 그룹 합성 규칙 | 해당 위치의 규칙 또는 `group_resolution` 수정 |

모델 규칙 위반 차단은 `GET /v1/model-violations?email=...`와 `effective_model_rule_source`로 확인합니다([model-governance.md §4.1](model-governance.md#41-그룹-모델-규칙)).

## 12. 운영 비용 (Operating Cost) 및 No-BigQuery 모드

### 12.1 비용이 발생하는 Google Cloud 리소스

이 API는 Cloud Billing Export를 사용하지 않습니다. 실제 월간 인프라 비용은 아래 리소스에서 발생하며, `--usage-source logging`(No-BigQuery 모드)을 사용하면 BigQuery 비용은 0이 됩니다.

| 리소스 | 과금 기준 | 비고 |
|---|---|---|
| **Cloud Run 서비스** (`$SVC`) | vCPU-초, 메모리 GiB-초, 요청 수 | 요청 기반 과금(min-instances=0 기본), 트래픽이 적으면 유휴 비용 최소화 |
| **Cloud Run Job** (`$SVC-enforcer`) | 실행당 vCPU-초, 메모리 GiB-초 | 기본 5분 주기 실행(월 약 8,640회) |
| **Cloud Logging** | 로그 수집(GiB) 및 보관(기본 30일 초과분) | `inference_response`, `inference_request`, 선택적 Data Access 감사 로그 |
| **BigQuery** (`usage_source != logging`일 때만) | 테이블 스토리지(GiB-월) + 쿼리 스캔 바이트(TiB) | `usage_source=logging`에서는 데이터세트·싱크를 만들지 않으므로 **미과금** |
| **Pub/Sub** (`realtime=true`일 때만) | 메시지 처리량(데이터 볼륨 GiB) | 추론 로그 실시간 푸시 구독 (`$SVC-usage-events-push`) |
| **Cloud Storage** (상태 버킷) | 표준 스토리지(GiB-월) + Class A/B 연산 + 버전 보관 | JSON 상태 문서는 보통 수 MB 이하 |
| **Artifact Registry** | 컨테이너 이미지 저장(GiB-월) | 허브 리전 내 이미지 보관 |
| **Secret Manager** | 활성 시크릿 버전 수 + 접근 연산 수 | 부트스트랩 키 등 (기본 1개 시크릿) |
| **Cloud Scheduler** | 작업(Job) 수 | 기본 2개(`enforce-schedule`, `pricing-sync`) |
| **Cloud KMS** (선택, `--kms-key` 사용 시) | 활성 키 버전 수 + 암호화/복호화 연산 수 | CMEK 미사용 시 0 |
| **VPC / Cloud NAT** (선택, VPC egress 사용 시) | NAT 게이트웨이 시간 + 처리 데이터(GiB) + VPC 커넥터 | 기본 공개 egress 사용 시 0 |

### 12.2 월간 비용 산정 공식

공식 단가는 리전·무료 등급(Free Tier)·계약 할인에 따라 달라지므로 아래 공식에 각 서비스 공식 가격표의 최신 단가를 대입해 산정합니다.

**입력 변수**

| 기호 | 의미 |
|---|---|
| `N_req` | 월간 전체 관리 프로젝트의 AI 추론 요청 수 |
| `S_log` | 요청 1건당 평균 로그 크기 (GiB, 일반적으로 수 KiB 수준을 GiB로 환산) |
| `D_log` | 월간 로그 수집량 = `N_req * S_log` (GiB) |
| `R_bq` | BigQuery 테이블 보관 일수(월 환산 `R_bq / 30`) |
| `B_scan` | 사용량·집행 쿼리 1회당 평균 스캔 데이터량 (TiB, 기간 파티션 범위 내 로그 크기) |
| `Q_bq` | 월간 BigQuery 쿼리 실행 횟수 (Enforcer 실행 + 대시보드/API 조회) |
| `C_job` | 월간 Enforcer Job 실행 횟수 (5분 주기 기준 `8,640`회) |
| `T_job`, `V_job`, `M_job` | Enforcer Job 1회 평균 실행 시간(초), 할당 vCPU, 할당 메모리(GiB) |
| `Q_api`, `T_api`, `V_api`, `M_api` | 월간 API 요청 수, 요청당 평균 처리 시간(초), 할당 vCPU, 할당 메모리(GiB) |
| `F_rt` | 실시간 Pub/Sub 대상 로그 비율 (`0` 또는 `1`, `realtime=false`이면 `0`) |
| `U_*` | 각 Google Cloud 서비스의 공식 단가 (아래 12.4 링크 참조, 무료 등급 차감 후) |

**산정식**

```text
Cost_CloudRun  = (C_job * T_job * (V_job * U_run_vcpu + M_job * U_run_mem))
               + (Q_api * T_api * (V_api * U_run_vcpu + M_api * U_run_mem))
               + (Q_api * U_run_req)

Cost_Logging   = max(0, D_log - FreeTier_log) * U_log_ingest
               + Retained_Over_30d_GiB * U_log_retention

Cost_BigQuery  = 0                                                    # usage_source = logging
               = (D_log * (R_bq / 30)) * U_bq_storage
               + max(0, Q_bq * B_scan - FreeTier_bq_query) * U_bq_query   # usage_source = bigquery / auto

Cost_PubSub    = F_rt * max(0, D_log - FreeTier_pubsub) * U_pubsub_data

Cost_Platform  = Cost_GCS_state + Cost_ArtifactRegistry + Cost_SecretManager + Cost_Scheduler
               + Cost_Optional_KMS_VPC_NAT

Total_Monthly  = Cost_CloudRun + Cost_Logging + Cost_BigQuery + Cost_PubSub + Cost_Platform
```

### 12.3 No-BigQuery 모드 (`--usage-source logging`) 운영 안내

고객 보안·비용 정책상 BigQuery를 전혀 사용할 수 없는 경우, 설치·배포·Terraform에서 `logging` 모드를 지정할 수 있습니다.

- **설치 스크립트**: `scripts/install.sh` / `scripts/prepare.sh` / `scripts/deploy.sh`에 `--usage-source logging` 지정(또는 환경변수 `USAGE_SOURCE=logging`). 업그레이드 시 기존 Cloud Run 서비스의 `USAGE_SOURCE`가 자동 보존되며, API 서비스와 Enforcer Job **모두**에 `USAGE_SOURCE=logging`이 전달됩니다.
- **Terraform**: `usage_source = "logging"` 변수 설정. BigQuery API·데이터세트·BigQuery 로그 싱크·BigQuery IAM 역할이 생성·부여되지 않습니다.
- **사전 점검 및 Readiness**: `scripts/preflight.sh --usage-source logging` 및 `GET /v1/admin/readiness`가 BigQuery API·데이터세트·싱크·역할·CMEK 검사를 건너뛰고 `config.usage_source` 경고 항목에 아래 제한사항을 표시합니다. `bq` CLI도 필요하지 않습니다.

> [!WARNING]
> **`--usage-source logging` 모드의 3가지 제한사항**
> 1. **Gemini Enterprise 사용자별 요청 수 미지원**: Cloud Logging 직접 조회 경로에서는 Gemini Enterprise의 per-user 요청 카운트를 집계할 수 없습니다.
> 2. **조회 이력이 Cloud Logging 보관 기간으로 제한**: 기본 `_Default` 로그 버킷 보관 기간(30일)을 넘는 과거 기간 조회·장기 차지백이 불가합니다. 장기 보관이 필요하면 로그 버킷 보관 기간을 늘리거나 `bigquery` 모드를 사용하세요.
> 3. **관리 프로젝트 15개 초과 미지원**: Cloud Logging `entries:list` 호출 한도로 인해 관리 프로젝트가 **15개 이하**인 환경에서만 지원됩니다. 16개 이상을 설정하면 런타임이 `logging_mode_scale_limit` 경고를 반환하므로 `bigquery` 모드로 전환해야 합니다.

### 12.4 공식 Google Cloud 가격표

최신 리전별 단가와 무료 등급은 아래 공식 문서를 확인하세요.

- Cloud Run: <https://cloud.google.com/run/pricing>
- Cloud Logging (Google Cloud Observability): <https://cloud.google.com/stackdriver/pricing>
- BigQuery: <https://cloud.google.com/bigquery/pricing>
- Pub/Sub: <https://cloud.google.com/pubsub/pricing>
- Cloud Storage: <https://cloud.google.com/storage/pricing>
- Artifact Registry: <https://cloud.google.com/artifact-registry/pricing>
- Secret Manager: <https://cloud.google.com/secret-manager/pricing>
- Cloud Scheduler: <https://cloud.google.com/scheduler/pricing>
- Cloud KMS: <https://cloud.google.com/kms/pricing>
- VPC / Cloud NAT: <https://cloud.google.com/vpc/network-pricing>

관련 문서: [preflight-checklist.md](preflight-checklist.md) · [multi-project-deployment.md](multi-project-deployment.md) ·
[security.md](security.md) · [webhooks.md](webhooks.md) · [enforcement-logic.md](enforcement-logic.md) · [cost-methodology.md](cost-methodology.md)
