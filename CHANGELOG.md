# Changelog

## [1.12.2] - 2026-12-28
*Microsoft Entra ID WIF 연동 가이드·Microsoft Graph 그룹 동기화 CLI 추가 및 BigQuery `sql_person_key` 앵커 정합성 보강 / Microsoft Entra ID WIF integration guide, hardened Microsoft Graph group sync CLI, and BigQuery `sql_person_key` anchor parity*

**추가 및 개선**

- **Microsoft Graph → Caps API 그룹 동기화 CLI (`scripts/sync_entra_group.py`, `tests/unit/test_sync_entra_group.py`)**: GCP `iamscim.googleapis.com`이 `GET /Groups/{id}`에서 `members`를 반환하지 않고 `filter=members eq "..."`를 거부(`400 invalidFilter`)하며 Gemini Enterprise·Looker 전용임을 실환경 프로브로 확인함에 따라, 순수 Entra ID + WIF 고객을 위한 무의존성 Microsoft Graph `transitiveMembers` 푸시 동기화 CLI를 추가했습니다. 비밀은 환경 변수(`ENTRA_CLIENT_SECRET`, `CAPS_API_KEY`, 최소 권한 `users:write`)로만 받으며 기본 `--dry-run`, 0명 시 fail-closed(`--allow-empty` 명시 필요), 5,000명 상한, 127바이트 `google.subject` 검증(`--strict-127`), `login.microsoftonline.com` / `graph.microsoft.com` 호스트 고정 및 리다이렉트 거부, `@odata.nextLink` 경로 고정, `429 Retry-After` 재시도, `--lowercase` 대소문자 충돌 집계를 지원합니다.
- **Microsoft Entra ID WIF 연동 가이드 (`docs/entra-id-wif-guide.md`)**: 실환경 GCP API로 검증한 플랫폼 한도(127B `google.subject`, SAML `google.groups` 400개 상한, `iamscim` `?aadOptscim062020`·최대 2토큰·`members=None` 제약, `principalSet://.../group/<ID>` IAM Deny v2, OIDC/SAML Web SSO)와 프로바이더 구성·그룹 동기화 절차를 정리했습니다.
- **BigQuery `sql_person_key` 앵커 보강 (`src/usage_caps_api/identity.py`)**: 정규식 패턴을 `[^/\s]+/subject/([^\s]+)$`로 조여 `ai-control-plane`의 `sql_case_safe_person_key`와 일치시켰습니다.

## [1.12.1] - 2026-12-28
*신규 컨테이너 `time.monotonic()` 근접-0 초기화 수정, UTC 자정 테스트 플레이크 제거, 릴리스 문서 정합성 패치 / Fresh-container `time.monotonic()` near-zero sentinel fixes, UTC-midnight test determinism, and release-doc alignment*

**고침 및 개선**

- **신규 컨테이너 부팅 직후(`time.monotonic() ~ 0`) 단조 시계 센티넬 수정 (`usage_events.py`, `auth.py`, `usage.py`)**: `RealtimeTracker`의 `_rpm_last_gc`/`_rpm_cap_warn_at`/`_rpm_last_flush`, `Authenticator`의 `_known_at`, `usage.py`의 `_CGROUP_CACHE` 초기값·리셋값을 `0.0`에서 `None`으로 변경해 부팅 직후(`monotonic() < 60s` / `< 10s`) 만료 RPM 샤드 GC 누락, 샤드 상한 경고 억제, `cheap=True` 키 조회 조기 거부, `0.0` 리터럴 캐시 미스를 원천 차단했습니다.
- **CI UTC 자정 경계 안정화 및 문서 정합성 (`test_phase1_cost_visibility_hardening.py`, `CHANGELOG.md`, `docs/quickstart.md`)**: `00:55-01:00 UTC` 구간에서 일자 경계가 갈리던 단위 테스트 시각을 안전하게 보정하고, `1.12.0` 체인지로그의 엔드포인트 표기(`GET /v1/usage/facts?granularity=month`, `POST /v1/caps/users/batch`) 및 `docs/quickstart.md` 연동 태그(`v1.12.1` / `v2.13.1`)를 동기화했습니다.

## [1.12.0] - 2026-12-27
*대규모 10,000 사용자 스트리밍 집계·`1Gi` 메모리 기본값·신규 배치/월별/웹훅 DLQ API·WIF 대소문자 보존·공급망 및 CMEK/IaC 하드닝 / 10,000-user streaming usage aggregation, `1Gi` default memory, new batch/monthly/webhook-DLQ APIs, case-sensitive WIF preservation, and supply-chain & CMEK/IaC hardening*

**업그레이드·롤백 전에 읽을 것 (호환성 주의 / Breaking API Hardening)**

- **프로젝트 하드캡 `confirm_service_account_impact: true` 확인 필수화 (`PUT /v1/caps/projects/{project_id}`)**: `action: "hard_cap"` 및 `service_accounts: "block"`(기본값)으로 프로젝트 하드캡을 신규 생성하거나 더 엄격하게 변경(한도 하향, 차단 서비스 추가, 예외·면제·일시 해제 제거)하는 요청은 `SERVICE_ACCOUNT_SUBJECTS=false` 환경에서도 `public:all` IAM Deny가 프로젝트의 모든 고객 서비스 계정을 중단시키므로 이제 **HTTP `409 service_account_confirmation_required`**를 반환합니다. 호출자는 요청 JSON 본문에 `"confirm_service_account_impact": true`를 포함해 재요청해야 하며, 확인된 응답에도 기존 `hard_cap_stops_service_accounts` 경고는 계속 포함됩니다. 기존 설정을 그대로 반복 저장하거나 한도를 상향하는 요청은 확인 없이 `200`으로 통과합니다.
- **25개 이하 프로젝트 워크스페이스의 외부 프로젝트 Google 서비스 에이전트**: 관리 프로젝트가 25개 이하인 환경에서는 `ORG_ID`가 설정되어 있어도 워크스페이스 외부 프로젝트에 속한 Google 서비스 에이전트는 실제 사용량 로그에서 관측된 뒤에만 프로젝트 하드캡에서 자동 면제됩니다. 사전에 면제가 필요하면 예외(`exempt_principals`)에 명시적으로 등록하세요.
- **v1.11.1로 롤백하기 전 `GET /v1/caps/rollback-check` 필수 실행**: `v1.12.0`에서 `v1.11.1`로 되돌리기 전에 반드시 `GET /v1/caps/rollback-check`를 호출해 `safe: true`를 확인하세요. 관리 프로젝트가 **25개를 초과**하는 환경에서 `organizations/{org}/type/ServiceAgent` 예외를 쓰는 프로젝트 하드캡이나 **대소문자가 섞인 Workforce Identity(`principal://...`) 차단/규칙**이 남아 있으면 `v1.11.1`이 해제하지 못하므로 롤백 전에 먼저 해제해야 합니다.
- **`X-Caps-Timeout-Seconds` 대기 전용 타임아웃 의미 (`gcp.py`, `usage.py`, `openapi.yaml`)**: `X-Caps-Timeout-Seconds`(및 `BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS` / `BIGQUERY_JOB_TIMEOUT_SECONDS`)는 외부 대기 시간(BigQuery 작업·페이지 대기, Cloud Logging 대기, 병합 게이트 대기)만 차감하고 인프로세스 행 처리는 차감하지 않습니다. 따라서 초대형 뷰(예: 990,000행)는 헤더 값보다 오래 걸리더라도 정상 완료될 수 있으며, 실제로 응답 없는 쿼리·페이지는 즉시 타임아웃 및 작업 취소됩니다. Enforcer Job은 자체 `BIGQUERY_JOB_TIMEOUT_SECONDS`(기본 60초, 최대 300초)를 사용하며 `X-Caps-Timeout-Seconds` 헤더를 무시합니다.

**신규 API 경로 및 기능**

- **월별 사용량 집계 (`GET /v1/usage/months`, `GET /v1/usage/facts?granularity=month`)**: 월 단위 롤업 엔드포인트와 `granularity=month` 옵션을 추가해 장기 비용·토큰 추이를 적은 페이로드로 조회할 수 있습니다.
- **사용자 캡 배치 저장 (`POST /v1/caps/users/batch`)**: 한 번의 요청으로 최대 100명의 사용자 캡을 적용하며 부분 성공 시 HTTP `207`로 항목별 결과를 반환합니다.
- **웹훅 영구 DLQ 조회·재전송 (`GET /v1/admin/webhooks/dlq`, `POST /v1/admin/webhooks/dlq/replay`)**: 재시도·서킷 브레이커 후 실패한 이벤트를 GCS DLQ에 영구 보관하고 최대 500건까지 재전송합니다. 재전송 시 원본 이벤트 생성 `timestamp`를 보존하고 봉투 최상위에 `replayed: true`, `failed_at`, `replayed_at` 및 헤더 `X-Webhook-Replayed: true`를 포함합니다. 수신 측은 봉투 `id` 기준으로 중복 제거해야 합니다.
- **Workforce Identity `%2F` 우회 경로 및 대소문자 보존 (`identity.py`, `app.py`, `enforcers.py`, `caps.py`)**: 모든 `{email}` 경로에서 `by-subject`(또는 `_`) + `?subject=<principal>`(쓰기 요청은 JSON 본문 `"subject"` 포함)를 지원해 `%2F`를 차단하는 기업 프록시·WAF 뒤에서도 최대 700자 혼합 대소문자 Entra ID / Okta WIF 주체를 원형 보존·차단·해제할 수 있습니다.

**성능·메모리·신뢰성·보안·인프라 개선**

- **Cloud Run 기본 메모리 `1Gi` 상향 및 스트리밍 집계 (`terraform/variables.tf`, `scripts/deploy.sh`, `usage.py`, `gcp.py`)**: API 서비스와 Enforcer Job 모두 기본 메모리를 **`1Gi`**로 상향했습니다(`deploy.sh` 업그레이드 시 기존 `512Mi` 기본값만 `1Gi`로 자동 상향하고 `>= 1Gi` 고객 설정은 무손상 유지). BigQuery 페이지 스트리밍 집계와 cgroup 메모리 한도 기반 동적 캐시·병합 예산(`CONTAINER_MEMORY_LIMIT_BYTES`, `USAGE_CACHE_MAX_BYTES`, `USAGE_MERGE_BUDGET_BYTES`)으로 10,000 사용자 4개 뷰 동시 조회 피크 RSS를 ~2,152 MiB(v1.11.1)에서 ~602-635 MiB로 대폭 절감했습니다(`512Mi`로 수동 고정하면 ~517 MiB로 부족하므로 기본 `1Gi` 이상 유지 필요).
- **GCS 상태 버킷 30일/500버전 RPO + RPM 샤드 1일 정리 및 기존 버킷 안전 병합 (`terraform/main.tf`, `scripts/deploy.sh`)**: 상태 버킷 비활성 버전 보존을 `age: 30` + `numNewerVersions: 500`으로 상향하고, 고빈도 실시간 RPM/TPM 인스턴스 샤드(`<prefix>/rpm_tpm_window_`) 전용 비활성 버전 1일 정리(`daysSinceNoncurrentTime: 1`, 버전 수 하한 없음) 규칙을 추가했습니다(구버전 `rpm_tpm_window.json` 및 다른 상태 문서는 기존 30일/500버전 규칙 유지). 기존 버킷 업그레이드 시 `gcloud storage buckets describe --format=json`의 `lifecycle_config`를 읽어 레거시 50버전·기존 단일 규칙만 안전 업그레이드하며 고객의 모든 `Delete` 수명 주기 규칙(접두사·`isLive` 유무 불문)은 무손상 보존합니다.
- **실시간 집행·엔진 하드닝 (`usage_events.py`, `enforce_job.py`, `user_model_rules.py`, `caps.py`)**: 인스턴스별 RPM/TPM 샤드 분리 및 미래/위조 이벤트 타임스탬프 경계 방어, `enforcer_rerun` 신호와 `enforcer_lease` 분리, `save_rules` 실패 후 재시도 정합성 및 지연 도착 거부 모델 로그에 대한 `user.model_violation` 1회 발송 보장, 10,000 사용자 x 200 프로젝트 집행 성능 유지를 반영했습니다.
- **내장 오프라인 폴백 단가 표시 (`pricing.py`, `spend_caps.py`, `openapi.yaml`, `docs/cost-methodology.md`)**: 폐쇄망/VPC-SC 초기 기동에서 Cloud Billing Catalog 동기화 전 `services/fallback_prices.json` 오프라인 목록가가 적용될 때 응답·웹훅에 `cost_basis: "bundled_fallback"`, `pricing_fallback: true`, `pricing_source.bundled_fallback: true`를 명시합니다.
- **공급망·Terraform·BigQuery 가드레일·문서 정합성 (`Dockerfile`, `requirements-lock.txt`, `.github/workflows/ci.yml`, `terraform/`, `scripts/`, `openapi.yaml`, `docs/`)**: `requirements-lock.txt` SHA-256 해시 고정(`tzdata`·`google-cloud-bigquery` 포함) 및 GitHub Actions 40자 커밋 SHA 고정, Cloud Scheduler 지역 CMEK(`terraform_data.scheduler_cmek_config`), BigQuery CMEK 다중 리전(`US`↔`us`, `EU`↔`europe`, `global`) 위치 매핑 검증, `reuse_dataset` 정규식 및 도메인 프로젝트 슬라이싱 수정, `trusted_proxy_hops >= 2` 인그레스 제한 precondition, BigQuery 보호 한도 Terraform 변수(`bigquery_max_bytes_billed`, `bigquery_interactive_timeout_seconds`, `bigquery_job_timeout_seconds`), 테스트·임시 환경용 옵트인 상태 버킷 삭제 변수(`state_bucket_force_destroy`, 기본값 `false`), Invoker IAM 첫 호출 배너의 사용자/서비스 계정 `--audiences` 구분 안내, `X-Serverless-Authorization` 이중 헤더·33개 웹훅 이벤트·`teardown.sh` 안전 가드 문서화를 완료했습니다.

## [1.11.1] - 2026-12-27
*고객 인도 직전 전수 실환경 검증 후속 패치: 사전 점검 위임 신원·빈 프로젝트 CRM API 분류·비공개 Cloud Run 안내 배너·Quickstart 버전 정합성 개선 / Pre-customer-handover live verification polish: impersonated caller identity in preflight reports, blank-project CRM API disabled classification, Invoker IAM curl banner, and quickstart pin alignment*

**고침 및 개선**

- **위임 서비스 계정 신원 정확 표기 (`scripts/lib/common.sh`, `preflight.py`, `install_guide.py`, `readiness_core.py`, `readiness_network.py`)**: `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT` 또는 `gcloud config auth/impersonate_service_account`(위임 체인 포함)로 실행 시 `install-report-*.md`와 IAM 조치 명령이 기본 로그인 계정이 아닌 실제 위임 서비스 계정(`serviceAccount:<sa>`)을 표시하도록 수정했습니다.
- **빈 프로젝트 CRM API 미활성화 정밀 분류 (`readiness_core.py`, `readiness_project.py`, `readiness_iam.py`, `readiness_data.py`, `install_guide.py`, `scripts/deploy.sh`)**: `cloudresourcemanager.googleapis.com` 미활성화(`SERVICE_DISABLED`) 오류를 `project_inaccessible`(`roles/owner`)로 오분류하지 않고 `api_not_enabled`(`gcloud services enable cloudresourcemanager.googleapis.com --project <P>`)로 안내하며, 실제 404/403 권한 거부·VPC-SC 거부는 그대로 유지하고 문장 끝 마침표(`.`)가 프로젝트 ID에 포함되지 않도록 정규식을 보강했습니다.
- **비공개 Cloud Run(`requireInvokerIam`) 첫 호출 배너 개선 (`scripts/deploy.sh`)**: `CLOUD_RUN_INVOKER_IAM=true` 배포 완료 시 `First call:` `curl` 안내에 `-H "X-Serverless-Authorization: Bearer $(gcloud auth print-identity-token --audiences=...)"` 이중 헤더를 자동 포함합니다.
- **Quickstart 최신 연동 태그 동기화 (`docs/quickstart.md`)**: AI Control Plane 연동 명령을 `v2.12.1`로 갱신하고 통합 설치기(`scripts/install_all.sh`) 안내를 추가했습니다.

## [1.11.0] - 2026-12-27
*차단 사유 계층(`blocking_layers`) 공식 API, 상시 CI 안전망(500-스텝 상태기계 퍼저 · 자동 라우트 보안 메타테스트 · 단독 실환경 카나리아) 추가 / Authoritative `blocking_layers` API and permanent CI safety nets (500-step state-machine fuzzer, auto-discovery route security meta-tests, and standalone live E2E canary)*

**신규 기능: 다중 차단 사유 공식 API (`blocking_layers`)**

- **다중 차단 계층 공식 응답 필드 (`caps.py`, `user_quota.py`, `spend_caps.py`, `app.py`, `openapi.yaml`)**: `GET /v1/users/{email}/quota-status`, `GET /v1/caps/users/{email}`, `GET /v1/caps/users` 응답에 `blocking_layers[]`, `blocking_layer_count`, `multi_layer_blocked` 필드를 추가하고 `GET /v1/health` 인증 응답의 `capabilities`에 `"blocking_layers"`를 공식 게시했습니다. 수동 차단(`user_manual_block`), 그룹 차단(`group_block_rule`), 공유 풀 정지(`group_shared_pool`), 사용량 한도 자동 정지(`auto_suspension`), 프로젝트 하드캡(`project_hard_cap`), 모델 정책 위반(`model_policy_violation`)이 중첩될 때 모든 활성 사유·대상 프로젝트·서비스·해제 예정 시각(`until`)을 한 번에 반환합니다.
- **정확도 및 무RPC 성능 보장**: `project_hard_cap.until`은 현재 시각이 아닌 다음 주기 초기화 시각(`next_reset`)을 반환하며, 알림 전용(`notify`)·명시적 차단 규칙이 아닌 항목은 차단 계층에서 제외합니다. `GET /v1/caps/users` 목록 조회 시 콜드 캐시에서도 추가 GCP CRM RPC가 0회 발생하도록 `project_number` 영속화 및 `allow_rpc=False` 경로를 적용했고, `?project=` 스코프 격리와 보호 SA(`protected_service_accounts`) 예외 필터링을 일관 보장합니다.

**상시 자동 검증 안전망 및 단독 카나리아**

- **상시 500-스텝 복합 상태기계 퍼저 (`tests/unit/test_invariant_fuzzer.py`)**: 3개 고정 시드(`20261227`, `99999`, `12345`) x 500 스텝(총 1,500 스텝) 무작위 연산(사용자/그룹/프로젝트 하드캡/공유 풀/보호 SA/예외 추가·수정·해제 + 주기적 강제 집행)으로 8대 핵심 불변식(보호 SA 무차단, 단일 계층 해제 시 잔여 계층 유지, `blocking_layers` 일치, 고아 정책 0 등)을 매 커밋 자동 검증합니다.
- **전수 라우트 보안·상태 손상·이모지 0건 메타테스트 (`tests/unit/test_security_invariants.py`)**: `ROUTER`의 전체 117개 라우트를 동적 탐색해 인증/이중 헤더 서명 제거 JWT 401/`usage:read` 쓰기 403/`NaN`·`Infinity` 400 거부, 23개 상태 문서 로더 손상 내성, `src/` 및 `openapi.yaml` 이모지 0건을 매 커밋 자동 강제합니다(`install_guide.py` 레거시 이모지 3건 제거 포함).
- **단독 실환경 카나리아 (`scripts/live_e2e_canary.sh`, `tests/unit/test_live_e2e_canary.py`)**: Control Plane 없이 Caps API 단독으로 3개 깡통 GCP 프로젝트에서 설치·`blocking_layers`·`gemini-helium` `200 -> 403 -> 200`·HMAC 서명 웹훅·사전/사후 스냅샷 무잔여 클린업(Gate-6)까지 원클릭 검증하는 스크립트와 오프라인 단위 테스트를 추가했습니다.

**검증**

- 총 1,384개 단위 테스트(77개 파일) 통과 + `scripts/prepublish_scan.py` 0건 + 3개 완전 깡통 GCP 프로젝트 실환경 `gemini-helium` 2중 차단·단계적 해제·HMAC 웹훅 28/28·Gate-6 잔여물 0건 검증 완료.

## [1.10.4] - 2026-12-26
*엔드투엔드 보안·고객 알림·복합(중첩) 한도 우선순위 전수 감사 및 실환경 검증 하드닝 / End-to-end security, customer notification completeness, and compound multi-layer precedence hardening*

**보안 및 최소권한(PoLP) 강화**

- **Cloud Run 이중 헤더(`X-Serverless-Authorization` + `Authorization`) OIDC 신뢰 혼동 차단 (`auth.py`, `terraform/main.tf`, `scripts/deploy.sh`)**: `X-Serverless-Authorization` 또는 `x-goog-iap-jwt-assertion` 헤더가 함께 전달될 때 `SIGNATURE_REMOVED_BY_GOOGLE` 서명 제거 토큰을 fail-closed로 즉시 거부(HTTP 401)하고, `exp`/`iat`/`nbf` 유한수 검사 및 `https://` audience 검증을 강화했습니다. `scripts/deploy.sh`의 `roles/run.invoker` 사후 검사에서 `bindings.role=roles/run.invoker` 필터·빈 출력 가드·리터럴 매칭(`grep -Fqx`)을 적용해 신규 설치 오탐을 제거했습니다.
- **상태 문서 손상 방어 전면 확대 (`store.py` 외 21개 서비스)**: `dict_field`/`list_field` 타입 안전 로더를 전체 상태 저장/조회 경로(`auth`, `groups`, `webhooks`, `spend_caps`, `cap_requests`, `user_model_rules`, `quotas`, `model_registry`, `audit`, `operations`, `readiness`, `deny_capacity`, `enforcers`, `wtu`, `usage_events`, `pricing*`, `chargeback`, `caps`, `rollback`, `sa_exposure`, `protection`)에 적용해 손상된 중첩 JSON으로 인한 런타임 크래시를 원천 차단했습니다.
- **최소권한(PoLP) 및 입력·시크릿 위생 (`terraform/`, `scripts/`, `readiness_iam.py`, `httpkit.py`, `config.py`)**: `roles/orgpolicy.policyAdmin`을 옵트인(`grant_org_policy_admin=false` / `--grant-org-policy-admin`)으로 전환하고, `roles/cloudquotas.admin`을 `enable_quota_writes=false` 기본 `roles/cloudquotas.viewer`로 축소했으며, `roles/discoveryengine.editor`를 4개 최소 권한(`engines.get/list/update`, `devToolsConfigs.get`) 커스텀 역할(`gcpAiCapsDiscoveryEngineConfig`)로 교체하고 업그레이드 권한 동기화 및 `readiness_iam` 인식을 추가했습니다. `request_is_https()` 프록시 신뢰 가드, `usage_events.decode_push()` `NaN`/`Infinity` 거부, `DOMAIN_PROJECT_RE` 엄격화, `scripts/prepublish_scan.py` 시크릿 스캐너를 추가했습니다.

**복합(중첩) 한도 우선순위 및 해제 불변식 수정**

- **좁은 차단 우회·덮어쓰기·조기 해제·유령 정지 제거 (`caps.py`, `limits.py`)**: 단일 프로젝트/서비스에 대한 좁은 수동/`type="block"` 규칙이 타 프로젝트/서비스의 개인·그룹 한도를 우회하거나(`CMP-P0-01`) 상위 그룹 차단·자동 정지를 약화시키던 문제(`CMP-P0-02`)를 합집합 병합과 `exact` 경로 라우팅으로 수정했습니다. 프로젝트 단위 `POST /v1/users/{email}/unblock`이 활성 글로벌 그룹 차단을 조기 해제하던 문제(`CMP-P0-03`, Direct/Job 모드 모두)와 빈/저하 G3 텔레메트리에서 활성 블록이 유령 자동 정지로 변환되던 문제(`CMP-P0-04`), `priority` 모드에서 타 사용자 직접 변경 시 공유 풀 정지가 삭제되던 문제(`G2-P0-01`)를 근본 수정했습니다.
- **`strictest` 파레토 계층·스코프 권한·증액 요청·모델 규칙 정합성 (`limits.py`, `cap_requests.py`, `user_model_rules.py`, `user_quota.py`, `protection.py`)**: `merge_strictest`가 `per_project`/단일 서피스 `notify` 그룹 가입 시에도 `total` 글로벌 자동 차단 기본 한도를 유지하고(`CMP-P1-01`, `G2-P1-05`), 계층별 `limit_actions.strata`/잔여량/예측을 정확히 계산하도록 개선했습니다. `caps:write` 단독 키가 `PUT /v1/caps/users/{email}`로 그룹 `type="block"`을 우회 해제하지 못하도록 `users:write` 검사를 추가했고(`CMP-P1-02`), `cap_requests.approve_request`의 5종 복합 결함(파레토 하향 차단·그룹 필드 손실·그룹/수동 차단 우회·그룹 `allow` 강등)을 모두 수정했습니다(`CMP-P1-03`). 만료된 수동 블록과 모델 위반의 병합/카테시안 확장 결함(`CMP-P1-04`), 활성 프로젝트 하드캡의 `/v1/users/{email}/quota-status` 및 `/v1/caps/users/{email}` 반영(`CMP-P2-01`), 보호 SA 등록 시 활성 프로젝트 하드캡 즉시 예외 동기화(`CMP-P2-02`), 공유 풀 예외 규칙(`priority`/`strictest` 통일, `CMP-P2-05`)을 반영했습니다.

**고객 알림·웹훅 커버리지 및 복원력 완성 (`webhooks.py`, `caps.py`, `spend_caps.py`, `groups.py`, `cap_requests.py`, `governance_cycle.py`, `enforce_job.py`, `openapi.yaml`)**

- **신규 이벤트 4종 추가 (총 33개 `SUPPORTED_EVENTS`, `openapi.yaml` 100% 일치)**: `enforcement.gate_triggered` (안전 게이트 G1–G7/Surge Guard/Change Budget/Deny Capacity/미해석 주체/자가보호), `enforcement.failed` (IAM 적용 실패), `project_cap.threshold_reached` (80% 사전 경고 및 `action="notify"` 100% 도달), `cap_request.restored` (임시 증액 만료 복원). `G1`/`G2` 중단 시 `caps.enforce` 감사 로그 기록 및 `enforce_job.py` 비정상 종료 코드(`1`)를 보장합니다.
- **거짓 양성/누락 제거 및 비차단 병렬 전송**: `notify_only` 또는 IAM 실패 시 거짓 `user.blocked`/`group.blocked`/`user.unblocked`/`group.unblocked`/`project_cap.lifted` 송신을 차단하고, `PUT/DELETE /v1/caps/users/{email}`, `PATCH /v1/groups/{gid}`, `PUT/DELETE /v1/caps/groups/{gid}`, `DELETE /v1/groups/{gid}`, `DELETE`/`PUT` 프로젝트 캡 해제, 보호 SA 자동 해제 시 웹훅을 일관 발행합니다. 임계값 웹훅을 `enforcers.apply()` 이후로 이동하고, 지터 재시도·호출당 서킷 브레이커·병렬 배치 디스패치를 적용했습니다.
- **웹훅 관리 및 메신저 호환 (`app.py`, `webhooks.py`)**: `POST /v1/admin/webhooks/{webhook_id}/test`(서명 핑), `PATCH /v1/admin/webhooks/{webhook_id}`(활성/이벤트/포맷/시크릿 회전), 최근 전송 상태 메타데이터, Slack/Google Chat/Teams 호환 `text` 포맷(HMAC 원문 바이트 서명), 공유 풀 `per_project`/`service_caps` 통합 중복 제거, `_extract_period_start()` RFC3339 스캔, 일일 `readiness.degraded` 점검 및 `model.lifecycle_notice` 하한(`-30 <= days <= 90`)을 추가했습니다.

**회귀 테스트**

- `tests/unit/test_v1104_sec_and_compound_fixes.py`, `tests/unit/test_v1104_notifications.py` (총 1,361개 단위 테스트 통과 + 3-프로젝트 실환경 GCP `gemini-helium` `200 -> 403 -> 200`, 57/57 HTTPS HMAC 웹훅, Gate-6 완전 클린업 검증).

## [1.10.3] - 2026-12-23
*사전 Go-Live 사각지대 감사 후속: 상태 문서 손상 내성 및 리포지토리 위생 가드 강화 / Pre-Go-Live blind-spot audit follow-up: malformed state document resilience and repository hygiene guard*

**고침 및 강화**

- **상태 문서 손상 방어 (`groups.py`, `caps.py`, `readiness.py`)**: GCS `groups.json`의 `groups` 필드나 `user_caps.json`의 섹션(`rules`/`blocks`/`group_rules`/`group_blocks`/`suspensions`)이 수동 편집·부분 손상 등으로 딕셔너리가 아닌 타입일 때 읽기(`/v1/groups`, `/v1/users/{email}/quota-status`, `/v1/caps/policy`, `/v1/caps/groups`, `/v1/caps/users`, `/v1/admin/readiness`) 및 쓰기(`POST /v1/groups` 자가 복구) 경로가 HTTP 500 대신 안전하게 동작하도록 방어 가드를 추가했습니다.
- **리포지토리 환경·이메일 위생 가드 (`test_no_hardcoded_environment.py`)**: 테스트 픽스처의 데모 도메인 이메일 및 과거 파일럿 식별자를 중립 플레이스홀더(`deployer@example.com`, `demo-hub-project`, `123456789012`, `012345-6789AB-CDEF01`)로 교체하고, 비공개 데모 도메인·사내 이메일·파일럿 프로젝트명이 공개 저장소에 커밋되는 것을 자동 차단하는 회귀 가드를 추가했습니다.

**회귀 테스트**

- `tests/unit/test_groups.py` (`MalformedStateDocResilienceTests`), `tests/unit/test_no_hardcoded_environment.py` (`test_no_private_demo_emails`).

## [1.10.2] - 2026-12-23
*엔터프라이즈 제약 랜딩존(CMEK · `requireInvokerIam` · DRS) 보안, 포털 M2M SDK 계약, 멀티허브 안전 제거 하드닝 / Enterprise constrained landing-zone security, portal M2M SDK contracts, and multi-hub safe teardown*

**고침 및 보안 강화**

- **Cloud Run 호출자 IAM(`run.managed.requireInvokerIam`) 완전 지원**: `CLOUD_RUN_INVOKER_IAM=true`와 `K_SERVICE`가 모두 설정된 경우에만 Cloud Run 에지가 서명을 제거한 OIDC 토큰(`SIGNATURE_REMOVED_BY_GOOGLE`)을 fail-closed로 수용하며, Cloud Scheduler(`pricing-sync`)와 Pub/Sub 푸시 구독의 OIDC audience를 루트 서비스 URL로 통일했습니다. `scripts/deploy.sh` 및 Terraform에 `--invoker-members` / `var.invoker_members`와 `allUsers` 자동 다운그레이드 보호를 추가했고, `scripts/issue_api_key.sh`가 401/403 시 `X-Serverless-Authorization` ID 토큰으로 자동 재시도합니다.
- **OIDC·API 키·HTTP 보안 강화**: `OIDC_DEFAULT_SCOPES` 및 `OIDC_SA_SCOPES`로 OIDC 서비스 계정 최소권한을 강제하고, 내부 푸시 전용 `oidc_internal_service_accounts`는 `internal:pubsub` 스코프만 부여합니다. `POST /v1/vertex-logging/enable` 및 `/v1/projects/{project}/vertex-logging/enable`에 `admin` 스코프를 강제하고, `PUT`/`DELETE` 사용자·그룹 규칙에서 `block`/`allow` 쓰기 또는 삭제 시 `users:write`/`admin` 권한을 요구해 `caps:write` 권한 상승을 차단했습니다. Lockout 중 `cheap=True` 15초 폐기 키 지연 허용을 제거하고, 활성 API 키 상한(500개)과 자동 정리를 추가했습니다. `TRUSTED_PROXY_HOPS`, rightmost `X-Forwarded-Proto` HSTS, unknown-`kid` 인증서 갱신, 로그 ANSI/CRLF 무해화, 보안 헤더 포함 JSON 에러 응답, 엄격한 HTTPS/웹훅 검증을 적용했습니다.
- **포털 M2M API 계약 및 Python SDK(`examples/python/caps_client.py`) 고도화**: 미사용 그룹 멤버의 `/v1/users/{email}/quota-status` 및 무제한 사용자 `utilization_pct=null`, `?project=<P>` 엄격 격리, 미관리 프로젝트 `403` 일관화(`/v1/caps/users`, `/v1/quota-requests`, `/v1/usage/exports/.../download`), ISO-8601 날짜 검증 및 프로젝트 스코프 `X-Usage-Export-Id`, `/v1/billing/users?fresh=true` 전달, `POST /v1/cap-requests`에서 `SERVICE_ACCOUNT_SUBJECTS=false`일 때도 보호 대상 서비스 계정을 `409 protected_principal`로 조기 거부, `POST /v1/caps/policy/preview` `if_policy_revision` 낙관적 잠금 검사를 반영했습니다. Python SDK에 `id_token_provider`(`X-Serverless-Authorization`), `iter_ndjson()`, 상한 보호 `paginate()`, `health()`, `request_id` 보존 및 v1.9~v1.10.2 전체 헬퍼를 추가했습니다.
- **CMEK · 멀티허브 격리 · 429 백오프 · 안전 제거**: `scripts/deploy.sh` 및 Terraform에서 `--managed-projects`가 명시된 `projects` 스코프일 때 `SCAN_ALL_PROJECTS` 기본값을 `false`로 전환해 타 프로젝트 IAM Deny 429 폭주를 방지하고, `gcp.py` 멱등 `GET` 429/503 지수 백오프를 추가했습니다. 중앙 KMS 사전 권한 허용, KMS 전파 재시도 루프, `@sha256:` 불변 다이제스트 배포, GCS 50버전 라이프사이클, `readiness_orgpolicy`(`is:` 접두사·`logging.googleapis.com` CMEK·`--no-realtime`·`run.allowedVPCEgress`)를 강화했습니다. `scripts/teardown.sh`에 리전 자동 탐색, `--delete-data`/`--delete-iam`/`--delete-all`, IAM 묘비(Tombstone) 방지 SA 삭제 가드 및 동일 조직 타 허브가 바인딩 중인 공유 org `TagKey`·커스텀 역할·org Deny 보호 가드를 추가했습니다.

**회귀 테스트**

- `tests/unit/test_v1102_enterprise_sec.py`, `tests/unit/test_v1102_portal_contracts.py`, `tests/unit/test_v1102_iac_cmek_teardown.py` (61개 신규 보안·포털 계약·CMEK·멀티허브 테어다운 테스트 추가).

## [1.10.1] - 2026-12-23
*프로덕션 레드팀 감사 및 라이브 검증 기반 신뢰성·정확성·스케일 하드닝 / Production reliability, billing accuracy, IAM Deny concurrency, and enterprise scale hardening*

**고침**

- **저장 전 미리보기(`POST /v1/caps/policy/preview`)**: Gemini Enterprise를 쓰지 않거나 `--usage-source logging`으로 설치된 허브에서 `telemetry_missing:gemini_enterprise`로 인해 정책·그룹·프로젝트 한도 저장이 막히던 문제. `logging` 모드 기본 `metered_surfaces`에서 `gemini_enterprise`를 제외하고, GE 요청 수 체크를 GE 계측 한도로 한정하며, 오류 없이 테이블이 비어 있는 선택 서피스와 실제 텔레메트리 장애를 구분합니다. `group_delete` 미리보기 대상과 관련 없는 프로젝트/미가격 항목의 과도한 차단을 해소했습니다.
- **IAM Deny 동시성·원장 무결성**: 412/409 no-op 리베이스 시 비어 있지 않은 샤드가 원장에서 빠지던 문제, 404 리베이스 누락, `(principal, service, cond)` 3중 델타 리베이스, 레거시 2,500명 합집합 상한 오적용, 25개 초과 프로젝트 미커버 경고 누락, 혼합 대소문자 WIF 주체의 소문자 변환 누락을 수정했습니다.
- **한도 증액 요청·동시성**: 120초 초과 지연 승인 시 이미 롤포워드된 `approved` 규칙이 되돌려지던 경합, Phase 2a-2c TOCTOU, `duration="permanent"`의 이전 `until` 잔존, 생성 `Idempotency-Key` 호출자·TTL 스코핑, `DocStore` 동시 로드/변이 세대 역전을 수정했습니다.
- **비용·사용량·실시간·WTU 정확성**: `policy.currency != pricing.currency`일 때 `model_overrides` 및 수동 기본 단가 FX 환산 누락, 인제스천 파티션 `_PARTITIONTIME IS NULL`(스트리밍 버퍼) 및 자정 스큐 누락, `spend_caps` `logging`/서피스 장애 및 FX 누락 시 fail-open, 실시간 푸시 월간 프로젝트 캡 윈도우 불일치 및 멀티 인스턴스 RPM/TPM 공유 `DocStore` 윈도우, Logging tail 장애 시 BQ 백필 및 degraded 캐시 오염 방지, `usage_facts` 잘림 시 BQ 덮어쓰기 방지, `pricing` 접두사/모달리티 혼합 및 `wtu` 클럭 버전·만료 경계를 수정했습니다.
- **대규모·설치기·Terraform**: 웹훅 0개일 때 불필요한 GCS 쓰기 제거, 웹훅 선점 클레임 및 결정적 `Idempotency-Key`, 배치 `restore_expired`, 콤팩트 JSON 직렬화, `enforce_cycle` Job 위임 전 중복 작업 및 락 점유 해소, `install.sh`/`prepare.sh` 업그레이드 시 기존 설정 상속, `logging` 모드 Readiness의 BigQuery VPC-SC 오탐 제거, `KMS_KEY` 환경변수 인식, `ensure_cmek` `--no-realtime`·기존 Scheduler CMEK 보호, `teardown.sh` 실행 서비스 탐색·안전 기본값, `preflight` `--client token` 강제, Terraform `scan_all_projects`/상태 버킷 리전/CMEK/입력 검증 패리티 및 OpenAPI `CapPolicyUpdate`(`cycle_days`/`cycle_start`) 동기화를 완료했습니다.

**회귀 테스트**

- `tests/unit/test_v1101_money_hardening.py`, `tests/unit/test_v1101_enforce_hardening.py`, `tests/unit/test_v1101_chaos_scale.py`, `tests/unit/test_v1101_ops_hardening.py` (총 89개 신규 단위·퍼징·카오스·스케일 테스트 추가).

## [1.10.0] - 2026-12-23
*모두 같은 시각에 초기화되는 주간 한도 · Google이 기록한 금액으로 비용 계산 · 여러 그룹 중 가장 엄격한 한도 · 한도 증액 요청 · BigQuery 없는 설치 / One shared weekly reset, cost taken from the amount Google logged, strictest limit across groups, cap increase requests, and an install without BigQuery*

**업그레이드 전에 읽을 것**

- **금액과 요청 수가 달라질 수 있습니다.** 지역 할증이 붙는 위치의 Antigravity 사용은 금액이 늘 수 있고(실측 1.10배), 할인 기간에는 줄 수 있습니다. 실패한 호출은 이제 세지 않습니다. 한도를 새로 넘는 사람이 나올 수 있으므로 `enforcement_mode=manual`로 올리거나, 올린 직후 `POST /v1/caps/policy/preview`로 확인하세요.
- **`period: wtu_cycle`을 쓰면 첫 실행에서 초기화 시각이 바뀔 수 있습니다.** 보조 윈도를 따라 어긋나 있던 시각이 주 윈도로 돌아옵니다.
- 새 정책 필드를 쓰지 않으면 한도 판정 방식은 1.9.0과 같습니다.
- **1.9.0으로 되돌리기 전에** `GET /v1/caps/rollback-check`를 실행하세요. `strictest`와 아직 끝나지 않은 임시 증액을 알려 줍니다.

**고침**

- WTU 풀에 함께 게시되는 아주 작은 보조 윈도가 모든 사람의 한도 초기화 시각을 몇 시간에서 하루 넘게 밀던 문제. 이제 실제 사용량이 쌓인 주 윈도만 따르고, 창이 뒤로 가거나 겹치지 않습니다. 기준 풀도 다음 주기부터만 바뀝니다.
- Antigravity 비용이 Google이 로그에 기록한 금액과 다르던 문제. 로그 행에 `estimatedPaygCostUsd`가 있으면 그 금액을 씁니다. 계약 단가가 있으면 계약 단가가 우선합니다. 없는 행은 지금처럼 SKU 목록가입니다.
- 실패한 Antigravity 호출(`status=ERROR`)을 요청 수에 넣던 문제. `failed_requests`로 따로 보여 줍니다.
- 전체 코드 감사에서 찾은 결함: 설치와 업그레이드, 인증, 집행, 집계, 청구 분배, Webhook, Terraform에 걸친 수정과 회귀 테스트(`tests/unit/test_v191_*.py`).

**추가**

- `group_resolution`: `priority`(기본) 또는 `strictest`. `strictest`는 여러 그룹에 속한 사람에게 항목마다 가장 낮은 한도를 적용합니다.
- `user_warning_thresholds`: 본인 사용 현황의 경고 단계를 정책 API로 설정합니다.
- 한도 증액 요청: `/v1/cap-requests`의 신청, 목록, 승인, 거절, 취소. 이번 주기만 적용하면 초기화 후 이전 규칙으로 돌아갑니다. Webhook `cap_request.created`, `cap_request.decided`.
- BigQuery 없는 설치: `--usage-source logging`(환경변수 `USAGE_SOURCE`, Terraform `usage_source`). Gemini Enterprise 요청 수는 볼 수 없고, 조회 기간은 로그 보존 기간까지이며, 프로젝트 15개까지 권장합니다.
- 사용량 응답의 `provider_metering`(Google이 기록한 WTU와 USD), `cost_basis=server_reported`, WTU 풀의 `clock_anchor`.
- 허브 두 개가 같은 프로젝트를 같은 정책 ID로 관리하면 서로의 차단을 지웁니다. 집행 때 이런 외부 변경을 찾아 경고(`deny_policy_changed_outside`), Webhook `enforcement.external_change`, 준비 상태 점검으로 알립니다. 집행 방식은 바뀌지 않습니다. 프로젝트 하나는 허브 하나로 관리하세요.
- 설치 스크립트: 조직 역할이 이미 있으면 "차단이 꺼져 있음" 안내를 내지 않습니다. 업그레이드로 모델 규칙 차단이 알림으로 바뀔 때는 유지하는 방법을 알려 줍니다.
- `docs/operations-runbook.md` 12절: 운영 비용이 드는 리소스와 계산식.

## [1.9.0] - 2026-12-22
*서비스 계정은 확인한 것만 차단 · 한도별 동작과 서비스별 한도 · 저장 전 미리보기 · 배치 예측 차단 / Service accounts are blocked only when named and confirmed, per-limit actions, a preview before saving, and a batch prediction block*

자세한 설명, 업그레이드 순서, 되돌리는 순서: [docs/service-accounts.md](docs/service-accounts.md)

**업그레이드 전에 읽을 것**

- **서비스 계정의 기본 동작이 바뀝니다.** 전역 기본 한도, `project_defaults`, 그룹 한도는 서비스 계정에 알림만 보냅니다. 이 한도 때문에 막혀 있던 서비스 계정은 첫 실행에서 풀리고, 감사 로그 `service_account.released`와 Webhook이 남습니다. 이전 동작이 필요하면 `service_account_caps: "inherit"`로 바꾸세요.
- **사용량 집계가 두 가지 바뀝니다.** 한도를 넘는 사람이 새로 나올 수 있으므로 `enforcement_mode=manual`로 업그레이드하거나, 업그레이드 직후 다음 집행 전에 미리보기를 실행하세요.
  - 스트리밍 호출이 로그 두 줄로 남는 것을 작업 ID 기준으로 한 번만 셉니다. 전체 건수는 늘지 않습니다. 같은 분에 호출한 사람들 사이의 배분은 달라질 수 있습니다.
  - `SERVICE_ACCOUNT_SUBJECTS=true`에서, 이름이 남지 않은 사람의 호출 일부를 같은 분에 호출한 서비스 계정에 붙이던 문제를 고쳤습니다. 이제 사람에게 남으므로 사람의 금액이 늘 수 있습니다.
- **API를 올린 직후 콘솔(AI Control Plane)도 2.10.0으로 올리세요.** `SERVICE_ACCOUNT_SUBJECTS=true`이고 사용 중인 서비스 계정이 있으면 콘솔 2.9.x에서는 프로젝트 하드캡을 저장할 수 없습니다(409).
- **1.8.x로 되돌리기 전에** `GET /v1/caps/rollback-check`를 실행하고 `safe: true`가 될 때까지 표시된 조치를 하세요. 건너뛰면 집행 전체가 멈출 수 있습니다.
- 서비스 계정을 지정한 기존 규칙은 그대로 동작합니다. 단, 업그레이드할 때 그 계정을 막던 것이 다른 차단이나 공동 한도였다면 규칙은 지금 막힌 것만 유지하고 `confirmation_pending`으로 표시합니다. 다시 저장하면 차단합니다.

**추가**

- `service_account_caps`(`explicit_only` 기본, `inherit`), 규칙과 프로젝트별, 서비스별 한도의 `on_limit`(`notify`, `review`, `block`), `metered_services`, `service_caps`.
- 확인 절차: 서비스 계정이 막힐 수 있는 범위가 늘어나는 쓰기는 409 `service_account_confirmation_required`. 저장 전후에 막힐 수 있는 계정, 서비스, 프로젝트를 비교해서 판단합니다. `confirm_service_account_impact: true`로 다시 보내면 저장합니다. 차단을 푸는 요청에는 확인을 요구하지 않습니다.
- 그룹의 `service_account_action`(`notify`, `skip`, `block`)과 계정별 확인 목록.
- 보호된 서비스 계정: `GET`, `PUT`, `DELETE /v1/caps/protected-service-accounts`. 이 API의 계정과 Google 서비스 에이전트(문서의 도메인 목록과 정확히 일치)는 항상 보호합니다.
- `POST /v1/caps/policy/preview`: 정책, 규칙, 그룹, 프로젝트 한도 변경을 저장하지 않고 실제 집행 코드로 계산합니다. 데이터가 부족하면 `determinate: false`입니다. 30초 안의 미리보기는 읽은 사용량과 차단 정책을 함께 써서 집행에 필요한 읽기 할당량을 남깁니다. 키마다 분당 60회입니다.
- `block_batch_prediction`: Gemini Platform 차단에 배치 작업 생성 권한을 더합니다. 새 설치는 켜짐, 업그레이드는 꺼짐입니다. 설치 스크립트와 Terraform이 새 설치인지 구분합니다.
- 프로젝트 하드캡의 `service_accounts`(`block` 기본, `exempt`)와 `exempt_identities`. `exempt`는 조직의 서비스 계정과 그 프로젝트의 Agent Engine을 멈추지 않습니다. 기존 캡의 동작은 그대로입니다.
- `GET /v1/caps/rollback-check`: 1.8.x로 되돌려도 안전한지 확인합니다. 읽기만 합니다.
- `unmetered_requests`, `amount_incomplete`: 성공했지만 토큰이 기록되지 않은 호출(OpenAI 호환 채팅, `predict`)의 건수. 이 호출은 어떤 한도에도 들어가지 않습니다.
- `policy_revision`과 `if_policy_revision`: 그 사이 다른 사람이 정책을 바꿨으면 409.
- `GET /v1/health`의 `service_account_subjects`, `capabilities`, `enforcer`. `GET /v1/caps/users`의 `principal_type`, `protected`, `protected_reason`, `on_limit`, `exceeded` 등.
- Webhook `usage.unmetered_requests`, `protected_service_account.registered`, `protected_service_account.removed`.
- 준비 상태 점검 `enforcement.batch_prediction`, `enforcement.enforcer_version`, `enforcement.service_account_caps`, `enforcement.unconfirmed_service_account_rules`.

**수정**

- `SERVICE_ACCOUNT_SUBJECTS`를 끄거나, 차단된 서비스 계정을 보호하거나, 차단된 계정이 삭제되면 관리 정책을 읽지 못해 **집행 전체가 멈추던** 문제.
- 차단 목록(`default_block_services`, 규칙의 `services`)을 바꿔도 이미 정지된 사람에게 반영되지 않던 문제. 1.9.0에서 저장한 변경부터 반영합니다. 업그레이드 전부터 다르던 것은 `unapplied_services`로 표시만 합니다.
- 전체 프로젝트 차단 규칙과 프로젝트 한 곳의 수동 차단을 함께 가진 사람이 매번 새 차단으로 계획돼 변경 예산(G4)을 쓰던 문제. 예산이 차면 다른 사람의 정지가 계속 미뤄졌습니다.
- 기록 없이 차단만 남은 사람(실패하거나 중단된 쓰기)이 한도를 넘은 상태인데도 한 번 풀렸다가 다음 실행에 다시 막히던 문제.
- 그룹 차단을 풀 때 다른 한도로 여전히 막힌 멤버가 `members_still_blocked`에서 빠지던 문제. 이제 모두 나오고, `still_blocked_details`에 이유와 푸는 방법이 있습니다. IAM 변경이 실패해 아직 막혀 있는 멤버도 나옵니다(`unblock_pending`).
- 프로젝트 번호를 잠시 읽지 못하면 하드캡 정책의 Google 서비스 에이전트 예외가 빠지던 문제.
- 서비스 계정이 한 호출을 같은 분에 호출한 사람에게 나눠 붙이던 문제. 에이전트 ID의 호출도 사람에게 붙이지 않습니다.

**호환성**: 새 필드를 쓰지 않는 사람 대상 설정은 1.8.2와 같은 차단 정책과 같은 숫자를 냅니다. 1.8.2 소스로 만든 기대값과 비교해 확인했습니다. 사람에게 달라지는 점은 다음과 같습니다.

- 스트리밍 호출이 로그 두 줄로 남아도 한 번만 셉니다. 같은 분에 호출한 사람들 사이의 배분이 달라져, 어떤 사람의 금액은 늘 수 있습니다.
- `SERVICE_ACCOUNT_SUBJECTS=true`에서 사람의 호출 일부가 같은 분에 호출한 서비스 계정에 붙던 것이 이제 사람에게 남습니다. **사람의 금액이 늘어 새로 한도를 넘을 수 있습니다.**
- 반대로 서비스 계정과 에이전트 ID의 호출은 같은 분에 호출한 사람에게 더는 붙지 않습니다. 이 경우 사람의 금액은 줄어듭니다.
- 업그레이드한 뒤에 바꾼 차단 목록은 이미 정지된 사람에게도 적용됩니다. 막히는 서비스가 늘거나 줄 수 있습니다.
- 차단 규칙과 수동 차단을 함께 가진 사람이 실행마다 변경 예산(G4)을 쓰지 않습니다. 밀려 있던 다른 사람의 정지가 진행될 수 있습니다.
- 한도를 넘었는데 정지 기록 없이 차단만 남은 사람을 한 번 풀었다가 다시 막지 않습니다. 계속 막힙니다.

## [1.8.2] - 2026-12-21
*무자비 버그 제로 7-Gate 레드팀 감사 · 18,300회 상태기계 카오스 퍼징 · 4단 중첩 폴더 실환경 검증 하드닝*

- **보안·입력 검증 하드닝 (`config.py`, `deny_layout.py`, `enforcers.py`)**:
  - `config.finalize()`·`tag_key()`·`condition_expression()`·`parse_condition()`에 엄격한 정규식 검증을 적용해 YAML 기반 `deny_overflow_tag_key` CEL 인젝션을 원천 차단.
  - 실환경 프로브로 확정된 GCP 정책 ID 최대 63자 제약에 맞춰 기본 `DENY_POLICY_ID` 상한을 59자(`-s1..s60` 포함 63자 이내)로 제한하고 `gcp-ai-caps-project-cap` 충돌을 거부. (GCP CEL `matchTag` OR 최대 13개/12연산자 실측 확인, 기본 10개 안전 범위 유지.)
- **Make-Before-Break · 카오스 복원력 · 500규칙/폴더 이동 정합성 (`deny_capacity.py`, `deny_layout.py`, `enforcers.py`, `caps.py`)**:
  - `(principal, service, project)` 단위의 다단계 위상 Make-Before-Break 실행기(동일 호스트 축소-후-확장 순차 실행, 3단계 데드락 브레이커, 미완료 LRO `pending` 및 보류 제거 `status="deferred"` 처리, 레거시 다중 부착점 2-Wave MBB)로 18,300회 중간 쓰기에서 차단 공백 0건 달성.
  - 일시적 상위 폴더/조직 `503` 발생 시 하위 건강한 프로젝트 정책을 삭제하지 않고 `protected_aps`/`preserved_rules`로 fail-closed 보호하며, 하향·상향 넘침 호스트 읽기 오류를 모두 부모 스코프 상태로 전파.
  - `DELETE` `status="pending"` 시 원장에서 조기 제거하지 않고 `applied`만 확정해 고아 샤드 방지; 크래시 유령 샤드 자동 정리; 409 충돌 재시도 시 `parse_shard`로 고객 소유 정책 덮어쓰기 차단; `GET /denypolicies` 일시 429 시 전역 `learned.resource_bytes` 오염 방지; 429와 비-429 재시도 카운터 분리; 쓰기 클라이언트(`read_only=False`) `fresh=True` 조회 시 쿼터 압박 캐시 우회 보장.
  - `IAM_RESOURCE_RULE_LIMIT(500)`을 `plan_layout`·`pack_host`·`rule_capacity_for`에 통합 적용(외부 정책 규칙 수 차감), 폴더 이동(`F1 -> F2`) 시 `HIERARCHY_TTL=15분` 및 `allowed_hosts(include_recorded=True)`로 이전 폴더 고아 정책 자동 정리, `scope`/`auto` 조건부 base 정책 추적 유지, `_logical_view`에서 프로젝트 조건부 넘침과 조직 전체 규칙 엄격 분리, G6 `capacity == 0` falsy 버그 수정, `apply_project_cap` 429 백오프 보강, 직접 차단 응답에 `layout`/`retried_items` 포함.
- **설치기 업그레이드 보존 · Terraform 실환경 정합성 (`common.sh`, `deploy.sh`, `teardown.sh`, `readiness_iam.py`, `terraform/*`)**:
  - `deploy.sh` 업그레이드 재실행 시 7개 `DENY_*` 환경변수(`DENY_POLICY_ID`, `DENY_OVERFLOW`, `DENY_OVERFLOW_TAG_KEY`, `DENY_SHARD_PRINCIPALS`, `DENY_SHARD_BYTES`, `DENY_RESOURCE_BYTES`, `DENY_CAPACITY_RESERVE`) 보존·정규화(`_norm_bool`) 및 API·Enforcer 양쪽 전달 보장; `DENY_OVERFLOW=false` 및 커스텀 태그 키 존중; `gcpAiCapsTagBinder` 권한 업그레이드; `teardown.sh` 넘침 상위 호스트 조회.
  - Terraform에 6개 `deny_*` 변수·`deny_policy_id` 검증·기존 태그 키/커스텀 역할 재사용 토글(`create_deny_overflow_tag_key`, `existing_deny_overflow_tag_key`, `create_tag_binder_role`)·`depends_on`·`outputs.tf` 수동 명령 6종 완비.
- **검증 (Zero-Mercy 7-Gate 전 게이트 통과)**:
  - 단위 테스트 **776/776 PASS** (`RandomizedStateMachineInvariantTests` CI 영구 편입, `terraform validate` 통과, 테스트 내 실제 GCP ID 0건, 공식 문서 이모지 0건).
  - 상태기계 카오스 퍼징: **124개 시드 · 1,490회 전이 · 18,300회 중간 IAM 쓰기 + `T1..T8l` = 6대 절대 불변 조건 위반 0건**.
  - 2차 실환경 검증 (`R2-LIVE-1..8`, 첫 시도 **8/8 PASS · 라이브 버그 0건**): 10/12-clause CEL 청킹, **4단 중첩 폴더(`Org -> F_PARENT -> F_CHILD -> P_DEEP`) 4계층 캐스케이드**, `gcp-ai-caps-project-cap` 공존, 넘침 부분 서비스 해제, 동일인 2개 프로젝트 서로 다른 서비스 넘침, v1.7.2 레거시->2,506->축소->전체 해제, `preflight.sh`·`deploy.sh` 환경변수 보존·실제 `terraform apply`/`destroy`, 테스트 한정 클린업 잔여 0건·묘비 0건 확인.

## [1.8.1] - 2026-12-21
*대규모 IAM Deny 실환경 전수 검증 하드닝 (34/34 무워크어라운드 실증, 리소스당 300 KiB 총 바이트 한도 대응, CRM v3 403 수정, PoLP·레거시 승격·Make-Before-Break 보강)*

- **실환경에서 새로 확인·해결한 GCP 플랫폼 제약 및 엔진 결함 (LB-1 ~ LB-3)**:
  - **리소스당 300 KiB 총 직렬화 크기 한도 대응 (`deny_layout.py`, `deny_capacity.py`, `config.py`, `openapi.yaml`)**: Entra ID 길이(약 123자) WIF 주체로 실측한 결과, Google Cloud IAM Deny v2는 리소스 1개의 모든 Deny 정책을 합쳐 약 300 KiB(`2,433`명 200 / `2,434`명 HTTP 429 `QUOTA_EXCEEDED`, `after <= 2,500`)에서 거부합니다. `plan_layout`에 리소스당 주체 수(`2,500`)와 직렬화 바이트(`280,000 B`, `DENY_RESOURCE_BYTES`로 조정 가능) 이중 한도를 적용하고, 규칙당·중복 항목 바이트와 고객 소유 정책의 바이트(`foreign_bytes`)까지 함께 반영합니다. `after <= max_principals` 429 발생 시 `foreign`을 오염시키지 않고 `learned["resource_bytes"]`를 자동 학습해 재시도합니다.
  - **CRM v3 `/tagValues/namespaced`·`/tagKeys/namespaced` HTTP 403 수정 (`deny_capacity.py`, `readiness_iam.py`)**: 존재하지 않는 태그 값/키 조회 시 실제 GCP는 404가 아니라 403 `PERMISSION_DENIED("(or it may not exist)")`를 반환합니다. `ensure_tags`는 페이지네이션된 `GET /v3/tagValues?parent=<key>`로 기존 값을 조회해 신규 프로젝트 태그 값을 안정적으로 생성하며, `deny_scale_check`도 조직 태그 키 목록 조회로 실제 누락(`warn`)과 권한 부족(`skip`)을 구분합니다.
  - **레거시 단일 정책 경로 자동 승격 (`enforcers.py`, `deny_capacity.py`)**: 소규모 초기 상태(`<=400`명)에서 긴 WIF 주체나 기존 고객 Deny 정책 때문에 HTTP 400(`size of the policy is too large`) 또는 HTTP 429(`QUOTA_EXCEEDED`)가 발생하면 즉시 학습(`record_legacy_escalation`) 후 `deny_capacity.apply_layout`으로 승격해 샤딩·넘침을 자동 완료합니다.
- **코드 감사 전수 하드닝 (P0/P1/P2)**:
  - **재시도 결과 정합성**: 재시도 전 성공한 1차 작업의 원장·해제 기록을 반영하고, 최종 `items`에서 대체된 1차 실패 항목을 `retried_items`로 분리해 성공한 `enforce_cycle`이 실패로 오판되지 않도록 수정.
  - **Make-before-break 2단계 안전성**: 1단계 순수 추가 샤드는 2단계 중복 쓰기를 생략하고, 1단계 실제 실패 시 2단계 제거를 중단해 차단 공백을 원천 차단하며, 동일 호스트 내 축소 후 확장 순서를 보장.
  - **외부 고객 정책 정확한 계측·회수**: `QUOTA_EXCEEDED` 및 새로고침 시 비관리 정책을 직접 조회해 주체 수(`foreign`)와 바이트(`foreign_bytes`)를 정확히 계산하고, 고객이 정책을 삭제하면 용량을 즉시 `0`으로 복원.
  - **프로젝트 태그 안전성 강화**: `hasTagKey` 자동 생성을 제거하고 항상 명시적 `resource.matchTag` OR 규칙(규칙당 최대 10개 프로젝트)만 생성해 제외·미대상 프로젝트 오차단을 방지. 태그 바인딩 실패 프로젝트에는 죽은 상위 규칙을 쓰지 않고 `held`+`untagged`로 정확히 보고. LRO 오류·409 멱등성·`tagBindings` 페이지네이션 처리.
  - **최소 권한(PoLP) 및 사전점검 정합성**: `common.sh`, `deploy.sh`, `terraform/main.tf`에 API 서비스 계정(`ai-usage-caps-api`)의 단일 태그 키 `roles/resourcemanager.tagViewer` 부여를 추가하고, `deny_state_checks`에서 관리 샤드(`-s1..sN`)와 `gcp-ai-caps-project-cap`이 `foreign_prefixed` 경고로 오탐되지 않게 수정. `--dry-run`에서도 `detect_org_id`가 동작하도록 수정하고, `teardown.sh`에 조직·태그 정리 안내 추가.
  - **운영·설정 완성도**: `_lift_state`·`notify_only`에서 `physical` 보존, `_write_one` 재시도 `GET` 오류 오판 수정, `_STATUS_DOCS`에 `deny_layout` 추가(프로세스 간 GCS 캐시 즉시 무효화), `_state_of` 7개 서비스 조합 규칙 허용, `DENY_OVERFLOW`/`DENY_OVERFLOW_TAG_KEY`/`DENY_SHARD_PRINCIPALS`/`DENY_SHARD_BYTES`/`DENY_RESOURCE_BYTES`/`DENY_CAPACITY_RESERVE` 환경변수 지원, `dry_run` 비저장 보장, `DENY_ATTACHMENT=auto|scope`에서 프로젝트 범위 차단과 하향 넘침 공존 허용.
- **검증**: 단위 테스트 **753개 통과**(신규 32개 추가, `terraform validate` 통과). 실제 격리 테스트베드(임시 폴더 1개 + 임시 프로젝트 5개 + 실제 GCS + 실제 최소권한 `SA_API`/`SA_ENF` 위임 실행)에서 34/34 전수 시나리오(3단 5,003명, 2.5초 간격 양방향 무공백 152회 프로브 공백 0회, 800명 고객 정책 공존/삭제 복원, 300 KiB 동적 학습, 429 백오프, 동시 Enforcer 리스 합병, 전체 클린업 잔여 0건) 100% 통과.

## [1.8.0] - 2026-12-21
*대규모 IAM Deny: 2,500명 이상 차단, 정책 자동 분할, 프로젝트 태그 조건부 상위 배치 / Large-scale IAM Deny: more than 2,500 people, policy sharding, tag-scoped overflow*

- **실측으로 확인한 IAM Deny v2 한도 (조직 실환경, 2026-12)**:
  - Deny 정책 1개는 약 487명(Entra oid 형식 WIF 주체)~845명(짧은 WIF 주체)에서 `The size of the policy is too large`로 거부됩니다. 이전 버전은 부착점마다 정책 1개만 썼기 때문에, 이 규모를 넘으면 정책 쓰기 전체가 실패해 신규 차단이 멈출 수 있었습니다(잠재 결함 수정).
  - 리소스 1개에 붙은 모든 Deny 정책의 주체 합계는 2,500명(`DenyPolicyMembersCountPerProject`, `isFixed`)입니다. 정책 안에서는 한 사람을 1번 세고, 정책끼리는 따로 셉니다. 초과 시 `429 RESOURCE_EXHAUSTED QUOTA_EXCEEDED`와 사용량이 반환됩니다.
  - 조직(또는 폴더)에 건 Deny 규칙에 `resource.matchTag('<org>/gcp-ai-caps', '<project>')` 조건을 달면 그 프로젝트에서만 차단됩니다. 실호출(Gemini Platform)과 Policy Troubleshooter(Antigravity, Gemini Enterprise) 모두 다른 프로젝트·태그 없는 프로젝트는 영향이 없었습니다. `hasTagKey`와 `||` 조건도 확인했습니다.
- **정책 자동 분할과 태그 조건부 상위 배치 (`services/deny_layout.py`, `services/deny_capacity.py`, `services/enforcers.py`)**:
  - 부착점마다 정책을 샤드(`gcp-ai-caps-managed`, `-s1` ...)로 나누고, 한 사람의 규칙은 같은 샤드에 둡니다. 크기 초과를 받으면 샤드 크기를 학습해 즉시 다시 배치합니다.
  - 리소스가 2,500명에 차면 넘친 인원을 가장 가까운 상위 폴더, 없으면 조직에 넣고 그 프로젝트 태그 조건을 답니다. 여러 프로젝트에서 넘친 같은 사람은 OR 조건 규칙 하나(슬롯 1개)로 묶습니다. 태그 값과 프로젝트 바인딩은 엔진이 자동으로 만듭니다.
  - `QUOTA_EXCEEDED` 사용량으로 고객이 직접 관리하는 Deny 정책의 주체 수를 학습해 용량에서 뺍니다.
  - 조직·폴더가 논리 부착점(`DENY_ATTACHMENT=auto`의 조직 부착, `scope`)이면 위로 넘길 곳이 없으므로 아래 계층에 둡니다: 아래 폴더는 프로젝트 태그 조건, 나머지 관리 프로젝트(조직 바로 아래 포함)는 그 프로젝트 리소스에 조건 없는 규칙. 필요한 프로젝트만 읽고 씁니다. 용량 = 조직 2,500 + 아래 계층의 가장 약한 경로.
  - 정책 간 이동은 새 위치를 먼저 쓰고 이전 위치를 지웁니다(make-before-break). 배치 기록(`deny_layout`)은 쓰기 전에 남깁니다. 정책 1개에 들어가는 소규모 배포는 기존 형식을 그대로 유지합니다.
  - IAM 정책 API 속도 제한(기본 분당 10회)은 최대 10회까지 늘어나는 백오프로 재시도합니다.
- **G6 용량 게이트 재정의 (`services/caps.py`)**: 용량 = 자기 리소스 2,500 + 넘침을 받을 상위 계층마다 2,500(조직·태그 키가 없으면 2,500). 80%부터 경고하고, 용량을 넘는 정지만 보류합니다.
- **`GET /v1/caps/policy`에 `enforcement_capacity` 추가 (`openapi.yaml`)**: 프로젝트당 동시 차단 가능 인원, 샤드 크기, 넘침 준비 상태, 상위 호스트를 반환합니다.
- **설치 (`scripts/lib/common.sh`, `scripts/deploy.sh`, `terraform/main.tf`)**: `--grant-org-roles`일 때 조직 태그 키 `gcp-ai-caps`를 만들고, Enforcer에 그 키에 대한 `tagAdmin`·`tagUser`와 조직 커스텀 역할 `gcpAiCapsTagBinder`(프로젝트 태그 바인딩, `projects.get`)만 부여합니다. 허브의 IAM 정책 읽기/쓰기 쿼터를 분당 120회로 상향 요청합니다.
- **사전점검 `enforcement.deny_scale` (`services/readiness_iam.py`)**: 조직과 태그 키가 있는지 확인하고, 없으면 2,500명 제한과 조치 명령을 안내합니다.
- **테스트**: 실측 한도를 재현한 IAM 가짜 서버로 2,502명, 2,600명 복구, 7,400명(프로젝트, 폴더, 조직), 정책 크기 학습, 고객 정책 공존, 두 프로젝트 공통 인원, 폴더 우선, 조직 없음, 태그 권한 없음 시나리오와 조직 부착(`DENY_ATTACHMENT=auto`)에서 2,500명 초과(폴더 있음/없음, 복구, 용량 계산) 시나리오를 검증하는 21개 테스트를 추가했습니다. 실환경에서 2,503명(필러 2,500명 + 실제 서비스 계정 3개)을 엔진으로 적용해, 넘친 실제 계정이 해당 프로젝트에서만 403이 되고 다른 프로젝트는 200인지, 해제·이동·전체 삭제 후 복구되는지 확인했습니다. 조직 부착 모드에서도 2,503명(조직 샤드 7개 2,500명 + 관리 프로젝트 리소스 3명)으로 실제 계정이 관리 프로젝트 2곳 모두에서 403이 되는 것을 확인했습니다.

## [1.7.2] - 2026-12-19
*시간대 정합성 및 런타임 `workspace_timezone` 동기화 · 리전 기반 기본 시간대 추론 / Timezone alignment, runtime `workspace_timezone` override, and region-aware install default*

- **인증된 `GET /v1/health`에 `workspace_timezone` 노출 (`src/usage_caps_api/app.py`, `openapi.yaml`)**:
  - 인증된 `GET /v1/health` 응답에 현재 적용 중인 워크스페이스 시간대(`workspace_timezone`)를 포함해 대시보드·포털이 시간대 불일치를 정확히 감지할 수 있습니다(미인증 `/v1/health`는 `status`, `service`, `version`, `timestamp` 최소 응답 유지). `?fresh=true` 시 정책 및 시간대 캐시도 즉시 갱신합니다.
- **런타임 `workspace_timezone` 재정의 (`PUT /v1/caps/policy`, `src/usage_caps_api/services/caps.py`, `base.py`, `app.py`, `enforce_job.py`)**:
  - `PUT /v1/caps/policy`(`caps:write`)에서 선택적 `workspace_timezone` 필드를 지원합니다. 유효한 IANA 시간대(`config.valid_timezone`)를 검증해 GCS `policy.json`에 영속 저장하며(빈 문자열 `""`로 초기화해 환경변수/설정 기본값으로 복원 가능, 잘못된 값은 HTTP 400 `bad_request`), `GET`/`PUT /v1/caps/policy` 응답과 `caps.policy.updated` 감사 로그에 `workspace_timezone`을 포함합니다.
  - `Ctx.tz_name`이 저장된 정책의 `workspace_timezone`을 요청 내 메모이제이션 및 `app.cache`로 추가 GCS 왕복 없이 반영하고(`PUT /v1/caps/policy` 시 즉시 무효화), `/v1/health`, `/v1/usage/*`, `/v1/caps/*`, `/v1/billing/users`, `enforce_job.py` 전체에 자동 전파됩니다.
- **신규 설치 시 리전 기반 스마트 기본 시간대 (`scripts/lib/common.sh`, `scripts/deploy.sh`)**:
  - bash 3.2 호환 `default_timezone_for_region` 헬퍼를 추가했습니다(`asia-northeast3` -> `Asia/Seoul`, `asia-northeast1|2` -> `Asia/Tokyo`, `asia-east1` -> `Asia/Taipei`, `asia-east2` -> `Asia/Hong_Kong`, `asia-southeast1` -> `Asia/Singapore`, `asia-southeast2` -> `Asia/Jakarta`, `asia-south1|2` -> `Asia/Kolkata`, `australia-southeast1|2` -> `Australia/Sydney`, `europe-west2` -> `Europe/London`, 주요 유럽/미주 리전 매핑, 그 외 `UTC`).
  - `--timezone` / `WORKSPACE_TIMEZONE`이 명시되지 않았고 기존 Cloud Run 서비스에도 `WORKSPACE_TIMEZONE`이 설정되어 있지 않으면 리전 기본 시간대를 자동 설정해 Cloud Run API 서비스와 Enforcer Job(`gcp-ai-usage-caps-api-enforcer`) 양쪽에 동일하게 적용합니다. 명시적 `--timezone UTC`나 기존 서비스의 `WORKSPACE_TIMEZONE`은 덮어쓰지 않고 보존합니다.

## [1.7.1] - 2026-12-18
*깡통 프로젝트 실전 설치 Lessons Learned 수정 (P0/P1): API 전파 지연 재시도, 안전한 `--grant-org-roles` 추천, 오류 분류·리포트 정제 및 동일 커밋 이미지 재사용 / Blank-project pilot Lessons Learned fixes (P0/P1)*

- **(P0-1) 신규 활성화 API 전파 지연(`SERVICE_DISABLED`) 자동 백오프 재시도 (`scripts/lib/common.sh`, `scripts/deploy.sh`)**:
  - 깡통 프로젝트에서 API를 막 활성화한 직후 Cloud Run (`deploy`, `services update`, `jobs`), Secret Manager (`secrets create`), Pub/Sub, IAM 등 mutating 호출이 일시적으로 `SERVICE_DISABLED` / `"has not been used in project"` / `"If you enabled this API recently"`를 반환할 때 중단하지 않고 백오프(10s/20s/30s, 최대 4회)로 자동 재시도합니다(`--dry-run` 및 bash 3.2 호환 유지).
- **(P0-2) 조직 권한 없는 설치 계정에 `--grant-org-roles` 강제 추천 제거 (`src/usage_caps_api/services/readiness_iam.py`, `preflight.py`, `install_guide.py`)**:
  - `--preflight-only`가 조직 소속 프로젝트에서 `--grant-org-roles` 없이 실행될 때 `resourcemanager.organizations.getIamPolicy` / `setIamPolicy` 보유 여부를 비차단(`info`)으로 사전 확인합니다.
  - 리포트 추천 명령(`resume_commands`)은 조직 IAM 권한이 확인되지 않았거나 부족한 경우, 또는 사용자가 `--grant-org-roles` 없이 설치/배포를 실행한 경우 `--grant-org-roles`를 임의로 덧붙이지 않습니다.
- **(P0-3) `api_not_enabled` 오류 분류기 정밀화 (`src/usage_caps_api/install_guide.py`)**:
  - `ErrorInfo.metadata.service`와 `apis/api/<svc>` 활성 URL을 최우선으로 파싱하고, `type.googleapis.com`·`console.developers.google.com`·`googleapis.com` 등 비서비스 호스트를 제외하며, 실패한 마지막 명령의 오류 블록으로 추출 범위를 제한해 이전 단계의 무관한 API가 조치 명령에 섞이지 않도록 수정했습니다.
- **(P1-4) 허브 프로젝트 기준 `CLOUDSDK_CORE_PROJECT` 및 `X-Goog-User-Project` 고정 (`scripts/lib/common.sh`, `scripts/deploy.sh`, `src/usage_caps_api/preflight.py`, `gcp.py`, `tokengcp.py`)**:
  - `--project` 확정 직후 `CLOUDSDK_CORE_PROJECT`를 허브 프로젝트로 내보내고, 글로벌/조직 REST 호출(`accesscontextmanager`, `aiplatform` 글로벌 엔드포인트, `orgpolicy`, `cloudbilling`, `serviceusage`)에 `X-Goog-User-Project: <HUB>`를 고정해 로컬 `gcloud config`의 이전 기본 프로젝트가 간섭하지 않도록 수정했습니다.
- **(P1-5) `--preflight-only` 내부 요약과 최종 박스 일치 + Step 0 중단 시 미래형 라벨 (`src/usage_caps_api/preflight.py`, `services/readiness.py`, `install_guide.py`)**:
  - `install_mode`에서 `blocking_unfixable == 0`이면 내부 요약도 `설치 가능 (설치 시 자동 조치 예정 N건)`으로 정렬하고, 자동 조치 항목의 수동 명령 덤프를 조치 스크립트에서 제외했습니다.
  - Step 0에서 리소스를 만들기 전에 중단(`progress.created == "none"`)된 경우 리포트·박스 라벨을 `설치 시 자동으로 처리할 것` / `Will be handled automatically on install`(미래형)으로 표시합니다.
- **(P1-6) 깨끗한 동일 커밋 재실행 시 Artifact Registry 이미지 재사용 (`scripts/deploy.sh`, `scripts/lib/common.sh`, `scripts/install.sh`)**:
  - 깨끗한 git 체크아웃에서는 `<version>-<short-sha>` 태그를 사용하고 동일 이미지가 Artifact Registry에 이미 있으면 재빌드를 생략해 재실행 시간을 단축합니다. 강제 재빌드가 필요하면 `--rebuild`(또는 `FORCE_REBUILD=1`)를 사용합니다.
- **(P1-7) 리포트 문구 정제 및 빈 상태 버킷 404 로그 노이즈 제거 (`src/usage_caps_api/install_guide.py`, `gcp.py`, `store.py`)**:
  - 조직 대상 요청 메일 초안과 차단 항목에 `프로젝트: organizations/<ID>` 대신 `조직: organizations/<ID> (허브 프로젝트: <HUB>)`를 표기합니다.
  - 경고·확인 불가 항목 요약의 절단 길이를 확대하고 단어 경계(`…`)로 정리하며 한국어 `[안내]` 요약을 보존합니다.
  - 초기 설치 시 아직 없는 GCS 상태 파일(`policy.json`, `user_caps.json`, `api_keys.json`, `audit_local.json`)의 예상 HTTP 404를 `WARNING`에서 `DEBUG`로 강등(`allow_not_found=True`)해 `/v1/health` 호출 시 불필요한 Cloud Run 경고 로그를 제거했습니다.

## [1.7.0] - 2026-12-18
*고객사 배포 사전 점검 커버리지 완성 · 엔터프라이즈 보안심사 하드닝 · OpenAPI 3.1/기능 정합성 보강 / Enterprise preflight coverage, security review hardening & OpenAPI 3.1 parity*

- **사전 점검 및 제약 환경 커버리지 완성 (`docs/install-environment-guide.md`, `scripts/package_release.sh`)**:
  - `gcp.resourceLocations`, `iam.allowedPolicyMemberDomains`(DRS), `run.allowedIngress`, `gcp.restrictServiceUsage`(허용/금지 목록 YAML 수정), `iam.disableServiceAccountCreation`, CMEK(`--kms-key auto` 포함), 결제 미연결, 삭제 대기 프로젝트, 없는 리전(API 활성화 직후 재확인 `confirm_region_live`), 비-Owner 최소 역할 및 조직 권한 부재, 오프라인 번들 설치(`package_release.sh`)를 사전 감지·한국어 가이드로 완성하고 10개 임시 프로젝트 실환경 검증 통과.
  - `scripts/teardown.sh`에 `-y`/`--yes` 및 `--strict-confirm` 지원 추가, `scripts/lib/common.sh`의 `VERTEX_LOGGING_ENDPOINT` 호스트 화이트리스트 검증을 앱 `config.py`와 일치시킴.
- **엔터프라이즈 보안심사 하드닝 (`docs/security.md`)**:
  - **(C-01)** 웹훅 생성 감사 기록에 토큰 포함 전체 URL 대신 호스트만 기록.
  - **(CD-02)** `users:write`/`admin`이 없는 푸시 호출자의 `block_service` 자동 정지는 Cloud Logging `insertId` 재조회로 실존 확인된 이벤트만 집행.
  - **(CD-03/04/06/07/08, D-06/13/14)** `block_service` 신규 설정 시 `users:write`/`admin` 필수, `groups/discover` `customer_id` 교차 검증, 서비스 계정 토큰 요청 중앙 호스트 화이트리스트(`.googleapis.com`) 및 정규식 `\Z` 고정, 보조 환율 변동폭 검증, 감사 기록 실패 경고 및 CLI 키/가격 동기화 감사 기록, 옵트인 `UID_HASH_KEY`, 컨테이너 베이스 이미지 다이제스트 고정.
- **기능·OpenAPI 3.1 스펙 정합성 (`DEF-03`, `DEF-05`, `DEF-07`)**:
  - `per_project` 자동 정지 시 전체 차단 서비스 합집합 `effective_blocked_services` 일관 노출 및 `scripts/e2e_live_test.py` 프로젝트 범위 대기 보강.
  - `openapi.yaml`의 `ModelRuleInput` nullable 선언, `/v1/quota-requests/{request_id}/cancel` 에러 응답 및 21개 오퍼레이션의 v1.6.x 응답 키 전체 문서화 완료(67개 라이브 응답 검증 0오류).

## [1.6.3] - 2026-12-14
*신규 스포크 Gemini Platform 개인별 사용량 자동 귀속 (WS1-07 보강) / Default-on Data Access Audit Logs for per-user Gemini Platform attribution*

- **(P1, WS1-07 보강) `ENABLE_DATA_ACCESS_LOGS` 기본 활성화**: `install.sh` / `prepare.sh`가 관리 대상 프로젝트(허브·스포크)에 `aiplatform.googleapis.com`의 Data Access Audit Logs(`DATA_READ`, `DATA_WRITE`)를 기존 `auditConfigs`를 덮어쓰지 않고 기본 병합합니다(`--skip-data-access-logs` / `--no-data-access-logs`로 옵트아웃 가능). 이제 신규 빈 스포크에서도 문서 순서 그대로 설치 직후 첫 Vertex AI 호출부터 호출자 이메일 기준 사용량·비용·한도가 `unattributed`로 빠지지 않고 즉시 측정됩니다.

## [1.6.2] - 2026-12-14
*상용 QA 전수 검증 결함 수정 (WS1 신규 설치, WS2 업그레이드, WS3 Caps API 105-op 계약, WS4 일관성) / Commercial QA defect fixes*

- **(P1, WS1-07) 스포크 `aiplatform.googleapis.com` 자동 활성화 및 Vertex 추론 로깅**: 빈 스포크 프로젝트에 문서 순서대로 설치할 때 `aiplatform.googleapis.com`이 꺼져 있어 Gemini Platform 사용량·비용·한도가 조용히 미측정되던 문제를 수정했습니다. 이제 `--skip-vertex-logging` 옵트아웃이 없는 한 관리 대상 프로젝트에 `aiplatform.googleapis.com`을 무료로 자동 활성화하고 `inference_request` 로깅을 켭니다(권한 부족 등으로 실패 시 설치 결과 리포트 경고에 조치 명령 포함).
- **(P2, WS1-01/02/05) 빈 프로젝트 `--preflight-only` 및 설치 결과 리포트 정확도 개선**: `cloudresourcemanager.googleapis.com` 미활성 상태에서 발생하던 거짓 `Quota exceeded` / `denied` 건너뜀을 수정해 설치 시 자동 활성화 예정으로 정확히 분류합니다. `--preflight-only`에서는 과거형("자동으로 처리한 것") 대신 미래형("자동 처리 예정") 및 `[자동 처리 예정]` 태그를 사용하고 설치기 자동 처리 항목을 경고가 아닌 `auto_fixable`로 분류합니다. 설치 완료 시점에는 post-install 상태를 다시 점검해 설치 전 경고가 리포트에 그대로 복사되지 않도록 했습니다.
- **(WS1-03/04/06/08/17) 퀵스타트·후속 명령 정합성**: preflight/설치 완료 화면의 후속 명령이 `raw/main` 대신 고정 릴리스(`CAPS_API_REF=v1.6.2`)와 `--grant-org-roles`를 포함하고, teardown 명령에 `cd ~/gcp-ai-usage-caps-api` 및 `--managed-projects`를 명시합니다. `docs/quickstart.md` 기본 명령에 `--timezone Asia/Seoul` 및 정확한 키 scope(`models:write`)를 반영했습니다.
- **(WS1-18) Enforcer Job 중복 기동 병합(coalescing)**: Enforcer lease가 이미 점유된 상태에서 트리거가 겹치면 중복 Job을 띄우지 않고 실행 중인 Job의 `rerun`으로 병합하며, 변경이 없는 no-op 재실행 사이클은 중복 `caps.enforce` 감사 로그를 남기지 않습니다.

- **(P1, WS3-07) 프로젝트 범위 차단 해제 후 남는 고아 IAM Deny 항목 제거**: 재조정이 스코프 부착점과 "현재 레코드의 프로젝트"만 읽어, 레코드가 사라진 프로젝트(`projects/<p>`)의 `gcp-ai-caps-managed` 규칙은 다시 읽히지 않고 영구히 남았습니다(상태는 active/none, 실제 403, `POST /v1/caps/enforce` → `restore=[]`). 이제
  - 관리형 규칙을 쓴 모든 부착점을 쓰기 **전에** 원장 문서(`deny_ledger`)에 기록하고, 상태 조회는 원장 부착점까지, 집행(Enforcer Job·`/v1/caps/enforce`·해제)은 **관리 프로젝트 전부**(25개 이하, 초과 시 허브)까지 읽습니다. 읽지 못한 보조 부착점은 G1을 실패시키지 않고 `skipped`로 남겨 다음 실행에서 재시도합니다.
  - 부착점별 원하는 상태를 **레코드 기준**으로 계산해, 수동 차단·차단 규칙·유효한 자동 정지·이번 실행의 추가가 정당화하지 않는 관리형 항목은 제거합니다. 레코드가 전혀 없는 Deny 항목은 사용량 기반 복구가 아니므로 G3 경고여도 `plan.restore`에 들어갑니다.
  - Enforcer Job 단일 실행 리스(`enforcer_lease`, TTL 660초): 실행 중에 시작된 Job은 `rerun`만 표시하고 `result=coalesced`로 종료, 실행 중인 Job이 한 사이클을 더 돕니다(요청 유실 없음, 동시 실행 없음). 실패/중단 시 리스를 즉시 해제합니다.
  - Deny 쓰기: 412/409 동시 쓰기 시 최신 정책을 다시 읽어 우리 변경분만 재적용(최대 5회, 지터 백오프), 429·5xx도 백오프 후 재시도.
- **(P2, WS3-04) 인증 실패 IP 잠금이 유효한 키까지 막던 문제**: 같은 IP에서 잘못된 키가 분당 30회를 넘어도 **유효한 키/토큰은 통과**합니다. 잠금 중에는 알려진 키 ID만 (캐시된 키 문서로) 검증하므로 잘못된 키 폭주가 저장소 읽기를 늘리지 않으며, 잘못된 시도는 계속 429입니다.
- **(WS3-13) 해제 전파 상태 노출**: 해제 후 실제 접근 복구(1–5분) 동안 `GET /v1/caps/users[/{email}]`가 `enforcement_status: "restoring"`과 `restore_propagation`(`pending_removal` | `propagating`, `expected_effective_by`, `max_effective_by`)을 반환합니다. 해제 응답(`/v1/users/{email}/unblock`, `/v1/groups/{id}/unblock`)에 `restore_propagation`·`had_block`, `enforcement_latency.max_unblock_seconds`(300) 추가.
- **(WS3-11)** 이미 해제된 대상의 재해제는 `user.unblocked` / `group.unblocked` 웹훅을 보내지 않습니다(감사 로그에는 `noop: true`).
- **(WS3-01)** `GET /v1/model-rules/default`의 `rule: null`을 스펙에 명시(`oneOf [ModelRule, null]`).
- **(WS3-02)** 관리 대상이 아닌 프로젝트는 모든 조회 엔드포인트에서 **403**(`quota-status?project=` 200→403, `admin/readiness?project=` 400→403, `projects/{id}/vertex-logging` 404→403). 400일 초과 사용량 내보내기 다운로드는 404(목록 창과 동일).
- **(WS3-03)** 쿼리 enum·불리언 검증 통일: `fresh`/`used`/`multi_project`/`near_limit`/`refresh`/`dry_run`/`include_helpers`에 `maybe` 같은 값 → 400, `/v1/models?surface|stage|include`, `/v1/model-violations?type|action|surface`, `/v1/operations?kind|status`, `/v1/usage/users?include`, `/v1/wtu/pools[/{id}]?include` 잘못된 값 → 400(인증 실패는 여전히 401 우선).
- **(WS3-05)** `/v1/openapi.yaml|json`의 `servers[0].url`을 배포의 `PUBLIC_BASE_URL`(없으면 `/`)로 치환, `/v1/openapi.json` 경로 문서화.
- **(WS3-06)** `POST /v1/admin/api-keys`가 과거 `expires_at`을 400으로 거부(이름 120자 초과도 400).
- **(WS3-08)** 쓰기 검증 강화: `note`/`reason`/`description`/그룹 `name`의 길이 초과·제어문자(NUL 등)는 잘라내거나 저장하지 않고 400, 그룹 `id` 대문자 자동 소문자화 중단(400), `PUT /v1/rate-limits/users/{e}`의 `limits` 필수, 모델 규칙 limit의 `model` 필수(`"*"`=전체), `type=limit`의 `projects`는 검증(미관리 프로젝트 400) 후 무시 경고(`projects_ignored_for_limit`), `PATCH .../rate-limits/{id}` 오류 메시지가 실제 필드명(`value`) 표기. 통화는 대소문자 무시 후 대문자 저장으로 스펙 정정(`^[A-Za-z]{3}$`).
- **(WS3-09)** 웹훅 SSRF: 등록 시에도 DNS를 해석해 사설·루프백·링크로컬·메타데이터 주소(`*.nip.io` 포함)면 거부, 단축/8진/16진 IPv4 표기(`127.1`, `0177.0.0.1`, `0x7f.0.0.1`, `2130706433`) 거부, 포트는 443/8443만. 전송 시에는 한 번 해석·검사한 **그 주소로만** 접속(TLS SNI/인증서는 호스트명으로 검증)해 DNS 리바인딩 TOCTOU를 제거, 리다이렉트는 계속 거부.
- **(WS3-10)** `POST /v1/admin/webhooks` 이벤트 enum을 코드와 동일한 23종으로(`wtu.pool_*` 3종 추가).
- **(WS3-12)** `POST /v1/wtu/check` 응답에 `failures[{project_id, error, detail}]`(예: `denied` → `roles/monitoring.viewer` 부여 안내).
- **(WS4-05) `by_model` ↔ `by_surface` 불일치 수정**: 사용자 `by_model`이 모델 ID로만 합산되어, 같은 모델을 Antigravity와 Gemini Platform에서 함께 쓰면 한 행(첫 surface 라벨)으로 합쳐졌습니다(예: by_model[antigravity] req 600 vs by_surface.antigravity 483 — 차이 117 = Gemini Platform 호출). 이제 `/v1/usage/users[/{email}]`의 `by_model`은 같은 원장의 프로젝트별 surface 조각으로 **(모델, surface)별 한 행**을 만들어, 한 surface의 행 합이 `by_surface[surface]`와 정확히 같습니다(조각 합이 모델 합과 다르면 기존 단일 행 유지).
- **(WS4-02)** `period: wtu_cycle` 정산 창이 `timezone: "UTC"`로 고정 반환되던 문제 — 정책 `reset_timezone`(없으면 워크스페이스 시간대)을 반환하고, `GET /v1/caps/policy`의 `current_window.timezone`을 추가했습니다(시각 자체는 UTC 인스턴트).
- **(WS2-03)** 업그레이드 사전 점검이 실행 중 서비스의 `QUOTA_CONTACT_EMAIL`(상속값)을 기준으로 판단 — 거짓 경고 '쿼터 증설 요청 연락처: QUOTA_CONTACT_EMAIL is empty' 제거(`preflight --quota-contact-email`).
- **(WS2-04)** 이미지를 가변 태그 `:latest` 대신 불변 버전 태그 `<release>-<UTC 시각>`(예: `1.6.1-20261214-161500`)으로 빌드·배포하고, 이미지 digest를 로그와 설치 리포트에 기록합니다.

## [1.6.1] - 2026-12-14
*설치 결과 리포트 + 관리자 핸드오프 가이드 / Install report and administrator hand-off guide*

- **설치 결과 리포트**: `install.sh` / `prepare.sh` / `deploy.sh` 는 성공·차단·중간 오류 어느 경우에도 실행 디렉터리에 `install-report-YYYYMMDD-HHMM.md`(기본 한국어, `--lang en`, `--report-format json`)와 터미널 요약을 남깁니다. 모든 중단 원인을 하나의 카탈로그(리소스 위치, CMEK, 내부 전용 ingress, VPC egress, API 금지, Cloud Build 풀, VPC-SC 경계(identity/service/method), 설치 계정 역할, 결제, 할당량, API 미사용, 권한 거부, Cloud Build 실패, 미분류(마지막 40줄))로 분류해 원인·영향·담당자·조치 명령·확인 방법·재실행 명령과 **담당자별 요청 메일 초안**을 제공합니다. 비밀값은 남기지 않습니다.
- **`--preflight-only` 리포트 연동**: 사전 점검 결과(JSON, 새 옵션 `preflight --json-output FILE`)를 같은 리포트로 만들고 종료 코드(0/1/2/3)를 그대로 돌려줍니다. 설치 스크립트가 직접 고치는 실패는 `--install-mode` 로 판정해 차단이 아니라 자동 처리 예정으로 분류합니다.
- **사전 점검 한국어 출력**: `--lang ko`(기본) 텍스트 출력의 상태 표시를 [정상]/[주의]/[차단]/[건너뜀]/[정보]로, 실패 항목마다 담당자를 표시합니다(`--lang en`, json/env 형식은 그대로).

## [1.6.0] - 2026-12-14
*Gemini Enterprise WTU 풀 가시화 · 풀 동기화 캡(`wtu_cycle`) · 사용자 셀프 서비스 쿼터 현황*
*Gemini Enterprise WTU pool visibility, pool-aligned caps (`wtu_cycle`) and self-service quota status*

- **WTU 풀 현황 API** (`GET /v1/wtu/pools`, `GET /v1/wtu/pools/{project_id}`): Cloud Monitoring `discoveryengine.googleapis.com/quota/ratev2/agentic_wtu_tier_*`(`net_usage`, `limit`, `exceeded`)를 정확한 지표 이름으로 읽어(Monitoring은 요청당 지표 1개만 허용) 에디션·`regional_location`별로 겹쳐 있는 활성 윈도를 합산한 사용량·한도(30일 lookback)·사용률·라이선스 티어, 다음 리필(`window_start_time + 7일`)과 리필 일정을 반환. `?as_of=` 과거 시점 조회. `include=users`는 per-user WTU 슬롯(`pppu`/`ppu`).
- **소진 예측**: 현재 윈도 샘플의 burn rate로 `projected_exhaustion_at`, `projected_usage_pct_at_reset`, `at_risk`(리셋 전 소진) 계산.
- **리셋 시각 보존**: 거버넌스 사이클이 윈도를 `wtu_state`에 저장하고, Monitoring 장애·유휴 풀에서 마지막 시각을 7일 단위로 외삽.
- **`period: wtu_cycle`**: 사용자·그룹 한도와 자동 정지 해제를 앵커 프로젝트(`wtu_anchor_project`, `wtu_edition`, `wtu_location`) 풀 리셋에 맞춤. 풀 시각을 모르면 달력 주간으로 폴백, `current_window.source`로 근거 표시.
- **`GET /v1/users/{email}/quota-status`**: 개인 한도·WTU 풀·개인 WTU·리셋·예측·`limiting_factor`·경고 단계(기본 75/90%)·팁·차단 원인/복구 시각/연락처(`wtu.support_contact`).
- **Webhook 3종**: `wtu.pool_threshold_reached`(기본 75/90/100%), `wtu.pool_exhaustion_forecast`, `wtu.pool_reset` — 윈도당 1회. `POST /v1/wtu/check`로 즉시 실행.
- 설정: `config.yaml` `wtu:` 섹션. 추가 IAM 권한 없음(`roles/monitoring.viewer` 기존 부여).

## [1.5.1] - 2026-12-04
*엔터프라이즈 조직 규모(50~500+ 프로젝트) 하드닝: `DENY_ATTACHMENT=auto`, 단일 조직 IAM Deny 자동 전환, 500 프로젝트 탐색 및 전 서비스 REST 팬아웃 상한*
*Enterprise org-scale (50–500+ projects) hardening: `DENY_ATTACHMENT=auto`, automatic single-org IAM Deny attachment, 500-project discovery, and bounded REST fan-out across all services*

- **Smart `DENY_ATTACHMENT=auto` + 25개 초과 시 단일 조직 IAM Deny 자동 전환**: `DENY_ATTACHMENT=auto`(또는 25개 초과 프로젝트 + 유효한 `ORG_ID` 설정 시 `projects` 모드)에서 `cloudresourcemanager.googleapis.com/organizations/<ORG_ID>` IAM Deny 가독성을 1회 프로브(prefetched 재사용으로 중복 GET 없음)하고, 권한이 있으면 **단일 조직 Deny 정책(API 1회 호출)** 으로 50~500+ 프로젝트 전체의 전역 차단/한도를 집행합니다(`SCOPE_TYPE=organization`·`roles/resourcemanager.folderViewer` 불필요). 권한 미부여(403) 시 300초 부정 캐시 후 bounded `projects/<pid>`(허브+활성 규칙+명시 프로젝트, 최대 25개)로 안전 폴백하며, `GET /v1/health?fresh=true`로 즉시 재프로브할 수 있습니다. 프로젝트별 규칙(`scoped_now`)은 계속 `projects/<pid>`에 부착되며 `DenyState._global_usable()` 수정으로 조직 전역 차단과 프로젝트별 차단이 충돌 없이 공존합니다.
- **500+ 프로젝트 탐색 및 전 서비스 O(N) REST 팬아웃 제거**: `SCOPE_MAX_PROJECTS` 기본값 300 → **500**, `projects:search` `pageSize` 최대 1000(500개 프로젝트 = 단일 REST 호출). `Ctx.bounded_projects(limit=25)` 도입 및 `surface_models`(`list_ge_apps`, `agy_models_handler`), `model_registry`(`get_model`, `get_model_access`), `model_access`(`bulk_apply`, `reconcile`, `access_evaluator`), `quotas`(`list_all_limits`, `check_thresholds`, `refresh_pending`, `list_requests`), `spend_caps`(`enforce_project_caps` 미변경 `iam_op==none` 중복 IAM GET 제거 및 병렬 적용), `vertex_logging`(`status` 60초 캐시 및 `bulk_enable_handler` 상한 25), `groups`(`discover_cloud_identity_groups`·`sync_all` 병렬화 및 org customerId 캐시), `usage`(`get_user_projects?include=iam` 캐시 및 상한 25), `base.Ctx.audit_source`(비중앙 모드 병렬·상한 25) 전수 하드닝.
- **업그레이드(재실행) 시 기존 설정 보존 + private pool 리전 빌드** *(기존 Unreleased 변경 포함)*:

- **재실행 = 무손실 업그레이드**: `deploy.sh`는 서비스·Enforcer Job의 환경 변수를 통째로 교체(`--set-env-vars`)하므로, 최초 설치 때 준 플래그를 빠뜨리고 재실행하면 설정이 사라졌습니다. 이제 실행 중인 서비스의 값을 읽어(`load_current_service_env` / `inherit_service_settings`) 이번 실행에서 주지 않은 설정을 그대로 유지합니다: managed projects(`SCAN_PROJECTS`, 역할 부여도 재적용), `--mode`, `--enforcement-backend`, `--deny-attachment`, `--billing-account`/`--spend-caps`, `--quota-contact-email`, Shared VPC/Direct VPC egress(`VPC_NETWORK`/`VPC_SUBNET`/`VPC_EGRESS`), `--timezone` 및 선택 런타임 변수(`CAP_SCOPE`, `METERED_SURFACES`, `OIDC_*` 등). 플래그가 항상 우선합니다. `MODEL_VIOLATION_ACTION`은 의도적으로 상속하지 않습니다(업그레이드 시 안전 기본값 `notify`; 서비스 차단이 필요하면 `--model-violation-action block_service`를 명시). `--managed-projects none`은 기존 managed projects를 해제하고, `--vpc-network none`은 VPC egress를 해제(`--clear-network`)하며 자동 서브넷을 다시 붙이지 않습니다. 폴더/조직 범위(`--scope-type`)로 운영 중인 서비스는 같은 범위를 다시 지정하라는 안내와 함께 중단합니다(조용히 범위가 사라지지 않음).
- **Private pool 리전 빌드**: `--worker-pool projects/P/locations/R/workerPools/W`가 허브 리전과 다른 리전 R에 있어도 `gcloud builds submit --region=R`로 빌드합니다.
- Tests: `tests/unit/test_install_upgrade_rerun.py`.

### IAM Deny 차단/해제 경로 전수 감사 (P0 후속) — *Every IAM Deny add/remove path audited (P0 follow-up)*
*해제는 모든 부착점(허브 + 모든 스포크)에서 항상 완전히, 텔레메트리(G3)와 무관하게; 모델 규칙은 기본 알림 전용*

- **모델 규칙 안전 기본값(동작 변경)**: `models.violation_action`(env `MODEL_VIOLATION_ACTION`, installer `--model-violation-action`, terraform `model_violation_action`) 기본값이 `block_service` → **`notify`** 로 바뀌었고, 이제 배포 전체의 **상한(ceiling)** 입니다. `notify`이면 기본/그룹/사용자 모델 규칙(RPM/TPM 등 limits 포함)의 `on_violation=block_service`도 알림으로 낮춰지며(`action_note`에 사유 기록) IAM Deny를 추가하지 않습니다. 새 규칙의 `on_violation` 기본값도 이 설정을 따릅니다. 모델 규칙 차단이 꼭 필요하면 배포 시 `--model-violation-action block_service`를 명시하세요.
- **모델 규칙 차단은 항상 만료**: `models.violation_block_minutes` 기본값 `0`(=관리자 해제 전까지 무기한) → **`60`**. 규칙/설정의 `0`·미지정은 60분으로 대체되며 만료 없는(`until=None`) 모델 차단은 더 이상 만들어지지 않습니다(월 한도는 기간 리셋, 일 한도는 다음 날 0시, RPM/TPM은 15분).
- **남아 있는 모델 차단 자동 정리**: 매 집행 사이클 시작 시 `sanitize_model_policy_blocks` 실행 — 차단이 비활성(`notify`)이면 저장된 `source=model_policy` 차단을 모두 제거하고 해제를 break-glass 큐에 넣어 같은 사이클에서 G3와 무관하게 IAM Deny를 제거합니다. 차단이 활성이면 이전 버전이 남긴 만료 없는 모델 차단에 `updated_at`+기본 분 만료를 부여합니다.
- **여러 모델 차단 동시 해제 버그 수정**: 기본 모델 규칙 삭제 등으로 전역 모델 차단 여러 명을 한 번에 해제할 때 직접(Job 없는) 모드에서 **첫 번째 사람만** IAM Deny에서 제거되고 나머지는 계속 차단되던 문제(`release_model_policy_blocks`). `_reconcile_direct_change(force_unblock=...)`가 여러 명을 받습니다.
- **그룹 삭제 / 그룹 탈퇴 시 모델 차단 해제**: 그룹 모델 규칙은 그룹 삭제와 함께 사라지는데 그 규칙이 만든 `model_policy` 차단은 남던 문제, 모델 규칙이 있는 그룹에서 제외된 멤버의 차단이 남던 문제 수정.
- **한도 제거/상향 시 즉시 복구**: `PUT /v1/caps/policy`(cost/token/request cap, scope, project_defaults, period 등), `PUT/DELETE /v1/caps/users/{email}`, 그룹 한도 변경/삭제(manual 모드 포함) 직후 **복구 전용(restore-only)** 사이클을 즉시 실행합니다(새 정지는 정기 사이클에 맡김). 응답에 `enforcement` 포함.
- **G3가 한도 없는 사용자의 복구를 막던 문제**: 한도가 완전히 제거되어(정책 0, 프로젝트 한도·공유 풀 없음) 초과가 불가능한 사용자는 텔레메트리가 비었거나 불완전해도 복구됩니다(`uncapped`). 정지된 달력 기간이 이미 끝난 경우(기간 단축 등)도 기간 리셋 복구로 처리합니다.
- **블록 규칙(`PUT /v1/caps/users {type:block}`) 즉시 적용·해제**: 이전에는 다음 사이클까지 반영되지 않았고, 블록 규칙 삭제/교체는 G3에 의해 보류될 수 있었습니다. 이제 명시적 해제로 즉시 적용되며 사용자 자신의 한도 정지는 유지됩니다. `type:allow`도 즉시 반영.
- **notify_only 전환 시 남은 차단 해제**: iam_deny 시절 써 둔 관리형 사용자 Deny 항목과 프로젝트 한도 정책(`gcp-ai-caps-project-cap`)이 notify_only 전환 후에도 남아, 화면은 "알림 전용"인데 실제로는 계속 403이던 문제. 전환 직후(API 또는 env 재배포 후 첫 사이클) 1회 해제합니다. notify_only 해제 경로가 그룹 해제·추가 프로젝트도 처리합니다.
- **동시 쓰기(etag 충돌) 재시도 수정**: 412 재시도 시 오래된 전체 맵으로 덮어써 다른 인스턴스/Job이 방금 해제한 사람을 다시 차단하거나 방금 추가한 차단을 지우던 문제. 이제 우리 변경분(delta)만 새로 읽은 정책 위에 다시 적용합니다.
- **관리 대상에서 빠진 프로젝트가 모든 쓰기를 막던 문제**: 오래된 차단/정지 기록이 더 이상 관리하지 않는 프로젝트를 가리키면 불변식 검사가 계획 전체를 거부해 모든 해제와 집행 사이클이 실패했습니다. 허용 목록 밖 부착점은 건너뜁니다. 해제 대상 프로젝트 부착점을 읽을 수 없어도 다른 부착점의 해제는 진행합니다.
- **폴더/조직 부착 모드 고아 항목**: 기록이 없어진 프로젝트 부착점의 항목도 읽어서(최선 노력, 실패 시 G1에 영향 없음) 복구합니다.
- **상태 조회 성능(P1, `GET /v1/caps/users?fresh=true` 33초)**: 상태 조회용(read-only) IAM Deny 클라이언트는 429(RESOURCE_EXHAUSTED) 시 ~30초 백오프 대신 즉시 last-good 결과를 반환하고(last-good이 없으면 1·2초 짧은 재시도 후 오류), 읽기 쿼터 압박 중(최근 60초 내 429)에는 `fresh=true`여도 15초 이내 읽은 정책을 재사용합니다. 쿼터 압박이 없으면 `fresh=true`는 기존 계약대로 live 읽기(별도 Enforcer Job 프로세스의 쓰기를 즉시 반영). 같은 프로세스의 쓰기는 결과로 캐시를 갱신하고 `_invalidate_caps_caches`가 캐시를 비우므로 쓰기 직후 조회는 항상 최신입니다. 집행/쓰기 경로(`enforce_cycle`, 직접 변경, etag 재시도)는 기존대로 live 읽기 + 전체 재시도. 로그 조회 403 등 텔레메트리만 저하된 경우 상태 스냅샷을 15초 단기 캐시합니다(IAM 읽기 실패 시는 캐시하지 않음). `GET /v1/caps/projects`도 read-only 클라이언트 사용.
- **오래된 정지 기록(live: 사용량 0인 주체가 Deny 항목 없이 `suspended/auto_cap`으로 표시)**: IAM이 해석하지 못한 주체(삭제·오타 계정, 서비스 계정 등)는 정책에서 빠지는데도 정지 기록이 저장됐고, Deny 항목이 사라진 정지 기록은 복구 계획이 "현재 거부 중"인 사람만 대상으로 해서 영원히(`until`까지) 남았습니다. 이제 IAM이 거부한 주체에는 정지 기록을 남기지 않고, 어떤 부착점에도 Deny 항목이 없는데 한도 초과도 아닌 정지 기록은 상태에서 정지로 표시하지 않으며 다음 집행 사이클이 기록을 정리합니다(여전히 초과면 정지를 다시 적용). 429로 last-good 읽기를 쓴 상태 응답은 `deny_read: {stale: true, stale_attachments}`와 경고를 포함하고 단기(15초) 캐시합니다.
- **인스턴스 간 상태 캐시 무효화(D-1)**: 상태 캐시 키에 `user_caps`·`policy`·`groups`·`project_caps` 문서 generation(GCS 메타데이터만 읽는 저비용 조회, 2초 재사용)을 넣어, 어느 Cloud Run 인스턴스에서 쓰기가 일어나도 다른 인스턴스의 60초 캐시가 약 2초 안에 무효화됩니다. generation이 바뀐 직후 재계산에서는 문서와 IAM Deny를 live로 다시 읽습니다(새 기록 + 쓰기 전 Deny 캐시 조합으로 "suspended/auto_cap"이 보이던 문제 방지).
- **그룹 차단→해제 직후 일시적 suspended/auto_cap(D-6)**: 집행 사이클(Enforcer Job 실행 #1)이 시작 시점 기록으로 그룹 차단을 계획한 사이 관리자가 해제하고(실행 #2는 아직 해제할 것이 없음) #1이 그 뒤에 써서, 근거 없는 Deny 항목이 다음 정기 사이클(약 5~10분)까지 남았습니다. 이제 사이클은 자기 쓰기 직후 기록을 다시 읽어 차단 근거가 사라진 사람을 즉시 해제합니다(`caps.enforce.post_apply_lift` 감사).
- **아주 작은 금액 정밀도(D-7)**: 프로젝트 한도 사용액이 소수 6자리 반올림으로 0.0이 되던 문제 — 1 미만 금액은 유효숫자 6자리 이상 유지합니다.
- **`enforcement_latency_hint_seconds`**: `GET /v1/caps/policy`(및 상태 응답의 `policy`)에 "실제 차단까지 최대 약 N초"(스케줄러 5분 + IAM 전파 2분 = 420초)와 `enforcement_latency` 상세(typical/unblock)를 노출합니다. `caps.enforce_schedule_seconds`로 조정 가능.
- Tests: `tests/unit/test_deny_lifecycle_p0.py`(45건). 모델 규칙 차단을 검증하는 기존 테스트는 `models.violation_action=block_service`로 명시적 opt-in.

## [1.5.0] - 2026-12-02
*BigQuery `insertId` 중복 제거, Antigravity 기본 쿼터(`REGULAR_QUOTA`) vs 초과분(Overage) 런타임 과금 토글(기본=전체 과금) 및 가시성, Chargeback 서피스 스코핑, 프로젝트 한도 설정 보존*
*BigQuery `insertId` deduplication, Antigravity Regular Quota vs Overage runtime billing toggle (default=bill_all) + `quota_breakdown`, `/v1/billing/users?surface=`, and project-cap preservation*

- **BigQuery 로그 싱크 중복 제거 (`insertId`)**: 동일 BigQuery 데이터셋으로 여러 Cloud Logging 싱크가 동시에 내보낼 때 2~3배 중복 집계되던 문제를 방지합니다. `TableSource.cte()` / `MultiTableSource.cte()`가 테이블 스키마에 `insertId` 컬럼이 있을 때 `QUALIFY ... ROW_NUMBER() OVER (PARTITION BY insertId, timestamp[, logName] ORDER BY receiveTimestamp) = 1`을 적용해 모든 로그 쿼리(`/v1/usage/users`, `/v1/usage/facts`, `/v1/caps/*`, `/v1/billing/users`)를 자동 보호하며 `insertId IS NULL`/빈 문자열 행은 그대로 보존합니다.
- **Regular Quota vs Overage 런타임 정책 토글 + 전면 가시성 (`quota_breakdown`)**:
  - `GET/PUT /v1/caps/policy`에 `exclude_included_quota`(기본 `false` = `bill_all`, 모든 토큰을 SKU 정가로 산정; `true` = `overage_only`, `REGULAR_QUOTA`를 `$0` 면제) 및 `antigravity_included_quota_values`(기본 `["REGULAR_QUOTA"]`)를 노출·영속화하고 정책 변경 시 모든 사용량/한도 캐시를 즉시 무효화합니다. 환경 변수 `EXCLUDE_INCLUDED_QUOTA` 지원.
  - Antigravity 사용량은 과금 모드와 무관하게 항상 `by_traffic.included_quota` vs `by_traffic.overage`로 분리 집계되며, `/v1/usage/users`, `/v1/usage/users/{email}`, `/v1/caps/users`, `/v1/caps/users/{email}`, `/v1/billing/users`, `/v1/usage/facts` 전역에 일관된 `quota_breakdown`(`mode`, `exclude_included_quota`, `included_quota`, `overage`)과 `/v1/usage/facts`의 `quota_type`을 반환합니다.
  - DEF-01 Direct-to-Vertex PayGo 엣지 케이스 수정: `labels.client`가 `antigravity`로 시작하는 Vertex `inference_request` 로그는 BAIC 1P 중복 복사본으로 오인해 버리지 않습니다.
- **`GET /v1/billing/users?surface=` 서피스 스코핑**: `surface=all|antigravity|gemini_platform|gemini_enterprise` 쿼리 파라미터를 추가해 `projects[]`, `by_project[]`, `totals`를 요청 서피스로 엄격히 스코핑하고, 각 프로젝트 항목에 `by_surface` 요약을 제공합니다.
- **프로젝트 한도 (`spend_caps.py`) 결함 수정**: `current_period()`가 정책 키 `reset_timezone` / `reset_day`를 올바르게 읽도록 수정하고, `PUT /v1/caps/projects/{project_id}`에서 `services` 또는 `exceptions`를 생략(`null`)하면 기존 저장값을 보존하도록 개선했습니다(명시적 리스트 전달 시 갱신, `exceptions: []`로 명시적 초기화 가능).
- **그룹 우선순위 및 멀티 프로젝트 한도 고도화 (Phase 2)**:
  - 상위 우선순위 그룹 `allow`가 하위 우선순위 그룹 `POST /v1/groups/{id}/block` 차단을 방어하도록 수정(명시적 사용자 `block`은 그룹 `allow` 우선, 명시적 사용자 `allow`는 모든 그룹 차단·풀 우선).
  - `PATCH /v1/groups/{id}` 우선순위 변경 및 `PUT/DELETE /v1/caps/groups/{id}` 그룹 한도 상향/하향/삭제 시 `auto` 모드에서 즉시 IAM Deny 집행/복구 및 캐시 무효화를 수행합니다(`reconcile: false`로 명시적 지연 가능). 프로젝트 범위 그룹 차단 해제·우선순위 변경 시 해당 프로젝트 IAM Deny 정책까지 누락 없이 정리합니다.
  - 다중 그룹 `(priority, id)` 차원 캐스케이드 해석(`cost_cap`, `token_cap`, `request_cap`, `scope`, `project_caps`, 명시적 `0` = 무제한 상향)과 정책 출처 메타데이터(`effective_source`, `matched_group_id`, `matched_group_name`, `matched_group_priority`, `compared_to_default`: `raised|lowered|same|exempt|blocked|mixed`)를 `/v1/caps/users`, `/v1/caps/users/{email}`, `/v1/usage/users/{email}` (`current_cap`), `/v1/users/{email}/groups`에 추가했습니다.
  - 실시간 Pub/Sub 경로(`/v1/internal/usage-event`)가 `scope=per_project` 및 `project_caps` 공유 그룹 풀을 즉시 평가·알림·집행하도록 확장하고, `/v1/usage/users/{email}`에 `?surface=` 필터, `/v1/users/{email}/projects`에 `quota_breakdown`·`?project=` 필터·상세 `cap` 상태를 추가했습니다.
  - 멀티 프로젝트 자동 탐색 기본값(`workspace.scan_all_projects: true`)을 활성화하고 `crm_quick_search`를 `scope_max_projects`(기본 300)까지 페이지네이션 탐색하도록 확장했으며, 인증된 `GET /v1/health`에 `managed_projects`·`scan_all_projects`를 노출했습니다.

## [1.4.12] - 2026-12-02
*존재하지 않는 계정 차단 시 조용히 누락되던 문제 가시화 + 설치 시 워크스페이스 시간대 지정*
*Unresolvable principals are reported instead of dropped silently; installer --timezone*

- **존재하지 않는(삭제·오타) 계정 보고**: IAM Deny가 해석할 수 없는 주체는 기존처럼 정책에서 제외해 나머지 차단은 정상 반영하되, 이제 집행 결과(`changes[].status=principal_not_found`, 실행 요약 `unresolvable`·`unresolvable_principals`), 직접 변경 응답(`enforcement.unresolvable_principals`), 감사 로그(`caps.enforce.principal_not_found`, 목록이 바뀔 때만 1건)에 남깁니다. 기존 `result` 값과 Job 종료 코드는 바뀌지 않습니다.
- **설치/배포 `--timezone TZ`**(env `WORKSPACE_TIMEZONE`): 사용량 날짜 경계 시간대를 Cloud Run 서비스와 Enforcer Job에 함께 설정합니다(예: `Asia/Seoul`). 생략하고 다시 실행하면 실행 중인 서비스의 값을 유지합니다. AI Control Plane의 시간대 불일치 경고 해소용.
- 회귀 테스트 3건 추가.

## [1.4.11] - 2026-12-01
*관리자 해제(unblock)가 Enforcer Job 경로에서 누락되던 결함 수정*
*Explicit unblock no longer lost on the enforcer-job path*

- **`POST /v1/users/{email}/unblock`(및 프로젝트 단위 해제·그룹 해제/멤버 제외) 즉시 반영**: `iam_deny` + Enforcer Job 구성에서 API는 Job만 실행하고 "명시적 해제" 의도를 전달하지 않았습니다. Job의 정기 집행은 이를 사용량 기반 복구로 취급해, 텔레메트리가 비었거나 불완전할 때(G3) 복구를 보류했고 API는 `status=active`를 반환하는데 실제 IAM Deny 항목은 남아 403이 계속되는 경우가 있었습니다(라이브 검증 중 발견). 이제 해제 의도를 `pending_breakglass_restores`에 영속 기록하고 Job이 G3·게이트와 무관하게 적용한 뒤, 적용된 항목만 제거합니다.
- 라이브 E2E 스크립트 정리 단계에서 테스트 계정을 마지막에 명시적으로 해제(테스트 후 차단 잔류 방지). 회귀 테스트 1건 추가(345/345, 신규 기동 컨테이너 시계 포함).

## [1.4.10] - 2026-12-01
*신규 기동 컨테이너 시계 결함 일괄 수정 + 라이브 E2E 정책 독립성*
*Fresh-container clock fixes (monotonic "never" sentinels) + live E2E independent of the customer policy*

- **IAM Deny 정책 읽기 쿼터 압박 오판 수정**: "429를 한 번도 받지 않음"을 monotonic 0으로 표현해, 기동 직후(monotonic < 쿨다운) 컨테이너에서 `fresh=true` 읽기가 캐시로 대체될 수 있던 문제 수정(CI 신규 VM에서 간헐 실패로 발견). `None` 센티널 사용.
- **API 키 `last_used_at` 기록 누락 수정**: 기동 후 5분 이내 컨테이너에서 키 사용 시각이 기록되지 않던 문제 수정(Cloud Run 단기 인스턴스에서 키가 미사용처럼 보일 수 있었음).
- ADC 실패 재시도 타임스탬프도 `None` 센티널로 통일. 신규 기동 컨테이너 회귀 테스트 2건 추가.
- **라이브 E2E 스크립트(`scripts/e2e_live_test.py`)가 고객 정책과 독립적으로 동작**: 운영 정책이 Antigravity만 계량·차단하거나 기본 한도가 걸려 있어도, 테스트 동안만 3개 서비스 계량·차단 + 기본 한도 해제로 바꾸고 종료 시 원래 정책으로 복원합니다(테스트 중 다른 사용자가 기본 한도로 차단되는 부작용 방지). API 동작 변경 없음.

## [1.4.9] - 2026-12-01
*정산 API 이중 크레딧 수정: 라이선스 크레딧은 Antigravity 전용, 좌석 기본 쿼터와 중복 차감 금지*
*Chargeback double-credit fix: the license credit offsets Antigravity Gemini cost only and is never stacked on the seat-included quota*

- **`GET /v1/billing/users` 크레딧 범위**: 사용자별 라이선스 크레딧(`caps.credit_per_user_month`)이 모든 서피스의 Gemini 비용에서 차감되던 문제 수정. 크레딧은 Antigravity의 Gemini 모델 비용에만 적용됩니다(Gemini Platform API·Gemini Enterprise 사용분은 차감 없음).
- **좌석 기본 쿼터와 이중 차감 제거**: 로그에 기본 쿼터(`REGULAR_QUOTA`) 트래픽이 있는 사용자는 Google이 원천에서 크레딧을 이미 적용했고 그 사용분은 0원으로 계산되므로, 남은 초과분(실제 종량 과금)에서 크레딧을 다시 빼지 않습니다. 기존에는 최대 사용자당 월 USD 10만큼 청구 대상이 과소 계산될 수 있었습니다.
- 프로젝트별 크레딧 배분 기준도 Antigravity Gemini 비용으로 변경. 회귀 테스트 2건 추가.

## [1.4.8] - 2026-12-01
*실운영 로그 점검 후속: 실시간 집행 스로틀 응답을 503 → 429(Retry-After)로 변경, 오탐 5xx 알림 제거*
*Live log review follow-up: real-time enforcement throttle answers 429 (Retry-After) instead of 503, removing false 5xx alerts*

- **`POST /v1/internal/usage-event` 스로틀 응답 `429 Retry-After`**: 초과 사용 이벤트가 30초 집행 간격 안에 다시 들어오면 기존에는 `503`을 반환해 Pub/Sub이 재전송하도록 했지만, Cloud Run이 이를 ERROR 등급 5xx로 기록해 고객사의 5xx 오류율 알림을 오탐으로 울렸습니다. 이제 `429` + `Retry-After`(남은 초)로 응답합니다. Pub/Sub 푸시는 2xx 외 응답을 동일하게 재전송하므로 집행 누락은 없습니다(실환경 검증: 503 2건 모두 재전송 후 200 처리 확인).
- 라이브 검증: `google/*` 일간 요청 한도 실제 위반 감지, 임시 프로젝트에서 IAM Deny v2 `ServiceAgent` 예외 생성·조회(`foreign=False`)·삭제, 26단계 E2E.

## [1.4.7] - 2026-12-01
*외부 리뷰어 결함 4건 수정: 퍼블리셔 모델 한도(`google/*`, `anthropic/*`), 웹훅 실패 시 재전송, 프로젝트 하드캡 ServiceAgent 예외, Cloud Run OIDC 메타데이터 장애 Fail-Closed*
*Reviewer findings fixed: publisher-qualified model limits (`google/*`, `anthropic/*`), webhook retry after transient failure, GCP ServiceAgent exception on project hard caps, Cloud Run OIDC metadata outage fail-closed*

- **퍼블리셔 패턴 모델 한도(`google/*`, `anthropic/*`) 정상 작동**: `limit_violations()`가 `_pattern_hit()`에 `publisher`를 전달하지 않아 퍼블리셔 패턴의 RPM/일간/월간 비용·토큰 한도가 전혀 걸리지 않던 버그 수정. `evaluate_all()`·`check_event()`·`get_user_rule()`·`users_affected_by_model()`(`GET /v1/models/{id}/access`)에서 `publisher`를 전달하고, 콜드 스타트 컨테이너에서 Antigravity 베어 모델 ID를 처리할 때도 저장된 `model_catalog` 퍼블리셔 힌트를 자동 로드.
- **웹훅 일시 장애 시 누락 방지(자동 재시도)**: `notify_threshold_once()`와 `notify_once()`가 전송 전에 중복 방지 키(`notified`)를 먼저 기록해, 사내 포털 재시작·5초 타임아웃 등으로 전송이 전부 실패해도 다음 주기부터 재전송하지 않던 문제 수정. 최소 1건 이상 `delivered=True`(또는 구독 웹훅 0건)일 때만 기록하고, 전부 실패하면 미기록 후 다음 주기에 자동 재전송.
- **프로젝트 월간 하드캡 GCP ServiceAgent 자동 예외**: `public:all` IAM Deny 정책(`gcp-ai-caps-project-cap`)의 `exceptionPrincipals`에 해당 프로젝트의 공식 Google 관리형 Service Agent URI(`principalSet://cloudresourcemanager.googleapis.com/projects/{project_number}/type/ServiceAgent`)를 자동 포함해 BigQuery ML·Gemini Platform 파이프라인 등 GCP 관리형 기능의 연쇄 403 장애 방지(`_project_cap_state_of()` 정상 인식 포함).
- **Cloud Run 메타데이터 일시 장애 시 OIDC `INTERNAL_SCOPE` Fail-Closed 및 재시도 보강**: `K_SERVICE` 환경에서 `runtime_service_account()`가 일시적으로 `None`을 반환해도 `OIDC_INTERNAL_SERVICE_ACCOUNTS`에 없는 외부 OIDC SA에 `/v1/internal/*` 권한이 열리지 않도록 조건 강화. 신규 기동 컨테이너(`monotonic < 60s`)에서도 메타데이터 조회 재시도 타임스탬프 판정이 정확히 동작하도록 `failed_at` 센티널을 `None`으로 보강.

## [1.4.6] - 2026-11-30
*2차 보안 심화 점검: 인증 실패 레이트 리밋(GCS 증폭 차단), Cloud Run 실제 클라이언트 IP 식별, OpenAPI 엔드포인트 레이트 리밋, HEAD 헬스 체크*
*Second-pass security hardening: auth-failure rate limiting (stops GCS read amplification), Cloud Run client IP extraction, OpenAPI rate limiting, HEAD health probes*

- **인증 실패 레이트 리밋 (`auth_fail`, IP당 분당 30회)**: 잘못된 `Bearer gcpai_...` 키를 반복 전송해 `store.load("api_keys")`(GCS) 호출을 증폭시키거나 키를 무차별 대입하는 공격을 `authenticate()` 호출 전에 `429 Retry-After`로 차단. 정상 호출자는 별도 버킷으로 영향 없음.
- **Cloud Run 실제 클라이언트 IP (`rate_ip`)**: `K_SERVICE` 환경에서 Google Front End가 `X-Forwarded-For` 맨 뒤에 붙이는 실제 호출자 IP를 사용(공격자가 맨 앞에 끼워 넣는 위조 IP 무시). 로컬 루프백 개발 예외(`is_loopback`)는 기존처럼 원본 TCP peer 주소만 신뢰.
- **`/v1/openapi.yaml` · `/v1/openapi.json` 레이트 리밋 적용**: 익명 `general` 버킷으로 제한.
- **`HEAD /v1/health` · `HEAD /healthz` 지원**: Uptime 체크·로드밸런서의 `HEAD` 프로브가 `405` 대신 `200`(빈 본문 + 보안 헤더)을 반환.

## [1.4.5] - 2026-11-30
*운영 준비 점검: 설치 시 키 비출력, 정상 종료, 릴리스 고정 설치, 이중 집계 제외 건수 노출, CI·보안 정책*
*Production-readiness pass: installer never prints keys, graceful shutdown, pinned installs, exclusion visibility, CI and security policy*

- **설치 스크립트가 부트스트랩 Admin 키를 출력하지 않음**: 키는 Secret Manager에만 저장되고 완료 화면에는 조회 명령만 표시(터미널 기록·CI 로그·화면 공유 유출 방지).
- **SIGTERM 정상 종료**: 시그널 핸들러가 `serve_forever()` 스레드에서 `shutdown()`을 직접 호출해 교착되던 문제 수정. Cloud Run 리비전 교체·스케일인 시 강제 종료(SIGKILL) 대기 없이 종료.
- **릴리스 고정 설치 `CAPS_API_REF`**: 원클릭 설치가 지정한 태그·브랜치를 설치(기본 `main`). 운영 환경은 `CAPS_API_REF=v1.4.5` 권장.
- **`telemetry.excluded_duplicate_requests.antigravity_origin`**: DEF-01로 제외된 Gemini Platform 사본 요청 수를 `/v1/usage/*`·`/v1/usage/facts` 응답에 노출(제외가 실제로 일어나는지 운영자가 확인 가능). 제외 발생 시 INFO 로그.
- **예제 Python 클라이언트**: 정수가 아닌 `Retry-After`(소수·HTTP 날짜) 허용, 모든 경로 파라미터 URL 인코딩.
- **의존성 보안 업데이트**: `cryptography` 46.0.3 → 50.0.2, `requests` 2.32.5 → 2.34.2 (공개된 보안 권고 8건 해소: OpenSSL 번들, 인증서 검증, 임시 파일 재사용 등).
- **저장소**: GitHub Actions CI(단위 테스트·셸 문법·OpenAPI 검증·히스토리 자격증명 스캔), `SECURITY.md`(제보 절차·키 교체·운영 점검표), README·OpenAPI·패키지·변경 이력의 버전 일치 테스트.

## [1.4.4] - 2026-11-30
*리뷰 지적 결함 수정: Antigravity 이중 집계, 무료 쿼터 과금, surface 혼합 시 비용 소실, 프로젝트 캡 `services` 무시*
*Reviewer findings fixed: Antigravity double count, included-quota pricing, mixed-surface cost loss, project cap `services` scope*

- **DEF-01 Antigravity Gemini 1P Overage / PayGo 이중 집계 제거**: 같은 호출이 Antigravity 로그와 고객 프로젝트 Gemini Platform `inference_request`(미귀속)에 두 번 잡혀 원장·사용자 합계·프로젝트 하드캡이 2배가 되던 문제. `goog-originating-logical-product-id` / `goog-originating-service-id` 라벨로 Gemini Platform 사본을 식별해 Cloud Logging·BigQuery·Pub/Sub 실시간 경로 모두에서 제외(Antigravity 텔레메트리 장애 시에만 유지). 설정: `caps.antigravity_vertex_origin_product_ids`, `caps.antigravity_vertex_origin_service_ids`.
- **DEF-02 좌석 기본 쿼터(REGULAR_QUOTA) 무과금**: 기본 제공분 Antigravity 호출을 `included_quota` 트래픽으로 분리해 토큰은 집계하고 비용은 0, `cost_basis = included_quota`. 설정: `caps.antigravity_included_quota_values`(빈 목록이면 비활성).
- **DEF-03 surface 혼합 시 비용 null/오표기 제거**: 모델 버킷의 surface가 먼저 들어온 행으로 고정되어 Gemini Enterprise가 먼저 오면 `/v1/usage/facts` 비용이 null, `/v1/usage/users`는 `license`로 오표기되던 문제. 토큰이 없는 Gemini Enterprise는 토큰 서피스를 덮어쓰지 않으며, 토큰이 있는 버킷은 항상 단가 계산.
- **고객사별 API 키 발급 도구 `scripts/issue_api_key.sh`**: 각 고객사가 자기 허브에 배포한 API의 부트스트랩 키로 소비자(콘솔·포털·Gemini Enterprise 에이전트)별 최소 권한 키를 발급·목록·폐기. `--store-secret`으로 출력 없이 Secret Manager 저장. 문서·스크립트·테스트의 작성자 테스트 프로젝트 기본값 제거(`scripts/e2e_live*.sh|py`는 `PROJECT_ID` 필수).
- **설치 완료 화면 경고**: `--grant-org-roles` 없이 설치해 조직 역할(Deny Admin·Deny Reviewer·Org Policy Admin)이 빠진 경우, 완료 화면에 "차단 비활성" 경고와 조직 관리자용 명령을 출력(빈 프로젝트 신규 설치 실환경 검증에서 발견). README 최소 설치 예시에 `--grant-org-roles` 반영.
- **NEW-02 프로젝트 하드캡 `services` 적용**: 캡 지출을 설정된 서피스만으로 계산(`services: ["gemini_platform"]` 캡이 Antigravity 비용으로 차단되지 않음). 실시간 Pub/Sub 판정, dry-run, lift, 목록 모두 동일. 프로젝트 캡 비용 계산이 트래픽 티어(Flex/Priority/Batch)·모달리티 단가도 사용자 API와 동일하게 반영.

## [1.4.3] - 2026-11-29
*100% 빌링 권한 무의존 완성: 프로젝트 월간 하드캡(`/v1/caps/projects*`) 기본 엔진을 로그 토큰 × 공식 SKU + IAM Deny v2로 전환*
*100% billing-permission-free across every endpoint: project monthly hard caps (`/v1/caps/projects*`) now run on log-token SKU cost + IAM Deny v2 by default*

- **프로젝트 월간 AI 하드캡, Cloud Billing 계정 권한 없이 100% 동작 (기본값 `log_iam_deny`)**:
  - 기존에는 `/v1/caps/projects`가 Cloud Billing Budgets API(`roles/billing.costsManager`)에만 의존해 빌링 접근 권한이 없는 고객사(MSP/리셀러 포함)에서 프로젝트 월간 캡을 적용할 수 없었습니다.
  - 이제 기본 모드(`log_iam_deny`)가 프로젝트 전체의 로그 토큰 × 공개 Cloud Billing Catalog 공식 SKU 비용(귀속·미귀속 호출 합산, USD/KRW 등 모든 ISO 4217 통화 지원)을 계산하고, 한도 초과 시 전용 IAM Deny v2 정책 `gcp-ai-caps-project-cap`(`principalSet://goog/public:all`, 컨트롤플레인 SA·보호 관리자·명시 예외 제외)으로 프로젝트의 모든 AI 호출(Gemini Platform·Antigravity·Gemini Enterprise 선택 가능)을 즉시 HTTP 403 차단합니다.
  - `POST /v1/caps/projects/{project_id}/lift`(당월 해제 `AWAITING_NEXT_PERIOD`, 약 30~60초 내 200 복구) · `DELETE /v1/caps/projects/{project_id}`(캡 삭제 및 정책 제거) · 익월 자동 리셋 · G3 부분 장애 시 해제 보류 · 조직 없는 프로젝트 `notify_only` · 실시간 Pub/Sub 트리거 및 Enforcer Job 2-SA 분리를 모두 지원합니다.
  - 선택적으로 Cloud Billing Budgets 연동을 원하는 고객만 `--spend-caps --billing-account`를 켜면 기존 `cloud_billing` 모드도 그대로 사용할 수 있습니다.
- **자체 감사 및 실환경 로그 보강 (Self-audit hardening)**:
  - 일일 가격 동기화(`POST /v1/internal/pricing/sync`)가 전역 정책 통화 외에 `project_caps.json`에 설정된 비-USD 통화(예: KRW)의 공식 환율도 자동 동기화하며, 전역 정책과 프로젝트 캡의 통화가 다를 때 계약 단가(`model_overrides`/`model_prices`)를 공식 환율로 정확히 환산합니다.
  - `GET /v1/caps/projects`가 캡이 설정되었거나 활성 차단 정책이 있는 프로젝트만 IAM Deny 상태를 조회하도록 최적화했습니다.
  - 집행 서비스 계정(`ai-usage-caps-enforcer`)에 읽기 전용 `roles/cloudquotas.viewer`와 `roles/monitoring.viewer`를 부여해(`scripts/deploy.sh`, `terraform/main.tf`) 5분 주기 Enforcer Job의 보류 쿼터 상태 갱신과 시간별 레이트리밋 임계치 웹훅 점검 시 403 오류를 제거했습니다.

## [1.4.2] - 2026-11-29
*엔터프라이즈 조직 정책 · CMEK · VPC-SC · 기존 환경 수용 · 비-USD 예산 캡 · 최소 권한 설치 · Cloud Shell · 조직 없는 프로젝트 전 시나리오 실환경 검증*
*Full enterprise matrix verified live on GCP: org policies, CMEK, VPC-SC, existing sinks/datasets, non-USD spend caps, least-privilege installer, Cloud Shell, no-org projects*

### 보안·강화 조직 정책 & CMEK (Hardened Org Policies & CMEK)
- **CMEK 의무화(`gcp.restrictNonCmekServices`) 완전 지원**: `--kms-key auto|KEY`와 `--dataset-kms-key` 추가. KMS 키링·키 생성(허브 리전), Cloud Storage / Secret Manager / Artifact Registry / Pub/Sub / BigQuery / Cloud Run / Cloud Scheduler(`gcloud scheduler cmek-config update`) 서비스 에이전트 권한 부여와 암호화 적용.
  *Full CMEK support (`--kms-key auto|KEY`, `--dataset-kms-key`) across GCS, Secret Manager, Artifact Registry, Pub/Sub, BigQuery, Cloud Run, and Cloud Scheduler.*
- **내부 전용 Cloud Run(`run.allowedIngress=internal-and-cloud-load-balancing`) 및 전체 VPC Egress(`run.allowedVPCEgress=all-traffic`)**: 사전 점검이 자동 적응(`PREFLIGHT_INGRESS`, `PREFLIGHT_VPC_EGRESS_REQUIRED`)하며, VPC·PGA 서브넷·Cloud NAT 연결 상태에서 VPC 내부 호출·Pub/Sub·Scheduler까지 실환경 검증.
- **비공개 Cloud Build 풀 / 로컬 Docker / 사전 빌드 이미지(`--image`)**: `cloudbuild.allowedWorkerPools` 제약 시 전용 풀 사용, 풀·Docker 모두 없으면 생성 전 중단하고 정확한 옵션 안내, Apple Silicon 및 Cloud Shell 로컬 Docker(`linux/amd64`) 폴백 검증.
- **비-서울 리전 & 멀티 리전 BigQuery**: `--region us-central1 --dataset-location US` 실환경 검증; 사전 점검이 `--dataset-location`을 반영.

### VPC Service Controls (VPC-SC)
- **경계 밖 설치 PC 조기 차단(`vpcsc.caller_access`)**: 제한 서비스를 실제 호출해 거부되면 아무것도 만들지 않고 공인 IP 액세스 수준(Option A) 또는 ingress 규칙(Option B) 명령을 출력.
- **경계 안 허브 자동 적응**: Cloud Build 비공개 풀(VPC·Service Networking 피어링)과 Cloud Run Direct VPC Egress(`--vpc-egress=all-traffic`, PGA 서브넷)를 자동 생성해 Cloud Run이 자기 GCS·BigQuery·Logging에 정상 접근.
- **교차 경계(`vpcsc.cross_project`) 및 조직 Egress(`vpcsc.hub_org_egress`) 정밀 점검**: 실제 ID·대상·서비스·싱크 writer ingress 누락분만 정확한 YAML 규칙으로 출력; 범위 지정 액세스 정책 경고(`vpcsc.scoped_policy_enforcement`); VPC-SC 장애 시 `degraded_sources`로 G3 자동 해제 보류 실증.

### 스코프·기존 환경 수용·예산 캡·런타임 안정성 (Scope, Adoption, Spend Caps & Runtime)
- **폴더 스코프 + 집계 싱크(`--aggregated-sink`)**: 하위 프로젝트 자동 탐색, 신규 추가 프로젝트 자동 편입, `teardown.sh`의 집계·프로젝트 싱크 정리 검증.
- **기존 데이터셋·싱크 재사용(`--reuse-dataset --reuse-sinks`)**: `bq add-iam-policy-binding` 대신 `GRANT ... ON SCHEMA` 사용, 기존 싱크가 이미 수집하는 로그 유형을 중복 라우팅하지 않음(정확히 1회 집계).
- **BigQuery 스트리밍 지연으로 카운트가 일시 감소하던 문제 해결**: 정산 기준선(`BQ_SETTLE_SECONDS`, 기본 900초) 이전만 BigQuery에서 읽고 최근 구간은 Cloud Logging에서 일관되게 읽어 Gemini Platform·Antigravity 사용량과 원장(`usage_facts`) 모두 단조 증가 보장.
- **비-USD 결제 계정 프로젝트 예산 캡(`--spend-caps`)**: `PUT /v1/caps/projects/{project_id}`에 `amount`+`currency`(예: KRW)와 `GET /v1/caps/projects`의 `billing_currency` 추가; `billing.resourcebudgets.configureSpendCap` 커스텀 역할(`gcpAiCapsSpendCapConfigurer`) 자동 부여; `ENFORCED` 403 -> `lift` -> 200 실증.
- **런타임 안전성**: 워크스페이스 밖 프로젝트 캡 저장 시 422 반환, IAM Deny 429 지수 백오프 + 직전 정상 상태 폴백, `fresh=true`의 15초 DocStore 캐시 우회, 한도 초과 상태의 실시간 Deny를 `status=suspended`(`auto_cap`)로 일관 표시, 새 허브의 `setPublisherModelConfig` 403 전파 재시도, 런타임 뷰어 역할(`compute.networkViewer`, `pubsub.viewer`, `cloudscheduler.viewer`, `run.viewer`)과 버킷 리더 권한 추가.

### 설치 계정·업그레이드·Cloud Shell·조직 없음·결제·정리 (Installer, Upgrade & Edge Cases)
- **최소 권한 설치 전용 서비스 계정(Owner 불필요)**: 사전 점검이 ADC가 아닌 gcloud 실행 계정(impersonation 포함)을 검증하고 빠진 허브/관리 프로젝트/`--grant-org-roles` 조직 권한을 정확한 `add-iam-policy-binding` 명령과 함께 사전 차단; 다른 프로젝트의 SA로 설치할 때 허브에 API 쿼터를 청구(`CLOUDSDK_BILLING_QUOTA_PROJECT`).
- **Cloud Shell & DRS**: 루트 소유 `~/.config/gcloud` 자동 폴백, `enable_apis`의 조용한 `set -e` 종료 수정, DRS로 `allUsers`가 거부되면 `--no-invoker-iam-check`로 자동 폴백, 토큰 클라이언트 일시 네트워크 오류 재시도.
- **조직 없는 프로젝트**: `iam.denyAdmin`/`orgpolicy.policyAdmin` 불가 환경을 감지해 `ENFORCEMENT_BACKEND=notify_only`로 자동 전환하고 차단 상태를 `enforcement_status=notify_only`로 정확히 표시.
- **결제 미연결 & 정리(`teardown.sh`)**: 열린 결제 계정을 찾아 정확한 `gcloud billing projects link` 명령 출력; `probe()`에 `CLOUDSDK_CORE_DISABLE_PROMPTS=1`과 `</dev/null`을 적용해 Compute API 미활성 프로젝트에서 `teardown.sh`가 프롬프트로 멈추지 않도록 수정.
- **업그레이드(v1.4.0 -> v1.4.2)**: 동일 URL·부트스트랩 키·기존 API 키·캡·그룹 보존, Enforcer Job 이미지 다이제스트 동기화 검증.

## [1.4.1] - 2026-11-28
*어떤 고객 환경에서도 한 줄 설치 · 깡통 프로젝트 실설치 검증 · 런타임 안전성 수정*
*One-command install in any customer environment, verified live on brand-new projects; runtime safety fixes*

새로 만든 빈 프로젝트 3개(허브 단독, 허브+스포크)에 README의 설치 명령을 그대로 실행하고, 재실행·기존 운영 프로젝트 dry-run·실제 403 차단/해제까지 확인하면서 찾은 문제를 고쳤습니다.
*Found by running the README install command on three brand-new projects (hub only, hub + spoke), re-running it, dry-running an existing production hub, and blocking / unblocking a real caller.*

### 설치 (Installer)
- **빈 허브에서 사전 점검이 "프로젝트 없음"으로 설치를 막던 문제**: 아직 API가 꺼진 허브를 쿼터 프로젝트(`x-goog-user-project`)로 보내 403 `SERVICE_DISABLED`가 났습니다. 이 경우 헤더 없이 다시 요청합니다(사전 점검 토큰 클라이언트와 런타임 클라이언트 모두).
  *Preflight blocked every brand-new hub ("project does not exist"): the hub was sent as quota project before its APIs were enabled. Requests now retry without the header on `SERVICE_DISABLED` / `USER_PROJECT_DENIED` for the quota project.*
- **빈 프로젝트에서 이미지 빌드 실패**: Cloud Build 기본 계정(Compute Engine 기본 SA)은 새 프로젝트에서 권한이 없거나 존재하지 않습니다. 전용 최소 권한 빌드 계정 `ai-usage-caps-build`(자기 소스 버킷 읽기, `ai-usage-caps` 저장소 쓰기, 로그 쓰기)과 허브 리전 소스 버킷·리전 빌드로 실행합니다. `gcp.resourceLocations`에서도 동작합니다.
  *Image build failed in new projects (default Cloud Build identity lacks access). Builds now run as a dedicated least-privilege `ai-usage-caps-build` SA, regional, with a regional staging bucket.*
- **부트스트랩 관리자 키가 사라지던 문제**: 키가 만들어진 뒤 설치가 중단되면 다시 표시되지 않았습니다. 생성 즉시 출력하고, 매 실행 끝에 `gcloud secrets versions access` 명령을 안내합니다.
- 비밀은 허브 리전 사용자 관리 복제로 생성(`gcp.resourceLocations` 호환).
- 새 서비스 계정 전파 대기(`wait_for_sa`)와 IAM 부여 재시도 확대. 버킷·시크릿·Cloud Run 바인딩이 일시적 "SA 없음"으로 설치를 중단시키지 않습니다.
- Pub/Sub 서비스 에이전트를 먼저 생성한 뒤 부여하고, 실패해도 설치를 멈추지 않습니다(2021-04 이후 프로젝트에는 불필요). Terraform은 `google_project_service_identity`.
- 빈 허브 첫 설치에서 허브의 Gemini Platform 추론 요청 로그 활성화가 건너뛰어지던 문제.
- 프로젝트 번호 조회 실패 시 `000000000000`으로 잘못된 URL을 만들던 문제(이제 명확한 오류). 재실행 시 Pub/Sub 푸시 엔드포인트와 안전망 스케줄러도 갱신.
- 입력 검증: `--service-name`(소문자·49자), 도메인 범위 허브 ID 거부, 대문자 관리 프로젝트 ID 소문자화, 63자 초과 버킷 이름 안전 단축.
- 이미 켜진 API는 다시 켜지 않음(`serviceusage.services.enable` 없이도 기존 프로젝트 설치 가능), 실패 시 실제 오류 표시.
- `set -e`에서 조용히 종료되던 경로 수정(`read` EOF, 집계 싱크 writer 없음), 싱크 writer 부여 재시도, `bq --headless`.
- Apple Silicon 로컬 Docker 빌드는 `linux/amd64`. 기존 비-git `$HOME/gcp-ai-usage-caps-api`나 로컬 변경이 있는 클론을 덮어쓰지 않음.
- `teardown.sh`가 폴더/조직 범위 프로젝트의 싱크도 제거. dry-run 배너는 "Plan complete".
- Terraform: 부트스트랩 키를 생성해 Secret Manager(리전 복제)에 저장하고 접근 권한 부여, `bootstrap_admin_key_command` 출력.

### 런타임 (Runtime)
- **(중요) 한 로그 소스를 읽지 못해도 G3가 통과해 한도 초과자가 해제되던 문제**: 읽기 실패한 소스를 `degraded_sources`로 추적하고, 부분적으로만 읽힌 기간에는 해제하지 않습니다.
  *A partially readable window no longer passes G3, so over-cap users are not released when one source fails.*
- **중앙 데이터셋(기본 설치)에서 Gemini Platform 요청·토큰 이중 집계**: 설정 키 오타(`audit_project_id`)로 BigQuery 행과 Cloud Logging 행을 모두 더했습니다. 사용량·캡·집행·원장·차지백 모두 영향. 1.4.0 이하를 기본 옵션으로 새로 설치한 경우 Gemini Platform 수치가 2배였습니다.
- BigQuery `tables.get` 오류를 분류해 Cloud Logging으로 대체 조회(경고 없이 Antigravity 0건이 되던 문제).
- 프로젝트별 데이터셋 모드에서 싱크 테이블이 아직 없는 프로젝트의 Antigravity 사용량을 항상 Cloud Logging으로 포함(`/v1/usage/*`, `/v1/caps/*`, 원장).
- 단가 동기화: Catalog 접근 불가 시 500 대신 502와 안내, 일부/전체 SKU 조회 실패 시 기존 단가 유지(비용 null로 캡이 멈추던 문제).
- 환경변수 파싱: 잘못된 정수 값으로 서비스가 기동 실패하지 않음, `ORG_ID=organizations/N`, `SCOPE_TYPE=folders` 허용.

### 테스트 (Tests)
- `tests/unit/test_install_regressions.py`, `tests/unit/test_runtime_robustness.py` 추가. 오프라인 테스트 189개 통과. Terraform `validate` 통과(Cloud Build, Terraform 1.9).

## [1.4.0] - 2026-11-28
*원장형 사용량 수집 · 시간 단위 · 다차원 · SKU 라인 · 일별 JSONL 내보내기*
*Ledger-style usage collection: hourly buckets, any dimensions, SKU cost lines, daily JSONL exports*

### 추가 (Added)
- **`GET /v1/usage/facts`**: UTC 시간/일 버킷 x 차원 조합(`user, surface, project, model, location, client, app, agent, traffic, reasoning_level`). 행마다 결정적 `fact_id`와 내용 해시 `revision`을 제공해 수집기가 upsert만으로 재집계분을 반영할 수 있습니다. `limit` 최대 1000.
  *Hour/day facts by any dimensions with deterministic `fact_id` and content `revision` for upsert-based collectors.*
- **SKU 비용 라인** `billing[]`: `{sku_id, sku, tier, component, quantity{value, unit:"tokens"}, unit_price_per_1m, cost}`. `model_cost`와 같은 계산이라 라인 합계 = `list_cost`.
- **새 카운터·차원(실제 로그 필드 기반)**: Gemini Platform 모달리티별 토큰(`promptTokensDetails`/`candidatesTokensDetails`), 리전(`resource.labels.location`), 요청 라벨 `app`, 평균 지연(`requestDuration`), 파트너 모델 캐시 쓰기 TTL(`cache_write_5m_tokens`/`cache_write_1h_tokens`); Antigravity 클라이언트·버전, 추론 수준(`experience`), 세션 수(`trajectory_id`); Gemini Enterprise 에이전트·앱·모델(`agentInfo.agent`, engine, `modelInfo.model`); `uncached_input_tokens`, `long_context_*`, `principal_type`.
- **`GET /v1/usage/exports`**, **`GET /v1/usage/exports/{export_id}/download`**: UTC 일자별 JSONL 파일(한 줄 = 시간 단위 fact, 모든 차원). `X-Usage-Export-Revision`, `X-Usage-Export-Status` 헤더.
- **신선도 메타**: 모든 사용량 응답 `telemetry`와 `/v1/usage/users`, `/v1/usage/users/{email}` 최상위에 `data_refreshed_at`, `data_complete_through`.
- **`/v1/usage/users?include=groups`**: 행에 허브 그룹 `{id, name}`. 행에 `principal_type` 추가.
- **`/openapi.json`, `/v1/openapi.json`, `/openapi.yaml`** 별칭.

- **모달리티별 SKU 단가**: 오디오·이미지·영상 입력과 오디오·이미지 출력 토큰을 공식 Catalog의 해당 SKU(`Audio Input`, `Image Output` 등)로 계산합니다. Gemini-TTS는 Cloud Text-to-Speech SKU(텍스트 입력 / 오디오 출력)를 씁니다. 실호출 6건(이미지·오디오·문서·영상 입력, 이미지·오디오 출력)으로 로그의 모달리티 토큰이 응답 `usageMetadata`와 정확히 같음을 확인했습니다.
  *Audio / image / video tokens are priced at their own official SKUs; Gemini-TTS uses Cloud Text-to-Speech SKUs. Verified with 6 live calls.*

### 변경 (Changed)
- **단가 정확도**: Catalog에서 GA SKU를 이전 프리뷰 SKU보다 우선하고, `(Long)` 표기를 장문 컨텍스트 티어로 인식합니다. 예: Gemini 2.5 Flash 입력 $0.225 → $0.30, Gemini 2.5 Pro 입력/출력 $1.875/$12.5 → $1.25/$10 (장문 $2.50/$15 별도). 기존 추정치가 공식 정가와 달랐던 모델은 비용이 바뀝니다.
- 단가 SKU가 없는 구성요소는 `billing[]`에 $0 라인으로 넣지 않고 `cost_partial=true`로 표시합니다.
- `/v1/usage/users`의 `limit` 최대값 500 → 1000.
- Gemini Platform BigQuery 집계에 리전·앱 라벨 그룹 키와 추가 카운터를 포함(기존 응답 값은 동일).

### 테스트 (Tests)
- `tests/unit/test_usage_facts.py` 추가(시간 합 = 일 합, `/v1/usage/users`와 합계 일치, `fact_id` 안정성, 차원 추출, SKU 라인 합계, 내보내기, 페이지네이션·검증). 오프라인 테스트 177개 통과. 허브·스포크 2개 테스트 프로젝트 실데이터 14일: 요청 1,849 · 토큰 5,162,196 · 비용 $25.3145로 `/v1/usage/users`와 일치.

## [1.3.1] - 2026-11-27
*고객사 포털 연동 마찰 제거 · 즉시 반영되는 차단 상태 · 정규화된 단가 · 응답 속도 개선*
*Seamless customer-portal integration: immediate block visibility, canonical pricing, structured billing sync, faster reads*

### 추가 (Added)
- **차단 전파 상태**: 사용자 캡 응답(`GET /v1/caps/users`, `GET /v1/caps/users/{email}`, block/unblock)에 `enforcement_status`(`none` | `propagating` | `enforced`), `pending_blocked_services`, `pending_blocked_projects`, `projects[].enforcement_status` 추가. Enforcer Job이 IAM Deny v2를 쓰기 전에도 `blocked_services`/`blocked_projects`가 즉시 유효 값으로 반환됩니다.
  *Effective block state is returned immediately while the Enforcer Job rolls out IAM Deny v2.*
- **`billing_sync`**: `GET /v1/caps/projects`에 구조화된 결제 동기화 상태(`status`: `ok` | `disabled` | `not_configured` | `permission_required` | `error`, `message`, `billing_account`, `required_role`, `remediation`). 기존 `sync_error`는 유지.
- **`/v1/pricing` 정규 필드**: 행마다 `model`(카탈로그 정규 id), `model_ids`, `input_per_1m_tokens`, `output_per_1m_tokens`, `cached_input_per_1m_tokens`, `cache_write_per_1m_tokens`. `?model=`은 하이픈/점 표기 id와 SKU 키를 모두 허용. 기존 짧은 키는 유지.
- **OpenAPI 3.1 보강**: `POST /v1/admin/api-keys` 9개 scope 전체, `SafetyGate`, `EnforcePlan`, `EnforceResult`, `UserBlockResponse`, `UserUnblockResponse`, `PricingRow`, `BillingSync`, `ProjectSpendCapRow` 스키마, `?fresh` 파라미터.

### 변경 (Changed)
- **응답 속도**: 3개 서피스 사용량 병렬 수집 + 스탬피드 방지 TTL 캐시(`usage`, `caps_status`, 프로젝트 캡, Org Policy 원본). 모든 쓰기 작업에서 자동 무효화되며 `?fresh=true`로 우회. 실측(warm): `/v1/usage/users` 5.50s → 0.09s, `/v1/caps/users` 3.80s → 0.15s, `/v1/model-access` 1.13s → 0.07s, `/v1/caps/projects` 1.23s → 0.07s.
- **`?fresh=true`의 IAM Deny 직접 재조회**: 별도 컨테이너인 Enforcer Job이 쓴 Deny 정책을 API가 즉시 읽도록 `fresh`를 `DenyPolicyClient`까지 전달하고, 캡 변경 시 `deny_policy` 캐시를 비웁니다.
- **`scripts/deploy.sh`**: `gcloud billing accounts add-iam-policy-binding`이 IAM 정책 버전 불일치로 실패하면 Cloud Billing v1 REST `getIamPolicy`/`setIamPolicy`로 `roles/billing.costsManager`를 부여합니다.

### 테스트 (Tests)
- `tests/unit/test_seamless_customer_api.py` 추가. 오프라인 테스트 163개 통과.

### 문서 (Docs)
- `docs/model-governance.md`: 모델 접근 Org Policy의 실환경 집행 범위와 전파 시간 안내 추가(global 엔드포인트 미반영, 리전별 반영 지연, 즉시 차단에는 IAM Deny 병행 권장).

## [1.3.0] - 2026-11-26
*그룹을 일급 정책 주체로 · Gemini Platform 명칭 변경 · 문서와 다이어그램 재설계*
*Groups as first-class policy subjects · Gemini Platform naming · redesigned docs and diagrams*

### 추가 (Added)
- **서비스 계정 정책 대상(옵션)**: `SERVICE_ACCOUNT_SUBJECTS=true`(Terraform `service_account_subjects`) 시 서비스 계정에 사용량 귀속(추론 로그 principal), 캡, 규칙, IAM Deny(`principal://iam.googleapis.com/projects/-/serviceAccounts/EMAIL`) 적용. 허브 런타임/집행 SA는 항상 보호. 기본값 off.
  *Opt-in service-account subjects; hub service accounts always protected.*
- **실환경 E2E 검증 도구**: `scripts/e2e_live.sh`, `scripts/e2e_live_test.py`, `docs/live-e2e-test.md` (사용자 캡, 그룹 공유 풀, 그룹 차단에서 실제 403 및 복구 확인, 지연시간 리포트).
  *Live E2E verifier with real 403 checks and latency report.*
- **Cloud Identity API**를 허브 선택 API로 추가(그룹 동기화), 사전점검·VPC-SC 서비스 목록 반영.
- **그룹(Groups)**: 사용자와 동일한 기능(지출 캡, 차단, 모델 규칙, 예외, 사용량)을 갖는 정책 주체. 유효 멤버 = `members` + Google Group 동기화 멤버 - `excluded`. 해석 순서: 사용자 규칙 > 그룹 규칙(`priority` 낮은 순, 같으면 그룹 id) > 전역 정책 / 기본 규칙. 사용자 `allow`는 그룹 차단보다 우선. 그룹 정책은 개인 레코드에 복사되지 않고 매번 계산되므로 멤버 제거·예외·규칙 삭제가 즉시 반영되고 되돌릴 수 있습니다.
  *Groups with the same capabilities as users; resolution user > group (by priority) > global policy / default; user-level allow overrides group blocks; group policies are derived on the fly.*
- **그룹 엔드포인트**:
  - `GET /v1/groups`, `POST /v1/groups`, `GET /v1/groups/{group_id}`, `PATCH /v1/groups/{group_id}`, `DELETE /v1/groups/{group_id}`
  - `POST /v1/groups/{group_id}/members`, `POST /v1/groups/{group_id}/exclusions`, `POST /v1/groups/{group_id}/sync`
  - `POST /v1/groups/{group_id}/block`, `POST /v1/groups/{group_id}/unblock`
  - `GET /v1/groups/{group_id}/model-rules`, `PUT /v1/groups/{group_id}/model-rules`, `DELETE /v1/groups/{group_id}/model-rules`
  - `GET /v1/caps/groups`, `GET /v1/caps/groups/{group_id}`, `PUT /v1/caps/groups/{group_id}`, `DELETE /v1/caps/groups/{group_id}` (`pool`: `per_member` | `shared`, `scope`: `total` | `per_project`, `project_caps`)
  - `GET /v1/usage/groups`, `GET /v1/usage/groups/{group_id}` (그룹 사용량 집계, 멤버별 내역, 시계열)
  - `GET /v1/users/{email}/groups` (소속 그룹, 제외된 그룹, 유효 캡·차단·모델 규칙 출처, 공유 풀)
- **공유 풀 캡**: 유효 멤버 전체 사용량 합계에 하나의 캡. 개인 캡에 추가로 평가되며, 초과 시 사용자 `allow`가 없는 멤버를 모든 관리 프로젝트(프로젝트별 풀은 초과 프로젝트만)에서 정지.
- **그룹 Webhook**: `group.cap_threshold_reached`, `group.cap_exceeded`, `group.blocked`, `group.unblocked`, `group.membership_changed` (웹훅 이벤트 총 20종).
- **Google Group 동기화**: Cloud Identity API(하위 그룹 포함 `searchTransitiveMemberships`, 실패 시 직접 멤버십으로 대체), 매시 자동 + 수동 `sync`. 런타임 서비스 계정에 Groups Reader 관리자 역할 필요. 서비스 계정은 제외.
- **사용자 캡 응답 필드**: `rule_source`(`user` | `group:<id>` | `policy`), `groups`, `group_pools`, `block_source`(`manual` | `group:<id>` | `rule` | `auto_cap`). `GET /v1/caps/users` 응답에 `group_pools` 요약.
- 그룹 해제·그룹 캡 삭제·그룹 삭제 시 **그 그룹 때문에만 생긴 정지만** 해제하고 개인 차단·개인 캡 정지는 유지(`members_still_blocked`).

### 변경 (Changed)
- **BREAKING: 서비스 id `vertex_ai` -> `gemini_platform`.** 응답, 웹훅, `services`, `metered_surfaces`, `default_block_services`, `surface` 파라미터가 `gemini_platform`을 사용합니다. 이전 id `vertex_ai`(및 `vertex`, `agent_platform`)는 입력과 저장 문서에서 계속 별칭으로 허용되어 자동 변환되지만, 응답 값을 문자열로 비교하는 클라이언트는 수정이 필요합니다.
  *Surface id renamed `vertex_ai` -> `gemini_platform` (breaking for clients comparing response values); the legacy id is still accepted as an alias.*
- **제품 명칭**: Vertex AI는 Google에 의해 Gemini Enterprise Agent Platform(약칭 Gemini Platform)으로 변경되었습니다. 모든 문서와 설명이 이 명칭을 사용합니다. 실제 API 식별자(`aiplatform.googleapis.com`, `aiplatform.googleapis.com/inference_request`, `vertexai.allowedModels`, `/v1/projects/{project_id}/vertex-logging`, 설정 키 `vertex_inference_log`)는 그대로입니다.
- **`VERTEX_LOGGING_ENDPOINT`**: 추론 요청 로그 설정 API 엔드포인트 재정의(`https://host[:port]/v1beta1` 형식만 허용, 기본 `https://aiplatform.googleapis.com/v1beta1`).
- **문서·다이어그램 재설계**: README(한국어 기본, 영어판) 전면 개편, 상표 로고 없는 새 배너, 손으로 작성한 SVG 다이어그램(`architecture.svg`, `enforcement-flow.svg`, `policy-resolution.svg`, `multi-project.svg`), 그룹 문서(차단 엔진, Webhook, 모델 거버넌스, 보안, 운영 런북), 전체 엔드포인트 표. 문서에서 특정 AI 벤더 비교를 중립적인 표현으로 바꿨습니다.

### Migration
1. 포털에서 서비스 id `vertex_ai`를 비교하는 코드를 `gemini_platform`으로 바꿉니다(요청에는 당분간 `vertex_ai`도 허용).
2. Google Group 동기화를 쓰려면 허브 프로젝트에서 `cloudidentity.googleapis.com`을 활성화하고 런타임 서비스 계정에 Groups Reader 역할을 부여합니다.
3. 새 그룹 이벤트를 받으려면 기존 웹훅의 `events`에 `group.*` 이벤트를 추가하거나 새 웹훅을 등록합니다.

## [1.2.0]
*동적 모델 카탈로그 · 로그 기반 비용(공식 SKU) · Gemini Platform(구 Vertex AI) 토큰/귀속 · 멀티 프로젝트 캡*
*Dynamic model catalog · log-only cost with official SKU prices · Gemini Platform (formerly Vertex AI) tokens & attribution · multi-project caps*

### 제거 (Removed)
- **하드코딩된 모델 목록 전면 제거** — 코드·설정·문서·예제 어디에도 내장 모델 ID/시드 목록이 없습니다. 모델은 실시간 Model Garden과 로그에서만 옵니다.
  *All hardcoded model lists and seed models removed (code, config, docs, examples).*
- **Cloud Billing Export 의존성 제거** — 결제 내보내기 테이블을 읽지 않으며 설정·사전점검 항목(`bq.billing_export`)·환경변수가 없어졌습니다.
  *Cloud Billing export is no longer read or required.*

### 추가 (Added)
- **동적 모델 카탈로그**: `GET /v1/models` = 실시간 Model Garden(설정된 publisher + 로그에서 관측된 publisher, 제외된 모델은 `lifecycle.delisted_at`로 유지) ∪ 모든 서비스 로그에서 관측된 모델(`first_seen`/`last_seen`, 서비스·프로젝트·사용자 수). 필터 `source=observed|model_garden`, `used=true`. publisher는 이름 패턴으로 추측하지 않습니다.
- **신규 모델 추적 웹훅**: `model.first_seen`(로그에서 처음 사용), `model.catalog_changed`(Model Garden `added`/`delisted`). 웹훅 이벤트 총 15종.
- **`GET /v1/usage/models` 확장**: `catalog_status`(`model_garden`|`observed_only`), `group_by=traffic`, 모델별 `unattributed_requests`/`unattributed_tokens`, `by_traffic`, `cost_basis`.
- **Gemini Platform 토큰 출처**: 추론 요청 메타데이터 로그 `aiplatform.googleapis.com/inference_request`(Gemini `generateContent`/`streamGenerateContent`, 파트너 모델 `rawPredict`/`streamRawPredict`). 프로젝트별 활성화 API: `GET /v1/projects/{project_id}/vertex-logging`, `POST /v1/projects/{project_id}/vertex-logging/enable`, `POST /v1/vertex-logging/enable`(일괄, 기본 dryRun).
- **Gemini Platform 사용자 귀속**: 포털 커스텀 헤더 라벨 `x-goog-agent-platform-observability-label-user`(정확) → Data Access 감사 로그 상관(같은 프로젝트·모델·분 ±1, 비례 배분, `audit_correlated`) → 프로젝트 `unattributed`(버리지 않음). 추론 로그 미활성 시 감사 로그 요청 수(`token_sources=requests_only`). 모든 사용량 응답에 `telemetry{attribution, token_sources, unattributed_projects}`.
- **공식 SKU 단가 티어**: Cloud Billing Catalog에서 입력·출력(사고 토큰 포함)·캐시 읽기·캐시 쓰기·장문 컨텍스트·Flex/Priority/Batch 티어와 SKU 이름을 매일 동기화. Provisioned Throughput 정책(`on_demand`|`zero`). SKU 파서는 카탈로그·로그의 모델 ID로 모델 계열을 학습. `GET /v1/pricing`(SKU 단가표), 모든 응답에 `pricing_source{method, billing_export: not_used, catalog_synced_at, ...}`.
- **멀티 프로젝트 캡·차단**: `cap_scope` `total`|`per_project`(정책 및 사용자 규칙 `scope`), 사용자 `project_caps`, 정책 `project_defaults`, `metered_surfaces`. 사용자 캡 행에 `projects[]`, `status_scope`, `blocked_projects`, `over_scope`, `multi_project`. 초과한 프로젝트만 정지(`plan.suspend_projects`), IAM Deny v2 부착점별 관리, `block`/`unblock`의 `projects: [...]`. 프로젝트별 임계치 웹훅(`scope: project`, `project`). 모델 규칙 위반은 기본적으로 위반 프로젝트에서만 차단(`models.violation_block_scope: project|all`).
- **`GET /v1/users/{email}/projects`**(`include=iam`): 사용자가 사용·배정된 모든 관리 프로젝트의 사용량·비용·모델·캡 상태.
- **차지백**: (사용자, 프로젝트) 단위 정수 센트 사실값 + 프로젝트별 `unattributed` 섹션, 모든 서비스 포함.
- **설정/환경변수**: `CAP_SCOPE`, `VERTEX_USER_HEADER_LABEL`, `METERED_SURFACES`, `MODEL_VIOLATION_BLOCK_SCOPE`, `MODEL_PUBLISHERS`, `LONG_CONTEXT_THRESHOLD_TOKENS`, `PROVISIONED_THROUGHPUT_COST`; Terraform `pricing_sync_schedule`(기본 매일 03:00).
- **문서**: `docs/cost-methodology.md`(비용 산정 방식, 고객 보고용) 신규; README·아키텍처·차단 엔진·모델 거버넌스·사전점검·멀티 프로젝트·런북·웹훅 문서 갱신. Python 예제에 `pricing()`, `user_projects()`, `vertex_logging_status()`, `enable_vertex_logging()`, 프로젝트 한정 `block_user/unblock_user(projects=...)` 추가.

### 변경 (Changed)
- 비용 = 로그 토큰 수 × 공식 SKU 목록가(또는 계약 override). SKU가 없는 모델은 추측 단가로 채우지 않고 `cost_basis=unpriced`, `cost_partial=true`로 표시.
- 사전점검: `logging.vertex_inference_logging` 점검 및 `PREFLIGHT_VERTEX_LOGGING_DISABLED` 출력, 로그 싱크 필터에 `inference_request` 포함 여부 확인.

### Breaking changes
- 환경변수 **`BILLING_PROJECT_ID`, `BILLING_DATASET_ID`, `BILLING_TABLE_ID` 제거**(및 `PREFLIGHT_BILLING_*`). 설정해도 무시됩니다. `BILLING_ACCOUNT_ID`는 프로젝트 하드캡(Budget API)용으로 유지.
- **`GET /v1/models`는 더 이상 내장 시드 모델을 반환하지 않습니다.** Model Garden 조회가 실패하고 로그 관측도 없으면 목록이 비어 있을 수 있습니다(`catalog.errors` 확인, `POST /v1/models/sync`).
- **`Model.source` enum이 `model_garden` | `observed`** 로 바뀌었습니다(이전 값 사용 클라이언트는 수정 필요).
- 모델 규칙 위반 차단의 기본 범위가 **위반이 발생한 프로젝트**로 바뀌었습니다. 이전 동작(모든 프로젝트)은 `MODEL_VIOLATION_BLOCK_SCOPE=all`.
- `user.blocked` 웹훅에 `projects`(목록 또는 `"all"`), `cap.*` 웹훅에 `scope`/`project` 필드가 추가되었습니다(추가 필드 — 엄격한 스키마 검증 클라이언트는 확인 필요).

### Migration
1. 배포 환경에서 `BILLING_*` 변수(계정 ID 제외)를 삭제합니다.
2. `scripts/prepare.sh`를 다시 실행하면(기본 `ENABLE_VERTEX_INFERENCE_LOGGING=true`) 모든 프로젝트에서 Gemini Platform 추론 요청 로그가 켜집니다. 또는 `POST /v1/vertex-logging/enable {"projects":["*"],"dryRun":true}`로 확인 후 `dryRun:false`. 기존 싱크를 채택했다면 필터에 `log_id("aiplatform.googleapis.com/inference_request")`를 추가합니다.
3. 포털의 Gemini Platform 호출에 `x-goog-agent-platform-observability-label-user` 헤더를 추가합니다.
4. `POST /v1/internal/pricing/sync`를 1회 실행하고 `GET /v1/pricing`으로 단가표를 확인합니다.
5. 모델 ID를 하드코딩한 포털 코드·정책은 `GET /v1/models` 응답 또는 publisher 와일드카드(`google/*`, `<publisher>/*`)로 바꿉니다.

## [1.1.0]
*Model governance, quotas, preflight, hub-and-spoke*

### Added
- **Model governance**: `GET /v1/models`, `/v1/models/{id}`, `/v1/models/{id}/access`, `/v1/models/sync`, `/v1/usage/models`.
- **Model access policies** (Org Policy `constraints/vertexai.allowedModels`) for projects/folders/organization: get/put/delete,
  preview (impact), allow/restrict single model, bulk-apply to `projects/*`, hourly pattern reconcile, If-Match etags,
  lockout prevention, 500-value guard, operations.
- **Gemini Enterprise** app model selection (merge-safe PATCH, bulk) and **Antigravity** authorized models (read-only,
  `409 console_required` on write).
- **Per-user model rules** (default + per user): allow/deny lists, per-model RPM/TPM/daily/monthly limits; real-time and
  scheduled detection; default action `block_service` via IAM Deny v2 with `user.model_violation` webhook; auto-lift.
- **Rate limits & quotas**: Cloud Quotas + Monitoring headroom, decreases, quota increase requests submitted directly to
  Google Cloud (single/bulk, Idempotency-Key, status tracking, cancel, webhooks).
- **Environment readiness (preflight)**: CLI, installer integration and `GET/POST /v1/admin/readiness` covering project,
  APIs, organization policies, VPC Service Controls (incl. cross-perimeter), network, BigQuery/log sink adoption, audit
  logs, surfaces, IAM, IAM Deny capacity, Pub/Sub/Scheduler/Cloud Run, quotas.
- Hub-and-spoke installer & Terraform (`managed_projects`, folder/org scope, central dataset, reuse of existing datasets
  and sinks, Data Access logs, VPC egress, DRS adaptation).
- New scopes `models:read|write`, `quotas:read|write`; HTTP `PATCH`; new error codes; 7 new webhook events.
- Docs: architecture, multi-project deployment, preflight checklist, enforcement logic, model governance, webhooks,
  runbook, security; Python client example.

### Changed
- Expired blocks are restored by the next enforcement cycle; `block_source` exposed on user caps.
- OpenAPI spec is now validated (OpenAPI 3.1) and every route is covered by a test.

### Migration
- Terraform resources moved from `count` to `for_each`; see docs/multi-project-deployment.md for `terraform state mv`.

## [1.0.0]
*Initial release*
- Usage & cost per user, spend caps with IAM Deny v2 (G1–G7 gates), block/unblock, project hard caps, webhooks, audit.
