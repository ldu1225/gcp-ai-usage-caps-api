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

<p align="center"><b>한국어</b> | <a href="README.en.md">English</a></p>

# GCP AI Usage & Spend Caps API

**GCP AI Usage & Spend Caps API**는 Google Cloud의 **Antigravity**, **Gemini Platform**, **Gemini Enterprise** 사용을 **사용자 · 그룹 · 프로젝트 단위로 측정하고, 지출 한도를 걸고, 실제로 차단까지 집행하는** UI 없는(Headless) M2M 관리 API입니다. **허브(메인) 프로젝트 한 곳**에 설치하면 여러 관리 대상 프로젝트 전체를 관할하며, 이미 운영 중인 사내 AI 통합 포털은 REST 호출과 Webhook 수신만으로 Google Cloud AI를 다른 AI 서비스와 같은 방식으로 통제할 수 있습니다. 비용은 로그의 토큰 수에 공식 SKU 단가를 곱해 계산하므로 결제 데이터 접근이 필요 없고, 차단은 IAM Deny v2로 집행되어 우회할 수 없습니다.

> [!TIP]
> **처음이세요?** [빠른 시작 가이드](docs/quickstart.md)가 허브 프로젝트 고르기, 사전 준비, 설치, 그리고 내부 대시보드([`ai-control-plane`](https://github.com/ldu1225/ai-control-plane))·고객용 콘솔([`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console))·자체 포털 연결까지 순서대로 안내합니다.

> [!IMPORTANT]
> **비용 = 로그의 토큰 수 x 공식 Cloud Billing Catalog SKU 단가.** Cloud Billing Export(BigQuery 결제 내보내기)는 사용하지 않으며 필요하지도 않습니다. 금액은 목록가(또는 계약 단가) 기준 추정치이며 크레딧·약정 할인·세금은 제외됩니다. 자세한 내용은 [비용 산정 방식](docs/cost-methodology.md)을 참고하세요.

> [!TIP]
> **핵심 강점 — Gemini Platform API(`vertexai=True` / `aiplatform.googleapis.com`) 직접 호출까지 별도 프록시 없이 100% 가시화 · 사용자 귀속 · 우회 불가 차단.**
> `google-genai` SDK(`vertexai=True`), REST, 사내 AI 포털에서 **OAuth/ADC(개인 계정 · 서비스 계정)**로 호출하는 Gemini(`generateContent`/`streamGenerateContent`) 및 파트너 모델 Claude(`rawPredict`/`streamRawPredict`) 요청을 Cloud Logging 추론 로그(`inference_request`)만으로 토큰·비용 집계하고, 사용자·그룹·프로젝트 단위로 **IAM Deny v2(`HTTP 403`)** 차단까지 집행합니다. 반면 AI Studio API Key(`vertexai=False`, `generativelanguage.googleapis.com`)나 Express Mode / 표준 API Key는 IAM 개인 주체가 없어 유저별 추적·차단이 구조적으로 불가합니다 — 호출 방식별 전체 지원 표와 우회 방지 가이드는 [7. Gemini Platform API 호출 방식별 로깅 · 사용자 귀속 · 차단](#7-gemini-platform-api-호출-방식별-로깅--사용자-귀속--차단)을 확인하세요.

> [!NOTE]
> **내장 모델 목록이 없습니다.** 모델 카탈로그는 실시간 Model Garden 조회와 로그에서 실제로 관측된 모델의 합집합입니다. 이 문서의 `<model-id>`, `<publisher>/*` 같은 표기는 자리표시자이며, 실제 ID는 항상 `GET /v1/models` 응답 값을 사용하세요.

---

## 목차

1. [핵심 기능](#1-핵심-기능)
2. [아키텍처](#2-아키텍처)
3. [차단은 실제로 어떻게 동작하나](#3-차단은-실제로-어떻게-동작하나)
4. [그룹 (Groups)](#4-그룹-groups)
5. [멀티 프로젝트 사용자](#5-멀티-프로젝트-사용자)
6. [비용 산정 방식](#6-비용-산정-방식)
7. [Gemini Platform API 호출 방식별 로깅 · 사용자 귀속 · 차단](#7-gemini-platform-api-호출-방식별-로깅--사용자-귀속--차단)
8. [모델 거버넌스](#8-모델-거버넌스)
9. [Rate Limit · 쿼터](#9-rate-limit--쿼터)
10. [Webhook](#10-webhook)
11. [환경 사전점검 (Preflight)](#11-환경-사전점검-preflight)
12. [설치 (원클릭 · Terraform)](#12-설치-원클릭--terraform)
13. [API 빠른 시작 (curl · Python)](#13-api-빠른-시작-curl--python)
14. [API 엔드포인트 전체 목록](#14-api-엔드포인트-전체-목록)
15. [인증 · Scope](#15-인증--scope)
16. [기존 AI 벤더 Admin API와의 차이](#16-기존-ai-벤더-admin-api와의-차이)
17. [제약 사항](#17-제약-사항)
18. [개발 · 테스트](#18-개발--테스트)
19. [문서](#19-문서)

---

## 1. 핵심 기능

| 영역 | 제공 기능 | 고객 포털에서 얻는 것 |
|---|---|---|
| **사용량 · 비용** | 사용자 / 그룹 / 프로젝트 / 모델 / 트래픽 티어별 요청 수, 입력·출력·캐시·사고 토큰, 추정 비용, 월별 차지백, 귀속 불가분(`unattributed`) 별도 표시 | 사용자 단위 사용 리포트와 부서별 비용 배분 |
| **지출 캡** | 사용자 캡, **그룹 캡(공유 풀 / 멤버별)**, 전역 정책, 프로젝트 하드캡. 금액·토큰·요청 수, 합산 또는 프로젝트별, 기간 자동 리셋 | 예산 초과 시 자동 정지(초과한 프로젝트에서만) |
| **차단 / 해제** | IAM Deny v2 기반 사용자·그룹 차단, 서비스(`antigravity`, `gemini_platform`, `gemini_enterprise`) x 프로젝트 단위, 만료 시각 | 보안 사고 시 즉시 차단, 우회 불가 |
| **모델 거버넌스** | 동적 모델 카탈로그(Model Garden + 로그 관측), 프로젝트·폴더·조직 허용/차단(Org Policy `vertexai.allowedModels`), Gemini Enterprise 앱 모델 설정 | "이 팀은 Google 모델만" 같은 정책 |
| **사용자 · 그룹 모델 규칙** | 허용/차단 목록, 모델별 RPM·TPM·토큰·비용 한도. **기본은 알림 전용**(`MODEL_VIOLATION_ACTION=notify`) | 위반 시 Webhook. `block_service`로 명시적으로 켠 경우에만 해당 프로젝트에서 차단 |
| **Rate Limit · 쿼터** | 모델·리전별 RPM/TPM 한도·사용량·헤드룸, 하향 조정, **쿼터 상향 요청을 API로 직접 제출**하고 상태 추적 | 쿼터 부족을 포털에서 바로 처리 |
| **환경 사전점검** | VPC-SC, Org Policy, API 활성화, 기존 BigQuery·로그 싱크 재사용, Gemini Enterprise 앱 유무, IAM, Deny 용량 등 전수 검사 | 어떤 고객 환경에도 안전하게 설치 |
| **멀티 프로젝트 허브** | 허브 한 곳이 프로젝트 목록 / 폴더 / 조직 단위로 관할, 사용자-프로젝트 N:M | 중앙 운영, 프로젝트별 한도 |
| **그룹** | 사용자와 동일한 기능을 가진 정책 주체, Google Group 동기화, 예외(제외) 목록, 우선순위 | 조직도 단위 정책 |
| **Webhook** | 33종 이벤트, HMAC-SHA256 서명, 지수 백오프 재시도·서킷 브레이커·영구 DLQ 및 재전송, 4종 포맷(`generic`/`slack`/`google_chat`/`teams`), `PATCH` 시크릿 교체·`/test` | 포털·채팅 알림·장애 복구 워크플로 연동 |
| **감사** | 모든 API 호출·차단·정책 변경 감사 로그 | 컴플라이언스 증적 |

**설계 원칙**

* **허브-앤-스포크**: 메인 프로젝트 한 곳이 모든 관리 프로젝트를 관할합니다.
* **로그 기반, 결제 내보내기 불필요**: 사용량은 Cloud Logging, 단가는 공개 Cloud Billing Catalog API에서 가져옵니다.
* **하드코딩 없음**: 모델 목록·모델 계열·가격을 코드에 넣지 않고 Model Garden, 로그, SKU 카탈로그에서 학습합니다.
* **기존 인프라 존중**: 이미 있는 BigQuery 데이터셋·로그 싱크는 재사용(adopt)하고, 없는 것만 생성합니다.
* **안전 우선**: dry-run, 영향 미리보기, 잠금 방지, etag 동시성 제어, 안전 게이트 G1-G7, 변경 예산.
* **경량**: 표준 라이브러리 중심 Python, UI 없음.

## 2. 아키텍처

<p align="center"><img src="docs/assets/architecture.svg" alt="허브-앤-스포크 아키텍처: 허브 프로젝트의 Cloud Run API, 관리 프로젝트의 로그, 집계 싱크, BigQuery, Pub/Sub, IAM Deny v2" width="100%"></p>

| 구성 요소 | 위치 | 역할 |
|---|---|---|
| Cloud Run API | 허브 | REST `/v1`, 인증·Scope 검사, 사용량 조회, 정책 관리, 실시간 이벤트 수신(`/v1/internal/usage-event`) |
| Enforcer (Cloud Run Job) | 허브 | 캡 평가, 안전 게이트, IAM Deny 반영, 기간 리셋 복구, Google Group 동기화(매시) |
| Cloud Scheduler | 허브 | 5분 주기 집행 안전망, 매일 단가 동기화(OIDC) |
| Pub/Sub | 허브 | 집계 싱크에서 들어온 추론 로그를 수 초 안에 API로 push |
| BigQuery | 허브 | 관리 프로젝트 로그의 중앙 데이터셋(이력 조회) |
| Cloud Storage | 허브 | 상태 저장소(캡·그룹·규칙·감사·API 키 해시) |
| Secret Manager | 허브 | 부트스트랩 관리자 API 키 |
| 집계 로그 싱크 | 프로젝트 / 폴더 / 조직 | Antigravity, Gemini Platform(`aiplatform.googleapis.com/inference_request`, Data Access 감사 로그), Gemini Enterprise 로그를 허브로 라우팅 |
| Cloud Billing Catalog API | Google | 공식 SKU 목록가(매일). **Billing Export는 사용하지 않음** |
| IAM Deny v2 | 프로젝트 / 폴더 / 조직 | 부착점별 관리형 Deny 정책으로 차단 집행 |
| Org Policy | 프로젝트 / 폴더 / 조직 | `vertexai.allowedModels`로 모델 허용/차단 |
| Cloud Quotas API | 관리 프로젝트 | 한도 조회·하향·상향 요청 |
| Cloud Identity | Google Workspace / Cloud Identity | Google Group 멤버 동기화 |
| Webhook | 고객 포털 | HMAC-SHA256 서명된 이벤트 전달 |

세부 구성과 데이터 흐름은 [docs/architecture.md](docs/architecture.md), 멀티 프로젝트 설치는 [docs/multi-project-deployment.md](docs/multi-project-deployment.md)를 참고하세요.

## 3. 차단은 실제로 어떻게 동작하나

<p align="center"><img src="docs/assets/enforcement-flow.svg" alt="집행 흐름: 추론 로그, 감지, 가격 계산, 정책 해석, 안전 게이트, IAM Deny v2, 403, 기간 리셋 복구" width="100%"></p>

1. **로그 기반 감지**: 모든 추론 요청은 관리 프로젝트의 Cloud Logging에 기록되고, 집계 싱크가 허브의 Pub/Sub(수 초)과 BigQuery로 보냅니다. Pub/Sub이 끊겨도 Cloud Scheduler가 **5분마다** 전체를 다시 평가합니다(안전망).
2. **가격 계산**: 토큰 수 x 공식 Cloud Billing Catalog SKU 단가(입력·출력·캐시·장문·트래픽 티어별). **Cloud Billing Export는 사용하지 않습니다.**
3. **정책 해석**: 사람마다 유효 규칙을 결정합니다. 사용자 규칙 > 그룹 규칙(우선순위 순) > 전역 정책. 그룹 공유 풀은 개인 캡에 **추가로** 평가됩니다([4장](#4-그룹-groups)).
4. **안전 게이트 G1-G7**: 정책 판독 가능 여부, 판정 가능한 데이터, 텔레메트리 건전성, 변경 예산, Deny 용량, 급증 방지(Surge Guard). 하나라도 위험하면 자동 차단을 멈추거나 보류합니다.
5. **IAM Deny v2 반영**: 부착점(관리 프로젝트, 또는 폴더/조직)마다 하나의 관리형 Deny 정책에 사용자 주체를 추가합니다. 특정 프로젝트에서만 초과했으면 그 프로젝트에만 반영합니다.
6. **전파와 403**: IAM Deny는 보통 **1-2분** 안에 전파되며, 이후 요청은 해당 서비스·프로젝트에서 403을 받습니다. 이미 진행 중인 요청은 완료됩니다.
7. **알림**: 80% / 100% 도달 시 `cap.threshold_reached` / `cap.exceeded`(그룹 풀은 `group.cap_*`), 차단 시 `user.blocked` / `group.blocked` Webhook.
8. **자동 복구**: 다음 기간 리셋(일/주/월) 시 자동으로 Deny 항목을 제거하고 `user.unblocked`를 보냅니다. 수동 차단과 다른 사유의 정지는 유지됩니다.
9. **해제도 전파 시간이 있습니다**: 해제(수동 해제·그룹 해제·캡 상향) 후 실제 접근 복구까지 보통 1-2분, 최대 약 5분 걸립니다. 그동안 상태 API는 `enforcement_status: "restoring"`과 `restore_propagation.expected_effective_by` / `max_effective_by`를 반환하므로 포털은 "해제됨"이 아니라 "해제 반영 중(최대 5분)"으로 안내하세요. 레코드가 정당화하지 않는 Deny 항목(동시 실행 경합 등으로 남은 고아 항목)은 다음 집행 실행에서 모든 관리 부착점을 읽어 제거됩니다([docs/enforcement-logic.md §3.4-3.5](docs/enforcement-logic.md)).

`enforcement_mode`가 `auto`이면 즉시 정지, `manual`이면 검토 대기 목록(`plan`)과 알림만 생성합니다. 상세 규칙은 [docs/enforcement-logic.md](docs/enforcement-logic.md)를 참고하세요.

### 3.1 대규모 차단 (한 프로젝트 2,500명 초과, 1.8.0)

Google Cloud의 Deny 정책 1개는 약 500~850명에서 크기 한계에 걸리고, 리소스 1개는 모든 Deny 정책을 합쳐 2,500명까지입니다(고정 쿼터, 실측). 엔진은 이를 자동으로 처리하며 고객이 따로 설정할 것은 없습니다.

| 상황 | 엔진 동작 |
|---|---|
| 한 부착점에 수백 명 이상 | 정책을 샤드(`gcp-ai-caps-managed`, `-s1` ...)로 자동 분할. 한 사람의 규칙은 한 샤드에 모아 중복 집계를 막음 |
| 한 프로젝트에 2,500명 초과 (예: 5,000명 중 2,502명 초과) | 2,500명은 프로젝트에, 나머지는 상위 폴더 또는 조직에 넣되 `resource.matchTag('<org>/gcp-ai-caps', '<project>')` 조건을 달아 **그 프로젝트에서만** 차단. 다른 프로젝트에는 영향 없음 |
| 조직 전체 차단(`DENY_ATTACHMENT=auto`, 조직 부착)에서 2,500명 초과 | 조직에 2,500명, 나머지는 아래 폴더(프로젝트 태그 조건)와 관리 프로젝트 리소스 자체(조건 없음)에 넣어 관리 대상 프로젝트 전체에서 차단 |
| 여러 프로젝트에서 같은 사람이 넘침 | OR 조건 규칙 하나로 묶어 상위 계층 슬롯 1개만 사용 |
| 고객이 직접 만든 Deny 정책이 같은 리소스에 있음 | IAM `QUOTA_EXCEEDED` 응답의 사용량으로 학습해 용량에서 제외 |
| 정책 간 이동(넘침에서 프로젝트로 복귀 등) | 새 위치를 먼저 쓰고 이전 위치를 삭제(차단 공백 없음) |

용량은 프로젝트 2,500명에 상위 계층(폴더, 조직)마다 2,500명이 더해집니다. 조직 부착이면 조직 2,500명에 아래 계층의 가장 약한 경로(폴더마다 2,500, 프로젝트 2,500)가 더해집니다(모든 프로젝트가 폴더 아래면 7,500명, 조직 바로 아래 프로젝트가 있으면 5,000명). 이 이상은 Google Cloud 리소스 계층 자체의 한도입니다. `GET /v1/caps/policy`의 `enforcement_capacity`로 확인합니다. 조직 태그 키 `gcp-ai-caps`와 Enforcer의 태그 권한은 `--grant-org-roles` 설치가 만듭니다(Terraform 동일). 대량 변경 시 IAM 정책 API 쿼터(기본 분당 10회)는 설치기가 분당 120회로 상향 요청합니다.

## 4. 그룹 (Groups)

그룹은 **사용자와 동일한 기능**(지출 캡, 차단, 모델 규칙, 예외, 사용량 집계)을 가진 일급 정책 주체입니다. 그룹의 **유효 멤버** = 명시적 `members` + (선택) Google Group에서 동기화된 멤버 - `excluded`(예외)입니다.

<p align="center"><img src="docs/assets/policy-resolution.svg" alt="정책 해석 순서: 사용자 규칙, 우선순위 순 그룹 규칙, 전역 정책. 예외, 사용자 allow, 공유 풀" width="100%"></p>

### 4.1 동작 원칙

| 항목 | 동작 |
|---|---|
| **해석 순서** | 사용자 규칙 > 그룹 규칙(`priority`가 가장 낮은 그룹부터, 같으면 그룹 id 순) > 전역 정책 / 기본 규칙 |
| **우선순위** | `priority` 0-100000, 기본 100, **낮을수록 우선**. 여러 그룹에 속한 사람은 규칙이 있는 첫 그룹을 따릅니다 |
| **예외(제외)** | `excluded`에 있는 사람은 그 그룹의 유효 멤버에서 빠지며 그룹 정책이 적용되지 않습니다 |
| **사용자 allow** | 사용자 수준 `type=allow` 규칙은 그룹 차단과 공유 풀 정지보다 우선합니다 |
| **멤버별 캡** (`pool=per_member`, 기본) | 각 멤버가 그룹 캡을 개인 규칙처럼 상속합니다(개인 규칙이 없는 경우) |
| **공유 풀** (`pool=shared`) | 유효 멤버 전체 사용량 합계에 하나의 캡. 각자의 개인 캡에 **추가로** 평가되며, 100% 도달 시 사용자 allow가 없는 모든 멤버가 정지됩니다(`scope=per_project` 또는 `project_caps`이면 초과한 프로젝트에서만) |
| **그룹 차단** | `POST /v1/groups/{group_id}/block` - 모든 또는 선택한 관리 프로젝트, 서비스, 만료 시각 지정. 이미 개인 차단이 있는 멤버는 개인 차단이 유지됩니다 |
| **그룹 모델 규칙** | 사용자 모델 규칙과 같은 형식. 해석 순서: 사용자 > 그룹 > 기본 규칙 |
| **멤버 제거 효과** | 그룹 정책은 개인 레코드에 복사되지 않고 매번 계산됩니다. 멤버 제거·예외 추가·그룹 규칙 삭제는 **즉시 반영**되고, 그룹 때문에만 생긴 정지는 바로 풀립니다. 개인 차단·개인 캡 정지는 유지됩니다 |
| **Google Group 동기화** | Cloud Identity API로 하위 그룹까지 포함한 멤버를 매시 자동 동기화(수동: `POST /v1/groups/{group_id}/sync`). 서비스 계정은 제외됩니다 |

> [!IMPORTANT]
> Google Group 동기화를 쓰려면 허브 프로젝트에서 **Cloud Identity API**(`cloudidentity.googleapis.com`)를 활성화하고, 런타임 서비스 계정에 Google 관리 콘솔(계정 > 관리자 역할)에서 **Groups Reader** 역할을 부여해야 합니다. 실패 시 그룹의 `sync_error`에 원인이 기록됩니다.

사용자 캡 응답(`GET /v1/caps/users/{email}`)에는 `rule_source`(`user` | `group:<id>` | `policy`), `groups`, `group_pools`, `block_source`(`manual` | `group:<id>` | `rule` | `auto_cap`)가 포함되어 누가 왜 차단되었는지 바로 알 수 있습니다.

### 4.2 그룹 API 예제

```bash
# 1) 그룹 생성 (명시적 멤버 + Google Group 동기화, 우선순위 10)
curl -s -X POST "$BASE/v1/groups" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"id":"eng","name":"Engineering","priority":10,
       "members":["alice@company.com","bob@company.com"],
       "google_group":"eng-all@company.com"}'

# 2) 멤버 추가 / 제거
curl -s -X POST "$BASE/v1/groups/eng/members" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"add":["carol@company.com"],"remove":["bob@company.com"]}'

# 3) 예외(제외) 추가 - 이 사람에게는 eng 그룹 정책이 적용되지 않음
curl -s -X POST "$BASE/v1/groups/eng/exclusions" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"add":["cto@company.com"]}'

# 4-a) 그룹 공유 풀 캡: eng 전체 합산 월 $5,000
curl -s -X PUT "$BASE/v1/caps/groups/eng" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"type":"limit","pool":"shared","cost_cap":5000,"scope":"total","note":"Q4 eng budget"}'

# 4-b) 멤버별 캡: interns 그룹 멤버 1인당 월 $50, 프로젝트별 적용
curl -s -X PUT "$BASE/v1/caps/groups/interns" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"type":"limit","pool":"per_member","cost_cap":50,"scope":"per_project"}'

# 5) 그룹 캡 현황 (풀 사용량, 남은 금액, 멤버 상태)
curl -s "$BASE/v1/caps/groups" -H "Authorization: Bearer $KEY"

# 6) 그룹 차단 (team-b-prod의 Gemini Platform만, 만료 시각 지정) / 해제
curl -s -X POST "$BASE/v1/groups/interns/block" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"services":["gemini_platform"],"projects":["team-b-prod"],"reason":"보안 점검","until":"2026-12-01T00:00:00Z"}'
curl -s -X POST "$BASE/v1/groups/interns/unblock" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"reason":"점검 완료"}'

# 7) 그룹 모델 규칙: interns는 Google 모델만 허용 (위반 시 알림, MODEL_VIOLATION_ACTION=block_service면 차단 + 알림)
curl -s -X PUT "$BASE/v1/groups/interns/model-rules" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"mode":"allow_list","models":["google/*"]}'

# 8) 그룹별 사용량 (기간 지정)
curl -s "$BASE/v1/usage/groups?start=2026-11-01&end=2026-11-30" -H "Authorization: Bearer $KEY"

# 9) 한 사람이 속한 그룹과 유효 정책 출처
curl -s "$BASE/v1/users/alice%40company.com/groups" -H "Authorization: Bearer $KEY"

# 10) Google Group 즉시 동기화
curl -s -X POST "$BASE/v1/groups/eng/sync" -H "Authorization: Bearer $KEY"
```

`POST /v1/groups/{group_id}/unblock` 응답의 `members_still_blocked`에는 개인 차단 등 다른 사유로 여전히 차단된 멤버가 표시됩니다. 운영 절차는 [운영 런북](docs/operations-runbook.md), 집행 규칙은 [차단 엔진](docs/enforcement-logic.md)을 참고하세요.

## 5. 멀티 프로젝트 사용자

<p align="center"><img src="docs/assets/multi-project.svg" alt="한 사용자가 여러 프로젝트에 배정된 경우: 프로젝트별 사용량과 캡, 초과한 프로젝트만 정지" width="100%"></p>

사용량은 항상 **(사용자, 프로젝트)** 단위로 집계되며, 한 사용자가 여러 관리 프로젝트에 배정될 수 있습니다(N:M).

| 설정 | 위치 | 의미 |
|---|---|---|
| `cap_scope: total` (기본) | 정책 / 사용자·그룹 규칙 `scope` | 모든 프로젝트 합산에 캡 1개 |
| `cap_scope: per_project` | 정책 / 사용자·그룹 규칙 `scope` | 같은 캡을 프로젝트마다 따로 적용 |
| `project_caps` | 사용자·그룹 규칙 | `{project_id: {cost_cap, token_cap, request_cap}}` - 합산 캡에 추가로 평가 |
| `project_defaults` | 정책 | 모든 사용자에게 적용되는 프로젝트별 기본 캡 |
| `metered_surfaces` | 정책 | 캡 계산에 포함할 서비스(기본 3개 모두) |

특정 프로젝트에서만 캡을 넘으면 **그 프로젝트에서만** 정지됩니다(`plan.suspend_projects`). 합산 캡 초과, 전역 차단, 합산 공유 풀 초과는 모든 관리 프로젝트에 적용됩니다.

```bash
# 정책: 모든 사용자에게 월 $100 캡을 프로젝트마다 적용, team-b-prod 기본 캡은 $30
curl -s -X PUT "$BASE/v1/caps/policy" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"cost_cap":100,"period":"monthly","enforcement_mode":"auto","cap_scope":"per_project",
       "project_defaults":{"team-b-prod":{"cost_cap":30}}}'

# 사용자 규칙: 합산 $200 + 프로젝트별 상한
curl -s -X PUT "$BASE/v1/caps/users/alice%40company.com" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"type":"limit","cost_cap":200,"scope":"total",
       "project_caps":{"team-a-prod":{"cost_cap":150},"team-b-prod":{"cost_cap":50}}}'

# 사용자가 일하는 모든 프로젝트 (사용량, 비용, 모델, 프로젝트별 캡 상태, 직접 IAM 바인딩)
curl -s "$BASE/v1/users/alice%40company.com/projects?start=2026-11-01&end=2026-11-30&include=iam" -H "Authorization: Bearer $KEY"
```

자세한 내용은 [docs/multi-project-deployment.md](docs/multi-project-deployment.md)를 참고하세요.

## 6. 비용 산정 방식

**비용 = 로그의 토큰 수 x 공식 Cloud Billing Catalog SKU 단가**(또는 계약 단가 override).

| SKU 차원 | 적용 토큰 | 비고 |
|---|---|---|
| 입력 | 입력 - 캐시 읽기 - 캐시 쓰기 | 도구 사용 프롬프트 포함 |
| 출력 | 출력 + 사고(thinking) 토큰 | 사고 토큰은 출력 단가 |
| 캐시 읽기 | 컨텍스트 캐시 적중 토큰 | SKU가 없으면 입력 단가(보수적) |
| 캐시 쓰기 | 파트너 모델 프롬프트 캐시 생성 토큰 | SKU가 없으면 입력 단가 |
| 장문 컨텍스트 | 프롬프트가 임계값(기본 200,000) 초과인 요청 | `LONG_CONTEXT_THRESHOLD_TOKENS` |
| Flex / Priority / Batch | 로그 `trafficType`이 해당 티어인 요청 | 티어 SKU가 없으면 표준 단가 |
| 오디오 · 이미지 · 영상 | Gemini Platform `usageMetadata`의 모달리티별 토큰 | `Audio Input`, `Image Output` 등 해당 SKU. Gemini-TTS는 Cloud Text-to-Speech SKU |
| Provisioned Throughput | PT로 처리된 요청 | `on_demand`(기본) 또는 `zero` |

* 모든 사용량 응답에 `pricing_source`(`method=log_token_counts_x_official_sku_prices`, `billing_export=not_used`, 동기화 시각)가 포함됩니다. `GET /v1/pricing`은 모델별 단가와 **SKU 리소스 이름**을 보여 줍니다.
* Gemini Enterprise는 좌석 과금 제품이므로 요청 수만 집계합니다(`cost_basis=license`).
* SKU가 없는 모델은 추측 단가를 쓰지 않고 `cost_basis=unpriced`, `cost_partial=true`로 표시합니다.

수식, 환율, 계산 예시는 [docs/cost-methodology.md](docs/cost-methodology.md)를 참고하세요.

### 6.1 원장형 수집: `/v1/usage/facts` · `/v1/usage/exports` (v1.4.0)

사용자별 비용·사용량을 주기적으로 적재하는 수집기(Airflow 등)를 위한 엔드포인트입니다. 출처·귀속·단가 계산은 `/v1/usage/users`와 같고, 같은 기간의 합계가 정확히 일치합니다.

| 항목 | 내용 |
|---|---|
| 버킷 | `granularity=hour` (최대 31일), `day` (최대 400일), 또는 `month` (최대 732일), UTC. `start_time`/`end_time`(RFC 3339) 또는 `start`/`end`(날짜). 경량 월 목록은 `GET /v1/usage/months` 사용 |
| 차원 (`group_by`, 복수 지정) | `user`, `surface`, `project`, `model`, `location`, `client`, `app`, `agent`, `traffic`, `reasoning_level` (기본 `user,surface,project,model`) |
| 멱등 키 | `fact_id` = (granularity, 버킷, 차원 값)의 결정적 해시. 수집기는 `fact_id`로 upsert만 하면 재집계(정정)된 값이 덮어써집니다. 값이 바뀌면 `revision`도 바뀝니다 |
| 토큰 | `requests`, `input_tokens`, `uncached_input_tokens`, `cached_tokens`, `cache_write_tokens`(+`_5m`/`_1h`), `output_tokens`, `thoughts_tokens`, `total_tokens`, `long_context_*`, `by_modality{text,image,audio,video,document}`, `by_traffic` |
| 비용 | `list_cost`(정가 또는 계약가 x 토큰, 오디오·이미지·영상 토큰은 해당 모달리티 SKU), `currency`, `cost_basis`, `billing[]` = SKU 라인 `{sku_id, tier, component, quantity{value, unit:"tokens"}, unit_price_per_1m, cost}` (`include=none`으로 생략) |
| 기타 | `principal_type`, `attribution`, `sessions`(Antigravity 대화 수), `latency_ms_avg`(Gemini Platform), `client_versions`, `agent_names` |
| 신선도 | 응답에 `data_refreshed_at`(로그를 읽은 시각), `data_complete_through`(로그 전달 지연 약 15분을 감안한 확정 시각). 기존 사용량 응답의 `telemetry`에도 추가 |

파일 방식이 편하면 `GET /v1/usage/exports?after=2026-11-21&before=2026-11-28`로 UTC 일자별 파일 목록을 받고, `GET /v1/usage/exports/usage-facts-hourly-2026-11-27/download`로 JSONL(한 줄 = 시간 단위 fact, 모든 차원)을 내려받습니다. 당일 파일은 `status=partial`이며, 다시 받아 `fact_id`로 덮어쓰면 됩니다.

```bash
curl -s -H "Authorization: Bearer $KEY" \
  "$API/v1/usage/facts?granularity=hour&start_time=2026-11-27T00:00:00Z&end_time=2026-11-28T00:00:00Z&group_by=user,model,location&limit=1000"
```

차원별 출처: `location` = `resource.labels.location`, `client` = Antigravity `labels.client_name`, `app` = Gemini Platform 요청 라벨 `labels.app` 또는 Gemini Enterprise 앱(engine) id, `agent` = Gemini Enterprise `agentInfo.agent`, `reasoning_level` = Antigravity `experience` 접미사, 모달리티 = Gemini Platform `usageMetadata.*TokensDetails`. 로그에 없는 값(웹 검색 횟수, Gemini Enterprise 토큰, 표시 이름)은 제공하지 않습니다.

## 7. Gemini Platform API 호출 방식별 로깅 · 사용자 귀속 · 차단

별도의 사내 LLM 프록시/게이트웨이를 구축하지 않아도, 개발자·앱·포털이 **`vertexai=True` (`aiplatform.googleapis.com`) + OAuth/IAM(ADC)**으로 직접 호출하는 Gemini Platform 트래픽 전체를 **추론 요청 메타데이터 로그**(`aiplatform.googleapis.com/inference_request`)로 집계하고 **IAM Deny v2(`aiplatform.googleapis.com/endpoints.predict`)**로 `HTTP 403` 차단할 수 있습니다.

### 7.1 호출 방식별 지원 매트릭스 (`vertexai=True` vs API Key vs AI Studio)

| 호출 방식 | 엔드포인트 | 토큰·비용 로깅 | 사용자별 귀속 | 사용자별 차단 (IAM Deny) | 프로젝트 월간 하드캡 |
|---|---|---|---|---|---|
| **1. `vertexai=True` + 개인 Google 계정 (OAuth/ADC)** | `aiplatform.googleapis.com` | **O** (`inference_request`) | **O** (`--enable-data-access-logs` 상관 또는 헤더 라벨) | **O** (해당 유저만 `403`) | **O** (`403`) |
| **2. `vertexai=True` + 워크로드별 서비스 계정 (SA/ADC)** | `aiplatform.googleapis.com` | **O** (`inference_request`) | **O** (`SERVICE_ACCOUNT_SUBJECTS=true` 시 SA 단위 `log_identity`) | **O** (해당 SA만 `403`) | **O** (`403`) |
| **3. `vertexai=True` + 사내 포털 공유 SA 1개** | `aiplatform.googleapis.com` | **O** (`inference_request`) | **O** (`x-goog-agent-platform-observability-label-user` 헤더 전송 시 `header_label` 100% 정확) | **△** (IAM은 SA만 보이므로 `user.suspended` Webhook / `GET /v1/users/{email}`로 포털에서 개인 차단) | **O** (`403`) |
| **4. `vertexai=True` + 표준 GCP 프로젝트 API Key** | `aiplatform.googleapis.com` | **O** (프로젝트 합계 집계) | **X** (GCP 공식 동작상 `DATA_READ` 감사 로그에도 바인딩된 단일 SA 1개로만 기록됨) | **X** (개인 IAM 주체 없음 — 바인딩된 SA 전체 또는 프로젝트 전체만 차단 가능) | **O** (`403`) |
| **5. `vertexai=True` + Express Mode API Key** (`@gmail.com` 전용) | `aiplatform.googleapis.com` (projectless) | **X** (프로젝트 없는 엔드포인트) | **X** (`DATA_READ` 감사 로그 미생성) | **X** | **X** |
| **6. `vertexai=False` + AI Studio API Key (`AIza...`)** | `generativelanguage.googleapis.com` | **X** (별도 서비스) | **X** (IAM 미경유) | **X** | **X** |

> **왜 API Key는 사용자별 추적·차단이 안 되나요?**
> - **AI Studio 키 (`vertexai=False`)**는 `aiplatform.googleapis.com`이 아닌 `generativelanguage.googleapis.com`으로 호출되며 IAM 주체를 타지 않습니다.
> - **표준 GCP 프로젝트 API Key (`vertexai=True, api_key=...`)**는 Google Cloud 정책상 모든 요청이 미리 바인딩된 단일 서비스 계정 1개로만 인증·기록되어, 어느 직원이 썼는지 구분하거나 특정 직원만 IAM Deny로 막을 수 없습니다. (Google Cloud 공식 문서도 프로덕션 및 호출자별 감사에는 API Key 대신 **ADC/IAM**을 권장합니다.)
> - **Express Mode API Key**는 개인 `@gmail.com` 전용의 프로젝트 없는 엔드포인트로, 고객 Cloud Logging에 감사 로그 자체가 생성되지 않습니다.

### 7.2 사용자 귀속 우선순위 및 추론 로그 활성화

`aiplatform.googleapis.com/inference_request`는 프로젝트마다 활성화해야 하며(`prepare.sh` 기본 활성화), 호출 주체에 따라 다음 순서로 실제 사용자 또는 서비스 계정에 귀속합니다.

| 순서 | 방법 | 정확도 | `telemetry.attribution` 키 |
|---|---|---|---|
| 1 | 요청 헤더 `x-goog-agent-platform-observability-label-user: <이메일 또는 uid>` | 정확 (실시간) | `header_label` |
| 2 | `SERVICE_ACCOUNT_SUBJECTS=true`일 때 로그 `principal` 서비스 계정 | 정확 | `log_identity` |
| 3 | Data Access 감사 로그(`--enable-data-access-logs`) 상관(같은 프로젝트·모델·분 단위, 요청 수 비례 배분) | 근사 | `audit_correlated` |
| 4 | 모두 불가하면 프로젝트 단위 `unattributed`로 보존(버리지 않으며 **프로젝트 월간 캡에는 전부 합산**) | 프로젝트 합계 정확 | `unattributed` |

Antigravity 로그는 사용자 ID를 직접 담고 있으므로 항상 `log_identity`로 집계됩니다.

```bash
# 추론 요청 로그 상태 / 단일 프로젝트 활성화 / 전체 일괄 활성화(기본 dryRun=true)
curl -s "$BASE/v1/projects/team-a-prod/vertex-logging" -H "Authorization: Bearer $ADMIN"
curl -s -X POST "$BASE/v1/projects/team-a-prod/vertex-logging/enable" -H "Authorization: Bearer $ADMIN" \
  -H "Content-Type: application/json" -d '{"dryRun":false}'
curl -s -X POST "$BASE/v1/vertex-logging/enable" -H "Authorization: Bearer $ADMIN" \
  -H "Content-Type: application/json" -d '{"projects":["*"],"dryRun":false}'
```

### 7.3 `google-genai` SDK (`vertexai=True`) 및 REST 호출 예시

**1) `google-genai` Python SDK (권장 — `vertexai=True` + ADC, 클라이언트 재생성 없이 요청별 헤더 전달)**

```python
from google import genai
from google.genai import types

# OAuth/ADC(개발자 개인 계정 또는 서비스 계정)로 Gemini Platform 직접 호출
client = genai.Client(vertexai=True, project="team-a-prod", location="global")

def generate(user_email: str, prompt: str) -> str:
    resp = client.models.generate_content(
        model="<model-id>",  # GET /v1/models 응답에서 선택
        contents=prompt,
        config=types.GenerateContentConfig(
            http_options=types.HttpOptions(
                # 사내 포털(공유 SA) 로그인 사용자 — Caps API가 토큰·비용을 실시간 100% 정확 귀속
                headers={"x-goog-agent-platform-observability-label-user": user_email},
            ),
        ),
    )
    return resp.text
```

**2) REST 직접 호출 (Gemini `generateContent` / Claude 파트너 모델 `rawPredict`)**

```python
import google.auth, google.auth.transport.requests, requests

PROJECT, LOCATION = "team-a-prod", "global"
MODEL_ID = "<model-id>"                      # GET /v1/models 응답에서 선택
creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
creds.refresh(google.auth.transport.requests.Request())

def generate(user_email: str, prompt: str) -> dict:
    url = (f"https://aiplatform.googleapis.com/v1/projects/{PROJECT}/locations/{LOCATION}"
           f"/publishers/google/models/{MODEL_ID}:generateContent")
    headers = {
        "Authorization": f"Bearer {creds.token}",
        # 포털 로그인 사용자: Caps API가 이 값으로 토큰과 비용을 정확히 귀속합니다.
        "x-goog-agent-platform-observability-label-user": user_email,
    }
    body = {"contents": [{"role": "user", "parts": [{"text": prompt}]}]}
    return requests.post(url, headers=headers, json=body, timeout=60).json()

# 파트너 모델(rawPredict / streamRawPredict) 호출에도 같은 헤더를 붙이면 됩니다.
```

헤더 접미사는 `VERTEX_USER_HEADER_LABEL`(기본 `user`)로 바꿀 수 있고, 로그 설정 API 엔드포인트는 `VERTEX_LOGGING_ENDPOINT`로 재정의할 수 있습니다. 서비스 id는 `gemini_platform`이며, 이전 id `vertex_ai`도 별칭으로 계속 허용됩니다.

### 7.4 공유 SA 포털 개인 차단 & 기업 우회 방지 가이드

* **개인 Google 계정 ADC 호출 (개발자 로컬·노트북·CLI)**: 포털이나 게이트웨이 없이도 한도 초과 시 IAM Deny v2가 **해당 직원 계정만 `HTTP 403`으로 직접 차단**합니다.
* **사내 포털(공유 SA 1개) 호출**: 포털이 `x-goog-agent-platform-observability-label-user` 헤더만 보내면 Caps API가 직원별 비용 계산·한도 판정·`user.suspended` Webhook 발송까지 수행합니다. IAM은 백엔드 SA만 식별하므로, 포털이 Webhook을 수신하거나 `GET /v1/users/{email}` 상태를 확인해 해당 직원 요청만 거절하면 개인별 차단까지 완성됩니다(프로젝트 전체 월간 하드캡은 별도로 IAM Deny v2가 직접 `403` 차단).
* **AI Studio / API Key 우회 방지 (엔터프라이즈 권장)**: 직원이 AI Studio(`generativelanguage.googleapis.com`)나 API Key로 거버넌스를 우회하지 못하도록 조직 정책 **`constraints/gcp.restrictServiceUsage`**로 관리 프로젝트에서 `generativelanguage.googleapis.com`(및 불필요한 `apikeys.googleapis.com`)을 차단하고 **`aiplatform.googleapis.com` + OAuth/ADC**만 허용하면 회사의 호출이 이 API가 다루는 경로로 모입니다. 그 경로에서 측정하고 막을 수 있는 범위는 7.6에 있습니다.

### 7.5 GCP 추론 로그(`inference_request`) 지원 메서드 범위

* **토큰·비용 정밀 집계 지원**: Gemini `generateContent` / `streamGenerateContent` (이미지 출력 포함), Anthropic Claude `rawPredict` / `streamRawPredict` (On-Demand, Flex, Priority, Provisioned Throughput 모두 지원).
* **GCP 자체 미기록 메서드**: OpenAI 호환 `chatCompletions`, `embedContent`, `predict`(Imagen 등), 파인튜닝 모델, 커스텀 컨테이너는 Google Cloud가 `inference_request` 로그를 생성하지 않습니다(Data Access 감사 로그를 켜면 요청 수를 `requests_only`로 추적). 배치 예측은 두 로그 어디에도 남지 않습니다.

### 7.6 측정하는 것과 막을 수 있는 것

| 호출 | 금액 측정 | 차단 |
|---|---|---|
| Gemini `generateContent`, 스트리밍 | 됨 | 됨 |
| OpenAI 호환 채팅, 임베딩 `predict` | 안 됨. 건수만 `unmetered_requests`로 표시 | 됨 |
| 배치 예측 | 안 됨 | `block_batch_prediction`을 켰을 때만 |
| 캐시 콘텐츠 생성, 튜닝 작업 생성, 평가 | 안 됨 | 안 됨 |

차단된 사람도 Token Creator 권한을 가진 서비스 계정을 통해서는 계속 호출할 수 있고, 그 사용량은 서비스 계정에 기록됩니다. 전체 표와 Agent Engine 동작은 [docs/service-accounts.md](docs/service-accounts.md)에 있습니다.

## 8. 모델 거버넌스

| 계층 | 수단 | API |
|---|---|---|
| 카탈로그 | 실시간 Model Garden + 로그에서 관측된 모델, `model.first_seen` / `model.catalog_changed` Webhook | `/v1/models` |
| 프로젝트 · 폴더 · 조직 (Gemini Platform) | Org Policy `vertexai.allowedModels`(패턴을 실시간 카탈로그로 확장, 500값 검사, 매시 재확장) | `/v1/model-access/...` |
| Gemini Enterprise 앱 | 앱별 모델 설정 병합 PATCH(앱이 없으면 `not_applicable`) | `/v1/gemini-enterprise/apps/...` |
| Antigravity | 허용 모델 조회(쓰기는 Console 전용, `409 console_required`) | `/v1/antigravity/models` |
| **사용자 · 그룹** | 허용/차단 목록 + 모델별 RPM·TPM·일/월 토큰·비용 한도. 위반 시 **Webhook 알림**(기본). `MODEL_VIOLATION_ACTION=block_service`면 해당 프로젝트에서 서비스 차단 + Webhook | `/v1/model-rules/...`, `/v1/users/{email}/model-rules`, `/v1/groups/{group_id}/model-rules` |

모델 규칙 해석 순서는 **사용자 > 그룹(우선순위 순) > 기본 규칙**입니다. publisher는 이름으로 추측하지 않으며, 정책에는 `<publisher>/<model-id>` 또는 `<publisher>/*` 형식을 사용합니다. 자세한 내용은 [docs/model-governance.md](docs/model-governance.md)를 참고하세요.

> **파트너 모델(Anthropic Claude 등) 최초 활성화 안내**: Cloud Billing Catalog 공식 SKU 동기화(`/v1/pricing`)와 로그 기반 집계·차단은 별도 승인 없이 자동 동작합니다. 다만 신규 GCP 프로젝트에서 `claude-opus-5-5` 같은 서드파티 파트너 모델을 **처음 추론 호출**하려면 프로젝트 관리자가 Google Cloud 콘솔 **Gemini Platform → Model Garden**에서 해당 모델의 **Enable / Request Access**(약관 동의)를 프로젝트별 최초 1회 완료해야 합니다(미동의 시 추론 API가 `HTTP 404` 반환).

## 9. Rate Limit · 쿼터

* 모든 관리 프로젝트의 생성형 AI 쿼터(모델·리전 차원)와 24시간 피크 사용량·헤드룸을 조회합니다.
* 하향(캡)은 즉시 적용합니다(피크 미만이면 `force` 필요).
* 상향은 **API로 바로 Google Cloud에 제출**합니다. 단일/다수 프로젝트, `Idempotency-Key`, 상태(`pending`, `approved`, `partially_approved`, `denied`) 추적, 취소, Webhook을 지원합니다.
* 사용자별 RPM/TPM 한도(`/v1/rate-limits/users/{email}`)는 로그 기반으로 감지해 차단합니다.

### 9.1 Gemini Enterprise WTU 풀 · 리셋 시점 · 사용자 쿼터 현황

Antigravity(Gemini Enterprise AI 개발자 도구)는 프로젝트·에디션·로케이션별 **주간 WTU(Weighted Token Unit) 풀**을
소진하며, 풀은 첫 요청 시점부터 7일 슬라이딩 윈도로 리필됩니다(`reset = window_start_time + 7일`).

| 기능 | 엔드포인트 / 설정 | 설명 |
|---|---|---|
| 풀 현황 | `GET /v1/wtu/pools`, `GET /v1/wtu/pools/{project_id}` | Cloud Monitoring `discoveryengine.googleapis.com/quota/ratev2/agentic_wtu_tier_*`(`net_usage`·`limit`·`exceeded`)를 읽어, 겹쳐 있는 모든 활성 쿼터 윈도를 합산한 사용량·한도·사용률·라이선스 티어(Plus/Standard)·**다음 리필 시각과 리필 일정**(`refill_schedule`)을 반환. `?as_of=`로 과거 시점 조회 |
| 소진 예측 | 위 응답의 `burn_rate_wtu_per_hour`, `projected_exhaustion_at`, `at_risk` | 현재 윈도 샘플로 소진 속도를 계산해 **리셋 전에 풀이 바닥나는지** 예측 |
| 사용자별 WTU | `?include=users` | Google이 per-user WTU 지표(`pppu`/`ppu`, 단일 사용자 Nx 상한)를 게시하면 사용자별 윈도·사용률 |
| 리셋 시각 보존 | `wtu_state` 문서 | Monitoring 장애·유휴 풀에서도 마지막 윈도를 저장·7일 단위로 외삽(`clock_source=last_known/extrapolated`) |
| 리셋 기준 윈도 | `next_reset`·`window_start` | 풀에는 주 윈도와 별도로 사용량이 극히 작은 보조 윈도가 함께 게시됩니다. 리셋 시각은 **실제 사용량이 쌓인 주 윈도**만 따르고, 주 윈도가 끝난 뒤 새 주 윈도가 시작될 때만 옮겨집니다(그 전까지는 7일 단위로 이어짐). 기준 풀(`clock_anchor`)도 실사용 풀이 바뀔 때 다음 주기부터만 바뀝니다. 개별 리필은 모두 `refill_schedule`에 남습니다 |
| 풀 동기화 캡 | `PUT /v1/caps/policy {"period":"wtu_cycle"}` | 모든 사용자 한도를 **앵커 프로젝트 풀 리셋과 동시에** 초기화(사용자마다 리필 시각이 달라지는 문제 제거). 정지된 사용자는 리셋 후 다음 집행 사이클에서 자동 복구. 풀 시각을 모르면 달력 주간으로 폴백 |
| 사용자 셀프 서비스 | `GET /v1/users/{email}/quota-status` | 개인 한도·WTU 풀·개인 WTU·리셋 시각·소진 예측을 한 번에, `limiting_factor`, 경고 단계(`ok/warning/critical/exhausted`, 기본 75/90%), 팁, 차단 시 원인·복구 시각·담당 연락처 |
| 알림 | `wtu.pool_threshold_reached`, `wtu.pool_exhaustion_forecast`, `wtu.pool_reset` | Enforcer Job 거버넌스 사이클(5분)과 `POST /v1/wtu/check`에서 윈도당 1회 발송 |

```bash
# 풀 리셋에 맞춘 주간 1인 $15 한도 (Plus 풀 기준)
curl -s -X PUT "$BASE/v1/caps/policy" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"period":"wtu_cycle","wtu_edition":"plus","cost_cap":15,"enforcement_mode":"auto"}'

# 개발자 위젯용 셀프 서비스 상태
curl -s "$BASE/v1/users/alice%40company.com/quota-status" -H "Authorization: Bearer $KEY"
```

> [!NOTE]
> 필요 권한은 기존과 같습니다(`roles/monitoring.viewer`, 설치 스크립트가 이미 부여). 설정은 `config.yaml`의 `wtu:`
> 섹션(`pool_thresholds`, `user_warning_thresholds`, `support_contact` 등)에서 조정합니다.

## 10. Webhook

HMAC-SHA256 서명(`X-Signature-256`, `X-Webhook-Timestamp`), 이벤트별 중복 방지, **33종 이벤트**, 4종 페이로드 포맷(`generic`, `slack`, `google_chat`, `teams` — 호스트 자동 감지 포함), 일시 오류(`429`/`5xx`/네트워크) 시 **지수 백오프 재시도** 및 배치 **서킷 브레이커**, 실패한 주요 단발 이벤트의 **영구 GCS DLQ 조회·재전송**(`GET /v1/admin/webhooks/dlq`, `POST /v1/admin/webhooks/dlq/replay`), **`PATCH /v1/admin/webhooks/{webhook_id}`** 서명 시크릿 교체(`rotate_secret: true`), **`POST /v1/admin/webhooks/{webhook_id}/test`** 테스트 핑을 지원합니다:

| 분류 | 이벤트 (총 33종) |
|---|---|
| 캡 (5) | `cap.threshold_reached`, `cap.exceeded`, `project_cap.threshold_reached`, `project_cap.enforced`, `project_cap.lifted` |
| 사용자 (4) | `user.blocked`, `user.unblocked`, `user.model_violation`, `usage.unmetered_requests` |
| 한도 증액 요청 (3) | `cap_request.created`, `cap_request.decided`, `cap_request.restored` |
| 서비스 계정 보호 (2) | `protected_service_account.registered`, `protected_service_account.removed` |
| 그룹 (5) | `group.cap_threshold_reached`, `group.cap_exceeded`, `group.blocked`, `group.unblocked`, `group.membership_changed` |
| 모델 (4) | `model.access_changed`, `model.lifecycle_notice`, `model.first_seen`, `model.catalog_changed` |
| 쿼터 (3) | `rate_limit.threshold_reached`, `quota_request.created`, `quota_request.updated` |
| WTU 풀 (3) | `wtu.pool_threshold_reached`, `wtu.pool_exhaustion_forecast`, `wtu.pool_reset` |
| 집행 · 환경 (4) | `enforcement.external_change`, `enforcement.gate_triggered`, `enforcement.failed`, `readiness.degraded` |

페이로드, 재시도/DLQ 운영, 포맷 및 서명 검증 방법은 [docs/webhooks.md](docs/webhooks.md)를 참고하세요.

## 11. 환경 사전점검 (Preflight)

고객 환경은 제각각입니다. BigQuery가 이미 있을 수도, Gemini Enterprise 앱이 없을 수도, VPC-SC 경계 안일 수도 있습니다. 설치 스크립트는 **아무것도 만들기 전에** 전수 검사를 하고, 가능한 것은 자동으로 적응하며, 불가능한 것은 수정 명령어를 출력하고 멈춥니다.

> 조직 정책·VPC-SC·권한 분리·사내망 제약이 있는 환경이라면 설치 전에 **[설치 전 환경 요구사항 및 제약 환경 가이드](docs/install-environment-guide.md)** 를 먼저 보세요: 실행 환경 요구사항, 필요한 최소 권한 표, 조직 정책별 대응, 오프라인/사내망 설치 절차(릴리스 tarball + 체크섬), 보안팀 사전 승인용 요약, 지원하지 않는 환경. 조회하지 못한 조건은 통과가 아니라 `[확인 불가]` 로 표시됩니다.

| 카테고리 | 주요 점검 |
|---|---|
| project | 프로젝트 존재/상태, 조직·폴더 계층, 결제 연결 |
| apis | 허브/스포크별 필수·선택 API 활성화(Cloud Identity API 포함), 비활성 시 영향 기능 |
| orgpolicy | 리소스 위치, 도메인 제한 공유, Cloud Run ingress / VPC egress, CMEK 강제, 커스텀 제약, `vertexai.allowedModels` 현황 |
| vpcsc | 프로젝트 경계, dry-run 경계, 허브-스포크 경계 불일치(ingress/egress 규칙 제시), 관측된 VPC-SC 거부 |
| network | Private Google Access, Cloud NAT(Webhook 송신), restricted.googleapis.com DNS |
| bigquery | 데이터셋 존재·위치, **기존 AI 로그 테이블 재사용 권고**, 최신성 |
| logging | 프로젝트/폴더/조직 싱크(**기존 싱크 재사용**), writer 권한, Data Access 감사 로그, Gemini Platform 추론 요청 로그 활성 여부 |
| surfaces | Gemini Platform 모델 접근, **Gemini Enterprise 앱 유무**, Antigravity 설정·로그 |
| iam | 런타임 / Enforcer / 배포자 권한(누락 시 최소 역할과 명령어) |
| enforcement | 기존 IAM Deny 정책 수·용량·충돌, Pub/Sub·Scheduler·Cloud Run 상태 |
| quotas | Cloud Quotas API, 쿼터 요청 연락처 |

```bash
# 설치 없이 점검만 (아무것도 생성하지 않음)
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --preflight-only --project HUB_PROJECT --managed-projects TEAM_A,TEAM_B

# 운영 중 점검
curl -s "$BASE/v1/admin/readiness?refresh=true" -H "Authorization: Bearer $ADMIN"
```

설치 명령은 끝날 때마다(성공, 사전 점검 차단, 중간 오류 모두) 실행한 디렉터리에 **`install-report-YYYYMMDD-HHMM.md`** 를 남깁니다: 상태([정상] 완료 / [주의] 완료(경고 n) / [차단] 중단(조치 필요 n)), 자동으로 처리한 것, 막힌 항목별 원인·영향·담당자(설치자·프로젝트 소유자·조직 정책 관리자·보안(VPC-SC)·네트워크·결제 관리자)·정확한 조치 명령·확인 방법, **담당자별 요청 메일 초안**, 그대로 복사하는 재실행 명령(비밀값 `****`), 어디까지 만들었는지(`scripts/teardown.sh`). `--preflight-only` 도 같은 리포트를 만들며(종료 코드 0 준비 완료, 1 경고, 2 차단, 3 실행 불가), 설치 스크립트가 직접 고치는 항목(API 활성화, 싱크, 권한 부여)은 차단이 아니라 "자동 처리 예정"으로 분류합니다. `--report-format json`, `--lang en` 을 지원하고 `INSTALL_GUIDE=0` 으로 끌 수 있습니다.

전체 항목은 [docs/preflight-checklist.md](docs/preflight-checklist.md)를 참고하세요.

## 12. 설치 (원클릭 · Terraform)

### 12.1 원클릭 (Cloud Shell 권장)

```bash
# 허브가 여러 프로젝트를 관할 (중앙 BigQuery, 실시간 Pub/Sub, 조직 역할, Data Access 로그)
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --project HUB_PROJECT \
  --managed-projects TEAM_A_PROJECT,TEAM_B_PROJECT \
  --org-id 123456789012 --grant-org-roles \
  --enable-data-access-logs \
  --quota-contact-email cloud-admin@company.com

# 폴더 아래 모든 프로젝트 관할 (집계 싱크)
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) \
  --project HUB_PROJECT --scope-type folder --scope-ids 987654321 --aggregated-sink --grant-org-roles

# 기존 BigQuery 데이터셋 / 싱크 재사용
... --reuse-dataset LOGGING_PROJECT:existing_ai_logs --reuse-sinks
```

설치 순서: **1. Preflight**, **2. prepare**(API, 데이터셋, 싱크, 감사 로그, 허브·스포크 `aiplatform.googleapis.com` 자동 활성화(무료) 및 Gemini Platform 추론 요청 로그 활성화), **3. deploy**(서비스 계정, Cloud Run, Job, Pub/Sub, Scheduler, Secret). 완료 시 API URL과 부트스트랩 관리자 키(Secret Manager 저장)를 출력합니다. 추론 요청 로그(및 스포크 `aiplatform.googleapis.com` 자동 활성화)는 `--skip-vertex-logging` / `--no-vertex-inference-logging`으로 생략할 수 있으며, 권한 부족 등으로 실패하거나 나중에 `aiplatform.googleapis.com`을 수동으로 켠 경우 설치 명령을 다시 실행(또는 `POST /v1/projects/{project}/vertex-logging/enable` 호출)하세요.

```bash
# 가장 단순한 설치: 프로젝트 하나 (새로 만든 빈 프로젝트도 그대로 됩니다. 결제 계정만 연결되어 있으면 됩니다)
# --grant-org-roles: IAM Deny 차단(403)·모델 조직 정책에 필요한 조직 역할까지 부여 (조직 관리자 권한 필요).
# 빼고 설치하면 사용량·비용·캡·알림은 동작하지만 차단은 비활성이며, 완료 화면에 조직 관리자용 명령이 출력됩니다.
bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/main/scripts/install.sh) --project HUB_PROJECT --grant-org-roles

# 관리자 키는 언제든 다시 꺼낼 수 있습니다 (재설치·중단 후에도 Secret Manager에 남아 있음)
ADMIN=$(gcloud secrets versions access latest --secret=gcp-ai-usage-caps-api-bootstrap-key --project=HUB_PROJECT)
curl -s "$BASE/v1/admin/readiness" -H "Authorization: Bearer $ADMIN"
```

- **빈 프로젝트**: API가 하나도 켜져 있지 않아도 됩니다. 설치 스크립트가 필요한 API를 켜고, 이미지 빌드는 전용 최소 권한 서비스 계정(`ai-usage-caps-build`)과 허브 리전 버킷으로 실행합니다. Compute Engine 기본 서비스 계정이나 `iam.automaticIamGrantsForDefaultServiceAccounts` 정책과 무관하게 동작합니다.
- **기존 프로젝트**: 같은 명령을 다시 실행해도 안전합니다(멱등). 기존 데이터셋·싱크·서비스 계정은 재사용하고, 관리자 키는 바꾸지 않습니다.
- **리소스 위치 제한**(`gcp.resourceLocations`): 시크릿·버킷·빌드를 모두 `--region`(기본 `asia-northeast3`) 안에, 데이터셋은 `--dataset-location`(기본 `--region`, 예: `--region us-central1 --dataset-location US`)에 만듭니다. 사전 점검이 두 위치 모두 정책과 대조합니다.
- **조직 정책 강화 환경**: DRS(`--no-invoker-iam-check` 자동), `cloudbuild.allowedWorkerPools`(`--worker-pool` 또는 `--image`), `run.allowedVPCEgress`(`--vpc-network/--vpc-subnet --vpc-egress all-traffic`, Webhook에는 Cloud NAT), `run.allowedIngress`(VPC 내부 또는 외부 ALB에서 호출), **CMEK 강제**(`gcp.restrictNonCmekServices` → `--kms-key auto`, Cloud Scheduler 포함), **VPC Service Controls**(경계 밖에서 실행하면 사전 점검이 정확한 액세스 수준·ingress 규칙을 출력하고 멈춤, 경계 안에서는 전용 Cloud Build 풀과 Private Google Access VPC 송신을 자동 구성)를 지원합니다. 자세한 내용: [docs/multi-project-deployment.md §6.1](docs/multi-project-deployment.md#61-조직-정책이-강화된-프로젝트-hardened-enterprise).
- **필요 권한**: 허브 프로젝트 Owner, 또는 허브에 아래 사전 정의 역할(빈 프로젝트에 설치 전용 서비스 계정으로 실제 검증): `roles/serviceusage.serviceUsageAdmin`, `roles/resourcemanager.projectIamAdmin`, `roles/iam.serviceAccountAdmin`, `roles/iam.serviceAccountUser`, `roles/run.admin`, `roles/secretmanager.admin`, `roles/storage.admin`, `roles/artifactregistry.admin`, `roles/cloudbuild.builds.editor`, `roles/bigquery.user`, `roles/logging.configWriter`, `roles/pubsub.admin`, `roles/cloudscheduler.admin`, 그리고 `roles/iam.roleAdmin`(로그 상태 조회용 커스텀 역할 생성), `roles/aiplatform.user`(Gemini Platform 추론 요청 로그 활성화). 마지막 두 역할이 없으면 경고 후 해당 단계만 건너뜁니다. 관리 프로젝트마다 `roles/serviceusage.serviceUsageAdmin`, `roles/resourcemanager.projectIamAdmin`, `roles/logging.configWriter`(같은 단계용으로 마지막 두 역할)가 필요합니다. `--grant-org-roles`를 함께 쓸 때는 조직에 `roles/resourcemanager.organizationAdmin`(폴더/조직 스코프이면 `roles/resourcemanager.folderIamAdmin`·`roles/iam.organizationRoleAdmin` 추가)이 필요합니다. 사전 점검이 설치 실행 계정의 권한을 먼저 확인하고, 빠진 역할이 있으면 아무것도 만들기 전에 멈추고 그 계정에 맞는 `add-iam-policy-binding` 명령을 출력합니다. 조직 권한이 없다면 `--grant-org-roles` 없이 설치한 뒤 출력된 명령을 조직 관리자에게 전달하세요.
- **설치 전용 서비스 계정**: `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT=SA_EMAIL`로 서비스 계정으로 실행할 수 있습니다(해당 계정에 대한 `roles/iam.serviceAccountTokenCreator` 필요). 사전 점검도 ADC가 아닌 같은 계정으로 확인하고, API 할당량은 허브로 청구되므로 서비스 계정이 다른 프로젝트에 있어도 됩니다.
- **조직이 없는 프로젝트**: IAM Deny 차단과 조직 정책 기반 모델 거버넌스는 동작할 수 없습니다(`roles/iam.denyAdmin`, `roles/orgpolicy.policyAdmin`은 조직에서만 부여 가능하고, 해당 권한은 커스텀 역할에 넣을 수 없으며 Owner에도 없습니다). 사전 점검이 이를 알리고 설치 스크립트가 `ENFORCEMENT_BACKEND=notify_only`를 자동 선택합니다. 사용량·캡·알림·웹훅·허브 그룹은 동작하며, 차단은 기록·통지만 되고 강제되지 않습니다. Google 그룹 동기화에는 Google Workspace / Cloud Identity가 필요합니다.
- **결제 계정**: 허브에 결제 계정이 연결되어 있어야 합니다. 없으면 사전 점검이 아무것도 만들기 전에 멈추고 정확한 `gcloud billing projects link HUB --billing-account=ID` 명령(볼 수 있는 열린 결제 계정이 하나면 그 ID 포함)을 출력합니다.
- **서비스 계정**: `SERVICE_ACCOUNT_SUBJECTS=true`로 설치하면 서비스 계정도 계정별로 집계하고 한도와 알림을 겁니다. 기본 한도는 서비스 계정에 알림만 보내고, 이름을 지정해 확인한 계정만 차단합니다. 프로젝트 하드캡은 이 설정과 관계없이 그 프로젝트의 서비스 계정도 막습니다. 자세한 내용: [docs/service-accounts.md](docs/service-accounts.md)
- 설치가 중간에 멈추면 원인을 고친 뒤 **같은 명령을 다시 실행**하면 이어서 완료됩니다. 깨끗한 git 체크아웃의 동일 커밋 이미지가 Artifact Registry에 이미 있으면 재빌드를 생략하고 재사용합니다(강제 재빌드: `--rebuild` 또는 `FORCE_REBUILD=1`).

> [!WARNING]
> `roles/orgpolicy.policyAdmin`(모델 정책 쓰기)과 `roles/iam.denyAdmin`(차단)은 **조직 수준에서만 부여할 수 있습니다.** `--grant-org-roles`를 쓰거나 출력되는 명령을 조직 관리자에게 전달하세요. Google Group 동기화에는 Google 관리 콘솔의 Groups Reader 역할이 별도로 필요합니다([4장](#4-그룹-groups)).

**릴리스 고정 설치 (운영 권장)**: 기본값은 `main` 브랜치입니다. 운영 환경은 검증된 릴리스 태그를 고정하세요.

```bash
CAPS_API_REF=v1.12.2 bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/v1.12.2/scripts/install.sh) \
  --project HUB_PROJECT --grant-org-roles
```

부트스트랩 Admin 키는 화면에 출력되지 않고 Secret Manager(`<서비스명>-bootstrap-key`)에만 저장됩니다. 키 교체·폐기·취약점 제보 절차는 [`SECURITY.md`](SECURITY.md)를 참고하세요.

### 12.2 Terraform

```bash
cd terraform && cp terraform.tfvars.example terraform.tfvars   # project_id, managed_projects, org_id ...
terraform init && terraform apply
```

주요 변수: `managed_projects`, `central_dataset`, `reuse_dataset`, `enable_data_access_logs`, `enable_vertex_inference_logging`, `vpc_network` / `vpc_subnet` / `vpc_egress`, `quota_contact_email`, `model_violation_action`, `pricing_sync_schedule`(기본 `0 3 * * *`).

### 12.3 주요 환경변수

| 변수 | 기본값 | 의미 |
|---|---|---|
| `WORKSPACE_TIMEZONE` | 리전 기본값(`asia-northeast3` → `Asia/Seoul`, 미매핑 `UTC`) | 사용량 날짜 범위·리포트·기본 정산 시간대(IANA). 신규 설치 시 `--region`에서 자동 추론되며(`--timezone`으로 명시 지정 가능), 배포 후에도 `PUT /v1/caps/policy`의 `workspace_timezone`으로 런타임 변경 가능 |
| `CAP_SCOPE` | `total` | `total` 또는 `per_project` |
| `METERED_SURFACES` | 3개 모두 | 캡 계산 대상 서비스(`antigravity`, `gemini_platform`, `gemini_enterprise`) |
| `VERTEX_USER_HEADER_LABEL` | `user` | Gemini Platform 사용자 헤더 라벨 접미사 |
| `VERTEX_LOGGING_ENDPOINT` | `https://aiplatform.googleapis.com/v1beta1` | 추론 로그 설정 API 엔드포인트 재정의. `https://[REGION-]aiplatform.googleapis.com/v1beta1` 형식만 받습니다(다른 호스트는 `GCP_API_EXTRA_HOSTS`에도 있어야 하며, 아니면 경고 후 기본값 사용) |
| `GCP_API_EXTRA_HOSTS` | (없음) | 서비스 계정 토큰을 보낼 수 있는 추가 호스트(쉼표로 구분한 정확한 호스트 이름). 기본은 `*.googleapis.com`만 허용. 에뮬레이터나 사설 엔드포인트에만 사용 |
| `CLOUD_IDENTITY_CUSTOMER_ID` | (없음) | `GET /v1/groups/discover`가 조회할 수 있는 Cloud Identity 고객 ID 고정(예: `C012345ab`). 없으면 `ORG_ID` 조직의 고객 ID와 대조 |
| `UID_HASH_KEY` | (없음) | 설정하면(32자 이상의 배포별 비밀) API가 돌려주는 `uid`를 이 키의 HMAC-SHA256으로 만듭니다. API 서비스와 집행 Job에 같은 값이 필요하며, 켜면 `uid` 값이 모두 바뀝니다 |
| `MODEL_VIOLATION_ACTION` | `notify` | 모든 모델 규칙의 위반 동작 상한. `notify`(알림만) 또는 `block_service`(IAM Deny 차단, 명시적 opt-in) |
| `MODEL_VIOLATION_BLOCK_SCOPE` | `project` | 모델 규칙 위반 차단 범위 `project` 또는 `all` |
| `MODEL_PUBLISHERS` | `google` 및 파트너 publisher | Model Garden 조회 대상 **publisher 목록**(모델 목록 아님) |
| `LONG_CONTEXT_THRESHOLD_TOKENS` | `200000` | 장문 컨텍스트 티어 판정 임계값 |
| `PROVISIONED_THROUGHPUT_COST` | `on_demand` | `on_demand` 또는 `zero` |
| `CAP_CURRENCY` | `USD` | 캡·비용 통화(Catalog 환율로 환산) |
| `SERVICE_ACCOUNT_SUBJECTS` | `false` | 서비스 계정을 계정별로 집계하고 한도, 규칙, 차단(`principal://iam.googleapis.com/projects/-/serviceAccounts/EMAIL`)의 대상으로 삼음. 이 API의 계정과 Google 서비스 에이전트는 차단하지 않음 |
| `SERVICE_ACCOUNT_CAPS` | `explicit_only` | 기본 한도가 서비스 계정에 하는 일. `explicit_only`: 알림만. `inherit`: 사람처럼 차단. 저장된 정책이 우선 |
| `BLOCK_BATCH_PREDICTION` | 새 설치 `true`, 업그레이드는 유지 | Gemini Platform 차단에 배치 예측 작업 생성도 포함. 저장된 정책이 우선 |

### 12.4 삭제

`scripts/teardown.sh --project HUB_PROJECT --managed-projects ...` (모든 프로젝트의 싱크까지 정리, `--keep-log-sinks` 옵션).

- **확인 및 비대화형(CI) 안전장치**: 터미널에서는 프로젝트 ID를 입력해야 진행하며 `-y`/`--yes`로 건너뜁니다. 터미널이 없는 비대화형 실행(CI·파이프)은 기본값 **`CAPS_API_TEARDOWN_REQUIRE_YES=1`** 에 따라 `--yes` 없이 실행하면 아무것도 삭제하지 않고 종료 코드 1로 중단합니다(`--dry-run`은 묻지 않으며, 임시 레거시 자동화 호환이 필요하면 `CAPS_API_TEARDOWN_REQUIRE_YES=0` 설정).
- **선택적 완전 정리 플래그** (기본 모드에서는 데이터와 IAM을 보존하고 수동 정리 명령을 출력):
  - `--delete-data`: GCS 상태·빌드 버킷, Artifact Registry(`ai-usage-caps`), Caps API가 생성한 BigQuery 감사 데이터세트(설명 표식으로 소유권이 확인되고 `--reuse-dataset`을 쓰지 않은 경우에만), 부트스트랩 시크릿까지 삭제합니다.
  - `--delete-iam`: 서비스 계정을 삭제하기 **전에** 프로젝트·폴더·조직·결제·리소스 IAM 바인딩을 모두 회수하며(하나라도 조회·회수에 실패하면 `deleted:serviceAccount:` 툼스톤 방지를 위해 해당 서비스 계정을 삭제하지 않음), Caps 관리 deny-overflow 태그(TagBindings·TagValues·TagKey), Caps 관리 IAM Deny 정책, Caps 커스텀 역할을 정리합니다.
  - `--delete-all`: `--delete-data`와 `--delete-iam`을 모두 포함합니다.
- **멀티 허브 fail-closed 보호**: 같은 조직에 다른 Caps API 허브가 공존하거나 조직 IAM/TagKey 정책을 읽을 수 없으면 공유 조직 TagKey·TagValues, 공유 조직 커스텀 역할, 조직 수준 IAM Deny 정책을 삭제하지 않고 보존합니다.

설치와 같은 스코프 플래그(`--scope-type folder --scope-ids ID --aggregated-sink`)를 주면 집계 싱크와 스코프 아래 모든 프로젝트의
Pub/Sub 싱크도 삭제됩니다. `PUT /v1/caps/projects/{project_id}`로 만든 Cloud Billing 지출 한도 예산(표시 이름
`GCP AI Cap: <project>`)은 남으므로 Cloud Billing > 예산에서 삭제하세요.

**나중에 폴더/조직 스코프에 추가된 프로젝트**는 자동으로 발견됩니다(Enforcer Job은 다음 실행(5분), API는 30분 이내). 집계 싱크가
이미 로그를 라우팅합니다. Gemini Platform 추론 요청 로그와 실시간 Pub/Sub 싱크를 켜려면 같은 설치 명령을 한 번 더 실행하세요(런타임
서비스 계정은 로그 설정을 직접 켤 수 없으며, 그 전까지 해당 프로젝트의 Gemini Platform 토큰 사용량은 측정되지 않고 캡은 실시간 대신
5분 스케줄러로 집행됩니다).

## 13. API 빠른 시작 (curl · Python)

> [!IMPORTANT]
> **API 서버와 키는 고객사마다 따로입니다.** 각 고객사가 자기 허브 프로젝트에 이 API를 배포하고(12장), 그 배포 전용 부트스트랩 관리자 키(허브 Secret Manager `gcp-ai-usage-caps-api-bootstrap-key`)로 **자기 앱마다 최소 권한 키를 직접 발급**합니다. 다른 회사·팀이 띄운 API URL이나 키를 쓰지 마세요. 키는 발급한 API에서만 유효합니다.
>
> ```bash
> # 콘솔·포털·Gemini Enterprise 에이전트 등 소비자별로 키 발급 (평문은 1회만 출력, 서버에는 해시만 저장)
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --name ge-agent --scopes usage:read,caps:read
> # 출력하지 않고 바로 Secret Manager에 저장
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --name caps-dashboard --store-secret <CONSOLE_PROJECT>/caps-dashboard-api-key
> # 목록 / 즉시 폐기
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --list
> bash scripts/issue_api_key.sh --project <HUB_PROJECT> --revoke <KEY_ID>
> ```
>
> 이 API만으로 동작하는 독립 웹 콘솔이 필요하면 [`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console) 저장소를 고객사 프로젝트에 함께 배포하세요.

```bash
BASE=https://gcp-ai-usage-caps-api-<HUB_PROJECT_NUMBER>.<REGION>.run.app   # 고객사 자신의 API URL
ADMIN=$(gcloud secrets versions access latest --secret=gcp-ai-usage-caps-api-bootstrap-key --project=<HUB_PROJECT>)

# 포털용 최소 권한 키 발급 (평문은 1회만 반환, 서버에는 해시만 저장)
curl -s -X POST "$BASE/v1/admin/api-keys" -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"name":"ai-portal","scopes":["usage:read","caps:read","caps:write","users:write","models:read","models:write","quotas:read","quotas:write"]}'
KEY=gcpai_...     # 위 응답의 key

# 사용자별 사용량 (이번 달)
curl -s "$BASE/v1/usage/users?start=2026-11-01&end=2026-11-30&limit=50" -H "Authorization: Bearer $KEY"

# 비용 근거: 공식 SKU 단가표
curl -s "$BASE/v1/pricing" -H "Authorization: Bearer $KEY"

# 전역 캡 월 $100, 자동 차단
curl -s -X PUT "$BASE/v1/caps/policy" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"cost_cap":100,"period":"monthly","enforcement_mode":"auto"}'

# 즉시 차단 (Antigravity만, 모든 프로젝트)
curl -s -X POST "$BASE/v1/users/alice%40company.com/block" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"services":["antigravity"],"reason":"보안 점검"}'

# 모든 관리 프로젝트: 특정 파트너 publisher 모델 차단 (미리보기 후 적용)
curl -s -X POST "$BASE/v1/model-access/bulk-apply" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"scopes":["projects/*"],"mode":"deny_list","models":["partner-publisher/*"],"dryRun":true}'

# 쿼터 상향 요청 (Google Cloud에 즉시 제출)
curl -s -X POST "$BASE/v1/quota-requests" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"project_id":"team-a-prod","quota_id":"GenerateContentRequestsPerMinutePerProjectPerBaseModel","model":"<model-id>","location":"us-central1","requested_value":5000,"justification":"코딩 어시스턴트 확대","contact_email":"cloud-admin@company.com"}'
```

```python
from caps_client import CapsClient            # examples/python/caps_client.py (표준 라이브러리만 사용)

c = CapsClient(BASE, api_key=KEY)
top = c.list_user_usage(start="2026-11-01", end="2026-11-30")[:10]
c.set_user_model_rule("intern@company.com", mode="deny_list", models=["partner-publisher/*"])
print(c.pricing()["pricing_source"])          # {"method": "log_token_counts_x_official_sku_prices", "billing_export": "not_used", ...}

# 그룹: 범용 request() 메서드로 호출
c.request("POST", "/v1/groups", body={"id": "eng", "priority": 10, "members": ["alice@company.com"]})
c.request("PUT", "/v1/caps/groups/eng", body={"type": "limit", "pool": "shared", "cost_cap": 5000})
print(c.request("GET", "/v1/users/alice%40company.com/groups")["effective_cap_rule_source"])
```

오류 형식: `{"error": {"type": "invalid_request_error", "code": "lockout_prevented", "message": "..."}}` (업계에서 널리 쓰이는 Admin API 오류 형식과 같은 구조)

## 14. API 엔드포인트 전체 목록

전체 스펙: [`openapi.yaml`](openapi.yaml) (OpenAPI 3.1, API 버전 1.12.2, `GET /v1/openapi.yaml`로도 제공)

| 영역 | 메서드 | 경로 | Scope |
|---|---|---|---|
| 시스템 | GET | `/v1/health` | 공개(인증 시 상세) |
| 시스템 | GET | `/v1/openapi.yaml`, `/v1/openapi.json` | 공개 |
| 사용량 | GET | `/v1/usage/users` | `usage:read` |
| 사용량 | GET | `/v1/usage/users/{email}` | `usage:read` |
| 사용량 | GET | `/v1/usage/months` | `usage:read` |
| 사용량 | GET | `/v1/users/{email}/projects` | `usage:read` |
| WTU 풀 | GET | `/v1/users/{email}/quota-status` | `usage:read` 또는 `caps:read` |
| WTU 풀 | GET | `/v1/wtu/pools` | `quotas:read` 또는 `caps:read` |
| WTU 풀 | GET | `/v1/wtu/pools/{project_id}` | `quotas:read` 또는 `caps:read` |
| WTU 풀 | POST | `/v1/wtu/check` | `caps:write` 또는 `admin` |
| 사용량 | GET | `/v1/billing/users` | `usage:read` |
| 사용량 | GET | `/v1/usage/facts` | `usage:read` |
| 사용량 | GET | `/v1/usage/exports` | `usage:read` |
| 사용량 | GET | `/v1/usage/exports/{export_id}/download` | `usage:read` |
| 사용량 | GET | `/v1/usage/models` | `usage:read` 또는 `models:read` |
| 사용량 | GET | `/v1/pricing` | `usage:read` 또는 `models:read` |
| 캡 정책 | GET, PUT | `/v1/caps/policy` | `caps:read` / `caps:write` |
| 정책 미리보기 | POST | `/v1/caps/policy/preview` | `caps:read` / `caps:write` |
| 되돌리기 점검 | GET | `/v1/caps/rollback-check` | `caps:read` |
| 한도 증액 요청 신청·목록 | POST/GET | `/v1/cap-requests` | `users:write` 또는 `caps:write` / `caps:read` |
| 한도 증액 요청 조회 | GET | `/v1/cap-requests/{request_id}` | `caps:read` |
| 한도 증액 승인·거절 | POST | `/v1/cap-requests/{request_id}/approve`, `/reject` | `caps:write` |
| 한도 증액 요청 취소 | POST | `/v1/cap-requests/{request_id}/cancel` | `users:write` 또는 `caps:write` |
| 보호된 서비스 계정 | GET | `/v1/caps/protected-service-accounts` | `caps:read` |
| 보호된 서비스 계정 | PUT, DELETE | `/v1/caps/protected-service-accounts/{email}` | `caps:write` + `users:write` |
| 사용자 캡 | GET | `/v1/caps/users` | `caps:read` |
| 사용자 캡 | POST | `/v1/caps/users/batch` | `caps:write` 또는 `users:write` (항목별 검증, 최대 100건) |
| 사용자 캡 | GET, PUT, DELETE | `/v1/caps/users/{email}` | `caps:read` / `caps:write` |
| 사용자 캡 | POST | `/v1/caps/enforce` | `caps:write` |
| 사용자 차단 | POST | `/v1/users/{email}/block` | `users:write` |
| 사용자 차단 | POST | `/v1/users/{email}/unblock` | `users:write` |
| 그룹 | GET, POST | `/v1/groups` | GET: `caps:read` 또는 `users:write` / POST: `users:write` |
| 그룹 | GET | `/v1/groups/discover` | `caps:read` (메타데이터) / `users:write` (멤버 이메일 포함) |
| 그룹 | GET, PATCH, DELETE | `/v1/groups/{group_id}` | GET: `caps:read` 또는 `users:write` / 변경: `users:write` |
| 그룹 | POST | `/v1/groups/{group_id}/members` | `users:write` |
| 그룹 | POST | `/v1/groups/{group_id}/exclusions` | `users:write` |
| 그룹 | POST | `/v1/groups/{group_id}/sync` | `users:write` |
| 그룹 | POST | `/v1/groups/{group_id}/block` | `users:write` |
| 그룹 | POST | `/v1/groups/{group_id}/unblock` | `users:write` |
| 그룹 | GET, PUT, DELETE | `/v1/groups/{group_id}/model-rules` | `models:read` / `models:write` |
| 그룹 캡 | GET | `/v1/caps/groups` | `caps:read` |
| 그룹 캡 | GET, PUT, DELETE | `/v1/caps/groups/{group_id}` | `caps:read` / `caps:write` |
| 그룹 사용량 | GET | `/v1/usage/groups` | `usage:read` |
| 그룹 사용량 | GET | `/v1/usage/groups/{group_id}` | `usage:read` |
| 그룹 | GET | `/v1/users/{email}/groups` | `usage:read` 또는 `caps:read` |
| 프로젝트 캡 | GET | `/v1/caps/projects` | `caps:read` |
| 프로젝트 캡 | PUT | `/v1/caps/projects/{project_id}` | `caps:write` |
| 프로젝트 캡 | DELETE | `/v1/caps/projects/{project_id}` | `caps:write` |
| 프로젝트 캡 | POST | `/v1/caps/projects/{project_id}/lift` | `caps:write` |
| 모델 | GET | `/v1/models` | `models:read` |
| 모델 | POST | `/v1/models/sync` | `models:write` |
| 모델 | GET | `/v1/models/{model_id}` | `models:read` |
| 모델 | GET | `/v1/models/{model_id}/access` | `models:read` |
| 모델 접근 | GET | `/v1/model-access` | `models:read` |
| 모델 접근 | POST | `/v1/model-access/bulk-apply` | `models:write` |
| 모델 접근 | POST | `/v1/model-access/reconcile` | `models:write` |
| 모델 접근 | GET, PUT, DELETE | `/v1/model-access/{scope_type}/{scope_id}` | `models:read` / `models:write` |
| 모델 접근 | POST | `/v1/model-access/{scope_type}/{scope_id}/preview` | `models:read` |
| 모델 접근 | POST | `/v1/model-access/{scope_type}/{scope_id}/models/{model_id}/allow` | `models:write` |
| 모델 접근 | POST | `/v1/model-access/{scope_type}/{scope_id}/models/{model_id}/restrict` | `models:write` |
| 서비스 모델 | GET | `/v1/gemini-enterprise/apps` | `models:read` |
| 서비스 모델 | POST | `/v1/gemini-enterprise/apps/bulk-models` | `models:write` |
| 서비스 모델 | GET, PATCH | `/v1/gemini-enterprise/apps/{app_id}/models` | `models:read` / `models:write` |
| 서비스 모델 | GET, PUT | `/v1/antigravity/models` | `models:read` / `models:write` |
| 모델 규칙 | GET | `/v1/model-rules` | `models:read` |
| 모델 규칙 | GET, PUT, DELETE | `/v1/model-rules/default` | `models:read` / `models:write` |
| 모델 규칙 | POST | `/v1/model-rules/evaluate` | `models:write` |
| 모델 규칙 | GET | `/v1/model-violations` | `models:read` |
| 모델 규칙 | GET, PUT, DELETE | `/v1/users/{email}/model-rules` | `models:read` / `models:write` |
| Rate Limit | GET | `/v1/rate-limits` | `quotas:read` |
| Rate Limit | GET, PUT, DELETE | `/v1/rate-limits/users/{email}` | `quotas:read` / `quotas:write` |
| Rate Limit | GET | `/v1/projects/{project_id}/rate-limits` | `quotas:read` |
| Rate Limit | GET, PATCH | `/v1/projects/{project_id}/rate-limits/{limit_id}` | `quotas:read` / `quotas:write` |
| 쿼터 요청 | GET, POST | `/v1/quota-requests` | `quotas:read` / `quotas:write` |
| 쿼터 요청 | GET | `/v1/quota-requests/{request_id}` | `quotas:read` |
| 쿼터 요청 | POST | `/v1/quota-requests/{request_id}/cancel` | `quotas:write` |
| Gemini Platform 로그 | GET | `/v1/projects/{project_id}/vertex-logging` | `usage:read` 또는 `admin` |
| Gemini Platform 로그 | POST | `/v1/projects/{project_id}/vertex-logging/enable` | `admin` |
| Gemini Platform 로그 | POST | `/v1/vertex-logging/enable` | `admin` |
| 사전점검 | GET | `/v1/admin/readiness` | `admin` |
| 사전점검 | POST | `/v1/admin/readiness/run` | `admin` |
| 사전점검 | GET | `/v1/projects/{project_id}/capabilities` | `models:read`, `quotas:read`, `caps:read` 중 하나 |
| 작업 | GET | `/v1/operations` | `models:read`, `quotas:read`, `caps:read` 중 하나 |
| 작업 | GET | `/v1/operations/{operation_id}` | `models:read`, `quotas:read`, `caps:read` 중 하나 |
| 감사 | GET | `/v1/audit-logs` | `caps:read` 또는 `admin` |
| 관리 | GET, POST | `/v1/admin/api-keys` | `admin` |
| 관리 | DELETE | `/v1/admin/api-keys/{key_id}` | `admin` |
| 관리 | GET, POST | `/v1/admin/webhooks` | `admin` |
| 관리 | PATCH, DELETE | `/v1/admin/webhooks/{webhook_id}` | `admin` (수정·시크릿 교체 / 삭제) |
| 관리 | POST | `/v1/admin/webhooks/{webhook_id}/test` | `admin` |
| 관리 | GET | `/v1/admin/webhooks/dlq` | `admin` |
| 관리 | POST | `/v1/admin/webhooks/dlq/replay` | `admin` |
| 내부 | POST | `/v1/internal/usage-event` | OIDC(`internal:pubsub`) 또는 `admin` |
| 내부 | POST | `/v1/internal/pricing/sync` | OIDC(`internal:pubsub`) 또는 `admin` |

> [!TIP]
> **Workforce Identity(Entra ID / Okta) `%2F` 우회 경로**: URL 경로의 인코딩된 슬래시(`%2F`)를 차단하는 프록시·WAF·API Gateway 환경에서는 모든 `{email}` 경로에서 자리표시자 `by-subject`(또는 `_`)와 쿼리 `?subject=<principal>`(쓰기 메서드는 JSON 본문 `"subject"`도 지원)를 사용할 수 있습니다(최대 700자, 대소문자 원형 보존). 예: `GET /v1/caps/users/by-subject?subject=principal://...`, `POST /v1/users/by-subject/block?subject=...`.

## 15. 인증 · Scope

* **API 키**: `gcpai_<id>_<secret>` 형식, 솔트 SHA-256 해시만 저장, Scope 분리, 만료·폐기, 발급 시 1회만 노출. `Authorization: Bearer <key>`.
* **Cloud Run Invoker IAM 이중 헤더 (`X-Serverless-Authorization`)**: 조직 정책 `constraints/run.managed.requireInvokerIam`(`CLOUD_RUN_INVOKER_IAM=true`) 환경에서는 Cloud Run 엣지 인증용 Google OIDC ID 토큰(`roles/run.invoker`, audience = `PUBLIC_BASE_URL`)을 **`X-Serverless-Authorization: Bearer <id_token>`** 헤더로, 앱 인증용 스코프 API 키를 **`Authorization: Bearer gcpai_...`** 헤더로 함께 전송해야 합니다(`examples/python/caps_client.py`의 `id_token_provider` 지원). 보안상 `X-Serverless-Authorization`이나 `X-Goog-IAP-JWT-Assertion`이 함께 올 때 `Authorization`의 서명 제거 토큰(`SIGNATURE_REMOVED_BY_GOOGLE`)은 항상 거부됩니다.
* **OIDC**: Cloud Scheduler, Pub/Sub, GCP 내부 서버는 Google ID 토큰으로 호출합니다(허용 서비스 계정 목록과 audience 검증).
* **동시성·추적 헤더**: 정책 변경 시 낙관적 동시성 제어를 위한 **`If-Match: <etag>`**(`412` 불일치 거부), 모든 응답에 서버가 자동 생성해 부여하는 요청 추적 헤더 **`X-Request-Id`**(`req_<16 hex>`, 호출자 전달 값은 에코하지 않음), 그리고 인터랙티브 API 요청의 외부 대기 시간(BigQuery 쿼리·페이지 대기, Cloud Logging 대기, 병합 게이트 대기)만 제한하는 **`X-Caps-Timeout-Seconds`**(인프로세스 행 처리는 차감하지 않으므로 대형 뷰는 헤더 값보다 오래 걸릴 수 있음; Enforcer Job에서는 무시)를 지원합니다.
* **BigQuery 보호 한도 환경변수**: `BIGQUERY_MAX_BYTES_BILLED`(쿼리당 스캔 바이트 상한, 기본 20 GB / 최소 10 MB), `BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS`(API 인터랙티브 쿼리 타임아웃), `BIGQUERY_JOB_TIMEOUT_SECONDS`(Enforcer Job 쿼리 타임아웃, 기본 60초)를 지원하며 Terraform 변수(`bigquery_max_bytes_billed`, `bigquery_interactive_timeout_seconds`, `bigquery_job_timeout_seconds`)로 API 서비스와 Enforcer Job에 함께 고정할 수 있습니다.
* **Cloud Run 메모리·인스턴스 사이징 (`1Gi` / `max_instances=5` 기본)**: `scripts/deploy.sh`와 Terraform(`memory = "1Gi"`, `max_instances = 5`) 모두 API 서비스와 Enforcer Job에 기본 **`1Gi`**를 할당합니다(실측 피크 RSS: 100 사용자 4뷰 동시 ~94 MiB, 1,000 사용자 ~144 MiB, 10,000 사용자 x 200 프로젝트 4뷰 동시 ~602-635 MiB [v1.11.1: 2,152 MiB], Enforcer Job ~388 MiB; **`512Mi`로 수동 고정하면 10,000 사용자 4뷰 동시 조회 시 ~517 MiB로 부족하므로 기본 `1Gi` 이상 유지 필요, 초대형 여유 확보 시 `2Gi` 권장**). 런타임은 cgroup 메모리 한도(`CONTAINER_MEMORY_LIMIT_BYTES`로 오버라이드 가능)에 따라 `USAGE_CACHE_MAX_BYTES`와 `USAGE_MERGE_BUDGET_BYTES`를 자동 조정합니다. 실시간 RPM/TPM 규칙 사용 시 1 vCPU/`1Gi` 기준 `max_instances <= 20`을 권장 상한으로 유지하고(5개 ~0.037s/+8.3 MiB, 20개 ~0.20s/+32.5 MiB), 단일 플러시 피어 샤드 읽기 상한은 `64`개(Enforcer Job 백스톱 최대 `200`개)입니다([docs/operations-runbook.md §9.1.2](docs/operations-runbook.md)). `deploy.sh` 업그레이드는 기존 `512Mi` 기본값만 `1Gi`로 상향하며 `>= 1Gi` 고객 설정은 절대 낮추지 않습니다.
* **Rate limit**: 엔드포인트 등급(`general`, `write`, `enforce`, `usage_event`)별 호출 제한.

| Scope | 허용 범위 |
|---|---|
| `usage:read` | 사용량, 차지백, 그룹 사용량, 단가 |
| `caps:read` / `caps:write` | 정책, 사용자·그룹·프로젝트 캡 조회 / 변경, 집행 실행 |
| `users:write` | 사용자 차단·해제, 그룹 생성·수정·삭제, 멤버, 예외, 동기화, 그룹 차단·해제 |
| `models:read` / `models:write` | 모델 카탈로그, 모델 접근 정책, 서비스 모델, 사용자·그룹 모델 규칙 |
| `quotas:read` / `quotas:write` | Rate limit, 쿼터 조회 / 하향·상향 요청 |
| `admin` | API 키, Webhook, 사전점검, Gemini Platform 로그 활성화, 모든 권한 |

* **최소 권한 서비스 계정 2개**: API 런타임과 Enforcer를 분리합니다. 프롬프트·응답 본문은 저장하지 않고 메타데이터와 토큰 수만 사용합니다.
* **결제 데이터 접근 불필요**: Billing Export 테이블 읽기 권한이 필요 없습니다.
* SSRF 방지 Webhook 송신, 감사 로그. 자세한 내용은 [docs/security.md](docs/security.md)를 참고하세요.

## 16. 기존 AI 벤더 Admin API와의 차이

| 기능 | 일반적인 AI 벤더 Admin API | **이 API (Google Cloud)** |
|---|---|---|
| 사용량 조회 단위 | 조직 / 프로젝트 / API 키 | **사용자 · 그룹** + 프로젝트 / 모델 / 서비스 / 트래픽 티어 |
| 비용 | 청구 시스템 기준 | **로그 토큰 수 x 공식 SKU 목록가**(Billing Export 불필요, 추정치) |
| 단가 근거 | 가격 페이지 | `GET /v1/pricing`(SKU 리소스 이름 포함, 매일 동기화) |
| 모델 목록 | 정적 목록 | 실시간 Model Garden + **로그 관측 모델**, 프로젝트별 접근 판정 |
| 신규 모델 감지 | 미지원 | `model.first_seen`, `model.catalog_changed` Webhook |
| 모델 허용/차단 | 프로젝트 또는 워크스페이스 단위 | 프로젝트 · 폴더 · 조직 Org Policy + Gemini Enterprise 앱 + **사용자 · 그룹 규칙** |
| Rate limit 조정 | 한도 하향 | 한도 하향 + **사용자별 RPM/TPM** |
| 쿼터 상향 | 등급제 또는 영업 문의 | **`POST /v1/quota-requests`로 직접 제출, 심사 상태 추적** |
| 지출 한도 | 조직 / 프로젝트 예산 | 사용자 · 그룹(공유 풀 / 멤버별) · 전역 캡(합산 또는 프로젝트별) + 프로젝트 하드캡 |
| 차단 | API 키 폐기(즉시) | IAM Deny v2, 프로젝트 단위 가능(**1-2분 전파**), 우회 불가 |
| 그룹 정책 | 일부 지원 | Google Group 동기화, 예외, 우선순위, 공유 풀 |
| Webhook | 제한적 | 33종 이벤트, HMAC 서명, 재시도·DLQ 재전송, 4종 포맷 |

## 17. 제약 사항

| 항목 | 내용 | 대응 |
|---|---|---|
| 비용은 추정치 | 목록가(또는 계약가) x 토큰. 크레딧, 약정 할인, 협상 할인(override 미입력), 세금, 그라운딩·미디어 요금 미반영 | 계약 단가 override, 월말 청구서와 대사 |
| Gemini Platform 사용자 귀속 | 추론 로그 주체는 대개 서비스 계정. 포털 헤더 또는 Data Access 감사 로그가 있어야 사람에게 귀속 | 헤더 정확 귀속, 감사 로그 비례 배분, 프로젝트 `unattributed` |
| Gemini Platform 추론 로그 범위 | `generateContent` / `streamGenerateContent`와 파트너 모델 `rawPredict` / `streamRawPredict`만 기록. 프로젝트별 활성화 필요 | 미활성·기타 호출은 감사 로그 요청 수만(`requests_only`) |
| API Key / AI Studio 호출 | AI Studio(`generativelanguage.googleapis.com`, `vertexai=False`)와 Express Mode API Key는 로깅·차단 대상 아님; 표준 프로젝트 API Key(`vertexai=True, api_key=...`)는 단일 바인딩 SA로 기록되어 개인 귀속·개인 차단 불가(프로젝트 캡만 가능) | `vertexai=True` + OAuth/ADC 사용 권장; 조직 정책 `constraints/gcp.restrictServiceUsage`로 `generativelanguage.googleapis.com`·불필요한 `apikeys.googleapis.com` 차단 ([섹션 7](#7-gemini-platform-api-호출-방식별-로깅--사용자-귀속--차단)) |
| Cloud Logging 비용 | 추론 요청 로그·감사 로그 수집/보관 요금이 고객 프로젝트에 부과 | `_Default` 제외 필터, 허브 싱크만 유지 |
| 차단 반영 시간 | IAM Deny v2 전파 **1-2분**, 진행 중 요청은 완료 | 감지는 수 초(Pub/Sub) 또는 최대 5분 |
| IAM Deny 용량 | Deny 정책 1개는 약 500~850명(정책 크기), 리소스 1개는 모든 Deny 정책 합계 2,500명(고정 쿼터) | 1.8.0부터 정책을 자동 분할하고, 2,500명을 넘는 인원은 상위 폴더·조직에 그 프로젝트 태그(`<org>/gcp-ai-caps=<project>`) 조건 규칙으로 넣어 해당 프로젝트에서만 차단. 용량 = 프로젝트 2,500 + 상위 계층마다 2,500. 전체 용량의 80%부터 경고, 초과분만 보류(G6) |
| 사용자별 모델 제한 | GCP 네이티브 수단 없음 | 로그로 감지해 해당 프로젝트·서비스 차단 |
| Antigravity 허용 모델 | API 쓰기 불가(Console 전용) | `409 console_required` + 사용자 규칙 |
| Org Policy | 와일드카드 없음, 500값 제한, 전파 수 분 | 실시간 카탈로그로 패턴 확장·매시 재확장 |
| 그룹 동기화 | Cloud Identity API와 Groups Reader 역할 필요, 그룹당 최대 5,000명, 최대 500개 그룹 | `sync_error` 확인, 수동 `sync` |
| 쿼터 상향 | Google 심사(수 시간에서 수 일) | 상태 추적, Webhook |
| Gemini Enterprise | 좌석 과금 제품, 요청 수만 추적 | `cost_basis=license` |
| 조직 역할 | Org Policy 관리자, Deny 관리자는 조직 수준 부여만 가능 | `--grant-org-roles` |
| 실시간 이벤트 `503` | 한도 초과 이벤트가 30초 내 연속 도착하면 `/v1/internal/usage-event`가 의도적으로 `503`을 반환(Pub/Sub가 재전송) | 장애가 아님. 5xx 알림에서 이 경로 제외 |
| Antigravity 이중 집계 제외 | Gemini Platform 로그의 Google origin 라벨로 사본을 식별. 라벨이 없는 환경에서는 제외가 일어나지 않음 | 응답의 `telemetry.excluded_duplicate_requests`로 확인, `caps.antigravity_vertex_origin_*`로 값 조정 |

## 18. 개발 · 테스트

```bash
pip install -r requirements-dev.txt     # (선택) OpenAPI 스키마 전체 검증용
./scripts/test.sh                        # 오프라인 단위·통합 테스트 + 스크립트 문법 + OpenAPI 3.1 검증
PYTHONPATH=src ALLOW_LOCAL_INSECURE=true STORAGE_BACKEND=file PROJECT_ID=my-hub python3 src/server.py
```

모든 테스트는 GCP 없이 오프라인으로 실행됩니다(가짜 Org Policy, Cloud Quotas, Discovery Engine, IAM Deny, Logging, Model Garden, Cloud Billing Catalog, Cloud Identity).

### 18.1 실환경 E2E 검증

실제 프로젝트에서 "한도 초과 시 실제로 403 차단되는지"를 자동 검증합니다(사용자 캡, 그룹 공유 풀, 그룹 차단, 해제·복구, 전파 시간 리포트).
테스트 전용 서비스 계정을 사용자처럼 다루므로 사람 계정은 차단되지 않습니다.

```bash
export PROJECT_ID=<your-hub-project>
scripts/e2e_live.sh all        # setup + 로컬 API + 검증 + 리포트(e2e-report-*.md)
```

자세한 절차와 문제 해결: [docs/live-e2e-test.md](docs/live-e2e-test.md)

## 19. 문서

| 문서 | 내용 |
|---|---|
| [docs/quickstart.md](docs/quickstart.md) | 빠른 시작: 허브 고르기, 사전 준비, 설치, 내부 대시보드·고객용 콘솔·자체 포털 연결 |
| [docs/architecture.md](docs/architecture.md) | 구성도, 데이터 흐름, 사용자 귀속, 그룹, 상태 저장소 |
| [docs/enforcement-logic.md](docs/enforcement-logic.md) | 차단 엔진(IAM Deny v2 부착점, G1-G7, 프로젝트 한정 차단, 그룹, 복구 규칙) |
| [docs/service-accounts.md](docs/service-accounts.md) | 서비스 계정 한도와 확인 절차, 미리보기, 측정과 차단 범위, 1.9.0 업그레이드와 되돌리기 |
| [docs/cost-methodology.md](docs/cost-methodology.md) | 비용 산정 방식(수식, SKU 차원, 티어, 환율, override, 계산 예시) |
| [docs/multi-project-deployment.md](docs/multi-project-deployment.md) | 허브-앤-스포크 설치, 사용자-프로젝트 N:M, 프로젝트별 캡, IAM, Terraform |
| [docs/model-governance.md](docs/model-governance.md) | 동적 카탈로그, 모델 정책, 사용자·그룹 모델 규칙, 쿼터 API |
| [docs/webhooks.md](docs/webhooks.md) | 이벤트, 페이로드, 서명 검증 |
| [docs/preflight-checklist.md](docs/preflight-checklist.md) | 사전점검 전체 항목과 수정 방법 |
| [docs/operations-runbook.md](docs/operations-runbook.md) | 운영·장애 대응(단가 동기화, 추론 로그, 그룹 차단 해제, 그룹 동기화) |
| [docs/security.md](docs/security.md) | 보안 모델, 권한, 위협 분석 |
| [docs/entra-id-wif-guide.md](docs/entra-id-wif-guide.md) | Microsoft Entra ID (WIF) 연동, 실측 플랫폼 한도, 205-그룹 overage 검증, Graph 그룹 동기화(`scripts/sync_entra_group.py`) |
| [docs/live-e2e-test.md](docs/live-e2e-test.md) | 실환경 E2E 검증 절차(실제 403 차단 확인) |
| [CHANGELOG.md](CHANGELOG.md) | 변경 이력(1.3.0 Breaking change 포함) |
| [openapi.yaml](openapi.yaml) | OpenAPI 3.1 전체 스펙 |
