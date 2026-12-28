# 빠른 시작: Caps API 하나로 고객 콘솔과 내부 대시보드 연결하기

> **English summary** — Install the Caps API once in a **hub** project, let it govern your **spoke** projects, then
> connect every dashboard to that one API with **its own scoped key**: the internal operations dashboard
> ([`ai-control-plane`](https://github.com/ldu1225/ai-control-plane)), the ready-made customer console
> ([`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console)), or your own portal or agent.
> Only the hub project ID is required; save it once (section 3.1) and every command below can be pasted as is.

이 문서는 처음 설치하는 분을 위한 안내서입니다. 순서대로 따라 하면 **Caps API를 한 번 설치하고**, 그 API 하나에
**내부 운영 대시보드**와 **고객용 콘솔**(또는 직접 만든 포털)을 연결할 수 있습니다.

**꼭 넣을 값은 허브 프로젝트 ID 하나입니다.** [3.1](#31-내-값-한-번에-저장하기)에서 한 번 저장하면 그 뒤의 명령은 고치지 않고
Cloud Shell에 그대로 붙여 넣으면 됩니다. 조직 ID는 설치가 허브 프로젝트에서 자동으로 찾고, 결제 계정은 넣을 필요가 없습니다.
아래 명령에는 검증된 릴리스 버전(`v1.12.2`)이 이미 고정되어 있어 그대로 붙여 넣으면 됩니다.

---

## 목차

0. [한눈에 보기](#0-한눈에-보기)
1. [먼저 알아 둘 용어 5개](#1-먼저-알아-둘-용어-5개)
2. [허브 프로젝트 고르기](#2-허브-프로젝트-고르기)
3. [사전 준비 체크리스트](#3-사전-준비-체크리스트)
4. [1단계: 설치 전 점검 (아무것도 만들지 않음)](#4-1단계-설치-전-점검-아무것도-만들지-않음)
5. [2단계: Caps API 설치](#5-2단계-caps-api-설치)
6. [3단계: 기본 한도 정책 정하기](#6-3단계-기본-한도-정책-정하기)
7. [4단계-A: 내부 대시보드 (AI Control Plane) 연결](#7-4단계-a-내부-대시보드-ai-control-plane-연결)
8. [4단계-B: 고객용 콘솔 (gcp-ai-usage-caps-console) 연결](#8-4단계-b-고객용-콘솔-gcp-ai-usage-caps-console-연결)
9. [4단계-C: 직접 만든 포털·에이전트 연결](#9-4단계-c-직접-만든-포털에이전트-연결)
10. [5분 동작 확인](#10-5분-동작-확인)
11. [운영하면서 자주 하는 일](#11-운영하면서-자주-하는-일)
12. [자주 막히는 곳](#12-자주-막히는-곳)
13. [다음에 읽을 문서](#13-다음에-읽을-문서)

---

## 0. 한눈에 보기

![설치 4단계: 설치 전 점검, Caps API 설치, 기본 한도 정책, 대시보드 연결. 단계마다 담당자와 결과물](assets/quickstart/setup-flow.png)

| 단계 | 하는 일 | 누가 | 결과물 |
|---|---|---|---|
| 1 | 설치 전 점검 | 클라우드 관리자 | 빠진 권한·API·정책 목록 |
| 2 | Caps API 설치 (허브 1번) | 클라우드 관리자 (+ 조직 관리자 1회) | **API 주소**, **부트스트랩 관리자 키** |
| 3 | 기본 한도 정책 | 거버넌스 담당 | 예: Antigravity 1인 월 US$1, 자동 정지 |
| 4 | 대시보드 연결 (필요한 것만) | 대시보드 담당 | 대시보드마다 **전용 키 1개** |

설치가 끝나면 아래 구조가 됩니다. 스포크 프로젝트의 AI 사용 로그(메타데이터와 토큰 수만)가 허브로 모이고, Caps API가
사람별로 집계합니다. 한도를 넘은 사람은 집행 작업이 IAM 거부 정책으로 막습니다. 대시보드와 포털은 각자 받은 키로
Caps API만 호출합니다.

![Caps API 구성도: 허브 프로젝트(Caps API, BigQuery, Pub/Sub, Secret Manager, Cloud Storage, 집행 작업, 단가 동기화), 스포크 프로젝트(Cloud Logging, IAM 거부 정책), 대시보드와 포털(AI Control Plane, caps-console, 자체 포털)](assets/quickstart/architecture.png)

> [!IMPORTANT]
> **Caps API는 회사(고객사)마다 하나, 키는 대시보드마다 하나**입니다. 내부 대시보드와 고객용 콘솔이 같은 Caps API를
> 쓰더라도 키는 따로 발급합니다. 그래야 한쪽 키를 폐기해도 다른 쪽은 멈추지 않고, 감사 로그에서 어느 화면이 바꿨는지
> 구분됩니다. 다른 회사·팀이 띄운 API 주소나 키는 쓰지 마세요.

---

## 1. 먼저 알아 둘 용어 5개

| 용어 | 뜻 | 예 |
|---|---|---|
| **허브 프로젝트** | Caps API, 집행 작업, 중앙 로그, 시크릿이 들어가는 **관리용 프로젝트 1개** | `ai-governance-hub` |
| **스포크(관리) 프로젝트** | 사람들이 실제로 Antigravity, Gemini Platform, Gemini Enterprise를 쓰는 프로젝트. 로그 싱크와 권한 바인딩만 생깁니다 | `team-a-prod`, `team-b-dev` |
| **부트스트랩 관리자 키** | 설치가 끝나면 허브 Secret Manager(`gcp-ai-usage-caps-api-bootstrap-key`)에 저장되는 `admin` 키. **키 발급에만** 쓰고 대시보드에 넣지 않습니다 | (화면에 출력되지 않음) |
| **범위(scope) 키** | 대시보드·포털마다 발급하는 최소 권한 키. `gcpai_...` 형식, 발급 때 한 번만 보입니다 | `usage:read,caps:read` |
| **표면(surface)** | 한도를 계산하고 막는 AI 서비스 단위 | `antigravity`, `gemini_platform`, `gemini_enterprise` |

허브도 자동으로 관리 대상에 포함됩니다. 프로젝트가 하나뿐이면 그 프로젝트가 허브이자 유일한 관리 대상입니다.

---

## 2. 허브 프로젝트 고르기

### 2.1 추천: 거버넌스 전용 프로젝트를 새로 만든다

| 상황 | 허브로 쓸 프로젝트 | 스포크 |
|---|---|---|
| **일반적인 회사 (권장)** | AI 거버넌스 전용으로 **새로 만든 프로젝트** (예: `ai-governance-hub`). 빈 프로젝트여도 됩니다 | AI를 쓰는 프로젝트 전부 (`--managed-projects`) |
| 프로젝트가 많고 폴더로 정리되어 있음 | 위와 같음 | 폴더 단위 (`--scope-type folder`). 나중에 생기는 프로젝트도 자동 포함 |
| PoC, 프로젝트 1개만 씀 | 그 프로젝트 | 없음 (허브 하나로 끝) |
| 이미 플랫폼팀 공용 관리 프로젝트가 있음 | 그 공용 관리 프로젝트 | AI를 쓰는 프로젝트 전부 |

새로 만든다면 Google Cloud 콘솔의 **프로젝트 만들기**에서 조직을 고르고 만든 뒤, **결제**에서 결제 계정을 연결합니다.
이미 결제가 연결된 프로젝트를 허브로 쓰면 이 단계는 필요 없습니다. 결제가 빠져 있으면 1단계 점검이 연결 명령을 알려 줍니다.

**허브는 이런 프로젝트가 좋습니다.**

- **조직(Organization) 안에 있는 프로젝트.** IAM 거부 정책(실제 403 차단)과 모델 조직 정책은 조직이 있어야 동작합니다. 조직이 없으면 사용량·한도·알림만 되고 차단은 기록·통지만 됩니다(`notify_only`).
- **결제 계정이 연결된 프로젝트.** 연결이 없으면 점검 단계에서 정확한 연결 명령을 보여 주고 멈춥니다.
- **오래 유지되는 프로젝트.** 정책, 키 해시, 감사 기록이 허브에 쌓입니다. 개인 샌드박스나 곧 지울 테스트 프로젝트는 피합니다.
- **관리자만 접근하는 프로젝트.** 부트스트랩 관리자 키가 허브의 Secret Manager에 있습니다. 개발자가 Owner인 프로젝트는 피합니다.
- **스포크와 같은 조직(가능하면 같은 VPC Service Controls 경계).** 다른 조직이면 그 조직에서도 조직 역할을 따로 받아야 하고, 경계가 다르면 ingress/egress 규칙이 필요합니다(점검이 규칙을 만들어 줍니다).

### 2.2 스포크에 꼭 넣어야 하는 프로젝트

- **Antigravity 사용 로그가 쌓이는 프로젝트**: Gemini Enterprise 구독(라이선스)을 연결한 프로젝트, 개발자가 Antigravity에서 고르는 Google Cloud 프로젝트. 이 프로젝트에 `inference_response` 로그가 남습니다.
- **Gemini Platform을 호출하는 프로젝트**: 사내 앱, 노트북, 에이전트가 `aiplatform.googleapis.com`을 부르는 프로젝트.
- **Gemini Enterprise 앱이 있는 프로젝트**(요청 수와 앱별 모델 관리).

> [!TIP]
> 어디서 쓰는지 모르겠다면 일단 아는 프로젝트만 넣고 설치한 뒤, `GET /v1/admin/readiness`와 사용량 화면을 보고
> 빠진 프로젝트를 [11.1](#111-스포크-프로젝트-추가)대로 추가하면 됩니다. 폴더 스코프를 쓰면 이 걱정이 없습니다.

### 2.3 대시보드는 어느 프로젝트에 띄우나요?

| 대시보드 | 권장 위치 | 이유 |
|---|---|---|
| AI Control Plane (내부) | 허브 또는 기존 운영 프로젝트 | 감사 로그·결제 내보내기도 읽으므로 그 데이터가 있는 프로젝트가 편합니다 |
| caps-console (고객용) | 허브 또는 별도 프로젝트 | Caps API만 호출합니다. 다른 Google Cloud 권한이 필요 없습니다 |
| 자체 포털 | 어디든 | 키 하나와 HTTPS 호출만 있으면 됩니다 |

리전은 Caps API와 같은 리전(기본 `asia-northeast3`)을 권장합니다.

---

## 3. 사전 준비 체크리스트

### 3.1 내 값 한 번에 저장하기

아래 블록에서 **`HUB` 값만 내 허브 프로젝트 ID로 바꿔** Cloud Shell에 한 번 붙여 넣으세요. 나머지는 필요할 때만 채웁니다. 값이 `~/caps-quickstart.env`에 저장되고,
이 문서의 다른 명령은 모두 이 값을 그대로 씁니다. Cloud Shell이 끊겼다가 다시 열리면 `source ~/caps-quickstart.env`만 다시 실행합니다.

```bash
cat > ~/caps-quickstart.env <<'EOF'
export HUB="ai-governance-hub"     # [필수] 허브 프로젝트 ID
export REGION="asia-northeast3"    # [기본값] 리전 (asia-northeast3 = 서울)
export SPOKES=""                   # [선택] AI를 쓰는 다른 프로젝트 ID, 쉼표로 구분 (예: team-a-prod,team-b-dev)
export ADMIN_EMAIL=""              # [선택] 대시보드 관리자 이메일 (비우면 지금 로그인한 계정)
export FOLDER_ID=""                # [선택] 폴더 단위로 설치할 때만 폴더 ID
export WORKER_POOL=""              # [선택] Cloud Build 기본 풀이 막힌 조직만: projects/P/locations/REGION/workerPools/W
EOF
source ~/caps-quickstart.env && gcloud config set project "$HUB"
```

값을 모르면 아래로 확인합니다.

| 값 | 꼭 넣나요? | 확인 방법 |
|---|---|---|
| `HUB` | **필수** | `gcloud projects list --format="value(projectId)"` |
| `REGION` | 기본값 `asia-northeast3`(서울) | 회사 리소스 위치 정책(`constraints/gcp.resourceLocations`)이 허용하는 리전 |
| `SPOKES` | 선택. 비우면 허브만 관리 | 위와 같은 목록에서 AI를 쓰는 프로젝트 |
| `ADMIN_EMAIL` | 선택. 비우면 지금 로그인한 계정 | `gcloud config get-value account` |
| `FOLDER_ID` | 선택. 폴더 단위 설치(5단계 B)에만 | `gcloud resource-manager folders list --organization=$(gcloud organizations list --format="value(name)" --limit=1)` |
| `WORKER_POOL` | 선택. 조직 정책 `cloudbuild.allowedWorkerPools`나 VPC-SC 때문에 Cloud Build 기본 풀을 못 쓸 때만. 풀 리전은 `REGION`과 같아야 하고, 풀에서 PyPI(`pip install`)로 나갈 수 있어야 합니다 | `gcloud builds worker-pools list --region "$REGION" --format="value(name)"` |

값이 비어 있으면 그 값을 쓰는 옵션(`--managed-projects`, `--admins`, `--worker-pool` 등)은 명령에서 자동으로 빠집니다.

### 3.2 권한: 누가 무엇을 해야 하나

| 누가 | 필요한 권한 | 왜 |
|---|---|---|
| **설치하는 사람** | 허브 **Owner** (또는 Caps API README 12.1의 역할 목록) | 서비스 계정, Cloud Run, 시크릿, 싱크 생성 |
| 위와 같음 | 스포크마다 `roles/serviceusage.serviceUsageAdmin`, `roles/resourcemanager.projectIamAdmin`, `roles/logging.configWriter` | 스포크 API 활성화, 로그 싱크, 권한 바인딩 |
| **조직 관리자 (1회)** | 조직에 `roles/resourcemanager.organizationAdmin` | `--grant-org-roles`로 차단용 조직 역할(IAM Deny 관리자, 조직 정책 관리자) 부여. 설치하는 사람에게 이 권한이 없으면 `--grant-org-roles` 없이 설치하고, 완료 화면에 나오는 명령을 조직 관리자에게 전달합니다 |
| **Gemini Enterprise 관리자** | Gemini Enterprise 관리 콘솔 | Antigravity **메타데이터 로깅** 켜기 (3.3) |
| 대시보드 설치하는 사람 | 허브의 부트스트랩 키 시크릿 읽기 (`roles/secretmanager.secretAccessor`) | 대시보드 전용 키를 자동 발급할 때만 |

내 계정이 허브에서 어떤 역할을 갖고 있는지는 이렇게 봅니다.

```bash
gcloud projects get-iam-policy "$HUB" --flatten="bindings[].members" \
  --filter="bindings.members:user:$(gcloud config get-value account)" --format="value(bindings.role)"
```

> [!NOTE]
> 결제 데이터 읽기 권한(Billing Export, 결제 계정 뷰어)은 **필요 없습니다.** 비용은 로그의 토큰 수 × 공식 SKU
> 목록가로 계산합니다(정가 기준 추정).

### 3.3 서비스별 준비

- [ ] **Antigravity 메타데이터 로깅 켜기 (가장 많이 빠뜨림).** Gemini Enterprise > 설정 > AI developer tools > 규정 준수 > **Metadata logging**. 기본값은 꺼짐입니다. 위치(`global`, `us`, `eu`)마다 따로 켜야 하며, **`global`이 꺼져 있으면 기본 라우팅 호출이 로그를 남기지 않습니다.** 프롬프트·응답 로깅은 켤 필요가 없습니다.
- [ ] 개발자는 Antigravity에 **구독(라이선스) 방식**으로 로그인합니다(Use a Google Cloud project / Use Business Account). ADC나 종량제 로그인은 사람별 토큰 로그가 남지 않아 사람별 한도를 걸 수 없습니다.
- [ ] Gemini Platform 호출은 `vertexai=True` + OAuth/ADC를 권장합니다. AI Studio 키(`generativelanguage.googleapis.com`)와 Express Mode 키는 사람별 추적·차단 대상이 아닙니다. 설치 시 허브와 스포크 프로젝트에 `aiplatform.googleapis.com`(API 활성화 자체는 무료)과 추론 요청 메타데이터 로깅(`inference_request`)이 자동으로 켜집니다(`--skip-vertex-logging`으로 건너뛸 수 있음). 권한 부족 등으로 자동 설정에 실패했거나 나중에 `aiplatform.googleapis.com`을 직접 켠 경우 2단계 설치 명령을 다시 실행(또는 `POST /v1/projects/{project}/vertex-logging/enable` 호출)하세요.
- [ ] Gemini Enterprise 앱이 없어도 설치됩니다(해당 항목만 `not_applicable`).

### 3.4 도구

- **Cloud Shell 권장**: `gcloud`, `python3`, `curl`, `git`이 이미 있습니다.
- 로컬에서 하려면 `gcloud auth login`을 먼저 실행합니다.

---

## 4. 1단계: 설치 전 점검 (아무것도 만들지 않음)

```bash
source ~/caps-quickstart.env
CAPS_API_REF=v1.12.2 bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/v1.12.2/scripts/install.sh) \
  --preflight-only --project "$HUB" --region "$REGION" ${SPOKES:+--managed-projects "$SPOKES"}
```

점검이 끝나면 리포트(`install-report-YYYYMMDD-HHMM.md`)가 생성되며 상태는 아래 세 가지 중 하나입니다.

- **`[정상] 설치 준비 완료`** (`ready`, 종료 코드 `0`): 그대로 2단계로 넘어갑니다. 새 프로젝트에서 아직 꺼져 있는 API, 아직 없는 데이터세트·싱크·서비스 계정 등은 콘솔에 **`[자동 처리 예정]`**(리포트의 **`자동 처리 예정`**)으로 표시되며 설치 스크립트가 자동으로 생성·활성화하므로 설치를 막지 않습니다.
- **`[주의] 설치 가능(경고 N)`** (`ready_with_warnings`, 종료 코드 `1`): 설치를 진행할 수 있습니다. 경고 항목(예: 쿼터 증설 연락처 미입력, 메타데이터 로깅 꺼짐 등)은 설치 후에 설정해도 됩니다.
- **`[차단] 설치 불가(조치 필요 N)`** (`blocked`, 종료 코드 `2`): 설치 스크립트가 자동으로 고칠 수 없는 항목(결제 미연결, 설치 계정 권한 부족, 조직 정책/VPC-SC 차단 등)이 있습니다. 리포트 3장의 조치 명령이나 4장의 담당자별 요청 메일 초안으로 조치한 뒤 다시 점검합니다.

---

## 5. 2단계: Caps API 설치

상황에 맞는 명령 **하나만** 실행합니다. 중간에 멈추면 원인을 고치고 **같은 명령을 다시 실행**하면 이어서 끝납니다.

**A. 기본: 허브 (+ 스포크가 있으면 함께)**

```bash
source ~/caps-quickstart.env
CAPS_API_REF=v1.12.2 bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/v1.12.2/scripts/install.sh) \
  --project "$HUB" --region "$REGION" --timezone Asia/Seoul --grant-org-roles \
  ${SPOKES:+--managed-projects "$SPOKES"} ${ADMIN_EMAIL:+--quota-contact-email "$ADMIN_EMAIL"} \
  ${WORKER_POOL:+--worker-pool "$WORKER_POOL"}
```

**B. 폴더 아래 모든 프로젝트 (나중에 생기는 프로젝트 자동 포함)**

```bash
source ~/caps-quickstart.env
CAPS_API_REF=v1.12.2 bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/v1.12.2/scripts/install.sh) \
  --project "$HUB" --region "$REGION" --timezone Asia/Seoul --grant-org-roles \
  --scope-type folder --scope-ids "$FOLDER_ID" --aggregated-sink ${WORKER_POOL:+--worker-pool "$WORKER_POOL"}
```

- 조직 관리자 권한이 없으면 `--grant-org-roles`를 빼고 설치합니다. 사용량·비용·한도·알림은 바로 동작하고, 차단은 조직 관리자가 출력된 명령을 실행한 뒤부터 동작합니다.
- BigQuery 위치를 리전과 다르게 하려면 `--dataset-location US`처럼 붙입니다.
- BigQuery를 쓰지 않으려면 `--usage-source logging`을 붙입니다. Gemini Enterprise 요청 수를 볼 수 없고, 조회 기간은 로그 보존 기간까지이며, 프로젝트 15개까지 권장합니다([운영 가이드 12.3](operations-runbook.md)).
- `v1.7.2`부터 신규 설치 시 `--timezone`을 생략해도 `--region`에 맞는 기본 시간대(`asia-northeast3` -> `Asia/Seoul`, `asia-northeast1/2` -> `Asia/Tokyo`, 미매핑 `UTC`)가 API 서비스와 Enforcer Job 모두에 자동 설정됩니다. 명시적으로 `--timezone UTC` 등을 주거나 기존 서비스에 설정된 시간대는 그대로 유지되며, 설치 후에도 `PUT /v1/caps/policy`의 `workspace_timezone`으로 재배포 없이 바꿀 수 있습니다.
- 허브·스포크 프로젝트에 `aiplatform.googleapis.com`이 꺼져 있으면 설치 5단계에서 자동으로 API를 활성화(무료)하고 Gemini Platform 추론 요청 메타데이터 로깅(`inference_request`)을 켭니다. 원치 않으면 `--skip-vertex-logging`을 붙이세요. 권한 부족 등으로 실패하면 설치 결과 리포트 경고에 조치 명령이 기록됩니다.
- 조직 ID는 허브 프로젝트에서 자동으로 찾습니다. 설치 버전은 검증된 릴리스로 고정되어 있습니다.

### 설치가 끝나면 확인할 것

아래 블록은 API 주소(`BASE`)를 찾아 3.1의 파일에 함께 저장합니다. 이후 단계는 이 값을 씁니다.

```bash
source ~/caps-quickstart.env
BASE=$(gcloud run services describe gcp-ai-usage-caps-api --region "$REGION" --project "$HUB" --format 'value(status.url)')
echo "export BASE=\"$BASE\"" >> ~/caps-quickstart.env && echo "$BASE"

curl -s "$BASE/v1/health"; echo                # {"status":"ok","version":"1.12.2", ...}

ADMIN=$(gcloud secrets versions access latest --secret=gcp-ai-usage-caps-api-bootstrap-key --project="$HUB")
curl -s "$BASE/v1/admin/readiness?refresh=true" -H "Authorization: Bearer $ADMIN" \
  | python3 -c 'import json,sys; print("readiness:", json.load(sys.stdin).get("overall"))'   # ready 또는 ready_with_warnings
unset ADMIN
```

> [!CAUTION]
> `$ADMIN`(부트스트랩 관리자 키)은 키 발급과 점검에만 쓰고, 대시보드·포털·스크립트 파일에 넣지 마세요.
> 위 블록도 `ADMIN`은 파일에 저장하지 않습니다. 쓰고 나면 `unset ADMIN`.

---

## 6. 3단계: 기본 한도 정책 정하기

정책은 회사 전체에 하나입니다. 내부 대시보드(**Antigravity 통제 > 한도 정책 > 정책 편집**)나 고객용 콘솔(**정책** 탭)에서
바꿔도 되고, API로 바로 넣어도 됩니다. 아래는 "Antigravity만, 1인 월 US$1, 한국 시간 매월 1일 00:00 초기화,
넘으면 자동 정지" 예입니다.

```bash
source ~/caps-quickstart.env
ADMIN=$(gcloud secrets versions access latest --secret=gcp-ai-usage-caps-api-bootstrap-key --project="$HUB")
curl -s -X PUT "$BASE/v1/caps/policy" -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" -d '{
  "metered_surfaces": ["antigravity"],
  "default_block_services": ["antigravity"],
  "cost_cap": 1,
  "currency": "USD",
  "period": "monthly",
  "window": "calendar",
  "reset_day": 1,
  "reset_time": "00:00",
  "reset_timezone": "Asia/Seoul",
  "enforcement_mode": "auto"
}'
unset ADMIN
```

| 필드 | 의미 | 처음에 권장 |
|---|---|---|
| `metered_surfaces` | 한도에 합산할 서비스 | 처음엔 `["antigravity"]`부터 |
| `cost_cap` | 1인 기본 한도 (`currency` 기준, 0이면 끔) | 작은 값으로 시작 |
| `enforcement_mode` | `auto` = 넘으면 자동 정지, `manual` = 검토 대기열에만 올림 | 처음 1~2주는 `manual`로 관찰 후 `auto` |
| `reset_timezone` | 초기화 기준 시간대 | `Asia/Seoul` |

개인별 예외(특정 사람만 한도 상향, 항상 허용)는 대시보드의 예외 규칙이나 `PUT /v1/caps/users/{email}`로 넣습니다.
예외는 누구나 나중에 추가할 수 있으므로, 기본 정책은 보수적으로 두는 편이 안전합니다.

---

## 7. 4단계-A: 내부 대시보드 (AI Control Plane) 연결

[`ai-control-plane`](https://github.com/ldu1225/ai-control-plane)은 Gemini Enterprise, Gemini Notebook, Gemini Platform,
Model Armor, FinOps까지 보는 **운영자용 통합 콘솔**입니다. 사람별 사용량·한도·차단·집행은 이 Caps API에서 읽고 씁니다.

```bash
source ~/caps-quickstart.env
ACP_REF=v2.13.3 bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/v2.13.3/scripts/install.sh) \
  --project "$HUB" --region "$REGION" \
  --caps-api-url "$BASE" --caps-api-project "$HUB" \
  ${ADMIN_EMAIL:+--admins "$ADMIN_EMAIL"} ${SPOKES:+--link-projects "$SPOKES"} \
  ${WORKER_POOL:+--worker-pool "$WORKER_POOL"}
```

> [!TIP]
> 신규 환경에서 Caps API와 AI Control Plane을 처음부터 한 번에 같이 설치하려면 통합 설치 스크립트
> (`ACP_REF=v2.13.3 bash <(curl -fsSL https://github.com/ldu1225/ai-control-plane/raw/v2.13.3/scripts/install_all.sh) --project "$HUB" --region "$REGION"`, 또는 로컬 체크아웃의 `bash scripts/install_all.sh`)를 사용할 수 있습니다.
> 이미 2단계에서 Caps API를 설치했다면 위의 `scripts/install.sh` 명령으로 연결하는 편이 빠릅니다.

| 옵션 | 넣는 값 |
|---|---|
| `--project` | 대시보드를 띄울 프로젝트 (보통 허브) |
| `--caps-api-url` | 5단계에서 저장한 `$BASE` |
| `--caps-api-project` | Caps API가 설치된 **허브**. 설치가 부트스트랩 키로 **이 대시보드 전용 키**(`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`, `models:write`)를 발급해 Secret Manager(`ai-control-plane-caps-api-key`)에 바로 저장합니다. 화면에 출력하지 않고, 다시 실행하면 재사용합니다 |
| `--link-projects` | 같이 볼 프로젝트 (Caps API 스포크와 같게 맞추면 화면이 일치합니다) |

다시 실행할 때(같은 Cloud Shell)는 `--project`만 줘도 저장된 설정(`~/ai-control-plane/deploy.<프로젝트>.env`)을 재사용합니다. 다른 PC나 다른 관리자가 실행할 때는 위 명령을 그대로 다시 붙여 넣습니다.

설치는 배포 전에 `GET /v1/health`와, 발급한 키로 `GET /v1/caps/policy`가 되는지 먼저 확인합니다.

**연결 확인**: 대시보드 상단 바의 **데이터 소스** 아이콘 > **Caps API** 항목이 `연결됨 · 버전 1.12.2`이면 성공입니다.
**Antigravity 통제** 화면에 정책(예: `US$1 · 월별 · Asia/Seoul`)과 `마지막 실행: N분 전 · 성공`이 보이면 집행까지 연결된 것입니다.

키를 새로 바꾸려면 같은 명령에 `--rotate-caps-api-key`를 붙여 다시 실행합니다.

---

## 8. 4단계-B: 고객용 콘솔 (gcp-ai-usage-caps-console) 연결

[`gcp-ai-usage-caps-console`](https://github.com/ldu1225/gcp-ai-usage-caps-console)은 **Caps REST API만으로 동작하는
가벼운 고객용 콘솔**입니다. Google Cloud API를 직접 부르지 않으므로 콘솔 서비스 계정에는 시크릿 읽기 권한만 있습니다.

```bash
source ~/caps-quickstart.env
cd ~ && { git -C gcp-ai-usage-caps-console pull -q 2>/dev/null \
  || git clone -q https://github.com/ldu1225/gcp-ai-usage-caps-console.git; } && cd gcp-ai-usage-caps-console

# 1) 콘솔 로그인 비밀번호 해시 만들기 (12자 이상, 입력값은 화면에 보이지 않음)
export DASHBOARD_ADMIN_PASSWORD_HASH=$(python3 -c 'import getpass, sys; sys.path.insert(0, "."); from app.security import hash_password; print(hash_password(getpass.getpass("Admin password (12+ chars): ")))')

# 2) 배포 (전용 키는 스크립트가 허브의 부트스트랩 키로 발급해 Secret Manager에 저장)
PROJECT_ID="$HUB" CAPS_API_BASE_URL="$BASE" HUB_PROJECT="$HUB" SPOKE_PROJECTS="$SPOKES" \
CAPS_API_PROJECT="$HUB" REGION="$REGION" WORKER_POOL="$WORKER_POOL" bash deploy.sh
```

| 변수 | 넣는 값 |
|---|---|
| `PROJECT_ID` | 콘솔을 띄울 프로젝트 |
| `CAPS_API_BASE_URL` | 5단계에서 저장한 `$BASE` |
| `HUB_PROJECT`, `SPOKE_PROJECTS` | 화면의 프로젝트 필터에 보일 허브·스포크 (Caps API 설치 때와 같게) |
| `WORKER_POOL` | 3.1의 값(비어 있으면 기본 풀). 기본 풀이 막혀 있는데 비어 있으면 스크립트가 바로 멈추고 알려 줍니다 |
| `CAPS_API_PROJECT` | Caps API가 설치된 허브. 콘솔 전용 키(`usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`, `models:write`)를 발급해 `caps-dashboard-api-key`에 저장합니다 |

마지막 줄에 콘솔 주소가 출력됩니다. 접속해서 1)에서 정한 비밀번호로 로그인합니다. 헤더의 **API 호출 보기** 버튼을
누르면 화면 동작마다 호출한 Caps API 요청이 실시간으로 보입니다(키와 Authorization 헤더는 기록하지 않음).
고객 시연이나 연동 설명에 그대로 쓸 수 있습니다.

로컬에서 먼저 보고 싶다면 `.env.example`을 `.env`로 복사해 값을 넣고 `python3 server.py` 후
`http://localhost:8090`에 접속합니다(이 경우 키는 [9.1](#91-용도별-키-발급)대로 따로 발급해 `CAPS_API_KEY`에 넣습니다).

---

## 9. 4단계-C: 직접 만든 포털·에이전트 연결

이미 사내 포털이나 Gemini Enterprise 에이전트가 있다면, 키 하나만 발급해 REST로 호출하면 됩니다.

### 9.1 용도별 키 발급

```bash
source ~/caps-quickstart.env
git clone https://github.com/ldu1225/gcp-ai-usage-caps-api.git && cd gcp-ai-usage-caps-api

# 조회만 하는 에이전트 (만료일 지정)
bash scripts/issue_api_key.sh --project "$HUB" --region "$REGION" --name ge-agent \
  --scopes usage:read,caps:read --expires 2027-06-30T00:00:00Z

# 출력하지 않고 포털 프로젝트의 Secret Manager에 바로 저장 (PORTAL_PROJECT만 바꾸세요)
PORTAL_PROJECT="$HUB"
bash scripts/issue_api_key.sh --project "$HUB" --region "$REGION" --name ai-portal \
  --store-secret "$PORTAL_PROJECT/ai-portal-caps-key"

# 목록 / 즉시 폐기 (KEY_ID는 목록에서 확인)
bash scripts/issue_api_key.sh --project "$HUB" --region "$REGION" --list
bash scripts/issue_api_key.sh --project "$HUB" --region "$REGION" --revoke KEY_ID
```

| 용도 | 권장 scope |
|---|---|
| 사용량·비용 보고서, 조회용 챗봇 | `usage:read` |
| 한도 현황까지 보여 주는 포털 | `usage:read,caps:read` |
| 한도 변경·차단까지 하는 관리 포털 | `usage:read,caps:read,caps:write,users:write` |
| 모델 허용·차단까지 | 위 + `models:read,models:write` |
| 쿼터 조회·상향 요청 | `quotas:read,quotas:write` |

`admin` scope는 대시보드에 주지 마세요. 키 발급·웹훅·점검 전용입니다.

### 9.2 첫 호출

```bash
source ~/caps-quickstart.env
read -rsp "Caps API key (gcpai_...): " KEY; echo     # 발급된 키를 붙여 넣기 (화면에 보이지 않음)

# 이번 달 Antigravity 사용자별 사용량
curl -s "$BASE/v1/usage/users?surface=antigravity&start=$(date +%Y-%m-01)&end=$(date +%Y-%m-%d)&limit=50" \
  -H "Authorization: Bearer $KEY"

# 사람별 한도 상태 (active / over_cap / suspended / block)
curl -s "$BASE/v1/caps/users" -H "Authorization: Bearer $KEY"

# 즉시 차단 / 해제 (users:write) - TARGET만 바꾸세요
TARGET="alice@company.com"
curl -s -X POST "$BASE/v1/users/${TARGET/@/%40}/block" -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"services":["antigravity"],"reason":"보안 점검"}'
curl -s -X POST "$BASE/v1/users/${TARGET/@/%40}/unblock" -H "Authorization: Bearer $KEY"
```

Python은 표준 라이브러리만 쓰는 [`examples/python/caps_client.py`](../examples/python/caps_client.py)를 복사해 씁니다.
전체 경로와 요청·응답 형식은 [`openapi.yaml`](../openapi.yaml)(또는 `GET $BASE/v1/openapi.yaml`)에 있습니다.

> [!WARNING]
> 키는 **서버 쪽(BFF)에만** 두세요. 브라우저 자바스크립트나 모바일 앱에 넣으면 누구나 꺼낼 수 있습니다.
> AI Control Plane과 caps-console도 브라우저가 Caps API를 직접 부르지 않고 서버가 대신 호출합니다.

---

## 10. 5분 동작 확인

아래 블록을 그대로 붙여 넣으면 1~6번을 한 번에 확인합니다(부트스트랩 키로 읽기만 하고, 6번은 시험 집행이라 아무도 정지되지 않습니다).

```bash
source ~/caps-quickstart.env
ADMIN=$(gcloud secrets versions access latest --secret=gcp-ai-usage-caps-api-bootstrap-key --project="$HUB")
H="Authorization: Bearer $ADMIN"
echo "1) health    : $(curl -s "$BASE/v1/health")"
echo "2) readiness : $(curl -s "$BASE/v1/admin/readiness?refresh=true" -H "$H" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("overall"))')"
echo "3) usage     : $(curl -s "$BASE/v1/usage/users?surface=antigravity&start=$(date +%Y-%m-01)&end=$(date +%Y-%m-%d)" -H "$H" | head -c 300)"
echo "4) policy    : $(curl -s "$BASE/v1/caps/policy" -H "$H" | head -c 300)"
echo "5) last run  : $(curl -s "$BASE/v1/audit-logs?action=caps.enforce&limit=1" -H "$H" | head -c 300)"
echo "6) dry run   : $(curl -s -X POST "$BASE/v1/caps/enforce" -H "$H" -H 'Content-Type: application/json' -d '{"dryRun": true}' | head -c 300)"
unset ADMIN H
```

| # | 확인 | 정상 |
|---|---|---|
| 1 | API 살아 있음 | `"status":"ok"` |
| 2 | 환경 준비 | `ready` 또는 `ready_with_warnings` |
| 3 | 로그가 들어옴 (Antigravity를 한 번 쓰고 수 분 뒤) | 내 이메일과 토큰 수 |
| 4 | 정책 적용 | 3단계에서 넣은 값 |
| 5 | 집행이 돎 | 최근 5분 안의 기록 |
| 6 | 시험 집행 | `"mode":"dry_run"` |
| 7 | 내부 대시보드 | 데이터 소스 > Caps API가 연결됨, 버전 표시 |
| 8 | 고객용 콘솔 | 로그인 후 개요의 사용자 표에 실제 사용자 |

실제 403 차단까지 확인하고 싶다면 사람 계정 대신 테스트 서비스 계정으로 검증하는 [실환경 E2E](live-e2e-test.md)를 쓰세요.

---

## 11. 운영하면서 자주 하는 일

### 11.1 스포크 프로젝트 추가

3.1의 `SPOKES`에 새 프로젝트를 **덧붙인 전체 목록**으로 바꾸고, 2단계 설치 명령을 다시 실행합니다. 기존 프로젝트를
빼먹으면 그 프로젝트는 관리 대상에서 빠집니다.

```bash
sed -i.bak 's/^export SPOKES=.*/export SPOKES="team-a-prod,team-b-dev,team-new"/' ~/caps-quickstart.env
source ~/caps-quickstart.env
CAPS_API_REF=v1.12.2 bash <(curl -fsSL https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/v1.12.2/scripts/install.sh) \
  --project "$HUB" --region "$REGION" --timezone Asia/Seoul --grant-org-roles ${SPOKES:+--managed-projects "$SPOKES"} \
  ${WORKER_POOL:+--worker-pool "$WORKER_POOL"}
```

폴더 스코프로 설치했다면 새 프로젝트는 자동 포함됩니다(실시간 이벤트 싱크와 Gemini Platform 추론 로그를 켜려면 한 번 더 실행).
대시보드 쪽도 7단계(`--link-projects`)와 8단계(`SPOKE_PROJECTS`) 명령을 같은 값으로 다시 실행합니다.

### 11.2 키 교체·폐기

| 대상 | 방법 |
|---|---|
| AI Control Plane | 7단계 명령에 `--rotate-caps-api-key`를 붙여 다시 실행 (이전 키는 Caps API에서 폐기) |
| caps-console | 8단계 2) 명령 앞에 `ROTATE_API_KEY=1`을 붙여 다시 실행 |
| 자체 포털 | `issue_api_key.sh --name ...`로 새 키 발급 → 교체 → `--revoke OLD_KEY_ID` |
| 유출이 의심될 때 | 바로 `issue_api_key.sh --revoke KEY_ID` |

### 11.3 버전 올리기

2단계 설치 명령의 `v1.12.2`(두 군데)을 새 릴리스 번호로 바꿔 다시 실행합니다. 정책, 키, 기록은 그대로 남습니다.
릴리스 노트: [CHANGELOG.md](../CHANGELOG.md).

### 11.4 삭제

| 대상 | 방법 |
|---|---|
| Caps API (기본: 데이터·IAM 보존) | `cd ~/gcp-ai-usage-caps-api && bash scripts/teardown.sh --project "$HUB" ${SPOKES:+--managed-projects "$SPOKES"}` (스포크 싱크까지 정리, 데이터·IAM·IAM Deny 정책은 보존) |
| Caps API (완전 정리) | `--delete-data`(상태·빌드 버킷, Artifact Registry, Caps 생성 BigQuery 데이터세트, 부트스트랩 시크릿 삭제), `--delete-iam`(바인딩 회수 후 서비스 계정·커스텀 역할·Caps Deny 정책·오버플로 태그 정리, 바인딩 미회수 시 툼스톤 방지를 위해 SA 삭제 중단), 또는 둘 다 포함하는 `--delete-all` 지정. 같은 조직에 다른 Caps 허브가 있거나 조직 IAM을 읽지 못하면 공유 조직 태그·역할·Deny 정책은 fail-closed로 보존 |
| 비대화형 실행 (CI·파이프) | 기본값 `CAPS_API_TEARDOWN_REQUIRE_YES=1`이므로 터미널이 없는 실행은 `-y`/`--yes`를 반드시 전달해야 합니다(`--dry-run`은 묻지 않음, 임시 레거시 호환은 `CAPS_API_TEARDOWN_REQUIRE_YES=0`) |
| AI Control Plane | 저장소 README의 [15. 삭제](https://github.com/ldu1225/ai-control-plane#15-삭제). Caps API와 그 안의 한도·차단은 지우지 않습니다 |
| caps-console | `gcloud run services delete caps-dashboard --region "$REGION" --project "$HUB"` 후 시크릿 3개(`caps-dashboard-api-key`, `caps-dashboard-session-secret`, `caps-dashboard-admin-hash`) 삭제, 키는 `issue_api_key.sh --revoke`로 폐기 |

---

## 12. 자주 막히는 곳

| 증상 | 원인 | 해결 |
|---|---|---|
| 명령이 `HUB: unbound variable` 또는 빈 값으로 실패 | Cloud Shell이 다시 열려 3.1의 값이 사라짐 | `source ~/caps-quickstart.env` |
| Antigravity 사용자가 0명 | 메타데이터 로깅이 꺼짐(특히 `global`), 또는 로그가 남는 프로젝트가 스포크에 없음 | 3.3대로 켜고, 그 프로젝트를 스포크에 추가 (11.1) |
| 스포크의 Gemini Platform 사용량이 0 | 스포크에 `aiplatform.googleapis.com` 또는 추론 요청 로깅(`inference_request`)이 꺼져 있음 | 2단계 설치 명령을 다시 실행(자동 활성화)하거나, API를 수동으로 켠 뒤 `POST /v1/projects/{project}/vertex-logging/enable` 호출 |
| 쓴 사람이 있는데 일부만 보임 | ADC·종량제로 로그인한 개발자 | 구독(라이선스) 로그인으로 안내 |
| 한도를 넘었는데 정지되지 않음 | `enforcement_mode: manual`, 또는 조직 역할 미부여(`notify_only`) | 정책을 `auto`로, 조직 관리자가 출력된 역할 부여 명령 실행 |
| 정지가 바로 안 됨 | IAM 거부 정책 전파 시간 | 보통 1~2분. 진행 중이던 요청은 끝까지 처리됩니다 |
| 대시보드에 `caps_api_not_configured` (503) | Caps API 주소나 키가 없음 | 7단계 명령을 다시 실행 |
| 대시보드 상태가 모두 `UNKNOWN` | 키 폐기·범위 부족(401/403) 또는 Caps API에 닿지 않음 | 키 재발급(11.2), Caps API `/v1/health` 확인 |
| 키 발급 실패 `Cannot read ...-bootstrap-key` | 대시보드 설치자에게 허브 시크릿 읽기 권한 없음 | 허브에서 `roles/secretmanager.secretAccessor` 부여 또는 관리자가 키를 발급해 전달 |
| 점검이 `blocked` (결제) | 허브에 결제 계정 미연결 | 출력된 `gcloud billing projects link ...` 실행 |
| 점검이 `blocked` (VPC-SC) | 경계 밖에서 실행했거나 허브·스포크 경계가 다름 | 출력된 액세스 수준·ingress 규칙 적용, 또는 경계 안에서 실행 |
| 화면마다 날짜 경계가 다름, 대시보드에 "시간대 불일치" 경고 | Caps API 사용량 집계 시간대와 대시보드 시간대 불일치 | AI Control Plane 원클릭 동기화(또는 `PUT /v1/caps/policy` `{"workspace_timezone":"Asia/Seoul","reset_timezone":"Asia/Seoul"}`) 호출, 또는 2단계 명령에 `--timezone Asia/Seoul`을 붙여 재실행 |
| 빌드가 `builds:submit 503`, `constraint ... allowedWorkerPools`, VPC-SC `403 SecurityPolicyViolated`로 실패 | 조직 정책이나 VPC-SC가 Cloud Build 기본 풀을 막음 | 3.1의 `WORKER_POOL`에 허용된 비공개 풀(리전 = `REGION`)을 넣고 같은 명령을 다시 실행. 풀이 인터넷(PyPI)에 못 나가면 미리 빌드한 이미지를 `--image`로 지정 |
| 대시보드 재설치 시 `CAPS_API_BASE_URL is required` | 이 PC에 저장된 설정(`~/ai-control-plane/deploy.<프로젝트>.env`)이 없음 | 7단계 명령을 `--caps-api-url`, `--caps-api-project`까지 그대로 다시 붙여 넣기 |

---

## 13. 다음에 읽을 문서

| 문서 | 언제 |
|---|---|
| [README §12 설치](../README.md#12-설치-원클릭--terraform) | 옵션 전체, Terraform, 조직 정책이 강한 환경 |
| [멀티 프로젝트 배포](multi-project-deployment.md) | 허브·스포크 구조, 서비스 계정별 권한, 폴더 스코프 |
| [사전 점검 체크리스트](preflight-checklist.md) | 점검 항목별 의미와 고치는 방법 |
| [설치 전 환경 요구사항 및 제약 환경 가이드](install-environment-guide.md) | 최소 권한, 조직 정책별 대응, 오프라인/사내망 설치, 지원하지 않는 환경 |
| [차단 로직](enforcement-logic.md) | 안전 게이트 G1~G7, 정지·복원 규칙 |
| [비용 산정 방식](cost-methodology.md) | 금액이 어떻게 계산되는지 |
| [운영 런북](operations-runbook.md) | 장애 대응 |
| [AI Control Plane README §8](https://github.com/ldu1225/ai-control-plane#8-antigravity-사용자별-한도와-정지) | 내부 대시보드의 화면별 Caps API 호출 |
| [caps-console README](https://github.com/ldu1225/gcp-ai-usage-caps-console#readme) | 고객용 콘솔 기능과 로컬 실행 |
