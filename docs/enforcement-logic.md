# 차단(Block) 엔진 상세 — 레퍼런스(`ai-control-plane`)에서 이식한 검증 로직

> 이 문서는 고객 보안·운영 검토용입니다. 이 API의 **모든 차단/해제**(지출 캡 초과, 수동 차단, 사용자별 모델 규칙 위반)는 하나의 엔진을 거칩니다.
> 이 엔진은 레퍼런스 리포지토리 `ldu1225/ai-control-plane`의 `enforcers.py` · `usage_events.py` · `enforce_job.py` · `spend_caps.py`에서 **검증된 로직을 그대로 이식·재구성**하고, 1.2.0에서 **프로젝트 단위(멀티 프로젝트) 집행**으로 확장했습니다.
> 대상 AI 서비스는 Antigravity, Gemini Platform, Gemini Enterprise입니다. 사용자뿐 아니라 **그룹**도 같은 엔진으로 집행됩니다([9장](#9-그룹-groups)).

> **English summary** — One managed IAM Deny v2 policy per attachment point (each managed project, or the folder/organization scope), one deny rule per AI surface. Desired state is computed **per attachment point**: global entries (no `projects`) go to every scope attachment point, project-scoped entries only to `projects/{id}`. A user who overspends in one project is suspended only there (`plan.suspend_projects`); model-rule violations block only in the violating project by default (`models.violation_block_scope`). Safety gates G1–G7 still guard every automatic change; propagation takes ~1–2 minutes.

---

## 1. 한 장 요약

```mermaid
flowchart LR
    subgraph Detect["감지 (Detect)"]
        RT["실시간<br/>Pub/Sub push<br/>(Antigravity · Gemini Platform 추론 로그)"]
        SCH["안전망<br/>Cloud Scheduler 5분<br/>(Enforcer Job)"]
        API["수동<br/>POST /v1/users/{email}/block<br/>POST /v1/caps/enforce"]
    end
    subgraph Decide["판단 (Decide)"]
        CAP["지출 캡 평가<br/>(합산 · 프로젝트별, 금액·토큰·요청수, 기간)"]
        MR["사용자별 모델 규칙<br/>(허용/차단 모델, RPM·TPM·일/월 한도)"]
        GATES["안전 게이트 G1–G7"]
    end
    subgraph Act["집행 (Act)"]
        DENY["IAM Deny v2<br/>관리형 정책 gcp-ai-caps-managed<br/>(부착점별 원하는 상태 계산)"]
        HOOK["Outbound Webhook<br/>(HMAC-SHA256 서명)"]
        AUDIT["감사 로그<br/>(Cloud Logging + 로컬)"]
    end
    RT --> CAP & MR
    SCH --> CAP & MR
    API --> GATES
    CAP --> GATES --> DENY
    MR --> DENY
    DENY --> HOOK & AUDIT
```

| 단계 | 구현 파일 | 레퍼런스 원본 |
|---|---|---|
| IAM Deny v2 정책 읽기·계획·적용 (멀티 룰, **부착점별 desired state**, etag 재시도, 운영 폴링) | [`enforcers.py`](../src/usage_caps_api/services/enforcers.py) | `ai-control-plane/src/controlplane/services/enforcers.py` |
| 캡 평가(합산·프로젝트별)·게이트 G1–G7·수동 차단/해제·기간 리셋 | [`caps.py`](../src/usage_caps_api/services/caps.py) | `governance.py`, `users.py` |
| 실시간 Pub/Sub 감지 | [`usage_events.py`](../src/usage_caps_api/services/usage_events.py) | `usage_events.py` |
| 주기 안전망(Cloud Run Job) | [`enforce_job.py`](../src/usage_caps_api/enforce_job.py) | `enforce_job.py` |
| 프로젝트 하드캡 (Billing Budget spendCap) | [`spend_caps.py`](../src/usage_caps_api/services/spend_caps.py) | `spend_caps.py` |
| 사용자별 모델 규칙 → 같은 차단 엔진 사용 | [`user_model_rules.py`](../src/usage_caps_api/services/user_model_rules.py) | (신규, 동일 엔진 재사용) |

---

## 2. IAM Deny v2 집행 방식

* **부착점마다 관리형 정책 1개**: 관리 대상 프로젝트(허브 + 모든 스포크) 각각에 `gcp-ai-caps-managed` Deny 정책을 둡니다(`caps.deny_attachment=projects`, 기본). 폴더/조직 단위로 운영하면 `deny_attachment=scope`로 폴더·조직에 부착하고, **프로젝트 한정 항목이 생기면 해당 `projects/{id}` 부착점을 추가로 읽고 씁니다**.
* **서비스별 룰 분리**: 서비스마다 별도 deny rule을 두어 “Antigravity만 차단” 같은 부분 차단이 가능합니다.

| 서비스(`services`) | 거부 권한(deniedPermissions) |
|---|---|
| `antigravity` | `businessaicode.googleapis.com/locations.generateContent` |
| `gemini_platform` (구 별칭 `vertex_ai`도 허용) | `aiplatform.googleapis.com/endpoints.predict` (`block_batch_prediction=true`이면 `aiplatform.googleapis.com/batchPredictionJobs.create` 포함) |
| `gemini_enterprise` | `discoveryengine.googleapis.com/assistants.assist` |

* **주체(principal)**: Google 계정은 `principal://goog/subject/{email}`, Workforce Identity는 `principal://iam.googleapis.com/locations/global/workforcePools/...` 형식으로 변환합니다. 그룹·도메인·상속 역할로 받은 권한도 Deny가 우선하므로 **우회가 불가능**합니다(G5).
* **동시성**: 정책 `etag` 기반 낙관적 잠금 + 충돌 시 재읽기·재시도. 알 수 없는(외부) 정책은 절대 덮어쓰지 않습니다.
* **반영 지연**: IAM Deny는 결과적 일관성(eventually consistent)으로 **보통 1–2분** 후 적용됩니다. 진행 중인 요청은 끝까지 처리됩니다. (기존 AI 벤더 Admin API의 키 폐기 “즉시 반영”과의 가장 큰 차이)
* **용량 (1.8.0+)**: 실측 결과 Deny 정책 1개는 약 487~845명에서 `The size of the policy is too large`로 거부되고, 리소스 1개의 모든 Deny 정책 합계는 **2,500명**(`DenyPolicyMembersCountPerProject`, 고정), **약 300 KiB**(실측 ~307,200 B, 사전 예산 `280,000 B`), **500개 규칙** 한도를 공유합니다(정책 안에서는 한 사람을 1번, 정책끼리는 따로 셉니다). 엔진(`services/deny_capacity.py`, `services/deny_layout.py`)은 다음처럼 동작합니다.
  * 부착점마다 정책을 샤드(`gcp-ai-caps-managed`, `-s1`, `-s2` ...)로 나눕니다. 한 사람의 규칙은 모두 같은 샤드에 둡니다. 크기 초과 오류를 받으면 샤드 크기를 낮춰 즉시 다시 배치합니다.
  * 한 리소스가 2,500명에 차면 넘친 인원을 가장 가까운 상위 폴더, 없으면 조직에 넣고 `denialCondition: resource.matchTag('<org>/gcp-ai-caps', '<project>')`를 달아 그 프로젝트에서만 차단합니다(여러 프로젝트에서 넘친 같은 사람은 OR 조건 규칙 하나, 슬롯 1개). 프로젝트 태그는 엔진이 자동으로 만들고 붙입니다.
  * 조직이나 폴더가 논리 부착점일 때(`DENY_ATTACHMENT=auto`의 조직 부착, `scope`)는 그 위에 받아 줄 계층이 없으므로, 넘친 인원을 **그 아래 계층**에 둡니다. 아래 폴더에는 프로젝트 태그 조건으로, 남은 프로젝트(조직 바로 아래 프로젝트 포함)는 그 프로젝트 리소스 자체에 조건 없는 규칙으로 넣어, 관리 대상 프로젝트 전체에서 차단이 유지됩니다. 용량은 조직 2,500 + 조직에서 각 관리 프로젝트까지의 경로 중 가장 약한 경로(폴더마다 2,500, 프로젝트 2,500)입니다. 예: 모든 프로젝트가 폴더 아래면 7,500명, 조직 바로 아래 프로젝트가 있으면 5,000명.
  * `429 QUOTA_EXCEEDED`의 사용량으로 고객이 직접 관리하는 Deny 정책의 주체 수를 학습해 용량에서 뺍니다.
  * 사람이 다른 정책으로 옮겨갈 때는 새 위치를 먼저 쓰고 이전 위치를 지웁니다(make-before-break).
  * 배치 기록(`deny_layout` 문서: 샤드, 상위 호스트, 계층, 태그, 학습값)은 쓰기 전에 남깁니다. 소규모 배포는 기존 정책 1개 형식을 그대로 유지합니다.

## 3. 멀티 프로젝트 집행 (1.2.0)

### 3.1 부착점별 원하는 상태(desired state)

```mermaid
flowchart TD
    S["차단 · 정지 레코드<br/>(blocks / rules type=block / suspensions)"] --> Q{"projects 필드?"}
    Q -- "없음 (null) = 전역" --> G["모든 스코프 부착점<br/>(projects 모드: 모든 관리 프로젝트<br/>scope 모드: 폴더/조직)"]
    Q -- "[team-b-prod, ...]" --> P["projects/team-b-prod 부착점에만"]
    G & P --> M["부착점별 {주체: 서비스 집합} 계산<br/>→ 부착점마다 정책 1회 PATCH (etag)"]
```

| 상황 | 결과 Deny 항목 |
|---|---|
| 합산 캡(`cap_scope=total`) 초과, `auto` | 모든 프로젝트 부착점에 정지 (`over_scope="all"`) |
| `per_project` 캡 · `project_caps` · `project_defaults` 중 **일부 프로젝트만** 초과 | **초과한 프로젝트 부착점에만** 정지 (`over_scope=["team-b-prod"]`, `plan.suspend_projects`) |
| 수동 차단 `{"projects":["team-b-prod"]}` | `projects/team-b-prod`에만 |
| 수동 차단 (projects 없음) | 모든 스코프 부착점 |
| 모델 규칙 위반 (`models.violation_block_scope=project`, 기본) | 위반 요청이 실행된 프로젝트에만 |
| 모델 규칙 위반 (`violation_block_scope=all`) | 모든 스코프 부착점 |

* 이미 일부 프로젝트에서 정지된 사용자가 다른 프로젝트에서도 초과하면, 정지 레코드의 `projects`가 **합집합**으로 확장됩니다. 전역 정지가 이미 있으면 전역이 유지됩니다.
* 프로젝트별 임계치 웹훅: `cap.threshold_reached` / `cap.exceeded`에 `"scope":"project","project":"<id>"`(합산 캡은 `"scope":"total"`), `user.blocked`에 `"projects": [...] | "all"`.

### 3.2 사용자 캡 상태 필드

| 필드 | 의미 |
|---|---|
| `status` | `active` · `over_cap` · `suspended`(자동) · `blocked`(수동/규칙) |
| `status_scope` | `all`(전체 프로젝트에 해당) · `projects`(일부 프로젝트만) · `null` |
| `cap_scope` | 이 사용자에게 적용된 `total` / `per_project` |
| `over_scope` | `"all"` · `["프로젝트", ...]` · `null` |
| `blocked_services` | 전역으로 거부된 서비스 |
| `blocked_projects` | `{project_id: [서비스]}` — 프로젝트 한정 거부 |
| `projects[]` | 프로젝트별 `status`, `over_cap`, `utilization_pct`, `limit{…, source: user_project_cap \| project_default \| per_project_scope}`, `usage`, `remaining`, `blocked_services` |
| `multi_project` | 2개 이상 프로젝트에서 사용 |
| `rule_source` | 적용 중인 캡 규칙의 출처: `user`(사용자 규칙) · `policy`(전역 정책) · `group:<id>`(단일 그룹 규칙) · `group:<id1>+group:<id2>`(`group_resolution: strictest`에서 승리 값을 제공한 복수 그룹) |
| `groups` | 이 사용자가 유효 멤버인 그룹 ID 목록(우선순위 순) |
| `group_pools` | 이 사용자가 속한 공유 풀(shared pool) 그룹 캡 |
| `block_source` | 차단의 출처: `manual`(수동) · `group:<id>`(그룹 차단 또는 그룹 차단 규칙) · `rule`(사용자 차단 규칙) · `auto_cap`(캡 초과 자동 정지) |

### 3.3 해제·복구 규칙

| 동작 | 처리 |
|---|---|
| **기간 리셋** | 자동 정지(`suspensions`)는 `until`(=다음 리셋 시각)이 지나면 다음 사이클에서 모든 부착점에서 제거. 수동 차단·차단 규칙은 유지 |
| **사용량 기반 복구** | 캡 상향 등으로 더 이상 초과가 아니고 G3(텔레메트리 건전) 통과 시 복구. G3 경고면 보류(`plan.withheld_restores`) |
| **만료(`until`)** | 수동 차단·모델 규칙 차단은 만료 후 다음 집행 사이클에서 제거 |
| `POST /unblock {"projects":["team-b-prod"]}` | 그 프로젝트의 Deny 항목만 제거. 전역 차단/정지는 “모든 관리 프로젝트 − 대상”으로 **좁혀서** 유지 |
| `POST /unblock {"services":["gemini_platform"]}` | 해당 서비스만 제거, 나머지 서비스 차단/정지 유지 (`blocks`, `type=block` 규칙, `suspensions` 모두 좁힘) |
| `POST /unblock {"projects":["team-b-prod"], "services":["gemini_platform"]}` | 지정 프로젝트에서 지정 서비스만 제거하고 나머지 프로젝트·서비스 차단/정지는 유지 |
| `POST /unblock {}` | 수동 차단·차단 규칙·자동 정지 모두 제거, 모든 부착점에서 제거 |
| 캡 규칙 `type=allow` | 수동 차단이 없으면 모든 부착점에서 제거(알림만) |
| `notify_only` 백엔드 | 새 Deny 항목은 추가하지 않지만, 해제(break-glass)는 기존 항목을 제거 |

> [!NOTE]
> 복구는 자동 정지/만료 레코드만 지우며, 같은 부착점에 유효한 수동 차단·차단 규칙이 있으면 다시 계산 과정에서 그대로 남습니다(우발적 해제 방지).

### 3.4 고아 Deny 항목 재조정 (v1.6.2)

* **원장(`deny_ledger`)**: 관리형 규칙을 쓴 모든 부착점(조직·폴더·프로젝트)을 쓰기 **전에** 기록합니다. 그 부착점의 관리형 정책이 사라지면 원장에서 빠집니다.
* **읽는 범위**: 상태 조회는 스코프 부착점 + 현재 레코드의 프로젝트 + 원장 부착점을, 집행(`POST /v1/caps/enforce`, Enforcer Job, 해제)은 여기에 **관리 프로젝트 전부**(25개 이하, 초과 시 허브)를 더해 읽습니다. 읽지 못한 보조 부착점(429·권한)은 G1을 실패시키지 않고 다음 실행에서 다시 시도합니다.
* **레코드 기준 재계산**: 부착점마다 현재 레코드(수동 차단, 차단 규칙, 유효한 자동 정지, 이번 실행의 추가)가 정당화하지 않는 관리형 항목은 제거합니다. 레코드가 전혀 없는 항목은 사용량 기반 복구가 아니므로 G3 경고여도 보류하지 않습니다(`plan.restore`).
* **동시 실행**: Enforcer Job은 상태 버킷의 리스(`enforcer_lease`)로 한 번에 하나만 실행됩니다. 실행 중에 시작된 Job은 `rerun`만 남기고 종료(`result=coalesced`)하며, 실행 중인 Job이 한 사이클을 더 돕니다. 쓰기는 412/409(동시 쓰기) 시 최신 정책을 다시 읽어 **우리 변경분만** 다시 적용하고(최대 5회), 429·5xx는 지수 백오프로 재시도합니다.

### 3.5 해제 전파 상태 (`restoring`)

IAM Deny 항목 제거도 최종 일관성이라 실제 접근 복구는 보통 1–2분, 동시 쓰기 시 최대 약 5분 걸립니다. 상태 API(`GET /v1/caps/users[/{email}]`)는 이 동안 `enforcement_status: "restoring"`과 `restore_propagation`(`state`: `pending_removal`=레코드는 없어졌고 Enforcer가 항목을 아직 지우지 않음 / `propagating`=항목 제거 후 IAM 전파 중, `expected_effective_by`, `max_effective_by`)을 반환합니다. 해제 응답(`POST /v1/users/{email}/unblock`, `POST /v1/groups/{id}/unblock`)에도 같은 `restore_propagation`이 들어 있고, `GET /v1/caps/policy`의 `enforcement_latency.max_unblock_seconds`(300)로 안내할 수 있습니다. 이미 해제된 대상을 다시 해제하면(`had_block: false`) 웹훅을 보내지 않습니다.

## 4. 안전 게이트 G1–G7 (자동 차단 오작동 방지)

| 게이트 | 내용 | 실패 시 |
|---|---|---|
| **G1** 정책 판독 | 모든 부착점(프로젝트 한정 항목용 부착점 포함)의 관리형 Deny 정책을 읽을 수 있고 외부 정책 충돌이 없음 | **집행 중단** |
| **G2** 판정 가능 | 최소 1명 이상 판정 가능한 상태 존재 (공개 `status`는 `active \| over_cap \| suspended \| blocked`를 유지하되, `status="unknown"`이거나 차단·정지·`allow`가 아닌 캡 적용 사용자의 `over_cap`이 `null`이면 판정 불가로 계산) | **집행 중단** |
| **G3** 텔레메트리 건전성 | 로그가 비어있거나 잘리지 않음 | 경고 — 사용량 기반 **복구만 보류**(기간 리셋 복구는 진행) |
| **G4** 변경 예산 | 1회 신규 차단 수 ≤ max(`change_budget_min`, 비율×모집단). `change_budget_ratio: 0.0`은 그대로 0으로 적용 | 초과분 다음 회차로 연기 (심각도 순) |
| **G5** 비사용자 권한 | 그룹·도메인 상속 권한도 Deny로 커버됨을 보증 | (항상 통과 — 설계로 보장) |
| **G6** Deny 용량 | 논리 부착점의 용량 = 자기 리소스(2,500명 · 약 300 KiB · 500규칙, 사전 바이트 예산 280,000 B) + 넘침을 받을 상위 계층 (조직·태그 키 없으면 자기 리소스만). 조직·폴더 부착점은 아래 계층(폴더·프로젝트 리소스)의 가장 약한 경로만큼 추가 | 80%부터 경고, 용량 초과분만 보류 |
| **G7** 급증 방지(Surge Guard) | 한 번에 `surge_guard_min`명 이상 & 모집단의 `surge_guard_ratio` 이상 자동 정지 시. `surge_guard_ratio: 0.0`은 그대로 0으로 적용 | 자동 정지를 **검토 대기**로 전환 (단가표·텔레메트리 오류로 인한 대량 차단 방지) |

## 5. 감지 경로 3종

1. **실시간 (수 초)** — 각 관리 프로젝트의 Log Router 싱크가 Antigravity 추론 로그(`businessaicode.googleapis.com/inference_response`)와 Gemini Platform 추론 요청 로그(`aiplatform.googleapis.com/inference_request`)를 **허브의 Pub/Sub 토픽**으로 보내고, 푸시 구독이 `POST /v1/internal/usage-event`(OIDC 인증)로 전달합니다. 이벤트마다 모델 규칙 → 합산 캡 → **요청이 실행된 프로젝트의 캡** 순으로 평가합니다. Gemini Platform 이벤트는 헤더 라벨이 있을 때 실시간으로 사용자에 귀속되고, 헤더가 없는 이벤트는 5분 안전망에서 감사 로그와 상관 분석됩니다. 중복 제거(insertId), 60초 스냅샷 캐시, 30초 트리거 스로틀을 둡니다.
2. **안전망 (5분)** — Cloud Scheduler → Cloud Run Enforcer Job(`python -m usage_caps_api.enforce_job`)이 전체 사용자 × 프로젝트 평가 + 차단/복구 + 거버넌스 사이클(모델 규칙, 쿼터 요청 상태, 헤드룸 알림, 모델 정책 재확장)을 수행합니다.
3. **수동** — 포털이 `POST /v1/users/{email}/block|unblock`(선택 `projects`), `POST /v1/caps/enforce {"dryRun": false}` 호출.

## 6. 기간 리셋 & 자동 복구

* 캡 기간: `daily|weekly|monthly|custom|all`, `calendar|rolling`, 리셋 요일/일/시각·타임존 지정 (`GET/PUT /v1/caps/policy`).
* 경고 임계치: `user_warning_thresholds`(1–5개 정수, 1–100, 정렬·중복 제거; `null` 또는 `[]`이면 설정 기본값 `[75, 90]`)는 `GET /v1/users/{email}/quota-status`의 상태 단계(`ok` / `warning` / `critical` / `exhausted`)에 반영됩니다. 단일 임계치(예: `[70]`)에서는 해당 구간이 `critical`이 아니라 `warning`으로 표시됩니다.
* 자동 정지된 사용자는 **다음 리셋 시각**에 자동 복구됩니다(`restore_at`). 프로젝트 한정 정지도 같은 시각에 복구됩니다.
* 만료 시각(`until`)이 있는 차단(수동 차단, 모델 규칙 차단)은 만료 후 다음 집행 사이클에서 Deny 정책에서 제거됩니다.
* **한도 상향 요청 (`POST /v1/cap-requests`)**: 승인(`POST /v1/cap-requests/{id}/approve`)은 기존 `PUT /v1/caps/users/{email}` 경로를 그대로 재사용하여 모든 유효성 검사, 서비스 계정 확인(`409`), 보호 계정 검사, 감사 로그, 초과 정지 해제를 적용하고 기존 사용자 규칙의 다른 필드를 모두 보존합니다. 승인 금액이 현재 유효 캡보다 낮으면 `400`으로 거부되며, 대상 사용자에게 활성 `type: "block"` 규칙이 있으면 차단이 임의로 해제되지 않도록 `409 user_block_rule_active`로 거부합니다(먼저 차단을 해제·제거해야 승인 가능). `duration: "period_end"`(기본)로 승인된 한시 상향은 다음 기간 리셋 이후 집행 사이클(`prepare_cycle`)이 **이전 사용자 규칙**(없었으면 임시 규칙 삭제)을 자동 복원합니다. 그사이 관리자가 해당 사용자의 규칙을 수정·삭제했다면 덮어쓰지 않고 `restore_status: "skipped_admin_modified"`로 기록합니다.

## 7. 사용자별 모델 규칙 위반 → 차단 (요구사항: **차단 우선, 알림 필수**)

```mermaid
sequenceDiagram
    autonumber
    participant U as 사용자 (team-b-prod)
    participant L as Cloud Logging (스포크 프로젝트)
    participant P as Pub/Sub (허브)
    participant A as Caps API (허브 Cloud Run)
    participant I as IAM Deny v2
    participant W as 고객 포털 Webhook
    U->>L: 허용 목록에 없는 모델 호출 (규칙: allow_list ["google/*"])
    L->>P: inference_response / inference_request 로그 라우팅
    P->>A: POST /v1/internal/usage-event (OIDC)
    A->>A: check_event: model_not_allowed 판정 (publisher는 로그 리소스 기준)
    A->>I: projects/team-b-prod 부착점의 gcp-ai-caps-managed 에 사용자 추가 (위반 서비스)
    A->>W: user.model_violation + user.blocked {projects:["team-b-prod"]} (HMAC 서명)
    Note over I: 1–2분 내 전파 → team-b-prod 호출만 403, 다른 프로젝트는 계속 사용
```

* **기본 동작은 알림만(`notify`)** 입니다. `models.violation_action`(env `MODEL_VIOLATION_ACTION`)은 배포 전체의 **상한**으로, 명시적으로 `block_service`로 설정한 배포에서만 모델 규칙(기본/그룹/사용자, RPM/TPM 포함)이 IAM Deny 차단을 추가합니다. `notify`이면 저장된 규칙의 `on_violation=block_service`도 알림으로 낮춰지고, 이미 저장된 `source=model_policy` 차단은 다음 집행 사이클에서 자동 해제됩니다.
* `block_service`가 허용된 배포에서는 위반이 발생한 **서비스만**, 기본적으로 **위반이 발생한 프로젝트에서만** 차단(`models.violation_block_scope=project`; `all`이면 모든 관리 프로젝트). `block_services`로 서비스 확장 가능.
* 차단 기간(항상 만료됨): 허용되지 않은 모델 사용 → `block_minutes`(미지정/0이면 `models.violation_block_minutes`, 기본 60분); RPM/TPM 초과 → 기본 15분; 일 한도 → 다음 날 0시(워크스페이스 타임존); 월 한도 → 캡 기간 리셋. 이전 버전이 남긴 만료 없는 모델 차단은 `updated_at`+기본 분으로 만료가 부여됩니다.
* `notify` 모드, `enforcement_backend=notify_only`, 보호 주체(`models.protected_principals`), 캡 규칙 `type=allow` 사용자는 **알림만** 보냅니다.
* 관리자가 해제한 뒤 같은 날 **새로운** 위반 요청이 들어오면 다시 차단합니다(요청 수 기반 중복 제거).
* G4 변경 예산이 모델 규칙 자동 차단에도 적용되어 대량 오차단을 방지합니다.
* 모델 패턴은 로그에 기록된 모델 ID와 비교하며, publisher 한정 패턴(`<publisher>/*`)은 Model Garden·로그 리소스의 publisher를 사용합니다(이름으로 추측하지 않음).

## 8. 프로젝트 하드캡

기본 모드(`log_iam_deny`, **Cloud Billing 권한 불필요**)는 프로젝트 전체의 로그 토큰 × 공개 SKU 비용(귀속·미귀속 포함)이 월간 상한에 도달하면 전용 IAM Deny v2 정책 `gcp-ai-caps-project-cap`(`principalSet://goog/public:all`, 컨트롤플레인 SA·보호 관리자·명시 예외 제외)으로 프로젝트 AI 호출을 약 30~60초 내에 HTTP 403 차단합니다(`PUT/DELETE /v1/caps/projects/{id}`, `POST .../lift` 당월 해제 `AWAITING_NEXT_PERIOD`). 선택적으로 `--spend-caps --billing-account`를 켜면 Cloud Billing Budget API v1의 `spendCap`(ENFORCED/CONFIGURED, 해제 후 재개 최대 약 1시간) 연동 모드(`cloud_billing`)도 사용할 수 있습니다. (어느 모드든 Billing Export를 사용하지 않습니다.)

금액은 결제 계정 통화로 지정합니다: USD 계정은 `{"monthly_usd": 100}`, 그 외 통화(예: KRW)는
`{"amount": 150000, "currency": "KRW"}`(결제 계정 통화와 같아야 하며 환율 변환은 하지 않음, 다르면 `currency_mismatch`).
워크스페이스 밖 프로젝트는 422로 거부되고 아무것도 저장되지 않습니다. `ENFORCED` 전환은 Cloud Billing이 실제 지출(크레딧 제외)을
집계해 결정하므로 비용 데이터 반영 지연(수 시간)만큼 늦게 일어납니다. 런타임 SA에는 결제 계정의 `roles/billing.costsManager`와, 캡을 거는 **각 프로젝트의**
`billing.resourcebudgets.configureSpendCap`(설치 프로그램이 만드는 커스텀 역할 `gcpAiCapsSpendCapConfigurer`)이 필요합니다.
costsManager만으로는 일반 예산은 만들 수 있지만 spendCap 예산은 `PERMISSION_DENIED`입니다(설치 시 결제 계정 관리자 권한으로
`--spend-caps --billing-account`).

## 9. 그룹 (Groups)

그룹은 사용자와 **동일한 기능**(지출 캡, 차단, 모델 규칙, 예외, 사용량)을 갖는 정책 주체입니다. 그룹의 유효 멤버는 명시적 `members` + (선택) Google Group에서 동기화된 멤버 − `excluded`(예외)입니다. 그룹도 위의 IAM Deny v2 엔진, 부착점별 desired state, 안전 게이트 G1–G7을 **그대로** 사용합니다.

### 9.1 규칙 해석 순서 (`group_resolution`: `priority` vs `strictest`)

```mermaid
flowchart LR
    U["사용자 규칙 (user)"] --> G["그룹 규칙 (priority 또는 strictest 합성)"] --> D["전역 정책 / 기본 규칙 (policy, default)"]
```

전역 정책(`GET/PUT /v1/caps/policy`)의 `group_resolution` 필드로 다중 그룹 소속 사용자의 규칙 해석 방식을 선택합니다.

| 값 | 동작 |
|---|---|
| `priority` (기본) | 기존 동작과 완전히 동일. 사용자가 속한 그룹 중 `priority`가 가장 낮은(동률이면 group id 사전순) 그룹의 규칙 1개를 상속합니다. |
| `strictest` | 사용자가 속한 **모든** 그룹 규칙을 차원별로 합성하여 가장 엄격한 한도를 적용합니다. |

`strictest` 모드 세부 규칙:

* **차원별 최소 양수 한도**: `cost_cap`, `token_cap`, `request_cap` 및 `service_caps`·`project_caps` 내부 차원까지 각 차원마다 소속 그룹 규칙의 **양수 값 중 최솟값**을 취합니다. `0` 또는 미설정은 "해당 그룹이 그 차원에 한도를 두지 않음"으로 간주합니다.
* **그룹 차단 우선**: 어느 한 그룹의 차단(`group_blocks` 또는 `type: block` 그룹 규칙)이 있으면 다른 그룹의 한도(`limit`)나 `allow`보다 항상 우선합니다. 복수 그룹 차단이 겹치면 어느 쪽의 차단 대상 서비스·프로젝트·기간도 약화되지 않도록 병합됩니다.
* **그룹 `allow`의 제한**: 한 그룹의 `allow` 규칙은 다른 그룹의 한도·차단·공유 풀을 해제하지 않습니다(사용자 수준 `allow`만 그룹 정책을 우선합니다).
* **사용자 규칙·보호 계정·공유 풀 불변**: 사용자 자신의 규칙(캡, 명시적 `0`, `allow`, `block`)은 모든 그룹보다 우선하며, 보호 서비스 계정은 계속 보호되고, 공유 풀(`pool: shared`)은 계속 가산 평가됩니다.
* **최대 심각도 `on_limit` 및 서비스 계정 확인**: 승리한 값을 제공한 그룹들 가운데 가장 강한 `on_limit`(`block` > `review` > `notify`)가 적용됩니다. 단, 서비스 계정에 대한 기존 확인 규칙(`confirm_service_account_impact`, 미확인 서비스 계정 비차단)은 그대로 유지됩니다. 통화(`currency`)는 전역 정책 기준입니다.
* **`rule_source` 및 안전 게이트 연동**: `rule_source`에 승리 값을 제공한 그룹 ID(`group:<id>` 또는 `group:<id1>+group:<id2>`)가 기록됩니다. `priority`에서 `strictest`로 전환하면 새로 정지되는 사용자가 생길 수 있으므로 정책 미리보기(`POST /v1/caps/policy/preview`), 서비스 계정 노출 확인(`asks_first` 409), `policy_revision`, 안전 게이트(G4·G7) 모두 이를 반영합니다. 상태 조회·집행 계획·실시간 푸시(`POST /v1/internal/usage-event`)·미리보기·`quota-status`·노출 계산이 모두 동일한 결과를 반환합니다.

공통 불변 규칙:

* **사용자 수동 차단(`blocks[email]`)은 사용자 `allow` 규칙보다 우선합니다** (보호 서비스 계정이 최우선).
* 사용자 수준 `allow` 규칙은 수동 차단이 없을 때 그룹 규칙·그룹 차단·공유 풀보다 우선합니다.
* 그룹 정책은 **사용자별 레코드에 기록되지 않습니다**. `expand_state`가 평가 시점마다 멤버별 유효 상태를 즉석에서 계산하므로, 멤버 제거·예외 추가·그룹 규칙 삭제는 **즉시 반영되고 완전히 되돌릴 수 있습니다**.

### 9.2 그룹 지출 캡: `per_member` vs `shared` (`PUT /v1/caps/groups/{id}`)

| `pool` | 동작 |
|---|---|
| `per_member` (기본) | 그룹 캡이 사용자 규칙이 없는 **각 멤버의 개인 캡**으로 상속됩니다(`rule_source: "group:<id>"`). |
| `shared` | 유효 멤버 전체의 **합산 사용량**을 하나의 그룹 캡과 비교합니다. 각 멤버 자신의 캡에 **추가로** 평가됩니다. |

* 공유 풀 사용량이 캡에 도달하면, 사용자 수준 `allow`가 없는 **모든 멤버**가 정지됩니다. `scope: total`(기본)이면 모든 관리 프로젝트에서, `scope: per_project` 또는 `project_caps`를 쓰면 **초과한 프로젝트에서만** 정지됩니다(`over_projects`).
* `type`은 `limit`(`cost_cap` / `token_cap` / `request_cap` / `project_caps`, `pool`, `scope`), `allow`, `block`을 지원합니다.
* 임계치 도달 시 `group.cap_threshold_reached` / `group.cap_exceeded` 웹훅이 그룹·기간·임계치별로 한 번 발송됩니다([webhooks.md](webhooks.md)).
* 기간 리셋 시 그룹 공유 풀로 인한 자동 정지도 다른 자동 정지와 같이 **자동 복구**됩니다.

### 9.3 그룹 차단 (`POST /v1/groups/{id}/block`)

```json
{"services": ["gemini_platform"], "projects": ["team-b-prod"], "reason": "보안 점검", "until": "2026-12-01T00:00:00Z"}
```

* `services` 생략 시 정책의 `default_block_services`, `projects` 생략 시 모든 관리 프로젝트에 적용됩니다. `until`은 RFC3339이며 만료 후 다음 사이클에서 제거됩니다.
* 사용자 수준 `allow` 규칙이 있는 멤버에게는 적용되지 않습니다.
* 자신의 수동 차단이 이미 있는 멤버는 **자신의 차단을 그대로 유지**합니다(그룹 차단이 덮어쓰지 않음).
* 응답의 `members_blocked` / `members_not_affected`로 실제 적용 대상을 확인할 수 있습니다.

### 9.4 멤버십 변경과 예외

* **예외(`excluded`)**: `POST /v1/groups/{id}/exclusions {"add": [...]}`로 추가된 사람은 그룹 유효 멤버에서 제외되어 그룹 정책이 전혀 적용되지 않습니다.
* 그룹에 집행 중인 정책(그룹 차단, `type=block|allow` 규칙, 공유 풀 캡)이 있으면, 멤버 추가·제거·예외·Google Group 동기화로 인한 멤버십 변경이 **즉시 IAM Deny에 반영**됩니다.
* 변경이 있으면 `group.membership_changed` 웹훅이 발송됩니다.

### 9.5 그룹 해제·삭제 시 복구 규칙

| 동작 | 처리 |
|---|---|
| `POST /v1/groups/{id}/unblock` | 그룹 차단(및 `type=block` 그룹 규칙)을 제거 |
| `DELETE /v1/caps/groups/{id}` | 그룹 캡 규칙 제거, 멤버는 자신의 규칙 또는 전역 정책으로 돌아감 |
| `DELETE /v1/groups/{id}` | 그룹과 모든 그룹 정책(캡 규칙, 그룹 차단, 모델 규칙) 제거 |

* 세 경우 모두 **오직 해당 그룹 때문에 존재하는 정지만** 제거합니다. 개인 캡 초과로 인한 정지, 개인 수동 차단은 그대로 유지됩니다.
* 해제 응답의 `members_still_blocked`에 여전히 차단 상태인 멤버가 나열됩니다(개인 차단은 `POST /v1/users/{email}/unblock`으로 별도 해제).

### 9.6 진단

* `GET /v1/caps/users/{email}`의 `rule_source`, `groups`, `group_pools`, `block_source`(3.2절)로 누가/무엇이 차단했는지 확인합니다.
* `GET /v1/users/{email}/groups`는 사용자의 그룹(유효/예외), `effective_cap_rule_source`, `effective_block_source`, `effective_model_rule_source`, `shared_pools`를 반환합니다.
