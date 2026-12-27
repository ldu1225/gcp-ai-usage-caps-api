# 서비스 계정과 한도 (1.9.0)

> **English summary**: Default caps alert on service accounts and never block them (`service_account_caps: explicit_only`). A service account is blocked only by a rule, group or manual block that names it and was confirmed (`confirm_service_account_impact: true`). The hub's own accounts, Google-managed service agents and registered accounts are never written to a user deny policy. Section 7 lists what is measured, what can be blocked and what is not covered.

서비스 계정을 차단하면 그 계정을 쓰는 애플리케이션이 멈춥니다. 그래서 1.9.0은 서비스 계정을 사람과 다르게 다룹니다. 서비스 계정은 언제나 집계하고 알리지만, **누군가 그 계정을 지정하고 영향을 확인했을 때만** 차단합니다.

이 문서의 규칙은 `SERVICE_ACCOUNT_SUBJECTS=true`일 때 적용됩니다. 기본값 `false`에서는 서비스 계정의 사용량이 계정별로 보이지 않고 개별 한도도 걸 수 없습니다. 다만 **프로젝트 하드캡은 이 설정과 관계없이 그 프로젝트의 서비스 계정도 막습니다**.

## 1. 기본 한도는 알림만

| `service_account_caps` | 전역 기본 한도와 `project_defaults`가 서비스 계정에 하는 일 |
|---|---|
| `explicit_only` (기본값, 저장된 값이 없을 때도 같음) | 임계값 이벤트만 보냅니다. 차단하지 않습니다 |
| `inherit` | 사람과 똑같이 차단합니다. 이 값으로 바꾸거나, 이 값인 상태에서 기본 한도를 낮추려면 확인이 필요합니다 |

`PUT /v1/caps/policy`로 바꿉니다. 설치할 때는 환경변수 `SERVICE_ACCOUNT_CAPS`, Terraform은 `service_account_caps`로 지정합니다. 저장된 정책이 환경변수보다 우선합니다.

## 2. 한도에 닿았을 때의 동작 (`on_limit`)

사용자 규칙, 그룹 규칙, 프로젝트별 한도(`project_caps`), 서비스별 한도(`service_caps`)마다 따로 정합니다.

| 값 | 동작 |
|---|---|
| `notify` | 임계값 이벤트만 보냅니다 |
| `review` | 검토 목록에 올립니다 |
| `block` | 차단합니다. **`enforcement_mode=manual`이어도 차단합니다** |
| 생략 | 사람은 `enforcement_mode`를 따릅니다. 서비스 계정은 `notify`입니다 |

`enforcement_backend=notify_only`에서는 어떤 값도 차단하지 않습니다.

관련 필드:

- `metered_services`: 이 규칙이 세는 서비스. 생략하면 전역 설정을 따릅니다.
- `service_caps`: 서비스별 금액, 토큰, 요청 수. 한도에 닿으면 그 서비스만 막습니다.
- `services`: 차단할 서비스.

Gemini Enterprise의 서비스별 한도는 5분 주기 실행에서 반영됩니다. 실시간 이벤트가 없습니다.

## 3. 확인 절차

어떤 쓰기든, 저장 뒤에 **막힐 수 있는 서비스 계정, 서비스, 프로젝트가 늘어나면** 409 `service_account_confirmation_required`를 반환하고 아무것도 저장하지 않습니다. 요청의 필드가 아니라 저장 전후의 결과를 비교해서 판단하므로, 예외 목록에서 계정을 빼거나 보호를 해제하는 요청도 해당됩니다.

응답의 `details`에는 계정별 프로젝트, 최근 24시간 요청 수, 마지막 사용 시각이 있습니다. 읽지 못한 값은 0이 아니라 `null`과 `telemetry: "unknown"`입니다. 영향을 확인한 뒤 같은 요청에 `"confirm_service_account_impact": true`를 넣어 다시 보냅니다. `DELETE`에서는 쿼리 파라미터로도 보낼 수 있습니다.

차단을 푸는 요청(`unblock`, 그룹 `unblock`, 프로젝트 캡 `lift`)은 **확인을 요구하지 않습니다**. 풀고 난 뒤 1.9.0 이전에 만든 규칙이 그 계정을 다시 막게 되는 경우, 그 규칙은 알림만 보내도록 보류되고 응답의 `rules_waiting_for_confirmation`에 나옵니다. 프로젝트 하나만 풀면 나머지 프로젝트의 차단은 그대로 남습니다. 실제로 푼 것이 없으면 규칙도 바뀌지 않습니다. 확인을 거쳐 저장한 규칙은 보류되지 않습니다. 한도를 넘은 상태라면 다음 실행에서 다시 차단하고, 응답의 `hint`가 이를 알려 줍니다.

`SERVICE_ACCOUNT_SUBJECTS=false`에서는 사용자·그룹 단위 서비스 계정 추적 및 개별 확인은 수행하지 않지만, **프로젝트 하드캡(`PUT /v1/caps/projects/{project_id}`, `action: "hard_cap"`, `service_accounts: "block"`)은 `public:all`로 프로젝트의 모든 고객 서비스 계정을 멈추므로 `SERVICE_ACCOUNT_SUBJECTS=false`에서도 신규 생성·한도 하향·예외 제거 시 `409 service_account_confirmation_required` 확인을 요구합니다.** 같은 설정을 반복 저장하거나 한도를 상향하는 요청은 확인 없이 `200`으로 통과하며, `"confirm_service_account_impact": true`로 확인해 저장한 응답에는 계속 `warnings`에 `hard_cap_stops_service_accounts`가 함께 표시됩니다(어떤 개별 계정이 멈추는지는 `SERVICE_ACCOUNT_SUBJECTS=false` 환경에서 열거되지 않음).

## 4. 그룹

그룹 규칙과 그룹 차단의 `service_account_action`이 그룹 안 서비스 계정의 처리를 정합니다. 서비스 계정을 막을 수 없는 그룹 규칙의 `services`는 기본 한도가 그 계정의 어떤 서비스를 막는지도 바꾸지 않습니다.

| 값 | 그룹 안 서비스 계정 |
|---|---|
| `notify` (기본값) | 사용량은 공동 한도에 포함됩니다. 차단하지 않습니다 |
| `skip` | 공동 한도에서 사용량까지 뺍니다 |
| `block` | 확인한 계정만 차단합니다 (`confirmed_service_accounts`) |

- 나중에 확인 없이 추가한 계정은 `notify`로 참여하고 `unconfirmed_service_accounts`에 표시됩니다.
- 그룹에서 빠지면 확인도 사라집니다.
- 그룹 모델 규칙과 기본 모델 규칙은 서비스 계정에 알림만 보냅니다. 서비스 계정을 지정한 사용자 모델 규칙은 확인을 거쳐 차단할 수 있습니다.

## 5. 보호된 서비스 계정

아래 계정은 사용자 차단 정책에 절대 들어가지 않습니다. 사용량은 계속 보고서에 나옵니다.

- 이 API의 런타임 계정과 Enforcer 계정
- Google이 운영하는 서비스 에이전트. Google 문서의 목록에 있는 도메인과 **정확히** 일치할 때만 인정합니다. 고객도 `gcp-sa-`로 시작하는 프로젝트를 만들 수 있기 때문입니다.
- 등록한 계정 (최대 100개)

기본 Compute 계정(`N-compute@developer.gserviceaccount.com`)은 보호 대상이 **아닙니다**.

```bash
curl -s "$BASE/v1/caps/protected-service-accounts" -H "Authorization: Bearer $ADMIN"
curl -s -X PUT "$BASE/v1/caps/protected-service-accounts/console@my-project.iam.gserviceaccount.com" \
  -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" -d '{"note":"관리 콘솔"}'
```

등록과 해제에는 `caps:write`와 `users:write`가 모두 필요합니다. 차단된 계정을 등록하면 바로 해제를 시도하고, 실패하면 다음 실행이 해제합니다. 등록을 해제할 때 저장된 규칙이 그 계정을 다시 차단하게 되면 확인을 요구합니다. 보호된 계정을 직접 지정한 쓰기는 409 `protected_principal`입니다.

목록을 읽지 못하는 동안에는 서비스 계정을 새로 차단하지 않습니다. 사람에 대한 차단과 모든 해제는 계속 동작합니다.

## 6. 미리보기

`POST /v1/caps/policy/preview`는 아무것도 저장하지 않고, 실제 집행과 같은 코드로 다음 실행의 결과를 계산합니다.

```bash
# 정책 변경
curl -s -X POST "$BASE/v1/caps/policy/preview" -H "Authorization: Bearer $ADMIN" \
  -H "Content-Type: application/json" -d '{"cost_cap": 50, "enforcement_mode": "auto"}'
# 규칙, 그룹, 프로젝트 한도 변경
curl -s -X POST "$BASE/v1/caps/policy/preview" -H "Authorization: Bearer $ADMIN" -H "Content-Type: application/json" \
  -d '{"change": {"target": "project", "id": "team-a-prod", "body": {"amount": 100, "action": "hard_cap"}}}'
```

- `determinate: false`이면 데이터가 부족해 결과를 말할 수 없다는 뜻입니다. 빈 목록을 "영향 없음"으로 읽으면 안 됩니다. 이유는 `reasons`에 있습니다.
- `caused_by_change: false`인 행은 이 변경이 없어도 일어날 일입니다.
- `amount_incomplete`에는 금액을 알 수 없는 호출이 있는 계정이 나옵니다. 그 계정의 금액은 최솟값입니다.

## 7. 측정하는 것, 막을 수 있는 것, 다루지 않는 것

"됨"과 "안 됨"은 2026-12-22에 실제 호출로 확인한 결과입니다. 확인하지 않은 항목은 그대로 적었습니다.

| 호출 | 금액 측정 | 차단 |
|---|---|---|
| Gemini `generateContent`, 스트리밍 | 됨 | 됨 |
| Claude와 공개 파트너 모델 `rawPredict` | 로그에 토큰이 있으면 계산. 이번에는 확인하지 않음 | 됨 |
| 임베딩 `embedContent` | 확인하지 않음 | 확인하지 않음 |
| 임베딩 `predict`, OpenAI 호환 임베딩 | **안 됨**. 건수만 `unmetered_requests`에 표시 | 됨 |
| OpenAI 호환 채팅 | **안 됨**. 건수만 `unmetered_requests`에 표시 | 됨 |
| 이미지(Imagen, Gemini), 동영상(Veo), Live API | 확인하지 않음 | 됨 |
| 배치 예측 | **안 됨**. 두 로그 어디에도 없음 | `block_batch_prediction`을 켰을 때만 |
| 캐시 콘텐츠 생성 (`cachedContents.create`) | 안 됨 | **안 됨** |
| 튜닝 | 비용 측정하지 않음 | **작업 생성이 막히지 않음** |
| 평가 (evaluation) | 비용 확인하지 못함 | **요청이 막히지 않음** |

`unmetered_requests`에 잡힌 호출은 금액, 토큰, 요청 수 한도 어디에도 들어가지 않습니다.

주체별로 알아 둘 점:

| 주체 | 동작 |
|---|---|
| 서비스 계정을 가장(impersonation)한 사람 | 사용량은 **서비스 계정**에 기록됩니다. 사람을 차단해도, 그 사람이 Token Creator 권한을 가진 서비스 계정으로 하는 호출은 계속됩니다. 사람 차단은 그 사람 자신의 호출만 막습니다 |
| 서비스 계정 키, Cloud Run, GKE 등 | 그 서비스 계정에 기록되고, 그 계정으로 차단됩니다 |
| Agent Engine 기본 에이전트 | Google 서비스 에이전트 `service-N@gcp-sa-aiplatform-re`로 기록됩니다. 보호 대상이므로 개별 차단이 없습니다 |
| 서비스 계정을 지정한 Agent Engine | 그 서비스 계정으로 기록되고 차단됩니다. **에이전트를 부른 계정을 차단해도 에이전트는 멈추지 않습니다** |
| 에이전트 ID를 쓰는 Agent Engine | 별도의 주체입니다. 사람이나 서비스 계정에 넣지 않고 프로젝트의 미귀속 사용량(`agent_identity`)으로 표시합니다. 개별 한도와 차단은 지원하지 않습니다 |
| Google 도메인을 흉내 낸 계정 | 보호하지 않습니다. 목록에 `google_agent_suspected`로 표시합니다 |

## 8. 프로젝트 하드캡

하드캡은 프로젝트에서 호출하는 모두를 막는 정책입니다. `service_accounts`로 서비스 계정을 어떻게 할지 정합니다.

| 주체 | `block` (기본값, 기존 캡도 같음) | `exempt` |
|---|---|---|
| 사람 | 멈춤 | 멈춤 |
| 일반 서비스 계정, 기본 Compute 계정 | **멈춤** | 계속 동작 |
| 서비스 계정을 지정한 Agent Engine | **멈춤** | 계속 동작 |
| 에이전트 ID를 쓰는 Agent Engine | **멈춤** | 계속 동작 |
| 기본 Agent Engine (Google 서비스 에이전트) | 계속 동작 | 계속 동작 |
| 이 API의 계정, 등록한 보호 계정, `exceptions`에 적은 계정 | 계속 동작 | 계속 동작 |

`exempt`는 이 배포의 **조직에 속한** 서비스 계정과 그 프로젝트의 에이전트를 예외로 둡니다. 조직 ID(`ORG_ID`)가 있어야 쓸 수 있습니다. 프로젝트 번호를 읽지 못하면 에이전트를 예외로 둘 수 없으므로 저장하지 않고 오류를 반환합니다.

확인하지 않은 것: 조직 밖 서비스 계정(예외에 들어가지 않음), 다른 프로젝트에 있는 엔진의 에이전트 ID, `gcp-sa-aiplatform-re` 이외의 Google 서비스 에이전트.

예외로 남는 계정의 사용액도 프로젝트 합계에 들어갑니다. 한도를 넘어 계속 늘 수 있으므로 `exempt_identities`에서 계정별 금액을 확인하세요.

## 9. 배치 예측 차단

`aiplatform.googleapis.com/endpoints.predict`를 차단해도 배치 예측 작업은 만들 수 있습니다. 사람도 마찬가지입니다. `block_batch_prediction: true`이면 Gemini Platform 차단에 `aiplatform.googleapis.com/batchPredictionJobs.create`가 함께 들어갑니다.

| 설치 | 처음 값 |
|---|---|
| 1.9.0 이상으로 새로 설치 | 켜짐 |
| 이전 버전에서 업그레이드 | 꺼짐. 준비 상태 점검 `enforcement.batch_prediction`이 경고합니다 |

켜면 기존 정책까지 모두 다시 씁니다. `GET /v1/caps/policy`의 `batch_prediction_block.complete`가 `true`이면 모든 정책을 다시 읽어 확인한 상태입니다.

## 10. 업그레이드

1. **`enforcement_mode=manual`로 바꾸고 업그레이드하거나, 업그레이드 직후 다음 집행 전에 미리보기를 실행하세요.** 사용량 집계가 바뀌어 한도를 넘는 사람이 새로 나올 수 있습니다. 이유는 아래 두 가지입니다.
   - 스트리밍 호출 하나가 로그 두 줄로 남는데, 이전 버전은 두 번 세기도 했습니다. 이제 한 번만 셉니다. 전체 건수는 늘지 않지만, 같은 분에 호출한 사람들 사이의 배분이 달라질 수 있습니다.
   - `SERVICE_ACCOUNT_SUBJECTS=true`에서, 이전 버전은 이름이 남지 않은 사람의 호출 일부를 같은 분에 호출한 서비스 계정에 붙이기도 했습니다. 이제 사람에게 남으므로 사람의 금액이 늘 수 있습니다.
2. API와 Enforcer Job을 같은 버전으로 올리세요. Job이 새 버전으로 한 번 실행되기 전에는 새 기능을 쓰는 저장이 409 `enforcer_not_ready`입니다.
3. 기본 한도나 그룹 한도 때문에 차단돼 있던 서비스 계정은 첫 실행에서 풀립니다. 감사 로그 `service_account.released`와 Webhook `user.unblocked`가 남습니다. 계속 막아야 하는 계정은 규칙으로 지정하고 확인하세요.
4. 서비스 계정을 직접 지정한 기존 규칙은 이전과 같이 `enforcement_mode`를 따릅니다. 예외가 하나 있습니다. 업그레이드할 때 그 계정을 막던 것이 규칙이 아니라 계정 차단, 그룹 차단, 공동 한도였다면, 규칙은 **지금 막힌 것만 유지하고 더 막지 않습니다**. `GET /v1/caps/users`의 `confirmation_pending`과 준비 상태 점검 `enforcement.unconfirmed_service_account_rules`에 표시됩니다. 규칙을 다시 저장하고 확인하면 다시 차단합니다.
5. 기존 프로젝트 하드캡의 동작은 바뀌지 않습니다.
6. **알려진 한계**: 이전 버전에서 정지된 서비스 계정을 삭제하고, 업그레이드 뒤 첫 전체 집행 전에 같은 이름으로 다시 만들면 그 집행까지 막힐 수 있습니다. 첫 집행이 이전 정지를 풉니다.
7. **API를 올린 직후 콘솔(AI Control Plane)도 2.10.0으로 올리세요.** 2.9.x는 확인 값을 보내지 못합니다. `SERVICE_ACCOUNT_SUBJECTS=true`이고 사용 중인 서비스 계정이 있으면 프로젝트 하드캡을 저장할 때 409가 나옵니다.

**새 필드를 쓰지 않아도 사람에게 달라지는 점** (1.8.2와 비교)

- 스트리밍 호출이 로그 두 줄로 남아도 한 번만 셉니다. 같은 분에 호출한 사람들 사이의 배분이 달라져, 어떤 사람의 금액은 늘 수 있습니다.
- `SERVICE_ACCOUNT_SUBJECTS=true`에서 사람의 호출 일부가 같은 분에 호출한 서비스 계정에 붙던 것이 이제 사람에게 남습니다. **사람의 금액이 늘어 새로 한도를 넘을 수 있습니다.**
- 반대로 서비스 계정과 에이전트 ID의 호출은 같은 분에 호출한 사람에게 더는 붙지 않습니다. 이 경우 사람의 금액은 줄어듭니다.
- 업그레이드한 뒤에 바꾼 차단 목록은 이미 정지된 사람에게도 적용됩니다. 막히는 서비스가 늘거나 줄 수 있습니다.
- 차단 규칙과 수동 차단을 함께 가진 사람이 실행마다 변경 예산(G4)을 쓰지 않습니다. 밀려 있던 다른 사람의 정지가 진행될 수 있습니다.
- 한도를 넘었는데 정지 기록 없이 차단만 남은 사람을 한 번 풀었다가 다시 막지 않습니다. 계속 막힙니다.

## 11. 1.8.x로 되돌리기

되돌리기 전에 `GET /v1/caps/rollback-check`를 실행하세요. `safe: true`가 될 때까지 표시된 조치를 하나씩 합니다. 읽지 못한 항목이 있어도 `safe`는 `false`입니다.

| 항목 | 그대로 되돌리면 | 조치 |
|---|---|---|
| `batch_permission` | 1.8.x가 정책을 남의 것으로 보고 **집행 전체를 멈춤** | `block_batch_prediction`을 끔 |
| `deleted_account_entries` | 삭제된 계정이 차단 정책에 남아 있으면 1.8.x가 그 정책을 남의 것으로 봄. 그 위치에서 차단도 해제도 안 됨 | `manual`로 바꾼 뒤, 표시된 계정마다 차단 해제, 규칙과 모델 규칙 삭제, 그룹과 예외와 보호 목록에서 제거 |
| `project_caps_with_exempt` | 1.8.x가 하드캡 정책을 지우지 못함. 막힌 프로젝트가 계속 막힘 | `service_accounts`를 `block`으로 바꾸거나 캡을 삭제. `block`이면 서비스 계정도 멈춤 |
| `protected_account_records` | 보호하던 계정에 남은 차단이 `manual`에서도 적용됨 | `dormant_records`의 기록을 삭제 |
| `default_caps_on_service_accounts` | 기본 한도와 그룹 한도로 서비스 계정을 차단 | `enforcement_mode`를 `manual`로 변경 |

그다음 API와 Enforcer Job을 이전 버전으로 되돌립니다.

**되돌린 뒤에도 남는 위험**: 차단된 계정이 확인 직전이나 되돌린 뒤에 삭제되면 1.8.x에서 같은 문제가 생깁니다. IAM이 약 1분 뒤 항목 이름을 `deleted:`로 바꾸기 때문이며, 1.8.x에서는 막을 수 없습니다. `deny_policy_unreadable`이 나오면 그 정책에서 `deleted:` 항목을 직접 지우거나 1.9.0으로 다시 올리세요.

되돌린 뒤 달라지는 점: 1.8.x가 모르는 규칙(`on_limit` notify와 review, 서비스별 한도, `metered_services`, 확인된 서비스 계정 차단)은 **아무도 막지 않습니다**. `exempt` 프로젝트 캡도 막지 않습니다. 저장된 값은 남아 있어서 1.9.0으로 다시 올리면 그대로 동작합니다.
