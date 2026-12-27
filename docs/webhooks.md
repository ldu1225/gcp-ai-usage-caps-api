# 웹훅 이벤트 레퍼런스 (Webhooks)

> **English summary** — The API pushes signed JSON events to subscribed HTTPS endpoints (5-second timeout per attempt)
> with the envelope `{id: "evt_...", event, timestamp, data}` and the headers `X-Webhook-Id`, `X-Webhook-Event`,
> `X-Webhook-Timestamp`, `X-Signature-256: sha256=HMAC_SHA256(secret, "{timestamp}.{body}")`, and (on deduplicated
> batch events) `Idempotency-Key`. Deliveries support **4 payload formats** (`generic`, `slack`, `google_chat`, `teams`,
> auto-detected from Slack/Google Chat/Teams webhook hosts), bounded **exponential-backoff retries** on 429/5xx/network
> errors, a per-webhook **circuit breaker** for batch dispatches, a **persistent GCS Dead-Letter Queue (DLQ)** with
> inspection and replay APIs (`GET /v1/admin/webhooks/dlq`, `POST /v1/admin/webhooks/dlq/replay`), secret rotation via
> `PATCH /v1/admin/webhooks/{webhook_id}` (`rotate_secret: true`), and live ping testing via
> `POST /v1/admin/webhooks/{webhook_id}/test`. This page lists all **33** events in `SUPPORTED_EVENTS`
> (`services/webhooks.py`), when each fires, and example `data` payloads taken from the emitting code (`caps.py`,
> `cap_requests.py`, `usage_events.py`, `spend_caps.py`, `model_access.py`, `surface_models.py`, `user_model_rules.py`,
> `quotas.py`, `governance_cycle.py`, `model_registry.py`, `groups.py`, `wtu.py`, `protection.py`, `app.py`).
> Threshold, rate-limit, project-cap, enforcement-gate/failure, model-lifecycle and readiness events are de-duplicated
> server-side; receivers should still de-duplicate on the envelope `id`. Model IDs in examples are placeholders —
> there is no built-in model list.

---

## 목차

1. [구독 관리](#1-구독-관리)
2. [전송 형식 (Envelope·헤더)](#2-전송-형식-envelope헤더)
3. [서명 검증](#3-서명-검증)
4. [중복 제거(dedupe) 의미론](#4-중복-제거dedupe-의미론)
5. [이벤트 목록](#5-이벤트-목록)
6. [이벤트별 페이로드](#6-이벤트별-페이로드)
7. [수신 측 구현 권장사항](#7-수신-측-구현-권장사항)

---

## 1. 구독 관리

| 엔드포인트 | 스코프 | 설명 |
|---|---|---|
| `GET /v1/admin/webhooks` | `admin` | 구독 목록 (`id`, `name`, `url`, `events`, `enabled`, `format`, `last_status`, `last_error`, `last_attempt_at`, `created_at`, `created_by`, `updated_at`, `updated_by` — 시크릿 미포함) |
| `POST /v1/admin/webhooks` | `admin` | 생성. 본문 `{url, name?, events?, enabled?, format?}`. `events` 생략 시 **33개 이벤트 전체** 구독, `format`은 `generic`(기본) \| `slack` \| `google_chat` \| `teams`. 응답(201)에 `secret`(`whsec_...`)이 **한 번만** 포함 |
| `PATCH /v1/admin/webhooks/{webhook_id}` | `admin` | 구독 수정(`name`, `enabled`, `events`, `format`) 및 **서명 시크릿 교체**(`rotate_secret: true`일 때 새 `secret`을 응답에 1회 반환) |
| `POST /v1/admin/webhooks/{webhook_id}/test` | `admin` | 서명된 `webhook.test` 핑을 즉시 전송하고 `delivered`, `status`, `latency_ms`, `error`를 반환하며 구독의 최근 전송 상태를 기록 |
| `DELETE /v1/admin/webhooks/{webhook_id}` | `admin` | 삭제 (`wh_<12 hex>`) |
| `GET /v1/admin/webhooks/dlq` | `admin` | 전송 실패한 주요 단발 웹훅의 영구 Dead-Letter Queue(DLQ) 조회 (`?limit=&webhook_id=&event=`) |
| `POST /v1/admin/webhooks/dlq/replay` | `admin` | DLQ 항목 재전송 (`{ids?, limit?, webhook_id?}`). 성공하거나 삭제된 웹훅의 항목은 DLQ에서 정리 |

```bash
# 1) 구독 생성 (4종 포맷: generic | slack | google_chat | teams)
curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"name":"portal","url":"https://portal.example.com/hooks/ai-caps","format":"generic","events":["cap.threshold_reached","cap.exceeded","user.blocked","user.unblocked","enforcement.failed"]}' \
  "$API/v1/admin/webhooks"
# -> {"id":"wh_1a2b3c4d5e6f","name":"portal","url":"...","events":[...],"enabled":true,"format":"generic","created_at":"...","created_by":"key:...","secret":"whsec_..."}

# 2) 서명 시크릿 교체 및 포맷·이벤트 변경
curl -s -X PATCH -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"rotate_secret":true,"format":"slack"}' "$API/v1/admin/webhooks/wh_1a2b3c4d5e6f"

# 3) 라이브 테스트 핑 전송 (webhook.test)
curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/admin/webhooks/wh_1a2b3c4d5e6f/test"

# 4) 실패한 주요 이벤트 DLQ 조회 및 재전송
curl -s -H "Authorization: Bearer $ADMIN_KEY" "$API/v1/admin/webhooks/dlq?limit=50"
curl -s -X POST -H "Authorization: Bearer $ADMIN_KEY" -H "Content-Type: application/json" \
  -d '{"webhook_id":"wh_1a2b3c4d5e6f","limit":50}' "$API/v1/admin/webhooks/dlq/replay"
```

- URL은 공개 HTTPS(443 또는 8443 포트)만 허용됩니다(사설·루프백·링크로컬 IP, `localhost`, `metadata.google.internal`, `*.local`, `*.internal` 거부, 전송 시 DNS 결과도 공인 IP인지 재검사). 상세: [security.md §6](security.md#6-웹훅-ssrf-방어와-서명).
- 최대 50개 구독. 지원하지 않는 이벤트 이름은 `400`. 생성·수정·테스트·삭제·DLQ 재전송은 감사 로그(`webhook.created`, `webhook.updated`, `webhook.tested`, `webhook.deleted`, `webhook.dlq_replayed`)에 기록됩니다.
- 시크릿을 분실했거나 정기 교체할 때는 `PATCH /v1/admin/webhooks/{webhook_id}`에 `{"rotate_secret": true}`를 보내 새 시크릿을 발급받은 뒤 수신 측 설정을 갱신하세요.

### 1.1 페이로드 포맷 (`generic` / `slack` / `google_chat` / `teams`)

| `format` | 동작 |
|---|---|
| `generic` (기본) | 표준 JSON 봉투 `{id, event, timestamp, data}`만 전송. 단, URL 호스트가 `hooks.slack.com` / `*.hooks.slack.com`, `chat.googleapis.com`, `*.webhook.office.com` / `*.logic.azure.com` / `*.environment.api.powerplatform.com`이면 자동으로 해당 채팅 포맷으로 감지 |
| `slack` / `google_chat` / `teams` | 표준 서명 JSON 봉투 `{id, event, timestamp, data}`에 제어 문자와 `<`/`>`를 정제한 평문 요약 필드 **`text`**를 함께 포함해 Slack·Google Chat·Microsoft Teams 인커밍 웹훅에서 바로 렌더링 가능 |

## 2. 전송 형식 (Envelope·헤더)

```http
POST /hooks/ai-caps HTTP/1.1
Content-Type: application/json; charset=utf-8
User-Agent: GcpAiUsageCapsApi-Webhook/1.0
X-Webhook-Id: wh_1a2b3c4d5e6f
X-Webhook-Event: user.blocked
X-Webhook-Timestamp: 1795700458
X-Signature-256: sha256=5f0c...e91a

{"id":"evt_9f8e7d6c5b4a3921","event":"user.blocked","timestamp":"2026-11-26T11:40:58Z","data":{...}}
```

| 필드 | 설명 |
|---|---|
| `id` | 이벤트 ID `evt_<16 hex>`. 한 번의 디스패치에서 모든 구독에 **같은 ID·같은 본문**이 전달됨 (DLQ 재전송 시에도 동일 `id` 유지) |
| `event` | 이벤트 이름 (헤더 `X-Webhook-Event`와 동일) |
| `timestamp` | 원본 이벤트 생성 시각 (UTC, `YYYY-MM-DDTHH:MM:SSZ`). **DLQ 재전송 시에도 원본 이벤트 생성 시각이 보존됨** |
| `data` | 이벤트별 페이로드 (아래 §6) |
| `replayed` | *(DLQ 재전송 시에만 포함)* `true` |
| `failed_at` | *(DLQ 재전송 시에만 포함)* 최초 전송 실패·DLQ 적재 시각 (UTC, RFC 3339) |
| `replayed_at` | *(DLQ 재전송 시에만 포함)* 이번 DLQ 재전송 시도 시각 (UTC, RFC 3339) |

| 헤더 | 설명 |
|---|---|
| `X-Webhook-Id` | **구독** ID (`wh_...`) — 이벤트 ID가 아님 |
| `X-Webhook-Event` | 이벤트 이름 |
| `X-Webhook-Timestamp` | Unix 초. 서명 입력에 포함 (DLQ 재전송 시에는 재전송 시점의 새 Unix 초를 사용해 서명 신선도 창을 통과) |
| `X-Signature-256` | `sha256=` + `HMAC_SHA256(구독 시크릿, "{X-Webhook-Timestamp}.{원문 본문}")`의 hex |
| `Idempotency-Key` | 중복 제거 배치(`dispatch_batch_once`) 및 DLQ 재전송 시 포함되는 결정적 멱등 키 |
| `X-Webhook-Replayed` | *(DLQ 재전송 시에만 포함)* `"true"` |

본문은 `json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))`로 직렬화된 UTF-8 바이트입니다.
전송 타임아웃은 시도당 **5초**이며, 비활성(`enabled=false`) 구독은 건너뜁니다.

### 2.1 재시도 · 서킷 브레이커 · 영구 DLQ

| 경로 | 재시도 및 보호 동작 |
|---|---|
| 단건 이벤트(`dispatch_event`) | 일시 오류(`429`, `500`, `502`, `503`, `504`, 타임아웃·연결 오류) 시 **최대 2회 재시도**(총 3회 시도). 지터가 적용된 지수 백오프(`0.2s`, `0.5s`, `Retry-After` 헤더 최대 `1.0s` 존중). 4xx(429 제외)나 SSRF/리디렉션 오류는 즉시 중단 |
| 일괄 단발 이벤트(`dispatch_events_batch`) | 항목당 **최대 1회 재시도**(총 2회 시도) + 구독별 **서킷 브레이커**(동일 배치에서 연속 2회 실패 시 해당 구독을 `circuit_open`으로 건너뛰어 집행 사이클 지연을 방지) |
| 중복 제거 배치(`dispatch_batch_once`) | 전송 전 60초 TTL 클레임을 원자적으로 확보하고, 실패한 구독의 클레임은 해제해 다음 집행 주기에 중복 없이 재시도 |
| 영구 DLQ 및 재전송 | 단건/배치 단발 이벤트 전송이 실패하거나 서킷이 열려 전달되지 못한 경우 bounded GCS DLQ(최대 500건)에 저장됩니다. `GET /v1/admin/webhooks/dlq`로 실패 내역(`id`, `webhook_id`, `event`, `event_id`, `created_at`, `failed_at`, `last_status`, `last_error`, `attempts`, `replayed_attempts`, `last_replayed_at`, `expires_at`)을 조회하고 `POST /v1/admin/webhooks/dlq/replay`(`limit` 최대 500)로 재전송하세요. 재전송 봉투는 **원본 `timestamp`(이벤트 생성 시각)를 그대로 보존**하고 최상위 **`replayed: true`**, **`failed_at`**, **`replayed_at`** 필드와 **`X-Webhook-Replayed: true`** 헤더를 추가합니다 |
| 전송 상태 기록 | 최근 시도 결과(`last_status`, `last_error`, `last_attempt_at`)가 구독 메타데이터에 기록되고, 실패 시 서버 로그에 `webhook delivery failed id=<wh> event=<event> status=<st> error=<err> attempts=<n>`가 남습니다 |

## 3. 서명 검증

```python
import hashlib, hmac, json, time

def verify(secret: str, headers: dict, raw_body: bytes, tolerance: int = 300) -> dict:
    ts = headers["X-Webhook-Timestamp"]
    if abs(time.time() - int(ts)) > tolerance:
        raise ValueError("stale timestamp")
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), ts.encode("ascii") + b"." + raw_body,
                                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, headers["X-Signature-256"]):
        raise ValueError("bad signature")
    return json.loads(raw_body)
```

전체 예제와 흔한 실패 원인은 [operations-runbook.md §6](operations-runbook.md#6-웹훅-서명-검증)을 참고하세요.
반드시 **수신한 원문 바이트**로 검증해야 합니다.

## 4. 중복 제거(dedupe) 의미론

| 이벤트 | 서버 측 중복 제거 | 키 |
|---|---|---|
| `cap.threshold_reached`, `cap.exceeded` | 예 — `notify_threshold_once` | `(사용자 이메일 소문자, 기간 시작, 임계값 %[, 프로젝트])` — 같은 기간·같은 임계값은 한 번만(프로젝트별 캡은 프로젝트마다 별도). 실시간 경로와 5분 주기 경로가 같은 원장을 공유 |
| `rate_limit.threshold_reached` | 예 — `notify_once` | `rate_limit.threshold_reached\|<limit_id>\|<UTC 날짜>` — 한도별 하루 1회 |
| `project_cap.threshold_reached` | 예 — `dispatch_batch_once` | `project_cap.threshold_reached\|<project_id>\|<period>\|<start_iso>\|<임계값 %>\|<amount>:<currency>` — 기간·임계값·금액별 1회 |
| `project_cap.enforced` | 예 — `notify_once` | `project_cap.enforced\|<project_id>\|<UTC 날짜>` — 캡이 `ENFORCED`인 동안 프로젝트별 하루 1회 |
| `enforcement.gate_triggered` | 예 — `dispatch_batch_once` / `notify_once` | `enforcement.gate_triggered\|<gate_id>\|<status>\|<UTC 날짜>` (또는 `SELF_PROTECTION`/`PRINCIPAL_NOT_FOUND` 시그니처) — 게이트·상태·일별 1회 |
| `enforcement.failed` | 예 — `dispatch_batch_once` | `enforcement.failed\|<scope>\|<YYYY-MM-DDTHH>\|<오류 시그니처>` — 범위·시간·오류 조합별 1회 |
| `model.lifecycle_notice` | 예 — `notify_once` | `model.lifecycle_notice\|<model_id>\|<deprecation_date 또는 shutdown_date>\|<날짜 값>` — 모델·필드·날짜별 1회 (날짜가 바뀌면 다시 발송) |
| `readiness.degraded` | 예 — `notify_once` | `readiness.degraded\|<overall>\|<UTC 날짜>` — 상태(`blocked`/`ready_with_warnings`)별 하루 1회 (프로젝트 구분 없음) |
| `model.first_seen` | 예 — 카탈로그 원장 | 모델 ID별 **최초 1회**(상태 문서 `model_catalog.observed`에 없을 때만). 한 번에 최대 50건 |
| `group.cap_threshold_reached`, `group.cap_exceeded` | 예 — `notify_once` | `<group_id>\|<기간 시작 또는 all>\|<임계값 %>` — 그룹·기간·임계값별 1회 |
| `usage.unmetered_requests` | 예 — `notify_once` | `<사용자 이메일>\|<기간 시작 또는 all>` — 사람·기간별 1회 |
| `wtu.pool_threshold_reached` | 예 — `notify_once` | `<project_id>\|<edition>\|<location>\|<window_start>\|<임계값 %>` — 풀 윈도·임계값별 1회 |
| `wtu.pool_exhaustion_forecast`, `wtu.pool_reset` | 예 — `notify_once` | `<project_id>\|<edition>\|<location>\|<window_start>` — 풀 윈도별 1회 |
| `enforcement.external_change` | 예 — 24시간 롤링 원장 + `notify_once` | 부착 지점(`attachment`)별 24시간(86,400초)당 최대 1회 |
| `model.catalog_changed` | 부분 — 변경이 있을 때만 | Model Garden 동기화 결과에 `added`/`delisted`가 있을 때 1회(최초 동기화는 발송 안 함) |
| 그 외 모든 이벤트 | 아니오 (단발 전송 + 실패 시 영구 DLQ 적재) | 상태 변경이 일어날 때마다 1회 디스패치 |

- 원장은 상태 버킷 `webhooks.json`의 `notified` 맵이며, 현재 활성 기간의 키는 최대 50,000개까지 보호하고 만료·초과 시 오래된 1,000개 단위로 정리합니다.
- 중복 제거 배치는 전송 전에 짧은 클레임(60초 TTL)을 먼저 잡고, **전송에 성공한 구독만** `notified`에 확정합니다. 전송에 실패한 구독은 클레임이 해제되어 다음 주기에 다시 시도됩니다(이미 성공한 다른 구독에는 중복 전송하지 않음).
- 같은 이벤트가 여러 구독에 전달될 때 `id`는 동일합니다. 수신 측은 `id` 기준으로 중복 제거하세요.
- 임계값 목록은 캡 정책 `webhook_thresholds`(기본 `[80, 100]`)이며, 100 이상은 `cap.exceeded`, 미만은
  `cap.threshold_reached`로 보냅니다. 임계값 웹훅은 `manual` 모드에서도 발송되지만, 캡 규칙이 `type: "allow"`인
  사용자는 제외됩니다.

## 5. 이벤트 목록

| 이벤트 | 발생 시점 | 발신 코드 | 상태 |
|---|---|---|---|
| `cap.threshold_reached` | 사용자 사용률이 임계값(< 100%) 이상 | `caps.enforce_cycle`, `usage_events.handle_usage_event` → `webhooks.notify_threshold_once` | 발송 |
| `cap.exceeded` | 사용률이 100% 이상인 임계값 도달 | 위와 동일 | 발송 |
| `usage.unmetered_requests` | 한도가 있는 사용자나 서비스 계정에 토큰이 기록되지 않은 호출이 있음. 금액이 최솟값이라는 뜻 | `caps.enforce_cycle` | 발송 |
| `protected_service_account.registered` | 서비스 계정을 보호 목록에 등록하거나 메모를 바꿈 | `protection.put_protected` | 발송 |
| `protected_service_account.removed` | 보호 목록에서 해제. `active_records`는 다시 적용되는 기록 | `protection.delete_protected` | 발송 |
| `user.blocked` | 수동 차단, 자동 캡 정지, 모델 규칙 위반 차단 | `caps.block_user`, `caps.enforce_cycle`, `user_model_rules.apply_violations` | 발송 |
| `user.unblocked` | 수동 해제, 기간 리셋 자동 복구 | `caps.unblock_user`, `caps.enforce_cycle` | 발송 |
| `project_cap.threshold_reached` | 프로젝트 지출 캡(`hard_cap`의 100% 미만 경고 임계값, 또는 `notify` 프로젝트 캡의 모든 도달 임계값) 도달 | `spend_caps._emit_project_cap_thresholds` | 발송 |
| `project_cap.enforced` | 프로젝트 지출 캡(로그 기반 IAM Deny 또는 Billing Budget `spendCap.outputState=ENFORCED`) 집행 시 | `spend_caps.enforce_project_caps`, `governance_cycle.notify_enforced_project_caps` | 발송 |
| `project_cap.lifted` | `POST /v1/caps/projects/{project_id}/lift` 성공 | `spend_caps.lift_project_cap` | 발송 |
| `model.access_changed` | Gemini Platform 모델 접근 정책 적용, Gemini Enterprise 앱 모델 변경(단건/일괄) | `model_access`(정책 적용), `surface_models.patch_app_models`, `surface_models.bulk_patch_app_models` | 발송 |
| `model.lifecycle_notice` | 카탈로그 모델의 `deprecation_date` 또는 `shutdown_date`가 90일 이내(이미 지난 날짜 포함) — 거버넌스 주기마다 확인, 모델·필드·날짜별 1회 | `governance_cycle.notify_model_lifecycle` | 발송 |
| `user.model_violation` | 사용자별 모델 규칙 위반 탐지(허용되지 않은 모델, 한도 초과) — `models.violation_notify`가 `true`일 때 | `user_model_rules.apply_violations` | 발송 |
| `rate_limit.threshold_reached` | 프로젝트 쿼터 사용률 ≥ `quotas.headroom_warn_pct`(기본 80%) — 거버넌스 주기(시간 단위) | `quotas` 임계값 점검 → `webhooks.notify_once` | 발송 |
| `quota_request.created` | 쿼터 변경 요청 제출 (드라이런 제외) | `quotas._submit` | 발송 |
| `quota_request.updated` | 요청 상태 변경(새로고침 시) 또는 취소 | `quotas.refresh_request`, `quotas.cancel_request` | 발송 |
| `wtu.pool_threshold_reached` | WTU 풀 사용률 ≥ `wtu.pool_thresholds`(기본 75/90/100%) — 거버넌스 주기(5분) 또는 `POST /v1/wtu/check` | `wtu.monitor` | 발송 |
| `wtu.pool_exhaustion_forecast` | 현재 소진 속도로 풀이 **리셋 전에** 바닥날 것으로 예측(`at_risk`) | `wtu.monitor` | 발송 |
| `wtu.pool_reset` | 풀의 새 7일 윈도 시작 감지(`window_start_time` 변경) | `wtu.monitor` | 발송 |
| `readiness.degraded` | `GET /v1/admin/readiness`(캐시 미사용 실행) 또는 `POST /v1/admin/readiness/run` 결과의 `overall`이 `blocked`/`ready_with_warnings` — 상태별 하루 1회 | `app._notify_readiness` | 발송 |
| `model.first_seen` | 어떤 서비스 로그에서든 **처음 사용된** 모델 (내장 목록 없이 로그 관측으로 추적) | `model_registry.record_observed` (사용량 수집 시) | 발송 (1.2.0) |
| `model.catalog_changed` | Model Garden 동기화에서 신규 모델(`added`) 또는 사라진 모델(`delisted`) 발견 | `model_registry.discover` (카탈로그 TTL 만료·`POST /v1/models/sync`) | 발송 (1.2.0) |
| `group.cap_threshold_reached` | 공유 풀(`pool: shared`) 그룹 캡의 합산 사용률이 임계값(< 100%) 이상 | `caps.enforce_cycle` → `webhooks.notify_once` | 발송 |
| `group.cap_exceeded` | 공유 풀 그룹 캡의 합산 사용률이 100% 이상인 임계값 도달 | 위와 동일 | 발송 |
| `group.blocked` | `POST /v1/groups/{group_id}/block` 성공 | `groups.block_group` | 발송 |
| `group.unblocked` | `POST /v1/groups/{group_id}/unblock` 성공 | `groups.unblock_group` | 발송 |
| `group.membership_changed` | 멤버 추가·제거, 예외 추가·제거, Google Group 동기화로 그룹의 **유효 멤버**가 바뀜 | `groups._edit_list`, `groups._sync_one` | 발송 |
| `cap_request.created` | 한도 상향 요청(`POST /v1/cap-requests`) 신규 생성 (`Idempotency-Key` 재전송 제외) | `cap_requests.create_request` | 발송 |
| `cap_request.decided` | 한도 상향 요청 승인(`approved`)·반려(`rejected`)·취소(`cancelled`) (`Idempotency-Key` 재전송 제외) | `cap_requests.approve_request`, `cap_requests.reject_request`, `cap_requests.cancel_request` | 발송 |
| `cap_request.restored` | `duration: period_end` 승인 한도가 기간 종료로 이전 규칙에 복원되거나(`restored`) 관리자 변경으로 건너뜀(`skipped`) | `cap_requests.restore_expired_requests` | 발송 |
| `enforcement.external_change` | 이전 집행 주기에서 적용된 IAM Deny 차단이 읽기 가능한 비외부(non-foreign) 관리 정책에서 일부 또는 전부 사라진 것을 감지 — 부착 지점별 24시간당 1회 | `caps.enforce_cycle` | 발송 |
| `enforcement.gate_triggered` | 집행 안전 게이트(G1-G7), `SELF_PROTECTION` 보류, 또는 `PRINCIPAL_NOT_FOUND` 스트립이 `warn`/`fail`로 발동 — 게이트·상태·일별 1회 | `caps._notify_enforcement_gates`, `_notify_withheld_principals` | 발송 |
| `enforcement.failed` | 집행 주기에서 IAM Deny 정책 적용 실패 — 범위·시간·오류 시그니처별 1회 | `caps._notify_enforcement_failed` | 발송 |

> [!NOTE]
> `events`를 생략하고 구독하면 위 **33개** 이벤트를 모두 받습니다(`webhook.test`는 `POST /v1/admin/webhooks/{webhook_id}/test` 전용 테스트 핑 이벤트이며 `events` 구독 대상이 아닙니다). `readiness.degraded`는 API로 readiness를 실행할 때만 평가되며(캐시 응답은 제외), 사전 점검 CLI(`scripts/preflight.sh`)나 스케줄러는 이 이벤트를 발생시키지 않습니다.

## 6. 이벤트별 페이로드

아래 예시는 `data` 필드만 보여 줍니다. 값은 예시이며, 필드 구성은 발신 코드에서 그대로 가져왔습니다.

### 6.1 `cap.threshold_reached` / `cap.exceeded`

```json
{
  "email": "alice@example.com",
  "period_start": "2026-11-01T00:00:00Z",
  "threshold_pct": 80,
  "utilization_pct": 83.4,
  "scope": "total",
  "project": null,
  "usage": {
    "requests": 412, "input_tokens": 1830000, "output_tokens": 220000, "cached_tokens": 50000,
    "total_tokens": 2050000, "estimated_cost": 41.7, "cost_partial": false, "currency": "USD",
    "last_active": "2026-11-26T11:38:02Z"
  },
  "limit": {"cost_cap": 50.0, "token_cap": null, "request_cap": null, "currency": "USD"}
}
```

프로젝트별 캡(`cap_scope: per_project`, 사용자 `project_caps`, 정책 `project_defaults`)의 임계값이면:

```json
{
  "email": "alice@example.com", "period_start": "2026-11-01T00:00:00Z", "threshold_pct": 100, "utilization_pct": 100.8,
  "scope": "project", "project": "team-b-prod",
  "usage": {"requests": 120, "total_tokens": 610000, "estimated_cost": 50.4, "currency": "USD"},
  "limit": {"cost_cap": 50.0, "token_cap": null, "request_cap": null, "currency": "USD", "source": "user_project_cap"}
}
```

- `scope`: `total`(합산 캡) 또는 `project`(프로젝트별 캡 — `project`에 프로젝트 ID). 같은 사용자라도 프로젝트마다 따로 발송됩니다.
- `period_start`는 캡 기간 시작(기간이 없으면 `"all"`). `utilization_pct`는 소수 둘째 자리 반올림.
- 실시간 경로(`usage_events`)에서 발송되면 `usage`는 `{"requests", "total_tokens", "estimated_cost"}`만 포함합니다.
- `limit`의 비어 있는 캡은 `null`. 프로젝트별 캡은 `limit.source`(`user_project_cap` / `project_default` / `per_project_scope`) 포함.
- 오프라인 폴백 단가(`services/fallback_prices.json`)로 계산된 경우 `cost_basis: "bundled_fallback"`, `pricing_fallback: true`가 포함됩니다.

### 6.2 `user.blocked`

발생 경로에 따라 필드가 다릅니다(`trigger`로 구분). 모든 경로에 **`projects`**(차단이 적용된 프로젝트 목록, 전체면 `"all"`)가 포함됩니다.

```json
{"email": "alice@example.com", "services": ["gemini_platform"], "projects": ["team-b-prod"], "reason": "policy breach drill",
 "until": "2026-11-27T00:00:00Z", "trigger": "manual", "actor": "key:1a2b3c4d5e6f"}
```

```json
{"email": "bob@example.com", "services": ["antigravity", "gemini_platform", "gemini_enterprise"], "projects": "all",
 "trigger": "auto_cap", "until": "2026-12-01T00:00:00Z", "reasons": ["cost"]}
```

```json
{"email": "carol@example.com", "services": ["antigravity"], "projects": ["team-a-prod"], "until": "2026-11-27T00:00:00Z",
 "trigger": "model_policy", "reasons": ["model_not_allowed"]}
```

| `trigger` | 발생 | 추가 필드 |
|---|---|---|
| `manual` | `POST /v1/users/{email}/block` (`projects` 지정 시 해당 프로젝트만) | `reason`, `until`(RFC 3339 또는 `null`), `actor` |
| `auto_cap` | 자동 모드 캡 초과 정지(집행 주기에서 IAM 적용 성공 시). 일부 프로젝트만 초과하면 그 프로젝트만 | `until`(다음 기간 리셋), `reasons`(`over_cap_reasons`; 공유 풀 그룹 캡으로 인한 정지는 `group:<id>` 포함), 선택 `cost_basis` / `pricing_fallback`(오프라인 폴백 단가 사용 시) |
| `model_policy` | 모델 규칙 위반 차단 (기본 `violation_block_scope=project` → 위반 프로젝트만) | `until`, `reasons`(위반 유형 목록: `model_not_allowed`, `model_denied`, `limit_exceeded`) |

### 6.3 `user.unblocked`

```json
{"email": "alice@example.com", "unblocked_services": ["gemini_platform"], "unblocked_projects": ["team-b-prod"],
 "remaining_services": ["gemini_platform"], "remaining_projects": ["team-a-prod"],
 "reason": "drill complete", "trigger": "manual", "actor": "key:1a2b3c4d5e6f"}
```

```json
{"email": "bob@example.com", "trigger": "auto_reset"}
```

- `manual`: `services`를 지정하지 않으면 `unblocked_services`는 모든 서비스(`antigravity`, `gemini_platform`,
  `gemini_enterprise`). `projects`를 지정하지 않으면 `unblocked_projects`는 `"all"`. `remaining_services` /
  `remaining_projects`가 비어 있지 않으면 일부 서비스·프로젝트는 계속 차단 중입니다.
- `auto_reset`: 기간 리셋으로 자동 복구(집행 주기에서 IAM 적용 성공 시).

### 6.4 `project_cap.lifted`

```json
{"project_id": "team-a", "budget": "billingAccounts/012345-6789AB-CDEF01/budgets/abcd1234", "actor": "key:1a2b3c4d5e6f"}
```

지출 캡 해제 요청 후 Google Cloud가 트래픽을 재개하기까지 최대 약 1시간이 걸릴 수 있습니다.

### 6.5 `model.access_changed`

> 아래 `<model-a>`, `<model-b>` 등은 자리표시자입니다. 실제 값은 실시간 카탈로그(`GET /v1/models`)의 모델 ID입니다.

Gemini Platform 조직 정책(`constraints/vertexai.allowedModels`) 적용:

```json
{"surface": "gemini_platform", "scope": "projects/team-a", "mode": "allow_list",
 "models": ["google/*"], "expanded_models": ["publishers/google/models/<model-a>", "publishers/google/models/<model-b>"],
 "operation_id": "op_0123456789abcdef", "actor": "key:1a2b3c4d5e6f"}
```

- `mode`: `allow_list`, `deny_list`, `unrestricted`, `deny_all`, `inherit` 중 하나.
- `expanded_models`: 패턴을 그 시점의 실시간 카탈로그로 확장한 결과(매시간 재확장 시 새 모델이 추가될 수 있음).
- `operation_id`로 `GET /v1/operations/{operation_id}`에서 반영 확인(조직 정책 반영은 보통 수 분, 최대 ~15분).

Gemini Enterprise 앱 모델 변경(단건 `PATCH /v1/gemini-enterprise/apps/{app_id}/models`):

```json
{"surface": "gemini_enterprise", "target": "team-a/global/my-engine", "changes": {"<model-a>": "on", "<model-c>": "off"},
 "actor": "key:1a2b3c4d5e6f"}
```

일괄(`POST /v1/gemini-enterprise/apps/bulk-models`):

```json
{"surface": "gemini_enterprise", "target": "bulk", "changes": {"<model-a>": "on"}, "apps": 7, "actor": "key:1a2b3c4d5e6f"}
```

`changes` 값은 `on` / `off` / `default`. 실제 변경이 있을 때만(드라이런·무변경 제외) 발송됩니다.

### 6.6 `user.model_violation`

```json
{
  "object": "model_violation",
  "id": "mv_0123456789abcdef",
  "email": "carol@example.com",
  "type": "limit_exceeded",
  "model": null,
  "surface": "antigravity",
  "projects": ["team-a-prod"],
  "metric": "daily_tokens",
  "limit": 500000,
  "observed": 612345,
  "rule_source": "user+default",
  "action": "block_service",
  "action_note": null,
  "trigger": "scheduler",
  "detected_at": "2026-11-26T11:40:58Z",
  "window_id": "2026-11-26",
  "block_services": ["antigravity"],
  "block_projects": ["team-a-prod"],
  "block_until": "2026-11-27T00:00:00Z",
  "enforcement_applied": true
}
```

| 필드 | 값 |
|---|---|
| `type` | `model_not_allowed`, `model_denied`, `limit_exceeded` |
| `model` / `publisher` | 로그에 기록된 모델 ID와 publisher(Model Garden·로그 리소스 기준, 이름으로 추측하지 않음) |
| `projects` | 위반 요청이 실행된 관리 프로젝트 |
| `metric` | `limit_exceeded`일 때 `rpm`, `tpm`, `daily_requests`, `daily_tokens`, `monthly_requests`, `monthly_tokens`, `monthly_cost` |
| `rule_source` | `user`, `user+default`, `default`, `group:<id>`, `group:<id>+default`, `user+group:<id>+default` 등 (그룹 모델 규칙 상속 시) |
| `action` | `block_service`, `notify`, `deferred`(변경 예산 G4 도달) — `already_blocked`인 위반은 발송하지 않음 |
| `action_note` | `notify`로 바뀐 사유(`enforcement_backend=notify_only`, `protected principal / allow override`) 등 |
| `trigger` | `scheduler`(거버넌스 주기), `api`(`POST /v1/model-rules/evaluate`), `usage_event`(실시간) |
| `block_services`, `block_projects`, `block_until` | `action=block_service`일 때만. `block_projects`는 `models.violation_block_scope=project`(기본)면 위반 프로젝트, `all`이면 `"all"` |
| `enforcement_applied` | `block_service`일 때 IAM 적용 성공 여부, 그 외 `false` |

### 6.7 `rate_limit.threshold_reached`

`data`는 rate-limit 행 전체입니다(`GET /v1/projects/{id}/rate-limits`의 항목과 동일).

```json
{
  "object": "rate_limit",
  "id": "rl_…",
  "project_id": "team-a",
  "service": "aiplatform.googleapis.com",
  "quota_id": "GenerateContentRequestsPerMinutePerProjectPerBaseModel",
  "metric": "aiplatform.googleapis.com/generate_content_requests_per_minute_per_project_per_base_model",
  "metric_kind": "per_minute",
  "display_name": "Generate content requests per minute per project per base model",
  "unit": "1/min/{project}/{base_model}",
  "refresh_interval": "minute",
  "model": "<model-id>",
  "location": "global",
  "dimensions": {"base_model": "<model-id>"},
  "is_default": false,
  "limit": 600,
  "usage_peak": 540,
  "usage_window_hours": 24,
  "utilization_pct": 90.0,
  "headroom_pct": 10.0,
  "increase_eligible": true,
  "ineligibility_reason": null,
  "is_fixed": false,
  "preference": null
}
```

`id`, `quota_id`, `metric`, `unit` 등 구체적인 값은 Cloud Quotas `QuotaInfo`에서 옵니다(위 값은 예시).
`preference`가 있으면 `{name, preferred_value, granted_value, reconciling, state_detail, update_time}`.

### 6.8 `quota_request.created` / `quota_request.updated`

`data`는 쿼터 요청 레코드에서 `idempotency_key`만 뺀 값입니다.

```json
{
  "object": "quota_request",
  "id": "qr_0123456789abcdef",
  "project_id": "team-a",
  "service": "aiplatform.googleapis.com",
  "quota_id": "GenerateContentRequestsPerMinutePerProjectPerBaseModel",
  "limit_id": "rl_…",
  "dimensions": {"base_model": "<model-id>"},
  "model": "<model-id>",
  "location": "global",
  "metric_kind": "per_minute",
  "kind": "increase",
  "previous_value": 600,
  "requested_value": 1200,
  "justification": "Q4 launch",
  "contact_email": "cloud-admin@example.com",
  "preference_name": "projects/team-a/locations/global/quotaPreferences/…",
  "created_at": "2026-11-26T11:40:58Z",
  "updated_at": "2026-11-26T11:40:58Z",
  "created_by": "key:1a2b3c4d5e6f",
  "history": [{"at": "2026-11-26T11:40:58Z", "status": "pending", "granted_value": null}],
  "status": "pending",
  "granted_value": null,
  "status_detail": null,
  "operation_id": "op_0123456789abcdef"
}
```

| 필드 | 값 |
|---|---|
| `kind` | `increase` / `decrease` |
| `status` | `pending`, `approved`, `partially_approved`, `denied`, `applied`, `cancelled`, `failed` (종료 상태: `approved`, `denied`, `applied`, `cancelled`, `failed`) |
| `history` | 상태 변화 이력 (`updated`마다 항목 추가) |

`quota_request.updated`는 (1) `GET /v1/quota-requests/{id}`, `GET /v1/quota-requests?refresh=true`, 거버넌스 주기의
대기 요청 갱신에서 상태나 승인 값이 바뀌었을 때, (2) `POST /v1/quota-requests/{id}/cancel` 성공 시 발송됩니다.

### 6.9 `readiness.degraded`

```json
{
  "overall": "blocked",
  "summary": {"pass": 182, "warn": 9, "fail": 2, "skip": 4, "info": 31, "total": 228, "blocking": 1, "blocking_unfixable": 1},
  "generated_at": "2026-11-26T11:40:58Z"
}
```

- `overall`: `blocked` 또는 `ready_with_warnings` (`ready`이면 발송하지 않음).
- `?project=P`로 필터한 요청이나 일부 카테고리만 실행한 `POST /v1/admin/readiness/run`도 그 결과 기준으로 평가됩니다.
- 상세는 보고서 자체(`GET /v1/admin/readiness`)와 [preflight-checklist.md](preflight-checklist.md)를 참고하세요.

### 6.10 `project_cap.enforced`

```json
{"project_id": "team-a", "budget": "billingAccounts/012345-6789AB-CDEF01/budgets/abcd1234", "amount": 500.0, "currency": "USD"}
```

- Billing Budgets API의 `spendCap.outputState == "ENFORCED"`인 제품 소유 예산(프로젝트 하나로 필터된 예산)에 대해 발송.
- `amount`/`currency`는 예산 금액. 캡 해제는 `POST /v1/caps/projects/{project_id}/lift`(→ `project_cap.lifted`).

### 6.11 `model.lifecycle_notice`

```json
{"model": "<model-id>", "publisher": "google", "event": "shutdown_date", "date": "2027-02-01",
 "days_remaining": 67, "replacement": "<replacement-model-id>"}
```

| 필드 | 값 |
|---|---|
| `event` | `deprecation_date` 또는 `shutdown_date` |
| `date` | 카탈로그에 기록된 날짜 문자열 (Model Garden 탐지 또는 `models.lifecycle_overrides`) |
| `days_remaining` | 오늘(UTC) 기준 남은 일수. 이미 지난 날짜면 음수 |
| `replacement` | 대체 모델(없으면 `null`) |

같은 모델이라도 `deprecation_date`와 `shutdown_date`는 각각 한 번씩 발송되고, 날짜가 바뀌면 다시 발송됩니다.

### 6.12 `model.first_seen` (1.2.0)

로그(어떤 서비스든)에서 **처음 사용된** 모델. 내장 모델 목록 없이 신규 모델을 사용 당일 추적합니다.

```json
{"model": "<model-id>", "publisher": "partner-publisher", "surfaces": ["gemini_platform"], "projects": ["team-a-prod"],
 "users": 3, "first_seen": "2026-11-26T09:12:44Z", "in_model_garden": true}
```

| 필드 | 값 |
|---|---|
| `model` | 로그에 기록된 모델 ID(소문자 정규화, `publishers/.../models/` 접두사·`:action` 접미사 제거) |
| `publisher` | 로그 리소스(`publishers/{p}/models/{m}`) 또는 Model Garden 기준. 알 수 없으면 `null`(이름으로 추측하지 않음) |
| `surfaces` | `antigravity` · `gemini_platform` · `gemini_enterprise` 중 관측된 서비스 |
| `projects` | 관측된 관리 프로젝트(최대 20개) |
| `users` | 관측 구간의 사용자 수 |
| `first_seen` | 로그상 최초 사용 시각 |
| `in_model_garden` | Model Garden 카탈로그에 있는지(`false`면 `GET /v1/models?source=observed`에 표시) |

권장 처리: 사용자 규칙(`/v1/model-rules/default`)·프로젝트 정책에 이 모델이 의도대로 포함/제외되는지 검토, `GET /v1/pricing?model=<model-id>`로 단가 존재 확인.

### 6.13 `model.catalog_changed` (1.2.0)

Model Garden 동기화(카탈로그 TTL 만료 또는 `POST /v1/models/sync`)에서 변화가 있을 때:

```json
{"added": ["<model-id-1>", "<model-id-2>"], "delisted": ["<model-id-3>"], "fetched_at": "2026-11-26T03:00:12Z"}
```

- `added`: 새로 나타났거나 다시 게시된 모델(최대 200개), `delisted`: 조회에 성공한 publisher에서 사라진 모델(최대 200개).
- 제외된 모델은 카탈로그에서 삭제되지 않고 `lifecycle.delisted_at`과 함께 유지되며, 정책 패턴 확장에서는 빠집니다.
- 최초 동기화(이전 카탈로그 없음)에서는 발송하지 않습니다.

### 6.14 `group.cap_threshold_reached` / `group.cap_exceeded`

공유 풀(`pool: shared`) 그룹 캡(`PUT /v1/caps/groups/{group_id}`)의 **유효 멤버 합산 사용량**이 임계값(캡 정책 `webhook_thresholds`, 기본 `[80, 100]`)에 도달하면 발송합니다. 100 이상은 `group.cap_exceeded`, 미만은 `group.cap_threshold_reached`. 그룹·기간·임계값별로 **한 번만** 발송되며 `manual` 모드에서도 평가됩니다.

```json
{
  "id": "evt_3c2b1a0f9e8d7c6b",
  "event": "group.cap_exceeded",
  "timestamp": "2026-11-26T11:40:58Z",
  "data": {
    "group": "data-science",
    "threshold_pct": 100,
    "utilization_pct": 104.2,
    "usage": {"requests": 5120, "total_tokens": 48200000, "estimated_cost": 1042.5, "currency": "USD"},
    "limit": {"cost_cap": 1000.0, "token_cap": null, "request_cap": null, "currency": "USD", "pool": "shared", "scope": "total"},
    "over_projects": [],
    "member_count": 18,
    "period_start": "2026-11-01T00:00:00Z"
  }
}
```

| 필드 | 값 |
|---|---|
| `group` | 그룹 ID |
| `threshold_pct` / `utilization_pct` | 도달한 임계값 / 현재 사용률(가장 높은 합산·프로젝트별 비율, 소수 둘째 자리) |
| `usage` | 유효 멤버 합산 `requests`, `total_tokens`, `estimated_cost`, `currency` |
| `limit` | `cost_cap`, `token_cap`, `request_cap`(비어 있으면 `null`), `currency`, `pool: "shared"`, `scope`(`total` / `per_project`) |
| `over_projects` | 프로젝트별 캡(`scope: per_project` 또는 `project_caps`)을 초과한 프로젝트 목록 |
| `member_count` | 그룹 유효 멤버 수 |
| `period_start` | 캡 기간 시작(기간이 없으면 `null`) |

`auto` 모드에서는 이어서 사용자 수준 `allow`가 없는 멤버가 정지되며, 멤버마다 `user.blocked`(`trigger: "auto_cap"`, `reasons`에 `group:<id>`)가 발송됩니다.

### 6.15 `group.blocked`

```json
{
  "id": "evt_4d3c2b1a0f9e8d7c",
  "event": "group.blocked",
  "timestamp": "2026-11-26T11:40:58Z",
  "data": {
    "group": "contractors",
    "services": ["gemini_platform"],
    "projects": ["team-b-prod"],
    "reason": "security review",
    "until": "2026-12-01T00:00:00Z",
    "members": ["dave@example.com", "erin@example.com"],
    "actor": "key:1a2b3c4d5e6f"
  }
}
```

- `projects`: 프로젝트 목록 또는 전체면 `"all"`. `until`은 RFC 3339 또는 `null`.
- `members`: 그룹 차단이 실제로 적용된 멤버. 사용자 수준 `allow`가 있거나 자신의 수동 차단이 이미 있는 멤버는 제외됩니다.

### 6.16 `group.unblocked`

```json
{
  "id": "evt_5e4d3c2b1a0f9e8d",
  "event": "group.unblocked",
  "timestamp": "2026-11-26T12:10:03Z",
  "data": {
    "group": "contractors",
    "reason": "review complete",
    "actor": "key:1a2b3c4d5e6f",
    "members_still_blocked": ["erin@example.com"]
  }
}
```

- 그룹 해제는 **그 그룹 때문에만** 존재하던 차단·정지를 제거합니다. `members_still_blocked`의 멤버는 개인 수동 차단, 차단 규칙, 다른 그룹의 차단 등으로 여전히 차단 상태입니다(개인 차단은 `POST /v1/users/{email}/unblock`). IAM 변경이 실패했거나 Enforcer Job이 아직 처리하지 않은 멤버도 들어 있으며, 이 멤버는 다음 실행에서 풀립니다.

### 6.17 `group.membership_changed`

```json
{
  "id": "evt_6f5e4d3c2b1a0f9e",
  "event": "group.membership_changed",
  "timestamp": "2026-11-26T13:00:00Z",
  "data": {
    "group": "data-science",
    "added": ["frank@example.com"],
    "removed": ["grace@example.com"],
    "trigger": "members",
    "actor": "key:1a2b3c4d5e6f"
  }
}
```

| 필드 | 값 |
|---|---|
| `added` / `removed` | 유효 멤버(`members` + 동기화 멤버 − `excluded`) 기준으로 추가·제거된 사람 |
| `trigger` | `members`(`POST /v1/groups/{id}/members`), `excluded`(`POST /v1/groups/{id}/exclusions`), `google_group_sync`(수동 `POST /v1/groups/{id}/sync` 또는 시간 단위 자동 동기화) |
| `actor` | 변경한 호출자. `google_group_sync`일 때는 **없음** |

유효 멤버가 실제로 바뀐 경우에만 발송됩니다. 그룹에 집행 중인 정책(그룹 차단, `block`/`allow` 규칙, 공유 풀 캡)이 있으면 변경은 즉시 IAM Deny에 반영됩니다.

### 6.18 `wtu.pool_threshold_reached` / `wtu.pool_exhaustion_forecast` / `wtu.pool_reset`

```json
{
  "project_id": "team-a-prod", "edition": "plus", "license_tier": "ENTERPRISE_PLUS", "location": "global",
  "usage_wtu": 780000, "limit_wtu": 1000000, "utilization_pct": 78.0,
  "window_start": "2026-12-12T06:00:00Z", "next_reset": "2026-12-19T06:00:00Z",
  "threshold_pct": 75
}
```

`wtu.pool_exhaustion_forecast`는 `threshold_pct` 대신 `burn_rate_wtu_per_hour`, `projected_exhaustion_at`,
`projected_usage_pct_at_reset`을, `wtu.pool_reset`은 `previous_window_start`를 담습니다.

### 6.19 `cap_request.created` / `cap_request.decided`

한도 상향 요청 생성(`POST /v1/cap-requests`)과 결정(`approve` / `reject` / `cancel`) 시 발송됩니다. `Idempotency-Key` 재전송(`idempotent_replay: true`)에는 다시 발송하지 않습니다.

`cap_request.created`:

```json
{
  "id": "cr_0123456789abcdef",
  "email": "alice@example.com",
  "requested": {"cost_cap": 200.0},
  "current": {"cost_cap": 100.0, "token_cap": null, "request_cap": null, "currency": "USD"},
  "duration": "period_end",
  "reason": "Q4 모델 평가 배치 작업으로 임시 증액 필요",
  "created_by": "key:1a2b3c4d5e6f",
  "created_at": "2026-11-26T11:40:58Z"
}
```

`cap_request.decided`:

```json
{
  "id": "cr_0123456789abcdef",
  "email": "alice@example.com",
  "status": "approved",
  "requested": {"cost_cap": 200.0},
  "approved": {"cost_cap": 150.0},
  "duration": "period_end",
  "restore_at": "2026-12-01T00:00:00Z",
  "note": "월말까지 150 USD로 승인",
  "decided_by": "key:9f8e7d6c5b4a",
  "decided_at": "2026-11-26T12:05:10Z"
}
```

| 필드 | 값 |
|---|---|
| `status` (`decided`) | `approved` · `rejected` · `cancelled` |
| `approved` (`decided`) | 승인 시 실제 적용된 한도 객체(`{cost_cap?, token_cap?, request_cap?}`), 반려·취소 시 `null` |
| `duration` | `period_end`(다음 기간 리셋 시 이전 규칙 복원) · `permanent` |
| `restore_at` (`decided`) | `approved` + `period_end`일 때 복원 예정 시각(RFC 3339), 그 외 `null` |

### 6.20 `enforcement.external_change`

이전 집행 주기(또는 직접 차단 적용)에서 성공적으로 기록된 IAM Deny 차단이 현재 주기의 계획에서도 여전히 필요한데, 읽기 가능한 비외부(non-foreign) 관리 Deny 정책에서 일부 서비스·프로젝트 또는 전체가 사라진 것을 감지하면 발송됩니다. 같은 부착 지점(`attachment`)에 대해서는 24시간당 최대 1회 발송됩니다.

```json
{
  "attachment": "cloudresourcemanager.googleapis.com/projects/team-a",
  "policy_id": "gcp-ai-caps-managed",
  "people": ["alice@example.com"],
  "count": 1,
  "first_seen_at": "2026-11-26T11:40:00Z",
  "last_seen_at": "2026-11-26T11:45:00Z",
  "remediation": "Assign one project to one hub (exclude it from one of them), or configure a different DENY_POLICY_ID per hub."
}
```

| 필드 | 값 |
|---|---|
| `attachment` | 외부 변경이 감지된 IAM Deny 부착 지점 (`projects/...`, `folders/...`, `organizations/...`) |
| `policy_id` | 이 허브가 관리하는 Deny 정책 ID (`DENY_POLICY_ID`) |
| `people` | 이전 적용분 중 해당 부착 지점에서 누락이 확인된 사용자/서비스 계정 목록 |
| `first_seen_at` / `last_seen_at` | 최근 24시간 구간에서 해당 부착 지점의 외부 변경이 처음/마지막으로 관측된 시각 (RFC 3339) |
| `remediation` | 권장 조치 안내 (한 프로젝트 = 한 허브 원칙으로 다른 허브에서 프로젝트 제외, 또는 허브별 별도 `DENY_POLICY_ID` 설정) |

### 6.21 `project_cap.threshold_reached`

프로젝트 지출 캡(`hard_cap`의 100% 미만 경고 임계값, 또는 `action: "notify"` 캡의 모든 임계값)에 도달하면 기간·임계값·금액별로 1회 발송됩니다.

```json
{
  "project_id": "team-a-prod",
  "mode": "log_iam_deny",
  "action": "hard_cap",
  "enforcement_status": "configured",
  "threshold_pct": 80,
  "utilization_pct": 84.5,
  "amount": 500.0,
  "currency": "USD",
  "current_spend": 422.5,
  "services": ["antigravity", "gemini_platform"],
  "period": "2026-11"
}
```

### 6.22 `cap_request.restored`

`duration: "period_end"`로 승인된 임시 한도 상향이 기간 종료 시점에 이전 규칙으로 자동 복원(`restore_status: "restored"`)되거나, 관리자가 이미 수동 수정해 복원을 건너뛴 경우(`restore_status: "skipped"`) 발송됩니다.

```json
{
  "id": "cr_0123456789abcdef",
  "email": "alice@example.com",
  "principal_type": "user",
  "restore_status": "restored",
  "had_previous_rule": true,
  "restore_at": "2026-12-01T00:00:00Z",
  "restored_at": "2026-12-01T00:02:14Z"
}
```

### 6.23 `enforcement.gate_triggered` / `enforcement.failed`

안전 게이트(G1-G7, `SELF_PROTECTION`, `PRINCIPAL_NOT_FOUND`)가 `warn` 또는 `fail`로 발동하거나(`enforcement.gate_triggered`), IAM Deny 쓰기가 실패한 경우(`enforcement.failed`) 발송됩니다.

`enforcement.gate_triggered`:

```json
{
  "gate": "G7_SURGE_GUARD",
  "status": "warn",
  "detail": "Surge guard held 18 newly over-cap suspension(s) (>30% of active users).",
  "aborted": false,
  "abort_reason": null,
  "trigger": "enforcer_job",
  "deferred": 0,
  "surge_held": 18,
  "capacity_held": 0,
  "withheld_restores": false,
  "at": "2026-11-26T11:45:00Z"
}
```

`enforcement.failed`:

```json
{
  "scope": "user_caps",
  "trigger": "enforcer_job",
  "result": "failed",
  "failed_items": 1,
  "failed": 1,
  "errors": ["iam_deny_write_failed"],
  "violations": [],
  "detail": "IAM Deny apply failed (iam_deny_write_failed).",
  "at": "2026-11-26T11:45:03Z"
}
```

## 7. 수신 측 구현 권장사항

```mermaid
sequenceDiagram
    participant API as Caps API
    participant R as 수신 엔드포인트
    participant Q as 내부 큐
    API->>R: POST (X-Signature-256, X-Webhook-Timestamp)
    R->>R: 원문 바이트로 서명 + 타임스탬프 검증
    R->>R: evt_ id 중복 확인
    R->>Q: 적재
    R-->>API: 2xx (5초 이내)
    Q->>Q: 비동기 처리
```

1. **5초 안에 2xx** 응답하고 처리는 비동기로 넘기세요. 단발 이벤트는 일시 오류 시 지수 백오프 재시도(단건 2회 / 배치 1회) 후 실패분이 영구 DLQ에 저장되므로 장애 복구 후 `POST /v1/admin/webhooks/dlq/replay`로 재전송할 수 있습니다.
2. 서명은 원문 바이트로, 타임스탬프 허용 오차(예: 5분)를 두고 검증하세요.
3. **반드시 봉투 `id`(`evt_...`) 기준으로 중복 제거(deduplicate)하세요**(배치·DLQ 재전송의 `Idempotency-Key`도 함께 활용 가능). 재시도나 DLQ 재전송 시 원본 `id`와 원본 `timestamp`가 보존되며 `replayed: true` / `failed_at` / `replayed_at` 및 `X-Webhook-Replayed: true` 헤더가 추가되므로, 수신 측이 `id`를 기준으로 멱등 처리해야 중복 알림·중복 상태 반영을 방지할 수 있습니다.
4. 시크릿 교체 시 `PATCH /v1/admin/webhooks/{webhook_id}` (`{"rotate_secret": true}`)와 `POST /v1/admin/webhooks/{webhook_id}/test`로 무중단 검증하세요.
5. 허브가 VPC egress(all-traffic)를 쓰면 외부 웹훅 전송에 Cloud NAT가 필요합니다(readiness `network.nat`).

관련 문서: [security.md](security.md) · [operations-runbook.md](operations-runbook.md) ·
[enforcement-logic.md](enforcement-logic.md) · [model-governance.md](model-governance.md)
