# Microsoft Entra ID (Workforce Identity Federation) Integration Guide

> **English summary** - Verified configuration, GCP platform limits, and Microsoft Graph group sync workflow for customers using Microsoft Entra ID (SAML 2.0 or OIDC) with GCP Workforce Identity Federation (WIF), `gcp-ai-usage-caps-api` (`v1.12.2+`), and `ai-control-plane` (`v2.13.3+`). Every platform limit below was measured directly against live Google Cloud APIs (`sts.googleapis.com`, `iam.googleapis.com`, `iamscim.googleapis.com`, `auth.cloud.google`, and `aiplatform.googleapis.com`).

## 1. 실측된 GCP 플랫폼 한도 및 동작 (필수 숙지)

| 항목 | 실측 결과 | 운영 시 영향 |
|---|---|---|
| `google.subject` 최대 길이 | **127 UTF-8 바이트** (127B `200`, 128B `400 invalid_request`) | 긴 UPN·B2B `#EXT#` 게스트 계정이 127바이트를 넘으면 STS 토큰 교환이 거부됩니다. 해당 사용자는 `oid`(36B UUID) 매핑을 검토하세요. |
| `google.subject` 대소문자 | **대소문자 구분** (`Alice.Kim@...` 과 `alice.kim@...` 은 별개 주체) | Caps API `v1.12+` 와 Control Plane `v2.13.3+` 는 원본 대소문자를 보존하고 `settings.json` 의 `paidBudget`/`creditMonth` 까지 주체별로 분리 저장합니다. Gemini Enterprise ACL 일치를 원하면 프로바이더 매핑에 `.lowerAscii()` 를 적용할 수 있습니다. |
| SAML `google.groups` 클레임 | **최대 400개** (400개 `200`, 401개 `400 invalid_request`) | Entra ID 자체 토큰 한도(SAML 150개 / OIDC 200개) 초과 시 `--extra-attributes-type=azure-ad-groups-id\|mail\|display-name` (MS Graph, 최대 400그룹) 또는 SCIM 2.0 을 사용하세요. |
| IAM Deny v2 그룹 주체 | `principalSet://iam.googleapis.com/locations/global/workforcePools/<POOL>/group/<ID>` 가 `deniedPrincipals` 및 `exceptionPrincipals` 모두 지원 | SAML/OIDC 그룹 클레임 기반 즉시 차단/예외가 동작합니다. 단, Cloud Audit Logs 에는 개별 `principalSubject` 만 남고 그룹 목록은 기록되지 않으므로, **사용량 합산·개인/공유 한도 계산**에는 그룹 멤버 목록이 필요합니다. |
| WIF SCIM 2.0 (`iamscim.googleapis.com`) | **Gemini Enterprise 및 Looker 전용** (Gemini Platform IAM 평가에는 미적용), 풀당 **1개 테넌트**, 테넌트당 **최대 2개 토큰**, `baseUri` 에 `?aadOptscim062020` 쿼리 포함 | `GET /Groups/{id}` (심지어 `?attributes=members` 포함)에서 `members` 배열이 반환되지 않고 `filter=members eq "<id>"` 도 `400 invalidFilter` 입니다. 따라서 `iamscim.googleapis.com` 은 Entra → GCP 단방향 프로비저닝·Gemini Enterprise ACL 용도로만 사용하고, **한도 그룹 멤버 동기화에는 사용하지 마세요.** |
| Web SSO 흐름 | OIDC Authorization Code (`POST /token` + `GET /userinfo` 병합) 및 SAML 2.0 HTTP-POST (`InResponseTo`) 모두 `auth.cloud.google` → `console.cloud.google` 로그인 검증 완료 | `https://auth.cloud.google/signin-callback/locations/global/workforcePools/<POOL>/providers/<PROVIDER>` 를 Entra 앱의 Redirect URI / Reply URL (ACS)로 정확히 등록하세요. |
| `%2F` 차단 프록시/WAF | 모든 `{email}` 경로에서 `by-subject?subject=<principal>` (쓰기는 JSON 본문 `"subject"` 포함) 지원 | Workforce URI 의 슬래시가 프록시에서 거부되는 환경에서도 안전하게 호출할 수 있습니다. |
| Entra ID UPN 생성 경계 | 로컬 파트 최대 **64자** (64자 `201`, 65자 `400`), 동일 테넌트 내 대소문자 중복 UPN 거부 (`400 Request_BadRequest`) | 실제 Entra ID 테넌트 안에서 혼합 대소문자 UPN은 원형 저장되며, 동일 테넌트 내 대소문자 충돌 쌍은 생성되지 않습니다(단, 다중 IdP/B2B/마이그레이션 환경 대비 Caps API·Control Plane은 충돌 쌍까지 안전하게 분리합니다). |
| `AZURE_AD_GROUPS_ID` 필터 & 복제 지연 | `securityEnabled=true` 그룹만 조회; 중첩 그룹 멤버 추가 직후 `transitiveMembers` 연속 조회가 약 5~15초간 복제본에 따라 흔들릴 수 있음 | Microsoft 365 기본 그룹(`securityEnabled=false`)은 `azure-ad-groups-id` 결과에 포함되지 않습니다. 정기 스케줄로 `sync_entra_group.py`를 실행하면 수렴하며, 0명 보호는 기본 fail-closed(`--allow-empty` 미지정)가 담당합니다. |
| 프로바이더 `--display-name` | 최대 **32자** (초과 시 `INVALID_DISPLAY_NAME`) | `create-oidc` / `create-saml` 호출 시 32자 이하로 지정하세요. |

## 2. 권장 프로바이더 구성 예시

### SAML 2.0 (`--vendor-type=entra-id`)

```bash
gcloud iam workforce-pools providers create-saml entra-saml \
  --workforce-pool="YOUR_POOL_ID" \
  --location="global" \
  --vendor-type="entra-id" \
  --display-name="Microsoft Entra ID (SAML)" \
  --idp-metadata-path="entra-federation-metadata.xml" \
  --detailed-audit-logging \
  --attribute-mapping="google.subject=assertion.attributes['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name'][0],google.display_name=assertion.attributes['http://schemas.microsoft.com/identity/claims/displayname'][0],google.groups=assertion.attributes['http://schemas.microsoft.com/ws/2008/06/identity/claims/groups']" \
  --billing-project="YOUR_BILLING_PROJECT"
```

### OIDC (`--vendor-type=entra-id`, 150/200+ 그룹 초과 시 `--extra-attributes-*` 추가)

```bash
gcloud iam workforce-pools providers create-oidc entra-oidc \
  --workforce-pool="YOUR_POOL_ID" \
  --location="global" \
  --vendor-type="entra-id" \
  --display-name="Microsoft Entra ID (OIDC)" \
  --issuer-uri="https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0" \
  --client-id="YOUR_APP_CLIENT_ID" \
  --client-secret-value="YOUR_APP_CLIENT_SECRET" \
  --web-sso-response-type="code" \
  --web-sso-assertion-claims-behavior="merge-user-info-over-id-token-claims" \
  --extra-attributes-type="azure-ad-groups-id" \
  --extra-attributes-client-id="YOUR_APP_CLIENT_ID" \
  --extra-attributes-client-secret-value="YOUR_APP_CLIENT_SECRET" \
  --extra-attributes-issuer-uri="https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0" \
  --detailed-audit-logging \
  --attribute-mapping="google.subject=assertion.preferred_username,google.display_name=assertion.name,google.groups=assertion.groups" \
  --billing-project="YOUR_BILLING_PROJECT"
```

## 3. Entra ID 보안 그룹을 Caps API 그룹과 동기화하기

* **Cloud Identity 를 함께 쓰는 경우**: Entra ID Provisioning(또는 GCDS)으로 Google Group 을 동기화한 뒤 Caps API 그룹의 `google_group` 필드를 연결하면 매시간 자동 동기화됩니다.
* **Cloud Identity 없이 순수 Entra ID + WIF 만 쓰는 경우**: 포함된 [sync_entra_group.py](../scripts/sync_entra_group.py) 를 Cloud Run Job · GitHub Actions · 사내 스케줄러에서 주기적으로 실행해 `PATCH /v1/groups/{id}` 로 푸시하세요.
  * **필요 권한 (최소 권한)**: Entra ID 앱 `GroupMember.Read.All` + `User.Read.All` (읽기 전용, 관리자 동의 필요), Caps API 키는 `admin` 이 아닌 **`users:write`** 스코프만 발급.
  * **비밀 전달**: CLI 인자가 아니라 환경 변수 `ENTRA_CLIENT_SECRET`, `CAPS_API_KEY` 로만 전달합니다.
  * **안전장치**: 기본 `--dry-run`, 결과 0명 시 그룹 비움 방지(fail-closed, `--allow-empty` 명시 필요), 5,000명 초과 차단, `login.microsoftonline.com` / `graph.microsoft.com` 호스트 고정 및 리다이렉트 거부, `429 Retry-After` 재시도.

```bash
export ENTRA_CLIENT_SECRET="..."
export CAPS_API_KEY="..."

# 1) 드라이런 (쓰기 없음)
python3 scripts/sync_entra_group.py \
  --tenant-id="YOUR_TENANT_ID" \
  --client-id="YOUR_SYNC_APP_CLIENT_ID" \
  --entra-group-id="YOUR_SECURITY_GROUP_OBJECT_ID" \
  --workforce-pool="YOUR_POOL_ID" \
  --caps-url="https://YOUR_CAPS_API_URL" \
  --caps-group-id="ai-engineering"

# 2) 적용 (프로바이더가 .lowerAscii() 를 쓰면 --lowercase 추가)
python3 scripts/sync_entra_group.py \
  --tenant-id="YOUR_TENANT_ID" \
  --client-id="YOUR_SYNC_APP_CLIENT_ID" \
  --entra-group-id="YOUR_SECURITY_GROUP_OBJECT_ID" \
  --workforce-pool="YOUR_POOL_ID" \
  --caps-url="https://YOUR_CAPS_API_URL" \
  --caps-group-id="ai-engineering" \
  --apply
```

## 4. 실제 Microsoft 365 E5 / Entra ID 테넌트 실환경 검증 결과 (2026-12-28)

`gcp-ai-usage-caps-api` `v1.12.2` 와 `ai-control-plane` `v2.13.3` 를 실제 Microsoft 365 E5 / Entra ID 테넌트와 연결해 추가 검증했으며 **코드 결함 0건(무변경)**으로 통과했습니다.

* **실제 Microsoft Graph `sync_entra_group.py` 검증**: `$top=2` 강제 다중 페이지 `@odata.nextLink` 9페이지(17명, 혼합 대소문자 UPN 원본 보존) 순회 확인; 중첩 보안 그룹 전이 확장(하위 그룹 1건 제외, 비활성 사용자 기본 제외, `--include-disabled` 포함, `--lowercase`, `--subject-field oid`, `mail` 미설정·빈 그룹 fail-closed, `--allow-empty`); `caps:read` 키 `HTTP 403 insufficient_scope` 거부 및 `users:write` 키 `PATCH /v1/groups/{id}` 멱등 교체 확인.
* **205개 보안 그룹 OIDC overage (`>200`) E2E**: 테스트 관리자에 `securityEnabled=true` 보안 그룹 205개를 부여하고 `roles/aiplatform.user` 를 개인이 아닌 **205개 중 1개 그룹에만** 부여한 상태에서 실제 Entra ID OIDC 대화형 로그인(`--extra-attributes-type=azure-ad-groups-id`) 후 `gemini-helium:generateContent` **`HTTP 200` (`1.9s`)** 확인.
* **감사 로그 및 IAM Deny v2**: Cloud Audit Logs `principalSubject` 원문 기록(`principalEmail: null`), 205개 중 2번째 보안 그룹 `principalSet://.../group/<ID>` 대상 IAM Deny v2 **`HTTP 403` (`84.3s`)**, 개별 `principalSubject` `exceptionPrincipals` 추가 후 **`HTTP 200` (`97.0s`)** 복구, 삭제 및 Caps API / Control Plane `identity.py` 파싱·SQL 앵커 정합성 일치 확인.
* **미실행 선택 항목**: 실제 Entra ID 테넌트 측 SAML 2.0 Enterprise Application(XML 연동; GCP SAML 2.0 경로 자체는 127B/400그룹/Web SSO까지 별도 실환경 검증 완료)과 Conditional Access 정책은 선택 확인 항목입니다.
