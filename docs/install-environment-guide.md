# 설치 전 환경 요구사항 및 제약 환경 가이드

이 문서는 GCP AI Usage Caps API 를 **조직 정책·VPC 서비스 제어·권한 분리·사내망 제약이 있는 환경**에 설치하기 전에 확인할 내용을 정리합니다.
설치 스크립트는 아무것도 만들기 전에 사전 점검(preflight)을 실행하고, 막히는 항목마다 **원인·영향·담당자·조치 명령·확인 명령·재실행 명령**을 한국어로 안내합니다(`--lang en` 으로 영어).

> 이 문서의 모든 항목은 소스 코드로 확인한 동작만 적었습니다. 근거 위치를 `파일:함수` 로 표기했습니다.
> 실제 GCP 조직에서의 동작 확인이 아직 필요한 항목은 "라이브 검증 필요"로 표시했습니다(9장).

## 목차

1. [먼저 실행할 것: 읽기 전용 점검](#1-먼저-실행할-것-읽기-전용-점검)
2. [실행 환경 요구사항](#2-실행-환경-요구사항)
3. [필요한 최소 권한](#3-필요한-최소-권한)
4. [조직 정책별 대응](#4-조직-정책별-대응)
5. [VPC 서비스 제어](#5-vpc-서비스-제어)
6. [오프라인 / 사내망 설치 절차](#6-오프라인--사내망-설치-절차)
7. [재실행 · 업그레이드 · 삭제](#7-재실행--업그레이드--삭제)
8. [보안팀 사전 승인용 요약](#8-보안팀-사전-승인용-요약)
9. [지원하지 않는 환경과 실환경 검증](#9-지원하지-않는-환경과-실환경-검증)

## 1. 먼저 실행할 것: 읽기 전용 점검

```bash
bash scripts/install.sh --project HUB_PROJECT [--managed-projects A,B] [설치에 쓸 옵션 그대로] --preflight-only
```

- 아무 리소스도 만들거나 바꾸지 않습니다. 종료 코드: `0` 준비 완료, `1` 경고, `2` 차단(누군가의 조치 필요), `3` 점검 자체를 실행하지 못함.
- 현재 디렉터리에 `install-report-YYYYMMDD-HHMM.md` 가 생깁니다: 차단 항목별 원인·영향·담당자·조치·확인, 담당자별 요청 메일 초안, 재실행 명령.
- 결과 표기

| 표기 | 의미 |
|---|---|
| `[정상]` | 확인했고 문제 없음 |
| `[자동 처리 예정]` | 설치할 때 스크립트가 처리함(아직 아무것도 하지 않았음) |
| `[주의]` | 설치는 되지만 일부 기능이 제한되거나 별도 조치가 필요함 |
| `[차단]` | 이대로는 설치가 실패함. 설치를 시작하지 않음 |
| `[확인 불가]` | 점검 계정의 권한 부족·API 미활성·VPC-SC 로 **조회하지 못함. 통과가 아님.** 리포트의 "확인 불가 항목"에 확인 방법이 나옴 |

- 점검 계정에 아래 읽기 역할이 없으면 해당 항목이 `[확인 불가]` 로 나옵니다: `roles/orgpolicy.policyViewer`(조직 정책), `roles/iam.securityReviewer` 또는 `roles/browser`(IAM 정책·계층), `roles/accesscontextmanager.policyReader`(VPC-SC 경계), `roles/serviceusage.serviceUsageViewer`(API 상태).
- `--spend-caps`, `--billing-account`, `--kms-key`, `--vpc-network`, `--grant-org-roles` 등 설치에 쓸 옵션을 점검에도 **그대로** 주어야 같은 설치를 판정합니다(`scripts/lib/common.sh:preflight_args`).

## 2. 실행 환경 요구사항

| 항목 | 요구사항 | 없거나 맞지 않을 때의 동작 | 근거 |
|---|---|---|---|
| 셸 | bash. 스크립트는 bash 3.2(macOS 기본) 문법 범위로 작성됨(연관 배열·`mapfile` 미사용). **macOS bash 3.2 실기 실행은 검증하지 못함** | — | `scripts/lib/common.sh:load_project_arrays` 주석 |
| gcloud | 필수. 로그인 상태 | 없으면 즉시 중단. 로그인 만료면 사전 점검이 종료 코드 3 → **설치를 시작하지 않고** 로그인 안내 | `scripts/install.sh:check_gcloud_usable`, `common.sh:run_preflight` |
| gcloud 버전 | 도메인 제한 공유(DRS) 환경에서는 `gcloud run deploy --no-invoker-iam-check` 지원 필요(gcloud 릴리스 노트상 496.0.0 에서 추가). 버전 숫자가 아니라 help 텍스트로 지원 여부를 확인 | 미지원이면 배포 전에 중단, `gcloud components update` 안내 | `common.sh:check_gcloud_run_flag` |
| python3 | **3.9 이상**(코드가 `str.removeprefix` 사용). 컨테이너는 3.12, 테스트는 3.13 에서 실행. 3.9~3.11 은 문법 호환만 확인 | 없거나 낮으면 아무것도 만들기 전에 중단 | `common.sh:check_local_env` |
| bq | 설치(`prepare.sh`)에 필수: 데이터세트 생성·접근 권한 부여. 읽기 전용 점검과 `deploy.sh` 단독 실행에는 불필요 | 없으면 아무것도 만들기 전에 중단, 설치 명령 안내 | `common.sh:check_local_env` |
| gsutil | 사용하지 않음(`gcloud storage` 사용) | — | `scripts/deploy.sh` |
| curl | Gemini Platform 추론 요청 로깅 자동 활성화에만 사용 | 없으면 경고 후 수동 명령 출력, 설치는 계속 | `common.sh:enable_vertex_inference_logging` |
| git | `bash <(curl ...)` 방식으로 내려받을 때만 필요. 풀어 둔 디렉터리에서 실행하면 불필요 | 없거나 GitHub 접속 불가면 오프라인 절차 안내 | `scripts/install.sh` |
| Docker | `cloudbuild.allowedWorkerPools` 로 기본 Cloud Build 풀이 금지되고 `--worker-pool`/`--image` 도 없을 때만 필요 | 없으면 아무것도 만들기 전에 중단, 세 가지 대안 안내 | `common.sh:check_build_path` |
| 비대화형(CI) | 지원. 표준 입력이 터미널이 아니면 gcloud 프롬프트를 끔 | — | `common.sh:check_local_env`, `deploy.sh` |
| 서비스 계정 / 사칭 실행 | 지원. 점검은 설치와 같은 gcloud 신원(`--impersonate-service-account`, `CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT`, 서비스 계정 로그인)으로 실행. 서비스 계정이면 API 할당량을 허브 프로젝트로 지정 | — | `preflight.py:make_gcp`, `gcloud_identity_member`, `common.sh:use_hub_quota_project` |
| Cloud Shell | 권장 환경. 체크아웃은 `$HOME`(영구 디스크), 임시 파일은 `/tmp`. 세션이 끊기면 같은 명령을 다시 실행(멱등) | gcloud 설정 디렉터리가 쓰기 불가면 임시 디렉터리로 대체 후 안내 | `scripts/install.sh:check_gcloud_usable` |

입력값 검증(설치 전, `common.sh:finalize_args`): `--project` 에 프로젝트 **번호**를 넣으면 ID 조회 명령과 함께 중단, `--region` 이 리전 이름 형식이 아니면(영역 `asia-northeast3-a`, 멀티리전 `US`, 오타 `asia-northeast-3`) 중단합니다. 형식은 맞지만 존재하지 않는 리전은 사전 점검 `config.region` 이 Cloud Run 리전 목록과 대조해 차단합니다.

## 3. 필요한 최소 권한

Owner 가 아니어도 됩니다. 사전 점검 `iam.deployer.permissions` 가 `testIamPermissions` 로 아래 권한을 확인하고, 부족한 역할별 부여 명령을 출력합니다. 설치 스크립트는 **자기 자신에게 역할을 부여하지 않습니다**(`readiness_iam.py:deployer_permission_check`).

### 3.1 허브 프로젝트 (설치 계정)

| 역할 | 필요한 이유(확인하는 권한) |
|---|---|
| `roles/serviceusage.serviceUsageAdmin` | API 활성화 (`serviceusage.services.enable`) |
| `roles/resourcemanager.projectIamAdmin` | 프로젝트 IAM 바인딩 (`resourcemanager.projects.get/setIamPolicy`) |
| `roles/iam.serviceAccountAdmin` | 서비스 계정 생성·IAM (`iam.serviceAccounts.create/setIamPolicy`) |
| `roles/iam.serviceAccountUser` | Cloud Run 에 서비스 계정 연결 (`iam.serviceAccounts.actAs`) |
| `roles/storage.admin` | 상태·빌드 버킷 |
| `roles/secretmanager.admin` | 부트스트랩 키 비밀 |
| `roles/run.admin` | Cloud Run 서비스·Job |
| `roles/artifactregistry.admin` | 이미지 저장소 |
| `roles/cloudbuild.builds.editor` | 이미지 빌드(`--image` 사용 시 불필요하지만 점검은 요구함) |
| `roles/bigquery.admin` | 데이터세트 |
| `roles/logging.configWriter` | 로그 싱크 |
| `roles/pubsub.admin` | 실시간 토픽·구독 |
| `roles/cloudscheduler.admin` | 스케줄러 작업 |
| (선택) `roles/aiplatform.user`, `roles/iam.roleAdmin` | 추론 요청 로깅 활성화, 커스텀 역할 생성. 없으면 경고 후 해당 단계만 건너뜀 |
| (`--kms-key auto`) `roles/cloudkms.admin` | 키 링·키 생성, 서비스 에이전트에 키 권한 부여 |

근거: `readiness_iam.py:DEPLOYER_HUB`, `DEPLOYER_OPTIONAL`.

### 3.2 관리(스포크) 프로젝트

`roles/serviceusage.serviceUsageAdmin`, `roles/resourcemanager.projectIamAdmin`, `roles/logging.configWriter` (`readiness_iam.py:DEPLOYER_MANAGED`). 스포크를 조회할 수 없으면 `project.exists` 가 차단으로 보고합니다.

### 3.3 조직 수준 (`--grant-org-roles`)

| 상황 | 필요한 것 | 권한이 없을 때 |
|---|---|---|
| IAM Deny 차단, 모델 거버넌스 사용 | 조직에 `resourcemanager.organizations.get/setIamPolicy` (예: `roles/resourcemanager.organizationAdmin`) | `--grant-org-roles` 지정 시 `iam.deployer.org_permissions` 가 **설치 전에 차단**. `--preflight-only` 에서는 비차단으로 조직 권한 보유 여부를 확인해 권한이 확인된 경우에만 추천 명령에 `--grant-org-roles` 를 포함. 조직 권한이 없으면 `--grant-org-roles` 를 빼고 설치한 뒤 출력되는 명령을 조직 관리자에게 전달(설치 마지막에 "BLOCKING IS NOT ACTIVE YET" 안내). 그 전까지 사용량·한도·알림은 동작하고 차단(HTTP 403)만 동작하지 않음 |
| 폴더/조직 스코프 | 추가로 조직 `roles/iam.organizationRoleAdmin`, 폴더 `roles/resourcemanager.folderIamAdmin` | 동일 |
| 조직이 없는 프로젝트(개인 프로젝트) | — | IAM Deny 와 조직 정책 모델 거버넌스를 쓸 수 없음. 설치 스크립트가 `notify_only` 백엔드로 자동 전환(`common.sh:adapt_no_org`) |
| 다른 조직의 스포크 | 그 조직 관리자가 조직 역할 부여 | `project.cross_org` 경고와 그 조직용 명령 출력. `--grant-org-roles` 는 허브 조직에만 부여함 |

### 3.4 결제 계정 (`--spend-caps`)

런타임 서비스 계정에 결제 계정의 `roles/billing.costsManager` 를 부여해야 합니다. 설치 계정에 `billing.accounts.setIamPolicy` 가 없으면 `iam.billing_account.permissions` 경고와 결제 관리자용 명령이 나오고, 나머지 설치는 계속됩니다(지출 한도 기능만 동작하지 않음). 결제 정보가 보이지 않는 환경(MSP/리셀러)은 `project.billing` 경고로 표시됩니다.

## 4. 조직 정책별 대응

"자동"은 설치 스크립트가 옵션을 바꿔 계속 진행한다는 뜻입니다. 근거는 `src/usage_caps_api/services/readiness_orgpolicy.py` 의 해당 함수입니다.

| 제약 | 점검 ID | 동작 | 담당자 / 조치 |
|---|---|---|---|
| `gcp.resourceLocations` | `orgpolicy.gcp.resourceLocations` | 허브 리전(Cloud Run·버킷·비밀·Artifact Registry·KMS)과 BigQuery 위치(멀티리전 `US`/`EU` 포함)를 판정. 불허면 **차단**, 그룹 값을 해석 못 하면 경고 | 설치자: 허용 리전으로 `--region`/`--dataset-location`. 또는 조직 정책 관리자 예외 |
| `iam.allowedPolicyMemberDomains`, `iam.managed.allowedPolicyMembers` (DRS) | `orgpolicy.iam.allowedPolicyMemberDomains` | **자동**: `allUsers` 바인딩 대신 `--no-invoker-iam-check` 로 배포(API 자체 인증은 유지). 타 프로젝트 로그 싱크 writer 부여가 거부되면 예외 필요(라이브 검증 필요) | 경고로 안내 |
| `run.managed.requireInvokerIam` | 동일 접두 | **자동**: `allUsers` invoker 부여로 전환. DRS 와 동시에 걸리면 Google ID 토큰 호출자만 접근 가능(경고) | 필요 시 외부 부하 분산기 + IAP |
| `run.allowedIngress` | `orgpolicy.run.allowedIngress` | **자동**: 허용된 인그레스(`internal-and-cloud-load-balancing`/`internal`)로 배포. 쓸 수 있는 값이 없으면 **차단** | 네트워크팀: 부하 분산기 경유. 조직 정책 관리자: 예외 |
| `run.allowedVPCEgress` | `orgpolicy.run.allowedVPCEgress` | `--vpc-network/--vpc-subnet` 이 있으면 **자동**(`all-traffic`), 없으면 **차단** | 네트워크팀: 서브넷(PGA, 웹훅용 Cloud NAT) 제공 |
| `run.allowedBinaryAuthorizationPolicies` | 동일 접두 | **자동**: 허용된 정책 이름으로 배포. 이미지가 정책을 통과하는지는 사전에 알 수 없음 | 보안팀: 증명 또는 예외 |
| `iam.disableServiceAccountCreation`, `iam.managed.disableServiceAccountCreation` | `orgpolicy.iam.disableServiceAccountCreation` | 필요한 계정(`ai-usage-caps-api`, `ai-usage-caps-enforcer`, 빌드용 `ai-usage-caps-build`)이 없으면 **차단**. 이미 있으면 재사용하므로 문제 없음. 존재 여부를 못 읽으면 확인 불가 | 조직 정책 관리자: 프로젝트 예외. 또는 관리자가 같은 이름으로 미리 생성 |
| `iam.disableServiceAccountKeyCreation` (+관리형) | 동일 접두 | 영향 없음: 서비스 계정 키를 만들지 않음 | — |
| `iam.automaticIamGrantsForDefaultServiceAccounts`, `iam.managed.preventPrivilegedBasicRolesForDefaultServiceAccounts` | 동일 접두 | 영향 없음: 기본 Compute/Cloud Build 서비스 계정을 쓰지 않음(전용 빌드·실행 계정) | — |
| `cloudbuild.disableCreateDefaultServiceAccount`, `cloudbuild.useBuildServiceAccount`, `cloudbuild.useComputeServiceAccount` | 동일 접두 | 영향 없음: 빌드 설정에 전용 서비스 계정을 지정(2024년 이후 프로젝트의 기본 계정 변경과 무관). 라이브 검증 필요 | — |
| `cloudbuild.allowedWorkerPools` | `orgpolicy.cloudbuild.allowedWorkerPools` | **자동**: 로컬 Docker 빌드. Docker 도 없으면 생성 전에 중단 | 설치자: `--worker-pool` 또는 `--image` |
| `storage.uniformBucketLevelAccess`, `storage.publicAccessPrevention` | 동일 접두 | 영향 없음: 버킷을 두 옵션 모두 켜서 생성 | — |
| `gcp.restrictServiceUsage`, `serviceuser.services` | 동일 접두 | 필수 API 가 금지면 **차단**(금지된 API 목록과 예외 정책 YAML 제공), 선택 API 만 금지면 경고 | 조직 정책 관리자 |
| `gcp.restrictNonCmekServices` | 동일 접두 | `--kms-key` 없으면 **차단**. `--kms-key auto` 면 데이터세트·버킷·비밀·저장소·Pub/Sub·Cloud Run·Scheduler 를 CMEK 로 생성. **Cloud Logging 버킷은 만들지 않으므로 대상 아님** | 설치자: `--kms-key auto` |
| `gcp.restrictCmekCryptoKeyProjects` | 동일 접두 | 키 프로젝트가 허용 목록에 없으면 **차단**, 판정 불가면 확인 불가 | 설치자: 허용된 프로젝트의 키. 조직 정책 관리자: 허용 목록 추가 |
| `compute.restrictVpcPeering` | 동일 접두 | VPC-SC 경계 안 허브에서 프라이빗 풀을 자동 생성할 때만 해당 → 경고. 그 외 해당 없음 | 설치자: `--worker-pool`/`--image` |
| Shared VPC | `network.*` | `--vpc-network` 로 지정한 서브넷의 PGA·NAT 를 점검 | 네트워크팀 |
| `compute.vmExternalIpAccess` | 없음 | 해당 없음: VM 을 만들지 않음 | — |
| `essentialcontacts.allowedContactDomains` | 없음 | 해당 없음: 필수 연락처를 만들지 않음 | — |
| 커스텀 제약 | `orgpolicy.customConstraints` | 제품이 만드는 리소스 유형을 겨냥한 제약을 경고로 나열. **조건(CEL)은 사전에 평가할 수 없음.** 설치 중 거부되면 리포트가 제약 이름과 조회 명령을 제시(`custom_constraint_denied`) | 조직 정책 관리자 |
| 그 밖의 제약으로 인한 거부 | — | 설치 중 오류 문구에서 제약 이름을 추출해 `org_policy_denied` 로 분류 | 조직 정책 관리자 |

## 5. VPC 서비스 제어

근거: `src/usage_caps_api/services/readiness_network.py`.

| 상황 | 점검 ID | 동작 |
|---|---|---|
| 허브가 경계 밖 | `vpcsc.perimeter` | 통과 |
| 허브가 경계 안, 설치 PC 가 경계 밖 | `vpcsc.caller_access` | **차단**: 액세스 수준 또는 인그레스 규칙 YAML 제공. 아무것도 만들지 않음 |
| 허브가 경계 안 | `vpcsc.perimeter` | **자동**: Cloud Build 프라이빗 풀과 Private Google Access VPC 이그레스 구성(`common.sh:ensure_vpcsc_worker_pool`, `ensure_vpcsc_run_subnet`) |
| 허브와 스포크가 다른 경계 | `vpcsc.cross_project` | **차단**: 런타임 계정·로그 싱크 writer 용 인그레스/이그레스 규칙 YAML 제공 |
| 드라이런 경계 | `vpcsc.dry_run` | 정보: 지금은 기록만, 강제되면 차단됨을 안내 |
| 조직 수준 API 호출(폴더/조직 탐색 등) | `vpcsc.hub_org_egress` | 경고와 이그레스 규칙 |
| 경계 정책을 읽을 권한 없음 | `vpcsc.perimeter` | 확인 불가(통과 아님) |

## 6. 오프라인 / 사내망 설치 절차

설치 PC 에서 GitHub 에 접속할 수 없거나 `curl | bash` 가 금지된 환경용입니다.

1. 인터넷이 되는 PC 에서 릴리스 태그를 받아 묶음을 만듭니다.

   ```bash
   git clone --depth 1 --branch <릴리스 태그> https://github.com/ldu1225/gcp-ai-usage-caps-api.git
   cd gcp-ai-usage-caps-api
   bash scripts/package_release.sh          # dist/gcp-ai-usage-caps-api-<버전>.tar.gz, dist/SHA256SUMS
   ```

2. 두 파일을 승인된 경로로 설치 PC 에 옮기고 검증합니다.

   ```bash
   sha256sum -c SHA256SUMS                  # macOS: shasum -a 256 -c SHA256SUMS
   tar -xzf gcp-ai-usage-caps-api-<버전>.tar.gz
   ```

3. 풀린 디렉터리에서 실행합니다(git, curl 불필요. 내려받기를 하지 않음).

   ```bash
   cd gcp-ai-usage-caps-api-<버전>
   bash scripts/install.sh --project HUB_PROJECT --preflight-only
   bash scripts/install.sh --project HUB_PROJECT ...
   ```

주의할 점

- 체크섬은 **묶음을 만든 사람이 계산한 값**입니다. GitHub 릴리스에 서명된 체크섬을 게시하는 절차는 이 저장소에 없습니다. 출처 검증이 필요하면 1단계에서 태그 커밋 해시를 따로 확인해 두세요(`package_release.sh` 가 커밋 해시를 출력합니다).
- 설치 PC 는 여전히 Google Cloud API(`*.googleapis.com`)에 접속할 수 있어야 합니다. 프록시는 gcloud 의 프록시 설정을 따릅니다.
- 컨테이너 이미지는 Cloud Build(또는 로컬 Docker)가 python 기본 이미지와 PyPI 패키지를 내려받아 빌드합니다. 빌드 환경에서 외부 접속이 불가하면 다른 곳에서 빌드해 Artifact Registry 에 올린 뒤 `--image` 로 지정하세요.

## 7. 재실행 · 업그레이드 · 삭제

| 상황 | 동작 | 근거 |
|---|---|---|
| 중간 실패 후 재실행 | 멱등(describe → create/update). 신규 활성화 API 전파 지연(`SERVICE_DISABLED`) 시 자동 백오프 재시도(최대 4회). 리포트가 어느 단계까지 만들었는지와 재실행 명령을 제시 | `common.sh:_run_retry_exec`, `install_guide.py:progress_of` |
| 동일 커밋 재실행 시 이미지 재사용 | 깨끗한 git 체크아웃의 `<버전>-<short-sha>` 이미지가 Artifact Registry 에 이미 있으면 재빌드를 생략하고 기존 이미지를 재사용(`--rebuild` 또는 `FORCE_REBUILD=1` 로 강제 재빌드) | `common.sh:git_clean_short_sha`, `deploy.sh` |
| 옵션을 빼고 재실행 | 실행 중인 서비스의 설정(관리 프로젝트, 모드, 지출 한도, 시간대, VPC 이그레스 등)을 유지. 신규 설치 또는 기존 서비스에 `WORKSPACE_TIMEZONE` 이 비어 있으면 `--region` 기준 기본 시간대(`asia-northeast3` -> `Asia/Seoul` 등)를 API 서비스와 Enforcer Job 에 자동 적용(명시적 `--timezone` 은 항상 우선) | `common.sh:inherit_service_settings`, `common.sh:default_timezone_for_region`, `deploy.sh` |
| 다른 리전에 이미 배포됨 | **중단**: 같은 리전 재실행, 이전(teardown 후 재설치), 강제(`CAPS_API_ALLOW_SECOND_REGION=1`) 중 선택 안내 | `common.sh:check_existing_deployment` |
| 다운그레이드 | 경고 후 진행(롤백은 정당한 작업). 실행 중 버전과 설치 버전을 표시 | 동일 |
| 수동으로 바꾼 환경변수 | 스크립트가 아는 설정만 유지하고 **나머지는 덮어씀**(`--set-env-vars`) | `common.sh:inherit_service_settings` 주석 |
| 수동으로 바꾼 IAM | 스크립트가 부여하는 역할만 다시 추가. 수동으로 추가한 바인딩은 건드리지 않고, 수동으로 회수한 역할은 다시 부여됨 | `deploy.sh` |
| 두 관리자가 동시에 실행 | **잠금 없음. 지원하지 않음** | — |

삭제(`scripts/teardown.sh`)

```bash
bash scripts/teardown.sh --project HUB_PROJECT [--managed-projects A,B] [--keep-log-sinks] \
  [--delete-data] [--delete-iam] [--delete-all] [--dry-run] [-y|--yes]
```

- 터미널에서는 프로젝트 ID 를 입력해야 진행합니다. `-y`/`--yes` 로 건너뜁니다(AI Control Plane teardown 과 같은 플래그). 터미널이 아닌 실행(CI·파이프)은 기본값(`CAPS_API_TEARDOWN_REQUIRE_YES=1`)에 따라 `--yes` 없이 중단(exit 1)합니다(임시 기존 자동화 호환이 필요하면 `CAPS_API_TEARDOWN_REQUIRE_YES=0`).
- **기본으로 지우는 것**: Scheduler 작업 2개, Pub/Sub 구독·토픽, Cloud Run 서비스·Job, 실시간 로그 싱크, (`--keep-log-sinks` 가 없으면) BigQuery 로그 싱크, VPC-SC 용 프라이빗 풀과 네트워크.
- **선택 삭제 플래그**:
  - `--delete-data`: GCS 상태·빌드 버킷, Artifact Registry(`ai-usage-caps`), Caps API가 생성한 BigQuery 데이터세트(설명 표식으로 소유권이 확인되고 `--reuse-dataset` 미사용 시에만), 부트스트랩 비밀을 함께 삭제합니다.
  - `--delete-iam`: 서비스 계정 삭제 **전에** 프로젝트·폴더·조직·결제·리소스 IAM 바인딩을 모두 먼저 회수하며(하나라도 조회·회수에 실패하면 `deleted:serviceAccount:` 툼스톤 방지를 위해 해당 서비스 계정을 삭제하지 않음), Caps 관리 deny-overflow 태그 키·값·바인딩, Caps IAM Deny 정책, 커스텀 역할을 정리합니다. **멀티 허브 fail-closed 가드**: 조직 IAM 정책이나 공유 TagKey 정책을 읽을 수 없거나 다른 허브의 바인딩이 남아 있으면 공유 조직 TagKey·커스텀 역할·조직 Deny 정책을 보존합니다.
  - `--delete-all`: `--delete-data`와 `--delete-iam`을 모두 포함합니다.
- **기본으로 남기는 것**: BigQuery 데이터세트, 상태·빌드 버킷, 서비스 계정 3개, 프로젝트·폴더·조직 수준 IAM 바인딩, 부트스트랩 비밀, 이미지 저장소, 커스텀 역할, IAM Deny 정책(차단 중인 사용자는 풀리지 않음), 감사 로그 설정, 추론 요청 로깅, CMEK 키, Cloud Billing 예산. 실행이 끝나면 각각의 삭제 명령(조직 수준 바인딩 회수 명령 포함)을 출력합니다.

## 8. 보안팀 사전 승인용 요약

| 항목 | 내용 |
|---|---|
| 만드는 리소스(허브) | Cloud Run 서비스 1, Cloud Run Job 1, GCS 버킷 2(상태·빌드), Secret Manager 비밀 1, Artifact Registry 저장소 1, 서비스 계정 3, Pub/Sub 토픽·구독, Cloud Scheduler 작업 2, BigQuery 데이터세트 1, 로그 싱크, 커스텀 역할(권한 1개짜리 읽기 역할) |
| 만드는 리소스(스포크) | 로그 싱크 2, 런타임·집행 계정 읽기 역할 바인딩, 커스텀 역할 |
| 바꾸는 설정 | Gemini Platform 데이터 액세스 감사 로그(auditConfigs 병합, 기존 설정 유지), 추론 요청 메타데이터 로깅(프롬프트·응답 본문은 기록하지 않음) |
| 네트워크 노출 | Cloud Run 공개 엔드포인트(인그레스 정책에 맞춰 자동 조정). 모든 호출은 API 키 또는 Google OIDC 토큰으로 인증 |
| 서비스 계정 키 | 만들지 않음 |
| 버킷 | 균일 버킷 수준 액세스, 공개 액세스 방지 |
| 암호화 | 기본 Google 관리 키. `--kms-key` 로 CMEK |
| 조직 수준 권한 | `--grant-org-roles` 를 줄 때만: 집행 계정 `roles/iam.denyAdmin`, 런타임 계정 `roles/iam.denyReviewer`·`roles/orgpolicy.policyAdmin` |
| 사전 점검 | 읽기 전용. Google Cloud REST API 조회만 수행 |
| 외부 접속 | 설치 PC → GitHub(오프라인 절차로 대체 가능), `*.googleapis.com`. 빌드 → 컨테이너 레지스트리·PyPI(`--image` 로 대체 가능) |
| 제거 | `scripts/teardown.sh`. 데이터와 IAM 은 남기고 삭제 명령을 출력 |

## 9. 지원하지 않는 환경과 실환경 검증

### 지원하지 않거나 사전에 감지하지 못하는 것

| 환경 / 조건 | 상태 |
|---|---|
| 두 관리자의 동시 설치 | 지원하지 않음(잠금 없음) |
| 도메인 범위 프로젝트 ID(`example.com:proj`)를 허브로 사용 | 지원하지 않음(설치 전 중단) |
| 커스텀 조직 정책 제약의 조건(CEL) 사전 평가 | 불가. 대상 리소스 유형만 경고하고, 실제 거부는 설치 중에 분류 |
| 할당량 부족(Cloud Run·Cloud Build·Artifact Registry) 사전 감지 | 하지 않음. 설치 중 `quota_exceeded` 로 분류해 안내 |
| 프로젝트 결제 계정이 정지(연결은 되어 있음)된 상태의 사전 구분 | `billingEnabled` 값만 확인. 정지 상태는 설치 중 오류를 `billing_disabled` 로 분류 |
| Cloud Logging 버킷의 리전·CMEK 제한 | 제품이 로그 버킷을 만들지 않으므로 점검하지 않음. 기존 `_Default` 버킷 설정에 따름 |
| Binary Authorization 정책이 이미지를 허용하는지 | 사전 확인 불가 |
| Cloud Build 가 외부 레지스트리·PyPI 에 접속할 수 없는 환경에서의 자동 빌드 | 지원하지 않음. `--image` 로 미리 빌드한 이미지 지정 |
| python3 3.8 이하, bq 없는 환경에서의 설치 | 지원하지 않음(설치 전 중단) |
| `VERTEX_LOGGING_ENDPOINT` 임의 호스트 | 지원하지 않음(`https://[REGION-]aiplatform[-PSC.p].googleapis.com[:443]/v1beta1` 만 허용) |
| macOS bash 3.2, python 3.9~3.11 | 코드상 호환이지만 실기 검증하지 않음 |

### 실환경 검증

2026-12-18 임시 조직 프로젝트(검증 후 전부 삭제)에서 사전 점검과 실제 설치·재실행·삭제를 대조했습니다.

| 시나리오 | 사전 점검 판정 | 실제 설치 결과 | 비고 |
|---|---|---|---|
| 기본 환경(DRS 활성) | 설치 가능(DRS 자동 대응) | 성공(재실행 포함) | `--no-invoker-iam-check` 적용, 동일 프로젝트 로그 싱크 작성자 WRITER 부여 성공 |
| `gcp.resourceLocations` (`in:asia-northeast3-locations`) | 허용 밖 리전(`us-central1`) 및 `US` 데이터세트 차단(exit 2) | 강행 시 실패, `asia-northeast3` 설치 성공 | 허용 밖 위치 대체 없음 |
| `iam.disableServiceAccountCreation` | 계정 부재 시 차단(exit 2) | 강행 시 실패; 방법 A 예외 적용 후 설치 성공 | 강제 중에는 프로젝트 소유자도 생성 불가 확인(안내 문구 반영) |
| `gcp.restrictServiceUsage` (`run.googleapis.com` 금지) | 차단(exit 2) | 강행 시 실패; 방법 A(`allowAll: true`) 예외 적용 후 부분 실패 재실행 성공 | 금지 목록 정책에 `allowedValues` 적용 시 타 API 차단 결함 실증·수정, 멱등 재실행 확인 |
| `run.allowedIngress` (`internal` 전용) | 경고(자동 `--ingress=internal` 대응) | 성공(`run.googleapis.com/ingress: internal` 확인) | 외부 접근 404 및 VPC 내부 호출 안내 출력 |
| `gcp.restrictNonCmekServices` (CMEK 강제) | `--kms-key` 없이 차단(exit 2); `--kms-key auto` 지정 시 경고로 전환 | `--kms-key` 없이 강행 시 버킷 생성 `HTTPError 412` 실패 | |
| 결제 계정 미연결 | 차단(exit 2, 활성 결제 계정 ID 자동 탐지·명령 제시) | 설치 시작 전 중단; 강행 시 버킷 생성 `HTTPError 403` 실패; 안내된 `gcloud billing projects link` 실행 후 통과 | |
| 없는 리전(`asia-northeast9`) | Run API 활성 시 즉시 차단(exit 2); 새 프로젝트는 `[확인 불가]` 후 `confirm_region_live` 가 API 활성화 직후 최대 90초 재확인해 차단 | 데이터세트 등 리전 리소스 0개 생성 상태에서 `region_invalid` 중단 | |
| 최소 권한 SA 사칭 + `--grant-org-roles` | 조직 IAM 권한 부족 차단(exit 2, 담당자 조직 관리자, `--grant-org-roles` 제외 재실행 명령 제시) | `--grant-org-roles` 제외 설치 성공 | |
| 새 프로젝트 가상 터미널(PTY, 무입력) | 프롬프트 대기 0건, 미활성 API 리소스 `info`(거짓 `[확인 불가]`/`[주의]` 제거) | 전체 설치 성공 | |
| `teardown.sh` 비대화형 동작 | 기본(`CAPS_API_TEARDOWN_REQUIRE_YES=1`)은 `--yes` 없이 중단(exit 1); `--yes` 또는 `CAPS_API_TEARDOWN_REQUIRE_YES=0` 지정 시 진행(exit 0) | 일치 | |

실환경 검증이 남은 항목(조직 수준 경계·싱크 생성이 필요하거나 별도 환경이 필요한 항목): VPC Service Controls 경계·교차 경계·dry-run 경계, 조직 집계 싱크 중복, Shared VPC 서브넷, 타 조직 스포크, 커스텀 제약 CEL 거부 문구, 결제 계정 `testIamPermissions`(`--spend-caps`), macOS bash 3.2 실기 검증.
