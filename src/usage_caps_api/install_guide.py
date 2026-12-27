#!/usr/bin/env python3
"""Install result report and administrator hand-off guide (설치 결과 리포트 + 관리자 핸드오프 가이드).

The installer shell scripts record what happened while they run (scripts/lib/guide.sh writes events to a state
directory): what they handled automatically, warnings, blockers found by the preflight, the step they reached and the
error that stopped them. When the run ends - successfully, on a blocker or on any error - this module turns those
events into one report for the person who ran the installer:

  * status (완료 / 완료(경고 n) / 중단(조치 필요 n)) and what was handled automatically,
  * every blocker with its cause, impact, owner, exact remediation (values filled in), how to verify and how to re-run,
  * request mail drafts grouped by owner (organization policy admin, VPC-SC admin, project owner, billing admin, ...),
  * the re-run command with the original arguments (secret values masked),
  * how far the run got (nothing created / created up to step N; teardown command).

Every stop is classified into one small catalog (CATALOG below). Stdlib only (Cloud Shell python3); the same file is
used by the AI Control Plane and the Caps API installers (PRODUCTS).

    python3 install_guide.py report --state DIR --exit-code N [--format md|json] [--lang ko|en] [--out-dir DIR]
    python3 install_guide.py classify < text          # prints the catalog id (tests / support)
    python3 install_guide.py ingest-preflight --state DIR --json FILE   # Caps preflight report -> events
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shlex
import sys

SCHEMA = "install-guide/v1"

PRODUCTS = {
    "acp": {
        "name": "AI Control Plane",
        "install_url": "https://github.com/ldu1225/ai-control-plane/raw/main/scripts/install.sh",
        "teardown": "scripts/teardown.sh --project {project}",
        "install_dir": "~/ai-control-plane",
    },
    "caps": {
        "name": "GCP AI Usage Caps API",
        "install_url": "https://github.com/ldu1225/gcp-ai-usage-caps-api/raw/{ref}/scripts/install.sh",
        "teardown": "cd ~/gcp-ai-usage-caps-api && scripts/teardown.sh --project {project}{managed_flag}",
        "install_dir": "~/gcp-ai-usage-caps-api",
    },
}

OWNERS = {
    # key: (ko, en, mail greeting ko)
    "installer": ("설치자", "Installer"),
    "project_owner": ("프로젝트 소유자", "Project owner"),
    "org_policy_admin": ("조직 정책 관리자", "Organization policy administrator"),
    "security_vpcsc": ("보안(VPC-SC) 담당", "Security (VPC Service Controls) administrator"),
    "network": ("네트워크 담당", "Network administrator"),
    "billing_admin": ("결제 관리자", "Billing administrator"),
    "org_admin": ("조직 관리자", "Organization administrator"),
}
OWNER_ORDER = ["org_admin", "org_policy_admin", "security_vpcsc", "network", "billing_admin", "project_owner", "installer"]

# ------------------------------------------------------------------------------------------------------ catalog
# Each entry: title/cause/impact (ko, en), owner, actions and verify (templates; {name} is filled from the block
# parameters, then from the run context; unknown names become <NAME>). "product" holds per-product overrides.
CATALOG = {
    "resource_location_denied": {
        "title": ("리소스 위치 제한(gcp.resourceLocations)", "Resource location restricted (gcp.resourceLocations)"),
        "cause": ("조직 정책이 '{region}' 리전(또는 BigQuery 위치 '{dataset_location}')에 리소스 생성을 허용하지 않습니다.{allowed_hint}",
                  "An organization policy does not allow resources in region '{region}' (or BigQuery location "
                  "'{dataset_location}').{allowed_hint}"),
        "impact": ("Cloud Run·버킷·Secret Manager·BigQuery 를 만들 수 없어 설치가 시작되지 않습니다.",
                   "Cloud Run, buckets, secrets and the BigQuery dataset cannot be created."),
        "owner": "org_policy_admin",
        "actions": [
            "# 방법 A (설치자, 권장): 허용된 리전으로 다시 실행 - 재실행 명령의 --region 값만 바꾸세요 (예: --region {suggest_region})",
            "# 방법 B (조직 정책 관리자): 이 프로젝트만 '{region}' 허용 예외 추가",
            "cat > location-exception.yaml <<'YAML'\nname: projects/{project}/policies/gcp.resourceLocations\nspec:\n"
            "  inheritFromParent: true\n  rules:\n  - values:\n      allowedValues:\n      - in:{region}-locations\nYAML\n"
            "gcloud org-policies set-policy location-exception.yaml",
        ],
        "verify": ["gcloud org-policies describe gcp.resourceLocations --project {project} --effective"],
    },
    "cmek_required": {
        "title": ("CMEK 필수 정책(gcp.restrictNonCmekServices)", "CMEK required (gcp.restrictNonCmekServices)"),
        "cause": ("조직 정책이 {services} 리소스를 고객 관리 암호화 키(CMEK) 없이 만들지 못하게 합니다.",
                  "An organization policy forbids creating {services} resources without a customer-managed key."),
        "impact": ("버킷·데이터세트·비밀·이미지 저장소를 만들 수 없어 설치가 중단됩니다.",
                   "Buckets, datasets, secrets and the image repository cannot be created."),
        "owner": "org_policy_admin",
        "actions": [
            "# 이 설치 스크립트는 CMEK 를 지원하지 않습니다. 이 프로젝트만 예외를 요청하세요.",
            "cat > cmek-exception.yaml <<'YAML'\nname: projects/{project}/policies/gcp.restrictNonCmekServices\nspec:\n"
            "  rules:\n  - allowAll: true\nYAML\ngcloud org-policies set-policy cmek-exception.yaml",
        ],
        "verify": ["gcloud org-policies describe gcp.restrictNonCmekServices --project {project} --effective"],
        "product": {
            "caps": {
                "owner": "installer",
                "actions": [
                    "# 설치자: CMEK 키를 자동으로 만들고 연결하도록 --kms-key auto 를 붙여 다시 실행 (Cloud KMS 권한 필요)",
                    "# 또는 기존 키 사용: --kms-key projects/P/locations/{region}/keyRings/R/cryptoKeys/K",
                    "# CMEK 를 쓸 수 없다면 조직 정책 관리자에게 이 프로젝트만 예외 요청:",
                    "cat > cmek-exception.yaml <<'YAML'\nname: projects/{project}/policies/gcp.restrictNonCmekServices\n"
                    "spec:\n  rules:\n  - allowAll: true\nYAML\ngcloud org-policies set-policy cmek-exception.yaml",
                ],
                "rerun_extra": ["--kms-key", "auto"],
            },
        },
    },
    "ingress_internal_only": {
        "title": ("Cloud Run 외부 접속 금지(run.allowedIngress)", "Cloud Run external ingress denied (run.allowedIngress)"),
        "cause": ("조직 정책이 Cloud Run 외부 접속(ingress=all)을 금지합니다 (허용: {allowed}).",
                  "An organization policy forbids Cloud Run ingress=all (allowed: {allowed})."),
        "impact": ("브라우저/외부 클라이언트가 서비스에 접속할 수 없습니다.", "Browsers and clients cannot reach the service."),
        "owner": "org_policy_admin",
        "actions": [
            "# 방법 A (조직 정책 관리자): 이 프로젝트만 ingress=all 허용 예외",
            "cat > ingress-exception.yaml <<'YAML'\nname: projects/{project}/policies/run.allowedIngress\nspec:\n"
            "  inheritFromParent: true\n  rules:\n  - values:\n      allowedValues:\n      - all\nYAML\n"
            "gcloud org-policies set-policy ingress-exception.yaml",
            "# 방법 B (네트워크 담당): 외부 HTTPS 부하 분산기 + IAP 뒤에 배치 (internal-and-cloud-load-balancing)",
        ],
        "verify": ["gcloud org-policies describe run.allowedIngress --project {project} --effective"],
    },
    "vpc_egress_subnet": {
        "title": ("VPC 경유 송신 필수(run.allowedVPCEgress)", "VPC egress required (run.allowedVPCEgress)"),
        "cause": ("조직 정책이 Cloud Run 의 모든 송신을 VPC 로 보내도록 요구하는데 서브넷이 지정되지 않았습니다.",
                  "An organization policy requires all Cloud Run egress through a VPC, but no subnet was given."),
        "impact": ("Cloud Run 배포가 거부됩니다.", "The Cloud Run deployment is rejected."),
        "owner": "network",
        "actions": [
            "# 네트워크 담당: {region} 리전 서브넷을 정하고 비공개 Google 액세스(PGA)를 켜 주세요",
            "gcloud compute networks subnets update <SUBNET> --region {region} --project <NETWORK_PROJECT> "
            "--enable-private-ip-google-access",
            "# Shared VPC 라면 Cloud Run 서비스 에이전트에 서브넷 사용 권한 부여",
            "gcloud compute networks subnets add-iam-policy-binding <SUBNET> --region {region} --project <NETWORK_PROJECT> "
            "--member serviceAccount:service-{project_number}@serverless-robot-prod.iam.gserviceaccount.com "
            "--role roles/compute.networkUser",
            "# 설치자: 받은 값으로 다시 실행 --vpc-network <NETWORK> --vpc-subnet <SUBNET>",
        ],
        "verify": ["gcloud compute networks subnets describe <SUBNET> --region {region} --project <NETWORK_PROJECT> "
                   "--format='value(privateIpGoogleAccess)'"],
        "rerun_extra": ["--vpc-network", "<NETWORK>", "--vpc-subnet", "<SUBNET>"],
    },
    "required_api_denied": {
        "title": ("필수 API 사용 금지(조직 정책)", "Required APIs denied by an organization policy"),
        "cause": ("조직 정책 '{constraint_short}' 이(가) 필수 API 사용을 금지합니다: {apis}",
                  "The organization policy '{constraint_short}' denies required APIs: {apis}"),
        "impact": ("해당 API 없이 설치할 수 없습니다.", "The product cannot be installed without these APIs."),
        "owner": "org_policy_admin",
        "actions": [
            "# 방법 A (조직 정책이 금지 목록(deniedValues)이거나 이 프로젝트 전체 예외, 권장):",
            "cat > services-exception.yaml <<'YAML'\nname: projects/{project}/policies/{constraint_short}\nspec:\n"
            "  rules:\n  - allowAll: true\nYAML\n"
            "gcloud org-policies set-policy services-exception.yaml",
            "# 방법 B (상위 조직이 허용 목록(allowedValues) 방식일 때만 — 기존 허용 목록 상속 + 아래 API 추가. "
            "주의(실환경 확인): 금지 목록 정책에 쓰면 아래 API 외 모든 API 가 차단됩니다):",
            "cat > services-exception.yaml <<'YAML'\nname: projects/{project}/policies/{constraint_short}\nspec:\n"
            "  inheritFromParent: true\n  rules:\n  - values:\n      allowedValues:\n{apis_yaml}\nYAML\n"
            "gcloud org-policies set-policy services-exception.yaml",
        ],
        "verify": ["gcloud org-policies describe {constraint_short} --project {project} --effective"],
    },
    "sa_creation_disabled": {
        "title": ("서비스 계정 생성 금지(iam.disableServiceAccountCreation)",
                  "Service account creation disabled (iam.disableServiceAccountCreation)"),
        "cause": ("조직 정책이 '{project}' 에서 서비스 계정 생성을 금지하는데, 설치에 필요한 서비스 계정이 아직 없습니다: "
                  "{service_accounts}",
                  "An organization policy forbids creating service accounts in '{project}', and the service accounts "
                  "the install needs do not exist yet: {service_accounts}"),
        "impact": ("설치 2단계(서비스 계정 생성)에서 실패합니다. 사전 점검이 미리 멈췄으므로 아무것도 만들지 않았습니다.",
                   "The install would fail when it creates its service accounts; nothing was created."),
        "owner": "org_policy_admin",
        "actions": [
            "# 방법 A (조직 정책 관리자): 이 프로젝트만 예외 처리(설치 후 다시 강제 가능 - 재실행/업그레이드는 기존 계정을 재사용)",
            "cat > sa-exception.yaml <<'YAML'\nname: projects/{project}/policies/iam.disableServiceAccountCreation\nspec:\n"
            "  rules:\n  - enforce: false\nYAML\ngcloud org-policies set-policy sa-exception.yaml",
            "# 방법 B: 같은 이름의 계정이 이미 있으면 설치 스크립트가 그대로 사용합니다. 주의(실환경 확인): 정책이 강제된 동안에는 "
            "프로젝트 소유자도 계정을 만들 수 없습니다. 방법 A 의 예외 기간(또는 태그 조건 예외)에만 아래 명령이 성공합니다",
            "{sa_create_commands}",
        ],
        "verify": ["gcloud iam service-accounts list --project {project} --format='value(email)' | grep ai-usage-caps"],
    },
    "cmek_key_project_denied": {
        "title": ("CMEK 키 프로젝트 제한(gcp.restrictCmekCryptoKeyProjects)",
                  "CMEK key project restricted (gcp.restrictCmekCryptoKeyProjects)"),
        "cause": ("조직 정책이 CMEK 키를 특정 프로젝트/폴더의 키로만 제한하는데(허용: {allowed}), 지정한 키의 프로젝트 "
                  "'{key_project}' 가 허용 목록에 없습니다.",
                  "An organization policy only allows CMEK keys from specific projects/folders (allowed: {allowed}); "
                  "the key project '{key_project}' is not among them."),
        "impact": ("이 키로 암호화한 데이터세트·버킷·비밀·저장소·Cloud Run 을 만들 수 없습니다.",
                   "Resources encrypted with this key cannot be created."),
        "owner": "org_policy_admin",
        "actions": [
            "# 방법 A (설치자): 허용된 키 프로젝트의 키로 다시 실행 --kms-key projects/<허용된 프로젝트>/locations/{region}/keyRings/<R>/cryptoKeys/<K>",
            "# 방법 B (조직 정책 관리자): 허용 목록에 under:projects/{key_project} 추가",
            "gcloud org-policies describe gcp.restrictCmekCryptoKeyProjects --project {project} --effective",
        ],
        "verify": ["gcloud org-policies describe gcp.restrictCmekCryptoKeyProjects --project {project} --effective"],
    },
    "vpc_peering_restricted": {
        "title": ("VPC 피어링 제한(compute.restrictVpcPeering)", "VPC peering restricted (compute.restrictVpcPeering)"),
        "cause": ("VPC-SC 경계 안 허브에서는 설치 스크립트가 Cloud Build 프라이빗 풀용 VPC 피어링(Service Networking)을 "
                  "만드는데, 조직 정책이 VPC 피어링을 제한합니다(허용: {allowed}).",
                  "Inside a VPC-SC perimeter the installer creates a Service Networking peering for a Cloud Build "
                  "private pool, but an organization policy restricts VPC peering (allowed: {allowed})."),
        "impact": ("프라이빗 풀을 만들지 못해 컨테이너 이미지 빌드 단계에서 실패할 수 있습니다.",
                   "The private pool cannot be created, so the image build can fail."),
        "owner": "org_policy_admin",
        "actions": [
            "# 방법 A (설치자): 이미 있는 프라이빗 풀 사용 --worker-pool projects/<P>/locations/{region}/workerPools/<POOL>",
            "# 방법 B (설치자): 다른 곳에서 빌드한 이미지 사용 --image {region}-docker.pkg.dev/<P>/<REPO>/<IMAGE>:<TAG>",
            "# 방법 C (조직 정책 관리자): 이 프로젝트의 Service Networking 피어링을 허용하는 예외",
            "gcloud org-policies describe compute.restrictVpcPeering --project {project} --effective",
        ],
        "verify": ["gcloud org-policies describe compute.restrictVpcPeering --project {project} --effective"],
    },
    "custom_constraint_denied": {
        "title": ("커스텀 조직 정책 제약 위반", "Denied by a custom organization policy constraint"),
        "cause": ("조직이 만든 커스텀 제약 '{constraint_short}' 의 조건에 걸려 리소스 생성/변경이 거부되었습니다.",
                  "A resource was refused by the organization's custom constraint '{constraint_short}'."),
        "impact": ("해당 리소스를 만들 수 없어 설치가 중단되었습니다. 제약의 조건(CEL)은 조직마다 달라 설치 스크립트가 자동으로 "
                   "맞출 수 없습니다.", "The resource could not be created; the installer cannot adapt to custom CEL "
                                        "conditions."),
        "owner": "org_policy_admin",
        "actions": [
            "# 조직 정책 관리자: 제약의 조건(condition)과 대상 리소스 유형 확인",
            "gcloud org-policies describe-custom-constraint {constraint_short} --organization=<ORGANIZATION_ID>",
            "gcloud org-policies describe {constraint_short} --project {project} --effective",
            "# 이 프로젝트만 예외(enforce: false) 처리하거나, 조건에 맞는 설치 옵션(리전·인그레스·VPC 등)을 알려 주세요",
            "cat > custom-exception.yaml <<'YAML'\nname: projects/{project}/policies/{constraint_short}\nspec:\n"
            "  rules:\n  - enforce: false\nYAML\ngcloud org-policies set-policy custom-exception.yaml",
        ],
        "verify": ["gcloud org-policies describe {constraint_short} --project {project} --effective"],
    },
    "region_invalid": {
        "title": ("리전 값 오류", "Invalid region"),
        "cause": ("'{region}' 은(는) 이 프로젝트에서 Cloud Run 을 배포할 수 있는 리전이 아닙니다(오타이거나 미지원 리전).",
                  "'{region}' is not a region where Cloud Run can be deployed in this project (typo or unsupported)."),
        "impact": ("Cloud Run·Artifact Registry·버킷·비밀을 만드는 단계에서 실패합니다.",
                   "Creating Cloud Run, Artifact Registry, buckets and secrets would fail."),
        "owner": "installer",
        "actions": [
            "# 사용할 수 있는 리전 목록을 확인한 뒤 재실행 명령의 --region 값을 바꾸세요 (예: asia-northeast3)",
            "gcloud run regions list --project {project} --format='value(locationId)'",
        ],
        "verify": ["gcloud run regions list --project {project} --format='value(locationId)' | grep -x {suggest_region}"
                   "   # 쓰려는 리전 이름이 그대로 출력되면 사용 가능"],
    },
    "preflight_unavailable": {
        "title": ("사전 점검을 실행하지 못함", "The preflight could not run"),
        "cause": ("환경 사전 점검이 실행되지 않았습니다(로그인 만료, python3 없음, 인자 오류 등): {message}",
                  "The environment preflight did not run (expired sign-in, no python3, bad arguments, ...): {message}"),
        "impact": ("막히는 원인을 미리 확인할 수 없어 설치를 시작하지 않았습니다(아무것도 만들지 않음).",
                   "Blockers could not be checked, so nothing was installed."),
        "owner": "installer",
        "actions": [
            "gcloud auth login{login_account_arg}",
            "gcloud auth print-access-token >/dev/null && echo OK",
            "python3 --version   # 3.8 이상 필요",
            "# 점검 없이 강행하려면(권장하지 않음) --skip-preflight 를 붙이세요",
        ],
        "verify": ["# 같은 명령에 --preflight-only 를 붙여 점검이 끝까지 도는지 확인"],
    },
    "tool_missing": {
        "title": ("실행 환경 도구 부족", "Required local tool missing"),
        "cause": ("설치를 실행하는 컴퓨터에 필요한 도구가 없거나 버전이 낮습니다: {message}",
                  "A tool the installer needs is missing or too old on this machine: {message}"),
        "impact": ("설치를 시작하지 않았습니다(아무것도 만들지 않음).", "Nothing was installed."),
        "owner": "installer",
        "actions": [
            "# 권장: Google Cloud Shell (gcloud, bq, python3, git, curl, docker 가 모두 있습니다)",
            "# 또는 Google Cloud CLI 설치/갱신: https://cloud.google.com/sdk/docs/install  (gcloud components update)",
            "gcloud components install bq   # bq 가 없을 때 (패키지 관리자로 설치한 gcloud 는 google-cloud-cli-bq 패키지)",
        ],
        "verify": ["gcloud version && bq version && python3 --version"],
    },
    "build_pool_denied": {
        "title": ("Cloud Build 기본 풀 금지(cloudbuild.allowedWorkerPools)", "Cloud Build default pool denied"),
        "cause": ("조직 정책이 Cloud Build 기본 풀을 금지하고, 이 환경에는 Docker 도 없어 이미지를 빌드할 수 없습니다.",
                  "The default Cloud Build pool is denied and this environment has no Docker to build locally."),
        "impact": ("컨테이너 이미지를 만들 수 없습니다.", "The container image cannot be built."),
        "owner": "installer",
        "actions": [
            "# 방법 A: 허용된 private pool 로 빌드 - 재실행 명령에 --worker-pool projects/{project}/locations/{region}/workerPools/<POOL>",
            "# 방법 B: Docker 가 있는 환경(Google Cloud Shell 등)에서 같은 명령 다시 실행",
            "# 방법 C: 미리 빌드한 이미지를 지정 --image {region}-docker.pkg.dev/{project}/<REPO>/<IMAGE>:<TAG>",
        ],
        "verify": ["gcloud org-policies describe cloudbuild.allowedWorkerPools --project {project} --effective"],
    },
    "vpcsc_perimeter": {
        "title": ("VPC 서비스 제어 경계 차단", "Blocked by a VPC Service Controls perimeter"),
        "cause": ("프로젝트가 서비스 경계{perimeter_hint} 안에 있고, 설치 계정({member})의 요청이 경계 밖에서 와서 거부되었습니다.",
                  "The project is inside a service perimeter{perimeter_hint}; requests of {member} come from outside "
                  "and are denied."),
        "impact": ("경계가 제한하는 서비스({services})를 호출하는 설치 단계가 실패합니다.",
                   "Installer steps that call the restricted services ({services}) fail."),
        "owner": "security_vpcsc",
        "actions": [
            "# 보안(VPC-SC) 담당: 경계에 아래 인그레스 규칙을 추가 (identity / service / method)",
            "#   identity: {member}\n#   services: {services}\n#   methods : * (모든 메서드)\n#   resources: projects/{project_number}",
            "cat > installer-ingress.yaml <<'YAML'\n- ingressFrom:\n    identities:\n    - {member}\n    sources:\n"
            "    - accessLevel: \"*\"\n  ingressTo:\n    operations:\n{services_yaml}    resources:\n"
            "    - projects/{project_number}\nYAML",
            "# 최소 권한: 가능하면 accessLevel 을 사내 액세스 수준으로, method 를 필요한 것으로 좁히세요(설치 후 규칙 제거 가능)",
            "# 주의: --set-ingress-policies 는 기존 인그레스 규칙을 대체합니다. 기존 규칙과 합친 파일로 적용하세요.",
            "gcloud access-context-manager perimeters describe {perimeter} --policy={policy_id} --format=yaml",
            "gcloud access-context-manager perimeters update {perimeter} --policy={policy_id} "
            "--set-ingress-policies=installer-ingress.yaml",
            "# 콘솔: 보안 > VPC 서비스 제어 > 경계 '{perimeter}' > 수정 > 인그레스 정책 > 규칙 추가",
            "# 또는 설치자가 경계 안의 환경(허용된 액세스 수준/네트워크)에서 실행",
        ],
        "verify": ["gcloud storage buckets list --project {project} --limit 1  # 경계 거부 없이 응답하면 OK"],
    },
    "caller_missing_roles": {
        "title": ("설치 계정 권한 부족", "Installer account lacks required roles"),
        "cause": ("설치 계정 {account} 에 '{project}' 배포 권한이 없습니다. 부족한 역할: {roles}",
                  "The installer account {account} lacks roles on '{project}': {roles}"),
        "impact": ("서비스 계정·IAM·Cloud Run 등을 만들 수 없습니다.", "Service accounts, IAM and Cloud Run cannot be set up."),
        "owner": "project_owner",
        "actions": [
            "{role_grants}",
            "# 또는 한 번에: roles/owner (또는 roles/editor + roles/resourcemanager.projectIamAdmin)",
        ],
        "verify": ["gcloud projects get-iam-policy {project} --flatten=bindings[].members "
                   "--filter=\"bindings.members:{member}\" --format='value(bindings.role)'"],
    },
    "caller_missing_org_roles": {
        # Live finding: this block used the project-role entry, which printed a project binding command with the
        # organization id and a <ACCOUNT> placeholder, and named the project owner as the person to ask.
        "title": ("설치 계정에 조직 수준 권한 없음 (--grant-org-roles)", "Installer account lacks organization permissions"),
        "cause": ("--grant-org-roles 는 조직의 IAM 정책에 역할(Deny Admin / Deny Reviewer / 조직 정책 관리자)을 부여하는데, "
                  "설치 계정에 조직 IAM 정책을 읽고 바꿀 권한(resourcemanager.organizations.getIamPolicy / setIamPolicy)이 "
                  "없습니다.",
                  "--grant-org-roles grants organization roles, but the installer account cannot read or set the "
                  "organization IAM policy (resourcemanager.organizations.getIamPolicy / setIamPolicy)."),
        "impact": ("조직 역할을 부여할 수 없어 설치를 시작하지 않았습니다(아무것도 만들지 않음).",
                   "The organization roles cannot be granted, so nothing was installed."),
        "owner": "org_admin",
        "actions": [
            "# 방법 A (설치자, 권장): 재실행 명령에서 --grant-org-roles 를 빼고 설치하세요. 사용량·한도·알림은 바로 동작하고, "
            "설치 끝에 출력되는 조직 역할 부여 명령 3줄을 조직 관리자에게 전달하면 차단(HTTP 403)도 켜집니다.",
            "# 방법 B (조직 관리자): 위 명령으로 설치 계정에 조직 IAM 관리 권한을 준 뒤 같은 명령을 다시 실행",
        ],
        "verify": ["gcloud organizations get-iam-policy {org_id} --flatten='bindings[].members' "
                   "--filter=\"bindings.members:{member}\" --format='value(bindings.role)'"],
    },
    "caps_api_unhealthy": {
        "title": ("Caps API 상태 확인 실패", "Caps API health check failed"),
        "cause": ("Caps API({caps_url})가 응답하지 않거나 정상이 아닙니다{code_hint}.",
                  "The Caps API ({caps_url}) is unreachable or unhealthy{code_hint}."),
        "impact": ("대시보드의 사용량·한도 기능이 Caps API 에 의존하므로 설치를 시작하지 않았습니다.",
                   "Usage and caps run in the Caps API, so nothing was installed."),
        "owner": "installer",
        "actions": [
            "curl -sS {caps_url}/v1/health",
            "# Caps API 를 먼저 설치/복구하세요 (Caps API 설치 결과에 URL 이 출력됩니다)",
            "gcloud run services describe gcp-ai-usage-caps-api --project {caps_project} --region {region} --format='value(status.url)'",
            "# URL 이 다르면 재실행 명령의 --caps-api-url 값을 바꾸세요",
        ],
        "verify": ["curl -sS -o /dev/null -w '%{{http_code}}\\n' {caps_url}/v1/health   # 200 이면 OK"],
    },
    "caps_api_key_rejected": {
        "title": ("Caps API 키 거부", "Caps API key rejected"),
        "cause": ("Caps API 가 대시보드용 API 키를 거부했습니다(만료·폐기 또는 caps:read 범위 없음).",
                  "The Caps API refused the dashboard key (revoked, expired or missing the caps:read scope)."),
        "impact": ("대시보드가 사용량·한도를 읽을 수 없어 설치를 멈췄습니다.", "The dashboard could not read caps; stopped."),
        "owner": "installer",
        "actions": [
            "# 새 키를 발급해 저장하도록 다시 실행 (Caps API 프로젝트의 bootstrap 키 읽기 권한 필요)",
            "# 재실행 명령에 --rotate-caps-api-key --caps-api-project {caps_project} 를 붙이세요",
        ],
        "verify": ["# 재실행 출력에 'Caps API key accepted (GET /v1/caps/policy: HTTP 200)' 가 보이면 OK"],
        "rerun_extra": ["--rotate-caps-api-key"],
    },
    "billing_disabled": {
        "title": ("결제 계정 미연결", "Billing is not enabled"),
        "cause": ("프로젝트 '{project}' 에 활성 결제 계정이 연결되어 있지 않습니다.",
                  "Project '{project}' has no active billing account."),
        "impact": ("Cloud Run 등 유료 API 를 켤 수 없습니다.", "Billable APIs such as Cloud Run cannot be enabled."),
        "owner": "billing_admin",
        "actions": [
            "gcloud billing projects link {project} --billing-account=<XXXXXX-XXXXXX-XXXXXX>",
            "# 콘솔: 결제 > 내 프로젝트 > '{project}' > 결제 변경",
        ],
        "verify": ["gcloud billing projects describe {project} --format='value(billingEnabled)'   # True 이면 OK"],
    },
    "quota_exceeded": {
        "title": ("할당량 초과", "Quota exceeded"),
        "cause": ("Google Cloud 할당량(또는 요청 빈도 제한)을 초과했습니다{quota_hint}.",
                  "A Google Cloud quota or rate limit was exceeded{quota_hint}."),
        "impact": ("리소스 생성이 거부되었습니다. 일시적 제한이면 잠시 후 재실행으로 해결됩니다.",
                   "Resource creation was refused; rate limits clear after a short wait."),
        "owner": "project_owner",
        "actions": [
            "# 1) 5~10분 후 같은 명령을 다시 실행 (요청 빈도 제한이면 해결됨)",
            "# 2) 지속되면 할당량 증가 요청: https://console.cloud.google.com/iam-admin/quotas?project={project}",
        ],
        "verify": ["# 콘솔 'IAM 및 관리자 > 할당량' 에서 해당 지표 사용률 확인"],
    },
    "api_not_enabled": {
        "title": ("API 미사용 설정 / 활성화 실패", "API not enabled and could not be enabled"),
        "cause": ("필요한 API({apis})가 꺼져 있고 설치 계정이 켤 수 없습니다.",
                  "A required API ({apis}) is disabled and the installer could not enable it."),
        "impact": ("해당 API 를 쓰는 설치 단계가 실패합니다.", "Steps that need the API fail."),
        "owner": "project_owner",
        "actions": [
            "gcloud services enable {apis} --project {project}",
            "# 켤 권한이 없다면 프로젝트 소유자에게 roles/serviceusage.serviceUsageAdmin 요청",
            "# 조직 정책(serviceuser.services)으로 금지된 경우 조직 정책 관리자 조치 필요",
        ],
        "verify": ["gcloud services list --enabled --project {project} --filter=\"config.name:({apis})\""],
    },
    "permission_denied": {
        "title": ("작업 중 권한 거부", "Permission denied during install"),
        "cause": ("설치 중 '{permission}' 권한이 거부되었습니다 (계정: {account}).",
                  "Permission '{permission}' was denied during the install (account: {account})."),
        "impact": ("해당 리소스를 만들거나 바꾸지 못해 설치가 중단되었습니다.", "The resource could not be created or changed."),
        "owner": "project_owner",
        "actions": [
            "# 이 권한을 포함하는 역할을 찾기:",
            "gcloud iam roles list --filter=\"includedPermissions:{permission}\" --format='value(name)' 2>/dev/null | head",
            "gcloud projects add-iam-policy-binding {project} --member=\"{member}\" --role=\"<ROLE>\"",
            "# 간단히: roles/owner 를 설치 기간 동안 부여 후 회수",
        ],
        "verify": ["gcloud projects get-iam-policy {project} --flatten=bindings[].members "
                   "--filter=\"bindings.members:{member}\" --format='value(bindings.role)'"],
    },
    "cloud_build_failed": {
        "title": ("Cloud Build 이미지 빌드 실패", "Cloud Build image build failed"),
        "cause": ("컨테이너 이미지 빌드가 실패했습니다{build_hint}.", "The container image build failed{build_hint}."),
        "impact": ("배포할 이미지가 없어 Cloud Run 배포 전에 멈췄습니다.", "No image to deploy; stopped before Cloud Run."),
        "owner": "installer",
        "actions": [
            "# 빌드 로그: {log_url}",
            "gcloud builds list --project {project} --limit 3 --format='table(id,status,createTime)'",
            "gcloud builds log <BUILD_ID> --project {project}",
            "# 대안: --worker-pool <POOL> 로 private pool 빌드, 또는 Docker 로 빌드·push 후 --image 지정",
        ],
        "verify": ["gcloud builds list --project {project} --limit 1 --format='value(status)'   # SUCCESS 이면 OK"],
    },
    "org_policy_denied": {
        "title": ("조직 정책 위반으로 생성 거부", "Creation denied by an organization policy"),
        "cause": ("리소스 생성 시 조직 정책 '{constraint}' 위반으로 거부되었습니다.",
                  "Creating a resource violated the organization policy '{constraint}'."),
        "impact": ("해당 리소스를 만들 수 없어 설치가 중단되었습니다.", "The resource could not be created."),
        "owner": "org_policy_admin",
        "actions": [
            "gcloud org-policies describe {constraint_short} --project {project} --effective",
            "# 조직 정책 관리자: 이 프로젝트에 대한 예외(프로젝트 수준 정책) 또는 허용 값 추가 요청",
        ],
        "verify": ["gcloud org-policies describe {constraint_short} --project {project} --effective"],
    },
    "iam_propagation": {
        "title": ("IAM 전파 지연", "IAM propagation delay"),
        "cause": ("방금 만든 서비스 계정/권한이 아직 전파되지 않아 자동 재시도 후에도 실패했습니다.",
                  "A just-created service account or grant had not propagated even after automatic retries."),
        "impact": ("일시적 문제입니다. 이미 만든 리소스는 재실행 시 재사용됩니다.", "Transient; a re-run reuses what exists."),
        "owner": "installer",
        "actions": ["# 2~5분 기다린 뒤 같은 명령을 다시 실행하세요 (설치는 멱등이라 이어서 진행됩니다)"],
        "verify": ["gcloud iam service-accounts list --project {project}"],
    },
    "project_inaccessible": {
        "title": ("프로젝트 조회 불가", "Project not accessible"),
        "cause": ("계정 {account} 로 프로젝트 '{project}' 를 조회할 수 없습니다 (ID 오타 또는 권한 없음).",
                  "Account {account} cannot read project '{project}' (typo or no access)."),
        "impact": ("설치를 시작할 수 없습니다.", "The install cannot start."),
        "owner": "project_owner",
        "actions": [
            "gcloud projects describe {project}",
            "gcloud projects add-iam-policy-binding {project} --member=\"{member}\" --role=\"roles/owner\"",
        ],
        "verify": ["gcloud projects describe {project} --format='value(projectNumber)'"],
    },
    "auth_required": {
        "title": ("gcloud 로그인 필요", "gcloud sign-in required"),
        "cause": ("gcloud 로그인 세션이 없거나 만료되었습니다.", "There is no valid gcloud session."),
        "impact": ("어떤 점검도 할 수 없습니다.", "Nothing can be checked."),
        "owner": "installer",
        "actions": ["gcloud auth login{login_account_arg}"],
        "verify": ["gcloud auth print-access-token >/dev/null && echo OK"],
    },
    "invalid_input": {
        "title": ("설치 입력값 오류", "Invalid installer input"),
        "cause": ("명령 인자 또는 설정 값이 올바르지 않습니다: {message}", "An argument or setting is invalid: {message}"),
        "impact": ("아무것도 변경하지 않고 멈췄습니다.", "Stopped before changing anything."),
        "owner": "installer",
        "actions": ["# 위 메시지대로 인자를 고친 뒤 다시 실행 (도움말: scripts/install.sh --help)"],
        "verify": ["# 같은 명령에 --preflight-only 를 붙여 점검"],
    },
    "deny_scale_not_ready": {
        "title": ("대규모 차단 준비 미완료 (2,500명 초과 오버플로)", "Large-scale deny overflow not configured"),
        "cause": ("조직 태그 키({tag_key}) 또는 대규모 차단용 태그 바인딩 권한(tagAdmin/tagUser/tagViewer, gcpAiCapsTagBinder)이 "
                  "준비되지 않아 프로젝트당 2,500명을 넘는 사용자 차단이 상위 폴더·조직으로 자동 확장되지 않습니다.",
                  "The organization tag key ({tag_key}) or overflow IAM grants (tagAdmin/tagUser/tagViewer, "
                  "gcpAiCapsTagBinder) are missing, so blocks beyond 2,500 people per project cannot overflow to "
                  "folders or the organization."),
        "impact": ("프로젝트당 최대 2,500명(또는 ~300 KiB)까지는 정상 동작하지만, 그 이상은 오버플로가 보류됩니다.",
                   "Enforcement works up to 2,500 principals (~300 KiB) per resource; overflow beyond that is held."),
        "owner": "org_admin",
        "actions": [
            "# 조직 관리자: --grant-org-roles 로 설치를 다시 실행하거나, 사전 점검 출력의 태그 키 생성·IAM 부여 명령을 실행하세요.",
        ],
        "verify": ["gcloud resource-manager tags keys describe {tag_key} --format='value(name)'"],
    },
    "bigquery_max_bytes_billed": {
        "title": ("BigQuery 스캔 바이트 상한 초과", "BigQuery maximum_bytes_billed limit exceeded"),
        "cause": ("사용량 집계 쿼리의 스캔 바이트가 BIGQUERY_MAX_BYTES_BILLED (또는 config 의 bigquery.max_bytes_billed) 상한을 초과했습니다: {message}",
                  "A usage query exceeded BIGQUERY_MAX_BYTES_BILLED (or bigquery.max_bytes_billed in config): {message}"),
        "impact": ("텔레메트리가 degraded 상태로 표시되며 기존 차단은 유지되고 정상 사용자는 새로 차단되지 않습니다.",
                   "Telemetry is marked degraded; existing blocks are held and no healthy users are newly blocked."),
        "owner": "installer",
        "actions": [
            "# API 서비스와 Enforcer Job 의 BIGQUERY_MAX_BYTES_BILLED 값을 워크로드에 맞게 상향 (예: 100000000000 이상)",
            "gcloud run services update {service} --region {region} --project {project} --update-env-vars BIGQUERY_MAX_BYTES_BILLED=100000000000",
            "# BigQuery 로그 테이블이 날짜/타임스탬프 파티셔닝되어 있는지도 함께 확인하세요.",
        ],
        "verify": ["# GET /v1/admin/readiness 에서 bigquery.max_bytes_billed 경고가 해소되었는지 확인"],
    },
    "preflight_check_failed": {
        "title": ("사전 점검 실패 항목", "Preflight check failed"),
        "cause": ("{message}", "{message}"),
        "impact": ("설치를 막는 항목입니다.", "This blocks the install."),
        "owner": "installer",
        "actions": ["# 점검 결과의 조치 명령을 검토 후 실행"],
        "verify": ["# --preflight-only 로 다시 점검"],
    },
    "unknown": {
        "title": ("분류되지 않은 오류", "Unclassified error"),
        "cause": ("자동으로 분류하지 못한 오류로 중단되었습니다: {message}", "Stopped on an error that was not classified: {message}"),
        "impact": ("마지막 단계가 완료되지 않았습니다.", "The last step did not finish."),
        "owner": "installer",
        "actions": [
            "# 1) 아래 '마지막 로그 40줄' 에서 첫 번째 ERROR 줄을 확인",
            "# 2) 일시적 오류일 수 있으니 같은 명령을 한 번 더 실행 (멱등)",
            "# 3) 계속되면 이 리포트를 --report-format json 으로 다시 만들어 지원팀에 전달",
        ],
        "verify": ["# 재실행 결과 확인"],
    },
}

# Caps preflight check ids -> catalog ids (prefix match, first hit wins).
CHECK_MAP = [
    ("bigquery.max_bytes_billed", "bigquery_max_bytes_billed"),
    ("orgpolicy.gcp.resourceLocations", "resource_location_denied"),
    ("orgpolicy.gcp.restrictNonCmekServices", "cmek_required"),
    ("orgpolicy.run.allowedIngress", "ingress_internal_only"),
    ("orgpolicy.run.allowedVPCEgress", "vpc_egress_subnet"),
    ("orgpolicy.serviceuser.services", "required_api_denied"),
    ("orgpolicy.gcp.restrictServiceUsage", "required_api_denied"),
    ("orgpolicy.iam.disableServiceAccountCreation", "sa_creation_disabled"),
    ("orgpolicy.gcp.restrictCmekCryptoKeyProjects", "cmek_key_project_denied"),
    ("orgpolicy.compute.restrictVpcPeering", "vpc_peering_restricted"),
    ("orgpolicy.customConstraints", "custom_constraint_denied"),
    ("config.region", "region_invalid"),
    ("orgpolicy.cloudbuild.allowedWorkerPools", "build_pool_denied"),
    ("orgpolicy.", "org_policy_denied"),
    ("vpcsc.", "vpcsc_perimeter"),
    ("enforcement.deny_scale", "deny_scale_not_ready"),
    ("iam.deployer.org_permissions", "caller_missing_org_roles"),
    ("iam.deployer", "caller_missing_roles"),
    ("iam.", "permission_denied"),
    ("project.billing", "billing_disabled"),
    ("project.exists", "project_inaccessible"),
    ("api.", "api_not_enabled"),
    ("quotas.", "quota_exceeded"),
    ("network.", "vpc_egress_subnet"),
]


_CHECK_API_DISABLED_RE = re.compile(
    r"SERVICE_DISABLED|has not been used in project|"
    r"(?:cloudresourcemanager\.googleapis\.com|Cloud Resource Manager API)[^\n]*(?:is disabled|disabled|not enabled)",
    re.I,
)


def catalog_for_check(cid: str, check_item: dict | None = None) -> str:
    if isinstance(check_item, dict):
        data = check_item.get("data") or {}
        detail = str(check_item.get("detail") or "")
        if data.get("api_disabled") or (cid.startswith("project.exists") and _CHECK_API_DISABLED_RE.search(detail)):
            return "api_not_enabled"
    for prefix, gid in CHECK_MAP:
        if cid.startswith(prefix):
            return gid
    return "preflight_check_failed"


def owner_label(owner: str, lang: str = "ko") -> str:
    pair = OWNERS.get(owner, OWNERS["installer"])
    return pair[0] if lang == "ko" else pair[1]


def params_from_check(c: dict, pid: str) -> dict:
    """Template parameters of the catalog entry of a failed readiness check, taken from the check itself (id, data)
    so the guidance names the real constraint, APIs, locations, roles and service accounts instead of <PLACEHOLDER>s."""
    cid = str(c.get("id") or "")
    data = c.get("data") or {}
    title = c.get("title_ko") or c.get("title_en") or cid
    params = {"project": pid, "check_id": cid, "message": "%s: %s" % (title, c.get("detail") or "")}
    if cid.startswith("orgpolicy.") and cid != "orgpolicy.customConstraints":
        params["constraint"] = "constraints/" + cid[len("orgpolicy."):]
    if data.get("constraint"):
        params["constraint"] = str(data["constraint"])
    roles = data.get("missing_roles") or []
    if roles and cid.startswith("iam.deployer"):
        params["roles"] = " ".join(str(r) for r in roles)
    if data.get("identity") and ":" in str(data["identity"]) and "YOUR_ACCOUNT" not in str(data["identity"]):
        params["member"] = str(data["identity"])
    if data.get("org_id"):
        params["org_id"] = str(data["org_id"])
    if data.get("tag_key"):
        params["tag_key"] = str(data["tag_key"])
    if data.get("denied_required"):
        params["apis"] = " ".join(str(a) for a in data["denied_required"])
    elif data.get("api_disabled"):
        params["apis"] = str(data["api_disabled"])
    elif data.get("apis"):
        raw_apis = data["apis"]
        params["apis"] = " ".join(str(a) for a in raw_apis) if isinstance(raw_apis, (list, tuple)) else str(raw_apis)
    elif catalog_for_check(cid, c) == "api_not_enabled":
        apis = _extract_api_services(str(c.get("detail") or ""))
        if apis:
            params["apis"] = " ".join(apis)
    if data.get("consumer_project"):
        params["project"] = str(data["consumer_project"])
    if data.get("services"):
        params["services"] = ", ".join(str(s) for s in data["services"])
    if data.get("allowed"):
        params["allowed"] = ", ".join(str(a) for a in list(data["allowed"])[:10])
    for key in ("region", "key_project", "suggest_region"):
        if data.get(key):
            params[key] = str(data[key])
    if data.get("missing_service_accounts"):
        emails = [str(e) for e in data["missing_service_accounts"]]
        params["service_accounts"] = ", ".join(emails)
        params["sa_create_commands"] = "\n".join(
            "gcloud iam service-accounts create %s --project %s" % (e.split("@", 1)[0], pid) for e in emails)
    return params


def guide_for_check(c: dict, pid: str, hub: dict | None = None, lang: str = "ko") -> dict:
    """{title, cause, impact, owner, owner_label, actions, verify} of the catalog entry of a readiness check, filled
    with the check's own values (used by the preflight text output; the install report builds the same from events)."""
    li = 0 if lang == "ko" else 1
    gid = catalog_for_check(str(c.get("id") or ""), c)
    entry = _entry(gid, "caps")
    values = {}
    hub = hub or {}
    if hub.get("region"):
        values["region"] = str(hub["region"])
    if hub.get("project_number"):
        values["project_number"] = str(hub["project_number"])
    values.update({k: v for k, v in params_from_check(c, pid).items() if v != ""})
    if gid == "preflight_check_failed":
        values["message"] = str(c.get("detail") or "")
    values = _derived(values)
    owner = entry.get("owner", "installer")
    return {"id": gid, "title": entry["title"][li], "cause": mask(fill(entry["cause"][li], values)),
            "impact": mask(fill(entry["impact"][li], values)), "owner": owner, "owner_label": owner_label(owner, lang),
            "actions": [mask(fill(a, values)) for a in entry.get("actions") or []],
            "verify": [mask(fill(v, values)) for v in entry.get("verify") or []]}


# ---------------------------------------------------------------------------------------------------- masking
_SECRET_RES = [
    (re.compile(r"gcpai_[A-Za-z0-9_\-]{6,}"), "gcpai_****"),
    (re.compile(r"whsec_[A-Za-z0-9_\-]{12,}"), "whsec_****"),
    (re.compile(r"acp-init-[A-Za-z0-9_\-]{8,}"), "acp-init-****"),
    (re.compile(r"acp-reset-[A-Za-z0-9_\-]{8,}"), "acp-reset-****"),
    (re.compile(r"1//0[0-9A-Za-z_\-]{20,}"), "1//0****"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), "github_pat_****"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{20,}"), "AIza****"),
    (re.compile(r"ya29\.[0-9A-Za-z_\-.]+"), "ya29.****"),
    (re.compile(r"GOCSPX-[A-Za-z0-9_\-]{8,}"), "GOCSPX-****"),
    (re.compile(r"\b(gh[pousr]_)[A-Za-z0-9_]{10,}"), r"\1****"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-~+/=]{8,}"), r"\1****"),
    (re.compile(r"(?i)((?:api[_-]?key|password|passwd|client[_-]?secret|secret[_-]?value|access[_-]?token|"
                r"refresh[_-]?token|id[_-]?token|admin[_-]?key|bootstrap[_-]?key)"
                r"(?:\\[\"']|[\"'])?\s*[=:]\s*(?:\\[\"']|[\"'])?)[^\s\"',;\\}&]{4,}"), r"\1****"),
    (re.compile(r"(?i)(--(?:admin-key|bootstrap-key|kms-secret)(?:\s+|=)['\"]?)"
                r"(?![$<])[^\s'\",;\\}]{4,}"), r"\1****"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S),
     "<private key removed>"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^\r\n\"']*"
                r"(?:\r?\n[ \t]*[A-Za-z0-9+/=]{4,}[ \t]*(?=\r?\n|$))*(?:\r?\n[ \t]*-+END[^\r\n]*)?"),
     "<private key removed>"),
    (re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@"), r"\1****:****@"),
]
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_SECRET_FLAG_RE = re.compile(
    r"^--?[a-z0-9-]*(password|passwd|secret|token|api-key|apikey|admin-key|bootstrap-key)[a-z0-9-]*$", re.I
)
_SECRET_SWITCHES = {"--rotate-caps-api-key", "--kms-key", "--dataset-kms-key"}


def mask(text) -> str:
    out = _ANSI_RE.sub("", str(text or ""))
    for rx, repl in _SECRET_RES:
        out = rx.sub(repl, out)
    return out


def mask_obj(obj):
    """Recursively masks secrets in string keys/values before JSON serialization so escaping stays valid."""
    if isinstance(obj, str):
        return mask(obj)
    if isinstance(obj, list):
        return [mask_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(mask_obj(x) for x in obj)
    if isinstance(obj, dict):
        return {(mask(k) if isinstance(k, str) else k): mask_obj(v) for k, v in obj.items()}
    return obj


def mask_args(args) -> list:
    out, hide_next = [], False
    for a in args:
        a = str(a)
        if hide_next:
            out.append("****")
            hide_next = False
            continue
        if a.startswith("-") and "=" in a:
            flag, _, _ = a.partition("=")
            if _SECRET_FLAG_RE.match(flag) and flag.lower() not in _SECRET_SWITCHES:
                out.append(flag + "=****")
                continue
        elif _SECRET_FLAG_RE.match(a) and a.lower() not in _SECRET_SWITCHES:
            out.append(a)
            hide_next = True
            continue
        masked = mask(a)
        out.append(masked)
    return out


# ----------------------------------------------------------------------------------------------- state events
_ESC_RE = re.compile(r"\\(\\|t|n)")


def _unesc(s: str) -> str:
    return _ESC_RE.sub(lambda m: {"\\": "\\", "t": "\t", "n": "\n"}[m.group(1)], s)


def _truncate_word(text: str, limit: int) -> str:
    """Truncates TEXT to at most LIMIT chars on a word boundary with '…' (never chops mid-word)."""
    s = " ".join(str(text or "").split())
    if len(s) <= limit:
        return s
    cut = s[:max(1, limit - 1)]
    sp = cut.rfind(" ")
    if sp >= limit // 2:
        cut = cut[:sp]
    return cut.rstrip(" ,;:(/-") + "…"


def _trim_detail(text: str, limit: int = 500) -> str:
    """Cleanly trims warning/unverified detail text on a word boundary, preserving any Korean '[안내]' summary."""
    s = " ".join(str(text or "").split())
    if len(s) <= limit:
        return s
    guide_idx = s.find("[안내]")
    if guide_idx > 0:
        guide_part = s[guide_idx:]
        if len(guide_part) >= limit - 40:
            return _truncate_word(guide_part, limit)
        eng_budget = limit - len(guide_part) - 1
        if eng_budget >= 40:
            return _truncate_word(s[:guide_idx].rstrip(), eng_budget) + " " + guide_part
        return guide_part
    return _truncate_word(s, limit)


def load_state(state_dir: str) -> dict:
    st = {"meta": {}, "ctx": {}, "args": [], "auto": [], "warn": [], "blocks": [], "errors": [], "steps": [],
          "cmds": [], "stopped": False, "changes": False, "log_tail": [], "pfjson": [], "pfjson_post": [],
          "org_grant_capable": None}
    path = os.path.join(state_dir, "events.tsv")
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                raw = raw.rstrip("\n")
                if not raw:
                    continue
                f = [_unesc(x) for x in raw.split("\t")]
                kind, rest = f[0], f[1:]
                if kind == "meta" and len(rest) >= 2:
                    st["meta"][rest[0]] = rest[1]
                elif kind == "ctx" and len(rest) >= 2:
                    if rest[1] != "":
                        st["ctx"][rest[0]] = rest[1]
                elif kind == "arg" and rest:
                    st["args"].append(rest[0])
                elif kind in ("auto", "warn") and rest:
                    if rest[0] not in st[kind]:
                        st[kind].append(rest[0])
                elif kind == "block" and rest:
                    params = {}
                    for kv in rest[2:]:
                        k, _, v = kv.partition("=")
                        if k:
                            params[k] = v
                    st["blocks"].append({"id": rest[0], "detail": rest[1] if len(rest) > 1 else "", "params": params})
                elif kind == "blockj" and rest:
                    try:
                        doc = json.loads(rest[0])
                        st["blocks"].append({"id": doc.get("id") or "unknown", "detail": doc.get("detail") or "",
                                             "params": {k: str(v) for k, v in (doc.get("params") or {}).items()},
                                             "commands": doc.get("commands") or [],
                                             "warn_only": bool(doc.get("warn_only"))})
                    except ValueError:
                        pass
                elif kind == "error" and rest:
                    st["errors"].append(rest[0])
                elif kind == "step" and rest:
                    st["steps"].append(rest[0])
                    if re.match(r"^\s*[1-9][0-9]*(/[0-9]+|\.)\s", rest[0]):
                        st["changes"] = True
                elif kind == "changes":
                    st["changes"] = True
                elif kind == "cmd" and rest:
                    st["cmds"].append(rest[-1])
                elif kind == "stopped":
                    st["stopped"] = True
                elif kind == "pfjson" and rest:
                    st["pfjson"].append(rest[0])
                elif kind == "pfjson_post" and rest:
                    st["pfjson_post"].append(rest[0])
    # WS1-05: when a post-install readiness refresh ran after deployment, keep only auto-handled items from the
    # pre-install preflight and take warnings/remaining issues from the actual post-install state.
    if st["pfjson_post"] and st["meta"].get("mode") != "preflight":
        # An item the pre-install preflight promised to handle that is STILL open after the install was not handled
        # (e.g. an optional API the installer enables only with another flag): it is reported once, as the warning of
        # the post-install state, never also under "handled automatically".
        still_open = set()
        for pf in st["pfjson_post"]:
            still_open |= open_check_keys(pf)
        for pf in st["pfjson"]:
            ingest_preflight_report(st, pf, auto_only=True, still_open=still_open)
        for pf in st["pfjson_post"]:
            ingest_preflight_report(st, pf, post_install=True)
    else:
        for pf in st["pfjson"]:
            ingest_preflight_report(st, pf)
    log = os.path.join(state_dir, "run.log")
    if os.path.exists(log):
        with open(log, encoding="utf-8", errors="replace") as fh:
            lines = [ln.rstrip("\n") for ln in fh.readlines()]
        st["log_tail"] = [mask(ln) for ln in lines[-40:]]
    return st


def _report_items(report: dict) -> list:
    items = []
    for proj in report.get("projects") or []:
        for c in proj.get("checks") or []:
            items.append((proj.get("project_id") or "", c))
    for c in report.get("cross_project") or []:
        items.append((c.get("project") or "", c))
    return items


def open_check_keys(path: str) -> set:
    """{(project, check id)} of the checks of a preflight JSON report that are still warn/fail."""
    try:
        with open(path, encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError):
        return set()
    return {(pid, str(c.get("id") or "")) for pid, c in _report_items(report) if c.get("status") in ("fail", "warn")}


def ingest_preflight_report(st: dict, path: str, *, auto_only: bool = False, post_install: bool = False,
                            still_open: set | None = None):
    """Caps preflight JSON report (python -m usage_caps_api.preflight --json-output FILE) -> blocks/warnings/auto."""
    try:
        with open(path, encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError):
        return
    items = _report_items(report)
    install_mode = False if post_install else bool(report.get("_install_mode", True))
    is_preflight = st["meta"].get("mode") in ("preflight", "dry-run")
    unverified = st.setdefault("unverified", [])
    for pid, c in items:
        status = c.get("status")
        cid = str(c.get("id") or "")
        title = c.get("title_ko") or c.get("title_en") or cid
        data = c.get("data") or {}
        if cid in ("iam.deployer.permissions", "iam.deployer.org_permissions") and not post_install:
            ident = str(data.get("identity") or "").strip()
            if ident.startswith("serviceAccount:") and "YOUR_ACCOUNT" not in ident:
                st["ctx"]["account"] = ident
                st["ctx"]["member"] = ident
        if cid == "iam.deployer.org_permissions" and not post_install:
            if "can_grant_org_roles" in data:
                if data["can_grant_org_roles"] is True:
                    if st.get("org_grant_capable") is not False:
                        st["org_grant_capable"] = True
                elif data["can_grant_org_roles"] is False:
                    st["org_grant_capable"] = False
            elif status == "pass":
                if st.get("org_grant_capable") is not False:
                    st["org_grant_capable"] = True
            elif status == "fail":
                st["org_grant_capable"] = False
            elif status == "warn" and "has no effect" in str(c.get("detail") or "").lower():
                st["org_grant_capable"] = False
        if status == "skip" and not auto_only and not data.get("not_applicable"):
            scope_prefix = ("@%s, " % pid) if pid else ""
            u = "%s (%s%s): %s" % (title, scope_prefix, cid, _trim_detail(c.get("detail") or "", 500))
            if u not in unverified:
                unverified.append(u)
            continue
        if status in ("fail", "warn") and install_mode and c.get("auto_fixable"):
            if still_open and (pid, cid) in still_open:
                continue
            msg = ("사전 점검 '%s' (@%s): 설치 시 자동 처리 예정" if is_preflight else
                   "사전 점검 '%s' (@%s): 설치 스크립트가 자동으로 조치") % (title, pid)
            if msg not in st["auto"]:
                st["auto"].append(msg)
            continue
        if auto_only:
            continue
        if status == "fail" and c.get("blocking", True):
            gid = catalog_for_check(cid, c)
            params = params_from_check(c, pid)
            if gid == "caller_missing_roles":
                roles = data.get("missing_roles") or data.get("roles") or []
                if roles:
                    params["roles"] = " ".join(str(r) for r in roles)
            st["blocks"].append({"id": gid, "detail": "%s @%s (%s) - %s" % (title, pid, cid, c.get("detail") or ""),
                                 "params": params,
                                 "commands": list((c.get("remediation") or {}).get("commands") or [])})
        elif status in ("warn", "fail"):
            # Keep non-blocking fail checks (blocking=False) as warnings instead of dropping them silently.
            scope_suffix = (" (@%s)" % pid) if pid else ""
            prefix = "[비차단 실패] " if status == "fail" else ""
            w = "%s%s%s: %s" % (prefix, title, scope_suffix, _trim_detail(c.get("detail") or "", 500))
            if w not in st["warn"]:
                st["warn"].append(w)
    if not post_install:
        for k, v in sorted((report.get("adaptations") or {}).items()):
            if v not in (None, False, "", [], {}):
                msg = ("%s: %s=%s" % (
                    "사전 점검 자동 대응 예정" if is_preflight else "사전 점검 자동 대응",
                    k, v if not isinstance(v, list) else ",".join(map(str, v))))
                if msg not in st["auto"]:
                    st["auto"].append(msg)
    hub = report.get("hub") or {}
    if hub.get("project_number") and "project_number" not in st["ctx"]:
        st["ctx"]["project_number"] = str(hub["project_number"])


# ------------------------------------------------------------------------------------------------ classification
_CONSTRAINT_RE = re.compile(r"(?<![A-Za-z])constraints/([A-Za-z0-9_.]+)")
_CUSTOM_CONSTRAINT_RE = re.compile(r"(?:customConstraints/|constraints/)(custom\.[A-Za-z0-9_.]+)")
_PERM_RE = re.compile(r"(?:Permission|permission)\s+['\"]?([a-z][a-zA-Z0-9]*\.[a-zA-Z0-9.]+)['\"]?")
_API_RE = re.compile(r"\b([a-z0-9][a-z0-9-]*\.googleapis\.com)\b")
_ERRORINFO_SERVICE_RE = re.compile(
    r"(?:['\"]?service['\"]?\s*:\s*['\"]?)([a-z0-9][a-z0-9-]*\.googleapis\.com)(?:['\"]?)"
)
_ACTIVATION_URL_API_RE = re.compile(r"apis/api/([a-z0-9][a-z0-9-]*\.googleapis\.com)\b")
_NON_SERVICE_HOSTS = frozenset({
    "type.googleapis.com",
    "console.developers.google.com",
    "developers.google.com",
    "googleapis.com",
    "www.googleapis.com",
    "oauth2.googleapis.com",
})
_BUILD_URL_RE = re.compile(r"https://console\.cloud\.google\.com/cloud-build/builds[^\s'\"\])]*")
_STEP_LINE_RE = re.compile(r"^\s*==>\s+")
_TOOL_ERROR_START_RE = re.compile(r"^\s*(?:ERROR:|\*\s*ERROR:)")
_DIE_ERROR_START_RE = re.compile(r"^\s*error:")
_FAIL_START_RE = re.compile(r"^\s*(?:ERROR:|error:|\*\s*ERROR:)")

RULES = [
    ("caps_api_key_rejected", re.compile(r"Caps API refused the key|invalid_api_key", re.I)),
    ("caps_api_unhealthy", re.compile(r"Caps API .*(not reachable|not healthy|reports status)|CAPS_API_BASE_URL is required", re.I)),
    ("vpcsc_perimeter", re.compile(r"vpcServiceControls|VPC Service Controls|SECURITY_POLICY_VIOLATED|"
                                   r"SecurityPolicyViolated|NO_MATCHING_ACCESS_LEVEL|"
                                   r"RESOURCES_NOT_IN_SAME_SERVICE_PERIMETER", re.I)),
    ("resource_location_denied", re.compile(r"gcp\.resourceLocations|location[_ ]restriction|"
                                            r"Location .* is not (allowed|permitted)|violates constraint.*location", re.I)),
    ("cmek_required", re.compile(r"restrictNonCmekServices|requires? (a )?(CMEK|customer[- ]managed)", re.I)),
    ("ingress_internal_only", re.compile(r"run\.allowedIngress", re.I)),
    ("vpc_egress_subnet", re.compile(r"run\.allowedVPCEgress|--vpc-network needs", re.I)),
    ("required_api_denied", re.compile(r"serviceuser\.services|gcp\.restrictServiceUsage", re.I)),
    ("build_pool_denied", re.compile(r"cloudbuild\.allowedWorkerPools", re.I)),
    ("sa_creation_disabled", re.compile(r"iam\.(managed\.)?disableServiceAccountCreation|"
                                        r"Service account creation is not allowed", re.I)),
    ("cmek_key_project_denied", re.compile(r"restrictCmekCryptoKeyProjects", re.I)),
    ("vpc_peering_restricted", re.compile(r"compute\.restrictVpcPeering", re.I)),
    ("custom_constraint_denied", re.compile(r"customConstraints/custom\.|constraints/custom\.[A-Za-z0-9_]", re.I)),
    ("preflight_unavailable", re.compile(r"preflight could not run|사전 점검을 실행하지 못", re.I)),
    ("tool_missing", re.compile(r"required tool|필수 도구|python3 (is required|3\.[0-9]+ or newer)|bq CLI is required|"
                                r"gcloud CLI is required|does not support --no-invoker-iam-check", re.I)),
    ("org_policy_denied", re.compile(r"violates? (the )?(organization policy )?constraint|constraints/[a-z]+\.[A-Za-z.]+|"
                                     r"Organization Policy|orgpolicy:|prohibited by organization['’]s? policy", re.I)),
    ("billing_disabled", re.compile(r"Cloud Billing is not enabled|Billing must be enabled|billing (is )?(not enabled|disabled)|BILLING_DISABLED|"
                                    r"billing to be enabled|billing account .* (closed|disabled)", re.I)),
    ("quota_exceeded", re.compile(r"RESOURCE_EXHAUSTED|Quota exceeded|QUOTA_EXCEEDED|quota .*exceeded|rateLimitExceeded|"
                                  r"HTTP(?: status)?\s*429|Error 429", re.I)),
    ("api_not_enabled", re.compile(r"SERVICE_DISABLED|has not been used in project|API .*is disabled|it is disabled|"
                                   r"could not enable required API", re.I)),
    ("cloud_build_failed", re.compile(r"cloud-build/builds|BUILD FAILURE|gcloud\.builds\.submit|(image|container) build failed|"
                                      r"Cloud Build .*fail|build step .* failed", re.I)),
    ("caller_missing_roles", re.compile(r"lacks required (IAM )?permissions on project", re.I)),
    ("project_inaccessible", re.compile(r"cannot read (the )?project|Project .* not found|project .* does not exist", re.I)),
    ("auth_required", re.compile(r"session for .* has expired|no active gcloud account|Reauthentication (required|failed)|"
                                 r"gcloud authentication failed|no Google access token", re.I)),
    ("iam_propagation", re.compile(r"Service account [^ ]+ does not exist|is not a valid service account|"
                                   r"gcp-sa-[a-z-]+\.iam\.gserviceaccount\.com.*(does not exist|not found)", re.I)),
    ("permission_denied", re.compile(r"PERMISSION_DENIED|does not have (the )?(required )?permission|Permission '[^']+' denied|"
                                     r"403 Forbidden|HTTP 403|caller does not have permission|AccessDenied", re.I)),
    ("invalid_input", re.compile(r"needs a value|unknown argument|Unknown option|must be (one of|an?|true|false|a )|"
                                 r"^invalid |is required\b|needs --|go together", re.I)),
]


_ERRLINE_RE = re.compile(r"\bERROR\b|^\s*error:|\bFAILED\b|PERMISSION_DENIED|denied|violat|exceeded|prohibited|"
                         r"SERVICE_DISABLED|not enabled|RESOURCE_EXHAUSTED|\b(403|409|412|429)\b", re.I)


def _valid_api_service(name: str) -> bool:
    s = str(name or "").strip().lower()
    if not s or s in _NON_SERVICE_HOSTS or not s.endswith(".googleapis.com"):
        return False
    prefix = s[:-len(".googleapis.com")]
    return bool(prefix and "." not in prefix and re.fullmatch(r"[a-z0-9][a-z0-9-]*", prefix))


def _extract_api_services(text: str) -> list:
    """Extracts GCP API service names from error text, prioritizing ErrorInfo.metadata.service and
    activation URLs (apis/api/<svc>) and filtering out non-service hosts such as type.googleapis.com."""
    text = str(text or "")
    found = []
    for rx in (_ERRORINFO_SERVICE_RE, _ACTIVATION_URL_API_RE):
        for m in rx.finditer(text):
            svc = m.group(1).lower()
            if _valid_api_service(svc) and svc not in found:
                found.append(svc)
    if found:
        return found[:6]
    cleaned = re.sub(r"['\"]?@type['\"]?\s*:\s*['\"]?[^\s'\",}]+", " ", text)
    for m in _API_RE.finditer(cleaned):
        svc = m.group(1).lower()
        if _valid_api_service(svc) and svc not in found:
            found.append(svc)
    if not found and "cloud resource manager api" in text.lower():
        found.append("cloudresourcemanager.googleapis.com")
    return found[:6]


def _last_step_lines(lines: list) -> list:
    """Returns the slice of log_tail starting at the last '==> ...' step header."""
    if not lines:
        return []
    step_idx = 0
    for idx, ln in enumerate(lines):
        if _STEP_LINE_RE.match(ln):
            step_idx = idx
    return lines[step_idx:]


def _failing_log_scope(lines: list) -> list:
    """Narrows log_tail to the failing command's error detail (after the last step header and, when present,
    preferring the last tool ERROR: / * ERROR: block over a trailing script die 'error:' line) so earlier
    unrelated steps/APIs are never scraped."""
    scoped = _last_step_lines(lines)
    if not scoped:
        return []
    tool_err_idx = None
    die_err_idx = None
    for idx, ln in enumerate(scoped):
        if _TOOL_ERROR_START_RE.match(ln):
            tool_err_idx = idx
        elif _DIE_ERROR_START_RE.match(ln):
            die_err_idx = idx
    if tool_err_idx is not None:
        return scoped[tool_err_idx:]
    if die_err_idx is not None:
        return scoped[die_err_idx:]
    return scoped


def classify_lines(lines):
    """Classifies the error lines of a log (the last one that matches a rule wins; within the same block, a
    specific root cause beats a generic wrapper like permission_denied or cloud_build_failed): informational
    lines that merely mention a constraint or a service (preflight [OK] lines, hints) never decide the class."""
    err = [
        ln for ln in lines
        if _ERRLINE_RE.search(ln)
        and not re.match(
            r"^\s*(\[OK\]|\[WARN\]|\[INFO\]|\[SKIP\]|\[AUTO\]|\[UNVERIFIED\]|"
            r"\[정상\]|\[주의\]|\[정보\]|\[건너뜀\]|\[확인 불가\]|\[자동(?:\s*처리\s*예정)?\]|warning:)",
            ln, re.I,
        )
    ]
    block_text = "\n".join(lines)
    fallback = None
    for ln in reversed(err[-15:]):
        gid, params = classify(ln)
        if gid not in ("unknown", "invalid_input"):
            for k, v in extract_params(gid, block_text).items():
                params.setdefault(k, v)
            if gid in SPECIFIC_IDS:
                return gid, params
            if fallback is None:
                fallback = (gid, params)
    return fallback if fallback is not None else ("unknown", {})


GENERIC_IDS = {"unknown", "cloud_build_failed", "permission_denied", "iam_propagation", "project_inaccessible"}
SPECIFIC_IDS = {"vpcsc_perimeter", "resource_location_denied", "cmek_required", "ingress_internal_only",
                "sa_creation_disabled", "cmek_key_project_denied", "vpc_peering_restricted", "custom_constraint_denied",
                "vpc_egress_subnet", "required_api_denied", "build_pool_denied", "org_policy_denied", "billing_disabled",
                "quota_exceeded", "api_not_enabled"}


_API_PROJECT_RE = re.compile(
    r"(?:in project |[?&]project=|['\"]?consumer['\"]?\s*:\s*['\"]?projects/)(?:projects/)?"
    r"([a-z][a-z0-9:.\-]{3,61}[a-z0-9])(?=[\s&.,;'\"]|$)"
)


def classify(text: str):
    """(catalog id, params) of the most specific rule matching TEXT; ('unknown', {}) otherwise."""
    text = text or ""
    for gid, rx in RULES:
        if rx.search(text):
            return gid, extract_params(gid, text)
    return "unknown", {}


def extract_params(gid: str, text: str) -> dict:
    p = {}
    m = _CONSTRAINT_RE.search(text)
    if m:
        p["constraint"] = "constraints/" + m.group(1)
    m = _CUSTOM_CONSTRAINT_RE.search(text)
    if m and gid == "custom_constraint_denied":
        p["constraint"] = m.group(1)
    if gid == "required_api_denied" and "constraint" not in p:
        p["constraint"] = ("constraints/gcp.restrictServiceUsage" if re.search(r"restrictServiceUsage", text, re.I)
                           else "constraints/serviceuser.services")
    m = _PERM_RE.search(text)
    if m:
        p["permission"] = m.group(1)
    if gid in ("api_not_enabled", "required_api_denied"):
        apis = _extract_api_services(text)
        if apis:
            p["apis"] = " ".join(apis)
        if gid == "api_not_enabled":
            pm = _API_PROJECT_RE.search(text)
            if pm:
                p["project"] = pm.group(1)
    m = _BUILD_URL_RE.search(text)
    if m:
        p["log_url"] = m.group(0)
    if gid == "caller_missing_roles":
        m = re.search(r"individual roles:\s*([a-zA-Z0-9/. ]+)", text)
        if m:
            p["roles"] = " ".join(r for r in m.group(1).split() if r.startswith("roles/"))
    if gid == "caps_api_unhealthy":
        m = re.search(r"HTTP (\d{3})", text)
        if m:
            p["code"] = m.group(1)
    return p


# ---------------------------------------------------------------------------------------------- template filling
class _Fill(dict):
    def __missing__(self, key):
        return "<%s>" % key.upper()


def _impersonated_sa_from_env(environ=None) -> str:
    env = os.environ if environ is None else environ
    raw = str(env.get("CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT") or "").strip()
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    sa = parts[-1] if parts else ""
    return sa if re.match(r"^[^\s@]+@[^\s@]+$", sa) else ""


def _derived(values: dict) -> dict:
    v = dict(values)
    acct = str(v.get("account") or "").strip()
    mem = str(v.get("member") or "").strip()
    if mem and (mem.startswith("serviceAccount:") or mem.startswith("user:")):
        if not acct or (mem.startswith("serviceAccount:") and not acct.startswith("serviceAccount:")
                        and not acct.endswith(".gserviceaccount.com")):
            acct = mem
    if acct and not mem:
        if acct.startswith("serviceAccount:") or acct.startswith("user:"):
            mem = acct
        elif acct.endswith(".gserviceaccount.com"):
            mem = "serviceAccount:" + acct
        else:
            mem = "user:" + acct
    if acct:
        v["account"] = acct
    if mem:
        v["member"] = mem
    if not acct:
        v["login_account_arg"] = " <ACCOUNT>"
    elif acct.startswith("serviceAccount:") or acct.endswith(".gserviceaccount.com"):
        v["login_account_arg"] = ""
    else:
        v["login_account_arg"] = " " + (acct[5:] if acct.startswith("user:") else acct)
    allowed = v.get("allowed") or ""
    if "allowed_hint" not in v:
        v["allowed_hint"] = (" (허용: %s)" % allowed) if allowed else ""
    if not v.get("suggest_region"):
        v["suggest_region"] = "<허용 리전>"
    v.setdefault("dataset_location", v.get("region", "<REGION>"))
    svcs = [s for s in re.split(r"[,\s]+", v.get("services") or "") if s]
    if not svcs:
        svcs = ["storage.googleapis.com"]
    v["services"] = ", ".join(svcs)
    v["services_yaml"] = "".join("    - serviceName: %s\n      methodSelectors:\n      - method: \"*\"\n" % s for s in svcs)
    apis = [a for a in re.split(r"[,\s]+", v.get("apis") or "") if a]
    v["apis"] = " ".join(apis) if apis else "<API>"
    v["apis_yaml"] = "\n".join("      - %s" % a for a in apis) if apis else "      - <API>"
    roles = [r for r in re.split(r"[,\s]+", v.get("roles") or "") if r.startswith("roles/")]
    v["roles"] = ", ".join(roles) if roles else "roles/owner"
    member = v.get("member") or "user:<ACCOUNT>"
    v["role_grants"] = "\n".join("gcloud projects add-iam-policy-binding %s --member=\"%s\" --role=\"%s\" --condition=None"
                                 % (v.get("project", "<PROJECT>"), member, r) for r in (roles or ["roles/owner"]))
    v["perimeter_hint"] = (" '%s'" % v["perimeter"]) if v.get("perimeter") else ""
    v.setdefault("allowed", "-")
    v.setdefault("key_project", v.get("project", "<PROJECT>"))
    v.setdefault("service_accounts", "ai-usage-caps-api, ai-usage-caps-enforcer")
    v.setdefault("sa_create_commands", "\n".join(
        "gcloud iam service-accounts create %s --project %s" % (n, v.get("project", "<PROJECT>"))
        for n in ("ai-usage-caps-api", "ai-usage-caps-enforcer", "ai-usage-caps-build")))
    v.setdefault("perimeter", "<PERIMETER>")
    v.setdefault("policy_id", "<ACCESS_POLICY_ID>")
    v.setdefault("project_number", "<PROJECT_NUMBER>")
    v["code_hint"] = (" (HTTP %s)" % v["code"]) if v.get("code") else ""
    v["build_hint"] = (" (로그: %s)" % v["log_url"]) if v.get("log_url") else ""
    v.setdefault("log_url", "출력의 'Logs are available at' URL 또는 Cloud Build 콘솔")
    v["quota_hint"] = (" (%s)" % v["quota"]) if v.get("quota") else ""
    cons = v.get("constraint") or "<CONSTRAINT>"
    v["constraint"] = cons
    v["constraint_short"] = cons.replace("constraints/", "")
    v.setdefault("permission", "<PERMISSION>")
    v.setdefault("message", "")
    return v


def fill(template: str, values: dict) -> str:
    try:
        return template.format_map(_Fill(values))
    except (ValueError, IndexError):
        return template


def _entry(gid: str, product: str) -> dict:
    base = dict(CATALOG.get(gid) or CATALOG["unknown"])
    over = (base.get("product") or {}).get(product) or {}
    base.update(over)
    return base


# --------------------------------------------------------------------------------------------------- the model
STATUS_TEXT = {
    "ok": ("[OK] 완료", "[OK] Completed"),
    "warn": ("[WARN] 완료(경고 {n})", "[WARN] Completed with {n} warning(s)"),
    "blocked": ("[BLOCKED] 중단(조치 필요 {n})", "[BLOCKED] Stopped ({n} action(s) required)"),
    "pf_ok": ("[OK] 설치 준비 완료", "[OK] Ready to install"),
    "pf_warn": ("[WARN] 설치 가능(경고 {n})", "[WARN] Ready with {n} warning(s)"),
    "pf_blocked": ("[BLOCKED] 설치 불가(조치 필요 {n})", "[BLOCKED] Not ready ({n} action(s) required)"),
    "dry_ok": ("[OK] 드라이런 완료(변경 없음)", "[OK] Dry run finished (nothing changed)"),
}


def _now():
    return _dt.datetime.now()


def build_model(st: dict, exit_code: int, lang: str = "ko") -> dict:
    ko = lang == "ko"
    li = 0 if ko else 1
    product = st["meta"].get("product") or "acp"
    pinfo = PRODUCTS.get(product, PRODUCTS["acp"])
    mode = st["meta"].get("mode") or "install"
    ctx = dict(st["ctx"])
    ctx.setdefault("product", pinfo["name"])
    imp_sa = _impersonated_sa_from_env()
    if imp_sa:
        ctx["account"] = "serviceAccount:" + imp_sa
        ctx["member"] = "serviceAccount:" + imp_sa
    elif ctx.get("account"):
        raw_acct = str(ctx["account"]).strip()
        if raw_acct.endswith(".gserviceaccount.com") and not raw_acct.startswith("serviceAccount:"):
            ctx["account"] = "serviceAccount:" + raw_acct
            ctx.setdefault("member", ctx["account"])

    raw_blocks = list(st["blocks"])
    # A run that failed for another reason than its recorded blockers: classify the error text as well.
    # Intended non-zero exits are results, not errors: the read-only check's 1 (warnings) / 2 (blocked), recorded by
    # the scripts as meta exit_intended (and, for older callers, any 1/2 of a preflight run).
    intended = str(exit_code) == str(st["meta"].get("exit_intended", "")) or (mode == "preflight" and exit_code in (1, 2))
    if exit_code not in (0,) and not st["stopped"] and not intended:
        err_text = "\n".join(st["errors"][-3:])
        step_lines = _last_step_lines(st["log_tail"])
        scoped_lines = _failing_log_scope(st["log_tail"])
        scoped_text = "\n".join(st["errors"][-3:] + scoped_lines)
        gid, params = classify(err_text)
        gid2, params2 = classify_lines(scoped_lines)
        if gid2 == "unknown":
            gid2, params2 = classify_lines(step_lines)
        if gid2 == "unknown":
            gid2, params2 = classify_lines(st["log_tail"])
        # A generic stop message ("container build failed", a raw gcloud error) with a more specific cause in the
        # output (VPC-SC, organization policy, quota, billing, disabled API) is reported as that cause.
        if gid == "unknown" and gid2 != "unknown" or (gid in GENERIC_IDS and gid2 in SPECIFIC_IDS):
            gid, params = gid2, params2
        # Scope parameter extraction to the failing command's error detail so unrelated earlier APIs/steps are not
        # scraped into remediation commands (P0-3). Only fall back to full log_tail for Cloud Build log URLs.
        for k, v in extract_params(gid, scoped_text).items():
            params.setdefault(k, v)
        if "log_url" not in params:
            m_url = _BUILD_URL_RE.search("\n".join(st["log_tail"]))
            if m_url:
                params["log_url"] = m_url.group(0)
        if gid not in {b["id"] for b in raw_blocks}:
            if st["errors"]:
                msg = st["errors"][-1]
            elif scoped_lines and _FAIL_START_RE.match(scoped_lines[0]):
                msg = "\n".join(scoped_lines[:12])
            elif st["cmds"]:
                msg = st["cmds"][-1]
            else:
                msg = "exit %d" % exit_code
            params.setdefault("message", mask(msg.splitlines()[0] if msg else "")[:300])
            raw_blocks.append({"id": gid, "detail": msg, "params": params})

    items, seen = [], set()
    for b in raw_blocks:
        entry = _entry(b["id"], product)
        values = dict(ctx)
        values.update({k: v for k, v in (b.get("params") or {}).items() if v != ""})
        values = _derived(values)
        key = (b["id"], values.get("project"), b.get("detail", "")[:80])
        if key in seen:
            continue
        seen.add(key)
        actions = [fill(a, values) for a in entry.get("actions") or []]
        cmds = [c for c in (b.get("commands") or []) if c]
        if cmds:
            actions = (["# 사전 점검이 제안한 정확한 조치 명령 (검토 후 실행):"] + cmds
                       + ["# 일반 안내:"] + actions)
        owner = b.get("params", {}).get("owner") or entry.get("owner", "installer")
        items.append({
            "id": b["id"],
            "title": entry["title"][li],
            "cause": mask(fill(entry["cause"][li], values)),
            "impact": mask(fill(entry["impact"][li], values)),
            "owner": owner,
            "owner_label": owner_label(owner, lang),
            "actions": [mask(a) for a in actions],
            "verify": [mask(fill(v, values)) for v in entry.get("verify") or []],
            "detail": mask(b.get("detail") or "")[:1500],
            "project": values.get("project", ""),
            "rerun_extra": entry.get("rerun_extra") or [],
            "warn_only": bool(b.get("warn_only")),
        })

    warnings = list(st["warn"])
    if exit_code == 0 and mode != "preflight":
        # Blockers the run continued past (--skip-preflight-blockers) are warnings of a finished install.
        for it in items:
            warnings.append("[%s] %s - %s" % (it["owner_label"], it["title"], it["cause"]))
        items = []
    items = [it for it in items if not it["warn_only"]]
    n_block, n_warn = len(items), len(warnings)
    if mode == "preflight":
        key = "pf_blocked" if n_block else ("pf_warn" if n_warn else "pf_ok")
    elif exit_code != 0 or n_block:
        key = "blocked"
        n_block = max(n_block, 1)
    elif mode == "dry-run":
        key = "dry_ok"
    else:
        key = "warn" if n_warn else "ok"
    status_text = STATUS_TEXT[key][li].format(n=n_block if "blocked" in key else n_warn)

    resume = resume_commands(st, product, items)
    progress = progress_of(st, exit_code, mode, product, ctx, lang)
    auto_items = [mask(a) for a in st["auto"]]
    if progress.get("created") == "none" and mode not in ("preflight", "dry-run"):
        auto_items = [
            a.replace("설치 스크립트가 자동으로 조치", "설치 시 자동 처리 예정")
             .replace("사전 점검 자동 대응:", "사전 점검 자동 대응 예정:")
            for a in auto_items
        ]
    model = {
        "schema": SCHEMA,
        "product": product,
        "product_name": pinfo["name"],
        "mode": mode,
        "status": key,
        "status_text": status_text,
        "exit_code": exit_code,
        "generated_at": _now().strftime("%Y-%m-%d %H:%M:%S"),
        "started_at": st["meta"].get("started", ""),
        "context": {k: mask(v) for k, v in ctx.items() if k in (
            "project", "projects", "project_number", "region", "dataset_location", "account", "caps_url",
            "caps_project", "service", "org_id", "managed_projects")},
        "auto": auto_items,
        "warnings": [mask(w) for w in warnings],
        "unverified": [mask(u) for u in st.get("unverified") or []],
        "blockers": items,
        "mails": mail_drafts(items, ctx, pinfo["name"], progress, lang),
        "resume": resume,
        "progress": progress,
        "log_tail": st["log_tail"] if (exit_code != 0 and any(i["id"] == "unknown" for i in items)) else [],
        "last_step": st["steps"][-1] if st["steps"] else "",
    }
    return model


def _package_version() -> str:
    """Reads __version__ from sibling __init__.py (stdlib-only; works when run directly as a script)."""
    init_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "__init__.py")
    try:
        with open(init_py, encoding="utf-8") as fh:
            m = re.search(r'^__version__\s*=\s*"([0-9A-Za-z.+-]+)"', fh.read(), re.M)
            if m:
                return m.group(1)
    except OSError:
        pass
    return ""


def _pinned_ref(st: dict, product: str) -> str:
    if product != "caps":
        return "main"
    ref = str((st.get("meta") or {}).get("ref") or os.environ.get("CAPS_API_REF") or "").strip()
    if ref and ref != "main":
        return ref
    ver = _package_version()
    return ("v" + ver) if ver else "main"


def progress_of(st, exit_code, mode, product, ctx, lang):
    ko = lang == "ko"
    td_ctx = dict(ctx)
    managed = str(ctx.get("managed_projects") or "").strip()
    td_ctx["managed_flag"] = (" --managed-projects %s" % shlex.quote(managed)) if managed else ""
    teardown = fill(PRODUCTS.get(product, PRODUCTS["acp"])["teardown"], _Fill(td_ctx))
    last = st["steps"][-1] if st["steps"] else ""
    if mode in ("preflight", "dry-run"):
        return {"created": "none", "teardown": "",
                "text": ("읽기 전용 점검/드라이런이었습니다: 아무 리소스도 만들거나 바꾸지 않았습니다." if ko else
                         "Read-only check / dry run: nothing was created or changed.")}
    if exit_code == 0:
        return {"created": "all", "teardown": teardown,
                "text": ("설치가 끝났습니다. 같은 명령을 다시 실행하면 설정이 갱신됩니다. 모두 제거하려면: %s" % teardown if ko else
                         "Installed. Re-running updates it in place. To remove everything: %s" % teardown)}
    if not st["changes"]:
        return {"created": "none", "teardown": "",
                "text": ("리소스 생성 단계에 들어가기 전에 멈췄습니다: 설치 리소스는 아무것도 만들지 않았습니다(롤백 불필요). "
                         "조치 후 같은 명령을 다시 실행하세요." if ko else
                         "Stopped before any resource was created (no rollback needed). Fix and re-run.")}
    return {"created": "partial", "teardown": teardown, "last_step": last,
            "text": ("'%s' 단계까지 진행한 뒤 멈췄습니다. 이미 만든 리소스는 그대로 두어도 안전하며, 조치 후 같은 명령을 다시 실행하면 "
                     "이어서(멱등) 진행합니다. 설치를 포기하고 모두 지우려면: %s" % (last, teardown) if ko else
                     "Stopped during '%s'. Resources created so far are safe to keep; re-running continues "
                     "(idempotent). To remove everything: %s" % (last, teardown))}


def resume_commands(st: dict, product: str, items: list) -> dict:
    pinfo = PRODUCTS.get(product, PRODUCTS["acp"])
    entry = st["meta"].get("entry") or "install"
    mode = st["meta"].get("mode") or "install"
    root = st["meta"].get("root") or pinfo["install_dir"]
    args = list(st["args"])
    install_args = [a for a in args if a not in ("--preflight-only", "--dry-run")]
    # P0-2: never recommend --grant-org-roles when the caller lacks organization IAM permissions, when org
    # permissions could not be verified, or when the user explicitly ran install/deploy without --grant-org-roles.
    no_org_rights = (
        any(str(it.get("id") or "") == "caller_missing_org_roles" for it in items)
        or st.get("org_grant_capable") is False
    )
    if no_org_rights:
        install_args = [a for a in install_args if a != "--grant-org-roles"]
    if (product == "caps" and mode == "preflight" and "--grant-org-roles" not in install_args
            and not no_org_rights and st.get("org_grant_capable") is True):
        notify_only = False
        for i, a in enumerate(install_args):
            if a == "--enforcement-backend" and i + 1 < len(install_args) and install_args[i + 1] == "notify_only":
                notify_only = True
            elif a == "--enforcement-backend=notify_only":
                notify_only = True
        if not notify_only:
            install_args.append("--grant-org-roles")
    check_args = install_args + ["--preflight-only"]
    extras = []
    for it in items:
        for x in it.get("rerun_extra") or []:
            extras.append(x)

    def q(seq):
        return " ".join(shlex.quote(a) if not re.match(r"^<[A-Z_]+>$", a) else a for a in mask_args(seq))
    script = "scripts/%s.sh" % (entry if entry in ("install", "deploy", "prepare") else "install")
    out = {"entry": entry, "args_masked": mask_args(args)}
    if entry == "install":
        ref = _pinned_ref(st, product)
        install_url = pinfo["install_url"].format(ref=ref) if "{ref}" in pinfo["install_url"] else pinfo["install_url"]
        ref_prefix = ("CAPS_API_REF=%s " % shlex.quote(ref)) if (product == "caps" and ref and ref != "main") else ""
        out["install"] = ("%sbash <(curl -fsSL %s) %s" % (ref_prefix, install_url, q(install_args))).rstrip()
        out["install_local"] = ("cd %s && %s %s" % (shlex.quote(root) if not root.startswith("~") else root, script,
                                                    q(install_args))).rstrip()
        out["preflight"] = ("%sbash <(curl -fsSL %s) %s" % (ref_prefix, install_url, q(check_args))).rstrip()
    else:
        out["install"] = ("cd %s && %s %s" % (shlex.quote(root) if not root.startswith("~") else root, script,
                                              q(install_args))).rstrip()
        out["install_local"] = ""
        out["preflight"] = ("cd %s && %s %s" % (shlex.quote(root) if not root.startswith("~") else root, script,
                                                q(check_args))).rstrip()
    out["extra_hint"] = " ".join(dict.fromkeys(extras)) if extras else ""
    return out


def _format_scope_target(targets: list, hub_project: str, lang: str = "ko") -> tuple:
    """(subject_scope, body_scope) labelling organizations/<ID> as 조직/organization instead of 프로젝트/project."""
    ko = lang == "ko"
    clean = [str(t) for t in targets if t]
    if not clean and hub_project:
        clean = [hub_project]
    joined = ", ".join(clean)
    if clean and all(t.startswith("organizations/") for t in clean):
        if ko:
            hub_part = (" (허브 프로젝트: %s)" % hub_project) if hub_project else ""
            lbl = "조직: %s%s" % (joined, hub_part)
            return lbl, lbl
        hub_part = (" (hub project: %s)" % hub_project) if hub_project else ""
        return "organization: %s%s" % (joined, hub_part), "organization %s%s" % (joined, hub_part)
    if clean and all(t.startswith("folders/") for t in clean):
        if ko:
            hub_part = (" (허브 프로젝트: %s)" % hub_project) if hub_project else ""
            lbl = "폴더: %s%s" % (joined, hub_part)
            return lbl, lbl
        hub_part = (" (hub project: %s)" % hub_project) if hub_project else ""
        return "folder: %s%s" % (joined, hub_part), "folder %s%s" % (joined, hub_part)
    if clean and all(t.startswith("billingAccounts/") for t in clean):
        if ko:
            hub_part = (" (허브 프로젝트: %s)" % hub_project) if hub_project else ""
            lbl = "결제 계정: %s%s" % (joined, hub_part)
            return lbl, lbl
        hub_part = (" (hub project: %s)" % hub_project) if hub_project else ""
        return "billing account: %s%s" % (joined, hub_part), "billing account %s%s" % (joined, hub_part)
    if ko:
        return "프로젝트: %s" % joined, "프로젝트 %s" % joined
    return "project: %s" % joined, "project %s" % joined


def mail_drafts(items, ctx, product_name, progress, lang):
    ko = lang == "ko"
    by_owner = {}
    for it in items:
        if it["owner"] == "installer":
            continue
        by_owner.setdefault(it["owner"], []).append(it)
    mails = []
    account = ctx.get("account", "")
    project = ctx.get("project", "")
    for owner in OWNER_ORDER:
        group = by_owner.get(owner)
        if not group:
            continue
        label = owner_label(owner, lang)
        projects = sorted({it["project"] for it in group if it["project"]}) or [project]
        subj_scope, body_scope = _format_scope_target(projects, project, lang)
        if ko:
            subject = "[요청] %s 설치를 위한 %s 조치 요청 (%s)" % (product_name, label, subj_scope)
            lines = ["%s님, 안녕하세요." % label, "",
                     "%s 설치 작업(%s%s) 중 아래 %d건은 %s 권한이 필요해 진행하지 못했습니다. 조치를 부탁드립니다."
                     % (product_name, body_scope, (", %s" % ctx["region"]) if ctx.get("region") else "",
                        len(group), label),
                     "(%s)" % progress.get("text", ""), ""]
            for i, it in enumerate(group, 1):
                lines.append("%d. %s" % (i, it["title"]))
                lines.append("   - 원인: %s" % it["cause"])
                lines.append("   - 영향: %s" % it["impact"])
                lines.append("   - 요청 조치:")
                for a in it["actions"]:
                    for ln in a.splitlines():
                        lines.append("       %s" % ln)
                if it["verify"]:
                    lines.append("   - 확인 방법: %s" % " / ".join(it["verify"]))
                lines.append("")
            lines += ["조치가 끝나면 회신 부탁드립니다. 회신을 받는 대로 같은 설치 명령을 다시 실행하겠습니다.", "",
                      "감사합니다.", "설치 담당: %s" % (account or "<설치 담당자>")]
        else:
            subject = "[Request] %s install: action needed from %s (%s)" % (product_name, label, subj_scope)
            lines = ["Hello %s," % label, "",
                     "While installing %s in %s, the %d item(s) below need your permissions. Could you take "
                     "care of them?" % (product_name, body_scope, len(group)), "(%s)" % progress.get("text", ""),
                     ""]
            for i, it in enumerate(group, 1):
                lines += ["%d. %s" % (i, it["title"]), "   - Cause: %s" % it["cause"], "   - Impact: %s" % it["impact"],
                          "   - Requested action:"]
                for a in it["actions"]:
                    lines += ["       %s" % ln for ln in a.splitlines()]
                if it["verify"]:
                    lines.append("   - Verify: %s" % " / ".join(it["verify"]))
                lines.append("")
            lines += ["Please reply when done and I will re-run the installer.", "", "Thanks,",
                      account or "<installer>"]
        mails.append({"owner": owner, "owner_label": label, "subject": mask(subject), "body": mask("\n".join(lines))})
    return mails


def _auto_label(m: dict, lang: str = "ko") -> str:
    ko = lang == "ko"
    if m.get("mode") in ("preflight", "dry-run"):
        return "자동 처리 예정" if ko else "Will be handled automatically"
    if (m.get("progress") or {}).get("created") == "none":
        return "설치 시 자동으로 처리할 것" if ko else "Will be handled automatically on install"
    return "자동으로 처리한 것" if ko else "Handled automatically"


# ------------------------------------------------------------------------------------------------- rendering
def render_markdown(m: dict, lang: str = "ko") -> str:
    ko = lang == "ko"
    T = (lambda k, e: k if ko else e)
    c = m["context"]
    out = ["# %s %s" % (m["product_name"], T("설치 결과 리포트", "install report") if m["mode"] != "preflight"
                         else T("설치 사전 점검 리포트", "preflight report")), ""]
    out.append("> %s: **%s**" % (T("상태", "Status"), m["status_text"]))
    out.append("")
    rows = [(T("프로젝트", "Project"), c.get("projects") or c.get("project", "")), (T("리전", "Region"), c.get("region", "")),
            (T("설치 계정", "Installer account"), c.get("account", "")), (T("모드", "Mode"), m["mode"]),
            (T("종료 코드", "Exit code"), str(m["exit_code"])), (T("작성 시각", "Generated"), m["generated_at"])]
    if c.get("caps_url"):
        rows.append(("Caps API", c["caps_url"]))
    out += ["| %s | %s |" % (T("항목", "Field"), T("값", "Value")), "|---|---|"]
    out += ["| %s | %s |" % (k, (v or "-").replace("|", "/")) for k, v in rows]
    out.append("")
    auto_label = _auto_label(m, lang)
    out.append("## 1. %s" % T("한눈에 보기", "Summary"))
    out.append("")
    out.append("- %s: %d" % (auto_label, len(m["auto"])))
    out.append("- %s: %d" % (T("경고", "Warnings"), len(m["warnings"])))
    out.append("- %s: %d" % (T("조치 필요(막힌 항목)", "Blockers"), len(m["blockers"])))
    if m.get("unverified"):
        out.append("- %s: %d" % (T("확인 불가(통과 아님)", "Could not verify (not a pass)"), len(m["unverified"])))
    out.append("- %s: %s" % (T("진행 상태", "Progress"), m["progress"]["text"]))
    out.append("")
    out.append("## 2. %s" % auto_label)
    out.append("")
    out += ["- %s" % a for a in m["auto"]] or ["- %s" % T("없음", "none")]
    out.append("")
    if m["warnings"]:
        out.append("## %s" % T("경고", "Warnings"))
        out.append("")
        out += ["- %s" % w for w in m["warnings"]]
        out.append("")
    if m.get("unverified"):
        out.append("## %s" % T("확인 불가 항목 (통과로 보지 마세요)", "Could not verify (do not read as a pass)"))
        out.append("")
        out.append(T("아래 항목은 점검 계정의 권한 부족·API 미활성·VPC-SC 등으로 조회하지 못했습니다. 문제가 없다는 뜻이 아닙니다: "
                     "해당 역할(예: roles/orgpolicy.policyViewer, roles/iam.securityReviewer, "
                     "roles/accesscontextmanager.policyReader)을 받은 뒤 --preflight-only 로 다시 점검하거나 담당자에게 확인을 "
                     "요청하세요.",
                     "These conditions could not be read (missing permission, disabled API, VPC-SC). This does not "
                     "mean they are fine: get the viewer roles and re-run --preflight-only, or ask the owner."))
        out.append("")
        out += ["- %s" % u for u in m["unverified"]]
        out.append("")
    out.append("## 3. %s" % T("막힌 항목과 조치 방법", "Blockers and how to fix them"))
    out.append("")
    if not m["blockers"]:
        out.append(T("막힌 항목이 없습니다.", "Nothing is blocking."))
        out.append("")
    else:
        out += ["| # | ID | %s | %s |" % (T("항목", "Item"), T("담당자", "Owner")), "|---|---|---|---|"]
        for i, it in enumerate(m["blockers"], 1):
            out.append("| %d | `%s` | %s | %s |" % (i, it["id"], it["title"].replace("|", "/"), it["owner_label"]))
        out.append("")
        for i, it in enumerate(m["blockers"], 1):
            out.append("### 3.%d %s (`%s`)" % (i, it["title"], it["id"]))
            out.append("")
            out.append("- **%s**: %s" % (T("원인", "Cause"), it["cause"]))
            out.append("- **%s**: %s" % (T("영향", "Impact"), it["impact"]))
            out.append("- **%s**: %s" % (T("담당자", "Owner"), it["owner_label"]))
            if it["project"]:
                if str(it["project"]).startswith("organizations/"):
                    hub_p = c.get("project") or ""
                    val = ("%s (%s: %s)" % (it["project"], T("허브 프로젝트", "hub project"), hub_p)) if hub_p else it["project"]
                    out.append("- **%s**: %s" % (T("조직", "Organization"), val))
                else:
                    out.append("- **%s**: %s" % (T("프로젝트", "Project"), it["project"]))
            out.append("- **%s**:" % T("조치", "Action"))
            out.append("")
            out.append("```bash")
            out += it["actions"]
            out.append("```")
            out.append("")
            out.append("- **%s**:" % T("확인 방법", "Verify"))
            out.append("")
            out.append("```bash")
            out += it["verify"]
            out.append("```")
            out.append("")
            out.append("- **%s**: %s" % (T("재실행", "Re-run"), T("아래 5장의 명령", "the command in section 5")))
            if it["detail"]:
                out.append("")
                out.append("<details><summary>%s</summary>" % T("원문 메시지", "Original message"))
                out.append("")
                out.append("```text")
                out.append(it["detail"])
                out.append("```")
                out.append("")
                out.append("</details>")
            out.append("")
    out.append("## 4. %s" % T("담당자별 요청 메일 초안", "Request mail drafts by owner"))
    out.append("")
    if not m["mails"]:
        out.append(T("다른 담당자에게 요청할 항목이 없습니다 (설치자가 직접 조치 가능).",
                     "Nothing needs another team (the installer can fix everything)."))
        out.append("")
    for mail in m["mails"]:
        out.append("### %s %s" % (T("받는 사람:", "To:"), mail["owner_label"]))
        out.append("")
        out.append("```text")
        out.append("%s %s" % (T("제목:", "Subject:"), mail["subject"]))
        out.append("")
        out.append(mail["body"])
        out.append("```")
        out.append("")
    r = m["resume"]
    out.append("## 5. %s" % T("%s (그대로 복사)" % rerun_label(m, "ko"), "%s (copy as is)" % rerun_label(m, "en")))
    out.append("")
    out.append("```bash")
    out.append(r["install"])
    out.append("```")
    if r.get("install_local"):
        out.append("")
        out.append(T("이미 내려받은 체크아웃에서:", "From the existing checkout:"))
        out.append("")
        out.append("```bash")
        out.append(r["install_local"])
        out.append("```")
    out.append("")
    out.append(T("설치 전에 다시 점검만 하려면 (아무것도 만들지 않음):", "Check again without creating anything:"))
    out.append("")
    out.append("```bash")
    out.append(r["preflight"])
    out.append("```")
    if r.get("extra_hint"):
        out.append("")
        out.append(T("항목에 따라 다음 인자를 추가/변경하세요: `%s`", "Depending on the fix, add/change: `%s`") % r["extra_hint"])
    out.append("")
    out.append(T("비밀값(API 키·비밀번호)은 리포트에 남기지 않습니다(****). 환경변수로 넘긴 키는 다시 export 해야 할 수 있습니다.",
                 "Secret values (API keys, passwords) are never written here (****)."))
    out.append("")
    out.append("## 6. %s" % T("어디까지 만들었나 / 롤백", "What was created / rollback"))
    out.append("")
    out.append(m["progress"]["text"])
    if m["last_step"]:
        out.append("")
        out.append("- %s: %s" % (T("마지막 단계", "Last step"), m["last_step"]))
    out.append("")
    if m["log_tail"]:
        out.append("## 7. %s" % T("마지막 로그 40줄", "Last 40 log lines"))
        out.append("")
        out.append("```text")
        out += m["log_tail"]
        out.append("```")
        out.append("")
    return mask("\n".join(out)) + "\n"


def _short(text: str, width: int = 110) -> str:
    """First sentence (up to the first '. ' / ': ' / '다. ') of TEXT, ending with '…' when it is longer than WIDTH."""
    text = " ".join(str(text or "").split())
    m = re.search(r"(다\.|\.|:)(\s|$)", text)
    if m and m.end() >= 20:
        first = text[:m.start() + len(m.group(1))].rstrip(":")
        text = first if len(first) < len(text) else text
    if len(text) > width:
        cut = text[:width - 1]
        if " " in cut[width // 2:]:
            cut = cut[:cut.rindex(" ")]
        text = cut.rstrip(" ,·(") + "…"
    return text


def rerun_label(m: dict, lang: str = "ko") -> str:
    """Label of the command to run next: install (read-only check passed, dry run), re-run/upgrade (installed), or
    re-run after fixing (stopped / blocked)."""
    ko = lang == "ko"
    if m["status"] in ("blocked", "pf_blocked"):
        return "조치 후 재실행 명령" if ko else "Re-run after fixing"
    if m["status"] in ("pf_ok", "pf_warn", "dry_ok"):
        return "설치 명령" if ko else "Install command"
    return "재실행(업그레이드) 명령" if ko else "Re-run (upgrade) command"


def _more(n: int, lang: str) -> str:
    return ("   · … 외 %d건 (리포트 참고)" % n) if lang == "ko" else ("   · … and %d more (see the report)" % n)


def render_box(m: dict, path: str, lang: str = "ko") -> str:
    ko = lang == "ko"
    T = (lambda k, e: k if ko else e)
    bar = "═" * 78
    out = ["", bar, "  %s %s: %s" % (m["product_name"], T("설치 결과", "result") if m["mode"] != "preflight"
                                      else T("사전 점검 결과", "preflight"), m["status_text"]), bar]
    if m["auto"]:
        auto_label = _auto_label(m, lang)
        out.append("  %s (%d)" % (auto_label, len(m["auto"])))
        for a in m["auto"][:6]:
            out.append("   · %s" % _short(a))
        if len(m["auto"]) > 6:
            out.append(_more(len(m["auto"]) - 6, lang))
    if m["warnings"]:
        out.append("  %s (%d)" % (T("경고", "Warnings"), len(m["warnings"])))
        for w in m["warnings"][:4]:
            out.append("   · %s" % _short(w))
        if len(m["warnings"]) > 4:
            out.append(_more(len(m["warnings"]) - 4, lang))
    if m.get("unverified"):
        out.append("  %s (%d)" % (T("확인 불가 - 통과 아님(리포트 참고)", "Could not verify - not a pass (see the report)"),
                                  len(m["unverified"])))
        for u in m["unverified"][:3]:
            out.append("   · %s" % _short(u))
    if m["blockers"]:
        out.append("  %s (%d)" % (T("조치가 필요한 항목", "Action required"), len(m["blockers"])))
        for i, it in enumerate(m["blockers"], 1):
            out.append("   %d. [%s] %s" % (i, it["owner_label"], it["title"]))
            out.append("      %s" % _short(it["cause"], 160))
        if m["mails"]:
            out.append("  %s: %s" % (T("담당자별 요청 메일 초안", "Mail drafts"),
                                     ", ".join(x["owner_label"] for x in m["mails"])))
    out.append("  %s" % _truncate_word(m["progress"]["text"], 280))
    out.append("  %s:" % rerun_label(m, lang))
    out.append("    %s" % m["resume"]["install"])
    if path:
        out.append("  %s: %s" % (T("리포트", "Report"), path))
    out.append(bar)
    return mask("\n".join(out)) + "\n"


def report_path(out_dir: str, fmt: str, now=None) -> str:
    now = now or _now()
    base = "install-report-%s" % now.strftime("%Y%m%d-%H%M")
    ext = ".json" if fmt == "json" else ".md"
    path = os.path.join(out_dir, base + ext)
    n = 2
    while os.path.exists(path):
        path = os.path.join(out_dir, "%s-%d%s" % (base, n, ext))
        n += 1
    return path


def write_report(state_dir: str, exit_code: int, fmt: str = "md", lang: str = "ko", out_dir: str = "") -> tuple:
    st = load_state(state_dir)
    model = build_model(st, exit_code, lang)
    candidates = [d for d in (out_dir, os.getcwd(), st["meta"].get("root", ""), os.path.expanduser("~"), "/tmp") if d]
    path = ""
    for d in candidates:
        if os.path.isdir(d) and os.access(d, os.W_OK):
            path = report_path(d, fmt)
            break
    if fmt == "json":
        model = mask_obj(model)
        text = json.dumps(model, ensure_ascii=False, indent=2) + "\n"
    else:
        text = render_markdown(model, lang)
    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path, model


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="install_guide.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report")
    r.add_argument("--state", required=True)
    r.add_argument("--exit-code", type=int, default=0)
    r.add_argument("--format", choices=("md", "json"), default="md")
    r.add_argument("--lang", choices=("ko", "en"), default="ko")
    r.add_argument("--out-dir", default="")
    r.add_argument("--no-box", action="store_true")
    sub.add_parser("classify")
    g = sub.add_parser("ingest-preflight")
    g.add_argument("--state", required=True)
    g.add_argument("--json", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "classify":
        gid, params = classify(sys.stdin.read())
        print(json.dumps(mask_obj({"id": gid, "params": params}), ensure_ascii=False))
        return 0
    if a.cmd == "ingest-preflight":
        with open(os.path.join(a.state, "events.tsv"), "a", encoding="utf-8") as fh:
            fh.write("pfjson\t%s\n" % a.json.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n"))
        return 0
    path, model = write_report(a.state, a.exit_code, a.format, a.lang, a.out_dir)
    if not a.no_box:
        sys.stderr.write(render_box(model, path, a.lang))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
