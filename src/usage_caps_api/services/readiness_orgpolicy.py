"""Readiness category `orgpolicy`: effective Organization Policies that decide whether (and how) the product works.

Ported from the reference `preflight_org_policies` (scripts/lib/common.sh) and extended for hub-and-spoke:
resource locations (hub region & dataset location verdict), domain restricted sharing (legacy + managed),
Cloud Run invoker IAM / ingress / VPC egress / Binary Authorization, CMEK, restricted services (gcp.restrictServiceUsage
and legacy serviceuser.services), Cloud Build worker pools, already-satisfied constraints, the model-governance
constraint `vertexai.allowedModels` (current values and inheritance), and organization custom constraints that target
resource types this product creates.

Every finding also records an "adaptation" (Run.adaptations) the install scripts use to adapt automatically, e.g.
`no_invoker_iam_check` under DRS or `vpc_egress_required` under run.allowedVPCEgress.
"""

from __future__ import annotations

from .readiness_core import (DOCS, ORGPOLICY_V2, check, cmd_enable, loc_verdict, normalize_policy, skipped,
                             suggest_regions)
from .readiness_project import HUB_APIS, managed_apis

IAM_V1 = "https://iam.googleapis.com/v1"
BUILD_SA_ID = "ai-usage-caps-build"  # scripts/lib/common.sh cloud_build_image

LIST_HUB = ("gcp.resourceLocations", "iam.allowedPolicyMemberDomains", "run.allowedIngress", "run.allowedVPCEgress",
            "run.allowedBinaryAuthorizationPolicies", "gcp.restrictNonCmekServices", "gcp.restrictServiceUsage",
            "serviceuser.services", "cloudbuild.allowedWorkerPools", "vertexai.allowedModels",
            "gcp.restrictCmekCryptoKeyProjects")
BOOLEAN_HUB = ("storage.publicAccessPrevention", "storage.uniformBucketLevelAccess",
               "iam.disableServiceAccountKeyCreation", "iam.automaticIamGrantsForDefaultServiceAccounts",
               "iam.managed.disableServiceAccountKeyCreation",
               "iam.managed.preventPrivilegedBasicRolesForDefaultServiceAccounts",
               "cloudbuild.disableCreateDefaultServiceAccount", "cloudbuild.useBuildServiceAccount",
               "cloudbuild.useComputeServiceAccount")
SA_CREATION = ("iam.disableServiceAccountCreation", "iam.managed.disableServiceAccountCreation")
MANAGED_CONSTRAINTS = ("run.managed.requireInvokerIam", "iam.managed.allowedPolicyMembers")
LIST_MANAGED = ("gcp.resourceLocations", "iam.allowedPolicyMemberDomains", "gcp.restrictNonCmekServices",
                "gcp.restrictServiceUsage", "serviceuser.services", "vertexai.allowedModels")
MANAGED_MANAGED = ("iam.managed.allowedPolicyMembers",)

# cloudbuild.googleapis.com is not a valid value of gcp.restrictNonCmekServices (the Organization Policy API rejects it:
# INVALID_GOOGLE_MANAGED_CONSTRAINT); Cloud Build is therefore never blocked by this constraint.
CMEK_SERVICES_HUB = {"storage.googleapis.com", "bigquery.googleapis.com", "secretmanager.googleapis.com",
                     "artifactregistry.googleapis.com", "run.googleapis.com", "logging.googleapis.com",
                     "pubsub.googleapis.com", "cloudscheduler.googleapis.com"}
# Cloud Logging CMEK requires org/folder-level `gcloud logging settings update`, NOT `--kms-key` / ensure_cmek.
CMEK_SERVICES_UNMANAGED = frozenset({"logging.googleapis.com"})
CMEK_SERVICES_DATASET = {"bigquery.googleapis.com"}

# Resource types this product creates or modifies (custom constraints that target them may block install/operation).
PRODUCT_RESOURCE_TYPES = ("run.googleapis.com/", "iam.googleapis.com/", "bigquery.googleapis.com/",
                          "logging.googleapis.com/", "pubsub.googleapis.com/", "storage.googleapis.com/",
                          "cloudscheduler.googleapis.com/", "secretmanager.googleapis.com/",
                          "artifactregistry.googleapis.com/", "orgpolicy.googleapis.com/",
                          "cloudquotas.googleapis.com/", "discoveryengine.googleapis.com/")

TITLES = {
    "gcp.resourceLocations": ("리소스 위치 제한", "Resource location restriction"),
    "iam.allowedPolicyMemberDomains": ("도메인 제한 공유(DRS)", "Domain restricted sharing"),
    "run.managed.requireInvokerIam": ("Cloud Run 호출자 IAM 강제", "Cloud Run invoker IAM required"),
    "run.allowedIngress": ("Cloud Run 인그레스 제한", "Cloud Run allowed ingress"),
    "run.allowedVPCEgress": ("Cloud Run VPC 송신 강제", "Cloud Run VPC egress"),
    "run.allowedBinaryAuthorizationPolicies": ("Binary Authorization 강제", "Binary Authorization required"),
    "gcp.restrictNonCmekServices": ("CMEK 강제", "CMEK required"),
    "gcp.restrictServiceUsage": ("서비스 사용 제한", "Restricted service usage"),
    "serviceuser.services": ("서비스 사용 제한(레거시)", "Restricted services (legacy)"),
    "cloudbuild.allowedWorkerPools": ("Cloud Build 워커 풀 제한", "Cloud Build worker pools"),
    "vertexai.allowedModels": ("Gemini Platform 허용 모델 정책", "Gemini Platform allowed models policy"),
    "storage.publicAccessPrevention": ("버킷 공개 차단", "Storage public access prevention"),
    "storage.uniformBucketLevelAccess": ("균일 버킷 접근", "Uniform bucket-level access"),
    "iam.disableServiceAccountKeyCreation": ("서비스 계정 키 생성 금지", "Service account key creation disabled"),
    "iam.automaticIamGrantsForDefaultServiceAccounts": ("기본 SA 자동 권한 금지",
                                                        "No automatic grants for default service accounts"),
    "iam.managed.disableServiceAccountKeyCreation": ("서비스 계정 키 생성 금지(관리형)",
                                                     "Service account key creation disabled (managed)"),
    "iam.managed.preventPrivilegedBasicRolesForDefaultServiceAccounts": (
        "기본 SA 기본 역할 금지(관리형)", "No privileged basic roles for default service accounts (managed)"),
    "cloudbuild.disableCreateDefaultServiceAccount": ("Cloud Build 기본 SA 생성 안 함",
                                                      "Cloud Build default service account not created"),
    "cloudbuild.useBuildServiceAccount": ("Cloud Build 레거시 SA 사용 정책", "Cloud Build legacy service account policy"),
    "cloudbuild.useComputeServiceAccount": ("Cloud Build 가 Compute 기본 SA 사용",
                                            "Cloud Build uses the Compute default service account"),
    "iam.disableServiceAccountCreation": ("서비스 계정 생성 금지", "Service account creation disabled"),
    "gcp.restrictCmekCryptoKeyProjects": ("CMEK 키 프로젝트 제한", "CMEK key project restriction"),
    "compute.restrictVpcPeering": ("VPC 피어링 제한", "VPC peering restriction"),
}

# Why an enforced "hygiene" constraint does not affect this product (facts of scripts/deploy.sh and
# scripts/lib/common.sh cloud_build_image): (English, Korean).
SATISFIED_REASON = {
    "storage.publicAccessPrevention": (
        "buckets are created with --public-access-prevention and never made public",
        "버킷을 --public-access-prevention 으로 만들고 공개하지 않습니다"),
    "storage.uniformBucketLevelAccess": (
        "buckets are created with --uniform-bucket-level-access",
        "버킷을 --uniform-bucket-level-access 로 만듭니다"),
    "iam.disableServiceAccountKeyCreation": (
        "no service account key is created (Cloud Run uses attached service accounts)",
        "서비스 계정 키를 만들지 않습니다(Cloud Run 에 서비스 계정을 직접 연결)"),
    "iam.managed.disableServiceAccountKeyCreation": (
        "no service account key is created (Cloud Run uses attached service accounts)",
        "서비스 계정 키를 만들지 않습니다(Cloud Run 에 서비스 계정을 직접 연결)"),
    "iam.automaticIamGrantsForDefaultServiceAccounts": (
        "the default Compute / Cloud Build service accounts are not used: the image build runs as the dedicated "
        "ai-usage-caps-build service account and Cloud Run as ai-usage-caps-api / ai-usage-caps-enforcer",
        "기본 Compute/Cloud Build 서비스 계정을 쓰지 않습니다(빌드는 전용 ai-usage-caps-build, 실행은 전용 서비스 계정)"),
    "iam.managed.preventPrivilegedBasicRolesForDefaultServiceAccounts": (
        "the default Compute / Cloud Build service accounts are not used (dedicated build and runtime service accounts)",
        "기본 Compute/Cloud Build 서비스 계정을 쓰지 않습니다(전용 빌드·실행 서비스 계정)"),
    "cloudbuild.disableCreateDefaultServiceAccount": (
        "the build names its own service account (ai-usage-caps-build) in the build config, so the Cloud Build "
        "default service account is not needed",
        "빌드 설정에 전용 서비스 계정(ai-usage-caps-build)을 지정하므로 Cloud Build 기본 서비스 계정이 필요 없습니다"),
    "cloudbuild.useBuildServiceAccount": (
        "the build names its own service account (ai-usage-caps-build), so the choice of default build service "
        "account does not matter",
        "빌드 설정에 전용 서비스 계정을 지정하므로 기본 빌드 서비스 계정 선택과 무관합니다"),
    "cloudbuild.useComputeServiceAccount": (
        "the build names its own service account (ai-usage-caps-build), so the choice of default build service "
        "account does not matter",
        "빌드 설정에 전용 서비스 계정을 지정하므로 기본 빌드 서비스 계정 선택과 무관합니다"),
}


def _cid(constraint: str) -> str:
    return "orgpolicy.%s" % constraint


def _policy_summary(p: dict) -> str:
    parts = []
    if p.get("all"):
        parts.append("all=%s" % p["all"])
    if p.get("raw_allowed") or p.get("allowed"):
        parts.append("allowed: %s" % ", ".join((p.get("raw_allowed") or p.get("allowed"))[:5]))
    if p.get("raw_denied") or p.get("denied"):
        parts.append("denied: %s" % ", ".join((p.get("raw_denied") or p.get("denied"))[:5]))
    return "; ".join(parts) or "-"


def _with_conditional(item: dict, p: dict | None, name: str, *, downgrade_pass: bool = True) -> dict:
    if not (p and p.get("conditional")):
        return item
    if downgrade_pass and item.get("status") == "pass":
        item["status"] = "warn"
    note = (" Note: %s contains conditional rule(s) (CEL) that cannot be evaluated statically; "
            "verify the effective policy on this project." % name)
    if note.strip() not in item.get("detail", ""):
        item["detail"] = (item.get("detail", "") + note)[:2000]
    item.setdefault("data", {})["conditional"] = True
    return item


def _fetch(run, pid: str, constraints) -> dict:
    """{constraint: (normalized|None, raw|None, err|None)} read in parallel."""
    resource = "projects/%s" % pid
    tasks = {c: (lambda c=c: run.effective_policy(resource, c)) for c in constraints}
    res = run.parallel(tasks)
    out = {}
    for c in constraints:
        ok, value = res.get(c, (False, None))
        out[c] = value if ok and isinstance(value, tuple) else (None, None, value)
    return out


def _unsupported(err) -> bool:
    """Unknown constraint (managed constraint not rolled out, typo): treat as 'not set'."""
    return getattr(err, "kind", "") in ("not_found", "invalid")


def orgpolicy_checks(run, pid: str) -> list[dict]:
    hub = run.is_hub(pid)
    constraints = (LIST_HUB + BOOLEAN_HUB + SA_CREATION + MANAGED_CONSTRAINTS) if hub else (LIST_MANAGED + MANAGED_MANAGED)
    res = _fetch(run, pid, constraints)
    readable = {c: v for c, v in res.items() if v[2] is None or _unsupported(v[2])}
    if not readable:
        err = next((v[2] for v in res.values() if v[2] is not None), None)
        run.set_fact(pid, "orgpolicy_readable", False)
        cmds = []
        if run.api_enabled(pid, "orgpolicy.googleapis.com") is False:
            cmds.append(cmd_enable(pid, ["orgpolicy.googleapis.com"]))
        return [skipped("orgpolicy.read", "orgpolicy", "조직 정책 조회", "Organization policies readable", err,
                        what="effective organization policies (roles/orgpolicy.policyViewer)", commands=cmds,
                        impact=["readiness", "model_governance"], docs_url=DOCS["orgpolicy"])]
    run.set_fact(pid, "orgpolicy_readable", True)

    def pol(name):
        norm, raw, err = res.get(name, (None, None, None))
        if err is not None and not _unsupported(err):
            return None, err
        return norm or {"set": False, "allowed": [], "denied": [], "all": "", "enforced": False,
                        "conditional": False, "conditional_rules": [], "raw_allowed": [], "raw_denied": []}, None

    out: list[dict] = []
    out.extend(_resource_locations(run, pid, pol))
    out.extend(_drs(run, pid, pol))
    if hub:
        out.extend(_cloud_run(run, pid, pol))
        out.extend(_cloudbuild(run, pid, pol))
        out.extend(_satisfied(run, pid, pol))
        out.extend(_sa_creation(run, pid, pol))
    out.extend(_cmek(run, pid, pol))
    if hub:
        out.extend(_cmek_key_projects(run, pid, pol))
    out.extend(_service_usage(run, pid, pol))
    out.extend(_allowed_models(run, pid, pol))
    return out


# -- 1. resource locations ----------------------------------------------------------

def _resource_locations(run, pid, pol) -> list[dict]:
    title = TITLES["gcp.resourceLocations"]
    p, err = pol("gcp.resourceLocations")
    cid = _cid("gcp.resourceLocations")
    if err is not None:
        return [skipped(cid, "orgpolicy", *title, err, what="constraints/gcp.resourceLocations")]
    run.set_fact(pid, "resource_locations", p)
    checks = []  # (what, location, fix flag)
    if run.is_hub(pid):
        checks.append(("Cloud Run/GCS/Secret Manager/Artifact Registry region", run.region, "--region <allowed region>"))
    if getattr(run, "use_bigquery", True):
        ds_loc = _dataset_location(run, pid)
        if ds_loc and (run.is_hub(pid) and run.dataset_project == pid or (not run.central and not run.is_hub(pid))):
            checks.append(("BigQuery audit dataset location", ds_loc, "--dataset-location <allowed location>"))
    if not p["set"] or not checks:
        detail = "No location restriction." if not p["set"] else "No regional resources are created in this project."
        return [check(cid, "orgpolicy", "pass" if not p["set"] else "info", *title, detail)]
    blocked, unsure, okay = [], [], []
    for what, loc, fix in checks:
        verdict = loc_verdict(loc, p)
        if verdict is False:
            blocked.append((what, loc, fix))
        elif verdict is None:
            unsure.append((what, loc, fix))
        else:
            okay.append((what, loc))
    allowed_txt = ", ".join(p.get("raw_allowed", [])[:10]) or "-"
    data = {"allowed": p.get("raw_allowed", [])[:50], "denied": p.get("raw_denied", [])[:50],
            "checked": [{"what": w, "location": l} for w, l, _ in checks]}
    if blocked:
        sugg = suggest_regions(p)
        detail = "; ".join("%s '%s' is not allowed" % (w, l) for w, l, _ in blocked)
        detail += " (allowed: %s%s). Re-run with %s." % (
            allowed_txt, ("; usable e.g. " + ", ".join(sugg)) if sugg else "", " and ".join(f for _, _, f in blocked))
        detail += " [안내] 허용되지 않는 위치입니다. 허용된 리전으로 다시 실행하거나 조직 정책 관리자에게 이 프로젝트 예외를 요청하세요."
        data = dict(data, region=blocked[0][1], suggest_region=sugg[0] if sugg else "")
        return [_with_conditional(check(cid, "orgpolicy", "fail", *title, detail, impact=["deployment", "usage"],
                                        data=data, docs_url=DOCS["orgpolicy"]), p, "gcp.resourceLocations",
                                  downgrade_pass=False)]
    if unsure:
        detail = "; ".join("%s '%s' cannot be confirmed" % (w, l) for w, l, _ in unsure)
        detail += " (allowed: %s). If creation fails, re-run with %s." % (allowed_txt,
                                                                           " / ".join(f for _, _, f in unsure))
        return [_with_conditional(check(cid, "orgpolicy", "warn", *title, detail, impact=["deployment"], data=data),
                                  p, "gcp.resourceLocations", downgrade_pass=False)]
    return [_with_conditional(check(cid, "orgpolicy", "pass", *title,
                                    "Allowed: " + ", ".join("%s %s" % (w, l) for w, l in okay) + ".", data=data),
                              p, "gcp.resourceLocations")]


def _dataset_location(run, pid) -> str:
    """Actual location of the configured dataset in `pid`, else the planned location (hub region)."""
    target = run.dataset_project if run.central else pid
    if target != pid:
        return ""
    meta, err = run.dataset_meta(pid, run.dataset)
    if err is None and isinstance(meta, dict) and meta.get("location"):
        return str(meta["location"]).lower()
    return run.dataset_location


# -- 2. domain restricted sharing ---------------------------------------------------------

def _drs(run, pid, pol) -> list[dict]:
    title = TITLES["iam.allowedPolicyMemberDomains"]
    cid = _cid("iam.allowedPolicyMemberDomains")
    legacy, err1 = pol("iam.allowedPolicyMemberDomains")
    managed, err2 = pol("iam.managed.allowedPolicyMembers")
    if err1 is not None and err2 is not None:
        return [skipped(cid, "orgpolicy", *title, err1, what="constraints/iam.allowedPolicyMemberDomains")]
    on_legacy = bool(legacy and (legacy["allowed"] or legacy["all"] == "DENY"))
    on_managed = bool(managed and managed["enforced"])
    cond_pol = legacy if (legacy and legacy.get("conditional")) else (managed if (managed and managed.get("conditional")) else None)
    if not (on_legacy or on_managed):
        return [_with_conditional(check(cid, "orgpolicy", "pass", *title, "Domain restricted sharing is not enforced."),
                                  cond_pol, "iam.allowedPolicyMemberDomains")]
    run.set_fact(pid, "drs", True)
    which = ", ".join(n for n, on in (("iam.allowedPolicyMemberDomains", on_legacy),
                                      ("iam.managed.allowedPolicyMembers", on_managed)) if on)
    if run.is_hub(pid):
        run.adapt("drs", True)
        run.adapt("no_invoker_iam_check", True)
        run.adapt("allow_unauthenticated", False)
        return [check(cid, "orgpolicy", "warn", *title,
                      "%s enforced: an allUsers run.invoker binding (--allow-unauthenticated) is impossible. The "
                      "installer deploys with --no-invoker-iam-check instead; the API itself still requires an API "
                      "key or a Google OIDC token. If granting Log Router writer identities across projects is "
                      "refused, ask the organization admin for an exception on the hub dataset/topic. [안내] 조치할 것은 "
                      "없습니다: 설치가 allUsers 바인딩 없이 --no-invoker-iam-check 로 배포합니다(API 키 또는 Google OIDC 토큰은 "
                      "그대로 필요). 실환경 확인(2026-12): 같은 프로젝트의 로그 싱크 작성자·Google 서비스 에이전트 바인딩은 이 "
                      "정책에서 거부되지 않았습니다. 다른 프로젝트(스포크) 싱크 작성자 부여가 거부되면 조직 정책 관리자에게 허브 "
                      "데이터세트/토픽 예외를 요청하세요." % which,
                      impact=["deployment"], docs_url=DOCS["drs"],
                      data={"adapt": {"no_invoker_iam_check": True, "allow_unauthenticated": False}}),
                ]
    return [check(cid, "orgpolicy", "info", *title,
                  "%s enforced on %s: only principals from allowed customers can be granted roles; the hub service "
                  "accounts belong to the organization and Google-managed writer identities are used for sinks."
                  % (which, pid))]


# -- 3-6. Cloud Run constraints (hub) -------------------------------------------------------

def _cloud_run(run, pid, pol) -> list[dict]:
    out = []
    # 3. invoker IAM
    inv, err = pol("run.managed.requireInvokerIam")
    title = TITLES["run.managed.requireInvokerIam"]
    cid = _cid("run.managed.requireInvokerIam")
    if err is not None:
        out.append(skipped(cid, "orgpolicy", *title, err, what="constraints/run.managed.requireInvokerIam"))
    elif inv["enforced"]:
        run.adapt("invoker_iam_required", True)
        run.adapt("no_invoker_iam_check", False)
        if run.fact(pid, "drs"):
            run.adapt("allow_unauthenticated", False)
            out.append(check(cid, "orgpolicy", "warn", *title,
                             "run.managed.requireInvokerIam + domain restricted sharing: the service can be neither "
                             "public (allUsers) nor deployed with --no-invoker-iam-check. Only callers presenting a "
                             "Google-signed ID token with roles/run.invoker reach the API (OIDC service-account "
                             "callers work; API-key-only portals need an external HTTPS load balancer + IAP or must "
                             "obtain Google ID tokens).", impact=["external_access"],
                             data={"adapt": {"invoker_iam_required": True, "allow_unauthenticated": False}}))
        else:
            run.adapt("allow_unauthenticated", True)
            out.append(check(cid, "orgpolicy", "warn", *title,
                             "run.managed.requireInvokerIam: --no-invoker-iam-check is not allowed; the installer "
                             "grants allUsers roles/run.invoker instead (the API still authenticates every call).",
                             impact=["deployment"], data={"adapt": {"invoker_iam_required": True,
                                                                    "allow_unauthenticated": True}}))
    else:
        out.append(_with_conditional(check(cid, "orgpolicy", "pass", *title, "Not enforced."),
                                     inv, "run.managed.requireInvokerIam"))

    # 4. ingress
    ing, err = pol("run.allowedIngress")
    title = TITLES["run.allowedIngress"]
    cid = _cid("run.allowedIngress")
    if err is not None:
        out.append(skipped(cid, "orgpolicy", *title, err, what="constraints/run.allowedIngress"))
    else:
        allowed, denied, allv = ing["allowed"], ing["denied"], ing["all"]
        restricted = (bool(allowed) and allv != "ALLOW" and "all" not in allowed) or "all" in denied or allv == "DENY"
        if not restricted:
            item = check(cid, "orgpolicy", "pass", *title, "External ingress (all) is allowed.")
        else:
            if allv == "DENY":
                options = []
            elif allowed and allv != "ALLOW":
                options = [v for v in ("internal-and-cloud-load-balancing", "internal") if v in allowed and v not in denied]
            else:
                options = [v for v in ("internal-and-cloud-load-balancing", "internal") if v not in denied]
            if allv == "DENY" or not options:
                item = check(cid, "orgpolicy", "fail", *title,
                             "run.allowedIngress allows no usable ingress (%s): the API cannot receive requests. Ask "
                             "the organization admin for an exception on the hub project." % _policy_summary(ing),
                             impact=["deployment", "external_access"], docs_url=DOCS["run_ingress"])
            else:
                run.adapt("ingress", options[0])
                item = check(cid, "orgpolicy", "warn", *title,
                             "External ingress is not allowed; the installer deploys with --ingress=%s. External "
                             "portals must call through an external Application Load Balancer (internal-and-cloud-"
                             "load-balancing) or from inside the VPC; Pub/Sub push and Cloud Scheduler from the hub "
                             "project keep working." % options[0], impact=["external_access"],
                             data={"adapt": {"ingress": options[0]}}, docs_url=DOCS["run_ingress"])
        out.append(_with_conditional(item, ing, "run.allowedIngress"))

    # 5. VPC egress
    eg, err = pol("run.allowedVPCEgress")
    title = TITLES["run.allowedVPCEgress"]
    cid = _cid("run.allowedVPCEgress")
    if err is not None:
        out.append(skipped(cid, "orgpolicy", *title, err, what="constraints/run.allowedVPCEgress"))
    else:
        eg_allowed, eg_denied, eg_all = eg["allowed"], eg["denied"], eg["all"]
        if eg_all == "DENY":
            usable_eg = []
        elif eg_allowed and eg_all != "ALLOW":
            usable_eg = [v for v in ("all-traffic", "private-ranges-only") if v in eg_allowed and v not in eg_denied]
        else:
            usable_eg = [v for v in ("all-traffic", "private-ranges-only") if v not in eg_denied]
        if eg_all == "DENY" or not usable_eg:
            item = check(cid, "orgpolicy", "fail", *title,
                         "run.allowedVPCEgress denies all VPC egress settings (%s): Cloud Run cannot attach VPC "
                         "egress. Ask the organization admin for an exception on the hub project."
                         % _policy_summary(eg), impact=["deployment"], docs_url=DOCS["run_egress"])
        elif "private-ranges-only" not in usable_eg:
            run.adapt("vpc_egress_required", True)
            run.set_fact(pid, "vpc_egress_required", True)
            if run.vpc_network and run.vpc_subnet:
                if run.vpc_egress == "private-ranges-only":
                    item = check(cid, "orgpolicy", "fail", *title,
                                 "run.allowedVPCEgress (%s) requires all-traffic, which conflicts with the configured "
                                 "--vpc-egress=private-ranges-only. Re-run with --vpc-egress=all-traffic (or omit "
                                 "--vpc-egress)." % _policy_summary(eg),
                                 impact=["deployment"], data={"adapt": {"vpc_egress": "all-traffic"}},
                                 docs_url=DOCS["run_egress"])
                else:
                    item = check(cid, "orgpolicy", "warn", *title,
                                 "run.allowedVPCEgress (%s): the installer routes all egress through %s/%s (--vpc-egress="
                                 "all-traffic). The subnet needs Private Google Access, and outbound webhooks need Cloud "
                                 "NAT (see network.* checks)." % (_policy_summary(eg), run.vpc_network, run.vpc_subnet),
                                 impact=["webhooks"], data={"adapt": {"vpc_egress": "all-traffic"}},
                                 docs_url=DOCS["run_egress"])
            else:
                item = check(cid, "orgpolicy", "fail", *title,
                             "run.allowedVPCEgress (%s): Cloud Run must send all egress through a VPC, but no "
                             "hub.vpc_network / hub.vpc_subnet is configured. Re-run with --vpc-network NETWORK "
                             "--vpc-subnet SUBNET (subnet with Private Google Access and Cloud NAT)."
                             % _policy_summary(eg), impact=["deployment"], docs_url=DOCS["run_egress"])
        elif "all-traffic" not in usable_eg:
            if run.vpc_egress == "all-traffic":
                item = check(cid, "orgpolicy", "fail", *title,
                             "run.allowedVPCEgress (%s) denies all-traffic, which conflicts with the configured "
                             "--vpc-egress=all-traffic." % _policy_summary(eg),
                             impact=["deployment"], docs_url=DOCS["run_egress"])
            else:
                item = check(cid, "orgpolicy", "warn", *title,
                             "run.allowedVPCEgress (%s) denies all-traffic; Direct VPC egress all-traffic (needed "
                             "inside a VPC-SC perimeter) is not permitted." % _policy_summary(eg),
                             impact=["deployment"], docs_url=DOCS["run_egress"])
        else:
            item = check(cid, "orgpolicy", "pass", *title, "No VPC egress requirement.")
        out.append(_with_conditional(item, eg, "run.allowedVPCEgress"))

    # 6. Binary Authorization
    ba, err = pol("run.allowedBinaryAuthorizationPolicies")
    title = TITLES["run.allowedBinaryAuthorizationPolicies"]
    cid = _cid("run.allowedBinaryAuthorizationPolicies")
    if err is not None:
        out.append(skipped(cid, "orgpolicy", *title, err, what="constraints/run.allowedBinaryAuthorizationPolicies"))
    else:
        ba_denied = set(ba["denied"])
        raw_allowed = list(ba.get("raw_allowed") or [])
        usable_ba = [raw for raw in raw_allowed if raw.lower() not in ba_denied]
        if ba["all"] == "DENY" or (ba["allowed"] and not usable_ba):
            item = check(cid, "orgpolicy", "fail", *title,
                         "run.allowedBinaryAuthorizationPolicies allows no usable policy (%s): Cloud Run revisions "
                         "cannot be deployed until the organization admin allows a policy." % _policy_summary(ba),
                         impact=["deployment"], docs_url=DOCS["binauthz"])
        elif usable_ba:
            policy = usable_ba[0]
            run.adapt("binary_authorization", policy)
            item = check(cid, "orgpolicy", "warn", *title,
                         "Cloud Run revisions must name a Binary Authorization policy; the installer deploys with "
                         "--binary-authorization=%s. If that policy does not admit the image, request an attestation "
                         "or exception from the security team." % policy, impact=["deployment"],
                         data={"adapt": {"binary_authorization": policy}}, docs_url=DOCS["binauthz"])
        elif ba["denied"]:
            item = check(cid, "orgpolicy", "warn", *title,
                         "run.allowedBinaryAuthorizationPolicies denies specific policy values (%s); verify the "
                         "chosen Binary Authorization policy is permitted." % _policy_summary(ba),
                         impact=["deployment"], docs_url=DOCS["binauthz"])
        else:
            item = check(cid, "orgpolicy", "pass", *title, "Not required.")
        out.append(_with_conditional(item, ba, "run.allowedBinaryAuthorizationPolicies"))
    return out


def _cloudbuild(run, pid, pol) -> list[dict]:
    wp, err = pol("cloudbuild.allowedWorkerPools")
    title = TITLES["cloudbuild.allowedWorkerPools"]
    cid = _cid("cloudbuild.allowedWorkerPools")
    if err is not None:
        return [skipped(cid, "orgpolicy", *title, err, what="constraints/cloudbuild.allowedWorkerPools")]
    wp_denied = set(wp["denied"])
    usable_wp = [raw for raw in (wp.get("raw_allowed") or []) if raw.lower() not in wp_denied]
    default_denied = any(d == "default" or d.endswith("/default") or d == "*" for d in wp_denied)
    if wp["all"] == "DENY" or wp["allowed"] or default_denied:
        run.adapt("docker_build", True)
        if wp["all"] == "DENY":
            reason = "deny all"
        elif wp["allowed"] and not usable_wp:
            reason = "all allowed pools denied (%s)" % _policy_summary(wp)
        elif usable_wp:
            reason = ", ".join(usable_wp[:3])
        else:
            reason = _policy_summary(wp)
        item = check(cid, "orgpolicy", "warn", *title,
                     "The default Cloud Build pool is not allowed (%s). The installer builds with local Docker "
                     "(Cloud Shell has it), or pass --worker-pool projects/P/locations/R/workerPools/POOL, or a "
                     "prebuilt --image." % reason,
                     impact=["deployment"], data={"adapt": {"docker_build": True}})
    elif wp["denied"]:
        item = check(cid, "orgpolicy", "warn", *title,
                     "cloudbuild.allowedWorkerPools denies specific worker pools (%s); ensure any --worker-pool "
                     "you pass is not excluded." % _policy_summary(wp),
                     impact=["deployment"])
    else:
        item = check(cid, "orgpolicy", "pass", *title, "Default Cloud Build pool allowed.")
    return [_with_conditional(item, wp, "cloudbuild.allowedWorkerPools")]


def _satisfied(run, pid, pol) -> list[dict]:
    out = []
    for name in BOOLEAN_HUB:
        p, err = pol(name)
        if err is not None:
            continue
        title = TITLES[name]
        if p["enforced"]:
            en, ko = SATISFIED_REASON.get(name, ("this product complies", "이 제품은 이 정책을 준수합니다"))
            out.append(check(_cid(name), "orgpolicy", "info", *title,
                             "%s is enforced; this product complies: %s. [안내] 강제되어 있지만 설치에 영향 없음: %s."
                             % (name, en, ko), data={"constraint": "constraints/" + name, "enforced": True}))
    return out


# -- service account creation (hub) ---------------------------------------------------------

def _sa_exists(run, pid: str, email: str):
    """True / False / None (could not be read)."""
    _, err = run.try_call("GET", "%s/projects/%s/serviceAccounts/%s" % (IAM_V1, pid, email), project_hint=pid)
    if err is None:
        return True
    return False if getattr(err, "kind", "") == "not_found" else None


def _sa_creation(run, pid, pol) -> list[dict]:
    """iam.disableServiceAccountCreation (legacy and managed): the installer creates ai-usage-caps-api,
    ai-usage-caps-enforcer and (Cloud Build path) ai-usage-caps-build, but reuses accounts that already exist
    (deploy.sh: describe || create). Enforced + missing accounts = the install fails at step 2."""
    name = "iam.disableServiceAccountCreation"
    title, cid = TITLES[name], _cid(name)
    legacy, e1 = pol(name)
    managed, e2 = pol("iam.managed.disableServiceAccountCreation")
    if e1 is not None and e2 is not None:
        return [skipped(cid, "orgpolicy", *title, e1, what="constraints/%s" % name,
                        commands=["gcloud org-policies describe %s --project %s --effective" % (name, pid)])]
    which = [n for n, p in ((name, legacy), ("iam.managed.disableServiceAccountCreation", managed))
             if p and p["enforced"]]
    if not which:
        cond_pol = legacy if (legacy and legacy.get("conditional")) else (managed if (managed and managed.get("conditional")) else None)
        return [_with_conditional(check(cid, "orgpolicy", "pass", *title, "Not enforced."), cond_pol, name)]
    domain = run.runtime_sa.split("@", 1)[1] if "@" in run.runtime_sa else "%s.iam.gserviceaccount.com" % pid
    build_sa = "%s@%s" % (BUILD_SA_ID, domain)
    state = {email: _sa_exists(run, pid, email) for email in (run.runtime_sa, run.enforcer_sa, build_sa)}
    missing_required = [e for e in (run.runtime_sa, run.enforcer_sa) if state[e] is False]
    missing = [e for e, s in state.items() if s is False]
    unknown = [e for e, s in state.items() if s is None]
    data = {"constraint": "constraints/" + which[0], "enforced_by": which, "missing_service_accounts": missing,
            "unknown_service_accounts": unknown}
    create = ["gcloud iam service-accounts create %s --project=%s" % (e.split("@", 1)[0], pid) for e in missing]
    if create:
        # Live finding: while the constraint is enforced these commands fail for everyone, the project owner included
        # (FAILED_PRECONDITION: Service account creation is not allowed on this project). Say so before them.
        create.insert(0, "# 아래 생성 명령은 조직 정책 예외(방법 A)를 받은 동안에만 성공합니다. 정책이 강제된 상태에서는 프로젝트 "
                         "소유자도 실패합니다 (these succeed only while the policy exception is in place)")
    if missing_required:
        return [check(cid, "orgpolicy", "fail", *title,
                      "%s is enforced on %s and the service accounts the installer creates do not exist: %s. The "
                      "install would fail at 'Service accounts & hub roles'. Ask the organization policy administrator "
                      "for a project exception, or have an administrator create these accounts first (the installer "
                      "reuses existing ones). [안내] 서비스 계정 생성이 금지되어 있고 필요한 계정이 없습니다. 프로젝트 예외를 "
                      "받거나, 관리자가 같은 이름으로 미리 만들면 설치 스크립트가 그대로 사용합니다."
                      % (", ".join(which), pid, ", ".join(missing)),
                      impact=["deployment"], commands=create, data=data, docs_url=DOCS["orgpolicy"])]
    if unknown:
        return [check(cid, "orgpolicy", "skip", *title,
                      "%s is enforced on %s, but whether the needed service accounts exist could not be read (%s). "
                      "If they do not exist the install fails at step 2. [확인 불가] 서비스 계정 생성이 금지되어 있는데 필요한 "
                      "계정의 존재 여부를 조회하지 못했습니다. 아래 명령으로 확인하세요."
                      % (", ".join(which), pid, ", ".join(unknown)),
                      commands=["gcloud iam service-accounts list --project=%s --format='value(email)'" % pid],
                      data=data)]
    if missing:  # only the build service account
        return [check(cid, "orgpolicy", "warn", *title,
                      "%s is enforced on %s. The runtime service accounts exist, but the image build service account "
                      "%s does not: a Cloud Build image build would fail. Create it first, or pass a prebuilt --image. "
                      "[안내] 실행용 서비스 계정은 있지만 빌드용 계정이 없습니다. 미리 만들거나 --image 로 빌드를 건너뛰세요."
                      % (", ".join(which), pid, build_sa), impact=["deployment"], commands=create, data=data)]
    return [check(cid, "orgpolicy", "info", *title,
                  "%s is enforced on %s, and every service account the installer needs already exists (they are "
                  "reused, nothing is created). [안내] 생성 금지 정책이 있지만 필요한 계정이 이미 있어 재사용합니다."
                  % (", ".join(which), pid), data=data)]


# -- CMEK key project restriction (hub) -------------------------------------------------------

def _key_project_match(run, key_project: str, value: str):
    """True / False / None (cannot be decided) for one gcp.restrictCmekCryptoKeyProjects value."""
    v = value.strip()
    for prefix in ("under:", "is:"):
        if v.lower().startswith(prefix):
            v = v[len(prefix):]
    kind, _, rid = v.partition("/")
    kind = kind.lower()
    known = key_project in run.projects
    if kind == "projects":
        rid_low = rid.lower()
        kp_low = key_project.lower()
        if rid_low == kp_low:
            return True
        if rid_low.isdigit():
            num = str(run.fact(key_project, "number") or "")
            if not num and hasattr(run, "project_number"):
                num = str(run.project_number(key_project) or "")
            if num:
                return rid_low == num
            return None if not kp_low.isdigit() else False
        return False
    if not known:
        return None
    anc = run.ancestry(key_project)
    if anc is None:
        return None
    if kind == "organizations":
        return any(a["type"] == "organization" and a["id"] == rid for a in anc)
    if kind == "folders":
        return any(a["type"] == "folder" and a["id"] == rid for a in anc)
    return None


def _cmek_key_projects(run, pid, pol) -> list[dict]:
    name = "gcp.restrictCmekCryptoKeyProjects"
    title, cid = TITLES[name], _cid(name)
    p, err = pol(name)
    if err is not None:
        return [skipped(cid, "orgpolicy", *title, err, what="constraints/%s" % name,
                        commands=["gcloud org-policies describe %s --project %s --effective" % (name, pid)])]
    if not (p["allowed"] or p["denied"] or p["all"] == "DENY"):
        if p.get("conditional"):
            return [_with_conditional(check(cid, "orgpolicy", "pass", *title, "No unconditional CMEK key project restriction."),
                                      p, name)]
        return [check(cid, "orgpolicy", "pass", *title, "No CMEK key project restriction.")]
    raw_allowed = list(p.get("raw_allowed") or [])[:20]
    if not run.kms_key:
        return [check(cid, "orgpolicy", "info", *title,
                      "CMEK keys are restricted to %s. Not applicable without --kms-key; when you pass --kms-key, "
                      "use a key of an allowed project. [안내] --kms-key 를 쓸 때는 허용된 프로젝트의 키를 지정하세요."
                      % (", ".join(raw_allowed) or "-"), data={"allowed": raw_allowed})]
    key_project = pid if run.kms_key == "auto" else (run.kms_key.split("/") + ["", ""])[1].lower()
    data = {"allowed": raw_allowed, "denied": list(p.get("raw_denied") or [])[:20], "key_project": key_project,
            "constraint": "constraints/" + name}
    denied_hits = [_key_project_match(run, key_project, v) for v in p.get("raw_denied") or []]
    allowed_hits = [_key_project_match(run, key_project, v) for v in p.get("raw_allowed") or []]
    if p["all"] == "DENY" or any(h is True for h in denied_hits):
        verdict = False
    elif not p["allowed"] or p["all"] == "ALLOW" or any(h is True for h in allowed_hits):
        verdict = None if any(h is None for h in denied_hits) else True
    else:
        verdict = None if any(h is None for h in allowed_hits) else False
    if verdict is True:
        return [_with_conditional(check(cid, "orgpolicy", "pass", *title,
                                        "The CMEK key project %s is allowed." % key_project, data=data), p, name)]
    if verdict is False:
        return [check(cid, "orgpolicy", "fail", *title,
                      "CMEK keys may only come from %s, but --kms-key%s uses a key of project %s: resources encrypted "
                      "with it are refused. Use a key of an allowed project or ask the organization policy "
                      "administrator to allow under:projects/%s. [안내] 지정한 키의 프로젝트가 허용 목록에 없습니다."
                      % (", ".join(raw_allowed) or "(none)", " auto" if run.kms_key == "auto" else "", key_project,
                         key_project), impact=["deployment"], data=data, docs_url=DOCS["cmek"],
                      commands=["gcloud org-policies describe %s --project %s --effective" % (name, pid)])]
    return [check(cid, "orgpolicy", "skip", *title,
                  "CMEK keys are restricted (allowed: %s); whether the key project %s is covered could not be decided "
                  "(its folder/organization is not readable from here). [확인 불가] 키 프로젝트가 허용 범위에 드는지 판정하지 "
                  "못했습니다. 조직 정책 관리자에게 확인하세요." % (", ".join(raw_allowed) or "-", key_project), data=data,
                  commands=["gcloud org-policies describe %s --project %s --effective" % (name, pid),
                            "gcloud projects get-ancestors %s" % key_project])]


# -- VPC peering restriction (cross-project: needs the VPC-SC verdict of the hub) -----------------

def vpc_peering_check(run):
    """compute.restrictVpcPeering only matters when the installer auto-creates the Cloud Build private pool for a hub
    inside a VPC-SC perimeter (scripts/lib/common.sh ensure_vpcsc_worker_pool: Service Networking peering)."""
    name = "compute.restrictVpcPeering"
    title, cid = TITLES[name], _cid(name)
    p, _, err = run.effective_policy("projects/%s" % run.hub, name)
    if err is not None:
        if _unsupported(err) or run.fact(run.hub, "orgpolicy_readable") is False:
            return None  # unknown constraint, or already reported once as orgpolicy.read
        item = skipped(cid, "orgpolicy", *title, err, what="constraints/%s" % name,
                       commands=["gcloud org-policies describe %s --project %s --effective" % (name, run.hub)])
        item["project"] = run.hub
        return item
    restricted = run.adaptation("vpcsc_restricted") if hasattr(run, "adaptation") else run.adaptations.get("vpcsc_restricted")
    if not (p["allowed"] or p["denied"] or p["all"] == "DENY"):
        if not p.get("conditional"):
            return None
        status = "warn" if restricted else "info"
        item = _with_conditional(check(cid, "orgpolicy", status, *title,
                                       "No unconditional VPC peering restriction.",
                                       data={"constraint": "constraints/" + name}),
                                 p, name, downgrade_pass=False)
        item["project"] = run.hub
        return item
    allowed = list(p.get("raw_allowed") or [])[:10]
    data = {"allowed": allowed, "constraint": "constraints/" + name}
    if restricted:
        item = check(cid, "orgpolicy", "warn", *title,
                     "VPC peering is restricted (allowed: %s) and the hub is inside a VPC-SC perimeter restricting %s: "
                     "the installer would create a Cloud Build private pool with a Service Networking peering, which "
                     "this policy can refuse. Pass --worker-pool (an existing private pool) or --image (prebuilt), or "
                     "ask for an exception. [안내] VPC-SC 경계 안 허브는 빌드용 프라이빗 풀(피어링)을 자동 생성하는데 "
                     "피어링 제한 정책에 막힐 수 있습니다. --worker-pool 또는 --image 를 쓰거나 예외를 요청하세요."
                     % (", ".join(allowed) or "none", ", ".join(restricted)), impact=["deployment"], data=data,
                     commands=["gcloud org-policies describe %s --project %s --effective" % (name, run.hub)])
    else:
        item = check(cid, "orgpolicy", "info", *title,
                     "VPC peering is restricted (allowed: %s). Not applicable: the installer creates a peering only "
                     "for the automatic Cloud Build private pool of a hub inside a VPC-SC perimeter. [안내] 이 환경에서는 "
                     "피어링을 만들지 않으므로 해당 없음." % (", ".join(allowed) or "none"), data=data)
    item["project"] = run.hub
    return item


# -- 7. CMEK ------------------------------------------------------------------------------------

def _strip_is_prefix(value: str) -> str:
    """Strips an Org Policy v2 `is:` prefix (case-insensitive) from a service identifier."""
    v = str(value or "").strip().lower()
    return v[3:] if v.startswith("is:") else v


def _realtime_enabled(run) -> bool:
    """True when real-time Pub/Sub usage event ingestion is enabled for this run."""
    if hasattr(run, "realtime"):
        if not run.realtime:
            return False
        if getattr(run, "on_cloud_run", False):
            hub_cfg = (getattr(run, "cfg", None) or {}).get("hub") or {}
            caps_cfg = (getattr(run, "cfg", None) or {}).get("caps") or {}
            env = getattr(run, "env", None) or {}
            if caps_cfg.get("realtime") is None and env.get("REALTIME") in (None, ""):
                return bool(hub_cfg.get("usage_events_topic") or caps_cfg.get("usage_events_subscription")
                            or env.get("USAGE_EVENTS_TOPIC"))
        return True
    env = getattr(run, "env", None) or {}
    if str(env.get("REALTIME") or "").strip().lower() in ("0", "false", "no", "off"):
        return False
    return True


def _eval_cmek_policy(run, pid: str, p: dict, relevant: set[str], cid: str, title: tuple[str, str],
                      *, target_label: str = "") -> dict:
    denied = {_strip_is_prefix(v) for v in p.get("denied") or []}
    need = sorted(relevant if p["all"] == "DENY" else (denied & relevant))
    if need:
        existing_adapt = (run.adaptation("cmek_required") if hasattr(run, "adaptation")
                          else (getattr(run, "adaptations", None) or {}).get("cmek_required")) or []
        run.adapt("cmek_required", sorted(set(existing_adapt) | set(need)))
        unmanaged = sorted(s for s in need if s in CMEK_SERVICES_UNMANAGED)
        managed = sorted(s for s in need if s not in CMEK_SERVICES_UNMANAGED)
        key = ""
        if run.kms_key:
            key = run.kms_key if run.kms_key != "auto" else (
                "projects/%s/locations/%s/keyRings/ai-usage-caps/cryptoKeys/ai-usage-caps-cmek" % (run.hub, run.region))
        data = {"services": need}
        if key:
            data["kms_key"] = key
        if target_label:
            data["project"] = target_label
        if unmanaged:
            data["unmanaged_services"] = unmanaged
            org = getattr(run, "org_hint", "") or ""
            if not org and hasattr(run, "org_of"):
                try:
                    org = run.org_of(run.hub) or ""
                except Exception:
                    org = ""
            org_ref = org or "<ORGANIZATION_ID>"
            extra = ""
            if managed and not run.kms_key:
                extra = " Also pass --kms-key auto (or a KMS key resource name) for %s." % ", ".join(managed)
            elif managed and run.kms_key:
                extra = " (--kms-key covers %s, NOT %s.)" % (", ".join(managed), ", ".join(unmanaged))
            return check(cid, "orgpolicy", "fail", *title,
                         "CMEK is required for %s%s. Cloud Logging CMEK (%s) cannot be configured by --kms-key; "
                         "an organization/folder administrator must configure it separately with "
                         "`gcloud logging settings update --organization=%s --kms-key-name=<KMS_KEY_NAME>` "
                         "(or `--folder=<FOLDER_ID>`).%s"
                         % (", ".join(need), (" on " + target_label) if target_label else "",
                            ", ".join(unmanaged), org_ref, extra),
                         impact=["deployment"], docs_url=DOCS["cmek"], data=data,
                         commands=["gcloud logging settings update --organization=%s --kms-key-name=%s"
                                   % (org_ref, key or "projects/P/locations/L/keyRings/R/cryptoKeys/K")])
        covers_target = run.is_hub(pid) or not run.central or pid == getattr(run, "audit_project", "")
        if run.kms_key and covers_target:
            return check(cid, "orgpolicy", "warn", *title,
                         "CMEK is required for %s%s; the installer encrypts the BigQuery dataset, GCS buckets, Secret "
                         "Manager secret, Artifact Registry repository, Pub/Sub topic, Cloud Run service/job and the "
                         "Cloud Scheduler location config with %s (--kms-key%s) and grants the service agents "
                         "roles/cloudkms.cryptoKeyEncrypterDecrypter."
                         % (", ".join(need), (" on " + target_label) if target_label else "",
                            key, " auto: created if missing" if run.kms_key == "auto" else ""),
                         impact=["deployment"], docs_url=DOCS["cmek"], data=data)
        return check(cid, "orgpolicy", "fail", *title,
                     "Resources of %s%s cannot be created without customer-managed encryption keys (CMEK). Re-run "
                     "the installer with --kms-key auto (creates a Cloud KMS key in %s and grants the service "
                     "agents) or --kms-key projects/P/locations/%s/keyRings/R/cryptoKeys/K (needs "
                     "roles/cloudkms.admin on the key)."
                     % (", ".join(need), (" on " + target_label) if target_label else "", run.region, run.region),
                     impact=["deployment"], docs_url=DOCS["cmek"], data=data)
    if p["set"]:
        return _with_conditional(check(cid, "orgpolicy", "info", *title,
                                       "Set, but does not cover services this product creates here."),
                                 p, "gcp.restrictNonCmekServices", downgrade_pass=False)
    return _with_conditional(check(cid, "orgpolicy", "pass", *title, "Not enforced."),
                             p, "gcp.restrictNonCmekServices")


def _cmek(run, pid, pol) -> list[dict]:
    p, err = pol("gcp.restrictNonCmekServices")
    title = TITLES["gcp.restrictNonCmekServices"]
    cid = _cid("gcp.restrictNonCmekServices")
    if err is not None:
        return [skipped(cid, "orgpolicy", *title, err, what="constraints/gcp.restrictNonCmekServices")]
    use_bq = getattr(run, "use_bigquery", True)
    audit_project = getattr(run, "audit_project", "") or ""
    if run.is_hub(pid):
        relevant = set(CMEK_SERVICES_HUB)
    elif not run.central:
        relevant = set(CMEK_SERVICES_DATASET)
    elif run.central and audit_project and pid == audit_project:
        relevant = set(CMEK_SERVICES_DATASET)
    else:
        relevant = set()
    if not use_bq:
        relevant.discard("bigquery.googleapis.com")
    if not _realtime_enabled(run):
        relevant.discard("pubsub.googleapis.com")
    out = [_eval_cmek_policy(run, pid, p, relevant, cid, title)]
    # Central mode where AUDIT_PROJECT != HUB and is outside run.projects: check its BigQuery CMEK policy too.
    if (run.is_hub(pid) and use_bq and run.central and audit_project and audit_project != run.hub
            and audit_project not in getattr(run, "projects", [])):
        ap_pol, _, ap_err = run.effective_policy("projects/%s" % audit_project, "gcp.restrictNonCmekServices")
        ap_cid = cid + ".audit_project"
        ap_title = ("중앙 데이터세트 CMEK 강제", "Central dataset CMEK required")
        if ap_err is not None and not _unsupported(ap_err):
            out.append(skipped(ap_cid, "orgpolicy", *ap_title, ap_err,
                               what="constraints/gcp.restrictNonCmekServices on %s" % audit_project))
        elif ap_pol and ap_pol.get("set"):
            out.append(_eval_cmek_policy(run, audit_project, ap_pol, set(CMEK_SERVICES_DATASET),
                                         ap_cid, ap_title, target_label=audit_project))
    return out


# -- 8. restricted services ----------------------------------------------------------------------

def _service_usage(run, pid, pol) -> list[dict]:
    expected = HUB_APIS if run.is_hub(pid) else managed_apis(run)
    if not getattr(run, "use_bigquery", True):
        expected = tuple(item for item in expected if item[0] != "bigquery.googleapis.com")
    required = {s for s, lvl, _, _ in expected if lvl == "required"}
    other = {s: what for s, lvl, _, what in expected if lvl != "required"}
    out = []
    for name in ("gcp.restrictServiceUsage", "serviceuser.services"):
        p, err = pol(name)
        title = TITLES[name]
        cid = _cid(name)
        if err is not None:
            out.append(skipped(cid, "orgpolicy", *title, err, what="constraints/%s" % name))
            continue
        if not (p["allowed"] or p["denied"] or p["all"] == "DENY"):
            out.append(_with_conditional(check(cid, "orgpolicy", "pass", *title, "No service restriction."), p, name))
            continue
        denied = {_strip_is_prefix(v) for v in p["denied"]}
        allowed = {_strip_is_prefix(v) for v in p["allowed"]}
        blocked = set(denied)
        if p["all"] == "DENY":
            blocked |= required | set(other)
        elif allowed:
            blocked |= {a for a in required | set(other) if a not in allowed}
        req = sorted(blocked & required)
        opt = sorted(blocked & set(other))
        if req:
            out.append(check(cid, "orgpolicy", "fail", *title,
                             "Required APIs are denied by %s: %s. Ask the organization admin to allow them for %s."
                             % (name, ", ".join(req), pid), impact=["deployment"], data={"denied_required": req,
                                                                                       "denied_optional": opt}))
        elif opt:
            out.append(check(cid, "orgpolicy", "warn", *title,
                             "Optional APIs are denied by %s: %s (features degrade: %s)."
                             % (name, ", ".join(opt), "; ".join(other[o] for o in opt)),
                             data={"denied_optional": opt}))
        else:
            out.append(_with_conditional(check(cid, "orgpolicy", "pass", *title,
                                               "Restricted, but every API this product uses is allowed."), p, name))
    return out


# -- 9. vertexai.allowedModels (model governance) ------------------------------------------------

def _allowed_models(run, pid, pol) -> list[dict]:
    p, err = pol("vertexai.allowedModels")
    title = TITLES["vertexai.allowedModels"]
    cid = _cid("vertexai.allowedModels")
    if err is not None:
        return [skipped(cid, "orgpolicy", *title, err, what="constraints/vertexai.allowedModels")]
    local, lerr = run.try_call("GET", "%s/projects/%s/policies/vertexai.allowedModels" % (ORGPOLICY_V2, pid),
                               project_hint=pid)
    has_local = lerr is None and isinstance(local, dict) and bool(local.get("spec") or local.get("dryRunSpec"))
    local_norm = None
    if has_local:
        local_norm = normalize_policy(local)
    data = {
        "effective": {"allowed": p.get("raw_allowed", [])[:100], "denied": p.get("raw_denied", [])[:100],
                      "all": p.get("all") or "", "set": p.get("set")},
        "project_policy": bool(has_local),
        "inherit_from_parent": bool(local_norm and local_norm.get("inherit_from_parent")),
        "set_at_ancestor": bool(p.get("set") and not has_local),
    }
    run.set_fact(pid, "allowed_models", data)
    if not p.get("set"):
        detail = "Not set: every Gemini Platform model is allowed. The model governance API manages this constraint."
    elif data["set_at_ancestor"]:
        detail = ("Effective values come from a folder/organization policy (%d allowed, %d denied, all=%s). Project-"
                  "level policies written by the model governance API merge with it when inheritFromParent=true "
                  "(parent denied values always win) or replace it when false." %
                  (len(data["effective"]["allowed"]), len(data["effective"]["denied"]), data["effective"]["all"] or "-"))
    else:
        detail = ("Project-level policy present (%d allowed, %d denied, inheritFromParent=%s)." %
                  (len(data["effective"]["allowed"]), len(data["effective"]["denied"]), data["inherit_from_parent"]))
    return [_with_conditional(check(cid, "orgpolicy", "info", *title, detail, impact=["model_governance"],
                                    data=data, docs_url=DOCS["vertex_models"]),
                              p, "vertexai.allowedModels", downgrade_pass=False)]


# -- organization custom constraints (cross-project) -----------------------------------------------

def custom_constraints_check(run, org: str) -> dict:
    title = ("조직 커스텀 제약조건", "Organization custom constraints")
    cid = "orgpolicy.customConstraints"
    if not org:
        return check(cid, "orgpolicy", "skip", *title, "No organization: custom constraints do not apply.",
                     data={"not_applicable": True})
    try:
        items, _ = run.paginate("%s/organizations/%s/customConstraints" % (ORGPOLICY_V2, org), "customConstraints",
                                page_size=100, max_pages=5)
    except Exception as err:  # pylint: disable=broad-except
        return skipped(cid, "orgpolicy", *title, err, what="organizations/%s/customConstraints" % org)
    hits = []
    for item in items:
        types = [str(t) for t in item.get("resourceTypes") or []]
        matched = [t for t in types if t.startswith(PRODUCT_RESOURCE_TYPES)]
        if matched:
            hits.append({"name": str(item.get("name") or "").rsplit("/", 1)[-1], "resource_types": matched,
                         "action": str(item.get("actionType") or ""), "methods": item.get("methodTypes") or []})
    if not hits:
        return check(cid, "orgpolicy", "pass", *title,
                     "%d custom constraint(s); none targets resource types this product creates." % len(items))
    return check(cid, "orgpolicy", "warn", *title,
                 "%d custom constraint(s) target resource types this product creates or updates (%s). If they are "
                 "enforced on the hub/managed projects, creation of those resources may be refused; review their "
                 "conditions. [안내] 조직의 커스텀 제약이 이 제품이 만드는 리소스 유형을 대상으로 합니다. 조건(CEL)은 사전에 "
                 "평가할 수 없으므로 조직 정책 관리자와 조건을 확인하세요(거부되면 설치 리포트가 제약 이름을 알려 줍니다)."
                 % (len(hits), ", ".join(h["name"] for h in hits[:10])),
                 impact=["deployment"], data={"constraints": hits[:50]},
                 commands=["gcloud org-policies describe-custom-constraint %s --organization=%s" % (h["name"], org)
                           for h in hits[:5]])
