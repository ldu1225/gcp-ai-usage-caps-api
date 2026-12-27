"""Readiness categories `project` (existence, ancestry, billing) and `apis` (Service Usage batchGet)."""

from __future__ import annotations

import re
import urllib.parse

from ..gcp import GcpError
from .readiness_core import (BILLING_V1, CRM_V3, SERVICEUSAGE_V1, check, cmd_enable, crm_disabled, crm_disabled_skip,
                             disabled_service, disabled_service_project, is_service_disabled, is_vpcsc, q, reason_of,
                             skipped)

# (service, level, impact features, short description). level: required | optional | surface
HUB_APIS = (
    ("run.googleapis.com", "required", ["deployment"], "Cloud Run API service + Enforcer Job"),
    ("artifactregistry.googleapis.com", "required", ["deployment"], "container image registry"),
    ("cloudbuild.googleapis.com", "optional", ["deployment"], "image build (falls back to local Docker build)"),
    ("storage.googleapis.com", "required", ["state", "deployment"], "GCS state bucket (policies, API key hashes)"),
    ("secretmanager.googleapis.com", "required", ["deployment"], "bootstrap admin key secret"),
    ("pubsub.googleapis.com", "optional", ["realtime"], "real-time usage event push (5-min scheduler fallback)"),
    ("cloudscheduler.googleapis.com", "optional", ["safety_net", "pricing_sync"],
     "5-minute enforcement safety net & daily pricing sync"),
    ("iam.googleapis.com", "required", ["caps_enforcement", "deployment"], "service accounts & IAM Deny v2"),
    ("iamcredentials.googleapis.com", "required", ["realtime", "deployment"], "OIDC tokens for push/scheduler"),
    ("cloudresourcemanager.googleapis.com", "required", ["scope", "iam"], "project/folder/org discovery & IAM"),
    ("serviceusage.googleapis.com", "required", ["readiness"], "API enablement & quota project"),
    ("logging.googleapis.com", "required", ["usage", "audit"], "Cloud Logging inference logs & audit trail"),
    ("bigquery.googleapis.com", "required", ["usage", "chargeback"], "Log Router dataset & usage token queries"),
    ("cloudbilling.googleapis.com", "optional", ["pricing", "spend_caps"],
     "billing info & official Cloud Billing Catalog SKU prices"),
    ("billingbudgets.googleapis.com", "optional", ["spend_caps"], "project hard spend caps (Billing Budgets)"),
    ("orgpolicy.googleapis.com", "required", ["model_governance", "readiness"],
     "model governance (constraints/vertexai.allowedModels) & org policy preflight"),
    ("cloudquotas.googleapis.com", "required", ["quota_management"], "quota management (QuotaInfo/QuotaPreference)"),
    ("monitoring.googleapis.com", "required", ["quota_management"], "quota usage time series"),
    ("accesscontextmanager.googleapis.com", "optional", ["readiness"], "VPC Service Controls perimeter lookup"),
    ("cloudidentity.googleapis.com", "optional", ["groups"],
     "Google Group membership sync for groups (runtime SA needs the Workspace Groups Reader admin role)"),
    ("aiplatform.googleapis.com", "required", ["gemini_platform", "model_governance"],
     "Gemini Platform model catalog, inference request metadata logging & Data Access audit logs"),
    ("discoveryengine.googleapis.com", "surface", ["gemini_enterprise"], "Gemini Enterprise apps"),
    ("businessaicode.googleapis.com", "surface", ["antigravity"], "Antigravity (AI developer tools)"),
)

MANAGED_CORE = ("logging.googleapis.com", "iam.googleapis.com", "cloudresourcemanager.googleapis.com",
                "serviceusage.googleapis.com", "orgpolicy.googleapis.com", "cloudquotas.googleapis.com")


def managed_apis(run) -> tuple:
    """API expectations for a managed (spoke) project."""
    out = [
        ("logging.googleapis.com", "required", ["usage"], "inference/audit logs and Log Router sinks"),
        ("iam.googleapis.com", "required", ["caps_enforcement"], "IAM Deny v2 attachment"),
        ("cloudresourcemanager.googleapis.com", "required", ["iam", "scope"], "IAM policy & ancestry"),
        ("serviceusage.googleapis.com", "required", ["readiness"], "API enablement state"),
        ("orgpolicy.googleapis.com", "required", ["model_governance"], "project model access policy"),
        ("cloudquotas.googleapis.com", "required", ["quota_management"], "project quota management"),
        ("monitoring.googleapis.com", "optional", ["quota_management"], "quota usage time series"),
        ("bigquery.googleapis.com", "optional" if (run.central or not getattr(run, "use_bigquery", True)) else "required", ["usage"],
         "not needed with usage_source=logging" if not getattr(run, "use_bigquery", True) else
         ("per-project audit dataset" if not run.central else "not needed with the central hub dataset")),
        ("aiplatform.googleapis.com", "surface", ["gemini_platform"],
         "Gemini Platform usage (inference request metadata logs)"),
        ("discoveryengine.googleapis.com", "surface", ["gemini_enterprise"], "Gemini Enterprise apps"),
        ("businessaicode.googleapis.com", "surface", ["antigravity"], "Antigravity (AI developer tools)"),
    ]
    return tuple(out)


# APIs the installer enables only when an option is given: service -> (installer flag, Korean feature name).
CONDITIONAL_APIS = {
    "billingbudgets.googleapis.com": ("--spend-caps", "프로젝트 지출 한도(spend caps)"),
    "bigquery.googleapis.com": ("--usage-source auto|bigquery", "BigQuery 감사 로그 저장소"),
}


def _conditional_api_needed(run, service: str) -> bool:
    if service == "billingbudgets.googleapis.com":
        return bool((run.cfg.get("caps") or {}).get("spend_caps_enabled"))
    if service == "bigquery.googleapis.com":
        return bool(getattr(run, "use_bigquery", True))
    return True


def short(service: str) -> str:
    return service.split(".", 1)[0]


# ---------------------------------------------------------------------------
# project
# ---------------------------------------------------------------------------

def project_checks(run, pid: str) -> list[dict]:
    """project.exists, project.ancestry, project.billing."""
    out: list[dict] = []
    payload, err = run.try_call("GET", "%s/projects/%s" % (CRM_V3, urllib.parse.quote(pid, safe="")),
                                project_hint=pid)
    if err is not None:
        if not is_vpcsc(err) and is_service_disabled(err):
            target = disabled_service_project(err, pid)
            cmds = ["gcloud services enable cloudresourcemanager.googleapis.com --project %s" % q(target)]
            if target != pid:
                cmds.append("gcloud services enable cloudresourcemanager.googleapis.com --project %s" % q(pid))
            detail = ("Cloud Resource Manager API (cloudresourcemanager.googleapis.com) is disabled on %s (%s). "
                      "Enable cloudresourcemanager.googleapis.com first, then re-run preflight."
                      % (target, reason_of(err)))
            out.append(check("project.exists", "project", "fail",
                             "Cloud Resource Manager API 미활성화", "Cloud Resource Manager API disabled",
                             detail, impact=["all"], blocking=True, auto_fixable=False, commands=cmds,
                             data={"api_disabled": "cloudresourcemanager.googleapis.com",
                                   "apis": ["cloudresourcemanager.googleapis.com"],
                                   "consumer_project": target}))
            run.set_fact(pid, "crm_disabled", True)
            run.set_fact(pid, "exists", None)
        else:
            status = "fail"
            detail = ("Project %s does not exist or the caller cannot read it (%s). Every other check depends on it."
                      % (pid, reason_of(err)))
            if err.kind not in ("denied", "not_found"):
                status = "skip"
                detail = "Project %s could not be read: %s." % (pid, reason_of(err))
            out.append(check("project.exists", "project", status, "프로젝트 존재/접근 확인", "Project exists & accessible",
                             detail, impact=["all"], blocking=True,
                             commands=["gcloud projects describe %s" % pid]))
            run.set_fact(pid, "exists", False if status == "fail" else None)
    else:
        state = str((payload or {}).get("state") or "")
        name = str((payload or {}).get("name") or "")
        number = name[9:] if name.startswith("projects/") else ""
        parent = str((payload or {}).get("parent") or "")
        if number:
            run.set_fact(pid, "number", number)
        run.set_fact(pid, "parent", parent)
        run.set_fact(pid, "display_name", str((payload or {}).get("displayName") or pid)[:120])
        if state and state != "ACTIVE":
            out.append(check("project.exists", "project", "fail", "프로젝트 상태", "Project state",
                             "Project %s is %s (must be ACTIVE)." % (pid, state), impact=["all"],
                             commands=["gcloud projects undelete %s" % pid] if state == "DELETE_REQUESTED" else []))
            run.set_fact(pid, "exists", False)
        else:
            out.append(check("project.exists", "project", "pass", "프로젝트 존재/접근 확인", "Project exists & accessible",
                             "Project %s is ACTIVE (number %s)." % (pid, number or "?"),
                             data={"project_number": number, "parent": parent}))
            run.set_fact(pid, "exists", True)

    anc = run.ancestry(pid)
    if anc is None:
        anc_err = run.fact(pid, "ancestry_err")
        if crm_disabled(run, pid, anc_err):
            out.append(crm_disabled_skip(run, pid, "project.ancestry", "project", "조직/폴더 계층",
                                         "Organization / folder ancestry", what="project ancestry"))
        else:
            out.append(skipped("project.ancestry", "project", "조직/폴더 계층", "Organization / folder ancestry",
                               anc_err or "denied", what="the project ancestry (resourcemanager.projects.get)"))
    else:
        org = next((a["id"] for a in anc if a["type"] == "organization"), "")
        folders = [a["id"] for a in anc if a["type"] == "folder"]
        if org:
            out.append(check("project.ancestry", "project", "pass", "조직/폴더 계층", "Organization / folder ancestry",
                             "Organization %s%s." % (org, (", folders " + " > ".join(reversed(folders))) if folders else ""),
                             data={"organization_id": org, "folders": folders}))
        else:
            out.append(check("project.ancestry", "project", "warn", "조직/폴더 계층", "Organization / folder ancestry",
                             "Project %s has no organization. IAM Deny Admin/Reviewer and Organization Policy "
                             "Administrator can only be granted on an organization, so per-user IAM Deny "
                             "enforcement (use enforcement_backend=notify_only) and org-policy model governance "
                             "are unavailable." % pid,
                             impact=["caps_enforcement", "model_governance"], data={"organization_id": "",
                                                                                     "folders": folders}))

    out.append(_billing_check(run, pid))
    return out


def _billing_check(run, pid: str) -> dict:
    title = ("결제(Billing) 연결", "Cloud Billing linked")
    payload, err = run.try_call("GET", "%s/projects/%s/billingInfo" % (BILLING_V1, urllib.parse.quote(pid, safe="")),
                                project_hint=pid)
    if err is not None:
        run.set_fact(pid, "billing_enabled", None)
        if err.kind == "denied" and not disabled_service(err):
            return check("project.billing", "project", "warn", *title,
                         "Billing information of %s is not visible to the caller (common with MSP/reseller "
                         "billing). The project itself must still have an active billing account: Cloud Run and "
                         "AI APIs cannot be enabled otherwise." % pid,
                         impact=["deployment"] if run.is_hub(pid) else ["usage"])
        return skipped("project.billing", "project", *title, err, what="billingInfo")
    enabled = (payload or {}).get("billingEnabled")
    account = str((payload or {}).get("billingAccountName") or "").rsplit("/", 1)[-1]
    run.set_fact(pid, "billing_enabled", bool(enabled))
    run.set_fact(pid, "billing_account", account)
    if enabled:
        return check("project.billing", "project", "pass", *title,
                     "Billing is enabled%s." % ((" (account %s)" % account) if account else " (account masked)"),
                     data={"billing_account": account})
    commands, accounts_note = _billing_link_commands(run, pid)
    if run.is_hub(pid):
        return check("project.billing", "project", "fail", *title,
                     "Billing is not enabled on the hub project %s (no billing account linked, or it was unlinked or "
                     "closed): Cloud Run, Artifact Registry, Secret Manager and BigQuery cannot be used and nothing "
                     "is created. Link a billing account and re-run the same command%s." % (pid, accounts_note),
                     impact=["deployment"], commands=commands,
                     data={"billing_accounts": [c.rsplit("=", 1)[-1] for c in commands if "--billing-account=" in c]})
    return check("project.billing", "project", "warn", *title,
                 "Billing is not enabled on managed project %s: AI usage there is unlikely and BigQuery datasets "
                 "cannot be created%s." % (pid, accounts_note), impact=["usage"], commands=commands)


def _billing_link_commands(run, pid: str):
    """(commands, note): `gcloud billing projects link` with the real ids of the OPEN billing accounts the caller can
    see (cloudbilling billingAccounts.list), so the command can be pasted as is; ACCOUNT_ID when none is visible."""
    # No server-side filter: billingAccounts.list rejects "open=true" with INVALID_ARGUMENT; `open` is checked below.
    payload, err = run.try_call("GET", "%s/billingAccounts" % BILLING_V1, params={"pageSize": 50}, project_hint=pid)
    ids = []
    if err is None:
        for acct in (payload or {}).get("billingAccounts") or []:
            if not isinstance(acct, dict) or acct.get("open") is False:
                continue
            aid = str(acct.get("name") or "").rsplit("/", 1)[-1]
            if re.match(r"^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", aid):
                ids.append(aid)
    if len(ids) == 1:
        return (["gcloud billing projects link %s --billing-account=%s" % (pid, ids[0])],
                " (open billing account visible to you: %s)" % ids[0])
    if ids:
        return (["gcloud billing projects link %s --billing-account=%s" % (pid, a) for a in ids[:3]]
                + ["gcloud billing accounts list --filter=open=true"],
                " (pick one of your open billing accounts: %s)" % ", ".join(ids[:5]))
    return (["gcloud billing accounts list --filter=open=true",
             "gcloud billing projects link %s --billing-account=ACCOUNT_ID" % pid],
            " (no open billing account is visible to you: ask a Billing Account User/Administrator for one)")


# ---------------------------------------------------------------------------
# region (cross-project, category `config`)
# ---------------------------------------------------------------------------

RUN_V1 = "https://run.googleapis.com/v1"
REGION_RE = re.compile(r"^[a-z]+(-[a-z]+)+[0-9]{1,2}$")
# Cloud Run regions as listed live on 2026-12-18 (gcloud run regions list). Used only when the live list cannot be read
# (on a brand-new project run.googleapis.com is not enabled yet, which is the normal first install): a region in this
# list is then accepted as known, any other one stays "could not verify" and the installer re-checks it right after it
# enables the API, before anything regional is created.
KNOWN_RUN_REGIONS = frozenset((
    "africa-south1", "asia-east1", "asia-east2", "asia-northeast1", "asia-northeast2", "asia-northeast3",
    "asia-south1", "asia-south2", "asia-southeast1", "asia-southeast2", "asia-southeast3",
    "australia-southeast1", "australia-southeast2", "europe-central2", "europe-north1", "europe-north2",
    "europe-southwest1", "europe-west1", "europe-west10", "europe-west12", "europe-west2", "europe-west3",
    "europe-west4", "europe-west6", "europe-west8", "europe-west9", "me-central1", "me-central2", "me-west1",
    "northamerica-northeast1", "northamerica-northeast2", "northamerica-south1", "southamerica-east1",
    "southamerica-west1", "us-central1", "us-east1", "us-east4", "us-east5", "us-south1", "us-west1",
    "us-west2", "us-west3", "us-west4",
))


def region_check(run) -> dict:
    """config.region: the hub region must be a real Cloud Run location. A typo (asia-northeast-3, seoul) otherwise
    passes every policy check and fails half-way through the install. Syntax is checked locally; the list of Cloud
    Run locations of the hub is read when Cloud Run is enabled (unreadable = could not verify, never a pass)."""
    title = ("허브 리전 값", "Hub region value")
    cid = "config.region"
    region = run.region
    verify = "gcloud run regions list --project %s --format='value(locationId)'" % run.hub
    if not REGION_RE.match(region):
        item = check(cid, "config", "fail", *title,
                     "'%s' is not a valid region name (expected e.g. asia-northeast3, us-central1; zones and "
                     "multi-regions are not regions). [안내] 리전 이름 형식이 아닙니다(예: asia-northeast3). --region 값을 "
                     "고쳐 다시 실행하세요." % region, impact=["deployment"], commands=[verify],
                     data={"region": region})
        item["project"] = run.hub
        return item
    payload, err = run.try_call("GET", "%s/projects/%s/locations" % (RUN_V1, urllib.parse.quote(run.hub, safe="")),
                                params={"pageSize": 500}, project_hint=run.hub)
    names = sorted({str(l.get("locationId") or "") for l in (payload or {}).get("locations") or []
                    if isinstance(l, dict) and l.get("locationId")}) if err is None else []
    if err is not None or not names:
        why = reason_of(err) if err is not None else "the location list was empty"
        if run.api_enabled(run.hub, "run.googleapis.com") is False:
            why = "run.googleapis.com is not enabled yet (the installer enables it)"
        # Only when the reason is "the API is not enabled yet" (the normal state of a first install): a list that
        # cannot be read for any other reason (permission denied, an error) stays "could not verify".
        if region in KNOWN_RUN_REGIONS and run.api_enabled(run.hub, "run.googleapis.com") is False:
            item = check(cid, "config", "info", *title,
                         "Region '%s' is a known Cloud Run region. The live list of %s could not be read (%s); the "
                         "installer confirms it again right after enabling the API. [안내] 알려진 Cloud Run 리전입니다. "
                         "이 프로젝트의 실제 목록은 아직 조회할 수 없어(API 미활성 등) 설치가 API 를 켠 직후 다시 확인합니다."
                         % (region, run.hub, why), data={"region": region, "verified": "known_list"})
            item["project"] = run.hub
            return item
        if region in KNOWN_RUN_REGIONS:
            item = check(cid, "config", "skip", *title,
                         "Region '%s' is a known Cloud Run region, but the Cloud Run locations of %s could not be "
                         "listed (%s), so it was not confirmed live for this project. [확인 불가] 알려진 Cloud Run "
                         "리전이지만 이 프로젝트의 실제 지원 목록을 조회하지 못했습니다. 아래 명령으로 확인하세요."
                         % (region, run.hub, why), commands=[verify], data={"region": region})
        else:
            item = check(cid, "config", "skip", *title,
                         "Region '%s' has a valid form, but the Cloud Run locations of %s could not be listed (%s), so "
                         "it was not confirmed to exist and it is not in the list of regions this release knows. [확인 불가] "
                         "리전 형식은 맞지만 이 릴리스가 아는 Cloud Run 리전 목록에 없고, 실제 목록도 조회하지 못했습니다. 오타인지 "
                         "확인하세요(예: asia-northeast3). 설치는 API 를 켠 직후 다시 확인하고, 없는 리전이면 리소스를 만들기 전에 "
                         "멈춥니다." % (region, run.hub, why), commands=[verify], data={"region": region})
    elif region not in names:
        near = [n for n in names if n.split("-")[0] == region.split("-")[0]][:6]
        item = check(cid, "config", "fail", *title,
                     "Region '%s' is not a Cloud Run location of %s (typo or unsupported). Available e.g.: %s. "
                     "[안내] 이 프로젝트에서 Cloud Run 을 배포할 수 없는 리전입니다. --region 값을 고쳐 다시 실행하세요."
                     % (region, run.hub, ", ".join(near or names[:6])), impact=["deployment"], commands=[verify],
                     data={"region": region, "available": names[:100], "suggest_region": (near or names)[0]})
    else:
        item = check(cid, "config", "pass", *title, "Region %s is a Cloud Run location of %s." % (region, run.hub),
                     data={"region": region})
    item["project"] = run.hub
    return item


def cross_org_checks(run) -> list[dict]:
    """project.cross_org: a managed (spoke) project of ANOTHER organization than the hub. Organization-level roles
    (Deny Admin / Reviewer, Organization Policy Administrator) granted by --grant-org-roles apply to the hub's
    organization only (deploy.sh grants on ORG_ID of the hub), so blocking and model governance do not work there
    until that organization's administrator grants them; domain restricted sharing of either organization can also
    refuse the cross-organization grants."""
    hub_org = run.fact(run.hub, "org")
    out = []
    for pid in run.projects[1:]:
        org = run.fact(pid, "org")
        if not hub_org or not org or org == hub_org:
            continue
        cmds = [cmd_bind_org_role(org, run.enforcer_sa, "roles/iam.denyAdmin"),
                cmd_bind_org_role(org, run.runtime_sa, "roles/iam.denyReviewer"),
                cmd_bind_org_role(org, run.runtime_sa, "roles/orgpolicy.policyAdmin")]
        item = check("project.cross_org", "project", "warn", "타 조직 관리 프로젝트", "Managed project in another organization",
                     "Managed project %s belongs to organization %s, the hub %s to organization %s. --grant-org-roles "
                     "grants organization roles only on the hub's organization: IAM Deny blocking and model "
                     "governance in %s need the commands below, run by an administrator of organization %s. Domain "
                     "restricted sharing in either organization can refuse these cross-organization grants (and the "
                     "log sink writer grant on the hub dataset). [안내] 관리 프로젝트가 허브와 다른 조직에 있습니다. 조직 수준 "
                     "역할은 허브 조직에만 부여되므로, 차단·모델 거버넌스를 쓰려면 상대 조직 관리자가 아래 명령을 실행해야 합니다."
                     % (pid, org, run.hub, hub_org, pid, org),
                     impact=["caps_enforcement", "model_governance"], commands=cmds,
                     data={"hub_organization": hub_org, "organization": org})
        item["project"] = pid
        out.append(item)
    return out


def cmd_bind_org_role(org: str, sa_email: str, role: str) -> str:
    return ("gcloud organizations add-iam-policy-binding %s --member=serviceAccount:%s --role=%s --condition=None"
            % (org, sa_email, role))


# ---------------------------------------------------------------------------
# apis
# ---------------------------------------------------------------------------

def _batch_get(run, pid: str, services: list[str]):
    """{service: 'ENABLED'|'DISABLED'} via services:batchGet (max 30 per call). Raises GcpError."""
    states: dict[str, str] = {}
    for i in range(0, len(services), 30):
        chunk = services[i:i + 30]
        payload = run.call("GET", "%s/projects/%s/services:batchGet" % (SERVICEUSAGE_V1, urllib.parse.quote(pid, safe="")),
                           params={"names": ["projects/%s/services/%s" % (pid, s) for s in chunk]}, project_hint=pid)
        for svc in (payload or {}).get("services") or []:
            name = str(((svc or {}).get("config") or {}).get("name") or str((svc or {}).get("name") or "").rsplit("/", 1)[-1])
            if name:
                states[name] = str((svc or {}).get("state") or "")
    return states


def api_checks(run, pid: str) -> list[dict]:
    expected = HUB_APIS if run.is_hub(pid) else managed_apis(run)
    services = [s for s, _, _, _ in expected]
    try:
        states = _batch_get(run, pid, services)
    except GcpError as err:
        run.set_fact(pid, "enabled_services", None)
        cmds = []
        if disabled_service(err):
            cmds = [cmd_enable(run.quota, ["serviceusage.googleapis.com"])]
        return [skipped("api.state", "apis", "API 활성화 상태", "API enablement state", err,
                        what="Service Usage services:batchGet (roles/serviceusage.serviceUsageViewer)",
                        commands=cmds)]
    enabled = {s for s, st in states.items() if st == "ENABLED"}
    run.set_fact(pid, "enabled_services", enabled)
    out = []
    missing_required, missing_optional = [], []
    for service, level, impact, what in expected:
        cid = "api.%s.enabled" % short(service)
        title_ko = "%s API 활성화" % short(service)
        title_en = "%s enabled" % service
        if service in enabled:
            out.append(check(cid, "apis", "pass", title_ko, title_en, "%s is enabled (%s)." % (service, what),
                             impact=impact))
            continue
        cmd = cmd_enable(pid, [service])
        if service in CONDITIONAL_APIS and not _conditional_api_needed(run, service):
            # The installer enables this API only with the matching option (deploy.sh HUB_OPTIONAL); without it the
            # API is simply not used. Reporting it as "will be enabled automatically" or as a warning would be false.
            flag, what_ko = CONDITIONAL_APIS[service]
            out.append(check(cid, "apis", "info", title_ko, title_en,
                             "%s is not enabled on %s and is not needed: %s is off (the installer enables it only "
                             "with %s). [안내] %s 옵션을 쓰지 않으므로 필요하지 않습니다(%s 를 주면 설치 스크립트가 켭니다)."
                             % (service, pid, what, flag, what_ko, flag),
                             impact=impact, data={"not_needed": True, "enabled_by_flag": flag}))
            continue
        if level == "required":
            if run.is_hub(pid) or service in MANAGED_CORE or not run.central:
                missing_required.append(service)
                out.append(check(cid, "apis", "fail", title_ko, title_en,
                                 "%s is not enabled on %s project %s. Disabled feature(s): %s (%s). prepare.sh / "
                                 "deploy.sh enable it automatically." % (service, run.role(pid), pid,
                                                                         ", ".join(impact), what),
                                 impact=impact, commands=[cmd], auto_fixable=True))
                continue
        if level in ("required", "optional"):
            missing_optional.append(service)
            out.append(check(cid, "apis", "warn", title_ko, title_en,
                             "%s is not enabled on %s: %s is degraded or uses its fallback." % (service, pid, what),
                             impact=impact, commands=[cmd], auto_fixable=True))
        else:
            out.append(check(cid, "apis", "info", title_ko, title_en,
                             "%s is not enabled on %s: the %s surface is not used in this project (its features "
                             "report not_applicable)." % (service, pid, ", ".join(impact)),
                             impact=impact, data={"surface_unused": True}))
    if missing_required or missing_optional:
        run.set_fact(pid, "missing_apis", missing_required + missing_optional)
    return out
