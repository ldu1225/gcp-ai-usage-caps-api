"""Readiness categories `iam` (runtime / enforcer / deployer permissions), `enforcement` (IAM Deny v2 state, Pub/Sub,
Scheduler, Cloud Run) and `quotas` (Cloud Quotas API reachability).

Permission evaluation has two modes (Run.identity_mode):
- `caller`   inside Cloud Run / the Enforcer Job: the caller IS the runtime identity, so
             `projects.testIamPermissions` gives the exact answer (HTTP 400 on an unknown permission is handled by
             re-testing permissions one by one, like the reference preflight);
- `bindings` from the CLI / installer: the caller is the deployer. The runtime and enforcer service accounts are
             evaluated from the allow policies of the project and its ancestors against a role -> permission table,
             and the deployer's own permissions are tested with testIamPermissions (`iam.deployer.permissions`).
Missing permissions map to least-privilege predefined roles and copy-paste gcloud commands; organization-only roles
(Organization Policy Administrator, Deny Admin/Reviewer) produce organization-level commands.
"""

from __future__ import annotations

import re
import urllib.parse

from .. import config
from ..gcp import GcpError
from . import enforcers
from .readiness_core import (CRM_V1, CRM_V3, DOCS, IAM_V2, PUBSUB_V1, QUOTAS_V1, RUN_V2, SCHEDULER_V1, check,
                             cmd_bind_folder, cmd_bind_org, cmd_bind_project, cmd_enable, crm_disabled,
                             crm_disabled_skip, disabled_service, sa_member, skipped)

# Project-level custom role holding only aiplatform.endpoints.fetchPublisherModelConfig (created by deploy.sh /
# Terraform in every project); `{project}` is replaced by the project id in grant commands.
VERTEX_LOGGING_READER_ID = "gcpAiCapsVertexLoggingReader"
VERTEX_LOGGING_READER = "projects/{project}/roles/" + VERTEX_LOGGING_READER_ID
VERTEX_FETCH = "aiplatform.endpoints.fetchPublisherModelConfig"
VERTEX_SET = "aiplatform.endpoints.setPublisherModelConfig"

# Minimal Discovery Engine custom role (created by deploy.sh / Terraform instead of broad roles/discoveryengine.editor).
DISCOVERY_ENGINE_CONFIG_ID = "gcpAiCapsDiscoveryEngineConfig"
DISCOVERY_ENGINE_CONFIG = "projects/{project}/roles/" + DISCOVERY_ENGINE_CONFIG_ID
DISCOVERY_ENGINE_PERMS_TUPLE = (
    "discoveryengine.engines.get",
    "discoveryengine.engines.list",
    "discoveryengine.engines.update",
    "discoveryengine.devToolsConfigs.get",
)
DISCOVERY_ENGINE_PERMS = frozenset(DISCOVERY_ENGINE_PERMS_TUPLE)

# (permission, least-privilege role, level, feature, where) — where: all | hub | dataset
RUNTIME_PERMISSIONS = (
    ("resourcemanager.projects.get", "roles/browser", "required", "scope", "all"),
    ("resourcemanager.projects.getIamPolicy", "roles/browser", "optional", "readiness", "all"),
    ("serviceusage.services.get", "roles/serviceusage.serviceUsageConsumer", "optional", "readiness", "all"),
    ("logging.logEntries.list", "roles/logging.viewer", "required", "usage", "all"),
    ("logging.privateLogEntries.list", "roles/logging.privateLogViewer", "required", "usage", "all"),
    ("bigquery.jobs.create", "roles/bigquery.jobUser", "required", "usage", "hub"),
    ("bigquery.tables.getData", "roles/bigquery.dataViewer", "required", "usage", "dataset"),
    ("iam.denypolicies.get", "roles/iam.denyReviewer", "optional", "caps_enforcement", "all"),
    ("orgpolicy.policy.get", "roles/orgpolicy.policyViewer", "optional", "model_governance", "all"),
    ("orgpolicy.policies.create", "roles/orgpolicy.policyAdmin", "optional", "model_governance", "all"),
    ("orgpolicy.policies.update", "roles/orgpolicy.policyAdmin", "optional", "model_governance", "all"),
    ("orgpolicy.policies.delete", "roles/orgpolicy.policyAdmin", "optional", "model_governance", "all"),
    ("cloudquotas.quotas.get", "roles/cloudquotas.viewer", "optional", "quota_management", "all"),
    ("cloudquotas.quotas.update", "roles/cloudquotas.admin", "optional", "quota_management", "all"),
    ("monitoring.timeSeries.list", "roles/monitoring.viewer", "optional", "quota_management", "all"),
    ("discoveryengine.engines.get", DISCOVERY_ENGINE_CONFIG, "optional", "gemini_enterprise", "all"),
    ("discoveryengine.engines.list", DISCOVERY_ENGINE_CONFIG, "optional", "gemini_enterprise", "all"),
    ("discoveryengine.engines.update", DISCOVERY_ENGINE_CONFIG, "optional", "gemini_enterprise", "all"),
    ("discoveryengine.devToolsConfigs.get", DISCOVERY_ENGINE_CONFIG, "optional", "gemini_enterprise", "all"),
    # Gemini Platform inference request metadata logging state (readiness + GET /v1/projects/{p}/vertex-logging). No
    # read-only predefined role is documented to hold it, so the installer creates a one-permission custom role.
    ("aiplatform.endpoints.fetchPublisherModelConfig", VERTEX_LOGGING_READER, "optional", "vertex_inference_logging",
     "all"),
)
ENFORCER_PERMISSIONS = (
    ("iam.denypolicies.get", "roles/iam.denyAdmin", "required", "caps_enforcement", "all"),
    ("iam.denypolicies.create", "roles/iam.denyAdmin", "required", "caps_enforcement", "all"),
    ("iam.denypolicies.update", "roles/iam.denyAdmin", "required", "caps_enforcement", "all"),
    ("iam.denypolicies.delete", "roles/iam.denyAdmin", "required", "caps_enforcement", "all"),
    ("logging.logEntries.list", "roles/logging.viewer", "required", "usage", "all"),
    ("logging.privateLogEntries.list", "roles/logging.privateLogViewer", "required", "usage", "all"),
    ("bigquery.jobs.create", "roles/bigquery.jobUser", "required", "usage", "hub"),
    ("bigquery.tables.getData", "roles/bigquery.dataViewer", "required", "usage", "dataset"),
)
DEPLOYER_HUB = (
    ("serviceusage.services.enable", "roles/serviceusage.serviceUsageAdmin"),
    ("resourcemanager.projects.getIamPolicy", "roles/resourcemanager.projectIamAdmin"),
    ("resourcemanager.projects.setIamPolicy", "roles/resourcemanager.projectIamAdmin"),
    ("iam.serviceAccounts.create", "roles/iam.serviceAccountAdmin"),
    ("iam.serviceAccounts.setIamPolicy", "roles/iam.serviceAccountAdmin"),
    ("iam.serviceAccounts.actAs", "roles/iam.serviceAccountUser"),
    ("storage.buckets.create", "roles/storage.admin"),
    ("secretmanager.secrets.create", "roles/secretmanager.admin"),
    ("run.services.create", "roles/run.admin"),
    ("run.services.setIamPolicy", "roles/run.admin"),
    ("artifactregistry.repositories.create", "roles/artifactregistry.admin"),
    ("cloudbuild.builds.create", "roles/cloudbuild.builds.editor"),
    ("bigquery.datasets.create", "roles/bigquery.admin"),
    ("logging.sinks.create", "roles/logging.configWriter"),
    ("pubsub.topics.create", "roles/pubsub.admin"),
    ("cloudscheduler.jobs.create", "roles/cloudscheduler.admin"),
)
DEPLOYER_MANAGED = (
    ("serviceusage.services.enable", "roles/serviceusage.serviceUsageAdmin"),
    ("resourcemanager.projects.getIamPolicy", "roles/resourcemanager.projectIamAdmin"),
    ("resourcemanager.projects.setIamPolicy", "roles/resourcemanager.projectIamAdmin"),
    ("logging.sinks.create", "roles/logging.configWriter"),
    ("logging.sinks.get", "roles/logging.configWriter"),
)
# Optional installer permissions on every project: enabling Gemini Platform inference request metadata logging
# (prepare.sh) and creating the gcpAiCapsVertexLoggingReader custom role (deploy.sh). Missing ones only warn: the
# installer skips those steps and prints the commands.
DEPLOYER_OPTIONAL = (
    # Verified live: Gemini Platform User is enough for set/fetchPublisherModelConfig (least privilege).
    ("aiplatform.endpoints.setPublisherModelConfig", "roles/aiplatform.user"),
    ("aiplatform.endpoints.fetchPublisherModelConfig", "roles/aiplatform.user"),
    ("iam.roles.create", "roles/iam.roleAdmin"),
)
SCOPE_PERMISSIONS = ("iam.denypolicies.get", "iam.denypolicies.create", "iam.denypolicies.update",
                     "iam.denypolicies.delete")

ORG_ONLY_ROLES = {"roles/orgpolicy.policyAdmin", "roles/iam.denyAdmin", "roles/iam.denyReviewer"}
ROLE_COVERS = {
    "roles/cloudquotas.admin": {"roles/cloudquotas.viewer"},
    "roles/discoveryengine.editor": {"roles/discoveryengine.viewer"},
    "roles/orgpolicy.policyAdmin": {"roles/orgpolicy.policyViewer"},
    "roles/iam.denyAdmin": {"roles/iam.denyReviewer"},
    "roles/logging.privateLogViewer": set(),
}

# Role -> permissions (subset relevant to this product) used in `bindings` mode.
_ALL_PROJECT = {"resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy", "serviceusage.services.get", "logging.logEntries.list",
                "logging.privateLogEntries.list", "bigquery.jobs.create", "bigquery.tables.getData",
                "monitoring.timeSeries.list", "discoveryengine.engines.get", "discoveryengine.engines.list",
                "discoveryengine.engines.update", "discoveryengine.devToolsConfigs.get",
                "cloudquotas.quotas.get", "cloudquotas.quotas.update", "orgpolicy.policy.get", VERTEX_FETCH, VERTEX_SET}
ROLE_PERMISSIONS = {
    "roles/owner": _ALL_PROJECT,
    "roles/editor": _ALL_PROJECT - {"logging.privateLogEntries.list"},
    "roles/viewer": {"resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy",
                     "serviceusage.services.get", "logging.logEntries.list",
                     "monitoring.timeSeries.list", "discoveryengine.engines.get", "discoveryengine.engines.list",
                     "discoveryengine.devToolsConfigs.get", "cloudquotas.quotas.get",
                     "orgpolicy.policy.get"},
    "roles/browser": {"resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy"},
    "roles/iam.securityReviewer": {"resourcemanager.projects.getIamPolicy", "iam.denypolicies.get"},
    "roles/serviceusage.serviceUsageConsumer": {"serviceusage.services.get"},
    "roles/serviceusage.serviceUsageViewer": {"serviceusage.services.get"},
    "roles/logging.viewer": {"logging.logEntries.list", "resourcemanager.projects.get"},
    "roles/logging.privateLogViewer": {"logging.logEntries.list", "logging.privateLogEntries.list"},
    "roles/logging.admin": {"logging.logEntries.list", "logging.privateLogEntries.list"},
    "roles/bigquery.jobUser": {"bigquery.jobs.create", "resourcemanager.projects.get"},
    "roles/bigquery.user": {"bigquery.jobs.create"},
    "roles/bigquery.dataViewer": {"bigquery.tables.getData"},
    "roles/bigquery.dataEditor": {"bigquery.tables.getData"},
    "roles/bigquery.dataOwner": {"bigquery.tables.getData"},
    "roles/bigquery.admin": {"bigquery.tables.getData", "bigquery.jobs.create"},
    "roles/iam.denyReviewer": {"iam.denypolicies.get"},
    "roles/iam.denyAdmin": {"iam.denypolicies.get", "iam.denypolicies.create", "iam.denypolicies.update",
                            "iam.denypolicies.delete"},
    "roles/orgpolicy.policyViewer": {"orgpolicy.policy.get"},
    "roles/orgpolicy.policyAdmin": {"orgpolicy.policy.get", "orgpolicy.policies.create", "orgpolicy.policies.update",
                                    "orgpolicy.policies.delete"},
    "roles/cloudquotas.viewer": {"cloudquotas.quotas.get"},
    "roles/cloudquotas.admin": {"cloudquotas.quotas.get", "cloudquotas.quotas.update"},
    "roles/monitoring.viewer": {"monitoring.timeSeries.list"},
    "roles/monitoring.editor": {"monitoring.timeSeries.list"},
    "roles/discoveryengine.viewer": {"discoveryengine.engines.get", "discoveryengine.engines.list",
                                     "discoveryengine.devToolsConfigs.get"},
    "roles/discoveryengine.editor": set(DISCOVERY_ENGINE_PERMS),
    "roles/discoveryengine.admin": set(DISCOVERY_ENGINE_PERMS),
    # Gemini Platform Administrator / User hold the publisher model config permissions (User: per Google's
    # request-response logging guidance; not exhaustively verified for fetch).
    "roles/aiplatform.admin": {VERTEX_FETCH, VERTEX_SET},
    "roles/aiplatform.user": {VERTEX_FETCH, VERTEX_SET},
}


def _role_permissions(role: str) -> set:
    """Permissions of a role for `bindings` mode, including the installer's project/org custom roles."""
    if role.endswith("/roles/" + VERTEX_LOGGING_READER_ID):
        return {VERTEX_FETCH}
    if role.endswith("/roles/" + DISCOVERY_ENGINE_CONFIG_ID):
        return set(DISCOVERY_ENGINE_PERMS)
    return ROLE_PERMISSIONS.get(role, set())


# ---------------------------------------------------------------------------
# Permission evaluation
# ---------------------------------------------------------------------------

def test_permissions(run, resource_url: str, perms: list[str], hint: str = ""):
    """(granted:set, valid:set) via <resource>:testIamPermissions; unknown permissions (HTTP 400) are retested
    individually and dropped. Raises GcpError on other failures."""
    try:
        payload = run.call("POST", resource_url, json_body={"permissions": list(perms)}, project_hint=hint)
        return set((payload or {}).get("permissions") or []), set(perms)
    except GcpError as err:
        if err.kind != "invalid":
            raise
    granted, valid = set(), set()
    for perm in perms:
        try:
            payload = run.call("POST", resource_url, json_body={"permissions": [perm]}, project_hint=hint)
            valid.add(perm)
            granted |= set((payload or {}).get("permissions") or [])
        except GcpError as sub:
            if sub.kind != "invalid":
                raise
    return granted, valid


def _member_roles(policies: list[dict], member: str) -> set[str]:
    roles = set()
    low = member.lower()
    for pol in policies:
        for b in (pol or {}).get("bindings") or []:
            if b.get("condition"):
                continue
            if low in [m.lower() for m in b.get("members") or []]:
                roles.add(str(b.get("role") or ""))
    return roles


def _ancestor_policies(run, pid: str) -> tuple[list[dict], bool]:
    out = []
    org_unreadable = False
    for anc in run.ancestry(pid) or []:
        if anc["type"] == "organization":
            pol, err = run.try_call("POST", "%s/organizations/%s:getIamPolicy" % (CRM_V1, anc["id"]),
                                    json_body={"options": {"requestedPolicyVersion": 3}})
            if err is not None:
                org_unreadable = True
        elif anc["type"] == "folder":
            pol, err = run.try_call("POST", "%s/folders/%s:getIamPolicy" % (CRM_V3, anc["id"]),
                                    json_body={"options": {"requestedPolicyVersion": 3}})
        else:
            continue
        if err is None and pol:
            out.append(pol)
    return out, org_unreadable


def _bindings_granted_meta(run, pid: str, member: str):
    """(granted perms, roles, err, org_unreadable) for `member` from project + ancestor allow policies."""
    pol, err = run.iam_policy(pid)
    if err is not None:
        return None, None, err, False
    anc_policies, org_unreadable = _ancestor_policies(run, pid)
    policies = [pol or {}] + anc_policies
    roles = _member_roles(policies, member)
    granted = set()
    for role in roles:
        granted |= _role_permissions(role)
    return granted, roles, None, org_unreadable


def _bindings_granted(run, pid: str, member: str):
    granted, roles, err, _ = _bindings_granted_meta(run, pid, member)
    return granted, roles, err


def _applicable(run, pid: str, table) -> list[tuple]:
    out = []
    for perm, role, level, feature, where in table:
        if not getattr(run, "use_bigquery", True) and perm.startswith("bigquery."):
            continue
        if where == "hub" and not run.is_hub(pid):
            continue
        if where == "dataset" and pid not in ([run.dataset_project] if run.central else run.projects):
            continue
        out.append((perm, role, level, feature))
    return out


def _minimal_roles(roles: list[str]) -> list[str]:
    out = []
    for r in roles:
        if any(r in ROLE_COVERS.get(other, set()) for other in roles if other != r):
            continue
        if r not in out:
            out.append(r)
    return out


def cmd_create_vertex_reader(pid: str) -> str:
    return ("gcloud iam roles create %s --project=%s --title=\"GCP AI Caps Vertex logging reader\" "
            "--permissions=%s --stage=GA" % (VERTEX_LOGGING_READER_ID, pid, VERTEX_FETCH))


def cmd_create_discovery_engine_config(pid: str) -> str:
    return ("gcloud iam roles create %s --project=%s --title=\"GCP AI Caps Discovery Engine model config updater\" "
            "--permissions=%s --stage=GA" % (DISCOVERY_ENGINE_CONFIG_ID, pid, ",".join(DISCOVERY_ENGINE_PERMS_TUPLE)))


def _grant_commands(run, pid: str, member: str, roles: list[str]) -> list[str]:
    cmds = []
    for role in roles:
        if role in ORG_ONLY_ROLES:
            org = run.org_of(pid)
            if org or not _known_no_org(run, pid):
                cmds.append(cmd_bind_org(org or "ORGANIZATION_ID", member, role))
            else:
                cmds.append("# %s cannot be granted to %s: project %s has no organization (Google allows this role "
                            "only on an organization). %s" % (role, member, pid, NO_ORG_HINT))
        elif role.endswith("/roles/" + VERTEX_LOGGING_READER_ID):
            cmds.append(cmd_create_vertex_reader(pid))
            cmds.append(cmd_bind_project(pid, member, role))
        elif role.endswith("/roles/" + DISCOVERY_ENGINE_CONFIG_ID):
            cmds.append(cmd_create_discovery_engine_config(pid))
            cmds.append(cmd_bind_project(pid, member, role))
        else:
            cmds.append(cmd_bind_project(pid, member, role))
    return list(dict.fromkeys(cmds))


NO_ORG_HINT = ("Without an organization IAM Deny enforcement and org-policy model governance are unavailable; "
               "install with --enforcement-backend notify_only (the installer selects it automatically).")


def _known_no_org(run, pid: str) -> bool:
    """True when the ancestry of pid was read and has no organization (not merely unreadable)."""
    try:
        anc = run.ancestry(pid)
    except Exception:  # pylint: disable=broad-except
        return False
    return anc is not None and not any(a.get("type") == "organization" for a in anc)


DEPLOYER_MEMBER_RE = re.compile(r"^(user|serviceAccount):[^\s@]+@[^\s@]+$")


def deployer_member(run) -> str:
    """IAM member of the identity running the installer (CAPS_API_DEPLOYER_MEMBER, set by the preflight CLI from the
    gcloud account / impersonated service account); user:YOUR_ACCOUNT when unknown."""
    member = str((run.env or {}).get("CAPS_API_DEPLOYER_MEMBER") or "").strip()
    return member if DEPLOYER_MEMBER_RE.match(member) else "user:YOUR_ACCOUNT"


def _verdict(run, pid: str, cid: str, title: tuple, who: str, member: str, needed: list[tuple], granted: set,
             valid: set | None, mode: str, roles_found=None) -> dict:
    missing = [(p, r, lvl, f) for p, r, lvl, f in needed if (valid is None or p in valid) and p not in granted]
    req = [m for m in missing if m[2] == "required"]
    data = {"identity": who, "mode": mode, "missing": [m[0] for m in missing],
            "roles": sorted(roles_found) if roles_found is not None else None}
    if not missing:
        return check(cid, "iam", "pass", *title, "%s has every permission needed on %s (%s)." % (who, pid, mode),
                     data=data)
    roles = [r.replace("{project}", pid) for r in _minimal_roles([m[1] for m in missing])]
    data["missing_roles"] = roles
    cmds = _grant_commands(run, pid, member, roles)
    features = sorted({m[3] for m in missing})
    detail = "%s lacks on %s: %s (features: %s). Grant: %s." % (
        who, pid, ", ".join(m[0] for m in missing), ", ".join(features), ", ".join(roles))
    if any(r in ORG_ONLY_ROLES for r in roles):
        detail += " Organization Policy Administrator / Deny Admin / Deny Reviewer can only be granted on the organization."
    status = "fail" if req else "warn"
    return check(cid, "iam", status, *title, detail, impact=features, commands=cmds, auto_fixable=True, data=data,
                 blocking=bool(req) if status == "fail" else None)


def runtime_permission_check(run, pid: str) -> dict:
    title = ("런타임 서비스 계정 권한", "Runtime service account permissions")
    cid = "iam.runtime.permissions"
    needed = _applicable(run, pid, RUNTIME_PERMISSIONS)
    if run.enforcement_backend != "iam_deny":
        needed = [n for n in needed if not n[0].startswith("iam.denypolicies")]
    member = sa_member(run.runtime_sa)
    if run.identity_mode == "caller":
        try:
            granted, valid = test_permissions(run, "%s/projects/%s:testIamPermissions" % (
                CRM_V1, urllib.parse.quote(pid, safe="")), [n[0] for n in needed], hint=pid)
        except GcpError as err:
            if crm_disabled(run, pid, err):
                return crm_disabled_skip(run, pid, cid, "iam", *title, what="runtime permissions on %s" % pid)
            return skipped(cid, "iam", *title, err, what="projects.testIamPermissions on %s" % pid)
        run.set_fact(pid, "runtime_granted", granted)
        return _verdict(run, pid, cid, title, run.runtime_sa, member, needed, granted, valid, "testIamPermissions")
    granted, roles, err = _bindings_granted(run, pid, member)
    if err is not None:
        if crm_disabled(run, pid, err):
            return crm_disabled_skip(run, pid, cid, "iam", *title, what="IAM policy of %s" % pid)
        return skipped(cid, "iam", *title, err, what="IAM policy of %s" % pid)
    run.set_fact(pid, "runtime_granted", granted)
    if not roles and not run.runtime_sa_configured:
        item = _verdict(run, pid, cid, title, run.runtime_sa, member, needed, granted, None, "planned")
        if item["status"] != "pass":
            item["status"] = "info"
            item.pop("blocking", None)
            item["detail"] = ("Runtime service account %s has no grants on %s yet; deploy.sh grants: %s." % (
                run.runtime_sa, pid, ", ".join(item["data"].get("missing_roles") or [])))
        return item
    return _verdict(run, pid, cid, title, run.runtime_sa, member, needed, granted, None, "allow-policy bindings",
                    roles_found=roles)


def enforcer_permission_check(run, pid: str) -> dict | None:
    if run.enforcement_backend != "iam_deny" or run.deny_attachment == "scope":
        return None
    title = ("집행(Enforcer) 서비스 계정 권한", "Enforcer service account permissions")
    cid = "iam.enforcer.permissions"
    member = sa_member(run.enforcer_sa)
    if _known_no_org(run, pid):
        return check(cid, "iam", "warn", *title,
                     "Project %s has no organization: IAM Deny blocking cannot work there (roles/iam.denyAdmin can "
                     "only be granted on an organization, iam.denypolicies.create is not allowed in custom roles and "
                     "Owner does not hold it). %s Caps, usage, alerts and webhooks keep working." % (pid, NO_ORG_HINT),
                     impact=["caps_enforcement"], data={"organization_id": "", "iam_deny_available": False})
    needed = _applicable(run, pid, ENFORCER_PERMISSIONS)
    granted, roles, err, org_unreadable = _bindings_granted_meta(run, pid, member)
    if err is not None:
        if crm_disabled(run, pid, err):
            return crm_disabled_skip(run, pid, cid, "iam", *title, what="IAM policy of %s" % pid)
        return skipped(cid, "iam", *title, err, what="IAM policy of %s and its ancestors" % pid)
    run.set_fact(pid, "enforcer_granted", granted)
    if not roles and not run.enforcer_sa_configured:
        item = _verdict(run, pid, cid, title, run.enforcer_sa, member, needed, granted, None, "planned")
        if item["status"] != "pass":
            item["status"] = "info"
            item.pop("blocking", None)
            item["detail"] = ("Enforcer service account %s has no grants on %s yet; deploy.sh grants project roles, "
                              "and roles/iam.denyAdmin on the organization with --grant-org-roles." % (run.enforcer_sa, pid))
        return item
    item = _verdict(run, pid, cid, title, run.enforcer_sa, member, needed, granted, None, "allow-policy bindings",
                    roles_found=roles)
    if item["status"] != "pass" and org_unreadable:
        missing_roles = set((item.get("data") or {}).get("missing_roles") or ())
        if missing_roles and missing_roles.issubset(ORG_ONLY_ROLES):
            org_id = run.org_of(pid) or "ORGANIZATION_ID"
            return check(
                cid, "iam", "skip", *title,
                "Project-level permissions of %s on %s are present; organization %s IAM allow policy is not readable "
                "by the runtime identity, so organization-level %s could not be verified from bindings."
                % (run.enforcer_sa, pid, org_id, ", ".join(sorted(missing_roles))),
                commands=(item.get("remediation") or {}).get("commands") or [],
                data=dict(item.get("data") or {}, org_policy_unreadable=True),
            )
    if item["status"] == "fail":
        # Missing Deny Admin disables per-user enforcement but not the rest of the product.
        item["blocking"] = False
    return item


def deployer_permission_check(run, pid: str) -> dict | None:
    if run.on_cloud_run:
        return None
    title = ("설치 실행 계정 권한", "Deployer (caller) permissions")
    cid = "iam.deployer.permissions"
    table = DEPLOYER_HUB if run.is_hub(pid) else DEPLOYER_MANAGED
    if not getattr(run, "use_bigquery", True):
        table = tuple((p, r) for p, r in table if not p.startswith("bigquery."))
    if not getattr(run, "realtime", True):
        table = tuple((p, r) for p, r in table if p != "pubsub.topics.create")
    asked = list(dict.fromkeys([p for p, _ in table] + [p for p, _ in DEPLOYER_OPTIONAL]))
    try:
        granted, valid = test_permissions(run, "%s/projects/%s:testIamPermissions" % (
            CRM_V1, urllib.parse.quote(pid, safe="")), asked, hint=pid)
    except GcpError as err:
        if crm_disabled(run, pid, err):
            return crm_disabled_skip(run, pid, cid, "iam", *title, what="deployer permissions on %s" % pid)
        return skipped(cid, "iam", *title, err, what="projects.testIamPermissions on %s" % pid)
    member = deployer_member(run)
    who = member.split(":", 1)[1] if member != "user:YOUR_ACCOUNT" else "The caller"
    missing = [(p, r) for p, r in table if p in valid and p not in granted]
    missing_opt = [(p, r) for p, r in DEPLOYER_OPTIONAL if p in valid and p not in granted]
    if not missing and not missing_opt:
        return check(cid, "iam", "pass", *title, "%s can run the installer on %s." % (who, pid),
                     data={"identity": member})
    if not missing:
        roles = list(dict.fromkeys(r for _, r in missing_opt))
        return check(cid, "iam", "warn", *title,
                     "%s lacks optional permissions on %s: %s. The installer cannot enable Gemini Platform inference "
                     "request metadata logging and/or create the %s custom role there (it warns and continues). "
                     "Grant: %s." % (who, pid, ", ".join(p for p, _ in missing_opt), VERTEX_LOGGING_READER_ID,
                                     ", ".join(roles)),
                     impact=["vertex_inference_logging"],
                     commands=[cmd_bind_project(pid, member, r) for r in roles],
                     data={"identity": member, "missing": [], "missing_optional": [p for p, _ in missing_opt],
                           "missing_roles": roles, "self_grant": "resourcemanager.projects.setIamPolicy" in granted})
    roles = list(dict.fromkeys(r for _, r in missing + missing_opt))
    can_self_grant = "resourcemanager.projects.setIamPolicy" in granted
    # The installer never grants roles to its own identity: missing required permissions always stop the install
    # before anything is created (blocking, not auto-fixable), with the exact grant commands.
    detail = "%s lacks on %s: %s. The installer would fail; grant %s: %s (or roles/owner)." % (
        who, pid, ", ".join(p for p, _ in missing + missing_opt),
        "these roles (it holds Project IAM Admin, so it can grant them to itself)" if can_self_grant else
        "these roles (ask a project owner)", ", ".join(roles))
    return check(cid, "iam", "fail", *title, detail, impact=["deployment"],
                 commands=[cmd_bind_project(pid, member, r) for r in roles], blocking=True, auto_fixable=False,
                 data={"identity": member, "missing": [p for p, _ in missing],
                       "missing_optional": [p for p, _ in missing_opt], "missing_roles": roles,
                       "self_grant": can_self_grant})


def deployer_org_permission_check(run) -> list[dict]:
    """iam.deployer.org_permissions:
    - With --grant-org-roles (CAPS_API_GRANT_ORG_ROLES=1), missing permissions stop the install before anything is
      created, with the exact grant commands for that identity.
    - Without --grant-org-roles in CLI preflight (CAPS_API_PROBE_ORG_ROLES=1), performs a read-only non-blocking
      check (status='info', data.can_grant_org_roles=True|False|None) on organization projects so install reports
      only suggest --grant-org-roles when the caller actually holds organization IAM permissions."""
    env = run.env or {}
    grant_requested = str(env.get("CAPS_API_GRANT_ORG_ROLES") or "") == "1"
    probe_only = not grant_requested and str(env.get("CAPS_API_PROBE_ORG_ROLES") or "") == "1"
    if run.on_cloud_run or (not grant_requested and not probe_only):
        return []
    title = (("설치 실행 계정 조직 권한", "Deployer organization permissions (--grant-org-roles)")
             if grant_requested else ("설치 실행 계정 조직 권한", "Deployer organization permissions"))
    cid = "iam.deployer.org_permissions"
    org = run.org_of(run.hub)
    if not org:
        if probe_only:
            return []
        if _known_no_org(run, run.hub):
            item = check(cid, "iam", "warn", *title,
                         "--grant-org-roles has no effect: %s has no organization. %s" % (run.hub, NO_ORG_HINT),
                         data={"can_grant_org_roles": False})
        else:
            anc_err = run.fact(run.hub, "ancestry_err")
            if crm_disabled(run, run.hub, anc_err):
                item = crm_disabled_skip(run, run.hub, cid, "iam", *title,
                                         what="organization ancestry of %s" % run.hub)
            else:
                item = skipped(cid, "iam", *title, anc_err or "denied",
                               what="organization ancestry of %s" % run.hub)
        item["project"] = run.hub
        return [item]
    member = deployer_member(run)
    who = member.split(":", 1)[1] if member != "user:YOUR_ACCOUNT" else "The caller"
    needed = [("organizations/%s" % org, "%s/organizations/%s:testIamPermissions" % (CRM_V1, org),
               ["resourcemanager.organizations.getIamPolicy", "resourcemanager.organizations.setIamPolicy"],
               "roles/resourcemanager.organizationAdmin")]
    caps_cfg = (getattr(run, "cfg", None) or {}).get("caps") or {}
    overflow_on = (getattr(run, "enforcement_backend", "iam_deny") == "iam_deny"
                   and bool(caps_cfg.get("deny_overflow", True)))
    need_org_role_create = (run.ws.get("scope_type") in ("folder", "organization")) or overflow_on
    if need_org_role_create:
        needed.append(("organizations/%s" % org, "%s/organizations/%s:testIamPermissions" % (CRM_V1, org),
                       ["iam.roles.create"], "roles/iam.organizationRoleAdmin"))
    if overflow_on:
        raw_tkey = str(caps_cfg.get("deny_overflow_tag_key") or "").strip()
        tag_org = (raw_tkey.split("/", 1)[0]
                   if (raw_tkey and config.DENY_OVERFLOW_TAG_KEY_RE.fullmatch(raw_tkey)) else org)
        needed.append(("organizations/%s" % tag_org, "%s/organizations/%s:testIamPermissions" % (CRM_V1, tag_org),
                       ["resourcemanager.tagKeys.create", "resourcemanager.tagKeys.setIamPolicy"],
                       "roles/resourcemanager.tagAdmin"))
    if run.ws.get("scope_type") == "folder":
        for sid in [str(x) for x in run.ws.get("scope_ids") or [] if config.SCOPE_ID_RE.match(str(x))][:10]:
            needed.append(("folders/%s" % sid, "%s/folders/%s:testIamPermissions" % (CRM_V3, sid),
                           ["resourcemanager.folders.getIamPolicy", "resourcemanager.folders.setIamPolicy"],
                           "roles/resourcemanager.folderIamAdmin"))
    missing, cmds = [], []
    for res, url, perms, role in needed:
        try:
            granted, valid = test_permissions(run, url, perms)
        except GcpError as err:
            if probe_only:
                item = check(cid, "iam", "info", *title,
                             "Could not verify organization IAM permissions on %s for %s; install proceeds without "
                             "--grant-org-roles unless explicitly requested." % (res, who),
                             data={"identity": member, "org_id": org, "can_grant_org_roles": None, "probe_only": True})
                item["project"] = "organizations/%s" % org
                return [item]
            if crm_disabled(run, run.hub, err):
                item = crm_disabled_skip(run, run.hub, cid, "iam", *title, what="%s testIamPermissions" % res)
            else:
                item = skipped(cid, "iam", *title, err, what="%s testIamPermissions" % res)
            item["project"] = res
            return [item]
        lack = [p for p in perms if p in valid and p not in granted]
        if lack:
            missing.append("%s on %s" % (", ".join(lack), res))
            kind, rid = res.split("/", 1)
            cmds.append(cmd_bind_org(rid, member, role) if kind == "organizations" else
                        cmd_bind_folder(rid, member, role))
    if probe_only:
        if not missing:
            item = check(cid, "iam", "info", *title,
                         "%s holds organization IAM permissions on organizations/%s (can use --grant-org-roles)."
                         % (who, org),
                         data={"identity": member, "org_id": org, "can_grant_org_roles": True, "probe_only": True})
        else:
            item = check(cid, "iam", "info", *title,
                         "%s lacks %s (--grant-org-roles is not available for this account; install without "
                         "--grant-org-roles and hand the printed organization commands to an organization "
                         "administrator afterward)." % (who, "; ".join(missing)),
                         data={"identity": member, "missing": missing, "org_id": org,
                               "can_grant_org_roles": False, "probe_only": True})
        item["project"] = "organizations/%s" % org
        return [item]
    if not missing:
        item = check(cid, "iam", "pass", *title, "%s can grant the organization roles on organization %s." % (who, org),
                     data={"identity": member, "org_id": org, "can_grant_org_roles": True})
    else:
        item = check(cid, "iam", "fail", *title,
                     "%s lacks %s, which --grant-org-roles needs to grant Deny Admin / Deny Reviewer / Organization "
                     "Policy Administrator. Grant the roles below (or drop --grant-org-roles and hand the printed "
                     "commands to an organization administrator)." % (who, "; ".join(missing)),
                     impact=["deployment", "caps_enforcement", "model_governance"],
                     commands=list(dict.fromkeys(cmds)), blocking=True, auto_fixable=False,
                     data={"identity": member, "missing": missing, "org_id": org, "can_grant_org_roles": False})
    item["project"] = "organizations/%s" % org
    return [item]


def billing_account_permission_check(run) -> list[dict]:
    """iam.billing_account.permissions: with --spend-caps the installer grants roles/billing.costsManager to the
    runtime service account on the billing account (deploy.sh grant_billing_account_role). Without
    billing.accounts.setIamPolicy there the grant only warns during the install and project spend caps do not work."""
    if run.on_cloud_run or not (run.cfg.get("caps") or {}).get("spend_caps_enabled"):
        return []
    title = ("결제 계정 권한(지출 한도)", "Billing account permissions (spend caps)")
    cid = "iam.billing_account.permissions"
    acct = str(((run.ws.get("billing") or {}).get("account_id")) or "").strip()
    member = sa_member(run.runtime_sa)
    if not acct:
        item = check(cid, "iam", "warn", *title,
                     "--spend-caps was given without --billing-account: project spend caps (Cloud Billing budgets) "
                     "need the billing account id. [안내] --spend-caps 에는 --billing-account XXXXXX-XXXXXX-XXXXXX 가 "
                     "필요합니다. 없으면 지출 한도 기능이 동작하지 않습니다.", impact=["spend_caps"],
                     commands=["gcloud billing projects describe %s --format='value(billingAccountName)'" % run.hub])
        item["project"] = run.hub
        return [item]
    grant = ("gcloud billing accounts add-iam-policy-binding %s --member=%s --role=roles/billing.costsManager"
             % (acct, member))
    try:
        granted, valid = test_permissions(run, "https://cloudbilling.googleapis.com/v1/billingAccounts/%s"
                                          ":testIamPermissions" % acct,
                                          ["billing.accounts.getIamPolicy", "billing.accounts.setIamPolicy"])
    except GcpError as err:
        item = skipped(cid, "iam", *title, err, what="billingAccounts/%s testIamPermissions" % acct,
                       impact=["spend_caps"], commands=[grant])
        item["project"] = "billingAccounts/%s" % acct
        return [item]
    lack = [p for p in ("billing.accounts.getIamPolicy", "billing.accounts.setIamPolicy") if p in valid and p not in granted]
    if lack:
        item = check(cid, "iam", "warn", *title,
                     "The installer identity lacks %s on billing account %s: it cannot grant roles/billing.costsManager "
                     "to %s, so project spend caps will not work until a Billing Account Administrator runs the command "
                     "below (the rest of the install is unaffected). [안내] 설치 계정에 결제 계정 IAM 변경 권한이 없습니다. "
                     "결제 관리자가 아래 명령을 실행해야 지출 한도가 동작합니다(나머지 설치는 영향 없음)."
                     % (", ".join(lack), acct, run.runtime_sa), impact=["spend_caps"], commands=[grant],
                     data={"billing_account": acct, "missing": lack, "owner": "billing_admin"})
    else:
        item = check(cid, "iam", "pass", *title,
                     "The installer identity can grant roles on billing account %s." % acct,
                     data={"billing_account": acct})
    item["project"] = "billingAccounts/%s" % acct
    return [item]


def scope_permission_checks(run) -> list[dict]:
    """iam.scope.permissions on folders/organizations when caps.deny_attachment='scope' (cross-project)."""
    if run.deny_attachment != "scope" or run.ws.get("scope_type") not in ("folder", "organization"):
        return []
    out = []
    coll = "folders" if run.ws.get("scope_type") == "folder" else "organizations"
    for sid in [str(s) for s in run.ws.get("scope_ids") or [] if config.SCOPE_ID_RE.match(str(s))][:10]:
        title = ("스코프 거부 정책 권한", "Scope deny policy permissions")
        url = ("%s/folders/%s:testIamPermissions" % (CRM_V3, sid)) if coll == "folders" else (
            "%s/organizations/%s:testIamPermissions" % (CRM_V1, sid))
        member = sa_member(run.enforcer_sa)
        # Always evaluate enforcer_sa from allow-policy bindings (matching enforcer_permission_check): inside Cloud Run
        # (`caller` mode) the caller is runtime_sa, so testIamPermissions would test the wrong service account.
        granted = set()
        org_unreadable = False
        org = run.org_of(run.hub) if coll == "folders" else sid
        pol, err = run.try_call("POST", url.replace(":testIamPermissions", ":getIamPolicy"),
                                json_body={"options": {"requestedPolicyVersion": 3}})
        if err is not None:
            item = skipped("iam.scope.permissions", "iam", *title, err, what="%s/%s IAM policy" % (coll, sid))
            item["project"] = "%s/%s" % (coll, sid)
            out.append(item)
            continue
        policies = [pol or {}]
        if coll == "folders" and org:
            opol, oerr = run.try_call("POST", "%s/organizations/%s:getIamPolicy" % (CRM_V1, org),
                                      json_body={"options": {"requestedPolicyVersion": 3}})
            if oerr is None and opol:
                policies.append(opol)
            elif oerr is not None:
                org_unreadable = True
        for role in _member_roles(policies, member):
            granted |= _role_permissions(role)
        missing = [p for p in SCOPE_PERMISSIONS if p not in granted]
        if coll == "folders":
            # Never pass a folder ID to `gcloud organizations add-iam-policy-binding`; omit command if org is unknown.
            cmds = [cmd_bind_org(org, member, "roles/iam.denyAdmin")] if org else []
        else:
            cmds = [cmd_bind_org(sid, member, "roles/iam.denyAdmin")]
        if missing and org_unreadable:
            item = check("iam.scope.permissions", "iam", "skip", *title,
                         "Organization %s IAM allow policy is not readable, so organization-level roles/iam.denyAdmin "
                         "for %s on %s/%s could not be verified from bindings." % (org, run.enforcer_sa, coll, sid),
                         commands=cmds, data={"org_policy_unreadable": True})
        elif missing:
            extra = (" Organization ID could not be resolved; grant roles/iam.denyAdmin on the parent organization."
                     if (coll == "folders" and not org) else "")
            item = check("iam.scope.permissions", "iam", "fail", *title,
                         "The enforcer cannot manage deny policies on %s/%s (missing %s). Deny Admin is granted on the "
                         "organization (it is inherited by folders).%s" % (coll, sid, ", ".join(missing), extra),
                         impact=["caps_enforcement"], commands=cmds,
                         blocking=False, auto_fixable=True)
        else:
            item = check("iam.scope.permissions", "iam", "pass", *title,
                         "Deny policies can be managed on %s/%s." % (coll, sid))
        item["project"] = "%s/%s" % (coll, sid)
        out.append(item)
    return out


def iam_checks(run, pid: str) -> list[dict]:
    out = [runtime_permission_check(run, pid)]
    for item in (enforcer_permission_check(run, pid), deployer_permission_check(run, pid)):
        if item:
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# enforcement
# ---------------------------------------------------------------------------

TAG_BINDER_ROLE_ID = "gcpAiCapsTagBinder"
TAG_BINDER_PERMISSIONS_CSV = (
    "resourcemanager.hierarchyNodes.createTagBinding,"
    "resourcemanager.hierarchyNodes.deleteTagBinding,"
    "resourcemanager.hierarchyNodes.listTagBindings,"
    "resourcemanager.projects.get"
)


def _deny_scale_remediation(org: str, key: str, enforcer_member: str, api_member: str) -> list[str]:
    tag_org, tag_short = key.split("/", 1) if "/" in key else (org, "gcp-ai-caps")
    return [
        "gcloud resource-manager tags keys create %s --parent=organizations/%s" % (tag_short, tag_org),
        "gcloud resource-manager tags keys add-iam-policy-binding %s --member=%s --role=roles/resourcemanager.tagAdmin"
        % (key, enforcer_member),
        "gcloud resource-manager tags keys add-iam-policy-binding %s --member=%s --role=roles/resourcemanager.tagUser"
        % (key, enforcer_member),
        "gcloud resource-manager tags keys add-iam-policy-binding %s --member=%s --role=roles/resourcemanager.tagViewer"
        % (key, api_member),
        ("gcloud iam roles create %s --organization=%s --title=\"GCP AI Caps tag binder\" --permissions=%s --stage=GA"
         % (TAG_BINDER_ROLE_ID, org, TAG_BINDER_PERMISSIONS_CSV)),
        cmd_bind_org(org, enforcer_member, "organizations/%s/roles/%s" % (org, TAG_BINDER_ROLE_ID)),
    ]


def _list_org_tag_keys(run, org: str) -> tuple[list[dict] | None, object]:
    out: list[dict] = []
    token = None
    for _ in range(20):
        params = {"parent": "organizations/%s" % org}
        if token:
            params["pageToken"] = token
        payload, lerr = run.try_call("GET", "%s/tagKeys" % CRM_V3, params=params, project_hint=run.hub)
        if lerr is not None:
            return None, lerr
        out.extend(k for k in (payload or {}).get("tagKeys") or [] if isinstance(k, dict))
        token = (payload or {}).get("nextPageToken")
        if not token:
            break
    return out, None


def deny_scale_check(run) -> list[dict]:
    """enforcement.deny_scale: can the engine deny more than one policy / 2,500 people per project?

    One deny policy is rejected at roughly 500-850 principals (policy size) and every resource is capped at 2,500
    principals across all deny policies (fixed quota). Beyond that the engine shards and spills people to the
    organization in rules conditioned on the <org>/gcp-ai-caps tag; this needs the tag key and an organization."""
    if run.enforcement_backend != "iam_deny":
        return []
    title = ("대규모 차단 준비 (2,500명 초과)", "Large-scale deny readiness (more than 2,500 people)")
    caps_cfg = run.cfg.get("caps") or {}
    if not bool(caps_cfg.get("deny_overflow", True)):
        return [check("enforcement.deny_scale", "enforcement", "info", *title,
                      "DENY_OVERFLOW=false: tag-conditioned overflow is disabled; each resource can deny at most "
                      "2,500 people at once.", docs_url=DOCS["iam_quotas"],
                      data={"overflow_enabled": False})]
    org = run.org_of(run.hub)
    if not org:
        return [check("enforcement.deny_scale", "enforcement", "warn", *title,
                      "No organization: each project can deny at most 2,500 people at once (tag-conditioned overflow "
                      "to the organization is unavailable).", impact=["caps_enforcement"], blocking=False,
                      docs_url=DOCS["iam_quotas"])]
    raw_tkey = str(caps_cfg.get("deny_overflow_tag_key") or "").strip()
    if raw_tkey and config.DENY_OVERFLOW_TAG_KEY_RE.fullmatch(raw_tkey):
        key = raw_tkey
        tag_org, tag_short = key.split("/", 1)
    else:
        tag_org, tag_short = org, "gcp-ai-caps"
        key = "%s/%s" % (tag_org, tag_short)
    will_grant_org = str((run.env or {}).get("CAPS_API_GRANT_ORG_ROLES") or "") == "1"
    enforcer_member = sa_member(run.enforcer_sa)
    api_member = sa_member(run.runtime_sa)
    key_doc, err = run.try_call("GET", "%s/tagKeys/namespaced" % CRM_V3,
                                params={"name": key}, project_hint=run.hub)
    if err is not None and err.kind == "denied":
        # GCP CRM v3 /tagKeys/namespaced returns HTTP 403 PERMISSION_DENIED ('or it may not exist') even for Org
        # Owners when the tag key does not exist yet. Opportunistically list org tag keys to distinguish missing key
        # (warn) from a least-privilege caller lacking roles/resourcemanager.tagViewer (skip).
        listed, lerr = _list_org_tag_keys(run, tag_org)
        if lerr is None and listed is not None:
            match = next((k for k in listed
                          if k.get("namespacedName") == key or k.get("shortName") == tag_short), None)
            if match is not None:
                key_doc, err = match, None
            else:
                err = GcpError("not_found", status=404,
                               message="tag key %s not present in organizations/%s" % (key, tag_org))
    if err is None:
        key_name = str((key_doc or {}).get("name") or "")
        # Opportunistically verify tag-key and org-level tag-binder bindings when getIamPolicy is readable (e.g.
        # deployer CLI preflight). Inside Cloud Run, the least-privilege runtime SA only holds tagViewer on the key
        # and cannot call getIamPolicy; a 403 there is normal and must not produce a false warning.
        org_pol, org_err = run.try_call("POST", "%s/organizations/%s:getIamPolicy" % (CRM_V1, org),
                                        json_body={"options": {"requestedPolicyVersion": 3}})
        enf_org_roles = _member_roles([org_pol], enforcer_member) if (org_err is None and isinstance(org_pol, dict)) else set()
        api_org_roles = _member_roles([org_pol], api_member) if (org_err is None and isinstance(org_pol, dict)) else set()
        tk_pol, tk_err = ((None, None) if not key_name else run.try_call(
            "POST", "%s/%s:getIamPolicy" % (CRM_V3, key_name), json_body={}))
        missing_notes: list[str] = []
        cmds: list[str] = []
        bindings_checked = False
        if key_name and tk_err is None and isinstance(tk_pol, dict):
            bindings_checked = True
            enf_tk_roles = _member_roles([tk_pol], enforcer_member) | enf_org_roles
            api_tk_roles = _member_roles([tk_pol], api_member) | api_org_roles
            for req_role in ("roles/resourcemanager.tagAdmin", "roles/resourcemanager.tagUser"):
                if req_role not in enf_tk_roles:
                    missing_notes.append("%s lacks %s on %s" % (run.enforcer_sa, req_role, key))
                    cmds.append("gcloud resource-manager tags keys add-iam-policy-binding %s --member=%s --role=%s"
                                % (key, enforcer_member, req_role))
            if not (api_tk_roles & {"roles/resourcemanager.tagViewer", "roles/resourcemanager.tagAdmin",
                                    "roles/resourcemanager.tagUser"}):
                missing_notes.append("%s lacks roles/resourcemanager.tagViewer on %s" % (run.runtime_sa, key))
                cmds.append("gcloud resource-manager tags keys add-iam-policy-binding %s --member=%s "
                            "--role=roles/resourcemanager.tagViewer" % (key, api_member))
        if org_err is None and isinstance(org_pol, dict):
            bindings_checked = True
            binder_role = "organizations/%s/roles/%s" % (org, TAG_BINDER_ROLE_ID)
            # roles/resourcemanager.tagUser alone lacks resourcemanager.projects.get (needed to resolve project numbers).
            has_binding = bool(enf_org_roles & {binder_role, "roles/resourcemanager.tagUser", "roles/owner"})
            has_proj_get = bool(enf_org_roles & {binder_role, "roles/owner", "roles/editor",
                                                 "roles/viewer", "roles/browser"})
            if not (has_binding and has_proj_get):
                missing_notes.append("%s lacks %s on organizations/%s" % (run.enforcer_sa, TAG_BINDER_ROLE_ID, org))
                cmds.append("gcloud iam roles create %s --organization=%s --title=\"GCP AI Caps tag binder\" "
                            "--permissions=%s --stage=GA" % (TAG_BINDER_ROLE_ID, org, TAG_BINDER_PERMISSIONS_CSV))
                cmds.append(cmd_bind_org(org, enforcer_member, binder_role))
        if missing_notes:
            return [check("enforcement.deny_scale", "enforcement", "warn", *title,
                          "Tag key %s exists, but overflow IAM grants are incomplete (%s): re-run the installer "
                          "with --grant-org-roles or run the commands below." % (key, "; ".join(missing_notes)),
                          impact=["caps_enforcement"], blocking=False, auto_fixable=will_grant_org,
                          commands=list(dict.fromkeys(cmds)), docs_url=DOCS["iam_quotas"],
                          data={"tag_key": key, "tag_key_name": key_name or None,
                                "bindings_checked": True, "missing": missing_notes})]
        note = "" if bindings_checked else " Enforcer tag bindings are verified by preflight.sh / the installer."
        return [check("enforcement.deny_scale", "enforcement", "pass", *title,
                      "Tag key %s exists: people beyond a project's 2,500-principal deny limit are denied through "
                      "folder/organization rules scoped to that project.%s Recommended: raise iam.googleapis.com "
                      "Read/WritePolicyRequestsPerMinutePerCredentialProject to 120 on %s." % (key, note, run.hub),
                      docs_url=DOCS["iam_quotas"],
                      data={"tag_key": key, "tag_key_name": key_name or None, "bindings_checked": bindings_checked})]
    if err.kind == "not_found":
        return [check("enforcement.deny_scale", "enforcement", "warn", *title,
                      "Tag key %s is missing: a project can deny at most 2,500 people at once until it exists "
                      "(re-run the installer with --grant-org-roles)." % key, impact=["caps_enforcement"],
                      blocking=False, auto_fixable=will_grant_org,
                      commands=_deny_scale_remediation(org, key, enforcer_member, api_member),
                      docs_url=DOCS["iam_quotas"], data={"tag_key": key, "org_id": org})]
    grant_viewer = (
        ["gcloud resource-manager tags keys add-iam-policy-binding %s --member=%s --role=roles/resourcemanager.tagViewer"
         % (key, api_member)] if err.kind == "denied" else []
    )
    return [skipped("enforcement.deny_scale", "enforcement", *title, err,
                    what="tag key %s (resourcemanager.tagKeys.get)" % key,
                    impact=["caps_enforcement"], commands=grant_viewer, docs_url=DOCS["iam_quotas"])]


def deny_state_checks(run) -> list[dict]:
    """enforcement.deny_policies for each attachment point (bounded by the IAM v2 read budget)."""
    if run.enforcement_backend != "iam_deny":
        return [check("enforcement.deny_policies", "enforcement", "info", "IAM Deny 정책 상태", "IAM Deny policy state",
                      "enforcement_backend=%s: deny policies are not used." % run.enforcement_backend)]

    class _Ctx:  # minimal adapter for enforcers.attachment_points
        def __init__(self, r):
            self.config = r.cfg
            self.all_projects = r.projects
            self.project = r.hub
            self.app = getattr(r.ctx, "app", None)
            self.store = getattr(r.ctx, "store", None)
            self.gcp = getattr(r.ctx, "gcp", None)
            self.rest = getattr(r.ctx, "rest", None)
    try:
        points = enforcers.attachment_points(_Ctx(run))
    except Exception:  # pylint: disable=broad-except
        points = []
    pid_ours = enforcers.policy_id(run.cfg)
    shard_re = re.compile(r"^%s-s[1-9][0-9]*$" % re.escape(pid_ours))
    out = []
    for ap in points:
        target = ap.split("cloudresourcemanager.googleapis.com/", 1)[-1]
        title = ("IAM Deny 정책 상태", "IAM Deny policy state")
        if not run.take_iam_v2_read():
            item = check("enforcement.deny_policies", "enforcement", "skip", *title,
                         "Not read to preserve the IAM v2 read quota (5 requests/minute); the Enforcer Job reports it.",
                         docs_url=DOCS["iam_quotas"])
            item["project"] = target
            out.append(item)
            continue
        url = "%s/policies/%s/denypolicies" % (IAM_V2, urllib.parse.quote(ap, safe=""))
        payload, err = run.try_call("GET", url, project_hint=target)
        if err is not None:
            item = skipped("enforcement.deny_policies", "enforcement", *title, err,
                           what="deny policies on %s (roles/iam.denyReviewer)" % target)
            item["project"] = target
            out.append(item)
            continue
        policies = [p for p in (payload or {}).get("policies") or [] if isinstance(p, dict)]
        ids = [str(p.get("name") or "").rsplit("/", 1)[-1] for p in policies]
        managed_shards = sorted(
            [i for i in ids if i == pid_ours or shard_re.match(i)],
            key=lambda s: (0 if s == pid_ours else 1, int(s.rsplit("-s", 1)[1]) if s != pid_ours else 0),
        )
        ours = bool(managed_shards)
        foreign_prefixed = [
            i for i in ids
            if i.startswith(enforcers.POLICY_PREFIX)
            and i not in managed_shards
            and i != enforcers.PROJECT_CAP_POLICY_ID
        ]
        principals = None
        shards_read = 0
        if managed_shards:
            total_p = 0
            for shard_id in managed_shards:
                if not run.take_iam_v2_read():
                    break
                pol, perr = run.try_call("GET", "%s/%s" % (url, shard_id), project_hint=target)
                if perr is None:
                    total_p += len({p for r in (pol or {}).get("rules") or []
                                    for p in (r.get("denyRule") or {}).get("deniedPrincipals") or []})
                    shards_read += 1
            if shards_read > 0:
                principals = total_p
        data = {"attachment_point": ap, "policy_count": len(policies), "managed_policy": ours,
                "shard_count": len(managed_shards), "foreign_prefixed": foreign_prefixed,
                "denied_principals": principals,
                "limits": {"policies_per_resource": 500, "rules_per_resource": 500,
                           "principals_per_resource": enforcers.DENY_PRINCIPAL_LIMIT}}
        if shards_read and shards_read < len(managed_shards):
            data["shards_read"] = shards_read
            data["principals_partial"] = True
        status, notes = "pass", []
        if foreign_prefixed:
            status = "warn"
            notes.append("other policies with the %s prefix exist (%s): another installation may manage this resource"
                         % (enforcers.POLICY_PREFIX, ", ".join(foreign_prefixed[:3])))
        if len(policies) >= 450:
            status = "warn"
            notes.append("%d deny policies attached (limit 500)" % len(policies))
        if principals is not None and principals >= enforcers.DENY_WARN_AT:
            status = "warn"
            notes.append("%d denied principals (limit %d across the resource)" % (principals,
                                                                                  enforcers.DENY_PRINCIPAL_LIMIT))
        detail = "%d deny policy(ies) on %s; managed policy %s %s." % (
            len(policies), target, pid_ours,
            ("present (%d shard(s))" % len(managed_shards)) if len(managed_shards) > 1
            else ("present" if ours else "not created yet"))
        if notes:
            detail += " " + "; ".join(notes) + "."
        item = check("enforcement.deny_policies", "enforcement", status, *title, detail, data=data,
                     docs_url=DOCS["deny"])
        item["project"] = target
        out.append(item)
    return out


def hub_resource_checks(run) -> list[dict]:
    """Pub/Sub topic & push subscription, Scheduler job, Cloud Run service & job on the hub (info when absent)."""
    hub = urllib.parse.quote(run.hub, safe="")
    svc = run.service_name
    probes = {
        "topic": ("enforcement.pubsub.topic", ("실시간 Pub/Sub 토픽", "Real-time Pub/Sub topic"),
                  "%s/projects/%s/topics/%s" % (PUBSUB_V1, hub, run.topic)),
        "sub": ("enforcement.pubsub.subscription", ("Pub/Sub 푸시 구독", "Pub/Sub push subscription"),
                "%s/projects/%s/subscriptions/%s-usage-events-push" % (PUBSUB_V1, hub, svc)),
        "sched": ("enforcement.scheduler", ("Cloud Scheduler 안전망", "Cloud Scheduler safety net"),
                  "%s/projects/%s/locations/%s/jobs/%s-enforce-schedule" % (SCHEDULER_V1, hub, run.region, svc)),
        "service": ("enforcement.cloudrun.service", ("Cloud Run API 서비스", "Cloud Run API service"),
                    "%s/projects/%s/locations/%s/services/%s" % (RUN_V2, hub, run.region, svc)),
        "job": ("enforcement.cloudrun.job", ("Cloud Run 집행 Job", "Cloud Run Enforcer Job"),
                "%s/projects/%s/locations/%s/jobs/%s-enforcer" % (RUN_V2, hub, run.region, svc)),
    }
    probe_api = {"topic": "pubsub.googleapis.com", "sub": "pubsub.googleapis.com",
                 "sched": "cloudscheduler.googleapis.com", "service": "run.googleapis.com", "job": "run.googleapis.com"}
    res = run.parallel({k: (lambda u=v[2]: run.try_call("GET", u, project_hint=run.hub)) for k, v in probes.items()})
    out = []
    for key, (cid, title, _) in probes.items():
        ok, value = res.get(key, (False, None))
        payload, err = value if ok and isinstance(value, tuple) else (None, value)
        if err is not None:
            if getattr(err, "kind", "") == "not_found":
                out.append(check(cid, "enforcement", "info", *title,
                                 "Not deployed yet (deploy.sh creates it)." if key != "sched" else
                                 "Not deployed yet; without it enforcement runs only on demand/real-time."))
            elif disabled_service(err) and run.api_enabled(run.hub, probe_api[key]) is False:
                # Live finding: on a project where the API of the resource was never enabled the read fails with
                # SERVICE_DISABLED, not 404. The resource cannot exist there, so this is "not deployed yet" (the
                # installer enables the API and creates it), not an undecided check.
                out.append(check(cid, "enforcement", "info", *title,
                                 "Not deployed yet: %s is not enabled on %s, so this resource cannot exist (the "
                                 "installer enables the API and creates it). [안내] 아직 배포 전입니다: API 가 꺼져 있어 "
                                 "이 리소스는 존재할 수 없습니다(설치 시 자동 생성)." % (probe_api[key], run.hub)))
            else:
                out.append(skipped(cid, "enforcement", *title, err, what=cid.split(".", 1)[1]))
            continue
        data = {}
        detail = "Present."
        status = "pass"
        if key == "sub":
            endpoint = str(((payload or {}).get("pushConfig") or {}).get("pushEndpoint") or "")
            data["push_endpoint_path"] = urllib.parse.urlsplit(endpoint).path
            if not endpoint.endswith("/v1/internal/usage-event"):
                status = "warn"
                detail = "Subscription exists but does not push to /v1/internal/usage-event."
        elif key == "service":
            data = {"uri": (payload or {}).get("uri"), "ingress": (payload or {}).get("ingress"),
                    "invoker_iam_disabled": bool((payload or {}).get("invokerIamDisabled"))}
            detail = "Deployed at %s (ingress %s)." % (data["uri"], data["ingress"])
        elif key == "sched":
            state = str((payload or {}).get("state") or "")
            if state and state != "ENABLED":
                status = "warn"
                detail = "Scheduler job is %s." % state
        out.append(check(cid, "enforcement", status, *title, detail, data=data or None))
    return out


# ---------------------------------------------------------------------------
# quotas
# ---------------------------------------------------------------------------

def quota_checks(run, pid: str) -> list[dict]:
    title = ("Cloud Quotas API 접근", "Cloud Quotas API reachable")
    service = (run.cfg.get("quotas") or {}).get("service") or "aiplatform.googleapis.com"
    url = "%s/projects/%s/locations/global/services/%s/quotaInfos" % (QUOTAS_V1, urllib.parse.quote(pid, safe=""),
                                                                      service)
    payload, err = run.try_call("GET", url, params={"pageSize": 1}, project_hint=pid)
    out = []
    if err is None:
        run.set_fact(pid, "quotas_api", True)
        out.append(check("quotas.api", "quotas", "pass", *title,
                         "QuotaInfos of %s are readable on %s." % (service, pid)))
    else:
        run.set_fact(pid, "quotas_api", False if err.kind in ("denied", "not_found") else None)
        svc = disabled_service(err)
        if svc:
            out.append(check("quotas.api", "quotas", "warn", *title,
                             "%s is disabled: quota management is unavailable for %s." % (svc, pid),
                             impact=["quota_management"], commands=[cmd_enable(pid, ["cloudquotas.googleapis.com"])],
                             auto_fixable=True))
        elif err.kind == "denied":
            # WS1-02: in pre-install (bindings) mode or when cloudquotas.googleapis.com is disabled, deploy.sh enables
            # the API and grants roles/cloudquotas.admin to the runtime SA automatically.
            auto_fix = (run.identity_mode == "bindings"
                        or run.api_enabled(pid, "cloudquotas.googleapis.com") is False)
            out.append(check("quotas.api", "quotas", "warn", *title,
                             "Quota infos of %s are not readable (roles/cloudquotas.viewer, or admin for requests)." % pid,
                             impact=["quota_management"],
                             commands=[cmd_bind_project(pid, sa_member(run.runtime_sa), "roles/cloudquotas.admin")],
                             auto_fixable=auto_fix))
        else:
            out.append(skipped("quotas.api", "quotas", *title, err, what="Cloud Quotas quotaInfos"))
    if run.is_hub(pid):
        email = (run.cfg.get("quotas") or {}).get("contact_email") or ""
        out.append(check("quotas.contact_email", "quotas", "pass" if email else "warn",
                         "쿼터 증설 요청 연락처", "Quota increase contact email",
                         "Configured." if email else
                         "quotas.contact_email (QUOTA_CONTACT_EMAIL) is empty: quota increase requests (QuotaPreference) "
                         "that need Google review cannot be submitted.", impact=[] if email else ["quota_management"]))
    return out
