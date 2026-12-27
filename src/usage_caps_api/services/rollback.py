"""GET /v1/caps/rollback-check: what would go wrong when this deployment is put back to 1.8.x now.

Read-only. `safe` is true only when every point was checked and none is open: a point that could not be read counts as
open, because a rollback on a guess can stop enforcement for everybody or block service accounts."""

from __future__ import annotations

import logging

from .. import identity
from ..httpkit import iso_z
from ..store import dict_field, list_field
from . import enforcers, limits, protection

LOG = logging.getLogger("usage_caps_api.rollback")
TARGET = "1.8.x"


def _item(item_id: str, status: str, detail: str, *, action: str | None = None, affected=()) -> dict:
    return {"id": item_id, "status": status, "detail": detail, "action": action if status != "ok" else None,
            "affected": sorted(affected)}


class _Reads:
    """All deny policies, read once per check: IAM allows only a few reads per minute."""

    def __init__(self, ctx):
        self.ctx, self._read = ctx, None

    def get(self):
        if self._read is None:
            self._read = enforcers.read_every_policy(self.ctx)
        return self._read


REPEAT = "Repeat this check. If it stays, see enforcement.deny_policies in GET /v1/admin/readiness."


def _batch(ctx, reads: _Reads) -> dict:
    found = enforcers.count_batch_permission(ctx, read=reads.get())
    action = "PUT /v1/caps/policy {\"block_batch_prediction\": false}, then repeat this check."
    if found["setting"] or found["policies_with_permission"]:
        return _item("batch_permission", "unsafe",
                     "%d deny policies contain the batch prediction permission%s. 1.8.x takes such a policy for somebody "
                     "else's and stops enforcing for everybody." % (
                         found["policies_with_permission"], ", and the setting is on" if found["setting"] else ""),
                     action=action)
    if found["unreadable"]:
        return _item("batch_permission", "unknown", "%d deny policies could not be read." % found["unreadable"],
                     action=REPEAT)
    return _item("batch_permission", "ok", "No deny policy contains the batch prediction permission.")


def _deleted(_ctx, reads: _Reads) -> dict:
    """IAM itself renames the entry of a deleted account to `deleted:...?uid=`; 1.8.x takes the policy for foreign."""
    state, project_caps, unreadable = reads.get()
    affected = set(state.deleted_people())
    projects = sorted(pid for pid, st in project_caps.items() if st.deleted)
    affected |= {identity.cleanup_key(u) or u for st in project_caps.values() for u in st.deleted}
    if affected:
        return _item(
            "deleted_account_entries", "unsafe",
            "Deny policies still name accounts that were deleted%s. 1.8.x takes such a policy for somebody else's and can "
            "neither block nor unblock there." % (
                " (project caps of: %s)" % ", ".join(projects) if projects else ""),
            action="With enforcement_mode manual, for every account in `affected`: POST /v1/users/{email}/unblock, delete "
                   "its rule and model rule, and remove it from its groups, from project cap exceptions and from the "
                   "protected list. Then repeat this check.", affected=affected)
    if unreadable:
        return _item("deleted_account_entries", "unknown", "%d deny policies could not be read." % unreadable, action=REPEAT)
    return _item("deleted_account_entries", "ok", "No deny policy names a deleted account.")


def _dormant(ctx, _reads) -> dict:
    snap = protection.load(ctx, fresh=True)
    known = set(snap.registered) | set(identity.control_plane_accounts())
    from . import caps, user_model_rules
    caps_doc, _ = ctx.store.load(caps.USER_CAPS_DOC, fresh=True)
    rules_doc, _ = ctx.store.load(user_model_rules.RULES_DOC, fresh=True)
    for section in (caps_doc.get("rules"), caps_doc.get("blocks"), rules_doc.get("rules")):
        known |= {em for em in section or {} if snap.reason(em)}
    affected = [em for em in known if protection._records_of(ctx, em)]  # pylint: disable=protected-access
    if affected:
        return _item("protected_account_records", "unsafe",
                     "Rules or blocks are stored for protected service accounts. 1.8.x does not know the protected list "
                     "and applies them, a manual block also in manual mode.",
                     action="Delete these records (`dormant_records` in GET /v1/caps/users).", affected=affected)
    return _item("protected_account_records", "ok", "No rule or block is stored for a protected service account.")


def _mode(ctx, _reads) -> dict:
    from . import caps
    policy = caps.effective_policy(ctx)
    if (policy.get("enforcement_mode") or "manual") == "auto" and identity.service_account_subjects() \
            and (policy.get("enforcement_backend") or "iam_deny") == "iam_deny":
        return _item("default_caps_on_service_accounts", "unsafe",
                     "enforcement_mode is auto. 1.8.x also blocks service accounts through default and group limits.",
                     action="PUT /v1/caps/policy {\"enforcement_mode\": \"manual\"}")
    return _item("default_caps_on_service_accounts", "ok", "1.8.x would not block a service account by itself.")


def _project_caps(ctx, reads: _Reads) -> dict:
    from . import spend_caps
    doc, _ = ctx.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
    stored = {pid: spend_caps.decode_cap(cap)
              for pid, cap in dict_field(doc, "projects", doc_name=spend_caps.PROJECT_CAPS_DOC).items()}
    exempt = {pid for pid, cap in stored.items() if spend_caps.exempts_service_accounts(cap)}
    _state, all_live, _unreadable = reads.get()
    active_deny = {p for p in list_field(doc, "active_deny_projects", doc_name=spend_caps.PROJECT_CAPS_DOC)
                   if isinstance(p, str)}
    wanted = sorted((set(stored) | active_deny) & set(ctx.all_projects))
    live = {pid: all_live[pid] for pid in wanted if pid in all_live}
    missing = [pid for pid in wanted if pid not in all_live]
    if missing:
        live.update(enforcers.read_project_cap_state(
            ctx, missing, fresh=True, client=enforcers.DenyPolicyClient(ctx, read_only=True, allow_stale_reuse=False)))
    exempt |= {pid for pid, st in live.items() if any(enforcers.is_account_set(x) for x in st.exceptions)}
    org_agent_only = {
        pid for pid, st in live.items()
        if any(enforcers.is_org_service_agent_set(x) for x in st.exceptions) and pid not in exempt
    }
    unread = {pid for pid, st in live.items() if st.error is not None or st.foreign}
    if exempt or org_agent_only:
        both = exempt | org_agent_only
        if exempt and org_agent_only:
            detail = ("Project hard caps exempt service accounts or use organization-level ServiceAgent sets. "
                      "1.8.x/1.11.1 cannot read or lift these policies, so blocked projects would stay denied.")
        elif org_agent_only:
            detail = ("Active project hard caps use organization-level ServiceAgent sets (organizations/<ORG>/type/ServiceAgent). "
                      "1.11.1 reads such a policy as foreign and cannot lift or delete it.")
        else:
            detail = ("Project hard caps exempt service accounts. 1.8.x cannot read or remove their deny policy, so a "
                      "project that is blocked now would stay blocked, and it does not enforce the stored cap.")
        return _item("project_caps_with_exempt", "unsafe", detail,
                     action="POST /v1/caps/projects/{project_id}/lift or DELETE /v1/caps/projects/{project_id} "
                            "(or set service_accounts to block) for each affected project, then repeat this check.",
                     affected=both)
    if unread:
        return _item("project_caps_with_exempt", "unknown", "The deny policy of some projects could not be read.",
                     action="Repeat this check.", affected=unread)
    return _item("project_caps_with_exempt", "ok", "No project hard cap exempts service accounts.")


def _open_rules(ctx, _reads) -> dict:
    from . import caps
    doc, _ = ctx.store.load(caps.USER_CAPS_DOC, fresh=True)
    affected = {name for section in ("rules", "group_rules")
                for name, rec in dict_field(doc, section, doc_name=caps.USER_CAPS_DOC).items()
                if isinstance(rec, dict) and rec.get("effective_type") and limits.can_block(limits.decode_rule(rec))}
    if affected:
        return _item("rules_that_stop_blocking", "info",
                     "1.8.x cannot express these limits and will not block at them. They work again after the next "
                     "upgrade.", affected=affected)
    return _item("rules_that_stop_blocking", "ok", "1.8.x understands every stored limit that can block.")


def _pending_cap_request_restores(ctx, _reads) -> dict | None:
    from . import cap_requests
    affected = cap_requests.pending_previous_rule_restores(ctx)
    if not affected:
        return None
    return _item("pending_cap_request_restores", "unsafe",
                 "Approved temporary (period_end) cap requests have saved previous user rules waiting to be restored "
                 "after reset. 1.8.x/1.9.0 does not run cap-request restoration and will drop those users to "
                 "global/group policy when `until` expires.",
                 action="Wait for the next reset (or re-save each affected user's rule via PUT /v1/caps/users/{email}) "
                        "before rolling back.", affected=affected)


def _strictest_group_resolution(ctx, _reads) -> dict | None:
    from . import caps
    policy = caps.effective_policy(ctx)
    if caps.group_resolution(policy) != "strictest":
        return None
    return _item("group_resolution_strictest", "unsafe",
                 "group_resolution is 'strictest'. 1.8.x/1.9.0 ignores this field and resolves multi-group membership "
                 "by 'priority', which can raise limits or allow a group 'allow' rule to lift another group's limit.",
                 action="PUT /v1/caps/policy {\"group_resolution\": \"priority\"}, then repeat this check.")


def _mixed_case_workforce(ctx, reads: _Reads) -> dict | None:
    """Mixed-case Workforce Identity subjects stored as case-sensitive keys cannot be lifted by v1.11.1."""
    from . import caps, user_model_rules
    state, _project_caps, _unreadable = reads.get()
    live_people = (
        set(state.services_by_person)
        | set(state.projects_by_person())
        | set(state.principals_by_person())
    )
    affected: set[str] = {p for p in live_people if identity.workforce_has_mixed_case(p)}
    caps_doc, _ = ctx.store.load(caps.USER_CAPS_DOC, fresh=True)
    for section in ("rules", "blocks", "suspensions"):
        for k in dict_field(caps_doc, section, doc_name=caps.USER_CAPS_DOC):
            if identity.workforce_has_mixed_case(k):
                affected.add(k)
    rules_doc, _ = ctx.store.load(user_model_rules.RULES_DOC, fresh=True)
    for k in dict_field(rules_doc, "rules", doc_name=user_model_rules.RULES_DOC):
        if identity.workforce_has_mixed_case(k):
            affected.add(k)
    if not affected:
        return None
    return _item(
        "mixed_case_workforce_entries", "unsafe",
        "Mixed-case Workforce Identity subjects are stored or denied under case-sensitive keys. "
        "v1.11.1 lowercases Workforce subjects and cannot lift or update these entries after a rollback.",
        action="For each affected Workforce principal: POST /v1/users/{email}/unblock and delete its cap/model "
               "rule (or re-save after rollback), then repeat this check.",
        affected=affected,
    )


def rollback_check(ctx) -> dict:
    """GET /v1/caps/rollback-check"""
    items, reads = [], _Reads(ctx)
    for item_id, step in (("batch_permission", _batch), ("deleted_account_entries", _deleted),
                          ("protected_account_records", _dormant),
                          ("default_caps_on_service_accounts", _mode), ("project_caps_with_exempt", _project_caps),
                          ("rules_that_stop_blocking", _open_rules),
                          ("pending_cap_request_restores", _pending_cap_request_restores),
                          ("group_resolution_strictest", _strictest_group_resolution),
                          ("mixed_case_workforce_entries", _mixed_case_workforce)):
        try:
            res = step(ctx, reads)
            if res is not None:
                items.append(res)
        except Exception as err:  # pylint: disable=broad-except
            LOG.warning("rollback check %s failed: %s", item_id, type(err).__name__)
            items.append(_item(item_id, "unknown", "This point could not be checked (%s)." % type(err).__name__,
                               action="Repeat this check."))
    from . import caps
    return {"object": "rollback_check", "target": TARGET, "safe": all(i["status"] in ("ok", "info") for i in items),
            "checked_at": iso_z(caps.utcnow()), "items": items}
