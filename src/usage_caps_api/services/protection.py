"""Protected service accounts: identities the caps engine never writes to a deny policy.

Two parts:
- built-in (`identity.builtin_protection`): the hub's own runtime / enforcer identities and Google-managed service
  agents. Fixed for the life of the process and never removable through the API.
- registered: exact service account emails an operator adds, for example the console's own runtime identity. Stored in
  the `protected_service_accounts` document, so the API service and the Enforcer Job see the same list.

Protection changes enforcement only. Usage of a protected identity stays in every report, marked `protected`.

The list can change at any moment and another process may be the one writing IAM. It is therefore consulted three
times: when limits are evaluated, when a write is planned (`filter_desired`) and again immediately before each policy
goes to IAM (`guard_policy`). When the list cannot be read, no service account is newly denied; removing a denial and
everything that concerns people is unaffected, because only service accounts can be protected.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re

from .. import __version__, identity
from ..httpkit import ApiError, now_iso
from ..store import StoreError
from . import audit, sa_exposure, webhooks

LOG = logging.getLogger("usage_caps_api.protection")

PROTECTED_DOC = "protected_service_accounts"
# Every registered account is also an exception principal of each project hard cap policy, and principals count against
# the IAM limit of 2,500 per resource. The bound keeps the list a list of control planes, not a way around limits.
MAX_REGISTERED = 100
NOTE_MAX = 200
# First Enforcer Job version that honours the protected list and `service_account_caps`.
MIN_ENFORCER_VERSION = (1, 9, 0)

CONTROL_PLANE_NOTE = "Service account of this Caps API deployment."
PINNED_PLATFORM_NOTE = "Pinned core platform service account (configured via environment/config)."
_CORE_PLATFORM_SA_RE = re.compile(r"^ai-control-plane(?:-[a-z0-9-]+)?@[a-z0-9.\-]+\.gserviceaccount\.com\Z")
_UNLOCK_HEADERS = ("x-confirm-remove-protected-sa", "x-confirm-unlock-protected-sa")
_UNLOCK_FIELDS = ("force_unlock", "confirm_remove_core_sa")


def _pinned_platform_accounts(ctx=None) -> tuple[str, ...]:
    """Service accounts pinned via `PROTECTED_SERVICE_ACCOUNTS` / `CONSOLE_SERVICE_ACCOUNT` env vars or
    `hub.protected_service_accounts` / `hub.console_service_account` config. Treated as built-in/non-deletable."""
    raw_items: list[str] = []
    for env_key in ("PROTECTED_SERVICE_ACCOUNTS", "CONSOLE_SERVICE_ACCOUNT"):
        val = str(os.environ.get(env_key) or "").strip()
        if val:
            raw_items.extend(part.strip() for part in val.split(",") if part.strip())
    cfg = getattr(ctx, "config", None) if ctx is not None else None
    hub = (cfg.get("hub") or {}) if isinstance(cfg, dict) else {}
    for cfg_key in ("protected_service_accounts", "console_service_account"):
        v = hub.get(cfg_key)
        if isinstance(v, str) and v.strip():
            raw_items.extend(part.strip() for part in v.split(",") if part.strip())
        elif isinstance(v, (list, tuple, set)):
            raw_items.extend(str(x).strip() for x in v if x)
    out: set[str] = set()
    for item in raw_items:
        found = identity.parse(item)
        if found is not None and found.kind == identity.SERVICE_ACCOUNT:
            out.add(found.key)
    return tuple(sorted(out))


def is_core_platform_sa(email: str, rec: dict | None = None) -> bool:
    """True when a registered protected service account is locked or belongs to a core platform (e.g. AI Control Plane)."""
    if isinstance(rec, dict) and rec.get("locked") is True:
        return True
    key = str(email or "").strip().lower()
    if _CORE_PLATFORM_SA_RE.match(key):
        return True
    note = str((rec or {}).get("note") or "").strip().lower()
    return "ai control plane" in note or "ai-control-plane" in note


def _unlock_confirmed(ctx) -> bool:
    """True when the caller supplied explicit unlock confirmation via header, query param, or JSON body."""
    headers = getattr(ctx, "headers", None) or {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            if str(k or "").strip().lower() in _UNLOCK_HEADERS and str(v or "").strip().lower() in ("1", "true", "yes"):
                return True
    params = getattr(ctx, "params", None) or {}
    for field in _UNLOCK_FIELDS:
        if str(params.get(field) or "").strip().lower() in ("1", "true", "yes"):
            return True
    body = getattr(ctx, "body", None) or {}
    if isinstance(body, dict):
        for field in _UNLOCK_FIELDS:
            if body.get(field) is True:
                return True
    return False


class ProtectedListUnavailable(StoreError):
    """The registered list could not be read: nobody may be assumed to be unprotected."""


class Snapshot:
    """One read of the registered list."""

    def __init__(self, registered: dict | None = None, *, unreadable: bool = False, pinned=()):
        self.registered = dict(registered or {})
        self.unreadable = unreadable
        self.pinned = frozenset(pinned or ())

    def reason(self, value) -> str | None:
        builtin = identity.builtin_protection(value)
        if builtin:
            return builtin
        found = identity.parse(value)
        if found is None or found.kind != identity.SERVICE_ACCOUNT:
            return None
        if found.key in self.pinned:
            return identity.REASON_CONTROL_PLANE
        if self.registered and found.key in self.registered:
            return identity.REASON_REGISTERED
        return None


BUILTIN_ONLY = Snapshot()


def load(ctx, *, fresh: bool = False) -> Snapshot:
    """Reads the registered list. Raises ProtectedListUnavailable instead of returning an empty list on failure."""
    pinned = _pinned_platform_accounts(ctx)
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "load"):
        return Snapshot(pinned=pinned) if pinned else BUILTIN_ONLY
    try:
        doc, _ = store.load(PROTECTED_DOC, fresh=True) if fresh else store.load(PROTECTED_DOC)
    except Exception as err:  # pylint: disable=broad-except
        raise ProtectedListUnavailable("protected service account list unreadable (%s)" % type(err).__name__) from err
    accounts = (doc or {}).get("accounts")
    if accounts is None:
        return Snapshot(pinned=pinned) if pinned else BUILTIN_ONLY
    if not isinstance(accounts, dict):
        raise ProtectedListUnavailable("protected service account list is malformed")
    return Snapshot(
        {str(k).strip().lower(): (v if isinstance(v, dict) else {}) for k, v in accounts.items()},
        pinned=pinned,
    )


def load_for_run(ctx, *, fresh: bool = False) -> Snapshot:
    """The list for an evaluation. An unreadable list must not stop enforcement and releases for everybody, so the
    snapshot then knows the built-in entries only and is marked `unreadable`. The write path (`filter_desired`,
    `guard_policy`) lets no new service account denial through in that state."""
    try:
        return load(ctx, fresh=fresh)
    except ProtectedListUnavailable as err:
        LOG.error("%s: no service account is newly denied until it can be read", err)
        return Snapshot(unreadable=True, pinned=_pinned_platform_accounts(ctx))


def of_state(state: dict | None) -> Snapshot:
    """The snapshot an expanded caps state was built with (services/groups.expand_state)."""
    snap = (state or {}).get("_protected")
    return snap if isinstance(snap, Snapshot) else BUILTIN_ONLY


# ---------------------------------------------------------------------------
# Write path: nothing protected reaches IAM
# ---------------------------------------------------------------------------

def _is_sa(uri) -> bool:
    return isinstance(uri, str) and uri.lower().startswith(identity.SA_PRINCIPAL_PREFIX.lower())


def _load_for_write(ctx) -> Snapshot | None:
    try:
        return load(ctx, fresh=True)
    except ProtectedListUnavailable as err:
        LOG.error("%s: no service account is newly denied until it can be read", err)
        return None


def filter_desired(ctx, state, desired: dict, per_attachment: dict | None) -> tuple[dict, dict | None, dict]:
    """Removes protected identities from a planned write, using the list as it is NOW.

    Returns (desired, per_attachment, info). `info["skipped"]`: protected URIs left out. `info["withheld"]`: service
    accounts whose new denial was left out because the list is unreadable (existing denials of theirs stay as they
    are)."""
    info: dict = {"skipped": set(), "withheld": set()}
    maps = [desired or {}] + list((per_attachment or {}).values())
    if not any(_is_sa(uri) for m in maps for uri in (m or {})):
        return desired, per_attachment, info
    snap = _load_for_write(ctx)

    def clean(m: dict, have: dict) -> dict:
        out = {}
        for uri, svcs in (m or {}).items():
            if not _is_sa(uri):
                out[uri] = svcs
            elif (snap or BUILTIN_ONLY).reason(uri):
                info["skipped"].add(uri)
            elif snap is not None:
                out[uri] = svcs
            else:
                kept = frozenset(svcs or ()) & frozenset(have.get(uri) or ())
                if kept != frozenset(svcs or ()):
                    info["withheld"].add(uri)
                if kept:
                    out[uri] = kept
        return out

    if snap is not None:
        per = None if per_attachment is None else {ap: clean(m, {}) for ap, m in per_attachment.items()}
        return clean(desired, {}), per, info
    # Unreadable list: what already is denied differs per attachment point, so every point gets its own map.
    # Include existing org-level and matching ancestor folder-level denials when evaluating descendant points so an
    # org->project, org->folder, or folder->project move does not drop an existing denial while the protected list is
    # unreadable (lateral project-to-project or unrelated-folder widening stays blocked).
    org_have: dict[str, set] = {}
    folder_have: dict[str, dict[str, set]] = {}
    for st in state.attachments:
        if st.error is not None or st.foreign:
            continue
        if "/organizations/" in st.attachment:
            for uri, svcs in (st.by_principal or {}).items():
                org_have.setdefault(uri, set()).update(svcs or ())
        elif "/folders/" in st.attachment:
            fmap = folder_have.setdefault(st.attachment, {})
            for uri, svcs in (st.by_principal or {}).items():
                fmap.setdefault(uri, set()).update(svcs or ())
    hmap: dict[str, list[str]] = {}
    if folder_have:
        try:
            from . import deny_capacity
            proj_ids = list(getattr(ctx, "all_projects", None) or ())
            for ap in [st.attachment for st in state.attachments] + list((per_attachment or {}).keys()):
                if "/projects/" in ap:
                    pid = ap.rsplit("/projects/", 1)[-1]
                    if pid not in proj_ids:
                        proj_ids.append(pid)
            hmap = deny_capacity._cached_ancestors(ctx, proj_ids, deny_capacity.layout_doc(ctx)) or {}  # pylint: disable=protected-access
        except Exception:  # pylint: disable=broad-except
            hmap = {}

    def _ancestor_have(ap: str) -> dict[str, set]:
        anc: dict[str, set] = {}
        if org_have and ("/projects/" in ap or "/folders/" in ap):
            for uri, svcs in org_have.items():
                anc.setdefault(uri, set()).update(svcs)
        if folder_have and "/projects/" in ap:
            pid = ap.rsplit("/projects/", 1)[-1]
            for parent_ap in (hmap.get(pid) or ()):
                fmap = folder_have.get(parent_ap)
                if fmap:
                    for uri, svcs in fmap.items():
                        anc.setdefault(uri, set()).update(svcs)
        elif folder_have and "/folders/" in ap:
            for ancs in hmap.values():
                if ap in (ancs or ()):
                    idx = list(ancs).index(ap)
                    for parent_ap in ancs[idx + 1:]:
                        fmap = folder_have.get(parent_ap)
                        if fmap:
                            for uri, svcs in fmap.items():
                                anc.setdefault(uri, set()).update(svcs)
        return anc

    per = {}
    for st in state.attachments:
        want = per_attachment[st.attachment] if (per_attachment is not None and st.attachment in per_attachment) \
            else (desired or {})
        have = dict(st.by_principal or {})
        for uri, svcs in _ancestor_have(st.attachment).items():
            have[uri] = frozenset(have.get(uri) or ()) | svcs
        per[st.attachment] = clean(want, have)
    for ap, m in (per_attachment or {}).items():
        per.setdefault(ap, clean(m, _ancestor_have(ap)))
    return clean(desired, {}), per, info


def guard_policy(client, ap: str, policy_id: str, policy: dict) -> tuple[dict, set[str]]:
    """Last check before a managed user deny policy is sent: (policy without protected identities, URIs removed).

    `filter_desired` already cleaned the plan; this covers what happens in between (an account registered while the run
    is writing, a protected entry another writer left in a policy that is being rebased). When the protected list is
    unreadable, existing non-protected service account denials are preserved per-permission (so toggling
    `block_batch_prediction` keeps existing `endpoints.predict` denials) and across live shard/attachment coverage
    supplied via `client.known_sa_coverage` (so MBB/shard moves never silently drop an existing denial)."""
    rules = policy.get("rules") or []
    if not any(_is_sa(p) for r in rules for p in ((r.get("denyRule") or {}).get("deniedPrincipals") or ())):
        return policy, set()
    snap = _load_for_write(client.ctx)
    live_pairs: set = set()
    known = getattr(client, "known_sa_coverage", None) if snap is None else None
    if snap is None:
        live = client.get(ap, policy_id, fresh=True) or {}
        for rule in live.get("rules") or []:
            deny = (rule or {}).get("denyRule") or {}
            cond = (deny.get("denialCondition") or {}).get("expression")
            for uri in deny.get("deniedPrincipals") or ():
                for perm in deny.get("deniedPermissions") or ():
                    live_pairs.add((uri, perm, cond))
    removed: set[str] = set()
    out_rules = []
    for rule in rules:
        deny = rule.get("denyRule") or {}
        cond = (deny.get("denialCondition") or {}).get("expression")
        perms = list(deny.get("deniedPermissions") or ())
        full_perms = tuple(perms)
        grouped: dict[tuple[str, ...], list[str]] = {}
        for uri in deny.get("deniedPrincipals") or ():
            if not _is_sa(uri):
                grouped.setdefault(full_perms, []).append(uri)
                continue
            if (snap or BUILTIN_ONLY).reason(uri):
                removed.add(uri)
                continue
            if snap is not None:
                grouped.setdefault(full_perms, []).append(uri)
                continue
            allowed = tuple(p for p in perms if (uri, p, cond) in live_pairs
                            or (callable(known) and known(uri, p, ap, cond)))
            if allowed:
                grouped.setdefault(allowed, []).append(uri)
            if len(allowed) < len(full_perms):
                removed.add(uri)
        for p_tuple, keep in grouped.items():
            if not p_tuple and full_perms:
                continue
            new_deny = dict(deny, deniedPrincipals=keep)
            if p_tuple != full_perms:
                new_deny["deniedPermissions"] = list(p_tuple)
            out_rules.append(dict(rule, denyRule=new_deny))
    if not removed:
        return policy, removed
    LOG.warning("%d service account(s) removed from a deny policy write: protected, or the list is unreadable",
                len(removed))
    return dict(policy, rules=out_rules), removed


# ---------------------------------------------------------------------------
# Direct targets
# ---------------------------------------------------------------------------

def refuse_if_protected(ctx, value) -> None:
    """409 `protected_principal` for a write that would limit or block exactly this identity."""
    found = identity.parse(value)
    if found is None or found.kind != identity.SERVICE_ACCOUNT:
        return
    reason = load(ctx, fresh=True).reason(found.key)
    if not reason:
        return
    if reason == identity.REASON_REGISTERED:
        how = "To limit or block it, first remove it with DELETE /v1/caps/protected-service-accounts/%s." % found.key
    elif reason == identity.REASON_CONTROL_PLANE:
        how = "It runs this Caps API; blocking it would stop enforcement itself. This entry cannot be removed."
    else:
        how = "It is a service agent operated by Google; blocking it breaks the Google service. This entry cannot be " \
              "removed. Use a project cap to limit the project's spend."
    raise ApiError("protected_principal", "Service account '%s' is protected (%s). %s" % (found.key, reason, how))


# ---------------------------------------------------------------------------
# Enforcer Job version
# ---------------------------------------------------------------------------

def _version_tuple(raw) -> tuple[int, ...]:
    out = []
    for part in str(raw or "").split("-", 1)[0].split("+", 1)[0].split("."):
        if not part.isdigit():
            break
        out.append(int(part))
    return tuple(out)


def enforcer_status(ctx, *, fresh: bool = False) -> dict:
    """Which version of the Enforcer Job ran last, and whether it honours protection and `service_account_caps`.

    The Job is a separate deployment. When only the API service was upgraded, a 1.8.x Job still applies default caps to
    service accounts and ignores the protected list, whatever this API reports."""
    job = str((ctx.config.get("caps") or {}).get("enforcement_job") or "").strip()
    if not job:
        return {"ready": True, "mode": "in_process", "version": __version__, "last_run_at": None, "reason": None}
    from ..enforce_job import LEASE_DOC
    doc, _ = ctx.store.load(LEASE_DOC, fresh=True) if fresh else ctx.store.load(LEASE_DOC)
    acquired = doc.get("acquired_at")
    version = doc.get("version") if (acquired is not None and doc.get("version_at") == acquired) else None
    out = {"ready": False, "mode": "job", "version": version, "last_run_at": None, "reason": None}
    if isinstance(acquired, (int, float)):
        out["last_run_at"] = dt.datetime.fromtimestamp(acquired, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if acquired is None:
        out["reason"] = "job_never_ran"
    elif version is None or _version_tuple(version) < MIN_ENFORCER_VERSION:
        # A 1.8.x Job updates the lease without writing its version, so an old stamp no longer matches.
        out["reason"] = "job_outdated"
    else:
        out["ready"] = True
    return out


def require_enforcer(ctx, what: str) -> None:
    """409 `enforcer_not_ready` while the Enforcer Job that would act on this change does not understand it."""
    if getattr(ctx, "simulation", False):
        return
    status = enforcer_status(ctx, fresh=True)
    if status["ready"]:
        return
    why = ("has not run since it was installed" if status["reason"] == "job_never_ran" else
           "last ran in a version older than %s" % ".".join(str(n) for n in MIN_ENFORCER_VERSION))
    raise ApiError("enforcer_not_ready", "%s, but the Enforcer Job %s. Nothing was saved. Run the job once in the "
                                         "current version (POST /v1/caps/enforce {\"dryRun\": false}, or wait up to 5 "
                                         "minutes for the schedule) and repeat the request." % (what, why),
                   details={"enforcer": status})


# ---------------------------------------------------------------------------
# REST: /v1/caps/protected-service-accounts
# ---------------------------------------------------------------------------

def _entry(email: str, reason: str, rec: dict | None = None, *, pinned: bool = False) -> dict:
    registered = reason == identity.REASON_REGISTERED
    rec = rec or {}
    note = (rec.get("note") or "") if registered else (
        PINNED_PLATFORM_NOTE if pinned else (CONTROL_PLANE_NOTE if reason == identity.REASON_CONTROL_PLANE
                                             else "Service agent operated by Google.")
    )
    out = {
        "object": "protected_service_account",
        "email": email,
        "source": "registered" if registered else "builtin",
        "reason": reason,
        "note": note,
        "updated_at": rec.get("updated_at") if registered else None,
        "updated_by": rec.get("updated_by") if registered else None,
    }
    if registered and is_core_platform_sa(email, rec):
        out["locked"] = True
    return out


def list_protected(ctx) -> dict:
    """GET /v1/caps/protected-service-accounts"""
    snap = load(ctx, fresh=True)
    rows = [_entry(em, identity.REASON_CONTROL_PLANE) for em in identity.control_plane_accounts()]
    seen = {r["email"] for r in rows}
    for em in sorted(snap.pinned):
        if em not in seen:
            rows.append(_entry(em, identity.REASON_CONTROL_PLANE, pinned=True))
            seen.add(em)
    rows += [_entry(em, identity.REASON_REGISTERED, rec) for em, rec in sorted(snap.registered.items())
             if em not in seen]
    from ..google_agents import GOOGLE_AGENT_DOMAINS
    return {
        "object": "list",
        "data": rows,
        "total": len(rows),
        "max_registered": MAX_REGISTERED,
        "google_managed": {
            "protected": True,
            "match": "exact_domain",
            "domains": len(GOOGLE_AGENT_DOMAINS),
            "note": "Google-managed service agents are always protected and are not listed one by one.",
        },
        "service_account_subjects": identity.service_account_subjects(),
        "enforcer": enforcer_status(ctx, fresh=True),
    }


def _path_account(ctx) -> str:
    found = identity.parse(ctx.path_params.get("email") or "")
    if found is None or found.kind != identity.SERVICE_ACCOUNT:
        raise ApiError("bad_request", "Path parameter 'email' must be a service account email. People are never "
                                      "protected; use an 'allow' rule instead.")
    return found.key


def _require_both_scopes(ctx) -> None:
    # The route already requires caps:write. Protection also overrides a manual block, which needs users:write.
    if not ctx.caller.has_scope("users:write"):
        raise ApiError("insufficient_scope", "Changing protected service accounts requires both 'caps:write' and "
                                             "'users:write'.", status=403)


def _records_of(ctx, email: str) -> list[str]:
    """Stored records that name this identity directly and have no effect while it is protected."""
    from . import caps as caps_svc, user_model_rules
    caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    rules_doc, _ = ctx.store.load(user_model_rules.RULES_DOC)
    out = []
    if email in (caps_doc.get("rules") or {}):
        out.append("cap_rule")
    if email in (caps_doc.get("blocks") or {}):
        out.append("block")
    if email in (rules_doc.get("rules") or {}):
        out.append("model_rule")
    return out


def put_protected(ctx) -> dict:
    """PUT /v1/caps/protected-service-accounts/{email} {note?, locked?}: idempotent."""
    from . import caps as caps_svc
    _require_both_scopes(ctx)
    email = _path_account(ctx)
    body = ctx.body or {}
    note = caps_svc.text_field(body, "note", max_len=NOTE_MAX)
    has_locked = "locked" in body and body.get("locked") is not None
    if has_locked and not isinstance(body.get("locked"), bool):
        raise ApiError("bad_request", "Field 'locked' must be a boolean.")
    locked_req = body.get("locked") if has_locked else None
    builtin = identity.builtin_protection(email)
    pinned_set = set(_pinned_platform_accounts(ctx))
    if builtin or email in pinned_set:
        return dict(_entry(email, builtin or identity.REASON_CONTROL_PLANE, pinned=(email in pinned_set and not builtin)),
                    created=False, enforcement=None, dormant_records=_records_of(ctx, email),
                    enforcer=enforcer_status(ctx, fresh=True))
    holder: dict = {}

    def save(doc):
        accounts = doc.get("accounts")
        if accounts is not None and not isinstance(accounts, dict):
            raise ProtectedListUnavailable("protected service account list is malformed")
        accounts = dict(accounts or {})
        cur = accounts.get(email) if isinstance(accounts.get(email), dict) else None
        cur_locked = bool((cur or {}).get("locked"))
        next_locked = (bool(locked_req) if locked_req is not None
                       else (cur_locked or bool(_CORE_PLATFORM_SA_RE.match(email))))
        if cur_locked and locked_req is False and not _unlock_confirmed(ctx):
            raise ApiError("protected_principal",
                           "Service account '%s' is locked; pass force_unlock=true or header "
                           "X-Confirm-Remove-Protected-SA: true to unlock it." % email, status=409,
                           details={"locked": True, "reason": "protected_locked",
                                    "unlock_header": "X-Confirm-Remove-Protected-SA", "unlock_param": "force_unlock"})
        holder["created"] = email not in accounts
        holder["changed"] = (
            holder["created"]
            or ("note" in body and note != ((cur or {}).get("note") or ""))
            or (has_locked and next_locked != cur_locked)
        )
        if holder["created"] and len(accounts) >= MAX_REGISTERED:
            raise ApiError("conflict", "At most %d service accounts can be registered as protected." % MAX_REGISTERED,
                           status=409)
        if holder["changed"]:
            rec_new = {"note": note if ("note" in body or cur is None) else cur.get("note") or "",
                       "updated_at": now_iso(), "updated_by": ctx.caller.id}
            if next_locked:
                rec_new["locked"] = True
            accounts[email] = rec_new
            doc["accounts"] = accounts
            doc["updated_at"] = now_iso()
        holder["rec"] = accounts.get(email) or {}
        return doc

    current = load(ctx, fresh=True).registered.get(email)
    if (current is not None
            and ("note" not in body or note == (current.get("note") or ""))
            and (not has_locked or bool(locked_req) == bool(current.get("locked")))):
        holder.update(created=False, changed=False, rec=current)   # nothing to write (a console re-registers itself)
    else:
        ctx.store.mutate(PROTECTED_DOC, save)
    enforcement = None
    if holder["created"]:
        enforcement = _lift_now(ctx, email)
    if holder["changed"]:
        caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
        details = {"note": holder["rec"].get("note") or "", "created": holder["created"], "enforcement": enforcement}
        audit.write_audit(ctx, "protected_service_account.registered", target=email, details=details)
        webhooks.dispatch_event(ctx, "protected_service_account.registered", {
            "email": email, "note": details["note"], "created": holder["created"], "actor": ctx.caller.id})
    return dict(_entry(email, identity.REASON_REGISTERED, holder["rec"]), created=holder["created"],
                enforcement=enforcement, dormant_records=_records_of(ctx, email),
                enforcer=enforcer_status(ctx, fresh=True))


def _lift_now(ctx, email: str) -> dict:
    """Removes an existing denial of a newly protected identity (both user/group managed deny and active enforced
    project hard caps). Queued durably first: when IAM or the Job is not reachable now, the next enforcement run
    lifts it."""
    from . import caps as caps_svc, spend_caps
    policy = caps_svc.effective_policy(ctx)
    had_stored_denial = False
    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        caps_svc._queue_breakglass(ctx, [email])  # pylint: disable=protected-access
        from ..store import dict_field
        doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
        susp = dict_field(doc, "suspensions", doc_name=caps_svc.USER_CAPS_DOC).get(email)
        blk = dict_field(doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC).get(email)
        rule = dict_field(doc, "rules", doc_name=caps_svc.USER_CAPS_DOC).get(email)
        now_l = caps_svc.utcnow()
        had_stored_denial = bool(
            (isinstance(susp, dict) and not caps_svc._suspension_ended(susp, now_l))  # pylint: disable=protected-access
            or (caps_svc.effective_block_record(blk, now_l) is not None)
            or (isinstance(rule, dict) and rule.get("type") == "block" and not caps_svc._rule_expired(rule, now_l))  # pylint: disable=protected-access
        )
        projects = caps_svc._record_projects_of(susp, blk, rule)  # pylint: disable=protected-access
        res = caps_svc._safe_direct_change(ctx, policy, doc, force_unblock=[email],  # pylint: disable=protected-access
                                           extra_projects=projects or None)
        if not res.get("error") and res.get("mode") != "enforcer_job":
            items = [it for it in res.get("items") or [] if isinstance(it, dict)]
            if not res.get("violations") and all(it.get("status") in ("applied", "pending", "skipped") for it in items):
                caps_svc._clear_breakglass(ctx, [email], {}, {})  # pylint: disable=protected-access
    # Emit user.unblocked when registering the protected SA actually removed a live IAM deny entry (or queued an
    # enforcer job lift for an active denial).
    lifted_live = any(
        isinstance(it, dict) and it.get("remove") and it.get("status") in ("applied", "pending")
        for it in (res.get("items") or [])
    )
    job_lifted = bool(res.get("mode") == "enforcer_job" and res.get("applied") and had_stored_denial)
    if not res.get("error") and not res.get("violations") and (lifted_live or job_lifted):
        webhooks.dispatch_event(ctx, "user.unblocked", {
            "email": email,
            "principal_type": identity.principal_type(email),
            "trigger": "protected_registration",
            "reason": "registered_as_protected_service_account",
            "actor": ctx.caller.id,
            "enforcement_applied": bool(res.get("applied")),
            "enforcement_mode": res.get("mode") or "direct",
        })
    # CMP-P2-02: Immediately reconcile any actively enforced gcp-ai-caps-project-cap policies so the newly protected SA
    # is added to exceptionPrincipals right away instead of waiting for the next scheduled cycle.
    if not getattr(ctx, "simulation", False) and (policy.get("enforcement_backend") or "iam_deny") == "iam_deny":
        enforced_pids = spend_caps.active_enforced_project_ids(ctx, policy=policy)
        if enforced_pids:
            try:
                pc_res = spend_caps.enforce_project_caps(
                    ctx, dry_run=False, projects_filter=enforced_pids,
                    trigger="protected_sa.registered",
                    use_job_if_configured=bool((ctx.config.get("caps") or {}).get("enforcement_job")),
                )
                res = dict(res, project_caps=pc_res)
            except Exception as err:  # pylint: disable=broad-except
                LOG.warning("protected SA project-cap reconciliation failed email=%s error=%s",
                            email, type(err).__name__)
                res = dict(res, project_caps={"applied": 0, "error": type(err).__name__})
    return res


@sa_exposure.asks_first()
def delete_protected(ctx) -> dict:
    """DELETE /v1/caps/protected-service-accounts/{email}: limits and blocks apply again from the next run.

    Core platform / locked service accounts (e.g. `ai-control-plane-sa` or entries with `locked=true`) require explicit
    unlock confirmation (`force_unlock=true` / `confirm_remove_core_sa=true` or header
    `X-Confirm-Remove-Protected-SA: true`). Env/config-pinned accounts cannot be removed via the API."""
    from . import caps as caps_svc
    _require_both_scopes(ctx)
    email = _path_account(ctx)
    builtin = identity.builtin_protection(email)
    pinned = set(_pinned_platform_accounts(ctx))
    if builtin or email in pinned:
        why = builtin or identity.REASON_CONTROL_PLANE
        raise ApiError("protected_builtin", "Service account '%s' is protected by the system (%s) and cannot be "
                                            "removed from the list." % (email, why))
    holder: dict = {}

    def save(doc):
        accounts = doc.get("accounts")
        accounts = dict(accounts) if isinstance(accounts, dict) else {}
        cur = accounts.get(email)
        if cur is None:
            holder["rec"] = None
            return doc
        if is_core_platform_sa(email, cur if isinstance(cur, dict) else {}) and not _unlock_confirmed(ctx):
            raise ApiError(
                "protected_principal",
                "Service account '%s' is locked as a core platform service account and cannot be unprotected without "
                "explicit confirmation. Repeat with query/body 'force_unlock=true' or header "
                "'X-Confirm-Remove-Protected-SA: true'." % email,
                status=409,
                details={"locked": True, "reason": "protected_locked",
                         "unlock_header": "X-Confirm-Remove-Protected-SA", "unlock_param": "force_unlock"},
            )
        holder["rec"] = accounts.pop(email, None)
        if holder["rec"] is not None:
            doc["accounts"] = accounts
            doc["updated_at"] = now_iso()
        return doc

    ctx.store.mutate(PROTECTED_DOC, save)
    if holder["rec"] is None:
        raise ApiError("not_found", "Service account '%s' is not registered as protected." % email)
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    records = _records_of(ctx, email)
    audit.write_audit(ctx, "protected_service_account.removed", target=email,
                      details={"note": (holder["rec"] or {}).get("note") or "", "active_records": records})
    webhooks.dispatch_event(ctx, "protected_service_account.removed", {
        "email": email, "active_records": records, "actor": ctx.caller.id})
    return {"object": "protected_service_account", "email": email, "deleted": True, "active_records": records}
