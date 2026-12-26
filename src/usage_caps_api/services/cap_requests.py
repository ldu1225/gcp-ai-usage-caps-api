"""Cap increase requests (REQ-6.F2): self-service or admin-filed requests with approval, period-end restore, and webhooks.

Lifecycle:
  POST /v1/cap-requests                  -> status="open" (one open request per person -> 409; atomic Idempotency-Key)
  GET  /v1/cap-requests                  -> paginated list + open_count + status summary
  GET  /v1/cap-requests/{request_id}     -> single request
  POST /v1/cap-requests/{id}/approve     -> atomic claim -> caps.put_user_cap -> status="approved" (rollback claim on error)
  POST /v1/cap-requests/{id}/reject      -> status="rejected"
  POST /v1/cap-requests/{id}/cancel      -> status="cancelled"

Period-end restoration (`duration="period_end"`):
  Approving snapshots the person's exact previous stored user rule (if any) plus a fingerprint of the temporary rule
  written via `put_user_cap`. On the first enforcement cycle (or preview) at or after `restore_at`, `restore_expired`
  returns the person to their previous rule (or removes the temporary rule if they had none) ONLY if no administrator
  modified or deleted the user's rule in the meantime.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import logging
import math
import re
import secrets

from .. import config, identity, timeutil
from ..httpkit import ApiError, iso_z, now_iso, paginate_list
from ..store import dict_field, list_field
from . import audit, caps as caps_svc, limits, protection, webhooks

LOG = logging.getLogger("usage_caps_api.cap_requests")

CAP_REQUESTS_DOC = "cap_requests"
REQUEST_ID_RE = re.compile(r"^cr_[0-9a-f]{16}\Z")
DURATIONS = ("period_end", "permanent")
STATUSES = ("open", "approved", "rejected", "cancelled")
MAX_REQUESTS = 2000
CLAIM_TTL_SECONDS = 120
IDEM_TTL_SECONDS = 86400
MAX_REASON_LEN = 500
MAX_NOTE_LEN = 500
MAX_IDEM_LEN = 128


class _SkipCapReqWrite(Exception):
    """Internal sentinel used to abort `store.mutate` without writing when no state change is required."""


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _rule_fingerprint(rec: dict | None) -> str:
    raw = json.dumps(rec or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _decision_fingerprint(status: str, approved: dict | None, duration: str | None, note: str | None) -> str:
    payload = {"status": status, "approved": approved, "duration": duration, "note": note or ""}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _create_fingerprint(email: str, requested: dict, reason: str, duration: str) -> str:
    payload = {"email": email, "requested": requested, "reason": reason, "duration": duration}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _has_control_chars(val: str) -> bool:
    return any((ord(ch) < 32 and ch not in "\t") or ord(ch) == 127 for ch in val)


def _validate_request_id(raw) -> str:
    rid = str(raw or "").strip()
    if not REQUEST_ID_RE.match(rid):
        raise ApiError("bad_request", "Path parameter 'request_id' must be a valid cap request id.")
    return rid


def _validate_dimensions(raw, field: str = "requested") -> dict:
    if not isinstance(raw, dict) or not raw:
        raise ApiError("bad_request",
                       "Field '%s' must be an object with at least one of cost_cap, token_cap, request_cap." % field)
    unknown = sorted(set(raw.keys()) - set(limits.DIMENSIONS))
    if unknown:
        raise ApiError("bad_request", "Unknown field(s) in '%s': %s." % (field, ", ".join(unknown)))
    out: dict = {}
    if raw.get("cost_cap") is not None:
        v = raw["cost_cap"]
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0 or v > 1e9:
            raise ApiError("bad_request", "Field '%s.cost_cap' must be a positive number (<= 1e9)." % field)
        out["cost_cap"] = float(v)
    if raw.get("token_cap") is not None:
        v = raw["token_cap"]
        if isinstance(v, bool) or not isinstance(v, int) or v <= 0 or v > 10 ** 12:
            raise ApiError("bad_request", "Field '%s.token_cap' must be a positive integer (<= 1e12)." % field)
        out["token_cap"] = int(v)
    if raw.get("request_cap") is not None:
        v = raw["request_cap"]
        if isinstance(v, bool) or not isinstance(v, int) or v <= 0 or v > 10 ** 9:
            raise ApiError("bad_request", "Field '%s.request_cap' must be a positive integer (<= 1e9)." % field)
        out["request_cap"] = int(v)
    if not out:
        raise ApiError("bad_request",
                       "Field '%s' must specify at least one positive cost_cap, token_cap, or request_cap." % field)
    return out


def _validate_reason(raw) -> str:
    if not isinstance(raw, str):
        raise ApiError("bad_request", "Field 'reason' is required and must be a string (1-%d characters)." % MAX_REASON_LEN)
    if _has_control_chars(raw):
        raise ApiError("bad_request", "Field 'reason' must not contain control characters.")
    if not raw.strip() or len(raw) > MAX_REASON_LEN:
        raise ApiError("bad_request", "Field 'reason' must be 1 to %d characters." % MAX_REASON_LEN)
    return raw.strip()


def _validate_note(raw) -> str | None:
    if raw is None or raw == "":
        return None
    if not isinstance(raw, str):
        raise ApiError("bad_request", "Field 'note' must be a string.")
    if _has_control_chars(raw):
        raise ApiError("bad_request", "Field 'note' must not contain control characters.")
    if len(raw) > MAX_NOTE_LEN:
        raise ApiError("bad_request", "Field 'note' must be at most %d characters." % MAX_NOTE_LEN)
    return raw.strip() or None


def _validate_duration(raw, *, default: str | None = "period_end") -> str | None:
    if raw is None or raw == "":
        return default
    if raw not in DURATIONS:
        raise ApiError("bad_request", "Field 'duration' must be 'period_end' or 'permanent'.")
    return raw


def _validate_idem(ctx, body: dict | None = None) -> str | None:
    idem = ctx.headers.get("idempotency-key") or (body or {}).get("idempotency_key")
    if idem is None or idem == "":
        return None
    if not isinstance(idem, str) or len(idem) > MAX_IDEM_LEN or _has_control_chars(idem):
        raise ApiError("bad_request", "Idempotency-Key must be a string up to %d characters without control chars."
                       % MAX_IDEM_LEN)
    return idem


def _claim_active(rec: dict, now: dt.datetime) -> bool:
    claim = rec.get("_claim")
    if not isinstance(claim, dict):
        return False
    at = timeutil.parse_rfc3339(claim.get("at"))
    return at is not None and (now - at).total_seconds() < CLAIM_TTL_SECONDS


def _is_protected_record(rec: dict) -> bool:
    """Open requests and approved period_end requests still awaiting restore are never pruned."""
    if rec.get("status") == "open":
        return True
    return rec.get("status") == "approved" and rec.get("restore_status") == "pending"


def _trim_requests(items: list[dict], limit: int = MAX_REQUESTS) -> list[dict]:
    """Bounds stored cap requests to `limit` by dropping oldest closed records first, always keeping open requests
    and pending period-end restores."""
    if len(items) <= limit:
        return items
    excess = len(items) - limit
    drop: set[int] = set()
    for idx, rec in enumerate(items):
        if len(drop) >= excess:
            break
        if not _is_protected_record(rec):
            drop.add(idx)
    return [rec for idx, rec in enumerate(items) if idx not in drop]


def _public(rec: dict) -> dict:
    return {
        "object": "cap_request",
        "id": rec.get("id"),
        "email": rec.get("email"),
        "status": rec.get("status"),
        "requested": copy.deepcopy(rec.get("requested") or {}),
        "current": copy.deepcopy(rec.get("current")),
        "approved": copy.deepcopy(rec.get("approved")),
        "reason": rec.get("reason"),
        "duration": rec.get("duration"),
        "created_at": rec.get("created_at"),
        "created_by": rec.get("created_by"),
        "decided_at": rec.get("decided_at"),
        "decided_by": rec.get("decided_by"),
        "note": rec.get("note"),
        "restore_at": rec.get("restore_at"),
        "restore_status": rec.get("restore_status"),
    }


def _current_snapshot(ctx, email: str, now: dt.datetime) -> dict:
    policy = caps_svc.effective_policy(ctx)
    state = caps_svc._load_user_caps_state(ctx, policy=policy, now=now)  # pylint: disable=protected-access
    eff = caps_svc.resolve_effective_limits(email, state, policy, now=now)
    return {
        "cost_cap": eff["cost_cap"] if eff["cost_cap"] > 0 else None,
        "token_cap": eff["token_cap"] if eff["token_cap"] > 0 else None,
        "request_cap": eff["request_cap"] if eff["request_cap"] > 0 else None,
        "currency": str(policy.get("currency") or "USD").upper(),
    }


def _same_create_idem(existing: dict, caller_id: str, idem: str, now: dt.datetime) -> bool:
    """True when `existing` matches `(caller_id, idem)` within `IDEM_TTL_SECONDS`."""
    if existing.get("idempotency_key") != idem:
        return False
    owner = existing.get("idempotency_caller") or existing.get("created_by")
    if owner != caller_id:
        return False
    created_at = timeutil.parse_rfc3339(existing.get("created_at"))
    if created_at is None:
        return False
    return (now - created_at).total_seconds() < IDEM_TTL_SECONDS


def _same_decision_idem(existing: dict, caller_id: str, idem: str) -> bool:
    """True when `existing` matches `(caller_id, idem)` for an approve/reject/cancel decision."""
    if existing.get("decision_idempotency_key") != idem:
        return False
    owner = existing.get("decision_idempotency_caller") or existing.get("decided_by")
    return owner == caller_id


def _approve_replay_response(ctx, rec: dict) -> dict:
    """Idempotent replay response for `POST /v1/cap-requests/{id}/approve` matching initial 200 shape."""
    rule_out = None
    email = rec.get("email")
    if email:
        try:
            caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
            raw = dict_field(caps_doc, "rules", doc_name=caps_svc.USER_CAPS_DOC).get(email)
            if isinstance(raw, dict):
                policy = caps_svc.effective_policy(ctx)
                rule_out = caps_svc.rule_view(limits.decode_rule(raw), policy.get("enforcement_mode"))
        except Exception:  # pylint: disable=broad-except
            rule_out = None
    return dict(_public(rec), rule=rule_out, enforcement=None, idempotent_replay=True)


def overlay_expired_restores(ctx, raw_rules: dict, now: dt.datetime) -> dict:
    """Read-only overlay: for any expired temporary `period_end` cap-request rule in `raw_rules` whose `restore_at`
    has already passed (before `prepare_cycle` runs `restore_expired`), returns an updated shallow copy of `raw_rules`
    with the saved `_previous_rule` (or removal if none) so snapshots, quota-status, and push reflect the restored rule
    immediately without a gap."""
    if not raw_rules:
        return raw_rules
    doc, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
    out = None
    for rec in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC):
        if not isinstance(rec, dict):
            continue
        if (rec.get("status") != "approved" or rec.get("duration") != "period_end"
                or rec.get("restore_status") != "pending"):
            continue
        at = timeutil.parse_rfc3339(rec.get("restore_at"))
        if at is None or now < at:
            continue
        email = rec.get("email")
        if not email:
            continue
        cur = (out if out is not None else raw_rules).get(email)
        if not isinstance(cur, dict) or not caps_svc._rule_expired(cur, now):  # pylint: disable=protected-access
            continue
        if (cur.get("updated_at") != rec.get("_applied_rule_updated_at")
                or _rule_fingerprint(cur) != rec.get("_applied_rule_fingerprint")):
            continue
        if out is None:
            out = dict(raw_rules)
        desired = _desired_restored_rule(rec.get("_previous_rule"), now)
        if desired is None:
            out.pop(email, None)
        else:
            out[email] = copy.deepcopy(desired)
    return raw_rules if out is None else out


# ---------------------------------------------------------------------------
# Create / List / Get
# ---------------------------------------------------------------------------

def create_request(ctx) -> dict:
    """POST /v1/cap-requests {email, requested: {cost_cap|token_cap|request_cap}, reason, duration?}"""
    body = ctx.body or {}
    raw_email = body.get("email") or ""
    # Check protected service accounts BEFORE person_key() so protected SAs always fail fast with
    # 409 protected_principal even when SERVICE_ACCOUNT_SUBJECTS=false (matching caps.direct_target).
    protection.refuse_if_protected(ctx, raw_email)
    email = identity.person_key(raw_email)
    if not email:
        raise ApiError("bad_request", "Field 'email' must be a valid email or workforce principal.")
    requested = _validate_dimensions(body.get("requested"), "requested")
    reason = _validate_reason(body.get("reason"))
    duration = _validate_duration(body.get("duration"), default="period_end")
    idem = _validate_idem(ctx, body)
    now = utcnow()
    caller_id = ctx.caller.id
    fp = _create_fingerprint(email, requested, reason, duration)

    # Check idempotency BEFORE running journal recovery, restores, or snapshot reads.
    if idem is not None:
        snap, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
        for existing in list_field(snap, "requests", doc_name=CAP_REQUESTS_DOC):
            if isinstance(existing, dict) and _same_create_idem(existing, caller_id, idem, now):
                if existing.get("create_fingerprint") != fp:
                    raise ApiError("conflict",
                                   "Idempotency-Key '%s' was already used for a different cap request." % idem,
                                   status=409)
                return dict(_public(existing), idempotent_replay=True)

    recover_stale_journals(ctx, email=email, now=now)
    restore_expired(ctx, now=now, email=email)
    current = _current_snapshot(ctx, email, now)

    outcome: dict = {}

    def save(doc):
        outcome.clear()
        items = [r for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
        if idem is not None:
            for existing in items:
                if _same_create_idem(existing, caller_id, idem, now):
                    if existing.get("create_fingerprint") != fp:
                        raise ApiError("conflict",
                                       "Idempotency-Key '%s' was already used for a different cap request." % idem,
                                       status=409)
                    outcome.update(replay=True, rec=copy.deepcopy(existing))
                    raise _SkipCapReqWrite()
        for existing in items:
            if existing.get("email") == email and existing.get("status") == "open":
                raise ApiError("cap_request_open",
                               "An open cap request (%s) already exists for '%s'." % (existing.get("id"), email),
                               status=409)
        rec = {
            "id": "cr_" + secrets.token_hex(8),
            "email": email,
            "status": "open",
            "requested": requested,
            "current": current,
            "approved": None,
            "reason": reason,
            "duration": duration,
            "created_at": iso_z(now),
            "created_by": caller_id,
            "decided_at": None,
            "decided_by": None,
            "note": None,
            "restore_at": None,
            "restore_status": None,
            "idempotency_key": idem,
            "idempotency_caller": caller_id if idem is not None else None,
            "create_fingerprint": fp,
        }
        items.append(rec)
        doc["requests"] = _trim_requests(items, MAX_REQUESTS)
        outcome.update(replay=False, rec=copy.deepcopy(rec))
        return doc

    try:
        ctx.store.mutate(CAP_REQUESTS_DOC, save)
    except _SkipCapReqWrite:
        pass
    rec = outcome["rec"]
    if outcome.get("replay"):
        return dict(_public(rec), idempotent_replay=True)

    audit.write_audit(ctx, "cap_request.created", target=email,
                      details={"id": rec["id"], "requested": requested, "duration": duration, "reason": reason})
    webhooks.dispatch_event(ctx, "cap_request.created", {
        "id": rec["id"],
        "email": email,
        "requested": requested,
        "current": current,
        "duration": duration,
        "reason": reason,
        "created_by": rec["created_by"],
        "created_at": rec["created_at"],
    })
    return _public(rec)


def list_requests(ctx) -> dict:
    """GET /v1/cap-requests?status=&email=&limit=&cursor="""
    status_f = (ctx.params.get("status") or "").strip().lower()
    if status_f and status_f not in STATUSES:
        raise ApiError("bad_request", "Parameter 'status' must be one of: %s." % ", ".join(STATUSES))
    raw_email = (ctx.params.get("email") or "").strip()
    email_f = identity.person_key(raw_email) if raw_email else None
    if raw_email and not email_f:
        raise ApiError("bad_request", "Parameter 'email' must be a valid email or workforce principal.")

    doc, _ = ctx.store.load(CAP_REQUESTS_DOC)
    all_items = [r for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
    summary = {s: sum(1 for r in all_items if r.get("status") == s) for s in STATUSES}
    summary["total"] = len(all_items)

    rows = all_items
    if status_f:
        rows = [r for r in rows if r.get("status") == status_f]
    if email_f:
        rows = [r for r in rows if r.get("email") == email_f]
    rows = sorted(rows, key=lambda r: (str(r.get("created_at") or ""), str(r.get("id") or "")), reverse=True)
    page = paginate_list([_public(r) for r in rows], ctx.params, default_limit=100, max_limit=500)
    page["open_count"] = summary["open"]
    page["summary"] = summary
    return page


def get_request(ctx) -> dict:
    """GET /v1/cap-requests/{request_id}"""
    rid = _validate_request_id(ctx.path_params.get("request_id"))
    doc, _ = ctx.store.load(CAP_REQUESTS_DOC)
    for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC):
        if isinstance(r, dict) and r.get("id") == rid:
            return _public(r)
    raise ApiError("not_found", "Cap request '%s' not found." % rid)


# ---------------------------------------------------------------------------
# Approve / Reject / Cancel
# ---------------------------------------------------------------------------

def _inherited_on_limit(eff: dict, approved: dict, mode: str) -> str | None:
    """When approving for a person with no own rule, preserves an explicit group `on_limit` (e.g. `notify`/`review`)
    instead of silently escalating to `block` under `enforcement_mode=auto`."""
    explicit_actions: list[str] = []
    mode_act = limits.mode_action(mode)
    for dim in approved:
        if float(eff.get(dim) or 0) <= 0:
            continue
        dets = []
        d0 = (eff.get("detail") or {}).get(dim)
        if isinstance(d0, dict):
            dets.append(d0)
        for ex in (eff.get("extra_checks") or {}).get(dim) or ():
            if isinstance(ex, dict) and isinstance(ex.get("detail"), dict):
                dets.append(ex["detail"])
        if not dets:
            continue
        strongest = limits.strongest(limits.effective_action(d.get("on_limit"), mode) for d in dets)
        if strongest and strongest != mode_act:
            explicit_actions.append(strongest)
        elif strongest == mode_act:
            return None
    return limits.strongest(explicit_actions)


def _clean_service_caps_for_put(raw) -> dict:
    if not isinstance(raw, dict):
        return {}
    out: dict = {}
    for svc, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        clean = {k: copy.deepcopy(entry[k]) for k in ("cost_cap", "token_cap", "request_cap", "on_limit")
                 if entry.get(k) is not None}
        if any(clean.get(k) is not None for k in ("cost_cap", "token_cap", "request_cap")):
            out[svc] = clean
    return out


def _clean_project_caps_for_put(raw) -> dict:
    if not isinstance(raw, dict):
        return {}
    out: dict = {}
    for pid, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        clean = {k: copy.deepcopy(entry[k]) for k in ("cost_cap", "token_cap", "request_cap", "on_limit")
                 if entry.get(k) is not None}
        scaps = _clean_service_caps_for_put(entry.get("service_caps"))
        if scaps:
            clean["service_caps"] = scaps
        if any(clean.get(k) is not None for k in ("cost_cap", "token_cap", "request_cap")) or scaps:
            out[pid] = clean
    return out


def _build_put_body(existing_own: dict | None, approved: dict, *,
                    duration: str, restore_at: str | None, note: str | None,
                    request_id: str, confirm_sa, inherited_on_limit: str | None = None,
                    inherited_group_rule: dict | None = None) -> dict:
    """Builds PUT /v1/caps/users/{email} body preserving every other field of an existing user limit rule
    (or, when promoting a group member with no own rule, preserving the group's scope/metering/sub-caps)."""
    body: dict = {"type": "limit"}
    if isinstance(existing_own, dict) and existing_own.get("type") == "limit":
        for key in ("cost_cap", "token_cap", "request_cap", "scope", "on_limit", "metered_services", "services"):
            if existing_own.get(key) is not None:
                body[key] = copy.deepcopy(existing_own[key])
        pcaps = _clean_project_caps_for_put(existing_own.get("project_caps"))
        if pcaps:
            body["project_caps"] = pcaps
        scaps = _clean_service_caps_for_put(existing_own.get("service_caps"))
        if scaps:
            body["service_caps"] = scaps
        if existing_own.get("note"):
            body["note"] = existing_own["note"]
    else:
        if isinstance(inherited_group_rule, dict) and inherited_group_rule.get("type") == "limit":
            for key in ("cost_cap", "token_cap", "request_cap", "scope", "metered_services", "services"):
                if inherited_group_rule.get(key) is not None:
                    body[key] = copy.deepcopy(inherited_group_rule[key])
            pcaps = _clean_project_caps_for_put(inherited_group_rule.get("project_caps"))
            if pcaps:
                body["project_caps"] = pcaps
            scaps = _clean_service_caps_for_put(inherited_group_rule.get("service_caps"))
            if scaps:
                body["service_caps"] = scaps
        if inherited_on_limit in limits.ACTIONS:
            body["on_limit"] = inherited_on_limit
    for dim, val in approved.items():
        body[dim] = val
    if duration == "period_end":
        body["until"] = restore_at
    elif duration == "permanent":
        body["until"] = None
    if note:
        body["note"] = note[:200]
    elif not body.get("note"):
        body["note"] = "cap_request:" + request_id
    if confirm_sa is not None:
        body["confirm_service_account_impact"] = confirm_sa
    return body


def _semantic_rule(raw: dict | None) -> dict | None:
    """Canonical stored user rule without volatile fields, used to verify whether a journaled `put_user_cap` landed."""
    if not isinstance(raw, dict):
        return None
    out = copy.deepcopy(raw)
    out.pop("updated_at", None)
    out.pop("raw_principal", None)
    return out


def _expected_encoded_rule(ctx, email: str, put_body: dict, policy: dict) -> dict:
    """Computes the exact encoded rule fields (excluding `updated_at`) that `caps.put_user_cap` will persist."""
    rule: dict = {
        "email": email,
        "type": "limit",
        "until": put_body.get("until") or None,
        "note": caps_svc.text_field(put_body, "note", "reason"),
        "updated_by": ctx.caller.id,
    }
    rule.update(caps_svc.validate_limit_fields(ctx, put_body))
    if identity.is_service_account(email):
        if rule.get("on_limit") is None:
            rule["on_limit"] = "notify"
        if limits.can_block(rule):
            rule["metered_services"] = list(rule.get("metered_services") or policy.get("metered_surfaces")
                                            or config.VALID_SERVICES)
            if rule.get("services") is None:
                rule["services"] = list(rule["metered_services"] if limits.uses_own_metering(rule, policy)
                                        else policy.get("default_block_services") or config.VALID_SERVICES)
    return _semantic_rule(limits.encode_rule(rule)) or {}


def _rule_matches_journal(cur_raw: dict | None, journal: dict | None) -> bool:
    """True when `user_caps.rules[email]` matches the exact rule fields the journal planned to write."""
    if not isinstance(cur_raw, dict) or not isinstance(journal, dict):
        return False
    expected = journal.get("expected_rule")
    if not isinstance(expected, dict):
        return False
    if _semantic_rule(cur_raw) != expected:
        return False
    prev = journal.get("previous_rule")
    if prev is None:
        return True
    return (_semantic_rule(prev) != expected
            or cur_raw.get("updated_at") != prev.get("updated_at"))


def _supersede_earlier_pending(items: list[dict], email: str, current_rid: str, superseded_id: str | None, now_s: str) -> None:
    if not superseded_id:
        return
    for r in items:
        if (r.get("id") == superseded_id and r.get("id") != current_rid and r.get("email") == email
                and r.get("status") == "approved" and r.get("restore_status") == "pending"):
            r["restore_status"] = "skipped_admin_modified"
            r["restored_at"] = now_s
            r.pop("_previous_rule", None)
            r.pop("_applied_rule_updated_at", None)
            r.pop("_applied_rule_fingerprint", None)
            r.pop("_restore_in_progress", None)


def _apply_approved_fields(target: dict, *, approved: dict, duration: str, decided_at: str, decided_by: str,
                           note: str | None, restore_at: str | None, idem: str | None, dfp: str,
                           restore_target_raw: dict | None, written_raw: dict | None, written_fp: str) -> None:
    target.pop("_claim", None)
    target.pop("_journal", None)
    target["status"] = "approved"
    target["approved"] = copy.deepcopy(approved)
    target["duration"] = duration
    target["decided_at"] = decided_at
    target["decided_by"] = decided_by
    target["note"] = note
    target["restore_at"] = restore_at
    target["restore_status"] = "pending" if duration == "period_end" else None
    target["decision_idempotency_key"] = idem
    target["decision_idempotency_caller"] = decided_by if idem is not None else None
    target["decision_fingerprint"] = dfp
    if duration == "period_end":
        target["_previous_rule"] = copy.deepcopy(restore_target_raw)
        target["_applied_rule_updated_at"] = (written_raw or {}).get("updated_at")
        target["_applied_rule_fingerprint"] = written_fp


def _emit_approved_events(ctx, rec: dict) -> None:
    rid = rec["id"]
    email = rec["email"]
    audit.write_audit(ctx, "cap_request.approved", target=email,
                      details={"id": rid, "approved": rec["approved"], "duration": rec["duration"],
                               "restore_at": rec.get("restore_at"), "note": rec.get("note")})
    webhooks.dispatch_event(ctx, "cap_request.decided", {
        "id": rid,
        "email": email,
        "status": "approved",
        "requested": rec["requested"],
        "approved": rec["approved"],
        "duration": rec["duration"],
        "restore_at": rec.get("restore_at"),
        "note": rec.get("note"),
        "decided_by": rec["decided_by"],
        "decided_at": rec["decided_at"],
    })


def recover_stale_journals(ctx, *, request_id: str | None = None, email: str | None = None,
                           now: dt.datetime | None = None) -> dict:
    """Deterministically recovers requests whose approval claim became stale after a mid-approve crash.

    For each open request with an expired `_claim`:
      - If a matching `_journal` was persisted AND the current stored rule in `user_caps` equals what the journal
        planned to write, rolls FORWARD atomically to `approved` with restore metadata and emits the `cap_request.decided`
        webhook once.
      - Otherwise drops `_claim` and `_journal` and leaves `user_caps` untouched.
    """
    now = now or utcnow()
    doc, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
    candidates: list[tuple[str, str, str, dict | None]] = []
    for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC):
        if not isinstance(r, dict) or r.get("status") != "open":
            continue
        if request_id is not None and r.get("id") != request_id:
            continue
        if email is not None and r.get("email") != email:
            continue
        claim = r.get("_claim")
        if not isinstance(claim, dict) or _claim_active(r, now):
            continue
        tok = str(claim.get("token") or "")
        j = r.get("_journal")
        valid_j = copy.deepcopy(j) if isinstance(j, dict) and j.get("token") == tok else None
        candidates.append((str(r.get("id") or ""), str(r.get("email") or ""), tok, valid_j))
    if not candidates:
        return {"rolled_forward": 0, "dropped": 0}

    rolled_forward = 0
    dropped = 0
    now_s = iso_z(now)

    for rid, em, tok, journal in candidates:
        cur_raw = None
        should_forward = False
        if journal is not None:
            caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
            raw = dict_field(caps_doc, "rules", doc_name=caps_svc.USER_CAPS_DOC).get(em)
            cur_raw = copy.deepcopy(raw) if isinstance(raw, dict) else None
            should_forward = _rule_matches_journal(cur_raw, journal)

        outcome: dict = {}

        def recover_one(cdoc):
            outcome.clear()
            items = [r for r in list_field(cdoc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
            target = next((r for r in items if r.get("id") == rid), None)
            if target is None or target.get("status") != "open":
                return cdoc
            claim = target.get("_claim")
            if not isinstance(claim, dict) or str(claim.get("token") or "") != tok or _claim_active(target, now):
                return cdoc
            if should_forward and isinstance(target.get("_journal"), dict) and target["_journal"].get("token") == tok:
                j = target["_journal"]
                written_fp = _rule_fingerprint(cur_raw)
                _apply_approved_fields(
                    target,
                    approved=j["approved"],
                    duration=j["duration"],
                    decided_at=j["started_at"],
                    decided_by=j["decided_by"],
                    note=j.get("note"),
                    restore_at=j.get("restore_at"),
                    idem=j.get("idempotency_key"),
                    dfp=j["decision_fingerprint"],
                    restore_target_raw=j.get("restore_target_rule"),
                    written_raw=cur_raw,
                    written_fp=written_fp,
                )
                _supersede_earlier_pending(items, em, rid, j.get("superseded_request_id"), now_s)
                cdoc["requests"] = _trim_requests(items, MAX_REQUESTS)
                outcome.update(action="rolled_forward", rec=copy.deepcopy(target))
            else:
                target.pop("_claim", None)
                target.pop("_journal", None)
                cdoc["requests"] = items
                outcome.update(action="dropped")
            return cdoc

        ctx.store.mutate(CAP_REQUESTS_DOC, recover_one)
        if outcome.get("action") == "rolled_forward":
            rolled_forward += 1
            _emit_approved_events(ctx, outcome["rec"])
        elif outcome.get("action") == "dropped":
            dropped += 1
    return {"rolled_forward": rolled_forward, "dropped": dropped}


def _release_claim(ctx, rid: str, token: str) -> None:
    def release(doc):
        items = [r for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
        for rec in items:
            if rec.get("id") == rid and isinstance(rec.get("_claim"), dict) and rec["_claim"].get("token") == token:
                rec.pop("_claim", None)
                rec.pop("_journal", None)
                break
        doc["requests"] = items
        return doc
    try:
        ctx.store.mutate(CAP_REQUESTS_DOC, release)
    except Exception:  # pylint: disable=broad-except
        LOG.warning("failed to release approve claim for %s", rid)


def _revert_user_rule(ctx, email: str, expected_fp: str, previous_raw: dict | None) -> bool:
    def revert(doc):
        rules = dict(dict_field(doc, "rules", doc_name=caps_svc.USER_CAPS_DOC))
        cur = rules.get(email)
        if _rule_fingerprint(cur) == expected_fp:
            if previous_raw is None:
                rules.pop(email, None)
            else:
                rules[email] = copy.deepcopy(previous_raw)
            doc["rules"] = rules
        return doc
    try:
        ctx.store.mutate(caps_svc.USER_CAPS_DOC, revert)
        caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
        return True
    except Exception:  # pylint: disable=broad-except
        LOG.warning("failed to revert user rule after approve finalize error for %s", email)
        return False


def approve_request(ctx) -> dict:
    """POST /v1/cap-requests/{request_id}/approve {approved?, duration?, note?, confirm_service_account_impact?}"""
    rid = _validate_request_id(ctx.path_params.get("request_id"))
    body = ctx.body or {}
    approved_override = _validate_dimensions(body["approved"], "approved") if body.get("approved") is not None else None
    duration_override = _validate_duration(body.get("duration"), default=None)
    note = _validate_note(body.get("note"))
    confirm_sa = body.get("confirm_service_account_impact")
    if confirm_sa is not None and not isinstance(confirm_sa, bool):
        raise ApiError("bad_request", "Field 'confirm_service_account_impact' must be a boolean.")
    idem = _validate_idem(ctx, body)
    now = utcnow()
    now_s = iso_z(now)
    claim_token = secrets.token_hex(8)

    # Phase 0: check idempotency FIRST (0 writes on replay), then scope stale-journal recovery and expired-restore
    # to this request's email only.
    caller_id = ctx.caller.id
    snap0, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
    snap_target = next(
        (r for r in list_field(snap0, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict) and r.get("id") == rid),
        None,
    )
    if snap_target is not None and idem is not None and _same_decision_idem(snap_target, caller_id, idem):
        eff_app0 = approved_override or copy.deepcopy(snap_target.get("requested") or {})
        eff_dur0 = duration_override or snap_target.get("duration") or "period_end"
        dfp0 = _decision_fingerprint("approved", eff_app0, eff_dur0, note)
        if snap_target.get("status") == "approved" and snap_target.get("decision_fingerprint") == dfp0:
            return _approve_replay_response(ctx, snap_target)
        raise ApiError("conflict",
                       "Idempotency-Key '%s' was already used for a different decision on '%s'." % (idem, rid),
                       status=409)
    if snap_target is not None and snap_target.get("status") == "open":
        target_email = snap_target.get("email")
        if target_email:
            recover_stale_journals(ctx, email=target_email, now=now)
            restore_expired(ctx, now=now, email=target_email)

    # Phase 1: atomic claim so at most one concurrent approver proceeds (or replay on matching Idempotency-Key).
    claimed: dict = {}

    def claim(doc):
        claimed.clear()
        items = [r for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
        target = next((r for r in items if r.get("id") == rid), None)
        if target is None:
            raise ApiError("not_found", "Cap request '%s' not found." % rid)
        eff_app = approved_override or copy.deepcopy(target.get("requested") or {})
        eff_dur = duration_override or target.get("duration") or "period_end"
        dfp = _decision_fingerprint("approved", eff_app, eff_dur, note)
        if idem is not None and _same_decision_idem(target, caller_id, idem):
            if target.get("status") == "approved" and target.get("decision_fingerprint") == dfp:
                claimed.update(replay=True, rec=copy.deepcopy(target))
                raise _SkipCapReqWrite()
            raise ApiError("conflict",
                           "Idempotency-Key '%s' was already used for a different decision on '%s'." % (idem, rid),
                           status=409)
        if target.get("status") != "open":
            raise ApiError("cap_request_already_decided",
                           "Cap request '%s' is already %s." % (rid, target.get("status")), status=409)
        if _claim_active(target, now):
            raise ApiError("cap_request_already_decided",
                           "Cap request '%s' is currently being decided by another request." % rid, status=409)
        target["_claim"] = {"token": claim_token, "at": now_s, "by": caller_id}
        target.pop("_journal", None)
        doc["requests"] = items
        claimed.update(replay=False, rec=copy.deepcopy(target), approved=eff_app, duration=eff_dur, dfp=dfp)
        return doc

    try:
        ctx.store.mutate(CAP_REQUESTS_DOC, claim)
    except _SkipCapReqWrite:
        pass
    if claimed.get("replay"):
        return _approve_replay_response(ctx, claimed["rec"])

    rec = claimed["rec"]
    email = rec["email"]
    eff_approved = claimed["approved"]
    eff_duration = claimed["duration"]
    dfp = claimed["dfp"]

    cap_written = False
    journal_persisted = False
    journal: dict | None = None
    previous_raw: dict | None = None
    written_raw: dict | None = None
    written_fp = ""
    put_res: dict = {}
    restore_at: str | None = None
    superseded_id: str | None = None

    try:
        # Phase 2a: validate against current effective cap & compute exact journal BEFORE any user_caps write.
        policy = caps_svc.effective_policy(ctx)
        state = caps_svc._load_user_caps_state(ctx, policy=policy, now=now)  # pylint: disable=protected-access
        eff = caps_svc.resolve_effective_limits(email, state, policy, now=now)
        caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
        raw_existing = dict_field(caps_doc, "rules", doc_name=caps_svc.USER_CAPS_DOC).get(email)
        orig_raw_for_cas = copy.deepcopy(raw_existing) if isinstance(raw_existing, dict) else None
        previous_raw = copy.deepcopy(orig_raw_for_cas)
        decoded_existing = limits.decode_rule(previous_raw) if isinstance(previous_raw, dict) else None
        if isinstance(decoded_existing, dict) and caps_svc._rule_expired(decoded_existing, now):  # pylint: disable=protected-access
            decoded_existing = None
            previous_raw = None
        # Also inspect group-expanded rule and active manual/group/model blocks so cap requests never silently
        # bypass an active block (user or group) or downgrade a group 'allow' rule to a finite limit.
        eff_rule = (state.get("rules") or {}).get(email)
        if isinstance(eff_rule, dict) and caps_svc._rule_expired(eff_rule, now):  # pylint: disable=protected-access
            eff_rule = None
        eff_block = caps_svc.effective_block_record((state.get("blocks") or {}).get(email), now)
        # If the current rule is itself an active temporary cap-request rule, preserve the original pre-request rule
        # so chaining two `period_end` requests in the same window still restores the user's true original rule.
        restore_target_raw = copy.deepcopy(previous_raw)
        if previous_raw is not None:
            cur_fp = _rule_fingerprint(previous_raw)
            cur_ts = previous_raw.get("updated_at")
            cdoc, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
            for earlier in reversed(list_field(cdoc, "requests", doc_name=CAP_REQUESTS_DOC)):
                if (isinstance(earlier, dict) and earlier.get("email") == email
                        and earlier.get("status") == "approved" and earlier.get("duration") == "period_end"
                        and earlier.get("restore_status") == "pending"
                        and earlier.get("_applied_rule_updated_at") == cur_ts
                        and earlier.get("_applied_rule_fingerprint") == cur_fp):
                    restore_target_raw = copy.deepcopy(earlier.get("_previous_rule"))
                    superseded_id = earlier.get("id")
                    break

        if ((isinstance(decoded_existing, dict) and decoded_existing.get("type") == "allow")
                or (isinstance(eff_rule, dict) and eff_rule.get("type") == "allow")):
            raise ApiError("bad_request",
                           "User '%s' currently has an unlimited 'allow' rule; approving a finite cap would lower it."
                           % email)
        if ((isinstance(decoded_existing, dict) and decoded_existing.get("type") == "block")
                or (isinstance(eff_rule, dict) and eff_rule.get("type") == "block")
                or isinstance(eff_block, dict)):
            raise ApiError("user_block_rule_active",
                           "User '%s' currently has an active block; remove or unblock it before approving a "
                           "cap increase." % email,
                           status=409)
        for dim, val in eff_approved.items():
            strata_vals = [float(eff.get(dim) or 0)]
            for ex in (eff.get("extra_checks") or {}).get(dim) or ():
                if isinstance(ex, dict) and float(ex.get("limit") or 0) > 0:
                    strata_vals.append(float(ex["limit"]))
            cur_eff = max(strata_vals) if strata_vals else 0.0
            if cur_eff > 0 and float(val) < cur_eff - 1e-9:
                raise ApiError("bad_request",
                               "Approved %s (%s) cannot be lower than current effective %s (%s)."
                               % (dim, val, dim, cur_eff))
            if (isinstance(decoded_existing, dict) and decoded_existing.get("type") == "limit"
                    and decoded_existing.get(dim) is not None and float(decoded_existing[dim]) == 0):
                raise ApiError("bad_request",
                               "Approved %s (%s) cannot lower an explicit unlimited (0) user override." % (dim, val))
            if (decoded_existing is None and isinstance(eff_rule, dict) and eff_rule.get("type") == "limit"
                    and eff_rule.get(dim) is not None and float(eff_rule[dim]) == 0):
                raise ApiError("bad_request",
                               "Approved %s (%s) cannot lower an explicit unlimited (0) group override." % (dim, val))

        if eff_duration == "period_end":
            win = caps_svc._period_info(ctx, policy, now)  # pylint: disable=protected-access
            restore_at = win.get("next_reset_iso")
            if not restore_at:
                raise ApiError("bad_request",
                               "Policy period '%s' has no reset boundary; approve with duration='permanent'."
                               % (policy.get("period") or "all"))

        inherited_action = (
            _inherited_on_limit(eff, eff_approved, policy.get("enforcement_mode") or "manual")
            if decoded_existing is None and not identity.is_service_account(email)
            else None
        )
        inherited_group = (
            eff_rule
            if (decoded_existing is None and isinstance(eff_rule, dict) and eff_rule.get("type") == "limit"
                and str(eff_rule.get("source") or "").startswith("group:"))
            else None
        )
        put_body = _build_put_body(decoded_existing, eff_approved, duration=eff_duration,
                                   restore_at=restore_at, note=note, request_id=rid, confirm_sa=confirm_sa,
                                   inherited_on_limit=inherited_action,
                                   inherited_group_rule=inherited_group)
        expected_rule = _expected_encoded_rule(ctx, email, put_body, policy)

        # Phase 2b: persist write-ahead journal BEFORE touching `user_caps`, so a hard kill between `put_user_cap`
        # and `finalize` never loses the previous own rule and recovers deterministically.
        journal = {
            "token": claim_token,
            "started_at": now_s,
            "email": email,
            "approved": copy.deepcopy(eff_approved),
            "duration": eff_duration,
            "restore_at": restore_at,
            "note": note,
            "decided_by": ctx.caller.id,
            "idempotency_key": idem,
            "decision_fingerprint": dfp,
            "previous_rule": copy.deepcopy(previous_raw),
            "restore_target_rule": copy.deepcopy(restore_target_raw),
            "superseded_request_id": superseded_id,
            "expected_rule": expected_rule,
        }

        def save_journal(doc):
            items = [r for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
            target = next((r for r in items if r.get("id") == rid), None)
            if target is None or not isinstance(target.get("_claim"), dict) or target["_claim"].get("token") != claim_token:
                raise ApiError("conflict", "Approval claim for '%s' was lost; retry." % rid, status=409)
            target["_journal"] = copy.deepcopy(journal)
            doc["requests"] = items
            return doc

        ctx.store.mutate(CAP_REQUESTS_DOC, save_journal)
        journal_persisted = True

        # Phase 2c: apply the raised cap through the existing `caps.put_user_cap` path with optimistic guard so a
        # concurrent admin edit or deletion of `user_caps.rules[email]` fails with 409 instead of being overwritten.
        sub = ctx.child(path_params={"email": email}, body=put_body)
        expected_ua = orig_raw_for_cas.get("updated_at") if isinstance(orig_raw_for_cas, dict) else None
        expected_fp = _rule_fingerprint(orig_raw_for_cas)
        put_res = caps_svc.put_user_cap(sub, expected_updated_at=expected_ua, expected_fingerprint=expected_fp)
        ctx.absorb(sub)
        cap_written = True

        after_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
        written_raw = copy.deepcopy(dict_field(after_doc, "rules", doc_name=caps_svc.USER_CAPS_DOC).get(email))
        written_fp = _rule_fingerprint(written_raw)

        # Phase 3: finalize request status to "approved" and store restore metadata.
        final_holder: dict = {}

        def finalize(doc):
            final_holder.clear()
            items = [r for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
            target = next((r for r in items if r.get("id") == rid), None)
            if target is None:
                raise ApiError("conflict", "Approval claim for '%s' was lost; retry." % rid, status=409)
            if (target.get("status") == "approved"
                    and target.get("decision_fingerprint") == dfp
                    and target.get("decided_by") == caller_id
                    and (idem is None or _same_decision_idem(target, caller_id, idem))):
                # Already rolled forward (e.g. by recover_stale_journals after a >120s slow reconcile): return
                # cleanly without reverting `user_caps` or re-emitting audit/webhooks.
                final_holder.update(rec=copy.deepcopy(target), already_finalized=True)
                raise _SkipCapReqWrite()
            if not isinstance(target.get("_claim"), dict) or target["_claim"].get("token") != claim_token:
                raise ApiError("conflict", "Approval claim for '%s' was lost; retry." % rid, status=409)
            _apply_approved_fields(
                target,
                approved=eff_approved,
                duration=eff_duration,
                decided_at=now_s,
                decided_by=ctx.caller.id,
                note=note,
                restore_at=restore_at,
                idem=idem,
                dfp=dfp,
                restore_target_raw=restore_target_raw,
                written_raw=written_raw,
                written_fp=written_fp,
            )
            _supersede_earlier_pending(items, email, rid, superseded_id, now_s)
            doc["requests"] = _trim_requests(items, MAX_REQUESTS)
            final_holder.update(rec=copy.deepcopy(target), already_finalized=False)
            return doc

        try:
            ctx.store.mutate(CAP_REQUESTS_DOC, finalize)
        except _SkipCapReqWrite:
            pass
    except Exception:
        # Re-read `cap_requests` fresh: NEVER revert `user_caps` if `rid` is already `status == "approved"`
        # (e.g. rolled forward by `recover_stale_journals` or response-path failure after GCS commit).
        already_approved = False
        try:
            fresh_cdoc, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
            fresh_target = next(
                (r for r in list_field(fresh_cdoc, "requests", doc_name=CAP_REQUESTS_DOC)
                 if isinstance(r, dict) and r.get("id") == rid),
                None,
            )
            if fresh_target is not None and fresh_target.get("status") == "approved":
                already_approved = True
        except Exception:  # pylint: disable=broad-except
            already_approved = True
        if not already_approved:
            reverted = True
            if cap_written and written_fp:
                reverted = _revert_user_rule(ctx, email, written_fp, previous_raw)
            elif journal_persisted and journal is not None:
                # `put_user_cap` may have failed AFTER mutating `USER_CAPS_DOC` (e.g. during reconcile or audit).
                # Verify against fresh `USER_CAPS_DOC`: revert if the write landed, and only release claim+journal
                # when either the write did not land or the revert succeeded (otherwise keep journal for recovery).
                try:
                    cur_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
                    cur_raw = dict_field(cur_doc, "rules", doc_name=caps_svc.USER_CAPS_DOC).get(email)
                    if _rule_matches_journal(cur_raw, journal):
                        reverted = _revert_user_rule(ctx, email, _rule_fingerprint(cur_raw), previous_raw)
                except Exception:  # pylint: disable=broad-except
                    reverted = False
            if reverted:
                _release_claim(ctx, rid, claim_token)
        raise

    final_rec = final_holder["rec"]
    if not final_holder.get("already_finalized"):
        _emit_approved_events(ctx, final_rec)
    return dict(_public(final_rec), rule=put_res.get("rule"), enforcement=put_res.get("enforcement"))


def _decide_terminal(ctx, target_status: str) -> dict:
    rid = _validate_request_id(ctx.path_params.get("request_id"))
    body = ctx.body or {}
    note = _validate_note(body.get("note"))
    idem = _validate_idem(ctx, body)
    now = utcnow()
    now_s = iso_z(now)
    caller_id = ctx.caller.id
    dfp = _decision_fingerprint(target_status, None, None, note)

    # Phase 0: check idempotency FIRST (0 writes on replay).
    if idem is not None:
        snap0, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
        snap_target = next(
            (r for r in list_field(snap0, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict) and r.get("id") == rid),
            None,
        )
        if snap_target is not None and _same_decision_idem(snap_target, caller_id, idem):
            if snap_target.get("status") == target_status and snap_target.get("decision_fingerprint") == dfp:
                return dict(_public(snap_target), idempotent_replay=True)
            raise ApiError("conflict",
                           "Idempotency-Key '%s' was already used for a different decision on '%s'." % (idem, rid),
                           status=409)

    # Deterministically recover any stale mid-approve journal on this request before rejecting/cancelling.
    recover_stale_journals(ctx, request_id=rid, now=now)

    outcome: dict = {}

    def decide(doc):
        outcome.clear()
        items = [r for r in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
        target = next((r for r in items if r.get("id") == rid), None)
        if target is None:
            raise ApiError("not_found", "Cap request '%s' not found." % rid)
        if idem is not None and _same_decision_idem(target, caller_id, idem):
            if target.get("status") == target_status and target.get("decision_fingerprint") == dfp:
                outcome.update(replay=True, rec=copy.deepcopy(target))
                raise _SkipCapReqWrite()
            raise ApiError("conflict",
                           "Idempotency-Key '%s' was already used for a different decision on '%s'." % (idem, rid),
                           status=409)
        if target.get("status") != "open":
            raise ApiError("cap_request_already_decided",
                           "Cap request '%s' is already %s." % (rid, target.get("status")), status=409)
        if _claim_active(target, now):
            raise ApiError("cap_request_already_decided",
                           "Cap request '%s' is currently being decided by another request." % rid, status=409)
        target.pop("_claim", None)
        target.pop("_journal", None)
        target["status"] = target_status
        target["decided_at"] = now_s
        target["decided_by"] = caller_id
        target["note"] = note
        target["decision_idempotency_key"] = idem
        target["decision_idempotency_caller"] = caller_id if idem is not None else None
        target["decision_fingerprint"] = dfp
        doc["requests"] = _trim_requests(items, MAX_REQUESTS)
        outcome.update(replay=False, rec=copy.deepcopy(target))
        return doc

    try:
        ctx.store.mutate(CAP_REQUESTS_DOC, decide)
    except _SkipCapReqWrite:
        pass
    rec = outcome["rec"]
    if outcome.get("replay"):
        return dict(_public(rec), idempotent_replay=True)

    audit.write_audit(ctx, "cap_request.%s" % target_status, target=rec["email"],
                      details={"id": rid, "note": note})
    webhooks.dispatch_event(ctx, "cap_request.decided", {
        "id": rid,
        "email": rec["email"],
        "status": target_status,
        "requested": rec["requested"],
        "approved": None,
        "duration": rec["duration"],
        "restore_at": None,
        "note": note,
        "decided_by": rec["decided_by"],
        "decided_at": rec["decided_at"],
    })
    return _public(rec)


def reject_request(ctx) -> dict:
    """POST /v1/cap-requests/{request_id}/reject {note?}"""
    return _decide_terminal(ctx, "rejected")


def cancel_request(ctx) -> dict:
    """POST /v1/cap-requests/{request_id}/cancel {note?}"""
    return _decide_terminal(ctx, "cancelled")


# ---------------------------------------------------------------------------
# Period-end restoration (called from caps.prepare_cycle)
# ---------------------------------------------------------------------------

def pending_previous_rule_restores(ctx) -> list[str]:
    """Emails with an active `period_end` cap request (or in-flight approve journal) that must restore a saved
    previous user rule (rollback check)."""
    doc, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
    out = set()
    for rec in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC):
        if not isinstance(rec, dict) or not rec.get("email"):
            continue
        if (rec.get("status") == "approved" and rec.get("duration") == "period_end"
                and rec.get("restore_status") == "pending" and rec.get("_previous_rule") is not None):
            out.add(rec["email"])
        elif rec.get("status") == "open" and isinstance(rec.get("_journal"), dict):
            j = rec["_journal"]
            if j.get("duration") == "period_end" and j.get("restore_target_rule") is not None:
                out.add(rec["email"])
    return sorted(out)


def _desired_restored_rule(prev_rule: dict | None, now: dt.datetime) -> dict | None:
    if prev_rule is None:
        return None
    decoded_prev = limits.decode_rule(prev_rule)
    if isinstance(decoded_prev, dict) and caps_svc._rule_expired(decoded_prev, now):  # pylint: disable=protected-access
        return None
    return prev_rule


def _already_restored(cur: dict | None, desired: dict | None, *, restore_in_progress: bool) -> bool:
    """True when `user_caps.rules[email]` already holds the restored rule after a prior crash before `mark_done`."""
    if desired is not None:
        return (isinstance(cur, dict) and cur.get("updated_at") == desired.get("updated_at")
                and _rule_fingerprint(cur) == _rule_fingerprint(desired))
    return bool(restore_in_progress and cur is None)


def restore_expired(ctx, now: dt.datetime | None = None, *, email: str | None = None) -> dict:
    """Restores previous user rules for approved `period_end` cap requests whose `restore_at` has passed.

    Never overwrites a user's rule if an administrator modified or deleted it since the cap request was approved.
    Crash-safe: records `_restore_in_progress` before modifying `user_caps`, so dying between the `user_caps` write
    and `mark_done` still reports `restored` (not `skipped_admin_modified`) on recovery.
    Batches all due rule updates into a single `user_caps` mutation. When `email` is provided, scopes to that user.
    Idempotent; safe to run in every enforcement cycle and in `policy_preview` simulations."""
    now = now or utcnow()
    doc, _ = ctx.store.load(CAP_REQUESTS_DOC, fresh=True)
    due: list[dict] = []
    for rec in list_field(doc, "requests", doc_name=CAP_REQUESTS_DOC):
        if not isinstance(rec, dict):
            continue
        if email is not None and rec.get("email") != email:
            continue
        if (rec.get("status") == "approved" and rec.get("duration") == "period_end"
                and rec.get("restore_status") == "pending"):
            at = timeutil.parse_rfc3339(rec.get("restore_at"))
            if at is not None and now >= at:
                due.append(copy.deepcopy(rec))
    if not due:
        return {"restored": 0, "skipped": 0}

    # Pre-check which due records still match the temporary rule so we only journal `_restore_in_progress` for
    # records we are actually about to restore (leaving prior admin deletions distinguishable as skipped_admin_modified).
    pre_caps, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
    pre_rules = dict_field(pre_caps, "rules", doc_name=caps_svc.USER_CAPS_DOC)
    starting_ids: set[str] = set()
    for rec in due:
        if rec.get("_restore_in_progress"):
            continue
        cur = pre_rules.get(rec["email"])
        if (isinstance(cur, dict) and cur.get("updated_at") == rec.get("_applied_rule_updated_at")
                and _rule_fingerprint(cur) == rec.get("_applied_rule_fingerprint")):
            starting_ids.add(rec["id"])
    if starting_ids:
        def mark_started(cdoc):
            items = [r for r in list_field(cdoc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
            for r in items:
                if r.get("id") in starting_ids and r.get("restore_status") == "pending":
                    r["_restore_in_progress"] = True
            cdoc["requests"] = items
            return cdoc

        ctx.store.mutate(CAP_REQUESTS_DOC, mark_started)
        for rec in due:
            if rec["id"] in starting_ids:
                rec["_restore_in_progress"] = True

    outcomes: dict[str, str] = {}
    batch_state: dict = {"changed": False}
    due_meta: dict[str, tuple[str, bool, str | None]] = {
        rec["id"]: (rec["email"], rec.get("_previous_rule") is not None, rec.get("restore_at")) for rec in due
    }

    def apply_all_restores(udoc):
        outcomes.clear()
        batch_state["changed"] = False
        rules = dict(dict_field(udoc, "rules", doc_name=caps_svc.USER_CAPS_DOC))
        any_wrote = False
        for rec in due:
            rid = rec["id"]
            em = rec["email"]
            expected_ts = rec.get("_applied_rule_updated_at")
            expected_fp = rec.get("_applied_rule_fingerprint")
            desired = _desired_restored_rule(rec.get("_previous_rule"), now)
            in_prog = bool(rec.get("_restore_in_progress"))
            cur = rules.get(em)
            untouched = (isinstance(cur, dict) and cur.get("updated_at") == expected_ts
                         and _rule_fingerprint(cur) == expected_fp)
            if untouched:
                if desired is None:
                    rules.pop(em, None)
                else:
                    rules[em] = copy.deepcopy(desired)
                outcomes[rid] = "restored"
                any_wrote = True
            elif _already_restored(cur, desired, restore_in_progress=in_prog):
                outcomes[rid] = "restored"
            else:
                outcomes[rid] = "skipped_admin_modified"
        if not any_wrote:
            raise _SkipCapReqWrite()
        udoc["rules"] = rules
        batch_state["changed"] = True
        return udoc

    try:
        ctx.store.mutate(caps_svc.USER_CAPS_DOC, apply_all_restores)
    except _SkipCapReqWrite:
        pass

    restored_count = sum(1 for v in outcomes.values() if v == "restored")
    skipped_count = sum(1 for v in outcomes.values() if v != "restored")
    changed_rules = bool(batch_state["changed"])
    now_s = iso_z(now)
    transitioned: list[tuple[str, str]] = []

    def mark_done(cdoc):
        transitioned.clear()
        items = [r for r in list_field(cdoc, "requests", doc_name=CAP_REQUESTS_DOC) if isinstance(r, dict)]
        for r in items:
            rid = r.get("id")
            if rid in outcomes and r.get("restore_status") == "pending":
                r["restore_status"] = outcomes[rid]
                r["restored_at"] = now_s
                r.pop("_previous_rule", None)
                r.pop("_applied_rule_updated_at", None)
                r.pop("_applied_rule_fingerprint", None)
                r.pop("_restore_in_progress", None)
                transitioned.append((rid, outcomes[rid]))
        if not transitioned:
            raise _SkipCapReqWrite()
        cdoc["requests"] = _trim_requests(items, MAX_REQUESTS)
        return cdoc

    try:
        ctx.store.mutate(CAP_REQUESTS_DOC, mark_done)
    except _SkipCapReqWrite:
        pass

    restore_events: list[tuple[str, dict]] = []
    for rid, out in transitioned:
        em, had_prev, orig_restore_at = due_meta[rid]
        if out == "restored":
            audit.write_audit(ctx, "cap_request.restored", target=em,
                              details={"id": rid, "had_previous_rule": had_prev})
        else:
            audit.write_audit(ctx, "cap_request.restore_skipped", target=em,
                              details={"id": rid, "reason": "admin_modified"})
        restore_events.append(("cap_request.restored", {
            "id": rid,
            "email": em,
            "principal_type": identity.principal_type(em),
            "restore_status": out,
            "had_previous_rule": had_prev,
            "restore_at": orig_restore_at,
            "restored_at": now_s,
        }))
    if restore_events:
        webhooks.dispatch_events_batch(ctx, restore_events)
    if changed_rules:
        caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    return {"restored": restored_count, "skipped": skipped_count}
