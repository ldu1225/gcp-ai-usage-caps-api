"""Spend cap policy, per-user cap status, safety gates (G1-G7), auto/manual enforcement, and Block/Unblock.

Multi-project model (one hub governs every managed project):
- Usage is always measured per (user, project) from logs; a user may use several projects.
- `cap_scope` (policy or per-user rule): `total` = one cap across all projects (default), `per_project` = the cap
  applies separately in each project. Explicit per-project caps (`project_caps` on a user rule, `project_defaults`
  on the policy) are evaluated in addition to the total cap.
- Blocks / suspensions apply to all managed projects (default) or only to `projects: [...]`; an over-cap in one
  project only suspends that project. Enforcement is IAM Deny v2 per attachment point (services/enforcers.py).
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import logging
import math
import os
import secrets
import threading

from .. import __version__, config, identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError, now_iso, paginate_list
from ..store import StoreError, dict_field, list_field
from . import (audit, enforcers, groups as groups_svc, limits, pricing as pricing_svc, protection, sa_exposure,
               usage as usage_svc,
               webhooks)
from . import wtu as wtu_svc
from .base import iso, to_int

LOG = logging.getLogger("usage_caps_api.caps")

POLICY_DOC = "policy"
USER_CAPS_DOC = "user_caps"
RUN_V2 = "https://run.googleapis.com/v2"
_WRITE_LOCK = threading.Lock()
_UNSET = object()
MAX_EXTERNAL_CHANGE_PEOPLE = 100
MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE = 50
_CYCLE_WEBHOOK_EVENTS = frozenset((
    "cap.threshold_reached",
    "cap.exceeded",
    "group.cap_threshold_reached",
    "group.cap_exceeded",
    "usage.unmetered_requests",
))


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def effective_webhook_thresholds(policy: dict | None) -> list[int]:
    """Returns sorted threshold percentages to evaluate. Preserves explicit empty `[]` (disabled),
    defaults to `[80, 100]` when unset, and ensures `100` is always evaluated for `cap.exceeded`
    whenever at least one warning threshold is configured."""
    raw = (policy or {}).get("webhook_thresholds")
    if raw is None:
        return [80, 100]
    vals = sorted({int(t) for t in raw})
    if not vals:
        return []
    if 100 not in vals:
        vals.append(100)
        vals.sort()
    return vals


def _enforcement_ok_for_block(policy: dict, enforcement: dict | None, *, require_applied: bool = False) -> bool:
    """True when IAM block enforcement succeeded (or was queued to Enforcer Job); False on notify_only or IAM error."""
    if (policy.get("enforcement_backend") or "iam_deny") == "notify_only":
        return False
    if not isinstance(enforcement, dict):
        return False
    if enforcement.get("simulated") or enforcement.get("error"):
        return False
    if enforcement.get("violations"):
        return False
    if enforcement.get("mode") == "enforcer_job":
        return bool(enforcement.get("applied", True))
    items = enforcement.get("items") or []
    if any(isinstance(it, dict) and it.get("status") == "failed" for it in items):
        return False
    if require_applied:
        return bool(enforcement.get("applied"))
    return True


def _enforcement_ok_for_lift(policy: dict, enforcement: dict | None) -> bool:
    """True when an explicit lift succeeded (or was queued to Enforcer Job) without IAM errors."""
    if not isinstance(enforcement, dict):
        return False
    if enforcement.get("simulated") or enforcement.get("error"):
        return False
    if enforcement.get("violations"):
        return False
    if enforcement.get("mode") == "enforcer_job":
        return bool(enforcement.get("applied", True))
    items = enforcement.get("items") or []
    if any(isinstance(it, dict) and it.get("status") == "failed" for it in items):
        return False
    if (policy.get("enforcement_backend") or "iam_deny") == "notify_only":
        return bool(enforcement.get("applied"))
    return True


def _remaining_blocks_summary(ctx, email: str, policy: dict) -> tuple[list[str], list[str] | None, list[str]]:
    """Returns `(remaining_services, remaining_projects, remaining_group_blocks)` for `email` after a lift."""
    now = utcnow()
    def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
    expanded = _load_user_caps_state(ctx, policy=policy)
    blk = effective_block_record((expanded.get("blocks") or {}).get(email), now)
    rule = (expanded.get("rules") or {}).get(email)
    rule_blk = rule if (isinstance(rule, dict) and rule.get("type") == "block" and not _rule_expired(rule, now)) else None
    susp = (expanded.get("suspensions") or {}).get(email)
    susp_act = susp if (isinstance(susp, dict) and not _suspension_ended(susp, now)) else None
    rem_recs = [r for r in (blk, rule_blk, susp_act) if isinstance(r, dict)]
    rem_svcs: list[str] = []
    rem_projs: list[str] | None = None
    if rem_recs:
        svcs_all: set[str] = set()
        projs_all: set[str] = set()
        any_global = False
        for r in rem_recs:
            svcs_all |= _record_services_set(r, def_svcs)
            if r.get("projects") is None:
                any_global = True
            else:
                projs_all.update(r.get("projects") or ())
        rem_svcs = [s for s in config.VALID_SERVICES if s in svcs_all]
        rem_projs = None if any_global else sorted(projs_all)
    group_left: list[str] = []
    for src in (blk, rule_blk):
        if isinstance(src, dict):
            for g in limits.source_groups(src.get("source")):
                if g not in group_left:
                    group_left.append(g)
    return rem_svcs, rem_projs, group_left


def effective_policy(ctx) -> dict:
    """Global cap policy = config defaults merged with persisted overrides in policy.json."""
    base = copy.deepcopy(ctx.config.get("caps") or {})
    doc, _ = ctx.store.load(POLICY_DOC)
    overrides = doc.get("policy") if isinstance(doc.get("policy"), dict) else {}
    for k, v in overrides.items():
        if v is not None:
            base[k] = copy.deepcopy(v)
    return base


SERVICE_ACCOUNT_CAPS = ("explicit_only", "inherit")
GROUP_RESOLUTIONS = config.GROUP_RESOLUTIONS


def service_account_caps(policy: dict | None) -> str:
    """`explicit_only` (default, also when nothing is stored): default caps only alert on service accounts."""
    val = (policy or {}).get("service_account_caps")
    return val if val in SERVICE_ACCOUNT_CAPS else "explicit_only"


def group_resolution(policy: dict | None) -> str:
    """`priority` (default, byte-identical to pre-1.9.1) | `strictest` (lowest positive value across groups)."""
    val = (policy or {}).get("group_resolution")
    return val if val in GROUP_RESOLUTIONS else "priority"


def user_warning_thresholds(ctx, policy: dict | None = None) -> list[int]:
    """Effective user warning thresholds for GET /v1/users/{email}/quota-status (policy override or config default)."""
    raw = (policy or {}).get("user_warning_thresholds")
    if isinstance(raw, list) and raw:
        return [int(x) for x in raw]
    return list(wtu_svc.settings(ctx.config)["user_warning_thresholds"])


def policy_revision(ctx, *, fresh: bool = False) -> str:
    """Identifies the stored policy overrides. Changes with every effective PUT /v1/caps/policy."""
    doc, _ = ctx.store.load(POLICY_DOC, fresh=True) if fresh else ctx.store.load(POLICY_DOC)
    return _revision_of(doc)


def _revision_of(doc: dict) -> str:
    raw = json.dumps((doc or {}).get("policy") or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _validate_services(raw, *, default=None, allow_empty: bool = False) -> list[str]:
    if raw is None:
        return list(default if default is not None else config.VALID_SERVICES)
    if not isinstance(raw, list):
        raise ApiError("bad_request", "Field 'services' must be a list of service names.")
    out = []
    for item in raw:
        s = config.normalize_service(item)
        if s not in config.VALID_SERVICES:
            raise ApiError("bad_request", "Invalid service '%s'. Valid services: %s."
                           % (s, ", ".join(config.VALID_SERVICES)))
        if s not in out:
            out.append(s)
    if not out and not allow_empty:
        raise ApiError("bad_request", "At least one service must be specified.")
    return out


def text_field(body: dict, *keys: str, max_len: int = 200) -> str:
    """Free-text field (note / reason / description): must be a string without control characters and at most
    `max_len` characters. Rejected instead of silently truncated / stored with NUL bytes (WS3-08)."""
    for key in keys:
        val = (body or {}).get(key)
        if val is None or val == "":
            continue
        if not isinstance(val, str):
            raise ApiError("bad_request", "Field '%s' must be a string." % key)
        if any((ord(ch) < 32 and ch not in "\t") or ord(ch) == 127 for ch in val):
            raise ApiError("bad_request", "Field '%s' must not contain control characters." % key)
        if len(val) > max_len:
            raise ApiError("bad_request", "Field '%s' must be at most %d characters (got %d)." % (key, max_len, len(val)))
        return val
    return ""


def _opt_nonneg_float(val, field: str, hi: float = 1e9) -> float | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val < 0 or val > hi:
        raise ApiError("bad_request", "Field '%s' must be a number between 0 and %g." % (field, hi))
    return float(val)


def _opt_nonneg_int(val, field: str, hi: int = 10 ** 12) -> int | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > hi:
        raise ApiError("bad_request", "Field '%s' must be an integer between 0 and %d." % (field, hi))
    return int(val)


CAP_SCOPES = ("total", "per_project")
MAX_PROJECT_CAPS = 500


def _validate_projects(ctx, raw, field: str = "projects") -> list[str] | None:
    """None (= all managed projects) or a de-duplicated list of managed project IDs."""
    if raw is None:
        return None
    if not isinstance(raw, list) or len(raw) > MAX_PROJECT_CAPS:
        raise ApiError("bad_request", "Field '%s' must be a list of project IDs (max %d)." % (field, MAX_PROJECT_CAPS))
    managed = set(ctx.all_projects)
    out = []
    for item in raw:
        pid = str(item or "").strip().lower()
        if not config.valid_project(pid):
            raise ApiError("bad_request", "Invalid project id '%s' in '%s'." % (pid, field))
        if pid not in managed:
            raise ApiError("bad_request", "Project '%s' is not a managed project of this hub." % pid)
        if pid not in out:
            out.append(pid)
    if not out:
        raise ApiError("bad_request", "Field '%s' must not be empty (omit it to target every managed project)." % field)
    return out


def _validate_on_limit(raw, field: str) -> str | None:
    if raw is None:
        return None
    if raw not in limits.ACTIONS:
        raise ApiError("bad_request", "Field '%s' must be one of: %s." % (field, ", ".join(limits.ACTIONS)))
    return raw


def _validate_service_caps(raw, field: str) -> dict:
    """{service: {cost_cap, token_cap, request_cap, on_limit}}"""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ApiError("bad_request", "Field '%s' must be an object {service: {cost_cap, token_cap, request_cap, "
                                      "on_limit}}." % field)
    out: dict = {}
    for name, lim in raw.items():
        svc = config.normalize_service(name)
        if svc not in config.VALID_SERVICES:
            raise ApiError("bad_request", "Invalid service '%s' in '%s'. Valid services: %s."
                           % (str(name)[:64], field, ", ".join(config.VALID_SERVICES)))
        if lim is None:
            continue
        if not isinstance(lim, dict):
            raise ApiError("bad_request", "Each entry of '%s' must be an object." % field)
        if svc in out:
            raise ApiError("bad_request", "Service '%s' appears twice in '%s'." % (svc, field))
        path = "%s.%s" % (field, svc)
        c, t, r = _validate_amounts(lim, path)
        if c is None and t is None and r is None:
            raise ApiError("bad_request", "%s needs at least one of cost_cap, token_cap, request_cap." % path)
        out[svc] = {"cost_cap": c, "token_cap": t, "request_cap": r}
        action = _validate_on_limit(lim.get("on_limit"), path + ".on_limit")
        if action is not None:
            out[svc]["on_limit"] = action
    return out


def _validate_amounts(lim: dict, path: str):
    prefix = path + "." if path else ""
    return (_opt_nonneg_float(lim.get("cost_cap"), prefix + "cost_cap"),
            _opt_nonneg_int(lim.get("token_cap"), prefix + "token_cap"),
            _opt_nonneg_int(lim.get("request_cap"), prefix + "request_cap", hi=10 ** 9))


def validate_limit_fields(ctx, body: dict) -> dict:
    """The part of a `type: limit` rule that user rules, group rules and shared pools have in common."""
    c, t, r = _validate_amounts(body, "")
    scope = body.get("scope")
    if scope is not None and scope not in CAP_SCOPES:
        raise ApiError("bad_request", "Field 'scope' must be 'total' or 'per_project'.")
    pcaps = _validate_project_caps(ctx, body.get("project_caps"), "project_caps", rule=True)
    scaps = _validate_service_caps(body.get("service_caps"), "service_caps")
    if c is None and t is None and r is None and not pcaps and not scaps:
        raise ApiError("bad_request", "At least one of cost_cap, token_cap, request_cap, service_caps or project_caps "
                                      "is required for type='limit'.")
    out = {"cost_cap": c, "token_cap": t, "request_cap": r, "scope": scope, "project_caps": pcaps}
    if scaps:
        out["service_caps"] = scaps
    action = _validate_on_limit(body.get("on_limit"), "on_limit")
    if action is not None:
        out["on_limit"] = action
    if body.get("metered_services") is not None:
        out["metered_services"] = _validate_services(body["metered_services"])
    if "services" in body:
        out["services"] = _validate_services(body["services"])
    return out


def _validate_project_caps(ctx, raw, field: str, *, rule: bool = False) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict) or len(raw) > MAX_PROJECT_CAPS:
        raise ApiError("bad_request", "Field '%s' must be an object {project_id: {cost_cap, token_cap, request_cap}}." % field)
    managed = set(ctx.all_projects)
    out = {}
    for pid, lim in raw.items():
        pid = str(pid or "").strip().lower()
        if not config.valid_project(pid) or pid not in managed:
            raise ApiError("bad_request", "Project '%s' in '%s' is not a managed project of this hub." % (pid, field))
        if lim is None:
            continue
        if not isinstance(lim, dict):
            raise ApiError("bad_request", "Each entry of '%s' must be an object." % field)
        path = "%s.%s" % (field, pid)
        c, t, r = _validate_amounts(lim, path)
        scaps = _validate_service_caps(lim.get("service_caps"), path + ".service_caps") if rule else {}
        if c is None and t is None and r is None and not scaps:
            raise ApiError("bad_request", "%s needs at least one of cost_cap, token_cap, request_cap%s."
                           % (path, ", service_caps" if rule else ""))
        out[pid] = {"cost_cap": c, "token_cap": t, "request_cap": r}
        action = _validate_on_limit(lim.get("on_limit"), path + ".on_limit") if rule else None
        if action is not None:
            out[pid]["on_limit"] = action
        if scaps:
            out[pid]["service_caps"] = scaps
    return out


def _applies(projects: list[str] | None, project: str) -> bool:
    return projects is None or project in projects


POLICY_PERIODS = timeutil.PERIODS + (wtu_svc.PERIOD,)
WTU_EDITIONS = ("auto",) + wtu_svc.EDITIONS


def _effective_workspace_tz(ctx, policy: dict | None = None) -> str:
    raw_wtz = (policy or {}).get("workspace_timezone")
    pol_wtz = raw_wtz.strip() if isinstance(raw_wtz, str) else ""
    if pol_wtz and config.valid_timezone(pol_wtz):
        return pol_wtz
    return ctx.tz_name


def _period_info(ctx, policy: dict, now: dt.datetime | None = None) -> dict:
    tz = policy.get("reset_timezone") or _effective_workspace_tz(ctx, policy)
    period = policy.get("period") or "monthly"
    if period == wtu_svc.PERIOD:
        # Caps reset together with the Gemini Enterprise WTU pool (window_start_time + 7 d) of the anchor project;
        # falls back to the calendar week (reset_weekday / reset_time) while no pool clock is known.
        return wtu_svc.cycle_window(ctx, policy, now, fallback=lambda: timeutil.period_window(
            period="weekly", window="calendar", now=now or utcnow(), tz=tz,
            weekday=int(policy.get("reset_weekday") or 0), at=str(policy.get("reset_time") or "00:00")))
    return timeutil.period_window(
        period=period,
        window=policy.get("window") or "calendar",
        now=now or utcnow(),
        tz=tz,
        weekday=int(policy.get("reset_weekday") or 0),
        at=str(policy.get("reset_time") or "00:00"),
        day=int(policy.get("reset_day") or 1),
        cycle_days=int(policy.get("cycle_days") or 30),
        cycle_start=str(policy.get("cycle_start") or ""),
    )


# ---------------------------------------------------------------------------
# GET /v1/caps/policy & PUT /v1/caps/policy
# ---------------------------------------------------------------------------

def public_policy_view(ctx, policy: dict, now: dt.datetime | None = None) -> dict:
    effective_ws_tz = _effective_workspace_tz(ctx, policy)
    win = _period_info(ctx, policy, now)
    return {
        "object": "cap_policy",
        "cost_cap": float(policy.get("cost_cap") or 0.0),
        "token_cap": int(policy.get("token_cap") or 0),
        "request_cap": int(policy.get("request_cap") or 0),
        "currency": str(policy.get("currency") or "USD").upper(),
        "period": policy.get("period") or "monthly",
        "window": policy.get("window") or "calendar",
        "workspace_timezone": effective_ws_tz,
        "reset_timezone": policy.get("reset_timezone") or effective_ws_tz,
        "reset_day": int(policy.get("reset_day") or 1),
        "reset_weekday": int(policy.get("reset_weekday") or 0),
        "reset_time": str(policy.get("reset_time") or "00:00"),
        "cycle_days": int(policy.get("cycle_days") or 30),
        "cycle_start": str(policy.get("cycle_start") or ""),
        "wtu_anchor_project": str(policy.get("wtu_anchor_project") or ""),
        "wtu_edition": str(policy.get("wtu_edition") or "auto"),
        "wtu_location": str(policy.get("wtu_location") or ""),
        "enforcement_mode": policy.get("enforcement_mode") or "manual",
        "enforcement_backend": policy.get("enforcement_backend") or "iam_deny",
        "default_block_services": list(policy.get("default_block_services") or config.VALID_SERVICES),
        "webhook_thresholds": list([80, 100] if policy.get("webhook_thresholds") is None
                                   else policy.get("webhook_thresholds")),
        "user_warning_thresholds": user_warning_thresholds(ctx, policy),
        "group_resolution": group_resolution(policy),
        "change_budget_min": int(policy.get("change_budget_min") or 10),
        "change_budget_ratio": float(0.2 if policy.get("change_budget_ratio") is None else policy["change_budget_ratio"]),
        "surge_guard_min": int(policy.get("surge_guard_min") or 10),
        "surge_guard_ratio": float(0.5 if policy.get("surge_guard_ratio") is None else policy["surge_guard_ratio"]),
        "service_account_caps": service_account_caps(policy),
        "block_batch_prediction": policy.get("block_batch_prediction") is True,
        "batch_prediction_block": enforcers.batch_state(ctx),
        "policy_revision": policy_revision(ctx),
        # An explicit `on_limit: block` on a rule blocks in manual mode as well; these rules keep doing so.
        "explicit_block_rules": _explicit_block_rules(ctx),
        "cap_scope": policy.get("cap_scope") or "total",
        "project_defaults": dict(policy.get("project_defaults") or {}),
        "metered_surfaces": list(policy.get("metered_surfaces") or config.VALID_SERVICES),
        "exclude_included_quota": bool(policy.get("exclude_included_quota", False)),
        "antigravity_included_quota_values": list(usage_svc.agy_included_quota_values_from_policy(policy)),
        "current_window": {
            "start": win["start_iso"],
            "end": win["period_end_iso"],
            "next_reset": win["next_reset_iso"],
            "source": win.get("source") or "calendar",
            "anchor_project": win.get("anchor_project"),
            "anchor_edition": win.get("anchor_edition"),
            "timezone": win.get("timezone") or policy.get("reset_timezone") or effective_ws_tz,
        },
        # Worst case from "over cap" to "actually denied" for the UI ("실제 차단까지 최대 약 N분"): one scheduler interval
        # (the installer schedules the Enforcer Job every 5 minutes; the Pub/Sub real-time path is usually faster)
        # plus IAM Deny v2 propagation. Explicit unblocks apply immediately and only need the propagation time.
        "enforcement_latency_hint_seconds": _latency_hint(ctx)["max_block_seconds"],
        "enforcement_latency": _latency_hint(ctx),
        "enforcement_capacity": _capacity_hint(ctx),
    }


def _dict_field(doc, key: str) -> dict:
    raw = doc.get(key) if isinstance(doc, dict) else None
    return raw if isinstance(raw, dict) else {}


def _explicit_block_rules(ctx) -> dict:
    """Rules with an explicit `on_limit: block`. They block in manual mode too."""
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    now = utcnow()
    subjects = []
    for section, prefix in (("rules", "user:"), ("group_rules", "group:")):
        for key, rec in sorted(_dict_field(doc, section).items()):
            rule = limits.decode_rule(rec)
            if (isinstance(rule, dict) and rule.get("type") == "limit" and not _rule_expired(rule, now)
                    and any(e.get("on_limit") == "block" for e in limits.rule_entries(rule))):
                subjects.append(prefix + key)
    return {"count": len(subjects), "subjects": subjects[:100]}


def _require_enforcer_for_policy(ctx, before: dict, after: dict) -> None:
    """While the Enforcer Job is older than this API it applies default caps to service accounts. Changes that could
    make it suspend one are refused until it has run in the matching version."""
    risky = []
    for key in ("metered_surfaces", "default_block_services"):
        if set(after.get(key) or config.VALID_SERVICES) - set(before.get(key) or config.VALID_SERVICES):
            risky.append(key)
    if service_account_caps(after) == "inherit" != service_account_caps(before):
        risky.append("service_account_caps")
    if group_resolution(after) == "strictest" != group_resolution(before):
        risky.append("group_resolution")
    if after.get("enforcement_mode") == "auto" != before.get("enforcement_mode"):
        risky.append("enforcement_mode")
    if (after.get("enforcement_backend") or "iam_deny") == "iam_deny" and before.get("enforcement_backend") == "notify_only":
        risky.append("enforcement_backend")
    if any(_cap_cmp(after.get(k), before.get(k)) < 0 for k in limits.DIMENSIONS) \
            or (after.get("project_defaults") or {}) != (before.get("project_defaults") or {}):
        risky.append("default caps")
    if risky:
        protection.require_enforcer(ctx, "This change (%s) can suspend service accounts" % ", ".join(risky))


def _capacity_hint(ctx) -> dict:
    """How many people the IAM Deny engine can deny at once (per project, with tag-conditioned overflow)."""
    try:
        from . import deny_capacity
        aps = enforcers.attachment_points(ctx)
        summary = deny_capacity.capacity_summary(ctx)
        per_point = {ap: deny_capacity.estimated_capacity(ctx, ap) for ap in aps[:25]}
        summary["capacity_per_attachment"] = per_point
        summary["min_capacity"] = min(per_point.values()) if per_point else enforcers.DENY_PRINCIPAL_LIMIT
        return summary
    except Exception:  # pylint: disable=broad-except
        LOG.exception("capacity hint failed")
        return {"per_resource_principal_limit": enforcers.DENY_PRINCIPAL_LIMIT}


ENFORCE_SCHEDULE_SECONDS = 300      # deploy.sh: Cloud Scheduler "*/5 * * * *"
IAM_PROPAGATION_SECONDS = 120       # IAM Deny v2 changes are eventually consistent (~1-2 min)
# Measured (QA): access returns 60-110 s after an unblock, up to ~280 s under concurrent writes. Status reports
# enforcement_status="restoring" for this long after a deny entry was removed (WS3-13).
UNBLOCK_PROPAGATION_MAX_SECONDS = 300


def restore_propagation_hint(started: dt.datetime | None = None, *, state: str = "propagating") -> dict:
    """Honest timing of a lift: IAM Deny removal is eventually consistent, access returns within minutes."""
    start = started or utcnow()
    return {
        "state": state,
        "started_at": iso(start) if state == "propagating" else None,
        "expected_effective_by": iso(start + dt.timedelta(seconds=IAM_PROPAGATION_SECONDS)),
        "max_effective_by": iso(start + dt.timedelta(seconds=UNBLOCK_PROPAGATION_MAX_SECONDS)),
        "note": ("IAM Deny removal is eventually consistent: access usually returns within ~%d s, at most ~%d s. "
                 "Requests may still be denied (403) until then." % (IAM_PROPAGATION_SECONDS,
                                                                     UNBLOCK_PROPAGATION_MAX_SECONDS)),
    }


def _latency_hint(ctx) -> dict:
    caps_cfg = ctx.config.get("caps") or {}
    try:
        interval = int(caps_cfg.get("enforce_schedule_seconds") or ENFORCE_SCHEDULE_SECONDS)
    except (TypeError, ValueError):
        interval = ENFORCE_SCHEDULE_SECONDS
    realtime = bool((ctx.config.get("hub") or {}).get("usage_events_topic"))
    return {
        "max_block_seconds": interval + IAM_PROPAGATION_SECONDS,
        "scheduler_interval_seconds": interval,
        "iam_propagation_seconds": IAM_PROPAGATION_SECONDS,
        "realtime_events": realtime,
        "typical_block_seconds": (60 + IAM_PROPAGATION_SECONDS) if realtime else interval // 2 + IAM_PROPAGATION_SECONDS,
        "unblock_seconds": IAM_PROPAGATION_SECONDS,
        "max_unblock_seconds": UNBLOCK_PROPAGATION_MAX_SECONDS,
    }


def get_policy(ctx) -> dict:
    ctx.store.clear_cache(POLICY_DOC)       # `policy_revision` must describe what is stored, not a cached copy
    return public_policy_view(ctx, effective_policy(ctx))


def parse_policy_updates(ctx, body: dict) -> dict:
    """Validates a CapPolicyUpdate body. Shared by PUT /v1/caps/policy and the preview."""
    updates: dict = {}
    if "service_account_caps" in body:
        if body["service_account_caps"] not in SERVICE_ACCOUNT_CAPS:
            raise ApiError("bad_request", "Field 'service_account_caps' must be 'explicit_only' or 'inherit'.")
        updates["service_account_caps"] = body["service_account_caps"]
    if "group_resolution" in body:
        if body["group_resolution"] not in GROUP_RESOLUTIONS:
            raise ApiError("bad_request", "Field 'group_resolution' must be 'priority' or 'strictest'.")
        updates["group_resolution"] = body["group_resolution"]
    if "user_warning_thresholds" in body:
        raw_uwt = body["user_warning_thresholds"]
        if raw_uwt is None or raw_uwt == []:
            updates["user_warning_thresholds"] = None
        else:
            if not isinstance(raw_uwt, list) or len(raw_uwt) > 5:
                raise ApiError("bad_request",
                               "Field 'user_warning_thresholds' must be a list of 1 to 5 integers (1-100), or null/[].")
            clean_uwt = []
            for x in raw_uwt:
                if isinstance(x, bool) or not isinstance(x, int) or not (1 <= x <= 100):
                    raise ApiError("bad_request",
                                   "All user_warning_thresholds must be integers between 1 and 100.")
                if x not in clean_uwt:
                    clean_uwt.append(x)
            clean_uwt.sort()
            updates["user_warning_thresholds"] = clean_uwt
    if "block_batch_prediction" in body:
        if not isinstance(body["block_batch_prediction"], bool):
            raise ApiError("bad_request", "Field 'block_batch_prediction' must be a boolean.")
        updates["block_batch_prediction"] = body["block_batch_prediction"]
    if "cost_cap" in body:
        updates["cost_cap"] = _opt_nonneg_float(body["cost_cap"], "cost_cap")
    if "token_cap" in body:
        updates["token_cap"] = _opt_nonneg_int(body["token_cap"], "token_cap")
    if "request_cap" in body:
        updates["request_cap"] = _opt_nonneg_int(body["request_cap"], "request_cap", hi=10 ** 9)
    if "currency" in body:
        cur = str(body["currency"] or "").strip().upper()
        if not config.CURRENCY_RE.match(cur):
            raise ApiError("bad_request", "Field 'currency' must be a 3-letter ISO currency code.")
        updates["currency"] = cur
    if "period" in body:
        if body["period"] not in POLICY_PERIODS:
            raise ApiError("bad_request", "Field 'period' must be one of: %s." % ", ".join(POLICY_PERIODS))
        updates["period"] = body["period"]
    if "wtu_anchor_project" in body:
        ap = str(body["wtu_anchor_project"] or "").strip().lower()
        if ap and ap not in ctx.all_projects:
            raise ApiError("bad_request", "Field 'wtu_anchor_project' must be a managed project of this hub.")
        updates["wtu_anchor_project"] = ap
    if "wtu_edition" in body:
        ed = str(body["wtu_edition"] or "auto").strip().lower()
        if ed not in WTU_EDITIONS:
            raise ApiError("bad_request", "Field 'wtu_edition' must be one of: %s." % ", ".join(WTU_EDITIONS))
        updates["wtu_edition"] = ed
    if "wtu_location" in body:
        loc = str(body["wtu_location"] or "").strip().lower()
        if loc and not config.LOCATION_RE.match(loc):
            raise ApiError("bad_request", "Field 'wtu_location' must be a valid location (e.g. global, us, eu).")
        updates["wtu_location"] = loc
    if "window" in body:
        if body["window"] not in timeutil.WINDOWS:
            raise ApiError("bad_request", "Field 'window' must be 'calendar' or 'rolling'.")
        updates["window"] = body["window"]
    if "workspace_timezone" in body:
        raw_wtz = body["workspace_timezone"]
        if raw_wtz is None:
            wtz = ""
        elif not isinstance(raw_wtz, str):
            raise ApiError("bad_request", "Field 'workspace_timezone' must be a valid IANA timezone.")
        else:
            wtz = raw_wtz.strip()
        if wtz and not config.valid_timezone(wtz):
            raise ApiError("bad_request", "Field 'workspace_timezone' must be a valid IANA timezone.")
        updates["workspace_timezone"] = wtz
    if "reset_timezone" in body:
        tz = str(body["reset_timezone"] or "").strip()
        if tz and not timeutil.valid_timezone(tz):
            raise ApiError("bad_request", "Field 'reset_timezone' must be a valid IANA timezone.")
        updates["reset_timezone"] = tz
    if "reset_day" in body:
        rd = _opt_nonneg_int(body["reset_day"], "reset_day", hi=31)
        if rd is None or rd < 1:
            raise ApiError("bad_request", "Field 'reset_day' must be between 1 and 31.")
        updates["reset_day"] = rd
    if "reset_weekday" in body:
        rw = _opt_nonneg_int(body["reset_weekday"], "reset_weekday", hi=6)
        updates["reset_weekday"] = rw
    if "reset_time" in body:
        rt = str(body["reset_time"] or "").strip()
        if not timeutil.RESET_TIME_RE.match(rt):
            raise ApiError("bad_request", "Field 'reset_time' must be HH:MM (00:00-23:59).")
        updates["reset_time"] = rt
    if "cycle_days" in body:
        cd = _opt_nonneg_int(body["cycle_days"], "cycle_days", hi=92)
        if cd is None or cd < 1:
            raise ApiError("bad_request", "Field 'cycle_days' must be between 1 and 92.")
        updates["cycle_days"] = cd
    if "cycle_start" in body:
        cs = str(body["cycle_start"] or "").strip()
        if cs:
            timeutil.parse_date(cs, "cycle_start")
        updates["cycle_start"] = cs
    if "enforcement_mode" in body:
        if body["enforcement_mode"] not in config.ENFORCEMENT_MODES:
            raise ApiError("bad_request", "Field 'enforcement_mode' must be 'manual' or 'auto'.")
        updates["enforcement_mode"] = body["enforcement_mode"]
    if "enforcement_backend" in body:
        if body["enforcement_backend"] not in config.ENFORCEMENT_BACKENDS:
            raise ApiError("bad_request", "Field 'enforcement_backend' must be 'iam_deny' or 'notify_only'.")
        updates["enforcement_backend"] = body["enforcement_backend"]
    if "default_block_services" in body:
        updates["default_block_services"] = _validate_services(body["default_block_services"])
    if "webhook_thresholds" in body:
        raw_t = body["webhook_thresholds"]
        if not isinstance(raw_t, list) or len(raw_t) > 10:
            raise ApiError("bad_request", "Field 'webhook_thresholds' must be a list of up to 10 integers (1-100).")
        clean_t = []
        for x in raw_t:
            if isinstance(x, bool) or not isinstance(x, int) or not (1 <= x <= 100):
                raise ApiError("bad_request", "All webhook_thresholds must be integers between 1 and 100.")
            if x not in clean_t:
                clean_t.append(x)
        clean_t.sort()
        updates["webhook_thresholds"] = clean_t
    if "change_budget_min" in body:
        cbm = _opt_nonneg_int(body["change_budget_min"], "change_budget_min", hi=10000)
        if cbm is None or cbm < 1:
            raise ApiError("bad_request", "Field 'change_budget_min' must be >= 1.")
        updates["change_budget_min"] = cbm
    if "change_budget_ratio" in body:
        cbr = _opt_nonneg_float(body["change_budget_ratio"], "change_budget_ratio", hi=1.0)
        updates["change_budget_ratio"] = cbr
    if "surge_guard_min" in body:
        sgm = _opt_nonneg_int(body["surge_guard_min"], "surge_guard_min", hi=10000)
        if sgm is None or sgm < 1:
            raise ApiError("bad_request", "Field 'surge_guard_min' must be >= 1.")
        updates["surge_guard_min"] = sgm
    if "surge_guard_ratio" in body:
        sgr = _opt_nonneg_float(body["surge_guard_ratio"], "surge_guard_ratio", hi=1.0)
        updates["surge_guard_ratio"] = sgr
    if "cap_scope" in body:
        if body["cap_scope"] not in CAP_SCOPES:
            raise ApiError("bad_request", "Field 'cap_scope' must be 'total' or 'per_project'.")
        updates["cap_scope"] = body["cap_scope"]
    if "project_defaults" in body:
        updates["project_defaults"] = _validate_project_caps(ctx, body["project_defaults"], "project_defaults")
    if "metered_surfaces" in body:
        updates["metered_surfaces"] = _validate_services(body["metered_surfaces"])
    if "exclude_included_quota" in body:
        if not isinstance(body["exclude_included_quota"], bool):
            raise ApiError("bad_request", "Field 'exclude_included_quota' must be a boolean.")
        updates["exclude_included_quota"] = body["exclude_included_quota"]
    if "antigravity_included_quota_values" in body:
        raw_qv = body["antigravity_included_quota_values"]
        if not isinstance(raw_qv, list) or len(raw_qv) > 20:
            raise ApiError("bad_request",
                           "Field 'antigravity_included_quota_values' must be a list of up to 20 quota markers.")
        clean_qv = []
        for item in raw_qv:
            if not isinstance(item, str) or not usage_svc._QUOTA_VALUE_RE.match(item.strip().upper()):  # pylint: disable=protected-access
                raise ApiError("bad_request",
                               "Invalid quota marker '%s' in 'antigravity_included_quota_values'." % str(item)[:64])
            val = item.strip().upper()
            if val not in clean_qv:
                clean_qv.append(val)
        updates["antigravity_included_quota_values"] = clean_qv

    return updates


def save_policy_updates(ctx, updates: dict, *, if_revision: str | None = None) -> None:
    services_now = set(effective_policy(ctx).get("default_block_services") or config.VALID_SERVICES)

    def save(doc):
        if if_revision is not None and _revision_of(doc) != if_revision:
            raise ApiError("policy_revision_mismatch", "The policy changed since it was read (revision %s, expected "
                                                       "%s). Read it again and repeat the change."
                           % (_revision_of(doc), if_revision))
        pol = dict(dict_field(doc, "policy", doc_name=POLICY_DOC))
        for k, v in updates.items():
            if k == "user_warning_thresholds" and v is None:
                pol.pop(k, None)
            else:
                pol[k] = v
        if "default_block_services" in updates and set(updates["default_block_services"]) != services_now:
            pol[BLOCK_SERVICES_CHANGED_KEY] = now_iso()     # from now on suspensions follow the list
        doc["policy"] = pol
        doc["updated_at"] = now_iso()
        doc["updated_by"] = ctx.caller.id
        return pol

    ctx.store.mutate(POLICY_DOC, save)
    _invalidate_caps_caches(ctx)


def tightens(before: dict, after: dict) -> bool:
    """True unless every difference can only relax limits. 0 means unlimited; a change of period, reset, time zone,
    currency or metering is never assumed to be harmless."""
    for key in limits.DIMENSIONS:
        if _cap_cmp(after.get(key), before.get(key)) < 0:
            return True
    if (after.get("enforcement_mode"), before.get("enforcement_mode")) == ("auto", "manual"):
        return True
    if (after.get("enforcement_backend") or "iam_deny") == "iam_deny" and before.get("enforcement_backend") == "notify_only":
        return True
    if set(after.get("default_block_services") or ()) - set(before.get("default_block_services") or ()):
        return True
    if group_resolution(after) == "strictest" and group_resolution(before) != "strictest":
        return True
    return any(after.get(k) != before.get(k) for k in (_RELAX_FIELDS | {"currency"}) - _SIMPLE_FIELDS)


def batch_affected_service_accounts(ctx) -> list[str]:
    """Service accounts denied on Gemini Platform now, or named by a rule that can deny them there."""
    out = set()
    payload, internal = compute_caps_status(ctx)
    for row in payload["users"]:
        if row["principal_type"] == identity.SERVICE_ACCOUNT and not row["protected"] and (
                enforcers.BATCH_SERVICE in (row.get("blocked_services") or ())
                or any(enforcers.BATCH_SERVICE in v for v in (row.get("blocked_projects") or {}).values())):
            out.add(row["email"])
    prot = protection.of_state(internal["state"])
    default = internal["policy"].get("default_block_services")
    for em, rule in (internal["state"].get("rules") or {}).items():
        if (identity.is_service_account(em) and not prot.reason(em) and limits.can_block(rule)
                and enforcers.BATCH_SERVICE in limits.rule_services(rule, default)):
            out.add(em)
    return sorted(out)


def _rewrite_for_batch(ctx) -> dict:
    """Rewrites the managed policies for the new `block_batch_prediction` value now, in one restore-only run, and checks
    the result. With an Enforcer Job the job does both."""
    try:
        res = enforce_cycle(ctx, trigger="policy.block_batch_prediction", dry_run=False, use_job_if_configured=True,
                            restore_only=True)
        if res.get("result") != "job_started":
            from . import spend_caps
            if not spend_caps.billing_budget_mode(ctx.config):
                spend_caps.enforce_project_caps(ctx, trigger="policy.block_batch_prediction")
            enforcers.verify_batch_setting(ctx, force=True)
    except GcpError as err:
        return {"applied": False, "error": err.kind}
    return dict(res, applied=bool(res.get("executed")))


def _policy_trial(sim) -> None:
    from . import policy_preview
    body = sim.body or {}
    expected = body.get("if_policy_revision")
    if expected is not None:
        if not isinstance(expected, str):
            raise ApiError("bad_request", "Field 'if_policy_revision' must be a string returned by GET /v1/caps/policy.")
        cur_rev = policy_revision(sim, fresh=True)
        if cur_rev != expected:
            raise ApiError("policy_revision_mismatch", "The policy changed since it was read (revision %s, expected "
                                                       "%s). Read it again and repeat the change."
                           % (cur_rev, expected))
    policy_preview._apply_policy(sim, body)  # pylint: disable=protected-access


@sa_exposure.asks_first(_policy_trial, freeze=False, always_check_project_caps=True)
def update_policy(ctx) -> dict:
    """PUT /v1/caps/policy"""
    from . import sa_impact
    body = ctx.body or {}
    updates = parse_policy_updates(ctx, body)
    expected = body.get("if_policy_revision")
    if expected is not None and not isinstance(expected, str):
        raise ApiError("bad_request", "Field 'if_policy_revision' must be a string returned by GET /v1/caps/policy.")
    ctx.store.clear_cache(POLICY_DOC)
    cur_doc, _ = ctx.store.load(POLICY_DOC, fresh=True)
    if expected is not None and _revision_of(cur_doc) != expected:
        raise ApiError("policy_revision_mismatch", "The policy changed since it was read (revision %s, expected "
                                                   "%s). Read it again and repeat the change."
                       % (_revision_of(cur_doc), expected))
    before = effective_policy(ctx)
    planned = dict(copy.deepcopy(before), **copy.deepcopy(updates))
    if identity.service_account_subjects():
        _require_enforcer_for_policy(ctx, before, planned)
        if service_account_caps(planned) == "inherit" and (service_account_caps(before) != "inherit"
                                                          or tightens(before, planned)):
            sa_impact.require(ctx, sa_impact.active_service_accounts(ctx), future=True,
                              what="Default caps would block service accounts (service_account_caps=inherit)")
    batch_on = planned.get("block_batch_prediction") is True
    batch_changed = batch_on != (before.get("block_batch_prediction") is True)
    if batch_changed and batch_on:
        # A Job older than 1.9.0 would take the rewritten policies for somebody else's and stop enforcing.
        protection.require_enforcer(ctx, "Blocking batch prediction adds a permission to the deny policies")
        accounts = batch_affected_service_accounts(ctx)
        if accounts:
            sa_impact.require(ctx, accounts, what="Service accounts that are or can be blocked on gemini_platform would "
                                                  "also be unable to create batch prediction jobs")
    save_policy_updates(ctx, updates, if_revision=expected)
    if identity.service_account_subjects():
        freeze_service_account_rules(ctx, policy=before)
    if batch_changed:
        enforcers.mark_batch_change(ctx, batch_on)
    after = effective_policy(ctx)
    audit_details = {"fields": sorted(updates.keys())}
    if "workspace_timezone" in updates:
        audit_details["workspace_timezone"] = _effective_workspace_tz(ctx, after)
    audit.write_audit(ctx, "caps.policy.updated", target="global", details=audit_details)
    out = public_policy_view(ctx, after)
    enforcement = None
    backend_after = after.get("enforcement_backend") or "iam_deny"
    if "enforcement_backend" in updates and backend_after != (before.get("enforcement_backend") or "iam_deny"):
        def _arm(doc):
            doc.pop(NOTIFY_ONLY_RELEASE_KEY, None)
            if backend_after == "notify_only":
                doc.pop("applied_denies", None)
            return doc
        ctx.store.mutate(USER_CAPS_DOC, _arm)
        if backend_after == "notify_only":
            # notify_only never blocks: release the entries written while the backend was iam_deny now.
            try:
                enforcement = enforce_cycle(ctx, trigger="policy.updated", dry_run=False, use_job_if_configured=True)
            except GcpError as err:
                enforcement = {"applied": False, "error": err.kind}
            if batch_changed and (enforcement or {}).get("result") != "job_started":
                enforcers.verify_batch_setting(ctx, force=True)
                out["batch_prediction_block"] = enforcers.batch_state(ctx)
        elif batch_changed:
            enforcement = _rewrite_for_batch(ctx)
            out["batch_prediction_block"] = enforcers.batch_state(ctx)
    elif batch_changed:
        enforcement = _rewrite_for_batch(ctx)
        out["batch_prediction_block"] = enforcers.batch_state(ctx)
    elif set(updates) & _RELAX_FIELDS:
        enforcement = _reconcile_after_relax(ctx, trigger="caps.policy.updated")
    if enforcement is not None:
        out["enforcement"] = enforcement
    return out


# Policy fields whose change can lift existing cap suspensions (cap raised / removed, scope or metering changed, period
# shortened): an immediate restore-only reconcile runs after the update.
_SIMPLE_FIELDS = frozenset(limits.DIMENSIONS + ("enforcement_mode", "default_block_services",
                                                "service_account_caps", "group_resolution"))
_RELAX_FIELDS = frozenset(("service_account_caps", "group_resolution", "default_block_services", "cost_cap",
                           "token_cap", "request_cap",
                           "cap_scope", "project_defaults", "metered_surfaces",
                           "exclude_included_quota", "antigravity_included_quota_values", "period", "window",
                           "workspace_timezone", "reset_timezone", "reset_day", "reset_weekday", "reset_time",
                           "cycle_days", "cycle_start", "enforcement_mode", "wtu_anchor_project", "wtu_edition",
                           "wtu_location"))


def _invalidate_caps_caches(ctx):
    if hasattr(ctx, "invalidate_tz_cache"):
        ctx.invalidate_tz_cache()
    if getattr(ctx.app, "cache", None) is not None:
        ctx.app.cache.clear("workspace_timezone")
        ctx.app.cache.clear("caps_status")
        ctx.app.cache.clear("deny_policy")
        ctx.app.cache.clear("usage")
        ctx.app.cache.clear("usage_facts_atoms")
        ctx.app.cache.clear("preview")
    try:
        from . import usage_events
        usage_events.TRACKER.drop_snapshot()
    except Exception:  # pylint: disable=broad-except
        pass


# ---------------------------------------------------------------------------
# Pure cap check & Safety Gates G1-G7
# ---------------------------------------------------------------------------

def cap_check(tokens: int, requests: int, token_cap: int, request_cap: int,
              cost: float | None = None, cost_cap: float = 0.0, *,
              cost_partial: bool = False,
              recorded_scope: dict | None = None,
              current_unpriced_models=(),
              same_period: bool = False,
              is_rolling: bool = False) -> tuple[bool | None, float | None, list[str]]:
    """Returns (over_cap, utilization_ratio, reasons). Caps of 0 are disabled.

    Delegates cost evaluation to `limits.effective_partial_cost` so users, groups, shared pools, and project caps
    apply the exact same scope- and model-aware partial-cost rule (G2E2-03/04) while keeping L2-02 missing
    pricing/FX protection intact."""
    reasons = []
    ratios = [0.0]
    cost_indeterminate = False
    if token_cap > 0:
        ratios.append(tokens / float(token_cap))
        if tokens >= token_cap:
            reasons.append("tokens")
    if request_cap > 0:
        ratios.append(requests / float(request_cap))
        if requests >= request_cap:
            reasons.append("requests")
    if cost_cap and cost_cap > 0:
        eff = limits.effective_partial_cost(
            cost,
            cost_partial=cost_partial,
            recorded=recorded_scope,
            current_unpriced_models=current_unpriced_models,
            same_period=same_period,
            is_rolling=is_rolling,
        )
        if eff is None:
            cost_indeterminate = True
        else:
            ratios.append(eff / float(cost_cap))
            if eff >= cost_cap:
                reasons.append("cost")
    if reasons:
        return True, round(max(ratios), 4), reasons
    if cost_indeterminate:
        return None, (round(max(ratios), 4) if len(ratios) > 1 else None), []
    return False, round(max(ratios), 4), []


def _rule_expired(rule: dict | None, now: dt.datetime) -> bool:
    if not rule or not rule.get("until"):
        return False
    until = timeutil.parse_rfc3339(rule.get("until"))
    return until is not None and now >= until


def effective_block_record(blk: dict | None, now: dt.datetime | None = None) -> dict | None:
    """Resolves an active block record at `now`, stripping an expired `model_overlay` while preserving
    any active underlying manual holds (or vice versa). Returns None when fully expired."""
    if not isinstance(blk, dict):
        return None
    now = now or utcnow()
    overlay = blk.get("model_overlay")
    if not isinstance(overlay, dict):
        return None if _rule_expired(blk, now) else blk
    manual_expired = _rule_expired(blk, now)
    overlay_expired = _rule_expired(overlay, now)
    if manual_expired and overlay_expired:
        return None
    man_holds = limits.from_public(blk.get("manual_holds"))
    ov_holds = limits.from_public(overlay.get("holds"))
    if overlay_expired or not ov_holds:
        if manual_expired or not man_holds:
            return None
        clean = limits.normalize(man_holds)
        out = {k: v for k, v in blk.items() if k not in ("model_overlay", "manual_holds")}
        out["holds"] = limits.to_public(clean)
        out["projects"] = limits.scope_projects(clean)
        out["services"] = [s for s in config.VALID_SERVICES if any(s in v for v in clean.values())]
        return out
    if manual_expired or not man_holds:
        clean = limits.normalize(ov_holds)
        return {
            "email": blk.get("email"),
            "services": [s for s in config.VALID_SERVICES if any(s in v for v in clean.values())],
            "projects": limits.scope_projects(clean),
            "holds": limits.to_public(clean),
            "until": overlay.get("until"),
            "reason": overlay.get("reason") or blk.get("reason") or "model policy violation",
            "source": "model_policy",
            "rule_sources": list(overlay.get("rule_sources") or ()),
            "violation_ids": list(overlay.get("violation_ids") or ()),
            "updated_at": overlay.get("updated_at") or blk.get("updated_at"),
            "updated_by": "system:model-rules",
        }
    merged = limits.merge(man_holds, ov_holds)
    out = dict(blk)
    out["holds"] = limits.to_public(merged)
    out["projects"] = limits.scope_projects(merged)
    out["services"] = [s for s in config.VALID_SERVICES if any(s in v for v in merged.values())]
    return out


def _is_narrow_block(src: dict | None, def_svcs, managed=None) -> bool:
    """True when a block record/rule does NOT cover every default block service on every managed project."""
    if not isinstance(src, dict):
        return False
    want = set(def_svcs or config.VALID_SERVICES)
    if not want:
        return False
    rh = limits.record_holds(src)
    if rh is not None:
        everywhere = set(rh.get(limits.ALL) or ())
        if everywhere >= want:
            return False
        if managed:
            if all((everywhere | set(rh.get(p) or ())) >= want for p in managed):
                return False
        return True
    projects = src.get("projects")
    svcs = set(src.get("services") or def_svcs or config.VALID_SERVICES)
    if svcs < want:
        return True
    if projects is not None:
        if managed and set(projects) >= set(managed):
            return False
        return True
    return False


def _suspension_ended(susp: dict | None, now: dt.datetime) -> bool:
    if not susp or not susp.get("until"):
        return False
    until = timeutil.parse_rfc3339(susp.get("until"))
    return until is not None and now >= until


def _deny_capacity(ctx, deny_state) -> int:
    """People the engine can deny at the tightest logical attachment point (own resource + overflow ancestors)."""
    try:
        from . import deny_capacity
        caps_ = [deny_capacity.estimated_capacity(ctx, st.attachment) for st in deny_state.attachments]
    except Exception:  # pylint: disable=broad-except
        LOG.exception("deny capacity estimate failed")
        return enforcers.DENY_PRINCIPAL_LIMIT
    return min(caps_) if caps_ else enforcers.DENY_PRINCIPAL_LIMIT


def _public_target(target: dict, *, waiting: bool = False) -> dict:
    """`denied`: what the identity is denied after this run; `suspended`: the part that comes from limits."""
    prefix = "lift_" if waiting else ""
    return {"denied": limits.to_public(target[prefix + "total"]), "suspended": limits.to_public(target[prefix + "holds"]),
            "denied_without_additions": limits.to_public(target["lift_total"]),
            "suspended_without_additions": limits.to_public(target["lift_holds"])}


def evaluate_gates_and_plan(users: list[dict], *, deny_readable: bool, telemetry_ok: bool, telemetry_records: int,
                            telemetry_truncated: bool, policy: dict, deny_meta: dict,
                            now: dt.datetime | None = None) -> tuple[list[dict], dict]:
    """Evaluates Safety Gates G1-G7 and produces the enforcement plan."""
    now = now or utcnow()
    backend = policy.get("enforcement_backend") or "iam_deny"
    mode = policy.get("enforcement_mode") or "manual"
    counted = [u for u in users if not u.get("protected")]      # protected identities can never be part of the plan
    population = len(counted)
    def _is_determinate(u: dict) -> bool:
        if u.get("status") == "unknown":
            return False
        if u.get("status") in ("blocked", "suspended") or (u.get("rule") or {}).get("type") == "allow":
            return True
        if u.get("over_cap") is None and not u.get("uncapped", False) and (u.get("on_limit") is not None or "uncapped" in u):
            return False
        return True

    determinate = sum(1 for u in counted if _is_determinate(u))
    gates: list[dict] = []

    # G1: Deny policy readability, ownership, and coverage at all attachment points
    incomplete_cov = bool(deny_meta.get("incomplete_coverage"))
    omitted_projs = int(deny_meta.get("omitted_projects") or 0)
    omitted_ids = list(deny_meta.get("omitted_project_ids") or ())
    strict_cov = bool(policy.get("strict_coverage"))
    g1_ok = True if backend == "notify_only" else bool(deny_readable)
    g1_remediation = None
    if backend == "notify_only":
        g1_status, g1_detail = "pass", "Notify-only mode: no IAM policy read or written."
    elif not g1_ok:
        g1_status, g1_detail = "fail", "Managed IAM Deny v2 policy could not be read or a foreign policy was detected."
    elif incomplete_cov and omitted_projs > 0:
        g1_status = "fail" if strict_cov else "warn"
        g1_remediation = (
            "Switch to DENY_ATTACHMENT=auto or scope with organization/folder IAM Deny roles so all managed "
            "projects are enforced, or shard into multiple hubs of <=%d projects each."
            % enforcers.MAX_PROJECT_DENY_ATTACHMENTS
        )
        g1_detail = (
            "Managed IAM Deny v2 policies read at %d attachment point(s), but %d managed project(s) are omitted "
            "(limit %d project-level attachments without org-level IAM Deny). %s"
            % (len(deny_meta.get("attachments") or []), omitted_projs,
               enforcers.MAX_PROJECT_DENY_ATTACHMENTS, g1_remediation)
        )
    else:
        g1_status = "pass"
        g1_detail = "Managed IAM Deny v2 policies read at %d attachment point(s)." % len(deny_meta.get("attachments") or [])
    g1_entry: dict = {"id": "G1_POLICY_READABLE", "status": g1_status, "detail": g1_detail}
    if backend != "notify_only" and incomplete_cov:
        g1_entry["incomplete_coverage"] = True
        g1_entry["omitted_projects"] = omitted_projs
        if omitted_ids:
            g1_entry["omitted_project_ids"] = omitted_ids[:25]
        if g1_remediation:
            g1_entry["remediation"] = g1_remediation
    gates.append(g1_entry)

    # G2: Determinate population check
    g2_ok = population == 0 or determinate > 0
    gates.append({
        "id": "G2_ANY_DETERMINATE",
        "status": "pass" if g2_ok else "fail",
        "detail": "%d of %d users have a determinate state." % (determinate, population),
    })

    # G3: Telemetry health (warns & withholds usage-based restores; period-end restores always pass)
    g3_ok = bool(telemetry_ok) and telemetry_records > 0 and not telemetry_truncated
    gates.append({
        "id": "G3_TELEMETRY_HEALTHY",
        "status": "pass" if g3_ok else "warn",
        "detail": ("%d usage log records in current window." % telemetry_records if g3_ok else
                   "Telemetry unavailable, empty, or truncated; usage-based restores are withheld (period resets still restore)."),
    })

    suspend_list, block_list, restore_list, review_list = [], [], [], []
    suspend_projects: dict[str, list[str]] = {}
    withheld_restores = False
    targets: dict[str, dict] = {}
    extend_list, narrow_list = [], []
    service_changes: dict[str, dict] = {}
    for u in users:
        email = u["email"]
        if u.get("_exact") is not None and backend == "iam_deny":
            ex = u["_exact"]
            target = ex["target"] if ex["healthy"] else ex["target_degraded"]
            if not ex["healthy"] and ex["target_degraded"]["total"] != ex["target"]["total"]:
                withheld_restores = True
            denied_now = bool(u.get("blocked_services")) or bool(u.get("blocked_projects"))
            if ex["review"]:
                review_list.append(email)
            if target["adds"]:
                if denied_now:
                    extend_list.append(email)
                if target["adds_from_limits"]:
                    suspend_list.append(email)
                    if limits.ALL not in target["total"]:
                        suspend_projects[email] = sorted(target["total"])
                else:
                    block_list.append(email)
            elif not target["total"]:
                if denied_now or target["changed"] or ex["had_record"]:
                    restore_list.append(email)
            elif target["changed"]:
                narrow_list.append(email)
            if target["total"] or denied_now or target["changed"] or ex["had_record"]:
                targets[email] = target
            continue
        rule = u.get("rule")
        mblock = u.get("manual_block")
        rtype = (rule or {}).get("type")
        denied_all = bool(u.get("blocked_services"))
        denied_projects = set((u.get("blocked_projects") or {}).keys())
        currently_denied = denied_all or bool(denied_projects)
        over = u.get("over_cap")
        over_scope = u.get("over_scope", "all" if over is True else None)
        susp = u.get("suspension")

        if mblock or rtype == "block":
            if "block_in_sync" in u:
                in_sync = bool(u["block_in_sync"])
            else:
                src_block = mblock or rule or {}
                desired_svcs = set(src_block.get("services") or policy.get("default_block_services") or config.VALID_SERVICES)
                in_sync = set(u.get("blocked_services") or ()) == desired_svcs
            if not in_sync:
                block_list.append(email)
            def_s = policy.get("default_block_services") or config.VALID_SERVICES
            narrow = (
                (isinstance(mblock, dict) and _is_narrow_block(mblock, def_s))
                or (rtype == "block" and _is_narrow_block(rule, def_s))
            )
            if narrow and over is True:
                if over_scope == "all" and not denied_all:
                    if mode == "auto":
                        suspend_list.append(email)
                    else:
                        review_list.append(email)
                elif isinstance(over_scope, list) and not denied_all:
                    miss_p = [p for p in over_scope if p not in denied_projects]
                    if miss_p:
                        if mode == "auto":
                            suspend_list.append(email)
                            suspend_projects[email] = miss_p
                        else:
                            review_list.append(email)
            continue
        if rtype == "allow":
            if currently_denied:
                restore_list.append(email)
            continue
        missing: list[str] | None = None
        if over is True and over_scope == "all" and not denied_all:
            missing = []
        elif over is True and isinstance(over_scope, list) and not denied_all:
            missing = [p for p in over_scope if p not in denied_projects]
            if not missing:
                missing = None
        if missing is None and over is True and currently_denied and susp is None and mode == "auto":
            # Denied without a record (a failed or interrupted write): record it. Without this the write path drops the
            # entry nobody accounts for, and a person over the limit had access until the run after.
            missing = [] if over_scope == "all" else list(over_scope)
        if u.get("_service_change"):
            service_changes[email] = u["_service_change"]
            (extend_list if u["_service_change"]["add"] else narrow_list).append(email)
        if missing is not None:
            if mode == "auto":
                suspend_list.append(email)
                if missing:
                    suspend_projects[email] = missing
            else:
                review_list.append(email)
                if currently_denied and susp is None:
                    restore_list.append(email)
        elif mode == "manual" and over is True and currently_denied and susp is None:
            review_list.append(email)
            restore_list.append(email)
        elif (u.get("stale_suspension") or (susp is not None and not _suspension_ended(susp, now))) \
                and not currently_denied and over is not True and backend == "iam_deny":
            # Stale suspension record: no IAM Deny entry exists at any attachment point read (the entry was removed,
            # never written - e.g. IAM rejected the principal - or lost) and the person is not over cap. Showing
            # "suspended / auto_cap" for a person who is neither denied nor over cap is wrong; the restore drops the
            # record (no IAM change needed). Still over cap -> the `missing` branch above re-applies the suspension.
            restore_list.append(email)
        elif currently_denied and over is not True:
            # No record of any kind (block, block rule, suspension) justifies the live entry (WS3-07: a rule left at a
            # project point by a race / lost record): it is not a usage-based suspension, so G3 never withholds it.
            # Rolling-window suspensions whose window aged out to zero usage (telemetry healthy, not truncated) safely
            # auto-restore so rolling mode never deadlocks at records == 0.
            rolling_aged = bool(
                over is False and telemetry_ok and not telemetry_truncated
                and _rolling_aged_out(susp, policy, now)
            )
            if (u.get("expired_block") or _suspension_ended(susp, now) or susp is None
                    or (over is False and g3_ok) or u.get("uncapped")
                    or (u.get("suspension_period_ended") and over is False)
                    or rolling_aged):
                restore_list.append(email)
            else:
                # Hold restore whenever telemetry is unhealthy (G3) OR cost evaluation is indeterminate (over is None
                # due to missing pricing/FX or partial unpriced model usage).
                withheld_restores = True

    severity = {u["email"]: float(u.get("utilization_pct") or 0.0) for u in users}

    # G7 (IAM Deny Surge Guard): holds mass automatic suspensions caused by a telemetry/pricing spike
    surge_min = max(1, int(policy.get("surge_guard_min") or 10))
    raw_surge_ratio = policy.get("surge_guard_ratio")
    surge_ratio = 0.5 if raw_surge_ratio is None else float(raw_surge_ratio)
    surge_held: list[str] = []
    g7_triggered = bool(backend == "iam_deny" and suspend_list and len(suspend_list) >= surge_min
                        and len(suspend_list) >= surge_ratio * max(1, population))
    if g7_triggered:
        review_list.extend(suspend_list)
        surge_held = list(suspend_list)
        suspend_list = []

    # G4 (Change Budget): bounds new suspensions per cycle; restores are never bounded
    budget_min = max(1, int(policy.get("change_budget_min") or 10))
    raw_budget_ratio = policy.get("change_budget_ratio")
    budget_ratio = 0.2 if raw_budget_ratio is None else float(raw_budget_ratio)
    budget = max(budget_min, int(math.ceil(budget_ratio * population)))
    planned_adds = len(block_list) + len(suspend_list)
    g4_ok = planned_adds <= budget
    deferred = []
    if not g4_ok:
        suspend_list.sort(key=lambda em: -severity.get(em, 0.0))
        keep_b = block_list[:budget]
        room = budget - len(keep_b)
        deferred = block_list[len(keep_b):] + suspend_list[room:]
        block_list, suspend_list = keep_b, suspend_list[:room]
    gates.append({
        "id": "G4_CHANGE_BUDGET",
        "status": "pass" if g4_ok else "warn",
        "detail": "%d planned blocks/suspensions within budget of %d per run." % (planned_adds, budget) if g4_ok else
                  "%d planned blocks/suspensions exceed budget %d; %d deferred to next run." % (planned_adds, budget, len(deferred)),
    })

    # G5: Non-user grant coverage (IAM Deny covers groups, domains, and inherited roles)
    gates.append({
        "id": "G5_NON_USER_GRANT_ABSENT",
        "status": "pass",
        "detail": ("IAM Deny v2 blocks access granted via groups, domains, Workforce Identity, and inherited roles."
                   if backend == "iam_deny" else "Notify-only mode: no access modified."),
    })

    # G6 (IAM Deny capacity): 2,500 principals per resource across all of its deny policies (fixed quota). The engine
    # shards policies and spills extra people to ancestors with tag-conditioned rules, so one logical attachment point
    # can deny its own resource's capacity plus every usable ancestor's (deny_capacity.estimated_capacity).
    capacity_held = []
    if backend == "iam_deny":
        raw_cap = deny_meta.get("capacity")
        cap_limit = int(raw_cap) if raw_cap is not None else enforcers.DENY_PRINCIPAL_LIMIT
        warn_at = max(1, int(cap_limit * 0.8)) if cap_limit > 0 else 0
        cur_count = int(deny_meta.get("current_principals") or 0)
        fresh_adds = [em for em in block_list + suspend_list]
        after = max(0, cur_count - len(restore_list)) + len(fresh_adds)
        if after > cap_limit and fresh_adds:
            excess = after - cap_limit
            order = sorted(suspend_list, key=lambda em: severity.get(em, 0.0)) + list(reversed(block_list))
            capacity_held = order[:min(len(fresh_adds), excess)]
            suspend_list = [em for em in suspend_list if em not in capacity_held]
            block_list = [em for em in block_list if em not in capacity_held]
            gates.append({
                "id": "G6_DENY_CAPACITY",
                "status": "warn",
                "detail": "%d suspension(s) held because the deny capacity of %d people would be exceeded."
                          % (len(capacity_held), cap_limit),
            })
        elif after >= warn_at:
            gates.append({
                "id": "G6_DENY_CAPACITY",
                "status": "warn",
                "detail": "%d denied principals (warning threshold %d, capacity %d)."
                          % (after, warn_at, cap_limit),
            })
        else:
            gates.append({
                "id": "G6_DENY_CAPACITY",
                "status": "pass",
                "detail": "%d denied principals (capacity %d)." % (after, cap_limit),
            })

    if backend == "iam_deny":
        gates.append({
            "id": "G7_SURGE_GUARD",
            "status": "warn" if g7_triggered else "pass",
            "detail": ("Surge guard held automatic suspensions (>= %d users and >= %.0f%% of population)."
                       % (surge_min, surge_ratio * 100) if g7_triggered else
                       "Surge guard passed (threshold: >= %d users and >= %.0f%%)." % (surge_min, surge_ratio * 100)),
        })

    failed = [g for g in gates if g["status"] == "fail"]
    waiting = set(deferred) | set(capacity_held) | set(surge_held)
    plan = {
        "suspend": suspend_list,
        "suspend_projects": {em: ps for em, ps in suspend_projects.items() if em in suspend_list},
        "block": block_list,
        "restore": restore_list,
        "review": review_list,
        "extend": extend_list,
        "narrow": narrow_list,
        "service_changes": service_changes,
        "targets": {em: _public_target(t, waiting=em in waiting) for em, t in targets.items()},
        "deferred": deferred,
        "capacity_held": capacity_held,
        "surge_held": surge_held,
        "withheld_restores": withheld_restores,
        "change_budget": budget,
        "aborted": bool(failed),
        "abort_reason": "; ".join("%s: %s" % (g["id"], g["detail"]) for g in failed) if failed else None,
    }
    return gates, plan


# ---------------------------------------------------------------------------
# Status computation across all known users
# ---------------------------------------------------------------------------

def _norm_rec(rec):
    """Stored record -> the record as this version means it (limits.decode_rule, current service names)."""
    rec = limits.decode_rule(rec)
    if isinstance(rec, dict) and rec.get("services"):
        return dict(rec, services=config.normalize_services(rec["services"]))
    return rec


def migrate_legacy_workforce_in_doc(
    doc: dict,
    canonical_key: str,
    *,
    sections: tuple[str, ...] = ("rules", "blocks", "suspensions", "exemptions"),
    remove_legacy_only: bool = False,
    allow_unhinted: bool = False,
    warn_ctx=None,
) -> str | None:
    """Migrates or removes a pre-v1.12 lowercased WIF entry in `doc` for `canonical_key`.

    Safe against case-colliding WIF subjects (e.g. distinct `alice` and `Alice` in the same pool):
    - If `sec[legacy]` carries `raw_principal`, touch it ONLY when `raw_principal` resolves to `canonical_key`.
    - If `sec[legacy]` has no `raw_principal` (unhinted pre-v1.12 entry), touch it ONLY when `allow_unhinted=True`
      (which callers pass only after live observed identities prove no lowercase subject exists). Otherwise leave
      `sec[legacy]` intact and emit a warning on `warn_ctx` if supplied.
    Returns the legacy key if any section migrated/removed it, else None."""
    legacy = identity.workforce_legacy_key(canonical_key)
    if not legacy or not isinstance(doc, dict):
        return None
    found_legacy = False
    warned_unhinted = False
    for name in sections:
        raw_sec = doc.get(name)
        if not isinstance(raw_sec, dict) or legacy not in raw_sec:
            continue
        rec = raw_sec.get(legacy)
        raw_hint = rec.get("raw_principal") if isinstance(rec, dict) else None
        if raw_hint:
            if identity.cleanup_key(raw_hint) != canonical_key:
                continue
            explicit_match = True
        else:
            explicit_match = False
            if not allow_unhinted:
                if warn_ctx is not None and not warned_unhinted:
                    warned_unhinted = True
                    try:
                        warn_ctx.warn(
                            "caps", "legacy_lowercase_wif_present",
                            "Found an unhinted lowercased workforce entry '%s' while modifying '%s'; left "
                            "untouched to avoid colliding with a distinct lowercase identity."
                            % (legacy, canonical_key),
                        )
                    except Exception:  # pylint: disable=broad-except
                        pass
                continue
        if canonical_key in raw_sec and not explicit_match:
            continue
        sec = dict(raw_sec)
        popped = sec.pop(legacy)
        found_legacy = True
        if not remove_legacy_only and canonical_key not in sec:
            if isinstance(popped, dict) and popped.get("email") == legacy:
                popped = dict(popped, email=canonical_key)
            sec[canonical_key] = popped
        doc[name] = sec
    return legacy if found_legacy else None


def _resolve_legacy_workforce_in_doc(doc: dict, observed_keys) -> tuple[dict, dict[str, str]]:
    """Resolves pre-v1.12 lowercased WIF keys across `rules`, `blocks`, `suspensions` using unambiguous live
    `observed_keys` and stored `raw_principal` hints. Returns `(resolved_doc, {legacy_lower: canonical_mixed})`."""
    out = dict(doc) if isinstance(doc, dict) else {}
    aliases: dict[str, str] = {}
    for section in ("rules", "blocks", "suspensions"):
        raw = out.get(section)
        if isinstance(raw, dict) and raw:
            res, sec_aliases = identity.resolve_legacy_workforce_map(raw, observed_keys)
            if sec_aliases:
                out[section] = res
                aliases.update(sec_aliases)
    return out, aliases


def _load_user_caps_state(ctx, *, policy: dict | None = None, now: dt.datetime | None = None,
                          observed_keys=()) -> dict:
    """User-caps state with group rules / blocks materialized per effective member (see services/groups.py).

    Read-only: if a stored temporary `period_end` cap-request rule has expired before `prepare_cycle` runs
    `restore_expired`, overlays the saved `_previous_rule` in memory so status, quota-status, preview, and push
    immediately reflect the restored rule without mutating storage."""
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    now = now or utcnow()
    raw_rules = doc.get("rules")
    if isinstance(raw_rules, dict) and any(isinstance(r, dict) and _rule_expired(r, now) for r in raw_rules.values()):
        from . import cap_requests
        overlaid = cap_requests.overlay_expired_restores(ctx, raw_rules, now)
        if overlaid is not raw_rules:
            doc = dict(doc, rules=overlaid)
    raw_state = _state_from_doc(doc)
    raw_state, aliases = _resolve_legacy_workforce_in_doc(raw_state, observed_keys)
    expanded = groups_svc.expand_state(ctx, raw_state, now=now, policy=policy, observed_keys=observed_keys)
    pool_susps = dict_field(doc, "pool_suspensions", doc_name=USER_CAPS_DOC)
    if pool_susps:
        expanded = dict(expanded, _pool_suspensions=pool_susps)
    if aliases:
        expanded = dict(expanded, _legacy_workforce_aliases=aliases)
    return expanded


def _state_from_doc(doc: dict) -> dict:
    doc = dict(doc) if isinstance(doc, dict) else {}
    for section in ("rules", "blocks", "group_rules", "group_blocks"):
        raw = doc.get(section)
        doc[section] = {k: _norm_rec(v) for k, v in (raw.items() if isinstance(raw, dict) else ())}
    raw_susp = doc.get("suspensions")
    return {
        "rules": dict(doc.get("rules") or {}),
        "blocks": dict(doc.get("blocks") or {}),
        "group_rules": dict(doc.get("group_rules") or {}),
        "group_blocks": dict(doc.get("group_blocks") or {}),
        "suspensions": dict(raw_susp) if isinstance(raw_susp, dict) else {},
        "last_run": doc.get("last_run"),
        "usage_events": doc.get("usage_events"),
    }


def _scoped_projects(state: dict) -> set[str]:
    out: set[str] = set()
    for section in ("blocks", "rules", "suspensions", "group_blocks", "group_rules"):
        for rec in (state.get(section) or {}).values():
            if not isinstance(rec, dict):
                continue
            if isinstance(rec.get("projects"), list):
                out.update(p for p in rec["projects"] if config.valid_project(p))
            if isinstance(rec.get("holds"), dict):
                out.update(p for p in rec["holds"] if p != limits.ALL and config.valid_project(p))
    return out


def _cap_cmp(eff, base) -> int:
    """Compares effective cap vs baseline cap (0 / None = unlimited). Returns +1 raised, -1 lowered, 0 same."""
    e_inf = not eff or float(eff) <= 0.0
    b_inf = not base or float(base) <= 0.0
    if e_inf and b_inf:
        return 0
    if e_inf and not b_inf:
        return 1
    if not e_inf and b_inf:
        return -1
    if abs(float(eff) - float(base)) < 1e-9:
        return 0
    return 1 if float(eff) > float(base) else -1


def resolve_effective_limits(email: str, state: dict, policy: dict, *,
                             now: dt.datetime | None = None) -> dict:
    """Resolves effective limits across the priority chain: active user rule -> active per-member group rules
    in (priority, id) order (stopping at any allow/block) -> global policy defaults.
    Explicit 0 overrides a finite lower-priority or global cap to unlimited.

    Every amount keeps its own origin and action (`detail`, see limits.merge_chain). For a service account the default
    amounts only alert unless `service_account_caps=inherit`; a protected service account has no limits at all."""
    now = now or utcnow()
    def_scope = policy.get("cap_scope") or "total"
    proj_defaults = policy.get("project_defaults") or {}
    defaults = {"cost_cap": float(policy.get("cost_cap") or 0.0), "token_cap": int(policy.get("token_cap") or 0),
                "request_cap": int(policy.get("request_cap") or 0)}
    default_action = None
    if identity.is_service_account(email):
        if protection.of_state(state).reason(email):
            return limits.merge_chain([], defaults={}, default_action="notify", default_scope=def_scope,
                                      project_defaults={}) | {"cost_cap": 0.0, "token_cap": 0, "request_cap": 0,
                                                              "project_defaults": {}, "pending": False}
        if service_account_caps(policy) != "inherit":
            default_action = "notify"

    if "_user_rules" in state:
        urule = (state.get("_user_rules") or {}).get(email)
    else:
        raw_r = (state.get("rules") or {}).get(email)
        urule = (raw_r if isinstance(raw_r, dict) and not _rule_expired(raw_r, now)
                 and not str(raw_r.get("source") or "").startswith("group:") else None)
    if isinstance(urule, dict) and _rule_expired(urule, now):
        urule = None

    grules = state.get("_group_rules_all")
    if grules is None:
        grules = {g: r for g, r in (state.get("group_rules") or {}).items()
                  if isinstance(r, dict) and not _rule_expired(r, now)}
    mem = (state.get("_membership") or {}).get(email, [])

    if group_resolution(policy) == "strictest":
        if isinstance(urule, dict) and urule.get("type") == "allow":
            eff = limits.merge_chain([], defaults=defaults, default_action=default_action,
                                     default_scope=def_scope, project_defaults=proj_defaults)
        else:
            active_grs: list[tuple[str, dict]] = []
            for gid in mem:
                gr = groups_svc.record_for(grules.get(gid), email)
                if isinstance(gr, dict) and not _rule_expired(gr, now) and not groups_svc.is_shared_pool(gr):
                    active_grs.append((gid, gr))
            group_limits = [("group:" + gid, gr) for gid, gr in active_grs if gr.get("type") == "limit"]
            if urule is None and not group_limits:
                raw_r = (state.get("rules") or {}).get(email)
                if isinstance(raw_r, dict) and not _rule_expired(raw_r, now) and raw_r.get("type") == "limit":
                    src = str(raw_r.get("source") or "")
                    if src.startswith("group:"):
                        group_limits.append((src, raw_r))
                    else:
                        urule = raw_r
            eff = limits.merge_strictest(
                urule if (isinstance(urule, dict) and urule.get("type") == "limit") else None,
                group_limits,
                defaults=defaults, default_action=default_action, default_scope=def_scope,
                project_defaults=proj_defaults, mode=policy.get("enforcement_mode") or "manual",
                default_services=policy.get("default_block_services"),
                metered_surfaces=policy.get("metered_surfaces"),
            )
        for pcap in eff["project_caps"].values():
            pcap["source"] = "user_project_cap" if pcap["origin"] == "user" else "group_project_cap"
        eff["cost_cap"] = float(eff["cost_cap"] or 0.0)
        eff["token_cap"] = int(eff["token_cap"] or 0)
        eff["request_cap"] = int(eff["request_cap"] or 0)
        eff["project_defaults"] = proj_defaults
        eff["pending"] = bool(urule is not None and urule.get("confirmation_pending") and identity.is_service_account(email))
        return eff

    chain: list[tuple[str, str | None, dict]] = []
    if urule is not None:
        chain.append(("user", None, urule))
    for gid in mem:
        gr = groups_svc.record_for(grules.get(gid), email)
        if isinstance(gr, dict) and not _rule_expired(gr, now) and not groups_svc.is_shared_pool(gr):
            chain.append(("group", gid, gr))

    if not chain:
        raw_r = (state.get("rules") or {}).get(email)
        if isinstance(raw_r, dict) and not _rule_expired(raw_r, now):
            src = str(raw_r.get("source") or "")
            if src.startswith("group:"):
                chain.append(("group", src[6:], raw_r))
            else:
                chain.append(("user", None, raw_r))

    limit_chain: list[tuple[str, dict]] = []
    for kind, gid, r in chain:
        rtype = r.get("type")
        if rtype == "allow":
            break
        if rtype == "limit":
            limit_chain.append(("user" if kind == "user" else "group:%s" % gid, r))

    eff = limits.merge_chain(limit_chain, defaults=defaults, default_action=default_action,
                             default_scope=def_scope, project_defaults=proj_defaults)
    for pcap in eff["project_caps"].values():
        pcap["source"] = "user_project_cap" if pcap["origin"] == "user" else "group_project_cap"
    eff["cost_cap"] = float(eff["cost_cap"] or 0.0)
    eff["token_cap"] = int(eff["token_cap"] or 0)
    eff["request_cap"] = int(eff["request_cap"] or 0)
    eff["project_defaults"] = proj_defaults
    eff["pending"] = bool(urule is not None and urule.get("confirmation_pending") and identity.is_service_account(email))
    return eff


def policy_source_metadata(email: str, rule: dict | None, mblock: dict | None,
                           eff_limits: dict, policy: dict, state: dict) -> dict:
    """Returns additive policy-source attribution and default-comparison metadata."""
    groups_meta = state.get("_groups_meta") or {}

    def _group_fields(gid: str) -> dict:
        meta = groups_meta.get(gid) or {}
        return {
            "effective_source": "group",
            "matched_group_id": gid,
            "matched_group_name": meta.get("name") or gid,
            "matched_group_priority": meta.get("priority"),
        }

    if isinstance(mblock, dict):
        src = str(mblock.get("source") or "")
        bgids = limits.source_groups(src)
        if bgids:
            return dict(_group_fields(bgids[0]), compared_to_default="blocked")
        return {
            "effective_source": "user",
            "matched_group_id": None,
            "matched_group_name": None,
            "matched_group_priority": None,
            "compared_to_default": "blocked",
        }

    if isinstance(rule, dict):
        src = str(rule.get("source") or "")
        rgids = limits.source_groups(src)
        if rgids:
            base_meta = _group_fields(rgids[0])
        else:
            base_meta = {
                "effective_source": "user",
                "matched_group_id": None,
                "matched_group_name": None,
                "matched_group_priority": None,
            }
        rtype = rule.get("type")
        if rtype == "block":
            return dict(base_meta, compared_to_default="blocked")
        if rtype == "allow":
            return dict(base_meta, compared_to_default="exempt")
        def_cost = float(policy.get("cost_cap") or 0.0)
        def_tok = int(policy.get("token_cap") or 0)
        def_req = int(policy.get("request_cap") or 0)
        def_scope = policy.get("cap_scope") or "total"
        proj_defaults = policy.get("project_defaults") or {}    # shown for service accounts too: they alert on them
        signs: set[int] = set()
        for eff_v, def_v in (
            (eff_limits["cost_cap"], def_cost),
            (eff_limits["token_cap"], def_tok),
            (eff_limits["request_cap"], def_req),
        ):
            c = _cap_cmp(eff_v, def_v)
            if c != 0:
                signs.add(c)
        for p, plim in (eff_limits.get("project_caps") or {}).items():
            pdef = proj_defaults.get(p) if isinstance(proj_defaults.get(p), dict) else None
            if pdef is not None:
                b_c = float(pdef.get("cost_cap") or 0.0)
                b_t = int(pdef.get("token_cap") or 0)
                b_r = int(pdef.get("request_cap") or 0)
            elif def_scope == "per_project":
                b_c, b_t, b_r = def_cost, def_tok, def_req
            else:
                b_c, b_t, b_r = 0.0, 0, 0
            for eff_v, def_v in (
                (plim.get("cost_cap"), b_c),
                (plim.get("token_cap"), b_t),
                (plim.get("request_cap"), b_r),
            ):
                c = _cap_cmp(eff_v, def_v)
                if c != 0:
                    signs.add(c)
        if not signs and eff_limits["scope"] != def_scope and (def_cost > 0 or def_tok > 0 or def_req > 0):
            signs.add(1 if eff_limits["scope"] == "per_project" else -1)
        if not signs:
            cmp_label = "same"
        elif signs == {1}:
            cmp_label = "raised"
        elif signs == {-1}:
            cmp_label = "lowered"
        else:
            cmp_label = "mixed"
        return dict(base_meta, compared_to_default=cmp_label)

    return {
        "effective_source": "policy",
        "matched_group_id": None,
        "matched_group_name": None,
        "matched_group_priority": None,
        "compared_to_default": "same",
    }


def _limit_view(c_cap: float, t_cap: int, r_cap: int, currency: str) -> dict:
    return {"cost_cap": c_cap if c_cap > 0 else None, "token_cap": t_cap if t_cap > 0 else None,
            "request_cap": r_cap if r_cap > 0 else None, "currency": currency}


def _usage_view(rec: dict, cost, partial, currency) -> dict:
    return {
        "requests": int(rec.get("requests") or 0),
        "input_tokens": int(rec.get("input_tokens") or 0),
        "output_tokens": int(rec.get("output_tokens") or 0),
        "cached_tokens": int(rec.get("cached_tokens") or 0),
        "total_tokens": int(rec.get("total_tokens") or 0),
        "estimated_cost": cost,
        "cost_partial": partial,
        "currency": currency if cost is not None else None,
        "last_active": iso(rec.get("last_active")),
    }


def _remaining(c_cap, t_cap, r_cap, rec, cost) -> dict:
    return {
        "cost": round(max(0.0, c_cap - cost), 6) if (c_cap > 0 and cost is not None) else None,
        "tokens": max(0, t_cap - int(rec.get("total_tokens") or 0)) if t_cap > 0 else None,
        "requests": max(0, r_cap - int(rec.get("requests") or 0)) if r_cap > 0 else None,
    }


def _explicit_holds(rule: dict | None, mblock: dict | None, def_svcs, *, split=None) -> dict:
    """What a rule of type `block` and a manual/group block deny together: always their union so a narrower
    block never weakens or drops services denied by a broader active block."""
    def add(out: dict, src: dict) -> dict:
        rec_holds = limits.record_holds(src)
        if rec_holds is not None:
            for scope, svcs in rec_holds.items():
                limits.add_hold(out, scope, svcs)
            return out
        for scope in ([limits.ALL] if src.get("projects") is None else src["projects"]):
            limits.add_hold(out, scope, src.get("services") or def_svcs)
        return out

    rule = rule if (rule or {}).get("type") == "block" else None
    of_rule = add({}, rule) if rule else {}
    of_block = add({}, mblock) if isinstance(mblock, dict) else {}
    return limits.merge(of_rule, of_block)


def _project_points(layout) -> tuple | None:
    """The managed projects when every scope attachment point is a project."""
    return layout.managed if layout.scope_points and all(layout.project_of(ap) for ap in layout.scope_points) else None


def _both_blocks_in_sync(rule: dict, mblock: dict, def_svcs, blocked_global: set, blocked_projects: dict, managed) -> bool:
    """`_block_in_sync` for somebody with a block rule for all projects and a manual block for some of them."""
    everywhere, here = set(rule.get("services") or def_svcs), set(mblock.get("services") or def_svcs)
    for p in managed:
        live = blocked_global | set(blocked_projects.get(p) or ())
        expected = (here | everywhere) if p in mblock["projects"] else everywhere
        if live != expected:
            return False
    return True


def _block_in_sync(src: dict, def_svcs, blocked_global: set, blocked_projects: dict,
                   susp: dict | None = None) -> bool:
    rec_holds = limits.record_holds(src)
    if rec_holds is not None:
        want_all = set(rec_holds.get(limits.ALL) or ())
        if blocked_global != want_all:
            return False
        want_projs = {p: set(s) for p, s in rec_holds.items() if p != limits.ALL}
        susp_projects = (set(susp.get("projects") or ())
                         if isinstance(susp, dict) and isinstance(susp.get("projects"), list) else set())
        extra = {p for p, svcs in (blocked_projects or {}).items() if svcs} - set(want_projs) - susp_projects
        if extra:
            return False
        return all((set(blocked_projects.get(p) or ()) - blocked_global) == svcs for p, svcs in want_projs.items())
    desired = set(src.get("services") or def_svcs)
    projects = src.get("projects")
    susp_global_svcs = (
        set(susp.get("services") or ())
        if (isinstance(susp, dict) and susp.get("projects") is None)
        else set()
    )
    if projects is None:
        if isinstance(susp, dict) and susp.get("projects") is None and not susp_global_svcs:
            return desired <= blocked_global
        return blocked_global == (desired | susp_global_svcs)
    if blocked_global and not (isinstance(susp, dict) and susp.get("projects") is None):
        return False
    desired_projects = set(projects)
    susp_projects = (set(susp.get("projects") or ())
                     if isinstance(susp, dict) and isinstance(susp.get("projects"), list) else set())
    extra = {p for p, svcs in (blocked_projects or {}).items() if svcs} - desired_projects - susp_projects
    if extra:
        return False
    for p in projects:
        have = set(blocked_projects.get(p) or ())
        if have != desired:
            return False
    return True


CAPS_STATUS_CACHE_TTL = 60.0
# Documents the per-user status depends on (status cache key generations).
_STATUS_DOCS = ("user_caps", "policy", "groups", "project_caps", "cap_requests", enforcers.LEDGER_DOC,
                "deny_layout", protection.PROTECTED_DOC)


def _doc_generation(ctx, name: str):
    probe = getattr(ctx.store, "generation", None)
    if probe is None:
        return 0
    try:
        return probe(name)
    except Exception:  # pylint: disable=broad-except
        return None
DEGRADED_CAPS_STATUS_TTL = 15.0


def _caps_status_ttl(ctx) -> float:
    srv_ttl = (ctx.config.get("server") or {}).get("cache_ttl_seconds")
    if srv_ttl is not None and float(srv_ttl) <= 0:
        return 0.0
    return min(CAPS_STATUS_CACHE_TTL, float(srv_ttl)) if srv_ttl is not None else CAPS_STATUS_CACHE_TTL


def _layout_for(ctx, scope_points) -> limits.Layout:
    upper = [ap for ap in scope_points if enforcers.attachment_project(ap) is None]
    hmap = None
    if len(upper) > 1:
        from . import deny_capacity
        doc = deny_capacity.layout_doc(ctx)
        hmap = deny_capacity._cached_ancestors(ctx, ctx.all_projects, doc)  # pylint: disable=protected-access
    return limits.Layout(scope_points, enforcers.attachment_project, enforcers.project_attachment,
                         ctx.all_projects, hierarchy=hmap)


def _compute_caps_status_uncached(ctx, *, fresh: bool = False, now: dt.datetime | None = None,
                                  deny_client: enforcers.DenyPolicyClient | None = None,
                                  for_enforcement: bool = False, deny_fresh: bool = False) -> tuple[dict, dict]:
    """Computes full per-user (and per-user-per-project) cap status, safety gates, and the enforcement plan."""
    now = now or utcnow()
    if fresh and hasattr(ctx.store, "clear_cache"):
        # fresh=true must also bypass the 15 s state read cache: suspension records are written by the separate
        # Enforcer Job process, and a cached copy showed live IAM Deny entries as status=blocked (no suspension,
        # no over_cap_reasons) right after an automatic suspension.
        ctx.store.clear_cache()
        if hasattr(ctx, "invalidate_tz_cache"):
            ctx.invalidate_tz_cache()
    policy = effective_policy(ctx)
    win = _period_info(ctx, policy, now)
    state = _load_user_caps_state(ctx, policy=policy, now=now)
    backend = policy.get("enforcement_backend") or "iam_deny"
    if deny_client is None:
        # Status reads: short reuse + last-good on 429 (see enforcers.DENY_READ_REUSE). Enforcement keeps live reads.
        deny_client = enforcers.DenyPolicyClient(ctx, read_only=not for_enforcement)
    metered = list(policy.get("metered_surfaces") or config.VALID_SERVICES)

    tasks = {
        "usage": lambda: usage_svc.collect_usage(ctx.child(params={}), win["start"], win["end"], fresh=fresh,
                                                 surfaces=metered),
        "pricing": lambda: pricing_svc.resolve_pricing(ctx, policy),
    }
    # Services that only some rules measure (`metered_services`, `service_caps`) are read separately: they never enter
    # the totals of people on the global list, and a failed read of them never makes everybody's telemetry degraded.
    extra_services = sorted(groups_svc.rule_metered_services(state) - set(metered))
    if extra_services:
        tasks["usage_extra"] = lambda: usage_svc.collect_usage(ctx.child(params={}), win["start"], win["end"],
                                                               fresh=fresh, surfaces=extra_services)
    if backend == "iam_deny":
        tasks["deny"] = lambda: enforcers.read_state(ctx, client=deny_client, fresh=fresh or deny_fresh)
    res = ctx.run(tasks)

    usage_res = res["usage"][1] if res["usage"][0] else usage_svc.UsageResult("unavailable")
    metering = Metering(metered, usage_res, extra_services,
                        res["usage_extra"][1] if (extra_services and res["usage_extra"][0]) else None)
    pricing = res["pricing"][1] if res["pricing"][0] else pricing_svc.Pricing(currency=policy.get("currency") or "USD")
    deny_state = res["deny"][1] if ("deny" in res and res["deny"][0]) else enforcers.DenyState([])
    scope_points = [st.attachment for st in deny_state.attachments]     # as just resolved; more points are added below
    recreated_people: set[str] = set()
    if backend == "iam_deny" and deny_state.attachments:
        scoped_now = _scoped_projects(state)
        extra = [enforcers.project_attachment(p) for p in scoped_now]
        deny_state = enforcers.extend_state(ctx, deny_state, [ap for ap in extra if ap], client=deny_client,
                                            fresh=fresh or deny_fresh)
        # In org/folder/auto scope attachment mode, scope attachment points + active project-scoped records (`scoped_now`)
        # are already read above; never fan out IAM v2 GETs across all discovered org/folder projects (429 storm).
        # Best effort (WS3-07): every ledger point (a point that received a managed rule and still may hold one) and,
        # for enforcement runs, every managed project (bounded), so a rule without a record is found and removed.
        deny_state = enforcers.extend_state_loose(
            ctx, deny_state, enforcers.reconcile_points(ctx, for_enforcement=for_enforcement),
            client=deny_client, fresh=fresh or deny_fresh)
        deny_state = _forget_recreated(ctx, deny_state, state, metering, out=recreated_people)

    deny_by_person = deny_state.services_by_person if backend == "iam_deny" else {}
    deny_projects = deny_state.projects_by_person() if backend == "iam_deny" else {}
    # Resolve pre-v1.12 lowercased WIF keys in user_caps / groups against unambiguous live mixed-case WIF subjects
    # (never merging two distinct case variants when both exist).
    real_observed = (
        set(usage_res.users)
        | set(metering.extra_users())
        | {k for k in deny_by_person if identity.workforce_has_mixed_case(k)}
    )
    if any(identity.workforce_has_mixed_case(k) for k in real_observed):
        state = _load_user_caps_state(ctx, policy=policy, now=now, observed_keys=real_observed)
    active_rules = {em: r for em, r in state["rules"].items() if isinstance(r, dict) and not _rule_expired(r, now)}
    active_blocks = {}
    for em, b in state["blocks"].items():
        eb = effective_block_record(b, now)
        if eb is not None:
            active_blocks[em] = eb
    suspensions = state["suspensions"]
    member_of = state.get("_membership") or {}
    pools = groups_svc.pool_status(state, usage_res, pricing, policy, cap_check, pricing_svc.estimate_cost,
                                   metering=metering, win=win, now=now)
    pool_people = {p for pool in pools.values() for p in pool["members"]}
    prot = protection.of_state(state)
    mode = policy.get("enforcement_mode") or "manual"
    layout = _layout_for(ctx, scope_points)
    live_points: dict[str, dict[str, frozenset]] = {}
    if backend == "iam_deny":
        for st_ in deny_state.attachments:
            for em_, svcs_ in deny_state.services_at(st_.attachment).items():
                live_points.setdefault(em_, {})[st_.attachment] = svcs_
    # Usage seen only in an additionally measured service matters for the identities whose rules measure it.
    extra_people = {em for em in metering.extra_users() if em in active_rules or member_of.get(em)}
    lifts = enforcers.lift_markers(ctx) if backend == "iam_deny" else {}

    all_people = sorted(set(usage_res.users.keys()) | set(active_rules.keys()) | set(active_blocks.keys()) |
                        set(suspensions.keys()) | set(deny_by_person.keys()) | set(deny_projects.keys()) |
                        pool_people | set(lifts.keys()) | extra_people | set(live_points.keys()))
    def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
    currency = pricing.currency
    p_cost_basis, p_pricing_fallback = pricing_svc.pricing_basis(pricing)

    rows = []
    for email in all_people:
        if not identity.is_person_key(email):
            continue
        rule = active_rules.get(email)
        mblock = active_blocks.get(email)
        susp = suspensions.get(email)
        ptype = identity.principal_type(email)
        prot_reason = prot.reason(email)
        eff_limits = resolve_effective_limits(email, state, policy, now=now)
        proj_defaults = eff_limits["project_defaults"]
        my_pools = [g for g in member_of.get(email, []) if g in pools and email in pools[g]["members"]]
        urule_own = (state.get("_user_rules") or {}).get(email)
        # Shared-pool caps exempt only *user-level* `allow` rules consistently across priority & strictest modes.
        pool_exempt = isinstance(urule_own, dict) and urule_own.get("type") == "allow"
        has_narrow_block = (
            _is_narrow_block(mblock, def_svcs, ctx.all_projects)
            or (isinstance(rule, dict) and rule.get("type") == "block"
                and _is_narrow_block(rule, def_svcs, ctx.all_projects))
        )
        has_any_cap = (
            float(eff_limits["cost_cap"] or 0) > 0
            or int(eff_limits["token_cap"] or 0) > 0
            or int(eff_limits["request_cap"] or 0) > 0
            or bool(eff_limits["project_caps"])
            or bool(eff_limits["service_caps"])
            or bool(proj_defaults)
            or bool(my_pools)
        )
        # `exact`: evaluated check by check (limits.py). Scoped/narrow blocks combined with any active cap/pool
        # always use `exact` so uncovered projects/services are enforced and unioned cleanly.
        exact = bool(ptype == identity.SERVICE_ACCOUNT or limits.needs_exact(eff_limits)
                     or limits.record_holds(susp) is not None or limits.record_holds(mblock) is not None
                     or limits.record_holds(rule) is not None
                     or (has_narrow_block and has_any_cap and not (rule and rule.get("type") == "allow"))
                     or any(pools[g]["uses_new_fields"] for g in my_pools)
                     or ((rule or {}).get("type") == "allow" and bool(my_pools) and not pool_exempt))
        row_metered = list(eff_limits["metered_services"] or metered) if exact else metered
        u_ok = metering.ok(row_metered) if exact else usage_res.ok
        urec = (metering.record(email, row_metered) if exact else usage_res.users.get(email)) or {
            "requests": 0, "input_tokens": 0, "output_tokens": 0,
            "cached_tokens": 0, "total_tokens": 0, "by_model": {}, "by_project": {}, "last_active": None,
        }
        est_cost, cost_partial = pricing_svc.estimate_cost(urec, pricing) if u_ok else (None, False)
        c_cap = eff_limits["cost_cap"]
        t_cap = eff_limits["token_cap"]
        r_cap = eff_limits["request_cap"]
        scope = eff_limits["scope"]
        user_pcaps = eff_limits["project_caps"]
        src_meta = policy_source_metadata(email, rule, mblock, eff_limits, policy, state)
        same_period_susp, is_rolling_win, rec_scopes = _same_period_recorded_scopes(susp, policy, win, now)
        tot_unpriced = pricing_svc.unpriced_models(urec, pricing) if u_ok else []
        tot_priced = pricing_svc.priced_models(urec, pricing) if u_ok else []
        tot_scope_key = limits.cost_scope_key(limits.ALL, None, row_metered)

        if u_ok and scope == "total":
            over_t, ratio_t, reasons = cap_check(
                urec["total_tokens"], urec["requests"], t_cap, r_cap, est_cost, c_cap,
                cost_partial=cost_partial,
                recorded_scope=rec_scopes.get(tot_scope_key),
                current_unpriced_models=tot_unpriced,
                same_period=same_period_susp,
                is_rolling=is_rolling_win,
            )
        elif u_ok:
            over_t, ratio_t, reasons = False, None, []
        else:
            over_t, ratio_t, reasons = None, None, []
        personal_over_t = bool(over_t)
        personal_total_reasons = list(reasons)

        blocked_global = set(deny_by_person.get(email) or ())
        blocked_projects_raw = {p: set(v) for p, v in (deny_projects.get(email) or {}).items()}
        blocked_projects = {p: sorted(v - blocked_global) for p, v in blocked_projects_raw.items() if v - blocked_global}

        # Shared group pools: evaluate before per-project rows so exceeded shared-pool projects surface consistently.
        pool_over_all: list[str] = []
        pool_over_by_proj: dict[str, list[str]] = {}
        pool_ratios: list[float] = []
        if u_ok and not pool_exempt:
            for gid in my_pools:
                pool = pools[gid]
                tag = "group:" + gid
                if pool["over_all"]:
                    pool_over_all.append(tag)
                if pool["over_projects"]:
                    for p in pool["over_projects"]:
                        pool_over_by_proj.setdefault(p, [])
                        if tag not in pool_over_by_proj[p]:
                            pool_over_by_proj[p].append(tag)
                if pool["utilization_pct"] is not None:
                    pool_ratios.append(pool["utilization_pct"] / 100.0)

        # Per-project evaluation (a user can be assigned to / use several managed projects).
        proj_names = (set((urec.get("by_project") or {}).keys()) | set(user_pcaps.keys())
                      | set(blocked_projects.keys()) | set(pool_over_by_proj.keys()))
        for src in (mblock, rule if (rule or {}).get("type") == "block" else None, susp):
            if isinstance(src, dict) and isinstance(src.get("projects"), list):
                proj_names |= set(src["projects"])
        proj_names.discard("unknown")
        block_src = mblock or (rule if (rule and rule.get("type") == "block") else None)
        ev = None
        if exact:
            exempt = bool(prot_reason or (rule and rule.get("type") == "allow"))
            if eff_limits["pending"]:
                # freeze_service_account_rules: this rule keeps what is denied now and adds nothing.
                now_denied = live_points.get(email) or {}
                freed = (rule or {}).get("released") or ()
                eff_limits["ceiling"] = {} if freed is True else \
                    {p: layout.covered(now_denied, p) for p in layout.managed if p not in freed}
            elif (rule or {}).get("keeps_suspension") and live_points.get(email) and susp \
                    and not _suspension_ended(susp, now):
                eff_limits["as_is"] = {p: layout.covered(live_points[email], p) for p in layout.managed}
            ev = evaluate_checks(
                eff_limits, None if exempt else metering.full_record(email),
                proj_names | set((metering.full_record(email).get("by_project") or {})) - {"unknown"}, mode=mode,
                policy=policy, pricing=pricing, metering=metering, exempt=exempt,
                pool_checks=[] if (prot_reason or pool_exempt) else
                [c for g in my_pools for c in groups_svc.pool_checks_for(pools[g], email, mode)],
                recorded_cost_of=(
                    (lambda c, _rs=rec_scopes: _rs.get(limits.cost_scope_key(c.scope, c.service, c.metered)))
                    if rec_scopes else None
                ),
                same_period=same_period_susp,
                is_rolling=is_rolling_win)
            proj_names |= {c.scope for c in ev["checks"] if c.over and c.scope != limits.ALL}
            over_t, ratio_t, reasons = ev["over_total"], ev["ratio_total"], ev["reasons_total"]
        project_rows, over_projects, ratios = [], [], [ratio_t] if ratio_t is not None else []
        personal_proj_capped: set[str] = set()
        personal_proj_over: dict[str, list[str]] = {}
        priced_models_by_proj: dict[str, list[str]] = {}
        for p in sorted(proj_names):
            prec = (urec.get("by_project") or {}).get(p) or {"requests": 0, "total_tokens": 0, "by_model": {}}
            p_cost, p_partial = pricing_svc.estimate_cost(prec, pricing) if u_ok else (None, False)
            if u_ok:
                pm_p = pricing_svc.priced_models(prec, pricing)
                if pm_p:
                    priced_models_by_proj[p] = pm_p
            if p in user_pcaps:
                lim_src = user_pcaps[p]
                pc = float(lim_src["cost_cap"])
                pt = int(lim_src["token_cap"])
                pr = int(lim_src["request_cap"])
                lim_origin = lim_src["source"]
            elif p in proj_defaults:
                lim_src = proj_defaults[p]
                pc = float(lim_src.get("cost_cap") or 0.0)
                pt = int(lim_src.get("token_cap") or 0)
                pr = int(lim_src.get("request_cap") or 0)
                lim_origin = "project_default"
            elif scope == "per_project":
                pc, pt, pr, lim_origin = c_cap, t_cap, r_cap, "per_project_scope"
            else:
                pc = pt = pr = 0
                lim_origin = None
            if lim_origin and (pc > 0 or pt > 0 or pr > 0):
                personal_proj_capped.add(p)
            if ev is not None:
                p_over, p_ratio, p_reasons = ev["project"](p)
            elif lim_origin and u_ok:
                p_skey = limits.cost_scope_key(p, None, row_metered)
                p_over, p_ratio, p_reasons = cap_check(
                    int(prec.get("total_tokens") or 0), int(prec.get("requests") or 0),
                    pt, pr, p_cost, pc, cost_partial=p_partial,
                    recorded_scope=rec_scopes.get(p_skey),
                    current_unpriced_models=pricing_svc.unpriced_models(prec, pricing),
                    same_period=same_period_susp,
                    is_rolling=is_rolling_win,
                )
            else:
                p_over, p_ratio, p_reasons = (False if u_ok else None), None, []
            if p_over:
                personal_proj_over[p] = list(p_reasons)
            if u_ok and p in pool_over_by_proj:
                p_over = True
                for tag in pool_over_by_proj[p]:
                    if tag not in p_reasons:
                        p_reasons.append(tag)
            if p_over:
                over_projects.append(p)
            if p_ratio is not None:
                ratios.append(p_ratio)
            p_blocked = sorted(blocked_global | set(blocked_projects_raw.get(p) or ()))
            p_block_rec = None
            for src in (mblock, rule if (rule or {}).get("type") == "block" else None):
                if isinstance(src, dict) and _applies(src.get("projects"), p):
                    p_block_rec = src
            p_susp = susp if (isinstance(susp, dict) and _applies(susp.get("projects"), p)
                              and not _suspension_ended(susp, now)) else None
            if p_block_rec is not None or (p_blocked and not p_susp and not (susp and _applies(susp.get("projects"), p))):
                p_status = "blocked"
            elif p_blocked or p_susp:
                p_status = "suspended"
            elif p_over:
                p_status = "over_cap"
            else:
                p_status = "active"
            project_rows.append({
                "project": p,
                "status": p_status,
                "over_cap": p_over,
                "over_cap_reasons": p_reasons,
                "utilization_pct": round(p_ratio * 100.0, 2) if p_ratio is not None else None,
                "limit": dict(_limit_view(pc, pt, pr, currency), source=lim_origin) if lim_origin else None,
                "usage": _usage_view(prec, p_cost, p_partial, currency),
                "quota_breakdown": (pricing_svc.quota_breakdown(prec, pricing) if u_ok
                                    else pricing_svc.empty_quota_breakdown(
                                        exclude_included_quota=bool(pricing.exclude_included_quota))),
                "remaining": _remaining(pc, pt, pr, prec, p_cost) if lim_origin else None,
                "blocked_services": p_blocked,
            })

        pool_tags: list[str] = []
        if pool_over_all:
            over_t = True
            pool_tags.extend(pool_over_all)
        for p_tags in pool_over_by_proj.values():
            for tag in p_tags:
                if tag not in pool_tags:
                    pool_tags.append(tag)
        ratios.extend(pool_ratios)

        if ev is not None:
            over = True if (over_t or over_projects or ev["over_any"]) else (None if ev["unknown"] else False)
        elif not usage_res.ok:
            over = None
        elif over_t is True or bool(over_projects):
            over = True
        elif over_t is None or any(pr_["over_cap"] is None for pr_ in project_rows):
            over = None
        else:
            over = False
        over_scope = "all" if over_t else (sorted(over_projects) if over_projects else None)
        ratio_val = max(ratios) if ratios else None
        util_pct = round(ratio_val * 100.0, 2) if ratio_val is not None else None
        blocked_svcs = sorted(blocked_global)
        if backend == "notify_only" and (mblock or (rule and rule.get("type") == "block")):
            src_b = mblock or rule
            if src_b.get("projects") is None:
                blocked_svcs = sorted(src_b.get("services") or def_svcs)
            else:
                for p in src_b["projects"]:
                    blocked_projects[p] = sorted(src_b.get("services") or def_svcs)

        stale_susp = False
        # A suspension record with no live IAM Deny entry anywhere while the person is not over cap is stale (see
        # evaluate_gates_and_plan): never report such a person as suspended / auto_cap (live: zero-usage principals
        # shown as suspended with no deny entry). The next enforce cycle drops the record.
        if (backend == "iam_deny" and deny_state.readable and isinstance(susp, dict)
                and (over is not True or (ev is not None and not ev["want"]))
                and not blocked_global and not any(blocked_projects_raw.values())):
            stale_susp = True
            susp = None
            for prow in project_rows:
                if prow["status"] == "suspended" and not prow["blocked_services"]:
                    prow["status"] = "over_cap" if prow["over_cap"] else "active"
        global_block = bool(block_src and block_src.get("projects") is None)
        susp_active = bool(susp and not _suspension_ended(susp, now))
        susp_global = susp_active and susp.get("projects") is None
        status_scope = "all"
        # Live IAM Deny entries without a block/rule are an automatic cap suspension when the person (or one of
        # their shared group pools) is over cap: the deny can be applied (real-time path, group pool) before or
        # without the suspension record, which used to show status=blocked with no block_source.
        if global_block or (blocked_svcs and not susp and not over):
            status = "blocked"
        elif blocked_svcs or susp_global:
            status = "suspended"
        elif block_src is not None:
            status, status_scope = "blocked", "projects"
        elif blocked_projects or susp_active:
            status, status_scope = "suspended", "projects"
        elif over is True and (not (rule and rule.get("type") == "allow") or bool(pool_tags)):
            status, status_scope = "over_cap", ("all" if over_t else "projects")
        else:
            status, status_scope = "active", None

        desired_global: set[str] = set()
        desired_projects: dict[str, set[str]] = {}
        explicit_now: dict = {}
        if block_src is not None:
            explicit_now = _explicit_holds(rule, mblock, def_svcs, split=_project_points(layout))
            for bp, b_svcs in explicit_now.items():
                if bp == limits.ALL:
                    desired_global |= b_svcs
                else:
                    desired_projects.setdefault(bp, set()).update(b_svcs)
        service_change, unapplied = None, []
        susp_holds = limits.record_holds(susp) if susp_active else None
        if susp_holds is not None:
            desired_global |= susp_holds.get(limits.ALL) or set()
            for sp, svcs in susp_holds.items():
                if sp != limits.ALL:
                    desired_projects.setdefault(sp, set()).update(svcs)
        elif susp_active and not pool_exempt:
            s_svcs = set(eff_limits["services"] or (rule or {}).get("services") or def_svcs)
            if not exact and block_src is None and backend == "iam_deny":
                s_svcs, service_change, unapplied = _suspended_services(
                    susp, s_svcs, blocked_global, blocked_projects_raw, policy, over=over, mode=mode)
            if susp.get("projects") is None:
                desired_global |= s_svcs
            else:
                for sp in susp["projects"]:
                    desired_projects.setdefault(sp, set()).update(s_svcs)

        restore_at = None
        if status == "suspended":
            raw_until = (susp or {}).get("until")
            win_reset = win.get("next_reset_iso")
            if raw_until and win_reset:
                dt_u, dt_w = timeutil.parse_rfc3339(raw_until), timeutil.parse_rfc3339(win_reset)
                restore_at = win_reset if (dt_u and dt_w and dt_u > dt_w) else raw_until
            else:
                restore_at = raw_until or win_reset
        elif status == "blocked":
            restore_at = (block_src or {}).get("until")

        raw_block = state["blocks"].get(email) if isinstance(state["blocks"].get(email), dict) else None
        # No effective cap of any kind applies (cap removed / set to unlimited, no project cap, no shared pool): the
        # person cannot be over cap whatever the telemetry says, so a leftover cap suspension must be restored even
        # while telemetry is unhealthy (G3 only withholds *usage-based* restores).
        uncapped = (float(c_cap or 0) <= 0 and int(t_cap or 0) <= 0 and int(r_cap or 0) <= 0
                    and not any(float((v or {}).get(k) or 0) > 0 for v in user_pcaps.values()
                                for k in ("cost_cap", "token_cap", "request_cap"))
                    and not any(isinstance(v, dict) and float(v.get(k) or 0) > 0 for v in proj_defaults.values()
                                for k in ("cost_cap", "token_cap", "request_cap"))
                    and not my_pools)
        base_reasons = (list(reasons) if over_t else sorted({r for pr_ in project_rows if pr_["over_cap"]
                                                             for r in pr_["over_cap_reasons"]}))
        all_reasons = list(base_reasons)
        for tag in pool_tags:
            if tag not in all_reasons:
                all_reasons.append(tag)
        if ev is not None and backend == "iam_deny":
            blocks_now: dict = {}
            if block_src is not None and not prot_reason:
                blocks_now = explicit_now
            live = live_points.get(email) or {}
            raw_susp = suspensions.get(email)
            has_active_susp = (
                isinstance(raw_susp, dict)
                and not _suspension_ended(raw_susp, now)
                and not (over is False and _period_over(raw_susp, policy, win))
                and not (over is False and usage_res.ok and not usage_res.truncated
                         and not getattr(usage_res, "degraded", None)
                         and _rolling_aged_out(raw_susp, policy, now))
            )
            if has_active_susp:
                raw_holds = limits.record_holds(raw_susp)
                if raw_holds is not None:
                    susp_cap = raw_holds
                else:
                    s_svcs = frozenset(raw_susp.get("services") or config.VALID_SERVICES)
                    s_projs = raw_susp.get("projects")
                    susp_cap = {limits.ALL: s_svcs} if s_projs is None else {p: s_svcs for p in s_projs}
                live_susp = layout.only_lifts(live, susp_cap)
                kept = limits.within(live_susp, ev["holdable"])
            else:
                kept = {}
            ev["target"] = limits.plan_target(layout, live, ev["want"], blocks_now)
            ev["target_degraded"] = limits.plan_target(layout, live, limits.merge(ev["want"], kept), blocks_now)
        b_personal_holds: dict = {}
        b_personal_holdable: dict = {}
        b_personal_reasons: list[str] = []
        b_pool_holds: dict[str, dict] = {}
        b_pool_holdable: dict[str, dict] = {}
        if ev is not None:
            for c_chk in ev["checks"]:
                c_den = c_chk.denies(eff_limits.get("ceiling"), eff_limits.get("as_is"))
                if not c_den:
                    continue
                if str(c_chk.source or "").startswith("pool:"):
                    pgid = str(c_chk.source)[5:]
                    ph_h = b_pool_holdable.setdefault(pgid, {})
                    for sc_, sv_ in c_den.items():
                        limits.add_hold(ph_h, sc_, sv_)
                    if c_chk.over:
                        po_h = b_pool_holds.setdefault(pgid, {})
                        for sc_, sv_ in c_den.items():
                            limits.add_hold(po_h, sc_, sv_)
                else:
                    for sc_, sv_ in c_den.items():
                        limits.add_hold(b_personal_holdable, sc_, sv_)
                    if c_chk.over:
                        for sc_, sv_ in c_den.items():
                            limits.add_hold(b_personal_holds, sc_, sv_)
                        r_lbl = limits.REASON_OF.get(c_chk.dimension)
                        if r_lbl and r_lbl not in b_personal_reasons:
                            b_personal_reasons.append(r_lbl)
        elif mode == "auto" and not prot_reason:
            s_svcs_b = frozenset(eff_limits["services"] or (rule or {}).get("services") or def_svcs)
            if not (rule and rule.get("type") == "allow"):
                if scope == "total" and (float(c_cap or 0) > 0 or int(t_cap or 0) > 0 or int(r_cap or 0) > 0):
                    limits.add_hold(b_personal_holdable, limits.ALL, s_svcs_b)
                if personal_over_t:
                    limits.add_hold(b_personal_holds, limits.ALL, s_svcs_b)
                    for r_lbl in personal_total_reasons:
                        if r_lbl not in b_personal_reasons:
                            b_personal_reasons.append(r_lbl)
                for p_c in personal_proj_capped:
                    limits.add_hold(b_personal_holdable, p_c, s_svcs_b)
                for p_o, p_rs in personal_proj_over.items():
                    limits.add_hold(b_personal_holds, p_o, s_svcs_b)
                    for r_lbl in p_rs:
                        if r_lbl not in b_personal_reasons:
                            b_personal_reasons.append(r_lbl)
            if not pool_exempt:
                for pgid in my_pools:
                    for c_chk in groups_svc.pool_checks_for(pools[pgid], email, mode):
                        c_den = c_chk.denies()
                        if not c_den:
                            continue
                        ph_h = b_pool_holdable.setdefault(pgid, {})
                        for sc_, sv_ in c_den.items():
                            limits.add_hold(ph_h, sc_, sv_)
                        if c_chk.over:
                            po_h = b_pool_holds.setdefault(pgid, {})
                            for sc_, sv_ in c_den.items():
                                limits.add_hold(po_h, sc_, sv_)
        blocking_sources = {
            "personal_holds": limits.normalize(b_personal_holds),
            "personal_holdable": limits.normalize(b_personal_holdable),
            "personal_reasons": b_personal_reasons,
            "pool_holds": {g: limits.normalize(h) for g, h in b_pool_holds.items() if h},
            "pool_holdable": {g: limits.normalize(h) for g, h in b_pool_holdable.items() if h},
        }
        rows.append({
            "email": email,
            "uid": identity.uid_for(email),
            "principal_type": ptype,
            "protected": bool(prot_reason),
            "protected_reason": prot_reason,
            "google_agent_suspected": bool(not prot_reason and identity.google_agent_suspected(email)),
            "status": status,
            "status_scope": status_scope,
            "block_source": ((mblock or {}).get("source") or "manual") if mblock else
                            (((rule or {}).get("source") or "rule") if (rule and rule.get("type") == "block") else
                             ("auto_cap" if status == "suspended" else None)),
            "expired_block": bool(raw_block and _rule_expired(raw_block, now) and not mblock),
            "uncapped": uncapped,
            "stale_suspension": stale_susp,
            # The calendar period in which the person was suspended is over (e.g. the admin shortened the period from
            # monthly to daily; the stored `until` still points at the old month end): a period-end restore.
            "suspension_period_ended": _period_over(susp, policy, win),
            "blocked_services": blocked_svcs,
            "blocked_projects": blocked_projects,
            "block_in_sync": (_both_blocks_in_sync(rule, mblock, def_svcs, blocked_global, blocked_projects_raw,
                                                   ctx.all_projects)
                              if (backend == "iam_deny" and mblock and mblock.get("projects") is not None
                                  and (rule or {}).get("type") == "block" and rule.get("projects") is None) else
                              _block_in_sync(block_src, def_svcs, blocked_global, blocked_projects_raw,
                                             susp=(susp if susp_active else None))
                              if (block_src and backend == "iam_deny") else True),
            "_explicit": explicit_now,
            "_desired_blocked_services": sorted(desired_global),
            "_desired_blocked_projects": {p: sorted(v) for p, v in desired_projects.items()},
            "_enforcement_backend": backend,
            "over_cap": over,
            "over_cap_reasons": all_reasons,
            "over_scope": over_scope,
            "utilization_pct": util_pct,
            "cap_scope": scope,
            "limit": _limit_view(c_cap, t_cap, r_cap, currency) if scope == "total" else
                     dict(_limit_view(c_cap, t_cap, r_cap, currency), applies="per_project"),
            "usage": _usage_view(urec, est_cost, cost_partial, currency),
            "cost_basis": p_cost_basis,
            "pricing_fallback": p_pricing_fallback,
            "quota_breakdown": (pricing_svc.quota_breakdown(urec, pricing) if u_ok
                                else pricing_svc.empty_quota_breakdown(
                                    exclude_included_quota=bool(pricing.exclude_included_quota))),
            "remaining": _remaining_from_checks(ev, c_cap, t_cap, r_cap, urec, est_cost) if scope == "total" else
                         {"cost": None, "tokens": None, "requests": None},
            "projects": project_rows,
            "multi_project": sum(1 for pr_ in project_rows if pr_["usage"]["requests"]) > 1,
            "restore_at": restore_at,
            "rule": rule,
            "rule_source": (rule or {}).get("source") or ("user" if rule else "policy"),
            "effective_source": src_meta["effective_source"],
            "matched_group_id": src_meta["matched_group_id"],
            "matched_group_name": src_meta["matched_group_name"],
            "matched_group_priority": src_meta["matched_group_priority"],
            "compared_to_default": src_meta["compared_to_default"],
            "groups": list(member_of.get(email, [])),
            "group_pools": my_pools,
            "manual_block": mblock,
            "suspension": susp,
            "_lift_marker": lifts.get(email),
            "metered_services": [s for s in config.VALID_SERVICES if s in row_metered],
            **_unmetered_fields(metering, email, row_metered, eff_limits),
            "unapplied_services": unapplied,
            "confirmation_pending": bool(eff_limits["pending"]),
            "unapplied_group_blocks": list((state.get("_unapplied_group_blocks") or {}).get(email) or []),
            "dormant_records": list((state.get("_dormant") or {}).get(email) or []),
            **_action_fields(ev, eff_limits, project_rows, reasons if over_t else [], urec, est_cost, pool_tags,
                             mode=mode, rule=rule, block_src=block_src),
            "_service_change": service_change,
            "_mode": mode,
            "_checks": ev["checks"] if ev is not None else None,
            "_blocking_sources": blocking_sources,
            "_suspend_services": sorted(eff_limits["services"] or (rule or {}).get("services") or def_svcs),
            "_priced_models_total": tot_priced,
            "_priced_models_by_project": priced_models_by_proj,
            "_row_metered": list(row_metered),
            "_exact": None if (ev is None or backend != "iam_deny") else {
                "target": ev["target"], "target_degraded": ev["target_degraded"], "healthy": ev["healthy"],
                "review": ev["review"], "had_record": isinstance(suspensions.get(email), dict)},
        })

    deny_meta = {
        "attachments": [st.attachment for st in deny_state.attachments],
        "current_principals": deny_state.max_principals(),
        "capacity": _deny_capacity(ctx, deny_state),
        "unreadable": sum(1 for st in deny_state.attachments if st.error is not None),
        "foreign": sum(1 for st in deny_state.attachments if st.foreign),
        "incomplete_coverage": bool(getattr(deny_state, "incomplete_coverage", False)),
        "omitted_projects": int(getattr(deny_state, "omitted_projects", 0) or 0),
        "omitted_project_ids": list(getattr(deny_state, "omitted_project_ids", None) or ()),
    }
    gates, plan = evaluate_gates_and_plan(
        rows,
        deny_readable=deny_state.readable,
        # A partially readable window (one surface / project failed) must not release over-cap users: their
        # overspend may live exactly in the unreadable source.
        telemetry_ok=usage_res.ok and not getattr(usage_res, "degraded", None),
        telemetry_records=usage_res.records,
        telemetry_truncated=usage_res.truncated,
        policy=policy,
        deny_meta=deny_meta,
        now=now,
    )
    rows.sort(key=lambda r: (-(r["utilization_pct"] if r["utilization_pct"] is not None else -1.0), r["email"]))
    payload = {
        "policy": public_policy_view(ctx, policy, now),
        "period": {
            "start": win["start_iso"],
            "end": win["period_end_iso"],
            "next_reset": win["next_reset_iso"],
            "timezone": win["timezone"],
        },
        "users": rows,
        "group_pools": [{k: v for k, v in pool.items()
                         if k not in ("members", "rule", "checks", "uses_new_fields", "_recorded_cost_scopes")}
                        for _, pool in sorted(pools.items())],
        "gates": gates,
        "plan": plan,
        "last_run": state.get("last_run"),
        "telemetry": usage_svc.usage_meta(usage_res),
        "cost_basis": p_cost_basis,
        "pricing_fallback": p_pricing_fallback,
        "incomplete_coverage": deny_meta["incomplete_coverage"],
        "omitted_projects": deny_meta["omitted_projects"],
    }
    stale_aps = sorted(set(getattr(deny_client, "stale_reads", None) or ()))
    if stale_aps:
        # IAM v2 read quota exhausted (429): block state comes from the last good read instead of a ~30 s backoff.
        payload["deny_read"] = {"stale": True, "stale_attachments": stale_aps}
        try:
            ctx.warn("iam_deny", "deny_read_stale",
                     "IAM Deny read rate limited (429); block state served from the last good read for %d attachment "
                     "point(s)." % len(stale_aps))
        except Exception:  # pylint: disable=broad-except
            pass
    elif backend == "iam_deny" and not deny_state.readable:
        payload["deny_read"] = {"stale": False, "degraded": True, "stale_attachments": []}
        try:
            ctx.warn("iam_deny", "deny_read_degraded",
                     "IAM Deny policy could not be read; enforcement gate G1 failed (status cached briefly to "
                     "prevent retry storms).")
        except Exception:  # pylint: disable=broad-except
            pass
    internal = {
        "policy": policy,
        "window": win,
        "usage": usage_res,
        "pricing": pricing,
        "deny_state": deny_state,
        "deny_client": deny_client,
        "stale_deny_reads": set(stale_aps),
        "recreated_people": recreated_people,
        "layout": layout,
        "state": state,
        "group_pools": pools,
        "metering": metering,
        "mode": mode,
    }
    return payload, internal


class Metering:
    """Usage of the evaluation window, split into the globally metered services and the ones only some rules measure."""

    def __init__(self, metered, base: usage_svc.UsageResult, extra_services=(), extra: usage_svc.UsageResult | None = None):
        self.metered = frozenset(metered)
        self.extra_services = frozenset(extra_services)
        self.base = base
        self.extra = extra if extra is not None else (usage_svc.UsageResult("unavailable") if extra_services else None)
        self._merged: dict[str, dict] = {}

    def _parts(self, services) -> list:
        wanted = frozenset(services)
        out = []
        if wanted & self.metered or not wanted - self.metered:
            out.append(self.base)
        if wanted - self.metered:
            out.append(self.extra if self.extra is not None else usage_svc.UsageResult("unavailable"))
        return out

    def ok(self, services) -> bool:
        return all(part.ok for part in self._parts(services))

    def healthy(self, services) -> bool:
        """Gate G3 for exactly the services a limit measures."""
        return all(part.ok and not getattr(part, "degraded", None) and not part.truncated and part.records > 0
                   for part in self._parts(services))

    def extra_users(self):
        return list(self.extra.users) if self.extra is not None and self.extra.ok else []

    def full_record(self, email: str) -> dict:
        """Everything measured for one identity, whichever list it came from."""
        if self.extra is None or email not in self.extra.users:
            return self.base.users.get(email) or usage_svc.slice_user(None, ())
        if email not in self._merged:
            both = usage_svc.UsageResult("merged")
            for part in (self.base, self.extra):
                if email in part.users:
                    one = usage_svc.UsageResult("part")
                    one.users[email] = part.users[email]
                    both.merge(one)
            self._merged[email] = both.users[email]
        return self._merged[email]

    def record(self, email: str, services) -> dict:
        return usage_svc.slice_user(self.full_record(email), services)


def evaluate_checks(eff: dict, record: dict | None, projects, *, mode: str, policy: dict, pricing, metering: Metering,
                    pool_checks=(), exempt: bool = False, recorded_cost_of=None,
                    same_period: bool = False, is_rolling: bool = False) -> dict:
    """Evaluates every limit of one identity separately (limits.py). Used by the cycle, the preview and the real-time
    path, so all three agree."""
    checks: list[limits.Check] = []
    if not exempt:
        checks = limits.build_checks(eff, projects, eff.get("project_defaults") or {}, mode=mode,
                                     metered=metering.metered, default_services=policy.get("default_block_services"))
        limits.run_checks(
            checks, record, slice_user=usage_svc.slice_user,
            cost_of=lambda rec: pricing_svc.estimate_cost(rec, pricing),
            recorded_cost_of=recorded_cost_of,
            models_of=lambda part: (pricing_svc.priced_models(part, pricing), pricing_svc.unpriced_models(part, pricing)),
            same_period=same_period, is_rolling=is_rolling,
        )
        for c in checks:
            if not metering.ok(c.metered):
                c.value = c.over = None
    checks = checks + list(pool_checks)
    want: dict = {}
    holdable: dict = {}
    for c in checks:
        for scope, services in c.denies(eff.get("ceiling"), eff.get("as_is")).items():
            limits.add_hold(holdable, scope, services)
            if c.over:
                limits.add_hold(want, scope, services)
    total = [c for c in checks if c.scope == limits.ALL and not c.source.startswith("pool:")]
    ratios = [c.ratio for c in total if c.ratio is not None]

    def project(p: str):
        mine = [c for c in checks if c.scope == p and not c.source.startswith("pool:")]
        rs = [c.ratio for c in mine if c.ratio is not None]
        over_p = True if any(c.over for c in mine) else (None if any(c.over is None for c in mine) else False)
        return (over_p, round(max(rs), 4) if rs else None,
                sorted({limits.REASON_OF[c.dimension] for c in mine if c.over}))

    # Pricing/FX unavailability or partial unpriced-model cost (c.over is None on a blocking check) MUST mark
    # healthy=False so existing cost-cap suspensions are held instead of fail-open auto-unblocked.
    return {
        "checks": checks,
        "want": limits.normalize(want),
        "holdable": limits.normalize(holdable),
        "review": any(c.over and c.action == "review" for c in checks),
        "healthy": all(metering.healthy(c.metered) and c.over is not None for c in checks if c.action == "block"),
        "unknown": any(not metering.ok(c.metered) or c.over is None for c in checks),
        "over_any": any(c.over for c in checks),
        "over_total": (True if any(c.over for c in total) else (None if any(c.over is None for c in total) else False)),
        "ratio_total": round(max(ratios), 4) if ratios else None,
        "reasons_total": [r for r in ("tokens", "requests", "cost")
                          if any(c.over and limits.REASON_OF[c.dimension] == r for c in total)],
        "project": project,
    }


def _rolling_window_days(policy: dict) -> int | None:
    if (policy.get("window") or "calendar") != "rolling":
        return None
    period = policy.get("period") or "monthly"
    if period == "all":
        return None
    return {"daily": 1, "weekly": 7, "monthly": 30, "custom": timeutil.cycle_length(policy.get("cycle_days"))}.get(period)


def _rolling_aged_out(susp, policy: dict, now: dt.datetime) -> bool:
    """True when a rolling-window suspension has aged out past the full window duration (preventing permanent
    deadlock at records == 0 while still holding recent suspensions during telemetry drops)."""
    if not isinstance(susp, dict):
        return False
    days = _rolling_window_days(policy)
    if days is None:
        return False
    raw_since = susp.get("since") or susp.get("blocked_at")
    if not raw_since:
        return False
    since = timeutil.parse_rfc3339(raw_since)
    if since is None:
        return False
    return (now - since) >= dt.timedelta(days=days)


def _period_over(susp, policy: dict, win: dict) -> bool:
    raw_since = (susp.get("since") or susp.get("blocked_at")) if isinstance(susp, dict) else None
    since = timeutil.parse_rfc3339(raw_since) if raw_since else None
    w = policy.get("window") or "calendar"
    return bool(since and w in ("calendar", "rolling")
                and isinstance(win.get("start"), dt.datetime) and since < win["start"])


def _same_period_recorded_scopes(susp, policy: dict, win: dict, now: dt.datetime) -> tuple[bool, bool, dict[str, dict]]:
    """Returns `(same_period, is_rolling, {scope_key: {cost, priced_models}})` for an active suspension.

    - Rolling windows (`is_rolling=True`): returns `(False, True, {})` because usage continuously ages out (G2E2-03).
    - Expired suspensions or rolled-over calendar periods: returns `(False, False, {})`.
    - Active same-period calendar suspensions: returns per-scope `{cost, priced_models}` map."""
    is_rolling = (policy.get("window") or "calendar") == "rolling"
    if is_rolling or not isinstance(susp, dict):
        return False, is_rolling, {}
    if _suspension_ended(susp, now) or _period_over(susp, policy, win):
        return False, False, {}
    raw_scopes = susp.get("recorded_cost_scopes")
    clean: dict[str, dict] = {}
    if isinstance(raw_scopes, dict):
        for skey, entry in raw_scopes.items():
            if not isinstance(entry, dict):
                continue
            cval = entry.get("cost")
            pmods = [str(m) for m in (entry.get("priced_models") or ()) if m]
            if isinstance(cval, (int, float)) and not isinstance(cval, bool) and float(cval) >= 0.0 and pmods:
                clean[str(skey)] = {"cost": float(cval), "priced_models": sorted(set(pmods))}
    return True, False, clean


def _suspended_services(susp: dict, wanted: set, blocked_global: set, blocked_projects: dict, policy: dict, *,
                        over, mode: str) -> tuple[set, dict | None, list[str]]:
    """Services a suspended person should be denied when the block list changed after the suspension.

    Returns (services to report as intended, {"add", "remove"} for this run or None, services wanted but not applied).
    Only a change saved with 1.9.0 or later may alter an existing suspension: a difference that already existed at the
    upgrade is reported and stays as it is until the suspension ends."""
    if susp.get("projects") is None:
        live = set(blocked_global)
    else:
        parts = [set(blocked_projects.get(p) or ()) | blocked_global for p in susp["projects"]]
        live = set().union(*[s for s in parts if s]) if parts else set()
        wanted_everywhere = [s for s in parts if s]
        if wanted_everywhere and any(s != live for s in wanted_everywhere):
            live = set.intersection(*wanted_everywhere)
    if not live or live == wanted:
        return wanted, None, []
    may_change = susp.get("services") is not None or bool(policy.get(BLOCK_SERVICES_CHANGED_KEY))
    add = sorted(wanted - live) if (may_change and over is True and mode == "auto") else []
    remove = sorted(live - wanted) if may_change else []
    unapplied = sorted((wanted - live) - set(add))
    change = {"add": add, "remove": remove} if (add or remove) else None
    return (live - set(remove)) | set(add), change, unapplied


def _unmetered_fields(metering, email: str, services, eff: dict) -> dict:
    """Successful calls this identity made that carry no token count (OpenAI-compatible chat, `predict`). They are in
    neither the cost nor the request count, so an amount next to them is a lower bound."""
    if "gemini_platform" not in set(services):
        return {"unmetered_requests": None, "amount_incomplete": False}
    source = metering.base if "gemini_platform" in metering.metered else metering.extra
    view = usage_svc.unmetered_view(source, email) if source is not None else None
    return {"unmetered_requests": view, "amount_incomplete": bool(view and view["total"])}


def _remaining_from_checks(ev, c_cap, t_cap, r_cap, rec, cost) -> dict:
    """Computes total remaining headroom per dimension; when Pareto strata exist in `ev`, evaluates each check
    against its own metered usage slice instead of subtracting multi-surface spend from a narrower-surface headline."""
    base = _remaining(c_cap, t_cap, r_cap, rec, cost)
    if ev is None:
        return base
    out = dict(base)
    for dim, key in (("cost_cap", "cost"), ("token_cap", "tokens"), ("request_cap", "requests")):
        checks = [
            c for c in (ev.get("checks") or ())
            if c.scope == limits.ALL and c.service is None and c.dimension == dim
            and not str(c.source or "").startswith("pool:") and float(c.limit or 0) > 0
        ]
        if not checks:
            continue
        headrooms = []
        any_none = False
        for c in checks:
            if c.value is None:
                any_none = True
            else:
                headrooms.append(max(0.0, float(c.limit) - float(c.value)))
        if headrooms:
            val = min(headrooms)
            out[key] = round(val, 6) if key == "cost" else int(val)
        elif any_none:
            out[key] = None
    return out


def _action_fields(ev, eff: dict, project_rows: list, total_reasons: list, urec: dict, cost, pool_tags: list, *,
                   mode: str, rule, block_src) -> dict:
    """What happens at each limit, and which limits are exceeded now (GET /v1/caps/users rows)."""
    if (rule or {}).get("type") == "allow" and block_src is None and not pool_tags:
        return {"on_limit": None, "limit_actions": {}, "service_caps": [], "exceeded": []}
    default = limits.mode_action(mode)
    actions = {}
    for dim in limits.DIMENSIONS:
        if float(eff.get(dim) or 0) <= 0:
            continue
        det = (eff.get("detail") or {}).get(dim) or {}
        candidates: list[tuple[float, dict]] = [(float(eff.get(dim) or 0), det)]
        for ex in (eff.get("extra_checks") or {}).get(dim) or ():
            if isinstance(ex, dict) and float(ex.get("limit") or 0) > 0:
                candidates.append((float(ex["limit"]), ex.get("detail") or {}))
        best_lim, best_det = max(
            candidates,
            key=lambda item: (limits._RANK[limits.effective_action(item[1].get("on_limit"), mode)], -item[0]),  # pylint: disable=protected-access
        )
        entry: dict = {
            "on_limit": limits.effective_action(best_det.get("on_limit"), mode),
            "source": best_det.get("source") or "policy",
        }
        if ev is not None:
            dim_checks = [
                c for c in (ev.get("checks") or ())
                if c.scope == limits.ALL and c.service is None and c.dimension == dim
                and not str(c.source or "").startswith("pool:")
            ]
            if dim_checks:
                entry["strata"] = [
                    {
                        "limit": c.limit,
                        "usage": c.value,
                        "remaining": (round(max(0.0, float(c.limit) - float(c.value)), 6)
                                      if (c.value is not None and dim == "cost_cap")
                                      else (max(0, int(c.limit) - int(c.value)) if c.value is not None else None)),
                        "on_limit": c.action,
                        "source": c.source,
                        "metered_services": sorted(c.metered),
                    }
                    for c in dim_checks
                ]
        elif len(candidates) > 1:
            entry["strata"] = [
                {
                    "limit": lim_v,
                    "usage": None,
                    "remaining": None,
                    "on_limit": limits.effective_action(d.get("on_limit"), mode),
                    "source": d.get("source") or "policy",
                    "metered_services": list(d.get("metered") or config.VALID_SERVICES),
                }
                for lim_v, d in candidates
            ]
        actions[dim] = entry
    if ev is not None:
        caps_: dict[tuple, dict] = {}
        for c in ev["checks"]:
            if c.service is None:
                continue
            item = caps_.setdefault((c.scope, c.service, c.source), {
                "service": c.service, "project": None if c.scope == limits.ALL else c.scope, "source": c.source,
                "limit": {}, "usage": {}, "on_limit": {}, "over_cap": False, "utilization_pct": None})
            item["limit"][c.dimension] = c.limit
            item["usage"][limits.REASON_OF[c.dimension]] = c.value
            item["on_limit"][c.dimension] = c.action
            item["over_cap"] = item["over_cap"] or bool(c.over)
            if c.ratio is not None:
                item["utilization_pct"] = max(item["utilization_pct"] or 0.0, round(c.ratio * 100.0, 2))
        return {"on_limit": limits.strongest(c.action for c in ev["checks"]), "limit_actions": actions,
                "service_caps": list(caps_.values()), "exceeded": [c.view() for c in ev["checks"] if c.over]}
    exceeded = []
    values = {"tokens": int(urec.get("total_tokens") or 0), "requests": int(urec.get("requests") or 0), "cost": cost}
    amount = {"tokens": eff["token_cap"], "requests": eff["request_cap"], "cost": eff["cost_cap"]}
    dim_of = {v: k for k, v in limits.REASON_OF.items()}
    for r in total_reasons:
        if r in values:
            exceeded.append({"scope": "all", "project": None, "service": None, "dimension": r, "limit": amount[r],
                             "value": values[r], "on_limit": default, "source": actions[dim_of[r]]["source"]})
    for prow in project_rows:
        lim, use = prow.get("limit") or {}, prow.get("usage") or {}
        for r in prow["over_cap_reasons"] if prow["over_cap"] else ():
            if r in values:
                exceeded.append({"scope": "project", "project": prow["project"], "service": None, "dimension": r,
                                 "limit": lim.get(dim_of[r]), "on_limit": default, "source": lim.get("source"),
                                 "value": {"tokens": use.get("total_tokens"), "requests": use.get("requests"),
                                           "cost": use.get("estimated_cost")}[r]})
    for tag in pool_tags:
        exceeded.append({"scope": "all", "project": None, "service": None, "dimension": None, "limit": None,
                         "value": None, "on_limit": default, "source": "pool:" + tag.split(":", 1)[1]})
    capped = bool(actions or pool_tags or any(p.get("limit") for p in project_rows))
    return {"on_limit": default if capped else None, "limit_actions": actions, "service_caps": [], "exceeded": exceeded}


# An account that was deleted and created again under the same address: IAM keeps the old policy entry bound to the old
# account, so the new one is not denied. Calls after the denial prove it.
RECREATED_GRACE = dt.timedelta(minutes=15)


def _forget_recreated(ctx, deny_state, state: dict, metering: Metering, *, out: set | None = None):
    gone = deny_state.deleted_people()
    if not gone:
        return deny_state
    back = set()
    for em in gone:
        # Only the use of something that is denied, where it is denied, proves a new account: the deleted one may have
        # used another service or project until the end.
        denied = [(enforcers.attachment_project(st.attachment), s) for st in deny_state.attachments
                  for s in (deny_state.services_at(st.attachment).get(em) or ())]
        uses = [ts for (project, service), ts in (metering.full_record(em).get("seen_at") or {}).items()
                if any(service == s and p in (None, project) for p, s in denied)]
        last = max(uses) if uses else None
        recs = [state["suspensions"].get(em), state["blocks"].get(em), state["rules"].get(em)]
        times = [timeutil.parse_rfc3339(r.get("since") or r.get("updated_at") or "") for r in recs if isinstance(r, dict)
                 and (r.get("since") or r.get("updated_at"))]
        times = [t for t in times if t is not None]
        if isinstance(last, dt.datetime) and times and last > max(times) + RECREATED_GRACE:
            back.add(em)
    if not back:
        return deny_state
    if out is not None:
        out.update(back)
    deny_state.forget(back)
    if deny_state.physical is None:
        return deny_state
    from . import deny_capacity
    return deny_capacity.rebuild(ctx, deny_state, deny_state.physical)


BLOCK_SERVICES_CHANGED_KEY = "_block_services_changed_at"


def compute_caps_status(ctx, *, fresh: bool = False, now: dt.datetime | None = None,
                        deny_client: enforcers.DenyPolicyClient | None = None,
                        for_enforcement: bool = False) -> tuple[dict, dict]:
    """Computes full per-user cap status with stampede-coalesced TTL caching (`caps_status`)."""
    cache = getattr(ctx.app, "cache", None)
    ttl = _caps_status_ttl(ctx)
    if now is not None or deny_client is not None or cache is None or ttl <= 0 or for_enforcement:
        return _compute_caps_status_uncached(ctx, fresh=fresh, now=now, deny_client=deny_client,
                                             for_enforcement=for_enforcement)

    # Cross-instance invalidation: the key carries the generation of every document the status depends on, so a
    # write on ANY Cloud Run instance changes the key here within store.GENERATION_TTL_SECONDS (cheap metadata probe).
    gens = tuple(_doc_generation(ctx, name) for name in _STATUS_DOCS)
    if any(g is None for g in gens):
        return _compute_caps_status_uncached(ctx, fresh=fresh)
    ckey = ("caps_status", ctx.version, tuple(ctx.all_projects), gens)
    # The documents changed since the last snapshot on this instance (a write elsewhere, e.g. an unblock): re-read
    # them and the IAM Deny state live, otherwise the new records would be combined with a cached pre-write deny read
    # (shown as "suspended / auto_cap" with no record).
    last_key = ("caps_status_gens", ctx.version, tuple(ctx.all_projects))
    hit, last_gens = cache.get(last_key)
    changed = bool(hit and last_gens != gens)
    if changed and hasattr(ctx.store, "clear_cache"):
        for name in _STATUS_DOCS:
            ctx.store.clear_cache(name)
        if hasattr(ctx, "invalidate_tz_cache"):
            ctx.invalidate_tz_cache()
    cache.set(last_key, gens, 3600)

    def _ttl_for(item) -> float:
        """Full TTL when telemetry and IAM are healthy; a short degraded TTL (15s) when telemetry or IAM Deny is
        degraded (still marks G1 fail / deny degraded, while preventing infinite self-DDoS loops on UI polls)."""
        pl, intr = item[0], item[1]
        backend = (intr.get("policy") or {}).get("enforcement_backend") or "iam_deny"
        deny_ok = backend == "notify_only" or bool(intr["deny_state"].readable)
        if not deny_ok:
            return min(ttl, DEGRADED_CAPS_STATUS_TTL)
        if (pl.get("telemetry") or {}).get("telemetry_ok") and not pl.get("deny_read"):
            return ttl
        return min(ttl, DEGRADED_CAPS_STATUS_TTL)

    def _is_cacheable(item) -> bool:
        return _ttl_for(item) > 0

    def _compute():
        sub = ctx.child()
        pl, intr = _compute_caps_status_uncached(sub, fresh=fresh, deny_fresh=changed)
        return pl, intr, set(sub.sources), list(sub.warnings)

    if fresh:
        pl, intr, sources, warnings = _compute()
        if _is_cacheable((pl, intr, sources, warnings)):
            cache.set(ckey, (pl, intr, sources, warnings), _ttl_for((pl, intr)))
    else:
        (pl, intr, sources, warnings), _ = cache.get_or_compute(ckey, _ttl_for, _compute, cacheable=_is_cacheable)
        win_end = ((intr.get("window") or {}).get("period_end") if isinstance(intr, dict) else None)
        if isinstance(win_end, dt.datetime) and utcnow() >= win_end:
            pl, intr, sources, warnings = _compute()
            if _is_cacheable((pl, intr, sources, warnings)):
                cache.set(ckey, (pl, intr, sources, warnings), _ttl_for((pl, intr)))

    for s in sources:
        ctx.add_source(s)
    for w in warnings:
        ctx.warn(w["source"], w["code"], w["message"])
    return copy.deepcopy(pl), intr


# ---------------------------------------------------------------------------
# Public REST handlers: GET/PUT/DELETE /v1/caps/users*
# ---------------------------------------------------------------------------

def _public_user_cap(row: dict) -> dict:
    out = dict(row)
    out.pop("_exact", None)
    out.pop("_explicit", None)
    out.pop("_service_change", None)
    if isinstance(out.get("rule"), dict):
        out["rule"] = rule_view(out["rule"], out.get("_mode"))
    for key in ("_mode", "_checks", "_blocking_sources", "_suspend_services",
                "_priced_models_total", "_priced_models_by_project", "_row_metered"):
        out.pop(key, None)
    out.pop("suspension", None)
    out.pop("manual_block", None)
    out.pop("expired_block", None)
    out.pop("block_in_sync", None)
    out.pop("uncapped", None)
    out.pop("stale_suspension", None)
    out.pop("suspension_period_ended", None)
    desired_global = set(out.pop("_desired_blocked_services", None) or ())
    desired_projects = {p: set(v or ()) for p, v in (out.pop("_desired_blocked_projects", None) or {}).items()}
    backend = out.pop("_enforcement_backend", "iam_deny")
    marker = out.pop("_lift_marker", None)

    live_global = set(out.get("blocked_services") or ())
    live_projects = {p: set(v or ()) for p, v in (out.get("blocked_projects") or {}).items()}
    eff_global = sorted(live_global | desired_global)
    eff_global_set = set(eff_global)
    eff_projects: dict[str, list[str]] = {}
    for p in sorted(set(live_projects.keys()) | set(desired_projects.keys())):
        svcs = (live_projects.get(p, set()) | desired_projects.get(p, set())) - eff_global_set
        if svcs:
            eff_projects[p] = sorted(svcs)

    if backend == "iam_deny":
        pending_global = sorted(desired_global - live_global)
        pending_projects: dict[str, list[str]] = {}
        for p in sorted(desired_projects.keys()):
            missing = sorted(desired_projects[p] - live_global - live_projects.get(p, set()))
            if missing:
                pending_projects[p] = missing
    else:
        pending_global = []
        pending_projects = {}

    if not eff_global and not eff_projects:
        enf_status = "none"
    elif backend != "iam_deny":
        # notify_only (e.g. a project without an organization): the block is recorded and notified, never enforced.
        enf_status = "notify_only"
    elif pending_global or pending_projects:
        enf_status = "propagating"
    else:
        enf_status = "enforced"

    # WS3-13: a lift is not instant. (1) The record is gone but the deny entry is still live (the Enforcer Job has not
    # removed it yet) -> pending_removal; (2) the entry was removed recently -> IAM propagation (1-5 min). Both are
    # reported as enforcement_status="restoring" with the expected time instead of an immediate "none".
    restore = None
    if backend == "iam_deny" and out.get("over_cap") is not True:
        stale_live = bool(live_global - desired_global) or any(
            v - desired_projects.get(p, set()) - desired_global for p, v in live_projects.items())
        if stale_live and not desired_global and not desired_projects:
            enf_status = "restoring"
            restore = restore_propagation_hint(state="pending_removal")
        elif enf_status == "none" and isinstance(marker, dict) and isinstance(marker.get("at"), (int, float)):
            started = dt.datetime.fromtimestamp(float(marker["at"]), dt.timezone.utc)
            if (utcnow() - started).total_seconds() < UNBLOCK_PROPAGATION_MAX_SECONDS:
                enf_status = "restoring"
                restore = restore_propagation_hint(started)

    pub_projects = []
    for pr_ in out.get("projects") or []:
        p_out = dict(pr_)
        pname = p_out.get("project")
        p_live = set(p_out.get("blocked_services") or ())
        p_desired = desired_global | desired_projects.get(pname, set())
        p_eff = sorted(p_live | p_desired)
        p_pending = sorted(p_desired - p_live) if backend == "iam_deny" else []
        p_out["blocked_services"] = p_eff
        p_out["enforcement_status"] = ("none" if not p_eff else "notify_only" if backend != "iam_deny" else
                                       "propagating" if p_pending else "enforced")
        if restore is not None and p_out["enforcement_status"] in ("none", "enforced") and not p_desired:
            p_out["enforcement_status"] = "restoring"
        pub_projects.append(p_out)

    out["blocked_services"] = eff_global
    out["blocked_projects"] = eff_projects
    out["effective_blocked_services"] = sorted(
        eff_global_set | {s for svcs in eff_projects.values() for s in svcs}
    )
    out["enforcement_status"] = enf_status
    out["restore_propagation"] = restore
    out["pending_blocked_services"] = pending_global
    out["pending_blocked_projects"] = pending_projects
    out["projects"] = pub_projects
    return out


def rule_view(rule: dict | None, mode: str | None) -> dict | None:
    """A rule as the API returns it: the action that really applies, and whether the rule or the global mode set it."""
    if not isinstance(rule, dict):
        return rule
    rule = limits.decode_rule(rule)
    if isinstance(rule.get("held"), dict):
        # A block rule on hold: as it was written, and where it still applies.
        return dict(rule["held"], confirmation_pending=True,
                    effective_projects=list(rule.get("projects") or []) if rule.get("type") == "block" else [])
    out = {k: v for k, v in rule.items() if not k.startswith("_") and k != "settled"}
    if rule.get("type") != "limit":
        return out

    def resolved(entry: dict, inherited: str | None) -> dict:
        own = entry.get("on_limit") or inherited
        view = {k: v for k, v in entry.items() if not k.startswith("_")}
        action = limits.weaker(own, rule.get("_max_action"))
        view["on_limit"] = limits.effective_action(action, mode)
        view["on_limit_source"] = "rule" if action else "enforcement_mode"
        return view

    base = rule.get("on_limit")
    out.pop("settled", None)
    out.pop("released", None)
    out.pop("keeps_suspension", None)
    out = resolved(out, None)
    if rule.get("confirmation_pending"):
        out["on_limit"] = "notify"
    if rule.get("service_caps"):
        out["service_caps"] = {s: resolved(e, base) for s, e in rule["service_caps"].items()}
    if any(isinstance(p, dict) and (p.get("on_limit") or p.get("service_caps"))
           for p in (rule.get("project_caps") or {}).values()):
        out["project_caps"] = {}
        for p, entry in rule["project_caps"].items():
            view = resolved(entry, base)
            if entry.get("service_caps"):
                view["service_caps"] = {s: resolved(e, entry.get("on_limit") or base)
                                        for s, e in entry["service_caps"].items()}
            out["project_caps"][p] = view
    return out


def _safe_layer_reason(raw, fallback: str, max_len: int = 160) -> str:
    text = str(raw).strip() if isinstance(raw, str) else ""
    if text:
        text = "".join(ch if (ord(ch) >= 32 and ord(ch) != 127) else " " for ch in text)
        text = " ".join(text.split())
    if not text:
        text = fallback
    return text[:max_len]


def _layer_scope(rec: dict, def_svcs: list[str], *, project: str | None = None,
                 holds_override: dict | None = None) -> tuple[bool, list[str] | None, list[str]]:
    """Computes `(applies, projects, services)` for one blocking record, optionally scoped to `project`."""
    rh = holds_override if holds_override is not None else limits.record_holds(rec)
    if rh is not None:
        if project is not None:
            global_svcs = set(rh.get(limits.ALL) or ())
            proj_svcs = set(rh.get(project) or ())
            comb = (global_svcs | proj_svcs) & set(config.VALID_SERVICES)
            if not comb:
                return False, None, []
            svcs = [s for s in config.VALID_SERVICES if s in comb]
            projs = None if (global_svcs >= comb) else [project]
            return True, projs, svcs
        all_svcs = {s for v in rh.values() for s in v} & set(config.VALID_SERVICES)
        if not all_svcs:
            return False, None, []
        svcs = [s for s in config.VALID_SERVICES if s in all_svcs]
        projs = limits.scope_projects(rh)
        return True, projs, svcs
    raw_projs = rec.get("projects")
    projs_list = (sorted({p for p in raw_projs if isinstance(p, str) and p})
                  if isinstance(raw_projs, list) else None)
    raw_svcs = rec.get("services")
    svcs_set = set(config.normalize_services(raw_svcs if raw_svcs else def_svcs)) & set(config.VALID_SERVICES)
    if not svcs_set:
        return False, None, []
    svcs = [s for s in config.VALID_SERVICES if s in svcs_set]
    if isinstance(raw_projs, list) and not projs_list:
        return False, [], svcs
    if project is not None:
        if projs_list is not None and project not in projs_list:
            return False, None, []
        return True, (None if projs_list is None else [project]), svcs
    return True, projs_list, svcs


def _suspension_effective_holds(susp: dict, def_svcs: list[str]) -> dict[str, frozenset]:
    """Effective holds of a stored suspension record (supports both modern `holds` and legacy `projects`/`services`)."""
    rh = limits.record_holds(susp)
    if rh is not None:
        return rh
    svcs = frozenset(config.normalize_services(susp.get("services") or def_svcs)) & set(config.VALID_SERVICES)
    if not svcs:
        return {}
    raw_p = susp.get("projects")
    if isinstance(raw_p, list):
        valid_p = sorted({p for p in raw_p if isinstance(p, str) and p})
        return limits.normalize({p: svcs for p in valid_p})
    return {limits.ALL: svcs}


def _personal_blocking_holds_capability(email: str, state: dict, policy: dict, projects: list[str],
                                        def_svcs: list[str], *, now: dt.datetime) -> dict[str, frozenset]:
    """Holds that `email`'s personal/policy/per-member-group limits can actually enforce as `block` (0 RPCs)."""
    eff_lim = resolve_effective_limits(email, state, policy, now=now)
    checks = limits.build_checks(
        eff_lim,
        projects,
        eff_lim.get("project_defaults") or {},
        mode="auto",
        metered=policy.get("metered_surfaces") or config.VALID_SERVICES,
        default_services=def_svcs,
    )
    out: dict = {}
    for c_chk in checks:
        for sc_, sv_ in c_chk.denies().items():
            limits.add_hold(out, sc_, sv_)
    return limits.normalize(out)


def _pool_blocking_holds_capability(gid: str, email: str, state: dict, policy: dict, projects: list[str],
                                    def_svcs: list[str]) -> dict[str, frozenset]:
    """Holds that shared-pool group `gid` can actually enforce as `block` for `email` (honoring `sa_action`, 0 RPCs)."""
    pool_rule = (state.get("_group_pools") or {}).get(gid)
    if not isinstance(pool_rule, dict):
        return {}
    members = (state.get("_group_members") or {}).get(gid) or ()
    if email not in members:
        return {}
    rec_for_em = groups_svc.record_for(pool_rule, email)
    if rec_for_em is None:
        return {}
    peff = limits.merge_chain([("pool:" + gid, pool_rule)], defaults={}, default_action=None,
                              default_scope="total", project_defaults={})
    checks = limits.build_checks(
        peff,
        projects,
        {},
        mode="auto",
        metered=policy.get("metered_surfaces") or config.VALID_SERVICES,
        default_services=def_svcs,
    )
    out: dict = {}
    is_sa = identity.is_service_account(email)
    for c_chk in checks:
        c_svcs = c_chk.services
        c_act = c_chk.action
        if is_sa:
            c_act = limits.weaker(c_act, rec_for_em.get("_max_action"))
            if rec_for_em.get("_confirmed_services") is not None:
                c_svcs = c_svcs & frozenset(rec_for_em["_confirmed_services"])
                if not c_svcs:
                    c_act = limits.weaker(c_act, "notify")
        if c_act == "block" and c_svcs:
            limits.add_hold(out, c_chk.scope, c_svcs)
    return limits.normalize(out)


def _suspension_reasons_and_source_holds(u: dict, prev: dict | None, held: dict) -> tuple[list[str], dict[str, dict]]:
    """Computes strictly blocking suspension `reasons` and per-source `source_holds` bounded by `held`."""
    bsrc = u.get("_blocking_sources") if isinstance(u.get("_blocking_sources"), dict) else {}
    prev_sh = prev.get("source_holds") if (isinstance(prev, dict) and isinstance(prev.get("source_holds"), dict)) else {}
    prev_reasons = [r for r in ((prev or {}).get("reasons") or ()) if isinstance(r, str) and r]

    p_h = limits.within(bsrc.get("personal_holds") or {}, held)
    p_holdable = bsrc.get("personal_holdable") or {}
    if isinstance(prev_sh.get("policy"), dict) and p_holdable:
        p_h = limits.merge(p_h, limits.within(limits.from_public(prev_sh["policy"]), limits.within(p_holdable, held)))

    pool_holds_map: dict[str, dict] = {}
    all_gids = sorted(
        set((bsrc.get("pool_holds") or {}).keys())
        | set((bsrc.get("pool_holdable") or {}).keys())
        | {k[6:] for k in prev_sh if isinstance(k, str) and k.startswith("group:") and k[6:]}
    )
    for gid in all_gids:
        g_h = limits.within((bsrc.get("pool_holds") or {}).get(gid) or {}, held)
        g_holdable = (bsrc.get("pool_holdable") or {}).get(gid) or {}
        if isinstance(prev_sh.get("group:" + gid), dict) and g_holdable:
            g_h = limits.merge(
                g_h, limits.within(limits.from_public(prev_sh["group:" + gid]), limits.within(g_holdable, held)),
            )
        if g_h:
            pool_holds_map[gid] = g_h

    source_holds: dict[str, dict] = {}
    reasons: list[str] = []
    if p_h:
        source_holds["policy"] = limits.to_public(p_h)
        p_rs = [r for r in (bsrc.get("personal_reasons") or ())
                if isinstance(r, str) and r and not r.startswith("group:")]
        if not p_rs:
            p_rs = [r for r in prev_reasons if not r.startswith("group:")]
        for r in p_rs:
            if r not in reasons:
                reasons.append(r)
    for gid, g_h in sorted(pool_holds_map.items()):
        source_holds["group:" + gid] = limits.to_public(g_h)
        tag = "group:" + gid
        if tag not in reasons:
            reasons.append(tag)

    if held and not source_holds and prev_reasons:
        prev_personal = [r for r in prev_reasons if not r.startswith("group:")]
        prev_groups = [r[6:] for r in prev_reasons if r.startswith("group:") and r[6:]]
        if prev_personal and p_holdable:
            leg_p = limits.within(held, p_holdable)
            if leg_p:
                source_holds["policy"] = limits.to_public(leg_p)
                reasons.extend(prev_personal)
        for gid in sorted(set(prev_groups)):
            g_holdable = (bsrc.get("pool_holdable") or {}).get(gid) or {}
            if g_holdable:
                leg_g = limits.within(held, g_holdable)
                if leg_g:
                    source_holds["group:" + gid] = limits.to_public(leg_g)
                    tag = "group:" + gid
                    if tag not in reasons:
                        reasons.append(tag)
    return reasons, source_holds


_BLOCKING_LAYER_ORDER = {
    "user_manual_block": 0,
    "user_block_rule": 1,
    "group_block": 2,
    "group_block_rule": 3,
    "model_policy_violation": 4,
    "auto_suspension": 5,
    "group_shared_pool": 6,
    "project_hard_cap": 7,
}


def compute_blocking_layers(
    ctx,
    email: str,
    *,
    state: dict | None = None,
    policy: dict | None = None,
    pdoc: dict | None = None,
    prot=None,
    now: dt.datetime | None = None,
    project: str | None = None,
    project_cap_blocks: dict[str, dict] | None = None,
    row: dict | None = None,
    include_suspension: bool = True,
) -> list[dict]:
    """Authoritative multi-layer blocking explainer for a single identity.

    Returns a deterministically ordered list of active blocking layer objects (empty list when not blocked).
    Protected service accounts (builtin control-plane, Google-managed ServiceAgents, registered) ALWAYS return `[]`.
    Expired blocks/rules/suspensions, notify-only/lifted/exempt project hard caps, and unapplied group blocks never
    appear. Reuses pre-loaded `state`, `policy`, `pdoc`, and `prot` so list endpoints perform zero extra GCP RPCs.
    """
    if not email:
        return []
    now = now or utcnow()
    policy = effective_policy(ctx) if policy is None else policy
    if not isinstance(state, dict) or not state.get("_groups_expanded"):
        if isinstance(state, dict) and state:
            state = groups_svc.expand_state(ctx, state, now=now, policy=policy)
        else:
            state = _load_user_caps_state(ctx, policy=policy, now=now)
    prot_obj = prot if prot is not None else protection.of_state(state)
    if prot_obj.reason(email):
        return []

    def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
    layers: list[dict] = []

    # 1. Active block record (user manual block, group block(s), and/or model_policy violation/overlay)
    raw_blk = (state.get("blocks") or {}).get(email)
    eblk = effective_block_record(raw_blk, now)
    if isinstance(eblk, dict):
        src = str(eblk.get("source") or "manual")
        if src.startswith("group:"):
            gids = limits.source_groups(src)
            gblocks_all = state.get("_group_blocks_all") or {}
            for gid in gids:
                graw = groups_svc.record_for(gblocks_all.get(gid), email, is_block=True)
                rec_use = graw if (isinstance(graw, dict) and not _rule_expired(graw, now)) else eblk
                ok, projs, svcs = _layer_scope(rec_use, def_svcs, project=project)
                if ok:
                    layers.append({
                        "layer": "group_block",
                        "source": "group:" + gid,
                        "projects": projs,
                        "services": svcs,
                        "until": rec_use.get("until") or None,
                        "reason": _safe_layer_reason(rec_use.get("reason") or rec_use.get("note"),
                                                     "Group block (%s)" % gid),
                    })
        elif src == "model_policy" and not isinstance(eblk.get("model_overlay"), dict):
            ok, projs, svcs = _layer_scope(eblk, def_svcs, project=project)
            if ok:
                layers.append({
                    "layer": "model_policy_violation",
                    "source": "model_policy",
                    "projects": projs,
                    "services": svcs,
                    "until": eblk.get("until") or None,
                    "reason": _safe_layer_reason(eblk.get("reason"), "Model policy violation"),
                })
        elif isinstance(eblk.get("model_overlay"), dict):
            man_holds = limits.from_public(eblk.get("manual_holds"))
            if man_holds and not _rule_expired(eblk, now):
                ok, projs, svcs = _layer_scope(eblk, def_svcs, project=project, holds_override=man_holds)
                if ok:
                    layers.append({
                        "layer": "user_manual_block",
                        "source": "manual",
                        "projects": projs,
                        "services": svcs,
                        "until": eblk.get("until") or None,
                        "reason": _safe_layer_reason(eblk.get("reason"), "Manual block"),
                    })
            ov = eblk["model_overlay"]
            ov_holds = limits.from_public(ov.get("holds"))
            if ov_holds and not _rule_expired(ov, now):
                ok, projs, svcs = _layer_scope(ov, def_svcs, project=project, holds_override=ov_holds)
                if ok:
                    layers.append({
                        "layer": "model_policy_violation",
                        "source": "model_policy",
                        "projects": projs,
                        "services": svcs,
                        "until": ov.get("until") or None,
                        "reason": _safe_layer_reason(ov.get("reason"), "Model policy violation"),
                    })
        else:
            ok, projs, svcs = _layer_scope(eblk, def_svcs, project=project)
            if ok:
                layers.append({
                    "layer": "user_manual_block",
                    "source": "manual",
                    "projects": projs,
                    "services": svcs,
                    "until": eblk.get("until") or None,
                    "reason": _safe_layer_reason(eblk.get("reason") or eblk.get("note"), "Manual block"),
                })

    # 2. Active block rule (user_block_rule or group_block_rule(s))
    rule = (state.get("rules") or {}).get(email)
    if isinstance(rule, dict) and rule.get("type") == "block" and not _rule_expired(rule, now):
        rsrc = str(rule.get("source") or "")
        if rsrc.startswith("group:"):
            gids = limits.source_groups(rsrc)
            grules_all = state.get("_group_rules_all") or {}
            for gid in gids:
                graw = groups_svc.record_for(grules_all.get(gid), email)
                rec_use = graw if (isinstance(graw, dict) and graw.get("type") == "block"
                                   and not _rule_expired(graw, now)) else rule
                ok, projs, svcs = _layer_scope(rec_use, def_svcs, project=project)
                if ok:
                    layers.append({
                        "layer": "group_block_rule",
                        "source": "group:" + gid,
                        "projects": projs,
                        "services": svcs,
                        "until": rec_use.get("until") or None,
                        "reason": _safe_layer_reason(rec_use.get("note") or rec_use.get("reason"),
                                                     "Group block rule (%s)" % gid),
                    })
        else:
            ok, projs, svcs = _layer_scope(rule, def_svcs, project=project)
            if ok:
                layers.append({
                    "layer": "user_block_rule",
                    "source": "user_rule",
                    "projects": projs,
                    "services": svcs,
                    "until": rule.get("until") or None,
                    "reason": _safe_layer_reason(rule.get("note") or rule.get("reason"), "User block rule"),
                })

    # 3. Active auto_suspension / group_shared_pool
    urule_own = (state.get("_user_rules") or {}).get(email)
    user_allow = isinstance(urule_own, dict) and urule_own.get("type") == "allow" and not _rule_expired(urule_own, now)
    eff_allow = isinstance(rule, dict) and rule.get("type") == "allow" and not _rule_expired(rule, now)
    stale_susp = bool(isinstance(row, dict) and row.get("stale_suspension"))
    susp = (row.get("suspension") if isinstance(row, dict) else (state.get("suspensions") or {}).get(email))
    if (include_suspension and not stale_susp and not user_allow
            and isinstance(susp, dict) and not _suspension_ended(susp, now)):
        susp_holds = _suspension_effective_holds(susp, def_svcs)
        if susp_holds:
            susp_until = susp.get("until") or None
            susp_projs = sorted(set(ctx.all_projects or ()) | {p for p in susp_holds if p != limits.ALL})
            personal_cap_holds = ({} if eff_allow
                                  else _personal_blocking_holds_capability(email, state, policy, susp_projs,
                                                                           def_svcs, now=now))
            raw_reasons = [r for r in (susp.get("reasons") or ()) if isinstance(r, str) and r]
            personal_reasons: list[str] = []
            pool_gids: list[str] = []
            for r_item in raw_reasons:
                if r_item.startswith("group:"):
                    gid = r_item[6:]
                    if gid and gid not in pool_gids:
                        pool_gids.append(gid)
                elif r_item not in personal_reasons:
                    personal_reasons.append(r_item)
            raw_sh = susp.get("source_holds") if isinstance(susp.get("source_holds"), dict) else None
            if raw_sh:
                p_raw_h = limits.from_public(raw_sh.get("policy")) if isinstance(raw_sh.get("policy"), dict) else {}
                p_eff_h = limits.within(limits.within(p_raw_h, susp_holds), personal_cap_holds) if p_raw_h else {}
                if p_eff_h:
                    ok, projs, svcs = _layer_scope(susp, def_svcs, project=project, holds_override=p_eff_h)
                    if ok:
                        reason_txt = ("Auto-suspended: %s cap exceeded" % ", ".join(personal_reasons)
                                      if personal_reasons else "Auto-suspended: spend or usage cap exceeded")
                        layers.append({
                            "layer": "auto_suspension",
                            "source": "policy",
                            "projects": projs,
                            "services": svcs,
                            "until": susp_until,
                            "reason": _safe_layer_reason(reason_txt, "Auto-suspended: cap exceeded"),
                        })
                sh_pool_gids = sorted(k[6:] for k in raw_sh
                                      if isinstance(k, str) and k.startswith("group:") and k[6:])
                for gid in sh_pool_gids:
                    g_raw_h = limits.from_public(raw_sh.get("group:" + gid))
                    if not g_raw_h:
                        continue
                    g_cap_h = _pool_blocking_holds_capability(gid, email, state, policy, susp_projs, def_svcs)
                    g_eff_h = limits.within(limits.within(g_raw_h, susp_holds), g_cap_h) if g_cap_h else {}
                    if g_eff_h:
                        ok, projs, svcs = _layer_scope(susp, def_svcs, project=project, holds_override=g_eff_h)
                        if ok:
                            layers.append({
                                "layer": "group_shared_pool",
                                "source": "group:" + gid,
                                "projects": projs,
                                "services": svcs,
                                "until": susp_until,
                                "reason": _safe_layer_reason("Group shared pool cap exceeded (%s)" % gid,
                                                             "Group shared pool cap exceeded"),
                            })
            else:
                if (personal_reasons or not pool_gids) and personal_cap_holds:
                    p_eff_h = limits.within(susp_holds, personal_cap_holds)
                    if p_eff_h:
                        ok, projs, svcs = _layer_scope(susp, def_svcs, project=project, holds_override=p_eff_h)
                        if ok:
                            reason_txt = ("Auto-suspended: %s cap exceeded" % ", ".join(personal_reasons)
                                          if personal_reasons else "Auto-suspended: spend or usage cap exceeded")
                            layers.append({
                                "layer": "auto_suspension",
                                "source": "policy",
                                "projects": projs,
                                "services": svcs,
                                "until": susp_until,
                                "reason": _safe_layer_reason(reason_txt, "Auto-suspended: cap exceeded"),
                            })
                for gid in sorted(pool_gids):
                    g_cap_h = _pool_blocking_holds_capability(gid, email, state, policy, susp_projs, def_svcs)
                    g_eff_h = limits.within(susp_holds, g_cap_h) if g_cap_h else {}
                    if g_eff_h:
                        ok, projs, svcs = _layer_scope(susp, def_svcs, project=project, holds_override=g_eff_h)
                        if ok:
                            layers.append({
                                "layer": "group_shared_pool",
                                "source": "group:" + gid,
                                "projects": projs,
                                "services": svcs,
                                "until": susp_until,
                                "reason": _safe_layer_reason("Group shared pool cap exceeded (%s)" % gid,
                                                             "Group shared pool cap exceeded"),
                            })

    # 4. Active enforced project_hard_cap(s) (non-exempt, not notify, not lifted)
    if project_cap_blocks is None:
        from . import spend_caps
        cand = [project] if project is not None else list(ctx.all_projects or ())
        project_cap_blocks = spend_caps.active_project_cap_blocks_for_user(
            ctx, email, cand, policy=policy, now=now, pdoc=pdoc, prot=prot_obj, allow_rpc=False,
        )
    for pid in sorted(project_cap_blocks or ()):
        if project is not None and pid != project:
            continue
        info = project_cap_blocks[pid]
        svcs = [s for s in config.VALID_SERVICES if s in set(info.get("services") or ())]
        if not svcs:
            continue
        amt = info.get("amount")
        cur = info.get("currency") or "USD"
        reason_txt = ("Project hard cap enforced on %s (%s %s)" % (pid, amt, cur)
                      if amt is not None else "Project hard cap enforced on %s" % pid)
        layers.append({
            "layer": "project_hard_cap",
            "source": "project_cap:" + pid,
            "projects": [pid],
            "services": svcs,
            "until": info.get("restore_at") or None,
            "reason": _safe_layer_reason(reason_txt, "Project hard cap enforced"),
        })

    layers.sort(key=lambda item: (_BLOCKING_LAYER_ORDER.get(item["layer"], 99), item["source"]))
    return layers


def _attach_blocking_layers(pub: dict, layers: list[dict]) -> dict:
    pub["blocking_layers"] = layers
    pub["blocking_layer_count"] = len(layers)
    pub["multi_layer_blocked"] = len(layers) >= 2
    return pub


def _apply_project_cap_overlay(ctx, pub: dict, *, policy: dict, now: dt.datetime | None = None,
                               pdoc: dict | None = None, prot=None,
                               precomputed: dict[str, dict] | None = None,
                               allow_rpc: bool = True) -> dict:
    """Overlays active enforced `log_iam_deny` project hard caps onto a public user-cap view without
    polluting internal enforcement rows (user-level `allow` rules do NOT exempt from Project Hard Caps)."""
    from . import spend_caps
    out = dict(pub)
    email = out.get("email") or ""
    if precomputed is not None:
        pblocks = dict(precomputed)
    else:
        cand = [pr_.get("project") for pr_ in (out.get("projects") or []) if isinstance(pr_, dict) and pr_.get("project")]
        all_enforced = spend_caps.active_enforced_project_ids(ctx, policy=policy, now=now, pdoc=pdoc)
        if ctx.all_projects and set(all_enforced) >= set(ctx.all_projects):
            cand = list(ctx.all_projects)
        pblocks = spend_caps.active_project_cap_blocks_for_user(
            ctx, email, cand, policy=policy, now=now, pdoc=pdoc, prot=prot, allow_rpc=allow_rpc,
        )
    if not pblocks:
        out["project_cap_enforced"] = False
        return out

    out["project_cap_enforced"] = True
    out["project_cap_projects"] = sorted(pblocks)
    first_pid = sorted(pblocks)[0]
    first_info = pblocks[first_pid]

    bp = {p: set(v or ()) for p, v in (out.get("blocked_projects") or {}).items()}
    eff_svcs = set(out.get("effective_blocked_services") or ())
    eff_global = set(out.get("blocked_services") or ())
    for pid, info in pblocks.items():
        svcs = set(info.get("services") or ())
        eff_svcs |= svcs
        rem = svcs - eff_global
        if rem:
            bp.setdefault(pid, set()).update(rem)
    out["blocked_projects"] = {p: sorted(v) for p, v in sorted(bp.items()) if v}
    out["effective_blocked_services"] = sorted(eff_svcs)

    new_projects = []
    seen_p = set()
    for pr_ in out.get("projects") or []:
        p_out = dict(pr_)
        pid = p_out.get("project")
        if pid in pblocks:
            seen_p.add(pid)
            info = pblocks[pid]
            p_out["project_cap_enforced"] = True
            p_out["project_cap_block_source"] = info["source"]
            p_out["blocked_services"] = sorted(set(p_out.get("blocked_services") or ()) | set(info.get("services") or ()))
            if p_out.get("status") not in ("blocked", "suspended"):
                p_out["status"] = "blocked"
            if p_out.get("enforcement_status") in (None, "none"):
                p_out["enforcement_status"] = "enforced"
        else:
            p_out["project_cap_enforced"] = False
        new_projects.append(p_out)
    out["projects"] = new_projects

    if out.get("status") not in ("blocked", "suspended"):
        out["status"] = "blocked"
        out["status_scope"] = ("all" if (ctx.all_projects and set(pblocks) >= set(ctx.all_projects)) else "projects")
        out["block_source"] = first_info["source"]
        if not out.get("restore_at"):
            out["restore_at"] = first_info.get("restore_at")
        if out.get("enforcement_status") in (None, "none"):
            out["enforcement_status"] = "enforced"
    return out


def list_user_caps(ctx) -> dict:
    """GET /v1/caps/users?status=&email=&project=&multi_project=&fresh=&limit=&cursor="""
    from . import spend_caps
    status_f = (ctx.params.get("status") or "").strip().lower()
    if status_f and status_f not in ("active", "over_cap", "suspended", "blocked"):
        raise ApiError("bad_request", "Parameter 'status' must be active, over_cap, suspended, or blocked.")
    project_f = (ctx.params.get("project") or "").strip().lower()
    if project_f and project_f != "all":
        if not config.valid_project(project_f):
            raise ApiError("bad_request", "Invalid project id '%s'." % project_f)
        if project_f not in ctx.all_projects:
            raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % project_f)
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    now = utcnow()
    payload, internal = compute_caps_status(ctx, fresh=fresh)
    pdoc, _ = ctx.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=fresh)
    pol = internal.get("policy") or effective_policy(ctx)
    state = internal.get("state") or {}
    prot = protection.of_state(state)
    all_rows = []
    for r in payload["users"]:
        pub = _apply_project_cap_overlay(
            ctx, _public_user_cap(r), policy=pol, now=now, pdoc=pdoc, prot=prot, allow_rpc=False,
        )
        layers = compute_blocking_layers(
            ctx, r["email"], state=state, policy=pol, pdoc=pdoc, prot=prot, now=now, row=r,
        )
        all_rows.append(_attach_blocking_layers(pub, layers))
    rows = list(all_rows)
    if status_f:
        rows = [r for r in rows if r["status"] == status_f]
    raw_email_f = (ctx.params.get("email") or "").strip()
    email_f = (identity.cleanup_key(raw_email_f) or raw_email_f.lower()) if raw_email_f else ""
    if email_f:
        rows = [r for r in rows if r["email"] == email_f]
    if project_f and project_f != "all":
        rows = [r for r in rows if any(p["project"] == project_f for p in r.get("projects") or [])]
    if str(ctx.params.get("multi_project") or "").lower() in ("1", "true"):
        rows = [r for r in rows if r.get("multi_project")]
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=500)
    page["period"] = payload["period"]
    page["cost_basis"] = payload.get("cost_basis") or "unavailable"
    page["pricing_fallback"] = bool(payload.get("pricing_fallback"))
    page["deny_read"] = payload.get("deny_read") or {"stale": False, "stale_attachments": []}
    page["summary"] = {
        "total": len(all_rows),
        "active": sum(1 for r in all_rows if r["status"] == "active"),
        "over_cap": sum(1 for r in all_rows if r["status"] == "over_cap"),
        "suspended": sum(1 for r in all_rows if r["status"] == "suspended"),
        "blocked": sum(1 for r in all_rows if r["status"] == "blocked"),
    }
    return page


def get_user_cap_snapshot(ctx, email: str, *, fresh: bool = False, now: dt.datetime | None = None) -> dict:
    from . import spend_caps
    now = now or utcnow()
    payload, internal = compute_caps_status(ctx, fresh=fresh)
    pdoc, _ = ctx.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=fresh)
    pol_eff = internal.get("policy") or effective_policy(ctx)
    state_int = internal.get("state") or {}
    prot_obj = protection.of_state(state_int)
    for row in payload["users"]:
        if row["email"] == email:
            pub = dict(_public_user_cap(row), period=payload["period"])
            lim_d = pub.get("limit") or {}
            has_top_cap = any(float(lim_d.get(k) or 0) > 0 for k in ("cost_cap", "token_cap", "request_cap"))
            has_proj_cap = any(isinstance(p.get("limit"), dict) for p in (pub.get("projects") or []))
            has_svc_cap = bool(pub.get("service_caps"))
            has_pool = bool(pub.get("group_pools"))
            if not (has_top_cap or has_proj_cap or has_svc_cap or has_pool):
                pub["utilization_pct"] = None
            pub = _apply_project_cap_overlay(ctx, pub, policy=pol_eff, now=now, pdoc=pdoc, prot=prot_obj)
            layers = compute_blocking_layers(
                ctx, email, state=state_int, policy=pol_eff, pdoc=pdoc, prot=prot_obj, now=now, row=row,
            )
            return _attach_blocking_layers(pub, layers)
    pol = payload["policy"]
    state = internal.get("state") or {}
    mode = pol.get("enforcement_mode")
    rule, mblock, mem, my_pools, state = groups_svc.resolve_effective_rule(ctx, email, state, internal["policy"])
    eff = resolve_effective_limits(email, state, internal["policy"])
    src_meta = policy_source_metadata(email, rule, mblock, eff, internal["policy"], state)
    prot_reason = protection.of_state(state).reason(email)
    cap_scope = eff["scope"]
    pol = dict(pol, cost_cap=eff["cost_cap"], token_cap=eff["token_cap"], request_cap=eff["request_cap"])
    currency = pol["currency"]
    has_cap = any((pol["cost_cap"] > 0, pol["token_cap"] > 0, pol["request_cap"] > 0))
    lim = {
        "cost_cap": pol["cost_cap"] if pol["cost_cap"] > 0 else None,
        "token_cap": pol["token_cap"] if pol["token_cap"] > 0 else None,
        "request_cap": pol["request_cap"] if pol["request_cap"] > 0 else None,
        "currency": currency,
    }
    if cap_scope == "per_project":
        lim["applies"] = "per_project"
    rem = ({"cost": None, "tokens": None, "requests": None} if cap_scope == "per_project" else {
        "cost": pol["cost_cap"] if pol["cost_cap"] > 0 else None,
        "tokens": pol["token_cap"] if pol["token_cap"] > 0 else None,
        "requests": pol["request_cap"] if pol["request_cap"] > 0 else None,
    })
    zero_prec = {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
                 "total_tokens": 0, "by_model": {}, "last_active": None}
    project_rows = []
    for p in sorted((eff.get("project_caps") or {}).keys()):
        lim_src = eff["project_caps"][p]
        pc = float(lim_src.get("cost_cap") or 0.0)
        pt = int(lim_src.get("token_cap") or 0)
        pr = int(lim_src.get("request_cap") or 0)
        p_has_cap = any((pc > 0, pt > 0, pr > 0))
        project_rows.append({
            "project": p,
            "status": "active",
            "over_cap": False,
            "over_cap_reasons": [],
            "utilization_pct": 0.0 if p_has_cap else None,
            "limit": dict(_limit_view(pc, pt, pr, currency), source=lim_src.get("source") or "group_project_cap"),
            "usage": _usage_view(zero_prec, 0.0, False, currency),
            "quota_breakdown": pricing_svc.empty_quota_breakdown(
                exclude_included_quota=bool(pol.get("exclude_included_quota", False)),
            ),
            "remaining": _remaining(pc, pt, pr, zero_prec, 0.0),
            "blocked_services": [],
            "enforcement_status": "none",
        })
    if (rule or {}).get("type") == "allow":
        util_pct = None
    elif cap_scope == "total" and has_cap:
        util_pct = 0.0
    elif any(pr_["utilization_pct"] is not None for pr_ in project_rows):
        util_pct = 0.0
    else:
        util_pct = None
    block_src = mblock or (rule if (rule or {}).get("type") == "block" else None)
    snap_out = {
        "email": email,
        "uid": identity.uid_for(email),
        "status": "active",
        "status_scope": None,
        "block_source": None,
        "blocked_services": [],
        "blocked_projects": {},
        "effective_blocked_services": [],
        "enforcement_status": "none",
        "restore_propagation": None,
        "pending_blocked_services": [],
        "pending_blocked_projects": {},
        "over_cap": False,
        "over_scope": None,
        "cap_scope": cap_scope,
        "projects": project_rows,
        "multi_project": False,
        "over_cap_reasons": [],
        "utilization_pct": util_pct,
        "limit": lim,
        "usage": {
            "requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
            "total_tokens": 0, "estimated_cost": 0.0, "cost_partial": False,
            "currency": currency, "last_active": None,
        },
        "cost_basis": payload.get("cost_basis") or "unavailable",
        "pricing_fallback": bool(payload.get("pricing_fallback")),
        "quota_breakdown": pricing_svc.empty_quota_breakdown(
            exclude_included_quota=bool(pol.get("exclude_included_quota", False)),
        ),
        "remaining": rem,
        "restore_at": None,
        "rule": rule_view(rule, mode),
        "rule_source": (rule or {}).get("source") or ("user" if rule else "policy"),
        "effective_source": src_meta["effective_source"],
        "matched_group_id": src_meta["matched_group_id"],
        "matched_group_name": src_meta["matched_group_name"],
        "matched_group_priority": src_meta["matched_group_priority"],
        "compared_to_default": src_meta["compared_to_default"],
        "groups": list(mem),
        "group_pools": list(my_pools),
        "principal_type": identity.principal_type(email),
        "protected": bool(prot_reason),
        "protected_reason": prot_reason,
        "google_agent_suspected": bool(not prot_reason and identity.google_agent_suspected(email)),
        "metered_services": list(eff["metered_services"] or pol["metered_surfaces"]),
        "unmetered_requests": None,
        "amount_incomplete": False,
        "unapplied_services": [],
        "confirmation_pending": False,
        "unapplied_group_blocks": [],
        "dormant_records": list((state.get("_dormant") or {}).get(email) or []),
        **_action_fields(None, eff, project_rows, [], {}, 0.0, [], mode=mode, rule=rule, block_src=block_src),
        "period": payload["period"],
    }
    snap_out = _apply_project_cap_overlay(ctx, snap_out, policy=pol_eff, now=now, pdoc=pdoc, prot=prot_obj)
    layers = compute_blocking_layers(
        ctx, email, state=state, policy=pol_eff, pdoc=pdoc, prot=protection.of_state(state), now=now,
    )
    return _attach_blocking_layers(snap_out, layers)


def get_user_cap(ctx) -> dict:
    """GET /v1/caps/users/{email}"""
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    return dict(get_user_cap_snapshot(ctx, email, fresh=fresh), object="user_cap")


def direct_target(ctx, *, removing: bool = False) -> str:
    """The identity named in the path. For writes that can limit or block it, a protected service account is refused
    (409 `protected_principal`); operations that only remove restrictions always work (`removing`)."""
    raw = ctx.path_params.get("email") or ""
    if removing:
        email = identity.cleanup_key(raw)
    else:
        protection.refuse_if_protected(ctx, raw)
        email = identity.person_key(raw)
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    return email


def _prepare_service_account_rule(ctx, email: str, rule: dict, policy: dict, previous: dict | None) -> None:
    """Defaults and confirmation for a cap rule that names a service account."""
    if rule["type"] == "block":
        rule["settled"] = True      # confirmed below; freeze_service_account_rules looks at older rules only
    if rule["type"] == "limit" and rule.get("on_limit") is None:
        rule["on_limit"] = "notify"
        if limits.can_block(previous) and not limits.can_block(rule):
            ctx.warn("caps", "on_limit_defaulted_to_notify",
                     "'on_limit' was omitted: this service account is no longer blocked at the limit, only alerted on. "
                     "Send on_limit=block to block it.")
    if not limits.can_block(rule):
        return
    if rule["type"] == "limit":
        # What is confirmed now must not grow when the global service lists change later.
        rule["metered_services"] = list(rule.get("metered_services") or policy.get("metered_surfaces")
                                        or config.VALID_SERVICES)
        if rule.get("services") is None:
            rule["services"] = list(rule["metered_services"] if limits.uses_own_metering(rule, policy)
                                    else policy.get("default_block_services") or config.VALID_SERVICES)
    from . import sa_impact
    sa_impact.require(ctx, [email], what="This rule can block service account '%s' on %s" % (
        email, ", ".join(limits.rule_services(rule, policy.get("default_block_services")))))


def hold_legacy_rules(ctx, emails, *, projects=None) -> list[str]:
    """For an unblock, which is never refused and must not be undone by a rule nobody confirmed: puts the rules from
    before 1.9.0 of these service accounts on hold (`confirmation_pending`). `emails`: only accounts this unblock really
    frees; a limit that is not in the way stays as it is. `projects`: freed there only, the rest stays denied. Returns
    the accounts whose rule is held."""
    emails = [em for em in emails if identity.is_service_account(em)]
    if not emails or not identity.service_account_subjects():
        return []
    freeze_service_account_rules(ctx, hold=emails, hold_projects=projects)
    rules = _dict_field(ctx.store.load(USER_CAPS_DOC)[0], "rules")
    return sorted(em for em in emails if isinstance(rules.get(em), dict) and rules[em].get("confirmation_pending"))


def _pending_sa_freeze(ctx, doc: dict, *, hold=(), hold_projects=None, policy: dict | None = None) -> dict:
    policy = effective_policy(ctx) if policy is None else policy
    metered = list(policy.get("metered_surfaces") or config.VALID_SERVICES)
    blocked = list(policy.get("default_block_services") or config.VALID_SERVICES)
    now = utcnow()
    groups = groups_svc.load_groups(ctx)

    def decided_elsewhere(d, em: str) -> bool:
        block, susp = _dict_field(d, "blocks").get(em), _dict_field(d, "suspensions").get(em)
        if isinstance(block, dict) and not _rule_expired(block, now):
            return True
        for gid, gblock in _dict_field(d, "group_blocks").items():
            if (isinstance(gblock, dict) and gblock.get("service_account_action") is None and not _rule_expired(gblock, now)
                    and em in groups_svc.effective_members(groups.get(gid) or {})):
                return True
        return bool(isinstance(susp, dict) and not _suspension_ended(susp, now) and _only_groups(susp, set(groups)))

    def shadowed_block_rule(d, em: str, rule: dict) -> dict | None:
        block = _dict_field(d, "blocks").get(em)
        if not isinstance(block, dict) or _rule_expired(block, now):
            return None
        per_project = all(enforcers.attachment_project(ap) for ap in enforcers.attachment_points(ctx))
        mine, theirs = rule.get("projects"), block.get("projects")
        if mine is None:
            left = [] if theirs is None else ([p for p in ctx.all_projects if p not in theirs] if per_project else None)
        else:
            left = ([] if per_project else list(mine)) if theirs is None else [p for p in mine if p not in theirs]
        if left is None or left == mine:
            return None
        kept = dict(rule, projects=left) if left else {"type": "limit"}
        return dict(kept, settled=True, confirmation_pending=True, held=rule)

    out = {}
    for em, rec in _dict_field(doc, "rules").items():
        rule = limits.decode_rule(rec)
        if (isinstance(rule, dict) and identity.is_service_account(em) and rule.get("type") == "block"
                and not rule.get("settled") and not _rule_expired(rule, now)):
            out[em] = shadowed_block_rule(doc, em, rule) or dict(rule, settled=True)
        if (isinstance(rule, dict) and identity.is_service_account(em) and rule.get("type") == "limit"
                and limits.can_block(rule)):
            fixed = dict(rule)
            fixed["services"] = rule.get("services") or rule.get("metered_services") or blocked
            fixed["metered_services"] = rule.get("metered_services") or metered
            if rule.get("on_limit") is None and em in hold:
                before = rule.get("released")
                fixed.update(settled=True, confirmation_pending=True,
                             released=True if (hold_projects is None or before is True) else
                             sorted(set(before or ()) | set(hold_projects)))
            elif rule.get("on_limit") is None and not rule.get("settled"):
                fixed["settled"] = True
                susp = _dict_field(doc, "suspensions").get(em)
                if decided_elsewhere(doc, em):
                    fixed["confirmation_pending"] = True
                elif isinstance(susp, dict) and limits.record_holds(susp) is None and not _suspension_ended(susp, now):
                    fixed["keeps_suspension"] = True
            if fixed != rule:
                out[em] = limits.encode_rule(fixed)
    return out


def has_pending_sa_freeze(ctx) -> bool:
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    return bool(_pending_sa_freeze(ctx, doc))


def freeze_service_account_rules(ctx, *, hold=(), hold_projects=None, policy: dict | None = None) -> None:
    """Rules written before 1.9.0 that name a service account keep blocking exactly the services they blocked until
    now: the service lists they inherited are written into the rule.

    Such a rule keeps following `enforcement_mode` when it decided what happens to the account. When a block of the
    account, a block of its group or a shared pool decided instead, an exceeded rule denied nothing of its own; applying
    it now would block more than anybody ever saw. It is marked `confirmation_pending`: it keeps what is denied at this
    moment, adds nothing, and is listed in the readiness report until somebody saves it again. Idempotent; `settled`
    marks the rules that were looked at (a rule saved by an older version later has no mark)."""
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    if not _pending_sa_freeze(ctx, doc, hold=hold, hold_projects=hold_projects, policy=policy):
        return

    changed: dict = {}

    def save(cur):
        changed.clear()
        changed.update(_pending_sa_freeze(ctx, cur, hold=hold, hold_projects=hold_projects, policy=policy))
        if changed:
            cur["rules"] = dict(_dict_field(cur, "rules"), **changed)
        return cur
    ctx.store.mutate(USER_CAPS_DOC, save)
    for em, rec in changed.items():
        if rec.get("confirmation_pending"):
            audit.write_audit(ctx, "service_account.rule_needs_confirmation", target=em,
                              details={"services": (rec.get("held") or rec).get("services"),
                                       "reason": "another block decided until now"})


def _raw_workforce_for_target(ctx, email: str) -> str | None:
    """Returns the canonical Workforce Identity URI for EVERY WIF subject (both mixed-case and lowercase) so
    all v1.12 writes stamp `raw_principal` and can never be confused with unhinted pre-v1.12 records."""
    if not identity.is_workforce_key(email):
        return None
    raw = str((ctx.path_params or {}).get("email") or "").strip()
    uri = identity.principal_uri(raw) if raw else None
    if uri and identity.cleanup_key(uri) == email:
        return uri
    return identity.principal_uri(email)


def _require_override_scope(ctx, detail: str) -> None:
    """Creating, modifying, or deleting a type='block'/'allow' override directly mutates IAM Deny and
    requires `users:write` (or `admin`) in addition to `caps:write`."""
    if getattr(ctx, "read_only_preview", False):
        return
    caller = getattr(ctx, "caller", None)
    if caller is not None and not caller.has_scope("users:write"):
        raise ApiError(
            "insufficient_scope",
            "%s requires both 'caps:write' and 'users:write' scopes." % detail,
            status=403,
        )


@sa_exposure.asks_first()
def put_user_cap(ctx, *, expected_updated_at=_UNSET, expected_fingerprint=_UNSET) -> dict:
    """PUT /v1/caps/users/{email}: sets an individual spend cap or allow/block override."""
    body = ctx.body or {}
    rtype = str(body.get("type") or "limit").strip().lower()
    if rtype not in ("limit", "allow", "block"):
        raise ApiError("bad_request", "Field 'type' must be 'limit', 'allow', or 'block'.")
    if rtype in ("block", "allow"):
        _require_override_scope(ctx, "Setting a type='%s' user override" % rtype)
    email = direct_target(ctx)
    policy = effective_policy(ctx)
    now_chk = utcnow()
    caller = getattr(ctx, "caller", None)

    def _active_group_block_rule(doc_in: dict, own_dec: dict | None) -> dict | None:
        if isinstance(own_dec, dict) and not _rule_expired(own_dec, now_chk):
            return None
        eff_r, _mb, _mem, _pools, _st = groups_svc.resolve_effective_rule(
            ctx, email, _state_from_doc(doc_in), policy, now=now_chk
        )
        if isinstance(eff_r, dict) and eff_r.get("type") == "block" and str(eff_r.get("source") or "").startswith("group:"):
            return eff_r
        return None

    if not getattr(ctx, "read_only_preview", False) and caller is not None and not caller.has_scope("users:write"):
        stored_chk, _ = ctx.store.load(USER_CAPS_DOC, fresh=True)
        cur_chk = limits.decode_rule(dict_field(stored_chk, "rules", doc_name=USER_CAPS_DOC).get(email))
        if isinstance(cur_chk, dict) and cur_chk.get("type") in ("block", "allow"):
            _require_override_scope(ctx, "Modifying an existing type='%s' user override" % cur_chk.get("type"))
        elif _active_group_block_rule(stored_chk, cur_chk) is not None:
            _require_override_scope(ctx, "Overriding an active group type='block' rule")
    raw_wif = _raw_workforce_for_target(ctx, email)
    until = body.get("until")
    if until is not None and until != "":
        if timeutil.parse_rfc3339(until) is None:
            raise ApiError("bad_request", "Field 'until' must be an RFC3339 timestamp.")
    else:
        until = None

    rule: dict = {
        "email": email,
        "type": rtype,
        "until": until,
        "note": text_field(body, "note", "reason"),
        "updated_at": now_iso(),
        "updated_by": ctx.caller.id,
    }
    if rtype == "limit":
        if body.get("projects") is not None:
            # `projects` scopes block rules only; validate it anyway (an unmanaged project is an error, not ignored)
            # and say how per-project limits are set.
            _validate_projects(ctx, body.get("projects"))
            ctx.warn("caps", "projects_ignored_for_limit",
                     "Field 'projects' applies to type='block' only and was ignored; use 'project_caps' for "
                     "per-project limits.")
        rule.update(validate_limit_fields(ctx, body))
    elif rtype == "block":
        rule["services"] = _validate_services(body.get("services"), default=policy.get("default_block_services"))
        rule["projects"] = _validate_projects(ctx, body.get("projects"))
    if identity.is_service_account(email):
        stored, _ = ctx.store.load(USER_CAPS_DOC)
        _prepare_service_account_rule(ctx, email, rule, policy,
                                      limits.decode_rule(dict_field(stored, "rules", doc_name=USER_CAPS_DOC).get(email)))
    if limits.uses_new_fields(rule):
        protection.require_enforcer(ctx, "This rule uses per-rule actions or services")

    prev: dict = {}

    def save(doc):
        migrate_legacy_workforce_in_doc(doc, email, sections=("rules",), warn_ctx=ctx)
        rules = dict(dict_field(doc, "rules", doc_name=USER_CAPS_DOC))
        cur_raw = rules.get(email)
        cur_decoded = limits.decode_rule(cur_raw) if isinstance(cur_raw, dict) else None
        if rtype in ("block", "allow") or (isinstance(cur_decoded, dict) and cur_decoded.get("type") in ("block", "allow")):
            _require_override_scope(ctx, "Creating or modifying a type='block'/'allow' user override")
        elif _active_group_block_rule(doc, cur_decoded) is not None:
            _require_override_scope(ctx, "Overriding an active group type='block' rule")
        if expected_updated_at is not _UNSET:
            cur_ua = cur_raw.get("updated_at") if isinstance(cur_raw, dict) else None
            if cur_ua != expected_updated_at:
                raise ApiError("conflict", "User cap rule for '%s' was modified concurrently; retry." % email,
                               status=409)
        if expected_fingerprint is not _UNSET:
            cur_fp = hashlib.sha256(
                json.dumps(cur_raw or {}, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
            ).hexdigest()
            if cur_fp != expected_fingerprint:
                raise ApiError("conflict", "User cap rule for '%s' was modified concurrently; retry." % email,
                               status=409)
        prev["rule"] = cur_decoded
        encoded = limits.encode_rule(rule)
        if identity.is_workforce_key(email):
            prev_raw = cur_raw.get("raw_principal") if isinstance(cur_raw, dict) else None
            keep_raw = raw_wif or prev_raw or identity.principal_uri(email)
            if keep_raw:
                encoded = dict(encoded, raw_principal=keep_raw)
        rules[email] = encoded
        doc["rules"] = rules
        if rtype == "allow":
            _prune_applied_denies_in_doc(doc, people=(email,))
        elif (prev.get("rule") or {}).get("type") == "block":
            if rtype != "block":
                _prune_applied_denies_in_doc(doc, people=(email,))
            else:
                _prune_narrowed_block_in_doc(doc, email, prev["rule"], rule)
        return doc

    enforcement = None
    with _WRITE_LOCK:
        doc = ctx.store.mutate(USER_CAPS_DOC, save)
        prev_type = (prev.get("rule") or {}).get("type")
        if rtype in ("block", "allow") or prev_type in ("block", "allow"):
            # Explicit override changes apply immediately (like POST /v1/users/{email}/block|unblock). Replacing a
            # block rule is an explicit lift: never withheld by telemetry, the person's own suspension stays.
            lifted = prev_type == "block" and rtype != "block"
            enforcement = _safe_direct_change(
                ctx, policy, doc, group_restores={email: []} if lifted else None,
                extra_projects=_record_projects_of(prev.get("rule"), rule) or None,
                affected_people=(email,))
    _invalidate_caps_caches(ctx)
    if rtype != "block":
        relax = _reconcile_after_relax(ctx, trigger="caps.user.updated")
        if relax is not None:
            enforcement = relax if enforcement is None else dict(enforcement, restore_cycle=relax)
    audit.write_audit(ctx, "caps.user.updated", target=email, details={"type": rtype, "rule": rule})
    now_ev = utcnow()
    if (rtype == "block" and not _rule_expired(rule, now_ev)
            and _enforcement_ok_for_block(policy, enforcement)
            and email not in ((enforcement or {}).get("unresolvable_principals") or ())):
        webhooks.dispatch_event(ctx, "user.blocked", {
            "email": email,
            "principal_type": identity.principal_type(email),
            "services": list(rule.get("services") or []),
            "projects": rule.get("projects") or "all",
            "reason": rule.get("note") or "",
            "until": rule.get("until"),
            "trigger": "user_cap_override",
            "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    elif (prev_type == "block" and rtype != "block"
          and not _rule_expired(prev.get("rule"), now_ev)
          and _enforcement_ok_for_lift(policy, enforcement)):
        rem_svcs, rem_projs, group_left = _remaining_blocks_summary(ctx, email, policy)
        prev_r = prev.get("rule") or {}
        webhooks.dispatch_event(ctx, "user.unblocked", {
            "email": email,
            "principal_type": identity.principal_type(email),
            "unblocked_services": list(prev_r.get("services") or config.VALID_SERVICES),
            "unblocked_projects": prev_r.get("projects") or "all",
            "remaining_services": rem_svcs,
            "remaining_projects": rem_projs,
            "remaining_group_blocks": group_left,
            "reason": rule.get("note") or "user_cap_updated",
            "trigger": "user_cap_override",
            "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    return {"object": "user_cap_rule", "email": email, "rule": rule_view(rule, policy.get("enforcement_mode")),
            "enforcement": enforcement}


@sa_exposure.asks_first()
def delete_user_cap(ctx) -> dict:
    """DELETE /v1/caps/users/{email}: deletes per-user override so user reverts to global policy."""
    email = direct_target(ctx, removing=True)
    policy = effective_policy(ctx)

    holder: dict = {}

    def remove(doc):
        migrated_legacy = migrate_legacy_workforce_in_doc(doc, email, sections=("rules",), warn_ctx=ctx)
        holder["migrated_legacy"] = migrated_legacy
        rules = dict(dict_field(doc, "rules", doc_name=USER_CAPS_DOC))
        cur_raw = rules.get(email)
        old_r = limits.decode_rule(cur_raw) if isinstance(cur_raw, dict) else {}
        if old_r.get("type") in ("block", "allow"):
            _require_override_scope(ctx, "Deleting a type='%s' user override" % old_r.get("type"))
        holder["existed"] = email in rules
        holder["rule"] = rules.pop(email, None)
        doc["rules"] = rules
        if old_r.get("type") == "block":
            prune_people = tuple(p for p in (email, migrated_legacy) if p)
            _prune_applied_denies_in_doc(doc, people=prune_people)
        return doc

    enforcement = None
    old: dict = {}
    with _WRITE_LOCK:
        doc = ctx.store.mutate(USER_CAPS_DOC, remove)
        if not holder.get("existed"):
            raise ApiError("not_found", "No individual spend cap rule found for '%s'." % email)
        old = limits.decode_rule(holder.get("rule")) if isinstance(holder.get("rule"), dict) else {}
        if old.get("type") in ("block", "allow"):
            # Deleting a block rule is an explicit lift (applied now, never withheld by telemetry); deleting an allow
            # rule re-applies the person's own records.
            enforcement = _safe_direct_change(
                ctx, policy, doc,
                group_restores={email: []} if old.get("type") == "block" else None,
                extra_projects=_record_projects_of(old) or None,
                affected_people=(email,))
    _invalidate_caps_caches(ctx)
    relax = _reconcile_after_relax(ctx, trigger="caps.user.deleted")
    if relax is not None:
        enforcement = relax if enforcement is None else dict(enforcement, restore_cycle=relax)
    audit.write_audit(ctx, "caps.user.deleted", target=email)
    if (old.get("type") == "block" and not _rule_expired(old, utcnow())
            and _enforcement_ok_for_lift(policy, enforcement)):
        rem_svcs, rem_projs, group_left = _remaining_blocks_summary(ctx, email, policy)
        webhooks.dispatch_event(ctx, "user.unblocked", {
            "email": email,
            "principal_type": identity.principal_type(email),
            "unblocked_services": list(old.get("services") or config.VALID_SERVICES),
            "unblocked_projects": old.get("projects") or "all",
            "remaining_services": rem_svcs,
            "remaining_projects": rem_projs,
            "remaining_group_blocks": group_left,
            "reason": "user_cap_deleted",
            "trigger": "user_cap_deleted",
            "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    return {"email": email, "deleted": True, "enforcement": enforcement}


def _record_projects_of(*recs) -> set[str]:
    out: set[str] = set()
    for rec in recs:
        if isinstance(rec, dict) and isinstance(rec.get("projects"), list):
            out.update(p for p in rec["projects"] if config.valid_project(p))
    return out


def _safe_direct_change(ctx, policy: dict, doc: dict, **kwargs) -> dict:
    if getattr(ctx, "simulation", False):
        return {"applied": False, "simulated": True}
    try:
        return _reconcile_direct_change(ctx, policy, doc, **kwargs)
    except GcpError as err:
        return {"applied": False, "error": err.kind}


def _reconcile_after_relax(ctx, *, trigger: str, deny_client=None) -> dict | None:
    """Immediately restores people that a relaxed / removed cap (policy, user or group limit) no longer holds, in any
    enforcement mode, instead of waiting for the next scheduled cycle. Applies only the restores of the plan (new
    suspensions stay with the scheduled cycle). Must be called OUTSIDE _WRITE_LOCK."""
    if getattr(ctx, "simulation", False):
        return None
    try:
        payload, _ = compute_caps_status(ctx, fresh=True, deny_client=deny_client)
    except (GcpError, ApiError) as err:
        return {"applied": False, "error": getattr(err, "kind", "error")}
    plan = payload.get("plan") or {}
    if plan.get("aborted") or not (plan.get("restore") or plan.get("narrow")):
        # The check itself must not leave a status snapshot computed mid-mutation in the read cache.
        _invalidate_caps_caches(ctx)
        return None
    try:
        res = enforce_cycle(ctx, trigger=trigger, dry_run=False, deny_client=deny_client,
                            use_job_if_configured=True, restore_only=True)
    except GcpError as err:
        return {"applied": False, "error": err.kind}
    return dict(res, applied=bool(res.get("executed")))


# ---------------------------------------------------------------------------
# Immediate User Block / Unblock: POST /v1/users/{email}/block & /unblock
# ---------------------------------------------------------------------------

def _desired_by_attachment(ctx, policy: dict, state: dict, deny_state: enforcers.DenyState,
                           usage_res: usage_svc.UsageResult | None = None,
                           add_suspensions: list[str] = (), suspend_projects: dict | None = None,
                           add_blocks: list[str] = (), restores: list[str] = (),
                           restore_projects: dict | None = None,
                           group_restores: dict | None = None,
                           targets: dict | None = None,
                           service_changes: dict | None = None,
                           defer_blocks=(),
                           extra_principals: dict | None = None) -> dict[str, dict[str, frozenset[str]]]:
    """Computes desired {attachment_point: {deny_principal_uri: frozenset(services)}} for IAM Deny v2.

    Global entries (projects=None) apply to every scope attachment point; project-scoped entries apply only to the
    `projects/{id}` attachment point of the listed projects. Group policies are expanded per member first.
    `group_restores` ({person: {group ids}}) lifts entries caused by those groups (unblock, member removal,
    exclusion) while re-applying the person's own blocks, rules and suspensions.
    `targets` (plan["targets"]) is authoritative for the identities it names. Otherwise a suspension record written per
    service (`holds`) plus the current blocks takes its place. Such a record only keeps what IAM still denies: a release
    that worked at one point and failed at another must not come back through the write for somebody else."""
    now = utcnow()
    state = groups_svc.expand_state(ctx, state, now, policy=policy)
    def_svcs = frozenset(policy.get("default_block_services") or config.VALID_SERVICES)
    rules = {em: r for em, r in (state.get("rules") or {}).items() if isinstance(r, dict) and not _rule_expired(r, now)}
    if "_user_rules" in state:
        user_rules = {em: r for em, r in (state.get("_user_rules") or {}).items()
                      if isinstance(r, dict) and not _rule_expired(r, now)}
    else:
        user_rules = {em: r for em, r in rules.items()
                      if not str(r.get("source") or "").startswith("group:")}
    blocks = {}
    for em, b in (state.get("blocks") or {}).items():
        eb = effective_block_record(b, now)
        if eb is not None:
            blocks[em] = eb
    suspensions = state.get("suspensions") or {}
    logged_principals: dict[str, str] = {}
    for pkey, uri in (deny_state.principals_by_person() if hasattr(deny_state, "principals_by_person") else {}).items():
        preferred = identity.prefer_workforce_uri(logged_principals.get(pkey), uri, person=pkey)
        if preferred:
            logged_principals[pkey] = preferred
    for bucket_name in ("blocks", "rules", "suspensions", "_user_rules"):
        for pkey, rec in (state.get(bucket_name) or {}).items():
            if isinstance(rec, dict) and rec.get("raw_principal") and identity.is_workforce_key(pkey):
                preferred = identity.prefer_workforce_uri(logged_principals.get(pkey), rec["raw_principal"], person=pkey)
                if preferred:
                    logged_principals[pkey] = preferred
    for pkey, uri in (state.get("_group_raw_principals") or {}).items():
        if identity.is_workforce_key(pkey):
            preferred = identity.prefer_workforce_uri(logged_principals.get(pkey), uri, person=pkey)
            if preferred:
                logged_principals[pkey] = preferred
    for src_map in ((usage_res.principals if usage_res is not None else None), extra_principals):
        for pkey, uri in (src_map or {}).items():
            if identity.is_workforce_key(pkey):
                preferred = identity.prefer_workforce_uri(logged_principals.get(pkey), uri, person=pkey)
                if preferred:
                    logged_principals[pkey] = preferred
    suspend_projects = suspend_projects or {}
    restore_projects = restore_projects or {}
    group_restores = group_restores or {}
    scope_aps = set(enforcers.attachment_points(ctx))
    aps = [st.attachment for st in deny_state.attachments]
    prot = protection.of_state(state)
    layout = _layout_for(ctx, scope_aps)
    deferred_set = set(defer_blocks or ())
    precise = {em: limits.from_public(t.get("denied")) for em, t in (targets or {}).items()}

    def explicit(em: str) -> dict:
        return _explicit_holds(rules.get(em), blocks.get(em), def_svcs, split=_project_points(layout))

    for em in [e for e in restores if e in precise]:
        precise[em] = limits.normalize(explicit(em))        # an unblock lifts what limits hold, never a current block
    for em in [e for e in restore_projects if e in precise]:
        # Active explicit blocks survive project-scoped lifts as defense-in-depth.
        precise[em] = limits.merge(precise[em], explicit(em))
    def _allow_lifts_suspension(em: str, susp: dict | None) -> bool:
        """Only user-level `allow` lifts shared-pool suspensions (parity with caps.py:1881).
        Group-level `allow` still lifts personal (non-pool) suspensions."""
        if em in blocks:
            return False
        if (user_rules.get(em) or {}).get("type") == "allow":
            return True
        if (rules.get(em) or {}).get("type") == "allow":
            return not _has_group_pool_reason(susp)
        return False

    for em, susp in suspensions.items():
        held = limits.record_holds(susp)
        if em in precise or held is None:
            continue
        gone = (em in restores or _suspension_ended(susp, now)
                or _allow_lifts_suspension(em, susp)
                or (em in group_restores and _only_groups(susp, set(group_restores[em] or ()))))
        live = {ap: deny_state.services_at(ap).get(em) or frozenset() for ap in aps}
        susp_holds = {} if gone else layout.only_lifts(live, held)
        if susp_holds and em in restore_projects:
            left = limits.drop_projects({"holds": limits.to_public(susp_holds)}, restore_projects[em], ctx.all_projects)
            susp_holds = limits.from_public((left or {}).get("holds"))
        precise[em] = limits.merge(susp_holds, explicit(em))

    def applies(ap: str, projects) -> bool:
        if projects is None:
            return ap in scope_aps
        pid = enforcers.attachment_project(ap)
        return pid is not None and pid in projects

    def own_suspension(em: str, lifted: set) -> dict | None:
        susp = suspensions.get(em)
        if not isinstance(susp, dict) or _suspension_ended(susp, now):
            return None
        return None if _only_groups(susp, lifted) else susp

    current: dict[str, dict[str, set[str]]] = {}
    for ap in aps:
        live_cur = {em: set(svcs) for em, svcs in deny_state.services_at(ap).items()}
        # Record-driven reconciliation (WS3-07) with per-layer UNION (CMP-P0-02): every active justified layer
        # (suspension, block rule, manual/group block) unions its services at `ap` instead of overwriting broader layers.
        cur: dict[str, set[str]] = {}
        lifted_here = set(restores) | {em for em, projs in restore_projects.items() if applies(ap, projs)}
        for em, susp in suspensions.items():
            if em in lifted_here or em in group_restores:
                continue
            if isinstance(susp, dict) and not _suspension_ended(susp, now) and applies(ap, susp.get("projects")):
                live_s = set(live_cur.get(em) or ())
                s_list = susp.get("services")
                s_svcs = (live_s & set(s_list)) if (s_list and live_s) else (live_s or set(s_list or ()))
                if identity.is_service_account(em):
                    s_svcs &= live_s
                change = (service_changes or {}).get(em)
                if change and em not in precise:
                    s_svcs = (s_svcs - set(change.get("remove") or ())) | set(change.get("add") or ())
                if s_svcs:
                    cur.setdefault(em, set()).update(s_svcs)
        for em, lifted in group_restores.items():
            was = set(live_cur.get(em) or ())
            susp = own_suspension(em, set(lifted or ()))
            if susp is not None and applies(ap, susp.get("projects")):
                eff_s = resolve_effective_limits(em, state, policy, now=now)["services"]
                s_svcs = set(eff_s or (rules.get(em) or {}).get("services") or def_svcs)
                if identity.is_service_account(em):
                    s_svcs &= was      # see above: a stored suspension adds nothing
                if s_svcs:
                    cur.setdefault(em, set()).update(s_svcs)
        for em in add_suspensions:
            if applies(ap, suspend_projects.get(em)):
                rule = rules.get(em) or {}
                eff_s = resolve_effective_limits(em, state, policy, now=now)["services"]
                s_svcs = set(eff_s or rule.get("services") or def_svcs)
                if s_svcs:
                    cur.setdefault(em, set()).update(s_svcs)
        for em in add_blocks:
            src = blocks.get(em) or rules.get(em) or {}
            if applies(ap, src.get("projects")):
                b_svcs = set(src.get("services") or def_svcs)
                if b_svcs:
                    cur.setdefault(em, set()).update(b_svcs)
        for em, rule in rules.items():
            if rule.get("type") == "block":
                r_holds = limits.record_holds(rule)
                r_svcs = (set(layout.services_at(r_holds, ap)) if r_holds is not None
                          else (set(rule.get("services") or def_svcs) if applies(ap, rule.get("projects")) else set()))
                if r_svcs:
                    if em in deferred_set and em not in precise:
                        kept = set(live_cur.get(em) or ()) & r_svcs
                        if kept:
                            cur.setdefault(em, set()).update(kept)
                    else:
                        cur.setdefault(em, set()).update(r_svcs)
            elif rule.get("type") == "allow" and em not in blocks:
                if em not in add_suspensions and _allow_lifts_suspension(em, suspensions.get(em)):
                    cur.pop(em, None)
        for em, blk in blocks.items():
            b_holds = limits.record_holds(blk)
            b_svcs = (set(layout.services_at(b_holds, ap)) if b_holds is not None
                      else (set(blk.get("services") or def_svcs) if applies(ap, blk.get("projects")) else set()))
            if b_svcs:
                if em in deferred_set and em not in precise:
                    kept = set(live_cur.get(em) or ()) & b_svcs
                    if kept:
                        cur.setdefault(em, set()).update(kept)
                else:
                    cur.setdefault(em, set()).update(b_svcs)
        for em, holds in precise.items():
            svcs = layout.services_at(holds, ap)
            if svcs:
                cur[em] = set(svcs)
            else:
                cur.pop(em, None)
        for em in [e for e in cur if not cur[e] or prot.reason(e)]:
            cur.pop(em, None)
        current[ap] = cur

    out: dict[str, dict[str, frozenset[str]]] = {}
    for ap, people in current.items():
        m: dict[str, frozenset[str]] = {}
        for person, svcs in people.items():
            if not svcs:
                continue
            uri = identity.deny_principal(logged_principals.get(person) or person)
            if uri:
                m[uri] = frozenset(svcs)
        out[ap] = m
    return out


def _has_group_pool_reason(susp: dict | None) -> bool:
    """True when any shared-pool group (`group:<gid>`) contributed to this suspension."""
    if not isinstance(susp, dict):
        return False
    return any(isinstance(r, str) and r.startswith("group:") for r in (susp.get("reasons") or ()))


def _only_groups(susp: dict, lifted: set) -> bool:
    """True when nothing but the shared pools of `lifted` groups caused this suspension."""
    reasons = [r for r in (susp.get("reasons") or []) if isinstance(r, str)]
    return bool(reasons and all(r.startswith("group:") and r[6:] in lifted for r in reasons))


def _desired_deny_map(ctx, policy: dict, state: dict, deny_state: enforcers.DenyState, **kwargs) -> dict[str, frozenset[str]]:
    """Backwards-compatible union view of `_desired_by_attachment` (principal -> services at any attachment)."""
    union: dict[str, frozenset[str]] = {}
    for ap_map in _desired_by_attachment(ctx, policy, state, deny_state, **kwargs).values():
        for p, svcs in ap_map.items():
            union[p] = frozenset(union.get(p, frozenset()) | svcs)
    return union


def _trigger_enforcer_job(ctx) -> dict | None:
    job_name = str((ctx.config.get("caps") or {}).get("enforcement_job") or "").strip()
    if not (job_name and config.ENFORCEMENT_JOB_RE.match(job_name)):
        return None
    # WS1-18: when an Enforcer Job execution already holds the single-flight lease, coalesce into its next cycle
    # instead of launching a redundant Cloud Run Job execution (prevents duplicate triggers & audit logs).
    from .. import enforce_job
    active_holder = enforce_job.request_rerun_if_held(ctx.store)
    if active_holder:
        return {"job": job_name, "execution": active_holder, "coalesced": True}
    op = ctx.rest("POST", "%s/%s:run" % (RUN_V2, job_name), json_body={})
    meta = (op or {}).get("metadata") if isinstance((op or {}).get("metadata"), dict) else {}
    return {"job": job_name, "execution": meta.get("name"), "operation": (op or {}).get("name")}


@sa_exposure.asks_first()
def block_user(ctx, *, deny_client: enforcers.DenyPolicyClient | None = None) -> dict:
    """POST /v1/users/{email}/block {services?: [...], projects?: [...], reason?: str, until?: rfc3339}"""
    email = direct_target(ctx)
    raw_wif = _raw_workforce_for_target(ctx, email)
    body = ctx.body or {}
    policy = effective_policy(ctx)
    services = _validate_services(body.get("services"), default=policy.get("default_block_services"))
    projects = _validate_projects(ctx, body.get("projects"))
    reason = text_field(body, "reason", "note")
    until = body.get("until")
    if until is not None and until != "":
        if timeutil.parse_rfc3339(until) is None:
            raise ApiError("bad_request", "Field 'until' must be an RFC3339 timestamp.")
    else:
        until = None
    if identity.is_service_account(email):
        from . import sa_impact
        sa_impact.require(ctx, [email], what="This blocks service account '%s' on %s now" % (email, ", ".join(services)))

    with _WRITE_LOCK:
        blk = {
            "email": email,
            "services": services,
            "projects": projects,
            "until": until,
            "reason": reason,
            "source": "manual",
            "updated_at": now_iso(),
            "updated_by": ctx.caller.id,
        }

        def save(doc):
            migrate_legacy_workforce_in_doc(doc, email, sections=("blocks",), warn_ctx=ctx)
            blocks = dict(dict_field(doc, "blocks", doc_name=USER_CAPS_DOC))
            prev_blk = blocks.get(email)
            new_blk = dict(blk)
            if identity.is_workforce_key(email):
                prev_raw = prev_blk.get("raw_principal") if isinstance(prev_blk, dict) else None
                keep_raw = raw_wif or prev_raw or identity.principal_uri(email)
                if keep_raw:
                    new_blk["raw_principal"] = keep_raw
            blocks[email] = new_blk
            doc["blocks"] = blocks
            if isinstance(prev_blk, dict):
                _prune_narrowed_block_in_doc(doc, email, prev_blk, new_blk)
            return doc

        doc = ctx.store.mutate(USER_CAPS_DOC, save)
        enforcement = _reconcile_direct_change(ctx, policy, doc, deny_client=deny_client,
                                               affected_people=(email,))

    _invalidate_caps_caches(ctx)
    audit.write_audit(ctx, "user.blocked", target=email,
                      details={"services": services, "projects": projects, "reason": reason, "until": until,
                               "enforcement": enforcement})
    if (_enforcement_ok_for_block(policy, enforcement)
            and email not in ((enforcement or {}).get("unresolvable_principals") or ())):
        webhooks.dispatch_event(ctx, "user.blocked", {
            "email": email, "principal_type": identity.principal_type(email),
            "services": services, "projects": projects or "all", "reason": reason, "until": until,
            "trigger": "manual", "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    return {
        "object": "user_block",
        "email": email,
        "status": "blocked",
        "blocked_services": services,
        "projects": projects,
        "scope": "projects" if projects else "all",
        "reason": reason or None,
        "until": until,
        "enforcement": enforcement,
    }


def _narrow(rec: dict | None, target_projects: list[str], managed: list[str]) -> dict | None:
    """Removes `target_projects` from a block / suspension record (global -> all managed minus targets)."""
    if not isinstance(rec, dict):
        return rec
    if limits.record_holds(rec) is not None:
        return limits.drop_projects(rec, target_projects, managed)
    current = rec.get("projects")
    base = list(managed) if current is None else list(current)
    left = [p for p in base if p not in set(target_projects)]
    if not left:
        return None
    return dict(rec, projects=left)


def _narrow_record(rec: dict | None, target_projects: list[str] | None, target_services: list[str] | None,
                   managed: list[str], def_svcs: list[str], *, as_holds_on_service: bool = False) -> dict | None:
    """Removes `target_projects` and/or `target_services` from a block, block-rule, or suspension record."""
    if not isinstance(rec, dict):
        return rec
    if target_projects is None and target_services is None:
        return None
    if isinstance(rec.get("model_overlay"), dict) or isinstance(rec.get("manual_holds"), dict):
        man_base = ({k: v for k, v in rec.items() if k not in ("model_overlay", "manual_holds")}
                    | {"holds": copy.deepcopy(rec.get("manual_holds") or {})})
        man_left = (_narrow_record(man_base, target_projects, target_services, managed, def_svcs)
                    if rec.get("manual_holds") else None)
        ov = rec.get("model_overlay") if isinstance(rec.get("model_overlay"), dict) else None
        ov_left = (_narrow_record(dict(ov), target_projects, target_services, managed, def_svcs)
                   if ov and ov.get("holds") else None)
        if man_left is None and ov_left is None:
            return None
        if ov_left is None:
            return man_left
        if man_left is None:
            ov_h = limits.record_holds(ov_left) or {}
            return {
                "email": rec.get("email"),
                "services": [s for s in config.VALID_SERVICES if any(s in v for v in ov_h.values())],
                "projects": limits.scope_projects(ov_h),
                "holds": limits.to_public(ov_h),
                "until": ov_left.get("until"),
                "reason": ov_left.get("reason") or rec.get("reason") or "model policy violation",
                "source": "model_policy",
                "rule_sources": list(ov_left.get("rule_sources") or ()),
                "violation_ids": list(ov_left.get("violation_ids") or ()),
                "updated_at": now_iso(),
                "updated_by": "system:model-rules",
            }
        m_h = limits.record_holds(man_left) or {}
        o_h = limits.record_holds(ov_left) or {}
        comb = limits.merge(m_h, o_h)
        out_m = dict(man_left)
        out_m["manual_holds"] = limits.to_public(m_h)
        out_m["model_overlay"] = dict(ov_left, holds=limits.to_public(o_h), projects=limits.scope_projects(o_h),
                                      services=[s for s in config.VALID_SERVICES if any(s in v for v in o_h.values())])
        out_m["holds"] = limits.to_public(comb)
        out_m["projects"] = limits.scope_projects(comb)
        out_m["services"] = [s for s in config.VALID_SERVICES if any(s in v for v in comb.values())]
        return out_m
    if target_services is None:
        return _narrow(rec, target_projects, managed)
    drop_s = set(target_services)
    if not drop_s:
        return rec
    rec_holds = limits.record_holds(rec)
    if target_projects is None:
        if rec_holds is not None:
            out: dict = {}
            for scope, svcs in rec_holds.items():
                rem = frozenset(svcs) - drop_s
                if rem:
                    limits.add_hold(out, scope, rem)
            if not out:
                return None
            clean = limits.normalize(out)
            union_s = [s for s in config.VALID_SERVICES if any(s in v for v in clean.values())]
            return dict(rec, holds=limits.to_public(clean), projects=limits.scope_projects(clean), services=union_s)
        cur_svcs = list(rec.get("services") or def_svcs)
        rem_list = [s for s in cur_svcs if s not in drop_s]
        if not rem_list:
            return None
        if as_holds_on_service:
            projs = rec.get("projects")
            h_map = {limits.ALL: frozenset(rem_list)} if projs is None else {p: frozenset(rem_list) for p in projs}
            clean = limits.normalize(h_map)
            return dict(rec, services=rem_list, holds=limits.to_public(clean), projects=limits.scope_projects(clean))
        return dict(rec, services=rem_list)
    # Both `target_projects` and `target_services` supplied.
    drop_p = set(target_projects)
    if rec_holds is not None:
        holds = rec_holds
    else:
        svcs_f = frozenset(rec.get("services") or def_svcs)
        projs = rec.get("projects")
        holds = {limits.ALL: svcs_f} if projs is None else limits.normalize({p: svcs_f for p in projs})
    out_h: dict = {}
    everywhere = holds.get(limits.ALL) or frozenset()
    if everywhere:
        for p in managed:
            limits.add_hold(out_h, p, (everywhere - drop_s) if p in drop_p else everywhere)
    for scope, svcs in holds.items():
        if scope != limits.ALL:
            limits.add_hold(out_h, scope, (frozenset(svcs) - drop_s) if scope in drop_p else frozenset(svcs))
    if not out_h:
        return None
    clean = limits.normalize(out_h)
    union_s = [s for s in config.VALID_SERVICES if any(s in v for v in clean.values())]
    uniq_sets = set(clean.values())
    if len(uniq_sets) == 1 and limits.ALL not in clean and rec_holds is None and not as_holds_on_service:
        return dict(rec, projects=sorted(clean), services=union_s)
    return dict(rec, holds=limits.to_public(clean), projects=limits.scope_projects(clean), services=union_s)


def _record_services_set(rec: dict, def_svcs: list[str]) -> set[str]:
    rh = limits.record_holds(rec)
    if rh is not None:
        return {s for v in rh.values() for s in v}
    return set(rec.get("services") or def_svcs)


def unblock_user(ctx, *, deny_client: enforcers.DenyPolicyClient | None = None) -> dict:
    """POST /v1/users/{email}/unblock {services?: [...], projects?: [...], reason?: str}"""
    email = direct_target(ctx, removing=True)
    body = ctx.body or {}
    policy = effective_policy(ctx)
    target_services = _validate_services(body.get("services"), allow_empty=True) if "services" in body else None
    target_projects = _validate_projects(ctx, body.get("projects")) if body.get("projects") is not None else None
    reason = text_field(body, "reason", "note")
    managed = list(ctx.all_projects)
    stored, _ = ctx.store.load(USER_CAPS_DOC, fresh=True)
    own_rule = limits.decode_rule(dict_field(stored, "rules", doc_name=USER_CAPS_DOC).get(email))
    held = []
    if (email in dict_field(stored, "blocks", doc_name=USER_CAPS_DOC)
            or email in dict_field(stored, "suspensions", doc_name=USER_CAPS_DOC)):
        held = hold_legacy_rules(ctx, [email], projects=target_projects)
    again = bool(not held and identity.is_service_account(email) and (own_rule or {}).get("type") == "limit"
                 and limits.can_block(own_rule, policy.get("enforcement_mode")))

    with _WRITE_LOCK:
        remaining_holder: dict = {"services": [], "projects": None, "any": False, "had": False}
        removed_projects: set[str] = set()

        def _collect_projects(rec):
            if isinstance(rec, dict) and isinstance(rec.get("projects"), list):
                for p in rec["projects"]:
                    if isinstance(p, str) and p.strip():
                        removed_projects.add(p.strip().lower())

        def save(doc):
            migrated_legacy = migrate_legacy_workforce_in_doc(
                doc, email, sections=("blocks", "suspensions", "rules"), warn_ctx=ctx,
            )
            remaining_holder["migrated_legacy"] = migrated_legacy
            blocks = dict(dict_field(doc, "blocks", doc_name=USER_CAPS_DOC))
            rules = dict(dict_field(doc, "rules", doc_name=USER_CAPS_DOC))
            susps = dict(dict_field(doc, "suspensions", doc_name=USER_CAPS_DOC))
            existing_blk = blocks.get(email)
            existing_rule = rules.get(email)
            remaining_holder["had"] = bool(existing_blk or email in susps
                                           or (existing_rule and existing_rule.get("type") == "block"))
            _collect_projects(existing_blk)
            _collect_projects(susps.get(email))
            if existing_rule and existing_rule.get("type") == "block":
                _collect_projects(existing_rule)
            if target_projects is not None or target_services is not None:
                def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
                if existing_blk is not None:
                    narrowed = _narrow_record(existing_blk, target_projects, target_services, managed, def_svcs)
                    if narrowed is None:
                        blocks.pop(email, None)
                    else:
                        blocks[email] = dict(narrowed, updated_at=now_iso(), updated_by=ctx.caller.id)
                if email in susps:
                    narrowed = _narrow_record(susps[email], target_projects, target_services, managed, def_svcs,
                                              as_holds_on_service=True)
                    if narrowed is None:
                        susps.pop(email, None)
                    else:
                        susps[email] = dict(narrowed, updated_at=now_iso(), updated_by=ctx.caller.id)
                if existing_rule and existing_rule.get("type") == "block":
                    narrowed = _narrow_record(existing_rule, target_projects, target_services, managed, def_svcs)
                    if narrowed is None:
                        rules.pop(email, None)
                    else:
                        rules[email] = dict(narrowed, updated_at=now_iso(), updated_by=ctx.caller.id)
                rem_recs = [r for r in (
                    blocks.get(email),
                    rules.get(email) if (rules.get(email) or {}).get("type") == "block" else None,
                    susps.get(email),
                ) if isinstance(r, dict)]
                if rem_recs:
                    rem_svcs_all: set[str] = set()
                    rem_projs_all: set[str] = set()
                    any_global = False
                    for r in rem_recs:
                        rem_svcs_all |= _record_services_set(r, def_svcs)
                        if r.get("projects") is None:
                            any_global = True
                        else:
                            rem_projs_all.update(r.get("projects") or ())
                    remaining_holder.update(
                        services=[s for s in config.VALID_SERVICES if s in rem_svcs_all],
                        projects=None if any_global else sorted(rem_projs_all),
                        any=True,
                    )
            else:
                blocks.pop(email, None)
                if existing_rule and existing_rule.get("type") == "block":
                    rules.pop(email, None)
                susps.pop(email, None)
            doc["blocks"] = blocks
            doc["rules"] = rules
            doc["suspensions"] = susps
            if target_projects is None and target_services is None:
                _prune_applied_denies_in_doc(doc, people=(email,))
            elif target_projects is not None and target_services is None:
                _prune_applied_denies_in_doc(doc, restore_projects={email: target_projects})
            else:
                _prune_applied_denies_in_doc(
                    doc,
                    restore_projects={email: target_projects} if target_projects is not None else None,
                    people=(email,) if target_projects is None else (),
                    target_services=target_services,
                )
            return doc

        doc = ctx.store.mutate(USER_CAPS_DOC, save)
        extra_proj_set = set(removed_projects) | set(target_projects or ()) | set(remaining_holder["projects"] or ())
        migrated_leg = remaining_holder.get("migrated_legacy")
        affected_unblock = tuple(p for p in (email, migrated_leg) if p)
        if target_projects is not None and target_services is None:
            enforcement = _reconcile_direct_change(ctx, policy, doc, deny_client=deny_client,
                                                   restore_projects={email: target_projects},
                                                   extra_projects=extra_proj_set,
                                                   affected_people=affected_unblock)
        else:
            enforcement = _reconcile_direct_change(
                ctx, policy, doc, deny_client=deny_client,
                force_unblock=affected_unblock if not remaining_holder["any"] else None,
                extra_projects=extra_proj_set or None,
                affected_people=affected_unblock,
            )
        expanded = _load_user_caps_state(ctx, policy=policy)
        group_left = []
        for src in (expanded["blocks"].get(email), expanded["rules"].get(email)):
            if isinstance(src, dict) and (src is expanded["blocks"].get(email) or src.get("type") == "block"):
                for g in limits.source_groups(src.get("source")):
                    if g not in group_left:
                        group_left.append(g)

    _invalidate_caps_caches(ctx)
    status = "blocked" if (remaining_holder["any"] or group_left) else "active"
    lifted_entries = any(it.get("remove") and it.get("status") in ("applied", "pending")
                         for it in ((enforcement or {}).get("items") or []) if isinstance(it, dict))
    noop_empty_services = (target_services is not None and len(target_services) == 0)
    changed = False if noop_empty_services else bool(remaining_holder["had"] or lifted_entries)
    unblocked_svcs_out = list(target_services) if target_services is not None else list(config.VALID_SERVICES)
    audit.write_audit(ctx, "user.unblocked", target=email,
                      details={"unblocked_services": unblocked_svcs_out,
                               "unblocked_projects": target_projects or "all",
                               "remaining_services": remaining_holder["services"],
                               "remaining_projects": remaining_holder["projects"],
                               "reason": reason, "enforcement": enforcement, "noop": not changed})
    if changed and _enforcement_ok_for_lift(policy, enforcement):
        # Unblocking someone who is not blocked changes nothing: no duplicate user.unblocked notification (WS3-11).
        # Also suppress false-positive notification when IAM Deny removal failed.
        webhooks.dispatch_event(ctx, "user.unblocked", {
            "email": email, "principal_type": identity.principal_type(email),
            "unblocked_services": unblocked_svcs_out,
            "unblocked_projects": target_projects or "all",
            "remaining_services": remaining_holder["services"], "remaining_projects": remaining_holder["projects"],
            "remaining_group_blocks": group_left,
            "reason": reason, "trigger": "manual", "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    return {
        "object": "user_unblock",
        "email": email,
        "status": status,
        "had_block": changed,
        "restore_propagation": restore_propagation_hint() if changed else None,
        "blocked_services": remaining_holder["services"],
        "blocked_projects": remaining_holder["projects"] if remaining_holder["any"] else None,
        "unblocked_projects": target_projects,
        "remaining_group_blocks": group_left,
        "hint": ("Still blocked by group policy %s. Add the user to POST /v1/groups/{group_id}/exclusions, remove "
                 "the user from the group, or unblock the group." % ", ".join(group_left)) if group_left else
        ("The confirmed rule of this service account blocks it again at the next run while it is over its limit. Raise "
         "the limit or set on_limit to notify to keep it working." if again else None),
        "rules_waiting_for_confirmation": held,
        "reason": reason or None,
        "enforcement": enforcement,
    }


def _lift_list(force_unblock) -> list[str]:
    """`force_unblock` accepts one person key or an iterable of them (several released at once)."""
    if not force_unblock:
        return []
    if isinstance(force_unblock, str):
        return [force_unblock]
    return [p for p in dict.fromkeys(force_unblock) if isinstance(p, str) and p]


def _queue_breakglass(ctx, force_unblock=None, restore_projects: dict | None = None,
                      group_restores: dict | None = None, extra_projects: set[str] | None = None) -> None:
    """Durably records an explicit lift (unblock, project unblock, group unblock / member removal / exclusion) for the
    enforcer job. The job applies it unconditionally; it is not a usage-based restore, so G3 never withholds it."""
    lifts = _lift_list(force_unblock)
    if not (lifts or restore_projects or group_restores or extra_projects):
        return

    def _queue(doc):
        bg = dict(dict_field(doc, "pending_breakglass_restores", doc_name=USER_CAPS_DOC))
        bg_all = list(list_field(bg, "all", doc_name=USER_CAPS_DOC))
        bg_proj = {k: list(v) for k, v in dict_field(bg, "projects", doc_name=USER_CAPS_DOC).items()
                   if isinstance(v, list)}
        bg_groups = {k: list(v) for k, v in dict_field(bg, "groups", doc_name=USER_CAPS_DOC).items()
                     if isinstance(v, list)}
        bg_extra = list(list_field(bg, "extra_projects", doc_name=USER_CAPS_DOC))
        for person in lifts:
            if person not in bg_all:
                bg_all.append(person)
        for person, ps in (restore_projects or {}).items():
            cur = list(bg_proj.get(person) or [])
            cur += [p for p in ps if p not in cur]
            bg_proj[person] = cur
        for person, gids in (group_restores or {}).items():
            cur = list(bg_groups.get(person) or [])
            cur += [g for g in (gids or ()) if g not in cur]
            bg_groups[person] = cur
        for p in sorted(extra_projects or ()):
            if p not in bg_extra:
                bg_extra.append(p)
        doc["pending_breakglass_restores"] = {"all": bg_all, "projects": bg_proj, "groups": bg_groups,
                                              "extra_projects": bg_extra}
        if lifts or restore_projects or group_restores:
            _prune_applied_denies_in_doc(
                doc,
                people=set(lifts) | set((group_restores or {}).keys()),
                restore_projects=restore_projects,
            )
        return doc
    ctx.store.mutate(USER_CAPS_DOC, _queue)


def _pending_breakglass(ctx) -> tuple[list[str], dict, dict, list[str]]:
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    bg = dict_field(doc, "pending_breakglass_restores", doc_name=USER_CAPS_DOC)
    return (list(list_field(bg, "all", doc_name=USER_CAPS_DOC)),
            {k: list(v or ()) for k, v in dict_field(bg, "projects", doc_name=USER_CAPS_DOC).items()
             if isinstance(v, (list, tuple))},
            {k: list(v or ()) for k, v in dict_field(bg, "groups", doc_name=USER_CAPS_DOC).items()
             if isinstance(v, (list, tuple))},
            list(list_field(bg, "extra_projects", doc_name=USER_CAPS_DOC)))


def _clear_breakglass(ctx, applied_all, applied_proj, applied_groups, applied_extra=()) -> None:
    """Removes only the entries that were applied (a lift queued while the job ran stays for the next run)."""
    applied_proj = applied_proj or {}
    applied_groups = applied_groups or {}

    def _clear(doc):
        bg = dict(dict_field(doc, "pending_breakglass_restores", doc_name=USER_CAPS_DOC))
        rest_all = [e for e in list_field(bg, "all", doc_name=USER_CAPS_DOC) if e not in set(applied_all)]
        rest_proj = {k: [p for p in v if p not in set(applied_proj.get(k) or ())]
                     for k, v in dict_field(bg, "projects", doc_name=USER_CAPS_DOC).items()
                     if isinstance(v, (list, tuple))}
        # Preserve empty-list `group_restores` entries (e.g. `{email: []}` queued for a block-rule lift) unless `k`
        # itself was explicitly included in `applied_groups`.
        rest_groups = {}
        for k, v in dict_field(bg, "groups", doc_name=USER_CAPS_DOC).items():
            if not isinstance(v, (list, tuple)):
                continue
            if k not in applied_groups:
                rest_groups[k] = list(v or ())
            else:
                rem = [g for g in (v or ()) if g not in set(applied_groups.get(k) or ())]
                if rem:
                    rest_groups[k] = rem
        rest_extra = [p for p in (bg.get("extra_projects") or []) if p not in set(applied_extra)]
        rest_proj = {k: v for k, v in rest_proj.items() if v}
        if rest_all or rest_proj or rest_groups or rest_extra:
            doc["pending_breakglass_restores"] = {"all": rest_all, "projects": rest_proj, "groups": rest_groups,
                                                  "extra_projects": rest_extra}
        else:
            doc.pop("pending_breakglass_restores", None)
        return doc
    ctx.store.mutate(USER_CAPS_DOC, _clear)


def _lift_state(ctx, deny_client, strict_projects, lift_projects) -> enforcers.DenyState:
    """Scope attachment points + the project points of current records (strict: an unreadable one fails the change)
    + the project points of records being lifted (best effort: an unreadable / deleted project point must not make
    the whole unblock fail and leave the person denied everywhere else)."""
    deny_state = enforcers.read_state(ctx, client=deny_client)
    strict = [enforcers.project_attachment(p) for p in sorted(strict_projects or ()) if enforcers.project_attachment(p)]
    deny_state = enforcers.extend_state(ctx, deny_state, strict, client=deny_client)
    have = {st.attachment for st in deny_state.attachments}
    allowed = set(enforcers.allowed_attachments(ctx))
    loose = [ap for ap in (enforcers.project_attachment(p) for p in sorted(lift_projects or ()))
             if ap and ap not in have and ap in allowed]
    if loose:
        more = enforcers.read_state(ctx, attachments=loose, client=deny_client)
        good = [st for st in more.attachments if st.error is None and not st.foreign]
        deny_state = enforcers._merge_states(ctx, deny_state, good, list(deny_state.skipped), more)  # pylint: disable=protected-access
    # Every point that may still hold a managed rule (ledger + managed projects): a lift must converge even when the
    # record that pointed at the project is already gone (WS3-07).
    return enforcers.extend_state_loose(ctx, deny_state, enforcers.reconcile_points(ctx, for_enforcement=True),
                                        client=deny_client)


def _reconcile_direct_change(ctx, policy: dict, state_doc: dict, *,
                             deny_client: enforcers.DenyPolicyClient | None = None,
                             force_unblock=None,
                             restore_projects: dict | None = None,
                             group_restores: dict | None = None,
                             extra_projects: set[str] | None = None,
                             affected_people=None) -> dict:
    """Applies a direct (non-cycle) change. `force_unblock` is one person key or a list of them: every listed person
    is removed from every attachment point read. Explicit lifts are never gated by telemetry (G3)."""
    if getattr(ctx, "simulation", False):
        return {"applied": False, "simulated": True}
    state_doc = groups_svc.expand_state(ctx, _state_from_doc(state_doc), policy=policy)
    backend = policy.get("enforcement_backend") or "iam_deny"
    lifts = _lift_list(force_unblock)
    lift_projects = ({p for ps in (restore_projects or {}).values() for p in ps} | set(extra_projects or ()))
    if backend == "notify_only":
        # Break-glass: notify_only never adds principals, but an explicit lift (unblock, project unblock, group unblock /
        # member removal, released model block, deleted block rule) still removes existing deny entries. notify_only
        # maintains no deny entry at all, so a lifted person is removed completely (group lifts included).
        full = set(lifts) | set((group_restores or {}).keys())
        if not (full or restore_projects):
            return {"backend": "notify_only", "applied": False, "detail": "Notify-only mode; no IAM change applied."}
        try:
            deny_state = _lift_state(ctx, deny_client, (), lift_projects)
        except Exception:  # pylint: disable=broad-except
            return {"backend": "notify_only", "applied": False, "error": "deny_policy_unreadable"}
        targets = full | set((restore_projects or {}).keys())
        usable = [st for st in deny_state.attachments if st.error is None and not st.foreign]
        present = any(t in deny_state.services_at(st.attachment) for st in usable for t in targets)
        if not usable or not present:
            return {"backend": "notify_only", "applied": False, "detail": "No IAM deny entry to remove."}
        if deny_client is None and (ctx.config.get("caps") or {}).get("enforcement_job"):
            _queue_breakglass(ctx, sorted(full), restore_projects, None, extra_projects=lift_projects or None)
            _prune_applied_denies(ctx, people=full, restore_projects=restore_projects)
            try:
                job_res = _trigger_enforcer_job(ctx)
                if job_res:
                    return {"backend": "notify_only", "applied": True, "mode": "enforcer_job", **job_res,
                            "note": "Enforcer job triggered to remove existing IAM deny entry (break-glass unblock in notify_only mode)."}
            except GcpError as err:
                return {"backend": "notify_only", "applied": False, "error": err.kind}
        per_ap = {}
        scope_kept: dict[str, set[str]] = {}
        for st in usable:
            if enforcers.attachment_project(st.attachment) is not None:
                continue
            m = {}
            for uri, svcs in st.by_principal.items():
                person = identity.cleanup_key(uri)
                if person in full:
                    continue
                if svcs:
                    fs = frozenset(svcs)
                    m[uri] = fs
                    scope_kept.setdefault(uri, set()).update(fs)
            per_ap[st.attachment] = m
        for st in usable:
            pid = enforcers.attachment_project(st.attachment)
            if pid is None:
                continue
            m = {}
            for uri, svcs in st.by_principal.items():
                person = identity.cleanup_key(uri)
                if person in full:
                    continue
                if restore_projects and person in restore_projects and pid in restore_projects[person]:
                    continue
                rem = frozenset(svcs) - frozenset(scope_kept.get(uri) or ())
                if rem:
                    m[uri] = rem
            per_ap[st.attachment] = m
        res = enforcers.apply(ctx, enforcers.DenyState(usable, physical=deny_state.physical), {}, dry_run=False,
                              client=deny_client, per_attachment=per_ap)
        _prune_applied_denies(ctx, people=full, restore_projects=restore_projects)
        out_n = {"backend": "notify_only", "applied": bool(res.get("applied")), "items": res.get("items") or [],
                 "note": "Existing IAM deny entry removed (break-glass unblock in notify_only mode)."}
        if res.get("layout") is not None:
            out_n["layout"] = res["layout"]
        if res.get("retried_items"):
            out_n["retried_items"] = res["retried_items"]
        return out_n
    # If an external Cloud Run Enforcer Job is configured and no explicit direct client is injected, trigger it.
    # Explicit lifts are queued first: the job's own cycle would otherwise treat them as usage-based restores and
    # withhold them while telemetry is unhealthy (G3), leaving an unblocked person denied.
    if deny_client is None and (ctx.config.get("caps") or {}).get("enforcement_job"):
        _queue_breakglass(ctx, lifts, restore_projects, group_restores, extra_projects=extra_projects)
        if lifts or restore_projects or group_restores:
            _prune_applied_denies(ctx, people=set(lifts) | set((group_restores or {}).keys()),
                                  restore_projects=restore_projects)
        try:
            job_res = _trigger_enforcer_job(ctx)
            if job_res:
                return {"backend": "iam_deny", "applied": True, "mode": "enforcer_job", **job_res}
        except GcpError as err:
            return {"backend": "iam_deny", "applied": False, "error": err.kind}
    strict_projects = _scoped_projects(state_doc)
    eff_client = deny_client or enforcers.DenyPolicyClient(ctx)
    deny_state = _lift_state(ctx, eff_client, strict_projects, lift_projects - strict_projects)
    if not deny_state.readable:
        drop_unread = set(affected_people or ()) | set(lifts or ()) | set((group_restores or {}).keys())
        if drop_unread or restore_projects:
            _prune_applied_denies(ctx, people=drop_unread, restore_projects=restore_projects)
        return {"backend": "iam_deny", "applied": False, "error": "deny_policy_unreadable"}
    per_ap = _desired_by_attachment(
        ctx, policy, state_doc, deny_state,
        restores=lifts,
        restore_projects=restore_projects,
        group_restores=group_restores,
    )
    res = enforcers.apply(ctx, deny_state, {}, dry_run=False, client=eff_client, per_attachment=per_ap)
    out = {
        "backend": "iam_deny",
        "applied": bool(res.get("applied")),
        "violations": res.get("violations") or [],
        "items": res.get("items") or [],
        "note": "IAM Deny v2 changes propagate within ~1-2 minutes (eventually consistent).",
    }
    if res.get("layout") is not None:
        out["layout"] = res["layout"]
    if res.get("retried_items"):
        out["retried_items"] = res["retried_items"]
    unresolvable = _report_unresolvable(ctx, res, trigger="direct_change")
    if unresolvable:
        out["unresolvable_principals"] = unresolvable
    withheld_direct = {identity.cleanup_key(p) for p in res.get("withheld") or ()}
    if withheld_direct:
        _notify_withheld_principals(ctx, withheld_direct, trigger="direct_change", now=utcnow())
    _update_applied_denies_after_direct(
        ctx, state_doc, deny_state, per_ap, res,
        stale_aps=set(getattr(eff_client, "stale_reads", None) or ()),
        excluded_people=set(unresolvable) | withheld_direct,
        lifts=lifts, restore_projects=restore_projects, group_restores=group_restores,
        affected_people=affected_people,
    )
    return out


def _report_unresolvable(ctx, apply_res: dict, *, trigger: str) -> list[str]:
    """IAM rejects deny entries for principals it cannot resolve (deleted or mistyped accounts); the enforcer drops
    them so the rest of the policy still lands. Returns their person keys and writes one audit entry so the drop is
    visible to operators instead of silent."""
    keys = sorted({identity.person_key(p) or p for p in (apply_res.get("missing") or ()) if p})
    try:
        prev_doc, _ = ctx.store.load(USER_CAPS_DOC)
        prev = sorted(prev_doc.get("unresolvable_principals") or [])
    except Exception:  # pylint: disable=broad-except
        prev = None
    if keys != prev:
        if keys:
            audit.write_audit(ctx, "caps.enforce.principal_not_found", target="global",
                              details={"trigger": trigger, "principals": keys, "count": len(keys),
                                       "detail": "IAM could not resolve these principals; no deny entry was written "
                                                 "for them. Check that the accounts exist."})
            if webhooks.has_subscribers(ctx, ("enforcement.gate_triggered",)):
                day = utcnow().strftime("%Y-%m-%d")
                sig = hashlib.sha256(",".join(keys).encode("utf-8")).hexdigest()[:12]
                webhooks.notify_once(ctx, "PRINCIPAL_NOT_FOUND|%s|%s" % (day, sig), "enforcement.gate_triggered", {
                    "gate": "PRINCIPAL_NOT_FOUND",
                    "status": "warn",
                    "aborted": False,
                    "trigger": trigger,
                    "principals": keys[:MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE],
                    "count": len(keys),
                    "principals_truncated": len(keys) > MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE,
                    "detail": "IAM could not resolve %d principal(s); no deny entry was written for them." % len(keys),
                    "at": now_iso(),
                })

        def _remember(doc):
            if keys:
                doc["unresolvable_principals"] = keys
            else:
                doc.pop("unresolvable_principals", None)
            return doc
        ctx.store.mutate(USER_CAPS_DOC, _remember)
    return keys


# ---------------------------------------------------------------------------
# External IAM Deny change detection (detection only; never alters IAM writes)
# ---------------------------------------------------------------------------

EXTERNAL_CHANGE_WINDOW_SECONDS = 86400  # 24 h


def _applied_denies_config(ctx) -> tuple[str, str]:
    pid = enforcers.policy_id(ctx.config)
    att = str((ctx.config.get("caps") or {}).get("deny_attachment") or "projects").strip().lower()
    return pid, att


def _wanted_by_person(per_ap: dict) -> dict[str, dict[str, set[str]]]:
    out: dict[str, dict[str, set[str]]] = {}
    for ap, ap_map in (per_ap or {}).items():
        if not isinstance(ap_map, dict):
            continue
        for uri, svcs in ap_map.items():
            if not svcs:
                continue
            person = identity.person_key(uri) or identity.cleanup_key(uri)
            if not person:
                continue
            out.setdefault(person, {}).setdefault(ap, set()).update(svcs)
    return out


def _has_stored_denial_record(state: dict, email: str, now: dt.datetime) -> bool:
    susp = (state.get("suspensions") or {}).get(email)
    if isinstance(susp, dict) and not _suspension_ended(susp, now):
        return True
    blk = (state.get("blocks") or {}).get(email)
    if isinstance(blk, dict) and not _rule_expired(blk, now):
        return True
    rule = (state.get("rules") or {}).get(email)
    if isinstance(rule, dict) and rule.get("type") == "block" and not _rule_expired(rule, now):
        return True
    return False


def _is_covered_in_live(live_points: dict[str, dict[str, frozenset]], person: str, ap: str, svc: str,
                        layout: limits.Layout) -> bool:
    p_live = live_points.get(person) or {}
    if svc in (p_live.get(ap) or ()):
        return True
    proj = enforcers.attachment_project(ap)
    if proj is not None:
        return svc in layout.covered(p_live, proj)
    if layout.managed:
        if layout.hierarchy:
            scoped = [p for p in layout.managed if ap in (layout.hierarchy.get(p) or ())]
            if not scoped and "/organizations/" in ap:
                scoped = list(layout.managed)
        else:
            scoped = list(layout.managed)
        if scoped and all(svc in layout.covered(p_live, p) for p in scoped):
            return True
    return False


def _settled_attachments(apply_res: dict, aps, *, stale_aps=()) -> tuple[set[str], set[tuple[str, str]]]:
    if not isinstance(apply_res, dict) or apply_res.get("violations"):
        return set(), set()
    items = [it for it in (apply_res.get("items") or ()) if isinstance(it, dict)]
    held_pairs: set[tuple[str, str]] = set()
    layout_info = apply_res.get("layout")
    if isinstance(layout_info, dict):
        for h in layout_info.get("held") or ():
            if not isinstance(h, dict):
                continue
            pkey = identity.person_key(h.get("principal") or "") or identity.cleanup_key(h.get("principal") or "")
            lap = h.get("attachment")
            if pkey and lap:
                held_pairs.add((pkey, lap))
    # Any 429 stale-cache fallback during this run (including upward/downward overflow hosts) means this run is not
    # settled: never promote new denials into `applied_denies` from a stale snapshot.
    if stale_aps:
        return set(), held_pairs
    unsettled_statuses = {"pending", "failed", "deferred"}
    if isinstance(layout_info, dict):
        if any(it.get("status") in unsettled_statuses for it in items):
            return set(), held_pairs
        return set(aps), held_pairs
    unsettled_aps = {it.get("attachment") for it in items
                     if it.get("status") in unsettled_statuses and it.get("attachment")}
    return set(aps) - unsettled_aps, held_pairs


def _prune_applied_denies_in_doc(doc: dict, *, people=(), restore_projects: dict | None = None,
                                 target_services=None, clear_all: bool = False) -> bool:
    if clear_all:
        return doc.pop("applied_denies", None) is not None
    cur = doc.get("applied_denies")
    if not isinstance(cur, dict):
        return False
    by_person = cur.get("by_person")
    if not isinstance(by_person, dict) or not by_person:
        return False
    if target_services is not None:
        drop_svcs: set[str] | None = set(target_services)
        if not drop_svcs:
            return False
    else:
        drop_svcs = None
    changed = False
    new_by_person = copy.deepcopy(by_person)
    for person in (people or ()):
        if person not in new_by_person:
            continue
        if drop_svcs is not None:
            ap_map = new_by_person[person]
            if isinstance(ap_map, dict):
                for ap in list(ap_map):
                    rem = [s for s in (ap_map.get(ap) or ()) if s not in drop_svcs]
                    if rem != list(ap_map.get(ap) or ()):
                        changed = True
                        if rem:
                            ap_map[ap] = rem
                        else:
                            ap_map.pop(ap, None)
                if not ap_map:
                    new_by_person.pop(person, None)
        else:
            new_by_person.pop(person, None)
            changed = True
    for person, projs in (restore_projects or {}).items():
        ap_map = new_by_person.get(person)
        if not isinstance(ap_map, dict):
            continue
        drop_p = set(projs or ())
        for ap in list(ap_map):
            pid = enforcers.attachment_project(ap)
            if pid is None or pid in drop_p:
                if drop_svcs is not None:
                    rem = [s for s in (ap_map.get(ap) or ()) if s not in drop_svcs]
                    if rem != list(ap_map.get(ap) or ()):
                        changed = True
                        if rem:
                            ap_map[ap] = rem
                        else:
                            ap_map.pop(ap, None)
                else:
                    ap_map.pop(ap, None)
                    changed = True
        if not ap_map:
            new_by_person.pop(person, None)
    if changed:
        doc["applied_denies"] = dict(cur, by_person=new_by_person)
    return changed


def _prune_narrowed_block_in_doc(doc: dict, email: str, old_rec: dict, new_rec: dict) -> None:
    """Prunes services or projects dropped when overwriting a block / block rule."""
    old_svcs = set(old_rec.get("services") or ())
    new_svcs = set(new_rec.get("services") or ())
    dropped_svcs = old_svcs - new_svcs
    if dropped_svcs:
        _prune_applied_denies_in_doc(doc, people=(email,), target_services=dropped_svcs)
    new_projs = new_rec.get("projects")
    if new_projs is not None:
        keep_p = set(new_projs)
        cur = doc.get("applied_denies")
        by_p = (cur or {}).get("by_person") if isinstance(cur, dict) else None
        ap_map = (by_p or {}).get(email) if isinstance(by_p, dict) else None
        if isinstance(ap_map, dict):
            new_ap_map = {ap: list(svcs) for ap, svcs in ap_map.items()
                          if enforcers.attachment_project(ap) in keep_p}
            if len(new_ap_map) != len(ap_map):
                new_by_p = dict(by_p)
                if new_ap_map:
                    new_by_p[email] = new_ap_map
                else:
                    new_by_p.pop(email, None)
                doc["applied_denies"] = dict(cur, by_person=new_by_p)


def _prune_applied_denies(ctx, *, people=(), restore_projects: dict | None = None,
                          target_services=None, clear_all: bool = False) -> None:
    if getattr(ctx, "simulation", False):
        return
    try:
        snap, _ = ctx.store.load(USER_CAPS_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return
    if not isinstance(snap, dict) or not snap.get("applied_denies"):
        return

    def _mut(doc):
        _prune_applied_denies_in_doc(doc, people=people, restore_projects=restore_projects,
                                     target_services=target_services, clear_all=clear_all)
        return doc

    try:
        ctx.store.mutate(USER_CAPS_DOC, _mut)
    except Exception:  # pylint: disable=broad-except
        LOG.debug("applied_denies prune skipped")


def _update_applied_denies_after_direct(ctx, state_doc: dict, deny_state: enforcers.DenyState,
                                        per_ap: dict, apply_res: dict, *, stale_aps=(),
                                        excluded_people=(), lifts=(), restore_projects=None,
                                        group_restores=None, affected_people=None) -> None:
    """Updates `applied_denies` after a direct IAM Deny write (`block_user`, `unblock_user`, `put_user_cap`, groups).

    Prunes any explicit lift; when the direct write is not fully settled (pending LRO, failure, stale read, or
    deferred), drops the baseline for every affected person so the next settled cycle rebuilds it cleanly without
    risking false alarms."""
    if getattr(ctx, "simulation", False):
        return
    now = utcnow()
    cur_pid, cur_att = _applied_denies_config(ctx)
    aps = [st.attachment for st in deny_state.attachments if st.error is None and not st.foreign]
    ok_direct = not apply_res.get("violations") and all(
        it.get("status") in ("applied", "pending", "skipped") for it in (apply_res.get("items") or ())
    )
    settled_aps, held_pairs = (_settled_attachments(apply_res, aps, stale_aps=stale_aps)
                               if ok_direct else (set(), set()))
    fully_settled = bool(ok_direct and not stale_aps and len(settled_aps) == len(aps))
    wanted = _wanted_by_person(per_ap)
    excluded = set(excluded_people or ())
    removed_pairs: set[tuple[str, str]] = set()
    touched_people: set[str] = set()
    for it in (apply_res.get("items") or ()):
        if not isinstance(it, dict):
            continue
        ap = it.get("attachment")
        for key in ("add", "remove"):
            for uri in (it.get(key) or ()):
                p = identity.person_key(uri) or identity.cleanup_key(uri)
                if p:
                    touched_people.add(p)
                    if key == "remove" and ap and it.get("status") in ("applied", "pending"):
                        removed_pairs.add((p, ap))
    drop_if_unsettled = (set(affected_people or ()) | set(lifts or ()) | set((restore_projects or {}).keys())
                         | set((group_restores or {}).keys()) | touched_people)

    # Map each person to the group IDs that supplied a block/block-rule in the expanded snapshot so pruning inside
    # `_mut(doc)` checks live `doc` (preserving concurrently added user blocks/rules) while still honoring active
    # group blocks/rules without reading `groups.json` inside the mutation callback.
    group_block_sources: dict[str, set[str]] = {}
    for p, rec in (state_doc.get("blocks") or {}).items():
        if isinstance(rec, dict) and not _rule_expired(rec, now):
            gids = limits.source_groups(rec.get("source"))
            if gids:
                group_block_sources.setdefault(p, set()).update(gids)
    for p, rec in (state_doc.get("rules") or {}).items():
        if isinstance(rec, dict) and rec.get("type") == "block" and not _rule_expired(rec, now):
            gids = limits.source_groups(rec.get("source"))
            if gids:
                group_block_sources.setdefault(p, set()).update(gids)

    def _has_live_denial(live_doc: dict, person: str) -> bool:
        if _has_stored_denial_record(_state_from_doc(live_doc), person, now):
            return True
        gids = group_block_sources.get(person)
        if not gids:
            return False
        g_blocks = live_doc.get("group_blocks") or {}
        g_rules = live_doc.get("group_rules") or {}
        for gid in gids:
            gb = g_blocks.get(gid)
            if isinstance(gb, dict) and not _rule_expired(gb, now):
                return True
            gr = limits.decode_rule(g_rules.get(gid))
            if isinstance(gr, dict) and gr.get("type") == "block" and not _rule_expired(gr, now):
                return True
        return False

    def _mut(doc):
        prev = doc.get("applied_denies")
        same_cfg = isinstance(prev, dict) and prev.get("policy_id") == cur_pid and prev.get("deny_attachment") == cur_att
        if not same_cfg and not fully_settled:
            return doc
        by_person = copy.deepcopy(prev.get("by_person") or {}) if same_cfg else {}
        if same_cfg:
            tmp = {"applied_denies": {"policy_id": cur_pid, "deny_attachment": cur_att, "by_person": by_person}}
            _prune_applied_denies_in_doc(
                tmp,
                people=set(lifts or ()) | {p for p in (group_restores or ()) if p not in wanted},
                restore_projects=restore_projects,
            )
            by_person = tmp["applied_denies"]["by_person"]
            for p, ap in removed_pairs:
                if p in by_person and ap not in (wanted.get(p) or {}):
                    by_person[p].pop(ap, None)
                    if not by_person[p]:
                        by_person.pop(p, None)
        if not fully_settled:
            for person in drop_if_unsettled:
                by_person.pop(person, None)
        else:
            for person, want_aps in wanted.items():
                if person in excluded or not _has_live_denial(doc, person):
                    continue
                for ap, want_svcs in want_aps.items():
                    if ap in settled_aps and (person, ap) not in held_pairs and want_svcs:
                        by_person.setdefault(person, {})[ap] = sorted(want_svcs)
        for person in list(by_person):
            if not _has_live_denial(doc, person) or not by_person[person]:
                by_person.pop(person, None)
        if by_person or same_cfg:
            doc["applied_denies"] = {
                "policy_id": cur_pid,
                "deny_attachment": cur_att,
                "at": iso(now),
                "by_person": by_person,
            }
        return doc

    try:
        ctx.store.mutate(USER_CAPS_DOC, _mut)
    except Exception:  # pylint: disable=broad-except
        LOG.debug("direct applied_denies update skipped")


def _detect_external_deny_changes(ctx, doc: dict, state: dict, deny_state: enforcers.DenyState,
                                  per_ap: dict, *, stale_aps, layout: limits.Layout,
                                  deferred_blocks, plan: dict, bg_all, bg_proj: dict,
                                  bg_groups: dict, recreated, now: dt.datetime) -> dict[str, set[str]]:
    """Detects previously applied denials missing from readable, non-foreign, non-stale managed policies.

    Returns `{attachment: {person_key, ...}}` (empty dict when nothing external was detected). If ANY read in this
    run fell back to a 429 stale cache (including upward/downward overflow hosts), skips detection for the whole run."""
    if stale_aps:
        return {}
    prev = doc.get("applied_denies") if isinstance(doc, dict) else None
    if not isinstance(prev, dict):
        return {}
    cur_pid, cur_att = _applied_denies_config(ctx)
    if prev.get("policy_id") != cur_pid or prev.get("deny_attachment") != cur_att:
        return {}
    prev_by_person = prev.get("by_person")
    if not isinstance(prev_by_person, dict) or not prev_by_person:
        return {}
    wanted = _wanted_by_person(per_ap)
    if not wanted:
        return {}
    prot = protection.of_state(state)
    restored_all = set(plan.get("restore") or ()) | set(bg_all or ())
    recreated_set = set(recreated or ())
    deferred_set = set(deferred_blocks or ())
    stale_set = set(stale_aps or ())
    live_points: dict[str, dict[str, frozenset]] = {}
    upper_readable = set(layout.scope_points)
    for st in deny_state.attachments:
        if st.error is not None or st.foreign or st.attachment in stale_set:
            continue
        if enforcers.attachment_project(st.attachment) is None:
            upper_readable.add(st.attachment)
        for em, svcs in deny_state.services_at(st.attachment).items():
            live_points.setdefault(em, {})[st.attachment] = svcs
    det_layout = (layout if upper_readable == set(layout.scope_points)
                  else _layout_for(ctx, upper_readable))

    det_by_ap: dict[str, set[str]] = {}
    for person, prev_aps in prev_by_person.items():
        if not isinstance(prev_aps, dict):
            continue
        if (person in restored_all or person in recreated_set or person in deferred_set
                or person in (bg_groups or {}) or prot.reason(person)):
            continue
        if not _has_stored_denial_record(state, person, now):
            continue
        want_aps = wanted.get(person)
        if not want_aps:
            continue
        bg_p = set((bg_proj or {}).get(person) or ())
        for ap, prev_svcs_raw in prev_aps.items():
            if bg_p and enforcers.attachment_project(ap) in bg_p:
                continue
            want_svcs = want_aps.get(ap)
            if not want_svcs:
                continue
            st = deny_state.by_attachment.get(ap)
            if st is None or st.error is not None or st.foreign or ap in stale_set:
                continue
            check_svcs = set(prev_svcs_raw or ()) & set(want_svcs)
            if not check_svcs:
                continue
            if any(not _is_covered_in_live(live_points, person, ap, svc, det_layout) for svc in check_svcs):
                det_by_ap.setdefault(ap, set()).add(person)
    return det_by_ap


def _next_applied_denies(doc: dict, ctx, state: dict, per_ap: dict, apply_res: dict, *,
                         deny_state: enforcers.DenyState, stale_aps, excluded_people,
                         ok_apply: bool, restore_only: bool, plan: dict,
                         bg_all, bg_proj: dict, bg_groups: dict, now: dt.datetime) -> dict:
    """Computes the updated `applied_denies` baseline after an enforcement cycle."""
    cur_pid, cur_att = _applied_denies_config(ctx)
    prev = doc.get("applied_denies")
    same_cfg = isinstance(prev, dict) and prev.get("policy_id") == cur_pid and prev.get("deny_attachment") == cur_att
    prev_map = copy.deepcopy(prev.get("by_person") or {}) if same_cfg else {}
    aps = [st.attachment for st in deny_state.attachments if st.error is None and not st.foreign]
    settled_aps, held_pairs = (_settled_attachments(apply_res, aps, stale_aps=stale_aps)
                               if ok_apply else (set(), set()))
    wanted = _wanted_by_person(per_ap)
    excluded = set(excluded_people or ())

    if restore_only:
        tmp = {"applied_denies": {"policy_id": cur_pid, "deny_attachment": cur_att, "by_person": prev_map}}
        _prune_applied_denies_in_doc(
            tmp,
            people=set(plan.get("restore") or ()) | set(bg_all or ()) | set((bg_groups or {}).keys()),
            restore_projects=bg_proj,
        )
        by_person = tmp["applied_denies"]["by_person"]
        narrowed = set(plan.get("narrow") or ()) | set((plan.get("service_changes") or {}).keys())
        for person in narrowed:
            if person not in by_person:
                continue
            want_aps = wanted.get(person) or {}
            for ap in list(by_person[person]):
                if ap not in want_aps:
                    by_person[person].pop(ap, None)
                else:
                    kept = sorted(set(by_person[person][ap]) & set(want_aps[ap]))
                    if kept:
                        by_person[person][ap] = kept
                    else:
                        by_person[person].pop(ap, None)
            if not by_person[person]:
                by_person.pop(person, None)
        return {"policy_id": cur_pid, "deny_attachment": cur_att, "at": iso(now), "by_person": by_person}

    next_map: dict[str, dict[str, list[str]]] = {}
    for person, want_aps in wanted.items():
        if person in excluded:
            continue
        p_prev = prev_map.get(person) if isinstance(prev_map.get(person), dict) else {}
        p_out: dict[str, list[str]] = {}
        for ap, want_svcs in want_aps.items():
            if (person, ap) in held_pairs:
                continue
            if ap in settled_aps:
                svcs = sorted(want_svcs)
            else:
                svcs = sorted(set(p_prev.get(ap) or ()) & set(want_svcs))
            if svcs:
                p_out[ap] = svcs
        if p_out:
            next_map[person] = p_out
    return {"policy_id": cur_pid, "deny_attachment": cur_att, "at": iso(now), "by_person": next_map}


def _apply_people_cap(entry: dict, people: list[str], *, limit: int = MAX_EXTERNAL_CHANGE_PEOPLE,
                      min_total: int = 0, already_truncated: bool = False) -> dict:
    total = max(len(people), int(min_total or 0))
    truncated = bool(already_truncated or total > limit)
    entry["people"] = people[:limit]
    if truncated:
        entry["people_count"] = total
        entry["people_truncated"] = True
    return entry


def _active_external_by_ap(raw: dict | None, now: dt.datetime) -> dict[str, dict]:
    if not isinstance(raw, dict):
        return {}
    by_ap_raw = raw.get("by_attachment")
    out: dict[str, dict] = {}
    if isinstance(by_ap_raw, dict):
        for ap, rec in by_ap_raw.items():
            if not isinstance(rec, dict) or not isinstance(ap, str):
                continue
            last_dt = timeutil.parse_rfc3339(rec.get("last_seen_at"))
            if last_dt is None or (now - last_dt).total_seconds() >= EXTERNAL_CHANGE_WINDOW_SECONDS:
                continue
            first_s = rec.get("first_seen_at") if timeutil.parse_rfc3339(rec.get("first_seen_at")) else rec["last_seen_at"]
            people = sorted({str(p) for p in (rec.get("people") or ()) if isinstance(p, str) and p})
            entry = {
                "first_seen_at": first_s,
                "last_seen_at": rec["last_seen_at"],
                "notify_seq": int(rec.get("notify_seq") or 0),
            }
            _apply_people_cap(entry, people, min_total=int(rec.get("people_count") or 0),
                              already_truncated=bool(rec.get("people_truncated")))
            if isinstance(rec.get("notified_at"), str) and timeutil.parse_rfc3339(rec.get("notified_at")):
                entry["notified_at"] = rec["notified_at"]
            out[ap] = entry
        return out
    last_dt = timeutil.parse_rfc3339(raw.get("last_seen_at"))
    if last_dt is not None and (now - last_dt).total_seconds() < EXTERNAL_CHANGE_WINDOW_SECONDS:
        first_s = raw.get("first_seen_at") if timeutil.parse_rfc3339(raw.get("first_seen_at")) else raw["last_seen_at"]
        people = sorted({str(p) for p in (raw.get("people") or ()) if isinstance(p, str) and p})
        for ap in (raw.get("attachments") or ()):
            if isinstance(ap, str) and ap:
                out[ap] = _apply_people_cap({"first_seen_at": first_s, "last_seen_at": raw["last_seen_at"]},
                                            people, min_total=int(raw.get("people_count") or 0),
                                            already_truncated=bool(raw.get("people_truncated")))
    return out


def active_external_deny_changes(doc: dict | None, *, now: dt.datetime | None = None) -> dict | None:
    """Returns active external deny change summary seen within the last 24 h, or None."""
    now = now or utcnow()
    if not isinstance(doc, dict):
        return None
    by_ap = _active_external_by_ap(doc.get("external_deny_changes"), now)
    if not by_ap:
        return None
    people = sorted({p for rec in by_ap.values() for p in (rec.get("people") or ())})
    any_trunc = any(bool(rec.get("people_truncated")) for rec in by_ap.values())
    min_total = max((int(rec.get("people_count") or len(rec.get("people") or ())) for rec in by_ap.values()), default=0)
    atts = sorted(by_ap)
    first_seen = min((rec["first_seen_at"] for rec in by_ap.values()),
                     key=lambda s: timeutil.parse_rfc3339(s) or now)
    last_seen = max((rec["last_seen_at"] for rec in by_ap.values()),
                    key=lambda s: timeutil.parse_rfc3339(s) or now)
    return _apply_people_cap({
        "attachments": atts,
        "first_seen_at": first_seen,
        "last_seen_at": last_seen,
    }, people, min_total=min_total, already_truncated=any_trunc)


def _record_external_deny_changes_in_doc(doc: dict, ctx, det_by_ap: dict[str, set[str]], *,
                                         now: dt.datetime) -> tuple[dict | None, list[tuple[str, str, dict]]]:
    """Updates rolling 24 h `external_deny_changes` state in `doc` and returns `(run_summary_obj, to_notify)`.

    Preserves `notified_at` / `notify_seq` until `webhooks.notify_once` actually succeeds (so transient or partial
    webhook failures retry cleanly without silencing the 24 h alert or duplicating healthy subscribers)."""
    now_s = iso(now)
    by_ap = _active_external_by_ap(doc.get("external_deny_changes"), now)
    if not det_by_ap:
        if by_ap:
            summary_all = active_external_deny_changes({"external_deny_changes": {"by_attachment": by_ap}}, now=now)
            doc["external_deny_changes"] = dict(summary_all, by_attachment=by_ap)
        else:
            doc.pop("external_deny_changes", None)
        return None, []

    pid = enforcers.policy_id(ctx.config)
    to_notify: list[tuple[str, str, dict]] = []
    for ap, people_set in sorted(det_by_ap.items()):
        prev_rec = by_ap.get(ap)
        ap_first = prev_rec["first_seen_at"] if prev_rec else now_s
        prev_people = set((prev_rec or {}).get("people") or ())
        merged_people = sorted(prev_people | set(people_set))
        prev_total = int((prev_rec or {}).get("people_count") or len(prev_people))
        prev_trunc = bool((prev_rec or {}).get("people_truncated"))
        prev_notified_s = (prev_rec or {}).get("notified_at")
        prev_notified_dt = timeutil.parse_rfc3339(prev_notified_s) if prev_notified_s else None
        notify_seq = int((prev_rec or {}).get("notify_seq") or 0)
        should_notify = (prev_notified_dt is None
                         or (now - prev_notified_dt).total_seconds() >= EXTERNAL_CHANGE_WINDOW_SECONDS)
        entry = {
            "first_seen_at": ap_first,
            "last_seen_at": now_s,
            "notify_seq": notify_seq,
        }
        _apply_people_cap(entry, merged_people, min_total=max(prev_total, len(people_set)),
                          already_truncated=prev_trunc)
        if prev_notified_s:
            entry["notified_at"] = prev_notified_s
        by_ap[ap] = entry
        if should_notify:
            sorted_det = sorted(people_set)
            dedupe_key = "%s|%s|%d" % (ap, ap_first, notify_seq)
            to_notify.append((ap, dedupe_key, {
                "attachment": ap,
                "policy_id": pid,
                "people": sorted_det[:MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE],
                "count": len(sorted_det),
                "people_truncated": len(sorted_det) > MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE,
                "first_seen_at": ap_first,
                "last_seen_at": now_s,
                "remediation": (
                    "Assign one project to one hub (exclude it from one of them), "
                    "or configure a different DENY_POLICY_ID per hub."
                ),
            }))

    summary_all = active_external_deny_changes({"external_deny_changes": {"by_attachment": by_ap}}, now=now)
    doc["external_deny_changes"] = dict(summary_all, by_attachment=by_ap)
    run_people = sorted({p for ps in det_by_ap.values() for p in ps})
    run_atts = sorted(det_by_ap)
    run_first = min((by_ap[ap]["first_seen_at"] for ap in run_atts),
                    key=lambda s: timeutil.parse_rfc3339(s) or now)
    run_obj = _apply_people_cap({
        "attachments": run_atts,
        "first_seen_at": run_first,
        "last_seen_at": now_s,
    }, run_people)
    return run_obj, to_notify


def _mark_external_notified(ctx, aps, now_s: str) -> None:
    """Stamps `notified_at` and advances `notify_seq` only for attachments whose webhook delivery succeeded."""
    if not aps or getattr(ctx, "simulation", False):
        return
    ap_set = set(aps)

    def _mut(doc):
        raw = doc.get("external_deny_changes")
        if not isinstance(raw, dict) or not isinstance(raw.get("by_attachment"), dict):
            return doc
        by_ap = copy.deepcopy(raw["by_attachment"])
        changed = False
        for ap in ap_set:
            rec = by_ap.get(ap)
            if isinstance(rec, dict):
                rec["notified_at"] = now_s
                rec["notify_seq"] = int(rec.get("notify_seq") or 0) + 1
                changed = True
        if changed:
            doc["external_deny_changes"] = dict(raw, by_attachment=by_ap)
        return doc

    try:
        ctx.store.mutate(USER_CAPS_DOC, _mut)
    except Exception:  # pylint: disable=broad-except
        LOG.debug("external_deny_changes notified_at update skipped")


# ---------------------------------------------------------------------------
# Enforcement Cycle: POST /v1/caps/enforce & enforce_job.py
# ---------------------------------------------------------------------------

NOTIFY_ONLY_RELEASE_KEY = "notify_only_release"


def _arm_notify_only_release(ctx) -> None:
    """While the backend is iam_deny, a later switch to notify_only must release the managed deny entries once."""
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    if doc.get(NOTIFY_ONLY_RELEASE_KEY):
        def _arm(d):
            d.pop(NOTIFY_ONLY_RELEASE_KEY, None)
            return d
        ctx.store.mutate(USER_CAPS_DOC, _arm)


def _release_points(ctx, doc: dict, bg_proj: dict, bg_extra) -> list[str]:
    """Every attachment point a switch to notify_only has to clear."""
    expanded = groups_svc.expand_state(ctx, _state_from_doc(doc))
    projects = _scoped_projects(expanded) | {p for ps in bg_proj.values() for p in ps} | set(bg_extra)
    scope_points = list(enforcers.attachment_points(ctx))
    extra_pts = [ap for ap in (enforcers.project_attachment(p) for p in sorted(projects)) if ap]
    extra_pts += enforcers.ledger_points(ctx)
    if any(enforcers.attachment_project(ap) is None for ap in scope_points):
        # Also release any stale fallback policy left on the hub project before org-level attachment became active.
        hub_ap = enforcers.project_attachment(ctx.project)
        if hub_ap:
            extra_pts.append(hub_ap)
    points = list(dict.fromkeys(scope_points + extra_pts))
    allowed = set(enforcers.allowed_attachments(ctx))
    points = [ap for ap in points if ap in allowed]
    return points


def _notify_only_release(ctx, policy: dict, *, deny_client=None, use_job: bool = False) -> dict | None:
    """notify_only never enforces, so every entry left in the managed user deny policy (written while the backend was
    iam_deny) is stale and would silently keep people blocked while every status view says "notify only". Releases
    them once after the switch, plus any queued explicit lift. Returns None when there is nothing to do."""
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    bg_all, bg_proj, bg_groups, bg_extra = _pending_breakglass(ctx)
    armed = doc.get(NOTIFY_ONLY_RELEASE_KEY) != "done"
    if not (armed or bg_all or bg_proj or bg_groups or bg_extra):
        return None
    if use_job:
        try:
            job_res = _trigger_enforcer_job(ctx)
        except GcpError:
            job_res = None
        if job_res:
            return {"executed": True, "result": "job_started", "job": job_res, "changes": []}
    points = _release_points(ctx, doc, bg_proj, bg_extra)
    state = enforcers.read_state(ctx, attachments=points, client=deny_client, fresh=True)
    usable = [st for st in state.attachments if st.error is None and not st.foreign]
    transient = any(st.error in enforcers.TRANSIENT_KINDS or st.error in ("rate_limited", "internal_error")
                    for st in state.attachments if st.error)

    def _done(d):
        d[NOTIFY_ONLY_RELEASE_KEY] = "done"
        d.pop("applied_denies", None)
        return d

    has_physical = bool(state.physical and any(any(sh.exists for sh in h.shards.values())
                                               for h in state.physical.values()))
    if not any(st.principals for st in usable) and not has_physical:
        if not transient:
            ctx.store.mutate(USER_CAPS_DOC, _done)
            if usable:
                _clear_breakglass(ctx, bg_all, bg_proj, bg_groups, bg_extra)
        return None
    apply_res = enforcers.apply(ctx, enforcers.DenyState(usable, physical=state.physical), {}, dry_run=False,
                                client=deny_client, per_attachment={st.attachment: {} for st in usable})
    ok = not apply_res["violations"] and all(it.get("status") in ("applied", "pending", "skipped")
                                             for it in apply_res["items"])
    if ok:
        if not transient:
            ctx.store.mutate(USER_CAPS_DOC, _done)
        _clear_breakglass(ctx, bg_all, bg_proj, bg_groups, bg_extra)
    _invalidate_caps_caches(ctx)
    released = sorted({identity.person_key(p) or p for st in usable for p in st.principals})
    audit.write_audit(ctx, "caps.notify_only.released", target="global",
                      details={"released": released, "count": len(released), "ok": ok})
    return {"executed": bool(apply_res.get("applied")), "result": "breakglass_restored" if ok else "failed",
            "released": released, "changes": apply_res.get("items") or []}


def _after_lifts(targets: dict, lifted_all, lifted_projects: dict, managed, *, explicit_fn=None) -> dict:
    """Queued unblocks win over limit suspensions of the same run, while active explicit blocks survive."""
    out = dict(targets)
    for em in lifted_all:
        if em in out:
            exp = limits.to_public(explicit_fn(em)) if explicit_fn is not None else {}
            out[em] = dict(out[em], denied=exp, suspended={})
    for em, projects in (lifted_projects or {}).items():
        if em in out:
            susp_left = (limits.drop_projects({"holds": out[em]["suspended"]}, projects, managed)
                         if out[em].get("suspended") else None)
            new_susp = (susp_left or {}).get("holds") or {}
            if explicit_fn is not None:
                new_denied = limits.to_public(limits.merge(limits.from_public(new_susp), explicit_fn(em)))
            else:
                den_left = (limits.drop_projects({"holds": out[em]["denied"]}, projects, managed)
                            if out[em].get("denied") else None)
                new_denied = (den_left or {}).get("holds") or {}
            out[em] = dict(out[em], denied=new_denied, suspended=new_susp)
    return out


def _service_account_release(row: dict) -> dict | None:
    """Details when a service account is released because the limit that held it may only alert (upgrade to 1.9.0,
    `on_limit` changed, protection), not because the period ended or its usage is below the limit."""
    if row.get("principal_type") != identity.SERVICE_ACCOUNT or not (row.get("blocked_services")
                                                                     or row.get("blocked_projects")):
        return None
    was = {"blocked_services": list(row.get("blocked_services") or []),
           "blocked_projects": dict(row.get("blocked_projects") or {})}
    if row.get("protected"):
        return dict(was, reason="protected", detail=row.get("protected_reason"))
    # `on_limit` counts as well as the usage: at an upgrade the usage may be unreadable, the release happens anyway.
    if row.get("over_cap") is True or row.get("on_limit") in ("notify", "review") or row.get("unapplied_group_blocks"):
        return dict(was, reason="limits_only_alert_on_this_service_account",
                    exceeded=[{k: e.get(k) for k in ("source", "dimension", "on_limit")} for e in row.get("exceeded") or []])
    return None


def _lift_blocks_removed_during_run(ctx, policy: dict, added: list[str], *, deny_client=None) -> dict | None:
    """A cycle plans its block additions from the records it read at the start. If an admin removed the block in the
    meantime (group unblock / delete, user unblock - possibly handled by a concurrent Enforcer Job execution that saw
    nothing to lift yet), the cycle wrote a deny entry no record justifies; it stayed until the NEXT scheduled cycle
    (live: zero-usage members shown "suspended / auto_cap" for ~10 min after group block -> unblock). Re-reads the
    records now and immediately lifts every person added by this run whose block is gone (own suspension kept)."""
    ctx.store.clear_cache(USER_CAPS_DOC)
    ctx.store.clear_cache(groups_svc.GROUPS_DOC)
    doc, _ = ctx.store.load(USER_CAPS_DOC, fresh=True)
    now = utcnow()
    state = groups_svc.expand_state(ctx, _state_from_doc(doc), now, policy=policy)
    gone = []
    for em in added:
        blk = effective_block_record((state.get("blocks") or {}).get(em), now)
        rule = (state.get("rules") or {}).get(em)
        blocked = (isinstance(blk, dict)
                   or (isinstance(rule, dict) and rule.get("type") == "block" and not _rule_expired(rule, now)))
        if not blocked:
            gone.append(em)
    if not gone:
        return None
    client = deny_client or enforcers.DenyPolicyClient(ctx)  # direct: this IS the enforcement run
    try:
        res = _reconcile_direct_change(ctx, policy, doc, deny_client=client, group_restores={em: [] for em in gone})
    except GcpError as err:
        res = {"applied": False, "error": err.kind}
    _invalidate_caps_caches(ctx)
    audit.write_audit(ctx, "caps.enforce.post_apply_lift", target="global",
                      details={"lifted": gone, "applied": bool(res.get("applied"))})
    return dict(res, lifted=gone)


def prepare_cycle(ctx, now: dt.datetime | None = None) -> None:
    """Brings stored records into the form this version evaluates. Part of every applying run and of every preview, so
    both evaluate the same records. Each step is idempotent."""
    now = now or utcnow()
    # The rules come first: whether one decided something depends on the blocks the next step may remove.
    for name, step in (("service account rules", lambda: freeze_service_account_rules(ctx)),
                       ("cap request period-end restores", lambda: _restore_expired_cap_requests(ctx, now)),
                       ("model policy block sanitation", lambda: _sanitize_model_blocks(ctx, now)),
                       ("service account group members", lambda: groups_svc.separate_service_accounts(ctx))):
        try:
            step()
        except StoreError:
            raise       # evaluating records in the old form could block a service account nobody confirmed
        except Exception:  # pylint: disable=broad-except
            LOG.exception("%s failed", name)


def _restore_expired_cap_requests(ctx, now: dt.datetime) -> None:
    from . import cap_requests
    cap_requests.recover_stale_journals(ctx, now=now)
    cap_requests.restore_expired(ctx, now=now)


def _sanitize_model_blocks(ctx, now: dt.datetime) -> None:
    from . import user_model_rules
    user_model_rules.sanitize_model_policy_blocks(ctx, now=now)


def evaluate_cycle(ctx, *, now: dt.datetime, deny_client=None, restore_only: bool = False) -> tuple[dict, dict]:
    """The evaluation an enforcement run acts on. The policy preview calls this same function."""
    payload, internal = compute_caps_status(ctx, fresh=True, now=now, deny_client=deny_client, for_enforcement=True)
    if restore_only:
        payload = dict(payload, plan=_restores_of(payload["plan"]))
    return payload, internal


def _restores_of(plan: dict) -> dict:
    """The plan without anything that newly denies somebody."""
    return dict(plan, suspend=[], suspend_projects={}, block=[], extend=[],
                service_changes={em: {"add": [], "remove": c["remove"]}
                                 for em, c in (plan.get("service_changes") or {}).items() if c["remove"]},
                targets={em: dict(t, denied=t["denied_without_additions"], suspended=t["suspended_without_additions"])
                         for em, t in (plan.get("targets") or {}).items()})


def _collect_check_threshold_events(email: str, checks, *, thresholds, period_start: str,
                                    currency: str, matched_group_id: str | None = None,
                                    cost_basis: str | None = None,
                                    pricing_fallback: bool = False) -> list[tuple[str, str, dict]]:
    out: list[tuple[str, str, dict]] = []
    if not thresholds:
        return out
    groups_: dict[tuple, list] = {}
    for c in checks:
        if c.ratio is not None and not c.source.startswith("pool:"):
            groups_.setdefault((c.scope, c.service), []).append(c)
    for (scope, service), items in groups_.items():
        pct = max(c.ratio for c in items) * 100.0
        usage_view = {"cost_cap": "estimated_cost", "token_cap": "total_tokens", "request_cap": "requests"}
        project = None if scope == limits.ALL else scope
        for thr in thresholds:
            if pct >= thr:
                dkey = webhooks.threshold_dedupe_key(email, period_start, thr, project=project, service=service)
                ev_name = "cap.exceeded" if int(thr) >= 100 else "cap.threshold_reached"
                on_lim = limits.strongest(c.action for c in items if thr < 100 or c.over)
                payload = {
                    "email": email,
                    "period_start": period_start,
                    "threshold_pct": int(thr),
                    "utilization_pct": round(pct, 2),
                    "scope": "project" if project else "total",
                    "project": project,
                    "usage": {usage_view[c.dimension]: c.value for c in items},
                    "limit": dict({c.dimension: c.limit for c in items}, currency=currency),
                    "principal_type": identity.principal_type(email),
                    "matched_group_id": matched_group_id,
                }
                if cost_basis:
                    payload["cost_basis"] = cost_basis
                if pricing_fallback:
                    payload["pricing_fallback"] = True
                if service:
                    payload["service"] = service
                if on_lim:
                    payload["on_limit"] = on_lim
                out.append((dkey, ev_name, payload))
    return out


def notify_check_thresholds(ctx, email: str, checks, *, thresholds, period_start: str, currency: str,
                            matched_group_id: str | None = None, cost_basis: str | None = None,
                            pricing_fallback: bool = False) -> None:
    """`cap.threshold_reached` / `cap.exceeded` for limits evaluated check by check: one event per scope, service and
    threshold, naming what happens at the limit."""
    events = _collect_check_threshold_events(email, checks, thresholds=thresholds,
                                             period_start=period_start, currency=currency,
                                             matched_group_id=matched_group_id,
                                             cost_basis=cost_basis, pricing_fallback=pricing_fallback)
    if events:
        webhooks.dispatch_batch_once(ctx, events,
                                     active_period_starts={period_start} if period_start and period_start != "all" else None)


def collect_group_pool_threshold_events(gid: str, pool: dict, *, thresholds: list[int], period_start: str,
                                        trigger: str = "scheduler", project_filter: str | None = None,
                                        checks_override=None, total_ratio_override: float | None = None,
                                        total_usage_override: dict | None = None,
                                        project_overrides: dict[str, dict] | None = None) -> list[tuple[str, str, dict]]:
    """Unified shared-group-pool threshold event collector used by BOTH `caps.enforce_cycle` and `usage_events.py`.

    Covers `scope="total"`, EVERY project row (`scope="per_project"` and explicit `project_caps`), and every
    `service_caps` check with ONE consistent dedupe key format so project #2+ alerts are never dropped and
    cross-path duplicates never happen."""
    if not thresholds:
        return []
    period_s = period_start or "all"
    checks = list(checks_override) if checks_override is not None else list(pool.get("checks") or ())
    uses_new = bool(pool.get("uses_new_fields"))
    scope = pool.get("scope") or "total"
    usage_view = {"cost_cap": "estimated_cost", "token_cap": "total_tokens", "request_cap": "requests"}
    out: list[tuple[str, str, dict]] = []

    # 1) Service-scoped shared pool checks (`service_caps`)
    svc_groups: dict[tuple, list] = {}
    for c in checks:
        if c.ratio is not None and c.service is not None:
            if project_filter is not None and c.scope != limits.ALL and c.scope != project_filter:
                continue
            svc_groups.setdefault((c.scope, c.service), []).append(c)
    for (sc, svc), c_items in sorted(svc_groups.items(), key=lambda kv: (str(kv[0][0]), str(kv[0][1]))):
        pct = max(c.ratio for c in c_items) * 100.0
        for thr in thresholds:
            if pct >= thr:
                ev_name = "group.cap_exceeded" if int(thr) >= 100 else "group.cap_threshold_reached"
                dkey = ("%s|%s|%s|svc:%s|%s|%d" % (ev_name, gid, sc, svc, period_s, int(thr))
                        if sc != limits.ALL
                        else "%s|%s|svc:%s|%s|%d" % (ev_name, gid, svc, period_s, int(thr)))
                on_lim = limits.strongest(c.action for c in c_items if int(thr) < 100 or c.over)
                body: dict = {
                    "group": gid,
                    "scope": "project" if sc != limits.ALL else "total",
                    "project": None if sc == limits.ALL else sc,
                    "service": svc,
                    "threshold_pct": int(thr),
                    "utilization_pct": round(pct, 2),
                    "usage": {usage_view[c.dimension]: c.value for c in c_items},
                    "limit": {c.dimension: c.limit for c in c_items},
                    "member_count": pool.get("member_count"),
                    "period_start": period_start,
                    "trigger": trigger,
                }
                if on_lim:
                    body["on_limit"] = on_lim
                out.append((dkey, ev_name, body))

    # 2) Total shared pool (`scope == "total"`)
    tot_items = [c for c in checks if c.scope == limits.ALL and c.service is None and c.ratio is not None]
    tot_pct: float | None = None
    if total_ratio_override is not None:
        tot_pct = float(total_ratio_override) * 100.0
    elif tot_items:
        tot_pct = max(c.ratio for c in tot_items) * 100.0
    elif scope == "total" and not uses_new:
        lim = pool.get("limit") or {}
        u = total_usage_override or pool.get("usage") or {}
        ratios = []
        if lim.get("cost_cap") and u.get("estimated_cost") is not None:
            ratios.append(float(u["estimated_cost"]) / float(lim["cost_cap"]) * 100.0)
        if lim.get("token_cap"):
            ratios.append(float(u.get("total_tokens") or 0) / float(lim["token_cap"]) * 100.0)
        if lim.get("request_cap"):
            ratios.append(float(u.get("requests") or 0) / float(lim["request_cap"]) * 100.0)
        tot_pct = max(ratios) if ratios else None
    if tot_pct is not None:
        for thr in thresholds:
            if tot_pct >= thr:
                ev_name = "group.cap_exceeded" if int(thr) >= 100 else "group.cap_threshold_reached"
                dkey = "%s|%s|%s|%d" % (ev_name, gid, period_s, int(thr))
                on_lim = (limits.strongest(c.action for c in tot_items if int(thr) < 100 or c.over)
                          if tot_items else pool.get("on_limit"))
                body = {
                    "group": gid,
                    "scope": "total",
                    "project": None,
                    "threshold_pct": int(thr),
                    "utilization_pct": round(tot_pct, 2),
                    "usage": total_usage_override or pool.get("usage") or {},
                    "limit": pool.get("limit") or {},
                    "over_projects": list(pool.get("over_projects") or []),
                    "member_count": pool.get("member_count"),
                    "period_start": period_start,
                    "trigger": trigger,
                }
                if on_lim:
                    body["on_limit"] = on_lim
                out.append((dkey, ev_name, body))

    # 3) Per-project shared pool (`scope == "per_project"` or explicit `project_caps`)
    prow_by_pid = {str(pr["project"]): pr for pr in (pool.get("projects") or [])
                   if isinstance(pr, dict) and pr.get("project")}
    check_projs = {c.scope for c in checks if c.scope != limits.ALL and c.service is None and c.ratio is not None}
    if project_overrides is not None:
        cand_projs = sorted(project_overrides)
    else:
        cand_projs = sorted(set(prow_by_pid) | check_projs)
    if project_filter is not None:
        cand_projs = [p for p in cand_projs if p == project_filter]
    for proj in cand_projs:
        prow = prow_by_pid.get(proj) or {}
        p_items = [c for c in checks if c.scope == proj and c.service is None and c.ratio is not None]
        if project_overrides is not None and proj in project_overrides:
            ov = project_overrides[proj]
            ppct = (float(ov["ratio"]) * 100.0) if ov.get("ratio") is not None else None
            p_usage = ov.get("usage") or {}
            p_lim = ov.get("limit") or prow.get("limit") or {}
        elif p_items:
            ppct = max(c.ratio for c in p_items) * 100.0
            p_usage = {
                "requests": prow.get("requests", 0),
                "total_tokens": prow.get("total_tokens", 0),
                "estimated_cost": prow.get("estimated_cost"),
            } if prow else {usage_view[c.dimension]: c.value for c in p_items}
            p_lim = prow.get("limit") or {c.dimension: c.limit for c in p_items}
        else:
            ppct = prow.get("utilization_pct") if prow.get("limit") else None
            p_usage = {
                "requests": prow.get("requests", 0),
                "total_tokens": prow.get("total_tokens", 0),
                "estimated_cost": prow.get("estimated_cost"),
            }
            p_lim = prow.get("limit") or {}
        if ppct is None:
            continue
        for thr in thresholds:
            if ppct >= thr:
                ev_name = "group.cap_exceeded" if int(thr) >= 100 else "group.cap_threshold_reached"
                dkey = "%s|%s|%s|%s|%d" % (ev_name, gid, proj, period_s, int(thr))
                on_lim = (limits.strongest(c.action for c in p_items if int(thr) < 100 or c.over)
                          if p_items else pool.get("on_limit"))
                body = {
                    "group": gid,
                    "scope": "project",
                    "project": proj,
                    "threshold_pct": int(thr),
                    "utilization_pct": round(ppct, 2),
                    "usage": p_usage,
                    "limit": p_lim,
                    "member_count": pool.get("member_count"),
                    "period_start": period_start,
                    "trigger": trigger,
                }
                if on_lim:
                    body["on_limit"] = on_lim
                out.append((dkey, ev_name, body))
    return out


def _notify_withheld_principals(ctx, withheld_people, *, trigger: str, now: dt.datetime) -> None:
    if not withheld_people or getattr(ctx, "simulation", False):
        return
    if not webhooks.has_subscribers(ctx, ("enforcement.gate_triggered",)):
        return
    w_sorted = sorted(str(p) for p in withheld_people if p)
    if not w_sorted:
        return
    day = now.strftime("%Y-%m-%d")
    sig = hashlib.sha256(",".join(w_sorted).encode("utf-8")).hexdigest()[:12]
    webhooks.notify_once(ctx, "SELF_PROTECTION|%s|%s" % (day, sig), "enforcement.gate_triggered", {
        "gate": "SELF_PROTECTION",
        "status": "warn",
        "aborted": False,
        "trigger": trigger,
        "principals": w_sorted[:MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE],
        "count": len(w_sorted),
        "principals_truncated": len(w_sorted) > MAX_EXTERNAL_CHANGE_WEBHOOK_PEOPLE,
        "detail": "Self-protection withheld %d principal(s) from IAM Deny writes." % len(w_sorted),
        "at": iso(now),
    })


def _notify_enforcement_gates(ctx, gates: list[dict], plan: dict, *, trigger: str, now: dt.datetime,
                              usage_res=None) -> None:
    if getattr(ctx, "simulation", False) or not gates:
        return
    if not webhooks.has_subscribers(ctx, ("enforcement.gate_triggered",)):
        return
    day = now.strftime("%Y-%m-%d")
    items: list[tuple[str, str, dict]] = []
    for g in gates:
        if not isinstance(g, dict):
            continue
        gid = str(g.get("id") or "")
        st = str(g.get("status") or "")
        if not gid or st not in ("fail", "warn"):
            continue
        # Avoid false alarms on an empty healthy workspace at period start when telemetry is healthy and no
        # restores are withheld.
        if gid == "G3_TELEMETRY_HEALTHY" and st == "warn" and usage_res is not None:
            if (getattr(usage_res, "ok", True) and not getattr(usage_res, "truncated", False)
                    and not plan.get("withheld_restores")):
                continue
        dkey = "enforcement.gate_triggered|%s|%s|%s" % (gid, st, day)
        ev_payload = {
            "gate": gid,
            "status": st,
            "detail": g.get("detail") or "",
            "aborted": bool(plan.get("aborted")),
            "abort_reason": plan.get("abort_reason"),
            "trigger": trigger,
            "deferred": len(plan.get("deferred") or ()),
            "surge_held": len(plan.get("surge_held") or ()),
            "capacity_held": len(plan.get("capacity_held") or ()),
            "withheld_restores": bool(plan.get("withheld_restores")),
            "at": iso(now),
        }
        if g.get("incomplete_coverage"):
            ev_payload["incomplete_coverage"] = True
            ev_payload["omitted_projects"] = int(g.get("omitted_projects") or 0)
            if g.get("omitted_project_ids"):
                ev_payload["omitted_project_ids"] = list(g["omitted_project_ids"])
            if g.get("remediation"):
                ev_payload["remediation"] = g["remediation"]
        items.append((dkey, "enforcement.gate_triggered", ev_payload))
    if items:
        webhooks.dispatch_batch_once(ctx, items)


def _notify_enforcement_failed(ctx, *, trigger: str, now: dt.datetime, apply_res: dict,
                               changes: list[dict], scope: str = "user_caps") -> None:
    if getattr(ctx, "simulation", False):
        return
    if not webhooks.has_subscribers(ctx, ("enforcement.failed",)):
        return
    errors = sorted({str(it.get("error") or "failed") for it in (apply_res.get("items") or ())
                     if isinstance(it, dict) and it.get("status") == "failed"})
    violations = [str(v) for v in (apply_res.get("violations") or ()) if v]
    failed_items = sum(1 for it in (apply_res.get("items") or ())
                       if isinstance(it, dict) and it.get("status") == "failed")
    failed_changes = sum(1 for c in (changes or ()) if isinstance(c, dict) and c.get("status") == "failed")
    hour = now.strftime("%Y-%m-%dT%H")
    sig = hashlib.sha256((scope + "|" + ",".join(errors + violations)).encode("utf-8")).hexdigest()[:12]
    dkey = "enforcement.failed|%s|%s|%s" % (scope, hour, sig)
    webhooks.dispatch_batch_once(ctx, [(dkey, "enforcement.failed", {
        "scope": scope,
        "trigger": trigger,
        "result": "failed",
        "failed_items": failed_items,
        "failed": failed_changes or failed_items,
        "errors": errors,
        "violations": violations,
        "detail": "IAM Deny apply failed (%s)." % (", ".join(errors + violations) or "apply_error"),
        "at": iso(now),
    })])


def _dispatch_cycle_threshold_webhooks(ctx, payload: dict, internal: dict, *,
                                       thresholds: list[int], trigger: str) -> None:
    if not webhooks.has_subscribers(ctx, _CYCLE_WEBHOOK_EVENTS):
        return
    win = internal["window"]
    policy = internal["policy"]
    mode = policy.get("enforcement_mode") or "manual"
    period_s = win["start_iso"] or "all"
    p_cost_basis, p_pricing_fallback = pricing_svc.pricing_basis(internal.get("pricing"))
    pending_events: list[tuple[str, str, dict]] = []
    for gid, pool in sorted((internal.get("group_pools") or {}).items()):
        pending_events.extend(collect_group_pool_threshold_events(
            gid, pool, thresholds=thresholds, period_start=win["start_iso"] or "all", trigger=trigger,
        ))
    for u in payload["users"]:
        if u.get("amount_incomplete") and u.get("on_limit"):
            ev_name = "usage.unmetered_requests"
            pending_events.append((
                "%s|%s|%s" % (ev_name, u["email"], period_s),
                ev_name,
                {"email": u["email"], "principal_type": u["principal_type"], "period_start": win["start_iso"],
                 "unmetered_requests": u["unmetered_requests"], "usage": u["usage"]},
            ))
        if (u.get("rule") or {}).get("type") == "allow" or not thresholds:
            continue
        if u.get("_checks") is not None:
            pending_events.extend(_collect_check_threshold_events(
                u["email"], u["_checks"], thresholds=thresholds,
                period_start=period_s, currency=internal["pricing"].currency,
                matched_group_id=u.get("matched_group_id"),
                cost_basis=p_cost_basis, pricing_fallback=p_pricing_fallback))
            continue
        u_ptype = u.get("principal_type") or identity.principal_type(u["email"])
        u_on_limit = u.get("on_limit") or ("block" if mode == "auto" else "review")
        u_matched_gid = u.get("matched_group_id")
        pct = u.get("utilization_pct") if u.get("cap_scope", "total") == "total" else None
        if pct is not None and u.get("limit", {}).get("applies") != "per_project":
            lim = u.get("limit") or {}
            usage_v = u.get("usage") or {}
            ratios = []
            if lim.get("cost_cap") and usage_v.get("estimated_cost") is not None:
                ratios.append(usage_v["estimated_cost"] / lim["cost_cap"] * 100.0)
            if lim.get("token_cap"):
                ratios.append(usage_v.get("total_tokens", 0) / lim["token_cap"] * 100.0)
            if lim.get("request_cap"):
                ratios.append(usage_v.get("requests", 0) / lim["request_cap"] * 100.0)
            total_pct = max(ratios) if ratios else None
            for thr in thresholds:
                if total_pct is not None and total_pct >= thr:
                    ev_name = "cap.exceeded" if int(thr) >= 100 else "cap.threshold_reached"
                    ev_body = {
                        "email": u["email"], "period_start": period_s, "threshold_pct": int(thr),
                        "utilization_pct": round(total_pct, 2), "scope": "total", "project": None,
                        "usage": u["usage"], "limit": u["limit"],
                        "principal_type": u_ptype, "on_limit": u_on_limit,
                        "matched_group_id": u_matched_gid, "cost_basis": p_cost_basis,
                    }
                    if p_pricing_fallback:
                        ev_body["pricing_fallback"] = True
                    pending_events.append((
                        webhooks.threshold_dedupe_key(u["email"], period_s, thr),
                        ev_name,
                        ev_body,
                    ))
        for prow in u.get("projects") or []:
            ppct = prow.get("utilization_pct")
            if ppct is None or not prow.get("limit"):
                continue
            for thr in thresholds:
                if ppct >= thr:
                    ev_name = "cap.exceeded" if int(thr) >= 100 else "cap.threshold_reached"
                    pev_body = {
                        "email": u["email"], "period_start": period_s, "threshold_pct": int(thr),
                        "utilization_pct": round(ppct, 2), "scope": "project", "project": prow["project"],
                        "usage": prow["usage"], "limit": prow["limit"],
                        "principal_type": u_ptype, "on_limit": u_on_limit,
                        "matched_group_id": u_matched_gid, "cost_basis": p_cost_basis,
                    }
                    if p_pricing_fallback:
                        pev_body["pricing_fallback"] = True
                    pending_events.append((
                        webhooks.threshold_dedupe_key(u["email"], period_s, thr, project=prow["project"]),
                        ev_name,
                        pev_body,
                    ))
    if pending_events:
        webhooks.dispatch_batch_once(
            ctx, pending_events,
            active_period_starts={win["start_iso"]} if win.get("start_iso") else None,
        )


MAX_DIRECT_CYCLES = 3


def _lease_is_lost(ctx, lease_lost=None) -> bool:
    for ev in (lease_lost, getattr(ctx, "lease_lost", None)):
        if ev is not None and hasattr(ev, "is_set") and ev.is_set():
            return True
    return False


def enforce_cycle(ctx, *, trigger: str = "api", dry_run: bool = False,
                  deny_client: enforcers.DenyPolicyClient | None = None,
                  use_job_if_configured: bool = False, restore_only: bool = False,
                  skip_noop_audit: bool = False, lease_held: bool = False,
                  lease_lost=None) -> dict:
    """Evaluates policy, fires threshold webhooks, checks G1-G7 gates, and applies IAM Deny v2.

    `restore_only=True` (immediate reconcile after an admin relaxed / removed a cap) applies only the restores of the
    plan; new suspensions / blocks are left to the scheduled cycle.
    Direct apply cycles (when no Cloud Run Enforcer Job is configured and `lease_held=False`) acquire a short-TTL
    (90s) `enforcer_lease` with heartbeat renewal and `release_or_rerun` follow-up so overlapping invocations never
    race or drop a requested cap-change reconcile, and crashed holders recover within 90s."""
    now = utcnow()
    # Delegate to Cloud Run Enforcer Job immediately BEFORE prepare_cycle/evaluate_cycle/webhooks so the API service
    # does not burn IAM read quota twice, race on webhooks, or abort on API-SA 429s before starting the Job.
    if (not dry_run and use_job_if_configured and deny_client is None
            and (ctx.config.get("caps") or {}).get("enforcement_job")):
        job_res = _trigger_enforcer_job(ctx)
        if job_res:
            policy = effective_policy(ctx)
            _invalidate_caps_caches(ctx)
            if not job_res.get("coalesced"):
                audit.write_audit(ctx, "caps.enforce.job_triggered", target=job_res["job"],
                                  details={"trigger": trigger, "execution": job_res.get("execution")})
            return {
                "object": "enforcement_run",
                "trigger": trigger,
                "mode": "apply",
                "backend": policy.get("enforcement_backend") or "iam_deny",
                "enforcement_mode": policy.get("enforcement_mode"),
                "executed": True,
                "result": "job_started",
                "job": job_res,
                "gates": [],
                "plan": {},
                "changes": [],
            }
    if not dry_run and not lease_held and not getattr(ctx, "simulation", False) and hasattr(ctx.store, "mutate"):
        from .. import enforce_job as ej
        local_holder = "direct-%d-%s" % (os.getpid(), secrets.token_hex(4))
        ttl = ej.DIRECT_LEASE_TTL_SECONDS
        is_admin_trigger = (trigger != "usage_event")
        if not ej.acquire_lease(ctx.store, local_holder, ttl_seconds=ttl,
                                admin=is_admin_trigger, reason=trigger):
            policy = effective_policy(ctx)
            return {
                "object": "enforcement_run",
                "trigger": trigger,
                "mode": "apply",
                "backend": policy.get("enforcement_backend") or "iam_deny",
                "enforcement_mode": policy.get("enforcement_mode"),
                "executed": False,
                "result": "coalesced",
                "gates": [],
                "plan": {},
                "changes": [],
            }
        released = False
        prev_ctx_lost = getattr(ctx, "lease_lost", None)
        try:
            with ej._LeaseHeartbeat(  # pylint: disable=protected-access
                ctx.store, local_holder, interval=ej.DIRECT_LEASE_RENEW_SECONDS, ttl_seconds=ttl,
            ) as hb:
                ctx.lease_lost = hb.lost
                res = None
                cycle_idx = 0
                while True:
                    cycle_now = now if cycle_idx == 0 else utcnow()
                    res = _enforce_cycle_body(
                        ctx, now=cycle_now, trigger=trigger, dry_run=False, deny_client=deny_client,
                        use_job_if_configured=use_job_if_configured,
                        restore_only=(restore_only if cycle_idx == 0 else False),
                        skip_noop_audit=(skip_noop_audit if cycle_idx == 0 else True),
                        lease_lost=hb.lost,
                    )
                    cycle_idx += 1
                    if hb.lost.is_set() or (isinstance(res, dict) and res.get("result") == "lease_lost"):
                        break
                    rr_peek = ej.peek_rerun(ctx.store)
                    is_admin_pending = bool(rr_peek.get("admin"))
                    can_continue = (
                        cycle_idx < MAX_DIRECT_CYCLES
                        or (is_admin_pending and cycle_idx < ej.MAX_ADMIN_DIRECT_CYCLES)
                    )
                    if can_continue:
                        if not ej.release_or_rerun(ctx.store, local_holder, ttl_seconds=ttl):
                            released = True
                            break
                        _invalidate_caps_caches(ctx)
                        continue
                    # Reached loop ceiling: release lease and verify no admin change is stranded (G2E2-05).
                    ej.release_lease(ctx.store, local_holder)
                    released = True
                    tail_rr = ej.peek_rerun(ctx.store)
                    if tail_rr.get("pending") and tail_rr.get("admin"):
                        if ej.acquire_lease(ctx.store, local_holder, ttl_seconds=ttl, admin=True, reason="admin_tail"):
                            released = False
                            ej.consume_rerun_doc(ctx.store)
                            _invalidate_caps_caches(ctx)
                            res = _enforce_cycle_body(
                                ctx, now=utcnow(), trigger=trigger, dry_run=False, deny_client=deny_client,
                                use_job_if_configured=use_job_if_configured, restore_only=False,
                                skip_noop_audit=True, lease_lost=hb.lost,
                            )
                            ej.release_lease(ctx.store, local_holder)
                            released = True
                    break
                return res
        finally:
            ctx.lease_lost = prev_ctx_lost
            if not released:
                ej.release_lease(ctx.store, local_holder)
    return _enforce_cycle_body(
        ctx, now=now, trigger=trigger, dry_run=dry_run, deny_client=deny_client,
        use_job_if_configured=use_job_if_configured, restore_only=restore_only,
        skip_noop_audit=skip_noop_audit, lease_lost=lease_lost,
    )


def _enforce_cycle_body(ctx, *, now: dt.datetime, trigger: str, dry_run: bool,
                        deny_client: enforcers.DenyPolicyClient | None,
                        use_job_if_configured: bool, restore_only: bool,
                        skip_noop_audit: bool, lease_lost=None) -> dict:
    eff_lost = lease_lost if lease_lost is not None else getattr(ctx, "lease_lost", None)
    if not dry_run:
        prepare_cycle(ctx, now)
    # Never hold `_WRITE_LOCK` for dry_run=True or across network I/O / 429 sleeps; GCS CAS + the enforcer lease
    # coordinate concurrent mutations without stalling unrelated direct API writes on this container.
    payload, internal = evaluate_cycle(ctx, now=now, deny_client=deny_client, restore_only=restore_only)
    policy = internal["policy"]
    win = internal["window"]
    plan = payload["plan"]
    gates = payload["gates"]
    backend = policy.get("enforcement_backend") or "iam_deny"
    incomplete_cov = bool(payload.get("incomplete_coverage"))
    omitted_projs = int(payload.get("omitted_projects") or 0)
    p_cost_basis, p_pricing_fallback = pricing_svc.pricing_basis(internal.get("pricing"))

    def _lease_lost_result() -> dict:
        return {
            "object": "enforcement_run",
            "trigger": trigger,
            "mode": "apply",
            "backend": backend,
            "enforcement_mode": policy.get("enforcement_mode"),
            "executed": False,
            "result": "lease_lost",
            "gates": gates,
            "plan": plan,
            "changes": [],
            "incomplete_coverage": incomplete_cov,
            "omitted_projects": omitted_projs,
        }

    if backend == "iam_deny" and not dry_run:
        if _lease_is_lost(ctx, eff_lost):
            return _lease_lost_result()
        _arm_notify_only_release(ctx)

    # Thresholds are dispatched AFTER IAM Deny apply (NTF-P1-07) so slow/broken customer webhooks never delay
    # enforcement, while still firing in manual, notify_only, and aborted runs.
    thresholds = effective_webhook_thresholds(policy)

    extra_principals = (
        internal["metering"].extra.principals
        if internal.get("metering") is not None and internal["metering"].extra is not None
        else None
    )

    # 2. If dry_run, aborted by safety gates, or notify_only: change nothing (except pending break-glass restores).
    changes = []
    if backend == "notify_only" and not dry_run and not plan["aborted"]:
        nres = _notify_only_release(ctx, policy, deny_client=deny_client,
                                    use_job=bool(use_job_if_configured and deny_client is None
                                                 and (ctx.config.get("caps") or {}).get("enforcement_job")))
        if nres is not None:
            _dispatch_cycle_threshold_webhooks(ctx, payload, internal, thresholds=thresholds, trigger=trigger)
            _notify_enforcement_gates(ctx, gates, plan, trigger=trigger, now=now, usage_res=internal.get("usage"))
            return dict({"object": "enforcement_run", "trigger": trigger, "mode": "apply", "backend": backend,
                         "enforcement_mode": policy.get("enforcement_mode"), "gates": gates, "plan": plan,
                         "incomplete_coverage": incomplete_cov, "omitted_projects": omitted_projs},
                        **nres)
    # Explicit lifts queued by unblock / project unblock / group lifts (iam_deny with an enforcer job). They are
    # applied even when telemetry is unhealthy (G3) or a gate aborted additions: lifting is never gated.
    bg_all, bg_proj, bg_groups, bg_extra = (_pending_breakglass(ctx) if (backend == "iam_deny" and not dry_run)
                                            else ([], {}, {}, []))
    if (bg_all or bg_proj or bg_groups or bg_extra) and plan["aborted"] and backend == "iam_deny" and not dry_run:
        bg_proj_list = list({p for ps in bg_proj.values() for p in ps} | set(bg_extra))
        bg_deny = enforcers.extend_state(ctx, internal["deny_state"],
                                         [enforcers.project_attachment(p) for p in bg_proj_list
                                          if enforcers.project_attachment(p)], client=deny_client)
        if bg_deny.readable:
            per_ap = _desired_by_attachment(ctx, policy, internal["state"], bg_deny,
                                            usage_res=internal["usage"], restores=bg_all,
                                            restore_projects=bg_proj, group_restores=bg_groups,
                                            extra_principals=extra_principals)
            if _lease_is_lost(ctx, eff_lost):
                return _lease_lost_result()
            apply_res = enforcers.apply(ctx, bg_deny, {}, dry_run=False, client=deny_client, per_attachment=per_ap)
            if _lease_is_lost(ctx, eff_lost) or any(
                isinstance(it, dict) and it.get("error") == "lease_lost" for it in (apply_res.get("items") or ())
            ):
                return _lease_lost_result()
            ok_bg = not apply_res["violations"] and all(
                it.get("status") in ("applied", "pending", "skipped") for it in apply_res["items"])
            if ok_bg:
                _clear_breakglass(ctx, bg_all, bg_proj, bg_groups, bg_extra)
                _prune_applied_denies(ctx, people=set(bg_all) | set((bg_groups or {}).keys()),
                                      restore_projects=bg_proj)
            _invalidate_caps_caches(ctx)
            audit.write_audit(ctx, "caps.enforce", target="global", details={
                "at": iso(now), "trigger": trigger, "actor": ctx.caller.id, "mode": "apply",
                "result": "breakglass_restored" if ok_bg else "failed", "aborted": True,
                "abort_reason": plan.get("abort_reason"),
                "failed_gates": [g.get("id") for g in gates if g.get("status") == "fail"],
                "incomplete_coverage": incomplete_cov, "omitted_projects": omitted_projs, "version": __version__,
            })
            _notify_enforcement_gates(ctx, gates, plan, trigger=trigger, now=now, usage_res=internal.get("usage"))
            if not ok_bg:
                _notify_enforcement_failed(ctx, trigger=trigger, now=now, apply_res=apply_res,
                                           changes=apply_res.get("items") or [])
            _dispatch_cycle_threshold_webhooks(ctx, payload, internal, thresholds=thresholds, trigger=trigger)
            return {
                "object": "enforcement_run", "trigger": trigger, "mode": "apply",
                "backend": backend, "enforcement_mode": policy.get("enforcement_mode"),
                "executed": bool(apply_res.get("applied")), "result": "breakglass_restored" if ok_bg else "failed",
                "gates": gates, "plan": plan, "changes": apply_res.get("items") or [],
                "incomplete_coverage": incomplete_cov, "omitted_projects": omitted_projs,
            }
    if dry_run or plan["aborted"] or backend == "notify_only":
        result = "dry_run" if dry_run else ("aborted" if plan["aborted"] else "notify_only")
        if not dry_run:
            if plan["aborted"]:
                audit.write_audit(ctx, "caps.enforce", target="global", details={
                    "at": iso(now),
                    "trigger": trigger,
                    "actor": ctx.caller.id,
                    "mode": "apply",
                    "result": "aborted",
                    "aborted": True,
                    "abort_reason": plan.get("abort_reason"),
                    "failed_gates": [g.get("id") for g in gates if g.get("status") == "fail"],
                    "incomplete_coverage": incomplete_cov,
                    "omitted_projects": omitted_projs,
                    "version": __version__,
                })
                _notify_enforcement_gates(ctx, gates, plan, trigger=trigger, now=now, usage_res=internal.get("usage"))
            _dispatch_cycle_threshold_webhooks(ctx, payload, internal, thresholds=thresholds, trigger=trigger)
        return {
            "object": "enforcement_run",
            "trigger": trigger,
            "mode": "dry_run" if dry_run else "apply",
            "backend": backend,
            "enforcement_mode": policy.get("enforcement_mode"),
            "executed": False,
            "result": result,
            "gates": gates,
            "plan": plan,
            "changes": changes,
            "incomplete_coverage": incomplete_cov,
            "omitted_projects": omitted_projs,
        }

    # 3. Direct IAM Deny v2 apply
    deny_state = internal["deny_state"]
    scoped = {p for ps in (plan.get("suspend_projects") or {}).values() for p in ps}
    scoped |= {p for ps in bg_proj.values() for p in ps} | set(bg_extra)
    scoped |= {p for t in (plan.get("targets") or {}).values() for p in t["denied"] if p != limits.ALL}
    ext_client = deny_client or internal.get("deny_client")
    deny_state = enforcers.extend_state(ctx, deny_state, [enforcers.project_attachment(p) for p in scoped
                                                          if enforcers.project_attachment(p)], client=ext_client)
    if not deny_state.readable:
        g1_msg = "Scoped IAM Deny v2 policy could not be read or a foreign policy was detected."
        aborted_gates = [dict(g, status="fail", detail=g1_msg) if g.get("id") == "G1_POLICY_READABLE" else g
                         for g in gates]
        aborted_plan = dict(plan, aborted=True, abort_reason="G1_POLICY_READABLE: " + g1_msg)
        audit.write_audit(ctx, "caps.enforce", target="global", details={
            "at": iso(now),
            "trigger": trigger,
            "actor": ctx.caller.id,
            "mode": "apply",
            "result": "aborted",
            "aborted": True,
            "abort_reason": aborted_plan["abort_reason"],
            "failed_gates": ["G1_POLICY_READABLE"],
            "incomplete_coverage": incomplete_cov,
            "omitted_projects": omitted_projs,
            "version": __version__,
        })
        _notify_enforcement_gates(ctx, aborted_gates, aborted_plan, trigger=trigger, now=now,
                                  usage_res=internal.get("usage"))
        _dispatch_cycle_threshold_webhooks(ctx, payload, internal, thresholds=thresholds, trigger=trigger)
        return {
            "object": "enforcement_run",
            "trigger": trigger,
            "mode": "apply",
            "backend": backend,
            "enforcement_mode": policy.get("enforcement_mode"),
            "executed": False,
            "result": "aborted",
            "gates": aborted_gates,
            "plan": aborted_plan,
            "changes": changes,
            "incomplete_coverage": incomplete_cov,
            "omitted_projects": omitted_projs,
        }
    det_layout = internal.get("layout") or _layout_for(ctx, enforcers.attachment_points(ctx))
    _exp_state = groups_svc.expand_state(ctx, internal["state"], now, policy=policy)
    _exp_def_svcs = frozenset(policy.get("default_block_services") or config.VALID_SERVICES)
    _exp_split = _project_points(det_layout)

    def _explicit_for_lift(em: str) -> dict:
        r_em = (_exp_state.get("rules") or {}).get(em)
        if isinstance(r_em, dict) and _rule_expired(r_em, now):
            r_em = None
        b_em = effective_block_record((_exp_state.get("blocks") or {}).get(em), now)
        return _explicit_holds(r_em, b_em, _exp_def_svcs, split=_exp_split)

    targets = _after_lifts(plan.get("targets") or {}, bg_all, bg_proj, ctx.all_projects,
                           explicit_fn=_explicit_for_lift)
    deferred_blocks = (set(plan.get("deferred") or ()) | set(plan.get("capacity_held") or ())
                       | set(plan.get("surge_held") or ()))
    per_ap = _desired_by_attachment(
        ctx, policy, internal["state"], deny_state,
        usage_res=internal["usage"],
        add_suspensions=plan["suspend"],
        suspend_projects=plan.get("suspend_projects"),
        add_blocks=plan["block"],
        restores=list(plan["restore"]) + [e for e in bg_all if e not in set(plan["restore"])],
        restore_projects=bg_proj,
        group_restores=bg_groups,
        targets=targets,
        service_changes=plan.get("service_changes"),
        defer_blocks=deferred_blocks,
        extra_principals=extra_principals,
    )
    stale_aps = set(internal.get("stale_deny_reads") or ()) | set(getattr(ext_client, "stale_reads", None) or ())
    det_by_ap: dict[str, set[str]] = {}
    if not restore_only:
        cur_caps_doc, _ = ctx.store.load(USER_CAPS_DOC, fresh=True)
        det_by_ap = _detect_external_deny_changes(
            ctx, cur_caps_doc, internal["state"], deny_state, per_ap,
            stale_aps=stale_aps, layout=det_layout, deferred_blocks=deferred_blocks,
            plan=plan, bg_all=bg_all, bg_proj=bg_proj, bg_groups=bg_groups,
            recreated=internal.get("recreated_people") or (), now=now,
        )
        if det_by_ap:
            det_people_n = len({p for ps in det_by_ap.values() for p in ps})
            det_aps_s = sorted(det_by_ap)
            ctx.warn(
                "enforcement", "deny_policy_changed_outside",
                "Managed IAM Deny policy was changed outside this hub: %d previously applied denial(s) missing "
                "on %s. One project must belong to one hub (exclude it from one of them) or each hub must use "
                "a different DENY_POLICY_ID." % (det_people_n, ", ".join(det_aps_s)),
            )
    if _lease_is_lost(ctx, eff_lost):
        return _lease_lost_result()
    if ext_client is not None and eff_lost is not None and getattr(ext_client, "lease_lost", None) is None:
        ext_client.lease_lost = eff_lost
    apply_res = enforcers.apply(ctx, deny_state, {}, dry_run=False, client=ext_client, per_attachment=per_ap)
    if _lease_is_lost(ctx, eff_lost) or any(
        isinstance(it, dict) and it.get("error") == "lease_lost" for it in (apply_res.get("items") or ())
    ):
        return _lease_lost_result()
    stale_aps |= set(getattr(ext_client, "stale_reads", None) or ())
    ok_apply = not apply_res["violations"] and all(
        it.get("status") in ("applied", "pending", "skipped") for it in apply_res["items"]
    )
    if ok_apply and (bg_all or bg_proj or bg_groups or bg_extra):
        _clear_breakglass(ctx, bg_all, bg_proj, bg_groups, bg_extra)
        for em in bg_all:
            if em not in set(plan["restore"]):
                changes.append({"email": em, "action": "breakglass_restore", "status": "applied"})
    unresolvable = _report_unresolvable(ctx, apply_res, trigger=trigger)
    # Service accounts left out at the last moment (protected meanwhile, or the protected list is unreadable) get
    # no suspension record either: nothing was denied, and the next run plans them again.
    withheld = {identity.cleanup_key(p) for p in apply_res.get("withheld") or ()}
    unresolvable_set = set(unresolvable) | withheld
    action_status = "applied" if ok_apply else "failed"
    for action, emails in (("suspend", plan["suspend"]), ("block", plan["block"]), ("restore", plan["restore"])):
        for em in emails:
            st = ("withheld" if (ok_apply and action != "restore" and em in withheld) else
                  "principal_not_found" if (ok_apply and action != "restore" and em in unresolvable_set)
                  else action_status)
            changes.append({"email": em, "action": action, "status": st})

    for action, emails in (("extend_services", plan.get("extend")), ("reduce_services", plan.get("narrow"))):
        changes += [{"email": em, "action": action, "status": action_status} for em in emails or ()
                    if em not in withheld]

    # 4. Persist suspension records & run summary
    users_by_email = {u["email"]: u for u in payload["users"]}
    known_wif_uris: dict[str, str] = {}
    for p_map in (
        deny_state.principals_by_person() if hasattr(deny_state, "principals_by_person") else {},
        internal["usage"].principals if internal.get("usage") is not None else {},
        extra_principals or {},
    ):
        for pkey, uri in p_map.items():
            if identity.is_workforce_key(pkey) and identity.workforce_has_mixed_case(uri):
                known_wif_uris.setdefault(pkey, identity.principal_uri(uri) or uri)
    for ap_map in per_ap.values():
        for uri in ap_map:
            pkey = identity.person_key(uri)
            if pkey and identity.is_workforce_key(pkey) and identity.workforce_has_mixed_case(uri):
                known_wif_uris.setdefault(pkey, uri)

    def _with_raw_wif(em: str, rec: dict, prev: dict | None) -> dict:
        if identity.is_workforce_key(em):
            raw_u = (
                known_wif_uris.get(em)
                or ((prev or {}).get("raw_principal") if isinstance(prev, dict) else None)
                or identity.principal_uri(em)
            )
            if raw_u:
                rec["raw_principal"] = raw_u
        return rec

    def _with_recorded_costs(u: dict, rec: dict, prev: dict | None) -> dict:
        if (policy.get("window") or "calendar") == "rolling":
            return rec
        same_p = bool(isinstance(prev, dict) and not _period_over(prev, policy, win))
        scopes: dict[str, dict] = {}
        if same_p and isinstance(prev, dict) and isinstance(prev.get("recorded_cost_scopes"), dict):
            for skey, sval in prev["recorded_cost_scopes"].items():
                if isinstance(sval, dict) and isinstance(sval.get("cost"), (int, float)) and sval.get("priced_models"):
                    scopes[str(skey)] = {
                        "cost": float(sval["cost"]),
                        "priced_models": sorted({str(m) for m in sval["priced_models"] if m}),
                    }

        def _merge_scope(skey: str, cost_v, pmodels) -> None:
            if not isinstance(cost_v, (int, float)) or isinstance(cost_v, bool) or float(cost_v) < 0.0:
                return
            pm_list = sorted({str(m) for m in (pmodels or ()) if m})
            if not pm_list:
                return
            cur_e = scopes.get(skey)
            if cur_e is None:
                scopes[skey] = {"cost": float(cost_v), "priced_models": pm_list}
            else:
                scopes[skey] = {
                    "cost": max(float(cur_e["cost"]), float(cost_v)),
                    "priced_models": sorted(set(cur_e["priced_models"]) | set(pm_list)),
                }

        checks_u = u.get("_checks")
        if checks_u:
            for c_chk in checks_u:
                if (c_chk.dimension == "cost_cap" and c_chk.over
                        and not str(c_chk.source or "").startswith("pool:")):
                    _merge_scope(
                        limits.cost_scope_key(c_chk.scope, c_chk.service, c_chk.metered),
                        c_chk.value, c_chk.priced_models,
                    )
        else:
            row_m = u.get("_row_metered") or ()
            if "cost" in (u.get("over_cap_reasons") or ()):
                _merge_scope(
                    limits.cost_scope_key(limits.ALL, None, row_m),
                    (u.get("usage") or {}).get("estimated_cost"),
                    u.get("_priced_models_total") or (),
                )
            pm_by_p = u.get("_priced_models_by_project") or {}
            for pr_ in u.get("projects") or ():
                if isinstance(pr_, dict) and pr_.get("project") and "cost" in (pr_.get("over_cap_reasons") or ()):
                    pk = str(pr_["project"])
                    _merge_scope(
                        limits.cost_scope_key(pk, None, row_m),
                        (pr_.get("usage") or {}).get("estimated_cost"),
                        pm_by_p.get(pk) or (),
                    )
        if scopes:
            rec["recorded_cost_scopes"] = scopes
        return rec

    run_summary = {
        "at": iso(now),
        "trigger": trigger,
        "actor": ctx.caller.id,
        "mode": "apply",
        "result": "success" if ok_apply else "failed",
        "suspended": len(plan["suspend"]) if ok_apply else 0,
        "blocked": len(plan["block"]) if ok_apply else 0,
        "restored": len(plan["restore"]) if ok_apply else 0,
        "review": len(plan["review"]),
        "extended": len(plan.get("extend") or ()) if ok_apply else 0,
        "reduced": len(plan.get("narrow") or ()) if ok_apply else 0,
        "failed": 0 if ok_apply else len(changes),
        "incomplete_coverage": incomplete_cov,
        "omitted_projects": omitted_projs,
        "version": __version__,
    }
    if withheld:
        run_summary["withheld"] = len(withheld)
    if unresolvable:
        run_summary["unresolvable"] = len(unresolvable)
        run_summary["unresolvable_principals"] = unresolvable

    ext_holder: dict = {"summary": None, "notify": []}

    def persist(doc):
        ext_holder["summary"] = None
        ext_holder["notify"] = []
        susps = dict(dict_field(doc, "suspensions", doc_name=USER_CAPS_DOC))
        if ok_apply:
            blocks = dict(dict_field(doc, "blocks", doc_name=USER_CAPS_DOC))
            for em in plan["restore"]:
                blk = blocks.get(em)
                if isinstance(blk, dict) and _rule_expired(blk, now):
                    blocks.pop(em, None)
            doc["blocks"] = blocks
            for em in plan["suspend"]:
                if em in unresolvable_set or em in targets:
                    continue  # IAM could not resolve the principal: no deny entry -> no suspension record
                u = users_by_email.get(em) or {}
                new_projects = (plan.get("suspend_projects") or {}).get(em)
                prev = susps.get(em) if isinstance(susps.get(em), dict) else None
                if new_projects is not None and prev is not None and prev.get("projects") is not None:
                    new_projects = sorted(set(prev["projects"]) | set(new_projects))
                elif new_projects is not None and prev is not None and prev.get("projects") is None:
                    new_projects = None
                susp_svcs_n = u.get("_suspend_services") or list(policy.get("default_block_services") or config.VALID_SERVICES)
                held_n = ({limits.ALL: frozenset(susp_svcs_n)} if new_projects is None
                          else {p: frozenset(susp_svcs_n) for p in new_projects})
                susp_reasons_n, susp_sh_n = _suspension_reasons_and_source_holds(u, prev, held_n)
                rec_n = {
                    "email": em,
                    "since": (prev or {}).get("since") or iso(now),
                    "until": win["next_reset_iso"],
                    "trigger": "auto",
                    "projects": new_projects,
                    "reasons": susp_reasons_n or list(u.get("over_cap_reasons") or []),
                    "usage": u.get("usage") or {},
                    "services": u.get("_suspend_services") or [],
                }
                if susp_sh_n:
                    rec_n["source_holds"] = susp_sh_n
                susps[em] = _with_recorded_costs(u, _with_raw_wif(em, rec_n, prev), prev)
            for em, change in (plan.get("service_changes") or {}).items():
                if isinstance(susps.get(em), dict):
                    if restore_only:
                        cur_s = set(susps[em].get("services") or ())
                        if cur_s and change.get("remove"):
                            susps[em] = dict(susps[em], services=sorted(cur_s - set(change["remove"])))
                    else:
                        have = set((users_by_email.get(em) or {}).get("_suspend_services") or ())
                        susps[em] = dict(susps[em], services=sorted(have))
            for em, target in targets.items():
                held = limits.from_public(target["suspended"])
                if not held:
                    susps.pop(em, None)
                    continue
                if em in unresolvable_set:
                    continue
                u = users_by_email.get(em) or {}
                prev = susps.get(em) if isinstance(susps.get(em), dict) else None
                susp_reasons_t, susp_sh_t = _suspension_reasons_and_source_holds(u, prev, held)
                rec_t = {
                    "email": em, "since": (prev or {}).get("since") or iso(now), "until": win["next_reset_iso"],
                    "trigger": "auto", "projects": limits.scope_projects(held), "holds": limits.to_public(held),
                    "reasons": susp_reasons_t,
                    "usage": u.get("usage") or {},
                }
                if susp_sh_t:
                    rec_t["source_holds"] = susp_sh_t
                susps[em] = _with_recorded_costs(u, _with_raw_wif(em, rec_t, prev), prev)
            for em in plan["restore"]:
                susps.pop(em, None)
            # Upgrade persisted legacy v1.11.1 lowercased WIF keys that were unambiguously resolved this cycle
            # against live observed identities so stale lowercase suspensions/rules/blocks do not linger on disk.
            for leg_k, canon_k in (internal["state"].get("_legacy_workforce_aliases") or {}).items():
                if leg_k in susps and (canon_k in susps or canon_k in plan["restore"] or canon_k in targets):
                    susps.pop(leg_k, None)
                migrate_legacy_workforce_in_doc(doc, canon_k, sections=("rules", "blocks"), allow_unhinted=True)
            # Persist per-scope recorded block costs for shared group pools (calendar periods only, G2E2-04).
            pool_susps = dict(dict_field(doc, "pool_suspensions", doc_name=USER_CAPS_DOC))
            cur_p_start = win.get("start_iso")
            is_roll_p = (policy.get("window") or "calendar") == "rolling"
            for gid, pool in (internal.get("group_pools") or {}).items():
                if is_roll_p or not cur_p_start:
                    pool_susps.pop(gid, None)
                    continue
                new_ps = pool.get("_recorded_cost_scopes") or {}
                if new_ps:
                    prev_ps = pool_susps.get(gid) if isinstance(pool_susps.get(gid), dict) else None
                    merged_ps: dict[str, dict] = {}
                    if prev_ps and prev_ps.get("period_start") == cur_p_start and isinstance(prev_ps.get("scopes"), dict):
                        for sk, sv in prev_ps["scopes"].items():
                            if isinstance(sv, dict) and isinstance(sv.get("cost"), (int, float)) and sv.get("priced_models"):
                                merged_ps[str(sk)] = {
                                    "cost": float(sv["cost"]),
                                    "priced_models": sorted({str(m) for m in sv["priced_models"] if m}),
                                }
                    for sk, sv in new_ps.items():
                        cur_e = merged_ps.get(sk)
                        if cur_e is None:
                            merged_ps[sk] = {"cost": float(sv["cost"]), "priced_models": sorted(sv["priced_models"])}
                        else:
                            merged_ps[sk] = {
                                "cost": max(float(cur_e["cost"]), float(sv["cost"])),
                                "priced_models": sorted(set(cur_e["priced_models"]) | set(sv["priced_models"])),
                            }
                    pool_susps[gid] = {"period_start": cur_p_start, "scopes": merged_ps}
                elif not (pool.get("over_all") or pool.get("over_projects")
                          or any(c.over for c in (pool.get("checks") or ()))):
                    pool_susps.pop(gid, None)
            if pool_susps:
                doc["pool_suspensions"] = pool_susps
            else:
                doc.pop("pool_suspensions", None)
        doc["suspensions"] = susps
        doc["applied_denies"] = _next_applied_denies(
            doc, ctx, internal["state"], per_ap, apply_res,
            deny_state=deny_state, stale_aps=stale_aps, excluded_people=unresolvable_set,
            ok_apply=ok_apply, restore_only=restore_only, plan=plan,
            bg_all=bg_all, bg_proj=bg_proj, bg_groups=bg_groups, now=now,
        )
        ext_summary, ext_notify = _record_external_deny_changes_in_doc(
            doc, ctx, det_by_ap, now=now,
        )
        summary_for_doc = dict(run_summary)
        if ext_summary is not None:
            summary_for_doc["external_deny_changes"] = ext_summary
            ext_holder["summary"] = ext_summary
            ext_holder["notify"] = ext_notify
        doc["last_run"] = summary_for_doc
        return doc

    if _lease_is_lost(ctx, eff_lost):
        return _lease_lost_result()
    ctx.store.mutate(USER_CAPS_DOC, persist)
    ext_changes = ext_holder["summary"]
    if ext_changes is not None:
        run_summary["external_deny_changes"] = ext_changes
    _invalidate_caps_caches(ctx)
    if ok_apply and plan["block"]:
        post = _lift_blocks_removed_during_run(ctx, policy, plan["block"], deny_client=deny_client)
        if post is not None:
            changes.append({"action": "post_apply_lift", "emails": post["lifted"],
                            "status": "applied" if post.get("applied") else "failed"})

    # 5. Audit & outbound webhooks (dispatched AFTER IAM apply so slow/broken webhooks never delay enforcement)
    has_changes = bool(plan["suspend"] or plan["block"] or plan["restore"] or plan.get("extend")
                       or plan.get("narrow") or bg_all or not ok_apply or ext_changes)
    if not (skip_noop_audit and not has_changes):
        audit.write_audit(ctx, "caps.enforce", target="global", details=run_summary)
    _dispatch_cycle_threshold_webhooks(ctx, payload, internal, thresholds=thresholds, trigger=trigger)
    _notify_enforcement_gates(ctx, gates, plan, trigger=trigger, now=now, usage_res=internal.get("usage"))
    if withheld:
        _notify_withheld_principals(ctx, withheld, trigger=trigger, now=now)
    if not ok_apply:
        _notify_enforcement_failed(ctx, trigger=trigger, now=now, apply_res=apply_res, changes=changes)
    notified_aps: list[str] = []
    if ext_holder["notify"]:
        ext_batch = [
            ("enforcement.external_change|%s" % dedupe_key, "enforcement.external_change", payload_ev)
            for _ap, dedupe_key, payload_ev in ext_holder["notify"]
        ]
        ext_done = webhooks.dispatch_batch_once(ctx, ext_batch)
        for ap, dedupe_key, _payload_ev in ext_holder["notify"]:
            if ext_done.get("enforcement.external_change|%s" % dedupe_key):
                notified_aps.append(ap)
    if notified_aps:
        _mark_external_notified(ctx, notified_aps, iso(now))
    if ok_apply:
        def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
        period_tag = win["start_iso"] or "all"
        cycle_events: list[tuple[str, dict, str]] = []
        for em in plan["suspend"]:
            if em in unresolvable_set:
                continue
            u_row = users_by_email.get(em) or {}
            denied = limits.from_public((targets.get(em) or {}).get("denied"))
            projs = (plan.get("suspend_projects") or {}).get(em) or "all"
            projs_tag = ",".join(sorted(projs)) if isinstance(projs, list) else str(projs)
            lm = u_row.get("_lift_marker")
            lift_tag = str(lm.get("at") or "") if isinstance(lm, dict) else str(lm or "")
            dkey = "cycle_block|%s|%s|%s|%s" % (identity.cleanup_key(em) or em.lower(), period_tag, projs_tag, lift_tag)
            blk_ev_body = {
                "email": em,
                "principal_type": u_row.get("principal_type") or identity.principal_type(em),
                "matched_group_id": u_row.get("matched_group_id"),
                "trigger": "auto_cap",
                "services": sorted(set().union(*denied.values())) if denied else def_svcs,
                "projects": projs,
                "until": win["next_reset_iso"],
                "reasons": u_row.get("over_cap_reasons") or [],
                "enforcement_applied": True,
                "enforcement_mode": "direct",
                "cost_basis": p_cost_basis,
            }
            if p_pricing_fallback:
                blk_ev_body["pricing_fallback"] = True
            cycle_events.append(("user.blocked", blk_ev_body, dkey))
        for em in plan["restore"]:
            u_row = users_by_email.get(em) or {}
            reason = _service_account_release(u_row)
            if reason:
                audit.write_audit(ctx, "service_account.released", target=em, details=reason)
            prev_susp = u_row.get("suspension") if isinstance(u_row.get("suspension"), dict) else {}
            prev_since = str(prev_susp.get("since") or "none")
            dkey = "cycle_unblock|%s|%s|%s" % (identity.cleanup_key(em) or em.lower(), period_tag, prev_since)
            cycle_events.append(("user.unblocked", dict({
                "email": em,
                "principal_type": u_row.get("principal_type") or identity.principal_type(em),
                "matched_group_id": u_row.get("matched_group_id"),
                "trigger": "service_account_policy" if reason else "auto_reset",
                "enforcement_applied": True,
                "enforcement_mode": "direct",
            }, **(reason or {})), dkey))
        if cycle_events:
            webhooks.dispatch_events_batch(ctx, cycle_events)

    out_res = {
        "object": "enforcement_run",
        "trigger": trigger,
        "mode": "apply",
        "backend": backend,
        "enforcement_mode": policy.get("enforcement_mode"),
        "executed": True,
        "result": run_summary["result"],
        "gates": gates,
        "plan": plan,
        "changes": changes,
        "deny_apply": apply_res,
        "incomplete_coverage": incomplete_cov,
        "omitted_projects": omitted_projs,
    }
    if ext_changes is not None:
        out_res["external_deny_changes"] = ext_changes
        if ctx.warnings:
            out_res["warnings"] = list(ctx.warnings)
    return out_res


def enforce_handler(ctx) -> dict:
    """POST /v1/caps/enforce {"dryRun": true|false}"""
    body = ctx.body or {}
    dry_run = body.get("dryRun", body.get("dry_run", True))
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be a boolean.")
    trigger = "scheduler" if ctx.caller.auth_type == "oidc" else "api"
    out = enforce_cycle(ctx, trigger=trigger, dry_run=dry_run, use_job_if_configured=True)
    if out.get("result") != "job_started":
        from . import governance_cycle
        out["governance"] = governance_cycle.run(ctx, dry_run=dry_run, trigger=trigger)
    return out
