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
import logging
import math
import threading

from .. import config, identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError, now_iso, paginate_list
from . import audit, enforcers, groups as groups_svc, pricing as pricing_svc, usage as usage_svc, webhooks
from . import wtu as wtu_svc
from .base import iso, to_int

LOG = logging.getLogger("usage_caps_api.caps")

POLICY_DOC = "policy"
USER_CAPS_DOC = "user_caps"
RUN_V2 = "https://run.googleapis.com/v2"
_WRITE_LOCK = threading.Lock()


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def effective_policy(ctx) -> dict:
    """Global cap policy = config defaults merged with persisted overrides in policy.json."""
    base = copy.deepcopy(ctx.config.get("caps") or {})
    doc, _ = ctx.store.load(POLICY_DOC)
    overrides = doc.get("policy") if isinstance(doc.get("policy"), dict) else {}
    for k, v in overrides.items():
        if v is not None:
            base[k] = copy.deepcopy(v)
    return base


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


def _validate_project_caps(ctx, raw, field: str) -> dict:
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
        c = _opt_nonneg_float(lim.get("cost_cap"), "%s.%s.cost_cap" % (field, pid))
        t = _opt_nonneg_int(lim.get("token_cap"), "%s.%s.token_cap" % (field, pid))
        r = _opt_nonneg_int(lim.get("request_cap"), "%s.%s.request_cap" % (field, pid), hi=10 ** 9)
        if c is None and t is None and r is None:
            raise ApiError("bad_request", "%s.%s needs at least one of cost_cap, token_cap, request_cap." % (field, pid))
        out[pid] = {"cost_cap": c, "token_cap": t, "request_cap": r}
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
        "webhook_thresholds": list(policy.get("webhook_thresholds") or [80, 100]),
        "change_budget_min": int(policy.get("change_budget_min") or 10),
        "change_budget_ratio": float(policy.get("change_budget_ratio") or 0.2),
        "surge_guard_min": int(policy.get("surge_guard_min") or 10),
        "surge_guard_ratio": float(policy.get("surge_guard_ratio") or 0.5),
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
    return public_policy_view(ctx, effective_policy(ctx))


def update_policy(ctx) -> dict:
    body = ctx.body or {}
    updates: dict = {}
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

    def save(doc):
        pol = dict(doc.get("policy") or {})
        pol.update(updates)
        doc["policy"] = pol
        doc["updated_at"] = now_iso()
        doc["updated_by"] = ctx.caller.id
        return pol

    before = effective_policy(ctx)
    ctx.store.mutate(POLICY_DOC, save)
    _invalidate_caps_caches(ctx)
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
            return doc
        ctx.store.mutate(USER_CAPS_DOC, _arm)
        if backend_after == "notify_only":
            # notify_only never blocks: release the entries written while the backend was iam_deny now.
            try:
                enforcement = enforce_cycle(ctx, trigger="policy.updated", dry_run=False, use_job_if_configured=True)
            except GcpError as err:
                enforcement = {"applied": False, "error": err.kind}
    elif set(updates) & _RELAX_FIELDS:
        enforcement = _reconcile_after_relax(ctx, trigger="caps.policy.updated")
    if enforcement is not None:
        out["enforcement"] = enforcement
    return out


# Policy fields whose change can lift existing cap suspensions (cap raised / removed, scope or metering changed, period
# shortened): an immediate restore-only reconcile runs after the update.
_RELAX_FIELDS = frozenset(("cost_cap", "token_cap", "request_cap", "cap_scope", "project_defaults", "metered_surfaces",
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
    try:
        from . import usage_events
        usage_events.TRACKER.drop_snapshot()
    except Exception:  # pylint: disable=broad-except
        pass


# ---------------------------------------------------------------------------
# Pure cap check & Safety Gates G1-G7
# ---------------------------------------------------------------------------

def cap_check(tokens: int, requests: int, token_cap: int, request_cap: int,
              cost: float | None = None, cost_cap: float = 0.0) -> tuple[bool, float | None, list[str]]:
    """Returns (over_cap, utilization_ratio, reasons). Caps of 0 are disabled."""
    reasons = []
    ratios = [0.0]
    if token_cap > 0:
        ratios.append(tokens / float(token_cap))
        if tokens >= token_cap:
            reasons.append("tokens")
    if request_cap > 0:
        ratios.append(requests / float(request_cap))
        if requests >= request_cap:
            reasons.append("requests")
    if cost_cap and cost_cap > 0:
        if cost is not None:
            ratios.append(cost / float(cost_cap))
            if cost >= cost_cap:
                reasons.append("cost")
        elif token_cap <= 0 and request_cap <= 0:
            return False, None, []
    return bool(reasons), round(max(ratios), 4), reasons


def _rule_expired(rule: dict | None, now: dt.datetime) -> bool:
    if not rule or not rule.get("until"):
        return False
    until = timeutil.parse_rfc3339(rule.get("until"))
    return until is not None and now >= until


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


def evaluate_gates_and_plan(users: list[dict], *, deny_readable: bool, telemetry_ok: bool, telemetry_records: int,
                            telemetry_truncated: bool, policy: dict, deny_meta: dict,
                            now: dt.datetime | None = None) -> tuple[list[dict], dict]:
    """Evaluates Safety Gates G1-G7 and produces the enforcement plan."""
    now = now or utcnow()
    backend = policy.get("enforcement_backend") or "iam_deny"
    mode = policy.get("enforcement_mode") or "manual"
    population = len(users)
    determinate = sum(1 for u in users if u.get("status") != "unknown")
    gates: list[dict] = []

    # G1: Deny policy readability & ownership at all attachment points
    g1_ok = True if backend == "notify_only" else bool(deny_readable)
    gates.append({
        "id": "G1_POLICY_READABLE",
        "status": "pass" if g1_ok else "fail",
        "detail": ("Notify-only mode: no IAM policy read or written." if backend == "notify_only" else
                   ("Managed IAM Deny v2 policies read at %d attachment point(s)." % len(deny_meta.get("attachments") or [])
                    if g1_ok else "Managed IAM Deny v2 policy could not be read or a foreign policy was detected.")),
    })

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
    for u in users:
        email = u["email"]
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
            if (u.get("expired_block") or _suspension_ended(susp, now) or susp is None
                    or (over is False and g3_ok) or u.get("uncapped")
                    or (u.get("suspension_period_ended") and over is False)):
                restore_list.append(email)
            elif not g3_ok:
                withheld_restores = True

    severity = {u["email"]: float(u.get("utilization_pct") or 0.0) for u in users}

    # G7 (IAM Deny Surge Guard): holds mass automatic suspensions caused by a telemetry/pricing spike
    surge_min = max(1, int(policy.get("surge_guard_min") or 10))
    surge_ratio = float(policy.get("surge_guard_ratio") or 0.5)
    g7_triggered = bool(backend == "iam_deny" and suspend_list and len(suspend_list) >= surge_min
                        and len(suspend_list) >= surge_ratio * max(1, population))
    if g7_triggered:
        review_list.extend(suspend_list)
        suspend_list = []

    # G4 (Change Budget): bounds new suspensions per cycle; restores are never bounded
    budget_min = max(1, int(policy.get("change_budget_min") or 10))
    budget_ratio = float(policy.get("change_budget_ratio") or 0.2)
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
    plan = {
        "suspend": suspend_list,
        "suspend_projects": {em: ps for em, ps in suspend_projects.items() if em in suspend_list},
        "block": block_list,
        "restore": restore_list,
        "review": review_list,
        "deferred": deferred,
        "capacity_held": capacity_held,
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
    if isinstance(rec, dict) and rec.get("services"):
        return dict(rec, services=config.normalize_services(rec["services"]))
    return rec


def _load_user_caps_state(ctx) -> dict:
    """User-caps state with group rules / blocks materialized per effective member (see services/groups.py)."""
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    return groups_svc.expand_state(ctx, _state_from_doc(doc))


def _state_from_doc(doc: dict) -> dict:
    doc = dict(doc or {})
    for section in ("rules", "blocks", "group_rules", "group_blocks"):
        doc[section] = {k: _norm_rec(v) for k, v in (doc.get(section) or {}).items()}
    return {
        "rules": dict(doc.get("rules") or {}),
        "blocks": dict(doc.get("blocks") or {}),
        "group_rules": dict(doc.get("group_rules") or {}),
        "group_blocks": dict(doc.get("group_blocks") or {}),
        "suspensions": dict(doc.get("suspensions") or {}),
        "last_run": doc.get("last_run"),
        "usage_events": doc.get("usage_events"),
    }


def _scoped_projects(state: dict) -> set[str]:
    out: set[str] = set()
    for section in ("blocks", "rules", "suspensions", "group_blocks", "group_rules"):
        for rec in (state.get(section) or {}).values():
            if isinstance(rec, dict) and isinstance(rec.get("projects"), list):
                out.update(p for p in rec["projects"] if config.valid_project(p))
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
    Explicit 0 overrides a finite lower-priority or global cap to unlimited."""
    now = now or utcnow()
    def_cost = float(policy.get("cost_cap") or 0.0)
    def_tok = int(policy.get("token_cap") or 0)
    def_req = int(policy.get("request_cap") or 0)
    def_scope = policy.get("cap_scope") or "total"
    proj_defaults = policy.get("project_defaults") or {}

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

    chain: list[tuple[str, str | None, dict]] = []
    if urule is not None:
        chain.append(("user", None, urule))
    for gid in mem:
        gr = grules.get(gid)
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

    limit_chain: list[tuple[str, str | None, dict]] = []
    if chain and chain[0][2].get("type") == "limit":
        for item in chain:
            if item[2].get("type") != "limit":
                break
            limit_chain.append(item)

    c_cap: float | None = None
    t_cap: int | None = None
    r_cap: int | None = None
    scope: str | None = None
    services = None
    pcap_origins: dict[str, str] = {}
    pcap_dims: dict[str, dict[str, float | int | None]] = {}

    for kind, _gid, r in limit_chain:
        if c_cap is None and r.get("cost_cap") is not None:
            c_cap = float(r["cost_cap"])
        if t_cap is None and r.get("token_cap") is not None:
            t_cap = int(r["token_cap"])
        if r_cap is None and r.get("request_cap") is not None:
            r_cap = int(r["request_cap"])
        if scope is None and r.get("scope") is not None:
            scope = r["scope"]
        if services is None and r.get("services") is not None:
            services = list(r["services"])
        for p, plim in (r.get("project_caps") or {}).items():
            if not isinstance(plim, dict):
                continue
            if p not in pcap_origins:
                pcap_origins[p] = "user_project_cap" if kind == "user" else "group_project_cap"
            cur = pcap_dims.setdefault(p, {"cost_cap": None, "token_cap": None, "request_cap": None})
            if cur["cost_cap"] is None and plim.get("cost_cap") is not None:
                cur["cost_cap"] = float(plim["cost_cap"])
            if cur["token_cap"] is None and plim.get("token_cap") is not None:
                cur["token_cap"] = int(plim["token_cap"])
            if cur["request_cap"] is None and plim.get("request_cap") is not None:
                cur["request_cap"] = int(plim["request_cap"])

    eff_project_caps: dict[str, dict] = {}
    for p, cur in pcap_dims.items():
        pdef = proj_defaults.get(p) if isinstance(proj_defaults.get(p), dict) else {}
        eff_project_caps[p] = {
            "cost_cap": float(cur["cost_cap"]) if cur["cost_cap"] is not None else float(pdef.get("cost_cap") or 0.0),
            "token_cap": int(cur["token_cap"]) if cur["token_cap"] is not None else int(pdef.get("token_cap") or 0),
            "request_cap": int(cur["request_cap"]) if cur["request_cap"] is not None else int(pdef.get("request_cap") or 0),
            "source": pcap_origins[p],
        }

    return {
        "cost_cap": def_cost if c_cap is None else c_cap,
        "token_cap": def_tok if t_cap is None else t_cap,
        "request_cap": def_req if r_cap is None else r_cap,
        "scope": def_scope if scope is None else scope,
        "project_caps": eff_project_caps,
        "services": services,
        "is_limit": bool(limit_chain),
    }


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
        if src.startswith("group:"):
            return dict(_group_fields(src[6:]), compared_to_default="blocked")
        return {
            "effective_source": "user",
            "matched_group_id": None,
            "matched_group_name": None,
            "matched_group_priority": None,
            "compared_to_default": "blocked",
        }

    if isinstance(rule, dict):
        src = str(rule.get("source") or "")
        if src.startswith("group:"):
            base_meta = _group_fields(src[6:])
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
        proj_defaults = policy.get("project_defaults") or {}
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


def _block_in_sync(src: dict, def_svcs, blocked_global: set, blocked_projects: dict,
                   susp: dict | None = None) -> bool:
    desired = set(src.get("services") or def_svcs)
    projects = src.get("projects")
    if projects is None:
        return blocked_global == desired
    if blocked_global:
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
_STATUS_DOCS = ("user_caps", "policy", "groups", "project_caps", enforcers.LEDGER_DOC, "deny_layout")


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
    state = _load_user_caps_state(ctx)
    backend = policy.get("enforcement_backend") or "iam_deny"
    if deny_client is None and not for_enforcement:
        # Status reads: short reuse + last-good on 429 (see enforcers.DENY_READ_REUSE). Enforcement keeps live reads.
        deny_client = enforcers.DenyPolicyClient(ctx, read_only=True)
    metered = list(policy.get("metered_surfaces") or config.VALID_SERVICES)

    tasks = {
        "usage": lambda: usage_svc.collect_usage(ctx.child(params={}), win["start"], win["end"], fresh=fresh,
                                                 surfaces=metered),
        "pricing": lambda: pricing_svc.resolve_pricing(ctx, policy),
    }
    if backend == "iam_deny":
        tasks["deny"] = lambda: enforcers.read_state(ctx, client=deny_client, fresh=fresh or deny_fresh)
    res = ctx.run(tasks)

    usage_res = res["usage"][1] if res["usage"][0] else usage_svc.UsageResult("unavailable")
    pricing = res["pricing"][1] if res["pricing"][0] else pricing_svc.Pricing(currency=policy.get("currency") or "USD")
    deny_state = res["deny"][1] if ("deny" in res and res["deny"][0]) else enforcers.DenyState([])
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

    deny_by_person = deny_state.services_by_person if backend == "iam_deny" else {}
    deny_projects = deny_state.projects_by_person() if backend == "iam_deny" else {}
    active_rules = {em: r for em, r in state["rules"].items() if isinstance(r, dict) and not _rule_expired(r, now)}
    active_blocks = {em: b for em, b in state["blocks"].items() if isinstance(b, dict) and not _rule_expired(b, now)}
    suspensions = state["suspensions"]
    member_of = state.get("_membership") or {}
    pools = groups_svc.pool_status(state, usage_res, pricing, policy, cap_check, pricing_svc.estimate_cost)
    pool_people = {p for pool in pools.values() for p in pool["members"]}
    lifts = enforcers.lift_markers(ctx) if backend == "iam_deny" else {}

    all_people = sorted(set(usage_res.users.keys()) | set(active_rules.keys()) | set(active_blocks.keys()) |
                        set(suspensions.keys()) | set(deny_by_person.keys()) | set(deny_projects.keys()) |
                        pool_people | set(lifts.keys()))
    def_cost = float(policy.get("cost_cap") or 0.0)
    def_tok = int(policy.get("token_cap") or 0)
    def_req = int(policy.get("request_cap") or 0)
    def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
    proj_defaults = policy.get("project_defaults") or {}
    currency = pricing.currency

    rows = []
    for email in all_people:
        if not identity.is_person_key(email):
            continue
        rule = active_rules.get(email)
        mblock = active_blocks.get(email)
        susp = suspensions.get(email)
        urec = usage_res.users.get(email) or {
            "requests": 0, "input_tokens": 0, "output_tokens": 0,
            "cached_tokens": 0, "total_tokens": 0, "by_model": {}, "by_project": {}, "last_active": None,
        }
        est_cost, cost_partial = pricing_svc.estimate_cost(urec, pricing) if usage_res.ok else (None, False)
        eff_limits = resolve_effective_limits(email, state, policy, now=now)
        c_cap = eff_limits["cost_cap"]
        t_cap = eff_limits["token_cap"]
        r_cap = eff_limits["request_cap"]
        scope = eff_limits["scope"]
        user_pcaps = eff_limits["project_caps"]
        src_meta = policy_source_metadata(email, rule, mblock, eff_limits, policy, state)

        if usage_res.ok and scope == "total":
            over_t, ratio_t, reasons = cap_check(urec["total_tokens"], urec["requests"], t_cap, r_cap, est_cost, c_cap)
        elif usage_res.ok:
            over_t, ratio_t, reasons = False, None, []
        else:
            over_t, ratio_t, reasons = None, None, []

        blocked_global = set(deny_by_person.get(email) or ())
        blocked_projects_raw = {p: set(v) for p, v in (deny_projects.get(email) or {}).items()}
        blocked_projects = {p: sorted(v - blocked_global) for p, v in blocked_projects_raw.items() if v - blocked_global}

        # Shared group pools: evaluate before per-project rows so exceeded shared-pool projects surface consistently.
        pool_over_all: list[str] = []
        pool_over_by_proj: dict[str, list[str]] = {}
        pool_ratios: list[float] = []
        if usage_res.ok and not (rule and rule.get("type") == "allow"):
            for gid in member_of.get(email, []):
                pool = pools.get(gid)
                if not pool:
                    continue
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
        project_rows, over_projects, ratios = [], [], [ratio_t] if ratio_t is not None else []
        for p in sorted(proj_names):
            prec = (urec.get("by_project") or {}).get(p) or {"requests": 0, "total_tokens": 0, "by_model": {}}
            p_cost, p_partial = pricing_svc.estimate_cost(prec, pricing) if usage_res.ok else (None, False)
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
            if lim_origin and usage_res.ok:
                p_over, p_ratio, p_reasons = cap_check(int(prec.get("total_tokens") or 0), int(prec.get("requests") or 0),
                                                       pt, pr, p_cost, pc)
            else:
                p_over, p_ratio, p_reasons = (False if usage_res.ok else None), None, []
            if usage_res.ok and p in pool_over_by_proj:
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
                "quota_breakdown": (pricing_svc.quota_breakdown(prec, pricing) if usage_res.ok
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

        if not usage_res.ok:
            over = None
        else:
            over = bool(over_t) or bool(over_projects)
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

        block_src = mblock or (rule if (rule and rule.get("type") == "block") else None)
        stale_susp = False
        # A suspension record with no live IAM Deny entry anywhere while the person is not over cap is stale (see
        # evaluate_gates_and_plan): never report such a person as suspended / auto_cap (live: zero-usage principals
        # shown as suspended with no deny entry). The next enforce cycle drops the record.
        if (backend == "iam_deny" and deny_state.readable and isinstance(susp, dict) and over is not True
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
        elif over is True and not (rule and rule.get("type") == "allow"):
            status, status_scope = "over_cap", ("all" if over_t else "projects")
        else:
            status, status_scope = "active", None

        desired_global: set[str] = set()
        desired_projects: dict[str, set[str]] = {}
        if block_src is not None:
            b_svcs = set(block_src.get("services") or def_svcs)
            if block_src.get("projects") is None:
                desired_global |= b_svcs
            else:
                for bp in block_src["projects"]:
                    desired_projects.setdefault(bp, set()).update(b_svcs)
        if susp_active and not (rule and rule.get("type") == "allow"):
            s_svcs = set(eff_limits["services"] or (rule or {}).get("services") or def_svcs)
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
                    and not any(g in pools for g in member_of.get(email, [])))
        base_reasons = (list(reasons) if over_t else sorted({r for pr_ in project_rows if pr_["over_cap"]
                                                             for r in pr_["over_cap_reasons"]}))
        all_reasons = list(base_reasons)
        for tag in pool_tags:
            if tag not in all_reasons:
                all_reasons.append(tag)
        rows.append({
            "email": email,
            "uid": identity.uid_for(email),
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
            "suspension_period_ended": bool(
                isinstance(susp, dict) and (policy.get("window") or "calendar") == "calendar"
                and isinstance(win.get("start"), dt.datetime) and timeutil.parse_rfc3339(susp.get("since"))
                and timeutil.parse_rfc3339(susp.get("since")) < win["start"]),
            "blocked_services": blocked_svcs,
            "blocked_projects": blocked_projects,
            "block_in_sync": (_block_in_sync(block_src, def_svcs, blocked_global, blocked_projects_raw,
                                             susp=(susp if susp_active else None))
                              if (block_src and backend == "iam_deny") else True),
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
            "quota_breakdown": (pricing_svc.quota_breakdown(urec, pricing) if usage_res.ok
                                else pricing_svc.empty_quota_breakdown(
                                    exclude_included_quota=bool(pricing.exclude_included_quota))),
            "remaining": _remaining(c_cap, t_cap, r_cap, urec, est_cost) if scope == "total" else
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
            "group_pools": [g for g in member_of.get(email, []) if g in pools],
            "manual_block": mblock,
            "suspension": susp,
            "_lift_marker": lifts.get(email),
        })

    deny_meta = {
        "attachments": [st.attachment for st in deny_state.attachments],
        "current_principals": deny_state.max_principals(),
        "capacity": _deny_capacity(ctx, deny_state),
        "unreadable": sum(1 for st in deny_state.attachments if st.error is not None),
        "foreign": sum(1 for st in deny_state.attachments if st.foreign),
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
        "group_pools": [{k: v for k, v in pool.items() if k != "members"} for _, pool in sorted(pools.items())],
        "gates": gates,
        "plan": plan,
        "last_run": state.get("last_run"),
        "telemetry": usage_svc.usage_meta(usage_res),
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
        "state": state,
        "group_pools": pools,
    }
    return payload, internal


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


def list_user_caps(ctx) -> dict:
    """GET /v1/caps/users?status=&email=&project=&multi_project=&fresh=&limit=&cursor="""
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    payload, _ = compute_caps_status(ctx, fresh=fresh)
    rows = [_public_user_cap(r) for r in payload["users"]]
    status_f = (ctx.params.get("status") or "").strip().lower()
    if status_f:
        if status_f not in ("active", "over_cap", "suspended", "blocked"):
            raise ApiError("bad_request", "Parameter 'status' must be active, over_cap, suspended, or blocked.")
        rows = [r for r in rows if r["status"] == status_f]
    email_f = (ctx.params.get("email") or "").strip().lower()
    if email_f:
        rows = [r for r in rows if r["email"] == email_f]
    project_f = (ctx.params.get("project") or "").strip().lower()
    if project_f and project_f != "all":
        rows = [r for r in rows if any(p["project"] == project_f for p in r.get("projects") or [])]
    if str(ctx.params.get("multi_project") or "").lower() in ("1", "true"):
        rows = [r for r in rows if r.get("multi_project")]
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=500)
    page["period"] = payload["period"]
    page["deny_read"] = payload.get("deny_read") or {"stale": False, "stale_attachments": []}
    page["summary"] = {
        "total": len(payload["users"]),
        "active": sum(1 for r in payload["users"] if r["status"] == "active"),
        "over_cap": sum(1 for r in payload["users"] if r["status"] == "over_cap"),
        "suspended": sum(1 for r in payload["users"] if r["status"] == "suspended"),
        "blocked": sum(1 for r in payload["users"] if r["status"] == "blocked"),
    }
    return page


def get_user_cap_snapshot(ctx, email: str, *, fresh: bool = False) -> dict:
    payload, internal = compute_caps_status(ctx, fresh=fresh)
    for row in payload["users"]:
        if row["email"] == email:
            return dict(_public_user_cap(row), period=payload["period"])
    pol = payload["policy"]
    cap_scope = pol.get("cap_scope") or "total"
    mem = ((internal.get("state") or {}).get("_membership") or {}).get(email, [])
    lim = {
        "cost_cap": pol["cost_cap"] if pol["cost_cap"] > 0 else None,
        "token_cap": pol["token_cap"] if pol["token_cap"] > 0 else None,
        "request_cap": pol["request_cap"] if pol["request_cap"] > 0 else None,
        "currency": pol["currency"],
    }
    if cap_scope == "per_project":
        lim["applies"] = "per_project"
    rem = ({"cost": None, "tokens": None, "requests": None} if cap_scope == "per_project" else {
        "cost": pol["cost_cap"] if pol["cost_cap"] > 0 else None,
        "tokens": pol["token_cap"] if pol["token_cap"] > 0 else None,
        "requests": pol["request_cap"] if pol["request_cap"] > 0 else None,
    })
    return {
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
        "projects": [],
        "multi_project": False,
        "over_cap_reasons": [],
        "utilization_pct": 0.0,
        "limit": lim,
        "usage": {
            "requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
            "total_tokens": 0, "estimated_cost": 0.0, "cost_partial": False,
            "currency": pol["currency"], "last_active": None,
        },
        "quota_breakdown": pricing_svc.empty_quota_breakdown(
            exclude_included_quota=bool(pol.get("exclude_included_quota", False)),
        ),
        "remaining": rem,
        "restore_at": None,
        "rule": None,
        "rule_source": "policy",
        "effective_source": "policy",
        "matched_group_id": None,
        "matched_group_name": None,
        "matched_group_priority": None,
        "compared_to_default": "same",
        "groups": list(mem),
        "group_pools": [],
        "period": payload["period"],
    }


def get_user_cap(ctx) -> dict:
    """GET /v1/caps/users/{email}"""
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    return dict(get_user_cap_snapshot(ctx, email, fresh=fresh), object="user_cap")


def put_user_cap(ctx) -> dict:
    """PUT /v1/caps/users/{email}: sets an individual spend cap or allow/block override."""
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    body = ctx.body or {}
    rtype = str(body.get("type") or "limit").strip().lower()
    if rtype not in ("limit", "allow", "block"):
        raise ApiError("bad_request", "Field 'type' must be 'limit', 'allow', or 'block'.")
    until = body.get("until")
    if until is not None and until != "":
        if timeutil.parse_rfc3339(until) is None:
            raise ApiError("bad_request", "Field 'until' must be an RFC3339 timestamp.")
    else:
        until = None

    policy = effective_policy(ctx)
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
        c = _opt_nonneg_float(body.get("cost_cap"), "cost_cap")
        t = _opt_nonneg_int(body.get("token_cap"), "token_cap")
        r = _opt_nonneg_int(body.get("request_cap"), "request_cap", hi=10 ** 9)
        scope = body.get("scope")
        if scope is not None and scope not in CAP_SCOPES:
            raise ApiError("bad_request", "Field 'scope' must be 'total' or 'per_project'.")
        pcaps = _validate_project_caps(ctx, body.get("project_caps"), "project_caps")
        if c is None and t is None and r is None and not pcaps:
            raise ApiError("bad_request", "At least one of cost_cap, token_cap, request_cap or project_caps is "
                                          "required for type='limit'.")
        rule.update(cost_cap=c, token_cap=t, request_cap=r, scope=scope, project_caps=pcaps)
        if "services" in body:
            rule["services"] = _validate_services(body["services"])
    elif rtype == "block":
        rule["services"] = _validate_services(body.get("services"), default=policy.get("default_block_services"))
        rule["projects"] = _validate_projects(ctx, body.get("projects"))

    prev: dict = {}

    def save(doc):
        rules = dict(doc.get("rules") or {})
        prev["rule"] = rules.get(email) if isinstance(rules.get(email), dict) else None
        rules[email] = rule
        doc["rules"] = rules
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
                extra_projects=_record_projects_of(prev.get("rule"), rule) or None)
    _invalidate_caps_caches(ctx)
    if rtype != "block":
        relax = _reconcile_after_relax(ctx, trigger="caps.user.updated")
        if relax is not None:
            enforcement = relax if enforcement is None else dict(enforcement, restore_cycle=relax)
    audit.write_audit(ctx, "caps.user.updated", target=email, details={"type": rtype, "rule": rule})
    return {"object": "user_cap_rule", "email": email, "rule": rule, "enforcement": enforcement}


def delete_user_cap(ctx) -> dict:
    """DELETE /v1/caps/users/{email}: deletes per-user override so user reverts to global policy."""
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")

    holder: dict = {}

    def remove(doc):
        rules = dict(doc.get("rules") or {})
        holder["existed"] = email in rules
        holder["rule"] = rules.pop(email, None)
        doc["rules"] = rules
        return doc

    enforcement = None
    with _WRITE_LOCK:
        doc = ctx.store.mutate(USER_CAPS_DOC, remove)
        if not holder.get("existed"):
            raise ApiError("not_found", "No individual spend cap rule found for '%s'." % email)
        old = holder.get("rule") if isinstance(holder.get("rule"), dict) else {}
        if old.get("type") in ("block", "allow"):
            # Deleting a block rule is an explicit lift (applied now, never withheld by telemetry); deleting an allow
            # rule re-applies the person's own records.
            enforcement = _safe_direct_change(
                ctx, effective_policy(ctx), doc,
                group_restores={email: []} if old.get("type") == "block" else None,
                extra_projects=_record_projects_of(old) or None)
    _invalidate_caps_caches(ctx)
    relax = _reconcile_after_relax(ctx, trigger="caps.user.deleted")
    if relax is not None:
        enforcement = relax if enforcement is None else dict(enforcement, restore_cycle=relax)
    audit.write_audit(ctx, "caps.user.deleted", target=email)
    return {"email": email, "deleted": True, "enforcement": enforcement}


def _record_projects_of(*recs) -> set[str]:
    out: set[str] = set()
    for rec in recs:
        if isinstance(rec, dict) and isinstance(rec.get("projects"), list):
            out.update(p for p in rec["projects"] if config.valid_project(p))
    return out


def _safe_direct_change(ctx, policy: dict, doc: dict, **kwargs) -> dict:
    try:
        return _reconcile_direct_change(ctx, policy, doc, **kwargs)
    except GcpError as err:
        return {"applied": False, "error": err.kind}


def _reconcile_after_relax(ctx, *, trigger: str, deny_client=None) -> dict | None:
    """Immediately restores people that a relaxed / removed cap (policy, user or group limit) no longer holds, in any
    enforcement mode, instead of waiting for the next scheduled cycle. Applies only the restores of the plan (new
    suspensions stay with the scheduled cycle). Must be called OUTSIDE _WRITE_LOCK."""
    try:
        payload, _ = compute_caps_status(ctx, fresh=True, deny_client=deny_client)
    except (GcpError, ApiError) as err:
        return {"applied": False, "error": getattr(err, "kind", "error")}
    plan = payload.get("plan") or {}
    if plan.get("aborted") or not plan.get("restore"):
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
                           group_restores: dict | None = None) -> dict[str, dict[str, frozenset[str]]]:
    """Computes desired {attachment_point: {deny_principal_uri: frozenset(services)}} for IAM Deny v2.

    Global entries (projects=None) apply to every scope attachment point; project-scoped entries apply only to the
    `projects/{id}` attachment point of the listed projects. Group policies are expanded per member first.
    `group_restores` ({person: {group ids}}) lifts entries caused by those groups (unblock, member removal,
    exclusion) while re-applying the person's own blocks, rules and suspensions."""
    now = utcnow()
    state = groups_svc.expand_state(ctx, state, now)
    def_svcs = frozenset(policy.get("default_block_services") or config.VALID_SERVICES)
    rules = {em: r for em, r in (state.get("rules") or {}).items() if isinstance(r, dict) and not _rule_expired(r, now)}
    blocks = {em: b for em, b in (state.get("blocks") or {}).items() if isinstance(b, dict) and not _rule_expired(b, now)}
    suspensions = state.get("suspensions") or {}
    logged_principals = (usage_res.principals if usage_res is not None else {}) or {}
    suspend_projects = suspend_projects or {}
    restore_projects = restore_projects or {}
    group_restores = group_restores or {}
    scope_aps = set(enforcers.attachment_points(ctx))
    aps = [st.attachment for st in deny_state.attachments]

    def applies(ap: str, projects) -> bool:
        if projects is None:
            return ap in scope_aps
        pid = enforcers.attachment_project(ap)
        return pid is not None and pid in projects

    def own_suspension(em: str, lifted: set) -> dict | None:
        susp = suspensions.get(em)
        if not isinstance(susp, dict) or _suspension_ended(susp, now):
            return None
        reasons = [r for r in (susp.get("reasons") or []) if isinstance(r, str)]
        if reasons and all(r.startswith("group:") and r[6:] in lifted for r in reasons):
            return None
        return susp

    current: dict[str, dict[str, set[str]]] = {
        ap: {em: set(svcs) for em, svcs in deny_state.services_at(ap).items()} for ap in aps}
    for ap in aps:
        cur = current[ap]
        # Record-driven reconciliation (WS3-07): an entry survives only when a current record (block, block rule,
        # active suspension, or an addition planned by this run) justifies it at THIS attachment point. Anything else
        # is a stale rule left by a race / lost record and is removed wherever it is found.
        just: set[str] = set()
        lifted_here = set(restores) | {em for em, projs in restore_projects.items() if applies(ap, projs)}
        for em, susp in suspensions.items():
            if em in lifted_here or em in group_restores:
                continue
            if isinstance(susp, dict) and not _suspension_ended(susp, now) and applies(ap, susp.get("projects")):
                just.add(em)
        for em in restores:
            cur.pop(em, None)
        for em, projs in restore_projects.items():
            if applies(ap, projs):
                cur.pop(em, None)
        for em, lifted in group_restores.items():
            cur.pop(em, None)
            susp = own_suspension(em, set(lifted or ()))
            if susp is not None and applies(ap, susp.get("projects")):
                eff_s = resolve_effective_limits(em, state, policy, now=now)["services"]
                cur[em] = set(eff_s or (rules.get(em) or {}).get("services") or def_svcs)
                just.add(em)
        for em in add_suspensions:
            if applies(ap, suspend_projects.get(em)):
                rule = rules.get(em) or {}
                eff_s = resolve_effective_limits(em, state, policy, now=now)["services"]
                cur[em] = set(cur.get(em) or ()) | set(eff_s or rule.get("services") or def_svcs)
                just.add(em)
        for em in add_blocks:
            src = blocks.get(em) or rules.get(em) or {}
            if applies(ap, src.get("projects")):
                cur[em] = set(src.get("services") or def_svcs)
                just.add(em)
            else:
                susp = suspensions.get(em)
                active_susp = isinstance(susp, dict) and not _suspension_ended(susp, now) and applies(ap, susp.get("projects"))
                if not active_susp:
                    cur.pop(em, None)
        for em, rule in rules.items():
            if rule.get("type") == "block" and applies(ap, rule.get("projects")):
                cur[em] = set(rule.get("services") or def_svcs)
                just.add(em)
            elif rule.get("type") == "allow" and em not in blocks:
                cur.pop(em, None)
        for em, blk in blocks.items():
            if applies(ap, blk.get("projects")):
                cur[em] = set(blk.get("services") or def_svcs)
                just.add(em)
        for em in [e for e in cur if e not in just]:
            cur.pop(em, None)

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


def block_user(ctx, *, deny_client: enforcers.DenyPolicyClient | None = None) -> dict:
    """POST /v1/users/{email}/block {services?: [...], projects?: [...], reason?: str, until?: rfc3339}"""
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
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
            blocks = dict(doc.get("blocks") or {})
            blocks[email] = blk
            doc["blocks"] = blocks
            return doc

        doc = ctx.store.mutate(USER_CAPS_DOC, save)
        enforcement = _reconcile_direct_change(ctx, policy, doc, deny_client=deny_client)

    _invalidate_caps_caches(ctx)
    audit.write_audit(ctx, "user.blocked", target=email,
                      details={"services": services, "projects": projects, "reason": reason, "until": until,
                               "enforcement": enforcement})
    webhooks.dispatch_event(ctx, "user.blocked", {
        "email": email, "services": services, "projects": projects or "all", "reason": reason, "until": until,
        "trigger": "manual", "actor": ctx.caller.id,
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
    current = rec.get("projects")
    base = list(managed) if current is None else list(current)
    left = [p for p in base if p not in set(target_projects)]
    if not left:
        return None
    return dict(rec, projects=left)


def unblock_user(ctx, *, deny_client: enforcers.DenyPolicyClient | None = None) -> dict:
    """POST /v1/users/{email}/unblock {services?: [...], projects?: [...], reason?: str}"""
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    body = ctx.body or {}
    policy = effective_policy(ctx)
    target_services = _validate_services(body.get("services"), allow_empty=True) if "services" in body else None
    target_projects = _validate_projects(ctx, body.get("projects")) if body.get("projects") is not None else None
    reason = text_field(body, "reason", "note")
    managed = list(ctx.all_projects)

    with _WRITE_LOCK:
        remaining_holder: dict = {"services": [], "projects": None, "any": False, "had": False}
        removed_projects: set[str] = set()

        def _collect_projects(rec):
            if isinstance(rec, dict) and isinstance(rec.get("projects"), list):
                for p in rec["projects"]:
                    if isinstance(p, str) and p.strip():
                        removed_projects.add(p.strip().lower())

        def save(doc):
            blocks = dict(doc.get("blocks") or {})
            rules = dict(doc.get("rules") or {})
            susps = dict(doc.get("suspensions") or {})
            existing_blk = blocks.get(email)
            existing_rule = rules.get(email)
            remaining_holder["had"] = bool(existing_blk or email in susps
                                           or (existing_rule and existing_rule.get("type") == "block"))
            _collect_projects(existing_blk)
            _collect_projects(susps.get(email))
            if existing_rule and existing_rule.get("type") == "block":
                _collect_projects(existing_rule)
            if target_projects is not None:
                for coll in (blocks, susps):
                    if email in coll:
                        narrowed = _narrow(coll[email], target_projects, managed)
                        if narrowed is None:
                            coll.pop(email, None)
                        else:
                            coll[email] = dict(narrowed, updated_at=now_iso(), updated_by=ctx.caller.id)
                if existing_rule and existing_rule.get("type") == "block":
                    narrowed = _narrow(existing_rule, target_projects, managed)
                    if narrowed is None:
                        rules.pop(email, None)
                    else:
                        rules[email] = dict(narrowed, updated_at=now_iso(), updated_by=ctx.caller.id)
                left = blocks.get(email) or (rules.get(email) if (rules.get(email) or {}).get("type") == "block" else None)
                if left:
                    remaining_holder.update(services=list(left.get("services") or []), projects=left.get("projects"),
                                            any=True)
            elif target_services is not None and existing_blk:
                rem = [s for s in (existing_blk.get("services") or []) if s not in set(target_services)]
                if rem:
                    blocks[email] = dict(existing_blk, services=rem, updated_at=now_iso(), updated_by=ctx.caller.id)
                    remaining_holder.update(services=rem, projects=existing_blk.get("projects"), any=True)
                else:
                    blocks.pop(email, None)
                    susps.pop(email, None)
            elif target_services is not None and existing_rule and existing_rule.get("type") == "block":
                rem = [s for s in (existing_rule.get("services") or []) if s not in set(target_services)]
                if rem:
                    rules[email] = dict(existing_rule, services=rem, updated_at=now_iso(), updated_by=ctx.caller.id)
                    remaining_holder.update(services=rem, projects=existing_rule.get("projects"), any=True)
                else:
                    rules.pop(email, None)
                    susps.pop(email, None)
            else:
                blocks.pop(email, None)
                if existing_rule and existing_rule.get("type") == "block":
                    rules.pop(email, None)
                susps.pop(email, None)
            doc["blocks"] = blocks
            doc["rules"] = rules
            doc["suspensions"] = susps
            return doc

        doc = ctx.store.mutate(USER_CAPS_DOC, save)
        if target_projects is not None:
            enforcement = _reconcile_direct_change(ctx, policy, doc, deny_client=deny_client,
                                                   restore_projects={email: target_projects},
                                                   extra_projects=removed_projects | set(target_projects))
        else:
            enforcement = _reconcile_direct_change(
                ctx, policy, doc, deny_client=deny_client,
                force_unblock=email if not remaining_holder["any"] else None,
                extra_projects=removed_projects or None,
            )
        expanded = _load_user_caps_state(ctx)
        group_left = []
        for src in (expanded["blocks"].get(email), expanded["rules"].get(email)):
            if isinstance(src, dict) and str(src.get("source") or "").startswith("group:") and \
                    (src is expanded["blocks"].get(email) or src.get("type") == "block"):
                group_left.append(src["source"][6:])

    _invalidate_caps_caches(ctx)
    status = "blocked" if (remaining_holder["any"] or group_left) else "active"
    lifted_entries = any(it.get("remove") and it.get("status") in ("applied", "pending")
                         for it in ((enforcement or {}).get("items") or []) if isinstance(it, dict))
    changed = bool(remaining_holder["had"] or lifted_entries)
    audit.write_audit(ctx, "user.unblocked", target=email,
                      details={"unblocked_services": target_services or list(config.VALID_SERVICES),
                               "unblocked_projects": target_projects or "all",
                               "remaining_services": remaining_holder["services"],
                               "remaining_projects": remaining_holder["projects"],
                               "reason": reason, "enforcement": enforcement, "noop": not changed})
    if changed:
        # Unblocking someone who is not blocked changes nothing: no duplicate user.unblocked notification (WS3-11).
        webhooks.dispatch_event(ctx, "user.unblocked", {
            "email": email, "unblocked_services": target_services or list(config.VALID_SERVICES),
            "unblocked_projects": target_projects or "all",
            "remaining_services": remaining_holder["services"], "remaining_projects": remaining_holder["projects"],
            "reason": reason, "trigger": "manual", "actor": ctx.caller.id,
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
                 "the user from the group, or unblock the group." % ", ".join(group_left)) if group_left else None,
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
        bg = dict(doc.get("pending_breakglass_restores") or {})
        bg_all = list(bg.get("all") or [])
        bg_proj = {k: list(v) for k, v in (bg.get("projects") or {}).items()}
        bg_groups = {k: list(v) for k, v in (bg.get("groups") or {}).items()}
        bg_extra = list(bg.get("extra_projects") or [])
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
        return doc
    ctx.store.mutate(USER_CAPS_DOC, _queue)


def _pending_breakglass(ctx) -> tuple[list[str], dict, dict, list[str]]:
    doc, _ = ctx.store.load(USER_CAPS_DOC)
    bg = doc.get("pending_breakglass_restores") or {}
    return (list(bg.get("all") or []), {k: list(v or ()) for k, v in (bg.get("projects") or {}).items()},
            {k: list(v or ()) for k, v in (bg.get("groups") or {}).items()},
            list(bg.get("extra_projects") or []))


def _clear_breakglass(ctx, applied_all, applied_proj, applied_groups, applied_extra=()) -> None:
    """Removes only the entries that were applied (a lift queued while the job ran stays for the next run)."""
    def _clear(doc):
        bg = dict(doc.get("pending_breakglass_restores") or {})
        rest_all = [e for e in (bg.get("all") or []) if e not in set(applied_all)]
        rest_proj = {k: [p for p in v if p not in set(applied_proj.get(k) or ())]
                     for k, v in (bg.get("projects") or {}).items()}
        rest_groups = {k: [g for g in v if g not in set(applied_groups.get(k) or ())]
                       for k, v in (bg.get("groups") or {}).items()}
        rest_extra = [p for p in (bg.get("extra_projects") or []) if p not in set(applied_extra)]
        rest_proj = {k: v for k, v in rest_proj.items() if v}
        rest_groups = {k: v for k, v in rest_groups.items() if v}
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
                             extra_projects: set[str] | None = None) -> dict:
    """Applies a direct (non-cycle) change. `force_unblock` is one person key or a list of them: every listed person
    is removed from every attachment point read. Explicit lifts are never gated by telemetry (G3)."""
    state_doc = groups_svc.expand_state(ctx, _state_from_doc(state_doc))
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
                person = identity.person_key(uri)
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
                person = identity.person_key(uri)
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
        try:
            job_res = _trigger_enforcer_job(ctx)
            if job_res:
                return {"backend": "iam_deny", "applied": True, "mode": "enforcer_job", **job_res}
        except GcpError as err:
            return {"backend": "iam_deny", "applied": False, "error": err.kind}
    strict_projects = _scoped_projects(state_doc)
    deny_state = _lift_state(ctx, deny_client, strict_projects, lift_projects - strict_projects)
    if not deny_state.readable:
        return {"backend": "iam_deny", "applied": False, "error": "deny_policy_unreadable"}
    per_ap = _desired_by_attachment(
        ctx, policy, state_doc, deny_state,
        restores=lifts,
        restore_projects=restore_projects,
        group_restores=group_restores,
    )
    res = enforcers.apply(ctx, deny_state, {}, dry_run=False, client=deny_client, per_attachment=per_ap)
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

        def _remember(doc):
            if keys:
                doc["unresolvable_principals"] = keys
            else:
                doc.pop("unresolvable_principals", None)
            return doc
        ctx.store.mutate(USER_CAPS_DOC, _remember)
    return keys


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
    state = enforcers.read_state(ctx, attachments=points, client=deny_client, fresh=True)
    usable = [st for st in state.attachments if st.error is None and not st.foreign]
    transient = any(st.error in enforcers.TRANSIENT_KINDS or st.error in ("rate_limited", "internal_error")
                    for st in state.attachments if st.error)

    def _done(d):
        d[NOTIFY_ONLY_RELEASE_KEY] = "done"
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
    state = groups_svc.expand_state(ctx, _state_from_doc(doc), now)
    gone = []
    for em in added:
        blk = (state.get("blocks") or {}).get(em)
        rule = (state.get("rules") or {}).get(em)
        blocked = ((isinstance(blk, dict) and not _rule_expired(blk, now))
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


def enforce_cycle(ctx, *, trigger: str = "api", dry_run: bool = False,
                  deny_client: enforcers.DenyPolicyClient | None = None,
                  use_job_if_configured: bool = False, restore_only: bool = False,
                  skip_noop_audit: bool = False) -> dict:
    """Evaluates policy, fires threshold webhooks, checks G1-G7 gates, and applies IAM Deny v2.

    `restore_only=True` (immediate reconcile after an admin relaxed / removed a cap) applies only the restores of the
    plan; new suspensions / blocks are left to the scheduled cycle."""
    now = utcnow()
    if not dry_run:
        try:
            from . import user_model_rules
            user_model_rules.sanitize_model_policy_blocks(ctx, now=now)
        except Exception:  # pylint: disable=broad-except
            LOG.exception("model policy block sanitation failed")
    with _WRITE_LOCK:
        payload, internal = compute_caps_status(ctx, fresh=True, now=now, deny_client=deny_client,
                                                for_enforcement=True)
        policy = internal["policy"]
        win = internal["window"]
        plan = payload["plan"]
        if restore_only:
            plan = dict(plan, suspend=[], suspend_projects={}, block=[])
            payload = dict(payload, plan=plan)
        gates = payload["gates"]
        backend = policy.get("enforcement_backend") or "iam_deny"
        if backend == "iam_deny" and not dry_run:
            _arm_notify_only_release(ctx)

        # 1. Threshold webhooks (80%, 100%, ...) — evaluated even in manual mode!
        thresholds = sorted(int(t) for t in (policy.get("webhook_thresholds") or [80, 100]))
        if not dry_run:
            for gid, pool in sorted((internal.get("group_pools") or {}).items()):
                pct = pool.get("utilization_pct")
                for thr in thresholds:
                    if pct is not None and pct >= thr:
                        webhooks.notify_once(
                            ctx, "%s|%s|%d" % (gid, win["start_iso"] or "all", thr),
                            "group.cap_exceeded" if thr >= 100 else "group.cap_threshold_reached",
                            {"group": gid, "threshold_pct": thr, "utilization_pct": pct, "usage": pool["usage"],
                             "limit": pool["limit"], "over_projects": pool["over_projects"],
                             "member_count": pool["member_count"], "period_start": win["start_iso"]})
            for u in payload["users"]:
                if (u.get("rule") or {}).get("type") == "allow":
                    continue
                pct = u.get("utilization_pct") if u.get("cap_scope", "total") == "total" else None
                if pct is not None and u.get("limit", {}).get("applies") != "per_project":
                    total_pct = None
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
                            webhooks.notify_threshold_once(
                                ctx, email=u["email"], period_start=win["start_iso"] or "all",
                                threshold_pct=thr, utilization_pct=total_pct, usage=u["usage"], limit=u["limit"],
                            )
                for prow in u.get("projects") or []:
                    ppct = prow.get("utilization_pct")
                    if ppct is None or not prow.get("limit"):
                        continue
                    for thr in thresholds:
                        if ppct >= thr:
                            webhooks.notify_threshold_once(
                                ctx, email=u["email"], period_start=win["start_iso"] or "all",
                                threshold_pct=thr, utilization_pct=ppct, usage=prow["usage"], limit=prow["limit"],
                                project=prow["project"],
                            )

        # 2. If dry_run, aborted by safety gates, or notify_only: change nothing (except pending break-glass restores).
        changes = []
        if backend == "notify_only" and not dry_run and not plan["aborted"]:
            nres = _notify_only_release(ctx, policy, deny_client=deny_client,
                                        use_job=bool(use_job_if_configured and deny_client is None
                                                     and (ctx.config.get("caps") or {}).get("enforcement_job")))
            if nres is not None:
                return dict({"object": "enforcement_run", "trigger": trigger, "mode": "apply", "backend": backend,
                             "enforcement_mode": policy.get("enforcement_mode"), "gates": gates, "plan": plan},
                            **nres)
        # Explicit lifts queued by unblock / project unblock / group lifts (iam_deny with an enforcer job). They are
        # applied even when telemetry is unhealthy (G3) or a gate aborted additions: lifting is never gated.
        bg_all, bg_proj, bg_groups, bg_extra = (_pending_breakglass(ctx) if (backend == "iam_deny" and not dry_run)
                                                else ([], {}, {}, []))
        delegate = bool(use_job_if_configured and deny_client is None
                        and (ctx.config.get("caps") or {}).get("enforcement_job"))
        if (bg_all or bg_proj or bg_groups or bg_extra) and plan["aborted"] and backend == "iam_deny" and not dry_run:
            if delegate:
                job_res = _trigger_enforcer_job(ctx)
                if job_res:
                    return {
                        "object": "enforcement_run", "trigger": trigger, "mode": "apply",
                        "backend": backend, "enforcement_mode": policy.get("enforcement_mode"),
                        "executed": True, "result": "job_started", "job": job_res,
                        "gates": gates, "plan": plan, "changes": [],
                    }
            bg_proj_list = list({p for ps in bg_proj.values() for p in ps} | set(bg_extra))
            bg_deny = enforcers.extend_state(ctx, internal["deny_state"],
                                             [enforcers.project_attachment(p) for p in bg_proj_list
                                              if enforcers.project_attachment(p)], client=deny_client)
            if bg_deny.readable:
                per_ap = _desired_by_attachment(ctx, policy, internal["state"], bg_deny, restores=bg_all,
                                                restore_projects=bg_proj, group_restores=bg_groups)
                apply_res = enforcers.apply(ctx, bg_deny, {}, dry_run=False, client=deny_client, per_attachment=per_ap)
                ok_bg = not apply_res["violations"] and all(
                    it.get("status") in ("applied", "pending", "skipped") for it in apply_res["items"])
                if ok_bg:
                    _clear_breakglass(ctx, bg_all, bg_proj, bg_groups, bg_extra)
                _invalidate_caps_caches(ctx)
                return {
                    "object": "enforcement_run", "trigger": trigger, "mode": "apply",
                    "backend": backend, "enforcement_mode": policy.get("enforcement_mode"),
                    "executed": bool(apply_res.get("applied")), "result": "breakglass_restored" if ok_bg else "failed",
                    "gates": gates, "plan": plan, "changes": apply_res.get("items") or [],
                }
        if dry_run or plan["aborted"] or backend == "notify_only":
            result = "dry_run" if dry_run else ("aborted" if plan["aborted"] else "notify_only")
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
            }

        # 3. Delegate to Cloud Run Enforcer Job when requested (API service -> privileged job SA)
        if use_job_if_configured and deny_client is None and (ctx.config.get("caps") or {}).get("enforcement_job"):
            job_res = _trigger_enforcer_job(ctx)
            if job_res:
                _invalidate_caps_caches(ctx)
                if not job_res.get("coalesced"):
                    audit.write_audit(ctx, "caps.enforce.job_triggered", target=job_res["job"],
                                      details={"trigger": trigger, "execution": job_res.get("execution")})
                return {
                    "object": "enforcement_run",
                    "trigger": trigger,
                    "mode": "apply",
                    "backend": backend,
                    "enforcement_mode": policy.get("enforcement_mode"),
                    "executed": True,
                    "result": "job_started",
                    "job": job_res,
                    "gates": gates,
                    "plan": plan,
                    "changes": [],
                }

        # 4. Direct IAM Deny v2 apply
        deny_state = internal["deny_state"]
        scoped = {p for ps in (plan.get("suspend_projects") or {}).values() for p in ps}
        scoped |= {p for ps in bg_proj.values() for p in ps} | set(bg_extra)
        deny_state = enforcers.extend_state(ctx, deny_state, [enforcers.project_attachment(p) for p in scoped
                                                              if enforcers.project_attachment(p)], client=deny_client)
        per_ap = _desired_by_attachment(
            ctx, policy, internal["state"], deny_state,
            usage_res=internal["usage"],
            add_suspensions=plan["suspend"],
            suspend_projects=plan.get("suspend_projects"),
            add_blocks=plan["block"],
            restores=list(plan["restore"]) + [e for e in bg_all if e not in set(plan["restore"])],
            restore_projects=bg_proj,
            group_restores=bg_groups,
        )
        apply_res = enforcers.apply(ctx, deny_state, {}, dry_run=False, client=deny_client, per_attachment=per_ap)
        ok_apply = not apply_res["violations"] and all(
            it.get("status") in ("applied", "pending", "skipped") for it in apply_res["items"]
        )
        if ok_apply and (bg_all or bg_proj or bg_groups or bg_extra):
            _clear_breakglass(ctx, bg_all, bg_proj, bg_groups, bg_extra)
            for em in bg_all:
                if em not in set(plan["restore"]):
                    changes.append({"email": em, "action": "breakglass_restore", "status": "applied"})
        unresolvable = _report_unresolvable(ctx, apply_res, trigger=trigger)
        unresolvable_set = set(unresolvable)
        action_status = "applied" if ok_apply else "failed"
        for action, emails in (("suspend", plan["suspend"]), ("block", plan["block"]), ("restore", plan["restore"])):
            for em in emails:
                st = ("principal_not_found" if (ok_apply and action != "restore" and em in unresolvable_set)
                      else action_status)
                changes.append({"email": em, "action": action, "status": st})

        # 5. Persist suspension records & run summary
        users_by_email = {u["email"]: u for u in payload["users"]}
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
            "failed": 0 if ok_apply else len(changes),
        }
        if unresolvable:
            run_summary["unresolvable"] = len(unresolvable)
            run_summary["unresolvable_principals"] = unresolvable

        def persist(doc):
            susps = dict(doc.get("suspensions") or {})
            if ok_apply:
                blocks = dict(doc.get("blocks") or {})
                for em in plan["restore"]:
                    blk = blocks.get(em)
                    if isinstance(blk, dict) and _rule_expired(blk, now):
                        blocks.pop(em, None)
                doc["blocks"] = blocks
                for em in plan["suspend"]:
                    if em in unresolvable_set:
                        continue  # IAM could not resolve the principal: no deny entry -> no suspension record
                    u = users_by_email.get(em) or {}
                    new_projects = (plan.get("suspend_projects") or {}).get(em)
                    prev = susps.get(em) if isinstance(susps.get(em), dict) else None
                    if new_projects is not None and prev is not None and prev.get("projects") is not None:
                        new_projects = sorted(set(prev["projects"]) | set(new_projects))
                    elif new_projects is not None and prev is not None and prev.get("projects") is None:
                        new_projects = None
                    susps[em] = {
                        "email": em,
                        "since": (prev or {}).get("since") or iso(now),
                        "until": win["next_reset_iso"],
                        "trigger": "auto",
                        "projects": new_projects,
                        "reasons": list(u.get("over_cap_reasons") or []),
                        "usage": u.get("usage") or {},
                    }
                for em in plan["restore"]:
                    susps.pop(em, None)
            doc["suspensions"] = susps
            doc["last_run"] = run_summary
            return doc

        ctx.store.mutate(USER_CAPS_DOC, persist)
        _invalidate_caps_caches(ctx)
        if ok_apply and plan["block"]:
            post = _lift_blocks_removed_during_run(ctx, policy, plan["block"], deny_client=deny_client)
            if post is not None:
                changes.append({"action": "post_apply_lift", "emails": post["lifted"],
                                "status": "applied" if post.get("applied") else "failed"})

        # 6. Audit & outbound webhooks
        has_changes = bool(plan["suspend"] or plan["block"] or plan["restore"] or bg_all or not ok_apply)
        if not (skip_noop_audit and not has_changes):
            audit.write_audit(ctx, "caps.enforce", target="global", details=run_summary)
        if ok_apply:
            def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
            for em in plan["suspend"]:
                webhooks.dispatch_event(ctx, "user.blocked", {
                    "email": em, "services": def_svcs, "trigger": "auto_cap",
                    "projects": (plan.get("suspend_projects") or {}).get(em) or "all",
                    "until": win["next_reset_iso"],
                    "reasons": (users_by_email.get(em) or {}).get("over_cap_reasons") or [],
                })
            for em in plan["restore"]:
                webhooks.dispatch_event(ctx, "user.unblocked", {
                    "email": em, "trigger": "auto_reset",
                })

        return {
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
        }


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
