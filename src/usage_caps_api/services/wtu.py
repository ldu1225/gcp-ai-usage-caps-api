"""Gemini Enterprise / Antigravity WTU (Weighted Token Unit) pool telemetry, reset clocks, forecasts and alerts.

Gemini Enterprise meters Antigravity (AI developer tools) against a weekly WTU quota:

* a shared **project pool** per edition and location (`..._pp_weekly_regional`, monitored resource `Location`), and
* optionally a **per-user** slot (`..._pppu_weekly_regional` / `..._ppu_weekly_regional`, resource `LocalizedUser`)
  when the admin enabled "Limit any single-user's quota" (Nx multiplier).

Cloud Monitoring publishes `net_usage` (GAUGE, WTUs consumed in the active window), `limit` (GAUGE) and `exceeded`
(DELTA, rejected requests) under `discoveryengine.googleapis.com/quota/ratev2/<tier>/...`. Every series carries a
`window_start_time` label: the window is a 7-day sliding window anchored to the first request of the cycle, so

    reset = window_start_time + 604800 s

This module turns those series into one status object per project:

* pool usage / limit / utilization and the exact next reset (per edition and location),
* license tier detection (Enterprise Plus vs Standard) from the metric name,
* burn rate, projected exhaustion time and projected utilization at reset (pool forecasting: "the pool will run dry
  on Thursday 14:00, two days before the Saturday reset"),
* per-user WTU windows when the per-user metrics are published,
* a persisted last-known window so the reset clock survives Monitoring outages and idle pools (extrapolated in 7-day
  steps), and
* the `wtu_cycle` settlement window used by the spend-cap engine: every person's cap resets together with the pool
  (no per-user drifting refill times, the problem reported in the per-user cap rollout).

Reads are O(1) per project in the number of users (one regex-filtered `timeSeries.list` for the pool metrics, one
more only when per-user detail is requested) and cached briefly in-process.
"""

from __future__ import annotations

import datetime as dt
import logging
import re

from ..gcp import GcpError
from ..httpkit import ApiError, iso_z, now_iso, validate_enum_param
from ..timeutil import parse_rfc3339

LOG = logging.getLogger("usage_caps_api.wtu")

MONITORING = "https://monitoring.googleapis.com/v3"
METRIC_PREFIX = "discoveryengine.googleapis.com/quota/ratev2/"
WEEK_SECONDS = 604800
PERIOD = "wtu_cycle"
STATE_DOC = "wtu_state"
EDITIONS = ("plus", "standard")
SUFFIXES = ("net_usage", "limit", "exceeded")
CACHE_NS = "wtu_status"
DEFAULT_THRESHOLDS = (75, 90, 100)
DEFAULT_USER_WARNINGS = (75, 90)
FORECAST_HORIZON_HOURS = 24 * 14
# Candidate tiers (Monitoring accepts one exact metric type per timeSeries.list request).
CANDIDATE_POOL_TIERS = tuple("agentic_wtu_tier_enterprise_%s_pp_weekly_regional" % e for e in EDITIONS)
CANDIDATE_USER_TIERS = tuple("agentic_wtu_tier_enterprise_%s_%s_weekly_regional" % (e, s)
                             for e in EDITIONS for s in ("pppu", "ppu"))
_TIER_RE = re.compile(r"^(agentic_wtu_tier_[a-z0-9_]+)\Z")
_EDITION_RE = re.compile(r"enterprise_(plus|standard)")
_SCOPE_RE = re.compile(r"_(pp|pppu|ppu)_")
_EPOCH_RE = re.compile(r"^\d{9,13}(\.\d+)?\Z")
_LOCATION_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}\Z")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def settings(cfg: dict) -> dict:
    raw = dict((cfg or {}).get("wtu") or {})
    thresholds = sorted({int(x) for x in (raw.get("pool_thresholds") or DEFAULT_THRESHOLDS)
                         if isinstance(x, (int, float)) and not isinstance(x, bool) and 1 <= int(x) <= 100})
    warnings = sorted({int(x) for x in (raw.get("user_warning_thresholds") or DEFAULT_USER_WARNINGS)
                       if isinstance(x, (int, float)) and not isinstance(x, bool) and 1 <= int(x) <= 100})
    return {
        "enabled": bool(raw.get("enabled", True)),
        # >= 7 days so every still-active quota window is seen; hourly alignment keeps it ~170 points per window.
        "lookback_hours": max(24, min(int(raw.get("lookback_hours") or 170), 24 * 8)),
        "alignment_seconds": max(60, min(int(raw.get("alignment_seconds") or 3600), 3600)),
        "limit_lookback_hours": max(24, min(int(raw.get("limit_lookback_hours") or 24 * 30), 24 * 42)),
        "forecast_hours": max(1, min(int(raw.get("forecast_hours") or 24), 24 * 7)),
        "cache_ttl_seconds": max(0.0, float(raw.get("cache_ttl_seconds", 60) or 0)),
        "max_projects": max(1, int(raw.get("max_projects") or 25)),
        "pool_thresholds": thresholds or list(DEFAULT_THRESHOLDS),
        "user_warning_thresholds": warnings or list(DEFAULT_USER_WARNINGS),
        "support_contact": str(raw.get("support_contact") or "").strip(),
    }


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------

def parse_window_start(raw) -> dt.datetime | None:
    """`window_start_time` label: Unix seconds (or ms / us) as a string, or RFC 3339."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    if _EPOCH_RE.match(text):
        val = float(text)
        if val > 1e14:      # microseconds
            val /= 1e6
        elif val > 1e11:    # milliseconds
            val /= 1e3
        try:
            return dt.datetime.fromtimestamp(val, tz=dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return parse_rfc3339(text)


def _point_value(point: dict) -> float | None:
    val = (point or {}).get("value") or {}
    for key in ("int64Value", "doubleValue"):
        if val.get(key) is not None:
            try:
                return float(val[key])
            except (TypeError, ValueError):
                return None
    return None


def _point_time(point: dict) -> dt.datetime | None:
    interval = (point or {}).get("interval") or {}
    return parse_rfc3339(interval.get("endTime") or interval.get("startTime"))


def _points(series: dict) -> list[tuple[dt.datetime, float]]:
    out = []
    for p in series.get("points") or []:
        t, v = _point_time(p), _point_value(p)
        if t is not None and v is not None:
            out.append((t, v))
    out.sort(key=lambda tv: tv[0])
    return out


def classify_metric(metric_type: str) -> dict | None:
    """'discoveryengine.googleapis.com/quota/ratev2/<tier>/<suffix>' -> {tier, suffix, edition, scope}."""
    if not isinstance(metric_type, str) or not metric_type.startswith(METRIC_PREFIX):
        return None
    rest = metric_type[len(METRIC_PREFIX):]
    if "/" not in rest:
        return None
    tier, suffix = rest.rsplit("/", 1)
    if suffix not in SUFFIXES or not _TIER_RE.match(tier):
        return None
    em = _EDITION_RE.search(tier)
    sm = _SCOPE_RE.search(tier + "_")
    scope = sm.group(1) if sm else "pp"
    return {
        "tier": tier,
        "suffix": suffix,
        "edition": em.group(1) if em else "unknown",
        "scope": "pool" if scope == "pp" else "user",
    }


def license_tier(edition: str) -> str:
    return {"plus": "ENTERPRISE_PLUS", "standard": "ENTERPRISE_STANDARD"}.get(edition, "UNKNOWN")


def _labels(series: dict) -> dict:
    out = {}
    out.update(((series.get("resource") or {}).get("labels") or {}))
    out.update(((series.get("metric") or {}).get("labels") or {}))
    return out


def _location(labels: dict) -> str:
    # `regional_location` (metric label) is the quota's location (global / us / eu); the monitored resource's
    # `location` is always `global` for these metrics, so it is only a fallback.
    loc = str(labels.get("regional_location") or labels.get("location") or "global").strip().lower()
    return loc if _LOCATION_RE.match(loc) else "global"


# ---------------------------------------------------------------------------
# Cloud Monitoring reads
# ---------------------------------------------------------------------------
# `projects.timeSeries.list` accepts exactly ONE metric type per request ("TimeSeries data are limited to a single
# metric per request"), so the tiers are read with exact metric types. Each tier's `net_usage` is read first; `limit`
# and `exceeded` are only read for tiers that exist, so an unused edition costs a single (cheap, empty) call.

def _list_series(ctx, project: str, metric_type: str, now: dt.datetime, *, hours: int, align_s: int) -> list[dict]:
    params = {
        "filter": 'metric.type="%s"' % metric_type,
        "interval.startTime": iso_z(now - dt.timedelta(hours=hours)),
        "interval.endTime": iso_z(now),
        "aggregation.alignmentPeriod": "%ds" % align_s,
        "aggregation.perSeriesAligner": "ALIGN_MAX",
        "view": "FULL",
    }
    url = "%s/projects/%s/timeSeries" % (MONITORING, project)
    try:
        series, _ = ctx.gcp.paginate(url, quota_project=ctx.quota_project, items_key="timeSeries", params=params,
                                     max_pages=20, page_size=1000)
    except GcpError as err:
        if err.kind == "not_found":
            return []          # the metric type is not defined for this project (e.g. per-user tiers not enabled)
        raise
    return series or []


def read_series(ctx, project: str, *, scope: str = "pool", now: dt.datetime | None = None) -> list[dict]:
    """Exact-metric reads of every candidate tier: net_usage (active windows), limit (long lookback), exceeded."""
    st = settings(ctx.config)
    now = now or utcnow()
    tiers = CANDIDATE_POOL_TIERS if scope == "pool" else CANDIDATE_USER_TIERS
    out: list[dict] = []
    for tier in tiers:
        base = METRIC_PREFIX + tier + "/"
        usage = _list_series(ctx, project, base + "net_usage", now, hours=st["lookback_hours"],
                             align_s=st["alignment_seconds"])
        # `limit` is only emitted while requests are served: look back further so idle pools still know it.
        limit = _list_series(ctx, project, base + "limit", now, hours=st["limit_lookback_hours"], align_s=86400) \
            if (usage or scope == "pool") else []
        if not usage and not limit:
            continue
        out.extend(usage)
        out.extend(limit)
        if usage:
            out.extend(_list_series(ctx, project, base + "exceeded", now, hours=st["lookback_hours"],
                                    align_s=st["alignment_seconds"]))
    return out


# ---------------------------------------------------------------------------
# Status model
# ---------------------------------------------------------------------------
# Real-world shape (observed): a project pool publishes MANY overlapping `net_usage` series, one per quota window,
# each labelled with its own `window_start_time` and kept for 7 days. Usage that counts against the pool right now
# is the sum of the windows that have not expired; every expiring window gives its WTUs back (a refill). So the pool
# view aggregates the active windows and also exposes the refill schedule ("next refill: 12-10 15:05, +1.2M WTU").

def _value_at(points: list[tuple[dt.datetime, float]], t: dt.datetime) -> float:
    """Last sample value at or before t (0 when the window had not started)."""
    val = 0.0
    for pt, pv in points:
        if pt <= t:
            val = pv
        else:
            break
    return val


def _forecast(windows: list[dict], usage: float, limit: float, reset: dt.datetime | None, now: dt.datetime,
              hours: int) -> dict:
    """Burn rate (WTU/h) over the last `hours`, summed over active windows; exhaustion vs. the next refill."""
    t0 = now - dt.timedelta(hours=hours)
    delta = 0.0
    earliest = now
    for w in windows:
        pts = w["_points"]
        if not pts:
            continue
        started_inside = w["_start"] is not None and w["_start"] >= t0
        baseline = 0.0 if started_inside else _value_at(pts, t0)
        delta += max(0.0, pts[-1][1] - baseline)
        earliest = min(earliest, w["_start"] if started_inside else t0)
    span_h = (now - earliest).total_seconds() / 3600.0
    rate = delta / span_h if span_h >= 0.25 else None
    out = {"burn_rate_wtu_per_hour": round(rate, 2) if rate is not None else None,
           "forecast_basis": ("last_%dh" % hours) if rate is not None else None,
           "projected_exhaustion_at": None, "projected_usage_pct_at_reset": None, "at_risk": False}
    if rate is None or limit <= 0:
        return out
    if reset is not None and reset > now:
        hours_left = (reset - now).total_seconds() / 3600.0
        out["projected_usage_pct_at_reset"] = round(min(999.0, (usage + rate * hours_left) / limit * 100.0), 2)
    if usage >= limit:
        out["projected_exhaustion_at"] = iso_z(now)
        out["at_risk"] = True
    elif rate > 0:
        hours_to_empty = (limit - usage) / rate
        if hours_to_empty <= FORECAST_HORIZON_HOURS:   # beyond ~2 weeks a linear projection is noise
            exhaust = now + dt.timedelta(hours=hours_to_empty)
            out["projected_exhaustion_at"] = iso_z(exhaust)
            out["at_risk"] = bool(reset is None or exhaust < reset)
    return out


def _windows(series_list: list[dict], now: dt.datetime) -> list[dict]:
    out = []
    for s in series_list:
        pts = [(t, v) for t, v in _points(s) if t <= now]
        if not pts:
            continue
        ws = parse_window_start(_labels(s).get("window_start_time"))
        reset = ws + dt.timedelta(seconds=WEEK_SECONDS) if ws else None
        out.append({"_points": pts, "_start": ws, "_reset": reset, "usage": pts[-1][1],
                    "active": bool(reset is None or reset > now)})
    out.sort(key=lambda w: (w["_start"] or dt.datetime.min.replace(tzinfo=dt.timezone.utc)))
    return out


def _build_entries(series: list[dict], scope: str, now: dt.datetime, st: dict) -> list[dict]:
    groups: dict[tuple, dict[str, list]] = {}
    for s in series:
        meta = classify_metric(((s.get("metric") or {}).get("type")) or "")
        if not meta or meta["scope"] != scope:
            continue
        labels = _labels(s)
        user = str(labels.get("ge_user") or labels.get("user") or "").strip().lower() if scope == "user" else ""
        key = (meta["edition"], meta["tier"], _location(labels), user)
        groups.setdefault(key, {}).setdefault(meta["suffix"], []).append(s)
    entries = []
    for (edition, tier, location, user), by_suffix in sorted(groups.items()):
        wins = _windows(by_suffix.get("net_usage") or [], now)
        limit_pts = sorted((pt for s in by_suffix.get("limit") or [] for pt in _points(s) if pt[0] <= now),
                           key=lambda tv: tv[0])
        if not wins and not limit_pts:
            continue
        active = [w for w in wins if w["active"]]
        usage = sum(w["usage"] for w in active)
        limit = limit_pts[-1][1] if limit_pts else 0.0
        first_active = active[0] if active else None
        ws = first_active["_start"] if first_active else None
        next_refill = min((w["_reset"] for w in active if w["_reset"]), default=None)
        full_refill = max((w["_reset"] for w in active if w["_reset"]), default=None)
        last_ended = max((w["_reset"] for w in wins if w["_reset"] and not w["active"]), default=None)
        last_sample = max((w["_points"][-1][0] for w in wins), default=None)
        exceeded = sum(v for s in by_suffix.get("exceeded") or [] for t, v in _points(s)
                       if t <= now and (ws is None or t >= ws))
        refills = [{"at": iso_z(w["_reset"]), "wtu": int(w["usage"]), "window_start": iso_z(w["_start"])}
                   for w in sorted(active, key=lambda w: w["_reset"] or now) if w["_reset"] and w["usage"] > 0]
        entry = {
            "edition": edition,
            "license_tier": license_tier(edition),
            "location": location,
            "tier_metric": tier,
            "active": bool(active),
            "usage_wtu": int(usage),
            "limit_wtu": int(limit) if limit else None,
            "remaining_wtu": int(max(0.0, limit - usage)) if limit else None,
            "utilization_pct": round(usage / limit * 100.0, 2) if limit else None,
            "active_windows": len(active),
            "window_start": iso_z(ws) if ws else (iso_z(last_ended - dt.timedelta(seconds=WEEK_SECONDS))
                                                  if last_ended else None),
            "next_reset": iso_z(next_refill) if next_refill else None,
            "full_refill_at": iso_z(full_refill) if full_refill else None,
            "seconds_until_reset": int((next_refill - now).total_seconds()) if next_refill else None,
            "last_window_ended_at": iso_z(last_ended) if (last_ended and not active) else None,
            "refill_schedule": refills[:20],
            "exceeded_requests": int(exceeded),
            "last_sample_at": iso_z(last_sample) if last_sample else None,
        }
        if active:
            entry.update(_forecast(active, usage, limit, next_refill, now, st["forecast_hours"]))
        else:
            entry.update({"burn_rate_wtu_per_hour": 0.0 if wins else None, "forecast_basis": "idle" if wins else None,
                          "projected_exhaustion_at": None, "projected_usage_pct_at_reset": None, "at_risk": False})
        if scope == "user":
            entry["user"] = user
        entries.append(entry)
    return entries


def _last_known(ctx, project: str) -> dict:
    doc, _ = ctx.store.load(STATE_DOC)
    return dict(((doc.get("projects") or {}).get(project) or {}))


def _from_last_known(project: str, known: dict, now: dt.datetime) -> list[dict]:
    """Rebuild pool clocks from the persisted last-known windows (extrapolated in 7-day steps once expired)."""
    out = []
    for key, rec in sorted((known.get("pools") or {}).items()):
        ws = parse_rfc3339(rec.get("window_start"))
        if ws is None:
            continue
        extrapolated = False
        reset = ws + dt.timedelta(seconds=WEEK_SECONDS)
        if reset <= now:
            steps = int((now - ws).total_seconds() // WEEK_SECONDS)
            ws = ws + dt.timedelta(seconds=steps * WEEK_SECONDS)
            reset = ws + dt.timedelta(seconds=WEEK_SECONDS)
            extrapolated = True
        edition = rec.get("edition") or key.split("|", 1)[0]
        limit = rec.get("limit_wtu")
        out.append({
            "edition": edition, "license_tier": license_tier(edition), "location": rec.get("location") or "global",
            "tier_metric": rec.get("tier_metric"), "active": False, "usage_wtu": None, "limit_wtu": limit,
            "remaining_wtu": None, "utilization_pct": None, "active_windows": 0, "window_start": iso_z(ws),
            "next_reset": iso_z(reset), "full_refill_at": None, "last_window_ended_at": None, "refill_schedule": [],
            "seconds_until_reset": int((reset - now).total_seconds()), "exceeded_requests": 0,
            "last_sample_at": rec.get("last_sample_at"), "burn_rate_wtu_per_hour": None, "forecast_basis": None,
            "projected_exhaustion_at": None, "projected_usage_pct_at_reset": None, "at_risk": False,
            "clock_source": "extrapolated" if extrapolated else "last_known",
        })
    return out


def project_status(ctx, project: str, *, include_users: bool = False, now: dt.datetime | None = None,
                   fresh: bool = False) -> dict:
    """WTU pool status of one project (cached `wtu.cache_ttl_seconds`)."""
    st = settings(ctx.config)
    cache = getattr(ctx.app, "cache", None)
    key = (CACHE_NS, project, bool(include_users))
    if now is None and not fresh and cache is not None and st["cache_ttl_seconds"] > 0:
        hit, val = cache.get(key)
        if hit:
            return dict(val, cached=True)
    now_v = now or utcnow()
    out = {"object": "wtu_pool_status", "project_id": project, "observed_at": iso_z(now_v), "source": "cloud_monitoring",
           "active": False, "pools": [], "primary": None, "users": None, "error": None, "cached": False}
    try:
        pools = _build_entries(read_series(ctx, project, scope="pool", now=now_v), "pool", now_v, st)
        for p in pools:
            p["clock_source"] = "live" if p["active"] else ("refilled" if p["window_start"] else "none")
        if include_users:
            users = _build_entries(read_series(ctx, project, scope="user", now=now_v), "user", now_v, st)
            out["users"] = {"available": bool(users), "count": len(users),
                            "data": sorted(users, key=lambda u: -(u.get("utilization_pct") or 0.0))}
    except GcpError as err:
        out["error"] = err.kind
        pools = []
    if not any(p["window_start"] for p in pools):
        known = _from_last_known(project, _last_known(ctx, project), now_v)
        if known:
            pools = known if not pools else pools + [k for k in known if not any(
                p["edition"] == k["edition"] and p["location"] == k["location"] for p in pools)]
            out["source"] = "last_known" if out["error"] else out["source"]
        elif out["error"]:
            out["source"] = "unavailable"
    out["pools"] = pools
    out["active"] = any(p["active"] for p in pools)
    ranked = sorted(pools, key=lambda p: (not p["active"], -(p.get("utilization_pct") or 0.0)))
    out["primary"] = ranked[0] if ranked else None
    if cache is not None and now is None and st["cache_ttl_seconds"] > 0 and not out["error"]:
        cache.set(key, dict(out), st["cache_ttl_seconds"])
    return out


def _require_managed(ctx, project: str) -> str:
    project = str(project or "").strip().lower()
    if project not in ctx.all_projects:
        raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % project)
    return project


def _summary(items: list[dict], now: dt.datetime) -> dict:
    pools = [p for it in items for p in it.get("pools") or []]
    resets = sorted(p["next_reset"] for p in pools if p.get("next_reset"))
    utils = [p["utilization_pct"] for p in pools if p.get("utilization_pct") is not None]
    return {
        "projects": len(items),
        "projects_with_pools": sum(1 for it in items if it.get("pools")),
        "active_pools": sum(1 for p in pools if p.get("active")),
        "at_risk_pools": sum(1 for p in pools if p.get("at_risk")),
        "max_utilization_pct": max(utils) if utils else None,
        "earliest_reset": resets[0] if resets else None,
        "unreadable_projects": sorted(it["project_id"] for it in items if it.get("error")),
        "generated_at": iso_z(now),
    }


def list_pools_handler(ctx) -> dict:
    """GET /v1/wtu/pools?project=&include=users&fresh="""
    st = settings(ctx.config)
    validate_enum_param(ctx.params, "include", ("users",), multi=True)
    include_users = "users" in str(ctx.params.get("include") or "").lower().split(",")
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    if ctx.selected_project != "all":
        targets, total, truncated = [_require_managed(ctx, ctx.selected_project)], 1, False
    else:
        targets, total, truncated = ctx.bounded_projects(st["max_projects"])
    as_of = _as_of(ctx)
    tasks = {p: (lambda p=p: project_status(ctx, p, include_users=include_users, fresh=fresh, now=as_of))
             for p in targets}
    res = ctx.run(tasks)
    items = []
    for p in targets:
        ok, val = res.get(p, (False, None))
        items.append(val if ok else {"object": "wtu_pool_status", "project_id": p, "pools": [], "active": False,
                                     "primary": None, "source": "unavailable",
                                     "error": getattr(val, "kind", None) or type(val).__name__})
    now = as_of or utcnow()
    return {"object": "list", "data": items, "total": len(items), "summary": _summary(items, now),
            "projects_total": total, "truncated": truncated}


def _as_of(ctx) -> dt.datetime | None:
    """`?as_of=RFC3339`: point-in-time view (e.g. "how full was the pool last Thursday 18:00"), up to 30 days back."""
    raw = str(ctx.params.get("as_of") or "").strip()
    if not raw:
        return None
    t = parse_rfc3339(raw)
    now = utcnow()
    if t is None or t > now or t < now - dt.timedelta(days=30):
        raise ApiError("bad_request", "Parameter 'as_of' must be an RFC 3339 time within the last 30 days.")
    return t


def get_pool_handler(ctx) -> dict:
    """GET /v1/wtu/pools/{project_id}?include=users&fresh=&as_of="""
    project = _require_managed(ctx, ctx.path_params.get("project_id"))
    validate_enum_param(ctx.params, "include", ("users",), multi=True)
    include_users = "users" in str(ctx.params.get("include") or "").lower().split(",")
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    return project_status(ctx, project, include_users=include_users, fresh=fresh, now=_as_of(ctx))


# ---------------------------------------------------------------------------
# wtu_cycle settlement window (spend caps reset together with the pool)
# ---------------------------------------------------------------------------

def anchor_project(ctx, policy: dict) -> str:
    want = str(policy.get("wtu_anchor_project") or "").strip().lower()
    managed = ctx.all_projects
    if want and want in managed:
        return want
    return ctx.project if ctx.project in managed or not managed else managed[0]


def _select_pool(pools: list[dict], policy: dict) -> dict | None:
    edition = str(policy.get("wtu_edition") or "auto").strip().lower()
    location = str(policy.get("wtu_location") or "").strip().lower()
    cands = [p for p in pools if p.get("window_start")]
    if edition in EDITIONS:
        cands = [p for p in cands if p.get("edition") == edition] or cands
    if location:
        cands = [p for p in cands if p.get("location") == location] or cands
    # Prefer the live window, then the edition developers draw from first (Plus), then the most used pool.
    cands.sort(key=lambda p: (not p.get("active"), p.get("edition") != "plus", -(p.get("utilization_pct") or 0.0)))
    return cands[0] if cands else None


def cycle_window(ctx, policy: dict, now: dt.datetime | None = None, *, fallback=None) -> dict:
    """Settlement window aligned to the anchor project's WTU pool (falls back to `fallback()` = calendar weekly)."""
    now = (now or utcnow()).astimezone(dt.timezone.utc)
    # WS4-02: the pool clock is an instant (UTC); report the policy's display time zone like every other period
    # (was hard-coded "UTC", so clients rendered the window in UTC next to a KST header).
    tz = str(policy.get("reset_timezone") or getattr(ctx, "tz_name", None) or "UTC")
    project = anchor_project(ctx, policy)
    pool = None
    try:
        status = project_status(ctx, project, now=None)
        pool = _select_pool(status.get("pools") or [], policy)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("wtu cycle window unavailable for %s: %s", project, type(err).__name__)
    ws = parse_rfc3339((pool or {}).get("window_start")) if pool else None
    if ws is not None:
        reset = ws + dt.timedelta(seconds=WEEK_SECONDS)
        if reset <= now:
            steps = int((now - ws).total_seconds() // WEEK_SECONDS)
            ws = ws + dt.timedelta(seconds=steps * WEEK_SECONDS)
            reset = ws + dt.timedelta(seconds=WEEK_SECONDS)
        if ws <= now < reset:
            return {
                "start": ws, "end": now, "period_end": reset, "next_reset": reset,
                "start_iso": iso_z(ws), "end_iso": iso_z(now), "period_end_iso": iso_z(reset),
                "next_reset_iso": iso_z(reset), "timezone": tz, "period": PERIOD, "window": "calendar",
                "source": "wtu_" + str(pool.get("clock_source") or "live"), "anchor_project": project,
                "anchor_edition": pool.get("edition"), "anchor_location": pool.get("location"),
            }
    base = dict(fallback() if fallback else {})
    base.update({"period": PERIOD, "source": "fallback_weekly", "anchor_project": project,
                 "anchor_edition": None, "anchor_location": None})
    return base


# ---------------------------------------------------------------------------
# Scheduled monitor: persist last-known clocks + pool webhooks
# ---------------------------------------------------------------------------

def _pool_key(p: dict) -> str:
    return "%s|%s" % (p.get("edition") or "unknown", p.get("location") or "global")


_FAILURE_HINTS = {
    "denied": ("Permission denied reading Cloud Monitoring time series: grant the Caps API runtime service account "
               "roles/monitoring.viewer on this project."),
    "not_found": "The project or its Cloud Monitoring workspace was not found.",
    "unavailable": "Cloud Monitoring was unavailable or rate limited; retried on the next run.",
    "timeout": "Cloud Monitoring timed out; retried on the next run.",
    "invalid": "Cloud Monitoring rejected the query (the Gemini Enterprise metric may not exist in this project yet).",
}


def monitor(ctx, *, now: dt.datetime | None = None) -> dict:
    """Governance-cycle step: refresh pool clocks, persist last-known windows, emit WTU webhooks."""
    from . import webhooks
    st = settings(ctx.config)
    if not st["enabled"]:
        return {"skipped": "disabled"}
    targets, _, _ = ctx.bounded_projects(st["max_projects"])
    now = now or utcnow()
    checked, notified, failed = 0, 0, 0
    failures: list[dict] = []
    updates: dict[str, dict] = {}
    for project in targets:
        status = project_status(ctx, project, now=now)
        if status.get("error"):
            failed += 1
            # WS3-12: say which project failed and why (e.g. denied = the runtime SA lacks monitoring.viewer there).
            failures.append({"project_id": project, "error": status.get("error"),
                             "detail": _FAILURE_HINTS.get(status.get("error"),
                                                          "Cloud Monitoring time series could not be read.")})
            continue
        checked += 1
        known = _last_known(ctx, project).get("pools") or {}
        new_known: dict[str, dict] = {}
        for p in status.get("pools") or []:
            if p.get("clock_source") not in ("live", "refilled") or not p.get("window_start"):
                continue
            pk = _pool_key(p)
            new_known[pk] = {"edition": p["edition"], "location": p["location"], "tier_metric": p.get("tier_metric"),
                             "window_start": p["window_start"], "limit_wtu": p.get("limit_wtu"),
                             "last_sample_at": p.get("last_sample_at"), "observed_at": iso_z(now)}
            base = {"project_id": project, "edition": p["edition"], "license_tier": p["license_tier"],
                    "location": p["location"], "usage_wtu": p["usage_wtu"], "limit_wtu": p["limit_wtu"],
                    "utilization_pct": p["utilization_pct"], "window_start": p["window_start"],
                    "next_reset": p["next_reset"]}
            prev = known.get(pk) or {}
            if prev.get("window_start") and prev["window_start"] != p["window_start"]:
                if webhooks.notify_once(ctx, "%s|%s|%s" % (project, pk, p["window_start"]), "wtu.pool_reset",
                                        dict(base, previous_window_start=prev["window_start"])):
                    notified += 1
            util = p.get("utilization_pct")
            if p.get("active") and util is not None:
                for thr in st["pool_thresholds"]:
                    if util >= thr and webhooks.notify_once(
                            ctx, "%s|%s|%s|%d" % (project, pk, p["window_start"], thr), "wtu.pool_threshold_reached",
                            dict(base, threshold_pct=thr)):
                        notified += 1
            if p.get("active") and p.get("at_risk") and (util or 0) < 100:
                if webhooks.notify_once(ctx, "%s|%s|%s" % (project, pk, p["window_start"]),
                                        "wtu.pool_exhaustion_forecast",
                                        dict(base, burn_rate_wtu_per_hour=p.get("burn_rate_wtu_per_hour"),
                                             projected_exhaustion_at=p.get("projected_exhaustion_at"),
                                             projected_usage_pct_at_reset=p.get("projected_usage_pct_at_reset"))):
                    notified += 1
        def _strip(pools: dict) -> dict:
            return {k: {f: v for f, v in (rec or {}).items() if f not in ("observed_at", "last_sample_at")}
                    for k, rec in pools.items()}
        if new_known and any(_strip({k: v}) != _strip({k: known.get(k)}) for k, v in new_known.items()):
            updates[project] = new_known
    if updates:
        def save(doc):
            projects = dict(doc.get("projects") or {})
            for pid, pools in updates.items():
                merged = dict((projects.get(pid) or {}).get("pools") or {})
                merged.update(pools)
                projects[pid] = {"pools": merged, "updated_at": now_iso()}
            doc["projects"] = projects
            return doc
        ctx.store.mutate(STATE_DOC, save)
    return {"checked": checked, "notified": notified, "failed": failed, "failures": failures,
            "changed": len(updates)}


def monitor_handler(ctx) -> dict:
    """POST /v1/wtu/check: runs the WTU monitor now (persist clocks + webhooks)."""
    cache = getattr(ctx.app, "cache", None)
    if cache is not None:
        cache.clear(CACHE_NS)
    out = monitor(ctx)
    return dict(out, object="wtu_check", generated_at=now_iso())
