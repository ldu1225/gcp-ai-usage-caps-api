"""Self-service quota status for one person: personal cap, WTU pool, reset clocks, forecasts, warnings.

`GET /v1/users/{email}/quota-status` is built for the developer-facing widget a customer portal (or the CLI wrapper of
an internal dashboard) shows *before* a request fails:

* personal spend / token / request cap usage, remaining amount and the exact next reset of the settlement window,
* the shared Gemini Enterprise WTU pool(s) the person draws from (usage %, reset, burn-rate forecast),
* the person's own WTU slot when Google publishes per-user WTU metrics (Nx single-user cap),
* one `limiting_factor` (which limit will stop the person first) and a projected exhaustion time,
* warning level at configurable thresholds (default 75 % / 90 %) with practical tips, and
* when blocked: which limit was hit, when access comes back and whom to contact.
"""

from __future__ import annotations

import datetime as dt

from .. import identity
from ..httpkit import ApiError, iso_z
from ..timeutil import parse_rfc3339
from . import caps as caps_svc, spend_caps as spend_caps_svc, wtu as wtu_svc

MAX_POOL_PROJECTS = 5
TIPS = (
    "Switch to a lighter / faster model for routine edits and reserve the most capable model for hard tasks.",
    "Lower the reasoning (thinking) effort or start a fresh conversation to shrink the context sent per request.",
    "Batch small requests and avoid re-running long agent loops; cached context is billed at a discounted rate.",
)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _level(pct: float | None, blocked: bool, thresholds: list[int]) -> str:
    if blocked:
        return "exhausted"
    if pct is None:
        return "unknown"
    if pct >= 100:
        return "exhausted"
    if len(thresholds) >= 2 and pct >= thresholds[-1]:
        return "critical"
    if thresholds and pct >= thresholds[0]:
        return "warning"
    return "ok"


def _personal_forecast(snap: dict, now: dt.datetime) -> dict:
    """Linear projection of the person's tightest personal cap (cost, token, or request) within the current window,
    including per-project and per-service caps when present."""
    period = snap.get("period") or {}
    start = parse_rfc3339(period.get("start"))
    reset = parse_rfc3339(period.get("next_reset"))
    usage = snap.get("usage") or {}
    limit = snap.get("limit") or {}
    limit_actions = snap.get("limit_actions") or {}
    currency = limit.get("currency") or "USD"
    dims = [
        ("cost_cap", float(usage.get("estimated_cost") or 0.0), float(limit.get("cost_cap") or 0.0), currency),
        ("token_cap", float(usage.get("total_tokens") or 0.0), float(limit.get("token_cap") or 0.0), "tokens"),
        ("request_cap", float(usage.get("requests") or 0.0), float(limit.get("request_cap") or 0.0), "requests"),
    ]
    active_dims = []
    for dim_key, u_v, c_v, unit in dims:
        la = limit_actions.get(dim_key) if isinstance(limit_actions, dict) else None
        strata = la.get("strata") if isinstance(la, dict) else None
        if isinstance(strata, list) and strata:
            for st in strata:
                if not isinstance(st, dict):
                    continue
                s_lim = float(st.get("limit") or 0.0)
                s_use = st.get("usage")
                if s_lim > 0 and s_use is not None:
                    active_dims.append((float(s_use), s_lim, unit))
        elif c_v > 0:
            active_dims.append((u_v, c_v, unit))
    for prow in snap.get("projects") or []:
        plim = prow.get("limit")
        if not isinstance(plim, dict):
            continue
        puse = prow.get("usage") or {}
        pcur = plim.get("currency") or currency
        for u_v, c_v, unit in (
            (float(puse.get("estimated_cost") or 0.0), float(plim.get("cost_cap") or 0.0), pcur),
            (float(puse.get("total_tokens") or 0.0), float(plim.get("token_cap") or 0.0), "tokens"),
            (float(puse.get("requests") or 0.0), float(plim.get("request_cap") or 0.0), "requests"),
        ):
            if c_v > 0:
                active_dims.append((u_v, c_v, unit))
    for sc in snap.get("service_caps") or []:
        slim = sc.get("limit")
        if not isinstance(slim, dict):
            continue
        suse = sc.get("usage") or {}
        for u_v, c_v, unit in (
            (float(suse.get("cost") or 0.0), float(slim.get("cost_cap") or 0.0), currency),
            (float(suse.get("tokens") or 0.0), float(slim.get("token_cap") or 0.0), "tokens"),
            (float(suse.get("requests") or 0.0), float(slim.get("request_cap") or 0.0), "requests"),
        ):
            if c_v > 0:
                active_dims.append((u_v, c_v, unit))
    if active_dims:
        used, cap, unit = max(active_dims, key=lambda d: (d[0] / d[1], d[2] == currency))
    else:
        _, used, cap, unit = dims[0]
    out = {"burn_rate_per_hour": None, "projected_usage_at_reset": None, "projected_pct_at_reset": None,
           "projected_exhaustion_at": None, "at_risk": False, "unit": unit}
    if start is None or now <= start:
        return out
    elapsed_h = max((now - start).total_seconds() / 3600.0, 1e-6)
    if elapsed_h < 0.25:
        return out
    rate = used / elapsed_h
    out["burn_rate_per_hour"] = round(rate, 4)
    if reset is not None and reset > now:
        proj = used + rate * (reset - now).total_seconds() / 3600.0
        out["projected_usage_at_reset"] = round(proj, 4)
        if cap > 0:
            out["projected_pct_at_reset"] = round(proj / cap * 100.0, 2)
    if cap > 0:
        if used >= cap:
            out["projected_exhaustion_at"] = iso_z(now)
            out["at_risk"] = True
        elif rate > 0 and (cap - used) / rate <= wtu_svc.FORECAST_HORIZON_HOURS:
            exhaust = now + dt.timedelta(hours=(cap - used) / rate)
            out["projected_exhaustion_at"] = iso_z(exhaust)
            out["at_risk"] = bool(reset is None or exhaust < reset)
    return out


def _contact(ctx) -> str | None:
    st = wtu_svc.settings(ctx.config)
    return st["support_contact"] or str((ctx.config.get("quotas") or {}).get("contact_email") or "").strip() or None


def _pool_view(project: str, pool: dict) -> dict:
    keep = ("edition", "license_tier", "location", "active", "usage_wtu", "limit_wtu", "remaining_wtu",
            "utilization_pct", "window_start", "next_reset", "seconds_until_reset", "burn_rate_wtu_per_hour",
            "projected_exhaustion_at", "projected_usage_pct_at_reset", "at_risk", "clock_source")
    return dict({k: pool.get(k) for k in keep}, project_id=project)


def _scope_snapshot_to_project(snap: dict, policy: dict, project: str) -> dict:
    """Scopes a user cap snapshot to a single managed `project` when `?project=<P>` is explicitly requested."""
    out = dict(snap)
    proj_row = next((p for p in (snap.get("projects") or []) if p.get("project") == project), None)
    out["projects"] = [proj_row] if proj_row is not None else []
    out["service_caps"] = [sc for sc in (snap.get("service_caps") or []) if sc.get("project") in (None, project)]

    global_blocked = list(snap.get("blocked_services") or [])
    all_bp = snap.get("blocked_projects") or {}
    scoped_bp = {project: list(all_bp[project])} if project in all_bp else {}
    out["blocked_projects"] = scoped_bp
    if not global_blocked:
        if scoped_bp:
            out["status"] = (proj_row or {}).get("status") or snap.get("status") or "blocked"
        elif (snap.get("status") in ("blocked", "suspended")):
            out["status"] = (proj_row or {}).get("status") or "active"
            out["block_source"] = None
            out["restore_at"] = None

    cap_scope = snap.get("cap_scope") or "total"
    rule_type = (snap.get("rule") or {}).get("type")
    exempt = rule_type == "allow" or bool(snap.get("protected"))
    proj_defaults = policy.get("project_defaults") or {}
    pdef = proj_defaults.get(project) if (not exempt and isinstance(proj_defaults.get(project), dict)) else None
    has_project_cap = (proj_row is not None and isinstance(proj_row.get("limit"), dict)) or pdef is not None

    if cap_scope == "per_project" or has_project_cap:
        out["limit_actions"] = {}
        cur = (snap.get("limit") or {}).get("currency") or policy.get("currency") or "USD"
        if proj_row is not None and isinstance(proj_row.get("limit"), dict):
            out["limit"] = dict(proj_row["limit"])
            out["usage"] = dict(proj_row.get("usage") or {})
            out["remaining"] = dict(proj_row["remaining"]) if isinstance(proj_row.get("remaining"), dict) else None
            out["utilization_pct"] = proj_row.get("utilization_pct")
            out["over_cap_reasons"] = list(proj_row.get("over_cap_reasons") or [])
        else:
            if pdef is not None:
                c_cap = float(pdef.get("cost_cap") or 0.0)
                t_cap = int(pdef.get("token_cap") or 0)
                r_cap = int(pdef.get("request_cap") or 0)
                lim_out = {
                    "cost_cap": c_cap if c_cap > 0 else None,
                    "token_cap": t_cap if t_cap > 0 else None,
                    "request_cap": r_cap if r_cap > 0 else None,
                    "currency": cur,
                    "source": "project_default",
                }
            else:
                base_lim = snap.get("limit") or {}
                c_cap = float(base_lim.get("cost_cap") or 0.0)
                t_cap = int(base_lim.get("token_cap") or 0)
                r_cap = int(base_lim.get("request_cap") or 0)
                lim_out = dict(base_lim, applies="per_project")
            has_any = any((c_cap > 0, t_cap > 0, r_cap > 0))
            out["limit"] = lim_out
            out["usage"] = dict((proj_row or {}).get("usage") or {
                "requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
                "total_tokens": 0, "estimated_cost": 0.0, "cost_partial": False,
                "currency": cur, "last_active": None,
            })
            out["remaining"] = {
                "cost": round(max(0.0, c_cap - float(out["usage"].get("estimated_cost") or 0.0)), 6) if c_cap > 0 else None,
                "tokens": max(0, t_cap - int(out["usage"].get("total_tokens") or 0)) if t_cap > 0 else None,
                "requests": max(0, r_cap - int(out["usage"].get("requests") or 0)) if r_cap > 0 else None,
            }
            out["utilization_pct"] = 0.0 if (has_any and not exempt) else None
            out["over_cap_reasons"] = list((proj_row or {}).get("over_cap_reasons") or [])
    return out


def quota_status_handler(ctx) -> dict:
    """GET /v1/users/{email}/quota-status?fresh=&project="""
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    sel = ctx.selected_project
    if sel != "all" and sel not in ctx.all_projects:
        # WS3-02: was silently ignored (200 for a typo); unmanaged projects are 403 everywhere.
        raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % sel)
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    now = utcnow()
    st = wtu_svc.settings(ctx.config)
    snap = caps_svc.get_user_cap_snapshot(ctx, email, fresh=fresh, now=now)
    policy = caps_svc.effective_policy(ctx)
    pdoc, _ = ctx.store.load(spend_caps_svc.PROJECT_CAPS_DOC, fresh=fresh)
    has_susp_layer = any(
        l.get("layer") in ("auto_suspension", "group_shared_pool")
        for l in (snap.get("blocking_layers") or ())
        if isinstance(l, dict)
    )
    if sel != "all":
        snap = _scope_snapshot_to_project(snap, policy, sel)
        want = [sel]
        proj_cap_blocks = spend_caps_svc.active_project_cap_blocks_for_user(
            ctx, email, [sel], policy=policy, now=now, pdoc=pdoc,
        )
        blocking_layers = caps_svc.compute_blocking_layers(
            ctx, email, policy=policy, pdoc=pdoc, now=now, project=sel,
            project_cap_blocks=proj_cap_blocks, include_suspension=has_susp_layer,
        )
    else:
        # Projects whose pool this person draws from: where they used AI this period, plus the WTU anchor project.
        used = [p["project"] for p in (snap.get("projects") or []) if (p.get("usage") or {}).get("requests")]
        want = []
        for p in used + [wtu_svc.anchor_project(ctx, policy)]:
            if p and p in ctx.all_projects and p not in want:
                want.append(p)
        want = want[:MAX_POOL_PROJECTS]
        cand_projs = [p["project"] for p in (snap.get("projects") or []) if p.get("project")]
        all_enforced = spend_caps_svc.active_enforced_project_ids(ctx, policy=policy, now=now, pdoc=pdoc)
        if ctx.all_projects and set(all_enforced) >= set(ctx.all_projects):
            cand_projs = list(ctx.all_projects)
        proj_cap_blocks = spend_caps_svc.active_project_cap_blocks_for_user(
            ctx, email, cand_projs, policy=policy, now=now, pdoc=pdoc,
        )
        blocking_layers = list(snap.get("blocking_layers") or [])
    if proj_cap_blocks:
        snap = caps_svc._apply_project_cap_overlay(  # pylint: disable=protected-access
            ctx, snap, policy=policy, now=now, precomputed=proj_cap_blocks,
        )
    else:
        snap = dict(snap, project_cap_enforced=False)
        if str(snap.get("block_source") or "").startswith("project_cap:"):
            snap["status"] = "active"
            snap["block_source"] = None
            snap["restore_at"] = None
    pools, personal_wtu, unreadable = [], [], []
    if st["enabled"]:
        res = ctx.run({p: (lambda p=p: wtu_svc.project_status(ctx, p, include_users=True, fresh=fresh)) for p in want})
        for p in want:
            ok, status = res.get(p, (False, None))
            if not ok or not isinstance(status, dict):
                unreadable.append(p)
                continue
            if status.get("error"):
                unreadable.append(p)
            for pool in status.get("pools") or []:
                pools.append(_pool_view(p, pool))
            for u in ((status.get("users") or {}).get("data") or []):
                if u.get("user") in (email, *identity.uid_candidates(email)):
                    personal_wtu.append(_pool_view(p, u))

    status = snap.get("status") or "active"
    blocked = status in ("blocked", "suspended")
    thresholds = caps_svc.user_warning_thresholds(ctx, policy)
    personal_pct = snap.get("utilization_pct")
    personal_level = _level(personal_pct, blocked, thresholds)
    forecast = _personal_forecast(snap, now)

    candidates = []
    lim = snap.get("limit") or {}
    has_cap = any(lim.get(k) for k in ("cost_cap", "token_cap", "request_cap"))
    if personal_pct is not None and (has_cap or personal_pct > 0):
        candidates.append(("personal_cap", personal_pct or 0.0, (snap.get("period") or {}).get("next_reset"),
                           forecast.get("projected_exhaustion_at")))
    for u in personal_wtu:
        if u.get("utilization_pct") is not None:
            candidates.append(("personal_wtu", u["utilization_pct"], u.get("next_reset"),
                               u.get("projected_exhaustion_at")))
    for pl in pools:
        if pl.get("active") and pl.get("utilization_pct") is not None:
            candidates.append(("wtu_pool", pl["utilization_pct"], pl.get("next_reset"),
                               pl.get("projected_exhaustion_at")))
    limiting = None
    if blocked:
        bs = str(snap.get("block_source") or "")
        if bs == "model_policy" or bs.startswith("model_policy:"):
            factor = "model_policy"
        elif bs.startswith("project_cap:"):
            factor = "project_cap"
        elif bs in ("manual", "rule") or bs.startswith("group:"):
            factor = "manual_block"
        else:
            factor = "personal_cap"
        limiting = {"factor": factor,
                    "utilization_pct": 100.0 if factor == "project_cap" else personal_pct,
                    "resets_at": snap.get("restore_at"),
                    "projected_exhaustion_at": None}
    elif candidates:
        f, pct, reset, exhaust = max(candidates, key=lambda c: (c[1], c[0] == "personal_cap"))
        limiting = {"factor": f, "utilization_pct": pct, "resets_at": reset, "projected_exhaustion_at": exhaust}
    headline_pct = limiting["utilization_pct"] if limiting else personal_pct
    level = _level(headline_pct, blocked, thresholds)
    if not blocked and any(c[3] and c[2] and c[3] < c[2] for c in candidates) and level == "ok":
        level = "warning"   # forecast says a limit runs out before it resets

    block = None
    if blocked:
        block = {
            "blocked": True,
            "status": status,
            "source": snap.get("block_source"),
            "reason": snap.get("block_source"),
            "limit_hit": (limiting or {}).get("factor"),
            "over_cap_reasons": snap.get("over_cap_reasons") or [],
            "restore_at": snap.get("restore_at"),
            "blocked_services": snap.get("blocked_services") or [],
            "blocked_projects": snap.get("blocked_projects") or {},
            "project_cap_enforced": bool(proj_cap_blocks),
            "contact": _contact(ctx),
        }
        if proj_cap_blocks:
            block["project_cap_projects"] = sorted(proj_cap_blocks)
    messages = []
    if level in ("warning", "critical") and limiting:
        messages.append("%s at %.0f%%; resets at %s." % (
            {"personal_cap": "Your personal cap", "personal_wtu": "Your weekly WTU slot",
             "wtu_pool": "The shared weekly pool"}.get(limiting["factor"], "A limit"),
            limiting["utilization_pct"] or 0.0, limiting.get("resets_at") or "the next period"))
    if block:
        messages.append("Access is paused (%s). It is restored at %s%s." % (
            block["reason"] or "limit reached", block["restore_at"] or "the next reset",
            ("; contact %s" % block["contact"]) if block["contact"] else ""))
    return {
        "object": "user_quota_status",
        "email": email,
        "uid": identity.uid_for(email),
        "generated_at": iso_z(now),
        "status": status,
        "level": level,
        "headline": {
            "percent_used": headline_pct,
            "limiting_factor": (limiting or {}).get("factor"),
            "resets_at": (limiting or {}).get("resets_at") or (snap.get("period") or {}).get("next_reset"),
            "projected_exhaustion_at": (limiting or {}).get("projected_exhaustion_at"),
        },
        "personal_cap": {
            "level": personal_level,
            "utilization_pct": personal_pct,
            "limit": snap.get("limit"),
            "usage": snap.get("usage"),
            "remaining": snap.get("remaining"),
            "period": snap.get("period"),
            "period_type": policy.get("period") or "monthly",
            "rule_source": snap.get("rule_source") or snap.get("effective_source"),
            "groups": snap.get("groups") or [],
            "forecast": forecast,
        },
        "wtu": {
            "enabled": st["enabled"],
            "pools": pools,
            "personal": personal_wtu,
            "personal_available": bool(personal_wtu),
            "unreadable_projects": unreadable,
        },
        "block": block,
        "blocking_layers": blocking_layers,
        "blocking_layer_count": len(blocking_layers),
        "multi_layer_blocked": len(blocking_layers) >= 2,
        "project_cap_enforced": bool(proj_cap_blocks),
        "warning_thresholds": thresholds,
        "messages": messages,
        "tips": list(TIPS) if level in ("warning", "critical", "exhausted") else [],
        "contact": _contact(ctx),
    }
