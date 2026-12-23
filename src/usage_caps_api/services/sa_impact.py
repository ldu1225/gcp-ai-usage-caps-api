"""Confirmation before a service account can be denied.

Blocking a service account can stop an application, so an API write that could end in a denial of one is refused with
409 `service_account_confirmation_required` until the caller repeats it with `confirm_service_account_impact: true`.
The refusal says what is at stake: the projects the account works in, its requests in the last 24 hours and its last
use. A value that could not be read is reported as null with `telemetry: "unknown"`, never as zero.
"""

from __future__ import annotations

import datetime as dt

from .. import config, identity
from ..gcp import GcpError
from ..httpkit import ApiError, iso_z
from . import enforcers, protection, usage as usage_svc

FIELD = "confirm_service_account_impact"
MAX_LISTED = 100


def confirmed(ctx) -> bool:
    val = (ctx.body or {}).get(FIELD)
    if val is None:
        # DELETE requests usually have no body, so the query parameter is accepted as well.
        val = {"true": True, "false": False, "": False}.get(str((ctx.params or {}).get(FIELD) or "").strip().lower())
    if not isinstance(val, bool):
        raise ApiError("bad_request", "Field '%s' must be a boolean." % FIELD)
    return val


def _recent(ctx) -> usage_svc.UsageResult | None:
    now = dt.datetime.now(dt.timezone.utc)
    try:
        return usage_svc.collect_usage(ctx.child(params={}), now - dt.timedelta(hours=24), now, fresh=True)
    except (GcpError, ApiError):
        return None


def _readable(res) -> bool:
    return bool(res is not None and res.ok and not res.degraded and not res.truncated)


class _NoPolicies(enforcers.DenyPolicyClient):
    """Only the usage is needed here; deny policies cost reads that the save itself needs (IAM allows few per minute)."""

    def get(self, ap: str, pid: str, *, fresh: bool = False) -> dict | None:
        return None


def _last_known(ctx) -> dict[str, tuple]:
    """{email: (projects, last use)} in the current cap period, from cached usage when there is some."""
    from . import caps as caps_svc
    try:
        payload, internal = caps_svc.compute_caps_status(ctx, deny_client=_NoPolicies(ctx, read_only=True))
    except (GcpError, ApiError):
        return {}
    out = {}
    for row in payload["users"]:
        if row.get("principal_type") == identity.SERVICE_ACCOUNT:
            rec = internal["metering"].full_record(row["email"])
            out[row["email"]] = (set(rec.get("by_project") or {}) - {"unknown"}, rec.get("last_active"))
    return out


def describe(ctx, emails, *, project: str | None = None) -> dict:
    """{service_accounts: [...], telemetry}. `project` limits the figures to one project."""
    recent = _recent(ctx)
    ok = _readable(recent)
    period = _last_known(ctx)
    rows = []
    for em in sorted(set(emails)):
        rec = (recent.users.get(em) if recent is not None else None) or {}
        by_project = {p: r for p, r in (rec.get("by_project") or {}).items() if p != "unknown"}
        if project is not None:
            by_project = {p: r for p, r in by_project.items() if p == project}
        known, last = period.get(em, (set(), None))
        last = max((t for t in (last, rec.get("last_active")) if isinstance(t, dt.datetime)), default=None)
        requests = sum(int(r.get("requests") or 0) for r in by_project.values())
        projects = set(by_project) | (known if project is None else (known & {project}))
        rows.append({"email": em, "projects": sorted(projects),
                     "requests_24h": requests if ok else None, "last_used": iso_z(last)})
    return {"service_accounts": rows[:MAX_LISTED], "service_account_count": len(rows),
            "telemetry": "ok" if ok else "unknown"}


def active_service_accounts(ctx, *, project: str | None = None) -> list[str]:
    """Unprotected service accounts with usage in the last 24 hours or the current cap period."""
    recent = _recent(ctx)
    seen = set()
    for em, rec in ((recent.users if recent is not None else {}) or {}).items():
        if identity.is_service_account(em) and (project is None or project in (rec.get("by_project") or {})):
            seen.add(em)
    for em, (projects, _last) in _last_known(ctx).items():
        if projects and (project is None or project in projects):
            seen.add(em)
    snap = (protection.load_for_run if getattr(ctx, "simulation", False) else protection.load)(ctx)
    return sorted(em for em in seen if not snap.reason(em))


def telemetry_readable(ctx) -> bool:
    return _readable(_recent(ctx))


def require(ctx, emails, *, what: str, future: bool = False, project: str | None = None) -> None:
    """Raises 409 unless the request carries the confirmation. In a preview the question is recorded instead."""
    emails = sorted(set(emails))
    if confirmed(ctx):
        return
    details = dict(describe(ctx, emails, project=project), applies_to_future_service_accounts=bool(future))
    if getattr(ctx, "simulation", False):
        ctx.confirmation = dict(details, required=True, what=what)
        return
    names = ", ".join(emails[:3]) + (" and %d more" % (len(emails) - 3) if len(emails) > 3 else "")
    raise ApiError("service_account_confirmation_required",
                   "%s. An application that uses a blocked service account stops working%s.%s Nothing was saved. Repeat "
                   "the request with \"%s\": true in the JSON body (or ?%s=true as a query parameter for DELETE "
                   "requests) to confirm."
                   % (what, (": " + names) if names else "",
                      " Service accounts that appear later are affected too." if future else "", FIELD, FIELD),
                   details=details)


def confirm_record(services, caller_id: str) -> dict:
    return {"services": [s for s in config.VALID_SERVICES if s in set(services)],
            "at": iso_z(dt.datetime.now(dt.timezone.utc)), "by": caller_id}
