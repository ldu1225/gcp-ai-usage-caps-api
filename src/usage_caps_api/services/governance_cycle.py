"""Scheduled governance cycle run after every spend-cap enforcement cycle (Cloud Run Enforcer Job / API).

Steps (each isolated; one failure never stops the others):
  0. Google Group membership sync (hourly, Cloud Identity API).
  1. Per-user model rules safety net (detect disallowed model use / exceeded per-model limits -> block + notify).
  2. Quota request status refresh (pending -> approved / partially_approved / denied) + webhooks.
  3. Rate-limit headroom thresholds (hourly) -> `rate_limit.threshold_reached` webhooks.
  4. WTU pool monitor: persist pool reset clocks, `wtu.pool_*` threshold / forecast / reset webhooks.
  5. Model access intent reconcile (hourly): re-expands patterns such as `<family>-*` when new models appear in the live catalog.
"""

from __future__ import annotations

import datetime as dt
import logging

from ..httpkit import now_iso
from ..timeutil import parse_rfc3339

LOG = logging.getLogger("usage_caps_api.governance_cycle")

STATE_DOC = "governance_cycle"
RECONCILE_INTERVAL = dt.timedelta(hours=1)
READINESS_CHECK_INTERVAL = dt.timedelta(hours=24)


def _step(name: str, fn) -> dict:
    try:
        out = fn()
        if isinstance(out, dict):
            keep = {k: v for k, v in out.items() if k in ("evaluated", "blocked", "deferred", "checked", "changed",
                                                          "notified", "applied", "skipped", "telemetry_ok", "dry_run",
                                                          "failed", "result", "period")}
            if "violations" in out:
                keep["violations"] = len(out["violations"])
            if "failed" not in keep and isinstance(out.get("results"), list):
                failed_n = sum(1 for r in out["results"] if isinstance(r, dict) and r.get("status") == "failed")
                if failed_n:
                    keep["failed"] = failed_n
            return dict(keep, ok=True)
        return {"ok": True}
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("governance step %s failed: %s", name, type(err).__name__)
        return {"ok": False, "error": getattr(err, "code", None) or getattr(err, "kind", None) or type(err).__name__}


def run(ctx, *, dry_run: bool = False, trigger: str = "scheduler") -> dict:
    from . import groups, model_access, quotas, spend_caps, user_model_rules, wtu
    out = {"model_rules": _step("model_rules", lambda: user_model_rules.evaluate_all(ctx, dry_run=dry_run,
                                                                                     trigger=trigger))}
    if not spend_caps.billing_budget_mode(ctx.config):
        out["project_caps"] = _step("project_caps", lambda: spend_caps.enforce_project_caps(
            ctx, dry_run=dry_run, trigger=trigger, use_job_if_configured=False,
        ))
    if dry_run:
        return out
    # After every policy of this run was written: record whether all of them follow `block_batch_prediction`.
    from . import enforcers
    out["batch_permission"] = _step("batch_permission", lambda: enforcers.verify_batch_setting(ctx) or {"skipped": True})
    out["group_sync"] = _step("group_sync", lambda: groups.sync_all(ctx))
    out["quota_requests"] = _step("quota_requests", lambda: quotas.refresh_pending(ctx))
    out["rate_limit_thresholds"] = _step("rate_limit_thresholds", lambda: quotas.check_thresholds(ctx))
    out["wtu_monitor"] = _step("wtu_monitor", lambda: wtu.monitor(ctx))
    if spend_caps.billing_budget_mode(ctx.config):
        out["project_caps"] = _step("project_caps", lambda: notify_enforced_project_caps(ctx))
    out["model_lifecycle"] = _step("model_lifecycle", lambda: notify_model_lifecycle(ctx))
    out["readiness_check"] = _step("readiness_check", lambda: notify_readiness_daily(ctx))
    doc, _ = ctx.store.load(STATE_DOC)
    last = parse_rfc3339(doc.get("last_reconcile")) if doc.get("last_reconcile") else None
    now = dt.datetime.now(dt.timezone.utc)
    if last is None or now - last >= RECONCILE_INTERVAL:
        rec_res = _step("model_access_reconcile", lambda: model_access.reconcile(ctx))
        out["model_access_reconcile"] = rec_res
        if rec_res.get("ok") and not rec_res.get("failed"):
            def mark(d):
                d["last_reconcile"] = now_iso()
                return d
            ctx.store.mutate(STATE_DOC, mark)
    return out


def notify_enforced_project_caps(ctx) -> dict:
    """`project_cap.enforced` once per project per billing period while Google Cloud reports the spend cap as ENFORCED."""
    from . import caps as caps_svc, spend_caps, webhooks
    if not spend_caps.enabled(ctx.config):
        return {"skipped": "spend_caps_disabled"}
    live = spend_caps.read_live_caps(ctx)
    if not live.get("ok"):
        return {"skipped": "unreadable"}
    policy = caps_svc.effective_policy(ctx)
    period, start_utc, _ = spend_caps.current_period(ctx, policy)
    start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    hits = 0
    for project, item in (live.get("items") or {}).items():
        if item.get("output_state") == spend_caps.ENFORCED:
            if webhooks.notify_once(ctx, "project_cap|%s|%s|%s" % (project, period, start_iso),
                                    "project_cap.enforced", {
                                        "project_id": project,
                                        "mode": "cloud_billing",
                                        "period": period,
                                        "amount": item.get("amount"),
                                        "currency": item.get("currency"),
                                        "enforcement_status": "enforced",
                                        "budget": item.get("budget"),
                                    }):
                hits += 1
    return {"notified": hits}


def notify_readiness_daily(ctx, *, now: dt.datetime | None = None) -> dict:
    """Runs a lightweight daily readiness check when at least one webhook subscribes to `readiness.degraded`."""
    from . import readiness, webhooks
    if not webhooks.has_subscribers(ctx, ("readiness.degraded",)):
        return {"skipped": "no_subscribers"}
    now = now or dt.datetime.now(dt.timezone.utc)
    doc, _ = ctx.store.load(STATE_DOC)
    last = parse_rfc3339(doc.get("last_readiness_check")) if doc.get("last_readiness_check") else None
    if last is not None and now - last < READINESS_CHECK_INTERVAL:
        return {"skipped": "recent"}
    report = readiness.get_readiness(ctx.child(params={"refresh": "true"}))
    notified = 0
    overall = report.get("overall") if isinstance(report, dict) else None
    if overall in ("blocked", "ready_with_warnings"):
        if webhooks.notify_once(ctx, "%s|%s" % (overall, now.strftime("%Y-%m-%d")), "readiness.degraded", {
            "overall": overall,
            "summary": report.get("summary"),
            "generated_at": report.get("generated_at"),
            "trigger": "governance_cycle",
        }):
            notified = 1

    def mark_r(d):
        d["last_readiness_check"] = now_iso()
        return d

    ctx.store.mutate(STATE_DOC, mark_r)
    return {"checked": 1, "notified": notified}


LIFECYCLE_NOTICE_DAYS = 90
LIFECYCLE_PAST_GRACE_DAYS = 30


def notify_model_lifecycle(ctx) -> dict:
    """`model.lifecycle_notice` once per model/date when a model has a deprecation or shutdown date within
    [-30, +90] days (dates come from Model Garden discovery or `models.lifecycle_overrides`)."""
    from . import model_registry, webhooks
    from ..timeutil import parse_date
    catalog = model_registry.load_catalog(ctx, allow_discovery=False)
    today = dt.datetime.now(dt.timezone.utc).date()
    hits = 0
    for mid, entry in catalog.items():
        for field in ("deprecation_date", "shutdown_date"):
            raw = entry.get(field)
            if not raw:
                continue
            try:
                when = parse_date(str(raw), field)
            except Exception:  # pylint: disable=broad-except
                continue
            days = (when - today).days
            if -LIFECYCLE_PAST_GRACE_DAYS <= days <= LIFECYCLE_NOTICE_DAYS:
                if webhooks.notify_once(ctx, "%s|%s|%s" % (mid, field, raw), "model.lifecycle_notice", {
                        "model": mid, "publisher": entry.get("publisher"), "event": field, "date": str(raw),
                        "days_remaining": days, "replacement": entry.get("replacement")}):
                    hits += 1
    return {"notified": hits}
