"""Headless HTTP Application: /v1 routing, M2M auth & scope checks, rate limiting, and OpenAPI serving."""

from __future__ import annotations

import json
import logging
import os
import re
import signal
import sys
import threading

from . import __version__, auth, config, gcp as gcp_mod, identity, timeutil
from .cache import TTLCache
from .gcp import Gcp
from .httpkit import (ApiError, BOOL_FALSE_VALUES, BOOL_SPELLINGS, BOOL_TRUE_VALUES, BaseHandler,
                      MAX_PATH_SEGMENT_LEN, RawResponse, Router, Server, now_iso, parse_bool_param,
                      parse_json_object, parse_query)
from .schema import SchemaRegistry
from .services import (audit, base as svc_base, cap_requests, caps, chargeback, enforcers, groups, limits,
                       model_access, model_registry, operations, policy_preview, pricing_sync, protection, quotas,
                       readiness, rollback, sa_exposure, scope as scope_svc, spend_caps, surface_models, usage,
                       usage_events, usage_facts, user_model_rules, user_quota, vertex_logging, webhooks, wtu)
from .store import StoreConflict, StoreError, make_doc_store

OPENAPI_PLACEHOLDER_SERVER = "https://your-api-service.run.app"
_SERVER_URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~\-/]*)?")
# WS3-03: boolean query parameters accept only these spellings; anything else ('maybe', 'abc') is a 400 instead of
# being read as false (a typo used to look like "no data").
BOOL_QUERY_PARAMS = (
    "fresh", "used", "multi_project", "near_limit", "refresh", "dry_run", "include_helpers",
    "dryRun", "all", "include_usage", "include_members", "reconcile", "confirm_service_account_impact",
)
_BOOL_SPELLINGS = BOOL_SPELLINGS


def validate_bool_params(params: dict) -> None:
    for name in BOOL_QUERY_PARAMS:
        raw = params.get(name)
        if raw is None:
            continue
        text = str(raw).strip().lower()
        if text not in _BOOL_SPELLINGS:
            raise ApiError("bad_request", "Parameter '%s' must be true or false." % name)
        if text in BOOL_TRUE_VALUES:
            params[name] = "true"
        elif text in BOOL_FALSE_VALUES:
            params[name] = "false"


LOG = logging.getLogger("usage_caps_api.app")

# Features a client may rely on. Clients decide from this list, never from the version: 1.8.x ignores unknown fields.
CAPABILITIES = ("service_account_caps", "policy_preview", "protected_service_accounts", "rule_actions",
                "rule_metered_services", "service_caps", "group_service_account_action", "project_cap_service_accounts",
                "policy_revision", "block_batch_prediction", "unmetered_requests", "rollback_check",
                "group_resolution", "user_warning_thresholds", "cap_requests", "usage_source",
                "blocking_layers", "usage_months", "user_caps_batch", "webhook_dlq", "wif_subject_query")

MAX_BATCH_USER_ITEMS = 100
_BATCH_ACTIONS = frozenset((
    "put_cap", "delete_cap", "block", "unblock", "block_with_rule", "allow_with_rule", "clear_rule",
))
_SUBJECT_PLACEHOLDERS = frozenset(("by-subject", "_"))

ROUTER = Router()


def _configure_logging():
    level = getattr(logging, (os.environ.get("LOG_LEVEL") or "INFO").upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )


# ---------------------------------------------------------------------------
# System & Admin Key handlers
# ---------------------------------------------------------------------------

def _health(ctx) -> dict:
    base = {
        "status": "ok",
        "service": "gcp-ai-usage-caps-api",
        "version": __version__,
        "timestamp": now_iso(),
    }
    if ctx.caller is not None:
        if parse_bool_param(ctx.params, "fresh"):
            scope_svc.invalidate_discovery(ctx)
            if hasattr(ctx.store, "clear_cache"):
                ctx.store.clear_cache(caps.POLICY_DOC)
                ctx.store.clear_cache(caps.USER_CAPS_DOC)
            ctx.invalidate_tz_cache()
        pol = caps.effective_policy(ctx)
        doc, _ = ctx.store.load(caps.USER_CAPS_DOC)
        hub_cfg = ctx.config.get("hub") or {}
        runtime_sa = (hub_cfg.get("runtime_service_account") or "").strip() or (
            "ai-usage-caps-api@%s.iam.gserviceaccount.com" % ctx.project if ctx.project else ""
        )
        enforcer_sa = (hub_cfg.get("enforcer_service_account") or "").strip() or (
            "ai-usage-caps-enforcer@%s.iam.gserviceaccount.com" % ctx.project if ctx.project else ""
        )
        base.update({
            "workspace_configured": config.workspace_configured(ctx.config),
            "workspace_timezone": ctx.tz_name,
            "scan_all_projects": bool(ctx.ws.get("scan_all_projects", True)),
            "managed_projects": list(ctx.all_projects),
            "hub_project": ctx.project or None,
            "hub_region": (hub_cfg.get("region") or "").strip() or None,
            "service_name": (hub_cfg.get("service_name") or "").strip() or None,
            "org_id": (hub_cfg.get("org_id") or "").strip() or None,
            "runtime_service_account": runtime_sa or None,
            "enforcer_service_account": enforcer_sa or None,
            "audit_project": ctx.central_audit_project or ctx.project or None,
            "audit_dataset": ctx.audit_dataset or None,
            "usage_source": (ctx.config.get("caps") or {}).get("usage_source") or "auto",
            "storage": {"backend": ctx.store.kind, "durable": ctx.store.durable},
            "enforcement": {
                "mode": pol.get("enforcement_mode"),
                "backend": pol.get("enforcement_backend"),
                "deny_policy_id": pol.get("deny_policy_id"),
                "deny_attachment": (ctx.config.get("caps") or {}).get("deny_attachment") or "projects",
                "last_run": doc.get("last_run"),
            },
            "spend_caps_enabled": spend_caps.enabled(ctx.config),
            "capabilities": list(CAPABILITIES),
            "service_account_subjects": identity.service_account_subjects(),
            "service_account_caps": caps.service_account_caps(pol),
            "enforcer": protection.enforcer_status(ctx),
            "batch_prediction_block": enforcers.batch_state(ctx),
        })
    return base


def _admin_list_keys(ctx) -> dict:
    keys = auth.list_api_keys(ctx.store)
    return {"object": "list", "data": keys, "total": len(keys)}


def _admin_create_key(ctx) -> dict:
    body = ctx.body or {}
    created = auth.create_api_key(
        ctx.store,
        name=body.get("name"),
        scopes=body.get("scopes"),
        created_by=ctx.caller.id,
        expires_at=body.get("expires_at"),
    )
    audit.write_audit(ctx, "api_key.created", target=created["id"],
                      details={"name": created["name"], "scopes": created["scopes"]})
    return created


def _admin_revoke_key(ctx) -> dict:
    key_id = ctx.path_params.get("key_id") or ""
    revoked = auth.revoke_api_key(ctx.store, key_id, revoked_by=ctx.caller.id)
    audit.write_audit(ctx, "api_key.revoked", target=key_id)
    return revoked


def _augment_readiness_cost_limit(ctx, report: dict) -> dict:
    """Surfaces any recent BigQuery bytesBilledLimitExceeded event as a readiness warning naming
    BIGQUERY_MAX_BYTES_BILLED so operators immediately know which env var to raise."""
    if not isinstance(report, dict):
        return report
    ev = usage.active_bq_cost_limit(ctx)
    if not ev:
        return report
    existing = list(report.get("cross_project") or [])
    if any(isinstance(c, dict) and c.get("id") == "bigquery.max_bytes_billed" for c in existing):
        return report
    from .services.readiness_core import check as _rcheck
    limit_bytes = int(ev.get("max_bytes") or ctx.max_bytes or 0)
    limit_gb = round(limit_bytes / 1_000_000_000.0, 2) if limit_bytes > 0 else 0.0
    suggest_bytes = max(limit_bytes * 2, 100_000_000_000) if limit_bytes > 0 else 100_000_000_000
    src_label = str(ev.get("source") or "bigquery")
    ev_rt = str(ev.get("runtime") or "unknown")
    detail = (
        "BigQuery usage query for %s (runtime=%s) exceeded maximum_bytes_billed (%d bytes / %.2f GB) at %s. "
        "Existing blocks are held and no healthy users are newly blocked while telemetry is degraded. "
        "Raise BIGQUERY_MAX_BYTES_BILLED (or bigquery.max_bytes_billed in config) on both the API service and "
        "Enforcer Job, and verify BigQuery table partitioning."
        % (src_label, ev_rt, limit_bytes, limit_gb, ev.get("at_iso") or "recent")
    )
    hub_cfg = ctx.config.get("hub") or {}
    svc_name = ctx.ws.get("service_name") or hub_cfg.get("service_name") or "gcp-ai-usage-caps-api"
    region = ctx.ws.get("region") or hub_cfg.get("region") or "us-central1"
    raw_job = str((ctx.config.get("caps") or {}).get("enforcement_job") or "").strip()
    job_name = raw_job.rsplit("/jobs/", 1)[-1] if "/jobs/" in raw_job else (svc_name + "-enforcer")
    svc_cmd = (
        "gcloud run services update %s --region %s --project %s "
        "--update-env-vars BIGQUERY_MAX_BYTES_BILLED=%d"
        % (svc_name, region, ctx.project, suggest_bytes)
    )
    job_cmd = (
        "gcloud run jobs update %s --region %s --project %s "
        "--update-env-vars BIGQUERY_MAX_BYTES_BILLED=%d"
        % (job_name, region, ctx.project, suggest_bytes)
    )
    chk = _rcheck(
        "bigquery.max_bytes_billed",
        "bigquery",
        "warn",
        "BigQuery 스캔 바이트 상한 초과 (BIGQUERY_MAX_BYTES_BILLED)",
        "BigQuery maximum_bytes_billed limit exceeded (BIGQUERY_MAX_BYTES_BILLED)",
        detail,
        impact=["usage", "enforcement"],
        commands=[svc_cmd, job_cmd],
        data={
            "env_var": "BIGQUERY_MAX_BYTES_BILLED",
            "config_key": "bigquery.max_bytes_billed",
            "max_bytes_billed": limit_bytes,
            "suggested_max_bytes_billed": suggest_bytes,
            "runtime": ev_rt,
            "source": src_label,
            "at": ev.get("at_iso"),
        },
    )
    chk["remediation"]["summary"] = (
        "Raise BIGQUERY_MAX_BYTES_BILLED (or bigquery.max_bytes_billed) on both the API service and Enforcer Job."
    )
    out = dict(report)
    out["cross_project"] = existing + [chk]
    out["summary"] = readiness.summarize(out)
    out["overall"] = readiness.overall_of(out["summary"])
    out["remediation_script"] = readiness.remediation_script(out)
    return out


def _notify_readiness(ctx, report: dict) -> dict:
    """Emits `readiness.degraded` (once per overall state per day) when the environment is not fully ready."""
    if isinstance(report, dict) and report.get("overall") in ("blocked", "ready_with_warnings") and \
            not report.get("cached"):
        payload: dict = {
            "overall": report["overall"], "summary": report.get("summary"), "generated_at": report.get("generated_at"),
        }
        for chk in (report.get("cross_project") or ()):
            if isinstance(chk, dict) and chk.get("id") == "bigquery.max_bytes_billed":
                payload["check_id"] = "bigquery.max_bytes_billed"
                payload["env_var"] = "BIGQUERY_MAX_BYTES_BILLED"
                payload["remediation"] = (chk.get("remediation") or {}).get("summary")
                break
        webhooks.notify_once(ctx, "%s|%s" % (report["overall"], now_iso()[:10]), "readiness.degraded", payload)
    return report


def _readiness_get(ctx) -> dict:
    return _notify_readiness(ctx, _augment_readiness_cost_limit(ctx, readiness.get_readiness(ctx)))


def _readiness_run(ctx) -> dict:
    return _notify_readiness(ctx, _augment_readiness_cost_limit(ctx, readiness.run_readiness_handler(ctx)))


def _project_capabilities(ctx) -> dict:
    project = (ctx.path_params.get("project_id") or "").strip().lower()
    if project not in ctx.all_projects:
        raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % project)
    return readiness.capabilities(ctx, project)


def _webhooks_dlq_list(ctx) -> dict:
    """GET /v1/admin/webhooks/dlq"""
    handler = getattr(webhooks, "handle_list_dead_letters", None)
    if callable(handler):
        return handler(ctx)
    fn = getattr(webhooks, "list_dead_letters", None)
    if callable(fn):
        raw_limit = (ctx.params.get("limit") or "").strip()
        limit = 100
        if raw_limit:
            try:
                limit = max(1, min(500, int(raw_limit)))
            except ValueError:
                raise ApiError("bad_request", "Parameter 'limit' must be an integer between 1 and 500.")
        return fn(ctx.store, limit=limit,
                  webhook_id=(ctx.params.get("webhook_id") or "").strip() or None,
                  event=(ctx.params.get("event") or "").strip() or None)
    raise ApiError("unavailable", "Webhook dead-letter queue is not available.")


def _webhooks_dlq_replay(ctx) -> dict:
    """POST /v1/admin/webhooks/dlq/replay"""
    handler = getattr(webhooks, "handle_replay_dead_letters", None)
    if callable(handler):
        return handler(ctx)
    fn = getattr(webhooks, "replay_dead_letters", None)
    if callable(fn):
        body = ctx.body or {}
        ids = body.get("ids")
        if ids is not None and (not isinstance(ids, list) or not all(isinstance(x, str) for x in ids)):
            raise ApiError("bad_request", "Field 'ids' must be a list of delivery IDs.")
        raw_limit = body.get("limit", 50)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit < 1 or raw_limit > 500:
            raise ApiError("bad_request", "Field 'limit' must be an integer between 1 and 500.")
        res = fn(ctx.store, ids=ids, limit=raw_limit,
                 webhook_id=(str(body.get("webhook_id") or "").strip() or None),
                 sender=getattr(ctx.app, "webhook_sender", None))
        audit.write_audit(ctx, "webhook.dlq_replayed", target="webhooks_dlq",
                          details={"attempted": res.get("attempted", 0), "delivered": res.get("delivered", 0),
                                   "failed": res.get("failed", 0)})
        return res
    raise ApiError("unavailable", "Webhook dead-letter queue replay is not available.")


def _resolve_subject_fallback(path_params: dict, params: dict, body: dict, method: str) -> dict:
    """Allows per-user `{email}` routes to accept `/by-subject?subject=<WIF>` (or body `subject`) so
    enterprise proxies/WAFs that reject encoded `%2F` in URL path segments work reliably (L4-10)."""
    if "email" not in path_params:
        return path_params
    raw_path = path_params.get("email") or ""
    q_subj = (params.get("subject") or "").strip()
    b_subj = ""
    if method in ("POST", "PUT", "PATCH", "DELETE") and isinstance(body, dict) and "subject" in body:
        raw_b = body.get("subject")
        if raw_b is not None and not isinstance(raw_b, str):
            raise ApiError("bad_request", "Field 'subject' must be a string.")
        b_subj = (raw_b or "").strip()
    if raw_path in _SUBJECT_PLACEHOLDERS:
        if q_subj and b_subj and q_subj != b_subj:
            raise ApiError("bad_request", "Query parameter 'subject' and body field 'subject' must match.")
        chosen = q_subj or b_subj
        if not chosen:
            raise ApiError("bad_request",
                           "Query parameter 'subject' (or body field 'subject') is required when using '%s'."
                           % raw_path)
        if len(chosen) > MAX_PATH_SEGMENT_LEN:
            raise ApiError("bad_request", "Subject identifier exceeds maximum length (%d)." % MAX_PATH_SEGMENT_LEN)
        return dict(path_params, email=chosen)
    if q_subj and b_subj:
        p_q = identity.cleanup_key(q_subj)
        p_b = identity.cleanup_key(b_subj)
        if q_subj != b_subj and (not p_q or p_q != p_b):
            raise ApiError("bad_request", "Query parameter 'subject' and body field 'subject' must match.")
    resolved = raw_path
    p_path = identity.cleanup_key(raw_path)
    for cand, label in ((q_subj, "Query parameter 'subject'"), (b_subj, "Body field 'subject'")):
        if not cand:
            continue
        p_c = identity.cleanup_key(cand)
        if cand != raw_path and (not p_path or p_path != p_c):
            raise ApiError("bad_request", "%s conflicts with path parameter 'email'." % label)
        if identity.workforce_has_mixed_case(cand) and not identity.workforce_has_mixed_case(resolved):
            resolved = cand
    if resolved != raw_path:
        return dict(path_params, email=resolved)
    return path_params


def _parse_if_match(raw: str | None) -> tuple[bool, set[str]]:
    """Parses an HTTP `If-Match` header into `(is_wildcard, normalized_etags)`."""
    text = str(raw or "").strip()
    if not text:
        return False, set()
    if text == "*":
        return True, set()
    tags: set[str] = set()
    for part in text.split(","):
        tok = part.strip()
        if not tok:
            continue
        if tok == "*":
            return True, set()
        if tok.startswith(("W/", "w/")):
            tok = tok[2:].strip()
        if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
            tok = tok[1:-1]
        if tok:
            tags.add(tok)
    return False, tags


def _add_response_header(ctx, name: str, value: str) -> None:
    hdrs = getattr(ctx, "_response_headers", None)
    if hdrs is None:
        hdrs = []
        setattr(ctx, "_response_headers", hdrs)
    hdrs.append((name, value))


def _get_caps_policy(ctx) -> dict:
    res = caps.get_policy(ctx)
    rev = res.get("policy_revision")
    if isinstance(rev, str) and rev:
        _add_response_header(ctx, "ETag", '"%s"' % rev)
    return res


def _update_caps_policy(ctx) -> dict:
    raw_im = (getattr(ctx, "headers", None) or {}).get("if-match")
    used_if_match = bool(raw_im is not None and str(raw_im).strip() != "")
    call_ctx = ctx
    if used_if_match:
        is_wild, tags = _parse_if_match(raw_im)
        if not is_wild:
            cur_rev = caps.policy_revision(ctx, fresh=True)
            if cur_rev not in tags:
                raise ApiError(
                    "precondition_failed",
                    "Policy ETag mismatch in If-Match header (current revision '%s'). Read GET /v1/caps/policy again."
                    % cur_rev,
                    status=412,
                )
            if isinstance(ctx.body, dict) and "if_policy_revision" not in ctx.body:
                call_ctx = ctx.child(body=dict(ctx.body, if_policy_revision=cur_rev))
    try:
        res = caps.update_policy(call_ctx)
    except ApiError as err:
        if used_if_match and err.code == "policy_revision_mismatch":
            raise ApiError("precondition_failed", err.message, status=412) from err
        raise
    rev = res.get("policy_revision")
    if isinstance(rev, str) and rev:
        _add_response_header(ctx, "ETag", '"%s"' % rev)
    return res


def _batch_sa_trial(sim) -> None:
    if isinstance(sim.body, dict) and sim.body.get("dry_run") is True:
        return
    _caps_users_batch(sim)


@sa_exposure.asks_first(_batch_sa_trial, freeze=False)
def _caps_users_batch(ctx) -> dict:
    """POST /v1/caps/users/batch: atomic single-CAS, single-rate-token batch mutation for up to 100 users (L1-04)."""
    is_sim = bool(getattr(ctx, "simulation", False))
    body = ctx.body or {}
    raw_items = body.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise ApiError("bad_request", "Field 'items' must be a non-empty list of 1 to %d user actions." % MAX_BATCH_USER_ITEMS)
    if len(raw_items) > MAX_BATCH_USER_ITEMS:
        raise ApiError("bad_request", "Field 'items' accepts at most %d items per batch request." % MAX_BATCH_USER_ITEMS)
    dry_run = body.get("dry_run", False)
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dry_run' must be a boolean.")
    reconcile = body.get("reconcile", True)
    if not isinstance(reconcile, bool):
        raise ApiError("bad_request", "Field 'reconcile' must be a boolean.")
    confirm_sa = body.get("confirm_service_account_impact", False)
    if not isinstance(confirm_sa, bool):
        raise ApiError("bad_request", "Field 'confirm_service_account_impact' must be a boolean.")
    if confirm_sa and not parse_bool_param(ctx.params, "confirm_service_account_impact"):
        ctx = ctx.child(params=dict(ctx.params, confirm_service_account_impact="true"))

    caller = getattr(ctx, "caller", None)
    policy = caps.effective_policy(ctx)
    managed = list(ctx.all_projects)
    def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
    prot_obj = protection.load_for_run(ctx) if is_sim else protection.load(ctx)
    now_iso_val = now_iso()

    prepared: list[dict] = []
    results: list[dict | None] = [None] * len(raw_items)
    sa_direct_blocks: list[str] = []

    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            results[idx] = {"index": idx, "email": "", "action": "", "status": "failed",
                            "code": "bad_request", "message": "Each item must be a JSON object."}
            continue
        raw_email_v = item.get("email") if item.get("email") is not None else item.get("subject")
        if raw_email_v is not None and not isinstance(raw_email_v, str):
            results[idx] = {"index": idx, "email": "", "action": "", "status": "failed",
                            "code": "bad_request", "message": "Field 'email' must be a string."}
            continue
        raw_email = str(raw_email_v or "").strip()
        raw_action_v = item.get("action")
        if raw_action_v is not None and not isinstance(raw_action_v, str):
            results[idx] = {"index": idx, "email": raw_email, "action": "", "status": "failed",
                            "code": "bad_request", "message": "Field 'action' must be a string."}
            continue
        action = str(raw_action_v or ("put_cap" if "type" in item else "")).strip().lower()
        if action not in _BATCH_ACTIONS:
            results[idx] = {"index": idx, "email": raw_email, "action": action, "status": "failed",
                            "code": "bad_request",
                            "message": "Field 'action' must be one of: %s." % ", ".join(sorted(_BATCH_ACTIONS))}
            continue
        rtype = str(item.get("type") or "limit").strip().lower() if action == "put_cap" else (
            "block" if action == "block_with_rule" else ("allow" if action == "allow_with_rule" else ""))
        if action == "put_cap" and rtype not in ("limit", "allow", "block"):
            results[idx] = {"index": idx, "email": raw_email, "action": action, "status": "failed",
                            "code": "bad_request", "message": "Field 'type' must be 'limit', 'allow', or 'block'."}
            continue

        # Enforce exact per-operation scopes upfront (before mutating any state).
        needs_caps_w = action in ("put_cap", "delete_cap", "block_with_rule", "allow_with_rule", "clear_rule")
        needs_users_w = action in ("block", "unblock", "block_with_rule", "allow_with_rule", "clear_rule") or (
            action == "put_cap" and rtype in ("block", "allow")
        )
        if caller is not None:
            if needs_caps_w and not caller.has_scope("caps:write"):
                raise ApiError("insufficient_scope", "Action '%s' requires scope 'caps:write'." % action, status=403)
            if needs_users_w and not caller.has_scope("users:write"):
                raise ApiError("insufficient_scope", "Action '%s' requires scope 'users:write'." % action, status=403)

        removing_only = action in ("delete_cap", "unblock", "clear_rule")
        if removing_only:
            email = identity.cleanup_key(raw_email)
        else:
            prot_reason = identity.builtin_protection(raw_email) or prot_obj.reason(raw_email)
            if prot_reason:
                results[idx] = {"index": idx, "email": raw_email, "action": action, "status": "failed",
                                "code": "protected_principal",
                                "message": "Service account '%s' is protected (%s) and cannot be limited or blocked."
                                % (raw_email, prot_reason)}
                continue
            email = identity.person_key(raw_email)
        if not email:
            results[idx] = {"index": idx, "email": raw_email, "action": action, "status": "failed",
                            "code": "bad_request",
                            "message": "Field 'email' must be a valid email or workforce principal."}
            continue

        raw_wif = None
        if identity.is_workforce_key(email):
            uri = identity.principal_uri(raw_email)
            if uri and identity.workforce_has_mixed_case(uri) and identity.cleanup_key(uri) == email:
                raw_wif = uri

        try:
            until = item.get("until")
            if until is not None and until != "":
                if not isinstance(until, str) or timeutil.parse_rfc3339(until) is None:
                    raise ApiError("bad_request", "Field 'until' must be an RFC3339 timestamp.")
            else:
                until = None
            note = caps.text_field(item, "note", "reason")
            reason = caps.text_field(item, "reason", "note")
            entry: dict = {
                "index": idx, "email": email, "raw_wif": raw_wif, "action": action, "type": rtype,
                "until": until, "note": note, "reason": reason,
            }
            if action in ("put_cap", "block_with_rule", "allow_with_rule"):
                rule: dict = {
                    "email": email, "type": rtype, "until": until, "note": note,
                    "updated_at": now_iso_val, "updated_by": caller.id if caller else "system",
                }
                if rtype == "limit":
                    if item.get("projects") is not None:
                        caps._validate_projects(ctx, item.get("projects"))  # pylint: disable=protected-access
                    rule.update(caps.validate_limit_fields(ctx, item))
                elif rtype == "block":
                    rule["services"] = caps._validate_services(item.get("services"), default=def_svcs)  # pylint: disable=protected-access
                    rule["projects"] = caps._validate_projects(ctx, item.get("projects"))  # pylint: disable=protected-access
                if limits.uses_new_fields(rule):
                    protection.require_enforcer(ctx, "This rule uses per-rule actions or services")
                if identity.is_service_account(email):
                    if rule["type"] == "block":
                        rule["settled"] = True
                    elif rule["type"] == "limit" and rule.get("on_limit") is None:
                        rule["on_limit"] = "notify"
                    if limits.can_block(rule):
                        if rule["type"] == "limit":
                            rule["metered_services"] = list(
                                rule.get("metered_services") or policy.get("metered_surfaces") or config.VALID_SERVICES
                            )
                            if rule.get("services") is None:
                                rule["services"] = list(
                                    rule["metered_services"] if limits.uses_own_metering(rule, policy) else def_svcs
                                )
                entry["rule"] = rule
            if action in ("block", "block_with_rule"):
                svcs = caps._validate_services(item.get("services"), default=def_svcs)  # pylint: disable=protected-access
                projs = caps._validate_projects(ctx, item.get("projects"))  # pylint: disable=protected-access
                entry["block"] = {
                    "email": email, "services": svcs, "projects": projs, "until": until,
                    "reason": reason, "source": "manual", "updated_at": now_iso_val,
                    "updated_by": caller.id if caller else "system",
                }
                if identity.is_service_account(email) and email not in sa_direct_blocks:
                    sa_direct_blocks.append(email)
            if action in ("unblock", "allow_with_rule", "clear_rule"):
                entry["target_services"] = (
                    caps._validate_services(item.get("services"), allow_empty=True)  # pylint: disable=protected-access
                    if ("services" in item and action == "unblock") else None
                )
                entry["target_projects"] = (
                    caps._validate_projects(ctx, item.get("projects"))  # pylint: disable=protected-access
                    if (item.get("projects") is not None and action == "unblock") else None
                )
            prepared.append(entry)
        except ApiError as err:
            results[idx] = {"index": idx, "email": email, "action": action, "status": "failed",
                            "code": err.code, "message": err.message}

    if sa_direct_blocks and not dry_run and not is_sim:
        from .services import sa_impact
        sa_impact.require(ctx, sorted(set(sa_direct_blocks)),
                          what="This batch blocks %d service account(s) now" % len(set(sa_direct_blocks)))

    held_legacy_by_email: dict[str, list[str]] = {}
    if prepared and not dry_run and not is_sim and identity.service_account_subjects():
        # Hold pre-1.9 legacy rules for unblocked service accounts BEFORE freezing remaining legacy rules (G2C-08).
        stored_pre, _ = ctx.store.load(caps.USER_CAPS_DOC, fresh=True)
        pre_blocks = caps.dict_field(stored_pre, "blocks", doc_name=caps.USER_CAPS_DOC)
        pre_susps = caps.dict_field(stored_pre, "suspensions", doc_name=caps.USER_CAPS_DOC)
        for entry in prepared:
            if entry["action"] == "unblock" and identity.is_service_account(entry["email"]):
                em_u = entry["email"]
                if em_u in pre_blocks or em_u in pre_susps:
                    held = caps.hold_legacy_rules(ctx, [em_u], projects=entry.get("target_projects"))
                    if held:
                        held_legacy_by_email[em_u] = held
        caps.freeze_service_account_rules(ctx)

    def _apply_to_doc(doc: dict, meta: dict) -> dict:
        meta.clear()
        meta.update(
            outcomes={}, need_direct=False, need_relax=False, force_unblocks=[],
            group_restores={}, extra_projects=set(), affected_people=[], events=[],
            unblock_remaining={},
        )
        rules = dict(caps.dict_field(doc, "rules", doc_name=caps.USER_CAPS_DOC))
        blocks = dict(caps.dict_field(doc, "blocks", doc_name=caps.USER_CAPS_DOC))
        susps = dict(caps.dict_field(doc, "suspensions", doc_name=caps.USER_CAPS_DOC))
        now_ev = caps.utcnow()

        def _keep_wif(em_key: str, prev_rec, raw_wif_val: str | None) -> str | None:
            prev_raw = prev_rec.get("raw_principal") if isinstance(prev_rec, dict) else None
            return raw_wif_val or (prev_raw if identity.is_workforce_key(prev_raw) else None) or identity.principal_uri(em_key)

        def _clear_pending_lifts(em_key: str) -> None:
            if em_key in meta["force_unblocks"]:
                meta["force_unblocks"].remove(em_key)
            meta["group_restores"].pop(em_key, None)

        def _apply_unblock_on(em: str, target_projects, target_services, reason_txt: str, *,
                              trigger_lbl: str = "batch", prev_rule_override=None):
            if target_services is not None and len(target_services) == 0:
                return False, {"services": [], "projects": None, "any": False}
            existing_blk = blocks.get(em)
            existing_rule = prev_rule_override if prev_rule_override is not None else rules.get(em)
            dec_rule = limits.decode_rule(existing_rule) if isinstance(existing_rule, dict) else None
            is_rule_block = isinstance(dec_rule, dict) and dec_rule.get("type") == "block"
            had = bool(existing_blk or em in susps or is_rule_block)
            for rec_p in (existing_blk, susps.get(em), dec_rule if is_rule_block else None):
                if isinstance(rec_p, dict) and isinstance(rec_p.get("projects"), list):
                    meta["extra_projects"].update(p.strip().lower() for p in rec_p["projects"] if isinstance(p, str) and p.strip())
            rem_info = {"services": [], "projects": None, "any": False}
            if target_projects is not None or target_services is not None:
                if existing_blk is not None:
                    narrowed = caps._narrow_record(existing_blk, target_projects, target_services, managed, def_svcs)  # pylint: disable=protected-access
                    if narrowed is None:
                        blocks.pop(em, None)
                    else:
                        blocks[em] = dict(narrowed, updated_at=now_iso_val, updated_by=caller.id if caller else "system")
                if em in susps:
                    narrowed = caps._narrow_record(susps[em], target_projects, target_services, managed, def_svcs, as_holds_on_service=True)  # pylint: disable=protected-access
                    if narrowed is None:
                        susps.pop(em, None)
                    else:
                        susps[em] = dict(narrowed, updated_at=now_iso_val, updated_by=caller.id if caller else "system")
                if is_rule_block and prev_rule_override is None:
                    narrowed = caps._narrow_record(dec_rule, target_projects, target_services, managed, def_svcs)  # pylint: disable=protected-access
                    if narrowed is None:
                        rules.pop(em, None)
                    else:
                        rules[em] = limits.encode_rule(dict(narrowed, updated_at=now_iso_val, updated_by=caller.id if caller else "system"))
                rem_recs = [r for r in (
                    blocks.get(em),
                    rules.get(em) if isinstance(rules.get(em), dict) and (limits.decode_rule(rules.get(em)) or {}).get("type") == "block" else None,
                    susps.get(em),
                ) if isinstance(r, dict)]
                if rem_recs:
                    rem_svcs_all: set[str] = set()
                    rem_projs_all: set[str] = set()
                    any_global = False
                    for r in rem_recs:
                        rem_svcs_all |= caps._record_services_set(r, def_svcs)  # pylint: disable=protected-access
                        if r.get("projects") is None:
                            any_global = True
                        else:
                            rem_projs_all.update(r.get("projects") or ())
                    rem_info = {
                        "services": [s for s in config.VALID_SERVICES if s in rem_svcs_all],
                        "projects": None if any_global else sorted(rem_projs_all),
                        "any": True,
                    }
                    if rem_info["projects"]:
                        meta["extra_projects"].update(rem_info["projects"])
                if target_projects is not None and target_services is None:
                    caps._prune_applied_denies_in_doc(doc, restore_projects={em: target_projects})  # pylint: disable=protected-access
                else:
                    caps._prune_applied_denies_in_doc(  # pylint: disable=protected-access
                        doc,
                        restore_projects={em: target_projects} if target_projects is not None else None,
                        people=(em,) if target_projects is None else (),
                        target_services=target_services,
                    )
                if target_projects:
                    meta["extra_projects"].update(target_projects)
            else:
                blocks.pop(em, None)
                if is_rule_block and prev_rule_override is None:
                    rules.pop(em, None)
                susps.pop(em, None)
                caps._prune_applied_denies_in_doc(doc, people=(em,))  # pylint: disable=protected-access
                if em not in meta["force_unblocks"]:
                    meta["force_unblocks"].append(em)
            meta["need_direct"] = True
            if had:
                meta["events"].append(("user.unblocked", {
                    "email": em, "principal_type": identity.principal_type(em),
                    "unblocked_services": list(target_services) if target_services is not None else list(config.VALID_SERVICES),
                    "unblocked_projects": target_projects or "all",
                    "remaining_services": rem_info["services"],
                    "remaining_projects": rem_info["projects"],
                    "reason": reason_txt or "batch_unblock",
                    "trigger": trigger_lbl,
                    "actor": caller.id if caller else "system",
                }))
            return had, rem_info

        batch_emails = {e["email"] for e in prepared}

        for entry in prepared:
            idx = entry["index"]
            em = entry["email"]
            act = entry["action"]
            raw_wif_val = entry["raw_wif"]
            migrated_legacy: str | None = None
            if identity.is_workforce_key(em):
                leg_cand = identity.workforce_legacy_key(em)
                if leg_cand and leg_cand not in batch_emails:
                    has_explicit_leg = any(
                        isinstance(sec.get(leg_cand), dict)
                        and bool(sec[leg_cand].get("raw_principal"))
                        and identity.cleanup_key(sec[leg_cand].get("raw_principal")) == em
                        for sec in (rules, blocks, susps)
                    )
                    has_unhinted_leg = (not has_explicit_leg) and any(
                        leg_cand in sec for sec in (rules, blocks, susps)
                    )
                    if has_explicit_leg:
                        doc["rules"] = rules
                        doc["blocks"] = blocks
                        doc["suspensions"] = susps
                        migrated_legacy = caps.migrate_legacy_workforce_in_doc(doc, em)
                        rules = dict(caps.dict_field(doc, "rules", doc_name=caps.USER_CAPS_DOC))
                        blocks = dict(caps.dict_field(doc, "blocks", doc_name=caps.USER_CAPS_DOC))
                        susps = dict(caps.dict_field(doc, "suspensions", doc_name=caps.USER_CAPS_DOC))
                        if migrated_legacy and act in ("unblock", "allow_with_rule", "clear_rule", "delete_cap"):
                            caps._prune_applied_denies_in_doc(doc, people=(migrated_legacy,))  # pylint: disable=protected-access
                            if migrated_legacy not in meta["force_unblocks"]:
                                meta["force_unblocks"].append(migrated_legacy)
                    elif has_unhinted_leg:
                        ctx.warn(
                            "user_caps",
                            "legacy_lowercase_wif_untouched",
                            "Existing lowercased Workforce Identity record '%s' has no raw_principal pointing to "
                            "'%s' and was left untouched so a distinct lowercase user is never modified." % (leg_cand, em),
                        )
            cur_raw_rule = rules.get(em)
            cur_dec_rule = limits.decode_rule(cur_raw_rule) if isinstance(cur_raw_rule, dict) else None
            prev_type = (cur_dec_rule or {}).get("type")

            if act == "put_cap":
                if prev_type in ("block", "allow") or entry["type"] in ("block", "allow"):
                    caps._require_override_scope(ctx, "Modifying a type='block'/'allow' user override")  # pylint: disable=protected-access
                elif caller is not None and not caller.has_scope("users:write") and (
                        not isinstance(cur_dec_rule, dict) or caps._rule_expired(cur_dec_rule, now_ev)):  # pylint: disable=protected-access
                    eff_r, _, _, _, _ = groups.resolve_effective_rule(
                        ctx, em, caps._state_from_doc(doc), policy, now=now_ev  # pylint: disable=protected-access
                    )
                    if isinstance(eff_r, dict) and eff_r.get("type") == "block" and str(eff_r.get("source") or "").startswith("group:"):
                        caps._require_override_scope(ctx, "Overriding an active group type='block' rule")  # pylint: disable=protected-access
                rule = dict(entry["rule"])
                encoded = limits.encode_rule(rule)
                if identity.is_workforce_key(em):
                    keep_raw = _keep_wif(em, cur_raw_rule, raw_wif_val)
                    if keep_raw:
                        encoded = dict(encoded, raw_principal=keep_raw)
                rules[em] = encoded
                if rule["type"] == "block":
                    _clear_pending_lifts(em)
                if rule["type"] == "allow":
                    caps._prune_applied_denies_in_doc(doc, people=(em,))  # pylint: disable=protected-access
                elif prev_type == "block":
                    if rule["type"] != "block":
                        caps._prune_applied_denies_in_doc(doc, people=(em,))  # pylint: disable=protected-access
                    else:
                        caps._prune_narrowed_block_in_doc(doc, em, cur_dec_rule, rule)  # pylint: disable=protected-access
                if rule["type"] in ("block", "allow") or prev_type in ("block", "allow"):
                    meta["need_direct"] = True
                    if prev_type == "block" and rule["type"] != "block":
                        meta["group_restores"][em] = []
                    meta["extra_projects"].update(caps._record_projects_of(cur_dec_rule, rule))  # pylint: disable=protected-access
                if rule["type"] != "block":
                    meta["need_relax"] = True
                if rule["type"] == "block" and not caps._rule_expired(rule, now_ev):  # pylint: disable=protected-access
                    meta["events"].append(("user.blocked", {
                        "email": em, "principal_type": identity.principal_type(em),
                        "services": list(rule.get("services") or []), "projects": rule.get("projects") or "all",
                        "reason": rule.get("note") or "", "until": rule.get("until"),
                        "trigger": "batch", "actor": caller.id if caller else "system",
                    }))
                elif prev_type == "block" and rule["type"] != "block" and not caps._rule_expired(cur_dec_rule, now_ev):  # pylint: disable=protected-access
                    meta["events"].append(("user.unblocked", {
                        "email": em, "principal_type": identity.principal_type(em),
                        "unblocked_services": list((cur_dec_rule or {}).get("services") or config.VALID_SERVICES),
                        "unblocked_projects": (cur_dec_rule or {}).get("projects") or "all",
                        "reason": rule.get("note") or "batch_cap_updated",
                        "trigger": "batch", "actor": caller.id if caller else "system",
                    }))
                meta["outcomes"][idx] = {"index": idx, "email": em, "action": act, "status": "applied", "message": "Cap saved."}
            elif act == "delete_cap":
                if em not in rules:
                    meta["outcomes"][idx] = {"index": idx, "email": em, "action": act, "status": "skipped",
                                             "message": "No individual cap rule found."}
                    continue
                if prev_type in ("block", "allow"):
                    caps._require_override_scope(ctx, "Deleting a type='%s' user override" % prev_type)  # pylint: disable=protected-access
                rules.pop(em, None)
                if prev_type == "block":
                    caps._prune_applied_denies_in_doc(doc, people=(em,))  # pylint: disable=protected-access
                    meta["group_restores"][em] = []
                if prev_type in ("block", "allow"):
                    meta["need_direct"] = True
                    meta["extra_projects"].update(caps._record_projects_of(cur_dec_rule))  # pylint: disable=protected-access
                meta["need_relax"] = True
                if prev_type == "block" and not caps._rule_expired(cur_dec_rule, now_ev):  # pylint: disable=protected-access
                    meta["events"].append(("user.unblocked", {
                        "email": em, "principal_type": identity.principal_type(em),
                        "unblocked_services": list((cur_dec_rule or {}).get("services") or config.VALID_SERVICES),
                        "unblocked_projects": (cur_dec_rule or {}).get("projects") or "all",
                        "reason": "batch_cap_deleted", "trigger": "batch", "actor": caller.id if caller else "system",
                    }))
                meta["outcomes"][idx] = {"index": idx, "email": em, "action": act, "status": "applied", "message": "Cap deleted."}
            elif act == "block":
                prev_blk = blocks.get(em)
                new_blk = dict(entry["block"])
                if identity.is_workforce_key(em):
                    keep_raw = _keep_wif(em, prev_blk, raw_wif_val)
                    if keep_raw:
                        new_blk["raw_principal"] = keep_raw
                blocks[em] = new_blk
                _clear_pending_lifts(em)
                if isinstance(prev_blk, dict):
                    caps._prune_narrowed_block_in_doc(doc, em, prev_blk, new_blk)  # pylint: disable=protected-access
                meta["need_direct"] = True
                meta["extra_projects"].update(caps._record_projects_of(prev_blk, new_blk))  # pylint: disable=protected-access
                meta["events"].append(("user.blocked", {
                    "email": em, "principal_type": identity.principal_type(em),
                    "services": list(new_blk["services"]), "projects": new_blk.get("projects") or "all",
                    "reason": new_blk.get("reason") or "", "until": new_blk.get("until"),
                    "trigger": "batch", "actor": caller.id if caller else "system",
                }))
                meta["outcomes"][idx] = {"index": idx, "email": em, "action": act, "status": "applied", "message": "Blocked."}
            elif act == "unblock":
                noop_empty = entry["target_services"] is not None and len(entry["target_services"]) == 0
                had, rem_info = _apply_unblock_on(em, entry["target_projects"], entry["target_services"], entry["reason"])
                meta["unblock_remaining"][idx] = {"email": em, "had": had, "rem": rem_info, "noop_empty": noop_empty}
                meta["outcomes"][idx] = {
                    "index": idx, "email": em, "action": act,
                    "status": "skipped" if noop_empty else "applied",
                    "had_block": had,
                    "remaining_status": "blocked" if rem_info["any"] else "active",
                    "blocked_services": rem_info["services"],
                    "blocked_projects": rem_info["projects"] if rem_info["any"] else None,
                    "message": ("No services specified." if noop_empty else
                                ("Partially unblocked; remaining blocks still active." if rem_info["any"]
                                 else ("Unblocked." if had else "No active block found."))),
                }
            elif act == "block_with_rule":
                rule = dict(entry["rule"])
                encoded = limits.encode_rule(rule)
                if identity.is_workforce_key(em):
                    keep_raw = _keep_wif(em, cur_raw_rule, raw_wif_val)
                    if keep_raw:
                        encoded = dict(encoded, raw_principal=keep_raw)
                rules[em] = encoded
                prev_blk = blocks.get(em)
                new_blk = dict(entry["block"])
                if identity.is_workforce_key(em):
                    keep_raw_b = _keep_wif(em, prev_blk, raw_wif_val)
                    if keep_raw_b:
                        new_blk["raw_principal"] = keep_raw_b
                blocks[em] = new_blk
                _clear_pending_lifts(em)
                if isinstance(prev_blk, dict):
                    caps._prune_narrowed_block_in_doc(doc, em, prev_blk, new_blk)  # pylint: disable=protected-access
                meta["need_direct"] = True
                meta["extra_projects"].update(caps._record_projects_of(cur_dec_rule, rule, prev_blk, new_blk))  # pylint: disable=protected-access
                meta["events"].append(("user.blocked", {
                    "email": em, "principal_type": identity.principal_type(em),
                    "services": list(new_blk["services"]), "projects": new_blk.get("projects") or "all",
                    "reason": new_blk.get("reason") or "", "until": new_blk.get("until"),
                    "trigger": "batch", "actor": caller.id if caller else "system",
                }))
                meta["outcomes"][idx] = {"index": idx, "email": em, "action": act, "status": "applied", "message": "Blocked."}
            elif act == "allow_with_rule":
                # Capture/unblock previous block rule BEFORE replacing `rules[em]` so webhooks and extra_projects stay exact (G2C-15).
                _apply_unblock_on(em, None, None, entry["reason"], prev_rule_override=cur_raw_rule)
                rule = dict(entry["rule"])
                encoded = limits.encode_rule(rule)
                if identity.is_workforce_key(em):
                    keep_raw = _keep_wif(em, cur_raw_rule, raw_wif_val)
                    if keep_raw:
                        encoded = dict(encoded, raw_principal=keep_raw)
                rules[em] = encoded
                meta["need_relax"] = True
                meta["outcomes"][idx] = {"index": idx, "email": em, "action": act, "status": "applied", "message": "Allowed."}
            elif act == "clear_rule":
                existed_rule = em in rules
                # Run `_apply_unblock_on` BEFORE popping `rules[em]` so type='block' rules emit user.unblocked & preserve extra_projects (G2C-15).
                had_blk, _ = _apply_unblock_on(em, None, None, entry["reason"])
                rules.pop(em, None)
                meta["need_relax"] = True
                meta["outcomes"][idx] = {"index": idx, "email": em, "action": act,
                                         "status": "applied" if (existed_rule or had_blk) else "skipped",
                                         "message": "User rule removed." if (existed_rule or had_blk) else "No active rule or block found."}
            if em not in meta["affected_people"]:
                meta["affected_people"].append(em)

        doc["rules"] = rules
        doc["blocks"] = blocks
        doc["suspensions"] = susps
        return doc

    meta: dict = {}
    enforcement = None
    if prepared:
        if dry_run:
            cur_doc, _ = ctx.store.load(caps.USER_CAPS_DOC)
            _apply_to_doc(json.loads(json.dumps(cur_doc, default=str)), meta)
        elif is_sim:
            ctx.store.mutate(caps.USER_CAPS_DOC, lambda d: _apply_to_doc(d, meta))
        else:
            with caps._WRITE_LOCK:  # pylint: disable=protected-access
                doc = ctx.store.mutate(caps.USER_CAPS_DOC, lambda d: _apply_to_doc(d, meta))
                if reconcile and meta.get("need_direct") and meta.get("affected_people"):
                    enforcement = caps._safe_direct_change(  # pylint: disable=protected-access
                        ctx, policy, doc,
                        force_unblock=meta["force_unblocks"] or None,
                        group_restores=meta["group_restores"] or None,
                        extra_projects=meta["extra_projects"] or None,
                        affected_people=tuple(meta["affected_people"]),
                    )
            caps._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
            if reconcile and meta.get("need_relax"):
                relax = caps._reconcile_after_relax(ctx, trigger="caps.users.batch")  # pylint: disable=protected-access
                if relax is not None:
                    enforcement = relax if enforcement is None else dict(enforcement, restore_cycle=relax)

    # Enrich unblock outcomes with remaining group-block state and held legacy SA rules (G2C-16 / G2C-08).
    if meta.get("unblock_remaining") and not is_sim:
        expanded = caps._load_user_caps_state(ctx, policy=policy)  # pylint: disable=protected-access
        for u_idx, info in meta["unblock_remaining"].items():
            out_row = meta["outcomes"].get(u_idx)
            if not isinstance(out_row, dict):
                continue
            em_u = info["email"]
            group_left: list[str] = []
            for gsrc in (expanded["blocks"].get(em_u), expanded["rules"].get(em_u)):
                if isinstance(gsrc, dict) and (gsrc is expanded["blocks"].get(em_u) or gsrc.get("type") == "block"):
                    for g in limits.source_groups(gsrc.get("source")):
                        if g not in group_left:
                            group_left.append(g)
            out_row["remaining_group_blocks"] = group_left
            if em_u in held_legacy_by_email:
                out_row["rules_waiting_for_confirmation"] = held_legacy_by_email[em_u]
            if group_left:
                out_row["remaining_status"] = "blocked"
                out_row["message"] = (
                    "Still blocked by group policy %s. Add the user to POST /v1/groups/{group_id}/exclusions, "
                    "remove the user from the group, or unblock the group." % ", ".join(group_left)
                )

    for idx, outcome in (meta.get("outcomes") or {}).items():
        results[idx] = outcome
    final_results = [r for r in results if r is not None]
    applied_n = sum(1 for r in final_results if r["status"] == "applied")
    skipped_n = sum(1 for r in final_results if r["status"] == "skipped")
    failed_n = sum(1 for r in final_results if r["status"] == "failed")

    if not dry_run and not is_sim and applied_n > 0:
        entry_by_idx = {e["index"]: e for e in prepared}
        audit_items = []
        affected_emails: list[str] = []
        for r in final_results:
            e = entry_by_idx.get(r["index"])
            rec_a: dict = {"email": r["email"], "action": r["action"], "status": r["status"]}
            if e is not None:
                if e.get("type"):
                    rec_a["type"] = e["type"]
                if isinstance(e.get("block"), dict):
                    rec_a["services"] = list(e["block"].get("services") or [])
                    rec_a["projects"] = e["block"].get("projects")
                elif isinstance(e.get("rule"), dict) and e["rule"].get("type") == "block":
                    rec_a["services"] = list(e["rule"].get("services") or [])
                    rec_a["projects"] = e["rule"].get("projects")
                elif e["action"] == "unblock":
                    if e.get("target_services") is not None:
                        rec_a["services"] = list(e["target_services"])
                    if e.get("target_projects") is not None:
                        rec_a["projects"] = list(e["target_projects"])
                if e.get("reason") or e.get("note"):
                    rec_a["reason"] = e.get("reason") or e.get("note")
            audit_items.append(rec_a)
            if r["status"] == "applied" and r["email"] and r["email"] not in affected_emails:
                affected_emails.append(r["email"])
        if len(affected_emails) == 1:
            audit_target = affected_emails[0]
        elif affected_emails:
            head = ",".join(affected_emails[:3])
            suffix = " (+%d more)" % (len(affected_emails) - 3) if len(affected_emails) > 3 else ""
            audit_target = (head + suffix)[:200]
        else:
            audit_target = "%d users" % len(final_results)
        audit.write_audit(ctx, "caps.users.batch_updated", target=audit_target,
                          details={"total": len(final_results), "applied": applied_n, "skipped": skipped_n,
                                   "failed": failed_n, "reconcile": reconcile, "emails": affected_emails,
                                   "items": audit_items})
        ev_batch = []
        unresolvable = set((enforcement or {}).get("unresolvable_principals") or ())
        for ev_type, ev_payload in (meta.get("events") or ()):
            if ev_type == "user.blocked":
                if not caps._enforcement_ok_for_block(policy, enforcement) or ev_payload.get("email") in unresolvable:  # pylint: disable=protected-access
                    continue
            elif ev_type == "user.unblocked":
                if not caps._enforcement_ok_for_lift(policy, enforcement):  # pylint: disable=protected-access
                    continue
            ev_batch.append((ev_type, dict(
                ev_payload,
                enforcement_applied=bool((enforcement or {}).get("applied")),
                enforcement_mode=(enforcement or {}).get("mode") or "direct",
            )))
        if ev_batch:
            webhooks.dispatch_events_batch(ctx, ev_batch)

    return {
        "object": "user_cap_batch",
        "total": len(final_results),
        "applied": applied_n,
        "skipped": skipped_n,
        "failed": failed_n,
        "dry_run": dry_run,
        "results": final_results,
        "enforcement": enforcement,
    }


# ---------------------------------------------------------------------------
# Route table (/v1/...)
# ---------------------------------------------------------------------------

ROUTER.route("GET", "/v1/health", public=True, optional_auth=True, rate="general")(_health)
ROUTER.route("GET", "/v1/usage/users", scope="usage:read", range=True, rate="general")(usage.list_user_usage)
ROUTER.route("GET", "/v1/usage/users/{email}", scope="usage:read", range=True, rate="general")(usage.get_user_usage)
ROUTER.route("GET", "/v1/billing/users", scope="usage:read", rate="general")(chargeback.billing_users_report)
ROUTER.route("GET", "/v1/usage/months", scope="usage:read", rate="general")(usage_facts.list_months)
ROUTER.route("GET", "/v1/usage/facts", scope="usage:read", rate="general")(usage_facts.list_facts)
ROUTER.route("GET", "/v1/usage/exports", scope="usage:read", rate="general")(usage_facts.list_exports)
ROUTER.route("GET", "/v1/usage/exports/{export_id}/download", scope="usage:read",
             rate="general")(usage_facts.download_export)

ROUTER.route("GET", "/v1/caps/policy", scope="caps:read", rate="general")(_get_caps_policy)
ROUTER.route("PUT", "/v1/caps/policy", scope="caps:write", rate="write")(_update_caps_policy)
ROUTER.route("POST", "/v1/caps/policy/preview", scope=("caps:read", "caps:write"),
             rate="preview")(policy_preview.preview_handler)
ROUTER.route("GET", "/v1/caps/rollback-check", scope="caps:read", rate="enforce")(rollback.rollback_check)
ROUTER.route("GET", "/v1/caps/protected-service-accounts", scope="caps:read",
             rate="general")(protection.list_protected)
ROUTER.route("PUT", "/v1/caps/protected-service-accounts/{email}", scope="caps:write",
             rate="write")(protection.put_protected)
ROUTER.route("DELETE", "/v1/caps/protected-service-accounts/{email}", scope="caps:write",
             rate="write")(protection.delete_protected)
ROUTER.route("GET", "/v1/caps/users", scope="caps:read", rate="general")(caps.list_user_caps)
ROUTER.route("POST", "/v1/caps/users/batch", scope=("caps:write", "users:write"), rate="write")(_caps_users_batch)
ROUTER.route("GET", "/v1/caps/users/{email}", scope="caps:read", rate="general")(caps.get_user_cap)
ROUTER.route("PUT", "/v1/caps/users/{email}", scope="caps:write", rate="write")(caps.put_user_cap)
ROUTER.route("DELETE", "/v1/caps/users/{email}", scope="caps:write", rate="write")(caps.delete_user_cap)
ROUTER.route("POST", "/v1/caps/enforce", scope="caps:write", rate="enforce")(caps.enforce_handler)

# -- Cap increase requests (REQ-6.F2) ------------------------------------------
ROUTER.route("POST", "/v1/cap-requests", scope=("users:write", "caps:write"),
             rate="write")(cap_requests.create_request)
ROUTER.route("GET", "/v1/cap-requests", scope="caps:read", rate="general")(cap_requests.list_requests)
ROUTER.route("GET", "/v1/cap-requests/{request_id}", scope="caps:read", rate="general")(cap_requests.get_request)
ROUTER.route("POST", "/v1/cap-requests/{request_id}/approve", scope="caps:write",
             rate="write")(cap_requests.approve_request)
ROUTER.route("POST", "/v1/cap-requests/{request_id}/reject", scope="caps:write",
             rate="write")(cap_requests.reject_request)
ROUTER.route("POST", "/v1/cap-requests/{request_id}/cancel", scope=("users:write", "caps:write"),
             rate="write")(cap_requests.cancel_request)

ROUTER.route("POST", "/v1/users/{email}/block", scope="users:write", rate="write")(caps.block_user)
ROUTER.route("POST", "/v1/users/{email}/unblock", scope="users:write", rate="write")(caps.unblock_user)
ROUTER.route("GET", "/v1/users/{email}/projects", scope="usage:read", range=True,
             rate="general")(usage.get_user_projects)
ROUTER.route("GET", "/v1/users/{email}/quota-status", scope=("usage:read", "caps:read"),
             rate="general")(user_quota.quota_status_handler)

# -- Gemini Enterprise / Antigravity WTU pools (Cloud Monitoring) -------------------
ROUTER.route("GET", "/v1/wtu/pools", scope=("quotas:read", "caps:read"), rate="general")(wtu.list_pools_handler)
ROUTER.route("GET", "/v1/wtu/pools/{project_id}", scope=("quotas:read", "caps:read"),
             rate="general")(wtu.get_pool_handler)
ROUTER.route("POST", "/v1/wtu/check", scope=("caps:write", "admin"), rate="enforce")(wtu.monitor_handler)

# -- Groups (first-class policy subjects, same capabilities as users) ---------
ROUTER.route("GET", "/v1/groups", scope=("caps:read", "users:write"), rate="general")(groups.list_groups)
ROUTER.route("POST", "/v1/groups", scope="users:write", rate="write")(groups.create_group)
ROUTER.route("GET", "/v1/groups/discover", scope=("caps:read", "users:write"), rate="general")(groups.discover_cloud_identity_groups)
ROUTER.route("GET", "/v1/groups/{group_id}", scope=("caps:read", "users:write"), rate="general")(groups.get_group)
ROUTER.route("PATCH", "/v1/groups/{group_id}", scope="users:write", rate="write")(groups.patch_group)
ROUTER.route("DELETE", "/v1/groups/{group_id}", scope="users:write", rate="write")(groups.delete_group)
ROUTER.route("POST", "/v1/groups/{group_id}/members", scope="users:write", rate="write")(groups.update_members)
ROUTER.route("POST", "/v1/groups/{group_id}/exclusions", scope="users:write", rate="write")(groups.update_exclusions)
ROUTER.route("POST", "/v1/groups/{group_id}/sync", scope="users:write", rate="enforce")(groups.sync_group)
ROUTER.route("POST", "/v1/groups/{group_id}/block", scope="users:write", rate="write")(groups.block_group)
ROUTER.route("POST", "/v1/groups/{group_id}/unblock", scope="users:write", rate="write")(groups.unblock_group)
ROUTER.route("GET", "/v1/groups/{group_id}/model-rules", scope="models:read", rate="general")(groups.get_group_model_rule)
ROUTER.route("PUT", "/v1/groups/{group_id}/model-rules", scope="models:write", rate="write")(groups.put_group_model_rule)
ROUTER.route("DELETE", "/v1/groups/{group_id}/model-rules", scope="models:write",
             rate="write")(groups.delete_group_model_rule)
ROUTER.route("GET", "/v1/caps/groups", scope="caps:read", rate="general")(groups.list_group_caps)
ROUTER.route("GET", "/v1/caps/groups/{group_id}", scope="caps:read", rate="general")(groups.get_group_cap)
ROUTER.route("PUT", "/v1/caps/groups/{group_id}", scope="caps:write", rate="write")(groups.put_group_cap)
ROUTER.route("DELETE", "/v1/caps/groups/{group_id}", scope="caps:write", rate="write")(groups.delete_group_cap)
ROUTER.route("GET", "/v1/usage/groups", scope="usage:read", range=True, rate="general")(groups.list_group_usage)
ROUTER.route("GET", "/v1/usage/groups/{group_id}", scope="usage:read", range=True, rate="general")(groups.get_group_usage)
ROUTER.route("GET", "/v1/users/{email}/groups", scope=("usage:read", "caps:read"), rate="general")(groups.get_user_groups)

ROUTER.route("GET", "/v1/caps/projects", scope="caps:read", rate="general")(spend_caps.list_project_caps)
ROUTER.route("PUT", "/v1/caps/projects/{project_id}", scope="caps:write", rate="write")(spend_caps.put_project_cap)
ROUTER.route("DELETE", "/v1/caps/projects/{project_id}", scope="caps:write", rate="write")(spend_caps.delete_project_cap)
ROUTER.route("POST", "/v1/caps/projects/{project_id}/lift", scope="caps:write", rate="write")(spend_caps.lift_project_cap)

ROUTER.route("GET", "/v1/audit-logs", scope=("caps:read", "admin"), rate="general")(audit.list_audit_logs)

ROUTER.route("POST", "/v1/internal/usage-event", scope=(auth.INTERNAL_SCOPE, "admin"), rate="usage_event")(usage_events.handle_usage_event)
ROUTER.route("POST", "/v1/internal/pricing/sync", scope=(auth.INTERNAL_SCOPE, "admin"), rate="enforce")(pricing_sync.sync_pricing)
ROUTER.route("GET", "/v1/pricing", scope=("usage:read", "models:read"), rate="general")(pricing_sync.get_pricing)
ROUTER.route("GET", "/v1/projects/{project_id}/vertex-logging", scope=("usage:read", "admin"),
             rate="general")(vertex_logging.get_handler)
ROUTER.route("POST", "/v1/projects/{project_id}/vertex-logging/enable", scope="admin",
             rate="write")(vertex_logging.enable_handler)
ROUTER.route("POST", "/v1/vertex-logging/enable", scope="admin",
             rate="enforce")(vertex_logging.bulk_enable_handler)

ROUTER.route("GET", "/v1/admin/api-keys", scope="admin", rate="general")(_admin_list_keys)
ROUTER.route("POST", "/v1/admin/api-keys", scope="admin", rate="write")(_admin_create_key)
ROUTER.route("DELETE", "/v1/admin/api-keys/{key_id}", scope="admin", rate="write")(_admin_revoke_key)

ROUTER.route("GET", "/v1/admin/webhooks", scope="admin", rate="general")(webhooks.list_webhooks)
ROUTER.route("POST", "/v1/admin/webhooks", scope="admin", rate="write")(webhooks.create_webhook)
ROUTER.route("GET", "/v1/admin/webhooks/dlq", scope="admin", rate="general")(_webhooks_dlq_list)
ROUTER.route("POST", "/v1/admin/webhooks/dlq/replay", scope="admin", rate="write")(_webhooks_dlq_replay)
ROUTER.route("PATCH", "/v1/admin/webhooks/{webhook_id}", scope="admin", rate="write")(webhooks.update_webhook)
ROUTER.route("DELETE", "/v1/admin/webhooks/{webhook_id}", scope="admin", rate="write")(webhooks.delete_webhook)
ROUTER.route("POST", "/v1/admin/webhooks/{webhook_id}/test", scope="admin", rate="write")(webhooks.test_webhook)

# -- Models: catalog, usage, access decision ---------------------------------
ROUTER.route("GET", "/v1/models", scope="models:read", rate="general")(model_registry.list_models)
ROUTER.route("POST", "/v1/models/sync", scope="models:write", rate="enforce")(model_registry.sync_models)
ROUTER.route("GET", "/v1/models/{model_id}", scope="models:read", rate="general")(model_registry.get_model)
ROUTER.route("GET", "/v1/models/{model_id}/access", scope="models:read", rate="general")(model_registry.get_model_access)
ROUTER.route("GET", "/v1/usage/models", scope=("usage:read", "models:read"), range=True,
             rate="general")(model_registry.usage_by_model)

# -- Model access policies (Gemini Platform, Org Policy vertexai.allowedModels) -----
ROUTER.route("GET", "/v1/model-access", scope="models:read", rate="general")(model_access.list_policies)
ROUTER.route("POST", "/v1/model-access/bulk-apply", scope="models:write", rate="enforce")(model_access.bulk_apply)
ROUTER.route("POST", "/v1/model-access/reconcile", scope="models:write", rate="enforce")(model_access.reconcile_handler)
ROUTER.route("GET", "/v1/model-access/{scope_type}/{scope_id}", scope="models:read", rate="general")(model_access.get_policy)
ROUTER.route("PUT", "/v1/model-access/{scope_type}/{scope_id}", scope="models:write", rate="write")(model_access.put_policy)
ROUTER.route("DELETE", "/v1/model-access/{scope_type}/{scope_id}", scope="models:write",
             rate="write")(model_access.delete_policy)
ROUTER.route("POST", "/v1/model-access/{scope_type}/{scope_id}/preview", scope="models:read",
             rate="enforce")(model_access.preview_policy)
ROUTER.route("POST", "/v1/model-access/{scope_type}/{scope_id}/models/{model_id}/allow", scope="models:write",
             rate="write")(model_access.allow_model)
ROUTER.route("POST", "/v1/model-access/{scope_type}/{scope_id}/models/{model_id}/restrict", scope="models:write",
             rate="write")(model_access.restrict_model)

# -- Surface model controls ----------------------------------------------------
ROUTER.route("GET", "/v1/gemini-enterprise/apps", scope="models:read", rate="general")(surface_models.list_apps_handler)
ROUTER.route("POST", "/v1/gemini-enterprise/apps/bulk-models", scope="models:write",
             rate="enforce")(surface_models.bulk_patch_app_models)
ROUTER.route("GET", "/v1/gemini-enterprise/apps/{app_id}/models", scope="models:read",
             rate="general")(surface_models.get_app_models)
ROUTER.route("PATCH", "/v1/gemini-enterprise/apps/{app_id}/models", scope="models:write",
             rate="write")(surface_models.patch_app_models)
ROUTER.route("GET", "/v1/antigravity/models", scope="models:read", rate="general")(surface_models.agy_models_handler)
ROUTER.route("PUT", "/v1/antigravity/models", scope="models:write", rate="write")(surface_models.agy_models_write_handler)

# -- Per-user model rules & violations -----------------------------------------
ROUTER.route("GET", "/v1/model-rules", scope="models:read", rate="general")(user_model_rules.list_user_rules)
ROUTER.route("GET", "/v1/model-rules/default", scope="models:read", rate="general")(user_model_rules.get_default_rule)
ROUTER.route("PUT", "/v1/model-rules/default", scope="models:write", rate="write")(user_model_rules.put_default_rule)
ROUTER.route("DELETE", "/v1/model-rules/default", scope="models:write",
             rate="write")(user_model_rules.delete_default_rule)
ROUTER.route("POST", "/v1/model-rules/evaluate", scope="models:write", rate="enforce")(user_model_rules.evaluate_handler)
ROUTER.route("GET", "/v1/model-violations", scope="models:read", rate="general")(user_model_rules.list_violations)
ROUTER.route("GET", "/v1/users/{email}/model-rules", scope="models:read", rate="general")(user_model_rules.get_user_rule)
ROUTER.route("PUT", "/v1/users/{email}/model-rules", scope="models:write", rate="write")(user_model_rules.put_user_rule)
ROUTER.route("DELETE", "/v1/users/{email}/model-rules", scope="models:write",
             rate="write")(user_model_rules.delete_user_rule)

# -- Rate limits & quotas -----------------------------------------------------
ROUTER.route("GET", "/v1/rate-limits", scope="quotas:read", rate="general")(quotas.list_all_limits)
ROUTER.route("GET", "/v1/rate-limits/users/{email}", scope="quotas:read",
             rate="general")(user_model_rules.get_user_rate_limits)
ROUTER.route("PUT", "/v1/rate-limits/users/{email}", scope="quotas:write",
             rate="write")(user_model_rules.put_user_rate_limits)
ROUTER.route("DELETE", "/v1/rate-limits/users/{email}", scope="quotas:write",
             rate="write")(user_model_rules.delete_user_rate_limits)
ROUTER.route("GET", "/v1/projects/{project_id}/rate-limits", scope="quotas:read", rate="general")(quotas.list_project_limits)
ROUTER.route("GET", "/v1/projects/{project_id}/rate-limits/{limit_id}", scope="quotas:read",
             rate="general")(quotas.get_project_limit)
ROUTER.route("PATCH", "/v1/projects/{project_id}/rate-limits/{limit_id}", scope="quotas:write",
             rate="write")(quotas.patch_project_limit)
ROUTER.route("GET", "/v1/quota-requests", scope="quotas:read", rate="general")(quotas.list_requests)
ROUTER.route("POST", "/v1/quota-requests", scope="quotas:write", rate="write")(quotas.create_request)
ROUTER.route("GET", "/v1/quota-requests/{request_id}", scope="quotas:read", rate="general")(quotas.get_request)
ROUTER.route("POST", "/v1/quota-requests/{request_id}/cancel", scope="quotas:write", rate="write")(quotas.cancel_request)

# -- Environment readiness (preflight) ------------------------------------------
ROUTER.route("GET", "/v1/admin/readiness", scope="admin", rate="general")(_readiness_get)
ROUTER.route("POST", "/v1/admin/readiness/run", scope="admin", rate="enforce")(_readiness_run)
ROUTER.route("GET", "/v1/projects/{project_id}/capabilities", scope=("models:read", "quotas:read", "caps:read"),
             rate="general")(_project_capabilities)

# -- Operations ---------------------------------------------------------------
ROUTER.route("GET", "/v1/operations", scope=("models:read", "quotas:read", "caps:read"),
             rate="general")(operations.list_operations)
ROUTER.route("GET", "/v1/operations/{operation_id}", scope=("models:read", "quotas:read", "caps:read"),
             rate="general")(operations.get_operation)


# ---------------------------------------------------------------------------
# App container & HTTP Handler
# ---------------------------------------------------------------------------

class App:
    def __init__(self, *, environ=None, cfg=None, gcp=None, store=None, verifier=None, webhook_sender=None):
        self.environ = os.environ if environ is None else environ
        self.config = cfg if cfg is not None else config.load_config(self.environ)
        hub_cfg = self.config.get("hub") or {}
        identity.configure(service_account_subjects=bool(hub_cfg.get("service_account_subjects")),
                           protected=(hub_cfg.get("runtime_service_account"), hub_cfg.get("enforcer_service_account"),
                                      auth.runtime_service_account(self.environ)),
                           uid_hash_key=self.environ.get("UID_HASH_KEY"))
        self.gcp = gcp if gcp is not None else Gcp(
            environ=self.environ, kms_key=str(hub_cfg.get("kms_key") or "").strip(),
        )
        self.registry = SchemaRegistry(self.gcp)
        self.cache = TTLCache(1024)
        self.store = store if store is not None else make_doc_store(self.config, self.gcp, self.environ)
        self.authenticator = auth.Authenticator(self.store, self.config, verifier=verifier, environ=self.environ)
        self.limiter = auth.RateLimiter()
        self.webhook_sender = webhook_sender
        self._openapi_text: str | None = None

    def openapi_yaml(self) -> str:
        if self._openapi_text is None:
            path = os.path.join(config.repo_root(), "openapi.yaml")
            if not os.path.isfile(path):
                raise ApiError("not_found", "OpenAPI specification file not found.")
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
            # WS3-05: serve the real deployment URL instead of the repository placeholder, so Swagger UI and generated
            # clients call this service directly (relative "/" when PUBLIC_BASE_URL is not configured).
            raw_base = str(((self.config.get("auth") or {}).get("public_base_url")) or "")
            bases = [b.strip().rstrip("/") for b in raw_base.split(",") if b.strip()]
            server = bases[0] if bases and _SERVER_URL_RE.fullmatch(bases[0]) else "/"
            self._openapi_text = text.replace("  - url: %s\n" % OPENAPI_PLACEHOLDER_SERVER,
                                              "  - url: %s\n" % server, 1)
        return self._openapi_text

    def openapi_json(self) -> str:
        if getattr(self, "_openapi_json", None) is None:
            import yaml  # PyYAML is a runtime dependency (config loading)
            self._openapi_json = json.dumps(yaml.safe_load(self.openapi_yaml()), ensure_ascii=False, indent=2,
                                            default=str)
        return self._openapi_json

    def make_handler(self):
        app = self

        class Handler(BaseHandler):
            @property
            def _environ(self):
                return app.environ

            def handle_api(self, method: str, path: str, query: str):
                rip = self.rate_ip(
                    app.environ,
                    trusted_proxy_hops=(app.config.get("server") or {}).get("trusted_proxy_hops"),
                )
                if path in ("/v1/openapi.yaml", "/openapi.yaml", "/v1/openapi.json", "/openapi.json"):
                    if method != "GET":
                        raise ApiError("method_not_allowed", "Method not allowed.", status=405,
                                       headers=[("Allow", "GET")])
                    app.limiter.check("anon:" + rip, "general")
                    if path.endswith(".json"):
                        self.send_text(200, app.openapi_json(), content_type="application/json; charset=utf-8")
                    else:
                        self.send_text(200, app.openapi_yaml(), content_type="application/yaml; charset=utf-8")
                    return

                fn, opts, path_params = ROUTER.resolve(method, path)
                params = parse_query(query)
                is_public = bool(opts.get("public"))
                optional_auth = bool(opts.get("optional_auth"))
                caller = None
                anon_checked = False
                try:
                    if not is_public or optional_auth:
                        has_auth_hdr = bool((self.headers.get("Authorization") or "").strip())
                        locked, retry_after = (app.limiter.is_exhausted("authfail:" + rip, "auth_fail")
                                               if has_auth_hdr else (False, 0))
                        if not has_auth_hdr:
                            app.limiter.check("anon:" + rip, "general")
                            anon_checked = True
                        try:
                            # WS3-04: an IP with too many failed attempts is locked for INVALID credentials only. A
                            # valid key / token from the same egress IP (shared NAT, Cloud Run egress) still works;
                            # while locked, verification uses only cached key data (no extra GCS reads to amplify).
                            caller = app.authenticator.authenticate(
                                self.headers, self.client_ip(), path, allow_optional=is_public, cheap=locked,
                            )
                        except ApiError as auth_err:
                            if has_auth_hdr and auth_err.code in ("unauthenticated", "forbidden"):
                                app.limiter.allow("authfail:" + rip, "auth_fail")
                                if locked:
                                    raise ApiError("rate_limited", "Too many failed authentication attempts. Retry "
                                                   "after %d seconds." % retry_after,
                                                   headers=[("Retry-After", str(retry_after))]) from auth_err
                            raise
                    if caller is not None:
                        req_scope = opts.get("scope")
                        if req_scope and not caller.has_scope(req_scope):
                            needed = req_scope if isinstance(req_scope, str) else " or ".join(req_scope)
                            raise ApiError("insufficient_scope",
                                           "Missing required scope '%s'." % needed, status=403)
                        app.limiter.check(caller.rate_key, opts.get("rate") or "general")
                    elif not anon_checked:
                        app.limiter.check("anon:" + rip, opts.get("rate") or "general")

                    validate_bool_params(params)
                    body = {}
                    if method in ("POST", "PUT", "PATCH", "DELETE"):
                        raw = self.read_body_bytes()
                        if raw:
                            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                            if ctype != "application/json":
                                raise ApiError("bad_request", "Content-Type must be application/json.")
                            body = parse_json_object(raw)

                    path_params = _resolve_subject_fallback(path_params, params, body, method)
                    fwd_headers = {
                        name: self.headers.get(name)
                        for name in ("If-Match", "Idempotency-Key", "X-Caps-Timeout-Seconds")
                    }
                    req_timeout = gcp_mod.parse_caller_timeout_header(self.headers.get("X-Caps-Timeout-Seconds"))
                    ctx = svc_base.Ctx(app, app.config, caller, params=params, path_params=path_params, body=body,
                                       headers=fwd_headers)
                    if opts.get("range"):
                        if parse_bool_param(params, "fresh"):
                            if hasattr(ctx.store, "clear_cache"):
                                ctx.store.clear_cache(caps.POLICY_DOC)
                            ctx.invalidate_tz_cache()
                        ws = app.config["workspace"]
                        ctx.range = timeutil.parse_range(params, ctx.tz_name, ws.get("default_range_days", 14))
                    with gcp_mod.request_timeout_override(req_timeout):
                        result = fn(ctx)
                except StoreConflict:
                    raise ApiError("conflict", "Concurrent state update conflict; retry the request.", status=409)
                except StoreError:
                    raise ApiError("unavailable", "State storage is temporarily unavailable; retry shortly.", status=503)
                if isinstance(result, RawResponse):
                    self.send_text(200, result.text, content_type=result.content_type, cache_control="no-store",
                                   extra_headers=result.headers)
                    return
                if isinstance(result, dict) and ctx.warnings:
                    result = dict(result, warnings=ctx.warnings)
                created = path in ("/v1/admin/api-keys", "/v1/admin/webhooks", "/v1/groups") or (
                    path == "/v1/quota-requests" and isinstance(result, dict) and result.get("object") == "quota_request"
                    and result.get("status") != "dry_run" and not result.get("idempotent_replay")) or (
                    path == "/v1/cap-requests" and isinstance(result, dict) and result.get("object") == "cap_request"
                    and not result.get("idempotent_replay"))
                status = 201 if (method == "POST" and created) else 200
                self.send_json(status, result, extra_headers=getattr(ctx, "_response_headers", ()))

        return Handler


def run_server():
    _configure_logging()
    app = App()
    host = app.config["server"]["host"]
    port = int(app.config["server"]["port"])
    httpd = Server((host, port), app.make_handler())

    def _shutdown(signum, _frame):
        # shutdown() waits for serve_forever() to return, and this handler runs on the thread that is inside
        # serve_forever(): calling it here deadlocks until the platform sends SIGKILL. Stop from another thread.
        LOG.info("shutting down signal=%s", signum)
        threading.Thread(target=httpd.shutdown, name="shutdown", daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    LOG.info("gcp-ai-usage-caps-api v%s listening on %s:%d storage=%s",
             __version__, host, port, app.store.kind)
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


if __name__ == "__main__":
    sys.exit(run_server() or 0)
