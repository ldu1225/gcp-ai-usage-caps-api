"""Gemini Platform inference request metadata logging (`aiplatform.googleapis.com/inference_request`) per managed project.

This log is the only log-based source of per-request Gemini Platform token counts (Gemini `generateContent` /
`streamGenerateContent` and Claude `rawPredict` / `streamRawPredict`). It is OFF by default and has no organization-
level switch, so the hub enables it project by project (v1beta1 `setPublisherModelConfig` with
`inferenceEventLoggingConfig.state = ENABLED`; reads use `fetchPublisherModelConfig`).

Required permissions on each managed project: `aiplatform.endpoints.setPublisherModelConfig` and
`aiplatform.endpoints.fetchPublisherModelConfig` (e.g. roles/aiplatform.admin, or a custom role).
Entries are ingested into Cloud Logging (Cloud Logging ingestion/storage pricing applies) and routed to the hub's
BigQuery dataset / Pub/Sub topic by the sinks created by scripts/prepare.sh.
"""

from __future__ import annotations

import logging
import urllib.parse

from .. import config
from ..gcp import GcpError
from ..httpkit import ApiError, now_iso, parse_bool_param
from . import audit

LOG = logging.getLogger("usage_caps_api.vertex_logging")

V1BETA1 = "https://aiplatform.googleapis.com/v1beta1"


def _endpoint(ctx) -> str:
    raw = str(((ctx.config.get("caps") or {}).get("vertex_logging_endpoint")) or V1BETA1).rstrip("/")
    env = getattr(getattr(ctx, "app", None), "environ", None)
    return raw if config.valid_vertex_logging_endpoint(raw, env) else V1BETA1


def _state_of(payload) -> str | None:
    if not isinstance(payload, dict):
        return None
    for cand in (payload, payload.get("publisherModelConfig") or {}, payload.get("config") or {}):
        cfg = cand.get("inferenceEventLoggingConfig") if isinstance(cand, dict) else None
        if isinstance(cfg, dict) and cfg.get("state"):
            return str(cfg["state"]).upper()
    return None


def _is_api_disabled(err: GcpError) -> bool:
    msg = str(getattr(err, "message", "") or "").lower()
    return ("service_disabled" in msg or "has not been used" in msg or "it is disabled" in msg
            or "api has not been used" in msg)


def _status_live(ctx, project: str) -> dict:
    url = "%s/projects/%s:fetchPublisherModelConfig" % (_endpoint(ctx), urllib.parse.quote(project, safe=""))
    try:
        payload = ctx.rest("GET", url, timeout=20)
    except GcpError as err:
        if err.kind == "not_found":
            # Fresh projects return 404 until setPublisherModelConfig is called for the first time.
            return {"project": project, "enabled": False, "state": "STATE_UNSPECIFIED",
                    "readable": True, "error": None}
        if _is_api_disabled(err):
            return {"project": project, "enabled": None, "state": "API_DISABLED",
                    "readable": False, "api_disabled": True, "error": "api_disabled"}
        return {"project": project, "enabled": None, "state": None, "readable": False, "error": err.kind}
    state = _state_of(payload)
    return {"project": project, "enabled": state == "ENABLED", "state": state or "STATE_UNSPECIFIED",
            "readable": True, "error": None}


def status(ctx, project: str, *, fresh: bool = False) -> dict:
    if not config.valid_project(project):
        raise ApiError("bad_request", "Invalid project id.")
    if fresh:
        return _status_live(ctx, project)
    return dict(ctx.memo("vertex_logging_status", project, lambda c: _status_live(c, project), ttl=60))


def enable(ctx, project: str, *, dry_run: bool = False) -> dict:
    cur = status(ctx, project, fresh=True)
    if cur.get("enabled"):
        return dict(cur, action="none", detail="Inference request metadata logging already enabled.")
    if cur.get("api_disabled"):
        return dict(cur, action="failed", error="api_disabled",
                    detail="aiplatform.googleapis.com is disabled on this project.")
    if dry_run:
        return dict(cur, action="would_enable")
    url = "%s/projects/%s:setPublisherModelConfig" % (_endpoint(ctx), urllib.parse.quote(project, safe=""))
    body = {"publisherModelConfig": {"inferenceEventLoggingConfig": {"state": "ENABLED"}}}
    try:
        ctx.rest("POST", url, json_body=body, timeout=30)
    except GcpError as err:
        if err.kind == "conflict":   # 409 ALREADY_EXISTS on identical writes
            if getattr(ctx.app, "cache", None) is not None:
                ctx.app.cache.clear("vertex_logging_status")
            return dict(cur, enabled=True, state="ENABLED", action="none", detail="Already enabled (409).")
        if _is_api_disabled(err):
            return dict(cur, action="failed", api_disabled=True, error="api_disabled",
                        detail="aiplatform.googleapis.com is disabled on this project.")
        return dict(cur, action="failed", error=err.kind)
    if getattr(ctx.app, "cache", None) is not None:
        ctx.app.cache.clear("vertex_logging_status")
    audit.write_audit(ctx, "vertex_logging.enabled", target=project, details={"at": now_iso()})
    return dict(cur, enabled=True, state="ENABLED", readable=True, action="enabled", error=None,
                note="Takes a few minutes to take effect; entries appear within ~12 s (up to 5 min) of a request.")


def get_handler(ctx) -> dict:
    """GET /v1/projects/{project_id}/vertex-logging"""
    project = (ctx.path_params.get("project_id") or "").strip().lower()
    if project not in ctx.all_projects:
        raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % project)
    fresh = parse_bool_param(ctx.params, "fresh")
    return dict({"object": "vertex_inference_logging"}, **status(ctx, project, fresh=fresh))


def enable_handler(ctx) -> dict:
    """POST /v1/projects/{project_id}/vertex-logging/enable {dryRun?: bool}"""
    project = (ctx.path_params.get("project_id") or "").strip().lower()
    if project not in ctx.all_projects:
        raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % project)
    body = ctx.body or {}
    dry_run = body.get("dryRun", body.get("dry_run", False))
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be a boolean.")
    return dict({"object": "vertex_inference_logging"}, **enable(ctx, project, dry_run=dry_run))


def bulk_enable_handler(ctx) -> dict:
    """POST /v1/vertex-logging/enable {projects?: ["*"] | [ids], dryRun?: bool}"""
    body = ctx.body or {}
    dry_run = body.get("dryRun", body.get("dry_run", True))
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be a boolean.")
    raw_in = body.get("projects")
    if raw_in is None:
        raw = ["*"]
    else:
        if not isinstance(raw_in, list) or not raw_in:
            raise ApiError("bad_request", "Field 'projects' must be a non-empty list.")
        raw = raw_in
    managed = list(ctx.all_projects)
    qcfg = (ctx.config.get("quotas") or {})
    cap = max(1, min(100, int(qcfg.get("max_bulk_projects") or qcfg.get("max_projects_per_call") or 25)))
    if "*" in raw:
        batch, _, _ = ctx.bounded_projects(cap, candidates=managed)
        batch_set = set(batch)
        skipped = [p for p in managed if p not in batch_set]
        unknown = []
    else:
        targets = [p for p in dict.fromkeys(str(x).strip().lower() for x in raw) if p in managed]
        unknown = [x for x in raw if str(x).strip().lower() not in managed]
        batch, skipped = targets[:cap], targets[cap:]
    results = {}
    tasks = {p: (lambda pr=p: enable(ctx, pr, dry_run=dry_run)) for p in batch}
    for p, (ok, val) in (ctx.run(tasks) if tasks else {}).items():
        results[p] = val if ok else {"project": p, "action": "failed", "error": getattr(val, "kind", "error")}
    return {"object": "vertex_inference_logging_bulk", "dry_run": dry_run,
            "data": [results[p] for p in batch if p in results],
            "skipped_over_limit": skipped, "unknown_projects": unknown}
