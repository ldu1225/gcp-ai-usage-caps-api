"""Ledger-style usage facts and daily JSONL exports (v1.4.0).

GET /v1/usage/facts                          hour/day buckets x any combination of dimensions, upsert-safe `fact_id`
GET /v1/usage/exports                        one export per UTC day (list -> download, like a file-based cost feed)
GET /v1/usage/exports/{export_id}/download   JSONL, one hourly fact per line at the finest grain

Same sources and attribution as /v1/usage/users (logs only; cost = log token counts x official SKU list price or
contract override). Dimensions below come straight from fields present in the logs:

- surface / project / model / traffic   all surfaces (traffic = Gemini Platform `trafficType`)
- location                              `resource.labels.location` (all surfaces)
- client, client_version                Antigravity `labels.client_name` / `labels.client_version`
- app                                   Gemini Platform request label `labels.app`; Gemini Enterprise app (engine) id
- agent                                 Gemini Enterprise `response.agentInfo.agent` (+ request agent id fallbacks)
- reasoning_level                       Antigravity `experience` suffix (`-low|-medium|-high`)
Per-modality tokens, cache-write TTL split and latency come from Gemini Platform `usageMetadata` / `requestDuration`;
`sessions` counts distinct Antigravity `labels.trajectory_id`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import re

from .. import identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError, RawResponse, paginate_list
from ..schema import expr, quote_ident
from . import pricing as pricing_svc
from . import usage
from .base import AGY_SINK, AUDIT_DATA_ACCESS, GE_ACTIVITY, GE_MESSAGE, VERTEX_INFERENCE_SINK, iso, to_int

LOG = logging.getLogger("usage_caps_api.usage_facts")

DIMENSIONS = ("user", "surface", "project", "model", "location", "client", "app", "agent", "traffic", "reasoning_level")
DEFAULT_GROUP_BY = ("user", "surface", "project", "model")
EXPORT_GROUP_BY = DIMENSIONS
GRANULARITIES = {"hour": dt.timedelta(hours=1), "day": dt.timedelta(days=1), "month": None}
MAX_WINDOW = {"hour": dt.timedelta(days=31), "day": dt.timedelta(days=400), "month": dt.timedelta(days=732)}
YM_RE = re.compile(r"^(20\d{2})-(0[1-9]|1[0-2])\Z")
MONTHS_MAX_DAYS = 730
SETTLE_DELAY = dt.timedelta(minutes=15)       # Cloud Logging -> BigQuery sink delivery delay we treat as "not final"
EXPORT_MAX_AGE_DAYS = 400
EXPORT_ID_RE = re.compile(r"^usage-facts-hourly-(\d{4}-\d{2}-\d{2})\Z")
REASONING_RE = re.compile(r"-(minimal|low|medium|high|max)$")
LONG_RENAMES = {"long_requests": "long_context_requests", "long_input_tokens": "long_context_input_tokens",
                "long_output_tokens": "long_context_output_tokens", "long_cached_tokens": "long_context_cached_tokens"}
UTC = dt.timezone.utc


# ---------------------------------------------------------------------------
# Window parsing
# ---------------------------------------------------------------------------

def _floor(ts: dt.datetime, granularity: str) -> dt.datetime:
    ts = ts.astimezone(UTC)
    if granularity == "month":
        return ts.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if granularity == "day":
        return ts.replace(hour=0, minute=0, second=0, microsecond=0)
    return ts.replace(minute=0, second=0, microsecond=0)


def _next_bucket(ts: dt.datetime, granularity: str) -> dt.datetime:
    ts = ts.astimezone(UTC)
    if granularity == "month":
        if ts.month == 12:
            return ts.replace(year=ts.year + 1, month=1, day=1, hour=0, minute=0, second=0, microsecond=0)
        return ts.replace(month=ts.month + 1, day=1, hour=0, minute=0, second=0, microsecond=0)
    return ts + GRANULARITIES[granularity]


def _ceil(ts: dt.datetime, granularity: str) -> dt.datetime:
    fl = _floor(ts, granularity)
    return fl if fl == ts.astimezone(UTC) else _next_bucket(fl, granularity)


def _parse_time(params: dict, key: str) -> dt.datetime | None:
    raw = (params.get(key) or "").strip()
    if not raw:
        return None
    val = timeutil.parse_rfc3339(raw)
    if val is None:
        raise ApiError("bad_request", "Parameter '%s' must be an RFC 3339 timestamp (e.g. 2026-11-27T00:00:00Z)." % key)
    return val.astimezone(UTC)


def _parse_date(params: dict, key: str) -> dt.date | None:
    raw = (params.get(key) or "").strip()
    if not raw:
        return None
    try:
        return dt.date.fromisoformat(raw)
    except ValueError:
        raise ApiError("bad_request", "Parameter '%s' must be a date in YYYY-MM-DD format." % key)


def parse_window(params: dict, granularity: str, now: dt.datetime | None = None) -> tuple[dt.datetime, dt.datetime]:
    """[start, end) in UTC, aligned to bucket boundaries. start_time/end_time (RFC 3339, end exclusive) win over
    start/end (dates, end inclusive). Default: the last 7 UTC days including today."""
    now = (now or dt.datetime.now(UTC)).astimezone(UTC)
    start, end = _parse_time(params, "start_time"), _parse_time(params, "end_time")
    if start is None and end is None:
        d0, d1 = _parse_date(params, "start"), _parse_date(params, "end")
        if d1 is None:
            d1 = now.date()
        if d0 is None:
            d0 = d1 - dt.timedelta(days=6)
        start = dt.datetime.combine(d0, dt.time.min, tzinfo=UTC)
        end = dt.datetime.combine(d1 + dt.timedelta(days=1), dt.time.min, tzinfo=UTC)
    else:
        end = end or now
        start = start or (end - dt.timedelta(days=1))
    start, end = _floor(start, granularity), _ceil(end, granularity)
    if end <= start:
        raise ApiError("bad_request", "The time window is empty (end must be after start).")
    if end - start > MAX_WINDOW[granularity]:
        raise ApiError("bad_request", "The time window is limited to %d days for granularity=%s."
                       % (MAX_WINDOW[granularity].days, granularity))
    return start, end


def parse_group_by(raw: str | None) -> tuple[str, ...]:
    if not raw or not str(raw).strip():
        return DEFAULT_GROUP_BY
    out: list[str] = []
    for part in str(raw).split(","):
        p = part.strip().lower()
        if not p:
            continue
        if p not in DIMENSIONS:
            raise ApiError("bad_request", "Parameter 'group_by' accepts: %s." % ", ".join(DIMENSIONS))
        if p not in out:
            out.append(p)
    return tuple(out) or DEFAULT_GROUP_BY


# ---------------------------------------------------------------------------
# Atoms: one usage slice (hour bucket x all dimensions) from any surface
# ---------------------------------------------------------------------------

def _agent_id(raw) -> str | None:
    text = str(raw or "").strip()
    if not text:
        return None
    return text.rsplit("/", 1)[-1][:200] or None


def _reasoning(experience) -> str | None:
    m = REASONING_RE.search(str(experience or "").strip().lower())
    return m.group(1) if m else None


def _atom(ts, surface: str, person: str | None, attribution: str, counts: dict, *, project=None, model=None,
          publisher=None, location=None, client=None, client_version=None, app=None, agent=None, agent_name=None,
          traffic=None, reasoning=None, sessions=None, sessions_count: int = 0) -> dict | None:
    if not isinstance(ts, dt.datetime):
        return None
    return {"ts": _floor(ts, "hour"), "surface": surface, "person": person, "attribution": attribution,
            "counts": counts, "project": project, "model": model, "publisher": publisher,
            "location": (str(location).strip().lower() or None) if location else None,
            "client": client or None, "client_version": client_version or None, "app": app or None,
            "agent": agent or None, "agent_name": agent_name or None, "traffic": traffic,
            "reasoning_level": reasoning, "sessions": set(sessions or ()),
            "sessions_count": int(sessions_count or 0)}


def _agy_bq_one(ctx, src, start, end, *, granularity: str = "hour", group_by: tuple[str, ...] | None = None,
                filters: dict | None = None) -> list[dict]:
    s = src.schema
    f = usage.agy_fields(src)
    if not f["user"]:
        raise GcpError("invalid", message="sink table lacks labels.user_id")
    null = "CAST(NULL AS STRING)"
    lname = expr("t", s, "logName", cast="STRING")
    cols = {
        "location": expr("t", s, "resource.labels.location", cast="STRING"),
        "client_version": expr("t", s, "labels.client_version", cast="STRING"),
        "experience": expr("t", s, *usage.payload_paths(s, "experience"), cast="STRING"),
        "trajectory": expr("t", s, "labels.trajectory_id", cast="STRING"),
    }
    gb = set(group_by) if group_by is not None else set(DIMENSIONS)
    flt = filters or {}
    need_user = ("user" in gb) or bool(flt.get("email"))
    need_project = ("project" in gb) or bool(flt.get("project"))
    need_client = "client" in gb
    need_location = "location" in gb
    need_reasoning = "reasoning_level" in gb
    use_session_arr = ("user" in gb) or ("client" in gb) or ("reasoning_level" in gb) or (
        (end - start) <= dt.timedelta(days=31)
    )
    trunc_unit = {"hour": "HOUR", "day": "DAY", "month": "MONTH"}.get(granularity, "HOUR")
    prompt_sql = "IFNULL(%s, 0) + IFNULL(%s, 0)" % (f["prompt"] or "0", f["tool_prompt"] or "0")
    included_sql = usage.included_quota_sql(s, "t", usage.agy_included_quota_values(ctx))
    row_out = "GREATEST(COALESCE(total, 0) - prompt, cand + thoughts, 0)"
    proj_expr = "REGEXP_EXTRACT(%s, r'^projects/([^/]+)/')" % lname if lname else null

    params = dict(usage._window_params(start, end), long_ctx=usage._long_threshold(ctx))  # pylint: disable=protected-access
    pre_where = ["%s IS NOT NULL" % f["user"]]
    u_where = ["%s IS NOT NULL" % f["user"]]
    if not need_user:
        u_where.append(usage.subject_sql(f["user"], include_service_accounts=identity.service_account_subjects()))
    if flt.get("email"):
        params["filter_email"] = identity.person_key(flt["email"]) or flt["email"].lower()
        pre_where.append("%s = @filter_email" % f["user"])
        u_where.append("%s = @filter_email" % f["user"])
    if flt.get("project") and lname:
        params["filter_project"] = flt["project"].lower()
        pre_where.append("LOWER(IFNULL(%s, @default_agy_project)) = @filter_project" % proj_expr)
        params["default_agy_project"] = (src.project or "").lower()
    if flt.get("model") and f["model"]:
        params["filter_model"] = flt["model"].lower()
        pre_where.append("%s = @filter_model" % usage.sql_norm_model(f["model"]))

    grp_cols = ["hour", "model", "included", "failed", "metered"]
    sel_email = "email" if need_user else "CAST(NULL AS STRING) AS email"
    sel_proj = "project" if need_project else "CAST(NULL AS STRING) AS project"
    sel_client = "client" if need_client else "CAST(NULL AS STRING) AS client"
    sel_cv = "client_version" if need_client else "CAST(NULL AS STRING) AS client_version"
    sel_loc = "location" if need_location else "CAST(NULL AS STRING) AS location"
    sel_exp = "experience" if need_reasoning else "CAST(NULL AS STRING) AS experience"
    if need_user:
        grp_cols.append("email")
    if need_project:
        grp_cols.append("project")
    if need_client:
        grp_cols.extend(["client", "client_version"])
    if need_location:
        grp_cols.append("location")
    if need_reasoning:
        grp_cols.append("experience")
    sess_sel = (
        "ARRAY_AGG(DISTINCT trajectory IGNORE NULLS LIMIT 5000) AS sessions, 0 AS sessions_count"
        if use_session_arr
        else "ARRAY<STRING>[] AS sessions, COUNT(DISTINCT trajectory) AS sessions_count"
    )
    sql = (
        "WITH %s,\nu AS (SELECT %s AS ts, %s AS email, %s AS principal, %s AS model, IFNULL(%s, 0) AS total, "
        "%s AS prompt, IFNULL(%s, 0) AS cand, IFNULL(%s, 0) AS cached, IFNULL(%s, 0) AS thoughts, %s AS project, "
        "%s AS client, %s AS client_version, LOWER(%s) AS location, %s AS experience, %s AS trajectory, "
        "%s AS included, %s AS cost_nano, %s AS wtu, %s AS failed FROM s t WHERE %s)\n"
        "SELECT TIMESTAMP_TRUNC(ts, %s) AS hour, %s, model, %s, %s, %s, %s, %s, "
        "included, failed, cost_nano > 0 AS metered, SUM(cost_nano) AS cost_nano, SUM(wtu) AS wtu, "
        "COUNT(*) AS requests, SUM(prompt + %s) AS tokens, SUM(prompt) AS prompt_tokens, "
        "SUM(cand) AS candidate_tokens, SUM(cached) AS cached_tokens, SUM(thoughts) AS thoughts_tokens, "
        "SUM(%s) AS output_tokens, "
        "COUNTIF(prompt > @long_ctx) AS long_requests, "
        "SUM(IF(prompt > @long_ctx, prompt, 0)) AS long_input_tokens, "
        "SUM(IF(prompt > @long_ctx, %s, 0)) AS long_output_tokens, "
        "SUM(IF(prompt > @long_ctx, cached, 0)) AS long_cached_tokens, %s AS principal, "
        "%s, MAX(ts) AS last_ts\n"
        "FROM u GROUP BY %s"
        % (src.cte("s", start="w_start", end="w_end", extra_where=pre_where), f["ts"], f["user"],
           f["principal"] or null, f["model"] or null, f["total"] or "0", prompt_sql, f["candidates"] or "0",
           f["cached"] or "0", f["thoughts"] or "0", proj_expr, f["client"] or null,
           cols["client_version"] or null, cols["location"] or null, cols["experience"] or null,
           cols["trajectory"] or null, included_sql, *usage.agy_outcome_sql(f), " AND ".join(u_where),
           trunc_unit, sel_email, sel_proj, sel_client, sel_cv, sel_loc, sel_exp,
           row_out, row_out, row_out, usage._prefer_mixed_case_sql("principal"), sess_sel, ", ".join(grp_cols))  # pylint: disable=protected-access
    )
    rows = ctx.query(sql, params, "usage")
    out = []
    for r in rows:
        person = identity.person_key(r.get("email")) if need_user else None
        if need_user and person is None:
            continue
        pub, model = usage.clean_model(r.get("model"))
        counts = usage.agy_row_counts(r, included=r.get("included") is True)
        a = _atom(r.get("hour") or r.get("last_ts"), "antigravity", person, "log_identity", counts,
                  project=(r.get("project") or src.project) if need_project else src.project,
                  model=model or "unspecified", publisher=pub,
                  location=r.get("location"), client=r.get("client"), client_version=r.get("client_version"),
                  reasoning=_reasoning(r.get("experience")), sessions=r.get("sessions") or (),
                  sessions_count=to_int(r.get("sessions_count")))
        if a:
            out.append(a)
    return out


def _agy_logging(ctx, ranges: dict, *, ok_out: set | None = None) -> tuple[list[dict], bool]:
    log_id = usage._agy_log_id(ctx)  # pylint: disable=protected-access
    long_ctx = usage._long_threshold(ctx)  # pylint: disable=protected-access
    included_values = usage.agy_included_quota_values(ctx)
    res = ctx.run({p: (lambda pr=p: usage._logging_project(ctx, pr, log_id, ranges[pr][0], ranges[pr][1]))  # pylint: disable=protected-access
                   for p in ranges})
    out, truncated = [], False
    hub_err = None
    first_err = None
    any_ok = False
    for p in ranges:
        ok, val = res.get(p, (False, None))
        if not ok:
            ctx.warn_error("api:logging.entries:%s" % p, val, "Antigravity Cloud Logging usage facts")
            if isinstance(val, GcpError):
                if first_err is None:
                    first_err = val
                if p == ctx.project:
                    hub_err = val
            continue
        any_ok = True
        entries, trunc = val
        truncated = truncated or trunc
        if ok_out is not None:
            if not trunc:
                ok_out.add(p)
            else:
                src_key = "api:logging.entries:%s" % p
                if hasattr(ctx, "degraded"):
                    ctx.degraded.add(src_key)
                ctx.warn(src_key, "truncated",
                         "Antigravity Cloud Logging usage facts were truncated for %s; keeping BigQuery tail atoms." % p)
        for e in entries:
            item = usage.parse_agy_entry(e, long_ctx, included_values)
            if not item or item["person"] is None:
                continue
            labels = e.get("labels") if isinstance(e.get("labels"), dict) else {}
            payload = e.get("jsonPayload") if isinstance(e.get("jsonPayload"), dict) else {}
            res_labels = ((e.get("resource") or {}).get("labels") or {}) if isinstance(e.get("resource"), dict) else {}
            traj = labels.get("trajectory_id")
            a = _atom(item["ts"], "antigravity", item["person"], "log_identity", item["counts"],
                      project=item["project"] or p, model=item["model"], publisher=item["publisher"],
                      location=res_labels.get("location"), client=labels.get("client_name"),
                      client_version=labels.get("client_version"), reasoning=_reasoning(payload.get("experience")),
                      sessions=[traj] if traj else ())
            if a:
                out.append(a)
    if hub_err is not None and (ok_out is None or not any_ok):
        raise hub_err
    if ranges and not any_ok:
        raise first_err or GcpError("unavailable", message="Antigravity Cloud Logging usage facts unreadable")
    return out, truncated


def antigravity_atoms(ctx, start, end, *, fresh: bool = False, granularity: str = "hour",
                      group_by: tuple[str, ...] | None = None, filters: dict | None = None) -> tuple[list[dict], bool, str]:
    """(atoms, truncated, token_source) - BigQuery sink first (with Cloud Logging tail when fresh), else Cloud Logging."""
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    skip_log = usage._skip_logging_fanout(ctx)  # pylint: disable=protected-access
    src = ctx.audit_source(AGY_SINK, optional=True, fresh=fresh) if mode in ("auto", "bigquery") else None
    if src is not None:
        parts = usage._sources_of(src)  # pylint: disable=protected-access
        res = ctx.run({
            s.label: (lambda one=s: _agy_bq_one(ctx, one, start, end, granularity=granularity,
                                                group_by=group_by, filters=filters))
            for s in parts
        })
        atoms, any_ok, had_cost_limit = [], False, False
        ok_projects: set[str] = set()
        for s in parts:
            ok, val = res.get(s.label, (False, None))
            if ok:
                any_ok = True
                ok_projects.add(s.project)
                atoms.extend(val)
                ctx.add_source(s.label)
            else:
                if getattr(val, "kind", None) in ("cost_limit", "timeout"):
                    had_cost_limit = True
                usage.warn_bq_error(ctx, s.label, val, "Antigravity BigQuery usage facts")
        if any_ok:
            tail_trunc = False
            if mode == "auto" and not skip_log:
                # Cloud Logging for (a) managed projects without a per-project sink table yet (always, full window) and
                # (b) when fresh, the unsettled tail of covered projects (hour-floored atoms: replace only projects
                # whose Cloud Logging read succeeded; idle covered projects start at the settled cutoff, not `start`).
                covered = set(ctx.projects) if ctx.central_audit_project else ok_projects
                cutoff = usage.bq_settle_cutoff(ctx, start, end)
                settled = cutoff.replace(minute=0, second=0, microsecond=0)
                tail = {}
                for p in ctx.projects:
                    if p not in covered:
                        tail[p] = (start, end)
                        continue
                    if not fresh or cutoff >= end:
                        continue
                    lo = max(start, settled)
                    if lo < end:
                        tail[p] = (lo, end)
                if tail:
                    tail_ok: set[str] = set()
                    try:
                        extra, tail_trunc = _agy_logging(ctx, tail, ok_out=tail_ok)
                        uncovered_tail = {p for p in tail if p not in covered}
                        replace_ok = tail_ok - uncovered_tail
                        if replace_ok:
                            atoms = [a for a in atoms
                                     if not (a["project"] in replace_ok and a["ts"] >= tail[a["project"]][0])]
                        keep_extra = replace_ok | uncovered_tail
                        if keep_extra and extra:
                            atoms.extend(a for a in extra if a["project"] in keep_extra)
                        if tail_ok or extra:
                            ctx.add_source("api:logging.entries")
                    except GcpError as err:
                        ctx.warn_error("api:logging.entries", err, "Antigravity Cloud Logging usage facts")
            return atoms, tail_trunc, "logs"
        if mode == "bigquery" or had_cost_limit:
            return [], False, "unavailable"
    if mode == "logging" or (mode == "auto" and not skip_log):
        if mode == "logging":
            usage.warn_logging_scale(ctx)
        try:
            atoms, truncated = _agy_logging(ctx, {p: (start, end) for p in ctx.projects})
            ctx.add_source("api:logging.entries")
            return atoms, truncated, "logs"
        except GcpError as err:
            ctx.warn_error("api:logging.entries", err, "Antigravity Cloud Logging usage facts")
    return [], False, "unavailable"


def vertex_atoms(ctx, start, end, *, fresh: bool = False, granularity: str = "hour",
                 group_by: tuple[str, ...] | None = None, filters: dict | None = None) -> tuple[list[dict], bool, str]:
    streamed_atoms, streamed_trunc, streamed_src = usage.stream_vertex_facts(
        ctx, start, end, granularity=granularity, group_by=(group_by or DIMENSIONS),
        filters=filters, fresh=fresh,
    )
    if streamed_atoms is not None:
        return streamed_atoms, streamed_trunc, streamed_src
    inf_rows, audit_rows, truncated = usage._fetch_vertex_raw(ctx, start, end, fresh=fresh)  # pylint: disable=protected-access
    atoms = []
    if not inf_rows:
        if audit_rows:
            for r in audit_rows:
                if r.get("failed"):
                    continue
                person = identity.person_key(r.get("email"))
                if not person:
                    continue
                counts = usage.token_counts(prompt=0, cand=0, cached=0, total=0, requests=r["requests"])
                a = _atom(r.get("ts") or r.get("minute"), "gemini_platform", person, "log_identity", counts,
                          project=r.get("project") or ctx.project, model=r.get("model") or "unspecified",
                          publisher=r.get("publisher"))
                if a:
                    atoms.append(a)
            return atoms, truncated, "requests_only"
        return atoms, truncated, ("logs" if inf_rows is not None else "unavailable")
    directory = usage.user_directory(ctx, {identity.person_key(a.get("email")) for a in (audit_rows or [])
                                           if a.get("email")})
    agy_rows = [r for r in inf_rows if r.get("agy_origin")]
    own_rows = [r for r in inf_rows if not r.get("agy_origin")]
    for person, kind, row, counts in usage.attribute_vertex(own_rows, audit_rows or [], directory):
        # Bucket by log completion timestamp (same axis BQ and Cloud Logging filter on) so requests that start just
        # before a UTC boundary and finish after it are never dropped or double-counted across adjacent windows.
        a = _atom(row.get("log_ts") or row.get("minute") or row.get("ts"), "gemini_platform", person, kind, counts,
                  project=row.get("project") or ctx.project, model=row["model"], publisher=row.get("publisher"),
                  location=row.get("location"), app=row.get("app"), traffic=row.get("traffic"))
        if a:
            atoms.append(a)
    # The Gemini Platform copy of an Antigravity request (DEF-01): never audit-correlated to a person; tagged so
    # collect_atoms drops it whenever the Antigravity log (which counts it once, with the person) was read.
    for row in agy_rows:
        a = _atom(row.get("log_ts") or row.get("minute") or row.get("ts"), "gemini_platform", None, "unattributed",
                  row["counts"], project=row.get("project") or ctx.project, model=row["model"],
                  publisher=row.get("publisher"), location=row.get("location"), app=row.get("app"),
                  traffic=row.get("traffic"))
        if a:
            a["agy_origin"] = True
            atoms.append(a)
    return atoms, truncated, "logs"


def _ge_bq_one(ctx, src, is_activity: bool, start, end, *, granularity: str = "hour",
               group_by: tuple[str, ...] | None = None, filters: dict | None = None,
               force_project: bool = False) -> list[dict]:
    s = src.schema
    user_col = (expr("t", s, "jsonPayload.useriamprincipal", "jsonPayload.userIamPrincipal", cast="STRING")
                if is_activity else expr("t", s, "jsonPayload.user", cast="STRING"))
    if not user_col:
        return []
    null = "CAST(NULL AS STRING)"
    gb = set(group_by) if group_by is not None else set(DIMENSIONS)
    flt = filters or {}
    need_user = ("user" in gb) or bool(flt.get("email"))
    need_project = force_project or ("project" in gb) or bool(flt.get("project"))
    need_agent = "agent" in gb
    need_app = "app" in gb
    need_location = "location" in gb
    trunc_unit = {"hour": "HOUR", "day": "DAY", "month": "MONTH"}.get(granularity, "HOUR")
    model_col = expr("t", s, "jsonPayload.response.modelInfo.model", "jsonPayload.model", "jsonPayload.modelId",
                     "jsonPayload.model_id", "jsonPayload.modelName", "jsonPayload.llmModel", cast="STRING")
    agent_cols = [c for c in (
        expr("t", s, "jsonPayload.response.agentInfo.agent", cast="STRING"),
        expr("t", s, "resource.labels.agent_id", cast="STRING"),
        expr("t", s, "jsonPayload.request.agentId", cast="STRING"),
        expr("t", s, "jsonPayload.request.agentsSpec.agentSpecs.agentId", cast="STRING"),
        expr("t", s, "jsonPayload.request.userEvent.agentspaceInfo.agentInfo.agentId", cast="STRING"),
    ) if c]
    agent_sql = ("COALESCE(%s)" % ", ".join("NULLIF(%s, '')" % c for c in agent_cols)) if agent_cols else null
    agent_name = expr("t", s, "jsonPayload.response.agentInfo.displayName", "jsonPayload.request.agent.displayName",
                      cast="STRING") or null
    name_cols = [c for c in (expr("t", s, "jsonPayload.logMetadata.name", cast="STRING"),
                             expr("t", s, "jsonPayload.request.name", cast="STRING")) if c]
    app_sql = ("REGEXP_EXTRACT(COALESCE(%s), r'/engines/([^/]+)')" % ", ".join(name_cols)) if name_cols else null
    location = expr("t", s, "resource.labels.location", cast="STRING") or null
    lname = expr("t", s, "logName", cast="STRING")
    proj_sql = "REGEXP_EXTRACT(%s, r'^projects/([^/]+)/')" % lname if lname else null
    norm_user = usage.sql_norm_principal(user_col)
    params = dict(usage._window_params(start, end))  # pylint: disable=protected-access
    pre_where = ["%s IS NOT NULL" % user_col]
    g_where = ["email IS NOT NULL", usage.subject_sql("email")]
    if flt.get("email"):
        params["filter_email"] = identity.person_key(flt["email"]) or flt["email"].lower()
        pre_where.append("%s = @filter_email" % norm_user)
        g_where.append("email = @filter_email")
    if flt.get("project") and lname:
        params["filter_project"] = flt["project"].lower()
        params["default_ge_project"] = (src.project or "").lower()
        g_where.append("LOWER(IFNULL(project, @default_ge_project)) = @filter_project")
    if flt.get("model") and model_col:
        params["filter_model"] = flt["model"].lower()
        g_where.append("%s = @filter_model" % usage.sql_norm_model("model"))

    grp_cols = ["hour", "model"]
    sel_email = "email" if need_user else "CAST(NULL AS STRING) AS email"
    sel_proj = "project" if need_project else "CAST(NULL AS STRING) AS project"
    sel_agent = "agent" if need_agent else "CAST(NULL AS STRING) AS agent"
    sel_agent_name = "ANY_VALUE(agent_name) AS agent_name" if need_agent else "CAST(NULL AS STRING) AS agent_name"
    sel_app = "app" if need_app else "CAST(NULL AS STRING) AS app"
    sel_loc = "location" if need_location else "CAST(NULL AS STRING) AS location"
    if need_user:
        grp_cols.append("email")
    if need_project:
        grp_cols.append("project")
    if need_agent:
        grp_cols.append("agent")
    if need_app:
        grp_cols.append("app")
    if need_location:
        grp_cols.append("location")

    sql = (
        "WITH %s,\ng AS (SELECT %s AS ts, %s AS email, %s AS model, %s AS project, %s AS agent, "
        "%s AS agent_name, %s AS app, LOWER(%s) AS location FROM ge_src t)\n"
        "SELECT TIMESTAMP_TRUNC(ts, %s) AS hour, %s, model, %s, %s, %s, "
        "%s, %s, COUNT(*) AS requests FROM g WHERE %s "
        "GROUP BY %s"
        % (src.cte("ge_src", start="w_start", end="w_end", extra_where=pre_where),
           "t.%s" % quote_ident(src.time_column()), norm_user, model_col or null, proj_sql, agent_sql,
           agent_name, app_sql, location, trunc_unit, sel_email, sel_proj, sel_agent, sel_agent_name,
           sel_app, sel_loc, " AND ".join(g_where), ", ".join(grp_cols))
    )
    out = []
    for r in ctx.query(sql, params, "usage"):
        person = identity.person_key(r.get("email")) if need_user else None
        if need_user and not person:
            continue
        pub, model = usage.clean_model(r.get("model"))
        counts = usage.token_counts(prompt=0, cand=0, cached=0, total=0, requests=to_int(r.get("requests")))
        a = _atom(r.get("hour"), "gemini_enterprise", person, "log_identity", counts,
                  project=(r.get("project") or src.project) if need_project else src.project,
                  model=model, publisher=pub, location=r.get("location"),
                  app=r.get("app"), agent=_agent_id(r.get("agent")), agent_name=r.get("agent_name"))
        if a:
            out.append(a)
    return out


def gemini_enterprise_atoms(ctx, start, end, *, granularity: str = "hour",
                            group_by: tuple[str, ...] | None = None,
                            filters: dict | None = None) -> tuple[list[dict], str]:
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    if mode == "logging":
        return [], "unavailable"
    act_sources = usage._sources_of(ctx.audit_source(GE_ACTIVITY, optional=True))  # pylint: disable=protected-access
    msg_sources = usage._sources_of(ctx.audit_source(GE_MESSAGE, optional=True))  # pylint: disable=protected-access
    is_central = bool(getattr(ctx, "central_audit_project", None))
    seen_src = {one.project for one in act_sources} if not is_central else set()
    chosen = [(one, True) for one in act_sources] + [
        (one, False) for one in msg_sources if one.project not in seen_src]
    if not chosen:
        return [], "unavailable"
    res = ctx.run({
        one.label: (lambda s=one, a=act: _ge_bq_one(ctx, s, a, start, end, granularity=granularity,
                                                    group_by=group_by, filters=filters, force_project=is_central))
        for one, act in chosen
    })
    atoms, any_ok = [], False
    act_projects: set[str] = set()
    for one, is_act in chosen:
        if not is_act:
            continue
        ok, val = res.get(one.label, (False, None))
        if ok:
            any_ok = True
            for a in val:
                if is_central and a.get("project"):
                    act_projects.add(a["project"])
            atoms.extend(val)
            ctx.add_source(one.label)
        else:
            usage.warn_bq_error(ctx, one.label, val, "Gemini Enterprise activity logs")
    for one, is_act in chosen:
        if is_act:
            continue
        ok, val = res.get(one.label, (False, None))
        if ok:
            any_ok = True
            if act_projects:
                atoms.extend(a for a in val if (a.get("project") or one.project) not in act_projects)
            else:
                atoms.extend(val)
            ctx.add_source(one.label)
        else:
            usage.warn_bq_error(ctx, one.label, val, "Gemini Enterprise activity logs")
    return atoms, ("requests_only" if any_ok else "unavailable")


def collect_atoms(ctx, start, end, *, surfaces=None, fresh: bool = False, granularity: str = "hour",
                  group_by: tuple[str, ...] | None = None, filters: dict | None = None) -> dict:
    wanted = set(surfaces or ("antigravity", "gemini_platform", "gemini_enterprise"))
    tasks = {}
    if "antigravity" in wanted:
        tasks["antigravity"] = lambda: antigravity_atoms(ctx, start, end, fresh=fresh, granularity=granularity,
                                                         group_by=group_by, filters=filters)
    if "gemini_platform" in wanted:
        tasks["gemini_platform"] = lambda: vertex_atoms(ctx, start, end, fresh=fresh, granularity=granularity,
                                                        group_by=group_by, filters=filters)
    if "gemini_enterprise" in wanted:
        tasks["gemini_enterprise"] = lambda: gemini_enterprise_atoms(ctx, start, end, granularity=granularity,
                                                                     group_by=group_by, filters=filters)
    res = ctx.run(tasks)
    atoms, token_sources, truncated = [], {}, False
    for name in ("antigravity", "gemini_platform", "gemini_enterprise"):
        if name not in res:
            continue
        ok, val = res[name]
        if not ok:
            ctx.warn_error(name, val, "usage facts")
            token_sources[name] = "unavailable"
            continue
        if name == "gemini_enterprise":
            got, src_kind = val
        else:
            got, trunc, src_kind = val
            truncated = truncated or trunc
        atoms.extend(got)
        token_sources[name] = src_kind
    # DEF-01: the Gemini Platform copy of an Antigravity request is counted once, from the Antigravity log. Keep it
    # only as a fail-safe when Antigravity was requested but its telemetry could not be read.
    keep_agy_origin = "antigravity" in wanted and token_sources.get("antigravity") != "logs"
    excluded = 0
    if not keep_agy_origin:
        excluded = sum(int((a.get("counts") or {}).get("requests") or 0) for a in atoms if a.get("agy_origin"))
        atoms = [a for a in atoms if not a.get("agy_origin")]
    return {"atoms": atoms, "token_sources": token_sources, "truncated": truncated,
            "excluded_agy_origin_requests": excluded}


# ---------------------------------------------------------------------------
# Aggregation into facts
# ---------------------------------------------------------------------------

def _dim_value(atom: dict, dim: str):
    if dim == "user":
        return atom["person"]
    return atom.get(dim)


def principal_type(person: str | None) -> str | None:
    if not person:
        return None
    if identity.is_workforce_key(person):
        return "workforce"
    if identity.is_service_account(person):
        return "service_account"
    return "user"


def aggregate(atoms: list[dict], granularity: str, group_by: tuple[str, ...]) -> dict:
    facts: dict[tuple, dict] = {}
    for a in atoms:
        bucket = _floor(a["ts"], granularity)
        key = (bucket,) + tuple(_dim_value(a, d) for d in group_by)
        f = facts.get(key)
        if f is None:
            f = {"bucket": bucket, "dims": {d: _dim_value(a, d) for d in group_by}, "counts": usage._new_counters(),  # pylint: disable=protected-access
                 "extra": {}, "by_model": {}, "sessions": set(), "sessions_count": 0,
                 "attribution": {}, "surfaces": set(), "client_versions": set(), "agent_names": set()}
            facts[key] = f
        c = a["counts"]
        usage._add(f["counts"], c)  # pylint: disable=protected-access
        for k, v in (c.get("extra") or {}).items():
            f["extra"][k] = f["extra"].get(k, 0) + int(v or 0)
        req = int(c.get("requests") or 0)
        f["attribution"][a["attribution"]] = f["attribution"].get(a["attribution"], 0) + req
        f["surfaces"].add(a["surface"])
        f["sessions"] |= a["sessions"]
        f["sessions_count"] += int(a.get("sessions_count") or 0)
        if a.get("client_version"):
            f["client_versions"].add(a["client_version"])
        if a.get("agent_name"):
            f["agent_names"].add(a["agent_name"])
        mkey = a.get("model") or "unspecified"
        m = usage._model_bucket(f["by_model"], mkey, a["surface"], a.get("publisher"))  # pylint: disable=protected-access
        usage._add(m, c)  # pylint: disable=protected-access
    return facts


def _revision(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]


def fact_id(granularity: str, bucket: dt.datetime, dims: dict) -> str:
    key = json.dumps(["v2", granularity, iso(bucket), [[d, dims[d]] for d in sorted(dims)]],
                     separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def format_fact(f: dict, granularity: str, pricing, *, computed_at: str, include_billing: bool) -> dict:
    dims = f["dims"]
    c = f["counts"]
    person = dims.get("user")
    row: dict = {"object": "usage_fact", "fact_id": fact_id(granularity, f["bucket"], dims),
                 "bucket_start": iso(f["bucket"]), "bucket_end": iso(_next_bucket(f["bucket"], granularity)),
                 "granularity": granularity}
    if "user" in dims:
        row.update(email=person, uid=identity.uid_for(person) if person else None,
                   principal_type=principal_type(person))
    for d in DIMENSIONS:
        if d != "user" and d in dims:
            row[d] = dims[d]
    if "client" in dims and f["client_versions"]:
        row["client_versions"] = sorted(f["client_versions"])
    if "agent" in dims and f["agent_names"]:
        row["agent_names"] = sorted(f["agent_names"])
    if "surface" not in dims:
        row["surfaces"] = sorted(f["surfaces"])
    if "model" not in dims:
        row["models"] = sorted(f["by_model"])
    for k in usage.PUBLIC_COUNTERS:
        row[k] = int(c.get(k) or 0)
    row["uncached_input_tokens"] = max(0, row["input_tokens"] - row["cached_tokens"] - row["cache_write_tokens"])
    for k, new in LONG_RENAMES.items():
        row[new] = int(c.get(k) or 0)
    ex = f["extra"]
    row["cache_write_5m_tokens"] = int(ex.get("cache_write_5m_tokens") or 0)
    row["cache_write_1h_tokens"] = int(ex.get("cache_write_1h_tokens") or 0)
    row["failed_requests"] = int(ex.get(pricing_svc.FAILED_REQUESTS) or 0)
    row["provider_metering"] = pricing_svc.provider_metering({"extra": ex})
    by_mod = {}
    for m in usage.MODALITIES:
        i, o = int(ex.get("%s_input_tokens" % m) or 0), int(ex.get("%s_output_tokens" % m) or 0)
        if i or o:
            by_mod[m] = {"input_tokens": i, "output_tokens": o}
    row["by_modality"] = by_mod
    row["by_traffic"] = usage.traffic_view(c)
    samples = int(ex.get("latency_samples") or 0)
    row["latency_ms_avg"] = int(round(ex.get("latency_ms_sum", 0) / samples)) if samples else None
    sess_n = len(f["sessions"]) if f["sessions"] else int(f.get("sessions_count") or 0)
    row["sessions"] = sess_n if sess_n > 0 else None
    row["attribution"] = dict(sorted(f["attribution"].items()))
    # Gemini Enterprise (per-seat licence) buckets carry no tokens and no list cost; anything with tokens is priced.
    priced_models = {m: rec for m, rec in f["by_model"].items()
                     if rec.get("surface") != "gemini_enterprise" or int(rec.get("total_tokens") or 0) > 0}
    bases = sorted({pricing_svc.cost_basis(m, rec, pricing) for m, rec in f["by_model"].items()})
    cost, partial = (pricing_svc.estimate_cost({"by_model": priced_models}, pricing) if priced_models else (None, False))
    row["list_cost"] = cost
    row["cost_partial"] = partial
    row["currency"] = pricing.currency if (pricing is not None and cost is not None) else None
    row["cost_basis"] = bases[0] if len(bases) == 1 else "mixed"
    qb = pricing_svc.quota_breakdown({"by_model": f["by_model"]}, pricing)
    has_inc = qb["included_quota"]["requests"] > 0 or qb["included_quota"]["total_tokens"] > 0
    has_ov = qb["overage"]["requests"] > 0 or qb["overage"]["total_tokens"] > 0
    is_agy = ("antigravity" in f["surfaces"] or usage.INCLUDED_QUOTA_TRAFFIC in row["by_traffic"]
              or usage.OVERAGE_TRAFFIC in row["by_traffic"])
    if has_inc and has_ov:
        qtype = "mixed"
    elif has_inc:
        qtype = "included_quota"
    elif has_ov and is_agy:
        qtype = "overage"
    else:
        qtype = None
    row["quota_type"] = qtype
    row["quota_breakdown"] = qb
    lines = []
    for m, rec in sorted(priced_models.items()):
        for ln in pricing_svc.cost_lines(m, rec, pricing):
            lines.append(dict(ln, model=m))
    if include_billing:
        row["billing"] = lines
    row["revision"] = _revision({k: v for k, v in row.items() if k not in ("fact_id",)})
    row["computed_at"] = computed_at
    return row


# ---------------------------------------------------------------------------
# Compute (cached) + handlers
# ---------------------------------------------------------------------------

def _filters(ctx) -> dict:
    p = ctx.params
    surface = (p.get("surface") or "").strip().lower()
    if surface in ("", "all"):
        surface = ""
    elif surface not in ("antigravity", "gemini_platform", "gemini_enterprise"):
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, antigravity, gemini_platform, "
                       "gemini_enterprise.")
    raw_email = (p.get("email") or "").strip()
    email = (identity.person_key(raw_email) or raw_email.lower()) if raw_email else ""
    if raw_email and not identity.is_person_key(email):
        raise ApiError("bad_request", "Parameter 'email' must be a valid email or workforce principal.")
    return {"surface": surface, "email": email, "project": (p.get("project") or "").strip().lower(),
            "model": (p.get("model") or "").strip().lower()}


def compute_facts(ctx, start, end, granularity: str, group_by: tuple[str, ...], *, filters: dict | None = None,
                  fresh: bool = False, include_billing: bool = True) -> dict:
    filters = filters or {}
    surfaces = [filters["surface"]] if filters.get("surface") else None

    ran = []

    def compute():
        ran.append(True)
        sub = ctx.child()
        got = collect_atoms(sub, start, end, surfaces=surfaces, fresh=fresh,
                            granularity=granularity, group_by=group_by, filters=filters)
        got["degraded"] = sorted(sub.degraded)
        got["ok"] = any(v != "unavailable" for v in (got.get("token_sources") or {}).values())
        return got, set(sub.sources), list(sub.warnings), iso(dt.datetime.now(UTC))

    ckey = ("usage_facts_atoms", ctx.version, tuple(ctx.projects), iso(start), iso(end),
            granularity, tuple(sorted(group_by)),
            tuple(sorted(surfaces or ())), filters.get("email") or "", filters.get("project") or "",
            filters.get("model") or "", usage.agy_included_quota_values(ctx))
    cache = getattr(ctx.app, "cache", None)
    ttl = usage._usage_cache_ttl(ctx)  # pylint: disable=protected-access
    if cache is not None and ttl > 0 and not fresh:
        (got, sources, warnings, computed_at), cached = cache.get_or_compute(
            ckey, ttl, compute, cacheable=lambda item: bool(item[0].get("ok")) and not bool(item[0].get("degraded")))
        if cached:
            usage._heavy_budget_for(cache).touch(ckey)  # pylint: disable=protected-access
        elif got.get("ok") and not got.get("degraded"):
            usage._track_heavy_cache_entry(ctx, cache, ckey, usage._estimate_facts_atoms_bytes(got))  # pylint: disable=protected-access
    else:
        got, sources, warnings, computed_at = compute()
        if cache is not None and ttl > 0 and got.get("ok") and not got.get("degraded"):
            cache.set(ckey, (got, sources, warnings, computed_at), ttl)
            usage._track_heavy_cache_entry(ctx, cache, ckey, usage._estimate_facts_atoms_bytes(got))  # pylint: disable=protected-access
    for s in sources:
        ctx.add_source(s)
    for w in warnings:
        ctx.warn(w["source"], w["code"], w["message"])
    if hasattr(ctx, "degraded"):
        ctx.degraded |= set(got.get("degraded") or ())

    atoms = [a for a in got["atoms"] if start <= a["ts"] < end]
    if filters.get("email"):
        atoms = [a for a in atoms if a["person"] == filters["email"]]
    if filters.get("project"):
        atoms = [a for a in atoms if (a["project"] or "") == filters["project"]]
    if filters.get("model"):
        atoms = [a for a in atoms if (a["model"] or "") == filters["model"]]

    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    pricing = pricing_svc.resolve_pricing(ctx, policy)
    facts = aggregate(atoms, granularity, group_by)
    rows = [format_fact(f, granularity, pricing, computed_at=computed_at, include_billing=include_billing)
            for f in facts.values()]
    rows.sort(key=lambda r: (r["bucket_start"], str(r.get("email") or "~"), str(r.get("surface") or ""),
                             str(r.get("project") or ""), str(r.get("model") or ""), r["fact_id"]))
    attribution: dict = {}
    for a in atoms:
        attribution[a["attribution"]] = attribution.get(a["attribution"], 0) + int(a["counts"].get("requests") or 0)
    costs = [r["list_cost"] for r in rows if r["list_cost"] is not None]
    computed_dt = timeutil.parse_rfc3339(computed_at) or dt.datetime.now(UTC)
    return {
        "rows": rows,
        "range": {"start_time": iso(start), "end_time": iso(end), "granularity": granularity, "timezone": "UTC"},
        "group_by": list(group_by),
        "currency": pricing.currency if pricing is not None else None,
        "pricing_source": pricing_svc.source_summary(pricing),
        "data_refreshed_at": computed_at,
        "data_complete_through": iso(min(end, _floor(computed_dt - SETTLE_DELAY, "hour"))),
        "summary": {"facts": len(rows), "total_requests": sum(r["requests"] for r in rows),
                    "total_tokens": sum(r["total_tokens"] for r in rows),
                    "total_list_cost": round(sum(costs), 6) if costs else None,
                    "quota_breakdown": pricing_svc.merge_quota_breakdowns(
                        [r["quota_breakdown"] for r in rows],
                        exclude_included_quota=bool(pricing.exclude_included_quota),
                    )},
        "telemetry": {"attribution": attribution, "token_sources": got["token_sources"],
                      "telemetry_ok": bool(got.get("ok", True)),
                      "degraded_sources": list(got.get("degraded") or ()),
                      "truncated": bool(got["truncated"]), "cache_hit": not ran,
                      "excluded_duplicate_requests": {
                          "antigravity_origin": int(got.get("excluded_agy_origin_requests") or 0)}},
    }


def _bool(raw, default: bool) -> bool:
    if raw is None or str(raw).strip() == "":
        return default
    return str(raw).strip().lower() in ("1", "true", "yes")


def list_facts(ctx) -> dict:
    """GET /v1/usage/facts"""
    granularity = (ctx.params.get("granularity") or "day").strip().lower()
    if granularity not in GRANULARITIES:
        raise ApiError("bad_request", "Parameter 'granularity' must be 'hour', 'day', or 'month'.")
    start, end = parse_window(ctx.params, granularity)
    group_by = parse_group_by(ctx.params.get("group_by"))
    include = {p.strip().lower() for p in str(ctx.params.get("include") or "billing").split(",") if p.strip()}
    res = compute_facts(ctx, start, end, granularity, group_by, filters=_filters(ctx),
                        fresh=_bool(ctx.params.get("fresh"), False), include_billing="billing" in include)
    page = paginate_list(res.pop("rows"), ctx.params, default_limit=500, max_limit=1000)
    page.update(res)
    return page


# ---------------------------------------------------------------------------
# Lightweight distinct-months discovery: GET /v1/usage/months (L1-01)
# ---------------------------------------------------------------------------

def _bq_distinct_months_table(ctx, src, start: dt.datetime, end: dt.datetime, *,
                              extra_where: str | None = None, extra_cols: tuple[str, ...] = ()) -> set[str]:
    """Runs a tiny DISTINCT YYYY-MM query in BigQuery (no QUALIFY, minimal columns, <= 24 rows)."""
    tcol = src.time_column()
    cols = (tcol, "logName") + tuple(extra_cols)
    sql = (
        "WITH %s\n"
        "SELECT DISTINCT FORMAT_TIMESTAMP('%%Y-%%m', t.%s) AS ym FROM m_src t"
        % (src.cte("m_src", start="w_start", end="w_end", extra_where=extra_where, columns=cols, dedup=False),
           quote_ident(tcol))
    )
    rows = ctx.query(sql, usage._window_params(start, end), "usage")  # pylint: disable=protected-access
    months: set[str] = set()
    for r in rows:
        ym = str(r.get("ym") or "").strip()
        if YM_RE.match(ym):
            months.add(ym)
    return months


def _surface_months_bq(ctx, surface: str, start: dt.datetime, end: dt.datetime, *, fresh: bool = False) -> tuple[set[str], str]:
    sources: list[tuple] = []
    if surface == "antigravity":
        for s in usage._sources_of(ctx.audit_source(AGY_SINK, optional=True, fresh=fresh)):  # pylint: disable=protected-access
            sources.append((s, None, ()))
    elif surface == "gemini_platform":
        inf_srcs = usage._sources_of(ctx.audit_source(VERTEX_INFERENCE_SINK, optional=True, fresh=fresh))  # pylint: disable=protected-access
        for s in inf_srcs:
            sources.append((s, None, ()))
        if not inf_srcs:
            for s in usage._sources_of(ctx.audit_source(AUDIT_DATA_ACCESS, optional=True, fresh=fresh)):  # pylint: disable=protected-access
                svc_col = expr("t", s.schema, "protopayload_auditlog.serviceName", cast="STRING")
                extra = ("%s = 'aiplatform.googleapis.com'" % svc_col) if svc_col else None
                sources.append((s, extra, ("protopayload_auditlog",)))
    elif surface == "gemini_enterprise":
        for s in usage._sources_of(ctx.audit_source(GE_ACTIVITY, optional=True, fresh=fresh)):  # pylint: disable=protected-access
            sources.append((s, None, ()))
        for s in usage._sources_of(ctx.audit_source(GE_MESSAGE, optional=True, fresh=fresh)):  # pylint: disable=protected-access
            sources.append((s, None, ()))
    if not sources:
        return set(), "unavailable"
    tasks = {
        s.label: (lambda one=s, ew=extra, ec=ecols: _bq_distinct_months_table(ctx, one, start, end,
                                                                              extra_where=ew, extra_cols=ec))
        for s, extra, ecols in sources
    }
    res = ctx.run(tasks)
    months: set[str] = set()
    any_ok = False
    had_cost_limit = False
    for s, _, _ in sources:
        ok, val = res.get(s.label, (False, None))
        if ok:
            any_ok = True
            months.update(val)
            ctx.add_source(s.label)
        else:
            if getattr(val, "kind", None) in ("cost_limit", "timeout"):
                had_cost_limit = True
            usage.warn_bq_error(ctx, s.label, val, "%s active months" % surface)
    if not any_ok:
        return set(), ("cost_limit" if had_cost_limit else "unavailable")
    return months, ("requests_only" if surface == "gemini_enterprise" else "logs")


def _surface_months_logging(ctx, surface: str, start: dt.datetime, end: dt.datetime) -> tuple[set[str], str]:
    months: set[str] = set()
    if surface == "antigravity":
        atoms, _ = _agy_logging(ctx, {p: (start, end) for p in ctx.projects})
        for a in atoms:
            if isinstance(a.get("ts"), dt.datetime):
                months.add(a["ts"].astimezone(UTC).strftime("%Y-%m"))
        ctx.add_source("api:logging.entries")
        return months, "logs"
    if surface == "gemini_platform":
        inf, aud, _ = usage._logging_vertex(ctx, start, end, need_audit=True)  # pylint: disable=protected-access
        for r in (inf or ()):
            ts = r.get("log_ts") or r.get("ts")
            if isinstance(ts, dt.datetime):
                months.add(ts.astimezone(UTC).strftime("%Y-%m"))
        for r in (aud or ()):
            ts = r.get("ts") or r.get("minute")
            if isinstance(ts, dt.datetime) and not r.get("failed"):
                months.add(ts.astimezone(UTC).strftime("%Y-%m"))
        ctx.add_source("api:logging.entries")
        return months, "logs"
    return set(), "unavailable"


def _parse_months_window(params: dict, now: dt.datetime | None = None) -> tuple[dt.date, dt.date, dt.datetime, dt.datetime]:
    now = (now or dt.datetime.now(UTC)).astimezone(UTC)
    d0, d1 = _parse_date(params, "start"), _parse_date(params, "end")
    raw_days = (params.get("days") or "").strip()
    if d0 is not None or d1 is not None:
        end_d = d1 or now.date()
        start_d = d0 or (end_d - dt.timedelta(days=364))
        if end_d < start_d:
            raise ApiError("bad_request", "The time window is empty (end must be on or after start).")
        if (end_d - start_d).days + 1 > 732:
            raise ApiError("bad_request", "The time window is limited to 732 days.")
    else:
        days = 365
        if raw_days:
            try:
                days = int(raw_days)
            except ValueError:
                raise ApiError("bad_request", "Parameter 'days' must be an integer between 1 and %d." % MONTHS_MAX_DAYS)
            if days < 1 or days > MONTHS_MAX_DAYS:
                raise ApiError("bad_request", "Parameter 'days' must be between 1 and %d." % MONTHS_MAX_DAYS)
        end_d = now.date()
        start_d = end_d - dt.timedelta(days=days - 1)
    start_ts = dt.datetime.combine(start_d, dt.time.min, tzinfo=UTC)
    end_ts = dt.datetime.combine(end_d + dt.timedelta(days=1), dt.time.min, tzinfo=UTC)
    return start_d, end_d, start_ts, end_ts


def list_months(ctx) -> dict:
    """GET /v1/usage/months: lightweight distinct active YYYY-MM months per AI surface."""
    surface = (ctx.params.get("surface") or "").strip().lower()
    if surface in ("", "all"):
        wanted = ("antigravity", "gemini_platform", "gemini_enterprise")
    elif surface in ("antigravity", "gemini_platform", "gemini_enterprise"):
        wanted = (surface,)
    else:
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, antigravity, gemini_platform, "
                       "gemini_enterprise.")
    start_d, end_d, start_ts, end_ts = _parse_months_window(ctx.params)
    fresh = _bool(ctx.params.get("fresh"), False)
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    skip_log = usage._skip_logging_fanout(ctx)  # pylint: disable=protected-access

    ran = []

    def compute():
        ran.append(True)
        sub = ctx.child()
        by_surface: dict[str, set[str]] = {s: set() for s in ("antigravity", "gemini_platform", "gemini_enterprise")}
        token_sources: dict[str, str] = {}

        def _one(surf: str):
            if mode in ("auto", "bigquery"):
                m, kind = _surface_months_bq(sub, surf, start_ts, end_ts, fresh=fresh)
                if kind == "cost_limit":
                    return set(), "unavailable"
                if kind != "unavailable" or mode == "bigquery" or skip_log:
                    return m, kind
            if mode == "logging" or (mode == "auto" and not skip_log):
                try:
                    return _surface_months_logging(sub, surf, start_ts, end_ts)
                except GcpError as err:
                    sub.warn_error("api:logging.entries", err, "%s active months" % surf)
            return set(), "unavailable"

        res = sub.run({s: (lambda sf=s: _one(sf)) for s in wanted})
        for surf in wanted:
            ok, val = res.get(surf, (False, None))
            if ok:
                mset, kind = val
                by_surface[surf] = set(mset)
                token_sources[surf] = kind
            else:
                sub.warn_error(surf, val, "%s active months" % surf)
                token_sources[surf] = "unavailable"
        degraded = sorted(sub.degraded)
        ok_any = any(v != "unavailable" for v in token_sources.values())
        return ({
            "by_surface": {k: sorted(v, reverse=True) for k, v in by_surface.items()},
            "token_sources": token_sources,
            "ok": ok_any,
            "degraded": degraded,
        }, set(sub.sources), list(sub.warnings), iso(dt.datetime.now(UTC)))

    ckey = ("usage_months", ctx.version, tuple(ctx.projects), start_d.isoformat(), end_d.isoformat(), wanted)
    cache = getattr(ctx.app, "cache", None)
    ttl = max(usage._usage_cache_ttl(ctx), 600.0)  # pylint: disable=protected-access
    if cache is not None and ttl > 0 and not fresh:
        (got, sources, warnings, computed_at), _ = cache.get_or_compute(
            ckey, ttl, compute, cacheable=lambda item: bool(item[0].get("ok")) and not bool(item[0].get("degraded")),
        )
    else:
        got, sources, warnings, computed_at = compute()
        if cache is not None and ttl > 0 and got.get("ok") and not got.get("degraded"):
            cache.set(ckey, (got, sources, warnings, computed_at), ttl)
    for s in sources:
        ctx.add_source(s)
    for w in warnings:
        ctx.warn(w["source"], w["code"], w["message"])
    if hasattr(ctx, "degraded"):
        ctx.degraded |= set(got.get("degraded") or ())

    by_surf_out = got["by_surface"]
    month_surfaces: dict[str, set[str]] = {}
    for surf, mlist in by_surf_out.items():
        for ym in mlist:
            month_surfaces.setdefault(ym, set()).add(surf)
    all_months = sorted(month_surfaces.keys(), reverse=True)
    return {
        "object": "usage_months",
        "months": all_months,
        "by_surface": by_surf_out,
        "data": [{"month": ym, "surfaces": sorted(month_surfaces[ym])} for ym in all_months],
        "range": {
            "start": start_d.isoformat(),
            "end": end_d.isoformat(),
            "days": (end_d - start_d).days + 1,
            "timezone": "UTC",
        },
        "telemetry": {
            "token_sources": got["token_sources"],
            "telemetry_ok": bool(got.get("ok")),
            "degraded_sources": list(got.get("degraded") or ()),
            "cache_hit": not ran,
        },
        "data_refreshed_at": computed_at,
    }


# -- Daily JSONL exports -------------------------------------------------------

def _export_day(export_id: str) -> dt.date:
    m = EXPORT_ID_RE.match(export_id or "")
    if not m:
        raise ApiError("not_found", "Unknown export id. Expected usage-facts-hourly-YYYY-MM-DD.", status=404)
    try:
        return dt.date.fromisoformat(m.group(1))
    except ValueError:
        raise ApiError("not_found", "Unknown export id.", status=404)


def _export_entry(day: dt.date, now: dt.datetime) -> dict:
    start = dt.datetime.combine(day, dt.time.min, tzinfo=UTC)
    end = start + dt.timedelta(days=1)
    eid = "usage-facts-hourly-%s" % day.isoformat()
    return {"object": "usage_export", "id": eid, "period_start": iso(start), "period_end": iso(end),
            "granularity": "hour", "group_by": list(EXPORT_GROUP_BY), "format": "jsonl",
            "status": "complete" if end <= now - SETTLE_DELAY else "partial",
            "download_path": "/v1/usage/exports/%s/download" % eid}


def list_exports(ctx) -> dict:
    """GET /v1/usage/exports?after=&before= (RFC 3339 or YYYY-MM-DD; default the last 7 UTC days)."""
    now = dt.datetime.now(UTC)

    def day_of(key: str):
        raw = (ctx.params.get(key) or "").strip()
        if not raw:
            return None
        if timeutil.DATE_RE.match(raw):
            try:
                return dt.date.fromisoformat(raw)
            except ValueError:
                raise ApiError("bad_request", "Parameter '%s' must be RFC 3339 or YYYY-MM-DD." % key)
        if "T" in raw or "t" in raw:
            ts = timeutil.parse_rfc3339(raw)
            if ts is not None:
                return ts.astimezone(UTC).date()
        raise ApiError("bad_request", "Parameter '%s' must be RFC 3339 or YYYY-MM-DD." % key)

    before = day_of("before") or (now.date() + dt.timedelta(days=1))   # exclusive
    after = day_of("after") or (before - dt.timedelta(days=7))
    if before <= after:
        raise ApiError("bad_request", "Parameter 'before' must be after 'after'.")
    if (before - after).days > 400:
        raise ApiError("bad_request", "The export listing window is limited to 400 days.")
    oldest = now.date() - dt.timedelta(days=EXPORT_MAX_AGE_DAYS)
    days = [after + dt.timedelta(days=i) for i in range((before - after).days)
            if oldest <= after + dt.timedelta(days=i) <= now.date()]
    page = paginate_list([_export_entry(d, now) for d in days], ctx.params, default_limit=100, max_limit=400)
    page["range"] = {"after": after.isoformat(), "before": before.isoformat(), "timezone": "UTC"}
    return page


def download_export(ctx):
    """GET /v1/usage/exports/{export_id}/download -> application/x-ndjson, one hourly fact per line."""
    day = _export_day(ctx.path_params.get("export_id") or "")
    now = dt.datetime.now(UTC)
    if day > now.date():
        raise ApiError("not_found", "This export period has not started yet.", status=404)
    if (now.date() - day).days > EXPORT_MAX_AGE_DAYS:
        # WS3-02: same window as GET /v1/usage/exports (an export that is never listed is not downloadable either).
        raise ApiError("not_found", "This export period is outside the %d-day export window." % EXPORT_MAX_AGE_DAYS,
                       status=404)
    project_f = ctx.selected_project
    if project_f != "all" and project_f not in ctx.all_projects:
        raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % project_f)
    start = dt.datetime.combine(day, dt.time.min, tzinfo=UTC)
    export_filters = {"project": project_f} if project_f != "all" else None
    res = compute_facts(ctx, start, start + dt.timedelta(days=1), "hour", EXPORT_GROUP_BY,
                        filters=export_filters, fresh=_bool(ctx.params.get("fresh"), False), include_billing=True)
    entry = _export_entry(day, now)
    tel = res.get("telemetry") or {}
    reasons = []
    if entry["status"] == "partial":
        reasons.append("window_unsettled")
    if not tel.get("telemetry_ok", True):
        reasons.append("telemetry_unavailable")
    if tel.get("degraded_sources"):
        reasons.append("degraded_sources")
    if tel.get("truncated"):
        reasons.append("truncated")
    status = "partial" if reasons else "complete"
    lines = [json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":")) for r in res["rows"]]
    body = ("\n".join(lines) + "\n") if lines else ""
    revision = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
    export_id_hdr = "%s:%s" % (entry["id"], project_f) if project_f != "all" else entry["id"]
    filename = "%s-%s.jsonl" % (entry["id"], project_f) if project_f != "all" else "%s.jsonl" % entry["id"]
    headers = [("X-Usage-Export-Id", export_id_hdr), ("X-Usage-Export-Status", status),
               ("X-Usage-Export-Revision", revision), ("X-Data-Refreshed-At", res["data_refreshed_at"] or ""),
               ("Content-Disposition", 'attachment; filename="%s"' % filename)]
    if reasons:
        headers.append(("X-Usage-Export-Warning", ",".join(reasons)))
    return RawResponse(body, "application/x-ndjson; charset=utf-8", headers)
