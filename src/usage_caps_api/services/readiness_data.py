"""Readiness categories `bigquery` and `logging`: datasets, existing AI log tables (adoption), freshness, Log Router
sinks (project + aggregated org/folder sinks, adoption, writer access, disabled sinks), the `_Default` sink, Data
Access audit log configuration for Gemini Platform and Gemini Platform inference request metadata logging
(`aiplatform.googleapis.com/inference_request`, the per-request token source of Gemini Platform usage).

Costs are computed from log token counts x official Cloud Billing Catalog SKU prices, so no Cloud Billing export is
detected or required.

Adoption-first: when a customer environment already routes the needed logs somewhere (an existing dataset holding
`businessaicode_googleapis_com_inference_response*` tables, an aggregated organization sink, a Pub/Sub sink), the checks
recommend reusing it with the exact config values / install flags instead of creating duplicates.
"""

from __future__ import annotations

import re
import time
import urllib.parse

from . import vertex_logging as vlog
from .readiness_core import (BQ_V2, CRM_V1, CRM_V3, DOCS, LOGGING_V2, PUBSUB_V1, check, cmd_enable, crm_disabled,
                             crm_disabled_skip, q, skipped)

VERTEX_INFERENCE_LOG = "aiplatform.googleapis.com/inference_request"
VERTEX_INFERENCE_TABLE = "aiplatform_googleapis_com_inference_request"

# Table prefixes per surface, in order of preference (the first prefix with tables is used for freshness).
AI_TABLES = {
    "antigravity": ("businessaicode_googleapis_com_inference_response",),
    "gemini_platform": (VERTEX_INFERENCE_TABLE, "cloudaudit_googleapis_com_data_access"),
    "gemini_enterprise": ("discoveryengine_googleapis_com_gen_ai_user_message",
                          "discoveryengine_googleapis_com_gemini_enterprise_user_activity"),
}
NEEDED_LOGS = {
    "antigravity": ("businessaicode.googleapis.com/inference_response",),
    # Tokens come from inference_request; per-user attribution of Gemini Platform calls also needs the Data Access audit log.
    "gemini_platform": (VERTEX_INFERENCE_LOG, "cloudaudit.googleapis.com/data_access"),
    "gemini_enterprise": ("discoveryengine.googleapis.com/gen_ai_user_message",
                          "discoveryengine.googleapis.com/gemini_enterprise_user_activity"),
}
# Surfaces where routing ANY one of the listed logs is enough (the others are complementary).
ANY_OF_KINDS = ("gemini_enterprise",)
# Logs pushed to the hub topic for real-time enforcement.
REALTIME_LOGS = ("businessaicode.googleapis.com/inference_response", VERTEX_INFERENCE_LOG)
FRESH_DAYS = 7
MAX_DATASETS = 50
MAX_SINKS_ACCESS = 10
WRITER_DATASET_ROLES = ("WRITER", "OWNER", "roles/bigquery.dataEditor", "roles/bigquery.dataOwner",
                        "roles/bigquery.admin")
WRITER_PROJECT_ROLES = ("roles/bigquery.dataEditor", "roles/bigquery.dataOwner", "roles/bigquery.admin",
                        "roles/editor", "roles/owner")
PUBLISHER_ROLES = ("roles/pubsub.publisher", "roles/pubsub.editor", "roles/pubsub.admin", "roles/editor",
                   "roles/owner")

AI_LOG_FILTER = (
    'log_id("businessaicode.googleapis.com/inference_response") OR '
    'log_id("aiplatform.googleapis.com/inference_request") OR '
    '(log_id("cloudaudit.googleapis.com/data_access") AND protoPayload.serviceName="aiplatform.googleapis.com") OR '
    'log_id("discoveryengine.googleapis.com/gemini_enterprise_user_activity") OR '
    'log_id("discoveryengine.googleapis.com/gen_ai_user_message")'
)
REALTIME_FILTER = ('log_id("businessaicode.googleapis.com/inference_response") OR '
                   'log_id("aiplatform.googleapis.com/inference_request")')


def sink_name(run) -> str:
    return "%s-ai-logs" % run.service_name


def dataset_projects(run) -> list[str]:
    """Projects that host the audit dataset: the central audit project, or every project (legacy mode)."""
    return [run.dataset_project] if run.central else list(run.projects)


# ---------------------------------------------------------------------------
# BigQuery helpers
# ---------------------------------------------------------------------------

def _list_datasets(run, pid: str):
    items, _ = run.paginate("%s/projects/%s/datasets" % (BQ_V2, urllib.parse.quote(pid, safe="")), "datasets",
                            params={"maxResults": 200}, max_pages=2, project_hint=pid)
    names = [str((d.get("datasetReference") or {}).get("datasetId") or "") for d in items]
    return [n for n in names if n]


def _list_tables(run, pid: str, dataset: str) -> list[str]:
    items, _ = run.paginate("%s/projects/%s/datasets/%s/tables" % (BQ_V2, urllib.parse.quote(pid, safe=""),
                                                                   urllib.parse.quote(dataset, safe="")),
                            "tables", params={"maxResults": 1000}, max_pages=3, project_hint=pid)
    return [str((t.get("tableReference") or {}).get("tableId") or "") for t in items if t.get("tableReference")]


def _classify(tables: list[str]) -> dict:
    """{kind: latest_table_id} for AI log tables (sharded `_YYYYMMDD` or partitioned). The first prefix of a kind
    with tables wins (Gemini Platform: the inference_request token log before the Data Access audit log)."""
    out = {}
    for kind, prefixes in AI_TABLES.items():
        for prefix in prefixes:
            hits = [t for t in tables if t == prefix or t.startswith(prefix + "_")]
            if hits:
                out[kind] = sorted(hits)[-1]
                break
    return out


def scan_project_tables(run, pid: str):
    """({dataset: {kind: latest_table}}, err). Memoized per project."""
    cached = run.fact(pid, "ai_tables")
    if cached is not None:
        return cached, None
    try:
        datasets = _list_datasets(run, pid)
    except Exception as err:  # pylint: disable=broad-except
        return None, err
    datasets = sorted(datasets, key=lambda n: (0 if n == run.dataset else 1, n))
    datasets = datasets[:MAX_DATASETS]
    res = run.parallel({ds: (lambda d=ds: _list_tables(run, pid, d)) for ds in datasets})
    ai = {}
    for ds in datasets:
        ok, tables = res.get(ds, (False, None))
        if not ok or not tables:
            continue
        kinds = _classify(tables)
        if kinds:
            ai[ds] = kinds
    run.set_fact(pid, "ai_tables", ai)
    run.set_fact(pid, "datasets", datasets)
    return ai, None


def _table_meta(run, pid: str, dataset: str, table: str):
    return run.try_call("GET", "%s/projects/%s/datasets/%s/tables/%s" % (
        BQ_V2, urllib.parse.quote(pid, safe=""), urllib.parse.quote(dataset, safe=""),
        urllib.parse.quote(table, safe="")), project_hint=pid)


# ---------------------------------------------------------------------------
# bigquery category (per project)
# ---------------------------------------------------------------------------

def bigquery_checks(run, pid: str) -> list[dict]:
    if not getattr(run, "use_bigquery", True):
        return [check("bq.mode", "bigquery", "info", "BigQuery 미사용 (logging 모드)",
                      "BigQuery disabled (logging mode)",
                      "usage_source=logging: BigQuery dataset, tables, and Log Router sinks are not required; "
                      "usage logs are read directly from Cloud Logging.",
                      data={"usage_source": "logging", "not_needed": True})]
    out = []
    hosts_dataset = pid in dataset_projects(run)
    if hosts_dataset:
        out.append(dataset_exists_check(run, pid))
    out.extend(_ai_tables_checks(run, pid, hosts_dataset))
    return out


def dataset_exists_check(run, pid: str) -> dict:
    title = ("감사 로그 BigQuery 데이터세트", "Audit BigQuery dataset")
    meta, err = run.dataset_meta(pid, run.dataset)
    cmd = "bq --project_id=%s mk --dataset --location=%s %s:%s" % (pid, run.dataset_location, pid, run.dataset)
    if err is not None:
        if err.kind == "not_found":
            run.set_fact(pid, "dataset_exists", False)
            return check("bq.dataset.exists", "bigquery", "warn", *title,
                         "Dataset %s:%s does not exist yet; prepare.sh creates it in %s (or adopt an existing dataset "
                         "with --reuse-dataset PROJECT:DATASET)." % (pid, run.dataset, run.dataset_location),
                         impact=["usage"], commands=[cmd], auto_fixable=True)
        cmds = [cmd_enable(pid, ["bigquery.googleapis.com"])] if run.api_enabled(pid, "bigquery.googleapis.com") is False else []
        return skipped("bq.dataset.exists", "bigquery", *title, err, what="dataset %s:%s" % (pid, run.dataset),
                       commands=cmds)
    loc = str((meta or {}).get("location") or "")
    run.set_fact(pid, "dataset_exists", True)
    run.set_fact(pid, "dataset_location", loc)
    kms = ((meta or {}).get("defaultEncryptionConfiguration") or {}).get("kmsKeyName")
    return check("bq.dataset.exists", "bigquery", "pass", *title,
                 "Dataset %s:%s exists in %s%s." % (pid, run.dataset, loc or "?", " (CMEK)" if kms else ""),
                 data={"location": loc, "cmek": bool(kms)})


def _ai_tables_checks(run, pid: str, hosts_dataset: bool) -> list[dict]:
    title = ("기존 AI 로그 테이블 탐지", "Existing AI log tables")
    ai, err = scan_project_tables(run, pid)
    if err is not None:
        return [skipped("bq.ai_tables.discovered", "bigquery", *title, err,
                        what="BigQuery datasets of %s (bigquery.datasets.get / tables.list)" % pid)]
    out = []
    configured = ai.get(run.dataset) if hosts_dataset else None
    others = {ds: kinds for ds, kinds in ai.items() if not (hosts_dataset and ds == run.dataset)}
    data = {"datasets": {ds: sorted(k) for ds, k in ai.items()}}
    if configured:
        out.append(check("bq.ai_tables.discovered", "bigquery", "pass", *title,
                         "Configured dataset %s:%s already holds AI log tables (%s)." % (
                             pid, run.dataset, ", ".join(sorted(configured))), data=data))
    elif others:
        best = sorted(others.items(), key=lambda kv: (-len(kv[1]), kv[0]))[0][0]
        adopt = {"workspace.audit_dataset": best}
        if run.central or not run.is_hub(pid):
            adopt["workspace.audit_project"] = pid
        flag = "--reuse-dataset %s:%s" % (pid, best)
        data["adopt"] = {"config": adopt, "install_flag": flag,
                         "env": {"AUDIT_DATASET_ID": best, "AUDIT_PROJECT_ID": pid}}
        out.append(check("bq.ai_tables.discovered", "bigquery", "warn" if hosts_dataset else "info", *title,
                         "AI log tables already exist in %s:%s (%s)%s. Reuse it instead of creating a duplicate: set "
                         "%s (install flag %s)." % (
                             pid, best, ", ".join(sorted(others[best])),
                             "" if not hosts_dataset else ", not in the configured dataset %s" % run.dataset,
                             ", ".join("%s=%s" % kv for kv in adopt.items()), flag),
                         impact=["usage"], data=data))
        run.set_fact(pid, "adopt_dataset", "%s:%s" % (pid, best))
    else:
        out.append(check("bq.ai_tables.discovered", "bigquery", "info", *title,
                         "No AI log tables found in %s (scanned %d dataset(s))." % (
                             pid, len(run.fact(pid, "datasets") or [])), data=data))
    if hosts_dataset:
        tables = configured or {}
        if not tables and others:
            # Freshness of the adoptable dataset tells whether reuse brings recent data.
            best = run.fact(pid, "adopt_dataset", "").split(":", 1)[-1]
            tables = others.get(best, {})
            ds_name = best
        else:
            ds_name = run.dataset
        out.extend(_freshness(run, pid, ds_name, tables))
    return out


def _freshness(run, pid: str, dataset: str, tables: dict) -> list[dict]:
    out = []
    now_ms = time.time() * 1000
    for kind in AI_TABLES:
        cid = "bq.freshness.%s" % kind
        title = ("%s 로그 최신성" % kind, "%s log freshness" % kind)
        table = tables.get(kind)
        if not table:
            out.append(check(cid, "bigquery", "info", *title,
                             "No %s table in %s:%s yet (it appears with the first routed log)." % (kind, pid, dataset),
                             impact=[kind]))
            continue
        meta, err = _table_meta(run, pid, dataset, table)
        if err is not None:
            out.append(skipped(cid, "bigquery", *title, err, what="table %s.%s" % (dataset, table)))
            continue
        try:
            modified = float((meta or {}).get("lastModifiedTime") or 0)
        except (TypeError, ValueError):
            modified = 0.0
        age_days = (now_ms - modified) / 86400000.0 if modified else None
        data = {"table": "%s:%s.%s" % (pid, dataset, table), "age_days": round(age_days, 2) if age_days is not None else None}
        if age_days is not None and age_days <= FRESH_DAYS:
            out.append(check(cid, "bigquery", "pass", *title, "%s updated %.1f day(s) ago." % (table, age_days),
                             data=data))
        else:
            out.append(check(cid, "bigquery", "warn", *title,
                             "%s has no data newer than %d days: the sink may be broken, disabled, missing writer "
                             "access, or the surface is unused." % (table, FRESH_DAYS), impact=[kind], data=data))
    return out


def location_consistency_check(run) -> dict | None:
    """bq.dataset.location_consistency (cross-project)."""
    if not getattr(run, "use_bigquery", True):
        return None
    locs = {}
    for pid in dataset_projects(run):
        loc = run.fact(pid, "dataset_location")
        if loc:
            locs[pid] = loc.lower()
    title = ("데이터세트 위치 일관성", "Dataset location consistency")
    distinct = sorted(set(locs.values()))
    if len(distinct) > 1:
        return check("bq.dataset.location_consistency", "bigquery", "warn", *title,
                     "Audit datasets live in different locations (%s). Queries spanning projects cannot join tables "
                     "across locations; use the central hub dataset (--central-dataset) or one location." %
                     ", ".join("%s=%s" % kv for kv in sorted(locs.items())), impact=["usage"], data={"locations": locs})
    if distinct:
        return check("bq.dataset.location_consistency", "bigquery", "pass", *title,
                     "All audit datasets are in %s." % distinct[0], data={"locations": locs})
    return None


# ---------------------------------------------------------------------------
# logging category (per project)
# ---------------------------------------------------------------------------

_LOG_REQUIRED_SERVICE = {
    "cloudaudit.googleapis.com/data_access": "aiplatform.googleapis.com",
}
_SERVICE_NAME_CLAUSE_RE = re.compile(
    r"(?i)(?:(?P<not_kw>\bNOT\s+)|(?P<minus>(?<![A-Za-z0-9_.\-])-))?"
    r"(?:protoPayload\.)?serviceName\s*(?P<op>!=|=|:)\s*['\"]?(?P<val>[A-Za-z0-9_.\-]+)['\"]?"
)
_DIRECT_NEG_LOG_RE = re.compile(
    r"(?i)(?:\bNOT\s+(?:log_id\s*\(|logName\s*(?:=|:)\s*)?|"
    r"(?<![A-Za-z0-9_.\-])-(?:log_id\s*\(|logName\s*(?:=|:)\s*)?|"
    r"logName\s*!=\s*)(?:['\"]?(?:projects/[^/\s'\"]+/logs/)?)?$"
)


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth, quote, esc, wraps = 0, "", False, True
        for i, ch in enumerate(s):
            if esc:
                esc = False
                continue
            if ch == "\\" and quote:
                esc = True
                continue
            if quote:
                if ch == quote:
                    quote = ""
                continue
            if ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and i < len(s) - 1:
                    wraps = False
                    break
        if wraps and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_or(expr: str) -> list[str]:
    """Splits a Cloud Logging filter on top-level OR operators (respecting parentheses and quotes)."""
    parts, buf, depth, quote, esc = [], [], 0, "", False
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if ch == "\\" and quote:
            buf.append(ch)
            esc = True
            i += 1
            continue
        if quote:
            if ch == quote:
                quote = ""
            buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "(":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
            continue
        if depth == 0 and expr[i:i + 2].upper() == "OR":
            before_ok = (i == 0 or not (expr[i - 1].isalnum() or expr[i - 1] in "_.-"))
            after_ok = (i + 2 == n or not (expr[i + 2].isalnum() or expr[i + 2] in "_.-"))
            if before_ok and after_ok:
                seg = "".join(buf).strip()
                if seg:
                    parts.append(seg)
                buf = []
                i += 2
                continue
        buf.append(ch)
        i += 1
    seg = "".join(buf).strip()
    if seg:
        parts.append(seg)
    return parts


def _negated_paren_spans(expr: str) -> list[tuple[int, int]]:
    """Returns (start, end) character spans of parenthesized groups preceded by NOT or '-'."""
    spans, stack, quote, esc = [], [], "", False
    for i, ch in enumerate(expr):
        if esc:
            esc = False
            continue
        if ch == "\\" and quote:
            esc = True
            continue
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "(":
            prefix = expr[:i]
            neg = bool(re.search(r"(?i)(?:\bNOT\s+|(?<![A-Za-z0-9_.\-])-)\s*$", prefix))
            stack.append((i, neg))
        elif ch == ")" and stack:
            start, neg = stack.pop()
            if neg:
                spans.append((start, i))
    return spans


def _branch_covers(branch: str, log_id: str) -> bool:
    s = _strip_outer_parens(branch)
    if not s:
        return False
    # If outer parens wrapped an OR expression, recurse on its OR branches.
    sub = _split_top_level_or(s)
    if len(sub) > 1:
        return any(_branch_covers(p, log_id) for p in sub)
    enc = log_id.replace("/", "%2F")
    rx = re.compile(r"(?<![A-Za-z0-9_.\-])(?:%s|%s)(?![A-Za-z0-9_.\-/])" % (re.escape(log_id), re.escape(enc)))
    neg_spans = _negated_paren_spans(s)

    def in_neg_span(pos: int) -> bool:
        return any(a <= pos <= b for a, b in neg_spans)

    pos_hit, neg_hit = False, False
    for m in rx.finditer(s):
        start = m.start()
        if in_neg_span(start):
            neg_hit = True
            continue
        prefix = s[:start]
        if _DIRECT_NEG_LOG_RE.search(prefix):
            neg_hit = True
            continue
        pos_hit = True
    if not pos_hit or neg_hit:
        return False
    expected_svc = _LOG_REQUIRED_SERVICE.get(log_id) or (log_id.split("/", 1)[0] if "/" in log_id else "")
    if not expected_svc:
        return True
    pos_svcs, neg_svcs = set(), set()
    for m in _SERVICE_NAME_CLAUSE_RE.finditer(s):
        val = m.group("val").lower()
        direct_neg = bool(m.group("not_kw") or m.group("minus") or m.group("op") == "!=")
        if direct_neg:
            neg_svcs.add(val)
        elif in_neg_span(m.start()):
            # Only treat serviceName inside a negated group as negating expected_svc when the group contains no log_id.
            span_text = next((s[a:b + 1] for a, b in neg_spans if a <= m.start() <= b), "")
            if "log_id" not in span_text.lower() and "logname" not in span_text.lower():
                neg_svcs.add(val)
        else:
            pos_svcs.add(val)
    if expected_svc.lower() in neg_svcs:
        return False
    if pos_svcs and expected_svc.lower() not in pos_svcs:
        return False
    return True


def _filter_covers(flt: str, log_id: str) -> bool:
    if not flt.strip():
        return True
    return any(_branch_covers(b, log_id) for b in _split_top_level_or(flt))


def _covers(sink: dict, log_id: str) -> bool:
    flt = str(sink.get("filter") or "")
    for ex in sink.get("exclusions") or []:
        if ex.get("disabled"):
            continue
        ex_flt = str(ex.get("filter") or "")
        if _filter_covers(ex_flt, log_id):
            return False
    return _filter_covers(flt, log_id)


def _dest_kind(dest: str) -> str:
    if dest.startswith("bigquery.googleapis.com/"):
        return "bigquery"
    if dest.startswith("pubsub.googleapis.com/"):
        return "pubsub"
    if dest.startswith("logging.googleapis.com/"):
        return "bucket"
    if dest.startswith("storage.googleapis.com/"):
        return "storage"
    return "other"


def _dest_parts(dest: str) -> tuple[str, str]:
    """(project, dataset|topic) from a sink destination."""
    parts = dest.split("/")
    try:
        project = parts[parts.index("projects") + 1]
    except (ValueError, IndexError):
        return "", ""
    return project, parts[-1]


def _project_sinks(run, pid: str):
    items, _ = run.paginate("%s/projects/%s/sinks" % (LOGGING_V2, urllib.parse.quote(pid, safe="")), "sinks",
                            page_size=200, max_pages=3, project_hint=pid)
    return items


def _aggregated_sinks(run, pid: str) -> list[dict]:
    """Org/folder sinks with includeChildren that apply to `pid` (best effort; unreadable ancestors are skipped)."""
    out = []
    for anc in run.ancestry(pid) or []:
        if anc["type"] not in ("folder", "organization"):
            continue
        coll = "folders" if anc["type"] == "folder" else "organizations"
        try:
            items, _ = run.paginate("%s/%s/%s/sinks" % (LOGGING_V2, coll, anc["id"]), "sinks", page_size=200,
                                    max_pages=2)
        except Exception:  # pylint: disable=broad-except
            continue
        for s in items:
            if s.get("includeChildren"):
                s = dict(s)
                s["_scope"] = "%s/%s" % (coll, anc["id"])
                out.append(s)
    return out


def logging_checks(run, pid: str) -> list[dict]:
    out = []
    try:
        sinks = _project_sinks(run, pid)
    except Exception as err:  # pylint: disable=broad-except
        run.set_fact(pid, "sinks_unreadable", True)
        out.append(skipped("logging.sinks", "logging", "Log Router 싱크", "Log Router sinks", err,
                           what="Log Router sinks of %s (logging.sinks.list)" % pid))
        sinks = None
    aggregated = _aggregated_sinks(run, pid)
    if sinks is not None:
        out.extend(_sink_checks(run, pid, sinks, aggregated))
        out.append(_default_sink_check(run, pid, sinks))
    out.append(audit_config_check(run, pid))
    out.append(vertex_inference_logging_check(run, pid))
    return out


def _missing_logs(log_cover: dict) -> tuple[list[str], list[str]]:
    """(missing kinds, missing log ids) from {log_id: [sinks]}. A kind is missing when one of its needed logs is not
    routed (any one log suffices for ANY_OF_KINDS)."""
    kinds, logs = [], []
    for k, ids in NEEDED_LOGS.items():
        absent = [lid for lid in ids if not log_cover.get(lid)]
        if k in ANY_OF_KINDS and len(absent) < len(ids):
            continue
        if absent:
            kinds.append(k)
            logs.extend(absent)
    return kinds, logs


def _sink_checks(run, pid: str, sinks: list[dict], aggregated: list[dict]) -> list[dict]:
    out = []
    all_sinks = [dict(s, _scope="projects/%s" % pid) for s in sinks if s.get("name") not in ("_Required", "_Default")]
    all_sinks += aggregated
    own_names = {str(s.get("name") or "") for s in sinks}
    expected = "bigquery.googleapis.com/projects/%s/datasets/%s" % (run.dataset_project if run.central else pid,
                                                                   run.dataset)
    bq_cover, log_cover, ps_cover, ps_log_cover, disabled = {}, {}, [], {}, []
    for s in all_sinks:
        dest = str(s.get("destination") or "")
        kind = _dest_kind(dest)
        if s.get("disabled"):
            if (getattr(run, "use_bigquery", True) or kind != "bigquery") and any(
                _covers(s, lid) for ids in NEEDED_LOGS.values() for lid in ids
            ):
                disabled.append(s)
            continue
        if kind == "bigquery":
            for k, ids in NEEDED_LOGS.items():
                hit = [lid for lid in ids if _covers(s, lid)]
                if hit:
                    bq_cover.setdefault(k, []).append(s)
                for lid in hit:
                    log_cover.setdefault(lid, []).append(s)
        elif kind == "pubsub":
            hit = [lid for lid in REALTIME_LOGS if _covers(s, lid)]
            if hit:
                ps_cover.append(s)
            for lid in hit:
                ps_log_cover.setdefault(lid, []).append(s)

    title = ("AI 로그 BigQuery 싱크", "AI logs BigQuery sink")
    adopt = []
    for k, lst in bq_cover.items():
        for s in lst:
            dest = str(s.get("destination") or "")
            if dest.rstrip("/") != expected:
                proj, ds = _dest_parts(dest)
                adopt.append({"sink": s.get("name"), "scope": s["_scope"], "kind": k, "destination": dest,
                              "config": {"workspace.audit_project": proj, "workspace.audit_dataset": ds}})
    missing, missing_logs = _missing_logs(log_cover)
    # Customer sinks that already route AI logs into the expected dataset (typical with --reuse-dataset): adopting
    # them means our sink must only route the logs they do NOT cover, otherwise every entry lands twice in the
    # dataset (e.g. the customer's date-sharded table + our partitioned table).
    ours = sink_name(run)
    foreign_same = [s for lst in bq_cover.values() for s in lst
                    if str(s.get("destination") or "").rstrip("/") == expected and s.get("name") != ours
                    and str(s.get("_scope", "")).startswith("projects/")]
    foreign_names = list(dict.fromkeys(str(s.get("name")) for s in foreign_same))
    foreign_cover = {lid: [s for s in lst if s.get("name") != ours] for lid, lst in log_cover.items()}
    _, missing_without_ours = _missing_logs({k: v for k, v in foreign_cover.items() if v})
    data = {"covered": {k: [s.get("name") for s in v] for k, v in bq_cover.items()}, "missing": missing,
            "missing_logs": missing_logs, "adopt": adopt, "expected_destination": expected,
            "foreign_same_destination": foreign_names, "missing_logs_without_ours": missing_without_ours}
    if sink_name(run) in own_names:
        fix_cmd = "gcloud logging sinks update %s %s --project=%s --log-filter=%s" % (
            sink_name(run), expected, pid, q(AI_LOG_FILTER))
    else:
        fix_cmd = ("gcloud logging sinks create %s %s --project=%s --log-filter=%s --use-partitioned-tables" %
                   (sink_name(run), expected, pid, q(AI_LOG_FILTER)))
    if not getattr(run, "use_bigquery", True):
        out.append(check("logging.sink.bigquery", "logging", "info", *title,
                         "usage_source=logging: BigQuery Log Router sink is not required.",
                         data={"usage_source": "logging", "not_needed": True}))
    elif not missing and not adopt:
        out.append(check("logging.sink.bigquery", "logging", "pass", *title,
                         "Every needed AI log is routed to %s." % expected, data=data))
    elif not missing:
        out.append(check("logging.sink.bigquery", "logging", "info", *title,
                         "AI logs are already routed by existing sink(s) to another destination (%s). Adopt them "
                         "(--reuse-sinks, and point workspace.audit_project/audit_dataset there) instead of creating a "
                         "duplicate sink." % "; ".join("%s -> %s" % (a["sink"], a["destination"]) for a in adopt[:5]),
                         data=data))
    else:
        detail = "No sink routes %s logs of %s to BigQuery (missing log IDs: %s)." % (
            ", ".join(missing), pid, ", ".join(missing_logs))
        if VERTEX_INFERENCE_LOG in missing_logs:
            detail += (" Gemini Platform token usage comes from %s: sinks created before v1.2 lack it in their filter."
                       % VERTEX_INFERENCE_LOG)
        if adopt:
            detail += " Existing sinks cover: %s." % "; ".join("%s (%s)" % (a["sink"], a["kind"]) for a in adopt[:5])
        detail += " prepare.sh %s %s -> %s." % ("updates" if sink_name(run) in own_names else "creates",
                                               sink_name(run), expected)
        out.append(check("logging.sink.bigquery", "logging", "warn", *title, detail, impact=["usage"] + missing,
                         commands=[fix_cmd], auto_fixable=True, data=data, docs_url=DOCS["sinks"]))
    if adopt and getattr(run, "use_bigquery", True):
        run.set_fact(pid, "adopt_sinks", adopt)

    ps_title = ("실시간 Pub/Sub 싱크", "Real-time Pub/Sub sink")
    topic_path = "pubsub.googleapis.com/projects/%s/topics/%s" % (run.hub, run.topic)
    usage_sink = "%s-usage-events" % run.service_name
    ps_missing = [lid for lid in REALTIME_LOGS if not ps_log_cover.get(lid)]
    ps_data = {"sinks": [{"name": s.get("name"), "destination": s.get("destination"), "scope": s["_scope"]}
                         for s in ps_cover], "missing_logs": ps_missing}
    if usage_sink in own_names:
        ps_cmd = "gcloud logging sinks update %s %s --project=%s --log-filter=%s" % (
            usage_sink, topic_path, pid, q(REALTIME_FILTER))
    else:
        ps_cmd = "gcloud logging sinks create %s %s --project=%s --log-filter=%s" % (
            usage_sink, topic_path, pid, q(REALTIME_FILTER))
    if ps_cover and not ps_missing:
        out.append(check("logging.sink.pubsub", "logging", "pass", *ps_title,
                         "Antigravity and Gemini Platform inference logs are pushed to Pub/Sub by %s." % ", ".join(
                             "%s -> %s" % (s.get("name"), s.get("destination")) for s in ps_cover[:3]),
                         data=ps_data))
    elif ps_cover:
        out.append(check("logging.sink.pubsub", "logging", "info", *ps_title,
                         "Pub/Sub sink(s) %s do not route %s: those requests are enforced by the 5-minute scheduler "
                         "instead of in real time. deploy.sh updates %s with the combined filter." % (
                             ", ".join(str(s.get("name")) for s in ps_cover[:3]), ", ".join(ps_missing), usage_sink),
                         impact=["realtime"], auto_fixable=True, commands=[ps_cmd], data=ps_data))
    else:
        out.append(check("logging.sink.pubsub", "logging", "info", *ps_title,
                         "No Pub/Sub sink for Antigravity / Gemini Platform inference logs in %s: real-time enforcement "
                         "falls back to the 5-minute scheduler. deploy.sh creates one publishing to the hub topic."
                         % pid, impact=["realtime"], auto_fixable=True, commands=[ps_cmd], data=ps_data))
    if disabled:
        out.append(check("logging.sink.disabled", "logging", "warn", "비활성화된 AI 로그 싱크", "Disabled AI log sinks",
                         "Sink(s) %s would route AI logs but are disabled." % ", ".join(
                             str(s.get("name")) for s in disabled[:5]), impact=["usage"],
                         commands=["gcloud logging sinks update %s --no-disabled --project=%s" % (s.get("name"), pid)
                                   for s in disabled[:5] if s["_scope"].startswith("projects/")]))
    covered_bq_sinks = [s for lst in bq_cover.values() for s in lst] if getattr(run, "use_bigquery", True) else []
    target_projects = {run.hub, run.dataset_project}
    discovered_writers = []
    for s in covered_bq_sinks + ps_cover + [
        s for s in all_sinks if not s.get("disabled") and s.get("name") in (ours, usage_sink)
    ]:
        w = str(s.get("writerIdentity") or "").strip()
        if not w:
            continue
        dest = str(s.get("destination") or "")
        dproj, _ = _dest_parts(dest)
        dk = _dest_kind(dest)
        if (dk == "bigquery" and dproj in target_projects) or (dk == "pubsub" and dproj == run.hub):
            norm_w = w if ":" in w else "serviceAccount:" + w
            if norm_w not in discovered_writers:
                discovered_writers.append(norm_w)
    run.set_fact(pid, "sink_writers", discovered_writers)
    out.extend(_writer_access(run, pid, covered_bq_sinks, ps_cover))
    return out


def dataset_writer_grant_cmd(writer: str, project: str, dataset: str, location: str | None = None) -> str:
    """Copy-paste command granting a sink writer identity BigQuery Data Editor on ONE dataset.

    Uses the BigQuery DCL `GRANT ... ON SCHEMA` (stored as a dataset ACL entry). `bq add-iam-policy-binding` is not
    used: on datasets it fails with "This feature requires allowlisting" in many projects.
    """
    loc = " --location=%s" % location if location and re.match(r"^[A-Za-z0-9-]{2,40}$", str(location)) else ""
    return ("bq query --project_id=%s%s --nouse_legacy_sql 'GRANT `roles/bigquery.dataEditor` ON SCHEMA `%s.%s` "
            "TO \"%s\"'" % (project, loc, project, dataset, writer))


def _access_matches_writer(entry: dict, email: str) -> bool:
    if not email or not isinstance(entry, dict) or entry.get("role") not in WRITER_DATASET_ROLES:
        return False
    ube = str(entry.get("userByEmail") or "").strip().lower()
    if ube and ube == email:
        return True
    member = str(entry.get("iamMember") or "").strip().lower()
    if member:
        if member.startswith("serviceaccount:"):
            member = member.split(":", 1)[1]
        return member == email
    return False


def _writer_access(run, pid: str, bq_sinks: list[dict], ps_sinks: list[dict]) -> list[dict]:
    title = ("싱크 작성자 권한", "Sink writer identity access")
    seen, problems, checked, unreadable = set(), [], 0, 0
    cmds = []
    for s in bq_sinks + ps_sinks:
        key = (s.get("name"), s.get("_scope"))
        if key in seen or checked >= MAX_SINKS_ACCESS:
            continue
        seen.add(key)
        writer = str(s.get("writerIdentity") or "")
        dest = str(s.get("destination") or "")
        if not writer:
            continue
        email = writer.split(":", 1)[-1].strip().lower()
        proj, target = _dest_parts(dest)
        if not proj or not email:
            continue
        checked += 1
        if _dest_kind(dest) == "bigquery":
            meta, err = run.dataset_meta(proj, target)
            if err is not None:
                unreadable += 1
                continue
            ok = any(_access_matches_writer(a, email) for a in (meta or {}).get("access") or [])
            if not ok:
                pol, perr = run.iam_policy(proj)
                if perr is None:
                    ok = any(b.get("role") in WRITER_PROJECT_ROLES and writer.lower() in
                             [m.lower() for m in b.get("members") or []] for b in (pol or {}).get("bindings") or [])
            if not ok:
                problems.append("%s -> %s:%s" % (s.get("name"), proj, target))
                cmds.append(dataset_writer_grant_cmd(writer, proj, target, (meta or {}).get("location")))
        else:
            pol, err = run.try_call("GET", "%s/projects/%s/topics/%s:getIamPolicy" % (
                PUBSUB_V1, urllib.parse.quote(proj, safe=""), urllib.parse.quote(target, safe="")), project_hint=proj)
            if err is not None:
                unreadable += 1
                continue
            ok = any(b.get("role") in PUBLISHER_ROLES and writer.lower() in [m.lower() for m in b.get("members") or []]
                     for b in (pol or {}).get("bindings") or [])
            if not ok:
                problems.append("%s -> topic %s/%s" % (s.get("name"), proj, target))
                cmds.append("gcloud pubsub topics add-iam-policy-binding %s --project=%s --member=%s "
                            "--role=roles/pubsub.publisher" % (target, proj, writer))
    if not checked:
        return []
    if problems:
        return [check("logging.sink.writer_access", "logging", "warn", *title,
                      "Writer identities lack write access on their destination: %s. Logs are dropped silently." %
                      "; ".join(problems), impact=["usage", "realtime"], commands=cmds, auto_fixable=True)]
    if unreadable == checked:
        return [check("logging.sink.writer_access", "logging", "skip", *title,
                      "Destination IAM of %d sink(s) could not be read." % checked)]
    return [check("logging.sink.writer_access", "logging", "pass", *title,
                  "Writer identities of %d sink(s) can write to their destinations." % (checked - unreadable))]


def _mentions_needed_log(flt: str) -> bool:
    """True when an exclusion filter names one of the AI log IDs (plain or URL-encoded) or AI log services."""
    for ids in NEEDED_LOGS.values():
        for lid in ids:
            if lid in flt or lid.replace("/", "%2F") in flt:
                return True
    return "businessaicode.googleapis.com" in flt or "discoveryengine.googleapis.com" in flt


def _default_sink_check(run, pid: str, sinks: list[dict]) -> dict:
    title = ("_Default 싱크/제외 필터", "_Default sink & exclusions")
    default = next((s for s in sinks if s.get("name") == "_Default"), None)
    relevant = run.usage_source in ("auto", "logging")
    issues = []
    if default is None:
        issues.append("_Default sink not found")
    else:
        if default.get("disabled"):
            issues.append("_Default sink is disabled")
        for ex in default.get("exclusions") or []:
            flt = str(ex.get("filter") or "")
            if not ex.get("disabled") and _mentions_needed_log(flt):
                issues.append("exclusion '%s' drops AI logs" % ex.get("name"))
    try:
        legacy, _ = run.paginate("%s/projects/%s/exclusions" % (LOGGING_V2, urllib.parse.quote(pid, safe="")),
                                 "exclusions", page_size=100, max_pages=1, project_hint=pid)
    except Exception:  # pylint: disable=broad-except
        legacy = []
    for ex in legacy:
        flt = str(ex.get("filter") or "")
        if not ex.get("disabled") and _mentions_needed_log(flt):
            issues.append("project exclusion '%s' drops AI logs" % ex.get("name"))
    if not issues:
        return check("logging.default_sink", "logging", "pass", *title,
                     "_Default keeps AI logs in Cloud Logging (needed when usage_source is logging/auto).")
    return check("logging.default_sink", "logging", "warn" if relevant else "info", *title,
                 "%s. Cloud Logging reads (usage_source=%s) miss those logs; BigQuery sinks are unaffected." % (
                     "; ".join(issues), run.usage_source), impact=["usage"] if relevant else [])


def _has_data_access(configs: list, services=("aiplatform.googleapis.com", "allServices")) -> set:
    types = set()
    for cfg in configs or []:
        if cfg.get("service") in services:
            for lc in cfg.get("auditLogConfigs") or []:
                types.add(str(lc.get("logType") or ""))
    return types


def _exempted_members(configs: list, services=("aiplatform.googleapis.com", "allServices")) -> list:
    """Members exempted from DATA_READ / DATA_WRITE audit logs of Gemini Platform (their calls are not logged)."""
    out = []
    for cfg in configs or []:
        if cfg.get("service") in services:
            for lc in cfg.get("auditLogConfigs") or []:
                if str(lc.get("logType") or "") in ("DATA_READ", "DATA_WRITE"):
                    for m in lc.get("exemptedMembers") or []:
                        if str(m) not in out:
                            out.append(str(m))
    return out


def audit_config_check(run, pid: str) -> dict:
    title = ("Gemini Platform 데이터 액세스 감사 로그", "Gemini Platform Data Access audit logs")
    cid = "logging.audit_config.aiplatform"
    if run.api_enabled(pid, "aiplatform.googleapis.com") is False:
        return check(cid, "logging", "info", *title,
                     "aiplatform.googleapis.com is not enabled on %s; Gemini Platform per-user usage is not applicable." % pid)
    pol, err = run.iam_policy(pid)
    if err is not None:
        if crm_disabled(run, pid, err):
            return crm_disabled_skip(run, pid, cid, "logging", *title,
                                     what="the IAM policy of %s (resourcemanager.projects.getIamPolicy)" % pid)
        return skipped(cid, "logging", *title, err, what="the IAM policy of %s (resourcemanager.projects.getIamPolicy)"
                       % pid)
    types = _has_data_access((pol or {}).get("auditConfigs"))
    exempted = _exempted_members((pol or {}).get("auditConfigs"))
    ancestors_unread = []
    source = "project"
    # Ancestors are always read: exemptions set on a folder / the organization apply to the project too.
    for anc in run.ancestry(pid) or []:
        if anc["type"] == "organization":
            apol, aerr = run.try_call("POST", "%s/organizations/%s:getIamPolicy" % (CRM_V1, anc["id"]),
                                      json_body={"options": {"requestedPolicyVersion": 3}})
        elif anc["type"] == "folder":
            apol, aerr = run.try_call("POST", "%s/folders/%s:getIamPolicy" % (CRM_V3, anc["id"]),
                                      json_body={"options": {"requestedPolicyVersion": 3}})
        else:
            continue
        if aerr is None:
            extra = _has_data_access((apol or {}).get("auditConfigs"))
            if extra - types:
                types |= extra
                source = "%s/%s" % (anc["type"], anc["id"])
            for m in _exempted_members((apol or {}).get("auditConfigs")):
                if m not in exempted:
                    exempted.append(m)
        else:
            ancestors_unread.append("%s/%s" % (anc["type"], anc["id"]))
    data = {"log_types": sorted(t for t in types if t), "source": source, "exempted_members": len(exempted),
            "ancestors_unreadable": ancestors_unread}
    if {"DATA_READ", "DATA_WRITE"} <= types:
        if exempted:
            return check(cid, "logging", "warn", *title,
                         "DATA_READ and DATA_WRITE audit logs are enabled for Gemini Platform (%s), but %d member(s) "
                         "are exempted (exemptedMembers) on the project or its folder/organization: their Gemini "
                         "Platform calls are not logged, so their per-user usage is not attributed and their caps "
                         "are not enforced. Remove the exemptions for users who must be governed. [안내] 데이터 액세스 "
                         "감사 로그에서 제외된 구성원(exemptedMembers)이 있습니다. 이들의 사용량은 사용자별로 집계되지 않고 "
                         "한도도 적용되지 않습니다. 관리 대상 사용자라면 제외 설정을 해제하세요." % (source, len(exempted)),
                         impact=["gemini_platform", "usage"], data=data, docs_url=DOCS["audit"],
                         commands=["gcloud projects get-iam-policy %s --format='yaml(auditConfigs)'" % pid])
        return check(cid, "logging", "pass", *title,
                     "DATA_READ and DATA_WRITE audit logs are enabled for Gemini Platform (%s)%s." % (
                         source, ("; exemptions on %s could not be read" % ", ".join(ancestors_unread))
                         if ancestors_unread else ""), data=data)
    missing = sorted({"DATA_READ", "DATA_WRITE"} - types)
    return check(cid, "logging", "warn", *title,
                 "Gemini Platform Data Access audit logs (%s) are off on %s (also checked folder/org inheritance): per-user "
                 "Gemini Platform usage and caps cannot be measured. Run prepare.sh with --enable-data-access-logs (merges "
                 "auditConfigs without clobbering existing ones)." % (", ".join(missing), pid),
                 impact=["gemini_platform", "usage"], auto_fixable=True, data=data, docs_url=DOCS["audit"],
                 commands=["scripts/prepare.sh --project %s --managed-projects %s --enable-data-access-logs" % (
                     run.hub, pid) if not run.is_hub(pid) else
                           "scripts/prepare.sh --project %s --enable-data-access-logs" % run.hub])


# ---------------------------------------------------------------------------
# Gemini Platform inference request metadata logging (per project)
# ---------------------------------------------------------------------------

VERTEX_LOGGING_READER_ROLE = "gcpAiCapsVertexLoggingReader"
VERTEX_LOGGING_BODY = '{"publisherModelConfig":{"inferenceEventLoggingConfig":{"state":"ENABLED"}}}'


def vertex_enable_curl(endpoint: str, pid: str) -> str:
    """Copy-paste curl that enables inference request metadata logging on one project (409 = already enabled)."""
    return ("curl -sS -X POST -H \"Authorization: Bearer $(gcloud auth print-access-token)\" "
            "-H \"X-Goog-User-Project: %s\" "
            "-H \"Content-Type: application/json\" \"%s/projects/%s:setPublisherModelConfig\" -d '%s'"
            % (pid, endpoint, pid, VERTEX_LOGGING_BODY))


def vertex_inference_logging_check(run, pid: str) -> dict:
    """logging.vertex_inference_logging: is `aiplatform.googleapis.com/inference_request` logging ENABLED?

    Same semantics as services.vertex_logging.status (v1beta1 fetchPublisherModelConfig). Disabled is a warning,
    never a failure: Antigravity / Gemini Enterprise usage keeps working, only Gemini Platform token usage is missing."""
    title = ("Gemini Platform 추론 요청 메타데이터 로깅", "Gemini Platform inference request metadata logging")
    cid = "logging.vertex_inference_logging"
    if run.api_enabled(pid, "aiplatform.googleapis.com") is False:
        return check(cid, "logging", "info", *title,
                     "aiplatform.googleapis.com is not enabled on %s; Gemini Platform inference logging is not applicable."
                     % pid, data={"enabled": None, "state": None, "readable": False, "applicable": False})
    endpoint = vlog._endpoint(run.ctx)  # pylint: disable=protected-access
    url = "%s/projects/%s:fetchPublisherModelConfig" % (endpoint, urllib.parse.quote(pid, safe=""))
    payload, err = run.try_call("GET", url, project_hint=pid)
    enable_cmds = [
        vertex_enable_curl(endpoint, pid),
        "# or through this API (runtime SA needs aiplatform.endpoints.setPublisherModelConfig on %s): "
        "curl -X POST -H \"Authorization: Bearer $ADMIN_API_KEY\" \"$CAPS_API_URL/v1/projects/%s/vertex-logging/enable\""
        % (pid, pid),
    ]
    if err is not None and getattr(err, "kind", "") != "not_found":
        cmds = []
        if getattr(err, "kind", "") == "denied" and run.identity_mode == "caller":
            cmds = ["gcloud iam roles create %s --project=%s --permissions=aiplatform.endpoints."
                    "fetchPublisherModelConfig --stage=GA" % (VERTEX_LOGGING_READER_ROLE, pid),
                    "gcloud projects add-iam-policy-binding %s --member=serviceAccount:%s "
                    "--role=projects/%s/roles/%s --condition=None" % (pid, run.runtime_sa, pid,
                                                                       VERTEX_LOGGING_READER_ROLE)]
        return skipped(cid, "logging", *title, err,
                       what="the publisher model config of %s (aiplatform.endpoints.fetchPublisherModelConfig)" % pid,
                       impact=["gemini_platform"], commands=cmds, docs_url=DOCS["vertex_inference_logging"],
                       data={"enabled": None, "state": None, "readable": False,
                             "error": getattr(err, "kind", "error")})
    # NOT_FOUND: no publisher model config was ever written on the project -> logging is off.
    state = (vlog._state_of(payload) if err is None else None) or "STATE_UNSPECIFIED"  # pylint: disable=protected-access
    data = {"enabled": state == "ENABLED", "state": state, "readable": True, "endpoint": endpoint}
    if state == "ENABLED":
        return check(cid, "logging", "pass", *title,
                     "Inference request metadata logging is ENABLED on %s (%s entries carry Gemini Platform token counts)."
                     % (pid, VERTEX_INFERENCE_LOG), data=data)
    return check(cid, "logging", "warn", *title,
                 "Inference request metadata logging is %s on %s: Gemini Platform token usage, cost and caps cannot be "
                 "measured for this project (Antigravity / Gemini Enterprise are unaffected). prepare.sh enables it "
                 "(ENABLE_VERTEX_INFERENCE_LOGGING=true, default), or run the command below. Entries are ingested "
                 "into Cloud Logging, so Cloud Logging ingestion/storage pricing applies." % (state, pid),
                 impact=["gemini_platform", "usage"], auto_fixable=True, commands=enable_cmds, data=data,
                 docs_url=DOCS["vertex_inference_logging"])
