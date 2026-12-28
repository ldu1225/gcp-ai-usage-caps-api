"""Per-user / per-project / per-model usage aggregation from logs only (no Cloud Billing export).

Sources (all are Cloud Logging logs, read from the Log Router BigQuery sink or directly from Cloud Logging):

- Antigravity: `businessaicode.googleapis.com/inference_response` - one entry per request with the person
  (`labels.user_id`), the model (`labels.model_id`) and Gemini `usageMetadata`-style token counts.
- Gemini Platform tokens: `aiplatform.googleapis.com/inference_request` (inference request metadata logs,
  enabled per project with `setPublisherModelConfig`). Resource labels carry project / location / publisher / model
  (`model_user_id`); the payload carries `generateContentDetails.usageMetadata` (Gemini) or
  `rawPredictDetails.usageMetadata` (Claude), `trafficType` and captured custom header labels.
  These logs only carry a service-account principal, so the human caller is attributed in this order:
    1. custom header label `x-goog-agent-platform-observability-label-<caps.vertex_user_header_label>` set by the
       customer portal (value = the user's email or the API `uid`) -> exact;
    2. Cloud Audit Data Access entries (`principalEmail`) for the same project + model in the same minute (+-1 min),
       split proportionally to each caller's request count -> `audit_correlated`;
    3. otherwise the tokens are kept as project-level `unattributed` usage (never silently dropped).
  When inference request logs are not enabled the Data Access audit log still gives per-user request counts.
- Gemini Enterprise: `discoveryengine.googleapis.com/gemini_enterprise_user_activity` / `gen_ai_user_message`
  (per-seat licensed product: requests are tracked, tokens are not billed per request).

Every model identifier found in any log is recorded in `UsageResult.models_seen` so new models are tracked the moment
they are used, without any built-in model list.
"""

from __future__ import annotations

from collections import OrderedDict
import copy
import datetime as dt
import gc
import logging
import os
import pickle
import re
import threading
import time
import urllib.parse
import weakref
import zlib

from .. import config, identity, timeutil
from ..gcp import Gcp, GcpError, get_request_timeout, is_job_runtime, remaining_request_timeout, request_wait_span
from ..httpkit import ApiError, paginate_list
from ..schema import SCHEMA_TTL, MultiTableSource, TableSource, expr, quote_ident
from . import pricing as pricing_svc
from .base import (AGY_SINK, AUDIT_DATA_ACCESS, GE_ACTIVITY, GE_MESSAGE, VERTEX_INFERENCE_SINK, human_sql, iso,
                   to_int)

LOG = logging.getLogger("usage_caps_api.usage")

LOGGING_V2 = "https://logging.googleapis.com/v2"
AGY_PAYLOAD_COL = "jsonpayload_v1_inferenceresponselog"
DEFAULT_AGY_LOG = "businessaicode.googleapis.com%2Finference_response"
DEFAULT_VERTEX_LOG = "aiplatform.googleapis.com%2Finference_request"
AUDIT_DATA_ACCESS_LOG = "cloudaudit.googleapis.com%2Fdata_access"
HEADER_LABEL_PREFIX = "x-goog-agent-platform-observability-label-"
# Data Access methods that are model calls. Anchored at the end: `GetBatchPredictionJob` is not a call.
MODEL_CALL_METHODS = (r"(GenerateContent|StreamGenerateContent|Predict|PredictLongRunning|RawPredict|StreamRawPredict"
                      r"|ChatCompletions|EmbedContent|Invoke)$")
# Calls that succeed and are in the Data Access log but write no `inference_request` entry (measured), so their tokens
# and cost are unknown. Batch prediction jobs are in neither of the two logs.
UNMETERED_METHODS = {"ChatCompletions": "openai_chat", "Predict": "predict"}
_UNMETERED_RE = r"\.(ChatCompletions|Predict)$"
AGENT_SUBJECT_PREFIX = "principal://agents.global."
_LOGNAME_PROJECT_RE = re.compile(r"^projects/([^/]+)/")
_LABEL_SAFE_PUNCT = frozenset(".-:/+=~!$&'()*,;%#|")
_MODEL_RES_RE = re.compile(r"publishers/([a-z0-9][a-z0-9\-]{0,62})/models/([^/:@\s]+)", re.IGNORECASE)
_MODEL_ONLY_RE = re.compile(r"models/([^/:@\s]+)", re.IGNORECASE)
_SAFE_MODEL_RE = re.compile(r"^[a-z0-9][a-z0-9._@\-]{0,159}\Z")
_HEADER_SAFE_RE = re.compile(r"[^a-z0-9_\-]")

# Antigravity Gemini 1P overage / pay-as-you-go calls are served through the customer project's Gemini Platform
# endpoint, so the same request is logged twice: once in `businessaicode.googleapis.com/inference_response` (with the
# person) and once in `aiplatform.googleapis.com/inference_request` (no person -> project `unattributed`). The
# Gemini Platform copy carries these origin labels; it is Antigravity traffic and must not be counted as
# `gemini_platform` (override: caps.antigravity_vertex_origin_product_ids / caps.antigravity_vertex_origin_service_ids).
AGY_ORIGIN_PRODUCT_LABEL = "goog-originating-logical-product-id"
AGY_ORIGIN_SERVICE_LABEL = "goog-originating-service-id"
DEFAULT_AGY_ORIGIN_PRODUCT_IDS = ("48c6cd67-05ce-4112-a170-ad8e0c7c136c",)
DEFAULT_AGY_ORIGIN_SERVICE_IDS = ("a153-a454-6272",)
# Antigravity requests served from the seat's included quota are logged with this quota marker. They are ALWAYS
# tracked in `by_traffic.included_quota` vs `by_traffic.overage` for full visibility; billed at SKU list price by
# default (`exclude_included_quota: false`) or waived at $0 when `exclude_included_quota: true`.
INCLUDED_QUOTA_TRAFFIC = pricing_svc.INCLUDED_QUOTA_TRAFFIC
OVERAGE_TRAFFIC = pricing_svc.OVERAGE_TRAFFIC
DEFAULT_AGY_INCLUDED_QUOTA_VALUES = ("REGULAR_QUOTA",)
_ORIGIN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,99}\Z")
_QUOTA_VALUE_RE = re.compile(r"^[A-Z0-9_]{1,64}\Z")

# Counter schema shared by every bucket (user / model / surface / project / unattributed).
PUBLIC_COUNTERS = ("requests", "input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens",
                   "thoughts_tokens", "total_tokens")
LONG_COUNTERS = ("long_requests", "long_input_tokens", "long_output_tokens", "long_cached_tokens",
                 "long_cache_write_tokens")
COUNTERS = PUBLIC_COUNTERS + LONG_COUNTERS
TRAFFIC_COUNTERS = ("requests", "input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens",
                    "total_tokens")
TRAFFIC_TYPES = {"ON_DEMAND": "on_demand", "ON_DEMAND_FLEX": "flex", "ON_DEMAND_PRIORITY": "priority",
                 "PROVISIONED_THROUGHPUT": "provisioned", "BATCH": "batch"}
ATTRIBUTION_KINDS = ("log_identity", "header_label", "audit_correlated", "unattributed")
# Extra per-row metrics carried in `counts["extra"]` (read by /v1/usage/facts; ignored by the classic aggregates).
MODALITIES = ("text", "image", "audio", "video", "document")
EXTRA_COUNTERS = tuple("%s_%s_tokens" % (m, d) for m in MODALITIES for d in ("input", "output")) + (
    "cache_write_5m_tokens", "cache_write_1h_tokens", "latency_ms_sum", "latency_samples")
_LATENCY_EXTRA_KEYS = frozenset(("latency_ms_sum", "latency_samples"))
_DURATION_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)s\s*\Z")


def duration_ms(raw) -> int:
    """'28.479840432s' (protobuf Duration JSON) -> 28480 ms; 0 when missing or malformed."""
    m = _DURATION_RE.match(str(raw or ""))
    return int(round(float(m.group(1)) * 1000)) if m else 0


def modality_tokens(details, direction: str) -> dict:
    """[{modality: TEXT, tokenCount: n}, ...] -> {"text_input_tokens": n, ...}."""
    out: dict = {}
    for d in details if isinstance(details, list) else []:
        if not isinstance(d, dict):
            continue
        m = str(d.get("modality") or "").strip().lower()
        if m in MODALITIES:
            key = "%s_%s_tokens" % (m, direction)
            out[key] = out.get(key, 0) + to_int(d.get("tokenCount"))
    return out


def entry_project(log_name: str | None, default: str | None = None) -> str | None:
    m = _LOGNAME_PROJECT_RE.match(log_name or "") if isinstance(log_name, str) else None
    return m.group(1) if m else default


def log_id_of(log_name: str | None) -> str:
    if not isinstance(log_name, str) or "/logs/" not in log_name:
        return ""
    return urllib.parse.unquote(log_name.split("/logs/", 1)[1])


def clean_model(raw, publisher: str | None = None) -> tuple[str | None, str | None]:
    """Normalizes a logged model reference to (publisher, model_id) without any model allow-list.

    Accepts bare IDs, `publishers/{p}/models/{m}[@version][:action]` and full Vertex resource paths. Unknown / new
    models pass through unchanged (lower-cased) so they are tracked as soon as they appear in a log."""
    if not isinstance(raw, str):
        return publisher, None
    text = raw.strip()
    if not text:
        return publisher, None
    m = _MODEL_RES_RE.search(text)
    if m:
        publisher = publisher or m.group(1).lower()
        text = m.group(2)
    else:
        m2 = _MODEL_ONLY_RE.search(text)
        if m2:
            text = m2.group(1)
    mid = text.split(":", 1)[0].strip().lower()
    if not _SAFE_MODEL_RE.match(mid):
        mid = re.sub(r"[^a-z0-9._@\-]", "-", mid)[:160].strip("-") or None
    pub = (publisher or "").strip().lower() or None
    return pub, mid


def normalize_traffic(raw) -> str:
    key = str(raw or "").strip().upper()
    if not key:
        return "on_demand"
    return TRAFFIC_TYPES.get(key, key.lower()[:40])


def payload_paths(schema, path: str) -> list[str]:
    typed = sorted(node.name for name, node in ((schema.tree or {}).items() if schema else ())
                   if name.startswith("jsonpayload_"))
    typed.sort(key=lambda n: n.lower() != AGY_PAYLOAD_COL)
    return ["%s.%s" % (col, path) for col in typed] + ["jsonPayload.%s" % path]


def _filter_key(email: str) -> str:
    """Canonical principal key for query filters: preserves Workforce Identity subject case, lowercases emails/SAs."""
    pk = identity.person_key(email)
    return pk if pk else str(email or "").strip().lower()


def sql_norm_principal(col: str) -> str:
    """Normalizes a BigQuery principal string column: strips IAM/label prefixes and lowercases Google emails/SAs,
    while preserving exact subject case for Workforce Identity Federation principals (pool/prefix lowercased)."""
    trimmed = "TRIM(%s)" % col
    wif_pool_re = r"(?i)^principal://iam\.googleapis\.com/locations/global/workforcepools/([^/\s]+)/subject/"
    wif_subj_re = r"(?i)^principal://iam\.googleapis\.com/locations/global/workforcepools/[^/\s]+/subject/(.+)$"
    return (
        "CASE WHEN REGEXP_CONTAINS(%s, r'%s') "
        "THEN CONCAT('%s', LOWER(REGEXP_EXTRACT(%s, r'%s')), '/subject/', REGEXP_EXTRACT(%s, r'%s')) "
        "ELSE LOWER(REGEXP_REPLACE(%s, "
        "r'(?i)^(?:user:|principal://goog/subject/|serviceaccount:|"
        "principal://iam\\.googleapis\\.com/projects/-/serviceaccounts/)', '')) END"
        % (trimmed, wif_subj_re, identity.WORKFORCE_PREFIX, trimmed, wif_pool_re, trimmed, wif_subj_re, trimmed)
    )


def sql_norm_model(col: str) -> str:
    """Normalizes a BigQuery model column identically to `clean_model()`: strips `publishers/{p}/models/` and
    `models/` prefixes, drops `:action` suffixes, preserves `@version` on bare IDs, and sanitizes/truncates
    non-standard model paths (e.g. `meta/llama-4-maas`, endpoint paths) to match Python's `clean_model()` 1:1."""
    t = "TRIM(%s)" % col
    extracted = (
        "COALESCE("
        "REGEXP_EXTRACT(%s, r'(?i)publishers/[a-z0-9][a-z0-9\\-]{0,62}/models/([^/:@\\s]+)'), "
        "REGEXP_EXTRACT(%s, r'(?i)models/([^/:@\\s]+)'), "
        "%s)" % (t, t, t)
    )
    mid = (
        "LOWER(TRIM(CASE WHEN STRPOS(%s, ':') > 0 "
        "THEN SUBSTR(%s, 1, STRPOS(%s, ':') - 1) ELSE %s END))"
        % (extracted, extracted, extracted, extracted)
    )
    return (
        "CASE WHEN %s IS NULL OR %s = '' THEN NULL "
        "WHEN REGEXP_CONTAINS(%s, r'^[a-z0-9][a-z0-9._@\\-]{0,159}$') THEN %s "
        "ELSE NULLIF(TRIM(SUBSTR(REGEXP_REPLACE(%s, r'[^a-z0-9._@\\-]', '-'), 1, 160), '-'), '') END"
        % (mid, mid, mid, mid, mid)
    )


def _sql_hex_key(expr_sql: str) -> str:
    """Collation-immune lowercase UTF-8 hex key matching Python `str(...).lower().encode('utf-8').hex()`."""
    return "LOWER(TO_HEX(CAST(IFNULL(%s, '') AS BYTES)))" % expr_sql


def _prefer_mixed_case_sql(col: str) -> str:
    """Deterministically prefers a mixed-case Workforce Identity URI over a lowercased one in BigQuery SQL."""
    return (
        "ARRAY_AGG(%s IGNORE NULLS ORDER BY (CASE WHEN %s != LOWER(%s) THEN 0 ELSE 1 END), %s LIMIT 1)[SAFE_OFFSET(0)]"
        % (col, col, col, col)
    )


def agy_fields(src, alias: str = "t") -> dict:
    s = src.schema
    user = expr(alias, s, "labels.user_id", cast="STRING")

    def tok(name: str):
        return expr(alias, s, *payload_paths(s, "metadata.%s" % name), cast="INT64")

    return {
        "user": sql_norm_principal(user) if user else None,
        "principal": user,
        "model": expr(alias, s, "labels.model_id", "labels.model", cast="STRING"),
        "client": expr(alias, s, "labels.client_name", cast="STRING"),
        "total": tok("totalTokenCount"),
        "prompt": tok("promptTokenCount"),
        "candidates": tok("candidatesTokenCount"),
        "cached": tok("cachedContentTokenCount"),
        "thoughts": tok("thoughtsTokenCount"),
        "tool_prompt": tok("toolUsePromptTokenCount"),
        "wtu": tok("quotaUnitsConsumedWtu"),
        "cost_usd": expr(alias, s, *payload_paths(s, "metadata.estimatedPaygCostUsd"), cast="FLOAT64"),
        "status": expr(alias, s, *payload_paths(s, "metadata.status"), cast="STRING"),
        "ts": "%s.%s" % (alias, quote_ident(src.time_column())),
    }


def agy_outcome_sql(f: dict) -> tuple[str, str, str]:
    """(nano USD, WTU, failed) BigQuery expressions of one Antigravity row, same rules as `parse_agy_entry`."""
    usd = f.get("cost_usd")
    nano = ("(CASE WHEN %s > 0 AND NOT IS_INF(%s) THEN CAST(ROUND(%s * 1e9) AS INT64) ELSE 0 END)" % (usd, usd, usd)
            if usd else "0")
    wtu = "GREATEST(IFNULL(%s, 0), 0)" % f["wtu"] if f.get("wtu") else "0"
    if not f.get("status"):
        return nano, wtu, "FALSE"
    failed = "(IFNULL(NULLIF(UPPER(TRIM(%s)), ''), 'OK') != 'OK' AND %s = 0 AND %s = 0)" % (f["status"], nano, wtu)
    return nano, wtu, failed


def agy_row_counts(row: dict, *, included: bool) -> dict:
    """Counters of one aggregated Antigravity BigQuery row (`failed` / `metered` rows are grouped separately)."""
    if row.get("failed") is True:
        return failed_counts(to_int(row.get("requests")))
    p_tok = to_int(row.get("prompt_tokens"))
    total = to_int(row.get("tokens"))
    if row.get("output_tokens") is not None:
        total = max(total, p_tok + to_int(row.get("output_tokens")))
    counts = token_counts(prompt=p_tok, cand=to_int(row.get("candidate_tokens")), cached=to_int(row.get("cached_tokens")),
                          total=total, thoughts=to_int(row.get("thoughts_tokens")), requests=to_int(row.get("requests")),
                          long={k: to_int(row.get(k)) for k in LONG_COUNTERS},
                          traffic=INCLUDED_QUOTA_TRAFFIC if included else OVERAGE_TRAFFIC)
    return _with_metering(counts, to_int(row.get("cost_nano")), to_int(row.get("wtu")), included)


def failed_counts(requests: int = 1) -> dict:
    """Failed Antigravity calls: visible as `failed_requests`, never counted as requests, tokens or cost."""
    counts = token_counts(prompt=0, cand=0, cached=0, total=0, requests=0)
    counts["extra"] = {pricing_svc.FAILED_REQUESTS: int(requests)} if requests > 0 else {}
    return counts


def _with_metering(counts: dict, cost_nano: int, wtu: int, included: bool) -> dict:
    extra = pricing_svc.metered_extra(counts, cost_nano, wtu)
    if extra:
        merged = dict(counts.get("extra") or {})
        merged.update(extra)
        _attach_extra(counts, merged, INCLUDED_QUOTA_TRAFFIC if included else OVERAGE_TRAFFIC)
    return counts


def _caps_cfg(ctx) -> dict:
    cfg = getattr(ctx, "config", None) if ctx is not None else None
    return ((cfg or {}).get("caps") or {}) if isinstance(cfg, dict) else {}


def _value_list(raw, default, pattern, upper: bool = False) -> tuple[str, ...]:
    if raw is None:
        vals = default
    elif isinstance(raw, str):
        vals = raw.split(",")
    elif isinstance(raw, (list, tuple, set, frozenset)):
        vals = raw
    else:
        vals = default
    out = set()
    for v in vals or ():
        s = str(v).strip()
        s = s.upper() if upper else s
        if pattern.match(s):
            out.add(s)
    return tuple(sorted(out))


def agy_origin_ids(ctx=None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(logical product ids, service ids) whose Gemini Platform inference rows are Antigravity traffic."""
    caps = _caps_cfg(ctx)
    return (_value_list(caps.get("antigravity_vertex_origin_product_ids"), DEFAULT_AGY_ORIGIN_PRODUCT_IDS,
                        _ORIGIN_ID_RE),
            _value_list(caps.get("antigravity_vertex_origin_service_ids"), DEFAULT_AGY_ORIGIN_SERVICE_IDS,
                        _ORIGIN_ID_RE))


def agy_included_quota_values_from_policy(policy: dict | None) -> tuple[str, ...]:
    """Sanitizes `antigravity_included_quota_values` from a policy/caps dict (preserving an explicit empty list)."""
    raw = policy.get("antigravity_included_quota_values") if isinstance(policy, dict) and "antigravity_included_quota_values" in policy else None
    return _value_list(raw, DEFAULT_AGY_INCLUDED_QUOTA_VALUES, _QUOTA_VALUE_RE, upper=True)


def agy_included_quota_values(ctx=None) -> tuple[str, ...]:
    """Quota markers of Antigravity requests served from the seat's included quota (runtime policy > static config)."""
    if ctx is not None and getattr(ctx, "store", None) is not None:
        try:
            from . import caps as caps_svc
            pol = caps_svc.effective_policy(ctx)
            if isinstance(pol, dict) and "antigravity_included_quota_values" in pol:
                return agy_included_quota_values_from_policy(pol)
        except Exception:  # pylint: disable=broad-except
            pass
    return agy_included_quota_values_from_policy(_caps_cfg(ctx))


def is_agy_origin(labels, ids: tuple | None = None) -> bool:
    """True when a Gemini Platform log entry's labels mark it as a BAIC 1P Antigravity-originated copy.

    Direct-to-Vertex PayGo calls (`auth_method=adc`, which emit NO `businessaicode` log) carry
    `labels.client` starting with `antigravity` and MUST NOT be dropped as duplicates."""
    if not isinstance(labels, dict):
        return False
    products, services = ids if ids is not None else (DEFAULT_AGY_ORIGIN_PRODUCT_IDS, DEFAULT_AGY_ORIGIN_SERVICE_IDS)
    norm = {str(k).strip().lower().replace("_", "-"): str(v).strip() for k, v in labels.items()
            if isinstance(v, (str, int)) and not isinstance(v, bool)}
    if norm.get("client", "").lower().startswith("antigravity"):
        return False
    return (norm.get(AGY_ORIGIN_PRODUCT_LABEL) in set(products)) or (norm.get(AGY_ORIGIN_SERVICE_LABEL) in set(services))


def agy_origin_sql(schema, alias: str = "t", ids: tuple | None = None) -> str | None:
    """BigQuery boolean for the same test (sink columns: `labels.goog_originating_*`), or None if absent.

    Direct-to-Vertex PayGo calls carrying `labels.client` starting with `antigravity` are preserved."""
    products, services = ids if ids is not None else (DEFAULT_AGY_ORIGIN_PRODUCT_IDS, DEFAULT_AGY_ORIGIN_SERVICE_IDS)
    parts = []
    for label, vals in ((AGY_ORIGIN_PRODUCT_LABEL, products), (AGY_ORIGIN_SERVICE_LABEL, services)):
        col = expr(alias, schema, "labels.%s" % label.replace("-", "_"), cast="STRING")
        clean = [v for v in vals if _ORIGIN_ID_RE.match(v)]
        if col and clean:
            parts.append("IFNULL(%s, '') IN (%s)" % (col, ", ".join("'%s'" % v for v in clean)))
    if not parts:
        return None
    origin = "(%s)" % " OR ".join(parts)
    client_col = expr(alias, schema, "labels.client", cast="STRING")
    if client_col:
        return "(%s AND NOT STARTS_WITH(LOWER(IFNULL(%s, '')), 'antigravity'))" % (origin, client_col)
    return origin


def _has_marker(obj, wanted: frozenset, depth: int = 0) -> bool:
    if depth > 3:
        return False
    if isinstance(obj, str):
        return obj.strip().upper() in wanted
    if isinstance(obj, dict):
        return any(_has_marker(v, wanted, depth + 1) for v in obj.values())
    return False


# Antigravity `inference_response` carries the quota bucket in jsonPayload.metadata.quotaType (REGULAR_QUOTA for the
# seat's included quota, OVERAGE_QUOTA otherwise). Labels are also checked in case a future log version moves it.
AGY_QUOTA_FIELDS = ("quotaType", "quota_type")


def is_included_quota_entry(entry: dict, values: tuple | None = None) -> bool:
    """True when an Antigravity log entry's quota marker (metadata.quotaType or a label) is an included-quota value.

    Only the metadata block and labels are inspected - never the response content."""
    wanted = frozenset(values if values is not None else DEFAULT_AGY_INCLUDED_QUOTA_VALUES)
    if not wanted or not isinstance(entry, dict):
        return False
    payload = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
    meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    for name in AGY_QUOTA_FIELDS:
        val = meta.get(name, payload.get(name))
        if isinstance(val, str):
            return val.strip().upper() in wanted
    return _has_marker(entry.get("labels"), wanted)


def subject_sql(col: str, *, include_service_accounts: bool = False) -> str:
    """BigQuery boolean matching human principals (emails, Google subject URIs, and Workforce Identity Federation
    principals), and optionally service accounts when `include_service_accounts` is True."""
    low = "LOWER(%s)" % col
    wif = "%s LIKE '%s%%/subject/%%'" % (low, identity.WORKFORCE_PREFIX)
    gsubj = "(STARTS_WITH(%s, '%s') AND %s LIKE '%%@%%' AND NOT ENDS_WITH(%s, '.gserviceaccount.com'))" % (
        low, identity.GOOGLE_SUBJECT_PREFIX, low, low)
    if include_service_accounts:
        sa_uri = "(STARTS_WITH(%s, '%s') AND %s LIKE '%%@%%')" % (
            low, identity.SA_PRINCIPAL_PREFIX.lower(), low)
        email = "(%s LIKE '%%@%%' AND NOT STARTS_WITH(%s, 'principal://'))" % (low, low)
        return "(%s OR %s OR %s OR %s)" % (email, sa_uri, gsubj, wif)
    return "(%s OR %s OR %s)" % (human_sql(low), gsubj, wif)


def included_quota_sql(schema, alias: str = "t", values: tuple | None = None) -> str:
    """BigQuery boolean: the Antigravity sink row's quotaType (or a label) is an included-quota value.

    Matches `is_included_quota_entry`: when `quotaType`/`quota_type` is present (non-NULL), its value decides without
    falling back to labels; label fallback matches JSON string values only (never keys like `"regular_quota"`)."""
    vals = [v for v in (values if values is not None else DEFAULT_AGY_INCLUDED_QUOTA_VALUES) if _QUOTA_VALUE_RE.match(v)]
    if not vals or schema is None:
        return "FALSE"
    quoted = ", ".join("'%s'" % v for v in vals)
    cands = []
    for name in AGY_QUOTA_FIELDS:
        cands.extend(payload_paths(schema, "metadata.%s" % name))
        cands.extend(payload_paths(schema, name))
    cols = []
    for cand in cands:
        c = expr(alias, schema, cand, cast="STRING")
        if c and c not in cols:
            cols.append(c)
    col = ("COALESCE(%s)" % ", ".join(cols)) if len(cols) > 1 else (cols[0] if cols else None)
    label_check = None
    if "labels" in (schema.tree or {}):
        label_check = (
            "IFNULL(REGEXP_CONTAINS(UPPER(TO_JSON_STRING(%s.%s)), r':\\s*\"\\s*(%s)\\s*\"\\s*[,}]'), FALSE)"
            % (alias, quote_ident(schema.tree["labels"].name), "|".join(vals))
        )
    if col and label_check:
        return "(CASE WHEN %s IS NOT NULL THEN UPPER(TRIM(%s)) IN (%s) ELSE %s END)" % (
            col, col, quoted, label_check)
    if col:
        return "IFNULL(UPPER(TRIM(%s)) IN (%s), FALSE)" % (col, quoted)
    return label_check or "FALSE"


def merge_surface(current: str | None, new: str | None) -> str | None:
    """Surface label of a per-model bucket fed by several surfaces, independent of arrival order.

    Gemini Enterprise rows carry no tokens (per-seat licence), so they never relabel a token-bearing surface;
    among token-bearing surfaces (e.g. Antigravity + Gemini Platform), pick lexicographically smallest."""
    if not current:
        return new
    if not new or new == current:
        return current
    if current == "gemini_enterprise":
        return new
    if new == "gemini_enterprise":
        return current
    return min(current, new)


def _new_counters() -> dict:
    return {k: 0 for k in COUNTERS}


def _add(dst: dict, src: dict):
    for k in COUNTERS:
        if src.get(k):
            dst[k] = dst.get(k, 0) + int(src[k])
    for t, tr in (src.get("by_traffic") or {}).items():
        cur = dst.setdefault("by_traffic", {}).setdefault(t, {k: 0 for k in TRAFFIC_COUNTERS})
        for k in TRAFFIC_COUNTERS:
            cur[k] += int(tr.get(k) or 0)
        for k in LONG_COUNTERS:
            v = int(tr.get(k) or 0)
            if v:
                cur[k] = int(cur.get(k) or 0) + v
        for k, v in (tr.get("extra") or {}).items():
            iv = int(v or 0)
            if iv:
                tex = cur.setdefault("extra", {})
                tex[k] = int(tex.get(k) or 0) + iv
    for k, v in (src.get("extra") or {}).items():
        if v:
            ex = dst.setdefault("extra", {})
            ex[k] = ex.get(k, 0) + int(v)


def split_int(total: int, weights: list[float]) -> list[int]:
    """Largest-remainder integer split (parts always sum to `total`)."""
    n = len(weights)
    if n == 0:
        return []
    whole = float(sum(w for w in weights if w > 0))
    if total == 0 or whole <= 0:
        return [total] + [0] * (n - 1)
    raw = [total * (w if w > 0 else 0) / whole for w in weights]
    parts = [int(r) for r in raw]
    order = sorted(range(n), key=lambda i: (-(raw[i] - parts[i]), i))
    for i in order[:total - sum(parts)]:
        parts[i] += 1
    return parts


def _attach_extra(counts: dict, extra: dict | None, traffic: str | None = None) -> None:
    clean = {k: int(v) for k, v in (extra or {}).items() if int(v or 0)}
    counts["extra"] = clean
    if traffic:
        tr_ex = {k: v for k, v in clean.items() if k not in _LATENCY_EXTRA_KEYS}
        if tr_ex:
            counts.setdefault("by_traffic", {}).setdefault(traffic, {k: 0 for k in TRAFFIC_COUNTERS})["extra"] = tr_ex


def token_counts(*, prompt: int, cand: int, cached: int, total: int, thoughts: int = 0, cache_write: int = 0,
                 requests: int = 1, long: dict | None = None, traffic: str | None = None,
                 extra: dict | None = None) -> dict:
    """Builds a normalized counter dict. Input = all prompt tokens (cached + cache-write included);
    output = candidates + thinking tokens (thinking is billed at the output rate)."""
    inp = max(0, int(prompt or 0))
    c_tok = min(max(0, int(cached or 0)), inp)
    cw = min(max(0, int(cache_write or 0)), max(0, inp - c_tok))
    th = max(0, int(thoughts or 0))
    out = max(int(total or 0) - inp, max(0, int(cand or 0)) + th, 0)
    tot = max(int(total or 0), inp + out)
    rec = {"requests": max(0, int(requests or 0)), "input_tokens": inp, "output_tokens": out, "cached_tokens": c_tok,
           "cache_write_tokens": cw, "thoughts_tokens": min(th, out), "total_tokens": tot}
    ld = long or {}
    rec["long_requests"] = min(max(0, int(ld.get("long_requests") or 0)), rec["requests"])
    rec["long_input_tokens"] = min(max(0, int(ld.get("long_input_tokens") or 0)), inp)
    rec["long_output_tokens"] = min(max(0, int(ld.get("long_output_tokens") or 0)), out)
    rec["long_cached_tokens"] = min(max(0, int(ld.get("long_cached_tokens") or 0)), c_tok, rec["long_input_tokens"])
    rec["long_cache_write_tokens"] = min(
        max(0, int(ld.get("long_cache_write_tokens") or 0)), cw,
        max(0, rec["long_input_tokens"] - rec["long_cached_tokens"]))
    if traffic:
        tb = {k: rec[k] for k in TRAFFIC_COUNTERS}
        for k in LONG_COUNTERS:
            if rec[k]:
                tb[k] = rec[k]
        rec["by_traffic"] = {traffic: tb}
    if extra is not None:
        _attach_extra(rec, extra, traffic)
    return rec


def _model_bucket(by_model: dict, model: str, surface: str | None, publisher: str | None) -> dict:
    """by_model[model] with an order-independent surface label (Gemini Enterprise never masks a token surface)."""
    rec = by_model.get(model)
    if rec is None:
        rec = by_model[model] = dict(_new_counters(), surface=surface, publisher=publisher)
    else:
        rec["surface"] = merge_surface(rec.get("surface"), surface)
        if publisher and not rec.get("publisher"):
            rec["publisher"] = publisher
    return rec


def _add_scalars(dst: dict, src: dict) -> None:
    for k in COUNTERS:
        v = src.get(k)
        if v:
            dst[k] = dst.get(k, 0) + int(v)


def _detach_single_surface(prec: dict) -> None:
    """Copy-on-write detach before a single-surface project bucket becomes multi-surface or gets merged."""
    by_surf = prec.get("by_surface")
    if not isinstance(by_surf, dict) or len(by_surf) != 1:
        return
    srec = next(iter(by_surf.values()))
    if not isinstance(srec, dict):
        return
    if srec.get("by_model") is prec.get("by_model"):
        srec["by_model"] = copy.deepcopy(srec["by_model"])
    if "by_traffic" in srec and srec.get("by_traffic") is prec.get("by_traffic"):
        srec["by_traffic"] = copy.deepcopy(srec["by_traffic"])
    if "extra" in srec and srec.get("extra") is prec.get("extra"):
        srec["extra"] = dict(srec["extra"])


def _add_project_counts(prec: dict, surface: str | None, model: str | None, publisher: str | None, counts: dict) -> None:
    """Adds `counts` to `prec`, `prec["by_model"]`, and `prec["by_surface"][surface]` using copy-on-write sharing
    for single-surface project records (cuts 10k-user x 200-project RAM roughly in half with identical output)."""
    surf_key = surface or "unknown"
    by_surf = prec.get("by_surface")
    if by_surf is None:
        _add(prec, counts)
        if model:
            _add(_model_bucket(prec["by_model"], model, surface, publisher), counts)
        srec = {k: prec[k] for k in COUNTERS}
        srec["by_model"] = prec["by_model"]
        if "by_traffic" in prec:
            srec["by_traffic"] = prec["by_traffic"]
        if "extra" in prec:
            srec["extra"] = prec["extra"]
        prec["by_surface"] = {surf_key: srec}
        return
    if len(by_surf) == 1 and surf_key in by_surf and by_surf[surf_key].get("by_model") is prec.get("by_model"):
        srec = by_surf[surf_key]
        _add(prec, counts)
        if model:
            _add(_model_bucket(prec["by_model"], model, surface, publisher), counts)
        _add_scalars(srec, counts)
        if "by_traffic" in prec and "by_traffic" not in srec:
            srec["by_traffic"] = prec["by_traffic"]
        if "extra" in prec and "extra" not in srec:
            srec["extra"] = prec["extra"]
        return
    _detach_single_surface(prec)
    _add(prec, counts)
    if model:
        _add(_model_bucket(prec["by_model"], model, surface, publisher), counts)
    _add_surface_slice(prec, surface, model, publisher, counts)


def _add_surface_slice(prec: dict, surface: str | None, model: str | None, publisher: str | None, counts: dict):
    """prec["by_surface"][surface] = counters + by_model, so project caps can be scoped to their `services`."""
    _detach_single_surface(prec)
    srec = prec.setdefault("by_surface", {}).setdefault(surface or "unknown", dict(_new_counters(), by_model={}))
    _add(srec, counts)
    if model:
        _add(_model_bucket(srec["by_model"], model, surface, publisher), counts)


def _merge_surface_slices(dst: dict, src: dict):
    _detach_single_surface(dst)
    for surf, srec in (src.get("by_surface") or {}).items():
        d = dst.setdefault("by_surface", {}).setdefault(surf, dict(_new_counters(), by_model={}))
        _add(d, srec)
        for model, mrec in (srec.get("by_model") or {}).items():
            _add(_model_bucket(d["by_model"], model, mrec.get("surface"), mrec.get("publisher")), mrec)


def slice_user(rec: dict | None, surfaces) -> dict:
    """The part of one user's usage record that ran on `surfaces`, in the same shape (counters, by_model, by_surface,
    by_project). Exact: built from the per-project surface slices every record carries. Returns `rec` itself when all
    of its usage is on those surfaces."""
    wanted = frozenset(surfaces)
    if not rec:
        out = _new_counters()
        out.update(by_model={}, by_surface={}, by_project={}, last_active=None)
        return out
    if set(rec.get("by_surface") or {}) <= wanted:
        return rec
    out = _new_counters()
    out.update(by_model={}, by_surface={}, by_project={}, last_active=rec.get("last_active"))
    for proj, prec in (rec.get("by_project") or {}).items():
        dst = None
        for surf, srec in (prec.get("by_surface") or {}).items():
            if surf not in wanted:
                continue
            if dst is None:
                dst = out["by_project"].setdefault(proj, dict(_new_counters(), by_model={}))
            _add(out, srec)
            _add(dst, srec)
            _add(out["by_surface"].setdefault(surf, _new_counters()), srec)
            for model, mrec in (srec.get("by_model") or {}).items():
                _add(_model_bucket(out["by_model"], model, surf, mrec.get("publisher")), mrec)
                _add(_model_bucket(dst["by_model"], model, surf, mrec.get("publisher")), mrec)
            _merge_surface_slices(dst, {"by_surface": {surf: srec}})
    return out


_FREEZE_LOCK = threading.Lock()
_COST_LIMIT_LOCK = threading.Lock()
_COST_LIMIT_PERSISTED_AT: dict[tuple[str, int], float] = {}


class _FrozenDict(dict):
    """Read-only dict subclass for cached UsageResult rows (isinstance(..., dict) and json.dumps compatible)."""

    __slots__ = ()

    def _readonly(self, *args, **kwargs):
        raise TypeError("cached UsageResult rows are read-only; copy before mutating")

    __setitem__ = __delitem__ = pop = popitem = clear = update = setdefault = _readonly

    def __ior__(self, other):
        raise TypeError("cached UsageResult rows are read-only; copy before mutating")

    def copy(self) -> dict:
        return dict(self)

    def __deepcopy__(self, memo):
        return {k: copy.deepcopy(v, memo) for k, v in self.items()}


def _freeze_value(val, memo: dict | None = None, val_dedup: dict | None = None):
    t = type(val)
    if t is _FrozenDict:
        return val
    if t is dict:
        if memo is not None:
            hit = memo.get(id(val))
            if hit is not None:
                return hit
        frozen_items = {k: _freeze_value(v, memo, val_dedup) for k, v in val.items()}
        sig = None
        if val_dedup is not None and len(frozen_items) <= 24:
            try:
                sig = tuple(
                    (k, (id(v) if type(v) is _FrozenDict else v))
                    for k, v in frozen_items.items()
                )
                existing = val_dedup.get(sig)
                if existing is not None:
                    if memo is not None:
                        memo[id(val)] = existing
                    return existing
            except TypeError:
                sig = None
        frozen = _FrozenDict(frozen_items)
        if memo is not None:
            memo[id(val)] = frozen
        if sig is not None and val_dedup is not None:
            val_dedup[sig] = frozen
        return frozen
    if t is set:
        return frozenset(val)
    if t is list:
        return tuple(_freeze_value(x, memo, val_dedup) for x in val)
    return val


def warn_bq_error(ctx, source: str, err: Exception, what: str) -> None:
    """Records a BigQuery read error on `ctx`, and on `bytesBilledLimitExceeded` (`cost_limit`) emits an
    actionable warning, readiness alert state, and deduplicated webhook naming `BIGQUERY_MAX_BYTES_BILLED`."""
    ctx.warn_error(source, err, what)
    if getattr(err, "kind", None) != "cost_limit":
        return
    now_dt = dt.datetime.now(dt.timezone.utc)
    now_ts = now_dt.timestamp()
    at_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    max_bytes = int(getattr(ctx, "max_bytes", 0) or 0)
    runtime = "job" if is_job_runtime(getattr(getattr(ctx, "app", None), "environ", None)) else "api"
    event = {
        "at": now_ts,
        "at_iso": at_iso,
        "source": str(source or "bigquery")[:200],
        "what": str(what or "BigQuery usage")[:120],
        "max_bytes": max_bytes,
        "runtime": runtime,
        "env_var": "BIGQUERY_MAX_BYTES_BILLED",
        "config_key": "bigquery.max_bytes_billed",
        "message": str(getattr(err, "message", "") or "BigQuery bytesBilledLimitExceeded")[:400],
    }
    app = getattr(ctx, "app", None)
    with _COST_LIMIT_LOCK:
        if app is not None:
            setattr(app, "_last_bq_cost_limit", dict(event))
        persist_key = (event["source"], max_bytes, runtime)
        should_persist = (now_ts - _COST_LIMIT_PERSISTED_AT.get(persist_key, 0.0)) >= 300.0
        if should_persist:
            _COST_LIMIT_PERSISTED_AT[persist_key] = now_ts
    gcp_client = getattr(ctx, "gcp", None)
    if gcp_client is not None and callable(getattr(gcp_client, "record_cost_limit", None)):
        try:
            gcp_client.record_cost_limit(module="usage", source=event["source"], max_bytes=max_bytes,
                                         message=event["message"], runtime=runtime)
        except Exception:  # pylint: disable=broad-except
            pass
    ctx.warn(
        source,
        "bigquery_max_bytes_billed_exceeded",
        "%s exceeded BigQuery maximum_bytes_billed (%d bytes). Existing blocks are held and no healthy users are "
        "newly blocked while telemetry is degraded. Raise BIGQUERY_MAX_BYTES_BILLED (or bigquery.max_bytes_billed "
        "in config) and verify BigQuery table partitioning." % (what, max_bytes),
    )
    if should_persist and getattr(ctx, "store", None) is not None:
        try:
            def _save_cost_limit(doc):
                doc = dict(doc) if isinstance(doc, dict) else {}
                doc["bq_cost_limit"] = dict(event)
                return doc
            ctx.store.mutate("readiness", _save_cost_limit)
        except Exception:  # pylint: disable=broad-except
            pass
    try:
        from . import webhooks as webhooks_svc
        webhooks_svc.notify_once(
            ctx,
            "bq_cost_limit|%s|%s" % (event["source"], at_iso[:10]),
            "readiness.degraded",
            {
                "overall": "ready_with_warnings",
                "check_id": "bigquery.max_bytes_billed",
                "source": event["source"],
                "env_var": "BIGQUERY_MAX_BYTES_BILLED",
                "config_key": "bigquery.max_bytes_billed",
                "max_bytes_billed": max_bytes,
                "remediation": (
                    "Raise BIGQUERY_MAX_BYTES_BILLED (or bigquery.max_bytes_billed in config) above the scanned bytes "
                    "and verify BigQuery table partitioning."
                ),
            },
        )
    except Exception:  # pylint: disable=broad-except
        pass


def active_bq_cost_limit(ctx, *, ttl_seconds: int = 86400) -> dict | None:
    """Returns the most recent active BigQuery bytesBilledLimitExceeded event.

    Auto-clears an event only when the same runtime (`api` vs `job`) that recorded it now runs with a higher
    `BIGQUERY_MAX_BYTES_BILLED`, or after `ttl_seconds` — never letting an API limit bump hide a failing Enforcer
    Job or an untagged event (G2C-18)."""
    now_ts = time.time()
    cur_limit = int(getattr(ctx, "max_bytes", 0) or 0)
    cur_runtime = "job" if is_job_runtime(getattr(getattr(ctx, "app", None), "environ", None)) else "api"
    cands: list[dict] = []
    app = getattr(ctx, "app", None)
    with _COST_LIMIT_LOCK:
        app_ev = getattr(app, "_last_bq_cost_limit", None) if app is not None else None
        if isinstance(app_ev, dict):
            cands.append(dict(app_ev))
    gcp_client = getattr(ctx, "gcp", None)
    if gcp_client is not None and callable(getattr(gcp_client, "active_cost_limit", None)):
        try:
            g_ev = gcp_client.active_cost_limit(current_max_bytes=cur_limit or None, ttl_seconds=ttl_seconds)
            if isinstance(g_ev, dict):
                cands.append(dict(g_ev))
        except Exception:  # pylint: disable=broad-except
            pass
    store = getattr(ctx, "store", None)
    if store is not None:
        try:
            doc, _ = store.load("readiness")
            s_ev = doc.get("bq_cost_limit") if isinstance(doc, dict) else None
            if isinstance(s_ev, dict):
                cands.append(dict(s_ev))
        except Exception:  # pylint: disable=broad-except
            pass
    valid: list[dict] = []
    for ev in cands:
        ev_at = float(ev.get("at") or 0.0)
        if ev_at <= 0.0 or (now_ts - ev_at) > max(60, int(ttl_seconds)) or (now_ts - ev_at) < -300.0:
            continue
        ev_max = int(ev.get("max_bytes") or 0)
        ev_rt = str(ev.get("runtime") or "").strip().lower()
        if ev_rt == cur_runtime and cur_limit > 0 and ev_max > 0 and cur_limit > ev_max:
            continue
        valid.append(ev)
    if not valid:
        return None
    valid.sort(key=lambda e: float(e.get("at") or 0.0), reverse=True)
    return valid[0]


class UsageResult:
    """Aggregated usage across one or more log sources."""

    def __init__(self, source: str):
        self.source = source
        self.ok = False
        self.records = 0
        self.truncated = False
        self.users: dict[str, dict] = {}
        self.daily: dict[tuple[str, dt.date], dict] = {}
        self.project_last: dict[str, dt.datetime] = {}
        self.principals: dict[str, str] = {}
        self.unattributed: dict[str, dict] = {}     # project -> {"by_model": {model: rec}, counters...}
        self.models_seen: dict[str, dict] = {}      # model -> {publisher, surfaces, projects, users, requests, ...}
        self.google_agents: dict[str, set[str]] = {}  # project -> observed Google-managed service agent emails
        self.attribution: dict[str, int] = {k: 0 for k in ATTRIBUTION_KINDS}
        self.token_sources: dict[str, str] = {}     # surface -> "logs" | "requests_only" | "unavailable"
        self.degraded: set[str] = set()             # log sources that failed while reading (partial telemetry)
        self.absent_surfaces: set[str] = set()      # optional BQ table absent with zero error/degradation
        # Gemini Platform copies of Antigravity requests left out because the Antigravity log already counts them.
        self.excluded_agy_origin_requests = 0
        # Successful calls without a token entry: {person or "" (no identity): {project: {type: requests}}}. None
        # while the Data Access log was not readable, which is not the same as "no such calls".
        self.unmetered: dict | None = None
        self.computed_at: dt.datetime | None = None  # when the logs were read (cache snapshots keep the original time)
        self._frozen = False

    def user(self, person: str) -> dict:
        rec = self.users.get(person)
        if rec is None:
            rec = _new_counters()
            rec.update(by_model={}, by_surface={}, by_project={}, last_active=None, seen_at={})
            self.users[person] = rec
        return rec

    def _see_model(self, model: str, publisher: str | None, surface: str, project: str | None,
                   person: str | None, requests: int, tokens: int, ts):
        m = self.models_seen.setdefault(model, {"publisher": None, "surfaces": set(), "projects": set(),
                                                "users": set(), "requests": 0, "total_tokens": 0,
                                                "first_seen": None, "last_seen": None})
        if publisher and not m["publisher"]:
            m["publisher"] = publisher
        m["surfaces"].add(surface)
        if project:
            m["projects"].add(project)
        if person:
            m["users"].add(person)
        m["requests"] += requests
        m["total_tokens"] += tokens
        if isinstance(ts, dt.datetime):
            if m["first_seen"] is None or ts < m["first_seen"]:
                m["first_seen"] = ts
            if m["last_seen"] is None or ts > m["last_seen"]:
                m["last_seen"] = ts

    def record_google_agent(self, project: str | None, principal: str | None) -> None:
        """Records an observed Google-managed service agent email for `project` (even when SERVICE_ACCOUNT_SUBJECTS=false)."""
        if not isinstance(principal, str) or not principal.strip():
            return
        found = identity.parse(principal)
        if found is not None and found.kind == identity.SERVICE_ACCOUNT and identity.is_google_agent(found.key):
            self.google_agents.setdefault(project or "unknown", set()).add(found.key)

    def add_counts(self, person: str, counts: dict, *, surface: str, project: str | None, model: str | None,
                   publisher: str | None = None, ts=None, raw_principal: str | None = None,
                   attribution: str = "log_identity"):
        self.record_google_agent(project, person)
        if raw_principal and identity.is_workforce_key(person):
            preferred = identity.prefer_workforce_uri(self.principals.get(person), raw_principal, person=person)
            if preferred:
                self.principals[person] = preferred
            elif person not in self.principals and identity.person_key(raw_principal) == person:
                self.principals[person] = raw_principal.strip()
        u = self.user(person)
        _add(u, counts)
        self.attribution[attribution] = self.attribution.get(attribution, 0) + int(counts.get("requests") or 0)
        if model:
            _add(_model_bucket(u["by_model"], model, surface, publisher), counts)
            self._see_model(model, publisher, surface, project, person, int(counts.get("requests") or 0),
                            int(counts.get("total_tokens") or 0), ts)
        srec = u["by_surface"].setdefault(surface, _new_counters())
        _add(srec, counts)
        proj_key = project or "unknown"
        prec = u["by_project"].get(proj_key)
        if prec is None:
            prec = dict(_new_counters(), by_model={})
            u["by_project"][proj_key] = prec
        _add_project_counts(prec, surface, model, publisher, counts)
        if isinstance(ts, dt.datetime):
            if u["last_active"] is None or ts > u["last_active"]:
                u["last_active"] = ts
            where = (project, surface)
            if where not in u["seen_at"] or ts > u["seen_at"][where]:
                u["seen_at"][where] = ts

    def add_record(self, person: str, *, surface: str, project: str | None, model: str | None,
                   requests: int, total: int, prompt: int, cand: int, cached: int, ts=None,
                   raw_principal: str | None = None, publisher: str | None = None, traffic: str | None = None,
                   thoughts: int = 0, cache_write: int = 0, long: dict | None = None,
                   attribution: str = "log_identity"):
        counts = token_counts(prompt=prompt, cand=cand, cached=cached, total=total, thoughts=thoughts,
                              cache_write=cache_write, requests=requests, long=long, traffic=traffic)
        self.add_counts(person, counts, surface=surface, project=project, model=model, publisher=publisher, ts=ts,
                        raw_principal=raw_principal, attribution=attribution)

    def add_unattributed(self, project: str | None, model: str | None, counts: dict, *, surface: str,
                         publisher: str | None = None, ts=None, reason: str = "no_user_identity",
                         principal: str | None = None, principals=()):
        proj = project or "unknown"
        if principal:
            self.record_google_agent(proj, principal)
        for p in principals or ():
            self.record_google_agent(proj, p)
        prec = self.unattributed.get(proj)
        if prec is None:
            prec = dict(_new_counters(), by_model={}, reasons={})
            self.unattributed[proj] = prec
        _add_project_counts(prec, surface, model, publisher, counts)
        prec["reasons"][reason] = prec["reasons"].get(reason, 0) + int(counts.get("requests") or 0)
        self.attribution["unattributed"] += int(counts.get("requests") or 0)
        if model:
            self._see_model(model, publisher, surface, proj, None, int(counts.get("requests") or 0),
                            int(counts.get("total_tokens") or 0), ts)

    def add_unmetered(self, person: str | None, project: str | None, kind: str, requests: int):
        if self.unmetered is None:
            self.unmetered = {}
        if requests > 0:
            kinds = self.unmetered.setdefault(person or "", {}).setdefault(project or "unknown", {})
            kinds[kind] = kinds.get(kind, 0) + int(requests)

    def add_daily(self, person: str, bucket_date: dt.date, *, requests: int, tokens: int):
        cur = self.daily.setdefault((person, bucket_date), {"requests": 0, "total_tokens": 0})
        cur["requests"] += requests
        cur["total_tokens"] += tokens

    def merge(self, other: "UsageResult"):
        self.records += other.records
        self.truncated = self.truncated or other.truncated
        for person, rec in other.users.items():
            u = self.user(person)
            _add(u, rec)
            for model, mrec in (rec.get("by_model") or {}).items():
                _add(_model_bucket(u["by_model"], model, mrec.get("surface"), mrec.get("publisher")), mrec)
            for surf, srec in (rec.get("by_surface") or {}).items():
                _add(u["by_surface"].setdefault(surf, _new_counters()), srec)
            for proj, prec in (rec.get("by_project") or {}).items():
                dst = u["by_project"].setdefault(proj, dict(_new_counters(), by_model={}))
                _detach_single_surface(dst)
                _add(dst, prec)
                for model, pm in (prec.get("by_model") or {}).items():
                    _add(_model_bucket(dst["by_model"], model, pm.get("surface"), pm.get("publisher")), pm)
                _merge_surface_slices(dst, prec)
            la = rec.get("last_active")
            if isinstance(la, dt.datetime) and (u["last_active"] is None or la > u["last_active"]):
                u["last_active"] = la
            for where, ts in (rec.get("seen_at") or {}).items():
                if where not in u["seen_at"] or ts > u["seen_at"][where]:
                    u["seen_at"][where] = ts
        for proj, prec in other.unattributed.items():
            dst = self.unattributed.setdefault(proj, dict(_new_counters(), by_model={}, reasons={}))
            _detach_single_surface(dst)
            _add(dst, prec)
            for r, n in (prec.get("reasons") or {}).items():
                dst["reasons"][r] = dst["reasons"].get(r, 0) + n
            for model, mrec in (prec.get("by_model") or {}).items():
                _add(_model_bucket(dst["by_model"], model, mrec.get("surface"), mrec.get("publisher")), mrec)
            _merge_surface_slices(dst, prec)
        for model, m in other.models_seen.items():
            cur = self.models_seen.setdefault(model, {"publisher": None, "surfaces": set(), "projects": set(),
                                                      "users": set(), "requests": 0, "total_tokens": 0,
                                                      "first_seen": None, "last_seen": None})
            cur["publisher"] = cur["publisher"] or m.get("publisher")
            cur["surfaces"] |= set(m.get("surfaces") or ())
            cur["projects"] |= set(m.get("projects") or ())
            cur["users"] |= set(m.get("users") or ())
            cur["requests"] += m.get("requests", 0)
            cur["total_tokens"] += m.get("total_tokens", 0)
            for k, fn in (("first_seen", min), ("last_seen", max)):
                vals = [v for v in (cur.get(k), m.get(k)) if isinstance(v, dt.datetime)]
                cur[k] = fn(vals) if vals else None
        for k, n in other.attribution.items():
            self.attribution[k] = self.attribution.get(k, 0) + n
        for (person, bdate), drec in other.daily.items():
            self.add_daily(person, bdate, requests=drec["requests"], tokens=drec["total_tokens"])
        for p, raw in other.principals.items():
            if identity.is_workforce_key(p):
                preferred = identity.prefer_workforce_uri(self.principals.get(p), raw, person=p)
                if preferred:
                    self.principals[p] = preferred
                else:
                    self.principals.setdefault(p, raw)
            else:
                self.principals.setdefault(p, raw)
        for proj, agents in (getattr(other, "google_agents", None) or {}).items():
            if agents:
                self.google_agents.setdefault(proj, set()).update(agents)
        for p, last in other.project_last.items():
            if p not in self.project_last or last > self.project_last[p]:
                self.project_last[p] = last
        if getattr(other, "unmetered", None) is not None:
            for person, projects in other.unmetered.items():
                for proj, kinds in projects.items():
                    for kind, n in kinds.items():
                        self.add_unmetered(person, proj, kind, n)
            self.unmetered = self.unmetered if self.unmetered is not None else {}
        self.token_sources.update(other.token_sources)
        self.degraded |= set(getattr(other, "degraded", ()) or ())
        self.absent_surfaces |= set(getattr(other, "absent_surfaces", ()) or ())
        for svc, src_kind in self.token_sources.items():
            if src_kind in ("logs", "requests_only"):
                self.absent_surfaces.discard(svc)
        self.excluded_agy_origin_requests = (int(getattr(self, "excluded_agy_origin_requests", 0) or 0)
                                             + int(getattr(other, "excluded_agy_origin_requests", 0) or 0))

    def freeze(self) -> "UsageResult":
        """Recursively freezes nested usage maps into read-only `_FrozenDict`/`frozenset` views (idempotent, thread-safe).

        Freezes per-user in place with per-user memoization so shared single-surface sub-dicts stay shared and peak
        memory does not double during freezing (L1-02)."""
        if self._frozen:
            return self
        with _FREEZE_LOCK:
            if self._frozen:
                return self
            if type(self.users) is dict:
                for k in list(self.users.keys()):
                    self.users[k] = _freeze_value(self.users[k], {}, {})
                self.users = _FrozenDict(self.users)
            else:
                self.users = _freeze_value(self.users, {}, {})
            if type(self.daily) is dict:
                for k in list(self.daily.keys()):
                    self.daily[k] = _freeze_value(self.daily[k])
                self.daily = _FrozenDict(self.daily)
            else:
                self.daily = _freeze_value(self.daily)
            self.unattributed = _freeze_value(self.unattributed, {})
            self.models_seen = _freeze_value(self.models_seen)
            self.google_agents = _freeze_value(self.google_agents)
            if self.unmetered is not None:
                self.unmetered = _freeze_value(self.unmetered)
            self._frozen = True
        return self

    def shallow_view(self) -> "UsageResult":
        """O(1) deeply immutable view of a cached UsageResult avoiding deep-copying nested per-user dicts on cache hits."""
        if not self._frozen:
            self.freeze()
        view = UsageResult(self.source)
        view.ok = self.ok
        view.records = self.records
        view.truncated = self.truncated
        view.users = self.users
        view.daily = self.daily
        view.project_last = dict(self.project_last)
        view.principals = dict(self.principals)
        view.unattributed = self.unattributed
        view.models_seen = self.models_seen
        view.google_agents = self.google_agents
        view.attribution = dict(self.attribution)
        view.token_sources = dict(self.token_sources)
        view.degraded = set(self.degraded)
        view.absent_surfaces = set(self.absent_surfaces)
        view.excluded_agy_origin_requests = self.excluded_agy_origin_requests
        view.unmetered = self.unmetered
        view.computed_at = self.computed_at
        view._frozen = True
        return view


def _window_params(start: dt.datetime, end: dt.datetime) -> dict:
    return {
        "w_start": start,
        "w_end": end,
        "sfx_start": (start - dt.timedelta(days=1)).strftime("%Y%m%d"),
        "sfx_end": (end + dt.timedelta(days=1)).strftime("%Y%m%d"),
    }


def _long_threshold(ctx) -> int:
    return int((ctx.config.get("pricing") or {}).get("long_context_threshold_tokens") or 200000)


def _add_daily_ts(usage: UsageResult, person: str, ts, rng, tz, requests: int, tokens: int):
    if rng is None or not isinstance(ts, dt.datetime):
        return
    idx = rng.bucket_index(ts.astimezone(tz).date())
    if idx is not None:
        usage.add_daily(person, rng.buckets()[idx], requests=requests, tokens=tokens)


# ---------------------------------------------------------------------------
# Antigravity usage: BigQuery sink + Cloud Logging gap/tail fallback
# ---------------------------------------------------------------------------

DEFAULT_BQ_SETTLE_SECONDS = 900
MAX_LOGGING_TAIL_PROJECTS = 15


def _skip_logging_fanout(ctx) -> bool:
    """True when per-project Cloud Logging `entries:list` tail/fallback must be skipped to prevent 60 QPM 429 storms.

    Skipped whenever > 15 projects are in scope, OR a central BigQuery audit project is configured for a
    multi-project / folder / organization workspace (single-project hubs keep the fresh settled-horizon tail)."""
    projects = getattr(ctx, "projects", None) or ()
    if len(projects) > MAX_LOGGING_TAIL_PROJECTS:
        return True
    if getattr(ctx, "central_audit_project", None):
        st = ((getattr(ctx, "config", None) or {}).get("workspace") or {}).get("scope_type")
        if len(projects) > 1 or st in ("folder", "organization"):
            return True
    return False


def warn_logging_scale(ctx) -> None:
    """`usage_source=logging` reads every project one by one (60 reads per minute quota): say so above 15 projects."""
    count = len(getattr(ctx, "projects", None) or ())
    if count > MAX_LOGGING_TAIL_PROJECTS:
        ctx.warn("api:logging.entries", "logging_mode_scale_limit",
                 "usage_source=logging reads %d projects one by one and can exceed the Cloud Logging read quota "
                 "(recommended up to %d). Use the BigQuery log sink for this scope." % (count, MAX_LOGGING_TAIL_PROJECTS))


def bq_settle_cutoff(ctx, start: dt.datetime, end: dt.datetime, now: dt.datetime | None = None) -> dt.datetime:
    """Settled horizon for fresh reads: BigQuery is used for log timestamps < cutoff, Cloud Logging for >= cutoff.

    Log Router streams entries into BigQuery with a delay and NOT in timestamp order, so a tail that starts after the
    newest BigQuery row misses older entries that have not been streamed yet (observed live: 3 calls -> 1 -> 2 -> 3
    while the sink table filled). Splitting on a fixed horizon (both sides filter on the log `timestamp`) is exact.
    """
    try:
        settle = int((ctx.config.get("caps") or {}).get("bq_settle_seconds", DEFAULT_BQ_SETTLE_SECONDS))
    except (TypeError, ValueError):
        settle = DEFAULT_BQ_SETTLE_SECONDS
    settle = max(0, min(settle, 86400))
    now = now or dt.datetime.now(dt.timezone.utc)
    cutoff = (now - dt.timedelta(seconds=settle)).replace(second=0, microsecond=0)
    return max(start, min(end, cutoff))


def _sources_of(src) -> list:
    if src is None:
        return []
    return src.each() if hasattr(src, "each") else [src]


def _bq_antigravity_one(ctx, src, start: dt.datetime, end: dt.datetime, *, email: str | None = None, rng=None) -> UsageResult:
    f = agy_fields(src)
    if not f["user"]:
        raise GcpError("invalid", message="sink table lacks labels.user_id")
    null = "CAST(NULL AS STRING)"
    where = "%s IS NOT NULL" % f["user"]
    params: dict = dict(_window_params(start, end), long_ctx=_long_threshold(ctx))
    if email:
        where += " AND %s = @email" % f["user"]
        params["email"] = _filter_key(email)
    lname = expr("t", src.schema, "logName", cast="STRING")
    proj_sql = "REGEXP_EXTRACT(%s, r'^projects/([^/]+)/')" % lname if lname else null
    prompt_sql = "IFNULL(%s, 0) + IFNULL(%s, 0)" % (f["prompt"] or "0", f["tool_prompt"] or "0")
    included_sql = included_quota_sql(src.schema, "t", agy_included_quota_values(ctx))
    nano_sql, wtu_sql, failed_sql = agy_outcome_sql(f)
    base = (
        "WITH %s,\nu AS (SELECT %s AS ts, %s AS email, %s AS principal, %s AS model, "
        "IFNULL(%s, 0) AS total, %s AS prompt, IFNULL(%s, 0) AS cand, IFNULL(%s, 0) AS cached, "
        "IFNULL(%s, 0) AS thoughts, %s AS project, %s AS included, %s AS cost_nano, %s AS wtu, %s AS failed "
        "FROM s t WHERE %s)"
        % (src.cte("s", start="w_start", end="w_end", extra_where=where), f["ts"], f["user"], f["principal"] or null,
           f["model"] or null, f["total"] or "0", prompt_sql, f["candidates"] or "0",
           f["cached"] or "0", f["thoughts"] or "0", proj_sql, included_sql, nano_sql, wtu_sql, failed_sql, where)
    )
    row_out = "GREATEST(COALESCE(total, 0) - prompt, cand + thoughts, 0)"
    main_sql = (
        base + "\nSELECT email, model, project, included, failed, cost_nano > 0 AS metered, COUNT(*) AS requests, "
        "SUM(cost_nano) AS cost_nano, SUM(wtu) AS wtu, "
        "SUM(prompt + %s) AS tokens, "
        "SUM(prompt) AS prompt_tokens, SUM(cand) AS candidate_tokens, SUM(cached) AS cached_tokens, "
        "SUM(thoughts) AS thoughts_tokens, SUM(%s) AS output_tokens, "
        "COUNTIF(prompt > @long_ctx) AS long_requests, "
        "SUM(IF(prompt > @long_ctx, prompt, 0)) AS long_input_tokens, "
        "SUM(IF(prompt > @long_ctx, %s, 0)) AS long_output_tokens, "
        "SUM(IF(prompt > @long_ctx, cached, 0)) AS long_cached_tokens, "
        "%s AS principal, MIN(ts) AS first_ts, MAX(ts) AS last_ts\n"
        "FROM u GROUP BY email, model, project, included, failed, metered"
        % (row_out, row_out, row_out, _prefer_mixed_case_sql("principal"))
    )
    tasks = {"main": lambda: ctx.query(main_sql, params, "usage")}
    if rng is not None:
        from .base import bucket_sql
        b_params = dict(params, tz=rng.tz_name, start_date=rng.start, bucket_days=rng.bucket_days)
        b_sql = (base + "\nSELECT %s AS bucket, email, COUNT(*) AS requests, "
                 "SUM(prompt + %s) AS tokens FROM u WHERE NOT failed GROUP BY bucket, email" % (bucket_sql("ts"), row_out))
        tasks["bucket"] = lambda: ctx.query(b_sql, b_params, "usage")
    res = ctx.run(tasks)
    if not res["main"][0]:
        raise res["main"][1]
    usage = UsageResult("bigquery")
    for row in res["main"][1]:
        if not row.get("email"):
            continue
        req = to_int(row.get("requests"))
        usage.records += 0 if row.get("failed") is True else req
        rp, rl = row.get("project"), row.get("last_ts")
        if isinstance(rp, str) and isinstance(rl, dt.datetime):
            if rp not in usage.project_last or rl > usage.project_last[rp]:
                usage.project_last[rp] = rl
        person = identity.person_key(row["email"])
        if person is None:
            continue
        pub, model = clean_model(row.get("model"))
        usage.add_counts(
            person, agy_row_counts(row, included=row.get("included") is True), surface="antigravity",
            project=rp if isinstance(rp, str) else src.project, model=model or "unspecified", publisher=pub,
            ts=rl, raw_principal=row.get("principal"))
        if model and isinstance(row.get("first_ts"), dt.datetime):
            usage._see_model(model, pub, "antigravity", rp, person, 0, 0, row["first_ts"])  # pylint: disable=protected-access
    if rng is not None and res.get("bucket", (False, None))[0]:
        for row in res["bucket"][1]:
            person = identity.person_key(row.get("email"))
            b = row.get("bucket")
            if isinstance(b, dt.datetime):
                b = b.date()
            if person and isinstance(b, dt.date):
                usage.add_daily(person, b, requests=to_int(row.get("requests")), tokens=to_int(row.get("tokens")))
    usage.token_sources["antigravity"] = "logs"
    usage.ok = True
    return usage


def _bq_antigravity(ctx, src, start: dt.datetime, end: dt.datetime, *, email: str | None = None, rng=None) -> UsageResult:
    parts = _sources_of(src)
    if len(parts) == 1:
        return _bq_antigravity_one(ctx, parts[0], start, end, email=email, rng=rng)
    res = ctx.run({s.label: (lambda one=s: _bq_antigravity_one(ctx, one, start, end, email=email, rng=rng)) for s in parts})
    merged = UsageResult("bigquery")
    merged.token_sources["antigravity"] = "logs"
    first_err = None
    any_ok = False
    for s in parts:
        ok, val = res.get(s.label, (False, None))
        if ok:
            any_ok = True
            merged.merge(val)
        else:
            first_err = first_err or val
            warn_bq_error(ctx, s.label, val, "Antigravity BigQuery usage")
    if not any_ok:
        raise first_err or GcpError("unavailable", message="Antigravity BigQuery usage failed")
    merged.ok = True
    return merged


def _user_label_regex(email: str) -> str:
    norm = _filter_key(email)
    parts = [ch if (ch.isalnum() or ch in "@_") else "[%s]" % ch for ch in norm]
    return (
        "(?i)^(user:|principal://goog/subject/|serviceaccount:|"
        "principal://iam[.]googleapis[.]com/projects/-/serviceaccounts/)?%s$" % "".join(parts)
    )


def _principal_label_regex(key: str) -> str:
    fn = getattr(identity, "principal_label_regex", None)
    if callable(fn):
        try:
            return fn(key)
        except ValueError:
            raise GcpError("invalid", message="unsupported principal")
    safe = getattr(identity, "LABEL_SAFE_PUNCT", _LABEL_SAFE_PUNCT)
    parts = []
    for ch in key:
        if ch.isalnum() or ch in "@_":
            parts.append(ch)
        elif ch in safe:
            parts.append("[%s]" % ch)
        else:
            raise GcpError("invalid", message="unsupported principal")
    return "(?i)^%s$" % "".join(parts)


def _log_ts(val: dt.datetime) -> str:
    val = val.astimezone(dt.timezone.utc)
    return val.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if val.microsecond else (iso(val) or "")


def _logging_project(ctx, project: str, log_id: str, start: dt.datetime, end: dt.datetime, email: str | None = None,
                     extra_filter: str = ""):
    flt = 'logName="projects/%s/logs/%s" AND timestamp>="%s" AND timestamp<"%s"' % (
        project, log_id, _log_ts(start), _log_ts(end))
    if extra_filter:
        flt += " AND " + extra_filter
    if email:
        if identity.is_workforce_key(email):
            flt += ' AND labels.user_id=~"%s"' % _principal_label_regex(email)
        elif config.valid_email(email):
            flt += ' AND labels.user_id=~"%s"' % _user_label_regex(email)
        else:
            raise GcpError("invalid", message="invalid email")
    limit = int((ctx.config.get("caps") or {}).get("max_log_entries") or 20000)
    token, fetched, entries, truncated = None, 0, [], False
    want = urllib.parse.unquote(log_id)
    is_job = is_job_runtime(getattr(getattr(ctx, "app", None), "environ", None))
    base_timeout = 45 if is_job else 20
    req_override = get_request_timeout()
    base_eff = min(base_timeout, req_override) if (req_override is not None and not is_job) else base_timeout
    while True:
        rem = None if is_job else remaining_request_timeout()
        if rem is not None:
            if rem <= 0.0:
                raise GcpError("timeout", message="request timeout exceeded")
            req_timeout = max(1, int(min(float(base_eff), rem)))
        else:
            req_timeout = base_eff
        body: dict = {"resourceNames": ["projects/%s" % project], "filter": flt, "orderBy": "timestamp desc",
                      "pageSize": min(1000, max(1, limit - fetched))}
        if token:
            body["pageToken"] = token
        with request_wait_span(is_job=is_job):
            data = ctx.rest("POST", "%s/entries:list" % LOGGING_V2, json_body=body, timeout=req_timeout)
        batch = [e for e in ((data or {}).get("entries") or []) if isinstance(e, dict)
                 and log_id_of(e.get("logName")) == want]
        entries.extend(batch)
        fetched += len((data or {}).get("entries") or [])
        token = (data or {}).get("nextPageToken")
        if not token:
            break
        if fetched >= limit:
            truncated = True
            break
    return entries, truncated


def _agy_log_id(ctx) -> str:
    log_id = (ctx.config.get("caps") or {}).get("inference_log") or DEFAULT_AGY_LOG
    if not config.LOG_NAME_RE.match(log_id):
        raise GcpError("invalid", message="invalid inference_log")
    return log_id


def parse_agy_entry(entry: dict, long_ctx: int, included_values: tuple | None = None) -> dict | None:
    labels = entry.get("labels") if isinstance(entry.get("labels"), dict) else {}
    raw_principal = labels.get("user_id")
    if not isinstance(raw_principal, str) or not raw_principal.strip():
        return None
    payload = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
    meta = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    prompt = to_int(meta.get("promptTokenCount")) + to_int(meta.get("toolUsePromptTokenCount"))
    cand = to_int(meta.get("candidatesTokenCount"))
    thoughts = to_int(meta.get("thoughtsTokenCount"))
    total = to_int(meta.get("totalTokenCount"))
    cached = to_int(meta.get("cachedContentTokenCount"))
    included = is_included_quota_entry(entry, included_values)
    cost_nano = pricing_svc.reported_cost_nano(meta.get("estimatedPaygCostUsd"))
    wtu = max(0, to_int(meta.get("quotaUnitsConsumedWtu")))
    # A failed call (status ERROR: no quota bucket, no tokens) is not usage and Google does not charge it. A row that
    # still reports consumed quota or cost was metered and stays counted whatever its status says.
    status = str(meta.get("status") or "").strip().upper()
    failed = status not in ("", "OK") and not cost_nano and not wtu
    is_long = prompt > long_ctx
    pub, model = clean_model(labels.get("model_id") or labels.get("model"))
    counts = token_counts(prompt=prompt, cand=cand, cached=cached, total=total, thoughts=thoughts, long={
        "long_requests": 1 if is_long else 0, "long_input_tokens": prompt if is_long else 0,
        "long_output_tokens": max(total - prompt, cand + thoughts, 0) if is_long else 0,
        "long_cached_tokens": cached if is_long else 0},
        traffic=INCLUDED_QUOTA_TRAFFIC if included else OVERAGE_TRAFFIC)
    counts = failed_counts() if failed else _with_metering(counts, cost_nano, wtu, included)
    return {"failed": failed, "raw_principal": raw_principal, "person": identity.person_key(raw_principal), "publisher": pub,
            "model": model or "unspecified", "counts": counts, "included_quota": included,
            "ts": timeutil.parse_rfc3339(entry.get("timestamp")),
            "project": entry_project(entry.get("logName"))}


def _logging_antigravity(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None,
                         rng=None, ranges: dict | None = None) -> UsageResult:
    log_id = _agy_log_id(ctx)
    projects = list(ctx.projects)
    is_tail = ranges is not None
    if ranges is not None:
        projects = [p for p in projects if p in ranges]
    else:
        ranges = {p: (start, end) for p in projects}
    usage = UsageResult("logging")
    tz = timeutil.get_zone(ctx.tz_name)
    long_ctx = _long_threshold(ctx)
    included_values = agy_included_quota_values(ctx)
    tasks = {p: (lambda pr=p: _logging_project(ctx, pr, log_id, ranges[pr][0], ranges[pr][1], email=email))
             for p in projects}
    res = ctx.run(tasks)
    hub_err = None
    first_err = None
    any_ok = False
    for p in projects:
        ok, val = res.get(p, (False, None))
        if not ok:
            ctx.warn_error("api:logging.entries:%s" % p, val, "Antigravity Cloud Logging usage")
            usage.degraded.add("api:logging.entries:%s" % p)
            if isinstance(val, GcpError) and first_err is None:
                first_err = val
            if p == ctx.project:
                hub_err = val
            continue
        any_ok = True
        entries, truncated = val
        usage.truncated = usage.truncated or truncated
        for entry in entries:
            item = parse_agy_entry(entry, long_ctx, included_values)
            if item is None:
                continue
            if email and item["person"] != _filter_key(email):
                continue
            usage.records += 0 if item["failed"] else 1
            if item["person"] is None:
                usage.record_google_agent(item["project"] or p, item["raw_principal"])
                continue
            usage.add_counts(item["person"], item["counts"], surface="antigravity", project=item["project"] or p,
                             model=item["model"], publisher=item["publisher"], ts=item["ts"],
                             raw_principal=item["raw_principal"])
            if not item["failed"]:
                _add_daily_ts(usage, item["person"], item["ts"], rng, tz, 1, item["counts"]["total_tokens"])
    if hub_err is not None and (not is_tail or not any_ok):
        raise hub_err
    if projects and not any_ok:
        raise first_err or GcpError("unavailable", message="Antigravity Cloud Logging usage unreadable")
    usage.token_sources["antigravity"] = "logs"
    usage.ok = True
    return usage


def _audit_dataset_degraded(ctx, extra_degraded=()) -> bool:
    """True when `audit_source` recorded a dataset-level lookup error (as opposed to an absent optional table)."""
    ds = getattr(ctx, "audit_dataset", "") or ""
    if not ds:
        return False
    deg = set(getattr(ctx, "degraded", ()) or ()) | set(extra_degraded or ())
    suffix = ".%s" % ds
    return any(isinstance(d, str) and d.startswith("bigquery:") and d.endswith(suffix) for d in deg)


def _backfill_source(src, failed_projects: set[str], is_central: bool):
    """Scopes `src` to `failed_projects` for best-effort BQ tail backfill without double-counting succeeded projects."""
    if src is None or not failed_projects:
        return None
    parts = _sources_of(src)
    if not is_central:
        matched = [s for s in parts if s.project in failed_projects]
        if not matched:
            return None
        return matched[0] if len(matched) == 1 else MultiTableSource(matched)
    cloned = []
    want = sorted(failed_projects)
    for s in parts:
        if isinstance(s, TableSource):
            cloned.append(TableSource(
                s.project, s.dataset, s.table, s.schema, sharded=s.sharded, created=s.created,
                filter_projects=want, exclude_projects=s.exclude_projects,
                location=s.location, sample_table=s.sample_table,
            ))
        else:
            return None
    return cloned[0] if len(cloned) == 1 else MultiTableSource(cloned)


def antigravity_usage(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None,
                      rng=None, fresh: bool = False) -> UsageResult:
    """Reads Antigravity usage from BigQuery sink (with fresh Cloud Logging tail) or Cloud Logging."""
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    skip_log = _skip_logging_fanout(ctx)
    src = ctx.audit_source(AGY_SINK, optional=True, fresh=fresh) if mode in ("auto", "bigquery") else None
    bq_failed = False
    if src is not None:
        try:
            # fresh: BigQuery up to the settled horizon only; Cloud Logging covers [cutoff, end) exactly once
            # (skipped at org/central multi-project scale to avoid crushing the 60 QPM Cloud Logging Read quota).
            bq_end = bq_settle_cutoff(ctx, start, end) if (fresh and mode == "auto" and not skip_log) else end
            usage = _bq_antigravity(ctx, src, start, bq_end, email=email, rng=rng)
            ctx.add_source(src.label)
            if mode == "auto" and not skip_log:
                # Cloud Logging for (a) managed projects that have no per-project sink table yet (always) and
                # (b) the fresh=True window after the settled horizon (entries not yet streamed to BigQuery).
                is_central = bool(ctx.central_audit_project)
                covered = set(ctx.projects) if is_central else {s.project for s in _sources_of(src)}
                tail_ranges = {}
                for p in ctx.projects:
                    if p not in covered:
                        tail_ranges[p] = (start, end)
                    elif bq_end < end:
                        tail_ranges[p] = (bq_end, end)
                if tail_ranges:
                    try:
                        extra = _logging_antigravity(ctx, start, end, email=email, rng=rng, ranges=tail_ranges)
                        usage.merge(extra)
                        ctx.add_source("api:logging.entries")
                        if bq_end < end:
                            failed_cov = {
                                p for p in covered
                                if p in tail_ranges and tail_ranges[p][0] == bq_end
                                and ("api:logging.entries:%s" % p) in extra.degraded
                            }
                            if failed_cov:
                                bf_src = src if failed_cov == covered else _backfill_source(src, failed_cov, is_central)
                                if bf_src is not None:
                                    try:
                                        usage.merge(_bq_antigravity(ctx, bf_src, bq_end, end, email=email, rng=rng))
                                    except GcpError as berr:
                                        warn_bq_error(ctx, src.label, berr, "Antigravity BigQuery tail backfill")
                                        usage.degraded.add(src.label)
                    except GcpError as err:
                        ctx.warn_error("api:logging.entries", err, "Antigravity Cloud Logging usage")
                        usage.degraded.add("api:logging.entries")
                        if bq_end < end:
                            try:
                                usage.merge(_bq_antigravity(ctx, src, bq_end, end, email=email, rng=rng))
                            except GcpError as berr:
                                warn_bq_error(ctx, src.label, berr, "Antigravity BigQuery tail backfill")
                                usage.degraded.add(src.label)
            return usage
        except GcpError as err:
            bq_failed = True
            if err.kind in ("cost_limit", "timeout") or mode == "bigquery" or skip_log:
                warn_bq_error(ctx, src.label, err, "Antigravity BigQuery usage")
                out = UsageResult("unavailable")
                out.degraded.add(src.label)
                out.token_sources["antigravity"] = "unavailable"
                return out
    if mode == "logging" or (mode == "auto" and not skip_log):
        if mode == "logging":
            warn_logging_scale(ctx)
        try:
            usage = _logging_antigravity(ctx, start, end, email=email, rng=rng)
            ctx.add_source("api:logging.entries")
            return usage
        except GcpError as err:
            ctx.warn_error("api:logging.entries", err, "Antigravity Cloud Logging usage")
        out = UsageResult("unavailable")
        out.token_sources["antigravity"] = "unavailable"
        return out
    out = UsageResult("unavailable")
    out.token_sources["antigravity"] = "unavailable"
    if not bq_failed and src is None and not _audit_dataset_degraded(ctx):
        out.absent_surfaces.add("antigravity")
    return out


# ---------------------------------------------------------------------------
# Gemini Platform: inference request metadata logs + Data Access audit correlation
# ---------------------------------------------------------------------------

def header_label_key(ctx) -> str:
    raw = str((ctx.config.get("caps") or {}).get("vertex_user_header_label") or "user").strip().lower()
    return _HEADER_SAFE_RE.sub("", raw)[:40] or "user"


def _header_values(headers: dict, name: str) -> list[str]:
    if not isinstance(headers, dict):
        return []
    for key, val in headers.items():
        if str(key).lower().replace("_", "-") != name:
            continue
        if isinstance(val, dict):
            val = val.get("values") if "values" in val else val.get("value")
        if isinstance(val, str):
            return [val]
        if isinstance(val, list):
            return [str(v) for v in val if isinstance(v, (str, int))]
    return []


def resolve_user_label(value, directory: dict) -> str | None:
    """Header label value -> person key. Accepts an email / workforce principal or the API `uid`."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    person = identity.person_key(raw)
    if person:
        return person
    return directory.get(raw.lower())


def _norm_project(raw, fallback: str | None = None) -> str | None:
    if isinstance(raw, str):
        val = raw.split("/", 1)[1] if raw.startswith("projects/") else raw
        val = val.strip().lower()
        if config.valid_project(val):
            return val
    return fallback


def parse_vertex_entry(entry: dict, *, header_label: str, long_ctx: int, agy_ids: tuple | None = None) -> dict | None:
    """Parses one `aiplatform.googleapis.com/inference_request` entry. Returns None for failed requests.

    `agy_origin` is True for the Gemini Platform copy of an Antigravity request (see DEFAULT_AGY_ORIGIN_*)."""
    if not isinstance(entry, dict):
        return None
    payload = entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
    if str(entry.get("severity") or "").upper() == "ERROR" or payload.get("error"):
        return None
    res_labels = ((entry.get("resource") or {}).get("labels") or {}) if isinstance(entry.get("resource"), dict) else {}
    project = _norm_project(res_labels.get("resource_container"), entry_project(entry.get("logName")))
    pub, model = clean_model(res_labels.get("model_user_id") or res_labels.get("model_id") or res_labels.get("model"),
                             res_labels.get("publisher"))
    if not model:
        return None
    gmeta = ((payload.get("generateContentDetails") or {}).get("usageMetadata") or {}) \
        if isinstance(payload.get("generateContentDetails"), dict) else {}
    cmeta = ((payload.get("rawPredictDetails") or {}).get("usageMetadata") or {}) \
        if isinstance(payload.get("rawPredictDetails"), dict) else {}
    if gmeta:
        prompt = to_int(gmeta.get("promptTokenCount")) + to_int(gmeta.get("toolUsePromptTokenCount"))
        cand = to_int(gmeta.get("candidatesTokenCount"))
        thoughts = to_int(gmeta.get("thoughtsTokenCount"))
        cached = to_int(gmeta.get("cachedContentTokenCount"))
        cache_write = 0
        total = to_int(gmeta.get("totalTokenCount"))
    elif cmeta:
        def g(*names):
            for n in names:
                if n in cmeta:
                    return to_int(cmeta.get(n))
            return 0
        uncached = g("input_tokens", "inputTokens")
        cached = g("cache_read_input_tokens", "cacheReadInputTokens")
        cache_write = g("cache_creation_input_tokens", "cacheCreationInputTokens")
        cand = g("output_tokens", "outputTokens")
        prompt = uncached + cached + cache_write
        thoughts = 0
        total = prompt + cand
    else:
        return None
    is_long = prompt > long_ctx
    extra: dict = {}
    if gmeta:
        extra.update(modality_tokens(gmeta.get("promptTokensDetails"), "input"))
        extra.update(modality_tokens(gmeta.get("candidatesTokensDetails"), "output"))
        for mk, mv in modality_tokens(gmeta.get("cacheTokensDetails"), "input").items():
            if mv:
                extra["cached_" + mk] = extra.get("cached_" + mk, 0) + mv
    elif cmeta:
        cc = cmeta.get("cache_creation") if isinstance(cmeta.get("cache_creation"), dict) else {}
        cw5m = to_int(cc.get("ephemeral_5m_input_tokens"))
        cw1h = to_int(cc.get("ephemeral_1h_input_tokens"))
        extra["cache_write_5m_tokens"] = cw5m
        extra["cache_write_1h_tokens"] = cw1h
        if is_long:
            if cw5m > 0:
                extra["long_cache_write_5m_tokens"] = cw5m
            if cw1h > 0:
                extra["long_cache_write_1h_tokens"] = cw1h
    lat = duration_ms(payload.get("requestDuration"))
    if lat:
        extra.update(latency_ms_sum=lat, latency_samples=1)
    traffic = normalize_traffic(payload.get("trafficType"))
    counts = token_counts(prompt=prompt, cand=cand, cached=cached, total=total, thoughts=thoughts,
                          cache_write=cache_write, traffic=traffic, extra=extra, long={
                              "long_requests": 1 if is_long else 0, "long_input_tokens": prompt if is_long else 0,
                              "long_output_tokens": max(total - prompt, cand + thoughts, 0) if is_long else 0,
                              "long_cached_tokens": cached if is_long else 0,
                              "long_cache_write_tokens": cache_write if is_long else 0})
    headers = payload.get("httpHeaders") if isinstance(payload.get("httpHeaders"), dict) else {}
    user_vals = _header_values(headers, HEADER_LABEL_PREFIX + header_label)
    principal = payload.get("principal")
    if isinstance(principal, dict):
        principal = (principal.get("id") or principal.get("email") or principal.get("principalEmail")
                     or principal.get("serviceAccount"))
    entry_ts = timeutil.parse_rfc3339(entry.get("timestamp"))
    ts = timeutil.parse_rfc3339(payload.get("requestStartTime")) or entry_ts
    log_ts = entry_ts or ts
    labels = entry.get("labels") if isinstance(entry.get("labels"), dict) else {}
    return {"project": project, "publisher": pub, "model": model, "counts": counts, "traffic": traffic,
            "user_label": user_vals[0] if user_vals else None,
            "principal": principal if isinstance(principal, str) else None,
            "location": str(res_labels.get("location") or "").strip().lower() or None,
            "app": str(labels.get("app") or "").strip()[:120] or None,
            "agy_origin": is_agy_origin(labels, agy_ids),
            "ts": ts, "log_ts": log_ts, "key": str(entry.get("insertId") or "")}


def _minute(ts) -> dt.datetime | None:
    if not isinstance(ts, dt.datetime):
        return None
    ts = ts.astimezone(dt.timezone.utc)
    return ts.replace(second=0, microsecond=0)


def _vertex_fields(src) -> dict:
    s = src.schema

    def p(*paths, cast="INT64"):
        cands = []
        for path in paths:
            cands.extend(payload_paths(s, path))
        return expr("t", s, *cands, cast=cast)

    hdr = "httpHeaders.%s" % (HEADER_LABEL_PREFIX.replace("-", "_") + "{label}")
    return {
        "project": expr("t", s, "resource.labels.resource_container", cast="STRING"),
        "publisher": expr("t", s, "resource.labels.publisher", cast="STRING"),
        "model": expr("t", s, "resource.labels.model_user_id", "resource.labels.model_id", cast="STRING"),
        "start": p("requestStartTime", cast="TIMESTAMP"),
        "traffic": p("trafficType", cast="STRING"),
        "severity": expr("t", s, "severity", cast="STRING"),
        "error": p("error.code", cast="STRING"),
        "error_msg": p("error.message", cast="STRING"),
        "error_status": p("error.status", cast="STRING"),
        "client_label": expr("t", s, "labels.client", cast="STRING"),
        "g_prompt": p("generateContentDetails.usageMetadata.promptTokenCount"),
        "g_tool": p("generateContentDetails.usageMetadata.toolUsePromptTokenCount"),
        "g_cand": p("generateContentDetails.usageMetadata.candidatesTokenCount"),
        "g_thoughts": p("generateContentDetails.usageMetadata.thoughtsTokenCount"),
        "g_cached": p("generateContentDetails.usageMetadata.cachedContentTokenCount"),
        "g_total": p("generateContentDetails.usageMetadata.totalTokenCount"),
        "c_in": p("rawPredictDetails.usageMetadata.input_tokens", "rawPredictDetails.usageMetadata.inputTokens"),
        "c_out": p("rawPredictDetails.usageMetadata.output_tokens", "rawPredictDetails.usageMetadata.outputTokens"),
        "c_cr": p("rawPredictDetails.usageMetadata.cache_read_input_tokens",
                  "rawPredictDetails.usageMetadata.cacheReadInputTokens"),
        "c_cw": p("rawPredictDetails.usageMetadata.cache_creation_input_tokens",
                  "rawPredictDetails.usageMetadata.cacheCreationInputTokens"),
        "principal": p("principal.id", "principal.email", "principal", cast="STRING"),
        "location": expr("t", s, "resource.labels.location", cast="STRING"),
        "app": expr("t", s, "labels.app", cast="STRING"),
        "duration": p("requestDuration", cast="STRING"),
        "c_cw5m": p("rawPredictDetails.usageMetadata.cache_creation.ephemeral_5m_input_tokens"),
        "c_cw1h": p("rawPredictDetails.usageMetadata.cache_creation.ephemeral_1h_input_tokens"),
        "mod_in": _repeated_path(s, "generateContentDetails.usageMetadata.promptTokensDetails"),
        "mod_out": _repeated_path(s, "generateContentDetails.usageMetadata.candidatesTokensDetails"),
        "mod_cached": _repeated_path(s, "generateContentDetails.usageMetadata.cacheTokensDetails"),
        "header_tpl": hdr,
        "ts": "t.%s" % quote_ident(src.time_column()),
        "log": expr("t", s, "logName", cast="STRING"),
    }


def _repeated_path(s, payload_path: str) -> str | None:
    """SQL path of a REPEATED STRUCT<modality, tokenCount> payload field (no repeated ancestors), or None."""
    if s is None:
        return None
    for cand in payload_paths(s, payload_path):
        cur, names, ok, node = s.tree, [], True, None
        parts = cand.split(".")
        for i, part in enumerate(parts):
            node = cur.get(part.lower())
            if node is None or (node.mode == "REPEATED" and i != len(parts) - 1):
                ok = False
                break
            names.append(node.name)
            cur = node.children
        if ok and node is not None and node.mode == "REPEATED" and "modality" in node.children \
                and "tokencount" in node.children:
            return "t." + ".".join(quote_ident(n) for n in names)
    return None


def _modality_sum_sql(path: str | None, modality: str) -> str:
    if not path:
        return "0"
    return ("(SELECT IFNULL(SUM(SAFE_CAST(d.tokenCount AS INT64)), 0) FROM UNNEST(%s) d "
            "WHERE UPPER(CAST(d.modality AS STRING)) = '%s')" % (path, modality.upper()))


_VERTEX_SCHEMA_REFRESH_LOCK = threading.Lock()
_FALLBACK_VERTEX_SCHEMA_REFRESH_AT: dict = {}


def _vertex_schema_cooldown_map(ctx) -> dict:
    registry = getattr(getattr(ctx, "app", None), "registry", None)
    m = getattr(registry, "_vertex_schema_refresh_at", None)
    if isinstance(m, dict):
        return m
    return _FALLBACK_VERTEX_SCHEMA_REFRESH_AT


def _should_refresh_vertex_schema(ctx, src, *, force: bool = False) -> bool:
    """Enforces a per-table SCHEMA_TTL (300s) cooldown so missing optional columns don't hammer tables.get."""
    if force:
        return True
    key = (src.project, src.dataset, getattr(src, "sample_table", src.table))
    cmap = _vertex_schema_cooldown_map(ctx)
    now_m = time.monotonic()
    with _VERTEX_SCHEMA_REFRESH_LOCK:
        last = cmap.get(key)
        if last is not None and (now_m - last) < SCHEMA_TTL:
            return False
        cmap[key] = now_m
        if len(cmap) > 512:
            cutoff = now_m - SCHEMA_TTL
            for k in [k for k, ts in cmap.items() if ts < cutoff]:
                cmap.pop(k, None)
        return True


def _refresh_vertex_schema(ctx, src) -> bool:
    """Re-fetches BigQuery table schema live when Cloud Logging auto-evolves inference_request columns."""
    registry = getattr(getattr(ctx, "app", None), "registry", None)
    if registry is None or not hasattr(registry, "get_schema_and_location"):
        return False
    try:
        fresh_schema, loc = registry.get_schema_and_location(
            src.project, src.dataset, getattr(src, "sample_table", src.table),
            quota_project=ctx.quota_project, fresh=True,
        )
        if fresh_schema is not None:
            src.schema = fresh_schema
            if loc:
                src.location = loc
            return True
    except Exception:  # pylint: disable=broad-except
        return False
    return False


_VERTEX_REFRESH_COLS = (
    "g_prompt", "g_cand", "g_total", "g_thoughts", "g_cached", "g_tool",
    "c_in", "c_out", "c_cr", "c_cw", "c_cw5m", "c_cw1h",
    "mod_in", "mod_out", "mod_cached", "traffic", "error", "error_msg", "error_status", "client_label",
)
_DA_PROJECTED_COLS = ("timestamp", "logName", "protopayload_auditlog", "operation")


def _prepare_vertex_inf_sql_parts(ctx, src, *, force_schema_refresh: bool = False) -> dict:
    """Resolves Vertex inference_request SQL expressions with SCHEMA_TTL-throttled schema refresh."""
    f = _vertex_fields(src)
    if not f["model"]:
        raise GcpError("invalid", message="inference_request sink table lacks resource.labels.model_user_id")
    label = header_label_key(ctx).replace("-", "_")

    def _header_sql(s_obj, f_obj):
        hcol = f_obj["header_tpl"].format(label=label)
        hpaths = payload_paths(s_obj, hcol)
        return expr("t", s_obj, *[c + ".values[0]" for c in hpaths], *[c + ".values" for c in hpaths],
                    *hpaths, cast="STRING")

    user_sql = _header_sql(src.schema, f)
    agy_ids = agy_origin_ids(ctx)
    origin_sql = agy_origin_sql(src.schema, "t", agy_ids)
    if (not all(f.get(k) for k in _VERTEX_REFRESH_COLS) or not user_sql or not origin_sql) and \
            _should_refresh_vertex_schema(ctx, src, force=force_schema_refresh):
        if _refresh_vertex_schema(ctx, src):
            f = _vertex_fields(src)
            if not f["model"]:
                raise GcpError("invalid", message="inference_request sink table lacks resource.labels.model_user_id")
            user_sql = _header_sql(src.schema, f)
            origin_sql = agy_origin_sql(src.schema, "t", agy_ids)
    null = "CAST(NULL AS STRING)"
    log_proj = "REGEXP_EXTRACT(%s, r'^projects/([^/]+)/')" % f["log"] if f["log"] else null
    proj = f["project"] or log_proj
    z = lambda col: "IFNULL(%s, 0)" % (col or "0")  # noqa: E731
    prompt = "(%s + %s + %s + %s + %s)" % (z(f["g_prompt"]), z(f["g_tool"]), z(f["c_in"]), z(f["c_cr"]), z(f["c_cw"]))
    cand = "(%s + %s)" % (z(f["g_cand"]), z(f["c_out"]))
    thoughts = z(f["g_thoughts"])
    cached = "(%s + %s)" % (z(f["g_cached"]), z(f["c_cr"]))
    cwrite = z(f["c_cw"])
    total = "GREATEST(%s, %s + %s + %s)" % (z(f["g_total"]), prompt, cand, thoughts)
    ok = []
    if f["severity"]:
        ok.append("UPPER(IFNULL(%s, '')) != 'ERROR'" % f["severity"])
    for err_col in (f["error"], f["error_msg"], f["error_status"]):
        if err_col:
            ok.append("NULLIF(TRIM(%s), '') IS NULL" % err_col)
    meta_cols = [c for c in (f["g_prompt"], f["g_cand"], f["g_total"], f["g_tool"], f["g_cached"], f["g_thoughts"],
                             f["c_in"], f["c_out"], f["c_cr"], f["c_cw"]) if c]
    if meta_cols:
        ok.append("(%s)" % " OR ".join("%s IS NOT NULL" % c for c in meta_cols))
    else:
        ok.append("FALSE")
    where = " AND ".join(ok) if ok else "TRUE"
    start_ts = "IFNULL(%s, %s)" % (f["start"], f["ts"]) if f["start"] else f["ts"]
    extra_cols = [("%s_%s_tokens" % (m, d), _modality_sum_sql(f["mod_in" if d == "input" else "mod_out"], m))
                  for m in MODALITIES for d in ("input", "output")]
    cached_mod_keys: list[str] = []
    if f.get("mod_cached"):
        for m in MODALITIES:
            ck = "cached_%s_input_tokens" % m
            cached_mod_keys.append(ck)
            extra_cols.append((ck, _modality_sum_sql(f["mod_cached"], m)))
    extra_cols += [("cache_write_5m_tokens", z(f["c_cw5m"])), ("cache_write_1h_tokens", z(f["c_cw1h"]))]
    lat_sql = ("IFNULL(SAFE_CAST(REGEXP_EXTRACT(%s, r'^([0-9.]+)s$') AS FLOAT64) * 1000, 0)" % f["duration"]
               if f["duration"] else "0")
    extra_cols += [("latency_ms_sum", "CAST(ROUND(%s) AS INT64)" % lat_sql),
                   ("latency_samples", "IF(%s > 0, 1, 0)" % lat_sql)]
    return {
        "f": f, "user_sql": user_sql, "origin_sql": origin_sql, "null": null,
        "log_proj": log_proj, "proj": proj, "prompt": prompt, "cand": cand,
        "thoughts": thoughts, "cached": cached, "cwrite": cwrite, "total": total,
        "where": where, "start_ts": start_ts, "extra_cols": extra_cols,
        "cached_mod_keys": cached_mod_keys,
    }


_HEX16_RE = re.compile(r"^[0-9a-f]{16}\Z")
_STREAM_PROJECT_BATCH_SIZE = 8


def _query_rows_iter(ctx, sql: str, params=None, module: str = "usage"):
    """Streams BigQuery rows page-by-page via `Gcp.query_iter` on real BigQuery (or a streaming mock),
    falling back to `ctx.query(...)` on fake/test clients that only override `query()`."""
    gcp_client = getattr(ctx, "gcp", None)
    use_iter = (
        gcp_client is not None
        and callable(getattr(gcp_client, "query_iter", None))
        and (
            (isinstance(gcp_client, Gcp) and type(gcp_client).query is Gcp.query)
            or bool(getattr(gcp_client, "_prefer_query_iter", False))
        )
    )
    if use_iter:
        return gcp_client.query_iter(
            sql, params or {}, quota_project=ctx.quota_project, module=module,
            max_bytes=ctx.max_bytes,
        )
    return iter(ctx.query(sql, params or {}, module))


_PROJECT_ID_BQ_RE = (
    r"^(?:[a-z][a-z0-9\-]{4,28}[a-z0-9]|"
    r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+"
    r":[a-z][a-z0-9\-]{4,28}[a-z0-9])$"
)


def _vertex_proj_key_sql(proj_col: str, log_proj_col: str, default_param: str) -> str:
    """Normalizes a Vertex project column identically to `_norm_project(proj, _norm_project(log_proj, default))`,
    supporting both standard and domain-scoped (`example.com:my-proj`) GCP project IDs."""
    def _strip(c: str) -> str:
        return "LOWER(TRIM(IF(STARTS_WITH(IFNULL(%s, ''), 'projects/'), SUBSTR(%s, 10), IFNULL(%s, ''))))" % (c, c, c)
    ps = _strip(proj_col)
    ls = _strip(log_proj_col)
    return (
        "CASE WHEN LENGTH(%s) <= 100 AND REGEXP_CONTAINS(%s, r'%s') THEN %s "
        "WHEN LENGTH(%s) <= 100 AND REGEXP_CONTAINS(%s, r'%s') THEN %s "
        "ELSE %s END"
        % (ps, ps, _PROJECT_ID_BQ_RE, ps, ls, ls, _PROJECT_ID_BQ_RE, ls, default_param)
    )


def _uid_filter_list(email: str) -> list[str]:
    ek = _filter_key(email)
    uids = set(identity.uid_candidates(ek))
    uids.add(identity.legacy_uid_for(ek))
    leg_fn = getattr(identity, "workforce_legacy_key", None)
    if callable(leg_fn):
        leg = leg_fn(ek)
        if leg:
            uids.update(identity.uid_candidates(leg))
            uids.add(identity.legacy_uid_for(leg))
    return sorted(u for u in uids if u)


def _parse_vertex_inf_row(r: dict, src_project: str | None, extra_keys: tuple[str, ...]) -> dict | None:
    pub, model = clean_model(r.get("model"), r.get("publisher"))
    if not model:
        return None
    traffic = normalize_traffic(r.get("traffic"))
    extra = {k: to_int(r.get(k)) for k in extra_keys if to_int(r.get(k))}
    counts = token_counts(
        prompt=to_int(r.get("prompt_tokens")), cand=to_int(r.get("candidate_tokens")),
        cached=to_int(r.get("cached_tokens")), total=to_int(r.get("tokens")),
        thoughts=to_int(r.get("thoughts_tokens")), cache_write=to_int(r.get("cache_write_tokens")),
        requests=to_int(r.get("requests")), traffic=traffic, extra=extra,
        long={k: to_int(r.get(k)) for k in LONG_COUNTERS},
    )
    minute = r.get("minute")
    proj_id = _norm_project(r.get("project"), _norm_project(r.get("log_project"), src_project))
    log_ts = r.get("max_log_ts") if isinstance(r.get("max_log_ts"), dt.datetime) else (
        r.get("log_hour") if isinstance(r.get("log_hour"), dt.datetime) else (
            r.get("last_ts") if isinstance(r.get("last_ts"), dt.datetime) else minute))
    ts_val = r.get("last_ts") if isinstance(r.get("last_ts"), dt.datetime) else minute
    first_ts = r.get("first_ts") if isinstance(r.get("first_ts"), dt.datetime) else ts_val
    return {
        "project": proj_id, "publisher": pub, "model": model, "counts": counts,
        "traffic": traffic, "user_label": r.get("user_label"), "principal": r.get("principal"),
        "location": (str(r.get("location") or "").strip().lower() or None),
        "app": (str(r.get("app") or "").strip()[:120] or None),
        "agy_origin": r.get("agy_origin") is True,
        "ts": ts_val,
        "first_ts": first_ts,
        "log_ts": log_ts,
        "log_hour": r.get("log_hour") if isinstance(r.get("log_hour"), dt.datetime) else None,
        "bucket": r.get("bucket"),
        "minute": _minute(minute) if isinstance(minute, dt.datetime) else _minute(r.get("last_ts")),
    }


def _bq_vertex_inference_iter(ctx, src, start: dt.datetime, end: dt.datetime, *,
                              aggregate_grain: str = "minute", email: str | None = None, rng=None,
                              project_filter: str | None = None, model_filter: str | None = None,
                              include_location: bool = True, include_app: bool = True,
                              order_by_pm: bool = False, on_window_has_inf=None):
    """Runs one BigQuery query on `aiplatform.googleapis.com/inference_request` and streams parsed rows."""
    parts = _prepare_vertex_inf_sql_parts(ctx, src)
    f = parts["f"]
    null = parts["null"]
    extra_cols = parts["extra_cols"]
    cached_mod_keys = parts["cached_mod_keys"]
    pre_where = [parts["where"], "%s IS NOT NULL" % f["model"]]
    params: dict = dict(_window_params(start, end), long_ctx=_long_threshold(ctx))
    proj_key_expr = _vertex_proj_key_sql("project", "log_project", "@default_inf_project")
    model_norm_expr = sql_norm_model("model")
    if project_filter or order_by_pm:
        params["default_inf_project"] = (src.project or "").lower()
    outer_where = []
    if project_filter:
        outer_where.append("%s = @filter_project" % proj_key_expr)
        params["filter_project"] = project_filter.lower()
    if model_filter:
        outer_where.append("%s = @filter_model" % model_norm_expr)
        params["filter_model"] = model_filter.lower()
    if email:
        params["filter_email"] = _filter_key(email)
        params["filter_uids"] = _uid_filter_list(email)
        outer_where.append(
            "(%s = @filter_email OR LOWER(TRIM(IFNULL(user_label, ''))) IN UNNEST(@filter_uids) "
            "OR %s = @filter_email)"
            % (sql_norm_principal("IFNULL(user_label, '')"), sql_norm_principal("IFNULL(principal, '')"))
        )

    grain = (aggregate_grain or "minute").lower()
    if grain == "minute":
        time_select = "TIMESTAMP_TRUNC(ts, MINUTE) AS minute, TIMESTAMP_TRUNC(raw_ts, HOUR) AS log_hour, CAST(NULL AS DATE) AS bucket"
        time_group = ["minute", "log_hour"]
    elif grain == "bucket" and rng is not None:
        from .base import bucket_sql
        params.update(tz=rng.tz_name, start_date=rng.start, bucket_days=rng.bucket_days)
        time_select = "CAST(NULL AS TIMESTAMP) AS minute, CAST(NULL AS TIMESTAMP) AS log_hour, %s AS bucket" % bucket_sql("raw_ts")
        time_group = ["bucket"]
    elif grain in ("hour", "day", "month"):
        unit = grain.upper()
        time_select = ("CAST(NULL AS TIMESTAMP) AS minute, TIMESTAMP_TRUNC(raw_ts, %s) AS log_hour, CAST(NULL AS DATE) AS bucket" % unit)
        time_group = ["log_hour"]
    else:
        time_select = "CAST(NULL AS TIMESTAMP) AS minute, CAST(NULL AS TIMESTAMP) AS log_hour, CAST(NULL AS DATE) AS bucket"
        time_group = []

    loc_sel = "location" if include_location else "CAST(NULL AS STRING) AS location"
    app_sel = "app" if include_app else "CAST(NULL AS STRING) AS app"
    dim_group = list(time_group) + ["project", "log_project", "publisher", "model", "user_label", "principal", "traffic"]
    if include_location:
        dim_group.append("location")
    if include_app:
        dim_group.append("app")
    dim_group.append("agy_origin")

    pm_sel = ""
    order_clause = ""
    if order_by_pm:
        pm_sel = "%s AS proj_key, %s AS model_norm, " % (_sql_hex_key(proj_key_expr), _sql_hex_key(model_norm_expr))
        dim_group = ["proj_key", "model_norm"] + dim_group
        order_clause = " ORDER BY proj_key, model_norm" + (", minute" if grain == "minute" else "")

    where_v = (" WHERE " + " AND ".join(outer_where)) if outer_where else ""
    extra_sel = ", ".join("SUM(x_%s) AS %s" % (name, name) for name, _ in extra_cols)
    main_select_body = (
        "%s%s, "
        "project, log_project, publisher, model, user_label, principal, "
        "traffic, %s, %s, agy_origin, COUNT(*) AS requests, SUM(prompt) AS prompt_tokens, "
        "SUM(cand) AS candidate_tokens, "
        "SUM(thoughts) AS thoughts_tokens, SUM(cached) AS cached_tokens, SUM(cwrite) AS cache_write_tokens, "
        "SUM(total) AS tokens, COUNTIF(prompt > @long_ctx) AS long_requests, "
        "SUM(IF(prompt > @long_ctx, prompt, 0)) AS long_input_tokens, "
        "SUM(IF(prompt > @long_ctx, GREATEST(total - prompt, cand + thoughts, 0), 0)) AS long_output_tokens, "
        "SUM(IF(prompt > @long_ctx, cached, 0)) AS long_cached_tokens, "
        "SUM(IF(prompt > @long_ctx, cwrite, 0)) AS long_cache_write_tokens, "
        "SUM(IF(prompt > @long_ctx, x_cache_write_5m_tokens, 0)) AS long_cache_write_5m_tokens, "
        "SUM(IF(prompt > @long_ctx, x_cache_write_1h_tokens, 0)) AS long_cache_write_1h_tokens, "
        "%s, MIN(ts) AS first_ts, MAX(ts) AS last_ts, MAX(raw_ts) AS max_log_ts"
        % (pm_sel, time_select, loc_sel, app_sel, extra_sel)
    )
    cte_prefix = (
        "WITH %s,\nv AS (SELECT %s AS ts, %s AS raw_ts, %s AS project, %s AS log_project, %s AS publisher, %s AS model, "
        "%s AS user_label, %s AS principal, IFNULL(%s, 'ON_DEMAND') AS traffic, %s AS prompt, %s AS cand, "
        "%s AS thoughts, %s AS cached, %s AS cwrite, %s AS total, LOWER(%s) AS location, %s AS app, "
        "%s AS agy_origin, %s "
        "FROM s t WHERE %s AND %s IS NOT NULL)\n"
        % (src.cte("s", start="w_start", end="w_end", extra_where=pre_where), parts["start_ts"], f["ts"],
           parts["proj"], parts["log_proj"], f["publisher"] or null, f["model"],
           parts["user_sql"] or null, f["principal"] or null, f["traffic"] or "CAST(NULL AS STRING)",
           parts["prompt"], parts["cand"], parts["thoughts"], parts["cached"], parts["cwrite"], parts["total"],
           f["location"] or null, f["app"] or null, parts["origin_sql"] or "FALSE",
           ", ".join("%s AS x_%s" % (sql_e, name) for name, sql_e in extra_cols), parts["where"], f["model"])
    )
    use_sentinel = bool(on_window_has_inf is not None and outer_where)
    if use_sentinel:
        sent_pm = "'' AS proj_key, '' AS model_norm, " if order_by_pm else ""
        sent_extra = ", ".join("CAST(0 AS INT64) AS %s" % name for name, _ in extra_cols)
        sent_select = (
            "SELECT 1 AS _win_sentinel, %s"
            "CAST(NULL AS TIMESTAMP) AS minute, CAST(NULL AS TIMESTAMP) AS log_hour, CAST(NULL AS DATE) AS bucket, "
            "CAST(NULL AS STRING) AS project, CAST(NULL AS STRING) AS log_project, CAST(NULL AS STRING) AS publisher, "
            "CAST(NULL AS STRING) AS model, CAST(NULL AS STRING) AS user_label, CAST(NULL AS STRING) AS principal, "
            "CAST(NULL AS STRING) AS traffic, CAST(NULL AS STRING) AS location, CAST(NULL AS STRING) AS app, "
            "FALSE AS agy_origin, CAST(0 AS INT64) AS requests, CAST(0 AS INT64) AS prompt_tokens, "
            "CAST(0 AS INT64) AS candidate_tokens, CAST(0 AS INT64) AS thoughts_tokens, "
            "CAST(0 AS INT64) AS cached_tokens, CAST(0 AS INT64) AS cache_write_tokens, "
            "CAST(0 AS INT64) AS tokens, CAST(0 AS INT64) AS long_requests, "
            "CAST(0 AS INT64) AS long_input_tokens, CAST(0 AS INT64) AS long_output_tokens, "
            "CAST(0 AS INT64) AS long_cached_tokens, CAST(0 AS INT64) AS long_cache_write_tokens, "
            "CAST(0 AS INT64) AS long_cache_write_5m_tokens, CAST(0 AS INT64) AS long_cache_write_1h_tokens, "
            "%s, CAST(NULL AS TIMESTAMP) AS first_ts, CAST(NULL AS TIMESTAMP) AS last_ts, "
            "CAST(NULL AS TIMESTAMP) AS max_log_ts "
            "FROM (SELECT 1 AS _x FROM v WHERE %s IS NOT NULL LIMIT 1) AS _chk"
            % (sent_pm, sent_extra, model_norm_expr)
        )
        outer_order = (
            " ORDER BY _win_sentinel DESC, proj_key, model_norm" + (", minute" if grain == "minute" else "")
            if order_by_pm else " ORDER BY _win_sentinel DESC"
        )
        sql = (
            "%sSELECT * FROM (\n"
            "  SELECT 0 AS _win_sentinel, %s FROM v%s GROUP BY %s\n"
            "  UNION ALL\n"
            "  %s\n"
            ") AS _u%s"
            % (cte_prefix, main_select_body, where_v, ", ".join(dim_group), sent_select, outer_order)
        )
    else:
        sql = "%sSELECT %s\nFROM v%s GROUP BY %s%s" % (
            cte_prefix, main_select_body, where_v, ", ".join(dim_group), order_clause
        )
    raw_iter = _query_rows_iter(ctx, sql, params, "usage")
    extra_keys = EXTRA_COUNTERS + tuple(cached_mod_keys) + ("long_cache_write_5m_tokens", "long_cache_write_1h_tokens")

    def _parsed():
        for r in raw_iter:
            if r.get("_win_sentinel"):
                if on_window_has_inf is not None:
                    on_window_has_inf()
                continue
            item = _parse_vertex_inf_row(r, src.project, extra_keys)
            if item is not None:
                yield item

    return _parsed()


def _bq_vertex_inference_one(ctx, src, start: dt.datetime, end: dt.datetime, *,
                             aggregate_grain: str = "minute", email: str | None = None, rng=None,
                             project_filter: str | None = None, model_filter: str | None = None,
                             include_location: bool = True, include_app: bool = True,
                             order_by_pm: bool = False) -> list[dict]:
    return list(_bq_vertex_inference_iter(
        ctx, src, start, end, aggregate_grain=aggregate_grain, email=email, rng=rng,
        project_filter=project_filter, model_filter=model_filter,
        include_location=include_location, include_app=include_app, order_by_pm=order_by_pm,
    ))


def _bq_vertex_inference(ctx, src, start: dt.datetime, end: dt.datetime) -> list[dict]:
    parts = _sources_of(src)
    if len(parts) == 1:
        return _bq_vertex_inference_one(ctx, parts[0], start, end)
    res = ctx.run({s.label: (lambda one=s: _bq_vertex_inference_one(ctx, one, start, end)) for s in parts})
    out, first_err, any_ok = [], None, False
    for s in parts:
        ok, val = res.get(s.label, (False, None))
        if ok:
            any_ok = True
            out.extend(val)
        else:
            first_err = first_err or val
            ctx.warn_error(s.label, val, "Gemini Platform inference request logs")
    if not any_ok:
        raise first_err or GcpError("unavailable", message="Gemini Platform inference request logs failed")
    return out


def _build_da_dedup_cte(dsrc, cte_src_name: str = "da_src", cte_out_name: str = "v") -> tuple[str, str] | None:
    """Builds the Data Access pre-QUALIFY filter and streaming-dedup CTE for BigQuery Vertex audit queries."""
    s = dsrc.schema
    principal = expr("t", s, "protopayload_auditlog.authenticationInfo.principalEmail", cast="STRING")
    service = expr("t", s, "protopayload_auditlog.serviceName", cast="STRING")
    method = expr("t", s, "protopayload_auditlog.methodName", cast="STRING")
    resource = expr("t", s, "protopayload_auditlog.resourceName", cast="STRING")
    lname = expr("t", s, "logName", cast="STRING")
    ts = "t.%s" % quote_ident(dsrc.time_column())
    if not (principal and service and method):
        return None
    subject = expr("t", s, "protopayload_auditlog.authenticationInfo.principalSubject", cast="STRING")
    if subject:
        s_low = "LOWER(%s)" % subject
        subj_ok = "(STARTS_WITH(%s, '%s') OR STARTS_WITH(%s, '%s') OR STARTS_WITH(%s, '%s'))" % (
            s_low, AGENT_SUBJECT_PREFIX, s_low, identity.WORKFORCE_PREFIX, s_low, identity.GOOGLE_SUBJECT_PREFIX)
        principal = "COALESCE(NULLIF(%s, ''), IF(%s, %s, NULL))" % (principal, subj_ok, subject)
    op_id = expr("t", s, "operation.id", cast="STRING")
    op_first = expr("t", s, "operation.first", cast="BOOL")
    op_last = expr("t", s, "operation.last", cast="BOOL")
    code = expr("t", s, "protopayload_auditlog.status.code", cast="INT64")
    model_sql = "REGEXP_EXTRACT(%s, r'models/([^/:@]+)')" % resource if resource else "CAST(NULL AS STRING)"
    pub_sql = "REGEXP_EXTRACT(%s, r'publishers/([^/]+)/')" % resource if resource else "CAST(NULL AS STRING)"
    proj_sql = "REGEXP_EXTRACT(%s, r'^projects/([^/]+)/')" % lname if lname else "CAST(NULL AS STRING)"
    row_failed = "IFNULL(%s, 0) != 0" % (code or "CAST(NULL AS INT64)")
    base_filter = "%s = 'aiplatform.googleapis.com' AND REGEXP_CONTAINS(%s, r'%s')" % (
        service, method, MODEL_CALL_METHODS)
    norm_email = sql_norm_principal(principal)
    if op_id:
        op_key = "NULLIF(%s, '')" % op_id
        order_by = ("IF(IFNULL(%s, FALSE), 0, 1), %s ASC" % (op_first, ts)) if op_first else ("%s ASC" % ts)
        part_by = "%s, IFNULL(%s, '')" % (op_key, proj_sql)
        qualify = "ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s) = 1" % (part_by, order_by)
        if op_first and op_last:
            qualify = ("NOT (LOGICAL_OR(IFNULL(%s, FALSE)) OVER (PARTITION BY %s) "
                       "AND NOT LOGICAL_OR(IFNULL(%s, FALSE)) OVER (PARTITION BY %s)) AND %s"
                       % (op_last, part_by, op_first, part_by, qualify))
        v_cte = (
            "%s AS (SELECT %s AS ts, %s AS email, %s AS raw_principal, %s AS model, %s AS publisher, %s AS project, "
            "REGEXP_EXTRACT(%s, r'%s') AS method_kind, "
            "IF(%s IS NOT NULL, LOGICAL_OR(%s) OVER (PARTITION BY %s), %s) AS failed "
            "FROM %s t WHERE %s "
            "QUALIFY %s IS NULL OR (%s))"
            % (cte_out_name, ts, norm_email, principal, model_sql, pub_sql, proj_sql, method, _UNMETERED_RE,
               op_key, row_failed, part_by, row_failed, cte_src_name, base_filter, op_key, qualify)
        )
    else:
        v_cte = (
            "%s AS (SELECT %s AS ts, %s AS email, %s AS raw_principal, %s AS model, %s AS publisher, %s AS project, "
            "REGEXP_EXTRACT(%s, r'%s') AS method_kind, %s AS failed "
            "FROM %s t WHERE %s)"
            % (cte_out_name, ts, norm_email, principal, model_sql, pub_sql, proj_sql, method, _UNMETERED_RE,
               row_failed, cte_src_name, base_filter)
        )
    return base_filter, v_cte


def _parse_vertex_audit_row(r: dict, dsrc_project: str | None) -> dict:
    pub, model = clean_model(r.get("model"), r.get("publisher"))
    minute = r.get("minute") if isinstance(r.get("minute"), dt.datetime) else r.get("last_ts")
    ts_val = r.get("last_ts") if isinstance(r.get("last_ts"), dt.datetime) else minute
    first_ts = r.get("first_ts") if isinstance(r.get("first_ts"), dt.datetime) else ts_val
    failed = bool(r.get("failed"))
    return {
        "email": r.get("email"), "raw_principal": r.get("raw_principal") or r.get("email"),
        "project": r.get("project") or dsrc_project, "model": model,
        "publisher": pub, "requests": to_int(r.get("requests")), "minute": _minute(minute),
        "bucket": r.get("bucket"),
        "ts": ts_val,
        "first_ts": first_ts,
        "failed": failed,
        "unmetered": None if failed else UNMETERED_METHODS.get(str(r.get("method_kind") or "")),
    }


def _bq_vertex_audit_iter(ctx, dsrc, start: dt.datetime, end: dt.datetime, *,
                          aggregate_grain: str = "minute", email: str | None = None,
                          rng=None, project_filter: str | None = None,
                          model_filter: str | None = None, order_by_pm: bool = False):
    """Runs one BigQuery query on `cloudaudit.googleapis.com/data_access` and streams parsed rows."""
    built = _build_da_dedup_cte(dsrc, "da_src", "v")
    if built is None:
        return None
    base_filter, v_cte = built
    params: dict = _window_params(start, end)
    proj_key_expr = "LOWER(COALESCE(NULLIF(project, ''), @default_da_project))"
    model_norm_expr = "IFNULL(%s, '')" % sql_norm_model("model")
    if project_filter or order_by_pm:
        params["default_da_project"] = (dsrc.project or "").lower()
    where = "email IS NOT NULL AND (%s OR STARTS_WITH(LOWER(email), '%s'))" % (
        subject_sql("email", include_service_accounts=identity.service_account_subjects()),
        AGENT_SUBJECT_PREFIX,
    )
    if email:
        where += " AND email = @filter_email"
        params["filter_email"] = _filter_key(email)
    if project_filter:
        where += " AND %s = @filter_project" % proj_key_expr
        params["filter_project"] = project_filter.lower()
    if model_filter:
        where += " AND IFNULL(%s, 'unspecified') = @filter_model" % sql_norm_model("model")
        params["filter_model"] = model_filter.lower()
    grain = (aggregate_grain or "minute").lower()
    if grain == "minute":
        time_sel = "TIMESTAMP_TRUNC(ts, MINUTE) AS minute, CAST(NULL AS DATE) AS bucket"
        group_cols = ["minute", "email", "model", "publisher", "project", "method_kind", "failed"]
    elif grain == "bucket" and rng is not None:
        from .base import bucket_sql
        params.update(tz=rng.tz_name, start_date=rng.start, bucket_days=rng.bucket_days)
        time_sel = "CAST(NULL AS TIMESTAMP) AS minute, %s AS bucket" % bucket_sql("ts")
        group_cols = ["bucket", "email", "model", "publisher", "project", "method_kind", "failed"]
    elif grain in ("hour", "day", "month"):
        time_sel = "TIMESTAMP_TRUNC(ts, %s) AS minute, CAST(NULL AS DATE) AS bucket" % grain.upper()
        group_cols = ["minute", "email", "model", "publisher", "project", "method_kind", "failed"]
    else:
        time_sel = "CAST(NULL AS TIMESTAMP) AS minute, CAST(NULL AS DATE) AS bucket"
        group_cols = ["email", "model", "publisher", "project", "method_kind", "failed"]

    pm_sel = ""
    order_clause = ""
    if order_by_pm:
        pm_sel = "%s AS proj_key, %s AS model_norm, " % (_sql_hex_key(proj_key_expr), _sql_hex_key(model_norm_expr))
        group_cols = ["proj_key", "model_norm"] + group_cols
        order_clause = " ORDER BY proj_key, model_norm" + (", minute" if grain == "minute" else "")

    sql = (
        "WITH %s,\n%s\n"
        "SELECT %s%s, email, %s AS raw_principal, "
        "model, publisher, project, method_kind, failed, "
        "COUNT(*) AS requests, MIN(ts) AS first_ts, MAX(ts) AS last_ts FROM v WHERE %s "
        "GROUP BY %s%s"
        % (dsrc.cte("da_src", start="w_start", end="w_end", extra_where=base_filter, columns=_DA_PROJECTED_COLS),
           v_cte, pm_sel, time_sel, _prefer_mixed_case_sql("raw_principal"), where,
           ", ".join(group_cols), order_clause)
    )
    raw_iter = _query_rows_iter(ctx, sql, params, "usage")

    def _parsed():
        for r in raw_iter:
            yield _parse_vertex_audit_row(r, dsrc.project)

    return _parsed()


def _bq_vertex_audit_one(ctx, dsrc, start: dt.datetime, end: dt.datetime, *,
                         aggregate_grain: str = "minute", email: str | None = None,
                         rng=None, project_filter: str | None = None,
                         model_filter: str | None = None, order_by_pm: bool = False) -> list[dict] | None:
    it = _bq_vertex_audit_iter(
        ctx, dsrc, start, end, aggregate_grain=aggregate_grain, email=email, rng=rng,
        project_filter=project_filter, model_filter=model_filter, order_by_pm=order_by_pm,
    )
    return None if it is None else list(it)



def _plan_vertex_bq_units(inf_src, aud_src) -> list[tuple]:
    """Plans per-table BigQuery streaming units: 1 central pair or per-project union across both tables."""
    inf_parts = _sources_of(inf_src)
    aud_parts = _sources_of(aud_src)
    if not inf_parts and not aud_parts:
        return []
    if len(inf_parts) <= 1 and len(aud_parts) <= 1:
        return [(inf_parts[0] if inf_parts else None, aud_parts[0] if aud_parts else None)]
    inf_by = {s.project: s for s in inf_parts}
    aud_by = {s.project: s for s in aud_parts}
    return [(inf_by.get(proj), aud_by.get(proj)) for proj in sorted(set(inf_by) | set(aud_by))]


def _add_person_to_dir(directory: dict, person: str | None, seen_people: set[str]) -> None:
    if not person or not identity.is_person_key(person):
        return
    seen_people.add(person)
    for uid in identity.uid_candidates(person):
        directory[uid] = person
    directory.setdefault(identity.legacy_uid_for(person), person)
    leg_fn = getattr(identity, "workforce_legacy_key", None)
    if callable(leg_fn):
        leg = leg_fn(person)
        if leg and leg not in seen_people:
            for luid in identity.uid_candidates(leg):
                directory.setdefault(luid, person)
            directory.setdefault(identity.legacy_uid_for(leg), person)


def _is_hex16_label(ul) -> bool:
    return isinstance(ul, str) and bool(_HEX16_RE.match(ul.strip().lower()))


def _has_unresolved_uid(inf_rows: list[dict], directory: dict) -> bool:
    for r in inf_rows:
        ul = r.get("user_label")
        if _is_hex16_label(ul) and resolve_user_label(ul, directory) is None:
            return True
    return False


class _StreamOutOfOrder(GcpError):
    """Raised immediately when an ordered BigQuery stream delivers a smaller sort key after a larger one."""

    def __init__(self, side: str, prev_key, next_key):
        super().__init__("invalid", message="vertex BigQuery %s stream out of order" % side)
        self.side = side
        self.prev_key = prev_key
        self.next_key = next_key


def _pm_key_of(row: dict) -> tuple[str, str]:
    """Collation-immune UTF-8 hex key matching SQL `LOWER(TO_HEX(CAST(... AS BYTES)))` 1:1."""
    return (
        str(row.get("project") or "").lower().encode("utf-8").hex(),
        str(row.get("model") or "").lower().encode("utf-8").hex(),
    )


def _iter_pm_groups(row_iter, side: str = "stream"):
    """Yields `(pm_key, rows)` groups from an iterator ordered by `_pm_key_of`.

    Refuses out-of-order input loudly by raising `_StreamOutOfOrder` instead of falling back (G2C2-01)."""
    cur_key = None
    cur_rows: list[dict] = []
    for row in row_iter:
        k = _pm_key_of(row)
        if cur_key is None:
            cur_key = k
            cur_rows = [row]
        elif k == cur_key:
            cur_rows.append(row)
        elif k > cur_key:
            yield cur_key, cur_rows
            cur_key = k
            cur_rows = [row]
        else:
            LOG.error("vertex BigQuery %s stream out of order: key %r after %r", side, k, cur_key)
            raise _StreamOutOfOrder(side, cur_key, k)
    if cur_key is not None:
        yield cur_key, cur_rows


def _merge_pm_streams(inf_iter, aud_iter, *, on_inf_group, on_aud_group, on_pair, on_aud_error=None) -> None:
    """Lockstep two-pointer merge over `_pm_key_of`-sorted inference and audit iterators.

    Refuses out-of-order input loudly (`_StreamOutOfOrder`), checks input/output conservation of rows,
    requests, and tokens on every merge, and optionally isolates audit stream failures via `on_aud_error`
    so inference usage is never dropped if the audit stream fails mid-read (G2C2-01, G2C2-02)."""
    inf_in = [0, 0, 0]   # rows, requests, total_tokens
    aud_in = [0, 0]      # rows, requests
    inf_out = [0, 0, 0]
    aud_out = [0, 0]

    def _count_inf(it):
        for r in it:
            c = r.get("counts") or {}
            inf_in[0] += 1
            inf_in[1] += int(c.get("requests") or 0)
            inf_in[2] += int(c.get("total_tokens") or 0)
            yield r

    def _count_aud(it):
        for r in it:
            aud_in[0] += 1
            aud_in[1] += int(r.get("requests") or 0)
            yield r

    def _acc_inf_out(grp):
        for r in grp:
            c = r.get("counts") or {}
            inf_out[0] += 1
            inf_out[1] += int(c.get("requests") or 0)
            inf_out[2] += int(c.get("total_tokens") or 0)

    def _acc_aud_out(grp):
        for r in grp:
            aud_out[0] += 1
            aud_out[1] += int(r.get("requests") or 0)

    inf_g = _iter_pm_groups(_count_inf(inf_iter), side="inference")
    aud_g = _iter_pm_groups(_count_aud(aud_iter), side="audit")
    aud_failed = False

    def _next_inf():
        try:
            return next(inf_g)
        except StopIteration:
            return None

    def _next_aud():
        nonlocal aud_g, aud_failed
        if aud_g is None:
            return None
        try:
            return next(aud_g)
        except StopIteration:
            aud_g = None
            return None
        except Exception as err:  # pylint: disable=broad-except
            if on_aud_error is None:
                raise
            aud_failed = True
            aud_g = None
            on_aud_error(err)
            return None

    cur_inf = _next_inf()
    cur_aud = _next_aud()
    while cur_inf is not None or cur_aud is not None:
        if cur_inf is not None and (cur_aud is None or cur_inf[0] < cur_aud[0]):
            _acc_inf_out(cur_inf[1])
            on_inf_group(cur_inf[0], cur_inf[1])
            cur_inf = _next_inf()
        elif cur_aud is not None and (cur_inf is None or cur_aud[0] < cur_inf[0]):
            _acc_aud_out(cur_aud[1])
            on_aud_group(cur_aud[0], cur_aud[1])
            cur_aud = _next_aud()
        else:
            _acc_inf_out(cur_inf[1])
            _acc_aud_out(cur_aud[1])
            on_pair(cur_inf[0], cur_inf[1], cur_aud[1])
            cur_inf = _next_inf()
            cur_aud = _next_aud()

    if tuple(inf_in) != tuple(inf_out):
        LOG.error("vertex stream merge inference conservation mismatch: in=%s out=%s", inf_in, inf_out)
        raise GcpError("invalid", message="vertex stream merge inference conservation mismatch")
    if not aud_failed and tuple(aud_in) != tuple(aud_out):
        LOG.error("vertex stream merge audit conservation mismatch: in=%s out=%s", aud_in, aud_out)
        raise GcpError("invalid", message="vertex stream merge audit conservation mismatch")


class _OrderedPmStream:
    """Row-by-row peekable stream enforcing strict non-decreasing `_pm_key_of` order + input conservation."""

    def __init__(self, row_iter, side: str):
        self._it = iter(row_iter)
        self.side = side
        self._peeked = None
        self._peeked_key = None
        self._done = False
        self.last_key = None
        self.in_rows = 0
        self.in_requests = 0
        self.in_tokens = 0

    def _advance(self):
        if self._done:
            return None, None
        try:
            row = next(self._it)
        except StopIteration:
            self._done = True
            self._peeked = None
            self._peeked_key = None
            return None, None
        k = _pm_key_of(row)
        if self.last_key is not None and k < self.last_key:
            LOG.error("vertex BigQuery %s stream out of order: key %r after %r", self.side, k, self.last_key)
            raise _StreamOutOfOrder(self.side, self.last_key, k)
        self.last_key = k
        self.in_rows += 1
        if self.side == "inference":
            c = row.get("counts") or {}
            self.in_requests += int(c.get("requests") or 0)
            self.in_tokens += int(c.get("total_tokens") or 0)
        else:
            self.in_requests += int(row.get("requests") or 0)
        self._peeked = row
        self._peeked_key = k
        return k, row

    def peek_key(self):
        if self._peeked is None and not self._done:
            self._advance()
        return self._peeked_key

    def iter_group(self, target_key):
        while True:
            k = self.peek_key()
            if k != target_key:
                return
            row = self._peeked
            self._peeked = None
            self._peeked_key = None
            yield row


class _CompressedRowBuffer:
    """Buffers rows up to `_CHUNK` in RAM and compresses overflow chunks (zlib level-1 pickle) so giant
    single-project groups (`fewproj`) and 100% unknown-UID streams (`uid`) stay well under 512 MiB."""

    _CHUNK = 2000

    def __init__(self):
        self._chunks: list[bytes] = []
        self._tail: list[dict] = []
        self.count = 0

    def append(self, row: dict) -> None:
        self._tail.append(row)
        self.count += 1
        if len(self._tail) >= self._CHUNK:
            self._chunks.append(zlib.compress(pickle.dumps(self._tail, protocol=5), level=1))
            self._tail = []

    def __bool__(self) -> bool:
        return self.count > 0

    def drain(self):
        while self._chunks:
            blob = self._chunks.pop(0)
            for row in pickle.loads(zlib.decompress(blob)):
                yield row
        if self._tail:
            tail = self._tail
            self._tail = []
            for row in tail:
                yield row
        self.count = 0


class _DeferredUidStore:
    """Stores unresolved 16-hex UID clusters and their minimal ±1 min audit weights in compressed chunks."""

    def __init__(self):
        self._blobs: list[bytes] = []
        self.inf_rows = 0

    def add(self, unres_buf: _CompressedRowBuffer, pending_rows: list[dict], aud_index: dict) -> None:
        if not unres_buf and not pending_rows:
            return
        total_n = unres_buf.count + len(pending_rows)
        self.inf_rows += total_n
        if total_n <= 2500:
            unres_list = list(unres_buf.drain())
            self._blobs.append(zlib.compress(pickle.dumps((unres_list, pending_rows, aud_index), protocol=5), level=1))
            return
        by_min_u: dict = {}
        for r in unres_buf.drain():
            by_min_u.setdefault(r.get("minute"), []).append(r)
        by_min_p: dict = {}
        for r in pending_rows:
            by_min_p.setdefault(r.get("minute"), []).append(r)
        all_mins = sorted(set(by_min_u) | set(by_min_p), key=lambda m: (m is None, m))
        bu: list[dict] = []
        bp: list[dict] = []
        bmins: set = set()
        for m in all_mins:
            bu.extend(by_min_u.get(m, ()))
            bp.extend(by_min_p.get(m, ()))
            if m is not None:
                bmins.add(m)
            if len(bu) + len(bp) >= 2000:
                need = {mm + dt.timedelta(minutes=d) for mm in bmins for d in (-1, 0, 1)}
                sub_a = {mm: aud_index[mm] for mm in need if mm in aud_index}
                self._blobs.append(zlib.compress(pickle.dumps((bu, bp, sub_a), protocol=5), level=1))
                bu, bp, bmins = [], [], set()
        if bu or bp:
            need = {mm + dt.timedelta(minutes=d) for mm in bmins for d in (-1, 0, 1)}
            sub_a = {mm: aud_index[mm] for mm in need if mm in aud_index}
            self._blobs.append(zlib.compress(pickle.dumps((bu, bp, sub_a), protocol=5), level=1))

    def extend_from(self, other: "_DeferredUidStore") -> None:
        if other._blobs:
            self._blobs.extend(other._blobs)
            self.inf_rows += other.inf_rows
            other.clear()

    def drain(self):
        while self._blobs:
            blob = self._blobs.pop(0)
            yield pickle.loads(zlib.decompress(blob))
        self.inf_rows = 0

    def clear(self) -> None:
        self._blobs.clear()
        self.inf_rows = 0


def _subtract_header_from_index(aud_index: dict, minute, person: str, req_count: int) -> None:
    if minute is None or req_count <= 0:
        return
    rem = req_count
    for delta in (0, -1, 1):
        if rem <= 0:
            break
        key_m = minute + dt.timedelta(minutes=delta)
        bucket = aud_index.get(key_m)
        if bucket and bucket.get(person, 0) > 0:
            take = min(rem, bucket[person])
            bucket[person] -= take
            rem -= take
            if bucket[person] <= 0:
                del bucket[person]
                if not bucket:
                    del aud_index[key_m]


def _attribute_pending_row(row: dict, aud_index: dict, on_attributed) -> None:
    weights: dict[str, int] = {}
    m = row.get("minute")
    if m is not None:
        for delta in (0, -1, 1):
            found = aud_index.get(m + dt.timedelta(minutes=delta))
            if found:
                weights = dict(found)
                break
    if not weights:
        on_attributed(None, "unattributed", row, row["counts"])
        return
    people = sorted(weights)
    w = [weights[pp] for pp in people]
    shares = _split_counts(row["counts"], w)
    for pp, share in zip(people, shares):
        if pp:
            on_attributed(pp, "audit_correlated", row, share)
        else:
            on_attributed(None, "unattributed", row, share)


def _flush_deferred_uid_store(store: _DeferredUidStore, dir_map: dict, on_attributed) -> None:
    """Re-runs exact 2-pass `attribute_vertex` semantics over compressed deferred 16-hex UID chunks."""
    for unres_rows, pending_rows, sub_aud in store.drain():
        still_pending: list[dict] = []
        for r in unres_rows:
            person = resolve_user_label(r.get("user_label"), dir_map)
            if person:
                on_attributed(person, "header_label", r, r["counts"])
                _subtract_header_from_index(sub_aud, r.get("minute"), person, int((r.get("counts") or {}).get("requests") or 0))
                continue
            if _names_service_account(r.get("principal")):
                sa = identity.person_key(r.get("principal"))
                on_attributed(sa, "log_identity" if sa else "unattributed", r, r["counts"])
                continue
            if identity.principal_type(r.get("principal")) == identity.AGENT:
                on_attributed(None, "unattributed", r, r["counts"])
                continue
            still_pending.append(r)
        for r in still_pending:
            _attribute_pending_row(r, sub_aud, on_attributed)
        for r in pending_rows:
            _attribute_pending_row(r, sub_aud, on_attributed)


def _stream_merge_pm_lowmem(inf_iter, aud_iter, *, dir_map: dict, deferred_store: _DeferredUidStore,
                            on_aud_row, on_agy_row, on_attributed, on_first_inf=None,
                            on_aud_error=None) -> bool:
    """Row-by-row low-memory lockstep merge over `_pm_key_of`-sorted inference and audit streams.

    - Drains each `(project, model)` group's audit rows directly into a compact `{minute: {person: reqs}}`
      index (never buffering raw audit dicts) BEFORE reading that group's inference rows, so `dir_map` and
      `aud_index` are already complete for Pass 1 `header_label` resolution & subtraction.
    - Immediately folds `agy_origin`, resolved `header_label`, service account, and agent inference rows.
    - Compresses large `pending` / unresolved-UID buffers so 165k-row groups (`fewproj`) and 240k unknown-UID
      streams (`uid`) stay tiny in RAM while remaining bit-for-bit identical to `attribute_vertex()`.
    - Refuses out-of-order input loudly (`_StreamOutOfOrder`), checks conservation of every row/request/token,
      and isolates audit errors via `on_aud_error` without dropping inference usage (G2C2-01, 02, 03).

    Returns `True` if audit completed without error, `False` if audit errored mid-stream."""
    inf_stream = _OrderedPmStream(inf_iter, "inference")
    aud_stream: _OrderedPmStream | None = _OrderedPmStream(aud_iter, "audit") if aud_iter is not None else None
    aud_failed = False
    inf_out = [0, 0, 0]  # rows, requests, total_tokens
    aud_out = [0, 0]     # rows, requests
    seen_inf = False

    def _peek_aud():
        nonlocal aud_stream, aud_failed
        if aud_stream is None:
            return None
        try:
            return aud_stream.peek_key()
        except Exception as err:  # pylint: disable=broad-except
            aud_failed = True
            aud_stream = None
            if on_aud_error is not None:
                on_aud_error(err)
            else:
                raise
            return None

    def _drain_aud_group(target_key, aud_index: dict | None) -> bool:
        """Drains all audit rows of `target_key`. Returns False if audit errored mid-group."""
        nonlocal aud_stream, aud_failed
        if aud_stream is None:
            return False
        try:
            for a in aud_stream.iter_group(target_key):
                aud_out[0] += 1
                aud_out[1] += int(a.get("requests") or 0)
                on_aud_row(a)
                if aud_index is not None and not a.get("failed") and not a.get("unmetered"):
                    person = identity.person_key(a.get("email"))
                    if not person and str(a.get("email") or "").lower().startswith(AGENT_SUBJECT_PREFIX):
                        person = ""
                    if person is not None and not identity.is_service_account(person) and a.get("minute") and a.get("model"):
                        b = aud_index.setdefault(a["minute"], {})
                        b[person] = b.get(person, 0) + int(a.get("requests") or 0)
            return True
        except Exception as err:  # pylint: disable=broad-except
            aud_failed = True
            aud_stream = None
            if aud_index is not None:
                aud_index.clear()
            if on_aud_error is not None:
                on_aud_error(err)
            else:
                raise
            return False

    def _count_inf_out(r: dict) -> None:
        c = r.get("counts") or {}
        inf_out[0] += 1
        inf_out[1] += int(c.get("requests") or 0)
        inf_out[2] += int(c.get("total_tokens") or 0)

    def _drain_inf_group(target_key, aud_index: dict) -> None:
        nonlocal seen_inf
        pending_buf = _CompressedRowBuffer()
        unres_buf = _CompressedRowBuffer()
        unres_mins: set = set()
        for r in inf_stream.iter_group(target_key):
            if not seen_inf:
                seen_inf = True
                if on_first_inf is not None:
                    on_first_inf()
            _count_inf_out(r)
            if r.get("agy_origin"):
                on_agy_row(r)
                continue
            ul = r.get("user_label")
            person = resolve_user_label(ul, dir_map)
            if person:
                on_attributed(person, "header_label", r, r["counts"])
                if aud_index:
                    _subtract_header_from_index(
                        aud_index, r.get("minute"), person, int((r.get("counts") or {}).get("requests") or 0),
                    )
                continue
            if _is_hex16_label(ul):
                unres_buf.append(r)
                if r.get("minute") is not None:
                    unres_mins.add(r["minute"])
                continue
            if _names_service_account(r.get("principal")):
                sa = identity.person_key(r.get("principal"))
                on_attributed(sa, "log_identity" if sa else "unattributed", r, r["counts"])
                continue
            if identity.principal_type(r.get("principal")) == identity.AGENT:
                on_attributed(None, "unattributed", r, r["counts"])
                continue
            pending_buf.append(r)

        if not unres_buf:
            if pending_buf:
                for r in pending_buf.drain():
                    _attribute_pending_row(r, aud_index, on_attributed)
            return

        # Defer ONLY unresolved 16-hex UID rows + pending rows within ±2 min + audit buckets within ±3 min.
        affected_mins = {m + dt.timedelta(minutes=d) for m in unres_mins for d in (-2, -1, 0, 1, 2)}
        affected_pending: list[dict] = []
        if pending_buf:
            for r in pending_buf.drain():
                if r.get("minute") in affected_mins:
                    affected_pending.append(r)
                else:
                    _attribute_pending_row(r, aud_index, on_attributed)
        aud_needed = {m + dt.timedelta(minutes=d) for m in (unres_mins | affected_mins) for d in (-1, 0, 1)}
        sub_aud = {m: aud_index[m] for m in aud_needed if m in aud_index}
        deferred_store.add(unres_buf, affected_pending, sub_aud)

    while True:
        k_inf = inf_stream.peek_key()
        k_aud = _peek_aud()
        if k_inf is None and k_aud is None:
            break
        if k_inf is not None and (k_aud is None or k_inf < k_aud):
            _drain_inf_group(k_inf, {})
        elif k_aud is not None and (k_inf is None or k_aud < k_inf):
            _drain_aud_group(k_aud, None)
        else:
            aud_index: dict = {}
            _drain_aud_group(k_aud, aud_index)
            _drain_inf_group(k_inf, aud_index)
            aud_index.clear()

    if (inf_stream.in_rows, inf_stream.in_requests, inf_stream.in_tokens) != tuple(inf_out):
        LOG.error("vertex lowmem stream merge inference conservation mismatch: in=%s out=%s",
                  (inf_stream.in_rows, inf_stream.in_requests, inf_stream.in_tokens), tuple(inf_out))
        raise GcpError("invalid", message="vertex stream merge inference conservation mismatch")
    if aud_stream is not None and not aud_failed and (aud_stream.in_rows, aud_stream.in_requests) != tuple(aud_out):
        LOG.error("vertex lowmem stream merge audit conservation mismatch: in=%s out=%s",
                  (aud_stream.in_rows, aud_stream.in_requests), tuple(aud_out))
        raise GcpError("invalid", message="vertex stream merge audit conservation mismatch")
    return not aud_failed


def _floor_utc(ts: dt.datetime, granularity: str) -> dt.datetime:
    ts = ts.astimezone(dt.timezone.utc)
    if granularity == "month":
        return ts.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if granularity == "day":
        return ts.replace(hour=0, minute=0, second=0, microsecond=0)
    return ts.replace(minute=0, second=0, microsecond=0)


def _merge_unmetered_dicts(dst: dict | None, src: dict | None) -> dict | None:
    if src is None:
        return dst
    if dst is None:
        dst = {}
    for person, projects in src.items():
        for proj, kinds in projects.items():
            for kind, n in kinds.items():
                if n > 0:
                    p_dst = dst.setdefault(person, {}).setdefault(proj, {})
                    p_dst[kind] = p_dst.get(kind, 0) + int(n)
    return dst


def _stream_vertex_bq(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None, rng=None,
                      fresh: bool = False, directory: dict | None = None, merge_slot=None) -> dict | None:
    """Streams per-table BigQuery Vertex inference + Data Access rows row-by-row with low-memory attribution,
    per-unit mid-stream failure isolation, strict ordering + conservation checks, and shared request deadlines.

    Returns None only when Cloud Logging mode (or auto mode with no BQ inference table) should handle the read."""
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    if mode not in ("auto", "bigquery"):
        return None
    skip_log = _skip_logging_fanout(ctx)
    src = ctx.audit_source(VERTEX_INFERENCE_SINK, optional=True, fresh=fresh)
    dsrc = ctx.audit_source(AUDIT_DATA_ACCESS, optional=True, fresh=fresh)
    if src is None:
        if dsrc is None or (mode == "auto" and not skip_log):
            return None
    units = _plan_vertex_bq_units(src, dsrc)
    if not units:
        return None

    bq_end = bq_settle_cutoff(ctx, start, end) if (fresh and mode == "auto" and not skip_log) else end
    tz = timeutil.get_zone(ctx.tz_name)
    own_usage = UsageResult("vertex")
    agy_usage = UsageResult("vertex")
    audit_only_usage: UsageResult | None = UsageResult("audit_only")
    had_any_inf_row = False
    saw_any_aud_row = False
    any_inf_ok = False
    any_aud_ok = False
    had_terminal_err = False
    excluded_agy_reqs = 0
    truncated = False
    deferred_store = _DeferredUidStore()
    dir_map = dict(directory) if directory is not None else user_directory(ctx)
    seen_people: set[str] = set(dir_map.values())
    raw_by_person: dict[str, str] = {}
    unmetered_acc: dict | None = None
    multi_unit = len(units) > 1
    is_job = is_job_runtime(getattr(getattr(ctx, "app", None), "environ", None))

    def _add_unm(target_acc: dict, person: str | None, project: str | None, kind: str, n: int) -> None:
        if n > 0:
            kinds = target_acc.setdefault(person or "", {}).setdefault(project or ctx.project, {})
            kinds[kind] = kinds.get(kind, 0) + int(n)

    def _record_audit_row_into(a: dict, target_unm: dict | None, target_aud_only: UsageResult | None,
                               target_agents: UsageResult) -> None:
        nonlocal saw_any_aud_row
        saw_any_aud_row = True
        rp = a.get("raw_principal")
        proj = a.get("project") or ctx.project
        target_agents.record_google_agent(proj, rp or a.get("email"))
        pk = identity.person_key(a.get("email"))
        if pk:
            _add_person_to_dir(dir_map, pk, seen_people)
            if isinstance(rp, str) and rp.strip():
                rp_s = rp.strip()
                if identity.is_workforce_key(pk):
                    pref = identity.prefer_workforce_uri(raw_by_person.get(pk), rp_s, person=pk)
                    if pref:
                        raw_by_person[pk] = pref
                        if pk in own_usage.users:
                            own_usage.principals[pk] = pref
                else:
                    raw_by_person.setdefault(pk, rp_s)
        if a.get("unmetered") and target_unm is not None:
            if not email or pk == email:
                _add_unm(target_unm, pk, proj, a["unmetered"], int(a.get("requests") or 0))
        if not had_any_inf_row and target_aud_only is not None and not a.get("failed"):
            if pk and (not email or pk == email):
                req = int(a.get("requests") or 0)
                target_aud_only.records += req
                counts = token_counts(prompt=0, cand=0, cached=0, total=0, requests=req)
                model_id = a.get("model") or "unspecified"
                target_aud_only.add_counts(
                    pk, counts, surface="gemini_platform", project=proj,
                    model=model_id, publisher=a.get("publisher"),
                    ts=a.get("ts"), raw_principal=rp or a.get("email"),
                )
                first_ts = a.get("first_ts")
                if isinstance(first_ts, dt.datetime) and first_ts != a.get("ts"):
                    target_aud_only._see_model(  # pylint: disable=protected-access
                        model_id, a.get("publisher"), "gemini_platform", proj, pk, 0, 0, first_ts,
                    )
                if rng is not None:
                    b = a.get("bucket")
                    if isinstance(b, dt.datetime):
                        b = b.date()
                    if isinstance(b, dt.date):
                        idx = rng.bucket_index(b)
                        if idx is not None:
                            target_aud_only.add_daily(pk, rng.buckets()[idx], requests=req, tokens=0)
                    else:
                        _add_daily_ts(target_aud_only, pk, a.get("ts"), rng, tz, req, 0)

    def _emit_attributed_into(target_own: UsageResult, person: str | None, kind: str, row: dict, counts: dict) -> None:
        req_n = int(counts.get("requests") or 0)
        target_own.records += req_n
        proj = row.get("project") or ctx.project
        first_ts = row.get("first_ts")
        if person is None:
            target_own.add_unattributed(
                proj, row["model"], counts, surface="gemini_platform",
                publisher=row.get("publisher"), ts=row.get("ts"),
                reason=_unattributed_reason(row.get("principal")),
                principal=row.get("principal"),
            )
            if isinstance(first_ts, dt.datetime) and first_ts != row.get("ts") and row.get("model"):
                target_own._see_model(  # pylint: disable=protected-access
                    row["model"], row.get("publisher"), "gemini_platform", proj, None, 0, 0, first_ts,
                )
            return
        if email and person != email:
            return
        raw_p = None
        if kind == "header_label" and isinstance(row.get("user_label"), str) and identity.person_key(row["user_label"]) == person:
            raw_p = row["user_label"].strip()
        elif kind == "log_identity" and isinstance(row.get("principal"), str) and identity.person_key(row["principal"]) == person:
            raw_p = row["principal"].strip()
        if raw_p is None:
            raw_p = raw_by_person.get(person)
        target_own.add_counts(
            person, counts, surface="gemini_platform", project=proj, model=row["model"],
            publisher=row.get("publisher"), ts=row.get("ts"), raw_principal=raw_p, attribution=kind,
        )
        if merge_slot is not None and not merge_slot.acquired and len(target_own.users) >= _LARGE_ORG_USER_WATERMARK:
            merge_slot.ensure_acquired(merge_slot.cold_large_bytes())
        if isinstance(first_ts, dt.datetime) and first_ts != row.get("ts") and row.get("model"):
            target_own._see_model(  # pylint: disable=protected-access
                row["model"], row.get("publisher"), "gemini_platform", proj, person, 0, 0, first_ts,
            )
        if rng is not None:
            b = row.get("bucket")
            if isinstance(b, dt.datetime):
                b = b.date()
            if isinstance(b, dt.date):
                idx = rng.bucket_index(b)
                if idx is not None:
                    target_own.add_daily(person, rng.buckets()[idx],
                                         requests=req_n, tokens=int(counts.get("total_tokens") or 0))
            else:
                _add_daily_ts(target_own, person, row.get("log_ts") or row.get("ts"), rng, tz,
                              req_n, int(counts.get("total_tokens") or 0))

    def _emit_agy_into(target_agy: UsageResult, r: dict) -> int:
        req_n = int((r.get("counts") or {}).get("requests") or 0)
        proj = r.get("project") or ctx.project
        target_agy.records += req_n
        target_agy.add_unattributed(
            proj, r["model"], r["counts"],
            surface="gemini_platform", publisher=r.get("publisher"), ts=r.get("ts"),
            reason=_unattributed_reason(r.get("principal")), principal=r.get("principal"),
        )
        first_ts = r.get("first_ts")
        if isinstance(first_ts, dt.datetime) and first_ts != r.get("ts") and r.get("model"):
            target_agy._see_model(  # pylint: disable=protected-access
                r["model"], r.get("publisher"), "gemini_platform", proj, None, 0, 0, first_ts,
            )
        return req_n

    def _consume_batch_inmem(inf_rows: list[dict], aud_rows: list[dict]) -> None:
        """Used for small Cloud Logging fallback / fresh tail backfill lists."""
        nonlocal had_any_inf_row, audit_only_usage, excluded_agy_reqs, unmetered_acc
        if aud_rows:
            if unmetered_acc is None:
                unmetered_acc = {}
            for a in aud_rows:
                _record_audit_row_into(a, unmetered_acc, audit_only_usage, own_usage)
        if not inf_rows:
            return
        if not had_any_inf_row:
            had_any_inf_row = True
            audit_only_usage = None
        own_rows = []
        for r in inf_rows:
            if r.get("agy_origin"):
                excluded_agy_reqs += _emit_agy_into(agy_usage, r)
            else:
                own_rows.append(r)
        if not own_rows:
            return
        for person, kind, row, counts in attribute_vertex(own_rows, aud_rows, dir_map):
            _emit_attributed_into(own_usage, person, kind, row, counts)

    for offset in range(0, len(units), _STREAM_PROJECT_BATCH_SIZE):
        if not is_job:
            rem = remaining_request_timeout()
            if rem is not None and rem <= 0.0:
                had_terminal_err = True
                lbl = src.label if src is not None else (dsrc.label if dsrc is not None else "bigquery")
                warn_bq_error(ctx, lbl, GcpError("timeout", message="request timeout exceeded"),
                              "Gemini Platform BigQuery usage")
                break
        chunk = units[offset:offset + _STREAM_PROJECT_BATCH_SIZE]
        tasks = {}
        for idx, (inf_s, aud_s) in enumerate(chunk):
            if inf_s is not None and aud_s is not None:
                tasks[("inf", idx)] = (
                    lambda s=inf_s: _bq_vertex_inference_iter(
                        ctx, s, start, bq_end, aggregate_grain="minute",
                        include_location=False, include_app=False, order_by_pm=True,
                    )
                )
                tasks[("aud", idx)] = (
                    lambda a=aud_s: _bq_vertex_audit_iter(
                        ctx, a, start, bq_end, aggregate_grain="minute", order_by_pm=True,
                    )
                )
            elif inf_s is not None:
                grain = "bucket" if rng is not None else "none"
                tasks[("inf", idx)] = (
                    lambda s=inf_s, g=grain: _bq_vertex_inference_iter(
                        ctx, s, start, bq_end, aggregate_grain=g, rng=rng,
                        include_location=False, include_app=False, order_by_pm=False,
                    )
                )
            elif aud_s is not None:
                grain = "bucket" if rng is not None else "none"
                tasks[("aud", idx)] = (
                    lambda a=aud_s, g=grain: _bq_vertex_audit_iter(
                        ctx, a, start, bq_end, aggregate_grain=g, rng=rng, order_by_pm=False,
                    )
                )
        res = ctx.run(tasks) if tasks else {}
        if merge_slot is not None and not merge_slot.acquired and merge_slot.known_bytes >= _LARGE_MERGE_MIN_BYTES:
            try:
                merge_slot.ensure_acquired(merge_slot.known_bytes)
            except GcpError as err:
                if err.kind in ("cost_limit", "timeout"):
                    had_terminal_err = True
                lbl = src.label if src is not None else (dsrc.label if dsrc is not None else "bigquery")
                warn_bq_error(ctx, lbl, err, "Gemini Platform BigQuery usage")
                break
        for idx, (inf_s, aud_s) in enumerate(chunk):
            inf_it = None
            aud_it = None
            if inf_s is not None:
                ok_i, val_i = res.get(("inf", idx), (False, None))
                if ok_i:
                    inf_it = val_i
                else:
                    if getattr(val_i, "kind", None) in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, inf_s.label, val_i, "Gemini Platform inference request logs")
            if aud_s is not None:
                ok_a, val_a = res.get(("aud", idx), (False, None))
                if ok_a:
                    if val_a is not None:
                        aud_it = val_a
                else:
                    if getattr(val_a, "kind", None) in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, aud_s.label, val_a, "Gemini Platform Data Access audit logs")

            if inf_it is not None:
                u_own = UsageResult("vertex") if multi_unit else own_usage
                u_agy = UsageResult("vertex") if multi_unit else agy_usage
                u_def = _DeferredUidStore() if multi_unit else deferred_store
                u_unm: dict = {}
                u_had_inf = [False]
                u_excl = [0]

                def _on_first_inf():
                    nonlocal had_any_inf_row, audit_only_usage
                    u_had_inf[0] = True
                    if not multi_unit and not had_any_inf_row:
                        had_any_inf_row = True
                        audit_only_usage = None

                def _on_aud_err(err):
                    nonlocal had_terminal_err
                    if getattr(err, "kind", None) in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, aud_s.label, err, "Gemini Platform Data Access audit logs")

                try:
                    if aud_it is not None:
                        aud_ok = _stream_merge_pm_lowmem(
                            inf_it, aud_it, dir_map=dir_map, deferred_store=u_def,
                            on_aud_row=lambda a: _record_audit_row_into(
                                a, u_unm, None if (had_any_inf_row or u_had_inf[0]) else audit_only_usage, own_usage,
                            ),
                            on_agy_row=lambda r: u_excl.__setitem__(0, u_excl[0] + _emit_agy_into(u_agy, r)),
                            on_attributed=lambda p, k, r, c: _emit_attributed_into(u_own, p, k, r, c),
                            on_first_inf=_on_first_inf,
                            on_aud_error=_on_aud_err,
                        )
                        if aud_ok:
                            any_aud_ok = True
                            ctx.add_source(aud_s.label)
                            unmetered_acc = _merge_unmetered_dicts(unmetered_acc, u_unm)
                    else:
                        for r in inf_it:
                            if not u_had_inf[0]:
                                _on_first_inf()
                            if r.get("agy_origin"):
                                u_excl[0] += _emit_agy_into(u_agy, r)
                                continue
                            ul = r.get("user_label")
                            person = resolve_user_label(ul, dir_map)
                            if person:
                                _emit_attributed_into(u_own, person, "header_label", r, r["counts"])
                            elif _is_hex16_label(ul):
                                tmp = _CompressedRowBuffer()
                                tmp.append(r)
                                u_def.add(tmp, [], {})
                            elif _names_service_account(r.get("principal")):
                                sa = identity.person_key(r.get("principal"))
                                _emit_attributed_into(u_own, sa, "log_identity" if sa else "unattributed", r, r["counts"])
                            else:
                                _emit_attributed_into(u_own, None, "unattributed", r, r["counts"])
                    # Inference stream finished cleanly: commit unit results.
                    any_inf_ok = True
                    ctx.add_source(inf_s.label)
                    if u_had_inf[0]:
                        had_any_inf_row = True
                        audit_only_usage = None
                    excluded_agy_reqs += u_excl[0]
                    if multi_unit:
                        if u_own.records or u_own.users or u_own.unattributed:
                            own_usage.merge(u_own)
                        if u_agy.records or u_agy.unattributed:
                            agy_usage.merge(u_agy)
                        deferred_store.extend_from(u_def)
                except GcpError as err:
                    if err.kind in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, inf_s.label, err, "Gemini Platform inference request logs")
                    # Discard this failed table's partial inference totals (G2C2-02).
                    if not multi_unit:
                        own_usage = UsageResult("vertex")
                        agy_usage = UsageResult("vertex")
                        deferred_store.clear()
                        had_any_inf_row = False
                        excluded_agy_reqs = 0
                    if err.kind == "timeout":
                        break
            elif aud_it is not None:
                u_unm = {}
                try:
                    for a in aud_it:
                        _record_audit_row_into(a, u_unm, audit_only_usage, own_usage)
                    any_aud_ok = True
                    ctx.add_source(aud_s.label)
                    unmetered_acc = _merge_unmetered_dicts(unmetered_acc, u_unm)
                except GcpError as err:
                    if err.kind in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, aud_s.label, err, "Gemini Platform Data Access audit logs")

    # Never retry BigQuery or fall back to Cloud Logging after a cost_limit or timeout failure (G2C-10).
    if not any_inf_ok and src is not None:
        if had_terminal_err or mode == "bigquery" or skip_log:
            return {
                "failed": True, "own_usage": own_usage, "agy_usage": agy_usage,
                "audit_only_usage": audit_only_usage, "had_any_inf_row": had_any_inf_row,
                "saw_any_aud_row": saw_any_aud_row, "any_inf_ok": False, "any_aud_ok": any_aud_ok,
                "had_inf_source": True, "excluded_agy_reqs": excluded_agy_reqs,
                "deferred_store": deferred_store, "dir_map": dir_map, "seen_people": seen_people,
                "unmetered_acc": unmetered_acc, "truncated": truncated,
                "emit_fn": lambda p, k, r, c: _emit_attributed_into(own_usage, p, k, r, c),
                "email": email, "rng": rng, "tz": tz,
            }
        # Auto mode, non-terminal BQ error (e.g. denied/not_found on inf): single Cloud Logging fallback without re-querying BQ.
        try:
            log_inf, log_aud, log_trunc = _logging_vertex(ctx, start, end, need_audit=(not any_aud_ok))
            truncated = truncated or log_trunc
            any_inf_ok = True
            ctx.add_source("api:logging.entries")
            _consume_batch_inmem(log_inf or [], log_aud or [])
        except GcpError as err:
            ctx.warn_error("api:logging.entries", err, "Gemini Platform inference request logs")
            return {
                "failed": True, "own_usage": own_usage, "agy_usage": agy_usage,
                "audit_only_usage": audit_only_usage, "had_any_inf_row": had_any_inf_row,
                "saw_any_aud_row": saw_any_aud_row, "any_inf_ok": False, "any_aud_ok": any_aud_ok,
                "had_inf_source": True, "excluded_agy_reqs": excluded_agy_reqs,
                "deferred_store": deferred_store, "dir_map": dir_map, "seen_people": seen_people,
                "unmetered_acc": unmetered_acc, "truncated": truncated,
                "emit_fn": lambda p, k, r, c: _emit_attributed_into(own_usage, p, k, r, c),
                "email": email, "rng": rng, "tz": tz,
            }

    # Live Cloud Logging tail for uncovered per-project datasets or fresh=True unsettled window [bq_end, end).
    if any_inf_ok and src is not None and mode == "auto" and not skip_log:
        audit_proj = ctx.central_audit_project
        bq_covered = set(ctx.projects) if audit_proj else {s.project for s in _sources_of(src)}
        tail_ranges: dict[str, tuple[dt.datetime, dt.datetime]] = {}
        for p in ctx.projects:
            if p not in bq_covered:
                tail_ranges[p] = (start, end)
            elif bq_end < end:
                tail_ranges[p] = (bq_end, end)
        if tail_ranges:
            def _backfill_tail(bf_inf_src, bf_aud_src):
                bf_tasks = {}
                if bf_inf_src is not None:
                    bf_tasks["inf"] = lambda: _bq_vertex_inference(ctx, bf_inf_src, bq_end, end)
                if bf_aud_src is not None:
                    bf_tasks["aud"] = lambda: _bq_vertex_audit(ctx, bf_aud_src, bq_end, end)
                bf_res = ctx.run(bf_tasks) if bf_tasks else {}
                bf_inf = bf_res["inf"][1] if ("inf" in bf_res and bf_res["inf"][0]) else []
                bf_aud = bf_res["aud"][1] if ("aud" in bf_res and bf_res["aud"][0] and bf_res["aud"][1] is not None) else []
                if "inf" in bf_res and not bf_res["inf"][0]:
                    warn_bq_error(ctx, src.label, bf_res["inf"][1], "Gemini Platform inference tail backfill")
                if "aud" in bf_res and not bf_res["aud"][0]:
                    warn_bq_error(ctx, dsrc.label, bf_res["aud"][1], "Gemini Platform audit tail backfill")
                if bf_inf or bf_aud:
                    try:
                        _consume_batch_inmem(bf_inf, bf_aud)
                    except GcpError as bf_err:
                        warn_bq_error(ctx, src.label, bf_err, "Gemini Platform inference tail backfill")

            try:
                deg_before = set(getattr(ctx, "degraded", ()) or ())
                tail_inf, tail_aud, tail_trunc = _logging_vertex(ctx, start, end, need_audit=True, ranges=tail_ranges)
                truncated = truncated or tail_trunc
                if tail_inf:
                    ctx.add_source("api:logging.entries")
                if tail_inf or tail_aud:
                    _consume_batch_inmem(tail_inf, tail_aud)
                if bq_end < end:
                    deg_now = set(getattr(ctx, "degraded", ()) or ()) - deg_before
                    failed_cov = {
                        p for p in bq_covered
                        if p in tail_ranges and tail_ranges[p][0] == bq_end and ("api:logging.entries:%s" % p) in deg_now
                    }
                    if failed_cov:
                        is_central = bool(audit_proj)
                        bf_inf = src if failed_cov == bq_covered else _backfill_source(src, failed_cov, is_central)
                        bf_aud = (dsrc if failed_cov == bq_covered else _backfill_source(dsrc, failed_cov, is_central)) if dsrc is not None else None
                        _backfill_tail(bf_inf, bf_aud)
            except GcpError as err:
                ctx.warn_error("api:logging.entries", err, "Gemini Platform inference request logs")
                if bq_end < end:
                    _backfill_tail(src, dsrc)

    return {
        "failed": False, "own_usage": own_usage, "agy_usage": agy_usage,
        "audit_only_usage": audit_only_usage, "had_any_inf_row": had_any_inf_row,
        "saw_any_aud_row": saw_any_aud_row, "any_inf_ok": any_inf_ok, "any_aud_ok": any_aud_ok,
        "had_inf_source": src is not None, "excluded_agy_reqs": excluded_agy_reqs,
        "deferred_store": deferred_store, "dir_map": dir_map, "seen_people": seen_people,
        "unmetered_acc": unmetered_acc, "truncated": truncated,
        "source_label": (src.label if src is not None else (dsrc.label if dsrc is not None else "bigquery")),
        "emit_fn": lambda p, k, r, c: _emit_attributed_into(own_usage, p, k, r, c),
        "email": email, "rng": rng, "tz": tz,
    }


def _apply_unmetered_acc(usage: UsageResult, acc: dict | None) -> None:
    if acc is None:
        return
    if usage.unmetered is None:
        usage.unmetered = {}
    for person, projects in acc.items():
        for proj, kinds in projects.items():
            for kind, n in kinds.items():
                usage.add_unmetered(person, proj, kind, n)


def _finalize_stream_vertex_usage(ctx, bundle: dict, *, extra_people=None,
                                  keep_agy_origin: bool = False) -> UsageResult:
    """Flushes compressed deferred UID chunks one at a time and finalizes the streamed Vertex UsageResult."""
    if bundle.get("failed"):
        out = UsageResult("unavailable")
        out.degraded |= set(getattr(ctx, "degraded", ()) or ())
        out.token_sources["gemini_platform"] = "unavailable"
        return out
    dir_map = bundle["dir_map"]
    seen_people = bundle["seen_people"]
    for em in extra_people or ():
        _add_person_to_dir(dir_map, identity.person_key(em), seen_people)
    try:
        _flush_deferred_uid_store(bundle["deferred_store"], dir_map, bundle["emit_fn"])
    except GcpError as err:
        bundle["deferred_store"].clear()
        warn_bq_error(ctx, bundle.get("source_label") or "bigquery", err, "Gemini Platform BigQuery usage")
        out = UsageResult("unavailable")
        out.degraded |= set(getattr(ctx, "degraded", ()) or ())
        out.token_sources["gemini_platform"] = "unavailable"
        return out

    own_usage: UsageResult = bundle["own_usage"]
    agy_usage: UsageResult = bundle["agy_usage"]
    own_usage.truncated = bool(bundle.get("truncated"))
    unm = bundle.get("unmetered_acc")
    had_inf = bool(bundle.get("had_any_inf_row"))
    if had_inf:
        if keep_agy_origin and agy_usage.records:
            own_usage.merge(agy_usage)
            own_usage.excluded_agy_origin_requests = 0
        else:
            own_usage.excluded_agy_origin_requests = int(bundle.get("excluded_agy_reqs") or 0)
            if own_usage.excluded_agy_origin_requests:
                LOG.info("excluded %d Antigravity-originated Gemini Platform requests (counted under antigravity)",
                         own_usage.excluded_agy_origin_requests)
        _apply_unmetered_acc(own_usage, unm)
        own_usage.token_sources["gemini_platform"] = "logs"
        own_usage.ok = True
        return own_usage

    if bundle.get("saw_any_aud_row") and bundle.get("audit_only_usage") is not None:
        ctx.warn("gemini_platform", "inference_logs_missing",
                 "Gemini Platform inference request metadata logging is not enabled or not routed: per-user request "
                 "counts come from Data Access audit logs but token counts and costs are unavailable. Run "
                 "POST /v1/projects/{project}/vertex-logging/enable or scripts/prepare.sh.")
        aud_u: UsageResult = bundle["audit_only_usage"]
        aud_u.truncated = bool(bundle.get("truncated"))
        _apply_unmetered_acc(aud_u, unm)
        aud_u.token_sources["gemini_platform"] = "requests_only"
        aud_u.ok = True
        return aud_u

    if bundle.get("any_inf_ok"):
        empty = UsageResult("vertex")
        empty.truncated = bool(bundle.get("truncated"))
        _apply_unmetered_acc(empty, unm)
        empty.token_sources["gemini_platform"] = "logs"
        empty.ok = True
        return empty

    out = UsageResult("unavailable")
    _apply_unmetered_acc(out, unm)
    out.token_sources["gemini_platform"] = "unavailable"
    return out


def stream_vertex_facts(ctx, start: dt.datetime, end: dt.datetime, *, granularity: str,
                        group_by: tuple[str, ...], filters: dict | None = None,
                        fresh: bool = False) -> tuple[list[dict] | None, bool, str]:
    """Streaming per-table BigQuery reader for `usage_facts.vertex_atoms()` (L1-01 / L1-02 / G2C2-01..07).

    Returns `(None, False, "unavailable")` only when Cloud Logging fallback should run."""
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    if mode not in ("auto", "bigquery"):
        return None, False, "unavailable"
    skip_log = _skip_logging_fanout(ctx)
    src = ctx.audit_source(VERTEX_INFERENCE_SINK, optional=True, fresh=fresh)
    dsrc = ctx.audit_source(AUDIT_DATA_ACCESS, optional=True, fresh=fresh)
    if src is None:
        if dsrc is None or (mode == "auto" and not skip_log):
            return None, False, "unavailable"
    units = _plan_vertex_bq_units(src, dsrc)
    if not units:
        return None, False, "unavailable"

    filters = filters or {}
    email_f = filters.get("email") or None
    proj_f = filters.get("project") or None
    model_f = filters.get("model") or None
    has_sql_filter = bool(email_f or proj_f or model_f)
    gb = set(group_by or ())
    need_user = ("user" in gb) or bool(email_f)
    need_proj = ("project" in gb) or bool(proj_f)
    need_loc = "location" in gb
    need_app = "app" in gb
    need_traffic = "traffic" in gb
    bq_end = bq_settle_cutoff(ctx, start, end) if (fresh and mode == "auto" and not skip_log) else end

    folded_atoms: dict[tuple, dict] = {}
    audit_only_atoms: dict[tuple, dict] | None = {}
    had_any_inf_row = False
    window_has_inf = False
    saw_any_aud_row = False
    any_inf_ok = False
    any_aud_ok = False
    had_terminal_err = False
    truncated = False
    deferred_store = _DeferredUidStore()
    dir_map = user_directory(ctx)
    seen_people: set[str] = set(dir_map.values())
    multi_unit = len(units) > 1
    is_job = is_job_runtime(getattr(getattr(ctx, "app", None), "environ", None))

    def _fold_atom(bucket_map: dict, ts_val, person: str | None, attribution: str, counts: dict, *,
                   project: str | None, model: str | None, publisher: str | None,
                   location: str | None = None, app: str | None = None,
                   traffic: str | None = None, agy_origin: bool = False) -> None:
        if not isinstance(ts_val, dt.datetime):
            return
        b_ts = _floor_utc(ts_val, granularity)
        if not (start <= b_ts < end):
            return
        if email_f and person != email_f:
            return
        if proj_f and (project or "") != proj_f:
            return
        if model_f and (model or "") != model_f:
            return
        p_k = person if need_user else None
        pr_k = project if need_proj else None
        loc_k = (str(location).strip().lower() or None) if (need_loc and location) else None
        app_k = (app or None) if need_app else None
        tr_k = traffic if need_traffic else None
        key = (b_ts, p_k, attribution, pr_k, model, publisher, loc_k, app_k, tr_k, agy_origin)
        cur = bucket_map.get(key)
        if cur is None:
            new_c = _new_counters()
            _add(new_c, counts)
            atom = {
                "ts": b_ts, "surface": "gemini_platform", "person": p_k, "attribution": attribution,
                "counts": new_c, "project": pr_k, "model": model, "publisher": publisher,
                "location": loc_k, "client": None, "client_version": None, "app": app_k,
                "agent": None, "agent_name": None, "traffic": tr_k,
                "reasoning_level": None, "sessions": set(), "sessions_count": 0,
            }
            if agy_origin:
                atom["agy_origin"] = True
            bucket_map[key] = atom
        else:
            _add(cur["counts"], counts)

    def _merge_atom_maps(dst: dict, src_map: dict) -> None:
        for k, atom in src_map.items():
            cur = dst.get(k)
            if cur is None:
                dst[k] = atom
            else:
                _add(cur["counts"], atom["counts"])

    def _record_aud_fact_row(a: dict, target_aud_only: dict | None) -> None:
        nonlocal saw_any_aud_row
        saw_any_aud_row = True
        pk = identity.person_key(a.get("email"))
        if pk:
            _add_person_to_dir(dir_map, pk, seen_people)
        if not had_any_inf_row and not window_has_inf and target_aud_only is not None and not a.get("failed") and pk:
            counts = token_counts(prompt=0, cand=0, cached=0, total=0, requests=int(a.get("requests") or 0))
            _fold_atom(
                target_aud_only, a.get("ts") or a.get("minute"), pk, "log_identity", counts,
                project=a.get("project") or ctx.project, model=a.get("model") or "unspecified",
                publisher=a.get("publisher"),
            )

    def _emit_fact_into(target_map: dict, person: str | None, kind: str, row: dict, counts: dict) -> None:
        ts_val = row.get("log_hour") or row.get("log_ts") or row.get("minute") or row.get("ts")
        _fold_atom(
            target_map, ts_val, person, kind, counts,
            project=row.get("project") or ctx.project, model=row["model"],
            publisher=row.get("publisher"), location=row.get("location"),
            app=row.get("app"), traffic=row.get("traffic"), agy_origin=False,
        )

    def _emit_agy_fact_into(target_map: dict, r: dict) -> None:
        ts_val = r.get("log_hour") or r.get("log_ts") or r.get("minute") or r.get("ts")
        _fold_atom(
            target_map, ts_val, None, "unattributed", r["counts"],
            project=r.get("project") or ctx.project, model=r["model"],
            publisher=r.get("publisher"), location=r.get("location"),
            app=r.get("app"), traffic=r.get("traffic"), agy_origin=True,
        )

    def _consume_facts_inmem(inf_rows: list[dict], aud_rows: list[dict]) -> None:
        nonlocal had_any_inf_row, audit_only_atoms
        for a in aud_rows or ():
            _record_aud_fact_row(a, audit_only_atoms)
        if not inf_rows:
            return
        if not had_any_inf_row:
            had_any_inf_row = True
            audit_only_atoms = None
        own_rows = []
        for r in inf_rows:
            if r.get("agy_origin"):
                _emit_agy_fact_into(folded_atoms, r)
            else:
                own_rows.append(r)
        if not own_rows:
            return
        for person, kind, row, counts in attribute_vertex(own_rows, aud_rows, dir_map):
            _emit_fact_into(folded_atoms, person, kind, row, counts)

    for offset in range(0, len(units), _STREAM_PROJECT_BATCH_SIZE):
        if not is_job:
            rem = remaining_request_timeout()
            if rem is not None and rem <= 0.0:
                had_terminal_err = True
                lbl = src.label if src is not None else (dsrc.label if dsrc is not None else "bigquery")
                warn_bq_error(ctx, lbl, GcpError("timeout", message="request timeout exceeded"),
                              "Gemini Platform BigQuery usage facts")
                break
        chunk = units[offset:offset + _STREAM_PROJECT_BATCH_SIZE]
        tasks = {}
        unit_win_flags = [[False] for _ in chunk]
        for idx, (inf_s, aud_s) in enumerate(chunk):
            win_cb = (lambda fl=unit_win_flags[idx]: fl.__setitem__(0, True)) if has_sql_filter else None
            if inf_s is not None and aud_s is not None:
                tasks[("inf", idx)] = (
                    lambda s=inf_s, cb=win_cb: _bq_vertex_inference_iter(
                        ctx, s, start, bq_end, aggregate_grain="minute",
                        project_filter=proj_f, model_filter=model_f,
                        include_location=need_loc, include_app=need_app, order_by_pm=True,
                        on_window_has_inf=cb,
                    )
                )
                tasks[("aud", idx)] = (
                    lambda a=aud_s: _bq_vertex_audit_iter(
                        ctx, a, start, bq_end, aggregate_grain="minute",
                        project_filter=proj_f, model_filter=model_f, order_by_pm=True,
                    )
                )
            elif inf_s is not None:
                tasks[("inf", idx)] = (
                    lambda s=inf_s, cb=win_cb: _bq_vertex_inference_iter(
                        ctx, s, start, bq_end, aggregate_grain=granularity, email=email_f,
                        project_filter=proj_f, model_filter=model_f,
                        include_location=need_loc, include_app=need_app, order_by_pm=False,
                        on_window_has_inf=cb,
                    )
                )
            elif aud_s is not None:
                tasks[("aud", idx)] = (
                    lambda a=aud_s: _bq_vertex_audit_iter(
                        ctx, a, start, bq_end, aggregate_grain=granularity, email=email_f,
                        project_filter=proj_f, model_filter=model_f, order_by_pm=False,
                    )
                )
        res = ctx.run(tasks) if tasks else {}
        for idx, (inf_s, aud_s) in enumerate(chunk):
            inf_it = None
            aud_it = None
            if inf_s is not None:
                ok_i, val_i = res.get(("inf", idx), (False, None))
                if ok_i:
                    inf_it = val_i
                else:
                    if getattr(val_i, "kind", None) in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, inf_s.label, val_i, "Gemini Platform inference request logs")
            if aud_s is not None:
                ok_a, val_a = res.get(("aud", idx), (False, None))
                if ok_a:
                    if val_a is not None:
                        aud_it = val_a
                else:
                    if getattr(val_a, "kind", None) in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, aud_s.label, val_a, "Gemini Platform Data Access audit logs")

            if inf_it is not None:
                u_map = {} if multi_unit else folded_atoms
                u_def = _DeferredUidStore() if multi_unit else deferred_store
                u_had_inf = [False]

                def _on_first_inf_f():
                    nonlocal had_any_inf_row, audit_only_atoms
                    u_had_inf[0] = True
                    if not multi_unit and not had_any_inf_row:
                        had_any_inf_row = True
                        audit_only_atoms = None

                def _on_aud_err_f(err):
                    nonlocal had_terminal_err
                    if getattr(err, "kind", None) in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, aud_s.label, err, "Gemini Platform Data Access audit logs")

                try:
                    if aud_it is not None:
                        aud_ok = _stream_merge_pm_lowmem(
                            inf_it, aud_it, dir_map=dir_map, deferred_store=u_def,
                            on_aud_row=lambda a: _record_aud_fact_row(
                                a, None if (had_any_inf_row or u_had_inf[0] or window_has_inf or unit_win_flags[idx][0])
                                else audit_only_atoms,
                            ),
                            on_agy_row=lambda r: _emit_agy_fact_into(u_map, r),
                            on_attributed=lambda p, k, r, c: _emit_fact_into(u_map, p, k, r, c),
                            on_first_inf=_on_first_inf_f,
                            on_aud_error=_on_aud_err_f,
                        )
                        if aud_ok:
                            any_aud_ok = True
                            ctx.add_source(aud_s.label)
                    else:
                        for r in inf_it:
                            if not u_had_inf[0]:
                                _on_first_inf_f()
                            if r.get("agy_origin"):
                                _emit_agy_fact_into(u_map, r)
                                continue
                            ul = r.get("user_label")
                            person = resolve_user_label(ul, dir_map)
                            if person:
                                _emit_fact_into(u_map, person, "header_label", r, r["counts"])
                            elif _is_hex16_label(ul):
                                tmp = _CompressedRowBuffer()
                                tmp.append(r)
                                u_def.add(tmp, [], {})
                            elif _names_service_account(r.get("principal")):
                                sa = identity.person_key(r.get("principal"))
                                _emit_fact_into(u_map, sa, "log_identity" if sa else "unattributed", r, r["counts"])
                            else:
                                _emit_fact_into(u_map, None, "unattributed", r, r["counts"])
                    any_inf_ok = True
                    ctx.add_source(inf_s.label)
                    if u_had_inf[0]:
                        had_any_inf_row = True
                        audit_only_atoms = None
                    if unit_win_flags[idx][0]:
                        window_has_inf = True
                        audit_only_atoms = None
                    if multi_unit:
                        _merge_atom_maps(folded_atoms, u_map)
                        deferred_store.extend_from(u_def)
                except GcpError as err:
                    if err.kind in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, inf_s.label, err, "Gemini Platform inference request logs")
                    if not multi_unit:
                        folded_atoms.clear()
                        deferred_store.clear()
                        had_any_inf_row = False
            elif aud_it is not None:
                try:
                    for a in aud_it:
                        _record_aud_fact_row(a, audit_only_atoms)
                    any_aud_ok = True
                    ctx.add_source(aud_s.label)
                except GcpError as err:
                    if err.kind in ("cost_limit", "timeout"):
                        had_terminal_err = True
                    warn_bq_error(ctx, aud_s.label, err, "Gemini Platform Data Access audit logs")

    if not any_inf_ok and src is not None:
        if had_terminal_err or mode == "bigquery" or skip_log:
            return [], False, "unavailable"
        try:
            log_inf, log_aud, log_trunc = _logging_vertex(ctx, start, end, need_audit=(not any_aud_ok))
            truncated = truncated or log_trunc
            any_inf_ok = True
            ctx.add_source("api:logging.entries")
            _consume_facts_inmem(log_inf or [], log_aud or [])
        except GcpError as err:
            ctx.warn_error("api:logging.entries", err, "Gemini Platform inference request logs")
            return [], False, "unavailable"

    if any_inf_ok and src is not None and mode == "auto" and not skip_log:
        audit_proj = ctx.central_audit_project
        bq_covered = set(ctx.projects) if audit_proj else {s.project for s in _sources_of(src)}
        tail_ranges: dict[str, tuple[dt.datetime, dt.datetime]] = {}
        for p in ctx.projects:
            if p not in bq_covered:
                tail_ranges[p] = (start, end)
            elif bq_end < end:
                tail_ranges[p] = (bq_end, end)
        if tail_ranges:
            def _backfill_facts_tail(bf_inf_src, bf_aud_src):
                bf_tasks = {}
                if bf_inf_src is not None:
                    bf_tasks["inf"] = lambda: _bq_vertex_inference(ctx, bf_inf_src, bq_end, end)
                if bf_aud_src is not None:
                    bf_tasks["aud"] = lambda: _bq_vertex_audit(ctx, bf_aud_src, bq_end, end)
                bf_res = ctx.run(bf_tasks) if bf_tasks else {}
                bf_inf = bf_res["inf"][1] if ("inf" in bf_res and bf_res["inf"][0]) else []
                bf_aud = bf_res["aud"][1] if ("aud" in bf_res and bf_res["aud"][0] and bf_res["aud"][1] is not None) else []
                if "inf" in bf_res and not bf_res["inf"][0]:
                    warn_bq_error(ctx, src.label, bf_res["inf"][1], "Gemini Platform inference tail backfill")
                if "aud" in bf_res and not bf_res["aud"][0]:
                    warn_bq_error(ctx, dsrc.label, bf_res["aud"][1], "Gemini Platform audit tail backfill")
                if bf_inf or bf_aud:
                    _consume_facts_inmem(bf_inf, bf_aud)

            try:
                deg_before = set(getattr(ctx, "degraded", ()) or ())
                tail_inf, tail_aud, tail_trunc = _logging_vertex(ctx, start, end, need_audit=True, ranges=tail_ranges)
                truncated = truncated or tail_trunc
                if tail_inf:
                    ctx.add_source("api:logging.entries")
                if tail_inf or tail_aud:
                    _consume_facts_inmem(tail_inf, tail_aud)
                if bq_end < end:
                    deg_now = set(getattr(ctx, "degraded", ()) or ()) - deg_before
                    failed_cov = {
                        p for p in bq_covered
                        if p in tail_ranges and tail_ranges[p][0] == bq_end and ("api:logging.entries:%s" % p) in deg_now
                    }
                    if failed_cov:
                        is_central = bool(audit_proj)
                        bf_inf = src if failed_cov == bq_covered else _backfill_source(src, failed_cov, is_central)
                        bf_aud = (dsrc if failed_cov == bq_covered else _backfill_source(dsrc, failed_cov, is_central)) if dsrc is not None else None
                        _backfill_facts_tail(bf_inf, bf_aud)
            except GcpError as err:
                ctx.warn_error("api:logging.entries", err, "Gemini Platform inference request logs")
                if bq_end < end:
                    _backfill_facts_tail(src, dsrc)

    _flush_deferred_uid_store(deferred_store, dir_map, lambda p, k, r, c: _emit_fact_into(folded_atoms, p, k, r, c))

    if had_any_inf_row or window_has_inf:
        return list(folded_atoms.values()), truncated, "logs"
    if saw_any_aud_row and audit_only_atoms is not None:
        return list(audit_only_atoms.values()), truncated, "requests_only"
    if any_inf_ok:
        return [], truncated, "logs"
    return [], truncated, "unavailable"

def _bq_vertex_audit(ctx, dsrc, start: dt.datetime, end: dt.datetime) -> list[dict] | None:
    parts = _sources_of(dsrc)
    if len(parts) == 1:
        return _bq_vertex_audit_one(ctx, parts[0], start, end)
    res = ctx.run({s.label: (lambda one=s: _bq_vertex_audit_one(ctx, one, start, end)) for s in parts})
    out, first_err, any_ok = [], None, False
    for s in parts:
        ok, val = res.get(s.label, (False, None))
        if ok:
            if val is not None:
                any_ok = True
                out.extend(val)
        else:
            first_err = first_err or val
            ctx.warn_error(s.label, val, "Gemini Platform Data Access audit logs")
    if not any_ok:
        if first_err is not None:
            raise first_err
        return None
    return out


def parse_audit_entry(entry: dict, *, include_continuation: bool = False) -> dict | None:
    proto = entry.get("protoPayload") if isinstance(entry.get("protoPayload"), dict) else {}
    if proto.get("serviceName") != "aiplatform.googleapis.com":
        return None
    method = str(proto.get("methodName") or "")
    if not re.search(MODEL_CALL_METHODS, method):
        return None
    operation = entry.get("operation") if isinstance(entry.get("operation"), dict) else {}
    op_id = str(operation.get("id") or "")
    op_first = bool(operation.get("first"))
    if op_id and not op_first and not include_continuation:
        return None     # second entry of a streaming call (same operation id)
    status = proto.get("status") if isinstance(proto.get("status"), dict) else {}
    auth_info = proto.get("authenticationInfo") if isinstance(proto.get("authenticationInfo"), dict) else {}
    email = auth_info.get("principalEmail") or ""
    if not email:
        subj = str(auth_info.get("principalSubject") or "")
        subj_low = subj.lower()
        if subj_low.startswith((AGENT_SUBJECT_PREFIX, identity.WORKFORCE_PREFIX, identity.GOOGLE_SUBJECT_PREFIX)):
            email = subj
    pub, model = clean_model(proto.get("resourceName"))
    ts = timeutil.parse_rfc3339(entry.get("timestamp"))
    failed = bool(status.get("code"))
    out = {"email": _filter_key(email), "raw_principal": str(email).strip() or None,
           "project": entry_project(entry.get("logName")), "model": model,
           "publisher": pub, "requests": 1, "minute": _minute(ts), "ts": ts, "failed": failed,
           "unmetered": None if failed else UNMETERED_METHODS.get(method.rpartition(".")[2])}
    if include_continuation:
        out["_op_id"] = op_id
        out["_op_first"] = op_first
        out["_op_last"] = bool(operation.get("last"))
    return out


def _dedup_audit_items(items: list[dict]) -> list[dict]:
    """Deduplicates streaming audit entries by (project, operation.id), keeping the first/earliest entry while
    propagating failure status from any chunk (e.g. a non-zero status on `operation.last`)."""
    out: list[dict] = []
    groups: dict[tuple, list[dict]] = {}
    group_order: list[tuple] = []
    for it in items:
        op_id = it.pop("_op_id", "")
        op_first = it.pop("_op_first", False)
        op_last = it.pop("_op_last", False)
        if not op_id:
            out.append(it)
            continue
        key = (it.get("project") or "", op_id)
        if key not in groups:
            groups[key] = []
            group_order.append(key)
        groups[key].append({"item": it, "first": op_first, "last": op_last})
    max_ts = dt.datetime.max.replace(tzinfo=dt.timezone.utc)
    for key in group_order:
        grp = groups[key]
        firsts = [g for g in grp if g["first"]]
        if firsts:
            winner = min(firsts, key=lambda g: g["item"].get("ts") or max_ts)["item"]
        elif all(g["last"] for g in grp):
            continue    # only continuation/last chunk visible in this window; first chunk is in an earlier window
        else:
            winner = min(grp, key=lambda g: g["item"].get("ts") or max_ts)["item"]
        if any(g["item"].get("failed") for g in grp):
            winner["failed"] = True
            winner["unmetered"] = None
        out.append(winner)
    return out


def _logging_vertex(ctx, start: dt.datetime, end: dt.datetime, *,
                    need_audit: bool = True,
                    ranges: dict | None = None, ok_out: set | None = None) -> tuple[list[dict], list[dict], bool]:
    log_id = (ctx.config.get("caps") or {}).get("vertex_inference_log") or DEFAULT_VERTEX_LOG
    if not config.LOG_NAME_RE.match(log_id):
        raise GcpError("invalid", message="invalid vertex_inference_log")
    label = header_label_key(ctx)
    long_ctx = _long_threshold(ctx)
    agy_ids = agy_origin_ids(ctx)
    projects = list(ctx.projects)
    is_tail = ranges is not None
    if ranges is not None:
        projects = [p for p in projects if p in ranges]
    else:
        ranges = {p: (start, end) for p in projects}
    da_filter = ('protoPayload.serviceName="aiplatform.googleapis.com" AND '
                 'protoPayload.methodName=~"%s"' % MODEL_CALL_METHODS)
    tasks = {}
    for p in projects:
        lo, hi = ranges[p]
        tasks[("inf", p)] = (lambda pr=p, a=lo, b=hi: _logging_project(ctx, pr, log_id, a, b))
        if need_audit:
            tasks[("aud", p)] = (lambda pr=p, a=lo, b=hi: _logging_project(
                ctx, pr, AUDIT_DATA_ACCESS_LOG, a, b, extra_filter=da_filter))
    res = ctx.run(tasks)
    inf, raw_aud, truncated, any_ok = [], [], False, False
    hub_err = None
    for p in projects:
        ok, val = res.get(("inf", p), (False, None))
        if ok:
            any_ok = True
            entries, trunc = val
            if ok_out is not None and not trunc:
                ok_out.add(p)
            truncated = truncated or trunc
            for e in entries:
                item = parse_vertex_entry(e, header_label=label, long_ctx=long_ctx, agy_ids=agy_ids)
                if item:
                    item["project"] = item["project"] or p
                    item["minute"] = _minute(item["ts"])
                    inf.append(item)
        else:
            ctx.warn_error("api:logging.entries:%s" % p, val, "Gemini Platform inference request logs")
            if p == ctx.project and isinstance(val, GcpError):
                hub_err = val
        if need_audit:
            ok, val = res.get(("aud", p), (False, None))
            if ok:
                entries, trunc = val
                truncated = truncated or trunc
                for e in entries:
                    item = parse_audit_entry(e, include_continuation=True)
                    if item:
                        item["project"] = item["project"] or p
                        raw_aud.append(item)
    if hub_err is not None and (not is_tail or not any_ok):
        raise hub_err
    if not any_ok:
        raise GcpError("unavailable", message="inference_request log unreadable")
    return inf, _dedup_audit_items(raw_aud), truncated


def _unattributed_reason(principal) -> str:
    """Why a request has no person or service account to charge. `agent_identity`: an Agent Engine calling under its own
    agent identity, which cannot be capped yet."""
    if not principal:
        return "no_user_identity"
    return "agent_identity" if identity.principal_type(principal) == identity.AGENT else "service_account"


def _names_service_account(principal) -> bool:
    if not isinstance(principal, str) or principal.lower().startswith("principal://iam.googleapis.com/locations/"):
        return False
    return principal.strip().lower().endswith(".gserviceaccount.com")


def _split_capped(total: int, weights: list[float], caps: list[int]) -> list[int]:
    """Splits `total` across indices weighted by `weights`, never exceeding `caps[i]`."""
    n = len(weights)
    out = [0] * n
    rem = min(max(0, int(total)), sum(max(0, c) for c in caps))
    while rem > 0:
        active = [weights[i] if (caps[i] - out[i]) > 0 else 0.0 for i in range(n)]
        if sum(active) <= 0:
            active = [1.0 if (caps[i] - out[i]) > 0 else 0.0 for i in range(n)]
        parts = split_int(rem, active)
        added = 0
        for i, p in enumerate(parts):
            take = min(p, max(0, caps[i] - out[i]))
            out[i] += take
            added += take
        rem -= added
        if added == 0:
            break
    return out


def _split_tier_bucket(tr: dict, w: list[float]) -> list[dict]:
    """Splits one traffic bucket (including non-zero `long_*`) by disjoint components so cross-counter invariants
    (`cached + cache_write <= input`, `input + output == total`, `long_* <= total_*`) hold on every share."""
    n = len(w)
    req = max(0, int(tr.get("requests") or 0))
    inp = max(0, int(tr.get("input_tokens") or 0))
    out = max(0, int(tr.get("output_tokens") or 0))
    cached = min(max(0, int(tr.get("cached_tokens") or 0)), inp)
    cw = min(max(0, int(tr.get("cache_write_tokens") or 0)), inp - cached)
    unc = inp - cached - cw

    l_req = min(max(0, int(tr.get("long_requests") or 0)), req)
    l_inp = min(max(0, int(tr.get("long_input_tokens") or 0)), inp)
    l_out = min(max(0, int(tr.get("long_output_tokens") or 0)), out)
    l_cached = min(max(0, int(tr.get("long_cached_tokens") or 0)), cached, l_inp)
    l_cw = min(max(0, int(tr.get("long_cache_write_tokens") or 0)), cw, l_inp - l_cached)
    l_unc = min(max(0, l_inp - l_cached - l_cw), unc)

    parts = {
        "l_req": split_int(l_req, w), "s_req": split_int(req - l_req, w),
        "l_unc": split_int(l_unc, w), "s_unc": split_int(unc - l_unc, w),
        "l_cached": split_int(l_cached, w), "s_cached": split_int(cached - l_cached, w),
        "l_cw": split_int(l_cw, w), "s_cw": split_int(cw - l_cw, w),
        "l_out": split_int(l_out, w), "s_out": split_int(out - l_out, w),
    }
    res = []
    for i in range(n):
        lr, sr = parts["l_req"][i], parts["s_req"][i]
        lc, sc = parts["l_cached"][i], parts["s_cached"][i]
        lw, sw = parts["l_cw"][i], parts["s_cw"][i]
        lu, su = parts["l_unc"][i], parts["s_unc"][i]
        lo, so = parts["l_out"][i], parts["s_out"][i]
        li = lu + lc + lw
        bi = li + su + sc + sw
        bo = lo + so
        b: dict = {
            "requests": lr + sr,
            "input_tokens": bi,
            "output_tokens": bo,
            "cached_tokens": lc + sc,
            "cache_write_tokens": lw + sw,
            "total_tokens": bi + bo,
        }
        for k, val in (("long_requests", lr), ("long_input_tokens", li), ("long_output_tokens", lo),
                       ("long_cached_tokens", lc), ("long_cache_write_tokens", lw)):
            if val:
                b[k] = val
        res.append(b)
    return res


def _split_tier_extra(tr_ex: dict, share_buckets: list[dict], w: list[float]) -> None:
    if not tr_ex:
        return
    n = len(share_buckets)
    lcw_caps = [int(b.get("long_cache_write_tokens") or 0) for b in share_buckets]
    cw_caps = [int(b.get("cache_write_tokens") or 0) for b in share_buckets]
    lcw5 = _split_capped(int(tr_ex.get("long_cache_write_5m_tokens") or 0), w, lcw_caps)
    lcw1 = _split_capped(int(tr_ex.get("long_cache_write_1h_tokens") or 0), w,
                         [max(0, lcw_caps[i] - lcw5[i]) for i in range(n)])
    scw_caps = [max(0, cw_caps[i] - lcw5[i] - lcw1[i]) for i in range(n)]
    scw5 = _split_capped(max(0, int(tr_ex.get("cache_write_5m_tokens") or 0) - sum(lcw5)), w, scw_caps)
    scw1 = _split_capped(max(0, int(tr_ex.get("cache_write_1h_tokens") or 0) - sum(lcw1)), w,
                         [max(0, scw_caps[i] - scw5[i]) for i in range(n)])
    for key, vals in (
        ("long_cache_write_5m_tokens", lcw5),
        ("long_cache_write_1h_tokens", lcw1),
        ("cache_write_5m_tokens", [lcw5[i] + scw5[i] for i in range(n)]),
        ("cache_write_1h_tokens", [lcw1[i] + scw1[i] for i in range(n)]),
    ):
        for i, v in enumerate(vals):
            if v:
                share_buckets[i].setdefault("extra", {})[key] = v
    cw_keys = frozenset(("cache_write_5m_tokens", "cache_write_1h_tokens",
                         "long_cache_write_5m_tokens", "long_cache_write_1h_tokens"))
    in_rem = [int(b.get("input_tokens") or 0) for b in share_buckets]
    out_rem = [int(b.get("output_tokens") or 0) for b in share_buckets]
    cin_rem = [int(b.get("cached_tokens") or 0) for b in share_buckets]
    for k in sorted(tr_ex):
        if k in cw_keys or k in _LATENCY_EXTRA_KEYS:
            continue
        v = int(tr_ex.get(k) or 0)
        if v <= 0:
            continue
        if k.startswith("cached_") and k.endswith("_input_tokens"):
            parts = _split_capped(v, w, cin_rem)
            cin_rem = [max(0, cin_rem[i] - parts[i]) for i in range(n)]
        elif k.endswith("_input_tokens"):
            parts = _split_capped(v, w, in_rem)
            in_rem = [max(0, in_rem[i] - parts[i]) for i in range(n)]
        elif k.endswith("_output_tokens"):
            parts = _split_capped(v, w, out_rem)
            out_rem = [max(0, out_rem[i] - parts[i]) for i in range(n)]
        else:
            parts = split_int(v, w)
        for i, p in enumerate(parts):
            if p:
                share_buckets[i].setdefault("extra", {})[k] = p


def _split_counts(counts: dict, w: list[float]) -> list[dict]:
    """Splits a counter dict coherently across recipients weighted by `w`."""
    n = len(w)
    shares = [dict(_new_counters(), by_traffic={}) for _ in range(n)]
    by_traffic = counts.get("by_traffic") or {}
    used_top = {k: 0 for k in ("requests", "input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens")}
    used_long = {k: 0 for k in LONG_COUNTERS}
    used_extra: dict[str, int] = {}
    for t in sorted(by_traffic):
        tr = by_traffic[t] or {}
        sb = _split_tier_bucket(tr, w)
        _split_tier_extra(tr.get("extra") or {}, sb, w)
        for i, b in enumerate(sb):
            shares[i]["by_traffic"][t] = b
            for k in TRAFFIC_COUNTERS:
                shares[i][k] += b[k]
            for k in LONG_COUNTERS:
                if b.get(k):
                    shares[i][k] += b[k]
            for k, v in (b.get("extra") or {}).items():
                ex = shares[i].setdefault("extra", {})
                ex[k] = ex.get(k, 0) + v
        for k in used_top:
            used_top[k] += int(tr.get(k) or 0)
        for k in LONG_COUNTERS:
            used_long[k] += int(tr.get(k) or 0)
        for k, v in (tr.get("extra") or {}).items():
            used_extra[k] = used_extra.get(k, 0) + int(v or 0)
    # Unbucketed remainder (e.g. records without by_traffic, or legacy records with top-level long_* only).
    rem_bucket = {k: max(0, int(counts.get(k) or 0) - used_top[k]) for k in used_top}
    for k in LONG_COUNTERS:
        rem_bucket[k] = max(0, int(counts.get(k) or 0) - used_long[k])
    if any(rem_bucket[k] for k in used_top):
        rb = _split_tier_bucket(rem_bucket, w)
        for i, b in enumerate(rb):
            for k in TRAFFIC_COUNTERS:
                shares[i][k] += b[k]
            for k in LONG_COUNTERS:
                if b.get(k):
                    shares[i][k] += b[k]
                    rem_bucket[k] = max(0, rem_bucket[k] - b[k])
    # Any remaining top-level long_* not represented inside by_traffic (legacy synthetic dicts).
    if any(rem_bucket[k] for k in LONG_COUNTERS):
        pair_map = (("long_requests", "requests"), ("long_input_tokens", "input_tokens"),
                    ("long_output_tokens", "output_tokens"), ("long_cached_tokens", "cached_tokens"),
                    ("long_cache_write_tokens", "cache_write_tokens"))
        for lk, bk in pair_map:
            rv = rem_bucket[lk]
            if rv > 0:
                caps = [max(0, shares[i][bk] - shares[i][lk]) for i in range(n)]
                for i, p in enumerate(_split_capped(rv, w, caps)):
                    shares[i][lk] += p
        for s in shares:
            s["long_cached_tokens"] = min(s["long_cached_tokens"], s["long_input_tokens"])
            s["long_cache_write_tokens"] = min(
                s["long_cache_write_tokens"], max(0, s["long_input_tokens"] - s["long_cached_tokens"]))
    # Split thoughts_tokens disjointly within each share's output_tokens.
    th = int(counts.get("thoughts_tokens") or 0)
    if th > 0:
        out_caps = [shares[i]["output_tokens"] for i in range(n)]
        for i, p in enumerate(_split_capped(th, w, out_caps)):
            shares[i]["thoughts_tokens"] = p
    # Reconcile top-level total_tokens = input_tokens + output_tokens.
    for s in shares:
        s["total_tokens"] = s["input_tokens"] + s["output_tokens"]
    # Split remaining top-level extra (including latency, gating latency_ms_sum to recipients with latency_samples > 0).
    top_ex = counts.get("extra") or {}
    rem_ex = {k: max(0, int(top_ex.get(k) or 0) - used_extra.get(k, 0)) for k in top_ex}
    lat_samples = split_int(rem_ex.pop("latency_samples", 0), w)
    for i, ls in enumerate(lat_samples):
        if ls:
            shares[i].setdefault("extra", {})["latency_samples"] = ls
    lat_ms_tot = rem_ex.pop("latency_ms_sum", 0)
    if lat_ms_tot > 0 and sum(lat_samples) > 0:
        for i, lm in enumerate(split_int(lat_ms_tot, [float(ls) for ls in lat_samples])):
            if lm:
                shares[i].setdefault("extra", {})["latency_ms_sum"] = lm
    rem_other = {k: v for k, v in rem_ex.items() if v > 0}
    if rem_other:
        for k, v in sorted(rem_other.items()):
            for i, p in enumerate(split_int(v, w)):
                if p:
                    ex = shares[i].setdefault("extra", {})
                    ex[k] = ex.get(k, 0) + p
    return shares


def attribute_vertex(inf_rows: list[dict], audit_rows: list[dict], directory: dict):
    """Yields (person|None, attribution, row, counts). Splits unlabelled rows across same-minute audit callers.

    A row whose logged principal is a service account belongs to that service account (unattributed while service
    accounts are not subjects). It is never spread over the people who happened to call the same model in the same
    minute: they did not make that call. For the same reason a service account takes no share of the rows without a
    logged principal: its own calls name it, so those rows are calls of people. Failed and unmetered audit entries are
    excluded from attribution weights, and requests already attributed via header_label are subtracted before splitting
    unlabelled rows."""
    index: dict[tuple, dict[str, int]] = {}
    for a in audit_rows or []:
        if a.get("failed") or a.get("unmetered"):
            continue
        person = identity.person_key(a.get("email"))
        if not person and str(a.get("email") or "").lower().startswith(AGENT_SUBJECT_PREFIX):
            person = ""     # an agent identity called: its share belongs to nobody, not to the people of that minute
        if person is None or identity.is_service_account(person) or not a.get("minute") or not a.get("model"):
            continue
        key = (a.get("project"), a["model"], a["minute"])
        bucket = index.setdefault(key, {})
        bucket[person] = bucket.get(person, 0) + int(a.get("requests") or 0)
    # First pass: resolve direct attributions and subtract header_label counts from a mutable per-call copy of index.
    resolved: list[tuple] = []
    for row in inf_rows or []:
        person = resolve_user_label(row.get("user_label"), directory)
        if person:
            resolved.append(("header_label", person, row))
            rem = int((row.get("counts") or {}).get("requests") or 0)
            m = row.get("minute")
            if m is not None and rem > 0:
                for delta in (0, -1, 1):
                    if rem <= 0:
                        break
                    bucket = index.get((row.get("project"), row["model"], m + dt.timedelta(minutes=delta)))
                    if bucket and bucket.get(person, 0) > 0:
                        take = min(rem, bucket[person])
                        bucket[person] -= take
                        rem -= take
                        if bucket[person] <= 0:
                            del bucket[person]
            continue
        if _names_service_account(row.get("principal")):
            sa = identity.person_key(row.get("principal"))
            resolved.append(("log_identity" if sa else "unattributed", sa, row))
            continue
        if identity.principal_type(row.get("principal")) == identity.AGENT:
            resolved.append(("unattributed", None, row))
            continue
        resolved.append(("pending", None, row))
    for kind, who, row in resolved:
        if kind != "pending":
            yield who, kind, row, row["counts"]
            continue
        weights: dict[str, int] = {}
        m = row.get("minute")
        if m is not None:
            for delta in (0, -1, 1):
                found = index.get((row.get("project"), row["model"], m + dt.timedelta(minutes=delta)))
                if found:
                    weights = dict(found)
                    break
        if not weights:
            yield None, "unattributed", row, row["counts"]
            continue
        people = sorted(weights)
        w = [weights[pp] for pp in people]
        shares = _split_counts(row["counts"], w)
        for pp, share in zip(people, shares):
            yield (pp, "audit_correlated", row, share) if pp else (None, "unattributed", row, share)


def user_directory(ctx, extra: set | None = None) -> dict:
    """{uid: person_key} for every person the API knows (usage, caps rules, blocks, model rules)."""
    out: dict[str, str] = {}
    known_people: set[str] = set()
    try:
        doc, _ = ctx.store.load("user_directory")
        for k, v in (doc.get("uids") or {}).items():
            if isinstance(v, str):
                pk = identity.person_key(v) or v
                out[k] = pk
                if identity.is_person_key(pk):
                    known_people.add(pk)
        caps_doc, _ = ctx.store.load("user_caps")
        for section in ("rules", "blocks", "suspensions"):
            for em in (caps_doc.get(section) or {}):
                if identity.is_person_key(em):
                    known_people.add(em)
                    for uid in identity.uid_candidates(em):
                        out[uid] = em
    except Exception:  # pylint: disable=broad-except
        pass
    for em in extra or ():
        if identity.is_person_key(em):
            known_people.add(em)
            for uid in identity.uid_candidates(em):
                out[uid] = em
    if identity.uid_for("") != identity.legacy_uid_for(""):
        # UID_HASH_KEY is set: people remembered under their keyed uid stay resolvable by the legacy one too (header
        # labels of existing gateways, entries logged before the switch).
        for em in list(out.values()):
            out.setdefault(identity.legacy_uid_for(em), em)
    # Upgrade compat (v1.11.1): a mixed-case WIF user whose gateway still sends the v1.11.1 all-lowercase UID
    # resolves to the canonical mixed-case key ONLY when unambiguous (no colliding case-variant exists).
    legacy_fn = getattr(identity, "workforce_legacy_key", None)
    if callable(legacy_fn):
        by_legacy: dict[str, list[str]] = {}
        for em in known_people:
            leg = legacy_fn(em)
            if leg:
                by_legacy.setdefault(leg, []).append(em)
        for leg, cands in by_legacy.items():
            if len(cands) == 1 and leg not in known_people:
                target = cands[0]
                for luid in identity.uid_candidates(leg):
                    out.setdefault(luid, target)
                out.setdefault(identity.legacy_uid_for(leg), target)
    return out


def remember_people(ctx, people) -> None:
    new = {identity.uid_for(p): p for p in people or () if identity.is_person_key(p)}
    if not new:
        return
    try:
        doc, _ = ctx.store.load("user_directory")
        known = doc.get("uids") or {}
        if all(known.get(k) == v for k, v in new.items()):
            return

        def save(d):
            uids = dict(d.get("uids") or {})
            uids.update(new)
            if len(uids) > 200000:
                uids = dict(list(uids.items())[-200000:])
            d["uids"] = uids
            return d
        ctx.store.mutate("user_directory", save)
    except Exception:  # pylint: disable=broad-except
        LOG.debug("user directory update skipped")


def _vertex_audit_only(ctx, audit_rows: list[dict], *, email: str | None, rng) -> UsageResult:
    usage = UsageResult("audit_only")
    tz = timeutil.get_zone(ctx.tz_name)
    for r in audit_rows:
        if r.get("failed"):
            continue
        person = identity.person_key(r.get("email"))
        if not person or (email and person != email):
            continue
        usage.records += r["requests"]
        counts = token_counts(prompt=0, cand=0, cached=0, total=0, requests=r["requests"])
        usage.add_counts(person, counts, surface="gemini_platform", project=r.get("project") or ctx.project,
                         model=r.get("model") or "unspecified", publisher=r.get("publisher"), ts=r.get("ts"),
                         raw_principal=r.get("raw_principal") or r.get("email"))
        _add_daily_ts(usage, person, r.get("ts"), rng, tz, r["requests"], 0)
    usage.token_sources["gemini_platform"] = "requests_only"
    usage.ok = True
    return usage




def _fetch_vertex_raw(ctx, start: dt.datetime, end: dt.datetime, *,
                      fresh: bool = False) -> tuple[list[dict] | None, list[dict] | None, bool]:
    """Fetches raw Gemini Platform inference request rows and Data Access audit rows (I/O only)."""
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    skip_log = _skip_logging_fanout(ctx)
    inf_rows = audit_rows = None
    truncated = False
    src = dsrc = None
    bq_ok = False
    had_cost_limit = False
    # fresh: BigQuery up to the settled horizon only; Cloud Logging covers [cutoff, end) exactly once
    # (skipped at org/central multi-project scale to avoid crushing the 60 QPM Cloud Logging Read quota).
    bq_end = bq_settle_cutoff(ctx, start, end) if (fresh and mode == "auto" and not skip_log) else end
    if mode in ("auto", "bigquery"):
        src = ctx.audit_source(VERTEX_INFERENCE_SINK, optional=True, fresh=fresh)
        dsrc = ctx.audit_source(AUDIT_DATA_ACCESS, optional=True, fresh=fresh)
        tasks = {}
        if src is not None:
            tasks["inf"] = lambda: _bq_vertex_inference(ctx, src, start, bq_end)
        if dsrc is not None:
            tasks["aud"] = lambda: _bq_vertex_audit(ctx, dsrc, start, bq_end)
        res = ctx.run(tasks) if tasks else {}
        if "inf" in res:
            if res["inf"][0]:
                inf_rows = res["inf"][1]
                bq_ok = True
                ctx.add_source(src.label)
            else:
                if getattr(res["inf"][1], "kind", None) in ("cost_limit", "timeout"):
                    had_cost_limit = True
                warn_bq_error(ctx, src.label, res["inf"][1], "Gemini Platform inference request logs")
        if "aud" in res:
            if res["aud"][0] and res["aud"][1] is not None:
                audit_rows = res["aud"][1]
                ctx.add_source(dsrc.label)
            elif not res["aud"][0]:
                if getattr(res["aud"][1], "kind", None) in ("cost_limit", "timeout"):
                    had_cost_limit = True
                warn_bq_error(ctx, dsrc.label, res["aud"][1], "Gemini Platform Data Access audit logs")
    # Never treat a valid empty BigQuery result (`inf_rows == []`) as "table missing" (prevents 600 Logging calls),
    # and never silently fall back to partial Cloud Logging on a BigQuery cost_limit or timeout failure.
    if inf_rows is None and not had_cost_limit and (mode == "logging" or (mode == "auto" and not skip_log)):
        if mode == "logging":
            warn_logging_scale(ctx)
        try:
            log_inf, log_audit, truncated = _logging_vertex(ctx, start, end, need_audit=(audit_rows is None))
            if log_inf or inf_rows is None:
                inf_rows = log_inf
            audit_rows = audit_rows if audit_rows is not None else log_audit
            ctx.add_source("api:logging.entries")
        except GcpError as err:
            if mode == "logging" or not bq_ok:
                ctx.warn_error("api:logging.entries", err, "Gemini Platform inference request logs")
            if not bq_ok:
                inf_rows = None
    elif bq_ok and inf_rows is not None and mode == "auto" and not skip_log:
        # Merge Cloud Logging for (a) projects whose per-project BQ table doesn't exist yet (e.g. newly onboarded)
        # and (b) the fresh=True window after the settled horizon (entries not yet streamed to BigQuery; the
        # BigQuery queries above stop at the same horizon, so nothing is counted twice).
        audit_proj = ctx.central_audit_project
        bq_covered = set(ctx.projects) if audit_proj else {s.project for s in _sources_of(src)}
        tail_ranges: dict[str, tuple[dt.datetime, dt.datetime]] = {}
        for p in ctx.projects:
            if p not in bq_covered:
                tail_ranges[p] = (start, end)
            elif bq_end < end:
                tail_ranges[p] = (bq_end, end)
        if tail_ranges:
            def _backfill_vertex(bf_inf_src, bf_aud_src):
                nonlocal audit_rows
                bf_tasks = {}
                if bf_inf_src is not None:
                    bf_tasks["inf"] = lambda: _bq_vertex_inference(ctx, bf_inf_src, bq_end, end)
                if bf_aud_src is not None:
                    bf_tasks["aud"] = lambda: _bq_vertex_audit(ctx, bf_aud_src, bq_end, end)
                bf_res = ctx.run(bf_tasks) if bf_tasks else {}
                if "inf" in bf_res:
                    if bf_res["inf"][0]:
                        inf_rows.extend(bf_res["inf"][1])
                    else:
                        ctx.warn_error(src.label, bf_res["inf"][1], "Gemini Platform inference tail backfill")
                if "aud" in bf_res:
                    if bf_res["aud"][0] and bf_res["aud"][1] is not None:
                        audit_rows = (audit_rows or []) + bf_res["aud"][1]
                    elif not bf_res["aud"][0]:
                        ctx.warn_error(dsrc.label, bf_res["aud"][1], "Gemini Platform audit tail backfill")

            try:
                deg_before = set(getattr(ctx, "degraded", ()) or ())
                tail_inf, tail_aud, tail_trunc = _logging_vertex(ctx, start, end, need_audit=True, ranges=tail_ranges)
                if tail_inf:
                    inf_rows.extend(tail_inf)
                    ctx.add_source("api:logging.entries")
                if tail_aud:
                    audit_rows = (audit_rows or []) + tail_aud
                truncated = truncated or tail_trunc
                if bq_end < end:
                    deg_now = set(getattr(ctx, "degraded", ()) or ()) - deg_before
                    failed_cov = {
                        p for p in bq_covered
                        if p in tail_ranges and tail_ranges[p][0] == bq_end and ("api:logging.entries:%s" % p) in deg_now
                    }
                    if failed_cov:
                        is_central = bool(audit_proj)
                        bf_inf = src if failed_cov == bq_covered else _backfill_source(src, failed_cov, is_central)
                        bf_aud = (dsrc if failed_cov == bq_covered else _backfill_source(dsrc, failed_cov, is_central)) if dsrc is not None else None
                        _backfill_vertex(bf_inf, bf_aud)
            except GcpError as err:
                ctx.warn_error("api:logging.entries", err, "Gemini Platform inference request logs")
                if bq_end < end:
                    _backfill_vertex(src, dsrc)
    return inf_rows, audit_rows, truncated


def drop_agy_origin(inf_rows: list[dict] | None) -> tuple[list[dict] | None, int]:
    """Removes Gemini Platform inference rows that are the Platform copy of an Antigravity request (DEF-01).

    Returns (rows, removed_requests). These requests are already counted once from the Antigravity log with the
    person; keeping them would count the same call a second time as project `unattributed` Gemini Platform usage."""
    if not inf_rows:
        return inf_rows, 0
    kept = [r for r in inf_rows if not r.get("agy_origin")]
    removed = sum(int((r.get("counts") or {}).get("requests") or 0) for r in inf_rows if r.get("agy_origin"))
    return kept, removed


def _count_unmetered(usage: "UsageResult", audit_rows: list[dict] | None, *, email: str | None, default_project: str) -> None:
    if audit_rows is None:
        return
    usage.unmetered = usage.unmetered if usage.unmetered is not None else {}
    for a in audit_rows:
        if a.get("unmetered"):
            person = identity.person_key(a.get("email"))
            if not email or person == email:
                usage.add_unmetered(person, a.get("project") or default_project, a["unmetered"],
                                    int(a.get("requests") or 0))


def unmetered_view(usage, person: str | None = None, *, project: str | None = None) -> dict | None:
    """Calls whose cost is unknown, for one identity and / or one project. None = the Data Access log was not
    readable, so it is not known whether there are any."""
    raw = getattr(usage, "unmetered", None)
    if raw is None:
        return None
    by_type: dict[str, int] = {}
    by_project: dict[str, int] = {}
    for who, projects in raw.items():
        if person is not None and who != person:
            continue
        for proj, kinds in projects.items():
            if project is not None and proj != project:
                continue
            for kind, n in kinds.items():
                by_type[kind] = by_type.get(kind, 0) + n
                by_project[proj] = by_project.get(proj, 0) + n
    return {"total": sum(by_type.values()), "by_type": by_type, "by_project": by_project}


def _build_vertex_usage(ctx, inf_rows: list[dict] | None, audit_rows: list[dict] | None, truncated: bool, *,
                        email: str | None = None, rng=None, directory: dict | None = None,
                        keep_agy_origin: bool = False) -> UsageResult:
    """Attributes raw Gemini Platform inference/audit rows into a UsageResult (CPU-only).

    Antigravity-originated rows are excluded unless `keep_agy_origin` (Antigravity telemetry unavailable)."""
    out = _build_vertex_usage_rows(ctx, inf_rows, audit_rows, truncated, email=email, rng=rng, directory=directory,
                                   keep_agy_origin=keep_agy_origin)
    _count_unmetered(out, audit_rows, email=email, default_project=ctx.project)
    return out


def _build_vertex_usage_rows(ctx, inf_rows: list[dict] | None, audit_rows: list[dict] | None, truncated: bool, *,
                             email: str | None = None, rng=None, directory: dict | None = None,
                             keep_agy_origin: bool = False) -> UsageResult:
    had_rows = bool(inf_rows)
    removed = 0
    if not keep_agy_origin:
        inf_rows, removed = drop_agy_origin(inf_rows)
        if removed:
            LOG.info("excluded %d Antigravity-originated Gemini Platform requests (counted under antigravity)",
                     removed)
    if not inf_rows:
        if had_rows:
            # Inference logging works; every row in the window was Antigravity traffic counted under antigravity.
            empty = UsageResult("vertex")
            empty.token_sources["gemini_platform"] = "logs"
            empty.ok = True
            empty.excluded_agy_origin_requests = removed
            return empty
        # No inference request entries while audit logs show Gemini Platform calls -> logging is not enabled / routed.
        if audit_rows:
            ctx.warn("gemini_platform", "inference_logs_missing",
                     "Gemini Platform inference request metadata logging is not enabled or not routed: per-user request "
                     "counts come from Data Access audit logs but token counts and costs are unavailable. Run "
                     "POST /v1/projects/{project}/vertex-logging/enable or scripts/prepare.sh.")
            return _vertex_audit_only(ctx, audit_rows, email=email, rng=rng)
        if inf_rows is None:
            out = UsageResult("unavailable")
            out.token_sources["gemini_platform"] = "unavailable"
            return out
        empty = UsageResult("vertex")
        empty.token_sources["gemini_platform"] = "logs"
        empty.ok = True
        return empty
    directory = directory if directory is not None else user_directory(
        ctx, {identity.person_key(a.get("email")) for a in (audit_rows or []) if a.get("email")})
    usage = UsageResult("vertex")
    usage.truncated = truncated
    usage.excluded_agy_origin_requests = removed
    tz = timeutil.get_zone(ctx.tz_name)
    raw_by_person: dict[str, str] = {}
    for a in audit_rows or []:
        rp = a.get("raw_principal")
        if isinstance(rp, str) and rp.strip():
            pk = identity.person_key(rp)
            if pk:
                if identity.is_workforce_key(pk):
                    preferred = identity.prefer_workforce_uri(raw_by_person.get(pk), rp.strip(), person=pk)
                    if preferred:
                        raw_by_person[pk] = preferred
                else:
                    raw_by_person.setdefault(pk, rp.strip())
    for person, kind, row, counts in attribute_vertex(inf_rows, audit_rows or [], directory):
        usage.records += int(counts.get("requests") or 0)
        proj = row.get("project") or ctx.project
        if person is None:
            usage.add_unattributed(proj, row["model"], counts, surface="gemini_platform", publisher=row.get("publisher"),
                                   ts=row.get("ts"), reason=_unattributed_reason(row.get("principal")),
                                   principal=row.get("principal"))
            continue
        if email and person != email:
            continue
        raw_p = None
        if kind == "header_label" and isinstance(row.get("user_label"), str) and identity.person_key(row["user_label"]) == person:
            raw_p = row["user_label"].strip()
        elif kind == "log_identity" and isinstance(row.get("principal"), str) and identity.person_key(row["principal"]) == person:
            raw_p = row["principal"].strip()
        if raw_p is None:
            raw_p = raw_by_person.get(person)
        usage.add_counts(person, counts, surface="gemini_platform", project=proj, model=row["model"],
                         publisher=row.get("publisher"), ts=row.get("ts"), raw_principal=raw_p, attribution=kind)
        _add_daily_ts(usage, person, row.get("log_ts") or row.get("ts"), rng, tz,
                      int(counts.get("requests") or 0), int(counts.get("total_tokens") or 0))
    usage.token_sources["gemini_platform"] = "logs"
    usage.ok = True
    return usage


def vertex_usage(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None, rng=None,
                 fresh: bool = False, directory: dict | None = None) -> UsageResult:
    """Gemini Platform usage with tokens from inference request logs and per-user attribution (see module docstring)."""
    streamed = _stream_vertex_bq(ctx, start, end, email=email, rng=rng, fresh=fresh, directory=directory)
    if streamed is not None:
        out = _finalize_stream_vertex_usage(ctx, streamed)
        out.degraded |= set(getattr(ctx, "degraded", ()) or ())
        return out
    inf_rows, audit_rows, truncated = _fetch_vertex_raw(ctx, start, end, fresh=fresh)
    out = _build_vertex_usage(ctx, inf_rows, audit_rows, truncated, email=email, rng=rng, directory=directory)
    out.degraded |= set(getattr(ctx, "degraded", ()) or ())
    return out


# ---------------------------------------------------------------------------
# Gemini Enterprise activity (per-seat licensed: requests + model when the log carries it)
# ---------------------------------------------------------------------------

def _bq_ge_one(ctx, src, is_activity: bool, start: dt.datetime, end: dt.datetime, *,
               email: str | None = None, rng=None, exclude_projects=None) -> UsageResult:
    s = src.schema
    user_col = (expr("t", s, "jsonPayload.useriamprincipal", "jsonPayload.userIamPrincipal", cast="STRING")
                if is_activity else expr("t", s, "jsonPayload.user", cast="STRING"))
    if not user_col:
        return UsageResult("unavailable")
    model_col = expr("t", s, "jsonPayload.model", "jsonPayload.modelId", "jsonPayload.model_id",
                     "jsonPayload.modelName", "jsonPayload.llmModel", cast="STRING")
    lname = expr("t", s, "logName", cast="STRING")
    proj_sql = "REGEXP_EXTRACT(%s, r'^projects/([^/]+)/')" % lname if lname else "CAST(NULL AS STRING)"
    ts = "t.%s" % quote_ident(src.time_column())
    norm_user = sql_norm_principal(user_col)
    where = "email IS NOT NULL AND %s" % subject_sql("email")
    pre_where = ["%s IS NOT NULL" % user_col]
    params: dict = _window_params(start, end)
    if email:
        where += " AND email = @email"
        pre_where.append("%s = @email" % norm_user)
        params["email"] = _filter_key(email)
    excl = frozenset(str(p).strip().lower() for p in (exclude_projects or ()) if p)
    if excl and lname:
        clean_excl = sorted(p for p in excl if config.valid_project(p))
        if clean_excl:
            where += " AND IFNULL(project, '') NOT IN (%s)" % ", ".join("'%s'" % p for p in clean_excl)
    base = (
        "WITH %s,\ng AS (SELECT %s AS ts, %s AS email, %s AS raw_principal, %s AS model, %s AS project FROM ge_src t)"
        % (src.cte("ge_src", start="w_start", end="w_end", extra_where=pre_where), ts, norm_user, user_col,
           model_col or "CAST(NULL AS STRING)", proj_sql)
    )
    sql = (base + "\nSELECT email, %s AS raw_principal, model, project, "
           "COUNT(*) AS requests, MAX(ts) AS last_ts FROM g WHERE %s GROUP BY email, model, project"
           % (_prefer_mixed_case_sql("raw_principal"), where))
    usage = UsageResult("bigquery")
    rows = ctx.query(sql, params, "usage")
    for r in rows:
        proj = r.get("project") or src.project
        if excl and str(proj or "").strip().lower() in excl:
            continue
        person = identity.person_key(r.get("email"))
        if not person:
            continue
        req = to_int(r.get("requests"))
        usage.records += req
        pub, model = clean_model(r.get("model"))
        usage.add_record(
            person, surface="gemini_enterprise", project=proj,
            model=model, publisher=pub, requests=req, total=0, prompt=0, cand=0, cached=0, ts=r.get("last_ts"),
            raw_principal=r.get("raw_principal") or r.get("email"),
        )
    if rng is not None:
        from .base import bucket_sql
        b_params = dict(params, tz=rng.tz_name, start_date=rng.start, bucket_days=rng.bucket_days)
        b_sql = (base + "\nSELECT %s AS bucket, email, project, COUNT(*) AS requests FROM g WHERE %s "
                 "GROUP BY bucket, email, project" % (bucket_sql("ts"), where))
        try:
            for r in ctx.query(b_sql, b_params, "usage"):
                proj = r.get("project") or src.project
                if excl and str(proj or "").strip().lower() in excl:
                    continue
                person = identity.person_key(r.get("email"))
                b = r.get("bucket")
                if isinstance(b, dt.datetime):
                    b = b.date()
                if person and isinstance(b, dt.date):
                    usage.add_daily(person, b, requests=to_int(r.get("requests")), tokens=0)
        except GcpError:
            pass
    usage.token_sources["gemini_enterprise"] = "requests_only"
    usage.ok = True
    return usage


def _gemini_enterprise_usage(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None,
                             rng=None, fresh: bool = False) -> UsageResult:
    mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
    if mode == "logging":
        out = UsageResult("unavailable")
        out.token_sources["gemini_enterprise"] = "unavailable"
        return out
    asrc = ctx.audit_source(GE_ACTIVITY, optional=True, fresh=fresh)
    msrc = ctx.audit_source(GE_MESSAGE, optional=True, fresh=fresh)
    act_sources = _sources_of(asrc)
    msg_sources = _sources_of(msrc)
    is_central = bool(getattr(ctx, "central_audit_project", None))
    if not is_central:
        # Per-project datasets: prefer GE_ACTIVITY per dataset project; skip GE_MESSAGE for that same project.
        seen_src = {one.project for one in act_sources}
        msg_sources = [one for one in msg_sources if one.project not in seen_src]
    if not act_sources and not msg_sources:
        out = UsageResult("unavailable")
        out.token_sources["gemini_enterprise"] = "unavailable"
        if not _audit_dataset_degraded(ctx):
            out.absent_surfaces.add("gemini_enterprise")
        return out
    merged = UsageResult("bigquery")
    any_ok = False
    act_projects: set[str] = set()

    def _run_batch(sources, is_act: bool, excl=None):
        nonlocal any_ok
        if not sources:
            return
        if len(sources) == 1:
            one = sources[0]
            try:
                val = _bq_ge_one(ctx, one, is_act, start, end, email=email, rng=rng, exclude_projects=excl)
                if val.ok:
                    any_ok = True
                    if is_act and is_central:
                        for urec in val.users.values():
                            act_projects.update((urec.get("by_project") or {}).keys())
                    merged.merge(val)
                    ctx.add_source(one.label)
            except GcpError as err:
                warn_bq_error(ctx, one.label, err, "Gemini Enterprise activity logs")
            return
        tasks = {one.label: (lambda s=one: _bq_ge_one(ctx, s, is_act, start, end, email=email, rng=rng,
                                                      exclude_projects=excl)) for one in sources}
        res_map = ctx.run(tasks)
        for one in sources:
            ok, val = res_map.get(one.label, (False, None))
            if ok and isinstance(val, UsageResult) and val.ok:
                any_ok = True
                if is_act and is_central:
                    for urec in val.users.values():
                        act_projects.update((urec.get("by_project") or {}).keys())
                merged.merge(val)
                ctx.add_source(one.label)
            elif not ok:
                warn_bq_error(ctx, one.label, val, "Gemini Enterprise activity logs")

    if is_central:
        # Central audit table: track actual row projects from GE_ACTIVITY and skip only those in GE_MESSAGE.
        _run_batch(act_sources, True)
        _run_batch(msg_sources, False, excl=act_projects if act_projects else None)
    elif len(act_sources) + len(msg_sources) == 1:
        _run_batch(act_sources, True)
        _run_batch(msg_sources, False)
    else:
        chosen = [(one, True) for one in act_sources] + [(one, False) for one in msg_sources]
        tasks = {one.label: (lambda s=one, a=is_act: _bq_ge_one(ctx, s, a, start, end, email=email, rng=rng))
                 for one, is_act in chosen}
        res_map = ctx.run(tasks)
        for one, _ in chosen:
            ok, val = res_map.get(one.label, (False, None))
            if ok and isinstance(val, UsageResult) and val.ok:
                any_ok = True
                merged.merge(val)
                ctx.add_source(one.label)
            elif not ok:
                warn_bq_error(ctx, one.label, val, "Gemini Enterprise activity logs")
    if any_ok:
        merged.token_sources["gemini_enterprise"] = "requests_only"
        merged.ok = True
    else:
        merged.token_sources["gemini_enterprise"] = "unavailable"
    return merged


def _usage_cache_ttl(ctx) -> float:
    srv_ttl = (ctx.config.get("server") or {}).get("cache_ttl_seconds")
    if srv_ttl is None:
        return 120.0
    return max(0.0, float(srv_ttl))


def _collect_usage_uncached(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None,
                            rng=None, wanted: set[str] | None = None, fresh: bool = False,
                            merge_slot=None) -> UsageResult:
    """Fetches all requested AI surfaces in parallel, then attributes Gemini Platform header labels."""
    wanted = set(wanted) if wanted is not None else set(config.VALID_SERVICES)
    tasks = {}
    if "antigravity" in wanted:
        tasks["antigravity"] = lambda: antigravity_usage(ctx, start, end, email=email, rng=rng, fresh=fresh)
    if "gemini_enterprise" in wanted:
        tasks["gemini_enterprise"] = lambda: _gemini_enterprise_usage(ctx, start, end, email=email, rng=rng, fresh=fresh)
    if "gemini_platform" in wanted:
        def _fetch_vx():
            streamed = _stream_vertex_bq(ctx, start, end, email=email, rng=rng, fresh=fresh, merge_slot=merge_slot)
            if streamed is not None:
                return ("streamed", streamed)
            return ("raw", _fetch_vertex_raw(ctx, start, end, fresh=fresh))
        tasks["gemini_platform"] = _fetch_vx
    res = ctx.run(tasks)
    combined = UsageResult("combined")
    any_ok = False
    agy_ok = False
    for name in ("antigravity", "gemini_enterprise"):
        if name not in res:
            continue
        ok, val = res[name]
        if ok and isinstance(val, UsageResult) and val.ok:
            any_ok = True
            agy_ok = agy_ok or name == "antigravity"
            if len(val.users) > len(combined.users):
                val.merge(combined)
                val.source = "combined"
                combined = val
            else:
                combined.merge(val)
        else:
            if not ok:
                ctx.warn_error(name, val, "%s usage" % name)
            elif isinstance(val, UsageResult):
                combined.token_sources.update(val.token_sources)
                combined.degraded |= set(val.degraded)
                combined.absent_surfaces |= set(val.absent_surfaces)
            combined.token_sources.setdefault(name, "unavailable")
    if "gemini_platform" in res:
        ok, val = res["gemini_platform"]
        if ok:
            vkind, vpayload = val
            keep_agy = ("antigravity" in wanted and not agy_ok)
            if vkind == "streamed":
                vx = _finalize_stream_vertex_usage(
                    ctx, vpayload, extra_people=set(combined.users), keep_agy_origin=keep_agy,
                )
            else:
                inf_rows, audit_rows, truncated = vpayload
                extra_people = set(combined.users) | {
                    identity.person_key(a.get("email")) for a in (audit_rows or []) if a.get("email")
                }
                vx = _build_vertex_usage(
                    ctx, inf_rows, audit_rows, truncated,
                    email=email, rng=rng, directory=user_directory(ctx, extra_people),
                    # The Gemini Platform copy of an Antigravity request is dropped (it is counted from the Antigravity
                    # log) unless Antigravity was requested and its telemetry failed - then keep it so caps never
                    # under-count.
                    keep_agy_origin=keep_agy,
                )
            if vx.ok:
                any_ok = True
                if len(vx.users) > len(combined.users):
                    vx.merge(combined)
                    vx.source = "combined"
                    combined = vx
                else:
                    combined.merge(vx)
            else:
                combined.token_sources.update(vx.token_sources)
                combined.token_sources.setdefault("gemini_platform", "unavailable")
                combined.degraded |= set(vx.degraded)
                combined.unmetered = vx.unmetered
                mode = (ctx.config.get("caps") or {}).get("usage_source") or "auto"
                all_deg = set(getattr(ctx, "degraded", ()) or ()) | combined.degraded
                if ((mode == "bigquery" or (mode == "auto" and _skip_logging_fanout(ctx)))
                        and not _audit_dataset_degraded(ctx, combined.degraded)
                        and not any(isinstance(d, str) and d.startswith("bigquery:")
                                    and (VERTEX_INFERENCE_SINK in d or AUDIT_DATA_ACCESS in d)
                                    for d in all_deg)):
                    combined.absent_surfaces.add("gemini_platform")
        else:
            ctx.warn_error("gemini_platform", val, "Gemini Platform usage")
            combined.token_sources.setdefault("gemini_platform", "unavailable")
    combined.ok = any_ok
    combined.computed_at = dt.datetime.now(dt.timezone.utc)
    if any_ok and not email:
        remember_people(ctx, combined.users.keys())
        try:
            from . import model_registry
            model_registry.record_observed(ctx, combined)
        except Exception as err:  # pylint: disable=broad-except
            LOG.debug("model observation skipped: %s", type(err).__name__)
    return combined


DEFAULT_USAGE_CACHE_MAX_BYTES = 128 * 1024 * 1024  # Fallback budget when no cgroup memory limit is present
DEFAULT_MERGE_BUDGET_BYTES = 160 * 1024 * 1024
DEFAULT_FRESH_MERGE_BUDGET_BYTES = 160 * 1024 * 1024
_MIN_USAGE_CACHE_MAX_BYTES = 1 * 1024 * 1024
_LARGE_MERGE_MIN_BYTES = 16 * 1024 * 1024
_LARGE_ORG_USER_WATERMARK = 1500
_COLD_LARGE_ORG_EST_BYTES = 110 * 1024 * 1024
_HEAVY_TRACKER_LOCK = threading.Lock()
_HEAVY_TRACKERS: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_CGROUP_CACHE: list = [None, None]  # [monotonic_ts_or_None, bytes_or_None]
_CGROUP_LOCK = threading.Lock()


def _read_cgroup_memory_bytes() -> int | None:
    """Reads Linux container memory limit from cgroup v2 or v1, returning None if unlimited/absent."""
    now_m = time.monotonic()
    with _CGROUP_LOCK:
        if _CGROUP_CACHE[0] is not None and (now_m - _CGROUP_CACHE[0]) < 60.0:
            return _CGROUP_CACHE[1]
    found: int | None = None
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            raw = open(path, "r", encoding="utf-8").read().strip()
        except OSError:
            continue
        if not raw or raw.lower() == "max":
            continue
        try:
            val = int(raw)
        except ValueError:
            continue
        # Values >= 1 PiB represent "unlimited" in cgroup v1 (e.g. 9223372036854771712).
        if val >= 64 * 1024 * 1024 and val < (1 << 50):
            found = val
            break
    with _CGROUP_LOCK:
        _CGROUP_CACHE[0] = now_m
        _CGROUP_CACHE[1] = found
    return found


def _detect_container_memory_bytes(ctx=None) -> int | None:
    """Returns effective container memory limit in bytes (env override -> cgroup v2/v1 -> None)."""
    env = getattr(getattr(ctx, "app", None), "environ", None) if ctx is not None else None
    raw = (
        (env.get("CONTAINER_MEMORY_LIMIT_BYTES") if isinstance(env, dict) else None)
        or os.environ.get("CONTAINER_MEMORY_LIMIT_BYTES")
    )
    if raw is not None and str(raw).strip() != "":
        try:
            val = int(float(str(raw).strip()))
            if val >= 64 * 1024 * 1024:
                return val
        except (TypeError, ValueError):
            pass
    return _read_cgroup_memory_bytes()


def _usage_cache_max_bytes(ctx) -> int:
    env = getattr(getattr(ctx, "app", None), "environ", None)
    raw = (env.get("USAGE_CACHE_MAX_BYTES") if isinstance(env, dict) else None) or os.environ.get("USAGE_CACHE_MAX_BYTES")
    if raw is not None and str(raw).strip() != "":
        try:
            val = int(float(str(raw).strip()))
            if val > 0:
                return max(_MIN_USAGE_CACHE_MAX_BYTES, val)
        except (TypeError, ValueError):
            pass
    cfg_val = (ctx.config.get("server") or {}).get("usage_cache_max_bytes")
    if cfg_val is not None:
        try:
            val = int(cfg_val)
            if val > 0:
                return max(_MIN_USAGE_CACHE_MAX_BYTES, val)
        except (TypeError, ValueError):
            pass
    mem_limit = _detect_container_memory_bytes(ctx)
    if mem_limit is not None:
        if mem_limit <= 640 * 1024 * 1024:
            return max(64 * 1024 * 1024, int(mem_limit * 0.22))
        return min(512 * 1024 * 1024, max(128 * 1024 * 1024, int(mem_limit * 0.25)))
    return DEFAULT_USAGE_CACHE_MAX_BYTES


def _merge_inflight_budget_bytes(ctx) -> int:
    """Byte-weighted budget for concurrent in-memory dashboard merges, scaled to container cgroup memory."""
    env = getattr(getattr(ctx, "app", None), "environ", None)
    raw = (env.get("USAGE_MERGE_BUDGET_BYTES") if isinstance(env, dict) else None) or os.environ.get("USAGE_MERGE_BUDGET_BYTES")
    if raw is not None and str(raw).strip() != "":
        try:
            val = int(float(str(raw).strip()))
            if val > 0:
                return max(_MIN_USAGE_CACHE_MAX_BYTES, val)
        except (TypeError, ValueError):
            pass
    mem_limit = _detect_container_memory_bytes(ctx)
    if mem_limit is not None:
        if mem_limit <= 640 * 1024 * 1024:
            return max(64 * 1024 * 1024, int(mem_limit * 0.22))
        if mem_limit <= 1536 * 1024 * 1024:
            return max(128 * 1024 * 1024, int(mem_limit * 0.25))
        return min(768 * 1024 * 1024, max(256 * 1024 * 1024, int(mem_limit * 0.30)))
    return DEFAULT_MERGE_BUDGET_BYTES


def _estimate_usage_bytes(usage: UsageResult) -> int:
    """Fast O(users) memory footprint estimate for a frozen UsageResult."""
    total = 4096
    for rec in usage.users.values():
        n_proj = len(rec.get("by_project") or ())
        n_mod = len(rec.get("by_model") or ())
        total += 2500 + 2000 * n_proj + 1000 * n_mod
    total += len(usage.daily) * 200
    total += len(usage.unattributed) * 4000
    total += len(usage.models_seen) * 512
    return total


def _estimate_facts_atoms_bytes(got: dict) -> int:
    atoms = got.get("atoms") if isinstance(got, dict) else None
    return 4096 + (len(atoms) * 1500 if atoms else 0)


class _HeavyCacheBudget:
    """Byte-bounded LRU cache tracker + byte-weighted in-memory merge admission gate (G2C2-03, G2C3-01).

    - BigQuery jobs always start immediately in parallel before any merge slot is acquired.
    - In-memory merges are weighted by observed per-range byte estimates so small/medium orgs never queue.
    - Waits never exceed the caller's `X-Caps-Timeout-Seconds` deadline.
    - `fresh=True` / Enforcer Job reads use a dedicated reserved pool so they never queue behind dashboards."""

    def __init__(self):
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._sizes: OrderedDict = OrderedDict()
        self._range_bytes: OrderedDict = OrderedDict()
        self._last_large_bytes = 0
        self._dash_inflight = 0
        self._fresh_inflight = 0
        self.total_bytes = 0

    def _prune_missing(self, cache) -> None:
        # Sync with external `cache.clear(...)` or TTL expiration without touching `cache` internals.
        stale = []
        for k in list(self._sizes.keys()):
            hit, _ = cache.get(k)
            if not hit:
                stale.append(k)
        for k in stale:
            self.total_bytes -= self._sizes.pop(k, 0)

    def touch(self, key) -> None:
        with self._lock:
            if key in self._sizes:
                self._sizes.move_to_end(key)

    def estimate_range_bytes(self, range_sig) -> int:
        with self._lock:
            return int(self._range_bytes.get(range_sig, 0))

    def cold_large_estimate(self, range_sig) -> int:
        with self._lock:
            return max(int(self._range_bytes.get(range_sig, 0)), self._last_large_bytes, _COLD_LARGE_ORG_EST_BYTES)

    def observe_range_bytes(self, range_sig, est_bytes: int) -> None:
        if est_bytes <= 0:
            return
        with self._lock:
            self._range_bytes[range_sig] = int(est_bytes)
            self._range_bytes.move_to_end(range_sig)
            while len(self._range_bytes) > 512:
                self._range_bytes.popitem(last=False)
            if est_bytes >= _LARGE_MERGE_MIN_BYTES:
                self._last_large_bytes = int(est_bytes)

    def acquire_merge_slot(self, weight: int, *, fresh: bool, is_job: bool, budget: int) -> int:
        """Reserves `weight` bytes in either the dedicated fresh/enforcement pool or the dashboard pool.

        Admits immediately when the pool is idle (`cur == 0`, preventing deadlock on giant single queries)
        or when `cur + weight <= pool_budget`. Never waits past `remaining_request_timeout()`."""
        if weight <= 0:
            return 0
        use_fresh_pool = bool(fresh or is_job)
        pool_budget = max(int(budget), DEFAULT_FRESH_MERGE_BUDGET_BYTES) if use_fresh_pool else int(budget)
        with self._cond:
            while True:
                cur = self._fresh_inflight if use_fresh_pool else self._dash_inflight
                if cur == 0 or (cur + weight) <= pool_budget:
                    if use_fresh_pool:
                        self._fresh_inflight += weight
                    else:
                        self._dash_inflight += weight
                    return weight
                rem = None if is_job else remaining_request_timeout()
                if rem is not None:
                    if rem <= 0.0:
                        raise GcpError("timeout", message="request timeout exceeded")
                    with request_wait_span(is_job=is_job):
                        self._cond.wait(timeout=min(rem, 0.25))
                else:
                    self._cond.wait(timeout=0.25)

    def release_merge_slot(self, weight: int, *, fresh: bool, is_job: bool) -> None:
        if weight <= 0:
            return
        use_fresh_pool = bool(fresh or is_job)
        with self._cond:
            if use_fresh_pool:
                self._fresh_inflight = max(0, self._fresh_inflight - weight)
            else:
                self._dash_inflight = max(0, self._dash_inflight - weight)
            self._cond.notify_all()

    def prepare_for_large_merge(self, cache, incoming_key, incoming_weight: int, max_bytes: int) -> None:
        """Evicts stale heavy cached snapshots before a large in-memory merge when cache + incoming > max_bytes."""
        if cache is None or incoming_weight < max_bytes // 2:
            return
        evicted_bytes = 0
        with self._lock:
            self._prune_missing(cache)
            if (self.total_bytes + incoming_weight) > max_bytes:
                for k in list(self._sizes.keys()):
                    if k == incoming_key:
                        continue
                    sz = self._sizes.pop(k, 0)
                    self.total_bytes -= sz
                    evicted_bytes += sz
                    cache.delete(k)
                    if (self.total_bytes + incoming_weight) <= max_bytes:
                        break
        if evicted_bytes >= 16 * 1024 * 1024:
            gc.collect()

    def record(self, cache, key, est_bytes: int, max_bytes: int) -> None:
        evicted_bytes = 0
        with self._lock:
            old = self._sizes.pop(key, 0)
            self.total_bytes -= old
            while self._sizes and (self.total_bytes + est_bytes) > max_bytes:
                old_k, old_sz = self._sizes.popitem(last=False)
                self.total_bytes -= old_sz
                evicted_bytes += old_sz
                cache.delete(old_k)
            self._sizes[key] = est_bytes
            self.total_bytes += est_bytes
        if evicted_bytes >= 16 * 1024 * 1024:
            gc.collect()


class _MergeSlotGuard:
    """Per-request lazy handle acquiring a byte-weighted merge slot AFTER BigQuery jobs finish."""

    def __init__(self, tracker: _HeavyCacheBudget, cache, ckey, range_sig, *,
                 fresh: bool, is_job: bool, cache_max: int, merge_budget: int):
        self._tracker = tracker
        self._cache = cache
        self._ckey = ckey
        self._range_sig = range_sig
        self._fresh = bool(fresh)
        self._is_job = bool(is_job)
        self._cache_max = int(cache_max)
        self._merge_budget = int(merge_budget)
        self.known_bytes = tracker.estimate_range_bytes(range_sig)
        self._held_weight = 0

    @property
    def acquired(self) -> bool:
        return self._held_weight > 0

    def cold_large_bytes(self) -> int:
        return self._tracker.cold_large_estimate(self._range_sig)

    def ensure_acquired(self, weight: int) -> None:
        if self._held_weight > 0 or weight <= 0:
            return
        held = self._tracker.acquire_merge_slot(
            weight, fresh=self._fresh, is_job=self._is_job, budget=self._merge_budget,
        )
        self._held_weight = held
        self._tracker.prepare_for_large_merge(self._cache, self._ckey, held, self._cache_max)

    def release(self) -> None:
        if self._held_weight > 0:
            w = self._held_weight
            self._held_weight = 0
            self._tracker.release_merge_slot(w, fresh=self._fresh, is_job=self._is_job)


def _heavy_budget_for(cache) -> _HeavyCacheBudget:
    with _HEAVY_TRACKER_LOCK:
        try:
            tracker = _HEAVY_TRACKERS.get(cache)
            if tracker is None:
                tracker = _HeavyCacheBudget()
                _HEAVY_TRACKERS[cache] = tracker
            return tracker
        except TypeError:
            tracker = getattr(cache, "_usage_heavy_budget", None)
            if tracker is None:
                tracker = _HeavyCacheBudget()
                setattr(cache, "_usage_heavy_budget", tracker)
            return tracker


def _track_heavy_cache_entry(ctx, cache, key, est_bytes: int) -> None:
    if cache is None:
        return
    _heavy_budget_for(cache).record(cache, key, est_bytes, _usage_cache_max_bytes(ctx))


def _usage_end_cache_key(ctx, end_m: dt.datetime | None, *, now: dt.datetime, ttl: float) -> str:
    """Normalizes open-ended current-period endpoints (`now` from /v1/caps/users & /v1/billing/users, and
    tomorrow's local midnight from /v1/usage/users?end=today) to a shared `__live__` key so all views of
    the active window reuse one snapshot and coalesce into a single flight (G2C2-03)."""
    if end_m is None:
        return ""
    if ttl > 0:
        live_win = min(max(60.0, float(ttl)), 300.0)
        if (now - dt.timedelta(seconds=live_win)) <= end_m <= (now + dt.timedelta(seconds=60)):
            return "__live__"
        tz = timeutil.get_zone(ctx.tz_name)
        today_local = now.astimezone(tz).date()
        end_local = end_m.astimezone(tz)
        if end_local.date() == (today_local + dt.timedelta(days=1)) and end_local.hour == 0 and end_local.minute == 0:
            return "__live__"
    return end_m.isoformat()


def collect_usage(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None,
                  rng=None, surface: str | None = None, fresh: bool = False,
                  surfaces: list[str] | tuple[str, ...] | None = None) -> UsageResult:
    """Collects unified usage across Antigravity, Gemini Platform and Gemini Enterprise (logs only).

    Uses stampede-coalesced, byte-bounded TTL caching (`server.cache_ttl_seconds`, `USAGE_CACHE_MAX_BYTES`)
    with shared live-window keys across Usage/Caps/Billing views when `fresh=False`; `fresh=True` bypasses
    the cache, merges live Cloud Logging tail entries, and refreshes the cached snapshot."""
    wanted = set(surfaces) if surfaces else set(config.VALID_SERVICES)
    if surface not in (None, "", "all"):
        wanted &= {surface}
    cache = getattr(ctx.app, "cache", None)
    ttl = _usage_cache_ttl(ctx)
    now_utc = dt.datetime.now(dt.timezone.utc)
    start_m = _minute(start)
    end_m = _minute(end)
    end_key = _usage_end_cache_key(ctx, end_m, now=now_utc, ttl=ttl)
    range_sig = (
        tuple(ctx.projects),
        start_m.isoformat() if start_m else "",
        end_key,
        tuple(sorted(wanted)),
    )
    ckey = (
        "usage",
        ctx.version,
        tuple(ctx.projects),
        start_m.isoformat() if start_m else "",
        end_key,
        email or "",
        tuple(sorted(wanted)),
        (rng.start.isoformat(), rng.end.isoformat(), rng.granularity, rng.tz_name) if rng is not None else None,
        agy_included_quota_values(ctx),
    )
    tracker = _heavy_budget_for(cache) if cache is not None else None
    max_bytes = _usage_cache_max_bytes(ctx)
    merge_budget = _merge_inflight_budget_bytes(ctx)
    is_job = is_job_runtime(getattr(getattr(ctx, "app", None), "environ", None))

    def _run_uncached():
        slot = (
            _MergeSlotGuard(
                tracker, cache if ttl > 0 else None, ckey, range_sig,
                fresh=fresh, is_job=is_job, cache_max=max_bytes, merge_budget=merge_budget,
            )
            if (tracker is not None and not email) else None
        )
        try:
            sub = ctx.child()
            usage = _collect_usage_uncached(
                sub, start, end, email=email, rng=rng, wanted=wanted, fresh=fresh, merge_slot=slot,
            )
            usage.degraded |= set(sub.degraded)
            usage.freeze()
            if tracker is not None and not email and usage.ok and not usage.degraded:
                tracker.observe_range_bytes(range_sig, _estimate_usage_bytes(usage))
            return usage, set(sub.sources), list(sub.warnings)
        finally:
            if slot is not None:
                slot.release()

    def _is_cacheable(item) -> bool:
        u = item[0]
        return bool(u.ok) and not bool(getattr(u, "degraded", ()))

    if cache is not None and ttl > 0:
        reused = cache.get(ckey) if (fresh and getattr(ctx, "reuse_usage", False)) else (False, None)
        if reused[0]:
            usage, sources, warnings = reused[1]
            if tracker is not None:
                tracker.touch(ckey)
        elif fresh:
            usage, sources, warnings = _run_uncached()
            if usage.ok and not usage.degraded:
                cache.set(ckey, (usage, sources, warnings), ttl)
                if tracker is not None:
                    tracker.record(cache, ckey, _estimate_usage_bytes(usage), max_bytes)
        else:
            (usage, sources, warnings), cached = cache.get_or_compute(
                ckey, ttl, _run_uncached, cacheable=_is_cacheable,
            )
            if tracker is not None:
                if cached:
                    tracker.touch(ckey)
                elif _is_cacheable((usage, sources, warnings)):
                    tracker.record(cache, ckey, _estimate_usage_bytes(usage), max_bytes)
    else:
        usage, sources, warnings = _run_uncached()

    for s in sources:
        ctx.add_source(s)
    for w in warnings:
        ctx.warn(w["source"], w["code"], w["message"])
    if getattr(usage, "degraded", None):
        with ctx._lock:  # pylint: disable=protected-access
            ctx.degraded |= set(usage.degraded)
    return usage.shallow_view()


# ---------------------------------------------------------------------------
# Public REST API handlers: GET /v1/usage/users & GET /v1/usage/users/{email} & GET /v1/users/{email}/projects
# ---------------------------------------------------------------------------

def _public_counts(rec: dict) -> dict:
    return {k: int(rec.get(k) or 0) for k in PUBLIC_COUNTERS}


def _failed(rec: dict) -> int:
    return int(((rec or {}).get("extra") or {}).get(pricing_svc.FAILED_REQUESTS) or 0)


def only_failed(rec: dict) -> bool:
    """A record that holds nothing but failed calls (no request, no token, no reported cost)."""
    ex = (rec or {}).get("extra") or {}
    return bool(_failed(rec) and not rec.get("requests") and not rec.get("total_tokens")
                and not ex.get(pricing_svc.METERED_COST))


def traffic_view(rec: dict) -> dict:
    return {t: {k: int(v.get(k) or 0) for k in TRAFFIC_COUNTERS} for t, v in sorted((rec.get("by_traffic") or {}).items())}


def _surface_model_split(rec: dict) -> list[tuple[str, dict]]:
    """WS4-05: per-(model, surface) buckets for a user's by_model rows. `by_model` is keyed by model only, so a model
    used on two surfaces (the same model via Antigravity AND Gemini Platform) was one row labelled with the
    first surface: by_model[surface=antigravity] summed to more than by_surface.antigravity. The per-project surface
    slices hold the same counts split by surface; they are used whenever they add up exactly to the model total
    (otherwise - e.g. an old cached snapshot without slices - the model keeps its single merged row)."""
    by_model = rec.get("by_model") or {}
    split: dict[str, dict[str, dict]] = {}
    for prec in (rec.get("by_project") or {}).values():
        for surf, srec in ((prec or {}).get("by_surface") or {}).items():
            for model, mrec in ((srec or {}).get("by_model") or {}).items():
                dst = split.setdefault(model, {}).setdefault(
                    surf, dict(_new_counters(), surface=surf, publisher=mrec.get("publisher")))
                _add(dst, mrec)
    out: list[tuple[str, dict]] = []
    for model, mrec in sorted(by_model.items()):
        parts = split.get(model) or {}
        keys = ("requests", "total_tokens")
        if len(parts) > 1 and all(sum(int(p.get(k) or 0) for p in parts.values()) == int(mrec.get(k) or 0)
                                  for k in keys):
            for surf, prec in sorted(parts.items()):
                if not prec.get("publisher"):
                    prec["publisher"] = mrec.get("publisher")
                out.append((model, prec))
        else:
            out.append((model, mrec))
    return out


def model_rows(by_model, pricing: pricing_svc.Pricing) -> list[dict]:
    out = []
    items = by_model if isinstance(by_model, list) else sorted((by_model or {}).items())
    for model_id, mrec in items:
        m_cost, m_partial = pricing_svc.estimate_cost({"by_model": {model_id: mrec}}, pricing)
        row = {"model": model_id, "publisher": mrec.get("publisher"), "surface": mrec.get("surface") or None}
        row.update(_public_counts(mrec))
        row.update(estimated_cost=m_cost, cost_partial=m_partial, by_traffic=traffic_view(mrec),
                   failed_requests=_failed(mrec), provider_metering=pricing_svc.provider_metering(mrec),
                   cost_basis=pricing_svc.cost_basis(model_id, mrec, pricing))
        out.append(row)
    out.sort(key=lambda r: (-(r["estimated_cost"] or -1.0), -r["total_tokens"], -r["requests"], r["model"]))
    return out


def _format_user_row(email: str, rec: dict, pricing: pricing_svc.Pricing, *,
                     raw_principal: str | None = None) -> dict:
    est_cost, partial = pricing_svc.estimate_cost(rec, pricing)
    by_project_list = []
    for proj, prec in sorted((rec.get("by_project") or {}).items()):
        p_cost, p_partial = pricing_svc.estimate_cost(prec, pricing)
        row = {"project": proj}
        row.update(_public_counts(prec))
        row.update(estimated_cost=p_cost, cost_partial=p_partial,
                   quota_breakdown=pricing_svc.quota_breakdown(prec, pricing),
                   models=sorted((prec.get("by_model") or {}).keys()))
        by_project_list.append(row)
    out = {
        "email": email,
        "uid": identity.uid_for(email),
        "principal_type": identity.principal_type(email),
        "surfaces": sorted((rec.get("by_surface") or {}).keys()),
        "projects": [p["project"] for p in by_project_list],
        "multi_project": len(by_project_list) > 1,
    }
    if raw_principal and identity.is_workforce_key(email):
        out["raw_principal"] = raw_principal
    out.update(_public_counts(rec))
    out.update({
        "estimated_cost": est_cost,
        "cost_partial": partial,
        "currency": pricing.currency if est_cost is not None else None,
        "quota_breakdown": pricing_svc.quota_breakdown(rec, pricing),
        "failed_requests": _failed(rec),
        "provider_metering": pricing_svc.provider_metering(rec),
        "by_model": model_rows(_surface_model_split(rec), pricing),
        "by_surface": {s: _public_counts(v) for s, v in sorted((rec.get("by_surface") or {}).items())},
        "by_project": by_project_list,
        "last_active": iso(rec.get("last_active")),
    })
    return out


DATA_SETTLE_DELAY = dt.timedelta(minutes=15)


def freshness(usage: UsageResult) -> dict:
    """data_refreshed_at = when the logs were read; data_complete_through = start of the hour before which Cloud
    Logging / BigQuery sink delivery is treated as settled (heuristic 15-minute delivery delay)."""
    at = usage.computed_at if isinstance(usage.computed_at, dt.datetime) else None
    settled = (at - DATA_SETTLE_DELAY).replace(minute=0, second=0, microsecond=0) if at else None
    return {"data_refreshed_at": iso(at), "data_complete_through": iso(settled)}


def usage_meta(usage: UsageResult) -> dict:
    return {
        **freshness(usage),
        "attribution": dict(usage.attribution),
        "token_sources": dict(usage.token_sources),
        "unattributed_projects": sorted(usage.unattributed.keys()),
        "telemetry_ok": usage.ok,
        "degraded_sources": sorted(getattr(usage, "degraded", ()) or ()),
        "truncated": usage.truncated,
        "excluded_duplicate_requests": {
            "antigravity_origin": int(getattr(usage, "excluded_agy_origin_requests", 0) or 0)},
    }


def _slice_model(rec: dict, model_f: str) -> dict | None:
    """The part of one user's usage record for a single `model_f`, preserving per-project surface slices."""
    out = _new_counters()
    out.update(by_model={}, by_surface={}, by_project={}, last_active=rec.get("last_active"))
    for proj, prec in (rec.get("by_project") or {}).items():
        for surf, srec in (prec.get("by_surface") or {}).items():
            mrec = (srec.get("by_model") or {}).get(model_f)
            if not mrec:
                continue
            dst = out["by_project"].setdefault(proj, dict(_new_counters(), by_model={}))
            _add(out, mrec)
            _add(dst, mrec)
            _add(out["by_surface"].setdefault(surf, _new_counters()), mrec)
            _add(_model_bucket(out["by_model"], model_f, surf, mrec.get("publisher")), mrec)
            _add(_model_bucket(dst["by_model"], model_f, surf, mrec.get("publisher")), mrec)
            _add_surface_slice(dst, surf, model_f, mrec.get("publisher"), mrec)
    if not out["by_model"]:
        mrec = (rec.get("by_model") or {}).get(model_f)
        if not mrec:
            return None
        _add(out, mrec)
        _add(_model_bucket(out["by_model"], model_f, mrec.get("surface"), mrec.get("publisher")), mrec)
        if mrec.get("surface"):
            _add(out["by_surface"].setdefault(mrec["surface"], _new_counters()), mrec)
    return out


def list_user_usage(ctx) -> dict:
    """GET /v1/usage/users"""
    rng = ctx.range or timeutil.parse_range(ctx.params, ctx.tz_name, ctx.ws.get("default_range_days", 14))
    surface = config.normalize_service(ctx.params.get("surface") or "")
    if surface and surface not in ("all", *config.VALID_SERVICES):
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, %s." % ", ".join(config.VALID_SERVICES))
    raw_email_f = (ctx.params.get("email") or "").strip()
    email_f = identity.person_key(raw_email_f) if raw_email_f else ""
    if raw_email_f and not email_f:
        raise ApiError("bad_request", "Parameter 'email' must be a valid email or workforce principal.")
    model_f = (ctx.params.get("model") or "").strip().lower()

    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    pricing = pricing_svc.resolve_pricing(ctx, policy)
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    usage = collect_usage(ctx, rng.start_ts(), rng.end_ts(), email=email_f or None, surface=surface or None, fresh=fresh)
    if model_f:
        rows = []
        for mail, rec in usage.users.items():
            sliced = _slice_model(rec, model_f)
            if sliced is not None:
                rows.append(_format_user_row(mail, sliced, pricing, raw_principal=usage.principals.get(mail)))
    else:
        rows = [_format_user_row(mail, rec, pricing, raw_principal=usage.principals.get(mail))
                for mail, rec in usage.users.items()]
    from ..httpkit import validate_enum_param
    validate_enum_param(ctx.params, "include", ("groups",), multi=True)
    include = {p.strip().lower() for p in str(ctx.params.get("include") or "").split(",") if p.strip()}
    if "groups" in include:
        from . import groups as groups_svc
        all_groups = groups_svc.load_groups(ctx)
        mem = groups_svc.membership(all_groups)
        for r in rows:
            r["groups"] = [{"id": gid, "name": (all_groups.get(gid) or {}).get("name") or gid}
                           for gid in mem.get(r["email"], [])]
    rows.sort(key=lambda r: (-(r["estimated_cost"] if r["estimated_cost"] is not None else -1.0),
                             -r["total_tokens"], -r["requests"], r["email"]))
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=1000)
    total_cost = [r["estimated_cost"] for r in rows if r["estimated_cost"] is not None]
    unattr_items = list(usage.unattributed.values())
    if model_f:
        unattr_items = [
            dict({"by_model": {model_f: m}}, **{k: int(m.get(k) or 0) for k in PUBLIC_COUNTERS})
            for p in unattr_items
            for m in ((p.get("by_model") or {}).get(model_f),)
            if m
        ]
    un_cost = [pricing_svc.estimate_cost(p, pricing)[0] for p in unattr_items]
    page["range"] = rng.meta()
    page["currency"] = pricing.currency if total_cost else policy.get("currency", "USD")
    page["pricing_source"] = pricing_svc.source_summary(pricing)
    page["summary"] = {
        # People whose calls all failed stay listed, but they used nothing.
        "active_users": sum(1 for r in rows if r["requests"] or r["total_tokens"]),
        "multi_project_users": sum(1 for r in rows if r["multi_project"]),
        "total_requests": sum(r["requests"] for r in rows),
        "total_tokens": sum(r["total_tokens"] for r in rows),
        "total_estimated_cost": round(sum(total_cost), 6) if total_cost else None,
        "quota_breakdown": pricing_svc.merge_quota_breakdowns(
            [r["quota_breakdown"] for r in rows], exclude_included_quota=bool(pricing.exclude_included_quota),
        ),
        "unattributed_requests": sum(int(p.get("requests") or 0) for p in unattr_items),
        "unattributed_tokens": sum(int(p.get("total_tokens") or 0) for p in unattr_items),
        "unattributed_estimated_cost": round(sum(c for c in un_cost if c), 6) if any(un_cost) else None,
    }
    page["telemetry"] = usage_meta(usage)
    page.update(freshness(usage))
    return page


def get_user_usage(ctx) -> dict:
    """GET /v1/usage/users/{email}"""
    raw_email = (ctx.path_params.get("email") or "").strip()
    email = identity.person_key(raw_email)
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    rng = ctx.range or timeutil.parse_range(ctx.params, ctx.tz_name, ctx.ws.get("default_range_days", 14))
    surface = config.normalize_service(ctx.params.get("surface") or "")
    if surface and surface not in ("all", *config.VALID_SERVICES):
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, %s." % ", ".join(config.VALID_SERVICES))

    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    pricing = pricing_svc.resolve_pricing(ctx, policy)
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    usage = collect_usage(ctx, rng.start_ts(), rng.end_ts(), email=email, surface=surface or None,
                          rng=rng, fresh=fresh)
    rec = usage.users.get(email) or dict(_new_counters(), by_model={}, by_surface={}, by_project={}, last_active=None)
    row = _format_user_row(email, rec, pricing, raw_principal=usage.principals.get(email))
    timeseries = []
    for bucket_date in rng.buckets():
        drec = usage.daily.get((email, bucket_date)) or {"requests": 0, "total_tokens": 0}
        timeseries.append({
            "date": bucket_date.isoformat(),
            "requests": drec["requests"],
            "total_tokens": drec["total_tokens"],
        })
    cap_status = caps_svc.get_user_cap_snapshot(ctx, email, fresh=fresh)
    return {
        "object": "user_usage",
        "range": rng.meta(),
        "user": row,
        "timeseries": timeseries,
        "current_cap": cap_status,
        "telemetry": usage_meta(usage),
        **freshness(usage),
    }


def _project_iam_policy(ctx, project: str) -> dict:
    def load(c):
        try:
            pol = c.rest(
                "POST", "https://cloudresourcemanager.googleapis.com/v3/projects/%s:getIamPolicy" % project,
                json_body={"options": {"requestedPolicyVersion": 3}}, timeout=20,
            ) or {}
            return {"readable": True, "bindings": pol.get("bindings") or []}
        except GcpError as err:
            return {"readable": False, "error": err.kind, "bindings": []}
    return ctx.memo("crm_iam_policy", project, load, ttl=120)


def _iam_projects_for(ctx, email: str, projects: list[str]) -> dict:
    """Optional IAM scan: which managed projects grant this person a role directly (user:EMAIL binding)."""
    member = identity.allow_member(email)
    out = {}
    if not member:
        return out
    tasks = {p: (lambda pr=p: _project_iam_policy(ctx, pr)) for p in projects}
    res = ctx.run(tasks) if tasks else {}
    for p in projects:
        ok, val = res.get(p, (False, None))
        if not ok or not isinstance(val, dict) or not val.get("readable"):
            err = (val.get("error") if isinstance(val, dict) else getattr(val, "kind", "error")) or "error"
            out[p] = {"readable": False, "error": err, "roles": []}
            continue
        roles = sorted({b.get("role") for b in (val.get("bindings") or [])
                        if member in (b.get("members") or []) and b.get("role")})
        out[p] = {"readable": True, "roles": roles}
    return out


def get_user_projects(ctx) -> dict:
    """GET /v1/users/{email}/projects?start=&end=&include=iam : every managed project the user used or is bound to."""
    email = identity.person_key((ctx.path_params.get("email") or "").strip())
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    rng = ctx.range or timeutil.parse_range(ctx.params, ctx.tz_name, ctx.ws.get("default_range_days", 30))
    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    pricing = pricing_svc.resolve_pricing(ctx, policy)
    usage = collect_usage(ctx, rng.start_ts(), rng.end_ts(), email=email)
    rec = usage.users.get(email) or dict(_new_counters(), by_model={}, by_project={})
    include = {s.strip() for s in (ctx.params.get("include") or "").split(",") if s.strip()}
    managed = list(ctx.all_projects)
    sel_project = ctx.selected_project
    cap = int((ctx.config.get("quotas") or {}).get("max_projects_per_call") or 25)
    if sel_project != "all":
        iam_targets = [sel_project]
    else:
        iam_targets, _, _ = ctx.bounded_projects(cap, extra=sorted((rec.get("by_project") or {}).keys()),
                                                 candidates=managed)
    iam = _iam_projects_for(ctx, email, iam_targets) if "iam" in include else {}
    snapshot = caps_svc.get_user_cap_snapshot(ctx, email)
    proj_status = {p["project"]: p for p in snapshot.get("projects") or []}
    names = sorted(set((rec.get("by_project") or {}).keys()) | {p for p, v in iam.items() if v.get("roles")}
                   | set(proj_status.keys()))
    if sel_project != "all":
        names = [p for p in names if p == sel_project]
    rows = []
    for proj in names:
        prec = (rec.get("by_project") or {}).get(proj) or dict(_new_counters(), by_model={})
        cost, partial = pricing_svc.estimate_cost(prec, pricing)
        row = {"project": proj, "managed": proj in managed, "used": bool(prec.get("requests"))}
        row.update(_public_counts(prec))
        row.update(estimated_cost=cost, cost_partial=partial,
                   quota_breakdown=pricing_svc.quota_breakdown(prec, pricing),
                   models=model_rows(
                       _surface_model_split({"by_model": prec.get("by_model"), "by_project": {proj: prec}}),
                       pricing))
        if proj in iam:
            row["iam"] = iam[proj]
        if proj in proj_status:
            row["cap"] = {k: proj_status[proj].get(k) for k in ("status", "over_cap", "over_cap_reasons", "limit",
                                                                  "utilization_pct", "blocked_services",
                                                                  "enforcement_status", "remaining")}
        rows.append(row)
    return {"object": "user_projects", "email": email, "uid": identity.uid_for(email), "range": rng.meta(),
            "multi_project": sum(1 for r in rows if r["used"] or (r.get("iam") or {}).get("roles")) > 1,
            "currency": pricing.currency,
            "quota_breakdown": pricing_svc.quota_breakdown(rec, pricing),
            "data": rows, "telemetry": usage_meta(usage)}
