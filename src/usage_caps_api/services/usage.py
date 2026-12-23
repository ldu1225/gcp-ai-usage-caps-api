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

import copy
import datetime as dt
import logging
import re
import urllib.parse

from .. import config, identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError, paginate_list
from ..schema import MultiTableSource, TableSource, expr, quote_ident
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
_LABEL_SAFE_PUNCT = frozenset(".-:/+=~!$&'()*,;%")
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


def agy_fields(src, alias: str = "t") -> dict:
    s = src.schema
    user = expr(alias, s, "labels.user_id", cast="STRING")

    def tok(name: str):
        return expr(alias, s, *payload_paths(s, "metadata.%s" % name), cast="INT64")

    return {
        "user": identity.sql_person_key(user) if user else None,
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


def _add_surface_slice(prec: dict, surface: str | None, model: str | None, publisher: str | None, counts: dict):
    """prec["by_surface"][surface] = counters + by_model, so project caps can be scoped to their `services`."""
    srec = prec.setdefault("by_surface", {}).setdefault(surface or "unknown", dict(_new_counters(), by_model={}))
    _add(srec, counts)
    if model:
        _add(_model_bucket(srec["by_model"], model, surface, publisher), counts)


def _merge_surface_slices(dst: dict, src: dict):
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

    def add_counts(self, person: str, counts: dict, *, surface: str, project: str | None, model: str | None,
                   publisher: str | None = None, ts=None, raw_principal: str | None = None,
                   attribution: str = "log_identity"):
        if raw_principal and identity.is_workforce_key(person) and person not in self.principals:
            if identity.person_key(raw_principal) == person:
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
        prec = u["by_project"].setdefault(proj_key, dict(_new_counters(), by_model={}))
        _add(prec, counts)
        if model:
            _add(_model_bucket(prec["by_model"], model, surface, publisher), counts)
        _add_surface_slice(prec, surface, model, publisher, counts)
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
                         publisher: str | None = None, ts=None, reason: str = "no_user_identity"):
        proj = project or "unknown"
        prec = self.unattributed.setdefault(proj, dict(_new_counters(), by_model={}, reasons={}))
        _add(prec, counts)
        prec["reasons"][reason] = prec["reasons"].get(reason, 0) + int(counts.get("requests") or 0)
        self.attribution["unattributed"] += int(counts.get("requests") or 0)
        if model:
            _add(_model_bucket(prec["by_model"], model, surface, publisher), counts)
            self._see_model(model, publisher, surface, proj, None, int(counts.get("requests") or 0),
                            int(counts.get("total_tokens") or 0), ts)
        _add_surface_slice(prec, surface, model, publisher, counts)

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
            self.principals.setdefault(p, raw)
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
        params["email"] = email.lower()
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
        % (src.cte("s", start="w_start", end="w_end"), f["ts"], f["user"], f["principal"] or null,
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
        "ANY_VALUE(principal) AS principal, MIN(ts) AS first_ts, MAX(ts) AS last_ts\n"
        "FROM u GROUP BY email, model, project, included, failed, metered" % (row_out, row_out, row_out)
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
            ctx.warn_error(s.label, val, "Antigravity BigQuery usage")
    if not any_ok:
        raise first_err or GcpError("unavailable", message="Antigravity BigQuery usage failed")
    merged.ok = True
    return merged


def _user_label_regex(email: str) -> str:
    parts = [ch if (ch.isalnum() or ch in "@_") else "[%s]" % ch for ch in email.lower()]
    return "(?i)^(user:)?%s$" % "".join(parts)


def _principal_label_regex(key: str) -> str:
    parts = []
    for ch in key:
        if ch.isalnum() or ch in "@_":
            parts.append(ch)
        elif ch in _LABEL_SAFE_PUNCT:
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
    while True:
        body: dict = {"resourceNames": ["projects/%s" % project], "filter": flt, "orderBy": "timestamp desc",
                      "pageSize": min(1000, max(1, limit - fetched))}
        if token:
            body["pageToken"] = token
        data = ctx.rest("POST", "%s/entries:list" % LOGGING_V2, json_body=body, timeout=45)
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
            usage.records += 0 if item["failed"] else 1
            if item["person"] is None:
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
                                        ctx.warn_error(src.label, berr, "Antigravity BigQuery tail backfill")
                                        usage.degraded.add(src.label)
                    except GcpError as err:
                        ctx.warn_error("api:logging.entries", err, "Antigravity Cloud Logging usage")
                        usage.degraded.add("api:logging.entries")
                        if bq_end < end:
                            try:
                                usage.merge(_bq_antigravity(ctx, src, bq_end, end, email=email, rng=rng))
                            except GcpError as berr:
                                ctx.warn_error(src.label, berr, "Antigravity BigQuery tail backfill")
                                usage.degraded.add(src.label)
            return usage
        except GcpError as err:
            bq_failed = True
            if mode == "bigquery" or skip_log:
                ctx.warn_error(src.label, err, "Antigravity BigQuery usage")
                out = UsageResult("unavailable")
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


def _bq_vertex_inference_one(ctx, src, start: dt.datetime, end: dt.datetime) -> list[dict]:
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
    # Cloud Logging BigQuery sinks infer schema incrementally from the first observed row (e.g. a 404 error or
    # Gemini-only call before Claude/header/error/modality rows arrive). Refresh live when evolving columns are
    # missing so schema drift never silently drops errors, cache/modality/traffic fields, or origin labels.
    _refresh_cols = ("g_prompt", "g_cand", "g_total", "g_thoughts", "g_cached", "g_tool",
                     "c_in", "c_out", "c_cr", "c_cw", "c_cw5m", "c_cw1h",
                     "mod_in", "mod_out", "mod_cached", "traffic", "error", "error_msg", "error_status", "client_label")
    if not all(f.get(k) for k in _refresh_cols) or not user_sql or not origin_sql:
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
    sql = (
        "WITH %s,\nv AS (SELECT %s AS ts, %s AS raw_ts, %s AS project, %s AS log_project, %s AS publisher, %s AS model, "
        "%s AS user_label, %s AS principal, IFNULL(%s, 'ON_DEMAND') AS traffic, %s AS prompt, %s AS cand, "
        "%s AS thoughts, %s AS cached, %s AS cwrite, %s AS total, LOWER(%s) AS location, %s AS app, "
        "%s AS agy_origin, %s "
        "FROM s t WHERE %s AND %s IS NOT NULL)\n"
        "SELECT TIMESTAMP_TRUNC(ts, MINUTE) AS minute, TIMESTAMP_TRUNC(raw_ts, HOUR) AS log_hour, "
        "project, log_project, publisher, model, user_label, principal, "
        "traffic, location, app, agy_origin, COUNT(*) AS requests, SUM(prompt) AS prompt_tokens, "
        "SUM(cand) AS candidate_tokens, "
        "SUM(thoughts) AS thoughts_tokens, SUM(cached) AS cached_tokens, SUM(cwrite) AS cache_write_tokens, "
        "SUM(total) AS tokens, COUNTIF(prompt > @long_ctx) AS long_requests, "
        "SUM(IF(prompt > @long_ctx, prompt, 0)) AS long_input_tokens, "
        "SUM(IF(prompt > @long_ctx, GREATEST(total - prompt, cand + thoughts, 0), 0)) AS long_output_tokens, "
        "SUM(IF(prompt > @long_ctx, cached, 0)) AS long_cached_tokens, "
        "SUM(IF(prompt > @long_ctx, cwrite, 0)) AS long_cache_write_tokens, "
        "SUM(IF(prompt > @long_ctx, x_cache_write_5m_tokens, 0)) AS long_cache_write_5m_tokens, "
        "SUM(IF(prompt > @long_ctx, x_cache_write_1h_tokens, 0)) AS long_cache_write_1h_tokens, "
        "%s, MAX(ts) AS last_ts, MAX(raw_ts) AS max_log_ts\n"
        "FROM v GROUP BY minute, log_hour, project, log_project, publisher, model, user_label, principal, traffic, "
        "location, app, agy_origin"
        % (src.cte("s", start="w_start", end="w_end"), start_ts, f["ts"], proj, log_proj, f["publisher"] or null, f["model"],
           user_sql or null, f["principal"] or null, f["traffic"] or "CAST(NULL AS STRING)", prompt, cand, thoughts,
           cached, cwrite, total, f["location"] or null, f["app"] or null, origin_sql or "FALSE",
           ", ".join("%s AS x_%s" % (sql_e, name) for name, sql_e in extra_cols), where, f["model"],
           ", ".join("SUM(x_%s) AS %s" % (name, name) for name, _ in extra_cols))
    )
    rows = ctx.query(sql, dict(_window_params(start, end), long_ctx=_long_threshold(ctx)), "usage")
    out = []
    extra_keys = EXTRA_COUNTERS + tuple(cached_mod_keys) + ("long_cache_write_5m_tokens", "long_cache_write_1h_tokens")
    for r in rows:
        pub, model = clean_model(r.get("model"), r.get("publisher"))
        if not model:
            continue
        traffic = normalize_traffic(r.get("traffic"))
        extra = {k: to_int(r.get(k)) for k in extra_keys if to_int(r.get(k))}
        counts = token_counts(prompt=to_int(r.get("prompt_tokens")), cand=to_int(r.get("candidate_tokens")),
                              cached=to_int(r.get("cached_tokens")), total=to_int(r.get("tokens")),
                              thoughts=to_int(r.get("thoughts_tokens")), cache_write=to_int(r.get("cache_write_tokens")),
                              requests=to_int(r.get("requests")), traffic=traffic, extra=extra,
                              long={k: to_int(r.get(k)) for k in LONG_COUNTERS})
        minute = r.get("minute")
        proj_id = _norm_project(r.get("project"), _norm_project(r.get("log_project"), src.project))
        log_ts = r.get("max_log_ts") if isinstance(r.get("max_log_ts"), dt.datetime) else (
            r.get("log_hour") if isinstance(r.get("log_hour"), dt.datetime) else (
                r.get("last_ts") if isinstance(r.get("last_ts"), dt.datetime) else minute))
        out.append({"project": proj_id, "publisher": pub, "model": model, "counts": counts,
                    "traffic": traffic, "user_label": r.get("user_label"), "principal": r.get("principal"),
                    "location": (str(r.get("location") or "").strip().lower() or None),
                    "app": (str(r.get("app") or "").strip()[:120] or None),
                    "agy_origin": r.get("agy_origin") is True,
                    "ts": r.get("last_ts") if isinstance(r.get("last_ts"), dt.datetime) else minute,
                    "log_ts": log_ts,
                    "minute": _minute(minute) if isinstance(minute, dt.datetime) else _minute(r.get("last_ts"))})
    return out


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


def _bq_vertex_audit_one(ctx, dsrc, start: dt.datetime, end: dt.datetime) -> list[dict] | None:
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
        # Agent identities and Workforce Identity Federation principals may appear only in principalSubject.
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
    if op_id:
        # Streaming calls emit multiple entries per operation.id (first/last). Deduplicate by (operation.id, project)
        # even when operation.first is absent from the inferred schema, drop trailing-only continuations (operation.last
        # without operation.first in this window), and propagate failure from any chunk.
        op_key = "NULLIF(%s, '')" % op_id
        order_by = ("IF(IFNULL(%s, FALSE), 0, 1), %s ASC" % (op_first, ts)) if op_first else ("%s ASC" % ts)
        part_by = "%s, IFNULL(%s, '')" % (op_key, proj_sql)
        qualify = "ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s) = 1" % (part_by, order_by)
        if op_first and op_last:
            qualify = ("NOT (LOGICAL_OR(IFNULL(%s, FALSE)) OVER (PARTITION BY %s) "
                       "AND NOT LOGICAL_OR(IFNULL(%s, FALSE)) OVER (PARTITION BY %s)) AND %s"
                       % (op_last, part_by, op_first, part_by, qualify))
        v_cte = (
            "v AS (SELECT %s AS ts, LOWER(%s) AS email, %s AS raw_principal, %s AS model, %s AS publisher, %s AS project, "
            "REGEXP_EXTRACT(%s, r'%s') AS method_kind, "
            "IF(%s IS NOT NULL, LOGICAL_OR(%s) OVER (PARTITION BY %s), %s) AS failed "
            "FROM da_src t WHERE %s "
            "QUALIFY %s IS NULL OR (%s))"
            % (ts, principal, principal, model_sql, pub_sql, proj_sql, method, _UNMETERED_RE,
               op_key, row_failed, part_by, row_failed, base_filter, op_key, qualify)
        )
    else:
        v_cte = (
            "v AS (SELECT %s AS ts, LOWER(%s) AS email, %s AS raw_principal, %s AS model, %s AS publisher, %s AS project, "
            "REGEXP_EXTRACT(%s, r'%s') AS method_kind, %s AS failed "
            "FROM da_src t WHERE %s)"
            % (ts, principal, principal, model_sql, pub_sql, proj_sql, method, _UNMETERED_RE, row_failed, base_filter)
        )
    sql = (
        "WITH %s,\n%s\n"
        "SELECT TIMESTAMP_TRUNC(ts, MINUTE) AS minute, email, ANY_VALUE(raw_principal) AS raw_principal, "
        "model, publisher, project, method_kind, failed, "
        "COUNT(*) AS requests, MAX(ts) AS last_ts FROM v WHERE email IS NOT NULL AND %s "
        "GROUP BY minute, email, model, publisher, project, method_kind, failed"
        % (dsrc.cte("da_src", start="w_start", end="w_end"), v_cte,
           "(%s OR STARTS_WITH(LOWER(email), '%s'))" % (
               subject_sql("email", include_service_accounts=identity.service_account_subjects()),
               AGENT_SUBJECT_PREFIX))
    )
    rows = ctx.query(sql, _window_params(start, end), "usage")
    out = []
    for r in rows:
        pub, model = clean_model(r.get("model"), r.get("publisher"))
        minute = r.get("minute") if isinstance(r.get("minute"), dt.datetime) else r.get("last_ts")
        failed = bool(r.get("failed"))
        out.append({"email": r.get("email"), "raw_principal": r.get("raw_principal") or r.get("email"),
                    "project": r.get("project") or dsrc.project, "model": model,
                    "publisher": pub, "requests": to_int(r.get("requests")), "minute": _minute(minute),
                    "ts": r.get("last_ts") if isinstance(r.get("last_ts"), dt.datetime) else minute,
                    "failed": failed,
                    "unmetered": None if failed else UNMETERED_METHODS.get(str(r.get("method_kind") or ""))})
    return out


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
    out = {"email": str(email).lower(), "raw_principal": str(email).strip() or None,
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
    try:
        doc, _ = ctx.store.load("user_directory")
        out.update({k: v for k, v in (doc.get("uids") or {}).items() if isinstance(v, str)})
        caps_doc, _ = ctx.store.load("user_caps")
        for section in ("rules", "blocks", "suspensions"):
            for em in (caps_doc.get(section) or {}):
                if identity.is_person_key(em):
                    for uid in identity.uid_candidates(em):
                        out[uid] = em
    except Exception:  # pylint: disable=broad-except
        pass
    for em in extra or ():
        if identity.is_person_key(em):
            for uid in identity.uid_candidates(em):
                out[uid] = em
    if identity.uid_for("") != identity.legacy_uid_for(""):
        # UID_HASH_KEY is set: people remembered under their keyed uid stay resolvable by the legacy one too (header
        # labels of existing gateways, entries logged before the switch).
        for em in list(out.values()):
            out.setdefault(identity.legacy_uid_for(em), em)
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
                ctx.warn_error(src.label, res["inf"][1], "Gemini Platform inference request logs")
        if "aud" in res:
            if res["aud"][0] and res["aud"][1] is not None:
                audit_rows = res["aud"][1]
                ctx.add_source(dsrc.label)
            elif not res["aud"][0]:
                ctx.warn_error(dsrc.label, res["aud"][1], "Gemini Platform Data Access audit logs")
    # Never treat a valid empty BigQuery result (`inf_rows == []`) as "table missing" (prevents 600 Logging calls).
    if inf_rows is None and (mode == "logging" or (mode == "auto" and not skip_log)):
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
                raw_by_person.setdefault(pk, rp.strip())
    for person, kind, row, counts in attribute_vertex(inf_rows, audit_rows or [], directory):
        usage.records += int(counts.get("requests") or 0)
        proj = row.get("project") or ctx.project
        if person is None:
            usage.add_unattributed(proj, row["model"], counts, surface="gemini_platform", publisher=row.get("publisher"),
                                   ts=row.get("ts"), reason=_unattributed_reason(row.get("principal")))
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
    where = "email IS NOT NULL AND %s" % subject_sql("email")
    params: dict = _window_params(start, end)
    if email:
        where += " AND email = @email"
        params["email"] = email.lower()
    excl = frozenset(str(p).strip().lower() for p in (exclude_projects or ()) if p)
    if excl and lname:
        clean_excl = sorted(p for p in excl if config.valid_project(p))
        if clean_excl:
            where += " AND IFNULL(project, '') NOT IN (%s)" % ", ".join("'%s'" % p for p in clean_excl)
    base = (
        "WITH %s,\ng AS (SELECT %s AS ts, LOWER(%s) AS email, %s AS raw_principal, %s AS model, %s AS project FROM ge_src t)"
        % (src.cte("ge_src", start="w_start", end="w_end"), ts, user_col, user_col,
           model_col or "CAST(NULL AS STRING)", proj_sql)
    )
    sql = (base + "\nSELECT email, ANY_VALUE(raw_principal) AS raw_principal, model, project, "
           "COUNT(*) AS requests, MAX(ts) AS last_ts FROM g WHERE %s GROUP BY email, model, project" % where)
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
                ctx.warn_error(one.label, err, "Gemini Enterprise activity logs")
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
                ctx.warn_error(one.label, val, "Gemini Enterprise activity logs")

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
                ctx.warn_error(one.label, val, "Gemini Enterprise activity logs")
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
                            rng=None, wanted: set[str] | None = None, fresh: bool = False) -> UsageResult:
    """Fetches all requested AI surfaces in parallel, then attributes Gemini Platform header labels."""
    wanted = set(wanted) if wanted is not None else set(config.VALID_SERVICES)
    tasks = {}
    if "antigravity" in wanted:
        tasks["antigravity"] = lambda: antigravity_usage(ctx, start, end, email=email, rng=rng, fresh=fresh)
    if "gemini_enterprise" in wanted:
        tasks["gemini_enterprise"] = lambda: _gemini_enterprise_usage(ctx, start, end, email=email, rng=rng, fresh=fresh)
    if "gemini_platform" in wanted:
        tasks["gemini_platform"] = lambda: _fetch_vertex_raw(ctx, start, end, fresh=fresh)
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
            inf_rows, audit_rows, truncated = val
            extra_people = set(combined.users) | {
                identity.person_key(a.get("email")) for a in (audit_rows or []) if a.get("email")
            }
            vx = _build_vertex_usage(
                ctx, inf_rows, audit_rows, truncated,
                email=email, rng=rng, directory=user_directory(ctx, extra_people),
                # The Gemini Platform copy of an Antigravity request is dropped (it is counted from the Antigravity
                # log) unless Antigravity was requested and its telemetry failed - then keep it so caps never
                # under-count.
                keep_agy_origin=("antigravity" in wanted and not agy_ok),
            )
            if vx.ok:
                any_ok = True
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


def collect_usage(ctx, start: dt.datetime, end: dt.datetime, *, email: str | None = None,
                  rng=None, surface: str | None = None, fresh: bool = False,
                  surfaces: list[str] | tuple[str, ...] | None = None) -> UsageResult:
    """Collects unified usage across Antigravity, Gemini Platform and Gemini Enterprise (logs only).

    Uses stampede-coalesced TTL caching (`server.cache_ttl_seconds`) when `fresh=False`; `fresh=True`
    bypasses the cache, merges live Cloud Logging tail entries, and refreshes the cached snapshot.
    """
    wanted = set(surfaces) if surfaces else set(config.VALID_SERVICES)
    if surface not in (None, "", "all"):
        wanted &= {surface}
    cache = getattr(ctx.app, "cache", None)
    ttl = _usage_cache_ttl(ctx)
    start_m = _minute(start)
    end_m = _minute(end)
    ckey = (
        "usage",
        ctx.version,
        tuple(ctx.projects),
        start_m.isoformat() if start_m else "",
        end_m.isoformat() if end_m else "",
        email or "",
        tuple(sorted(wanted)),
        (rng.start.isoformat(), rng.end.isoformat(), rng.granularity, rng.tz_name) if rng is not None else None,
        agy_included_quota_values(ctx),
    )

    def compute():
        sub = ctx.child()
        usage = _collect_usage_uncached(sub, start, end, email=email, rng=rng, wanted=wanted, fresh=fresh)
        usage.degraded |= set(sub.degraded)
        return usage, set(sub.sources), list(sub.warnings)

    def _is_cacheable(item) -> bool:
        u = item[0]
        return bool(u.ok) and not bool(getattr(u, "degraded", ()))

    if cache is not None and ttl > 0:
        reused = cache.get(ckey) if (fresh and getattr(ctx, "reuse_usage", False)) else (False, None)
        if reused[0]:
            usage, sources, warnings = reused[1]
        elif fresh:
            usage, sources, warnings = compute()
            if usage.ok and not usage.degraded:
                cache.set(ckey, (usage, sources, warnings), ttl)
        else:
            (usage, sources, warnings), _ = cache.get_or_compute(
                ckey, ttl, compute, cacheable=_is_cacheable,
            )
    else:
        usage, sources, warnings = compute()

    for s in sources:
        ctx.add_source(s)
    for w in warnings:
        ctx.warn(w["source"], w["code"], w["message"])
    return copy.deepcopy(usage)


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


def _format_user_row(email: str, rec: dict, pricing: pricing_svc.Pricing) -> dict:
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
    email_f = (ctx.params.get("email") or "").strip().lower()
    if email_f and not identity.is_person_key(email_f):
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
                rows.append(_format_user_row(mail, sliced, pricing))
    else:
        rows = [_format_user_row(mail, rec, pricing) for mail, rec in usage.users.items()]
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
    row = _format_user_row(email, rec, pricing)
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
