"""Model catalog: admin-API style `GET /v1/models` and `GET /v1/models/{model_id}` - fully dynamic.

There is NO built-in model list. The catalog is the union of:
  1. Live Gemini Platform Model Garden discovery (v1beta1 `publishers/{publisher}/models`) for every configured publisher
     plus every publisher observed in logs. Models that disappear from Model Garden are kept with `delisted_at`.
  2. Every model observed in usage logs on any surface (Antigravity `labels.model_id`, Gemini Platform inference request
     `resource.labels.model_user_id`, Data Access audit `resourceName`, Gemini Enterprise activity) - recorded with
     first_seen / last_seen, the surfaces / projects it was used on and the number of users. A model used for the
     first time triggers the `model.first_seen` webhook, so brand-new models are tracked the day they are used
     (the very first observation after installation is recorded as a silent baseline to avoid a webhook storm).
  3. Lifecycle overrides from configuration (`models.lifecycle_overrides`).
  4. Official SKU pricing (services/pricing.py) and, on request, live per-model usage.

Model IDs are the bare Model Garden IDs. The fully qualified resource form `publishers/{publisher}/models/{model}` is
what organization policy `constraints/vertexai.allowedModels` uses, with an action suffix (`:predict`, `:deploy`,
`:tune`). Publishers are never guessed from model-name patterns: they come from Model Garden or from the log resource.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import logging
import re
import threading

from .. import config
from ..gcp import GcpError
from ..httpkit import ApiError, now_iso, paginate_list
from ..store import dict_field, list_field
from . import models_catalog as mc
from . import pricing as pricing_svc

LOG = logging.getLogger("usage_caps_api.model_registry")

CATALOG_DOC = "model_catalog"
PUBLISHER_MODELS_URL = "https://aiplatform.googleapis.com/v1beta1/publishers/%s/models"
REGIONAL_PUBLISHER_MODELS_URL = "https://%s-aiplatform.googleapis.com/v1beta1/publishers/%s/models"
_REGIONAL_ENDPOINT_RE = re.compile(r"^https://([a-z][a-z0-9\-]{1,30})-aiplatform\.googleapis\.com(?:/|\Z)")
MAX_PUBLISHER_PAGES = 10
MAX_OBSERVED = 5000
MAX_OBSERVED_PROJECTS = 100
OBSERVE_WRITE_INTERVAL = dt.timedelta(minutes=15)
ACTIONS = ("predict", "deploy", "tune")
PUBLISHER_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,62}\Z")
MODEL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._@\-]{0,159}\Z")
PATTERN_RE = re.compile(r"^[a-z0-9*?][a-z0-9._@\-*?]{0,159}\Z")
RESOURCE_RE = re.compile(r"^publishers/([a-z0-9][a-z0-9\-]{0,62})/models/([a-z0-9*?][a-z0-9._@\-*?]{0,159})(?::([a-z]+))?\Z")
LAUNCH_STAGES = {
    "GA": "ga", "PUBLIC_PREVIEW": "preview", "PRIVATE_PREVIEW": "private_preview",
    "EXPERIMENTAL": "experimental", "DEPRECATED": "deprecated", "LAUNCH_STAGE_UNSPECIFIED": None,
}

# Publisher hints learned from the last loaded catalog (Model Garden + logs); never from name patterns.
_HINTS_LOCK = threading.Lock()
_PUBLISHER_HINTS: dict[str, str] = {}


MODEL_STAGES = ("ga", "preview", "private_preview", "experimental", "deprecated")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def guess_publisher(model_id: str, catalog: dict | None = None) -> str | None:
    """Publisher of a model as reported by Model Garden or the log resource (None when never seen)."""
    mid = (model_id or "").strip().lower()
    if not mid:
        return None
    if catalog:
        entry = catalog.get(mid)
        if entry is None:
            key = model_key(mid)
            entry = next((e for e in catalog.values() if model_key(e["id"]) == key), None)
        if entry and entry.get("publisher"):
            return entry["publisher"]
    with _HINTS_LOCK:
        if mid in _PUBLISHER_HINTS:
            return _PUBLISHER_HINTS[mid]
        hints_items = list(_PUBLISHER_HINTS.items())
    key = model_key(mid)
    return next((p for m, p in hints_items if model_key(m) == key), None)


def parse_model_ref(value: str) -> tuple[str | None, str, str | None]:
    """Parses `model`, `publisher/model`, `publishers/{p}/models/{m}:predict` or a full Vertex resource path into
    (publisher, model_id, action). Raises ApiError on malformed input."""
    raw = str(value or "").strip().lower()
    if not raw:
        raise ApiError("bad_request", "Model identifier must not be empty.")
    if "/publishers/" in raw:
        raw = "publishers/" + raw.split("/publishers/", 1)[1]
    m = RESOURCE_RE.match(raw)
    if m:
        pub, mid, action = m.group(1), m.group(2), m.group(3)
        if action and action not in ACTIONS:
            raise ApiError("bad_request", "Model action '%s' must be one of: %s." % (action, ", ".join(ACTIONS)))
        return pub, mid, action
    action = None
    if ":" in raw:
        raw, action = raw.rsplit(":", 1)
        if action not in ACTIONS:
            raise ApiError("bad_request", "Model action '%s' must be one of: %s." % (action, ", ".join(ACTIONS)))
    if raw.count("/") == 1:
        pub, mid = raw.split("/", 1)
        if not PUBLISHER_RE.match(pub) or not PATTERN_RE.match(mid):
            raise ApiError("bad_request", "Invalid model identifier '%s'." % value)
        return pub, mid, action
    if not PATTERN_RE.match(raw):
        raise ApiError("bad_request", "Invalid model identifier '%s'." % value)
    return guess_publisher(raw.replace("*", "").replace("?", "")) if not ("*" in raw or "?" in raw) else None, raw, action


def model_key(model_id: str) -> str:
    """Normalized comparison key (strips versions/dates, `@001`, preview suffixes)."""
    return mc.normalize_model_id(model_id or "") or (model_id or "").lower()


def matches(model_id: str, pattern: str) -> bool:
    """True when a concrete model id matches a pattern (fnmatch on raw and normalized forms)."""
    mid = (model_id or "").lower()
    pat = (pattern or "").lower()
    if "/" in pat:
        try:
            _, pat, _ = parse_model_ref(pat)
        except ApiError:
            return False
    if "/" in mid:
        mid = mid.rsplit("/", 1)[-1]
    mid = mid.split(":", 1)[0]
    if not pat:
        return False
    if pat == "*":
        return True
    if fnmatch.fnmatchcase(mid, pat):
        return True
    if "*" in pat or "?" in pat:
        return fnmatch.fnmatchcase(model_key(mid), pat)
    return model_key(mid) == model_key(pat)


# ---------------------------------------------------------------------------
# Catalog storage, discovery & observation
# ---------------------------------------------------------------------------

def _family(mid: str) -> str:
    return (re.split(r"[-_.@]", mid, maxsplit=1)[0] if mid else "other") or "other"


def parse_publisher_model(publisher: str, raw: dict) -> dict | None:
    if not isinstance(raw, dict):
        return None
    name = str(raw.get("name") or "")
    mid = name.rsplit("/", 1)[-1].strip().lower()
    if not mid or not MODEL_ID_RE.match(mid):
        return None
    m = re.match(r"^publishers/([^/]+)/models/", name)
    if m and PUBLISHER_RE.match(m.group(1).lower()):
        publisher = m.group(1).lower()
    stage_raw = str(raw.get("launchStage") or "").upper()
    actions = []
    sa = raw.get("supportedActions") if isinstance(raw.get("supportedActions"), dict) else {}
    if sa.get("deploy") or sa.get("multiDeployVertex") or sa.get("deployGke"):
        actions.append("deploy")
    if sa.get("openFineTuningPipeline") or sa.get("openFineTuningPipelines"):
        actions.append("tune")
    actions.insert(0, "predict")
    return {
        "id": mid,
        "publisher": publisher,
        "display_name": mc.display_from_key(mc.normalize_model_id(mid)) or mid,
        "family": _family(mid),
        "available_surfaces": ["gemini_platform"],
        "launch_stage": LAUNCH_STAGES.get(stage_raw, stage_raw.lower() or None),
        "version_id": raw.get("versionId"),
        "version_state": (str(raw.get("versionState") or "").replace("VERSION_STATE_", "").lower() or None),
        "open_source_category": raw.get("openSourceCategory"),
        "source": "model_garden",
        "supported_actions": actions,
    }


def publishers_to_scan(ctx, doc: dict | None = None) -> list[str]:
    """Configured publishers + every publisher seen in logs / previous discovery (dynamic, de-duplicated)."""
    cfg = [str(p).strip().lower() for p in ((ctx.config.get("models") or {}).get("publishers") or [])]
    if doc is None:
        doc, _ = ctx.store.load(CATALOG_DOC)
    seen = [str(o.get("publisher") or "") for o in dict_field(doc, "observed", doc_name=CATALOG_DOC).values()
            if isinstance(o, dict)]
    seen += [str(o.get("publisher") or "") for o in dict_field(doc, "models", doc_name=CATALOG_DOC).values()
             if isinstance(o, dict)]
    out = []
    for p in cfg + sorted(set(seen)):
        if p and PUBLISHER_RE.match(p) and p not in out:
            out.append(p)
    return out


def publisher_models_url(ctx, publisher: str) -> str:
    """Returns the regional Vertex AI endpoint when a non-global catalog location (or regional Vertex endpoint) is
    configured, falling back to global `aiplatform.googleapis.com` only when configured as `global`."""
    cfg = getattr(ctx, "config", None) or {}
    models_cfg = cfg.get("models") or {}
    raw_loc = str(models_cfg.get("catalog_location") or "").strip().lower()
    if raw_loc and raw_loc != "global" and config.LOCATION_RE.match(raw_loc):
        return REGIONAL_PUBLISHER_MODELS_URL % (raw_loc, publisher)
    if not raw_loc:
        # Empty catalog_location: honour regional vertex_logging_endpoint or hub.region if non-global.
        v_ep = str((cfg.get("caps") or {}).get("vertex_logging_endpoint") or "").strip().lower()
        m = _REGIONAL_ENDPOINT_RE.match(v_ep)
        if m:
            return REGIONAL_PUBLISHER_MODELS_URL % (m.group(1), publisher)
        hub_reg = str((cfg.get("hub") or {}).get("region") or "").strip().lower()
        if hub_reg and hub_reg != "global" and config.LOCATION_RE.match(hub_reg):
            return REGIONAL_PUBLISHER_MODELS_URL % (hub_reg, publisher)
    else:
        # Even when catalog_location defaults to "global", if the operator explicitly configured a regional
        # vertex_logging_endpoint (e.g. under constraints/gcp.restrictEndpointUsage), respect that region.
        v_ep = str((cfg.get("caps") or {}).get("vertex_logging_endpoint") or "").strip().lower()
        m = _REGIONAL_ENDPOINT_RE.match(v_ep)
        if m:
            return REGIONAL_PUBLISHER_MODELS_URL % (m.group(1), publisher)
    return PUBLISHER_MODELS_URL % publisher


def _fallback_regional_url(ctx, publisher: str, primary_url: str) -> str | None:
    """Regional fallback when global `aiplatform.googleapis.com` is blocked (e.g. gcp.restrictEndpointUsage)."""
    if primary_url != (PUBLISHER_MODELS_URL % publisher):
        return None
    hub_reg = str(((getattr(ctx, "config", None) or {}).get("hub") or {}).get("region") or "").strip().lower()
    if hub_reg and hub_reg != "global" and config.LOCATION_RE.match(hub_reg):
        return REGIONAL_PUBLISHER_MODELS_URL % (hub_reg, publisher)
    return None


def discover(ctx) -> dict:
    """Fetches the live Model Garden catalog for every known publisher. Never raises; returns a summary."""
    doc0, _ = ctx.store.load(CATALOG_DOC)
    publishers = publishers_to_scan(ctx, doc0)
    tasks = {}
    for pub in publishers:
        def fetch(p=pub):
            url = publisher_models_url(ctx, p)
            items, token = [], None
            for page_idx in range(MAX_PUBLISHER_PAGES):
                params = {"pageSize": 200, "listAllVersions": "false"}
                if token:
                    params["pageToken"] = token
                try:
                    payload = ctx.rest("GET", url, params=params, timeout=20) or {}
                except GcpError as err:
                    fb = _fallback_regional_url(ctx, p, url) if (page_idx == 0 and err.kind in ("denied", "invalid")) else None
                    if not fb:
                        raise
                    url = fb
                    payload = ctx.rest("GET", url, params=params, timeout=20) or {}
                items.extend(payload.get("publisherModels") or [])
                token = payload.get("nextPageToken")
                if not token:
                    break
            return items
        tasks[pub] = fetch
    outcomes = ctx.run(tasks) if tasks else {}
    models: dict[str, dict] = {}
    errors = {}
    ok_publishers = set()
    for pub, (ok, val) in outcomes.items():
        if not ok:
            errors[pub] = getattr(val, "kind", "error")
            continue
        ok_publishers.add(pub)
        for raw in val or []:
            entry = parse_publisher_model(pub, raw)
            if entry:
                models[entry["id"]] = entry
    fetched_at = now_iso()
    changes = {"added": [], "delisted": []}

    def save(doc):
        changes["added"].clear()
        changes["delisted"].clear()
        prev = dict_field(doc, "models", doc_name=CATALOG_DOC)
        merged = {}
        for mid, entry in models.items():
            raw_old = prev.get(mid)
            old = raw_old if isinstance(raw_old, dict) else {}
            merged[mid] = dict(entry, first_listed=old.get("first_listed") or fetched_at)
            if not old or old.get("delisted_at"):
                changes["added"].append(mid)
        for mid, old in prev.items():
            if mid in merged or not isinstance(old, dict):
                continue
            if old.get("publisher") in ok_publishers and not old.get("delisted_at"):
                changes["delisted"].append(mid)
                merged[mid] = dict(old, delisted_at=fetched_at)
            else:
                merged[mid] = old
        if models or not prev:
            doc["models"] = merged
        doc["fetched_at"] = fetched_at
        doc["errors"] = errors
        doc["publishers"] = publishers
        return doc

    ctx.store.mutate(CATALOG_DOC, save)
    if doc0.get("models") and (changes["added"] or changes["delisted"]):
        from . import webhooks
        webhooks.dispatch_event(ctx, "model.catalog_changed", {
            "added": sorted(changes["added"])[:200], "delisted": sorted(changes["delisted"])[:200],
            "fetched_at": fetched_at})
    return {"discovered": len(models), "publishers": publishers, "errors": errors, "fetched_at": fetched_at,
            "added": sorted(changes["added"]), "delisted": sorted(changes["delisted"])}


def _iso(v):
    return v.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(v, dt.datetime) else v


class _SkipCatalogWrite(Exception):
    """Raised inside `record_observed` when a fresh read shows another instance already recorded all observations."""


def _needs_observed_write(doc: dict, seen: dict, parse_rfc3339) -> bool:
    if doc.get("observed") is None:
        return True
    observed = dict_field(doc, "observed", doc_name=CATALOG_DOC)
    for model, m in seen.items():
        cur = observed.get(model)
        if not isinstance(cur, dict):
            return True
        raw_last = cur.get("last_seen")
        last = parse_rfc3339(raw_last) if isinstance(raw_last, str) and raw_last else None
        if isinstance(m.get("last_seen"), dt.datetime) and (last is None or m["last_seen"] - last > OBSERVE_WRITE_INTERVAL):
            return True
        cur_svcs = [s for s in list_field(cur, "surfaces", doc_name=CATALOG_DOC) if isinstance(s, str)]
        if not set(m.get("surfaces") or ()) <= set(cur_svcs):
            return True
        cur_projs = [p for p in list_field(cur, "projects", doc_name=CATALOG_DOC) if isinstance(p, str)]
        if not set(m.get("projects") or ()) <= set(cur_projs) and len(cur_projs) < MAX_OBSERVED_PROJECTS:
            return True
    return False


def record_observed(ctx, usage) -> list[str]:
    """Persists every model seen in usage logs; fires `model.first_seen` for models never seen before."""
    from ..timeutil import parse_rfc3339
    seen = getattr(usage, "models_seen", None) or {}
    if not seen:
        return []
    doc, _ = ctx.store.load(CATALOG_DOC)
    baseline = doc.get("observed") is None   # first observation after install: record silently (no webhook storm)
    if not _needs_observed_write(doc, seen, parse_rfc3339):
        return []
    new_models: list[dict] = []
    is_baseline = [baseline]
    now = now_iso()

    def save(d):
        if not _needs_observed_write(d, seen, parse_rfc3339):
            raise _SkipCatalogWrite()
        new_models.clear()
        is_baseline[0] = d.get("observed") is None
        obs = {k: v for k, v in dict_field(d, "observed", doc_name=CATALOG_DOC).items() if isinstance(v, dict)}
        garden = dict_field(d, "models", doc_name=CATALOG_DOC)
        for model, m in seen.items():
            raw_cur = obs.get(model)
            cur = dict(raw_cur) if isinstance(raw_cur, dict) else {}
            first = cur.get("first_seen") if isinstance(cur.get("first_seen"), str) else None
            if not cur:
                new_models.append({"model": model, "publisher": m.get("publisher"),
                                   "surfaces": sorted(m.get("surfaces") or ()),
                                   "projects": sorted(m.get("projects") or ())[:20],
                                   "users": len(m.get("users") or ()), "first_seen": _iso(m.get("first_seen")) or now,
                                   "in_model_garden": model in garden})
            g_ent = garden.get(model) if isinstance(garden.get(model), dict) else {}
            cur["publisher"] = cur.get("publisher") or m.get("publisher") or g_ent.get("publisher")
            cur_svcs = [s for s in list_field(cur, "surfaces", doc_name=CATALOG_DOC) if isinstance(s, str)]
            cur_projs = [p for p in list_field(cur, "projects", doc_name=CATALOG_DOC) if isinstance(p, str)]
            cur["surfaces"] = sorted(set(cur_svcs) | set(m.get("surfaces") or ()))
            cur["projects"] = sorted(set(cur_projs) | set(m.get("projects") or ()))[:MAX_OBSERVED_PROJECTS]
            try:
                prev_users = int(cur.get("users_seen") or 0) if not isinstance(cur.get("users_seen"), bool) else 0
            except (TypeError, ValueError):
                prev_users = 0
            cur["users_seen"] = max(prev_users, len(m.get("users") or ()))
            cand_first = _iso(m.get("first_seen"))
            cur["first_seen"] = min(x for x in (first, cand_first, now) if x)
            prev_last = cur.get("last_seen") if isinstance(cur.get("last_seen"), str) else None
            cand_last = _iso(m.get("last_seen")) or now
            cur["last_seen"] = max(x for x in (prev_last, cand_last) if x)
            cur["recorded_at"] = cur.get("recorded_at") if isinstance(cur.get("recorded_at"), str) and cur.get("recorded_at") else now
            obs[model] = cur
        if len(obs) > MAX_OBSERVED:
            for k in sorted(obs, key=lambda k: (obs[k].get("last_seen") if isinstance(obs[k].get("last_seen"), str) else ""))[:len(obs) - MAX_OBSERVED]:
                del obs[k]
        d["observed"] = obs
        return d

    try:
        ctx.store.mutate(CATALOG_DOC, save)
    except _SkipCatalogWrite:
        return []
    if new_models and is_baseline[0]:
        from . import audit
        audit.write_audit(ctx, "model.observed_baseline", target="catalog",
                          details={"models": sorted(nm["model"] for nm in new_models)[:500]})
        return []
    if new_models:
        from . import audit, webhooks
        for nm in new_models[:50]:
            audit.write_audit(ctx, "model.first_seen", target=nm["model"], details=nm)
            webhooks.dispatch_event(ctx, "model.first_seen", nm)
    return [nm["model"] for nm in new_models]


def _stale(doc: dict, ttl: int) -> bool:
    from ..timeutil import parse_rfc3339
    at = parse_rfc3339(doc.get("fetched_at")) if doc.get("fetched_at") else None
    return at is None or (utcnow() - at).total_seconds() > ttl


def _helper_ids(ctx) -> set[str]:
    out = set()
    for v in (ctx.config.get("models") or {}).get("always_allow") or []:
        try:
            _, mid, _ = parse_model_ref(v)
            out.add(mid)
        except ApiError:
            continue
    return out


def load_catalog(ctx, *, refresh: bool = False, allow_discovery: bool = True) -> dict[str, dict]:
    """Returns {model_id: entry} = Model Garden (live) U models observed in logs U config lifecycle overrides."""
    doc, _ = ctx.store.load(CATALOG_DOC)
    ttl = int((ctx.config.get("models") or {}).get("catalog_ttl_seconds") or 3600)
    if allow_discovery and (refresh or _stale(doc, ttl)):
        try:
            discover(ctx)
            doc, _ = ctx.store.load(CATALOG_DOC)
        except Exception as err:  # pylint: disable=broad-except
            LOG.warning("model discovery failed: %s", type(err).__name__)
    helpers = _helper_ids(ctx)
    out: dict[str, dict] = {}
    for mid, entry in dict_field(doc, "models", doc_name=CATALOG_DOC).items():
        if isinstance(entry, dict) and MODEL_ID_RE.match(mid):
            eid = entry.get("id") if isinstance(entry.get("id"), str) and entry.get("id") else mid
            out[mid] = dict(entry, id=eid, observed=None, hidden=mid in helpers)
    for mid, obs in dict_field(doc, "observed", doc_name=CATALOG_DOC).items():
        if not (isinstance(obs, dict) and MODEL_ID_RE.match(mid)):
            continue
        obs_surfaces = [s for s in list_field(obs, "surfaces", doc_name=CATALOG_DOC) if isinstance(s, str)]
        obs_projects = list_field(obs, "projects", doc_name=CATALOG_DOC)
        view = {"surfaces": obs_surfaces, "projects": len(obs_projects),
                "users_seen": obs.get("users_seen"), "first_seen": obs.get("first_seen"),
                "last_seen": obs.get("last_seen")}
        if mid in out:
            out[mid]["observed"] = view
            if not out[mid].get("publisher") and obs.get("publisher"):
                out[mid]["publisher"] = obs["publisher"]
        else:
            out[mid] = {
                "id": mid, "publisher": obs.get("publisher"),
                "display_name": mc.display_from_key(mc.normalize_model_id(mid)) or mid, "family": _family(mid),
                "available_surfaces": [], "launch_stage": None, "version_id": None, "version_state": None,
                "source": "observed", "supported_actions": ["predict"], "observed": view, "hidden": mid in helpers,
            }
    for ov in (ctx.config.get("models") or {}).get("lifecycle_overrides") or []:
        if isinstance(ov, dict) and ov.get("model") in out:
            for k in ("deprecation_date", "shutdown_date", "replacement", "launch_stage"):
                if ov.get(k):
                    out[ov["model"]][k] = ov[k]
    new_hints: dict[str, str] = {}
    for mid, entry in out.items():
        avail_s = [s for s in list_field(entry, "available_surfaces", doc_name=CATALOG_DOC) if isinstance(s, str)]
        obs_dict = entry.get("observed") if isinstance(entry.get("observed"), dict) else {}
        obs_s = [s for s in list_field(obs_dict, "surfaces", doc_name=CATALOG_DOC) if isinstance(s, str)]
        surfaces = set(avail_s) | set(obs_s)
        entry["surfaces"] = sorted(surfaces)
        if entry.get("publisher"):
            new_hints[mid] = entry["publisher"]
    if new_hints:
        with _HINTS_LOCK:
            _PUBLISHER_HINTS.update(new_hints)
    return out


def resolve(catalog: dict, value: str) -> tuple[str, str, str | None]:
    """Resolves a user supplied model reference to (publisher, model_id, action) using the live catalog."""
    pub, mid, action = parse_model_ref(value)
    entry = catalog.get(mid)
    if entry is None:
        key = model_key(mid)
        entry = next((e for e in catalog.values() if model_key(e["id"]) == key), None)
        if entry is not None:
            mid = entry["id"]
    pub = pub or (entry or {}).get("publisher") or guess_publisher(mid, catalog)
    if not pub:
        raise ApiError("bad_request", "Cannot determine the publisher of model '%s' (not in Model Garden and never "
                                      "observed); use 'publisher/model'." % value)
    return pub, mid, action


def expand(catalog: dict, patterns: list[str]) -> list[tuple[str, str]]:
    """Expands model patterns (`<family>-*`, `anthropic/*`, concrete IDs) to concrete (publisher, model_id) pairs.

    Organization policy does not support wildcards, so patterns are expanded against the live catalog at write time
    (and re-expanded hourly so newly released models matching the pattern are picked up automatically).
    Concrete IDs that are not in the catalog are kept as-is when the publisher is given."""
    out: list[tuple[str, str]] = []
    seen = set()
    for raw in patterns or []:
        pub, mid, _ = parse_model_ref(raw)
        if "*" in mid or "?" in mid:
            for entry in catalog.values():
                if entry.get("hidden") or entry.get("delisted_at") or not entry.get("publisher"):
                    continue
                if pub and entry["publisher"] != pub:
                    continue
                if matches(entry["id"], mid):
                    key = (entry["publisher"], entry["id"])
                    if key not in seen:
                        seen.add(key)
                        out.append(key)
            continue
        rpub, rmid, _ = resolve(catalog, raw)
        key = (rpub, rmid)
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


# ---------------------------------------------------------------------------
# Views & handlers
# ---------------------------------------------------------------------------

def model_view(entry: dict, pricing: pricing_svc.Pricing | None, *, access: dict | None = None,
               usage: dict | None = None) -> dict:
    mid = entry["id"]
    price = None
    if pricing is not None and pricing.configured and not mc.is_non_token_model(mid):
        r = pricing.rates(mid)
        if r["priced"] or r["input"] or r["output"]:
            hit = pricing.entry(mid) or {}
            price = {
                "currency": pricing.currency,
                "input_per_1m_tokens": r["input"],
                "output_per_1m_tokens": r["output"],
                "cached_input_per_1m_tokens": r["cached"],
                "cache_write_per_1m_tokens": r["cache_write"],
                "tiers": hit.get("tiers") or {},
                "source": hit.get("source") or ("override" if r["priced"] else pricing.source),
                "skus": hit.get("skus") or {},
            }
    stage = entry.get("launch_stage")
    if entry.get("shutdown_date") or entry.get("deprecation_date") or entry.get("delisted_at"):
        stage = stage or "deprecated"
    pub = entry.get("publisher")
    out = {
        "object": "model",
        "id": mid,
        "owned_by": pub,
        "publisher": pub,
        "display_name": entry.get("display_name") or mid,
        "family": entry.get("family"),
        "resource_name": "publishers/%s/models/%s" % (pub, mid) if pub else None,
        "policy_values": ["publishers/%s/models/%s:%s" % (pub, mid, a)
                          for a in (list_field(entry, "supported_actions", doc_name=CATALOG_DOC) or ["predict"])] if pub else [],
        "surfaces": list(list_field(entry, "surfaces", doc_name=CATALOG_DOC)),
        "available_surfaces": list(list_field(entry, "available_surfaces", doc_name=CATALOG_DOC)),
        "lifecycle": {
            "stage": stage,
            "version_id": entry.get("version_id"),
            "version_state": entry.get("version_state"),
            "first_listed": entry.get("first_listed"),
            "delisted_at": entry.get("delisted_at"),
            "deprecation_date": entry.get("deprecation_date"),
            "shutdown_date": entry.get("shutdown_date"),
            "replacement": entry.get("replacement"),
        },
        "observed": entry.get("observed"),
        "pricing": price,
        "source": entry.get("source"),
        "helper": bool(entry.get("hidden")),
    }
    if access is not None:
        out["access"] = access
    if usage is not None:
        out["usage"] = usage
    return out


def _observed_usage(ctx, days: int = 30) -> dict[str, dict]:
    from . import usage as usage_svc
    end = utcnow()
    start = end - dt.timedelta(days=days)
    res = usage_svc.collect_usage(ctx.child(params={}), start, end)
    agg: dict[str, dict] = {}
    for model, m in res.models_seen.items():
        agg[model] = {"requests": m.get("requests", 0), "total_tokens": m.get("total_tokens", 0),
                      "users": len(m.get("users") or ()), "projects": len(m.get("projects") or ()),
                      "surfaces": sorted(m.get("surfaces") or ()), "window_days": days}
    return agg


def list_models(ctx) -> dict:
    """GET /v1/models?publisher=&surface=&stage=&source=&q=&include=usage,access&project=&limit=&cursor="""
    from . import caps as caps_svc
    from ..httpkit import validate_enum_param
    validate_enum_param(ctx.params, "stage", MODEL_STAGES)
    validate_enum_param(ctx.params, "include", ("usage", "access"), multi=True)
    raw_surface = config.normalize_service(ctx.params.get("surface") or "")
    if raw_surface and raw_surface not in config.VALID_SERVICES:
        raise ApiError("bad_request", "Parameter 'surface' must be one of: %s." % ", ".join(config.VALID_SERVICES))
    refresh = str(ctx.params.get("refresh") or "").lower() in ("1", "true")
    catalog = load_catalog(ctx, refresh=refresh)
    pricing = pricing_svc.resolve_pricing(ctx, caps_svc.effective_policy(ctx))
    publisher = (ctx.params.get("publisher") or "").strip().lower()
    surface = config.normalize_service(ctx.params.get("surface") or "")
    stage = (ctx.params.get("stage") or "").strip().lower()
    source = (ctx.params.get("source") or "").strip().lower()
    if source and source not in ("model_garden", "observed"):
        raise ApiError("bad_request", "Parameter 'source' must be model_garden or observed.")
    q = (ctx.params.get("q") or "").strip().lower()
    include = {s.strip() for s in (ctx.params.get("include") or "").split(",") if s.strip()}
    show_hidden = str(ctx.params.get("include_helpers") or "").lower() in ("1", "true")
    used_only = str(ctx.params.get("used") or "").lower() in ("1", "true")
    usage = _observed_usage(ctx) if "usage" in include else {}
    access_eval = None
    if "access" in include:
        from . import model_access
        project = (ctx.params.get("project") or ctx.project).strip().lower()
        if not config.valid_project(project):
            raise ApiError("bad_request", "Invalid project id '%s'." % project)
        if project not in ctx.all_projects:
            raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % project)
        access_eval = model_access.access_evaluator(ctx, project, catalog)
    rows = []
    for mid in sorted(catalog):
        entry = catalog[mid]
        if entry.get("hidden") and not show_hidden:
            continue
        if publisher and entry.get("publisher") != publisher:
            continue
        if surface and surface not in (entry.get("surfaces") or []):
            continue
        if stage and (entry.get("launch_stage") or "") != stage:
            continue
        if source and entry.get("source") != source:
            continue
        if used_only and not entry.get("observed"):
            continue
        if q and q not in mid and q not in str(entry.get("display_name") or "").lower():
            continue
        u = None
        if usage:
            u = usage.get(mid) or next((v for k, v in usage.items() if model_key(k) == model_key(mid)), None)
        rows.append(model_view(entry, pricing, access=access_eval(entry) if access_eval else None, usage=u))
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=500)
    doc, _ = ctx.store.load(CATALOG_DOC)
    page["catalog"] = {"fetched_at": doc.get("fetched_at"), "errors": dict_field(doc, "errors", doc_name=CATALOG_DOC),
                       "publishers": list_field(doc, "publishers", doc_name=CATALOG_DOC) or publishers_to_scan(ctx, doc),
                       "model_garden_models": sum(1 for e in catalog.values() if e.get("source") == "model_garden"),
                       "observed_only_models": sum(1 for e in catalog.values() if e.get("source") == "observed")}
    return page


def _access_by_projects(ctx, catalog: dict, entry: dict) -> tuple[dict, int, int]:
    from . import model_access
    req_proj = (ctx.params.get("project") or "").strip().lower()
    if req_proj and req_proj != "all":
        if not config.valid_project(req_proj):
            raise ApiError("bad_request", "Invalid project id '%s'." % req_proj)
        if req_proj not in ctx.all_projects:
            raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % req_proj)
        scan_projects, total_p, truncated = [req_proj], 1, False
    else:
        cap = int((ctx.config.get("quotas") or {}).get("max_projects_per_call") or 25)
        scan_projects, total_p, truncated = ctx.bounded_projects(cap)
    outcomes = ctx.run({
        p: (lambda pr=p: model_access.access_evaluator(ctx, pr, catalog)(entry))
        for p in scan_projects
    }) if scan_projects else {}
    access = {}
    for p in scan_projects:
        ok, val = outcomes.get(p, (False, None))
        if ok and isinstance(val, dict):
            access[p] = val
    return access, (total_p - len(scan_projects)) if truncated else 0, total_p


def get_model(ctx) -> dict:
    """GET /v1/models/{model_id} (also accepts `publisher:model` via ?publisher=)."""
    from . import caps as caps_svc
    raw = ctx.path_params.get("model_id") or ""
    if ctx.params.get("publisher"):
        raw = "%s/%s" % (ctx.params["publisher"], raw)
    catalog = load_catalog(ctx)
    try:
        _pub, mid, _ = resolve(catalog, raw)
    except ApiError:
        mid = str(raw).lower().rsplit("/", 1)[-1]
    entry = catalog.get(mid)
    if entry is None:
        raise ApiError("not_found", "Model '%s' was not found in Model Garden or in any usage log. Run "
                                    "POST /v1/models/sync to refresh." % mid)
    pricing = pricing_svc.resolve_pricing(ctx, caps_svc.effective_policy(ctx))
    access, truncated, total_p = _access_by_projects(ctx, catalog, entry)
    view = model_view(entry, pricing, access=None)
    view["access_by_project"] = access
    if truncated:
        view["truncated_projects"] = truncated
        view["total_projects"] = total_p
    return view


def get_model_access(ctx) -> dict:
    """GET /v1/models/{model_id}/access: decision trace per managed project, GE app and per-user rules."""
    from . import user_model_rules
    catalog = load_catalog(ctx)
    pub, mid, _ = resolve(catalog, ctx.path_params.get("model_id") or "")
    entry = catalog.get(mid) or {"id": mid, "publisher": pub, "surfaces": ["gemini_platform"], "supported_actions": ["predict"]}
    projects, truncated, total_p = _access_by_projects(ctx, catalog, entry)
    users = user_model_rules.users_affected_by_model(ctx, mid, publisher=pub)
    out = {"object": "model_access", "model": mid, "publisher": pub, "projects": projects, "user_rules": users}
    if truncated:
        out["truncated_projects"] = truncated
        out["total_projects"] = total_p
    return out


def sync_models(ctx) -> dict:
    """POST /v1/models/sync: refreshes the Model Garden catalog now (observed models are kept)."""
    from . import audit
    summary = discover(ctx)
    audit.write_audit(ctx, "models.catalog.synced", target="catalog", details=summary)
    return dict({"object": "model_catalog_sync"}, **summary)


def _traffic_slices(mrec: dict) -> dict[str, dict]:
    by_t = mrec.get("by_traffic") or {}
    if not by_t:
        return {"on_demand": mrec}
    out = {t: dict(tr) for t, tr in by_t.items()}
    rem = {}
    has_rem = False
    for k in ("requests", "input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens",
              "thoughts_tokens", "total_tokens", "long_input_tokens", "long_output_tokens",
              "long_cached_tokens", "long_cache_write_tokens"):
        diff = int(mrec.get(k) or 0) - sum(int(tr.get(k) or 0) for tr in by_t.values())
        if diff > 0:
            rem[k] = diff
            has_rem = True
    if has_rem:
        od = out.setdefault("on_demand", {})
        for k, v in rem.items():
            od[k] = int(od.get(k) or 0) + v
    return out


def usage_by_model(ctx) -> dict:
    """GET /v1/usage/models?start=&end=&group_by=user|project|surface|traffic&project=&surface=&model="""
    from . import caps as caps_svc
    from . import usage as usage_svc
    from .. import timeutil
    rng = ctx.range or timeutil.parse_range(ctx.params, ctx.tz_name, ctx.ws.get("default_range_days", 14))
    surface = config.normalize_service(ctx.params.get("surface") or "")
    if surface and surface not in ("all", *config.VALID_SERVICES):
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, %s." % ", ".join(config.VALID_SERVICES))
    group_by = (ctx.params.get("group_by") or "").strip().lower()
    if group_by and group_by not in ("user", "project", "surface", "traffic"):
        raise ApiError("bad_request", "Parameter 'group_by' must be user, project, surface or traffic.")
    model_f = (ctx.params.get("model") or "").strip().lower()
    policy = caps_svc.effective_policy(ctx)
    pricing = pricing_svc.resolve_pricing(ctx, policy)
    res = usage_svc.collect_usage(ctx, rng.start_ts(), rng.end_ts(), surface=surface or None)
    catalog = load_catalog(ctx, allow_discovery=False)
    models: dict[str, dict] = {}

    def bucket(model: str, mrec: dict) -> dict:
        m = models.get(model)
        if m is None:
            m = dict(usage_svc._new_counters(), model=model, publisher=mrec.get("publisher"),  # pylint: disable=protected-access
                     surface=mrec.get("surface") or None, users=set(), projects=set(), groups={},
                     unattributed_requests=0, unattributed_tokens=0)
            models[model] = m
        if not m.get("publisher") and mrec.get("publisher"):
            m["publisher"] = mrec["publisher"]
        return m

    def add_group(m, gkey, mrec):
        g = m["groups"].setdefault(gkey, dict(usage_svc._new_counters(), key=gkey))  # pylint: disable=protected-access
        usage_svc._add(g, mrec)  # pylint: disable=protected-access

    def project_model_slices(prec: dict):
        return usage_svc._surface_model_split(  # pylint: disable=protected-access
            {"by_model": prec.get("by_model") or {}, "by_project": {"_": prec}}
        )

    for email, rec in res.users.items():
        for proj, prec in (rec.get("by_project") or {}).items():
            for model, mrec in project_model_slices(prec):
                m = bucket(model, mrec)
                usage_svc._add(m, mrec)  # pylint: disable=protected-access
                m["users"].add(email)
                m["projects"].add(proj)
                if group_by == "traffic":
                    for t, tr in _traffic_slices(mrec).items():
                        add_group(m, t, tr)
                elif group_by:
                    add_group(m, {"user": email, "project": proj, "surface": mrec.get("surface") or "unknown"}[group_by], mrec)
    for proj, prec in res.unattributed.items():
        for model, mrec in project_model_slices(prec):
            m = bucket(model, mrec)
            usage_svc._add(m, mrec)  # pylint: disable=protected-access
            m["projects"].add(proj)
            m["unattributed_requests"] += int(mrec.get("requests") or 0)
            m["unattributed_tokens"] += int(mrec.get("total_tokens") or 0)
            if group_by == "project":
                add_group(m, proj, mrec)
            elif group_by == "user":
                add_group(m, "(unattributed)", mrec)
            elif group_by == "surface":
                add_group(m, mrec.get("surface") or "gemini_platform", mrec)
            elif group_by == "traffic":
                for t, tr in _traffic_slices(mrec).items():
                    add_group(m, t, tr)
    rows = []
    for model, m in models.items():
        if model_f and not matches(model, model_f):
            continue
        cost, partial = pricing_svc.estimate_cost({"by_model": {model: m}}, pricing)
        seen = res.models_seen.get(model) or {}
        entry = catalog.get(model) or {}
        row = {k: m[k] for k in ("model", "publisher", "surface") if k in m}
        row.update(usage_svc._public_counts(m))  # pylint: disable=protected-access
        row.update(object="model_usage", active_users=len(m["users"]), projects=sorted(m["projects"]),
                   estimated_cost=cost, cost_partial=partial,
                   currency=pricing.currency if cost is not None else None,
                   cost_basis=pricing_svc.cost_basis(model, m, pricing),
                   by_traffic=usage_svc.traffic_view(m),
                   unattributed_requests=m["unattributed_requests"], unattributed_tokens=m["unattributed_tokens"],
                   surfaces=sorted(seen.get("surfaces") or ()),
                   first_seen_in_range=_iso(seen.get("first_seen")), last_seen=_iso(seen.get("last_seen")),
                   catalog_status=("model_garden" if entry.get("source") == "model_garden" else "observed_only"),
                   lifecycle_stage=entry.get("launch_stage"))
        if group_by:
            groups = []
            for g in m["groups"].values():
                gc, _ = pricing_svc.estimate_cost({"by_model": {model: g}}, pricing)
                gr = {"key": g["key"]}
                gr.update(usage_svc._public_counts(g))  # pylint: disable=protected-access
                gr["estimated_cost"] = gc
                groups.append(gr)
            groups.sort(key=lambda r: (-(r["estimated_cost"] or 0), -r["total_tokens"], r["key"]))
            row["group_by"] = group_by
            row["groups"] = groups
        rows.append(row)
    rows.sort(key=lambda r: (-(r["estimated_cost"] if r["estimated_cost"] is not None else -1), -r["total_tokens"], r["model"]))
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=500)
    page["range"] = rng.meta()
    page["telemetry_ok"] = res.ok
    page["telemetry"] = usage_svc.usage_meta(res)
    page["pricing_source"] = pricing_svc.source_summary(pricing)
    return page


def safe_discover_error(err: Exception) -> str:
    return getattr(err, "kind", type(err).__name__) if isinstance(err, (GcpError, ApiError)) else type(err).__name__
