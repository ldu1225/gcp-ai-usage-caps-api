"""Official Cloud Billing Catalog SKU price & FX synchronization (the only automatic price source).

Every AI-model service in the public Cloud Billing Catalog is scanned (configured service-name patterns plus any
service whose name identifies a model, e.g. partner models in Model Garden). Each SKU description is mapped to a
model key + price dimension (input / output / cached / cache_write) + tier (standard / long_context / flex /
priority / batch) without any built-in model list: model families are learned from the live model catalog and the
models observed in logs, so newly launched models are priced as soon as Google publishes their SKUs.
"""

from __future__ import annotations

import json
import re
import logging
import statistics
import urllib.parse

from .. import config
from ..gcp import GcpError
from ..httpkit import ApiError, now_iso
from ..store import dict_field
from .. import timeutil
from . import audit
from . import models_catalog as mc
from . import pricing
from .base import to_float

LOG = logging.getLogger("usage_caps_api.pricing_sync")

MAX_SERVICE_PAGES = 4
MAX_SKU_PAGES = 8
MAX_TOKEN_USD_PER_MILLION = 500.0


def learn_families(ctx) -> int:
    """Teaches the SKU parser every model family seen in the model catalog / logs (dynamic, no hardcoding)."""
    try:
        doc, _ = ctx.store.load("model_catalog")
    except Exception:  # pylint: disable=broad-except
        return 0
    ids = list(dict_field(doc, "models", doc_name="model_catalog").keys()) + list(
        dict_field(doc, "observed", doc_name="model_catalog").keys()
    )
    return mc.learn_models(ids)


def list_catalog_services(ctx) -> list[dict]:
    out, token = [], None
    for _ in range(MAX_SERVICE_PAGES):
        params = {"pageSize": 5000}
        if token:
            params["pageToken"] = token
        data = ctx.rest("GET", "%s/services" % pricing.CATALOG_V1, params=params, timeout=60)
        for svc in (data or {}).get("services") or []:
            sid, name = svc.get("serviceId"), svc.get("displayName")
            if isinstance(sid, str) and isinstance(name, str) and sid and name:
                out.append({"id": sid[:40], "name": name[:120]})
        token = (data or {}).get("nextPageToken")
        if not token:
            break
    return out


def select_model_services(services: list[dict], cfg: dict) -> list[dict]:
    p_cfg = cfg.get("pricing") or {}
    patterns = [s.lower() for s in (p_cfg.get("catalog_services") or []) if s]
    out, seen = [], set()
    for svc in services or []:
        low = svc["name"].lower()
        match = any(pat in low for pat in patterns)
        if not match and p_cfg.get("include_partner_models", True) and mc.is_model_service(svc["name"]):
            info = mc.parse_sku(svc["name"])
            match = bool(info and not info.get("product"))
        if match and svc["id"] not in seen:
            seen.add(svc["id"])
            out.append(svc)
    return out


def _service_skus(ctx, service_id: str, currency: str = "USD"):
    token = None
    for _ in range(MAX_SKU_PAGES):
        params = {"currencyCode": currency, "pageSize": 5000}
        if token:
            params["pageToken"] = token
        data = ctx.rest("GET", "%s/services/%s/skus" % (pricing.CATALOG_V1, service_id), params=params, timeout=60)
        for sku in (data or {}).get("skus") or []:
            yield sku
        token = (data or {}).get("nextPageToken")
        if not token:
            break


def catalog_entries(skus, service: str | None = None, excluded=(), *, currency: str = "USD"):
    """Yields (key, direction, tier, threshold, rank, price_per_token, fx_rate, effective_time, sku_name)."""
    is_usd = str(currency or "USD").upper() == "USD"
    for sku in skus or []:
        info = ((sku.get("pricingInfo") or [None])[0]) or {}
        pexpr = info.get("pricingExpression") or {}
        rate = to_float(info.get("currencyConversionRate"))
        eff = info.get("effectiveTime")
        desc = sku.get("description") or ""
        low = desc.lower()
        if pexpr.get("usageUnit") != "count" or any(p and p in low for p in excluded):
            yield None, None, None, None, None, None, rate, eff, None
            continue
        hit = pricing.classify_sku(desc, service, pexpr.get("usageUnit"), pexpr.get("usageUnitDescription"))
        tiers = pexpr.get("tieredRates") or []
        if not hit or not tiers:
            yield None, None, None, None, None, None, rate, eff, None
            continue
        price = pricing.first_positive_money(tiers) / float(pexpr.get("baseUnitConversionFactor") or 1)
        if price <= 0:
            yield None, None, None, None, None, None, rate, eff, None
            continue
        if is_usd or (rate and rate > 0):
            usd_per_token = price / float(rate if (rate and rate > 0) else 1.0)
            if usd_per_token <= 0 or usd_per_token > pricing.MAX_USD_PER_SINGLE_TOKEN:
                yield None, None, None, None, None, None, rate, eff, None
                continue
        key, direction, prod, tier, threshold = hit
        # Prefer GA SKUs over older preview SKUs of the same model key (e.g. "2.5 Flash GA Text Input" $0.30 vs the
        # retired preview "2.5 Flash Text Input" $0.15), then global over regional.
        rank = (1 if prod else 0, 0 if re.search(r"\bga\b", low) else 1, 0 if "global" in low else 1)
        yield key, direction, tier, threshold, rank, price, rate, eff, sku.get("name") or sku.get("skuId")


def _collapse(candidates: dict, scale: float = 1e6, fx_rate: float | None = 1.0) -> dict:
    """{(key, tier, direction): [(rank, price, threshold, sku)]} -> {key: {input,..., tiers: {...}, skus: {...}}}."""
    out: dict = {}
    max_per_m = (MAX_TOKEN_USD_PER_MILLION * (scale / 1e6) * float(fx_rate)) if (fx_rate and fx_rate > 0) else None
    for (key, tier, direction), items in candidates.items():
        best = min(r for r, _, _, _ in items)
        chosen = [it for it in items if it[0] == best]
        per_m = round(statistics.median(sorted(p for _, p, _, _ in chosen)) * scale, 6)
        if per_m <= 0 or (max_per_m is not None and per_m > max_per_m):
            continue
        entry = out.setdefault(key, {"source": "cloud_billing_catalog"})
        sku = next((s for _, _, _, s in chosen if s), None)
        if tier is None:
            entry[direction] = per_m
            if sku:
                entry.setdefault("skus", {})[direction] = sku
        else:
            te = entry.setdefault("tiers", {}).setdefault(tier, {})
            te[direction] = per_m
            thr = next((t for _, _, t, _ in chosen if t), None)
            if thr:
                te["threshold_tokens"] = thr
            if sku:
                entry.setdefault("skus", {})["%s.%s" % (tier, direction)] = sku
    return out


def _scan(ctx, services, currency: str, failures: list | None = None):
    candidates: dict = {}
    usd_rate, effective = None, None
    excluded = list(ctx.excluded_patterns)
    for svc in services:
        try:
            for key, direction, tier, threshold, rank, price, rate, eff, sku in catalog_entries(
                    _service_skus(ctx, svc["id"], currency), svc["name"], excluded, currency=currency):
                if usd_rate is None and rate and rate > 0:
                    usd_rate, effective = rate, eff
                if key and price and price > 0:
                    candidates.setdefault((key, tier, direction), []).append((rank, price, threshold, sku))
        except GcpError as err:
            LOG.warning("catalog sync skipped service=%s kind=%s", svc["name"], err.kind)
            if failures is not None:
                failures.append(svc["id"])
    return candidates, usd_rate, effective


def live_catalog_prices(ctx, currency: str = "USD"):
    learn_families(ctx)
    services = select_model_services(list_catalog_services(ctx), ctx.config)
    candidates, usd_rate, effective = _scan(ctx, services, currency)
    is_usd = str(currency or "USD").upper() == "USD"
    # Never default missing non-USD FX rate to 1.0 (which would drop SKUs > 500 KRW/JPY).
    fx_rate = 1.0 if is_usd else (usd_rate if (usd_rate and usd_rate > 0) else None)
    return _collapse(candidates, fx_rate=fx_rate), usd_rate, effective


# Sanity bounds for a rate taken from a secondary FX source (`pricing.fx_sources`, a third party). Units of the
# currency per 1 USD: the strongest currency is about 0.3, the weakest in the low millions.
FX_MIN_RATE = 0.01
FX_MAX_RATE = 5_000_000.0
# Largest accepted change against the rate stored by the previous sync (x0.5 .. x2). Not applied when the stored rate
# is older than FX_BAND_MAX_AGE_DAYS, so that a genuine devaluation cannot pin a stale rate forever.
FX_MAX_CHANGE_FACTOR = 2.0
FX_BAND_MAX_AGE_DAYS = 30


def fx_rate_problem(rate, previous: dict | None, now=None) -> str | None:
    """Why a secondary-source FX rate is not plausible (None = accept). `previous`: the stored `{rate, as_of}`."""
    if not isinstance(rate, (int, float)) or isinstance(rate, bool) or rate != rate or rate in (float("inf"),):
        return "not_a_number"
    if not FX_MIN_RATE <= rate <= FX_MAX_RATE:
        return "out_of_range"
    prev = to_float((previous or {}).get("rate")) if isinstance(previous, dict) else None
    if prev and prev > 0:
        as_of = timeutil.parse_rfc3339((previous or {}).get("as_of"))
        now_dt = timeutil.parse_rfc3339(now) if isinstance(now, str) else now
        fresh = as_of is not None and now_dt is not None and (now_dt - as_of).days < FX_BAND_MAX_AGE_DAYS
        if fresh and not (prev / FX_MAX_CHANGE_FACTOR <= rate <= prev * FX_MAX_CHANGE_FACTOR):
            return "change_too_large"
    return None


def _fetch_pinned_https(url: str, *, timeout: int = 10, max_bytes: int = 512 * 1024) -> bytes:
    """DNS-pinned HTTPS GET with redirects disabled (eliminates DNS-rebinding TOCTOU)."""
    from . import webhooks as _wh
    headers = {"User-Agent": "GcpAiUsageCapsApi/1.2"}
    with _wh.open_pinned_https(url, headers=headers, timeout=timeout) as resp:
        return resp.read(max_bytes)


def sync_pricing(ctx) -> dict:
    """POST /v1/internal/pricing/sync: refreshes official Cloud Billing Catalog SKU prices & FX in `pricing`."""
    from . import caps as caps_svc
    now = now_iso()
    learned = learn_families(ctx)
    try:
        services = select_model_services(list_catalog_services(ctx), ctx.config)
    except GcpError as err:
        raise ApiError("upstream_error", "Cloud Billing Catalog could not be read (%s); previously synced prices are "
                       "kept. Check cloudbilling.googleapis.com access, VPC Service Controls and egress." % err.kind)
    failures: list = []
    candidates, _rate, _eff = _scan(ctx, services, "USD", failures)
    models_out = _collapse(candidates)
    all_failed = (not services) or len(failures) == len(services)
    prev_doc, _ = ctx.store.load("pricing", fresh=True)
    if failures or not models_out:
        # Never let a partial / failed scan wipe good prices: keep previously synced entries that were not refreshed.
        for key, entry in dict_field(prev_doc, "models", doc_name="pricing").items():
            models_out.setdefault(key, entry)

    # Fetch FX for configured, active-policy, and project-cap non-USD currencies
    currencies: list[str] = []
    pdoc, _ = ctx.store.load("project_caps")
    proj_curs = [(v or {}).get("currency") for v in dict_field(pdoc, "projects", doc_name="project_caps").values()
                 if isinstance(v, dict)]
    for raw_cur in ((ctx.config.get("pricing") or {}).get("currency"),
                    caps_svc.effective_policy(ctx).get("currency"), *proj_curs):
        c = str(raw_cur or "USD").strip().upper()
        if c and c != "USD" and c not in currencies:
            currencies.append(c)
    rates: dict = {}
    prev_fx_block = prev_doc.get("fx") if isinstance(prev_doc.get("fx"), dict) else {}
    prev_rates = (prev_fx_block.get("rates") or {}) if isinstance(prev_fx_block.get("rates"), dict) else {}
    fx_rejected: list = []
    fx_refreshed = False
    for cur in currencies:
        for svc in services:
            try:
                data = ctx.rest("GET", "%s/services/%s/skus" % (pricing.CATALOG_V1, svc["id"]),
                                params={"currencyCode": cur, "pageSize": 5}, timeout=30)
                for sku in (data or {}).get("skus") or []:
                    info = ((sku.get("pricingInfo") or [None])[0]) or {}
                    r = to_float(info.get("currencyConversionRate"))
                    if r and r > 0:
                        rates[cur] = {"rate": round(r, 6), "source": "cloud_billing_catalog",
                                      "as_of": info.get("effectiveTime") or now}
                        fx_refreshed = True
                        break
            except GcpError:
                continue
            if cur in rates:
                break
        if cur not in rates:
            for url in (ctx.config.get("pricing") or {}).get("fx_sources") or []:
                try:
                    raw_bytes = _fetch_pinned_https(url, timeout=10, max_bytes=512 * 1024)
                    payload = json.loads(raw_bytes.decode("utf-8"))
                    r = to_float((payload.get("rates") or {}).get(cur))
                    if r and r > 0:
                        problem = fx_rate_problem(r, prev_rates.get(cur), now)
                        if problem:
                            # A third-party rate that is implausible must not move cost caps: keep what we had.
                            host = urllib.parse.urlsplit(url).hostname or "?"
                            LOG.warning("FX rate from secondary source rejected currency=%s host=%s reason=%s; "
                                        "keeping the previous rate", cur, host, problem)
                            fx_rejected.append({"currency": cur, "source_host": host, "reason": problem})
                            continue
                        rates[cur] = {"rate": round(r, 6), "source": url, "as_of": now}
                        fx_refreshed = True
                        break
                except Exception:
                    continue
            # Preserve prior FX rate on rejection OR transient outage (never wipe a known FX rate).
            if cur not in rates and isinstance(prev_rates.get(cur), dict):
                rates[cur] = dict(prev_rates[cur])       # previous value, with its own source and as_of

    effective_synced_at = prev_doc.get("synced_at") if all_failed else now

    def save(doc):
        if not all_failed:
            doc["synced_at"] = now
            doc["synced_by"] = ctx.caller.id
            doc["catalog_services"] = services
        elif "synced_at" not in doc and prev_doc.get("synced_at"):
            doc["synced_at"] = prev_doc.get("synced_at")
        doc["models"] = models_out
        doc["fx"] = {"base": "USD", "rates": rates,
                     "updated_at": now if fx_refreshed else (prev_fx_block.get("updated_at") or now)}
        doc["method"] = "official_cloud_billing_catalog_skus"
        return doc

    ctx.store.mutate("pricing", save)
    if getattr(ctx.app, "cache", None) is not None:
        ctx.app.cache.clear("token_prices")
    out = {
        "synced_at": effective_synced_at,
        "services_scanned": len(services),
        "services_failed": len(failures),
        "models_synced": len(models_out),
        "models_with_tiers": sum(1 for v in models_out.values() if v.get("tiers")),
        "families_learned": learned,
        "currencies_synced": sorted(rates.keys()),
        "fx_rejected": fx_rejected,
    }
    # Prices and FX feed every cost cap: the sync is a change like any other and is audited.
    audit.write_audit(ctx, "pricing.synced", target="pricing", details={
        k: out[k] for k in ("services_scanned", "services_failed", "models_synced", "currencies_synced",
                            "fx_rejected")})
    return out


def _catalog_model_ids_by_key(ctx) -> dict[str, list[str]]:
    """Maps normalized SKU `model_key` -> matching live catalog / observed model IDs (canonical active ID first)."""
    try:
        doc, _ = ctx.store.load("model_catalog")
    except Exception:  # pylint: disable=broad-except
        return {}
    buckets: dict[str, list[tuple[int, str]]] = {}
    for mid, entry in dict_field(doc, "models", doc_name="model_catalog").items():
        if not isinstance(mid, str) or not mid:
            continue
        k = mc.normalize_model_id(mid)
        if not k:
            continue
        rank = 2 if (isinstance(entry, dict) and entry.get("delisted_at")) else 0
        buckets.setdefault(k, []).append((rank, mid))
    for mid in dict_field(doc, "observed", doc_name="model_catalog"):
        if not isinstance(mid, str) or not mid:
            continue
        k = mc.normalize_model_id(mid)
        if not k:
            continue
        buckets.setdefault(k, []).append((1, mid))
    out: dict[str, list[str]] = {}
    for k, items in buckets.items():
        seen: set[str] = set()
        ordered: list[str] = []
        for _rank, mid in sorted(items, key=lambda x: (x[0], len(x[1]), x[1])):
            if mid not in seen:
                seen.add(mid)
                ordered.append(mid)
        out[k] = ordered
    return out


def _matches_model_query(want: str, want_norm: str, key: str, model_ids: list[str]) -> bool:
    if not want:
        return True
    if want in key:
        return True
    if want_norm and (want_norm == key or want_norm in key):
        return True
    for mid in model_ids:
        low = mid.lower()
        if want in low or (want_norm and mc.normalize_model_id(low) == want_norm):
            return True
    return False


def _pricing_row(key: str, *, source, model_ids: list[str], pin, pout, pcached, pcache_write,
                 tiers: dict, skus: dict) -> dict:
    return {
        "model": model_ids[0] if model_ids else key,
        "model_key": key,
        "model_ids": list(model_ids),
        "source": source,
        "input": pin,
        "output": pout,
        "cached": pcached,
        "cache_write": pcache_write,
        "input_per_1m_tokens": pin,
        "output_per_1m_tokens": pout,
        "cached_input_per_1m_tokens": pcached,
        "cache_write_per_1m_tokens": pcache_write,
        "tiers": tiers,
        "skus": skus,
    }


def get_pricing(ctx) -> dict:
    """GET /v1/pricing?model=: the official SKU price table actually used for cost estimates."""
    from . import caps as caps_svc
    pr = pricing.resolve_pricing(ctx, caps_svc.effective_policy(ctx))
    want = (ctx.params.get("model") or "").strip().lower()
    want_norm = mc.normalize_model_id(want) if want else ""
    by_key = _catalog_model_ids_by_key(ctx)
    rows = []
    table = pr.table
    override_keys = {p for p, _, _ in pr.models} | {mc.normalize_model_id(p) for p, _, _ in pr.models}
    for key, entry in sorted(((table.prices if table else {}) or {}).items()):
        if entry.get("source") == "override" or key in override_keys:
            continue
        mids = by_key.get(key) or []
        if not _matches_model_query(want, want_norm, key, mids):
            continue
        rows.append(_pricing_row(
            key, source=entry.get("source"), model_ids=mids,
            pin=entry.get("input"), pout=entry.get("output"),
            pcached=entry.get("cached"), pcache_write=entry.get("cache_write"),
            tiers=entry.get("tiers") or {}, skus=entry.get("skus") or {},
        ))
    for prefix, pin, pout in pr.models:
        okey = mc.normalize_model_id(prefix)
        mids = by_key.get(okey) or []
        if not _matches_model_query(want, want_norm, prefix, mids):
            continue
        pcached = next((c for p, c in pr.cached_models if p == prefix), None)
        det = pr.override_detail_for_prefix(prefix)
        row = _pricing_row(
            prefix, source="override", model_ids=mids,
            pin=pin, pout=pout, pcached=pcached, pcache_write=det.get("cache_write"),
            tiers={}, skus={},
        )
        for d in pricing.MODALITY_DIRECTIONS + ("cache_write_5m", "cache_write_1h"):
            if d in det:
                row[d] = det[d]
        rows.append(row)
    return {"object": "pricing_table", "currency": pr.currency, "unit": "per_1m_tokens",
            "pricing_source": pricing.source_summary(pr), "fx": table.fx if table else None, "data": rows}
