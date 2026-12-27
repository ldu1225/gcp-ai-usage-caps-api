"""Per-user cost = log token counts x official Cloud Billing Catalog SKU prices (no Cloud Billing export).

Precedence (first hit wins per model):
1. Manual overrides (`policy.model_prices` / `pricing.model_overrides`) - contract / discounted prices.
2. Official Cloud Billing Catalog SKU prices (`cloudbilling.googleapis.com/v1/services/{id}/skus`), synced daily into
   the `pricing` document by `POST /v1/internal/pricing/sync` (or fetched live once and cached).

Per-model price entries carry every official SKU dimension the logs can be matched against:
`input`, `output` (thinking tokens are billed as output), `cached` (context-cache read), `cache_write`
(Claude prompt-cache write) and `tiers` for long-context (> N tokens), Flex, Priority and Batch prices.
Usage records carry the matching counters (`long_*`, `by_traffic`) so each token is priced at its SKU.

The Cloud Billing export is never read; the reported amount is an *estimate at list (or override) price* that
excludes credits, committed-use discounts and taxes - see README "비용 산정 방식".
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
from dataclasses import dataclass, field

from ..gcp import GcpError
from ..store import dict_field
from . import models_catalog as mc
from .base import to_float, to_int

LOG = logging.getLogger("usage_caps_api.pricing")

CATALOG_V1 = "https://cloudbilling.googleapis.com/v1"
CACHE_SECONDS = 6 * 3600
MAX_USD_PER_SINGLE_TOKEN = 0.0005  # $500 / 1M tokens sanity bound
TEXT_DIRECTIONS = ("input", "output", "cached", "cache_write", "cache_write_5m", "cache_write_1h")
# Modality SKUs (official Catalog "Audio Input", "Image Output", ...). Priced only from the per-modality token counts
# in Gemini Platform usageMetadata (`*TokensDetails`); everything else stays at the text SKU.
MODALITY_DIRECTIONS = ("audio_input", "image_input", "video_input", "audio_output", "image_output")
DIRECTIONS = TEXT_DIRECTIONS + MODALITY_DIRECTIONS
MODALITY_WORDS = {"audio": "audio", "image": "image", "images": "image", "video": "video"}
TIER_VARIANTS = ("flex", "priority", "batch")

# SKU words that mean "not a plain text-token SKU" (media, tuning, grounding, storage ...).
NON_TEXT_WORDS = {
    "offpeak", "peak", "live", "provisioned", "tuning", "tuned", "audio", "image", "images", "video", "cyber", "bidi",
    "embedding", "embeddings", "grounding", "search", "contributor", "deferred", "offline", "lyria", "music", "song",
    "clip", "clips", "track", "tracks", "veo", "imagen", "chirp", "storage", "hour", "hours",
}
LONG_CONTEXT_RE = re.compile(
    r"(?i)(?:>|\u2265|over|above)\s*\d|long context|long input|long output"
    r"|from\s+(?:[1-9]\d{4,})\s+to\s+\d"
)
THRESHOLD_RE = re.compile(r"(?i)(?:>|\u2265|>=|over|above|<=|\u2264|up to)\s*(\d+(?:\.\d+)?)\s*([km])")
RANGE_START_RE = re.compile(r"(?i)from\s+([1-9]\d{4,})\s+to\s+\d")
WORD_RE = re.compile(r"[a-z0-9.]+")
_CW_5M_RE = re.compile(r"(?i)\b(?:5\s*m|5\s*min(?:ute)?s?)\b")
_CW_1H_RE = re.compile(r"(?i)\b(?:1\s*h|1\s*hr|1\s*hour|60\s*m|60\s*min(?:ute)?s?)\b")
_OVERRIDE_SUFFIX_RE = re.compile(r"^(?:[0-9][0-9.-]*|(?:preview|exp|experimental)(?:-[0-9][0-9.-]*)?|latest)\Z")
CREDIT_MODEL_PREFIXES = ("gemini",)
_MODEL_PATH_RE = re.compile(r"^(?:publishers/[^/]+/models/|models/)")
TRAFFIC_TO_TIER = {"flex": "flex", "priority": "priority", "batch": "batch"}
# Usage served from a per-seat included quota (Antigravity REGULAR_QUOTA): always tracked in its own bucket;
# billed at SKU list price by default (exclude_included_quota=False) or waived at $0 when exclude_included_quota=True.
INCLUDED_QUOTA_TRAFFIC = "included_quota"
OVERAGE_TRAFFIC = "overage"

_DATE_YYYY_MM_DD_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")


def validate_fallback_catalog(raw) -> tuple[str, dict[str, dict[str, float]], dict[str, dict]]:
    """Validates `services/fallback_prices.json` schema strictly.

    Every model row MUST declare `source_url` (`https://...`), `retrieved_at` (`YYYY-MM-DD`),
    `unit == 'usd_per_1m_tokens'`, non-empty `tier`, and positive numeric `input` and `output` prices.
    Raises ValueError on any missing provenance or invalid price so unsourced/invented prices are never loaded."""
    if not isinstance(raw, dict):
        raise ValueError("fallback_prices.json root must be a JSON object")
    as_of = str(raw.get("as_of") or "").strip()
    if not _DATE_YYYY_MM_DD_RE.match(as_of):
        raise ValueError("fallback_prices.json missing valid top-level 'as_of' (YYYY-MM-DD)")
    models_raw = raw.get("models")
    if not isinstance(models_raw, dict):
        raise ValueError("fallback_prices.json 'models' must be a JSON object")
    prices: dict[str, dict[str, float]] = {}
    meta: dict[str, dict] = {}
    for k, v in models_raw.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, dict):
            raise ValueError("invalid model entry %r in fallback_prices.json" % (k,))
        src_url = str(v.get("source_url") or "").strip()
        if not src_url.startswith("https://") or len(src_url) < 12:
            raise ValueError("fallback price '%s' missing valid https:// source_url" % k)
        ret_at = str(v.get("retrieved_at") or "").strip()
        if not _DATE_YYYY_MM_DD_RE.match(ret_at):
            raise ValueError("fallback price '%s' missing valid retrieved_at (YYYY-MM-DD)" % k)
        unit = str(v.get("unit") or "").strip()
        if unit != "usd_per_1m_tokens":
            raise ValueError("fallback price '%s' must have unit='usd_per_1m_tokens'" % k)
        tier = str(v.get("tier") or "").strip()
        if not tier:
            raise ValueError("fallback price '%s' missing non-empty 'tier'" % k)
        pin = to_float(v.get("input"))
        pout = to_float(v.get("output"))
        if pin is None or pin <= 0 or pout is None or pout <= 0:
            raise ValueError("fallback price '%s' must have positive input and output rates" % k)
        entry = {d: float(v[d]) for d in DIRECTIONS if to_float(v.get(d)) is not None}
        mkey = k.strip().lower()
        prices[mkey] = entry
        meta[mkey] = {
            "source_url": src_url,
            "secondary_source_url": str(v.get("secondary_source_url") or "").strip() or None,
            "retrieved_at": ret_at,
            "unit": unit,
            "tier": tier,
        }
    return as_of, prices, meta


# Minimal offline fallback list prices (USD per 1M tokens) loaded from services/fallback_prices.json for Day-1
# air-gapped / VPC-SC deployments before Cloud Billing Catalog sync succeeds. Tagged `source="bundled_fallback"`
# and immediately superseded as soon as live or synced catalog prices are available.
def _load_bundled_fallback() -> tuple[str, dict[str, dict[str, float]], dict[str, dict]]:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fallback_prices.json")
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        return validate_fallback_catalog(raw)
    except (OSError, ValueError, TypeError) as err:
        LOG.error("Refusing to load invalid fallback_prices.json: %s", err)
        return "unknown", {}, {}


BUNDLED_FALLBACK_AS_OF, BUNDLED_FALLBACK_PRICES, BUNDLED_FALLBACK_METADATA = _load_bundled_fallback()


def pricing_basis(pricing: "Pricing | None") -> tuple[str, bool]:
    """Returns `(cost_basis, is_fallback_estimate)` for API responses and webhooks."""
    if pricing is None or not pricing.configured:
        return "unavailable", False
    if pricing.source == "auto" and pricing.table is not None:
        if pricing.table.fallback:
            return "bundled_fallback", True
        if pricing.table.prices:
            return "official_sku", False
    if pricing.models:
        return "override", False
    if pricing.input_per_million > 0 or pricing.output_per_million > 0:
        return "manual", False
    return "unavailable", False


def credit_eligible(model: str, prefixes=CREDIT_MODEL_PREFIXES) -> bool:
    key = _MODEL_PATH_RE.sub("", str(model or "").strip().lower())
    return bool(key) and any(key.startswith(str(pref).lower()) for pref in prefixes if pref)


def parse_threshold(description: str) -> int | None:
    m = THRESHOLD_RE.search(description or "")
    if m:
        mult = 1000 if m.group(2).lower() == "k" else 1_000_000
        return int(float(m.group(1)) * mult)
    rm = RANGE_START_RE.search(description or "")
    if rm:
        val = int(rm.group(1))
        return val - 1 if val % 1000 == 1 else val
    return None


def classify_sku(description, service=None, unit=None, pricing_unit=None):
    """Maps one official SKU to (model_key, direction, product, tier, threshold) or None.

    direction: input | output | cached | cache_write; tier: None (standard) | long_context | flex | priority | batch
    | <variant>_long_context."""
    if not description or not isinstance(description, str):
        return None
    low = description.lower()
    words = set(WORD_RE.findall(low))
    if words & (NON_TEXT_WORDS - set(MODALITY_WORDS)):
        return None
    info = mc.parse_sku(description, service)
    if not info or mc.is_non_token_model(info["key"]):
        return None
    if "text-to-speech" in str(service or "").lower() or low.startswith("cloud tts api"):
        # Gemini-TTS on Gemini Platform is billed under Cloud Text-to-Speech: "Cloud TTS API text input token count
        # for Gemini 2.5 Flash TTS" / "... audio output token count for Gemini 2.5 Flash" -> model key *-tts.
        if "token" not in words or not ({"input", "output"} & words):
            return None
        key = info["key"] if info["key"].endswith("-tts") else info["key"] + "-tts"
        direction = "audio_output" if ("audio" in words and "output" in words) else (
            "input" if ("text" in words and "input" in words) else None)
        if direction is None:
            return None
        return key, direction, info["product"], None, None
    name = str(info.get("name") or "").lower()
    at = low.find(name) if name else -1
    rest_words = set(WORD_RE.findall(low[at + len(name):] if at >= 0 else low))
    name_words = set(WORD_RE.findall(name))
    modality = None if "text" in rest_words else next(
        (MODALITY_WORDS[w] for w in ("audio", "image", "images", "video") if w in rest_words), None)
    if modality is None and (words & set(MODALITY_WORDS)) - name_words and "text" not in rest_words:
        return None
    if modality is None and name_words & set(MODALITY_WORDS) and "text" not in rest_words:
        # Model named "... Image": "Output" = generated images; bare "Input" is ambiguous, so skip it.
        if "output" not in rest_words:
            return None
        modality = next(MODALITY_WORDS[w] for w in ("audio", "image", "images", "video") if w in name_words)
    if modality and "cach" in low:
        return None   # per-modality cache SKUs are not matched (cache reads stay at the text cached SKU)
    if "cach" in low:
        tokenish = "token" in low or "token" in (pricing_unit or "").lower() or (unit or "").lower() == "count"
        if not tokenish:
            return None
        if "write" in words or "creation" in words or "writes" in words:
            if _CW_1H_RE.search(low):
                direction = "cache_write_1h"
            elif _CW_5M_RE.search(low):
                direction = "cache_write_5m"
            else:
                direction = "cache_write"
        else:
            direction = "cached"
    else:
        measure = mc.classify_measure(description, unit, pricing_unit)
        if measure == "input_tokens":
            direction = "input"
        elif measure == "output_tokens":
            direction = "output"
        else:
            return None
    if modality:
        direction = "%s_%s" % (modality, direction)
        if direction not in MODALITY_DIRECTIONS:
            return None
    variant = next((v for v in TIER_VARIANTS if v in words), None)
    # "(Long)" = the >200K-token prompt tier in current Catalog descriptions.
    is_long = bool(LONG_CONTEXT_RE.search(low)) or "long" in rest_words
    tier = ("%s_long_context" % variant if variant else "long_context") if is_long else variant
    return info["key"], direction, info["product"], tier, (parse_threshold(description) if is_long else None)


# Backwards compatible helpers (standard-tier input/output/cached only).
def token_sku(description, service=None, unit=None, pricing_unit=None):
    hit = classify_sku(description, service, unit, pricing_unit)
    if not hit or hit[3] is not None or hit[1] not in ("input", "output"):
        return None
    return hit[0], hit[1], hit[2]


def cached_token_sku(description, service=None, unit=None, pricing_unit=None):
    hit = classify_sku(description, service, unit, pricing_unit)
    if not hit or hit[3] is not None or hit[1] != "cached":
        return None
    return hit[0], "cached", hit[2]


def money(unit: dict | None) -> float:
    return int((unit or {}).get("units") or 0) + ((unit or {}).get("nanos") or 0) / 1e9


def first_positive_money(tiers) -> float:
    for tier in tiers or []:
        val = money((tier or {}).get("unitPrice"))
        if val > 0:
            return val
    return 0.0


# ---------------------------------------------------------------------------
# Cost reported by Google in the log row itself
# ---------------------------------------------------------------------------
# Antigravity log rows carry `metadata.estimatedPaygCostUsd` and `metadata.quotaUnitsConsumedWtu` (clients released
# since mid December 2026). They already include what a token count times the list price cannot know: the regional
# premium (measured: exactly 1.10 x list price on location `us`) and time-limited promotions. A row that carries the
# amount is therefore priced with it; rows without it keep the SKU price. The amounts travel in the integer `extra`
# counters (nano USD), next to the token counts they cover, so every merge / slice / export keeps them together.
METERED_COST = "metered_cost_nano_usd"
METERED_WTU = "metered_wtu"
FAILED_REQUESTS = "failed_requests"
_METERED_COUNTERS = ("requests", "input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens",
                     "total_tokens", "long_requests", "long_input_tokens", "long_output_tokens",
                     "long_cached_tokens", "long_cache_write_tokens")
_METERED_EXTRA_KEYS = (
    tuple("%s_input_tokens" % m for m in ("text", "image", "audio", "video", "document"))
    + tuple("%s_output_tokens" % m for m in ("text", "image", "audio", "video", "document"))
    + tuple("cached_%s_input_tokens" % m for m in ("text", "image", "audio", "video", "document"))
    + ("cache_write_5m_tokens", "cache_write_1h_tokens",
       "long_cache_write_5m_tokens", "long_cache_write_1h_tokens")
)


def reported_cost_nano(raw) -> int:
    """USD amount of a log row -> nano USD; 0 when absent, invalid or not positive (then the SKU price is used)."""
    val = to_float(raw) if not isinstance(raw, bool) else None
    if val is None or not math.isfinite(val) or val <= 0:
        return 0
    return int(round(val * 1e9))


def metered_extra(counts: dict, cost_nano: int, wtu: int) -> dict:
    """`extra` counters for rows whose cost Google reported (`counts` = exactly the tokens the amount covers)."""
    if cost_nano <= 0:
        return {METERED_WTU: int(wtu)} if wtu > 0 else {}
    out = {METERED_COST: int(cost_nano), METERED_WTU: max(0, int(wtu))}
    for k in _METERED_COUNTERS:
        if counts.get(k):
            out["metered_" + k] = int(counts[k])
    src_extra = counts.get("extra") if isinstance(counts.get("extra"), dict) else {}
    for k in _METERED_EXTRA_KEYS:
        val = to_int(src_extra.get(k)) if k in src_extra else to_int(counts.get(k))
        if val > 0:
            out["metered_" + k] = val
    return {k: v for k, v in out.items() if v}


def _agg_has_metered_cost(agg: dict | None) -> bool:
    if not isinstance(agg, dict):
        return False
    if to_int((agg.get("extra") or {}).get(METERED_COST)) > 0:
        return True
    return any(isinstance(t, dict) and to_int((t.get("extra") or {}).get(METERED_COST)) > 0
               for t in (agg.get("by_traffic") or {}).values())


def provider_metering(rec: dict | None) -> dict:
    """Google-reported part of a usage record: requests and tokens it covers, WTU and USD."""
    ex = (rec or {}).get("extra") or {}
    return {"requests": to_int(ex.get("metered_requests")), "total_tokens": to_int(ex.get("metered_total_tokens")),
            "wtu": to_int(ex.get(METERED_WTU)), "cost_usd": round(to_int(ex.get(METERED_COST)) / 1e9, 6)}


@dataclass
class PriceTable:
    currency: str
    prices: dict = field(default_factory=dict)  # key -> {"input","output","cached","cache_write","tiers","source"}
    fx: dict | None = None
    counts: dict = field(default_factory=dict)
    aliases: dict = field(default_factory=dict)
    synced_at: str | None = None
    fallback: bool = False

    def lookup(self, model: str | None) -> dict | None:
        key = mc.normalize_model_id(str(model or ""))
        if not key:
            return None
        if key in self.prices:
            return self.prices[key]
        target = (self.aliases or {}).get(key)
        if target and target in self.prices:
            return self.prices[target]
        best = None
        for cand in self.prices:
            if key.startswith(cand + "-") and re.match(r"^[0-9][0-9\-]*\Z", key[len(cand) + 1:]):
                if best is None or len(cand) > len(best):
                    best = cand
        return self.prices[best] if best else None


def _override_matches(key: str, prefix: str) -> bool:
    """Delimiter-aware prefix match so 'model-a' matches '-001'/'-preview'/'@001', never '-lite'/'-image'/'-tts'."""
    if not key or not prefix:
        return False
    if key == prefix or key.startswith(prefix + "@"):
        return True
    if key.startswith(prefix + "-"):
        return bool(_OVERRIDE_SUFFIX_RE.match(key[len(prefix) + 1:]))
    return False


@dataclass(frozen=True)
class Pricing:
    currency: str = "USD"
    input_per_million: float = 0.0
    output_per_million: float = 0.0
    models: tuple = ()            # ((prefix, input, output), ...) longest first
    cached_models: tuple = ()     # ((prefix, cached), ...) longest first
    override_details: tuple = ()  # ((prefix, ((direction, price), ...)), ...) longest first
    source: str = "auto"
    table: PriceTable | None = None
    provisioned: str = "on_demand"   # on_demand (price PT tokens at on-demand SKU) | zero (prepaid commitment)
    exclude_included_quota: bool = False  # False = bill_all (default); True = overage_only (waive included_quota at $0)

    @property
    def configured(self) -> bool:
        if self.models:
            return True
        if self.source == "auto" and self.table is not None and self.table.prices:
            return True
        return self.input_per_million > 0 or self.output_per_million > 0

    def can_price_record(self, rec: dict | None, model: str | None = None) -> bool:
        """True when configured via overrides/catalog/defaults OR `rec` has usable server-reported cost rows."""
        if self.configured:
            return True
        if not isinstance(rec, dict) or self.source != "auto":
            return False
        by_model = rec.get("by_model")
        if isinstance(by_model, dict) and by_model:
            return any(
                _agg_has_metered_cost(agg) and self.reported_rate(m) is not None
                for m, agg in by_model.items()
                if not (m and mc.is_non_token_model(m))
            )
        return _agg_has_metered_cost(rec) and self.reported_rate(model) is not None

    def _override_keys(self, model: str | None) -> tuple[str, ...]:
        raw = str(model or "").strip().lower()
        if not raw:
            return ()
        stripped = _MODEL_PATH_RE.sub("", raw)
        keys = [stripped] if stripped != raw else [raw]
        if stripped != raw:
            keys.append(raw)
        if self.table is not None and self.table.aliases:
            norm = mc.normalize_model_id(stripped)
            target = self.table.aliases.get(stripped) or (self.table.aliases.get(norm) if norm else None)
            if target and target not in keys:
                keys.append(target)
        return tuple(keys)

    def _override(self, model: str | None):
        keys = self._override_keys(model)
        if not keys:
            return None
        for prefix, pin, pout in self.models:
            for key in keys:
                if _override_matches(key, prefix):
                    return pin, pout
        return None

    def _override_detail(self, model: str | None) -> dict | None:
        keys = self._override_keys(model)
        if not keys:
            return None
        for prefix, items in self.override_details:
            for key in keys:
                if _override_matches(key, prefix):
                    return dict(items)
        return None

    def override_detail_for_prefix(self, prefix: str) -> dict:
        for pref, items in self.override_details:
            if pref == prefix:
                return dict(items)
        return {}

    def reported_rate(self, model: str | None) -> float | None:
        """Factor for Google-reported USD amounts, or None when they must not be used: the customer set a contract
        price for this model or a manual price source, or no exchange rate to the billing currency is known."""
        if self.source != "auto" or self._override(model) is not None:
            return None
        if (self.currency or "USD").upper() == "USD":
            return 1.0
        rate = to_float(((self.table.fx if self.table else None) or {}).get("rate"))
        return rate if rate and rate > 0 else None

    def entry(self, model: str | None) -> dict | None:
        if self.source == "auto" and self.table is not None and model:
            return self.table.lookup(model)
        return None

    def price(self, model: str | None) -> tuple[float, float, bool]:
        ov = self._override(model)
        if ov is not None:
            return ov[0], ov[1], True
        if self.source == "auto" and self.table is not None and model:
            hit = self.table.lookup(model)
            if hit:
                pin, pout = float(hit.get("input") or 0), float(hit.get("output") or 0)
                # Speech-only models (audio_output without image_output or text output) emit audio tokens only.
                # Image-output-only models must NOT report priced=True for plain output when no image_output_tokens
                # breakdown exists (prevents silent $0 underpricing; _cost_plan checks actual priced output).
                if not pout and hit.get("audio_output") and not hit.get("image_output"):
                    pout = float(hit["audio_output"])
                return pin, pout, bool(pin and pout)
            if self.input_per_million > 0 or self.output_per_million > 0:
                return self.input_per_million, self.output_per_million, True
            return 0.0, 0.0, False
        has_def = self.input_per_million > 0 or self.output_per_million > 0
        return self.input_per_million, self.output_per_million, has_def

    def cached_price(self, model: str | None, input_price: float) -> tuple[float, bool]:
        keys = self._override_keys(model)
        for prefix, pcached in self.cached_models:
            for key in keys:
                if _override_matches(key, prefix):
                    return pcached, True
        if self._override(model) is None:
            hit = self.entry(model) or {}
            if hit.get("cached") is not None:
                return float(hit["cached"]), True
        return input_price, False

    def modality_rate(self, model: str | None, direction: str, tier: str | None = None) -> float | None:
        """Official per-1M price of a modality SKU (e.g. `audio_input`), or explicit override modality rate.
        Overrides without that modality field stay modality-agnostic and return None."""
        if direction not in MODALITY_DIRECTIONS:
            return None
        if self._override(model) is not None:
            det = self._override_detail(model) or {}
            return float(det[direction]) if det.get(direction) is not None else None
        hit = self.entry(model) or {}
        if tier:
            t = (hit.get("tiers") or {}).get(tier) or {}
            if t.get(direction) is not None:
                return float(t[direction])
            if tier.endswith("_long_context"):
                base_t = (hit.get("tiers") or {}).get(tier[:-len("_long_context")]) or {}
                if base_t.get(direction) is not None:
                    return float(base_t[direction])
        return float(hit[direction]) if hit.get(direction) is not None else None

    def rates(self, model: str | None, tier: str | None = None) -> dict:
        """{input, output, cached, cache_write, cache_write_5m, cache_write_1h, priced, tier_used} for one model/tier."""
        pin, pout, priced = self.price(model)
        pcached, _ = self.cached_price(model, pin)
        is_ov = self._override(model) is not None
        hit = None if is_ov else self.entry(model)
        det = self._override_detail(model) if is_ov else None
        src = det if is_ov else hit
        pcw5 = float(src["cache_write_5m"]) if (src and src.get("cache_write_5m") is not None) else None
        pcw1 = float(src["cache_write_1h"]) if (src and src.get("cache_write_1h") is not None) else None
        if src and src.get("cache_write") is not None:
            pcw = float(src["cache_write"])
        elif pcw5 is not None:
            pcw = pcw5
        else:
            pcw = pin
        out = {"input": pin, "output": pout, "cached": pcached, "cache_write": pcw,
               "cache_write_5m": pcw5, "cache_write_1h": pcw1, "priced": priced, "tier_used": None}
        if tier and hit:
            tiers = hit.get("tiers") or {}
            # For `<variant>_long_context`, overlay the variant tier first so a missing variant-long SKU falls back
            # to the variant tier (e.g. batch) rather than upgrading to on-demand or standard.
            chain = []
            if tier.endswith("_long_context"):
                variant = tier[:-len("_long_context")]
                if tiers.get(variant):
                    chain.append((variant, tiers[variant]))
            if tiers.get(tier):
                chain.append((tier, tiers[tier]))
            for tname, t in chain:
                for k in ("input", "output", "cached", "cache_write", "cache_write_5m", "cache_write_1h"):
                    if t.get(k) is not None:
                        out[k] = float(t[k])
                if t.get("cache_write") is None and t.get("cache_write_5m") is not None and out["cache_write_5m"] is not None:
                    if not (src and src.get("cache_write") is not None):
                        out["cache_write"] = out["cache_write_5m"]
                out["tier_used"] = tname
        return out


COST_COMPONENTS = (("input", "input"), ("cached_input", "cached"), ("cache_write", "cache_write"), ("output", "output"))


def _sku_ref(pricing: Pricing, model: str | None, tier: str | None, direction: str) -> tuple[str | None, str | None]:
    """(sku_id, sku_name) of the official Catalog SKU behind one price, or (None, None) for overrides / fallbacks."""
    if pricing._override(model) is not None:  # pylint: disable=protected-access
        return None, None
    hit = pricing.entry(model) or {}
    skus = hit.get("skus") or {}
    name = skus.get("%s.%s" % (tier, direction)) if tier else skus.get(direction)
    if not name:
        return None, None
    return str(name).rsplit("/", 1)[-1], str(name)


def _split_long_from_bucket(c: dict, want: dict) -> dict:
    """Deducts `want` (`long_*` counters) from bucket `c` while preserving `cached + cache_write <= input` in both."""
    c_in = max(0, to_int(c.get("input_tokens")))
    c_c = min(max(0, to_int(c.get("cached_tokens"))), c_in)
    c_cw = min(max(0, to_int(c.get("cache_write_tokens"))), c_in - c_c)
    c_unc = c_in - c_c - c_cw
    c_out = max(0, to_int(c.get("output_tokens")))

    w_in = max(0, to_int(want.get("input_tokens")))
    w_c = max(0, to_int(want.get("cached_tokens")))
    w_cw = max(0, to_int(want.get("cache_write_tokens")))
    w_out = max(0, to_int(want.get("output_tokens")))

    lc = min(w_c, c_c, w_in)
    lcw = min(w_cw, c_cw, max(0, w_in - lc))
    need_unc = max(0, w_in - lc - lcw)
    l_unc = min(need_unc, c_unc)
    # If legacy caller set long_input > c_unc without long_cached/long_cache_write, spill from c_c then c_cw
    # so total input conservation holds without breaking `cached + cw <= input` on the remaining bucket.
    short = need_unc - l_unc
    if short > 0 and c_c > lc:
        take = min(short, c_c - lc)
        lc += take
        short -= take
    if short > 0 and c_cw > lcw:
        take = min(short, c_cw - lcw)
        lcw += take
        short -= take
    li = l_unc + lc + lcw
    lo = min(w_out, c_out)

    c["input_tokens"] = c_in - li
    c["cached_tokens"] = c_c - lc
    c["cache_write_tokens"] = c_cw - lcw
    c["output_tokens"] = c_out - lo
    return {"input_tokens": li, "output_tokens": lo, "cached_tokens": lc, "cache_write_tokens": lcw}


def _cost_plan(model: str | None, agg: dict, pricing: Pricing) -> tuple[list[dict], bool, int]:
    """Every priced token of one model aggregate as SKU lines: (lines with unrounded cost, priced, tokens).

    Order per traffic bucket: skip `provisioned` when `provisioned == "zero"` -> split per-bucket `long_*` into
    `<variant>_long_context` (or `long_context`) -> deduct per-modality SKUs from matching bucket (avoiding cached
    collision) -> bill remaining standard and long text tokens (including Claude 5m/1h cache-write SKUs)."""
    tokens = to_int(agg.get("total_tokens") if "total_tokens" in agg else agg.get("tokens"))
    if "input_tokens" not in agg and ("promptTokens" in agg or "candidateTokens" in agg):
        agg = {"input_tokens": agg.get("promptTokens"), "output_tokens": agg.get("candidateTokens"),
               "cached_tokens": agg.get("cachedTokens"), "total_tokens": tokens}
    base = pricing.rates(model)
    if "output_tokens" in agg:
        agg = dict(agg)
        agg["output_tokens"] = max(to_int(agg.get("output_tokens")), tokens - to_int(agg.get("input_tokens")), 0)
    bucket_keys = ("input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens")
    traffic = agg.get("by_traffic") or {}
    bucket_long: dict[str, dict[str, int]] = {}
    bucket_extra: dict[str, dict] = {}
    has_bucket_extra = False
    if traffic:
        buckets = {}
        for t, v in traffic.items():
            if not isinstance(v, dict):
                continue
            buckets[t] = {k: max(0, to_int(v.get(k))) for k in bucket_keys}
            bl = {k: max(0, to_int(v.get("long_" + k))) for k in bucket_keys}
            if any(bl.values()):
                bucket_long[t] = bl
            bex = v.get("extra")
            if isinstance(bex, dict) and bex:
                bucket_extra[t] = dict(bex)
                has_bucket_extra = True
        # Rows from surfaces without trafficType (e.g. Antigravity mixed with Gemini Platform on the same model)
        # contribute to top-level `agg` totals but not to `by_traffic`. Price the unbucketed remainder at on_demand
        # so multi-surface usage never wipes out earlier surface cost.
        rem = {k: max(0, to_int(agg.get(k)) - sum(b[k] for b in buckets.values())) for k in bucket_keys}
        if any(rem.values()):
            od = buckets.setdefault("on_demand", {k: 0 for k in bucket_keys})
            for k, v in rem.items():
                od[k] += v
    else:
        buckets = {"on_demand": {k: max(0, to_int(agg.get(k))) for k in bucket_keys}}

    # Assign any unbucketed top-level `long_*` (legacy fixtures without per-traffic `long_*`) to a standard bucket
    # before dropping `included_quota` or `provisioned(zero)` so already-bucketed long tokens are never shifted.
    top_long = {k: max(0, to_int(agg.get("long_" + k))) for k in bucket_keys}
    rem_long = {k: max(0, top_long[k] - sum(bl.get(k, 0) for bl in bucket_long.values())) for k in bucket_keys}
    if any(rem_long.values()):
        std_target = ("on_demand" if "on_demand" in buckets else
                      OVERAGE_TRAFFIC if OVERAGE_TRAFFIC in buckets else
                      next((k for k in buckets if k not in (INCLUDED_QUOTA_TRAFFIC, "provisioned")),
                           next((k for k in buckets if k != "provisioned"),
                                next(iter(buckets), None))))
        if std_target is not None:
            dst_l = bucket_long.setdefault(std_target, {k: 0 for k in bucket_keys})
            for k, v in rem_long.items():
                dst_l[k] += v

    top_extra = agg.get("extra") if isinstance(agg.get("extra"), dict) else {}
    if top_extra and not has_bucket_extra and buckets:
        ex_target = ("on_demand" if "on_demand" in buckets else
                     OVERAGE_TRAFFIC if OVERAGE_TRAFFIC in buckets else
                     next((k for k in buckets if k not in (INCLUDED_QUOTA_TRAFFIC, "provisioned")),
                          next((k for k in buckets if k != "provisioned"),
                               next(iter(buckets), None))))
        if ex_target is not None:
            bucket_extra[ex_target] = dict(top_extra)

    # Seat-included quota (Antigravity REGULAR_QUOTA): always tracked separately in `by_traffic.included_quota`;
    # waived at $0 only when `pricing.exclude_included_quota` is True (otherwise billed at normal SKU list price).
    if INCLUDED_QUOTA_TRAFFIC in buckets and pricing.exclude_included_quota:
        buckets.pop(INCLUDED_QUOTA_TRAFFIC, None)
        bucket_long.pop(INCLUDED_QUOTA_TRAFFIC, None)
        bucket_extra.pop(INCLUDED_QUOTA_TRAFFIC, None)
        included_tokens = to_int((traffic.get(INCLUDED_QUOTA_TRAFFIC) or {}).get("total_tokens"))
        tokens = max(0, tokens - included_tokens)
        if not buckets:
            return [], True, 0

    lines: list[dict] = []
    # Rows with a Google-reported amount: take their tokens out of the SKU plan and charge the amount instead.
    rate = pricing.reported_rate(model)
    reported = False
    for t in (list(buckets) if rate else ()):
        ex = bucket_extra.get(t) or {}
        nano = max(0, to_int(ex.get(METERED_COST)))
        if not nano or (t == "provisioned" and pricing.provisioned == "zero"):
            continue
        reported = True
        covered = max(0, to_int(ex.get("metered_total_tokens")))
        for k in bucket_keys:
            buckets[t][k] = max(0, buckets[t][k] - max(0, to_int(ex.get("metered_" + k))))
            if t in bucket_long:
                bucket_long[t][k] = max(0, bucket_long[t][k] - max(0, to_int(ex.get("metered_long_" + k))))
        for ek in _METERED_EXTRA_KEYS:
            mv = max(0, to_int(ex.get("metered_" + ek)))
            if mv > 0 and ek in ex:
                ex[ek] = max(0, to_int(ex.get(ek)) - mv)
        cost = nano / 1e9 * rate
        lines.append({"tier": t, "component": "server_reported", "sku_id": None,
                      "sku": "Cost reported by Google in the usage log", "quantity": {"value": covered, "unit": "tokens"},
                      "unit_price_per_1m": (cost / covered * 1e6) if covered else 0.0, "cost": cost,
                      "currency": pricing.currency})
    unpriced_output = False
    unpriced_input = False

    def add(tier_name: str, tier_key: str | None, component: str, rate_key: str, n: int, unit: float, used: bool):
        if n <= 0 or unit <= 0:
            return   # no price for this component (reported as cost_partial, never guessed)
        sku_id, sku_name = _sku_ref(pricing, model, tier_key if used else None, rate_key)
        lines.append({"tier": tier_name, "component": component, "sku_id": sku_id, "sku": sku_name,
                      "quantity": {"value": n, "unit": "tokens"}, "unit_price_per_1m": unit,
                      "cost": n * unit / 1e6, "currency": pricing.currency})

    def add_bucket(tier_name: str, tier_key: str | None, c: dict, r: dict, ex: dict | None = None,
                   *, is_long: bool = False):
        nonlocal unpriced_output, unpriced_input
        inp = max(0, to_int(c.get("input_tokens")))
        cached = min(max(0, to_int(c.get("cached_tokens"))), inp)
        cw = min(max(0, to_int(c.get("cache_write_tokens"))), inp - cached)
        out_n = max(0, to_int(c.get("output_tokens")))
        uncached_in = inp - cached - cw
        used = bool(tier_key and r.get("tier_used") == tier_key)
        eff_tier = r.get("tier_used") or (tier_key if used else None)
        eff_used = bool(eff_tier)
        if uncached_in > 0 and float(r.get("input") or 0.0) <= 0:
            unpriced_input = True
        if out_n > 0 and float(r.get("output") or 0.0) <= 0:
            unpriced_output = True
        add(tier_name, eff_tier, "input", "input", uncached_in, float(r.get("input") or 0.0), eff_used)
        add(tier_name, eff_tier, "cached_input", "cached", cached, float(r.get("cached") or 0.0), eff_used)
        if cw > 0:
            k5 = "long_cache_write_5m_tokens" if is_long else "cache_write_5m_tokens"
            k1 = "long_cache_write_1h_tokens" if is_long else "cache_write_1h_tokens"
            r5 = r.get("cache_write_5m")
            r1 = r.get("cache_write_1h")
            cw_5m = min(max(0, to_int((ex or {}).get(k5))), cw) if r5 is not None else 0
            cw_1h = min(max(0, to_int((ex or {}).get(k1))), cw - cw_5m) if r1 is not None else 0
            cw_rem = cw - cw_5m - cw_1h
            add(tier_name, eff_tier, "cache_write_5m", "cache_write_5m", cw_5m, float(r5 or 0.0), eff_used)
            add(tier_name, eff_tier, "cache_write_1h", "cache_write_1h", cw_1h, float(r1 or 0.0), eff_used)
            add(tier_name, eff_tier, "cache_write", "cache_write", cw_rem, float(r.get("cache_write") or 0.0), eff_used)
        add(tier_name, eff_tier, "output", "output", out_n, float(r.get("output") or 0.0), eff_used)

    for t, c in buckets.items():
        if t == "provisioned" and pricing.provisioned == "zero":
            continue
        base_tier = TRAFFIC_TO_TIER.get(t)
        long_tier = ("%s_long_context" % base_tier) if base_tier else "long_context"
        long_name = long_tier
        ex = dict(bucket_extra.get(t) or {})
        long_c = None
        if t in bucket_long and any(bucket_long[t].values()):
            long_c = _split_long_from_bucket(c, bucket_long[t])
            # Separate explicit long 5m/1h cache-write tokens from standard 5m/1h so they are never double-counted.
            for ttl_tag in ("5m", "1h"):
                lk = "long_cache_write_%s_tokens" % ttl_tag
                sk = "cache_write_%s_tokens" % ttl_tag
                lv = max(0, to_int(ex.get(lk)))
                if lv > 0 and ex.get(sk) is not None:
                    ex[sk] = max(0, to_int(ex.get(sk)) - lv)
        if ex:
            # Avoid charging cached prompt tokens as uncached modality tokens when promptTokensDetails includes cache.
            tot_in = to_int(c.get("input_tokens")) + (to_int(long_c.get("input_tokens")) if long_c else 0)
            tot_cached = min(to_int(c.get("cached_tokens")) + (to_int(long_c.get("cached_tokens")) if long_c else 0), tot_in)
            tot_cw = min(to_int(c.get("cache_write_tokens")) + (to_int(long_c.get("cache_write_tokens")) if long_c else 0),
                         tot_in - tot_cached)
            tot_avail_in = max(0, tot_in - tot_cached - tot_cw)
            tot_detail_in = sum(max(0, to_int(ex.get("%s_input_tokens" % m)))
                                for m in ("text", "image", "audio", "video", "document"))
            for direction in MODALITY_DIRECTIONS:
                n = max(0, to_int(ex.get("%s_tokens" % direction)))
                if n <= 0:
                    continue
                if direction.endswith("_input"):
                    cached_mod = to_int(ex.get("cached_%s_tokens" % direction))
                    if cached_mod > 0:
                        n = max(0, n - cached_mod)
                    elif tot_cached > 0 and tot_detail_in > tot_avail_in and tot_detail_in > 0:
                        n = int(round(n * tot_avail_in / tot_detail_in))
                targets = [(t, base_tier, c)]
                if long_c is not None and any(long_c.values()):
                    targets.append((long_name, long_tier, long_c))
                rem_n = n
                for tgt_name, tgt_tier, tgt_c in targets:
                    if rem_n <= 0:
                        break
                    unit = pricing.modality_rate(model, direction, tgt_tier)
                    if unit is None:
                        continue
                    if direction.endswith("_input"):
                        inp = to_int(tgt_c.get("input_tokens"))
                        avail = inp - min(to_int(tgt_c.get("cached_tokens")), inp) - min(
                            to_int(tgt_c.get("cache_write_tokens")), max(0, inp - to_int(tgt_c.get("cached_tokens"))))
                        take = min(rem_n, max(0, avail))
                        tgt_c["input_tokens"] = inp - take
                    else:
                        out_v = to_int(tgt_c.get("output_tokens"))
                        take = min(rem_n, max(0, out_v))
                        tgt_c["output_tokens"] = out_v - take
                    rem_n -= take
                    used = bool(tgt_tier and pricing.modality_rate(model, direction, tgt_tier) !=
                                pricing.modality_rate(model, direction))
                    add(tgt_name, tgt_tier, direction, direction, take, unit, used)
        if long_c is not None and any(long_c.values()):
            add_bucket(long_name, long_tier, long_c, pricing.rates(model, long_tier), ex, is_long=True)
        add_bucket(t, base_tier, c, pricing.rates(model, base_tier) if base_tier else base, ex, is_long=False)

    priced = bool(base["priced"]) or (reported and not any(
        b.get(k) for b in buckets.values() for k in ("input_tokens", "output_tokens")))
    if not priced and pricing._override(model) is None:  # pylint: disable=protected-access
        hit = pricing.entry(model)
        if hit and (hit.get("image_output") or hit.get("audio_output")) and not unpriced_output and not unpriced_input:
            priced = True
    return lines, priced, tokens


def model_cost(model: str | None, agg: dict, pricing: Pricing) -> tuple[float, bool, int]:
    """(cost, priced, tokens) for one model aggregate, honouring traffic tiers, long-context tiers and modality SKUs."""
    lines, priced, tokens = _cost_plan(model, agg, pricing)
    return sum(ln["cost"] for ln in lines), priced, tokens


def cost_lines(model: str | None, agg: dict, pricing: Pricing | None) -> list[dict]:
    """Per-SKU cost lines for one model aggregate (same plan as `model_cost`, so the lines add up to it)."""
    if pricing is None or not pricing.can_price_record(agg, model) or (model and mc.is_non_token_model(model)):
        return []
    lines, _, _ = _cost_plan(model, agg, pricing)
    return [dict(ln, unit_price_per_1m=round(ln["unit_price_per_1m"], 6), cost=round(ln["cost"], 9)) for ln in lines]


def estimate_cost(rec: dict, pricing: Pricing | None) -> tuple[float | None, bool]:
    """Returns (estimated_cost, partial) for a usage record with per-model token counts.

    - Uncached input tokens are priced at the input SKU; context-cache reads at the cached SKU; Claude cache writes at
      the cache-write SKU (falling back to input).
    - Output & thinking tokens (`max(total - prompt, candidates + thoughts)`) are priced at the output SKU.
    - Flex / Priority / Batch traffic uses the matching SKU tier; prompts above the long-context threshold use the
      long-context SKU tier; Provisioned Throughput traffic follows `pricing.provisioned_throughput_cost`.
    """
    if pricing is None or not pricing.can_price_record(rec):
        return None, False
    parts = list((rec.get("by_model") or {}).items()) or [(None, rec)]
    total = 0.0
    partial = False
    priced_tokens = 0
    used_tokens = 0
    for model, agg in parts:
        if model and mc.is_non_token_model(model):
            continue
        cost, priced, tokens = model_cost(model, agg, pricing)
        used_tokens += tokens
        if cost > 0 or priced:
            priced_tokens += tokens
        if not priced and tokens > 0:
            partial = True
        total += cost
    if used_tokens > 0 and priced_tokens == 0:
        return None, True
    return round(total, 6), partial


def unpriced_models(rec: dict | None, pricing: Pricing | None) -> list[str]:
    """Sorted list of token-bearing models in `rec` that could not be priced under `pricing`."""
    if not isinstance(rec, dict):
        return []
    parts = list((rec.get("by_model") or {}).items())
    if not parts:
        return []
    out: list[str] = []
    for model, agg in parts:
        if not model or mc.is_non_token_model(model):
            continue
        if pricing is None or not pricing.can_price_record(agg, model):
            if to_int((agg or {}).get("total_tokens")) > 0:
                out.append(str(model))
            continue
        _cost, priced, tokens = model_cost(model, agg, pricing)
        if not priced and tokens > 0:
            out.append(str(model))
    return sorted(set(out))


def priced_models(rec: dict | None, pricing: Pricing | None) -> list[str]:
    """Sorted list of token-bearing models in `rec` that had a valid price under `pricing`."""
    if not isinstance(rec, dict) or pricing is None:
        return []
    parts = list((rec.get("by_model") or {}).items())
    if not parts:
        return []
    out: list[str] = []
    for model, agg in parts:
        if not model or mc.is_non_token_model(model):
            continue
        if not pricing.can_price_record(agg, model):
            continue
        _cost, priced, tokens = model_cost(model, agg, pricing)
        if priced and tokens > 0:
            out.append(str(model))
    return sorted(set(out))


def cost_basis(model: str | None, agg: dict, pricing: Pricing | None) -> str:
    agg = agg or {}
    tokens = to_int(agg.get("total_tokens"))
    if agg.get("surface") == "gemini_enterprise" and tokens <= 0:
        return "license"
    inc_bucket = (agg.get("by_traffic") or {}).get(INCLUDED_QUOTA_TRAFFIC) or {}
    included = to_int(inc_bucket.get("total_tokens"))
    inc_metered = to_int((inc_bucket.get("extra") or {}).get(METERED_COST))
    top_metered = to_int((agg.get("extra") or {}).get(METERED_COST))
    if bool(pricing and pricing.exclude_included_quota):
        if (tokens > 0 and included >= tokens) or (tokens <= 0 and inc_metered > 0 and inc_metered >= top_metered):
            return "included_quota"
    if model and mc.is_non_token_model(model):
        return "not_token_priced"
    if pricing is None:
        return "unpriced"
    if pricing._override(model) is not None:  # pylint: disable=protected-access
        return "override"
    if not pricing.can_price_record(agg, model):
        return "unpriced" if tokens > 0 else "no_tokens"
    billed, extra = tokens, dict(agg.get("extra") or {})
    if pricing.exclude_included_quota:           # the waived part is not priced by either method
        billed = max(0, tokens - included)
        waived = ((agg.get("by_traffic") or {}).get(INCLUDED_QUOTA_TRAFFIC) or {}).get("extra") or {}
        extra = {k: to_int(v) - to_int(waived.get(k)) for k, v in extra.items()}
    if to_int(extra.get(METERED_COST)) > 0 and to_int(extra.get("metered_total_tokens")) >= billed \
            and pricing.reported_rate(model):
        return "server_reported"
    if pricing.entry(model):
        if tokens <= 0:
            return "no_tokens"
        _, priced, _ = _cost_plan(model, agg, pricing)
        if not priced:
            return "unpriced"
        ent = pricing.entry(model) or {}
        return "bundled_fallback" if ent.get("source") == "bundled_fallback" else "official_sku"
    if pricing.input_per_million or pricing.output_per_million:
        return "default_rate"
    return "unpriced" if to_int((agg or {}).get("total_tokens")) > 0 else "no_tokens"


_QB_COUNTER_KEYS = ("requests", "input_tokens", "output_tokens", "cached_tokens", "total_tokens")


def empty_quota_breakdown(*, exclude_included_quota: bool = False) -> dict:
    excl = bool(exclude_included_quota)
    return {
        "mode": "overage_only" if excl else "bill_all",
        "exclude_included_quota": excl,
        "included_quota": {
            "requests": 0, "input_tokens": 0, "output_tokens": 0,
            "cached_tokens": 0, "total_tokens": 0,
            "list_cost": 0.0, "billed_cost": 0.0, "waived_cost": 0.0,
        },
        "overage": {
            "requests": 0, "input_tokens": 0, "output_tokens": 0,
            "cached_tokens": 0, "total_tokens": 0,
            "list_cost": 0.0, "billed_cost": 0.0,
        },
    }


def _split_model_quota(agg: dict) -> tuple[dict | None, dict | None]:
    """Splits one model aggregate into (included_quota_agg, overage_agg) for visibility & billing breakdown."""
    agg = agg or {}
    if agg.get("surface") == "gemini_enterprise" and to_int(agg.get("total_tokens")) <= 0:
        return None, None
    traffic = agg.get("by_traffic") or {}
    inc_raw = traffic.get(INCLUDED_QUOTA_TRAFFIC)
    inc_agg = None
    if isinstance(inc_raw, dict):
        ir = max(0, to_int(inc_raw.get("requests")))
        ii = max(0, to_int(inc_raw.get("input_tokens")))
        io = max(0, to_int(inc_raw.get("output_tokens")))
        ic = max(0, to_int(inc_raw.get("cached_tokens")))
        icw = max(0, to_int(inc_raw.get("cache_write_tokens")))
        it = max(0, to_int(inc_raw.get("total_tokens")))
        if it == 0 and (ii or io):
            it = ii + io
        if ir or it or ii or io:
            inc_bucket = {"requests": ir, "input_tokens": ii, "output_tokens": io,
                          "cached_tokens": ic, "cache_write_tokens": icw, "total_tokens": it}
            for lk in ("long_requests", "long_input_tokens", "long_output_tokens",
                       "long_cached_tokens", "long_cache_write_tokens"):
                if inc_raw.get(lk):
                    inc_bucket[lk] = max(0, to_int(inc_raw.get(lk)))
            if isinstance(inc_raw.get("extra"), dict) and inc_raw.get("extra"):
                inc_bucket["extra"] = dict(inc_raw["extra"])
            inc_agg = dict(inc_bucket, by_traffic={INCLUDED_QUOTA_TRAFFIC: dict(inc_bucket)})

    other_traffic = {t: dict(v) for t, v in traffic.items() if t != INCLUDED_QUOTA_TRAFFIC and isinstance(v, dict)}
    bkeys = ("requests", "input_tokens", "output_tokens", "cached_tokens", "cache_write_tokens", "total_tokens")
    all_sum = {k: sum(max(0, to_int(v.get(k))) for v in traffic.values() if isinstance(v, dict)) for k in bkeys}
    rem = {k: max(0, to_int(agg.get(k)) - all_sum[k]) for k in bkeys}
    if inc_agg is not None and not other_traffic and rem["total_tokens"] == 0 and rem["input_tokens"] == 0 and rem["output_tokens"] == 0:
        rem["requests"] = 0
    ov_counts = {k: sum(max(0, to_int(v.get(k))) for v in other_traffic.values()) + rem[k] for k in bkeys}
    if ov_counts["total_tokens"] == 0 and (ov_counts["input_tokens"] or ov_counts["output_tokens"]):
        ov_counts["total_tokens"] = ov_counts["input_tokens"] + ov_counts["output_tokens"]
    ov_agg = None
    if any(ov_counts.values()):
        ov_agg = dict(ov_counts)
        if other_traffic:
            ov_agg["by_traffic"] = other_traffic
        for lk in ("long_requests", "long_input_tokens", "long_output_tokens",
                   "long_cached_tokens", "long_cache_write_tokens"):
            inc_lv = max(0, to_int((inc_raw or {}).get(lk))) if isinstance(inc_raw, dict) else 0
            ov_lv = max(0, to_int(agg.get(lk)) - inc_lv)
            if ov_lv:
                ov_agg[lk] = ov_lv
        if agg.get("extra"):
            ov_ex = dict(agg["extra"])
            if isinstance(inc_raw, dict) and isinstance(inc_raw.get("extra"), dict):
                for ek, ev in inc_raw["extra"].items():
                    if ek in ov_ex:
                        nv = max(0, to_int(ov_ex[ek]) - to_int(ev))
                        if nv:
                            ov_ex[ek] = nv
                        else:
                            ov_ex.pop(ek, None)
            if ov_ex:
                ov_agg["extra"] = ov_ex
    return inc_agg, ov_agg


def quota_breakdown(rec: dict | None, pricing: Pricing | None) -> dict:
    """Computes Regular Quota (`included_quota`) vs Overage (`overage`) usage & cost breakdown."""
    exclude = bool(pricing.exclude_included_quota) if pricing is not None else False
    if not rec:
        return empty_quota_breakdown(exclude_included_quota=exclude)
    bill_all_p = (Pricing(
        currency=pricing.currency, input_per_million=pricing.input_per_million,
        output_per_million=pricing.output_per_million, models=pricing.models,
        cached_models=pricing.cached_models, override_details=pricing.override_details,
        source=pricing.source, table=pricing.table, provisioned=pricing.provisioned,
        exclude_included_quota=False,
    ) if pricing is not None else None)

    inc_parts, ov_parts = {}, {}
    inc_c = {k: 0 for k in _QB_COUNTER_KEYS}
    ov_c = {k: 0 for k in _QB_COUNTER_KEYS}
    parts = list((rec.get("by_model") or {}).items())
    if not parts:
        parts = [(None, rec)]
    for model, agg in parts:
        inc_agg, ov_agg = _split_model_quota(agg)
        if inc_agg is not None:
            for k in _QB_COUNTER_KEYS:
                inc_c[k] += inc_agg[k]
            inc_parts[model] = inc_agg
        if ov_agg is not None:
            for k in _QB_COUNTER_KEYS:
                ov_c[k] += ov_agg[k]
            ov_parts[model] = ov_agg

    def reported(parts_: dict) -> bool:
        return any(to_int((a.get("extra") or {}).get(METERED_COST)) > 0 or any(
            to_int(((t or {}).get("extra") or {}).get(METERED_COST)) > 0 for t in (a.get("by_traffic") or {}).values())
            for a in parts_.values())

    if inc_c["total_tokens"] == 0 and not reported(inc_parts):
        inc_list = 0.0
    elif bill_all_p is not None and (bill_all_p.configured or reported(inc_parts)):
        inc_rec = {"by_model": inc_parts} if None not in inc_parts else inc_parts[None]
        inc_list, _ = estimate_cost(inc_rec, bill_all_p)
    else:
        inc_list = None

    if ov_c["total_tokens"] == 0 and not reported(ov_parts):
        ov_list = 0.0
    elif bill_all_p is not None and (bill_all_p.configured or reported(ov_parts)):
        ov_rec = {"by_model": ov_parts} if None not in ov_parts else ov_parts[None]
        ov_list, _ = estimate_cost(ov_rec, bill_all_p)
    else:
        ov_list = None

    if exclude:
        inc_billed = 0.0
        inc_waived = round(float(inc_list), 6) if inc_list is not None else 0.0
    else:
        inc_billed = inc_list
        inc_waived = 0.0

    return {
        "mode": "overage_only" if exclude else "bill_all",
        "exclude_included_quota": exclude,
        "included_quota": {
            **inc_c,
            "list_cost": inc_list,
            "billed_cost": inc_billed,
            "waived_cost": inc_waived,
        },
        "overage": {
            **ov_c,
            "list_cost": ov_list,
            "billed_cost": ov_list,
        },
    }


def merge_quota_breakdowns(items, *, exclude_included_quota: bool = False) -> dict:
    """Aggregates multiple `quota_breakdown` dicts into one summary breakdown."""
    out = empty_quota_breakdown(exclude_included_quota=exclude_included_quota)
    inc_list_vals, inc_billed_vals, ov_list_vals = [], [], []
    waived_sum = 0.0
    for qb in items or ():
        if not isinstance(qb, dict):
            continue
        inc = qb.get("included_quota") or {}
        ov = qb.get("overage") or {}
        inc_toks = to_int(inc.get("total_tokens"))
        ov_toks = to_int(ov.get("total_tokens"))
        for k in _QB_COUNTER_KEYS:
            out["included_quota"][k] += to_int(inc.get(k))
            out["overage"][k] += to_int(ov.get(k))
        if inc_toks > 0 or inc.get("list_cost"):
            if inc.get("list_cost") is not None:
                inc_list_vals.append(float(inc["list_cost"]))
            if inc.get("billed_cost") is not None:
                inc_billed_vals.append(float(inc["billed_cost"]))
        waived_sum += float(inc.get("waived_cost") or 0.0)
        if (ov_toks > 0 or ov.get("list_cost")) and ov.get("list_cost") is not None:
            ov_list_vals.append(float(ov["list_cost"]))
    if out["included_quota"]["total_tokens"] == 0 and not inc_list_vals:
        out["included_quota"]["list_cost"] = 0.0
        out["included_quota"]["billed_cost"] = 0.0
    else:
        out["included_quota"]["list_cost"] = round(sum(inc_list_vals), 6) if inc_list_vals else None
        out["included_quota"]["billed_cost"] = (
            0.0 if out["exclude_included_quota"]
            else (round(sum(inc_billed_vals), 6) if inc_billed_vals else None)
        )
    out["included_quota"]["waived_cost"] = round(waived_sum, 6)
    if out["overage"]["total_tokens"] == 0 and not ov_list_vals:
        out["overage"]["list_cost"] = 0.0
        out["overage"]["billed_cost"] = 0.0
    else:
        ov_sum = round(sum(ov_list_vals), 6) if ov_list_vals else None
        out["overage"]["list_cost"] = ov_sum
        out["overage"]["billed_cost"] = ov_sum
    return out


def source_summary(pricing: Pricing | None) -> dict:
    table = pricing.table if pricing else None
    excl = bool(pricing.exclude_included_quota) if pricing else False
    return {
        "method": "log_token_counts_x_official_sku_prices",
        "billing_export": "not_used",
        "source": pricing.source if pricing else None,
        "catalog_synced_at": table.synced_at if table else None,
        "official_sku_models": (table.counts or {}).get("catalog", 0) if table else 0,
        "bundled_fallback": bool(table and getattr(table, "fallback", False)),
        "fallback_models": (table.counts or {}).get("fallback", 0) if table else 0,
        "override_models": len(pricing.models) if pricing else 0,
        "provisioned_throughput": pricing.provisioned if pricing else None,
        "exclude_included_quota": excl,
        "included_quota_mode": "overage_only" if excl else "bill_all",
        "currency": pricing.currency if pricing else None,
    }


def split_cost(rec: dict, pricing: Pricing | None, prefixes=CREDIT_MODEL_PREFIXES):
    """Splits cost into (credit_eligible_cost, paid_other_cost, known, partial) without double-rounding."""
    if pricing is None or not pricing.can_price_record(rec):
        has_any = any(not (m and mc.is_non_token_model(m)) for m in (rec.get("by_model") or {}))
        return 0.0, 0.0, (not has_any), has_any
    elig_sum, other_sum = 0.0, 0.0
    any_known, any_used, partial = False, False, False
    for model, agg in (rec.get("by_model") or {}).items():
        if model and mc.is_non_token_model(model):
            continue
        cost, priced, tokens = model_cost(model, agg, pricing)
        if tokens > 0:
            any_used = True
        if cost > 0 or priced:
            any_known = True
        if not priced and tokens > 0:
            partial = True
        if credit_eligible(model, prefixes):
            elig_sum += cost
        else:
            other_sum += cost
    known = any_known if any_used else True
    return elig_sum, other_sum, known, partial


def _scale(entry: dict, rate: float) -> dict:
    out = {d: float(entry[d]) * rate for d in DIRECTIONS if to_float(entry.get(d)) is not None}
    tiers = {}
    for t, te in (entry.get("tiers") or {}).items():
        if isinstance(te, dict):
            st = {d: float(te[d]) * rate for d in DIRECTIONS if to_float(te.get(d)) is not None}
            if te.get("threshold_tokens"):
                st["threshold_tokens"] = int(te["threshold_tokens"])
            if st:
                tiers[t] = st
    if tiers:
        out["tiers"] = tiers
    if entry.get("skus"):
        out["skus"] = entry["skus"]
    return out


def synced_prices(ctx, currency: str):
    doc, _ = ctx.store.load("pricing")
    models = dict_field(doc, "models", doc_name="pricing")
    if not (doc.get("synced_at") and models):
        return None
    if currency == "USD":
        rate, as_of = 1.0, doc.get("synced_at")
    else:
        fx_doc = dict_field(doc, "fx", doc_name="pricing")
        rates_doc = dict_field(fx_doc, "rates", doc_name="pricing")
        raw_item = rates_doc.get(currency)
        item = raw_item if isinstance(raw_item, dict) else {}
        rate, as_of = to_float(item.get("rate")), item.get("as_of")
        if not rate:
            return None
    out = {}
    for key, item in models.items():
        if isinstance(item, dict):
            entry = _scale(item, rate)
            if entry:
                out[key] = entry
    return out, rate, as_of, doc.get("synced_at")


def build_price_table(ctx, currency: str | None = None) -> PriceTable:
    from . import pricing_sync
    p_cfg = ctx.config.get("pricing") or {}
    cap_currency = (currency or p_cfg.get("currency") or "USD").upper()
    catalog, usd_rate, effective, synced_at = {}, None, None, None
    synced = synced_prices(ctx, cap_currency)
    if synced is not None:
        catalog, usd_rate, effective, synced_at = synced
        ctx.add_source("pricing:cloud_billing_catalog(synced)")
    elif getattr(ctx.app, "gcp", None) is not None and type(ctx.app.gcp).__name__ == "Gcp":
        try:
            catalog, usd_rate, effective = pricing_sync.live_catalog_prices(ctx, cap_currency)
            ctx.add_source("api:cloudbilling.services.skus")
        except GcpError as err:
            ctx.warn_error("api:cloudbilling.services.skus", err, "Cloud Billing Catalog prices")
    prices = {k: dict(v, source="official_sku") for k, v in (catalog or {}).items()}
    using_fallback = False
    if not prices and cap_currency == "USD" and p_cfg.get("bundled_fallback", True) is not False:
        prices = {k: dict(v, source="bundled_fallback") for k, v in BUNDLED_FALLBACK_PRICES.items()}
        using_fallback = True
        ctx.add_source("pricing:bundled_fallback")
        if hasattr(ctx, "warn"):
            ctx.warn("pricing", "pricing_bundled_fallback",
                     "Cloud Billing Catalog prices have not synced yet; using bundled offline fallback rates "
                     "(as of %s) until POST /v1/internal/pricing/sync succeeds." % BUNDLED_FALLBACK_AS_OF)
    fx = ({"from": "USD", "to": cap_currency, "rate": round(usd_rate, 6), "as_of": effective}
          if (usd_rate and cap_currency != "USD") else None)
    table = PriceTable(
        currency=cap_currency, prices=prices, fx=fx, synced_at=synced_at,
        counts={"catalog": 0 if using_fallback else len(prices), "fallback": len(prices) if using_fallback else 0},
        fallback=using_fallback,
    )
    aliases = {}
    for item in p_cfg.get("model_aliases") or []:
        left, _, right = str(item).partition("=")
        if left and right:
            aliases[mc.normalize_model_id(left)] = mc.normalize_model_id(right)
    table.aliases = aliases
    # model_overrides are contract prices in the configured pricing currency (never FX-scale or copy into a different
    # currency's PriceTable where USD rates would be misread as KRW/JPY).
    cfg_currency = (p_cfg.get("currency") or "USD").upper()
    if cap_currency == cfg_currency:
        for item in p_cfg.get("model_overrides") or []:
            if not isinstance(item, dict) or not item.get("model"):
                continue
            mkey = mc.normalize_model_id(item["model"])
            entry = {d: float(item[d]) for d in DIRECTIONS if to_float(item.get(d)) is not None}
            if mkey and entry:
                table.prices[mkey] = dict(entry, source="override")
    return table


def _fx_factor(ctx, from_currency: str, to_currency: str, table: PriceTable | None = None) -> float | None:
    """Conversion multiplier `from_currency -> to_currency` using table.fx or synced `pricing` FX rates, or None."""
    src = (from_currency or "USD").upper()
    dst = (to_currency or "USD").upper()
    if src == dst:
        return 1.0

    def _usd_to(code: str) -> float | None:
        if code == "USD":
            return 1.0
        if table is not None and isinstance(table.fx, dict) and (table.fx.get("to") or "").upper() == code:
            r = to_float(table.fx.get("rate"))
            if r is not None and math.isfinite(r) and r > 0:
                return float(r)
        store = getattr(ctx, "store", None) if ctx is not None else None
        if store is not None:
            try:
                pdoc, _ = store.load("pricing")
            except Exception:  # pylint: disable=broad-except
                pdoc = {}
            fx_doc = dict_field(pdoc, "fx", doc_name="pricing")
            rates_doc = dict_field(fx_doc, "rates", doc_name="pricing")
            raw_item = rates_doc.get(code)
            r = to_float(raw_item.get("rate") if isinstance(raw_item, dict) else None)
            if r is not None and math.isfinite(r) and r > 0:
                return float(r)
        return None

    r_from = _usd_to(src)
    r_to = _usd_to(dst)
    if r_from and r_to:
        return r_to / r_from
    return None


def resolve_pricing(ctx, policy: dict | None = None) -> Pricing:
    p_cfg = ctx.config.get("pricing") or {}
    pol = policy or {}
    cfg_currency = (p_cfg.get("currency") or "USD").upper()
    currency = (pol.get("currency") or cfg_currency or "USD").upper()
    source = pol.get("pricing_source") or p_cfg.get("source") or "auto"
    table = None
    if source == "auto":
        try:
            table = ctx.memo("token_prices", currency, lambda c: build_price_table(c, currency), ttl=CACHE_SECONDS)
            if table is not None:
                currency = table.currency
        except GcpError:
            table = None

    cfg_overrides = list(p_cfg.get("model_overrides") or [])
    raw_def_in = float(p_cfg.get("input_price_per_million") or 0)
    raw_def_out = float(p_cfg.get("output_price_per_million") or 0)
    cfg_factor: float | None = 1.0
    if currency != cfg_currency:
        cfg_factor = _fx_factor(ctx, cfg_currency, currency, table)
        if cfg_factor is None:
            if cfg_overrides or raw_def_in > 0 or raw_def_out > 0:
                msg = ("FX rate unavailable for %s -> %s; static pricing.model_overrides and default per-million rates "
                       "in %s were skipped to prevent unscaled cross-currency pricing."
                       % (cfg_currency, currency, cfg_currency))
                LOG.warning(msg)
                if ctx is not None and hasattr(ctx, "warn"):
                    ctx.warn("pricing", "fx_rate_unavailable", msg)
            cfg_overrides = []

    models, cached_models, override_details = [], [], []
    seen_m, seen_c, seen_d = set(), set(), set()

    def _add_override(item, scale: float):
        if not isinstance(item, dict) or not item.get("model"):
            return
        m = str(item["model"]).strip().lower()
        if m not in seen_m:
            seen_m.add(m)
            models.append((m, float(item.get("input") or 0) * scale, float(item.get("output") or 0) * scale))
        if item.get("cached") not in (None, "") and m not in seen_c:
            seen_c.add(m)
            cached_models.append((m, float(item["cached"]) * scale))
        if m not in seen_d:
            extra_fields = tuple(sorted(
                (d, float(item[d]) * scale) for d in DIRECTIONS
                if d not in ("input", "output", "cached") and to_float(item.get(d)) is not None
            ))
            seen_d.add(m)
            if extra_fields:
                override_details.append((m, extra_fields))

    # Runtime policy.model_prices are already denominated in `currency`; static p_cfg overrides are in `cfg_currency`.
    for item in pol.get("model_prices") or []:
        _add_override(item, 1.0)
    if cfg_factor is not None:
        for item in cfg_overrides:
            _add_override(item, cfg_factor)

    models.sort(key=lambda x: (-len(x[0]), x[0]))
    cached_models.sort(key=lambda x: (-len(x[0]), x[0]))
    override_details.sort(key=lambda x: (-len(x[0]), x[0]))
    prov = str(p_cfg.get("provisioned_throughput_cost") or "on_demand").lower()
    caps_cfg = (ctx.config.get("caps") or {}) if ctx is not None else {}
    if "exclude_included_quota" in pol and pol["exclude_included_quota"] is not None:
        exclude_inc = bool(pol["exclude_included_quota"])
    else:
        exclude_inc = bool(caps_cfg.get("exclude_included_quota", False))
    def_in = raw_def_in * cfg_factor if cfg_factor is not None else 0.0
    def_out = raw_def_out * cfg_factor if cfg_factor is not None else 0.0
    return Pricing(
        currency=currency,
        input_per_million=def_in,
        output_per_million=def_out,
        models=tuple(models),
        cached_models=tuple(cached_models),
        override_details=tuple(override_details),
        source=source,
        table=table,
        provisioned=prov if prov in ("on_demand", "zero") else "on_demand",
        exclude_included_quota=exclude_inc,
    )
