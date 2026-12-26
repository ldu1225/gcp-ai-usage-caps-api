"""Monthly user x project chargeback report with exact integer-cent allocation (logs x official SKU prices).

- Usage: log token counts on every surface (Antigravity, Gemini Platform incl. audit-correlated attribution, Gemini
  Enterprise requests) - the Cloud Billing export is never read.
- Price: official Cloud Billing Catalog SKU prices (or contract overrides), see services/pricing.py.
- A user assigned to several projects gets one fact per (user, project); all user, project and grand totals are summed
  from the exact same integer-cent facts, guaranteeing zero rounding drift across rollups.
- Gemini Platform usage that could not be attributed to a person is reported per project under `unattributed` so project
  totals stay complete.
"""

from __future__ import annotations

import datetime as dt
import decimal
import math
import re

from .. import config, identity, timeutil
from ..httpkit import ApiError, paginate_list
from . import pricing as pricing_svc
from . import usage as usage_svc

MONTH_RE = re.compile(r"([0-9]{4})-([0-9]{2})")
_CENT = decimal.Decimal("1")
ZERO_DECIMAL_CURRENCIES = frozenset(("BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "UYI",
                                     "VND", "VUV", "XAF", "XOF", "XPF"))


def _is_zero_decimal(currency: str | None) -> bool:
    return str(currency or "USD").strip().upper() in ZERO_DECIMAL_CURRENCIES


def to_cents(value, currency: str = "USD") -> int | None:
    if value is None or isinstance(value, bool):
        return None
    scale = 1 if _is_zero_decimal(currency) else 100
    try:
        amount = decimal.Decimal(repr(float(value))) * scale
    except (TypeError, ValueError, decimal.InvalidOperation):
        return None
    if not amount.is_finite():
        return None
    return int(amount.quantize(_CENT, rounding=decimal.ROUND_HALF_UP))


def _to_cents_ceil(value, currency: str = "USD") -> int | None:
    if value is None or isinstance(value, bool):
        return None
    scale = 1 if _is_zero_decimal(currency) else 100
    try:
        amount = decimal.Decimal(repr(float(value))) * scale
    except (TypeError, ValueError, decimal.InvalidOperation):
        return None
    if not amount.is_finite():
        return None
    if amount <= 0:
        return 0
    # Strip sub-micro-minor float representation dust (e.g. 0.1 + 0.2) before ceiling.
    cleaned = amount.quantize(decimal.Decimal("0.0001"), rounding=decimal.ROUND_HALF_UP)
    if cleaned <= 0:
        return 1
    return int(cleaned.quantize(_CENT, rounding=decimal.ROUND_CEILING))


def money(cents: int | None, currency: str = "USD") -> float | None:
    if cents is None:
        return None
    if _is_zero_decimal(currency):
        return float(int(cents))
    return round(cents / 100.0, 2)


def allocate(total: int, weights: list, fallback=None) -> list[int]:
    """Splits integer `total` cents across `weights` using largest-remainder so parts sum to `total`."""
    count = len(weights)
    if count == 0:
        return []
    if not total:
        return [0] * count

    def clean(vals):
        out = []
        for v in vals:
            try:
                f = float(v)
            except (TypeError, ValueError):
                f = 0.0
            out.append(f if (f > 0 and math.isfinite(f)) else 0.0)
        return out

    w = clean(weights)
    if sum(w) <= 0 and fallback is not None:
        w = clean(fallback)
    whole = sum(w)
    if whole <= 0:
        return [total] + [0] * (count - 1)
    raw = [total * x / whole for x in w]
    parts = [int(math.floor(r)) for r in raw]
    order = sorted(range(count), key=lambda i: (-(raw[i] - parts[i]), i))
    for i in order[:total - sum(parts)]:
        parts[i] += 1
    return parts


def _allocate_capped(total: int, weights: list, caps: list[int]) -> list[int]:
    """Allocates integer `total` proportionally by `weights`, clamping each part `<= caps[i]` without cross-subsidy."""
    count = len(weights)
    if count == 0 or total <= 0:
        return [0] * count
    max_caps = [max(0, int(c)) for c in caps]
    parts = [0] * count
    rem = min(int(total), sum(max_caps))
    active = [i for i in range(count) if max_caps[i] > 0 and float(weights[i] or 0.0) > 0]
    while rem > 0 and active:
        w = [weights[i] for i in active]
        c_left = [max_caps[i] - parts[i] for i in active]
        share = allocate(rem, w)
        overflow = 0
        next_active = []
        for idx, sh, cap_l in zip(active, share, c_left):
            if sh >= cap_l:
                parts[idx] += cap_l
                overflow += sh - cap_l
            else:
                parts[idx] += sh
                next_active.append(idx)
        rem = overflow
        active = next_active
    return parts


def _antigravity_credit_basis(prec: dict, pricing, prefixes) -> tuple[float, bool]:
    """(credit-eligible Antigravity Gemini cost, included-quota waived at source) for one project record.

    The license credit (Gemini Enterprise Standard USD 10 / Plus USD 15 per user and month) covers Gemini models used in
    Antigravity only; Gemini Platform API calls and Gemini Enterprise requests never draw on it. When
    `exclude_included_quota` is True, Google applies the seat-included quota at the source (waived at 0 in
    `pricing.INCLUDED_QUOTA_TRAFFIC`), so no further credit is subtracted even if only overage rows fall in scope."""
    srec = (prec.get("by_surface") or {}).get("antigravity") or {}
    by_model = srec.get("by_model") or {}
    included_waived = bool(pricing and pricing.exclude_included_quota)
    if not by_model:
        return 0.0, included_waived
    gemini, _, _, _ = pricing_svc.split_cost({"by_model": by_model}, pricing, prefixes)
    return float(gemini or 0.0), included_waived


def _surface_breakdown(prec: dict, pricing, currency: str = "USD") -> dict[str, dict]:
    out: dict[str, dict] = {}
    for sname, srec in sorted((prec.get("by_surface") or {}).items()):
        scost, _ = pricing_svc.estimate_cost(srec, pricing)
        scents = to_cents(scost, currency) if (scost is not None and pricing and pricing.can_price_record(srec)) else None
        out[sname] = {
            "requests": int(srec.get("requests") or 0),
            "total_tokens": int(srec.get("total_tokens") or 0),
            "cost_cents": scents,
        }
    return out


def _public_surface_breakdown(raw: dict[str, dict], currency: str = "USD") -> dict[str, dict]:
    return {
        sname: {
            "requests": int(val.get("requests") or 0),
            "total_tokens": int(val.get("total_tokens") or 0),
            "cost": money(val.get("cost_cents"), currency),
        }
        for sname, val in sorted((raw or {}).items())
    }


def _usd_fx_rate(ctx, pricing, currency: str) -> float | None:
    cur = str(currency or "USD").upper()
    if cur == "USD":
        return 1.0
    tbl = getattr(pricing, "table", None)
    if tbl and isinstance(tbl.fx, dict):
        r = tbl.fx.get("rate")
        if isinstance(r, (int, float)) and r > 0:
            return float(r)
    try:
        from ..store import dict_field
        pdoc, _ = ctx.store.load("pricing")
        fx = dict_field(pdoc, "fx", doc_name="pricing")
        rates = dict_field(fx, "rates", doc_name="pricing")
        entry = rates.get(cur)
        r = entry.get("rate") if isinstance(entry, dict) else None
        if isinstance(r, (int, float)) and r > 0:
            return float(r)
    except Exception:  # pylint: disable=broad-except
        pass
    return None


def parse_month(raw: str | None, tz_name: str, now: dt.datetime | None = None) -> str:
    cur = (now or dt.datetime.now(dt.timezone.utc)).astimezone(timeutil.get_zone(tz_name)).strftime("%Y-%m")
    text = str(raw or "").strip()
    if not text:
        return cur
    m = MONTH_RE.fullmatch(text)
    if not m or not 1 <= int(m.group(2)) <= 12 or int(m.group(1)) < 2020:
        raise ApiError("bad_request", "Parameter 'month' must be in YYYY-MM format.")
    month = "%04d-%02d" % (int(m.group(1)), int(m.group(2)))
    if month > cur:
        raise ApiError("bad_request", "Parameter 'month' must not be in the future.")
    return month


def billing_users_report(ctx) -> dict:
    """GET /v1/billing/users?month=YYYY-MM&project=&surface=&limit=&cursor="""
    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    tz_name = policy.get("reset_timezone") or ctx.tz_name
    month = parse_month(ctx.params.get("month"), tz_name)
    start_utc, end_utc = timeutil.month_bounds(month, tz_name)
    now = dt.datetime.now(dt.timezone.utc)
    query_end = min(end_utc, now)
    complete = now >= end_utc

    project_f = ctx.selected_project
    if project_f != "all":
        _ = ctx.projects  # validates project is within managed workspace scope

    surface_raw = (ctx.params.get("surface") or "").strip().lower()
    surface = "" if surface_raw in ("", "all") else config.normalize_service(surface_raw)
    if surface and surface not in config.VALID_SERVICES:
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, %s." % ", ".join(config.VALID_SERVICES))

    pricing = pricing_svc.resolve_pricing(ctx, policy)
    cur = pricing.currency
    mode = (ctx.config.get("caps") or {}).get("chargeback_allocation_mode") or "credit_share"
    credit_per_user_usd = float((ctx.config.get("caps") or {}).get("credit_per_user_month") or 0.0)
    prefixes = tuple((ctx.config.get("caps") or {}).get("credit_model_prefixes") or pricing_svc.CREDIT_MODEL_PREFIXES)
    included_mode = bool(pricing and pricing.exclude_included_quota)

    credit_per_user = 0.0
    credit_fx_missing = False
    if mode != "list" and credit_per_user_usd > 0 and not included_mode:
        fx_rate = _usd_fx_rate(ctx, pricing, cur)
        if fx_rate:
            credit_per_user = credit_per_user_usd * fx_rate
        else:
            credit_fx_missing = True
            ctx.warn("chargeback", "credit_fx_unavailable",
                     "Monthly credit (%s USD) could not be converted to %s because no FX rate is available; "
                     "credit_applied is 0 for this report." % (credit_per_user_usd, cur))

    # Always collect full workspace usage when allocating a per-user monthly credit so `?project=` never
    # grants a second full credit on each project query.
    fresh = str(ctx.params.get("fresh") or "").strip().lower() in ("1", "true", "yes")
    usage_params = {} if (project_f != "all" and credit_per_user > 0) else (
        {"project": project_f} if project_f != "all" else {}
    )
    if fresh:
        usage_params["fresh"] = "true"
    usage = usage_svc.collect_usage(ctx.child(params=usage_params), start_utc, query_end,
                                    surface=surface or None, fresh=fresh)
    complete = bool(complete and usage.ok and not getattr(usage, "degraded", ()) and not getattr(usage, "truncated", False))

    facts: list[dict] = []
    partial_users: set[str] = set()
    scoped_recs: dict[str, dict] = {}
    for email, full_rec in sorted(usage.users.items()):
        if usage_svc.only_failed(full_rec):
            continue                                                   # nothing to charge, not a user of this period
        if project_f != "all":
            proj_rec = (full_rec.get("by_project") or {}).get(project_f)
            if not proj_rec:
                continue
            scoped_recs[email] = dict(proj_rec, by_project={project_f: proj_rec})
            _, _, scoped_known, scoped_partial = pricing_svc.split_cost(scoped_recs[email], pricing, prefixes)
            if scoped_partial:
                partial_users.add(email)
        else:
            scoped_recs[email] = full_rec
            scoped_known = None

        gemini_cost, other_cost, full_known, is_partial = pricing_svc.split_cost(full_rec, pricing, prefixes)
        if project_f == "all" and is_partial:
            partial_users.add(email)
        total_cost = gemini_cost + other_cost
        cost_cents = to_cents(total_cost, cur) if (full_known and pricing.can_price_record(full_rec)) else None

        by_proj = sorted((pid, prec) for pid, prec in (full_rec.get("by_project") or {}).items()
                         if not usage_svc.only_failed(prec))
        if not by_proj:
            by_proj = [("unknown", full_rec)]

        proj_total, proj_agy_gemini, proj_known = [], [], []
        for _proj, prec in by_proj:
            g, o, pk, _ = pricing_svc.split_cost(prec, pricing, prefixes)
            proj_known.append(pk)
            proj_total.append(g + o)
            agy_g, _ = _antigravity_credit_basis(prec, pricing, prefixes)
            proj_agy_gemini.append(agy_g)

        if cost_cents is not None:
            # Compute each project's gross cost first, then allocate credit clamped <= project gross (and <= eligible
            # Antigravity Gemini share) so no project ever receives cross-subsidized cost or negative chargeable.
            gross_parts = allocate(cost_cents, proj_total, fallback=[p["total_tokens"] for _, p in by_proj])
            if mode == "list" or included_mode or credit_per_user <= 0 or credit_fx_missing:
                c_parts = [0] * len(by_proj)
            else:
                # Allocate total eligible Antigravity Gemini credit across projects (using a ceiling per-project
                # guard to prevent cross-subsidy onto non-eligible spend) so sub-minor-unit rows like $0.004 x 100
                # do not starve the $0.40 total credit.
                per_proj_cap = [min(gross_parts[i], max(0, _to_cents_ceil(proj_agy_gemini[i], cur) or 0))
                                for i in range(len(by_proj))]
                total_elig_cents = min(cost_cents, max(0, to_cents(sum(proj_agy_gemini), cur) or 0), sum(per_proj_cap))
                elig_caps = _allocate_capped(total_elig_cents, proj_agy_gemini, per_proj_cap)
                credit_used = min(sum(proj_agy_gemini), credit_per_user)
                credit_cents = min(cost_cents, to_cents(credit_used, cur) or 0, sum(elig_caps))
                c_parts = _allocate_capped(credit_cents, proj_agy_gemini, elig_caps)
            ch_parts = [gross_parts[i] - c_parts[i] for i in range(len(by_proj))]
        else:
            gross_parts = [None] * len(by_proj)
            c_parts = [None] * len(by_proj)
            ch_parts = [None] * len(by_proj)

        for idx, (proj, prec) in enumerate(by_proj):
            if project_f != "all" and proj != project_f:
                continue
            gc, cc, ch = gross_parts[idx], c_parts[idx], ch_parts[idx]
            if not proj_known[idx] and int(prec.get("total_tokens") or 0) > 0:
                gc = cc = ch = None
            elif project_f != "all" and scoped_known is False:
                gc = cc = ch = None
            facts.append({
                "email": email,
                "project": proj,
                "requests": prec["requests"],
                "input_tokens": prec["input_tokens"],
                "output_tokens": prec["output_tokens"],
                "cached_tokens": prec["cached_tokens"],
                "total_tokens": prec["total_tokens"],
                "cost_cents": gc,
                "credit_cents": cc,
                "chargeable_cents": ch,
                "by_surface": _surface_breakdown(prec, pricing, cur),
            })

    # Rollup users and projects from the exact same integer-cent facts.
    users_acc: dict[str, dict] = {}
    projects_acc: dict[str, dict] = {}
    grand = {"requests": 0, "total_tokens": 0, "cost_cents": 0, "credit_cents": 0, "chargeable_cents": 0,
             "known_any": False}
    unknown_users: set[str] = set()

    for f in facts:
        for acc_map, key in ((users_acc, f["email"]), (projects_acc, f["project"])):
            a = acc_map.setdefault(key, {
                "requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0,
                "total_tokens": 0, "cost_cents": 0, "credit_cents": 0, "chargeable_cents": 0,
                "by_project": [], "by_surface": {}, "users": set(),
                "partial_users": set(), "unknown_users": set(), "known_any": False,
            })
            a["requests"] += f["requests"]
            a["input_tokens"] += f["input_tokens"]
            a["output_tokens"] += f["output_tokens"]
            a["cached_tokens"] += f["cached_tokens"]
            a["total_tokens"] += f["total_tokens"]
            if f["cost_cents"] is not None:
                a["cost_cents"] += f["cost_cents"]
                a["credit_cents"] += f["credit_cents"]
                a["chargeable_cents"] += f["chargeable_cents"]
                a["known_any"] = True
            else:
                a["unknown_users"].add(f["email"])
            if f["email"] in partial_users:
                a["partial_users"].add(f["email"])
            if acc_map is users_acc:
                a["by_project"].append({
                    "project": f["project"],
                    "requests": f["requests"],
                    "total_tokens": f["total_tokens"],
                    "cost": money(f["cost_cents"], cur),
                    "credit": money(f["credit_cents"], cur),
                    "chargeable": money(f["chargeable_cents"], cur),
                    "by_surface": _public_surface_breakdown(f["by_surface"], cur),
                })
            else:
                a["users"].add(f["email"])
                for sname, sval in (f.get("by_surface") or {}).items():
                    sdst = a["by_surface"].setdefault(sname, {"requests": 0, "total_tokens": 0, "cost_cents": 0,
                                                              "known_any": False, "unknown": False})
                    sdst["requests"] += sval["requests"]
                    sdst["total_tokens"] += sval["total_tokens"]
                    if sval["cost_cents"] is None:
                        sdst["unknown"] = True
                    else:
                        sdst["cost_cents"] += sval["cost_cents"]
                        sdst["known_any"] = True
        grand["requests"] += f["requests"]
        grand["total_tokens"] += f["total_tokens"]
        if f["cost_cents"] is not None:
            grand["cost_cents"] += f["cost_cents"]
            grand["credit_cents"] += f["credit_cents"]
            grand["chargeable_cents"] += f["chargeable_cents"]
            grand["known_any"] = True
        else:
            unknown_users.add(f["email"])

    # Invariant check: user and project rollups must agree with grand total to the minor unit.
    for field in ("cost_cents", "credit_cents", "chargeable_cents"):
        if (sum(u[field] for u in users_acc.values()) != grand[field] or
                sum(p[field] for p in projects_acc.values()) != grand[field]):
            raise ApiError("internal", "Chargeback rollup invariant failed for %s." % field)

    user_rows = []
    for email, a in users_acc.items():
        has_unk = email in unknown_users
        unk = has_unk and not a["known_any"]
        urec = scoped_recs.get(email) or {}
        user_rows.append({
            "by_model": usage_svc.model_rows(usage_svc._surface_model_split(urec), pricing),  # pylint: disable=protected-access
            "email": email,
            "uid": identity.uid_for(email),
            "requests": a["requests"],
            "input_tokens": a["input_tokens"],
            "output_tokens": a["output_tokens"],
            "cached_tokens": a["cached_tokens"],
            "total_tokens": a["total_tokens"],
            "cost": None if unk else money(a["cost_cents"], cur),
            "cost_partial": email in partial_users or has_unk,
            "credit_applied": None if unk else money(a["credit_cents"], cur),
            "chargeable": None if unk else money(a["chargeable_cents"], cur),
            "quota_breakdown": pricing_svc.quota_breakdown(urec, pricing),
            "projects": sorted(a["by_project"], key=lambda x: (-(x["chargeable"] or 0), x["project"])),
        })
    user_rows.sort(key=lambda r: (-(r["chargeable"] if r["chargeable"] is not None else -1.0), -r["total_tokens"], r["email"]))

    project_rows = []
    for proj, a in projects_acc.items():
        proj_unk = bool(a["unknown_users"]) and not a["known_any"]
        project_rows.append({
            "project": proj,
            "active_users": len(a["users"]),
            "requests": a["requests"],
            "total_tokens": a["total_tokens"],
            "cost": None if proj_unk else money(a["cost_cents"], cur),
            "cost_partial": bool(a["partial_users"] or a["unknown_users"]),
            "unknown_users": len(a["unknown_users"]),
            "credit_applied": None if proj_unk else money(a["credit_cents"], cur),
            "chargeable": None if proj_unk else money(a["chargeable_cents"], cur),
            "by_surface": {
                sname: {
                    "requests": sval["requests"],
                    "total_tokens": sval["total_tokens"],
                    "cost": None if (sval["unknown"] and not sval["known_any"]) else money(sval["cost_cents"], cur),
                    "cost_partial": bool(sval["unknown"]),
                }
                for sname, sval in sorted(a["by_surface"].items())
            },
        })
    project_rows.sort(key=lambda r: (-(r["chargeable"] if r["chargeable"] is not None else -1.0),
                                     -r["total_tokens"], r["project"]))

    unattributed = []
    for proj, prec in sorted(usage.unattributed.items()):
        if project_f != "all" and proj != project_f:
            continue
        cost, partial = pricing_svc.estimate_cost(prec, pricing)
        unattributed.append({"project": proj, "requests": int(prec.get("requests") or 0),
                             "total_tokens": int(prec.get("total_tokens") or 0),
                             "estimated_cost": money(to_cents(cost, cur), cur) if cost is not None else None,
                             "cost_partial": partial, "reasons": dict(prec.get("reasons") or {}),
                             "by_model": usage_svc.model_rows(prec.get("by_model"), pricing)})
    page = paginate_list(user_rows, ctx.params, default_limit=100, max_limit=500)
    page["unattributed"] = unattributed
    page["pricing_source"] = pricing_svc.source_summary(pricing)
    page["telemetry"] = usage_svc.usage_meta(usage)
    page["month"] = month
    page["surface"] = surface or "all"
    page["currency"] = cur
    page["allocation_mode"] = mode
    page["complete"] = complete
    page["by_project"] = project_rows
    grand_unk = bool(unknown_users) and not grand["known_any"]
    page["totals"] = {
        "users": len(user_rows),
        "projects": len(project_rows),
        "requests": grand["requests"],
        "total_tokens": grand["total_tokens"],
        "cost": None if grand_unk else money(grand["cost_cents"], cur),
        "cost_partial": bool(partial_users or unknown_users),
        "unknown_users": len(unknown_users),
        "credit_applied": None if grand_unk else money(grand["credit_cents"], cur),
        "chargeable": None if grand_unk else money(grand["chargeable_cents"], cur),
        "quota_breakdown": pricing_svc.merge_quota_breakdowns(
            [r["quota_breakdown"] for r in user_rows],
            exclude_included_quota=bool(pricing.exclude_included_quota),
        ),
    }
    return page
