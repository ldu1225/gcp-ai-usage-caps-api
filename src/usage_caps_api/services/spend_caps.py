"""Project-level monthly AI Spend Caps — 100% billing-free by default (log tokens x official SKU prices + IAM Deny v2),
with optional Cloud Billing Budget API v1 hard-cap sync when explicitly enabled (`SPEND_CAPS_ENABLED=true` +
`BILLING_ACCOUNT_ID`).

Default mode (`log_iam_deny` — zero Cloud Billing permissions required):
- Measures each workspace project's month-to-date AI cost across ALL callers (attributed users, service accounts,
  and unattributed calls) from logs x public Cloud Billing Catalog SKU list prices in any ISO 4217 currency.
- Enforces breached `hard_cap` projects via a dedicated IAM Deny v2 policy (`gcp-ai-caps-project-cap`) on
  `projects/{project}` denying `principalSet://goog/public:all` while exempting control-plane SAs, protected admins,
  and optional per-project `exceptions`.
- Supports `POST /v1/caps/projects/{project_id}/lift` (sets `AWAITING_NEXT_PERIOD`, deletes `gcp-ai-caps-project-cap`),
  `DELETE /v1/caps/projects/{project_id}`, automatic next-month reset, G3 fail-closed telemetry guard, `notify_only`
  mode (e.g. no-org projects), and Enforcer Job 2-SA separation.

Optional Cloud Billing mode (`cloud_billing`, when `SPEND_CAPS_ENABLED=true` and `BILLING_ACCOUNT_ID` is set):
- Manages Cloud Billing spend cap budgets targeting Gemini Platform (`services/C7E2-9256-1C43`) with workspace
  allowlist, currency guard, 60-char display name check, ownership verification, and explicit lift.
"""

from __future__ import annotations

import copy
import datetime as dt
import decimal
import logging
import re
import secrets
import urllib.parse

from .. import auth, config, identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError, now_iso
from ..store import dict_field, list_field
from . import audit, chargeback, enforcers, pricing as pricing_svc, protection, sa_exposure, usage as usage_svc, webhooks

LOG = logging.getLogger("usage_caps_api.spend_caps")

PROJECT_CAPS_DOC = "project_caps"
BUDGETS_V1 = "https://billingbudgets.googleapis.com/v1"
BILLING_V1 = "https://cloudbilling.googleapis.com/v1"
CRM_V3 = "https://cloudresourcemanager.googleapis.com/v3"

DISPLAY_PREFIX = "GCP AI Cap: "
MAX_DISPLAY_NAME = 60
SERVICE_NAMES = ("Gemini Platform", "Agent Platform", "Gemini Enterprise Agent Platform", "Vertex AI")
SERVICE_ID = "C7E2-9256-1C43"
THRESHOLDS = (0.5, 0.8, 1.0)
CONFIGURED = "CONFIGURED"
ENFORCED = "ENFORCED"
AWAITING_NEXT_PERIOD = "AWAITING_NEXT_PERIOD"
STATES = ("STATE_UNSPECIFIED", CONFIGURED, ENFORCED, AWAITING_NEXT_PERIOD)
MAX_AMOUNT = 1e9
MAX_EXCEPTIONS = 100
LOOKUP_TTL = 24 * 3600
LIVE_CAPS_TTL = 60

SERVICE_RE = re.compile(r"services/[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}")
BUDGET_NAME_RE = re.compile(r"billingAccounts/([0-9A-Fa-f]{6}-[0-9A-Fa-f]{6}-[0-9A-Fa-f]{6})/budgets/[A-Za-z0-9_\-]{1,128}")
PROJECT_NAME_RE = re.compile(r"projects/([0-9]{1,30})")
CURRENCY_RE = re.compile(r"[A-Z]{3}")

NOT_OWNED = "Budget display name matches, but filter does not exclusively cover this project and Gemini Platform."


def enabled(cfg: dict) -> bool:
    return ((cfg or {}).get("caps") or {}).get("spend_caps_enabled") is True


def account_id(cfg: dict) -> str:
    raw = (((cfg or {}).get("workspace") or {}).get("billing") or {}).get("account_id") or ""
    val = raw.strip().upper() if isinstance(raw, str) else ""
    return val if config.ACCOUNT_RE.match(val) else ""


def billing_budget_mode(cfg: dict) -> bool:
    """True only when the customer explicitly opted into optional Cloud Billing Budgets sync."""
    return enabled(cfg) and bool(account_id(cfg))


def _gate(cfg: dict) -> str | None:
    if not enabled(cfg):
        return "Google Cloud Billing Spend Caps are disabled (set SPEND_CAPS_ENABLED=true)."
    if not account_id(cfg):
        return "Billing account ID (BILLING_ACCOUNT_ID) is required for project spend caps."
    return None


def display_name(project: str) -> str:
    return DISPLAY_PREFIX + project


# ISO 4217 currencies without minor units: Cloud Billing amounts are whole units.
ZERO_DECIMAL_CURRENCIES = frozenset(("BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "UYI",
                                     "VND", "VUV", "XAF", "XOF", "XPF"))


def _money(amount: float, currency: str) -> dict:
    if currency in ZERO_DECIMAL_CURRENCIES:
        return {"currencyCode": currency, "units": str(int(decimal.Decimal(str(amount)).to_integral_value(
            rounding=decimal.ROUND_HALF_UP))), "nanos": 0}
    cents = chargeback.to_cents(amount) or 0
    return {"currencyCode": currency, "units": str(cents // 100), "nanos": (cents % 100) * 10000000}


def _same_amount(a, b, currency: str) -> bool:
    return _money(float(a or 0), currency) == _money(float(b or 0), currency)


def _amount_of(budget: dict) -> tuple[float | None, str | None]:
    spec = (budget.get("amount") or {}).get("specifiedAmount") if isinstance(budget.get("amount"), dict) else None
    if not isinstance(spec, dict):
        return None, None
    code = spec.get("currencyCode")
    code = code if isinstance(code, str) and CURRENCY_RE.fullmatch(code) else None
    try:
        val = decimal.Decimal(int(spec.get("units") or 0)) + decimal.Decimal(int(spec.get("nanos") or 0)) / 10 ** 9
        return float(val), code
    except (TypeError, ValueError, decimal.InvalidOperation):
        return None, code


def _cached(ctx, key, compute):
    cache = getattr(ctx.app, "cache", None)
    if cache is not None:
        hit, val = cache.get(key)
        if hit:
            return val
    val = compute()
    if cache is not None and val is not None:
        cache.set(key, val, LOOKUP_TTL)
    return val


def service_name(ctx) -> str | None:
    def compute():
        items, _ = ctx.gcp.paginate("%s/services" % BILLING_V1, quota_project=ctx.quota_project,
                                    items_key="services", page_size=5000, max_pages=5)
        wanted = [n.casefold() for n in SERVICE_NAMES]
        best = None
        for svc in items or ():
            name = svc.get("name")
            if not isinstance(name, str) or not SERVICE_RE.fullmatch(name):
                continue
            label = " ".join(str(svc.get("displayName") or "").split()).casefold()
            if name == "services/" + SERVICE_ID:
                rank = -1
            elif label in wanted:
                rank = wanted.index(label)
            else:
                continue
            if best is None or rank < best[0]:
                best = (rank, name)
        return best[1] if best else None
    return _cached(ctx, ("spend_caps", "service"), compute)


def project_number(ctx, project: str) -> str | None:
    def compute():
        data = ctx.rest("GET", "%s/projects/%s" % (CRM_V3, urllib.parse.quote(project, safe=""))) or {}
        m = PROJECT_NAME_RE.fullmatch(str(data.get("name") or ""))
        return m.group(1) if m else None
    return _cached(ctx, ("spend_caps", "project_number", project), compute)


def account_currency(ctx, acct: str) -> str | None:
    def compute():
        data = ctx.rest("GET", "%s/billingAccounts/%s" % (BILLING_V1, acct)) or {}
        code = data.get("currencyCode")
        return code if isinstance(code, str) and CURRENCY_RE.fullmatch(code) else None
    return _cached(ctx, ("spend_caps", "currency", acct), compute)


def _own_name(name, acct: str) -> bool:
    m = BUDGET_NAME_RE.fullmatch(name) if isinstance(name, str) else None
    return bool(m and m.group(1).upper() == acct)


def _own_project(budget: dict) -> str | None:
    dn = budget.get("displayName")
    if not isinstance(dn, str) or not dn.startswith(DISPLAY_PREFIX):
        return None
    proj = dn[len(DISPLAY_PREFIX):]
    return proj if config.valid_project(proj) else None


def _live_caps_ttl(ctx) -> float:
    srv_ttl = (ctx.config.get("server") or {}).get("cache_ttl_seconds")
    if srv_ttl is not None and float(srv_ttl) <= 0:
        return 0.0
    return min(float(LIVE_CAPS_TTL), float(srv_ttl)) if srv_ttl is not None else float(LIVE_CAPS_TTL)


def _invalidate_live_caps(ctx) -> None:
    cache = getattr(ctx.app, "cache", None)
    if cache is not None:
        acct = account_id(ctx.config)
        if acct:
            cache.delete(("spend_caps", "live", acct))


# ---------------------------------------------------------------------------
# Billing-free Log-Token SKU Cost + IAM Deny v2 Project Caps (default engine)
# ---------------------------------------------------------------------------

def _current_period_window(ctx, policy: dict | None = None, now: dt.datetime | None = None) -> tuple[str, dict]:
    """Current monthly settlement period `(YYYY-MM, period_window)` in the policy timezone."""
    pol = policy or {}
    tz = str(pol.get("reset_timezone") or pol.get("timezone") or ctx.tz_name or "UTC")
    day = int(pol.get("reset_day") or pol.get("reset_day_of_month") or 1)
    at = str(pol.get("reset_time") or "00:00")
    win = timeutil.period_window("monthly", "calendar", now=now, tz=tz, day=day, at=at)
    period_key = win["start"].astimezone(timeutil.get_zone(tz)).strftime("%Y-%m")
    return period_key, win


def current_period(ctx, policy: dict | None = None, now: dt.datetime | None = None) -> tuple[str, dt.datetime, dt.datetime]:
    """Current monthly settlement period (YYYY-MM, start_utc, query_end_utc) in the policy timezone."""
    period_key, win = _current_period_window(ctx, policy=policy, now=now)
    return period_key, win["start"], win["end"]


def _validate_cap_services(raw) -> list[str]:
    if raw is None:
        return list(config.VALID_SERVICES)
    if not isinstance(raw, list):
        raise ApiError("bad_request", "Field 'services' must be a list of service names.")
    out = []
    for item in raw:
        s = config.normalize_service(item)
        if s not in config.VALID_SERVICES:
            raise ApiError("bad_request", "Invalid service '%s'. Valid services: %s."
                           % (s, ", ".join(config.VALID_SERVICES)))
        if s not in out:
            out.append(s)
    if not out:
        raise ApiError("bad_request", "Field 'services' must contain at least one service.")
    return out


def _validate_cap_exceptions(raw) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_EXCEPTIONS:
        raise ApiError("bad_request", "Field 'exceptions' must be a list of up to %d principals." % MAX_EXCEPTIONS)
    out = []
    for item in raw:
        uri = identity.principal_uri(item)
        if not uri:
            raise ApiError("bad_request", "Invalid principal '%s' in 'exceptions'." % str(item)[:100])
        if uri not in out:
            out.append(uri)
    return out


SERVICE_ACCOUNT_MODES = ("block", "exempt")


def decode_cap(rec):
    """Stored project cap as this version means it. A hard cap with exempt service accounts is stored as
    `action: notify` + `effective_action: hard_cap`: 1.8.x cannot express the exemption and would stop the service
    accounts, so it reads the cap as alert-only and releases it."""
    if isinstance(rec, dict) and rec.get("effective_action"):
        out = {k: v for k, v in rec.items() if k != "effective_action"}
        out["action"] = rec["effective_action"]
        return out
    return rec


def encode_cap(rec: dict) -> dict:
    if rec.get("action") == "hard_cap" and rec.get("service_accounts") == "exempt":
        return dict(rec, action="notify", effective_action="hard_cap")
    return rec


def _decoded(stored) -> dict:
    if not isinstance(stored, dict):
        return {}
    return {pid: decode_cap(item) for pid, item in stored.items() if isinstance(item, dict)}


def active_enforced_project_ids(ctx, *, policy: dict | None = None, now: dt.datetime | None = None,
                                pdoc: dict | None = None) -> list[str]:
    """Managed project IDs with an actively enforced `log_iam_deny` project hard cap (`gcp-ai-caps-project-cap`)."""
    if billing_budget_mode(ctx.config):
        return []
    from . import caps as caps_svc
    pol = policy if policy is not None else caps_svc.effective_policy(ctx)
    if (pol.get("enforcement_backend") or "iam_deny") == "notify_only":
        return []
    if pdoc is None:
        pdoc, _ = ctx.store.load(PROJECT_CAPS_DOC, fresh=True)
    stored = _decoded(dict_field(pdoc, "projects", doc_name=PROJECT_CAPS_DOC))
    active_deny = {
        p for p in list_field(pdoc, "active_deny_projects", doc_name=PROJECT_CAPS_DOC)
        if isinstance(p, str)
    }
    period, _, _ = current_period(ctx, pol, now=now)
    managed = set(ctx.all_projects or ())
    out: set[str] = set()
    for pid in managed:
        cfg_item = stored.get(pid)
        if pid in active_deny:
            if not isinstance(cfg_item, dict) or cfg_item.get("lifted_period") != period:
                out.add(pid)
            continue
        if (isinstance(cfg_item, dict)
                and (cfg_item.get("action") or "hard_cap") == "hard_cap"
                and cfg_item.get("lifted_period") != period
                and cfg_item.get("enforced_period") == period
                and cfg_item.get("pending_action") != "release"):
            out.add(pid)
    return sorted(out)


def _cached_project_number(ctx, project: str, cfg_item: dict | None = None, *, allow_rpc: bool = True) -> str | None:
    """Resolves project number from stored cap metadata or cache first, optionally avoiding cold CRM v3 RPCs."""
    raw = cfg_item.get("project_number") if isinstance(cfg_item, dict) else None
    if isinstance(raw, str) and raw.isdigit():
        return raw
    cache = getattr(ctx.app, "cache", None)
    if cache is not None:
        hit, val = cache.get(("spend_caps", "project_number", project))
        if hit:
            return val if isinstance(val, str) and val.isdigit() else None
    if not allow_rpc:
        return None
    return _project_number_or_none(ctx, project)


def active_project_cap_blocks_for_user(ctx, email: str, projects, *, policy: dict | None = None,
                                       now: dt.datetime | None = None, pdoc: dict | None = None,
                                       prot=None, allow_rpc: bool = True) -> dict[str, dict]:
    """Returns `{project_id: block_info}` for managed `projects` paused by an active `log_iam_deny` project hard cap
    from which `email` is NOT exempt (user-level `allow` rules do NOT exempt from Project Hard Caps)."""
    if not email or billing_budget_mode(ctx.config):
        return {}
    from . import caps as caps_svc
    pol = policy if policy is not None else caps_svc.effective_policy(ctx)
    if (pol.get("enforcement_backend") or "iam_deny") == "notify_only":
        return {}
    if pdoc is None:
        pdoc, _ = ctx.store.load(PROJECT_CAPS_DOC)
    stored = _decoded(dict_field(pdoc, "projects", doc_name=PROJECT_CAPS_DOC))
    active_deny = {
        p for p in list_field(pdoc, "active_deny_projects", doc_name=PROJECT_CAPS_DOC)
        if isinstance(p, str)
    }
    if not stored and not active_deny:
        return {}
    period, win = _current_period_window(ctx, pol, now=now)
    reset_utc = win.get("next_reset") or win.get("period_end")
    restore_at = (
        reset_utc.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if isinstance(reset_utc, dt.datetime) else None
    )
    managed = set(ctx.all_projects or ())
    candidates = [p for p in dict.fromkeys(projects or ()) if isinstance(p, str) and p in managed]
    if not candidates:
        return {}
    if prot is None:
        prot = protection.load_for_run(ctx)
    ckey = identity.cleanup_key(email) or email
    uri = identity.principal_uri(email)
    admin_keys = {
        identity.cleanup_key(raw)
        for raw in (*(pol.get("protected_admins") or ()), *(pol.get("breakglass_admins") or ()))
        if identity.cleanup_key(raw)
    }
    if ckey in identity.control_plane_accounts() or ckey in prot.registered or ckey in admin_keys:
        return {}
    is_sa = identity.is_service_account(email)
    prot_reason = prot.reason(email)

    out: dict[str, dict] = {}
    for pid in candidates:
        cfg_item = stored.get(pid)
        if not isinstance(cfg_item, dict):
            continue
        if (cfg_item.get("action") or "hard_cap") != "hard_cap":
            continue
        if cfg_item.get("lifted_period") == period:
            continue
        if pid not in active_deny and cfg_item.get("enforced_period") != period:
            continue
        if cfg_item.get("pending_action") == "release" and pid not in active_deny:
            continue
        if is_sa and exempts_service_accounts(cfg_item):
            continue
        if prot_reason == identity.REASON_GOOGLE_AGENT:
            # Org-level ServiceAgent set covers every org/cross-project Google service agent when ORG_ID is set;
            # without ORG_ID, project and hub ServiceAgent sets cover matching project numbers.
            if enforcers.configured_org_id(ctx.config):
                continue
            num = _cached_project_number(ctx, pid, cfg_item, allow_rpc=allow_rpc)
            if num and _matches_project_number_in_email(email, num):
                continue
            hub_proj = str(((ctx.config or {}).get("workspace") or {}).get("project_id") or "").strip().lower()
            if hub_proj and hub_proj != pid:
                hub_num = _cached_project_number(ctx, hub_proj, stored.get(hub_proj), allow_rpc=allow_rpc)
                if hub_num and _matches_project_number_in_email(email, hub_num):
                    continue
        exc_raw = cfg_item.get("exceptions") or ()
        exc_uris = {str(x) for x in exc_raw if isinstance(x, str)}
        exc_keys = {identity.cleanup_key(x) for x in exc_raw if identity.cleanup_key(x)}
        if (uri and uri in exc_uris) or ckey in exc_keys:
            continue
        amt, cur = _cap_amount_currency(cfg_item)
        out[pid] = {
            "project": pid,
            "source": "project_cap:" + pid,
            "services": sorted(_cap_services(cfg_item)),
            "period": period,
            "amount": amt,
            "currency": cur,
            "enforced_at": cfg_item.get("enforced_at"),
            "restore_at": restore_at,
        }
    return out


def exempts_service_accounts(cfg_item: dict | None) -> bool:
    return isinstance(cfg_item, dict) and cfg_item.get("service_accounts") == "exempt"


def _matches_project_number_in_email(email: str, number: str) -> bool:
    """Matches exact project number in the local part of a Google service-agent email (never '123' in '91234')."""
    if not email or not number:
        return False
    local = str(email).split("@", 1)[0]
    return bool(re.search(r"(?<![0-9])" + re.escape(number) + r"(?![0-9])", local))


def exempt_identities(ctx, policy: dict, project: str, cfg_item: dict | None, usage_res, prot, *,
                      _resolved_pricing: tuple | None = None) -> list[dict]:
    """Identities the project hard cap does not stop, with what they spent in the current period. Their spend counts
    towards the cap but is not limited by it, so it must be visible."""
    if not isinstance(cfg_item, dict):
        return []
    _amount, cur = _cap_amount_currency(cfg_item)
    reasons: dict[str, str] = {em: identity.REASON_CONTROL_PLANE for em in identity.control_plane_accounts()}
    reasons.update({em: identity.REASON_REGISTERED for em in prot.registered if em not in reasons})
    for raw in (policy.get("protected_admins") or ()):
        key = identity.cleanup_key(raw)
        if key:
            reasons.setdefault(key, "protected_admin")
    for raw in (policy.get("breakglass_admins") or ()):
        key = identity.cleanup_key(raw)
        if key:
            reasons.setdefault(key, "breakglass_admin")
    number = _project_number_or_none(ctx, project)
    for raw in cfg_item.get("exceptions") or ():
        key = identity.cleanup_key(raw)
        if key:
            reasons.setdefault(key, "exception")
    for em, rec in (usage_res.users or {}).items():
        if project not in (rec.get("by_project") or {}):
            continue
        reason = prot.reason(em)
        if reason:
            reasons[em] = reason
        elif exempts_service_accounts(cfg_item) and identity.is_service_account(em):
            reasons.setdefault(em, "service_accounts_exempt")
    out = []
    services = {project: _cap_services(cfg_item)}
    resolved = _resolved_pricing
    for em, reason in sorted(reasons.items()):
        rec = (usage_res.users or {}).get(em)
        spend: float | None = 0.0
        if rec:
            if resolved is None:
                resolved = _resolve_spend_pricing(ctx, policy, cur)
            one = usage_svc.UsageResult("one")
            one.users[em] = rec
            spend = _project_spend_in_currency(ctx, policy, {
                p: c for p, c in _project_counters(one, services).items() if p == project}, cur,
                _resolved=resolved).get(project, 0.0)
        out.append({"email": em, "principal_type": identity.principal_type(em), "reason": reason,
                    "current_spend": spend if (usage_res.ok and spend is not None) else None, "currency": cur})
    return out


def _project_number_or_none(ctx, project: str) -> str | None:
    try:
        num = project_number(ctx, project)
    except Exception:  # pylint: disable=broad-except
        return None
    return num if isinstance(num, str) and num.isdigit() else None


def _protected_exceptions(ctx, policy: dict, extra=(), *, project: str | None = None, prot=None,
                          live=(), exempt_accounts: bool = False, usage_res=None) -> frozenset[str]:
    """Principals exempt from `gcp-ai-caps-project-cap` (control-plane SAs, registered protected service accounts,
    protected admins, Google-managed project, hub, org, and observed cross-project Service Agents, explicit
    exceptions; plus every service account of the organization with `service_accounts: exempt`)."""
    hub = ctx.config.get("hub") or {}
    candidates = [
        hub.get("runtime_service_account"),
        auth.runtime_service_account(),
        hub.get("enforcer_service_account"),
        *(policy.get("protected_admins") or ()),
        *(policy.get("breakglass_admins") or ()),
        *(extra or ()),
    ]
    out = set()
    if prot is not None:
        candidates += list(prot.registered)
        candidates += list(getattr(prot, "pinned", ()))
    org_id = enforcers.configured_org_id(ctx.config)
    managed_projects = list(dict.fromkeys(getattr(ctx, "all_projects", None) or ()))
    # G2E-03 (v1.11.1 rollback compatibility): v1.11.1 accepts `projects/{num}/type/ServiceAgent` and individual
    # `serviceAccounts/{email}` exceptions, while treating `organizations/{org}/type/ServiceAgent` as foreign.
    # Therefore:
    # - When `exempt_accounts=True` (service_accounts='exempt', already gated by rollback-check) OR >25 workspace
    #   projects (where per-project ServiceAgent sets do not scale) OR explicit policy opt-in: include
    #   `organizations/{org}/type/ServiceAgent` (and rollback.py marks it unsafe before rollback).
    # - Otherwise (default `service_accounts='block'` on <=25 projects): exempt `projects/{num}/type/ServiceAgent`
    #   for the target project, hub project, and all managed workspace projects + observed cross-project/org Google
    #   service agents as individual principals, so v1.11.1 can still read, raise, lift, and delete the policy!
    use_org_agent_set = bool(
        org_id and (
            exempt_accounts
            or len(managed_projects) > enforcers.MAX_PROJECT_DENY_ATTACHMENTS
            or bool((policy or {}).get("org_service_agent_exception"))
        )
    )
    if use_org_agent_set:
        out.add(enforcers.organization_service_agents(org_id))
    org = org_id if exempt_accounts else ""
    if org:
        out.add(enforcers.organization_service_accounts(org))
    # Exempt observed cross-project / org-level Google-managed Service Agents (from usage_res.users when
    # SERVICE_ACCOUNT_SUBJECTS=true, AND from usage_res.google_agents when SERVICE_ACCOUNT_SUBJECTS=false).
    if usage_res is not None and not use_org_agent_set:
        for em, rec in (getattr(usage_res, "users", None) or {}).items():
            if identity.builtin_protection(em) == identity.REASON_GOOGLE_AGENT:
                if not project or project in ((rec or {}).get("by_project") or {}):
                    candidates.append(em)
        obs_agents = getattr(usage_res, "google_agents", None) or {}
        if isinstance(obs_agents, dict):
            for agent_em in (obs_agents.get(project) or () if project else
                             {a for s in obs_agents.values() for a in (s or ())}):
                if identity.builtin_protection(agent_em) == identity.REASON_GOOGLE_AGENT:
                    candidates.append(agent_em)
    for item in candidates:
        uri = identity.principal_uri(item)
        if uri:
            out.add(uri)
    if project:
        # Exempt Google-managed Service Agents so a public:all cap never breaks GCP managed features (e.g. BigQuery ML,
        # Gemini Platform pipelines). Safe fallback when project number cannot be resolved (offline tests / missing CRM).
        num = _project_number_or_none(ctx, project)
        if num:
            out.add("principalSet://cloudresourcemanager.googleapis.com/projects/%s/type/ServiceAgent" % num)
            if org:
                out.add(enforcers.project_agent_identities(org, num))
        else:
            # The number could not be read now: keep the sets that are in the policy instead of stopping their members.
            out |= {uri for uri in live or () if enforcers.is_project_set(uri)
                    and (org or not enforcers.is_account_set(uri))}
        # Exempt managed workspace projects' Google ServiceAgent sets (hub + peer workspace projects, up to 25) so
        # cross-project GCP managed pipelines work even when SERVICE_ACCOUNT_SUBJECTS=false or ORG_ID is unset,
        # while staying 100% readable/liftable by v1.11.1 after a rollback.
        if not use_org_agent_set:
            peer_projects: list[str] = []
            hub_proj = str(((ctx.config or {}).get("workspace") or {}).get("project_id") or "").strip().lower()
            if hub_proj and hub_proj != project:
                peer_projects.append(hub_proj)
            for mp in managed_projects:
                if mp != project and mp not in peer_projects:
                    peer_projects.append(mp)
            for peer in peer_projects[:enforcers.MAX_PROJECT_DENY_ATTACHMENTS]:
                peer_num = _project_number_or_none(ctx, peer)
                if peer_num:
                    out.add("principalSet://cloudresourcemanager.googleapis.com/projects/%s/type/ServiceAgent" % peer_num)
    return frozenset(out)


def _precise(value: float) -> float:
    """Money for API output: never rounds a tiny amount to 0.0 (live: a 0.00001 cap / spend showed as 0.0). Keeps 6
    decimals for normal amounts and at least 6 significant digits for sub-unit amounts."""
    value = float(value or 0.0)
    if value == 0.0:
        return 0.0
    if abs(value) >= 1.0:
        return round(value, 6)
    return float("%.6g" % value)


def _cap_amount_currency(cfg_item: dict | None) -> tuple[float | None, str]:
    if not isinstance(cfg_item, dict):
        return None, "USD"
    cur = str(cfg_item.get("currency") or "USD").strip().upper()
    if not CURRENCY_RE.fullmatch(cur):
        cur = "USD"
    amt = cfg_item.get("amount")
    if amt is None:
        amt = cfg_item.get("monthly_usd")
    try:
        return (float(amt) if amt is not None else None), cur
    except (TypeError, ValueError):
        return None, cur


def _cap_services(cfg_item: dict | None) -> frozenset[str]:
    """Surfaces a project cap meters and blocks (`services`; default every metered surface)."""
    raw = cfg_item.get("services") if isinstance(cfg_item, dict) else None
    svcs = [s for s in config.normalize_services(raw or ()) if s in config.VALID_SERVICES]
    return frozenset(svcs or config.VALID_SERVICES)


def _services_map(stored: dict) -> dict[str, frozenset[str]]:
    return {pid: _cap_services(item) for pid, item in (stored or {}).items() if isinstance(item, dict)}


def _project_counters(usage_res: usage_svc.UsageResult,
                      services: dict[str, frozenset[str]] | None = None) -> dict[str, dict]:
    """Combines attributed `users[*].by_project[pid]` and `unattributed[pid]` into per-project model counters.

    `services` ({project: surfaces}) scopes a project's spend to the surfaces its cap is configured for, so a cap with
    `services: ["gemini_platform"]` is never tripped by Antigravity or Gemini Enterprise usage (NEW-02). Projects not
    in the map count every surface."""
    by_proj: dict[str, dict] = {}

    def _merge_one(pid: str, src: dict) -> None:
        dst = by_proj.setdefault(pid, {"requests": 0, "total_tokens": 0, "by_model": {}})
        dst["requests"] += int(src.get("requests") or 0)
        dst["total_tokens"] += int(src.get("total_tokens") or 0)
        for model_key, mrec in (src.get("by_model") or {}).items():
            if not isinstance(mrec, dict):
                continue
            mdst = dst["by_model"].setdefault(model_key, {})
            for k, v in mrec.items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    mdst[k] = mdst.get(k, 0) + v
            for t, tr in (mrec.get("by_traffic") or {}).items():
                if not isinstance(tr, dict):
                    continue
                tdst = mdst.setdefault("by_traffic", {}).setdefault(t, {})
                for k, v in tr.items():
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        tdst[k] = tdst.get(k, 0) + v
                if isinstance(tr.get("extra"), dict) and tr.get("extra"):
                    tedst = tdst.setdefault("extra", {})
                    for k, v in tr["extra"].items():
                        if isinstance(v, (int, float)) and not isinstance(v, bool):
                            tedst[k] = tedst.get(k, 0) + v
            for k, v in (mrec.get("extra") or {}).items():
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    edst = mdst.setdefault("extra", {})
                    edst[k] = edst.get(k, 0) + v

    def _merge(pid: str, src: dict) -> None:
        if not pid or not isinstance(src, dict):
            return
        wanted = (services or {}).get(pid)
        if wanted is None or frozenset(wanted) >= frozenset(config.VALID_SERVICES):
            _merge_one(pid, src)
            return
        slices = src.get("by_surface")
        if not isinstance(slices, dict):
            # Pre-v1.4.4 cached aggregate without per-surface slices: count everything (fail-safe for caps).
            _merge_one(pid, src)
            return
        by_proj.setdefault(pid, {"requests": 0, "total_tokens": 0, "by_model": {}})
        for surf, srec in slices.items():
            if config.normalize_service(surf) in wanted and isinstance(srec, dict):
                _merge_one(pid, srec)

    for rec in (usage_res.users or {}).values():
        for pid, prec in (rec.get("by_project") or {}).items():
            _merge(pid, prec)
    for pid, unrec in (usage_res.unattributed or {}).items():
        _merge(pid, unrec)
    return by_proj


def _resolve_spend_pricing(ctx, policy: dict, currency: str) -> tuple:
    """Resolves `(pricing, factor, pol_cur, cur)` once per currency (hoisted out of per-project/identity loops).

    When FX conversion from `pol_cur` to `cur` is unavailable, returns `(None, None, pol_cur, cur)` so callers
    never coerce missing FX to 0.0 or apply raw USD overrides to another currency."""
    cur = (currency or "USD").upper()
    pol_cur = str(policy.get("currency") or (ctx.config.get("pricing") or {}).get("currency") or "USD").upper()
    if cur == pol_cur:
        return pricing_svc.resolve_pricing(ctx, policy), 1.0, pol_cur, cur

    def _usd_to(code: str) -> float | None:
        if code == "USD":
            return 1.0
        pdoc, _ = ctx.store.load("pricing")
        fx = dict_field(pdoc, "fx", doc_name="pricing")
        rates = dict_field(fx, "rates", doc_name="pricing")
        item = rates.get(code)
        item = item if isinstance(item, dict) else {}
        r_doc = item.get("rate")
        if isinstance(r_doc, (int, float)) and not isinstance(r_doc, bool) and r_doc > 0:
            return float(r_doc)
        tbl = pricing_svc.resolve_pricing(ctx, dict(policy, currency=code, pricing_source="auto")).table
        rate = ((tbl.fx or {}) if tbl else {}).get("rate")
        return float(rate) if isinstance(rate, (int, float)) and not isinstance(rate, bool) and rate > 0 else None

    r_from, r_to = _usd_to(pol_cur), _usd_to(cur)
    if r_from and r_to:
        return pricing_svc.resolve_pricing(ctx, policy), r_to / r_from, pol_cur, cur
    return None, None, pol_cur, cur


def _counter_is_empty(rec: dict | None) -> bool:
    if not isinstance(rec, dict):
        return True
    return (int(rec.get("total_tokens") or 0) == 0
            and int(rec.get("requests") or 0) == 0
            and not rec.get("by_model"))


def _project_spend_in_currency(ctx, policy: dict, counters: dict[str, dict], currency: str, *,
                               _resolved: tuple | None = None,
                               partial_out: set[str] | None = None) -> dict[str, float | None]:
    if not counters:
        return {}
    pricing, factor, pol_cur, cur = _resolved if _resolved is not None else _resolve_spend_pricing(ctx, policy, currency)
    if pricing is None or factor is None:
        # FX unavailable: never treat policy-currency overrides as raw target currency or coerce to 0.0.
        ctx.warn("pricing", "fx_rate_unavailable",
                 "Could not convert project spend from %s to %s because no FX rate is available; "
                 "contract overrides in %s were excluded." % (pol_cur, cur, pol_cur))
        return {pid: (0.0 if _counter_is_empty(rec) else None) for pid, rec in counters.items()}
    out: dict[str, float | None] = {}
    for pid, rec in counters.items():
        if _counter_is_empty(rec):
            out[pid] = 0.0
            continue
        est, is_partial = pricing_svc.estimate_cost(rec, pricing)
        if is_partial and partial_out is not None:
            partial_out.add(pid)
        if est is None:
            out[pid] = None
        else:
            out[pid] = _precise(float(est) * factor)
    return out


_SCOPED_BQ_SOURCE_RE = re.compile(r"^bigquery:([a-z0-9][a-z0-9.:\-]{1,99})\.[A-Za-z0-9_.*\-]+\Z")
_SCOPED_LOG_SOURCE_RE = re.compile(r"^logging:([a-z0-9][a-z0-9.:\-]{1,99})(?:[:/].*)?\Z")
_SCOPED_PROJ_SOURCE_RE = re.compile(r"^projects/([a-z0-9][a-z0-9.:\-]{1,99})(?:/.*)?\Z")


def _source_mentions_project(source: str, project: str) -> bool:
    if not source or not project:
        return False
    return bool(re.search(r"(?<![A-Za-z0-9_-])" + re.escape(project) + r"(?![A-Za-z0-9_-])", source))


def _explicit_other_project_source(text: str, project: str, central_audit_project: str) -> bool:
    """True ONLY when `text` unambiguously scopes to a single *different* project/dataset (not `project` and not
    `central_audit_project`). Any unscoped entry (e.g. `api:logging.entries`, surface names, `bigquery`, `logging`)
    returns False so callers fail closed."""
    for pat in (_SCOPED_BQ_SOURCE_RE, _SCOPED_LOG_SOURCE_RE, _SCOPED_PROJ_SOURCE_RE):
        m = pat.match(text)
        if m:
            src_proj = m.group(1).lower()
            if src_proj != project.lower() and (not central_audit_project or src_proj != central_audit_project.lower()):
                return True
            return False
    return False


def _telemetry_degraded_for(usage_res: usage_svc.UsageResult, project: str, *,
                            central_audit_project: str = "", enforced: bool = False) -> bool:
    if not usage_res.ok:
        return True
    if getattr(usage_res, "truncated", False):
        return True
    if enforced and int(getattr(usage_res, "records", 0) or 0) <= 0:
        return True
    degraded = getattr(usage_res, "degraded", ()) or ()
    for src in degraded:
        text = str(src or "").strip()
        if not text:
            return True
        if _source_mentions_project(text, project):
            return True
        if central_audit_project and _source_mentions_project(text, central_audit_project):
            return True
        if not _explicit_other_project_source(text, project, central_audit_project):
            return True
    return False


def _emit_project_cap_thresholds(ctx, *, pid: str, period: str, start_utc: dt.datetime,
                                 amount: float | None, currency: str, spend: float | None,
                                 action: str, services, policy: dict, lifted: bool = False,
                                 cost_basis: str | None = None, pricing_fallback: bool = False,
                                 cost_partial: bool = False) -> int:
    """Emits deduplicated `project_cap.threshold_reached` webhooks for warning thresholds (<100%) on BOTH
    `hard_cap` and `notify` project caps, and at >=100% for `action="notify"` project caps."""
    if lifted or amount is None or spend is None or getattr(ctx, "simulation", False):
        return 0
    if not webhooks.has_subscribers(ctx, ("project_cap.threshold_reached",)):
        return 0
    from . import caps as caps_svc
    thresholds = caps_svc.effective_webhook_thresholds(policy)
    if not thresholds:
        return 0
    pct = ((spend / amount) * 100.0) if amount > 0 else (100.0 if spend >= 0 else 0.0)
    if action == "hard_cap" and pct >= 100.0:
        return 0
    start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    amt_tag = "%.6g:%s" % (amount, currency)
    items: list[tuple[str, str, dict]] = []
    for thr in thresholds:
        if pct < thr:
            continue
        if thr >= 100 and action != "notify":
            continue
        dkey = "project_cap.threshold_reached|%s|%s|%s|%d|%s" % (pid, period, start_iso, int(thr), amt_tag)
        payload = {
            "project_id": pid,
            "mode": "log_iam_deny",
            "action": action,
            "enforcement_status": "notify_only" if (action == "notify" and pct >= 100.0) else "configured",
            "threshold_pct": int(thr),
            "utilization_pct": round(pct, 2),
            "amount": amount,
            "currency": currency,
            "current_spend": spend,
            "services": sorted(services),
            "period": period,
        }
        if cost_basis:
            payload["cost_basis"] = cost_basis
        if pricing_fallback:
            payload["pricing_fallback"] = True
        if cost_partial:
            payload["cost_partial"] = True
        items.append((dkey, "project_cap.threshold_reached", payload))
    if not items:
        return 0
    done = webhooks.dispatch_batch_once(ctx, items, active_period_starts={start_iso})
    return sum(1 for v in done.values() if v)


def _format_iam_deny_cap(pid: str, cfg_item: dict | None, *, period: str, spend_map: dict[str, dict[str, float | None]],
                         live_st: enforcers.ProjectCapPolicyState | None, backend: str,
                         partial_projects: set[str] | None = None,
                         cost_basis: str | None = None, pricing_fallback: bool = False) -> dict:
    amount, cur = _cap_amount_currency(cfg_item)
    cur_map = spend_map.get(cur) or {}
    spend = cur_map[pid] if pid in cur_map else 0.0
    usd_map = spend_map.get("USD") or {}
    spend_usd = usd_map[pid] if pid in usd_map else (spend if cur == "USD" else 0.0)
    util = (round((spend / amount) * 100.0, 2)
            if (spend is not None and amount is not None and amount > 0)
            else (100.0 if (amount == 0 and cfg_item) else None))
    live_enforced = bool(live_st and live_st.exists and not live_st.error and not live_st.foreign and live_st.services)
    lifted_period = cfg_item.get("lifted_period") if isinstance(cfg_item, dict) else None
    enforced_period = cfg_item.get("enforced_period") if isinstance(cfg_item, dict) else None
    pending_action = cfg_item.get("pending_action") if isinstance(cfg_item, dict) else None
    action = (cfg_item.get("action") or "hard_cap") if isinstance(cfg_item, dict) else None
    services = list(cfg_item.get("services") or config.VALID_SERVICES) if isinstance(cfg_item, dict) else []

    if cfg_item is None and not live_enforced:
        state = None
        enf_status = "none"
    elif action == "notify":
        state = CONFIGURED
        enf_status = "notify_only" if (spend is not None and amount is not None and spend >= amount) else "none"
    elif lifted_period == period:
        state = AWAITING_NEXT_PERIOD
        enf_status = "propagating" if live_enforced else "none"
    elif live_enforced:
        state = ENFORCED
        enf_status = "enforced"
    elif enforced_period == period or (spend is not None and amount is not None and spend >= amount):
        state = ENFORCED
        enf_status = "notify_only" if backend == "notify_only" else ("propagating" if pending_action == "enforce" else "none")
    else:
        state = CONFIGURED
        enf_status = "propagating" if pending_action == "release" and live_enforced else "none"

    return {
        "policy_id": enforcers.PROJECT_CAP_POLICY_ID,
        "period": period,
        "state": state,
        "enforcement_backend": backend,
        "enforcement_status": enf_status,
        "services": sorted(live_st.services) if live_enforced else services,
        "amount": amount,
        "currency": cur if cfg_item else "USD",
        "current_spend": spend,
        "current_spend_usd": spend_usd,
        "cost_partial": bool(partial_projects and pid in partial_projects),
        "cost_basis": cost_basis or "unavailable",
        "pricing_fallback": bool(pricing_fallback),
        "utilization_pct": util,
        "lifted_period": lifted_period if lifted_period == period else None,
        "enforced_at": cfg_item.get("enforced_at") if (isinstance(cfg_item, dict) and enforced_period == period) else None,
        "policy_exists": live_enforced,
        "policy_error": (live_st.error or ("foreign_policy" if live_st.foreign else None)) if live_st else None,
    }


def enforce_project_caps(ctx, *, dry_run: bool = False, trigger: str = "api", now: dt.datetime | None = None,
                         usage_res: usage_svc.UsageResult | None = None,
                         deny_client: enforcers.DenyPolicyClient | None = None,
                         use_job_if_configured: bool = False, projects_filter=None) -> dict:
    """Evaluates billing-free log-based project caps and enforces/releases `gcp-ai-caps-project-cap` via IAM Deny v2."""
    from . import caps as caps_svc
    dry_run = dry_run or bool(getattr(ctx, "simulation", False))
    policy = caps_svc.effective_policy(ctx)
    backend = policy.get("enforcement_backend") or "iam_deny"
    period, start_utc, end_utc = current_period(ctx, policy, now=now)
    ctx.store.clear_cache()
    doc, _ = ctx.store.load(PROJECT_CAPS_DOC)
    stored = _decoded(dict_field(doc, "projects", doc_name=PROJECT_CAPS_DOC))
    try:
        prot = protection.load(ctx, fresh=True)
    except protection.ProtectedListUnavailable:
        prot = None     # apply_project_cap reads it again before a write and refuses to write without it
    managed = set(ctx.all_projects or ())
    batch = enforcers.batch_setting(ctx)

    active_deny_list = [p for p in list_field(doc, "active_deny_projects", doc_name=PROJECT_CAPS_DOC)
                        if isinstance(p, str)]
    if projects_filter is not None:
        targets = [p for p in dict.fromkeys(projects_filter) if p in managed]
    else:
        targets = sorted(p for p in stored if p in managed)
        if active_deny_list:
            for p in active_deny_list:
                if p in managed and p not in targets:
                    targets.append(p)
            targets = sorted(targets)

    if not targets:
        return {"mode": "dry_run" if dry_run else "apply", "backend": backend, "period": period,
                "evaluated": 0, "applied": 0, "failed": 0, "result": "noop", "items": []}

    if usage_res is None:
        u_ctx = ctx.child(params={"project": targets[0]}) if (projects_filter is not None and len(targets) == 1) else ctx
        usage_res = usage_svc.collect_usage(u_ctx, start_utc, end_utc, fresh=True)
    counters = _project_counters(usage_res, _services_map(stored))
    currencies = {"USD"} | {_cap_amount_currency(stored.get(p))[1] for p in targets if stored.get(p)}
    partial_by_cur: dict[str, set[str]] = {}
    resolved_by_cur = {cur: _resolve_spend_pricing(ctx, policy, cur) for cur in sorted(currencies)}
    spend_map = {}
    for cur in sorted(currencies):
        pset: set[str] = set()
        spend_map[cur] = _project_spend_in_currency(
            ctx, policy, counters, cur, _resolved=resolved_by_cur[cur], partial_out=pset,
        )
        partial_by_cur[cur] = pset
    central_audit = str((ctx.ws or {}).get("audit_project") or "").strip().lower()

    live_states = (enforcers.read_project_cap_state(ctx, targets, client=deny_client, fresh=True)
                   if backend != "notify_only" else {})

    plans = []
    needs_iam_write = False
    for pid in targets:
        cfg_item = stored.get(pid)
        amount, cur = _cap_amount_currency(cfg_item)
        cur_map = spend_map.get(cur) or {}
        spend = cur_map[pid] if pid in cur_map else 0.0
        cost_partial = pid in (partial_by_cur.get(cur) or ())
        live_st = live_states.get(pid)
        live_exists = bool(live_st and live_st.exists and not live_st.error and not live_st.foreign)
        lifted = bool(cfg_item and cfg_item.get("lifted_period") == period)
        prior_enf_period = str((cfg_item or {}).get("enforced_period") or "").strip()
        prior_enf_at = (timeutil.parse_rfc3339(cfg_item.get("enforced_at"))
                        if isinstance(cfg_item, dict) and cfg_item.get("enforced_at") else None)
        prev_enforced = bool(prior_enf_period == period)
        # Month-end / period rollover: an active deny policy carried over from an earlier billing period must NOT
        # treat 0 records in the brand-new period as degraded telemetry (Catch-22 while public:all is still denied).
        period_rolled_over = bool(
            (prior_enf_period and prior_enf_period != period)
            or (not prior_enf_period and prior_enf_at is not None and prior_enf_at < start_utc)
        )
        action = (cfg_item.get("action") or "hard_cap") if cfg_item else None
        want_svcs = frozenset(cfg_item.get("services") or config.VALID_SERVICES) if cfg_item else frozenset()
        degraded = _telemetry_degraded_for(
            usage_res, pid, central_audit_project=central_audit,
            enforced=bool((prev_enforced or live_exists) and not period_rolled_over),
        )
        # G2E-02 partial-cost rule:
        # - Missing pricing/FX (`spend is None and not cost_partial`) -> data itself is unavailable -> degraded hold.
        # - Pricing available with unpriced model tokens (`cost_partial=True`) -> known spend is a lower bound;
        #   effective spend = max(known_spend, enforced_spend_same_period). Over current cap -> block/hold;
        #   under current cap (e.g. new period or raised cap) -> release cleanly and report cost_partial=True.
        if spend is None and not cost_partial:
            degraded = True
        if cost_partial:
            ctx.warn("pricing", "unpriced_models_in_project_spend",
                     "Project '%s' has usage on unpriced model(s); estimated spend is a lower bound." % pid)
        same_period_enforced = bool(prev_enforced and not period_rolled_over)
        p_res = resolved_by_cur.get(cur)
        p_pricing = p_res[0] if p_res else None
        p_basis, p_fallback = pricing_svc.pricing_basis(p_pricing)
        p_rec_counters = counters.get(pid) or {}
        p_priced_models = pricing_svc.priced_models(p_rec_counters, p_pricing) if p_pricing else []
        p_unpriced_models = pricing_svc.unpriced_models(p_rec_counters, p_pricing) if p_pricing else []
        prev_rec_info = None
        if same_period_enforced and isinstance(cfg_item, dict):
            raw_prev_sp = cfg_item.get("enforced_spend")
            prev_sp_val = (
                float(raw_prev_sp)
                if isinstance(raw_prev_sp, (int, float)) and not isinstance(raw_prev_sp, bool)
                else None
            )
            prev_pm = [str(m) for m in (cfg_item.get("enforced_priced_models") or ()) if m]
            if prev_sp_val is not None and prev_pm:
                prev_rec_info = {"cost": prev_sp_val, "priced_models": prev_pm}
        from . import limits as limits_svc
        eff_spend = limits_svc.effective_partial_cost(
            spend,
            cost_partial=cost_partial,
            recorded=prev_rec_info,
            current_unpriced_models=p_unpriced_models,
            same_period=same_period_enforced,
            is_rolling=False,
        )

        if cfg_item is None:
            desired_state, desired_svcs = None, frozenset()
        elif action == "notify":
            desired_state = CONFIGURED
            desired_svcs = frozenset()
        elif lifted:
            desired_state = AWAITING_NEXT_PERIOD
            desired_svcs = frozenset()
        elif amount is not None and eff_spend is not None and eff_spend >= amount:
            desired_state = ENFORCED
            desired_svcs = want_svcs
        elif (prev_enforced or live_exists) and degraded:
            # G3 fail-closed: hold existing project-cap enforcement while telemetry or pricing/FX is degraded.
            desired_state = ENFORCED
            desired_svcs = want_svcs or (live_st.services if live_st else frozenset(config.VALID_SERVICES))
        else:
            desired_state = CONFIGURED
            desired_svcs = frozenset()

        if desired_svcs and not enforcers.configured_org_id(ctx.config) and not identity.service_account_subjects():
            ctx.warn(
                "caps", "cross_project_google_agents_limited_without_org",
                "Project '%s' hard cap exempts managed workspace Google Service Agents, but out-of-workspace "
                "cross-project Google Service Agents cannot be discovered without ORG_ID or SERVICE_ACCOUNT_SUBJECTS=true; "
                "set ORG_ID or list them in 'exceptions'." % pid,
            )

        live_exc = live_st.exceptions if live_st else ()
        plan_error = None
        resolved_pnum = None
        if desired_svcs and backend != "notify_only":
            needs_project_num = not live_exists and not live_exc
            if exempts_service_accounts(cfg_item):
                has_sa_set = any(enforcers.is_service_agent_set(x) for x in live_exc)
                org_id = enforcers.configured_org_id(ctx.config)
                has_agent_set = (not org_id) or any(enforcers.is_agent_identity_set(x) for x in live_exc)
                if not has_sa_set or not has_agent_set:
                    needs_project_num = True
            resolved_pnum = _project_number_or_none(ctx, pid)
            if needs_project_num and resolved_pnum is None:
                # Never write `gcp-ai-caps-project-cap` (public:all) without Google ServiceAgent / Agent Engine sets.
                plan_error = "project_number_unavailable"
                LOG.warning("Refusing project-cap write for %s: project number could not be resolved", pid)

        exceptions = (_protected_exceptions(ctx, policy, (cfg_item or {}).get("exceptions") or (), project=pid,
                                            prot=prot, live=live_exc,
                                            exempt_accounts=exempts_service_accounts(cfg_item),
                                            usage_res=usage_res)
                      if (desired_svcs and not plan_error) else frozenset())

        if plan_error:
            iam_op = "none"
        elif desired_svcs:
            iam_op = "none" if (live_exists and live_st.services == desired_svcs and live_st.exceptions == exceptions
                                and not enforcers.batch_mismatch(live_st, batch)) else (
                "update" if live_exists else "create"
            )
        else:
            iam_op = "delete" if live_exists else "none"
        if iam_op != "none":
            needs_iam_write = True
        degraded_hold = bool(
            (prev_enforced or live_exists) and degraded and desired_state == ENFORCED
            and (amount is None or eff_spend is None or eff_spend < amount)
        )
        plans.append({
            "project": pid, "cfg": cfg_item, "amount": amount, "currency": cur, "spend": spend,
            "eff_spend": eff_spend, "priced_models": p_priced_models,
            "cost_partial": cost_partial, "cost_basis": p_basis, "pricing_fallback": p_fallback,
            "action": action, "lifted": lifted, "want_svcs": want_svcs,
            "state": desired_state, "services": desired_svcs, "exceptions": exceptions,
            "iam_op": iam_op, "live_st": live_st, "live": live_exists, "degraded": degraded,
            "error": plan_error, "project_number": resolved_pnum,
            "degraded_hold": degraded_hold,
        })

    if dry_run:
        items = [{"project": p["project"], "state": p["state"], "op": p["iam_op"],
                  "status": "failed" if p.get("error") else "dry_run",
                  "amount": p["amount"], "currency": p["currency"], "current_spend": p["spend"],
                  "services": sorted(p["services"]), "live": p["live"], "degraded": p["degraded"],
                  "live_services": sorted(p["live_st"].services) if p["live"] else [],
                  "removed_exceptions": sorted(set(p["live_st"].exceptions) - set(p["exceptions"]))
                  if p["live"] and p["services"] and not p.get("error") else [],
                  "service_accounts": (p["cfg"] or {}).get("service_accounts") or "block",
                  **({"error": p["error"]} if p.get("error") else {})} for p in plans]
        return {"mode": "dry_run", "backend": backend, "period": period, "evaluated": len(plans),
                "applied": 0, "failed": sum(1 for p in plans if p.get("error")), "result": "dry_run", "items": items}

    # Notify-only mode (e.g. project without an organization): record breaches and fire webhooks, never ADD IAM Deny.
    # A project-cap policy left from an earlier iam_deny period (tracked in `active_deny_projects`) is stale: notify_only
    # never enforces, so it would keep the whole project blocked while every status view says "notify only". It is
    # released (deleted) - lifting is always allowed.
    if backend == "notify_only":
        items = []
        now_str = now_iso()
        stale = [p["project"] for p in plans if p["project"] in set(active_deny_list)]
        released, release_failed = [], []
        if stale and use_job_if_configured and deny_client is None and (ctx.config.get("caps") or {}).get("enforcement_job"):
            try:
                caps_svc._trigger_enforcer_job(ctx)  # pylint: disable=protected-access
            except GcpError:
                pass
        elif stale:
            for start in range(0, len(stale), enforcers.APPLY_BATCH):
                chunk = stale[start:start + enforcers.APPLY_BATCH]
                outcomes = ctx.run({
                    pid: (lambda pr=pid: enforcers.apply_project_cap(ctx, pr, frozenset(), (), dry_run=False, client=deny_client))
                    for pid in chunk
                })
                for pid in chunk:
                    ok, val = outcomes.get(pid, (False, None))
                    res = val if (ok and isinstance(val, dict)) else {"status": "failed"}
                    (release_failed if res.get("status") == "failed" else released).append(pid)

        start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        notify_enf_ids: dict[str, str] = {}

        def save_notify(d):
            notify_enf_ids.clear()
            projs = dict(dict_field(d, "projects", doc_name=PROJECT_CAPS_DOC))
            if released:
                cur_active = {p for p in list_field(d, "active_deny_projects", doc_name=PROJECT_CAPS_DOC)
                              if isinstance(p, str)}
                d["active_deny_projects"] = sorted(cur_active - set(released))
            for p in plans:
                rec = projs.get(p["project"])
                if not isinstance(rec, dict):
                    continue
                if p["state"] == ENFORCED:
                    if p.get("degraded_hold"):
                        # Holding an earlier enforcement solely due to degraded telemetry/pricing: preserve prior
                        # enforced_period/id unchanged and never emit a false re-enforcement webhook.
                        rec = dict(rec)
                        rec.pop("pending_action", None)
                    else:
                        same_period = rec.get("enforced_period") == period
                        enf_id = (rec.get("enforced_id") if same_period else None) or secrets.token_hex(4)
                        enf_at = (rec.get("enforced_at") if same_period else None) or now_str
                        rec = dict(rec, enforced_period=period, enforced_at=enf_at, enforced_id=enf_id)
                        if p.get("eff_spend") is not None:
                            prev_sp = rec.get("enforced_spend") if same_period else None
                            cur_sp = float(p["eff_spend"])
                            rec["enforced_spend"] = (
                                max(float(prev_sp), cur_sp) if isinstance(prev_sp, (int, float)) else cur_sp
                            )
                        if p.get("priced_models"):
                            prev_pm = rec.get("enforced_priced_models") if same_period else ()
                            rec["enforced_priced_models"] = sorted(set(prev_pm or ()) | set(p["priced_models"]))
                        if p.get("amount") is not None:
                            rec["enforced_amount"] = float(p["amount"])
                        rec.pop("pending_action", None)
                        notify_enf_ids[p["project"]] = enf_id
                else:
                    rec = dict(rec)
                    rec.pop("enforced_period", None)
                    rec.pop("enforced_at", None)
                    rec.pop("enforced_id", None)
                    rec.pop("enforced_spend", None)
                    rec.pop("enforced_priced_models", None)
                    rec.pop("enforced_amount", None)
                    rec.pop("pending_action", None)
                projs[p["project"]] = rec
            d["projects"] = projs
            return d

        ctx.store.mutate(PROJECT_CAPS_DOC, save_notify)
        for p in plans:
            if p.get("cfg") is not None:
                _emit_project_cap_thresholds(
                    ctx, pid=p["project"], period=period, start_utc=start_utc,
                    amount=p["amount"], currency=p["currency"], spend=p["spend"],
                    action=p.get("action") or "hard_cap", services=p.get("want_svcs") or (),
                    policy=policy, lifted=bool(p.get("lifted")),
                    cost_basis=p.get("cost_basis"), pricing_fallback=bool(p.get("pricing_fallback")),
                    cost_partial=bool(p.get("cost_partial")),
                )
            if p["state"] == ENFORCED and not p.get("degraded_hold"):
                enf_id = notify_enf_ids.get(p["project"]) or "0"
                webhooks.notify_once(ctx, "project_cap|%s|%s|%s|%s" % (p["project"], period, start_iso, enf_id),
                                     "project_cap.enforced", {
                    "project_id": p["project"], "mode": "log_iam_deny", "enforcement_status": "notify_only",
                    "amount": p["amount"], "currency": p["currency"], "current_spend": p["spend"],
                    "services": sorted(p["services"]), "period": period,
                })
            items.append({"project": p["project"], "state": p["state"], "op": "none", "status": "notify_only",
                          "amount": p["amount"], "currency": p["currency"], "current_spend": p["spend"],
                          "services": sorted(p["services"]),
                          **({"released_stale_deny": True} if p["project"] in released else {}),
                          **({"release_error": True} if p["project"] in release_failed else {})})
        return {"mode": "apply", "backend": backend, "period": period, "evaluated": len(plans),
                "applied": len(released), "failed": len(release_failed), "result": "notify_only", "items": items}

    # Delegate IAM Deny writes to the privileged Cloud Run Enforcer Job when invoked from the API service.
    if needs_iam_write and use_job_if_configured and deny_client is None and (ctx.config.get("caps") or {}).get("enforcement_job"):
        now_str = now_iso()

        prev_snapshot: dict[str, dict | None] = {}
        added_active: set[str] = set()

        def mark_pending(d):
            prev_snapshot.clear()
            added_active.clear()
            prev_active_set = {p for p in list_field(d, "active_deny_projects", doc_name=PROJECT_CAPS_DOC)
                               if isinstance(p, str)}
            projs = dict(dict_field(d, "projects", doc_name=PROJECT_CAPS_DOC))
            active = set(prev_active_set)
            for p in plans:
                if p["iam_op"] not in ("create", "update", "delete"):
                    continue
                if p["iam_op"] in ("create", "update"):
                    if p["project"] not in prev_active_set:
                        added_active.add(p["project"])
                    active.add(p["project"])
                rec = projs.get(p["project"])
                if isinstance(rec, dict):
                    prev_snapshot[p["project"]] = {
                        "enforced_period": rec.get("enforced_period"),
                        "enforced_at": rec.get("enforced_at"),
                        "pending_action": rec.get("pending_action"),
                    }
                    rec = dict(rec)
                    if p["iam_op"] in ("create", "update"):
                        rec["enforced_period"] = period
                        rec["enforced_at"] = rec.get("enforced_at") or now_str
                        rec["pending_action"] = "enforce"
                    elif p["iam_op"] == "delete":
                        rec.pop("enforced_period", None)
                        rec["pending_action"] = "release"
                    projs[p["project"]] = rec
            d["projects"] = projs
            d["active_deny_projects"] = sorted(active)
            return d

        def rollback_pending(d):
            projs = dict(dict_field(d, "projects", doc_name=PROJECT_CAPS_DOC))
            for pid, snap in prev_snapshot.items():
                rec = projs.get(pid)
                if isinstance(rec, dict) and snap is not None:
                    rec = dict(rec)
                    for k in ("enforced_period", "enforced_at", "pending_action"):
                        if snap[k] is None:
                            rec.pop(k, None)
                        else:
                            rec[k] = snap[k]
                    projs[pid] = rec
            d["projects"] = projs
            cur_active = {p for p in list_field(d, "active_deny_projects", doc_name=PROJECT_CAPS_DOC)
                          if isinstance(p, str)}
            d["active_deny_projects"] = sorted(cur_active - added_active)
            return d

        ctx.store.mutate(PROJECT_CAPS_DOC, mark_pending)
        try:
            job_res = caps_svc._trigger_enforcer_job(ctx)
        except Exception:
            ctx.store.mutate(PROJECT_CAPS_DOC, rollback_pending)
            raise
        if not job_res:
            ctx.store.mutate(PROJECT_CAPS_DOC, rollback_pending)
        else:
            items = [{"project": p["project"], "state": p["state"], "op": p["iam_op"],
                      "status": "failed" if p.get("error") else ("job_started" if p["iam_op"] != "none" else "unchanged"),
                      "amount": p["amount"], "currency": p["currency"], "current_spend": p["spend"],
                      "services": sorted(p["services"]),
                      **({"error": p["error"]} if p.get("error") else {})} for p in plans]
            return {"mode": "apply", "backend": backend, "period": period, "evaluated": len(plans),
                    "applied": sum(1 for p in plans if p["iam_op"] != "none"),
                    "failed": sum(1 for p in plans if p.get("error")),
                    "result": "job_started", "job": job_res, "items": items}

    # Direct IAM Deny v2 apply (inside Enforcer Job or local/test inline execution)
    items = []
    applied_cnt = failed_cnt = 0
    now_str = now_iso()
    enforced_now, cleared_now = set(), set()
    apply_results: dict[str, dict] = {}
    writes = [p for p in plans if p["iam_op"] != "none"]
    for start in range(0, len(writes), enforcers.APPLY_BATCH):
        chunk = writes[start:start + enforcers.APPLY_BATCH]
        outcomes = ctx.run({
            p["project"]: (lambda pl=p: enforcers.apply_project_cap(
                ctx, pl["project"], pl["services"], pl["exceptions"], dry_run=False, client=deny_client
            ))
            for p in chunk
        })
        for p in chunk:
            ok, val = outcomes.get(p["project"], (False, None))
            apply_results[p["project"]] = (
                val if (ok and isinstance(val, dict))
                else {"project": p["project"], "attachment": enforcers.project_attachment(p["project"]),
                      "policy_id": enforcers.PROJECT_CAP_POLICY_ID, "services": sorted(p["services"]),
                      "exceptions": sorted(p["exceptions"]), "op": p["iam_op"], "status": "failed",
                      "error": getattr(val, "kind", "internal_error")}
            )
    enforced_ids: dict[str, str] = {}
    enforced_notify: list[tuple[dict, str]] = []
    for p in plans:
        pid = p["project"]
        if pid in apply_results:
            res = apply_results[pid]
        else:
            live_st = p.get("live_st")
            ap = enforcers.project_attachment(pid)
            err = p.get("error") or ((live_st.error or ("foreign_policy" if live_st.foreign else None)) if live_st else None)
            if err:
                status = "failed"
            else:
                status = "unchanged" if (live_st and live_st.exists) else "skipped"
            res = {"project": pid, "attachment": ap, "policy_id": enforcers.PROJECT_CAP_POLICY_ID,
                   "services": sorted(p["services"]), "exceptions": sorted(p["exceptions"]),
                   "op": "none", "status": status, "error": err}
        st = res.get("status")
        if st in ("applied", "pending"):
            applied_cnt += 1
        elif st == "failed":
            failed_cnt += 1
        if st != "failed":
            if p["services"]:
                enforced_now.add(pid)
            else:
                cleared_now.add(pid)
        if p["state"] == ENFORCED and not p.get("degraded_hold") and st in ("applied", "pending", "unchanged"):
            enforced_notify.append((p, st))
        items.append(dict(
            res, state=p["state"], amount=p["amount"], currency=p["currency"], current_spend=p["spend"],
            cost_partial=bool(p.get("cost_partial")), cost_basis=p.get("cost_basis") or "unavailable",
            pricing_fallback=bool(p.get("pricing_fallback")),
        ))

    pnum_by_pid = {p["project"]: p["project_number"] for p in plans if p.get("project_number")}
    degraded_hold_pids = {p["project"] for p in plans if p.get("degraded_hold")}
    eff_spend_by_pid = {p["project"]: p.get("eff_spend") for p in plans if p.get("eff_spend") is not None}
    priced_models_by_pid = {p["project"]: list(p.get("priced_models") or ()) for p in plans if p.get("priced_models")}
    amount_by_pid = {p["project"]: p.get("amount") for p in plans if p.get("amount") is not None}

    def persist(d):
        enforced_ids.clear()
        projs = dict(dict_field(d, "projects", doc_name=PROJECT_CAPS_DOC))
        active = {p for p in list_field(d, "active_deny_projects", doc_name=PROJECT_CAPS_DOC) if isinstance(p, str)}
        for pid in enforced_now:
            active.add(pid)
            if isinstance(projs.get(pid), dict):
                if pid in degraded_hold_pids:
                    # Degraded hold: keep original enforced_period/enforced_id intact so recovery rolls over cleanly
                    # and never emits a false re-enforcement webhook with $0 spend.
                    rec = dict(projs[pid])
                    if pnum_by_pid.get(pid):
                        rec["project_number"] = pnum_by_pid[pid]
                    rec.pop("pending_action", None)
                    projs[pid] = rec
                    continue
                same_period = projs[pid].get("enforced_period") == period
                enf_id = (projs[pid].get("enforced_id") if same_period else None) or secrets.token_hex(4)
                enf_at = (projs[pid].get("enforced_at") if same_period else None) or now_str
                rec = dict(projs[pid], enforced_period=period, enforced_at=enf_at, enforced_id=enf_id)
                if pid in eff_spend_by_pid:
                    prev_sp = rec.get("enforced_spend") if same_period else None
                    cur_sp = float(eff_spend_by_pid[pid])
                    rec["enforced_spend"] = max(float(prev_sp), cur_sp) if isinstance(prev_sp, (int, float)) else cur_sp
                if pid in priced_models_by_pid:
                    prev_pm = rec.get("enforced_priced_models") if same_period else ()
                    rec["enforced_priced_models"] = sorted(set(prev_pm or ()) | set(priced_models_by_pid[pid]))
                if pid in amount_by_pid:
                    rec["enforced_amount"] = float(amount_by_pid[pid])
                if pnum_by_pid.get(pid):
                    rec["project_number"] = pnum_by_pid[pid]
                rec.pop("pending_action", None)
                projs[pid] = rec
                enforced_ids[pid] = enf_id
        for pid in cleared_now:
            active.discard(pid)
            if isinstance(projs.get(pid), dict):
                rec = dict(projs[pid])
                rec.pop("enforced_period", None)
                rec.pop("enforced_at", None)
                rec.pop("enforced_id", None)
                rec.pop("enforced_spend", None)
                rec.pop("enforced_priced_models", None)
                rec.pop("enforced_amount", None)
                rec.pop("pending_action", None)
                projs[pid] = rec
        d["projects"] = projs
        d["active_deny_projects"] = sorted(active)
        return d

    ctx.store.mutate(PROJECT_CAPS_DOC, persist)
    start_iso = start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    for p in plans:
        if p.get("cfg") is not None:
            _emit_project_cap_thresholds(
                ctx, pid=p["project"], period=period, start_utc=start_utc,
                amount=p["amount"], currency=p["currency"], spend=p["spend"],
                action=p.get("action") or "hard_cap", services=p.get("want_svcs") or (),
                policy=policy, lifted=bool(p.get("lifted")),
                cost_basis=p.get("cost_basis"), pricing_fallback=bool(p.get("pricing_fallback")),
                cost_partial=bool(p.get("cost_partial")),
            )
    for p, _st in enforced_notify:
        pid = p["project"]
        enf_id = enforced_ids.get(pid) or (p.get("cfg") or {}).get("enforced_id") or "0"
        enf_payload = {
            "project_id": pid, "mode": "log_iam_deny", "policy_id": enforcers.PROJECT_CAP_POLICY_ID,
            "enforcement_status": "enforced",
            "amount": p["amount"], "currency": p["currency"], "current_spend": p["spend"],
            "services": sorted(p["services"]), "period": period,
            "cost_basis": p.get("cost_basis") or "unavailable",
        }
        if p.get("pricing_fallback"):
            enf_payload["pricing_fallback"] = True
        if p.get("cost_partial"):
            enf_payload["cost_partial"] = True
        webhooks.notify_once(ctx, "project_cap|%s|%s|%s|%s" % (pid, period, start_iso, enf_id),
                             "project_cap.enforced", enf_payload)
    if failed_cnt:
        caps_svc._notify_enforcement_failed(  # pylint: disable=protected-access
            ctx, trigger=trigger, now=now or dt.datetime.now(dt.timezone.utc),
            apply_res={"items": items, "violations": []}, changes=items, scope="project_caps",
        )
    return {
        "mode": "apply", "backend": backend, "period": period, "evaluated": len(plans),
        "applied": applied_cnt, "failed": failed_cnt,
        "result": "failed" if failed_cnt else ("applied" if applied_cnt else "noop"),
        "items": items,
    }


# ---------------------------------------------------------------------------
# Optional Cloud Billing Budgets sync (only when SPEND_CAPS_ENABLED=true + BILLING_ACCOUNT_ID)
# ---------------------------------------------------------------------------

def read_live_caps(ctx, *, fresh: bool = False) -> dict:
    out: dict = {"ok": False, "error": None, "error_kind": None, "items": {}, "currency": None}
    reason = _gate(ctx.config)
    if reason:
        out["error"] = reason
        out["error_kind"] = "disabled" if not enabled(ctx.config) else "not_configured"
        return out
    acct = account_id(ctx.config)
    cache = getattr(ctx.app, "cache", None)
    ttl = _live_caps_ttl(ctx)
    ckey = ("spend_caps", "live", acct)
    if not fresh and cache is not None and ttl > 0:
        hit, cached = cache.get(ckey)
        if hit:
            return copy.deepcopy(cached)
    try:
        found, truncated = ctx.gcp.paginate(
            "%s/billingAccounts/%s/budgets" % (BUDGETS_V1, acct),
            quota_project=ctx.quota_project, items_key="budgets", page_size=100, max_pages=100,
        )
    except GcpError as err:
        out["error"] = "Could not read Cloud Billing budgets (%s)." % err.kind
        out["error_kind"] = err.kind
        if err.kind == "denied" and cache is not None and ttl > 0:
            cache.set(ckey, copy.deepcopy(out), ttl)
        return out
    if truncated:
        out["error"] = "Billing account exceeds maximum readable budget pages."
        out["error_kind"] = "truncated"
        return out
    items, currency = {}, None
    for b in found or ():
        if not isinstance(b, dict):
            continue
        amt, code = _amount_of(b)
        currency = currency or code
        proj = _own_project(b)
        if proj is None or not _own_name(b.get("name"), acct) or proj in items:
            continue
        cap = b.get("spendCap") if isinstance(b.get("spendCap"), dict) else {}
        flt = b.get("budgetFilter") if isinstance(b.get("budgetFilter"), dict) else {}
        items[proj] = {
            "budget": b["name"],
            "amount": amt,
            "currency": code,
            "input_state": cap.get("inputState") if cap.get("inputState") in STATES else None,
            "output_state": cap.get("outputState") if cap.get("outputState") in STATES else None,
            "etag": b.get("etag"),
            "filter_projects": list(flt.get("projects") or []),
            "filter_services": list(flt.get("services") or []),
            "has_spend_cap": isinstance(b.get("spendCap"), dict),
        }
    out.update(ok=True, error_kind=None, items=items, currency=currency)
    if cache is not None and ttl > 0:
        cache.set(ckey, copy.deepcopy(out), ttl)
    return out


def _billing_sync_view(ctx, live: dict) -> dict:
    if not billing_budget_mode(ctx.config):
        return {
            "status": "not_required",
            "mode": "log_iam_deny",
            "message": "Project caps run on log-token SKU cost + IAM Deny v2 (no Cloud Billing permissions required).",
            "billing_account": None,
            "required_role": None,
            "remediation": None,
        }
    acct = account_id(ctx.config) or None
    if live.get("ok"):
        return {
            "status": "ok",
            "mode": "cloud_billing",
            "message": None,
            "billing_account": acct,
            "required_role": None,
            "remediation": None,
        }
    if live.get("error_kind") == "denied":
        sa = ((ctx.config.get("hub") or {}).get("runtime_service_account") or "").strip() or "RUNTIME_SERVICE_ACCOUNT"
        return {
            "status": "permission_required",
            "mode": "cloud_billing",
            "message": live.get("error"),
            "billing_account": acct,
            "required_role": "roles/billing.costsManager",
            "remediation": (
                "Grant roles/billing.costsManager on billing account %s to serviceAccount:%s "
                "(requires Billing Account Admin), or set SPEND_CAPS_ENABLED=false to use billing-free "
                "log-token + IAM Deny v2 project caps." % (acct, sa)
            ),
        }
    return {
        "status": "error",
        "mode": "cloud_billing",
        "message": live.get("error"),
        "billing_account": acct,
        "required_role": None,
        "remediation": None,
    }


def _not_owned(ctx, project: str, cap: dict | None) -> str | None:
    if not isinstance(cap, dict) or cap.get("has_spend_cap") is not True:
        return NOT_OWNED
    num, svc = project_number(ctx, project), service_name(ctx)
    if not num or not svc or cap.get("filter_projects") != ["projects/%s" % num] or cap.get("filter_services") != [svc]:
        return NOT_OWNED
    return None


def create_body(project: str, number: str, service: str, amount: float, currency: str = "USD") -> dict:
    return {
        "displayName": display_name(project),
        "budgetFilter": {
            "projects": ["projects/%s" % number],
            "services": [service],
            "creditTypesTreatment": "EXCLUDE_ALL_CREDITS",
            "calendarPeriod": "MONTH",
        },
        "amount": {"specifiedAmount": _money(amount, currency)},
        "thresholdRules": [{"thresholdPercent": t, "spendBasis": "CURRENT_SPEND"} for t in THRESHOLDS],
        "notificationsRule": {"enableProjectLevelRecipients": True},
        "spendCap": {"inputState": CONFIGURED},
    }


def _mismatch(project: str, found: str | None, wanted: str, amount: float, op: str | None = None) -> dict:
    out = {"project": project, "status": "currency_mismatch",
           "message": ("The Cloud Billing account bills in %s; the cap was given in %s. Send the amount in the billing "
                       "currency, e.g. {\"amount\": %s, \"currency\": \"%s\"} (no FX conversion is applied)."
                       % (found or "unknown", wanted, amount, found or "XXX"))}
    if op:
        out["op"] = op
    return out


def _apply_one(ctx, project: str, amount: float, currency: str = "USD", *, dry_run: bool = False) -> dict:
    if project not in set(ctx.all_projects):
        return {"project": project, "status": "outside_workspace",
                "message": "Project is outside the configured workspace scope."}
    if len(display_name(project)) > MAX_DISPLAY_NAME:
        return {"project": project, "status": "name_too_long",
                "message": "Project ID exceeds 60-character Cloud Billing budget display name limit."}
    reason = _gate(ctx.config)
    if reason:
        return {"project": project, "status": "skipped", "message": reason}
    live = read_live_caps(ctx, fresh=True)
    if not live["ok"]:
        return {"project": project, "status": "failed", "message": live["error"]}
    existing = live["items"].get(project)
    cur = (existing.get("currency") if existing else None) or live.get("currency")
    if cur not in (None, currency):
        return _mismatch(project, cur, currency, amount)
    if existing is not None and existing.get("output_state") == ENFORCED:
        return {"project": project, "status": "enforced",
                "message": "Google is actively enforcing this cap. Call POST /v1/caps/projects/%s/lift first." % project,
                "budget": existing.get("budget")}
    if existing is not None and _same_amount(existing.get("amount"), amount, currency):
        return {"project": project, "status": "unchanged", "budget": existing.get("budget"),
                "message": "Cloud Billing spend cap already matches %s %s." % (currency, amount)}
    op = "create" if existing is None else "update"
    if dry_run:
        return {"project": project, "op": op, "status": "dry_run", "amount": amount,
                "budget": existing.get("budget") if existing else None}

    acct = account_id(ctx.config)
    try:
        if op == "create":
            acct_cur = cur or account_currency(ctx, acct)
            if acct_cur != currency:
                return _mismatch(project, acct_cur, currency, amount, op="create")
            svc = service_name(ctx)
            num = project_number(ctx, project)
            if not svc or not num:
                return {"project": project, "op": "create", "status": "failed",
                        "message": "Could not resolve Gemini Platform service ID or project number."}
            created = ctx.rest("POST", "%s/billingAccounts/%s/budgets" % (BUDGETS_V1, acct),
                               json_body=create_body(project, num, svc, amount, currency)) or {}
            _invalidate_live_caps(ctx)
            return {"project": project, "op": "create", "status": "created", "amount": amount,
                    "budget": created.get("name")}
        problem = _not_owned(ctx, project, existing)
        if problem:
            return {"project": project, "op": "update", "status": "not_owned", "message": problem}
        mask = ["amount.specifiedAmount"]
        body: dict = {"amount": {"specifiedAmount": _money(amount, currency)}}
        if existing.get("etag"):
            body["etag"] = existing["etag"]
        prev = existing.get("amount")
        if prev is not None and float(amount) > float(prev):
            mask.append("spendCap.inputState")
            body["spendCap"] = {"inputState": CONFIGURED}
        ctx.rest("PATCH", "%s/%s" % (BUDGETS_V1, existing["budget"]),
                 params={"updateMask": ",".join(mask)}, json_body=body)
        _invalidate_live_caps(ctx)
        return {"project": project, "op": "update", "status": "updated", "amount": amount,
                "budget": existing["budget"]}
    except GcpError as err:
        out = {"project": project, "op": op, "status": "failed",
               "message": "Cloud Billing Budget API error (%s)." % err.kind}
        if err.kind == "denied":
            sa = ((ctx.config.get("hub") or {}).get("runtime_service_account") or "").strip() or "RUNTIME_SERVICE_ACCOUNT"
            out["required_permissions"] = ["billing.budgets.create/update (roles/billing.costsManager on the billing "
                                           "account)", "billing.resourcebudgets.configureSpendCap on project %s" % project]
            out["remediation"] = ("Re-run the installer with --spend-caps --billing-account (it creates the project role "
                                  "gcpAiCapsSpendCapConfigurer), or grant serviceAccount:%s a role with "
                                  "billing.resourcebudgets.configureSpendCap on %s." % (sa, project))
        return out


# ---------------------------------------------------------------------------
# Public REST handlers: GET/PUT/DELETE /v1/caps/projects* & POST .../lift
# ---------------------------------------------------------------------------

def list_project_caps(ctx) -> dict:
    """GET /v1/caps/projects"""
    from . import caps as caps_svc
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    if fresh:
        ctx.store.clear_cache()
    doc, _ = ctx.store.load(PROJECT_CAPS_DOC)
    stored = _decoded(dict_field(doc, "projects", doc_name=PROJECT_CAPS_DOC))
    use_billing = billing_budget_mode(ctx.config)
    live = read_live_caps(ctx, fresh=fresh) if use_billing else {"ok": False, "error": None, "error_kind": None,
                                                                 "items": {}, "currency": None}
    policy = caps_svc.effective_policy(ctx)
    backend = policy.get("enforcement_backend") or "iam_deny"
    period, start_utc, end_utc = current_period(ctx, policy)
    projects = sorted(set(ctx.all_projects) | set(stored.keys()) | set((live.get("items") or {}).keys()))

    # Compute billing-free log-based spend + live `gcp-ai-caps-project-cap` state for workspace projects.
    ws_projects = [p for p in projects if p in set(ctx.all_projects)]
    usage_res = usage_svc.collect_usage(ctx, start_utc, end_utc, fresh=fresh)
    counters = _project_counters(usage_res, _services_map(stored))
    currencies = {"USD"} | {_cap_amount_currency(stored.get(p))[1] for p in ws_projects if stored.get(p)}
    resolved_by_cur = {cur: _resolve_spend_pricing(ctx, policy, cur) for cur in sorted(currencies)}
    partial_by_cur: dict[str, set[str]] = {}
    spend_map = {}
    for cur in sorted(currencies):
        pset: set[str] = set()
        spend_map[cur] = _project_spend_in_currency(ctx, policy, counters, cur,
                                                    _resolved=resolved_by_cur[cur], partial_out=pset)
        partial_by_cur[cur] = pset
    iam_targets = [p for p in ws_projects if p in stored or p in {
        x for x in list_field(doc, "active_deny_projects", doc_name=PROJECT_CAPS_DOC) if isinstance(x, str)}]
    live_iam = (enforcers.read_project_cap_state(ctx, iam_targets, fresh=fresh,
                                                   client=enforcers.DenyPolicyClient(ctx, read_only=True))
                if (iam_targets and backend != "notify_only") else {})

    rows = []
    prot = protection.load(ctx)
    for pid in projects:
        cfg_item = stored.get(pid)
        if isinstance(cfg_item, dict):
            cfg_item = dict(cfg_item, service_accounts=cfg_item.get("service_accounts") or "block")
        live_item = (live.get("items") or {}).get(pid)
        _, item_cur = _cap_amount_currency(cfg_item)
        item_resolved = resolved_by_cur.get(item_cur)
        item_basis, item_fallback = pricing_svc.pricing_basis(item_resolved[0] if item_resolved else None)
        iam_view = (_format_iam_deny_cap(pid, cfg_item, period=period, spend_map=spend_map,
                                         live_st=live_iam.get(pid), backend=backend,
                                         partial_projects=partial_by_cur.get(item_cur),
                                         cost_basis=item_basis, pricing_fallback=item_fallback)
                    if pid in set(ctx.all_projects) else None)
        rows.append({
            "project_id": pid,
            "in_workspace": pid in set(ctx.all_projects),
            "configured": cfg_item,
            "cost_basis": item_basis,
            "pricing_fallback": item_fallback,
            "exempt_identities": exempt_identities(ctx, policy, pid, cfg_item, usage_res, prot,
                                                   _resolved_pricing=item_resolved),
            # Successful Gemini Platform calls without a token count: not in `current_spend`.
            "unmetered_requests": usage_svc.unmetered_view(usage_res, project=pid) if pid in ws_projects else None,
            "iam_deny_cap": iam_view,
            "cloud_billing_spend_cap": {
                "budget": live_item["budget"],
                "amount": live_item["amount"],
                "currency": live_item["currency"],
                "state": live_item["output_state"],
            } if live_item else None,
        })
    default_res = resolved_by_cur.get("USD")
    top_basis, top_fallback = pricing_svc.pricing_basis(default_res[0] if default_res else None)
    return {
        "object": "list",
        "enforcement_mode": "cloud_billing" if use_billing else "log_iam_deny",
        "billing_required": use_billing,
        "spend_caps_enabled": enabled(ctx.config),
        "billing_account_configured": bool(account_id(ctx.config)),
        "billing_currency": live.get("currency") if use_billing else None,
        "sync_error": live.get("error") if use_billing else None,
        "billing_sync": _billing_sync_view(ctx, live),
        "period": period,
        "cost_basis": top_basis,
        "pricing_fallback": top_fallback,
        "data": rows,
        "total": len(rows),
    }


def _warn_service_accounts_stop(ctx, project: str) -> None:
    """Without service account subjects nobody is asked, so the answer says what a hard cap does to them."""
    ctx.warn("caps", "hard_cap_stops_service_accounts",
             "When this hard cap is reached, every service account that calls Gemini in project '%s' is stopped too, "
             "including the ones your applications and agents use. Which ones is unknown: this deployment does not track "
             "service accounts (SERVICE_ACCOUNT_SUBJECTS=false)." % project)


@sa_exposure.asks_first(always_check_project_caps=True)
def put_project_cap(ctx) -> dict:
    """PUT /v1/caps/projects/{project_id} {monthly_usd | amount+currency, action?, services?, exceptions?, apply?, dryRun?}

    Works 100% without Cloud Billing permissions by default (log-token SKU cost + IAM Deny v2 `gcp-ai-caps-project-cap`).
    When optional Cloud Billing Budgets sync is explicitly configured (`SPEND_CAPS_ENABLED=true` + `BILLING_ACCOUNT_ID`),
    applies the Cloud Billing Budget hard cap instead."""
    project = (ctx.path_params.get("project_id") or "").strip().lower()
    if not config.valid_project(project):
        raise ApiError("bad_request", "Path parameter 'project_id' must be a valid GCP project ID.")
    if project not in set(ctx.all_projects):
        # Never persist a cap the hub may not apply (safety guard: spend caps only for workspace projects).
        raise ApiError("unprocessable", "Project '%s' is outside the configured workspace scope; nothing was saved."
                       % project)
    body = ctx.body or {}
    raw_cur = body.get("currency")
    if raw_cur is None:
        currency, field_name = "USD", "monthly_usd"
        raw_amt = body.get("monthly_usd", body.get("amount"))
    else:
        # Case-insensitive ISO 4217 code, stored upper-case (documented in openapi.yaml: pattern ^[A-Za-z]{3}$).
        currency = str(raw_cur).strip().upper() if isinstance(raw_cur, str) else ""
        if not CURRENCY_RE.fullmatch(currency):
            raise ApiError("bad_request", "Field 'currency' must be an ISO 4217 code such as USD or KRW.")
        field_name = "amount"
        raw_amt = body.get("amount", body.get("monthly_usd") if currency == "USD" else None)
    if isinstance(raw_amt, bool) or not isinstance(raw_amt, (int, float)) or not (0 <= raw_amt <= MAX_AMOUNT):
        raise ApiError("bad_request", "Field '%s' must be a number between 0 and 1e9." % field_name)
    amount = float(raw_amt)
    action = str(body.get("action") or "hard_cap").strip().lower()
    if action not in ("hard_cap", "notify"):
        raise ApiError("bad_request", "Field 'action' must be 'hard_cap' or 'notify'.")
    has_services = "services" in body and body.get("services") is not None
    has_exceptions = "exceptions" in body and body.get("exceptions") is not None
    explicit_services = _validate_cap_services(body.get("services")) if has_services else None
    explicit_exceptions = _validate_cap_exceptions(body.get("exceptions")) if has_exceptions else None
    accounts_mode = body.get("service_accounts")
    if accounts_mode is not None and accounts_mode not in SERVICE_ACCOUNT_MODES:
        raise ApiError("bad_request", "Field 'service_accounts' must be 'block' or 'exempt'.")
    do_apply = body.get("apply", True)
    dry_run = body.get("dryRun", body.get("dry_run", False))
    reset_lift = bool(body.get("reset_lift", False))
    if not isinstance(do_apply, bool) or not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Fields 'apply' and 'dryRun' must be booleans.")

    def _resolve_preserved(prev: dict) -> tuple[list[str], list[str]]:
        if explicit_services is not None:
            svcs = explicit_services
        elif isinstance(prev.get("services"), list) and prev.get("services"):
            svcs = _validate_cap_services(prev.get("services"))
        else:
            svcs = list(config.VALID_SERVICES)
        if explicit_exceptions is not None:
            excs = explicit_exceptions
        elif isinstance(prev.get("exceptions"), list):
            excs = list(prev["exceptions"])
        else:
            excs = []
        return svcs, excs

    base_record = {
        "project_id": project,
        "monthly_usd": amount if currency == "USD" else None,
        "amount": amount,
        "currency": currency,
        "action": action,
        "updated_at": now_iso(),
        "updated_by": ctx.caller.id,
    }
    stored_doc, _ = ctx.store.load(PROJECT_CAPS_DOC)
    prev_cap = decode_cap(dict_field(stored_doc, "projects", doc_name=PROJECT_CAPS_DOC).get(project))
    prev_cap = prev_cap if isinstance(prev_cap, dict) else {}
    mode_now = accounts_mode or prev_cap.get("service_accounts") or "block"
    use_billing = billing_budget_mode(ctx.config)
    if mode_now == "exempt" and use_billing:
        raise ApiError("bad_request", "service_accounts=exempt is not supported in cloud_billing mode; "
                                      "Cloud Billing spend caps apply to the entire project.")
    if mode_now == "exempt" and not enforcers.configured_org_id(ctx.config):
        raise ApiError("unprocessable", "service_accounts=exempt needs the organization ID of this deployment (ORG_ID): "
                                        "the exemption covers the service accounts of that organization.")
    if mode_now == "exempt" and not _project_number_or_none(ctx, project):
        raise ApiError("upstream_error", "The project number of '%s' could not be read, so the exemption could not cover "
                                         "its Agent Engines. Nothing was saved; repeat the request." % project)
    if action == "hard_cap" and mode_now == "block" and not identity.service_account_subjects():
        _warn_service_accounts_stop(ctx, project)
    if mode_now == "exempt" and action == "hard_cap" and not dry_run:
        protection.require_enforcer(ctx, "This cap exempts service accounts")
    base_record["service_accounts"] = mode_now
    if not dry_run:
        def save(doc):
            projs = dict(dict_field(doc, "projects", doc_name=PROJECT_CAPS_DOC))
            prev = projs.get(project) if isinstance(projs.get(project), dict) else {}
            svcs, excs = _resolve_preserved(prev)
            merged = dict(base_record, services=svcs, exceptions=excs)
            if prev.get("lifted_period") and not reset_lift:
                merged["lifted_period"] = prev["lifted_period"]
            if prev.get("enforced_period"):
                merged["enforced_period"] = prev["enforced_period"]
                merged["enforced_at"] = prev.get("enforced_at")
                if prev.get("enforced_id"):
                    merged["enforced_id"] = prev["enforced_id"]
            projs[project] = encode_cap(merged)
            doc["projects"] = projs
            return merged
        record = ctx.store.mutate(PROJECT_CAPS_DOC, save)
        services = list(record["services"])
        exceptions = list(record["exceptions"])
    else:
        existing_doc, _ = ctx.store.load(PROJECT_CAPS_DOC)
        prev = dict_field(existing_doc, "projects", doc_name=PROJECT_CAPS_DOC).get(project)
        prev = prev if isinstance(prev, dict) else {}
        services, exceptions = _resolve_preserved(prev)
        record = dict(base_record, services=services, exceptions=exceptions)

    apply_result = None
    if use_billing:
        if action == "hard_cap" and do_apply:
            apply_result = _apply_one(ctx, project, amount, currency,
                                      dry_run=dry_run or bool(getattr(ctx, "simulation", False)))
    elif do_apply:
        if dry_run:
            # Evaluate dry-run with the candidate record in memory without mutating GCS.
            from . import caps as caps_svc
            pol = caps_svc.effective_policy(ctx)
            backend = pol.get("enforcement_backend") or "iam_deny"
            period, start_utc, end_utc = current_period(ctx, pol)
            u_res = usage_svc.collect_usage(ctx.child(params={"project": project}), start_utc, end_utc, fresh=True)
            spend_d = _project_spend_in_currency(ctx, pol, _project_counters(u_res, {project: frozenset(services)}),
                                                 currency)
            spend = spend_d[project] if project in spend_d else 0.0
            lifted = bool(prev_cap.get("lifted_period") == period and not reset_lift)
            live_st = (enforcers.read_project_cap_state(ctx, [project], fresh=True,
                                                        client=enforcers.DenyPolicyClient(ctx, read_only=True)).get(project)
                       if backend != "notify_only" else None)
            live_exists = bool(live_st and live_st.exists and not live_st.error and not live_st.foreign)
            will_enforce = action == "hard_cap" and not lifted and spend is not None and spend >= amount
            state = AWAITING_NEXT_PERIOD if lifted else (ENFORCED if will_enforce else CONFIGURED)
            if will_enforce:
                op = "update" if live_exists else "create"
            else:
                op = "delete" if live_exists else "none"
            apply_result = {
                "project": project, "mode": "log_iam_deny", "status": "dry_run",
                "op": op,
                "state": state,
                "live": live_exists,
                "amount": amount, "currency": currency, "current_spend": spend,
                "services": services if will_enforce else [],
                "period": period,
            }
        elif not getattr(ctx, "simulation", False):     # a preview evaluates every cap itself, a trial run only asks
            enf = enforce_project_caps(ctx, dry_run=False, trigger="put_project_cap",
                                       use_job_if_configured=True, projects_filter=[project])
            item = (enf.get("items") or [{}])[0]
            st = item.get("status")
            if st in ("applied", "pending"):
                res_status = "enforced" if item.get("state") == ENFORCED else "configured"
            elif st in ("job_started", "notify_only", "failed"):
                res_status = st
            else:
                res_status = "enforced" if item.get("state") == ENFORCED else "configured"
            apply_result = {
                "project": project,
                "mode": "log_iam_deny",
                "status": res_status,
                "op": item.get("op"),
                "state": item.get("state"),
                "amount": amount,
                "currency": currency,
                "current_spend": item.get("current_spend"),
                "services": item.get("services"),
                "policy_id": enforcers.PROJECT_CAP_POLICY_ID,
                "period": enf.get("period"),
                "job": enf.get("job"),
                "error": item.get("error"),
            }
            enf_failed = enf.get("result") == "failed" or int(enf.get("failed") or 0) > 0
            live_removed = any(
                isinstance(it, dict) and (
                    (it.get("op") == "delete" and it.get("status") in ("applied", "pending", "job_started"))
                    or bool(it.get("released_stale_deny"))
                )
                for it in (enf.get("items") or [])
            )
            had_enforced_record = bool(prev_cap.get("enforced_period") and prev_cap.get("enforced_period") == enf.get("period"))
            if not enf_failed and (live_removed or (had_enforced_record and enf.get("result") == "notify_only" and item.get("state") != ENFORCED)):
                webhooks.dispatch_event(ctx, "project_cap.lifted", {
                    "project_id": project, "mode": "log_iam_deny", "period": enf.get("period"),
                    "reason": "cap_updated", "actor": ctx.caller.id,
                    "enforcement_status": enf.get("result"),
                })

    if not dry_run:
        audit.write_audit(ctx, "caps.project.updated", target=project,
                          details={"amount": amount, "currency": currency, "action": action,
                                   "mode": "cloud_billing" if use_billing else "log_iam_deny",
                                   "apply_result": apply_result})
    return {
        "object": "project_cap",
        "project_id": project,
        "enforcement_mode": "cloud_billing" if use_billing else "log_iam_deny",
        "dry_run": dry_run,
        "configured": record,
        "apply_result": apply_result,
    }


def delete_project_cap(ctx) -> dict:
    """DELETE /v1/caps/projects/{project_id}: removes a project cap and deletes `gcp-ai-caps-project-cap` if present."""
    from . import caps as caps_svc
    project = (ctx.path_params.get("project_id") or "").strip().lower()
    if not config.valid_project(project):
        raise ApiError("bad_request", "Path parameter 'project_id' must be a valid GCP project ID.")
    doc, _ = ctx.store.load(PROJECT_CAPS_DOC)
    stored_projects = dict_field(doc, "projects", doc_name=PROJECT_CAPS_DOC)
    if project not in stored_projects:
        raise ApiError("not_found", "No project cap configured for project '%s'." % project)
    prev_cap = decode_cap(stored_projects.get(project))
    policy = caps_svc.effective_policy(ctx)
    period, _, _ = current_period(ctx, policy)
    had_enforced_record = bool(isinstance(prev_cap, dict) and prev_cap.get("enforced_period") == period)

    budget_delete = None
    billing_was_enforced = False
    if billing_budget_mode(ctx.config):
        live = read_live_caps(ctx, fresh=True)
        if not live["ok"]:
            raise ApiError("upstream_error", live["error"] or "Failed to read Cloud Billing budgets before delete.")
        existing = live["items"].get(project)
        if existing is not None:
            billing_was_enforced = existing.get("output_state") == ENFORCED
            problem = _not_owned(ctx, project, existing)
            if problem:
                budget_delete = {"status": "not_owned", "budget": existing["budget"], "message": problem}
            else:
                try:
                    ctx.rest("DELETE", "%s/%s" % (BUDGETS_V1, existing["budget"]))
                    _invalidate_live_caps(ctx)
                    budget_delete = {"status": "deleted", "budget": existing["budget"]}
                except GcpError as err:
                    if err.kind == "not_found":
                        _invalidate_live_caps(ctx)
                        budget_delete = {"status": "not_found", "budget": existing["budget"]}
                    else:
                        raise ApiError("upstream_error", "Failed to delete Cloud Billing budget (%s)." % err.kind)
        else:
            budget_delete = {"status": "not_found"}

    def remove(d):
        projs = dict(dict_field(d, "projects", doc_name=PROJECT_CAPS_DOC))
        projs.pop(project, None)
        d["projects"] = projs
        return d

    ctx.store.mutate(PROJECT_CAPS_DOC, remove)
    enf = (enforce_project_caps(ctx, dry_run=False, trigger="delete_project_cap",
                                use_job_if_configured=True, projects_filter=[project])
           if project in set(ctx.all_projects) else {"result": "noop", "items": []})
    audit_details = {"enforcement": enf}
    if budget_delete is not None:
        audit_details["budget_delete"] = budget_delete
    audit.write_audit(ctx, "caps.project.deleted", target=project, details=audit_details)

    enf_failed = enf.get("result") == "failed" or int(enf.get("failed") or 0) > 0
    live_removed = any(
        isinstance(it, dict) and it.get("op") == "delete" and it.get("status") in ("applied", "pending", "job_started")
        for it in (enf.get("items") or [])
    )
    if billing_budget_mode(ctx.config):
        if billing_was_enforced and isinstance(budget_delete, dict) and budget_delete.get("status") == "deleted":
            webhooks.dispatch_event(ctx, "project_cap.lifted", {
                "project_id": project, "mode": "cloud_billing", "period": period,
                "reason": "deleted", "budget": budget_delete.get("budget"), "actor": ctx.caller.id,
            })
    elif not enf_failed and (live_removed or (had_enforced_record and enf.get("result") in ("notify_only", "job_started"))):
        webhooks.dispatch_event(ctx, "project_cap.lifted", {
            "project_id": project, "mode": "log_iam_deny", "period": period,
            "reason": "deleted", "actor": ctx.caller.id,
            "enforcement_status": enf.get("result"),
        })

    out = {
        "object": "project_cap_deleted",
        "project_id": project,
        "deleted": True,
        "enforcement": enf,
    }
    if budget_delete is not None:
        out["budget_delete"] = budget_delete
    return out


def lift_project_cap(ctx) -> dict:
    """POST /v1/caps/projects/{project_id}/lift: lifts an ENFORCED project cap until the next billing period.

    Works 100% without Cloud Billing permissions in default `log_iam_deny` mode (deletes `gcp-ai-caps-project-cap`
    and sets `AWAITING_NEXT_PERIOD`), or lifts a Cloud Billing Budget spend cap when `cloud_billing` mode is enabled."""
    project = (ctx.path_params.get("project_id") or "").strip().lower()
    if not config.valid_project(project):
        raise ApiError("bad_request", "Path parameter 'project_id' must be a valid GCP project ID.")

    if billing_budget_mode(ctx.config):
        live = read_live_caps(ctx, fresh=True)
        if not live["ok"]:
            raise ApiError("upstream_error", live["error"] or "Failed to read Cloud Billing budgets.")
        item = live["items"].get(project)
        if item is None:
            raise ApiError("not_found", "No managed spend cap found for project '%s'." % project)
        if item.get("output_state") != ENFORCED:
            return {
                "object": "project_cap_lift",
                "project_id": project,
                "status": "not_enforced",
                "current_state": item.get("output_state"),
                "budget": item.get("budget"),
                "message": "Project spend cap is not currently ENFORCED.",
            }
        try:
            problem = _not_owned(ctx, project, item)
            if problem:
                return {"object": "project_cap_lift", "project_id": project, "status": "not_owned", "message": problem}
            ctx.rest("PATCH", "%s/%s" % (BUDGETS_V1, item["budget"]),
                     params={"updateMask": "spendCap.inputState"},
                     json_body={"spendCap": {"inputState": AWAITING_NEXT_PERIOD}})
        except GcpError as err:
            raise ApiError("upstream_error", "Failed to lift spend cap (%s)." % err.kind)

        _invalidate_live_caps(ctx)
        audit.write_audit(ctx, "caps.project.lifted", target=project, details={"budget": item["budget"]})
        webhooks.dispatch_event(ctx, "project_cap.lifted", {"project_id": project, "budget": item["budget"], "actor": ctx.caller.id})
        return {
            "object": "project_cap_lift",
            "project_id": project,
            "status": "lifted",
            "budget": item["budget"],
            "message": "Spend cap lifted until next month. Google Cloud resumes Gemini Platform usage within ~1 hour.",
        }

    # Default billing-free `log_iam_deny` lift
    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    backend = policy.get("enforcement_backend") or "iam_deny"
    period, start_utc, end_utc = current_period(ctx, policy)
    ctx.store.clear_cache()
    doc, _ = ctx.store.load(PROJECT_CAPS_DOC)
    cfg_item = decode_cap(dict_field(doc, "projects", doc_name=PROJECT_CAPS_DOC).get(project))
    if not isinstance(cfg_item, dict):
        raise ApiError("not_found", "No project cap configured for project '%s'." % project)
    live_iam = (enforcers.read_project_cap_state(ctx, [project], fresh=True).get(project)
                if (project in set(ctx.all_projects) and backend != "notify_only") else None)
    live_exists = bool(live_iam and live_iam.exists and not live_iam.error and not live_iam.foreign)
    amount, cur = _cap_amount_currency(cfg_item)
    u_res = usage_svc.collect_usage(ctx, start_utc, end_utc, fresh=True)
    spend_d = _project_spend_in_currency(ctx, policy, _project_counters(u_res, {project: _cap_services(cfg_item)}),
                                         cur)
    spend = spend_d[project] if project in spend_d else 0.0
    is_enforced = live_exists or cfg_item.get("enforced_period") == period or (
        cfg_item.get("action", "hard_cap") == "hard_cap" and cfg_item.get("lifted_period") != period
        and amount is not None and spend is not None and spend >= amount
    )
    if not is_enforced:
        cur_state = AWAITING_NEXT_PERIOD if cfg_item.get("lifted_period") == period else CONFIGURED
        return {
            "object": "project_cap_lift",
            "project_id": project,
            "mode": "log_iam_deny",
            "status": "not_enforced",
            "current_state": cur_state,
            "period": period,
            "message": "Project AI cap is not currently ENFORCED.",
        }

    prev_lift_snap: dict = {}

    def mark_lifted(d):
        prev_lift_snap.clear()
        projs = dict(dict_field(d, "projects", doc_name=PROJECT_CAPS_DOC))
        rec = dict(projs.get(project) or encode_cap(cfg_item))
        for k in ("lifted_period", "lifted_at", "lifted_by", "enforced_period", "enforced_at", "enforced_id"):
            prev_lift_snap[k] = rec.get(k)
        rec["lifted_period"] = period
        rec["lifted_at"] = now_iso()
        rec["lifted_by"] = ctx.caller.id
        rec.pop("enforced_period", None)
        rec.pop("enforced_at", None)
        rec.pop("enforced_id", None)
        projs[project] = rec
        d["projects"] = projs
        return d

    def rollback_lifted(d):
        projs = dict(dict_field(d, "projects", doc_name=PROJECT_CAPS_DOC))
        rec = projs.get(project)
        if isinstance(rec, dict):
            rec = dict(rec)
            for k, val in prev_lift_snap.items():
                if val is None:
                    rec.pop(k, None)
                else:
                    rec[k] = val
            projs[project] = rec
            d["projects"] = projs
        return d

    ctx.store.mutate(PROJECT_CAPS_DOC, mark_lifted)
    enf = enforce_project_caps(ctx, dry_run=False, trigger="lift_project_cap", usage_res=u_res,
                               use_job_if_configured=True, projects_filter=[project])
    lift_failed = enf.get("result") == "failed" or int(enf.get("failed") or 0) > 0
    if lift_failed:
        ctx.store.mutate(PROJECT_CAPS_DOC, rollback_lifted)
        audit.write_audit(ctx, "caps.project.lift_failed", target=project,
                          details={"mode": "log_iam_deny", "period": period, "enforcement": enf})
        return {
            "object": "project_cap_lift",
            "project_id": project,
            "mode": "log_iam_deny",
            "status": "failed",
            "state": ENFORCED,
            "period": period,
            "enforcement": enf,
            "message": "Failed to remove IAM Deny policy for project cap; cap remains enforced.",
        }
    audit.write_audit(ctx, "caps.project.lifted", target=project,
                      details={"mode": "log_iam_deny", "period": period, "enforcement": enf})
    webhooks.dispatch_event(ctx, "project_cap.lifted", {
        "project_id": project, "mode": "log_iam_deny", "period": period,
        "reason": "lifted", "actor": ctx.caller.id,
        "enforcement_status": enf.get("result"),
    })
    return {
        "object": "project_cap_lift",
        "project_id": project,
        "mode": "log_iam_deny",
        "status": "lifted",
        "state": AWAITING_NEXT_PERIOD,
        "period": period,
        "enforcement": enf,
        "message": "Project AI cap lifted until next period. IAM Deny policy removed (access resumes within ~30-60s).",
    }
