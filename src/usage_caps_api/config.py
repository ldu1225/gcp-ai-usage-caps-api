"""Layered configuration loading, validation, and environment variable overrides.

Load order (later wins): DEFAULTS < config.yaml < config.local.yaml < environment overrides.
"""

from __future__ import annotations

import copy
import ipaddress
import logging
import math
import os
import re
import socket
import urllib.parse

from .identity import EMAIL_RE
from .timeutil import PERIODS, RESET_TIME_RE, WINDOWS, valid_timezone

LOG = logging.getLogger("usage_caps_api.config")

STANDARD_PROJECT_RE = re.compile(r"^[a-z][a-z0-9\-]{4,28}[a-z0-9]\Z")
DOMAIN_PROJECT_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+"
    r":[a-z][a-z0-9\-]{4,28}[a-z0-9]\Z"
)
PROJECT_RE = re.compile(
    r"^(?:[a-z][a-z0-9\-]{4,28}[a-z0-9]|"
    r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+"
    r":[a-z][a-z0-9\-]{4,28}[a-z0-9])\Z"
)
DATASET_RE = re.compile(r"^[A-Za-z0-9_]{1,1024}\Z")
TABLE_RE = re.compile(r"^[A-Za-z0-9_\-$]{1,1024}\Z")
COLUMN_SEGMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,299}\Z")
SCOPE_ID_RE = re.compile(r"^[0-9]{1,30}\Z")
LOCATION_RE = re.compile(r"^[a-z][a-z0-9\-]{1,30}\Z")
LOG_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-%/]{1,256}\Z")
MODEL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.\-_]{0,120}\Z")
CURRENCY_RE = re.compile(r"^[A-Z]{3}\Z")
ACCOUNT_RE = re.compile(r"^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}\Z")
DENY_POLICY_ID_RE = re.compile(r"^gcp-ai-caps-(?!project-cap\Z)[a-z0-9](?:[a-z0-9-]{0,45}[a-z0-9])?\Z")
DENY_SHARD_ID_RE = re.compile(r"^gcp-ai-caps-(?!project-cap\Z)[a-z0-9](?:[a-z0-9-]{0,49}[a-z0-9])?\Z")
DENY_MANAGED_ID_RE = re.compile(r"^gcp-ai-caps-[a-z0-9](?:[a-z0-9-]{0,49}[a-z0-9])?\Z")
DENY_OVERFLOW_TAG_KEY_RE = re.compile(r"^[0-9]{1,30}/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?\Z")
ENFORCEMENT_JOB_RE = re.compile(
    r"^(projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z][a-z0-9-]{1,30}/jobs/"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)?\Z"
)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

VALID_SERVICES = ("antigravity", "gemini_platform", "gemini_enterprise")
VALID_AUTH_SCOPES = ("usage:read", "caps:read", "caps:write", "users:write",
                     "models:read", "models:write", "quotas:read", "quotas:write", "admin")
VALID_AUTH_SCOPES_SET = frozenset(VALID_AUTH_SCOPES)
# `gemini_platform` = Gemini Platform. Legacy surface ids (`vertex_ai`, `agent_platform`)
# are still accepted on input and in stored documents and are normalized to `gemini_platform`.
SERVICE_ALIASES = {"vertex_ai": "gemini_platform", "vertex": "gemini_platform", "agent_platform": "gemini_platform"}


def normalize_service(value):
    s = str(value or "").strip().lower()
    return SERVICE_ALIASES.get(s, s)


def normalize_services(values) -> list:
    out = []
    for v in values or ():
        n = normalize_service(v)
        if n and n not in out:
            out.append(n)
    return out
ENFORCEMENT_MODES = ("manual", "auto")
ENFORCEMENT_BACKENDS = ("iam_deny", "notify_only")
DENY_ATTACHMENTS = ("projects", "scope", "auto")
GROUP_RESOLUTIONS = ("priority", "strictest")
USAGE_SOURCES = ("auto", "bigquery", "logging")
MODEL_VIOLATION_ACTIONS = ("block_service", "notify")
MODEL_POLICY_SCOPE_TYPES = ("projects", "folders", "organizations")
MANDATORY_EXCLUDED_SKU_PATTERNS = ("code assist", "duet ai")
PLACEHOLDER_PROJECTS = ("your-gcp-project-id", "demo-project", "my-project")

DEFAULTS = {
    "server": {
        "host": "127.0.0.1",
        "port": 8080,
        "cache_ttl_seconds": 120,
        "trusted_proxy_hops": 1,
    },
    "workspace": {
        "project_id": "your-gcp-project-id",
        "projects": [],
        "excluded_projects": [],
        "scan_all_projects": True,
        "quota_project_id": "",
        "timezone": "UTC",
        "default_range_days": 14,
        "audit_dataset": "ge_analytics",
        "audit_project": "",
        "scope_type": "projects",
        "scope_ids": [],
        "scope_max_projects": 500,
        "scope_filter": "none",
        "discovery_engine_locations": ["global"],
        # Only the billing *account id* is used (project hard spend caps via the Budget API). Costs are never read
        # from a Cloud Billing export: usage comes from logs, prices from the official Cloud Billing Catalog SKUs.
        "billing": {
            "account_id": "",
        },
    },
    "storage": {
        "backend": "auto",
        "file_path": "data",
        "gcs_bucket": "",
        "gcs_prefix": "gcp-ai-usage-caps-api",
    },
    "bigquery": {
        "max_bytes_billed": 20000000000,
    },
    "auth": {
        "public_base_url": "",
        "oidc_allowed_service_accounts": [],
        "oidc_default_scopes": ["usage:read", "caps:read", "caps:write"],
        "oidc_internal_service_accounts": [],
        "oidc_sa_scopes": {},
        "cloud_run_invoker_iam": False,
        "allow_local_insecure": False,
    },
    "caps": {
        "usage_source": "auto",
        "inference_log": "businessaicode.googleapis.com%2Finference_response",
        "vertex_inference_log": "aiplatform.googleapis.com%2Finference_request",
        "vertex_user_header_label": "user",
        "antigravity_included_quota_values": ["REGULAR_QUOTA"],
        "exclude_included_quota": False,
        "vertex_logging_endpoint": "https://aiplatform.googleapis.com/v1beta1",
        "cap_scope": "total",
        "group_resolution": "priority",
        # Default caps on service accounts: explicit_only = alert only, inherit = same as for people.
        "service_account_caps": "explicit_only",
        # Also deny creating batch prediction jobs to whoever is blocked on Gemini Platform. New installs: on.
        "block_batch_prediction": False,
        "project_defaults": {},
        "metered_surfaces": list(VALID_SERVICES),
        "audit_log_name": "gcp-ai-usage-caps-audit",
        "max_log_entries": 20000,
        # Fresh reads (caps / enforcement): BigQuery sink rows older than this, Cloud Logging for the newest window.
        "bq_settle_seconds": 900,
        "enforcement_mode": "manual",
        "enforcement_backend": "iam_deny",
        "deny_policy_id": "gcp-ai-caps-managed",
        "deny_attachment": "projects",
        "deny_overflow": True,
        "deny_overflow_tag_key": "",
        "deny_shard_principals": 400,
        "deny_shard_bytes": 45000,
        "deny_resource_bytes": 280000,
        "deny_capacity_reserve": 0,
        "default_block_services": list(VALID_SERVICES),
        "period": "monthly",
        "window": "calendar",
        "workspace_timezone": "",
        "reset_timezone": "",
        "reset_weekday": 0,
        "reset_day": 1,
        "reset_time": "00:00",
        "cycle_days": 30,
        "cycle_start": "",
        # period=wtu_cycle: caps reset with this project's Gemini Enterprise WTU pool ("" = hub / first managed).
        "wtu_anchor_project": "",
        "wtu_edition": "auto",
        "wtu_location": "",
        "cost_cap": 0.0,
        "token_cap": 0,
        "request_cap": 0,
        "currency": "USD",
        "webhook_thresholds": [80, 100],
        "change_budget_min": 10,
        "change_budget_ratio": 0.2,
        "surge_guard_min": 10,
        "surge_guard_ratio": 0.5,
        "spend_caps_enabled": False,
        "enforcement_job": "",
        "usage_events_subscription": "",
        "credit_per_user_month": 10.0,
        "credit_model_prefixes": ["gemini"],
        "chargeback_allocation_mode": "credit_share",
    },
    "pricing": {
        "source": "auto",
        "currency": "USD",
        "input_price_per_million": 0.0,
        "output_price_per_million": 0.0,
        "model_overrides": [],
        "model_aliases": [],
        "catalog_services": ["Gemini Platform", "Vertex AI", "Agent Platform", "Gemini API", "Generative Language",
                             "Cloud Text-to-Speech"],
        "include_partner_models": True,
        "excluded_sku_patterns": list(MANDATORY_EXCLUDED_SKU_PATTERNS),
        "fx_sources": ["https://open.er-api.com/v6/latest/USD"],
        "long_context_threshold_tokens": 200000,
        "provisioned_throughput_cost": "on_demand",
    },
    # Facts about the central (hub) deployment that governs every managed project.
    "hub": {
        "region": "asia-northeast3",
        "service_name": "gcp-ai-usage-caps-api",
        "runtime_service_account": "",
        "enforcer_service_account": "",
        # Opt-in: treat service accounts as policy subjects (usage, caps, rules, IAM Deny). The hub's own runtime and
        # enforcer service accounts, Google-managed service agents and the registered list are never denied.
        "service_account_subjects": False,
        "org_id": "",
        # Cloud Identity customer ID (e.g. C012345ab) of this deployment. Optional: when empty it is read from the
        # organization (`org_id`). GET /v1/groups/discover refuses any other `customer_id`.
        "customer_id": "",
        "vpc_network": "",
        "vpc_subnet": "",
        "vpc_egress": "",
        # Planned BigQuery audit dataset location (default: region) and the Cloud KMS key the installer uses for
        # CMEK (--kms-key); both are only read by the readiness preflight.
        "dataset_location": "",
        "kms_key": "",
        "usage_events_topic": "",
        "state_bucket": "",
    },
    # Model governance (catalog, access policies, per-user model rules).
    "models": {
        # Safe by default: model rules only notify. `block_service` must be opted into explicitly (it is the
        # deployment-wide ceiling: with `notify` no default / group / user model rule can add an IAM Deny block).
        "violation_action": "notify",
        # Model-rule blocks always expire; 0 / unset falls back to 60 minutes (never "until manual unblock").
        "violation_block_minutes": 60,
        "violation_notify": True,
        "violation_block_scope": "project",
        "policy_scopes": ["projects"],
        "allow_org_policy_writes": True,
        "default_actions": ["predict"],
        "always_allow": ["publishers/anthropic/models/count-tokens"],
        # Model Garden *publishers* (vendors) scanned for the live catalog. This is NOT a model list: models are
        # discovered live, and any publisher seen in usage logs is added to the scan automatically.
        "publishers": ["google", "anthropic", "meta", "mistralai", "ai21", "deepseek-ai", "qwen", "openai"],
        "catalog_location": "global",
        "catalog_ttl_seconds": 3600,
        "max_policy_values": 500,
        "protected_principals": [],
    },
    # Quota / rate-limit management through the Cloud Quotas API.
    "quotas": {
        "service": "aiplatform.googleapis.com",
        "contact_email": "",
        "headroom_warn_pct": 80,
        "max_projects_per_call": 25,
        "max_bulk_projects": 25,
    },
    # Gemini Enterprise / Antigravity WTU pool telemetry (Cloud Monitoring), reset clocks, forecasts and alerts.
    "wtu": {
        "enabled": True,
        "lookback_hours": 170,
        "alignment_seconds": 3600,
        "limit_lookback_hours": 720,
        "forecast_hours": 24,
        "cache_ttl_seconds": 60,
        "max_projects": 25,
        "pool_thresholds": [75, 90, 100],
        "user_warning_thresholds": [75, 90],
        "support_contact": "",
    },
    # Environment readiness diagnostics (preflight).
    "readiness": {
        "cache_ttl_seconds": 900,
        "strict": True,
        "max_projects": 25,
    },
}


def repo_root() -> str:
    return os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def valid_project(value) -> bool:
    return isinstance(value, str) and len(value) <= 100 and bool(
        STANDARD_PROJECT_RE.match(value) or DOMAIN_PROJECT_RE.match(value)
    )


def valid_dataset(value) -> bool:
    return isinstance(value, str) and bool(DATASET_RE.match(value))


def valid_table(value) -> bool:
    return isinstance(value, str) and bool(TABLE_RE.match(value))


def valid_email(value) -> bool:
    return isinstance(value, str) and len(value) <= 320 and bool(EMAIL_RE.match(value.strip()))


def workspace_configured(cfg: dict) -> bool:
    pid = ((cfg or {}).get("workspace") or {}).get("project_id") or ""
    return valid_project(pid) and pid not in PLACEHOLDER_PROJECTS


def quota_project(cfg: dict) -> str:
    ws = (cfg or {}).get("workspace") or {}
    return ws.get("quota_project_id") or ws.get("project_id") or ""


_DENIED_IPV6_NETWORKS = (
    ipaddress.IPv6Network("64:ff9b::/96"),    # NAT64 well-known prefix (RFC 6052)
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use prefix (RFC 8215)
    ipaddress.IPv6Network("fec0::/10"),       # deprecated site-local (RFC 3879)
    ipaddress.IPv6Network("2001:20::/28"),    # ORCHIDv2 (RFC 7343)
    ipaddress.IPv6Network("2002::/16"),       # 6to4 (RFC 3056)
    ipaddress.IPv6Network("2001::/32"),       # Teredo (RFC 4380)
)


def _is_public_address(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        elif getattr(ip, "is_site_local", False) or any(ip in net for net in _DENIED_IPV6_NETWORKS):
            return False
    return bool(
        ip.is_global
        and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                 or ip.is_multicast or ip.is_unspecified)
    )


def is_public_ip(host: str) -> bool:
    """Checks that host does not resolve to loopback, private, link-local, CGNAT, or reserved IPs (SSRF guard)."""
    clean = str(host or "").strip("[]").rstrip(".")
    if not clean:
        return False
    try:
        return _is_public_address(ipaddress.ip_address(clean))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return False
        if not _is_public_address(ip):
            return False
    return True


# The endpoint receives the runtime service account's token: only the Agent Platform API host (global, regional or a
# Private Service Connect name of it) qualifies, with the exact /v1beta1 path.
_VERTEX_ENDPOINT_RE = re.compile(
    r"https://(?:[a-z0-9]+(?:-[a-z0-9]+)*-)?aiplatform(?:-[a-z0-9\-]+\.p)?\.googleapis\.com(?::443)?/v1beta1")


def valid_vertex_logging_endpoint(url, environ=None) -> bool:
    """True for https://[REGION-]aiplatform.googleapis.com/v1beta1. A host outside googleapis.com is accepted only
    when the operator opted in by naming it in GCP_API_EXTRA_HOSTS (emulator / private endpoint)."""
    if not isinstance(url, str):
        return False
    if _VERTEX_ENDPOINT_RE.fullmatch(url):
        return True
    from .gcp import api_url_allowed, extra_api_hosts
    try:
        parts = urllib.parse.urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    return (host in extra_api_hosts(environ) and api_url_allowed(url, environ) and parts.path == "/v1beta1"
            and not parts.query and not parts.fragment)


_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}\Z")
_DOTTED_QUAD_RE = re.compile(r"^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\Z")
# Webhook / outbound HTTPS ports: the standard TLS ports only (no probing of SSH / internal admin ports).
ALLOWED_HTTPS_PORTS = frozenset((None, 443, 8443))


def resolve_public_ips(host: str) -> tuple[list[str], str | None]:
    """Resolves `host` once. Returns (addresses, None) when EVERY address is public, ([], reason) otherwise. reason is
    'non_public' (some address is private / loopback / link-local / metadata ...) or 'unresolvable'."""
    clean = str(host or "").strip("[]").rstrip(".")
    if not clean:
        return [], "unresolvable"
    try:
        ip = ipaddress.ip_address(clean)
        return ([str(ip)], None) if _is_public_address(ip) else ([], "non_public")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return [], "unresolvable"
    out = []
    for info in infos or ():
        try:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
        except ValueError:
            return [], "non_public"
        if not _is_public_address(ip):
            return [], "non_public"
        if str(ip) not in out:
            out.append(str(ip))
    return (out, None) if out else ([], "unresolvable")


def valid_https_url(url: str, *, check_dns: bool = False) -> bool:
    if not isinstance(url, str) or len(url) > 2048 or CONTROL_RE.search(url):
        return False
    if "\\" in url or any(ch.isspace() for ch in url):
        return False
    try:
        parsed = urllib.parse.urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or not parsed.hostname \
            or parsed.username is not None or parsed.password is not None \
            or "@" in parsed.netloc:
        return False
    if port not in ALLOWED_HTTPS_PORTS:
        return False
    host = parsed.hostname.strip("[]").rstrip(".").lower()
    if not host or host in ("localhost", "metadata.google.internal", "metadata") \
            or host.endswith(".local") or host.endswith(".internal") or host.endswith(".localhost"):
        return False
    if _NUMERIC_HOST_RE.match(host) and not _DOTTED_QUAD_RE.match(host):
        # WS3-09: shorthand / octal / hex IPv4 forms (127.1, 0177.0.0.1, 0x7f.1, 2130706433) are resolved by the
        # C library to private addresses; never accept them as host names.
        return False
    try:
        ip = ipaddress.ip_address(host)
        if not _is_public_address(ip):
            return False
    except ValueError:
        if "." not in host:
            return False
    if check_dns and not is_public_ip(host):
        return False
    return True


def deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _split_csv(raw: str) -> list[str]:
    return [item.strip() for item in (raw or "").split(",") if item.strip()]


def _int_env(raw, default, name: str) -> int:
    """Lenient integer env parsing ('2e10', '1.5', '20000000000') that never crash-loops the service."""
    try:
        return int(float(str(raw).strip()))
    except (TypeError, ValueError, OverflowError):
        LOG.warning("Ignoring invalid integer environment variable %s", name)
        return default


def _parse_bool(raw: str) -> bool:
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


def _clean_auth_scopes(raw_items, source: str) -> list[str]:
    clean: list[str] = []
    for item in raw_items:
        s = str(item or "").strip()
        if not s:
            continue
        if s in VALID_AUTH_SCOPES_SET:
            if s not in clean:
                clean.append(s)
        else:
            LOG.warning("Ignoring unknown auth scope '%s' in %s", s[:64], source)
    return clean


def _parse_oidc_sa_scopes_env(raw: str) -> dict[str, list[str]]:
    """Parses `sa1@p.iam.gserviceaccount.com=usage:read+caps:read,sa2@...=caps:read`."""
    mapping: dict[str, list[str]] = {}
    for entry in _split_csv(raw):
        sa_raw, sep, scopes_raw = entry.partition("=")
        if not sep:
            LOG.warning("Ignoring malformed OIDC_SA_SCOPES entry (expected sa=scope1+scope2)")
            continue
        sa = sa_raw.strip().lower()
        if not valid_email(sa):
            LOG.warning("Ignoring invalid service account in OIDC_SA_SCOPES")
            continue
        cleaned_raw = scopes_raw.strip()
        if not cleaned_raw or cleaned_raw.lower() == "none":
            mapping[sa] = []
            continue
        mapping[sa] = _clean_auth_scopes(cleaned_raw.split("+"), "OIDC_SA_SCOPES")
    return mapping


def _load_yaml_file(path: str) -> dict:
    if not os.path.isfile(path):
        return {}
    try:
        import yaml  # type: ignore
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        return data if isinstance(data, dict) else {}
    except ImportError:
        LOG.debug("PyYAML not installed; skipping YAML file %s and using defaults + env", path)
        return {}
    except Exception as err:
        raise ValueError("Invalid YAML in %s: %s" % (path, err))


def _apply_env(cfg: dict, env: dict) -> dict:
    out = copy.deepcopy(cfg)

    def get(name: str):
        val = env.get(name)
        return val.strip() if isinstance(val, str) and val.strip() != "" else None

    if get("HOST"):
        out["server"]["host"] = get("HOST")
    if get("PORT"):
        out["server"]["port"] = _int_env(get("PORT"), out["server"]["port"], "PORT")
    if get("CACHE_TTL_SECONDS"):
        out["server"]["cache_ttl_seconds"] = max(0, _int_env(get("CACHE_TTL_SECONDS"), out["server"]["cache_ttl_seconds"], "CACHE_TTL_SECONDS"))
    if get("TRUSTED_PROXY_HOPS"):
        out["server"]["trusted_proxy_hops"] = max(
            1, min(10, _int_env(get("TRUSTED_PROXY_HOPS"), out["server"]["trusted_proxy_hops"], "TRUSTED_PROXY_HOPS"))
        )

    ws = out["workspace"]
    if get("PROJECT_ID"):
        ws["project_id"] = get("PROJECT_ID").lower()
    if get("SCAN_PROJECTS"):
        ws["projects"] = [p.lower() for p in _split_csv(get("SCAN_PROJECTS")) if valid_project(p.lower())]
    if get("EXCLUDED_PROJECTS"):
        ws["excluded_projects"] = [p.lower() for p in _split_csv(get("EXCLUDED_PROJECTS")) if valid_project(p.lower())]
    if env.get("SCAN_ALL_PROJECTS") is not None and env.get("SCAN_ALL_PROJECTS") != "":
        ws["scan_all_projects"] = _parse_bool(env["SCAN_ALL_PROJECTS"])
    if get("QUOTA_PROJECT_ID"):
        ws["quota_project_id"] = get("QUOTA_PROJECT_ID").lower()
    if get("WORKSPACE_TIMEZONE") and valid_timezone(get("WORKSPACE_TIMEZONE")):
        ws["timezone"] = get("WORKSPACE_TIMEZONE")
    if get("AUDIT_DATASET_ID"):
        ws["audit_dataset"] = get("AUDIT_DATASET_ID")
    if get("AUDIT_PROJECT_ID"):
        ws["audit_project"] = get("AUDIT_PROJECT_ID").lower()
    scope_type = {"folders": "folder", "organizations": "organization"}.get(get("SCOPE_TYPE"), get("SCOPE_TYPE"))
    if scope_type in ("projects", "folder", "organization"):
        ws["scope_type"] = scope_type
    elif scope_type:
        LOG.warning("Ignoring invalid SCOPE_TYPE (expected projects, folder or organization)")
    if get("SCOPE_IDS"):
        ws["scope_ids"] = [s for s in _split_csv(get("SCOPE_IDS")) if SCOPE_ID_RE.match(s)]
    if get("SCOPE_MAX_PROJECTS"):
        ws["scope_max_projects"] = max(1, min(5000, _int_env(get("SCOPE_MAX_PROJECTS"), ws["scope_max_projects"], "SCOPE_MAX_PROJECTS")))
    if get("SCOPE_FILTER") in ("none", "gemini_enterprise"):
        ws["scope_filter"] = get("SCOPE_FILTER")
    if get("DISCOVERY_ENGINE_LOCATIONS"):
        ws["discovery_engine_locations"] = [loc.lower() for loc in _split_csv(get("DISCOVERY_ENGINE_LOCATIONS"))
                                            if LOCATION_RE.match(loc.lower())]
    bil = ws["billing"]
    if get("BILLING_ACCOUNT_ID"):
        acct = get("BILLING_ACCOUNT_ID").upper()
        if ACCOUNT_RE.match(acct):
            bil["account_id"] = acct

    st = out["storage"]
    if get("STORAGE_BACKEND") in ("auto", "gcs", "file", "memory"):
        st["backend"] = get("STORAGE_BACKEND")
    if get("SETTINGS_BUCKET"):
        st["gcs_bucket"] = get("SETTINGS_BUCKET")
    if get("SETTINGS_GCS_PREFIX"):
        st["gcs_prefix"] = get("SETTINGS_GCS_PREFIX").strip("/")
    if get("STORAGE_FILE_PATH"):
        st["file_path"] = get("STORAGE_FILE_PATH")

    if get("BIGQUERY_MAX_BYTES_BILLED"):
        out["bigquery"]["max_bytes_billed"] = max(10_000_000, _int_env(get("BIGQUERY_MAX_BYTES_BILLED"), out["bigquery"]["max_bytes_billed"], "BIGQUERY_MAX_BYTES_BILLED"))

    auth = out["auth"]
    if get("PUBLIC_BASE_URL"):
        auth["public_base_url"] = get("PUBLIC_BASE_URL").rstrip("/")
    if get("OIDC_ALLOWED_SERVICE_ACCOUNTS"):
        auth["oidc_allowed_service_accounts"] = [e.lower() for e in _split_csv(get("OIDC_ALLOWED_SERVICE_ACCOUNTS"))
                                                 if valid_email(e)]
    if get("OIDC_INTERNAL_SERVICE_ACCOUNTS"):
        auth["oidc_internal_service_accounts"] = [e.lower() for e in _split_csv(get("OIDC_INTERNAL_SERVICE_ACCOUNTS"))
                                                  if valid_email(e)]
    if env.get("OIDC_DEFAULT_SCOPES") is not None:
        raw_def_scopes = str(env.get("OIDC_DEFAULT_SCOPES") or "").strip()
        if not raw_def_scopes or raw_def_scopes.lower() == "none":
            auth["oidc_default_scopes"] = []
        else:
            auth["oidc_default_scopes"] = _clean_auth_scopes(_split_csv(raw_def_scopes), "OIDC_DEFAULT_SCOPES")
    if env.get("OIDC_SA_SCOPES") is not None:
        raw_sa_scopes = str(env.get("OIDC_SA_SCOPES") or "").strip()
        auth["oidc_sa_scopes"] = _parse_oidc_sa_scopes_env(raw_sa_scopes) if raw_sa_scopes else {}
    if env.get("CLOUD_RUN_INVOKER_IAM") is not None and env.get("CLOUD_RUN_INVOKER_IAM") != "":
        auth["cloud_run_invoker_iam"] = _parse_bool(env["CLOUD_RUN_INVOKER_IAM"])
    if env.get("ALLOW_LOCAL_INSECURE") is not None and env.get("ALLOW_LOCAL_INSECURE") != "":
        auth["allow_local_insecure"] = _parse_bool(env["ALLOW_LOCAL_INSECURE"])

    caps = out["caps"]
    if get("USAGE_SOURCE") in ("auto", "bigquery", "logging"):
        caps["usage_source"] = get("USAGE_SOURCE")
    if get("BQ_SETTLE_SECONDS") and get("BQ_SETTLE_SECONDS").isdigit():
        caps["bq_settle_seconds"] = min(86400, int(get("BQ_SETTLE_SECONDS")))
    if get("ENFORCEMENT_MODE") in ENFORCEMENT_MODES:
        caps["enforcement_mode"] = get("ENFORCEMENT_MODE")
    if get("ENFORCEMENT_BACKEND") in ENFORCEMENT_BACKENDS:
        caps["enforcement_backend"] = get("ENFORCEMENT_BACKEND")
    if get("DENY_POLICY_ID"):
        raw_pid = get("DENY_POLICY_ID")
        if DENY_POLICY_ID_RE.fullmatch(raw_pid):
            caps["deny_policy_id"] = raw_pid
        else:
            LOG.warning("Ignoring invalid DENY_POLICY_ID (expected gcp-ai-caps-*, <= 59 chars, not project-cap)")
    if get("DENY_ATTACHMENT") in DENY_ATTACHMENTS:
        caps["deny_attachment"] = get("DENY_ATTACHMENT")
    if env.get("DENY_OVERFLOW") is not None and env.get("DENY_OVERFLOW") != "":
        caps["deny_overflow"] = _parse_bool(env["DENY_OVERFLOW"])
    if get("DENY_OVERFLOW_TAG_KEY"):
        raw_tkey = get("DENY_OVERFLOW_TAG_KEY")
        if DENY_OVERFLOW_TAG_KEY_RE.fullmatch(raw_tkey):
            caps["deny_overflow_tag_key"] = raw_tkey
        else:
            LOG.warning("Ignoring invalid DENY_OVERFLOW_TAG_KEY (expected <org_id>/<tag_short_name>)")
    if get("DENY_SHARD_PRINCIPALS"):
        caps["deny_shard_principals"] = max(25, min(2500, _int_env(get("DENY_SHARD_PRINCIPALS"),
                                                                   caps["deny_shard_principals"],
                                                                   "DENY_SHARD_PRINCIPALS")))
    if get("DENY_SHARD_BYTES"):
        caps["deny_shard_bytes"] = max(8000, min(250000, _int_env(get("DENY_SHARD_BYTES"),
                                                                  caps["deny_shard_bytes"],
                                                                  "DENY_SHARD_BYTES")))
    if get("DENY_RESOURCE_BYTES"):
        caps["deny_resource_bytes"] = max(50000, min(350000, _int_env(get("DENY_RESOURCE_BYTES"),
                                                                      caps["deny_resource_bytes"],
                                                                      "DENY_RESOURCE_BYTES")))
    if get("DENY_CAPACITY_RESERVE"):
        caps["deny_capacity_reserve"] = max(0, min(2500, _int_env(get("DENY_CAPACITY_RESERVE"),
                                                                  caps["deny_capacity_reserve"],
                                                                  "DENY_CAPACITY_RESERVE")))
    if get("ENFORCEMENT_JOB") and ENFORCEMENT_JOB_RE.match(get("ENFORCEMENT_JOB")):
        caps["enforcement_job"] = get("ENFORCEMENT_JOB")
    if get("USAGE_EVENTS_SUBSCRIPTION"):
        caps["usage_events_subscription"] = get("USAGE_EVENTS_SUBSCRIPTION")
    if env.get("SPEND_CAPS_ENABLED") is not None and env.get("SPEND_CAPS_ENABLED") != "":
        caps["spend_caps_enabled"] = _parse_bool(env["SPEND_CAPS_ENABLED"])
    if env.get("EXCLUDE_INCLUDED_QUOTA") is not None and env.get("EXCLUDE_INCLUDED_QUOTA") != "":
        caps["exclude_included_quota"] = _parse_bool(env["EXCLUDE_INCLUDED_QUOTA"])
    if env.get("ANTIGRAVITY_INCLUDED_QUOTA_VALUES") is not None:
        raw_qv = env["ANTIGRAVITY_INCLUDED_QUOTA_VALUES"]
        caps["antigravity_included_quota_values"] = [
            v.upper() for v in _split_csv(raw_qv) if re.match(r"^[A-Z0-9_]{1,64}\Z", v.upper())
        ]
    if get("CAP_SCOPE") in ("total", "per_project"):
        caps["cap_scope"] = get("CAP_SCOPE")
    if get("GROUP_RESOLUTION") in GROUP_RESOLUTIONS:
        caps["group_resolution"] = get("GROUP_RESOLUTION")
    elif get("GROUP_RESOLUTION"):
        LOG.warning("Ignoring invalid GROUP_RESOLUTION (expected priority or strictest)")
    if get("SERVICE_ACCOUNT_CAPS") in ("explicit_only", "inherit"):
        caps["service_account_caps"] = get("SERVICE_ACCOUNT_CAPS")
    elif get("SERVICE_ACCOUNT_CAPS"):
        LOG.warning("Ignoring invalid SERVICE_ACCOUNT_CAPS (expected explicit_only or inherit)")
    if get("BLOCK_BATCH_PREDICTION"):
        caps["block_batch_prediction"] = _parse_bool(get("BLOCK_BATCH_PREDICTION"))
    if get("VERTEX_USER_HEADER_LABEL"):
        caps["vertex_user_header_label"] = re.sub(r"[^a-z0-9_\-]", "", get("VERTEX_USER_HEADER_LABEL").lower())[:40] or "user"
    if get("VERTEX_LOGGING_ENDPOINT"):
        if valid_vertex_logging_endpoint(get("VERTEX_LOGGING_ENDPOINT"), env):
            caps["vertex_logging_endpoint"] = get("VERTEX_LOGGING_ENDPOINT")
        else:
            LOG.warning("Ignoring VERTEX_LOGGING_ENDPOINT: expected https://[REGION-]aiplatform.googleapis.com/v1beta1 "
                        "(another host must also be listed in GCP_API_EXTRA_HOSTS); using the default endpoint")
    if get("METERED_SURFACES"):
        ms = [x for x in normalize_services(_split_csv(get("METERED_SURFACES"))) if x in VALID_SERVICES]
        if ms:
            caps["metered_surfaces"] = ms
    if get("CAP_CURRENCY") and CURRENCY_RE.match(get("CAP_CURRENCY").upper()):
        caps["currency"] = get("CAP_CURRENCY").upper()
        out["pricing"]["currency"] = get("CAP_CURRENCY").upper()

    hub = out["hub"]
    for env_name, key in (("HUB_REGION", "region"), ("SERVICE_NAME", "service_name"),
                          ("RUNTIME_SERVICE_ACCOUNT", "runtime_service_account"),
                          ("ENFORCER_SERVICE_ACCOUNT", "enforcer_service_account"),
                          ("VPC_NETWORK", "vpc_network"), ("VPC_SUBNET", "vpc_subnet"),
                          ("VPC_EGRESS", "vpc_egress"), ("USAGE_EVENTS_TOPIC", "usage_events_topic"),
                          ("SETTINGS_BUCKET", "state_bucket")):
        if get(env_name):
            hub[key] = get(env_name)
    if get("KMS_KEY"):
        hub["kms_key"] = get("KMS_KEY")
    elif get("BIGQUERY_KMS_KEY"):
        hub["kms_key"] = get("BIGQUERY_KMS_KEY")
    if get("SERVICE_ACCOUNT_SUBJECTS"):
        hub["service_account_subjects"] = _parse_bool(get("SERVICE_ACCOUNT_SUBJECTS"))
    org_id = (get("ORG_ID") or "").removeprefix("organizations/")
    if org_id and SCOPE_ID_RE.match(org_id):
        hub["org_id"] = org_id
    elif org_id:
        LOG.warning("Ignoring invalid ORG_ID (expected the numeric organization id)")
    customer_id = get("CLOUD_IDENTITY_CUSTOMER_ID") or ""
    if customer_id and re.fullmatch(r"C[A-Za-z0-9]{4,32}", customer_id):
        hub["customer_id"] = customer_id
    elif customer_id:
        LOG.warning("Ignoring invalid CLOUD_IDENTITY_CUSTOMER_ID (expected a customer id such as C012345ab)")

    models = out["models"]
    if get("MODEL_VIOLATION_ACTION") in MODEL_VIOLATION_ACTIONS:
        models["violation_action"] = get("MODEL_VIOLATION_ACTION")
    if get("MODEL_VIOLATION_BLOCK_MINUTES"):
        models["violation_block_minutes"] = max(0, min(525600, _int_env(get("MODEL_VIOLATION_BLOCK_MINUTES"), models["violation_block_minutes"], "MODEL_VIOLATION_BLOCK_MINUTES")))
    if get("MODEL_POLICY_SCOPES"):
        scopes = [s for s in _split_csv(get("MODEL_POLICY_SCOPES")) if s in MODEL_POLICY_SCOPE_TYPES]
        if scopes:
            models["policy_scopes"] = scopes
    if env.get("ALLOW_ORG_POLICY_WRITES") is not None and env.get("ALLOW_ORG_POLICY_WRITES") != "":
        models["allow_org_policy_writes"] = _parse_bool(env["ALLOW_ORG_POLICY_WRITES"])
    if get("MODEL_VIOLATION_BLOCK_SCOPE") in ("project", "all"):
        models["violation_block_scope"] = get("MODEL_VIOLATION_BLOCK_SCOPE")
    if get("MODEL_PUBLISHERS"):
        pubs = [x.lower() for x in _split_csv(get("MODEL_PUBLISHERS")) if re.match(r"^[a-z0-9][a-z0-9\-]{0,62}\Z", x.lower())]
        if pubs:
            models["publishers"] = pubs
    if get("MODEL_PROTECTED_PRINCIPALS"):
        models["protected_principals"] = [e.lower() for e in _split_csv(get("MODEL_PROTECTED_PRINCIPALS"))]

    pricing_cfg = out["pricing"]
    if get("LONG_CONTEXT_THRESHOLD_TOKENS"):
        pricing_cfg["long_context_threshold_tokens"] = max(1000, _int_env(get("LONG_CONTEXT_THRESHOLD_TOKENS"), pricing_cfg["long_context_threshold_tokens"], "LONG_CONTEXT_THRESHOLD_TOKENS"))
    if get("PROVISIONED_THROUGHPUT_COST") in ("on_demand", "zero"):
        pricing_cfg["provisioned_throughput_cost"] = get("PROVISIONED_THROUGHPUT_COST")

    quotas = out["quotas"]
    if get("QUOTA_CONTACT_EMAIL") and valid_email(get("QUOTA_CONTACT_EMAIL")):
        quotas["contact_email"] = get("QUOTA_CONTACT_EMAIL")
    if get("QUOTAS_MAX_BULK_PROJECTS"):
        quotas["max_bulk_projects"] = max(1, min(200, _int_env(get("QUOTAS_MAX_BULK_PROJECTS"), quotas["max_bulk_projects"], "QUOTAS_MAX_BULK_PROJECTS")))

    readiness_cfg = out["readiness"]
    if get("READINESS_MAX_PROJECTS"):
        readiness_cfg["max_projects"] = max(1, min(200, _int_env(get("READINESS_MAX_PROJECTS"), readiness_cfg["max_projects"], "READINESS_MAX_PROJECTS")))

    return out


def _float_cfg(raw, default: float, name: str, *, lo: float | None = None, hi: float | None = None) -> float:
    if isinstance(raw, bool):
        LOG.warning("Resetting invalid float config %s to default %s", name, default)
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        LOG.warning("Resetting invalid float config %s to default %s", name, default)
        return default
    if not math.isfinite(val):
        LOG.warning("Resetting non-finite float config %s to default %s", name, default)
        return default
    if lo is not None and val < lo:
        LOG.warning("Clamping %s (%s) to %s", name, val, lo)
        val = lo
    if hi is not None and val > hi:
        LOG.warning("Clamping %s (%s) to %s", name, val, hi)
        val = hi
    return val


def _bool_cfg(raw, default: bool) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        return _parse_bool(raw)
    if isinstance(raw, (int, float)):
        return bool(raw)
    return default


def finalize(cfg: dict, environ=None, *, metered_surfaces_explicit: bool | None = None) -> dict:
    out = copy.deepcopy(cfg)
    srv = out.setdefault("server", copy.deepcopy(DEFAULTS["server"]))
    raw_port = srv.get("port", DEFAULTS["server"]["port"])
    port_ok = False
    if not isinstance(raw_port, bool):
        try:
            port_val = int(raw_port)
            if str(raw_port).strip() == str(port_val) or isinstance(raw_port, int):
                if 1 <= port_val <= 65535:
                    srv["port"] = port_val
                    port_ok = True
        except (TypeError, ValueError):
            pass
    if not port_ok:
        LOG.warning("Resetting invalid server.port to default %d (expected 1..65535)", DEFAULTS["server"]["port"])
        srv["port"] = DEFAULTS["server"]["port"]
    srv["cache_ttl_seconds"] = max(0, _int_env(
        srv.get("cache_ttl_seconds", DEFAULTS["server"]["cache_ttl_seconds"]),
        DEFAULTS["server"]["cache_ttl_seconds"], "server.cache_ttl_seconds")) if not isinstance(
        srv.get("cache_ttl_seconds"), bool) else DEFAULTS["server"]["cache_ttl_seconds"]
    raw_hops = srv.get("trusted_proxy_hops", DEFAULTS["server"]["trusted_proxy_hops"])
    srv["trusted_proxy_hops"] = (
        DEFAULTS["server"]["trusted_proxy_hops"] if isinstance(raw_hops, bool)
        else max(1, min(10, _int_env(raw_hops, DEFAULTS["server"]["trusted_proxy_hops"], "server.trusted_proxy_hops")))
    )

    pricing_out = out.get("pricing")
    if not isinstance(pricing_out, dict):
        pricing_out = copy.deepcopy(DEFAULTS["pricing"])
        out["pricing"] = pricing_out
    excluded = [str(p).strip().lower() for p in pricing_out.get("excluded_sku_patterns") or [] if p]
    for mandatory in MANDATORY_EXCLUDED_SKU_PATTERNS:
        if mandatory not in excluded:
            excluded.append(mandatory)
    pricing_out["excluded_sku_patterns"] = excluded
    if pricing_out.get("source", "auto") not in ("auto", "manual"):
        LOG.warning("Resetting invalid pricing.source to default 'auto'")
        pricing_out["source"] = "auto"
    raw_pcur = str(pricing_out.get("currency", "USD") or "USD").strip().upper()
    if CURRENCY_RE.fullmatch(raw_pcur):
        pricing_out["currency"] = raw_pcur
    else:
        LOG.warning("Resetting invalid pricing.currency to default 'USD'")
        pricing_out["currency"] = "USD"
    pricing_out["input_price_per_million"] = _float_cfg(
        pricing_out.get("input_price_per_million", 0.0), 0.0, "pricing.input_price_per_million", lo=0.0)
    pricing_out["output_price_per_million"] = _float_cfg(
        pricing_out.get("output_price_per_million", 0.0), 0.0, "pricing.output_price_per_million", lo=0.0)
    raw_lct = pricing_out.get("long_context_threshold_tokens", DEFAULTS["pricing"]["long_context_threshold_tokens"])
    pricing_out["long_context_threshold_tokens"] = (
        DEFAULTS["pricing"]["long_context_threshold_tokens"] if isinstance(raw_lct, bool)
        else max(1000, _int_env(raw_lct, DEFAULTS["pricing"]["long_context_threshold_tokens"],
                                "pricing.long_context_threshold_tokens"))
    )
    if pricing_out.get("provisioned_throughput_cost", "on_demand") not in ("on_demand", "zero"):
        LOG.warning("Resetting invalid pricing.provisioned_throughput_cost to default 'on_demand'")
        pricing_out["provisioned_throughput_cost"] = "on_demand"
    if "fx_sources" in pricing_out:
        raw_fx = pricing_out.get("fx_sources")
        if isinstance(raw_fx, list):
            clean_fx = [u for u in raw_fx if isinstance(u, str) and valid_https_url(u)]
            if len(clean_fx) != len(raw_fx):
                LOG.warning("Dropping invalid non-HTTPS/non-public pricing.fx_sources entries")
            pricing_out["fx_sources"] = clean_fx
        else:
            LOG.warning("Resetting invalid pricing.fx_sources to default")
            pricing_out["fx_sources"] = list(DEFAULTS["pricing"]["fx_sources"])

    ws_out = out["workspace"]
    if not valid_timezone(ws_out.get("timezone")):
        ws_out["timezone"] = "UTC"
    raw_st = ws_out.get("scope_type", "projects")
    norm_st = {"folders": "folder", "organizations": "organization"}.get(raw_st, raw_st) if isinstance(raw_st, str) else raw_st
    if norm_st in ("projects", "folder", "organization"):
        ws_out["scope_type"] = norm_st
    else:
        LOG.warning("Resetting invalid workspace.scope_type to default 'projects'")
        ws_out["scope_type"] = "projects"
    if "projects" in ws_out:
        raw_projs = ws_out.get("projects")
        ws_out["projects"] = [p.strip().lower() for p in raw_projs if isinstance(p, str) and valid_project(p.strip().lower())] if isinstance(raw_projs, list) else []
    if "excluded_projects" in ws_out:
        raw_ex = ws_out.get("excluded_projects")
        ws_out["excluded_projects"] = [p.strip().lower() for p in raw_ex if isinstance(p, str) and valid_project(p.strip().lower())] if isinstance(raw_ex, list) else []
    if "scan_all_projects" in ws_out:
        ws_out["scan_all_projects"] = _bool_cfg(ws_out["scan_all_projects"], True)
    raw_ds = ws_out.get("audit_dataset", DEFAULTS["workspace"]["audit_dataset"])
    if not valid_dataset(raw_ds):
        LOG.warning("Resetting invalid workspace.audit_dataset to default")
        ws_out["audit_dataset"] = DEFAULTS["workspace"]["audit_dataset"]
    raw_ap = ws_out.get("audit_project", "")
    if raw_ap and not valid_project(str(raw_ap).strip().lower()):
        LOG.warning("Resetting invalid workspace.audit_project to empty")
        ws_out["audit_project"] = ""
    if "scope_ids" in ws_out:
        raw_sids = ws_out.get("scope_ids")
        ws_out["scope_ids"] = [str(s).strip() for s in raw_sids if SCOPE_ID_RE.fullmatch(str(s).strip())] if isinstance(raw_sids, list) else []
    raw_smp = ws_out.get("scope_max_projects", DEFAULTS["workspace"]["scope_max_projects"])
    ws_out["scope_max_projects"] = (
        DEFAULTS["workspace"]["scope_max_projects"] if isinstance(raw_smp, bool)
        else max(1, min(5000, _int_env(raw_smp, DEFAULTS["workspace"]["scope_max_projects"], "workspace.scope_max_projects")))
    )
    if ws_out.get("scope_filter", "none") not in ("none", "gemini_enterprise"):
        LOG.warning("Resetting invalid workspace.scope_filter to default 'none'")
        ws_out["scope_filter"] = "none"
    if "default_range_days" in ws_out:
        raw_drd = ws_out.get("default_range_days")
        ws_out["default_range_days"] = (
            DEFAULTS["workspace"]["default_range_days"] if isinstance(raw_drd, bool)
            else max(1, min(3650, _int_env(raw_drd, DEFAULTS["workspace"]["default_range_days"], "workspace.default_range_days")))
        )
    if "discovery_engine_locations" in ws_out:
        raw_locs = ws_out.get("discovery_engine_locations")
        clean_locs = [str(loc).strip().lower() for loc in raw_locs if LOCATION_RE.fullmatch(str(loc).strip().lower())] if isinstance(raw_locs, list) else []
        ws_out["discovery_engine_locations"] = clean_locs or ["global"]
    if isinstance(ws_out.get("billing"), dict):
        raw_acct = str(ws_out["billing"].get("account_id") or "").strip().upper()
        if raw_acct and not ACCOUNT_RE.fullmatch(raw_acct):
            LOG.warning("Resetting invalid workspace.billing.account_id to empty")
            ws_out["billing"]["account_id"] = ""
        else:
            ws_out["billing"]["account_id"] = raw_acct

    st_out = out.get("storage")
    if isinstance(st_out, dict):
        if st_out.get("backend", "auto") not in ("auto", "gcs", "file", "memory"):
            LOG.warning("Resetting invalid storage.backend to default 'auto'")
            st_out["backend"] = "auto"

    bq_out = out.get("bigquery")
    if isinstance(bq_out, dict) and "max_bytes_billed" in bq_out:
        raw_mbb = bq_out.get("max_bytes_billed")
        bq_out["max_bytes_billed"] = (
            DEFAULTS["bigquery"]["max_bytes_billed"] if isinstance(raw_mbb, bool)
            else max(10_000_000, _int_env(raw_mbb, DEFAULTS["bigquery"]["max_bytes_billed"], "bigquery.max_bytes_billed"))
        )

    auth_out = out.get("auth")
    if isinstance(auth_out, dict):
        raw_pbu = auth_out.get("public_base_url", "")
        if not isinstance(raw_pbu, str) or CONTROL_RE.search(raw_pbu):
            LOG.warning("Resetting invalid auth.public_base_url to empty")
            auth_out["public_base_url"] = ""
        else:
            auth_out["public_base_url"] = raw_pbu.strip().rstrip("/")
        for ak in ("oidc_allowed_service_accounts", "oidc_internal_service_accounts"):
            if ak in auth_out:
                raw_sas = auth_out.get(ak)
                auth_out[ak] = [e.strip().lower() for e in raw_sas if isinstance(e, str) and valid_email(e)] if isinstance(raw_sas, list) else []
        if "oidc_default_scopes" in auth_out:
            raw_ds = auth_out.get("oidc_default_scopes")
            if isinstance(raw_ds, list):
                auth_out["oidc_default_scopes"] = _clean_auth_scopes(raw_ds, "auth.oidc_default_scopes")
            else:
                LOG.warning("Resetting invalid auth.oidc_default_scopes to empty list")
                auth_out["oidc_default_scopes"] = []
        if "oidc_sa_scopes" in auth_out:
            raw_map = auth_out.get("oidc_sa_scopes")
            clean_map: dict[str, list[str]] = {}
            if isinstance(raw_map, dict):
                for raw_sa, raw_sc in raw_map.items():
                    if not isinstance(raw_sa, str) or not valid_email(raw_sa):
                        continue
                    sa_norm = raw_sa.strip().lower()
                    if isinstance(raw_sc, list):
                        clean_map[sa_norm] = _clean_auth_scopes(raw_sc, "auth.oidc_sa_scopes")
                    elif isinstance(raw_sc, str):
                        sc_s = raw_sc.strip()
                        if not sc_s or sc_s.lower() == "none":
                            clean_map[sa_norm] = []
                        else:
                            parts = sc_s.split("+") if "+" in sc_s else _split_csv(sc_s)
                            clean_map[sa_norm] = _clean_auth_scopes(parts, "auth.oidc_sa_scopes")
            elif raw_map is not None:
                LOG.warning("Resetting invalid auth.oidc_sa_scopes to empty mapping")
            auth_out["oidc_sa_scopes"] = clean_map
        if "cloud_run_invoker_iam" in auth_out:
            auth_out["cloud_run_invoker_iam"] = _bool_cfg(auth_out["cloud_run_invoker_iam"], False)
        if "allow_local_insecure" in auth_out:
            auth_out["allow_local_insecure"] = _bool_cfg(auth_out["allow_local_insecure"], False)

    caps_out = out["caps"]
    if caps_out.get("usage_source") not in USAGE_SOURCES:
        LOG.warning("Resetting invalid caps.usage_source to default 'auto'")
        caps_out["usage_source"] = DEFAULTS["caps"]["usage_source"]
    if caps_out.get("group_resolution") not in GROUP_RESOLUTIONS:
        LOG.warning("Resetting invalid caps.group_resolution to default 'priority'")
        caps_out["group_resolution"] = DEFAULTS["caps"]["group_resolution"]
    if caps_out.get("cap_scope", "total") not in ("total", "per_project"):
        LOG.warning("Resetting invalid caps.cap_scope to default 'total'")
        caps_out["cap_scope"] = "total"
    if caps_out.get("service_account_caps", "explicit_only") not in ("explicit_only", "inherit"):
        LOG.warning("Resetting invalid caps.service_account_caps to default 'explicit_only'")
        caps_out["service_account_caps"] = "explicit_only"
    if caps_out.get("period") not in PERIODS + ("wtu_cycle",):
        caps_out["period"] = "monthly"
    if caps_out.get("window") not in WINDOWS:
        caps_out["window"] = "calendar"
    if caps_out.get("enforcement_mode") not in ENFORCEMENT_MODES:
        LOG.warning("Resetting invalid caps.enforcement_mode to default 'manual'")
        caps_out["enforcement_mode"] = DEFAULTS["caps"]["enforcement_mode"]
    if caps_out.get("enforcement_backend") not in ENFORCEMENT_BACKENDS:
        LOG.warning("Resetting invalid caps.enforcement_backend to default 'iam_deny'")
        caps_out["enforcement_backend"] = DEFAULTS["caps"]["enforcement_backend"]
    if caps_out.get("deny_attachment") not in DENY_ATTACHMENTS:
        caps_out["deny_attachment"] = "projects"
    if "default_block_services" in caps_out:
        raw_dbs = caps_out.get("default_block_services")
        clean_dbs = [x for x in normalize_services(raw_dbs) if x in VALID_SERVICES] if isinstance(raw_dbs, (list, tuple)) else []
        caps_out["default_block_services"] = clean_dbs or list(VALID_SERVICES)
    raw_ms = caps_out.get("metered_surfaces")
    ms_was_reset = False
    if isinstance(raw_ms, (list, tuple)):
        clean_ms = [x for x in normalize_services(raw_ms) if x in VALID_SERVICES]
        if clean_ms:
            caps_out["metered_surfaces"] = clean_ms
        else:
            LOG.warning("Resetting invalid caps.metered_surfaces to default %s", list(VALID_SERVICES))
            caps_out["metered_surfaces"] = list(VALID_SERVICES)
            ms_was_reset = True
    else:
        LOG.warning("Resetting invalid caps.metered_surfaces to default %s", list(VALID_SERVICES))
        caps_out["metered_surfaces"] = list(VALID_SERVICES)
        ms_was_reset = True
    if caps_out.get("usage_source") == "logging":
        raw_env_ms = (environ or {}).get("METERED_SURFACES") if isinstance(environ, dict) or hasattr(environ, "get") else None
        env_ms_explicit = bool(isinstance(raw_env_ms, str) and [x for x in normalize_services(_split_csv(raw_env_ms)) if x in VALID_SERVICES])
        if metered_surfaces_explicit is True and not ms_was_reset:
            is_ms_explicit = True
        elif metered_surfaces_explicit is False or ms_was_reset:
            is_ms_explicit = False
        else:
            is_ms_explicit = env_ms_explicit or caps_out["metered_surfaces"] != list(VALID_SERVICES)
        if not is_ms_explicit and "gemini_enterprise" in caps_out["metered_surfaces"]:
            caps_out["metered_surfaces"] = [s for s in caps_out["metered_surfaces"] if s != "gemini_enterprise"]
    raw_vle = str(caps_out.get("vertex_logging_endpoint") or "").strip().rstrip("/")
    if not valid_vertex_logging_endpoint(raw_vle, environ):
        if raw_vle:
            LOG.warning("Resetting invalid caps.vertex_logging_endpoint to default")
        caps_out["vertex_logging_endpoint"] = DEFAULTS["caps"]["vertex_logging_endpoint"]
    else:
        caps_out["vertex_logging_endpoint"] = raw_vle
    raw_aln = caps_out.get("audit_log_name")
    if not (isinstance(raw_aln, str) and raw_aln.strip() and LOG_NAME_RE.fullmatch(raw_aln.strip())):
        if raw_aln not in (None, ""):
            LOG.warning("Resetting invalid caps.audit_log_name to default")
        caps_out["audit_log_name"] = DEFAULTS["caps"]["audit_log_name"]
    else:
        caps_out["audit_log_name"] = raw_aln.strip()
    raw_pid = caps_out.get("deny_policy_id")
    if not (isinstance(raw_pid, str) and DENY_POLICY_ID_RE.fullmatch(raw_pid)):
        if raw_pid not in (None, ""):
            LOG.warning("Resetting invalid caps.deny_policy_id to default (must be gcp-ai-caps-*, <= 59 chars, not project-cap)")
        caps_out["deny_policy_id"] = DEFAULTS["caps"]["deny_policy_id"]
    raw_overflow = caps_out.get("deny_overflow", True)
    caps_out["deny_overflow"] = _parse_bool(raw_overflow) if isinstance(raw_overflow, str) else bool(raw_overflow)
    raw_tkey = str(caps_out.get("deny_overflow_tag_key") or "").strip()
    if raw_tkey and not DENY_OVERFLOW_TAG_KEY_RE.fullmatch(raw_tkey):
        LOG.warning("Ignoring invalid caps.deny_overflow_tag_key (expected <org_id>/<tag_short_name>)")
        caps_out["deny_overflow_tag_key"] = ""
    else:
        caps_out["deny_overflow_tag_key"] = raw_tkey
    caps_out["deny_shard_principals"] = max(25, min(2500, _int_env(
        caps_out.get("deny_shard_principals"), DEFAULTS["caps"]["deny_shard_principals"], "caps.deny_shard_principals")))
    caps_out["deny_shard_bytes"] = max(8000, min(250000, _int_env(
        caps_out.get("deny_shard_bytes"), DEFAULTS["caps"]["deny_shard_bytes"], "caps.deny_shard_bytes")))
    caps_out["deny_resource_bytes"] = max(50000, min(350000, _int_env(
        caps_out.get("deny_resource_bytes"), DEFAULTS["caps"]["deny_resource_bytes"], "caps.deny_resource_bytes")))
    if caps_out["deny_shard_bytes"] > caps_out["deny_resource_bytes"]:
        LOG.warning("Clamping caps.deny_shard_bytes (%d) to caps.deny_resource_bytes (%d)",
                    caps_out["deny_shard_bytes"], caps_out["deny_resource_bytes"])
        caps_out["deny_shard_bytes"] = caps_out["deny_resource_bytes"]
    caps_out["deny_capacity_reserve"] = max(0, min(2500, _int_env(
        caps_out.get("deny_capacity_reserve"), DEFAULTS["caps"]["deny_capacity_reserve"], "caps.deny_capacity_reserve")))
    if not RESET_TIME_RE.match(str(caps_out.get("reset_time") or "")):
        caps_out["reset_time"] = "00:00"
    for ck, lo, hi in (("max_log_entries", 1, 500_000), ("bq_settle_seconds", 0, 86_400),
                       ("reset_weekday", 0, 6), ("reset_day", 1, 31), ("cycle_days", 1, 366),
                       ("change_budget_min", 0, 1_000_000), ("surge_guard_min", 0, 1_000_000),
                       ("token_cap", 0, 10**18), ("request_cap", 0, 10**15)):
        if ck in caps_out:
            raw_v = caps_out.get(ck)
            default_v = DEFAULTS["caps"][ck]
            caps_out[ck] = default_v if isinstance(raw_v, bool) else max(lo, min(hi, _int_env(raw_v, default_v, "caps." + ck)))
    for ck, lo, hi in (("change_budget_ratio", 0.0, 1.0), ("surge_guard_ratio", 0.0, 1.0),
                       ("cost_cap", 0.0, None), ("credit_per_user_month", 0.0, None)):
        if ck in caps_out:
            caps_out[ck] = _float_cfg(caps_out.get(ck), DEFAULTS["caps"][ck], "caps." + ck, lo=lo, hi=hi)
    raw_ccur = str(caps_out.get("currency", "USD") or "USD").strip().upper()
    if CURRENCY_RE.fullmatch(raw_ccur):
        caps_out["currency"] = raw_ccur
    else:
        LOG.warning("Resetting invalid caps.currency to default 'USD'")
        caps_out["currency"] = "USD"
    if "webhook_thresholds" in caps_out:
        raw_wt = caps_out.get("webhook_thresholds")
        if isinstance(raw_wt, list):
            clean_wt = []
            for item in raw_wt:
                if isinstance(item, bool):
                    continue
                iv = _int_env(item, -1, "caps.webhook_thresholds")
                if 1 <= iv <= 1000 and iv not in clean_wt:
                    clean_wt.append(iv)
            caps_out["webhook_thresholds"] = clean_wt
        else:
            LOG.warning("Resetting invalid caps.webhook_thresholds to default")
            caps_out["webhook_thresholds"] = list(DEFAULTS["caps"]["webhook_thresholds"])
    raw_ej = caps_out.get("enforcement_job", "")
    if raw_ej and not (isinstance(raw_ej, str) and ENFORCEMENT_JOB_RE.fullmatch(raw_ej)):
        LOG.warning("Resetting invalid caps.enforcement_job to empty")
        caps_out["enforcement_job"] = ""
    if caps_out.get("chargeback_allocation_mode", "credit_share") not in ("credit_share", "list"):
        LOG.warning("Resetting invalid caps.chargeback_allocation_mode to default 'credit_share'")
        caps_out["chargeback_allocation_mode"] = "credit_share"

    hub_out = out.get("hub")
    if isinstance(hub_out, dict):
        raw_oid = str(hub_out.get("org_id") or "").strip().removeprefix("organizations/")
        if raw_oid and not SCOPE_ID_RE.fullmatch(raw_oid):
            LOG.warning("Resetting invalid hub.org_id to empty")
            hub_out["org_id"] = ""
        else:
            hub_out["org_id"] = raw_oid
        raw_cid = str(hub_out.get("customer_id") or "").strip()
        if raw_cid and not re.fullmatch(r"C[A-Za-z0-9]{4,32}", raw_cid):
            LOG.warning("Resetting invalid hub.customer_id to empty")
            hub_out["customer_id"] = ""
        else:
            hub_out["customer_id"] = raw_cid

    models_out = out.get("models")
    if isinstance(models_out, dict):
        if models_out.get("violation_action") not in MODEL_VIOLATION_ACTIONS:
            LOG.warning("Resetting invalid models.violation_action to default 'notify'")
            models_out["violation_action"] = DEFAULTS["models"]["violation_action"]
        if models_out.get("violation_block_scope", "project") not in ("project", "all"):
            LOG.warning("Resetting invalid models.violation_block_scope to default 'project'")
            models_out["violation_block_scope"] = "project"
        for mk, lo, hi in (("violation_block_minutes", 0, 525600), ("max_policy_values", 1, 5000),
                           ("catalog_ttl_seconds", 0, 86400 * 7)):
            if mk in models_out:
                raw_v = models_out.get(mk)
                default_v = DEFAULTS["models"][mk]
                models_out[mk] = default_v if isinstance(raw_v, bool) else max(lo, min(hi, _int_env(raw_v, default_v, "models." + mk)))
        if "policy_scopes" in models_out:
            raw_ps = models_out.get("policy_scopes")
            clean_ps = [s for s in raw_ps if s in MODEL_POLICY_SCOPE_TYPES] if isinstance(raw_ps, list) else []
            models_out["policy_scopes"] = clean_ps or ["projects"]
        if "allow_org_policy_writes" in models_out:
            models_out["allow_org_policy_writes"] = _bool_cfg(models_out["allow_org_policy_writes"], True)

    quotas_out = out.get("quotas")
    if isinstance(quotas_out, dict):
        for qk, lo, hi in (("headroom_warn_pct", 1, 100), ("max_projects_per_call", 1, 200),
                           ("max_bulk_projects", 1, 200)):
            if qk in quotas_out:
                raw_v = quotas_out.get(qk)
                default_v = DEFAULTS["quotas"][qk]
                quotas_out[qk] = default_v if isinstance(raw_v, bool) else max(lo, min(hi, _int_env(raw_v, default_v, "quotas." + qk)))

    wtu_out = out.get("wtu")
    if isinstance(wtu_out, dict):
        for wk, lo, hi in (("lookback_hours", 1, 8760), ("alignment_seconds", 60, 86400),
                           ("limit_lookback_hours", 1, 8760), ("forecast_hours", 1, 720),
                           ("cache_ttl_seconds", 0, 86400), ("max_projects", 1, 500)):
            if wk in wtu_out:
                raw_v = wtu_out.get(wk)
                default_v = DEFAULTS["wtu"][wk]
                wtu_out[wk] = default_v if isinstance(raw_v, bool) else max(lo, min(hi, _int_env(raw_v, default_v, "wtu." + wk)))

    readiness_out = out.get("readiness")
    if isinstance(readiness_out, dict):
        for rk, lo, hi in (("cache_ttl_seconds", 0, 86400), ("max_projects", 1, 200)):
            if rk in readiness_out:
                raw_v = readiness_out.get(rk)
                default_v = DEFAULTS["readiness"][rk]
                readiness_out[rk] = default_v if isinstance(raw_v, bool) else max(lo, min(hi, _int_env(raw_v, default_v, "readiness." + rk)))
    return out


def load_config(environ=None, config_path: str | None = None) -> dict:
    env = os.environ if environ is None else environ
    cfg = copy.deepcopy(DEFAULTS)
    root = repo_root()
    default_yaml = os.path.abspath(os.path.join(root, "config.yaml"))
    files = [config_path] if config_path else [
        os.path.join(root, "config.yaml"),
        os.path.join(root, "config.local.yaml"),
    ]
    ms_explicit = False
    for path in files:
        if path:
            layer = _load_yaml_file(path)
            if layer:
                layer_caps = layer.get("caps")
                if isinstance(layer_caps, dict) and "metered_surfaces" in layer_caps:
                    if os.path.abspath(path) != default_yaml:
                        ms_explicit = True
                    else:
                        raw_def_ms = layer_caps.get("metered_surfaces")
                        if isinstance(raw_def_ms, (list, tuple)):
                            norm_def_ms = [x for x in normalize_services(raw_def_ms) if x in VALID_SERVICES]
                            if norm_def_ms and norm_def_ms != list(VALID_SERVICES):
                                ms_explicit = True
                cfg = deep_merge(cfg, layer)
    cfg = _apply_env(cfg, env)
    raw_env_ms = env.get("METERED_SURFACES")
    if isinstance(raw_env_ms, str) and [x for x in normalize_services(_split_csv(raw_env_ms)) if x in VALID_SERVICES]:
        ms_explicit = True
    if env.get("K_SERVICE") and cfg["auth"].get("allow_local_insecure"):
        raise ValueError("ALLOW_LOCAL_INSECURE is refused on Cloud Run")
    return finalize(cfg, environ=env, metered_surfaces_explicit=ms_explicit)
