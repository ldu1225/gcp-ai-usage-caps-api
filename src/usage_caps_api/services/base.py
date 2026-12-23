"""Request context, multi-project Log Router (BigQuery sink) source resolution, and SQL helpers.

Costs are always computed from log token counts x official Cloud Billing Catalog SKU prices; the Cloud Billing
export is intentionally never read (many enterprises cannot grant access to it)."""

from __future__ import annotations

import datetime as dt
import decimal
import logging
import os
import threading

from .. import config
from ..gcp import GcpError
from ..httpkit import ApiError, iso_z
from ..schema import MultiTableSource
from ..timeutil import parse_rfc3339

LOG = logging.getLogger("usage_caps_api.services")

AUDIT_DATA_ACCESS = "cloudaudit_googleapis_com_data_access"
GE_MESSAGE = "discoveryengine_googleapis_com_gen_ai_user_message"
GE_ACTIVITY = "discoveryengine_googleapis_com_gemini_enterprise_user_activity"
AGY_SINK = "businessaicode_googleapis_com_inference_response"
VERTEX_INFERENCE_SINK = "aiplatform_googleapis_com_inference_request"
DEFAULT_REST_FANOUT_LIMIT = 25


def num(value, default=0):
    if value is None:
        return default
    if isinstance(value, decimal.Decimal):
        return float(value)
    return value


def to_int(value) -> int:
    value = num(value, 0)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def to_float(value) -> float | None:
    value = num(value, None)
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def ratio(numerator, denominator, digits: int = 4) -> float | None:
    if numerator is None or denominator in (None, 0):
        return None
    return round(float(numerator) / float(denominator), digits)


def iso(value) -> str | None:
    return iso_z(value)


def human_sql(col: str) -> str:
    return ("(%s LIKE '%%@%%' AND NOT ENDS_WITH(%s, '.gserviceaccount.com') AND NOT STARTS_WITH(%s, 'principal://'))"
            % (col, col, col))


def bucket_sql(ts: str) -> str:
    return ("DATE_ADD(@start_date, INTERVAL DIV(DATE_DIFF(DATE(%s, @tz), @start_date, DAY), @bucket_days) "
            "* @bucket_days DAY)" % ts)


def range_params(rng) -> dict:
    lo = (rng.start - dt.timedelta(days=1)).strftime("%Y%m%d")
    hi = (rng.end + dt.timedelta(days=1)).strftime("%Y%m%d")
    return {
        "start_ts": rng.start_ts(),
        "end_ts": rng.end_ts(),
        "tz": rng.tz_name,
        "start_date": rng.start,
        "bucket_days": rng.bucket_days,
        "sfx_start": lo,
        "sfx_end": hi,
    }


def discovery_host(location: str) -> str:
    return ("https://discoveryengine.googleapis.com" if location == "global"
            else "https://%s-discoveryengine.googleapis.com" % location)


def discovery_locations(ctx) -> list[str]:
    locs = ctx.ws.get("discovery_engine_locations") or ["global"]
    return [loc for loc in locs if config.LOCATION_RE.match(loc or "")]


class Ctx:
    """Per-request execution context."""

    def __init__(self, app, cfg: dict, caller, *, params=None, path_params=None, body=None, rng=None, version: int = 1,
                 headers=None):
        self.app = app
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items() if v is not None}
        self.config = cfg
        self.caller = caller
        self.params = dict(params or {})
        self.path_params = dict(path_params or {})
        self.body = dict(body or {}) if isinstance(body, dict) else {}
        self.range = rng
        self.version = version
        self.warnings: list[dict] = []
        self.sources: set[str] = set()
        self.degraded: set[str] = set()
        self.deny_quota_patience = False
        self._lock = threading.Lock()
        self._dataset_failed: dict[str, bool] = {}
        self._tz_name: str | None = None

    def child(self, *, params=None, path_params=None, body=None, rng=None) -> "Ctx":
        return self.__class__(
            self.app, self.config, self.caller,
            params=self.params if params is None else params,
            path_params=self.path_params if path_params is None else path_params,
            body=self.body if body is None else body,
            rng=self.range if rng is None else rng,
            version=self.version,
            headers=self.headers,
        )

    def absorb(self, other: "Ctx"):
        with self._lock:
            self.sources |= other.sources
            self.degraded |= other.degraded
            for w in other.warnings:
                if w not in self.warnings:
                    self.warnings.append(w)

    @property
    def gcp(self):
        return self.app.gcp

    @property
    def store(self):
        return self.app.store

    @property
    def registry(self):
        return self.app.registry

    @property
    def ws(self) -> dict:
        return self.config["workspace"]

    @property
    def project(self) -> str:
        return self.ws["project_id"]

    @property
    def quota_project(self) -> str:
        return config.quota_project(self.config)

    def invalidate_tz_cache(self) -> None:
        self._tz_name = None
        cache = getattr(self.app, "cache", None)
        if cache is not None:
            cache.clear("workspace_timezone")

    @property
    def tz_name(self) -> str:
        cached = self._tz_name
        if cached is not None:
            return cached
        fallback = self.ws.get("timezone") or "UTC"
        store = getattr(self.app, "store", None)
        if store is None:
            self._tz_name = fallback
            return fallback
        cache = getattr(self.app, "cache", None)
        cache_key = ("workspace_timezone", self.version)
        gens_map = getattr(store, "_gens", None)
        gen_entry = gens_map.get("policy") if isinstance(gens_map, dict) else None
        local_gen = gen_entry[0] if isinstance(gen_entry, tuple) and gen_entry else None
        override = None
        if cache is not None:
            hit, val = cache.get(cache_key)
            if hit and isinstance(val, tuple) and len(val) == 2:
                cached_gen, cached_override = val
                if local_gen is None or cached_gen == local_gen:
                    override = cached_override
        if override is None:
            override = ""
            try:
                doc, gen = store.load("policy")
                pol = doc.get("policy") if isinstance(doc, dict) and isinstance(doc.get("policy"), dict) else {}
                raw_override = pol.get("workspace_timezone")
                cand = raw_override.strip() if isinstance(raw_override, str) else ""
                if cand and config.valid_timezone(cand):
                    override = cand
                if cache is not None:
                    ttl = float(getattr(store, "read_ttl", 15.0) or 15.0)
                    cache.set(cache_key, (gen, override), ttl)
            except Exception:  # pylint: disable=broad-except
                override = ""
        tz = override if (override and config.valid_timezone(override)) else fallback
        self._tz_name = tz
        return tz

    @property
    def audit_dataset(self) -> str:
        return self.ws.get("audit_dataset") or "ge_analytics"

    @property
    def central_audit_project(self) -> str:
        val = (self.ws.get("audit_project") or "").strip().lower()
        return val if config.valid_project(val) else ""

    @property
    def max_bytes(self) -> int:
        return int((self.config.get("bigquery") or {}).get("max_bytes_billed") or 20_000_000_000)

    @property
    def excluded_patterns(self) -> list[str]:
        return list((self.config.get("pricing") or {}).get("excluded_sku_patterns") or config.MANDATORY_EXCLUDED_SKU_PATTERNS)

    @property
    def selected_project(self) -> str:
        raw = (self.params.get("project") or "all").strip().lower()
        if not raw or raw == "all":
            return "all"
        if not config.valid_project(raw):
            raise ApiError("bad_request", "Parameter 'project' must be 'all' or a valid GCP project ID.")
        return raw

    @property
    def excluded_projects(self) -> set[str]:
        return {
            p.strip().lower()
            for p in (self.ws.get("excluded_projects") or ())
            if isinstance(p, str) and config.valid_project(p.strip().lower())
        }

    @property
    def all_projects(self) -> list[str]:
        """All workspace projects: primary + configured + folder/org scope + optional CRM search,
        minus `workspace.excluded_projects`."""
        from . import scope as scope_svc
        out: list[str] = []
        seen: set[str] = set()
        excluded = self.excluded_projects

        def add(pid):
            if isinstance(pid, str):
                p = pid.strip().lower()
                if config.valid_project(p) and p not in seen and p not in excluded:
                    seen.add(p)
                    out.append(p)

        add(self.project)
        for p in self.ws.get("projects") or []:
            add(p)
        if scope_svc.scope_spec(self) is not None:
            found = scope_svc.discover(self)
            for item in (found or {}).get("projects") or []:
                add(item.get("id"))
        elif self.ws.get("scan_all_projects", True) and scope_svc.is_live(self):
            for p in scope_svc.crm_quick_search(self):
                add(p)
        return out

    @property
    def projects(self) -> list[str]:
        all_p = self.all_projects
        sel = self.selected_project
        if sel != "all":
            if sel not in all_p:
                raise ApiError("bad_request", "Project '%s' is not in the configured workspace scope." % sel)
            return [sel]
        return all_p

    def bounded_projects(self, limit: int = DEFAULT_REST_FANOUT_LIMIT, *, extra=(),
                         candidates: list[str] | None = None) -> tuple[list[str], int, bool]:
        """Prioritizes hub + `extra` + explicit `workspace.projects` + remaining projects, capped at `limit`.

        Returns `(selected_projects, total_projects, truncated)` so heavy per-project REST fan-out never explodes on
        50-500+ project orgs while explicit single-project queries remain completely unbounded."""
        all_p = list(self.all_projects) if candidates is None else list(candidates)
        total = len(all_p)
        lim = max(1, int(limit or DEFAULT_REST_FANOUT_LIMIT))
        if total <= lim:
            return all_p, total, False
        allowed = set(all_p)
        out: list[str] = []
        seen: set[str] = set()

        def _add(pid):
            p = str(pid or "").strip().lower()
            if p and p in allowed and p not in seen:
                seen.add(p)
                out.append(p)

        _add(self.project)
        for p in extra or ():
            _add(p)
        for p in self.ws.get("projects") or ():
            _add(p)
        for p in all_p:
            if len(out) >= lim:
                break
            _add(p)
        selected = out[:lim]
        return selected, total, total > len(selected)

    # -- Notices -----------------------------------------------------------------
    def add_source(self, label: str):
        with self._lock:
            self.sources.add(label)

    def warn(self, source: str, code: str, message: str):
        item = {"source": source, "code": code, "message": message}
        with self._lock:
            if item not in self.warnings:
                self.warnings.append(item)

    def warn_error(self, source: str, err: Exception, what: str):
        kind = getattr(err, "kind", "upstream_error")
        with self._lock:
            self.degraded.add(source)
        self.warn(source, kind, "%s could not be read (%s)." % (what, kind))

    # -- GCP helpers -------------------------------------------------------------
    def rest(self, method: str, url: str, *, params=None, json_body=None, data=None, headers=None,
             timeout: int = 30, expect_json: bool = True):
        payload, _ = self.gcp.request(
            method, url, quota_project=self.quota_project, params=params, json_body=json_body,
            data=data, headers=headers, timeout=timeout, expect_json=expect_json,
        )
        return payload

    def query(self, sql: str, params=None, module: str = "usage", max_rows: int | None = None) -> list[dict]:
        res = self.gcp.query(
            sql, params or {}, quota_project=self.quota_project, module=module,
            max_bytes=self.max_bytes, max_rows=max_rows,
        )
        return res.rows

    def run(self, tasks: dict) -> dict:
        return self.gcp.run_parallel(tasks)

    def memo(self, namespace: str, key, fn, ttl: float | None = None):
        ttl_s = ttl if ttl is not None else float((self.config.get("server") or {}).get("cache_ttl_seconds") or 120)
        cache = getattr(self.app, "cache", None)
        if cache is None or ttl_s <= 0:
            return fn(self)
        full_key = (namespace, self.version, key)
        val, _ = cache.get_or_compute(full_key, ttl_s, lambda: fn(self))
        return val

    # -- Log Router BigQuery table resolution --------------------------------------
    def audit_source(self, prefix: str, *, optional: bool = False, fresh: bool = False):
        """Resolves a Log Router BigQuery table across central or per-project audit datasets."""
        dataset = self.audit_dataset
        if not config.valid_dataset(dataset):
            return None
        central = self.central_audit_project
        projects = self.projects
        if central:
            sel = self.selected_project
            scope_type = (self.ws.get("scope_type") or "projects").strip().lower()
            scan_all = bool(self.ws.get("scan_all_projects", True))
            excluded = sorted(self.excluded_projects)
            # Omit the truncated 300-ID IN(...) allowlist on central org-aggregated datasets when querying all
            # projects so projects #301+ are never silently dropped (apply NOT IN(excluded) only when configured).
            unbounded_central = (sel == "all" and (scope_type == "organization" or (scope_type == "projects" and scan_all)))
            if not unbounded_central and not projects:
                return None
            filter_projects = None if unbounded_central else projects
            exclude_projects = excluded if (unbounded_central and excluded) else None
            try:
                src = self.registry.resolve(
                    central, dataset, prefix, quota_project=self.quota_project,
                    max_bytes=self.max_bytes, filter_projects=filter_projects,
                    exclude_projects=exclude_projects, fresh=fresh,
                )
            except GcpError as err:
                if not optional or err.kind in ("denied", "timeout", "unavailable"):
                    self.warn_error("bigquery:%s.%s" % (central, dataset), err, "Audit dataset")
                return None
            return src
        scan_projects, total_p, truncated_p = self.bounded_projects(DEFAULT_REST_FANOUT_LIMIT, candidates=projects)
        if truncated_p:
            self.warn("bigquery", "per_project_datasets_truncated",
                      "Per-project dataset scan capped at %d of %d projects; configure a central audit dataset "
                      "(AUDIT_PROJECT_ID) for full org-wide coverage." % (len(scan_projects), total_p))
        active = [pid for pid in scan_projects if not self._dataset_failed.get(pid)]
        tasks = {
            pid: (lambda p=pid: self.registry.resolve(p, dataset, prefix, quota_project=self.quota_project,
                                                      max_bytes=self.max_bytes, fresh=fresh))
            for pid in active
        }
        outcomes = self.run(tasks) if tasks else {}
        found = []
        for pid in active:
            ok, val = outcomes.get(pid, (False, None))
            if ok:
                if val is not None:
                    found.append(val)
            elif isinstance(val, GcpError):
                if val.kind in ("not_found", "denied"):
                    self._dataset_failed[pid] = True
                if (not optional and pid == self.project) or val.kind in ("denied", "timeout", "unavailable"):
                    self.warn_error("bigquery:%s.%s" % (pid, dataset), val, "Audit dataset")
        if not found:
            return None
        return found[0] if len(found) == 1 else MultiTableSource(found)


def parse_rfc3339_safe(value):
    return parse_rfc3339(value)
