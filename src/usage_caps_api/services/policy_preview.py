"""POST /v1/caps/policy/preview: what a change would do, without saving anything.

The preview applies the change to an in-memory copy of the stored documents and then runs the enforcement code itself
(`caps.prepare_cycle`, `caps.evaluate_cycle`, the model rule evaluation and the project cap evaluation) on that copy.
There is no second implementation that could disagree with a real run.

Reads go to the real store, logs and IAM. Writes cannot leave the process: the copy keeps every document write, audit
entries and webhooks are switched off, and any other call that would change Google Cloud is refused.

`determinate: false` means the data is not good enough to say what would happen. The lists are then only what could be
seen, and an empty list must not be read as "nobody is affected".
"""

from __future__ import annotations

import copy
import json

from .. import config, identity
from ..cache import TTLCache
from ..gcp import GcpError
from ..httpkit import ApiError
from . import caps, deny_capacity, enforcers, groups, limits, protection, sa_exposure, sa_impact, spend_caps, user_model_rules
from .base import Ctx

MAX_ROWS = 500
REUSE_SECONDS = 30.0    # how old usage and deny policies in a preview can be
# Lookups that do not depend on the change being previewed may reuse the process cache (project discovery, prices).
_SHARED_NAMESPACES = frozenset(("crm_quick_search", "scope_discovery", "deny_ancestry", "org_deny_probe",
                                "crm_customer_id", "token_prices"))
_READ_POSTS = (":list", ":getIamPolicy", ":testIamPermissions", ":search", ":query", ":batchGet", "/queries")
CHANGE_TARGETS = ("user", "group", "group_delete", "project", "user_block", "group_block")
_NOT_POLICY = frozenset(("change", "if_policy_revision", sa_impact.FIELD))


class OverlayStore:
    """The document store as seen by a preview: real reads, writes kept in memory."""

    durable = False

    def __init__(self, base):
        self._base = base
        self._docs: dict[str, tuple[dict, int]] = {}
        self._gens: dict = {}
        self.read_ttl = getattr(base, "read_ttl", 15.0)

    @property
    def kind(self) -> str:
        return self._base.kind

    @property
    def location(self) -> str:
        return self._base.location

    def load(self, name: str, fresh: bool = False) -> tuple[dict, int]:
        if name in self._docs:
            doc, gen = self._docs[name]
            return copy.deepcopy(doc), gen
        return self._base.load(name, fresh=True) if fresh else self._base.load(name)

    def mutate(self, name: str, fn, attempts: int = 8):  # pylint: disable=unused-argument
        doc, gen = self.load(name, fresh=True)
        result = fn(doc)
        self._docs[name] = (doc, gen + 1)
        return result

    def generation(self, name: str, *_args, **_kwargs):
        return self._docs[name][1] if name in self._docs else self._base.generation(name)

    def clear_cache(self, name: str | None = None):
        self._base.clear_cache(name)


class PreviewCache(TTLCache):
    """Usage that one preview read serves the previews of the next REUSE_SECONDS too (it does not depend on the change).
    Cloud Logging allows 60 reads per minute; without this a few previews would use up what the enforcement run needs."""

    def __init__(self, base):
        super().__init__(1024)
        self._shared = base

    def get(self, key):
        found, value = super().get(key)
        if not found and self._shared is not None and isinstance(key, tuple) and key:
            if key[0] in _SHARED_NAMESPACES:
                return self._shared.get(key)
            if key[0] == "usage":
                return self._shared.get(("preview",) + key)
        return found, value

    def set(self, key, value, ttl: float):
        super().set(key, value, ttl)
        if self._shared is not None and isinstance(key, tuple) and key:
            if key[0] == "usage":
                self._shared.set(("preview",) + key, value, min(float(ttl or 0), REUSE_SECONDS))
            elif key[0] == "org_deny_probe":        # costs one IAM read; does not depend on the change either
                self._shared.set(key, value, ttl)

    def for_same_data(self) -> "PreviewCache":
        """A cache for a second evaluation of the same moment: shares the usage that was just read, nothing else."""
        twin = PreviewCache(self._shared)
        with self._lock:
            twin._data.update({k: v for k, v in self._data.items() if isinstance(k, tuple) and k and k[0] == "usage"})
        return twin


class DenyReads:
    """Deny policies read by one preview serve the next ones too: IAM v2 allows about 5 reads per minute, and the
    enforcement run needs them. Every client of a simulation uses it (DenyPolicyClient.get). A change of the stored caps
    state, of the project caps or of the ledger (enforcement runs and direct blocks write them) ends the reuse at once."""

    def __init__(self, cache, marks):
        self._cache, self._prefix = cache, ("preview", "deny") + tuple(marks)

    @classmethod
    def of(cls, ctx) -> "DenyReads | None":
        cache, ttl = getattr(ctx.app, "cache", None), (ctx.config.get("server") or {}).get("cache_ttl_seconds")
        if cache is None or (ttl is not None and float(ttl) <= 0):
            return None
        marks = [ctx.store.generation(name, max_age=0)
                 for name in (caps.USER_CAPS_DOC, spend_caps.PROJECT_CAPS_DOC, enforcers.LEDGER_DOC,
                              deny_capacity.LAYOUT_DOC)]
        return None if None in marks else cls(cache, marks)

    def get(self, client, ap: str, pid: str, read) -> dict | None:
        found, value = self._cache.get(self._prefix + (ap, pid))
        if not found:
            stale = len(client.stale_reads)
            value = read()
            if len(client.stale_reads) == stale:
                self._cache.set(self._prefix + (ap, pid), copy.deepcopy(value), REUSE_SECONDS)
        return copy.deepcopy(value)


class SimulationCtx(Ctx):
    """Request context whose side effects stay in memory. `simulation` is checked by audit, webhooks and every code
    path that would start the Enforcer Job or write a deny policy; `rest` refuses whatever is left."""

    simulation = True
    read_only_preview = False
    reuse_usage = True      # one preview reads the logs of one window once (usage.collect_usage)
    confirmation: dict | None = None

    def rest(self, method: str, url: str, **kwargs):
        if method != "GET" and not (method == "POST" and url.split("?", 1)[0].endswith(_READ_POSTS)):
            raise GcpError("denied", message="a preview does not change anything")
        return super().rest(method, url, **kwargs)


def simulate(ctx, *, body: dict | None = None, path_params: dict | None = None) -> SimulationCtx:
    app = copy.copy(ctx.app)
    app.store = OverlayStore(ctx.store)
    app.cache = PreviewCache(getattr(ctx.app, "cache", None))
    app.deny_reads = DenyReads.of(ctx)
    return SimulationCtx(app, ctx.config, ctx.caller, params={}, path_params=path_params, body=body)


# ---------------------------------------------------------------------------
# The proposed change
# ---------------------------------------------------------------------------

def _parse_change(raw) -> dict | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ApiError("bad_request", "Field 'change' must be an object {target, id, method, body}.")
    target = raw.get("target")
    default_method = "DELETE" if target == "group_delete" else "PUT"
    method = str(raw.get("method") or default_method).upper()
    if target not in CHANGE_TARGETS:
        raise ApiError("bad_request", "Field 'change.target' must be one of: %s." % ", ".join(CHANGE_TARGETS))
    if target == "group_delete" and method != "DELETE":
        raise ApiError("bad_request", "Field 'change.method' must be 'DELETE' for target 'group_delete'.")
    if method not in ("PUT", "DELETE") or (method == "DELETE" and target.endswith("_block")):
        raise ApiError("bad_request", "Field 'change.method' must be 'PUT' or 'DELETE' ('PUT' only for blocks).")
    if not isinstance(raw.get("id"), str) or not raw["id"].strip():
        raise ApiError("bad_request", "Field 'change.id' is required (email, group id or project id).")
    if raw.get("body") is not None and not isinstance(raw["body"], dict):
        raise ApiError("bad_request", "Field 'change.body' must be an object.")
    return {"target": target, "method": method, "id": raw["id"].strip(), "body": dict(raw.get("body") or {})}


def _apply_change(sim: SimulationCtx, change: dict) -> dict | None:
    """Runs the real handler of the change on the copy, with its real validation. Returns the confirmation it needs."""
    key = {"user": "email", "user_block": "email", "group": "group_id", "group_delete": "group_id",
           "group_block": "group_id", "project": "project_id"}[change["target"]]
    handler = {
        ("user", "PUT"): caps.put_user_cap, ("user", "DELETE"): caps.delete_user_cap,
        ("group", "PUT"): groups.put_group_cap, ("group", "DELETE"): groups.delete_group_cap,
        ("group_delete", "DELETE"): groups.delete_group,
        ("project", "PUT"): spend_caps.put_project_cap, ("project", "DELETE"): spend_caps.delete_project_cap,
        ("user_block", "PUT"): caps.block_user, ("group_block", "PUT"): groups.block_group,
    }[(change["target"], change["method"])]
    sub = SimulationCtx(sim.app, sim.config, sim.caller, params={}, path_params={key: change["id"]},
                        body=change["body"])
    sub.read_only_preview = True
    handler(sub)
    sim.absorb(sub)
    return sub.confirmation


def _apply_policy(sim: SimulationCtx, body: dict) -> dict | None:
    updates = caps.parse_policy_updates(sim, {k: v for k, v in body.items() if k not in _NOT_POLICY})
    if not updates:
        return None
    if identity.service_account_subjects():
        caps.freeze_service_account_rules(sim)      # as the real write does
    before = caps.effective_policy(sim)
    planned = dict(copy.deepcopy(before), **copy.deepcopy(updates))
    if (identity.service_account_subjects() and caps.service_account_caps(planned) == "inherit"
            and (caps.service_account_caps(before) != "inherit" or caps.tightens(before, planned))):
        sa_impact.require(sim, sa_impact.active_service_accounts(sim), future=True,
                          what="Default caps would block service accounts (service_account_caps=inherit)")
    if planned.get("block_batch_prediction") is True and before.get("block_batch_prediction") is not True:
        accounts = caps.batch_affected_service_accounts(sim)
        if accounts:
            sa_impact.require(sim, accounts, what="Service accounts that are or can be blocked on gemini_platform would "
                                                  "also be unable to create batch prediction jobs")
    caps.save_policy_updates(sim, updates)
    return sim.confirmation


# ---------------------------------------------------------------------------
# Rows
# ---------------------------------------------------------------------------

def _money(row: dict, projects) -> tuple:
    """(cost, limit) to show: the exceeded cost limit when there is one, else the usage in the affected scope."""
    exceeded = [e for e in row.get("exceeded") or [] if e.get("dimension") == "cost" and e.get("limit")]
    exceeded.sort(key=lambda e: (e.get("on_limit") != "block", -(e.get("value") or 0)))
    if exceeded:
        return exceeded[0].get("value"), exceeded[0].get("limit")
    if projects:
        rows = [p for p in row.get("projects") or [] if p["project"] in set(projects)]
        rows.sort(key=lambda p: -(p.get("utilization_pct") or 0))
        if rows:
            return (rows[0].get("usage") or {}).get("estimated_cost"), (rows[0].get("limit") or {}).get("cost_cap")
    return (row.get("usage") or {}).get("estimated_cost"), (row.get("limit") or {}).get("cost_cap")


def _used_projects(row: dict) -> list[str]:
    return sorted(p["project"] for p in row.get("projects") or [] if (p.get("usage") or {}).get("requests"))


def _row(row: dict, *, action: str, services, projects=None, currency: str, **extra) -> dict:
    cost, limit = _money(row, projects)
    wanted = set(services or ())
    return dict({
        "email": row["email"], "uid": row["uid"], "principal_type": row["principal_type"], "action": action,
        "scope": "all" if projects is None else "projects",
        "projects": sorted(projects) if projects is not None else _used_projects(row),
        "services": [s for s in config.VALID_SERVICES if s in wanted],
        "cost": cost, "limit": limit, "currency": currency,
        "reasons": sorted({str(r) for r in row.get("over_cap_reasons") or []}),
        "exceeded": row.get("exceeded") or [],
        "amount_incomplete": bool(row.get("amount_incomplete")),
        "unmetered_requests": row.get("unmetered_requests"),
    }, **extra)


def _denied_now(row: dict) -> tuple[set, list | None]:
    services = set(row.get("blocked_services") or ())
    projects = row.get("blocked_projects") or {}
    if services:
        return services | {s for v in projects.values() for s in v}, None
    return {s for v in projects.values() for s in v}, sorted(projects)


def _target_scope(target: dict | None, key: str = "denied"):
    holds = limits.from_public((target or {}).get(key))
    services = {s for v in holds.values() for s in v}
    return services, limits.scope_projects(holds) if holds else None


def _full_target(row: dict, plan: dict):
    """(services, projects) an identity would be denied once nothing holds the plan back."""
    ex = row.get("_exact")
    if ex is not None:
        t = (ex["target"] if ex["healthy"] else ex["target_degraded"])["total"]
        return {s for v in t.values() for s in v}, limits.scope_projects(t) if t else None
    blocks = row.get("_explicit")
    if blocks:
        return {s for v in blocks.values() for s in v}, limits.scope_projects(blocks)
    scope = row.get("over_scope")
    projects = (plan.get("suspend_projects") or {}).get(row["email"]) or (scope if isinstance(scope, list) else None)
    return set(row.get("_suspend_services") or ()), projects


def _newly_denied(row: dict, services, projects, managed) -> set:
    """Services denied in at least one project where they are not denied now."""
    everywhere, by_project = set(row.get("blocked_services") or ()), row.get("blocked_projects") or {}
    out: set = set()
    for p in (managed if projects is None else projects):
        out |= set(services) - everywhere - set(by_project.get(p) or ())
    return out


def _lifted_elsewhere(row: dict, services, projects, managed) -> dict[str, set]:
    """{project: services} denied now that the new target of a blocked identity no longer contains."""
    everywhere, by_project = set(row.get("blocked_services") or ()), row.get("blocked_projects") or {}
    out = {}
    for p in managed:
        target = set(services) if (projects is None or p in projects) else set()
        gone = (everywhere | set(by_project.get(p) or ())) - target
        if gone:
            out[p] = gone
    return out


def _counts(rows: list[dict]) -> dict:
    out = {"user": 0, "service_account": 0, "workforce": 0}
    for r in rows:
        out[r["principal_type"]] = out.get(r["principal_type"], 0) + 1
    return out


# ---------------------------------------------------------------------------
# Preview
# ---------------------------------------------------------------------------

_SURFACE_WARN_TOKENS = {
    "antigravity": ("antigravity", "businessaicode", "agy"),
    "gemini_platform": ("gemini_platform", "gemini platform", "vertex", "aiplatform"),
    "gemini_enterprise": ("gemini_enterprise", "gemini enterprise", "discoveryengine"),
}
_BENIGN_WARN_CODES = frozenset(("logging_mode_scale_limit", "webhook_host_unresolved", "incomplete_deny_coverage"))


def _surface_degraded_or_warned(res, svc: str, warnings=(), ctx_degraded=()) -> bool:
    degraded = [str(d or "").lower() for d in (getattr(res, "degraded", None) or ())]
    degraded.extend(str(d or "").lower() for d in (ctx_degraded or ()))
    tokens = _SURFACE_WARN_TOKENS.get(svc, (svc,))
    for d in degraded:
        if d in (svc, "bigquery", "logging", "api:logging.entries"):
            return True
        if any(t in d for t in tokens):
            return True
    for w in (warnings or ()):
        if not isinstance(w, dict):
            continue
        code = str(w.get("code") or "")
        if code in _BENIGN_WARN_CODES:
            continue
        src = str(w.get("source") or "").lower()
        msg = str(w.get("message") or "").lower()
        if src == svc or any(t in src or t in msg for t in tokens):
            return True
    return False


def _telemetry_reasons(internal: dict, users: list[dict], *, ctx=None, usage_source: str | None = None) -> list[str]:
    usage, metering = internal["usage"], internal["metering"]
    cfg = (getattr(ctx, "config", None) or {}) if ctx is not None else {}
    eff_source = usage_source
    if not eff_source:
        eff_source = (
            (cfg.get("caps") or {}).get("usage_source")
            or (cfg.get("usage") or {}).get("source")
            or (internal.get("policy") or {}).get("usage_source")
            or ""
        )
    is_logging = str(eff_source or "").strip().lower() == "logging"
    warnings = list(getattr(ctx, "warnings", None) or ()) if ctx is not None else []
    ctx_degraded = list(getattr(ctx, "degraded", None) or ()) if ctx is not None else []
    out = []
    parts = [(usage, sorted(metering.metered))]
    if metering.extra is not None:
        parts.append((metering.extra, sorted(metering.extra_services)))
    global_metered = set(metering.metered)

    def _rule_counts_ge_req(rule, default_metered: set[str]) -> bool:
        if not isinstance(rule, dict):
            return False
        rm = set(rule.get("metered_services")) if rule.get("metered_services") is not None else default_metered
        if int(rule.get("request_cap") or 0) > 0 and "gemini_enterprise" in rm:
            return True
        for sname, sc in (rule.get("service_caps") or {}).items():
            if config.normalize_service(sname) == "gemini_enterprise" and isinstance(sc, dict):
                if int(sc.get("request_cap") or 0) > 0:
                    return True
        for pcap in (rule.get("project_caps") or {}).values():
            if not isinstance(pcap, dict):
                continue
            if int(pcap.get("request_cap") or 0) > 0 and "gemini_enterprise" in rm:
                return True
            for sname, sc in (pcap.get("service_caps") or {}).items():
                if config.normalize_service(sname) == "gemini_enterprise" and isinstance(sc, dict):
                    if int(sc.get("request_cap") or 0) > 0:
                        return True
        return False

    def _user_counts_ge_req(u: dict) -> bool:
        checks = u.get("_checks")
        if checks is not None:
            return any(
                c.dimension == "request_cap" and "gemini_enterprise" in (c.metered or ())
                for c in checks
            )
        rule = u.get("rule")
        if isinstance(rule, dict) and rule.get("metered_services") is not None:
            u_metered = set(rule.get("metered_services") or ())
        elif u.get("metered_services") is not None:
            u_metered = set(u.get("metered_services") or ())
        else:
            u_metered = global_metered
        if "request_cap" in (u.get("limit_actions") or {}) and "gemini_enterprise" in u_metered:
            return True
        if ("gemini_enterprise" in u_metered
                and any(int((p.get("limit") or {}).get("request_cap") or 0) > 0 for p in (u.get("projects") or ()))):
            return True
        for sc in (u.get("service_caps") or ()):
            if int((sc.get("limit") or {}).get("request_cap") or 0) <= 0:
                continue
            sc_svc = sc.get("service")
            if sc_svc is None:
                if "gemini_enterprise" in u_metered:
                    return True
            elif config.normalize_service(sc_svc) == "gemini_enterprise":
                return True
        return _rule_counts_ge_req(rule, u_metered)

    def _pool_counts_ge_req(pool: dict) -> bool:
        p_checks = pool.get("checks")
        if p_checks is not None:
            return any(
                c.dimension == "request_cap" and "gemini_enterprise" in (c.metered or ())
                for c in p_checks
            )
        p_rule = pool.get("rule")
        p_metered = (
            set(p_rule.get("metered_services") or ())
            if isinstance(p_rule, dict) and p_rule.get("metered_services") is not None
            else global_metered
        )
        if int((pool.get("limit") or {}).get("request_cap") or 0) > 0 and "gemini_enterprise" in p_metered:
            return True
        return _rule_counts_ge_req(p_rule, p_metered)

    active_pool_ids = {g for u in users for g in (u.get("group_pools") or ())}
    counts_ge_requests = (
        any(_user_counts_ge_req(u) for u in users)
        or any(
            _pool_counts_ge_req(pool)
            for gid, pool in (internal.get("group_pools") or {}).items()
            if isinstance(pool, dict) and (gid in active_pool_ids or bool(pool.get("members")))
        )
    )
    for res, services in parts:
        if not res.ok:
            out.append("telemetry_unavailable")
            continue
        if res.degraded:
            out.append("telemetry_degraded")
        if res.truncated:
            out.append("telemetry_truncated")
        has_absent_attr = hasattr(res, "absent_surfaces")
        absent_surfaces = set(getattr(res, "absent_surfaces", None) or ())
        for svc in services:
            if svc == "gemini_enterprise" and is_logging:
                # Gemini Enterprise logs exist only in BigQuery; never treat as missing in logging mode.
                continue
            source = res.token_sources.get(svc)
            failed = _surface_degraded_or_warned(res, svc, warnings, ctx_degraded)
            if svc in absent_surfaces and not failed and not res.truncated:
                continue
            cleanly_absent = (
                not failed
                and not res.truncated
                and (source is None or (source == "unavailable" and not has_absent_attr and ctx is not None))
            )
            if svc == "gemini_enterprise":
                # Licensed per seat: it never adds cost or tokens, so a missing log matters for GE request limits only.
                if counts_ge_requests and source in (None, "unavailable") and not cleanly_absent:
                    out.append("telemetry_missing:%s" % svc)
            elif source in (None, "unavailable"):
                if not cleanly_absent:
                    out.append("telemetry_missing:%s" % svc)
            elif source == "requests_only":
                out.append("tokens_unavailable:%s" % svc)
    if usage.ok and usage.records <= 0 and not (metering.extra is not None and metering.extra.records > 0):
        out.append("telemetry_empty")
    return out


def _pricing_reasons(internal: dict, users: list[dict]) -> list[str]:
    """A cost limit cannot be judged for usage without a price, unless it is exceeded anyway."""
    pricing = internal["pricing"]
    for u in users:
        limited = (u.get("limit") or {}).get("cost_cap") or any((p.get("limit") or {}).get("cost_cap")
                                                                for p in u.get("projects") or []) \
            or any("cost_cap" in (s.get("limit") or {}) for s in u.get("service_caps") or []) or u.get("group_pools")
        use = u.get("usage") or {}
        if not limited or not use.get("total_tokens") or any(e["dimension"] == "cost" for e in u.get("exceeded") or []):
            continue
        if not pricing.configured or use.get("estimated_cost") is None:
            return ["pricing_unavailable"]
        if use.get("cost_partial"):
            return ["pricing_incomplete"]
    return []


def _notify_only_releases(sim, users: dict, deny_client, currency: str) -> tuple[list[dict], list[str]]:
    """Everybody the switch to notify_only would release: the entries caps._notify_only_release would remove."""
    doc, _ = sim.store.load(caps.USER_CAPS_DOC)
    _all, bg_proj, _groups, bg_extra = caps._pending_breakglass(sim)  # pylint: disable=protected-access
    state = enforcers.read_state(sim, client=deny_client, fresh=True,
                                 attachments=caps._release_points(sim, doc, bg_proj, bg_extra))  # pylint: disable=protected-access
    everywhere, by_project = state.services_by_person, state.projects_by_person()
    rows = []
    for em in sorted(set(everywhere) | set(by_project)):
        services = set(everywhere.get(em) or ()) | {s for v in (by_project.get(em) or {}).values() for s in v}
        row = users.get(em) or {"email": em, "uid": identity.uid_for(em), "principal_type": identity.principal_type(em)}
        rows.append(_row(row, action="release", services=services, currency=currency,
                         projects=None if everywhere.get(em) else sorted(by_project.get(em) or {})))
    bad = [st for st in state.attachments if st.error is not None or st.foreign]
    return rows, ["deny_state_unreadable"] if bad else []


ACTING = ("would_suspend", "would_extend", "deferred", "held", "review")


def _mark_caused(lists: dict, projects: list[dict], base: tuple | None) -> int:
    """`caused_by_change`: false only for what the same evaluation without the change does as well. Unknown = true."""
    before: dict[str, list[dict]] = {}
    before_projects: dict[str, tuple] = {}
    if base is not None:
        for name in ACTING:
            for r in base[0][name]:
                before.setdefault(r["email"], []).append(r)
        before_projects = {p["project"]: (set(p["services"]), set(p["removed_exceptions"]), p["stops_service_accounts"])
                           for p in base[1]}
    strength = {"review_queue": 0, "held": 1, "denied_later": 1, "deferred": 1, "denied_next_run": 2}

    def same(r: dict) -> bool:
        for old in before.get(r["email"], ()):
            wide_enough = old["scope"] == "all" or (r["scope"] == "projects" and set(r["projects"]) <= set(old["projects"]))
            if (wide_enough and set(r["services"]) <= set(old["services"])
                    and set(r.get("added_operations") or ()) <= set(old.get("added_operations") or ())
                    and strength.get(r.get("effect"), 2) <= strength.get(old.get("effect"), 0)):
                return True
        return False

    caused = set()
    for name in ACTING:
        for r in lists[name]:
            r["caused_by_change"] = not same(r)
            if r["caused_by_change"]:
                caused.add(r["email"])
    for p in projects:
        old = before_projects.get(p["project"])
        p["caused_by_change"] = not (old is not None and set(p["services"]) <= old[0]
                                     and set(p["removed_exceptions"]) <= old[1]
                                     and (old[2] or not p["stops_service_accounts"]))
    return len(caused)


_PROJECT_CAP_POLICY_KEYS = frozenset({
    "enforcement_backend", "currency", "exclude_included_quota",
    "antigravity_included_quota_values", "model_prices", "block_batch_prediction",
})


def _touches_project_caps(body: dict, change: dict | None) -> bool:
    if change is not None:
        if change.get("target") == "project":
            return True
        policy_keys = {k for k in body if k not in ("change", "if_policy_revision")}
        return bool(policy_keys & _PROJECT_CAP_POLICY_KEYS)
    policy_keys = {k for k in body if k not in ("change", "if_policy_revision")}
    if not policy_keys:
        return True
    return bool(policy_keys & _PROJECT_CAP_POLICY_KEYS)


def _user_limit_sig(u: dict) -> tuple:
    return (
        u.get("limit_source"),
        json.dumps(u.get("limit") or {}, sort_keys=True),
        json.dumps(u.get("projects") or [], sort_keys=True),
        json.dumps(u.get("service_caps") or [], sort_keys=True),
        json.dumps(u.get("group_pools") or [], sort_keys=True),
    )


def preview(ctx, body: dict) -> dict:
    expected = body.get("if_policy_revision")
    if expected is not None:
        if not isinstance(expected, str):
            raise ApiError("bad_request",
                           "Field 'if_policy_revision' must be a string returned by GET /v1/caps/policy.")
        cur_rev = caps.policy_revision(ctx, fresh=True)
        if cur_rev != expected:
            raise ApiError("policy_revision_mismatch",
                           "The policy changed since it was read (revision %s, expected %s). "
                           "Read it again and repeat the change." % (cur_rev, expected))
    now = caps.utcnow()
    change = _parse_change(body.get("change"))
    touches_projects = _touches_project_caps(body, change)
    batch_before = enforcers.batch_setting(ctx)
    sim = simulate(ctx)
    caps.prepare_cycle(sim, now)
    confirmation = _apply_policy(sim, body)
    if change is not None:
        confirmation = _apply_change(sim, change) or confirmation
        caps.prepare_cycle(sim, now)
    if confirmation is None and identity.service_account_subjects():
        sa_exposure.ask(sim, sa_exposure.Exposure(ctx), sa_exposure.Exposure(sim))
        confirmation = sim.confirmation
    lists, projects, reasons, facts = _outcome(ctx, sim, now, batch_before, touches_projects=touches_projects)

    base = None
    try:
        plain = simulate(ctx)
        if not {"exclude_included_quota", "antigravity_included_quota_values"} & set(body):
            plain.app.cache = sim.app.cache.for_same_data()     # same logs: do not read them twice
        caps.prepare_cycle(plain, now)
        base = _outcome(ctx, plain, now, batch_before, touches_projects=touches_projects)
    except (GcpError, ApiError, protection.ProtectedListUnavailable):
        pass
    # For targeted user/group changes, only require complete pricing for users whose effective limit actually changed.
    if (change is not None and change.get("target") in ("user", "group", "group_delete", "user_block", "group_block")
            and base is not None and any(r in ("pricing_unavailable", "pricing_incomplete") for r in reasons)):
        base_sigs = base[3].get("user_limit_sigs") or {}
        sim_counted = facts.get("counted_users") or []
        sim_internal = facts.get("internal")
        changed_users = [u for u in sim_counted if base_sigs.get(u["email"]) != _user_limit_sig(u)]
        scoped_pricing = _pricing_reasons(sim_internal, changed_users) if sim_internal is not None else []
        reasons = [r for r in reasons if r not in ("pricing_unavailable", "pricing_incomplete")] + scoped_pricing
    caused = _mark_caused(lists, projects, base)

    out = {
        "object": "policy_preview",
        "determinate": not reasons,
        "reasons": list(dict.fromkeys(reasons)),
        "enforcement_mode": facts["mode"],
        "enforcement_backend": facts["backend"],
        "service_account_caps": facts["service_account_caps"],
        "policy_revision": caps.policy_revision(ctx, fresh=True),
        "period": facts["period"],
        "gates": facts["gates"],
        "confirmation": confirmation or {"required": False},
    }
    out["counts"] = {
        "suspend": _counts(lists["would_suspend"]), "extend": _counts(lists["would_extend"]),
        "restore": _counts(lists["would_restore"]), "deferred": _counts(lists["deferred"]),
        "held": _counts(lists["held"]), "review": _counts(lists["review"]),
        "denied_next_run": _counts([r for r in lists["would_suspend"] if r.get("effect") == "denied_next_run"]),
        "protected_skipped": len(lists["protected_skipped"]), "would_block_projects": len(projects),
        "amount_incomplete": _counts(lists["amount_incomplete"]), "caused_by_change": caused,
    }
    out["truncated"] = any(len(rows) > MAX_ROWS for rows in lists.values())
    for name, rows in lists.items():
        rows.sort(key=lambda r: (not r.get("caused_by_change", False), -(r.get("cost") or 0.0), r["email"]))
        out[name] = rows[:MAX_ROWS]
    out["would_block_projects"] = projects
    return out


def _outcome(ctx, sim: SimulationCtx, now, batch_before: bool, *, touches_projects: bool = True) -> tuple[dict, list, list, dict]:
    """What an enforcement run on the documents of `sim` would do: (lists, project caps, reasons, facts)."""
    sim.invalidate_tz_cache()

    client = enforcers.DenyPolicyClient(sim)
    payload, internal = caps.evaluate_cycle(sim, now=now, deny_client=client)
    policy, plan, users = internal["policy"], payload["plan"], {u["email"]: u for u in payload["users"]}
    currency = internal["pricing"].currency
    backend = policy.get("enforcement_backend") or "iam_deny"
    mode = policy.get("enforcement_mode") or "manual"
    counted = [u for u in payload["users"] if not u["protected"]]

    reasons = _telemetry_reasons(internal, counted, ctx=sim) + _pricing_reasons(internal, counted)
    if plan["aborted"] and backend == "iam_deny":
        reasons.append("deny_state_unreadable" if not internal["deny_state"].readable else "plan_aborted")
    if client.stale_reads:
        reasons.append("deny_state_stale")
    if protection.of_state(internal["state"]).unreadable:
        reasons.append("protected_list_unreadable")
    if identity.service_account_subjects() and not protection.enforcer_status(ctx, fresh=True)["ready"]:
        reasons.append("enforcer_not_ready")

    lifted_now = set(caps._pending_breakglass(sim)[0]) if backend == "iam_deny" else set()  # pylint: disable=protected-access

    def rows_of(emails, action="cap", **extra) -> list[dict]:
        out = []
        for em in dict.fromkeys(emails):
            u = users[em]
            services, projects = _full_target(u, plan)
            out.append(_row(u, action=action, services=services, projects=projects, currency=currency, **extra))
        return out

    suspend: list[dict] = []
    extend: list[dict] = []
    restore: list[dict] = []
    deferred: list[dict] = []
    held: list[dict] = []
    if backend == "iam_deny":
        extending = set(plan["extend"])
        suspend += rows_of([e for e in plan["suspend"] if e not in extending], effect="denied_next_run")
        suspend += rows_of([e for e in plan["block"] if e not in extending], action="block", effect="denied_next_run")
        for em in plan["extend"]:
            u = users[em]
            have, _where = _denied_now(u)
            services, projects = _full_target(u, plan)
            added = set((plan["service_changes"].get(em) or {}).get("add")
                        or _newly_denied(u, services, projects, sim.all_projects))
            waiting = em in plan["deferred"] or em in plan["capacity_held"] or em in plan["surge_held"]
            extend.append(_row(u, action="cap", services=have | services, projects=projects, currency=currency,
                               added_services=[s for s in config.VALID_SERVICES if s in added],
                               effect="deferred" if waiting else "denied_next_run"))
        if enforcers.batch_setting(sim) and not batch_before:
            # The denial of everybody already blocked on Gemini Platform grows by batch job creation.
            listed = {r["email"] for r in extend} | set(plan["restore"])
            for em, u in users.items():
                have, where = _denied_now(u)
                if enforcers.BATCH_SERVICE in have and em not in listed and not u["protected"]:
                    extend.append(_row(u, action="cap", services=have, projects=where, currency=currency,
                                       added_services=[], added_operations=["batch_prediction"],
                                       effect="denied_next_run"))
        deferred = rows_of([e for e in plan["deferred"] if e not in extending], effect="denied_later")
        held = (rows_of([e for e in plan["capacity_held"] if e not in extending], effect="held", held_reason="capacity")
                + rows_of([e for e in plan["surge_held"] if e not in extending], effect="held",
                          held_reason="surge_guard"))
        for em in dict.fromkeys(list(plan["restore"]) + list(plan["narrow"]) + sorted(lifted_now)):
            u = users.get(em)
            have, where = _denied_now(u) if u else (set(), None)
            if not have:
                continue
            left = set() if em not in plan["narrow"] else (
                have - set((plan["service_changes"].get(em) or {}).get("remove") or ()) if em in plan["service_changes"]
                else _target_scope(plan["targets"].get(em))[0])
            restore.append(_row(u, action="release", services=have - left if left else have, projects=where,
                                currency=currency, still_denied_services=sorted(left)))
        listed = {r["email"] for r in restore}
        for em in plan["block"]:
            # A block that replaces another one (other projects or services) also lifts what is left of the old one.
            u = users[em]
            services, projects = _full_target(u, plan)
            gone = _lifted_elsewhere(u, services, projects, sim.all_projects)
            if gone and em not in listed:
                restore.append(_row(u, action="release", services={s for v in gone.values() for s in v},
                                    projects=sorted(gone), currency=currency, still_denied_services=sorted(services)))
    else:
        restore, more = _notify_only_releases(sim, users, client, currency)
        reasons += more
    in_review = [e for e in dict.fromkeys(plan["review"]) if e not in set(plan["surge_held"])]
    review = rows_of(in_review, effect="review_queue") if backend == "iam_deny" else []
    if mode != "auto" and backend == "iam_deny":
        known = {r["email"] for r in suspend}
        suspend += [dict(r) for r in review if r["email"] not in known]

    model_rows, model_reasons = _model_rules(sim, users, backend, currency)
    known = {r["email"] for r in suspend}
    suspend += [r for r in model_rows if r["email"] not in known]
    reasons += model_reasons
    projects, project_reasons = _project_caps(sim, backend)
    if touches_projects:
        reasons += project_reasons

    skipped = [dict(_row(u, action="none", services=(), currency=currency), reason=u["protected_reason"])
               for u in payload["users"] if u["protected"]]
    # Limited identities that made calls without a token count: their amount is a lower bound, so "not over the limit"
    # is not a safe statement about them.
    acting = {r["email"] for r in suspend + extend}
    incomplete = [_row(u, action="none", services=(), currency=currency) for u in counted
                  if u.get("amount_incomplete") and u.get("on_limit") and u["email"] not in acting]
    lists = {"would_suspend": suspend, "would_extend": extend, "would_restore": restore, "deferred": deferred,
             "held": held, "review": review, "protected_skipped": skipped, "amount_incomplete": incomplete}
    facts = {"mode": mode, "backend": backend, "service_account_caps": caps.service_account_caps(policy),
             "period": payload["period"], "gates": payload["gates"],
             "counted_users": counted, "internal": internal,
             "user_limit_sigs": {u["email"]: _user_limit_sig(u) for u in counted}}
    return lists, projects, reasons, facts


def _model_rules(sim, users: dict, backend: str, currency: str) -> tuple[list[dict], list[str]]:
    """Model rules run after every enforcement cycle and can block too."""
    if backend != "iam_deny" or not user_model_rules.blocking_enabled(sim):
        return [], []
    res = user_model_rules.evaluate_all(sim, dry_run=True, trigger="preview")
    if res.get("skipped") == "no_rules":
        return [], []
    rows = []
    for em in res.get("blocked") or []:
        hits = [v for v in res["violations"] if v["email"] == em and v.get("action") == "block_service"]
        everywhere = any(v.get("block_projects") == "all" for v in hits)
        row = users.get(em) or {"email": em, "uid": identity.uid_for(em), "principal_type": identity.principal_type(em)}
        rows.append(dict(_row(row, action="model_rule", currency=currency, effect="denied_next_run",
                              services={s for v in hits for s in v.get("block_services") or ()},
                              projects=None if everywhere else {p for v in hits for p in v.get("block_projects") or ()}),
                         reasons=sorted({v["type"] for v in hits})))
    return rows, [] if res.get("telemetry_ok") else ["model_rule_telemetry_unavailable"]


def _project_caps(sim, backend: str) -> tuple[list[dict], list[str]]:
    """Project hard caps the change would newly enforce (a different period, currency or backend, or a new cap)."""
    if backend != "iam_deny" or spend_caps.billing_budget_mode(sim.config):
        return [], []
    res = spend_caps.enforce_project_caps(sim, dry_run=True, trigger="preview", use_job_if_configured=False)
    items = res.get("items") or []
    rows = []
    for it in items:
        if not it.get("services"):
            continue
        # A cap that is enforced already still changes something when it covers more services or exempts fewer callers.
        added = sorted(set(it["services"]) - set(it.get("live_services") or ()))
        gone = it.get("removed_exceptions") or []
        named = sorted({identity.cleanup_key(x) for x in gone if identity.cleanup_key(x)})
        accounts_stop = any(enforcers.is_account_set(x) for x in gone)
        if it.get("live") and not (added or named or accounts_stop):
            continue
        rows.append({"project": it["project"], "services": it["services"], "amount": it["amount"],
                     "currency": it["currency"], "current_spend": it["current_spend"],
                     "service_accounts": it.get("service_accounts") or "block", "already_enforced": bool(it.get("live")),
                     "added_services": added, "stops_service_accounts": accounts_stop, "removed_exceptions": named})
    return rows, ["project_cap_telemetry_degraded"] if any(it.get("degraded") for it in items) else []


def preview_handler(ctx) -> dict:
    """POST /v1/caps/policy/preview: body = CapPolicyUpdate, optionally with `change` for a rule, block or project cap."""
    return preview(ctx, ctx.body or {})
