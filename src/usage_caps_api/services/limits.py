"""Fine-grained limits: what happens when an amount is reached, which services count, and per-service amounts.

This module is pure (no I/O). It covers four things.

1. Vocabulary. Every amount has an action:
     notify  send the threshold events, never deny
     review  put the identity in the review queue, never deny
     block   deny
     None    follow the global enforcement_mode (auto = block, manual = review): what every limit did before 1.9.0
2. Stored form. A rule that 1.8.x cannot express is stored as `type: "allow"` plus `effective_type: "limit"`. A 1.8.x
   reader (an Enforcer Job that was not upgraded, or a rollback) then blocks nobody through it, instead of treating
   "notify" as "block". `decode_rule` restores the real type.
3. Checks. The effective limits of one identity are flattened into independent checks (scope, service, dimension). Each
   check knows its own usage (metered services), action and the services it may deny, so two limits with different
   actions on the same identity never influence each other.
4. Holds. `{"*": services, "<project>": services}`: what an identity is, or should be, denied. "*" means every managed
   project. The difference between the wanted and the live holds is the enforcement plan of that identity.
"""

from __future__ import annotations

from dataclasses import dataclass

from .. import config

ACTIONS = ("notify", "review", "block")
_RANK = {"notify": 0, "review": 1, "block": 2}
DIMENSIONS = ("cost_cap", "token_cap", "request_cap")
REASON_OF = {"cost_cap": "cost", "token_cap": "tokens", "request_cap": "requests"}
GROUP_SA_ACTIONS = ("notify", "skip", "block")
ALL = "*"


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

def mode_action(mode: str | None) -> str:
    return "block" if (mode or "manual") == "auto" else "review"


def effective_action(action: str | None, mode: str | None) -> str:
    return action if action in ACTIONS else mode_action(mode)


def strongest(actions) -> str | None:
    known = [a for a in actions if a in _RANK]
    return max(known, key=lambda a: _RANK[a]) if known else None


def weaker(action: str | None, ceiling: str | None) -> str | None:
    """`action` limited to `ceiling`. A ceiling of None or "block" changes nothing."""
    if ceiling not in _RANK or ceiling == "block":
        return action
    if action in _RANK and _RANK[action] <= _RANK[ceiling]:
        return action
    return ceiling


# ---------------------------------------------------------------------------
# Stored form
# ---------------------------------------------------------------------------

def decode_rule(rec):
    """Stored rule -> rule as the API means it."""
    if isinstance(rec, dict) and rec.get("effective_type"):
        out = {k: v for k, v in rec.items() if k != "effective_type"}
        out["type"] = rec["effective_type"]
        return out
    return rec


def rule_entries(rule: dict) -> list[dict]:
    """The rule itself and every nested entry that can carry `on_limit`."""
    out = [rule]
    for pcap in (rule.get("project_caps") or {}).values():
        if isinstance(pcap, dict):
            out.append(pcap)
            out.extend(s for s in (pcap.get("service_caps") or {}).values() if isinstance(s, dict))
    out.extend(s for s in (rule.get("service_caps") or {}).values() if isinstance(s, dict))
    return out


def uses_own_metering(rule: dict, policy: dict) -> bool:
    metered = rule.get("metered_services")
    return metered is not None and set(metered) != set(policy.get("metered_surfaces") or config.VALID_SERVICES)


def has_service_caps(rule: dict) -> bool:
    return bool(rule.get("service_caps")) or any(isinstance(p, dict) and p.get("service_caps")
                                                 for p in (rule.get("project_caps") or {}).values())


def uses_new_fields(rule: dict | None) -> bool:
    """True when 1.8.x would not act on this limit the way this version does."""
    if not isinstance(rule, dict) or rule.get("type") != "limit":
        return False
    return (any(e.get("on_limit") in ("notify", "review") for e in rule_entries(rule))
            or has_service_caps(rule) or rule.get("metered_services") is not None)


def encode_rule(rule: dict) -> dict:
    """Rule -> stored form that is safe for a 1.8.x reader (module docstring, item 2). `metered_services` counts as new
    even when it equals the global list now: 1.8.x follows the global list, which may grow later."""
    if rule.get("type") != "limit":
        return rule
    if not uses_new_fields(rule):
        return rule
    return dict(rule, type="allow", effective_type="limit")


def _amounts(entry: dict) -> list[str]:
    return [d for d in DIMENSIONS if float(entry.get(d) or 0) > 0]


def can_block(rule: dict | None, mode: str | None = "auto") -> bool:
    """True when some amount of this rule can end in a denial. With the default mode the answer covers a later switch
    to auto: an omitted action follows the global mode."""
    if not isinstance(rule, dict):
        return False
    if rule.get("type") == "block":
        return True
    if rule.get("type") != "limit":
        return False
    base = rule.get("on_limit")

    def blocks(entry: dict, inherited) -> bool:
        return bool(_amounts(entry)) and effective_action(entry.get("on_limit") or inherited, mode) == "block"

    if blocks(rule, None):
        return True
    if any(blocks(s, base) for s in (rule.get("service_caps") or {}).values()):
        return True
    for pcap in (rule.get("project_caps") or {}).values():
        inherited = pcap.get("on_limit") or base
        if blocks(pcap, base) or any(blocks(s, inherited) for s in (pcap.get("service_caps") or {}).values()):
            return True
    return False


def rule_services(rule: dict, default_services) -> list[str]:
    """Services this rule can deny: the block list of its amounts plus every service with an amount of its own."""
    out = list(rule.get("services") or rule.get("metered_services") or default_services or config.VALID_SERVICES)
    if rule.get("type") == "limit":
        has_plain = _amounts(rule) or any(_amounts(p) for p in (rule.get("project_caps") or {}).values()
                                          if isinstance(p, dict))
        if not has_plain:
            out = []
        for entry in [rule] + [p for p in (rule.get("project_caps") or {}).values() if isinstance(p, dict)]:
            out += [s for s in (entry.get("service_caps") or {}) if s not in out]
    return [s for s in config.VALID_SERVICES if s in out]


def rule_metered(rule: dict | None) -> set[str]:
    """Services this rule needs usage for beyond the global list."""
    if not isinstance(rule, dict) or rule.get("type") != "limit":
        return set()
    out = set(rule.get("metered_services") or ())
    out |= set(rule.get("service_caps") or ())
    for pcap in (rule.get("project_caps") or {}).values():
        if isinstance(pcap, dict):
            out |= set(pcap.get("service_caps") or ())
    return out


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

@dataclass
class Check:
    """One amount. `scope` is "*" (all projects together) or a project id."""
    scope: str
    dimension: str
    limit: float
    action: str               # effective: notify | review | block
    source: str               # user | group:<id> | policy | project_default
    metered: frozenset
    services: frozenset       # what `block` denies
    service: str | None = None   # set for a per-service amount
    value: float | None = None
    over: bool | None = None

    @property
    def ratio(self) -> float | None:
        return None if self.value is None else self.value / float(self.limit)

    def denies(self, ceiling: dict | None = None, as_is: dict | None = None) -> dict:
        """What this check denies when it is exceeded. `ceiling` limits the account's own rule while it waits for a
        confirmation (caps.freeze_service_account_rules), not limits that came with one. `as_is`: what is denied now,
        for a suspension from an older version whose services may differ from the lists in force today."""
        if self.action != "block":
            return {}
        if as_is is not None and self.source == "user":
            return as_is
        mine = {self.scope: self.services}
        return within(mine, ceiling) if ceiling is not None and self.source == "user" else mine

    def view(self) -> dict:
        return {"scope": "all" if self.scope == ALL else "project",
                "project": None if self.scope == ALL else self.scope,
                "service": self.service, "dimension": REASON_OF[self.dimension], "limit": self.limit,
                "value": round(self.value, 6) if isinstance(self.value, float) else self.value,
                "on_limit": self.action, "source": self.source}


def build_checks(eff: dict, projects, project_defaults: dict, *, mode: str, metered, default_services) -> list[Check]:
    """Flattens the result of caps.resolve_effective_limits.

    A project with its own amounts (rule `project_caps`, else policy `project_defaults`) is not also measured against a
    `per_project` amount, as before."""
    metered = frozenset(metered)
    fallback = frozenset(default_services or config.VALID_SERVICES)
    out: list[Check] = []

    def add(scope: str, entry: dict, detail: dict, *, service: str | None = None):
        for dim in DIMENSIONS:
            limit = float(entry.get(dim) or 0)
            if limit <= 0:
                continue
            d = detail.get(dim) or {}
            denies, action = frozenset([service]) if service else frozenset(d.get("services") or fallback), d.get("on_limit")
            if d.get("allowed_services") is not None and denies & frozenset(d["allowed_services"]):
                denies &= frozenset(d["allowed_services"])
            elif d.get("allowed_services") is not None:
                action = weaker(action, "notify")       # nothing of it was confirmed for this account
            out.append(Check(
                scope=scope, dimension=dim, limit=limit if dim == "cost_cap" else int(limit),
                action=effective_action(action, mode), source=d.get("source") or "policy",
                metered=frozenset([service]) if service else frozenset(d.get("metered") or metered),
                services=denies, service=service))

    pcaps = eff.get("project_caps") or {}
    per_project = eff.get("scope") == "per_project"
    service_caps = eff.get("service_caps") or {}
    names = sorted(set(projects) | set(pcaps))
    if not per_project:
        add(ALL, eff, eff.get("detail") or {})
        for svc, entry in service_caps.items():
            add(ALL, entry, entry.get("detail") or {}, service=svc)
    for p in names:
        pcap = pcaps.get(p)
        if pcap is not None:
            add(p, pcap, pcap.get("detail") or {})
            for svc, entry in (pcap.get("service_caps") or {}).items():
                add(p, entry, entry.get("detail") or {}, service=svc)
        elif isinstance(project_defaults.get(p), dict):
            add(p, project_defaults[p], eff.get("default_detail") or {})
        elif per_project:
            add(p, eff, eff.get("detail") or {})
        if per_project:
            for svc, entry in service_caps.items():
                if svc not in ((pcap or {}).get("service_caps") or {}):
                    add(p, entry, entry.get("detail") or {}, service=svc)
    return out


def run_checks(checks: list[Check], rec: dict | None, *, slice_user, cost_of) -> list[Check]:
    """Fills `value` and `over`. `slice_user(rec, services)` and `cost_of(usage) -> float|None` are injected so the
    scheduled cycle, the preview and the real-time path measure in exactly the same way."""
    cache: dict = {}

    def usage(metered: frozenset, scope: str) -> dict:
        key = (metered, scope)
        if key not in cache:
            part = slice_user(rec, metered)
            if scope != ALL:
                part = (part.get("by_project") or {}).get(scope) or {}
            cache[key] = {"token_cap": int(part.get("total_tokens") or 0), "request_cap": int(part.get("requests") or 0),
                          "cost_cap": cost_of(part) if part else 0.0}
        return cache[key]

    for c in checks:
        c.value = usage(c.metered, c.scope)[c.dimension]
        c.over = None if c.value is None else c.value >= c.limit
    return checks


# ---------------------------------------------------------------------------
# Holds
# ---------------------------------------------------------------------------

def add_hold(holds: dict, scope: str, services) -> None:
    if services:
        holds.setdefault(scope, set()).update(services)


def normalize(holds: dict) -> dict[str, frozenset]:
    """Drops project entries already covered by "*"."""
    everywhere = frozenset(holds.get(ALL) or ())
    out = {ALL: everywhere} if everywhere else {}
    for scope, svcs in holds.items():
        if scope != ALL:
            rest = frozenset(svcs) - everywhere
            if rest:
                out[scope] = rest
    return out


def merge(*many) -> dict[str, frozenset]:
    out: dict[str, set] = {}
    for holds in many:
        for scope, svcs in (holds or {}).items():
            add_hold(out, scope, svcs)
    return normalize(out)


def within(holds: dict, ceiling: dict) -> dict[str, frozenset]:
    """The part of `holds` that `ceiling` contains, project by project."""
    out: dict[str, set] = {}
    for scope, services in holds.items():
        for limit_scope, allowed in ceiling.items():
            if scope == limit_scope or ALL in (scope, limit_scope):
                add_hold(out, limit_scope if scope == ALL else scope, frozenset(services) & frozenset(allowed))
    return normalize(out)


def to_public(holds: dict) -> dict[str, list[str]]:
    return {scope: [s for s in config.VALID_SERVICES if s in svcs] for scope, svcs in sorted(holds.items()) if svcs}


def from_public(raw) -> dict[str, frozenset]:
    out: dict[str, set] = {}
    for scope, svcs in (raw or {}).items() if isinstance(raw, dict) else ():
        if (scope == ALL or config.valid_project(scope)) and isinstance(svcs, (list, tuple, set, frozenset)):
            add_hold(out, scope, [s for s in config.normalize_services(svcs) if s in config.VALID_SERVICES])
    return normalize(out)


def record_holds(rec: dict | None) -> dict[str, frozenset] | None:
    """Holds of a stored suspension, or None for a record written before 1.9.0 (project list only)."""
    if not isinstance(rec, dict) or not isinstance(rec.get("holds"), dict):
        return None
    return from_public(rec["holds"])


def drop_projects(rec: dict, targets, managed) -> dict | None:
    """A suspension record without `targets` (project unblock); None when nothing is left."""
    holds = record_holds(rec) or {}
    targets = set(targets)
    out: dict[str, set] = {}
    everywhere = holds.get(ALL) or frozenset()
    for p in managed:
        if p not in targets:
            add_hold(out, p, everywhere)
    for scope, svcs in holds.items():
        if scope != ALL and scope not in targets:
            add_hold(out, scope, svcs)
    if not out:
        return None
    clean = normalize(out)
    return dict(rec, holds=to_public(clean), projects=sorted(clean))


def scope_projects(holds: dict) -> list[str] | None:
    """`projects` of a record as 1.8.x reads it: None = every managed project."""
    return None if holds.get(ALL) else sorted(holds)


class Layout:
    """Where holds live: scope attachment points carry "*", project attachment points their project."""

    def __init__(self, scope_points, project_of, project_point, managed=()):
        self.scope_points = frozenset(scope_points)
        self.project_of = project_of            # attachment point -> project id | None
        self.project_point = project_point      # project id -> attachment point | None
        self.managed = tuple(dict.fromkeys(managed))

    def services_at(self, holds: dict, point: str) -> frozenset:
        out = frozenset(holds.get(ALL) or ()) if point in self.scope_points else frozenset()
        pid = self.project_of(point)
        if pid is not None:
            out |= frozenset(holds.get(pid) or ())
        return out

    def expand(self, holds: dict, points) -> dict[str, frozenset]:
        universe = set(points) | set(self.scope_points)
        for scope in holds:
            if scope != ALL:
                ap = self.project_point(scope)
                if ap:
                    universe.add(ap)
        return {ap: self.services_at(holds, ap) for ap in universe}

    def _everywhere(self, live: dict) -> frozenset:
        """Services denied at every scope point."""
        if not self.scope_points:
            return frozenset()
        return frozenset.intersection(*(frozenset(live.get(ap) or ()) for ap in self.scope_points))

    def _above(self, live: dict) -> frozenset:
        """Services denied for every project by folder / organization points (none in per-project attachment)."""
        upper = [ap for ap in self.scope_points if self.project_of(ap) is None]
        if not upper:
            return frozenset()
        return frozenset.intersection(*(frozenset(live.get(ap) or ()) for ap in upper))

    def covered(self, live: dict, project: str) -> frozenset:
        """Services an identity is denied in one project now."""
        return frozenset(live.get(self.project_point(project)) or ()) | self._above(live)

    def new_denials(self, live: dict, total: dict) -> bool:
        """True when `total` denies something, somewhere, that is not denied now."""
        if frozenset(total.get(ALL) or ()) - self._everywhere(live):
            return True
        return any(frozenset(svcs) - self.covered(live, p) for p, svcs in total.items() if p != ALL)

    def only_lifts(self, live: dict, total: dict) -> dict[str, frozenset]:
        """`total` without anything new: what stays denied when additions must wait (budget, capacity, a restore-only
        run). Moving an existing denial from the organization to one project is not new."""
        out: dict[str, set] = {}
        star = frozenset(total.get(ALL) or ())
        kept = star & self._everywhere(live)
        add_hold(out, ALL, kept)
        for p in self.managed:
            add_hold(out, p, (star - kept) & self.covered(live, p))
        for scope, svcs in total.items():
            if scope != ALL:
                add_hold(out, scope, frozenset(svcs) & self.covered(live, scope))
        return normalize(out)

    def retained(self, live: dict, holdable: dict) -> dict[str, frozenset]:
        """The part of what is denied now that some limit still in force could justify."""
        return self.only_lifts(live, holdable)


def plan_target(layout: Layout, live: dict, holds: dict, blocks: dict) -> dict:
    """What one identity should be denied, compared with what it is denied now.

    holds / total             from limits / from limits and explicit blocks
    lift_holds / lift_total   the same without anything new
    adds                      something is newly denied; adds_from_limits: by a limit, not only an explicit block
    changed                   some attachment point differs from the target"""
    total = merge(holds, blocks)
    want = layout.expand(total, live)
    return {
        "holds": normalize(holds), "total": total,
        "lift_holds": layout.only_lifts(live, holds), "lift_total": layout.only_lifts(live, total),
        "adds": layout.new_denials(live, total),
        "adds_from_limits": layout.new_denials(merge_live(layout, live, blocks), holds),
        "changed": any(frozenset(live.get(ap) or ()) != svcs for ap, svcs in want.items()),
    }


def merge_live(layout: Layout, live: dict, blocks: dict) -> dict:
    """Live denials as if the explicit blocks were already in place."""
    out = {ap: frozenset(s) for ap, s in live.items()}
    for ap, svcs in layout.expand(blocks, live).items():
        out[ap] = out.get(ap, frozenset()) | svcs
    return out


# ---------------------------------------------------------------------------
# Rules -> effective limits
# ---------------------------------------------------------------------------

def merge_chain(chain, *, defaults: dict, default_action: str | None, default_scope: str, project_defaults: dict) -> dict:
    """Effective limits of an ordered chain of limit rules [(source, rule)], first value per amount wins.

    `defaults`: policy amounts for what no rule sets. `detail` records per amount where it came from, its action, the
    services it measures and the services it may deny."""
    def own_services(rule: dict) -> list | None:
        """The block list of a rule, which default amounts follow too. A rule that may only alert here, or that was
        confirmed for fewer services, must not choose what the defaults deny."""
        if rule.get("services") is None or rule.get("_max_action") == "notify":
            return None
        confirmed = rule.get("_confirmed_services")
        return [s for s in rule["services"] if confirmed is None or s in confirmed] or None

    chain_services = next((own_services(r) for _s, r in chain if own_services(r) is not None), None)

    def detail_of(source: str, rule: dict, *entries) -> dict:
        action = next((e.get("on_limit") for e in entries if e.get("on_limit")), None) or rule.get("on_limit")
        confirmed = rule.get("_confirmed_services")
        services = rule.get("services") or rule.get("metered_services") or chain_services
        if confirmed is not None and services is not None:
            services = [s for s in services if s in confirmed]      # without a list: the global one, see build_checks
        return {"on_limit": weaker(action, rule.get("_max_action")), "source": source,
                "metered": rule.get("metered_services"), "services": services,
                "allowed_services": confirmed}

    default_detail = {d: {"on_limit": default_action, "source": "policy", "metered": None, "services": chain_services}
                      for d in DIMENSIONS}
    project_default_detail = {d: dict(default_detail[d], source="project_default") for d in DIMENSIONS}
    out: dict = {"detail": {}, "default_detail": project_default_detail, "project_caps": {}, "service_caps": {},
                 "scope": None}

    def take(target: dict, source: str, rule: dict, entry: dict, *parents, service: str | None = None):
        for dim in DIMENSIONS:
            if target.get(dim) is not None or entry.get(dim) is None:
                continue
            det = detail_of(source, rule, entry, *parents)
            if service is not None and det["allowed_services"] is not None and service not in det["allowed_services"]:
                det["on_limit"] = weaker(det["on_limit"], "notify")
            if service is None and det["allowed_services"] is not None and det["services"] == []:
                det["on_limit"] = weaker(det["on_limit"], "notify")
            target[dim] = float(entry[dim]) if dim == "cost_cap" else int(entry[dim])
            target.setdefault("detail", {})[dim] = det

    for source, rule in chain:
        take(out, source, rule, rule)
        if out["scope"] is None and rule.get("scope") is not None:
            out["scope"] = rule["scope"]
        for svc, entry in (rule.get("service_caps") or {}).items():
            if isinstance(entry, dict):
                take(out["service_caps"].setdefault(svc, {}), source, rule, entry, service=svc)
        for p, entry in (rule.get("project_caps") or {}).items():
            if not isinstance(entry, dict):
                continue
            pcap = out["project_caps"].setdefault(p, {"origin": source, "detail": {}, "service_caps": {}})
            take(pcap, source, rule, entry)
            for svc, sentry in (entry.get("service_caps") or {}).items():
                if isinstance(sentry, dict):
                    take(pcap["service_caps"].setdefault(svc, {}), source, rule, sentry, entry, service=svc)
    for dim in DIMENSIONS:
        if out.get(dim) is None:
            out[dim] = defaults.get(dim) or 0
            out["detail"][dim] = default_detail[dim]
    for p, pcap in out["project_caps"].items():
        fallback = project_defaults.get(p) if isinstance(project_defaults.get(p), dict) else {}
        for dim in DIMENSIONS:
            if pcap.get(dim) is None:
                pcap[dim] = (float if dim == "cost_cap" else int)(fallback.get(dim) or 0)
                pcap["detail"][dim] = project_default_detail[dim]
    out["scope"] = out["scope"] or default_scope
    out["services"] = chain_services if chain_services is not None else \
        next((list(r["metered_services"]) for _s, r in chain if r.get("metered_services") is not None), None)
    out["metered_services"] = next((list(r["metered_services"]) for _s, r in chain
                                    if r.get("metered_services") is not None), None)
    out["is_limit"] = bool(chain)
    return out


def needs_exact(eff: dict) -> bool:
    """True when some new field shapes these limits, so the pre-1.9 evaluation cannot express them."""
    details = list((eff.get("detail") or {}).values())
    for pcap in (eff.get("project_caps") or {}).values():
        details += list((pcap.get("detail") or {}).values())
        if pcap.get("service_caps"):
            return True
    return bool(eff.get("service_caps")) or any(d.get("on_limit") or d.get("metered") is not None for d in details)
