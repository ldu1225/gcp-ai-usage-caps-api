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
_SCOPE_RANK = {"per_project": 0, "total": 1}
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
    partial: bool = False
    priced_models: tuple[str, ...] = ()
    unpriced_models: tuple[str, ...] = ()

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
    `per_project` amount, as before. Each top-level stratum may carry its own `scope` (`"total"` vs `"per_project"`)
    so mixed-scope group/default combinations evaluate every stratum at its own scope."""
    metered = frozenset(metered)
    fallback = frozenset(default_services or config.VALID_SERVICES)
    out: list[Check] = []
    pcaps = eff.get("project_caps") or {}
    default_eff_scope = eff.get("scope") or "total"
    service_caps = eff.get("service_caps") or {}
    names = sorted(set(projects) | set(pcaps))

    def emit(scope: str, dim: str, lim_val: float, d: dict, *, service: str | None = None):
        denies, action = frozenset([service]) if service else frozenset(d.get("services") or fallback), d.get("on_limit")
        if d.get("allowed_services") is not None and denies & frozenset(d["allowed_services"]):
            denies &= frozenset(d["allowed_services"])
        elif d.get("allowed_services") is not None:
            action = weaker(action, "notify")       # nothing of it was confirmed for this account
        out.append(Check(
            scope=scope, dimension=dim, limit=lim_val if dim == "cost_cap" else int(lim_val),
            action=effective_action(action, mode), source=d.get("source") or "policy",
            metered=frozenset([service]) if service else frozenset(d.get("metered") or metered),
            services=denies, service=service))

    def add(scope: str, entry: dict, detail: dict, *, service: str | None = None):
        extra_map = entry.get("extra_checks") or {}
        for dim in DIMENSIONS:
            limit = float(entry.get(dim) or 0)
            if limit <= 0:
                continue
            emit(scope, dim, limit, detail.get(dim) or {}, service=service)
            for extra in extra_map.get(dim) or ():
                if isinstance(extra, dict) and float(extra.get("limit") or 0) > 0:
                    emit(scope, dim, float(extra["limit"]), extra.get("detail") or {}, service=service)

    def add_top(entry: dict, detail: dict, *, service: str | None = None,
                per_project_target: str | None = None):
        """Adds top-level (`eff` or `service_caps[svc]`) strata matching either `"total"` (when `per_project_target` is
        None) or `"per_project"` (for a specific project `per_project_target`)."""
        extra_map = entry.get("extra_checks") or {}
        want_scope = "per_project" if per_project_target is not None else "total"
        target_scope = per_project_target if per_project_target is not None else ALL
        for dim in DIMENSIONS:
            limit = float(entry.get(dim) or 0)
            if limit <= 0:
                continue
            d0 = detail.get(dim) or {}
            if (d0.get("scope") or default_eff_scope) == want_scope:
                emit(target_scope, dim, limit, d0, service=service)
            for extra in extra_map.get(dim) or ():
                if isinstance(extra, dict) and float(extra.get("limit") or 0) > 0:
                    ed = extra.get("detail") or {}
                    if (ed.get("scope") or default_eff_scope) == want_scope:
                        emit(target_scope, dim, float(extra["limit"]), ed, service=service)

    add_top(eff, eff.get("detail") or {})
    for svc, entry in service_caps.items():
        add_top(entry, entry.get("detail") or {}, service=svc)
    for p in names:
        pcap = pcaps.get(p)
        if pcap is not None:
            add(p, pcap, pcap.get("detail") or {})
            for svc, entry in (pcap.get("service_caps") or {}).items():
                add(p, entry, entry.get("detail") or {}, service=svc)
        elif isinstance(project_defaults.get(p), dict):
            add(p, project_defaults[p], eff.get("default_detail") or {})
        else:
            add_top(eff, eff.get("detail") or {}, per_project_target=p)
        for svc, entry in service_caps.items():
            if svc not in ((pcap or {}).get("service_caps") or {}):
                add_top(entry, entry.get("detail") or {}, service=svc, per_project_target=p)
    return out


def cost_scope_key(scope: str, service: str | None = None, metered=()) -> str:
    """Stable key identifying the exact cap scope `(project|*, service|*, sorted metered services)`."""
    m_str = ",".join(sorted(str(s) for s in (metered or ())))
    return "%s|%s|%s" % (scope or ALL, service or "*", m_str)


def effective_partial_cost(
    known_cost: float | None,
    *,
    cost_partial: bool,
    recorded: dict | None = None,
    current_unpriced_models=(),
    same_period: bool = False,
    is_rolling: bool = False,
) -> float | None:
    """Unified partial-cost evaluation rule shared across users, groups, pools, and project caps (G2E2-03/04).

    - Missing pricing/FX (`known_cost is None and not cost_partial`) -> returns None (data unavailable -> hold!).
    - Rolling windows (`is_rolling=True`): usage genuinely ages out continuously, so always evaluate current
      `known_cost` rather than pinning an aged-out high-water mark.
    - Calendar periods (`same_period=True`) with `cost_partial=True` and a `recorded` entry for this exact cap
      scope: use `max(known_cost, recorded["cost"])` ONLY when at least one model in `recorded["priced_models"]`
      currently has no price (`in current_unpriced_models`). Otherwise (price corrected, unrelated unpriced tokens,
      period rollover, or cap raised above both) use current `known_cost`.
    """
    if known_cost is None and not cost_partial:
        return None
    known = float(known_cost) if known_cost is not None else 0.0
    if is_rolling or not same_period or not cost_partial or not isinstance(recorded, dict):
        return known
    rec_cost = recorded.get("cost")
    if not isinstance(rec_cost, (int, float)) or isinstance(rec_cost, bool) or float(rec_cost) < 0.0:
        return known
    rec_models = {str(m) for m in (recorded.get("priced_models") or ()) if m}
    cur_unpriced = {str(m) for m in (current_unpriced_models or ()) if m}
    if rec_models and (rec_models & cur_unpriced):
        return max(known, float(rec_cost))
    return known


def run_checks(checks: list[Check], rec: dict | None, *, slice_user, cost_of,
               recorded_cost_of=None, models_of=None,
               same_period: bool = False, is_rolling: bool = False) -> list[Check]:
    """Fills `value`, `over`, `partial`, `priced_models`, and `unpriced_models`.

    Delegates partial-cost evaluation to `effective_partial_cost` so users, groups, shared pools, and project caps
    all apply the exact same scope- and model-aware rule (G2E2-03/04)."""
    cache: dict = {}

    def usage(metered: frozenset, scope: str) -> dict:
        key = (metered, scope)
        if key not in cache:
            part = slice_user(rec, metered)
            if scope != ALL:
                part = (part.get("by_project") or {}).get(scope) or {}
            raw_cost = cost_of(part or {})
            if isinstance(raw_cost, tuple):
                c_val, c_partial = raw_cost[0], bool(raw_cost[1])
            else:
                c_val, c_partial = raw_cost, False
            p_models, u_models = models_of(part or {}) if callable(models_of) else ((), ())
            cache[key] = {
                "token_cap": int(part.get("total_tokens") or 0),
                "request_cap": int(part.get("requests") or 0),
                "cost_cap": c_val,
                "cost_partial": c_partial,
                "priced_models": tuple(p_models or ()),
                "unpriced_models": tuple(u_models or ()),
            }
        return cache[key]

    for c in checks:
        u = usage(c.metered, c.scope)
        c.value = u[c.dimension]
        c.partial = bool(u["cost_partial"]) if c.dimension == "cost_cap" else False
        if c.dimension == "cost_cap":
            c.priced_models = u["priced_models"]
            c.unpriced_models = u["unpriced_models"]
            rec_info = recorded_cost_of(c) if (callable(recorded_cost_of) and c.partial) else None
            eff = effective_partial_cost(
                c.value,
                cost_partial=c.partial,
                recorded=rec_info,
                current_unpriced_models=c.unpriced_models,
                same_period=same_period,
                is_rolling=is_rolling,
            )
            c.over = None if eff is None else (eff >= float(c.limit))
        elif c.value is None:
            # Data itself is unavailable (missing telemetry): indeterminate -> hold/no-new-block.
            c.over = None
        else:
            c.over = c.value >= c.limit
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

    def __init__(self, scope_points, project_of, project_point, managed=(), *, hierarchy=None):
        self.scope_points = frozenset(scope_points)
        self.project_of = project_of            # attachment point -> project id | None
        self.project_point = project_point      # project id -> attachment point | None
        self.managed = tuple(dict.fromkeys(managed))
        self.hierarchy = dict(hierarchy or {})  # optional {project: [ancestor attachments]} for multi-folder scope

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

    def _above(self, live: dict, project: str | None = None, *, any_upper: bool = False) -> frozenset:
        """Services denied for a project by folder / organization points (none in per-project attachment).

        With 2+ non-project scope points (e.g. multiple folders in `scope` mode), intersects only when ancestry is
        unknown and `any_upper=False` (conservative for `new_denials` so no project misses a block). When `hierarchy`
        names `project`'s ancestors, returns the union across the matching ancestor scope points. When ancestry is
        unknown and `any_upper=True` (used by `only_lifts`), returns the union so existing holds are not dropped."""
        upper = [ap for ap in self.scope_points if self.project_of(ap) is None]
        if not upper:
            return frozenset()
        if len(upper) == 1:
            return frozenset(live.get(upper[0]) or ())
        if project is not None and project in self.hierarchy:
            ancs = set(self.hierarchy.get(project) or ())
            matching = [ap for ap in upper if ap in ancs]
            if matching:
                return frozenset.union(*(frozenset(live.get(ap) or ()) for ap in matching))
            # If no configured folder is in the project's ancestry, check any org-level scope point only.
            orgs = [ap for ap in upper if "/organizations/" in ap]
            return frozenset.union(*(frozenset(live.get(ap) or ()) for ap in orgs)) if orgs else frozenset()
        if any_upper:
            return frozenset.union(*(frozenset(live.get(ap) or ()) for ap in upper))
        return frozenset.intersection(*(frozenset(live.get(ap) or ()) for ap in upper))

    def covered(self, live: dict, project: str, *, any_upper: bool = False) -> frozenset:
        """Services an identity is denied in one project now."""
        return frozenset(live.get(self.project_point(project)) or ()) | self._above(live, project, any_upper=any_upper)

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
            add_hold(out, p, (star - kept) & self.covered(live, p, any_upper=True))
        for scope, svcs in total.items():
            if scope != ALL:
                add_hold(out, scope, frozenset(svcs) & self.covered(live, scope, any_upper=True))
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


def source_groups(source: str | None) -> list[str]:
    """Extracts group ids from a source string ('group:a' -> ['a'], 'group:a+group:b' -> ['a', 'b'])."""
    if not isinstance(source, str):
        return []
    out: list[str] = []
    for tok in source.split("+"):
        if tok.startswith("group:") and tok[6:] and tok[6:] not in out:
            out.append(tok[6:])
    return out


def format_group_source(gids) -> str:
    """Formats one or more group ids into a canonical rule/detail source ('group:a' or 'group:a+group:b')."""
    uniq: list[str] = []
    for g in gids or ():
        if g and g not in uniq:
            uniq.append(g)
    return "+".join("group:" + g for g in uniq)


def merge_strictest(user_rule: dict | None, group_rules: list[tuple[str, dict]], *,
                    defaults: dict, default_action: str | None, default_scope: str,
                    project_defaults: dict, mode: str = "manual",
                    default_services=None, metered_surfaces=None) -> dict:
    """Effective limits with multi-group `strictest` resolution.

    - `user_rule` (if present, type='limit') still wins over all groups for every field it sets (including explicit 0).
    - Across `group_rules` ([(source, rule)] ordered by (priority, id)), each limit dimension (cost/token/request,
      including inside `service_caps` and `project_caps`) takes the LOWEST positive value; 0/None means "this group
      sets no limit" and does not override another group's positive limit or the policy default.
    - Among the group(s) that supply the winning lowest value, the most severe effective `on_limit` applies (respecting
      service account `_max_action` and `_confirmed_services` so an unconfirmed service account is never blocked).
    - `contributing_groups` lists every group id that supplied at least one winning limit value."""
    def own_services(rule: dict | None) -> list | None:
        if not isinstance(rule, dict) or rule.get("services") is None or rule.get("_max_action") == "notify":
            return None
        confirmed = rule.get("_confirmed_services")
        return [s for s in rule["services"] if confirmed is None or s in confirmed] or None

    user_services = own_services(user_rule)
    def_svcs_list = list(default_services or config.VALID_SERVICES)
    def_met_list = list(metered_surfaces or config.VALID_SERVICES)

    def detail_of(source: str, rule: dict, *entries, service: str | None = None,
                  fallback_services=None, scope: str | None = None) -> dict:
        action = next((e.get("on_limit") for e in entries if e.get("on_limit")), None) or rule.get("on_limit")
        confirmed = rule.get("_confirmed_services")
        services = rule.get("services") or rule.get("metered_services") or fallback_services
        if confirmed is not None and services is not None:
            services = [s for s in services if s in confirmed]
        on_limit = weaker(action, rule.get("_max_action"))
        if service is not None and confirmed is not None and service not in confirmed:
            on_limit = weaker(on_limit, "notify")
        if service is None and confirmed is not None and services == []:
            on_limit = weaker(on_limit, "notify")
        det = {"on_limit": on_limit, "source": source,
               "metered": rule.get("metered_services"), "services": services,
               "allowed_services": confirmed}
        if scope is not None:
            det["scope"] = scope
        return det

    default_detail = {d: {"on_limit": default_action, "source": "policy", "metered": None,
                          "services": user_services, "scope": default_scope}
                      for d in DIMENSIONS}
    project_default_detail = {d: {"on_limit": default_action, "source": "project_default",
                                  "metered": None, "services": user_services}
                              for d in DIMENSIONS}
    out: dict = {"detail": {}, "default_detail": project_default_detail, "project_caps": {}, "service_caps": {},
                 "scope": None}

    def take_user(target: dict, rule: dict, entry: dict, *parents, service: str | None = None,
                  scope: str | None = None):
        for dim in DIMENSIONS:
            if target.get(dim) is not None or entry.get(dim) is None:
                continue
            det = detail_of("user", rule, entry, *parents, service=service,
                            fallback_services=user_services, scope=scope)
            target[dim] = float(entry[dim]) if dim == "cost_cap" else int(entry[dim])
            target.setdefault("detail", {})[dim] = det

    # 1. User's own rule wins first (including explicit 0 = unlimited).
    if isinstance(user_rule, dict):
        user_scope = user_rule.get("scope") or default_scope
        take_user(out, user_rule, user_rule, scope=user_scope)
        if user_rule.get("scope") is not None:
            out["scope"] = user_rule["scope"]
        for svc, entry in (user_rule.get("service_caps") or {}).items():
            if isinstance(entry, dict):
                take_user(out["service_caps"].setdefault(svc, {}), user_rule, entry, service=svc, scope=user_scope)
        for p, entry in (user_rule.get("project_caps") or {}).items():
            if not isinstance(entry, dict):
                continue
            pcap = out["project_caps"].setdefault(p, {"origin": "user", "detail": {}, "service_caps": {}})
            take_user(pcap, user_rule, entry)
            for svc, sentry in (entry.get("service_caps") or {}).items():
                if isinstance(sentry, dict):
                    take_user(pcap["service_caps"].setdefault(svc, {}), user_rule, sentry, entry, service=svc)

    # 2. Group rules: lowest positive value per dimension across all groups; 0/None = sets no limit.
    # Preserves every non-dominated stratum across distinct (metered_services, effective_action, denied_services, scope)
    # so a lower `notify`, `per_project`, or narrower-surface group cap never drops a higher `block`, `total`-scoped,
    # or other-surface group cap (nor drops the global policy default auto-block on uncovered surfaces or weaker scopes).
    def take_strictest_groups(target: dict, candidates: list[tuple[str, dict, dict, tuple]], *,
                              service: str | None = None,
                              fallback_defaults: dict | None = None,
                              fallback_detail: dict | None = None,
                              is_project: bool = False) -> bool:
        added_any = False
        for dim in DIMENSIONS:
            if target.get(dim) is not None:
                continue
            pos = [(src, r, e, ps) for src, r, e, ps in candidates
                   if e.get(dim) is not None and float(e[dim]) > 0]
            if not pos:
                continue
            val_of = (lambda e: float(e[dim])) if dim == "cost_cap" else (lambda e: int(e[dim]))

            # Build normalized candidate strata and merge exact-signature ties on (val, eff_met, eff_act, eff_svcs, eff_scope).
            buckets: dict[tuple, list[tuple]] = {}
            bucket_order: list[tuple] = []
            for src, r, e, ps in pos:
                val = val_of(e)
                eff_scope = None if is_project else (r.get("scope") or default_scope)
                det = detail_of(src, r, e, *ps, service=service, scope=eff_scope)
                eff_act = effective_action(det["on_limit"], mode)
                eff_met = (frozenset([service]) if service is not None
                           else frozenset(det["metered"] if det["metered"] is not None else def_met_list))
                if eff_act != "block":
                    eff_svcs = frozenset()
                elif service is not None:
                    eff_svcs = (frozenset([service])
                                if det["allowed_services"] is None or service in det["allowed_services"]
                                else frozenset())
                else:
                    raw_svcs = det["services"] if det["services"] is not None else def_svcs_list
                    eff_svcs = frozenset(s for s in raw_svcs
                                         if det["allowed_services"] is None or s in det["allowed_services"])
                sig_val = float(val) if dim == "cost_cap" else int(val)
                sig = (sig_val, eff_met, eff_act, eff_svcs, eff_scope)
                if sig not in buckets:
                    buckets[sig] = []
                    bucket_order.append(sig)
                buckets[sig].append((src, val, det))

            strata: list[dict] = []
            for sig in bucket_order:
                group_items = buckets[sig]
                sig_val, eff_met, eff_act, eff_svcs, eff_scope = sig
                val = group_items[0][1]
                gids = [g for src, _, _ in group_items for g in source_groups(src)]
                combined_source = format_group_source(gids)
                rep = max(group_items, key=lambda item: (1 if item[2]["on_limit"] in ACTIONS else 0))
                if len(group_items) == 1:
                    det = dict(group_items[0][2], source=combined_source)
                else:
                    if all(item[2]["allowed_services"] is None for item in group_items):
                        comb_allowed = None
                    else:
                        allowed_set = {s for item in group_items for s in (item[2]["allowed_services"] or ())}
                        comb_allowed = [s for s in config.VALID_SERVICES if s in allowed_set]
                    comb_met = (None if all(item[2]["metered"] is None for item in group_items)
                                else [s for s in config.VALID_SERVICES if s in eff_met])
                    comb_svcs = (None if (service is not None or (
                        all(item[2]["services"] is None for item in group_items) and comb_allowed is None))
                        else ([s for s in config.VALID_SERVICES if s in eff_svcs] or None))
                    det = {"on_limit": rep[2]["on_limit"], "source": combined_source, "metered": comb_met,
                           "services": comb_svcs, "allowed_services": comb_allowed}
                    if eff_scope is not None:
                        det["scope"] = eff_scope
                strata.append({
                    "val": val,
                    "sig_val": sig_val,
                    "det": det,
                    "eff_met": eff_met,
                    "eff_act": eff_act,
                    "rank": _RANK[eff_act],
                    "eff_svcs": eff_svcs,
                    "eff_scope": eff_scope,
                    "scope_rank": _SCOPE_RANK.get(eff_scope, 1) if eff_scope is not None else 1,
                    "source": combined_source,
                })

            # Keep only Pareto non-dominated strata: A dominates B iff A fires at <= limit with >= scope strictness
            # (`total` dominates `per_project`), >= metered surfaces, >= action severity, and (when B blocks) denies
            # >= services. Comparing exact `sig_val` matches the bucket key so dominance is a strict partial order and
            # `surviving` is guaranteed non-empty.
            def dominates(a: dict, b: dict) -> bool:
                if a["sig_val"] > b["sig_val"]:
                    return False
                if a["scope_rank"] < b["scope_rank"]:
                    return False
                if not (a["eff_met"] >= b["eff_met"]):
                    return False
                if a["rank"] < b["rank"]:
                    return False
                if b["eff_act"] == "block" and not (a["eff_svcs"] >= b["eff_svcs"]):
                    return False
                return True

            surviving = [b for i, b in enumerate(strata)
                         if not any(i != j and dominates(a, b) for j, a in enumerate(strata))]
            surviving.sort(key=lambda s: (float(s["val"]), -s["scope_rank"], -s["rank"], s["source"]))

            # CMP-P1-01 / G2-P1-05: Preserve global/project policy default as a Pareto fallback stratum when groups
            # only set a partial-surface cap (leaving default surfaces uncovered) or a strictly lower weaker-action or
            # weaker-scope cap (e.g. a narrow `per_project` / `notify` group below the `total` global auto-block
            # default). A full-surface group with >= default severity & scope still replaces the policy default (so VIP
            # groups can raise caps cleanly).
            extra_fallback: list[dict] = []
            raw_def_val = (fallback_defaults or {}).get(dim)
            if service is None and raw_def_val is not None and float(raw_def_val) > 0:
                def_val = float(raw_def_val) if dim == "cost_cap" else int(raw_def_val)
                def_det = dict((fallback_detail or {}).get(dim) or default_detail[dim])
                if not is_project and def_det.get("scope") is None:
                    def_det["scope"] = default_scope
                def_eff_scope = None if is_project else (def_det.get("scope") or default_scope)
                def_scope_rank = _SCOPE_RANK.get(def_eff_scope, 1) if def_eff_scope is not None else 1
                def_act = effective_action(def_det.get("on_limit"), mode)
                def_rank = _RANK[def_act]
                def_met = frozenset(def_met_list)
                def_svcs = (frozenset(def_det.get("services") if def_det.get("services") is not None else def_svcs_list)
                            if def_act == "block" else frozenset())
                covered_met = frozenset().union(*(s["eff_met"] for s in surviving))
                uncovered_met = def_met - covered_met
                min_group_val = min(float(s["val"]) for s in surviving)
                full_group_replaces = any(
                    s["eff_met"] >= def_met and s["rank"] >= def_rank
                    and s["scope_rank"] >= def_scope_rank
                    and (def_act != "block" or s["eff_svcs"] >= def_svcs)
                    for s in surviving
                )
                def_stratum = None
                if uncovered_met:
                    if min_group_val < float(def_val):
                        def_stratum = {
                            "val": def_val, "sig_val": def_val, "det": def_det,
                            "eff_met": def_met, "eff_act": def_act, "rank": def_rank, "eff_svcs": def_svcs,
                            "eff_scope": def_eff_scope, "scope_rank": def_scope_rank,
                        }
                    else:
                        unc_list = [s for s in config.VALID_SERVICES if s in uncovered_met]
                        def_stratum = {
                            "val": def_val, "sig_val": def_val,
                            "det": dict(def_det, metered=unc_list),
                            "eff_met": uncovered_met, "eff_act": def_act, "rank": def_rank, "eff_svcs": def_svcs,
                            "eff_scope": def_eff_scope, "scope_rank": def_scope_rank,
                        }
                elif not full_group_replaces and min_group_val < float(def_val):
                    def_stratum = {
                        "val": def_val, "sig_val": def_val, "det": def_det,
                        "eff_met": def_met, "eff_act": def_act, "rank": def_rank, "eff_svcs": def_svcs,
                        "eff_scope": def_eff_scope, "scope_rank": def_scope_rank,
                    }
                if def_stratum is not None and not any(dominates(s, def_stratum) for s in surviving):
                    extra_fallback.append({"limit": def_stratum["val"], "detail": def_stratum["det"]})

            headline = surviving[0]
            target[dim] = headline["val"]
            target.setdefault("detail", {})[dim] = headline["det"]
            extras = [{"limit": s["val"], "detail": s["det"]} for s in surviving[1:]] + extra_fallback
            if extras:
                target.setdefault("extra_checks", {})[dim] = extras
            added_any = True
        return added_any

    if group_rules:
        take_strictest_groups(out, [(src, r, r, ()) for src, r in group_rules],
                              fallback_defaults=defaults, fallback_detail=default_detail)
        all_svcs: list[str] = []
        for _, r in group_rules:
            for svc in (r.get("service_caps") or {}):
                if svc not in all_svcs:
                    all_svcs.append(svc)
        for svc in all_svcs:
            cands = [(src, r, r["service_caps"][svc], ())
                     for src, r in group_rules if isinstance((r.get("service_caps") or {}).get(svc), dict)]
            slot = out["service_caps"].get(svc)
            created = slot is None
            if created:
                slot = {}
            added = take_strictest_groups(slot, cands, service=svc)
            if created and added:
                out["service_caps"][svc] = slot

        all_projs: list[str] = list(out["project_caps"].keys())
        for _, r in group_rules:
            for p in (r.get("project_caps") or {}):
                if p not in all_projs:
                    all_projs.append(p)
        for p in all_projs:
            p_cands = [(src, r, r["project_caps"][p], ())
                       for src, r in group_rules if isinstance((r.get("project_caps") or {}).get(p), dict)]
            slot = out["project_caps"].get(p)
            created = slot is None
            if created:
                slot = {"origin": "", "detail": {}, "service_caps": {}}
            added = take_strictest_groups(slot, p_cands, is_project=True)
            psvcs: list[str] = list(slot["service_caps"].keys())
            for _, r in group_rules:
                pe = (r.get("project_caps") or {}).get(p)
                if isinstance(pe, dict):
                    for svc in (pe.get("service_caps") or {}):
                        if svc not in psvcs:
                            psvcs.append(svc)
            for svc in psvcs:
                scands = []
                for src, r in group_rules:
                    pe = (r.get("project_caps") or {}).get(p)
                    if isinstance(pe, dict) and isinstance((pe.get("service_caps") or {}).get(svc), dict):
                        scands.append((src, r, pe["service_caps"][svc], (pe,)))
                sslot = slot["service_caps"].get(svc)
                screated = sslot is None
                if screated:
                    sslot = {}
                sadded = take_strictest_groups(sslot, scands, service=svc, is_project=True)
                if screated and sadded:
                    slot["service_caps"][svc] = sslot
                    added = True
            if created and added:
                # Origin names the group(s) that supplied this project's caps (headline and surviving strata).
                pgids = []
                p_dets = list((slot.get("detail") or {}).values())
                for exs in (slot.get("extra_checks") or {}).values():
                    p_dets.extend(ex["detail"] for ex in exs if isinstance(ex, dict) and isinstance(ex.get("detail"), dict))
                for se in (slot.get("service_caps") or {}).values():
                    p_dets.extend((se.get("detail") or {}).values())
                    for exs in (se.get("extra_checks") or {}).values():
                        p_dets.extend(ex["detail"] for ex in exs if isinstance(ex, dict) and isinstance(ex.get("detail"), dict))
                for det in p_dets:
                    for g in source_groups(det.get("source")):
                        if g not in pgids:
                            pgids.append(g)
                slot["origin"] = format_group_source(pgids) if pgids else "group"
                out["project_caps"][p] = slot

    # 3. Policy defaults for any remaining unset dimension.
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

    if out["scope"] is None:
        if group_rules:
            eff_scopes = [r.get("scope") or default_scope for _, r in group_rules]
            if any(
                float(out.get(dim) or 0) > 0 and ((out.get("detail") or {}).get(dim) or {}).get("scope") == "total"
                for dim in DIMENSIONS
            ) or any(
                isinstance(ex, dict) and float(ex.get("limit") or 0) > 0
                and (ex.get("detail") or {}).get("scope") == "total"
                for exs in (out.get("extra_checks") or {}).values()
                for ex in (exs or ())
            ):
                eff_scopes.append("total")
            out["scope"] = "total" if "total" in eff_scopes else "per_project"
        else:
            out["scope"] = default_scope

    # Collect contributing group ids in the person's (priority, id) group order.
    group_order = [g for src, _ in group_rules for g in source_groups(src)]
    seen_groups: set[str] = set()
    active_details: list[dict] = []

    def collect(entry: dict):
        det_map = entry.get("detail") or {}
        extra_map = entry.get("extra_checks") or {}
        for dim in DIMENSIONS:
            if float(entry.get(dim) or 0) > 0:
                det = det_map.get(dim) or {}
                active_details.append(det)
                seen_groups.update(source_groups(det.get("source")))
                for ex in extra_map.get(dim) or ():
                    if isinstance(ex, dict) and float(ex.get("limit") or 0) > 0:
                        edet = ex.get("detail") or {}
                        active_details.append(edet)
                        seen_groups.update(source_groups(edet.get("source")))

    collect(out)
    for sentry in (out.get("service_caps") or {}).values():
        collect(sentry)
    for pcap in (out.get("project_caps") or {}).values():
        collect(pcap)
        for sentry in (pcap.get("service_caps") or {}).values():
            collect(sentry)

    contributing = [g for g in group_order if g in seen_groups]
    for g in sorted(seen_groups):
        if g not in contributing:
            contributing.append(g)

    # Summary services / metered_services for non-exact fallback paths and status display.
    if user_rule is not None:
        out["services"] = user_services if user_services is not None else (
            list(user_rule["metered_services"]) if user_rule.get("metered_services") is not None else None)
        out["metered_services"] = (list(user_rule["metered_services"])
                                   if user_rule.get("metered_services") is not None else None)
    else:
        strat_dets = [d for d in active_details if source_groups(d.get("source")) or d.get("source") == "policy"]
        if strat_dets and any(d.get("metered") is not None for d in strat_dets):
            met_union = {s for d in strat_dets
                         for s in (d["metered"] if d.get("metered") is not None else def_met_list)}
            out["metered_services"] = [s for s in config.VALID_SERVICES if s in met_union]
        else:
            out["metered_services"] = None
        if strat_dets and any(d.get("services") is not None for d in strat_dets):
            svc_union = {s for d in strat_dets
                         for s in (d["services"] if d.get("services") is not None else def_svcs_list)
                         if d.get("allowed_services") is None or s in d["allowed_services"]}
            out["services"] = [s for s in config.VALID_SERVICES if s in svc_union] or None
        else:
            out["services"] = None

    out["is_limit"] = bool(user_rule is not None or contributing)
    out["contributing_groups"] = contributing
    out["strictest"] = True
    return out


def needs_exact(eff: dict) -> bool:
    """True when some new field shapes these limits, so the pre-1.9 evaluation cannot express them."""
    if eff.get("extra_checks"):
        return True
    details = list((eff.get("detail") or {}).values())
    for pcap in (eff.get("project_caps") or {}).values():
        details += list((pcap.get("detail") or {}).values())
        if pcap.get("service_caps") or pcap.get("extra_checks"):
            return True
    if eff.get("service_caps"):
        return True
    if any(d.get("on_limit") or d.get("metered") is not None
           or (d.get("scope") and d.get("scope") != eff.get("scope")) for d in details):
        return True
    if eff.get("strictest") and eff.get("contributing_groups"):
        return True
    return False
