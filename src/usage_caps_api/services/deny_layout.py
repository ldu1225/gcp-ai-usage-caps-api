"""Capacity-aware physical layout of managed IAM Deny v2 entries (sharding + tag-conditioned overflow).

Verified limits of IAM Deny v2 (live, 2026-12):
  * a single deny policy is rejected with "The size of the policy is too large" long before 2,500 principals
    (about 845 short workforce subjects, about 487 Entra-oid style subjects per policy) -> every attachment point is
    split into several policies ("shards");
  * all deny policies of one resource share BOTH a fixed limit of 2,500 principals (quota
    DenyPolicyMembersCountPerProject, isFixed) AND an undocumented ~300 KiB (~307,200 B) total serialized size limit
    across all deny policies attached to that resource (which also rejects with HTTP 429 QUOTA_EXCEEDED even when
    Principals after proposed change <= 2,500 for long Entra-length WIF subjects). When a project (or the organization
    in scope mode) hits either its principal limit or its byte limit, the extra people are placed on an ancestor
    (folder / organization) inside rules whose `denialCondition` only matches the projects they belong to
    (`resource.matchTag('<org>/gcp-ai-caps', '<project>')`). Verified live: the condition blocks only the tagged
    project, untagged / differently tagged projects keep working, for all three AI permissions.

The module is pure (no I/O). `enforcers.py` reads the physical state, calls `plan_layout`, writes the shards in a
make-before-break order and records the layout in the store.

Terminology
  logical attachment point  where the caps engine *wants* a deny entry (a managed project, or the folder /
                            organization scope in scope mode). This is what every status view reports.
  host                      the resource a physical deny policy is attached to (logical point, or an ancestor).
  rule key                  (services, condition). condition None = unconditional, ("tagkey",) = every managed
                            project below the host, ("projects", frozenset) = only those projects.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

IAM_RESOURCE_PRINCIPAL_LIMIT = 2500     # fixed per resource across all deny policies (not adjustable)
IAM_RESOURCE_RULE_LIMIT = 500
IAM_RESOURCE_BYTES_LIMIT = 280000       # proactive budget below GCP's measured ~300 KiB (307,200 B) per-resource cap
MIN_RESOURCE_BYTES = 50000
MAX_RESOURCE_BYTES = 350000
DEFAULT_RESERVE = 0                     # foreign usage is learned exactly from IAM's QUOTA_EXCEEDED error metadata
DEFAULT_SHARD_PRINCIPALS = 400          # conservative: live max was ~487 for Entra-oid style workforce subjects
DEFAULT_SHARD_BYTES = 45000             # estimated JSON bytes per shard (live rejection started around 63-82 KB)
MIN_SHARD_PRINCIPALS = 25
MAX_PROJECTS_PER_CONDITION = 10         # safely below live GCP CEL limit of 13 clauses (12 '||' logical operators)
MAX_SHARDS_PER_HOST = 60

_TAG_KEY_RE = re.compile(r"^[0-9]{1,30}/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?\Z")
_TAG_VAL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?\Z")
_MATCH_RE = re.compile(
    r"resource\.matchTag\(\s*'([0-9]{1,30}/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)'\s*,"
    r"\s*'([A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)'\s*\)"
)
_HAS_RE = re.compile(r"^\s*resource\.hasTagKey\(\s*'([0-9]{1,30}/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)'\s*\)\s*$")


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------

def valid_tag_key(tag_key) -> bool:
    return isinstance(tag_key, str) and bool(_TAG_KEY_RE.fullmatch(tag_key))


def valid_tag_value(value) -> bool:
    return isinstance(value, str) and bool(_TAG_VAL_RE.fullmatch(value))


def condition_expression(cond, tag_key: str) -> str | None:
    if cond is None:
        return None
    if not valid_tag_key(tag_key):
        raise ValueError("invalid overflow tag key for CEL condition")
    if cond[0] == "tagkey":
        return "resource.hasTagKey('%s')" % tag_key
    projects = sorted(cond[1])
    if not projects:
        raise ValueError("empty project set for CEL condition")
    for p in projects:
        if not valid_tag_value(p):
            raise ValueError("invalid project tag value for CEL condition")
    return " || ".join("resource.matchTag('%s', '%s')" % (tag_key, p) for p in projects)


def condition_title(cond) -> str:
    if cond is None:
        return ""
    if cond[0] == "tagkey":
        return "gcp-ai-caps: managed projects"
    return ("gcp-ai-caps: " + ",".join(sorted(cond[1])))[:100]


def parse_condition(expression, tag_key: str):
    """Returns the condition tuple for an expression written by this module, or False when it is foreign."""
    if expression in (None, ""):
        return None
    if not isinstance(expression, str) or not valid_tag_key(tag_key):
        return False
    m = _HAS_RE.match(expression)
    if m:
        return ("tagkey",) if m.group(1) == tag_key else False
    parts = [p.strip() for p in expression.split("||")]
    projects = set()
    for part in parts:
        mm = _MATCH_RE.fullmatch(part)
        if not mm or mm.group(1) != tag_key or not valid_tag_value(mm.group(2)):
            return False
        projects.add(mm.group(2))
    return ("projects", frozenset(projects)) if projects else False


# ---------------------------------------------------------------------------
# Physical state
# ---------------------------------------------------------------------------

@dataclass
class Shard:
    policy_id: str
    exists: bool = False
    etag: str | None = None
    rules: dict = field(default_factory=dict)      # {(services frozenset, cond): set(principal uri)}
    deleted: set = field(default_factory=set)      # principals IAM shows as `deleted:...?uid=` (plain form in `rules`)
    batch_named: bool = False                      # some Gemini Platform rule names the batch permission ...
    batch_unnamed: bool = False                    # ... and some does not (enforcers.batch_mismatch)

    def principals(self) -> set:
        out = set()
        for ps in self.rules.values():
            out |= set(ps)
        return out


@dataclass
class Host:
    attachment: str
    shards: dict = field(default_factory=dict)     # {policy_id: Shard}
    error: str | None = None
    foreign: bool = False

    def principals(self) -> set:
        out = set()
        for sh in self.shards.values():
            out |= sh.principals()
        return out

    def entries(self) -> list:
        """[(principal, services, cond)] for every rule entry on this host."""
        out = []
        for sh in self.shards.values():
            for (svcs, cond), ps in sh.rules.items():
                for p in ps:
                    out.append((p, svcs, cond))
        return out


def estimate_rule_bytes(svcs, cond, principals, tag_key: str) -> int:
    expr = condition_expression(cond, tag_key) or ""
    # Gemini Platform may carry a second permission (block_batch_prediction): always budget for it, so switching the
    # setting on never pushes a full policy over the size limit.
    permissions = len(svcs) + (1 if "gemini_platform" in svcs else 0)
    return 260 + len(expr) + 60 * permissions + sum(len(p) + 4 for p in principals)


# ---------------------------------------------------------------------------
# Effective (logical) view
# ---------------------------------------------------------------------------

def effective_by_project(hosts: dict, hierarchy: dict) -> dict:
    """{project: {principal: services}} effective through any host (unconditional on the project itself, or any
    ancestor rule whose condition covers the project). `hierarchy` = {project: [ancestor attachments nearest first]}."""
    out: dict = {}
    for project, ancestors in hierarchy.items():
        cur: dict = {}
        project_ap = project_attachment_of(project)
        for ap in [project_ap] + list(ancestors or ()):
            host = hosts.get(ap)
            if host is None or host.error or host.foreign:
                continue
            for p, svcs, cond in host.entries():
                if _covers(cond, project, ap == project_ap):
                    cur[p] = frozenset(cur.get(p, frozenset()) | svcs)
        out[project] = cur
    return out


def _covers(cond, project: str, on_project: bool) -> bool:
    if cond is None:
        return True          # unconditional: covers every project below the host
    if cond[0] == "tagkey":
        return True          # every managed (tagged) project below the host
    return project in cond[1]


def project_attachment_of(project: str) -> str:
    return "cloudresourcemanager.googleapis.com/projects/%s" % project


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

@dataclass
class PlanInput:
    logical: dict                    # {logical_ap: {principal: frozenset(services)}}
    targets: dict                    # {logical_ap: frozenset(projects)} projects a logical point covers
    hierarchy: dict                  # {project: [ancestor attachments nearest first]} (may be partial / empty)
    current: dict                    # {host_ap: Host}
    capacity: dict                   # {host_ap: int} max principals our policies may use on that host
    bytes_capacity: dict | None = None  # {host_ap: int} max estimated serialized bytes our policies may use on host
    rule_capacity: dict | None = None   # {host_ap: int} max rules our policies may use on host (<= 500 - foreign)
    tag_key: str = ""
    tagged: frozenset = frozenset()  # projects whose tag binding exists (overflow may target them)
    managed: frozenset = frozenset() # every managed project (kept for callers; overflow uses explicit matchTag only)
    project_hosts: frozenset = frozenset()  # projects whose own resource may host overflow (unconditional rule):
                                            # the level below an organization / folder logical point
    require_tagged: bool = True      # when True, never write dead tag-conditioned ancestor rules for untagged projects


@dataclass
class PlanResult:
    hosts: dict                      # {host_ap: {(svcs, cond): set(principals)}}
    held: list                       # [(principal, logical_ap, [projects])] could not be placed anywhere
    spilled: dict                    # {logical_ap: count} people moved out of their logical point
    untagged: set                    # projects that need a tag binding for their overflow to take effect


def _sticky_order(people, current_host: Host | None):
    here = current_host.principals() if current_host is not None else set()
    return sorted(people, key=lambda p: (0 if p in here else 1, p))


def plan_layout(inp: PlanInput) -> PlanResult:
    hosts: dict = {}
    used: dict = {}
    used_bytes: dict = {}
    held: list = []
    spilled: dict = {}
    untagged: set = set()

    def _byte_cap(host) -> int:
        if inp.bytes_capacity is None:
            return IAM_RESOURCE_BYTES_LIMIT
        return int(inp.bytes_capacity.get(host, IAM_RESOURCE_BYTES_LIMIT))

    def _rule_cap(host) -> int:
        if inp.rule_capacity is None:
            return IAM_RESOURCE_RULE_LIMIT
        return int(inp.rule_capacity.get(host, IAM_RESOURCE_RULE_LIMIT))

    def _conds_cost(host, svcs, conds, principal) -> int:
        h_rules = hosts.get(host) or {}
        svcs_f = frozenset(svcs)
        added = 0
        seen_keys = set()
        for cond in conds:
            key = (svcs_f, cond)
            if key in h_rules and principal in h_rules[key]:
                continue
            added += len(principal) + 4
            if key not in h_rules and key not in seen_keys:
                added += estimate_rule_bytes(svcs_f, cond, (), inp.tag_key)
                seen_keys.add(key)
        return added

    def put(host, svcs, cond, principal):
        key = (frozenset(svcs), cond)
        cost = _conds_cost(host, svcs, (cond,), principal)
        hosts.setdefault(host, {}).setdefault(key, set()).add(principal)
        used.setdefault(host, set()).add(principal)
        used_bytes[host] = used_bytes.get(host, 0) + cost

    def room(host, principal, svcs=None, conds=()) -> bool:
        cap = int(inp.capacity.get(host, 0))
        if cap <= 0:
            return False
        if principal not in used.get(host, set()) and len(used.get(host, set())) >= cap:
            return False
        bcap = _byte_cap(host)
        if bcap <= 0:
            return False
        rcap = _rule_cap(host)
        if rcap <= 0:
            return False
        if svcs is not None and conds:
            h_rules = hosts.get(host) or {}
            svcs_f = frozenset(svcs)
            new_rules = len({(svcs_f, c) for c in conds if (svcs_f, c) not in h_rules})
            if len(h_rules) + new_rules > rcap:
                return False
            added = _conds_cost(host, svcs, conds, principal)
        else:
            added = 0 if principal in used.get(host, set()) else (len(principal) + 4)
        return used_bytes.get(host, 0) + added <= bcap

    # 1. Primary placement: every logical point keeps as many people as its principal AND byte limits allow (sticky first).
    overflow: dict = {}   # {(principal, services): set(projects)}
    origin: dict = {}     # {(principal, services): [logical aps]}
    for lap in sorted(inp.logical):
        people = inp.logical[lap]
        order = _sticky_order(people, inp.current.get(lap))
        for p in order:
            svcs = people[p]
            if room(lap, p, svcs, (None,)):
                put(lap, svcs, None, p)
            else:
                key = (p, frozenset(svcs))
                overflow.setdefault(key, set()).update(inp.targets.get(lap) or ())
                origin.setdefault(key, []).append(lap)
                spilled[lap] = spilled.get(lap, 0) + 1

    # 2. Overflow placement on ancestors with tag conditions (greedy cover, sticky overflow users & sticky host first).
    subtree: dict = {}
    for proj, ancestors in inp.hierarchy.items():
        for anc in ancestors or ():
            subtree.setdefault(anc, set()).add(proj)
    project_host_aps: dict = {}
    for proj in inp.project_hosts:
        pap = project_attachment_of(proj)
        project_host_aps[pap] = proj
        subtree.setdefault(pap, set()).add(proj)
    cur_host_of: dict = {}
    live_by_principal: dict = {}
    for hap, host in inp.current.items():
        if host is None or host.error or host.foreign:
            continue
        for p, svcs, cond in host.entries():
            live_by_principal.setdefault(p, []).append((hap, frozenset(svcs), cond))
            if cond is not None or hap in project_host_aps:
                cur_host_of.setdefault(p, set()).add(hap)
    tagged_set = set(inp.tagged or ())

    def _pin_live_fallback(p: str, svcs: frozenset, uncovered: set, origins: list) -> set:
        """Fail-closed: if `p` is already denied live for some of `(svcs, uncovered)` and could not be placed
        elsewhere after capacity/rule/byte shrinkage, pin the already-live subset back on its existing host."""
        rem = set(uncovered)
        for hap, c_svcs, c_cond in live_by_principal.get(p) or ():
            keep_svcs = frozenset(svcs) & c_svcs
            if not keep_svcs:
                continue
            hap_pid = hap.split("/projects/", 1)[1] if "/projects/" in hap else None
            if c_cond is None or c_cond[0] == "tagkey":
                if not rem and hap in origins:
                    put(hap, keep_svcs, c_cond, p)
                    continue
                if hap_pid is not None:
                    hit = {hap_pid} & rem
                elif hap in origins:
                    hit = set(rem)
                else:
                    hit = rem & subtree.get(hap, set())
                if hit:
                    put(hap, keep_svcs, c_cond, p)
                    if keep_svcs == frozenset(svcs):
                        rem -= hit
            elif c_cond[0] == "projects":
                hit = rem & set(c_cond[1])
                if hit:
                    pin_cond = c_cond if hit == set(c_cond[1]) else ("projects", frozenset(hit))
                    put(hap, keep_svcs, pin_cond, p)
                    if keep_svcs == frozenset(svcs):
                        rem -= hit
        return rem

    def _overflow_sort_key(kv):
        (p, svcs), _projs = kv
        return (0 if p in live_by_principal else 1, 0 if p in cur_host_of else 1, p, sorted(svcs))

    for (p, svcs), projects in sorted(overflow.items(), key=_overflow_sort_key):
        uncovered = set(projects)
        origins = origin[(p, svcs)]
        if not uncovered:
            # Scope point with unresolved empty targets: still pin already-live unconditional entries.
            pinned_empty = False
            for hap, c_svcs, c_cond in live_by_principal.get(p) or ():
                keep_svcs = frozenset(svcs) & c_svcs
                if keep_svcs and hap in origins and (c_cond is None or c_cond[0] == "tagkey"):
                    put(hap, keep_svcs, c_cond, p)
                    if keep_svcs == frozenset(svcs):
                        pinned_empty = True
            if not pinned_empty:
                held.append((p, origins[0], []))
            continue
        while uncovered:
            cands = set()
            for proj in uncovered:
                for anc in inp.hierarchy.get(proj) or ():
                    cands.add(anc)
                pap = project_attachment_of(proj)
                if pap in project_host_aps:
                    cands.add(pap)
            best = None
            for anc in cands:
                raw_cover = uncovered & subtree.get(anc, set())
                if not raw_cover:
                    continue
                if anc in project_host_aps:
                    cover = raw_cover
                    conds = (None,)
                else:
                    if not valid_tag_key(inp.tag_key):
                        continue
                    valid_raw = {proj for proj in raw_cover if valid_tag_value(proj)}
                    for proj in valid_raw:
                        if proj not in tagged_set:
                            untagged.add(proj)
                    cover = (valid_raw & tagged_set) if inp.require_tagged else valid_raw
                    if not cover:
                        continue
                    ordered = sorted(cover)
                    conds = tuple(
                        ("projects", frozenset(ordered[i:i + MAX_PROJECTS_PER_CONDITION]))
                        for i in range(0, len(ordered), MAX_PROJECTS_PER_CONDITION)
                    )
                if not room(anc, p, svcs, conds):
                    continue
                depth = min((inp.hierarchy[proj].index(anc) for proj in cover if anc in inp.hierarchy.get(proj, [])),
                            default=99)
                score = (len(cover), 1 if anc in cur_host_of.get(p, set()) else 0,
                         1 if anc in project_host_aps else 0, -depth, anc)
                if best is None or score > best[0]:
                    best = (score, anc, cover, conds)
            if best is None:
                rem = _pin_live_fallback(p, svcs, uncovered, origins)
                if rem:
                    held.append((p, origins[0], sorted(rem)))
                break
            _, anc, cover, conds = best
            for cond in conds:
                put(anc, svcs, cond, p)
            uncovered -= cover
    return PlanResult(hosts=hosts, held=held, spilled=spilled, untagged=untagged)


# ---------------------------------------------------------------------------
# Shard packing (sticky: an entry stays in its current shard while it fits)
# ---------------------------------------------------------------------------

def shard_ids(base_id: str, n: int) -> list:
    return [base_id] + ["%s-s%d" % (base_id, i) for i in range(1, n)]


def pack_host(desired: dict, current: Host | None, base_id: str, *, tag_key: str,
              max_principals: int = DEFAULT_SHARD_PRINCIPALS, max_bytes: int = DEFAULT_SHARD_BYTES,
              max_rules: int = IAM_RESOURCE_RULE_LIMIT, unpacked: list | None = None) -> dict:
    """{policy_id: {(svcs, cond): set(principals)}} for one host. Empty shards are returned as {} (to delete).

    IAM counts principals once per POLICY (verified live: the same 200 people in 3 rules of one policy count 200) but
    again in every other policy of the resource. So all rule entries of one person always go to the SAME shard, and a
    person stays in the shard that already holds them while it fits (fewer writes, no double counting).
    Pending people are grouped by rule signature and prefer shards that already contain their rule keys so shared
    rules are not duplicated across shards, while strictly obeying max_principals, max_bytes, max_rules, and
    MAX_SHARDS_PER_HOST."""
    max_principals = max(MIN_SHARD_PRINCIPALS, int(max_principals))
    max_rules = max(0, int(max_rules))
    cur_shards = dict((current.shards if current is not None else {}) or {})
    out: dict = {pid: {} for pid in cur_shards}
    load: dict = {pid: [set(), 0] for pid in cur_shards}   # [principals, estimated bytes]
    total_rules = 0

    by_person: dict = {}
    for key, ps in desired.items():
        for principal in ps:
            by_person.setdefault(principal, set()).add(key)

    def new_rules_for(pid, keys) -> int:
        cur_map = out.get(pid) or {}
        return sum(1 for key in keys if key not in cur_map)

    def cost(pid, principal, keys) -> int:
        b = 0
        cur_map = out.get(pid) or {}
        for key in keys:
            b += len(principal) + 4
            if key not in cur_map:
                b += estimate_rule_bytes(key[0], key[1], (), tag_key)
        return b

    def fits(pid, principal, keys) -> bool:
        ps, b = load[pid]
        newp = 0 if principal in ps else 1
        nr = new_rules_for(pid, keys)
        return (len(ps) + newp <= max_principals
                and b + cost(pid, principal, keys) <= max_bytes
                and total_rules + nr <= max_rules)

    def place(pid, principal, keys):
        nonlocal total_rules
        if pid not in out:
            out[pid] = {}
            load[pid] = [set(), 0]
        load[pid][1] += cost(pid, principal, keys)
        for key in keys:
            if key not in out[pid]:
                out[pid][key] = set()
                total_rules += 1
            out[pid][key].add(principal)
        load[pid][0].add(principal)

    cur_live_keys: dict[str, dict[str, set]] = {}
    for pid, sh in sorted(cur_shards.items()):
        for rk, rps in (sh.rules or {}).items():
            for principal in rps:
                cur_live_keys.setdefault(principal, {}).setdefault(pid, set()).add(rk)

    # Pass 1: pin sticky users whose desired keys are already a subset of their live shard keys first so a user
    # expanding onto a brand-new rule key cannot consume `max_rules` ahead of an unchanged live rule key.
    pending = []
    for principal in sorted(by_person):
        keys = by_person[principal]
        homes = sorted(cur_live_keys.get(principal) or ())
        placed_exact = False
        for h in homes:
            if keys <= cur_live_keys[principal][h] and fits(h, principal, keys):
                place(h, principal, keys)
                placed_exact = True
                break
        if not placed_exact:
            pending.append(principal)

    still_pending = []
    for principal in pending:
        keys = by_person[principal]
        homes = sorted(cur_live_keys.get(principal) or ())
        home = homes[0] if homes else None
        if home is not None and fits(home, principal, keys):
            place(home, principal, keys)
        else:
            still_pending.append(principal)
    pending = still_pending

    # Prioritize already-live (sticky) users ahead of brand-new additions so shrinkage never lets a new user displace
    # an existing blocked user. Within each group, sort by exact rule signature to minimize rule duplication.
    def _sig(principal):
        return (0 if principal in cur_live_keys else 1,
                tuple(sorted((tuple(sorted(k[0])), repr(k[1])) for k in by_person[principal])),
                principal)

    ids = shard_ids(base_id, MAX_SHARDS_PER_HOST)
    id_rank = {pid: idx for idx, pid in enumerate(ids)}
    for principal in sorted(pending, key=_sig):
        keys = by_person[principal]
        target = None
        best_score = None
        for pid in ids:
            if pid in out and fits(pid, principal, keys):
                # Prefer existing shards that already hold these rule keys (minimizing cross-shard rule duplication).
                score = (new_rules_for(pid, keys), id_rank[pid])
                if best_score is None or score < best_score:
                    best_score = score
                    target = pid
        if target is None:
            empty_cost = sum(len(principal) + 4 + estimate_rule_bytes(k[0], k[1], (), tag_key) for k in keys)
            if 1 <= max_principals and empty_cost <= max_bytes and total_rules + len(keys) <= max_rules:
                for pid in ids:
                    if pid not in out:
                        out[pid] = {}
                        load[pid] = [set(), 0]
                        target = pid
                        break
        if target is None:
            # Fail-closed: keep already-blocked sticky users pinned on their existing live shard(s) and hold only
            # unplaced new additions (or newly added services/conditions).
            remaining_keys = set(keys)
            live_map = cur_live_keys.get(principal) or {}
            if live_map:
                pinned_exact: set = set()
                for pid, live_k in sorted(live_map.items()):
                    exact_hit = remaining_keys & live_k
                    if exact_hit:
                        place(pid, principal, exact_hit)
                        pinned_exact |= exact_hit
                remaining_keys -= pinned_exact
                if remaining_keys:
                    live_rule_total = sum(len(sh.rules) for sh in cur_shards.values() if getattr(sh, "exists", bool(sh.rules)))
                    rule_cap = max(max_rules, live_rule_total)
                    for pid, live_k in sorted(live_map.items()):
                        for k in list(remaining_keys):
                            for lk in sorted(live_k, key=lambda x: (sorted(x[0]), repr(x[1]))):
                                common_svcs = frozenset(k[0]) & frozenset(lk[0])
                                if not common_svcs:
                                    continue
                                if k[1] == lk[1]:
                                    common_cond = lk[1]
                                    rem_conds: list = []
                                elif (isinstance(k[1], tuple) and len(k[1]) == 2 and k[1][0] == "projects"
                                      and isinstance(lk[1], tuple) and len(lk[1]) == 2 and lk[1][0] == "projects"):
                                    inter = frozenset(k[1][1]) & frozenset(lk[1][1])
                                    if not inter:
                                        continue
                                    common_cond = ("projects", inter)
                                    diff_p = frozenset(k[1][1]) - inter
                                    rem_conds = [("projects", diff_p)] if diff_p else []
                                else:
                                    continue
                                overlap = (common_svcs, common_cond)
                                if total_rules + new_rules_for(pid, {overlap}) <= rule_cap:
                                    place(pid, principal, {overlap})
                                elif total_rules + new_rules_for(pid, {lk}) <= rule_cap:
                                    # Splitting into a new rule key would exceed max_rules; keep the original live
                                    # rule key fail-closed instead of tripping the host rule-capacity invariant.
                                    place(pid, principal, {lk})
                                else:
                                    continue
                                leftover_svcs = frozenset(k[0]) - common_svcs
                                remaining_keys.discard(k)
                                if leftover_svcs:
                                    remaining_keys.add((leftover_svcs, common_cond))
                                for rc in rem_conds:
                                    remaining_keys.add((frozenset(k[0]), rc))
                                break
                if not remaining_keys:
                    continue
            if unpacked is not None:
                unpacked.append((principal, sorted(remaining_keys, key=lambda k: (sorted(k[0]), repr(k[1])))))
                continue
            raise ValueError("deny layout exceeds %d shards or rule/byte budget per resource" % MAX_SHARDS_PER_HOST)
        place(target, principal, keys)
    return out


def build_shard_policy(rules: dict, *, tag_key: str, display: str, etag: str | None = None,
                       permissions: dict | None = None, service_order=()) -> dict:
    out_rules = []
    for (svcs, cond) in sorted(rules, key=lambda k: (sorted(k[0]), repr(k[1]))):
        ps = rules[(svcs, cond)]
        if not ps:
            continue
        deny = {"deniedPrincipals": sorted(ps),
                "deniedPermissions": [p for s in service_order if s in svcs
                                      for p in ([permissions[s]] if isinstance(permissions[s], str) else permissions[s])]}
        expr = condition_expression(cond, tag_key)
        if expr:
            deny["denialCondition"] = {"title": condition_title(cond), "expression": expr}
        out_rules.append({"description": "Deny %s access (managed by gcp-ai-usage-caps-api)"
                          % "+".join(s for s in service_order if s in svcs), "denyRule": deny})
    pol = {"displayName": display, "rules": out_rules}
    if etag:
        pol["etag"] = etag
    return pol


def json_size(policy: dict) -> int:
    return len(json.dumps(policy, separators=(",", ":")))
