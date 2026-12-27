"""User groups: first-class policy subjects with the same capabilities as individual users.

A group is a named set of people (explicit `members` plus optional members synced from a Google Group through the
Cloud Identity API) minus `excluded` people. Everything that can be configured for a user can be configured for a
group:

  - Spend caps   PUT /v1/caps/groups/{id}  type=limit (pool=per_member | shared), allow, block
  - Block        POST /v1/groups/{id}/block | /unblock (IAM Deny v2, all or selected managed projects)
  - Model rules  PUT /v1/groups/{id}/model-rules (allow/deny lists, per-model limits)
  - Exceptions   POST /v1/groups/{id}/exclusions (members that the group policy never applies to)
  - Usage        GET /v1/usage/groups[/{id}]

Resolution order (most specific wins):
    user rule  >  group rule (lowest `priority`, then group id)  >  global policy / default rule
A user-level `allow` rule also overrides a group block. Shared-pool caps are evaluated in addition to each member's
own cap: when the pooled usage of all effective members reaches the group cap, every member that has no user-level
`allow` rule is suspended (all managed projects, or only the over-cap projects for per-project pools).

Service accounts in a group are never blocked casually. Every group rule, pool and block carries
`service_account_action`: `notify` (default) only alerts, `skip` ignores them, `block` denies them, and even then only
the service accounts an administrator confirmed one by one (`confirmed_service_accounts`). They are stored in
`service_account_members`, a field 1.8.x does not read, so an Enforcer Job that was not upgraded cannot block them either.

Group policies are never written into the per-user records. `expand_state` derives the per-person view on the fly,
so removing a member, adding an exclusion or deleting a group rule takes effect immediately and is fully reversible.
"""

from __future__ import annotations

import copy
import dataclasses
import datetime as dt
import logging
import re

from .. import config, identity, timeutil
from ..gcp import GcpError
from ..httpkit import ApiError, now_iso, paginate_list
from ..store import dict_field, list_field
from . import audit, limits, protection, sa_exposure, webhooks

LOG = logging.getLogger("usage_caps_api.groups")

GROUPS_DOC = "groups"
GROUP_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}\Z")
_RESERVED_GROUP_IDS = frozenset({"discover"})
_GROUP_EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{1,253}\.[a-z]{2,63}\Z")
_CUSTOMER_ID_RE = re.compile(r"^C[A-Za-z0-9]{4,32}\Z")
MAX_GROUPS = 500
MAX_MEMBERS = 5000
DEFAULT_PRIORITY = 100
POOLS = ("per_member", "shared")
CI_V1 = "https://cloudidentity.googleapis.com/v1"
CRM_V3 = "https://cloudresourcemanager.googleapis.com/v3"
SYNC_INTERVAL = dt.timedelta(hours=1)
DISCOVER_MAX_MEMBER_PROBES = 30
DISCOVER_SAMPLE_MEMBERS = 50


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ---------------------------------------------------------------------------
# Model
# ---------------------------------------------------------------------------

def _dict_field(doc, key: str, *, doc_name: str = GROUPS_DOC) -> dict:
    return dict_field(doc, key, doc_name=doc_name)


def _group_priority(g) -> int:
    raw = g.get("priority", DEFAULT_PRIORITY) if isinstance(g, dict) else DEFAULT_PRIORITY
    if isinstance(raw, bool):
        return DEFAULT_PRIORITY
    try:
        return int(raw)
    except (TypeError, ValueError):
        return DEFAULT_PRIORITY


def load_groups(ctx) -> dict[str, dict]:
    doc, _ = ctx.store.load(GROUPS_DOC)
    raw = _dict_field(doc, "groups", doc_name=GROUPS_DOC)
    return {gid: g for gid, g in raw.items() if isinstance(g, dict) and GROUP_ID_RE.match(gid)}


def _normalize_member_key(value: str) -> str:
    return identity.cleanup_key(value) or value


def group_raw_principals(group: dict) -> dict[str, str]:
    """Returns `{person_key: exact_mixed_case_wif_uri}` for all mixed-case Workforce Identity members in `group`."""
    out: dict[str, str] = {}
    raw_map = dict_field(group, "raw_principals", doc_name=GROUPS_DOC)
    for k, v in raw_map.items():
        if not isinstance(v, str):
            continue
        pk = identity.cleanup_key(k) or identity.cleanup_key(v)
        if pk and identity.is_workforce_key(pk):
            pref = identity.prefer_workforce_uri(out.get(pk), v, person=pk)
            if pref and identity.workforce_has_mixed_case(pref):
                out[pk] = pref
    for field_name in ("members", "synced_members"):
        for item in list_field(group, field_name, doc_name=GROUPS_DOC):
            if not isinstance(item, str):
                continue
            pk = identity.cleanup_key(item)
            if pk and identity.is_workforce_key(pk) and identity.workforce_has_mixed_case(item):
                pref = identity.prefer_workforce_uri(out.get(pk), item, person=pk)
                if pref:
                    out[pk] = pref
    return out


def _resolve_legacy_member(key: str, raw_map: dict[str, str], *, observed_set: set[str] | None = None,
                           observed_by_legacy: dict[str, set[str]] | None = None) -> str:
    """Upgrades a pre-v1.12 lowercased WIF group member when `raw_principals` or unambiguous live telemetry names
    the mixed-case subject. Never merges two colliding case variants."""
    if not (isinstance(key, str) and identity.is_workforce_key(key) and not identity.workforce_has_mixed_case(key)):
        return key
    raw_hint = raw_map.get(key)
    if raw_hint:
        hk = identity.cleanup_key(raw_hint)
        if hk and identity.workforce_legacy_key(hk) == key:
            return hk
    if observed_by_legacy is not None and (observed_set is None or key not in observed_set):
        cands = observed_by_legacy.get(key)
        if cands and len(cands) == 1:
            return next(iter(cands))
    return key


def _observed_legacy_index(observed_keys) -> tuple[set[str], dict[str, set[str]]]:
    obs_set: set[str] = set()
    by_legacy: dict[str, set[str]] = {}
    for raw_k in observed_keys or ():
        pk = identity.cleanup_key(raw_k)
        if not pk:
            continue
        obs_set.add(pk)
        leg = identity.workforce_legacy_key(pk)
        if leg:
            by_legacy.setdefault(leg, set()).add(pk)
    return obs_set, by_legacy


def listed_members(group: dict, *, observed_keys=()) -> list[str]:
    """Explicit members (canonical keys), service accounts included. Records written before 1.9.0 keep both in `members`."""
    raw_map = group_raw_principals(group)
    obs_set, obs_by_leg = _observed_legacy_index(observed_keys) if observed_keys else (None, None)
    m = [_resolve_legacy_member(_normalize_member_key(x), raw_map, observed_set=obs_set, observed_by_legacy=obs_by_leg)
         for x in list_field(group, "members", doc_name=GROUPS_DOC) if isinstance(x, str)]
    sa = [_normalize_member_key(x) for x in list_field(group, "service_account_members", doc_name=GROUPS_DOC)
          if isinstance(x, str)]
    return sorted(set(m) | set(sa))


def split_members(members, *, existing_raw: dict | None = None) -> dict:
    """Stored form of an explicit member list (canonical keys in `members`/`service_account_members`, plus
    `raw_principals` preserving exact mixed-case Workforce Identity URIs for case-sensitive IAM Deny v2)."""
    raw_map: dict[str, str] = {}
    keys: set[str] = set()
    for item in members or []:
        if not isinstance(item, str):
            continue
        key = identity.cleanup_key(item) or item
        keys.add(key)
        if identity.is_workforce_key(key) and identity.workforce_has_mixed_case(item):
            pref = identity.prefer_workforce_uri(raw_map.get(key), item, person=key)
            if pref:
                raw_map[key] = pref
    for k, v in (existing_raw or {}).items():
        if k in keys and identity.is_workforce_key(k) and isinstance(v, str):
            pref = identity.prefer_workforce_uri(raw_map.get(k), v, person=k)
            if pref and identity.workforce_has_mixed_case(pref):
                raw_map[k] = pref
    everyone = sorted(keys)
    accounts = [m for m in everyone if identity.is_service_account(m)]
    out: dict = {"members": [m for m in everyone if m not in set(accounts)], "service_account_members": accounts}
    if raw_map:
        out["raw_principals"] = raw_map
    else:
        out["raw_principals"] = {}
    return out


def effective_members(group: dict, *, observed_keys=()) -> list[str]:
    raw_map = group_raw_principals(group)
    obs_set, obs_by_leg = _observed_legacy_index(observed_keys) if observed_keys else (None, None)
    excluded = {
        _resolve_legacy_member(_normalize_member_key(x), raw_map, observed_set=obs_set, observed_by_legacy=obs_by_leg)
        for x in list_field(group, "excluded", doc_name=GROUPS_DOC) if isinstance(x, str)
    }
    synced = {
        _resolve_legacy_member(_normalize_member_key(x), raw_map, observed_set=obs_set, observed_by_legacy=obs_by_leg)
        for x in list_field(group, "synced_members", doc_name=GROUPS_DOC) if isinstance(x, str)
    }
    people = set(listed_members(group, observed_keys=observed_keys)) | synced
    return sorted(p for p in people if p not in excluded)


def service_account_treatment(rec: dict, email: str) -> str:
    """`skip` | `notify` | `block`: what this group record may do to this service account."""
    if not isinstance(rec, dict):
        return "notify"
    action = rec.get("service_account_action")
    if action not in limits.GROUP_SA_ACTIONS:
        return "notify"
    if action == "block" and email not in dict_field(rec, "confirmed_service_accounts"):
        return "notify"
    return action


def record_for(rec: dict | None, email: str, *, is_block: bool = False) -> dict | None:
    """The group rule (or block) as it applies to `email`; None when it does not apply. People: unchanged.

    `_max_action` limits every action of the rule. A confirmed service account is only ever denied the services it was
    confirmed for."""
    if not isinstance(rec, dict) or not identity.is_service_account(email):
        return rec
    how = service_account_treatment(rec, email)
    if how == "skip":
        return None
    denies_outright = is_block or rec.get("type") == "block"
    if how == "notify":
        return None if denies_outright else dict(rec, _max_action="notify")
    if rec.get("type") == "allow":
        return rec
    confirmed = dict_field(rec, "confirmed_service_accounts").get(email)
    services = config.normalize_services((confirmed or {}).get("services") if isinstance(confirmed, dict) else ())
    if not services:
        return None if denies_outright else dict(rec, _max_action="notify")
    if denies_outright:
        services = [s for s in config.normalize_services(rec.get("services") or services) if s in services]
        return dict(rec, services=services) if services else None
    return dict(rec, _confirmed_services=services)


def membership(groups: dict[str, dict], *, observed_keys=()) -> dict[str, list[str]]:
    """person -> [group ids ordered by (priority, id)]"""
    order = sorted(groups.items(), key=lambda kv: (_group_priority(kv[1]), kv[0]))
    out: dict[str, list[str]] = {}
    for gid, g in order:
        for person in effective_members(g, observed_keys=observed_keys):
            out.setdefault(person, []).append(gid)
    return out


def members_by_group(groups: dict[str, dict], *, observed_keys=()) -> dict[str, list[str]]:
    return {gid: effective_members(g, observed_keys=observed_keys) for gid, g in groups.items()}


def _expired(rec: dict | None, now: dt.datetime) -> bool:
    if not rec or not rec.get("until"):
        return False
    until = timeutil.parse_rfc3339(rec.get("until"))
    return until is not None and now >= until


def is_shared_pool(rule: dict | None) -> bool:
    return bool(rule and rule.get("type") == "limit" and rule.get("pool") == "shared")


def _merge_block_records(items: list[tuple[str, dict]], person: str, def_svcs, *, is_rule: bool = False) -> dict:
    """Combines two or more active group block records in strictest mode without weakening any group's hold."""
    holds: dict = {}
    for _g, rec in items:
        rh = limits.record_holds(rec)
        if rh is not None:
            for scope, svcs in rh.items():
                limits.add_hold(holds, scope, svcs)
        else:
            svcs = rec.get("services") or def_svcs
            for scope in ([limits.ALL] if rec.get("projects") is None else rec["projects"]):
                limits.add_hold(holds, scope, svcs)
    clean = limits.normalize(holds)
    gids_used = [g for g, _ in items]
    union_svcs = [s for s in config.VALID_SERVICES if any(s in v for v in clean.values())]
    untils = [rec.get("until") for _, rec in items]
    if any(u is None for u in untils):
        until = None
    else:
        parsed = [(timeutil.parse_rfc3339(u), u) for u in untils if timeutil.parse_rfc3339(u)]
        until = max(parsed, key=lambda x: x[0])[1] if parsed else None
    reasons = [r for _, rec in items for r in [rec.get("reason") or rec.get("note") or ""] if r]
    merged = {
        "email": person,
        "services": union_svcs,
        "projects": limits.scope_projects(clean),
        "holds": limits.to_public(clean),
        "until": until,
        "source": limits.format_group_source(gids_used),
        "group": gids_used[0],
        "groups": gids_used,
        "reason": "; ".join(reasons)[:200],
    }
    if is_rule:
        merged["type"] = "block"
    return merged


def _synthesized_strictest_rule(person: str, eff: dict, mode: str) -> dict | None:
    """Builds the materialized group limit rule view for `expand_state` under `group_resolution=strictest`."""
    gids = list(eff.get("contributing_groups") or ())
    if not gids:
        return None
    rule: dict = {
        "email": person,
        "type": "limit",
        "source": limits.format_group_source(gids),
        "group": gids[0],
        "groups": gids,
        "cost_cap": eff["cost_cap"] if float(eff.get("cost_cap") or 0) > 0 else None,
        "token_cap": eff["token_cap"] if int(eff.get("token_cap") or 0) > 0 else None,
        "request_cap": eff["request_cap"] if int(eff.get("request_cap") or 0) > 0 else None,
        "scope": eff.get("scope"),
        "project_caps": {},
    }
    def _entry_actions(entry: dict) -> list[str]:
        acts = []
        for dim, d in (entry.get("detail") or {}).items():
            if float(entry.get(dim) or 0) > 0 and isinstance(d, dict) and d.get("on_limit"):
                acts.append(d["on_limit"])
        for dim, exs in (entry.get("extra_checks") or {}).items():
            for ex in exs or ():
                if isinstance(ex, dict) and float(ex.get("limit") or 0) > 0:
                    ed = ex.get("detail") or {}
                    if ed.get("on_limit"):
                        acts.append(ed["on_limit"])
        return acts

    for p, pcap in (eff.get("project_caps") or {}).items():
        p_out: dict = {
            "cost_cap": pcap["cost_cap"] if float(pcap.get("cost_cap") or 0) > 0 else None,
            "token_cap": pcap["token_cap"] if int(pcap.get("token_cap") or 0) > 0 else None,
            "request_cap": pcap["request_cap"] if int(pcap.get("request_cap") or 0) > 0 else None,
        }
        p_acts = _entry_actions(pcap)
        if p_acts:
            p_out["on_limit"] = limits.strongest(p_acts)
        if pcap.get("service_caps"):
            p_out["service_caps"] = {}
            for svc, se in pcap["service_caps"].items():
                s_acts = _entry_actions(se)
                s_out = {
                    "cost_cap": se["cost_cap"] if float(se.get("cost_cap") or 0) > 0 else None,
                    "token_cap": se["token_cap"] if int(se.get("token_cap") or 0) > 0 else None,
                    "request_cap": se["request_cap"] if int(se.get("request_cap") or 0) > 0 else None,
                }
                if s_acts:
                    s_out["on_limit"] = limits.strongest(s_acts)
                p_out["service_caps"][svc] = s_out
        rule["project_caps"][p] = p_out
    if eff.get("service_caps"):
        rule["service_caps"] = {}
        for svc, se in eff["service_caps"].items():
            s_acts = _entry_actions(se)
            s_out = {
                "cost_cap": se["cost_cap"] if float(se.get("cost_cap") or 0) > 0 else None,
                "token_cap": se["token_cap"] if int(se.get("token_cap") or 0) > 0 else None,
                "request_cap": se["request_cap"] if int(se.get("request_cap") or 0) > 0 else None,
            }
            if s_acts:
                s_out["on_limit"] = limits.strongest(s_acts)
            rule["service_caps"][svc] = s_out
    top_acts = _entry_actions(eff)
    if top_acts:
        rule["on_limit"] = max(top_acts, key=lambda a: limits._RANK[limits.effective_action(a, mode)])  # pylint: disable=protected-access
    if eff.get("services") is not None:
        rule["services"] = list(eff["services"])
    if eff.get("metered_services") is not None:
        rule["metered_services"] = list(eff["metered_services"])
    return rule


def expand_state(ctx, state: dict, now: dt.datetime | None = None, *, policy: dict | None = None,
                 observed_keys=()) -> dict:
    """Returns a copy of the user-caps state in which group rules / blocks are materialized per member.

    - In `priority` mode (default): a member without an active user rule inherits the first (by priority) per-member
      group rule (`source: "group:<id>"`), and the first group block unless shielded by a user or higher-priority
      group `allow`/`block` rule.
    - In `strictest` mode: across all groups a member belongs to, any group block wins over group limits and group
      `allow`; a group `allow` never lifts another group's limit or block; multiple group limits take the lowest
      positive value per dimension with the most severe `on_limit` among winning groups. A user's own rule still wins
      over all groups.
    - Shared-pool group limits are returned in `_group_pools` and evaluated by the caps engine.
    - Protected service accounts (services/protection.py) are taken out here: no rule, block, membership or pool of
      theirs reaches the engine. Their stored records stay and are listed in `_dormant`.
    Idempotent: an already expanded state is returned unchanged."""
    if state.get("_groups_expanded"):
        return state
    from . import caps as caps_svc
    now = now or utcnow()
    if policy is None:
        policy = caps_svc.effective_policy(ctx)
    strictest = caps_svc.group_resolution(policy) == "strictest"
    def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
    metered = list(policy.get("metered_surfaces") or config.VALID_SERVICES)
    def_scope = policy.get("cap_scope") or "total"
    mode = policy.get("enforcement_mode") or "manual"
    groups = load_groups(ctx)
    prot = protection.load_for_run(ctx)
    mem = membership(groups, observed_keys=observed_keys)
    members_map = members_by_group(groups, observed_keys=observed_keys)
    group_raw_map: dict[str, str] = {}
    for g in groups.values():
        for pk, uri in group_raw_principals(g).items():
            pref = identity.prefer_workforce_uri(group_raw_map.get(pk), uri, person=pk)
            if pref:
                group_raw_map[pk] = pref
    protected_members = {gid: [p for p in people if prot.reason(p)] for gid, people in members_map.items()}
    protected_members = {gid: people for gid, people in protected_members.items() if people}
    for gid, people in protected_members.items():
        members_map[gid] = [p for p in members_map[gid] if p not in set(people)]
        for p in people:
            mem.pop(p, None)
    dormant: dict[str, list[str]] = {}
    for section, label in (("rules", "cap_rule"), ("blocks", "block")):
        for em in dict_field(state, section):
            if prot.reason(em):
                dormant.setdefault(em, []).append(label)
    groups_meta = {gid: {"id": gid, "name": g.get("name") or gid, "priority": _group_priority(g)}
                   for gid, g in groups.items()}
    grules = {g: r for g, r in dict_field(state, "group_rules").items()
              if isinstance(r, dict) and g in groups and not _expired(r, now)}
    gblocks = {g: b for g, b in dict_field(state, "group_blocks").items()
               if isinstance(b, dict) and g in groups and not _expired(b, now)}
    raw_rules = {em: r for em, r in dict_field(state, "rules").items() if em not in dormant}
    user_rules = {em: r for em, r in raw_rules.items() if isinstance(r, dict) and not _expired(r, now)}
    rules = dict(raw_rules)
    blocks = {}
    for em, b in dict_field(state, "blocks").items():
        if em in dormant:
            continue
        eff_b = caps_svc.effective_block_record(b, now)
        blocks[em] = eff_b if eff_b is not None else b
    unapplied: dict[str, list[str]] = {}
    for person, gids in mem.items():
        urule = user_rules.get(person)
        user_allow_or_block = isinstance(urule, dict) and urule.get("type") in ("allow", "block")
        ublock = caps_svc.effective_block_record(blocks.get(person), now)
        if not strictest:
            if urule is None:
                for g in gids:
                    gr = record_for(grules.get(g), person)
                    if gr and not is_shared_pool(gr):
                        rules[person] = dict(copy.deepcopy(gr), email=person, source="group:" + g, group=g)
                        break
            if ublock is None and not user_allow_or_block:
                for g in gids:
                    if g in gblocks:
                        gblock = record_for(gblocks[g], person, is_block=True)
                        if gblock is not None:
                            blocks[person] = dict(copy.deepcopy(gblock), email=person, source="group:" + g, group=g)
                            break
                        unapplied.setdefault(person, []).append(g)
                    gr = record_for(grules.get(g), person)
                    if gr and gr.get("type") in ("allow", "block"):
                        break
        else:
            # Strictest mode: group block wins over group limit and group allow; group allow never lifts another group.
            if ublock is None and not user_allow_or_block:
                active_gblocks: list[tuple[str, dict]] = []
                for g in gids:
                    if g in gblocks:
                        gblock = record_for(gblocks[g], person, is_block=True)
                        if gblock is not None:
                            active_gblocks.append((g, gblock))
                        else:
                            unapplied.setdefault(person, []).append(g)
                if len(active_gblocks) == 1:
                    g, gb = active_gblocks[0]
                    blocks[person] = dict(copy.deepcopy(gb), email=person, source="group:" + g, group=g, groups=[g])
                elif len(active_gblocks) > 1:
                    blocks[person] = _merge_block_records(active_gblocks, person, def_svcs, is_rule=False)
            if urule is None:
                rule_blocks: list[tuple[str, dict]] = []
                rule_limits: list[tuple[str, dict]] = []
                rule_allows: list[tuple[str, dict]] = []
                for g in gids:
                    gr = record_for(grules.get(g), person)
                    if not gr or is_shared_pool(gr):
                        continue
                    rtype = gr.get("type")
                    if rtype == "block":
                        rule_blocks.append((g, gr))
                    elif rtype == "limit":
                        rule_limits.append((g, gr))
                    elif rtype == "allow":
                        rule_allows.append((g, gr))
                if rule_blocks:
                    if len(rule_blocks) == 1:
                        g, gr = rule_blocks[0]
                        rules[person] = dict(copy.deepcopy(gr), email=person, source="group:" + g, group=g, groups=[g])
                    else:
                        rules[person] = _merge_block_records(rule_blocks, person, def_svcs, is_rule=True)
                elif rule_limits:
                    eff = limits.merge_strictest(
                        None, [("group:" + g, gr) for g, gr in rule_limits],
                        defaults={}, default_action=None, default_scope=def_scope, project_defaults={},
                        mode=mode, default_services=def_svcs, metered_surfaces=metered,
                    )
                    synth = _synthesized_strictest_rule(person, eff, mode)
                    if synth is not None:
                        rules[person] = synth
                elif rule_allows and person not in blocks:
                    g, gr = rule_allows[0]
                    rules[person] = dict(copy.deepcopy(gr), email=person, source="group:" + g, group=g)
    # Attach preserved mixed-case WIF URIs to materialized group rules & blocks so IAM Deny v2 always receives exact case.
    for person, raw_uri in group_raw_map.items():
        if isinstance(blocks.get(person), dict) and not blocks[person].get("raw_principal"):
            blocks[person] = dict(blocks[person], raw_principal=raw_uri)
        if isinstance(rules.get(person), dict) and not rules[person].get("raw_principal"):
            rules[person] = dict(rules[person], raw_principal=raw_uri)
    pools = {g: r for g, r in grules.items() if is_shared_pool(r)}
    # `skip` keeps a service account out of a shared pool altogether: its usage does not count either.
    # While the protected list cannot be read, a member account may be a protected one whose usage must not use up the
    # pool of the people, so no account counts.
    pool_members = {g: [p for p in members_map.get(g) or [] if record_for(r, p) is not None
                        and not (prot.unreadable and identity.is_service_account(p))] for g, r in pools.items()}
    return dict(state, rules=rules, blocks=blocks, _groups_expanded=True, _membership=mem,
                _group_members=dict(members_map, **pool_members), _group_pools=pools, _groups_meta=groups_meta,
                _user_rules=user_rules, _group_rules_all=grules, _group_blocks_all=gblocks, _protected=prot,
                _protected_members=protected_members, _dormant=dormant, _unapplied_group_blocks=unapplied,
                _group_raw_principals=group_raw_map)


def resolve_effective_rule(ctx, email: str, state: dict | None = None, policy: dict | None = None, *,
                           now: dt.datetime | None = None) -> tuple[dict | None, dict | None, list[str], list[str], dict]:
    """Resolves a single identity's effective rule, block, group membership, and shared pools using the same
    group-expansion semantics as `compute_caps_status` (handles zero-usage group members consistently)."""
    from . import caps as caps_svc
    now = now or utcnow()
    if policy is None:
        policy = caps_svc.effective_policy(ctx)
    if not isinstance(state, dict) or not state.get("_groups_expanded"):
        if not isinstance(state, dict) or not state:
            doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
            base_state = caps_svc._state_from_doc(doc)  # pylint: disable=protected-access
        else:
            base_state = dict(state)
        state = expand_state(ctx, base_state, now=now, policy=policy)
    rule = (state.get("rules") or {}).get(email)
    if isinstance(rule, dict) and _expired(rule, now):
        rule = None
    mblock = caps_svc.effective_block_record((state.get("blocks") or {}).get(email), now)
    mem = list((state.get("_membership") or {}).get(email, []))
    pools = state.get("_group_pools") or {}
    members_map = state.get("_group_members") or {}
    my_pools = [g for g in mem if g in pools and email in (members_map.get(g) or ())]
    return rule, mblock, mem, my_pools, state


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def caps_text(body: dict, key: str, max_len: int) -> str:
    from . import caps as caps_svc
    return caps_svc.text_field(body, key, max_len=max_len)


def _gid(ctx) -> str:
    gid = str(ctx.path_params.get("group_id") or "").strip().lower()
    if not GROUP_ID_RE.match(gid):
        raise ApiError("bad_request", "Path parameter 'group_id' must match ^[a-z][a-z0-9-]{1,62}$.")
    return gid


def _require_group(ctx, gid: str) -> dict:
    g = load_groups(ctx).get(gid)
    if g is None:
        raise ApiError("not_found", "Group '%s' does not exist." % gid)
    return g


def _people(raw, field: str, *, removing: bool = False) -> list[str]:
    """Validates and deduplicates people while preserving original casing of Workforce Identity Federation URIs
    (Entra ID / Okta subjects are case-sensitive in IAM Deny v2; Google emails are normalized lowercase)."""
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_MEMBERS:
        raise ApiError("bad_request", "Field '%s' must be a list of up to %d emails / workforce principals."
                       % (field, MAX_MEMBERS))
    out: list[str] = []
    by_key: dict[str, int] = {}
    for item in raw:
        key = identity.cleanup_key(item) if removing else identity.person_key(item)
        if not key:
            raise ApiError("bad_request", "Invalid person '%s' in '%s' (email or workforce principal expected)."
                           % (str(item)[:80], field))
        val = (identity.principal_uri(item) or key) if identity.is_workforce_key(key) else key
        if key not in by_key:
            by_key[key] = len(out)
            out.append(val)
        elif identity.is_workforce_key(key):
            idx = by_key[key]
            pref = identity.prefer_workforce_uri(out[idx], val, person=key)
            if pref:
                out[idx] = pref
    return out


def _priority(raw) -> int:
    if raw is None:
        return DEFAULT_PRIORITY
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0 or raw > 100000:
        raise ApiError("bad_request", "Field 'priority' must be an integer between 0 and 100000 (lower wins).")
    return raw


def _google_group(raw) -> str | None:
    if raw in (None, ""):
        return None
    val = str(raw).strip().lower()
    if not _GROUP_EMAIL_RE.match(val):
        raise ApiError("bad_request", "Field 'google_group' must be a Google Group email address.")
    return val


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------

def stored_rule(caps_doc: dict, gid: str) -> dict | None:
    """The group's cap rule as this version means it (limits.decode_rule). Never read `group_rules` directly: a rule
    that 1.8.x cannot express is stored as `type: allow`."""
    rec = _dict_field(caps_doc, "group_rules").get(gid)
    return limits.decode_rule(rec) if isinstance(rec, dict) else None


def _rule_out(rule: dict | None, mode: str | None) -> dict | None:
    from . import caps as caps_svc
    if rule is None:
        return None
    out = caps_svc.rule_view(rule, mode)
    out["service_account_action"] = rule.get("service_account_action") or "notify"
    return out


def service_account_view(ctx, g: dict, rec: dict | None, *, is_block: bool = False) -> dict:
    """What a group record does to each of its service accounts."""
    prot = protection.load(ctx)
    out: dict = {"blocked": [], "notified": [], "skipped": []}
    unconfirmed, protected = [], []
    for em in effective_members(g):
        if not identity.is_service_account(em):
            continue
        if prot.reason(em):
            protected.append(em)
            continue
        how = service_account_treatment(rec or {}, em)
        out[{"block": "blocked", "notify": "notified", "skip": "skipped"}[how]].append(em)
        if (rec or {}).get("service_account_action") == "block" and how == "notify":
            unconfirmed.append(em)
    return {"service_accounts": out, "unconfirmed_service_accounts": unconfirmed, "protected_skipped": protected}


def confirm_for_block(ctx, g: dict, services, *, what: str) -> dict:
    """{email: confirmation} for the group's service accounts, after the caller confirmed the impact (409 otherwise)."""
    from . import sa_impact
    prot = protection.load(ctx, fresh=True)
    accounts = [em for em in effective_members(g) if identity.is_service_account(em) and not prot.reason(em)
                and identity.person_key(em)]
    if not accounts:
        return {}
    sa_impact.require(ctx, accounts, what=what)
    return {em: sa_impact.confirm_record(services, ctx.caller.id) for em in accounts}


def validate_service_account_action(body: dict) -> str:
    action = body.get("service_account_action")
    if action is None:
        return "notify"
    if action not in limits.GROUP_SA_ACTIONS:
        raise ApiError("bad_request", "Field 'service_account_action' must be one of: %s."
                       % ", ".join(limits.GROUP_SA_ACTIONS))
    return action


def separate_service_accounts(ctx) -> None:
    """Moves service accounts of groups written before 1.9.0 from `members` to `service_account_members`. The union of
    both lists is what every reader of this version uses, so running it twice, or in two processes, changes nothing."""
    def pending(doc) -> dict:
        out = {}
        for gid, g in _dict_field(doc, "groups").items():
            if isinstance(g, dict) and any(
                isinstance(m, str) and identity.is_service_account(m)
                for m in list_field(g, "members", doc_name=GROUPS_DOC)
            ):
                out[gid] = dict(g, **split_members(listed_members(g)))
        return out

    doc, _ = ctx.store.load(GROUPS_DOC)
    if not pending(doc):
        return

    def save(cur):
        moved = pending(cur)
        if moved:
            cur["groups"] = dict(_dict_field(cur, "groups"), **moved)
        return cur
    ctx.store.mutate(GROUPS_DOC, save)


def _sync_confirmations(ctx, gid: str, before: dict, after: dict, *, confirmed: bool) -> list[str]:
    """Keeps the per-account confirmations of the group's `service_account_action=block` records in step with its
    members: an account that left loses its confirmation, one that joined gets it only with the caller's explicit
    confirmation. Returns the accounts that joined without one (they are only alerted on)."""
    from . import caps as caps_svc, sa_impact
    members = {m for m in effective_members(after) if identity.is_service_account(m)}
    joined = members - set(effective_members(before))
    doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    policy = caps_svc.effective_policy(ctx)
    prot = protection.load(ctx)
    waiting: set[str] = set()

    def updated(rec: dict, is_block: bool) -> dict | None:
        rule = limits.decode_rule(rec)
        if rule.get("service_account_action") != "block":
            return None
        have = dict(dict_field(rule, "confirmed_service_accounts"))
        new = {em: c for em, c in have.items() if em in members}
        services = (rule.get("services") if is_block else
                    limits.rule_services(rule, policy.get("default_block_services")))
        for em in joined:
            if em not in new and not prot.reason(em):
                if confirmed:
                    new[em] = sa_impact.confirm_record(services or config.VALID_SERVICES, ctx.caller.id)
                else:
                    waiting.add(em)
        return dict(rec, confirmed_service_accounts=new) if new != have else None

    def changes(cur: dict) -> dict:
        out = {}
        for section, is_block in (("group_rules", False), ("group_blocks", True)):
            rec = dict_field(cur, section, doc_name=caps_svc.USER_CAPS_DOC).get(gid)
            new = updated(rec, is_block) if isinstance(rec, dict) else None
            if new is not None:
                out[section] = new
        return out

    if changes(doc):
        def save(cur):
            for section, rec in changes(cur).items():
                cur[section] = dict(dict_field(cur, section, doc_name=caps_svc.USER_CAPS_DOC), **{gid: rec})
            return cur
        ctx.store.mutate(caps_svc.USER_CAPS_DOC, save)
    return sorted(waiting)


def _group_view(ctx, gid: str, g: dict, *, caps_doc: dict | None = None, rules_doc: dict | None = None) -> dict:
    if caps_doc is None:
        from . import caps as caps_svc
        caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    if rules_doc is None:
        from . import user_model_rules
        rules_doc, _ = ctx.store.load(user_model_rules.RULES_DOC)
    eff = effective_members(g)
    from . import caps as caps_svc
    mode = caps_svc.effective_policy(ctx).get("enforcement_mode")
    prot = protection.load(ctx)
    block = _dict_field(caps_doc, "group_blocks").get(gid)
    rule = stored_rule(caps_doc, gid)
    raw_principals = group_raw_principals(g)
    view = {
        "object": "group",
        "id": gid,
        "name": g.get("name") or gid,
        "description": g.get("description") or "",
        "priority": _group_priority(g),
        "members": listed_members(g),
        "member_types": {m: identity.principal_type(m) for m in eff},
        "service_account_members": [m for m in eff if identity.is_service_account(m)],
        "protected_members": [m for m in eff if prot.reason(m)],
        "google_group": g.get("google_group"),
        "synced_members": sorted(_normalize_member_key(x) for x in list_field(g, "synced_members", doc_name=GROUPS_DOC)
                                 if isinstance(x, str)),
        "synced_at": g.get("synced_at"),
        "sync_error": g.get("sync_error"),
        "sync_truncated": bool(g.get("sync_truncated")),
        "excluded": sorted(_normalize_member_key(x) for x in list_field(g, "excluded", doc_name=GROUPS_DOC)
                           if isinstance(x, str)),
        "effective_members": eff,
        "member_count": len(eff),
        "cap_rule": _rule_out(rule, mode),
        "block": (dict(block, service_account_action=block.get("service_account_action") or "notify")
                  if isinstance(block, dict) else block),
        "unconfirmed_service_accounts": sorted(
            set(service_account_view(ctx, g, rule)["unconfirmed_service_accounts"])
            | set(service_account_view(ctx, g, block, is_block=True)["unconfirmed_service_accounts"])),
        "model_rule": _dict_field(rules_doc, "group_rules").get(gid),
        "created_at": g.get("created_at"),
        "updated_at": g.get("updated_at"),
        "updated_by": g.get("updated_by"),
    }
    if raw_principals:
        view["raw_principals"] = raw_principals
    return view


# ---------------------------------------------------------------------------
# Group CRUD: /v1/groups
# ---------------------------------------------------------------------------

def list_groups(ctx) -> dict:
    """GET /v1/groups?member=&limit=&cursor="""
    from . import caps as caps_svc, user_model_rules
    groups = load_groups(ctx)
    caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    rules_doc, _ = ctx.store.load(user_model_rules.RULES_DOC)
    rows = [_group_view(ctx, gid, g, caps_doc=caps_doc, rules_doc=rules_doc)
            for gid, g in sorted(groups.items(), key=lambda kv: (_group_priority(kv[1]), kv[0]))]
    member = identity.person_key(ctx.params.get("member") or "") if ctx.params.get("member") else None
    if ctx.params.get("member") and not member:
        raise ApiError("bad_request", "Parameter 'member' must be a valid email or workforce principal.")
    if member:
        rows = [r for r in rows if member in r["effective_members"]]
    return paginate_list(rows, ctx.params, default_limit=100, max_limit=500)


def create_group(ctx) -> dict:
    """POST /v1/groups {id, name?, description?, priority?, members?, google_group?, excluded?}"""
    body = ctx.body or {}
    gid = str(body.get("id") or "").strip()
    if not GROUP_ID_RE.match(gid) or gid in _RESERVED_GROUP_IDS:
        # WS3-08: no silent lower-casing ('BAD' used to create 'bad'): the id is what the caller addresses later.
        raise ApiError("bad_request", "Field 'id' is required and must match ^[a-z][a-z0-9-]{1,62}$ (and not be reserved).")
    from . import caps as _caps
    rec = {
        "id": gid,
        "name": _caps.text_field(body, "name", max_len=120) or gid,
        "description": _caps.text_field(body, "description", max_len=500),
        "priority": _priority(body.get("priority")),
        **split_members(_people(body.get("members"), "members")),
        "google_group": _google_group(body.get("google_group")),
        "synced_members": [],
        "synced_at": None,
        "sync_error": None,
        "excluded": sorted({_normalize_member_key(x) for x in _people(body.get("excluded"), "excluded")}),
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "updated_by": ctx.caller.id,
    }

    def save(doc):
        groups = dict(_dict_field(doc, "groups"))
        if gid in groups:
            raise ApiError("conflict", "Group '%s' already exists." % gid, status=409)
        if len(groups) >= MAX_GROUPS:
            raise ApiError("bad_request", "At most %d groups are supported." % MAX_GROUPS)
        groups[gid] = rec
        doc["groups"] = groups
        return rec

    ctx.store.mutate(GROUPS_DOC, save)
    from . import caps as caps_svc
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    sync = None
    if rec["google_group"]:
        sync = _sync_one(ctx, gid)
    audit.write_audit(ctx, "group.created", target="group:" + gid,
                      details={"members": len(listed_members(rec)), "google_group": rec["google_group"]})
    out = _group_view(ctx, gid, load_groups(ctx)[gid])
    if sync is not None:
        out["sync"] = sync
    return out


def get_group(ctx) -> dict:
    """GET /v1/groups/{group_id}"""
    gid = _gid(ctx)
    return _group_view(ctx, gid, _require_group(ctx, gid))


@sa_exposure.asks_first()
def patch_group(ctx) -> dict:
    """PATCH /v1/groups/{group_id} {name?, description?, priority?, members? (replace), google_group?, excluded?}"""
    from . import caps as caps_svc
    gid = _gid(ctx)
    before = _require_group(ctx, gid)
    body = ctx.body or {}
    updates: dict = {}
    if "name" in body:
        updates["name"] = caps_text(body, "name", 120) or gid
    if "description" in body:
        updates["description"] = caps_text(body, "description", 500)
    if "priority" in body:
        updates["priority"] = _priority(body.get("priority"))
    if "members" in body:
        updates.update(split_members(_people(body.get("members"), "members"),
                                     existing_raw=group_raw_principals(before)))
    if "excluded" in body:
        updates["excluded"] = sorted({_normalize_member_key(x) for x in _people(body.get("excluded"), "excluded")})
    if "google_group" in body:
        updates["google_group"] = _google_group(body.get("google_group"))
        if not updates["google_group"]:
            updates.update(synced_members=[], synced_at=None, sync_error=None)
    if not updates:
        raise ApiError("bad_request", "No updatable fields supplied.")

    def save(doc):
        groups = dict(_dict_field(doc, "groups"))
        if gid not in groups or not isinstance(groups.get(gid), dict):
            raise ApiError("not_found", "Group '%s' does not exist." % gid)
        g = dict(groups[gid])
        g.update(updates, updated_at=now_iso(), updated_by=ctx.caller.id)
        groups[gid] = g
        doc["groups"] = groups
        return g

    after = ctx.store.mutate(GROUPS_DOC, save)
    if updates.get("google_group") and updates["google_group"] != before.get("google_group"):
        _sync_one(ctx, gid)
        after = load_groups(ctx)[gid]
    priority_changed = ("priority" in updates and
                        int(updates["priority"]) != int(before.get("priority", DEFAULT_PRIORITY)))
    from . import sa_impact
    unconfirmed = _sync_confirmations(ctx, gid, before, after, confirmed=sa_impact.confirmed(ctx))
    enforcement = _after_membership_change(ctx, gid, before, after, priority_changed=priority_changed)
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    added = sorted(set(effective_members(after)) - set(effective_members(before)))
    removed = sorted(set(effective_members(before)) - set(effective_members(after)))
    audit.write_audit(ctx, "group.updated", target="group:" + gid,
                      details={"fields": sorted(updates), "effective_added": added, "effective_removed": removed,
                               "unconfirmed_service_accounts": unconfirmed})
    if added or removed:
        webhooks.dispatch_event(ctx, "group.membership_changed", {
            "group": gid, "added": added, "removed": removed, "trigger": "patch", "actor": ctx.caller.id,
        })
    out = _group_view(ctx, gid, load_groups(ctx)[gid])
    out["enforcement"] = enforcement
    return out


@sa_exposure.asks_first()
def delete_group(ctx) -> dict:
    """DELETE /v1/groups/{group_id}: removes the group and every group policy (caps, block, model rule)."""
    from . import caps as caps_svc, user_model_rules
    gid = _gid(ctx)
    before = _require_group(ctx, gid)
    members_before = effective_members(before)

    def drop(doc):
        groups = dict(_dict_field(doc, "groups"))
        groups.pop(gid, None)
        doc["groups"] = groups
        return doc

    holder: dict = {"rule": None, "block": None, "had_susp": False}
    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        # Delete group caps/blocks/suspensions and model rules BEFORE removing the group entry so a partial crash
        # leaves a retryable group instead of orphaned policies that resurrect if the group ID is later recreated.
        def drop_caps(doc):
            gr = dict(_dict_field(doc, "group_rules"))
            holder["rule"] = limits.decode_rule(gr.pop(gid, None))
            doc["group_rules"] = gr
            gb = dict(_dict_field(doc, "group_blocks"))
            holder["block"] = gb.pop(gid, None)
            doc["group_blocks"] = gb
            susps = _dict_field(doc, "suspensions")
            holder["had_susp"] = any(p in susps for p in members_before)
            doc["suspensions"] = _drop_group_suspensions(susps, members_before, gid)
            if holder["rule"] is not None or holder["block"] is not None or holder["had_susp"]:
                caps_svc._prune_applied_denies_in_doc(doc, people=members_before)  # pylint: disable=protected-access
            return doc
        doc = ctx.store.mutate(caps_svc.USER_CAPS_DOC, drop_caps)

        def drop_rules(rdoc):
            sec = dict(_dict_field(rdoc, "group_rules"))
            holder["model_rule"] = sec.pop(gid, None)
            rdoc["group_rules"] = sec
            return rdoc
        ctx.store.mutate(user_model_rules.RULES_DOC, drop_rules)

        ctx.store.mutate(GROUPS_DOC, drop)
        extra_projects = _record_projects(holder["block"], holder["rule"])
        enforcement = _reconcile(ctx, doc, {p: {gid} for p in members_before}, extra_projects=extra_projects,
                                 affected_people=members_before)
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    released = []
    if holder.get("model_rule") and members_before:
        # The group's model rule is gone with the group: release only model-policy blocks it caused.
        targets = user_model_rules.group_rule_release_targets(ctx, gid, members_before)
        released = user_model_rules.release_model_policy_blocks(ctx, emails=targets).get("released") or [] if targets else []
    if (holder.get("rule") or {}).get("type") == "limit" or holder["had_susp"]:
        lim_enf = _reconcile_limit_change(ctx, trigger="group.deleted")
        if lim_enf is not None and (enforcement is None or lim_enf.get("applied") or lim_enf.get("executed")):
            enforcement = lim_enf
    audit.write_audit(ctx, "group.deleted", target="group:" + gid,
                      details={"members": len(members_before), "enforcement": enforcement,
                               "released_model_blocks": released})
    now_del = caps_svc.utcnow()
    had_active_block = (
        (isinstance(holder.get("block"), dict) and not caps_svc._rule_expired(holder["block"], now_del))  # pylint: disable=protected-access
        or (isinstance(holder.get("rule"), dict) and holder["rule"].get("type") == "block"
            and not caps_svc._rule_expired(holder["rule"], now_del))  # pylint: disable=protected-access
    )
    policy_del = caps_svc.effective_policy(ctx)
    if had_active_block and caps_svc._enforcement_ok_for_lift(policy_del, enforcement):  # pylint: disable=protected-access
        webhooks.dispatch_event(ctx, "group.unblocked", {
            "group": gid, "reason": "group_deleted", "trigger": "group_deleted",
            "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    out = {"object": "group", "id": gid, "deleted": True, "enforcement": enforcement}
    if released:
        out["released_blocks"] = released
    return out


def _edit_list(ctx, field: str, event: str) -> dict:
    gid = _gid(ctx)
    before = _require_group(ctx, gid)
    body = ctx.body or {}
    from . import sa_impact
    confirmed = sa_impact.confirmed(ctx)
    add = _people(body.get("add"), "add")
    remove = _people(body.get("remove"), "remove", removing=True)
    if not add and not remove:
        raise ApiError("bad_request", "Provide at least one person in 'add' or 'remove'.")

    def save(doc):
        groups = dict(_dict_field(doc, "groups"))
        if gid not in groups or not isinstance(groups.get(gid), dict):
            raise ApiError("not_found", "Group '%s' does not exist." % gid)
        g = dict(groups[gid])
        listed = (listed_members(g) if field == "members"
                  else [_normalize_member_key(x) for x in list_field(g, field, doc_name=GROUPS_DOC)
                        if isinstance(x, str)])
        remove_keys = {_normalize_member_key(p) for p in remove}
        existing_raw = group_raw_principals(g) if field == "members" else {}
        cur = [p for p in listed if p not in remove_keys]
        add_raw: list[str] = []
        for p in add:
            pk = _normalize_member_key(p)
            if pk not in cur:
                cur.append(pk)
            add_raw.append(p)
        if len(cur) > MAX_MEMBERS:
            raise ApiError("bad_request", "A group supports at most %d entries in '%s'." % (MAX_MEMBERS, field))
        if field == "members":
            merged_raw = {k: v for k, v in existing_raw.items() if k not in remove_keys}
            g.update(split_members(cur + add_raw, existing_raw=merged_raw))
        else:
            g[field] = sorted(cur)
        g.update(updated_at=now_iso(), updated_by=ctx.caller.id)
        groups[gid] = g
        doc["groups"] = groups
        return g

    after = ctx.store.mutate(GROUPS_DOC, save)
    unconfirmed = _sync_confirmations(ctx, gid, before, after, confirmed=confirmed)
    enforcement = _after_membership_change(ctx, gid, before, after)
    added = sorted(set(effective_members(after)) - set(effective_members(before)))
    removed = sorted(set(effective_members(before)) - set(effective_members(after)))
    audit.write_audit(ctx, event, target="group:" + gid,
                      details={"add": add, "remove": remove, "effective_added": added, "effective_removed": removed,
                               "enforcement": enforcement, "unconfirmed_service_accounts": unconfirmed})
    if added or removed:
        webhooks.dispatch_event(ctx, "group.membership_changed", {
            "group": gid, "added": added, "removed": removed, "trigger": field, "actor": ctx.caller.id})
    out = _group_view(ctx, gid, load_groups(ctx)[gid])
    out.update(effective_added=added, effective_removed=removed, enforcement=enforcement)
    return out


@sa_exposure.asks_first()
def update_members(ctx) -> dict:
    """POST /v1/groups/{group_id}/members {add?: [...], remove?: [...]}"""
    return _edit_list(ctx, "members", "group.members.updated")


@sa_exposure.asks_first()
def update_exclusions(ctx) -> dict:
    """POST /v1/groups/{group_id}/exclusions {add?: [...], remove?: [...]}: people the group policy never applies to."""
    return _edit_list(ctx, "excluded", "group.exclusions.updated")


def get_user_groups(ctx) -> dict:
    """GET /v1/users/{email}/groups: groups of a person (effective, excluded) and the resulting policy sources."""
    from . import caps as caps_svc, user_model_rules
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    groups = load_groups(ctx)
    mem = membership(groups)
    state = caps_svc._load_user_caps_state(ctx)  # pylint: disable=protected-access
    raw_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    rules_state = user_model_rules.load_rules(ctx)
    m_rule, m_source = user_model_rules.effective_rule(rules_state, email)
    rows = []
    for gid in mem.get(email, []):
        g = groups[gid]
        rows.append({"id": gid, "name": g.get("name") or gid, "priority": _group_priority(g),
                     "via": "member" if email in listed_members(g) else "google_group",
                     "cap_rule": _rule_out(stored_rule(raw_doc, gid),
                                           caps_svc.effective_policy(ctx).get("enforcement_mode")),
                     "block": _dict_field(raw_doc, "group_blocks", doc_name=caps_svc.USER_CAPS_DOC).get(gid)})
    excluded_from = sorted(gid for gid, g in groups.items()
                           if email in list_field(g, "excluded", doc_name=GROUPS_DOC))
    now = utcnow()
    rule = state["rules"].get(email)
    if isinstance(rule, dict) and _expired(rule, now):
        rule = None
    blk = state["blocks"].get(email)
    if isinstance(blk, dict) and _expired(blk, now):
        blk = None
    policy = caps_svc.effective_policy(ctx)
    eff_limits = caps_svc.resolve_effective_limits(email, state, policy)
    src_meta = caps_svc.policy_source_metadata(email, rule, blk, eff_limits, policy, state)
    return {
        "object": "user_groups",
        "email": email,
        "groups": rows,
        "excluded_from": excluded_from,
        "effective_cap_rule_source": (rule or {}).get("source") or ("user" if rule else "policy"),
        "effective_block_source": ((blk or {}).get("source") or "manual") if blk else None,
        "effective_source": src_meta["effective_source"],
        "matched_group_id": src_meta["matched_group_id"],
        "matched_group_name": src_meta["matched_group_name"],
        "matched_group_priority": src_meta["matched_group_priority"],
        "compared_to_default": src_meta["compared_to_default"],
        "effective_model_rule_source": m_source,
        "effective_model_rule": m_rule,
        "protected": bool(protection.of_state(state).reason(email)),
        "shared_pools": sorted(g for g in state.get("_group_pools") or {} if email in
                               (state.get("_group_members") or {}).get(g, [])),
    }


# ---------------------------------------------------------------------------
# Google Group sync (Cloud Identity API)
# ---------------------------------------------------------------------------

def _ci_members_for_resource(ctx, name: str, group_email: str, *, meta: dict | None = None) -> list[str]:
    people: list[str] = []
    token = None
    pages_exhausted = False
    try:
        for _ in range(50):
            params = {"pageSize": 500}
            if token:
                params["pageToken"] = token
            page = ctx.rest("GET", "%s/%s/memberships:searchTransitiveMemberships" % (CI_V1, name), params=params) or {}
            for m in page.get("memberships") or []:
                if not isinstance(m, dict):
                    continue
                # searchTransitiveMemberships returns both user relations (`member: "users/..."`) and nested sub-group
                # relations (`member: "groups/..."`). Nested sub-group emails are NOT valid IAM Deny GOOGLE_USER
                # principals and must be excluded.
                member_res = str(m.get("member") or "").strip().lower()
                if member_res.startswith("groups/"):
                    continue
                if str(m.get("type") or "").strip().upper() == "GROUP":
                    continue
                for key in m.get("preferredMemberKey") or []:
                    people.append(str((key or {}).get("id") or ""))
            token = page.get("nextPageToken")
            if not token:
                break
        if token:
            pages_exhausted = True
    except GcpError:
        people, token, pages_exhausted = [], None, False
        for _ in range(50):
            params = {"pageSize": 500, "view": "FULL"}
            if token:
                params["pageToken"] = token
            page = ctx.rest("GET", "%s/%s/memberships" % (CI_V1, name), params=params) or {}
            for m in page.get("memberships") or []:
                if not isinstance(m, dict):
                    continue
                if str(m.get("type") or "USER").upper() not in ("USER", "TYPE_UNSPECIFIED"):
                    continue
                people.append(str((m.get("preferredMemberKey") or {}).get("id") or ""))
            token = page.get("nextPageToken")
            if not token:
                break
        if token:
            pages_exhausted = True
    out = []
    seen = set()
    for p in people:
        key = identity.person_key(p)
        if key and not key.endswith(".gserviceaccount.com") and key != group_email and key not in seen:
            seen.add(key)
            out.append(key)
    out.sort()
    truncated = len(out) > MAX_MEMBERS or pages_exhausted
    if truncated:
        msg = ("Google Group '%s' exceeded the %d-member sync limit (%d members discovered%s); membership was "
               "truncated to %d members. Members beyond the limit are not covered by this group's caps or blocks."
               % (group_email, MAX_MEMBERS, len(out), ", pagination exhausted" if pages_exhausted else "", MAX_MEMBERS))
        LOG.warning(msg)
        if hasattr(ctx, "warn"):
            ctx.warn("groups", "group_membership_truncated", msg)
    if meta is not None:
        meta["truncated"] = truncated
        meta["total_found"] = len(out)
        meta["pages_exhausted"] = pages_exhausted
    return out[:MAX_MEMBERS]


def _ci_members(ctx, group_email: str, *, meta: dict | None = None) -> list[str]:
    look = ctx.rest("GET", CI_V1 + "/groups:lookup", params={"groupKey.id": group_email}) or {}
    name = look.get("name")
    if not name or not str(name).startswith("groups/"):
        raise GcpError("not_found", status=404, message="Google Group not found")
    return _ci_members_for_resource(ctx, str(name), group_email, meta=meta)


def _runtime_sa_email(ctx) -> str:
    hub_cfg = ctx.config.get("hub") or {}
    sa = (hub_cfg.get("runtime_service_account") or "").strip().lower()
    if sa:
        return sa
    if ctx.project:
        return "ai-usage-caps-api@%s.iam.gserviceaccount.com" % ctx.project
    return ""


def _configured_customer_id(ctx) -> str:
    """The Cloud Identity customer this deployment belongs to: `hub.customer_id` (env CLOUD_IDENTITY_CUSTOMER_ID) when
    set, otherwise the `directoryCustomerId` of the configured organization (`hub.org_id`); "" when neither is known."""
    hub = ctx.config.get("hub") or {}
    pinned = str(hub.get("customer_id") or "").strip()
    if pinned and _CUSTOMER_ID_RE.fullmatch(pinned):
        return pinned
    org_id = str(hub.get("org_id") or "").strip()
    if org_id and config.SCOPE_ID_RE.fullmatch(org_id):
        def _load(c):
            org = c.rest("GET", "%s/organizations/%s" % (CRM_V3, org_id), timeout=10) or {}
            cid = str(org.get("directoryCustomerId") or "").strip()
            return cid if _CUSTOMER_ID_RE.fullmatch(cid) else ""
        try:
            return str(ctx.memo("crm_customer_id", org_id, _load, ttl=3600) or "")
        except GcpError:
            return ""
    return ""


def _resolve_customer_id(ctx) -> str:
    """`customer_id` of the request, checked against the deployment's own customer: a different customer is refused.
    Without the parameter the deployment's customer is used. When the deployment's customer is not known (no
    `hub.customer_id`, no resolvable `hub.org_id`) there is nothing to compare with and the parameter is used as is."""
    raw = str(ctx.params.get("customer_id") or "").strip()
    if raw and not _CUSTOMER_ID_RE.fullmatch(raw):
        raise ApiError("bad_request", "Parameter 'customer_id' must be a Cloud Identity customer ID (e.g. C012345ab).")
    own = _configured_customer_id(ctx)
    if raw and own and raw != own:
        raise ApiError("forbidden", "Parameter 'customer_id' does not match the Cloud Identity customer of this "
                                    "deployment.")
    return raw or own


def discover_cloud_identity_groups(ctx) -> dict:
    """GET /v1/groups/discover — discovers Google / Cloud Identity groups visible to this Caps API service account
    via searchDirectGroups (zero org-admin permissions needed for groups the SA belongs to) and optional
    groups.list(parent=customers/<customer_id>).

    The route is open to `caps:read`; member addresses are returned only to callers that may manage group members
    (`users:write`, implied by `admin`). Other callers get the group metadata with `members: []`."""
    customer_id = _resolve_customer_id(ctx)           # refuse a foreign customer before any directory call
    show_members = ctx.caller is None or ctx.caller.has_scope("users:write")
    existing = load_groups(ctx)
    managed_by_gg: dict[str, str] = {}
    for gid, g in existing.items():
        gg = str(g.get("google_group") or "").strip().lower()
        if gg:
            managed_by_gg.setdefault(gg, gid)

    found: dict[str, dict] = {}
    sources_checked: list[str] = []
    errors: list[str] = []

    def add_group(email_raw, display_name, resource_name, labels, via):
        email = str(email_raw or "").strip().lower()
        if not email or not _GROUP_EMAIL_RE.match(email):
            return
        cur = found.get(email)
        if cur is None:
            cur = {
                "email": email,
                "display_name": str(display_name or email)[:120],
                "resource_name": str(resource_name or ""),
                "labels": sorted(labels.keys()) if isinstance(labels, dict) else [],
                "discovered_via": [],
            }
            found[email] = cur
        else:
            if display_name and (not cur["display_name"] or cur["display_name"] == email):
                cur["display_name"] = str(display_name)[:120]
            if resource_name and not cur["resource_name"]:
                cur["resource_name"] = str(resource_name)
        if via not in cur["discovered_via"]:
            cur["discovered_via"].append(via)

    # 1. Groups the Caps API runtime service account belongs to (works with zero org/Workspace admin grants).
    sa = _runtime_sa_email(ctx)
    if sa:
        try:
            token = None
            for _ in range(5):
                params = {"query": "member_key_id == '%s'" % sa, "pageSize": 100}
                if token:
                    params["pageToken"] = token
                page = ctx.rest("GET", CI_V1 + "/groups/-/memberships:searchDirectGroups",
                                params=params, timeout=15) or {}
                for m in page.get("memberships") or []:
                    gkey = (m.get("groupKey") or {}).get("id")
                    add_group(gkey, m.get("displayName"), m.get("group"), m.get("labels"), "sa_membership")
                token = page.get("nextPageToken")
                if not token:
                    break
            sources_checked.append("sa_membership")
        except GcpError as exc:
            errors.append("sa_membership:%s" % exc.kind)

    # 2. Organization/customer Cloud Identity groups visible to the SA (when customer_id is passed or resolved).
    if customer_id:
        try:
            token = None
            for _ in range(5):
                params = {"parent": "customers/" + customer_id, "view": "BASIC", "pageSize": 100}
                if token:
                    params["pageToken"] = token
                page = ctx.rest("GET", CI_V1 + "/groups", params=params, timeout=15) or {}
                for g in page.get("groups") or []:
                    gkey = (g.get("groupKey") or {}).get("id")
                    add_group(gkey, g.get("displayName"), g.get("name"), g.get("labels"), "directory")
                token = page.get("nextPageToken")
                if not token:
                    break
            sources_checked.append("directory")
        except GcpError as exc:
            errors.append("directory:%s" % exc.kind)

    include_members = str(ctx.params.get("include_members") or "true").strip().lower() not in ("0", "false", "no")
    ordered = sorted(found)
    member_tasks = {}
    if include_members:
        for email in ordered[:DISCOVER_MAX_MEMBER_PROBES]:
            rname = found[email]["resource_name"]
            if rname.startswith("groups/"):
                member_tasks[email] = (lambda rn=rname, em=email: _ci_members_for_resource(ctx, rn, em))
    member_outcomes = ctx.run(member_tasks) if member_tasks else {}
    rows = []
    for email in ordered:
        rec = found[email]
        members: list[str] | None = None
        member_count: int | None = None
        if email in member_outcomes:
            ok, val = member_outcomes[email]
            if ok and isinstance(val, list):
                member_count = len(val)
                members = val[:DISCOVER_SAMPLE_MEMBERS]
        if not show_members:
            members = []
        gid = managed_by_gg.get(email)
        rows.append({
            "email": email,
            "display_name": rec["display_name"],
            "resource_name": rec["resource_name"] or None,
            "labels": rec["labels"],
            "discovered_via": rec["discovered_via"],
            "member_count": member_count,
            "members": members,
            "already_managed": gid is not None,
            "group_id": gid,
        })
    return {
        "object": "discovered_groups",
        "data": rows,
        "total": len(rows),
        "service_account": sa or None,
        "customer_id": customer_id or None,
        "sources_checked": sources_checked,
        "errors": errors,
    }


def _sync_one(ctx, gid: str, *, prefetched: tuple[list[str] | None, str | None] | None = None,
              truncated: bool = False, total_found: int | None = None) -> dict:
    groups = load_groups(ctx)
    g = groups.get(gid)
    if not g or not g.get("google_group"):
        return {"group": gid, "synced": False, "reason": "no_google_group"}
    before = dict(g)
    ci_meta: dict = {}
    if prefetched is not None:
        synced, err = prefetched
    else:
        try:
            synced = _ci_members(ctx, g["google_group"], meta=ci_meta)
            err = None
            truncated = bool(ci_meta.get("truncated"))
            total_found = ci_meta.get("total_found")
        except GcpError as exc:
            synced, err = None, exc.kind

    def save(doc):
        gs = dict(_dict_field(doc, "groups"))
        cur = dict(gs.get(gid) or {})
        if not cur:
            return cur
        if synced is not None:
            cur["synced_members"] = synced
            cur["sync_error"] = None
            cur["sync_truncated"] = bool(truncated)
            if truncated and total_found is not None:
                cur["sync_total_found"] = int(total_found)
            else:
                cur.pop("sync_total_found", None)
        else:
            cur["sync_error"] = err
        cur["synced_at"] = now_iso()
        gs[gid] = cur
        doc["groups"] = gs
        return cur

    after = ctx.store.mutate(GROUPS_DOC, save)
    if synced is None:
        audit.write_audit(ctx, "group.sync_failed", target="group:" + gid, details={"error": err})
        return {"group": gid, "synced": False, "error": err,
                "hint": "Enable the Cloud Identity API and grant the runtime service account the Groups Reader "
                        "role (Google Admin console > Account > Admin roles)."}
    added = sorted(set(effective_members(after)) - set(effective_members(before)))
    removed = sorted(set(effective_members(before)) - set(effective_members(after)))
    enforcement = _after_membership_change(ctx, gid, before, after) if (added or removed) else None
    if truncated:
        audit.write_audit(ctx, "group.sync_truncated", target="group:" + gid, details={
            "google_group": g["google_group"], "max_members": MAX_MEMBERS,
            "total_found": total_found if total_found is not None else len(synced),
        })
    if added or removed:
        audit.write_audit(ctx, "group.synced", target="group:" + gid,
                          details={"added": added, "removed": removed, "enforcement": enforcement,
                                   "truncated": bool(truncated)})
        webhooks.dispatch_event(ctx, "group.membership_changed", {
            "group": gid, "added": added, "removed": removed, "trigger": "google_group_sync",
            "truncated": bool(truncated)})
    out_res = {"group": gid, "synced": True, "members": len(synced), "added": added, "removed": removed,
               "enforcement": enforcement, "truncated": bool(truncated)}
    if truncated:
        out_res["warning"] = ("Google Group '%s' exceeded %d members and was truncated."
                              % (g["google_group"], MAX_MEMBERS))
    return out_res


def sync_group(ctx) -> dict:
    """POST /v1/groups/{group_id}/sync"""
    gid = _gid(ctx)
    _require_group(ctx, gid)
    return dict(_sync_one(ctx, gid), object="group_sync")


SYNC_BATCH_LIMIT = 25


def sync_all(ctx, *, force: bool = False) -> dict:
    """Hourly Google Group sync (governance cycle) with parallel Cloud Identity reads."""
    now = utcnow()
    due: list[tuple[str, str]] = []
    for gid, g in sorted(load_groups(ctx).items()):
        gg = g.get("google_group")
        if not gg:
            continue
        last = timeutil.parse_rfc3339(g.get("synced_at")) if g.get("synced_at") else None
        if not force and last is not None and now - last < SYNC_INTERVAL:
            continue
        due.append((gid, gg))
    due = due[:SYNC_BATCH_LIMIT]
    metas: dict[str, dict] = {gid: {} for gid, _ in due}
    fetched = ctx.run({gid: (lambda em=gg, m=metas[gid]: _ci_members(ctx, em, meta=m)) for gid, gg in due}) if due else {}
    out = {"checked": 0, "changed": 0, "failed": 0, "truncated": 0}
    for gid, _ in due:
        out["checked"] += 1
        ok, val = fetched.get(gid, (False, None))
        pref = (val, None) if ok else (None, getattr(val, "kind", type(val).__name__))
        m = metas.get(gid) or {}
        res = _sync_one(ctx, gid, prefetched=pref, truncated=bool(m.get("truncated")),
                        total_found=m.get("total_found"))
        if not res.get("synced"):
            out["failed"] += 1
        elif res.get("added") or res.get("removed"):
            out["changed"] += 1
        if res.get("truncated"):
            out["truncated"] += 1
    return out


# ---------------------------------------------------------------------------
# Enforcement hooks
# ---------------------------------------------------------------------------

def _drop_group_suspensions(susps: dict, people, gid: str) -> dict:
    """Removes suspensions that exist only because of group `gid`'s shared pool."""
    out = dict(susps) if isinstance(susps, dict) else {}
    tag = "group:" + gid
    for p in people:
        s = out.get(p)
        if isinstance(s, dict):
            reasons = [r for r in list_field(s, "reasons") if isinstance(r, str)]
            if reasons and all(r == tag for r in reasons if r.startswith("group:")) and \
                    all(r.startswith("group:") for r in reasons):
                out.pop(p, None)
    return out


def _record_projects(*recs) -> set[str]:
    out: set[str] = set()
    for rec in recs:
        if isinstance(rec, dict) and isinstance(rec.get("projects"), list):
            out.update(p for p in rec["projects"] if config.valid_project(p))
    return out


def _group_scoped_projects(doc: dict, gids) -> set[str]:
    out: set[str] = set()
    gblocks = dict_field(doc, "group_blocks")
    grules = dict_field(doc, "group_rules")
    for g in gids:
        out |= _record_projects(gblocks.get(g), grules.get(g))
    return out


def _has_enforced_policy(ctx, gid: str) -> bool:
    from . import caps as caps_svc
    doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    rule = stored_rule(doc, gid) or {}
    return gid in dict_field(doc, "group_blocks", doc_name=caps_svc.USER_CAPS_DOC) or rule.get("type") in ("block", "allow") or is_shared_pool(rule)


def _reconcile(ctx, doc: dict, group_restores: dict, *, deny_client=None,
               extra_projects: set[str] | None = None, lifted=(), affected_people=None) -> dict | None:
    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    try:
        return caps_svc._reconcile_direct_change(ctx, policy, doc, deny_client=deny_client,  # pylint: disable=protected-access
                                                 group_restores=group_restores, extra_projects=extra_projects,
                                                 force_unblock=list(lifted) or None,
                                                 affected_people=affected_people)
    except GcpError as err:
        return {"applied": False, "error": err.kind}


def _reconcile_limit_change(ctx, trigger: str, *, deny_client=None) -> dict | None:
    """In `auto` mode, immediately reconciles group limit / priority changes (suspending newly over-cap members
    and restoring members whose effective cap was raised or removed). Must be called OUTSIDE caps._WRITE_LOCK."""
    from . import caps as caps_svc
    if getattr(ctx, "simulation", False):
        return None
    policy = caps_svc.effective_policy(ctx)
    if (policy.get("enforcement_mode") or "manual") != "auto":
        # manual mode never auto-suspends, but a removed / raised group cap must still restore its members now
        # (restore-only cycle) instead of leaving them denied until the next scheduled run.
        return caps_svc._reconcile_after_relax(ctx, trigger=trigger, deny_client=deny_client)  # pylint: disable=protected-access
    try:
        payload, _ = caps_svc.compute_caps_status(ctx, fresh=True, deny_client=deny_client)
    except (GcpError, ApiError) as err:
        return {"applied": False, "error": getattr(err, "kind", "error")}
    plan = payload.get("plan") or {}
    if plan.get("aborted"):
        return {
            "backend": policy.get("enforcement_backend") or "iam_deny",
            "applied": False,
            "executed": False,
            "result": "aborted",
            "plan": plan,
        }
    if not any(plan.get(k) for k in ("suspend", "block", "restore", "extend", "narrow")):
        return None
    try:
        res = caps_svc.enforce_cycle(ctx, trigger=trigger, dry_run=False, deny_client=deny_client,
                                     use_job_if_configured=True)
    except GcpError as err:
        return {"applied": False, "error": err.kind}
    return dict(res, applied=bool(res.get("executed")))


def _after_membership_change(ctx, gid: str, before: dict, after: dict, *,
                             priority_changed: bool = False) -> dict | None:
    """Applies membership or priority changes to IAM Deny immediately."""
    from . import caps as caps_svc
    before_eff = set(effective_members(before))
    after_eff = set(effective_members(after))
    removed = sorted(before_eff - after_eff)
    added = sorted(after_eff - before_eff)
    if not (removed or added or priority_changed):
        return None
    affected = sorted(before_eff | after_eff) if priority_changed else sorted(set(removed) | set(added))
    groups = load_groups(ctx)
    mem = membership(groups)
    rel_gids = {gid} | {g for p in affected for g in mem.get(p, [])}
    doc_cur, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    gblocks = dict_field(doc_cur, "group_blocks", doc_name=caps_svc.USER_CAPS_DOC)
    grules = {g: limits.decode_rule(r) for g, r in dict_field(doc_cur, "group_rules", doc_name=caps_svc.USER_CAPS_DOC).items()
              if isinstance(r, dict)}
    susps = dict_field(doc_cur, "suspensions", doc_name=caps_svc.USER_CAPS_DOC)
    has_direct = any(
        (g in gblocks or (grules.get(g) or {}).get("type") in ("block", "allow") or is_shared_pool(grules.get(g)))
        for g in rel_gids
    )
    has_limit = any((grules.get(g) or {}).get("type") == "limit" for g in rel_gids)
    has_susp = any(p in susps for p in affected)
    from . import user_model_rules as _umr
    has_model_rule = bool(removed) and bool((_umr.load_rules(ctx).get("group_rules") or {}).get(gid))
    if not (has_direct or has_limit or has_susp or has_model_rule):
        caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
        return None
    direct_res = None
    if has_direct or removed:
        with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
            prune_people = affected if priority_changed else removed

            def save(doc):
                if removed:
                    doc["suspensions"] = _drop_group_suspensions(
                        dict_field(doc, "suspensions", doc_name=caps_svc.USER_CAPS_DOC), removed, gid)
                if prune_people:
                    caps_svc._prune_applied_denies_in_doc(doc, people=prune_people)  # pylint: disable=protected-access
                return doc
            doc = ctx.store.mutate(caps_svc.USER_CAPS_DOC, save) if prune_people else ctx.store.load(caps_svc.USER_CAPS_DOC)[0]
            group_restores = ({p: (set(mem.get(p, [])) | {gid}) for p in affected}
                              if priority_changed else {p: {gid} for p in removed})
            extra_projects = _group_scoped_projects(doc, rel_gids)
            direct_res = _reconcile(ctx, doc, group_restores, extra_projects=extra_projects,
                                    affected_people=affected)
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    if removed:
        from . import user_model_rules
        rdoc, _ = ctx.store.load(user_model_rules.RULES_DOC)
        if dict_field(rdoc, "group_rules", doc_name=user_model_rules.RULES_DOC).get(gid):
            # A person who left the group is no longer bound by its model rule: release only blocks it caused.
            targets = user_model_rules.group_rule_release_targets(ctx, gid, removed)
            if targets:
                rel = user_model_rules.release_model_policy_blocks(ctx, emails=targets)
                if rel.get("released") and direct_res is None:
                    direct_res = rel.get("enforcement")
    lim_res = None
    if has_limit or has_susp or priority_changed:
        trigger = "group.priority_changed" if priority_changed else "group.membership_changed"
        lim_res = _reconcile_limit_change(ctx, trigger=trigger)
    if lim_res is not None and (direct_res is None or lim_res.get("applied") or lim_res.get("executed")):
        return lim_res
    return direct_res


@sa_exposure.asks_first()
def block_group(ctx, *, deny_client=None) -> dict:
    """POST /v1/groups/{group_id}/block {services?, projects?, reason?, until?, service_account_action?}"""
    from . import caps as caps_svc
    gid = _gid(ctx)
    g = _require_group(ctx, gid)
    body = ctx.body or {}
    policy = caps_svc.effective_policy(ctx)
    services = caps_svc._validate_services(body.get("services"), default=policy.get("default_block_services"))  # pylint: disable=protected-access
    projects = caps_svc._validate_projects(ctx, body.get("projects"))  # pylint: disable=protected-access
    reason = caps_text(body, "reason", 200) or caps_text(body, "note", 200)
    until = body.get("until") or None
    if until is not None and timeutil.parse_rfc3339(until) is None:
        raise ApiError("bad_request", "Field 'until' must be an RFC3339 timestamp.")
    sa_action = validate_service_account_action(body)
    blk = {"group": gid, "services": services, "projects": projects, "until": until, "reason": reason,
           "service_account_action": sa_action, "updated_at": now_iso(), "updated_by": ctx.caller.id}
    if sa_action == "block":
        blk["confirmed_service_accounts"] = confirm_for_block(
            ctx, g, services, what="This blocks the service accounts of group '%s' on %s now" % (gid, ", ".join(services)))
    members = effective_members(g)
    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        def save(doc):
            sec = dict(dict_field(doc, "group_blocks", doc_name=caps_svc.USER_CAPS_DOC))
            prev_blk = sec.get(gid)
            sec[gid] = blk
            doc["group_blocks"] = sec
            if isinstance(prev_blk, dict):
                for em in members:
                    caps_svc._prune_narrowed_block_in_doc(doc, em, prev_blk, blk)  # pylint: disable=protected-access
                if prev_blk.get("service_account_action") == "block" and sa_action != "block":
                    sa_mems = [em for em in members if identity.is_service_account(em)]
                    if sa_mems:
                        caps_svc._prune_applied_denies_in_doc(doc, people=sa_mems)  # pylint: disable=protected-access
            return doc
        doc = ctx.store.mutate(caps_svc.USER_CAPS_DOC, save)
        enforcement = _reconcile(ctx, doc, {}, deny_client=deny_client, affected_people=members)
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    expanded = expand_state(ctx, caps_svc._load_user_caps_state(ctx))  # pylint: disable=protected-access
    applied_to = sorted(p for p in members if gid in limits.source_groups((expanded["blocks"].get(p) or {}).get("source")))
    skipped = sorted(set(members) - set(applied_to))
    accounts = service_account_view(ctx, g, blk, is_block=True)
    audit.write_audit(ctx, "group.blocked", target="group:" + gid,
                      details={"services": services, "projects": projects, "reason": reason, "until": until,
                               "members": len(members), "enforcement": enforcement, **accounts})
    if caps_svc._enforcement_ok_for_block(policy, enforcement):  # pylint: disable=protected-access
        webhooks.dispatch_event(ctx, "group.blocked", {
            "group": gid, "services": services, "projects": projects or "all", "reason": reason, "until": until,
            "members": applied_to, "actor": ctx.caller.id, "trigger": "manual",
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
            "service_accounts_not_blocked": accounts["service_accounts"]["notified"]})
    return {"object": "group_block", "group": gid, "status": "blocked", "blocked_services": services,
            "projects": projects, "scope": "projects" if projects else "all", "reason": reason or None,
            "until": until, "members_blocked": applied_to,
            "members_not_affected": skipped, "service_account_action": sa_action, **accounts,
            "enforcement": enforcement}


def _still_blocked(ctx, members, *, fresh: bool = True) -> tuple[list[dict], bool]:
    """Members who stay denied after a group unblock (`when: now`) or are over another limit and will be denied by the
    next run (`when: next_run`), why, and which call would free them; and whether every member could be checked.

    "Now" is what IAM denies: when the lift failed or an Enforcer Job still has to do it, the member is listed with the
    source `unblock_pending`."""
    from . import caps as caps_svc
    members = set(members)
    try:
        payload, internal = caps_svc.compute_caps_status(ctx, fresh=fresh)
    except (GcpError, ApiError):
        state = caps_svc._load_user_caps_state(ctx)  # pylint: disable=protected-access
        known = [p for p in sorted(members) if state["blocks"].get(p) or p in state["suspensions"]
                 or (state["rules"].get(p) or {}).get("type") == "block"]
        return [{"email": p, "when": "now", "source": "unknown", "lift": "GET /v1/caps/users/%s" % p} for p in known], False
    out = []
    plan = payload["plan"]
    coming = {em for key in ("suspend", "block", "deferred", "capacity_held", "surge_held") for em in plan.get(key) or ()}
    for row in payload["users"]:
        em = row["email"]
        intended = bool(row["_desired_blocked_services"] or row["_desired_blocked_projects"])
        now_denied = intended or bool(row["blocked_services"] or row["blocked_projects"])
        if em not in members or not (now_denied or em in coming):
            continue
        if not intended and em not in coming:
            out.append({"email": em, "when": "now", "source": "unblock_pending", "lift": "POST /v1/caps/enforce"})
            continue
        rule, block = row.get("rule") or {}, row.get("manual_block") or {}
        src = str((block or (rule if rule.get("type") == "block" else {})).get("source") or "")
        pools = [r for r in row.get("over_cap_reasons") or [] if str(r).startswith("group:")]
        user_unblock = "POST /v1/users/%s/unblock" % em
        if block or rule.get("type") == "block":
            bgids = limits.source_groups(src)
            if bgids:
                source, lift = src, "POST /v1/groups/%s/unblock" % bgids[0]
            else:
                source, lift = "user_block", user_unblock
        elif limits.source_groups(rule.get("source")):
            rgids = limits.source_groups(rule.get("source"))
            source, lift = "limit of " + rule["source"], "PUT /v1/caps/groups/%s" % rgids[0]
        elif pools:
            source, lift = "shared pool of " + pools[0], "PUT /v1/caps/groups/%s" % pools[0][6:]
        elif rule.get("type") == "limit":
            source, lift = "user_limit", "PUT /v1/caps/users/%s" % em
        else:
            source, lift = "default_limit", "PUT /v1/caps/users/%s" % em
        out.append({"email": em, "when": "now" if now_denied else "next_run", "source": source, "lift": lift})
    return sorted(out, key=lambda r: r["email"]), bool(internal["deny_state"].readable)


def unblock_group(ctx, *, deny_client=None) -> dict:
    """POST /v1/groups/{group_id}/unblock {reason?}"""
    from . import caps as caps_svc
    gid = _gid(ctx)
    g = _require_group(ctx, gid)
    reason = caps_text(ctx.body or {}, "reason", 200)
    holder = {"had_block": False, "had_rule_block": False, "block": None, "rule": None}
    stored, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
    gblock = dict_field(stored, "group_blocks", doc_name=caps_svc.USER_CAPS_DOC).get(gid)
    grule = stored_rule(stored, gid)
    grule = grule if (grule or {}).get("type") == "block" else None
    # Only the accounts this group's block was denying: the limits of the others are not in the way of anything.
    held = caps_svc.hold_legacy_rules(ctx, [p for p in effective_members(g) if identity.is_service_account(p) and (
        record_for(gblock, p, is_block=True) is not None or record_for(grule, p) is not None)])
    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        def save(doc):
            sec = dict(dict_field(doc, "group_blocks", doc_name=caps_svc.USER_CAPS_DOC))
            holder["block"] = sec.pop(gid, None)
            holder["had_block"] = holder["block"] is not None
            doc["group_blocks"] = sec
            rules = dict(dict_field(doc, "group_rules", doc_name=caps_svc.USER_CAPS_DOC))
            cur_gr = limits.decode_rule(rules.get(gid)) if isinstance(rules.get(gid), dict) else None
            if isinstance(cur_gr, dict) and cur_gr.get("type") == "block":
                holder["rule"] = rules.pop(gid, None)
                holder["had_rule_block"] = True
            doc["group_rules"] = rules
            had_any = holder["had_block"] or holder["had_rule_block"]
            susps = dict(dict_field(doc, "suspensions", doc_name=caps_svc.USER_CAPS_DOC))
            if had_any:
                susps = _drop_group_suspensions(susps, effective_members(g), gid)
            # The rule of these accounts is on hold now, so what it caused ends as well. A block of the account stays.
            user_blocks = dict_field(doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC)
            holder["lifted"] = [p for p in held if p not in user_blocks]
            for p in holder["lifted"]:
                susps.pop(p, None)
            doc["suspensions"] = susps
            if had_any or holder["lifted"]:
                caps_svc._prune_applied_denies_in_doc(  # pylint: disable=protected-access
                    doc, people=set(effective_members(g)) | set(holder["lifted"]))
            return doc
        doc = ctx.store.mutate(caps_svc.USER_CAPS_DOC, save)
        extra_projects = _record_projects(holder["block"], holder["rule"])
        had_any = holder["had_block"] or holder["had_rule_block"]
        enforcement = _reconcile(ctx, doc, {p: {gid} for p in effective_members(g)} if had_any else {},
                                 deny_client=deny_client, extra_projects=extra_projects, lifted=holder["lifted"],
                                 affected_people=effective_members(g) if (had_any or holder["lifted"]) else None)
    # This process just read and wrote the policies: that result answers who is still denied, without reading them all
    # again (IAM allows few reads per minute). A failed write drops its entry, so that one is read live.
    here = (enforcement or {}).get("mode") != "enforcer_job" and not (enforcement or {}).get("error")
    details, checked = _still_blocked(ctx, effective_members(g), fresh=not here)
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    if not (holder["had_block"] or holder["had_rule_block"]):
        LOG.info("group %s unblock: no active group block", gid)
    still = [r["email"] for r in details if r["when"] == "now"]
    had = bool(holder["had_block"] or holder["had_rule_block"])
    policy_ug = caps_svc.effective_policy(ctx)
    audit.write_audit(ctx, "group.unblocked", target="group:" + gid,
                      details={"reason": reason, "members": len(effective_members(g)), "still_blocked": still,
                               "enforcement": enforcement, "noop": not had})
    if had and caps_svc._enforcement_ok_for_lift(policy_ug, enforcement):  # pylint: disable=protected-access
        # A repeated unblock changes nothing: no duplicate group.unblocked notification (WS3-11).
        # Also suppress false-positive notification when IAM Deny removal failed.
        webhooks.dispatch_event(ctx, "group.unblocked", {
            "group": gid, "reason": reason, "actor": ctx.caller.id,
            "members_still_blocked": still,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    return {"object": "group_unblock", "group": gid, "status": "active",
            "had_block": had,
            "members_still_blocked": still, "still_blocked_details": details, "still_blocked_checked": checked,
            "reason": reason or None, "enforcement": enforcement,
            "rules_waiting_for_confirmation": held,
            "restore_propagation": caps_svc.restore_propagation_hint() if had else None}


# ---------------------------------------------------------------------------
# Group spend caps: /v1/caps/groups
# ---------------------------------------------------------------------------

def validate_group_rule(ctx, gid: str, body: dict) -> dict:
    from . import caps as caps_svc
    rtype = str(body.get("type") or "limit").strip().lower()
    if rtype not in ("limit", "allow", "block"):
        raise ApiError("bad_request", "Field 'type' must be 'limit', 'allow', or 'block'.")
    until = body.get("until") or None
    if until is not None and timeutil.parse_rfc3339(until) is None:
        raise ApiError("bad_request", "Field 'until' must be an RFC3339 timestamp.")
    rule = {"group": gid, "type": rtype, "until": until, "note": caps_text(body, "note", 200),
            "updated_at": now_iso(), "updated_by": ctx.caller.id}
    rule["service_account_action"] = validate_service_account_action(body)
    if rtype == "limit":
        pool = str(body.get("pool") or "per_member").strip().lower()
        if pool not in POOLS:
            raise ApiError("bad_request", "Field 'pool' must be 'per_member' or 'shared'.")
        rule.update(caps_svc.validate_limit_fields(ctx, body), pool=pool)
    elif rtype == "block":
        policy = caps_svc.effective_policy(ctx)
        rule["services"] = caps_svc._validate_services(body.get("services"),  # pylint: disable=protected-access
                                                       default=policy.get("default_block_services"))
        rule["projects"] = caps_svc._validate_projects(ctx, body.get("projects"))  # pylint: disable=protected-access
    return rule


def _pool_rows(payload: dict) -> dict:
    return {p["group"]: p for p in payload.get("group_pools") or []}


def _group_cap_view(ctx, gid: str, g: dict, payload: dict, raw_doc: dict) -> dict:
    from . import pricing as pricing_svc
    members = set(effective_members(g))
    rows = [u for u in payload["users"] if u["email"] in members]
    counts = {s: sum(1 for u in rows if u["status"] == s) for s in ("active", "over_cap", "suspended", "blocked")}
    counts["active"] += len(members) - len(rows)
    cost_vals = [u["usage"]["estimated_cost"] for u in rows if u["usage"]["estimated_cost"] is not None]
    pooled = {"requests": sum(u["usage"]["requests"] for u in rows),
              "total_tokens": sum(u["usage"]["total_tokens"] for u in rows),
              "estimated_cost": round(sum(cost_vals), 6) if cost_vals else (0.0 if not rows else None)}
    pool = _pool_rows(payload).get(gid)
    rule = stored_rule(raw_doc, gid)
    block = _dict_field(raw_doc, "group_blocks").get(gid)
    excl_inc = bool((payload.get("policy") or {}).get("exclude_included_quota", False))
    qb = pricing_svc.merge_quota_breakdowns(
        [u["quota_breakdown"] for u in rows if isinstance(u.get("quota_breakdown"), dict)],
        exclude_included_quota=excl_inc,
    )
    return {
        "object": "group_cap",
        "group": gid,
        "name": g.get("name") or gid,
        "priority": _group_priority(g),
        "rule": _rule_out(rule, (payload.get("policy") or {}).get("enforcement_mode")),
        "block": (dict(block, service_account_action=block.get("service_account_action") or "notify")
                  if isinstance(block, dict) else block),
        **service_account_view(ctx, g, rule if rule is not None else block, is_block=rule is None),
        "pool": (rule or {}).get("pool") if (rule or {}).get("type") == "limit" else None,
        "member_count": len(members),
        "member_status": counts,
        "usage": pool["usage"] if pool else pooled,
        "quota_breakdown": qb,
        "limit": pool["limit"] if pool else None,
        "remaining": pool["remaining"] if pool else None,
        "utilization_pct": pool["utilization_pct"] if pool else None,
        "over_cap": pool["over_cap"] if pool else None,
        "over_projects": pool["over_projects"] if pool else [],
        "on_limit": pool["on_limit"] if pool else None,
        "service_caps": pool["service_caps"] if pool else [],
        "pool_service_accounts": pool["service_accounts"] if pool else None,
        "members": [{"email": u["email"], "status": u["status"], "rule_source": u.get("rule_source"),
                     "effective_source": u.get("effective_source"),
                     "compared_to_default": u.get("compared_to_default"),
                     "principal_type": u.get("principal_type"), "protected": bool(u.get("protected")),
                     "on_limit": u.get("on_limit"),
                     "utilization_pct": u.get("utilization_pct"), "estimated_cost": u["usage"]["estimated_cost"]}
                    for u in rows],
        "period": payload["period"],
    }


def list_group_caps(ctx) -> dict:
    """GET /v1/caps/groups"""
    from . import caps as caps_svc
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    payload, _ = caps_svc.compute_caps_status(ctx, fresh=fresh)
    raw_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    rows = [_group_cap_view(ctx, gid, g, payload, raw_doc) for gid, g in
            sorted(load_groups(ctx).items(), key=lambda kv: (_group_priority(kv[1]), kv[0]))]
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=500)
    page["period"] = payload["period"]
    return page


def get_group_cap(ctx) -> dict:
    """GET /v1/caps/groups/{group_id}"""
    from . import caps as caps_svc
    gid = _gid(ctx)
    g = _require_group(ctx, gid)
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    payload, _ = caps_svc.compute_caps_status(ctx, fresh=fresh)
    raw_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    return _group_cap_view(ctx, gid, g, payload, raw_doc)


@sa_exposure.asks_first()
def put_group_cap(ctx) -> dict:
    """PUT /v1/caps/groups/{group_id}"""
    from . import caps as caps_svc
    gid = _gid(ctx)
    g = _require_group(ctx, gid)
    body = ctx.body or {}
    if "reconcile" in body:
        reconcile = body["reconcile"]
    elif "apply" in body:
        reconcile = body["apply"]
    else:
        reconcile = True
    if not isinstance(reconcile, bool):
        raise ApiError("bad_request", "Field 'reconcile' must be a boolean.")
    rule = validate_group_rule(ctx, gid, body)
    if rule["type"] in ("block", "allow"):
        caps_svc._require_override_scope(ctx, "Setting a type='%s' group override" % rule["type"])  # pylint: disable=protected-access
    caller = getattr(ctx, "caller", None)
    if not getattr(ctx, "read_only_preview", False) and caller is not None and not caller.has_scope("users:write"):
        stored_chk, _ = ctx.store.load(caps_svc.USER_CAPS_DOC, fresh=True)
        cur_chk = stored_rule(stored_chk, gid)
        if isinstance(cur_chk, dict) and cur_chk.get("type") in ("block", "allow"):
            caps_svc._require_override_scope(ctx, "Modifying an existing type='%s' group override" % cur_chk.get("type"))  # pylint: disable=protected-access
    policy = caps_svc.effective_policy(ctx)
    if rule["service_account_action"] == "block" and limits.can_block(rule):
        services = limits.rule_services(rule, policy.get("default_block_services"))
        rule["confirmed_service_accounts"] = confirm_for_block(
            ctx, g, services, what="This group rule can block the service accounts of group '%s' on %s"
            % (gid, ", ".join(services)))
    if limits.uses_new_fields(rule):
        protection.require_enforcer(ctx, "This rule uses per-rule actions or services")
    members = effective_members(g)
    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        prev = {}

        def save(doc):
            sec = dict(dict_field(doc, "group_rules", doc_name=caps_svc.USER_CAPS_DOC))
            prev_r = limits.decode_rule(sec.get(gid))
            if rule["type"] in ("block", "allow") or (isinstance(prev_r, dict) and prev_r.get("type") in ("block", "allow")):
                caps_svc._require_override_scope(ctx, "Creating or modifying a type='block'/'allow' group override")  # pylint: disable=protected-access
            prev["rule"] = prev_r
            sec[gid] = limits.encode_rule(rule)
            doc["group_rules"] = sec
            if rule["type"] == "allow":
                caps_svc._prune_applied_denies_in_doc(doc, people=members)  # pylint: disable=protected-access
            elif isinstance(prev_r, dict) and prev_r.get("type") == "block":
                if rule["type"] != "block":
                    caps_svc._prune_applied_denies_in_doc(doc, people=members)  # pylint: disable=protected-access
                else:
                    for em in members:
                        caps_svc._prune_narrowed_block_in_doc(doc, em, prev_r, rule)  # pylint: disable=protected-access
                    if prev_r.get("service_account_action") == "block" and rule.get("service_account_action") != "block":
                        sa_mems = [em for em in members if identity.is_service_account(em)]
                        if sa_mems:
                            caps_svc._prune_applied_denies_in_doc(doc, people=sa_mems)  # pylint: disable=protected-access
            return doc
        doc = ctx.store.mutate(caps_svc.USER_CAPS_DOC, save)
        enforcement = None
        if rule["type"] in ("block", "allow") or (prev.get("rule") or {}).get("type") in ("block", "allow"):
            extra_projects = _record_projects(prev.get("rule"), rule)
            enforcement = _reconcile(ctx, doc, {p: {gid} for p in members},
                                     extra_projects=extra_projects, affected_people=members)
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    if reconcile and (rule["type"] == "limit" or (prev.get("rule") or {}).get("type") == "limit"):
        lim_enf = _reconcile_limit_change(ctx, trigger="group.cap.updated")
        if lim_enf is not None and (enforcement is None or lim_enf.get("applied") or lim_enf.get("executed")):
            enforcement = lim_enf
    audit.write_audit(ctx, "caps.group.updated", target="group:" + gid, details={"type": rule["type"], "rule": rule})
    now_gc = caps_svc.utcnow()
    prev_r = prev.get("rule") if isinstance(prev.get("rule"), dict) else None
    if (rule["type"] == "block" and not caps_svc._rule_expired(rule, now_gc)  # pylint: disable=protected-access
            and caps_svc._enforcement_ok_for_block(policy, enforcement)):  # pylint: disable=protected-access
        expanded = expand_state(ctx, caps_svc._load_user_caps_state(ctx))  # pylint: disable=protected-access
        applied_to = sorted(p for p in members if (
            gid in limits.source_groups(((expanded["rules"].get(p) or {}) if (expanded["rules"].get(p) or {}).get("type") == "block" else {}).get("source"))
            or gid in limits.source_groups((expanded["blocks"].get(p) or {}).get("source"))
        ))
        accounts_gc = service_account_view(ctx, g, rule, is_block=True)
        webhooks.dispatch_event(ctx, "group.blocked", {
            "group": gid, "services": list(rule.get("services") or []),
            "projects": rule.get("projects") or "all",
            "reason": rule.get("note") or "", "until": rule.get("until"),
            "members": applied_to, "actor": ctx.caller.id, "trigger": "group_cap_override",
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
            "service_accounts_not_blocked": accounts_gc["service_accounts"]["notified"],
        })
    elif (prev_r is not None and prev_r.get("type") == "block" and rule["type"] != "block"
          and not caps_svc._rule_expired(prev_r, now_gc)  # pylint: disable=protected-access
          and caps_svc._enforcement_ok_for_lift(policy, enforcement)):  # pylint: disable=protected-access
        webhooks.dispatch_event(ctx, "group.unblocked", {
            "group": gid, "reason": rule.get("note") or "group_cap_updated",
            "trigger": "group_cap_override", "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    return {"object": "group_cap_rule", "group": gid, "rule": _rule_out(rule, policy.get("enforcement_mode")),
            **service_account_view(ctx, g, rule), "enforcement": enforcement}


@sa_exposure.asks_first()
def delete_group_cap(ctx) -> dict:
    """DELETE /v1/caps/groups/{group_id}: members fall back to their own rule or the global policy."""
    from . import caps as caps_svc
    gid = _gid(ctx)
    g = _require_group(ctx, gid)
    reconcile_param = str(ctx.params.get("reconcile", "true")).strip().lower()
    reconcile = reconcile_param not in ("0", "false", "no")
    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        holder = {}

        def remove(doc):
            sec = dict(dict_field(doc, "group_rules", doc_name=caps_svc.USER_CAPS_DOC))
            cur_r = limits.decode_rule(sec.get(gid))
            if isinstance(cur_r, dict) and cur_r.get("type") in ("block", "allow"):
                caps_svc._require_override_scope(ctx, "Deleting a type='%s' group override" % cur_r.get("type"))  # pylint: disable=protected-access
            holder["rule"] = limits.decode_rule(sec.pop(gid, None))
            doc["group_rules"] = sec
            doc["suspensions"] = _drop_group_suspensions(
                dict_field(doc, "suspensions", doc_name=caps_svc.USER_CAPS_DOC), effective_members(g), gid)
            if holder["rule"] is not None:
                caps_svc._prune_applied_denies_in_doc(doc, people=effective_members(g))  # pylint: disable=protected-access
            return doc
        doc = ctx.store.mutate(caps_svc.USER_CAPS_DOC, remove)
        if holder["rule"] is None:
            raise ApiError("not_found", "No spend cap rule found for group '%s'." % gid)
        extra_projects = _record_projects(holder["rule"])
        enforcement = _reconcile(ctx, doc, {p: {gid} for p in effective_members(g)},
                                 extra_projects=extra_projects, affected_people=effective_members(g))
    caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    if reconcile and (holder.get("rule") or {}).get("type") == "limit":
        lim_enf = _reconcile_limit_change(ctx, trigger="group.cap.deleted")
        if lim_enf is not None and (enforcement is None or lim_enf.get("applied") or lim_enf.get("executed")):
            enforcement = lim_enf
    audit.write_audit(ctx, "caps.group.deleted", target="group:" + gid)
    old_r = holder.get("rule") if isinstance(holder.get("rule"), dict) else None
    policy_gd = caps_svc.effective_policy(ctx)
    if (old_r is not None and old_r.get("type") == "block"
            and not caps_svc._rule_expired(old_r, caps_svc.utcnow())  # pylint: disable=protected-access
            and caps_svc._enforcement_ok_for_lift(policy_gd, enforcement)):  # pylint: disable=protected-access
        webhooks.dispatch_event(ctx, "group.unblocked", {
            "group": gid, "reason": "group_cap_deleted", "trigger": "group_cap_deleted",
            "actor": ctx.caller.id,
            "enforcement_applied": bool((enforcement or {}).get("applied")),
            "enforcement_mode": (enforcement or {}).get("mode") or "direct",
        })
    return {"object": "group_cap_rule", "group": gid, "deleted": True, "enforcement": enforcement}


class _PoolUsage:
    def __init__(self, ok: bool, users: dict):
        self.ok, self.users = ok, users


def rule_metered_services(state: dict) -> set[str]:
    """Services measured by some active rule (`metered_services`, `service_caps`), whatever the global list says."""
    out: set[str] = set()
    for rule in list((state.get("rules") or {}).values()) + list((state.get("_group_rules_all") or {}).values()):
        out |= limits.rule_metered(rule)
    return out


def _pool_checks(gid: str, rule: dict, members: list[str], pricing, policy: dict, estimate_cost, metering, *,
                 recorded_scopes: dict | None = None, same_period: bool = False,
                 is_rolling: bool = False) -> list:
    from . import pricing as pricing_svc, usage as usage_svc
    pooled = usage_svc.UsageResult("pool")
    for person in members:
        one = usage_svc.UsageResult("member")
        one.users[gid] = metering.full_record(person)
        pooled.merge(one)
    record = pooled.users.get(gid) or usage_svc.slice_user(None, ())
    eff = limits.merge_chain([("pool:" + gid, rule)], defaults={}, default_action=None, default_scope="total",
                             project_defaults={})
    checks = limits.build_checks(eff, set(record.get("by_project") or {}) - {"unknown"}, {},
                                 mode=policy.get("enforcement_mode") or "manual", metered=metering.metered,
                                 default_services=policy.get("default_block_services"))
    rec_map = recorded_scopes if isinstance(recorded_scopes, dict) else {}
    limits.run_checks(
        checks, record, slice_user=usage_svc.slice_user, cost_of=lambda r: estimate_cost(r, pricing),
        recorded_cost_of=(
            (lambda c, _rm=rec_map: _rm.get(limits.cost_scope_key(c.scope, c.service, c.metered)))
            if rec_map else None
        ),
        models_of=lambda part: (pricing_svc.priced_models(part, pricing), pricing_svc.unpriced_models(part, pricing)),
        same_period=same_period, is_rolling=is_rolling,
    )
    for c in checks:
        if not metering.ok(c.metered):
            c.value = c.over = None
    return checks


def pool_checks_for(pool: dict, email: str, mode: str) -> list:
    """The pool's checks as they apply to one member. A service account is denied only where it was confirmed."""
    if not identity.is_service_account(email):
        return list(pool["checks"])
    rec = record_for(pool["rule"], email)
    if rec is None:
        return []
    out = []
    for c in pool["checks"]:
        services = c.services
        action = limits.weaker(c.action, rec.get("_max_action"))
        if rec.get("_confirmed_services") is not None:
            services = services & frozenset(rec["_confirmed_services"])
            if not services:
                action, services = limits.weaker(action, "notify"), c.services
        out.append(dataclasses.replace(c, action=action, services=services))
    return out


def pool_status(state: dict, usage_res, pricing, policy: dict, cap_check, estimate_cost,
                metering=None, *, win: dict | None = None, now: dt.datetime | None = None) -> dict[str, dict]:
    """Evaluates every shared-pool group cap against the pooled usage of its effective members."""
    from . import pricing as pricing_svc
    if metering is None:
        from . import caps as caps_svc
        metering = caps_svc.Metering(policy.get("metered_surfaces") or config.VALID_SERVICES, usage_res)
    all_usage = usage_res
    out: dict[str, dict] = {}
    pools = state.get("_group_pools") or {}
    members_map = state.get("_group_members") or {}
    pool_susps = state.get("_pool_suspensions") or {}
    is_rolling = (policy.get("window") or "calendar") == "rolling"
    cur_period_start = (win or {}).get("start_iso") if isinstance(win, dict) else None
    currency = pricing.currency
    for gid, rule in pools.items():
        members = members_map.get(gid) or []
        own_metering = rule.get("metered_services")
        pool_metered = frozenset(own_metering if own_metering is not None else metering.metered)
        ps_rec = pool_susps.get(gid) if isinstance(pool_susps.get(gid), dict) else None
        same_period = bool(
            not is_rolling and isinstance(ps_rec, dict) and cur_period_start
            and ps_rec.get("period_start") == cur_period_start
        )
        rec_scopes = dict(ps_rec.get("scopes") or {}) if same_period else {}
        if own_metering is not None:
            usage_res = _PoolUsage(metering.ok(own_metering), {p: metering.record(p, own_metering) for p in members})
            recs = [r for r in usage_res.users.values() if int(r.get("requests") or 0)]
        else:
            usage_res = all_usage
            recs = [usage_res.users.get(p) for p in members if usage_res.users.get(p)]
        tokens = sum(int(r.get("total_tokens") or 0) for r in recs)
        requests = sum(int(r.get("requests") or 0) for r in recs)
        cost_pairs = [estimate_cost(r, pricing) for r in recs] if usage_res.ok else []
        cost_partial = any(bool(p) for _, p in cost_pairs)
        cost_unavail = any(c is None and not p for c, p in cost_pairs)
        if not usage_res.ok or cost_unavail:
            cost = None
        elif recs and all(c is None for c, _ in cost_pairs):
            cost = None
        else:
            cost = round(sum(float(c) for c, _ in cost_pairs if c is not None), 6)
        tot_priced = sorted({m for r in recs for m in pricing_svc.priced_models(r, pricing)}) if usage_res.ok else []
        tot_unpriced = sorted({m for r in recs for m in pricing_svc.unpriced_models(r, pricing)}) if usage_res.ok else []
        c_cap = float(rule.get("cost_cap") or 0.0)
        t_cap = int(rule.get("token_cap") or 0)
        r_cap = int(rule.get("request_cap") or 0)
        scope = rule.get("scope") or "total"
        tot_skey = limits.cost_scope_key(limits.ALL, None, pool_metered)
        over_t, ratio, reasons = (
            cap_check(
                tokens, requests, t_cap, r_cap, cost, c_cap,
                cost_partial=cost_partial,
                recorded_scope=rec_scopes.get(tot_skey),
                current_unpriced_models=tot_unpriced,
                same_period=same_period,
                is_rolling=is_rolling,
            )
            if (usage_res.ok and scope == "total")
            else (False if usage_res.ok else None, None, [])
        )
        recorded_now: dict[str, dict] = {}
        if over_t and "cost" in reasons and cost is not None and tot_priced:
            recorded_now[tot_skey] = {"cost": float(cost), "priced_models": tot_priced}
        by_proj: dict[str, dict] = {}
        for r in recs:
            for p, prec in (r.get("by_project") or {}).items():
                if p == "unknown":
                    continue
                agg = by_proj.setdefault(p, {"requests": 0, "total_tokens": 0, "recs": []})
                agg["requests"] += int(prec.get("requests") or 0)
                agg["total_tokens"] += int(prec.get("total_tokens") or 0)
                agg["recs"].append(prec)
        pcaps = rule.get("project_caps") or {}
        over_projects, ratios = [], [ratio] if ratio is not None else []
        project_rows = []
        for p in sorted(set(by_proj) | set(pcaps)):
            agg = by_proj.get(p) or {"requests": 0, "total_tokens": 0, "recs": []}
            lim = pcaps.get(p) or ({"cost_cap": c_cap, "token_cap": t_cap, "request_cap": r_cap}
                                   if scope == "per_project" else None)
            pc_pairs = [estimate_cost(x, pricing) for x in agg["recs"]] if usage_res.ok else []
            p_partial = any(bool(fl) for _, fl in pc_pairs)
            p_unavail = any(c is None and not fl for c, fl in pc_pairs)
            if not usage_res.ok or p_unavail:
                p_cost = None
            elif agg["recs"] and all(c is None for c, _ in pc_pairs):
                p_cost = None
            else:
                p_cost = round(sum(float(c) for c, _ in pc_pairs if c is not None), 6)
            p_priced = sorted({m for x in agg["recs"] for m in pricing_svc.priced_models(x, pricing)}) if usage_res.ok else []
            p_unpriced = sorted({m for x in agg["recs"] for m in pricing_svc.unpriced_models(x, pricing)}) if usage_res.ok else []
            p_skey = limits.cost_scope_key(p, None, pool_metered)
            if lim and usage_res.ok:
                p_over, p_ratio, p_reasons = cap_check(
                    agg["total_tokens"], agg["requests"],
                    int(lim.get("token_cap") or 0), int(lim.get("request_cap") or 0),
                    p_cost, float(lim.get("cost_cap") or 0.0),
                    cost_partial=p_partial,
                    recorded_scope=rec_scopes.get(p_skey),
                    current_unpriced_models=p_unpriced,
                    same_period=same_period,
                    is_rolling=is_rolling,
                )
                if p_over and "cost" in p_reasons and p_cost is not None and p_priced:
                    recorded_now[p_skey] = {"cost": float(p_cost), "priced_models": p_priced}
            else:
                p_over, p_ratio, p_reasons = False, None, []
            if p_over:
                over_projects.append(p)
            if p_ratio is not None:
                ratios.append(p_ratio)
            project_rows.append({"project": p, "requests": agg["requests"], "total_tokens": agg["total_tokens"],
                                 "estimated_cost": p_cost, "over_cap": p_over, "over_cap_reasons": p_reasons,
                                 "utilization_pct": round(p_ratio * 100.0, 2) if p_ratio is not None else None,
                                 "limit": lim})
        checks = _pool_checks(
            gid, rule, members, pricing, policy, estimate_cost, metering,
            recorded_scopes=rec_scopes, same_period=same_period, is_rolling=is_rolling,
        )
        for c_chk in checks:
            if c_chk.dimension == "cost_cap" and c_chk.over and c_chk.value is not None and c_chk.priced_models:
                ckey = limits.cost_scope_key(c_chk.scope, c_chk.service, c_chk.metered)
                prev_e = recorded_now.get(ckey)
                if prev_e is None or float(c_chk.value) >= float(prev_e["cost"]):
                    recorded_now[ckey] = {
                        "cost": float(c_chk.value),
                        "priced_models": sorted(set(c_chk.priced_models) | set((prev_e or {}).get("priced_models") or ())),
                    }
        service_checks = [c for c in checks if c.service is not None]
        ratios += [c.ratio for c in service_checks if c.ratio is not None]
        util = round(max(ratios) * 100.0, 2) if ratios else None
        accounts = [p for p in members if identity.is_service_account(p)]
        acc_recs = [usage_res.users[p] for p in accounts if usage_res.users.get(p)]
        acc_costs = [estimate_cost(r, pricing)[0] for r in acc_recs] if usage_res.ok else []
        out[gid] = {
            "rule": rule,
            "checks": checks,
            "_recorded_cost_scopes": recorded_now,
            "uses_new_fields": limits.uses_new_fields(rule) or any(e.get("on_limit") for e in limits.rule_entries(rule)),
            "on_limit": limits.strongest(c.action for c in checks),
            "service_caps": [dict(c.view(), over_cap=c.over) for c in service_checks],
            # Service accounts whose usage counts in this pool (treatment notify or block), shown separately.
            "service_accounts": {
                "members": accounts, "requests": sum(int(r.get("requests") or 0) for r in acc_recs),
                "total_tokens": sum(int(r.get("total_tokens") or 0) for r in acc_recs),
                "estimated_cost": round(sum(c for c in acc_costs if c is not None), 6) if usage_res.ok else None},
            "group": gid,
            "members": list(members),
            "member_count": len(members),
            "scope": scope,
            "usage": {"requests": requests, "total_tokens": tokens, "estimated_cost": cost, "currency": currency},
            "limit": {"cost_cap": c_cap or None, "token_cap": t_cap or None, "request_cap": r_cap or None,
                      "currency": currency, "pool": "shared", "scope": scope},
            "remaining": {"cost": round(max(0.0, c_cap - cost), 6) if (c_cap and cost is not None and scope == "total") else None,
                          "tokens": max(0, t_cap - tokens) if (t_cap and scope == "total") else None,
                          "requests": max(0, r_cap - requests) if (r_cap and scope == "total") else None},
            "over_cap": (bool(over_t) or bool(over_projects) or any(c.over for c in service_checks))
                        if usage_res.ok else None,
            "over_all": bool(over_t),
            "over_cap_reasons": reasons,
            "over_projects": over_projects,
            "utilization_pct": util,
            "projects": project_rows,
        }
    return out


# ---------------------------------------------------------------------------
# Group model rules: /v1/groups/{id}/model-rules
# ---------------------------------------------------------------------------

def get_group_model_rule(ctx) -> dict:
    from . import user_model_rules
    gid = _gid(ctx)
    _require_group(ctx, gid)
    doc, _ = ctx.store.load(user_model_rules.RULES_DOC)
    return {"object": "model_rule", "scope": "group", "group": gid,
            "rule": dict_field(doc, "group_rules", doc_name=user_model_rules.RULES_DOC).get(gid)}


def put_group_model_rule(ctx) -> dict:
    from . import user_model_rules
    gid = _gid(ctx)
    g = _require_group(ctx, gid)
    rule = user_model_rules.validate_rule(ctx, ctx.body or {})

    def save(doc):
        sec = dict(dict_field(doc, "group_rules", doc_name=user_model_rules.RULES_DOC))
        user_model_rules.require_block_authority(ctx, rule, sec.get(gid))
        sec[gid] = rule
        doc["group_rules"] = sec
        return doc
    ctx.store.mutate(user_model_rules.RULES_DOC, save)
    cleanup = None
    if rule.get("mode") in ("unrestricted", "inherit") or rule.get("on_violation") == "notify":
        members = set(effective_members(g))
        if members:
            targets = user_model_rules.group_rule_release_targets(ctx, gid, members)
            cleanup = user_model_rules.release_model_policy_blocks(ctx, emails=targets) if targets else {"released": [], "enforcement": None}
    audit.write_audit(ctx, "group_model_rule.updated", target="group:" + gid,
                      details=dict(rule, released_blocks=(cleanup or {}).get("released") or []))
    # A group model rule never blocks a service account: it is recorded and notified (user_model_rules.effective_rule).
    out = {"object": "model_rule", "scope": "group", "group": gid, "rule": rule,
           "service_accounts_notify_only": [m for m in effective_members(g) if identity.is_service_account(m)]}
    if cleanup and cleanup.get("released"):
        out["released_blocks"] = cleanup["released"]
        out["enforcement"] = cleanup["enforcement"]
    return out


def delete_group_model_rule(ctx) -> dict:
    from . import user_model_rules
    gid = _gid(ctx)
    g = _require_group(ctx, gid)

    def save(doc):
        sec = dict(dict_field(doc, "group_rules", doc_name=user_model_rules.RULES_DOC))
        existed = sec.pop(gid, None) is not None
        doc["group_rules"] = sec
        return existed
    if not ctx.store.mutate(user_model_rules.RULES_DOC, save):
        raise ApiError("not_found", "No model rule found for group '%s'." % gid)
    members = set(effective_members(g))
    targets = user_model_rules.group_rule_release_targets(ctx, gid, members) if members else set()
    cleanup = user_model_rules.release_model_policy_blocks(ctx, emails=targets) if targets else {"released": [], "enforcement": None}
    audit.write_audit(ctx, "group_model_rule.deleted", target="group:" + gid,
                      details={"released_blocks": cleanup["released"]})
    out = {"object": "model_rule", "scope": "group", "group": gid, "deleted": True,
           "released_blocks": cleanup["released"]}
    if cleanup.get("enforcement"):
        out["enforcement"] = cleanup["enforcement"]
    return out


# ---------------------------------------------------------------------------
# Group usage: /v1/usage/groups
# ---------------------------------------------------------------------------

def _aggregate(usage_res, members: list[str], gid: str):
    from . import usage as usage_svc
    agg = usage_svc.UsageResult("group")
    for p in members:
        rec = usage_res.users.get(p)
        if rec:
            tmp = usage_svc.UsageResult("member")
            tmp.users[gid] = rec
            agg.merge(tmp)
    return agg.users.get(gid)


def _group_usage_row(gid: str, g: dict, usage_res, pricing) -> dict:
    from . import pricing as pricing_svc, usage as usage_svc
    members = effective_members(g)
    rec = _aggregate(usage_res, members, gid)
    active = [p for p in members if usage_res.users.get(p)]
    if rec is None:
        row = {"requests": 0, "input_tokens": 0, "output_tokens": 0, "cached_tokens": 0, "cache_write_tokens": 0,
               "thoughts_tokens": 0, "total_tokens": 0, "estimated_cost": 0.0 if usage_res.ok else None,
               "cost_partial": False, "currency": pricing.currency,
               "quota_breakdown": pricing_svc.empty_quota_breakdown(
                   exclude_included_quota=bool(pricing.exclude_included_quota)),
               "by_model": [], "by_surface": {}, "by_project": [], "last_active": None}
    else:
        full = usage_svc._format_user_row(gid, rec, pricing)  # pylint: disable=protected-access
        row = {k: v for k, v in full.items() if k not in ("email", "uid", "surfaces", "projects", "multi_project")}
    members_rows = []
    for p in active:
        cost, _ = pricing_svc.estimate_cost(usage_res.users[p], pricing)
        members_rows.append({"email": p, "requests": int(usage_res.users[p].get("requests") or 0),
                             "total_tokens": int(usage_res.users[p].get("total_tokens") or 0),
                             "estimated_cost": cost})
    members_rows.sort(key=lambda r: (-(r["estimated_cost"] or -1.0), -r["total_tokens"], r["email"]))
    return dict({"object": "group_usage", "group": gid, "name": g.get("name") or gid,
                 "member_count": len(members), "active_members": len(active)}, **row, members=members_rows)


def list_group_usage(ctx) -> dict:
    """GET /v1/usage/groups?start=&end=&surface="""
    from . import caps as caps_svc, pricing as pricing_svc, usage as usage_svc
    rng = ctx.range or timeutil.parse_range(ctx.params, ctx.tz_name, ctx.ws.get("default_range_days", 14))
    surface = config.normalize_service(ctx.params.get("surface") or "")
    if surface and surface not in ("all", *config.VALID_SERVICES):
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, %s." % ", ".join(config.VALID_SERVICES))
    policy = caps_svc.effective_policy(ctx)
    pricing = pricing_svc.resolve_pricing(ctx, policy)
    usage_res = usage_svc.collect_usage(ctx, rng.start_ts(), rng.end_ts(), surface=surface or None)
    rows = [_group_usage_row(gid, g, usage_res, pricing) for gid, g in sorted(load_groups(ctx).items())]
    rows.sort(key=lambda r: (-(r["estimated_cost"] if r["estimated_cost"] is not None else -1.0), r["group"]))
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=500)
    page["range"] = rng.meta()
    page["currency"] = pricing.currency
    page["telemetry"] = usage_svc.usage_meta(usage_res)
    return page


def get_group_usage(ctx) -> dict:
    """GET /v1/usage/groups/{group_id}?start=&end=&surface="""
    from . import caps as caps_svc, pricing as pricing_svc, usage as usage_svc
    gid = _gid(ctx)
    g = _require_group(ctx, gid)
    rng = ctx.range or timeutil.parse_range(ctx.params, ctx.tz_name, ctx.ws.get("default_range_days", 14))
    surface = config.normalize_service(ctx.params.get("surface") or "")
    if surface and surface not in ("all", *config.VALID_SERVICES):
        raise ApiError("bad_request", "Parameter 'surface' must be one of: all, %s." % ", ".join(config.VALID_SERVICES))
    policy = caps_svc.effective_policy(ctx)
    pricing = pricing_svc.resolve_pricing(ctx, policy)
    usage_res = usage_svc.collect_usage(ctx, rng.start_ts(), rng.end_ts(), surface=surface or None, rng=rng)
    row = _group_usage_row(gid, g, usage_res, pricing)
    members = effective_members(g)
    timeseries = []
    for bucket_date in rng.buckets():
        req = tok = 0
        for p in members:
            d = usage_res.daily.get((p, bucket_date)) or {}
            req += int(d.get("requests") or 0)
            tok += int(d.get("total_tokens") or 0)
        timeseries.append({"date": bucket_date.isoformat(), "requests": req, "total_tokens": tok})
    return dict(row, range=rng.meta(), timeseries=timeseries, telemetry=usage_svc.usage_meta(usage_res))
