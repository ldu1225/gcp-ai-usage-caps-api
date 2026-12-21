"""Large-scale IAM Deny v2 enforcement: shards per resource, tag-conditioned overflow to ancestors.

`enforcers.apply` hands over to `apply_layout` when the managed entries no longer fit in ONE deny policy per
attachment point (policy size limit, verified live at ~487-845 principals) or in ONE resource (2,500 principals across
all deny policies of a resource, fixed quota). Small deployments never reach this code: their single policy per
attachment point is written exactly as before.

Layout ledger (store document `deny_layout`):
  shards     {attachment: [policy ids beyond the base id]}  every shard this service ever wrote
  hosts      [attachment]                                  ancestors (folder / organization) holding overflow
  hierarchy  {project: {"ancestors": [...], "at": epoch}}   resolved with projects.getAncestry (cached 24 h)
  tags       {project: {"value": "tagValues/..", "at": epoch}} tag value bound to the project (overflow condition)
  learned    {"shard_principals": n}                        lowered when IAM rejects a shard as too large
  foreign    {attachment: n}                                principals of deny policies we do not manage
The ledger is written BEFORE every write so a crash never leaves a shard that later runs would not read.
"""

from __future__ import annotations

import logging
import re
import time

from .. import config, identity
from ..gcp import GcpError
from . import deny_layout as dl

LOG = logging.getLogger("usage_caps_api.deny_capacity")

LAYOUT_DOC = "deny_layout"
CRM_V1 = "https://cloudresourcemanager.googleapis.com/v1"
CRM_V3 = "https://cloudresourcemanager.googleapis.com/v3"
HIERARCHY_TTL = 24 * 3600
TAG_TTL = 6 * 3600
TAG_KEY_SHORT = "gcp-ai-caps"
RATE_LIMIT_ATTEMPTS = 10
_LIMIT_RE = re.compile(r"Maximum principals:\s*([0-9,]+)\.\s*Principals after proposed change:\s*([0-9,]+)")
_TAG_VALUE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$")


# ---------------------------------------------------------------------------
# Settings and ledger
# ---------------------------------------------------------------------------

def _caps_cfg(ctx) -> dict:
    return (getattr(ctx, "config", None) or {}).get("caps") or {}


def layout_doc(ctx) -> dict:
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "load"):
        return {}
    try:
        doc, _ = store.load(LAYOUT_DOC)
    except Exception:  # pylint: disable=broad-except
        return {}
    return doc if isinstance(doc, dict) else {}


def _mutate(ctx, fn) -> None:
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "mutate"):
        return
    try:
        store.mutate(LAYOUT_DOC, fn)
    except Exception:  # pylint: disable=broad-except
        LOG.warning("deny layout ledger update failed (best effort)")


def tag_key(ctx) -> str:
    """Namespaced tag key used by overflow conditions ('' when overflow cannot be used)."""
    from . import enforcers
    raw = str(_caps_cfg(ctx).get("deny_overflow_tag_key") or "").strip()
    if raw:
        return raw
    org = enforcers.configured_org_id(getattr(ctx, "config", None) or {})
    return "%s/%s" % (org, TAG_KEY_SHORT) if org else ""


def overflow_enabled(ctx) -> bool:
    return bool(_caps_cfg(ctx).get("deny_overflow", True)) and bool(tag_key(ctx))


def shard_limit(ctx) -> int:
    cfg_n = int(_caps_cfg(ctx).get("deny_shard_principals") or dl.DEFAULT_SHARD_PRINCIPALS)
    learned = (layout_doc(ctx).get("learned") or {}).get("shard_principals")
    n = min(cfg_n, int(learned)) if isinstance(learned, int) and learned > 0 else cfg_n
    return max(dl.MIN_SHARD_PRINCIPALS, n)


def shard_bytes(ctx) -> int:
    return int(_caps_cfg(ctx).get("deny_shard_bytes") or dl.DEFAULT_SHARD_BYTES)


def capacity_for(ctx, ap: str, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else doc
    reserve = int(_caps_cfg(ctx).get("deny_capacity_reserve", dl.DEFAULT_RESERVE))
    foreign = int((doc.get("foreign") or {}).get(ap) or 0)
    return max(0, dl.IAM_RESOURCE_PRINCIPAL_LIMIT - reserve - foreign)


def ledger_active(ctx, doc: dict | None = None) -> bool:
    doc = layout_doc(ctx) if doc is None else doc
    return bool(doc.get("active") or any(doc.get("shards", {}).values()) or doc.get("hosts"))


def ledger_shard_ids(doc: dict, ap: str) -> list:
    return [p for p in (doc.get("shards") or {}).get(ap) or [] if isinstance(p, str)]


def hierarchy_map(doc: dict) -> dict:
    out = {}
    for proj, rec in (doc.get("hierarchy") or {}).items():
        if isinstance(rec, dict) and isinstance(rec.get("ancestors"), list):
            out[proj] = [a for a in rec["ancestors"] if isinstance(a, str)]
    return out


# ---------------------------------------------------------------------------
# Reading physical state
# ---------------------------------------------------------------------------

def parse_shard(policy: dict | None, pid: str, tkey: str, deny_form) -> tuple:
    """(Shard, foreign) from a stored policy written by this service."""
    from . import enforcers
    sh = dl.Shard(policy_id=pid)
    if policy is None:
        return sh, False
    sh.exists = True
    sh.etag = policy.get("etag") if isinstance(policy.get("etag"), str) else None
    rules = policy.get("rules") or []
    foreign = not isinstance(rules, list) or len(rules) > dl.IAM_RESOURCE_RULE_LIMIT
    for rule in rules if isinstance(rules, list) else ():
        deny = rule.get("denyRule") if isinstance(rule, dict) else None
        if not isinstance(deny, dict) or any(v for k, v in rule.items() if k not in ("denyRule", "description")):
            foreign = True
            continue
        principals = deny.get("deniedPrincipals")
        perms = deny.get("deniedPermissions")
        extra = [k for k, v in deny.items() if v and k not in ("deniedPrincipals", "deniedPermissions",
                                                               "denialCondition")]
        if extra or not isinstance(principals, list) or not isinstance(perms, list):
            foreign = True
            continue
        if not set(perms) <= enforcers.KNOWN_PERMISSIONS or not all(deny_form(p) for p in principals):
            foreign = True
            continue
        cond_raw = deny.get("denialCondition")
        expr = cond_raw.get("expression") if isinstance(cond_raw, dict) else None
        cond = dl.parse_condition(expr, tkey)
        if cond is False:
            foreign = True
            continue
        svcs = frozenset(enforcers.PERMISSION_TO_SERVICE[p] for p in perms)
        if svcs:
            sh.rules.setdefault((svcs, cond), set()).update(principals)
    return sh, foreign


def read_host(ctx, client, ap: str, base_pid: str, extra_ids, *, fresh: bool = False,
              base_fresh: bool | None = None) -> dl.Host:
    from . import enforcers
    host = dl.Host(attachment=ap)
    tkey = tag_key(ctx)
    for pid in [base_pid] + [p for p in extra_ids if p != base_pid]:
        f = (fresh if base_fresh is None else base_fresh) if pid == base_pid else fresh
        try:
            pol = client.get(ap, pid, fresh=f)
        except (GcpError, ValueError) as err:
            host.error = enforcers._error_kind(err)  # pylint: disable=protected-access
            return host
        sh, foreign = parse_shard(pol, pid, tkey, enforcers._deny_form)  # pylint: disable=protected-access
        if foreign:
            host.foreign = True
        if sh.exists or pid == base_pid:
            host.shards[pid] = sh
    return host


def _logical_view(ap: str, physical: dict, hierarchy: dict, scope_targets: dict) -> dict:
    """{principal: services} effective at one logical attachment point."""
    from . import enforcers
    pid = enforcers.attachment_project(ap)
    out: dict = {}
    if pid is not None:
        for hap in [ap] + list(hierarchy.get(pid) or ()):
            host = physical.get(hap)
            if host is None or host.error or host.foreign:
                continue
            for p, svcs, cond in host.entries():
                if dl._covers(cond, pid, hap == ap):  # pylint: disable=protected-access
                    out[p] = frozenset(out.get(p, frozenset()) | svcs)
        return out
    host = physical.get(ap)
    if host is not None and not host.error and not host.foreign:
        for p, svcs, cond in host.entries():
            if cond is None or cond[0] == "tagkey":
                out[p] = frozenset(out.get(p, frozenset()) | svcs)
    targets = scope_targets.get(ap) or ()
    if targets and all(t in hierarchy for t in targets):
        eff = dl.effective_by_project(physical, {t: hierarchy[t] for t in targets})
        common = None
        for t in targets:
            people = eff.get(t) or {}
            common = dict(people) if common is None else {p: common[p] & people[p] for p in common if p in people}
        for p, svcs in (common or {}).items():
            if svcs:
                out[p] = frozenset(out.get(p, frozenset()) | svcs)
    return out


def scope_targets(ctx, logical_aps, hierarchy: dict) -> dict:
    """{scope attachment: managed projects below it}."""
    from . import enforcers
    out = {}
    projects = [p for p in dict.fromkeys(getattr(ctx, "all_projects", None) or ()) if config.valid_project(p)]
    for ap in logical_aps:
        if enforcers.attachment_project(ap) is not None:
            continue
        below = [p for p in projects if ap in (hierarchy.get(p) or ())]
        out[ap] = frozenset(below if below else projects)
    return out


def augment(ctx, state, client, *, fresh: bool = False):
    """Adds shards / overflow hosts to a freshly read DenyState (no-op while the ledger is empty)."""
    from . import enforcers
    doc = layout_doc(ctx)
    if not ledger_active(ctx, doc):
        return state
    base = enforcers.policy_id(ctx.config)
    physical = {}
    for st in state.attachments:
        if st.error is not None and not st.foreign:
            continue
        physical[st.attachment] = read_host(ctx, client, st.attachment, base, ledger_shard_ids(doc, st.attachment),
                                            fresh=fresh, base_fresh=False)
    allowed = set(allowed_hosts(ctx, doc))
    for hap in doc.get("hosts") or []:
        if hap not in physical and hap in allowed:
            physical[hap] = read_host(ctx, client, hap, base, ledger_shard_ids(doc, hap), fresh=fresh)
    return rebuild(ctx, state, physical, doc)


def rebuild(ctx, state, physical: dict, doc: dict | None = None):
    from . import enforcers
    doc = layout_doc(ctx) if doc is None else doc
    hierarchy = hierarchy_map(doc)
    aps = [st.attachment for st in state.attachments]
    targets = scope_targets(ctx, aps, hierarchy)
    atts = []
    for st in state.attachments:
        host = physical.get(st.attachment)
        if st.error is not None or host is None:
            atts.append(st)
            continue
        err = host.error
        pid = enforcers.attachment_project(st.attachment)
        for hap in (hierarchy.get(pid) or ()) if pid else ():
            h = physical.get(hap)
            if h is not None and h.error and not err:
                err = h.error
        foreign = bool(host.foreign)
        base_sh = host.shards.get(enforcers.policy_id(ctx.config))
        view = _logical_view(st.attachment, physical, hierarchy, targets)
        atts.append(enforcers.AttachmentState(
            st.attachment, exists=bool(any(sh.exists for sh in host.shards.values())),
            by_principal=view, etag=(base_sh.etag if base_sh is not None else st.etag),
            error=st.error or err, foreign=foreign))
    return enforcers.DenyState(atts, list(state.skipped), physical=physical)


def allowed_hosts(ctx, doc: dict | None = None) -> list:
    """Logical allowlist + ancestors of managed projects (folders / organization) as overflow hosts."""
    from . import enforcers
    doc = layout_doc(ctx) if doc is None else doc
    out = list(enforcers.allowed_attachments(ctx))
    managed = set(getattr(ctx, "all_projects", None) or ())
    for proj, ancestors in hierarchy_map(doc).items():
        if proj not in managed:
            continue
        for a in ancestors:
            if a not in out:
                out.append(a)
    org_ap = enforcers.org_attachment(enforcers.configured_org_id(ctx.config))
    if org_ap and org_ap not in out:
        out.append(org_ap)
    return out


# ---------------------------------------------------------------------------
# Hierarchy and tags (I/O, only when overflow is actually needed)
# ---------------------------------------------------------------------------

def ensure_hierarchy(ctx, projects) -> dict:
    from . import enforcers
    doc = layout_doc(ctx)
    have = doc.get("hierarchy") or {}
    now = time.time()
    fresh: dict = {}
    for proj in sorted(set(projects)):
        rec = have.get(proj)
        if isinstance(rec, dict) and now - float(rec.get("at") or 0) < HIERARCHY_TTL and rec.get("ancestors"):
            continue
        try:
            payload = ctx.rest("POST", "%s/projects/%s:getAncestry" % (CRM_V1, proj), json_body={}, timeout=30)
        except GcpError as err:
            LOG.warning("getAncestry failed project=%s kind=%s", proj, err.kind)
            continue
        ancestors = []
        for item in (payload or {}).get("ancestor") or []:
            rid = (item or {}).get("resourceId") or {}
            kind, ident = rid.get("type"), str(rid.get("id") or "")
            if kind == "folder" and ident.isdigit():
                ancestors.append("%s/folders/%s" % (enforcers.CRM_SERVICE, ident))
            elif kind == "organization" and ident.isdigit():
                ancestors.append("%s/organizations/%s" % (enforcers.CRM_SERVICE, ident))
        fresh[proj] = {"ancestors": ancestors, "at": now}
    if fresh:
        def _mut(d):
            h = dict(d.get("hierarchy") or {})
            h.update(fresh)
            d["hierarchy"] = h
            return d
        _mutate(ctx, _mut)
    return hierarchy_map(layout_doc(ctx))


def _wait_crm_op(ctx, op: dict, polls: int = 10) -> dict:
    cur = op if isinstance(op, dict) else {}
    n = 0
    while not cur.get("done") and cur.get("name") and n < polls:
        time.sleep(1)
        n += 1
        try:
            cur = ctx.rest("GET", "%s/%s" % (CRM_V3, cur["name"]), timeout=30) or {}
        except GcpError:
            break
    return cur


def ensure_tags(ctx, projects) -> set:
    """Makes sure every project carries <org>/gcp-ai-caps=<project>. Returns the projects that are tagged."""
    tkey = tag_key(ctx)
    if not tkey:
        return set()
    doc = layout_doc(ctx)
    have = doc.get("tags") or {}
    now = time.time()
    tagged = {p for p, r in have.items() if isinstance(r, dict) and now - float(r.get("at") or 0) < TAG_TTL}
    todo = [p for p in sorted(set(projects)) if p not in tagged and _TAG_VALUE_RE.match(p)]
    if not todo:
        return tagged
    try:
        key = ctx.rest("GET", "%s/tagKeys/namespaced" % CRM_V3, params={"name": tkey}, timeout=30) or {}
    except GcpError as err:
        if err.kind != "not_found":
            LOG.warning("tag key lookup failed kind=%s", err.kind)
            return tagged
        org, short = tkey.split("/", 1)
        try:
            op = ctx.rest("POST", "%s/tagKeys" % CRM_V3, json_body={
                "parent": "organizations/%s" % org, "shortName": short,
                "description": "GCP AI Usage Caps API: scopes overflow deny rules to one project"}, timeout=30)
            key = (_wait_crm_op(ctx, op).get("response") or {})
        except GcpError as err2:
            LOG.warning("tag key create failed kind=%s", err2.kind)
            return tagged
    key_name = key.get("name")
    if not key_name:
        return tagged
    done: dict = {}
    for proj in todo:
        try:
            try:
                val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3, params={"name": "%s/%s" % (tkey, proj)},
                               timeout=30) or {}
            except GcpError as err:
                if err.kind != "not_found":
                    raise
                op = ctx.rest("POST", "%s/tagValues" % CRM_V3, json_body={
                    "parent": key_name, "shortName": proj,
                    "description": "GCP AI Usage Caps API overflow scope for project %s" % proj}, timeout=30)
                val = _wait_crm_op(ctx, op).get("response") or {}
            vname = val.get("name")
            if not vname:
                continue
            pinfo = ctx.rest("GET", "%s/projects/%s" % (CRM_V3, proj), timeout=30) or {}
            pnum = str(pinfo.get("name") or "").split("/")[-1]
            parent = "//cloudresourcemanager.googleapis.com/projects/%s" % pnum
            binds = ctx.rest("GET", "%s/tagBindings" % CRM_V3, params={"parent": parent}, timeout=30) or {}
            if not any((b or {}).get("tagValue") == vname for b in binds.get("tagBindings") or []):
                op = ctx.rest("POST", "%s/tagBindings" % CRM_V3, json_body={"parent": parent, "tagValue": vname},
                              timeout=30)
                _wait_crm_op(ctx, op)
            done[proj] = {"value": vname, "at": now}
        except GcpError as err:
            LOG.warning("tag binding failed project=%s kind=%s", proj, err.kind)
    if done:
        def _mut(d):
            t = dict(d.get("tags") or {})
            t.update(done)
            d["tags"] = t
            return d
        _mutate(ctx, _mut)
    return tagged | set(done)


# ---------------------------------------------------------------------------
# Decision and apply
# ---------------------------------------------------------------------------

def _legacy_bytes(desired: dict) -> int:
    return 400 + sum((len(p) + 4) * max(1, len(svcs)) for p, svcs in desired.items())


def needs_layout(ctx, state, per_attachment: dict | None, desired: dict) -> bool:
    if ledger_active(ctx):
        return True
    from . import enforcers
    limit = shard_limit(ctx)
    budget = shard_bytes(ctx)
    for st in state.attachments:
        m = enforcers._desired_for(st.attachment, desired, per_attachment)  # pylint: disable=protected-access
        if len(m) > limit or _legacy_bytes(m) > budget:
            return True
    return False


def _ensure_physical(ctx, state, client) -> dict:
    from . import enforcers
    physical = dict(getattr(state, "physical", None) or {})
    doc = layout_doc(ctx)
    base = enforcers.policy_id(ctx.config)
    for st in state.attachments:
        if st.attachment not in physical and st.error is None and not st.foreign:
            physical[st.attachment] = read_host(ctx, client, st.attachment, base,
                                                ledger_shard_ids(doc, st.attachment))
    allowed = set(allowed_hosts(ctx, doc))
    for hap in doc.get("hosts") or []:
        if hap not in physical and hap in allowed:
            physical[hap] = read_host(ctx, client, hap, base, ledger_shard_ids(doc, hap))
    return physical


def _person_entries(m: dict) -> dict:
    return {p: frozenset(s) for p, s in m.items() if s}


def apply_layout(ctx, state, desired: dict, per_attachment: dict | None, *, dry_run: bool, client,
                 attachments=None, _attempt: int = 1) -> dict:
    from . import enforcers
    cfg = ctx.config
    base = enforcers.policy_id(cfg)
    tkey = tag_key(ctx)
    usable = [st for st in state.attachments if st.error is None and not st.foreign]
    bad = [st for st in state.attachments if st.error is not None or st.foreign]
    logical = {st.attachment: _person_entries(enforcers._desired_for(st.attachment, desired, per_attachment))  # pylint: disable=protected-access
               for st in usable}
    for p_map in logical.values():
        for p in p_map:
            if not enforcers._deny_form(p):  # pylint: disable=protected-access
                return {"items": [], "applied": False, "missing": [],
                        "violations": ["Principal '%s' is not a valid person deny URI." % p[:80]]}
    physical = _ensure_physical(ctx, state, client)
    doc = layout_doc(ctx)
    capacity = {ap: capacity_for(ctx, ap, doc) for ap in logical}
    over = [ap for ap, m in logical.items() if len(m) > capacity[ap]]
    hierarchy = hierarchy_map(doc)
    managed = [p for p in dict.fromkeys(getattr(ctx, "all_projects", None) or ()) if config.valid_project(p)]
    has_overflow_now = any(cond is not None for h in physical.values() for _, _, cond in h.entries())
    tagged: set = set()
    if (over or has_overflow_now) and overflow_enabled(ctx):
        hierarchy = ensure_hierarchy(ctx, managed)
        doc = layout_doc(ctx)
        for proj in managed:
            for anc in hierarchy.get(proj) or ():
                capacity.setdefault(anc, capacity_for(ctx, anc, doc))
        allowed = set(allowed_hosts(ctx, doc))
        for anc in list(capacity):
            if anc not in physical and anc in allowed:
                physical[anc] = read_host(ctx, client, anc, base, ledger_shard_ids(doc, anc))
        unreadable = [a for a, h in physical.items() if h.error or h.foreign]
        for a in unreadable:
            capacity[a] = 0
        tagged = set(ensure_tags(ctx, managed)) if not dry_run else {p for p in (doc.get("tags") or {})}
    targets = {}
    for ap in logical:
        pid = enforcers.attachment_project(ap)
        targets[ap] = frozenset([pid]) if pid else scope_targets(ctx, [ap], hierarchy).get(ap, frozenset())
    if not overflow_enabled(ctx):
        hierarchy_for_plan = {}
    else:
        hierarchy_for_plan = {p: [a for a in (hierarchy.get(p) or ()) if a in capacity] for p in managed}
    # Organization / folder logical points (DENY_ATTACHMENT=auto|scope) have no ancestor with room once they are
    # full: the level below them takes the overflow. Folders below are already ancestors of their projects (tag
    # condition); the project resources themselves are the last level (unconditional rule on that project only).
    scope_aps = [ap for ap in logical if enforcers.attachment_project(ap) is None]
    scope_projects: set = set()
    for ap in scope_aps:
        scope_projects |= set(targets.get(ap) or ())
    project_hosts: set = set()
    for hap, h in physical.items():
        pid = enforcers.attachment_project(hap)
        if pid and pid in scope_projects and h.entries() and not logical.get(hap):
            project_hosts.add(pid)
    for pid in project_hosts:
        capacity.setdefault(enforcers.project_attachment(pid), capacity_for(ctx, enforcers.project_attachment(pid), doc))

    def _plan():
        return dl.plan_layout(dl.PlanInput(logical=logical, targets=targets, hierarchy=hierarchy_for_plan,
                                           current=physical, capacity=capacity, tag_key=tkey,
                                           tagged=frozenset(tagged), managed=frozenset(managed),
                                           project_hosts=frozenset(project_hosts)))
    plan = _plan()
    need = {proj for _p, lap, prs in plan.held if lap in scope_aps for proj in prs
            if config.valid_project(proj)} - project_hosts
    if need:
        for pid in sorted(need):
            pap = enforcers.project_attachment(pid)
            if not pap:
                continue
            if pap not in physical:
                physical[pap] = read_host(ctx, client, pap, base, ledger_shard_ids(doc, pap))
            h = physical[pap]
            capacity[pap] = 0 if (h.error or h.foreign) else capacity.get(pap, capacity_for(ctx, pap, doc))
            project_hosts.add(pid)
        plan = _plan()
    host_aps = set(plan.hosts) | {ap for ap, h in physical.items() if h.entries() or len(h.shards) > 1}
    host_aps |= set(logical)
    limit = shard_limit(ctx)
    budget = shard_bytes(ctx)
    ops = []
    for hap in sorted(host_aps):
        host = physical.get(hap) or dl.Host(attachment=hap)
        if host.error or host.foreign:
            continue
        packed = dl.pack_host(plan.hosts.get(hap) or {}, host, base, tag_key=tkey, max_principals=limit,
                              max_bytes=budget)
        for pid in sorted(set(packed) | set(host.shards)):
            want = {k: set(v) for k, v in (packed.get(pid) or {}).items() if v}
            sh = host.shards.get(pid) or dl.Shard(policy_id=pid)
            have = {k: set(v) for k, v in sh.rules.items() if v}
            if want == have:
                continue
            if not want:
                op = "delete" if sh.exists else "none"
            else:
                op = "update" if sh.exists else "create"
            if op != "none":
                ops.append({"attachment": hap, "policy_id": pid, "op": op, "want": want, "have": have,
                            "etag": sh.etag})
    # invariants
    violations = []
    allowed_all = set(allowed_hosts(ctx, layout_doc(ctx)))
    for o in ops:
        if o["attachment"] not in allowed_all:
            violations.append("Attachment point '%s' is outside configured allowlist." % o["attachment"])
        if not config.DENY_POLICY_ID_RE.fullmatch(o["policy_id"]):
            violations.append("Invalid shard id '%s'." % o["policy_id"])
        n = len(set().union(*o["want"].values())) if o["want"] else 0
        if n > dl.IAM_RESOURCE_PRINCIPAL_LIMIT:
            violations.append("Shard '%s' exceeds the IAM principal limit." % o["policy_id"])
    for hap, rules in plan.hosts.items():
        n = len(set().union(*rules.values())) if rules else 0
        if n > dl.IAM_RESOURCE_PRINCIPAL_LIMIT:
            violations.append("%d principals exceed the IAM limit of %d at '%s'." % (n, dl.IAM_RESOURCE_PRINCIPAL_LIMIT,
                                                                                    hap))
    rule_count: dict = {}
    for o in ops:
        rule_count.setdefault(o["attachment"], {})[o["policy_id"]] = len(o["want"])
    for hap, per in rule_count.items():
        host = physical.get(hap)
        total = sum(per.values()) + sum(len(sh.rules) for pid, sh in (host.shards.items() if host else [])
                                        if pid not in per)
        if total > dl.IAM_RESOURCE_RULE_LIMIT:
            violations.append("%d deny rules exceed the IAM limit of %d at '%s'." % (total, dl.IAM_RESOURCE_RULE_LIMIT,
                                                                                    hap))
    summary = {"held": [{"principal": p, "attachment": ap, "projects": pr} for p, ap, pr in plan.held],
               "spilled": plan.spilled, "untagged": sorted(plan.untagged), "shard_principals": limit,
               "hosts": {h: len(set().union(*r.values())) if r else 0 for h, r in plan.hosts.items()}}
    if violations:
        return {"items": [], "applied": False, "violations": violations, "missing": [], "layout": summary}
    if dry_run:
        return {"items": [_item(o, "skipped") for o in ops], "applied": False, "violations": [], "missing": [],
                "layout": summary}

    # ledger first: every shard / host that is about to hold a rule
    adds = [o for o in ops if o["op"] in ("create", "update")]
    scope_points = set(enforcers.attachment_points(ctx))
    host_after: dict = {}
    for o in ops:
        host_after.setdefault(o["attachment"], 0)
    for hap in host_after:
        host = physical.get(hap) or dl.Host(attachment=hap)
        total = 0
        final = {sh_id: set(sh.principals()) for sh_id, sh in host.shards.items()}
        for o in ops:
            if o["attachment"] == hap:
                final[o["policy_id"]] = set().union(*o["want"].values()) if o["want"] else set()
        for ps in final.values():
            total += len(ps)
        host_after[hap] = total
    for o in ops:
        o["host_after"] = host_after.get(o["attachment"], 0)

    def _pre(d):
        shards = {k: list(v) for k, v in (d.get("shards") or {}).items()}
        hosts = list(d.get("hosts") or [])
        for o in adds:
            if o["policy_id"] != base:
                lst = shards.setdefault(o["attachment"], [])
                if o["policy_id"] not in lst:
                    lst.append(o["policy_id"])
            if o["attachment"] not in scope_points and o["attachment"] not in hosts:
                hosts.append(o["attachment"])
        d["shards"] = shards
        d["hosts"] = hosts
        d["active"] = True
        return d
    if adds:
        _mutate(ctx, _pre)
    enforcers.ledger_update(ctx, add=[o["attachment"] for o in adds if o["policy_id"] == base])

    results, learned_shard, learned_foreign, missing = _execute_ops(ctx, client, ops, tkey)
    if (learned_shard or learned_foreign or missing) and _attempt < 3:
        def _learn(d):
            if learned_shard:
                ln = dict(d.get("learned") or {})
                cur = int(ln.get("shard_principals") or dl.DEFAULT_SHARD_PRINCIPALS)
                ln["shard_principals"] = max(dl.MIN_SHARD_PRINCIPALS, min(cur, learned_shard))
                d["learned"] = ln
            if learned_foreign:
                fr = dict(d.get("foreign") or {})
                fr.update(learned_foreign)
                d["foreign"] = fr
            return d
        _mutate(ctx, _learn)
        if missing:
            desired = {p: s for p, s in desired.items() if p not in missing}
            per_attachment = ({ap: {p: s for p, s in m.items() if p not in missing}
                               for ap, m in per_attachment.items()} if per_attachment is not None else None)
        fresh_state = enforcers.read_state(ctx, attachments=[st.attachment for st in state.attachments],
                                           client=client, fresh=True)
        retry = apply_layout(ctx, fresh_state, desired, per_attachment, dry_run=False, client=client,
                             attachments=attachments, _attempt=_attempt + 1)
        retry["missing"] = sorted(set(retry.get("missing") or []) | set(missing))
        retry["items"] = results + (retry.get("items") or [])
        return retry
    _post_ledger(ctx, ops, results, base)
    _record_lifts(ctx, ops, results)
    items = results + [{"attachment": st.attachment, "op": "none", "status": "failed",
                        "error": st.error or "foreign_policy", "add": [], "remove": [], "count": 0} for st in bad]
    statuses = [r["status"] for r in results]
    return {"items": items, "applied": any(s in ("applied", "pending") for s in statuses), "violations": [],
            "missing": sorted(missing), "layout": summary}


def _record_lifts(ctx, ops: list, results: list) -> None:
    """People whose entries were removed everywhere (not merely moved): status shows them as 'restoring'."""
    from . import enforcers
    ok = {(r["attachment"], r["policy_id"]) for r in results if r.get("status") in ("applied", "pending")}
    removed: dict = {}
    added = set()
    for o in ops:
        if (o["attachment"], o["policy_id"]) not in ok:
            continue
        want_p = set().union(*o["want"].values()) if o["want"] else set()
        have_p = set().union(*o["have"].values()) if o["have"] else set()
        added |= want_p
        for p in have_p - want_p:
            removed.setdefault(p, []).append(o["attachment"])
    lifted = {}
    for uri, aps in removed.items():
        if uri in added:
            continue
        person = identity.person_key(uri) or uri
        lifted[person] = aps
    if lifted:
        enforcers.ledger_update(ctx, lifted=lifted)


def _item(o: dict, status: str, error: str | None = None) -> dict:
    want_p = set().union(*o["want"].values()) if o["want"] else set()
    have_p = set().union(*o["have"].values()) if o["have"] else set()
    return {"attachment": o["attachment"], "policy_id": o["policy_id"], "op": o["op"], "status": status,
            "error": error, "add": sorted(want_p - have_p), "remove": sorted(have_p - want_p), "count": len(want_p)}


def _phases(ops: list) -> list:
    """Make-before-break: when people move between shards, first write every shard that gains them (keeping them
    where they were), then the final versions."""
    gained = set()
    lost = set()
    for o in ops:
        want_p = set().union(*o["want"].values()) if o["want"] else set()
        have_p = set().union(*o["have"].values()) if o["have"] else set()
        gained |= want_p - have_p
        lost |= have_p - want_p
    moved = gained & lost
    if not moved:
        return [ops]
    first = []
    for o in ops:
        keep = {}
        for k, v in o["have"].items():
            kept = set(v) & moved
            if kept:
                keep[k] = kept
        union = {k: set(v) for k, v in o["want"].items()}
        for k, v in keep.items():
            union.setdefault(k, set()).update(v)
        if union == o["have"]:
            continue
        first.append(dict(o, want=union, op=("update" if o["op"] in ("update", "delete") else "create"), phase=1))
    return [first, ops]


def _execute_ops(ctx, client, ops: list, tkey: str):
    from . import enforcers
    results = []
    learned_shard = 0
    learned_foreign: dict = {}
    missing: set = set()
    display = enforcers.DISPLAY_NAME
    phase_list = _phases(ops)
    etags: dict = {}
    for phase in phase_list:
        tasks = {}
        for i, o in enumerate(phase):
            tasks[i] = (lambda o=o: _write_one(ctx, client, o, tkey, display, etags))
        outcome = ctx.run(tasks) if tasks else {}
        for i, o in enumerate(phase):
            ok, val = outcome.get(i, (False, None))
            if not ok or not isinstance(val, dict):
                results.append(_item(o, "failed", enforcers._error_kind(val)))  # pylint: disable=protected-access
                continue
            if val.get("etag"):
                etags[(o["attachment"], o["policy_id"])] = val["etag"]
            if val.get("too_large"):
                n = len(set().union(*o["want"].values())) if o["want"] else 0
                learned_shard = max(dl.MIN_SHARD_PRINCIPALS, int(n * 0.7)) if not learned_shard else \
                    min(learned_shard, max(dl.MIN_SHARD_PRINCIPALS, int(n * 0.7)))
            if val.get("over_limit") is not None:
                ours_after = val["ours_after"]
                learned_foreign[o["attachment"]] = max(0, int(val["over_limit"]) - ours_after)
            if val.get("phase1_limit"):
                continue   # union step would exceed the resource limit: go straight to the final versions
            missing |= set(val.get("missing") or ())
            if o.get("phase") != 1:
                results.append(_item(o, val["status"], val.get("error")))
            elif val["status"] == "failed":
                LOG.warning("make-before-break step failed shard=%s error=%s; writing final versions",
                            o["policy_id"], val.get("error"))
        if any(r["status"] == "failed" for r in results):
            break
    return results, learned_shard, learned_foreign, missing


def _write_one(ctx, client, o: dict, tkey: str, display: str, etags: dict) -> dict:
    from . import enforcers
    ap, pid = o["attachment"], o["policy_id"]
    etag = etags.get((ap, pid), o.get("etag"))
    attempt = 0
    while True:
        attempt += 1
        try:
            if o["op"] == "delete":
                res = client.delete(ap, pid, etag=etag)
            else:
                pol = dl.build_shard_policy(o["want"], tag_key=tkey, display=display, etag=etag,
                                            permissions=enforcers.SERVICE_PERMISSIONS,
                                            service_order=enforcers.SERVICE_ORDER)
                res = client.create(ap, pid, pol) if (o["op"] == "create" and not etag) else client.update(ap, pid, pol)
            if res.get("error") is None:
                resp = res.get("response") or {}
                return {"status": "applied" if res.get("done") else "pending", "etag": resp.get("etag")}
            kind, message = enforcers._op_error_kind(res["error"]), res["error"].get("message") or ""  # pylint: disable=protected-access
        except GcpError as err:
            kind, message = err.kind, err.message or ""
        m = _LIMIT_RE.search(message)
        if m:
            after = int(m.group(2).replace(",", ""))
            if o.get("phase") == 1:
                return {"status": "failed", "error": "resource_principal_limit_transient", "phase1_limit": True}
            return {"status": "failed", "error": "resource_principal_limit", "over_limit": after,
                    "ours_after": int(o.get("host_after") or 0)}
        if "size of the policy is too large" in message:
            return {"status": "failed", "error": "policy_too_large", "too_large": True}
        mm = enforcers.MISSING_PRINCIPAL_RE.search(message)
        if mm:
            return {"status": "failed", "error": "principal_not_found", "missing": [mm.group(1)]}
        rate_limited = kind == "unavailable" and ("429" in message or "quota" in message.lower()
                                                   or "rate" in message.lower())
        max_attempts = RATE_LIMIT_ATTEMPTS if rate_limited else enforcers.WRITE_ATTEMPTS
        if attempt >= max_attempts or kind not in (enforcers.RETRY_KINDS | enforcers.TRANSIENT_KINDS
                                                   | {"not_found"}):
            return {"status": "failed", "error": kind}
        if rate_limited:
            client.sleep(min(60, 6 * attempt))   # IAM policy writes: 10 / minute per caller project by default
        else:
            client.sleep(enforcers.WRITE_BACKOFF_SECONDS[min(attempt - 1, len(enforcers.WRITE_BACKOFF_SECONDS) - 1)])
        try:
            cur = client.get(ap, pid, fresh=True)
        except GcpError:
            cur = None
        etag = cur.get("etag") if isinstance(cur, dict) else None
        if o["op"] == "create" and etag:
            o = dict(o, op="update")
        if o["op"] in ("update", "delete") and cur is None:
            if o["op"] == "delete":
                return {"status": "applied"}
            o = dict(o, op="create")


def _post_ledger(ctx, ops: list, results: list, base: str) -> None:
    from . import enforcers
    gone = {(r["attachment"], r["policy_id"]) for r in results
            if r.get("op") == "delete" and r.get("status") in ("applied", "pending")}
    if not gone:
        return
    base_alive = {o["attachment"] for o in ops if o["policy_id"] == base and o["op"] in ("create", "update")}

    def _mut(d):
        shards = {k: [p for p in v if (k, p) not in gone] for k, v in (d.get("shards") or {}).items()}
        shards = {k: v for k, v in shards.items() if v}
        hosts = []
        for h in d.get("hosts") or []:
            base_gone = (h, base) in gone
            if shards.get(h) or h in base_alive or not base_gone:
                hosts.append(h)
        d["shards"] = shards
        d["hosts"] = hosts
        return d
    _mutate(ctx, _mut)
    enforcers.ledger_update(ctx, remove=[ap for ap, pid in gone if pid == base])


def capacity_summary(ctx, state=None) -> dict:
    """Read-only view for status / readiness: per-resource limit, shard size, overflow readiness."""
    doc = layout_doc(ctx)
    return {
        "per_resource_principal_limit": dl.IAM_RESOURCE_PRINCIPAL_LIMIT,
        "reserve": int(_caps_cfg(ctx).get("deny_capacity_reserve", dl.DEFAULT_RESERVE)),
        "shard_principals": shard_limit(ctx),
        "overflow_enabled": overflow_enabled(ctx),
        "overflow_tag_key": tag_key(ctx) or None,
        "overflow_hosts": list(doc.get("hosts") or []),
        "sharded_attachments": {k: len(v) + 1 for k, v in (doc.get("shards") or {}).items() if v},
        "tagged_projects": sorted((doc.get("tags") or {}).keys()),
        "known_ancestors": {p: r for p, r in hierarchy_map(doc).items()},
    }


def estimated_capacity(ctx, logical_ap: str) -> int:
    """People one logical attachment point can deny at once: its own resource + every ancestor usable for overflow.
    An organization / folder point also counts the level below it: every managed project has its own resource, so
    the weakest path from the point down to a managed project bounds how many more people the projects can hold."""
    from . import enforcers
    doc = layout_doc(ctx)
    total = capacity_for(ctx, logical_ap, doc)
    pid = enforcers.attachment_project(logical_ap)
    hierarchy = hierarchy_map(doc)
    if pid is None:
        managed = [p for p in dict.fromkeys(getattr(ctx, "all_projects", None) or ()) if config.valid_project(p)]
        below = [p for p in managed if logical_ap in (hierarchy.get(p) or ())] or managed
        paths = []
        for proj in below:
            anc = list(hierarchy.get(proj) or ())
            mid = anc[:anc.index(logical_ap)] if logical_ap in anc else []
            mid = mid if overflow_enabled(ctx) else []
            p_ap = enforcers.project_attachment(proj)
            paths.append(capacity_for(ctx, p_ap, doc) + sum(capacity_for(ctx, a, doc) for a in mid))
        if paths:
            total += min(paths)
        if overflow_enabled(ctx):
            above = []
            for proj in below:
                anc = list(hierarchy.get(proj) or ())
                if logical_ap in anc:
                    above = anc[anc.index(logical_ap) + 1:]
                    break
            for anc in above:
                total += capacity_for(ctx, anc, doc)
        return total
    if not overflow_enabled(ctx):
        return total
    ancestors = hierarchy.get(pid)
    if ancestors is None:
        org_ap = enforcers.org_attachment(enforcers.configured_org_id(ctx.config))
        ancestors = [org_ap] if (org_ap and org_ap != logical_ap) else []
    for anc in ancestors:
        total += capacity_for(ctx, anc, doc)
    return total


def identity_ok(p) -> bool:
    return identity.person_key(p) is not None
