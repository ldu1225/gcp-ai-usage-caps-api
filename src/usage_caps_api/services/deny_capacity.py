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
  learned    {"shard_principals": n, "resource_bytes": b}   lowered when IAM rejects a shard or resource size
  foreign    {attachment: n}                                principals of deny policies we do not manage
  foreign_bytes {attachment: b}                             serialized bytes of deny policies we do not manage
The ledger is written BEFORE every write so a crash never leaves a shard that later runs would not read.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import urllib.parse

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
MAX_APPLY_ATTEMPTS = 5
_LIMIT_RE = re.compile(r"Maximum principals:\s*([0-9,]+)\.\s*Principals after proposed change:\s*([0-9,]+)", re.I)
_TAG_VALUE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$")
_FOREIGN_PID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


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


def _overflow_flag(ctx) -> bool:
    return bool(_caps_cfg(ctx).get("deny_overflow", True))


def overflow_enabled(ctx) -> bool:
    return _overflow_flag(ctx) and bool(tag_key(ctx))


def _is_our_shard(pid: str, base_pid: str) -> bool:
    return pid == base_pid or bool(re.fullmatch(r"%s-s[1-9][0-9]*" % re.escape(base_pid), pid))


def shard_limit(ctx) -> int:
    cfg_n = int(_caps_cfg(ctx).get("deny_shard_principals") or dl.DEFAULT_SHARD_PRINCIPALS)
    learned = (layout_doc(ctx).get("learned") or {}).get("shard_principals")
    n = min(cfg_n, int(learned)) if isinstance(learned, int) and learned > 0 else cfg_n
    return max(dl.MIN_SHARD_PRINCIPALS, n)


def shard_bytes(ctx) -> int:
    return int(_caps_cfg(ctx).get("deny_shard_bytes") or dl.DEFAULT_SHARD_BYTES)


def resource_bytes_limit(ctx, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else doc
    cfg_b = int(_caps_cfg(ctx).get("deny_resource_bytes") or dl.IAM_RESOURCE_BYTES_LIMIT)
    learned = (doc.get("learned") or {}).get("resource_bytes")
    b = min(cfg_b, int(learned)) if isinstance(learned, int) and learned > 0 else cfg_b
    return max(dl.MIN_RESOURCE_BYTES, b)


def capacity_for(ctx, ap: str, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else doc
    reserve = int(_caps_cfg(ctx).get("deny_capacity_reserve", dl.DEFAULT_RESERVE))
    foreign = int((doc.get("foreign") or {}).get(ap) or 0)
    return max(0, dl.IAM_RESOURCE_PRINCIPAL_LIMIT - reserve - foreign)


def bytes_capacity_for(ctx, ap: str, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else doc
    foreign_b = int((doc.get("foreign_bytes") or {}).get(ap) or 0)
    return max(0, resource_bytes_limit(ctx, doc) - foreign_b)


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
    if targets:
        hmap = {}
        for t in targets:
            anc = list(hierarchy.get(t) or ())
            if ap not in anc:
                anc.append(ap)
            hmap[t] = anc
        eff = dl.effective_by_project(physical, hmap)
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
    any_hierarchy = any(p in hierarchy for p in projects)
    org_ap = enforcers.org_attachment(enforcers.configured_org_id(getattr(ctx, "config", None) or {}))
    for ap in logical_aps:
        if enforcers.attachment_project(ap) is not None:
            continue
        below = [p for p in projects if ap in (hierarchy.get(p) or ())]
        if below:
            out[ap] = frozenset(below)
        elif not any_hierarchy and (ap == org_ap or "/organizations/" in ap):
            out[ap] = frozenset(projects)
        else:
            out[ap] = frozenset()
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


def allowed_hosts(ctx, doc: dict | None = None, *, hierarchy: dict | None = None) -> list:
    """Logical allowlist + ancestors of managed projects (folders / organization) as overflow hosts."""
    from . import enforcers
    doc = layout_doc(ctx) if doc is None else doc
    out = list(enforcers.allowed_attachments(ctx))
    managed = set(getattr(ctx, "all_projects", None) or ())
    hmap = hierarchy_map(doc) if hierarchy is None else hierarchy
    for proj, ancestors in hmap.items():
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

def ensure_hierarchy(ctx, projects, *, persist: bool = True) -> dict:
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
    if fresh and persist:
        def _mut(d):
            h = dict(d.get("hierarchy") or {})
            h.update(fresh)
            d["hierarchy"] = h
            return d
        _mutate(ctx, _mut)
        return hierarchy_map(layout_doc(ctx))
    out = hierarchy_map(doc)
    for proj, rec in fresh.items():
        out[proj] = list(rec["ancestors"])
    return out


def _wait_crm_op(ctx, op: dict, polls: int = 15) -> dict:
    cur = op if isinstance(op, dict) else {}
    n = 0
    while not cur.get("done") and cur.get("name") and n < polls:
        time.sleep(1)
        n += 1
        try:
            cur = ctx.rest("GET", "%s/%s" % (CRM_V3, str(cur["name"]).lstrip("/")), timeout=30) or {}
        except GcpError as err:
            if err.kind not in ("unavailable", "timeout"):
                break
    return cur


def _crm_op_ok(op: dict) -> bool:
    return isinstance(op, dict) and op.get("done") is True and not op.get("error")


def _crm_op_already_exists(op: dict) -> bool:
    if not isinstance(op, dict):
        return False
    err = op.get("error")
    if not isinstance(err, dict):
        return False
    return err.get("code") == 6 or "already" in str(err.get("message") or "").lower()


def _crm_missing_or_ambiguous_403(err: GcpError) -> bool:
    """GCP CRM v3 `/namespaced` endpoints return HTTP 403 PERMISSION_DENIED with '(or it may not exist)' instead of
    HTTP 404 when a tag key or tag value does not exist yet."""
    if err.kind == "not_found":
        return True
    return err.kind == "denied" and "or it may not exist" in (err.message or "").lower()


def _list_tag_keys(ctx, org: str) -> dict[str, dict] | None:
    out: dict[str, dict] = {}
    token = None
    try:
        for _ in range(20):
            params = {"parent": "organizations/%s" % org}
            if token:
                params["pageToken"] = token
            payload = ctx.rest("GET", "%s/tagKeys" % CRM_V3, params=params, timeout=30) or {}
            for item in payload.get("tagKeys") or []:
                if isinstance(item, dict) and item.get("shortName") and item.get("name"):
                    out[str(item["shortName"])] = item
            token = payload.get("nextPageToken")
            if not token:
                break
    except GcpError:
        return None
    return out


def _list_tag_values(ctx, key_name: str) -> dict[str, str] | None:
    out: dict[str, str] = {}
    token = None
    try:
        for _ in range(50):
            params = {"parent": key_name}
            if token:
                params["pageToken"] = token
            payload = ctx.rest("GET", "%s/tagValues" % CRM_V3, params=params, timeout=30) or {}
            for item in payload.get("tagValues") or []:
                if isinstance(item, dict) and item.get("shortName") and item.get("name"):
                    out[str(item["shortName"])] = str(item["name"])
            token = payload.get("nextPageToken")
            if not token:
                break
    except GcpError:
        return None
    return out


def _list_tag_bindings(ctx, parent: str) -> list[dict]:
    out: list[dict] = []
    token = None
    for _ in range(20):
        params = {"parent": parent}
        if token:
            params["pageToken"] = token
        payload = ctx.rest("GET", "%s/tagBindings" % CRM_V3, params=params, timeout=30) or {}
        out.extend(b for b in (payload.get("tagBindings") or []) if isinstance(b, dict))
        token = payload.get("nextPageToken")
        if not token:
            break
    return out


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
    org, short = tkey.split("/", 1)
    try:
        key = ctx.rest("GET", "%s/tagKeys/namespaced" % CRM_V3, params={"name": tkey}, timeout=30) or {}
    except GcpError as err:
        if err.kind not in ("not_found", "denied"):
            LOG.warning("tag key lookup failed kind=%s", err.kind)
            return tagged
        listed_keys = _list_tag_keys(ctx, org)
        if listed_keys is not None and short in listed_keys:
            key = listed_keys[short]
        elif listed_keys is None and not _crm_missing_or_ambiguous_403(err):
            LOG.warning("tag key lookup failed kind=%s", err.kind)
            return tagged
        else:
            try:
                op = ctx.rest("POST", "%s/tagKeys" % CRM_V3, json_body={
                    "parent": "organizations/%s" % org, "shortName": short,
                    "description": "GCP AI Usage Caps API: scopes overflow deny rules to one project"}, timeout=30)
                res_op = _wait_crm_op(ctx, op)
                if _crm_op_ok(res_op):
                    key = res_op.get("response") or {}
                    if not key.get("name"):
                        key = ctx.rest("GET", "%s/tagKeys/namespaced" % CRM_V3, params={"name": tkey}, timeout=30) or {}
                elif _crm_op_already_exists(res_op):
                    key = ctx.rest("GET", "%s/tagKeys/namespaced" % CRM_V3, params={"name": tkey}, timeout=30) or {}
                else:
                    LOG.warning("tag key create LRO failed or timed out")
                    return tagged
            except GcpError as err2:
                if err2.kind == "conflict":
                    try:
                        key = ctx.rest("GET", "%s/tagKeys/namespaced" % CRM_V3, params={"name": tkey}, timeout=30) or {}
                    except GcpError:
                        return tagged
                else:
                    LOG.warning("tag key create failed kind=%s", err2.kind)
                    return tagged
    key_name = key.get("name")
    if not key_name:
        return tagged
    # List existing tagValues once (returns HTTP 200 {} when empty; avoids CRM v3 /tagValues/namespaced returning
    # HTTP 403 PERMISSION_DENIED '(or it may not exist)' for nonexistent values).
    existing_values = _list_tag_values(ctx, key_name)
    done: dict = {}
    for proj in todo:
        try:
            vname = existing_values.get(proj) if existing_values is not None else None
            if not vname and existing_values is None:
                try:
                    val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                   params={"name": "%s/%s" % (tkey, proj)}, timeout=30) or {}
                    vname = val.get("name")
                except GcpError as err:
                    if not _crm_missing_or_ambiguous_403(err):
                        raise
            if not vname:
                try:
                    op = ctx.rest("POST", "%s/tagValues" % CRM_V3, json_body={
                        "parent": key_name, "shortName": proj,
                        "description": "GCP AI Usage Caps API overflow scope for project %s" % proj}, timeout=30)
                    res_op = _wait_crm_op(ctx, op)
                    if _crm_op_ok(res_op):
                        vname = (res_op.get("response") or {}).get("name")
                        if not vname:
                            val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                           params={"name": "%s/%s" % (tkey, proj)}, timeout=30) or {}
                            vname = val.get("name")
                    elif _crm_op_already_exists(res_op):
                        val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                       params={"name": "%s/%s" % (tkey, proj)}, timeout=30) or {}
                        vname = val.get("name")
                    else:
                        LOG.warning("tag value create LRO failed project=%s", proj)
                        continue
                except GcpError as err2:
                    if err2.kind == "conflict":
                        val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                       params={"name": "%s/%s" % (tkey, proj)}, timeout=30) or {}
                        vname = val.get("name")
                    else:
                        raise
            if not vname:
                continue
            if existing_values is not None:
                existing_values[proj] = vname
            pinfo = ctx.rest("GET", "%s/projects/%s" % (CRM_V3, proj), timeout=30) or {}
            pnum = str(pinfo.get("name") or "").split("/")[-1]
            if not pnum:
                continue
            parent = "//cloudresourcemanager.googleapis.com/projects/%s" % pnum
            binds = _list_tag_bindings(ctx, parent)
            already = any(b.get("tagValue") == vname for b in binds)
            if not already:
                bound = False
                try:
                    op = ctx.rest("POST", "%s/tagBindings" % CRM_V3, json_body={"parent": parent, "tagValue": vname},
                                  timeout=30)
                    res_op = _wait_crm_op(ctx, op)
                    bound = _crm_op_ok(res_op) or _crm_op_already_exists(res_op)
                except GcpError as bind_err:
                    if bind_err.kind == "conflict":
                        bound = True
                    else:
                        raise
                if not bound:
                    LOG.warning("tag binding LRO did not succeed project=%s", proj)
                    continue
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


def _policy_principal_count(policy: dict | None) -> int:
    ps = set()
    for rule in (policy or {}).get("rules") or ():
        deny = rule.get("denyRule") if isinstance(rule, dict) else None
        if not isinstance(deny, dict):
            continue
        for key in ("deniedPrincipals", "exceptionPrincipals"):
            vals = deny.get(key)
            if isinstance(vals, list):
                ps.update(v for v in vals if isinstance(v, str))
    return len(ps)


def _policy_byte_size(policy: dict | None) -> int:
    if not isinstance(policy, dict):
        return 0
    subset = {k: v for k, v in policy.items() if k in ("displayName", "rules", "annotations")}
    return dl.json_size(subset) if subset else 0


def _measure_foreign_principals(ctx, ap: str, base_pid: str,
                                cached_meta: dict | None = None) -> tuple[int | None, int | None, dict]:
    """Counts exact principals AND serialized bytes held by non-managed deny policies on `ap` via IAM v2 list+get.

    Returns (count, bytes, meta) where meta maps {policy_id: {etag, count, bytes}} so unchanged foreign policies do not
    need repeated GETs on later checks. Returns (None, None, cached_meta) when listing or reading fails."""
    from . import enforcers
    prev = dict(cached_meta or {}) if isinstance(cached_meta, dict) else {}
    try:
        coll_url = enforcers._collection_url(ap)  # pylint: disable=protected-access
    except ValueError:
        return None, None, prev
    listed: list[dict] = []
    token = None
    try:
        for _ in range(20):
            params = {"pageToken": token} if token else None
            payload = ctx.rest("GET", coll_url, params=params, timeout=enforcers.REQUEST_TIMEOUT) or {}
            listed.extend(p for p in (payload.get("policies") or []) if isinstance(p, dict))
            token = payload.get("nextPageToken")
            if not token:
                break
    except GcpError:
        return None, None, prev
    total = 0
    total_bytes = 0
    meta: dict = {}
    for item in listed:
        pid = str(item.get("name") or "").rsplit("/", 1)[-1]
        if not pid or _is_our_shard(pid, base_pid) or not _FOREIGN_PID_RE.fullmatch(pid):
            continue
        etag = item.get("etag") if isinstance(item.get("etag"), str) else None
        if isinstance(item.get("rules"), list):
            cnt = _policy_principal_count(item)
            bsize = _policy_byte_size(item)
            meta[pid] = {"etag": etag, "count": cnt, "bytes": bsize}
            total += cnt
            total_bytes += bsize
            continue
        cached = prev.get(pid) if isinstance(prev.get(pid), dict) else None
        if (etag and cached and cached.get("etag") == etag
                and isinstance(cached.get("count"), int) and isinstance(cached.get("bytes"), int)):
            meta[pid] = {"etag": etag, "count": cached["count"], "bytes": cached["bytes"]}
            total += cached["count"]
            total_bytes += cached["bytes"]
            continue
        try:
            pol = ctx.rest("GET", "%s/%s" % (coll_url, urllib.parse.quote(pid, safe="")),
                           timeout=enforcers.REQUEST_TIMEOUT) or {}
        except GcpError as err:
            if err.kind == "not_found":
                continue
            return None, None, prev
        cnt = _policy_principal_count(pol)
        bsize = _policy_byte_size(pol)
        pol_etag = pol.get("etag") if isinstance(pol.get("etag"), str) else etag
        meta[pid] = {"etag": pol_etag, "count": cnt, "bytes": bsize}
        total += cnt
        total_bytes += bsize
    return total, total_bytes, meta


# ---------------------------------------------------------------------------
# Decision and apply
# ---------------------------------------------------------------------------

def _legacy_bytes(desired: dict) -> int:
    return 400 + sum((len(p) + 4) * max(1, len(svcs)) for p, svcs in desired.items())


def _estimated_logical_bytes(m: dict) -> int:
    by_svcs: dict = {}
    for p, svcs in m.items():
        by_svcs.setdefault(frozenset(svcs), set()).add(p)
    return sum(dl.estimate_rule_bytes(svcs, None, ps, "") for svcs, ps in by_svcs.items())


def _rules_estimated_bytes(rules: dict | None, tkey: str) -> int:
    if not rules:
        return 0
    return sum(dl.estimate_rule_bytes(k[0], k[1], ps, tkey) for k, ps in rules.items() if ps)


def needs_layout(ctx, state, per_attachment: dict | None, desired: dict) -> bool:
    doc = layout_doc(ctx)
    if ledger_active(ctx, doc):
        return True
    from . import enforcers
    limit = shard_limit(ctx)
    budget = shard_bytes(ctx)
    for st in state.attachments:
        m = enforcers._desired_for(st.attachment, desired, per_attachment)  # pylint: disable=protected-access
        if (len(m) > limit
                or len(m) > capacity_for(ctx, st.attachment, doc)
                or _legacy_bytes(m) > budget
                or _estimated_logical_bytes(m) > bytes_capacity_for(ctx, st.attachment, doc)):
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


def _principals_of(rules: dict | None) -> set:
    return set().union(*rules.values()) if rules else set()


def _refresh_cached_foreign(ctx, doc: dict, base: str, target_aps) -> dict:
    """Re-measures any host with cached foreign > 0 so deleted customer policies reclaim count & byte capacity."""
    prev_foreign = dict(doc.get("foreign") or {})
    prev_bytes = dict(doc.get("foreign_bytes") or {})
    prev_meta = dict(doc.get("foreign_meta") or {})
    check_aps = sorted(ap for ap in target_aps
                       if int(prev_foreign.get(ap) or 0) > 0 or int(prev_bytes.get(ap) or 0) > 0)
    if not check_aps:
        return doc
    updated_foreign: dict = {}
    updated_bytes: dict = {}
    updated_meta: dict = {}
    for ap in check_aps:
        measured, measured_bytes, meta = _measure_foreign_principals(ctx, ap, base, prev_meta.get(ap))
        if measured is not None:
            updated_foreign[ap] = measured
            updated_bytes[ap] = int(measured_bytes or 0)
            updated_meta[ap] = meta
    if not updated_foreign:
        return doc

    def _mut(d):
        fr = dict(d.get("foreign") or {})
        fb = dict(d.get("foreign_bytes") or {})
        fm = dict(d.get("foreign_meta") or {})
        for ap, cnt in updated_foreign.items():
            if cnt > 0:
                fr[ap] = cnt
            else:
                fr.pop(ap, None)
            b = updated_bytes.get(ap, 0)
            if b > 0:
                fb[ap] = b
            else:
                fb.pop(ap, None)
            if updated_meta.get(ap):
                fm[ap] = updated_meta[ap]
            else:
                fm.pop(ap, None)
        d["foreign"] = fr
        d["foreign_bytes"] = fb
        d["foreign_meta"] = fm
        return d
    _mutate(ctx, _mut)
    return layout_doc(ctx)


def record_legacy_escalation(ctx, triggers: list[dict], base: str, *, desired_by_ap: dict | None = None) -> None:
    """Persists learned shard/byte/foreign state when the legacy single-policy write path hits policy_too_large or
    resource_principal_limit, so the immediate handoff to `apply_layout` shards/overflows on Attempt 1."""
    doc = layout_doc(ctx)
    cur_res_bytes = resource_bytes_limit(ctx, doc)
    prev_fbytes_map = doc.get("foreign_bytes") or {}
    prev_meta_map = doc.get("foreign_meta") or {}
    learned_shard = 0
    learned_res_bytes = 0
    learned_foreign: dict = {}
    learned_foreign_bytes: dict = {}
    learned_foreign_meta: dict = {}

    for r in triggers:
        kind = r.get("needs_layout")
        ap = r.get("attachment") or ""
        n = int(r.get("attempted_principals") or 0)
        if kind == "policy_too_large":
            shrunk = max(dl.MIN_SHARD_PRINCIPALS, int(max(1, n) * 0.7))
            learned_shard = shrunk if not learned_shard else min(learned_shard, shrunk)
        elif kind == "resource_limit" and ap:
            exact_cnt, exact_bytes, meta = _measure_foreign_principals(ctx, ap, base, prev_meta_map.get(ap))
            if exact_cnt is not None:
                learned_foreign[ap] = exact_cnt
                learned_foreign_bytes[ap] = int(exact_bytes or 0)
                learned_foreign_meta[ap] = meta
            after = int(r.get("over_limit") or 0)
            max_limit = int(r.get("max_limit") or dl.IAM_RESOURCE_PRINCIPAL_LIMIT)
            byte_limit_hit = (after <= max_limit) or (exact_cnt is not None and n + exact_cnt <= max_limit)
            if byte_limit_hit:
                m = (desired_by_ap or {}).get(ap) or {}
                ours_b = _estimated_logical_bytes(m) if m else n * 100
                avg_b = int(sum(len(p) + 4 for p in m) / len(m)) if m else 100
                total_b = max(ours_b + int(exact_bytes or 0), after * max(50, avg_b))
                prev_fb = int(prev_fbytes_map.get(ap) or 0)
                # Avoid shrinking global resource_bytes when newly discovered foreign policy bytes alone explain 429.
                if not (exact_bytes is not None and exact_bytes > prev_fb and total_b > cur_res_bytes):
                    shrunk_b = max(dl.MIN_RESOURCE_BYTES, min(cur_res_bytes - 10000, int(total_b * 0.85)))
                    learned_res_bytes = shrunk_b if not learned_res_bytes else min(learned_res_bytes, shrunk_b)
            elif exact_cnt is None:
                learned_foreign[ap] = max(0, after - n)

    def _mut(d):
        if learned_shard or learned_res_bytes:
            ln = dict(d.get("learned") or {})
            if learned_shard:
                cur = int(ln.get("shard_principals") or _caps_cfg(ctx).get("deny_shard_principals")
                          or dl.DEFAULT_SHARD_PRINCIPALS)
                ln["shard_principals"] = max(dl.MIN_SHARD_PRINCIPALS, min(cur, learned_shard))
            if learned_res_bytes:
                cur_b = int(ln.get("resource_bytes") or cur_res_bytes)
                ln["resource_bytes"] = max(dl.MIN_RESOURCE_BYTES, min(cur_b, learned_res_bytes))
            d["learned"] = ln
        if learned_foreign or learned_foreign_bytes:
            fr = dict(d.get("foreign") or {})
            fb = dict(d.get("foreign_bytes") or {})
            fm = dict(d.get("foreign_meta") or {})
            for ap in set(learned_foreign) | set(learned_foreign_bytes):
                if ap in learned_foreign:
                    cnt = int(learned_foreign[ap] or 0)
                    if cnt > 0:
                        fr[ap] = cnt
                    else:
                        fr.pop(ap, None)
                if ap in learned_foreign_bytes:
                    b = int(learned_foreign_bytes[ap] or 0)
                    if b > 0:
                        fb[ap] = b
                    else:
                        fb.pop(ap, None)
                if learned_foreign_meta.get(ap):
                    fm[ap] = learned_foreign_meta[ap]
                elif ap in learned_foreign_meta:
                    fm.pop(ap, None)
            d["foreign"] = fr
            d["foreign_bytes"] = fb
            d["foreign_meta"] = fm
        d["active"] = True
        return d
    _mutate(ctx, _mut)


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
    if not dry_run and _attempt == 1:
        doc = _refresh_cached_foreign(ctx, doc, base, set(logical) | set(physical))
    capacity = {ap: capacity_for(ctx, ap, doc) for ap in logical}
    bytes_capacity = {ap: bytes_capacity_for(ctx, ap, doc) for ap in logical}
    over = [ap for ap, m in logical.items()
            if len(m) > capacity[ap] or _estimated_logical_bytes(m) > bytes_capacity[ap]]
    hierarchy = hierarchy_map(doc)
    managed = [p for p in dict.fromkeys(getattr(ctx, "all_projects", None) or ()) if config.valid_project(p)]
    doc_hosts = set(doc.get("hosts") or ())
    has_overflow_now = (
        any(cond is not None for h in physical.values() for _, _, cond in h.entries())
        or any(hap in doc_hosts and bool(h.entries()) for hap, h in physical.items())
    )
    scope_aps = [ap for ap in logical if enforcers.attachment_project(ap) is None]
    tagged: set = set()
    if (over or has_overflow_now) and (overflow_enabled(ctx) or (scope_aps and _overflow_flag(ctx))):
        hierarchy = ensure_hierarchy(ctx, managed, persist=not dry_run)
        doc = layout_doc(ctx)
        if overflow_enabled(ctx):
            anc_set = {anc for proj in managed for anc in (hierarchy.get(proj) or ())}
            if not dry_run and _attempt == 1 and anc_set:
                doc = _refresh_cached_foreign(ctx, doc, base, anc_set)
            for anc in anc_set:
                capacity.setdefault(anc, capacity_for(ctx, anc, doc))
                bytes_capacity.setdefault(anc, bytes_capacity_for(ctx, anc, doc))
            allowed = set(allowed_hosts(ctx, doc, hierarchy=hierarchy))
            for anc in list(capacity):
                if anc not in physical and anc in allowed:
                    physical[anc] = read_host(ctx, client, anc, base, ledger_shard_ids(doc, anc))
            unreadable = [a for a, h in physical.items() if h.error or h.foreign]
            for a in unreadable:
                capacity[a] = 0
                bytes_capacity[a] = 0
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
    scope_projects: set = set()
    for ap in scope_aps:
        scope_projects |= set(targets.get(ap) or ())
    project_hosts: set = set()
    if _overflow_flag(ctx):
        for hap, h in physical.items():
            pid = enforcers.attachment_project(hap)
            if pid and pid in scope_projects and h.entries():
                project_hosts.add(pid)
        for pid in project_hosts:
            pap = enforcers.project_attachment(pid)
            if pap:
                capacity.setdefault(pap, capacity_for(ctx, pap, doc))
                bytes_capacity.setdefault(pap, bytes_capacity_for(ctx, pap, doc))

    def _plan():
        return dl.plan_layout(dl.PlanInput(logical=logical, targets=targets, hierarchy=hierarchy_for_plan,
                                           current=physical, capacity=capacity, bytes_capacity=bytes_capacity,
                                           tag_key=tkey, tagged=frozenset(tagged), managed=frozenset(managed),
                                           project_hosts=frozenset(project_hosts),
                                           require_tagged=not dry_run))
    plan = _plan()
    if _overflow_flag(ctx):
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
                bytes_capacity[pap] = (0 if (h.error or h.foreign)
                                       else bytes_capacity.get(pap, bytes_capacity_for(ctx, pap, doc)))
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
    allowed_all = set(allowed_hosts(ctx, layout_doc(ctx), hierarchy=hierarchy))
    for o in ops:
        if o["attachment"] not in allowed_all:
            violations.append("Attachment point '%s' is outside configured allowlist." % o["attachment"])
        if not config.DENY_POLICY_ID_RE.fullmatch(o["policy_id"]):
            violations.append("Invalid shard id '%s'." % o["policy_id"])
        n = len(_principals_of(o["want"]))
        if n > dl.IAM_RESOURCE_PRINCIPAL_LIMIT:
            violations.append("Shard '%s' exceeds the IAM principal limit." % o["policy_id"])
    for hap, rules in plan.hosts.items():
        n = len(_principals_of(rules))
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
               "hosts": {h: len(_principals_of(r)) for h, r in plan.hosts.items()}}
    if violations:
        return {"items": [], "applied": False, "violations": violations, "missing": [], "layout": summary}
    if dry_run:
        return {"items": [_item(o, "skipped") for o in ops], "applied": False, "violations": [], "missing": [],
                "layout": summary}

    # ledger first: every shard / host that is about to hold a rule
    adds = [o for o in ops if o["op"] in ("create", "update")]
    scope_points = set(enforcers.attachment_points(ctx))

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

    cur_res_bytes = resource_bytes_limit(ctx, doc)
    (results, learned_shard, learned_res_bytes, learned_foreign, learned_foreign_bytes,
     learned_foreign_meta, missing) = _execute_ops(
        ctx, client, ops, tkey, base=base, physical=physical, limit=limit, budget=budget,
        resource_bytes=cur_res_bytes, cached_foreign_meta=dict(doc.get("foreign_meta") or {}),
        prev_foreign_bytes=dict(doc.get("foreign_bytes") or {}),
    )
    has_failed = any(r.get("status") == "failed" for r in results)
    prev_foreign_map = doc.get("foreign") or {}
    prev_fbytes_map = doc.get("foreign_bytes") or {}
    foreign_changed = (
        any(int(learned_foreign.get(ap) or 0) != int(prev_foreign_map.get(ap) or 0) for ap in learned_foreign)
        or any(int(learned_foreign_bytes.get(ap) or 0) != int(prev_fbytes_map.get(ap) or 0)
               for ap in learned_foreign_bytes)
    )
    res_bytes_changed = bool(learned_res_bytes and learned_res_bytes < cur_res_bytes)
    needs_retry = bool(learned_shard or res_bytes_changed or foreign_changed or (missing and has_failed))
    if needs_retry and _attempt < MAX_APPLY_ATTEMPTS:
        _post_ledger(ctx, ops, results, base, physical=physical, plan_hosts=plan.hosts)
        _record_lifts(ctx, ops, results)

        def _learn(d):
            if learned_shard or learned_res_bytes:
                ln = dict(d.get("learned") or {})
                if learned_shard:
                    cur = int(ln.get("shard_principals") or dl.DEFAULT_SHARD_PRINCIPALS)
                    ln["shard_principals"] = max(dl.MIN_SHARD_PRINCIPALS, min(cur, learned_shard))
                if learned_res_bytes:
                    cur_b = int(ln.get("resource_bytes") or cur_res_bytes)
                    ln["resource_bytes"] = max(dl.MIN_RESOURCE_BYTES, min(cur_b, learned_res_bytes))
                d["learned"] = ln
            if learned_foreign or learned_foreign_bytes:
                fr = dict(d.get("foreign") or {})
                fb = dict(d.get("foreign_bytes") or {})
                fm = dict(d.get("foreign_meta") or {})
                for ap in set(learned_foreign) | set(learned_foreign_bytes):
                    if ap in learned_foreign:
                        cnt = int(learned_foreign[ap] or 0)
                        if cnt > 0:
                            fr[ap] = cnt
                        else:
                            fr.pop(ap, None)
                    if ap in learned_foreign_bytes:
                        b = int(learned_foreign_bytes[ap] or 0)
                        if b > 0:
                            fb[ap] = b
                        else:
                            fb.pop(ap, None)
                    if learned_foreign_meta.get(ap):
                        fm[ap] = learned_foreign_meta[ap]
                    elif ap in learned_foreign_meta:
                        fm.pop(ap, None)
                d["foreign"] = fr
                d["foreign_bytes"] = fb
                d["foreign_meta"] = fm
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
        retry_keys = {(it.get("attachment"), it.get("policy_id")) for it in (retry.get("items") or [])
                      if isinstance(it, dict)}
        kept_ok = [r for r in results
                   if r.get("status") in ("applied", "pending", "skipped")
                   and (r.get("attachment"), r.get("policy_id")) not in retry_keys]
        superseded = [r for r in results if r.get("status") == "failed"]
        retry["items"] = kept_ok + (retry.get("items") or [])
        retry["applied"] = bool(retry.get("applied")) or any(r.get("status") in ("applied", "pending")
                                                             for r in kept_ok)
        if superseded or retry.get("retried_items"):
            retry["retried_items"] = superseded + list(retry.get("retried_items") or [])
        return retry
    _post_ledger(ctx, ops, results, base, physical=physical, plan_hosts=plan.hosts)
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
        want_p = _principals_of(o["want"])
        have_p = _principals_of(o["have"])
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
    want_p = _principals_of(o["want"])
    have_p = _principals_of(o["have"])
    return {"attachment": o["attachment"], "policy_id": o["policy_id"], "op": o["op"], "status": status,
            "error": error, "add": sorted(want_p - have_p), "remove": sorted(have_p - want_p), "count": len(want_p)}


def _is_shrink_op(o: dict) -> bool:
    return o["op"] == "delete" or len(_principals_of(o["want"])) < len(_principals_of(o["have"]))


def _phases(ops: list, *, tag_key: str = "", limit: int = dl.DEFAULT_SHARD_PRINCIPALS,
            budget: int = dl.DEFAULT_SHARD_BYTES) -> tuple[list, list]:
    """Make-before-break split into (phase1, phase2):
    - phase1 runs every op that does NOT lose a moved person (writing its final `want` once — zero duplicate writes
      in phase2), plus temporary unions for shards that BOTH gain and lose moved people when the union fits within
      (limit, budget).
    - phase2 runs ops that remove moved people (only after phase1 succeeds in placing them on their destinations)."""
    gained = set()
    lost = set()
    for o in ops:
        want_p = _principals_of(o["want"])
        have_p = _principals_of(o["have"])
        gained |= want_p - have_p
        lost |= have_p - want_p
    moved = gained & lost
    if not moved:
        return [], list(ops)
    hosts_with_shrink = {o["attachment"] for o in ops if _is_shrink_op(o)}
    phase1: list = []
    phase2: list = []
    for o in ops:
        want_p = _principals_of(o["want"])
        have_p = _principals_of(o["have"])
        loses_moved = (have_p - want_p) & moved
        gains_moved = (want_p - have_p) & moved
        if not loses_moved:
            phase1.append(dict(o, phase=1, final_in_phase1=True, phase1_union=False,
                               has_host_shrink=(o["attachment"] in hosts_with_shrink)))
        else:
            if gains_moved:
                keep = {}
                for k, v in o["have"].items():
                    kept = set(v) & moved
                    if kept:
                        keep[k] = kept
                union = {k: set(v) for k, v in o["want"].items()}
                for k, v in keep.items():
                    union.setdefault(k, set()).update(v)
                union_p = _principals_of(union)
                est_bytes = sum(dl.estimate_rule_bytes(k[0], k[1], ps, tag_key) for k, ps in union.items())
                if union != o["have"] and len(union_p) <= limit and est_bytes <= budget:
                    phase1.append(dict(o, want=union, op=("update" if o["op"] in ("update", "delete") else "create"),
                                       phase=1, final_in_phase1=False, phase1_union=True, has_host_shrink=True))
            phase2.append(dict(o, phase=2, final_in_phase1=False, phase1_union=False, has_host_shrink=False))
    return phase1, phase2


def _run_phase(ctx, client, phase_ops: list, tkey: str, display: str, etags: dict, live_counts: dict,
               live_bytes: dict, lock: threading.Lock) -> list[tuple[dict, bool, object]]:
    """Runs different hosts in parallel; on any single host, deletes/shrinks finish BEFORE grows/creates so a host at
    2,500 principals or ~300 KiB never hits a spurious same-host QUOTA_EXCEEDED."""
    if not phase_ops:
        return []
    by_host: dict[str, list[dict]] = {}
    for o in phase_ops:
        by_host.setdefault(o["attachment"], []).append(o)

    def _run_host(host_ops: list[dict]) -> list[tuple[dict, bool, object]]:
        shrinks = [o for o in host_ops if _is_shrink_op(o)]
        grows = [o for o in host_ops if not _is_shrink_op(o)]
        out: list[tuple[dict, bool, object]] = []
        for wave in (shrinks, grows):
            if not wave:
                continue
            if len(wave) == 1:
                o = wave[0]
                try:
                    val = _write_one(ctx, client, o, tkey, display, etags, live_counts, live_bytes, lock)
                    out.append((o, True, val))
                except Exception as err:  # pylint: disable=broad-except
                    out.append((o, False, err))
            else:
                tasks = {i: (lambda o=o: _write_one(ctx, client, o, tkey, display, etags, live_counts, live_bytes, lock))
                         for i, o in enumerate(wave)}
                res = ctx.run(tasks)
                for i, o in enumerate(wave):
                    ok, val = res.get(i, (False, None))
                    out.append((o, ok, val))
        return out

    if len(by_host) == 1:
        return _run_host(next(iter(by_host.values())))
    host_tasks = {hap: (lambda hops=hops: _run_host(hops)) for hap, hops in sorted(by_host.items())}
    host_res = ctx.run(host_tasks)
    combined: list[tuple[dict, bool, object]] = []
    for hap in sorted(by_host):
        ok, val = host_res.get(hap, (False, None))
        if ok and isinstance(val, list):
            combined.extend(val)
        else:
            for o in by_host[hap]:
                combined.append((o, False, val))
    return combined


def _execute_ops(ctx, client, ops: list, tkey: str, *, base: str = "", physical: dict | None = None,
                 limit: int = dl.DEFAULT_SHARD_PRINCIPALS, budget: int = dl.DEFAULT_SHARD_BYTES,
                 resource_bytes: int = dl.IAM_RESOURCE_BYTES_LIMIT, cached_foreign_meta: dict | None = None,
                 prev_foreign_bytes: dict | None = None):
    from . import enforcers
    results = []
    learned_shard = 0
    learned_res_bytes = 0
    learned_foreign: dict = {}
    learned_foreign_bytes: dict = {}
    learned_foreign_meta: dict = {}
    missing: set = set()
    display = enforcers.DISPLAY_NAME
    base = base or enforcers.policy_id(ctx.config)
    cached_foreign_meta = dict(cached_foreign_meta or {})
    prev_foreign_bytes = dict(prev_foreign_bytes or {})
    phase1, phase2 = _phases(ops, tag_key=tkey, limit=limit, budget=budget)
    etags: dict = {}
    live_counts: dict = {}
    live_bytes: dict = {}
    for hap, host in (physical or {}).items():
        for pid, sh in host.shards.items():
            if sh.exists:
                live_counts[(hap, pid)] = len(sh.principals())
                live_bytes[(hap, pid)] = _rules_estimated_bytes(sh.rules, tkey)
    lock = threading.Lock()
    measured_cache: dict[str, tuple[int | None, int | None, dict]] = {}

    def _record_resource_limit(ap: str, after: int, max_limit: int, ours_at_fail: int,
                               ours_bytes_at_fail: int, avg_entry_bytes: int):
        nonlocal learned_res_bytes
        if ap not in measured_cache:
            measured_cache[ap] = _measure_foreign_principals(ctx, ap, base, cached_foreign_meta.get(ap))
        exact_cnt, exact_bytes, meta = measured_cache[ap]
        if exact_cnt is not None:
            learned_foreign[ap] = exact_cnt
            learned_foreign_bytes[ap] = int(exact_bytes or 0)
            learned_foreign_meta[ap] = meta
        # GCP IAM Deny v2 returns the exact same HTTP 429 QUOTA_EXCEEDED error both for >2,500 principals AND for
        # exceeding the undocumented ~300 KiB total serialized byte cap per resource (where after <= max_limit).
        byte_limit_hit = (after <= max_limit) or (exact_cnt is not None and ours_at_fail + exact_cnt <= max_limit)
        if byte_limit_hit:
            est_from_after = int(after) * max(50, int(avg_entry_bytes))
            total_bytes_at_fail = max(int(ours_bytes_at_fail) + int(exact_bytes or 0), est_from_after)
            prev_fb = int(prev_foreign_bytes.get(ap) or 0)
            # Do not erode clean hosts' global resource_bytes if newly discovered foreign policy bytes explain the 429.
            if not (exact_bytes is not None and exact_bytes > prev_fb and total_bytes_at_fail > int(resource_bytes)):
                shrunk = max(dl.MIN_RESOURCE_BYTES, min(int(resource_bytes) - 10000, int(total_bytes_at_fail * 0.85)))
                learned_res_bytes = shrunk if not learned_res_bytes else min(learned_res_bytes, shrunk)
        elif exact_cnt is None:
            learned_foreign[ap] = max(0, int(after) - int(ours_at_fail))

    deferred_to_phase2: list = []
    abort_phase2 = False

    if phase1:
        for o, ok, val in _run_phase(ctx, client, phase1, tkey, display, etags, live_counts, live_bytes, lock):
            if not ok or not isinstance(val, dict):
                results.append(_item(o, "failed", enforcers._error_kind(val)))  # pylint: disable=protected-access
                abort_phase2 = True
                continue
            missing |= set(val.get("missing") or ())
            if val.get("phase1_limit"):
                if o.get("final_in_phase1"):
                    deferred_to_phase2.append(dict(o, phase=2, final_in_phase1=False, has_host_shrink=False))
                continue
            if val.get("too_large"):
                if o.get("phase1_union"):
                    continue   # temporary union was too large: never shrink learned_shard; phase2 writes final want
                n = len(_principals_of(o["want"]))
                shrunk = max(dl.MIN_SHARD_PRINCIPALS, int(n * 0.7))
                learned_shard = shrunk if not learned_shard else min(learned_shard, shrunk)
                results.append(_item(o, "failed", val.get("error")))
                abort_phase2 = True
                continue
            if val.get("over_limit") is not None:
                _record_resource_limit(
                    o["attachment"], val["over_limit"], val.get("max_limit") or dl.IAM_RESOURCE_PRINCIPAL_LIMIT,
                    val.get("ours_now") or 0, val.get("ours_bytes_now") or 0, val.get("avg_entry_bytes") or 100,
                )
                results.append(_item(o, "failed", val.get("error")))
                abort_phase2 = True
                continue
            if val["status"] == "failed":
                results.append(_item(o, "failed", val.get("error")))
                abort_phase2 = True
                continue
            if o.get("final_in_phase1"):
                eff = dict(o, op=val.get("op", o["op"]), want=val.get("want", o["want"]))
                results.append(_item(eff, val["status"], val.get("error")))

    phase2_all = phase2 + deferred_to_phase2
    if phase2_all and not abort_phase2:
        for o, ok, val in _run_phase(ctx, client, phase2_all, tkey, display, etags, live_counts, live_bytes, lock):
            if not ok or not isinstance(val, dict):
                results.append(_item(o, "failed", enforcers._error_kind(val)))  # pylint: disable=protected-access
                continue
            missing |= set(val.get("missing") or ())
            if val.get("too_large"):
                n = len(_principals_of(val.get("want", o["want"])))
                shrunk = max(dl.MIN_SHARD_PRINCIPALS, int(n * 0.7))
                learned_shard = shrunk if not learned_shard else min(learned_shard, shrunk)
            if val.get("over_limit") is not None:
                _record_resource_limit(
                    o["attachment"], val["over_limit"], val.get("max_limit") or dl.IAM_RESOURCE_PRINCIPAL_LIMIT,
                    val.get("ours_now") or 0, val.get("ours_bytes_now") or 0, val.get("avg_entry_bytes") or 100,
                )
            eff = dict(o, op=val.get("op", o["op"]), want=val.get("want", o["want"]))
            results.append(_item(eff, val["status"], val.get("error")))

    return (results, learned_shard, learned_res_bytes, learned_foreign, learned_foreign_bytes,
            learned_foreign_meta, missing)


def _strip_principal(want: dict, principal: str) -> dict:
    out = {}
    for k, ps in want.items():
        rem = set(ps) - {principal}
        if rem:
            out[k] = rem
    return out


def _write_one(ctx, client, o: dict, tkey: str, display: str, etags: dict,
               live_counts: dict | None = None, live_bytes: dict | None = None,
               lock: threading.Lock | None = None) -> dict:
    from . import enforcers
    ap, pid = o["attachment"], o["policy_id"]
    cur_op = o["op"]
    cur_want = {k: set(v) for k, v in (o.get("want") or {}).items()}
    with lock if lock is not None else _NULL_LOCK:
        etag = etags.get((ap, pid), o.get("etag"))
    local_missing: list[str] = []
    attempt = 0
    while True:
        attempt += 1
        if cur_op in ("update", "delete") and not etag:
            try:
                cur_live = client.get(ap, pid, fresh=True)
            except GcpError:
                cur_live = None
            else:
                if isinstance(cur_live, dict) and cur_live.get("etag"):
                    etag = cur_live["etag"]
                elif cur_live is None:
                    if cur_op == "delete":
                        with lock if lock is not None else _NULL_LOCK:
                            if live_counts is not None:
                                live_counts.pop((ap, pid), None)
                            if live_bytes is not None:
                                live_bytes.pop((ap, pid), None)
                        return {"status": "applied", "op": cur_op, "want": cur_want, "missing": local_missing}
                    cur_op = "create"
        status_code = None
        rpc_code = None
        try:
            if cur_op == "delete":
                res = client.delete(ap, pid, etag=etag)
            else:
                pol = dl.build_shard_policy(cur_want, tag_key=tkey, display=display, etag=etag,
                                            permissions=enforcers.SERVICE_PERMISSIONS,
                                            service_order=enforcers.SERVICE_ORDER)
                res = client.create(ap, pid, pol) if (cur_op == "create" and not etag) else client.update(ap, pid, pol)
            if res.get("error") is None:
                resp = res.get("response") or {}
                new_etag = resp.get("etag")
                with lock if lock is not None else _NULL_LOCK:
                    if new_etag:
                        etags[(ap, pid)] = new_etag
                    elif cur_op == "delete":
                        etags.pop((ap, pid), None)
                    if cur_op == "delete":
                        if live_counts is not None:
                            live_counts.pop((ap, pid), None)
                        if live_bytes is not None:
                            live_bytes.pop((ap, pid), None)
                    else:
                        if live_counts is not None:
                            live_counts[(ap, pid)] = len(_principals_of(cur_want))
                        if live_bytes is not None:
                            live_bytes[(ap, pid)] = _rules_estimated_bytes(cur_want, tkey)
                return {"status": "applied" if res.get("done") else "pending", "etag": new_etag,
                        "op": cur_op, "want": cur_want, "missing": local_missing}
            rpc_code = res["error"].get("code")
            kind, message = enforcers._op_error_kind(res["error"]), res["error"].get("message") or ""  # pylint: disable=protected-access
        except GcpError as err:
            status_code = err.status
            kind, message = err.kind, err.message or ""
        m = _LIMIT_RE.search(message)
        if m:
            max_p = int(m.group(1).replace(",", ""))
            after = int(m.group(2).replace(",", ""))
            if o.get("phase") == 1 and (o.get("has_host_shrink") or o.get("phase1_union")):
                return {"status": "failed", "error": "resource_principal_limit_transient", "phase1_limit": True,
                        "missing": local_missing}
            with lock if lock is not None else _NULL_LOCK:
                other_ours = sum(cnt for (h, p_id), cnt in (live_counts or {}).items() if h == ap and p_id != pid)
                other_bytes = sum(b for (h, p_id), b in (live_bytes or {}).items() if h == ap and p_id != pid)
            cur_ps = _principals_of(cur_want)
            cur_b = _rules_estimated_bytes(cur_want, tkey)
            ours_now = other_ours + len(cur_ps)
            ours_bytes_now = other_bytes + cur_b
            avg_b = int(sum(len(p) + 4 for p in cur_ps) / len(cur_ps)) if cur_ps else 100
            return {"status": "failed", "error": "resource_principal_limit", "over_limit": after,
                    "max_limit": max_p, "ours_now": ours_now, "ours_bytes_now": ours_bytes_now,
                    "avg_entry_bytes": avg_b, "missing": local_missing}
        if "size of the policy is too large" in message.lower():
            return {"status": "failed", "error": "policy_too_large", "too_large": True, "missing": local_missing}
        mm = enforcers.MISSING_PRINCIPAL_RE.search(message)
        if mm and cur_op in ("create", "update"):
            gone = mm.group(1)
            if gone in _principals_of(cur_want) and len(local_missing) < enforcers.MAX_MISSING_PRINCIPALS:
                local_missing.append(gone)
                cur_want = _strip_principal(cur_want, gone)
                attempt -= 1  # missing-principal stripping has its own MAX_MISSING_PRINCIPALS budget
                if not cur_want:
                    if cur_op == "create":
                        return {"status": "skipped", "op": "none", "want": {}, "missing": local_missing}
                    cur_op = "delete"
                continue
            return {"status": "failed", "error": "principal_not_found",
                    "missing": local_missing + ([gone] if gone not in local_missing else [])}
        msg_l = message.lower()
        rate_limited = (
            status_code == 429
            or rpc_code == 8
            or (kind == "unavailable" and ("429" in msg_l or "quota" in msg_l or "rate" in msg_l
                                           or "resource_exhausted" in msg_l or "too many" in msg_l))
        )
        max_attempts = RATE_LIMIT_ATTEMPTS if rate_limited else enforcers.WRITE_ATTEMPTS
        if attempt >= max_attempts or kind not in (enforcers.RETRY_KINDS | enforcers.TRANSIENT_KINDS
                                                   | {"not_found"}):
            return {"status": "failed", "error": kind, "missing": local_missing}
        if rate_limited:
            client.sleep(min(60, 6 * attempt))   # IAM policy writes: 10 / minute per caller project by default
        else:
            client.sleep(enforcers.WRITE_BACKOFF_SECONDS[min(attempt - 1, len(enforcers.WRITE_BACKOFF_SECONDS) - 1)])
        try:
            cur = client.get(ap, pid, fresh=True)
        except GcpError:
            # Transient read failure (429/503/timeout): never treat as 404 Not Found; retry with current op/etag.
            continue
        etag = cur.get("etag") if isinstance(cur, dict) else None
        if cur_op == "create" and etag:
            cur_op = "update"
        if cur_op in ("update", "delete") and cur is None:
            if cur_op == "delete":
                with lock if lock is not None else _NULL_LOCK:
                    if live_counts is not None:
                        live_counts.pop((ap, pid), None)
                    if live_bytes is not None:
                        live_bytes.pop((ap, pid), None)
                return {"status": "applied", "op": cur_op, "want": cur_want, "missing": local_missing}
            cur_op = "create"


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


_NULL_LOCK = _NullLock()


def _post_ledger(ctx, ops: list, results: list, base: str, *, physical: dict | None = None,
                 plan_hosts: dict | None = None) -> None:
    from . import enforcers
    gone = {
        (r["attachment"], r["policy_id"])
        for r in results
        if (r.get("op") == "delete" and r.get("status") in ("applied", "pending"))
        or (r.get("op") == "none" and r.get("status") == "skipped")
    }
    ok_writes = {(r["attachment"], r["policy_id"]) for r in results
                 if r.get("op") in ("create", "update") and r.get("status") in ("applied", "pending")}
    base_alive = {ap for ap, pid in ok_writes if pid == base}
    doc = layout_doc(ctx)
    has_stale_host = any(
        h not in (plan_hosts or {})
        and not any(sh.exists for sh in ((physical or {}).get(h).shards.values() if (physical or {}).get(h) else ()))
        for h in (doc.get("hosts") or ())
    )
    if not gone and not has_stale_host and not (doc.get("active") and not doc.get("shards") and not doc.get("hosts")):
        return
    remaining_shards_holder: dict = {}

    def _mut(d):
        shards = {k: [p for p in v if (k, p) not in gone] for k, v in (d.get("shards") or {}).items()}
        shards = {k: v for k, v in shards.items() if v}
        hosts = []
        for h in d.get("hosts") or []:
            base_gone = (h, base) in gone
            host_obj = (physical or {}).get(h)
            base_existed = bool(host_obj and host_obj.shards.get(base) and host_obj.shards[base].exists)
            still_planned = bool((plan_hosts or {}).get(h))
            if shards.get(h) or h in base_alive or (not base_gone and (base_existed or still_planned)):
                hosts.append(h)
        d["shards"] = shards
        d["hosts"] = hosts
        d["active"] = bool(shards or hosts)
        remaining_shards_holder["shards"] = shards
        return d
    _mutate(ctx, _mut)
    rem_shards = remaining_shards_holder.get("shards") or {}
    # Only drop an attachment point from deny_ledger once NO managed shards remain on it.
    enforcers.ledger_update(ctx, remove=[ap for ap, pid in gone if pid == base and not rem_shards.get(ap)])


def capacity_summary(ctx, state=None) -> dict:
    """Read-only view for status / readiness: per-resource limits, shard size, overflow readiness."""
    doc = layout_doc(ctx)
    return {
        "per_resource_principal_limit": dl.IAM_RESOURCE_PRINCIPAL_LIMIT,
        "per_resource_bytes_limit": dl.IAM_RESOURCE_BYTES_LIMIT,
        "effective_resource_bytes": resource_bytes_limit(ctx, doc),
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
        if not _overflow_flag(ctx):
            return total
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
            if not above and "/folders/" in logical_ap:
                org_ap = enforcers.org_attachment(enforcers.configured_org_id(ctx.config))
                if org_ap and org_ap != logical_ap:
                    above = [org_ap]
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
