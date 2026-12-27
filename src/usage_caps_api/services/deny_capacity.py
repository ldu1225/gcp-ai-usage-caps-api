"""Large-scale IAM Deny v2 enforcement: shards per resource, tag-conditioned overflow to ancestors.

`enforcers.apply` hands over to `apply_layout` when the managed entries no longer fit in ONE deny policy per
attachment point (policy size limit, verified live at ~487-845 principals) or in ONE resource (2,500 principals across
all deny policies of a resource, fixed quota). Small deployments never reach this code: their single policy per
attachment point is written exactly as before.

Layout ledger (store document `deny_layout`):
  shards     {attachment: [policy ids beyond the base id]}  every shard this service ever wrote
  hosts      [attachment]                                  ancestors (folder / organization) holding overflow
  hierarchy  {project: {"ancestors": [...], "at": epoch}}   resolved with projects.getAncestry (cached 15 min)
  tags       {project: {"value": "tagValues/..", "at": epoch}} tag value bound to the project (overflow condition)
  learned    {"shard_principals": n, "resource_bytes": b}   lowered when IAM rejects a shard or resource size
  foreign    {attachment: n}                                principals of deny policies we do not manage
  foreign_bytes {attachment: b}                             serialized bytes of deny policies we do not manage
The ledger is written BEFORE every write so a crash never leaves a shard that later runs would not read.
"""

from __future__ import annotations

import concurrent.futures
import logging
import re
import threading
import time
import urllib.parse

from .. import config, identity
from ..gcp import GcpError
from ..store import dict_field, list_field
from . import deny_layout as dl

LOG = logging.getLogger("usage_caps_api.deny_capacity")

LAYOUT_DOC = "deny_layout"
CRM_V1 = "https://cloudresourcemanager.googleapis.com/v1"
CRM_V3 = "https://cloudresourcemanager.googleapis.com/v3"
HIERARCHY_TTL = 15 * 60
TAG_TTL = 6 * 3600
TAG_KEY_SHORT = "gcp-ai-caps"
RATE_LIMIT_ATTEMPTS = 10
MAX_APPLY_ATTEMPTS = 5
MAX_CAPACITY_WORKERS = 8
TAG_CHECKPOINT_BATCH = 10
ANCESTRY_CALL_TIMEOUT = 15
CACHED_ANCESTRY_CALL_TIMEOUT = 8
FOREIGN_LIST_PAGE_SIZE = 500
_LIMIT_RE = re.compile(r"Maximum principals:\s*([0-9,]+)\.\s*Principals after proposed change:\s*([0-9,]+)", re.I)
_TAG_VALUE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$")
_FOREIGN_PID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_LEGACY_MAX_RULES = 7


# ---------------------------------------------------------------------------
# Settings and ledger
# ---------------------------------------------------------------------------

def _caps_cfg(ctx) -> dict:
    return (getattr(ctx, "config", None) or {}).get("caps") or {}


_LAYOUT_DICT_KEYS = ("learned", "foreign", "foreign_bytes", "foreign_rules", "foreign_meta",
                     "shards", "hierarchy", "tags")


def _sanitize_layout_doc(doc) -> dict:
    if not isinstance(doc, dict):
        return {}
    out = dict(doc)
    for k in _LAYOUT_DICT_KEYS:
        if k in out:
            out[k] = dict_field(doc, k, doc_name=LAYOUT_DOC)
    if "shards" in out:
        out["shards"] = {
            ap: [p for p in plist if isinstance(p, str)]
            for ap, plist in out["shards"].items()
            if isinstance(ap, str) and isinstance(plist, list)
        }
    if "hosts" in out:
        out["hosts"] = [h for h in list_field(doc, "hosts", doc_name=LAYOUT_DOC) if isinstance(h, str)]
    return out


def layout_doc(ctx) -> dict:
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "load"):
        return {}
    try:
        doc, _ = store.load(LAYOUT_DOC)
    except Exception:  # pylint: disable=broad-except
        return {}
    return _sanitize_layout_doc(doc)


def _mutate(ctx, fn) -> bool:
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "mutate"):
        return True
    try:
        def _wrapped(doc):
            clean = _sanitize_layout_doc(doc)
            doc.clear()
            doc.update(clean)
            return fn(doc)
        store.mutate(LAYOUT_DOC, _wrapped)
        return True
    except Exception:  # pylint: disable=broad-except
        LOG.warning("deny layout ledger update failed")
        return False


def tag_key(ctx) -> str:
    """Namespaced tag key used by overflow conditions ('' when overflow cannot be used)."""
    from . import enforcers
    raw = str(_caps_cfg(ctx).get("deny_overflow_tag_key") or "").strip()
    if raw:
        if config.DENY_OVERFLOW_TAG_KEY_RE.fullmatch(raw):
            return raw
        LOG.warning("Ignoring invalid deny_overflow_tag_key (expected <org_id>/<tag_short_name>)")
        return ""
    org = enforcers.configured_org_id(getattr(ctx, "config", None) or {})
    candidate = "%s/%s" % (org, TAG_KEY_SHORT) if org else ""
    return candidate if (candidate and config.DENY_OVERFLOW_TAG_KEY_RE.fullmatch(candidate)) else ""


def _overflow_flag(ctx) -> bool:
    return bool(_caps_cfg(ctx).get("deny_overflow", True))


def overflow_enabled(ctx) -> bool:
    return _overflow_flag(ctx) and bool(tag_key(ctx))


def _is_our_shard(pid: str, base_pid: str) -> bool:
    return pid == base_pid or bool(re.fullmatch(r"%s-s[1-9][0-9]*" % re.escape(base_pid), pid))


def shard_limit(ctx) -> int:
    cfg_n = int(_caps_cfg(ctx).get("deny_shard_principals") or dl.DEFAULT_SHARD_PRINCIPALS)
    learned = dict_field(layout_doc(ctx), "learned", doc_name=LAYOUT_DOC).get("shard_principals")
    n = min(cfg_n, int(learned)) if isinstance(learned, int) and learned > 0 else cfg_n
    return max(dl.MIN_SHARD_PRINCIPALS, n)


def shard_bytes(ctx) -> int:
    return int(_caps_cfg(ctx).get("deny_shard_bytes") or dl.DEFAULT_SHARD_BYTES)


def resource_bytes_limit(ctx, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else _sanitize_layout_doc(doc)
    cfg_b = int(_caps_cfg(ctx).get("deny_resource_bytes") or dl.IAM_RESOURCE_BYTES_LIMIT)
    learned = dict_field(doc, "learned", doc_name=LAYOUT_DOC).get("resource_bytes")
    b = min(cfg_b, int(learned)) if isinstance(learned, int) and learned > 0 else cfg_b
    return max(dl.MIN_RESOURCE_BYTES, b)


def capacity_for(ctx, ap: str, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else _sanitize_layout_doc(doc)
    reserve = int(_caps_cfg(ctx).get("deny_capacity_reserve", dl.DEFAULT_RESERVE))
    foreign = int(dict_field(doc, "foreign", doc_name=LAYOUT_DOC).get(ap) or 0)
    return max(0, dl.IAM_RESOURCE_PRINCIPAL_LIMIT - reserve - foreign)


def bytes_capacity_for(ctx, ap: str, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else _sanitize_layout_doc(doc)
    foreign_b = int(dict_field(doc, "foreign_bytes", doc_name=LAYOUT_DOC).get(ap) or 0)
    return max(0, resource_bytes_limit(ctx, doc) - foreign_b)


def rule_capacity_for(ctx, ap: str, doc: dict | None = None) -> int:
    doc = layout_doc(ctx) if doc is None else _sanitize_layout_doc(doc)
    foreign_r = int(dict_field(doc, "foreign_rules", doc_name=LAYOUT_DOC).get(ap) or 0)
    return max(0, dl.IAM_RESOURCE_RULE_LIMIT - foreign_r)


def ledger_active(ctx, doc: dict | None = None) -> bool:
    doc = layout_doc(ctx) if doc is None else _sanitize_layout_doc(doc)
    return bool(doc.get("active") or any(dict_field(doc, "shards", doc_name=LAYOUT_DOC).values())
                or list_field(doc, "hosts", doc_name=LAYOUT_DOC))


def ledger_shard_ids(doc: dict, ap: str) -> list:
    raw = dict_field(doc, "shards", doc_name=LAYOUT_DOC).get(ap)
    return [p for p in raw if isinstance(p, str)] if isinstance(raw, list) else []


def hierarchy_map(doc: dict) -> dict:
    out = {}
    for proj, rec in dict_field(doc, "hierarchy", doc_name=LAYOUT_DOC).items():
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
    sh.batch_named, sh.batch_unnamed = enforcers.batch_marks(rules)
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
        principals, gone = enforcers.live_form(principals)
        sh.deleted |= gone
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
    """{principal: services} effective at one logical attachment point.

    For a project attachment point (`pid is not None`), returns:
      (a) rules attached to `project_ap` itself, plus
      (b) ONLY project-conditioned overflow rules (`cond is not None` covering `pid`) on ancestors — NEVER
          unconditional org/folder-wide scope rules (`cond is None`). This keeps `services_at(project_ap)`
          consistent whether `hierarchy` is empty or populated and prevents copying org rules onto child projects."""
    from . import enforcers
    pid = enforcers.attachment_project(ap)
    out: dict = {}
    if pid is not None:
        for hap in [ap] + list(hierarchy.get(pid) or ()):
            host = physical.get(hap)
            if host is None or host.error or host.foreign:
                continue
            for p, svcs, cond in host.entries():
                if hap == ap:
                    if dl._covers(cond, pid, True):  # pylint: disable=protected-access
                        out[p] = frozenset(out.get(p, frozenset()) | svcs)
                elif cond is not None and dl._covers(cond, pid, False):  # pylint: disable=protected-access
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


def augment(ctx, state, client, *, fresh: bool = False, force_reread: bool = False):
    """Adds shards / overflow hosts to a freshly read DenyState (no-op while the ledger is empty).

    Parallelizes independent host reads via a bounded ThreadPoolExecutor and skips re-reading hosts already loaded
    in `state.physical` during the same cycle unless `force_reread=True`."""
    from . import enforcers
    doc = layout_doc(ctx)
    if not ledger_active(ctx, doc):
        return state
    base = enforcers.policy_id(ctx.config)
    physical = {} if force_reread else dict(getattr(state, "physical", None) or {})
    read_jobs: list[tuple[str, bool | None]] = []
    seen_jobs: set[str] = set()
    for st in state.attachments:
        if st.error is not None and not st.foreign:
            continue
        if not force_reread and st.attachment in physical and not physical[st.attachment].error:
            continue
        if st.attachment not in seen_jobs:
            seen_jobs.add(st.attachment)
            read_jobs.append((st.attachment, False))
    allowed = set(allowed_hosts(ctx, doc))
    for hap in doc.get("hosts") or []:
        if hap in allowed and (force_reread or hap not in physical) and hap not in seen_jobs:
            seen_jobs.add(hap)
            read_jobs.append((hap, None))
    if len(read_jobs) == 1:
        hap, bf = read_jobs[0]
        physical[hap] = read_host(ctx, client, hap, base, ledger_shard_ids(doc, hap), fresh=fresh, base_fresh=bf)
    elif len(read_jobs) > 1:
        workers = min(MAX_CAPACITY_WORKERS, len(read_jobs))

        def _do_read(job: tuple[str, bool | None]):
            hap, bf = job
            return hap, read_host(ctx, client, hap, base, ledger_shard_ids(doc, hap), fresh=fresh, base_fresh=bf)

        with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-dc-read") as pool:
            for hap, host_obj in pool.map(_do_read, read_jobs):
                physical[hap] = host_obj
    return rebuild(ctx, state, physical, doc)


def rebuild(ctx, state, physical: dict, doc: dict | None = None):
    from . import enforcers
    doc = layout_doc(ctx) if doc is None else doc
    hierarchy = hierarchy_map(doc)
    aps = [st.attachment for st in state.attachments]
    targets = scope_targets(ctx, aps, hierarchy)
    atts = []
    recorded_hosts = set(doc.get("hosts") or ()) | set((doc.get("shards") or {}).keys())
    org_ap = enforcers.org_attachment(enforcers.configured_org_id(ctx.config))
    for st in state.attachments:
        host = physical.get(st.attachment)
        if st.error is not None or host is None:
            atts.append(st)
            continue
        err = host.error
        foreign = bool(host.foreign)
        pid = enforcers.attachment_project(st.attachment)
        if pid:
            for hap in (hierarchy.get(pid) or ()):
                h = physical.get(hap)
                if h is not None:
                    if h.error and not err:
                        err = h.error
                    if h.foreign:
                        foreign = True
        else:
            # Scope point (org/folder): propagate errors AND foreign flags from any recorded related overflow host
            # (both downward project/child-folder hosts AND upward ancestor overflow hosts in `doc["hosts"]`/
            # `doc["shards"]`) so unreadable or tampered overflow hosts are never silently skipped.
            tprojs = targets.get(st.attachment) or frozenset()
            related_aps = {enforcers.project_attachment(tp) for tp in tprojs if enforcers.project_attachment(tp)}
            for tp in tprojs:
                ancs = hierarchy.get(tp) or ()
                if st.attachment in ancs or (org_ap and st.attachment == org_ap):
                    related_aps.update(ancs)
            for hap in sorted(related_aps & recorded_hosts):
                if hap == st.attachment:
                    continue
                h = physical.get(hap)
                if h is not None:
                    if h.error and not err:
                        err = h.error
                    if h.foreign:
                        foreign = True
        base_sh = host.shards.get(enforcers.policy_id(ctx.config))
        view = _logical_view(st.attachment, physical, hierarchy, targets)
        atts.append(enforcers.AttachmentState(
            st.attachment, exists=bool(any(sh.exists for sh in host.shards.values())),
            by_principal=view, etag=(base_sh.etag if base_sh is not None else st.etag),
            error=st.error or err, foreign=foreign))
    return enforcers.DenyState(
        atts, list(state.skipped), physical=physical,
        incomplete_coverage=bool(getattr(state, "incomplete_coverage", False)),
        omitted_projects=int(getattr(state, "omitted_projects", 0) or 0),
        omitted_project_ids=tuple(getattr(state, "omitted_project_ids", None) or ()),
    )


def allowed_hosts(ctx, doc: dict | None = None, *, hierarchy: dict | None = None,
                  include_recorded: bool = True) -> list:
    """Logical allowlist + ancestors of managed projects (folders / organization) as overflow hosts.
    When `include_recorded=True`, also includes previously-recorded overflow hosts from the ledger so stale
    policies on an old folder can be read and deleted cleanly after a project moves between folders."""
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
    if include_recorded:
        for h in doc.get("hosts") or ():
            if isinstance(h, str) and enforcers._ATTACHMENT_RE.fullmatch(h) and h not in out:  # pylint: disable=protected-access
                out.append(h)
    return out


# ---------------------------------------------------------------------------
# Hierarchy and tags (I/O, only when overflow is actually needed)
# ---------------------------------------------------------------------------

def ensure_hierarchy(ctx, projects, *, persist: bool = True, max_workers: int = MAX_CAPACITY_WORKERS) -> dict:
    from . import enforcers
    doc = layout_doc(ctx)
    have = doc.get("hierarchy") or {}
    now = time.time()
    todo = [
        proj for proj in sorted(set(projects))
        if not (isinstance(have.get(proj), dict)
                and now - float(have[proj].get("at") or 0) < HIERARCHY_TTL
                and have[proj].get("ancestors"))
    ]
    fresh: dict = {}

    def _fetch_one(proj: str) -> tuple[str, list[str] | None]:
        try:
            payload = ctx.rest("POST", "%s/projects/%s:getAncestry" % (CRM_V1, proj),
                               json_body={}, timeout=ANCESTRY_CALL_TIMEOUT)
        except GcpError as err:
            LOG.warning("getAncestry failed project=%s kind=%s", proj, err.kind)
            return proj, None
        raw_anc = (payload or {}).get("ancestor") if isinstance(payload, dict) else None
        if not isinstance(raw_anc, list) or not raw_anc:
            return proj, None
        ancestors = []
        for item in raw_anc:
            rid = (item or {}).get("resourceId") or {}
            kind, ident = rid.get("type"), str(rid.get("id") or "")
            if kind == "folder" and ident.isdigit():
                ancestors.append("%s/folders/%s" % (enforcers.CRM_SERVICE, ident))
            elif kind == "organization" and ident.isdigit():
                ancestors.append("%s/organizations/%s" % (enforcers.CRM_SERVICE, ident))
        return proj, ancestors

    if len(todo) == 1:
        p, ancs = _fetch_one(todo[0])
        if ancs is not None:
            fresh[p] = {"ancestors": ancs, "at": now}
    elif len(todo) > 1:
        workers = max(1, min(int(max_workers or MAX_CAPACITY_WORKERS), len(todo)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-dc-hier") as pool:
            for p, ancs in pool.map(_fetch_one, todo):
                if ancs is not None:
                    fresh[p] = {"ancestors": ancs, "at": now}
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


def _warn_truncated(ctx, what: str, pages: int, target: str) -> None:
    msg = "%s listing truncated after %d pages for %s (nextPageToken still present)." % (what, pages, target)
    LOG.warning(msg)
    warn_fn = getattr(ctx, "warn", None)
    if callable(warn_fn):
        warn_fn("deny_capacity", "pagination_truncated", msg)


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
        if token:
            _warn_truncated(ctx, "tagKeys", 20, "organizations/%s" % org)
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
        if token:
            _warn_truncated(ctx, "tagValues", 50, key_name)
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
    if token:
        _warn_truncated(ctx, "tagBindings", 20, parent)
    return out


def ensure_tags(ctx, projects, *, max_workers: int = MAX_CAPACITY_WORKERS,
                checkpoint_batch: int = TAG_CHECKPOINT_BATCH) -> set:
    """Makes sure every project carries <org>/gcp-ai-caps=<project>. Parallelizes per-project tag value / binding
    calls with a bounded ThreadPoolExecutor and persists incremental checkpoints so timeouts preserve progress.
    Returns the projects that are tagged."""
    tkey = tag_key(ctx)
    if not tkey or not dl.valid_tag_key(tkey):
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
    val_lock = threading.Lock()
    done: dict = {}
    unflushed: dict = {}
    batch_sz = max(1, int(checkpoint_batch or TAG_CHECKPOINT_BATCH))

    def _flush_checkpoint():
        if not unflushed:
            return
        chunk = dict(unflushed)
        unflushed.clear()

        def _mut(d):
            t = dict(d.get("tags") or {})
            t.update(chunk)
            d["tags"] = t
            return d

        try:
            _mutate(ctx, _mut)
        except Exception as merr:  # pylint: disable=broad-except
            LOG.warning("tag checkpoint persist failed (%s); will retry at end", type(merr).__name__)
            unflushed.update(chunk)

    def _tag_one(proj: str) -> tuple[str, dict | None]:
        try:
            with val_lock:
                vname = existing_values.get(proj) if existing_values is not None else None
            if not vname and existing_values is None:
                try:
                    val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                   params={"name": "%s/%s" % (tkey, proj)}, timeout=20) or {}
                    vname = val.get("name")
                except GcpError as err:
                    if not _crm_missing_or_ambiguous_403(err):
                        raise
            if not vname:
                try:
                    op = ctx.rest("POST", "%s/tagValues" % CRM_V3, json_body={
                        "parent": key_name, "shortName": proj,
                        "description": "GCP AI Usage Caps API overflow scope for project %s" % proj}, timeout=20)
                    res_op = _wait_crm_op(ctx, op)
                    if _crm_op_ok(res_op):
                        vname = (res_op.get("response") or {}).get("name")
                        if not vname:
                            val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                           params={"name": "%s/%s" % (tkey, proj)}, timeout=20) or {}
                            vname = val.get("name")
                    elif _crm_op_already_exists(res_op):
                        val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                       params={"name": "%s/%s" % (tkey, proj)}, timeout=20) or {}
                        vname = val.get("name")
                    else:
                        LOG.warning("tag value create LRO failed project=%s", proj)
                        return proj, None
                except GcpError as err2:
                    if err2.kind == "conflict":
                        val = ctx.rest("GET", "%s/tagValues/namespaced" % CRM_V3,
                                       params={"name": "%s/%s" % (tkey, proj)}, timeout=20) or {}
                        vname = val.get("name")
                    else:
                        raise
            if not vname:
                return proj, None
            if existing_values is not None:
                with val_lock:
                    existing_values[proj] = vname
            pinfo = ctx.rest("GET", "%s/projects/%s" % (CRM_V3, proj), timeout=20) or {}
            pnum = str(pinfo.get("name") or "").split("/")[-1]
            if not pnum:
                return proj, None
            parent = "//cloudresourcemanager.googleapis.com/projects/%s" % pnum
            binds = _list_tag_bindings(ctx, parent)
            already = any(b.get("tagValue") == vname for b in binds)
            if not already:
                bound = False
                try:
                    op = ctx.rest("POST", "%s/tagBindings" % CRM_V3, json_body={"parent": parent, "tagValue": vname},
                                  timeout=20)
                    res_op = _wait_crm_op(ctx, op)
                    bound = _crm_op_ok(res_op) or _crm_op_already_exists(res_op)
                except GcpError as bind_err:
                    if bind_err.kind == "conflict":
                        bound = True
                    else:
                        raise
                if not bound:
                    LOG.warning("tag binding LRO did not succeed project=%s", proj)
                    return proj, None
            return proj, {"value": vname, "at": now}
        except GcpError as err:
            LOG.warning("tag binding failed project=%s kind=%s", proj, err.kind)
            return proj, None

    try:
        if len(todo) == 1:
            p0, rec0 = _tag_one(todo[0])
            if rec0 is not None:
                done[p0] = rec0
                unflushed[p0] = rec0
        else:
            workers = max(1, min(int(max_workers or MAX_CAPACITY_WORKERS), len(todo)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-dc-tag") as pool:
                futs = [pool.submit(_tag_one, proj) for proj in todo]
                for fut in concurrent.futures.as_completed(futs):
                    p_res, rec = fut.result()
                    if rec is not None:
                        done[p_res] = rec
                        unflushed[p_res] = rec
                        if len(unflushed) >= batch_sz:
                            _flush_checkpoint()
    finally:
        if unflushed:
            _flush_checkpoint()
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


def _policy_rule_count(policy: dict | None) -> int:
    rules = (policy or {}).get("rules") if isinstance(policy, dict) else None
    return len(rules) if isinstance(rules, list) else 0


def _measure_foreign_principals(ctx, ap: str, base_pid: str,
                                cached_meta: dict | None = None) -> tuple[int | None, int | None, int | None, dict]:
    """Counts exact principals, serialized bytes, AND rules held by non-managed deny policies on `ap` via IAM v2
    list+get.

    Returns (count, bytes, rules, meta) where meta maps {policy_id: {etag, count, bytes, rules}} so unchanged foreign
    policies do not need repeated GETs on later checks. Returns (None, None, None, cached_meta) when listing or reading
    fails."""
    from . import enforcers
    prev = dict(cached_meta or {}) if isinstance(cached_meta, dict) else {}
    try:
        coll_url = enforcers._collection_url(ap)  # pylint: disable=protected-access
    except ValueError:
        return None, None, None, prev
    listed: list[dict] = []
    token = None
    try:
        for _ in range(20):
            params: dict = {"pageSize": FOREIGN_LIST_PAGE_SIZE}
            if token:
                params["pageToken"] = token
            payload = ctx.rest("GET", coll_url, params=params, timeout=enforcers.REQUEST_TIMEOUT) or {}
            listed.extend(p for p in (payload.get("policies") or []) if isinstance(p, dict))
            token = payload.get("nextPageToken")
            if not token:
                break
        if token:
            _warn_truncated(ctx, "deny policies", 20, ap)
            return None, None, None, prev
    except GcpError:
        return None, None, None, prev
    total = 0
    total_bytes = 0
    total_rules = 0
    meta: dict = {}
    for item in listed:
        pid = str(item.get("name") or "").rsplit("/", 1)[-1]
        if not pid or _is_our_shard(pid, base_pid) or not _FOREIGN_PID_RE.fullmatch(pid):
            continue
        etag = item.get("etag") if isinstance(item.get("etag"), str) else None
        if isinstance(item.get("rules"), list):
            cnt = _policy_principal_count(item)
            bsize = _policy_byte_size(item)
            rcnt = _policy_rule_count(item)
            meta[pid] = {"etag": etag, "count": cnt, "bytes": bsize, "rules": rcnt}
            total += cnt
            total_bytes += bsize
            total_rules += rcnt
            continue
        cached = prev.get(pid) if isinstance(prev.get(pid), dict) else None
        if (etag and cached and cached.get("etag") == etag
                and isinstance(cached.get("count"), int) and isinstance(cached.get("bytes"), int)
                and isinstance(cached.get("rules"), int)):
            meta[pid] = {"etag": etag, "count": cached["count"], "bytes": cached["bytes"], "rules": cached["rules"]}
            total += cached["count"]
            total_bytes += cached["bytes"]
            total_rules += cached["rules"]
            continue
        try:
            pol = ctx.rest("GET", "%s/%s" % (coll_url, urllib.parse.quote(pid, safe="")),
                           timeout=enforcers.REQUEST_TIMEOUT) or {}
        except GcpError as err:
            if err.kind == "not_found":
                continue
            return None, None, None, prev
        cnt = _policy_principal_count(pol)
        bsize = _policy_byte_size(pol)
        rcnt = _policy_rule_count(pol)
        pol_etag = pol.get("etag") if isinstance(pol.get("etag"), str) else etag
        meta[pid] = {"etag": pol_etag, "count": cnt, "bytes": bsize, "rules": rcnt}
        total += cnt
        total_bytes += bsize
        total_rules += rcnt
    return total, total_bytes, total_rules, meta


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
    """Re-measures any host with cached foreign > 0 so deleted customer policies reclaim count, byte & rule capacity."""
    prev_foreign = dict(doc.get("foreign") or {})
    prev_bytes = dict(doc.get("foreign_bytes") or {})
    prev_rules = dict(doc.get("foreign_rules") or {})
    prev_meta = dict(doc.get("foreign_meta") or {})
    check_aps = sorted(ap for ap in target_aps
                       if int(prev_foreign.get(ap) or 0) > 0
                       or int(prev_bytes.get(ap) or 0) > 0
                       or int(prev_rules.get(ap) or 0) > 0)
    if not check_aps:
        return doc
    updated_foreign: dict = {}
    updated_bytes: dict = {}
    updated_rules: dict = {}
    updated_meta: dict = {}
    for ap in check_aps:
        measured, measured_bytes, measured_rules, meta = _measure_foreign_principals(ctx, ap, base, prev_meta.get(ap))
        if measured is not None:
            updated_foreign[ap] = measured
            updated_bytes[ap] = int(measured_bytes or 0)
            updated_rules[ap] = int(measured_rules or 0)
            updated_meta[ap] = meta
    if not updated_foreign:
        return doc

    def _mut(d):
        fr = dict(d.get("foreign") or {})
        fb = dict(d.get("foreign_bytes") or {})
        frules = dict(d.get("foreign_rules") or {})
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
            rc = updated_rules.get(ap, 0)
            if rc > 0:
                frules[ap] = rc
            else:
                frules.pop(ap, None)
            if updated_meta.get(ap):
                fm[ap] = updated_meta[ap]
            else:
                fm.pop(ap, None)
        d["foreign"] = fr
        d["foreign_bytes"] = fb
        d["foreign_rules"] = frules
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
    learned_foreign_rules: dict = {}
    learned_foreign_meta: dict = {}

    for r in triggers:
        kind = r.get("needs_layout")
        ap = r.get("attachment") or ""
        n = int(r.get("attempted_principals") or 0)
        if kind == "policy_too_large":
            shrunk = max(dl.MIN_SHARD_PRINCIPALS, int(max(1, n) * 0.7))
            learned_shard = shrunk if not learned_shard else min(learned_shard, shrunk)
        elif kind == "resource_limit" and ap:
            exact_cnt, exact_bytes, exact_rules, meta = _measure_foreign_principals(ctx, ap, base, prev_meta_map.get(ap))
            if exact_cnt is not None:
                learned_foreign[ap] = exact_cnt
                learned_foreign_bytes[ap] = int(exact_bytes or 0)
                learned_foreign_rules[ap] = int(exact_rules or 0)
                learned_foreign_meta[ap] = meta
            after = int(r.get("over_limit") or 0)
            max_limit = int(r.get("max_limit") or dl.IAM_RESOURCE_PRINCIPAL_LIMIT)
            byte_limit_hit = (after <= max_limit) or (exact_cnt is not None and n + exact_cnt <= max_limit)
            if byte_limit_hit:
                # Never shrink global resource_bytes when foreign policies could not be measured (e.g. transient 429).
                if exact_bytes is not None:
                    m = (desired_by_ap or {}).get(ap) or {}
                    ours_b = _estimated_logical_bytes(m) if m else n * 100
                    avg_b = int(sum(len(p) + 4 for p in m) / len(m)) if m else 100
                    total_b = max(ours_b + int(exact_bytes), after * max(50, avg_b))
                    prev_fb = int(prev_fbytes_map.get(ap) or 0)
                    # Avoid shrinking global resource_bytes when newly discovered foreign policy bytes alone explain 429.
                    if not (exact_bytes > prev_fb and total_b > cur_res_bytes):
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
        if learned_foreign or learned_foreign_bytes or learned_foreign_rules:
            fr = dict(d.get("foreign") or {})
            fb = dict(d.get("foreign_bytes") or {})
            frules = dict(d.get("foreign_rules") or {})
            fm = dict(d.get("foreign_meta") or {})
            for ap in set(learned_foreign) | set(learned_foreign_bytes) | set(learned_foreign_rules):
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
                if ap in learned_foreign_rules:
                    rc = int(learned_foreign_rules[ap] or 0)
                    if rc > 0:
                        frules[ap] = rc
                    else:
                        frules.pop(ap, None)
                if learned_foreign_meta.get(ap):
                    fm[ap] = learned_foreign_meta[ap]
                elif ap in learned_foreign_meta:
                    fm.pop(ap, None)
            d["foreign"] = fr
            d["foreign_bytes"] = fb
            d["foreign_rules"] = frules
            d["foreign_meta"] = fm
        d["active"] = True
        return d
    _mutate(ctx, _mut)


def _needs_ledger_host(ap: str, rules: dict | None, scope_points: set[str]) -> bool:
    """True when `ap`'s base policy must stay tracked in `deny_layout.hosts` so `read_state()` invokes `augment()`
    (`parse_shard`) instead of legacy `_state_of()` (which rejects `denialCondition` or >7 rules as foreign)."""
    if not rules:
        return False
    if ap not in scope_points:
        return True
    return len(rules) > _LEGACY_MAX_RULES or any(cond is not None for (_svcs, cond) in rules)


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
            if not enforcers.writable_form(p):
                return {"items": [], "applied": False, "missing": [],
                        "violations": ["Principal '%s' is not a valid person deny URI." % p[:80]]}
    physical = _ensure_physical(ctx, state, client)
    doc = layout_doc(ctx)
    if not dry_run and _attempt == 1:
        doc = _refresh_cached_foreign(ctx, doc, base, set(logical) | set(physical))
    capacity = {ap: capacity_for(ctx, ap, doc) for ap in logical}
    bytes_capacity = {ap: bytes_capacity_for(ctx, ap, doc) for ap in logical}
    rule_capacity = {ap: rule_capacity_for(ctx, ap, doc) for ap in logical}
    over = [ap for ap, m in logical.items()
            if len(m) > capacity[ap] or _estimated_logical_bytes(m) > bytes_capacity[ap] or rule_capacity[ap] <= 0]
    hierarchy = hierarchy_map(doc)
    managed = [p for p in dict.fromkeys(getattr(ctx, "all_projects", None) or ()) if config.valid_project(p)]
    doc_hosts = set(doc.get("hosts") or ())
    has_overflow_now = (
        any(cond is not None for h in physical.values() for _, _, cond in h.entries())
        or any(hap in doc_hosts and bool(h.entries()) for hap, h in physical.items())
    )
    scope_aps = [ap for ap in logical if enforcers.attachment_project(ap) is None]
    folder_scope_aps = [ap for ap in scope_aps if "/folders/" in ap]
    has_proj_mix = (
        any(enforcers.attachment_project(ap) is not None for ap in logical)
        or any(enforcers.attachment_project(hap) is not None for hap in physical)
    )
    need_folder_hierarchy = bool(
        folder_scope_aps and managed and has_proj_mix
        and any(not scope_targets(ctx, [ap], hierarchy).get(ap) for ap in folder_scope_aps)
    )
    tagged: set = set()
    if ((over or has_overflow_now) and (overflow_enabled(ctx) or (scope_aps and _overflow_flag(ctx)))) or need_folder_hierarchy:
        hierarchy = ensure_hierarchy(ctx, managed, persist=not dry_run)
        doc = layout_doc(ctx)
        if overflow_enabled(ctx):
            anc_set = {anc for proj in managed for anc in (hierarchy.get(proj) or ())}
            if not dry_run and _attempt == 1 and anc_set:
                doc = _refresh_cached_foreign(ctx, doc, base, anc_set)
            for anc in anc_set:
                capacity.setdefault(anc, capacity_for(ctx, anc, doc))
                bytes_capacity.setdefault(anc, bytes_capacity_for(ctx, anc, doc))
                rule_capacity.setdefault(anc, rule_capacity_for(ctx, anc, doc))
            allowed = set(allowed_hosts(ctx, doc, hierarchy=hierarchy))
            for anc in list(capacity):
                if anc not in physical and anc in allowed:
                    physical[anc] = read_host(ctx, client, anc, base, ledger_shard_ids(doc, anc))
            unreadable = [a for a, h in physical.items() if h.error or h.foreign]
            for a in unreadable:
                capacity[a] = 0
                bytes_capacity[a] = 0
                rule_capacity[a] = 0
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
                rule_capacity.setdefault(pap, rule_capacity_for(ctx, pap, doc))

    bad_aps = {st.attachment for st in bad}
    tracked_hosts = doc_hosts | set((doc.get("shards") or {}).keys())
    unreadable_tracked = {
        ap for ap, h in physical.items()
        if h.error and (ap in bad_aps or ap in tracked_hosts or ap in logical)
    }
    bad_scope_targets = scope_targets(ctx, sorted(bad_aps | unreadable_tracked), hierarchy)
    protected_projects: set[str] = set()
    for ap in bad_aps | unreadable_tracked:
        apid = enforcers.attachment_project(ap)
        if apid:
            protected_projects.add(apid)
        protected_projects |= set(bad_scope_targets.get(ap) or ())
    for proj, ancs in hierarchy.items():
        if any(a in (bad_aps | unreadable_tracked) for a in (ancs or ())):
            protected_projects.add(proj)
    protected_aps: set[str] = set(bad_aps | unreadable_tracked)
    for proj in protected_projects:
        pap = enforcers.project_attachment(proj)
        if pap:
            protected_aps.add(pap)
    # Fail-closed preservation: if a tracked host or ancestor failed to read (e.g., transient 503 on folders/302),
    # NEVER delete or shrink `protected_aps` AND preserve every existing rule covering `protected_projects` on
    # shared healthy ancestors (e.g., ORG_AP) so transient read failures can NEVER mass-unblock blocked users.
    preserved_rules: dict[str, dict] = {}
    if protected_projects:
        allowed_write_pre = set(allowed_hosts(ctx, doc, hierarchy=hierarchy, include_recorded=False))
        for hap, h in physical.items():
            if hap in protected_aps or h.error or h.foreign:
                continue
            if enforcers.attachment_project(hap) is not None:
                continue
            hap_covers_prot = any(hap in (hierarchy.get(pp) or ()) for pp in protected_projects)
            pres: dict = {}
            uncond_hit = False
            for sh in h.shards.values():
                if not sh.exists:
                    continue
                for (svcs, cond), ps in sh.rules.items():
                    ps = {p for p in ps if enforcers.writable_form(p)}   # a protected entry is never preserved
                    if not ps or not svcs:
                        continue
                    if cond is None or cond[0] == "tagkey":
                        if hap_covers_prot:
                            uncond_hit = True
                    elif cond[0] == "projects":
                        hit = frozenset(cond[1] & protected_projects)
                        if hit:
                            pres.setdefault((frozenset(svcs), ("projects", hit)), set()).update(ps)
            if (uncond_hit and hap not in logical) or (pres and hap not in allowed_write_pre):
                protected_aps.add(hap)
            elif pres:
                preserved_rules[hap] = pres
    for ap in list(protected_aps):
        logical.pop(ap, None)
        capacity[ap] = 0
        bytes_capacity[ap] = 0
        rule_capacity[ap] = 0
    # Reserve principal/byte/rule budget on shared healthy ancestors for preserved rules BEFORE planning!
    plan_capacity = dict(capacity)
    plan_bytes_capacity = dict(bytes_capacity)
    plan_rule_capacity = dict(rule_capacity)
    for hap, pres in preserved_rules.items():
        if hap in plan_capacity:
            plan_capacity[hap] = max(0, plan_capacity[hap] - len(_principals_of(pres)))
        if hap in plan_bytes_capacity:
            plan_bytes_capacity[hap] = max(0, plan_bytes_capacity[hap] - _rules_estimated_bytes(pres, tkey))
        if hap in plan_rule_capacity:
            plan_rule_capacity[hap] = max(0, plan_rule_capacity[hap] - len(pres))

    def _plan():
        p_res = dl.plan_layout(dl.PlanInput(logical=logical, targets=targets, hierarchy=hierarchy_for_plan,
                                            current=physical, capacity=plan_capacity, bytes_capacity=plan_bytes_capacity,
                                            rule_capacity=plan_rule_capacity, tag_key=tkey, tagged=frozenset(tagged),
                                            managed=frozenset(managed), project_hosts=frozenset(project_hosts),
                                            require_tagged=not dry_run))
        for hap, pres in preserved_rules.items():
            h_rules = p_res.hosts.setdefault(hap, {})
            for rk, rps in pres.items():
                h_rules.setdefault(rk, set()).update(rps)
        return p_res
    plan = _plan()
    if _overflow_flag(ctx):
        need = {proj for _p, lap, prs in plan.held if lap in scope_aps for proj in prs
                if config.valid_project(proj) and proj not in protected_projects} - project_hosts
        if need:
            for pid in sorted(need):
                pap = enforcers.project_attachment(pid)
                if not pap or pap in protected_aps:
                    continue
                if pap not in physical:
                    physical[pap] = read_host(ctx, client, pap, base, ledger_shard_ids(doc, pap))
                h = physical[pap]
                cap_p = 0 if (h.error or h.foreign) else capacity.get(pap, capacity_for(ctx, pap, doc))
                bcap_p = (0 if (h.error or h.foreign)
                          else bytes_capacity.get(pap, bytes_capacity_for(ctx, pap, doc)))
                rcap_p = (0 if (h.error or h.foreign)
                          else rule_capacity.get(pap, rule_capacity_for(ctx, pap, doc)))
                capacity[pap] = plan_capacity[pap] = cap_p
                bytes_capacity[pap] = plan_bytes_capacity[pap] = bcap_p
                rule_capacity[pap] = plan_rule_capacity[pap] = rcap_p
                project_hosts.add(pid)
            plan = _plan()
    host_aps = set(plan.hosts) | {ap for ap, h in physical.items() if h.entries() or len(h.shards) > 1}
    host_aps |= set(logical)
    limit = shard_limit(ctx)
    budget = shard_bytes(ctx)
    ops = []
    pack_held: list = []
    packed_hosts: dict[str, dict] = {}
    unpacked_by_host: dict[str, list] = {}
    for hap in sorted(host_aps):
        host = physical.get(hap) or dl.Host(attachment=hap)
        if hap in protected_aps or host.error or host.foreign:
            continue
        unpacked_host: list = []
        rcap_host = rule_capacity.get(hap, rule_capacity_for(ctx, hap, doc))
        packed = dl.pack_host(plan.hosts.get(hap) or {}, host, base, tag_key=tkey, max_principals=limit,
                              max_bytes=budget, max_rules=rcap_host, unpacked=unpacked_host)
        packed_hosts[hap] = packed
        if unpacked_host:
            unpacked_by_host[hap] = unpacked_host

    # Cascade unplaced `pack_held` items to alternative hosts (downward to project resources for scope hosts, or
    # upward to tagged ancestors when overflow is enabled) before emitting ops.
    if unpacked_by_host and _overflow_flag(ctx):
        cascade_adds: dict[str, dict] = {}
        allowed_write_c = set(allowed_hosts(ctx, doc, hierarchy=hierarchy, include_recorded=False))
        still_unpacked: dict[str, list] = {}

        def _ensure_cand_host(cand_ap: str) -> bool:
            if cand_ap in protected_aps or cand_ap not in allowed_write_c:
                return False
            if cand_ap not in physical:
                physical[cand_ap] = read_host(ctx, client, cand_ap, base, ledger_shard_ids(doc, cand_ap))
            h_c = physical[cand_ap]
            if h_c.error or h_c.foreign:
                return False
            capacity.setdefault(cand_ap, capacity_for(ctx, cand_ap, doc))
            bytes_capacity.setdefault(cand_ap, bytes_capacity_for(ctx, cand_ap, doc))
            rule_capacity.setdefault(cand_ap, rule_capacity_for(ctx, cand_ap, doc))
            return capacity[cand_ap] > 0 and rule_capacity[cand_ap] > 0

        def _cand_fits(cand_ap: str, p_u: str, svcs_u, cond_u) -> bool:
            if not _ensure_cand_host(cand_ap):
                return False
            existing = {}
            for rk, rps in (plan.hosts.get(cand_ap) or {}).items():
                existing[rk] = set(rps)
            for rk, rps in (cascade_adds.get(cand_ap) or {}).items():
                existing.setdefault(rk, set()).update(rps)
            ps_now = _principals_of(existing)
            if p_u not in ps_now and len(ps_now) + 1 > capacity[cand_ap]:
                return False
            rk_new = (frozenset(svcs_u), cond_u)
            existing.setdefault(rk_new, set()).add(p_u)
            if len(existing) > rule_capacity[cand_ap]:
                return False
            return _rules_estimated_bytes(existing, tkey) <= bytes_capacity[cand_ap]

        for hap, items_u in sorted(unpacked_by_host.items()):
            hap_pid = enforcers.attachment_project(hap)
            rem_items = []
            for p_u, keys_u in items_u:
                rem_keys = []
                for svcs_u, cond_u in keys_u:
                    if hap_pid is not None:
                        prs = [hap_pid]
                    elif cond_u is not None and cond_u[0] == "projects":
                        prs = sorted(cond_u[1])
                    else:
                        prs = sorted(targets.get(hap) or ())
                    if not prs or any(pr in protected_projects or not config.valid_project(pr) for pr in prs):
                        rem_keys.append((svcs_u, cond_u))
                        continue
                    placed = False
                    # 1) Downward to each project's own resource when `hap` is a scope host.
                    if hap_pid is None:
                        paps = [enforcers.project_attachment(pr) for pr in prs]
                        if all(pap and pap != hap and _cand_fits(pap, p_u, svcs_u, None) for pap in paps):
                            for pap in paps:
                                cascade_adds.setdefault(pap, {}).setdefault((frozenset(svcs_u), None), set()).add(p_u)
                            placed = True
                    # 2) Upward to a common tagged ancestor when overflow is enabled.
                    if not placed and overflow_enabled(ctx) and dl.valid_tag_key(tkey):
                        if len(prs) <= dl.MAX_PROJECTS_PER_CONDITION and all(dl.valid_tag_value(pr) for pr in prs):
                            if dry_run or all(pr in tagged for pr in prs):
                                common = None
                                for pr in prs:
                                    ancs = list(hierarchy.get(pr) or ())
                                    common = ancs if common is None else [a for a in common if a in ancs]
                                c_cond = ("projects", frozenset(prs))
                                for anc in (common or ()):
                                    if anc != hap and _cand_fits(anc, p_u, svcs_u, c_cond):
                                        cascade_adds.setdefault(anc, {}).setdefault((frozenset(svcs_u), c_cond), set()).add(p_u)
                                        placed = True
                                        break
                    if not placed:
                        rem_keys.append((svcs_u, cond_u))
                if rem_keys:
                    rem_items.append((p_u, rem_keys))
            if rem_items:
                still_unpacked[hap] = rem_items
        for cand_ap, adds_c in sorted(cascade_adds.items()):
            merged_rules = {k: set(v) for k, v in (plan.hosts.get(cand_ap) or {}).items()}
            for k, v in adds_c.items():
                merged_rules.setdefault(k, set()).update(v)
            host_c = physical.get(cand_ap) or dl.Host(attachment=cand_ap)
            unp_c: list = []
            rcap_c = rule_capacity.get(cand_ap, rule_capacity_for(ctx, cand_ap, doc))
            packed_hosts[cand_ap] = dl.pack_host(merged_rules, host_c, base, tag_key=tkey, max_principals=limit,
                                                 max_bytes=budget, max_rules=rcap_c, unpacked=unp_c)
            plan.hosts[cand_ap] = merged_rules
            host_aps.add(cand_ap)
            if unp_c:
                still_unpacked.setdefault(cand_ap, []).extend(unp_c)
        unpacked_by_host = still_unpacked

    for hap, items_u in sorted(unpacked_by_host.items()):
        hap_pid = enforcers.attachment_project(hap)
        for p_u, keys_u in items_u:
            projs_u: set[str] = set()
            for _svcs_u, cond_u in keys_u:
                if hap_pid is not None:
                    projs_u.add(hap_pid)
                elif cond_u is not None and cond_u[0] == "projects":
                    projs_u.update(cond_u[1])
                else:
                    projs_u.update(targets.get(hap) or ())
            pack_held.append((p_u, hap, sorted(projs_u)))

    for hap in sorted(packed_hosts):
        host = physical.get(hap) or dl.Host(attachment=hap)
        packed = packed_hosts[hap]
        for pid in sorted(set(packed) | set(host.shards)):
            want = {k: set(v) for k, v in (packed.get(pid) or {}).items() if v}
            sh = host.shards.get(pid) or dl.Shard(policy_id=pid)
            have = {k: set(v) for k, v in sh.rules.items() if v}
            if want == have and not (want and enforcers.batch_mismatch(sh, client.batch)):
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
    cur_doc = layout_doc(ctx)
    allowed_write = set(allowed_hosts(ctx, cur_doc, hierarchy=hierarchy, include_recorded=False))
    allowed_delete = set(allowed_hosts(ctx, cur_doc, hierarchy=hierarchy, include_recorded=True))
    for o in ops:
        allow_set = allowed_delete if o["op"] == "delete" else allowed_write
        if o["attachment"] not in allow_set:
            violations.append("Attachment point '%s' is outside configured allowlist." % o["attachment"])
        if not (config.DENY_SHARD_ID_RE.fullmatch(o["policy_id"]) and _is_our_shard(o["policy_id"], base)):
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
        live_total = sum(len(sh.rules) for sh in (host.shards.values() if host else []) if sh.exists)
        rcap_host = rule_capacity.get(hap, rule_capacity_for(ctx, hap, cur_doc))
        if total > rcap_host and total > live_total:
            violations.append("%d deny rules exceed the IAM limit of %d at '%s'." % (total, rcap_host, hap))
    all_held = list(plan.held) + pack_held
    summary = {"held": [{"principal": p, "attachment": ap, "projects": pr} for p, ap, pr in all_held],
               "spilled": plan.spilled, "untagged": sorted(plan.untagged), "shard_principals": limit,
               "hosts": {h: len(_principals_of(r)) for h, r in plan.hosts.items()}}
    if violations:
        return {"items": [], "applied": False, "violations": violations, "missing": [], "layout": summary}
    if dry_run:
        return {"items": [_item(o, "skipped") for o in ops], "applied": False, "violations": [], "missing": [],
                "layout": summary}

    # ledger first: every shard / host that is about to hold a rule (including scope points with conditional/>7 rules)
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
            if _needs_ledger_host(o["attachment"], o["want"], scope_points) and o["attachment"] not in hosts:
                hosts.append(o["attachment"])
        d["shards"] = shards
        d["hosts"] = hosts
        d["active"] = True
        return d
    cur_shards_doc = doc.get("shards") or {}
    cur_hosts_doc = set(doc.get("hosts") or ())
    needs_pre = any(
        (o["policy_id"] != base and o["policy_id"] not in (cur_shards_doc.get(o["attachment"]) or ()))
        or (_needs_ledger_host(o["attachment"], o["want"], scope_points) and o["attachment"] not in cur_hosts_doc)
        or not doc.get("active")
        for o in adds
    )
    if adds and needs_pre and not _mutate(ctx, _pre):
        # Never create an untracked orphan shard (or drop a source without its destination) when the pre-write ledger
        # mutation fails.
        return {"items": [_item(o, "failed", "ledger_update_failed") for o in ops], "applied": False,
                "violations": [], "missing": [], "layout": summary}
    base_adds = [o["attachment"] for o in adds if o["policy_id"] == base]
    if base_adds and not enforcers.ledger_update(ctx, add=base_adds):
        return {"items": [_item(o, "failed", "ledger_update_failed") for o in ops], "applied": False,
                "violations": [], "missing": [], "layout": summary}

    subtree: dict[str, set[str]] = {}
    for proj, ancs in hierarchy.items():
        for anc in ancs or ():
            subtree.setdefault(anc, set()).add(proj)
    for lap, tprojs in targets.items():
        if enforcers.attachment_project(lap) is None and tprojs:
            subtree.setdefault(lap, set()).update(tprojs)
    org_ap_all = enforcers.org_attachment(enforcers.configured_org_id(cfg))
    if org_ap_all and managed:
        subtree.setdefault(org_ap_all, set()).update(managed)

    cur_res_bytes = resource_bytes_limit(ctx, doc)
    prev_cov = getattr(client, "known_sa_coverage", None)
    client.known_sa_coverage = enforcers.build_sa_coverage(ctx, state, physical=physical, subtree=subtree, tkey=tkey)
    try:
        (results, learned_shard, learned_res_bytes, learned_foreign, learned_foreign_bytes,
         learned_foreign_rules, learned_foreign_meta, missing, extra_ops) = _execute_ops(
            ctx, client, ops, tkey, base=base, physical=physical, limit=limit, budget=budget,
            resource_bytes=cur_res_bytes, cached_foreign_meta=dict(doc.get("foreign_meta") or {}),
            prev_foreign_bytes=dict(doc.get("foreign_bytes") or {}), subtree=subtree,
            rule_capacity=rule_capacity, scope_points=scope_points,
        )
    finally:
        client.known_sa_coverage = prev_cov
    all_ops = list(ops) + list(extra_ops)
    has_failed = any(r.get("status") == "failed" for r in results)
    prev_foreign_map = doc.get("foreign") or {}
    prev_fbytes_map = doc.get("foreign_bytes") or {}
    prev_frules_map = doc.get("foreign_rules") or {}
    foreign_changed = (
        any(int(learned_foreign.get(ap) or 0) != int(prev_foreign_map.get(ap) or 0) for ap in learned_foreign)
        or any(int(learned_foreign_bytes.get(ap) or 0) != int(prev_fbytes_map.get(ap) or 0)
               for ap in learned_foreign_bytes)
        or any(int(learned_foreign_rules.get(ap) or 0) != int(prev_frules_map.get(ap) or 0)
               for ap in learned_foreign_rules)
    )
    shard_changed = bool(learned_shard and learned_shard < limit)
    res_bytes_changed = bool(learned_res_bytes and learned_res_bytes < cur_res_bytes)
    gone_exec = {
        (r["attachment"], r["policy_id"])
        for r in results
        if r.get("op") == "delete" and r.get("status") == "applied"
    }
    has_unreverted_bridge = any(
        o.get("is_bridge") and o.get("applied") and (o["attachment"], o["policy_id"]) not in gone_exec
        for o in extra_ops
    )
    needs_retry = bool(shard_changed or res_bytes_changed or foreign_changed
                       or (missing and has_failed) or has_unreverted_bridge)
    _post_ledger(ctx, all_ops, results, base, physical=physical, plan_hosts=plan.hosts,
                 packed_hosts=packed_hosts, scope_points=scope_points, client=client)
    _record_lifts(ctx, ops, results)
    if shard_changed or res_bytes_changed or foreign_changed:
        def _learn(d):
            if shard_changed or res_bytes_changed:
                ln = dict(d.get("learned") or {})
                if shard_changed:
                    cur = int(ln.get("shard_principals") or limit)
                    ln["shard_principals"] = max(dl.MIN_SHARD_PRINCIPALS, min(cur, learned_shard))
                if res_bytes_changed:
                    cur_b = int(ln.get("resource_bytes") or cur_res_bytes)
                    ln["resource_bytes"] = max(dl.MIN_RESOURCE_BYTES, min(cur_b, learned_res_bytes))
                d["learned"] = ln
            if learned_foreign or learned_foreign_bytes or learned_foreign_rules:
                fr = dict(d.get("foreign") or {})
                fb = dict(d.get("foreign_bytes") or {})
                frules = dict(d.get("foreign_rules") or {})
                fm = dict(d.get("foreign_meta") or {})
                for ap in set(learned_foreign) | set(learned_foreign_bytes) | set(learned_foreign_rules):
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
                    if ap in learned_foreign_rules:
                        rc = int(learned_foreign_rules[ap] or 0)
                        if rc > 0:
                            frules[ap] = rc
                        else:
                            frules.pop(ap, None)
                    if learned_foreign_meta.get(ap):
                        fm[ap] = learned_foreign_meta[ap]
                    elif ap in learned_foreign_meta:
                        fm.pop(ap, None)
                d["foreign"] = fr
                d["foreign_bytes"] = fb
                d["foreign_rules"] = frules
                d["foreign_meta"] = fm
            return d
        _mutate(ctx, _learn)
    if needs_retry and _attempt < MAX_APPLY_ATTEMPTS:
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
    reported_bad = {st.attachment for st in bad}
    extra_bad_items = [
        {"attachment": hap, "op": "none", "status": "failed",
         "error": physical[hap].error or "foreign_policy", "add": [], "remove": [], "count": 0}
        for hap in sorted((set(host_aps) | tracked_hosts) & set(physical))
        if hap not in reported_bad and (physical[hap].error or (hap in tracked_hosts and physical[hap].foreign))
    ]
    items = (results
             + [{"attachment": st.attachment, "op": "none", "status": "failed",
                 "error": st.error or "foreign_policy", "add": [], "remove": [], "count": 0} for st in bad]
             + extra_bad_items)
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


def _is_shrink_op(o: dict, tkey: str = "") -> bool:
    if o["op"] == "delete":
        return True
    if o["op"] == "create":
        return False
    if len(_principals_of(o["want"])) < len(_principals_of(o["have"])):
        return True
    return bool(tkey and _rules_estimated_bytes(o["want"], tkey) < _rules_estimated_bytes(o["have"], tkey))


def _is_grow_op(o: dict, tkey: str = "") -> bool:
    if o["op"] == "create":
        return True
    if o["op"] == "delete":
        return False
    if len(_principals_of(o["want"])) > len(_principals_of(o["have"])):
        return True
    return bool(tkey and _rules_estimated_bytes(o["want"], tkey) > _rules_estimated_bytes(o["have"], tkey))


def _op_coverage(rules: dict | None, ap: str, subtree: dict[str, set[str]]) -> set[tuple[str, str, str]]:
    """Exact set of (principal, service, project_scope) triples covered by `rules` attached to `ap`."""
    from . import enforcers
    pid = enforcers.attachment_project(ap)
    out: set[tuple[str, str, str]] = set()
    for (svcs, cond), ps in (rules or {}).items():
        if not ps or not svcs:
            continue
        if pid is not None:
            projs: tuple[str, ...] = (pid,)
        elif cond is None or cond[0] == "tagkey":
            sub = subtree.get(ap)
            projs = tuple(sub) if sub else ("__scope__:" + ap,)
        else:
            projs = tuple(cond[1])
        for p in ps:
            for s in svcs:
                for proj in projs:
                    out.add((p, s, proj))
    return out


def _run_phase(ctx, client, phase_ops: list, tkey: str, display: str, etags: dict, live_counts: dict,
               live_bytes: dict, lock: threading.Lock) -> list[tuple[dict, bool, object]]:
    """Runs different hosts in parallel; on any single host, deletes/shrinks finish BEFORE grows/creates, and grows
    on the same host run sequentially so live_counts/live_bytes stay exact if a 429 byte/principal limit is hit."""
    if not phase_ops:
        return []
    by_host: dict[str, list[dict]] = {}
    for o in phase_ops:
        by_host.setdefault(o["attachment"], []).append(o)

    def _run_host(host_ops: list[dict]) -> list[tuple[dict, bool, object]]:
        shrinks = [o for o in host_ops if _is_shrink_op(o, tkey)]
        grows = [o for o in host_ops if not _is_shrink_op(o, tkey)]
        out: list[tuple[dict, bool, object]] = []
        shrink_failed = False
        for o in shrinks:
            try:
                val = _write_one(ctx, client, o, tkey, display, etags, live_counts, live_bytes, lock)
                if not (isinstance(val, dict) and val.get("status") == "applied"):
                    shrink_failed = True
                out.append((o, True, val))
            except Exception as err:  # pylint: disable=broad-except
                shrink_failed = True
                out.append((o, False, err))
        for o in grows:
            eff_o = dict(o, phase=1, has_host_shrink=True) if (shrink_failed and _is_grow_op(o, tkey)) else o
            try:
                val = _write_one(ctx, client, eff_o, tkey, display, etags, live_counts, live_bytes, lock)
                out.append((o, True, val))
            except Exception as err:  # pylint: disable=broad-except
                out.append((o, False, err))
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


def _try_build_bridge_ops(
    ctx, client, blocked_host: str, bridge_triples: set[tuple[str, str, str]], *,
    base: str, tkey: str, physical: dict, live_rules: dict, etags: dict,
    limit: int, budget: int, scope_points: set[str],
    allow_same_host_staging: bool = False,
    reserved_shards: set[tuple[str, str]] | None = None,
) -> tuple[list[dict], list[dict]] | None:
    """Builds temporary make-before-break bridge op(s) covering `bridge_triples` plus matching DELETE revert op(s).

    Every temporary bridge ALWAYS uses brand-new, unused shard IDs (never modifying an existing or pending shard),
    so reverting the bridge (`DELETE`) can NEVER overwrite or race with any pending op.

    Candidate order:
      1. Single-host staging on `blocked_host` (when `allow_same_host_staging=True` for full-shard cycles)
      2. Single-project downward bridge on `project_ap(proj)` (cond=None, no tag needed)
      3. Common ancestor host covering all projects in `bridge_triples` (requires tag binding)
      4. Multi-project downward bridge: one fresh shard per `project_ap(pr)` for every `pr in projs` (cond=None)"""
    from . import enforcers
    reserved = set(reserved_shards or ())
    by_proj_p: dict[str, dict[str, set[str]]] = {}
    for p, s, pr in bridge_triples:
        if not pr or pr.startswith("__scope__:"):
            continue
        by_proj_p.setdefault(pr, {}).setdefault(p, set()).add(s)
    if not by_proj_p:
        return None
    projs = sorted(by_proj_p)
    hmap = ensure_hierarchy(ctx, projs, persist=True) if overflow_enabled(ctx) else hierarchy_map(layout_doc(ctx))
    org_ap = enforcers.org_attachment(enforcers.configured_org_id(ctx.config))
    tagged: set[str] | None = None
    doc = layout_doc(ctx)
    ids = dl.shard_ids(base, dl.MAX_SHARDS_PER_HOST)

    def _plan_fresh_shards_on_host(cand_ap: str, entries: dict[str, list[tuple[frozenset[str], object]]],
                                   *, allow_reserve: bool = False):
        """Plans brand-new unused shard(s) on `cand_ap` for `entries`, or returns None if `cand_ap` lacks room."""
        if cand_ap not in physical:
            physical[cand_ap] = read_host(ctx, client, cand_ap, base, ledger_shard_ids(doc, cand_ap))
        ahost = physical[cand_ap]
        if ahost.error or ahost.foreign:
            return None
        existing_shards: dict[str, dict] = {}
        existing_p_total = 0
        for (h_ap, pid), rules in live_rules.items():
            if h_ap == cand_ap and rules:
                existing_shards[pid] = {k: set(v) for k, v in rules.items() if v}
                existing_p_total += len(_principals_of(rules))
        for pid, sh in ahost.shards.items():
            if sh.exists and pid not in existing_shards and (cand_ap, pid) not in live_rules:
                existing_shards[pid] = {k: set(v) for k, v in sh.rules.items() if v}
                existing_p_total += len(_principals_of(sh.rules))
        # Prefer steady-state `capacity_for`; only when every host is at its reserve cap may a temporary bridge
        # (deleted before apply_layout returns) borrow physical headroom below 2,500 - foreign.
        if allow_reserve:
            foreign_n = int((doc.get("foreign") or {}).get(cand_ap) or 0)
            p_cap = max(0, dl.IAM_RESOURCE_PRINCIPAL_LIMIT - foreign_n)
        else:
            p_cap = capacity_for(ctx, cand_ap, doc)
        if existing_p_total + len(entries) > p_cap:
            return None
        cur_bytes = sum(_rules_estimated_bytes(r, tkey) for r in existing_shards.values())
        est_add_bytes = sum(
            dl.estimate_rule_bytes(svcs_f, cond, {p}, tkey)
            for p, rlist in entries.items() for svcs_f, cond in rlist
        )
        if cur_bytes + est_add_bytes > bytes_capacity_for(ctx, cand_ap, doc):
            return None
        # NEVER pick an existing shard OR any shard currently in `reserved` (pending ops / active reverts)!
        free_ids = [
            pid for pid in ids
            if pid not in existing_shards
            and not (ahost.shards.get(pid) and ahost.shards[pid].exists)
            and (cand_ap, pid) not in reserved
        ]
        shard_add: dict[str, dict] = {}
        idx = 0
        for p, rlist in sorted(entries.items()):
            placed = False
            while idx < len(free_ids):
                fpid = free_ids[idx]
                cand = shard_add.setdefault(fpid, {})
                ps_now = _principals_of(cand)
                test_rules = {k: set(v) for k, v in cand.items()}
                for svcs_f, cond in rlist:
                    test_rules.setdefault((svcs_f, cond), set()).add(p)
                if len(ps_now | {p}) <= limit and _rules_estimated_bytes(test_rules, tkey) <= budget:
                    for svcs_f, cond in rlist:
                        cand.setdefault((svcs_f, cond), set()).add(p)
                    placed = True
                    break
                idx += 1
            if not placed:
                return None
        shard_add = {pid: r for pid, r in shard_add.items() if r}
        if not shard_add:
            return None
        total_rules_after = sum(len(r) for r in existing_shards.values()) + sum(len(r) for r in shard_add.values())
        if total_rules_after > rule_capacity_for(ctx, cand_ap, doc):
            return None
        a_ops: list[dict] = []
        r_ops: list[dict] = []
        for pid, rules in sorted(shard_add.items()):
            a_ops.append({
                "attachment": cand_ap, "policy_id": pid,
                "op": "create", "want": rules, "have": {}, "etag": None,
                "is_bridge": True,
            })
            r_ops.append({
                "attachment": cand_ap, "policy_id": pid,
                "op": "delete", "want": {}, "have": rules, "etag": None,
                "is_bridge_revert": True,
            })
        return a_ops, r_ops

    def _commit_bridge_plan(a_ops: list[dict], r_ops: list[dict]):
        def _pre_bridge(d):
            shards = {k: list(v) for k, v in (d.get("shards") or {}).items()}
            hosts = list(d.get("hosts") or [])
            for bo in a_ops:
                if bo["policy_id"] != base:
                    lst = shards.setdefault(bo["attachment"], [])
                    if bo["policy_id"] not in lst:
                        lst.append(bo["policy_id"])
                if _needs_ledger_host(bo["attachment"], bo["want"], scope_points) and bo["attachment"] not in hosts:
                    hosts.append(bo["attachment"])
            d["shards"] = shards
            d["hosts"] = hosts
            d["active"] = True
            return d
        if not _mutate(ctx, _pre_bridge):
            return None
        base_b = [bo["attachment"] for bo in a_ops if bo["policy_id"] == base]
        if base_b and not enforcers.ledger_update(ctx, add=base_b):
            return None
        return a_ops, r_ops

    # Single-host candidates:
    candidates: list[tuple[str, bool]] = []   # (host_ap, use_tag_cond)
    if allow_same_host_staging:
        is_proj_host = enforcers.attachment_project(blocked_host) is not None
        candidates.append((blocked_host, not is_proj_host))
    if len(projs) == 1:
        pap = enforcers.project_attachment(projs[0])
        if pap and pap != blocked_host:
            candidates.append((pap, False))
    if overflow_enabled(ctx) and dl.valid_tag_key(tkey) and all(dl.valid_tag_value(pr) for pr in projs):
        common_ancs = None
        for pr in projs:
            ancs = list(hmap.get(pr) or ())
            if not ancs and org_ap:
                ancs = [org_ap]
            common_ancs = ancs if common_ancs is None else [a for a in common_ancs if a in ancs]
        for anc in (common_ancs or ()):
            if anc != blocked_host and (anc, True) not in candidates:
                candidates.append((anc, True))

    for allow_reserve in (False, True):
        for cand_ap, use_tag in candidates:
            if use_tag:
                if not (overflow_enabled(ctx) and dl.valid_tag_key(tkey) and all(dl.valid_tag_value(pr) for pr in projs)):
                    continue
                if tagged is None:
                    tagged = set(ensure_tags(ctx, projs))
                if not all(pr in tagged for pr in projs):
                    continue
            entries: dict[str, list[tuple[frozenset[str], object]]] = {}
            for pr, pmap in by_proj_p.items():
                cond = ("projects", frozenset([pr])) if use_tag else None
                for p, svcs in pmap.items():
                    entries.setdefault(p, []).append((frozenset(svcs), cond))
            planned = _plan_fresh_shards_on_host(cand_ap, entries, allow_reserve=allow_reserve)
            if planned is not None:
                return _commit_bridge_plan(*planned)

        # Multi-project downward bridge fallback: split across each project's own resource (cond=None, no tag needed!).
        if len(projs) >= 2:
            multi_apply: list[dict] = []
            multi_revert: list[dict] = []
            all_ok = True
            for pr in projs:
                pap = enforcers.project_attachment(pr)
                if not pap or pap == blocked_host:
                    all_ok = False
                    break
                entries_pr = {p: [(frozenset(svcs), None)] for p, svcs in by_proj_p[pr].items()}
                planned = _plan_fresh_shards_on_host(pap, entries_pr, allow_reserve=allow_reserve)
                if planned is None:
                    all_ok = False
                    break
                multi_apply.extend(planned[0])
                multi_revert.extend(planned[1])
            if all_ok and multi_apply:
                return _commit_bridge_plan(multi_apply, multi_revert)

    return None


def _execute_ops(ctx, client, ops: list, tkey: str, *, base: str = "", physical: dict | None = None,
                 limit: int = dl.DEFAULT_SHARD_PRINCIPALS, budget: int = dl.DEFAULT_SHARD_BYTES,
                 resource_bytes: int = dl.IAM_RESOURCE_BYTES_LIMIT, cached_foreign_meta: dict | None = None,
                 prev_foreign_bytes: dict | None = None, subtree: dict[str, set[str]] | None = None,
                 rule_capacity: dict[str, int] | None = None, scope_points: set[str] | None = None):
    from . import enforcers
    results = []
    learned_shard = 0
    learned_res_bytes = 0
    learned_foreign: dict = {}
    learned_foreign_bytes: dict = {}
    learned_foreign_rules: dict = {}
    learned_foreign_meta: dict = {}
    missing: set = set()
    extra_ops: list[dict] = []
    display = enforcers.DISPLAY_NAME
    base = base or enforcers.policy_id(ctx.config)
    cached_foreign_meta = dict(cached_foreign_meta or {})
    prev_foreign_bytes = dict(prev_foreign_bytes or {})
    subtree = dict(subtree or {})
    rule_capacity = dict(rule_capacity or {})
    scope_points = set(scope_points or ())
    physical_mut = dict(physical or {})
    etags: dict = {}
    live_counts: dict = {}
    live_bytes: dict = {}
    live_rules: dict[tuple[str, str], dict] = {}
    for hap, host in physical_mut.items():
        for pid, sh in host.shards.items():
            if sh.exists:
                live_counts[(hap, pid)] = len(sh.principals())
                live_bytes[(hap, pid)] = _rules_estimated_bytes(sh.rules, tkey)
                live_rules[(hap, pid)] = {k: set(v) for k, v in sh.rules.items() if v}
    lock = threading.Lock()
    measured_cache: dict[str, tuple[int | None, int | None, int | None, dict]] = {}

    def _record_resource_limit(ap: str, after: int, max_limit: int, ours_at_fail: int,
                               ours_bytes_at_fail: int, avg_entry_bytes: int):
        nonlocal learned_res_bytes
        if ap not in measured_cache:
            measured_cache[ap] = _measure_foreign_principals(ctx, ap, base, cached_foreign_meta.get(ap))
        exact_cnt, exact_bytes, exact_rules, meta = measured_cache[ap]
        if exact_cnt is not None:
            learned_foreign[ap] = exact_cnt
            learned_foreign_bytes[ap] = int(exact_bytes or 0)
            learned_foreign_rules[ap] = int(exact_rules or 0)
            learned_foreign_meta[ap] = meta
        # GCP IAM Deny v2 returns the exact same HTTP 429 QUOTA_EXCEEDED error both for >2,500 principals AND for
        # exceeding the undocumented ~300 KiB total serialized byte cap per resource (where after <= max_limit).
        byte_limit_hit = (after <= max_limit) or (exact_cnt is not None and ours_at_fail + exact_cnt <= max_limit)
        if byte_limit_hit:
            # Never shrink global resource_bytes when foreign policies could not be measured (e.g. transient list 429).
            if exact_bytes is not None:
                est_from_after = int(after) * max(50, int(avg_entry_bytes))
                total_bytes_at_fail = max(int(ours_bytes_at_fail) + int(exact_bytes), est_from_after)
                prev_fb = int(prev_foreign_bytes.get(ap) or 0)
                # Do not erode clean hosts' global resource_bytes if newly discovered foreign policy bytes explain 429.
                if not (exact_bytes > prev_fb and total_bytes_at_fail > int(resource_bytes)):
                    shrunk = max(dl.MIN_RESOURCE_BYTES, min(int(resource_bytes) - 10000, int(total_bytes_at_fail * 0.85)))
                    learned_res_bytes = shrunk if not learned_res_bytes else min(learned_res_bytes, shrunk)
        elif exact_cnt is None:
            learned_foreign[ap] = max(0, int(after) - int(ours_at_fail))

    # Compute moved coverage at exact (principal, service, project) granularity.
    # If any op targets an unresolved scope point (e.g. a folder whose hierarchy could not be fetched), conservatively
    # expand its subtree with all concrete projects touched by `ops` so MBB never bypasses ordering into the fast path.
    raw_cov: set[tuple[str, str, str]] = set()
    for o in ops:
        raw_cov |= _op_coverage(o["have"], o["attachment"], subtree)
        raw_cov |= _op_coverage(o["want"], o["attachment"], subtree)
    unresolved_scopes = {t[2][len("__scope__:"):] for t in raw_cov if t[2].startswith("__scope__:")}
    concrete_projs = {t[2] for t in raw_cov if not t[2].startswith("__scope__:")}
    if unresolved_scopes and concrete_projs:
        for sap in unresolved_scopes:
            subtree[sap] = set(concrete_projs) | {"__scope__:" + sap}
    gained_cov: set[tuple[str, str, str]] = set()
    lost_cov: set[tuple[str, str, str]] = set()
    for o in ops:
        hc = _op_coverage(o["have"], o["attachment"], subtree)
        wc = _op_coverage(o["want"], o["attachment"], subtree)
        gained_cov |= wc - hc
        lost_cov |= hc - wc
    moved_cov = gained_cov & lost_cov

    if not moved_cov:
        # Fast path: zero moved coverage -> single wave (shrinks before grows on each host, hosts in parallel).
        for o, ok, val in _run_phase(ctx, client, ops, tkey, display, etags, live_counts, live_bytes, lock):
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
            if val.get("status") == "skipped" and eff["op"] == "none" and eff.get("want") and eff.get("policy_id") == base:
                extra_ops.append(eff)
            results.append(_item(eff, val["status"], val.get("error")))
        return (results, learned_shard, learned_res_bytes, learned_foreign, learned_foreign_bytes,
                learned_foreign_rules, learned_foreign_meta, missing, extra_ops)

    # Topological multi-wave make-before-break executor:
    # An op is eligible to run in a wave ONLY when every moved (principal, service, project) triple it drops is
    # ALREADY covered by at least one other live shard (cov_count >= 2), guaranteeing INV-3 across every single write.
    cov_count: dict[tuple[str, str, str], int] = {}
    for (hap, _pid), rules in live_rules.items():
        for t in _op_coverage(rules, hap, subtree):
            if t in moved_cov:
                cov_count[t] = cov_count.get(t, 0) + 1

    def _apply_live_diff(ap: str, pid: str, prev_rules: dict | None, new_rules: dict | None) -> None:
        old_c = _op_coverage(prev_rules, ap, subtree) & moved_cov
        new_c = _op_coverage(new_rules, ap, subtree) & moved_cov
        for t in new_c - old_c:
            cov_count[t] = cov_count.get(t, 0) + 1
        for t in old_c - new_c:
            cov_count[t] = max(0, cov_count.get(t, 0) - 1)
        if new_rules:
            live_rules[(ap, pid)] = {k: set(v) for k, v in new_rules.items() if v}
        else:
            live_rules.pop((ap, pid), None)

    def _drop_missing_from_moved(new_missing: set[str]) -> None:
        if not new_missing:
            return
        to_rm = [t for t in moved_cov if t[0] in new_missing]
        for t in to_rm:
            moved_cov.discard(t)
            cov_count.pop(t, None)

    pending: list[dict] = [dict(o) for o in ops]
    bridge_reverts: list[dict] = []
    blocked_same_host: dict[tuple[str, str], dict] = {}
    union_failed: set[tuple[str, str]] = set()
    partial_union_steps: dict[tuple[str, str], int] = {}
    bridge_attempted_hosts: set[str] = set()
    stop_for_retry = False
    emitted_pending = False
    max_waves = max(32, len(ops) * 8 + 24)

    for _wave_idx in range(max_waves):
        if stop_for_retry or (not pending and not bridge_reverts):
            break
        wave_cov = dict(cov_count)
        wave: list[dict] = []
        still_pending: list[dict] = []
        wave_drops: set[tuple[str, str, str]] = set()
        for o in pending:
            key = (o["attachment"], o["policy_id"])
            if key in blocked_same_host:
                still_pending.append(o)
                continue
            cur_c = _op_coverage(o["have"], o["attachment"], subtree) & moved_cov
            want_c = _op_coverage(o["want"], o["attachment"], subtree) & moved_cov
            drops = cur_c - want_c
            if all(wave_cov.get(t, 0) >= 2 for t in drops):
                for t in drops:
                    wave_cov[t] -= 1
                wave_drops |= drops
                wave.append(dict(o, phase=1 if (want_c - cur_c) else 2, has_host_shrink=False, phase1_union=False))
            else:
                still_pending.append(o)
        # Only schedule a temporary bridge DELETE once NO remaining pending op still needs any of its triples
        # (neither dropping nor gaining) AND no op in the same parallel wave is dropping one of its triples.
        pending_moved: set[tuple[str, str, str]] = set()
        for o in still_pending:
            hc = _op_coverage(o["have"], o["attachment"], subtree) & moved_cov
            wc = _op_coverage(o["want"], o["attachment"], subtree) & moved_cov
            pending_moved |= (hc - wc) | (wc - hc)
        still_reverts: list[dict] = []
        for br in bridge_reverts:
            cur_c = _op_coverage(br["have"], br["attachment"], subtree) & moved_cov
            want_c = _op_coverage(br["want"], br["attachment"], subtree) & moved_cov
            drops = cur_c - want_c
            if not (drops & pending_moved) and not (drops & wave_drops) and all(wave_cov.get(t, 0) >= 2 for t in drops):
                for t in drops:
                    wave_cov[t] -= 1
                wave.append(dict(br, phase=2, has_host_shrink=False, phase1_union=False))
            else:
                still_reverts.append(br)
        # Any growing op on a host that still has an UNRUN shrink/delete (in `still_pending` or `still_reverts`)
        # MUST treat 429 resource_principal_limit as a transient same-host block (`phase1_limit`), never a hard abort.
        unrun_shrink_hosts = (
            {p["attachment"] for p in still_pending if _is_shrink_op(p, tkey)}
            | {br["attachment"] for br in still_reverts}
        )
        for idx_w, w in enumerate(wave):
            if _is_grow_op(w, tkey) and w["attachment"] in unrun_shrink_hosts:
                wave[idx_w] = dict(w, phase=1, has_host_shrink=True)

        if wave:
            pending = still_pending
            bridge_reverts = still_reverts
            made_progress = False
            for o, ok, val in _run_phase(ctx, client, wave, tkey, display, etags, live_counts, live_bytes, lock):
                key = (o["attachment"], o["policy_id"])
                is_revert = bool(o.get("is_bridge_revert"))
                if not ok or not isinstance(val, dict):
                    results.append(_item(o, "failed", enforcers._error_kind(val)))  # pylint: disable=protected-access
                    continue
                new_m = set(val.get("missing") or ())
                if new_m:
                    missing |= new_m
                    _drop_missing_from_moved(new_m)
                if val.get("phase1_limit"):
                    # Same-host grow blocked because a pending shrink on the same host holds slots.
                    # Never drop it into a parallel shrink-before-grow wave; retry after shrink or bridge!
                    if not is_revert:
                        pending.append(dict(o, has_host_shrink=False, phase1_union=False))
                        blocked_same_host[key] = val
                    continue
                if val.get("too_large"):
                    n = len(_principals_of(val.get("want", o["want"])))
                    shrunk = max(dl.MIN_SHARD_PRINCIPALS, int(n * 0.7))
                    learned_shard = shrunk if not learned_shard else min(learned_shard, shrunk)
                    results.append(_item(o, "failed", val.get("error")))
                    stop_for_retry = True
                    continue
                if val.get("over_limit") is not None:
                    _record_resource_limit(
                        o["attachment"], val["over_limit"], val.get("max_limit") or dl.IAM_RESOURCE_PRINCIPAL_LIMIT,
                        val.get("ours_now") or 0, val.get("ours_bytes_now") or 0, val.get("avg_entry_bytes") or 100,
                    )
                    results.append(_item(o, "failed", val.get("error")))
                    stop_for_retry = True
                    continue
                status = val.get("status")
                eff_op = val.get("op", o["op"])
                eff_want = val.get("want", o["want"])
                if status == "applied":
                    made_progress = True
                    _apply_live_diff(o["attachment"], o["policy_id"], o["have"], {} if eff_op == "delete" else eff_want)
                    if _is_shrink_op(o, tkey) or is_revert:
                        # Shrinking/deleting on this host freed slots; unblock any same-host grows waiting on it.
                        for bk in [k for k in blocked_same_host if k[0] == o["attachment"]]:
                            blocked_same_host.pop(bk, None)
                elif status == "skipped" and eff_op == "none":
                    if val.get("rebased_live") is not None:
                        _apply_live_diff(o["attachment"], o["policy_id"], o["have"], val["rebased_live"])
                    made_progress = True
                # Note: status == "pending" (done=False LRO) intentionally does NOT increment cov_count so
                # dependent source removals cannot run before the destination LRO commits!
                eff = dict(o, op=eff_op, want=eff_want)
                if is_revert or (status == "skipped" and eff_op == "none" and eff_want and eff.get("policy_id") == base):
                    extra_ops.append(eff)
                results.append(_item(eff, status, val.get("error")))
            if made_progress:
                continue
            if stop_for_retry:
                break

        # Deadlock breaker (no directly ready ops):
        # 1) Safe-shrink: drop ONLY entries from o["have"] whose triples are neither staying in o["want"] nor
        #    uncovered moved triples (frees shard slots/bytes without EVER dropping any staying or moved coverage!).
        safe_shrunk = False
        for idx_o, o in enumerate(pending):
            key = (o["attachment"], o["policy_id"])
            if key in blocked_same_host or not o["have"]:
                continue
            full_want_c = _op_coverage(o["want"], o["attachment"], subtree)
            kept_rules: dict = {}
            for rk, rps in o["have"].items():
                for p in rps:
                    p_cov = _op_coverage({rk: {p}}, o["attachment"], subtree)
                    need_keep = any((t in full_want_c) or (t in moved_cov and cov_count.get(t, 0) < 2) for t in p_cov)
                    if need_keep:
                        kept_rules.setdefault(rk, set()).add(p)
            if kept_rules and kept_rules != o["have"] and len(_principals_of(kept_rules)) <= limit:
                sop = dict(o, want=kept_rules, op="update", phase=2, has_host_shrink=False, phase1_union=False)
                res_s = _run_phase(ctx, client, [sop], tkey, display, etags, live_counts, live_bytes, lock)
                _, ok_s, val_s = res_s[0]
                if ok_s and isinstance(val_s, dict) and val_s.get("status") == "applied":
                    eff_s = val_s.get("want", kept_rules)
                    if eff_s != o["have"]:
                        _apply_live_diff(o["attachment"], o["policy_id"], o["have"], eff_s)
                        pending[idx_o] = dict(o, have=eff_s, op=("delete" if not o["want"] else "update"))
                        union_failed.discard(key)
                        for bk in [k for k in blocked_same_host if k[0] == o["attachment"]]:
                            blocked_same_host.pop(bk, None)
                        safe_shrunk = True
                        break
        if safe_shrunk:
            continue

        # 2) Try breaking a true dependency cycle via ONE temporary union op that fits (limit, budget, rules).
        #    Candidate order: (A) full union, (B) minimal moved-only union, (C) partial incremental union
        #    (adding as many gained moved principals as fit inside the shard so peers can safe-shrink in waves).
        broke_cycle = False
        for idx_o, o in enumerate(pending):
            key = (o["attachment"], o["policy_id"])
            if key in blocked_same_host or key in union_failed:
                continue
            cur_c = _op_coverage(o["have"], o["attachment"], subtree) & moved_cov
            want_c = _op_coverage(o["want"], o["attachment"], subtree) & moved_cov
            if not (want_c - cur_c):
                continue
            keep_rules: dict = {}
            for rk, rps in o["have"].items():
                for p in rps:
                    p_cov = _op_coverage({rk: {p}}, o["attachment"], subtree) & moved_cov
                    if any(cov_count.get(t, 0) < 2 and t not in want_c for t in p_cov):
                        keep_rules.setdefault(rk, set()).add(p)
            full_u = {k: set(v) for k, v in o["want"].items()}
            for rk, rps in keep_rules.items():
                full_u.setdefault(rk, set()).update(rps)
            min_u = {k: set(v) for k, v in o["have"].items()}
            gained_only = want_c - cur_c
            gained_by_p: dict[str, list] = {}
            for rk, rps in o["want"].items():
                for p in rps:
                    if _op_coverage({rk: {p}}, o["attachment"], subtree) & gained_only:
                        min_u.setdefault(rk, set()).add(p)
                        gained_by_p.setdefault(p, []).append(rk)
            other_rules = sum(len(r) for (hap, pid), r in live_rules.items()
                              if hap == o["attachment"] and pid != o["policy_id"])
            rcap_h = rule_capacity.get(o["attachment"], dl.IAM_RESOURCE_RULE_LIMIT)
            chosen_u = None
            is_partial = False
            for cand_u in (full_u, min_u):
                if cand_u == o["have"]:
                    continue
                if (len(_principals_of(cand_u)) <= limit
                        and _rules_estimated_bytes(cand_u, tkey) <= budget
                        and other_rules + len(cand_u) <= rcap_h):
                    chosen_u = cand_u
                    break
            if chosen_u is None and partial_union_steps.get(key, 0) < 24:
                part_u = {k: set(v) for k, v in o["have"].items()}
                for p in sorted(gained_by_p):
                    trial = {k: set(v) for k, v in part_u.items()}
                    for rk in gained_by_p[p]:
                        trial.setdefault(rk, set()).add(p)
                    if (len(_principals_of(trial)) <= limit
                            and _rules_estimated_bytes(trial, tkey) <= budget
                            and other_rules + len(trial) <= rcap_h):
                        part_u = trial
                if part_u != o["have"]:
                    chosen_u = part_u
                    is_partial = True
            if chosen_u is None:
                union_failed.add(key)
                continue
            uop = dict(o, want=chosen_u, op=("update" if o["op"] in ("update", "delete") else "create"),
                       phase=1, has_host_shrink=True, phase1_union=True)
            res_u = _run_phase(ctx, client, [uop], tkey, display, etags, live_counts, live_bytes, lock)
            _, ok_u, val_u = res_u[0]
            if ok_u and isinstance(val_u, dict) and val_u.get("status") == "applied":
                if is_partial:
                    partial_union_steps[key] = partial_union_steps.get(key, 0) + 1
                new_m = set(val_u.get("missing") or ())
                if new_m:
                    missing |= new_m
                    _drop_missing_from_moved(new_m)
                eff_u = val_u.get("want", chosen_u)
                if eff_u == o["have"]:
                    union_failed.add(key)
                    continue
                _apply_live_diff(o["attachment"], o["policy_id"], o["have"], eff_u)
                pending[idx_o] = dict(o, have=eff_u, op=("delete" if not o["want"] else "update"))
                broke_cycle = True
                break
            union_failed.add(key)
        if broke_cycle:
            continue

        # 3) Temporary bridge / staging shard to break either:
        #    (a) same-host full-2500 / 300 KiB repack deadlock (`blocked_same_host`), OR
        #    (b) full-shard cycle where no op's union fit inside its shard (`pending` still has cycle ops!).
        bridged = False
        bridge_targets: list[tuple[str, set[tuple[str, str, str]], bool, str]] = []
        for hap in sorted({k[0] for k in blocked_same_host}):
            if hap in bridge_attempted_hosts:
                continue
            b_triples: set[tuple[str, str, str]] = set()
            for o in pending:
                if o["attachment"] == hap and (o["attachment"], o["policy_id"]) not in blocked_same_host:
                    hc = _op_coverage(o["have"], hap, subtree) & moved_cov
                    wc = _op_coverage(o["want"], hap, subtree) & moved_cov
                    b_triples |= {t for t in (hc - wc) if cov_count.get(t, 0) < 2}
            if b_triples:
                bridge_targets.append((hap, b_triples, False, hap))
        if not bridge_targets and pending:
            # Cycle among full shards: try each pending op whose dropped uncovered triples are also gained by
            # another pending op (a true cycle edge — never bridge for a pending/failed LRO that isn't in `pending`!).
            pending_gains: set[tuple[str, str, str]] = set()
            for o in pending:
                hc = _op_coverage(o["have"], o["attachment"], subtree) & moved_cov
                wc = _op_coverage(o["want"], o["attachment"], subtree) & moved_cov
                pending_gains |= wc - hc
            for o in pending:
                key = (o["attachment"], o["policy_id"])
                if key in blocked_same_host:
                    continue
                hc = _op_coverage(o["have"], o["attachment"], subtree) & moved_cov
                wc = _op_coverage(o["want"], o["attachment"], subtree) & moved_cov
                cyc_drops = {t for t in (hc - wc) if cov_count.get(t, 0) < 2 and t in pending_gains}
                if cyc_drops:
                    mark = "cycle:%s:%s" % (o["attachment"], o["policy_id"])
                    if mark not in bridge_attempted_hosts:
                        bridge_targets.append((o["attachment"], cyc_drops, True, mark))
        reserved_now = {(o["attachment"], o["policy_id"]) for o in pending} | {
            (br["attachment"], br["policy_id"]) for br in bridge_reverts
        }
        for target_hap, b_triples, allow_staging, mark in bridge_targets:
            bridge_attempted_hosts.add(mark)
            built = _try_build_bridge_ops(
                ctx, client, target_hap, b_triples, base=base, tkey=tkey, physical=physical_mut,
                live_rules=live_rules, etags=etags, limit=limit, budget=budget, scope_points=scope_points,
                allow_same_host_staging=allow_staging, reserved_shards=reserved_now,
            )
            if not built:
                continue
            b_apply, b_revert = built
            b_res = _run_phase(ctx, client, b_apply, tkey, display, etags, live_counts, live_bytes, lock)
            revert_by_key = {(ro["attachment"], ro["policy_id"]): ro for ro in b_revert}
            all_b_ok = True
            applied_reverts: list[dict] = []
            for bo, bok, bval in b_res:
                bro = revert_by_key.get((bo["attachment"], bo["policy_id"]))
                if bok and isinstance(bval, dict) and bval.get("status") == "applied":
                    eff_bw = bval.get("want", bo["want"])
                    _apply_live_diff(bo["attachment"], bo["policy_id"], bo["have"], eff_bw)
                    extra_ops.append(dict(bo, op=bval.get("op", bo["op"]), want=eff_bw, applied=True))
                    if bro is not None:
                        applied_reverts.append(dict(bro, have=eff_bw))
                else:
                    all_b_ok = False
                    b_status = bval.get("status") if (bok and isinstance(bval, dict)) else "failed"
                    b_err = (bval.get("error") if (bok and isinstance(bval, dict))
                             else enforcers._error_kind(bval))  # pylint: disable=protected-access
                    eff_bw = bval.get("want", bo["want"]) if (bok and isinstance(bval, dict)) else bo["want"]
                    eff_op = bval.get("op", bo["op"]) if (bok and isinstance(bval, dict)) else bo["op"]
                    # Preserve pending LROs and ambiguous/unknown create failures (e.g. 503 after server commit)
                    # in the ledger so `_post_ledger` NEVER wipes a live or in-flight bridge shard as a phantom.
                    if (b_status == "pending" or not bok
                            or b_err in ("unavailable", "timeout", "network", "internal_error", "unknown")):
                        eff_bo = dict(bo, op=eff_op, want=eff_bw, keep_in_ledger=True)
                        extra_ops.append(eff_bo)
                        results.append(_item(eff_bo, b_status, b_err))
            bridge_reverts.extend(applied_reverts)
            if all_b_ok and applied_reverts:
                for bk in [k for k in blocked_same_host if k[0] == target_hap]:
                    blocked_same_host.pop(bk, None)
                bridged = True
                break
        if bridged:
            continue
        if blocked_same_host:
            for o in pending:
                key = (o["attachment"], o["policy_id"])
                if key in blocked_same_host:
                    results.append(_item(o, "failed", "resource_principal_limit_same_host"))
                else:
                    results.append(_item(o, "deferred", "mbb_producer_pending"))
            emitted_pending = True
            break

        # 4) Remaining ops are safely withheld (e.g., Phase-1 destination LRO still pending or failed).
        #    Record them as "deferred" (not omitted / not "skipped") so callers (e.g. caps.py break-glass cleanup)
        #    know enforcement did not complete yet.
        for o in pending:
            results.append(_item(o, "deferred", "mbb_producer_pending"))
        emitted_pending = True
        break

    if pending and not stop_for_retry and not emitted_pending:
        for o in pending:
            results.append(_item(o, "deferred", "mbb_max_waves"))

    # Best-effort cleanup of any now-safe temporary bridge shards if the wave loop stopped early (e.g., stop_for_retry).
    if bridge_reverts:
        rem_pending_moved: set[tuple[str, str, str]] = set()
        for o in pending:
            hc = _op_coverage(o["have"], o["attachment"], subtree) & moved_cov
            wc = _op_coverage(o["want"], o["attachment"], subtree) & moved_cov
            rem_pending_moved |= (hc - wc) | (wc - hc)
        safe_reverts: list[dict] = []
        cleanup_cov = dict(cov_count)
        for br in bridge_reverts:
            cur_c = _op_coverage(br["have"], br["attachment"], subtree) & moved_cov
            want_c = _op_coverage(br["want"], br["attachment"], subtree) & moved_cov
            drops = cur_c - want_c
            if not (drops & rem_pending_moved) and all(cleanup_cov.get(t, 0) >= 2 for t in drops):
                for t in drops:
                    cleanup_cov[t] -= 1
                safe_reverts.append(dict(br, phase=2, has_host_shrink=False, phase1_union=False))
        if safe_reverts:
            for br, bok, bval in _run_phase(ctx, client, safe_reverts, tkey, display, etags, live_counts,
                                            live_bytes, lock):
                if bok and isinstance(bval, dict):
                    status = bval.get("status")
                    eff_op = bval.get("op", br["op"])
                    eff_want = bval.get("want", br["want"])
                    if status == "applied":
                        _apply_live_diff(br["attachment"], br["policy_id"], br["have"],
                                         {} if eff_op == "delete" else eff_want)
                    eff = dict(br, op=eff_op, want=eff_want)
                    extra_ops.append(eff)
                    results.append(_item(eff, status, bval.get("error")))

    return (results, learned_shard, learned_res_bytes, learned_foreign, learned_foreign_bytes,
            learned_foreign_rules, learned_foreign_meta, missing, extra_ops)


def _strip_principal(want: dict, principal: str) -> dict:
    out = {}
    for k, ps in want.items():
        rem = set(ps) - {principal}
        if rem:
            out[k] = rem
    return out


def _rules_to_triples(rules: dict) -> set[tuple[str, str, object]]:
    out: set[tuple[str, str, object]] = set()
    for (svcs, cond), ps in (rules or {}).items():
        for p in ps:
            for s in svcs:
                out.add((p, s, cond))
    return out


def _triples_to_rules(triples: set[tuple[str, str, object]], missing_set: set[str], writable_fn) -> dict:
    by_pc: dict[tuple[str, object], set[str]] = {}
    for p, s, cond in triples:
        if p not in missing_set and writable_fn(p):
            by_pc.setdefault((p, cond), set()).add(s)
    out: dict = {}
    for (p, cond), svcs in by_pc.items():
        if svcs:
            out.setdefault((frozenset(svcs), cond), set()).add(p)
    return out


def _write_one(ctx, client, o: dict, tkey: str, display: str, etags: dict,
               live_counts: dict | None = None, live_bytes: dict | None = None,
               lock: threading.Lock | None = None) -> dict:
    from . import enforcers
    ap, pid = o["attachment"], o["policy_id"]
    cur_op = o["op"]
    orig_have = {k: set(v) for k, v in (o.get("have") or {}).items() if v}
    cur_want = {k: set(v) for k, v in (o.get("want") or {}).items() if v}
    base_triples = _rules_to_triples(orig_have)
    want_triples = _rules_to_triples(cur_want)
    added_triples = want_triples - base_triples
    removed_triples = base_triples - want_triples
    with lock if lock is not None else _NULL_LOCK:
        etag = etags.get((ap, pid), o.get("etag"))
    local_missing: list[str] = []
    rate_limit_tries = 0
    non_rl_tries = 0
    while True:
        if cur_op in ("update", "delete") and not etag:
            try:
                cur_live = client.get(ap, pid, fresh=True)
            except GcpError:
                cur_live = None
            else:
                if isinstance(cur_live, dict):
                    _, live_foreign = parse_shard(cur_live, pid, tkey, enforcers._deny_form)  # pylint: disable=protected-access
                    if live_foreign:
                        return {"status": "failed", "error": "foreign_policy", "missing": local_missing}
                    if cur_live.get("etag"):
                        etag = cur_live["etag"]
                elif cur_live is None:
                    if cur_op == "delete":
                        with lock if lock is not None else _NULL_LOCK:
                            if live_counts is not None:
                                live_counts.pop((ap, pid), None)
                            if live_bytes is not None:
                                live_bytes.pop((ap, pid), None)
                        return {"status": "applied", "op": cur_op, "want": cur_want, "missing": local_missing}
                    if orig_have:
                        cur_want = _triples_to_rules(added_triples, set(local_missing), enforcers.writable_form)
                        if not cur_want:
                            with lock if lock is not None else _NULL_LOCK:
                                if live_counts is not None:
                                    live_counts.pop((ap, pid), None)
                                if live_bytes is not None:
                                    live_bytes.pop((ap, pid), None)
                            return {"status": "skipped", "op": "none", "want": {}, "rebased_live": {},
                                    "missing": local_missing}
                    cur_op = "create"
        status_code = None
        rpc_code = None
        try:
            if cur_op == "delete":
                res = client.delete(ap, pid, etag=etag)
            else:
                pol = dl.build_shard_policy(cur_want, tag_key=tkey, display=display, etag=etag,
                                            permissions={s: enforcers.permissions_of(s, client.batch)
                                                         for s in enforcers.SERVICE_ORDER},
                                            service_order=enforcers.SERVICE_ORDER)
                res = client.create(ap, pid, pol) if (cur_op == "create" and not etag) else client.update(ap, pid, pol)
            if res.get("error") is None:
                resp = res.get("response") or {}
                new_etag = resp.get("etag")
                actual_op = cur_op
                actual_want = cur_want
                actual_status = "applied" if res.get("done") else "pending"
                wp = res.get("written_policy")
                if wp is not None and cur_op != "delete":
                    if not wp.get("rules"):
                        actual_want = {}
                        actual_op = "delete" if res.get("deleted") else "none"
                        if actual_op == "none":
                            actual_status = "skipped"
                    elif res.get("guarded_removed"):
                        w_sh, _ = parse_shard(wp, pid, tkey, enforcers._deny_form)  # pylint: disable=protected-access
                        actual_want = {k: set(v) for k, v in w_sh.rules.items() if v}
                with lock if lock is not None else _NULL_LOCK:
                    if new_etag:
                        etags[(ap, pid)] = new_etag
                    elif actual_op == "delete":
                        etags.pop((ap, pid), None)
                    if actual_op in ("delete", "none"):
                        if live_counts is not None:
                            live_counts.pop((ap, pid), None)
                        if live_bytes is not None:
                            live_bytes.pop((ap, pid), None)
                    else:
                        if live_counts is not None:
                            live_counts[(ap, pid)] = len(_principals_of(actual_want))
                        if live_bytes is not None:
                            live_bytes[(ap, pid)] = _rules_estimated_bytes(actual_want, tkey)
                return {"status": actual_status, "etag": new_etag,
                        "op": actual_op, "want": actual_want, "missing": local_missing}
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
                added_triples = {t for t in added_triples if t[0] != gone}
                removed_triples = {t for t in removed_triples if t[0] != gone}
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
        if kind not in (enforcers.RETRY_KINDS | enforcers.TRANSIENT_KINDS | {"not_found"}):
            return {"status": "failed", "error": kind, "missing": local_missing}
        if rate_limited:
            rate_limit_tries += 1
            if rate_limit_tries >= RATE_LIMIT_ATTEMPTS:
                return {"status": "failed", "error": kind, "missing": local_missing}
            client.sleep(min(60, 6 * rate_limit_tries))  # IAM policy writes: 10 / minute per caller project
        else:
            non_rl_tries += 1
            if non_rl_tries >= enforcers.WRITE_ATTEMPTS:
                return {"status": "failed", "error": kind, "missing": local_missing}
            client.sleep(enforcers.WRITE_BACKOFF_SECONDS[min(non_rl_tries - 1, len(enforcers.WRITE_BACKOFF_SECONDS) - 1)])
        try:
            cur = client.get(ap, pid, fresh=True)
        except GcpError:
            # Transient read failure (429/503/timeout): never treat as 404 Not Found; retry with current op/etag.
            continue
        prev_etag = etag
        cur_sh = None
        if isinstance(cur, dict):
            cur_sh, cur_foreign = parse_shard(cur, pid, tkey, enforcers._deny_form)  # pylint: disable=protected-access
            if cur_foreign:
                return {"status": "failed", "error": "foreign_policy", "missing": local_missing}
        etag = cur.get("etag") if isinstance(cur, dict) else None
        should_rebase = (
            (kind in enforcers.RETRY_KINDS)
            or (cur_sh is not None and etag != prev_etag)
            or (cur is None and bool(orig_have))
        )
        if cur is None:
            if cur_op == "delete":
                with lock if lock is not None else _NULL_LOCK:
                    if live_counts is not None:
                        live_counts.pop((ap, pid), None)
                    if live_bytes is not None:
                        live_bytes.pop((ap, pid), None)
                return {"status": "applied", "op": cur_op, "want": {}, "missing": local_missing}
            if cur_op == "update":
                if should_rebase:
                    cur_want = _triples_to_rules(added_triples, set(local_missing), enforcers.writable_form)
                    if not cur_want:
                        with lock if lock is not None else _NULL_LOCK:
                            if live_counts is not None:
                                live_counts.pop((ap, pid), None)
                            if live_bytes is not None:
                                live_bytes.pop((ap, pid), None)
                        return {"status": "skipped", "op": "none", "want": {}, "rebased_live": {},
                                "missing": local_missing}
                cur_op = "create"
        elif should_rebase and cur_sh is not None:
            # Re-apply only OUR triple-level delta on top of the freshly read shard so concurrent writers'
            # partial-service updates/unblocks are never lost or resurrected.
            live_rules_cur = {k: set(v) for k, v in (cur_sh.rules or {}).items() if v}
            live_triples = _rules_to_triples(live_rules_cur)
            merged_triples = (live_triples - removed_triples) | added_triples
            rebased_map = _triples_to_rules(merged_triples, set(local_missing), enforcers.writable_form)
            if len(_principals_of(rebased_map)) > dl.IAM_RESOURCE_PRINCIPAL_LIMIT:
                return {"status": "failed", "error": "invariant_violation", "missing": local_missing}
            cur_want = rebased_map
            if not cur_want:
                cur_op = "delete"
            else:
                cur_op = "update"
                if cur_want == live_rules_cur and not enforcers.batch_mismatch(cur_sh, client.batch):
                    with lock if lock is not None else _NULL_LOCK:
                        if etag:
                            etags[(ap, pid)] = etag
                        if live_counts is not None:
                            live_counts[(ap, pid)] = len(_principals_of(live_rules_cur))
                        if live_bytes is not None:
                            live_bytes[(ap, pid)] = _rules_estimated_bytes(live_rules_cur, tkey)
                    return {"status": "skipped", "op": "none", "want": live_rules_cur,
                            "rebased_live": live_rules_cur, "etag": etag, "missing": local_missing}
        elif cur_op == "create" and etag:
            cur_op = "update"


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


_NULL_LOCK = _NullLock()


def _post_ledger(ctx, ops: list, results: list, base: str, *, physical: dict | None = None,
                 plan_hosts: dict | None = None, packed_hosts: dict | None = None,
                 scope_points: set[str] | None = None, client=None) -> None:
    from . import enforcers
    scope_points = set(scope_points) if scope_points is not None else set(enforcers.attachment_points(ctx))
    def _is_empty_skipped(r: dict) -> bool:
        return (
            r.get("op") == "none"
            and r.get("status") == "skipped"
            and not r.get("want")
            and not r.get("rebased_live")
            and int(r.get("count") or 0) == 0
        )

    def _is_live_skipped(r: dict) -> bool:
        return (
            r.get("op") == "none"
            and r.get("status") == "skipped"
            and not _is_empty_skipped(r)
        )

    gone = {
        (r["attachment"], r["policy_id"])
        for r in results
        if (r.get("op") == "delete" and r.get("status") == "applied")
        or _is_empty_skipped(r)
    }
    live_skipped = {
        (r["attachment"], r["policy_id"])
        for r in results
        if _is_live_skipped(r)
    } - gone
    ok_writes = (
        {(r["attachment"], r["policy_id"]) for r in results
         if r.get("op") in ("create", "update") and r.get("status") in ("applied", "pending")}
        | live_skipped
        | {(o["attachment"], o["policy_id"]) for o in ops
           if o.get("is_bridge") and o.get("op") in ("create", "update")
           and (o.get("applied") or o.get("keep_in_ledger"))}
    ) - gone
    # A failed create with a transient/ambiguous error (e.g. 503 after server commit) must remain in the ledger
    # until a subsequent read confirms it is absent.
    ambiguous_creates = (
        {(r["attachment"], r["policy_id"])
         for r in results
         if r.get("op") == "create" and r.get("status") == "failed"
         and r.get("error") in ("unavailable", "timeout", "network", "internal_error", "unknown")}
        | {(o["attachment"], o["policy_id"])
           for o in ops
           if o.get("is_bridge") and o.get("keep_in_ledger")}
    ) - gone
    # Last successful rules written to each (ap, pid) in this run (handles bridge apply + revert cleanly).
    written_base_rules: dict[str, dict | None] = {}
    for o in ops:
        if o["policy_id"] == base:
            if (o["attachment"], base) in gone:
                written_base_rules[o["attachment"]] = None
            elif (o["attachment"], base) in ok_writes:
                written_base_rules[o["attachment"]] = o.get("want") or {}
    for r in results:
        if r.get("policy_id") == base and (r["attachment"], base) in live_skipped:
            live_r = r.get("rebased_live") or r.get("want")
            if live_r:
                written_base_rules[r["attachment"]] = live_r
    base_alive = (
        {ap for ap, rules in written_base_rules.items() if rules}
        | {ap for ap, pid in live_skipped if pid == base}
    )

    def _raw_phantom_shard(ap: str, pid: str) -> bool:
        if (ap, pid) in gone or (ap, pid) in ok_writes or (ap, pid) in ambiguous_creates:
            return False
        host_obj = (physical or {}).get(ap)
        if host_obj is None or host_obj.error:
            return False
        sh = host_obj.shards.get(pid)
        return not (sh is not None and sh.exists)

    def _base_rules_for(h: str) -> dict | None:
        if (h, base) in gone:
            return None
        if h in written_base_rules:
            return written_base_rules[h]
        host_obj = (physical or {}).get(h)
        if host_obj is not None:
            bsh = host_obj.shards.get(base)
            if bsh is not None and bsh.exists:
                return bsh.rules
        if packed_hosts and h in packed_hosts and packed_hosts[h].get(base):
            return packed_hosts[h][base]
        return (plan_hosts or {}).get(h)

    def _host_unverified(h: str) -> bool:
        if (h, base) in gone:
            return False
        if (h, base) in ambiguous_creates:
            return True
        host_obj = (physical or {}).get(h)
        return host_obj is None or bool(host_obj.error)

    doc = layout_doc(ctx)
    phantom_candidates = [
        (ap, p)
        for ap, plist in (doc.get("shards") or {}).items()
        for p in (plist or ())
        if _raw_phantom_shard(ap, p)
    ]
    confirmed_absent: set[tuple[str, str]] = set()
    if phantom_candidates:
        chk = client
        if chk is None and callable(getattr(ctx, "rest", None)):
            chk = enforcers.DenyPolicyClient(ctx, quota_waits=(), allow_stale_reuse=False)
        for ap, p in phantom_candidates:
            if chk is None:
                continue
            prev_stale = len(getattr(chk, "stale_reads", ()) or ())
            try:
                pol = chk.get(ap, p, fresh=True)
            except (GcpError, ValueError):
                continue
            if len(getattr(chk, "stale_reads", ()) or ()) > prev_stale:
                continue
            if pol is None:
                confirmed_absent.add((ap, p))
    has_phantom_shard = bool(confirmed_absent)
    has_stale_host = any(
        not [p for p in ((doc.get("shards") or {}).get(h) or ()) if (h, p) not in gone and (h, p) not in confirmed_absent]
        and not _host_unverified(h)
        and not _needs_ledger_host(h, _base_rules_for(h), scope_points)
        for h in (doc.get("hosts") or ())
    )
    if (not gone and not has_phantom_shard and not has_stale_host
            and not (doc.get("active") and not doc.get("shards") and not doc.get("hosts"))):
        return
    remaining_shards_holder: dict = {}

    def _mut(d):
        shards = {
            k: [p for p in v if (k, p) not in gone and (k, p) not in confirmed_absent]
            for k, v in (d.get("shards") or {}).items()
        }
        shards = {k: v for k, v in shards.items() if v}
        hosts = []
        for h in d.get("hosts") or []:
            if shards.get(h) or _host_unverified(h):
                hosts.append(h)
                continue
            b_rules = _base_rules_for(h)
            if _needs_ledger_host(h, b_rules, scope_points):
                hosts.append(h)
            elif h not in scope_points and h in base_alive and (h, base) not in gone:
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


def _effective_host_capacity(ctx, ap: str, doc: dict) -> int:
    """Usable principal capacity of one resource accounting for principal, byte, AND rule budgets."""
    p_cap = capacity_for(ctx, ap, doc)
    if p_cap <= 0:
        return 0
    if rule_capacity_for(ctx, ap, doc) <= 0:
        return 0
    b_cap = bytes_capacity_for(ctx, ap, doc)
    if b_cap < 300:
        return 0
    by_bytes = (b_cap * dl.IAM_RESOURCE_PRINCIPAL_LIMIT) // dl.IAM_RESOURCE_BYTES_LIMIT
    return min(p_cap, max(0, int(by_bytes)))


def _cached_ancestors(ctx, projects, doc: dict) -> dict:
    """Read-only hierarchy map (persisted ledger + short-cached live getAncestry for cold-start multi-tier accuracy)."""
    hmap = hierarchy_map(doc)
    missing = [p for p in dict.fromkeys(projects or ()) if config.valid_project(p) and p not in hmap]
    if not missing or not callable(getattr(ctx, "rest", None)):
        return hmap
    app = getattr(ctx, "app", None)
    cache = getattr(app, "cache", None) if app is not None else None
    to_fetch = []
    for p in missing[:25]:
        ck = ("deny_ancestry", p)
        if cache is not None:
            hit, val = cache.get(ck)
            if hit:
                if isinstance(val, list):
                    hmap[p] = list(val)
                continue
        to_fetch.append(p)
    if to_fetch:
        from . import enforcers

        def _fetch_anc(p: str) -> tuple[str, list[str] | None]:
            try:
                payload = ctx.rest("POST", "%s/projects/%s:getAncestry" % (CRM_V1, p),
                                   json_body={}, timeout=CACHED_ANCESTRY_CALL_TIMEOUT)
            except Exception:  # pylint: disable=broad-except
                return p, None
            raw_anc = (payload or {}).get("ancestor") if isinstance(payload, dict) else None
            if not isinstance(raw_anc, list) or not raw_anc:
                return p, None
            ancs = []
            for item in raw_anc:
                rid = (item or {}).get("resourceId") or {}
                kind, ident = rid.get("type"), str(rid.get("id") or "")
                if kind == "folder" and ident.isdigit():
                    ancs.append("%s/folders/%s" % (enforcers.CRM_SERVICE, ident))
                elif kind == "organization" and ident.isdigit():
                    ancs.append("%s/organizations/%s" % (enforcers.CRM_SERVICE, ident))
            return p, ancs

        if len(to_fetch) == 1:
            results = [_fetch_anc(to_fetch[0])]
        else:
            workers = min(MAX_CAPACITY_WORKERS, len(to_fetch))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-dc-anc") as pool:
                results = list(pool.map(_fetch_anc, to_fetch))
        for p, ancs in results:
            if ancs is None:
                if cache is not None:
                    cache.set(("deny_ancestry", p), None, 300)
            else:
                hmap[p] = ancs
                if cache is not None:
                    cache.set(("deny_ancestry", p), ancs, HIERARCHY_TTL)
    return hmap


def estimated_capacity(ctx, logical_ap: str) -> int:
    """People one logical attachment point can deny at once: its own resource + every ancestor usable for overflow
    (bounded by principal, byte, and rule budgets). An organization / folder point also counts the level below it:
    every managed project has its own resource, so the weakest path from the point down to a managed project bounds
    how many more people the projects can hold."""
    from . import enforcers
    doc = layout_doc(ctx)
    total = _effective_host_capacity(ctx, logical_ap, doc)
    pid = enforcers.attachment_project(logical_ap)
    managed = [p for p in dict.fromkeys(getattr(ctx, "all_projects", None) or ()) if config.valid_project(p)]
    hierarchy = _cached_ancestors(ctx, ([pid] if pid else managed), doc) if overflow_enabled(ctx) else hierarchy_map(doc)
    if pid is None:
        if not _overflow_flag(ctx):
            return total
        known_below = [p for p in managed if logical_ap in (hierarchy.get(p) or ())]
        if known_below:
            below = known_below
        elif not any(p in hierarchy for p in managed):
            below = managed
        else:
            below = []
        paths = []
        for proj in below:
            anc = list(hierarchy.get(proj) or ())
            mid = anc[:anc.index(logical_ap)] if logical_ap in anc else []
            mid = mid if (overflow_enabled(ctx) and _TAG_VALUE_RE.match(proj)) else []
            p_ap = enforcers.project_attachment(proj)
            paths.append(_effective_host_capacity(ctx, p_ap, doc)
                         + sum(_effective_host_capacity(ctx, a, doc) for a in mid))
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
                total += _effective_host_capacity(ctx, anc, doc)
        return total
    if not overflow_enabled(ctx) or not _TAG_VALUE_RE.match(pid):
        return total
    ancestors = hierarchy.get(pid)
    if ancestors is None:
        org_ap = enforcers.org_attachment(enforcers.configured_org_id(ctx.config))
        ancestors = [org_ap] if (org_ap and org_ap != logical_ap) else []
    for anc in ancestors:
        total += _effective_host_capacity(ctx, anc, doc)
    return total


def identity_ok(p) -> bool:
    return identity.person_key(p) is not None
