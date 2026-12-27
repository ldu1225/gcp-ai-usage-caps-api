"""IAM Deny v2 enforcement with per-service selective blocking and strict safety invariants.

Manages ONE deny policy per attachment point (projects, folders, or organization) with a fixed
prefix (`gcp-ai-caps-`). Inside that policy, up to 3 rules map cleanly to the selectable AI services:
  - `antigravity`       -> `businessaicode.googleapis.com/locations.generateContent`
  - `gemini_platform`         -> `aiplatform.googleapis.com/endpoints.predict`
  - `gemini_enterprise` -> `discoveryengine.googleapis.com/assistants.assist`

This allows blocking user A on `["antigravity"]` while blocking user B on
`["antigravity", "gemini_platform", "gemini_enterprise"]` inside one managed deny policy, while keeping:
- Foreign policy protection (never modifies policies with unexpected rules, conditions, exceptions,
  non-person principals, or unknown permissions)
- IAM v2 2,500 denied-principal capacity limit enforcement (Gate G6)
- ETag optimistic concurrency retry, LRO polling, and deleted/missing principal graceful handling.

Multi-project: every managed project (or the folder / organization scope) is an attachment point. A block can apply
to ALL attachment points (default) or only to selected projects (`projects: [...]`) - e.g. a user assigned to several
projects who overspends in one project is suspended only there. Desired state is therefore computed per attachment
point (`per_attachment` in `plan` / `apply`).
"""

from __future__ import annotations

import copy
import dataclasses
import logging
import random
import re
import time
import urllib.parse
from dataclasses import dataclass, field

from .. import config, identity
from ..gcp import GcpError, log_safe
from ..store import dict_field, list_field

LOG = logging.getLogger("usage_caps_api.enforcers")

IAM_V2 = "https://iam.googleapis.com/v2"
CRM_SERVICE = "cloudresourcemanager.googleapis.com"
DENY_PRINCIPAL_LIMIT = 2500
DENY_WARN_AT = 2000

SERVICE_PERMISSIONS = {
    "antigravity": "businessaicode.googleapis.com/locations.generateContent",
    "gemini_platform": "aiplatform.googleapis.com/endpoints.predict",
    "gemini_enterprise": "discoveryengine.googleapis.com/assistants.assist",
}
# Creating a batch prediction job is a separate permission: a caller denied `endpoints.predict` can still run paid batch
# jobs (measured). Added to the Gemini Platform rules only while the policy setting `block_batch_prediction` is on: a
# 1.8.x Enforcer Job treats a policy that names this permission as foreign and stops working on it.
BATCH_PERMISSION = "aiplatform.googleapis.com/batchPredictionJobs.create"
BATCH_SERVICE = "gemini_platform"
PERMISSION_TO_SERVICE = dict({v: k for k, v in SERVICE_PERMISSIONS.items()}, **{BATCH_PERMISSION: BATCH_SERVICE})
KNOWN_PERMISSIONS = frozenset(PERMISSION_TO_SERVICE)
SERVICE_ORDER = ("antigravity", "gemini_platform", "gemini_enterprise")

DISPLAY_NAME = "GCP AI Usage Caps API (managed)"
POLICY_PREFIX = "gcp-ai-caps-"
DEFAULT_POLICY_ID = "gcp-ai-caps-managed"
OPS = ("create", "update", "delete", "none")
SOURCE = "api:iam.denypolicies"
POLL_SECONDS = 1
DEFAULT_POLLS = 5
REQUEST_TIMEOUT = 30
APPLY_BATCH = 8
RETRY_KINDS = frozenset(("conflict", "precondition"))
TRANSIENT_KINDS = frozenset(("unavailable", "timeout", "network"))
# Writes: an etag conflict (412 / 409 ABORTED: a concurrent writer) is retried with a live re-read and a rebase of OUR
# delta up to WRITE_ATTEMPTS times, with jittered backoff; a 429 / 5xx on the write itself backs off and retries.
WRITE_ATTEMPTS = 5
WRITE_BACKOFF_SECONDS = (0.5, 1.0, 2.0, 4.0)
READ_RETRIES = 2
READ_RETRY_SECONDS = 1
# 429 RESOURCE_EXHAUSTED on IAM v2 policy reads (per-project read quota): exponential backoff with jitter.
QUOTA_WAIT_SECONDS = (5, 10, 20, 40)          # Enforcer Job (no client waiting)
HTTP_QUOTA_WAIT_SECONDS = (1, 2, 4, 8, 15)    # API requests (~30 s worst case)
# Previews read every policy once. Giving up before the quota minute is over would answer "cannot be determined", and the
# console then refuses the change.
PREVIEW_QUOTA_WAIT_SECONDS = (1, 2, 4, 8, 15, 15, 20)
QUOTA_JITTER = 0.5
DENY_CACHE_TTL = 45.0
# While the IAM read quota is under pressure (a 429 within DENY_QUOTA_COOLDOWN seconds), fresh=True reads younger than
# DENY_FRESH_FLOOR are served from the cache: status polling (?fresh=true every few seconds across every attachment
# point) must not burn the quota that POST /v1/caps/enforce (gate G1) needs. Without quota pressure fresh=True stays a
# live read. Writes drop the cache entry, so a read after a write is always live.
DENY_FRESH_FLOOR = 10.0
# Read-only clients (status GETs such as GET /v1/caps/users?fresh=true): on a 429 they return the last good read
# immediately instead of the ~30 s HTTP backoff (live: 6 attachment points x 429 backoff = 33 s responses), and while
# the read quota is under pressure (a 429 within DENY_QUOTA_COOLDOWN) fresh=True reuses a read younger than
# DENY_READ_REUSE seconds. Without quota pressure fresh=True stays a live read (documented contract: it shows a write
# made by the separate Enforcer Job process). Writes in this process refresh the cache with their result and
# _invalidate_caps_caches drops it, so a read right after a write is still current. Enforcement / write paths
# (default clients) keep the 10 s floor and the full retry schedule.
DENY_READ_REUSE = 15.0
READ_ONLY_QUOTA_WAIT_SECONDS = (1, 2)
DENY_QUOTA_COOLDOWN = 60.0
_QUOTA_PRESSURE = {"at": None}   # monotonic time of the last 429; None = never (monotonic can be < cooldown on a fresh container)
# Last successfully read policy, used only when a read stays rate limited after every retry (planning is still safe:
# writes carry the etag and a stale etag fails with a conflict that triggers a live re-read).
DENY_LAST_GOOD_TTL = 300.0
MISSING_PRINCIPAL_RE = re.compile(r"principal specified by member \((principal://[^)\s]+)\) was not found")
MAX_MISSING_PRINCIPALS = 25
SCOPE_COLLECTIONS = {"folder": "folders", "organization": "organizations"}
RPC_KINDS = {
    3: "invalid", 4: "timeout", 5: "not_found", 6: "conflict", 7: "denied", 8: "unavailable",
    9: "precondition", 10: "conflict", 13: "unavailable", 14: "unavailable", 16: "denied",
}

_ATTACHMENT_RE = re.compile(
    r"cloudresourcemanager\.googleapis\.com/(?:organizations/[0-9]{1,30}"
    r"|folders/[0-9]{1,30}|projects/[a-z0-9][a-z0-9.:\-]{4,99})"
)
_SEGMENT = r"[A-Za-z0-9._~%:\-]+"
_OPERATION_RE = re.compile(r"policies/%s/%s/%s/operations/%s" % ((_SEGMENT,) * 4))
_RULE_KEYS = frozenset(("denyRule", "description"))
_DENY_LISTS = ("deniedPrincipals", "deniedPermissions")


def policy_id(cfg: dict) -> str:
    val = ((cfg or {}).get("caps") or {}).get("deny_policy_id")
    if isinstance(val, str) and config.DENY_POLICY_ID_RE.fullmatch(val):
        return val
    return DEFAULT_POLICY_ID


MAX_PROJECT_DENY_ATTACHMENTS = 25
ORG_DENY_PROBE_OK_TTL = 300.0
ORG_DENY_PROBE_FAIL_TTL = 300.0
_NO_PREFETCH = object()


def configured_org_id(cfg: dict) -> str:
    """Numeric organization ID from hub.org_id, workspace.org_id, or organization scope_ids ('' when unset)."""
    hub = (cfg or {}).get("hub") or {}
    ws = (cfg or {}).get("workspace") or {}
    candidates = [hub.get("org_id"), ws.get("org_id")]
    if str(ws.get("scope_type") or "").strip().lower() == "organization":
        candidates.extend(ws.get("scope_ids") or ())
    for raw in candidates:
        sid = str(raw or "").strip().removeprefix("organizations/")
        if sid and config.SCOPE_ID_RE.match(sid):
            return sid
    return ""


def org_attachment(org_id: str) -> str | None:
    sid = str(org_id or "").strip().removeprefix("organizations/")
    if not (sid and config.SCOPE_ID_RE.match(sid)):
        return None
    point = "%s/organizations/%s" % (CRM_SERVICE, sid)
    return point if _ATTACHMENT_RE.fullmatch(point) else None


def _probe_org_deny(ctx, org_ap: str) -> tuple[bool, object]:
    """Probes whether IAM Deny v2 is readable on `organizations/<ORG_ID>`.

    - 200 OK or 404 NOT_FOUND -> readable (True), cached for 300s (returns prefetched policy/None for 0 duplicate GETs).
    - 403/401 denied or 400 invalid -> not granted (False), negative-cached for 300s so callers fall back cleanly to
      bounded project attachment points without spamming 403s.
    - 429 / transient errors -> keep single org attachment active (True) rather than amplifying across 25 projects.
    """
    pid = policy_id(getattr(ctx, "config", None) or {})
    app = getattr(ctx, "app", None)
    cache = getattr(app, "cache", None) if app is not None else None
    pkey = ("org_deny_probe", org_ap, pid)
    if cache is not None:
        hit, cached = cache.get(pkey)
        if hit:
            return bool(cached), _NO_PREFETCH
        for ck in (("deny_policy", org_ap, pid), ("deny_policy_last_good", org_ap, pid)):
            chit, _ = cache.get(ck)
            if chit:
                cache.set(pkey, True, ORG_DENY_PROBE_OK_TTL)
                return True, _NO_PREFETCH
    rest_fn = getattr(ctx, "rest", None)
    if not callable(rest_fn):
        return False, _NO_PREFETCH
    url = _policy_url(org_ap, pid)
    try:
        payload = rest_fn("GET", url, timeout=REQUEST_TIMEOUT)
    except GcpError as err:
        if err.kind == "not_found":
            if cache is not None:
                cache.set(pkey, True, ORG_DENY_PROBE_OK_TTL)
            return True, None
        if err.kind in ("denied", "invalid"):
            if cache is not None:
                cache.set(pkey, False, ORG_DENY_PROBE_FAIL_TTL)
            LOG.info("org IAM deny probe unavailable on %s (%s); falling back to bounded project attachments "
                     "(cached %ds)", org_ap, err.kind, int(ORG_DENY_PROBE_FAIL_TTL))
            return False, _NO_PREFETCH
        if err.status == 429:
            _QUOTA_PRESSURE["at"] = time.monotonic()
        return True, _NO_PREFETCH
    except Exception as err:  # pylint: disable=broad-except
        LOG.debug("org IAM deny probe skipped (%s)", type(err).__name__)
        return False, _NO_PREFETCH
    if cache is not None:
        cache.set(pkey, True, ORG_DENY_PROBE_OK_TTL)
    return True, (payload if isinstance(payload, dict) else {})


def _active_cap_rule_projects(ctx) -> set[str]:
    """Projects targeted by active user/group cap rules, blocks, suspensions, policy defaults, or project caps."""
    out: set[str] = set()
    caps_cfg = (getattr(ctx, "config", None) or {}).get("caps") or {}
    for p in (caps_cfg.get("project_defaults") or {}):
        pid = str(p or "").strip().lower()
        if config.valid_project(pid):
            out.add(pid)
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "load"):
        return out
    try:
        pdoc, _ = store.load("policy")
        pol = dict_field(pdoc, "policy", doc_name="policy")
        for p in dict_field(pol, "project_defaults", doc_name="policy"):
            pid = str(p or "").strip().lower()
            if config.valid_project(pid):
                out.add(pid)
    except Exception:  # pylint: disable=broad-except
        pass
    try:
        udoc, _ = store.load("user_caps")
        if isinstance(udoc, dict):
            for section in ("blocks", "rules", "suspensions", "group_blocks", "group_rules"):
                for rec in dict_field(udoc, section, doc_name="user_caps").values():
                    if not isinstance(rec, dict):
                        continue
                    if isinstance(rec.get("projects"), list):
                        for p in rec["projects"]:
                            pid = str(p or "").strip().lower()
                            if config.valid_project(pid):
                                out.add(pid)
                    if isinstance(rec.get("project_caps"), dict):
                        for p in rec["project_caps"]:
                            pid = str(p or "").strip().lower()
                            if config.valid_project(pid):
                                out.add(pid)
            bg = dict_field(udoc, "pending_breakglass_restores", doc_name="user_caps")
            for ps in dict_field(bg, "projects", doc_name="user_caps").values():
                if isinstance(ps, list):
                    for p in ps:
                        pid = str(p or "").strip().lower()
                        if config.valid_project(pid):
                            out.add(pid)
            for p in list_field(bg, "extra_projects", doc_name="user_caps"):
                pid = str(p or "").strip().lower()
                if config.valid_project(pid):
                    out.add(pid)
    except Exception:  # pylint: disable=broad-except
        pass
    try:
        cdoc, _ = store.load("project_caps")
        if isinstance(cdoc, dict):
            for p in dict_field(cdoc, "projects", doc_name="project_caps"):
                pid = str(p or "").strip().lower()
                if config.valid_project(pid):
                    out.add(pid)
            for p in list_field(cdoc, "active_deny_projects", doc_name="project_caps"):
                pid = str(p or "").strip().lower()
                if config.valid_project(pid):
                    out.add(pid)
    except Exception:  # pylint: disable=broad-except
        pass
    return out


def resolve_attachment_points(ctx, *, prefetched: dict | None = None, meta: dict | None = None) -> list[str]:
    cfg = ctx.config
    ws = cfg.get("workspace") or {}
    caps = cfg.get("caps") or {}
    mode = str(caps.get("deny_attachment") or "projects").strip().lower()
    collection = SCOPE_COLLECTIONS.get(ws.get("scope_type"))
    if mode == "scope" and collection:
        raw = ws.get("scope_ids") or ()
        ids = list(dict.fromkeys(str(v).strip() for v in raw if config.SCOPE_ID_RE.match(str(v).strip())))
        if ids:
            return ["%s/%s/%s" % (CRM_SERVICE, collection, sid) for sid in ids]
    raw_projects = [p for p in dict.fromkeys(ctx.all_projects or ()) if config.valid_project(p)]
    org_id = configured_org_id(cfg)
    want_org = bool(org_id) and (
        mode == "auto"
        or (mode == "projects" and len(raw_projects) > MAX_PROJECT_DENY_ATTACHMENTS)
    )
    if want_org:
        org_ap = org_attachment(org_id)
        if org_ap:
            usable, val = _probe_org_deny(ctx, org_ap)
            if usable:
                if prefetched is not None and val is not _NO_PREFETCH:
                    prefetched[org_ap] = val
                return [org_ap]
    if len(raw_projects) > MAX_PROJECT_DENY_ATTACHMENTS:
        allowed_set = set(raw_projects)
        hub = str(ws.get("project_id") or getattr(ctx, "project", "") or "").strip().lower()
        active_projects = sorted(_active_cap_rule_projects(ctx) & allowed_set)
        explicit_projects = [str(p or "").strip().lower() for p in (ws.get("projects") or ())]
        keep: list[str] = []
        seen_k: set[str] = set()

        def _add_keep(pid: str):
            if config.valid_project(pid) and pid in allowed_set and pid not in seen_k:
                seen_k.add(pid)
                keep.append(pid)

        # Keep hub + active cap/rule projects + explicit managed projects, strictly capped <= 25.
        _add_keep(hub)
        for p in active_projects:
            _add_keep(p)
        for p in explicit_projects:
            _add_keep(p)
        selected = keep[:MAX_PROJECT_DENY_ATTACHMENTS] if keep else raw_projects[:MAX_PROJECT_DENY_ATTACHMENTS]
        omitted = len(raw_projects) - len(selected)
        if omitted > 0:
            selected_set = set(selected)
            omitted_ids = [p for p in raw_projects if p not in selected_set]
            LOG.warning("deny_attachment=%s covers %d of %d workspace projects (%d omitted); "
                        "grant org IAM Deny roles and use DENY_ATTACHMENT=auto or scope for organization-wide enforcement",
                        mode, len(selected), len(raw_projects), omitted)
            if meta is not None:
                meta["incomplete_coverage"] = True
                meta["total_projects"] = len(raw_projects)
                meta["selected_projects"] = len(selected)
                meta["omitted_projects"] = omitted
                meta["omitted_project_ids"] = omitted_ids[:25]
            warn_fn = getattr(ctx, "warn", None)
            if callable(warn_fn):
                warn_fn("iam_deny", "incomplete_deny_coverage",
                        "deny_attachment=%s covers %d of %d managed projects (%d omitted); grant org IAM Deny roles "
                        "and use DENY_ATTACHMENT=auto or scope for organization-wide enforcement."
                        % (mode, len(selected), len(raw_projects), omitted))
        raw_projects = selected
    out, seen = [], set()
    for pid in raw_projects:
        point = "%s/projects/%s" % (CRM_SERVICE, pid)
        if _ATTACHMENT_RE.fullmatch(point) and point not in seen:
            seen.add(point)
            out.append(point)
    return out


def attachment_points(ctx) -> list[str]:
    return resolve_attachment_points(ctx)


# ---------------------------------------------------------------------------
# Deny ledger: every attachment point this service has written managed rules to (WS3-07)
# ---------------------------------------------------------------------------
# Reconciliation used to read only the scope attachment points + the project points of CURRENT records. A project
# point whose last record was removed (project-scoped user / group block -> unblock), but whose deny rule survived
# (concurrent Enforcer runs, a 429 on the lift read, a crash between write and record update) was never read again:
# the entry stayed forever while every status view said "unblocked". The ledger remembers every point that received
# a managed rule; reconciliation always reads it (plus every managed project when there are few enough) and removes
# any rule no current record justifies. A point leaves the ledger only once its managed policy is gone.

LEDGER_DOC = "deny_ledger"
LIFT_MARK_TTL = 900.0           # seconds a removal marker is kept (status: enforcement_status="restoring")


def _ledger_doc(ctx) -> dict:
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "load"):
        return {}
    try:
        doc, _ = store.load(LEDGER_DOC)
    except Exception:  # pylint: disable=broad-except
        return {}
    return doc if isinstance(doc, dict) else {}


def ledger_points(ctx) -> list[str]:
    """Attachment points recorded as holding (or having held) managed user deny rules, within the allowlist."""
    raw = list_field(_ledger_doc(ctx), "attachments", doc_name=LEDGER_DOC)
    if not raw:
        return []
    allowed = set(allowed_attachments(ctx))
    return [ap for ap in dict.fromkeys(a for a in raw if isinstance(a, str)) if ap in allowed]


def lift_markers(ctx, now: float | None = None) -> dict[str, dict]:
    """{person_key: {"at": epoch, "attachments": [...]}} for deny entries removed within LIFT_MARK_TTL."""
    now = time.time() if now is None else now
    out = {}
    for person, rec in dict_field(_ledger_doc(ctx), "lifts", doc_name=LEDGER_DOC).items():
        if isinstance(rec, dict) and isinstance(rec.get("at"), (int, float)) and now - rec["at"] < LIFT_MARK_TTL:
            out[person] = rec
    return out


def ledger_update(ctx, *, add=(), remove=(), lifted: dict | None = None, now: float | None = None) -> bool:
    """Records attachment points written (add), points whose managed policy is gone (remove) and people whose deny
    entries were just removed (lifted: {person_key: [attachment points]}). Returns True on success or no-op, False when
    the store mutation failed."""
    add = [a for a in dict.fromkeys(add or ()) if isinstance(a, str)]
    remove = {a for a in (remove or ()) if isinstance(a, str)} - set(add)
    lifted = {p: list(v or ()) for p, v in (lifted or {}).items() if p}
    if not (add or remove or lifted):
        return True
    store = getattr(ctx, "store", None)
    if store is None or not hasattr(store, "mutate"):
        return True
    now = time.time() if now is None else now
    cur = _ledger_doc(ctx)
    have = set(a for a in list_field(cur, "attachments", doc_name=LEDGER_DOC) if isinstance(a, str))
    if not lifted and set(add) <= have and not (remove & have):
        return True

    def _mut(doc):
        pts = [a for a in list_field(doc, "attachments", doc_name=LEDGER_DOC) if isinstance(a, str) and a not in remove]
        pts += [a for a in add if a not in pts]
        doc["attachments"] = pts
        lifts = {p: r for p, r in dict_field(doc, "lifts", doc_name=LEDGER_DOC).items()
                 if isinstance(r, dict) and isinstance(r.get("at"), (int, float)) and now - r["at"] < LIFT_MARK_TTL}
        for person, aps in lifted.items():
            lifts[person] = {"at": now, "attachments": sorted(set(aps))}
        doc["lifts"] = lifts
        return doc

    try:
        store.mutate(LEDGER_DOC, _mut)
        return True
    except Exception:  # pylint: disable=broad-except
        LOG.warning("deny ledger update failed")
        return False


def reconcile_points(ctx, *, for_enforcement: bool = False) -> list[str]:
    """Attachment points to read IN ADDITION to the scope points so that a stale managed rule can be found anywhere
    this service may have written one: every ledger point, and - for enforcement runs - every managed project (up to
    MAX_PROJECT_DENY_ATTACHMENTS; above that the hub, since the ledger already covers every point written)."""
    scope = set(attachment_points(ctx))
    allowed = set(allowed_attachments(ctx))
    pts = list(ledger_points(ctx))
    if for_enforcement:
        projects = [p for p in dict.fromkeys(ctx.all_projects or ()) if config.valid_project(p)]
        if len(projects) > MAX_PROJECT_DENY_ATTACHMENTS:
            ws = (getattr(ctx, "config", None) or {}).get("workspace") or {}
            hub = str(ws.get("project_id") or getattr(ctx, "project", "") or "").strip().lower()
            projects = [hub] if config.valid_project(hub) else []
        pts += [ap for ap in (project_attachment(p) for p in projects) if ap]
    return [ap for ap in dict.fromkeys(pts) if ap not in scope and ap in allowed]


def project_attachment(pid: str) -> str | None:
    if not config.valid_project(pid):
        return None
    point = "%s/projects/%s" % (CRM_SERVICE, pid)
    return point if _ATTACHMENT_RE.fullmatch(point) else None


def attachment_project(ap: str) -> str | None:
    prefix = "%s/projects/" % CRM_SERVICE
    return ap[len(prefix):] if isinstance(ap, str) and ap.startswith(prefix) else None


def allowed_attachments(ctx) -> list[str]:
    """Scope attachment points + a project attachment point for every managed project (project-scoped blocks)."""
    out = list(attachment_points(ctx))
    for pid in ctx.all_projects or ():
        point = project_attachment(pid)
        if point and point not in out:
            out.append(point)
    return out


def _checked_id(pid: str) -> str:
    if not (isinstance(pid, str) and config.DENY_MANAGED_ID_RE.fullmatch(pid)):
        raise ValueError("deny policy id must start with %s and be at most 63 characters" % POLICY_PREFIX)
    return pid


def _collection_url(ap: str) -> str:
    if not (isinstance(ap, str) and _ATTACHMENT_RE.fullmatch(ap)):
        raise ValueError("invalid deny attachment point")
    return "%s/policies/%s/denypolicies" % (IAM_V2, urllib.parse.quote(ap, safe=""))


def _policy_url(ap: str, pid: str) -> str:
    return "%s/%s" % (_collection_url(ap), _checked_id(pid))


def _valid_operation(name) -> bool:
    if not (isinstance(name, str) and len(name) <= 1024 and _OPERATION_RE.fullmatch(name)):
        return False
    return ".." not in name and "%2e" not in name.lower() and "." not in name.split("/")


def permissions_of(service: str, batch: bool | None) -> list[str]:
    out = [SERVICE_PERMISSIONS[service]]
    if batch and service == BATCH_SERVICE:
        out.append(BATCH_PERMISSION)
    return out


def batch_marks(rules) -> tuple[bool, bool]:
    """(some Gemini Platform rule names the batch permission, some does not) for a stored policy's rules."""
    named = unnamed = False
    for rule in rules if isinstance(rules, list) else ():
        perms = ((rule.get("denyRule") or {}).get("deniedPermissions") if isinstance(rule, dict) else None) or ()
        if BATCH_PERMISSION in perms:
            named = True
        elif SERVICE_PERMISSIONS[BATCH_SERVICE] in perms:
            unnamed = True
    return named, unnamed


def batch_mismatch(st, batch: bool | None) -> bool:
    """True when a stored policy or shard does not follow the setting. `batch` None = setting unknown, never rewrite."""
    if batch is None:
        return False
    return bool(st.batch_unnamed) if batch else bool(st.batch_named)


def batch_setting(ctx) -> bool:
    """The policy setting `block_batch_prediction` as stored now."""
    if getattr(ctx, "store", None) is None or not hasattr(ctx.store, "load"):
        return False
    from . import caps as caps_svc
    return caps_svc.effective_policy(ctx).get("block_batch_prediction") is True


def _deny_form(value) -> bool:
    """True for a principal URI this service writes: a person or a service account, by syntax only.

    Whether the identity is protected, or whether service accounts are subjects right now, is deliberately not asked
    here. Both can change after a denial was written. Asking made the whole policy look foreign, which stopped
    blocking and unblocking for everyone until somebody repaired the policy by hand. What may be WRITTEN is decided in
    `_desired_by_attachment`, `protection.filter_desired` and `protection.guard_policy`."""
    if not isinstance(value, str):
        return False
    found = identity.parse(value)
    return bool(found is not None and found.kind in (identity.GOOGLE_USER, identity.WORKFORCE,
                                                     identity.SERVICE_ACCOUNT, identity.AGENT)
                and identity.principal_uri(value) == value)


def writable_form(value) -> bool:
    """`_deny_form`, and never a built-in protected identity."""
    return (_deny_form(value) and identity.builtin_protection(value) is None
            and identity.parse(value).kind != identity.AGENT)


def normalize_desired_map(desired) -> dict[str, frozenset[str]]:
    """Normalizes {principal_uri: iterable_of_services} into canonical {principal_uri: frozenset(services)}."""
    out: dict[str, frozenset[str]] = {}
    for principal, svcs in (desired or {}).items():
        clean_svcs = frozenset(s for s in (svcs or ()) if s in SERVICE_PERMISSIONS)
        if clean_svcs:
            out[str(principal)] = clean_svcs
    return out


def by_service_map(desired_by_principal: dict[str, frozenset[str]]) -> dict[str, frozenset[str]]:
    """Inverts {principal: {services}} into {service: frozenset(principals)} for non-empty services."""
    grouped: dict[str, set[str]] = {}
    for principal, svcs in (desired_by_principal or {}).items():
        for svc in svcs:
            if svc in SERVICE_PERMISSIONS:
                grouped.setdefault(svc, set()).add(principal)
    return {svc: frozenset(grouped[svc]) for svc in SERVICE_ORDER if grouped.get(svc)}


# ---------------------------------------------------------------------------
# IAM v2 Client
# ---------------------------------------------------------------------------

class LeaseLostError(GcpError):
    """Raised immediately before an IAM Deny write when the execution has lost its enforcer lease."""

    def __init__(self, message: str = "Enforcer lease lost; halting IAM Deny write."):
        super().__init__("lease_lost", status=409, message=message)


class DenyPolicyClient:
    def __init__(self, ctx, *, sleep=time.sleep, polls: int = DEFAULT_POLLS, quota_waits=None, read_only: bool = False,
                 allow_stale_reuse: bool = True, lease_lost=None):
        self.ctx = ctx
        self.sleep = sleep
        self.polls = max(0, int(polls))
        self.read_only = bool(read_only)
        self.allow_stale_reuse = bool(allow_stale_reuse)
        self.lease_lost = lease_lost
        self.stale_reads: list[str] = []   # attachment points served from the last good read (429)
        self.withheld: set[str] = set()    # principals removed from a write by the protection guard
        self.batch: bool | None = None     # write Gemini Platform rules with the batch permission (set by apply)
        self.known_sa_coverage = None      # optional predicate(uri, perm, ap, cond_expr) -> bool for unreadable guard
        if quota_waits is None:
            if getattr(ctx, "simulation", False) is True:
                quota_waits = PREVIEW_QUOTA_WAIT_SECONDS
            elif self.read_only:
                quota_waits = READ_ONLY_QUOTA_WAIT_SECONDS
            else:
                quota_waits = QUOTA_WAIT_SECONDS if getattr(ctx, "deny_quota_patience", False) is True else HTTP_QUOTA_WAIT_SECONDS
        self.quota_waits = tuple(quota_waits)

    def _cache(self):
        app = getattr(self.ctx, "app", None)
        cache = getattr(app, "cache", None) if app is not None else None
        if cache is None:
            return None, 0.0
        cfg = getattr(self.ctx, "config", None) or {}
        srv_ttl = (cfg.get("server") or {}).get("cache_ttl_seconds")
        if srv_ttl is not None and float(srv_ttl) <= 0:
            return None, 0.0
        ttl = min(DENY_CACHE_TTL, float(srv_ttl)) if srv_ttl is not None else DENY_CACHE_TTL
        return cache, ttl

    def _ckey(self, ap: str, pid: str):
        return ("deny_policy", ap, pid)

    def _lkey(self, ap: str, pid: str):
        return ("deny_policy_last_good", ap, pid)

    def _cache_put(self, ap: str, pid: str, value):
        cache, ttl = self._cache()
        if cache is not None and ttl > 0:
            entry = {"v": copy.deepcopy(value), "t": time.monotonic()}
            cache.set(self._ckey(ap, pid), entry, ttl)
            cache.set(self._lkey(ap, pid), copy.deepcopy(entry), max(ttl, DENY_LAST_GOOD_TTL))

    def _cache_drop(self, ap: str, pid: str):
        cache, _ = self._cache()
        if cache is not None:
            cache.delete(self._ckey(ap, pid))
            cache.delete(self._lkey(ap, pid))

    @staticmethod
    def _entry(cache, key):
        hit, entry = cache.get(key)
        if hit and isinstance(entry, dict) and "v" in entry and "t" in entry:
            return entry
        return None

    def get(self, ap: str, pid: str, *, fresh: bool = False) -> dict | None:
        shared = getattr(self.ctx.app, "deny_reads", None) if getattr(self.ctx, "simulation", False) is True else None
        if shared is not None:      # previews only (policy_preview.DenyReads)
            return shared.get(self, ap, pid, lambda: self._get(ap, pid, fresh=fresh))
        return self._get(ap, pid, fresh=fresh)

    def _get(self, ap: str, pid: str, *, fresh: bool) -> dict | None:
        cache, ttl = self._cache()
        ckey = self._ckey(ap, pid)
        if cache is not None and ttl > 0:
            entry = self._entry(cache, ckey)
            now = time.monotonic()
            at = _QUOTA_PRESSURE["at"]
            pressure = at is not None and now - at < DENY_QUOTA_COOLDOWN
            # Only read-only status clients reuse a recent read on fresh=True under quota pressure;
            # enforcement/write clients (read_only=False) MUST always read live on fresh=True.
            if entry is not None and (not fresh or (self.read_only and self.allow_stale_reuse
                                                    and pressure and now - entry["t"] < DENY_READ_REUSE)):
                return copy.deepcopy(entry["v"])
        url = _policy_url(ap, pid)
        quota_tries = transient_tries = 0
        while True:
            try:
                payload = self.ctx.rest("GET", url, timeout=REQUEST_TIMEOUT)
            except GcpError as err:
                if err.kind == "not_found":
                    self._cache_put(ap, pid, None)
                    return None
                if err.status == 429:
                    _QUOTA_PRESSURE["at"] = time.monotonic()
                if err.status == 429 and self.read_only and cache is not None:
                    last = self._entry(cache, self._lkey(ap, pid))
                    if last is not None:
                        LOG.info("deny policy read rate limited; status read served from the last good read (%.0fs old)",
                                 time.monotonic() - last["t"])
                        self.stale_reads.append(ap)
                        return copy.deepcopy(last["v"])
                if err.status == 429 and quota_tries < len(self.quota_waits):
                    self.sleep(self.quota_waits[quota_tries] + random.uniform(0, QUOTA_JITTER))
                    quota_tries += 1
                    continue
                if err.status == 429 and cache is not None:
                    last = self._entry(cache, self._lkey(ap, pid))
                    if last is not None:
                        LOG.warning("deny policy read still rate limited after %d retries; using the last good read "
                                    "(%.0fs old)", quota_tries, time.monotonic() - last["t"])
                        self.stale_reads.append(ap)
                        return copy.deepcopy(last["v"])
                if err.kind in TRANSIENT_KINDS and transient_tries < READ_RETRIES:
                    transient_tries += 1
                    self.sleep(READ_RETRY_SECONDS * transient_tries)
                    continue
                raise
            val = payload if isinstance(payload, dict) else {}
            self._cache_put(ap, pid, val)
            return copy.deepcopy(val)

    def _guarded_info(self, ap: str, pid: str, policy: dict) -> tuple[dict, set[str]]:
        """The policy without identities that are protected at this moment (services/protection.py), plus removed."""
        if pid == PROJECT_CAP_POLICY_ID:
            return policy, set()       # denies public:all; protected identities are its exceptionPrincipals
        from . import protection
        clean, removed = protection.guard_policy(self, ap, pid, policy)
        self.withheld.update(removed)
        return clean, removed

    def _guarded(self, ap: str, pid: str, policy: dict) -> dict:
        return self._guarded_info(ap, pid, policy)[0]

    def _check_lease(self) -> None:
        ev = self.lease_lost if self.lease_lost is not None else getattr(self.ctx, "lease_lost", None)
        if ev is not None and (ev.is_set() if hasattr(ev, "is_set") else bool(ev() if callable(ev) else ev)):
            raise LeaseLostError()

    def create(self, ap: str, pid: str, policy: dict) -> dict:
        self._check_lease()
        policy, removed = self._guarded_info(ap, pid, policy)
        if not policy.get("rules"):
            out = {"name": None, "done": True, "error": None, "response": None, "written_policy": policy}
            if removed:
                out["guarded_removed"] = sorted(removed)
            return out
        self._check_lease()
        self._cache_drop(ap, pid)
        op = self.ctx.rest("POST", _collection_url(ap), json_body=policy,
                           params={"policyId": _checked_id(pid)}, timeout=REQUEST_TIMEOUT)
        res = self.wait(op)
        if res["done"] and res["error"] is None and isinstance(res["response"], dict) and res["response"].get("etag"):
            self._cache_put(ap, pid, res["response"])
        res["written_policy"] = policy
        if removed:
            res["guarded_removed"] = sorted(removed)
        return res

    def update(self, ap: str, pid: str, policy: dict) -> dict:
        self._check_lease()
        had_rules = bool(policy.get("rules"))
        policy, removed = self._guarded_info(ap, pid, policy)
        if had_rules and not policy.get("rules"):
            dres = self.delete(ap, pid, etag=policy.get("etag"))
            dres["written_policy"] = policy
            dres["deleted"] = True
            if removed:
                dres["guarded_removed"] = sorted(removed)
            return dres
        self._check_lease()
        self._cache_drop(ap, pid)
        res = self.wait(self.ctx.rest("PUT", _policy_url(ap, pid), json_body=policy, timeout=REQUEST_TIMEOUT))
        if res["done"] and res["error"] is None and isinstance(res["response"], dict) and res["response"].get("etag"):
            self._cache_put(ap, pid, res["response"])
        res["written_policy"] = policy
        if removed:
            res["guarded_removed"] = sorted(removed)
        return res

    def delete(self, ap: str, pid: str, etag: str | None = None) -> dict:
        self._check_lease()
        self._cache_drop(ap, pid)
        params = {"etag": etag} if etag else None
        res = self.wait(self.ctx.rest("DELETE", _policy_url(ap, pid), params=params, timeout=REQUEST_TIMEOUT))
        if res["done"] and res["error"] is None:
            self._cache_put(ap, pid, None)
        return res

    def wait(self, op) -> dict:
        current = op if isinstance(op, dict) else {}
        name = current.get("name") if isinstance(current.get("name"), str) else None
        polls = 0
        while current.get("done") is not True and current.get("error") is None and polls < self.polls:
            if not _valid_operation(name):
                break
            self.sleep(POLL_SECONDS)
            polls += 1
            try:
                fresh = self.ctx.rest("GET", "%s/%s" % (IAM_V2, name), timeout=REQUEST_TIMEOUT)
            except GcpError as err:
                if err.kind in TRANSIENT_KINDS:
                    continue
                break
            if isinstance(fresh, dict):
                current = fresh
        err = current.get("error")
        resp = current.get("response")
        return {
            "name": name,
            "done": current.get("done") is True,
            "error": err if isinstance(err, dict) else None,
            "response": resp if isinstance(resp, dict) else None,
        }


# ---------------------------------------------------------------------------
# State reading & foreign policy detection
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AttachmentState:
    attachment: str
    exists: bool = False
    by_principal: dict = field(default_factory=dict)  # {principal_uri: frozenset(services)}
    etag: str | None = None
    error: str | None = None
    foreign: bool = False
    deleted: frozenset = field(default_factory=frozenset)   # plain URIs IAM shows as `deleted:...?uid=`
    batch_named: bool = False
    batch_unnamed: bool = False

    @property
    def principals(self) -> frozenset[str]:
        return frozenset(self.by_principal.keys())


@dataclass
class DenyState:
    attachments: list[AttachmentState] = field(default_factory=list)
    # Best-effort reconcile points that could not be read (429 / denied / foreign): not part of the plan, reported.
    skipped: list = field(default_factory=list)
    # Physical layout (shards per resource, tag-conditioned overflow hosts) once deny_capacity is active, else None.
    physical: dict | None = None
    # True when >25 managed projects were truncated because org IAM Deny was unavailable/unset.
    incomplete_coverage: bool = False
    omitted_projects: int = 0
    omitted_project_ids: tuple = field(default_factory=tuple)

    def _usable(self) -> list[AttachmentState]:
        return [st for st in self.attachments if st.error is None and not st.foreign]

    def _global_usable(self) -> list[AttachmentState]:
        """Scope-level (organization/folder) attachments when present, else all usable project attachments.

        In org/folder/auto mode, global blocks live on `organizations/<id>` (or `folders/<id>`) while project-scoped
        rules attach to `projects/<pid>`. Intersecting across the extra `projects/<pid>` points would falsely erase
        every global block from `services_by_person` whenever any project-scoped block coexists."""
        usable = self._usable()
        scope_level = [st for st in usable if attachment_project(st.attachment) is None]
        return scope_level if scope_level else usable

    @property
    def readable(self) -> bool:
        return bool(self.attachments) and all(st.error is None and not st.foreign for st in self.attachments)

    @property
    def principals(self) -> frozenset[str]:
        usable = self._global_usable()
        return frozenset.intersection(*(st.principals for st in usable)) if usable else frozenset()

    @property
    def services_by_person(self) -> dict[str, frozenset[str]]:
        """{person_key: frozenset(services denied across global attachment points)}."""
        usable = self._global_usable()
        if not usable:
            return {}
        out: dict[str, frozenset[str]] = {}
        all_p = set().union(*(st.principals for st in usable))
        for p in all_p:
            pkey = identity.person_key(p)
            if not pkey:
                continue
            svcs = set(SERVICE_ORDER)
            for st in usable:
                svcs &= set(st.by_principal.get(p) or ())
            if svcs:
                out[pkey] = frozenset(svcs)
        return out

    @property
    def by_attachment(self) -> dict[str, AttachmentState]:
        return {st.attachment: st for st in self.attachments}

    def services_at(self, ap: str) -> dict[str, frozenset[str]]:
        """{person_key: services} denied at one usable attachment point."""
        st = self.by_attachment.get(ap)
        if st is None or st.error is not None or st.foreign:
            return {}
        out = {}
        for p, svcs in st.by_principal.items():
            pkey = identity.person_key(p)
            if pkey and svcs:
                out[pkey] = frozenset(svcs)
        return out

    def projects_by_person(self) -> dict[str, dict[str, frozenset[str]]]:
        """{person_key: {project_id: services}} for project attachment points (project-scoped view)."""
        out: dict[str, dict[str, frozenset[str]]] = {}
        for st in self._usable():
            pid = attachment_project(st.attachment)
            if not pid:
                continue
            for pkey, svcs in self.services_at(st.attachment).items():
                out.setdefault(pkey, {})[pid] = svcs
        return out

    def deleted_people(self) -> set[str]:
        """Person keys whose entry IAM marks as deleted at any point that was read."""
        uris = set().union(*(st.deleted for st in self.attachments)) if self.attachments else set()
        for host in (self.physical or {}).values():
            for sh in host.shards.values():
                uris |= set(getattr(sh, "deleted", None) or ())
        return {key for key in (identity.cleanup_key(u) for u in uris) if key}

    def forget(self, people) -> None:
        """Treats the `deleted:` entries of `people` as absent, so the next write names the account again. Used when an
        account was deleted and created anew under the same address: IAM keeps the old entry bound to the old uid."""
        people = set(people or ())
        if not people:
            return

        def gone(uri) -> bool:
            return identity.cleanup_key(uri) in people

        self.attachments = [
            st if not any(gone(u) for u in st.deleted) else dataclasses.replace(
                st, by_principal={p: s for p, s in st.by_principal.items() if not (p in st.deleted and gone(p))},
                deleted=frozenset(u for u in st.deleted if not gone(u)))
            for st in self.attachments]
        for host in (self.physical or {}).values():
            for sh in host.shards.values():
                drop = {u for u in (getattr(sh, "deleted", None) or ()) if gone(u)}
                if drop:
                    sh.deleted -= drop
                    for ps in sh.rules.values():
                        ps -= drop

    def principals_by_person(self) -> dict[str, str]:
        """{lowercase_person_key: exact_case_deny_uri} for workforce principals already present in live deny state."""
        out: dict[str, str] = {}
        for st in self._usable():
            for uri in (st.by_principal or ()):
                pkey = identity.person_key(uri)
                if pkey and identity.is_workforce_key(pkey):
                    preferred = identity.prefer_workforce_uri(out.get(pkey), uri, person=pkey)
                    if preferred:
                        out[pkey] = preferred
        for host in (self.physical or {}).values():
            if host.error or host.foreign:
                continue
            for sh in host.shards.values():
                for ps in (sh.rules or {}).values():
                    for uri in ps:
                        pkey = identity.person_key(uri)
                        if pkey and identity.is_workforce_key(pkey):
                            preferred = identity.prefer_workforce_uri(out.get(pkey), uri, person=pkey)
                            if preferred:
                                out[pkey] = preferred
        return out

    def max_principals(self) -> int:
        return max((len(st.principals) for st in self._usable()), default=0)


def live_form(principals) -> tuple[list[str], set[str]]:
    """(principals with `deleted:` entries turned into their plain form, the plain forms that were deleted)."""
    plain, gone = [], set()
    for p in principals:
        restored = identity.deleted_principal(p)
        if restored:
            gone.add(restored)
        plain.append(restored or p)
    return plain, gone


def _state_of(ap: str, policy: dict) -> AttachmentState:
    etag = policy.get("etag") if isinstance(policy.get("etag"), str) else None
    rules = policy.get("rules") or []
    # Legacy single-policy format writes up to 3 per-service rules; sharded base policies group by service subset
    # (up to 2^len(SERVICE_ORDER) - 1 = 7 non-empty subsets of KNOWN_PERMISSIONS).
    max_rules = (1 << len(SERVICE_ORDER)) - 1
    foreign = not isinstance(rules, list) or len(rules) > max_rules
    by_p: dict[str, set[str]] = {}
    deleted: set[str] = set()
    for rule in (rules if isinstance(rules, list) else ()):
        deny = rule.get("denyRule") if isinstance(rule, dict) else None
        if not isinstance(deny, dict) or any(v for k, v in rule.items() if k not in _RULE_KEYS):
            foreign = True
            continue
        r_principals, r_perms = set(), set()
        for k, v in deny.items():
            if k not in _DENY_LISTS:
                foreign = foreign or bool(v)
            elif isinstance(v, list) and all(isinstance(item, str) for item in v):
                if k == "deniedPrincipals":
                    plain, gone = live_form(v)
                    r_principals.update(plain)
                    deleted |= gone
                else:
                    r_perms.update(v)
            elif v:
                foreign = True
        if not r_perms <= KNOWN_PERMISSIONS or not all(_deny_form(p) for p in r_principals):
            foreign = True
            continue
        r_services = {PERMISSION_TO_SERVICE[perm] for perm in r_perms if perm in PERMISSION_TO_SERVICE}
        for p in r_principals:
            by_p.setdefault(p, set()).update(r_services)
    frozen_map = {p: frozenset(svcs) for p, svcs in by_p.items() if svcs}
    named, unnamed = batch_marks(rules)
    return AttachmentState(ap, exists=True, by_principal=frozen_map, etag=etag, foreign=foreign,
                           deleted=frozenset(deleted), batch_named=named, batch_unnamed=unnamed)


def _error_kind(err) -> str:
    if isinstance(err, GcpError):
        return err.kind
    if isinstance(err, ValueError):
        return "invalid"
    return "internal_error"


def _read_one(client: DenyPolicyClient, ap: str, pid: str, *, fresh: bool = False) -> AttachmentState:
    try:
        pol = client.get(ap, pid, fresh=fresh)
    except (GcpError, ValueError) as err:
        return AttachmentState(ap, error=_error_kind(err))
    return AttachmentState(ap) if pol is None else _state_of(ap, pol)


def read_state(ctx, *, attachments=None, client: DenyPolicyClient | None = None, fresh: bool = False,
               existing_physical: dict | None = None) -> DenyState:
    prefetched: dict = {}
    resolve_meta: dict = {}
    reuse_phys = dict(existing_physical) if existing_physical else {}
    try:
        points = list(dict.fromkeys(
            attachments if attachments is not None
            else resolve_attachment_points(ctx, prefetched=prefetched, meta=resolve_meta)
        ))
        client = client or DenyPolicyClient(ctx)
        pid = policy_id(ctx.config)
        to_fetch = [ap for ap in points
                    if ap not in prefetched and not (ap in reuse_phys and not reuse_phys[ap].error)]
        tasks = {ap: (lambda ap=ap: _read_one(client, ap, pid, fresh=fresh)) for ap in to_fetch}
        results = ctx.run(tasks) if tasks else {}
    except Exception:  # pylint: disable=broad-except
        LOG.exception("deny policy state read failed")
        return DenyState([])
    states = []
    for ap in points:
        if ap in prefetched:
            pol = prefetched[ap]
            client._cache_put(ap, pid, pol)  # pylint: disable=protected-access
            val = AttachmentState(ap) if pol is None else _state_of(ap, pol)
        elif ap in reuse_phys and not reuse_phys[ap].error:
            host = reuse_phys[ap]
            bsh = host.shards.get(pid)
            val = AttachmentState(ap, exists=bool(any(sh.exists for sh in host.shards.values())),
                                  etag=(bsh.etag if bsh is not None else None), foreign=bool(host.foreign))
        else:
            ok, val = results.get(ap, (False, None))
            if not (ok and isinstance(val, AttachmentState)):
                val = AttachmentState(ap, error=_error_kind(val))
        states.append(val)
    if any(st.error is None for st in states):
        ctx.add_source(SOURCE)
    out = DenyState(states, physical=(reuse_phys if reuse_phys else None),
                    incomplete_coverage=bool(resolve_meta.get("incomplete_coverage")),
                    omitted_projects=int(resolve_meta.get("omitted_projects") or 0),
                    omitted_project_ids=tuple(resolve_meta.get("omitted_project_ids") or ()))
    try:
        from . import deny_capacity
        out = deny_capacity.augment(ctx, out, client, fresh=fresh)
    except Exception:  # pylint: disable=broad-except
        LOG.exception("deny layout read failed")
        return DenyState([AttachmentState(st.attachment, error="internal_error") for st in states])
    return out


# ---------------------------------------------------------------------------
# Policy building, planning, invariant checks, and atomic apply
# ---------------------------------------------------------------------------

def build_policy(desired_by_principal: dict[str, frozenset[str]], etag: str | None = None, *,
                 batch: bool | None = False) -> dict:
    """Builds an IAM Deny v2 policy with one clean rule per non-empty service."""
    grouped = by_service_map(desired_by_principal)
    rules = []
    for svc in SERVICE_ORDER:
        principals = grouped.get(svc)
        if not principals:
            continue
        rules.append({
            "description": "Deny %s access (managed by gcp-ai-usage-caps-api)" % svc,
            "denyRule": {
                "deniedPrincipals": sorted(principals),
                "deniedPermissions": permissions_of(svc, batch),
            },
        })
    pol: dict = {"displayName": DISPLAY_NAME, "rules": rules}
    if etag:
        pol["etag"] = etag
    return pol


def extend_state(ctx, state: DenyState, extra_points, *, client: DenyPolicyClient | None = None,
                 fresh: bool = False) -> DenyState:
    """Reads additional attachment points (e.g. project points for project-scoped blocks in folder mode).

    Points outside the configured allowlist (a project that was removed from the managed projects but is still named
    in an old block / suspension record) are skipped: they can never be written, and including them made the
    invariant check refuse the WHOLE plan - every unblock and every enforce cycle failed for everyone."""
    have = {st.attachment for st in state.attachments}
    allowed = set(allowed_attachments(ctx))
    missing = [ap for ap in dict.fromkeys(extra_points or ()) if ap not in have and ap in allowed]
    if not missing:
        return state
    more = read_state(ctx, attachments=missing, client=client, fresh=fresh, existing_physical=state.physical)
    return _merge_states(ctx, state, more.attachments, list(state.skipped), more)


def extend_state_loose(ctx, state: DenyState, extra_points, *, client: DenyPolicyClient | None = None,
                       fresh: bool = False) -> DenyState:
    """Like extend_state, but for best-effort reconcile points (ledger / managed projects without a current record):
    an unreadable or foreign point is left out of the plan (reported in `skipped`) instead of failing gate G1 for
    every change. Points read with managed entries are added to the ledger (seeds it on upgraded installs)."""
    have = {st.attachment for st in state.attachments}
    allowed = set(allowed_attachments(ctx))
    missing = [ap for ap in dict.fromkeys(extra_points or ()) if ap not in have and ap in allowed]
    if not missing:
        return state
    more = read_state(ctx, attachments=missing, client=client, fresh=fresh, existing_physical=state.physical)
    good = [st for st in more.attachments if st.error is None and not st.foreign]
    skipped = list(state.skipped) + [{"attachment": st.attachment, "error": st.error or "foreign_policy"}
                                     for st in more.attachments if st.error is not None or st.foreign]
    if skipped:
        LOG.warning("%d reconcile attachment point(s) unreadable; their stale entries are retried next run",
                    len(skipped) - len(state.skipped))
    seen = {a for a in ledger_points(ctx)}
    seed = [st.attachment for st in good if st.principals and st.attachment not in seen]
    if seed:
        ledger_update(ctx, add=seed)
    return _merge_states(ctx, state, good, skipped, more)


def _merge_states(ctx, state: DenyState, extra_atts, skipped, more: DenyState) -> DenyState:
    """Combines two reads. With an active deny layout the logical views are rebuilt from the merged physical hosts
    (a project view depends on overflow rules held by ancestors)."""
    merged = DenyState(list(state.attachments) + list(extra_atts), skipped,
                       incomplete_coverage=bool(state.incomplete_coverage or more.incomplete_coverage),
                       omitted_projects=max(int(state.omitted_projects or 0), int(more.omitted_projects or 0)),
                       omitted_project_ids=tuple(state.omitted_project_ids or more.omitted_project_ids or ()))
    if state.physical is None and more.physical is None:
        return merged
    physical = dict(state.physical or {})
    for ap, host in (more.physical or {}).items():
        physical.setdefault(ap, host)
    from . import deny_capacity
    return deny_capacity.rebuild(ctx, merged, physical)


def _desired_for(ap: str, desired: dict, per_attachment: dict | None) -> dict[str, frozenset[str]]:
    if per_attachment is not None and ap in per_attachment:
        return normalize_desired_map(per_attachment[ap])
    return desired


def plan(state: DenyState, desired_by_principal: dict[str, frozenset[str]],
         per_attachment: dict | None = None, *, batch: bool | None = None) -> list[dict]:
    base_desired = normalize_desired_map(desired_by_principal)
    items = []
    for st in state.attachments:
        desired = _desired_for(st.attachment, base_desired, per_attachment)
        desired_principals = frozenset(desired.keys())
        item = {
            "attachment": st.attachment,
            "op": "none",
            "add": [],
            "remove": [],
            "count": len(st.principals),
            "foreign": bool(st.foreign),
            "error": st.error or ("foreign_policy" if st.foreign else None),
        }
        if item["error"] is None:
            add = sorted(desired_principals - st.principals)
            remove = sorted(st.principals - desired_principals)
            if not desired:
                item.update(op="delete" if st.exists else "none", remove=remove, count=0)
            elif not st.exists:
                item.update(op="create", add=add, count=len(desired_principals))
            else:
                changed = desired != st.by_principal or batch_mismatch(st, batch)
                item.update(op="update" if changed else "none", add=add, remove=remove, count=len(desired_principals))
        items.append(item)
    return items


def check_invariants(cfg: dict, items: list[dict], desired_by_principal: dict[str, frozenset[str]],
                     attachments: list[str], *, check_union_limit: bool = True) -> list[str]:
    out = []
    pid = policy_id(cfg)
    if not (pid.startswith(POLICY_PREFIX) and config.DENY_POLICY_ID_RE.fullmatch(pid)):
        out.append("Deny policy id '%s' does not have required prefix '%s'." % (pid, POLICY_PREFIX))
    bad_p = sorted({p for p in desired_by_principal if not writable_form(p)})
    if bad_p:
        out.append("%d principal(s) are not valid person deny URIs." % len(bad_p))
    bad_s = sorted({s for svcs in desired_by_principal.values() for s in svcs if s not in SERVICE_PERMISSIONS})
    if bad_s:
        out.append("Unknown target services: %s." % ", ".join(bad_s))
    if check_union_limit and len(desired_by_principal) > DENY_PRINCIPAL_LIMIT:
        out.append("%d principals exceed IAM limit of %d per attachment point."
                   % (len(desired_by_principal), DENY_PRINCIPAL_LIMIT))
    allowed = {a for a in (attachments or ()) if isinstance(a, str)}
    seen = set()
    for item in items or ():
        ap, op = item.get("attachment"), item.get("op")
        if not (isinstance(ap, str) and ap in allowed and _ATTACHMENT_RE.fullmatch(ap)):
            out.append("Attachment point '%s' is outside configured allowlist." % ap)
        if ap in seen:
            out.append("Duplicate attachment point '%s' in plan." % ap)
        seen.add(ap)
        if op not in OPS:
            out.append("Invalid operation '%s' for '%s'." % (op, ap))
        elif op != "none" and item.get("foreign"):
            out.append("Refusing to modify foreign deny policy at '%s'." % ap)
        if op in ("create", "update") and int(item.get("count") or 0) > DENY_PRINCIPAL_LIMIT:
            out.append("Principal count at '%s' exceeds IAM limit of %d." % (ap, DENY_PRINCIPAL_LIMIT))
    return out


def _done(item: dict, status: str, error: str | None = None, missing=None) -> dict:
    out = dict(item)
    out["status"] = status
    out["error"] = error
    if missing:
        out["missing"] = sorted(missing)
    return out


def _op_error_kind(err: dict) -> str:
    try:
        code = int(err.get("code"))
    except (AttributeError, TypeError, ValueError):
        code = None
    return RPC_KINDS.get(code, "operation_failed")


def _missing_principal(kind: str, op: str, message: str | None, desired: dict) -> str | None:
    if kind != "invalid" or op not in ("create", "update"):
        return None
    m = MISSING_PRINCIPAL_RE.search(message or "")
    return m.group(1) if (m and m.group(1) in desired) else None


def _delta(st: AttachmentState, desired: dict[str, frozenset[str]]) -> dict[str, frozenset[str] | None]:
    """{principal: wanted services | None (= remove)} for every principal this write changes vs. `st`."""
    out: dict[str, frozenset[str] | None] = {}
    have_map = st.by_principal or {}
    for p in set(have_map) | set(desired):
        want = desired.get(p) or None
        have = have_map.get(p) or None
        if want != have:
            out[p] = want
    return out


def _rebase(st: AttachmentState, changes: dict[str, frozenset[str] | None]) -> dict[str, frozenset[str]]:
    """Re-applies only OUR changes on top of a freshly read policy. A concurrent writer (another Cloud Run instance,
    the Enforcer Job) may have added or removed other principals in between; a 412 retry must not overwrite those
    with the stale full map (that re-denied an unblocked person / dropped a fresh block)."""
    out = dict(st.by_principal or {})
    for p, want in changes.items():
        if want:
            out[p] = frozenset(want)
        else:
            out.pop(p, None)
    return out


def _is_rate_limited(kind: str, message: str, status_code=None, rpc_code=None) -> bool:
    msg_l = str(message or "").lower()
    return (
        status_code == 429
        or rpc_code == 8
        or (kind == "unavailable" and ("429" in msg_l or "quota" in msg_l or "rate" in msg_l
                                       or "resource_exhausted" in msg_l or "too many" in msg_l))
    )


def build_sa_coverage(ctx, state: DenyState, *, physical: dict | None = None, subtree: dict | None = None,
                      tkey: str = ""):
    """Returns a predicate `(uri, perm, ap, cond_expr) -> bool` answering whether a service account `uri` is already
    denied `perm` covering `(ap, cond_expr)` in the live IAM snapshot. Used by `protection.guard_policy` only when the
    registered protected list is unreadable so MBB/shard moves preserve existing denials without widening scope."""
    from . import deny_capacity, deny_layout as dl
    sa_prefix = identity.SA_PRINCIPAL_PREFIX.lower()
    phys = physical if physical is not None else getattr(state, "physical", None)
    if not tkey:
        tkey = deny_capacity.tag_key(ctx) if ctx is not None else ""
    sub: dict[str, set[str]] = {k: set(v) for k, v in (subtree or {}).items()}
    managed = [p for p in dict.fromkeys(getattr(ctx, "all_projects", None) or ()) if config.valid_project(p)]
    if ctx is not None and not sub:
        hmap = deny_capacity.hierarchy_map(deny_capacity.layout_doc(ctx))
        for proj, ancs in hmap.items():
            for anc in ancs:
                sub.setdefault(anc, set()).add(proj)
    org_ap = org_attachment(configured_org_id(getattr(ctx, "config", None) or {})) if ctx is not None else None
    all_projs = set(managed) | {p for st in (state.attachments if state else ()) if (p := attachment_project(st.attachment))}
    if org_ap and all_projs:
        sub.setdefault(org_ap, set()).update(all_projs)
    for st in (state.attachments if state else ()):
        if "/organizations/" in st.attachment and all_projs:
            sub.setdefault(st.attachment, set()).update(all_projs)

    exact_pairs: set[tuple[str, str, str, str | None]] = set()
    covered: dict[tuple[str, str], set[str]] = {}

    def _scopes(hap: str, cond) -> set[str]:
        pid = attachment_project(hap)
        if pid is not None:
            return {pid}
        if cond is not None and cond[0] == "projects":
            return set(cond[1])
        return set(sub.get(hap) or ()) | {"__scope__:" + hap}

    def _perms(svcs, batch_named: bool, batch_unnamed: bool) -> list[str]:
        out = []
        for s in svcs:
            if s in SERVICE_PERMISSIONS:
                out.append(SERVICE_PERMISSIONS[s])
                if s == BATCH_SERVICE and batch_named and not batch_unnamed:
                    out.append(BATCH_PERMISSION)
        return out

    seen_aps: set[str] = set()
    if phys:
        for hap, host in phys.items():
            if host is None or host.error or host.foreign:
                continue
            seen_aps.add(hap)
            for sh in (host.shards or {}).values():
                if not sh.exists:
                    continue
                deleted = getattr(sh, "deleted", None) or ()
                for (svcs, cond), ps in (sh.rules or {}).items():
                    try:
                        cexpr = dl.condition_expression(cond, tkey) if cond is not None else None
                    except ValueError:
                        cexpr = None
                    scopes = _scopes(hap, cond)
                    perms = _perms(svcs, bool(sh.batch_named), bool(sh.batch_unnamed))
                    for uri in ps:
                        if not (isinstance(uri, str) and uri.lower().startswith(sa_prefix)) or uri in deleted:
                            continue
                        for perm in perms:
                            exact_pairs.add((uri, perm, hap, cexpr))
                            covered.setdefault((uri, perm), set()).update(scopes)
    for st in (state.attachments if state else ()):
        if st.error is not None or st.foreign or st.attachment in seen_aps:
            continue
        scopes = _scopes(st.attachment, None)
        perms_cache: dict = {}
        for uri, svcs in (st.by_principal or {}).items():
            if not (isinstance(uri, str) and uri.lower().startswith(sa_prefix)) or uri in st.deleted:
                continue
            key_s = frozenset(svcs)
            perms = perms_cache.setdefault(key_s, _perms(key_s, bool(st.batch_named), bool(st.batch_unnamed)))
            for perm in perms:
                exact_pairs.add((uri, perm, st.attachment, None))
                covered.setdefault((uri, perm), set()).update(scopes)

    def _allowed(uri: str, perm: str, ap: str, cond_expr: str | None) -> bool:
        if (uri, perm, ap, cond_expr) in exact_pairs:
            return True
        have = covered.get((uri, perm))
        if not have:
            return False
        pid = attachment_project(ap)
        if pid is not None:
            return cond_expr in (None, "") and pid in have
        cond = dl.parse_condition(cond_expr, tkey)
        if cond is False:
            return False
        need = _scopes(ap, cond)
        return bool(need) and need <= have

    return _allowed


def _execute(client: DenyPolicyClient, cfg: dict, pid: str, st: AttachmentState, item: dict,
             desired: dict[str, frozenset[str]], allowed: list[str]) -> dict:
    from . import deny_capacity
    missing: list[str] = []
    rate_limit_tries = 0
    non_rl_tries = 0
    changes = _delta(st, desired)
    while True:
        op = item["op"]
        if op != "create" and not st.etag:
            return _done(item, "failed", "missing_etag", missing)
        status_code = None
        rpc_code = None
        try:
            if op == "create":
                res = client.create(st.attachment, pid, build_policy(desired, batch=client.batch))
            elif op == "update":
                res = client.update(st.attachment, pid, build_policy(desired, etag=st.etag, batch=client.batch))
            else:
                res = client.delete(st.attachment, pid, etag=st.etag)
        except GcpError as err:
            status_code = err.status
            kind, message = err.kind, err.message
            LOG.warning("deny policy %s failed kind=%s message=%s", op, kind, log_safe(message))
        else:
            if res["error"] is None:
                wp = res.get("written_policy")
                eff_item = dict(item)
                out_status = "applied" if res["done"] else "pending"
                if wp is not None and op == "create" and not wp.get("rules"):
                    eff_item["op"] = "none"
                    out_status = "skipped"
                elif res.get("deleted") and op == "update":
                    eff_item["op"] = "delete"
                out = _done(eff_item, out_status, None, missing)
                if res.get("guarded_removed"):
                    out["guarded_removed"] = list(res["guarded_removed"])
                    out["written"] = _state_of(st.attachment, wp).by_principal if (wp and wp.get("rules")) else {}
                return out
            rpc_code = res["error"].get("code")
            kind, message = _op_error_kind(res["error"]), res["error"].get("message")
        # Legacy single-policy writes can still hit GCP's per-policy size limit (400) or per-resource
        # principal/byte limit (429 QUOTA_EXCEEDED, e.g. when foreign customer deny policies occupy headroom).
        # Abort legacy retries immediately so `apply()` hands off to `deny_capacity.apply_layout()`.
        msg_str = str(message or "")
        if op in ("create", "update") and "size of the policy is too large" in msg_str.lower():
            out = _done(item, "failed", "policy_too_large", missing)
            out["needs_layout"] = "policy_too_large"
            out["attempted_principals"] = len(desired)
            return out
        if op in ("create", "update"):
            lm = deny_capacity._LIMIT_RE.search(msg_str)  # pylint: disable=protected-access
            if lm:
                out = _done(item, "failed", "resource_principal_limit", missing)
                out["needs_layout"] = "resource_limit"
                out["attempted_principals"] = len(desired)
                out["max_limit"] = int(lm.group(1).replace(",", ""))
                out["over_limit"] = int(lm.group(2).replace(",", ""))
                return out
        gone = _missing_principal(kind, op, message, desired)
        retryable = (kind in RETRY_KINDS or kind in TRANSIENT_KINDS or (kind == "not_found" and op != "create")
                     or (kind == "conflict" and op == "create"))
        if gone is not None and len(missing) < MAX_MISSING_PRINCIPALS:
            missing.append(gone)
            desired = {k: v for k, v in desired.items() if k != gone}
            changes.pop(gone, None)
            item = plan(DenyState([st]), desired, batch=client.batch)[0]
        elif not retryable:
            return _done(item, "failed", kind, missing)
        else:
            if _is_rate_limited(kind, msg_str, status_code, rpc_code):
                rate_limit_tries += 1
                if rate_limit_tries >= deny_capacity.RATE_LIMIT_ATTEMPTS:
                    return _done(item, "failed", kind, missing)
                client.sleep(min(60, 6 * rate_limit_tries))
            else:
                non_rl_tries += 1
                if non_rl_tries >= WRITE_ATTEMPTS:
                    return _done(item, "failed", kind, missing)
                wait = WRITE_BACKOFF_SECONDS[min(non_rl_tries - 1, len(WRITE_BACKOFF_SECONDS) - 1)]
                client.sleep(wait + random.uniform(0, wait / 2))
            st = _read_one(client, st.attachment, pid, fresh=True)
            if st.error is None and not st.foreign:
                # A protected entry another writer left behind is dropped here, not carried along.
                desired = {p: s for p, s in _rebase(st, changes).items() if writable_form(p)}
            item = plan(DenyState([st]), desired, batch=client.batch)[0]
        if check_invariants(cfg, [item], desired, allowed):
            return _done(item, "failed", "invariant_violation", missing)
        if item["error"] or item["op"] == "none":
            return _done(item, "failed" if item["error"] else "skipped", item["error"], missing)


def apply(ctx, state: DenyState, desired_by_principal: dict[str, frozenset[str]], *,
          dry_run: bool = False, client: DenyPolicyClient | None = None, attachments=None,
          per_attachment: dict | None = None) -> dict:
    cfg = ctx.config
    desired = normalize_desired_map(desired_by_principal)
    from . import protection
    desired, per_attachment, guard = protection.filter_desired(ctx, state, desired, per_attachment)
    client = client or DenyPolicyClient(ctx)
    client.withheld = set()
    client.batch = batch_setting(ctx)
    prev_cov = client.known_sa_coverage
    client.known_sa_coverage = build_sa_coverage(ctx, state)
    try:
        res = _apply(ctx, state, cfg, desired, dry_run=dry_run, client=client, attachments=attachments,
                     per_attachment=per_attachment)
    finally:
        client.known_sa_coverage = prev_cov
    withheld = set(guard["withheld"]) | set(client.withheld)
    if withheld:
        # New denials of service accounts left out: protected in the meantime, or the protected list is unreadable.
        res["withheld"] = sorted(withheld)
    if guard["skipped"]:
        res["protected_skipped"] = sorted(guard["skipped"])
    return res


def _apply(ctx, state: DenyState, cfg: dict, desired: dict[str, frozenset[str]], *, dry_run: bool,
           client: DenyPolicyClient, attachments, per_attachment: dict | None) -> dict:
    if not dry_run:
        try:
            client._check_lease()  # pylint: disable=protected-access
        except LeaseLostError:
            return {"items": [{"op": "none", "status": "failed", "error": "lease_lost"}],
                    "applied": False, "violations": [], "missing": []}
    try:
        from . import deny_capacity
        if deny_capacity.needs_layout(ctx, state, per_attachment, desired):
            return deny_capacity.apply_layout(ctx, state, desired, per_attachment, dry_run=dry_run,
                                              client=client, attachments=attachments)
    except ValueError as err:
        return {"items": [], "applied": False, "violations": [str(err)], "missing": []}
    allowed = list(attachments) if attachments is not None else allowed_attachments(ctx)
    items = plan(state, desired, per_attachment, batch=client.batch)
    union: dict[str, frozenset[str]] = dict(desired)
    for ap_map in (per_attachment or {}).values():
        for p, svcs in normalize_desired_map(ap_map).items():
            union[p] = frozenset(union.get(p, frozenset()) | svcs)
    violations = check_invariants(cfg, items, union, allowed, check_union_limit=(per_attachment is None))
    if violations:
        refused = [_done(i, "skipped", i["error"] or ("invariant_violation" if i["op"] != "none" else None))
                   for i in items]
        return {"items": refused, "applied": False, "violations": violations, "missing": []}
    if dry_run:
        return {"items": [_done(i, "skipped", i["error"]) for i in items], "applied": False,
                "violations": [], "missing": []}
    try:
        client._check_lease()  # pylint: disable=protected-access
    except LeaseLostError:
        return {"items": [_done(i, "failed", "lease_lost") for i in items], "applied": False,
                "violations": [], "missing": []}
    pid = policy_id(cfg)
    by_ap = state.by_attachment
    results = [None] * len(items)
    writes = []
    for idx, item in enumerate(items):
        if item["op"] == "none":
            results[idx] = _done(item, "failed" if item["error"] else "skipped", item["error"])
        else:
            writes.append(idx)
    # Record every point about to receive a managed rule BEFORE writing it: a crash / lost record after the write must
    # never leave a rule on a point that reconciliation does not read again (WS3-07). If the pre-write ledger mutation
    # fails on a create/new point, abort those writes instead of creating an untracked orphan policy.
    add_aps = [items[i]["attachment"] for i in writes if items[i]["op"] in ("create", "update")]
    if add_aps and not ledger_update(ctx, add=add_aps):
        for i in writes:
            results[i] = _done(items[i], "failed", "ledger_update_failed")
        writes = []

    def _run_batch(batch_specs):
        # batch_specs: list of (idx, st_obj, item_obj, desired_map)
        out_map = {}
        for start in range(0, len(batch_specs), APPLY_BATCH):
            chunk = batch_specs[start:start + APPLY_BATCH]
            outcome = ctx.run({
                idx: (lambda st_o=st_o, it_o=it_o, dm=dm: _execute(client, cfg, pid, st_o, it_o, dm, allowed))
                for idx, st_o, it_o, dm in chunk
            })
            for idx, _st_o, it_o, _dm in chunk:
                ok, val = outcome.get(idx, (False, None))
                out_map[idx] = val if (ok and isinstance(val, dict)) else _done(it_o, "failed", _error_kind(val))
        return out_map

    # Legacy Make-Before-Break when any scope (org/folder) attachment coexists with another attachment (project,
    # child folder, or org): if any (principal, service) moves between two attachments in `writes`, apply additions
    # (Wave 1) before removals (Wave 2) — using a temporary union on Wave 1 for any 2-way cycle — so INV-3 holds.
    has_scope = any(attachment_project(items[i]["attachment"]) is None for i in writes)
    gained_by_i: dict[int, set[tuple[str, str]]] = {}
    lost_by_i: dict[int, set[tuple[str, str]]] = {}
    moved_pairs: set[tuple[str, str]] = set()
    if has_scope and len(writes) > 1:
        all_gained: set[tuple[str, str]] = set()
        all_lost: set[tuple[str, str]] = set()
        for i in writes:
            ap = items[i]["attachment"]
            have_m = by_ap[ap].by_principal or {}
            want_m = _desired_for(ap, desired, per_attachment)
            h_pairs = {(p, s) for p, svcs in have_m.items() for s in svcs}
            w_pairs = {(p, s) for p, svcs in want_m.items() for s in svcs}
            gained_by_i[i] = w_pairs - h_pairs
            lost_by_i[i] = h_pairs - w_pairs
            all_gained |= gained_by_i[i]
            all_lost |= lost_by_i[i]
        moved_pairs = all_gained & all_lost

    if moved_pairs:
        wave1_specs = []
        wave2_indices = []
        unioned_indices = set()
        for i in writes:
            ap = items[i]["attachment"]
            want_m = _desired_for(ap, desired, per_attachment)
            g_mv = gained_by_i[i] & moved_pairs
            l_mv = lost_by_i[i] & moved_pairs
            if g_mv and not l_mv:
                wave1_specs.append((i, by_ap[ap], items[i], want_m))
            elif g_mv and l_mv:
                # 2-way cycle: hold dropped moved pairs in Wave 1 while adding gained moved pairs.
                u_map = {p: set(svcs) for p, svcs in want_m.items()}
                for p, s in l_mv:
                    u_map.setdefault(p, set()).add(s)
                u_frozen = {p: frozenset(svcs) for p, svcs in u_map.items()}
                if len(u_frozen) <= DENY_PRINCIPAL_LIMIT:
                    u_item = plan(DenyState([by_ap[ap]]), u_frozen, batch=client.batch)[0]
                    if u_item["op"] != "none" and not u_item.get("error"):
                        wave1_specs.append((i, by_ap[ap], u_item, u_frozen))
                        unioned_indices.add(i)
                        wave2_indices.append(i)
                    else:
                        wave2_indices.append(i)
                else:
                    wave2_indices.append(i)
            else:
                wave2_indices.append(i)
        w1_res = _run_batch(wave1_specs)
        # Only mark a moved (principal, service) as covered when EVERY producer in `writes` that gains it ran in
        # Wave 1 AND returned status=="applied" (if 1 of 2 child projects fails or stayed pending, ORG must not drop).
        w1_indices = set()
        for i, _st_o, _it_o, _dm in wave1_specs:
            w1_indices.add(i)
            r = w1_res[i]
            if i not in unioned_indices:
                results[i] = r
            elif r.get("status") != "applied":
                # Wave 1 union failed or stayed pending: record it and do not run Wave 2 removal for it.
                results[i] = r
                wave2_indices = [x for x in wave2_indices if x != i]
        uncovered_mv: set[tuple[str, str]] = set()
        for i in writes:
            g_mv = gained_by_i.get(i, set()) & moved_pairs
            if not g_mv:
                continue
            if i not in w1_indices or w1_res[i].get("status") != "applied":
                uncovered_mv |= g_mv
            elif "written" in w1_res[i]:
                written_m = w1_res[i]["written"] or {}
                for pair in g_mv:
                    if pair[1] not in (written_m.get(pair[0]) or ()):
                        uncovered_mv.add(pair)
        covered_in_w1 = moved_pairs - uncovered_mv
        wave2_specs = []
        for i in wave2_indices:
            ap = items[i]["attachment"]
            l_mv = lost_by_i[i] & moved_pairs
            if not l_mv <= covered_in_w1:
                # Producer failed or LRO is still pending -> withhold drop as "deferred" (not "skipped") to preserve
                # INV-3 and prevent callers from prematurely clearing pending break-glass restores.
                results[i] = _done(items[i], "deferred", "mbb_producer_not_applied")
                continue
            want_m = _desired_for(ap, desired, per_attachment)
            if i in unioned_indices:
                st_fresh = _read_one(client, ap, pid, fresh=True)
                if st_fresh.error or st_fresh.foreign:
                    results[i] = _done(items[i], "failed", st_fresh.error or "foreign_policy")
                    continue
                it_fresh = plan(DenyState([st_fresh]), want_m, batch=client.batch)[0]
                if it_fresh["op"] == "none":
                    results[i] = _done(it_fresh, "skipped", it_fresh.get("error"))
                    continue
                wave2_specs.append((i, st_fresh, it_fresh, want_m))
            else:
                wave2_specs.append((i, by_ap[ap], items[i], want_m))
        w2_res = _run_batch(wave2_specs)
        for i, r in w2_res.items():
            results[i] = r
    else:
        specs = [(i, by_ap[items[i]["attachment"]], items[i],
                  _desired_for(items[i]["attachment"], desired, per_attachment)) for i in writes]
        for i, r in _run_batch(specs).items():
            results[i] = r
    for r in results:
        if isinstance(r, dict):
            r.pop("written", None)
    statuses = [r["status"] for r in results]
    missing = sorted({p for r in results for p in (r.get("missing") or ())})
    gone_points, lifted = [], {}
    for r in results:
        ap = r.get("attachment")
        st = by_ap.get(ap)
        if r.get("op") == "delete" and r.get("status") == "applied":
            gone_points.append(ap)
        elif (r.get("op") == "none" and r.get("status") == "skipped" and r.get("error") is None
              and st is not None and not st.exists and st.error is None
              and not r.get("want") and not r.get("rebased_live") and int(r.get("count") or 0) == 0):
            gone_points.append(ap)
        if r.get("status") in ("applied", "pending") and r.get("remove"):
            for uri in r["remove"]:
                person = identity.person_key(uri) or uri
                lifted.setdefault(person, []).append(ap)
    ledger_update(ctx, remove=gone_points, lifted=lifted)
    layout_triggers = [r for r in results if isinstance(r, dict) and r.get("needs_layout")]
    if layout_triggers:
        from . import deny_capacity
        desired_by_ap = {r["attachment"]: _desired_for(r["attachment"], desired, per_attachment)
                         for r in layout_triggers if r.get("attachment")}
        deny_capacity.record_legacy_escalation(ctx, layout_triggers, pid, desired_by_ap=desired_by_ap)
        eff_desired = {p: s for p, s in desired.items() if p not in missing} if missing else desired
        eff_per_att = ({ap: {p: s for p, s in m.items() if p not in missing}
                        for ap, m in per_attachment.items()}
                       if (per_attachment is not None and missing) else per_attachment)
        fresh_state = read_state(ctx, attachments=[st.attachment for st in state.attachments],
                                 client=client, fresh=True)
        escalated = deny_capacity.apply_layout(
            ctx, fresh_state, eff_desired, eff_per_att,
            dry_run=False, client=client, attachments=attachments,
        )
        escalated["missing"] = sorted(set(escalated.get("missing") or []) | set(missing))
        esc_aps = {it.get("attachment") for it in (escalated.get("items") or []) if isinstance(it, dict)}
        kept = [r for r in results
                if not r.get("needs_layout") and r.get("attachment") not in esc_aps]
        internal_keys = ("needs_layout", "attempted_principals", "over_limit", "max_limit")
        superseded = [{k: v for k, v in r.items() if k not in internal_keys}
                      for r in results if r.get("needs_layout")]
        escalated["items"] = kept + (escalated.get("items") or [])
        escalated["applied"] = bool(escalated.get("applied")) or any(
            r.get("status") in ("applied", "pending") for r in kept
        )
        if superseded or escalated.get("retried_items"):
            escalated["retried_items"] = superseded + list(escalated.get("retried_items") or [])
        return escalated
    return {
        "items": results,
        "applied": any(s in ("applied", "pending") for s in statuses),
        "violations": [],
        "missing": missing,
    }


# ---------------------------------------------------------------------------
# Project-level cap IAM Deny v2 policy (gcp-ai-caps-project-cap)
# ---------------------------------------------------------------------------

PROJECT_CAP_POLICY_ID = "gcp-ai-caps-project-cap"
PROJECT_CAP_DISPLAY_NAME = "GCP AI Usage Caps API (project cap)"
PUBLIC_ALL_PRINCIPAL = "principalSet://goog/public:all"
_PROJECT_CAP_DENY_KEYS = frozenset(("deniedPrincipals", "deniedPermissions", "exceptionPrincipals"))


@dataclass(frozen=True)
class ProjectCapPolicyState:
    attachment: str
    exists: bool = False
    services: frozenset = field(default_factory=frozenset)
    exceptions: frozenset = field(default_factory=frozenset)
    etag: str | None = None
    error: str | None = None
    foreign: bool = False
    batch_named: bool = False
    batch_unnamed: bool = False
    deleted: frozenset = field(default_factory=frozenset)   # exceptions IAM shows as `deleted:...?uid=` (plain form)


_SERVICE_AGENT_SET_RE = re.compile(
    r"^principalSet://cloudresourcemanager\.googleapis\.com/(?:projects|organizations)/[0-9]{1,30}/type/ServiceAgent$"
)


_ORG_ACCOUNT_SET_RE = re.compile(
    r"^principalSet://cloudresourcemanager\.googleapis\.com/organizations/[0-9]{1,30}/type/ServiceAccount$"
)


_AGENT_IDENTITY_SET_RE = re.compile(
    r"^principalSet://agents\.global\.org-[0-9]{1,30}\.system\.id\.goog/attribute\.platformContainer/aiplatform"
    r"/projects/[0-9]{1,30}$"
)


_ORG_SERVICE_AGENT_SET_RE = re.compile(
    r"^principalSet://cloudresourcemanager\.googleapis\.com/organizations/[0-9]{1,30}/type/ServiceAgent$"
)


def is_service_agent_set(value) -> bool:
    return isinstance(value, str) and bool(_SERVICE_AGENT_SET_RE.fullmatch(value))


def is_org_service_agent_set(value) -> bool:
    """True for `organizations/{org}/type/ServiceAgent`, which v1.11.1 does not recognise as a managed exception."""
    return isinstance(value, str) and bool(_ORG_SERVICE_AGENT_SET_RE.fullmatch(value))


def organization_service_agents(org_id: str) -> str:
    """Every Google-managed service agent in the organization (org-level and cross-project), dynamically managed
    by GCP IAM Deny v2."""
    return "principalSet://cloudresourcemanager.googleapis.com/organizations/%s/type/ServiceAgent" % org_id


def is_agent_identity_set(value) -> bool:
    return isinstance(value, str) and bool(_AGENT_IDENTITY_SET_RE.fullmatch(value))


def is_project_set(value) -> bool:
    """An exception set that needs the project number (service agents, agent identities)."""
    return isinstance(value, str) and bool(_SERVICE_AGENT_SET_RE.fullmatch(value) or _AGENT_IDENTITY_SET_RE.fullmatch(value))


def project_agent_identities(org_id: str, project_number: str) -> str:
    """Agent Engines of one project that call under their own agent identity (measured as an exception)."""
    return "principalSet://agents.global.org-%s.system.id.goog/attribute.platformContainer/aiplatform/projects/%s" % (
        org_id, project_number)


def organization_service_accounts(org_id: str) -> str:
    """Every service account of the organization, default and future ones included (measured as an exception to a deny
    on public:all). Service accounts of other organizations are not in it."""
    return "principalSet://cloudresourcemanager.googleapis.com/organizations/%s/type/ServiceAccount" % org_id


def is_account_set(value) -> bool:
    """An exception set that only `service_accounts: exempt` writes (1.8.x does not know it)."""
    return isinstance(value, str) and bool(_ORG_ACCOUNT_SET_RE.fullmatch(value) or _AGENT_IDENTITY_SET_RE.fullmatch(value))


def _valid_exception_uri(value) -> bool:
    return isinstance(value, str) and (
        identity.principal_uri(value) == value or bool(_SERVICE_AGENT_SET_RE.fullmatch(value))
        or is_account_set(value)
    )


def _project_cap_state_of(ap: str, policy: dict) -> ProjectCapPolicyState:
    etag = policy.get("etag") if isinstance(policy.get("etag"), str) else None
    rules = policy.get("rules") or []
    foreign = not isinstance(rules, list) or not (1 <= len(rules) <= len(SERVICE_ORDER))
    svcs: set[str] = set()
    excs: set[str] = set()
    deleted: set[str] = set()
    for rule in (rules if isinstance(rules, list) else ()):
        deny = rule.get("denyRule") if isinstance(rule, dict) else None
        if not isinstance(deny, dict) or any(v for k, v in rule.items() if k not in _RULE_KEYS):
            foreign = True
            continue
        if any(k not in _PROJECT_CAP_DENY_KEYS and v for k, v in deny.items()):
            foreign = True
            continue
        r_denied = deny.get("deniedPrincipals")
        r_perms = deny.get("deniedPermissions")
        r_exc = deny.get("exceptionPrincipals") or []
        if isinstance(r_exc, list) and all(isinstance(p, str) for p in r_exc):
            r_exc, gone = live_form(r_exc)
            deleted |= gone
        if (not isinstance(r_denied, list) or r_denied != [PUBLIC_ALL_PRINCIPAL]
                or not isinstance(r_perms, list) or not r_perms
                or not all(isinstance(p, str) and p in KNOWN_PERMISSIONS for p in r_perms)
                or not isinstance(r_exc, list) or not all(_valid_exception_uri(p) for p in r_exc)):
            foreign = True
            continue
        svcs.update(PERMISSION_TO_SERVICE[p] for p in r_perms if p in PERMISSION_TO_SERVICE)
        excs.update(r_exc)
    return ProjectCapPolicyState(
        ap, exists=True, services=frozenset(svcs), exceptions=frozenset(excs), etag=etag, foreign=foreign,
        batch_named=batch_marks(rules)[0], batch_unnamed=batch_marks(rules)[1],
        deleted=frozenset(deleted),
    )


def _read_project_cap_one(client: DenyPolicyClient, ap: str, *, fresh: bool = False) -> ProjectCapPolicyState:
    try:
        pol = client.get(ap, PROJECT_CAP_POLICY_ID, fresh=fresh)
    except (GcpError, ValueError) as err:
        return ProjectCapPolicyState(ap, error=_error_kind(err))
    return ProjectCapPolicyState(ap) if pol is None else _project_cap_state_of(ap, pol)


def read_project_cap_state(ctx, projects, *, client: DenyPolicyClient | None = None,
                           fresh: bool = False) -> dict[str, ProjectCapPolicyState]:
    """Reads `gcp-ai-caps-project-cap` state for each valid project ID in parallel."""
    client = client or DenyPolicyClient(ctx)
    targets = []
    for pid in dict.fromkeys(projects or ()):
        ap = project_attachment(pid)
        if ap:
            targets.append((pid, ap))
    if not targets:
        return {}
    tasks = {pid: (lambda ap=ap: _read_project_cap_one(client, ap, fresh=fresh)) for pid, ap in targets}
    results = ctx.run(tasks)
    out: dict[str, ProjectCapPolicyState] = {}
    for pid, ap in targets:
        ok, val = results.get(pid, (False, None))
        out[pid] = val if (ok and isinstance(val, ProjectCapPolicyState)) else ProjectCapPolicyState(ap, error="internal_error")
    if any(st.error is None for st in out.values()):
        ctx.add_source(SOURCE)
    return out


def build_project_cap_policy(services, exceptions=(), etag: str | None = None, *, batch: bool | None = False) -> dict:
    """Builds the dedicated project-cap IAM Deny v2 policy denying PUBLIC_ALL except protected/exempt principals."""
    clean_svcs = [s for s in SERVICE_ORDER if s in (services or ())]
    clean_exc = sorted({p for p in (exceptions or ()) if _valid_exception_uri(p)})
    deny_rule: dict = {
        "deniedPrincipals": [PUBLIC_ALL_PRINCIPAL],
        "deniedPermissions": [p for s in clean_svcs for p in permissions_of(s, batch)],
    }
    if clean_exc:
        deny_rule["exceptionPrincipals"] = clean_exc
    pol: dict = {
        "displayName": PROJECT_CAP_DISPLAY_NAME,
        "rules": [{
            "description": "Project monthly AI cap enforced (managed by gcp-ai-usage-caps-api)",
            "denyRule": deny_rule,
        }],
    }
    if etag:
        pol["etag"] = etag
    return pol


PROJECT_CAP_MAX_POLICY_BYTES = 50000
PROJECT_CAP_WARN_EXCEPTIONS = 400


def apply_project_cap(ctx, project: str, services, exceptions=(), *, dry_run: bool = False,
                      client: DenyPolicyClient | None = None) -> dict:
    """Creates, updates, or deletes `gcp-ai-caps-project-cap` on ONE managed project."""
    pid = (project or "").strip().lower()
    ap = project_attachment(pid)
    if not ap or pid not in set(ctx.all_projects or ()):
        return {"project": pid, "attachment": ap, "op": "none", "status": "failed", "error": "outside_workspace"}
    want_svcs = frozenset(s for s in (services or ()) if s in SERVICE_PERMISSIONS)
    want_exc = frozenset(p for p in (exceptions or ()) if _valid_exception_uri(p))
    client = client or DenyPolicyClient(ctx)
    batch = batch_setting(ctx)
    st = _read_project_cap_one(client, ap, fresh=True)

    def _plan_op(cur: ProjectCapPolicyState, svcs: frozenset[str], exc: frozenset[str]) -> str:
        if cur.error or cur.foreign:
            return "none"
        if not svcs:
            return "delete" if cur.exists else "none"
        if not cur.exists:
            return "create"
        return "update" if (cur.services != svcs or cur.exceptions != exc or batch_mismatch(cur, batch)) else "none"

    op = _plan_op(st, want_svcs, want_exc)
    base = {"project": pid, "attachment": ap, "policy_id": PROJECT_CAP_POLICY_ID,
            "services": sorted(want_svcs), "exceptions": sorted(want_exc), "op": op}
    if st.error or st.foreign:
        return dict(base, status="failed", error=st.error or "foreign_policy")
    if op == "none":
        return dict(base, status="unchanged" if st.exists else "skipped", error=None)
    from . import deny_capacity
    if want_svcs:
        if len(want_exc) >= PROJECT_CAP_WARN_EXCEPTIONS:
            warn_fn = getattr(ctx, "warn", None)
            if callable(warn_fn):
                warn_fn(
                    "iam_deny", "project_cap_exceptions_near_limit",
                    "Project cap policy on '%s' has %d exception principals; use service_accounts='exempt' or "
                    "group/principalSet exemptions instead of listing hundreds of individual principals."
                    % (pid, len(want_exc)),
                )
        cand_pol = build_project_cap_policy(want_svcs, want_exc, batch=batch)
        cand_bytes = deny_capacity.dl.json_size(cand_pol)
        if len(want_exc) + 1 > DENY_PRINCIPAL_LIMIT or cand_bytes > PROJECT_CAP_MAX_POLICY_BYTES:
            LOG.warning(
                "project cap policy on %s exceeds single-policy limits (exceptions=%d, bytes=%d); "
                "use service_accounts=exempt / principalSet grouping instead of individual exceptions",
                pid, len(want_exc), cand_bytes,
            )
            return dict(
                base, status="failed", error="project_cap_exception_limit_exceeded",
                remediation="Reduce individual exceptionPrincipals or set service_accounts='exempt' to use "
                            "organization-level principalSet grouping.",
            )
    if dry_run:
        return dict(base, status="dry_run", error=None)

    dropped_exc: list[str] = []
    rate_limit_tries = 0
    non_rl_tries = 0
    while True:
        if want_svcs:
            # This policy denies everybody but its exceptions: read the protected list again right before writing it.
            from . import protection
            try:
                registered = {identity.principal_uri(em) for em in protection.load(ctx, fresh=True).registered}
            except protection.ProtectedListUnavailable:
                return dict(base, op="none", status="failed", error="protected_list_unreadable")
            want_exc |= {uri for uri in registered if uri and uri not in dropped_exc}
        op = _plan_op(st, want_svcs, want_exc)
        base["op"] = op
        base["exceptions"] = sorted(want_exc)
        if st.error or st.foreign:
            return dict(base, status="failed", error=st.error or "foreign_policy")
        if op == "none":
            return dict(base, status="unchanged" if st.exists else "skipped", error=None)
        if op != "create" and not st.etag:
            return dict(base, status="failed", error="missing_etag")
        status_code = None
        rpc_code = None
        try:
            if op == "create":
                res = client.create(ap, PROJECT_CAP_POLICY_ID, build_project_cap_policy(want_svcs, want_exc,
                                                                                               batch=batch))
            elif op == "update":
                res = client.update(ap, PROJECT_CAP_POLICY_ID, build_project_cap_policy(
                    want_svcs, want_exc, etag=st.etag, batch=batch))
            else:
                res = client.delete(ap, PROJECT_CAP_POLICY_ID, etag=st.etag)
        except GcpError as err:
            status_code = err.status
            kind, message = err.kind, err.message or ""
            LOG.warning("project cap deny %s failed project=%s kind=%s message=%s", op, pid, kind, log_safe(message))
        else:
            if res["error"] is None:
                out = dict(base, status="applied" if res["done"] else "pending", error=None)
                if dropped_exc:
                    out["missing_exceptions"] = sorted(dropped_exc)
                return out
            rpc_code = res["error"].get("code")
            kind, message = _op_error_kind(res["error"]), res["error"].get("message") or ""
        if op in ("create", "update") and deny_capacity._LIMIT_RE.search(message):  # pylint: disable=protected-access
            return dict(base, status="failed", error="resource_principal_limit")
        m = MISSING_PRINCIPAL_RE.search(message) if (kind == "invalid" and op in ("create", "update")) else None
        gone = m.group(1) if (m and m.group(1) in want_exc) else None
        if gone is not None and len(dropped_exc) < MAX_MISSING_PRINCIPALS:
            dropped_exc.append(gone)
            want_exc = want_exc - {gone}
            continue
        retryable = (kind in RETRY_KINDS or kind in TRANSIENT_KINDS
                     or (kind == "not_found" and op != "create")
                     or (kind == "conflict" and op == "create"))
        if not retryable:
            return dict(base, status="failed", error=kind)
        if _is_rate_limited(kind, message, status_code, rpc_code):
            rate_limit_tries += 1
            if rate_limit_tries >= deny_capacity.RATE_LIMIT_ATTEMPTS:
                return dict(base, status="failed", error=kind)
            client.sleep(min(60, 6 * rate_limit_tries))
        else:
            non_rl_tries += 1
            if non_rl_tries >= WRITE_ATTEMPTS:
                return dict(base, status="failed", error=kind)
            wait = WRITE_BACKOFF_SECONDS[min(non_rl_tries - 1, len(WRITE_BACKOFF_SECONDS) - 1)]
            client.sleep(wait + random.uniform(0, wait / 2))
        st = _read_project_cap_one(client, ap, fresh=True)



# ---------------------------------------------------------------------------
# block_batch_prediction: proof that every managed policy follows the setting
# ---------------------------------------------------------------------------

BATCH_STATE_DOC = "batch_permission"


def read_every_policy(ctx, *, client: DenyPolicyClient | None = None) -> tuple[DenyState, dict, int]:
    """Every managed deny policy (user policies, shards, project caps) as it is now: (user state, {project: project cap
    state}, number of policies that could not be read). An old copy served because of a 429 counts as not read."""
    client = client or DenyPolicyClient(ctx, read_only=True, allow_stale_reuse=False)
    state = extend_state_loose(ctx, read_state(ctx, client=client, fresh=True),
                               reconcile_points(ctx, for_enforcement=True), client=client, fresh=True)
    unreadable = len(state.skipped) + sum(1 for st in state.attachments if st.error is not None or st.foreign)
    unreadable += sum(1 for host in (state.physical or {}).values() if host.error or host.foreign)
    from . import spend_caps
    caps_doc, _ = ctx.store.load(spend_caps.PROJECT_CAPS_DOC, fresh=True)
    projects = sorted(
        set(dict_field(caps_doc, "projects", doc_name=spend_caps.PROJECT_CAPS_DOC))
        | {p for p in list_field(caps_doc, "active_deny_projects", doc_name=spend_caps.PROJECT_CAPS_DOC)
           if isinstance(p, str)}
    )
    project_caps = read_project_cap_state(ctx, projects, client=client, fresh=True)
    unreadable += sum(1 for st in project_caps.values() if st.error is not None or st.foreign)
    return state, project_caps, unreadable + len(set(client.stale_reads))


def count_batch_permission(ctx, *, client: DenyPolicyClient | None = None, read=None) -> dict:
    """Counts the managed deny policies with the batch prediction permission. Writes nothing. `read`: the result of
    `read_every_policy` when the caller has it already."""
    state, project_caps, unreadable = read or read_every_policy(ctx, client=client)
    named = unnamed = 0
    if state.physical is not None:
        for host in state.physical.values():
            for sh in host.shards.values():
                named += int(sh.batch_named)
                unnamed += int(sh.batch_unnamed)
    else:
        named += sum(1 for st in state.attachments if st.batch_named)
        unnamed += sum(1 for st in state.attachments if st.batch_unnamed)
    for st in project_caps.values():
        named += int(st.batch_named)
        unnamed += int(st.batch_unnamed)
    return {"setting": batch_setting(ctx), "policies_with_permission": named, "policies_without_permission": unnamed,
            "unreadable": unreadable}


def verify_batch_setting(ctx, *, client: DenyPolicyClient | None = None, force: bool = False) -> dict | None:
    """Reads every managed deny policy back and records whether all of them follow `block_batch_prediction`.

    `complete` is stored only when every policy was readable and none differs. Turning the setting off and seeing
    `complete: true` is the condition for a rollback to 1.8.x. Skipped while the recorded state already is complete for
    the current setting."""
    wanted = batch_setting(ctx)
    doc, _ = ctx.store.load(BATCH_STATE_DOC, fresh=True)
    if not force and ((not doc and not wanted) or (doc.get("complete") is True and doc.get("setting") is wanted)):
        return None     # never switched on, or already confirmed
    found = count_batch_permission(ctx, client=client or DenyPolicyClient(ctx))
    named, unnamed, unreadable = (found[k] for k in ("policies_with_permission", "policies_without_permission",
                                                     "unreadable"))
    out = {"setting": wanted, "complete": unreadable == 0 and (unnamed if wanted else named) == 0,
           "policies_with_permission": named, "policies_without_permission": unnamed, "unreadable": unreadable,
           "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    def save(cur):
        cur.clear()
        cur.update(out)
        return cur
    ctx.store.mutate(BATCH_STATE_DOC, save)
    return out


def mark_batch_change(ctx, wanted: bool) -> None:
    """Called when the setting is saved: nothing is confirmed any more until a run read every policy back."""
    def save(cur):
        cur.clear()
        cur.update({"setting": wanted, "complete": False})
        return cur
    ctx.store.mutate(BATCH_STATE_DOC, save)


def batch_state(ctx) -> dict:
    """What GET /v1/caps/policy and /v1/health report. `complete` is false until a run confirmed the current setting."""
    wanted = batch_setting(ctx)
    doc, _ = ctx.store.load(BATCH_STATE_DOC)
    current = doc.get("setting") is wanted
    return {"setting": wanted, "complete": bool((current and doc.get("complete") is True) or (not doc and not wanted)),
            "policies_with_permission": doc.get("policies_with_permission") if doc else None,
            "checked_at": doc.get("checked_at") if doc else None}
