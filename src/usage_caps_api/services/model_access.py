"""Model access policies across every managed project (Gemini Platform Model Garden via Organization Policy).

Mechanism: list constraint `constraints/vertexai.allowedModels` (Organization Policy API v2).
    GET    https://orgpolicy.googleapis.com/v2/{scope}/policies/vertexai.allowedModels
    GET    https://orgpolicy.googleapis.com/v2/{scope}/policies/vertexai.allowedModels:getEffectivePolicy
    POST   https://orgpolicy.googleapis.com/v2/{scope}/policies              (create)
    PATCH  https://orgpolicy.googleapis.com/v2/{scope}/policies/vertexai.allowedModels  (update, spec.etag)
    DELETE https://orgpolicy.googleapis.com/v2/{scope}/policies/vertexai.allowedModels  (inherit from parent)
  where {scope} is projects/{id}, folders/{id} or organizations/{id}.

Values are `publishers/{publisher}/models/{model}:{action}` (action predict | deploy | tune). The constraint does not
support wildcards and is limited to 500 values, so this API stores the customer's *intent* (patterns such as
`<family>-*`) and expands it against the model catalog at write time; `POST /v1/model-access/reconcile` (also run by
the scheduled enforcer) re-expands intents when new model versions appear.

Admin-API analogue: project model permissions (allow_list / deny_list). Differences: GCP enforces per project/folder/org
(not per user), propagation takes minutes, and Gemini Enterprise / Antigravity have separate surface controls.
"""

from __future__ import annotations

import datetime as dt
import logging

from .. import config
from ..gcp import GcpError, log_safe, upstream_reason_suffix
from ..httpkit import ApiError, now_iso, paginate_list
from ..store import dict_field
from . import audit, model_registry as reg, operations, webhooks

LOG = logging.getLogger("usage_caps_api.model_access")

ORGPOLICY = "https://orgpolicy.googleapis.com/v2"
CONSTRAINT = "vertexai.allowedModels"
INTENT_DOC = "model_policies"
MODES = ("allow_list", "deny_list", "unrestricted", "deny_all", "inherit")
SCOPE_COLLECTIONS = ("projects", "folders", "organizations")
DEFAULT_PREVIEW_DAYS = 30
MAX_BULK_SCOPES = 300


# ---------------------------------------------------------------------------
# Scope handling
# ---------------------------------------------------------------------------

def allowed_scope_types(ctx) -> list[str]:
    scopes = [s for s in ((ctx.config.get("models") or {}).get("policy_scopes") or ["projects"])
              if s in SCOPE_COLLECTIONS]
    return scopes or ["projects"]


def managed_folder_org_ids(ctx) -> dict[str, set[str]]:
    out = {"folders": set(), "organizations": set()}
    st = ctx.ws.get("scope_type")
    for sid in ctx.ws.get("scope_ids") or []:
        if st == "folder":
            out["folders"].add(str(sid))
        elif st == "organization":
            out["organizations"].add(str(sid))
    org = str((ctx.config.get("hub") or {}).get("org_id") or "")
    if org:
        out["organizations"].add(org)
    for fid in (ctx.config.get("models") or {}).get("managed_folders") or []:
        out["folders"].add(str(fid))
    return out


def scope_ref(ctx, scope_type: str, scope_id: str, *, for_write: bool = False) -> str:
    stype = str(scope_type or "").strip().lower()
    sid = str(scope_id or "").strip().lower()
    if stype not in SCOPE_COLLECTIONS:
        raise ApiError("bad_request", "Scope type must be one of: %s." % ", ".join(SCOPE_COLLECTIONS))
    if for_write and stype not in allowed_scope_types(ctx):
        raise ApiError("forbidden", "Writing model policies at '%s' level is disabled (models.policy_scopes=%s)."
                       % (stype, ",".join(allowed_scope_types(ctx))))
    if for_write and not (ctx.config.get("models") or {}).get("allow_org_policy_writes", True):
        raise ApiError("forbidden", "Model policy writes are disabled (models.allow_org_policy_writes=false).")
    if stype == "projects":
        if not config.valid_project(sid):
            raise ApiError("bad_request", "Invalid project id '%s'." % scope_id)
        if sid not in ctx.all_projects:
            raise ApiError("forbidden", "Project '%s' is not managed by this control plane." % sid)
    else:
        if not config.SCOPE_ID_RE.match(sid):
            raise ApiError("bad_request", "Folder/organization ids are numeric.")
        if sid not in managed_folder_org_ids(ctx)[stype]:
            raise ApiError("forbidden", "%s/%s is not a managed scope of this control plane." % (stype, sid))
    return "%s/%s" % (stype, sid)


def _split_scope(scope: str) -> tuple[str, str]:
    stype, sid = scope.split("/", 1)
    return stype, sid


def managed_scopes(ctx) -> list[str]:
    scopes = ["projects/%s" % p for p in ctx.all_projects]
    ids = managed_folder_org_ids(ctx)
    scopes += ["folders/%s" % f for f in sorted(ids["folders"])]
    scopes += ["organizations/%s" % o for o in sorted(ids["organizations"])]
    return scopes


# ---------------------------------------------------------------------------
# Org Policy REST
# ---------------------------------------------------------------------------

def _policy_name(scope: str) -> str:
    return "%s/policies/%s" % (scope, CONSTRAINT)


def read_policy(ctx, scope: str) -> dict | None:
    try:
        return ctx.rest("GET", "%s/%s" % (ORGPOLICY, _policy_name(scope)), timeout=20) or {}
    except GcpError as err:
        if err.kind == "not_found":
            return None
        raise


def read_effective(ctx, scope: str) -> dict | None:
    try:
        return ctx.rest("GET", "%s/%s:getEffectivePolicy" % (ORGPOLICY, _policy_name(scope)), timeout=20) or {}
    except GcpError as err:
        if err.kind == "not_found":
            return None
        raise


def _upstream(err: GcpError, scope: str) -> ApiError:
    if err.kind == "denied":
        return ApiError("forbidden", "The control-plane service account cannot access Organization Policy on %s "
                        "(grant roles/orgpolicy.policyAdmin on the organization, enable orgpolicy.googleapis.com, "
                        "check VPC-SC). roles/orgpolicy.policyAdmin can only be granted on an organization: a project "
                        "without an organization cannot use model access policies." % scope)
    return ApiError("upstream_error", "Organization Policy request failed on %s (%s)." % (scope, err.kind))


def parse_policy(policy: dict | None) -> dict:
    """Normalizes an Org Policy v2 resource into {mode, allowed_values, denied_values, inherit_from_parent, etag, ...}.

    Rules carrying a CEL `condition` are kept separate in `conditional_rules` so they are neither treated as
    unconditional allow/deny rules nor silently dropped.
    """
    if not policy:
        return {"mode": "inherit", "allowed_values": [], "denied_values": [], "inherit_from_parent": True,
                "etag": None, "update_time": None, "exists": False,
                "conditional_rules": [], "has_conditional_rules": False}
    spec = policy.get("spec") if isinstance(policy.get("spec"), dict) else {}
    rules = spec.get("rules") if isinstance(spec.get("rules"), list) else []
    allowed, denied = [], []
    conditional_rules = []
    allow_all = deny_all = False
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        cond = rule.get("condition")
        if cond:
            vals = rule.get("values") if isinstance(rule.get("values"), dict) else {}
            conditional_rules.append({
                "condition": dict(cond) if isinstance(cond, dict) else cond,
                "allow_all": bool(rule.get("allowAll")),
                "deny_all": bool(rule.get("denyAll")),
                "allowed_values": [str(v) for v in vals.get("allowedValues") or []],
                "denied_values": [str(v) for v in vals.get("deniedValues") or []],
            })
            continue
        if rule.get("allowAll"):
            allow_all = True
        if rule.get("denyAll"):
            deny_all = True
        vals = rule.get("values") if isinstance(rule.get("values"), dict) else {}
        allowed += [str(v) for v in vals.get("allowedValues") or []]
        denied += [str(v) for v in vals.get("deniedValues") or []]
    if spec.get("reset"):
        mode = "inherit"
    elif deny_all:
        mode = "deny_all"
    elif allowed and denied:
        mode = "mixed"
    elif allowed:
        mode = "allow_list"
    elif denied:
        mode = "deny_list"
    elif allow_all:
        mode = "unrestricted"
    elif conditional_rules:
        mode = "conditional"
    else:
        mode = "inherit" if not rules else "unrestricted"
    return {
        "mode": mode,
        "allowed_values": allowed,
        "denied_values": denied,
        "inherit_from_parent": bool(spec.get("inheritFromParent")),
        "etag": spec.get("etag") or policy.get("etag"),
        "update_time": spec.get("updateTime"),
        "exists": True,
        "conditional_rules": conditional_rules,
        "has_conditional_rules": bool(conditional_rules),
    }


def _value_parts(value: str) -> tuple[str | None, str, str | None]:
    try:
        return reg.parse_model_ref(value)
    except ApiError:
        return None, "", None


def value_matches(value: str, publisher: str, model_id: str, action: str) -> bool:
    vpub, vmid, vact = _value_parts(value)
    if not vmid:
        return False
    if vpub and publisher and vpub != publisher:
        return False
    if vact and vact != action:
        return False
    return reg.matches(model_id, vmid)


def decide(parsed_effective: dict, publisher: str, model_id: str, action: str = "predict") -> tuple[str, str]:
    """Evaluates an effective policy for one model action -> (allowed|denied|unknown, reason)."""
    mode = parsed_effective.get("mode")
    if mode == "conditional":
        return "unknown", "conditional rules require tag evaluation"
    if mode in ("inherit", "unrestricted") and not parsed_effective.get("denied_values"):
        return "allowed", "no restriction"
    if mode == "deny_all":
        return "denied", "deny_all"
    for v in parsed_effective.get("denied_values") or []:
        if value_matches(v, publisher, model_id, action):
            return "denied", "denied value %s" % v
    allowed = parsed_effective.get("allowed_values") or []
    if allowed:
        for v in allowed:
            if value_matches(v, publisher, model_id, action):
                return "allowed", "allowed value %s" % v
        return "denied", "not in allow list"
    return "allowed", "not denied"


def effective_for(ctx, scope: str) -> dict:
    def load(c):
        try:
            return {"ok": True, "parsed": parse_policy(read_effective(c, scope))}
        except GcpError as err:
            return {"ok": False, "error": err.kind}
    return ctx.memo("model_policy_eff", scope, load, ttl=60)


def access_evaluator(ctx, project: str, catalog: dict | None = None):
    """Returns fn(model_entry) -> per-surface access decision for one project."""
    from . import surface_models, user_model_rules  # noqa: F401
    probes = ctx.run({
        "eff": lambda: effective_for(ctx, "projects/%s" % project),
        "ge": lambda: surface_models.ge_model_states(ctx, project),
        "agy": lambda: surface_models.agy_config(ctx, project),
    })
    eff = probes["eff"][1] if probes["eff"][0] else {"ok": False, "error": "error"}
    ge_states = probes["ge"][1] if probes["ge"][0] else None
    agy = probes["agy"][1] if probes["agy"][0] else {}

    def evaluate(entry: dict) -> dict:
        pub, mid = entry.get("publisher") or reg.guess_publisher(entry["id"]), entry["id"]
        out = {"project_id": project}
        if eff.get("ok"):
            decision, reason = decide(eff["parsed"], pub, mid, "predict")
            out["gemini_platform"] = {"decision": decision, "reason": reason, "enforcement": "org_policy",
                                "policy_mode": eff["parsed"]["mode"]}
        else:
            out["gemini_platform"] = {"decision": "unknown", "reason": eff.get("error"), "enforcement": "org_policy"}
        if ge_states is None:
            out["gemini_enterprise"] = {"decision": "unknown", "enforcement": "app_model_config"}
        elif not ge_states:
            out["gemini_enterprise"] = {"decision": "not_applicable", "reason": "no Gemini Enterprise app in project",
                                        "enforcement": "app_model_config"}
        else:
            apps = {}
            for app_id, models in ge_states.items():
                state = models.get(mid)
                apps[app_id] = "disabled" if state == "off" else ("enabled" if state == "on" else "product_default")
            out["gemini_enterprise"] = {"decision": "per_app", "apps": apps, "enforcement": "app_model_config"}
        agy_locs = {loc: e for loc, e in (agy or {}).items() if e.get("available")}
        if not agy_locs:
            out["antigravity"] = {"decision": "not_applicable" if agy else "unknown",
                                  "enforcement": "console_only"}
        else:
            locs = {}
            for loc, e in agy_locs.items():
                allowed = (e.get("allowed_models") or []) + (e.get("allowed_third_party_models") or [])
                locs[loc] = ("allowed" if not allowed or any(reg.matches(mid, a) for a in allowed) else "denied")
            out["antigravity"] = {"decision": "per_location", "locations": locs, "enforcement": "console_only",
                                  "write_mode": "console_required"}
        return out
    return evaluate


# ---------------------------------------------------------------------------
# Intent storage & spec building
# ---------------------------------------------------------------------------

def _intent(ctx, scope: str) -> dict | None:
    doc, _ = ctx.store.load(INTENT_DOC)
    rec = dict_field(doc, "scopes", doc_name=INTENT_DOC).get(scope)
    return dict(rec) if isinstance(rec, dict) else None


def _save_intent(ctx, scope: str, intent: dict | None):
    def save(d):
        scopes = dict(dict_field(d, "scopes", doc_name=INTENT_DOC))
        if intent is None:
            scopes.pop(scope, None)
        else:
            scopes[scope] = intent
        d["scopes"] = scopes
        return d
    ctx.store.mutate(INTENT_DOC, save)


def _validate_actions(raw) -> list[str]:
    if raw is None:
        return None
    if not isinstance(raw, list) or not raw:
        raise ApiError("bad_request", "Field 'actions' must be a non-empty list of: %s." % ", ".join(reg.ACTIONS))
    out = []
    for a in raw:
        a = str(a or "").strip().lower()
        if a not in reg.ACTIONS:
            raise ApiError("bad_request", "Invalid action '%s'. Valid: %s." % (a, ", ".join(reg.ACTIONS)))
        if a not in out:
            out.append(a)
    return out


def parse_request(ctx, body: dict) -> dict:
    mode = str(body.get("mode") or "").strip().lower()
    if mode not in MODES:
        raise ApiError("bad_request", "Field 'mode' must be one of: %s." % ", ".join(MODES))
    models = body.get("models")
    if models is None:
        models = []
    if not isinstance(models, list) or len(models) > 1000:
        raise ApiError("bad_request", "Field 'models' must be a list of model ids or patterns (max 1000).")
    if mode == "deny_list" and not models:
        raise ApiError("bad_request", "deny_list requires at least one model.")
    actions = _validate_actions(body.get("actions")) or list(
        (ctx.config.get("models") or {}).get("default_actions") or ["predict"])
    inherit = body.get("inherit_from_parent", False)
    if not isinstance(inherit, bool):
        raise ApiError("bad_request", "Field 'inherit_from_parent' must be a boolean.")
    force = body.get("force", False)
    if not isinstance(force, bool):
        raise ApiError("bad_request", "Field 'force' must be a boolean.")
    for m in models:
        reg.parse_model_ref(m)
    return {"mode": mode, "models": [str(m).strip().lower() for m in models], "actions": actions,
            "inherit_from_parent": inherit, "force": force,
            "reason": str(body.get("reason") or "")[:300]}


def build_values(ctx, catalog: dict, req: dict) -> tuple[list[str], list[tuple[str, str]]]:
    pairs = reg.expand(catalog, req["models"])
    values = []
    for pub, mid in pairs:
        for action in req["actions"]:
            v = "publishers/%s/models/%s:%s" % (pub, mid, action)
            if v not in values:
                values.append(v)
    if req["mode"] == "allow_list" and pairs:
        for helper in (ctx.config.get("models") or {}).get("always_allow") or []:
            hpub, hmid, hact = reg.parse_model_ref(helper)
            hv = "publishers/%s/models/%s:%s" % (hpub, hmid, hact or "predict")
            if hpub == "anthropic" and not any(p == "anthropic" for p, _ in pairs):
                continue
            if hv not in values:
                values.append(hv)
    limit = int((ctx.config.get("models") or {}).get("max_policy_values") or 500)
    if len(values) > limit:
        raise ApiError("unprocessable", "The policy would contain %d values; Organization Policy allows at most %d. "
                       "Narrow the patterns or actions." % (len(values), limit))
    return values, pairs


def build_spec(req: dict, values: list[str], etag: str | None) -> dict | None:
    mode = req["mode"]
    if mode == "inherit":
        return None
    if mode == "unrestricted":
        rules = [{"allowAll": True}]
    elif mode == "deny_all":
        rules = [{"denyAll": True}]
    elif mode == "allow_list":
        rules = [{"values": {"allowedValues": values}}]
    else:
        rules = [{"values": {"deniedValues": values}}]
    spec = {"rules": rules}
    if req["inherit_from_parent"] and mode in ("allow_list", "deny_list"):
        spec["inheritFromParent"] = True
    if etag:
        spec["etag"] = etag
    return spec


def policy_view(ctx, scope: str, *, parsed: dict | None = None, effective: dict | None = None,
                intent: dict | None = None, catalog: dict | None = None) -> dict:
    stype, sid = _split_scope(scope)
    view = {
        "object": "model_access_policy",
        "scope": scope,
        "scope_type": stype,
        "scope_id": sid,
        "constraint": "constraints/" + CONSTRAINT,
    }
    if parsed is not None:
        models = []
        for v in (parsed.get("allowed_values") if parsed["mode"] == "allow_list" else parsed.get("denied_values")) or []:
            pub, mid, act = _value_parts(v)
            if mid:
                models.append({"publisher": pub, "model": mid, "action": act or "*", "value": v})
        view.update(mode=parsed["mode"], models=models, allowed_values=parsed["allowed_values"],
                    denied_values=parsed["denied_values"], inherit_from_parent=parsed["inherit_from_parent"],
                    etag=parsed["etag"], update_time=parsed["update_time"], policy_exists=parsed["exists"])
        if parsed.get("has_conditional_rules"):
            view["has_conditional_rules"] = True
            view["conditional_rules"] = list(parsed.get("conditional_rules") or [])
    if effective is not None:
        eff_view = {"mode": effective["mode"], "allowed_values": effective["allowed_values"],
                    "denied_values": effective["denied_values"]}
        if effective.get("has_conditional_rules"):
            eff_view["has_conditional_rules"] = True
            eff_view["conditional_rules"] = list(effective.get("conditional_rules") or [])
        view["effective"] = eff_view
    if intent is not None:
        view["intent"] = {k: intent.get(k) for k in ("mode", "models", "actions", "inherit_from_parent", "updated_at",
                                                     "updated_by", "reason")}
        if catalog is not None and parsed is not None and intent.get("mode") in ("allow_list", "deny_list"):
            try:
                expected, _ = build_values(ctx, catalog, dict(intent, force=False))
                current = parsed["allowed_values"] if intent["mode"] == "allow_list" else parsed["denied_values"]
                view["drift"] = sorted(set(expected) ^ set(current))
            except ApiError:
                view["drift"] = None
    view["managed_by_api"] = intent is not None
    return view


# ---------------------------------------------------------------------------
# Impact preview
# ---------------------------------------------------------------------------

def _scope_preview_projects(ctx, scope: str) -> tuple[set[str], bool, str | None]:
    """Returns (project_ids, approximate, note) for impact preview of a scope."""
    stype, sid = _split_scope(scope)
    if stype == "projects":
        return {sid}, False, None
    all_managed = set(ctx.all_projects)
    from . import scope as scope_svc
    singular = stype[:-1]  # "folder" | "organization"
    if scope_svc.is_live(ctx):
        try:
            limit = scope_svc.max_projects(ctx)
            ckey = ("scope_discovery", singular, (sid,), limit)
            walked, _ = ctx.app.cache.get_or_compute(
                ckey, scope_svc.DISCOVERY_TTL,
                lambda: scope_svc._walk_scope(ctx, (singular, (sid,), limit)),  # pylint: disable=protected-access
            )
            if isinstance(walked, dict) and not walked.get("errors"):
                descendants = {item.get("id") for item in (walked.get("projects") or []) if item.get("id")}
                matched = descendants & all_managed
                if walked.get("truncated"):
                    return matched, True, (
                        "Scope hierarchy listing for %s was truncated; preview may omit some descendant projects."
                        % scope
                    )
                return matched, False, None
        except Exception as err:  # pylint: disable=broad-except
            LOG.debug("impact preview scope walk skipped for %s: %s", scope, type(err).__name__)
    note = ("Folder/organization hierarchy for %s was not resolved; preview covers all %d managed workspace projects."
            % (scope, len(all_managed)))
    return all_managed, True, note


def impact_preview(ctx, scope: str, parsed_new: dict, catalog: dict, days: int = DEFAULT_PREVIEW_DAYS) -> dict:
    """Which users/models in the scope's projects used now-denied Vertex AI models during the last N days.

    `constraints/vertexai.allowedModels` only affects Vertex AI (`gemini_platform`), so non-Vertex surfaces
    (such as Antigravity and Gemini Enterprise) are excluded.
    """
    from . import usage as usage_svc
    projects, scope_approx, scope_note = _scope_preview_projects(ctx, scope)
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=days)
    res = usage_svc.collect_usage(ctx.child(params={}), start, end, surfaces=("gemini_platform",))
    newly_denied: dict[str, dict] = {}
    for email, rec in res.users.items():
        for proj, prec in (rec.get("by_project") or {}).items():
            if proj not in projects:
                continue
            by_surf = prec.get("by_surface")
            if isinstance(by_surf, dict):
                gp = by_surf.get("gemini_platform") or {}
                model_items = (gp.get("by_model") or {}).items()
            else:
                model_items = [
                    (k, v) for k, v in (prec.get("by_model") or {}).items()
                    if (v.get("surface") or "gemini_platform") == "gemini_platform"
                ]
            for model, mrec in model_items:
                pub = mrec.get("publisher") or (catalog.get(model) or {}).get("publisher") or \
                    reg.guess_publisher(model, catalog) or ""
                decision, _ = decide(parsed_new, pub, model, "predict")
                if decision == "denied":
                    m = newly_denied.setdefault(model, {"model": model, "users": set(), "requests": 0,
                                                        "total_tokens": 0, "projects": set()})
                    m["users"].add(email)
                    m["projects"].add(proj)
                    m["requests"] += mrec.get("requests", 0)
                    m["total_tokens"] += mrec.get("total_tokens", 0)
    models = [{"model": m["model"], "affected_users": len(m["users"]), "requests": m["requests"],
               "total_tokens": m["total_tokens"], "projects": sorted(m["projects"]),
               "sample_users": sorted(m["users"])[:20]} for m in newly_denied.values()]
    models.sort(key=lambda r: (-r["affected_users"], -r["requests"]))
    allowed_catalog = [e["id"] for e in catalog.values() if not e.get("hidden")
                       and decide(parsed_new, e["publisher"], e["id"])[0] == "allowed"]
    out = {"window_days": days, "surface": "gemini_platform", "telemetry_ok": res.ok,
           "denied_models_in_use": models,
           "affected_users": len({u for m in newly_denied.values() for u in m["users"]}),
           "catalog_models_allowed": len(allowed_catalog), "catalog_models_total":
               sum(1 for e in catalog.values() if not e.get("hidden"))}
    if scope_approx:
        out["scope_approximate"] = True
        out["scope_note"] = scope_note
    return out


# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------

def apply_policy(ctx, scope: str, req: dict, *, dry_run: bool, if_match: str | None = None,
                 catalog: dict | None = None, preview: bool = True) -> dict:
    catalog = catalog if catalog is not None else reg.load_catalog(ctx)
    try:
        current_raw = read_policy(ctx, scope)
    except GcpError as err:
        raise _upstream(err, scope)
    current = parse_policy(current_raw)
    if if_match and if_match.strip() != "*":
        cur_etag = str(current.get("etag") or "").strip('"')
        if not cur_etag or if_match.strip().strip('"') != cur_etag:
            raise ApiError("precondition_failed",
                           "If-Match does not match the current policy etag '%s'." % (current.get("etag") or "none"))
    values, pairs = build_values(ctx, catalog, req) if req["mode"] in ("allow_list", "deny_list") else ([], [])
    if req["mode"] == "allow_list" and not pairs and not req["force"]:
        raise ApiError("lockout_prevented", "An allow_list with no models would block every Model Garden model in %s. "
                       "Pass force=true to confirm, or use mode=deny_all." % scope)
    if req["mode"] == "deny_all" and not req["force"]:
        raise ApiError("lockout_prevented", "mode=deny_all blocks every Model Garden model in %s. Pass force=true." % scope)
    new_parsed = {
        "mode": req["mode"] if req["mode"] != "inherit" else "inherit",
        "allowed_values": values if req["mode"] == "allow_list" else [],
        "denied_values": values if req["mode"] == "deny_list" else [],
        "inherit_from_parent": req["inherit_from_parent"], "etag": None, "update_time": None, "exists": True,
        "conditional_rules": [], "has_conditional_rules": False,
    }
    result = {
        "object": "model_access_change",
        "scope": scope,
        "dry_run": dry_run,
        "before": policy_view(ctx, scope, parsed=current),
        "after": policy_view(ctx, scope, parsed=new_parsed),
        "expanded_models": ["%s/%s" % p for p in pairs],
    }
    if preview:
        try:
            result["impact"] = impact_preview(ctx, scope, new_parsed, catalog)
        except Exception as err:  # pylint: disable=broad-except
            result["impact"] = {"error": type(err).__name__}
    same = (current["mode"] == new_parsed["mode"] and set(current["allowed_values"]) == set(new_parsed["allowed_values"])
            and set(current["denied_values"]) == set(new_parsed["denied_values"])
            and current["inherit_from_parent"] == new_parsed["inherit_from_parent"]
            and not current.get("has_conditional_rules")) or \
           (req["mode"] == "inherit" and not current["exists"])
    if dry_run:
        result["status"] = "dry_run" if not same else "unchanged"
        return result
    intent = {"mode": req["mode"], "models": req["models"], "actions": req["actions"],
              "inherit_from_parent": req["inherit_from_parent"], "updated_at": now_iso(),
              "updated_by": ctx.caller.id, "reason": req.get("reason")}
    if same:
        _save_intent(ctx, scope, None if req["mode"] == "inherit" else intent)
        result["status"] = "unchanged"
        return result
    name = _policy_name(scope)
    try:
        if req["mode"] == "inherit":
            ctx.rest("DELETE", "%s/%s" % (ORGPOLICY, name), timeout=30)
        else:
            spec = build_spec(req, values, current.get("etag"))
            body = {"name": name, "spec": spec}
            if current["exists"]:
                ctx.rest("PATCH", "%s/%s" % (ORGPOLICY, name), json_body=body, timeout=30)
            else:
                ctx.rest("POST", "%s/%s/policies" % (ORGPOLICY, scope), json_body=body, timeout=30)
    except GcpError as err:
        if err.kind == "denied":
            raise ApiError("forbidden", "The control-plane service account lacks orgpolicy.policies.* on %s "
                           "(grant roles/orgpolicy.policyAdmin)." % scope)
        if err.kind in ("precondition", "conflict"):
            raise ApiError("precondition_failed", "The policy changed concurrently on %s; re-read and retry." % scope)
        if err.kind == "invalid":
            # The upstream text can name resources of other scopes: it goes to the server log, not the response.
            LOG.warning("Organization Policy rejected the change scope=%s reason=%s message=%s", scope,
                        log_safe(err.reason, 80), log_safe(err.message))
            raise ApiError("unprocessable", "Organization Policy rejected the change on %s as invalid%s. The upstream "
                           "detail is in the server log." % (scope, upstream_reason_suffix(err)))
        raise ApiError("upstream_error", "Organization Policy update failed on %s (%s)." % (scope, err.kind))
    _save_intent(ctx, scope, None if req["mode"] == "inherit" else intent)
    if getattr(ctx.app, "cache", None) is not None:
        ctx.app.cache.clear("model_policy_eff")
        ctx.app.cache.clear("model_policy_raw")
    op = operations.create(ctx, "model_access.update", target=scope,
                           detail="Organization Policy %s updated; enforcement typically within minutes (up to ~15)."
                                  % CONSTRAINT,
                           verify={"scope": scope, "mode": new_parsed["mode"],
                                   "allowed": new_parsed["allowed_values"], "denied": new_parsed["denied_values"]})
    result["status"] = "applied"
    result["operation"] = op
    audit.write_audit(ctx, "model_policy.updated", target=scope, details={
        "mode": req["mode"], "models": req["models"], "actions": req["actions"], "values": len(values),
        "reason": req.get("reason"), "operation": op["id"]})
    webhooks.dispatch_event(ctx, "model.access_changed", {
        "surface": "gemini_platform", "scope": scope, "mode": req["mode"], "models": req["models"],
        "expanded_models": result["expanded_models"], "operation_id": op["id"], "actor": ctx.caller.id,
    })
    return result


def _verify_model_access(ctx, op: dict):
    v = op.get("verify") or {}
    scope = v.get("scope")
    if not scope:
        return None
    parsed = parse_policy(read_policy(ctx, scope))
    if v.get("mode") == "inherit":
        return "succeeded" if not parsed["exists"] else None
    if set(parsed["allowed_values"]) == set(v.get("allowed") or []) and \
            set(parsed["denied_values"]) == set(v.get("denied") or []):
        return None  # stored correctly; wait for propagation window to report success
    return "failed"


operations.VERIFIERS["model_access"] = _verify_model_access


# ---------------------------------------------------------------------------
# REST handlers
# ---------------------------------------------------------------------------

def _dry_run(ctx) -> bool:
    raw = (ctx.body or {}).get("dryRun", (ctx.body or {}).get("dry_run"))
    if raw is None:
        raw = str(ctx.params.get("dryRun") or ctx.params.get("dry_run") or "").lower() in ("1", "true")
    if not isinstance(raw, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be a boolean.")
    return raw


def _read_policy_cached(ctx, scope: str, *, fresh: bool = False) -> dict:
    srv_ttl = (ctx.config.get("server") or {}).get("cache_ttl_seconds")
    ttl = 0.0 if (srv_ttl is not None and float(srv_ttl) <= 0) else min(
        60.0, float(srv_ttl) if srv_ttl is not None else 60.0)
    cache = getattr(ctx.app, "cache", None)
    if fresh or cache is None or ttl <= 0:
        parsed = parse_policy(read_policy(ctx, scope))
        if cache is not None and ttl > 0:
            cache.set(("model_policy_raw", ctx.version, scope), parsed, ttl)
        return parsed
    val, _ = cache.get_or_compute(("model_policy_raw", ctx.version, scope), ttl,
                                  lambda: parse_policy(read_policy(ctx, scope)))
    return val


def list_policies(ctx) -> dict:
    """GET /v1/model-access?scope_type=&fresh=&limit=&cursor="""
    stype = (ctx.params.get("scope_type") or "").strip().lower()
    fresh = str(ctx.params.get("fresh") or "").lower() in ("1", "true")
    scopes = managed_scopes(ctx)
    if stype:
        scopes = [s for s in scopes if s.startswith(stype + "/")]
    page = paginate_list(scopes, ctx.params, default_limit=50, max_limit=200)
    catalog = reg.load_catalog(ctx)
    tasks = {s: (lambda s=s: (_read_policy_cached(ctx, s, fresh=fresh), _intent(ctx, s))) for s in page["data"]}
    outcomes = ctx.run(tasks) if tasks else {}
    data = []
    for s in page["data"]:
        ok, val = outcomes.get(s, (False, None))
        if ok:
            parsed, intent = val
            data.append(policy_view(ctx, s, parsed=parsed, intent=intent, catalog=catalog))
        else:
            data.append(dict(policy_view(ctx, s), error=getattr(val, "kind", "error")))
    page["data"] = data
    return page


def get_policy(ctx) -> dict:
    """GET /v1/model-access/{scope_type}/{scope_id}"""
    scope = scope_ref(ctx, ctx.path_params.get("scope_type"), ctx.path_params.get("scope_id"))
    catalog = reg.load_catalog(ctx)
    try:
        parsed = parse_policy(read_policy(ctx, scope))
        eff_raw = read_effective(ctx, scope)
    except GcpError as err:
        raise _upstream(err, scope)
    return policy_view(ctx, scope, parsed=parsed, effective=parse_policy(eff_raw) if eff_raw is not None else None,
                       intent=_intent(ctx, scope), catalog=catalog)


def put_policy(ctx) -> dict:
    """PUT /v1/model-access/{scope_type}/{scope_id} {mode, models, actions?, inherit_from_parent?, force?, dryRun?}"""
    scope = scope_ref(ctx, ctx.path_params.get("scope_type"), ctx.path_params.get("scope_id"), for_write=True)
    req = parse_request(ctx, ctx.body or {})
    return apply_policy(ctx, scope, req, dry_run=_dry_run(ctx), if_match=ctx.headers.get("if-match"))


def delete_policy(ctx) -> dict:
    """DELETE /v1/model-access/{scope_type}/{scope_id}: removes the policy (scope inherits from its parent)."""
    scope = scope_ref(ctx, ctx.path_params.get("scope_type"), ctx.path_params.get("scope_id"), for_write=True)
    req = {"mode": "inherit", "models": [], "actions": ["predict"], "inherit_from_parent": True, "force": False,
           "reason": str((ctx.body or {}).get("reason") or "")[:300]}
    return apply_policy(ctx, scope, req, dry_run=_dry_run(ctx), if_match=ctx.headers.get("if-match"))


def preview_policy(ctx) -> dict:
    """POST /v1/model-access/{scope_type}/{scope_id}/preview: same body as PUT, never writes."""
    scope = scope_ref(ctx, ctx.path_params.get("scope_type"), ctx.path_params.get("scope_id"))
    req = parse_request(ctx, ctx.body or {})
    req["force"] = True
    return apply_policy(ctx, scope, req, dry_run=True)


def _model_toggle(ctx, allow: bool) -> dict:
    scope = scope_ref(ctx, ctx.path_params.get("scope_type"), ctx.path_params.get("scope_id"), for_write=True)
    catalog = reg.load_catalog(ctx)
    pub, mid, _ = reg.resolve(catalog, ctx.path_params.get("model_id") or "")
    model_ref = "%s/%s" % (pub, mid)
    body = ctx.body or {}
    intent = _intent(ctx, scope)
    try:
        current = parse_policy(read_policy(ctx, scope))
    except GcpError as err:
        raise _upstream(err, scope)
    actions = _validate_actions(body.get("actions")) or (intent or {}).get("actions") or list(
        (ctx.config.get("models") or {}).get("default_actions") or ["predict"])
    mode = current["mode"]
    if intent and intent.get("mode") in ("allow_list", "deny_list"):
        mode = intent["mode"]
        models = list(intent.get("models") or [])
    elif mode in ("allow_list", "deny_list"):
        vals = current["allowed_values"] if mode == "allow_list" else current["denied_values"]
        models = []
        for v in vals:
            vpub, vmid, _ = _value_parts(v)
            ref = "%s/%s" % (vpub, vmid)
            if vmid and ref not in models and not (mode == "allow_list" and vmid == "count-tokens"):
                models.append(ref)
    else:
        models = []

    def present(lst):
        return [m for m in lst if reg.matches(mid, m.split("/", 1)[-1]) and
                (("/" not in m) or m.split("/", 1)[0] == pub)]

    if allow:
        if mode == "allow_list":
            if not present(models):
                models.append(model_ref)
        elif mode == "deny_list":
            hits = present(models)
            if any("*" in h or "?" in h for h in hits):
                raise ApiError("conflict", "Model '%s' is denied by pattern(s) %s; edit the policy with PUT instead."
                               % (mid, ", ".join(hits)))
            models = [m for m in models if m not in hits]
            if not models:
                mode = "inherit"
        elif mode == "deny_all":
            mode, models = "allow_list", [model_ref]
        else:
            eff = effective_for(ctx, scope)
            if eff.get("ok") and decide(eff["parsed"], pub, mid)[0] == "denied":
                raise ApiError("conflict", "Model '%s' is denied by an inherited policy above %s; change it at the "
                               "parent folder/organization." % (mid, scope))
            return {"object": "model_access_change", "scope": scope, "status": "unchanged",
                    "detail": "Model is already allowed (no restriction at this scope)."}
    else:
        if mode == "allow_list":
            hits = present(models)
            if any("*" in h or "?" in h for h in hits):
                raise ApiError("conflict", "Model '%s' is allowed by pattern(s) %s; edit the policy with PUT instead."
                               % (mid, ", ".join(hits)))
            models = [m for m in models if m not in hits]
        elif mode == "deny_list":
            if not present(models):
                models.append(model_ref)
        elif mode == "deny_all":
            return {"object": "model_access_change", "scope": scope, "status": "unchanged",
                    "detail": "All models are already denied at this scope."}
        else:
            mode, models = "deny_list", [model_ref]
    force = body.get("force", False)
    if not isinstance(force, bool):
        raise ApiError("bad_request", "Field 'force' must be a boolean.")
    req = {"mode": mode, "models": models, "actions": actions,
           "inherit_from_parent": bool((intent or {}).get("inherit_from_parent", current["inherit_from_parent"])),
           "force": force, "reason": str(body.get("reason") or "")[:300]}
    return apply_policy(ctx, scope, req, dry_run=_dry_run(ctx), catalog=catalog)


def allow_model(ctx) -> dict:
    """POST /v1/model-access/{scope_type}/{scope_id}/models/{model_id}/allow (lift a restriction)."""
    return _model_toggle(ctx, True)


def restrict_model(ctx) -> dict:
    """POST /v1/model-access/{scope_type}/{scope_id}/models/{model_id}/restrict"""
    return _model_toggle(ctx, False)


def _max_bulk_projects(ctx) -> int:
    qcfg = (ctx.config.get("quotas") or {})
    try:
        return max(1, min(MAX_BULK_SCOPES, int(qcfg.get("max_bulk_projects") or 25)))
    except (TypeError, ValueError):
        return 25


def bulk_apply(ctx) -> dict:
    """POST /v1/model-access/bulk-apply {scopes: ["projects/*"] | [...], mode, models, actions?, dryRun?, force?}"""
    body = ctx.body or {}
    raw_in = body.get("scopes")
    if raw_in is None:
        raw_scopes = ["projects/*"]
    else:
        if not isinstance(raw_in, list) or not raw_in or len(raw_in) > MAX_BULK_SCOPES:
            raise ApiError("bad_request", "Field 'scopes' must be a non-empty list (max %d)." % MAX_BULK_SCOPES)
        raw_scopes = raw_in
    scopes = []
    truncated_projects = 0
    total_projects = 0
    for s in raw_scopes:
        s = str(s or "").strip().lower()
        if s == "projects/*":
            cap = _max_bulk_projects(ctx)
            selected, total_p, trunc = ctx.bounded_projects(cap)
            if trunc:
                truncated_projects = total_p - len(selected)
                total_projects = total_p
                ctx.warn("model_access", "projects_truncated",
                         "Bulk model-access apply capped at %d of %d projects (set quotas.max_bulk_projects or "
                         "apply at organization/folder scope)." % (len(selected), total_p))
            scopes += ["projects/%s" % p for p in selected]
            continue
        if "/" not in s:
            raise ApiError("bad_request", "Scope '%s' must look like projects/ID, folders/ID or organizations/ID." % s)
        stype, sid = s.split("/", 1)
        scopes.append(scope_ref(ctx, stype, sid, for_write=True))
    for s in scopes:
        scope_ref(ctx, *_split_scope(s), for_write=True)
    scopes = list(dict.fromkeys(scopes))
    req = parse_request(ctx, body)
    dry_run = _dry_run(ctx)
    catalog = reg.load_catalog(ctx)
    tasks = {s: (lambda s=s: apply_policy(ctx, s, dict(req), dry_run=dry_run, catalog=catalog, preview=False))
             for s in scopes}
    outcomes = ctx.run(tasks) if tasks else {}
    results = []
    for s in scopes:
        ok, val = outcomes.get(s, (False, None))
        if ok:
            results.append({k: val.get(k) for k in ("scope", "status", "operation", "expanded_models")})
        else:
            # ApiError messages are written by this service; anything else (an unclassified upstream failure) is
            # reported by its code only.
            results.append({"scope": s, "status": "failed", "error": getattr(val, "code", getattr(val, "kind", "error")),
                            "message": val.message[:300] if isinstance(val, ApiError) else "Upstream call failed."})
    counts = {k: sum(1 for r in results if r["status"] == k) for k in ("applied", "unchanged", "failed")}
    planned = sum(1 for r in results if r["status"] == "dry_run")
    audit.write_audit(ctx, "model_policy.bulk_applied", target="bulk",
                      details={"scopes": len(scopes), "mode": req["mode"], "models": req["models"],
                               "dry_run": dry_run, "planned": planned, **counts})
    out = {"object": "bulk_result", "dry_run": dry_run, "planned": planned, "results": results, **counts}
    if truncated_projects:
        out["truncated_projects"] = truncated_projects
        out["total_projects"] = total_projects
    return out


RECONCILE_BATCH = 10


def reconcile(ctx, *, dry_run: bool = False) -> dict:
    """Re-expands stored intents (new model versions) and applies drift. Used by API and the scheduled enforcer."""
    doc, _ = ctx.store.load(INTENT_DOC)
    catalog = reg.load_catalog(ctx)
    pending = [
        (scope, intent)
        for scope, intent in sorted(dict_field(doc, "scopes", doc_name=INTENT_DOC).items())
        if isinstance(intent, dict) and intent.get("mode") in ("allow_list", "deny_list")
    ]
    results = []
    for start in range(0, len(pending), RECONCILE_BATCH):
        chunk = pending[start:start + RECONCILE_BATCH]
        tasks = {}
        skipped: dict[str, dict] = {}
        for scope, intent in chunk:
            if "/" not in scope:
                skipped[scope] = {"scope": scope, "status": "skipped", "error": "bad_request",
                                  "message": "Invalid stored scope."}
                continue
            try:
                checked_scope = scope_ref(ctx, *_split_scope(scope), for_write=True)
            except ApiError as err:
                LOG.warning("model_access reconcile skipped scope=%s code=%s", log_safe(scope, 120), err.code)
                ctx.warn("model_access", "reconcile_scope_skipped",
                         "Skipped model policy reconcile for %s: %s" % (scope, err.message[:200]))
                skipped[scope] = {"scope": scope, "status": "skipped", "error": err.code,
                                  "message": err.message[:200]}
                continue
            req = {
                "mode": intent["mode"], "models": intent.get("models") or [],
                "actions": intent.get("actions") or ["predict"],
                "inherit_from_parent": bool(intent.get("inherit_from_parent")),
                "force": False, "reason": "reconcile",
            }
            tasks[scope] = (lambda s=checked_scope, r=req: apply_policy(
                ctx, s, r, dry_run=dry_run, catalog=catalog, preview=False))
        outcomes = ctx.run(tasks) if tasks else {}
        for scope, _ in chunk:
            if scope in skipped:
                results.append(skipped[scope])
                continue
            ok, val = outcomes.get(scope, (False, None))
            if ok:
                results.append({"scope": scope, "status": val["status"], "operation": val.get("operation")})
            elif isinstance(val, ApiError):
                if val.code == "lockout_prevented":
                    LOG.warning("model_access reconcile kept existing policy scope=%s reason=lockout_prevented",
                                log_safe(scope, 120))
                    ctx.warn("model_access", "reconcile_lockout_prevented",
                             "Kept existing policy on %s: %s" % (scope, val.message[:200]))
                results.append({"scope": scope, "status": "failed", "error": val.code, "message": val.message[:200]})
            else:
                results.append({"scope": scope, "status": "failed", "error": getattr(val, "kind", "error"),
                                "message": "Upstream call failed."})
    return {"object": "model_access_reconcile", "dry_run": dry_run, "results": results,
            "applied": sum(1 for r in results if r["status"] == "applied"),
            "skipped": sum(1 for r in results if r["status"] == "skipped")}


def reconcile_handler(ctx) -> dict:
    """POST /v1/model-access/reconcile {dryRun?}"""
    return reconcile(ctx, dry_run=_dry_run(ctx))
