"""Per-user model rules: allow/deny lists and per-model rate/volume limits, enforced by detection + IAM Deny block.

Google Cloud cannot restrict *which model* an individual user may call (IAM Deny conditions cannot target a model and
Organization Policy works per project/folder/org). This module closes that gap the same way per-key limits of
other AI vendor admin APIs feel to a customer portal:

  1. Rules: a workspace `default` rule, optional per-group rules (resolved by group priority) and per-user
     overrides (user > group > default):
       {mode: allow_list|deny_list|unrestricted|inherit, models: [patterns], surfaces: [...],
        limits: [{model, rpm, tpm, daily_requests, daily_tokens, monthly_requests, monthly_tokens, monthly_cost}],
        on_violation: block_service|notify, block_services: [...], block_minutes, until, note}
  2. Detection: real-time (Pub/Sub push of inference logs -> check_event, sub-minute) and the scheduled
     safety net (enforce cycle -> evaluate_all over today's and the current calendar month's usage on every surface).
  3. Action (default `notify`; blocking is opt-in via `models.violation_action=block_service` and a rule with
     `on_violation: block_service`): when blocking is enabled, the user is added to
     the IAM Deny v2 managed policy for the violating surface(s) (same engine as spend-cap blocks, ~1-2 min to apply),
     a `user.model_violation` webhook + audit entry is emitted, and the block lifts automatically at `until`
     (window reset / block_minutes) or on POST /v1/users/{email}/unblock.
  4. Multi-project: by default (`models.violation_block_scope: project`) the block applies only to the managed
     project(s) where the violating request ran - a user assigned to several projects keeps working elsewhere.
     Set `all` to block the user in every managed project.

Model patterns are matched against the model id recorded in the log; publisher-qualified patterns
(`anthropic/*`) use the publisher from the log resource / Model Garden, never a name-based guess.
"""

from __future__ import annotations

import datetime as dt
import logging
import math
import secrets
import threading

from .. import config, identity, timeutil
from ..httpkit import ApiError, iso_z, now_iso, paginate_list
from ..store import dict_field, list_field
from . import audit, limits, model_registry as reg, sa_exposure, webhooks

LOG = logging.getLogger("usage_caps_api.user_model_rules")

RULES_DOC = "user_model_rules"
MODES = ("allow_list", "deny_list", "unrestricted", "inherit")
LIMIT_METRICS = ("rpm", "tpm", "daily_requests", "daily_tokens", "monthly_requests", "monthly_tokens", "monthly_cost")
REALTIME_METRICS = ("rpm", "tpm")
DEFAULT_RATE_BLOCK_MINUTES = 15
# Model-rule blocks always expire: a missing / 0 `block_minutes` (rule or `models.violation_block_minutes`) falls back
# to this instead of "blocked until someone unblocks" (a leftover rule must never block a person indefinitely).
DEFAULT_MODEL_BLOCK_MINUTES = 60
MAX_VIOLATIONS = 2000
MAX_ACTIONED = 5000
MAX_RULE_MODELS = 200
MAX_LIMITS = 50
_APPLY_LOCK = threading.Lock()
_APPLY_LOCKS_GUARD = threading.Lock()


def _apply_lock_for(ctx) -> threading.Lock:
    app = getattr(ctx, "app", None)
    if app is None:
        return _APPLY_LOCK
    lk = getattr(app, "_model_rules_apply_lock", None)
    if lk is not None:
        return lk
    with _APPLY_LOCKS_GUARD:
        lk = getattr(app, "_model_rules_apply_lock", None)
        if lk is None:
            lk = threading.Lock()
            try:
                setattr(app, "_model_rules_apply_lock", lk)
            except Exception:  # pylint: disable=broad-except
                return _APPLY_LOCK
        return lk


class _SkipRulesWrite(Exception):
    """Sentinel raised inside `save_rules` when another thread/instance already recorded every violation key."""


class _SkipBlocksWrite(Exception):
    """Sentinel raised inside `save_blocks` when active blocks in `user_caps` already cover every wanted hold."""


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def _services(raw, field: str) -> list[str] | None:
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ApiError("bad_request", "Field '%s' must be a list of: %s." % (field, ", ".join(config.VALID_SERVICES)))
    out = []
    for s in raw:
        s = config.normalize_service(s)
        if s not in config.VALID_SERVICES:
            raise ApiError("bad_request", "Invalid service '%s' in '%s'." % (s, field))
        if s not in out:
            out.append(s)
    return out


def _num(val, field: str, *, integer: bool = True):
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)) or (integer and not isinstance(val, int)) \
            or not math.isfinite(val) or val < 0 or val > 1e13:
        raise ApiError("bad_request", "Limit '%s' must be a non-negative %s." % (field, "integer" if integer else "number"))
    return int(val) if integer else float(val)


def validate_rule(ctx, body: dict, *, is_default: bool = False) -> dict:
    if not isinstance(body, dict):
        raise ApiError("bad_request", "Request body must be a JSON object.")
    mode = str(body.get("mode") or ("unrestricted" if is_default else "inherit")).strip().lower()
    if mode not in MODES or (is_default and mode == "inherit"):
        raise ApiError("bad_request", "Field 'mode' must be one of: %s." % ", ".join(
            [m for m in MODES if not (is_default and m == "inherit")]))
    models = body.get("models")
    if models is None:
        models = []
    if not isinstance(models, list) or len(models) > MAX_RULE_MODELS:
        raise ApiError("bad_request", "Field 'models' must be a list (max %d)." % MAX_RULE_MODELS)
    clean_models = []
    for m in models:
        reg.parse_model_ref(m)
        m = str(m).strip().lower()
        if m not in clean_models:
            clean_models.append(m)
    force = body.get("force", False)
    if not isinstance(force, bool):
        raise ApiError("bad_request", "Field 'force' must be a boolean.")
    if mode == "allow_list" and not clean_models and not force:
        raise ApiError("lockout_prevented", "An allow_list rule with no models blocks every model; pass force=true.")
    if mode == "deny_list" and not clean_models:
        raise ApiError("bad_request", "A deny_list rule needs at least one model.")
    limits_raw = body.get("limits")
    if limits_raw is None:
        limits_raw = []
    if not isinstance(limits_raw, list) or len(limits_raw) > MAX_LIMITS:
        raise ApiError("bad_request", "Field 'limits' must be a list (max %d)." % MAX_LIMITS)
    limits = []
    for item in limits_raw:
        if not isinstance(item, dict):
            raise ApiError("bad_request", "Each limit must be an object.")
        if not isinstance(item.get("model"), str) or not item["model"].strip():
            # WS3-08: `model` is required (use "*" for every model) instead of silently defaulting to "*".
            raise ApiError("bad_request", "Each limit needs a 'model' (a model id or pattern; \"*\" = every model).")
        pattern = item["model"].strip().lower()
        if pattern != "*":
            reg.parse_model_ref(pattern)
        lim = {"model": pattern}
        for metric in LIMIT_METRICS:
            v = _num(item.get(metric), metric, integer=(metric != "monthly_cost"))
            if v is not None:
                lim[metric] = v
        if len(lim) == 1:
            raise ApiError("bad_request", "Limit for '%s' must set at least one of: %s." % (pattern, ", ".join(LIMIT_METRICS)))
        limits.append(lim)
    on_violation = str(body.get("on_violation") or (ctx.config.get("models") or {}).get("violation_action")
                       or "notify").strip().lower()
    if on_violation not in config.MODEL_VIOLATION_ACTIONS:
        raise ApiError("bad_request", "Field 'on_violation' must be block_service or notify.")
    block_minutes = body.get("block_minutes")
    if block_minutes is not None:
        block_minutes = _num(block_minutes, "block_minutes")
        if block_minutes > 525600:
            raise ApiError("bad_request", "Field 'block_minutes' must be <= 525600.")
    until = body.get("until")
    if until is not None and until != "":
        if not isinstance(until, str) or timeutil.parse_rfc3339(until) is None:
            raise ApiError("bad_request", "Field 'until' must be an RFC3339 timestamp.")
    else:
        until = None
    return {
        "mode": mode,
        "models": clean_models,
        "surfaces": _services(body.get("surfaces"), "surfaces") or list(config.VALID_SERVICES),
        "limits": limits,
        "on_violation": on_violation,
        "block_services": _services(body.get("block_services"), "block_services"),
        "block_minutes": block_minutes,
        "until": until,
        "note": str(body.get("note") or "")[:300],
        "updated_at": now_iso(),
        "updated_by": getattr(ctx.caller, "id", None),
    }


def _widens_blocking_rule(rule: dict, prev: dict) -> bool:
    """True when `rule` could block more models, traffic, surfaces, services, or duration than `prev`."""
    prev_mode, new_mode = prev.get("mode"), rule.get("mode")
    prev_models, new_models = set(prev.get("models") or ()), set(rule.get("models") or ())
    if new_mode == "deny_list":
        if prev_mode != "deny_list" or not (new_models <= prev_models):
            return True
    elif new_mode == "allow_list":
        if prev_mode != "allow_list" or not (prev_models <= new_models):
            return True
    elif new_mode == "inherit":
        if prev_mode != "inherit":
            return True
    # new_mode == "unrestricted" never widens access restriction.

    prev_surf = set(prev.get("surfaces") or config.VALID_SERVICES)
    new_surf = set(rule.get("surfaces") or config.VALID_SERVICES)
    if not (new_surf <= prev_surf):
        return True

    prev_bs = set(prev.get("block_services") or ())
    new_bs = set(rule.get("block_services") or ())
    if bool(prev_bs) != bool(new_bs) or (prev_bs and not (new_bs <= prev_bs)):
        return True

    prev_bm = int(prev.get("block_minutes") or 0)
    new_bm = int(rule.get("block_minutes") or 0)
    if new_bm != prev_bm and (prev_bm == 0 or new_bm == 0 or new_bm > prev_bm):
        return True

    prev_until = timeutil.parse_rfc3339(prev.get("until")) if prev.get("until") else None
    new_until = timeutil.parse_rfc3339(rule.get("until")) if rule.get("until") else None
    if prev_until is not None and (new_until is None or new_until > prev_until):
        return True

    prev_limits: dict[tuple[str, str], float] = {}
    for lim in prev.get("limits") or ():
        if not isinstance(lim, dict):
            continue
        pat = lim.get("model") or "*"
        for metric in LIMIT_METRICS:
            if metric in lim:
                key = (pat, metric)
                prev_limits[key] = min(prev_limits[key], lim[metric]) if key in prev_limits else lim[metric]
    for lim in rule.get("limits") or ():
        if not isinstance(lim, dict):
            continue
        pat = lim.get("model") or "*"
        for metric in LIMIT_METRICS:
            if metric not in lim:
                continue
            key = (pat, metric)
            if key not in prev_limits or lim[metric] < prev_limits[key]:
                return True
    return False


def require_block_authority(ctx, rule: dict, previous: dict | None) -> None:
    """Introducing or widening a rule that suspends users (`on_violation: block_service`) requires `users:write`
    (implied by `admin`): `models:write` / `quotas:write` alone may only keep or relax an existing `block_service`
    rule (or switch it to `notify`)."""
    if rule.get("on_violation") != "block_service":
        return
    caller = getattr(ctx, "caller", None)
    if caller is None or caller.has_scope("users:write"):
        return
    if isinstance(previous, dict) and previous.get("on_violation") == "block_service":
        if not _widens_blocking_rule(rule, previous):
            return
        raise ApiError("forbidden", "Widening an existing on_violation=block_service rule can suspend more users or "
                                    "traffic and requires the 'users:write' scope in addition to this endpoint's "
                                    "scope. Use a key that also has 'users:write', or only relax the rule / switch to "
                                    "on_violation=notify.")
    raise ApiError("forbidden", "on_violation=block_service suspends users and requires the 'users:write' scope in "
                                "addition to this endpoint's scope. Use a key that also has 'users:write', or send "
                                "on_violation=notify.")


# ---------------------------------------------------------------------------
# Rule resolution & pure evaluation
# ---------------------------------------------------------------------------

def _resolve_legacy_model_rules(rules: dict, actioned: dict, observed_keys) -> tuple[dict, dict, dict[str, str]]:
    """Resolves pre-v1.12 lowercased WIF keys in `user_model_rules` (`rules` and `actioned`) when unambiguous.

    Never steals a v1.12 rule explicitly owned by a lowercase WIF user (`raw_principal` pointing to the lowercase
    subject) and never merges two colliding case variants."""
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
    out_rules: dict = {}
    aliases: dict[str, str] = {}
    for k, v in (rules or {}).items():
        target = k
        if isinstance(k, str) and identity.is_workforce_key(k) and not identity.workforce_has_mixed_case(k):
            raw_p = v.get("raw_principal") if isinstance(v, dict) else None
            raw_k = identity.cleanup_key(raw_p) if raw_p else None
            if raw_k and identity.workforce_legacy_key(raw_k) == k and raw_k not in rules:
                target = raw_k
            elif raw_k == k:
                # Explicitly created in v1.12+ for the lowercase WIF user: never alias to mixed-case subject.
                target = k
            elif k not in obs_set:
                cands = by_legacy.get(k)
                if cands and len(cands) == 1:
                    cand = next(iter(cands))
                    if cand not in rules:
                        target = cand
        if target != k:
            aliases[k] = target
        out_rules[target] = v
    out_actioned = dict(actioned or {})
    if aliases and out_actioned:
        remapped: dict = {}
        for ak, av in out_actioned.items():
            new_ak = ak
            if isinstance(ak, str) and "|" in ak:
                head, rest = ak.split("|", 1)
                if head in aliases:
                    new_ak = "%s|%s" % (aliases[head], rest)
            remapped[new_ak] = av
        out_actioned = remapped
    return out_rules, out_actioned, aliases


def load_rules(ctx, *, observed_keys=()) -> dict:
    from . import groups as groups_svc
    from . import protection
    doc, _ = ctx.store.load(RULES_DOC)
    groups = groups_svc.load_groups(ctx)
    raw_rules = {k: v for k, v in dict_field(doc, "rules", doc_name=RULES_DOC).items() if isinstance(v, dict)}
    raw_actioned = dict(dict_field(doc, "actioned", doc_name=RULES_DOC))
    rules_map, actioned_map, aliases = _resolve_legacy_model_rules(raw_rules, raw_actioned, observed_keys)
    return {
        "protected": protection.load_for_run(ctx),
        "default": doc.get("default") if isinstance(doc.get("default"), dict) else None,
        "rules": rules_map,
        "group_rules": {k: v for k, v in dict_field(doc, "group_rules", doc_name=RULES_DOC).items()
                        if isinstance(v, dict) and k in groups},
        "membership": groups_svc.membership(groups, observed_keys=observed_keys),
        "actioned": actioned_map,
        "_legacy_workforce_aliases": aliases,
    }


def _expired(rule: dict | None, now: dt.datetime) -> bool:
    if not rule or not rule.get("until"):
        return False
    until = timeutil.parse_rfc3339(rule["until"])
    return until is not None and now >= until


def _has_rules(state: dict) -> bool:
    return bool(state.get("default") or state.get("rules") or state.get("group_rules"))


def _rule_has_realtime_limits(rule: dict | None, surface: str | None = None) -> bool:
    if not isinstance(rule, dict):
        return False
    if surface is not None and surface not in (rule.get("surfaces") or config.VALID_SERVICES):
        return False
    return any(isinstance(lim, dict) and any(m in lim for m in REALTIME_METRICS) for lim in rule.get("limits") or ())


def has_realtime_rules(ctx, person: str | None = None, *, surface: str | None = None,
                       now: dt.datetime | None = None) -> bool:
    """True when active user_model_rules include at least one RPM or TPM limit (for `person`, or any rule if None)."""
    now = now or utcnow()
    state = load_rules(ctx, observed_keys=(person,) if person else ())
    if not _has_rules(state):
        return False
    if person is not None:
        rule, _ = effective_rule(state, person, now)
        return _rule_has_realtime_limits(rule, surface=surface)
    for r in (state.get("default"), *(state.get("rules") or {}).values(), *(state.get("group_rules") or {}).values()):
        if r and not _expired(r, now) and _rule_has_realtime_limits(r, surface=surface):
            return True
    return False


def effective_rule(state: dict, email: str, now: dt.datetime | None = None) -> tuple[dict | None, str]:
    """Resolution: user rule > first group rule (group priority) > workspace default.
    A rule with mode=inherit keeps the base allow/deny list and overrides only limits / actions.

    A service account is blocked only by a rule that names it. Group and default rules are recorded and notified for it,
    and an `inherit` rule on it carries its own limits only (otherwise it would turn the workspace list into a block)."""
    now = now or utcnow()
    if identity.is_service_account(email):
        return _service_account_rule(state, email, now)
    user = state["rules"].get(email)
    if user is None and identity.workforce_has_mixed_case(email):
        # Upgraded v1.11.1 fallback when caller invoked effective_rule directly without passing observed_keys.
        leg = identity.workforce_legacy_key(email)
        cand = state["rules"].get(leg) if leg else None
        if isinstance(cand, dict):
            raw_p = cand.get("raw_principal")
            raw_k = identity.cleanup_key(raw_p) if raw_p else None
            if raw_k is None or raw_k == email:
                user = cand
    if user and not _expired(user, now) and user.get("mode") != "inherit":
        return user, "user"
    default = state.get("default")
    base, base_src = (default, "default") if (default and not _expired(default, now)) else (None, "none")
    for gid in (state.get("membership") or {}).get(email, []):
        grule = (state.get("group_rules") or {}).get(gid)
        if not grule or _expired(grule, now):
            continue
        if grule.get("mode") == "inherit":
            merged = dict(base or {"mode": "unrestricted", "models": [], "surfaces": list(config.VALID_SERVICES)})
            for k in ("limits", "on_violation", "block_services", "block_minutes"):
                if grule.get(k):
                    merged[k] = grule[k]
            base, base_src = merged, "group:%s+%s" % (gid, base_src)
        else:
            base, base_src = grule, "group:" + gid
        break
    if user and not _expired(user, now) and user.get("mode") == "inherit":
        merged = dict(base or {"mode": "unrestricted", "models": [], "surfaces": list(config.VALID_SERVICES)})
        for k in ("limits", "on_violation", "block_services", "block_minutes"):
            if user.get(k):
                merged[k] = user[k]
        return merged, "user+" + (base_src if base_src != "none" else "default")
    if base is not None:
        return base, base_src
    return None, "none"


def _service_account_rule(state: dict, email: str, now: dt.datetime) -> tuple[dict | None, str]:
    user = state["rules"].get(email)
    if user is None and identity.workforce_has_mixed_case(email):
        # Upgraded v1.11.1 fallback when caller invoked effective_rule directly without passing observed_keys.
        leg = identity.workforce_legacy_key(email)
        cand = state["rules"].get(leg) if leg else None
        if isinstance(cand, dict):
            raw_p = cand.get("raw_principal")
            raw_k = identity.cleanup_key(raw_p) if raw_p else None
            if raw_k is None or raw_k == email:
                user = cand
    if user and not _expired(user, now):
        if user.get("mode") != "inherit":
            return user, "user"
        return dict(user, mode="unrestricted", models=[]), "user"
    gids = (state.get("membership") or {}).get(email, [])
    candidates = [((state.get("group_rules") or {}).get(gid), "group:" + gid) for gid in gids]
    candidates.append((state.get("default"), "default"))
    for rule, source in candidates:
        if rule and not _expired(rule, now) and not (source != "default" and rule.get("mode") == "inherit"
                                                     and not rule.get("limits")):
            mode = "unrestricted" if rule.get("mode") == "inherit" else rule.get("mode")
            return dict(rule, mode=mode, on_violation="notify"), source
    return None, "none"


def access_violation(rule: dict, model: str, surface: str, publisher: str | None = None) -> str | None:
    """Returns 'model_not_allowed' / 'model_denied' / None for one model use on one surface."""
    if not rule or surface not in (rule.get("surfaces") or config.VALID_SERVICES):
        return None
    mode = rule.get("mode")
    models = rule.get("models") or []
    if mode == "allow_list":
        if not any(_pattern_hit(model, p, publisher) for p in models):
            return "model_not_allowed"
    elif mode == "deny_list":
        if any(_pattern_hit(model, p, publisher) for p in models):
            return "model_denied"
    return None


def _pattern_hit(model: str, pattern: str, publisher: str | None = None) -> bool:
    if pattern.startswith("publishers/"):
        try:
            ppub, ppat, _ = reg.parse_model_ref(pattern)
        except ApiError:
            return False
    elif "/" in pattern:
        ppub, ppat = pattern.split("/", 1)
    else:
        ppub, ppat = None, pattern
    if ppub:
        actual = publisher or reg.guess_publisher(model)
        if actual is None or actual != ppub:
            return False
    return reg.matches(model, ppat)


def _rule_uses_publisher_pattern(rule: dict | None) -> bool:
    if not isinstance(rule, dict):
        return False
    for p in rule.get("models") or ():
        if isinstance(p, str) and "/" in p:
            return True
    for lim in rule.get("limits") or ():
        p = lim.get("model") if isinstance(lim, dict) else None
        if isinstance(p, str) and "/" in p:
            return True
    return False


def _warm_publisher_hints(ctx, rules) -> None:
    """On a cold-start container, load persisted model_catalog publishers once if any rule uses publisher/* patterns."""
    with reg._HINTS_LOCK:  # pylint: disable=protected-access
        has_hints = bool(reg._PUBLISHER_HINTS)  # pylint: disable=protected-access
    if has_hints or not any(_rule_uses_publisher_pattern(r) for r in rules):
        return
    try:
        reg.load_catalog(ctx, allow_discovery=False)
    except Exception:  # pylint: disable=broad-except
        pass


def limit_violations(rule: dict, stats: dict, *, metrics=LIMIT_METRICS) -> list[dict]:
    """stats: {model: {publisher?, minute_requests, minute_tokens, day_requests, day_tokens, month_requests,
    month_tokens, month_cost}} -> list of exceeded limits."""
    out = []
    for lim in (rule or {}).get("limits") or []:
        pattern = lim.get("model") or "*"
        matched = [m for m in stats if pattern == "*" or _pattern_hit(m, pattern, stats[m].get("publisher"))]
        if not matched:
            continue
        agg = {}
        for m in matched:
            for k, v in stats[m].items():
                if k == "publisher" or v is None or isinstance(v, (str, bool)):
                    continue
                agg[k] = (agg.get(k) or 0) + v
        checks = (("rpm", "minute_requests"), ("tpm", "minute_tokens"), ("daily_requests", "day_requests"),
                  ("daily_tokens", "day_tokens"), ("monthly_requests", "month_requests"),
                  ("monthly_tokens", "month_tokens"), ("monthly_cost", "month_cost"))
        for metric, key in checks:
            if metric not in metrics or metric not in lim or agg.get(key) is None:
                continue
            if agg[key] >= lim[metric] > 0 or (lim[metric] == 0 and agg[key] > 0):
                out.append({"type": "limit_exceeded", "metric": metric, "model_pattern": pattern,
                            "limit": lim[metric], "observed": round(agg[key], 6), "models": sorted(matched)})
    return out


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

def can_block(rule: dict) -> bool:
    """True when this rule, taken alone, can suspend somebody."""
    return (rule.get("on_violation") == "block_service" and not _expired(rule, utcnow())
            and (rule.get("mode") in ("allow_list", "deny_list", "inherit") or bool(rule.get("limits"))))


def blocking_enabled(ctx) -> bool:
    """Deployment-wide ceiling for model-rule blocking. `models.violation_action` (env MODEL_VIOLATION_ACTION) must be
    explicitly `block_service` for ANY model rule (default / group / user, rate limits included) to add an IAM Deny
    block; with the default `notify` every violation is recorded + notified only, whatever a stored rule says."""
    return str((ctx.config.get("models") or {}).get("violation_action") or "notify").strip().lower() == "block_service"


def default_block_minutes(ctx) -> int:
    val = int((ctx.config.get("models") or {}).get("violation_block_minutes") or 0)
    return val if val > 0 else DEFAULT_MODEL_BLOCK_MINUTES


def _window_until(ctx, violation: dict, rule: dict, now: dt.datetime, period_win: dict | None) -> str:
    """Always a finite expiry (never None = indefinite)."""
    minutes = int(rule.get("block_minutes") or 0)
    if minutes <= 0:
        minutes = default_block_minutes(ctx)
    if violation["type"] in ("model_not_allowed", "model_denied"):
        return iso_z(now + dt.timedelta(minutes=minutes))
    metric = violation.get("metric")
    if metric in REALTIME_METRICS:
        rate_min = int(rule.get("block_minutes") or 0) or int((ctx.config.get("models") or {}).get(
            "violation_block_minutes") or 0) or DEFAULT_RATE_BLOCK_MINUTES
        return iso_z(now + dt.timedelta(minutes=rate_min))
    if metric and metric.startswith("daily"):
        tz = timeutil.get_zone(ctx.tz_name) or dt.timezone.utc
        local = now.astimezone(tz)
        nxt = (local + dt.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        return iso_z(nxt.astimezone(dt.timezone.utc))
    if period_win and period_win.get("next_reset_iso"):
        return period_win.get("next_reset_iso")
    return iso_z(now + dt.timedelta(minutes=minutes))


def _violation_key(email: str, v: dict, window_id: str) -> str:
    target = v.get("model") or v.get("model_pattern") or "*"
    return "%s|%s|%s|%s|%s" % (email, v["type"], v.get("metric") or "-", target, window_id)


def _protected(ctx, email: str, snapshot=None) -> bool:
    from . import protection
    if (snapshot or protection.load(ctx)).reason(email):
        return True
    prot = {identity.cleanup_key(p) or str(p).strip().lower()
            for p in (ctx.config.get("models") or {}).get("protected_principals") or [] if p}
    hub = ctx.config.get("hub") or {}
    for key in ("runtime_service_account", "enforcer_service_account"):
        sa = str(hub.get(key) or "").strip().lower()
        if sa:
            prot.add(sa)
    if email in prot:
        return True
    domain = email.split("@", 1)[-1] if "@" in email else ""
    return bool(domain) and ("*@" + domain) in prot


def _block_scope(ctx) -> str:
    val = str((ctx.config.get("models") or {}).get("violation_block_scope") or "project").lower()
    return val if val in ("project", "all") else "project"


def _merge_projects(a, b):
    if a is None or b is None:
        return None
    return sorted(set(a) | set(b))


def _holds_from_rec(rec: dict, def_svcs) -> dict[str, frozenset]:
    rh = limits.record_holds(rec)
    if rh is not None:
        return rh
    svcs = frozenset(rec.get("services") or def_svcs or config.VALID_SERVICES)
    projs = rec.get("projects")
    if projs is None:
        return {limits.ALL: svcs} if svcs else {}
    return limits.normalize({p: svcs for p in projs if isinstance(p, str) and p})


def _holds_covered(active_holds: dict[str, frozenset], wanted_holds: dict[str, frozenset]) -> bool:
    everywhere = active_holds.get(limits.ALL) or frozenset()
    for scope, svcs in wanted_holds.items():
        if not svcs:
            continue
        if scope == limits.ALL:
            if not (svcs <= everywhere):
                return False
        else:
            if not (svcs <= (everywhere | (active_holds.get(scope) or frozenset()))):
                return False
    return True


def _has_model_policy_part(blk) -> bool:
    return isinstance(blk, dict) and (blk.get("source") == "model_policy" or isinstance(blk.get("model_overlay"), dict))


def _model_policy_meta(blk: dict) -> dict:
    if isinstance(blk.get("model_overlay"), dict):
        return blk["model_overlay"]
    return blk


def _strip_model_policy_part(blk: dict) -> tuple[dict | None, list[str], bool]:
    """Removes the model-policy part of `blk`. Returns `(remaining_block_or_None, lifted_projects, lifted_global)`."""
    if blk.get("source") == "model_policy":
        rh = limits.record_holds(blk)
        if rh is not None:
            if limits.ALL in rh:
                return None, [], True
            return None, sorted(rh), False
        projs = blk.get("projects")
        if isinstance(projs, list) and projs:
            clean_p = [str(p).strip().lower() for p in projs if isinstance(p, str) and p.strip()]
            return None, clean_p, not bool(clean_p)
        return None, [], True
    ov = blk.get("model_overlay")
    if not isinstance(ov, dict):
        return blk, [], False
    ov_h = limits.from_public(ov.get("holds"))
    lifted_global = limits.ALL in ov_h
    lifted_projs = [] if lifted_global else sorted(ov_h)
    man_h = limits.from_public(blk.get("manual_holds"))
    if not man_h:
        return None, lifted_projs, lifted_global
    clean = limits.normalize(man_h)
    out = {k: v for k, v in blk.items() if k not in ("model_overlay", "manual_holds")}
    out["holds"] = limits.to_public(clean)
    out["projects"] = limits.scope_projects(clean)
    out["services"] = [s for s in config.VALID_SERVICES if any(s in v for v in clean.values())]
    return out, lifted_projs, lifted_global


def apply_violations(ctx, found: list[dict], *, trigger: str, dry_run: bool = False,
                     period_win: dict | None = None, population: int = 0) -> dict:
    """found: [{email, rule, violations: [...], surface_hits: set, window_id, counts}] -> blocks + notifications."""
    from . import caps as caps_svc
    now = utcnow()
    policy = caps_svc.effective_policy(ctx)
    backend = policy.get("enforcement_backend") or "iam_deny"
    from . import protection
    def _run_apply(*, fresh_rules: bool = False):
        if fresh_rules:
            ctx.store.load(RULES_DOC, fresh=True)
        state = load_rules(ctx)
        actioned = state["actioned"]
        # Fast-path before hitting GCS for protection/caps: if every violation is already recorded in `actioned`,
        # skip all extra reads and lock contention completely.
        any_new = False
        for item in found:
            email = item["email"]
            for v in item["violations"]:
                unverified = item.get("unverified")
                v_window_id = v.get("window_id") or item["window_id"]
                key = _violation_key(email, v, v_window_id) + ("|unverified" if unverified else "")
                seen = actioned.get(key)
                count = int(v.get("requests") or v.get("observed") or 0)
                if not (seen and (unverified or v["type"] not in ("model_not_allowed", "model_denied")
                                  or count <= int(seen.get("count") or 0))):
                    any_new = True
                    break
            if any_new:
                break
        if not any_new:
            return [], {}, []
        prot = protection.load_for_run(ctx, fresh=True)
        caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
        caps_rules = caps_svc._load_user_caps_state(ctx)["rules"]  # pylint: disable=protected-access (group-aware)
        budget_min = max(1, int(policy.get("change_budget_min") or 10))
        raw_ratio = policy.get("change_budget_ratio")
        ratio = 0.2 if raw_ratio is None else float(raw_ratio)
        budget = max(budget_min, int(math.ceil(ratio * max(1, population))))
        to_block: dict[str, dict] = {}
        records = []
        deferred = []
        for item in found:
            email = item["email"]
            rule = item["rule"] or {}
            for v in item["violations"]:
                unverified = item.get("unverified")
                v_window_id = v.get("window_id") or item["window_id"]
                key = _violation_key(email, v, v_window_id) + ("|unverified" if unverified else "")
                seen = actioned.get(key)
                count = int(v.get("requests") or v.get("observed") or 0)
                if seen and (unverified or v["type"] not in ("model_not_allowed", "model_denied")
                             or count <= int(seen.get("count") or 0)):
                    continue
                action = rule.get("on_violation") or "notify"
                reason = None
                if action == "block_service" and prot.unreadable and identity.is_service_account(email):
                    continue    # not known whether it is protected: leave the violation for the next run
                if unverified:
                    # The event could not be compared with the authoritative log: record + notify, never suspend.
                    action, reason = "notify", "usage event not confirmed in Cloud Logging (%s)" % unverified
                elif action == "block_service":
                    if not blocking_enabled(ctx):
                        action, reason = "notify", "model-rule blocking disabled (models.violation_action=notify)"
                    elif backend == "notify_only":
                        action, reason = "notify", "enforcement_backend=notify_only"
                    elif _protected(ctx, email, prot) or (caps_rules.get(email) or {}).get("type") == "allow":
                        action, reason = "notify", "protected principal / allow override"
                v_projects = sorted({p for p in (v.get("projects") or []) if p and p != "unknown"})
                rec = {
                    "object": "model_violation",
                    "id": "mv_" + secrets.token_hex(8),
                    "email": email,
                    "type": v["type"],
                    "model": v.get("model") or v.get("model_pattern"),
                    "publisher": v.get("publisher"),
                    "surface": v.get("surface"),
                    "projects": v_projects,
                    "metric": v.get("metric"),
                    "limit": v.get("limit"),
                    "observed": v.get("observed"),
                    "rule_source": item.get("rule_source"),
                    "action": action,
                    "action_note": reason,
                    "trigger": trigger,
                    "detected_at": iso_z(now),
                    "window_id": v_window_id,
                }
                if action == "block_service":
                    def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
                    services = rule.get("block_services") or sorted(item.get("surface_hits") or []) or def_svcs
                    until = _window_until(ctx, v, rule, now, period_win)
                    b_projects = v_projects if (_block_scope(ctx) == "project" and v_projects) else None
                    wanted_holds = ({limits.ALL: frozenset(services)} if b_projects is None
                                    else limits.normalize({p: frozenset(services) for p in b_projects}))
                    active = caps_svc.effective_block_record(
                        dict_field(caps_doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC).get(email), now
                    )
                    active_ak = set(active.get("action_keys") or ()) if isinstance(active, dict) else set()
                    # If an active block already covers wanted_holds AND was NOT saved for this exact unrecorded
                    # violation key (e.g. a prior run crashed after saving `user_caps` before recording `actioned` /
                    # IAM / webhooks — G2E5-03), treat as already_blocked. Otherwise finish IAM + mark + webhooks!
                    if (isinstance(active, dict)
                            and _holds_covered(_holds_from_rec(active, def_svcs), wanted_holds)
                            and (seen is not None or key not in active_ak)):
                        rec["action"], rec["action_note"] = "already_blocked", active.get("source") or "manual"
                        records.append((key, count, rec, bool(unverified)))
                        continue
                    cur = to_block.get(email)
                    if cur is None:
                        if len(to_block) >= budget:
                            deferred.append(email)
                            rec["action"], rec["action_note"] = "deferred", "change budget (G4) reached"
                        else:
                            to_block[email] = {"services": set(services), "until": until, "violations": [rec],
                                               "projects": b_projects, "holds": dict(wanted_holds),
                                               "action_keys": {key}}
                    else:
                        cur["holds"] = limits.merge(cur["holds"], wanted_holds)
                        cur["services"] |= set(services)
                        cur["until"] = None if (cur["until"] is None or until is None) else max(cur["until"], until)
                        cur["projects"] = limits.scope_projects(cur["holds"])
                        cur["violations"].append(rec)
                        cur.setdefault("action_keys", set()).add(key)
                    rec["block_services"] = sorted(services)
                    rec["block_projects"] = b_projects or "all"
                    rec["block_until"] = until
                records.append((key, count, rec, bool(unverified)))
        return records, to_block, deferred

    if dry_run:
        records, to_block, deferred = _run_apply()
        return {"violations": [r for _, _, r, _ in records if r["action"] != "already_blocked"],
                "blocked": sorted(to_block), "deferred": sorted(set(deferred)),
                "dry_run": True}

    enforcement = None
    applied_blocks: dict[str, dict] = {}
    doc_for_reconcile = None
    with _apply_lock_for(ctx):
        records, to_block, deferred = _run_apply(fresh_rules=False)
        if not records:
            return {"violations": [], "blocked": [], "deferred": sorted(set(deferred)), "dry_run": False}

        # Refresh RULES_DOC before mutating USER_CAPS_DOC so peer instances that already recorded this violation
        # bail out before writing either document; then save blocks FIRST (G2E4-05) so a single storage failure on
        # USER_CAPS_DOC never marks `actioned[key]` and silently lets the violating user through!
        records, to_block, deferred = _run_apply(fresh_rules=True)
        if not records:
            return {"violations": [], "blocked": [], "deferred": sorted(set(deferred)), "dry_run": False}

        if to_block:
            def_svcs = list(policy.get("default_block_services") or config.VALID_SERVICES)
            with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
                skipped_doc_holder: dict = {"doc": None}

                def save_blocks(doc):
                    applied_blocks.clear()
                    blocks = dict(dict_field(doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC))
                    changed = False
                    for email, b in to_block.items():
                        new_holds = limits.normalize(b["holds"])
                        rule_sources = {r.get("rule_source") for r in b["violations"] if r.get("rule_source")}
                        violation_ids = [r["id"] for r in b["violations"]]
                        new_ak = set(b.get("action_keys") or ())
                        raw_existing = blocks.get(email)
                        # Expired manual/model blocks are overwritten cleanly instead of preserving stale `until`.
                        existing = caps_svc.effective_block_record(raw_existing, now)
                        # Compare-and-skip inside retry loop (G2E5-02): when an active block already covers every
                        # wanted service & project (and is not being upgraded from temporary to permanent), skip
                        # writing `user_caps` so 20 concurrent instances produce ONE write instead of 20.
                        if (isinstance(existing, dict)
                                and _holds_covered(_holds_from_rec(existing, def_svcs), new_holds)
                                and not (b["until"] is None and existing.get("until") is not None)):
                            applied_blocks[email] = {
                                "services": list(existing.get("services") or sorted(b["services"])),
                                "until": existing.get("until"),
                                "projects": existing.get("projects"),
                            }
                            continue
                        changed = True
                        first = b["violations"][0]
                        reason_str = "model policy violation: %s %s" % (first["type"], first.get("model") or
                                                                        first.get("metric") or "")
                        if isinstance(existing, dict) and existing.get("source") != "model_policy":
                            if isinstance(raw_existing, dict) and isinstance(raw_existing.get("manual_holds"), dict):
                                manual_holds = limits.from_public(raw_existing["manual_holds"])
                            else:
                                manual_holds = _holds_from_rec(existing, def_svcs)
                            prev_ov = (raw_existing.get("model_overlay")
                                       if (isinstance(raw_existing, dict)
                                           and isinstance(raw_existing.get("model_overlay"), dict)
                                           and not _expired(raw_existing.get("model_overlay"), now))
                                       else None)
                            ov_holds = limits.merge(limits.from_public(prev_ov.get("holds")) if prev_ov else {}, new_holds)
                            ov_until = b["until"]
                            if prev_ov and prev_ov.get("until") and ov_until:
                                ov_until = max(prev_ov["until"], ov_until)
                            ov_sources = sorted(rule_sources | {s for s in ((prev_ov or {}).get("rule_sources") or ())
                                                                if isinstance(s, str) and s})
                            ov_vids = list(dict.fromkeys(
                                [vid for vid in ((prev_ov or {}).get("violation_ids") or ()) if isinstance(vid, str) and vid]
                                + violation_ids
                            ))[-20:]
                            ov_svcs = [s for s in config.VALID_SERVICES if any(s in v for v in ov_holds.values())]
                            overlay = {
                                "holds": limits.to_public(ov_holds),
                                "services": ov_svcs,
                                "projects": limits.scope_projects(ov_holds),
                                "until": ov_until,
                                "reason": reason_str,
                                "rule_sources": ov_sources,
                                "violation_ids": ov_vids,
                                "updated_at": now_iso(),
                            }
                            combined = limits.merge(manual_holds, ov_holds)
                            comb_svcs = [s for s in config.VALID_SERVICES if any(s in v for v in combined.values())]
                            comb_projs = limits.scope_projects(combined)
                            merged_entry = dict(existing)
                            merged_entry["manual_holds"] = limits.to_public(manual_holds)
                            merged_entry["model_overlay"] = overlay
                            merged_entry["holds"] = limits.to_public(combined)
                            merged_entry["services"] = comb_svcs
                            merged_entry["projects"] = comb_projs
                            merged_entry["action_keys"] = list(dict.fromkeys(
                                [ak for ak in (existing.get("action_keys") or ()) if isinstance(ak, str) and ak]
                                + sorted(new_ak)
                            ))[-20:]
                            blocks[email] = merged_entry
                            applied_blocks[email] = {"services": comb_svcs, "until": ov_until, "projects": comb_projs}
                            continue
                        until = b["until"]
                        combined = new_holds
                        prev_ak: list[str] = []
                        if isinstance(existing, dict) and existing.get("source") == "model_policy":
                            combined = limits.merge(_holds_from_rec(existing, def_svcs), new_holds)
                            rule_sources |= {s for s in (existing.get("rule_sources") or ()) if s}
                            violation_ids = list(dict.fromkeys(
                                [vid for vid in (existing.get("violation_ids") or ()) if isinstance(vid, str) and vid]
                                + violation_ids
                            ))
                            prev_ak = [ak for ak in (existing.get("action_keys") or ()) if isinstance(ak, str) and ak]
                            if existing.get("until") is None or until is None:
                                until = None
                            else:
                                until = max(existing["until"], until)
                        comb_svcs = [s for s in config.VALID_SERVICES if any(s in v for v in combined.values())]
                        comb_projs = limits.scope_projects(combined)
                        entry = {
                            "email": email,
                            "services": comb_svcs,
                            "projects": comb_projs,
                            "holds": limits.to_public(combined),
                            "until": until,
                            "reason": reason_str,
                            "source": "model_policy",
                            "rule_sources": sorted(rule_sources),
                            "violation_ids": violation_ids[-20:],
                            "action_keys": list(dict.fromkeys(prev_ak + sorted(new_ak)))[-20:],
                            "updated_at": now_iso(),
                            "updated_by": "system:model-rules",
                        }
                        blocks[email] = entry
                        applied_blocks[email] = {"services": comb_svcs, "until": until, "projects": comb_projs}
                    if not changed:
                        skipped_doc_holder["doc"] = dict(doc)
                        raise _SkipBlocksWrite()
                    doc["blocks"] = blocks
                    return doc
                try:
                    doc_for_reconcile = ctx.store.mutate(caps_svc.USER_CAPS_DOC, save_blocks)
                except _SkipBlocksWrite:
                    doc_for_reconcile = skipped_doc_holder["doc"]

        kept_records: list[tuple] = []

        def save_rules(doc):
            kept_records.clear()
            led = dict(dict_field(doc, "actioned", doc_name=RULES_DOC))
            for key, count, rec, is_unv in records:
                seen_now = led.get(key)
                if seen_now and (is_unv or rec["type"] not in ("model_not_allowed", "model_denied")
                                 or count <= int(seen_now.get("count") or 0)):
                    continue
                kept_records.append((key, count, rec, is_unv))
                if rec["action"] != "deferred":
                    led[key] = {"count": count, "at": rec["detected_at"]}
            if not kept_records:
                raise _SkipRulesWrite()
            if len(led) > MAX_ACTIONED:
                for k in list(led.keys())[:len(led) - MAX_ACTIONED]:
                    del led[k]
            doc["actioned"] = led
            hist = list(list_field(doc, "violations", doc_name=RULES_DOC))
            hist.extend(r for _, _, r, _ in kept_records if r["action"] != "already_blocked")
            doc["violations"] = hist[-MAX_VIOLATIONS:]
            return doc

        try:
            ctx.store.mutate(RULES_DOC, save_rules)
        except _SkipRulesWrite:
            return {"violations": [], "blocked": [], "deferred": [], "dry_run": False}

        records = kept_records
        kept_emails = {r["email"] for _, _, r, _ in records if r["action"] == "block_service"}
        to_block = {em: b for em, b in to_block.items() if em in kept_emails}
        deferred = [em for em in deferred if any(r["email"] == em and r["action"] == "deferred" for _, _, r, _ in records)]
        result = {"violations": [r for _, _, r, _ in records if r["action"] != "already_blocked"],
                  "blocked": sorted(to_block), "deferred": sorted(set(deferred)),
                  "dry_run": False}

    if to_block and doc_for_reconcile is not None:
        with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
            try:
                enforcement = caps_svc._reconcile_direct_change(  # pylint: disable=protected-access
                    ctx, policy, doc_for_reconcile, affected_people=list(to_block))
            except Exception as err:  # pylint: disable=broad-except
                enforcement = {"applied": False, "error": type(err).__name__}
            caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    result["enforcement"] = enforcement
    enf_block_ok = caps_svc._enforcement_ok_for_block(policy, enforcement, require_applied=True)  # pylint: disable=protected-access
    unres_set = set((enforcement or {}).get("unresolvable_principals") or ())
    for _, _, rec, _ in records:
        if rec["action"] == "already_blocked":
            continue
        audit.write_audit(ctx, "user_model_rule.violation", target=rec["email"], details={
            k: rec.get(k) for k in ("type", "model", "publisher", "surface", "projects", "metric", "limit", "observed",
                                    "action", "block_services", "block_projects", "block_until", "trigger")})
        if (ctx.config.get("models") or {}).get("violation_notify", True):
            webhooks.dispatch_event(ctx, "user.model_violation", dict(rec, enforcement_applied=bool(
                enf_block_ok and rec["email"] not in unres_set) if rec["action"] == "block_service" else False))
    if to_block and enf_block_ok:
        block_events = []
        for email, b in to_block.items():
            if email in unres_set:
                continue
            saved = applied_blocks.get(email) or {}
            block_events.append(("user.blocked", {
                "email": email,
                "principal_type": identity.principal_type(email),
                "services": saved.get("services") or sorted(b["services"]),
                "until": saved.get("until", b["until"]), "trigger": "model_policy",
                "projects": saved.get("projects", b.get("projects")) or "all",
                "reasons": sorted({r["type"] for r in b["violations"]}),
                "enforcement_applied": bool((enforcement or {}).get("applied")),
                "enforcement_mode": (enforcement or {}).get("mode") or "direct",
            }))
        if block_events:
            webhooks.dispatch_events_batch(ctx, block_events)
    return result


# ---------------------------------------------------------------------------
# Detection: scheduled & real-time
# ---------------------------------------------------------------------------

def _day_window(ctx, now: dt.datetime) -> tuple[dt.datetime, str]:
    tz = timeutil.get_zone(ctx.tz_name) or dt.timezone.utc
    local = now.astimezone(tz)
    start = local.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(dt.timezone.utc)
    return start, local.strftime("%Y-%m-%d")


def _month_window(ctx, policy: dict, period: dict, now: dt.datetime) -> tuple[dict, str]:
    """Calendar monthly window in policy.reset_timezone (independent of daily/weekly/wtu_cycle cap periods)."""
    tz_name = policy.get("reset_timezone") or ctx.tz_name
    if period.get("period") == "monthly" and period.get("window") == "calendar":
        win = period
    else:
        win = timeutil.period_window(
            period="monthly", window="calendar", now=now, tz=tz_name,
            day=int(policy.get("reset_day") or 1), at=str(policy.get("reset_time") or "00:00"),
        )
    zone = timeutil.get_zone(tz_name) or dt.timezone.utc
    return win, win["start"].astimezone(zone).strftime("%Y-%m")


def _slice_rec_for_surfaces(usage_svc, rec: dict, allowed_surfaces: set[str]) -> dict:
    if not rec:
        return {}
    if allowed_surfaces >= set(config.VALID_SERVICES):
        return rec
    if any((prec or {}).get("by_surface") for prec in (rec.get("by_project") or {}).values()):
        return usage_svc.slice_user(rec, allowed_surfaces)
    out_models = {m: dict(mr) for m, mr in (rec.get("by_model") or {}).items()
                  if mr.get("surface") in allowed_surfaces}
    out_projs = {}
    for proj, prec in (rec.get("by_project") or {}).items():
        pm = {m: dict(mr) for m, mr in (prec.get("by_model") or {}).items()
              if mr.get("surface") in allowed_surfaces}
        if pm:
            out_projs[proj] = dict(prec, by_model=pm)
    return {"by_model": out_models, "by_project": out_projs,
            "by_surface": {k: v for k, v in (rec.get("by_surface") or {}).items() if k in allowed_surfaces}}


def _collect_model_origins(rec: dict) -> tuple[dict[str, set], dict[str, set]]:
    projects: dict[str, set] = {}
    surfaces: dict[str, set] = {}
    for proj, prec in (rec.get("by_project") or {}).items():
        by_surf = prec.get("by_surface")
        if isinstance(by_surf, dict) and by_surf:
            for surf, srec in by_surf.items():
                for model in (srec.get("by_model") or ()):
                    projects.setdefault(model, set()).add(proj)
                    surfaces.setdefault(model, set()).add(surf)
        else:
            for model, pmrec in (prec.get("by_model") or {}).items():
                projects.setdefault(model, set()).add(proj)
                if pmrec.get("surface"):
                    surfaces.setdefault(model, set()).add(pmrec["surface"])
    for model, mrec in (rec.get("by_model") or {}).items():
        if mrec.get("surface"):
            surfaces.setdefault(model, set()).add(mrec["surface"])
    return projects, surfaces


def evaluate_all(ctx, *, dry_run: bool = False, now: dt.datetime | None = None, trigger: str = "scheduler") -> dict:
    """Scheduled safety net: evaluates every user's model rules against today's and this calendar month's usage."""
    from . import caps as caps_svc, pricing as pricing_svc, usage as usage_svc
    now = now or utcnow()
    state = load_rules(ctx)
    if not _has_rules(state):
        return {"object": "model_rule_evaluation", "evaluated": 0, "violations": [], "blocked": [], "skipped": "no_rules"}
    policy = caps_svc.effective_policy(ctx)
    period = caps_svc._period_info(ctx, policy, now)  # pylint: disable=protected-access
    day_start, day_id = _day_window(ctx, now)
    active_rules = [r for r in (state["default"], *state["rules"].values(), *state["group_rules"].values()) if r]
    _warm_publisher_hints(ctx, active_rules)
    need_month = any(any(k.startswith("monthly") for lim in (r or {}).get("limits") or [] for k in lim)
                     for r in active_rules)
    need_realtime = any(any(m in lim for lim in (r or {}).get("limits") or [] for m in REALTIME_METRICS)
                        for r in active_rules)
    month_win, month_id = _month_window(ctx, policy, period, now) if need_month else (period, day_id[:7])
    day_usage = usage_svc.collect_usage(ctx.child(params={}), day_start, now, fresh=True)
    month_usage = usage_svc.collect_usage(ctx.child(params={}), month_win["start"], now, fresh=True) if need_month else None
    pricing = pricing_svc.resolve_pricing(ctx, policy) if need_month else None
    rpm_doc: dict = {}
    rpm_people: set[str] = set()
    rpm_incomplete = False
    if need_realtime:
        try:
            from . import usage_events as ue_svc
            rpm_doc = ue_svc.load_shared_rpm_window(
                ctx, now, max_shards=ue_svc.RPM_SHARD_MAX_READ_SCHEDULED, run_gc=True, force_gc=True,
            )
            if isinstance(rpm_doc, dict):
                rpm_people = (
                    set((rpm_doc.get("u") or {}).keys()) if isinstance(rpm_doc.get("u"), dict) else set()
                ) | (
                    set((rpm_doc.get("b") or {}).keys()) if isinstance(rpm_doc.get("b"), dict) else set()
                )
                if rpm_doc.get("incomplete_peers") or rpm_doc.get("omitted_peers"):
                    rpm_incomplete = True
                    LOG.warning("scheduled rpm_tpm_window evaluation incomplete: unreadable_peers=%d omitted_peers=%d",
                                int(rpm_doc.get("incomplete_peers") or 0), int(rpm_doc.get("omitted_peers") or 0))
        except Exception as err:  # pylint: disable=broad-except
            rpm_incomplete = True
            LOG.warning("scheduled rpm_tpm_window backstop read failed: %s", type(err).__name__)
    people = set(day_usage.users) | set((month_usage.users if month_usage else {})) | rpm_people
    if any(identity.workforce_has_mixed_case(p) for p in people):
        state = load_rules(ctx, observed_keys=people)
        active_rules = [r for r in (state["default"], *state["rules"].values(), *state["group_rules"].values()) if r]
        _warm_publisher_hints(ctx, active_rules)
    rpm_normalizer = None
    found = []
    for email in sorted(people):
        if not identity.is_person_key(email):
            continue
        rule, source = effective_rule(state, email, now)
        if not rule:
            continue
        rule_surfaces = set(rule.get("surfaces") or config.VALID_SERVICES)
        day_violations, day_hits = [], set()
        month_violations, month_hits = [], set()
        rec = day_usage.users.get(email) or {}
        model_surface_projects: dict[tuple[str, str], set] = {}
        for proj, prec in (rec.get("by_project") or {}).items():
            by_surf = prec.get("by_surface")
            if isinstance(by_surf, dict) and by_surf:
                for surf, srec in by_surf.items():
                    for model in (srec.get("by_model") or ()):
                        model_surface_projects.setdefault((model, surf), set()).add(proj)
            else:
                for model, pmrec in (prec.get("by_model") or {}).items():
                    model_surface_projects.setdefault((model, pmrec.get("surface") or "unknown"), set()).add(proj)
        # Check access per (model, surface) so dual-surface models are not masked by the first surface.
        for model, mrec in usage_svc._surface_model_split(rec):  # pylint: disable=protected-access
            surface = mrec.get("surface") or "unknown"
            kind = access_violation(rule, model, surface, mrec.get("publisher"))
            if kind:
                day_violations.append({"type": kind, "model": model, "publisher": mrec.get("publisher"),
                                       "surface": surface,
                                       "projects": sorted(model_surface_projects.get((model, surface)) or ()),
                                       "requests": mrec.get("requests", 0), "observed": mrec.get("requests", 0)})
                day_hits.add(surface)
        day_rec = _slice_rec_for_surfaces(usage_svc, rec, rule_surfaces)
        day_proj, day_surf = _collect_model_origins(day_rec)
        stats = {}
        for model, mrec in (day_rec.get("by_model") or {}).items():
            s = stats.setdefault(model, {})
            s.update(day_requests=mrec.get("requests", 0), day_tokens=mrec.get("total_tokens", 0))
            if mrec.get("publisher") and not s.get("publisher"):
                s["publisher"] = mrec["publisher"]
        month_proj, month_surf = {}, {}
        if month_usage is not None:
            mrec_all = _slice_rec_for_surfaces(usage_svc, month_usage.users.get(email) or {}, rule_surfaces)
            month_proj, month_surf = _collect_model_origins(mrec_all)
            for model, mrec in (mrec_all.get("by_model") or {}).items():
                s = stats.setdefault(model, {})
                s.update(month_requests=mrec.get("requests", 0), month_tokens=mrec.get("total_tokens", 0))
                if mrec.get("publisher") and not s.get("publisher"):
                    s["publisher"] = mrec["publisher"]
                if pricing is not None:
                    cost, _ = pricing_svc.estimate_cost({"by_model": {model: mrec}}, pricing)
                    s["month_cost"] = cost
        for lv in limit_violations(rule, stats, metrics=[m for m in LIMIT_METRICS if m not in REALTIME_METRICS]):
            if lv["metric"].startswith("monthly"):
                lv["window_id"] = month_id
                lv["projects"] = sorted({p for m in lv["models"] for p in (month_proj.get(m) or ())})
                month_violations.append(lv)
                for m in lv["models"]:
                    month_hits |= (month_surf.get(m) or (rule_surfaces if len(rule_surfaces) == 1 else set()))
            else:
                lv["projects"] = sorted({p for m in lv["models"] for p in (day_proj.get(m) or ())})
                day_violations.append(lv)
                for m in lv["models"]:
                    day_hits |= (day_surf.get(m) or (rule_surfaces if len(rule_surfaces) == 1 else set()))
        if day_violations:
            found.append({"email": email, "rule": rule, "rule_source": source, "violations": day_violations,
                          "surface_hits": day_hits, "window_id": day_id})
        if month_violations:
            found.append({"email": email, "rule": rule, "rule_source": source, "violations": month_violations,
                          "surface_hits": month_hits, "window_id": month_id})
        if need_realtime and email in rpm_people:
            from . import usage_events as ue_svc
            cutoff = ue_svc._epoch(now) - ue_svc.RPM_WINDOW_TTL_SECONDS  # pylint: disable=protected-access
            rt_items = ue_svc._decode_shared_window(rpm_doc, email, cutoff)  # pylint: disable=protected-access
            if rt_items:
                latest_rt = max(rt_items, key=lambda it: it["ts"])
                raw_rt_viols, _rt_kind, rt_win = _event_violations(rule, latest_rt, rt_items)
                rt_viols = [v for v in raw_rt_viols if v.get("metric") in REALTIME_METRICS]
                if rt_viols:
                    unverified_rt = None
                    if (rule.get("on_violation") or "notify") == "block_service" and blocking_enabled(ctx):
                        if rpm_normalizer is None:
                            rpm_normalizer = ue_svc.make_normalizer(ctx, include_directory=True)
                        try:
                            known_rt = ue_svc.confirm_items(
                                ctx, [latest_rt] + [it for it in rt_win if it.get("key") != latest_rt.get("key")],
                                rpm_normalizer, now=now,
                            )
                        except Exception as cerr:  # pylint: disable=broad-except
                            known_rt, unverified_rt = {}, "source_unavailable:%s" % (str(cerr)[:40] or type(cerr).__name__)
                        real_latest = known_rt.get(latest_rt.get("key"))
                        if real_latest is not None:
                            real_all, _, _ = _event_violations(
                                rule, real_latest, [known_rt[it["key"]] for it in rt_items if it.get("key") in known_rt]
                            )
                            real_rt = [v for v in real_all if v.get("metric") in REALTIME_METRICS]
                            if real_rt:
                                rt_viols = real_rt
                            else:
                                unverified_rt = "not_a_violation_in_source"
                        elif unverified_rt is None:
                            unverified_rt = "entry_not_found"
                        if unverified_rt and (now - latest_rt["ts"]) < ue_svc.CONFIRM_GRACE:
                            rt_viols = []
                    if rt_viols:
                        rt_surfaces = {v.get("surface") for v in rt_viols if v.get("surface") in config.VALID_SERVICES}
                        rt_win_id = day_id if unverified_rt else now.strftime("%Y-%m-%dT%H:%M")
                        rt_entry = {
                            "email": email, "rule": rule, "rule_source": source,
                            "violations": rt_viols, "surface_hits": rt_surfaces, "window_id": rt_win_id,
                        }
                        if unverified_rt:
                            rt_entry["action_override"] = "notify"
                            rt_entry["unverified"] = unverified_rt
                        found.append(rt_entry)
    res = apply_violations(ctx, found, trigger=trigger, dry_run=dry_run, period_win=month_win, population=len(people))

    def mark(doc):
        doc["last_eval"] = {"at": iso_z(now), "trigger": trigger, "dry_run": dry_run, "users": len(people),
                            "violations": len(res["violations"]), "blocked": len(res["blocked"]),
                            "telemetry_ok": day_usage.ok, "rpm_incomplete": rpm_incomplete}
        return doc
    if not dry_run:
        ctx.store.mutate(RULES_DOC, mark)
    return dict({"object": "model_rule_evaluation", "evaluated": len(people), "telemetry_ok": day_usage.ok}, **res)


def _event_violations(rule: dict, item: dict, recent_items: list[dict]) -> tuple[list[dict], str | None, list[dict]]:
    """Violations of one event against a rule -> (violations, access violation type, the minute window used)."""
    surface = item.get("surface") or "unknown"
    project = item.get("project")
    allowed_surfaces = set(rule.get("surfaces") or config.VALID_SERVICES)
    violations = []
    window: list[dict] = []
    kind = access_violation(rule, item["model"], surface, item.get("publisher"))
    if kind:
        violations.append({"type": kind, "model": item["model"], "publisher": item.get("publisher"),
                           "surface": surface, "projects": [project] if project else [], "requests": 1,
                           "observed": 1, "event_key": item.get("key")})
    if surface in allowed_surfaces and any(m in lim for lim in rule.get("limits") or [] for m in REALTIME_METRICS):
        ceiling = item["ts"]
        floor = ceiling - dt.timedelta(seconds=60)
        window = [it for it in recent_items
                  if floor <= it["ts"] <= ceiling and (it.get("surface") or "unknown") in allowed_surfaces]
        if not any(it.get("key") == item.get("key") for it in window):
            window.append(item)
        stats = {}
        for it in window:
            s = stats.setdefault(it["model"], {"minute_requests": 0, "minute_tokens": 0})
            s["minute_requests"] += int(it.get("requests") or 1)
            s["minute_tokens"] += int(it.get("total_tokens") or 0)
            if it.get("publisher") and not s.get("publisher"):
                s["publisher"] = it["publisher"]
        violations += [dict(v, surface=surface, projects=[project] if project else [])
                       for v in limit_violations(rule, stats, metrics=REALTIME_METRICS)]
    return violations, kind, window


def check_event(ctx, item: dict, recent_items: list[dict], *, confirm=None, final: bool = True) -> dict | None:
    """Real-time check for one inference event. recent_items: the user's events seen in the last minutes.

    `confirm` (items -> {key: item as stored in the authoritative log}; raises on failure) is given when the caller
    may not block users itself, i.e. the event content is only a claim. A violation whose rule would suspend the user
    is then decided on the confirmed items alone. What cannot be confirmed never suspends: while `final` is false the
    result is `{"pending": True}` (the caller has the event redelivered); once `final`, the violation is recorded and
    notified with action `notify` (at most once per user, type, model and day) and the result carries `unverified`."""
    now = utcnow()
    email = item["person"]
    state = load_rules(ctx, observed_keys=(email,))
    if not _has_rules(state):
        return None
    rule, source = effective_rule(state, email, now)
    if not rule:
        return None
    _warm_publisher_hints(ctx, (rule,))
    from . import caps as caps_svc
    caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    surface = item.get("surface") or "unknown"
    project = item.get("project")
    blk = caps_svc.effective_block_record(
        dict_field(caps_doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC).get(email), now
    )
    wanted_ev = ({project: frozenset([surface])} if project else {limits.ALL: frozenset([surface])})
    has_unrecorded_ak = isinstance(blk, dict) and any(
        ak not in state["actioned"] for ak in (blk.get("action_keys") or ()) if isinstance(ak, str) and ak
    )
    if (isinstance(blk, dict) and not has_unrecorded_ak
            and _holds_covered(_holds_from_rec(blk, config.VALID_SERVICES), wanted_ev)):
        return None
    violations, kind, window = _event_violations(rule, item, recent_items)
    if not violations:
        return None
    _, day_id = _day_window(ctx, now)
    rt_window_id = day_id if not any(v.get("metric") in REALTIME_METRICS for v in violations) else \
        now.strftime("%Y-%m-%dT%H:%M")
    # If every detected non-access (RPM/TPM) violation was already actioned in this minute window, return
    # immediately without hammering Cloud Logging `entries:list` or `user_model_rules` across concurrent bursts.
    if not kind and all(
        state["actioned"].get(_violation_key(email, v, v.get("window_id") or rt_window_id))
        for v in violations
    ):
        return None
    unverified = None
    if confirm is not None and (rule.get("on_violation") or "notify") == "block_service" and blocking_enabled(ctx):
        try:
            known = confirm([item] + [it for it in window if it.get("key") != item.get("key")])
        except Exception as err:  # pylint: disable=broad-except
            known, unverified = {}, "source_unavailable:%s" % (str(err)[:40] or type(err).__name__)
        real = known.get(item.get("key"))
        if real is not None:
            real_violations, real_kind, _ = _event_violations(
                rule, real, [known[it["key"]] for it in recent_items if it.get("key") in known])
            if real_violations:
                item, violations, kind = real, real_violations, real_kind
                surface, project = item.get("surface") or "unknown", item.get("project")
            else:
                unverified = "not_a_violation_in_source"
        elif unverified is None:
            unverified = "entry_not_found"
        if unverified and not final:
            return {"pending": True, "unverified": unverified, "violations": [], "blocked": [], "deferred": []}
    window_id = day_id if not any(v.get("metric") in REALTIME_METRICS for v in violations) else \
        now.strftime("%Y-%m-%dT%H:%M")
    if unverified:
        window_id = day_id
    found = [{"email": email, "rule": rule, "rule_source": source, "violations": violations,
              "surface_hits": {surface}, "window_id": window_id, "unverified": unverified}]
    if kind and not unverified:
        # Count-based dedupe: every new disallowed request after an admin unblock is a new violation.
        state_led = state["actioned"].get(_violation_key(email, violations[0], window_id)) or {}
        violations[0]["requests"] = violations[0]["observed"] = int(state_led.get("count") or 0) + 1
    res = apply_violations(ctx, found, trigger="usage_event", population=1)
    if unverified:
        res["unverified"] = unverified
    return res


# ---------------------------------------------------------------------------
# REST handlers
# ---------------------------------------------------------------------------

def _email(ctx) -> str:
    email = identity.person_key(ctx.path_params.get("email") or "")
    if not email:
        raise ApiError("bad_request", "Path parameter 'email' must be a valid email or workforce principal.")
    return email


def _direct_email(ctx, *, removing: bool = False) -> str:
    from . import caps as caps_svc
    return caps_svc.direct_target(ctx, removing=removing)


def _rule_view(rule: dict | None) -> dict | None:
    return dict(rule) if rule else None


def get_default_rule(ctx) -> dict:
    """GET /v1/model-rules/default"""
    state = load_rules(ctx)
    return {"object": "model_rule", "scope": "default", "rule": _rule_view(state["default"])}


def release_model_policy_blocks(ctx, *, emails: set[str] | None = None, deny_client=None) -> dict:
    """Releases IAM Deny blocks created by `source == 'model_policy'` when a model rule is deleted or relaxed.

    Without this cleanup, removing or disabling a model rule leaves previously blocked users permanently denied
    in GCP IAM Deny v2 until manually unblocked one by one.
    """
    from . import caps as caps_svc
    policy = caps_svc.effective_policy(ctx)
    released: list[str] = []
    global_released: list[str] = []
    restore_projects: dict[str, list[str]] = {}
    extra_projects: set[str] = set()

    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        def _clean_caps(doc):
            released.clear()
            global_released.clear()
            restore_projects.clear()
            extra_projects.clear()
            blocks = dict(dict_field(doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC))
            for em in list(blocks.keys()):
                if emails is not None and em not in emails:
                    continue
                blk = blocks.get(em)
                if not _has_model_policy_part(blk):
                    continue
                rem_blk, clean_p, is_global = _strip_model_policy_part(blk)
                if rem_blk is None:
                    blocks.pop(em, None)
                else:
                    blocks[em] = rem_blk
                released.append(em)
                if clean_p:
                    restore_projects[em] = clean_p
                    extra_projects.update(clean_p)
                elif is_global:
                    global_released.append(em)
            doc["blocks"] = blocks
            if global_released or restore_projects:
                caps_svc._prune_applied_denies_in_doc(  # pylint: disable=protected-access
                    doc, people=global_released, restore_projects=restore_projects)
            return doc

        doc = ctx.store.mutate(caps_svc.USER_CAPS_DOC, _clean_caps)
        if not released:
            return {"released": [], "enforcement": None}

        # Clear stale actioned violation counters for released principals so re-enabling starts clean.
        rel_set = set(released)

        def _clean_actioned(rdoc):
            act = dict(dict_field(rdoc, "actioned", doc_name=RULES_DOC))
            for k in list(act.keys()):
                if k.split("|", 1)[0] in rel_set:
                    act.pop(k, None)
            rdoc["actioned"] = act
            return rdoc

        ctx.store.mutate(RULES_DOC, _clean_actioned)

        # Every released person is lifted (all of them, not only the first: the rest used to stay denied in direct
        # mode). Project-scoped blocks are lifted on their projects (other records of the person are re-applied).
        try:
            enforcement = caps_svc._reconcile_direct_change(  # pylint: disable=protected-access
                ctx, policy, doc, deny_client=deny_client,
                force_unblock=global_released or None,
                restore_projects=restore_projects or None,
                extra_projects=extra_projects or None,
                affected_people=list(rel_set),
            )
        except Exception as err:  # pylint: disable=broad-except
            LOG.exception("model policy block release failed")
            # Durable fallback: the next enforce cycle applies queued lifts unconditionally.
            caps_svc._queue_breakglass(ctx, global_released, restore_projects or None, None,  # pylint: disable=protected-access
                                       extra_projects=extra_projects or None)
            enforcement = {"applied": False, "error": type(err).__name__, "queued": True}
        caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access

    return {"released": sorted(rel_set), "enforcement": enforcement}


def _blocks_without_own_rule(ctx, blocks: dict, now: dt.datetime) -> list[str]:
    """Service accounts blocked by a group or default model rule (possible before 1.9.0). Such rules only notify now."""
    accounts = [em for em in blocks if identity.is_service_account(em)]
    if not accounts:
        return []
    state = load_rules(ctx)
    return [em for em in accounts
            if not ((effective_rule(state, em, now)[0] or {}).get("on_violation") == "block_service")]


def _release_named(ctx, emails: list[str]) -> dict:
    from . import caps as caps_svc
    wanted, released, globals_, projs, extra = set(emails), [], [], {}, set()

    def drop(doc):
        released.clear()
        globals_.clear()
        projs.clear()
        extra.clear()
        blocks = dict(dict_field(doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC))
        for em in list(blocks):
            b = blocks[em]
            if em in wanted and _has_model_policy_part(b):
                rem_blk, ps, is_global = _strip_model_policy_part(b)
                if rem_blk is None:
                    blocks.pop(em)
                else:
                    blocks[em] = rem_blk
                released.append(em)
                if ps:
                    projs[em] = ps
                    extra.update(ps)
                elif is_global:
                    globals_.append(em)
        doc["blocks"] = blocks
        if globals_ or projs:
            caps_svc._prune_applied_denies_in_doc(  # pylint: disable=protected-access
                doc, people=globals_, restore_projects=projs)
        return doc
    with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
        ctx.store.mutate(caps_svc.USER_CAPS_DOC, drop)
        if released:
            caps_svc._queue_breakglass(ctx, globals_, projs or None, None, extra_projects=extra or None)  # pylint: disable=protected-access
    if released:
        audit.write_audit(ctx, "user_model_rule.blocks_released", target="global", details={
            "released": sorted(set(released)), "reason": "group and default model rules only notify for service accounts"})
        caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    return {"released": sorted(set(released)), "expiry_set": []}


def sanitize_model_policy_blocks(ctx, *, now: dt.datetime | None = None) -> dict:
    """Enforce-cycle safety net for model-policy blocks already stored (e.g. written by an older version or while
    blocking was enabled):
      * blocking disabled (`models.violation_action` != block_service): every `source=model_policy` block is dropped and
        its lift queued, so the same cycle removes the IAM Deny entry unconditionally (never withheld by G3);
      * blocking enabled: a model-policy block without `until` (legacy: blocked until manual unblock) gets a finite
        expiry (`updated_at` + default block minutes) and is then lifted by the normal expiry restore.
    Writes the store only; the caller (enforce cycle) applies IAM. Never raises for a missing document."""
    from . import caps as caps_svc
    now = now or utcnow()
    doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    blocks = dict_field(doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC)
    mp = {em: b for em, b in blocks.items() if _has_model_policy_part(b)}
    if not mp:
        return {"released": [], "expiry_set": []}
    named_released: list[str] = []
    not_named = _blocks_without_own_rule(ctx, mp, now)
    if not_named:
        out = _release_named(ctx, not_named)
        named_released = list(out.get("released") or [])
        mp = {em: b for em, b in mp.items() if em not in set(not_named)}
        if not mp:
            return {"released": sorted(set(named_released)), "expiry_set": []}
    if not blocking_enabled(ctx):
        released, globals_, projs, extra = [], [], {}, set()

        def _drop(d):
            released.clear()
            globals_.clear()
            projs.clear()
            extra.clear()
            bl = dict(dict_field(d, "blocks", doc_name=caps_svc.USER_CAPS_DOC))
            for em in list(bl):
                b = bl.get(em)
                if not _has_model_policy_part(b):
                    continue
                rem_blk, ps, is_global = _strip_model_policy_part(b)
                if rem_blk is None:
                    bl.pop(em, None)
                else:
                    bl[em] = rem_blk
                released.append(em)
                if ps:
                    projs[em] = ps
                    extra.update(ps)
                elif is_global:
                    globals_.append(em)
            d["blocks"] = bl
            if globals_ or projs:
                caps_svc._prune_applied_denies_in_doc(  # pylint: disable=protected-access
                    d, people=globals_, restore_projects=projs)
            return d
        with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
            ctx.store.mutate(caps_svc.USER_CAPS_DOC, _drop)
            if released:
                caps_svc._queue_breakglass(ctx, globals_, projs or None, None,  # pylint: disable=protected-access
                                           extra_projects=extra or None)
        if released:
            audit.write_audit(ctx, "user_model_rule.blocks_released", target="global",
                              details={"released": sorted(set(released)), "reason": "model-rule blocking disabled"})
            caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
        return {"released": sorted(set(named_released) | set(released)), "expiry_set": []}
    fixed = []
    fallback = dt.timedelta(minutes=default_block_minutes(ctx))

    def _expire(d):
        fixed.clear()
        bl = dict(dict_field(d, "blocks", doc_name=caps_svc.USER_CAPS_DOC))
        for em, b in list(bl.items()):
            if not _has_model_policy_part(b):
                continue
            if isinstance(b.get("model_overlay"), dict):
                ov = b["model_overlay"]
                if _expired(ov, now):
                    rem_blk, _ps, _ig = _strip_model_policy_part(b)
                    if rem_blk is None:
                        bl.pop(em, None)
                    else:
                        bl[em] = rem_blk
                    fixed.append(em)
                elif not ov.get("until"):
                    since = timeutil.parse_rfc3339(ov.get("updated_at")) or now
                    bl[em] = dict(b, model_overlay=dict(ov, until=iso_z(since + fallback)))
                    fixed.append(em)
            elif b.get("source") == "model_policy" and not b.get("until"):
                since = timeutil.parse_rfc3339(b.get("updated_at")) or now
                bl[em] = dict(b, until=iso_z(since + fallback))
                fixed.append(em)
        d["blocks"] = bl
        return d
    needs_fix = any(
        (isinstance(b.get("model_overlay"), dict) and (_expired(b["model_overlay"], now) or not b["model_overlay"].get("until")))
        or (b.get("source") == "model_policy" and not b.get("until"))
        for b in mp.values()
    )
    if needs_fix:
        with caps_svc._WRITE_LOCK:  # pylint: disable=protected-access
            ctx.store.mutate(caps_svc.USER_CAPS_DOC, _expire)
        if fixed:
            caps_svc._invalidate_caps_caches(ctx)  # pylint: disable=protected-access
    return {"released": sorted(set(named_released)), "expiry_set": sorted(set(fixed))}


def _source_mentions_group(src: str, tag: str) -> bool:
    return tag in src.split("+")


def _violation_still_blocks(eff_rule: dict | None, v: dict) -> bool:
    """True when recorded violation `v` would still be a blocking violation under `eff_rule`."""
    if not eff_rule or not can_block(eff_rule):
        return False
    vtype = v.get("type")
    raw_surf = v.get("surface")
    if vtype in ("model_not_allowed", "model_denied"):
        model = v.get("model") or ""
        if not model:
            return eff_rule.get("mode") in ("allow_list", "deny_list")
        return access_violation(eff_rule, model, raw_surf or "antigravity", v.get("publisher")) is not None
    if vtype == "limit_exceeded":
        if raw_surf and raw_surf not in (eff_rule.get("surfaces") or config.VALID_SERVICES):
            return False
        limits = eff_rule.get("limits") or []
        if not limits:
            return False
        metric = v.get("metric")
        if not metric:
            return True
        obs = v.get("observed")
        vmodel = v.get("model") or "*"
        for lim in limits:
            if not isinstance(lim, dict) or metric not in lim:
                continue
            pat = lim.get("model") or "*"
            if vmodel != "*" and pat != "*" and pat != vmodel and not _pattern_hit(vmodel, pat, v.get("publisher")):
                continue
            if obs is None or not isinstance(obs, (int, float)):
                return True
            if obs >= lim[metric] > 0 or (lim[metric] == 0 and obs > 0):
                return True
        return False
    return True


def group_rule_release_targets(ctx, gid: str, candidate_emails) -> set[str]:
    """Emails in `candidate_emails` whose active `model_policy` block is attributed to `group:<gid>`
    and is not upheld by a stricter personal, other-group, or default blocking rule."""
    candidates = {em for em in (candidate_emails or ()) if isinstance(em, str) and em}
    if not candidates:
        return set()
    from . import caps as caps_svc
    now = utcnow()
    tag = "group:" + gid
    state = load_rules(ctx)
    caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    rules_doc, _ = ctx.store.load(RULES_DOC)
    viol_by_id = {v["id"]: v for v in list_field(rules_doc, "violations", doc_name=RULES_DOC)
                  if isinstance(v, dict) and v.get("id")}
    targets: set[str] = set()
    caps_blocks = dict_field(caps_doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC)
    for em in candidates:
        blk = caps_blocks.get(em)
        if not _has_model_policy_part(blk):
            continue
        meta = _model_policy_meta(blk)
        eff_rule, eff_src = effective_rule(state, em, now)
        if eff_rule:
            _warm_publisher_hints(ctx, (eff_rule,))
        eff_blocks = bool(eff_rule and can_block(eff_rule))
        eff_tokens = set(eff_src.split("+")) if eff_src and eff_src != "none" else set()
        rule_sources = [s for s in (meta.get("rule_sources") or ()) if isinstance(s, str) and s]
        vids = meta.get("violation_ids") or []
        viols = [viol_by_id[vid] for vid in vids if vid in viol_by_id]

        if rule_sources:
            if all(_source_mentions_group(s, tag) for s in rule_sources):
                if not eff_blocks:
                    targets.add(em)
                elif viols:
                    if not any(_violation_still_blocks(eff_rule, v) for v in viols):
                        targets.add(em)
                continue
            # Block was not solely attributed to group:<gid> (e.g. ["user"], ["group:other"], ["default"], or mixed).
            # Only release if group:<gid> is now the effective rule and explicitly exempts a default-rule block.
            if tag in eff_tokens and all(s == "default" for s in rule_sources):
                if not eff_blocks:
                    targets.add(em)
                elif viols and not any(_violation_still_blocks(eff_rule, v) for v in viols):
                    targets.add(em)
            continue

        # Legacy block without recorded rule_sources: release only if no active blocking rule upholds it.
        if not eff_blocks:
            targets.add(em)
        elif viols and not any(_violation_still_blocks(eff_rule, v) for v in viols):
            targets.add(em)
    return targets


def _default_rule_release_targets(ctx) -> set[str]:
    """Emails whose active `model_policy` block came from / depends on the default rule (not a stricter user/group rule)."""
    from . import caps as caps_svc
    now = utcnow()
    state = load_rules(ctx)
    caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    rules_doc, _ = ctx.store.load(RULES_DOC)
    viol_by_id = {v["id"]: v for v in list_field(rules_doc, "violations", doc_name=RULES_DOC)
                  if isinstance(v, dict) and v.get("id")}
    targets: set[str] = set()
    for em, blk in dict_field(caps_doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC).items():
        if not _has_model_policy_part(blk):
            continue
        meta = _model_policy_meta(blk)
        rule_sources = [s for s in (meta.get("rule_sources") or ()) if isinstance(s, str) and s]
        if rule_sources and all(s == "default" for s in rule_sources):
            targets.add(em)
            continue
        eff_rule, eff_src = effective_rule(state, em, now)
        if eff_rule is None or not can_block(eff_rule) or eff_src in ("default", "none"):
            targets.add(em)
            continue
        if "+default" in eff_src:
            vids = meta.get("violation_ids") or []
            vtypes = [viol_by_id[vid].get("type") for vid in vids if vid in viol_by_id]
            if vtypes and all(t in ("model_not_allowed", "model_denied") for t in vtypes):
                if eff_rule.get("mode") == "unrestricted":
                    targets.add(em)
            elif not vtypes and not eff_rule.get("limits"):
                targets.add(em)
    return targets


def put_default_rule(ctx) -> dict:
    """PUT /v1/model-rules/default"""
    rule = validate_rule(ctx, ctx.body or {}, is_default=True)

    def save(doc):
        require_block_authority(ctx, rule, doc.get("default"))
        doc["default"] = rule
        return doc
    ctx.store.mutate(RULES_DOC, save)
    cleanup = None
    if rule.get("mode") == "unrestricted" or rule.get("on_violation") == "notify":
        targets = _default_rule_release_targets(ctx)
        cleanup = release_model_policy_blocks(ctx, emails=targets) if targets else {"released": [], "enforcement": None}
    audit.write_audit(ctx, "user_model_rule.default_updated", target="default",
                      details=dict(rule, released_blocks=(cleanup or {}).get("released") or []))
    out = {"object": "model_rule", "scope": "default", "rule": rule}
    if cleanup and cleanup.get("released"):
        out["released_blocks"] = cleanup["released"]
        out["enforcement"] = cleanup["enforcement"]
    return out


def delete_default_rule(ctx) -> dict:
    """DELETE /v1/model-rules/default"""
    def save(doc):
        existed = doc.get("default") is not None
        doc["default"] = None
        return existed
    existed = ctx.store.mutate(RULES_DOC, save)
    if not existed:
        raise ApiError("not_found", "No default model rule is configured.")
    targets = _default_rule_release_targets(ctx)
    cleanup = release_model_policy_blocks(ctx, emails=targets) if targets else {"released": [], "enforcement": None}
    audit.write_audit(ctx, "user_model_rule.default_deleted", target="default",
                      details={"released_blocks": cleanup["released"]})
    out = {"object": "model_rule", "scope": "default", "deleted": True, "released_blocks": cleanup["released"]}
    if cleanup.get("enforcement"):
        out["enforcement"] = cleanup["enforcement"]
    return out


def list_user_rules(ctx) -> dict:
    """GET /v1/model-rules?email="""
    state = load_rules(ctx)
    rows = [{"object": "model_rule", "scope": "user", "email": em, "rule": r} for em, r in sorted(state["rules"].items())]
    q_raw = (ctx.params.get("email") or "").strip()
    if q_raw:
        q = identity.cleanup_key(q_raw) or q_raw.lower()
        q_leg = identity.workforce_legacy_key(q)
        rows = [r for r in rows if r["email"] == q or (q_leg and r["email"] == q_leg)]
    page = paginate_list(rows, ctx.params, default_limit=100, max_limit=500)
    page["default"] = state["default"]
    return page


def get_user_rule(ctx) -> dict:
    """GET /v1/users/{email}/model-rules: own rule, effective rule, today's per-model usage and recent violations."""
    from . import usage as usage_svc
    email = _email(ctx)
    state = load_rules(ctx, observed_keys=(email,))
    rule, source = effective_rule(state, email)
    _warm_publisher_hints(ctx, (rule,))
    now = utcnow()
    day_start, _ = _day_window(ctx, now)
    today = []
    try:
        res = usage_svc.collect_usage(ctx.child(params={}), day_start, now, email=email)
        for model, mrec in sorted(((res.users.get(email) or {}).get("by_model") or {}).items()):
            surface = mrec.get("surface") or "antigravity"
            today.append({"model": model, "surface": surface, "requests": mrec.get("requests", 0),
                          "total_tokens": mrec.get("total_tokens", 0),
                          "status": access_violation(rule, model, surface, mrec.get("publisher")) or "allowed"})
    except Exception:  # pylint: disable=broad-except
        today = None
    doc, _ = ctx.store.load(RULES_DOC)
    recent = [v for v in reversed(list_field(doc, "violations", doc_name=RULES_DOC))
              if isinstance(v, dict) and v.get("email") == email][:50]
    return {"object": "user_model_rules", "email": email, "rule": state["rules"].get(email),
            "effective_rule": rule, "effective_source": source, "today": today, "recent_violations": recent}


def _confirm_service_account(ctx, email: str, rule: dict) -> None:
    if rule.get("on_violation") == "block_service" and identity.is_service_account(email):
        from . import sa_impact
        sa_impact.require(ctx, [email], what="This model rule can block service account '%s'" % email)


@sa_exposure.asks_first()
def put_user_rule(ctx) -> dict:
    """PUT /v1/users/{email}/model-rules"""
    email = _direct_email(ctx)
    rule = validate_rule(ctx, ctx.body or {})
    _confirm_service_account(ctx, email, rule)

    def save(doc):
        rules = dict(dict_field(doc, "rules", doc_name=RULES_DOC))
        prev_rule = rules.get(email)
        if prev_rule is None and identity.workforce_has_mixed_case(email):
            leg = identity.workforce_legacy_key(email)
            cand = rules.get(leg) if leg else None
            if isinstance(cand, dict):
                raw_p = cand.get("raw_principal")
                raw_k = identity.cleanup_key(raw_p) if raw_p else None
                if raw_k == email:
                    prev_rule = rules.pop(leg)
        require_block_authority(ctx, rule, prev_rule)
        stored_rule = dict(rule)
        if identity.is_workforce_key(email):
            stored_rule["raw_principal"] = identity.principal_uri(email) or email
        rules[email] = stored_rule
        doc["rules"] = rules
        return doc
    ctx.store.mutate(RULES_DOC, save)
    cleanup = None
    if rule.get("mode") in ("unrestricted", "inherit") or rule.get("on_violation") == "notify":
        cleanup = release_model_policy_blocks(ctx, emails={email})
    audit.write_audit(ctx, "user_model_rule.updated", target=email,
                      details=dict(rule, released_blocks=(cleanup or {}).get("released") or []))
    out = {"object": "model_rule", "scope": "user", "email": email, "rule": rule}
    if cleanup and cleanup.get("released"):
        out["released_blocks"] = cleanup["released"]
        out["enforcement"] = cleanup["enforcement"]
    return out


@sa_exposure.asks_first()
def delete_user_rule(ctx) -> dict:
    """DELETE /v1/users/{email}/model-rules"""
    email = _direct_email(ctx, removing=True)

    def save(doc):
        rules = dict(dict_field(doc, "rules", doc_name=RULES_DOC))
        existed = rules.pop(email, None) is not None
        if not existed and identity.workforce_has_mixed_case(email):
            leg = identity.workforce_legacy_key(email)
            cand = rules.get(leg) if leg else None
            if isinstance(cand, dict):
                raw_p = cand.get("raw_principal")
                raw_k = identity.cleanup_key(raw_p) if raw_p else None
                # Only remove a legacy lowercased v1.11.1 rule (unhinted or hinting this mixed-case subject);
                # NEVER delete a v1.12 rule explicitly stamped for the lowercase WIF user (`raw_k == leg`).
                if raw_k is None or raw_k == email:
                    rules.pop(leg, None)
                    existed = True
        doc["rules"] = rules
        return existed
    if not ctx.store.mutate(RULES_DOC, save):
        raise ApiError("not_found", "No model rule found for '%s'." % email)
    cleanup = release_model_policy_blocks(ctx, emails={email})
    audit.write_audit(ctx, "user_model_rule.deleted", target=email,
                      details={"released_blocks": cleanup["released"]})
    out = {"object": "model_rule", "scope": "user", "email": email, "deleted": True,
           "released_blocks": cleanup["released"]}
    if cleanup.get("enforcement"):
        out["enforcement"] = cleanup["enforcement"]
    return out


def get_user_rate_limits(ctx) -> dict:
    """GET /v1/rate-limits/users/{email}: the per-model limits slice of the user's effective model rule."""
    email = _email(ctx)
    state = load_rules(ctx, observed_keys=(email,))
    rule, source = effective_rule(state, email)
    return {"object": "user_rate_limits", "email": email, "limits": (rule or {}).get("limits") or [],
            "source": source, "on_violation": (rule or {}).get("on_violation")}


def _merge_rate_limit_rule(ctx, base, patch_fields: dict) -> dict:
    merged_in = dict(base if isinstance(base, dict) else {"mode": "inherit"}, **patch_fields)
    # Preserve an already-saved empty allow_list (created with force=true) instead of failing lockout_prevented.
    if isinstance(base, dict) and base.get("mode") == "allow_list" and not base.get("models"):
        merged_in["force"] = True
    return validate_rule(ctx, merged_in)


def _same_rule_semantics(a: dict, b: dict) -> bool:
    return all(a.get(k) == b.get(k) for k in ("mode", "models", "surfaces", "limits", "on_violation",
                                              "block_services", "block_minutes", "until"))


def _active_model_policy_block_and_violations(ctx, email: str) -> tuple[dict | None, list[dict]]:
    from . import caps as caps_svc
    caps_doc, _ = ctx.store.load(caps_svc.USER_CAPS_DOC)
    blk = dict_field(caps_doc, "blocks", doc_name=caps_svc.USER_CAPS_DOC).get(email)
    if not _has_model_policy_part(blk):
        return None, []
    meta = _model_policy_meta(blk)
    rules_doc, _ = ctx.store.load(RULES_DOC)
    viol_by_id = {v["id"]: v for v in list_field(rules_doc, "violations", doc_name=RULES_DOC)
                  if isinstance(v, dict) and v.get("id")}
    vids = meta.get("violation_ids") or []
    return meta, [viol_by_id[vid] for vid in vids if vid in viol_by_id]


def _only_limit_violations(ctx, email: str) -> bool:
    """True when `email`'s active `model_policy` block has recorded violations and all of them are `limit_exceeded`."""
    blk, viols = _active_model_policy_block_and_violations(ctx, email)
    return blk is not None and bool(viols) and all(v.get("type") == "limit_exceeded" for v in viols)


def put_user_rate_limits(ctx) -> dict:
    """PUT /v1/rate-limits/users/{email} {limits: [...], on_violation?, block_minutes?}"""
    email = _direct_email(ctx)
    if not isinstance((ctx.body or {}).get("limits"), list):
        # WS3-08: `limits` is required (an empty list clears them; DELETE removes the user's own limits).
        raise ApiError("bad_request", "Field 'limits' is required and must be a list.")
    patch_fields = {k: v for k, v in (ctx.body or {}).items()
                    if k in ("limits", "on_violation", "block_minutes", "block_services")}

    if identity.is_service_account(email):
        stored, _ = ctx.store.load(RULES_DOC)
        base_now = dict_field(stored, "rules", doc_name=RULES_DOC).get(email)
        _confirm_service_account(ctx, email, _merge_rate_limit_rule(ctx, base_now, patch_fields))

    def save(doc):
        rules = dict(dict_field(doc, "rules", doc_name=RULES_DOC))
        prev = rules.get(email) if isinstance(rules.get(email), dict) else None
        rule = _merge_rate_limit_rule(ctx, prev, patch_fields)
        require_block_authority(ctx, rule, prev)
        rules[email] = rule
        doc["rules"] = rules
        return rule, prev
    rule, prev = ctx.store.mutate(RULES_DOC, save)
    cleanup = None
    blk, viols = _active_model_policy_block_and_violations(ctx, email)
    should_release = False
    if blk is not None:
        if rule.get("on_violation") == "notify":
            should_release = True
        elif prev is None:
            should_release = False
        else:
            eff_rule, _ = effective_rule(load_rules(ctx), email)
            if eff_rule:
                _warm_publisher_hints(ctx, (eff_rule,))
            eff_blocks = bool(eff_rule and can_block(eff_rule))
            has_blocking_access = bool(eff_blocks and eff_rule.get("mode") in ("allow_list", "deny_list"))
            relaxed = not _same_rule_semantics(rule, prev) and not _widens_blocking_rule(rule, prev)
            blk_services = set(blk.get("services") or ())
            new_bs = set(rule.get("block_services") or ())
            services_disjoint = bool(
                new_bs and rule.get("block_services") != prev.get("block_services")
                and blk_services and not (blk_services & new_bs)
            )
            only_limits = bool(viols) and all(v.get("type") == "limit_exceeded" for v in viols)
            if not eff_blocks:
                should_release = True
            elif services_disjoint:
                should_release = True
            elif not rule.get("limits"):
                if has_blocking_access:
                    should_release = only_limits and not any(_violation_still_blocks(eff_rule, v) for v in viols)
                elif viols:
                    should_release = not any(_violation_still_blocks(eff_rule, v) for v in viols)
                else:
                    should_release = not eff_rule.get("limits")
            elif relaxed:
                if has_blocking_access:
                    should_release = only_limits and not any(_violation_still_blocks(eff_rule, v) for v in viols)
                elif viols:
                    should_release = not any(_violation_still_blocks(eff_rule, v) for v in viols)
                else:
                    should_release = rule.get("limits") != prev.get("limits")
    if should_release:
        cleanup = release_model_policy_blocks(ctx, emails={email})
    audit.write_audit(ctx, "user_rate_limit.updated", target=email,
                      details={"limits": rule["limits"], "released_blocks": (cleanup or {}).get("released") or []})
    out = {"object": "user_rate_limits", "email": email, "limits": rule["limits"], "source": "user",
           "on_violation": rule["on_violation"]}
    if cleanup and cleanup.get("released"):
        out["released_blocks"] = cleanup["released"]
        out["enforcement"] = cleanup["enforcement"]
    return out


def delete_user_rate_limits(ctx) -> dict:
    """DELETE /v1/rate-limits/users/{email}: clears the user's own limits (default rule limits apply again)."""
    email = _direct_email(ctx, removing=True)

    def save(doc):
        rules = dict(dict_field(doc, "rules", doc_name=RULES_DOC))
        cur = rules.get(email)
        if not isinstance(cur, dict) or not cur.get("limits"):
            return False
        r = dict(cur)
        r["limits"] = []
        if r.get("mode") in (None, "inherit") and not r.get("models"):
            rules.pop(email, None)
        else:
            rules[email] = r
        doc["rules"] = rules
        return True
    if not ctx.store.mutate(RULES_DOC, save):
        raise ApiError("not_found", "No per-user rate limits found for '%s'." % email)
    blk, viols = _active_model_policy_block_and_violations(ctx, email)
    should_release = False
    if blk is not None:
        eff_rule, _ = effective_rule(load_rules(ctx), email)
        if eff_rule:
            _warm_publisher_hints(ctx, (eff_rule,))
        if not (eff_rule and can_block(eff_rule)):
            should_release = True
        elif viols:
            should_release = not any(_violation_still_blocks(eff_rule, v) for v in viols)
        else:
            should_release = eff_rule.get("mode") not in ("allow_list", "deny_list") and not eff_rule.get("limits")
    cleanup = release_model_policy_blocks(ctx, emails={email}) if should_release else {"released": [], "enforcement": None}
    audit.write_audit(ctx, "user_rate_limit.deleted", target=email,
                      details={"released_blocks": cleanup["released"]})
    out = {"object": "user_rate_limits", "email": email, "deleted": True,
           "released_blocks": cleanup["released"]}
    if cleanup.get("enforcement"):
        out["enforcement"] = cleanup["enforcement"]
    return out


def list_violations(ctx) -> dict:
    """GET /v1/model-violations?email=&type=&action="""
    from ..httpkit import validate_enum_param
    validate_enum_param(ctx.params, "type", ("model_not_allowed", "model_denied", "limit_exceeded"))
    validate_enum_param(ctx.params, "action", ("block_service", "notify", "deferred"))
    raw_surface = config.normalize_service(ctx.params.get("surface") or "")
    if raw_surface and raw_surface not in config.VALID_SERVICES:
        raise ApiError("bad_request", "Parameter 'surface' must be one of: %s." % ", ".join(config.VALID_SERVICES))
    doc, _ = ctx.store.load(RULES_DOC)
    rows = [r for r in reversed(list_field(doc, "violations", doc_name=RULES_DOC)) if isinstance(r, dict)]
    for field in ("email", "type", "action", "surface"):
        val = (ctx.params.get(field) or "").strip().lower()
        if val:
            rows = [r for r in rows if str(r.get(field) or "").lower() == val]
    return paginate_list(rows, ctx.params, default_limit=100, max_limit=500)


def evaluate_handler(ctx) -> dict:
    """POST /v1/model-rules/evaluate {dryRun?: bool (default true)}"""
    body = ctx.body or {}
    dry_run = body.get("dryRun", body.get("dry_run", True))
    if not isinstance(dry_run, bool):
        raise ApiError("bad_request", "Field 'dryRun' must be a boolean.")
    return evaluate_all(ctx, dry_run=dry_run, trigger="api")


def users_affected_by_model(ctx, model: str, publisher: str | None = None) -> list[dict]:
    state = load_rules(ctx)
    _warm_publisher_hints(ctx, [state["default"], *state["rules"].values(), *state["group_rules"].values()])
    out = []
    if state["default"]:
        v = (access_violation(state["default"], model, "antigravity", publisher)
             or access_violation(state["default"], model, "gemini_platform", publisher))
        out.append({"scope": "default", "decision": "denied" if v else "allowed"})
    for email, rule in sorted(state["rules"].items()):
        if rule.get("mode") in ("allow_list", "deny_list"):
            v = (access_violation(rule, model, "antigravity", publisher)
                 or access_violation(rule, model, "gemini_platform", publisher))
            out.append({"scope": "user", "email": email, "decision": "denied" if v else "allowed"})
    for gid, rule in sorted(state["group_rules"].items()):
        if rule.get("mode") in ("allow_list", "deny_list"):
            v = (access_violation(rule, model, "antigravity", publisher)
                 or access_violation(rule, model, "gemini_platform", publisher))
            out.append({"scope": "group", "group": gid, "decision": "denied" if v else "allowed"})
    return out[:200]
