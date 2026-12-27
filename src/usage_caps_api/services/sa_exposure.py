"""Which service accounts could be denied, computed from the stored documents before and after a write.

An API write that could newly deny a service account needs a confirmation (`sa_impact`). Deciding that by comparing the
fields of a request misses combinations (an exception that is dropped, a lift that is reset, a protection that ends), so
the decision is made on outcomes: the write runs on an in-memory copy, and the caller is asked when some service account
could be denied more than before: another service, another project, or a project cap that stops accounts at a smaller
amount, for more services, or with fewer exceptions.

"Could be denied" ignores the current usage: a limit counts from the moment it is saved, not when it is reached.
"""

from __future__ import annotations

import functools

from .. import config, identity
from ..gcp import GcpError
from . import limits

# Stands for every service account that has no record of its own, including accounts that do not exist yet.
ANY_ACCOUNT = "any-other-account@any-project.iam.gserviceaccount.com"


class Exposure:
    """What the documents of one context allow the engine to deny to service accounts."""

    def __init__(self, ctx):
        from . import caps, spend_caps, user_model_rules
        self.policy = caps.effective_policy(ctx)
        self.off = (self.policy.get("enforcement_backend") or "iam_deny") != "iam_deny"
        self.projects = list(ctx.all_projects or ())
        self.state = caps._load_user_caps_state(ctx, policy=self.policy)  # pylint: disable=protected-access
        self.model_rules = (user_model_rules.load_rules(ctx).get("rules") or {}
                            if user_model_rules.blocking_enabled(ctx) else {})
        from ..store import dict_field
        doc, _ = ctx.store.load(spend_caps.PROJECT_CAPS_DOC)
        period = spend_caps.current_period(ctx, self.policy)[0]
        self.project_caps = {} if spend_caps.billing_budget_mode(ctx.config) else {
            pid: cap for pid, cap in ((p, spend_caps.decode_cap(c))
                                      for p, c in dict_field(doc, "projects", doc_name=spend_caps.PROJECT_CAPS_DOC).items())
            if isinstance(cap, dict) and (cap.get("action") or "hard_cap") == "hard_cap"
            and cap.get("lifted_period") != period and not spend_caps.exempts_service_accounts(cap)}
        self._holds: dict[str, dict] = {}
        self._blocking_limits: dict[str, dict[tuple, tuple[float, frozenset]]] = {}

    def accounts(self) -> set[str]:
        """Service accounts with a record of their own, directly or through a group, and the registered protected ones
        (protection is what keeps them apart from every other account)."""
        from . import protection
        named = set(self.state.get("rules") or {}) | set(self.state.get("blocks") or {}) | set(self.model_rules)
        named |= set(self.state.get("_membership") or {}) | set(protection.of_state(self.state).registered)
        return {em for em in named if identity.is_service_account(em)}

    def holds(self, email: str) -> dict:
        """{"*" | project: services} this account could be denied by rules, groups, blocks, pools and model rules."""
        if self.off:
            return {}
        if email not in self._holds:
            self._holds[email], self._blocking_limits[email] = self._compute(email)
        return self._holds[email]

    def blocking_limits(self, email: str) -> dict[tuple, tuple[float, frozenset]]:
        """{(scope, service, dimension): (min_blocking_limit, denied_services)} for blocking checks of `email`."""
        if self.off:
            return {}
        if email not in self._holds:
            self._holds[email], self._blocking_limits[email] = self._compute(email)
        return self._blocking_limits[email]

    def _compute(self, email: str) -> tuple[dict, dict[tuple, tuple[float, frozenset]]]:
        from . import caps, groups, protection, user_model_rules
        if protection.of_state(self.state).reason(email):
            return {}, {}
        policy, state, out = self.policy, self.state, {}
        blims: dict[tuple, tuple[float, frozenset]] = {}
        mode = policy.get("enforcement_mode") or "manual"
        default = policy.get("default_block_services") or config.VALID_SERVICES
        metered = policy.get("metered_surfaces") or config.VALID_SERVICES
        rule, block = (state.get("rules") or {}).get(email), (state.get("blocks") or {}).get(email)
        now = caps.utcnow()
        rule = None if caps._rule_expired(rule, now) else rule  # pylint: disable=protected-access
        block = None if caps._rule_expired(block, now) else block  # pylint: disable=protected-access

        def add(checks, ceiling=None):
            for c in checks:
                denied_map = c.denies(ceiling)
                for scope, services in denied_map.items():
                    limits.add_hold(out, scope, services)
                    for svc in services:
                        key = (scope, c.service, c.dimension, c.metered, svc)
                        cur = blims.get(key)
                        if cur is None or float(c.limit) < cur[0]:
                            blims[key] = (float(c.limit), frozenset([svc]))

        if (rule or {}).get("type") not in ("allow", "block"):
            eff = caps.resolve_effective_limits(email, state, policy)
            add(limits.build_checks(eff, self.projects, eff.get("project_defaults") or {}, mode=mode, metered=metered,
                                    default_services=default), {} if eff["pending"] else None)
        urule_own = (state.get("_user_rules") or {}).get(email)
        pool_exempt = bool(isinstance(urule_own, dict) and urule_own.get("type") == "allow")
        if not pool_exempt:
            for gid, pool in (state.get("_group_pools") or {}).items():
                if email in ((state.get("_group_members") or {}).get(gid) or ()):
                    chain = limits.merge_chain([("pool:" + gid, pool)], defaults={}, default_action=None,
                                               default_scope="total", project_defaults={})
                    checks = limits.build_checks(chain, self.projects, {}, mode=mode, metered=metered,
                                                 default_services=default)
                    add(groups.pool_checks_for({"checks": checks, "rule": pool}, email, mode))
        for scope, services in caps._explicit_holds(rule, block, default).items():  # pylint: disable=protected-access
            limits.add_hold(out, scope, services)
        model = self.model_rules.get(email)
        if isinstance(model, dict) and user_model_rules.can_block(model):
            limits.add_hold(out, limits.ALL, model.get("block_services") or default)
        return limits.normalize(out), blims


def _grown_accounts(before: Exposure, after: Exposure) -> dict[str, set]:
    """{account: services} that could be denied somewhere they could not be denied before, or at a stricter limit."""
    out: dict[str, set] = {}
    for email in after.accounts() | before.accounts() | {ANY_ACCOUNT}:
        old, new = before.holds(email), after.holds(email)
        everywhere = frozenset(old.get(limits.ALL) or ())
        for scope, services in new.items():
            more = frozenset(services) - everywhere - (frozenset(old.get(scope) or ()) if scope != limits.ALL else frozenset())
            if more:
                out.setdefault(email, set()).update(more)
        old_lims, new_lims = before.blocking_limits(email), after.blocking_limits(email)
        for (scope, _c_svc, dim, new_metered, svc), (new_val, svcs) in new_lims.items():
            # A new blocking limit is already dominated (no stricter) if some existing blocking limit on the same
            # dimension and denied service has:
            #   - the same scope or global "*" scope (project spend <= total spend),
            #   - a superset (or equal) of metered services (narrowing metered_services is strictly looser), and
            #   - a limit <= new_val.
            covered = False
            for (o_scope, _o_svc, o_dim, o_metered, o_denied), (old_val, _) in old_lims.items():
                if (o_dim == dim and o_denied == svc
                        and (o_scope == scope or o_scope == limits.ALL)
                        and frozenset(new_metered) <= frozenset(o_metered)
                        and old_val <= new_val + 1e-9):
                    covered = True
                    break
            if not covered:
                out.setdefault(email, set()).update(svcs)
    return out


def _grown_projects(before: Exposure, after: Exposure) -> dict[str, dict]:
    """{project: {"named": accounts that lose their exception, "all": the cap itself got stricter}}."""
    from . import spend_caps
    out: dict[str, dict] = {}
    if after.off:
        return out

    def exceptions(cap: dict) -> set:
        keys = {identity.cleanup_key(x) for x in cap.get("exceptions") or ()}
        return {k for k in keys if k and identity.is_service_account(k)}

    for pid, cap in after.project_caps.items():
        old = None if before.off else before.project_caps.get(pid)
        if old is None:
            out[pid] = {"named": set(), "all": True}
            continue
        amount, currency = spend_caps._cap_amount_currency(cap)  # pylint: disable=protected-access
        old_amount, old_currency = spend_caps._cap_amount_currency(old)  # pylint: disable=protected-access
        services = set(cap.get("services") or config.VALID_SERVICES) - set(old.get("services") or config.VALID_SERVICES)
        stricter = bool(services) or currency != old_currency or old_amount is None or (
            amount is not None and amount < old_amount)
        named = exceptions(old) - exceptions(cap)
        if stricter or named:
            out[pid] = {"named": named, "all": stricter}
    return out


def _check(ctx, apply, *, project_caps_only: bool = False) -> None:
    from . import caps, policy_preview
    sim = policy_preview.simulate(ctx, body=dict(ctx.body or {}), path_params=dict(ctx.path_params or {}))
    if not project_caps_only:
        caps.freeze_service_account_rules(sim)      # as the real write below does
    before = Exposure(sim)
    apply(sim)
    if not sim.confirmation:    # otherwise the write asks by itself, in its own words
        ask(ctx, before, Exposure(sim), project_caps_only=project_caps_only)


def ask(ctx, before: Exposure, after: Exposure, *, project_caps_only: bool = False) -> None:
    """Requires the confirmation (or records it, in a preview) when `after` lets more be denied than `before`."""
    from . import sa_impact
    if not project_caps_only:
        accounts = _grown_accounts(before, after)
        future = ANY_ACCOUNT in accounts
        named = {em for em in accounts if em != ANY_ACCOUNT}
        if named or future:
            services = sorted(set().union(*accounts.values()))
            emails = named | (set(sa_impact.active_service_accounts(ctx)) if future else set())
            sa_impact.require(ctx, emails, future=future,
                              what="This change lets the limits block service accounts on %s" % ", ".join(services))
    projects = _grown_projects(before, after)
    for pid, grown in sorted(projects.items()):
        if not identity.service_account_subjects():
            # Project hard caps deny principalSet://goog/public:all, stopping EVERY customer service account in the
            # project even when SERVICE_ACCOUNT_SUBJECTS=false (where active SAs are not enumerated). Always require
            # explicit HTTP 409 confirmation before arming or tightening an SA-stopping hard cap.
            if grown["all"] or grown["named"]:
                sa_impact.require(
                    ctx, grown["named"], project=pid, future=True,
                    what="A hard cap on project '%s' stops its service accounts too (service_accounts=block)" % pid,
                )
            continue
        active = set(sa_impact.active_service_accounts(ctx, project=pid)) if grown["all"] else set()
        if grown["named"] or active or (grown["all"] and not sa_impact.telemetry_readable(ctx)):
            sa_impact.require(ctx, grown["named"] | active, project=pid, future=grown["all"],
                              what="A hard cap on project '%s' stops its service accounts too (service_accounts=block)" % pid)


def asks_first(apply=None, *, freeze: bool = True, always_check_project_caps: bool = False):
    """Decorator for a write handler: 409 `service_account_confirmation_required` when a service account could be
    denied more than before and the request does not confirm it. `apply(sim)` replaces the handler for the trial run on
    the in-memory copy, for handlers that also start an enforcement run. `freeze=False` lets handlers that validate an
    optimistic lock (e.g. `update_policy`) call `freeze_service_account_rules` only after the lock passes.
    `always_check_project_caps=True` runs the `_grown_projects()` 409 confirmation guard even when
    `SERVICE_ACCOUNT_SUBJECTS=false`, because `public:all` project hard caps still stop service accounts."""
    def wrap(handler):
        @functools.wraps(handler)
        def checked(ctx, *args, **kwargs):
            from . import caps, policy_preview, sa_impact
            if getattr(ctx, "simulation", False):
                return handler(ctx, *args, **kwargs)
            if not identity.service_account_subjects():
                if always_check_project_caps and not sa_impact.confirmed(ctx):
                    try:
                        _check(ctx, apply or handler, project_caps_only=True)
                    except GcpError:
                        sa_impact.require(
                            ctx, [], future=True,
                            what="The effect of this project hard cap on service accounts could not be determined",
                        )
                return handler(ctx, *args, **kwargs)
            is_confirmed = sa_impact.confirmed(ctx)
            if not is_confirmed:
                try:
                    _check(ctx, apply or handler)
                except GcpError:
                    # The trial run reads less than the real one; what cannot be read there is asked, not assumed.
                    sa_impact.require(ctx, sa_impact.active_service_accounts(ctx), future=True,
                                      what="The effect of this change on service accounts could not be determined")
            if freeze:
                # Avoid persisting legacy SA rule freezes before an invalid confirmed request fails validation.
                if is_confirmed and caps.has_pending_sa_freeze(ctx):
                    sim = policy_preview.simulate(ctx, body=dict(ctx.body or {}),
                                                  path_params=dict(ctx.path_params or {}))
                    (apply or handler)(sim)
                # Rules from an older version are judged by what decided before this write, not after it.
                caps.freeze_service_account_rules(ctx)
            return handler(ctx, *args, **kwargs)
        return checked
    return wrap
