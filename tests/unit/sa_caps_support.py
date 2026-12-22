"""Shared harness for the 1.9.0 service account tests: a real App on the in-memory store and the IAM Deny fake, with an
independent record of who may be denied what (it reads the stored documents itself, not the code under test)."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import json
from unittest import mock

from tests.unit.support import FakeGcp, build_test_app, make_audit_entry, make_test_config, make_vertex_entry
from tests.unit.support import make_inference_entry
from usage_caps_api import auth, config, identity
from usage_caps_api.gcp import GcpError
from usage_caps_api.httpkit import ApiError
from usage_caps_api.services import base as svc_base, caps, enforcers, groups, protection, usage_events

HUB = "test-ai-project"
TEAM = "team-b-project"
PROJECTS = (HUB, TEAM)
ORG = "123456789012"
AGY, PLATFORM, GE = "antigravity", "gemini_platform", "gemini_enterprise"
RUNTIME = "caps-api@test-ai-project.iam.gserviceaccount.com"
ENFORCER = "caps-enforcer@test-ai-project.iam.gserviceaccount.com"
CONSOLE = "console-sa@test-ai-project.iam.gserviceaccount.com"
APP = "app-backend@test-ai-project.iam.gserviceaccount.com"
BATCH = "nightly-batch@team-b-project.iam.gserviceaccount.com"
COMPUTE = "123456789012-compute@developer.gserviceaccount.com"
AGENT = "service-123456789012@gcp-sa-aiplatform-re.iam.gserviceaccount.com"
LOOKALIKE = "service-123456789012@gcp-sa-made-up-by-customer.iam.gserviceaccount.com"
ALICE, BOB = "alice@company.com", "bob@company.com"
WORKFORCE = "principal://iam.googleapis.com/locations/global/workforcepools/corp/subject/worker-1"
CONFIRM = {"confirm_service_account_impact": True}


def uri(email: str) -> str:
    return identity.principal_uri(email)


class DenyGcp(FakeGcp):
    """FakeGcp that calls `on_write()` after every IAM Deny write and can fail calls on demand."""

    def __init__(self):
        super().__init__()
        self.on_write = None
        self.fail = None            # fn(method, url) -> GcpError | None
        self.writes = 0

    def request(self, method, url, **kwargs):
        iam = "iam.googleapis.com/v2/policies/" in url and "/denypolicies" in url
        if self.fail is not None and iam:
            err = self.fail(method, url)
            if err is not None:
                raise err
        out = super().request(method, url, **kwargs)
        if iam and method != "GET":
            self.writes += 1
            if self.on_write is not None:
                self.on_write()
        return out


class Env:
    def __init__(self, *, mode="auto", attachment="projects", subjects=True, sharded=False, policy=None, caps_cfg=None,
                 services=None):
        usage_events.reset()
        # Retries wait for real; the tests check what is written, not how long the pauses are.
        self._pauses = [mock.patch("time.sleep", lambda _seconds: None),
                        mock.patch.dict(enforcers.DenyPolicyClient.__init__.__kwdefaults__, sleep=lambda _seconds: None)]
        for pause in self._pauses:
            pause.start()
        cfg = make_test_config(
            workspace={"project_id": HUB, "projects": [TEAM]},
            hub={"service_account_subjects": subjects, "runtime_service_account": RUNTIME,
                 "enforcer_service_account": ENFORCER, "org_id": ORG if attachment == "org" else ""},
            caps=dict({"enforcement_mode": mode, "deny_attachment": "auto" if attachment == "org" else "projects",
                       "change_budget_min": 1000, "surge_guard_min": 1000,
                       "default_block_services": services or [AGY, PLATFORM],
                       "metered_surfaces": services or [AGY, PLATFORM]}, **(caps_cfg or {})),
            models={"violation_action": "block_service"},
            server={"cache_ttl_seconds": 0})
        self.gcp = DenyGcp()
        self.app, _ = build_test_app(cfg=cfg, gcp=self.gcp)
        self.store = self.app.store
        self.seq = 0
        if sharded:
            self.store.mutate("deny_layout", lambda d: d.update(active=True))
        if policy:
            self.store.mutate("policy", lambda d: d.update(policy=dict(policy)))

    def close(self):
        for pause in self._pauses:
            pause.stop()
        identity.configure()
        usage_events.reset()

    # -- calls -------------------------------------------------------------
    def ctx(self, body=None, params=None, scopes=None, **path):
        caller = auth.Caller("admin", "Admin", "bootstrap", frozenset(scopes or auth.ALL_SCOPES), "boot")
        self.last = svc_base.Ctx(self.app, self.app.config, caller, params=params, path_params=path, body=body)
        return self.last

    def put_cap(self, email, **body):
        return caps.put_user_cap(self.ctx(body, email=email))

    def put_policy(self, **body):
        return caps.update_policy(self.ctx(body))

    def group(self, gid, members, **rule):
        groups.create_group(self.ctx({"id": gid, "members": list(members)}))
        return groups.put_group_cap(self.ctx(dict(rule), group_id=gid)) if rule else None

    def protect(self, email, note="test"):
        return protection.put_protected(self.ctx({"note": note}, email=email))

    def unprotect(self, email, **body):
        return protection.delete_protected(self.ctx(body or None, email=email))

    def enforce(self, **kwargs):
        return caps.enforce_cycle(self.ctx(), **kwargs)

    def rows(self) -> dict:
        payload, _ = caps.compute_caps_status(self.ctx(), fresh=True)
        return {r["email"]: caps._public_user_cap(r) for r in payload["users"]}  # pylint: disable=protected-access

    # -- usage -------------------------------------------------------------
    def use(self, email, *, requests=1, project=HUB, service=PLATFORM, prompt=100_000, cand=20_000, model="gemini-test-pro",
            ts=None):
        """0.325 USD per request with the default token counts."""
        for _ in range(requests):
            self.seq += 1
            if service == AGY:
                self.gcp.log_entries.append(make_inference_entry(email, project=project, prompt=prompt, cand=cand,
                                                                 model=model, insert_id="a%d" % self.seq, ts=ts))
            elif identity.is_service_account(email):
                self.gcp.log_entries.append(make_vertex_entry(principal=email, project=project, prompt=prompt, cand=cand,
                                                              model=model, insert_id="v%d" % self.seq, ts=ts))
            else:
                self.gcp.log_entries.append(make_vertex_entry(user=email, project=project, prompt=prompt, cand=cand,
                                                              model=model, insert_id="v%d" % self.seq, ts=ts))

    def event(self, entry: dict):
        """Delivers one log entry over the real-time path (it is in Cloud Logging as well)."""
        self.gcp.log_entries.append(entry)
        data = base64.b64encode(json.dumps(entry, default=str).encode("utf-8")).decode("ascii")
        caller = auth.Caller("push", "push", "oidc", frozenset([auth.INTERNAL_SCOPE, "admin"]), "push")
        return usage_events.handle_usage_event(svc_base.Ctx(self.app, self.app.config, caller,
                                                            body={"message": {"data": data}}))

    def audit(self, email, **kwargs):
        self.gcp.log_entries.append(make_audit_entry(email, **kwargs))

    # -- what IAM denies ---------------------------------------------------
    def denied(self) -> dict[str, dict[str, set]]:
        """{email: {project: services}} effective in every managed project, from the raw stored policies."""
        out: dict[str, dict[str, set]] = {}
        for url, pol in self.gcp.deny_policies.items():
            ap, _, pid = url.partition("/v2/policies/")[2].partition("/denypolicies/")
            if pid == enforcers.PROJECT_CAP_POLICY_ID:
                continue
            for rule in pol.get("rules") or []:
                deny = rule["denyRule"]
                scope = [ap.rsplit("%2F", 1)[1]] if "projects%2F" in ap else list(PROJECTS)
                expr = (deny.get("denialCondition") or {}).get("expression") or ""
                if expr:
                    scope = [p for p in PROJECTS if p in expr]
                services = {enforcers.PERMISSION_TO_SERVICE[p] for p in deny["deniedPermissions"]}
                for principal in deny["deniedPrincipals"]:
                    key = identity.cleanup_key(identity.deleted_principal(principal) or principal)
                    for project in scope:
                        out.setdefault(key, {}).setdefault(project, set()).update(services)
        return out

    def denied_people(self) -> set[str]:
        return set(self.denied())

    def denied_pairs(self) -> set[tuple]:
        return {(email, p, s) for email, projects in self.denied().items() for p, svcs in projects.items() for s in svcs}


def protected_now(env: Env) -> set[str]:
    doc, _ = env.store.load(protection.PROTECTED_DOC)
    return {RUNTIME, ENFORCER, AGENT} | set((doc.get("accounts") or {}))


def _entry_blocks(entry: dict, inherited, mode: str) -> bool:
    has_amount = any(float(entry.get(k) or 0) > 0 for k in ("cost_cap", "token_cap", "request_cap"))
    action = entry.get("on_limit") or inherited
    return has_amount and (action == "block" or (action is None and mode == "auto"))


def _rule_may_deny(rule: dict, mode: str, default) -> set:
    if rule.get("type") == "block":
        return set(rule.get("services") or default)
    if (rule.get("effective_type") or rule.get("type")) != "limit":
        return set()
    base, out = rule.get("on_limit"), set()
    plain = set(rule.get("services") or rule.get("metered_services") or default)
    if _entry_blocks(rule, None, mode):
        out |= plain
    out |= {s for s, e in (rule.get("service_caps") or {}).items() if _entry_blocks(e, base, mode)}
    for p in (rule.get("project_caps") or {}).values():
        if _entry_blocks(p, base, mode):
            out |= plain
        out |= {s for s, e in (p.get("service_caps") or {}).items()
                if _entry_blocks(e, p.get("on_limit") or base, mode)}
    return out


def _model_rule_denials(env: Env, email: str, default) -> set:
    model = (env.store.load("user_model_rules")[0].get("rules") or {}).get(email)
    if model and model.get("on_violation") == "block_service" and model.get("mode") != "unrestricted":
        return set(model.get("block_services") or default)
    return set()


def allowed_denials(env: Env, email: str) -> set:
    """Invariant P7: services this service account may be denied on, from the stored documents only."""
    policy_doc, _ = env.store.load("policy")
    policy = dict(env.app.config["caps"], **(policy_doc.get("policy") or {}))
    mode, default = policy["enforcement_mode"], policy["default_block_services"]
    doc, _ = env.store.load("user_caps")
    out: set = set()
    if email in protected_now(env):
        return out
    block = (doc.get("blocks") or {}).get(email)
    if block:
        out |= set(block.get("services") or default)
    rule = (doc.get("rules") or {}).get(email)
    if rule:
        out |= _rule_may_deny(rule, mode, default)
    if rule and rule.get("type") == "allow" and not rule.get("effective_type"):
        return out | _model_rule_denials(env, email, default)      # an `allow` rule keeps group and default limits away
    gdoc, _ = env.store.load("groups")
    for gid, group in (gdoc.get("groups") or {}).items():
        members = set(group.get("members") or []) | set(group.get("service_account_members") or [])
        if email not in members or email in (group.get("excluded") or []):
            continue
        for rec in ((doc.get("group_rules") or {}).get(gid), (doc.get("group_blocks") or {}).get(gid)):
            if rec and rec.get("service_account_action") == "block":
                confirmed = set(((rec.get("confirmed_service_accounts") or {}).get(email) or {}).get("services") or ())
                is_block = rec is (doc.get("group_blocks") or {}).get(gid)
                out |= confirmed if is_block else confirmed & _rule_may_deny(rec, mode, default)
    amounts = [policy] + [v for v in (policy.get("project_defaults") or {}).values() if isinstance(v, dict)]
    if policy.get("service_account_caps") == "inherit" and mode == "auto" and \
            any(float(a.get(k) or 0) > 0 for a in amounts for k in ("cost_cap", "token_cap", "request_cap")):
        out |= set(default)
        # The block list of the account's own rule (never that of a group it was not confirmed for) applies to defaults.
        out |= set((rule or {}).get("services") or ())
    return out | _model_rule_denials(env, email, default)


def watch(env: Env, found: list | None = None) -> list:
    """Checks every IAM write as it happens: nothing it ADDS may be a denial of a protected account (P1) or of a
    service account no record allows (P7/P8). Returns the list violations go to: an exception raised inside a write
    would be handled as a failed write. The caller asserts that the list stays empty."""
    found = env.violations = [] if found is None else found
    last = {"denied": env.denied()}

    def on_write():
        now_ = env.denied()
        for email, projects in now_.items():
            if not email or not identity.is_service_account(email):
                continue
            before = last["denied"].get(email) or {}
            added = {s for p, services in projects.items() for s in services - (before.get(p) or set())}
            if added and email in protected_now(env):
                found.append("P1: protected %s newly denied %s" % (email, sorted(added)))
            elif added - allowed_denials(env, email):
                found.append("P7: %s newly denied %s, no record allows it" % (email, sorted(added)))
        last["denied"] = now_

    env.gcp.on_write = on_write
    return found


def check_invariants(env: Env, note="") -> None:
    """P1 and P7/P8 on the policies as they are stored in IAM right now."""
    denied = env.denied()
    for email in protected_now(env):
        if email in denied:
            raise AssertionError("P1: protected %s is denied %s %s" % (email, denied[email], note))
    for email, projects in denied.items():
        if email and identity.is_service_account(email):
            services = set().union(*projects.values())
            extra = services - allowed_denials(env, email)
            if extra:
                raise AssertionError("P7: %s is denied %s without a record that allows it %s" % (email, extra, note))


def http_error(fn, *args, **kwargs) -> ApiError:
    try:
        fn(*args, **kwargs)
    except ApiError as err:
        return err
    raise AssertionError("expected an ApiError")


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def snapshot(env: Env) -> dict:
    return copy.deepcopy(env.gcp.deny_policies)


__all__ = [n for n in dir() if not n.startswith("__")]
_UNUSED = (GcpError, config)
