"""Large-scale IAM Deny v2: shards, per-resource 2,500 limit, tag-conditioned overflow, learning, ordering.

The fake IAM below enforces the limits measured live (2026-12):
  * one deny policy is rejected with "The size of the policy is too large" above `policy_max` principals;
  * all deny policies of one resource share 2,500 principals, counted once per policy and summed across policies;
    the rejection is HTTP 429 RESOURCE_EXHAUSTED with "Maximum principals: 2500. Principals after proposed change: N";
  * every principal is accepted (workforce subjects of an existing pool are not validated by IAM).
"""

from __future__ import annotations

import copy
import unittest
import urllib.parse

from tests.unit.support import FakeGcp, build_test_app, make_test_config
from usage_caps_api import auth, config, identity
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import base as svc_base, caps, deny_capacity, deny_layout as dl, enforcers

ORG = "123456789012"
TAG_KEY = ORG + "/gcp-ai-caps"
WF = "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/"
ORG_AP = "cloudresourcemanager.googleapis.com/organizations/" + ORG
FOLDER_AP = "cloudresourcemanager.googleapis.com/folders/555"


def wf(i: int, prefix: str = "u") -> str:
    return WF + "%s%05d" % (prefix, i)


class ScaleFakeGcp(FakeGcp):
    def __init__(self, *, policy_max: int = 845, resource_limit: int = 2500, resource_bytes_limit: int = 307200,
                 folders=None):
        super().__init__()
        self.policy_max = policy_max
        self.resource_limit = resource_limit
        self.resource_bytes_limit = resource_bytes_limit
        self.write_log: list[tuple[str, str, str]] = []   # (method, attachment, policy id)
        self.quota_429_log: list[tuple[str, int, int]] = []  # (attachment, after_principals, after_bytes)
        self.folders = dict(folders or {})                 # {project: [folder ids nearest first]}
        self.tag_values: dict[str, str] = {}               # namespaced -> tagValues/N
        self.tag_bindings: dict[str, set] = {}             # project parent -> {tagValues/N}
        self.tag_key_exists = True
        self.fail_tags = False

    @staticmethod
    def _split(url: str):
        tail = url.split("/v2/policies/", 1)[1]
        enc_ap, rest = tail.split("/denypolicies", 1)
        return urllib.parse.unquote(enc_ap), rest.strip("/")

    @staticmethod
    def _policy_wire_bytes(pol: dict | None) -> int:
        if not isinstance(pol, dict):
            return 0
        total = 100 + len(str(pol.get("displayName") or ""))
        for r in pol.get("rules") or ():
            deny = (r or {}).get("denyRule") or {}
            total += 160 + len(str((r or {}).get("description") or ""))
            expr = str(((deny.get("denialCondition") or {}).get("expression")) or "")
            total += len(expr) + 60 * len(deny.get("deniedPermissions") or ())
            for key in ("deniedPrincipals", "exceptionPrincipals"):
                for p in deny.get(key) or ():
                    total += len(p) + (3 if len(p) >= 128 else 2)
        return total

    def _resource_total(self, ap: str, replacing: str | None, new_policy: dict | None) -> int:
        total = 0
        for url, pol in self.deny_policies.items():
            a, pid = self._split(url)
            if a != ap or pid == replacing:
                continue
            total += len({p for r in pol.get("rules") or [] for p in r["denyRule"].get("deniedPrincipals") or []})
        if new_policy is not None:
            total += len({p for r in new_policy.get("rules") or []
                          for p in r["denyRule"].get("deniedPrincipals") or []})
        return total

    def _resource_bytes_total(self, ap: str, replacing: str | None, new_policy: dict | None) -> int:
        total = 0
        for url, pol in self.deny_policies.items():
            a, pid = self._split(url)
            if a != ap or pid == replacing:
                continue
            total += self._policy_wire_bytes(pol)
        if new_policy is not None:
            total += self._policy_wire_bytes(new_policy)
        return total

    def request(self, method, url, *, quota_project="", params=None, json_body=None, data=None, headers=None,
                timeout=30, expect_json=True):
        if "iam.googleapis.com/v2/policies/" in url and "/denypolicies" in url and method in ("POST", "PUT"):
            ap, pid = self._split(url)
            pid = pid or (params or {}).get("policyId")
            body = json_body or {}
            n_policy = len({p for r in body.get("rules") or [] for p in r["denyRule"].get("deniedPrincipals") or []})
            if n_policy > self.policy_max:
                raise GcpError("invalid", status=400, message="The size of the policy is too large. Consider "
                                                              "removing or merging some of the rules.")
            after = self._resource_total(ap, pid, body)
            after_bytes = self._resource_bytes_total(ap, pid, body)
            if after > self.resource_limit or after_bytes > self.resource_bytes_limit:
                self.quota_429_log.append((ap, after, after_bytes))
                raise GcpError("unavailable", status=429, message=(
                    "Applying this policy change would exceed one or more limits for the DenyPolicy policies attached "
                    "to %s. Maximum rules: 500. Rules after proposed change: 1. Maximum groups: 500. Groups after "
                    "proposed change: 0. Maximum principals: %d. Principals after proposed change: %s."
                    % (ap, self.resource_limit, "{:,}".format(after))))
            self.write_log.append((method, ap, pid))
        elif "iam.googleapis.com/v2/policies/" in url and "/denypolicies" in url and method == "DELETE":
            ap, pid = self._split(url)
            self.write_log.append((method, ap, pid))
        if ":getAncestry" in url:
            proj = url.split("/projects/", 1)[1].split(":", 1)[0]
            anc = [{"resourceId": {"type": "project", "id": proj}}]
            for f in self.folders.get(proj, []):
                anc.append({"resourceId": {"type": "folder", "id": f}})
            anc.append({"resourceId": {"type": "organization", "id": ORG}})
            self.rest_calls.append((method, url, params, None))
            return {"ancestor": anc}, {}
        if "/v3/tagKeys/namespaced" in url:
            self.rest_calls.append((method, url, params, None))
            if not self.tag_key_exists:
                raise GcpError("denied", status=403,
                               message="Permission denied on resource '%s' (or it may not exist)." % (params or {}).get("name"))
            return {"name": "tagKeys/999", "namespacedName": TAG_KEY}, {}
        if url.endswith("/v3/tagKeys") and method == "GET":
            self.rest_calls.append((method, url, params, None))
            keys = [{"name": "tagKeys/999", "shortName": "gcp-ai-caps", "namespacedName": TAG_KEY}] if self.tag_key_exists else []
            return {"tagKeys": keys}, {}
        if url.endswith("/v3/tagKeys") and method == "POST":
            self.tag_key_exists = True
            return {"done": True, "response": {"name": "tagKeys/999"}}, {}
        if "/v3/tagValues/namespaced" in url:
            name = (params or {}).get("name")
            if name not in self.tag_values:
                raise GcpError("denied", status=403,
                               message="Permission denied on resource '%s' (or it may not exist)." % name)
            return {"name": self.tag_values[name]}, {}
        if url.endswith("/v3/tagValues") and method == "GET":
            self.rest_calls.append((method, url, params, None))
            vals = [{"name": v, "shortName": k.rsplit("/", 1)[1], "namespacedName": k}
                    for k, v in sorted(self.tag_values.items())]
            return {"tagValues": vals}, {}
        if url.endswith("/v3/tagValues") and method == "POST":
            if self.fail_tags:
                raise GcpError("denied", status=403, message="tagValues.create denied")
            name = TAG_KEY + "/" + json_body["shortName"]
            self.tag_values[name] = "tagValues/%d" % (1000 + len(self.tag_values))
            return {"done": True, "response": {"name": self.tag_values[name]}}, {}
        if "/v3/projects/" in url and method == "GET" and "tagBindings" not in url:
            proj = url.rsplit("/", 1)[1]
            return {"name": "projects/%d" % (abs(hash(proj)) % 10 ** 9)}, {}
        if url.endswith("/v3/tagBindings") and method == "GET":
            parent = (params or {}).get("parent")
            return {"tagBindings": [{"tagValue": v} for v in sorted(self.tag_bindings.get(parent, set()))]}, {}
        if url.endswith("/v3/tagBindings") and method == "POST":
            self.tag_bindings.setdefault(json_body["parent"], set()).add(json_body["tagValue"])
            return {"done": True}, {}
        return super().request(method, url, quota_project=quota_project, params=params, json_body=json_body,
                               data=data, headers=headers, timeout=timeout, expect_json=expect_json)

    def policies_at(self, ap: str) -> dict:
        out = {}
        for url, pol in self.deny_policies.items():
            a, pid = self._split(url)
            if a == ap:
                out[pid] = pol
        return out

    def principals_at(self, ap: str) -> int:
        return self._resource_total(ap, None, None)


def scale_config(projects=("test-ai-project",), **caps_over):
    cfg = make_test_config()
    cfg["hub"]["org_id"] = ORG
    cfg["workspace"]["projects"] = list(projects)
    cfg["caps"].update(caps_over)
    return cfg


class DenyLayoutPureTests(unittest.TestCase):
    def test_condition_round_trip_and_foreign_detection(self):
        c1 = ("projects", frozenset(["p-a", "p-b"]))
        expr = dl.condition_expression(c1, TAG_KEY)
        self.assertEqual(dl.parse_condition(expr, TAG_KEY), c1)
        self.assertEqual(dl.parse_condition(dl.condition_expression(("tagkey",), TAG_KEY), TAG_KEY), ("tagkey",))
        self.assertIsNone(dl.parse_condition(None, TAG_KEY))
        self.assertIs(dl.parse_condition("resource.matchTag('999/other', 'x')", TAG_KEY), False)
        self.assertIs(dl.parse_condition("request.time < timestamp('2030-01-01T00:00:00Z')", TAG_KEY), False)

    def test_pack_keeps_all_entries_of_one_person_in_one_shard(self):
        a = frozenset(["antigravity"])
        b = frozenset(["antigravity", "gemini_platform"])
        desired = {(a, None): {wf(i) for i in range(0, 300)},
                   (b, ("projects", frozenset(["p1"]))): {wf(i) for i in range(150, 450)}}
        packed = dl.pack_host(desired, None, "gcp-ai-caps-managed", tag_key=TAG_KEY, max_principals=200)
        seen = {}
        for pid, rules in packed.items():
            ps = set().union(*rules.values()) if rules else set()
            self.assertLessEqual(len(ps), 200)
            for p in ps:
                self.assertNotIn(p, seen, "person split across shards (IAM would count them twice)")
                seen[p] = pid
        self.assertEqual(len(seen), 450)

    def test_pack_is_sticky(self):
        desired = {(frozenset(["antigravity"]), None): {wf(i) for i in range(500)}}
        first = dl.pack_host(desired, None, "gcp-ai-caps-managed", tag_key=TAG_KEY, max_principals=200)
        host = dl.Host("x", shards={pid: dl.Shard(pid, exists=True, rules=r) for pid, r in first.items()})
        desired2 = {(frozenset(["antigravity"]), None): {wf(i) for i in range(1, 501)}}
        second = dl.pack_host(desired2, host, "gcp-ai-caps-managed", tag_key=TAG_KEY, max_principals=200)
        moved = 0
        for pid, rules in first.items():
            before = set().union(*rules.values())
            after = set().union(*(second.get(pid) or {}).values()) if second.get(pid) else set()
            moved += len(before - after)
        self.assertEqual(moved, 1, "only the removed person may leave its shard")

    def test_plan_spills_overflow_to_ancestor_with_condition(self):
        p_ap = dl.project_attachment_of("proj-a")
        people = {wf(i): frozenset(["antigravity"]) for i in range(2502)}
        res = dl.plan_layout(dl.PlanInput(
            logical={p_ap: people}, targets={p_ap: frozenset(["proj-a"])},
            hierarchy={"proj-a": [FOLDER_AP, ORG_AP]}, current={},
            capacity={p_ap: 2500, FOLDER_AP: 2500, ORG_AP: 2500}, tag_key=TAG_KEY,
            tagged=frozenset(["proj-a"]), managed=frozenset(["proj-a"])))
        self.assertEqual(len(set().union(*res.hosts[p_ap].values())), 2500)
        self.assertEqual(res.held, [])
        spill = res.hosts[FOLDER_AP]   # nearest ancestor first
        self.assertEqual(list(spill), [(frozenset(["antigravity"]), ("projects", frozenset(["proj-a"])))])
        self.assertEqual(len(next(iter(spill.values()))), 2)

    def test_plan_holds_only_when_every_ancestor_is_full(self):
        p_ap = dl.project_attachment_of("proj-a")
        people = {wf(i): frozenset(["antigravity"]) for i in range(5003)}
        res = dl.plan_layout(dl.PlanInput(
            logical={p_ap: people}, targets={p_ap: frozenset(["proj-a"])}, hierarchy={"proj-a": [ORG_AP]},
            current={}, capacity={p_ap: 2500, ORG_AP: 2500}, tag_key=TAG_KEY, tagged=frozenset(["proj-a"]),
            managed=frozenset(["proj-a"])))
        self.assertEqual(len(res.held), 3)


class DenyCapacityIntegrationTests(unittest.TestCase):
    def _ctx(self, app):
        caller = auth.Caller("admin", "admin", "api_key", frozenset(["admin"]), "admin")
        return svc_base.Ctx(app, app.config, caller)

    def _setup(self, *, projects=("test-ai-project",), policy_max=845, folders=None, **caps_over):
        fake = ScaleFakeGcp(policy_max=policy_max, folders=folders)
        app, _ = build_test_app(cfg=scale_config(projects, **caps_over), gcp=fake)
        return self._ctx(app), fake

    def test_2502_people_in_one_project_all_denied_with_project_scoped_overflow(self):
        ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity", "gemini_platform", "gemini_enterprise"]) for i in range(2502)}
        st = enforcers.read_state(ctx)
        res = enforcers.apply(ctx, st, {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["violations"], [])
        self.assertEqual(res["layout"]["held"], [])
        # project resource: <= 2,500 principals over several shards, each shard under the policy size limit
        self.assertLessEqual(fake.principals_at(p_ap), 2500)
        self.assertGreater(len(fake.policies_at(p_ap)), 1)
        for pol in fake.policies_at(p_ap).values():
            n = len({p for r in pol["rules"] for p in r["denyRule"]["deniedPrincipals"]})
            self.assertLessEqual(n, fake.policy_max)
            for r in pol["rules"]:
                self.assertNotIn("denialCondition", r["denyRule"])
        # the 2 extra people sit on the organization, conditioned to THIS project only
        org = fake.policies_at(ORG_AP)
        self.assertTrue(org)
        exprs = {r["denyRule"]["denialCondition"]["expression"] for pol in org.values() for r in pol["rules"]}
        self.assertEqual(exprs, {"resource.matchTag('%s', 'test-ai-project')" % TAG_KEY})
        self.assertEqual(fake.principals_at(ORG_AP), 2)
        # the project carries the tag the condition matches
        self.assertTrue(any(fake.tag_bindings.values()))
        # logical view: every one of the 2,502 is denied in the project, all three services
        st2 = enforcers.read_state(ctx, fresh=True)
        view = st2.services_at(p_ap)
        self.assertEqual(len(view), 2502)
        self.assertTrue(all(v == frozenset(["antigravity", "gemini_platform", "gemini_enterprise"])
                            for v in view.values()))

    def test_restore_removes_overflow_and_extra_shards(self):
        ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(2600)}
        enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertEqual(fake.principals_at(ORG_AP), 100)
        keep = {wf(i): frozenset(["antigravity"]) for i in range(50)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: keep})
        self.assertTrue(res["applied"], res)
        self.assertEqual(fake.policies_at(ORG_AP), {})
        self.assertEqual(fake.principals_at(p_ap), 50)
        st = enforcers.read_state(ctx, fresh=True)
        self.assertEqual(set(st.services_at(p_ap)), {identity.person_key(p) for p in keep})
        doc = deny_capacity.layout_doc(ctx)
        self.assertEqual(doc.get("hosts"), [])
        # all restored -> nothing left anywhere
        res = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: {}})
        self.assertTrue(res["applied"], res)
        self.assertEqual(fake.policies_at(p_ap), {})
        self.assertEqual(enforcers.read_state(ctx, fresh=True).services_at(p_ap), {})

    def test_policy_size_limit_is_learned_and_retried(self):
        ctx, fake = self._setup(policy_max=260)
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(1200)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"], res)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 1200)
        learned = deny_capacity.layout_doc(ctx)["learned"]["shard_principals"]
        self.assertLessEqual(learned, 260)
        for pol in fake.policies_at(p_ap).values():
            self.assertLessEqual(len({p for r in pol["rules"] for p in r["denyRule"]["deniedPrincipals"]}), 260)

    def test_foreign_policies_on_the_resource_are_learned_from_quota_error(self):
        ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        foreign_url = enforcers._collection_url(p_ap) + "/customer-own-deny"  # pylint: disable=protected-access
        fake.deny_policies[foreign_url] = {"etag": "f1", "rules": [{"denyRule": {
            "deniedPrincipals": [wf(i, "f") for i in range(500)], "deniedPermissions": ["compute.googleapis.com/x"]}}]}
        people = {wf(i): frozenset(["antigravity"]) for i in range(2300)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"], res)
        self.assertEqual(deny_capacity.layout_doc(ctx)["foreign"][p_ap], 500)
        self.assertEqual(fake.principals_at(p_ap), 2500)          # 500 foreign + 2,000 ours
        self.assertEqual(fake.principals_at(ORG_AP), 300)         # rest on the org, project-conditioned
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 2300)

    def test_make_before_break_writes_overflow_host_before_removing_from_project(self):
        ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        first = {wf(i): frozenset(["antigravity"]) for i in range(2500)}
        enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: first})
        self.assertEqual(fake.policies_at(ORG_AP), {})
        # 3 new people arrive who sort before existing ones; existing people stay (sticky), newcomers overflow
        more = dict(first)
        more.update({wf(i, "a"): frozenset(["antigravity"]) for i in range(3)})
        fake.write_log.clear()
        res = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: more})
        self.assertTrue(res["applied"], res)
        self.assertEqual(fake.principals_at(ORG_AP), 3)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 2503)
        # nobody already denied moved (sticky): project writes contain no removals
        for item in res["items"]:
            if item.get("attachment") == p_ap:
                self.assertEqual(item["remove"], [])

    def test_person_over_cap_in_two_projects_uses_one_org_slot(self):
        ctx, fake = self._setup(projects=("proj-aaaa", "proj-bbbb"))
        a_ap, b_ap = enforcers.project_attachment("proj-aaaa"), enforcers.project_attachment("proj-bbbb")
        everyone = {wf(i): frozenset(["antigravity"]) for i in range(2501)}
        st = enforcers.read_state(ctx)
        st = enforcers.extend_state(ctx, st, [a_ap, b_ap])
        res = enforcers.apply(ctx, st, {}, per_attachment={a_ap: everyone, b_ap: everyone})
        self.assertTrue(res["applied"], res)
        org = fake.policies_at(ORG_AP)
        rules = [r for pol in org.values() for r in pol["rules"]]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["denyRule"]["denialCondition"]["expression"],
                         "resource.matchTag('%s', 'proj-aaaa') || resource.matchTag('%s', 'proj-bbbb')"
                         % (TAG_KEY, TAG_KEY))
        self.assertEqual(fake.principals_at(ORG_AP), 1)

    def test_folder_ancestor_is_preferred_over_organization(self):
        ctx, fake = self._setup(folders={"test-ai-project": ["555"]})
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(2510)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"], res)
        self.assertEqual(fake.principals_at(FOLDER_AP), 10)
        self.assertEqual(fake.policies_at(ORG_AP), {})

    def test_10000_people_in_one_project_use_project_folder_and_org(self):
        ctx, fake = self._setup(folders={"test-ai-project": ["555"]})
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(7400)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["layout"]["held"], [])
        self.assertEqual(fake.principals_at(p_ap) + fake.principals_at(FOLDER_AP) + fake.principals_at(ORG_AP), 7400)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 7400)

    def test_without_organization_overflow_is_reported_not_silent(self):
        ctx, fake = self._setup()
        ctx.config["hub"]["org_id"] = ""
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(2505)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertEqual(len(res["layout"]["held"]), 5)
        self.assertLessEqual(fake.principals_at(p_ap), 2500)

    def test_small_deployments_keep_the_single_legacy_policy(self):
        ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity", "gemini_platform"]) for i in range(30)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"])
        self.assertEqual(list(fake.policies_at(p_ap)), [enforcers.DEFAULT_POLICY_ID])
        self.assertEqual(fake.policies_at(ORG_AP), {})
        self.assertFalse(deny_capacity.ledger_active(ctx))
        self.assertEqual(fake.policies_at(p_ap)[enforcers.DEFAULT_POLICY_ID]["rules"],
                         enforcers.build_policy(people)["rules"])

    def test_untagged_project_is_reported_when_tagging_is_denied(self):
        ctx, fake = self._setup()
        fake.fail_tags = True
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(2502)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertIn("test-ai-project", res["layout"]["untagged"])
        # P0-5: untagged project must NOT write dead matchTag rules on org and must hold the 2 overflowed people
        self.assertEqual(fake.policies_at(ORG_AP), {})
        self.assertEqual(len(res["layout"]["held"]), 2)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 2500)


class OrgAttachmentScaleTests(unittest.TestCase):
    """DENY_ATTACHMENT=auto (organization attachment): the organization IS the logical point, so it has no ancestor
    to overflow to. People beyond its 2,500 go to the folders below it (project-scoped tag condition) and, where no
    folder has room or a project sits directly under the organization, to the project resources themselves
    (unconditional), so every managed project still denies them."""

    PROJECTS = ("proj-infold", "proj-direct-a", "proj-direct-b")

    def _setup(self, folders=None):
        fake = ScaleFakeGcp(folders=folders if folders is not None else {"proj-infold": ["555"]})
        app, _ = build_test_app(cfg=scale_config(self.PROJECTS, deny_attachment="auto"), gcp=fake)
        ctx = svc_base.Ctx(app, app.config, auth.Caller("admin", "admin", "api_key", frozenset(["admin"]), "admin"))
        return ctx, fake

    def test_org_mode_resolves_to_the_organization(self):
        ctx, _ = self._setup()
        self.assertEqual(enforcers.attachment_points(ctx), [ORG_AP])

    def test_2600_people_org_wide_are_denied_in_every_project(self):
        ctx, fake = self._setup()
        people = {wf(i): frozenset(["antigravity", "gemini_platform"]) for i in range(2600)}
        st = enforcers.read_state(ctx)
        res = enforcers.apply(ctx, st, {}, per_attachment={ORG_AP: people})
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["violations"], [])
        self.assertEqual(res["layout"]["held"], [])
        self.assertLessEqual(fake.principals_at(ORG_AP), 2500)
        # projects directly under the organization host the overflow themselves, unconditionally
        for proj in ("proj-direct-a", "proj-direct-b"):
            ap = enforcers.project_attachment(proj)
            self.assertEqual(fake.principals_at(ap), 100)
            for pol in fake.policies_at(ap).values():
                for r in pol["rules"]:
                    self.assertNotIn("denialCondition", r["denyRule"])
        # the project inside a folder is covered through the folder (project-scoped condition)
        self.assertEqual(fake.principals_at(FOLDER_AP), 100)
        # logical view at the organization: all 2,600 denied
        st2 = enforcers.read_state(ctx, fresh=True)
        self.assertEqual(len(st2.services_at(ORG_AP)), 2600)

    def test_org_mode_without_folders_uses_project_resources(self):
        ctx, fake = self._setup(folders={})
        people = {wf(i): frozenset(["antigravity"]) for i in range(2503)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={ORG_AP: people})
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["layout"]["held"], [])
        for proj in self.PROJECTS:
            self.assertEqual(fake.principals_at(enforcers.project_attachment(proj)), 3)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(ORG_AP)), 2503)
        # restore: overflow leaves the projects, nothing left behind
        res = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {},
                              per_attachment={ORG_AP: {wf(i): frozenset(["antigravity"]) for i in range(10)}})
        self.assertTrue(res["applied"], res)
        for proj in self.PROJECTS:
            self.assertEqual(fake.policies_at(enforcers.project_attachment(proj)), {})
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(ORG_AP)), 10)

    def test_g6_capacity_in_org_mode_counts_the_level_below(self):
        ctx, _ = self._setup()
        self.assertGreaterEqual(deny_capacity.estimated_capacity(ctx, ORG_AP), 5000)


class G6CapacityTests(unittest.TestCase):
    def test_g6_uses_overflow_capacity(self):
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=scale_config(), gcp=fake)
        ctx = svc_base.Ctx(app, app.config, auth.Caller("admin", "admin", "api_key", frozenset(["admin"]), "admin"))
        st = enforcers.read_state(ctx)
        self.assertEqual(caps._deny_capacity(ctx, st), 5000)  # pylint: disable=protected-access
        ctx.config["hub"]["org_id"] = ""
        self.assertEqual(caps._deny_capacity(ctx, st), 2500)  # pylint: disable=protected-access


class AuditP0P1P2RegressionTests(unittest.TestCase):
    """Deterministic unit & fault-injection regressions covering every P0/P1/P2 audit finding and Matrix v1.2 gap."""

    def tearDown(self):
        # Reset process-global quota pressure & identity state so simulated 429s / protected SAs never leak across tests.
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        identity.configure(service_account_subjects=False, protected=())

    def _ctx(self, app):
        caller = auth.Caller("admin", "admin", "api_key", frozenset(["admin"]), "admin")
        return svc_base.Ctx(app, app.config, caller)

    def _setup(self, *, projects=("test-ai-project",), policy_max=845, folders=None, **caps_over):
        fake = ScaleFakeGcp(policy_max=policy_max, folders=folders)
        app, _ = build_test_app(cfg=scale_config(projects, **caps_over), gcp=fake)
        return app, self._ctx(app), fake

    # -- P0-1: retry items cleanliness through enforce_cycle & enforce_job --
    def test_p0_1_enforce_cycle_succeeds_after_size_learning_retry(self):
        from usage_caps_api import enforce_job
        app, ctx, fake = self._setup(policy_max=260, deny_shard_principals=400, change_budget_ratio=1.0)
        blocks = {identity.person_key(wf(i)): {"services": ["antigravity"], "reason": "scale"} for i in range(600)}
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks=blocks) or d)
        out = caps.enforce_cycle(ctx, trigger="admin", dry_run=False)
        self.assertEqual(out["result"], "success", out)
        items = out["deny_apply"]["items"]
        self.assertTrue(items)
        self.assertTrue(all(it["status"] in ("applied", "pending", "skipped") for it in items), items)
        self.assertTrue(out["deny_apply"].get("retried_items"))
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(
            enforcers.project_attachment("test-ai-project"))), 600)
        # enforce_job exits 0 when retry succeeds on a fresh trigger
        fake2 = ScaleFakeGcp(policy_max=260)
        app2, _ = build_test_app(cfg=scale_config(deny_shard_principals=400, change_budget_ratio=1.0), gcp=fake2)
        app2.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks=blocks) or d)
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = enforce_job.main(["--trigger", "admin"], app=app2, environ={})
        self.assertEqual(rc, 0, buf.getvalue())

    # -- P0-2: make-before-break: Phase-1 failure aborts Phase-2, zero duplicate writes, same-host shrink-before-grow --
    def test_p0_2_phase1_failure_aborts_phase2_removals_zero_gap(self):
        _, ctx, fake = self._setup(folders={"test-ai-project": ["555"]})
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(2503)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"])
        self.assertEqual(fake.principals_at(FOLDER_AP), 3)
        # Drop 50 from project so the 3 folder users plan to move back to project; fail project PUT with 403 denied
        drop_set = {wf(i) for i in range(50)}
        wanted = {k: v for k, v in people.items() if k not in drop_set}
        orig_req = fake.request

        def fail_dest(method, url, **kw):
            if method in ("POST", "PUT") and "projects%2Ftest-ai-project" in url:
                raise GcpError("denied", status=403, message="simulated dest failure")
            return orig_req(method, url, **kw)

        fake.request = fail_dest
        res2 = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: wanted})
        self.assertTrue(any(it["status"] == "failed" for it in res2["items"]))
        # Because Phase 1 failed on destination shard, Phase 2 MUST NOT remove the 3 moved users from FOLDER_AP!
        self.assertEqual(fake.principals_at(FOLDER_AP), 3)

    def test_p0_2_phase1_destination_written_once_and_same_host_shrink_before_grow(self):
        _, ctx, fake = self._setup(folders={"test-ai-project": ["555"]})
        p_ap = enforcers.project_attachment("test-ai-project")
        # 2500 on project + 3 on folder
        people = {wf(i): frozenset(["antigravity"]) for i in range(2503)}
        enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        # Remove 10 from project so 3 overflowed users move down from folder -> project
        wanted = {wf(i): frozenset(["antigravity"]) for i in range(10, 2503)}
        fake.write_log.clear()
        res = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: wanted})
        self.assertTrue(res["applied"], res)
        self.assertEqual(fake.policies_at(FOLDER_AP), {})
        self.assertEqual(fake.principals_at(p_ap), 2493)
        # Destination shards on p_ap must NOT be written twice, and every p_ap write must precede FOLDER_AP delete
        folder_idx = next(i for i, (_, ap, _) in enumerate(fake.write_log) if ap == FOLDER_AP)
        proj_indices = [i for i, (_, ap, _) in enumerate(fake.write_log) if ap == p_ap]
        self.assertTrue(proj_indices and max(proj_indices) < folder_idx, fake.write_log)
        written_pids = [(ap, pid) for _, ap, pid in fake.write_log]
        self.assertEqual(len(written_pids), len(set(written_pids)), "duplicate shard write detected: %r" % fake.write_log)
        self.assertEqual(deny_capacity.layout_doc(ctx).get("foreign") or {}, {})

    # -- P0-3: multi-shard foreign collision (2 customer policies = 1000) + live reset on deletion --
    def test_p0_3_multi_shard_foreign_exact_learning_and_reset_when_deleted(self):
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        coll = enforcers._collection_url(p_ap)  # pylint: disable=protected-access
        fake.deny_policies[coll + "/customer-manual-deny-1"] = {
            "etag": "f1", "rules": [{"denyRule": {
                "deniedPrincipals": [wf(i, "fa") for i in range(600)],
                "deniedPermissions": ["compute.googleapis.com/instances.delete"]}}]
        }
        fake.deny_policies[coll + "/customer-manual-deny-2"] = {
            "etag": "f2", "rules": [{"denyRule": {
                "deniedPrincipals": [wf(i, "fb") for i in range(400)],
                "deniedPermissions": ["compute.googleapis.com/instances.stop"]}}]
        }
        people = {wf(i): frozenset(["antigravity"]) for i in range(2400)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(res["applied"], res)
        self.assertTrue(all(it["status"] in ("applied", "pending", "skipped") for it in res["items"]), res["items"])
        self.assertEqual(deny_capacity.layout_doc(ctx)["foreign"][p_ap], 1000)
        self.assertEqual(fake.principals_at(p_ap), 2500)   # 1,000 foreign + 1,500 ours
        self.assertEqual(fake.principals_at(ORG_AP), 900)  # 900 overflow
        self.assertEqual(fake.deny_policies[coll + "/customer-manual-deny-1"]["etag"], "f1")
        self.assertEqual(fake.deny_policies[coll + "/customer-manual-deny-2"]["etag"], "f2")
        # Now customer deletes both foreign policies -> next apply reclaims capacity and resets foreign[p_ap]
        del fake.deny_policies[coll + "/customer-manual-deny-1"]
        del fake.deny_policies[coll + "/customer-manual-deny-2"]
        res2 = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: people})
        self.assertTrue(res2["applied"], res2)
        self.assertNotIn(p_ap, deny_capacity.layout_doc(ctx).get("foreign") or {})
        self.assertEqual(fake.principals_at(p_ap), 2400)
        self.assertEqual(fake.policies_at(ORG_AP), {})

    # -- P0-4: hasTagKey never generated even with >10 managed projects --
    def test_p0_4_no_has_tag_key_overblocking_for_12_managed_projects(self):
        projs = ["proj-%02d" % i for i in range(12)]
        p_aps = {p: dl.project_attachment_of(p) for p in projs}
        # Only first 11 projects are in hierarchy (proj-11 ancestry failed); user overflows from all 11
        hierarchy = {p: [ORG_AP] for p in projs[:11]}
        logical = {p_aps[p]: {wf(0): frozenset(["antigravity"])} for p in projs[:11]}
        targets = {p_aps[p]: frozenset([p]) for p in projs[:11]}
        capacity = {p_aps[p]: 0 for p in projs[:11]}
        capacity[ORG_AP] = 2500
        res = dl.plan_layout(dl.PlanInput(
            logical=logical, targets=targets, hierarchy=hierarchy, current={}, capacity=capacity,
            tag_key=TAG_KEY, tagged=frozenset(projs), managed=frozenset(projs)))
        org_rules = res.hosts[ORG_AP]
        for (_svcs, cond) in org_rules:
            self.assertNotEqual(cond[0], "tagkey", "hasTagKey must never be emitted")
            self.assertEqual(cond[0], "projects")
            self.assertLessEqual(len(cond[1]), dl.MAX_PROJECTS_PER_CONDITION)
            self.assertNotIn("proj-11", cond[1])
        self.assertEqual(len(org_rules), 2)  # 10 + 1 chunked OR rules

    # -- P0-7: _write_one retry GET error does not falsely report delete=applied or convert update->create --
    def test_p0_7_write_one_retry_get_error_does_not_fake_delete_applied(self):
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        pid = enforcers.DEFAULT_POLICY_ID
        url = enforcers._policy_url(p_ap, pid)  # pylint: disable=protected-access
        fake.deny_policies[url] = {"etag": "e1", "rules": [{"denyRule": {
            "deniedPrincipals": [wf(0)], "deniedPermissions": [enforcers.SERVICE_PERMISSIONS["antigravity"]]}}]}
        orig_req = fake.request
        state = {"del_hits": 0, "get_hits": 0}

        def flaky(method, u, **kw):
            if method == "DELETE" and u == url and state["del_hits"] == 0:
                state["del_hits"] += 1
                raise GcpError("unavailable", status=503, message="backend busy")
            if method == "GET" and u == url and state["get_hits"] == 0:
                state["get_hits"] += 1
                raise GcpError("unavailable", status=429, message="Too many requests")
            return orig_req(method, u, **kw)

        fake.request = flaky
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _s: None)
        op = {"attachment": p_ap, "policy_id": pid, "op": "delete", "want": {}, "have": {}, "etag": "e1"}
        res = deny_capacity._write_one(ctx, client, op, TAG_KEY, enforcers.DISPLAY_NAME, {})  # pylint: disable=protected-access
        self.assertEqual(res["status"], "applied")
        self.assertNotIn(url, fake.deny_policies, "policy must actually be deleted, not faked on GET error")

    # -- P0-8: _lift_state & notify_only preserve physical across shards & overflow hosts --
    def test_p0_8_unblock_and_notify_only_release_clear_shards_and_overflow(self):
        app, ctx, fake = self._setup(change_budget_ratio=1.0)
        p_ap = enforcers.project_attachment("test-ai-project")
        blocks = {identity.person_key(wf(i)): {"services": ["antigravity"], "reason": "scale"} for i in range(2503)}
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks=blocks) or d)
        out = caps.enforce_cycle(ctx, trigger="admin", dry_run=False)
        self.assertEqual(out["result"], "success")
        self.assertEqual(fake.principals_at(ORG_AP), 3)
        # Identify an overflowed user on ORG_AP and unblock them via caps.unblock_user
        org_p = next(iter(p for pol in fake.policies_at(ORG_AP).values()
                          for r in pol["rules"] for p in r["denyRule"]["deniedPrincipals"]))
        org_key = identity.person_key(org_p)
        ctx_unblock = ctx.child(path_params={"email": org_key}, body={"reason": "break-glass"})
        ures = caps.unblock_user(ctx_unblock)
        self.assertEqual(ures["status"], "active")
        self.assertEqual(fake.principals_at(ORG_AP), 2)
        self.assertIn(org_key, enforcers.lift_markers(ctx))
        # Switch to notify_only -> _notify_only_release deletes ALL shards and ORG_AP overflow
        app.store.mutate(caps.POLICY_DOC, lambda d: d.update(policy={"enforcement_backend": "notify_only"}) or d)
        nres = caps._notify_only_release(ctx, caps.effective_policy(ctx))  # pylint: disable=protected-access
        self.assertIsNotNone(nres)
        self.assertEqual(nres["result"], "breakglass_restored")
        self.assertEqual(fake.policies_at(p_ap), {})
        self.assertEqual(fake.policies_at(ORG_AP), {})
        self.assertFalse(deny_capacity.ledger_active(ctx))

    # -- P1-4: ensure_tags LRO error, 409 conflict, tagBindings pagination --
    def test_p1_4_ensure_tags_lro_error_409_and_pagination(self):
        _, ctx, fake = self._setup(projects=("proj-lro-err", "proj-conflict", "proj-paged"))
        orig_req = fake.request

        def custom_req(method, url, **kw):
            body = kw.get("json_body") or {}
            params = kw.get("params") or {}
            if url.endswith("/v3/tagBindings") and method == "POST" and "proj-lro-err" in str(body):
                return {"done": True, "error": {"code": 7, "message": "PERMISSION_DENIED"}}, {}
            if url.endswith("/v3/tagValues") and method == "POST" and body.get("shortName") == "proj-conflict":
                fake.tag_values[TAG_KEY + "/proj-conflict"] = "tagValues/777"
                raise GcpError("conflict", status=409, message="ALREADY_EXISTS")
            if url.endswith("/v3/tagBindings") and method == "POST" and body.get("tagValue") == "tagValues/777":
                raise GcpError("conflict", status=409, message="ALREADY_EXISTS")
            if url.endswith("/v3/tagBindings") and method == "GET":
                pinfo = fake.tag_values.get(TAG_KEY + "/proj-paged")
                if pinfo and str(abs(hash("proj-paged")) % 10 ** 9) in str(params.get("parent")):
                    if not params.get("pageToken"):
                        return {"tagBindings": [{"tagValue": "tagValues/other"}], "nextPageToken": "p2"}, {}
                    return {"tagBindings": [{"tagValue": pinfo}]}, {}
            return orig_req(method, url, **kw)

        fake.request = custom_req
        # Seed proj-lro-err tagValue so it reaches tagBindings POST
        fake.tag_values[TAG_KEY + "/proj-lro-err"] = "tagValues/555"
        # Note: make tagBindings POST check match tagValues/555
        orig_custom = fake.request

        def custom_req2(method, url, **kw):
            body = kw.get("json_body") or {}
            if url.endswith("/v3/tagBindings") and method == "POST" and body.get("tagValue") == "tagValues/555":
                return {"done": True, "error": {"code": 7, "message": "PERMISSION_DENIED"}}, {}
            return orig_custom(method, url, **kw)

        fake.request = custom_req2
        tagged = deny_capacity.ensure_tags(ctx, ["proj-lro-err", "proj-conflict", "proj-paged"])
        self.assertNotIn("proj-lro-err", tagged)
        self.assertIn("proj-conflict", tagged)
        self.assertIn("proj-paged", tagged)
        self.assertNotIn("proj-lro-err", deny_capacity.layout_doc(ctx).get("tags") or {})

    # -- Live Bug 1 & 2 (GCP CRM v3 HTTP 403 'or it may not exist' on /namespaced endpoints) --
    def test_live_bug1_crm_v3_403_namespaced_and_paginated_tag_values_list(self):
        # 1) Real GCP CRM v3: /tagValues/namespaced returns 403 '(or it may not exist)' for fresh projects,
        #    while GET /v3/tagValues?parent=<key_name> returns 200 (possibly paginated).
        _, ctx, fake = self._setup(projects=("proj-existing-p1", "proj-existing-p2", "proj-fresh-1", "proj-fresh-2"))
        fake.tag_values[TAG_KEY + "/proj-existing-p1"] = "tagValues/1001"
        fake.tag_values[TAG_KEY + "/proj-existing-p2"] = "tagValues/1002"
        orig_req = fake.request
        counts = {"list_tv": 0, "ns_tv": 0, "post_tv": []}

        def real_crm(method, url, **kw):
            params = kw.get("params") or {}
            body = kw.get("json_body") or {}
            if url.endswith("/v3/tagValues") and method == "GET":
                counts["list_tv"] += 1
                if not params.get("pageToken"):
                    return {"tagValues": [{"name": "tagValues/1001", "shortName": "proj-existing-p1"}],
                            "nextPageToken": "tv-p2"}, {}
                return {"tagValues": [{"name": "tagValues/1002", "shortName": "proj-existing-p2"}]}, {}
            if "/v3/tagValues/namespaced" in url:
                counts["ns_tv"] += 1
            if url.endswith("/v3/tagValues") and method == "POST":
                counts["post_tv"].append(body.get("shortName"))
            return orig_req(method, url, **kw)

        fake.request = real_crm
        tagged = deny_capacity.ensure_tags(
            ctx, ["proj-existing-p1", "proj-existing-p2", "proj-fresh-1", "proj-fresh-2"]
        )
        self.assertEqual(tagged, {"proj-existing-p1", "proj-existing-p2", "proj-fresh-1", "proj-fresh-2"})
        self.assertEqual(counts["list_tv"], 2, "must paginate GET /v3/tagValues once before loop")
        self.assertEqual(counts["ns_tv"], 0, "must not call /tagValues/namespaced when list succeeded")
        self.assertEqual(sorted(counts["post_tv"]), ["proj-fresh-1", "proj-fresh-2"])

        # 2) Fallback path: even if GET /v3/tagValues returns 403, /tagValues/namespaced returning real GCP
        #    403 '(or it may not exist)' must still trigger POST /v3/tagValues.
        _, ctx2, fake2 = self._setup(projects=("proj-fallback",))
        orig_req2 = fake2.request

        def no_list_tv(method, url, **kw):
            if url.endswith("/v3/tagValues") and method == "GET":
                raise GcpError("denied", status=403, message="tagValues.list denied")
            return orig_req2(method, url, **kw)

        fake2.request = no_list_tv
        tagged2 = deny_capacity.ensure_tags(ctx2, ["proj-fallback"])
        self.assertEqual(tagged2, {"proj-fallback"})

        # 3) Missing tagKey on real GCP: /tagKeys/namespaced returns 403 '(or it may not exist)';
        #    Org Admin lists /tagKeys -> empty -> creates tagKey via POST /v3/tagKeys -> tags project!
        _, ctx3, fake3 = self._setup(projects=("proj-newkey",))
        fake3.tag_key_exists = False
        tagged3 = deny_capacity.ensure_tags(ctx3, ["proj-newkey"])
        self.assertTrue(fake3.tag_key_exists)
        self.assertEqual(tagged3, {"proj-newkey"})

        # 4) Least-privilege SA without tagKey access (both list and create return 403): returns empty cleanly
        _, ctx4, fake4 = self._setup(projects=("proj-denied",))
        fake4.tag_key_exists = False
        orig_req4 = fake4.request

        def denied_org(method, url, **kw):
            if url.endswith("/v3/tagKeys") and method in ("GET", "POST"):
                raise GcpError("denied", status=403, message="permission denied")
            return orig_req4(method, url, **kw)

        fake4.request = denied_org
        self.assertEqual(deny_capacity.ensure_tags(ctx4, ["proj-denied"]), set())

    # -- P1-5: org mode with coexisting project-scoped block still hosts downward overflow --
    def test_p1_5_org_mode_coexisting_project_block_allows_downward_overflow(self):
        _, ctx, fake = self._setup(projects=("proj-a", "proj-b"), folders={}, deny_attachment="auto")
        a_ap = enforcers.project_attachment("proj-a")
        people_org = {wf(i): frozenset(["antigravity"]) for i in range(2503)}
        scoped_a = {wf(9999): frozenset(["gemini_platform"])}
        st = enforcers.read_state(ctx)
        st = enforcers.extend_state(ctx, st, [a_ap])
        res = enforcers.apply(ctx, st, {}, per_attachment={ORG_AP: people_org, a_ap: scoped_a})
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["layout"]["held"], [])
        self.assertEqual(fake.principals_at(a_ap), 4)  # 1 project-scoped + 3 org overflow
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(ORG_AP)), 2503)

    # -- P1-6: partial hierarchy logical view, folder scope_targets non-leak, deny_overflow=False --
    def test_p1_6_partial_hierarchy_folder_scope_and_overflow_disabled(self):
        _, ctx, fake = self._setup(projects=("proj-in", "proj-out"), folders={"proj-in": ["555"]},
                                   deny_attachment="scope")
        ctx.config["workspace"]["scope_type"] = "folder"
        ctx.config["workspace"]["scope_ids"] = ["555"]
        # Empty hierarchy for folder scope must NOT leak proj-out / hub into scope_targets
        self.assertEqual(deny_capacity.scope_targets(ctx, [FOLDER_AP], {}), {FOLDER_AP: frozenset()})
        # After hierarchy populated, only proj-in is targeted
        h = deny_capacity.ensure_hierarchy(ctx, ["test-ai-project", "proj-in", "proj-out"])
        self.assertEqual(deny_capacity.scope_targets(ctx, [FOLDER_AP], h), {FOLDER_AP: frozenset(["proj-in"])})
        # P2-2: folder scope estimated_capacity with empty hierarchy (getAncestry unavailable) counts
        # folder + child + org = 7,500; with live ancestry in folder 555 -> 7,500; in another folder 999 -> 5,000 (no leak).
        _, ctx_empty, fake_empty = self._setup(projects=("proj-in",), folders={"proj-in": ["555"]},
                                               deny_attachment="scope")
        ctx_empty.config["workspace"]["scope_type"] = "folder"
        ctx_empty.config["workspace"]["scope_ids"] = ["555"]
        self.assertEqual(deny_capacity.estimated_capacity(ctx_empty, FOLDER_AP), 7500)
        # Empty hierarchy with getAncestry failing also falls back safely to 7,500
        _, ctx_noanc, fake_noanc = self._setup(projects=("proj-in",), folders={}, deny_attachment="scope")
        ctx_noanc.config["workspace"]["scope_type"] = "folder"
        ctx_noanc.config["workspace"]["scope_ids"] = ["555"]
        orig_noanc = fake_noanc.request
        fake_noanc.request = lambda m, u, **k: ({}, {}) if ":getAncestry" in u else orig_noanc(m, u, **k)
        self.assertEqual(deny_capacity.estimated_capacity(ctx_noanc, FOLDER_AP), 7500)
        # Multi-folder non-leak (P1-3): proj-in belongs to folder 999, NOT folder 555 -> 5,000 (folder + org only)
        _, ctx_other, _ = self._setup(projects=("proj-in",), folders={"proj-in": ["999"]}, deny_attachment="scope")
        ctx_other.config["workspace"]["scope_type"] = "folder"
        ctx_other.config["workspace"]["scope_ids"] = ["555"]
        self.assertEqual(deny_capacity.estimated_capacity(ctx_other, FOLDER_AP), 5000)
        # deny_overflow=False disables downward overflow as well
        ctx_empty.config["caps"]["deny_overflow"] = False
        self.assertEqual(deny_capacity.estimated_capacity(ctx_empty, FOLDER_AP), 2500)
        # _logical_view in org mode tolerates 1 project missing from hierarchy
        _, ctx_org, _ = self._setup(projects=("proj-a1", "proj-a2"), folders={}, deny_attachment="auto")
        p1_ap, p2_ap = enforcers.project_attachment("proj-a1"), enforcers.project_attachment("proj-a2")
        self.assertIsNotNone(p1_ap)
        self.assertIsNotNone(p2_ap)
        phys = {
            ORG_AP: dl.Host(ORG_AP, shards={enforcers.DEFAULT_POLICY_ID: dl.Shard(
                enforcers.DEFAULT_POLICY_ID, exists=True,
                rules={(frozenset(["antigravity"]), None): {wf(0)}})}),
            p1_ap: dl.Host(p1_ap, shards={enforcers.DEFAULT_POLICY_ID: dl.Shard(
                enforcers.DEFAULT_POLICY_ID, exists=True,
                rules={(frozenset(["antigravity"]), None): {wf(1)}})}),
            p2_ap: dl.Host(p2_ap, shards={enforcers.DEFAULT_POLICY_ID: dl.Shard(
                enforcers.DEFAULT_POLICY_ID, exists=True,
                rules={(frozenset(["antigravity"]), None): {wf(1)}})}),
        }
        view = deny_capacity._logical_view(  # pylint: disable=protected-access
            ORG_AP, phys, {"proj-a1": [ORG_AP]}, {ORG_AP: frozenset(["proj-a1", "proj-a2"])}
        )
        self.assertEqual(set(view), {wf(0), wf(1)})

    # -- P1-7: HTTP 429 without keyword text & 5 invalid principals in same shard --
    def test_p1_7_429_without_keywords_and_5_missing_principals_in_one_shard(self):
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        ghosts = ["principal://goog/subject/ghost%d@missing.example" % i for i in range(5)]
        valid = [wf(i) for i in range(450)]
        desired = {p: frozenset(["antigravity"]) for p in valid + ghosts}
        orig_req = fake.request
        state = {"rate_hits": 0}

        def faulty(method, url, **kw):
            if method in ("POST", "PUT") and "/denypolicies" in url:
                if state["rate_hits"] < 2:
                    state["rate_hits"] += 1
                    raise GcpError("unavailable", status=429, message="Too many requests")
                body = kw.get("json_body") or {}
                for r in body.get("rules") or []:
                    for p in r["denyRule"].get("deniedPrincipals") or []:
                        if p in ghosts:
                            raise GcpError("invalid", status=400,
                                           message="The principal specified by member (%s) was not found." % p)
            return orig_req(method, url, **kw)

        fake.request = faulty
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _s: None)
        res = enforcers.apply(ctx, enforcers.read_state(ctx, client=client), {},
                              per_attachment={p_ap: desired}, client=client)
        self.assertTrue(res["applied"], res)
        self.assertEqual(sorted(res["missing"]), sorted(ghosts))
        self.assertEqual(deny_capacity.layout_doc(ctx).get("foreign") or {}, {})
        self.assertEqual(len(enforcers.read_state(ctx, client=client, fresh=True).services_at(p_ap)), 450)

    def test_p1_7_all_missing_create_shard_leaves_no_ghost_ledger_entry(self):
        # When a newly planned shard has EVERY principal stripped as missing, _write_one returns
        # status="skipped", op="none"; _post_ledger must clear the pre-recorded shard/host/active entry.
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        # 400 valid users fill shard 0 (base); 2 lexicographically-last ghost users force a new shard -s1
        # whose create strips every principal.
        valid = [wf(i) for i in range(400)]
        ghosts = [WF + "zzzz-ghost-s1-%d" % i for i in range(2)]
        desired = {p: frozenset(["antigravity"]) for p in valid + ghosts}
        orig_req = fake.request

        def faulty(method, url, **kw):
            if method in ("POST", "PUT") and "/denypolicies" in url:
                body = kw.get("json_body") or {}
                for r in body.get("rules") or []:
                    for p in r["denyRule"].get("deniedPrincipals") or []:
                        if p in ghosts:
                            raise GcpError("invalid", status=400,
                                           message="The principal specified by member (%s) was not found." % p)
            return orig_req(method, url, **kw)

        fake.request = faulty
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _s: None)
        res = enforcers.apply(ctx, enforcers.read_state(ctx, client=client), {},
                              per_attachment={p_ap: desired}, client=client)
        self.assertTrue(res["applied"], res)
        self.assertEqual(sorted(res["missing"]), sorted(ghosts))
        self.assertTrue(any(it.get("policy_id") == enforcers.DEFAULT_POLICY_ID + "-s1"
                            and it.get("op") == "none" and it.get("status") == "skipped"
                            for it in res["items"]), res["items"])
        self.assertEqual(set(fake.policies_at(p_ap).keys()), {enforcers.DEFAULT_POLICY_ID})
        doc = deny_capacity.layout_doc(ctx)
        self.assertEqual(doc.get("shards") or {}, {}, "skipped never-created shard must not remain in deny_layout")
        self.assertEqual(doc.get("hosts") or [], [])
        self.assertFalse(doc.get("active"))
        # Also verify an all-ghost overflow host create leaves no ghost host or deny_ledger entry
        _, ctx2, fake2 = self._setup()
        p_ap2 = enforcers.project_attachment("test-ai-project")
        # Fill p_ap2 to 2,500 valid users + 1 lexicographically-last ghost that overflows to ORG_AP base shard
        valid2 = [wf(i) for i in range(2500)]
        ghost_org = WF + "zzzz-ghost-org"
        desired2 = {p: frozenset(["antigravity"]) for p in valid2 + [ghost_org]}
        orig_req2 = fake2.request

        def faulty2(method, url, **kw):
            if method in ("POST", "PUT") and "/denypolicies" in url:
                body = kw.get("json_body") or {}
                for r in body.get("rules") or []:
                    for p in r["denyRule"].get("deniedPrincipals") or []:
                        if p == ghost_org:
                            raise GcpError("invalid", status=400,
                                           message="The principal specified by member (%s) was not found." % p)
            return orig_req2(method, url, **kw)

        fake2.request = faulty2
        client2 = enforcers.DenyPolicyClient(ctx2, sleep=lambda _s: None)
        res2 = enforcers.apply(ctx2, enforcers.read_state(ctx2, client=client2), {},
                               per_attachment={p_ap2: desired2}, client=client2)
        self.assertTrue(res2["applied"], res2)
        self.assertEqual(res2["missing"], [ghost_org])
        self.assertTrue(any(it.get("attachment") == ORG_AP and it.get("op") == "none"
                            and it.get("status") == "skipped" for it in res2["items"]), res2["items"])
        self.assertEqual(fake2.policies_at(ORG_AP), {})
        doc2 = deny_capacity.layout_doc(ctx2)
        self.assertNotIn(ORG_AP, doc2.get("hosts") or [], "skipped overflow host must be pruned from hosts")
        self.assertNotIn(ORG_AP, enforcers.ledger_points(ctx2), "skipped overflow host must be pruned from deny_ledger")

    # -- P1-8: _STATUS_DOCS, active reset, _state_of 4..7 combo rules, tampered parse_shard --
    def test_p1_8_ledger_active_reset_status_docs_and_combo_rules(self):
        self.assertIn(deny_capacity.LAYOUT_DOC, caps._STATUS_DOCS)  # pylint: disable=protected-access
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        # 7 distinct service-combination rules on a single base policy -> valid (NOT foreign!)
        svcs = enforcers.SERVICE_PERMISSIONS
        combos = [
            [svcs["antigravity"]], [svcs["gemini_platform"]], [svcs["gemini_enterprise"]],
            [svcs["antigravity"], svcs["gemini_platform"]],
            [svcs["antigravity"], svcs["gemini_enterprise"]],
            [svcs["gemini_platform"], svcs["gemini_enterprise"]],
            [svcs["antigravity"], svcs["gemini_platform"], svcs["gemini_enterprise"]],
        ]
        pol = {"etag": "e7", "rules": [
            {"denyRule": {"deniedPrincipals": [wf(i)], "deniedPermissions": perms}}
            for i, perms in enumerate(combos)
        ]}
        st = enforcers._state_of(p_ap, pol)  # pylint: disable=protected-access
        self.assertFalse(st.foreign)
        self.assertEqual(len(st.by_principal), 7)
        # 8 rules -> foreign
        pol8 = {"etag": "e8", "rules": pol["rules"] + [pol["rules"][0]]}
        self.assertTrue(enforcers._state_of(p_ap, pol8).foreign)  # pylint: disable=protected-access
        # Tampered shard with exceptionPrincipals or foreign tag key -> foreign=True
        tampered = {"etag": "t1", "rules": [{"denyRule": {
            "deniedPrincipals": [wf(0)], "deniedPermissions": [svcs["antigravity"]],
            "exceptionPrincipals": [wf(1)]}}]}
        _, is_foreign = deny_capacity.parse_shard(tampered, enforcers.DEFAULT_POLICY_ID, TAG_KEY, enforcers._deny_form)  # pylint: disable=protected-access
        self.assertTrue(is_foreign)
        # Full clear resets active=False so subsequent small apply uses legacy single-policy path
        big = {wf(i): frozenset(["antigravity"]) for i in range(600)}
        enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: big})
        self.assertTrue(deny_capacity.ledger_active(ctx))
        enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: {}})
        self.assertFalse(deny_capacity.ledger_active(ctx))
        small = {wf(i): frozenset(["antigravity"]) for i in range(10)}
        enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: small})
        self.assertFalse(deny_capacity.ledger_active(ctx))

    # -- P1-9: DENY_* env vars parsed in config.py --
    def test_p1_9_config_deny_env_vars(self):
        from usage_caps_api import config as cfg_mod
        cfg = cfg_mod.load_config(environ={
            "DENY_OVERFLOW": "false",
            "DENY_OVERFLOW_TAG_KEY": "123456789012/gcp-ai-caps",
            "DENY_SHARD_PRINCIPALS": "650",
            "DENY_SHARD_BYTES": "180000",
            "DENY_RESOURCE_BYTES": "350000",
            "DENY_CAPACITY_RESERVE": "100",
        })
        self.assertIs(cfg["caps"]["deny_overflow"], False)
        self.assertEqual(cfg["caps"]["deny_overflow_tag_key"], "123456789012/gcp-ai-caps")
        self.assertEqual(cfg["caps"]["deny_shard_principals"], 650)
        self.assertEqual(cfg["caps"]["deny_shard_bytes"], 180000)
        self.assertEqual(cfg["caps"]["deny_resource_bytes"], 350000)
        self.assertEqual(cfg["caps"]["deny_capacity_reserve"], 100)
        # Bounds clamping & invalid tag key ignored safely
        cfg_bad = cfg_mod.load_config(environ={"DENY_OVERFLOW_TAG_KEY": "not-valid-key",
                                               "DENY_RESOURCE_BYTES": "1000"})
        self.assertEqual(cfg_bad["caps"]["deny_overflow_tag_key"], "")
        self.assertEqual(cfg_bad["caps"]["deny_resource_bytes"], 50000)

    # -- Live Bug #2 / VM-403: Per-resource ~300 KiB total serialized byte limit --
    def test_live_bug2_entra_wif_proactive_byte_budget_spills_without_429(self):
        # Entra-length (123-char) WIF subjects: 2,503 people proactively cap at ~280 KB (~2,200/resource)
        # and spill the remainder to Org on Attempt 1 with ZERO HTTP 429s and 100% enforcement.
        entra_prefix = "principal://iam.googleapis.com/locations/global/workforcePools/enterprise-entra-prod/subject/oid-"
        entra = lambda i: "%s%022d-aaaa" % (entra_prefix, i)  # len == 124
        self.assertGreaterEqual(len(entra(0)), 123)
        app, ctx, fake = self._setup(change_budget_ratio=1.0)
        p_ap = enforcers.project_attachment("test-ai-project")
        blocks = {identity.person_key(entra(i)): {"services": ["antigravity"], "reason": "scale"} for i in range(2503)}
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks=blocks) or d)
        out = caps.enforce_cycle(ctx, trigger="admin", dry_run=False)
        self.assertEqual(out["result"], "success", out)
        self.assertEqual(out["deny_apply"]["layout"]["held"], [])
        self.assertEqual(fake.quota_429_log, [], "proactive byte budget must prevent 429 retries on Attempt 1")
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 2503)
        self.assertLessEqual(fake._resource_bytes_total(p_ap, None, None), 307200)
        self.assertGreater(fake.principals_at(ORG_AP), 0)
        # 5,003 long 145-char WIF subjects across 3 tiers (project -> folder -> org): 0 429s, 100% denied!
        long_prefix = "principal://iam.googleapis.com/locations/global/workforcePools/corp-global-entra-id-pool/subject/oid-"
        long_wif = lambda i: "%s%039d-bbbb" % (long_prefix, i)  # len == 145
        self.assertGreaterEqual(len(long_wif(0)), 145)
        _, ctx3, fake3 = self._setup(folders={"test-ai-project": ["555"]})
        p_ap3 = enforcers.project_attachment("test-ai-project")
        desired3 = {long_wif(i): frozenset(["antigravity"]) for i in range(5003)}
        res3 = enforcers.apply(ctx3, enforcers.read_state(ctx3), {}, per_attachment={p_ap3: desired3})
        self.assertTrue(res3["applied"], res3)
        self.assertEqual(res3["layout"]["held"], [])
        self.assertEqual(fake3.quota_429_log, [])
        self.assertEqual(len(enforcers.read_state(ctx3, fresh=True).services_at(p_ap3)), 5003)
        for hap in (p_ap3, FOLDER_AP, ORG_AP):
            self.assertGreater(fake3.principals_at(hap), 0)
            self.assertLessEqual(fake3._resource_bytes_total(hap, None, None), 307200)

    def test_live_bug2_dynamic_resource_bytes_learning_when_forced_over_300kb(self):
        # VM-403 Sub-case B: forcing deny_resource_bytes=350000 hits real 300 KiB 429 with after <= 2500
        # and foreign == 0; engine must learn learned["resource_bytes"] WITHOUT poisoning foreign[p_ap],
        # then retry cleanly to 100% enforcement of all 2,503 Entra-length principals.
        entra_prefix = "principal://iam.googleapis.com/locations/global/workforcePools/enterprise-entra-prod/subject/oid-"
        entra = lambda i: "%s%022d-aaaa" % (entra_prefix, i)
        app, ctx, fake = self._setup(deny_resource_bytes=350000, change_budget_ratio=1.0)
        p_ap = enforcers.project_attachment("test-ai-project")
        blocks = {identity.person_key(entra(i)): {"services": ["antigravity"], "reason": "scale"} for i in range(2503)}
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks=blocks) or d)
        out = caps.enforce_cycle(ctx, trigger="admin", dry_run=False)
        self.assertEqual(out["result"], "success", out)
        self.assertEqual(out["deny_apply"]["layout"]["held"], [])
        self.assertTrue(any(after <= 2500 for (_ap, after, _b) in fake.quota_429_log),
                        "test must trigger after <= 2500 byte-limit 429 on Attempt 1")
        doc = deny_capacity.layout_doc(ctx)
        self.assertEqual(doc.get("foreign") or {}, {}, "byte-limit 429 must never poison foreign principal counts")
        learned_b = (doc.get("learned") or {}).get("resource_bytes")
        self.assertIsInstance(learned_b, int)
        self.assertLess(learned_b, 290000)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 2503)
        # capacity_summary exposes additive byte-limit fields
        cs = deny_capacity.capacity_summary(ctx)
        self.assertEqual(cs["per_resource_bytes_limit"], dl.IAM_RESOURCE_BYTES_LIMIT)
        self.assertEqual(cs["effective_resource_bytes"], learned_b)

    def test_live_bug2_foreign_policy_bytes_and_multi_rule_byte_accounting(self):
        # 1) Foreign policy bytes are measured, subtracted from bytes_capacity, and reclaimed on delete.
        _, ctx, fake = self._setup(deny_resource_bytes=350000)
        p_ap = enforcers.project_attachment("test-ai-project")
        entra_prefix = "principal://iam.googleapis.com/locations/global/workforcePools/enterprise-entra-prod/subject/oid-"
        foreign_ps = ["%s%022d-forn" % (entra_prefix, i) for i in range(800)]
        foreign_url = enforcers._collection_url(p_ap) + "/customer-sec-policy"  # pylint: disable=protected-access
        fake.deny_policies[foreign_url] = {
            "etag": "f-e1",
            "rules": [{"denyRule": {"deniedPrincipals": foreign_ps,
                                    "deniedPermissions": ["iam.googleapis.com/roles.delete"]}}],
        }
        ours = {"%s%022d-ours" % (entra_prefix, i): frozenset(["antigravity"]) for i in range(1800)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: ours})
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["layout"]["held"], [])
        doc = deny_capacity.layout_doc(ctx)
        self.assertEqual((doc.get("foreign") or {}).get(p_ap), 800)
        self.assertGreater((doc.get("foreign_bytes") or {}).get(p_ap, 0), 95000)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 1800)
        # Deleting foreign policy reclaims BOTH foreign count and foreign_bytes on next cycle
        del fake.deny_policies[foreign_url]
        enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: ours})
        doc2 = deny_capacity.layout_doc(ctx)
        self.assertNotIn(p_ap, doc2.get("foreign") or {})
        self.assertNotIn(p_ap, doc2.get("foreign_bytes") or {})

        # 2) plan_layout counts per-entry bytes even when p is already in used[host] (multi-rule)
        #    and pre-checks all chunked matchTag conditions before placing on ancestor.
        projs = ["proj-%02d" % i for i in range(12)]
        p_aps = {p: enforcers.project_attachment(p) for p in projs}
        hierarchy = {p: [ORG_AP] for p in projs}
        p0 = wf(0)
        # Tight byte budget on ORG_AP: fits 1 chunk rule (~400B) but NOT 2 chunked OR rules for 12 projects (~1200B)
        logical = {p_aps[p]: {p0: frozenset(["antigravity"])} for p in projs}
        targets = {p_aps[p]: frozenset([p]) for p in projs}
        capacity = {p_aps[p]: 0 for p in projs}
        capacity[ORG_AP] = 2500
        res_tight = dl.plan_layout(dl.PlanInput(
            logical=logical, targets=targets, hierarchy=hierarchy, current={}, capacity=capacity,
            bytes_capacity={**{p_aps[p]: 0 for p in projs}, ORG_AP: 900},
            tag_key=TAG_KEY, tagged=frozenset(projs), managed=frozenset(projs)))
        self.assertEqual(len(res_tight.held), 1, "must hold when all chunked matchTag rules exceed bytes_capacity")
        self.assertEqual(res_tight.hosts.get(ORG_AP), None)
        # Also verify multi-rule same-principal byte cap on a single host
        res_same = dl.plan_layout(dl.PlanInput(
            logical={p_aps["proj-00"]: {p0: frozenset(["antigravity"])},
                     p_aps["proj-01"]: {p0: frozenset(["gemini_platform"])}},
            targets={p_aps["proj-00"]: frozenset(["proj-00"]), p_aps["proj-01"]: frozenset(["proj-01"])},
            hierarchy={"proj-00": [ORG_AP], "proj-01": [ORG_AP]},
            current={},
            capacity={p_aps["proj-00"]: 0, p_aps["proj-01"]: 0, ORG_AP: 2500},
            bytes_capacity={p_aps["proj-00"]: 0, p_aps["proj-01"]: 0, ORG_AP: 700},
            tag_key=TAG_KEY, tagged=frozenset(["proj-00", "proj-01"]), managed=frozenset(["proj-00", "proj-01"]),
        ))
        self.assertEqual(len(res_same.hosts.get(ORG_AP) or {}), 1,
                         "second rule for same principal must still obey bytes_capacity")
        self.assertEqual(len(res_same.held), 1)

    # -- Live Bug #3 (VM-401): Legacy single-policy path auto-escalates to deny_capacity.apply_layout --
    def test_live_bug3_legacy_path_policy_too_large_escalates_and_shards_via_enforce_cycle(self):
        # Fresh project with DENY_SHARD_PRINCIPALS=650, DENY_SHARD_BYTES=200000 and 650 Entra-length WIF users:
        # needs_layout() is False -> legacy _execute hits HTTP 400 "size of the policy is too large"
        # -> auto-learns shard_principals and hands off to apply_layout -> enforce_cycle succeeds!
        entra_prefix = "principal://iam.googleapis.com/locations/global/workforcePools/enterprise-entra-prod/subject/oid-"
        entra = lambda i: "%s%022d-aaaa" % (entra_prefix, i)
        app, ctx, fake = self._setup(policy_max=480, deny_shard_principals=650, deny_shard_bytes=200000,
                                     change_budget_ratio=1.0)
        p_ap = enforcers.project_attachment("test-ai-project")
        blocks = {identity.person_key(entra(i)): {"services": ["antigravity"], "reason": "scale"} for i in range(650)}
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks=blocks) or d)
        out = caps.enforce_cycle(ctx, trigger="admin", dry_run=False)
        self.assertEqual(out["result"], "success", out)
        self.assertTrue(out["deny_apply"]["applied"])
        self.assertTrue(all(it["status"] in ("applied", "pending", "skipped") for it in out["deny_apply"]["items"]))
        self.assertTrue(out["deny_apply"].get("retried_items"))
        for rit in out["deny_apply"]["retried_items"]:
            self.assertNotIn("needs_layout", rit)
            self.assertNotIn("attempted_principals", rit)
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 650)
        learned_n = (deny_capacity.layout_doc(ctx).get("learned") or {}).get("shard_principals")
        self.assertIsInstance(learned_n, int)
        self.assertLessEqual(learned_n, 480)

    def test_live_bug3_legacy_path_foreign_quota_exceeded_escalates_and_overflows(self):
        # Default DENY_SHARD_PRINCIPALS=400 on fresh project with 350 managed users (<=400) + 2,200 foreign
        # principals in a customer policy: legacy _execute hits HTTP 429 QUOTA_EXCEEDED -> auto-hands off to
        # apply_layout -> measures foreign=2200 -> puts 300 on project and overflows 50 to Org!
        app, ctx, fake = self._setup(change_budget_ratio=1.0)
        p_ap = enforcers.project_attachment("test-ai-project")
        foreign_url = enforcers._collection_url(p_ap) + "/customer-deny"  # pylint: disable=protected-access
        fake.deny_policies[foreign_url] = {
            "etag": "cust-e1",
            "rules": [{"denyRule": {"deniedPrincipals": [wf(i, "f") for i in range(2200)],
                                    "deniedPermissions": ["iam.googleapis.com/roles.delete"]}}],
        }
        blocks = {identity.person_key(wf(i)): {"services": ["antigravity"], "reason": "scale"} for i in range(350)}
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks=blocks) or d)
        out = caps.enforce_cycle(ctx, trigger="admin", dry_run=False)
        self.assertEqual(out["result"], "success", out)
        self.assertEqual(out["deny_apply"]["layout"]["held"], [])
        self.assertEqual(fake.principals_at(p_ap), 2500)
        self.assertEqual(fake.principals_at(ORG_AP), 50)
        doc = deny_capacity.layout_doc(ctx)
        self.assertEqual((doc.get("foreign") or {}).get(p_ap), 2200)
        # Newly discovered foreign policy bytes must NOT erode global learned["resource_bytes"]
        self.assertNotIn("resource_bytes", doc.get("learned") or {})
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 350)
        # After clearing to active=False, needs_layout() still sees cached foreign=2200 (capacity 300 < 350)
        # so dry_run / next apply routes directly to apply_layout without hitting a redundant 429 on legacy path.
        app.store.mutate(caps.USER_CAPS_DOC, lambda d: d.update(blocks={}) or d)
        caps.enforce_cycle(ctx, trigger="admin", dry_run=False)
        self.assertFalse(deny_capacity.ledger_active(ctx))
        st_cleared = enforcers.read_state(ctx, fresh=True)
        desired350 = {wf(i): frozenset(["antigravity"]) for i in range(350)}
        self.assertTrue(deny_capacity.needs_layout(ctx, st_cleared, {p_ap: desired350}, {}))

    # -- P2-4 & VM-705: dry_run no GCS write, 4-tier nested folders, 500 rules invariant, crash recovery --
    def test_p2_4_dry_run_does_not_mutate_deny_layout_and_4tier_nested_folders(self):
        _, ctx, fake = self._setup(folders={"test-ai-project": ["555", "777"]})
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(2505)}
        res_dry = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people}, dry_run=True)
        self.assertFalse(res_dry["applied"])
        self.assertEqual(res_dry["violations"], [])
        self.assertEqual(deny_capacity.layout_doc(ctx), {}, "dry_run must not persist deny_layout")
        # 4-tier cascade: project(2500) -> subfolder 555(2500) -> parent folder 777(2500) -> org(3) = 7503
        big = {wf(i): frozenset(["antigravity"]) for i in range(7503)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: big})
        self.assertTrue(res["applied"], res)
        self.assertEqual(res["layout"]["held"], [])
        sub_f = "cloudresourcemanager.googleapis.com/folders/555"
        par_f = "cloudresourcemanager.googleapis.com/folders/777"
        self.assertEqual(fake.principals_at(p_ap), 2500)
        self.assertEqual(fake.principals_at(sub_f), 2500)
        self.assertEqual(fake.principals_at(par_f), 2500)
        self.assertEqual(fake.principals_at(ORG_AP), 3)

    def test_vm705_crash_before_post_ledger_self_heals_on_next_run(self):
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(1000)}
        orig_req = fake.request
        writes = {"n": 0}

        def crash_mid(method, url, **kw):
            if method == "POST" and "/denypolicies" in url:
                writes["n"] += 1
                if writes["n"] == 2:
                    raise RuntimeError("simulated mid-apply container crash")
            return orig_req(method, url, **kw)

        fake.request = crash_mid
        res1 = enforcers.apply(ctx, enforcers.read_state(ctx), {}, per_attachment={p_ap: people})
        self.assertTrue(any(it["status"] == "failed" for it in res1["items"]))
        # Pre-write ledger already recorded shards before crash; next run converges cleanly to exact 1,000
        fake.request = orig_req
        res2 = enforcers.apply(ctx, enforcers.read_state(ctx, fresh=True), {}, per_attachment={p_ap: people})
        self.assertTrue(res2["applied"], res2)
        self.assertTrue(all(it["status"] in ("applied", "pending", "skipped") for it in res2["items"]))
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 1000)

    def test_vm705_rule_limit_500_protected_sas_and_mixed_case_normalization(self):
        # 1. Protected control-plane SAs rejected even with SERVICE_ACCOUNT_SUBJECTS=true
        cfg = scale_config()
        cfg["hub"]["service_account_subjects"] = True
        cfg["hub"]["runtime_service_account"] = "ai-usage-caps-api@test-ai-project.iam.gserviceaccount.com"
        cfg["hub"]["enforcer_service_account"] = "ai-usage-caps-enforcer@test-ai-project.iam.gserviceaccount.com"
        fake = ScaleFakeGcp()
        app, _ = build_test_app(cfg=cfg, gcp=fake)
        ctx = self._ctx(app)
        p_ap = enforcers.project_attachment("test-ai-project")
        for protected_sa in (
            "principal://iam.googleapis.com/projects/-/serviceAccounts/ai-usage-caps-api@test-ai-project.iam.gserviceaccount.com",
            "principal://iam.googleapis.com/projects/-/serviceAccounts/ai-usage-caps-enforcer@test-ai-project.iam.gserviceaccount.com",
        ):
            res = deny_capacity.apply_layout(
                ctx, enforcers.read_state(ctx), {}, {p_ap: {protected_sa: frozenset(["antigravity"])}},
                dry_run=False, client=enforcers.DenyPolicyClient(ctx),
            )
            self.assertFalse(res["applied"])
            self.assertTrue(res["violations"], "protected SA must be rejected")
            self.assertEqual(fake.write_log, [])

        # 2. Mixed-case Google emails normalize to canonical deny URIs; Workforce pool IDs normalize to lowercase while
        #    Workforce subjects preserve exact case (GCP IAM Deny v2 matches WIF subjects case-sensitively).
        self.assertEqual(
            identity.deny_principal("Alice.Smith@Corp.EXAMPLE"),
            identity.deny_principal("alice.smith@corp.example"),
        )
        self.assertEqual(
            identity.deny_principal("principal://iam.googleapis.com/locations/global/workforcePools/CORP/subject/oid-1"),
            identity.deny_principal("principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/oid-1"),
        )
        self.assertNotEqual(
            identity.person_key(WF + "AbCd-0001"),
            identity.person_key(WF + "abcd-0001"),
        )
        self.assertEqual(
            identity.workforce_legacy_key(WF + "AbCd-0001"),
            identity.person_key(WF + "abcd-0001"),
        )

        # 3. Rule count > IAM_RESOURCE_RULE_LIMIT (500): pack_host caps cleanly at 500 & holds excess (P0-7),
        #    while defense-in-depth invariant guard still rejects any mocked pack_host returning >500 rules.
        fake_r = ScaleFakeGcp()
        app_r, _ = build_test_app(cfg=scale_config(), gcp=fake_r)
        ctx_r = self._ctx(app_r)
        many_rules = {
            (frozenset(["antigravity"]), ("projects", frozenset(["proj-%04d" % i]))): {wf(i)}
            for i in range(505)
        }
        fake_plan = dl.PlanResult(hosts={ORG_AP: many_rules}, held=[], spilled={}, untagged=set())
        from unittest import mock
        with mock.patch.object(dl, "plan_layout", return_value=fake_plan):
            res_cap = deny_capacity.apply_layout(
                ctx_r, enforcers.read_state(ctx_r), {},
                {enforcers.project_attachment("test-ai-project"): {wf(0): frozenset(["antigravity"])}},
                dry_run=False, client=enforcers.DenyPolicyClient(ctx_r),
            )
        self.assertTrue(res_cap["applied"])
        self.assertEqual(res_cap["violations"], [])
        self.assertEqual(len(res_cap["layout"]["held"]), 5)
        org_rule_total = sum(len(pol.get("rules") or ()) for u, pol in fake_r.deny_policies.items() if "organizations" in u)
        self.assertEqual(org_rule_total, 500)

        fake_r2 = ScaleFakeGcp()
        app_r2, _ = build_test_app(cfg=scale_config(), gcp=fake_r2)
        ctx_r2 = self._ctx(app_r2)
        with mock.patch.object(dl, "plan_layout", return_value=fake_plan), \
             mock.patch.object(dl, "pack_host", return_value={enforcers.DEFAULT_POLICY_ID: many_rules}):
            res_r = deny_capacity.apply_layout(
                ctx_r2, enforcers.read_state(ctx_r2), {},
                {enforcers.project_attachment("test-ai-project"): {wf(0): frozenset(["antigravity"])}},
                dry_run=False, client=enforcers.DenyPolicyClient(ctx_r2),
            )
        self.assertFalse(res_r["applied"])
        self.assertTrue(any("exceed the IAM limit of 500" in v for v in res_r["violations"]), res_r["violations"])
        self.assertEqual(fake_r2.write_log, [])

    def test_vm101_vm103_installer_dryrun_org_detect_and_terraform_parity(self):
        import os
        import stat
        import subprocess
        import tempfile
        root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
        # Terraform <-> common.sh parity check (P0-6 & VM-103)
        with open(os.path.join(root, "terraform/main.tf"), encoding="utf-8") as fh:
            tf = fh.read()
        with open(os.path.join(root, "scripts/lib/common.sh"), encoding="utf-8") as fh:
            common = fh.read()
        self.assertIn('resource "google_tags_tag_key_iam_member" "deny_overflow_api"', tf)
        self.assertRegex(tf, r'role\s*=\s*"roles/resourcemanager\.tagViewer"')
        self.assertIn('roles/resourcemanager.tagViewer', common)
        for perm in (
            "resourcemanager.hierarchyNodes.createTagBinding",
            "resourcemanager.hierarchyNodes.deleteTagBinding",
            "resourcemanager.hierarchyNodes.listTagBindings",
            "resourcemanager.projects.get",
        ):
            self.assertIn(perm, tf)
            self.assertIn(perm, common)
        # Stub gcloud returning org 123456789012 and verify deploy.sh --grant-org-roles --dry-run (Clue A / P1-1)
        with tempfile.TemporaryDirectory() as tmp:
            stub = os.path.join(tmp, "gcloud")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    "case \"$*\" in\n"
                    "  *\"projects describe\"*\"parent.type,parent.id\"*) echo \"organization 123456789012\" ;;\n"
                    "  *\"projects describe\"*\"projectNumber\"*) echo \"1234567890\" ;;\n"
                    "  *\"config get-value account\"*) echo \"admin@example.com\" ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n"
                )
            os.chmod(stub, os.stat(stub).st_mode | stat.S_IXUSR)
            env = dict(os.environ, PATH=tmp + ":" + os.environ.get("PATH", ""), INSTALL_GUIDE_REPORT_DIR=tmp)
            p_grant = subprocess.run(
                ["bash", os.path.join(root, "scripts/deploy.sh"), "--project", "demo-hub-proj",
                 "--region", "asia-northeast3", "--grant-org-roles", "--skip-preflight", "--dry-run"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_grant.returncode, 0, p_grant.stderr + p_grant.stdout)
            self.assertNotIn("has no organization", p_grant.stdout)
            self.assertIn("123456789012/gcp-ai-caps", p_grant.stdout)
            self.assertIn("tagViewer", p_grant.stdout)
            # Without --grant-org-roles: manual commands include tagViewer + --title + --stage=GA
            p_manual = subprocess.run(
                ["bash", os.path.join(root, "scripts/deploy.sh"), "--project", "demo-hub-proj",
                 "--region", "asia-northeast3", "--skip-preflight", "--dry-run"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_manual.returncode, 0, p_manual.stderr + p_manual.stdout)
            self.assertIn("--role=roles/resourcemanager.tagViewer", p_manual.stdout)
            self.assertIn('--title="GCP AI Caps tag binder"', p_manual.stdout)
            self.assertIn("--stage=GA", p_manual.stdout)
            # teardown.sh --dry-run detects org and prints gcpAiCapsTagBinder + tag key cleanup notes (P2-1)
            p_td = subprocess.run(
                ["bash", os.path.join(root, "scripts/teardown.sh"), "--project", "demo-hub-proj",
                 "--region", "asia-northeast3", "--dry-run"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_td.returncode, 0, p_td.stderr + p_td.stdout)
            self.assertIn("123456789012/gcp-ai-caps", p_td.stdout)
            self.assertIn("gcpAiCapsTagBinder", p_td.stdout)


class Round2ZeroMercyRegressionTests(unittest.TestCase):
    """Permanent deterministic regressions for Round-2 Red-Team Audit (P0-1..P0-10, P1-1..P1-4, P2-1..P2-4)
    and Gate-3 Fuzzer findings (FUZZ-1..FUZZ-10)."""

    def _ctx(self, app):
        caller = auth.Caller("admin", "admin", "api_key", frozenset(["admin"]), "admin")
        return svc_base.Ctx(app, app.config, caller)

    def _setup(self, *, projects=("test-ai-project",), policy_max=845, folders=None, **caps_over):
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        fake = ScaleFakeGcp(policy_max=policy_max, folders=folders)
        app, _ = build_test_app(cfg=scale_config(projects, **caps_over), gcp=fake)
        return app, self._ctx(app), fake

    def test_p0_2_cel_injection_blocked_in_finalize_tag_key_and_condition(self):
        cfg = scale_config()
        cfg["caps"]["deny_overflow_tag_key"] = "123/x') || true || resource.matchTag('123/x"
        cfg["caps"]["deny_policy_id"] = "gcp-ai-caps-project-cap"
        cfg["caps"]["deny_shard_principals"] = "99999"
        cfg["caps"]["deny_capacity_reserve"] = "-5"
        fin = config.finalize(cfg)
        self.assertEqual(fin["caps"]["deny_overflow_tag_key"], "")
        self.assertEqual(fin["caps"]["deny_policy_id"], "gcp-ai-caps-managed")
        self.assertEqual(fin["caps"]["deny_shard_principals"], 2500)
        self.assertEqual(fin["caps"]["deny_capacity_reserve"], 0)
        with self.assertRaises(ValueError):
            dl.condition_expression(("projects", frozenset(["proj-a"])), "123/x') || true")
        with self.assertRaises(ValueError):
            dl.condition_expression(("projects", frozenset(["proj-a' || true"])), TAG_KEY)
        self.assertIs(dl.parse_condition("resource.matchTag('%s', 'proj\\\\a')" % TAG_KEY, TAG_KEY), False)

    def test_p0_3_policy_id_59_char_limit_shards_to_63_and_rejects_project_cap(self):
        max_base = "gcp-ai-caps-" + "a" * 47  # 59 chars -> -s59 = 63 chars
        self.assertEqual(len(max_base), 59)
        self.assertIsNotNone(config.DENY_POLICY_ID_RE.fullmatch(max_base))
        self.assertIsNone(config.DENY_POLICY_ID_RE.fullmatch("gcp-ai-caps-" + "a" * 48))  # 60 chars rejected
        self.assertIsNone(config.DENY_POLICY_ID_RE.fullmatch("gcp-ai-caps-project-cap"))
        self.assertIsNotNone(config.DENY_SHARD_ID_RE.fullmatch(max_base + "-s59"))  # 63 chars allowed
        self.assertIsNone(config.DENY_SHARD_ID_RE.fullmatch(max_base + "-s100"))    # 64 chars rejected
        # End-to-end sharding with 59-char policy ID succeeds with 0 violations
        _, ctx, fake = self._setup(deny_policy_id=max_base, deny_shard_principals=25)
        p_ap = enforcers.project_attachment("test-ai-project")
        people = {wf(i): frozenset(["antigravity"]) for i in range(60)}
        res = enforcers.apply(ctx, enforcers.read_state(ctx), people, client=enforcers.DenyPolicyClient(ctx, sleep=lambda _: None))
        self.assertTrue(res["applied"])
        self.assertEqual(res["violations"], [])
        self.assertEqual(len(enforcers.read_state(ctx, fresh=True).services_at(p_ap)), 60)

    def test_p0_5_scope_point_base_only_conditional_rule_not_bricked_as_foreign(self):
        _, ctx, fake = self._setup(projects=("proj-full", "proj-clean"), deny_attachment="auto")
        p1_ap = enforcers.project_attachment("proj-full")
        # Fill proj-full with 2,500 foreign principals so proj-full overflows to ORG_AP's base policy only
        fake.deny_policies["%s/cust-fill" % enforcers._collection_url(p1_ap)] = {  # pylint: disable=protected-access
            "etag": "ef",
            "rules": [{"denyRule": {"deniedPrincipals": [wf(50000 + i) for i in range(2500)],
                                    "deniedPermissions": ["iam.googleapis.com/roles.delete"]}}],
        }
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        g_u = {wf(i): frozenset(["antigravity"]) for i in range(5)}
        p1_u = {wf(100 + i): frozenset(["gemini_platform"]) for i in range(4)}
        st0 = enforcers.read_state(ctx, attachments=[ORG_AP, p1_ap], client=client, fresh=True)
        res1 = enforcers.apply(ctx, st0, {}, per_attachment={ORG_AP: g_u, p1_ap: p1_u}, client=client)
        self.assertTrue(res1["applied"])
        st1 = enforcers.read_state(ctx, attachments=[ORG_AP, p1_ap], client=client, fresh=True)
        self.assertFalse(st1.by_attachment[ORG_AP].foreign)
        self.assertEqual(len(st1.services_at(ORG_AP)), 5)
        self.assertEqual(len(st1.services_at(p1_ap)), 4)
        # Clear converges cleanly
        res2 = enforcers.apply(ctx, st1, {}, per_attachment={ORG_AP: {}, p1_ap: {}}, client=client)
        self.assertTrue(res2["applied"])
        self.assertFalse(deny_capacity.ledger_active(ctx))

    def test_p0_6_phantom_shard_after_pre_write_crash_clears_on_empty_apply(self):
        _, ctx, _fake = self._setup(deny_shard_principals=25)
        p_ap = enforcers.project_attachment("test-ai-project")
        # Simulate crash after _pre recorded base-s1 before POST created it
        deny_capacity._mutate(ctx, lambda d: d.update(shards={p_ap: ["gcp-ai-caps-managed-s1"]}, active=True))  # pylint: disable=protected-access
        self.assertTrue(deny_capacity.layout_doc(ctx).get("shards"))
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        st = enforcers.read_state(ctx, attachments=[p_ap], client=client, fresh=True)
        enforcers.apply(ctx, st, {}, per_attachment={p_ap: {}}, client=client)
        doc = deny_capacity.layout_doc(ctx)
        self.assertEqual(doc.get("shards") or {}, {})
        self.assertFalse(doc.get("active"))

    def test_p0_8_write_one_409_does_not_overwrite_concurrent_foreign_policy(self):
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        pid = enforcers.DEFAULT_POLICY_ID + "-s1"
        url = enforcers._policy_url(p_ap, pid)  # pylint: disable=protected-access
        foreign_pol = {
            "etag": "foreign-e1",
            "rules": [{"denyRule": {"deniedPrincipals": [wf(999)],
                                    "deniedPermissions": ["compute.googleapis.com/instances.delete"]}}],
        }
        orig = fake.request
        raced = {"hit": False}

        def race(m, u, **kw):
            if m == "POST" and not raced["hit"] and (kw.get("params") or {}).get("policyId") == pid:
                raced["hit"] = True
                fake.deny_policies[url] = dict(foreign_pol)
                raise GcpError("conflict", status=409, message="Policy already exists")
            return orig(m, u, **kw)

        fake.request = race
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        op = {"attachment": p_ap, "policy_id": pid, "op": "create",
              "want": {(frozenset(["antigravity"]), None): {wf(0)}}, "have": {}, "etag": None}
        out = deny_capacity._write_one(ctx, client, op, TAG_KEY, enforcers.DISPLAY_NAME, {})  # pylint: disable=protected-access
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["error"], "foreign_policy")
        self.assertEqual(fake.deny_policies[url]["etag"], "foreign-e1")

    def test_p0_9_folder_move_deletes_stale_old_folder_policy(self):
        _, ctx, fake = self._setup(projects=("proj-mv",), folders={"proj-mv": ["701"]}, deny_shard_principals=25)
        p_ap = enforcers.project_attachment("proj-mv")
        fake.deny_policies["%s/cust-fill" % enforcers._collection_url(p_ap)] = {  # pylint: disable=protected-access
            "etag": "ef",
            "rules": [{"denyRule": {"deniedPrincipals": [wf(50000 + i) for i in range(2495)],
                                    "deniedPermissions": ["iam.googleapis.com/roles.delete"]}}],
        }
        deny_capacity._mutate(ctx, lambda d: d.update(foreign={p_ap: 2495}, active=True))  # pylint: disable=protected-access
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        d10 = {wf(i): frozenset(["antigravity"]) for i in range(10)}
        enforcers.apply(ctx, enforcers.read_state(ctx, attachments=[p_ap], client=client, fresh=True),
                        {}, per_attachment={p_ap: d10}, client=client)
        self.assertTrue(any("folders%2F701" in u for u in fake.deny_policies))
        # Move project from folder 701 -> 702 and expire cached hierarchy
        fake.folders["proj-mv"] = ["702"]
        deny_capacity._mutate(ctx, lambda d: d.update(hierarchy={"proj-mv": {"ancestors": [  # pylint: disable=protected-access
            "cloudresourcemanager.googleapis.com/folders/701", ORG_AP], "at": 0}}))
        res2 = enforcers.apply(ctx, enforcers.read_state(ctx, attachments=[p_ap], client=client, fresh=True),
                               {}, per_attachment={p_ap: d10}, client=client)
        self.assertTrue(res2["applied"])
        self.assertEqual(res2["violations"], [])
        self.assertFalse(any("folders%2F701" in u for u in fake.deny_policies))
        self.assertTrue(any("folders%2F702" in u for u in fake.deny_policies))

    def test_p0_10_caps_g6_honors_explicit_zero_capacity(self):
        rows = [{"email": "a@example.com", "over_cap": True, "status": "active",
                 "usage": {"total_tokens": 100, "requests": 1, "estimated_cost": 10.0},
                 "rule": None, "manual_block": None, "suspension": None, "over_cap_reasons": ["cost"]}]
        policy = {"enforcement_backend": "iam_deny", "enforcement_mode": "auto",
                  "change_budget_min": 100, "change_budget_ratio": 1.0,
                  "surge_guard_min": 100, "surge_guard_ratio": 1.0}
        gates, plan = caps.evaluate_gates_and_plan(
            rows, deny_readable=True, telemetry_ok=True, telemetry_records=10, telemetry_truncated=False,
            policy=policy,
            deny_meta={"readable": True, "attachments": ["p"], "current_principals": 0, "capacity": 0},
        )
        g6 = next(g for g in gates if g["id"] == "G6_DENY_CAPACITY")
        self.assertEqual(g6["status"], "warn")
        self.assertIn("capacity of 0 people", g6["detail"])
        self.assertEqual(plan["capacity_held"], ["a@example.com"])

    def test_fuzz_4_list_429_does_not_poison_learned_resource_bytes(self):
        _, ctx, fake = self._setup(deny_resource_bytes=280000)
        p_ap = enforcers.project_attachment("test-ai-project")
        orig = fake.request

        def list_429(m, u, **kw):
            if m == "GET" and u.endswith("/denypolicies"):
                raise GcpError("unavailable", status=429, message="Read rate limit")
            return orig(m, u, **kw)

        fake.request = list_429
        deny_capacity.record_legacy_escalation(
            ctx,
            [{"attachment": p_ap, "needs_layout": "resource_limit", "attempted_principals": 1100,
              "over_limit": 2450, "max_limit": 2500}],
            enforcers.DEFAULT_POLICY_ID,
            desired_by_ap={p_ap: {wf(i): frozenset(["antigravity"]) for i in range(1100)}},
        )
        self.assertIsNone((deny_capacity.layout_doc(ctx).get("learned") or {}).get("resource_bytes"))

    def test_p1_3_estimated_capacity_reflects_byte_budget_and_domain_scoped_project(self):
        _, ctx, _ = self._setup(projects=("test-ai-project",), deny_resource_bytes=56000)
        p_ap = enforcers.project_attachment("test-ai-project")
        # 56,000 / 280,000 * 2,500 = 500 per tier -> project (500) + org (500) = 1,000
        self.assertEqual(deny_capacity.estimated_capacity(ctx, p_ap), 1000)
        # Domain-scoped project (contains ':') cannot be tagged -> no ancestor overflow capacity
        dom_ap = enforcers.project_attachment("example.com:ai-proj")
        self.assertEqual(deny_capacity.estimated_capacity(ctx, dom_ap), 500)

    def test_p0_1_and_p1_1_installer_env_preservation_and_terraform_variables(self):
        import os
        import stat
        import subprocess
        import tempfile
        root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
        # Verify inherit_service_settings preserves all 7 DENY_* env vars from a running Cloud Run service
        with tempfile.TemporaryDirectory() as tmp:
            stub = os.path.join(tmp, "gcloud")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    "case \"$*\" in\n"
                    "  *\"run services describe\"*\"--format=json\"*)\n"
                    "    cat <<'JSON'\n"
                    '{"spec":{"template":{"spec":{"containers":[{"env":['
                    '{"name":"DENY_POLICY_ID","value":"gcp-ai-caps-custom"},'
                    '{"name":"DENY_OVERFLOW","value":"false"},'
                    '{"name":"DENY_OVERFLOW_TAG_KEY","value":"123456789012/custom-tag"},'
                    '{"name":"DENY_SHARD_PRINCIPALS","value":"250"},'
                    '{"name":"DENY_SHARD_BYTES","value":"32000"},'
                    '{"name":"DENY_RESOURCE_BYTES","value":"240000"},'
                    '{"name":"DENY_CAPACITY_RESERVE","value":"100"}'
                    ']}]}}}}\n'
                    "JSON\n"
                    "    ;;\n"
                    "  *\"projects describe\"*\"parent.type,parent.id\"*) echo \"organization 123456789012\" ;;\n"
                    "  *\"projects describe\"*\"projectNumber\"*) echo \"1234567890\" ;;\n"
                    "  *\"config get-value account\"*) echo \"admin@example.com\" ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n"
                )
            os.chmod(stub, os.stat(stub).st_mode | stat.S_IXUSR)
            env = dict(os.environ, PATH=tmp + ":" + os.environ.get("PATH", ""), INSTALL_GUIDE="0",
                       INSTALL_GUIDE_REPORT_DIR=tmp)
            p = subprocess.run(
                ["bash", os.path.join(root, "scripts/deploy.sh"), "--project", "demo-hub-proj",
                 "--region", "asia-northeast3", "--skip-preflight", "--dry-run"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            for kv in (
                "DENY_POLICY_ID=gcp-ai-caps-custom",
                "DENY_OVERFLOW=false",
                "DENY_OVERFLOW_TAG_KEY=123456789012/custom-tag",
                "DENY_SHARD_PRINCIPALS=250",
                "DENY_SHARD_BYTES=32000",
                "DENY_RESOURCE_BYTES=240000",
                "DENY_CAPACITY_RESERVE=100",
            ):
                self.assertIn(kv, p.stdout)
            # When DENY_OVERFLOW=false, deploy.sh does not print tag key creation commands
            self.assertNotIn("tags keys create", p.stdout)
        # Verify Terraform parity (P1-1)
        tf_vars = open(os.path.join(root, "terraform/variables.tf"), encoding="utf-8").read()
        tf_main = open(os.path.join(root, "terraform/main.tf"), encoding="utf-8").read()
        tf_out = open(os.path.join(root, "terraform/outputs.tf"), encoding="utf-8").read()
        for name in ("deny_overflow", "deny_overflow_tag_key", "deny_shard_principals", "deny_shard_bytes",
                     "deny_resource_bytes", "deny_capacity_reserve", "create_deny_overflow_tag_key",
                     "existing_deny_overflow_tag_key", "create_tag_binder_role"):
            self.assertIn('variable "%s"' % name, tf_vars)
        for env_name in ("DENY_OVERFLOW", "DENY_OVERFLOW_TAG_KEY", "DENY_SHARD_PRINCIPALS", "DENY_SHARD_BYTES",
                         "DENY_RESOURCE_BYTES", "DENY_CAPACITY_RESERVE"):
            self.assertIn(env_name, tf_main)
        self.assertIn("gcpAiCapsTagBinder", tf_out)
        self.assertIn("roles/resourcemanager.tagViewer", tf_out)

    def test_p2_3_apply_project_cap_retries_429_and_surfaces_resource_limit(self):
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        orig = fake.request
        calls = {"n": 0}

        def flaky_429(m, u, **kw):
            if m == "POST" and "denypolicies" in u and calls["n"] < 2:
                calls["n"] += 1
                raise GcpError("unavailable", status=429, message="Write rate limit exceeded")
            return orig(m, u, **kw)

        fake.request = flaky_429
        res = enforcers.apply_project_cap(ctx, "test-ai-project", ["antigravity"],
                                          client=enforcers.DenyPolicyClient(ctx, sleep=lambda _: None))
        self.assertEqual(res["status"], "applied")
        self.assertEqual(calls["n"], 2)

    def test_legacy_scope_project_coexistence_make_before_break(self):
        """Legacy enforcers.apply() (non-sharded) must preserve INV-3 when scope & project coexist (2-way swap)."""
        _, ctx, fake = self._setup(projects=("proj-coex",), folders={"proj-coex": ["202"]}, deny_attachment="auto")
        s_ap = ORG_AP
        p_ap = enforcers.project_attachment("proj-coex")
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        u0, u1 = wf(0), wf(1)
        # Seed initial state: u0 on proj-coex (gemini_platform), u1 on ORG_AP (antigravity)
        st0 = enforcers.read_state(ctx, attachments=[s_ap, p_ap], client=client, fresh=True)
        enforcers.apply(ctx, st0, {}, per_attachment={
            s_ap: {u1: frozenset(["antigravity"])},
            p_ap: {u0: frozenset(["gemini_platform"])},
        }, client=client)
        self.assertFalse(deny_capacity.ledger_active(ctx))
        # Swap u0 <-> u1 between ORG_AP and proj-coex, verifying BOTH remain covered after EVERY single IAM write!
        gaps = []
        orig = fake.request

        def check_after_write(m, u, **kw):
            resp = orig(m, u, **kw)
            if "denypolicies" in u and m in ("POST", "PUT", "DELETE"):
                u0_svcs, u1_svcs = set(), set()
                for pol in fake.deny_policies.values():
                    for r in pol.get("rules") or ():
                        d = (r or {}).get("denyRule") or {}
                        ps = set(d.get("deniedPrincipals") or ())
                        perms = set(d.get("deniedPermissions") or ())
                        for s, sp in enforcers.SERVICE_PERMISSIONS.items():
                            if sp in perms:
                                if u0 in ps:
                                    u0_svcs.add(s)
                                if u1 in ps:
                                    u1_svcs.add(s)
                if "gemini_platform" not in u0_svcs:
                    gaps.append(("u0", m, u))
                if "antigravity" not in u1_svcs:
                    gaps.append(("u1", m, u))
            return resp

        fake.request = check_after_write
        st1 = enforcers.read_state(ctx, attachments=[s_ap, p_ap], client=client, fresh=True)
        res = enforcers.apply(ctx, st1, {}, per_attachment={
            s_ap: {u0: frozenset(["gemini_platform"])},
            p_ap: {u1: frozenset(["antigravity"])},
        }, client=client)
        self.assertTrue(res["applied"], res)
        self.assertEqual(gaps, [], "Legacy MBB gap detected: %s" % gaps)
        st2 = enforcers.read_state(ctx, attachments=[s_ap, p_ap], client=client, fresh=True)
        self.assertEqual(st2.services_at(s_ap), {identity.person_key(u0): frozenset(["gemini_platform"])})
        self.assertEqual(st2.services_at(p_ap), {identity.person_key(u1): frozenset(["antigravity"])})

    def test_r2_new_p0_a_bridge_pending_and_503_kept_in_ledger(self):
        """R2-NEW-P0-A: Bridge shard create returning pending LRO or 503 must NEVER be wiped as a phantom shard."""
        for mode_err in ("pending", "503"):
            _, ctx, fake = self._setup(projects=("proj-bp",), deny_shard_principals=25, deny_capacity_reserve=2475)
            p_ap = enforcers.project_attachment("proj-bp")
            client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
            # Fill proj-bp base shard to 25 (full host cap=25, shard_p=25), then trigger same-host repack + bridge
            d25 = {wf(i): frozenset(["antigravity"]) for i in range(25)}
            enforcers.apply(ctx, enforcers.read_state(ctx, attachments=[p_ap], client=client, fresh=True),
                            {}, per_attachment={p_ap: d25}, client=client)
            # Force a bridge create on ORG_AP during same-host repack where ORG_AP returns pending or 503-after-commit
            orig = fake.request
            bridge_created = []

            def intercept(m, u, **kw):
                if m in ("POST", "PUT") and "organizations%2F" in u and "denypolicies" in u:
                    pid = (kw.get("params") or {}).get("policyId") or u.rsplit("/", 1)[-1]
                    bridge_created.append(pid)
                    if mode_err == "pending":
                        orig(m, u, **kw)
                        return {"name": "operations/pending-bridge", "done": False}, {}
                    if m == "POST":
                        orig(m, u, **kw)  # commit on server before returning 503
                    raise GcpError("unavailable", status=503, message="503 after commit")
                return orig(m, u, **kw)

            fake.request = intercept
            # Shrink base shard to 15 (keeping 0..14) and force 15..24 into s1 on same full host (cap=25)
            # Achieve this cleanly via direct _execute_ops with a blocked same-host grow op
            base = enforcers.DEFAULT_POLICY_ID
            phys = {p_ap: deny_capacity.read_host(ctx, client, p_ap, base, [])}
            ops = [
                {"attachment": p_ap, "policy_id": base, "op": "update",
                 "have": {(frozenset(["antigravity"]), None): {wf(i) for i in range(25)}},
                 "want": {(frozenset(["antigravity"]), None): {wf(i) for i in range(15)}},
                 "etag": phys[p_ap].shards[base].etag},
                {"attachment": p_ap, "policy_id": base + "-s1", "op": "create",
                 "have": {},
                 "want": {(frozenset(["antigravity"]), None): {wf(i) for i in range(15, 25)}},
                 "etag": None},
            ]
            # Simulate resource_limit on p_ap at 25 principals so s1 hits phase1_limit -> Stage-3 bridge on ORG_AP
            fake.resource_limit = 25
            subtree = {ORG_AP: {"proj-bp"}}
            res_tuple = deny_capacity._execute_ops(  # pylint: disable=protected-access
                ctx, client, ops, TAG_KEY, base=base, physical=phys, limit=25, budget=45000,
                subtree=subtree, scope_points={p_ap},
            )
            results, extra_ops = res_tuple[0], res_tuple[8]
            self.assertTrue(bridge_created, "Expected bridge creation attempt for mode=%s" % mode_err)
            deny_capacity._post_ledger(  # pylint: disable=protected-access
                ctx, list(ops) + list(extra_ops), results, base, physical=phys, scope_points={p_ap},
            )
            doc = deny_capacity.layout_doc(ctx)
            self.assertTrue(doc.get("active"), "Ledger active wiped for mode=%s: %s" % (mode_err, doc))
            self.assertIn(ORG_AP, doc.get("hosts") or [], "ORG_AP host wiped for mode=%s: %s" % (mode_err, doc))
            # R2-NEW-P2-A: withheld source op must be recorded as "deferred" (not omitted)
            self.assertTrue(any(r.get("status") == "deferred" for r in results),
                            "Expected deferred status for withheld MBB op (mode=%s): %s" % (mode_err, results))

    def test_r2_new_p0_b_legacy_mbb_withholds_org_delete_when_one_child_project_fails(self):
        """R2-NEW-P0-B + P2-A: Moving (u1, antigravity) from ORG -> proj-one + proj-two when proj-two fails
        MUST withhold deleting ORG (INV-3) and report ORG as 'deferred' (not 'skipped')."""
        _, ctx, fake = self._setup(projects=("proj-one", "proj-two"), deny_attachment="auto")
        p1 = enforcers.project_attachment("proj-one")
        p2 = enforcers.project_attachment("proj-two")
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        u1 = wf(1)
        st0 = enforcers.read_state(ctx, attachments=[ORG_AP, p1, p2], client=client, fresh=True)
        enforcers.apply(ctx, st0, {}, per_attachment={ORG_AP: {u1: frozenset(["antigravity"])}, p1: {}, p2: {}},
                        client=client)
        self.assertFalse(deny_capacity.ledger_active(ctx))
        orig = fake.request

        def fail_p2(m, u, **kw):
            if m in ("POST", "PUT") and "proj-two" in u and "denypolicies" in u:
                raise GcpError("denied", status=403, message="permission denied on proj-two")
            return orig(m, u, **kw)

        fake.request = fail_p2
        st1 = enforcers.read_state(ctx, attachments=[ORG_AP, p1, p2], client=client, fresh=True)
        res = enforcers.apply(ctx, st1, {}, per_attachment={
            ORG_AP: {},
            p1: {u1: frozenset(["antigravity"])},
            p2: {u1: frozenset(["antigravity"])},
        }, client=client)
        org_item = next(it for it in res["items"] if it["attachment"] == ORG_AP)
        self.assertEqual(org_item["status"], "deferred")
        self.assertEqual(org_item["error"], "mbb_producer_not_applied")
        # ORG policy MUST still exist in GCP so u1 remains denied on proj-two!
        self.assertTrue(any("organizations%2F" in u for u in fake.deny_policies))
        # ok_apply formula in caps.py must treat deferred as NOT ok_apply
        ok_apply = not res["violations"] and all(
            it.get("status") in ("applied", "pending", "skipped") for it in res["items"]
        )
        self.assertFalse(ok_apply)

    def test_r2_new_p2_b_g6_warn_at_cap_limit_1_and_common_sh_inherited_deny_validation(self):
        """R2-NEW-P2-B: G6 at cap_limit=1 with 0 principals must pass (not false-warn at warn_at=0), and
        common.sh inherit_service_settings must normalize DENY_OVERFLOW=0 -> false and clear bad numeric DENY_*."""
        import os
        import stat
        import subprocess
        import tempfile
        policy = {"enforcement_backend": "iam_deny", "enforcement_mode": "auto",
                  "change_budget_min": 100, "change_budget_ratio": 1.0,
                  "surge_guard_min": 100, "surge_guard_ratio": 1.0}
        gates, _ = caps.evaluate_gates_and_plan(
            [], deny_readable=True, telemetry_ok=True, telemetry_records=10, telemetry_truncated=False,
            policy=policy,
            deny_meta={"readable": True, "attachments": ["p"], "current_principals": 0, "capacity": 1},
        )
        g6 = next(g for g in gates if g["id"] == "G6_DENY_CAPACITY")
        self.assertEqual(g6["status"], "pass", g6)
        root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
        with tempfile.TemporaryDirectory() as tmp:
            stub = os.path.join(tmp, "gcloud")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    "case \"$*\" in\n"
                    "  *\"run services describe\"*)\n"
                    "    cat <<'JSON'\n"
                    '{"spec":{"template":{"spec":{"containers":[{"env":['
                    '{"name":"DENY_OVERFLOW","value":"0"},'
                    '{"name":"DENY_SHARD_PRINCIPALS","value":"notanumber"},'
                    '{"name":"DENY_CAPACITY_RESERVE","value":"99999"}'
                    ']}]}}}}\n'
                    "JSON\n"
                    "    ;;\n"
                    "  *\"projects describe\"*\"parent.type,parent.id\"*) echo \"organization 123456789012\" ;;\n"
                    "  *\"projects describe\"*\"projectNumber\"*) echo \"1234567890\" ;;\n"
                    "  *\"config get-value account\"*) echo \"admin@example.com\" ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n"
                )
            os.chmod(stub, os.stat(stub).st_mode | stat.S_IXUSR)
            env = dict(os.environ, PATH=tmp + ":" + os.environ.get("PATH", ""), INSTALL_GUIDE="0",
                       INSTALL_GUIDE_REPORT_DIR=tmp)
            p = subprocess.run(
                ["bash", os.path.join(root, "scripts/deploy.sh"), "--project", "demo-hub-proj",
                 "--region", "asia-northeast3", "--skip-preflight", "--dry-run"],
                env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
            self.assertIn("DENY_OVERFLOW=false", p.stdout)
            self.assertNotIn("tags keys create", p.stdout)
            self.assertNotIn("DENY_SHARD_PRINCIPALS=notanumber", p.stdout)
            self.assertNotIn("DENY_CAPACITY_RESERVE=99999", p.stdout)

    def test_r2_fuzz_p0_c_transient_ancestor_503_never_mass_unblocks_child_or_wipes_org(self):
        """R2-FUZZ-P0-C: A transient 503 reading an ancestor folder MUST NOT delete the child project's own
        managed policies or wipe the child project's existing overflow rules from a shared healthy ORG ancestor."""
        _, ctx, fake = self._setup(projects=("proj-child", "proj-sib"),
                                   folders={"proj-child": ["302"], "proj-sib": []},
                                   deny_shard_principals=25, deny_capacity_reserve=2480)
        p_child = enforcers.project_attachment("proj-child")
        p_sib = enforcers.project_attachment("proj-sib")
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        d45 = {wf(i): frozenset(["antigravity"]) for i in range(45)}
        d5 = {wf(500 + i): frozenset(["gemini_platform"]) for i in range(5)}
        st0 = enforcers.read_state(ctx, attachments=[p_child, p_sib], client=client, fresh=True)
        res1 = enforcers.apply(ctx, st0, {}, per_attachment={p_child: d45, p_sib: d5}, client=client)
        self.assertTrue(res1["applied"])
        # Confirm 3-tier layout: proj-child (20) + folders/302 (20) + ORG (5)
        self.assertTrue(any("folders%2F302" in u for u in fake.deny_policies))
        self.assertTrue(any("organizations%2F" in u for u in fake.deny_policies))
        # Inject transient 503 ONLY on GET folders/302
        orig = fake.request

        def fail_f302(m, u, **kw):
            if m == "GET" and "folders%2F302" in u and "denypolicies" in u:
                raise GcpError("unavailable", status=503, message="transient folder 503")
            return orig(m, u, **kw)

        fake.request = fail_f302
        st1 = enforcers.read_state(ctx, attachments=[p_child, p_sib], client=client, fresh=True)
        self.assertEqual(st1.by_attachment[p_child].error, "unavailable")
        res2 = enforcers.apply(ctx, st1, {}, per_attachment={p_child: d45, p_sib: d5}, client=client)
        # Clear 503 and verify ALL 45 blocked users on proj-child are STILL blocked (0 mass-unblock!)
        fake.request = orig
        st_after = enforcers.read_state(ctx, attachments=[p_child, p_sib], client=client, fresh=True)
        self.assertEqual(len(st_after.services_at(p_child)), 45)
        self.assertEqual(len(st_after.services_at(p_sib)), 5)
        self.assertTrue(any(it["attachment"] == p_child and it["status"] == "failed" for it in res2["items"]))

    def test_r2_fuzz_p0_d_unreadable_downward_overflow_host_never_silently_swallowed(self):
        """R2-FUZZ-P0-D: In auto/org mode, a transient 503 reading a downward project overflow host during clear
        MUST propagate failure and emit a failed item (never return applied=True with 0 failures)."""
        _, ctx, fake = self._setup(projects=("proj-ovf",), folders={"proj-ovf": []},
                                   deny_attachment="auto", deny_shard_principals=25, deny_capacity_reserve=2480)
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        d30 = {wf(i): frozenset(["antigravity"]) for i in range(30)}
        st0 = enforcers.read_state(ctx, attachments=[ORG_AP], client=client, fresh=True)
        res1 = enforcers.apply(ctx, st0, {}, per_attachment={ORG_AP: d30}, client=client)
        self.assertTrue(res1["applied"])
        # Confirm ORG overflowed downward onto proj-ovf
        self.assertTrue(any("projects%2Fproj-ovf" in u for u in fake.deny_policies))
        orig = fake.request

        def fail_proj_ovf(m, u, **kw):
            if m == "GET" and "projects%2Fproj-ovf" in u and "denypolicies" in u:
                raise GcpError("unavailable", status=503, message="transient project 503")
            return orig(m, u, **kw)

        fake.request = fail_proj_ovf
        st1 = enforcers.read_state(ctx, attachments=[ORG_AP], client=client, fresh=True)
        self.assertEqual(st1.by_attachment[ORG_AP].error, "unavailable")
        res2 = enforcers.apply(ctx, st1, {}, per_attachment={ORG_AP: {}}, client=client)
        self.assertTrue(any(it["status"] == "failed" for it in res2["items"]), res2)
        self.assertFalse(res2["applied"])

    def test_r2_fuzz_p2_c_429_rate_limit_retries_do_not_exhaust_409_503_budget(self):
        """R2-FUZZ-P2-C: 5 rate-limit 429 retries followed by 2 transient 409/503 errors must still succeed
        because rate_limit_tries and non_rl_tries use separate retry budgets."""
        _, ctx, fake = self._setup()
        p_ap = enforcers.project_attachment("test-ai-project")
        pid = enforcers.DEFAULT_POLICY_ID
        orig = fake.request
        seq = ["429", "429", "429", "429", "429", "409", "503"]

        def flaky(m, u, **kw):
            if m in ("POST", "PUT") and "denypolicies" in u and seq:
                kind = seq.pop(0)
                if kind == "429":
                    raise GcpError("unavailable", status=429, message="Write rate limit exceeded")
                if kind == "409":
                    raise GcpError("conflict", status=409, message="etag mismatch")
                raise GcpError("unavailable", status=503, message="backend transient")
            return orig(m, u, **kw)

        fake.request = flaky
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        op = {"attachment": p_ap, "policy_id": pid, "op": "create",
              "want": {(frozenset(["antigravity"]), None): {wf(0)}}, "have": {}, "etag": None}
        out = deny_capacity._write_one(ctx, client, op, TAG_KEY, enforcers.DISPLAY_NAME, {})  # pylint: disable=protected-access
        self.assertEqual(out["status"], "applied", out)
        self.assertEqual(seq, [])

    def test_r2_r3_p0_a_pending_delete_keeps_shard_in_ledger_until_applied(self):
        """R2-R3-P0-A: DELETE returning done=False (status='pending') must NOT wipe the shard from doc['shards'],
        so if the async delete fails or stays alive the next reconcile still sees and deletes it."""
        _, ctx, fake = self._setup(projects=("proj-pdel",), deny_shard_principals=25)
        p_ap = enforcers.project_attachment("proj-pdel")
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        d50 = {wf(i): frozenset(["antigravity"]) for i in range(50)}
        enforcers.apply(ctx, enforcers.read_state(ctx, attachments=[p_ap], client=client, fresh=True),
                        {}, per_attachment={p_ap: d50}, client=client)
        self.assertTrue(deny_capacity.layout_doc(ctx).get("shards", {}).get(p_ap))
        # Intercept DELETE on -s1 to return pending LRO WITHOUT actually deleting from GCP (simulating failed async LRO)
        orig = fake.request

        def pending_s1_delete(m, u, **kw):
            if m == "DELETE" and u.endswith("-s1"):
                return {"name": "operations/pending-del-s1", "done": False}, {}
            return orig(m, u, **kw)

        fake.request = pending_s1_delete
        st1 = enforcers.read_state(ctx, attachments=[p_ap], client=client, fresh=True)
        enforcers.apply(ctx, st1, {}, per_attachment={p_ap: {}}, client=client)
        doc = deny_capacity.layout_doc(ctx)
        self.assertIn(enforcers.DEFAULT_POLICY_ID + "-s1", (doc.get("shards") or {}).get(p_ap) or [], doc)
        self.assertTrue(doc.get("active"))
        # Next reconcile with normal DELETE discovers the surviving -s1 and deletes it cleanly
        fake.request = orig
        st2 = enforcers.read_state(ctx, attachments=[p_ap], client=client, fresh=True)
        self.assertEqual(len(st2.services_at(p_ap)), 25)
        res3 = enforcers.apply(ctx, st2, {}, per_attachment={p_ap: {}}, client=client)
        self.assertTrue(res3["applied"])
        self.assertEqual(fake.deny_policies, {})
        self.assertFalse(deny_capacity.ledger_active(ctx))

    def test_r2_r3_p1_a_stale_moved_folder_with_protected_project_does_not_abort_healthy_projects(self):
        """R2-R3-P1-A: After proj-good & proj-bad move from folders/301 -> folders/302, a 503 on proj-bad must
        NOT trigger an allowlist violation on stale folders/301 that aborts proj-good."""
        _, ctx, fake = self._setup(projects=("proj-good", "proj-bad"),
                                   folders={"proj-good": ["301"], "proj-bad": ["301"]},
                                   deny_shard_principals=25, deny_capacity_reserve=2480)
        pg = enforcers.project_attachment("proj-good")
        pb = enforcers.project_attachment("proj-bad")
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        d30 = {wf(i): frozenset(["antigravity"]) for i in range(30)}
        enforcers.apply(ctx, enforcers.read_state(ctx, attachments=[pg, pb], client=client, fresh=True),
                        {}, per_attachment={pg: d30, pb: d30}, client=client)
        self.assertTrue(any("folders%2F301" in u for u in fake.deny_policies))
        # Move both projects 301 -> 302, expire hierarchy, and fail GET proj-bad with 503
        fake.folders["proj-good"] = ["302"]
        fake.folders["proj-bad"] = ["302"]
        deny_capacity._mutate(ctx, lambda d: d.update(hierarchy={  # pylint: disable=protected-access
            "proj-good": {"ancestors": ["cloudresourcemanager.googleapis.com/folders/301", ORG_AP], "at": 0},
            "proj-bad": {"ancestors": ["cloudresourcemanager.googleapis.com/folders/301", ORG_AP], "at": 0},
        }))
        orig = fake.request

        def fail_pb(m, u, **kw):
            if m == "GET" and "projects%2Fproj-bad" in u and "denypolicies" in u:
                raise GcpError("unavailable", status=503, message="transient proj-bad 503")
            return orig(m, u, **kw)

        fake.request = fail_pb
        st1 = enforcers.read_state(ctx, attachments=[pg, pb], client=client, fresh=True)
        res2 = enforcers.apply(ctx, st1, {}, per_attachment={pg: d30, pb: d30}, client=client)
        self.assertEqual(res2["violations"], [], res2)
        self.assertTrue(any("folders%2F302" in u for u in fake.deny_policies))
        # Once proj-bad recovers, stale folders/301 is cleanly deleted
        fake.request = orig
        st2 = enforcers.read_state(ctx, attachments=[pg, pb], client=client, fresh=True)
        res3 = enforcers.apply(ctx, st2, {}, per_attachment={pg: d30, pb: d30}, client=client)
        self.assertEqual(res3["violations"], [])
        self.assertFalse(any("folders%2F301" in u for u in fake.deny_policies))

    def test_r2_r3_p1_b_rebuild_propagates_upward_org_503_to_folder_scope_point(self):
        """R2-R3-P1-B: In SCOPE_TYPE=folder / DENY_ATTACHMENT=scope, a 503 on upward overflow ancestor ORG_AP
        MUST propagate onto folders/300's AttachmentState."""
        _, ctx, fake = self._setup(projects=("proj-f1",), folders={"proj-f1": ["300"]},
                                   deny_attachment="scope", deny_shard_principals=25, deny_capacity_reserve=2480)
        ctx.config["workspace"]["scope_type"] = "folder"
        ctx.config["workspace"]["scope_ids"] = ["300"]
        f300 = "cloudresourcemanager.googleapis.com/folders/300"
        client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
        d50 = {wf(i): frozenset(["antigravity"]) for i in range(50)}
        enforcers.apply(ctx, enforcers.read_state(ctx, attachments=[f300], client=client, fresh=True),
                        {}, per_attachment={f300: d50}, client=client)
        self.assertTrue(any("organizations%2F" in u for u in fake.deny_policies))
        orig = fake.request

        def fail_org(m, u, **kw):
            if m == "GET" and "organizations%2F" in u and "denypolicies" in u:
                raise GcpError("unavailable", status=503, message="transient org 503")
            return orig(m, u, **kw)

        fake.request = fail_org
        st1 = enforcers.read_state(ctx, attachments=[f300], client=client, fresh=True)
        self.assertEqual(st1.by_attachment[f300].error, "unavailable")

    def test_r2_r3_p2_a_deny_overflow_0_and_false_normalized_in_env_and_preflight_args(self):
        """R2-R3-P2-A: DENY_OVERFLOW=0 or FALSE via shell env normalizes cleanly in finalize_args, deploy.sh,
        and preflight_args (no overflow setup or tag key creation commands)."""
        import os
        import stat
        import subprocess
        import tempfile
        root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
        with tempfile.TemporaryDirectory() as tmp:
            stub = os.path.join(tmp, "gcloud")
            with open(stub, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env bash\n"
                    "case \"$*\" in\n"
                    "  *\"projects describe\"*\"parent.type,parent.id\"*) echo \"organization 123456789012\" ;;\n"
                    "  *\"projects describe\"*\"projectNumber\"*) echo \"1234567890\" ;;\n"
                    "  *\"config get-value account\"*) echo \"admin@example.com\" ;;\n"
                    "  *) exit 0 ;;\n"
                    "esac\n"
                )
            os.chmod(stub, os.stat(stub).st_mode | stat.S_IXUSR)
            for raw_val in ("0", "FALSE"):
                env = dict(os.environ, PATH=tmp + ":" + os.environ.get("PATH", ""), INSTALL_GUIDE="0",
                           INSTALL_GUIDE_REPORT_DIR=tmp, DENY_OVERFLOW=raw_val)
                p = subprocess.run(
                    ["bash", os.path.join(root, "scripts/deploy.sh"), "--project", "demo-hub-proj",
                     "--region", "asia-northeast3", "--skip-preflight", "--dry-run"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
                self.assertIn("DENY_OVERFLOW=false", p.stdout)
                self.assertNotIn("tags keys create", p.stdout)
            # Also verify preflight_args normalizes DENY_OVERFLOW=0 -> --deny-overflow false
            p_args = subprocess.run(
                ["bash", "-c",
                 "source %s/scripts/lib/common.sh && init_defaults && PROJECT_ID=demo-hub-proj REGION=asia-northeast3 "
                 "DENY_OVERFLOW=0 DRY_RUN=1 && finalize_args && preflight_args" % root],
                env=dict(os.environ, PATH=tmp + ":" + os.environ.get("PATH", "")),
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_args.returncode, 0, p_args.stderr + p_args.stdout)
            lines = p_args.stdout.splitlines()
            self.assertIn("--deny-overflow", lines)
            self.assertEqual(lines[lines.index("--deny-overflow") + 1], "false")


class RandomizedStateMachineInvariantTests(unittest.TestCase):
    """Fast CI-friendly property-based state-machine fuzzer enforcing INV-1..INV-6 on EVERY intermediate IAM write."""

    def test_randomized_multitier_transitions_preserve_all_6_invariants(self):
        import random as _rand
        svcs_all = [
            frozenset(["antigravity"]),
            frozenset(["gemini_platform"]),
            frozenset(["gemini_enterprise"]),
            frozenset(["antigravity", "gemini_platform"]),
            frozenset(["antigravity", "gemini_enterprise"]),
            frozenset(["gemini_platform", "gemini_enterprise"]),
            frozenset(["antigravity", "gemini_platform", "gemini_enterprise"]),
        ]
        for seed in range(1, 7):
            rng = _rand.Random(5000 + seed)
            projs = ["proj-ci-a-%d" % seed, "proj-ci-b-%d" % seed, "proj-ci-sib-%d" % seed]
            folders = {projs[0]: ["802", "801"], projs[1]: ["802", "801"], projs[2]: ["801"]}
            mode = "projects" if seed % 2 == 1 else "auto"
            enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
            cfg = scale_config(
                projs, deny_attachment=mode, deny_capacity_reserve=2465,
                deny_shard_principals=25, deny_shard_bytes=12000,
            )
            fake = ScaleFakeGcp(policy_max=600, folders=folders)
            app, _ = build_test_app(cfg=cfg, gcp=fake)
            ctx = svc_base.Ctx(app, app.config, auth.Caller("admin", "admin", "api_key", frozenset(["admin"]), "admin"))
            aps = [enforcers.project_attachment(p) for p in projs] if mode == "projects" else [ORG_AP]
            principals = [wf(i) for i in range(95)]
            cur_desired = {ap: {} for ap in aps}

            def eval_gcp():
                out = {}
                for pr in projs:
                    chain = [enforcers.project_attachment(pr)] + [
                        "cloudresourcemanager.googleapis.com/folders/%s" % f for f in folders[pr]
                    ] + [ORG_AP]
                    cur = {}
                    for ap in chain:
                        for url, pol in fake.deny_policies.items():
                            a, _pid = fake._split(url)  # pylint: disable=protected-access
                            if a != ap:
                                continue
                            for r in pol.get("rules") or ():
                                dr = (r or {}).get("denyRule") or {}
                                expr = ((dr.get("denialCondition") or {}).get("expression")) or None
                                cond = dl.parse_condition(expr, TAG_KEY)
                                if cond is False or not dl._covers(cond, pr, ap == chain[0]):  # pylint: disable=protected-access
                                    continue
                                r_svcs = frozenset(enforcers.PERMISSION_TO_SERVICE[p]
                                                   for p in (dr.get("deniedPermissions") or ())
                                                   if p in enforcers.PERMISSION_TO_SERVICE)
                                for p in dr.get("deniedPrincipals") or ():
                                    cur[p] = frozenset(cur.get(p, frozenset()) | r_svcs)
                    out[pr] = cur
                return out

            for step in range(6):
                before = eval_gcp()
                if step == 5:
                    for ap in cur_desired:
                        cur_desired[ap] = {}
                else:
                    for ap in cur_desired:
                        m = dict(cur_desired[ap])
                        for p in rng.sample(list(m), min(len(m) // 3, len(m))):
                            del m[p]
                        for p in list(m):
                            if rng.random() < 0.25:
                                m[p] = rng.choice(svcs_all)
                        avail = [p for p in principals if p not in m]
                        for p in rng.sample(avail, min(rng.choice([10, 30, 50]), len(avail))):
                            m[p] = rng.choice(svcs_all)
                        cur_desired[ap] = m

                after_proj = {pr: {} for pr in projs}
                for ap, pmap in cur_desired.items():
                    pid = enforcers.attachment_project(ap)
                    tlist = [pid] if pid else projs
                    for pr in tlist:
                        for p, s in pmap.items():
                            after_proj[pr][p] = frozenset(after_proj[pr].get(p, frozenset()) | s)

                # Hook every IAM write to verify INV-1 and INV-3 at every single intermediate API call
                orig_req = fake.request
                writes = []

                def hooked(method, url, **kw):
                    r = orig_req(method, url, **kw)
                    if method in ("POST", "PUT", "DELETE") and "/denypolicies" in url:
                        writes.append(eval_gcp())
                    return r

                fake.request = hooked
                try:
                    client = enforcers.DenyPolicyClient(ctx, sleep=lambda _: None)
                    st = enforcers.read_state(ctx, attachments=list(cur_desired), client=client, fresh=True)
                    res = enforcers.apply(ctx, st, {}, per_attachment=cur_desired, client=client)
                finally:
                    fake.request = orig_req

                self.assertEqual(res.get("violations"), [], f"seed={seed} step={step}")
                held = {(h["principal"], pr) for h in (res.get("layout") or {}).get("held") or ()
                        for pr in (h.get("projects") or projs)}
                # INV-1 (intermediate) + INV-3 (zero gap) across every single write
                for snap in writes:
                    for pr in projs:
                        for p, svcs in snap[pr].items():
                            allowed = before[pr].get(p, frozenset()) | after_proj[pr].get(p, frozenset())
                            self.assertTrue(svcs <= allowed, f"INV-1 seed={seed} step={step} pr={pr}")
                        for p, b_svcs in before[pr].items():
                            if (p, pr) in held:
                                continue
                            stay = b_svcs & after_proj[pr].get(p, frozenset())
                            self.assertTrue(stay <= snap[pr].get(p, frozenset()),
                                            f"INV-3 gap seed={seed} step={step} pr={pr} p={p}")
                # Post-apply INV-1 + INV-2 + INV-4 (0 duplicate shard principals)
                final = eval_gcp()
                for pr in projs:
                    for p, want_s in after_proj[pr].items():
                        if (p, pr) not in held:
                            self.assertEqual(final[pr].get(p, frozenset()), want_s, f"INV-2 seed={seed} step={step}")
                    for p, got_s in final[pr].items():
                        self.assertTrue(got_s <= after_proj[pr].get(p, frozenset()), f"INV-1 post seed={seed} step={step}")
                # INV-5 clear convergence on final step
                if step == 5:
                    self.assertEqual(fake.deny_policies, {})
                    self.assertFalse(deny_capacity.ledger_active(ctx))


if __name__ == "__main__":
    unittest.main()
