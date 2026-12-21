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
from usage_caps_api import auth, identity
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
    def __init__(self, *, policy_max: int = 845, resource_limit: int = 2500, folders=None):
        super().__init__()
        self.policy_max = policy_max
        self.resource_limit = resource_limit
        self.write_log: list[tuple[str, str, str]] = []   # (method, attachment, policy id)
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
            if after > self.resource_limit:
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
                raise GcpError("not_found", status=404, message="no key")
            return {"name": "tagKeys/999", "namespacedName": TAG_KEY}, {}
        if url.endswith("/v3/tagKeys") and method == "POST":
            self.tag_key_exists = True
            return {"done": True, "response": {"name": "tagKeys/999"}}, {}
        if "/v3/tagValues/namespaced" in url:
            name = (params or {}).get("name")
            if name not in self.tag_values:
                raise GcpError("not_found", status=404, message="no value")
            return {"name": self.tag_values[name]}, {}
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


if __name__ == "__main__":
    unittest.main()
