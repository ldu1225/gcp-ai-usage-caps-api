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
        app, ctx, fake = self._setup(policy_max=260, deny_shard_principals=400)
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
        app2, _ = build_test_app(cfg=scale_config(deny_shard_principals=400), gcp=fake2)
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
        app, ctx, fake = self._setup()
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
        # P2-2: folder scope estimated_capacity with empty hierarchy counts folder + child + org = 7,500
        _, ctx_empty, _ = self._setup(projects=("proj-in",), folders={}, deny_attachment="scope")
        ctx_empty.config["workspace"]["scope_type"] = "folder"
        ctx_empty.config["workspace"]["scope_ids"] = ["555"]
        self.assertEqual(deny_capacity.estimated_capacity(ctx_empty, FOLDER_AP), 7500)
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
        app, ctx, fake = self._setup()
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
        app, ctx, fake = self._setup(deny_resource_bytes=350000)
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
        app, ctx, fake = self._setup(policy_max=480, deny_shard_principals=650, deny_shard_bytes=200000)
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
        app, ctx, fake = self._setup()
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
        #    person_key normalizes mixed-case Workforce subjects for deduplicated logical matching.
        self.assertEqual(
            identity.deny_principal("Alice.Smith@Corp.EXAMPLE"),
            identity.deny_principal("alice.smith@corp.example"),
        )
        self.assertEqual(
            identity.deny_principal("principal://iam.googleapis.com/locations/global/workforcePools/CORP/subject/oid-1"),
            identity.deny_principal("principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/oid-1"),
        )
        self.assertEqual(
            identity.person_key(WF + "AbCd-0001"),
            identity.person_key(WF + "abcd-0001"),
        )

        # 3. Rule count > IAM_RESOURCE_RULE_LIMIT (500) -> clean invariant violation, 0 writes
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
            res_r = deny_capacity.apply_layout(
                ctx_r, enforcers.read_state(ctx_r), {},
                {enforcers.project_attachment("test-ai-project"): {wf(0): frozenset(["antigravity"])}},
                dry_run=False, client=enforcers.DenyPolicyClient(ctx_r),
            )
        self.assertFalse(res_r["applied"])
        self.assertTrue(any("exceed the IAM limit of 500" in v for v in res_r["violations"]), res_r["violations"])
        self.assertEqual(fake_r.write_log, [])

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
        self.assertIn('role    = "roles/resourcemanager.tagViewer"', tf)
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


if __name__ == "__main__":
    unittest.main()
