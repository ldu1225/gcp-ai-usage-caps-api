"""Regression unit tests for Release 3 functional defects in Caps API (DEF-03, DEF-05, DEF-07)."""

from __future__ import annotations

import os
import unittest

import yaml

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import LiveTestServer, build_test_app, make_test_config
from usage_caps_api import config

ADMIN = "gcpai_boot_secret_1234567890"
HUB = "test-ai-project"
SPOKE = "team-b-project"


def _load_openapi() -> dict:
    with open(os.path.join(config.repo_root(), "openapi.yaml"), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _resolve(spec: dict, schema: dict) -> dict:
    if not isinstance(schema, dict):
        return schema
    if "$ref" in schema:
        cur = spec
        for part in schema["$ref"].lstrip("#/").split("/"):
            cur = cur[part]
        return _resolve(spec, cur)
    if "allOf" in schema:
        merged = {"type": "object", "properties": {}}
        for sub in schema["allOf"]:
            r = _resolve(spec, sub)
            if isinstance(r, dict):
                merged["properties"].update(r.get("properties") or {})
                for k in ("required", "additionalProperties"):
                    if k in r:
                        merged[k] = r[k]
        return merged
    return schema


def _validate_against_schema(spec: dict, value, schema: dict, path: str = "$") -> tuple[list[str], list[str]]:
    s = _resolve(spec, schema)
    errs: list[str] = []
    undoc: list[str] = []
    if not isinstance(s, dict):
        return errs, undoc
    if "oneOf" in s:
        sub_errs = []
        for cand in s["oneOf"]:
            ce, cu = _validate_against_schema(spec, value, cand, path)
            if not ce:
                return [], cu
            sub_errs.append(ce)
        return [f"{path}: matches none of oneOf ({sub_errs})"], []
    t = s.get("type")
    if t is not None:
        allowed = t if isinstance(t, list) else [t]

        def _matches(v, tp: str) -> bool:
            if tp == "null":
                return v is None
            if tp == "boolean":
                return isinstance(v, bool)
            if tp == "integer":
                return isinstance(v, int) and not isinstance(v, bool)
            if tp == "number":
                return isinstance(v, (int, float)) and not isinstance(v, bool)
            if tp == "string":
                return isinstance(v, str)
            if tp == "array":
                return isinstance(v, list)
            if tp == "object":
                return isinstance(v, dict)
            return True

        if not any(_matches(value, tp) for tp in allowed):
            return [f"{path}: type {type(value).__name__} not in {allowed}"], []
    if "enum" in s and value not in s["enum"]:
        errs.append(f"{path}: value {value!r} not in enum {s['enum']}")
    if isinstance(value, dict):
        props = s.get("properties")
        if props:
            for k, v in value.items():
                if k in props:
                    ce, cu = _validate_against_schema(spec, v, props[k], f"{path}.{k}")
                    errs.extend(ce)
                    undoc.extend(cu)
                elif not s.get("additionalProperties"):
                    undoc.append(f"{path}.{k}")
    elif isinstance(value, list) and "items" in s:
        for i, item in enumerate(value):
            ce, cu = _validate_against_schema(spec, item, s["items"], f"{path}[{i}]")
            errs.extend(ce)
            undoc.extend(cu)
    return errs, undoc


class CapsFunctionalDefectsTests(unittest.TestCase):
    def test_def03_per_project_block_exposes_effective_blocked_services_union(self):
        cfg = make_test_config(
            workspace={"projects": [SPOKE]},
            caps={"cap_scope": "per_project", "enforcement_mode": "auto"},
        )
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        with LiveTestServer(app) as srv:
            st, blk, _ = srv.request(
                "POST", "/v1/users/alice%40company.com/block",
                body={"projects": [SPOKE], "services": ["gemini_platform"], "reason": "per-project-def03"},
                token=ADMIN,
            )
            self.assertEqual(st, 200, blk)

            st, cap, _ = srv.request("GET", "/v1/caps/users/alice%40company.com?fresh=true", token=ADMIN)
            self.assertEqual(st, 200, cap)
            self.assertEqual(cap["status_scope"], "projects")
            self.assertEqual(cap["blocked_services"], [])
            self.assertEqual(cap["blocked_projects"], {SPOKE: ["gemini_platform"]})
            self.assertEqual(cap["effective_blocked_services"], ["gemini_platform"])

            # Unseen user fallback also exposes empty effective_blocked_services
            st, nobody, _ = srv.request("GET", "/v1/caps/users/nobody%40company.com", token=ADMIN)
            self.assertEqual(st, 200, nobody)
            self.assertEqual(nobody["effective_blocked_services"], [])

    def test_def05_default_model_rule_response_validates_against_openapi_schema(self):
        spec = _load_openapi()
        schema = spec["paths"]["/v1/model-rules/default"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
        app, _ = build_test_app(gcp=GovernanceFakeGcp())
        with LiveTestServer(app) as srv:
            st, put_body, _ = srv.request(
                "PUT", "/v1/model-rules/default",
                body={
                    "mode": "deny_list",
                    "models": ["qa-r3-nonexistent-model"],
                    "on_violation": "notify",
                    "note": "def05",
                },
                token=ADMIN,
            )
            self.assertEqual(st, 200, put_body)

            st, get_body, _ = srv.request("GET", "/v1/model-rules/default", token=ADMIN)
            self.assertEqual(st, 200, get_body)
            self.assertIsNone(get_body["rule"]["block_minutes"])
            self.assertIsNone(get_body["rule"]["block_services"])
            self.assertIsNone(get_body["rule"]["until"])

            errs, undoc = _validate_against_schema(spec, get_body, schema)
            self.assertEqual(errs, [], f"Schema errors: {errs}")
            self.assertEqual(undoc, [], f"Undocumented keys: {undoc}")

    def test_def07_openapi_documents_cancel_errors_and_v16_response_fields(self):
        spec = _load_openapi()
        # 1) /v1/quota-requests/{request_id}/cancel documents 400, 404, 409, default
        cancel_resps = spec["paths"]["/v1/quota-requests/{request_id}/cancel"]["post"]["responses"]
        for code in ("200", "400", "404", "409", "default"):
            self.assertIn(code, cancel_resps, f"Missing response {code} on cancel endpoint")

        # 2) Schema property checks for previously undocumented v1.6.x response keys
        schemas = spec["components"]["schemas"]
        health_props = spec["paths"]["/v1/health"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertTrue({"storage", "enforcement", "spend_caps_enabled"}.issubset(health_props))

        policy_props = schemas["CapPolicy"]["properties"]
        self.assertTrue({
            "change_budget_min", "change_budget_ratio", "surge_guard_min",
            "surge_guard_ratio", "enforcement_latency_hint_seconds", "enforcement_latency",
        }.issubset(policy_props))

        caps_users_props = spec["paths"]["/v1/caps/users"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertIn("deny_read", caps_users_props)

        user_cap_props = schemas["UserCap"]["properties"]
        self.assertTrue({"object", "period", "warnings", "effective_blocked_services"}.issubset(user_cap_props))

        by_model_props = schemas["UserUsage"]["properties"]["by_model"]["items"]["properties"]
        self.assertTrue({"cache_write_tokens", "thoughts_tokens"}.issubset(by_model_props))

        uproj_item_props = spec["paths"]["/v1/users/{email}/projects"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["data"]["items"]["properties"]
        self.assertTrue({
            "input_tokens", "output_tokens", "cached_tokens",
            "cache_write_tokens", "thoughts_tokens", "cost_partial",
        }.issubset(uproj_item_props))

        self.assertTrue({"categories", "scope", "duration_ms"}.issubset(schemas["ReadinessReport"]["properties"]))

        gblock_props = spec["paths"]["/v1/groups/{group_id}/block"]["post"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertTrue({"status", "blocked_services", "projects", "scope", "reason", "until"}.issubset(gblock_props))

        gsync_props = spec["paths"]["/v1/groups/{group_id}/sync"]["post"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertTrue({"object", "group", "reason"}.issubset(gsync_props))

        self.assertIn("enforcement", schemas["Group"]["properties"])
        self.assertIn("path_id", schemas["GeminiEnterpriseApp"]["properties"])
        self.assertTrue({"created_by", "metric_kind"}.issubset(schemas["QuotaRequest"]["properties"]))
        self.assertIn("created_by", schemas["Operation"]["properties"])
        self.assertIn("detail", schemas["ModelAccessChange"]["properties"])
        self.assertIn("detail", schemas["VertexLoggingStatus"]["properties"])

        capab_props = spec["paths"]["/v1/projects/{project_id}/capabilities"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertIn("generated_at", capab_props)

        msync_props = spec["paths"]["/v1/models/sync"]["post"]["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        self.assertIn("object", msync_props)

        # 3) Live endpoint responses validate cleanly against updated OpenAPI schemas
        app, _ = build_test_app(gcp=GovernanceFakeGcp())
        with LiveTestServer(app) as srv:
            for method, path, tpl in (
                ("GET", "/v1/health", "/v1/health"),
                ("GET", "/v1/caps/policy", "/v1/caps/policy"),
                ("GET", "/v1/caps/users", "/v1/caps/users"),
                ("GET", "/v1/caps/users/alice%40company.com", "/v1/caps/users/{email}"),
            ):
                st, body, _ = srv.request(method, path, token=ADMIN)
                self.assertEqual(st, 200, (path, body))
                schema = spec["paths"][tpl][method.lower()]["responses"]["200"]["content"]["application/json"]["schema"]
                errs, undoc = _validate_against_schema(spec, body, schema)
                self.assertEqual(errs, [], f"{path} schema errors: {errs}")
                self.assertEqual(undoc, [], f"{path} undocumented keys: {undoc}")


if __name__ == "__main__":
    unittest.main()
