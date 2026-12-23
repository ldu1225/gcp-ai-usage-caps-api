"""Enterprise org-scale (50-500+ projects) P0/P1 regression tests.

Covers:
- P0-1: IAM Deny 300-project 429 storm & write blast guard (`deny_attachment == "scope"` skips all_projects fan-out;
        `deny_attachment == "projects"` with >25 projects restricts reads/writes to hub + explicit managed_projects +
        active project caps/rules), 15s degraded TTL when `not deny_ok` (stops infinite self-DDoS while preserving G1
        fail & live enforcement bypass), and `usage_events.TRACKER.snapshot()` reusing the 60s `caps_status` cache.
- P0-2: Cloud Logging `entries:list` fan-out guard (skipped when >15 projects OR central multi-project/org BQ sink
        active; valid empty BQ result `[]` never triggers Cloud Logging fallback).
- P1-1: `scripts/prepare.sh --scope-type organization --aggregated-sink` skips duplicate hub BQ sink AND skips
        per-project API/logging mutations on auto-discovered org projects (touches hub + explicit `--managed-projects`).
- P1-2: Central org-aggregated BigQuery queries omit the truncated 300-ID `IN (...)` allowlist (apply `NOT IN` only for
        configured `excluded_projects`, keep single-project `?project=` filtering).
- P1-3: BigQuery `_PARTITIONTIME` pruning includes both lower (`TIMESTAMP_TRUNC`) and upper (`INTERVAL 3 DAY`) bounds.
- P1-4: `SchemaRegistry.list_tables` prefers plain partitioned tables over legacy date shards (`*_YYYYMMDD`).
- P1-5: Bulk `POST /v1/quota-requests` (`projects: ["*"]`) and synchronous readiness default to 25 projects
        (configurable).
"""

from __future__ import annotations

import datetime as dt
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from tests.unit.governance_fakes import GovernanceFakeGcp
from tests.unit.support import FakeGcp, LiveTestServer, build_test_app, make_test_config
from tests.unit.test_readiness import FakeCloud, _stub_env, green_project
from usage_caps_api import __version__, auth, config, enforce_job, schema
from usage_caps_api.gcp import GcpError, QueryResult
from usage_caps_api.services import (
    base as svc_base, caps, enforcers, model_access, model_registry, quotas, readiness, scope as scope_svc,
    spend_caps, surface_models, usage, usage_events, usage_facts, vertex_logging,
)

UTC = dt.timezone.utc
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
ADMIN = "gcpai_boot_secret_1234567890"
HUB = "hub-proj"


def _admin_ctx(app, *, params=None, path_params=None, body=None):
    caller = auth.Caller("admin", "admin", "api_key", frozenset(auth.ALL_SCOPES), "admin")
    return svc_base.Ctx(app, app.config, caller, params=params or {}, path_params=path_params or {}, body=body or {})


def _deny_gets(gcp) -> list[str]:
    return [u for m, u, _, _ in gcp.rest_calls if m == "GET" and "denypolicies" in u]


def _logging_calls(gcp) -> list[tuple]:
    return [c for c in gcp.rest_calls if "logging.googleapis.com/v2/entries:list" in c[1]]


# ---------------------------------------------------------------------------
# P0-1: IAM Deny 300-project 429 storm, write blast, 15s degraded cache, push cache
# ---------------------------------------------------------------------------

class IamDenyOrgScaleTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        self.addCleanup(lambda: enforcers._QUOTA_PRESSURE.update(at=None))  # pylint: disable=protected-access

    def test_scope_attachment_skips_reading_all_project_points_but_keeps_active_scoped_blocks(self):
        org_projects = [HUB] + ["org-proj-%02d" % i for i in range(40)]
        cfg = make_test_config(
            workspace={"project_id": HUB, "scope_type": "organization", "scope_ids": ["123456789012"],
                       "projects": org_projects[1:]},
            caps={"deny_attachment": "scope", "enforcement_mode": "auto"},
        )
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        ctx = _admin_ctx(app)

        # No project-scoped records -> ONLY 1 org attachment point is read (never 41 project GETs!)
        caps.compute_caps_status(ctx, fresh=True)
        gets = _deny_gets(gcp)
        self.assertEqual(len(gets), 1, gets)
        self.assertIn("organizations%2F123456789012", gets[0])

        # With an active project-scoped block on org-proj-07 -> org + org-proj-07 ONLY (2 GETs, not 41)
        app.store.mutate("user_caps", lambda d: (d.setdefault("blocks", {}).update({
            "alice@company.com": {"email": "alice@company.com", "services": ["antigravity"],
                                  "projects": ["org-proj-07"], "until": None, "source": "manual"},
        }), d)[1])
        gcp.rest_calls.clear()
        app.cache.clear()
        caps.compute_caps_status(ctx, fresh=True)
        gets2 = _deny_gets(gcp)
        self.assertEqual(len(gets2), 2, gets2)
        self.assertTrue(any("organizations%2F123456789012" in u for u in gets2))
        self.assertTrue(any("projects%2Forg-proj-07" in u for u in gets2))

    def test_projects_attachment_over_25_restricts_reads_and_writes_to_hub_explicit_and_active(self):
        discovered = [HUB, "managed-01", "managed-02"] + ["org-proj-%02d" % i for i in range(55)]
        cfg = make_test_config(
            workspace={"project_id": HUB, "projects": ["managed-01", "managed-02"], "scan_all_projects": True},
            caps={"deny_attachment": "projects", "enforcement_mode": "auto"},
        )
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        app.store.mutate("project_caps", lambda d: (d.setdefault("projects", {}).update({
            "org-proj-12": {"monthly_usd": 50.0, "action": "notify"},
        }), d)[1])
        app.store.mutate("user_caps", lambda d: (d.setdefault("rules", {}).update({
            "bob@company.com": {"email": "bob@company.com", "type": "limit",
                                "project_caps": {"org-proj-33": {"cost_cap": 10.0}}},
        }), d)[1])

        expected_projects = {HUB, "managed-01", "managed-02", "org-proj-12", "org-proj-33"}
        with mock.patch.object(svc_base.Ctx, "all_projects", new_callable=mock.PropertyMock, return_value=discovered):
            ctx = _admin_ctx(app)
            aps = enforcers.attachment_points(ctx)
            self.assertEqual({enforcers.attachment_project(ap) for ap in aps}, expected_projects)

            # Global user block must write ONLY to those 5 attachment points (never a 58-project blast!)
            st_res = caps.block_user(
                _admin_ctx(app, path_params={"email": "alice@company.com"}, body={"reason": "test"}),
            )
            self.assertEqual(st_res["status"], "blocked")
            written_aps = {
                u.split("/policies/", 1)[1].split("/denypolicies", 1)[0]
                for m, u, _, _ in gcp.rest_calls
                if m in ("POST", "PUT") and "denypolicies" in u
            }
            self.assertEqual(len(written_aps), 5, written_aps)
            for p in expected_projects:
                self.assertTrue(any(p in ap for ap in written_aps), (p, written_aps))
            self.assertFalse(any("org-proj-00" in ap for ap in written_aps))

    def test_unreadable_deny_uses_short_degraded_cache_and_keeps_g1_fail(self):
        cfg = make_test_config(workspace={"project_id": HUB, "projects": ["spoke-01"]})
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())

        def deny_boom(m, u, p, b):
            raise GcpError("denied", status=403, message="IAM v2 permission denied")

        gcp.rest_handlers.append((lambda m, u, p, b: m == "GET" and "denypolicies" in u, deny_boom))
        pl1, _ = caps.compute_caps_status(_admin_ctx(app))
        g1 = next(g for g in pl1["gates"] if g["id"] == "G1_POLICY_READABLE")
        self.assertEqual(g1["status"], "fail")
        self.assertTrue(pl1["plan"]["aborted"])
        self.assertTrue((pl1.get("deny_read") or {}).get("degraded"))
        gets_after_first = len(_deny_gets(gcp))
        self.assertGreater(gets_after_first, 0)

        # Second poll within 15s degraded TTL must serve from cache (zero new IAM GETs!)
        with LiveTestServer(app) as srv:
            st2, body2, _ = srv.request("GET", "/v1/caps/users", token=ADMIN)
            self.assertEqual(st2, 200, body2)
            self.assertTrue((body2.get("deny_read") or {}).get("degraded"))
            self.assertEqual(len(_deny_gets(gcp)), gets_after_first)

        # Enforcement path (`for_enforcement=True`) still bypasses cache and reads IAM live.
        pl_enf, _ = caps.compute_caps_status(_admin_ctx(app), for_enforcement=True)
        self.assertTrue(pl_enf["plan"]["aborted"])
        self.assertGreater(len(_deny_gets(gcp)), gets_after_first)

    def test_realtime_tracker_snapshot_reuses_caps_status_cache(self):
        cfg = make_test_config(workspace={"project_id": HUB})
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        ctx = _admin_ctx(app)
        # Warm caps_status cache
        caps.compute_caps_status(ctx)
        gets_before = len(_deny_gets(gcp))
        self.assertGreater(gets_before, 0)

        # RealtimeTracker.snapshot() must drop now=now and hit the shared 60s caps_status cache
        snap = usage_events.TRACKER.snapshot(ctx, dt.datetime.now(UTC))
        self.assertIn("payload", snap)
        self.assertEqual(len(_deny_gets(gcp)), gets_before)


# ---------------------------------------------------------------------------
# P0-2: Cloud Logging entries:list fan-out & empty BQ result guard
# ---------------------------------------------------------------------------

class CloudLoggingFanoutGuardTests(unittest.TestCase):
    def _agy_schema(self):
        return schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "labels", "type": "STRUCT", "fields": [
                {"name": "user_id", "type": "STRING"},
                {"name": "model_id", "type": "STRING"},
            ]},
            {"name": "jsonpayload_v1_inferenceresponselog", "type": "STRUCT", "fields": [
                {"name": "metadata", "type": "STRUCT", "fields": [
                    {"name": "totalTokenCount", "type": "INT64"},
                    {"name": "promptTokenCount", "type": "INT64"},
                    {"name": "candidatesTokenCount", "type": "INT64"},
                ]},
            ]},
        ])

    def _vertex_schema(self):
        return schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "severity", "type": "STRING"},
            {"name": "resource", "type": "STRUCT", "fields": [
                {"name": "labels", "type": "STRUCT", "fields": [
                    {"name": "resource_container", "type": "STRING"},
                    {"name": "publisher", "type": "STRING"},
                    {"name": "model_user_id", "type": "STRING"},
                    {"name": "location", "type": "STRING"},
                ]},
            ]},
            {"name": "jsonPayload", "type": "STRUCT", "fields": [
                {"name": "generateContentDetails", "type": "STRUCT", "fields": [
                    {"name": "usageMetadata", "type": "STRUCT", "fields": [
                        {"name": "promptTokenCount", "type": "INT64"},
                        {"name": "candidatesTokenCount", "type": "INT64"},
                        {"name": "totalTokenCount", "type": "INT64"},
                    ]},
                ]},
            ]},
        ])

    def test_empty_bq_result_never_triggers_vertex_cloud_logging_fallback(self):
        cfg = make_test_config(workspace={"project_id": HUB, "audit_project": ""}, caps={"usage_source": "auto"})
        app, gcp = build_test_app(cfg=cfg)
        vx_src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, self._vertex_schema())
        app.registry.resolve = lambda proj, ds, prefix, **kw: vx_src if prefix == svc_base.VERTEX_INFERENCE_SINK else None
        gcp.query_handlers.append((lambda sql, p, m: True, []))  # valid empty BQ result `[]`

        now = dt.datetime.now(UTC)
        inf_rows, _, _ = usage._fetch_vertex_raw(_admin_ctx(app), now - dt.timedelta(hours=1), now, fresh=False)  # pylint: disable=protected-access
        self.assertEqual(inf_rows, [])
        self.assertEqual(_logging_calls(gcp), [])

    def test_central_multi_project_and_gt15_projects_skip_entries_list_tail_and_fallback(self):
        now = dt.datetime.now(UTC)
        start, end = now - dt.timedelta(hours=2), now

        # Case 1: Central BQ sink with 3 projects -> fresh=True skips entries:list tail on all 3 surfaces & queries full end
        cfg_central = make_test_config(
            workspace={"project_id": HUB, "projects": ["spoke-1", "spoke-2"], "audit_project": HUB},
            caps={"usage_source": "auto"},
        )
        app, gcp = build_test_app(cfg=cfg_central)
        agy_src = schema.TableSource(HUB, "ge_analytics", svc_base.AGY_SINK, self._agy_schema())
        vx_src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK, self._vertex_schema())
        app.registry.resolve = lambda proj, ds, prefix, **kw: {
            svc_base.AGY_SINK: agy_src,
            svc_base.VERTEX_INFERENCE_SINK: vx_src,
        }.get(prefix)
        seen_end_params = []

        def handle_q(sql, params, mod):
            if params and "w_end" in params:
                seen_end_params.append(params["w_end"])
            return []

        gcp.query_handlers.append((lambda sql, p, m: True, handle_q))
        ctx = _admin_ctx(app)
        res_agy = usage.antigravity_usage(ctx, start, end, fresh=True)
        self.assertTrue(res_agy.ok)
        inf_rows, _, _ = usage._fetch_vertex_raw(ctx, start, end, fresh=True)  # pylint: disable=protected-access
        self.assertEqual(inf_rows, [])
        atoms, _, src_kind = usage_facts.antigravity_atoms(ctx, start, end, fresh=True)
        self.assertEqual((atoms, src_kind), ([], "logs"))
        self.assertEqual(_logging_calls(gcp), [])
        # Because Cloud Logging tail is skipped, BigQuery must query up to full `end` (not truncated cutoff)
        self.assertTrue(all(t == end for t in seen_end_params), seen_end_params)

        # Case 2: >15 projects with NO BQ tables yet (Day 1) in mode=auto -> 0 entries:list calls!
        many = ["proj-%02d" % i for i in range(20)]
        cfg_many = make_test_config(
            workspace={"project_id": HUB, "projects": many, "audit_project": ""},
            caps={"usage_source": "auto"},
        )
        app2, gcp2 = build_test_app(cfg=cfg_many)
        app2.registry.resolve = lambda proj, ds, prefix, **kw: None
        ctx2 = _admin_ctx(app2)
        usage.antigravity_usage(ctx2, start, end, fresh=True)
        usage._fetch_vertex_raw(ctx2, start, end, fresh=True)  # pylint: disable=protected-access
        usage_facts.antigravity_atoms(ctx2, start, end, fresh=True)
        self.assertEqual(_logging_calls(gcp2), [])


# ---------------------------------------------------------------------------
# P1-1: scripts/prepare.sh org aggregated sink guard
# ---------------------------------------------------------------------------

class PrepareScriptOrgScaleTests(unittest.TestCase):
    def _run_prepare(self, args, env):
        return subprocess.run(["bash", os.path.join(ROOT, "scripts", "prepare.sh")] + args,
                              capture_output=True, text=True, env=env, timeout=120, cwd=ROOT)

    def test_org_aggregated_sink_skips_duplicate_hub_sink_and_discovered_org_projects(self):
        with tempfile.TemporaryDirectory() as tmp:
            env, _ = _stub_env(tmp)
            pf = os.path.join(tmp, "pf.env")
            with open(pf, "w", encoding="utf-8") as fh:
                fh.write("PREFLIGHT_OVERALL=ready\nPREFLIGHT_MANAGED_PROJECTS=org-p1,org-p2,org-p3\n")
            env_pf = dict(env, CAPS_API_PREFLIGHT_ENV=pf)

            # 1) Without --managed-projects: touches ONLY hub-proj + creates org aggregated sink (no duplicate hub sink)
            res = self._run_prepare([
                "--project", HUB, "--scope-type", "organization", "--scope-ids", "123456789012",
                "--aggregated-sink", "--enable-data-access-logs", "--dry-run",
            ], env_pf)
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = res.stdout
            self.assertIn("--organization=123456789012 --include-children", out)
            self.assertNotIn("gcloud logging sinks create gcp-ai-usage-caps-api-ai-logs "
                             "bigquery.googleapis.com/projects/hub-proj/datasets/ge_analytics --project=hub-proj", out)
            self.assertIn("skipping duplicate per-project sink on hub hub-proj", out)
            # Hub is prepared; auto-discovered org-p1..p3 must NEVER be mutated
            self.assertIn("projects/hub-proj:setPublisherModelConfig", out)
            for p in ("org-p1", "org-p2", "org-p3"):
                self.assertNotIn("--project=%s" % p, out)
                self.assertNotIn("projects/%s:setPublisherModelConfig" % p, out)

            # 2) With explicit --managed-projects explicit-ai-1: touches hub + explicit-ai-1, still skips org-p1..p3
            res2 = self._run_prepare([
                "--project", HUB, "--scope-type", "organization", "--scope-ids", "123456789012",
                "--aggregated-sink", "--managed-projects", "explicit-ai-1", "--dry-run",
            ], env_pf)
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            out2 = res2.stdout
            self.assertIn("projects/explicit-ai-1:setPublisherModelConfig", out2)
            self.assertIn("--project=explicit-ai-1", out2)
            for p in ("org-p1", "org-p2", "org-p3"):
                self.assertNotIn("projects/%s:setPublisherModelConfig" % p, out2)


# ---------------------------------------------------------------------------
# P1-2, P1-3, P1-4: BigQuery schema pruning, org allowlist omission, partitioned preference
# ---------------------------------------------------------------------------

class BigQuerySchemaOrgScaleTests(unittest.TestCase):
    def _schema(self, *, ingestion_partitioned=True):
        return schema.TableSchema.from_dicts([
            {"name": "timestamp", "type": "TIMESTAMP"},
            {"name": "logName", "type": "STRING"},
            {"name": "insertId", "type": "STRING"},
        ], ingestion_partitioned=ingestion_partitioned)

    def test_partitiontime_includes_lower_and_upper_bounds(self):
        src = schema.TableSource(HUB, "ge_analytics", svc_base.VERTEX_INFERENCE_SINK,
                                 self._schema(ingestion_partitioned=True))
        cte = src.cte("s")
        self.assertIn(
            "((_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@start_ts, DAY), INTERVAL 1 DAY) "
            "AND _PARTITIONTIME < TIMESTAMP_ADD(@end_ts, INTERVAL 3 DAY)) OR _PARTITIONTIME IS NULL)",
            cte,
        )
        cte_w = src.cte("s", start="w_start", end="w_end")
        self.assertIn(
            "((_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@w_start, DAY), INTERVAL 1 DAY) "
            "AND _PARTITIONTIME < TIMESTAMP_ADD(@w_end, INTERVAL 3 DAY)) OR _PARTITIONTIME IS NULL)",
            cte_w,
        )

    def test_central_org_dataset_omits_in_allowlist_and_supports_excluded_projects(self):
        tbl_schema = self._schema()

        def capture_resolve(proj, ds, prefix, *, filter_projects=None, exclude_projects=None, **kw):
            return schema.TableSource(proj, ds, prefix, tbl_schema,
                                      filter_projects=filter_projects, exclude_projects=exclude_projects)

        # 1) Org scope + selected_project=all -> NO IN(...) allowlist
        cfg_org = make_test_config(workspace={
            "project_id": HUB, "audit_project": HUB, "scope_type": "organization",
            "scope_ids": ["123456789012"], "projects": ["spoke-1", "spoke-2"],
        })
        app, _ = build_test_app(cfg=cfg_org)
        app.registry.resolve = capture_resolve
        src_all = _admin_ctx(app).audit_source(svc_base.VERTEX_INFERENCE_SINK)
        self.assertIsNone(src_all.filter_projects)
        self.assertNotIn(" IN (", src_all.cte("s"))

        # 2) Org scope + excluded_projects -> NO IN(...), HAS NOT IN('noisy-proj')
        cfg_excl = make_test_config(workspace={
            "project_id": HUB, "audit_project": HUB, "scope_type": "organization",
            "scope_ids": ["123456789012"], "excluded_projects": ["noisy-proj"],
        })
        app_e, _ = build_test_app(cfg=cfg_excl)
        app_e.registry.resolve = capture_resolve
        src_e = _admin_ctx(app_e).audit_source(svc_base.VERTEX_INFERENCE_SINK)
        cte_e = src_e.cte("s")
        self.assertNotIn(") IN (", cte_e)
        self.assertIn("NOT IN ('noisy-proj')", cte_e)

        # 3) Explicit single project (?project=spoke-1) -> still filters IN ('spoke-1')
        src_one = _admin_ctx(app, params={"project": "spoke-1"}).audit_source(svc_base.VERTEX_INFERENCE_SINK)
        self.assertEqual(src_one.filter_projects, ["spoke-1"])
        self.assertIn("IN ('spoke-1')", src_one.cte("s"))

        # 4) Explicit projects list with scan_all_projects=False -> keeps allowlist
        cfg_explicit = make_test_config(workspace={
            "project_id": HUB, "audit_project": HUB, "scope_type": "projects",
            "scan_all_projects": False, "projects": ["spoke-1"],
        })
        app_x, _ = build_test_app(cfg=cfg_explicit)
        app_x.registry.resolve = capture_resolve
        src_x = _admin_ctx(app_x).audit_source(svc_base.VERTEX_INFERENCE_SINK)
        self.assertEqual(src_x.filter_projects, [HUB, "spoke-1"])
        self.assertIn("IN ('hub-proj', 'spoke-1')", src_x.cte("s"))

    def test_plain_partitioned_table_wins_over_newer_date_shards(self):
        t_plain = dt.datetime(2026, 12, 1, 0, 0, tzinfo=UTC)
        t_newer_shard = dt.datetime(2026, 12, 5, 0, 5, tzinfo=UTC)

        class _ShardGcp(FakeGcp):
            def query(self, sql, params=None, **kw):
                return QueryResult([
                    {"table_name": "aiplatform_googleapis_com_inference_request", "creation_time": t_plain},
                    {"table_name": "aiplatform_googleapis_com_inference_request_20261205", "creation_time": t_newer_shard},
                    {"table_name": "legacy_only_20261204", "creation_time": t_plain},
                    {"table_name": "legacy_only_20261205", "creation_time": t_newer_shard},
                ], [], 0, 4)

        reg = schema.SchemaRegistry(_ShardGcp())
        tables = reg.list_tables(HUB, "ge_analytics", quota_project=HUB, max_bytes=10 ** 9)
        self.assertFalse(tables["aiplatform_googleapis_com_inference_request"]["sharded"])
        self.assertEqual(tables["aiplatform_googleapis_com_inference_request"]["sample"],
                         "aiplatform_googleapis_com_inference_request")
        self.assertTrue(tables["legacy_only"]["sharded"])
        self.assertEqual(tables["legacy_only"]["sample"], "legacy_only_20261205")


# ---------------------------------------------------------------------------
# P1-5: Bulk quotas & synchronous readiness project caps (default 25, configurable)
# ---------------------------------------------------------------------------

class BulkQuotasAndReadinessCapTests(unittest.TestCase):
    def test_bulk_quota_wildcard_capped_at_25_and_configurable(self):
        spokes = ["spoke-%02d" % i for i in range(34)]  # 35 total with hub
        cfg = make_test_config(
            workspace={"project_id": HUB, "projects": spokes},
            quotas={"contact_email": "ops@company.com"},
        )
        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        with mock.patch.object(quotas, "_resolve_target", side_effect=lambda c, p, b: {
            "id": "lim-" + p, "project_id": p, "service": "aiplatform.googleapis.com",
            "quota_id": "Q1", "dimensions": {}, "model": "gemini-test-pro", "location": "global",
            "metric_kind": "rpm", "limit": 100, "is_fixed": False, "required_dimensions": [],
            "increase_eligible": True,
        }):
            ctx = _admin_ctx(app, body={
                "projects": ["*"], "quota_id": "Q1", "requested_value": 200,
                "justification": "Scale quota for org teams", "dryRun": True,
            })
            res = quotas.create_request(ctx)
            self.assertEqual(len(res["results"]), 25)
            self.assertEqual(res["truncated_projects"], 10)
            self.assertEqual(res["total_projects"], 35)

            # Configurable override via quotas.max_bulk_projects
            app.config["quotas"]["max_bulk_projects"] = 10
            ctx2 = _admin_ctx(app, body={
                "projects": ["*"], "quota_id": "Q1", "requested_value": 200,
                "justification": "Scale quota for org teams", "dryRun": True,
            })
            res2 = quotas.create_request(ctx2)
            self.assertEqual(len(res2["results"]), 10)
            self.assertEqual(res2["truncated_projects"], 25)

            # Explicit project list exceeding cap is rejected cleanly (400)
            from usage_caps_api.httpkit import ApiError
            ctx3 = _admin_ctx(app, body={
                "projects": spokes[:11], "quota_id": "Q1", "requested_value": 200,
                "justification": "Scale quota for org teams", "dryRun": True,
            })
            with self.assertRaises(ApiError) as err_ctx:
                quotas.create_request(ctx3)
            self.assertEqual(err_ctx.exception.status, 400)

    def test_synchronous_readiness_defaults_to_25_projects_and_is_configurable(self):
        spokes = ["spoke-%02d" % i for i in range(34)]  # 35 total with hub
        cloud = FakeCloud()
        cloud.projects = {HUB: green_project(HUB, hub=True)}
        for i, p in enumerate(spokes):
            m = green_project("spoke-proj", hub=False)
            m["number"] = str(300000000000 + i)
            cloud.projects[p] = m
        cfg = make_test_config(workspace={"project_id": HUB, "projects": spokes})
        app, _ = build_test_app(cfg=cfg, gcp=cloud)
        rep = readiness.run_readiness(_admin_ctx(app), categories=["config"])
        self.assertEqual(len(rep["projects"]), 25)
        self.assertTrue(any(c["id"] == "config.project_limit" for c in rep["cross_project"]))

        app.config["readiness"]["max_projects"] = 8
        rep2 = readiness.run_readiness(_admin_ctx(app), categories=["config"])
        self.assertEqual(len(rep2["projects"]), 8)


# ---------------------------------------------------------------------------
# v1.5.1: Version, DENY_ATTACHMENT=auto, Org Auto-Deny >25, 403 Fallback,
#         500-Project Scope Discovery, Service Fan-out Bounds & Enforcer Job
# ---------------------------------------------------------------------------

class VersionAndSmartOrgDenyTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        self.addCleanup(lambda: enforcers._QUOTA_PRESSURE.update(at=None))  # pylint: disable=protected-access

    def test_version_is_1_5_1_and_config_accepts_deny_attachment_auto(self):
        self.assertEqual(__version__, "1.10.1")
        cfg = config.load_config(
            {"PROJECT_ID": HUB, "DENY_ATTACHMENT": "auto", "ORG_ID": "123456789012"},
            config_path="/nonexistent.yaml",
        )
        self.assertEqual(cfg["caps"]["deny_attachment"], "auto")
        self.assertEqual(cfg["workspace"]["scope_max_projects"], 500)
        cfg_bad = config.load_config({"PROJECT_ID": HUB, "DENY_ATTACHMENT": "bogus"}, config_path="/nonexistent.yaml")
        self.assertEqual(cfg_bad["caps"]["deny_attachment"], "projects")

        app, _ = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("GET", "/v1/health", token=ADMIN)
            self.assertEqual(st, 200, body)
            self.assertEqual(body["version"], "1.10.1")
            self.assertEqual(body["enforcement"]["deny_attachment"], "auto")

    def test_deny_attachment_auto_uses_single_org_policy_for_300_projects_and_coexists_with_scoped_rules(self):
        spokes = ["spoke-%03d" % i for i in range(299)]
        all_300 = [HUB] + spokes
        cfg = make_test_config(
            workspace={"project_id": HUB, "audit_project": HUB, "scope_type": "projects", "scan_all_projects": True},
            hub={"org_id": "123456789012"},
            caps={"deny_attachment": "auto", "enforcement_mode": "auto"},
        )
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        org_ap = "cloudresourcemanager.googleapis.com/organizations/123456789012"

        with mock.patch.object(svc_base.Ctx, "all_projects", new_callable=mock.PropertyMock, return_value=all_300):
            # 1) Cold status read -> EXACTLY 1 IAM Deny GET on organizations/<ORG_ID> (0 duplicate probe GETs!)
            pl0, _ = caps.compute_caps_status(_admin_ctx(app), fresh=True)
            gets0 = _deny_gets(gcp)
            self.assertEqual(len(gets0), 1, gets0)
            self.assertIn("organizations%2F123456789012", gets0[0])
            g1 = next(g for g in pl0["gates"] if g["id"] == "G1_POLICY_READABLE")
            self.assertEqual(g1["status"], "pass")

            # allowed_attachments includes org + every managed project (including spoke-250)
            allowed = enforcers.allowed_attachments(_admin_ctx(app))
            self.assertEqual(allowed[0], org_ap)
            self.assertIn("cloudresourcemanager.googleapis.com/projects/spoke-250", allowed)

            # 2) Global user block writes 1 single org deny policy covering all 300 projects
            gcp.rest_calls.clear()
            blk_res = caps.block_user(
                _admin_ctx(app, path_params={"email": "alice@company.com"}, body={"reason": "global cap"}),
            )
            self.assertEqual(blk_res["status"], "blocked")
            self.assertTrue(blk_res["enforcement"]["applied"])
            written = [u for m, u, _, _ in gcp.rest_calls if m in ("POST", "PUT") and "denypolicies" in u]
            self.assertEqual(len(written), 1, written)
            self.assertIn("organizations%2F123456789012", written[0])

            # 3) Project-scoped block on spoke-250 attaches cleanly to projects/spoke-250 AND coexists with Alice's
            #    global org block without erasing Alice from services_by_person!
            gcp.rest_calls.clear()
            blk_scoped = caps.block_user(
                _admin_ctx(app, path_params={"email": "bob@company.com"},
                           body={"projects": ["spoke-250"], "services": ["antigravity"], "reason": "spoke block"}),
            )
            self.assertTrue(blk_scoped["enforcement"]["applied"])
            written2 = [u for m, u, _, _ in gcp.rest_calls if m in ("POST", "PUT") and "denypolicies" in u]
            self.assertTrue(any("projects%2Fspoke-250" in u for u in written2), written2)

            app.cache.clear()
            pl1, intr1 = caps.compute_caps_status(_admin_ctx(app), fresh=True)
            by_email = {u["email"]: u for u in pl1["users"]}
            self.assertEqual(by_email["alice@company.com"]["status"], "blocked")
            self.assertEqual(by_email["alice@company.com"]["status_scope"], "all")
            self.assertEqual(set(by_email["alice@company.com"]["blocked_services"]),
                             set(config.VALID_SERVICES))
            self.assertEqual(by_email["bob@company.com"]["status"], "blocked")
            self.assertEqual(by_email["bob@company.com"]["status_scope"], "projects")
            self.assertEqual(by_email["bob@company.com"]["blocked_projects"], {"spoke-250": ["antigravity"]})
            self.assertIn("alice@company.com", intr1["deny_state"].services_by_person)
            self.assertNotIn("bob@company.com", intr1["deny_state"].services_by_person)

            # 4) Explicit unblock_user + break-glass restore on org attachment point (even when plan is aborted!)
            unblk = caps.unblock_user(_admin_ctx(app, path_params={"email": "alice@company.com"}, body={"reason": "lift"}))
            self.assertEqual(unblk["status"], "active")
            self.assertTrue(unblk["enforcement"]["applied"])
            st_after_unblk = enforcers.read_state(_admin_ctx(app), fresh=True)
            self.assertNotIn("alice@company.com", st_after_unblk.services_by_person)

            # Re-block Alice on org, queue break-glass restore, and force an aborted plan -> still lifts on org!
            caps.block_user(_admin_ctx(app, path_params={"email": "alice@company.com"}, body={"reason": "re-block"}))
            app.store.mutate("user_caps", lambda d: (d.get("blocks", {}).pop("alice@company.com", None), d)[1])
            caps._queue_breakglass(_admin_ctx(app), force_unblock="alice@company.com")  # pylint: disable=protected-access
            orig_eval = caps.evaluate_gates_and_plan

            def _force_aborted(*args, **kwargs):
                g, pl = orig_eval(*args, **kwargs)
                return g, dict(pl, aborted=True, abort_reason="simulated_gate_abort")

            with mock.patch.object(caps, "evaluate_gates_and_plan", side_effect=_force_aborted):
                enf_bg = caps.enforce_cycle(_admin_ctx(app), trigger="scheduler", dry_run=False, use_job_if_configured=False)
            self.assertEqual(enf_bg["result"], "breakglass_restored", enf_bg)
            st_after_bg = enforcers.read_state(_admin_ctx(app), fresh=True)
            self.assertNotIn("alice@company.com", st_after_bg.services_by_person)

            # 5) Switching to notify_only cleanly releases remaining policies (org + project-scoped)
            app.store.mutate("policy", lambda d: (d.setdefault("policy", {}).update({"enforcement_backend": "notify_only"}), d)[1])
            rel = caps._notify_only_release(_admin_ctx(app), caps.effective_policy(_admin_ctx(app)))  # pylint: disable=protected-access
            self.assertIsNotNone(rel)
            self.assertEqual(rel["result"], "breakglass_restored")
            st_bob = enforcers.read_state(_admin_ctx(app),
                                          attachments=[org_ap, enforcers.project_attachment("spoke-250")], fresh=True)
            self.assertEqual(st_bob.services_by_person, {})
            self.assertEqual(st_bob.projects_by_person(), {})

    def test_projects_mode_auto_upgrades_to_org_over_25_and_stays_projects_under_25(self):
        # <= 25 projects with deny_attachment="projects" stays project-scoped
        small = [HUB, "spoke-01", "spoke-02"]
        cfg_small = make_test_config(
            workspace={"project_id": HUB, "projects": small[1:], "org_id": "123456789012"},
            caps={"deny_attachment": "projects"},
        )
        app_s, _ = build_test_app(cfg=cfg_small, gcp=GovernanceFakeGcp())
        aps_s = enforcers.attachment_points(_admin_ctx(app_s))
        self.assertEqual(len(aps_s), 3)
        self.assertTrue(all("/projects/" in ap for ap in aps_s))

        # > 25 projects with deny_attachment="projects" + valid org_id upgrades to 1 org attachment point
        many = [HUB] + ["spoke-%03d" % i for i in range(40)]
        cfg_big = make_test_config(
            workspace={"project_id": HUB, "org_id": "123456789012", "scan_all_projects": True},
            caps={"deny_attachment": "projects"},
        )
        app_b, _ = build_test_app(cfg=cfg_big, gcp=GovernanceFakeGcp())
        with mock.patch.object(svc_base.Ctx, "all_projects", new_callable=mock.PropertyMock, return_value=many):
            aps_b = enforcers.attachment_points(_admin_ctx(app_b))
            self.assertEqual(aps_b, ["cloudresourcemanager.googleapis.com/organizations/123456789012"])

    def test_org_deny_403_falls_back_to_bounded_projects_and_negative_caches_300s(self):
        explicit = ["managed-%02d" % i for i in range(30)]  # 30 explicit (> 25) to verify strict <= 25 cap too!
        discovered = [HUB] + explicit + ["spoke-%03d" % i for i in range(270)]
        cfg = make_test_config(
            workspace={"project_id": HUB, "projects": explicit, "scan_all_projects": True},
            hub={"org_id": "123456789012"},
            caps={"deny_attachment": "auto", "enforcement_mode": "auto"},
        )
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        org_probes = []
        allow_org = {"ok": False}

        def org_gate(m, u, p, b):
            if "organizations%2F123456789012" in u:
                org_probes.append(u)
                if not allow_org["ok"]:
                    raise GcpError("denied", status=403, message="Permission iam.denypolicies.get denied on org")
                raise GcpError("not_found", status=404, message="policy not created yet")
            return None

        gcp.rest_handlers.append((lambda m, u, p, b: "organizations%2F123456789012" in u, org_gate))
        app.store.mutate("user_caps", lambda d: (d.setdefault("rules", {}).update({
            "carol@company.com": {"email": "carol@company.com", "type": "limit",
                                  "project_caps": {"spoke-200": {"cost_cap": 5.0}}},
        }), d)[1])

        with mock.patch.object(svc_base.Ctx, "all_projects", new_callable=mock.PropertyMock, return_value=discovered):
            ctx = _admin_ctx(app)
            aps1 = enforcers.attachment_points(ctx)
            # Fell back cleanly to <= 25 projects, including hub and active rule project spoke-200
            self.assertEqual(len(aps1), enforcers.MAX_PROJECT_DENY_ATTACHMENTS)
            self.assertTrue(all("/projects/" in ap for ap in aps1))
            pids = {enforcers.attachment_project(ap) for ap in aps1}
            self.assertIn(HUB, pids)
            self.assertIn("spoke-200", pids)
            self.assertEqual(len(org_probes), 1)

            # Subsequent calls hit 300s negative cache -> ZERO new 403 probes!
            aps2 = enforcers.attachment_points(ctx)
            self.assertEqual(aps2, aps1)
            self.assertEqual(len(org_probes), 1)

            # Once Org Admin runs grant + /v1/health?fresh=true invalidates discovery -> immediately switches to org!
            allow_org["ok"] = True
            scope_svc.invalidate_discovery(ctx)
            aps3 = enforcers.attachment_points(ctx)
            self.assertEqual(aps3, ["cloudresourcemanager.googleapis.com/organizations/123456789012"])
            self.assertEqual(len(org_probes), 2)


class Scale500ProjectsAuditTests(unittest.TestCase):
    def setUp(self):
        usage_events.reset()
        enforcers._QUOTA_PRESSURE["at"] = None  # pylint: disable=protected-access
        self.addCleanup(lambda: enforcers._QUOTA_PRESSURE.update(at=None))  # pylint: disable=protected-access

    def test_scope_crm_quick_search_discovers_500_projects_in_one_call_and_paginates_above_1000(self):
        class _SearchGcp:
            def __init__(self, total):
                self.total = total
                self.calls = []

            def request(self, method, url, *, params=None, quota_project="", timeout=15):
                self.calls.append((method, url, dict(params or {})))
                page_size = int((params or {}).get("pageSize") or 100)
                start = int((params or {}).get("pageToken") or "0")
                end = min(self.total, start + page_size)
                items = [{"projectId": "org-p-%04d" % i, "state": "ACTIVE"} for i in range(start, end)]
                payload = {"projects": items}
                if end < self.total:
                    payload["nextPageToken"] = str(end)
                return payload, {}

        GcpCls = type("Gcp", (_SearchGcp,), {})

        class _Cache:
            def get_or_compute(self, key, ttl, fn):
                return fn(), False

        # 1) Default 500 projects -> 1 single projects:search REST call with pageSize=500
        cfg500 = config.deep_merge(config.DEFAULTS, {"workspace": {"project_id": HUB}})
        gcp500 = GcpCls(500)
        ctx500 = mock.Mock(app=mock.Mock(gcp=gcp500, cache=_Cache()), gcp=gcp500,
                           config=cfg500, ws=cfg500["workspace"], project=HUB, quota_project=HUB)
        found500 = scope_svc.crm_quick_search(ctx500)
        self.assertEqual(len(found500), 500)
        self.assertEqual(len(gcp500.calls), 1)
        self.assertEqual(gcp500.calls[0][2]["pageSize"], "500")

        # 2) 1200 projects with scope_max_projects=1200 -> 2 paginated calls (1000 + 200)
        cfg1200 = config.deep_merge(config.DEFAULTS, {"workspace": {"project_id": HUB, "scope_max_projects": 1200}})
        gcp1200 = GcpCls(1200)
        ctx1200 = mock.Mock(app=mock.Mock(gcp=gcp1200, cache=_Cache()), gcp=gcp1200,
                            config=cfg1200, ws=cfg1200["workspace"], project=HUB, quota_project=HUB)
        found1200 = scope_svc.crm_quick_search(ctx1200)
        self.assertEqual(len(found1200), 1200)
        self.assertEqual(len(gcp1200.calls), 2)
        self.assertEqual(gcp1200.calls[0][2]["pageSize"], "1000")

    def test_services_bound_rest_fanout_at_300_projects_and_allow_explicit_single_spoke(self):
        spokes = ["spoke-%03d" % i for i in range(299)]
        all_300 = [HUB] + spokes
        cfg = make_test_config(
            workspace={"project_id": HUB, "projects": ["spoke-001", "spoke-002"], "audit_project": HUB,
                       "scan_all_projects": True},
            hub={"org_id": "123456789012"},
            caps={"deny_attachment": "auto", "enforcement_mode": "auto"},
        )
        app, gcp = build_test_app(cfg=cfg, gcp=GovernanceFakeGcp())
        # Seed one model in catalog so model_registry.get_model / get_model_access work without live discovery.
        app.store.mutate("model_catalog", lambda d: (d.update({
            "fetched_at": "2099-01-01T00:00:00Z",
            "models": {"gemini-2.5-pro": {"id": "gemini-2.5-pro", "publisher": "google", "family": "gemini",
                                          "source": "model_garden", "available_surfaces": ["gemini_platform"],
                                          "supported_actions": ["predict"]}},
        }), d)[1])

        with mock.patch.object(svc_base.Ctx, "all_projects", new_callable=mock.PropertyMock, return_value=all_300):
            # 1) surface_models.list_apps_handler: capped at 25 projects (not 300!), hub+explicit first
            gcp.rest_calls.clear()
            ge_res = surface_models.list_apps_handler(_admin_ctx(app))
            self.assertEqual(len(ge_res["projects"]), 25)
            self.assertEqual(ge_res["truncated_projects"], 275)
            self.assertEqual(ge_res["total_projects"], 300)
            self.assertIn(HUB, ge_res["projects"])
            self.assertIn("spoke-001", ge_res["projects"])
            # Explicit single spoke-250 still scanned cleanly!
            gcp.rest_calls.clear()
            ge_one = surface_models.list_apps_handler(_admin_ctx(app, params={"project": "spoke-250"}))
            self.assertEqual(list(ge_one["projects"].keys()), ["spoke-250"])
            self.assertNotIn("truncated_projects", ge_one)

            # 2) surface_models.agy_models_handler: capped at 25 projects in parallel
            gcp.rest_calls.clear()
            app.cache.clear()
            agy_res = surface_models.agy_models_handler(_admin_ctx(app))
            self.assertEqual(agy_res["truncated_projects"], 275)
            dev_calls = [u for _, u, _, _ in gcp.rest_calls if "devToolsConfig" in u]
            self.assertEqual(len(dev_calls), 25 * 3)  # 25 projects * 3 locations (not 300*3 or 100*3!)

            # 3) model_registry.get_model & get_model_access: capped at 25 projects in parallel + ?project=spoke-250
            m_res = model_registry.get_model(_admin_ctx(app, path_params={"model_id": "gemini-2.5-pro"}))
            self.assertEqual(len(m_res["access_by_project"]), 25)
            self.assertEqual(m_res["truncated_projects"], 275)
            ma_one = model_registry.get_model_access(
                _admin_ctx(app, path_params={"model_id": "gemini-2.5-pro"}, params={"project": "spoke-250"}),
            )
            self.assertEqual(list(ma_one["projects"].keys()), ["spoke-250"])

            # 4) model_access.bulk_apply("projects/*"): capped at 25 projects
            ba = model_access.bulk_apply(_admin_ctx(app, body={
                "scopes": ["projects/*"], "mode": "deny_list", "models": ["google/gemini-2.5-pro"], "dryRun": True,
            }))
            self.assertEqual(len(ba["results"]), 25)
            self.assertEqual(ba["truncated_projects"], 275)

            # 5) quotas.list_all_limits & check_thresholds: bounded to 25 projects
            gcp.rest_calls.clear()
            ql = quotas.list_all_limits(_admin_ctx(app))
            self.assertEqual(ql["truncated_projects"], 275)
            q_info_calls = [u for _, u, _, _ in gcp.rest_calls if "quotaInfos" in u]
            self.assertEqual(len(q_info_calls), 25)

            # 6) vertex_logging.bulk_enable_handler & status caching
            gcp.rest_calls.clear()
            vl = vertex_logging.bulk_enable_handler(_admin_ctx(app, body={"projects": ["*"], "dryRun": True}))
            self.assertEqual(len(vl["data"]), 25)
            self.assertEqual(len(vl["skipped_over_limit"]), 275)
            gcp.rest_calls.clear()
            vertex_logging.status(_admin_ctx(app), HUB)
            vertex_logging.status(_admin_ctx(app), HUB)
            vl_gets = [u for _, u, _, _ in gcp.rest_calls if "fetchPublisherModelConfig" in u]
            self.assertEqual(len(vl_gets), 1)

            # 7) spend_caps.enforce_project_caps skips redundant IAM Deny GET when iam_op == "none"
            app.store.mutate("project_caps", lambda d: (d.setdefault("projects", {}).update({
                HUB: {"monthly_usd": 1000.0, "action": "hard_cap"},
                "spoke-001": {"monthly_usd": 1000.0, "action": "hard_cap"},
            }), d)[1])
            gcp.rest_calls.clear()
            enf_pc = spend_caps.enforce_project_caps(_admin_ctx(app), dry_run=False)
            self.assertEqual(enf_pc["result"], "noop")
            pc_gets = [u for m, u, _, _ in gcp.rest_calls if m == "GET" and "gcp-ai-caps-project-cap" in u]
            # 1 GET per configured project (read_project_cap_state only; never a duplicate apply_project_cap GET!)
            self.assertEqual(len(pc_gets), 2, pc_gets)
            crm_gets = [u for m, u, _, _ in gcp.rest_calls if m == "GET" and "cloudresourcemanager.googleapis.com/v3/projects/" in u]
            self.assertEqual(crm_gets, [])

            # 8) base.Ctx.audit_source in non-central mode caps per-project schema scans at 25 (in parallel)
            cfg_noncentral = make_test_config(workspace={"project_id": HUB, "audit_project": "", "scan_all_projects": True})
            app_nc, _ = build_test_app(cfg=cfg_noncentral, gcp=GovernanceFakeGcp())
            resolved_projects = []
            app_nc.registry.resolve = lambda proj, ds, prefix, **kw: (resolved_projects.append(proj), None)[1]
            ctx_nc = _admin_ctx(app_nc)
            ctx_nc.audit_source(svc_base.VERTEX_INFERENCE_SINK, optional=True)
            self.assertEqual(len(resolved_projects), svc_base.DEFAULT_REST_FANOUT_LIMIT)
            self.assertTrue(any(w["code"] == "per_project_datasets_truncated" for w in ctx_nc.warnings))

            # 9) usage.get_user_projects(?include=iam) caps CRM getIamPolicy calls at 25 and caches per project
            gcp.rest_calls.clear()
            app.cache.clear()
            usage.get_user_projects(_admin_ctx(app, path_params={"email": "alice@company.com"},
                                               params={"include": "iam"}))
            iam_posts1 = [u for m, u, _, _ in gcp.rest_calls if m == "POST" and ":getIamPolicy" in u]
            self.assertEqual(len(iam_posts1), 25)
            # Second call reuses 120s crm_iam_policy cache -> 0 new getIamPolicy calls!
            usage.get_user_projects(_admin_ctx(app, path_params={"email": "alice@company.com"},
                                               params={"include": "iam"}))
            iam_posts2 = [u for m, u, _, _ in gcp.rest_calls if m == "POST" and ":getIamPolicy" in u]
            self.assertEqual(len(iam_posts2), 25)

            # 10) enforce_job.main completes cleanly & fast at 300 projects: the org IAM Deny GET + the hub project
            # (stale-rule reconcile point, WS3-07) - never a 300-project storm.
            gcp.rest_calls.clear()
            app.cache.clear()
            code = enforce_job.main(["--trigger", "scheduler"], app=app, environ={})
            self.assertEqual(code, 0)
            deny_gets = [u for u in _deny_gets(gcp) if "gcp-ai-caps-managed" in u]
            self.assertEqual(len(deny_gets), 2, deny_gets)
            self.assertIn("organizations%2F123456789012", deny_gets[0])
            self.assertIn("projects%2Fhub-proj", deny_gets[1])


if __name__ == "__main__":
    unittest.main()
