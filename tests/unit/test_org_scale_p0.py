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
from usage_caps_api import auth, config, schema
from usage_caps_api.gcp import GcpError, QueryResult
from usage_caps_api.services import base as svc_base, caps, enforcers, quotas, readiness, usage, usage_events, usage_facts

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
        self.assertIn("_PARTITIONTIME >= TIMESTAMP_TRUNC(@start_ts, DAY)", cte)
        self.assertIn("_PARTITIONTIME < TIMESTAMP_ADD(@end_ts, INTERVAL 3 DAY)", cte)
        cte_w = src.cte("s", start="w_start", end="w_end")
        self.assertIn("_PARTITIONTIME >= TIMESTAMP_TRUNC(@w_start, DAY)", cte_w)
        self.assertIn("_PARTITIONTIME < TIMESTAMP_ADD(@w_end, INTERVAL 3 DAY)", cte_w)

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


if __name__ == "__main__":
    unittest.main()
