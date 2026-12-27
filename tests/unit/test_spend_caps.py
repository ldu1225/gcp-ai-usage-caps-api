"""Unit tests for Cloud Billing Budget API v1 project-level Spend Caps."""

from __future__ import annotations

import unittest

from tests.unit.support import LiveTestServer, build_test_app, make_test_config


class ProjectSpendCapsTests(unittest.TestCase):
    def test_project_spend_cap_create_update_enforced_and_lift(self):
        cfg = make_test_config(
            workspace={"billing": {"account_id": "012345-6789AB-CDEF01"}},
            caps={"spend_caps_enabled": True},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        token = "gcpai_boot_secret_1234567890"

        with LiveTestServer(app) as srv:
            # 1) Create hard spend cap ($500/mo) on workspace project
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 500.0, "action": "hard_cap", "apply": True},
                                      token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "created")
            self.assertEqual(len(fake_gcp.budgets), 1)

            # 2) Project outside workspace is refused (422) and NOTHING is persisted
            st, body, _ = srv.request("PUT", "/v1/caps/projects/other-team-project",
                                      body={"monthly_usd": 100.0, "action": "hard_cap", "apply": True},
                                      token=token)
            self.assertEqual(st, 422)
            self.assertIn("outside the configured workspace", body["error"]["message"])
            self.assertEqual(len(fake_gcp.budgets), 1)

            # 3) Update amount ($800/mo)
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 800.0, "action": "hard_cap", "apply": True},
                                      token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "updated")

            # 4) Simulate Google Cloud marking the spend cap ENFORCED -> update blocked, lift succeeds!
            fake_gcp.budgets[0]["spendCap"]["outputState"] = "ENFORCED"
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 900.0, "action": "hard_cap", "apply": True},
                                      token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "enforced")

            # Lift the ENFORCED cap
            st, lift_res, _ = srv.request("POST", "/v1/caps/projects/test-ai-project/lift", body={}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(lift_res["status"], "lifted")
            self.assertEqual(fake_gcp.budgets[0]["spendCap"]["inputState"], "AWAITING_NEXT_PERIOD")

            # 5) GET /v1/caps/projects reports current status
            st, listed, _ = srv.request("GET", "/v1/caps/projects", token=token)
            self.assertEqual(st, 200)
            by_pid = {r["project_id"]: r for r in listed["data"]}
            self.assertEqual(by_pid["test-ai-project"]["cloud_billing_spend_cap"]["state"], "AWAITING_NEXT_PERIOD")
            self.assertNotIn("other-team-project", by_pid)  # the refused PUT stored no configuration


class BillingFreeProjectCapsTests(unittest.TestCase):
    """Project monthly caps work 100% WITHOUT Cloud Billing permissions (log tokens x SKU price + IAM Deny v2)."""

    def test_billing_free_project_cap_enforce_lift_raise_and_delete(self):
        from tests.unit.support import make_vertex_entry
        from usage_caps_api.services import enforcers
        cfg = make_test_config(
            # Explicitly NO billing account and SPEND_CAPS_ENABLED=False (default)
            workspace={"billing": {"account_id": ""}},
            caps={"spend_caps_enabled": False, "enforcement_mode": "auto"},
            hub={
                "runtime_service_account": "ai-usage-caps-api@test-ai-project.iam.gserviceaccount.com",
                "enforcer_service_account": "ai-usage-caps-enforcer@test-ai-project.iam.gserviceaccount.com",
            },
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        # Real inference log generating ~$1.25 on test-ai-project (no billing API needed!)
        fake_gcp.log_entries.append(make_vertex_entry(
            user="alice@company.com", model="gemini-test-pro", prompt=200_000, cand=100_000,
            project="test-ai-project",
        ))
        token = "gcpai_boot_secret_1234567890"
        ap = "cloudresourcemanager.googleapis.com/projects/test-ai-project"
        pcap_url = enforcers._policy_url(ap, "gcp-ai-caps-project-cap")
        user_url = enforcers._policy_url(ap, "gcp-ai-caps-managed")

        with LiveTestServer(app) as srv:
            # 1) GET /v1/caps/projects makes ZERO billingbudgets API calls
            st, listed, _ = srv.request("GET", "/v1/caps/projects", token=token)
            self.assertEqual(st, 200)
            self.assertEqual(listed["enforcement_mode"], "log_iam_deny")
            self.assertFalse(listed["billing_required"])
            self.assertIsNone(listed["sync_error"])
            self.assertEqual(listed["billing_sync"]["status"], "not_required")
            self.assertEqual(sum(1 for _, u, _, _ in fake_gcp.rest_calls if "billingbudgets" in u), 0)

            # 2) Set cap above current spend ($50) -> CONFIGURED, no gcp-ai-caps-project-cap created
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 50.0, "action": "hard_cap",
                                            "confirm_service_account_impact": True}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["enforcement_mode"], "log_iam_deny")
            self.assertEqual(body["apply_result"]["state"], "CONFIGURED")
            self.assertNotIn(pcap_url, fake_gcp.deny_policies)

            # 3) Lower cap below current spend ($0.10) with explicit exception -> creates gcp-ai-caps-project-cap!
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 0.10, "action": "hard_cap",
                                            "services": ["gemini_platform", "antigravity"],
                                            "exceptions": ["breakglass@company.com"],
                                            "confirm_service_account_impact": True}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "enforced")
            self.assertEqual(body["apply_result"]["state"], "ENFORCED")
            pol = fake_gcp.deny_policies.get(pcap_url)
            self.assertIsNotNone(pol)
            rule = pol["rules"][0]["denyRule"]
            self.assertEqual(rule["deniedPrincipals"], ["principalSet://goog/public:all"])
            self.assertIn("aiplatform.googleapis.com/endpoints.predict", rule["deniedPermissions"])
            self.assertIn("businessaicode.googleapis.com/locations.generateContent", rule["deniedPermissions"])
            self.assertIn("principal://iam.googleapis.com/projects/-/serviceAccounts/ai-usage-caps-api@test-ai-project.iam.gserviceaccount.com",
                          rule["exceptionPrincipals"])
            self.assertIn("principal://iam.googleapis.com/projects/-/serviceAccounts/ai-usage-caps-enforcer@test-ai-project.iam.gserviceaccount.com",
                          rule["exceptionPrincipals"])
            self.assertIn("principal://goog/subject/breakglass@company.com", rule["exceptionPrincipals"])
            # Separate per-user policy was NOT touched
            self.assertNotIn(user_url, fake_gcp.deny_policies)

            # 4) GET /v1/caps/projects?fresh=true reports ENFORCED + live current_spend + utilization_pct
            st, listed, _ = srv.request("GET", "/v1/caps/projects?fresh=true", token=token)
            self.assertEqual(st, 200)
            row = {r["project_id"]: r for r in listed["data"]}["test-ai-project"]
            self.assertEqual(row["iam_deny_cap"]["state"], "ENFORCED")
            self.assertEqual(row["iam_deny_cap"]["enforcement_status"], "enforced")
            self.assertGreater(row["iam_deny_cap"]["current_spend"], 0.10)
            self.assertGreater(row["iam_deny_cap"]["utilization_pct"], 100.0)

            # 5) POST /v1/caps/projects/test-ai-project/lift -> deletes IAM Deny policy & marks AWAITING_NEXT_PERIOD
            st, lift, _ = srv.request("POST", "/v1/caps/projects/test-ai-project/lift", body={}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(lift["status"], "lifted")
            self.assertEqual(lift["state"], "AWAITING_NEXT_PERIOD")
            self.assertNotIn(pcap_url, fake_gcp.deny_policies)

            # 6) Running POST /v1/caps/enforce in the same period respects the lift (does NOT re-enforce)
            st, enf, _ = srv.request("POST", "/v1/caps/enforce", body={"dryRun": False}, token=token)
            self.assertEqual(st, 200)
            self.assertNotIn(pcap_url, fake_gcp.deny_policies)

            # 7) Resetting lift with reset_lift=True re-enforces, then DELETE cleans up both config and policy
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 0.10, "action": "hard_cap", "reset_lift": True,
                                            "confirm_service_account_impact": True}, token=token)
            self.assertEqual(st, 200)
            self.assertIn(pcap_url, fake_gcp.deny_policies)

            st, deleted, _ = srv.request("DELETE", "/v1/caps/projects/test-ai-project", token=token)
            self.assertEqual(st, 200)
            self.assertTrue(deleted["deleted"])
            self.assertNotIn(pcap_url, fake_gcp.deny_policies)
            # Still zero Cloud Billing Budget API calls across the entire lifecycle!
            self.assertEqual(sum(1 for _, u, _, _ in fake_gcp.rest_calls if "billingbudgets" in u), 0)

    def test_billing_free_non_usd_currency_and_notify_only_and_foreign_guard(self):
        from tests.unit.support import make_vertex_entry
        from usage_caps_api.services import enforcers
        cfg = make_test_config(
            caps={"spend_caps_enabled": False, "enforcement_backend": "notify_only"},
            pricing={"source": "auto", "model_overrides": []},
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        # Seed synced public Cloud Billing Catalog prices + KRW FX rate (no billing account permission needed)
        def _seed_pricing(d):
            d["synced_at"] = "2026-11-29T00:00:00Z"
            d["models"] = {"gemini-test-pro": {"input": 1.25, "output": 10.0}}
            d["fx"] = {"rates": {"KRW": {"rate": 1400.0, "as_of": "2026-11-29T00:00:00Z"}}}
        app.store.mutate("pricing", _seed_pricing)
        fake_gcp.log_entries.append(make_vertex_entry(
            user="alice@company.com", model="gemini-test-pro", prompt=200_000, cand=100_000,
            project="test-ai-project",
        ))
        token = "gcpai_boot_secret_1234567890"
        ap = "cloudresourcemanager.googleapis.com/projects/test-ai-project"
        pcap_url = enforcers._policy_url(ap, "gcp-ai-caps-project-cap")

        with LiveTestServer(app) as srv:
            # KRW cap (₩1,000 < $1.25 * 1400 = ₩1,750) in notify_only mode -> no IAM Deny, status == notify_only
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"amount": 1000, "currency": "KRW", "action": "hard_cap",
                                            "confirm_service_account_impact": True}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "notify_only")
            self.assertGreater(body["apply_result"]["current_spend"], 1000.0)
            self.assertNotIn(pcap_url, fake_gcp.deny_policies)

            st, listed, _ = srv.request("GET", "/v1/caps/projects?fresh=true", token=token)
            row = {r["project_id"]: r for r in listed["data"]}["test-ai-project"]
            self.assertEqual(row["iam_deny_cap"]["state"], "ENFORCED")
            self.assertEqual(row["iam_deny_cap"]["enforcement_status"], "notify_only")
            self.assertEqual(row["iam_deny_cap"]["currency"], "KRW")
            self.assertGreater(row["iam_deny_cap"]["current_spend"], 1000.0)

        # Foreign policy guard: never overwrite an unexpected gcp-ai-caps-project-cap policy
        cfg2 = make_test_config(caps={"spend_caps_enabled": False, "enforcement_backend": "iam_deny"})
        app2, fake2 = build_test_app(cfg=cfg2)
        fake2.deny_policies[pcap_url] = {
            "name": "policies/%s/denypolicies/gcp-ai-caps-project-cap" % ap,
            "etag": "etag-foreign",
            "rules": [{"denyRule": {"deniedPrincipals": ["principalSet://goog/public:all"],
                                    "deniedPermissions": ["storage.googleapis.com/objects.delete"]}}],
        }
        with LiveTestServer(app2) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 0.0, "action": "hard_cap",
                                            "confirm_service_account_impact": True}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "failed")
            self.assertEqual(body["apply_result"]["error"], "foreign_policy")
            # Foreign policy left completely intact
            self.assertEqual(fake2.deny_policies[pcap_url]["etag"], "etag-foreign")

    def test_billing_free_project_cap_async_enforcer_job_delegation(self):
        from tests.unit.support import make_vertex_entry
        job_ref = "projects/test-ai-project/locations/asia-northeast3/jobs/gcp-ai-caps-enforcer"
        cfg = make_test_config(caps={"spend_caps_enabled": False, "enforcement_job": job_ref})
        app, fake_gcp = build_test_app(cfg=cfg)
        fake_gcp.log_entries.append(make_vertex_entry(
            user="alice@company.com", model="gemini-test-pro", prompt=200_000, cand=100_000,
            project="test-ai-project",
        ))
        job_runs = []

        def run_job(m, u, p, b):
            job_runs.append(u)
            return {"name": "projects/test-ai-project/locations/asia-northeast3/operations/op-1",
                    "metadata": {"name": job_ref + "/executions/exec-1"}}

        fake_gcp.rest_handlers.append((lambda m, u, p, b: "run.googleapis.com/v2/" in u and u.endswith(":run"), run_job))
        token = "gcpai_boot_secret_1234567890"
        with LiveTestServer(app) as srv:
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 0.01, "action": "hard_cap",
                                            "confirm_service_account_impact": True}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(body["apply_result"]["status"], "job_started")
            self.assertEqual(len(job_runs), 1)
            # Immediate read shows propagating while Enforcer Job rolls out
            st, listed, _ = srv.request("GET", "/v1/caps/projects", token=token)
            row = {r["project_id"]: r for r in listed["data"]}["test-ai-project"]
            self.assertEqual(row["iam_deny_cap"]["state"], "ENFORCED")
            self.assertEqual(row["iam_deny_cap"]["enforcement_status"], "propagating")

    def test_billing_free_project_cap_g3_holds_enforced_policy_when_telemetry_degraded(self):
        from tests.unit.support import make_vertex_entry
        from usage_caps_api.gcp import GcpError
        from usage_caps_api.services import enforcers
        cfg = make_test_config(caps={"spend_caps_enabled": False, "enforcement_mode": "auto"})
        app, fake_gcp = build_test_app(cfg=cfg)
        fake_gcp.log_entries.append(make_vertex_entry(
            user="alice@company.com", model="gemini-test-pro", prompt=200_000, cand=100_000,
            project="test-ai-project",
        ))
        token = "gcpai_boot_secret_1234567890"
        ap = "cloudresourcemanager.googleapis.com/projects/test-ai-project"
        pcap_url = enforcers._policy_url(ap, "gcp-ai-caps-project-cap")

        with LiveTestServer(app) as srv:
            # 1) Enforce project cap
            st, body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                      body={"monthly_usd": 0.10, "action": "hard_cap",
                                            "confirm_service_account_impact": True}, token=token)
            self.assertEqual(st, 200)
            self.assertIn(pcap_url, fake_gcp.deny_policies)

            # 2) Logging fails -> telemetry degraded -> POST /v1/caps/enforce MUST HOLD the enforced policy!
            def fail_logs(m, u, p, b):
                raise GcpError("denied", status=403, message="VPC-SC logging denied")
            fake_gcp.rest_handlers.append((lambda m, u, p, b: "logging.googleapis.com" in u, fail_logs))
            st, enf, _ = srv.request("POST", "/v1/caps/enforce", body={"dryRun": False}, token=token)
            self.assertEqual(st, 200)
            self.assertIn(pcap_url, fake_gcp.deny_policies)

            # 3) Explicit admin lift ALWAYS works even during a telemetry outage!
            st, lift, _ = srv.request("POST", "/v1/caps/projects/test-ai-project/lift", body={}, token=token)
            self.assertEqual(st, 200)
            self.assertEqual(lift["status"], "lifted")
            self.assertNotIn(pcap_url, fake_gcp.deny_policies)

    def test_billing_free_cross_currency_override_and_pricing_sync_fx(self):
        from tests.unit.support import make_vertex_entry
        cfg = make_test_config(
            caps={"spend_caps_enabled": False, "enforcement_backend": "iam_deny"},
            pricing={
                "source": "static",
                "currency": "USD",
                "model_overrides": [{"model": "gemini-test-pro", "input": 1.25, "output": 10.0}],
            },
        )
        app, fake_gcp = build_test_app(cfg=cfg)
        # Seed Cloud Billing Catalog REST stubs: USD SKU list + KRW FX lookup
        def catalog_handler(m, u, p, b):
            if u.endswith("/v1/services"):
                return {"services": [{"serviceId": "SVC-AI", "displayName": "Vertex AI"}]}
            if "/v1/services/SVC-AI/skus" in u:
                cur = (p or {}).get("currencyCode") or "USD"
                rate = 1400.0 if cur == "KRW" else 1.0
                return {"skus": [{
                    "skuId": "SKU-1",
                    "description": "Gemini 2.5 Pro Text Input Token",
                    "pricingInfo": [{
                        "effectiveTime": "2026-11-29T00:00:00Z",
                        "currencyConversionRate": rate,
                        "pricingExpression": {
                            "usageUnit": "1000000",
                            "usageUnitDescription": "1000000 token",
                            "tieredRates": [{"unitPrice": {"units": "1", "nanos": 250000000}}],
                        },
                    }],
                }]}
            return None

        fake_gcp.rest_handlers.append((lambda m, u, p, b: "cloudbilling.googleapis.com/v1/services" in u, catalog_handler))
        fake_gcp.log_entries.append(make_vertex_entry(
            user="alice@company.com", model="gemini-test-pro", prompt=200_000, cand=100_000,
            project="test-ai-project",
        ))
        token = "gcpai_boot_secret_1234567890"
        with LiveTestServer(app) as srv:
            # 1) Save a KRW project cap while global policy is USD + static USD overrides
            st, _body, _ = srv.request("PUT", "/v1/caps/projects/test-ai-project",
                                       body={"amount": 1000, "currency": "KRW", "action": "hard_cap", "apply": False,
                                             "confirm_service_account_impact": True},
                                       token=token)
            self.assertEqual(st, 200)
            # 2) Daily pricing sync must automatically fetch KRW FX because project_caps.json references KRW!
            st, sync_res, _ = srv.request("POST", "/v1/internal/pricing/sync", body={}, token=token)
            self.assertEqual(st, 200)
            self.assertIn("KRW", sync_res.get("currencies_synced") or [])
            # 3) Project spend in KRW must convert USD override ($1.25 * 1400 = ₩1,750), not treat $1.25 as ₩1.25!
            st, listed, _ = srv.request("GET", "/v1/caps/projects?fresh=true", token=token)
            self.assertEqual(st, 200)
            row = {r["project_id"]: r for r in listed["data"]}["test-ai-project"]
            self.assertAlmostEqual(row["iam_deny_cap"]["current_spend_usd"], 1.25, places=4)
            self.assertAlmostEqual(row["iam_deny_cap"]["current_spend"], 1750.0, places=2)


if __name__ == "__main__":
    unittest.main()
