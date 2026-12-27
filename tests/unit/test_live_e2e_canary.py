"""Unit tests for `scripts/live_e2e_canary.sh` (--dry-run, argument validation, syntax, and zero hardcoded env)."""

from __future__ import annotations

import os
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "live_e2e_canary.sh"


class LiveE2eCanaryScriptTests(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_script_exists_is_executable_and_passes_bash_syntax(self):
        self.assertTrue(SCRIPT.is_file())
        self.assertTrue(os.access(SCRIPT, os.X_OK), "scripts/live_e2e_canary.sh must be executable")
        proc = subprocess.run(["bash", "-n", str(SCRIPT)], cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_dry_run_valid_arguments_succeeds_without_mutating_gcp(self):
        proc = self._run(
            "--dry-run",
            "--org-id", "123456789012",
            "--billing-account", "012345-6789AB-CDEF01",
            "--region", "asia-northeast3",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("DRY-RUN MODE", proc.stdout)
        self.assertIn("pre_snapshot.json", proc.stdout)
        self.assertIn("manifest.jsonl", proc.stdout)
        self.assertIn("blocking_layers", proc.stdout)
        self.assertIn("gemini-helium", proc.stdout)
        self.assertIn("test_leftovers == []", proc.stdout)
        self.assertIn("new_deleted_sa_tombstones == 0", proc.stdout)

    def test_dry_run_supports_keep_on_fail_and_optional_flags(self):
        proc = self._run(
            "--dry-run",
            "--org-id", "123456789012",
            "--billing-account", "012345-6789ab-cdef01",
            "--region", "us-central1",
            "--folder-id", "987654321",
            "--webhook-url", "https://hooks.example.com/canary",
            "--keep-on-fail",
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("folder/987654321", proc.stdout)
        self.assertIn("Keep on fail    : 1", proc.stdout)

    def test_help_flag_exits_zero(self):
        proc = self._run("--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--org-id", proc.stdout)
        self.assertIn("--billing-account", proc.stdout)

    def test_missing_or_invalid_arguments_fail_closed(self):
        cases = [
            (),  # missing both
            ("--dry-run", "--billing-account", "012345-6789AB-CDEF01"),  # missing org-id
            ("--dry-run", "--org-id", "123456789012"),  # missing billing-account
            ("--dry-run", "--org-id", "not-a-number", "--billing-account", "012345-6789AB-CDEF01"),
            ("--dry-run", "--org-id", "123456789012", "--billing-account", "BAD-BILLING"),
            ("--dry-run", "--org-id", "123456789012", "--billing-account", "012345-6789AB-CDEF01", "--region", "INVALID"),
            ("--dry-run", "--org-id", "123456789012", "--billing-account", "012345-6789AB-CDEF01", "--webhook-url", "http://insecure.example.com"),
            ("--dry-run", "--org-id", "123456789012", "--billing-account", "012345-6789AB-CDEF01", "--unknown-flag"),
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                proc = self._run(*argv)
                self.assertNotEqual(proc.returncode, 0, "Expected non-zero exit for %r" % (argv,))

    def test_security_and_gate6_hardening_invariants(self):
        text = SCRIPT.read_text(encoding="utf-8")
        # P1-3: umask 077, zero secrets in curl/python CLI argv, trap registered AFTER PRE_SNAPSHOT
        self.assertIn("umask 077", text)
        self.assertNotIn("WEBHOOK_SECRET_FILE", text)
        self.assertNotIn('-H "Authorization: Bearer ${', text)
        self.assertNotIn('Authorization: Bearer $(', text)
        self.assertNotIn('--set-env-vars="PROBE_TOKEN=', text)
        self.assertIn("CANARY_ADMIN_KEY=", text)
        self.assertIn("CANARY_WEBHOOK_PROBE_TOKEN=", text)
        self.assertIn("curl -fsS -X \"$method\" -K \"$cfg_file\"", text)
        self.assertLess(text.index('capture_snapshot "$PRE_SNAPSHOT"'), text.index("trap teardown_all EXIT"))
        # P0-2: explicit allUsers IAM check + --no-invoker-iam-check fallback
        self.assertIn("get-iam-policy \"$WEBHOOK_SVC_NAME\"", text)
        self.assertIn("--no-invoker-iam-check", text)
        # P0-3: EXIT trap explicitly exits 1 when CANARY_FAILED != 0
        self.assertIn('[[ "$CANARY_FAILED" == "0" ]] || exit 1', text)
        # P0-4: IAM v2 LRO polling, SERVICE_DISABLED retry, X-Goog-User-Project headers
        self.assertIn("poll_iam_v2_lro", text)
        self.assertIn("SERVICE_DISABLED", text)
        self.assertIn("X-Goog-User-Project", text)
        # P1-2: Gate-6 diffs org_iam_bindings and aborts project deletion if teardown fails or org SA bindings remain
        self.assertIn("org_has_canary_sa_bindings", text)
        self.assertIn('pre.get("org_iam_bindings") != post.get("org_iam_bindings")', text)
        # P1-4: min/max instances=1 and dedicated runtime SA for webhook receiver
        self.assertIn("--min-instances=1 --max-instances=1", text)
        self.assertIn('--service-account="$WEBHOOK_SA"', text)
        # P1-6: /v1/caps/users list check, SPOKE_B isolation, and project cap removal polling after lift
        self.assertIn("blocking_layers.list_users_parity", text)
        self.assertIn("blocking_layers.spoke_b_isolation", text)
        self.assertIn("poll_project_cap_policy_removed", text)

    def test_p0_3_exit_trap_returns_nonzero_when_canary_failed_is_set(self):
        # Verify Bash EXIT trap exits 1 when CANARY_FAILED is flipped to 1 inside trap despite exit_rc=0
        proc = subprocess.run(
            [
                "bash", "-c",
                'set -euo pipefail; CANARY_FAILED=0; TEARDOWN_RAN=0; '
                'teardown_all() { local exit_rc=$?; [[ "$TEARDOWN_RAN" == "1" ]] && { [[ "$CANARY_FAILED" == "0" ]] || exit 1; return; }; '
                'TEARDOWN_RAN=1; CANARY_FAILED=1; [[ "$CANARY_FAILED" == "0" ]] || exit 1; }; '
                'trap teardown_all EXIT; true',
            ],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 1)

    def test_p1_r2_1_org_bindings_normalization_handles_conditional_iam_bindings(self):
        text = SCRIPT.read_text(encoding="utf-8")
        self.assertIn('json.dumps(b.get("condition"), sort_keys=True) if b.get("condition") else ""', text)
        import json as _json
        sample_bindings = [
            {"role": "roles/viewer", "members": ["user:a@example.com"]},
            {"role": "roles/viewer", "members": ["user:a@example.com"], "condition": {"title": "c2", "expression": "true"}},
            {"role": "roles/viewer", "members": ["user:a@example.com"], "condition": {"expression": "false", "title": "c1"}},
        ]
        norm = sorted(
            (
                b.get("role", ""),
                sorted(b.get("members") or []),
                _json.dumps(b.get("condition"), sort_keys=True) if b.get("condition") else "",
            )
            for b in sample_bindings
        )
        self.assertEqual(len(norm), 3)
        self.assertEqual(norm[0][2], "")


if __name__ == "__main__":
    unittest.main()
