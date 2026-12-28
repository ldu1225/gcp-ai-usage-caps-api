#!/usr/bin/env python3
"""Offline unit & security tests for scripts/sync_entra_group.py using a local loopback mock server."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCRIPT_PATH = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "sync_entra_group.py"
SPEC = importlib.util.spec_from_file_location("sync_entra_group", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)

TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "11111111-2222-4333-8444-555555555555"
GROUP = "f47ac10b-58cc-4372-a567-0e02b2c3d479"
OTHER_GROUP = "a1b2c3d4-e5f6-4789-abcd-ef0123456789"
POOL = "corp-entra"


class _MockServer:
    def __init__(self, handler_cls):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestSyncEntraGroup(unittest.TestCase):
    def _make_args(self, base_url, **overrides):
        p = MOD.build_parser()
        args = p.parse_args([
            "--tenant-id", TENANT,
            "--client-id", CLIENT,
            "--entra-group-id", GROUP,
            "--workforce-pool", POOL,
            "--caps-url", base_url,
            "--caps-group-id", "ai-eng",
        ])
        args.allow_loopback_http = True
        args.login_base_url = base_url
        args.graph_base_url = base_url
        for k, v in overrides.items():
            setattr(args, k, v)
        return args

    def test_dry_run_and_apply_with_pagination_case_preservation_and_429_retry(self):
        state = {"patches": [], "page2_hits": 0, "base": ""}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj, extra=None):
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self._json(200, {"access_token": "tok-secret-never-logged"})

            def do_GET(self):
                if "page=2" in self.path:
                    state["page2_hits"] += 1
                    if state["page2_hits"] == 1:
                        return self._json(429, {"error": {"code": "TooManyRequests"}}, {"Retry-After": "0"})
                    return self._json(200, {"value": [
                        {"@odata.type": "#microsoft.graph.user", "id": "u3", "userPrincipalName": "Bob_Example.org#EXT#@example.com", "mail": "bob@example.org", "accountEnabled": True},
                        {"@odata.type": "#microsoft.graph.group", "id": "nested-g", "displayName": "Nested"},
                        {"@odata.type": "#microsoft.graph.user", "id": "u4", "userPrincipalName": "disabled@example.com", "accountEnabled": False},
                        {"@odata.type": "#microsoft.graph.user", "id": "u5", "userPrincipalName": ("a" * 120) + "@example.com", "accountEnabled": True},
                    ]})
                self._json(200, {
                    "value": [
                        {"@odata.type": "#microsoft.graph.user", "id": "u1", "userPrincipalName": "Alice.Kim@Example.Com", "mail": "alice@example.com", "accountEnabled": True},
                        {"@odata.type": "#microsoft.graph.user", "id": "u2", "userPrincipalName": "alice.kim@example.com", "mail": "alice2@example.com", "accountEnabled": True},
                    ],
                    "@odata.nextLink": f"{state['base']}/v1.0/groups/{GROUP}/transitiveMembers?page=2",
                })

            def do_PATCH(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
                state["patches"].append((self.path, self.headers.get("Authorization"), body))
                self._json(200, {"id": "ai-eng", "members": body["members"]})

        with _MockServer(H) as srv:
            state["base"] = srv.url
            env = {"ENTRA_CLIENT_SECRET": "sec-1", "CAPS_API_KEY": "caps-k1"}
            res_dry = MOD.sync_group(self._make_args(srv.url, apply=False), environ=env, sleep_fn=lambda _: None)
            self.assertTrue(res_dry["dry_run"])
            self.assertFalse(res_dry["applied"])
            self.assertEqual(res_dry["members_resolved"], 3)
            self.assertEqual(res_dry["non_user_members_skipped"], 1)
            self.assertEqual(res_dry["skipped"]["disabled_skipped"], 1)
            self.assertEqual(res_dry["skipped"]["over_127_bytes"], 1)
            self.assertEqual(state["patches"], [])
            dumped = json.dumps(res_dry)
            self.assertNotIn("sec-1", dumped)
            self.assertNotIn("caps-k1", dumped)
            self.assertNotIn("tok-secret-never-logged", dumped)

            # --strict-127 fails even on --dry-run!
            with self.assertRaises(MOD.SyncError):
                MOD.sync_group(self._make_args(srv.url, apply=False, strict_127=True), environ=env, sleep_fn=lambda _: None)

            res_apply = MOD.sync_group(self._make_args(srv.url, apply=True), environ=env, sleep_fn=lambda _: None)
            self.assertTrue(res_apply["applied"])
            self.assertEqual(len(state["patches"]), 1)
            path, auth, body = state["patches"][0]
            self.assertEqual(path, "/v1/groups/ai-eng")
            self.assertEqual(auth, "Bearer caps-k1")
            self.assertEqual(body["members"], [
                f"principal://iam.googleapis.com/locations/global/workforcePools/{POOL}/subject/Alice.Kim@Example.Com",
                f"principal://iam.googleapis.com/locations/global/workforcePools/{POOL}/subject/Bob_Example.org#EXT#@example.com",
                f"principal://iam.googleapis.com/locations/global/workforcePools/{POOL}/subject/alice.kim@example.com",
            ])

    def test_lowercase_tracks_case_collisions_and_oid_mapping(self):
        users = [
            {"id": "11111111-aaaa-4111-8111-111111111111", "userPrincipalName": "Alice.Kim@Example.Com", "accountEnabled": True},
            {"id": "11111111-bbbb-4111-8111-222222222222", "userPrincipalName": "alice.kim@example.com", "accountEnabled": True},
            {"id": "11111111-bbbb-4111-8111-222222222222", "userPrincipalName": "alice.kim@example.com", "accountEnabled": True},
        ]
        low, stats = MOD.map_users_to_wif(users, pool_id=POOL, subject_field="upn", lowercase=True)
        self.assertEqual(len(low), 1)
        self.assertEqual(stats["duplicates_collapsed"], 2)
        self.assertEqual(stats["case_collisions_collapsed"], 1)
        oids, _ = MOD.map_users_to_wif(users, pool_id=POOL, subject_field="oid")
        self.assertEqual(len(oids), 2)

    def test_rejects_ssrf_nextlink_redirect_loop_and_bad_inputs(self):
        mode = {"kind": "evil_host", "base": ""}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                d = json.dumps({"access_token": "t"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)

            def do_GET(self):
                k = mode["kind"]
                b = mode["base"]
                if k == "redirect":
                    self.send_response(302)
                    self.send_header("Location", f"{b}/v1.0/groups/{GROUP}/transitiveMembers?page=2")
                    self.end_headers()
                    return
                if k == "bad_json":
                    d = b"{not-json"
                elif k == "non_list_value":
                    d = json.dumps({"value": {"a": 1}}).encode()
                elif k == "evil_host":
                    d = json.dumps({"value": [], "@odata.nextLink": f"https://evil.example/v1.0/groups/{GROUP}/transitiveMembers"}).encode()
                elif k == "other_group":
                    d = json.dumps({"value": [], "@odata.nextLink": f"{b}/v1.0/groups/{OTHER_GROUP}/transitiveMembers"}).encode()
                elif k == "traversal":
                    d = json.dumps({"value": [], "@odata.nextLink": f"{b}/v1.0/groups/{GROUP}/transitiveMembers/../../users"}).encode()
                elif k == "loop":
                    d = json.dumps({"value": [], "@odata.nextLink": f"{b}{self.path}"}).encode()
                elif k == "other_port":
                    d = json.dumps({"value": [], "@odata.nextLink": f"http://127.0.0.1:1/v1.0/groups/{GROUP}/transitiveMembers"}).encode()
                else:
                    d = json.dumps({"value": []}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)

        with _MockServer(H) as srv:
            mode["base"] = srv.url
            for kind in ("redirect", "bad_json", "non_list_value", "evil_host", "other_group", "traversal", "loop", "other_port"):
                mode["kind"] = kind
                with self.subTest(kind=kind), self.assertRaises(MOD.SyncError):
                    MOD.sync_group(self._make_args(srv.url), environ={"ENTRA_CLIENT_SECRET": "s"}, sleep_fn=lambda _: None)

            # Up-front validation BEFORE any network call (even on --dry-run)
            for bad_kw in (
                {"caps_group_id": "discover"},
                {"caps_group_id": "../bad"},
                {"workforce_pool": "P"},
                {"tenant_id": "../bad"},
                {"caps_url": "https://169.254.169.254"},
                {"caps_url": "https://metadata.google.internal"},
                {"apply": True},  # missing CAPS_API_KEY
            ):
                with self.subTest(bad_kw=bad_kw), self.assertRaises(MOD.SyncError):
                    MOD.sync_group(self._make_args(srv.url, **bad_kw), environ={"ENTRA_CLIENT_SECRET": "s"}, sleep_fn=lambda _: None)

        for bad_url in (
            "https://evil.example/v1.0",
            "http://graph.microsoft.com/v1.0",
            "https://graph.microsoft.com:8443/v1.0",
            "https://graph.microsoft.com:notaport/v1.0",
            "https://user:pass@graph.microsoft.com/v1.0",
            "https://graph.microsoft.com/v1.0#frag",
        ):
            with self.subTest(bad_url=bad_url), self.assertRaises(MOD.SyncError):
                MOD._check_https_host(bad_url, "graph.microsoft.com")

        for bad_caps in (
            "http://caps.example.com",
            "https://caps.example.com:badport",
            "https://caps.example.com/a/../b",
            "https://caps.example.com?x=1",
        ):
            with self.subTest(bad_caps=bad_caps), self.assertRaises(MOD.SyncError):
                MOD._check_caps_base_url(bad_caps)

    def test_fail_closed_on_empty_and_over_5000(self):
        many = [{"userPrincipalName": f"u{i}@example.com", "accountEnabled": True} for i in range(5001)]
        with self.assertRaises(MOD.SyncError):
            MOD.map_users_to_wif(many, pool_id=POOL)

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                d = json.dumps({"access_token": "t"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)

            def do_GET(self):
                d = json.dumps({"value": []}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(d))); self.end_headers(); self.wfile.write(d)

        with _MockServer(H) as srv:
            with self.assertRaises(MOD.SyncError):
                MOD.sync_group(self._make_args(srv.url), environ={"ENTRA_CLIENT_SECRET": "s"}, sleep_fn=lambda _: None)
            res = MOD.sync_group(self._make_args(srv.url, allow_empty=True), environ={"ENTRA_CLIENT_SECRET": "s"}, sleep_fn=lambda _: None)
            self.assertEqual(res["members_resolved"], 0)


if __name__ == "__main__":
    unittest.main()
