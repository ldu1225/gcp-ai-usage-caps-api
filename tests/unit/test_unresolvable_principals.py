"""Principals IAM cannot resolve (deleted or mistyped accounts) are reported, not dropped silently.

IAM Deny v2 rejects a whole policy write when one principal does not exist. The enforcer retries without that
principal so the remaining entries still land; these tests pin that the dropped principal is surfaced in the
direct-change response, the enforcement run summary and one (deduplicated) audit entry.
"""

from __future__ import annotations

import json
import unittest

from tests.unit.support import build_test_app
from usage_caps_api import auth
from usage_caps_api.gcp import GcpError
from usage_caps_api.services import base as svc_base, caps as caps_svc, enforcers

GHOST = "ghost@company.com"
REAL = "carol@company.com"


def _reject_ghost(fake_gcp):
    def pred(method, url, params, body):
        return ("/denypolicies" in url and method in ("POST", "PUT")
                and GHOST in json.dumps(body or {}))

    def handler(method, url, params, body):
        raise GcpError("invalid", status=400,
                       message="The principal specified by member (principal://goog/subject/%s) was not found." % GHOST)

    fake_gcp.rest_handlers.insert(0, (pred, handler))


def _ctx(app, **kw):
    caller = auth.Caller("admin", "admin", "api_key", frozenset(["admin"]), "admin")
    return svc_base.Ctx(app, app.config, caller, **kw)


def _audits(app, action):
    doc, _ = app.store.load("audit_log")
    entries = doc.get("entries") or doc.get("items") or []
    return [e for e in entries if isinstance(e, dict) and e.get("action") == action]


class UnresolvablePrincipalTests(unittest.TestCase):
    def setUp(self):
        self.app, self.fake = build_test_app()
        _reject_ghost(self.fake)
        self.client = enforcers.DenyPolicyClient(_ctx(self.app))

    def _block(self, email):
        ctx = _ctx(self.app, body={"reason": "test"}, path_params={"email": email})
        return caps_svc.block_user(ctx, deny_client=self.client)

    def test_direct_block_reports_unresolvable_and_keeps_valid_entries(self):
        self._block(REAL)
        res = self._block(GHOST)
        self.assertEqual(res["enforcement"].get("unresolvable_principals"), [GHOST], res)
        state = enforcers.read_state(_ctx(self.app), client=self.client)
        denied = {p for st in state.attachments for p in state.services_at(st.attachment)}
        self.assertIn(REAL, denied)
        self.assertNotIn(GHOST, denied)
        doc, _ = self.app.store.load(caps_svc.USER_CAPS_DOC)
        self.assertEqual(doc.get("unresolvable_principals"), [GHOST])

    def test_audit_written_once_while_set_is_unchanged(self):
        captured = []
        orig = caps_svc.audit.write_audit

        def spy(ctx, action, **kw):
            if action == "caps.enforce.principal_not_found":
                captured.append(kw.get("details"))
            return orig(ctx, action, **kw)

        caps_svc.audit.write_audit = spy
        try:
            self._block(GHOST)
            self._block(REAL)  # ghost is still desired -> dropped again, but the set did not change
        finally:
            caps_svc.audit.write_audit = orig
        self.assertEqual(len(captured), 1, captured)
        self.assertEqual(captured[0]["principals"], [GHOST])

    def test_report_helper_clears_when_resolved(self):
        ctx = _ctx(self.app)
        self.assertEqual(caps_svc._report_unresolvable(
            ctx, {"missing": ["principal://goog/subject/%s" % GHOST]}, trigger="t"), [GHOST])
        self.assertEqual(caps_svc._report_unresolvable(ctx, {"missing": []}, trigger="t"), [])
        doc, _ = self.app.store.load(caps_svc.USER_CAPS_DOC)
        self.assertNotIn("unresolvable_principals", doc)


if __name__ == "__main__":
    unittest.main()
