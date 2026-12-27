"""Outbound signed webhooks for cap threshold alerts and block/unblock notifications.

Deliveries are signed with HMAC-SHA256:
  X-Webhook-Id: wh_...
  X-Webhook-Event: cap.threshold_reached | cap.exceeded | user.blocked | user.unblocked | ...
  X-Webhook-Timestamp: <unix seconds>
  X-Signature-256: sha256=<hex HMAC-SHA256(secret, "{timestamp}.{body}")>
"""

from __future__ import annotations

import concurrent.futures
import copy
import datetime as dt
import hashlib
import http.client
import hmac
import json
import logging
import random
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import config
from ..httpkit import ApiError, iso_z, now_iso
from ..store import dict_field, list_field
from ..timeutil import parse_rfc3339

LOG = logging.getLogger("usage_caps_api.webhooks")

WEBHOOKS_DOC = "webhooks"
WEBHOOK_DLQ_DOC = "webhook_dlq"
WEBHOOK_ID_RE = re.compile(r"^wh_[0-9a-f]{12}\Z")
DLQ_ID_RE = re.compile(r"^dlq_[0-9a-f]{16}\Z")
MAX_DLQ_ENTRIES = 500
DLQ_TTL_SECONDS = 7 * 24 * 3600
TRANSITION_DEDUPE_FIELD = "transition_dedupe"
TRANSITION_DEDUPE_TTL_SECONDS = 3600.0
MAX_TRANSITION_DEDUPE = 10000
SUPPORTED_EVENTS = (
    "cap.threshold_reached",
    "cap.exceeded",
    "user.blocked",
    "user.unblocked",
    "project_cap.enforced",
    "project_cap.lifted",
    "project_cap.threshold_reached",
    "model.access_changed",
    "model.lifecycle_notice",
    "model.first_seen",
    "model.catalog_changed",
    "user.model_violation",
    "rate_limit.threshold_reached",
    "quota_request.created",
    "quota_request.updated",
    "readiness.degraded",
    "group.cap_threshold_reached",
    "group.cap_exceeded",
    "group.blocked",
    "group.unblocked",
    "group.membership_changed",
    "wtu.pool_threshold_reached",
    "wtu.pool_exhaustion_forecast",
    "wtu.pool_reset",
    "usage.unmetered_requests",
    "protected_service_account.registered",
    "protected_service_account.removed",
    "cap_request.created",
    "cap_request.decided",
    "cap_request.restored",
    "enforcement.external_change",
    "enforcement.gate_triggered",
    "enforcement.failed",
)
SUPPORTED_EVENTS_SET = frozenset(SUPPORTED_EVENTS)
WEBHOOK_FORMATS = ("generic", "slack", "google_chat", "teams")
WEBHOOK_FORMATS_SET = frozenset(WEBHOOK_FORMATS)
MAX_WEBHOOKS = 50
DELIVERY_TIMEOUT_SECONDS = 5
MAX_DISPATCH_WORKERS = 10
MAX_PINNED_ADDRS = 4
MAX_NOTIFIED = 5000
MAX_NOTIFIED_ACTIVE = 50000
NOTIFIED_PRUNE_BATCH = 1000
CLAIM_TTL_SECONDS = 60.0
CLAIMS_FIELD = "notified_claims"
DEFAULT_EVENT_RETRIES = 2
BATCH_EVENT_RETRIES = 1
RETRY_BACKOFF_SECONDS = (0.2, 0.5)
MAX_RETRY_AFTER_SECONDS = 1.0
CIRCUIT_BREAKER_THRESHOLD = 2
_RETRYABLE_STATUSES = frozenset((429, 500, 502, 503, 504))
_CHAT_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


class _SkipWebhookWrite(Exception):
    """Internal sentinel used to abort `store.mutate` without writing when no webhook state changed."""


def sign_payload(secret: str, timestamp: str, body: bytes) -> str:
    msg = ("%s." % timestamp).encode("ascii") + body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return "sha256=" + digest


def public_webhook_view(rec: dict) -> dict:
    return {
        "id": rec.get("id"),
        "name": rec.get("name"),
        "url": rec.get("url"),
        "events": list(list_field(rec, "events", doc_name=WEBHOOKS_DOC)),
        "enabled": rec.get("enabled") is not False,
        "format": rec.get("format") if rec.get("format") in WEBHOOK_FORMATS_SET else "generic",
        "last_status": rec.get("last_status"),
        "last_error": rec.get("last_error"),
        "last_attempt_at": rec.get("last_attempt_at"),
        "created_at": rec.get("created_at"),
        "created_by": rec.get("created_by"),
        **({"updated_at": rec.get("updated_at"), "updated_by": rec.get("updated_by")}
           if rec.get("updated_at") else {}),
    }


def audit_url(url: str) -> str:
    """`url` reduced to scheme and host for the audit log: "https://hooks.example.com/***" (path, query and
    fragment withheld; "https://hooks.example.com" when the URL has none)."""
    try:
        parsed = urllib.parse.urlparse(str(url or ""))
        host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return "***"
    if not host:
        return "***"
    if ":" in host:
        host = "[%s]" % host
    origin = "%s://%s%s" % (parsed.scheme or "https", host, ":%d" % port if port else "")
    rest = (parsed.path or "").strip("/") or parsed.query or parsed.fragment
    return origin + "/***" if rest else origin


def list_webhooks(ctx) -> dict:
    doc, _ = ctx.store.load(WEBHOOKS_DOC)
    items = [public_webhook_view(w) for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC)
             if isinstance(w, dict) and w.get("id")]
    return {"object": "list", "data": items, "total": len(items)}


def create_webhook(ctx) -> dict:
    body = ctx.body or {}
    raw_url = body.get("url")
    if not isinstance(raw_url, str) or not config.valid_https_url(raw_url.strip(), check_dns=False):
        raise ApiError("bad_request", "Field 'url' must be a valid public HTTPS URL.")
    url = raw_url.strip()
    # WS3-09: resolve now as well. A host that resolves to a private / loopback / link-local / metadata address
    # (169.254.169.254.nip.io, an internal DNS name) is refused at registration; an unresolvable host is accepted with a
    # warning (DNS may not exist yet) - every delivery re-resolves, re-checks and connects only to the checked address.
    _addrs, why = config.resolve_public_ips(urllib.parse.urlparse(url).hostname or "")
    if why == "non_public":
        raise ApiError("bad_request", "Field 'url' must be a valid public HTTPS URL (the host resolves to a "
                                      "non-public address).")
    if why == "unresolvable":
        ctx.warn("webhooks", "webhook_host_unresolved",
                 "The webhook host does not resolve yet; deliveries fail until it resolves to a public address.")
    raw_name = body.get("name")
    if raw_name is not None:
        if not isinstance(raw_name, str):
            raise ApiError("bad_request", "Field 'name' must be a string.")
        if config.CONTROL_RE.search(raw_name):
            raise ApiError("bad_request", "Field 'name' must be a printable string.")
    name = (raw_name.strip() if raw_name and raw_name.strip() else url)[:120].strip()
    events = body.get("events")
    if events is None:
        events = list(SUPPORTED_EVENTS)
    if not isinstance(events, list) or not events:
        raise ApiError("bad_request", "Field 'events' must be a non-empty list of event names.")
    clean_events = []
    for ev in events:
        s = str(ev or "").strip()
        if s not in SUPPORTED_EVENTS_SET:
            raise ApiError("bad_request", "Unsupported webhook event '%s'. Valid events: %s."
                           % (s, ", ".join(SUPPORTED_EVENTS)))
        if s not in clean_events:
            clean_events.append(s)
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ApiError("bad_request", "Field 'enabled' must be a boolean.")
    raw_fmt = body.get("format", "generic")
    if not isinstance(raw_fmt, str) or raw_fmt.strip().lower() not in WEBHOOK_FORMATS_SET:
        raise ApiError("bad_request", "Field 'format' must be one of: %s." % ", ".join(WEBHOOK_FORMATS))
    fmt = raw_fmt.strip().lower()

    wh_id = "wh_" + secrets.token_hex(6)
    secret = "whsec_" + secrets.token_urlsafe(24)
    record = {
        "id": wh_id,
        "name": name,
        "url": url,
        "events": clean_events,
        "enabled": enabled,
        "format": fmt,
        "secret": secret,
        "created_at": now_iso(),
        "created_by": ctx.caller.id,
    }

    def add(doc):
        items = [w for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC) if isinstance(w, dict)]
        if len(items) >= MAX_WEBHOOKS:
            raise ApiError("bad_request", "Maximum number of webhooks (%d) reached." % MAX_WEBHOOKS)
        items.append(record)
        doc["webhooks"] = items
        return record

    ctx.store.mutate(WEBHOOKS_DOC, add)
    from . import audit
    # The audit log is readable with the caps:read scope, webhooks only with admin: the entry names the receiving
    # host, not the full URL (webhook URLs of chat and automation services carry their credential in the path or query).
    audit.write_audit(ctx, "webhook.created", target=wh_id,
                      details={"url": audit_url(url), "events": clean_events, "format": fmt})
    # Return secret once on creation (never returned on GET).
    return dict(public_webhook_view(record), secret=secret)


def update_webhook(ctx) -> dict:
    """PATCH /v1/admin/webhooks/{webhook_id}: update enabled, events, format, name, and/or rotate signing secret."""
    wh_id = str(ctx.path_params.get("webhook_id") or "").strip()
    if not WEBHOOK_ID_RE.match(wh_id):
        raise ApiError("bad_request", "Invalid webhook id.")
    body = ctx.body or {}
    updates: dict = {}
    if "name" in body:
        raw_name = body.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ApiError("bad_request", "Field 'name' must be a non-empty string.")
        if config.CONTROL_RE.search(raw_name):
            raise ApiError("bad_request", "Field 'name' must be a printable string.")
        updates["name"] = raw_name.strip()[:120]
    if "enabled" in body:
        if not isinstance(body.get("enabled"), bool):
            raise ApiError("bad_request", "Field 'enabled' must be a boolean.")
        updates["enabled"] = body["enabled"]
    if "events" in body:
        events = body.get("events")
        if not isinstance(events, list) or not events:
            raise ApiError("bad_request", "Field 'events' must be a non-empty list of event names.")
        clean_events = []
        for ev in events:
            s = str(ev or "").strip()
            if s not in SUPPORTED_EVENTS_SET:
                raise ApiError("bad_request", "Unsupported webhook event '%s'. Valid events: %s."
                               % (s, ", ".join(SUPPORTED_EVENTS)))
            if s not in clean_events:
                clean_events.append(s)
        updates["events"] = clean_events
    if "format" in body:
        raw_fmt = body.get("format")
        if not isinstance(raw_fmt, str) or raw_fmt.strip().lower() not in WEBHOOK_FORMATS_SET:
            raise ApiError("bad_request", "Field 'format' must be one of: %s." % ", ".join(WEBHOOK_FORMATS))
        updates["format"] = raw_fmt.strip().lower()
    rotate_secret = False
    if "rotate_secret" in body:
        if not isinstance(body.get("rotate_secret"), bool):
            raise ApiError("bad_request", "Field 'rotate_secret' must be a boolean.")
        rotate_secret = body["rotate_secret"]
    if not updates and not rotate_secret:
        raise ApiError("bad_request", "No updatable fields supplied.")

    new_secret = ("whsec_" + secrets.token_urlsafe(24)) if rotate_secret else None
    holder: dict = {}

    def apply_patch(doc):
        items = [dict(w) for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC) if isinstance(w, dict)]
        target = None
        for w in items:
            if w.get("id") == wh_id:
                target = w
                break
        if target is None:
            raise ApiError("not_found", "Webhook '%s' not found." % wh_id)
        target.update(updates)
        if new_secret is not None:
            target["secret"] = new_secret
        target["updated_at"] = now_iso()
        target["updated_by"] = ctx.caller.id
        doc["webhooks"] = items
        holder["record"] = dict(target)
        return target

    ctx.store.mutate(WEBHOOKS_DOC, apply_patch)
    from . import audit
    audit.write_audit(ctx, "webhook.updated", target=wh_id,
                      details={"fields": sorted(updates), "secret_rotated": rotate_secret})
    out = public_webhook_view(holder["record"])
    if new_secret is not None:
        out["secret"] = new_secret
    return out


def test_webhook(ctx) -> dict:
    """POST /v1/admin/webhooks/{webhook_id}/test: sends a signed `webhook.test` ping and records delivery health."""
    wh_id = str(ctx.path_params.get("webhook_id") or "").strip()
    if not WEBHOOK_ID_RE.match(wh_id):
        raise ApiError("bad_request", "Invalid webhook id.")
    doc, _ = ctx.store.load(WEBHOOKS_DOC, fresh=True)
    hook = next((dict(w) for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC)
                 if isinstance(w, dict) and w.get("id") == wh_id), None)
    if hook is None:
        raise ApiError("not_found", "Webhook '%s' not found." % wh_id)

    tested_at = now_iso()
    effective_fmt = _effective_format(hook)
    payload = {
        "webhook_id": wh_id,
        "name": hook.get("name"),
        "format": effective_fmt,
        "tested_by": ctx.caller.id,
        "tested_at": tested_at,
    }
    t0 = time.monotonic()
    results = _deliver_hooks(ctx, [hook], "webhook.test", payload, retries=0)
    latency_ms = int((time.monotonic() - t0) * 1000)
    res = results[0] if results else {"webhook_id": wh_id, "status": None, "delivered": False, "error": "no_result"}
    _record_delivery_statuses(ctx, results)
    from . import audit
    audit.write_audit(ctx, "webhook.tested", target=wh_id, details={
        "delivered": bool(res.get("delivered")),
        "status": res.get("status"),
        "error": res.get("error"),
        "latency_ms": latency_ms,
        "format": effective_fmt,
    })
    return {
        "object": "webhook_test",
        "webhook_id": wh_id,
        "event": "webhook.test",
        "enabled": hook.get("enabled") is not False,
        "format": effective_fmt,
        "delivered": bool(res.get("delivered")),
        "status": res.get("status"),
        "latency_ms": latency_ms,
        "error": res.get("error"),
        "tested_at": tested_at,
    }


def delete_webhook(ctx) -> dict:
    wh_id = str(ctx.path_params.get("webhook_id") or "").strip()
    if not WEBHOOK_ID_RE.match(wh_id):
        raise ApiError("bad_request", "Invalid webhook id.")

    def remove(doc):
        items = [w for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC) if isinstance(w, dict)]
        kept = [w for w in items if w.get("id") != wh_id]
        if len(kept) == len(items):
            raise ApiError("not_found", "Webhook '%s' not found." % wh_id)
        doc["webhooks"] = kept
        return True

    ctx.store.mutate(WEBHOOKS_DOC, remove)
    from . import audit
    audit.write_audit(ctx, "webhook.deleted", target=wh_id)
    return {"id": wh_id, "deleted": True}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses all 3xx redirects so a registered HTTPS endpoint cannot redirect to internal/metadata IPs."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("webhook redirect blocked (HTTP %s)" % code)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to an address that was resolved and checked beforehand (no second DNS lookup between the
    SSRF check and the connect: DNS rebinding / TOCTOU). TLS still verifies the certificate for the host name."""

    def __init__(self, host: str, pinned_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


class PinnedHTTPSResponse:
    """Context-managed HTTPS response backed by a DNS-pinned connection."""

    def __init__(self, conn: _PinnedHTTPSConnection, resp: http.client.HTTPResponse):
        self._conn = conn
        self._resp = resp
        self.status = int(resp.status)
        self.reason = resp.reason
        self.headers = resp.headers

    def read(self, amt: int | None = None) -> bytes:
        return self._resp.read() if amt is None else self._resp.read(amt)

    def close(self) -> None:
        try:
            self._resp.close()
        finally:
            self._conn.close()

    def __enter__(self) -> "PinnedHTTPSResponse":
        return self

    def __exit__(self, *args) -> bool:
        self.close()
        return False


def open_pinned_https(url: str, *, method: str = "GET", body: bytes | None = None, headers: dict | None = None,
                      timeout: float = DELIVERY_TIMEOUT_SECONDS, check_status: bool = True) -> PinnedHTTPSResponse:
    """Opens a public HTTPS URL without DNS rebinding TOCTOU or HTTP redirects.

    Resolves the hostname once, verifies every returned address is public, connects directly to a verified address
    (falling back across returned addresses, e.g. IPv6 -> IPv4, on connect-time OSError), verifies TLS against the
    original hostname, and refuses all 3xx redirects.
    """
    if not config.valid_https_url(url, check_dns=False):
        raise ValueError("webhook URL failed public IP check")
    parsed = urllib.parse.urlparse(url)
    addrs, why = config.resolve_public_ips(parsed.hostname or "")
    if not addrs:
        raise ValueError("webhook URL failed public IP check (%s)" % why)
    # Interleave IPv6 and IPv4 so a host with >=4 AAAA records still retains IPv4 fallback inside MAX_PINNED_ADDRS.
    v6 = [a for a in addrs if ":" in a]
    v4 = [a for a in addrs if ":" not in a]
    ordered: list[str] = []
    for idx_a in range(max(len(v6), len(v4))):
        if idx_a < len(v6):
            ordered.append(v6[idx_a])
        if idx_a < len(v4):
            ordered.append(v4[idx_a])
    candidates = ordered[:MAX_PINNED_ADDRS]
    total_timeout = max(0.2, float(timeout))
    deadline = time.monotonic() + total_timeout
    conn: _PinnedHTTPSConnection | None = None
    last_err: Exception | None = None
    for idx, addr in enumerate(candidates):
        remaining = max(0.2, deadline - time.monotonic())
        left = len(candidates) - idx
        per_addr = total_timeout if len(candidates) == 1 else max(0.2, remaining / left)
        cand = _PinnedHTTPSConnection(parsed.hostname, addr, port=parsed.port or 443, timeout=per_addr)
        try:
            cand.connect()
            conn = cand
            break
        except OSError as err:
            last_err = err
            try:
                cand.close()
            except Exception:  # pylint: disable=broad-except
                pass
    if conn is None:
        assert last_err is not None
        raise last_err
    try:
        if conn.sock is not None:
            conn.sock.settimeout(max(0.2, deadline - time.monotonic()))
        path = parsed.path or "/"
        if parsed.params:
            path += ";" + parsed.params
        if parsed.query:
            path += "?" + parsed.query
        conn.request(method.upper(), path, body=body, headers=dict(headers or {}))
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            # Redirects are never followed (an outbound endpoint must not bounce us to an internal address).
            resp.close()
            raise ValueError("webhook redirect blocked (HTTP %s)" % status)
        if check_status and status >= 400:
            reason, resp_headers = resp.reason, resp.headers
            resp.close()
            raise urllib.error.HTTPError(audit_url(url), status, reason, resp_headers, None)
        return PinnedHTTPSResponse(conn, resp)
    except Exception:
        conn.close()
        raise


def _default_sender(url: str, body: bytes, headers: dict) -> int:
    with open_pinned_https(url, method="POST", body=body, headers=headers,
                           timeout=DELIVERY_TIMEOUT_SECONDS) as resp:
        return resp.status


def _event_identity(event_type: str, dedupe_key: str | None) -> tuple[str, str | None]:
    if dedupe_key is not None:
        digest = hashlib.sha256(("%s\x00%s" % (event_type, dedupe_key)).encode("utf-8")).hexdigest()[:32]
        return "evt_" + digest, digest
    return "evt_" + secrets.token_hex(8), None


def _effective_format(hook: dict) -> str:
    explicit = str(hook.get("format") or "generic").strip().lower()
    if explicit in ("slack", "google_chat", "teams"):
        return explicit
    try:
        host = (urllib.parse.urlparse(str(hook.get("url") or "")).hostname or "").strip().lower()
    except ValueError:
        host = ""
    if host == "hooks.slack.com" or host.endswith(".hooks.slack.com"):
        return "slack"
    if host == "chat.googleapis.com":
        return "google_chat"
    if (host.endswith(".webhook.office.com") or host.endswith(".logic.azure.com")
            or host.endswith(".environment.api.powerplatform.com")):
        return "teams"
    return "generic"


def _sanitize_chat_text(text: str) -> str:
    clean = _CHAT_CTRL_RE.sub(" ", str(text or "")).replace("<", "[").replace(">", "]").strip()
    return clean[:1000]


def _format_summary_text(event_type: str, payload: dict) -> str:
    p = payload if isinstance(payload, dict) else {}
    if event_type == "webhook.test":
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] webhook.test: Test delivery succeeded for webhook %s." % (p.get("webhook_id") or "")
        )
    if event_type in ("cap.threshold_reached", "cap.exceeded"):
        scope = p.get("project") or p.get("scope") or "total"
        svc = (" service=%s" % p["service"]) if p.get("service") else ""
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] %s: %s reached %s%% (utilization=%s%%, scope=%s%s, on_limit=%s)."
            % (event_type, p.get("email") or "user", p.get("threshold_pct"), p.get("utilization_pct"),
               scope, svc, p.get("on_limit") or "auto")
        )
    if event_type == "user.blocked":
        svcs = ",".join(p.get("services") or []) or "all"
        projs = ",".join(p["projects"]) if isinstance(p.get("projects"), list) else (p.get("projects") or "all")
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] user.blocked: %s blocked on %s (projects=%s, trigger=%s)."
            % (p.get("email") or "user", svcs, projs, p.get("trigger") or "unknown")
        )
    if event_type == "user.unblocked":
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] user.unblocked: %s unblocked (trigger=%s)."
            % (p.get("email") or "user", p.get("trigger") or "unknown")
        )
    if event_type in ("project_cap.threshold_reached", "project_cap.enforced", "project_cap.lifted"):
        extra = ""
        if p.get("threshold_pct") is not None:
            extra += " threshold=%s%% utilization=%s%%" % (p.get("threshold_pct"), p.get("utilization_pct"))
        if p.get("amount") is not None:
            extra += " cap=%s %s" % (p.get("amount"), p.get("currency") or "USD")
        if p.get("enforcement_status"):
            extra += " status=%s" % p["enforcement_status"]
        if p.get("reason"):
            extra += " reason=%s" % p["reason"]
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] %s: project=%s period=%s%s."
            % (event_type, p.get("project_id") or "", p.get("period") or "", extra)
        )
    if event_type in ("group.cap_threshold_reached", "group.cap_exceeded"):
        proj = (" project=%s" % p["project"]) if p.get("project") else ""
        svc = (" service=%s" % p["service"]) if p.get("service") else ""
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] %s: group=%s reached %s%% (utilization=%s%%%s%s)."
            % (event_type, p.get("group") or "", p.get("threshold_pct"), p.get("utilization_pct"), proj, svc)
        )
    if event_type in ("group.blocked", "group.unblocked", "group.membership_changed"):
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] %s: group=%s trigger=%s."
            % (event_type, p.get("group") or "", p.get("trigger") or "manual")
        )
    if event_type == "enforcement.gate_triggered":
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] enforcement.gate_triggered: gate=%s status=%s aborted=%s detail=%s"
            % (p.get("gate") or "", p.get("status") or "", bool(p.get("aborted")), p.get("detail") or "")
        )
    if event_type == "enforcement.failed":
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] enforcement.failed: trigger=%s failed=%s detail=%s"
            % (p.get("trigger") or "", p.get("failed"), p.get("detail") or "")
        )
    if event_type == "enforcement.external_change":
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] enforcement.external_change: attachment=%s count=%s."
            % (p.get("attachment") or "", p.get("count") or 0)
        )
    if event_type in ("cap_request.created", "cap_request.decided", "cap_request.restored"):
        st = p.get("status") or p.get("restore_status") or "created"
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] %s: id=%s email=%s status=%s."
            % (event_type, p.get("id") or "", p.get("email") or "", st)
        )
    if event_type == "readiness.degraded":
        return _sanitize_chat_text(
            "[GCP AI Usage Caps] readiness.degraded: overall=%s." % (p.get("overall") or "degraded")
        )
    parts = []
    for k in ("email", "group", "project_id", "model", "status", "overall", "trigger", "action", "id"):
        if p.get(k) is not None:
            parts.append("%s=%s" % (k, p[k]))
    detail = " ".join(parts) if parts else "event received"
    return _sanitize_chat_text("[GCP AI Usage Caps] %s: %s." % (event_type, detail))


def _build_raw_envelope(hook: dict, event_id: str, event_type: str, timestamp_iso: str, payload: dict, *,
                        replayed: bool = False, failed_at: str | None = None,
                        replayed_at: str | None = None) -> bytes:
    envelope: dict = {
        "id": event_id,
        "event": event_type,
        "timestamp": timestamp_iso,
        "data": payload,
    }
    if replayed:
        envelope["replayed"] = True
        if failed_at:
            envelope["failed_at"] = failed_at
        if replayed_at:
            envelope["replayed_at"] = replayed_at
    if _effective_format(hook) != "generic":
        envelope["text"] = _format_summary_text(event_type, payload)
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _safe_error_code(err: Exception | None, status: int | None = None) -> str | None:
    if status is not None:
        if 200 <= int(status) < 300:
            return None
        return "http_%d" % int(status)
    if err is None:
        return None
    if isinstance(err, urllib.error.HTTPError):
        return "http_%d" % int(err.code)
    if isinstance(err, ValueError):
        msg = str(err).lower()
        if "redirect" in msg:
            return "redirect_blocked"
        if "public ip" in msg:
            return "non_public_host"
        return "ValueError"
    return type(err).__name__


def _retry_after_seconds(err: Exception) -> float | None:
    hdrs = getattr(err, "headers", None)
    if not hdrs:
        return None
    try:
        raw = hdrs.get("Retry-After")
    except Exception:  # pylint: disable=broad-except
        return None
    if not raw:
        return None
    try:
        val = float(str(raw).strip())
        if val > 0:
            return min(MAX_RETRY_AFTER_SECONDS, val)
    except ValueError:
        return None
    return None


def _is_retryable_error(err: Exception) -> bool:
    if isinstance(err, ValueError):
        return False
    if isinstance(err, urllib.error.HTTPError):
        return int(err.code) in _RETRYABLE_STATUSES
    return isinstance(err, (TimeoutError, socket.timeout, ConnectionError, OSError,
                            http.client.HTTPException, urllib.error.URLError))


class _CircuitBreaker:
    """Thread-safe per-webhook circuit breaker for a single delivery batch."""

    def __init__(self, threshold: int = CIRCUIT_BREAKER_THRESHOLD):
        self._threshold = max(1, int(threshold))
        self._lock = threading.Lock()
        self._failures: dict[str, int] = {}

    def is_open(self, webhook_id: str) -> bool:
        with self._lock:
            return self._failures.get(webhook_id, 0) >= self._threshold

    def record_success(self, webhook_id: str) -> None:
        with self._lock:
            self._failures[webhook_id] = 0

    def record_failure(self, webhook_id: str) -> bool:
        with self._lock:
            n = self._failures.get(webhook_id, 0) + 1
            self._failures[webhook_id] = n
            return n >= self._threshold


def _retry_sleep(attempt: int, retry_after: float | None = None) -> None:
    if retry_after is not None:
        delay = min(MAX_RETRY_AFTER_SECONDS, max(0.0, retry_after))
    elif RETRY_BACKOFF_SECONDS:
        base = float(RETRY_BACKOFF_SECONDS[min(attempt, len(RETRY_BACKOFF_SECONDS) - 1)])
        delay = base * random.uniform(0.8, 1.2) if base > 0 else 0.0
    else:
        delay = 0.0
    if delay > 0:
        time.sleep(delay)


def _deliver_single_hook(hook: dict, *, deliver, event_id: str, idem_key: str | None, event_type: str,
                         ts: str, ts_iso: str, payload: dict, retries: int = 0,
                         breaker: _CircuitBreaker | None = None,
                         replayed: bool = False, failed_at: str | None = None,
                         replayed_at: str | None = None) -> dict:
    wid = str(hook.get("id") or "")
    if breaker is not None and wid and breaker.is_open(wid):
        return {"webhook_id": wid, "status": None, "delivered": False, "error": "circuit_open",
                "skipped": True, "attempts": 0, "at": ts_iso}
    raw = _build_raw_envelope(hook, event_id, event_type, ts_iso, payload,
                              replayed=replayed, failed_at=failed_at, replayed_at=replayed_at)
    sig = sign_payload(str(hook.get("secret") or ""), ts, raw)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "GcpAiUsageCapsApi-Webhook/1.0",
        "X-Webhook-Id": wid,
        "X-Webhook-Event": event_type,
        "X-Webhook-Timestamp": ts,
        "X-Signature-256": sig,
    }
    if idem_key is not None:
        headers["Idempotency-Key"] = idem_key
    if replayed:
        headers["X-Webhook-Replayed"] = "true"
    max_attempts = max(1, int(retries) + 1)
    last_status: int | None = None
    last_err: str | None = None
    attempts_done = 0
    for attempt in range(max_attempts):
        if attempt > 0 and breaker is not None and wid and breaker.is_open(wid):
            break
        attempts_done = attempt + 1
        try:
            status = int(deliver(hook["url"], raw, headers))
            last_status = status
            if 200 <= status < 300:
                if breaker is not None and wid:
                    breaker.record_success(wid)
                return {"webhook_id": wid, "status": status, "delivered": True, "error": None,
                        "attempts": attempts_done, "at": now_iso()}
            last_err = _safe_error_code(None, status=status)
            if status in _RETRYABLE_STATUSES and attempt + 1 < max_attempts:
                _retry_sleep(attempt)
                continue
            break
        except Exception as err:  # pylint: disable=broad-except
            if isinstance(err, urllib.error.HTTPError):
                last_status = int(err.code)
            else:
                last_status = None
            last_err = _safe_error_code(err)
            if _is_retryable_error(err) and attempt + 1 < max_attempts:
                _retry_sleep(attempt, retry_after=_retry_after_seconds(err))
                continue
            break
    if breaker is not None and wid:
        breaker.record_failure(wid)
    LOG.warning("webhook delivery failed id=%s event=%s status=%s error=%s attempts=%d",
                wid, event_type, last_status, last_err, attempts_done)
    return {"webhook_id": wid, "status": last_status, "delivered": False, "error": last_err,
            "attempts": attempts_done, "at": now_iso()}


def _apply_delivery_statuses(doc: dict, statuses_by_wid: dict[str, dict]) -> bool:
    if not statuses_by_wid:
        return False
    items = list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC)
    if not items:
        return False
    changed = False
    new_items = []
    for w in items:
        if not isinstance(w, dict):
            continue
        wid = str(w.get("id") or "")
        st = statuses_by_wid.get(wid)
        if st is not None:
            w = dict(w)
            w["last_status"] = st.get("status")
            w["last_error"] = st.get("error")
            w["last_attempt_at"] = st.get("at") or now_iso()
            changed = True
        new_items.append(w)
    if changed:
        doc["webhooks"] = new_items
    return changed


def _collect_status_updates(results: list[dict]) -> dict[str, dict]:
    updates: dict[str, dict] = {}
    for r in results or ():
        if not isinstance(r, dict) or r.get("skipped") or not r.get("webhook_id"):
            continue
        updates[str(r["webhook_id"])] = r
    return updates


def _record_delivery_statuses(ctx, results: list[dict]) -> None:
    if getattr(ctx, "simulation", False):
        return
    updates = _collect_status_updates(results)
    if not updates:
        return

    def _mut(doc):
        if not _apply_delivery_statuses(doc, updates):
            raise _SkipWebhookWrite()
        return doc

    try:
        ctx.store.mutate(WEBHOOKS_DOC, _mut)
    except _SkipWebhookWrite:
        pass
    except Exception:  # pylint: disable=broad-except
        pass


def _unwrap_store_and_sender(store_or_ctx, sender=None):
    """Accepts either a `DocStore` or a request `Ctx`, returning `(store, sender)`."""
    if hasattr(store_or_ctx, "store"):
        ctx = store_or_ctx
        eff_sender = sender or getattr(getattr(ctx, "app", None), "webhook_sender", None)
        return ctx.store, eff_sender
    return store_or_ctx, sender


def _dlq_is_expired(entry: dict, now_ts: float) -> bool:
    exp = entry.get("expires_at")
    if isinstance(exp, str) and exp:
        parsed = parse_rfc3339(exp)
        if parsed is not None:
            return parsed.timestamp() <= now_ts
    failed = entry.get("failed_at")
    if isinstance(failed, str) and failed:
        parsed = parse_rfc3339(failed)
        if parsed is not None:
            return parsed.timestamp() + DLQ_TTL_SECONDS <= now_ts
    return False


def _make_dlq_entry(res: dict, *, event_type: str, event_id: str, idem_key: str | None,
                    payload: dict, created_at: str | None = None,
                    now_dt: dt.datetime | None = None) -> dict:
    if now_dt is None:
        try:
            now_dt = dt.datetime.fromisoformat(str(now_iso()).replace("Z", "+00:00"))
        except ValueError:
            now_dt = dt.datetime.now(dt.timezone.utc)
    exp_dt = now_dt + dt.timedelta(seconds=DLQ_TTL_SECONDS)
    failed_iso = iso_z(now_dt)
    return {
        "id": "dlq_" + secrets.token_hex(8),
        "webhook_id": str(res.get("webhook_id") or ""),
        "event": event_type,
        "event_id": event_id,
        "idem_key": idem_key,
        "payload": copy.deepcopy(payload) if isinstance(payload, dict) else {},
        "created_at": str(created_at or failed_iso),
        "failed_at": failed_iso,
        "expires_at": iso_z(exp_dt),
        "last_status": res.get("status"),
        "last_error": res.get("error") or ("circuit_open" if res.get("skipped") else "delivery_failed"),
        "attempts": int(res.get("attempts") or 0),
        "replayed_attempts": 0,
    }


def _enqueue_dead_letters(store, entries: list[dict]) -> int:
    """Atomically appends failed one-shot webhook deliveries into bounded `webhook_dlq` (max 500). Never raises."""
    if not entries or store is None or not hasattr(store, "mutate"):
        return 0
    now_ts = time.time()
    added = {"n": 0}

    def _mut(doc):
        added["n"] = 0
        raw_items = list_field(doc, "items", doc_name=WEBHOOK_DLQ_DOC)
        kept = [it for it in raw_items if isinstance(it, dict) and it.get("id") and not _dlq_is_expired(it, now_ts)]
        existing_keys = {(str(it.get("webhook_id") or ""), str(it.get("event_id") or "")) for it in kept}
        for ent in entries:
            wid = str(ent.get("webhook_id") or "")
            eid = str(ent.get("event_id") or "")
            if not wid or not eid or (wid, eid) in existing_keys:
                continue
            existing_keys.add((wid, eid))
            kept.append(dict(ent))
            added["n"] += 1
        if len(kept) > MAX_DLQ_ENTRIES:
            kept = kept[-MAX_DLQ_ENTRIES:]
        if added["n"] == 0 and len(kept) == len(raw_items):
            raise _SkipWebhookWrite()
        doc["items"] = kept
        doc["updated_at"] = now_iso()
        return doc

    try:
        store.mutate(WEBHOOK_DLQ_DOC, _mut)
    except _SkipWebhookWrite:
        return 0
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("webhook DLQ write failed: %s", type(err).__name__)
        return 0
    return added["n"]


def _public_dlq_view(entry: dict) -> dict:
    return {
        "id": entry.get("id"),
        "webhook_id": entry.get("webhook_id"),
        "event": entry.get("event"),
        "event_id": entry.get("event_id"),
        "payload": entry.get("payload") if isinstance(entry.get("payload"), dict) else {},
        "created_at": entry.get("created_at") or entry.get("failed_at"),
        "failed_at": entry.get("failed_at"),
        "expires_at": entry.get("expires_at"),
        "last_status": entry.get("last_status"),
        "last_error": entry.get("last_error"),
        "attempts": int(entry.get("attempts") or 0),
        "replayed_attempts": int(entry.get("replayed_attempts") or 0),
        **({"last_replayed_at": entry.get("last_replayed_at")} if entry.get("last_replayed_at") else {}),
    }


def list_dead_letters(store, *, limit: int = 100, webhook_id: str | None = None,
                      event: str | None = None) -> dict:
    """Lists unexpired dead-letter webhook deliveries from `webhook_dlq`."""
    real_store, _ = _unwrap_store_and_sender(store)
    lim = max(1, min(MAX_DLQ_ENTRIES, int(limit or 100)))
    now_ts = time.time()
    doc, _ = real_store.load(WEBHOOK_DLQ_DOC, fresh=True)
    items = [
        _public_dlq_view(it)
        for it in list_field(doc, "items", doc_name=WEBHOOK_DLQ_DOC)
        if isinstance(it, dict) and it.get("id") and not _dlq_is_expired(it, now_ts)
    ]
    if webhook_id:
        wid = str(webhook_id).strip()
        items = [it for it in items if it.get("webhook_id") == wid]
    if event:
        ev = str(event).strip()
        items = [it for it in items if it.get("event") == ev]
    page = items[:lim]
    return {
        "object": "list",
        "data": page,
        "total": len(items),
        "limit": lim,
        "has_more": len(items) > lim,
    }


def replay_dead_letters(store, *, ids: list[str] | None = None, limit: int = 50,
                        webhook_id: str | None = None, sender=None,
                        retries: int = 1) -> dict:
    """Replays queued dead-letter webhook deliveries using current webhook configs and removes succeeded/orphaned
    entries atomically from `webhook_dlq`.

    Atomically claims selected entries before delivery so concurrent replay requests never double-deliver, preserves
    the original event creation timestamp in `envelope.timestamp`, and marks replayed deliveries with
    `replayed=true`, `failed_at`, `replayed_at`, and header `X-Webhook-Replayed: true`."""
    real_store, eff_sender = _unwrap_store_and_sender(store, sender=sender)
    deliver = eff_sender or _default_sender
    lim = max(1, min(MAX_DLQ_ENTRIES, int(limit or 50)))
    wanted_ids = {str(i).strip() for i in ids if isinstance(i, str) and str(i).strip()} if ids is not None else None
    wid_filter = str(webhook_id).strip() if webhook_id else None

    wh_doc, _ = real_store.load(WEBHOOKS_DOC, fresh=True)
    hooks_by_id = {
        str(w["id"]): dict(w)
        for w in list_field(wh_doc, "webhooks", doc_name=WEBHOOKS_DOC)
        if isinstance(w, dict) and w.get("id")
    }

    claim_token = secrets.token_hex(8)
    selected: list[dict] = []
    remaining_holder = {"n": 0}

    def _claim_dlq(doc):
        selected.clear()
        now_c = time.time()
        raw_items = list_field(doc, "items", doc_name=WEBHOOK_DLQ_DOC)
        live = [dict(it) for it in raw_items if isinstance(it, dict) and it.get("id") and not _dlq_is_expired(it, now_c)]
        dirty = len(live) != len(raw_items)
        for it in live:
            if len(selected) >= lim:
                break
            iid = str(it["id"])
            if wanted_ids is not None and iid not in wanted_ids:
                continue
            if wid_filter and it.get("webhook_id") != wid_filter:
                continue
            cexp = it.get("_claim_expires_at")
            if isinstance(cexp, (int, float)) and cexp > now_c:
                continue
            it["_claim_token"] = claim_token
            it["_claim_expires_at"] = now_c + CLAIM_TTL_SECONDS
            selected.append(dict(it))
            dirty = True
        remaining_holder["n"] = len(live)
        if not dirty:
            raise _SkipWebhookWrite()
        doc["items"] = live[-MAX_DLQ_ENTRIES:]
        return doc

    try:
        real_store.mutate(WEBHOOK_DLQ_DOC, _claim_dlq)
    except _SkipWebhookWrite:
        pass

    results: list[dict] = []
    remove_ids: set[str] = set()
    failed_updates: dict[str, dict] = {}
    status_results: list[dict] = []
    delivered_cnt = failed_cnt = dropped_cnt = 0
    breaker = _CircuitBreaker(threshold=CIRCUIT_BREAKER_THRESHOLD)
    claimed_ids = {str(ent["id"]) for ent in selected}

    try:
        for ent in selected:
            dlq_id = str(ent["id"])
            wid = str(ent.get("webhook_id") or "")
            ev_type = str(ent.get("event") or "")
            ev_id = str(ent.get("event_id") or ("evt_" + secrets.token_hex(8)))
            idem_key = ent.get("idem_key") or ev_id
            payload = ent.get("payload") if isinstance(ent.get("payload"), dict) else {}
            orig_ts_iso = str(ent.get("created_at") or ent.get("failed_at") or now_iso())
            failed_at_iso = str(ent.get("failed_at") or orig_ts_iso)
            hook = hooks_by_id.get(wid)
            if hook is None:
                remove_ids.add(dlq_id)
                dropped_cnt += 1
                results.append({"id": dlq_id, "webhook_id": wid, "event": ev_type,
                                "delivered": False, "dropped": True, "error": "webhook_deleted"})
                continue
            if hook.get("enabled") is False:
                failed_cnt += 1
                results.append({"id": dlq_id, "webhook_id": wid, "event": ev_type,
                                "delivered": False, "skipped": True, "error": "webhook_disabled"})
                continue
            ts = str(int(time.time()))
            replayed_at_iso = now_iso()
            res = _deliver_single_hook(
                hook, deliver=deliver, event_id=ev_id, idem_key=str(idem_key), event_type=ev_type,
                ts=ts, ts_iso=orig_ts_iso, payload=payload, retries=retries, breaker=breaker,
                replayed=True, failed_at=failed_at_iso, replayed_at=replayed_at_iso,
            )
            status_results.append(res)
            if res.get("delivered"):
                remove_ids.add(dlq_id)
                delivered_cnt += 1
                results.append({"id": dlq_id, "webhook_id": wid, "event": ev_type,
                                "delivered": True, "status": res.get("status"), "error": None})
            else:
                failed_cnt += 1
                failed_updates[dlq_id] = {
                    "last_status": res.get("status"),
                    "last_error": res.get("error"),
                    "last_replayed_at": res.get("at") or replayed_at_iso,
                    "attempts_delta": int(res.get("attempts") or 0),
                }
                results.append({"id": dlq_id, "webhook_id": wid, "event": ev_type,
                                "delivered": False, "status": res.get("status"), "error": res.get("error")})
    finally:
        if claimed_ids or remove_ids or failed_updates:
            def _upd_dlq(doc):
                now_m = time.time()
                cur_items = list_field(doc, "items", doc_name=WEBHOOK_DLQ_DOC)
                new_items = []
                for it in cur_items:
                    if not isinstance(it, dict) or not it.get("id") or _dlq_is_expired(it, now_m):
                        continue
                    iid = str(it["id"])
                    if iid in remove_ids:
                        continue
                    it = dict(it)
                    if it.get("_claim_token") == claim_token:
                        it.pop("_claim_token", None)
                        it.pop("_claim_expires_at", None)
                    if iid in failed_updates:
                        fu = failed_updates[iid]
                        it["last_status"] = fu["last_status"]
                        it["last_error"] = fu["last_error"]
                        it["last_replayed_at"] = fu["last_replayed_at"]
                        it["replayed_attempts"] = int(it.get("replayed_attempts") or 0) + 1
                        it["attempts"] = int(it.get("attempts") or 0) + fu["attempts_delta"]
                    new_items.append(it)
                doc["items"] = new_items[-MAX_DLQ_ENTRIES:]
                doc["updated_at"] = now_iso()
                remaining_holder["n"] = len(doc["items"])
                return doc

            try:
                real_store.mutate(WEBHOOK_DLQ_DOC, _upd_dlq)
            except Exception:  # pylint: disable=broad-except
                pass

    updates = _collect_status_updates(status_results)
    if updates:
        def _upd_wh(doc):
            if not _apply_delivery_statuses(doc, updates):
                raise _SkipWebhookWrite()
            return doc

        try:
            real_store.mutate(WEBHOOKS_DOC, _upd_wh)
        except (_SkipWebhookWrite, Exception):  # pylint: disable=broad-except
            pass

    return {
        "object": "webhook_dlq_replay",
        "attempted": len(selected),
        "delivered": delivered_cnt,
        "failed": failed_cnt,
        "dropped": dropped_cnt,
        "remaining": remaining_holder["n"],
        "results": results,
    }


def handle_list_dead_letters(ctx) -> dict:
    """GET /v1/admin/webhooks/dlq?limit=&webhook_id=&event="""
    params = ctx.params or {}
    raw_lim = params.get("limit")
    limit = 100
    if raw_lim not in (None, ""):
        try:
            limit = int(str(raw_lim).strip())
        except ValueError:
            raise ApiError("bad_request", "Parameter 'limit' must be an integer between 1 and %d." % MAX_DLQ_ENTRIES)
        if not (1 <= limit <= MAX_DLQ_ENTRIES):
            raise ApiError("bad_request", "Parameter 'limit' must be between 1 and %d." % MAX_DLQ_ENTRIES)
    wh_id = str(params.get("webhook_id") or "").strip() or None
    if wh_id is not None and not WEBHOOK_ID_RE.match(wh_id):
        raise ApiError("bad_request", "Invalid webhook_id parameter.")
    ev = str(params.get("event") or "").strip() or None
    if ev is not None and ev not in SUPPORTED_EVENTS_SET:
        raise ApiError("bad_request", "Unsupported webhook event '%s'." % ev)
    return list_dead_letters(ctx.store, limit=limit, webhook_id=wh_id, event=ev)


def handle_replay_dead_letters(ctx) -> dict:
    """POST /v1/admin/webhooks/dlq/replay {ids?, limit?, webhook_id?}"""
    body = ctx.body or {}
    if not isinstance(body, dict):
        raise ApiError("bad_request", "Request body must be a JSON object.")
    raw_ids = body.get("ids")
    ids: list[str] | None = None
    if raw_ids is not None:
        if not isinstance(raw_ids, list) or len(raw_ids) > MAX_DLQ_ENTRIES:
            raise ApiError("bad_request", "Field 'ids' must be a list of up to %d dead-letter IDs." % MAX_DLQ_ENTRIES)
        ids = []
        for item in raw_ids:
            s = str(item or "").strip()
            if not DLQ_ID_RE.match(s):
                raise ApiError("bad_request", "Invalid dead-letter id '%s'." % s[:40])
            if s not in ids:
                ids.append(s)
    raw_lim = body.get("limit")
    limit = 50
    if raw_lim is not None:
        if isinstance(raw_lim, bool) or not isinstance(raw_lim, int) or not (1 <= raw_lim <= MAX_DLQ_ENTRIES):
            raise ApiError("bad_request", "Field 'limit' must be an integer between 1 and %d." % MAX_DLQ_ENTRIES)
        limit = raw_lim
    wh_id = body.get("webhook_id")
    if wh_id is not None:
        if not isinstance(wh_id, str) or not WEBHOOK_ID_RE.match(wh_id.strip()):
            raise ApiError("bad_request", "Field 'webhook_id' must be a valid webhook id.")
        wh_id = wh_id.strip()
    out = replay_dead_letters(
        ctx.store, ids=ids, limit=limit, webhook_id=wh_id,
        sender=getattr(ctx.app, "webhook_sender", None),
    )
    from . import audit
    audit.write_audit(ctx, "webhook.dlq_replayed", target=wh_id or "all", details={
        "attempted": out["attempted"], "delivered": out["delivered"],
        "failed": out["failed"], "dropped": out["dropped"], "remaining": out["remaining"],
    })
    return out


def _prune_transition_dedupe(entries: dict, now_ts: float) -> dict:
    kept = {
        str(k): float(v) for k, v in (entries or {}).items()
        if isinstance(v, (int, float)) and not isinstance(v, bool) and float(v) > now_ts
    }
    if len(kept) > MAX_TRANSITION_DEDUPE:
        for k, _ in sorted(kept.items(), key=lambda kv: kv[1])[:len(kept) - MAX_TRANSITION_DEDUPE]:
            kept.pop(k, None)
    return kept


def _claim_transition_keys(ctx, keys: list[str]) -> set[str]:
    """Atomically claims deterministic transition dedupe keys so overlapping cycles never duplicate `user.blocked` /
    `user.unblocked` deliveries. Returns the subset of `keys` newly claimed by this caller."""
    uniq = list(dict.fromkeys(k for k in keys if k))
    if not uniq or getattr(ctx, "simulation", False):
        return set(uniq)
    claimed: set[str] = set()

    def _mut(doc):
        claimed.clear()
        now_ts = time.time()
        raw = dict_field(doc, TRANSITION_DEDUPE_FIELD, doc_name=WEBHOOKS_DOC)
        cur = _prune_transition_dedupe(raw, now_ts)
        dirty = len(cur) != len(raw)
        exp = now_ts + TRANSITION_DEDUPE_TTL_SECONDS
        for k in uniq:
            if k not in cur:
                cur[k] = exp
                claimed.add(k)
                dirty = True
        if not dirty:
            raise _SkipWebhookWrite()
        doc[TRANSITION_DEDUPE_FIELD] = cur
        return doc

    try:
        ctx.store.mutate(WEBHOOKS_DOC, _mut)
    except _SkipWebhookWrite:
        return set()
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("webhook transition dedupe failed (%s); sending without dedupe", type(err).__name__)
        return set(uniq)
    return claimed


def _deliver_hooks(ctx, hooks: list[dict], event_type: str, payload: dict, *, sender=None,
                   dedupe_key: str | None = None, retries: int = 0,
                   breaker: _CircuitBreaker | None = None,
                   meta_out: dict | None = None) -> list[dict]:
    if not hooks:
        return []
    ts = str(int(time.time()))
    ts_iso = now_iso()
    event_id, idem_key = _event_identity(event_type, dedupe_key)
    if meta_out is not None:
        meta_out["event_id"] = event_id
        meta_out["idem_key"] = idem_key
        meta_out["ts_iso"] = ts_iso
    deliver = sender or getattr(ctx.app, "webhook_sender", None) or _default_sender

    def _send_one(hook: dict) -> dict:
        return _deliver_single_hook(
            hook, deliver=deliver, event_id=event_id, idem_key=idem_key, event_type=event_type,
            ts=ts, ts_iso=ts_iso, payload=payload, retries=retries, breaker=breaker,
        )

    if len(hooks) == 1:
        return [_send_one(hooks[0])]
    workers = min(MAX_DISPATCH_WORKERS, len(hooks))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-wh") as pool:
        return list(pool.map(_send_one, hooks))


def dispatch_event(ctx, event_type: str, payload: dict, *, sender=None,
                   retries: int = DEFAULT_EVENT_RETRIES, dedupe_key: str | None = None) -> list[dict]:
    """Delivers an event to every enabled webhook subscribed to `event_type` with bounded retries and persistent DLQ
    on failure. Never raises."""
    if getattr(ctx, "simulation", False):
        return []
    if event_type not in SUPPORTED_EVENTS_SET:
        return []
    doc, _ = ctx.store.load(WEBHOOKS_DOC)
    hooks = [w for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC)
             if isinstance(w, dict) and w.get("enabled") is not False and event_type in list_field(w, "events")]
    if not hooks:
        return []
    meta: dict = {}
    results = _deliver_hooks(ctx, hooks, event_type, payload, sender=sender, dedupe_key=dedupe_key,
                             retries=retries, meta_out=meta)
    _record_delivery_statuses(ctx, results)
    dlq_entries = [
        _make_dlq_entry(r, event_type=event_type, event_id=meta.get("event_id") or ("evt_" + secrets.token_hex(8)),
                        idem_key=meta.get("idem_key"), payload=payload, created_at=meta.get("ts_iso"))
        for r in results if isinstance(r, dict) and not r.get("delivered") and r.get("webhook_id")
    ]
    if dlq_entries:
        _enqueue_dead_letters(ctx.store, dlq_entries)
    return results


def dispatch_events_batch(ctx, events: list, *, sender=None,
                          retries: int = BATCH_EVENT_RETRIES,
                          breaker_threshold: int = CIRCUIT_BREAKER_THRESHOLD) -> list[list[dict]]:
    """Concurrently dispatches a batch of `(event_type, payload)` or `(event_type, payload, dedupe_key)` one-shot
    events with bounded retries, per-webhook circuit breaker, transition dedupe (when `dedupe_key` is supplied), and
    persistent DLQ for any failed or circuit-breaker-skipped delivery. Never raises."""
    if getattr(ctx, "simulation", False) or not events:
        return []
    doc, _ = ctx.store.load(WEBHOOKS_DOC)
    hooks_cache: dict[str, list[dict]] = {}
    raw_tasks: list[tuple[int, int, dict, str, dict, str, str | None, str, str, str | None]] = []
    out: list[list[dict]] = [[] for _ in events]
    dedupe_claims_needed: list[str] = []
    for ev_idx, item in enumerate(events):
        if len(item) >= 3:
            event_type, payload, dedupe_key = item[0], item[1], item[2]
        else:
            event_type, payload, dedupe_key = item[0], item[1], None
        if event_type not in SUPPORTED_EVENTS_SET:
            continue
        hooks = hooks_cache.get(event_type)
        if hooks is None:
            hooks = _subscribed_hooks(doc, event_type)
            hooks_cache[event_type] = hooks
        if not hooks:
            continue
        ts = str(int(time.time()))
        ts_iso = now_iso()
        event_id, idem_key = _event_identity(event_type, dedupe_key)
        out[ev_idx] = [None] * len(hooks)  # type: ignore[list-item]
        for h_idx, h in enumerate(hooks):
            claim_key = _hook_notified_key("%s|%s" % (event_type, dedupe_key), str(h["id"])) if dedupe_key else None
            if claim_key:
                dedupe_claims_needed.append(claim_key)
            raw_tasks.append((ev_idx, h_idx, h, event_type, payload, event_id, idem_key, ts, ts_iso, claim_key))
    if not raw_tasks:
        return out
    claimed = _claim_transition_keys(ctx, dedupe_claims_needed) if dedupe_claims_needed else set()
    tasks = []
    for t in raw_tasks:
        ev_idx, h_idx, hook, event_type, payload, event_id, idem_key, ts, ts_iso, claim_key = t
        if claim_key is not None and claim_key not in claimed:
            out[ev_idx][h_idx] = {
                "webhook_id": str(hook.get("id") or ""),
                "status": None,
                "delivered": False,
                "error": "deduplicated",
                "skipped": True,
                "deduplicated": True,
                "attempts": 0,
                "at": ts_iso,
            }
            continue
        tasks.append((ev_idx, h_idx, hook, event_type, payload, event_id, idem_key, ts, ts_iso))
    if not tasks:
        return out
    deliver = sender or getattr(ctx.app, "webhook_sender", None) or _default_sender
    breaker = _CircuitBreaker(threshold=breaker_threshold)

    def _run_task(t):
        ev_idx, h_idx, hook, event_type, payload, event_id, idem_key, ts, ts_iso = t
        res = _deliver_single_hook(
            hook, deliver=deliver, event_id=event_id, idem_key=idem_key, event_type=event_type,
            ts=ts, ts_iso=ts_iso, payload=payload, retries=retries, breaker=breaker,
        )
        return ev_idx, h_idx, res, event_type, payload, event_id, idem_key

    flat_results: list[dict] = []
    dlq_entries: list[dict] = []
    if len(tasks) == 1:
        ei, hi, r0, ev_t, pl, eid, ik = _run_task(tasks[0])
        out[ei][hi] = r0
        flat_results.append(r0)
        if isinstance(r0, dict) and not r0.get("delivered") and r0.get("webhook_id"):
            dlq_entries.append(_make_dlq_entry(r0, event_type=ev_t, event_id=eid, idem_key=ik, payload=pl,
                                               created_at=r0.get("at")))
    else:
        workers = min(MAX_DISPATCH_WORKERS, len(tasks))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-whe") as pool:
            for ei, hi, ri, ev_t, pl, eid, ik in pool.map(_run_task, tasks):
                out[ei][hi] = ri
                flat_results.append(ri)
                if isinstance(ri, dict) and not ri.get("delivered") and ri.get("webhook_id"):
                    dlq_entries.append(_make_dlq_entry(ri, event_type=ev_t, event_id=eid, idem_key=ik, payload=pl,
                                                       created_at=ri.get("at")))
    _record_delivery_statuses(ctx, flat_results)
    if dlq_entries:
        _enqueue_dead_letters(ctx.store, dlq_entries)
    return out


def _hook_notified_key(key: str, webhook_id: str) -> str:
    return "%s|wh:%s" % (key, webhook_id)


def _notified_sort_key(item: tuple[str, object]) -> tuple[float, str]:
    k, v = item
    parsed = parse_rfc3339(v) if isinstance(v, str) else None
    ts = parsed.timestamp() if parsed is not None else float("-inf")
    return (ts, str(k))


def _extract_period_start(key: str) -> str | None:
    """Returns the embedded RFC3339 period/window start from threshold/pool/WTU/project-cap dedupe keys, or None."""
    base_key = key.split("|wh:", 1)[0]
    parts = base_key.split("|")
    for cand in parts[1:]:
        if cand and cand != "all" and "T" in cand and parse_rfc3339(cand) is not None:
            return cand
    return None


def _prune_notified(sent: dict, *, active_period_starts=None) -> None:
    active_set = {str(p) for p in (active_period_starts or ()) if isinstance(p, str) and p}
    if active_set:
        active_dts = [parse_rfc3339(p) for p in active_set]
        min_active_dt = min((d for d in active_dts if d is not None), default=None)
        if min_active_dt is not None:
            for k in list(sent):
                ps = _extract_period_start(str(k))
                if ps is not None and ps not in active_set:
                    ps_dt = parse_rfc3339(ps)
                    if ps_dt is not None and ps_dt < min_active_dt:
                        sent.pop(k, None)
    if len(sent) <= MAX_NOTIFIED:
        return
    if active_set:
        # Preserve current-period dedupe keys (up to MAX_NOTIFIED_ACTIVE) so 5,000+ active users never thrash.
        inactive = [item for item in sent.items() if _extract_period_start(str(item[0])) not in active_set]
        if inactive:
            need = max(NOTIFIED_PRUNE_BATCH, len(sent) - MAX_NOTIFIED)
            for k, _ in sorted(inactive, key=_notified_sort_key)[:need]:
                sent.pop(k, None)
        if len(sent) > MAX_NOTIFIED_ACTIVE:
            drop_count = max(NOTIFIED_PRUNE_BATCH, len(sent) - MAX_NOTIFIED_ACTIVE)
            for k, _ in sorted(sent.items(), key=_notified_sort_key)[:drop_count]:
                sent.pop(k, None)
        return
    drop_count = max(NOTIFIED_PRUNE_BATCH, len(sent) - MAX_NOTIFIED)
    for k, _ in sorted(sent.items(), key=_notified_sort_key)[:drop_count]:
        sent.pop(k, None)


def _prune_claims(claims: dict, now_ts: float) -> dict:
    return {
        k: v for k, v in (claims or {}).items()
        if isinstance(v, dict) and float(v.get("expires_at") or 0.0) > now_ts
    }


def _subscribed_hooks(doc: dict, event_type: str) -> list[dict]:
    return [
        w for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC)
        if isinstance(w, dict) and w.get("enabled") is not False
        and event_type in list_field(w, "events") and w.get("id")
    ]


def has_subscribers(ctx, event_types) -> bool:
    """True if at least one enabled webhook subscribes to any of `event_types` (read-only)."""
    if getattr(ctx, "simulation", False):
        return False
    wanted = set(event_types or ()) & SUPPORTED_EVENTS_SET
    if not wanted:
        return False
    try:
        doc, _ = ctx.store.load(WEBHOOKS_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return False
    for w in list_field(doc, "webhooks", doc_name=WEBHOOKS_DOC):
        if isinstance(w, dict) and w.get("enabled") is not False and w.get("id"):
            if wanted & set(list_field(w, "events")):
                return True
    return False


def dispatch_batch_once(ctx, items: list[tuple[str, str, dict]], *,
                        active_period_starts=None) -> dict[str, bool]:
    """Dispatches a batch of `(key, event_type, payload)` events at most once per `(key, webhook)`.

    - Skips `webhooks.json` mutation completely when 0 enabled webhooks subscribe to an event (0 GCS writes).
    - Atomically claims `(key, webhook_id)` with a short TTL (`CLAIM_TTL_SECONDS`) in a single `store.mutate`
      BEFORE performing HTTP delivery so concurrent instances do not duplicate deliveries.
    - Derives a deterministic `id` and `Idempotency-Key` header from `(event_type, key)`.
    - Releases claims and records succeeded deliveries in a single `store.mutate` afterward (failed hooks release
      their claim so subsequent retries succeed without duplicating already-delivered webhooks).
    """
    if getattr(ctx, "simulation", False) or not items:
        return {}
    deduped: list[tuple[str, str, dict]] = []
    seen_keys: set[str] = set()
    for key, event_type, payload in items:
        if not key or key in seen_keys or event_type not in SUPPORTED_EVENTS_SET:
            continue
        seen_keys.add(key)
        deduped.append((key, event_type, payload))
    if not deduped:
        return {}
    try:
        doc, _ = ctx.store.load(WEBHOOKS_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return {}
    sent_snap = doc.get("notified") if isinstance(doc.get("notified"), dict) else {}
    claims_snap = _prune_claims(doc.get(CLAIMS_FIELD) if isinstance(doc.get(CLAIMS_FIELD), dict) else {}, time.time())
    hooks_cache: dict[str, list[dict]] = {}
    candidates: list[tuple[str, str, dict]] = []
    any_actionable = False
    for key, event_type, payload in deduped:
        if key in sent_snap:
            continue
        hooks = hooks_cache.get(event_type)
        if hooks is None:
            hooks = _subscribed_hooks(doc, event_type)
            hooks_cache[event_type] = hooks
        if not hooks:
            # 0 webhooks subscribe to this event: do not mutate `webhooks.json`.
            continue
        candidates.append((key, event_type, payload))
        wids = [str(h["id"]) for h in hooks]
        if all(_hook_notified_key(key, wid) in sent_snap for wid in wids):
            any_actionable = True
        elif any(_hook_notified_key(key, wid) not in sent_snap
                 and _hook_notified_key(key, wid) not in claims_snap for wid in wids):
            any_actionable = True
    if not candidates or not any_actionable:
        return {}

    claim_token = secrets.token_hex(8)
    completed: dict[str, bool] = {}
    to_deliver: list[tuple[str, str, dict, list[dict], list[str]]] = []

    def claim_mut(cur):
        completed.clear()
        to_deliver.clear()
        now_ts = time.time()
        ts_now = now_iso()
        sent = dict(dict_field(cur, "notified", doc_name=WEBHOOKS_DOC))
        raw_claims = dict_field(cur, CLAIMS_FIELD, doc_name=WEBHOOKS_DOC)
        claims = _prune_claims(raw_claims, now_ts)
        cur_hooks_cache: dict[str, list[dict]] = {}
        dirty = len(claims) != len(raw_claims)
        for key, event_type, payload in candidates:
            if key in sent:
                continue
            cur_hooks = cur_hooks_cache.get(event_type)
            if cur_hooks is None:
                cur_hooks = _subscribed_hooks(cur, event_type)
                cur_hooks_cache[event_type] = cur_hooks
            if not cur_hooks:
                continue
            wids = [str(h["id"]) for h in cur_hooks]
            claimed_hooks: list[dict] = []
            for h in cur_hooks:
                wid = str(h["id"])
                hk = _hook_notified_key(key, wid)
                if hk in sent or hk in claims:
                    continue
                claims[hk] = {"token": claim_token, "expires_at": now_ts + CLAIM_TTL_SECONDS}
                claimed_hooks.append(dict(h))
                dirty = True
            if claimed_hooks:
                to_deliver.append((key, event_type, payload, claimed_hooks, wids))
            elif all(_hook_notified_key(key, wid) in sent for wid in wids):
                for wid in wids:
                    sent.pop(_hook_notified_key(key, wid), None)
                sent[key] = ts_now
                completed[key] = True
                dirty = True
        if not dirty:
            raise _SkipWebhookWrite()
        if claims:
            cur[CLAIMS_FIELD] = claims
        else:
            cur.pop(CLAIMS_FIELD, None)
        cur["notified"] = sent
        return cur

    try:
        ctx.store.mutate(WEBHOOKS_DOC, claim_mut)
    except _SkipWebhookWrite:
        return {}
    except Exception:  # pylint: disable=broad-except
        return {}

    if not to_deliver:
        return completed

    succeeded_by_key: dict[str, list[str]] = {}
    status_updates: dict[str, dict] = {}
    status_lock = threading.Lock()
    breaker = _CircuitBreaker(threshold=CIRCUIT_BREAKER_THRESHOLD)
    try:
        def _run_entry(entry):
            key, event_type, payload, claimed_hooks, _wids = entry
            results = _deliver_hooks(ctx, claimed_hooks, event_type, payload, dedupe_key=key,
                                     retries=0, breaker=breaker)
            upd = _collect_status_updates(results)
            if upd:
                with status_lock:
                    status_updates.update(upd)
            return key, [str(r["webhook_id"]) for r in results if r.get("delivered") and r.get("webhook_id")]

        if len(to_deliver) == 1:
            k0, ok0 = _run_entry(to_deliver[0])
            succeeded_by_key[k0] = ok0
        else:
            workers = min(MAX_DISPATCH_WORKERS, len(to_deliver))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-whb") as pool:
                for k_i, ok_i in pool.map(_run_entry, to_deliver):
                    succeeded_by_key[k_i] = ok_i
    finally:
        fin_completed: dict[str, bool] = {}

        def finalize_mut(cur):
            fin_completed.clear()
            now_ts = time.time()
            ts_now = now_iso()
            sent = dict(dict_field(cur, "notified", doc_name=WEBHOOKS_DOC))
            claims = _prune_claims(dict_field(cur, CLAIMS_FIELD, doc_name=WEBHOOKS_DOC), now_ts)
            cur_hooks_cache: dict[str, list[dict]] = {}
            for key, event_type, _payload, claimed_hooks, all_wids in to_deliver:
                for h in claimed_hooks:
                    hk = _hook_notified_key(key, str(h["id"]))
                    c_rec = claims.get(hk)
                    if isinstance(c_rec, dict) and c_rec.get("token") == claim_token:
                        claims.pop(hk, None)
                if key in sent:
                    continue
                for wid in succeeded_by_key.get(key) or ():
                    sent[_hook_notified_key(key, wid)] = ts_now
                cur_hooks = cur_hooks_cache.get(event_type)
                if cur_hooks is None:
                    cur_hooks = _subscribed_hooks(cur, event_type)
                    cur_hooks_cache[event_type] = cur_hooks
                cur_wids = [str(h["id"]) for h in cur_hooks]
                if cur_wids and all(_hook_notified_key(key, wid) in sent for wid in cur_wids):
                    for wid in set(all_wids) | set(cur_wids):
                        sent.pop(_hook_notified_key(key, wid), None)
                    sent[key] = ts_now
                    fin_completed[key] = True
                elif not cur_wids and succeeded_by_key.get(key):
                    for wid in set(all_wids):
                        sent.pop(_hook_notified_key(key, wid), None)
                    sent[key] = ts_now
                    fin_completed[key] = True
            _prune_notified(sent, active_period_starts=active_period_starts)
            if claims:
                cur[CLAIMS_FIELD] = claims
            else:
                cur.pop(CLAIMS_FIELD, None)
            cur["notified"] = sent
            if status_updates:
                _apply_delivery_statuses(cur, status_updates)
            return cur

        try:
            ctx.store.mutate(WEBHOOKS_DOC, finalize_mut)
            completed.update(fin_completed)
        except Exception:  # pylint: disable=broad-except
            pass

    return completed


def _dispatch_once(ctx, key: str, event_type: str, payload: dict, *, active_period_starts=None) -> bool:
    """Dispatches `event_type` at most once per `(key, webhook)`."""
    return bool(dispatch_batch_once(ctx, [(key, event_type, payload)],
                                    active_period_starts=active_period_starts).get(key))


def threshold_dedupe_key(email: str, period_start: str, threshold_pct: int, *,
                         project: str | None = None, service: str | None = None) -> str:
    from .. import identity
    norm_em = identity.cleanup_key(email) or email.lower()
    dedupe_key = "%s|%s|%d" % (norm_em, period_start or "all", int(threshold_pct))
    if project:
        dedupe_key += "|" + project
    if service:
        dedupe_key += "|service:" + service
    return dedupe_key


def notify_threshold_once(ctx, *, email: str, period_start: str, threshold_pct: int,
                          utilization_pct: float, usage: dict, limit: dict, project: str | None = None,
                          service: str | None = None, on_limit: str | None = None,
                          principal_type: str | None = None,
                          matched_group_id: str | None = None,
                          cost_basis: str | None = None,
                          pricing_fallback: bool = False) -> bool:
    """Emits `cap.threshold_reached` (or `cap.exceeded` at >=100%) at most once per (user, [project,] period,
    threshold). `project` is set for per-project caps (user assigned to several projects)."""
    dedupe_key = threshold_dedupe_key(email, period_start, threshold_pct, project=project, service=service)
    extra = {k: v for k, v in (("service", service), ("on_limit", on_limit),
                               ("principal_type", principal_type),
                               ("matched_group_id", matched_group_id),
                               ("cost_basis", cost_basis)) if v is not None}
    if pricing_fallback:
        extra["pricing_fallback"] = True
    event_name = "cap.exceeded" if int(threshold_pct) >= 100 else "cap.threshold_reached"
    return _dispatch_once(ctx, dedupe_key, event_name, {
        "email": email,
        "period_start": period_start,
        "threshold_pct": int(threshold_pct),
        "utilization_pct": round(utilization_pct, 2),
        "scope": "project" if project else "total",
        "project": project,
        "usage": usage,
        "limit": limit,
        **extra,
    }, active_period_starts={period_start} if period_start and period_start != "all" else None)


def notify_once(ctx, dedupe_key: str, event_type: str, payload: dict) -> bool:
    """Dispatches `event_type` at most once per `dedupe_key` (bounded dedupe ledger shared with cap thresholds)."""
    key = "%s|%s" % (event_type, dedupe_key)
    return _dispatch_once(ctx, key, event_type, payload)
