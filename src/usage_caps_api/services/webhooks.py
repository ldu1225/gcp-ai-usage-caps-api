"""Outbound signed webhooks for cap threshold alerts and block/unblock notifications.

Deliveries are signed with HMAC-SHA256:
  X-Webhook-Id: wh_...
  X-Webhook-Event: cap.threshold_reached | cap.exceeded | user.blocked | user.unblocked | ...
  X-Webhook-Timestamp: <unix seconds>
  X-Signature-256: sha256=<hex HMAC-SHA256(secret, "{timestamp}.{body}")>
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import hmac
import json
import logging
import re
import secrets
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import config
from ..httpkit import ApiError, now_iso
from ..timeutil import parse_rfc3339

LOG = logging.getLogger("usage_caps_api.webhooks")

WEBHOOKS_DOC = "webhooks"
WEBHOOK_ID_RE = re.compile(r"^wh_[0-9a-f]{12}\Z")
SUPPORTED_EVENTS = (
    "cap.threshold_reached",
    "cap.exceeded",
    "user.blocked",
    "user.unblocked",
    "project_cap.enforced",
    "project_cap.lifted",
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
    "enforcement.external_change",
)
SUPPORTED_EVENTS_SET = frozenset(SUPPORTED_EVENTS)
MAX_WEBHOOKS = 50
DELIVERY_TIMEOUT_SECONDS = 5
MAX_DISPATCH_WORKERS = 10
MAX_PINNED_ADDRS = 4
MAX_NOTIFIED = 5000
NOTIFIED_PRUNE_BATCH = 1000


def sign_payload(secret: str, timestamp: str, body: bytes) -> str:
    msg = ("%s." % timestamp).encode("ascii") + body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return "sha256=" + digest


def public_webhook_view(rec: dict) -> dict:
    return {
        "id": rec.get("id"),
        "name": rec.get("name"),
        "url": rec.get("url"),
        "events": list(rec.get("events") or []),
        "enabled": rec.get("enabled") is not False,
        "created_at": rec.get("created_at"),
        "created_by": rec.get("created_by"),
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
    items = [public_webhook_view(w) for w in (doc.get("webhooks") or []) if isinstance(w, dict) and w.get("id")]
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
    if raw_name is not None and not isinstance(raw_name, str):
        raise ApiError("bad_request", "Field 'name' must be a string.")
    name = (raw_name if raw_name else url)[:120].strip()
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

    wh_id = "wh_" + secrets.token_hex(6)
    secret = "whsec_" + secrets.token_urlsafe(24)
    record = {
        "id": wh_id,
        "name": name,
        "url": url,
        "events": clean_events,
        "enabled": enabled,
        "secret": secret,
        "created_at": now_iso(),
        "created_by": ctx.caller.id,
    }

    def add(doc):
        items = [w for w in (doc.get("webhooks") or []) if isinstance(w, dict)]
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
                      details={"url": audit_url(url), "events": clean_events})
    # Return secret once on creation (never returned on GET).
    return dict(public_webhook_view(record), secret=secret)


def delete_webhook(ctx) -> dict:
    wh_id = str(ctx.path_params.get("webhook_id") or "").strip()
    if not WEBHOOK_ID_RE.match(wh_id):
        raise ApiError("bad_request", "Invalid webhook id.")

    def remove(doc):
        items = [w for w in (doc.get("webhooks") or []) if isinstance(w, dict)]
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
    candidates = addrs[:MAX_PINNED_ADDRS]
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
            raise urllib.error.HTTPError(url, status, reason, resp_headers, None)
        return PinnedHTTPSResponse(conn, resp)
    except Exception:
        conn.close()
        raise


def _default_sender(url: str, body: bytes, headers: dict) -> int:
    with open_pinned_https(url, method="POST", body=body, headers=headers,
                           timeout=DELIVERY_TIMEOUT_SECONDS) as resp:
        return resp.status


def _deliver_hooks(ctx, hooks: list[dict], event_type: str, payload: dict, *, sender=None) -> list[dict]:
    if not hooks:
        return []
    ts = str(int(time.time()))
    envelope = {
        "id": "evt_" + secrets.token_hex(8),
        "event": event_type,
        "timestamp": now_iso(),
        "data": payload,
    }
    raw = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    deliver = sender or getattr(ctx.app, "webhook_sender", None) or _default_sender

    def _send_one(hook: dict) -> dict:
        sig = sign_payload(str(hook.get("secret") or ""), ts, raw)
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "GcpAiUsageCapsApi-Webhook/1.0",
            "X-Webhook-Id": str(hook.get("id") or ""),
            "X-Webhook-Event": event_type,
            "X-Webhook-Timestamp": ts,
            "X-Signature-256": sig,
        }
        try:
            status = deliver(hook["url"], raw, headers)
            ok = 200 <= int(status) < 300
            return {"webhook_id": hook["id"], "status": status, "delivered": ok}
        except Exception as err:  # pylint: disable=broad-except
            LOG.warning("webhook delivery failed id=%s event=%s error=%s", hook.get("id"), event_type, type(err).__name__)
            return {"webhook_id": hook["id"], "status": None, "delivered": False, "error": type(err).__name__}

    if len(hooks) == 1:
        return [_send_one(hooks[0])]
    workers = min(MAX_DISPATCH_WORKERS, len(hooks))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="caps-wh") as pool:
        return list(pool.map(_send_one, hooks))


def dispatch_event(ctx, event_type: str, payload: dict, *, sender=None) -> list[dict]:
    """Delivers an event to every enabled webhook subscribed to `event_type`. Never raises."""
    if getattr(ctx, "simulation", False):
        return []
    if event_type not in SUPPORTED_EVENTS_SET:
        return []
    doc, _ = ctx.store.load(WEBHOOKS_DOC)
    hooks = [w for w in (doc.get("webhooks") or [])
             if isinstance(w, dict) and w.get("enabled") is not False and event_type in (w.get("events") or ())]
    return _deliver_hooks(ctx, hooks, event_type, payload, sender=sender)


def _hook_notified_key(key: str, webhook_id: str) -> str:
    return "%s|wh:%s" % (key, webhook_id)


def _notified_sort_key(item: tuple[str, object]) -> tuple[float, str]:
    k, v = item
    parsed = parse_rfc3339(v) if isinstance(v, str) else None
    ts = parsed.timestamp() if parsed is not None else float("-inf")
    return (ts, str(k))


def _prune_notified(sent: dict) -> None:
    if len(sent) > MAX_NOTIFIED:
        drop_count = max(NOTIFIED_PRUNE_BATCH, len(sent) - MAX_NOTIFIED)
        for k, _ in sorted(sent.items(), key=_notified_sort_key)[:drop_count]:
            sent.pop(k, None)


def _dispatch_once(ctx, key: str, event_type: str, payload: dict) -> bool:
    """Dispatches `event_type` at most once per `(key, webhook)`.

    Reads `notified` fresh to reduce cross-instance duplicate delivery. When multiple webhooks subscribe and only
    a subset succeeds, records per-webhook delivery keys for the winners while leaving `key` unrecorded so failed
    webhooks retry without duplicating deliveries to already-notified endpoints. Once all subscribed webhooks have
    succeeded (or none subscribe), stamps `key` itself and removes temporary per-webhook markers.
    """
    if getattr(ctx, "simulation", False) or event_type not in SUPPORTED_EVENTS_SET:
        return False
    try:
        doc, _ = ctx.store.load(WEBHOOKS_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return False
    sent_snap = doc.get("notified") if isinstance(doc.get("notified"), dict) else {}
    if key in sent_snap:
        return False
    hooks = [w for w in (doc.get("webhooks") or [])
             if isinstance(w, dict) and w.get("enabled") is not False and event_type in (w.get("events") or ())
             and w.get("id")]
    pending_hooks = [h for h in hooks if _hook_notified_key(key, str(h["id"])) not in sent_snap]
    if pending_hooks:
        results = _deliver_hooks(ctx, pending_hooks, event_type, payload)
        succeeded_ids = [str(r["webhook_id"]) for r in results if r.get("delivered") and r.get("webhook_id")]
        all_pending_delivered = len(succeeded_ids) == len(pending_hooks)
        if not succeeded_ids:
            return False
    else:
        succeeded_ids = []
        all_pending_delivered = True

    all_hook_ids = [str(h["id"]) for h in hooks]
    ts_now = now_iso()

    def mark(cur):
        sent = dict(cur.get("notified") or {})
        if key in sent:
            return False
        for wid in succeeded_ids:
            sent[_hook_notified_key(key, wid)] = ts_now
        cur_hooks = [
            str(w["id"]) for w in (cur.get("webhooks") or [])
            if isinstance(w, dict) and w.get("enabled") is not False
            and event_type in (w.get("events") or ()) and w.get("id")
        ]
        if all_pending_delivered and all(_hook_notified_key(key, wid) in sent for wid in cur_hooks):
            for wid in set(all_hook_ids) | set(cur_hooks):
                sent.pop(_hook_notified_key(key, wid), None)
            sent[key] = ts_now
            completed = True
        elif not cur_hooks and not hooks:
            sent[key] = ts_now
            completed = True
        else:
            completed = False
        _prune_notified(sent)
        cur["notified"] = sent
        return completed

    try:
        return bool(ctx.store.mutate(WEBHOOKS_DOC, mark))
    except Exception:  # pylint: disable=broad-except
        return False


def notify_threshold_once(ctx, *, email: str, period_start: str, threshold_pct: int,
                          utilization_pct: float, usage: dict, limit: dict, project: str | None = None,
                          service: str | None = None, on_limit: str | None = None,
                          principal_type: str | None = None) -> bool:
    """Emits `cap.threshold_reached` (or `cap.exceeded` at >=100%) at most once per (user, [project,] period,
    threshold). `project` is set for per-project caps (user assigned to several projects)."""
    dedupe_key = "%s|%s|%d" % (email.lower(), period_start or "all", int(threshold_pct))
    if project:
        dedupe_key += "|" + project
    if service:
        dedupe_key += "|service:" + service
    extra = {k: v for k, v in (("service", service), ("on_limit", on_limit), ("principal_type", principal_type)) if v}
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
    })


def notify_once(ctx, dedupe_key: str, event_type: str, payload: dict) -> bool:
    """Dispatches `event_type` at most once per `dedupe_key` (bounded dedupe ledger shared with cap thresholds)."""
    key = "%s|%s" % (event_type, dedupe_key)
    return _dispatch_once(ctx, key, event_type, payload)
