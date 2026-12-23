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
MAX_NOTIFIED_ACTIVE = 50000
NOTIFIED_PRUNE_BATCH = 1000
CLAIM_TTL_SECONDS = 60.0
CLAIMS_FIELD = "notified_claims"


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
            raise urllib.error.HTTPError(url, status, reason, resp_headers, None)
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


def _deliver_hooks(ctx, hooks: list[dict], event_type: str, payload: dict, *, sender=None,
                   dedupe_key: str | None = None) -> list[dict]:
    if not hooks:
        return []
    ts = str(int(time.time()))
    event_id, idem_key = _event_identity(event_type, dedupe_key)
    envelope = {
        "id": event_id,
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
        if idem_key is not None:
            headers["Idempotency-Key"] = idem_key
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


def _extract_period_start(key: str) -> str | None:
    """Returns the embedded RFC3339 period_start from threshold/pool/unmetered dedupe keys, or None."""
    base_key = key.split("|wh:", 1)[0]
    parts = base_key.split("|")
    for idx in (1, 2):
        if idx < len(parts):
            cand = parts[idx]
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
        w for w in (doc.get("webhooks") or [])
        if isinstance(w, dict) and w.get("enabled") is not False
        and event_type in (w.get("events") or ()) and w.get("id")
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
    for w in (doc.get("webhooks") or []):
        if isinstance(w, dict) and w.get("enabled") is not False and w.get("id"):
            if wanted & set(w.get("events") or ()):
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
        sent = dict(cur.get("notified") or {})
        claims = _prune_claims(cur.get(CLAIMS_FIELD) if isinstance(cur.get(CLAIMS_FIELD), dict) else {}, now_ts)
        cur_hooks_cache: dict[str, list[dict]] = {}
        dirty = len(claims) != len(cur.get(CLAIMS_FIELD) or {})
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
    try:
        def _run_entry(entry):
            key, event_type, payload, claimed_hooks, _wids = entry
            results = _deliver_hooks(ctx, claimed_hooks, event_type, payload, dedupe_key=key)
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
            sent = dict(cur.get("notified") or {})
            claims = _prune_claims(cur.get(CLAIMS_FIELD) if isinstance(cur.get(CLAIMS_FIELD), dict) else {}, now_ts)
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
    dedupe_key = "%s|%s|%d" % (email.lower(), period_start or "all", int(threshold_pct))
    if project:
        dedupe_key += "|" + project
    if service:
        dedupe_key += "|service:" + service
    return dedupe_key


def notify_threshold_once(ctx, *, email: str, period_start: str, threshold_pct: int,
                          utilization_pct: float, usage: dict, limit: dict, project: str | None = None,
                          service: str | None = None, on_limit: str | None = None,
                          principal_type: str | None = None) -> bool:
    """Emits `cap.threshold_reached` (or `cap.exceeded` at >=100%) at most once per (user, [project,] period,
    threshold). `project` is set for per-project caps (user assigned to several projects)."""
    dedupe_key = threshold_dedupe_key(email, period_start, threshold_pct, project=project, service=service)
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
    }, active_period_starts={period_start} if period_start and period_start != "all" else None)


def notify_once(ctx, dedupe_key: str, event_type: str, payload: dict) -> bool:
    """Dispatches `event_type` at most once per `dedupe_key` (bounded dedupe ledger shared with cap thresholds)."""
    key = "%s|%s" % (event_type, dedupe_key)
    return _dispatch_once(ctx, key, event_type, payload)
