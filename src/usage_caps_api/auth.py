"""M2M authentication and authorization: scoped API keys (hashed) and GCP Service Account OIDC.

Security guarantees:
- API keys are NEVER stored in plaintext. Only a per-key random salt + SHA-256 digest is persisted.
- Key comparison uses constant-time `hmac.compare_digest`.
- Scopes: `usage:read`, `caps:read`, `caps:write`, `users:write`, `models:read`, `models:write`, `quotas:read`,
  `quotas:write`, `admin` (`admin` implies all scopes).
- GCP OIDC verifies RS256 Google ID tokens (`accounts.google.com`) against `PUBLIC_BASE_URL` audience
  and checks allowlisted service accounts (plus the Cloud Run runtime SA for Pub/Sub & Scheduler).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass

from .httpkit import ApiError, now_iso
from .store import list_field
from .timeutil import parse_rfc3339

LOG = logging.getLogger("usage_caps_api.auth")

API_KEYS_DOC = "api_keys"
MAX_API_KEYS = 500
KEY_PREFIX = "gcpai"
KEY_ID_RE = re.compile(r"^[0-9a-f]{8,16}\Z")
BOOTSTRAP_KEY_MIN_CHARS = 16
ALL_SCOPES = ("usage:read", "caps:read", "caps:write", "users:write",
              "models:read", "models:write", "quotas:read", "quotas:write", "admin")
ALL_SCOPES_SET = frozenset(ALL_SCOPES)
INTERNAL_SCOPE = "internal:pubsub"

GOOGLE_CERTS_URL = "https://www.googleapis.com/oauth2/v1/certs"
GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")
CLOUD_RUN_STRIPPED_SIG = "SIGNATURE_REMOVED_BY_GOOGLE"
CERT_FORCE_REFRESH_MIN_INTERVAL = 60.0
_B64URL_RE = re.compile(r"^[A-Za-z0-9\-_]+\Z")
FORWARDING_HEADERS = ("X-Forwarded-For", "Forwarded", "X-Real-IP")
_DUAL_AUTH_HEADERS = frozenset(("x-serverless-authorization", "x-goog-iap-jwt-assertion"))


def _has_header_ci(headers, names: frozenset[str]) -> bool:
    if not headers:
        return False
    items = headers.items() if hasattr(headers, "items") else ()
    for k, v in items:
        if str(k).lower() in names and v is not None:
            return True
    return False


def _header_ci(headers, name: str) -> str:
    if not headers:
        return ""
    if hasattr(headers, "get"):
        val = headers.get(name)
        if val:
            return str(val)
    want = name.lower()
    items = headers.items() if hasattr(headers, "items") else ()
    for k, v in items:
        if str(k).lower() == want and v is not None:
            return str(v)
    return ""


@dataclass(frozen=True)
class Caller:
    id: str
    name: str
    auth_type: str        # api_key | oidc | bootstrap | local
    scopes: frozenset
    rate_key: str

    def has_scope(self, required: str | tuple[str, ...] | None) -> bool:
        if required is None:
            return True
        if "admin" in self.scopes:
            return True
        if isinstance(required, str):
            return required in self.scopes
        return any(s in self.scopes for s in required)


# ---------------------------------------------------------------------------
# API Key hashing & lifecycle
# ---------------------------------------------------------------------------

def _hash_secret(salt: str, secret: str) -> str:
    return hashlib.sha256(("%s:%s" % (salt, secret)).encode("utf-8")).hexdigest()


def parse_api_key(raw: str) -> tuple[str, str] | None:
    """Parses `gcpai_<key_id>_<secret>` into (key_id, secret), else None."""
    if not isinstance(raw, str) or len(raw) > 256:
        return None
    parts = raw.split("_", 2)
    if len(parts) != 3 or parts[0] != KEY_PREFIX or not KEY_ID_RE.match(parts[1]) or len(parts[2]) < 16:
        return None
    return parts[1], parts[2]


def validate_scopes(scopes) -> list[str]:
    if not isinstance(scopes, list) or not scopes:
        raise ApiError("bad_request", "Field 'scopes' must be a non-empty list of valid scopes.")
    clean = []
    for item in scopes:
        s = str(item or "").strip()
        if s not in ALL_SCOPES_SET:
            raise ApiError("bad_request", "Unknown scope '%s'. Valid scopes: %s." % (s, ", ".join(ALL_SCOPES)))
        if s not in clean:
            clean.append(s)
    return clean


def _is_key_active(rec: dict, now: dt.datetime | None = None) -> bool:
    if rec.get("revoked_at"):
        return False
    exp = parse_rfc3339(rec.get("expires_at"))
    if exp is not None and (now or dt.datetime.now(dt.timezone.utc)) >= exp:
        return False
    return True


def _inactive_age_key(rec: dict) -> tuple[float, float, str]:
    inactive_dt = parse_rfc3339(rec.get("revoked_at")) or parse_rfc3339(rec.get("expires_at"))
    created_dt = parse_rfc3339(rec.get("created_at"))
    return (
        inactive_dt.timestamp() if inactive_dt is not None else float("-inf"),
        created_dt.timestamp() if created_dt is not None else float("-inf"),
        str(rec.get("id") or ""),
    )


def create_api_key(store, *, name: str, scopes: list[str], created_by: str = "system",
                   expires_at: str | None = None) -> dict:
    """Creates a new scoped API key. Plaintext `key` is returned ONCE and never stored."""
    if not isinstance(name, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
        raise ApiError("bad_request", "Field 'name' must be a printable string.")
    clean_name = name.strip()
    if not clean_name:
        raise ApiError("bad_request", "Field 'name' is required.")
    if len(clean_name) > 120:
        raise ApiError("bad_request", "Field 'name' must be at most 120 characters.")
    clean_scopes = validate_scopes(scopes)
    if expires_at is not None and expires_at != "":
        exp = parse_rfc3339(expires_at) if isinstance(expires_at, str) else None
        if exp is None:
            raise ApiError("bad_request", "Field 'expires_at' must be an RFC3339 timestamp.")
        if exp <= dt.datetime.now(dt.timezone.utc):
            # WS3-06: a key that is expired on issue can never authenticate.
            raise ApiError("bad_request", "Field 'expires_at' must be in the future.")
    else:
        expires_at = None

    key_id = secrets.token_hex(6)  # 12 hex chars
    secret = secrets.token_urlsafe(32)
    salt = secrets.token_hex(16)
    digest = _hash_secret(salt, secret)
    plaintext = "%s_%s_%s" % (KEY_PREFIX, key_id, secret)
    masked_prefix = "%s_%s_%s..." % (KEY_PREFIX, key_id, secret[:4])
    created_at = now_iso()

    record = {
        "id": key_id,
        "name": clean_name,
        "prefix": masked_prefix,
        "scopes": clean_scopes,
        "salt": salt,
        "hash": digest,
        "created_at": created_at,
        "created_by": created_by[:200],
        "expires_at": expires_at,
        "revoked_at": None,
        "revoked_by": None,
        "last_used_at": None,
    }

    def add(doc):
        now = dt.datetime.now(dt.timezone.utc)
        keys = [k for k in list_field(doc, "keys", doc_name=API_KEYS_DOC) if isinstance(k, dict)]
        active_count = sum(1 for k in keys if _is_key_active(k, now))
        if active_count >= MAX_API_KEYS:
            raise ApiError("bad_request", "Maximum number of active API keys (%d) reached." % MAX_API_KEYS)
        keys.append(record)
        if len(keys) > MAX_API_KEYS:
            inactive = [k for k in keys if not _is_key_active(k, now)]
            inactive.sort(key=_inactive_age_key)
            drop_count = len(keys) - MAX_API_KEYS
            drop_ids = {id(k) for k in inactive[:drop_count]}
            keys = [k for k in keys if id(k) not in drop_ids]
        doc["keys"] = keys
        return record

    store.mutate(API_KEYS_DOC, add)
    return dict(public_key_view(record), key=plaintext)


def public_key_view(rec: dict) -> dict:
    if rec.get("revoked_at"):
        status = "revoked"
    else:
        exp = parse_rfc3339(rec.get("expires_at"))
        status = "expired" if (exp is not None and dt.datetime.now(dt.timezone.utc) >= exp) else "active"
    return {
        "id": rec.get("id"),
        "name": rec.get("name"),
        "prefix": rec.get("prefix"),
        "scopes": list(list_field(rec, "scopes", doc_name=API_KEYS_DOC)),
        "created_at": rec.get("created_at"),
        "created_by": rec.get("created_by"),
        "expires_at": rec.get("expires_at"),
        "revoked_at": rec.get("revoked_at"),
        "last_used_at": rec.get("last_used_at"),
        "status": status,
    }


def list_api_keys(store) -> list[dict]:
    doc, _ = store.load(API_KEYS_DOC)
    keys = [public_key_view(k) for k in list_field(doc, "keys", doc_name=API_KEYS_DOC)
            if isinstance(k, dict) and k.get("id")]
    keys.sort(key=lambda k: k.get("created_at") or "", reverse=True)
    return keys


def revoke_api_key(store, key_id: str, *, revoked_by: str = "system") -> dict:
    if not isinstance(key_id, str) or not KEY_ID_RE.match(key_id):
        raise ApiError("bad_request", "Invalid API key id.")

    def do_revoke(doc):
        for k in list_field(doc, "keys", doc_name=API_KEYS_DOC):
            if isinstance(k, dict) and k.get("id") == key_id:
                if not k.get("revoked_at"):
                    k["revoked_at"] = now_iso()
                    k["revoked_by"] = revoked_by[:200]
                return public_key_view(k)
        raise ApiError("not_found", "API key '%s' not found." % key_id)

    return store.mutate(API_KEYS_DOC, do_revoke)


# ---------------------------------------------------------------------------
# Google OIDC ID Token Verification (Cloud Scheduler / Pub/Sub / Internal GCP SA)
# ---------------------------------------------------------------------------

def _reject_json_constant(const: str):
    raise ValueError("Invalid JSON constant: %s" % const)


def _decode_jwt_segment(seg: str):
    if not isinstance(seg, str) or not seg or not _B64URL_RE.match(seg):
        return None
    try:
        padded = seg + "=" * (-len(seg) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        return json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except Exception:
        return None


def _extract_cert_kids(resp) -> set[str] | None:
    try:
        data = getattr(resp, "data", None)
        if isinstance(data, (bytes, bytearray)):
            obj = json.loads(data.decode("utf-8"))
        elif isinstance(data, str):
            obj = json.loads(data)
        else:
            return None
        if isinstance(obj, dict):
            if isinstance(obj.get("keys"), list):
                kids = {str(k["kid"]) for k in obj["keys"] if isinstance(k, dict) and isinstance(k.get("kid"), str)}
                return kids or None
            kids = {str(k) for k in obj.keys() if isinstance(k, str)}
            return kids or None
    except Exception:
        return None
    return None


class _CachingCertRequest:
    def __init__(self, ttl_seconds: int = 3600, *, min_refresh_interval: float = CERT_FORCE_REFRESH_MIN_INTERVAL,
                 inner=None):
        if inner is None:
            from google.auth.transport import requests as ga_requests  # type: ignore
            inner = ga_requests.Request()
        self._inner = inner
        self._ttl = ttl_seconds
        self._min_refresh_interval = max(0.0, float(min_refresh_interval))
        self._lock = threading.Lock()
        self._cached: dict = {}
        self._last_forced_refresh: float | None = None

    def invalidate_for_unknown_kid(self, kid: str | None = None, url: str = GOOGLE_CERTS_URL) -> bool:
        """Clears cached certs once (rate-limited) when verification fails due to an unknown `kid`."""
        now = time.monotonic()
        with self._lock:
            hit = self._cached.get(url)
            if not hit:
                return False
            cached_kids = _extract_cert_kids(hit[1])
            if cached_kids is not None:
                if not kid or kid in cached_kids:
                    return False
            if (self._last_forced_refresh is not None
                    and (now - self._last_forced_refresh) < self._min_refresh_interval):
                return False
            self._cached.pop(url, None)
            self._last_forced_refresh = now
            return True

    def __call__(self, url, method="GET", body=None, headers=None, timeout=None, **kwargs):
        if method == "GET" and url == GOOGLE_CERTS_URL:
            with self._lock:
                hit = self._cached.get(url)
                if hit and hit[0] > time.monotonic():
                    return hit[1]
            resp = self._inner(url, method=method, body=body, headers=headers, timeout=timeout or 10, **kwargs)
            if getattr(resp, "status", None) == 200:
                _ = resp.data
                with self._lock:
                    self._cached[url] = (time.monotonic() + self._ttl, resp)
            return resp
        return self._inner(url, method=method, body=body, headers=headers, timeout=timeout, **kwargs)


def _jwt_alg(token: str) -> str:
    hdr = _decode_jwt_segment(token.split(".")[0]) if isinstance(token, str) and "." in token else None
    return str(hdr.get("alg") or "") if isinstance(hdr, dict) else ""


def verify_cloud_run_stripped_token(token: str, root_audiences: list[str], *,
                                    clock_skew_seconds: int = 10, now: float | None = None) -> str:
    """Validates claims of a Cloud Run Invoker IAM edge-verified token (`SIGNATURE_REMOVED_BY_GOOGLE`).

    Callers MUST invoke this ONLY when BOTH `K_SERVICE` is set AND `CLOUD_RUN_INVOKER_IAM=true`.
    """
    if not isinstance(token, str) or not token or len(token) > 8192 or token.count(".") != 2:
        raise ValueError("malformed token")
    hdr_seg, pay_seg, sig_seg = token.split(".")
    if sig_seg != CLOUD_RUN_STRIPPED_SIG:
        raise ValueError("not a stripped Cloud Run token")
    valid_roots: set[str] = set()
    for raw_aud in root_audiences or ():
        aud_s = str(raw_aud or "").strip().rstrip("/")
        if not aud_s:
            continue
        try:
            parts = urllib.parse.urlsplit(aud_s)
        except ValueError:
            continue
        if parts.scheme == "https" and parts.netloc and parts.path == "" and not parts.query and not parts.fragment:
            valid_roots.add(aud_s)
    if not valid_roots:
        raise ValueError("no valid root audience configured")
    hdr = _decode_jwt_segment(hdr_seg)
    if not isinstance(hdr, dict) or hdr.get("alg") != "RS256":
        raise ValueError("unexpected algorithm")
    typ = hdr.get("typ")
    if typ is not None and typ != "JWT":
        raise ValueError("unexpected token type")
    claims = _decode_jwt_segment(pay_seg)
    if not isinstance(claims, dict):
        raise ValueError("malformed payload")
    if claims.get("iss") not in GOOGLE_ISSUERS:
        raise ValueError("unexpected issuer")
    aud = claims.get("aud")
    if not isinstance(aud, str) or aud not in valid_roots:
        raise ValueError("unexpected audience")
    cur = time.time() if now is None else float(now)
    skew = max(0, int(clock_skew_seconds))
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
        raise ValueError("missing or invalid exp")
    if exp + skew <= cur:
        raise ValueError("token expired")
    iat = claims.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, (int, float)) or not math.isfinite(iat):
        raise ValueError("missing or invalid iat")
    if iat <= 0 or iat > cur + skew or iat > exp or (exp - iat) > 86400 or (cur - iat) > 86400:
        raise ValueError("invalid iat")
    nbf = claims.get("nbf")
    if nbf is not None:
        if isinstance(nbf, bool) or not isinstance(nbf, (int, float)) or not math.isfinite(nbf) or nbf > cur + skew:
            raise ValueError("token not yet valid")
    if claims.get("email_verified") is not True:
        raise ValueError("email not verified")
    raw_email = claims.get("email")
    if not isinstance(raw_email, str):
        raise ValueError("missing email claim")
    email = raw_email.strip().lower()
    if not email or "@" not in email or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in email):
        raise ValueError("invalid email claim")
    return email


class GoogleOidcVerifier:
    def __init__(self):
        self._request = None
        self._lock = threading.Lock()

    def _get_request(self):
        with self._lock:
            if self._request is None:
                self._request = _CachingCertRequest()
            return self._request

    def verify(self, token: str, audiences: list[str]) -> str:
        audiences = [a for a in audiences if a]
        if not audiences:
            raise ValueError("no audience configured")
        if not token or len(token) > 8192 or token.count(".") != 2:
            raise ValueError("malformed token")
        hdr = _decode_jwt_segment(token.split(".")[0])
        if not isinstance(hdr, dict) or hdr.get("alg") != "RS256":
            raise ValueError("unexpected algorithm")
        kid = hdr.get("kid") if isinstance(hdr.get("kid"), str) else None
        from google.oauth2 import id_token  # type: ignore
        req = self._get_request()
        try:
            claims = id_token.verify_token(
                token, req, audience=audiences,
                certs_url=GOOGLE_CERTS_URL, clock_skew_in_seconds=10,
            )
        except ValueError as err:
            msg = str(err).lower()
            should_retry = (
                ("kid" in msg or "key id" in msg or "cert" in msg or "could not verify" in msg)
                and callable(getattr(req, "invalidate_for_unknown_kid", None))
                and req.invalidate_for_unknown_kid(kid=kid)
            )
            if not should_retry:
                raise
            claims = id_token.verify_token(
                token, req, audience=audiences,
                certs_url=GOOGLE_CERTS_URL, clock_skew_in_seconds=10,
            )
        if claims.get("iss") not in GOOGLE_ISSUERS:
            raise ValueError("unexpected issuer")
        ev = claims.get("email_verified")
        if ev is not True and ev not in ("true", "True"):
            raise ValueError("email not verified (ensure OIDC token includes email claim)")
        email = (claims.get("email") or "").strip().lower()
        if not email or "@" not in email:
            raise ValueError("missing email claim")
        return email


_RUNTIME_SA = {"value": None, "checked": False, "failed_at": None}
RUNTIME_SA_RETRY_SECONDS = 60.0
_RUNTIME_SA_LOCK = threading.Lock()


def runtime_service_account(environ=None) -> str | None:
    env = os.environ if environ is None else environ
    explicit = (env.get("RUNTIME_SERVICE_ACCOUNT") or "").strip().lower()
    if explicit and "@" in explicit:
        return explicit
    with _RUNTIME_SA_LOCK:
        if _RUNTIME_SA["checked"]:
            return _RUNTIME_SA["value"]
        if not env.get("K_SERVICE"):
            return None
        if _RUNTIME_SA["failed_at"] is not None and time.monotonic() - _RUNTIME_SA["failed_at"] < RUNTIME_SA_RETRY_SECONDS:
            return None
        try:
            import urllib.request
            req = urllib.request.Request(
                "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email",
                headers={"Metadata-Flavor": "Google"},
            )
            with urllib.request.urlopen(req, timeout=2) as resp:  # nosec B310
                val = resp.read(320).decode("utf-8").strip().lower()
            _RUNTIME_SA["value"] = val if "@" in val else None
        except Exception:  # pylint: disable=broad-except
            _RUNTIME_SA["value"] = None
        if _RUNTIME_SA["value"]:
            _RUNTIME_SA["checked"] = True
        else:
            _RUNTIME_SA["failed_at"] = time.monotonic()  # a metadata hiccup must not stick for the instance's life
        return _RUNTIME_SA["value"]


def is_loopback(peer: str) -> bool:
    try:
        addr = ipaddress.ip_address((peer or "").split("%")[0])
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return addr.is_loopback


# ---------------------------------------------------------------------------
# Authenticator
# ---------------------------------------------------------------------------

class Authenticator:
    """Resolves Bearer API Keys, Google OIDC Service Account JWTs, or bootstrap admin key."""

    def __init__(self, store, cfg: dict, verifier: GoogleOidcVerifier | None = None, environ=None):
        self.store = store
        self.cfg = cfg
        self.verifier = verifier or GoogleOidcVerifier()
        self.environ = os.environ if environ is None else environ
        # Hash bootstrap admin key in memory only; never keep plaintext around.
        raw_boot = (self.environ.get("BOOTSTRAP_ADMIN_KEY") or "").strip()
        if raw_boot and len(raw_boot) < BOOTSTRAP_KEY_MIN_CHARS:
            LOG.warning("BOOTSTRAP_ADMIN_KEY is shorter than %d characters; rotate to a longer random secret",
                        BOOTSTRAP_KEY_MIN_CHARS)
        self._bootstrap_salt = secrets.token_hex(16) if raw_boot else ""
        self._bootstrap_hash = _hash_secret(self._bootstrap_salt, raw_boot) if raw_boot else ""
        self._last_used_touch: dict[str, float] = {}
        self._touch_lock = threading.Lock()
        # Key ids seen in the key document (WS3-04): while an IP is locked out after failed attempts, only keys whose
        # id is known are verified (an unknown id cannot be valid) -> no storage reads for invalid-key floods.
        self._known_key_ids: frozenset = frozenset()
        self._known_at: float | None = None  # monotonic time of the last key-document read (None = never; refresh at most every 10 s)

    def _touch_last_used(self, key_id: str):
        now = time.monotonic()
        with self._touch_lock:
            last = self._last_used_touch.get(key_id)   # None = not touched by this process yet
            if last is not None and now - last < 300.0:
                return
            self._last_used_touch[key_id] = now
        try:
            def mark(doc):
                for k in list_field(doc, "keys", doc_name=API_KEYS_DOC):
                    if isinstance(k, dict) and k.get("id") == key_id:
                        k["last_used_at"] = now_iso()
                        break
            self.store.mutate(API_KEYS_DOC, mark)
        except Exception:
            pass

    def _verify_bootstrap(self, token: str) -> Caller | None:
        if not self._bootstrap_hash:
            return None
        cand = _hash_secret(self._bootstrap_salt, token)
        if hmac.compare_digest(cand.encode("ascii"), self._bootstrap_hash.encode("ascii")):
            return Caller(id="bootstrap-admin", name="Bootstrap Admin Key", auth_type="bootstrap",
                          scopes=frozenset(ALL_SCOPES), rate_key="key:bootstrap")
        return None

    def _cloud_run_invoker_iam_enabled(self) -> bool:
        if not self.environ.get("K_SERVICE"):
            return False
        raw_env = self.environ.get("CLOUD_RUN_INVOKER_IAM")
        if raw_env is not None and str(raw_env).strip() != "":
            return str(raw_env).strip().lower() in ("1", "true", "yes", "on")
        return bool((self.cfg.get("auth") or {}).get("cloud_run_invoker_iam", False))

    def _verify_api_key(self, token: str, cheap: bool = False) -> Caller:
        boot = self._verify_bootstrap(token)
        if boot is not None:
            return boot
        parsed = parse_api_key(token)
        if parsed is None:
            raise ApiError("unauthenticated", "Invalid API key format.")
        key_id, secret = parsed
        if cheap and key_id not in self._known_key_ids and self._known_at is not None and time.monotonic() - self._known_at < 10.0:
            raise ApiError("unauthenticated", "API key is invalid.")
        doc, cached_gen = self.store.load(API_KEYS_DOC)
        # Lightweight cross-instance generation check (2s TTL) so revoked or newly issued keys
        # propagate promptly across Cloud Run instances instead of waiting up to READ_TTL_SECONDS.
        gen_fn = getattr(self.store, "generation", None)
        if not cheap:
            live_gen = gen_fn(API_KEYS_DOC) if callable(gen_fn) else None
            if live_gen is not None and live_gen != cached_gen:
                doc, _ = self.store.load(API_KEYS_DOC, fresh=True)
        raw_keys = list_field(doc, "keys", doc_name=API_KEYS_DOC)
        self._known_key_ids = frozenset(str(r.get("id")) for r in raw_keys if isinstance(r, dict))
        self._known_at = time.monotonic()
        hit = None
        for rec in raw_keys:
            if isinstance(rec, dict) and rec.get("id") == key_id:
                hit = rec
                break
        if hit is None:
            raise ApiError("unauthenticated", "API key is invalid.")
        expected = str(hit.get("hash") or "")
        actual = _hash_secret(str(hit.get("salt") or ""), secret)
        if not expected or not hmac.compare_digest(actual.encode("ascii"), expected.encode("ascii")):
            raise ApiError("unauthenticated", "API key is invalid.")
        if hit.get("revoked_at"):
            raise ApiError("unauthenticated", "API key has been revoked.")
        if cheap and callable(gen_fn):
            # Under auth-fail lockout, unknown key_ids skip GCS probes above, but any key_id present in cache
            # STILL runs the 2s-TTL generation check so an attacker cannot extend revocation lag from 2s to 15s.
            live_gen = gen_fn(API_KEYS_DOC)
            if live_gen is not None and live_gen != cached_gen:
                doc, _ = self.store.load(API_KEYS_DOC, fresh=True)
                raw_keys = list_field(doc, "keys", doc_name=API_KEYS_DOC)
                self._known_key_ids = frozenset(
                    str(r.get("id")) for r in raw_keys if isinstance(r, dict)
                )
                self._known_at = time.monotonic()
                hit = None
                for rec in raw_keys:
                    if isinstance(rec, dict) and rec.get("id") == key_id:
                        hit = rec
                        break
                if hit is None:
                    raise ApiError("unauthenticated", "API key is invalid.")
                expected = str(hit.get("hash") or "")
                actual = _hash_secret(str(hit.get("salt") or ""), secret)
                if not expected or not hmac.compare_digest(actual.encode("ascii"), expected.encode("ascii")):
                    raise ApiError("unauthenticated", "API key is invalid.")
                if hit.get("revoked_at"):
                    raise ApiError("unauthenticated", "API key has been revoked.")
        exp = parse_rfc3339(hit.get("expires_at"))
        if exp is not None and dt.datetime.now(dt.timezone.utc) >= exp:
            raise ApiError("unauthenticated", "API key has expired.")
        self._touch_last_used(key_id)
        scopes = frozenset(s for s in list_field(hit, "scopes", doc_name=API_KEYS_DOC) if s in ALL_SCOPES_SET)
        return Caller(id="key:" + key_id, name=str(hit.get("name") or key_id), auth_type="api_key",
                      scopes=scopes, rate_key="key:" + key_id)

    def _verify_oidc(self, token: str, path: str, *, cheap: bool = False, headers=None) -> Caller:
        auth_cfg = self.cfg.get("auth") or {}
        raw_base = str(auth_cfg.get("public_base_url") or "")
        bases = [b.strip().rstrip("/") for b in raw_base.split(",") if b.strip()]
        if not bases:
            raise ApiError("unauthenticated", "OIDC authentication requires PUBLIC_BASE_URL to be configured.")
        allowed_explicit = {str(e).strip().lower() for e in (auth_cfg.get("oidc_allowed_service_accounts") or []) if e}
        internal = {str(e).strip().lower() for e in (auth_cfg.get("oidc_internal_service_accounts") or []) if e}
        raw_sa_scopes = auth_cfg.get("oidc_sa_scopes") or {}
        sa_scopes: dict[str, set[str]] = {}
        if isinstance(raw_sa_scopes, dict):
            for raw_sa, raw_sc in raw_sa_scopes.items():
                sa = str(raw_sa or "").strip().lower()
                if sa and "@" in sa:
                    sc_list = raw_sc if isinstance(raw_sc, (list, tuple, set, frozenset)) else []
                    sa_scopes[sa] = {str(s).strip() for s in sc_list if str(s).strip() in ALL_SCOPES_SET}
        own_sa = runtime_service_account(self.environ)
        allowed = set(allowed_explicit) | set(internal) | set(sa_scopes.keys())
        if own_sa:
            allowed.add(own_sa)
        if not allowed:
            raise ApiError("unauthenticated", "No OIDC service accounts are allowed for this deployment.")
        if not token or len(token) > 8192 or token.count(".") != 2:
            raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
        hdr_seg, pay_seg, sig_seg = token.split(".")
        is_stripped = (sig_seg == CLOUD_RUN_STRIPPED_SIG)
        if is_stripped:
            if not self._cloud_run_invoker_iam_enabled():
                LOG.warning("OIDC token rejected reason=stripped_signature_disallowed")
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
            # SEC-P0-01: When X-Serverless-Authorization or x-goog-iap-jwt-assertion is present, Cloud Run / IAP
            # validates that header and forwards Authorization unmodified; trusting a stripped Authorization JWT
            # allows any roles/run.invoker caller to impersonate privileged OIDC service accounts.
            if _has_header_ci(headers, _DUAL_AUTH_HEADERS):
                LOG.warning("OIDC token rejected reason=stripped_signature_dual_header")
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
        if cheap and not is_stripped:
            # Lockout CPU protection: fast-reject malformed, non-RS256, expired, or unallowlisted OIDC tokens
            # before running expensive RS256 verification.
            hdr = _decode_jwt_segment(hdr_seg)
            claims = _decode_jwt_segment(pay_seg)
            if not isinstance(hdr, dict) or hdr.get("alg") != "RS256" or not isinstance(claims, dict):
                LOG.warning("OIDC token fast-rejected during lockout reason=malformed")
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
            if claims.get("iss") not in GOOGLE_ISSUERS:
                LOG.warning("OIDC token fast-rejected during lockout reason=issuer")
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
            exp = claims.get("exp")
            if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp) or exp + 10 <= time.time():
                LOG.warning("OIDC token fast-rejected during lockout reason=expired")
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
            raw_email = claims.get("email")
            claimed_email = raw_email.strip().lower() if isinstance(raw_email, str) else ""
            if not claimed_email or "@" not in claimed_email:
                LOG.warning("OIDC token fast-rejected during lockout reason=missing_email")
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
            if claimed_email not in allowed:
                LOG.warning("OIDC token fast-rejected during lockout: service account not in allowlist")
                raise ApiError("forbidden", "This service account is not authorized to call this API.")
        if is_stripped:
            try:
                email = verify_cloud_run_stripped_token(token, bases)
            except Exception as err:
                LOG.warning("Cloud Run stripped OIDC token rejected reason=%s", type(err).__name__)
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
        else:
            audiences = []
            for b in bases:
                audiences.extend((b + path, b, b + "/"))
            try:
                email = self.verifier.verify(token, audiences)
            except Exception as err:
                LOG.warning("OIDC token rejected reason=%s", type(err).__name__)
                raise ApiError("unauthenticated", "Invalid or expired Google OIDC token.")
        if email not in allowed:
            LOG.warning("OIDC token rejected: service account not in allowlist")
            raise ApiError("forbidden", "This service account is not authorized to call this API.")
        if email in sa_scopes:
            scopes = set(sa_scopes[email])
        elif email in allowed_explicit:
            scopes = {s for s in (auth_cfg.get("oidc_default_scopes") or []) if s in ALL_SCOPES_SET}
        else:
            scopes = set()
        if own_sa and email == own_sa:
            scopes.update({"caps:write", "caps:read", "usage:read", INTERNAL_SCOPE})
        if email in internal:
            scopes.add(INTERNAL_SCOPE)
        return Caller(id=email, name=email, auth_type="oidc", scopes=frozenset(scopes), rate_key="oidc:" + email)

    def authenticate(self, headers, peer: str, path: str, *, allow_optional: bool = False,
                     cheap: bool = False) -> Caller | None:
        auth = _header_ci(headers, "Authorization")
        token = auth[7:].strip() if auth[:7].lower() == "bearer " else ""
        if token:
            boot = self._verify_bootstrap(token)
            if boot is not None:
                return boot
            # JWTs have two dots; API keys start with gcpai_ (bootstrap key already checked above so keys
            # containing two dots are not misrouted to OIDC).
            if token.count(".") == 2 and not token.startswith(KEY_PREFIX + "_"):
                return self._verify_oidc(token, path, cheap=cheap, headers=headers)
            return self._verify_api_key(token, cheap=cheap)
        # Optional local loopback dev bypass (explicit opt-in only, strictly refused on Cloud Run).
        if (self.cfg.get("auth") or {}).get("allow_local_insecure") and not self.environ.get("K_SERVICE"):
            forwarded = any(headers.get(h) for h in FORWARDING_HEADERS)
            if is_loopback(peer) and not forwarded:
                return Caller(id="local-dev@localhost", name="Local Dev", auth_type="local",
                              scopes=frozenset(ALL_SCOPES_SET | {INTERNAL_SCOPE}), rate_key="local:" + (peer or "127.0.0.1"))
        if allow_optional:
            return None
        raise ApiError("unauthenticated", "Missing Authorization: Bearer <token> header.")


# ---------------------------------------------------------------------------
# Per-caller in-memory token bucket rate limiter
# ---------------------------------------------------------------------------

RATE_LIMITS = {
    "general": 300,
    "write": 60,
    "enforce": 20,
    "preview": 60,      # writes nothing; must not use up what saving, enforcing and group sync need
    "usage_event": 6000,
    "auth_fail": 30,
}


class RateLimiter:
    MAX_BUCKETS = 50_000

    def __init__(self, limits: dict | None = None):
        self.limits = dict(limits or RATE_LIMITS)
        self._lock = threading.Lock()
        self._buckets: dict = {}
        self._last_prune = time.monotonic()

    def allow(self, key: str, bucket: str) -> tuple[bool, int]:
        limit = self.limits.get(bucket, 300)
        rate = limit / 60.0
        now = time.monotonic()
        with self._lock:
            if now - self._last_prune > 60 or len(self._buckets) >= self.MAX_BUCKETS:
                self._last_prune = now
                stale = [k for k, (_, t) in self._buckets.items() if now - t > 600]
                for k in stale:
                    del self._buckets[k]
                if len(self._buckets) >= self.MAX_BUCKETS:
                    oldest = sorted(self._buckets.items(), key=lambda kv: kv[1][1])[:len(self._buckets) // 4 + 1]
                    for k, _ in oldest:
                        del self._buckets[k]
            tokens, last = self._buckets.get((key, bucket), (float(limit), now))
            tokens = min(float(limit), tokens + (now - last) * rate)
            if tokens < 1.0:
                self._buckets[(key, bucket)] = (tokens, now)
                return False, max(1, int(math.ceil((1.0 - tokens) / rate)))
            self._buckets[(key, bucket)] = (tokens - 1.0, now)
            return True, 0

    def is_exhausted(self, key: str, bucket: str) -> tuple[bool, int]:
        """Read-only check: returns (True, retry_after) if the bucket has <1 token left without consuming one."""
        limit = self.limits.get(bucket, 300)
        rate = limit / 60.0
        now = time.monotonic()
        with self._lock:
            entry = self._buckets.get((key, bucket))
            if entry is None:
                return False, 0
            tokens, last = entry
            tokens = min(float(limit), tokens + (now - last) * rate)
            if tokens < 1.0:
                return True, max(1, int(math.ceil((1.0 - tokens) / rate)))
            return False, 0

    def check_not_exhausted(self, key: str, bucket: str):
        exhausted, retry = self.is_exhausted(key, bucket)
        if exhausted:
            raise ApiError("rate_limited", "Too many failed authentication attempts. Retry after %d seconds." % retry,
                           headers=[("Retry-After", str(retry))])

    def check(self, key: str, bucket: str):
        allowed, retry = self.allow(key, bucket)
        if not allowed:
            raise ApiError("rate_limited", "Rate limit exceeded. Retry after %d seconds." % retry,
                           headers=[("Retry-After", str(retry))])
