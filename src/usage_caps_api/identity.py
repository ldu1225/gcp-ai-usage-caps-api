"""Principal identity normalization for Google Accounts and Workforce Identity Federation.

A person is either:
- a Google Account (Cloud Identity / Google Workspace email), formatted as `user:EMAIL` in allow
  policies and `principal://goog/subject/EMAIL` in IAM deny policies; or
- a Workforce Identity Federation principal URI:
  `principal://iam.googleapis.com/locations/global/workforcePools/POOL_ID/subject/SUBJECT`.

Service accounts are not subjects by default. When `hub.service_account_subjects` is enabled (env
SERVICE_ACCOUNT_SUBJECTS=true) a service account is treated like a user: usage is attributed to it from the
inference log principal, it can have caps / rules / blocks and it is denied as
`principal://iam.googleapis.com/projects/-/serviceAccounts/EMAIL`. Use this for portal back ends, batch jobs and for
end-to-end verification with a dedicated test service account. Groups, domains and principalSets are never subjects.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from dataclasses import dataclass

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+\Z")
GOOGLE_USER = "google_user"
WORKFORCE = "workforce"
SERVICE_ACCOUNT = "service_account"
OTHER = "other"

WORKFORCE_PREFIX = "principal://iam.googleapis.com/locations/global/workforcepools/"
WORKFORCE_URI_PREFIX = "principal://iam.googleapis.com/locations/global/workforcePools/"
GOOGLE_SUBJECT_PREFIX = "principal://goog/subject/"
SA_PRINCIPAL_PREFIX = "principal://iam.googleapis.com/projects/-/serviceAccounts/"
_SA_EMAIL_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{4,61}@[a-z0-9\-.]+\.gserviceaccount\.com\Z")
_STATE = {"service_account_subjects": False, "protected": frozenset(), "uid_key": b""}
UID_KEY_MIN_CHARS = 32
LOG = logging.getLogger("usage_caps_api.identity")


def configure(*, service_account_subjects: bool = False, protected=(), uid_hash_key: str | None = None) -> None:
    """Process-wide identity options (set once from config at App start). `protected` service accounts (the hub's
    runtime / enforcer identities) are never subjects. `uid_hash_key` (env UID_HASH_KEY, a per-deployment secret of at
    least 32 characters) switches `uid_for` to a keyed HMAC; without it the `uid` is the unkeyed hash it always was."""
    _STATE["service_account_subjects"] = bool(service_account_subjects)
    _STATE["protected"] = frozenset(str(p).strip().lower() for p in protected or () if p)
    key = str(uid_hash_key or "").strip()
    if key and len(key) < UID_KEY_MIN_CHARS:
        LOG.warning("UID_HASH_KEY ignored: it must be at least %d characters; uids stay unkeyed", UID_KEY_MIN_CHARS)
        key = ""
    _STATE["uid_key"] = key.encode("utf-8")


def service_account_subjects() -> bool:
    return bool(_STATE["service_account_subjects"])
WORKFORCE_RE = re.compile(
    r"^principal://iam\.googleapis\.com/locations/global/workforcePools/([A-Za-z0-9][A-Za-z0-9\-]{1,62})"
    r"/subject/([^\s\x00-\x1f\x7f]{1,512})\Z",
    re.IGNORECASE,
)
_USER_PREFIX_RE = re.compile(r"^user:", re.IGNORECASE)
_SA_PREFIX_RE = re.compile(r"^serviceaccount:", re.IGNORECASE)
UID_SALT = "gcp-ai-caps-uid-v1"


@dataclass(frozen=True)
class Principal:
    kind: str
    key: str
    display: str

    @property
    def is_person(self) -> bool:
        """True for every principal that can be a policy subject (users, workforce, opt-in service accounts)."""
        if self.kind == SERVICE_ACCOUNT:
            return bool(_STATE["service_account_subjects"]) and self.key not in _STATE["protected"]
        return self.kind in (GOOGLE_USER, WORKFORCE)


def _workforce(value: str) -> Principal | None:
    m = WORKFORCE_RE.match(value)
    if not m:
        return None
    pool, subject = m.group(1).lower(), m.group(2)
    return Principal(WORKFORCE, "%s%s/subject/%s" % (WORKFORCE_PREFIX, pool, subject.lower()), subject)


def parse(value) -> Principal | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    if raw.lower().startswith("principal://"):
        if raw.lower().startswith(SA_PRINCIPAL_PREFIX.lower()):
            email = raw[len(SA_PRINCIPAL_PREFIX):].strip().lower()
            if _SA_EMAIL_RE.match(email):
                return Principal(SERVICE_ACCOUNT, email, email)
            return Principal(OTHER, raw, raw)
        if raw.lower().startswith(GOOGLE_SUBJECT_PREFIX):
            email = raw[len(GOOGLE_SUBJECT_PREFIX):].strip().lower()
            if EMAIL_RE.match(email) and not email.endswith(".gserviceaccount.com"):
                return Principal(GOOGLE_USER, email, email)
            return Principal(OTHER, raw, raw)
        found = _workforce(raw)
        return found if found is not None else Principal(OTHER, raw, raw)
    if _SA_PREFIX_RE.match(raw):
        email = raw.split(":", 1)[1].strip().lower()
        if _SA_EMAIL_RE.match(email):
            return Principal(SERVICE_ACCOUNT, email, email)
        return Principal(OTHER, raw, raw)
    candidate = _USER_PREFIX_RE.sub("", raw).strip()
    if ":" in candidate.partition("@")[0]:
        return Principal(OTHER, raw, raw)
    email = candidate.lower()
    if email.endswith(".gserviceaccount.com") and "@" in email:
        if _SA_EMAIL_RE.match(email):
            return Principal(SERVICE_ACCOUNT, email, email)
        return Principal(OTHER, raw, raw)
    if EMAIL_RE.match(email):
        return Principal(GOOGLE_USER, email, email)
    return Principal(OTHER, raw, raw)


def person_key(value) -> str | None:
    found = parse(value)
    return found.key if (found is not None and found.is_person) else None


def is_person_key(key) -> bool:
    found = parse(key)
    return bool(found is not None and found.is_person and found.key == key)


def is_workforce_key(key) -> bool:
    return isinstance(key, str) and key.lower().startswith(WORKFORCE_PREFIX) and WORKFORCE_RE.match(key) is not None


def is_service_account(principal) -> bool:
    return isinstance(principal, str) and principal.lower().endswith(".gserviceaccount.com")


def is_human(principal) -> bool:
    if not isinstance(principal, str) or "@" not in principal:
        return False
    low = principal.lower()
    return not low.endswith(".gserviceaccount.com") and not low.startswith("principal://")


def _workforce_uri(found: Principal) -> str:
    pool = found.key[len(WORKFORCE_PREFIX):].split("/subject/", 1)[0]
    return "%s%s/subject/%s" % (WORKFORCE_URI_PREFIX, pool, found.display)


def allow_member(value) -> str | None:
    found = parse(value)
    if found is None or not found.is_person:
        return None
    if found.kind == SERVICE_ACCOUNT:
        return "serviceAccount:%s" % found.key
    return "user:%s" % found.key if found.kind == GOOGLE_USER else _workforce_uri(found)


def deny_principal(value) -> str | None:
    found = parse(value)
    if found is None or not found.is_person:
        return None
    if found.kind == SERVICE_ACCOUNT:
        return SA_PRINCIPAL_PREFIX + found.key
    return GOOGLE_SUBJECT_PREFIX + found.key if found.kind == GOOGLE_USER else _workforce_uri(found)


def principal_uri(value) -> str | None:
    """Formats ANY valid user, workforce principal, or service account (including protected control-plane SAs
    regardless of SERVICE_ACCOUNT_SUBJECTS) into its IAM Deny v2 principal URI (used for exceptionPrincipals)."""
    found = parse(value)
    if found is None:
        return None
    if found.kind == SERVICE_ACCOUNT:
        return SA_PRINCIPAL_PREFIX + found.key
    if found.kind == GOOGLE_USER:
        return GOOGLE_SUBJECT_PREFIX + found.key
    if found.kind == WORKFORCE:
        return _workforce_uri(found)
    return None


def legacy_uid_for(email: str) -> str:
    """The unkeyed `uid` (SHA-256 of the address and a constant in this source). Anyone can compute it for an address
    they guess, so it identifies but does not hide. Still accepted as a header label value after UID_HASH_KEY is set."""
    return hashlib.sha256(((email or "").strip().lower() + UID_SALT).encode("utf-8")).hexdigest()[:16]


def uid_for(email: str) -> str:
    """The `uid` returned by the API: HMAC-SHA256 under UID_HASH_KEY when configured, else the unkeyed legacy value."""
    key = _STATE["uid_key"]
    if not key:
        return legacy_uid_for(email)
    return hmac.new(key, (email or "").strip().lower().encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def uid_candidates(email: str) -> tuple[str, ...]:
    """Every `uid` under which `email` may arrive from outside (header labels written before the key was set)."""
    cur, old = uid_for(email), legacy_uid_for(email)
    return (cur,) if cur == old else (cur, old)


def sql_person_key(user_expr: str) -> str:
    return "LOWER(REGEXP_REPLACE(TRIM(%s), r'(?i)^user:', ''))" % user_expr
