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

Protection is a separate question from being a subject. A *protected* service account (the hub's own runtime / enforcer
identities, Google-managed service agents, and the registered list in services/protection.py) is metered and reported
like any other, but it is never written to a deny policy. This module knows only the built-in part
(`builtin_protection`), which cannot change while the process runs. Reading a deny policy never depends on protection
or on SERVICE_ACCOUNT_SUBJECTS: an identity that was denied before it became protected (or before service accounts
stopped being subjects) must stay recognizable, otherwise the whole policy looks foreign and nobody can be unblocked.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
from dataclasses import dataclass

from .google_agents import is_google_agent, looks_like_google_agent

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+\Z")
GOOGLE_USER = "google_user"
WORKFORCE = "workforce"
SERVICE_ACCOUNT = "service_account"
AGENT = "agent_identity"
OTHER = "other"

WORKFORCE_PREFIX = "principal://iam.googleapis.com/locations/global/workforcepools/"
WORKFORCE_URI_PREFIX = "principal://iam.googleapis.com/locations/global/workforcePools/"
GOOGLE_SUBJECT_PREFIX = "principal://goog/subject/"
SA_PRINCIPAL_PREFIX = "principal://iam.googleapis.com/projects/-/serviceAccounts/"
_SA_EMAIL_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{4,61}@[a-z0-9\-.]+\.gserviceaccount\.com\Z")
_STATE = {"service_account_subjects": False, "protected": {}, "uid_key": b""}
# Reasons a service account is protected (`protected_reason` in the API).
REASON_CONTROL_PLANE = "caps_control_plane"
REASON_GOOGLE_AGENT = "google_managed_service_agent"
REASON_REGISTERED = "registered"
UID_KEY_MIN_CHARS = 32
LOG = logging.getLogger("usage_caps_api.identity")


def configure(*, service_account_subjects: bool = False, protected=(), uid_hash_key: str | None = None) -> None:
    """Process-wide identity options (set once from config at App start). `protected` service accounts (the hub's
    runtime / enforcer identities) are never denied. `uid_hash_key` (env UID_HASH_KEY, a per-deployment secret of at
    least 32 characters) switches `uid_for` to a keyed HMAC; without it the `uid` is the unkeyed hash it always was."""
    _STATE["service_account_subjects"] = bool(service_account_subjects)
    prot = {}
    for item in protected or ():
        found = parse(item) if item else None
        email = found.key if found is not None and found.kind == SERVICE_ACCOUNT else str(item or "").strip().lower()
        if email:
            prot[email] = REASON_CONTROL_PLANE
    _STATE["protected"] = prot
    key = str(uid_hash_key or "").strip()
    if key and len(key) < UID_KEY_MIN_CHARS:
        LOG.warning("UID_HASH_KEY ignored: it must be at least %d characters; uids stay unkeyed", UID_KEY_MIN_CHARS)
        key = ""
    _STATE["uid_key"] = key.encode("utf-8")


def service_account_subjects() -> bool:
    return bool(_STATE["service_account_subjects"])


def control_plane_accounts() -> tuple[str, ...]:
    """The hub's own service accounts, always protected."""
    return tuple(sorted(_STATE["protected"]))


WORKFORCE_RE = re.compile(
    r"^principal://iam\.googleapis\.com/locations/global/workforcePools/([A-Za-z0-9][A-Za-z0-9\-]{1,62})"
    r"/subject/([^\s\x00-\x1f\x7f]{1,512})\Z",
    re.IGNORECASE,
)
_USER_PREFIX_RE = re.compile(r"^user:", re.IGNORECASE)
# Agent identity of an Agent Engine: neither a service account nor a person. Usage under it cannot be capped yet; it only
# has to be recognized so that it is not reported as a person and never makes a deny policy look foreign.
_AGENT_RE = re.compile(r"^principal://agents\.global\.org-[0-9]{1,30}\.system\.id\.goog/resources/[^\s\x00-\x1f\x7f]{1,512}\Z")
_DELETED_RE = re.compile(r"^deleted:(principal://[^\s?]+)(?:\?uid=[A-Za-z0-9_\-]{1,128})?\Z")
_SA_PREFIX_RE = re.compile(r"^serviceaccount:", re.IGNORECASE)
UID_SALT = "gcp-ai-caps-uid-v1"


@dataclass(frozen=True)
class Principal:
    kind: str
    key: str
    display: str

    @property
    def is_person(self) -> bool:
        """True for every principal that is metered as a subject (users, workforce, opt-in service accounts). Protected
        service accounts included: their usage is reported, only a denial is impossible (`builtin_protection`)."""
        if self.kind == SERVICE_ACCOUNT:
            return bool(_STATE["service_account_subjects"])
        return self.kind in (GOOGLE_USER, WORKFORCE)


def _workforce(value: str) -> Principal | None:
    m = WORKFORCE_RE.match(value)
    if not m:
        return None
    pool, subject = m.group(1).lower(), m.group(2)
    # GCP IAM Deny v2 evaluates Workforce Identity subjects case-sensitively (pool IDs are lowercase).
    return Principal(WORKFORCE, "%s%s/subject/%s" % (WORKFORCE_PREFIX, pool, subject), subject)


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
        if _AGENT_RE.match(raw):
            return Principal(AGENT, raw, raw)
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


def workforce_has_mixed_case(value) -> bool:
    """True when `value` is a workforce principal URI whose subject contains non-lowercase characters."""
    found = parse(value)
    return bool(found is not None and found.kind == WORKFORCE and found.display != found.display.lower())


def workforce_legacy_key(value) -> str | None:
    """Returns the pre-v1.12 all-lowercase workforce key when `value` is a mixed-case workforce principal, else None."""
    found = parse(value)
    if found is None or found.kind != WORKFORCE:
        return None
    if found.display == found.display.lower():
        return None
    pool = found.key[len(WORKFORCE_PREFIX):].split("/subject/", 1)[0]
    return "%s%s/subject/%s" % (WORKFORCE_PREFIX, pool, found.display.lower())


def prefer_workforce_uri(existing: str | None, candidate: str | None, *, person: str | None = None) -> str | None:
    """Returns the canonical IAM Deny URI for a workforce principal, preserving exact subject case.

    Prefers an existing URI (e.g. already live in IAM Deny) when it carries mixed-case subject letters, and upgrades
    an all-lowercase URI when a matching mixed-case candidate is available."""
    if not candidate:
        return existing
    cand_uri = principal_uri(candidate)
    if not cand_uri or not is_workforce_key(cand_uri):
        return existing
    if person is not None:
        cp = parse(cand_uri)
        if cp is None or (cp.key != person and workforce_legacy_key(cp.key) != person):
            return existing
    if not existing:
        return cand_uri
    if workforce_has_mixed_case(cand_uri) and not workforce_has_mixed_case(existing):
        return cand_uri
    return existing


def resolve_legacy_workforce_map(mapping: dict, observed_keys, *,
                                 raw_hint_key: str = "raw_principal") -> tuple[dict, dict[str, str]]:
    """Resolves pre-v1.12 lowercased WIF keys in `mapping` to their canonical mixed-case WIF key when unambiguous.

    A stored lowercased WIF key `k` is migrated to `target` only when:
    1. Its own record carries an explicit `raw_principal` hint whose canonical key `target` has
       `workforce_legacy_key(target) == k` and `target` is not already in `mapping`; OR
    2. `k` itself is NOT present in `observed_keys` (no distinct lowercase user exists) and there is
       EXACTLY ONE mixed-case WIF key `target` in `observed_keys` with `workforce_legacy_key(target) == k`
       and `target` is not already in `mapping`.

    Never merges two case-distinct WIF subjects (e.g. `Alice` and `alice`, or `Alice` and `ALICE`).
    Returns `(resolved_mapping, {legacy_lower_key: canonical_mixed_key})`."""
    if not isinstance(mapping, dict) or not mapping:
        return (dict(mapping) if isinstance(mapping, dict) else {}), {}
    observed_set: set[str] = set()
    by_legacy: dict[str, set[str]] = {}
    for raw_k in observed_keys or ():
        pk = cleanup_key(raw_k)
        if not pk:
            continue
        observed_set.add(pk)
        leg = workforce_legacy_key(pk)
        if leg:
            by_legacy.setdefault(leg, set()).add(pk)
    resolved: dict = {}
    aliases: dict[str, str] = {}
    for k, v in mapping.items():
        target = k
        if isinstance(k, str) and is_workforce_key(k) and not workforce_has_mixed_case(k):
            hint_target = None
            if isinstance(v, dict) and v.get(raw_hint_key):
                hk = cleanup_key(v.get(raw_hint_key))
                if hk and workforce_legacy_key(hk) == k and hk not in mapping:
                    hint_target = hk
            if hint_target is not None:
                target = hint_target
            elif k not in observed_set:
                cands = by_legacy.get(k)
                if cands and len(cands) == 1:
                    cand = next(iter(cands))
                    if cand not in mapping:
                        target = cand
        if target != k:
            aliases[k] = target
            if isinstance(v, dict) and v.get("email") == k:
                v = dict(v, email=target)
        resolved[target] = v
    return resolved, aliases


def is_service_account(principal) -> bool:
    """True for a service account in any accepted form. A workforce subject that merely ends in
    `.gserviceaccount.com` is a person, not a service account."""
    found = parse(principal)
    return found is not None and found.kind == SERVICE_ACCOUNT


def cleanup_key(value) -> str | None:
    """Like `person_key`, but also accepts a service account while service accounts are not subjects. For operations
    that only REMOVE restrictions (unblock, delete a rule, remove a group member): records written before
    SERVICE_ACCOUNT_SUBJECTS was switched off must stay removable."""
    found = parse(value)
    if found is None:
        return None
    return found.key if (found.is_person or found.kind == SERVICE_ACCOUNT) else None


def principal_type(value) -> str:
    """`user` | `workforce` | `service_account` | `agent_identity` | `other` for reports."""
    found = parse(value)
    if found is None:
        return OTHER
    if found.kind == GOOGLE_USER:
        return "user"
    if found.kind in (WORKFORCE, SERVICE_ACCOUNT, AGENT):
        return found.kind
    return OTHER


def builtin_protection(value) -> str | None:
    """Reason why this service account can never be denied, or None. Built-in reasons only: the hub's own identities
    and Google-managed service agents. The registered list is `services.protection`."""
    found = parse(value)
    if found is None or found.kind != SERVICE_ACCOUNT:
        return None
    reason = _STATE["protected"].get(found.key)
    if reason:
        return reason
    return REASON_GOOGLE_AGENT if is_google_agent(found.key) else None


def google_agent_suspected(value) -> bool:
    found = parse(value)
    return bool(found is not None and found.kind == SERVICE_ACCOUNT and looks_like_google_agent(found.key))


def is_human(principal) -> bool:
    found = parse(principal)
    return found is not None and found.kind == GOOGLE_USER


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
    """The deny-policy URI of a subject, or None when it must never be denied (not a subject, built-in protection)."""
    found = parse(value)
    if found is None or not found.is_person or builtin_protection(value):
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
    if found.kind == AGENT:
        return found.key
    return None


def deleted_principal(value) -> str | None:
    """`deleted:principal://...[?uid=N]` -> the plain principal URI, else None.

    IAM rewrites a deny policy entry to this form by itself about a minute after the account is deleted (measured:
    service accounts with `?uid=`, workforce subjects of a deleted pool without it), so a policy this service wrote
    changes without a write. Sending the plain form back is accepted and is rewritten
    again."""
    m = _DELETED_RE.match(value) if isinstance(value, str) else None
    return principal_uri(m.group(1)) if m else None


def _uid_input(email: str) -> str:
    """Canonical string hashed for `uid`: preserves exact WIF subject case while lowercasing emails/SAs & pool IDs."""
    found = parse(email)
    if found is not None and found.kind == WORKFORCE:
        return found.key
    return (email or "").strip().lower()


def legacy_uid_for(email: str) -> str:
    """The unkeyed `uid` (SHA-256 of the canonical address and a constant in this source). Anyone can compute it for an
    address they guess, so it identifies but does not hide. Still accepted as a header label value after UID_HASH_KEY is
    set."""
    return hashlib.sha256((_uid_input(email) + UID_SALT).encode("utf-8")).hexdigest()[:16]


def uid_for(email: str) -> str:
    """The `uid` returned by the API: HMAC-SHA256 under UID_HASH_KEY when configured, else the unkeyed legacy value."""
    key = _STATE["uid_key"]
    if not key:
        return legacy_uid_for(email)
    return hmac.new(key, _uid_input(email).encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def uid_candidates(email: str) -> tuple[str, ...]:
    """Every `uid` under which `email` may arrive from outside (header labels written before the key was set)."""
    cur, old = uid_for(email), legacy_uid_for(email)
    return (cur,) if cur == old else (cur, old)


# Punctuation permitted in Cloud Logging label values for Workforce Identity / user principals,
# including `#` (Entra ID B2B `#EXT#`) and `|` (Okta / Auth0 subject delimiters).
_LABEL_SAFE_PUNCT = frozenset(".-:/+=~!$&'()*,;%#|")
LABEL_SAFE_PUNCT = _LABEL_SAFE_PUNCT


def _escape_label_chars(text: str) -> str:
    parts: list[str] = []
    for ch in text:
        if ch.isalnum() or ch in "@_":
            parts.append(ch)
        elif ch in _LABEL_SAFE_PUNCT:
            parts.append("[%s]" % ch)
        else:
            from .gcp import GcpError
            raise GcpError("invalid", message="unsupported principal")
    return "".join(parts)


def principal_label_regex(key: str) -> str:
    """Builds a safe RE2 regex matching `key` inside a Cloud Logging double-quoted `labels.user_id=~"..."` filter.

    Each punctuation character in `LABEL_SAFE_PUNCT` is wrapped in a single-character class (`[|]`, `[#]`, `[.]`, etc.)
    so RE2 metacharacters are matched literally without backslash escaping issues inside Cloud Logging filters.
    Workforce Identity subjects are matched case-sensitively while pool/prefix and Google emails match case-insensitively.
    Raises `GcpError('invalid', message='unsupported principal')` on any unsafe character."""
    if not isinstance(key, str) or not key:
        from .gcp import GcpError
        raise GcpError("invalid", message="unsupported principal")
    if is_workforce_key(key):
        m = WORKFORCE_RE.match(key)
        if m:
            prefix_pool = _escape_label_chars("%s%s/subject/" % (WORKFORCE_PREFIX, m.group(1).lower()))
            subj = _escape_label_chars(m.group(2))
            return "^(?i:%s)%s$" % (prefix_pool, subj)
    return "(?i)^%s$" % _escape_label_chars(key)


def sql_person_key(user_expr: str) -> str:
    """BigQuery SQL expression normalizing `user_expr` to `identity.person_key` (lowercasing emails & WIF pool IDs
    while preserving exact case of Workforce Identity subjects)."""
    trimmed = "REGEXP_REPLACE(TRIM(%s), r'(?i)^user:', '')" % user_expr
    return (
        "CASE WHEN REGEXP_CONTAINS(%(t)s, r'(?i)^principal://iam\\.googleapis\\.com/locations/global/workforcepools/[^/\\s]+/subject/[^\\s]+$') "
        "THEN CONCAT('principal://iam.googleapis.com/locations/global/workforcepools/', "
        "LOWER(REGEXP_EXTRACT(%(t)s, r'(?i)^principal://iam\\.googleapis\\.com/locations/global/workforcepools/([^/\\s]+)/subject/')), "
        "'/subject/', "
        "REGEXP_EXTRACT(%(t)s, r'(?i)^principal://iam\\.googleapis\\.com/locations/global/workforcepools/[^/\\s]+/subject/([^\\s]+)$')) "
        "ELSE LOWER(%(t)s) END" % {"t": trimmed}
    )
