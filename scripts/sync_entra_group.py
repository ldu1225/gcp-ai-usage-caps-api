#!/usr/bin/env python3
"""Sync a Microsoft Entra ID security group's transitive user members to a Caps API group.

Why Microsoft Graph instead of GCP iamscim.googleapis.com:
- GCP Workforce Identity Federation SCIM (iamscim.googleapis.com) omits `members` on GET /Groups/{id}
  (even with ?attributes=members), rejects `filter=members eq "..."` (HTTP 400 invalidFilter), applies
  only to Gemini Enterprise and Looker, and requires a write-capable SCIM bearer token (max 2 per tenant).
- Reading Microsoft Graph directly (`GroupMember.Read.All` + `User.Read.All` application permissions,
  read-only) and pushing canonical Workforce Identity URIs to `PATCH /v1/groups/{group_id}` with a
  scoped `users:write` Caps API key keeps Caps API free of external IdP credentials and enforces
  strict least privilege.

Secrets are read ONLY from environment variables (never command-line arguments):
  ENTRA_CLIENT_SECRET   Microsoft Entra ID app registration client secret
  CAPS_API_KEY          Caps API key with `users:write` scope (not `admin`)

Default mode is --dry-run (no writes to Caps API). Pass --apply to execute PATCH /v1/groups/{id}.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_LOGIN_HOST = "login.microsoftonline.com"
DEFAULT_GRAPH_HOST = "graph.microsoft.com"
WIF_URI_PREFIX = "principal://iam.googleapis.com/locations/global/workforcePools/"
MAX_WIF_SUBJECT_BYTES = 127
MAX_CAPS_GROUP_MEMBERS = 5000
MAX_GRAPH_PAGES = 200
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_RETRIES = 4
USER_ODATA_TYPE = "#microsoft.graph.user"

TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{1,127}\Z")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
POOL_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{1,62}\Z")
CAPS_GROUP_RE = re.compile(r"^[a-z][a-z0-9\-]{1,62}\Z")
RESERVED_CAPS_GROUPS = frozenset({"discover"})
SUBJECT_FORBIDDEN_RE = re.compile(r"[\s\x00-\x1f\x7f]")
CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
BLOCKED_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "metadata.goog", "metadata"})

SUBJECT_FIELDS = {
    "upn": "userPrincipalName",
    "oid": "id",
    "mail": "mail",
}


class SyncError(RuntimeError):
    """Raised when configuration, input validation, or an upstream API fails."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SyncError("Refused unexpected HTTP redirect (status %s)." % code)


def _safe_port(sp: urllib.parse.SplitResult) -> int | None:
    try:
        return sp.port
    except ValueError:
        raise SyncError("URL contains an invalid port.") from None


def _has_unsafe_path(path: str) -> bool:
    low = path.lower()
    if "\\" in path or "//" in path or "%2e" in low or "%2f" in low or "%5c" in low:
        return True
    return any(seg in (".", "..") for seg in path.split("/"))


def _check_https_host(url: str, allowed_host: str, *, allow_loopback_http: bool = False) -> urllib.parse.SplitResult:
    try:
        sp = urllib.parse.urlsplit(url)
    except ValueError:
        raise SyncError("Malformed URL.") from None
    host = (sp.hostname or "").lower()
    port = _safe_port(sp)
    if not host or sp.username is not None or sp.password is not None or "\\" in sp.netloc:
        raise SyncError("URL contains disallowed authority characters.")
    if sp.fragment:
        raise SyncError("URL must not contain a fragment.")
    if any(ord(c) < 0x21 or ord(c) == 0x7f for c in url):
        raise SyncError("URL contains disallowed control or whitespace characters.")
    if allow_loopback_http and host in LOOPBACK_HOSTS and sp.scheme == "http":
        return sp
    if sp.scheme != "https":
        raise SyncError("URL scheme must be https (got %r)." % sp.scheme)
    if port not in (None, 443):
        raise SyncError("HTTPS URL port must be 443 (got %s)." % port)
    if host != allowed_host.lower():
        raise SyncError("URL host %r does not match allowed host %r." % (host, allowed_host))
    return sp


def _check_caps_base_url(url: str, *, allow_loopback_http: bool = False) -> str:
    raw = str(url or "").strip()
    try:
        sp = urllib.parse.urlsplit(raw)
    except ValueError:
        raise SyncError("Invalid --caps-url.") from None
    host = (sp.hostname or "").lower()
    _ = _safe_port(sp)
    if not host or sp.username is not None or sp.password is not None or "\\" in sp.netloc:
        raise SyncError("Invalid --caps-url.")
    if host.rstrip(".") in BLOCKED_METADATA_HOSTS or host.rstrip(".").endswith(".google.internal"):
        raise SyncError("--caps-url points to a blocked internal/metadata host.")
    if sp.query or sp.fragment:
        raise SyncError("--caps-url must not include query parameters or fragments.")
    if _has_unsafe_path(sp.path or ""):
        raise SyncError("--caps-url path contains disallowed traversal segments.")
    if any(ord(c) < 0x21 or ord(c) == 0x7f for c in raw):
        raise SyncError("--caps-url contains disallowed control characters.")
    if allow_loopback_http and host in LOOPBACK_HOSTS and sp.scheme == "http":
        return raw.rstrip("/")
    if sp.scheme != "https":
        raise SyncError("--caps-url must use https.")
    return raw.rstrip("/")


def _validate_caps_group_id(caps_group_id: str) -> str:
    gid = str(caps_group_id or "").strip()
    if not CAPS_GROUP_RE.fullmatch(gid) or gid in RESERVED_CAPS_GROUPS:
        raise SyncError("Invalid --caps-group-id (expected lowercase slug ^[a-z][a-z0-9-]{1,62}$, not 'discover').")
    return gid


def _sanitize_error_code(raw) -> str:
    if not isinstance(raw, str):
        return "unknown"
    cleaned = CTRL_RE.sub("", raw).strip()[:120]
    return cleaned or "unknown"


def _http_json(method: str, url: str, *, headers: dict[str, str], body: bytes | None = None,
               timeout: int = 30, sleep_fn=time.sleep) -> tuple[int, dict]:
    opener = urllib.request.build_opener(_NoRedirect())
    host_label = urllib.parse.urlsplit(url).hostname or "upstream"
    for attempt in range(MAX_RETRIES + 1):
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with opener.open(req, timeout=timeout) as resp:
                chunk = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(chunk) > MAX_RESPONSE_BYTES:
                    raise SyncError("Response from %s exceeded %d bytes." % (host_label, MAX_RESPONSE_BYTES))
                raw = chunk.decode("utf-8", errors="replace")
                if not raw.strip():
                    return resp.status, {}
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    raise SyncError("Invalid JSON response from %s." % host_label) from None
                if not isinstance(parsed, dict):
                    raise SyncError("Expected JSON object response from %s." % host_label)
                return resp.status, parsed
        except urllib.error.HTTPError as err:
            status = err.code
            raw = err.read(64 * 1024).decode("utf-8", errors="replace")
            if status in (429, 500, 502, 503, 504) and attempt < MAX_RETRIES:
                ra = err.headers.get("Retry-After") if err.headers else None
                wait = float(2 ** attempt)
                if ra is not None:
                    try:
                        parsed_ra = float(ra)
                        if math.isfinite(parsed_ra) and parsed_ra >= 0:
                            wait = max(0.5, min(parsed_ra, 30.0))
                    except ValueError:
                        pass
                sleep_fn(wait)
                continue
            code_str = "unknown"
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    err_obj = parsed.get("error")
                    if isinstance(err_obj, dict):
                        code_str = _sanitize_error_code(err_obj.get("code"))
                    else:
                        code_str = _sanitize_error_code(err_obj)
            except ValueError:
                pass
            raise SyncError("HTTP %d from %s (error=%s)." % (status, host_label, code_str)) from None
        except urllib.error.URLError as err:
            if attempt < MAX_RETRIES:
                sleep_fn(float(2 ** attempt))
                continue
            raise SyncError("Network error contacting %s: %s" % (host_label, type(err.reason).__name__)) from None
    raise SyncError("Request retry budget exhausted.")


def fetch_graph_token(*, tenant_id: str, client_id: str, client_secret: str,
                      login_base: str = "https://" + DEFAULT_LOGIN_HOST,
                      allow_loopback_http: bool = False, timeout: int = 30, sleep_fn=time.sleep) -> str:
    if not TENANT_RE.fullmatch(tenant_id):
        raise SyncError("Invalid --tenant-id.")
    if not UUID_RE.fullmatch(client_id):
        raise SyncError("Invalid --client-id (expected UUID).")
    if not client_secret:
        raise SyncError("Environment variable ENTRA_CLIENT_SECRET is required.")
    base_sp = _check_https_host(login_base, DEFAULT_LOGIN_HOST, allow_loopback_http=allow_loopback_http)
    url = urllib.parse.urlunsplit((
        base_sp.scheme, base_sp.netloc,
        f"/{urllib.parse.quote(tenant_id, safe='')}/oauth2/v2.0/token", "", "",
    ))
    form = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "https://graph.microsoft.com/.default",
        "grant_type": "client_credentials",
    }).encode("utf-8")
    _, data = _http_json(
        "POST", url,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        body=form, timeout=timeout, sleep_fn=sleep_fn,
    )
    tok = data.get("access_token")
    if not isinstance(tok, str) or not tok:
        raise SyncError("Token response did not contain access_token.")
    return tok


def fetch_transitive_users(*, entra_group_id: str, access_token: str,
                           graph_base: str = "https://" + DEFAULT_GRAPH_HOST,
                           allow_loopback_http: bool = False, timeout: int = 30, sleep_fn=time.sleep) -> tuple[list[dict], int]:
    """Returns (user_objects, non_user_skipped_count) across all Graph pages."""
    if not UUID_RE.fullmatch(entra_group_id):
        raise SyncError("Invalid --entra-group-id (expected UUID).")
    base_sp = _check_https_host(graph_base, DEFAULT_GRAPH_HOST, allow_loopback_http=allow_loopback_http)
    expected_path_prefix = f"/v1.0/groups/{entra_group_id.lower()}/transitivemembers"
    next_url: str | None = urllib.parse.urlunsplit((
        base_sp.scheme, base_sp.netloc,
        f"/v1.0/groups/{entra_group_id}/transitiveMembers",
        "$select=id,userPrincipalName,mail,accountEnabled&$top=999", "",
    ))
    users: list[dict] = []
    skipped_non_users = 0
    seen_urls: set[str] = set()
    for _ in range(MAX_GRAPH_PAGES):
        if not next_url:
            break
        if next_url in seen_urls:
            raise SyncError("Pagination loop detected in @odata.nextLink.")
        seen_urls.add(next_url)
        page_sp = _check_https_host(next_url, DEFAULT_GRAPH_HOST, allow_loopback_http=allow_loopback_http)
        if allow_loopback_http and (page_sp.hostname or "").lower() in LOOPBACK_HOSTS:
            if page_sp.netloc != base_sp.netloc:
                raise SyncError("@odata.nextLink changed loopback host/port.")
        if _has_unsafe_path(page_sp.path or ""):
            raise SyncError("@odata.nextLink path contains disallowed traversal segments.")
        path_low = (page_sp.path or "").lower()
        if not (path_low == expected_path_prefix or path_low.startswith(expected_path_prefix + "/")):
            raise SyncError("@odata.nextLink path must stay within the requested group's transitiveMembers endpoint.")
        _, data = _http_json(
            "GET", next_url,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout=timeout, sleep_fn=sleep_fn,
        )
        items = data.get("value")
        if not isinstance(items, list):
            raise SyncError("Graph response missing expected 'value' list.")
        for item in items:
            if not isinstance(item, dict):
                skipped_non_users += 1
                continue
            otype = str(item.get("@odata.type") or "").strip()
            if otype and otype.lower() != USER_ODATA_TYPE:
                skipped_non_users += 1
                continue
            users.append(item)
        raw_next = data.get("@odata.nextLink")
        if raw_next is None or raw_next == "":
            next_url = None
        elif isinstance(raw_next, str) and raw_next.strip():
            next_url = raw_next.strip()
        else:
            raise SyncError("Graph response contained non-string @odata.nextLink.")
    else:
        if next_url:
            raise SyncError("Exceeded maximum Graph pagination limit (%d pages)." % MAX_GRAPH_PAGES)
    return users, skipped_non_users


def map_users_to_wif(users: list[dict], *, pool_id: str, subject_field: str = "upn",
                     lowercase: bool = False, include_disabled: bool = False) -> tuple[list[str], dict[str, int]]:
    """Maps Graph user objects to sorted unique canonical WIF principal URIs (exact subject case unless --lowercase)."""
    pool = str(pool_id or "").strip().lower()
    if not POOL_RE.fullmatch(pool):
        raise SyncError("Invalid --workforce-pool (expected lowercase letters, digits, hyphens, 2-63 chars).")
    if subject_field not in SUBJECT_FIELDS:
        raise SyncError("Invalid --subject-field (expected upn, oid, or mail).")
    attr = SUBJECT_FIELDS[subject_field]
    stats = {
        "disabled_skipped": 0,
        "missing_field": 0,
        "invalid_subject": 0,
        "over_127_bytes": 0,
        "duplicates_collapsed": 0,
        "case_collisions_collapsed": 0,
    }
    seen_ids: dict[str, set[str]] = {}
    out: list[str] = []
    for u in users:
        if not include_disabled and u.get("accountEnabled") is False:
            stats["disabled_skipped"] += 1
            continue
        raw_val = u.get(attr)
        if not isinstance(raw_val, str) or not raw_val.strip():
            stats["missing_field"] += 1
            continue
        subj = raw_val.strip()
        if lowercase:
            subj = subj.lower()
        if SUBJECT_FORBIDDEN_RE.search(subj):
            stats["invalid_subject"] += 1
            continue
        if len(subj.encode("utf-8")) > MAX_WIF_SUBJECT_BYTES:
            stats["over_127_bytes"] += 1
            continue
        uri = f"{WIF_URI_PREFIX}{pool}/subject/{subj}"
        oid = str(u.get("id") or "").strip().lower()
        if uri not in seen_ids:
            seen_ids[uri] = {oid} if oid else set()
            out.append(uri)
        else:
            stats["duplicates_collapsed"] += 1
            if lowercase and oid and seen_ids[uri] and oid not in seen_ids[uri]:
                stats["case_collisions_collapsed"] += 1
            if oid:
                seen_ids[uri].add(oid)
    if len(out) > MAX_CAPS_GROUP_MEMBERS:
        raise SyncError("Resolved %d members, exceeding Caps API group limit of %d." % (len(out), MAX_CAPS_GROUP_MEMBERS))
    out.sort()
    return out, stats


def push_caps_group(*, caps_url: str, caps_group_id: str, caps_api_key: str, members: list[str],
                    allow_loopback_http: bool = False, timeout: int = 30, sleep_fn=time.sleep) -> dict:
    gid = _validate_caps_group_id(caps_group_id)
    if not caps_api_key:
        raise SyncError("Environment variable CAPS_API_KEY is required.")
    base = _check_caps_base_url(caps_url, allow_loopback_http=allow_loopback_http)
    url = f"{base}/v1/groups/{urllib.parse.quote(gid, safe='')}"
    payload = json.dumps({"members": members}).encode("utf-8")
    _, data = _http_json(
        "PATCH", url,
        headers={
            "Authorization": f"Bearer {caps_api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        body=payload, timeout=timeout, sleep_fn=sleep_fn,
    )
    return data


def sync_group(args, *, environ=None, sleep_fn=time.sleep) -> dict:
    env = os.environ if environ is None else environ
    client_secret = env.get("ENTRA_CLIENT_SECRET", "")
    caps_key = env.get("CAPS_API_KEY", "")
    allow_lb = bool(getattr(args, "allow_loopback_http", False))
    login_base = getattr(args, "login_base_url", None) or ("https://" + DEFAULT_LOGIN_HOST)
    graph_base = getattr(args, "graph_base_url", None) or ("https://" + DEFAULT_GRAPH_HOST)

    # Validate all configuration up front (including on --dry-run) before any network call.
    if not TENANT_RE.fullmatch(str(args.tenant_id or "")):
        raise SyncError("Invalid --tenant-id.")
    if not UUID_RE.fullmatch(str(args.client_id or "")):
        raise SyncError("Invalid --client-id (expected UUID).")
    if not UUID_RE.fullmatch(str(args.entra_group_id or "")):
        raise SyncError("Invalid --entra-group-id (expected UUID).")
    pool = str(args.workforce_pool or "").strip().lower()
    if not POOL_RE.fullmatch(pool):
        raise SyncError("Invalid --workforce-pool (expected lowercase letters, digits, hyphens, 2-63 chars).")
    caps_base = _check_caps_base_url(args.caps_url, allow_loopback_http=allow_lb)
    caps_gid = _validate_caps_group_id(args.caps_group_id)
    if args.subject_field not in SUBJECT_FIELDS:
        raise SyncError("Invalid --subject-field (expected upn, oid, or mail).")
    if not client_secret:
        raise SyncError("Environment variable ENTRA_CLIENT_SECRET is required.")
    if args.apply and not caps_key:
        raise SyncError("Environment variable CAPS_API_KEY is required when --apply is set.")

    token = fetch_graph_token(
        tenant_id=args.tenant_id, client_id=args.client_id, client_secret=client_secret,
        login_base=login_base, allow_loopback_http=allow_lb, sleep_fn=sleep_fn,
    )
    users, non_users = fetch_transitive_users(
        entra_group_id=args.entra_group_id, access_token=token,
        graph_base=graph_base, allow_loopback_http=allow_lb, sleep_fn=sleep_fn,
    )
    members, stats = map_users_to_wif(
        users, pool_id=pool, subject_field=args.subject_field,
        lowercase=args.lowercase, include_disabled=args.include_disabled,
    )
    if stats["over_127_bytes"] and args.strict_127:
        raise SyncError("%d users exceeded GCP's 127-byte google.subject limit (--strict-127)." % stats["over_127_bytes"])
    if not members and not args.allow_empty:
        raise SyncError("Resolved 0 members; refusing to wipe Caps group without --allow-empty.")
    summary = {
        "dry_run": not args.apply,
        "entra_group_id": args.entra_group_id,
        "caps_group_id": caps_gid,
        "workforce_pool": pool,
        "subject_field": args.subject_field,
        "lowercase": bool(args.lowercase),
        "graph_users_fetched": len(users),
        "non_user_members_skipped": non_users,
        "members_resolved": len(members),
        "skipped": stats,
        "applied": False,
    }
    if args.apply:
        push_caps_group(
            caps_url=caps_base, caps_group_id=caps_gid,
            caps_api_key=caps_key, members=members,
            allow_loopback_http=allow_lb, sleep_fn=sleep_fn,
        )
        summary["applied"] = True
    return summary


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Sync a Microsoft Entra ID security group into a Caps API group.")
    p.add_argument("--tenant-id", required=True, help="Microsoft Entra ID tenant UUID or domain.")
    p.add_argument("--client-id", required=True, help="Entra app registration client UUID (secret via ENTRA_CLIENT_SECRET).")
    p.add_argument("--entra-group-id", required=True, help="Entra ID security group object UUID.")
    p.add_argument("--workforce-pool", required=True, help="GCP Workforce Identity Pool ID.")
    p.add_argument("--caps-url", required=True, help="Caps API base HTTPS URL.")
    p.add_argument("--caps-group-id", required=True, help="Target Caps API group slug ID.")
    p.add_argument("--subject-field", choices=("upn", "oid", "mail"), default="upn",
                   help="Entra attribute mapped to google.subject (default: upn).")
    p.add_argument("--lowercase", action="store_true",
                   help="Lower-case google.subject (use ONLY if your WIF provider uses .lowerAscii()).")
    p.add_argument("--include-disabled", action="store_true",
                   help="Include Entra users with accountEnabled=false (default: skipped).")
    p.add_argument("--allow-empty", action="store_true",
                   help="Allow replacing the Caps group with 0 members (default: fail-closed).")
    p.add_argument("--strict-127", action="store_true",
                   help="Abort instead of skipping users whose google.subject exceeds 127 UTF-8 bytes.")
    p.add_argument("--apply", action="store_true",
                   help="Write changes to Caps API (default is --dry-run).")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        res = sync_group(args)
    except SyncError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, **res}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
