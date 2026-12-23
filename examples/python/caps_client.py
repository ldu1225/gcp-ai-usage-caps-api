"""Minimal Python client for the GCP AI Usage & Spend Caps API (stdlib only).

There is NO built-in model list anywhere in the API or in this client. Model IDs are whatever
`GET /v1/models` (live Model Garden + models observed in usage logs) returns - never hardcode them; use publisher
wildcards (`google/*`, `anthropic/*`), family patterns (`<family>-*`) or IDs taken from that response.

    from caps_client import CapsClient
    c = CapsClient("https://gcp-ai-usage-caps-api-123.asia-northeast3.run.app", api_key="gcpai_...")

    # Under Cloud Run `constraints/run.managed.requireInvokerIam`, pass an OIDC ID token provider
    # (sent as `X-Serverless-Authorization: Bearer <id_token>` alongside `Authorization: Bearer gcpai_...`):
    # c = CapsClient(base_url, api_key="gcpai_...", id_token_provider=lambda aud: mint_google_id_token(aud))

    used = c.list_models(used="true")                     # models actually observed in logs
    model_id = used[0]["id"]                              # always take IDs from the catalog
    c.set_model_access("projects", "team-a-prod", mode="allow_list", models=["google/*"], dry_run=True)
    c.set_default_model_rule(mode="allow_list", models=["google/*"])          # notify by default
    c.request_quota(project_id="team-a-prod", quota_id="GenerateContentRequestsPerMinutePerProjectPerBaseModel",
                    model=model_id, location="us-central1", requested_value=5000,
                    justification="Company-wide coding assistant rollout", contact_email="cloud@company.com")

    c.pricing(model=model_id)                             # official Cloud Billing Catalog SKU prices in use
    c.user_projects("alice@company.com", include="iam")   # multi-project view (usage + per-project caps)
    c.quota_status("alice@company.com", project="team-a-prod")
    c.block_user("alice@company.com", services=["gemini_platform"], projects=["team-b-prod"])   # project-scoped
    c.enable_vertex_logging("team-a-prod", dry_run=True)  # Vertex AI token source (inference_request log)

Errors raise CapsApiError(status, type, code, message, details=None, request_id=None) mirroring the common AI admin
API error envelope. 429 responses are retried with the `Retry-After` header (bounded); transient 502/503/504 responses
are retried only for safe GET/HEAD/OPTIONS requests or writes carrying an `Idempotency-Key` header.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
import datetime as dt
import email.utils
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

_NDJSON_TYPES = frozenset(("application/x-ndjson", "application/ndjson", "application/jsonl"))
_TRANSIENT_STATUSES = frozenset((502, 503, 504))
_SAFE_METHODS = frozenset(("GET", "HEAD", "OPTIONS"))


class CapsApiError(Exception):
    def __init__(self, status: int, err_type: str, code: str, message: str,
                 details: dict | None = None, request_id: str | None = None):
        suffix = " (request_id=%s)" % request_id if request_id else ""
        super().__init__("%s %s: %s%s" % (status, code, message, suffix))
        self.status = status
        self.type = err_type
        self.code = code
        self.message = message
        self.details = details
        self.request_id = request_id


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses 3xx redirects so the Bearer API key is never forwarded to an unexpected host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise CapsApiError(code, "api_error", "redirect_blocked",
                           "HTTP redirect blocked (HTTP %s); verify base_url." % code)


class CapsClient:
    def __init__(self, base_url: str, api_key: str = "", *, timeout: int = 60, max_retries: int = 3,
                 allow_insecure_http: bool = False,
                 id_token_provider: Callable[[str], str] | None = None,
                 serverless_auth_token: str | None = None):
        parsed = urllib.parse.urlsplit(str(base_url or "").strip())
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError("base_url must be a valid https:// URL")
        if parsed.scheme != "https" and not allow_insecure_http:
            raise ValueError("base_url must use https:// (pass allow_insecure_http=True only for local loopback tests)")
        if id_token_provider is not None and not callable(id_token_provider):
            raise ValueError("id_token_provider must be callable (audience: str) -> str")
        self.base_url = str(base_url).strip().rstrip("/")
        self._audience = "%s://%s" % (parsed.scheme, parsed.netloc)
        self.api_key = str(api_key or "")
        self.id_token_provider = id_token_provider
        self.serverless_auth_token = serverless_auth_token
        self.timeout = timeout
        self.max_retries = max(0, int(max_retries))
        self.last_response_headers: dict[str, str] = {}
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    # -- transport ------------------------------------------------------------
    def _build_query(self, params: dict | None) -> str:
        if not params:
            return ""
        clean = {
            k: ("true" if v is True else "false" if v is False else v)
            for k, v in params.items()
            if v is not None
        }
        return ("?" + urllib.parse.urlencode(clean)) if clean else ""

    def _build_headers(self, headers: dict | None = None, *, default_accept: str = "application/json") -> dict[str, str]:
        hdrs: dict[str, str] = {"Accept": default_accept}
        if self.api_key:
            hdrs["Authorization"] = "Bearer " + self.api_key
        extra = dict(headers or {})
        hdrs.update(extra)
        lower_keys = {k.lower() for k in hdrs}
        if "x-serverless-authorization" not in lower_keys:
            id_tok = None
            if self.id_token_provider is not None:
                id_tok = self.id_token_provider(self._audience)
            elif self.serverless_auth_token:
                id_tok = self.serverless_auth_token
            if id_tok:
                tok = str(id_tok).strip()
                if tok.lower().startswith("bearer "):
                    tok = tok[7:].strip()
                if tok:
                    hdrs["X-Serverless-Authorization"] = "Bearer " + tok
        return hdrs

    @staticmethod
    def _is_retryable(method: str, status: int, headers: dict[str, str]) -> bool:
        if status == 429:
            return True
        if status in _TRANSIENT_STATUSES:
            if str(method or "").upper() in _SAFE_METHODS:
                return True
            return any(k.lower() == "idempotency-key" and str(v or "").strip() for k, v in headers.items())
        return False

    @staticmethod
    def _raise_http_error(err: urllib.error.HTTPError) -> None:
        raw = err.read().decode("utf-8", "replace")
        req_id = err.headers.get("X-Request-Id") if err.headers else None
        try:
            e = json.loads(raw).get("error") or {}
        except ValueError:
            e = {}
        raise CapsApiError(
            err.code,
            e.get("type", "api_error"),
            e.get("code", "http_%d" % err.code),
            e.get("message", raw[:300]),
            details=e.get("details"),
            request_id=req_id,
        )

    def request(self, method: str, path: str, *, params: dict | None = None, body: dict | None = None,
                headers: dict | None = None):
        query = self._build_query(params)
        data = None
        base_extra = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            if not any(k.lower() == "content-type" for k in base_extra):
                base_extra["Content-Type"] = "application/json"
        for attempt in range(self.max_retries + 1):
            hdrs = self._build_headers(base_extra, default_accept="application/json")
            req = urllib.request.Request(self.base_url + path + query, data=data, headers=hdrs, method=method)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    self.last_response_headers = dict(resp.headers.items())
                    raw = resp.read().decode("utf-8")
                    ct = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                    if ct in _NDJSON_TYPES:
                        return [json.loads(line) for line in raw.splitlines() if line.strip()]
                    if not raw:
                        return {}
                    if ct in ("", "application/json") or ct.endswith("+json"):
                        return json.loads(raw)
                    return raw
            except urllib.error.HTTPError as err:
                if self._is_retryable(method, err.code, hdrs) and attempt < self.max_retries:
                    try:
                        err.read()
                    except Exception:  # pylint: disable=broad-except
                        pass
                    time.sleep(self._retry_delay(err.headers.get("Retry-After") if err.headers else None, attempt))
                    continue
                self._raise_http_error(err)
        raise CapsApiError(429, "rate_limit_error", "rate_limited", "retries exhausted")

    def iter_ndjson(self, path: str, *, params: dict | None = None,
                    headers: dict | None = None) -> Iterator[dict]:
        """Streams an `application/x-ndjson` endpoint (e.g. `/v1/usage/exports/{id}/download`) line by line."""
        query = self._build_query(params)
        resp = None
        for attempt in range(self.max_retries + 1):
            hdrs = self._build_headers(headers, default_accept="application/x-ndjson")
            req = urllib.request.Request(self.base_url + path + query, headers=hdrs, method="GET")
            try:
                resp = self._opener.open(req, timeout=self.timeout)
                break
            except urllib.error.HTTPError as err:
                if self._is_retryable("GET", err.code, hdrs) and attempt < self.max_retries:
                    try:
                        err.read()
                    except Exception:  # pylint: disable=broad-except
                        pass
                    time.sleep(self._retry_delay(err.headers.get("Retry-After") if err.headers else None, attempt))
                    continue
                self._raise_http_error(err)
        if resp is None:
            raise CapsApiError(429, "rate_limit_error", "rate_limited", "retries exhausted")
        try:
            self.last_response_headers = dict(resp.headers.items())
            for raw_line in resp:
                line = raw_line.decode("utf-8").strip()
                if line:
                    yield json.loads(line)
        finally:
            resp.close()

    def paginate(self, path: str, *, headers: dict | None = None, max_pages: int = 100, **params):
        if isinstance(max_pages, bool) or not isinstance(max_pages, int) or max_pages < 1:
            raise ValueError("max_pages must be an integer >= 1")
        cursor = None
        seen_cursors: set[str] = set()
        pages = 0
        while True:
            pages += 1
            page = self.request("GET", path, params=dict(params, cursor=cursor), headers=headers)
            yield from page.get("data") or []
            if not page.get("has_more"):
                return
            next_cursor = page.get("next_cursor")
            if not next_cursor or next_cursor == cursor or next_cursor in seen_cursors:
                raise CapsApiError(0, "api_error", "pagination_stalled",
                                   "Pagination cursor did not advance on %s." % path)
            if pages >= max_pages:
                raise CapsApiError(0, "client_error", "pagination_limit_exceeded",
                                   "Pagination exceeded max_pages=%d on %s." % (max_pages, path))
            seen_cursors.add(next_cursor)
            cursor = next_cursor

    @staticmethod
    def _retry_delay(retry_after, attempt: int) -> float:
        """Seconds to wait before a retry. `Retry-After` may be absent, fractional or an HTTP date (RFC 9110)."""
        delay = None
        if retry_after is not None:
            try:
                delay = float(retry_after)
            except (TypeError, ValueError):
                try:
                    when = email.utils.parsedate_to_datetime(str(retry_after).strip())
                    if when.tzinfo is None:
                        when = when.replace(tzinfo=dt.timezone.utc)
                    delay = (when - dt.datetime.now(dt.timezone.utc)).total_seconds()
                except (TypeError, ValueError, OverflowError):
                    delay = None
        if delay is None or delay != delay or delay < 0:  # absent / unparseable / NaN / past / negative
            delay = float(2 ** attempt)
        return min(30.0, delay)

    @staticmethod
    def _seg(value) -> str:
        """One URL path segment: '/', '?', '#', '..' in a caller-supplied id can never change the route."""
        return urllib.parse.quote(str(value), safe="")

    @staticmethod
    def _email(email: str) -> str:
        return urllib.parse.quote(email, safe="")

    # -- usage, billing & exports -----------------------------------------------
    def list_user_usage(self, **params):
        return list(self.paginate("/v1/usage/users", **params))

    def user_usage(self, email: str, **params):
        return self.request("GET", "/v1/usage/users/" + self._email(email), params=params)

    def usage_by_model(self, **params):
        return list(self.paginate("/v1/usage/models", **params))

    def billing_users(self, **params):
        """GET /v1/billing/users - monthly user/project chargeback report (full envelope with by_project & totals)."""
        return self.request("GET", "/v1/billing/users", params=params)

    def usage_facts(self, **params):
        """GET /v1/usage/facts - paginated ledger-style hourly/daily usage facts."""
        return list(self.paginate("/v1/usage/facts", **params))

    def list_exports(self, **params):
        """GET /v1/usage/exports - list daily JSONL export files."""
        return list(self.paginate("/v1/usage/exports", **params))

    def download_export(self, export_id: str, *, fresh: bool = False, project: str | None = None,
                        stream: bool = False, headers: dict | None = None):
        """GET /v1/usage/exports/{export_id}/download - NDJSON hourly facts (pass stream=True for lazy iterator)."""
        path = "/v1/usage/exports/%s/download" % self._seg(export_id)
        params = {"fresh": fresh, "project": project}
        it = self.iter_ndjson(path, params=params, headers=headers)
        return it if stream else list(it)

    def user_projects(self, email: str, **params):
        """GET /v1/users/{email}/projects - every managed project the user used / is bound to (`include="iam"`)."""
        return self.request("GET", "/v1/users/%s/projects" % self._email(email), params=params)

    def quota_status(self, email: str, *, project: str | None = None, fresh: bool = False):
        """GET /v1/users/{email}/quota-status - self-service personal cap, WTU pool, reset clock & forecast."""
        return self.request("GET", "/v1/users/%s/quota-status" % self._email(email),
                            params={"project": project, "fresh": fresh})

    def pricing(self, model: str | None = None):
        """GET /v1/pricing - official Cloud Billing Catalog SKU prices (and overrides) used for cost estimates."""
        return self.request("GET", "/v1/pricing", params={"model": model} if model else None)

    # -- spend caps, policy, cap requests & rollback ----------------------------
    def get_policy(self):
        return self.request("GET", "/v1/caps/policy")

    def update_policy(self, *, if_policy_revision: str | None = None,
                      confirm_service_account_impact: bool | None = None, **updates):
        """PUT /v1/caps/policy - update global spend cap policy with optional optimistic lock & SA confirmation."""
        body = dict(updates)
        if if_policy_revision is not None:
            body["if_policy_revision"] = if_policy_revision
        if confirm_service_account_impact is not None:
            body["confirm_service_account_impact"] = confirm_service_account_impact
        return self.request("PUT", "/v1/caps/policy", body=body)

    def preview_policy(self, *, if_policy_revision: str | None = None, change: dict | None = None, **updates):
        """POST /v1/caps/policy/preview - dry-run impact simulation for policy or single-target changes."""
        body = dict(updates)
        if if_policy_revision is not None:
            body["if_policy_revision"] = if_policy_revision
        if change is not None:
            body["change"] = change
        return self.request("POST", "/v1/caps/policy/preview", body=body)

    def rollback_check(self):
        """GET /v1/caps/rollback-check - read-only downgrade safety verification."""
        return self.request("GET", "/v1/caps/rollback-check")

    def set_user_cap(self, email: str, **cap):
        return self.request("PUT", "/v1/caps/users/" + self._email(email), body=cap)

    def block_user(self, email: str, services=None, reason: str = "", until: str | None = None, projects=None,
                   confirm_service_account_impact: bool = False):
        """Blocks `services` for a user; `projects=[...]` limits the block to those managed projects (default: all)."""
        body = {"services": services, "reason": reason, "until": until}
        if projects is not None:
            body["projects"] = list(projects)
        if confirm_service_account_impact:
            body["confirm_service_account_impact"] = True
        return self.request("POST", "/v1/users/%s/block" % self._email(email), body=body)

    def unblock_user(self, email: str, services=None, reason: str = "", projects=None):
        """Unblocks a user everywhere, or only in `projects=[...]` (other project blocks stay in place)."""
        body = {"reason": reason}
        if services is not None:
            body["services"] = services
        if projects is not None:
            body["projects"] = list(projects)
        return self.request("POST", "/v1/users/%s/unblock" % self._email(email), body=body)

    def list_cap_requests(self, **params):
        """GET /v1/cap-requests - paginated cap increase requests."""
        return list(self.paginate("/v1/cap-requests", **params))

    def get_cap_request(self, request_id: str):
        return self.request("GET", "/v1/cap-requests/" + self._seg(request_id))

    def create_cap_request(self, email: str, *, requested: dict, reason: str, duration: str = "period_end",
                           idempotency_key: str | None = None):
        """POST /v1/cap-requests - file a cap increase request with an Idempotency-Key."""
        body = {"email": email, "requested": dict(requested), "reason": reason, "duration": duration}
        return self.request("POST", "/v1/cap-requests", body=body,
                            headers={"Idempotency-Key": idempotency_key or str(uuid.uuid4())})

    def approve_cap_request(self, request_id: str, *, approved: dict | None = None, duration: str | None = None,
                            note: str | None = None, confirm_service_account_impact: bool | None = None,
                            idempotency_key: str | None = None):
        """POST /v1/cap-requests/{request_id}/approve - approve and apply a cap increase request."""
        body: dict = {}
        if approved is not None:
            body["approved"] = dict(approved)
        if duration is not None:
            body["duration"] = duration
        if note is not None:
            body["note"] = note
        if confirm_service_account_impact is not None:
            body["confirm_service_account_impact"] = confirm_service_account_impact
        return self.request("POST", "/v1/cap-requests/%s/approve" % self._seg(request_id), body=body,
                            headers={"Idempotency-Key": idempotency_key or str(uuid.uuid4())})

    def reject_cap_request(self, request_id: str, *, note: str | None = None, idempotency_key: str | None = None):
        """POST /v1/cap-requests/{request_id}/reject - reject an open cap increase request."""
        body = {"note": note} if note is not None else {}
        return self.request("POST", "/v1/cap-requests/%s/reject" % self._seg(request_id), body=body,
                            headers={"Idempotency-Key": idempotency_key or str(uuid.uuid4())})

    def cancel_cap_request(self, request_id: str, *, note: str | None = None, idempotency_key: str | None = None):
        """POST /v1/cap-requests/{request_id}/cancel - cancel an open cap increase request."""
        body = {"note": note} if note is not None else {}
        return self.request("POST", "/v1/cap-requests/%s/cancel" % self._seg(request_id), body=body,
                            headers={"Idempotency-Key": idempotency_key or str(uuid.uuid4())})

    # -- groups, project caps, protected service accounts & WTU -----------------
    def list_groups(self, **params):
        """GET /v1/groups - paginated list of groups."""
        return list(self.paginate("/v1/groups", **params))

    def put_group_cap(self, group_id: str, *, confirm_service_account_impact: bool | None = None, **rule):
        """PUT /v1/caps/groups/{group_id} - set per-member/shared group cap or allow/block override."""
        body = dict(rule)
        if confirm_service_account_impact is not None:
            body["confirm_service_account_impact"] = confirm_service_account_impact
        return self.request("PUT", "/v1/caps/groups/" + self._seg(group_id), body=body)

    def delete_group(self, group_id: str, *, confirm_service_account_impact: bool = False):
        """DELETE /v1/groups/{group_id} - delete group and its policies."""
        params = {"confirm_service_account_impact": True} if confirm_service_account_impact else None
        return self.request("DELETE", "/v1/groups/" + self._seg(group_id), params=params)

    def list_wtu_pools(self, **params):
        """GET /v1/wtu/pools - Gemini Enterprise / Antigravity WTU pool status across managed projects."""
        return self.request("GET", "/v1/wtu/pools", params=params)

    def put_project_cap(self, project_id: str, *, confirm_service_account_impact: bool | None = None, **cap):
        """PUT /v1/caps/projects/{project_id} - configure monthly project AI cap."""
        body = dict(cap)
        if confirm_service_account_impact is not None:
            body["confirm_service_account_impact"] = confirm_service_account_impact
        return self.request("PUT", "/v1/caps/projects/" + self._seg(project_id), body=body)

    def list_protected_service_accounts(self):
        """GET /v1/caps/protected-service-accounts - list built-in and registered protected service accounts."""
        return self.request("GET", "/v1/caps/protected-service-accounts")

    # -- Vertex AI inference request logging (token source) ----------------------
    def vertex_logging_status(self, project_id: str):
        return self.request("GET", "/v1/projects/%s/vertex-logging" % self._seg(project_id))

    def enable_vertex_logging(self, project_id: str, dry_run: bool = False):
        return self.request("POST", "/v1/projects/%s/vertex-logging/enable" % self._seg(project_id), body={"dryRun": dry_run})

    def enable_vertex_logging_bulk(self, projects=("*",), dry_run: bool = True):
        return self.request("POST", "/v1/vertex-logging/enable", body={"projects": list(projects), "dryRun": dry_run})

    # -- models -------------------------------------------------------------------
    def list_models(self, **params):
        return list(self.paginate("/v1/models", **params))

    def get_model(self, model_id: str):
        return self.request("GET", "/v1/models/" + self._seg(model_id))

    def get_model_access(self, scope_type: str, scope_id: str):
        return self.request("GET", "/v1/model-access/%s/%s" % (self._seg(scope_type), self._seg(scope_id)))

    def set_model_access(self, scope_type: str, scope_id: str, *, mode: str, models=None, actions=None,
                         dry_run: bool = False, force: bool = False, etag: str | None = None, reason: str = ""):
        body = {"mode": mode, "models": models or [], "dryRun": dry_run, "force": force, "reason": reason}
        if actions:
            body["actions"] = actions
        return self.request("PUT", "/v1/model-access/%s/%s" % (self._seg(scope_type), self._seg(scope_id)), body=body,
                            headers={"If-Match": etag} if etag else None)

    def allow_model(self, scope_type: str, scope_id: str, model_id: str, dry_run: bool = False):
        return self.request("POST", "/v1/model-access/%s/%s/models/%s/allow" % (self._seg(scope_type), self._seg(scope_id), self._seg(model_id)),
                            body={"dryRun": dry_run})

    def restrict_model(self, scope_type: str, scope_id: str, model_id: str, dry_run: bool = False):
        return self.request("POST", "/v1/model-access/%s/%s/models/%s/restrict" % (self._seg(scope_type), self._seg(scope_id), self._seg(model_id)),
                            body={"dryRun": dry_run})

    def bulk_model_access(self, *, mode: str, models, scopes=("projects/*",), dry_run: bool = True):
        return self.request("POST", "/v1/model-access/bulk-apply",
                            body={"scopes": list(scopes), "mode": mode, "models": list(models), "dryRun": dry_run})

    def set_default_model_rule(self, **rule):
        return self.request("PUT", "/v1/model-rules/default", body=rule)

    def set_user_model_rule(self, email: str, **rule):
        return self.request("PUT", "/v1/users/%s/model-rules" % self._email(email), body=rule)

    def model_violations(self, **params):
        return list(self.paginate("/v1/model-violations", **params))

    # -- rate limits & quotas ---------------------------------------------------
    def rate_limits(self, **params):
        return list(self.paginate("/v1/rate-limits", **params))

    def request_quota(self, *, idempotency_key: str | None = None, **body):
        return self.request("POST", "/v1/quota-requests", body=body,
                            headers={"Idempotency-Key": idempotency_key or str(uuid.uuid4())})

    def quota_request(self, request_id: str):
        return self.request("GET", "/v1/quota-requests/" + self._seg(request_id))

    def wait_operation(self, operation_id: str, *, poll_seconds: int = 30, timeout_seconds: int = 1800):
        deadline = time.time() + timeout_seconds
        while True:
            op = self.request("GET", "/v1/operations/" + self._seg(operation_id))
            if op.get("status") != "propagating" or time.time() > deadline:
                return op
            time.sleep(poll_seconds)

    # -- health & readiness ---------------------------------------------------------
    def health(self):
        """GET /v1/health - service liveness and version metadata."""
        return self.request("GET", "/v1/health")

    def readiness(self, refresh: bool = False):
        return self.request("GET", "/v1/admin/readiness", params={"refresh": refresh})
