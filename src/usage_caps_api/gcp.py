"""Google Cloud access: ADC credentials, REST helper, BigQuery execution, and worker pool."""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import logging
import os
import re
import threading
import time
import urllib.parse

LOG = logging.getLogger("usage_caps_api.gcp")

SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]
INTERACTIVE_QUERY_TIMEOUT_SECONDS = 60
JOB_QUERY_TIMEOUT_SECONDS = 60
QUERY_TIMEOUT_SECONDS = INTERACTIVE_QUERY_TIMEOUT_SECONDS
MIN_MAX_BYTES_BILLED = 10_000_000
DEFAULT_MAX_BYTES_BILLED = 20_000_000_000
DEFAULT_MAX_BYTES_BILLED_CAP = None
# Minimum duration of a single `next(it)` call on non-SDK iterators to count as external waiting rather than
# in-memory Python row generation. Real google-cloud-bigquery `RowIterator` objects iterate `.pages` directly.
_PAGE_WAIT_MIN_SECONDS = 0.001
_REQ_TIMEOUT = threading.local()
_PARAM_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_QUOTED_RE = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_LOG_LINE_CTRL_RE = re.compile(r"[\r\n\t\u2028\u2029]+")
_LOG_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]")


# Hosts a request carrying the service account's access token may go to. Every Google Cloud API this service calls is
# `<name>.googleapis.com` (regional and Private Service Connect names included). Webhooks, the FX source and the pricing
# page never go through `Gcp.request` and have their own checks.
API_HOST_SUFFIXES = (".googleapis.com",)
EXTRA_API_HOSTS_ENV = "GCP_API_EXTRA_HOSTS"
_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
_REASON_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}")


def extra_api_hosts(environ=None) -> frozenset:
    """Explicit opt-in (env GCP_API_EXTRA_HOSTS, comma-separated exact host names) for emulators or a private endpoint
    whose name is not under googleapis.com. Empty by default."""
    env = os.environ if environ is None else environ
    return frozenset(h.strip().lower() for h in str(env.get(EXTRA_API_HOSTS_ENV) or "").split(",") if h.strip())


def is_job_runtime(environ=None) -> bool:
    """True when running inside the scheduled Cloud Run Enforcer Job rather than the interactive API."""
    env = os.environ if environ is None else environ
    return bool(
        str(env.get("CLOUD_RUN_JOB") or "").strip()
        or str(env.get("CAPS_ENFORCER_JOB_MODE") or "").strip().lower() in ("1", "true", "yes")
    )


class _WaitBudget:
    """Thread-safe shared waiting-time budget for one HTTP request.

    Counts ONLY wall-clock time while at least one thread of the request is blocked waiting on an external call
    (BigQuery submit/result/page fetch, Cloud Logging HTTP) or the merge gate. Overlapping parallel waits
    (e.g. concurrent inference + audit BigQuery jobs) are unioned — never double-counted — and in-process Python
    CPU work between pages consumes zero budget."""

    def __init__(self, limit_seconds: float):
        self.limit = max(0.0, float(limit_seconds))
        self._lock = threading.Lock()
        self._used = 0.0
        self._active = 0
        self._since = 0.0
        self._billed_until = -1e18

    def enter_wait(self) -> None:
        now = time.monotonic()
        with self._lock:
            if self._active == 0:
                self._since = max(now, self._billed_until)
            self._active += 1

    def exit_wait(self) -> None:
        now = time.monotonic()
        with self._lock:
            if self._active <= 0:
                return
            self._active -= 1
            if self._active == 0:
                if now > self._since:
                    self._used += (now - self._since)
                if now > self._billed_until:
                    self._billed_until = now

    def charge_interval(self, t0: float, t1: float) -> None:
        """Charges a completed blocking wait [t0, t1] without double-counting overlap with active waits."""
        if t1 <= t0:
            return
        with self._lock:
            if self._active > 0:
                end = min(t1, self._since)
                start = max(t0, self._billed_until)
                if end > start:
                    self._used += (end - start)
                    if end > self._billed_until:
                        self._billed_until = end
            else:
                start = max(t0, self._billed_until)
                if t1 > start:
                    self._used += (t1 - start)
                    self._billed_until = t1

    def used(self) -> float:
        now = time.monotonic()
        with self._lock:
            extra = max(0.0, now - self._since) if self._active > 0 else 0.0
            return self._used + extra

    def remaining(self) -> float:
        return self.limit - self.used()

    def wait_span(self) -> "_WaitSpan":
        return _WaitSpan(self)


class _WaitSpan:
    """Context manager charging elapsed blocking wait time to a `_WaitBudget` (no-op when budget is None)."""

    __slots__ = ("_budget",)

    def __init__(self, budget: _WaitBudget | None):
        self._budget = budget

    def __enter__(self):
        if self._budget is not None:
            self._budget.enter_wait()
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._budget is not None:
            self._budget.exit_wait()
        return False


def get_request_timeout() -> int | None:
    """Returns the per-request caller timeout override (from X-Caps-Timeout-Seconds) bound to the current thread."""
    val = getattr(_REQ_TIMEOUT, "seconds", None)
    return int(val) if isinstance(val, int) and val > 0 else None


def get_request_wait_budget() -> _WaitBudget | None:
    """Returns the shared per-request waiting-time budget bound to the current thread, or None."""
    val = getattr(_REQ_TIMEOUT, "budget", None)
    return val if isinstance(val, _WaitBudget) else None


def remaining_request_timeout() -> float | None:
    """Returns remaining waiting-time budget in seconds (may be <= 0), or None if unset.

    Only external waiting (BigQuery submit/result/pages, Cloud Logging HTTP, merge gate) consumes this budget;
    in-process Python CPU processing between pages does not."""
    budget = get_request_wait_budget()
    if budget is None:
        return None
    return budget.remaining()


def get_request_deadline() -> float | None:
    """Returns the effective monotonic deadline for the remaining waiting budget, or None if unset."""
    rem = remaining_request_timeout()
    if rem is None:
        return None
    return time.monotonic() + rem


def request_wait_span(*, is_job: bool = False) -> _WaitSpan:
    """Context manager charging external wait time to the current request's waiting budget (no-op for Job/unset)."""
    if is_job:
        return _WaitSpan(None)
    return _WaitSpan(get_request_wait_budget())


class request_timeout_override:
    """Context manager binding an optional per-request timeout & shared waiting budget to the current thread."""

    def __init__(self, seconds: int | None, *, deadline: float | None = None,
                 budget: _WaitBudget | None = None):
        self._seconds = int(seconds) if (seconds is not None and int(seconds) > 0) else None
        if budget is not None:
            self._budget: _WaitBudget | None = budget
        elif deadline is not None:
            self._budget = _WaitBudget(max(0.0, float(deadline) - time.monotonic()))
        elif self._seconds is not None:
            self._budget = _WaitBudget(float(self._seconds))
        else:
            self._budget = None
        self._prev_seconds = None
        self._prev_budget = None

    def __enter__(self):
        self._prev_seconds = getattr(_REQ_TIMEOUT, "seconds", None)
        self._prev_budget = getattr(_REQ_TIMEOUT, "budget", None)
        _REQ_TIMEOUT.seconds = self._seconds
        _REQ_TIMEOUT.budget = self._budget
        return self

    def __exit__(self, exc_type, exc, tb):
        _REQ_TIMEOUT.seconds = self._prev_seconds
        _REQ_TIMEOUT.budget = self._prev_budget
        return False


def parse_caller_timeout_header(raw) -> int | None:
    """Parses `X-Caps-Timeout-Seconds`, clamping to [5, 120] and reserving 2s headroom when >= 10s so BigQuery/Logging
    finish cleanly before the caller's socket timeout expires."""
    if raw is None or str(raw).strip() == "":
        return None
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if val <= 0 or val != val:  # NaN or non-positive
        return None
    clamped = max(5, min(120, int(round(val))))
    return max(5, clamped - 2) if clamped >= 10 else clamped


def default_query_timeout(environ=None) -> int:
    """BigQuery query timeout: uses caller's X-Caps-Timeout-Seconds when present, else env override, else 60s (v1.11.1)."""
    env = os.environ if environ is None else environ
    req_t = get_request_timeout()
    if is_job_runtime(env):
        raw = env.get("BIGQUERY_JOB_TIMEOUT_SECONDS") or env.get("BIGQUERY_QUERY_TIMEOUT_SECONDS")
        default, hi = JOB_QUERY_TIMEOUT_SECONDS, 300
    else:
        raw = env.get("BIGQUERY_INTERACTIVE_TIMEOUT_SECONDS") or env.get("BIGQUERY_QUERY_TIMEOUT_SECONDS")
        default, hi = INTERACTIVE_QUERY_TIMEOUT_SECONDS, 120
    env_val: int | None = None
    if raw is not None and str(raw).strip() != "":
        try:
            env_val = max(5, min(hi, int(str(raw).strip())))
        except (TypeError, ValueError):
            pass
    if req_t is not None and not is_job_runtime(env):
        eff = max(5, min(hi, req_t))
        return min(eff, env_val) if env_val is not None else eff
    return env_val if env_val is not None else default


def effective_max_bytes_billed(max_bytes, environ=None) -> int:
    """Enforces a positive BigQuery maximum_bytes_billed safety guardrail (never 0 or unbounded) while preserving
    configured limits (including >100 GB) so upgrading customers are never silently lowered."""
    env = os.environ if environ is None else environ
    env_default = DEFAULT_MAX_BYTES_BILLED
    raw_env = env.get("BIGQUERY_MAX_BYTES_BILLED")
    if raw_env is not None and str(raw_env).strip() != "":
        try:
            parsed = int(str(raw_env).strip())
            if parsed > 0:
                env_default = max(MIN_MAX_BYTES_BILLED, parsed)
        except (TypeError, ValueError):
            pass
    hard_cap = DEFAULT_MAX_BYTES_BILLED_CAP
    raw_cap = env.get("BIGQUERY_MAX_BYTES_BILLED_HARD_CAP")
    if raw_cap is not None and str(raw_cap).strip() != "":
        try:
            parsed_cap = int(str(raw_cap).strip())
            if parsed_cap > 0:
                hard_cap = max(MIN_MAX_BYTES_BILLED, parsed_cap)
        except (TypeError, ValueError):
            pass
    try:
        val = int(max_bytes) if max_bytes is not None else 0
    except (TypeError, ValueError):
        val = 0
    if val <= 0:
        val = env_default
    else:
        val = max(MIN_MAX_BYTES_BILLED, val)
    if hard_cap is not None:
        return min(val, hard_cap)
    return val


def api_url_allowed(url: str, environ=None) -> bool:
    """True when `url` is an https URL (no userinfo, port 443) of a Google API host, or of a host named in
    GCP_API_EXTRA_HOSTS (any port; plain http only when that host is a loopback name)."""
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return False
    if not host or parts.username is not None or parts.password is not None or "\\" in parts.netloc:
        return False
    if any(ord(c) < 0x21 or ord(c) == 0x7f for c in str(url)):
        return False
    if host in extra_api_hosts(environ):
        return parts.scheme == "https" or (parts.scheme == "http" and host in _LOOPBACK_HOSTS)
    return parts.scheme == "https" and port in (None, 443) and host.endswith(API_HOST_SUFFIXES)


def check_api_url(url: str, environ=None) -> None:
    """Central guard of every authenticated request: refuse before any credential is attached."""
    if not api_url_allowed(url, environ):
        try:
            host = urllib.parse.urlsplit(str(url or "")).hostname or ""
        except ValueError:
            host = ""
        LOG.error("refused authenticated request to a host outside the API allowlist host=%s", log_safe(host, 120))
        raise GcpError("invalid", message="request host is not an allowed Google API host")


def upstream_reason_suffix(err) -> str:
    """` (REASON)` when the upstream error carries a single status / reason code, else an empty string. Codes are
    enumerations (INVALID_ARGUMENT, FAILED_PRECONDITION, ...), safe to return to an API client; messages are not."""
    reason = str(getattr(err, "reason", "") or "")
    return " (%s)" % reason if _REASON_RE.fullmatch(reason) else ""


def log_safe(message, limit: int = 200) -> str:
    """Scrubs quoted literals, email addresses, ANSI escapes, and control/newline chars before logging."""
    raw = _ANSI_CSI_RE.sub("", str(message or "").replace("\x00", ""))
    text = _QUOTED_RE.sub("\x00", raw)
    text = re.sub(r"['\"][^'\"]*$", "\x00", text)
    text = _EMAIL_RE.sub("<email>", text.replace("\x00", "'?'"))
    text = _ANSI_CSI_RE.sub("", text)
    text = _LOG_LINE_CTRL_RE.sub(" ", text)
    text = _LOG_CTRL_RE.sub("", text)
    return text[:limit]


def sql_parameter_names(sql: str) -> set[str]:
    """Extracts @param names outside SQL string literals, comments, and backtick identifiers."""
    names: set[str] = set()
    i, n = 0, len(sql or "")
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if ch == "#" or (ch == "-" and nxt == "-"):
            end = sql.find("\n", i)
            i = n if end == -1 else end + 1
            continue
        if ch == "/" and nxt == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch * 3 if ch != "`" and sql.startswith(ch * 3, i) else ch
            j = i + len(quote)
            while j < n and not sql.startswith(quote, j):
                j += 2 if (sql[j] == "\\" and ch != "`") else 1
            i = j + len(quote)
            continue
        if ch == "@":
            if nxt == "@":
                i += 2
                while i < n and (sql[i].isalnum() or sql[i] == "_"):
                    i += 1
                continue
            m = _PARAM_NAME_RE.match(sql, i + 1)
            if m:
                names.add(m.group(0))
                i = m.end()
                continue
        i += 1
    return names


class GcpError(Exception):
    """Classified upstream Google Cloud failure."""

    def __init__(self, kind: str, status: int | None = None, message: str = "", reason: str = ""):
        super().__init__(message or kind)
        self.kind = kind
        self.status = status
        self.message = message or ""
        self.reason = reason or ""


def _kind_for_status(status: int | None, reason: str = "") -> str:
    if status == 404:
        return "not_found"
    if status in (401, 403):
        return "denied"
    if status == 409 or reason == "ABORTED":
        return "conflict"
    if status == 412:
        return "precondition"
    if status == 429:
        return "unavailable"
    if status == 400:
        return "invalid"
    if status and status >= 500:
        return "unavailable"
    return "http"


QUOTA_PROJECT_REJECT_REASONS = frozenset({"SERVICE_DISABLED", "USER_PROJECT_DENIED"})


def quota_project_rejected(payload, quota_project: str) -> bool:
    """True when a 403 says the x-goog-user-project (quota) project itself cannot be used for this API.

    Typical on a brand-new hub before the installer enables its APIs: the caller can read the resource, but the hub
    is not yet a valid quota project for cloudresourcemanager, pubsub, ... Retrying without the header bills the
    call to the credential's own project (gcloud's OAuth client, or the ADC quota project) instead.
    """
    if not quota_project or not isinstance(payload, dict) or not isinstance(payload.get("error"), dict):
        return False
    for detail in payload["error"].get("details") or []:
        if not isinstance(detail, dict) or detail.get("reason") not in QUOTA_PROJECT_REJECT_REASONS:
            continue
        meta = detail.get("metadata") or {}
        consumer = str(meta.get("consumer") or "")
        if consumer in (f"projects/{quota_project}", "") or str(meta.get("containerInfo") or "") == quota_project:
            return True
    return False


def _google_error(payload) -> tuple[str, str]:
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        err = payload["error"]
        return str(err.get("message") or "")[:500], str(err.get("status") or "")
    return "", ""


class QueryResult:
    def __init__(self, rows: list[dict], schema: list[tuple[str, str]], bytes_processed: int, total_rows: int | None):
        self.rows = rows
        self.schema = schema
        self.bytes_processed = bytes_processed or 0
        self.total_rows = total_rows


def _classify_api_error(err, module: str) -> GcpError:
    status = getattr(err, "code", None)
    message = str(getattr(err, "message", "") or "")[:500]
    reasons = [str(item["reason"]) for item in (getattr(err, "errors", None) or [])
               if isinstance(item, dict) and item.get("reason")]
    reason = ",".join(reasons)
    LOG.warning("bigquery error module=%s status=%s reason=%s message=%s", module, status, reason, log_safe(message))
    if "bytesBilledLimitExceeded" in reason or "bytes billed" in message.lower():
        hint = " Raise BIGQUERY_MAX_BYTES_BILLED (or bigquery.max_bytes_billed in config)."
        full_msg = message if "BIGQUERY_MAX_BYTES_BILLED" in message else (message + hint)
        return GcpError("cost_limit", status=status, message=full_msg[:600], reason=reason)
    if status == 404 or "notFound" in reason:
        return GcpError("not_found", status=status, message=message, reason=reason)
    if status in (401, 403) or "accessDenied" in reason:
        return GcpError("denied", status=status, message=message, reason=reason)
    if status == 400:
        return GcpError("invalid", status=status, message=message, reason=reason)
    return GcpError(_kind_for_status(status or 0), status=status, message=message, reason=reason)


class Gcp:
    """Shared ADC credentials, thread-local HTTP sessions, BigQuery clients, and worker pools."""

    def __init__(self, max_workers: int = 24, default_quota_project: str = "", *, environ=None, kms_key: str = ""):
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._base = None
        self._base_error_at = None   # monotonic time of the last ADC failure; None = never
        self._default_quota_project = str(default_quota_project or "").strip()
        self._environ = environ
        self._kms_key = str(kms_key or "").strip()
        self._scoped: dict = {}
        self._bq: dict = {}
        self._local = threading.local()
        # (quota_project, host) pairs that rejected x-goog-user-project (API not enabled there yet); skip the header.
        self._quota_rejected: set[tuple[str, str]] = set()
        self._last_cost_limit: dict | None = None
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="caps-q")
        self.subpool = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="caps-sub")

    def record_cost_limit(self, *, module: str = "", source: str = "", max_bytes: int = 0,
                          message: str = "", runtime: str | None = None) -> dict:
        """Records the latest BigQuery bytesBilledLimitExceeded event for readiness & alert surfacing."""
        now_dt = dt.datetime.now(dt.timezone.utc)
        rt = runtime or ("job" if is_job_runtime(self._env()) else "api")
        rec = {
            "at": now_dt.timestamp(),
            "at_iso": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "module": str(module or "")[:64],
            "source": str(source or "")[:200],
            "max_bytes": int(max_bytes or 0),
            "runtime": rt,
            "env_var": "BIGQUERY_MAX_BYTES_BILLED",
            "config_key": "bigquery.max_bytes_billed",
            "message": log_safe(message, 400),
        }
        with self._lock:
            self._last_cost_limit = rec
        return dict(rec)

    def active_cost_limit(self, *, current_max_bytes: int | None = None,
                          ttl_seconds: int = 86400, current_runtime: str | None = None) -> dict | None:
        """Returns the latest cost_limit event if still recent and not superseded by a higher limit on the same runtime."""
        with self._lock:
            rec = dict(self._last_cost_limit) if isinstance(self._last_cost_limit, dict) else None
        if not rec:
            return None
        age = time.time() - float(rec.get("at") or 0.0)
        if age < 0 or age > max(60, int(ttl_seconds)):
            return None
        rt = current_runtime or ("job" if is_job_runtime(self._env()) else "api")
        if (current_max_bytes is not None and int(rec.get("max_bytes") or 0) > 0
                and rec.get("runtime") == rt and int(current_max_bytes) > int(rec["max_bytes"])):
            return None
        return rec

    def _env(self):
        return os.environ if self._environ is None else self._environ

    def credentials(self, quota_project: str):
        with self._lock:
            if self._base is None:
                if self._base_error_at is not None and time.monotonic() - self._base_error_at < 30:
                    raise GcpError("credentials", message="Application Default Credentials unavailable")
                try:
                    import google.auth  # type: ignore
                    creds, _ = google.auth.default(scopes=SCOPES)
                except Exception as err:  # pylint: disable=broad-except
                    self._base_error_at = time.monotonic()
                    LOG.error("ADC unavailable: %s", type(err).__name__)
                    raise GcpError("credentials", message=type(err).__name__)
                self._base = creds
            creds = self._scoped.get(quota_project)
            if creds is None:
                creds = self._base
                if quota_project and hasattr(creds, "with_quota_project"):
                    try:
                        creds = creds.with_quota_project(quota_project)
                    except Exception:  # pylint: disable=broad-except
                        creds = self._base
                self._scoped[quota_project] = creds
            return creds

    def auth_headers(self, quota_project: str) -> dict[str, str]:
        creds = self.credentials(quota_project)
        with self._refresh_lock:
            if not creds.valid:
                try:
                    import google.auth.transport.requests as ga_requests  # type: ignore
                    creds.refresh(ga_requests.Request())
                except Exception as err:  # pylint: disable=broad-except
                    LOG.error("credential refresh failed: %s", type(err).__name__)
                    raise GcpError("credentials", message=type(err).__name__)
            headers: dict[str, str] = {}
            creds.apply(headers)
        for existing_key in [k for k in headers if k.lower() == "x-goog-user-project"]:
            headers.pop(existing_key, None)
        if quota_project:
            headers["X-Goog-User-Project"] = quota_project
        return headers

    def _session(self):
        sess = getattr(self._local, "session", None)
        if sess is None:
            import requests  # type: ignore
            sess = requests.Session()
            self._local.session = sess
        return sess

    def request(self, method: str, url: str, *, quota_project: str = "", params=None, json_body=None, data=None,
                headers=None, timeout: int = 30, expect_json: bool = True, allow_not_found: bool = False,
                retry_on_429: bool | None = None):
        check_api_url(url, self._env())
        import requests  # type: ignore
        quota_project = str(quota_project or self._default_quota_project or "").strip()
        parsed_req = urllib.parse.urlsplit(url)
        host = parsed_req.hostname or ""
        is_deny_policy_url = host.lower() == "iam.googleapis.com" and "/denypolicies" in (parsed_req.path or "")
        allow_429_retry = (not is_deny_policy_url) if retry_on_429 is None else bool(retry_on_429)
        if quota_project and (quota_project, host) in self._quota_rejected:
            quota_project = ""
        hdrs = self.auth_headers(quota_project)
        if headers:
            hdrs.update(headers)
        resp = None
        retried_without_quota = False
        rate_retries = 0
        auth_refreshed = False
        for _attempt in range(5):
            try:
                resp = self._session().request(method, url, params=params, json=json_body, data=data,
                                               headers=hdrs, timeout=timeout, allow_redirects=False)
            except requests.exceptions.Timeout:
                raise GcpError("timeout", message="request timed out")
            except requests.exceptions.RequestException as err:
                raise GcpError("network", message=type(err).__name__)
            if resp.status_code == 401 and not auth_refreshed:
                auth_refreshed = True
                creds = self.credentials(quota_project)
                with self._refresh_lock:
                    try:
                        import google.auth.transport.requests as ga_requests  # type: ignore
                        creds.refresh(ga_requests.Request())
                    except Exception:  # pylint: disable=broad-except
                        break
                hdrs.update(self.auth_headers(quota_project))
                continue
            retryable_status = (resp.status_code == 503) or (resp.status_code == 429 and allow_429_retry)
            if retryable_status and method.upper() == "GET" and rate_retries < 3:
                rate_retries += 1
                ra = (resp.headers or {}).get("Retry-After")
                delay = float(2 ** (rate_retries - 1))
                if ra is not None:
                    try:
                        delay = max(0.1, min(8.0, float(ra)))
                    except (TypeError, ValueError):
                        pass
                time.sleep(min(8.0, delay))
                continue
            if resp.status_code == 403 and quota_project and not retried_without_quota:
                try:
                    rejected = quota_project_rejected(resp.json(), quota_project)
                except ValueError:
                    rejected = False
                if rejected:
                    # The quota project cannot be used for this API (not enabled there yet): retry billed to the
                    # credential's own project, and keep doing so for this quota project once that works.
                    retried_without_quota = True
                    rejected_project, quota_project = quota_project, ""
                    hdrs = self.auth_headers("")
                    for existing_key in [k for k in hdrs if k.lower() == "x-goog-user-project"]:
                        hdrs.pop(existing_key, None)
                    if headers:
                        hdrs.update(headers)
                    try:
                        resp_retry = self._session().request(method, url, params=params, json=json_body, data=data,
                                                             headers=hdrs, timeout=timeout, allow_redirects=False)
                    except requests.exceptions.Timeout:
                        raise GcpError("timeout", message="request timed out")
                    except requests.exceptions.RequestException as err:
                        raise GcpError("network", message=type(err).__name__)
                    if resp_retry.status_code < 300:
                        self._quota_rejected.add((rejected_project, host))
                        resp = resp_retry
                    elif resp_retry.status_code not in (403, 429):
                        resp = resp_retry
            break
        assert resp is not None
        payload = None
        if expect_json and resp.content:
            try:
                payload = resp.json()
            except ValueError:
                payload = None
        if resp.status_code >= 300:
            message, reason = _google_error(payload)
            parsed = urllib.parse.urlsplit(url)
            if allow_not_found and resp.status_code == 404:
                LOG.debug("upstream not_found (expected) method=%s host=%s path=%s status=%s reason=%s message=%s",
                          method, parsed.hostname, parsed.path[:160], resp.status_code, reason, log_safe(message))
            else:
                LOG.warning("upstream error method=%s host=%s path=%s status=%s reason=%s message=%s",
                            method, parsed.hostname, parsed.path[:160], resp.status_code, reason, log_safe(message))
            raise GcpError(_kind_for_status(resp.status_code, reason), status=resp.status_code,
                           message=message, reason=reason)
        if not expect_json:
            return resp.content, resp.headers
        return payload if payload is not None else {}, resp.headers

    def paginate(self, url: str, *, quota_project: str, items_key: str, params=None, max_pages: int = 10,
                 page_size: int | None = None, method: str = "GET", json_body=None, token_param: str = "pageToken"):
        items = []
        params = dict(params or {})
        body = dict(json_body or {})
        if page_size:
            if method == "GET":
                params["pageSize"] = page_size
            else:
                body["pageSize"] = page_size
        token = None
        for _ in range(max_pages):
            if token:
                if method == "GET":
                    params[token_param] = token
                else:
                    body[token_param] = token
            payload, _ = self.request(method, url, quota_project=quota_project, params=params or None,
                                      json_body=body if method != "GET" else None)
            items.extend(payload.get(items_key) or [])
            token = payload.get("nextPageToken")
            if not token:
                return items, False
        return items, True

    def bq_client(self, quota_project: str):
        creds = self.credentials(quota_project)
        with self._lock:
            client = self._bq.get(quota_project)
            if client is None:
                from google.cloud import bigquery  # type: ignore
                client = bigquery.Client(project=quota_project, credentials=creds)
                self._bq[quota_project] = client
            return client

    @staticmethod
    def build_params(sql: str, params: dict | None):
        from google.cloud import bigquery  # type: ignore
        used = sql_parameter_names(sql)
        out = []
        for name, value in (params or {}).items():
            if name not in used:
                continue
            ptype = None
            if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], str):
                ptype, value = value
            if isinstance(value, (list, set, frozenset)):
                out.append(bigquery.ArrayQueryParameter(name, ptype or "STRING", list(value)))
                continue
            if ptype is None:
                if isinstance(value, bool):
                    ptype = "BOOL"
                elif isinstance(value, int):
                    ptype = "INT64"
                elif isinstance(value, float):
                    ptype = "FLOAT64"
                elif isinstance(value, dt.datetime):
                    ptype = "TIMESTAMP"
                elif isinstance(value, dt.date):
                    ptype = "DATE"
                else:
                    ptype = "STRING"
            out.append(bigquery.ScalarQueryParameter(name, ptype, value))
        missing = used - {p.name for p in out}
        if missing:
            raise ValueError("missing query parameters: %s" % ", ".join(sorted(missing)))
        return out

    @staticmethod
    def _bq_pages_iterable(rows_iter):
        """Returns `rows_iter.pages` for real google-cloud-bigquery RowIterator / _EmptyRowIterator
        (or explicit page iterables), without tripping on unittest.mock auto-attributes."""
        try:
            from google.api_core.page_iterator import Iterator as _PageIter  # type: ignore
            if isinstance(rows_iter, _PageIter):
                return rows_iter.pages
        except ImportError:
            pass
        if type(rows_iter).__module__.startswith("unittest.mock"):
            return None
        return getattr(rows_iter, "pages", None)

    def _query_wait_budget(self, timeout: int | None, env: dict) -> tuple[float, _WaitBudget | None]:
        """Returns (per_query_wait_budget_seconds, shared_request_wait_budget_or_None).

        Deadlines apply ONLY to waiting (BigQuery job submit, result wait, and next-page fetches), never to
        in-process Python CPU work between yielded rows. Enforcer Job runs use their own waiting budget
        (`BIGQUERY_JOB_TIMEOUT_SECONDS`) and ignore any HTTP request header."""
        is_job = is_job_runtime(env)
        query_budget = float(default_query_timeout(env) if timeout is None else max(1, int(timeout)))
        req_budget = None if is_job else get_request_wait_budget()
        if req_budget is not None and req_budget.remaining() <= 0.0:
            raise GcpError("timeout", message="query timed out")
        return query_budget, req_budget

    def query(self, sql: str, params=None, *, quota_project: str, module: str,
              max_bytes: int | None = None, max_rows: int | None = None,
              timeout: int | None = None) -> QueryResult:
        from google.api_core import exceptions as gexc  # type: ignore
        from google.cloud import bigquery  # type: ignore
        try:
            query_parameters = self.build_params(sql, params)
        except ValueError as err:
            raise GcpError("invalid", message=str(err))
        env = self._env()
        query_budget, req_budget = self._query_wait_budget(timeout, env)
        query_wait_used = 0.0

        def _rem() -> float:
            q_rem = query_budget - query_wait_used
            if req_budget is not None:
                return min(q_rem, req_budget.remaining())
            return q_rem

        eff_max_bytes = effective_max_bytes_billed(max_bytes, env)
        client = self.bq_client(quota_project)
        job_config = bigquery.QueryJobConfig(
            query_parameters=query_parameters,
            use_query_cache=True,
            labels={"app": "gcp-ai-usage-caps-api", "module": re.sub(r"[^a-z0-9_\-]", "_", module.lower())[:63]},
            maximum_bytes_billed=eff_max_bytes,
        )
        kms_key = str(env.get("BIGQUERY_KMS_KEY") or self._kms_key or "").strip()
        if kms_key and kms_key.lower() != "auto":
            # gcp.restrictNonCmekServices: query results (anonymous tables) are encrypted with the dataset key.
            job_config.destination_encryption_configuration = bigquery.EncryptionConfiguration(kms_key_name=kms_key)
        job = None
        try:
            rem = _rem()
            if rem <= 0.0:
                raise TimeoutError("query wait budget exceeded")
            t0 = time.monotonic()
            with _WaitSpan(req_budget):
                job = client.query(sql, job_config=job_config, timeout=min(30.0, rem))
            query_wait_used += max(0.0, time.monotonic() - t0)
            rem = _rem()
            if rem <= 0.0:
                raise TimeoutError("query wait budget exceeded")
            t0 = time.monotonic()
            with _WaitSpan(req_budget):
                rows_iter = job.result(timeout=rem, max_results=max_rows)
            query_wait_used += max(0.0, time.monotonic() - t0)
            schema = [(f.name, f.field_type) for f in (rows_iter.schema or [])]
            rows = []
            pages = self._bq_pages_iterable(rows_iter)
            if pages is not None:
                page_it = iter(pages)
                while True:
                    if _rem() <= 0.0:
                        raise TimeoutError("query wait budget exceeded while reading results")
                    t0 = time.monotonic()
                    try:
                        with _WaitSpan(req_budget):
                            page = next(page_it)
                    except StopIteration:
                        break
                    query_wait_used += max(0.0, time.monotonic() - t0)
                    if _rem() <= 0.0:
                        raise TimeoutError("query wait budget exceeded while reading results")
                    for row in page:
                        rows.append(dict(row.items()))
            else:
                it = iter(rows_iter)
                while True:
                    if _rem() <= 0.0:
                        raise TimeoutError("query wait budget exceeded while reading results")
                    t0 = time.monotonic()
                    try:
                        row = next(it)
                    except StopIteration:
                        break
                    t1 = time.monotonic()
                    dt_w = t1 - t0
                    if dt_w >= _PAGE_WAIT_MIN_SECONDS:
                        query_wait_used += dt_w
                        if req_budget is not None:
                            req_budget.charge_interval(t0, t1)
                    if _rem() <= 0.0:
                        raise TimeoutError("query wait budget exceeded while reading results")
                    rows.append(dict(row.items()))
            total = getattr(rows_iter, "total_rows", None)
            return QueryResult(rows, schema, job.total_bytes_processed, total)
        except (concurrent.futures.TimeoutError, TimeoutError):
            if job is not None:
                try:
                    job.cancel()
                except Exception:
                    pass
            raise GcpError("timeout", message="query timed out")
        except gexc.GoogleAPICallError as err:
            gerr = _classify_api_error(err, module)
            if gerr.kind == "cost_limit":
                self.record_cost_limit(module=module, max_bytes=eff_max_bytes, message=gerr.message)
            raise gerr
        except GcpError:
            raise
        except Exception as err:  # pylint: disable=broad-except
            name = type(err).__name__
            if "RefreshError" in name or "DefaultCredentialsError" in name or "TransportError" in name:
                raise GcpError("credentials", message=name)
            if "Timeout" in name:
                raise GcpError("timeout", message=name)
            raise GcpError("http", message=name)

    def query_iter(self, sql: str, params=None, *, quota_project: str, module: str,
                   max_bytes: int | None = None, max_rows: int | None = None,
                   timeout: int | None = None, page_size: int = 5000):
        """Executes a BigQuery query eagerly and returns a lazy page-by-page row iterator (L1-02).

        Submitting and waiting for `job.result(..., page_size=...)` up front lets callers run inference and
        audit queries in parallel and handle `cost_limit`/`timeout` immediately while still streaming result
        pages without materializing the full result set in Python RAM. Enforces wait-only budgets across job
        submission, job completion, and page fetches without charging in-process row processing (G2C4-01/02)."""
        from google.api_core import exceptions as gexc  # type: ignore
        from google.cloud import bigquery  # type: ignore
        try:
            query_parameters = self.build_params(sql, params)
        except ValueError as err:
            raise GcpError("invalid", message=str(err))
        env = self._env()
        query_budget, req_budget = self._query_wait_budget(timeout, env)
        query_wait_used = 0.0

        def _rem() -> float:
            q_rem = query_budget - query_wait_used
            if req_budget is not None:
                return min(q_rem, req_budget.remaining())
            return q_rem

        eff_max_bytes = effective_max_bytes_billed(max_bytes, env)
        client = self.bq_client(quota_project)
        job_config = bigquery.QueryJobConfig(
            query_parameters=query_parameters,
            use_query_cache=True,
            labels={"app": "gcp-ai-usage-caps-api", "module": re.sub(r"[^a-z0-9_\-]", "_", module.lower())[:63]},
            maximum_bytes_billed=eff_max_bytes,
        )
        kms_key = str(env.get("BIGQUERY_KMS_KEY") or self._kms_key or "").strip()
        if kms_key and kms_key.lower() != "auto":
            job_config.destination_encryption_configuration = bigquery.EncryptionConfiguration(kms_key_name=kms_key)
        job = None
        try:
            rem = _rem()
            if rem <= 0.0:
                raise TimeoutError("query wait budget exceeded")
            t0 = time.monotonic()
            with _WaitSpan(req_budget):
                job = client.query(sql, job_config=job_config, timeout=min(30.0, rem))
            query_wait_used += max(0.0, time.monotonic() - t0)
            rem = _rem()
            if rem <= 0.0:
                raise TimeoutError("query wait budget exceeded")
            t0 = time.monotonic()
            with _WaitSpan(req_budget):
                rows_iter = job.result(timeout=rem, max_results=max_rows, page_size=max(100, int(page_size)))
            query_wait_used += max(0.0, time.monotonic() - t0)
        except (concurrent.futures.TimeoutError, TimeoutError):
            if job is not None:
                try:
                    job.cancel()
                except Exception:
                    pass
            raise GcpError("timeout", message="query timed out")
        except gexc.GoogleAPICallError as err:
            gerr = _classify_api_error(err, module)
            if gerr.kind == "cost_limit":
                self.record_cost_limit(module=module, max_bytes=eff_max_bytes, message=gerr.message)
            raise gerr
        except GcpError:
            raise
        except Exception as err:  # pylint: disable=broad-except
            name = type(err).__name__
            if "RefreshError" in name or "DefaultCredentialsError" in name or "TransportError" in name:
                raise GcpError("credentials", message=name)
            if "Timeout" in name:
                raise GcpError("timeout", message=name)
            raise GcpError("http", message=name)

        def _cancel_job():
            if job is not None:
                try:
                    job.cancel()
                except Exception:
                    pass

        pages = self._bq_pages_iterable(rows_iter)

        def _stream():
            nonlocal query_wait_used
            try:
                if pages is not None:
                    page_it = iter(pages)
                    while True:
                        if _rem() <= 0.0:
                            _cancel_job()
                            raise GcpError("timeout", message="query timed out")
                        t0 = time.monotonic()
                        try:
                            with _WaitSpan(req_budget):
                                page = next(page_it)
                        except StopIteration:
                            return
                        query_wait_used += max(0.0, time.monotonic() - t0)
                        if _rem() <= 0.0:
                            _cancel_job()
                            raise GcpError("timeout", message="query timed out")
                        for row in page:
                            yield dict(row.items())
                else:
                    it = iter(rows_iter)
                    while True:
                        if _rem() <= 0.0:
                            _cancel_job()
                            raise GcpError("timeout", message="query timed out")
                        t0 = time.monotonic()
                        try:
                            row = next(it)
                        except StopIteration:
                            return
                        t1 = time.monotonic()
                        dt_w = t1 - t0
                        if dt_w >= _PAGE_WAIT_MIN_SECONDS:
                            query_wait_used += dt_w
                            if req_budget is not None:
                                req_budget.charge_interval(t0, t1)
                        if _rem() <= 0.0:
                            _cancel_job()
                            raise GcpError("timeout", message="query timed out")
                        yield dict(row.items())
            except (concurrent.futures.TimeoutError, TimeoutError):
                _cancel_job()
                raise GcpError("timeout", message="query timed out")
            except gexc.GoogleAPICallError as err:
                gerr = _classify_api_error(err, module)
                if gerr.kind == "cost_limit":
                    self.record_cost_limit(module=module, max_bytes=eff_max_bytes, message=gerr.message)
                raise gerr
            except GcpError:
                raise
            except Exception as err:  # pylint: disable=broad-except
                name = type(err).__name__
                if "RefreshError" in name or "DefaultCredentialsError" in name or "TransportError" in name:
                    raise GcpError("credentials", message=name)
                if "Timeout" in name:
                    _cancel_job()
                    raise GcpError("timeout", message=name)
                raise GcpError("http", message=name)

        return _stream()

    def run_parallel(self, tasks: dict, pool=None) -> dict:
        current = threading.current_thread().name
        req_timeout = get_request_timeout()
        req_budget = get_request_wait_budget()
        if pool is None:
            pool = self.subpool if current.startswith("caps-q") else self.pool
        inline = (current.startswith("caps-sub") or
                  (pool is self.pool and current.startswith("caps-q")))
        results = {}
        if inline or len(tasks) <= 1:
            for name, fn in tasks.items():
                try:
                    results[name] = (True, fn())
                except Exception as err:  # pylint: disable=broad-except
                    results[name] = (False, err)
            return results

        def _wrapped(f):
            if req_timeout is None and req_budget is None:
                return f()
            with request_timeout_override(req_timeout, budget=req_budget):
                return f()

        futures = {pool.submit(_wrapped, fn): name for name, fn in tasks.items()}
        for fut in concurrent.futures.as_completed(futures):
            name = futures[fut]
            try:
                results[name] = (True, fut.result())
            except Exception as err:  # pylint: disable=broad-except
                results[name] = (False, err)
        return results
