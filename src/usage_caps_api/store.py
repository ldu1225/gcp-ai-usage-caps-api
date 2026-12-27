"""Optimistic-concurrency JSON document persistence (GCS, local file, or in-memory).

Documents stored under `<prefix>/<name>.json`:
- policy.json       Global spend cap policy overrides
- user_caps.json    Per-user cap rules, block/unblock overrides, suspension records, realtime heartbeat
- project_caps.json Per-project spend cap configurations
- api_keys.json     Salted SHA-256 hashes of M2M API keys (never plaintext)
- webhooks.json     Outbound webhook subscriptions and per-period threshold notification dedupe
- pricing.json      Synced official Cloud Billing Catalog prices & FX rates
- audit_local.json  Bounded local mirror of recent audit events for fast & offline reads
"""

from __future__ import annotations

import copy
import email.utils
import json
import logging
import os
import random
import re
import tempfile
import threading
import time
import urllib.parse

from . import config, timeutil

LOG = logging.getLogger("usage_caps_api.store")

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,48}\Z")
PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{0,48}\Z")
READ_TTL_SECONDS = 15.0
# Generation probes (cheap metadata reads) are reused this long; status caches key on them so a write on ANY
# instance invalidates every instance's cached status within ~this many seconds.
GENERATION_TTL_SECONDS = 2.0


def dict_field(doc, key: str, *, doc_name: str = "") -> dict:
    """Safely extracts a dict field from a loaded JSON document, logging a warning on unexpected types."""
    if not isinstance(doc, dict):
        if doc is not None:
            LOG.warning("Malformed state document%s: expected dict, got %s",
                        (" '%s'" % doc_name) if doc_name else "", type(doc).__name__)
        return {}
    val = doc.get(key)
    if val is None:
        return {}
    if not isinstance(val, dict):
        LOG.warning("Malformed field '%s'%s: expected dict, got %s; using {}",
                    key, (" in document '%s'" % doc_name) if doc_name else "", type(val).__name__)
        return {}
    return val


def list_field(doc, key: str, *, doc_name: str = "") -> list:
    """Safely extracts a list field from a loaded JSON document, logging a warning on unexpected types."""
    if not isinstance(doc, dict):
        if doc is not None:
            LOG.warning("Malformed state document%s: expected dict, got %s",
                        (" '%s'" % doc_name) if doc_name else "", type(doc).__name__)
        return []
    val = doc.get(key)
    if val is None:
        return []
    if not isinstance(val, list):
        LOG.warning("Malformed field '%s'%s: expected list, got %s; using []",
                    key, (" in document '%s'" % doc_name) if doc_name else "", type(val).__name__)
        return []
    return val


def _parse_http_date(headers) -> float:
    if not isinstance(headers, dict):
        return 0.0
    for k, v in headers.items():
        if str(k).lower() == "date" and isinstance(v, str) and v.strip():
            try:
                parsed = email.utils.parsedate_to_datetime(v.strip())
                if parsed is not None:
                    return float(parsed.timestamp())
            except (TypeError, ValueError, OverflowError):
                return 0.0
    return 0.0


class StoreConflict(Exception):
    pass


class StoreError(Exception):
    pass


class MemoryBackend:
    backend = "memory"
    durable = False

    def __init__(self):
        self._lock = threading.Lock()
        self._docs: dict[str, tuple[dict, int]] = {}
        self._updated: dict[str, float] = {}

    @property
    def location(self) -> str:
        return "memory"

    def load(self, name: str) -> tuple[dict, int]:
        with self._lock:
            doc, gen = self._docs.get(name, ({}, 0))
            return copy.deepcopy(doc), gen

    def generation(self, name: str) -> int:
        with self._lock:
            return self._docs.get(name, ({}, 0))[1]

    def save(self, name: str, doc: dict, generation: int) -> int:
        with self._lock:
            _, cur = self._docs.get(name, ({}, 0))
            if cur != generation:
                raise StoreConflict()
            self._docs[name] = (copy.deepcopy(doc), generation + 1)
            self._updated[name] = time.time()
            return generation + 1

    def list_prefix(self, prefix: str, *, max_results: int = 200) -> list[dict]:
        if not PREFIX_RE.match(prefix):
            raise ValueError("invalid document prefix")
        cap = max(1, int(max_results))
        with self._lock:
            out = [
                {"name": name, "generation": gen, "updated": float(self._updated.get(name, 0.0))}
                for name, (_, gen) in self._docs.items()
                if name.startswith(prefix) and NAME_RE.match(name)
            ]
        out.sort(key=lambda r: (-r["updated"], r["name"]))
        return out[:cap]

    def delete(self, name: str, *, generation: int | None = None) -> bool:
        if not NAME_RE.match(name):
            raise ValueError("invalid document name")
        with self._lock:
            cur = self._docs.get(name)
            if cur is None:
                return False
            if generation is not None and cur[1] != generation:
                raise StoreConflict()
            del self._docs[name]
            self._updated.pop(name, None)
            return True


class FileBackend:
    backend = "file"

    def __init__(self, directory: str, durable: bool = True):
        self.directory = directory
        self.durable = durable
        self._lock = threading.Lock()

    @property
    def location(self) -> str:
        return self.directory

    def _path(self, name: str) -> str:
        if not NAME_RE.match(name):
            raise ValueError("invalid document name")
        return os.path.join(self.directory, name + ".json")

    def _generation(self, path: str) -> int:
        try:
            st = os.stat(path)
            return ((st.st_mtime_ns << 32) ^ st.st_ino) or 1
        except FileNotFoundError:
            return 0

    def load(self, name: str) -> tuple[dict, int]:
        path = self._path(name)
        gen = self._generation(path)
        if not gen:
            return {}, 0
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as err:
            raise StoreError("store file unreadable: %s" % type(err).__name__)
        if not isinstance(doc, dict):
            raise StoreError("store document '%s' is corrupt: expected JSON object, got %s"
                             % (name, type(doc).__name__))
        return doc, gen

    def generation(self, name: str) -> int:
        return self._generation(self._path(name))

    def save(self, name: str, doc: dict, generation: int) -> int:
        path = self._path(name)
        with self._lock:
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
            if self._generation(path) != generation:
                raise StoreConflict()
            fd, tmp = tempfile.mkstemp(prefix=".%s-" % name, suffix=".json", dir=self.directory)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(doc, fh, ensure_ascii=False, indent=2, sort_keys=True)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
            return self._generation(path)

    def list_prefix(self, prefix: str, *, max_results: int = 200) -> list[dict]:
        if not PREFIX_RE.match(prefix):
            raise ValueError("invalid document prefix")
        cap = max(1, int(max_results))
        if not os.path.isdir(self.directory):
            return []
        out: list[dict] = []
        try:
            with os.scandir(self.directory) as it:
                for entry in it:
                    fname = entry.name
                    if not fname.endswith(".json") or fname.startswith("."):
                        continue
                    stem = fname[:-5]
                    if not stem.startswith(prefix) or not NAME_RE.match(stem):
                        continue
                    try:
                        st = entry.stat()
                    except FileNotFoundError:
                        continue
                    gen = ((st.st_mtime_ns << 32) ^ st.st_ino) or 1
                    out.append({"name": stem, "generation": gen, "updated": float(st.st_mtime)})
        except FileNotFoundError:
            return []
        except OSError as err:
            raise StoreError("store directory unreadable: %s" % type(err).__name__) from err
        out.sort(key=lambda r: (-r["updated"], r["name"]))
        return out[:cap]

    def delete(self, name: str, *, generation: int | None = None) -> bool:
        path = self._path(name)
        with self._lock:
            cur = self._generation(path)
            if not cur:
                return False
            if generation is not None and cur != generation:
                raise StoreConflict()
            try:
                os.unlink(path)
            except FileNotFoundError:
                return False
            except OSError as err:
                raise StoreError("store file delete failed: %s" % type(err).__name__) from err
            return True


class GcsBackend:
    backend = "gcs"
    durable = True

    def __init__(self, gcp, bucket: str, prefix: str, quota_project_fn):
        self.gcp = gcp
        self.bucket = bucket
        self.prefix = (prefix or "gcp-ai-usage-caps-api").strip("/")
        self.quota_project_fn = quota_project_fn
        self._bucket_ok = False
        self.last_server_time: float = 0.0

    def _record_server_time(self, headers, payload=None) -> float:
        cand = _parse_http_date(headers)
        if isinstance(payload, dict) and payload.get("updated"):
            upd_dt = timeutil.parse_rfc3339(payload.get("updated"))
            if upd_dt is not None:
                cand = max(cand, float(upd_dt.timestamp()))
        if cand > self.last_server_time:
            self.last_server_time = cand
        return cand

    def _check_bucket(self):
        """A 404 for an object is normal on day one; a 404 for the bucket is a configuration error."""
        from .gcp import GcpError
        if self._bucket_ok:
            return
        try:
            self.gcp.request("GET", "https://storage.googleapis.com/storage/v1/b/%s" %
                             urllib.parse.quote(self.bucket, safe=""), quota_project=self.quota_project_fn(),
                             params={"fields": "name"})
        except GcpError as err:
            if err.kind == "not_found":
                raise StoreError("GCS state bucket gs://%s does not exist (check SETTINGS_BUCKET)" % self.bucket)
            if err.kind == "denied":
                # objects.get may be granted without buckets.get (bucket-level objectAdmin): not an error.
                self._bucket_ok = True
                return
            raise StoreError("GCS state bucket gs://%s is unreadable (%s)" % (self.bucket, err.kind))
        self._bucket_ok = True

    @property
    def location(self) -> str:
        return "gs://%s/%s" % (self.bucket, self.prefix)

    def _obj(self, name: str) -> str:
        if not NAME_RE.match(name):
            raise ValueError("invalid document name")
        return "%s/%s.json" % (self.prefix, name) if self.prefix else (name + ".json")

    def load(self, name: str) -> tuple[dict, int]:
        from .gcp import GcpError
        obj = self._obj(name)
        url = "https://storage.googleapis.com/storage/v1/b/%s/o/%s" % (
            urllib.parse.quote(self.bucket, safe=""),
            urllib.parse.quote(obj, safe=""),
        )
        try:
            content, headers = self.gcp.request(
                "GET", url, quota_project=self.quota_project_fn(),
                params={"alt": "media"}, expect_json=False, allow_not_found=True,
            )
        except GcpError as err:
            if err.kind == "not_found":
                self._check_bucket()
                return {}, 0
            raise StoreError("GCS object unreadable (%s)" % err.kind)
        self._record_server_time(headers)
        gen = int(headers.get("x-goog-generation") or 0)
        try:
            doc = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise StoreError("GCS object is not valid JSON")
        if not isinstance(doc, dict):
            raise StoreError("GCS document '%s' is corrupt: expected JSON object, got %s"
                             % (name, type(doc).__name__))
        return doc, gen

    def generation(self, name: str) -> int:
        """Object generation from a metadata-only GET (no body download)."""
        from .gcp import GcpError
        obj = self._obj(name)
        url = "https://storage.googleapis.com/storage/v1/b/%s/o/%s" % (
            urllib.parse.quote(self.bucket, safe=""), urllib.parse.quote(obj, safe=""))
        try:
            meta, _ = self.gcp.request("GET", url, quota_project=self.quota_project_fn(),
                                       params={"fields": "generation"}, allow_not_found=True)
        except GcpError as err:
            if err.kind == "not_found":
                return 0
            raise StoreError("GCS object metadata unreadable (%s)" % err.kind)
        return int((meta or {}).get("generation") or 0)

    def save(self, name: str, doc: dict, generation: int) -> int:
        from .gcp import GcpError
        obj = self._obj(name)
        url = "https://storage.googleapis.com/upload/storage/v1/b/%s/o" % urllib.parse.quote(self.bucket, safe="")
        body = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        try:
            payload, headers = self.gcp.request(
                "POST", url, quota_project=self.quota_project_fn(),
                params={"uploadType": "media", "name": obj, "ifGenerationMatch": str(generation)},
                data=body, headers={"Content-Type": "application/json"},
            )
        except GcpError as err:
            if err.kind == "precondition" or err.status == 429:
                raise StoreConflict()
            raise StoreError("GCS object write failed (%s)" % err.kind)
        self._record_server_time(headers, payload)
        return int(payload.get("generation") or 0)

    def list_prefix(self, prefix: str, *, max_results: int = 200) -> list[dict]:
        from .gcp import GcpError
        if not PREFIX_RE.match(prefix):
            raise ValueError("invalid document prefix")
        cap = max(1, int(max_results))
        obj_prefix = "%s/%s" % (self.prefix, prefix) if self.prefix else prefix
        strip_head = (self.prefix + "/") if self.prefix else ""
        url = "https://storage.googleapis.com/storage/v1/b/%s/o" % urllib.parse.quote(self.bucket, safe="")
        out: list[dict] = []
        token = None
        for _ in range(5):
            params = {
                "prefix": obj_prefix,
                "fields": "items(name,generation,updated),nextPageToken",
                "maxResults": str(min(1000, max(cap - len(out), 1))),
            }
            if token:
                params["pageToken"] = token
            try:
                payload, headers = self.gcp.request(
                    "GET", url, quota_project=self.quota_project_fn(),
                    params=params, allow_not_found=True,
                )
            except GcpError as err:
                if err.kind == "not_found":
                    self._check_bucket()
                    return []
                raise StoreError("GCS object list failed (%s)" % err.kind) from err
            self._record_server_time(headers)
            for item in (payload or {}).get("items") or []:
                if not isinstance(item, dict):
                    continue
                raw_name = str(item.get("name") or "")
                if strip_head and not raw_name.startswith(strip_head):
                    continue
                rel = raw_name[len(strip_head):]
                if not rel.endswith(".json"):
                    continue
                doc_name = rel[:-5]
                if not doc_name.startswith(prefix) or not NAME_RE.match(doc_name):
                    continue
                try:
                    gen = int(item.get("generation") or 0)
                except (TypeError, ValueError):
                    gen = 0
                upd_dt = timeutil.parse_rfc3339(item.get("updated")) if item.get("updated") else None
                upd = float(upd_dt.timestamp()) if upd_dt is not None else 0.0
                if upd > self.last_server_time:
                    self.last_server_time = upd
                out.append({"name": doc_name, "generation": gen, "updated": upd})
                if len(out) >= cap:
                    break
            token = (payload or {}).get("nextPageToken")
            if not token or len(out) >= cap:
                break
        out.sort(key=lambda r: (-r["updated"], r["name"]))
        return out[:cap]

    def delete(self, name: str, *, generation: int | None = None) -> bool:
        from .gcp import GcpError
        obj = self._obj(name)
        url = "https://storage.googleapis.com/storage/v1/b/%s/o/%s" % (
            urllib.parse.quote(self.bucket, safe=""),
            urllib.parse.quote(obj, safe=""),
        )
        params = {"ifGenerationMatch": str(generation)} if generation is not None else {}
        try:
            self.gcp.request(
                "DELETE", url, quota_project=self.quota_project_fn(),
                params=params, expect_json=False, allow_not_found=True,
            )
        except GcpError as err:
            if err.kind == "not_found":
                return False
            if err.kind == "precondition" or err.status == 429:
                raise StoreConflict()
            raise StoreError("GCS object delete failed (%s)" % err.kind) from err
        return True


class DocStore:
    """High-level named document store with TTL read cache and optimistic-concurrency retries."""

    def __init__(self, backend, read_ttl: float = READ_TTL_SECONDS):
        self.backend = backend
        self.read_ttl = read_ttl
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[dict, int, float]] = {}
        self._gens: dict[str, tuple[int, float]] = {}
        self._epochs: dict[str, int] = {}
        self._global_epoch = 0
        self._key_locks: dict[str, threading.Lock] = {}

    @property
    def kind(self) -> str:
        return self.backend.backend

    @property
    def durable(self) -> bool:
        return bool(self.backend.durable)

    @property
    def location(self) -> str:
        return self.backend.location

    def _key_lock(self, name: str) -> threading.Lock:
        with self._lock:
            lk = self._key_locks.get(name)
            if lk is None:
                if len(self._key_locks) > 512:
                    self._key_locks = {k: v for k, v in self._key_locks.items() if v.locked()}
                lk = threading.Lock()
                self._key_locks[name] = lk
            return lk

    def _epoch(self, name: str) -> int:
        return self._epochs.get(name, 0) + self._global_epoch

    def _bump_epoch(self, name: str | None = None) -> int:
        if name is None:
            self._global_epoch += 1
            return self._global_epoch
        nxt = self._epochs.get(name, 0) + 1
        self._epochs[name] = nxt
        return nxt + self._global_epoch

    def clear_cache(self, name: str | None = None):
        with self._lock:
            self._bump_epoch(name)
            if name is None:
                self._cache.clear()
                self._gens.clear()
            else:
                self._cache.pop(name, None)
                self._gens.pop(name, None)

    def generation(self, name: str, max_age: float = GENERATION_TTL_SECONDS) -> int | None:
        """Current generation of `name` across all instances (cheap probe, reused for `max_age` seconds; a write in
        this process updates it immediately). None when it cannot be determined (callers must not cache then)."""
        if not NAME_RE.match(name):
            raise ValueError("invalid document name: %s" % name)
        now = time.monotonic()
        with self._lock:
            hit = self._gens.get(name)
            start_epoch = self._epoch(name)
        if hit and now - hit[1] < max_age:
            return hit[0]
        probe = getattr(self.backend, "generation", None)
        try:
            gen = int(probe(name)) if probe else int(self.backend.load(name)[1])
        except Exception:  # pylint: disable=broad-except
            return None
        with self._lock:
            if self._epoch(name) == start_epoch:
                self._gens[name] = (gen, now)
            else:
                newer = self._gens.get(name)
                if newer is not None:
                    return newer[0]
        return gen

    def load(self, name: str, fresh: bool = False) -> tuple[dict, int]:
        if not NAME_RE.match(name):
            raise ValueError("invalid document name: %s" % name)
        if not fresh and self.kind != "memory":
            now = time.monotonic()
            with self._lock:
                hit = self._cache.get(name)
            if hit and now - hit[2] < self.read_ttl:
                return copy.deepcopy(hit[0]), hit[1]
        with self._key_lock(name):
            now = time.monotonic()
            with self._lock:
                hit = self._cache.get(name)
                start_epoch = self._epoch(name)
            if not fresh and self.kind != "memory" and hit and now - hit[2] < self.read_ttl:
                return copy.deepcopy(hit[0]), hit[1]
            doc, gen = self.backend.load(name)
            with self._lock:
                if self._epoch(name) == start_epoch:
                    self._cache[name] = (copy.deepcopy(doc), gen, now)
                    self._gens[name] = (gen, now)
                    self._evict_cache_locked()
            return copy.deepcopy(doc), gen

    def server_time(self) -> float:
        """Latest authoritative storage-server epoch timestamp (from GCS Date/updated metadata), or 0.0 if unknown."""
        val = getattr(self.backend, "last_server_time", 0.0)
        return float(val) if isinstance(val, (int, float)) and val > 0 else 0.0

    def _evict_cache_locked(self) -> None:
        if len(self._cache) > 512:
            oldest = sorted(self._cache.items(), key=lambda kv: kv[1][2])[:len(self._cache) - 256]
            for old_k, _ in oldest:
                self._cache.pop(old_k, None)
                self._gens.pop(old_k, None)
        # Bound cached ephemeral RPM shard docs so high autoscaling churn never retains hundreds of shards in RAM.
        shard_keys = [(k, v[2]) for k, v in self._cache.items() if k.startswith("rpm_tpm_window_")]
        if len(shard_keys) > 80:
            shard_keys.sort(key=lambda kv: kv[1])
            for old_k, _ in shard_keys[:len(shard_keys) - 64]:
                self._cache.pop(old_k, None)
                self._gens.pop(old_k, None)

    def load_at_generation(self, name: str, known_generation: int | None = None, *,
                           copy_doc: bool = True) -> tuple[dict, int]:
        """Returns cached doc when its GCS/file generation already equals `known_generation` (>0); else loads fresh.

        Callers that treat the returned dict as strictly read-only may pass `copy_doc=False` to avoid deep-copying
        large shard documents on every flush (G2E4-03)."""
        if not NAME_RE.match(name):
            raise ValueError("invalid document name: %s" % name)
        if known_generation and known_generation > 0 and self.kind != "memory":
            with self._lock:
                hit = self._cache.get(name)
            if hit is not None and hit[1] == known_generation:
                return (copy.deepcopy(hit[0]) if copy_doc else hit[0]), hit[1]
        if copy_doc:
            return self.load(name, fresh=True)
        with self._key_lock(name):
            now = time.monotonic()
            with self._lock:
                hit = self._cache.get(name)
                start_epoch = self._epoch(name)
            if known_generation and known_generation > 0 and self.kind != "memory" and hit is not None and hit[1] == known_generation:
                return hit[0], hit[1]
            doc, gen = self.backend.load(name)
            with self._lock:
                if self._epoch(name) == start_epoch:
                    self._cache[name] = (doc, gen, now)
                    self._gens[name] = (gen, now)
                    self._evict_cache_locked()
            return doc, gen

    def list_prefix(self, prefix: str, *, max_results: int = 200) -> list[dict]:
        """Lists `{name, generation, updated}` entries for all stored documents starting with `prefix`."""
        if not PREFIX_RE.match(prefix):
            raise ValueError("invalid document prefix: %s" % prefix)
        fn = getattr(self.backend, "list_prefix", None)
        if not callable(fn):
            return []
        return list(fn(prefix, max_results=max_results))

    def delete(self, name: str, *, generation: int | None = None) -> bool:
        """Deletes document `name` (optionally gated on `ifGenerationMatch=generation`); returns True if removed."""
        if not NAME_RE.match(name):
            raise ValueError("invalid document name: %s" % name)
        fn = getattr(self.backend, "delete", None)
        if not callable(fn):
            return False
        deleted = bool(fn(name, generation=generation))
        self.clear_cache(name)
        return deleted

    def mutate(self, name: str, fn, attempts: int = 8):
        """Loads fresh doc, calls fn(doc), and saves with optimistic concurrency retry and jittered backoff."""
        for attempt in range(attempts):
            doc, gen = self.load(name, fresh=True)
            result = fn(doc)
            with self._lock:
                save_epoch = self._epoch(name)
            try:
                new_gen = self.backend.save(name, doc, gen)
                with self._lock:
                    cur_cached = self._cache.get(name)
                    unchanged = (self._epoch(name) == save_epoch)
                    self._bump_epoch(name)
                    if unchanged or (cur_cached is not None and cur_cached[1] == gen):
                        ts = time.monotonic()
                        self._cache[name] = (copy.deepcopy(doc), new_gen, ts)
                        self._gens[name] = (new_gen, ts)
                return result
            except StoreConflict:
                self.clear_cache(name)
                if attempt + 1 < attempts:
                    if self.kind == "gcs":
                        time.sleep(min(1.5, 0.12 * (1.5 ** attempt) + random.uniform(0.0, 0.1)))
                    elif self.kind == "file":
                        time.sleep(0.005 * (attempt + 1) + random.uniform(0.0, 0.005))
                continue
        raise StoreConflict("Concurrent update conflict on document '%s'" % name)


def make_doc_store(cfg: dict, gcp, environ=None) -> DocStore:
    env = os.environ if environ is None else environ
    st = cfg.get("storage") or {}
    backend = st.get("backend") or "auto"
    on_cloud_run = bool(env.get("K_SERVICE") or env.get("CLOUD_RUN_JOB"))
    if backend == "auto":
        if st.get("gcs_bucket"):
            backend = "gcs"
        else:
            backend = "memory" if on_cloud_run else "file"
    if backend == "gcs":
        bucket = st.get("gcs_bucket") or ""
        if not bucket:
            raise ValueError("storage.backend is 'gcs' but storage.gcs_bucket is empty")
        return DocStore(GcsBackend(gcp, bucket, st.get("gcs_prefix") or "gcp-ai-usage-caps-api",
                                   lambda: config.quota_project(cfg)))
    if backend == "file":
        path = st.get("file_path") or "data"
        if not os.path.isabs(path):
            path = os.path.join(config.repo_root(), path)
        return DocStore(FileBackend(path, durable=not on_cloud_run))
    return DocStore(MemoryBackend())
