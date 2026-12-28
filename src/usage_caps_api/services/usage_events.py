"""Real-time Pub/Sub push usage event handler (POST /v1/internal/usage-event).

A Cloud Logging sink (one per managed project, or one aggregated folder/organization sink) routes inference log
entries to Pub/Sub, which pushes each entry to this endpoint with a Google OIDC token:

- Antigravity `businessaicode.googleapis.com/inference_response` (person in `labels.user_id`)
- Gemini Platform `aiplatform.googleapis.com/inference_request` (person from the custom header label; entries without a
  header label are handled by the scheduled cycle, which correlates them with Data Access audit logs)

Per event: per-user model rules (allow/deny list, RPM/TPM) are checked first (default action: notify), then
the user's total cap and the cap of the project the request ran in. Threshold webhooks fire in real time; in `auto`
mode an over-cap triggers an immediate enforcement cycle (or the Cloud Run Enforcer Job).

A pushed message is not proof that the request happened: whoever can publish to the topic (or mint the push identity's
token) chooses its content. A model-rule violation therefore suspends a user only after the entries it rests on were
read back from Cloud Logging by `insertId` (`confirm_items`), and the decision is taken on the stored entries, not the
pushed ones. Callers that may block a user directly anyway (`users:write` / `admin`) skip the read-back. Spend caps
need no read-back: an over-cap event only starts an enforcement cycle, which recomputes usage from the usage source.
"""

from __future__ import annotations

import atexit
import base64
import binascii
import collections
import concurrent.futures
import datetime as dt
import json
import logging
import math
import re
import secrets
import signal
import threading
import time
import urllib.parse
import weakref

from .. import identity, timeutil
from ..auth import INTERNAL_SCOPE
from ..gcp import GcpError
from ..httpkit import ApiError, _reject_json_constant
from ..store import StoreConflict, StoreError, dict_field
from . import (caps as caps_svc, limits, pricing as pricing_svc, protection, usage as usage_svc, user_model_rules,
               webhooks)
from .base import iso

LOG = logging.getLogger("usage_caps_api.usage_events")

MAX_DATA_CHARS = 60 * 1024
SNAPSHOT_TTL = dt.timedelta(seconds=60)
# Bound warm stale snapshot serving to 2x SNAPSHOT_TTL (and never across a billing period rollover) so an idle
# container never evaluates a new period against stale overnight usage or emits false prior-period webhooks (G2E-08).
SNAPSHOT_MAX_STALE = dt.timedelta(seconds=120)
MIN_TRIGGER_INTERVAL = dt.timedelta(seconds=30)
SEEN_TTL = dt.timedelta(minutes=30)
SEEN_MAX = 20000
# Per-instance sharded DocStore sliding-window documents used only when active user_model_rules define RPM or TPM
# limits (G2E3-01). Each instance writes ONLY its own `rpm_tpm_window_<16hex>` object at most once per 1.2 s
# (~0.83 writes/s, strictly below GCS's 1 write/s per-object limit with zero cross-instance write contention).
# After flushing its own shard, the flush leader performs one `list_prefix("rpm_tpm_window")` plus bounded parallel
# reads (capped at `RPM_SHARD_MAX_READ`, skipping peers whose GCS generation is unchanged) and still reads the legacy
# v1.11.1 `rpm_tpm_window` object if present during a rolling upgrade.
RPM_WINDOW_DOC = "rpm_tpm_window"
RPM_WINDOW_SHARD_PREFIX = "rpm_tpm_window_"
_RPM_SHARD_RE = re.compile(r"^rpm_tpm_window_([0-9a-f]{16})\Z")
RPM_WINDOW_TTL_SECONDS = 120.0
RPM_FUTURE_SKEW_SECONDS = 60.0
RPM_WINDOW_MAX_PER_USER = 1200
RPM_WINDOW_MAX_EVENTS = 5000
RPM_FLUSH_INTERVAL_SECONDS = 1.2
RPM_FLUSH_BATCH_SIZE = 5000
RPM_FLUSH_RETRY_AFTER = 2
RPM_SHARD_LIVE_SECONDS = 150.0
RPM_SHARD_DELETE_AGE_SECONDS = 300.0
RPM_SHARD_MAX_READ = 64
RPM_SHARD_MAX_READ_SCHEDULED = 200
RPM_SHARD_READ_WORKERS = 16
RPM_SHARD_GC_MAX_PER_FLUSH = 8
RPM_SHARD_GC_INTERVAL_SECONDS = 30.0
# Read-back of pushed entries from Cloud Logging before a model-rule suspension (see module docstring).
CONFIRM_GRACE = dt.timedelta(seconds=120)      # how long an entry Cloud Logging does not return yet is retried (429)
CONFIRM_RETRY_AFTER = 10                       # seconds, Retry-After of that 429
CONFIRM_SLACK = dt.timedelta(minutes=10)       # timestamp window around the pushed entries in the read-back filter
CONFIRM_CHUNK = 100                            # insertIds per entries:list call
CONFIRM_MAX_ITEMS = 1000                       # more entries than this in one decision -> not confirmable
CONFIRM_READS_PER_MINUTE = 30                  # per instance; forged events must not drain the Logging read quota
_INSERT_ID_RE = re.compile(r"[A-Za-z0-9._:/+=\-]{1,256}")


class ConfirmUnavailable(Exception):
    """The pushed entries could not be compared with Cloud Logging (read failed, read budget used up, too many)."""


def decode_push(body: dict) -> dict | None:
    msg = body.get("message") if isinstance(body, dict) else None
    if not isinstance(msg, dict):
        return None
    data = msg.get("data")
    if not isinstance(data, str) or not data or len(data) > MAX_DATA_CHARS:
        return None
    try:
        entry = json.loads(base64.b64decode(data, validate=True).decode("utf-8"),
                           parse_constant=_reject_json_constant)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return entry if isinstance(entry, dict) else None


def _item(person, project, ts, key, model, publisher, surface, counts, *, insert_id: str = "",
          log_project: str = "", log_id: str = "") -> dict:
    return {
        "person": person, "project": project, "ts": ts, "key": key, "model": model, "publisher": publisher,
        "surface": surface, "counts": counts, "insert_id": insert_id, "log_project": log_project, "log_id": log_id,
        "total_tokens": counts["total_tokens"], "input_tokens": counts["input_tokens"],
        "output_tokens": counts["output_tokens"], "cached_tokens": counts["cached_tokens"],
    }


def entry_usage(entry: dict, log_id: str, projects: list[str], *, vertex_log_id: str | None = None,
                header_label: str = "user", directory: dict | None = None, long_ctx: int = 200000,
                included_values: tuple | None = None, agy_ids: tuple | None = None) -> dict | None:
    """Normalizes one pushed log entry (Antigravity or Gemini Platform) into a usage item, or None when not applicable.

    The Gemini Platform copy of an Antigravity request is ignored: the Antigravity entry for the same call is pushed
    too and is the one counted (DEF-01)."""
    name = entry.get("logName")
    if not isinstance(name, str) or "/logs/" not in name:
        return None
    project = usage_svc.entry_project(name)
    if not project or project not in projects:
        return None
    lid = usage_svc.log_id_of(name)
    if lid == urllib.parse.unquote(str(log_id or "")):
        parsed = usage_svc.parse_agy_entry(entry, long_ctx, included_values)
        if parsed is None or parsed["person"] is None or parsed["failed"]:
            return None
        ts = parsed["ts"] or timeutil.parse_rfc3339(entry.get("receiveTimestamp"))
        if ts is None:
            return None
        key = (str(entry.get("insertId") or "").strip()
               or str(((entry.get("labels") or {}).get("request_id")) or "").strip()
               or "%s|%s|%s|%d" % (project, parsed["person"], iso(ts), parsed["counts"]["total_tokens"]))
        return _item(parsed["person"], project, ts, key, parsed["model"], parsed["publisher"], "antigravity",
                     parsed["counts"], insert_id=str(entry.get("insertId") or "").strip(), log_project=project,
                     log_id=str(log_id))
    if vertex_log_id and lid == urllib.parse.unquote(vertex_log_id):
        parsed = usage_svc.parse_vertex_entry(entry, header_label=header_label, long_ctx=long_ctx, agy_ids=agy_ids)
        if parsed is None or parsed.get("agy_origin"):
            return None
        person = usage_svc.resolve_user_label(parsed.get("user_label"), directory or {})
        if person is None and identity.service_account_subjects() and identity.is_service_account(parsed.get("principal")):
            person = identity.person_key(parsed.get("principal"))
        if person is None or parsed["ts"] is None:
            return None
        key = parsed["key"] or "%s|%s|%s|%d" % (project, person, iso(parsed["ts"]), parsed["counts"]["total_tokens"])
        return _item(person, parsed["project"] or project, parsed["ts"], key, parsed["model"], parsed["publisher"],
                     "gemini_platform", parsed["counts"], insert_id=str(entry.get("insertId") or "").strip(),
                     log_project=project, log_id=str(vertex_log_id))
    return None


def _aggregate_items(items: list[dict]) -> dict:
    rec = usage_svc._new_counters()  # pylint: disable=protected-access
    rec["by_model"] = {}
    for it in items:
        counts = it.get("counts") or usage_svc.token_counts(
            prompt=it.get("input_tokens", 0), cand=it.get("output_tokens", 0), cached=it.get("cached_tokens", 0),
            total=it.get("total_tokens", 0))
        usage_svc._add(rec, counts)  # pylint: disable=protected-access
        m = usage_svc._model_bucket(rec["by_model"], it["model"], it.get("surface"), it.get("publisher"))  # pylint: disable=protected-access
        usage_svc._add(m, counts)  # pylint: disable=protected-access
    return rec


_ACTIVE_TRACKERS_LOCK = threading.Lock()
_ACTIVE_TRACKERS: weakref.WeakSet = weakref.WeakSet()


class RealtimeTracker:
    def __init__(self):
        self.lock = threading.Lock()
        self.snap_lock = threading.Lock()
        self.run_lock = threading.Lock()
        self.seen: collections.OrderedDict = collections.OrderedDict()
        # O(1) secondary indices by person and normalized project so per-event lookups never scan 20,000 items.
        self._by_person: dict[str, dict[str, dict]] = {}
        self._by_project: dict[str, dict[str, dict]] = {}
        self.snap = None
        self._snap_gen = 0
        self._refreshing = False
        self._cold_event: threading.Event | None = None
        self.last_trigger: dt.datetime | None = None
        self.confirm_reads: collections.deque = collections.deque()
        self._confirm_lock = threading.Lock()
        self._confirmed_cache: collections.OrderedDict = collections.OrderedDict()
        # Short per-person negative cooldown when Cloud Logging has not indexed a burst yet, preventing a 100-req
        # group-commit wake-up from exhausting CONFIRM_READS_PER_MINUTE (30/min) in 100ms (G2E2-01).
        # Tracks missed insertIds so redelivery of an already-missed entry ALWAYS bypasses cooldown and re-reads.
        self._confirm_miss: dict[str, tuple[float, dt.datetime, set[str]]] = {}
        # Per-instance random shard id (one owner-only GCS object per process -> zero cross-instance write contention).
        self.instance_id: str = secrets.token_hex(8)
        # Synchronous in-request group-commit state for `rpm_tpm_window_<instance_id>` (zero background timers;
        # never holds `_rpm_lock` across GCS I/O).
        self._rpm_lock = threading.Lock()
        self._rpm_cond = threading.Condition(self._rpm_lock)
        self._rpm_dirty: dict[str, tuple[str, dict]] = {}
        self._rpm_current_batch_id: int = 1
        self._rpm_committed_batch_id: int = 0
        self._rpm_batch_outcomes: dict[int, tuple[dict | None, Exception | None]] = {}
        self._rpm_own_doc: dict = {}
        self._rpm_shared_doc: dict = {}
        self._rpm_last_flush: float | None = None
        self._rpm_last_flush_now: dt.datetime | None = None
        self._rpm_last_gc: float | None = None
        self._rpm_cap_warn_at: float | None = None
        self._rpm_leader_active: bool = False
        self._rpm_force_now: bool = False
        self._rpm_store_id: int | None = None
        self._rpm_ctx = None
        self._rpm_last_now: dt.datetime | None = None
        with _ACTIVE_TRACKERS_LOCK:
            _ACTIVE_TRACKERS.add(self)

    @property
    def rpm_doc_name(self) -> str:
        return "%s%s" % (RPM_WINDOW_SHARD_PREFIX, self.instance_id)

    def close(self) -> None:
        """Wakes any waiting group-commit callers cleanly on shutdown/reset."""
        with self._rpm_cond:
            self._rpm_force_now = True
            self._rpm_cond.notify_all()

    def _index_add_locked(self, key: str, rec: dict) -> None:
        person = rec.get("person")
        if person:
            self._by_person.setdefault(person, {})[key] = rec
        proj = str(rec.get("project") or "").strip().lower()
        if proj:
            self._by_project.setdefault(proj, {})[key] = rec

    def _index_remove_locked(self, key: str, rec: dict) -> None:
        person = rec.get("person")
        if person:
            pmap = self._by_person.get(person)
            if pmap is not None:
                pmap.pop(key, None)
                if not pmap:
                    del self._by_person[person]
        proj = str(rec.get("project") or "").strip().lower()
        if proj:
            jmap = self._by_project.get(proj)
            if jmap is not None:
                jmap.pop(key, None)
                if not jmap:
                    del self._by_project[proj]

    def remember(self, item: dict, now: dt.datetime) -> dt.datetime:
        """Records the item in O(1); returns when this instance first saw it (redeliveries keep the first time)."""
        key = item["key"]
        with self.lock:
            existing = self.seen.get(key)
            if existing is None:
                rec = dict(item, seen_at=now)
                self.seen[key] = rec
                self._index_add_locked(key, rec)
                first = now
            else:
                first = existing.get("seen_at") or now
            floor = min(now, item["ts"]) - SEEN_TTL
            while self.seen and (len(self.seen) > SEEN_MAX or next(iter(self.seen.values()))["ts"] < floor):
                old_k, old_v = self.seen.popitem(last=False)
                self._index_remove_locked(old_k, old_v)
            return first

    def confirmed(self, real: dict):
        """Replaces a pushed item with the one normalized from the entry Cloud Logging returned."""
        key = real["key"]
        ck = (real.get("log_project"), real.get("log_id"), real.get("person"), key)
        with self.lock:
            cur = self.seen.get(key)
            if cur is not None:
                self._index_remove_locked(key, cur)
                rec = dict(real, seen_at=cur.get("seen_at"), confirmed=True)
                self.seen[key] = rec
                self._index_add_locked(key, rec)
            self._confirmed_cache[ck] = dict(real, confirmed=True)
            self._confirmed_cache.move_to_end(ck)
            while len(self._confirmed_cache) > 5000:
                self._confirmed_cache.popitem(last=False)

    def get_confirmed(self, item: dict) -> dict | None:
        ck = (item.get("log_project"), item.get("log_id"), item.get("person"), item.get("key"))
        with self.lock:
            hit = self._confirmed_cache.get(ck)
            return dict(hit) if hit is not None else None

    def confirm_miss_active(self, person: str, now: dt.datetime, primary_key: str = "",
                            cooldown_s: float = 2.0) -> bool:
        mono = time.monotonic()
        with self.lock:
            entry = self._confirm_miss.get(person)
            if entry is None:
                return False
            until_mono, at_sim, missed_keys = entry
            if mono >= until_mono or abs((now - at_sim).total_seconds()) >= cooldown_s:
                self._confirm_miss.pop(person, None)
                return False
            # Redelivery of a specific entry that already missed ALWAYS re-queries Cloud Logging fresh!
            if primary_key and primary_key in missed_keys:
                return False
            return True

    def record_confirm_miss(self, person: str, now: dt.datetime, primary_key: str = "",
                            cooldown_s: float = 2.0) -> None:
        with self.lock:
            prev = self._confirm_miss.get(person)
            keys = set(prev[2]) if (prev is not None and prev[0] > time.monotonic()) else set()
            if primary_key:
                keys.add(primary_key)
            self._confirm_miss[person] = (time.monotonic() + cooldown_s, now, keys)
            if len(self._confirm_miss) > 2000:
                now_m = time.monotonic()
                for k in [p for p, (u, _, _ks) in self._confirm_miss.items() if u <= now_m]:
                    self._confirm_miss.pop(k, None)

    def clear_confirm_miss(self, person: str) -> None:
        with self.lock:
            self._confirm_miss.pop(person, None)

    def take_confirm_read(self) -> bool:
        now = time.monotonic()
        with self.lock:
            while self.confirm_reads and now - self.confirm_reads[0] >= 60.0:
                self.confirm_reads.popleft()
            if len(self.confirm_reads) >= CONFIRM_READS_PER_MINUTE:
                return False
            self.confirm_reads.append(now)
            return True

    def unseen(self, person: str, after: dt.datetime | None, since: dt.datetime | None, item: dict,
               surface: str | None = None) -> list[dict]:
        with self.lock:
            pmap = self._by_person.get(person)
            items = [it for it in (pmap.values() if pmap else ())
                     if surface is None or it.get("surface") == surface]
        if not any(it["key"] == item["key"] for it in items) and (surface is None or item.get("surface") == surface):
            items.append(item)
        return [it for it in items if (after is None or it["ts"] > after) and (since is None or it["ts"] >= since)]

    def items_for_people(self, people, include_item: dict | None = None) -> list[dict]:
        """Returns a shallow list of tracked items for `people` in O(items_of_people), never scanning all 20k items."""
        out: list[dict] = []
        seen_keys: set[str] = set()
        with self.lock:
            for person in people or ():
                pmap = self._by_person.get(person)
                if not pmap:
                    continue
                for k, it in pmap.items():
                    if k not in seen_keys:
                        seen_keys.add(k)
                        out.append(it)
        if include_item is not None and include_item["key"] not in seen_keys:
            if include_item.get("person") in (people or ()):
                out.append(include_item)
        return out

    def items_for_project(self, project: str, include_item: dict | None = None) -> list[dict]:
        """Returns tracked items for a single project in O(items_of_project), never scanning all 20k items."""
        proj = str(project or "").strip().lower()
        with self.lock:
            jmap = self._by_project.get(proj)
            out = list(jmap.values()) if jmap else []
        if include_item is not None and str(include_item.get("project") or "").strip().lower() == proj:
            if not any(it["key"] == include_item["key"] for it in out):
                out.append(include_item)
        return out

    def snapshot_items(self, include_item: dict | None = None) -> list[dict]:
        with self.lock:
            items = list(self.seen.values())
        if include_item is not None and not any(it["key"] == include_item["key"] for it in items):
            items.append(include_item)
        return items

    @staticmethod
    def _build_snap(now: dt.datetime, payload: dict, internal: dict) -> dict:
        users_by_email = {
            u["email"]: u for u in (payload.get("users") or ()) if isinstance(u, dict) and u.get("email")
        }
        win = (internal or {}).get("window") if isinstance(internal, dict) else None
        win_end = win.get("period_end") if isinstance(win, dict) else None
        if not isinstance(win_end, dt.datetime):
            raw_end = (
                (win.get("period_end_iso") if isinstance(win, dict) else None)
                or ((payload.get("period") or {}).get("end") if isinstance(payload, dict) else None)
            )
            win_end = timeutil.parse_rfc3339(raw_end) if raw_end else None
        return {
            "at": now,
            "payload": payload,
            "internal": internal,
            "users_by_email": users_by_email,
            "window_end": win_end,
        }

    @staticmethod
    def _snap_rolled_over(snap_d: dict, now: dt.datetime) -> bool:
        we = snap_d.get("window_end")
        return isinstance(we, dt.datetime) and now >= we

    def snapshot(self, ctx, now: dt.datetime, force: bool = False):
        """Double-buffered snapshot: never holds `snap_lock` during BigQuery/Logging/IAM I/O.

        Warm refreshes run asynchronously ONLY while the cached snapshot is within `SNAPSHOT_MAX_STALE` (120s) and
        still inside the same billing window (`now < window_end`). Older snapshots or post-rollover requests refresh
        synchronously (single-flight outside `snap_lock`) so an idle container never evaluates a new period against
        stale overnight usage or emits false prior-period threshold webhooks (G2E-08)."""
        with self.snap_lock:
            cur = self.snap
            if (not force and cur is not None and now >= cur["at"]
                    and (now - cur["at"]) < SNAPSHOT_TTL and not self._snap_rolled_over(cur, now)):
                return cur
            if (not force and cur is not None and now >= cur["at"]
                    and (now - cur["at"]) <= SNAPSHOT_MAX_STALE and not self._snap_rolled_over(cur, now)):
                if not self._refreshing:
                    self._refreshing = True
                    start_gen = self._snap_gen
                    refresh_ctx = ctx.child()

                    def _bg_refresh():
                        try:
                            payload, internal = caps_svc.compute_caps_status(refresh_ctx)
                            new_snap = self._build_snap(now, payload, internal)
                            with self.snap_lock:
                                if self._snap_gen == start_gen:
                                    self.snap = new_snap
                        except Exception as err:  # pylint: disable=broad-except
                            LOG.warning("background usage_events snapshot refresh failed: %s", type(err).__name__)
                        finally:
                            with self.snap_lock:
                                self._refreshing = False

                    threading.Thread(target=_bg_refresh, name="caps-ue-snap", daemon=True).start()
                return cur
            # Cold start, explicit force=True, stale > SNAPSHOT_MAX_STALE, or billing window rolled over:
            # compute OUTSIDE snap_lock with single-flight coalescing.
            if not force and self._cold_event is not None:
                wait_ev = self._cold_event
                is_loader = False
            else:
                wait_ev = threading.Event()
                self._cold_event = wait_ev
                is_loader = True
                start_gen = self._snap_gen
        need_fresh = bool(force or cur is not None)
        if not is_loader:
            wait_ev.wait(timeout=30.0)
            with self.snap_lock:
                if (self.snap is not None and self.snap is not cur and now >= self.snap["at"]
                        and (now - self.snap["at"]) <= SNAPSHOT_MAX_STALE
                        and not self._snap_rolled_over(self.snap, now)):
                    return self.snap
            # Loader failed or still stale; attempt our own load outside snap_lock.
            payload, internal = (
                caps_svc.compute_caps_status(ctx.child(), fresh=True)
                if need_fresh else caps_svc.compute_caps_status(ctx.child())
            )
            new_snap = self._build_snap(now, payload, internal)
            with self.snap_lock:
                self.snap = new_snap
            return new_snap
        try:
            payload, internal = (
                caps_svc.compute_caps_status(ctx.child(), fresh=True)
                if need_fresh else caps_svc.compute_caps_status(ctx.child())
            )
            new_snap = self._build_snap(now, payload, internal)
            with self.snap_lock:
                if self._snap_gen == start_gen or force:
                    self.snap = new_snap
            return new_snap
        finally:
            with self.snap_lock:
                if self._cold_event is wait_ev:
                    self._cold_event = None
                wait_ev.set()

    def drop_snapshot(self):
        with self.snap_lock:
            self._snap_gen += 1
            self.snap = None


TRACKER = RealtimeTracker()


def _epoch(ts: dt.datetime) -> float:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    else:
        ts = ts.astimezone(dt.timezone.utc)
    return round(ts.timestamp(), 6)


def _unpack_rpm_event(key: str, ev, str_table: list | None) -> dict | None:
    """Decodes either legacy v1 dict events or compact v2 string-table list events into a normalized dict."""
    if isinstance(ev, dict):
        t = ev.get("t")
        if not isinstance(t, (int, float)):
            return None
        return ev
    if isinstance(ev, list) and len(ev) >= 4 and isinstance(ev[0], (int, float)):
        tbl = str_table if isinstance(str_table, list) else ()
        tlen = len(tbl)

        def _s(idx) -> str | None:
            if isinstance(idx, int) and 0 <= idx < tlen:
                val = tbl[idx]
                return str(val) if val is not None else None
            return None

        out: dict = {
            "t": float(ev[0]),
            "m": _s(ev[1]) or "unspecified",
            "s": _s(ev[2]) or "antigravity",
            "k": int(ev[3] or 0),
        }
        if len(ev) > 4:
            pub = _s(ev[4])
            if pub:
                out["p"] = pub
        if len(ev) > 5:
            proj = _s(ev[5])
            if proj:
                out["pr"] = proj
        if len(ev) > 6:
            iid = ev[6]
            if iid == 1:
                out["i"] = key
            elif isinstance(iid, str) and iid:
                out["i"] = iid
        if len(ev) > 7:
            lp = _s(ev[7])
            if lp:
                out["lp"] = lp
        if len(ev) > 8:
            li = _s(ev[8])
            if li:
                out["li"] = li
        return out
    return None


def _pack_rpm_event(key: str, ev: dict, str_table: list[str], str_idx: dict[str, int]) -> list:
    """Encodes an event dict into a compact 9-slot list using a per-shard string table (~6x smaller JSON / ~4x less RAM)."""
    def _intern(val) -> int:
        if not val:
            return -1
        s = str(val)
        idx = str_idx.get(s)
        if idx is None:
            idx = len(str_table)
            str_table.append(s)
            str_idx[s] = idx
        return idx

    raw_i = str(ev.get("i") or "")
    iid_spec = 1 if (raw_i and raw_i == key) else (raw_i if raw_i else 0)
    return [
        float(ev.get("t") or 0.0),
        _intern(ev.get("m") or "unspecified"),
        _intern(ev.get("s") or "antigravity"),
        int(ev.get("k") or 0),
        _intern(ev.get("p")),
        _intern(ev.get("pr")),
        iid_spec,
        _intern(ev.get("lp")),
        _intern(ev.get("li")),
    ]


def _decode_shared_window(doc: dict, person: str, cutoff: float) -> list[dict]:
    out: list[dict] = []
    str_table = doc.get("t") if isinstance(doc.get("t"), list) else None
    uevents = ((doc.get("u") or {}).get(person)) if isinstance(doc.get("u"), dict) else None
    if isinstance(uevents, dict):
        for key, raw_ev in uevents.items():
            ev = _unpack_rpm_event(key, raw_ev, str_table)
            if ev is None:
                continue
            t = ev.get("t")
            if not isinstance(t, (int, float)) or t < cutoff:
                continue
            out.append({
                "person": person,
                "key": key,
                "ts": dt.datetime.fromtimestamp(float(t), tz=dt.timezone.utc),
                "model": str(ev.get("m") or "unspecified"),
                "publisher": ev.get("p"),
                "surface": str(ev.get("s") or "antigravity"),
                "project": ev.get("pr"),
                "total_tokens": int(ev.get("k") or 0),
                "insert_id": str(ev.get("i") or ""),
                "log_project": str(ev.get("lp") or ""),
                "log_id": str(ev.get("li") or ""),
            })
    ubuckets = ((doc.get("b") or {}).get(person)) if isinstance(doc.get("b"), dict) else None
    if isinstance(ubuckets, dict):
        for bkey, vals in ubuckets.items():
            if not isinstance(vals, list) or len(vals) < 2:
                continue
            parts = str(bkey).split("|", 2)
            if len(parts) != 3:
                continue
            try:
                sec = int(parts[0])
            except ValueError:
                continue
            if sec + 1.0 < cutoff:
                continue
            req = int(vals[0] or 0)
            tok = int(vals[1] or 0)
            pub = vals[2] if len(vals) > 2 else None
            if req <= 0:
                continue
            out.append({
                "person": person,
                "key": "__bucket__|%s" % bkey,
                "ts": dt.datetime.fromtimestamp(float(sec), tz=dt.timezone.utc),
                "model": parts[1] or "unspecified",
                "publisher": pub,
                "surface": parts[2] or "antigravity",
                "project": None,
                "requests": req,
                "total_tokens": tok,
                "insert_id": "",
                "log_project": "",
                "log_id": "",
            })
    return out


def _roll_into_bucket(buckets: dict, person: str, ev: dict) -> None:
    sec = int(float(ev.get("t") or 0))
    model = str(ev.get("m") or "unspecified").replace("|", "_")
    surf = str(ev.get("s") or "antigravity").replace("|", "_")
    bkey = "%d|%s|%s" % (sec, model, surf)
    pb = buckets.setdefault(person, {})
    cur = pb.get(bkey)
    tok = int(ev.get("k") or 0)
    pub = ev.get("p")
    if isinstance(cur, list) and len(cur) >= 2:
        cur[0] = int(cur[0] or 0) + 1
        cur[1] = int(cur[1] or 0) + tok
        if pub and (len(cur) < 3 or not cur[2]):
            if len(cur) < 3:
                cur.append(pub)
            else:
                cur[2] = pub
    else:
        pb[bkey] = [1, tok, pub] if pub else [1, tok]


def _encode_rpm_item(item: dict) -> dict:
    encoded = {
        "t": _epoch(item["ts"]),
        "m": str(item.get("model") or "unspecified"),
        "s": str(item.get("surface") or "antigravity"),
        "k": int(item.get("total_tokens") or 0),
    }
    if item.get("publisher"):
        encoded["p"] = str(item["publisher"])
    if item.get("project"):
        encoded["pr"] = str(item["project"])
    if item.get("insert_id"):
        encoded["i"] = str(item["insert_id"])
    if item.get("log_project"):
        encoded["lp"] = str(item["log_project"])
    if item.get("log_id"):
        encoded["li"] = str(item["log_id"])
    return encoded


def _rpm_shard_inst(name: str) -> str | None:
    """Returns the 16-hex instance id if `name` is strictly `rpm_tpm_window_<16hex>`, else None (G2E4-01)."""
    if not isinstance(name, str):
        return None
    m = _RPM_SHARD_RE.fullmatch(name)
    return m.group(1) if m else None


def _is_rpm_shard_name(name: str) -> bool:
    return _rpm_shard_inst(name) is not None


def _merge_rpm_docs(docs: list[dict], cutoff: float, *, people: set[str] | frozenset[str] | None = None) -> dict:
    """Merges multiple v1/v2 RPM shard docs: deduplicates keyed events in `u` and sums overflow buckets in `b`.

    When `people` is provided (realtime flush batch), inspects ONLY those users in O(|people|) per shard instead of
    copying every unrelated user across all peers (G2E4-03)."""
    cutoff_sec = int(math.floor(cutoff))
    merged_u: dict[str, dict[str, dict]] = {}
    merged_b: dict[str, dict[str, list]] = {}
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        str_table = doc.get("t") if isinstance(doc.get("t"), list) else None
        users = doc.get("u")
        if isinstance(users, dict):
            user_iter = (
                ((w, users[w]) for w in people if w in users)
                if people is not None else users.items()
            )
            for who, evs in user_iter:
                if not isinstance(evs, dict):
                    continue
                target_u = merged_u.setdefault(who, {})
                for key, raw_ev in evs.items():
                    ev = _unpack_rpm_event(key, raw_ev, str_table)
                    if ev is None:
                        continue
                    t = ev.get("t")
                    if not isinstance(t, (int, float)) or t < cutoff:
                        continue
                    cur = target_u.get(key)
                    if cur is None or (ev.get("i") and not cur.get("i")):
                        target_u[key] = ev
        buckets = doc.get("b")
        if isinstance(buckets, dict):
            bucket_iter = (
                ((w, buckets[w]) for w in people if w in buckets)
                if people is not None else buckets.items()
            )
            for who, pb in bucket_iter:
                if not isinstance(pb, dict):
                    continue
                target_b = merged_b.setdefault(who, {})
                for bkey, vals in pb.items():
                    if not isinstance(vals, list) or len(vals) < 2:
                        continue
                    try:
                        sec = int(str(bkey).split("|", 1)[0])
                    except ValueError:
                        continue
                    if sec + 1 < cutoff_sec:
                        continue
                    req = int(vals[0] or 0)
                    tok = int(vals[1] or 0)
                    if req <= 0:
                        continue
                    pub = vals[2] if len(vals) > 2 else None
                    cur_b = target_b.get(bkey)
                    if cur_b is None:
                        target_b[bkey] = [req, tok, pub] if pub else [req, tok]
                    else:
                        cur_b[0] += req
                        cur_b[1] += tok
                        if pub and (len(cur_b) < 3 or not cur_b[2]):
                            if len(cur_b) < 3:
                                cur_b.append(pub)
                            else:
                                cur_b[2] = pub
    merged_u = {w: e for w, e in merged_u.items() if e}
    merged_b = {w: b for w, b in merged_b.items() if b}
    out: dict = {"v": 2, "u": merged_u}
    if merged_b:
        out["b"] = merged_b
    return out


def _gc_expired_rpm_shards(store, expired_entries: list[dict], *, own_doc_name: str | None) -> int:
    """Conditionally deletes abandoned shards older than `RPM_SHARD_DELETE_AGE_SECONDS` using `ifGenerationMatch`.

    Strict foreign-document and liveness guards (G2E4-01):
    1. Name MUST strictly match `^rpm_tpm_window_([0-9a-f]{16})\\Z` (ignores backups/foreign names and legacy doc).
    2. Never deletes `own_doc_name` or `rpm_tpm_window`.
    3. Loads the candidate document fresh, verifies `generation` is unchanged AND `doc.get("v") == 2` AND
       `doc.get("inst") == <16hex>` before issuing conditional `DELETE ifGenerationMatch=<gen>`.
    4. If the owner writes concurrently between list/load/delete, `StoreConflict` (412) aborts cleanly."""
    del_fn = getattr(store, "delete", None)
    if not callable(del_fn) or not expired_entries:
        return 0
    ordered = sorted(expired_entries, key=lambda e: (float(e.get("updated") or 0.0), str(e.get("name") or "")))
    deleted = 0
    for entry in ordered[:RPM_SHARD_GC_MAX_PER_FLUSH]:
        name = str(entry.get("name") or "")
        gen = int(entry.get("generation") or 0)
        expected_inst = _rpm_shard_inst(name)
        if not expected_inst or name == RPM_WINDOW_DOC or name == own_doc_name or gen <= 0:
            continue
        try:
            doc, loaded_gen = store.load(name, fresh=True)
            if loaded_gen != gen or not isinstance(doc, dict):
                continue
            if doc.get("v") != 2 or doc.get("inst") != expected_inst:
                LOG.warning("skipping deletion of %s: document is not a v2 RPM shard matching inst=%s",
                            name, expected_inst)
                continue
            if del_fn(name, generation=loaded_gen):
                deleted += 1
        except StoreConflict:
            continue
        except Exception as err:  # pylint: disable=broad-except
            LOG.debug("expired rpm shard delete skipped (%s): %s", name, type(err).__name__)
    return deleted


def load_shared_rpm_window(ctx, now: dt.datetime, *, tracker: RealtimeTracker | None = None,
                           own_doc: dict | None = None, max_shards: int | None = None,
                           run_gc: bool = False, force_gc: bool = False,
                           people: set[str] | frozenset[str] | None = None) -> dict:
    """Lists live per-instance RPM shards (+ legacy v1.11.1 `rpm_tpm_window` if present) in ONE list call, reads
    changed peers in bounded parallel batches (capped at `max_shards`), merges counts, and amortizes safe GC.

    Shard ages are computed ONLY from storage-server timestamps (GCS HTTP `Date` header and listed `updated`
    timestamps), NEVER the local OS clock, so +/-10 minute clock skew cannot delete a live shard or hide live
    events (G2E4-01). Failed peer reads retry once and emit a visible WARNING if still unreadable (G2E4-04)."""
    own_name = tracker.rpm_doc_name if tracker is not None else None
    cap = max(1, int(RPM_SHARD_MAX_READ if max_shards is None else max_shards))
    cutoff = _epoch(now) - RPM_WINDOW_TTL_SECONDS

    list_fn = getattr(ctx.store, "list_prefix", None)
    if callable(list_fn):
        entries = list_fn(RPM_WINDOW_DOC, max_results=max(256, cap * 4))
    else:
        entries = [{"name": RPM_WINDOW_DOC, "generation": 0, "updated": 0.0}]

    # Server-time-only age reference (NEVER local time.time()): max of storage Date header and listed object updated times.
    max_updated = max(
        (float(e.get("updated") or 0.0) for e in entries if isinstance(e, dict) and float(e.get("updated") or 0.0) > 0.0),
        default=0.0,
    )
    srv_time_fn = getattr(ctx.store, "server_time", None)
    srv_hdr_time = float(srv_time_fn() or 0.0) if callable(srv_time_fn) else 0.0
    server_now = max(max_updated, srv_hdr_time)

    legacy_entry = None
    live_peers: list[dict] = []
    expired_peers: list[dict] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        upd = float(entry.get("updated") or 0.0)
        age = max(0.0, server_now - upd) if (server_now > 0.0 and upd > 0.0) else 0.0
        if name == RPM_WINDOW_DOC:
            if upd == 0.0 or server_now == 0.0 or age <= RPM_SHARD_LIVE_SECONDS:
                legacy_entry = entry
            continue
        if not _is_rpm_shard_name(name) or name == own_name:
            continue
        if server_now > 0.0 and upd > 0.0 and age >= RPM_SHARD_DELETE_AGE_SECONDS:
            expired_peers.append(entry)
        elif upd == 0.0 or server_now == 0.0 or age <= RPM_SHARD_LIVE_SECONDS:
            live_peers.append(entry)

    live_peers.sort(key=lambda e: (-float(e.get("updated") or 0.0), str(e.get("name") or "")))
    omitted = 0
    if len(live_peers) > cap:
        omitted = len(live_peers) - cap
        now_m = time.monotonic()
        should_warn = (
            tracker is None
            or tracker._rpm_cap_warn_at is None  # pylint: disable=protected-access
            or (now_m - tracker._rpm_cap_warn_at) >= 60.0  # pylint: disable=protected-access
        )
        if should_warn:
            if tracker is not None:
                tracker._rpm_cap_warn_at = now_m  # pylint: disable=protected-access
            LOG.warning("rpm_tpm_window live shard count (%d) exceeds read cap (%d); reading %d most-recent shards (%d omitted)",
                        len(live_peers), cap, cap, omitted)
        live_peers = live_peers[:cap]

    to_read = list(live_peers)
    if legacy_entry is not None:
        to_read.append(legacy_entry)

    load_at_gen = getattr(ctx.store, "load_at_generation", None)
    read_errors: list[tuple[str, Exception]] = []
    err_lock = threading.Lock()

    def _read_one(entry: dict) -> dict | None:
        name = str(entry.get("name") or "")
        gen = int(entry.get("generation") or 0)
        last_err: Exception | None = None
        for attempt in range(2):
            try:
                if attempt == 0 and callable(load_at_gen):
                    try:
                        doc, _ = load_at_gen(name, gen, copy_doc=False)
                    except TypeError:
                        doc, _ = load_at_gen(name, gen)
                else:
                    doc, _ = ctx.store.load(name, fresh=True)
                return doc if isinstance(doc, dict) else None
            except (StoreError, GcpError) as err:
                last_err = err
                if attempt == 0:
                    time.sleep(0.05)
        if last_err is not None:
            with err_lock:
                read_errors.append((name, last_err))
        return None

    if not to_read:
        peer_docs: list[dict | None] = []
    elif len(to_read) == 1:
        peer_docs = [_read_one(to_read[0])]
    else:
        workers = min(RPM_SHARD_READ_WORKERS, len(to_read))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            peer_docs = list(ex.map(_read_one, to_read))

    if to_read and len(read_errors) == len(to_read):
        raise read_errors[0][1]
    if read_errors:
        sample = ", ".join(n for n, _ in read_errors[:4])
        LOG.warning("rpm_tpm_window partial read: %d of %d peer shard(s) unreadable after retry (%s); "
                    "counts may be understated until next flush or scheduled evaluation",
                    len(read_errors), len(to_read), sample)

    docs: list[dict] = []
    if isinstance(own_doc, dict):
        docs.append(own_doc)
    for d in peer_docs:
        if isinstance(d, dict):
            docs.append(d)
    # Use authoritative GCS server-time anchor (when available on GcsBackend) for merge cutoff too so a skewed local
    # clock or forged future timestamp cannot drop live events during peer reads (G2E5-01), without clobbering mocked
    # historical timestamps on MemoryBackend/FileBackend where `store.server_time()` is 0.0.
    local_cutoff = _epoch(now) - RPM_WINDOW_TTL_SECONDS
    cutoff = (
        (srv_hdr_time - RPM_WINDOW_TTL_SECONDS)
        if (srv_hdr_time > 0.0 and abs(srv_hdr_time - _epoch(now)) <= 3600.0)
        else local_cutoff
    )
    merged = _merge_rpm_docs(docs, cutoff, people=people)
    if read_errors:
        merged["incomplete_peers"] = len(read_errors)
    if omitted:
        merged["omitted_peers"] = omitted

    if run_gc and expired_peers:
        now_m = time.monotonic()
        due = (
            force_gc
            or tracker is None
            or tracker._rpm_last_gc is None  # pylint: disable=protected-access
            or (now_m - tracker._rpm_last_gc) >= RPM_SHARD_GC_INTERVAL_SECONDS  # pylint: disable=protected-access
        )
        if due:
            if tracker is not None:
                tracker._rpm_last_gc = now_m  # pylint: disable=protected-access
            _gc_expired_rpm_shards(ctx.store, expired_peers, own_doc_name=own_name)
    return merged


def _rpm_clock_anchor(ctx, now: dt.datetime) -> tuple[float, float]:
    """Returns `(anchor_epoch, max_event_epoch)` anchored on storage server time (never untrusted event timestamps).

    Uses authoritative GCS server time (`store.server_time()`) whenever available and within 1 hour of `now`
    (covering +/-10 min local clock skew while preserving historical mocked-clock unit tests), otherwise falls back
    to `_epoch(now)`. Every event timestamp is clamped to at most `anchor_epoch + RPM_FUTURE_SKEW_SECONDS` (60 s)
    before it can affect reference time or pruning so a forged future event can NEVER clear other users' counts
    (G2E5-01)."""
    local_epoch = _epoch(now)
    srv_fn = getattr(ctx.store, "server_time", None)
    srv_t = float(srv_fn() or 0.0) if callable(srv_fn) else 0.0
    anchor = srv_t if (srv_t > 0.0 and abs(srv_t - local_epoch) <= 3600.0) else local_epoch
    return anchor, anchor + RPM_FUTURE_SKEW_SECONDS


def _flush_own_rpm_shard(ctx, shard_name: str, instance_id: str,
                         pending: dict[str, tuple[str, dict]], now: dt.datetime) -> dict:
    """Flushes `pending` items into this instance's owner-only shard (`rpm_tpm_window_<instance_id>`).

    Anchors pruning on authoritative server time (or local `now` on non-GCS backends) and clamps any future-dated
    event timestamp to `anchor + RPM_FUTURE_SKEW_SECONDS` (60 s) so an unconfirmed future event can never clear
    or drop other users' counts (G2E5-01), while still encoding in compact v2 string-table list form (G2E4-03)."""
    snap_holder: dict = {"doc": {}}

    def _mutate(doc: dict) -> dict:
        # Compute anchor INSIDE `_mutate` so `store.load` (and any GCS Date header) has already updated server_time.
        ref_epoch, max_event_t = _rpm_clock_anchor(ctx, now)
        cutoff = ref_epoch - RPM_WINDOW_TTL_SECONDS
        cutoff_sec = int(math.floor(cutoff))
        prev_table = doc.get("t") if isinstance(doc.get("t"), list) else None
        users = doc.get("u") if isinstance(doc.get("u"), dict) else {}
        buckets = doc.get("b") if isinstance(doc.get("b"), dict) else {}
        clean_u: dict[str, dict[str, dict]] = {}
        for who, evs in users.items():
            if not isinstance(evs, dict):
                continue
            kept: dict[str, dict] = {}
            for k, raw_v in evs.items():
                v = _unpack_rpm_event(k, raw_v, prev_table)
                if v is not None and float(v.get("t") or 0.0) >= cutoff:
                    kept[k] = v
            if kept:
                clean_u[who] = kept
        clean_b: dict[str, dict] = {}
        for who, pb in buckets.items():
            if not isinstance(pb, dict):
                continue
            kept_b = {}
            for bk, vals in pb.items():
                try:
                    sec = int(str(bk).split("|", 1)[0])
                except ValueError:
                    continue
                if sec + 1 >= cutoff_sec and isinstance(vals, list) and len(vals) >= 2 and int(vals[0] or 0) > 0:
                    kept_b[bk] = vals
            if kept_b:
                clean_b[who] = kept_b
        for key, (who, encoded) in pending.items():
            item_t = float(encoded.get("t") or 0.0)
            if item_t < cutoff:
                continue
            if item_t > max_event_t:
                encoded = dict(encoded, t=max_event_t)
            pe = clean_u.setdefault(who, {})
            if key not in pe:
                pe[key] = encoded
            if len(pe) > RPM_WINDOW_MAX_PER_USER:
                order = sorted(pe.items(), key=lambda kv: (float(kv[1].get("t") or 0), kv[0]))
                for old_k, old_v in order[:len(pe) - RPM_WINDOW_MAX_PER_USER]:
                    del pe[old_k]
                    _roll_into_bucket(clean_b, who, old_v)
        total_events = sum(len(evs) for evs in clean_u.values())
        if total_events > RPM_WINDOW_MAX_EVENTS:
            all_refs = [(float(v.get("t") or 0), who, k) for who, evs in clean_u.items() for k, v in evs.items()]
            all_refs.sort()
            for _, who, old_k in all_refs[:total_events - RPM_WINDOW_MAX_EVENTS]:
                old_v = clean_u[who].pop(old_k)
                _roll_into_bucket(clean_b, who, old_v)
                if not clean_u[who]:
                    del clean_u[who]
        str_table: list[str] = []
        str_idx: dict[str, int] = {}
        packed_u: dict[str, dict[str, list]] = {}
        for who, evs in clean_u.items():
            packed_u[who] = {k: _pack_rpm_event(k, v, str_table, str_idx) for k, v in evs.items()}
        doc.clear()
        doc["v"] = 2
        doc["inst"] = instance_id
        doc["updated_at"] = ref_epoch
        doc["t"] = str_table
        doc["u"] = packed_u
        if clean_b:
            doc["b"] = clean_b
        snap_holder["doc"] = {
            "v": 2,
            "inst": instance_id,
            "updated_at": ref_epoch,
            "t": list(str_table),
            "u": {w: dict(e) for w, e in packed_u.items()},
            **({"b": {w: dict(b) for w, b in clean_b.items()}} if clean_b else {}),
        }
        return snap_holder["doc"]

    # Owner-only shard has zero cross-instance contention; cap retries at 3 so a GCS 429/outage fails fast
    # and returns HTTP 429 to Pub/Sub instead of holding a Cloud Run slot for several seconds.
    return ctx.store.mutate(shard_name, _mutate, attempts=3)


def flush_shared_rpm_tpm(ctx=None, now: dt.datetime | None = None, *,
                         tracker: RealtimeTracker | None = None) -> dict | None:
    """Flushes any buffered dirty RPM/TPM items for `tracker` immediately into its owner shard (SIGTERM/atexit)."""
    tr = tracker or TRACKER
    with tr._rpm_cond:  # pylint: disable=protected-access
        use_ctx = ctx or tr._rpm_ctx  # pylint: disable=protected-access
        if use_ctx is None:
            return None
        sid = id(use_ctx.store)
        if tr._rpm_store_id != sid or not tr._rpm_dirty:  # pylint: disable=protected-access
            return tr._rpm_own_doc if tr._rpm_store_id == sid else None  # pylint: disable=protected-access
        if tr._rpm_leader_active:  # pylint: disable=protected-access
            # Wake active group-commit leader immediately and wait for its commit.
            target_batch = tr._rpm_current_batch_id  # pylint: disable=protected-access
            tr._rpm_force_now = True  # pylint: disable=protected-access
            tr._rpm_cond.notify_all()  # pylint: disable=protected-access
            deadline = time.monotonic() + RPM_FLUSH_INTERVAL_SECONDS + 5.0
            while tr._rpm_committed_batch_id < target_batch:  # pylint: disable=protected-access
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                tr._rpm_cond.wait(timeout=rem)  # pylint: disable=protected-access
            return tr._rpm_own_doc  # pylint: disable=protected-access
        tr._rpm_leader_active = True  # pylint: disable=protected-access
        tr._rpm_force_now = False  # pylint: disable=protected-access
        flush_batch_id = tr._rpm_current_batch_id  # pylint: disable=protected-access
        pending = dict(tr._rpm_dirty)  # pylint: disable=protected-access
        tr._rpm_dirty.clear()  # pylint: disable=protected-access
        tr._rpm_current_batch_id += 1  # pylint: disable=protected-access
        use_now = now or tr._rpm_last_now or caps_svc.utcnow()  # pylint: disable=protected-access

    own_doc = None
    err_caught = None
    try:
        own_doc = _flush_own_rpm_shard(use_ctx, tr.rpm_doc_name, tr.instance_id, pending, use_now)
    except Exception as err:  # pylint: disable=broad-except
        err_caught = err
    finally:
        with tr._rpm_cond:  # pylint: disable=protected-access
            if tr._rpm_store_id == sid:  # pylint: disable=protected-access
                tr._rpm_last_flush = time.monotonic()  # pylint: disable=protected-access
                tr._rpm_last_flush_now = use_now  # pylint: disable=protected-access
                if err_caught is None:
                    tr._rpm_own_doc = own_doc  # pylint: disable=protected-access
                    tr._rpm_shared_doc = own_doc  # pylint: disable=protected-access
                    tr._rpm_batch_outcomes[flush_batch_id] = (own_doc, None)  # pylint: disable=protected-access
                else:
                    for k, v in pending.items():
                        tr._rpm_dirty.setdefault(k, v)  # pylint: disable=protected-access
                    tr._rpm_batch_outcomes[flush_batch_id] = (None, err_caught)  # pylint: disable=protected-access
                tr._rpm_committed_batch_id = flush_batch_id  # pylint: disable=protected-access
                for old_bid in [b for b in tr._rpm_batch_outcomes if b < flush_batch_id - 16]:  # pylint: disable=protected-access
                    tr._rpm_batch_outcomes.pop(old_bid, None)  # pylint: disable=protected-access
            tr._rpm_leader_active = False  # pylint: disable=protected-access
            tr._rpm_cond.notify_all()  # pylint: disable=protected-access
    if err_caught is not None:
        raise err_caught
    return own_doc


def flush_all_pending_rpm() -> int:
    """Flushes any in-flight RPM/TPM buffers on every live tracker (called on SIGTERM / atexit)."""
    with _ACTIVE_TRACKERS_LOCK:
        trackers = list(_ACTIVE_TRACKERS)
    flushed = 0
    for tr in trackers:
        tr.close()
        try:
            if flush_shared_rpm_tpm(tracker=tr) is not None:
                flushed += 1
        except Exception as err:  # pylint: disable=broad-except
            LOG.warning("shutdown RPM/TPM flush failed: %s", type(err).__name__)
    return flushed


def _install_shutdown_hooks() -> None:
    atexit.register(flush_all_pending_rpm)
    if threading.current_thread() is not threading.main_thread():
        return
    try:
        prev = signal.getsignal(signal.SIGTERM)
    except (ValueError, OSError):
        return

    def _on_sigterm(signum, frame):
        try:
            flush_all_pending_rpm()
        except Exception:  # pylint: disable=broad-except
            pass
        if callable(prev):
            prev(signum, frame)
        elif prev == signal.SIG_DFL:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            signal.raise_signal(signal.SIGTERM)

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except (ValueError, OSError):
        pass


_install_shutdown_hooks()


def _record_shared_rpm_tpm(ctx, item: dict, now: dt.datetime, *, force_flush: bool = True,
                           tracker: RealtimeTracker | None = None) -> list[dict]:
    """Group-commits `item` into this instance's owner-only shard (`rpm_tpm_window_<instance_id>`) inside the active
    request, then reads all live shards in one list + bounded parallel reads (G2E3-01).

    - Owner-only write paced strictly at <= 1 write per `RPM_FLUSH_INTERVAL_SECONDS` (1.2s, ~0.83 writes/s): zero
      cross-instance write contention and stays below GCS's 1 write/s per-object limit regardless of instance count.
    - Every waiting request stays open inside Cloud Run's allocated request CPU window and is NOT acknowledged until
      its batch is durably persisted; on flush failure, raises so `handle_usage_event` returns HTTP 429 for Pub/Sub
      redelivery without re-queuing failed items or double-counting.
    - Direct callers (`force_flush=True`) bypass the coalesce wait and flush immediately."""
    tr = tracker or TRACKER
    person = item["person"]
    anchor_init, _ = _rpm_clock_anchor(ctx, now)
    encoded = _encode_rpm_item(item)
    sid = id(ctx.store)

    with tr._rpm_cond:  # pylint: disable=protected-access
        if tr._rpm_store_id != sid:  # pylint: disable=protected-access
            tr._rpm_store_id = sid  # pylint: disable=protected-access
            tr._rpm_dirty.clear()  # pylint: disable=protected-access
            tr._rpm_batch_outcomes.clear()  # pylint: disable=protected-access
            tr._rpm_own_doc = {}  # pylint: disable=protected-access
            tr._rpm_shared_doc = {}  # pylint: disable=protected-access
            tr._rpm_last_flush = None  # pylint: disable=protected-access
            tr._rpm_last_flush_now = None  # pylint: disable=protected-access
            tr._rpm_last_gc = None  # pylint: disable=protected-access
            tr._rpm_cap_warn_at = None  # pylint: disable=protected-access
            tr._rpm_leader_active = False  # pylint: disable=protected-access
            tr._rpm_force_now = False  # pylint: disable=protected-access
        already_committed = (
            not force_flush
            and item["key"] in ((tr._rpm_own_doc.get("u") or {}).get(person) or {})  # pylint: disable=protected-access
            and not tr._rpm_dirty  # pylint: disable=protected-access
        )
        if already_committed:
            own_snap = tr._rpm_own_doc  # pylint: disable=protected-access
        else:
            tr._rpm_dirty[item["key"]] = (person, encoded)  # pylint: disable=protected-access
            tr._rpm_ctx = ctx.child()  # pylint: disable=protected-access
            tr._rpm_last_now = now  # pylint: disable=protected-access
            my_batch = tr._rpm_current_batch_id  # pylint: disable=protected-access
            if force_flush:
                tr._rpm_force_now = True  # pylint: disable=protected-access
                tr._rpm_cond.notify_all()  # pylint: disable=protected-access
    if already_committed:
        ref_dt = dt.datetime.fromtimestamp(anchor_init, tz=dt.timezone.utc)
        merged = load_shared_rpm_window(
            ctx, ref_dt, tracker=tr, own_doc=own_snap, run_gc=True, people={person},
        )
        anchor_after, _ = _rpm_clock_anchor(ctx, now)
        return _decode_shared_window(merged, person, anchor_after - RPM_WINDOW_TTL_SECONDS)

    with tr._rpm_cond:  # pylint: disable=protected-access

        while tr._rpm_committed_batch_id < my_batch:  # pylint: disable=protected-access
            if not tr._rpm_leader_active:  # pylint: disable=protected-access
                tr._rpm_leader_active = True  # pylint: disable=protected-access
                try:
                    # Strictly enforce >= 1.2s between consecutive writes to this instance's shard so a single
                    # instance never exceeds GCS's 1 write/s per-object limit, even under extreme burst concurrency.
                    if not force_flush and not tr._rpm_force_now and tr._rpm_last_flush is not None:  # pylint: disable=protected-access
                        elapsed_mono = time.monotonic() - tr._rpm_last_flush  # pylint: disable=protected-access
                        elapsed_sim = (
                            (now - tr._rpm_last_flush_now).total_seconds()  # pylint: disable=protected-access
                            if tr._rpm_last_flush_now is not None else 0.0  # pylint: disable=protected-access
                        )
                        if elapsed_sim < 10.0 and elapsed_mono < RPM_FLUSH_INTERVAL_SECONDS:
                            deadline = tr._rpm_last_flush + RPM_FLUSH_INTERVAL_SECONDS  # pylint: disable=protected-access
                            while not tr._rpm_force_now:  # pylint: disable=protected-access
                                rem = deadline - time.monotonic()
                                if rem <= 0:
                                    break
                                tr._rpm_cond.wait(timeout=rem)  # pylint: disable=protected-access
                    flush_batch_id = tr._rpm_current_batch_id  # pylint: disable=protected-access
                    pending = dict(tr._rpm_dirty)  # pylint: disable=protected-access
                    tr._rpm_dirty.clear()  # pylint: disable=protected-access
                    tr._rpm_current_batch_id += 1  # pylint: disable=protected-access
                    tr._rpm_force_now = False  # pylint: disable=protected-access
                    flush_now = tr._rpm_last_now or now  # pylint: disable=protected-access
                except Exception:
                    tr._rpm_leader_active = False  # pylint: disable=protected-access
                    tr._rpm_cond.notify_all()  # pylint: disable=protected-access
                    raise

                if not pending:
                    tr._rpm_committed_batch_id = max(tr._rpm_committed_batch_id, flush_batch_id)  # pylint: disable=protected-access
                    tr._rpm_batch_outcomes[flush_batch_id] = (tr._rpm_own_doc, None)  # pylint: disable=protected-access
                    tr._rpm_leader_active = False  # pylint: disable=protected-access
                    tr._rpm_cond.notify_all()  # pylint: disable=protected-access
                    continue

                # Release condition lock across GCS I/O so newly arriving requests join the NEXT batch cleanly.
                tr._rpm_cond.release()  # pylint: disable=protected-access
                own_doc = None
                shared_doc = None
                err_caught = None
                write_done_mono = None
                batch_people = {p for p, _ in pending.values()}
                try:
                    own_doc = _flush_own_rpm_shard(ctx, tr.rpm_doc_name, tr.instance_id, pending, flush_now)
                    write_done_mono = time.monotonic()
                    batch_anchor, _ = _rpm_clock_anchor(ctx, flush_now)
                    batch_ref_dt = dt.datetime.fromtimestamp(batch_anchor, tz=dt.timezone.utc)
                    shared_doc = load_shared_rpm_window(
                        ctx, batch_ref_dt, tracker=tr, own_doc=own_doc, run_gc=True, people=batch_people,
                    )
                except Exception as err:  # pylint: disable=broad-except
                    err_caught = err
                    if write_done_mono is None:
                        write_done_mono = time.monotonic()
                finally:
                    tr._rpm_cond.acquire()  # pylint: disable=protected-access
                    if tr._rpm_store_id == sid:  # pylint: disable=protected-access
                        tr._rpm_last_flush = write_done_mono  # pylint: disable=protected-access
                        tr._rpm_last_flush_now = flush_now  # pylint: disable=protected-access
                        if own_doc is not None:
                            tr._rpm_own_doc = own_doc  # pylint: disable=protected-access
                        if err_caught is None:
                            tr._rpm_batch_outcomes[flush_batch_id] = (shared_doc, None)  # pylint: disable=protected-access
                        else:
                            # Do NOT re-queue failed batch items: callers receive HTTP 429 so Pub/Sub redelivers
                            # cleanly without ghost writes or double-counting.
                            tr._rpm_batch_outcomes[flush_batch_id] = (None, err_caught)  # pylint: disable=protected-access
                        tr._rpm_committed_batch_id = flush_batch_id  # pylint: disable=protected-access
                        for old_bid in [b for b in tr._rpm_batch_outcomes if b < flush_batch_id - 4]:  # pylint: disable=protected-access
                            tr._rpm_batch_outcomes.pop(old_bid, None)  # pylint: disable=protected-access
                    tr._rpm_leader_active = False  # pylint: disable=protected-access
                    tr._rpm_cond.notify_all()  # pylint: disable=protected-access
            else:
                tr._rpm_cond.wait(timeout=RPM_FLUSH_INTERVAL_SECONDS + 5.0)  # pylint: disable=protected-access

        doc_out, err_out = tr._rpm_batch_outcomes.get(my_batch, (tr._rpm_own_doc, None))  # pylint: disable=protected-access

    if err_out is not None:
        raise err_out
    final_anchor, _ = _rpm_clock_anchor(ctx, now)
    return _decode_shared_window(doc_out or {}, person, final_anchor - RPM_WINDOW_TTL_SECONDS)


def _merge_recent_items(shared_items: list[dict], local_items: list[dict], current: dict) -> list[dict]:
    by_key: dict[str, dict] = {}
    for it in shared_items:
        by_key[it["key"]] = it
    for it in local_items:
        by_key[it["key"]] = it
    by_key.setdefault(current["key"], current)
    return list(by_key.values())


def _combine_cost(base_cost_raw, added_cost, pricing) -> float | None:
    """Combines snapshot cost with unseen push delta; uses `added_cost` as a lower bound when base is None."""
    if base_cost_raw is not None:
        return round(float(base_cost_raw) + float(added_cost or 0.0), 6)
    if pricing is not None and pricing.configured and added_cost is not None:
        return round(float(added_cost), 6)
    return None


def _apply_unseen_cost_lower_bound(checks: list, unseen_items: list[dict], pricing) -> None:
    """When a cost check is None (e.g. snapshot held only unpriced tokens), substitute priced unseen delta lower bound."""
    if pricing is None or not pricing.configured:
        return
    for c in checks:
        if c.dimension != "cost_cap" or c.value is not None:
            continue
        subset = [
            it for it in unseen_items
            if (it.get("surface") or "antigravity") in c.metered
            and (c.scope == limits.ALL or (it.get("project") or "").strip().lower() == c.scope)
        ]
        if not subset:
            continue
        sub_cost, _ = pricing_svc.estimate_cost(_aggregate_items(subset), pricing)
        if sub_cost is not None:
            c.value = round(float(sub_cost), 6)
            c.over = c.value >= float(c.limit)


def reset():
    global TRACKER  # pylint: disable=global-statement
    try:
        TRACKER.close()
    except Exception:  # pylint: disable=broad-except
        pass
    TRACKER = RealtimeTracker()


def _ack(action: str, **extra) -> dict:
    return dict({"acknowledged": True, "action": action}, **extra)


def _last_counted(usage_res, person: str, surface: str, project: str | None = None):
    if usage_res is None:
        return None
    rec = usage_res.users.get(person) or {}
    seen_at = rec.get("seen_at") or {}
    if project is not None:
        where = (project, surface)
        if where in seen_at:
            return seen_at[where]
        if seen_at:
            return None
    elif seen_at:
        surf_times = [ts for (_, s), ts in seen_at.items() if s == surface and ts is not None]
        return max(surf_times) if surf_times else None
    if not (rec.get("by_surface") or {}).get(surface):
        return None
    return rec.get("last_active")


def _usd_fx_rate(ctx, policy: dict, code: str, pricing=None) -> float | None:
    if code == "USD":
        return 1.0
    if pricing is not None and (pricing.currency or "").upper() == code:
        tbl = getattr(pricing, "table", None)
        rate = ((tbl.fx or {}) if tbl else {}).get("rate")
        if isinstance(rate, (int, float)) and not isinstance(rate, bool) and math.isfinite(rate) and rate > 0:
            return float(rate)
    pdoc, _ = ctx.store.load("pricing")
    fx_doc = dict_field(pdoc, "fx", doc_name="pricing")
    rates_doc = dict_field(fx_doc, "rates", doc_name="pricing")
    raw_item = rates_doc.get(code)
    item = raw_item if isinstance(raw_item, dict) else {}
    r_doc = item.get("rate")
    if isinstance(r_doc, (int, float)) and not isinstance(r_doc, bool) and math.isfinite(r_doc) and r_doc > 0:
        return float(r_doc)
    tbl = pricing_svc.resolve_pricing(ctx, dict(policy, currency=code, pricing_source="auto")).table
    rate = ((tbl.fx or {}) if tbl else {}).get("rate")
    if isinstance(rate, (int, float)) and not isinstance(rate, bool) and math.isfinite(rate) and rate > 0:
        return float(rate)
    return None


def _pool_services(pool: dict, policy: dict) -> set:
    rule = pool.get("rule") or {}
    own = rule.get("metered_services")
    return set(own if own is not None else policy.get("metered_surfaces") or usage_svc.config.VALID_SERVICES) | \
        limits.rule_metered(rule)


def _exact_checks(person: str, eff: dict, unseen_items: list[dict], *, policy: dict, pricing, metering, mode: str) -> list:
    """Every limit of one identity, measured on the snapshot plus the entries that arrived after it."""
    merged = usage_svc.UsageResult("event")
    base = usage_svc.UsageResult("snapshot")
    base.users[person] = metering.full_record(person)
    merged.merge(base)
    for it in unseen_items:
        merged.add_counts(person, it.get("counts") or usage_svc.token_counts(
            prompt=it.get("input_tokens", 0), cand=it.get("output_tokens", 0), cached=it.get("cached_tokens", 0),
            total=it.get("total_tokens", 0)), surface=it.get("surface") or "antigravity", project=it.get("project"),
                          model=it["model"], publisher=it.get("publisher"), ts=it.get("ts"))
    record = merged.users[person]
    checks = caps_svc.evaluate_checks(eff, record, set(record.get("by_project") or {}) - {"unknown"}, mode=mode,
                                      policy=policy, pricing=pricing, metering=metering)["checks"]
    _apply_unseen_cost_lower_bound(checks, unseen_items, pricing)
    return checks


def _pool_exact_checks(gid: str, pool: dict, pool_unseen: list[dict], *, policy: dict, pricing, metering,
                       mode: str) -> list:
    """Evaluates every shared-pool check (including `service_caps`) on pooled snapshot usage plus unseen events."""
    pooled = usage_svc.UsageResult("pool")
    for member in pool.get("members") or ():
        one = usage_svc.UsageResult("member")
        one.users[gid] = metering.full_record(member)
        pooled.merge(one)
    for it in pool_unseen:
        pooled.add_counts(
            gid,
            it.get("counts") or usage_svc.token_counts(
                prompt=it.get("input_tokens", 0), cand=it.get("output_tokens", 0),
                cached=it.get("cached_tokens", 0), total=it.get("total_tokens", 0)),
            surface=it.get("surface") or "antigravity", project=it.get("project"),
            model=it["model"], publisher=it.get("publisher"), ts=it.get("ts"),
        )
    record = pooled.users.get(gid) or usage_svc.slice_user(None, ())
    rule = pool.get("rule") or {}
    eff = limits.merge_chain([("pool:" + gid, rule)], defaults={}, default_action=None, default_scope="total",
                             project_defaults={})
    checks = limits.build_checks(
        eff, set(record.get("by_project") or {}) - {"unknown"}, {},
        mode=mode, metered=metering.metered, default_services=policy.get("default_block_services"),
    )
    limits.run_checks(checks, record, slice_user=usage_svc.slice_user,
                      cost_of=lambda r: pricing_svc.estimate_cost(r, pricing))
    for c in checks:
        if not metering.ok(c.metered):
            c.value = c.over = None
    _apply_unseen_cost_lower_bound(checks, pool_unseen, pricing)
    return checks


def confirm_items(ctx, items: list[dict], normalize, *,
                  tracker: RealtimeTracker | None = None,
                  now: dt.datetime | None = None) -> dict:
    """Reads the pushed entries back from Cloud Logging; returns {key: item normalized from the stored entry}.

    An item is confirmed when Cloud Logging holds an entry with its `insertId` in the same log of the same managed
    project, and that entry is an inference entry of the same person. The returned item carries the stored entry's
    model, project and token counts: what the push said about them is not used. Items without a usable `insertId`, or
    that Cloud Logging does not return, are simply absent from the result. Raises ConfirmUnavailable when the comparison
    itself could not be made."""
    tr = tracker or TRACKER
    now_dt = now or caps_svc.utcnow()
    with tr._confirm_lock:  # pylint: disable=protected-access
        out: dict = {}
        groups: dict = {}
        people_checked: set[str] = set()
        for it in items:
            if it.get("confirmed"):
                out[it["key"]] = it
                continue
            cached = tr.get_confirmed(it)
            if cached is not None:
                out[it["key"]] = cached
                continue
            iid = str(it.get("insert_id") or "")
            if not iid or it.get("key") != iid or not _INSERT_ID_RE.fullmatch(iid):
                continue
            if it.get("log_project") not in ctx.all_projects or not it.get("log_id"):
                continue
            if it.get("person"):
                people_checked.add(it["person"])
            groups.setdefault((it["log_project"], it["log_id"]), {})[iid] = it
        if not groups:
            return out
        primary_key = str(items[0].get("key") or "") if items else ""
        if len(people_checked) == 1:
            only_person = next(iter(people_checked))
            if tr.confirm_miss_active(only_person, now_dt, primary_key=primary_key):
                return out
        if sum(len(g) for g in groups.values()) > CONFIRM_MAX_ITEMS:
            raise ConfirmUnavailable("too_many_entries")
        for (project, log_id), wanted in sorted(groups.items()):
            log_name = "projects/%s/logs/%s" % (project, urllib.parse.quote(urllib.parse.unquote(log_id), safe=""))
            ids = sorted(wanted)
            for pos in range(0, len(ids), CONFIRM_CHUNK):
                chunk = ids[pos:pos + CONFIRM_CHUNK]
                times = [wanted[i]["ts"] for i in chunk]
                flt = 'logName="%s" AND insertId=(%s) AND timestamp>="%s" AND timestamp<="%s"' % (
                    log_name, " OR ".join('"%s"' % i for i in chunk),
                    iso(min(times) - CONFIRM_SLACK), iso(max(times) + CONFIRM_SLACK))
                if not tr.take_confirm_read():
                    raise ConfirmUnavailable("read_budget")
                try:
                    data = ctx.rest("POST", "%s/entries:list" % usage_svc.LOGGING_V2, timeout=20, json_body={
                        "resourceNames": ["projects/%s" % project], "filter": flt, "pageSize": 1000})
                except GcpError as err:
                    raise ConfirmUnavailable("logging_%s" % (err.kind or "error")) from err
                for entry in (data or {}).get("entries") or []:
                    if not isinstance(entry, dict) or entry.get("logName") != log_name:
                        continue
                    pushed = wanted.get(str(entry.get("insertId") or ""))
                    if pushed is None or pushed["key"] in out:
                        continue
                    real = normalize(entry)
                    if real is None or real["key"] != pushed["key"] or real["person"] != pushed["person"]:
                        continue
                    out[real["key"]] = dict(real, confirmed=True)
                    tr.confirmed(real)
        if len(people_checked) == 1:
            only_person = next(iter(people_checked))
            if not out:
                tr.record_confirm_miss(only_person, now_dt, primary_key=primary_key)
            else:
                tr.clear_confirm_miss(only_person)
        return out


def make_normalizer(ctx, *, include_directory: bool = True):
    """Builds a Cloud Logging entry normalizer shared by `handle_usage_event` and scheduled RPM backstop."""
    caps_cfg = ctx.config.get("caps") or {}
    log_id = caps_cfg.get("inference_log") or usage_svc.DEFAULT_AGY_LOG
    vertex_log = caps_cfg.get("vertex_inference_log") or usage_svc.DEFAULT_VERTEX_LOG
    directory = usage_svc.user_directory(ctx) if include_directory else {}
    long_ctx = int((ctx.config.get("pricing") or {}).get("long_context_threshold_tokens") or 200000)
    header_label = usage_svc.header_label_key(ctx)
    included_values = usage_svc.agy_included_quota_values(ctx)
    agy_ids = usage_svc.agy_origin_ids(ctx)

    def normalize(raw: dict) -> dict | None:
        return entry_usage(raw, log_id, ctx.all_projects, vertex_log_id=vertex_log, header_label=header_label,
                           directory=directory, long_ctx=long_ctx, included_values=included_values, agy_ids=agy_ids)

    return normalize


def handle_usage_event(ctx, *, tracker: RealtimeTracker | None = None) -> dict:
    """POST /v1/internal/usage-event: processes one Pub/Sub push inference log message."""
    if not (ctx.caller.has_scope(INTERNAL_SCOPE) or ctx.caller.has_scope("admin")):
        raise ApiError("forbidden", "Only authorized Pub/Sub OIDC service accounts or admins may post usage events.")
    tr = tracker or TRACKER
    now = caps_svc.utcnow()
    entry = decode_push(ctx.body)
    if entry is None:
        return _ack("ignored", reason="invalid_payload")
    caps_cfg = ctx.config.get("caps") or {}
    log_id = caps_cfg.get("inference_log") or usage_svc.DEFAULT_AGY_LOG
    vertex_log = caps_cfg.get("vertex_inference_log") or usage_svc.DEFAULT_VERTEX_LOG
    directory = usage_svc.user_directory(ctx) if usage_svc.log_id_of(entry.get("logName")) != \
        urllib.parse.unquote(log_id) else {}
    long_ctx = int((ctx.config.get("pricing") or {}).get("long_context_threshold_tokens") or 200000)
    header_label = usage_svc.header_label_key(ctx)
    included_values = usage_svc.agy_included_quota_values(ctx)
    agy_ids = usage_svc.agy_origin_ids(ctx)

    def normalize(raw: dict) -> dict | None:
        return entry_usage(raw, log_id, ctx.all_projects, vertex_log_id=vertex_log, header_label=header_label,
                           directory=directory, long_ctx=long_ctx, included_values=included_values, agy_ids=agy_ids)

    item = normalize(entry)
    if item is None:
        return _ack("ignored", reason="not_matching_inference_entry")

    # Per-user model rules (allow/deny lists, RPM/TPM): evaluated on every event, independent of spend caps.
    # For users with active realtime RPM/TPM rules, durably persist to this instance's shard BEFORE acknowledging or
    # recording into local memory; on flush failure return HTTP 429 so Pub/Sub redelivers without losing or
    # double-counting the event (G2E3-01).
    try:
        has_rt = user_model_rules.has_realtime_rules(ctx, item["person"], surface=item["surface"], now=now)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("realtime model rule check lookup failed: %s", type(err).__name__)
        has_rt = False
    shared_recent: list[dict] = []
    if has_rt:
        try:
            shared_recent = _record_shared_rpm_tpm(ctx, item, now, force_flush=False, tracker=tr)
        except Exception as serr:  # pylint: disable=broad-except
            LOG.warning("shared rpm/tpm shard flush failed (%s); returning 429 for Pub/Sub retry",
                        type(serr).__name__)
            raise ApiError(
                "rate_limited",
                "Shared RPM/TPM window flush failed; retry shortly.",
                status=429,
                headers=[("Retry-After", str(RPM_FLUSH_RETRY_AFTER))],
            ) from serr

    first_seen = tr.remember(item, now)

    # A caller that may block users directly (users:write / admin) is taken at its word; the Pub/Sub push identity
    # (internal:pubsub only) is not: its entries are read back from Cloud Logging before anybody is suspended.
    confirm = (None if ctx.caller.has_scope("users:write")
               else (lambda its: confirm_items(ctx, its, normalize, tracker=tr, now=now)))
    srv_t = float(getattr(ctx.store, "server_time", lambda: 0.0)() or 0.0)
    ref_now_for_ts = (
        dt.datetime.fromtimestamp(srv_t, tz=dt.timezone.utc)
        if (srv_t > 0.0 and abs(_epoch(now) - srv_t) > 30.0 and abs(srv_t - _epoch(item["ts"])) <= 3600.0)
        else now
    )
    final = ((now - first_seen) >= CONFIRM_GRACE) or ((ref_now_for_ts - item["ts"]) >= CONFIRM_GRACE)
    try:
        recent = tr.unseen(item["person"], None, min(now, item["ts"]) - dt.timedelta(minutes=2), item)
        if has_rt:
            recent = _merge_recent_items(shared_recent, recent, item)
        model_res = user_model_rules.check_event(ctx, item, recent, confirm=confirm, final=final)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("model rule check failed: %s", type(err).__name__)
        model_res = None
    if model_res and model_res.get("blocked"):
        tr.drop_snapshot()
        return _ack("model_violation_blocked", violations=len(model_res.get("violations") or []))
    if model_res and model_res.get("pending"):
        # Cloud Logging does not return the entry (yet): let Pub/Sub redeliver instead of suspending on the push alone
        # or dropping the violation. After CONFIRM_GRACE the violation is recorded and notified without a suspension.
        LOG.info("usage event held: model-rule violation not confirmed in Cloud Logging yet (%s)",
                 model_res.get("unverified"))
        raise ApiError("rate_limited", "Usage event not confirmed in Cloud Logging yet; retry shortly.", status=429,
                       headers=[("Retry-After", str(CONFIRM_RETRY_AFTER))])
    if model_res and model_res.get("unverified"):
        LOG.warning("usage event not confirmed in Cloud Logging (%s): model-rule violation recorded without a "
                    "suspension", model_res.get("unverified"))

    try:
        snap = tr.snapshot(ctx, now)
    except (GcpError, ApiError):
        return _ack("ignored", reason="status_unavailable")

    payload = snap["payload"]
    internal = snap["internal"]
    policy = internal["policy"]
    win = internal["window"]
    pricing = internal["pricing"]
    usage_res = internal["usage"]

    person = item["person"]
    users_idx = snap.get("users_by_email")
    if isinstance(users_idx, dict):
        row = users_idx.get(person)
    else:
        row = next((u for u in payload["users"] if u["email"] == person), None)
    prow = next((p for p in (row or {}).get("projects") or [] if p["project"] == item["project"]), None)
    user_blocked_ack: dict | None = None
    if row and row.get("_checks") is not None:
        # Denied per service: being suspended on one service says nothing about the others.
        if item["surface"] in (row.get("blocked_services") or ()):
            user_blocked_ack = _ack("already_" + ("blocked" if row["status"] == "blocked" else "suspended"))
        elif item["surface"] in ((row.get("blocked_projects") or {}).get(item["project"]) or ()):
            user_blocked_ack = _ack("already_" + ("blocked" if row["status"] == "blocked" else "suspended"),
                                    project=item["project"])
    else:
        if row and row["status"] in ("blocked", "suspended") and row.get("status_scope", "all") == "all":
            user_blocked_ack = _ack("already_" + row["status"])
        elif prow and prow["status"] in ("blocked", "suspended"):
            user_blocked_ack = _ack("already_" + prow["status"], project=item["project"])
    # An `allow` rule lifts the person's own limits only. Shared pools (unless the rule exempts them, same test as the
    # enforcement cycle) and the hard cap of the project still apply.
    allowed = bool(row and (row.get("rule") or {}).get("type") == "allow")
    own_rule = ((internal.get("state") or {}).get("_user_rules") or {}).get(person)
    pool_exempt = bool(isinstance(own_rule, dict) and own_rule.get("type") == "allow")

    metering = internal.get("metering")
    eff_limits = caps_svc.resolve_effective_limits(person, internal.get("state") or {}, policy, now=now)
    mode = policy.get("enforcement_mode") or "manual"
    metered_surfaces = set(policy.get("metered_surfaces") or usage_svc.config.VALID_SERVICES)

    def _after_for(who: str, surf: str, proj: str | None):
        measured_apart = metering is not None and surf in metering.extra_services
        return _last_counted(metering.extra if measured_apart else usage_res, who, surf, proj)

    def _unseen_matching(*, since, people=None, surfaces=None, project=None, after_fn=None) -> list[dict]:
        resolve_after = after_fn or _after_for
        if people is not None:
            candidates = tr.items_for_people(people, include_item=item)
        elif project is not None:
            candidates = tr.items_for_project(project, include_item=item)
        else:
            candidates = tr.snapshot_items(include_item=item)
        out: list[dict] = []
        for it in candidates:
            who = it.get("person")
            if people is not None and who not in people:
                continue
            surf = it.get("surface") or "antigravity"
            if surfaces is not None and surf not in surfaces:
                continue
            proj = it.get("project")
            if project is not None and (proj or "").strip().lower() != project:
                continue
            ts = it.get("ts")
            if since is not None and (ts is None or ts < since):
                continue
            after = resolve_after(who, surf, proj)
            if after is not None and (ts is None or ts <= after):
                continue
            out.append(it)
        return out

    unseen_all_person = _unseen_matching(since=win["start"], people={person})
    unseen_items = [it for it in unseen_all_person if (it.get("surface") or "antigravity") in metered_surfaces]
    added = _aggregate_items(unseen_items)
    added_cost, _ = pricing_svc.estimate_cost(added, pricing)

    over_any = False
    over_quiet = False      # some limit is exceeded whose action is notify or review
    thresholds = caps_svc.effective_webhook_thresholds(policy)
    person_ptype = identity.principal_type(person)
    person_matched_gid = (row or {}).get("matched_group_id")
    person_on_limit = (row or {}).get("on_limit") or ("block" if mode == "auto" else "review")
    p_cost_basis, p_pricing_fallback = pricing_svc.pricing_basis(pricing)

    # Identities whose limits use per-rule actions or services, and every service account: the same evaluation the
    # enforcement cycle runs, on the snapshot plus the entries seen since. Skip personal checks when already blocked,
    # while still evaluating shared group pools and project-level hard caps below.
    exact = (user_blocked_ack is None and not allowed and (
        identity.is_service_account(person) or limits.needs_exact(eff_limits)
        or bool(row and row.get("_checks") is not None)))
    if exact:
        checks = [] if protection.of_state(internal.get("state")).reason(person) else _exact_checks(
            person, eff_limits, unseen_all_person, policy=policy, pricing=pricing, metering=metering, mode=mode)
        caps_svc.notify_check_thresholds(ctx, person, checks, thresholds=thresholds,
                                         period_start=win["start_iso"] or "all", currency=pricing.currency,
                                         matched_group_id=person_matched_gid,
                                         cost_basis=p_cost_basis, pricing_fallback=p_pricing_fallback)
        everywhere = set((row or {}).get("blocked_services") or ())
        in_project = (row or {}).get("blocked_projects") or {}
        over_any = any(c.over and c.action == "block"
                       and c.services - everywhere - set(in_project.get(c.scope) or ()) for c in checks)
        over_quiet = any(c.over and c.action != "block" for c in checks)
    # A service outside the global list does not count for people whose limits do not measure it. Project caps have
    # their own service list and are evaluated below in any case.
    personal = user_blocked_ack is None and not allowed and not exact and item["surface"] in metered_surfaces

    # 1) User total cap (cap_scope=total)
    lim = row["limit"] if row else {
        "cost_cap": float(eff_limits["cost_cap"] or 0.0) or None,
        "token_cap": int(eff_limits["token_cap"] or 0) or None,
        "request_cap": int(eff_limits["request_cap"] or 0) or None,
        "currency": pricing.currency,
    }
    if personal and (row or {}).get("cap_scope", eff_limits["scope"]) == "total":
        base_tokens = (row["usage"]["total_tokens"] if row else 0) + added["total_tokens"]
        base_req = (row["usage"]["requests"] if row else 0) + added["requests"]
        base_cost_raw = row["usage"]["estimated_cost"] if row else (0.0 if pricing.configured else None)
        base_cost = _combine_cost(base_cost_raw, added_cost, pricing)
        over, ratio_val, _reasons = caps_svc.cap_check(
            base_tokens, base_req, int(lim.get("token_cap") or 0), int(lim.get("request_cap") or 0),
            base_cost, float(lim.get("cost_cap") or 0.0))
        if ratio_val is not None:
            for thr in thresholds:
                if ratio_val * 100.0 >= thr:
                    webhooks.notify_threshold_once(
                        ctx, email=person, period_start=win["start_iso"] or "all", threshold_pct=thr,
                        utilization_pct=ratio_val * 100.0,
                        usage={"requests": base_req, "total_tokens": base_tokens, "estimated_cost": base_cost},
                        limit=lim, on_limit=person_on_limit, principal_type=person_ptype,
                        matched_group_id=person_matched_gid,
                        cost_basis=p_cost_basis, pricing_fallback=p_pricing_fallback)
        over_any = over_any or bool(over)

    # 2) Cap of the project this request ran in (user assigned to several projects / per-project caps)
    event_project = (item.get("project") or "").strip().lower()
    p_lim = (prow or {}).get("limit")
    if not personal:
        p_lim = None
    elif p_lim is None and event_project:
        src = (eff_limits.get("project_caps") or {}).get(event_project)
        src = src or (eff_limits.get("project_defaults") or {}).get(event_project)
        if src:
            p_lim = {"cost_cap": src.get("cost_cap"), "token_cap": src.get("token_cap"),
                     "request_cap": src.get("request_cap"), "currency": pricing.currency}
        elif (eff_limits.get("scope") or "total") == "per_project":
            p_lim = {"cost_cap": float(eff_limits["cost_cap"] or 0.0) or None,
                     "token_cap": int(eff_limits["token_cap"] or 0) or None,
                     "request_cap": int(eff_limits["request_cap"] or 0) or None, "currency": pricing.currency}
    if p_lim:
        p_items = [it for it in unseen_items if (it.get("project") or "").strip().lower() == event_project]
        p_added = _aggregate_items(p_items)
        p_added_cost, _ = pricing_svc.estimate_cost(p_added, pricing)
        pu = (prow or {}).get("usage") or {"total_tokens": 0, "requests": 0, "estimated_cost": 0.0}
        p_tokens = int(pu.get("total_tokens") or 0) + p_added["total_tokens"]
        p_req = int(pu.get("requests") or 0) + p_added["requests"]
        p_cost_raw = pu.get("estimated_cost") if pu.get("estimated_cost") is not None else (0.0 if pricing.configured else None)
        p_cost = _combine_cost(p_cost_raw, p_added_cost, pricing)
        p_over, p_ratio, _ = caps_svc.cap_check(p_tokens, p_req, int(p_lim.get("token_cap") or 0),
                                                int(p_lim.get("request_cap") or 0), p_cost,
                                                float(p_lim.get("cost_cap") or 0.0))
        if p_ratio is not None:
            for thr in thresholds:
                if p_ratio * 100.0 >= thr:
                    webhooks.notify_threshold_once(
                        ctx, email=person, period_start=win["start_iso"] or "all", threshold_pct=thr,
                        utilization_pct=p_ratio * 100.0,
                        usage={"requests": p_req, "total_tokens": p_tokens, "estimated_cost": p_cost},
                        limit=p_lim, project=event_project, on_limit=person_on_limit,
                        principal_type=person_ptype, matched_group_id=person_matched_gid,
                        cost_basis=p_cost_basis, pricing_fallback=p_pricing_fallback)
        over_any = over_any or bool(p_over)

    # 3) Shared group pools the person belongs to (pooled usage of all members + unseen events of all members)
    raw_pools = (internal.get("state") or {}).get("_group_pools") or {}
    period_s = win["start_iso"] or "all"
    active_ps = {win["start_iso"]} if win.get("start_iso") else None
    pool_wh_events: list[tuple[str, str, dict]] = []
    for gid, pool in sorted((internal.get("group_pools") or {}).items()):
        members = set(pool.get("members") or ())
        if pool_exempt or person not in members:
            continue
        pool_svcs = _pool_services(pool, policy)
        if item["surface"] not in pool_svcs:
            continue
        pool_unseen = _unseen_matching(since=win["start"], people=members, surfaces=pool_svcs)
        pool_added = _aggregate_items(pool_unseen)
        pool_added_cost, _ = pricing_svc.estimate_cost(pool_added, pricing)
        scope = pool.get("scope") or "total"
        # Pools using 1.9+ fields (`service_caps`, per-rule `on_limit`, etc.) are evaluated check-by-check so a
        # `service_caps` check fires accurately and an exceeded `notify` check never triggers enforcement on behalf
        # of an unexceeded `block` check.
        if pool.get("uses_new_fields") and metering is not None:
            p_checks = _pool_exact_checks(gid, pool, pool_unseen, policy=policy, pricing=pricing,
                                          metering=metering, mode=mode)
            pool_wh_events.extend(caps_svc.collect_group_pool_threshold_events(
                gid, pool, thresholds=thresholds, period_start=period_s, trigger="usage_event",
                project_filter=event_project or None, checks_override=p_checks,
            ))
            over_any = over_any or any(c.over and c.action == "block" for c in p_checks)
            over_quiet = over_quiet or any(c.over and c.action != "block" for c in p_checks)
            continue

        # Legacy pools (no per-check fields): follow global `enforcement_mode` (or pre-evaluated checks if metering absent).
        if pool.get("uses_new_fields"):
            p_checks = list(pool.get("checks") or ())
            over_any = over_any or any(c.over and c.action == "block" for c in p_checks)
            over_quiet = over_quiet or any(c.over and c.action != "block" for c in p_checks)
            continue
        pool_blocks = mode == "auto"
        tot_ratio_ov: float | None = None
        tot_usage_ov: dict | None = None
        if scope == "total":
            g_lim = pool.get("limit") or {}
            g_tokens = int((pool.get("usage") or {}).get("total_tokens") or 0) + pool_added["total_tokens"]
            g_req = int((pool.get("usage") or {}).get("requests") or 0) + pool_added["requests"]
            g_cost_raw = (pool.get("usage") or {}).get("estimated_cost")
            g_cost = _combine_cost(g_cost_raw, pool_added_cost, pricing)
            g_over, g_ratio, _ = caps_svc.cap_check(
                g_tokens, g_req,
                int(g_lim.get("token_cap") or 0), int(g_lim.get("request_cap") or 0), g_cost,
                float(g_lim.get("cost_cap") or 0.0))
            tot_ratio_ov = g_ratio
            tot_usage_ov = {"requests": g_req, "total_tokens": g_tokens, "estimated_cost": g_cost}
            over_any = over_any or bool(g_over and pool_blocks)
            over_quiet = over_quiet or bool(g_over and not pool_blocks)

        # Per-project shared group pools (`scope == "per_project"` or explicit `project_caps`)
        proj_overrides: dict[str, dict] = {}
        if event_project:
            p_pool_row = next((pr for pr in (pool.get("projects") or []) if pr.get("project") == event_project), None)
            gp_lim = (p_pool_row or {}).get("limit")
            if gp_lim is None:
                raw_rule = raw_pools.get(gid) or {}
                gp_lim = (raw_rule.get("project_caps") or {}).get(event_project)
                if gp_lim is None and scope == "per_project":
                    gp_lim = pool.get("limit") or {}
            if gp_lim and any(float(gp_lim.get(k) or 0) > 0 for k in ("cost_cap", "token_cap", "request_cap")):
                p_items = [it for it in pool_unseen if (it.get("project") or "").strip().lower() == event_project]
                p_added = _aggregate_items(p_items)
                p_added_cost, _ = pricing_svc.estimate_cost(p_added, pricing)
                gp_tokens = int((p_pool_row or {}).get("total_tokens") or 0) + p_added["total_tokens"]
                gp_req = int((p_pool_row or {}).get("requests") or 0) + p_added["requests"]
                gp_cost_raw = ((p_pool_row or {}).get("estimated_cost")
                               if (p_pool_row is not None and p_pool_row.get("estimated_cost") is not None)
                               else (0.0 if pricing.configured else None))
                gp_cost = _combine_cost(gp_cost_raw, p_added_cost, pricing)
                gp_over, gp_ratio, _ = caps_svc.cap_check(
                    gp_tokens, gp_req,
                    int(gp_lim.get("token_cap") or 0), int(gp_lim.get("request_cap") or 0),
                    gp_cost, float(gp_lim.get("cost_cap") or 0.0))
                proj_overrides[event_project] = {
                    "ratio": gp_ratio,
                    "usage": {"requests": gp_req, "total_tokens": gp_tokens, "estimated_cost": gp_cost},
                    "limit": gp_lim,
                }
                over_any = over_any or bool(gp_over and pool_blocks)
                over_quiet = over_quiet or bool(gp_over and not pool_blocks)
        pool_wh_events.extend(caps_svc.collect_group_pool_threshold_events(
            gid, pool, thresholds=thresholds, period_start=period_s, trigger="usage_event",
            project_filter=event_project or None,
            total_ratio_override=tot_ratio_ov, total_usage_override=tot_usage_ov,
            project_overrides=proj_overrides,
        ))
    if pool_wh_events:
        webhooks.dispatch_batch_once(ctx, pool_wh_events, active_period_starts=active_ps)

    # 4) Project-level monthly AI cap (billing-free log_iam_deny mode)
    from . import spend_caps as spend_caps_svc
    proj_over = False
    if event_project and not spend_caps_svc.billing_budget_mode(ctx.config):
        pdoc, _ = ctx.store.load(spend_caps_svc.PROJECT_CAPS_DOC)
        pcfg = spend_caps_svc.decode_cap(
            dict_field(pdoc, "projects", doc_name=spend_caps_svc.PROJECT_CAPS_DOC).get(event_project)
        )
        pcfg_action = (pcfg.get("action") or "hard_cap") if isinstance(pcfg, dict) else None
        if isinstance(pcfg, dict) and pcfg_action in ("hard_cap", "notify"):
            period, p_start, _ = spend_caps_svc.current_period(ctx, policy, now=now)
            if pcfg.get("lifted_period") != period:
                p_amt, p_cur = spend_caps_svc._cap_amount_currency(pcfg)
                if p_amt is not None:
                    p_svcs = set(spend_caps_svc._cap_services(pcfg))  # pylint: disable=protected-access
                    covered_svcs = ((set(metering.metered) | set(metering.extra_services))
                                    if metering is not None else metered_surfaces)
                    need_fetch = (win.get("start") != p_start) or bool(p_svcs - covered_svcs)
                    if need_fetch:
                        try:
                            u_res = usage_svc.collect_usage(
                                ctx.child(params={"project": event_project}), p_start, now, surfaces=sorted(p_svcs),
                            )
                        except (GcpError, ApiError) as uerr:
                            LOG.warning("project cap usage fetch failed for %s (%s); using push delta only",
                                        event_project, type(uerr).__name__)
                            u_res = None
                        proj_after_fn = (lambda who, surf, proj, _u=u_res: _last_counted(_u, who, surf, proj))
                    else:
                        u_res = internal.get("usage")
                        if metering is not None and metering.extra is not None and (p_svcs - metering.metered):
                            combined_u = usage_svc.UsageResult("project_cap")
                            if u_res is not None:
                                combined_u.merge(u_res)
                            combined_u.merge(metering.extra)
                            u_res = combined_u
                        proj_after_fn = _after_for
                    counters = (spend_caps_svc._project_counters(u_res, {event_project: p_svcs})  # pylint: disable=protected-access
                                if u_res is not None else {})
                    base_spend_raw = spend_caps_svc._project_spend_in_currency(ctx, policy, counters, p_cur).get(event_project, 0.0)
                    base_spend = float(base_spend_raw) if base_spend_raw is not None else 0.0
                    proj_unseen = _aggregate_items(_unseen_matching(since=p_start, surfaces=p_svcs,
                                                                    project=event_project, after_fn=proj_after_fn))
                    pol_cur = (pricing.currency or policy.get("currency") or "USD").upper()
                    if p_cur == pol_cur:
                        ev_cost = float(pricing_svc.estimate_cost(proj_unseen, pricing)[0] or 0.0)
                    else:
                        r_from = _usd_fx_rate(ctx, policy, pol_cur, pricing=pricing)
                        r_to = _usd_fx_rate(ctx, policy, p_cur)
                        if r_from and r_to:
                            ev_cost = float(pricing_svc.estimate_cost(proj_unseen, pricing)[0] or 0.0) * (r_to / r_from)
                        else:
                            LOG.warning("project cap FX rate unavailable for %s (%s -> %s); skipping delta check",
                                        event_project, pol_cur, p_cur)
                            ev_cost = None
                    if ev_cost is not None:
                        tot_proj_spend = base_spend + ev_cost
                        spend_caps_svc._emit_project_cap_thresholds(  # pylint: disable=protected-access
                            ctx, pid=event_project, period=period, start_utc=p_start,
                            amount=p_amt, currency=p_cur, spend=tot_proj_spend,
                            action=pcfg_action, services=p_svcs, policy=policy, lifted=False,
                        )
                        if pcfg_action == "hard_cap" and tot_proj_spend >= p_amt:
                            proj_over = True
                            over_any = True
                        elif pcfg_action == "notify" and tot_proj_spend >= p_amt:
                            over_quiet = True

    if not over_any:
        if user_blocked_ack is not None:
            return user_blocked_ack
        if over_quiet:
            return _ack("over_cap_manual_mode" if mode != "auto" and not exact else "over_cap_alert_only")
        return _ack("allowed" if allowed else "under_cap")
    if mode != "auto" and not proj_over and not exact:
        return _ack("over_cap_manual_mode")
    if (policy.get("enforcement_backend") or "iam_deny") == "notify_only":
        if proj_over:
            spend_caps_svc.enforce_project_caps(ctx, trigger="usage_event", use_job_if_configured=False,
                                                projects_filter=[event_project])
        return _ack("over_cap_notify_only")

    with tr.run_lock:
        if tr.last_trigger is not None and (now - tr.last_trigger) < MIN_TRIGGER_INTERVAL:
            # Intended back-pressure, not a server fault: 429 makes Pub/Sub push redeliver with backoff while Cloud Run
            # logs it as a 4xx WARNING (a 503 is logged as ERROR and trips customers' 5xx alert policies).
            wait = max(1, int((MIN_TRIGGER_INTERVAL - (now - tr.last_trigger)).total_seconds() + 0.999))
            raise ApiError("rate_limited", "Enforcement throttle active; retry shortly.", status=429,
                           headers=[("Retry-After", str(wait))])
        tr.last_trigger = now
        res = caps_svc.enforce_cycle(ctx, trigger="usage_event", dry_run=False, use_job_if_configured=True)
        if res.get("result") == "coalesced":
            # Another cycle holds the lease (and `enforcer_rerun` has been marked once); keep `tr.last_trigger`
            # set so the 30s throttle stays in force and burst traffic does not hammer storage (G2E2-06).
            raise ApiError("rate_limited", "Enforcement cycle already in progress; retry shortly.", status=429,
                           headers=[("Retry-After", "5")])
        if proj_over and res.get("result") != "job_started":
            spend_caps_svc.enforce_project_caps(ctx, trigger="usage_event", use_job_if_configured=True,
                                                projects_filter=[event_project])
        tr.drop_snapshot()
        return _ack("enforcement_triggered", enforcement_result=res.get("result"))
