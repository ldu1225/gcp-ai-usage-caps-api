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

import base64
import binascii
import collections
import datetime as dt
import json
import logging
import math
import re
import threading
import time
import urllib.parse

from .. import identity, timeutil
from ..auth import INTERNAL_SCOPE
from ..gcp import GcpError
from ..httpkit import ApiError
from . import (caps as caps_svc, limits, pricing as pricing_svc, protection, usage as usage_svc, user_model_rules,
               webhooks)
from .base import iso

LOG = logging.getLogger("usage_caps_api.usage_events")

MAX_DATA_CHARS = 60 * 1024
SNAPSHOT_TTL = dt.timedelta(seconds=60)
MIN_TRIGGER_INTERVAL = dt.timedelta(seconds=30)
SEEN_TTL = dt.timedelta(minutes=30)
SEEN_MAX = 20000
# Shared DocStore sliding-window document used only when active user_model_rules define RPM or TPM limits so multiple
# Cloud Run instances share exact 60s counts without adding external runtime dependencies.
RPM_WINDOW_DOC = "rpm_tpm_window"
RPM_WINDOW_TTL_SECONDS = 120.0
RPM_WINDOW_MAX_PER_USER = 1200
RPM_WINDOW_MAX_EVENTS = 5000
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
        entry = json.loads(base64.b64decode(data, validate=True).decode("utf-8"))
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


class RealtimeTracker:
    def __init__(self):
        self.lock = threading.Lock()
        self.snap_lock = threading.Lock()
        self.run_lock = threading.Lock()
        self.seen: collections.OrderedDict = collections.OrderedDict()
        self.snap = None
        self.last_trigger: dt.datetime | None = None
        self.confirm_reads: collections.deque = collections.deque()

    def remember(self, item: dict, now: dt.datetime) -> dt.datetime:
        """Records the item; returns when this instance first saw it (redeliveries keep the first time)."""
        with self.lock:
            if item["key"] not in self.seen:
                self.seen[item["key"]] = dict(item, seen_at=now)
            first = self.seen[item["key"]].get("seen_at") or now
            floor = now - SEEN_TTL
            while self.seen and (len(self.seen) > SEEN_MAX or next(iter(self.seen.values()))["ts"] < floor):
                self.seen.popitem(last=False)
            return first

    def confirmed(self, real: dict):
        """Replaces a pushed item with the one normalized from the entry Cloud Logging returned."""
        with self.lock:
            cur = self.seen.get(real["key"])
            if cur is not None:
                self.seen[real["key"]] = dict(real, seen_at=cur.get("seen_at"), confirmed=True)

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
            items = [it for it in self.seen.values() if it["person"] == person
                     and (surface is None or it.get("surface") == surface)]
        if not any(it["key"] == item["key"] for it in items) and (surface is None or item.get("surface") == surface):
            items.append(item)
        return [it for it in items if (after is None or it["ts"] > after) and (since is None or it["ts"] >= since)]

    def snapshot_items(self, include_item: dict | None = None) -> list[dict]:
        with self.lock:
            items = list(self.seen.values())
        if include_item is not None and not any(it["key"] == include_item["key"] for it in items):
            items.append(include_item)
        return items

    def snapshot(self, ctx, now: dt.datetime, force: bool = False):
        with self.snap_lock:
            if force or self.snap is None or (now - self.snap["at"]) >= SNAPSHOT_TTL:
                payload, internal = caps_svc.compute_caps_status(ctx.child())
                self.snap = {"at": now, "payload": payload, "internal": internal}
            return self.snap

    def drop_snapshot(self):
        with self.snap_lock:
            self.snap = None


TRACKER = RealtimeTracker()


def _epoch(ts: dt.datetime) -> float:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    else:
        ts = ts.astimezone(dt.timezone.utc)
    return round(ts.timestamp(), 6)


def _decode_shared_window(doc: dict, person: str, cutoff: float) -> list[dict]:
    out: list[dict] = []
    uevents = ((doc.get("u") or {}).get(person)) if isinstance(doc.get("u"), dict) else None
    if isinstance(uevents, dict):
        for key, ev in uevents.items():
            if not isinstance(ev, dict):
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


def _record_shared_rpm_tpm(ctx, item: dict, now: dt.datetime) -> list[dict]:
    """Atomically records `item` in `rpm_tpm_window` via CAS `store.mutate`, pruning to the last 120s."""
    person = item["person"]
    cutoff = _epoch(now) - RPM_WINDOW_TTL_SECONDS
    cutoff_sec = int(math.floor(cutoff))
    item_t = _epoch(item["ts"])
    encoded = {
        "t": item_t,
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

    def _mutate(doc: dict) -> list[dict]:
        users = doc.get("u") if isinstance(doc.get("u"), dict) else {}
        buckets = doc.get("b") if isinstance(doc.get("b"), dict) else {}
        clean_u: dict[str, dict] = {}
        for who, evs in users.items():
            if not isinstance(evs, dict):
                continue
            kept = {k: v for k, v in evs.items()
                    if isinstance(v, dict) and isinstance(v.get("t"), (int, float)) and v["t"] >= cutoff}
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
        if item_t >= cutoff:
            pe = clean_u.setdefault(person, {})
            if item["key"] not in pe:
                pe[item["key"]] = encoded
            if len(pe) > RPM_WINDOW_MAX_PER_USER:
                order = sorted(pe.items(), key=lambda kv: (float(kv[1].get("t") or 0), kv[0]))
                for old_k, old_v in order[:len(pe) - RPM_WINDOW_MAX_PER_USER]:
                    del pe[old_k]
                    _roll_into_bucket(clean_b, person, old_v)
        total_events = sum(len(evs) for evs in clean_u.values())
        if total_events > RPM_WINDOW_MAX_EVENTS:
            all_refs = [(float(v.get("t") or 0), who, k) for who, evs in clean_u.items() for k, v in evs.items()]
            all_refs.sort()
            for _, who, old_k in all_refs[:total_events - RPM_WINDOW_MAX_EVENTS]:
                old_v = clean_u[who].pop(old_k)
                _roll_into_bucket(clean_b, who, old_v)
                if not clean_u[who]:
                    del clean_u[who]
        doc.clear()
        doc["v"] = 1
        doc["u"] = clean_u
        if clean_b:
            doc["b"] = clean_b
        return _decode_shared_window(doc, person, cutoff)

    return ctx.store.mutate(RPM_WINDOW_DOC, _mutate)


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
    item = ((pdoc.get("fx") or {}).get("rates") or {}).get(code) or {}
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
                      cost_of=lambda r: pricing_svc.estimate_cost(r, pricing)[0])
    for c in checks:
        if not metering.ok(c.metered):
            c.value = c.over = None
    _apply_unseen_cost_lower_bound(checks, pool_unseen, pricing)
    return checks


def confirm_items(ctx, items: list[dict], normalize) -> dict:
    """Reads the pushed entries back from Cloud Logging; returns {key: item normalized from the stored entry}.

    An item is confirmed when Cloud Logging holds an entry with its `insertId` in the same log of the same managed
    project, and that entry is an inference entry of the same person. The returned item carries the stored entry's
    model, project and token counts: what the push said about them is not used. Items without a usable `insertId`, or
    that Cloud Logging does not return, are simply absent from the result. Raises ConfirmUnavailable when the comparison
    itself could not be made."""
    out: dict = {}
    groups: dict = {}
    for it in items:
        if it.get("confirmed"):
            out[it["key"]] = it
            continue
        iid = str(it.get("insert_id") or "")
        if not iid or it.get("key") != iid or not _INSERT_ID_RE.fullmatch(iid):
            continue
        if it.get("log_project") not in ctx.all_projects or not it.get("log_id"):
            continue
        groups.setdefault((it["log_project"], it["log_id"]), {})[iid] = it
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
            if not TRACKER.take_confirm_read():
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
                TRACKER.confirmed(real)
    return out


def handle_usage_event(ctx) -> dict:
    """POST /v1/internal/usage-event: processes one Pub/Sub push inference log message."""
    if not (ctx.caller.has_scope(INTERNAL_SCOPE) or ctx.caller.has_scope("admin")):
        raise ApiError("forbidden", "Only authorized Pub/Sub OIDC service accounts or admins may post usage events.")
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

    first_seen = TRACKER.remember(item, now)

    # Per-user model rules (allow/deny lists, RPM/TPM): evaluated on every event, independent of spend caps.
    # A caller that may block users directly (users:write / admin) is taken at its word; the Pub/Sub push identity
    # (internal:pubsub only) is not: its entries are read back from Cloud Logging before anybody is suspended.
    confirm = None if ctx.caller.has_scope("users:write") else (lambda its: confirm_items(ctx, its, normalize))
    final = (now - min(first_seen, item["ts"])) >= CONFIRM_GRACE
    try:
        recent = TRACKER.unseen(item["person"], None, now - dt.timedelta(minutes=2), item)
        if user_model_rules.has_realtime_rules(ctx, item["person"], surface=item["surface"], now=now):
            try:
                shared_recent = _record_shared_rpm_tpm(ctx, item, now)
                recent = _merge_recent_items(shared_recent, recent, item)
            except Exception as serr:  # pylint: disable=broad-except
                LOG.warning("shared rpm/tpm window write failed (%s); merging latest snapshot", type(serr).__name__)
                try:
                    sdoc, _ = ctx.store.load(RPM_WINDOW_DOC, fresh=True)
                    recent = _merge_recent_items(
                        _decode_shared_window(sdoc, item["person"], _epoch(now) - RPM_WINDOW_TTL_SECONDS),
                        recent, item,
                    )
                except Exception:  # pylint: disable=broad-except
                    pass
        model_res = user_model_rules.check_event(ctx, item, recent, confirm=confirm, final=final)
    except Exception as err:  # pylint: disable=broad-except
        LOG.warning("model rule check failed: %s", type(err).__name__)
        model_res = None
    if model_res and model_res.get("blocked"):
        TRACKER.drop_snapshot()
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
        snap = TRACKER.snapshot(ctx, now)
    except (GcpError, ApiError):
        return _ack("ignored", reason="status_unavailable")

    payload = snap["payload"]
    internal = snap["internal"]
    policy = internal["policy"]
    win = internal["window"]
    pricing = internal["pricing"]
    usage_res = internal["usage"]

    person = item["person"]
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
    pool_exempt = (isinstance(own_rule, dict) and own_rule.get("type") == "allow"
                   if caps_svc.group_resolution(policy) == "strictest" else allowed)

    metering = internal.get("metering")
    eff_limits = caps_svc.resolve_effective_limits(person, internal.get("state") or {}, policy, now=now)
    mode = policy.get("enforcement_mode") or "manual"
    metered_surfaces = set(policy.get("metered_surfaces") or usage_svc.config.VALID_SERVICES)
    all_seen = TRACKER.snapshot_items(include_item=item)

    def _after_for(who: str, surf: str, proj: str | None):
        measured_apart = metering is not None and surf in metering.extra_services
        return _last_counted(metering.extra if measured_apart else usage_res, who, surf, proj)

    def _unseen_matching(*, since, people=None, surfaces=None, project=None, after_fn=None) -> list[dict]:
        resolve_after = after_fn or _after_for
        out: list[dict] = []
        for it in all_seen:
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
    raw_thresholds = policy.get("webhook_thresholds")
    thresholds = sorted(int(t) for t in ([80, 100] if raw_thresholds is None else raw_thresholds))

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
                                         period_start=win["start_iso"] or "all", currency=pricing.currency)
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
                        limit=lim)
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
                        limit=p_lim, project=event_project)
        over_any = over_any or bool(p_over)

    # 3) Shared group pools the person belongs to (pooled usage of all members + unseen events of all members)
    raw_pools = (internal.get("state") or {}).get("_group_pools") or {}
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
            for c in p_checks:
                if c.ratio is None:
                    continue
                if c.service is not None:
                    for thr in thresholds:
                        if c.ratio * 100.0 >= thr:
                            dkey = ("%s|%s|svc:%s|%s|%d" % (gid, c.scope, c.service, win["start_iso"] or "all", thr)
                                    if c.scope != limits.ALL
                                    else "%s|svc:%s|%s|%d" % (gid, c.service, win["start_iso"] or "all", thr))
                            body = {"group": gid, "service": c.service, "dimension": limits.REASON_OF[c.dimension],
                                    "threshold_pct": thr, "utilization_pct": round(c.ratio * 100, 2),
                                    "value": c.value, "limit": c.limit, "period_start": win["start_iso"],
                                    "trigger": "usage_event"}
                            if c.scope != limits.ALL:
                                body["project"] = c.scope
                            webhooks.notify_once(ctx, dkey,
                                                 "group.cap_exceeded" if thr >= 100 else "group.cap_threshold_reached",
                                                 body)
            tot_ratios = [c.ratio for c in p_checks if c.scope == limits.ALL and c.service is None and c.ratio is not None]
            if tot_ratios:
                g_ratio = max(tot_ratios)
                for thr in thresholds:
                    if g_ratio * 100.0 >= thr:
                        webhooks.notify_once(ctx, "%s|%s|%d" % (gid, win["start_iso"] or "all", thr),
                                             "group.cap_exceeded" if thr >= 100 else "group.cap_threshold_reached",
                                             {"group": gid, "threshold_pct": thr, "utilization_pct": round(g_ratio * 100, 2),
                                              "limit": pool.get("limit") or {}, "period_start": win["start_iso"],
                                              "trigger": "usage_event"})
            if event_project:
                gp_ratios = [c.ratio for c in p_checks
                             if c.scope == event_project and c.service is None and c.ratio is not None]
                if gp_ratios:
                    gp_ratio = max(gp_ratios)
                    p_pool_row = next((pr for pr in (pool.get("projects") or []) if pr.get("project") == event_project), None)
                    for thr in thresholds:
                        if gp_ratio * 100.0 >= thr:
                            webhooks.notify_once(
                                ctx, "%s|%s|%s|%d" % (gid, event_project, win["start_iso"] or "all", thr),
                                "group.cap_exceeded" if thr >= 100 else "group.cap_threshold_reached",
                                {"group": gid, "project": event_project, "threshold_pct": thr,
                                 "utilization_pct": round(gp_ratio * 100, 2),
                                 "limit": (p_pool_row or {}).get("limit") or {},
                                 "period_start": win["start_iso"], "trigger": "usage_event"})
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
        if scope == "total":
            g_lim = pool.get("limit") or {}
            g_cost_raw = (pool.get("usage") or {}).get("estimated_cost")
            g_cost = _combine_cost(g_cost_raw, pool_added_cost, pricing)
            g_over, g_ratio, _ = caps_svc.cap_check(
                int((pool.get("usage") or {}).get("total_tokens") or 0) + pool_added["total_tokens"],
                int((pool.get("usage") or {}).get("requests") or 0) + pool_added["requests"],
                int(g_lim.get("token_cap") or 0), int(g_lim.get("request_cap") or 0), g_cost,
                float(g_lim.get("cost_cap") or 0.0))
            if g_ratio is not None:
                for thr in thresholds:
                    if g_ratio * 100.0 >= thr:
                        webhooks.notify_once(ctx, "%s|%s|%d" % (gid, win["start_iso"] or "all", thr),
                                             "group.cap_exceeded" if thr >= 100 else "group.cap_threshold_reached",
                                             {"group": gid, "threshold_pct": thr, "utilization_pct": round(g_ratio * 100, 2),
                                              "limit": g_lim, "period_start": win["start_iso"], "trigger": "usage_event"})
            over_any = over_any or bool(g_over and pool_blocks)
            over_quiet = over_quiet or bool(g_over and not pool_blocks)

        # Per-project shared group pools (`scope == "per_project"` or explicit `project_caps`)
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
                if gp_ratio is not None:
                    for thr in thresholds:
                        if gp_ratio * 100.0 >= thr:
                            webhooks.notify_once(
                                ctx, "%s|%s|%s|%d" % (gid, event_project, win["start_iso"] or "all", thr),
                                "group.cap_exceeded" if thr >= 100 else "group.cap_threshold_reached",
                                {"group": gid, "project": event_project, "threshold_pct": thr,
                                 "utilization_pct": round(gp_ratio * 100, 2),
                                 "usage": {"requests": gp_req, "total_tokens": gp_tokens, "estimated_cost": gp_cost},
                                 "limit": gp_lim, "period_start": win["start_iso"], "trigger": "usage_event"})
                over_any = over_any or bool(gp_over and pool_blocks)
                over_quiet = over_quiet or bool(gp_over and not pool_blocks)

    # 4) Project-level monthly AI cap (billing-free log_iam_deny mode)
    from . import spend_caps as spend_caps_svc
    proj_over = False
    if event_project and not spend_caps_svc.billing_budget_mode(ctx.config):
        pdoc, _ = ctx.store.load(spend_caps_svc.PROJECT_CAPS_DOC)
        pcfg = spend_caps_svc.decode_cap((pdoc.get("projects") or {}).get(event_project))
        if isinstance(pcfg, dict) and (pcfg.get("action") or "hard_cap") == "hard_cap":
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
                    if ev_cost is not None and base_spend + ev_cost >= p_amt:
                        proj_over = True
                        over_any = True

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

    with TRACKER.run_lock:
        if TRACKER.last_trigger is not None and (now - TRACKER.last_trigger) < MIN_TRIGGER_INTERVAL:
            # Intended back-pressure, not a server fault: 429 makes Pub/Sub push redeliver with backoff while Cloud Run
            # logs it as a 4xx WARNING (a 503 is logged as ERROR and trips customers' 5xx alert policies).
            wait = max(1, int((MIN_TRIGGER_INTERVAL - (now - TRACKER.last_trigger)).total_seconds() + 0.999))
            raise ApiError("rate_limited", "Enforcement throttle active; retry shortly.", status=429,
                           headers=[("Retry-After", str(wait))])
        TRACKER.last_trigger = now
        res = caps_svc.enforce_cycle(ctx, trigger="usage_event", dry_run=False, use_job_if_configured=True)
        if proj_over and res.get("result") != "job_started":
            spend_caps_svc.enforce_project_caps(ctx, trigger="usage_event", use_job_if_configured=True,
                                                projects_filter=[event_project])
        TRACKER.drop_snapshot()
        return _ack("enforcement_triggered", enforcement_result=res.get("result"))
