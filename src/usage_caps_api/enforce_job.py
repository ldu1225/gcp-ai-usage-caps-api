"""Cloud Run Job entrypoint for periodic & event-triggered IAM Deny v2 cap enforcement.

    python -m usage_caps_api.enforce_job [--dry-run] [--trigger scheduler|usage|admin]

Runs as its own dedicated service account (the ONLY identity holding organization-level
`roles/iam.denyAdmin`), evaluates global & per-user spend caps, checks safety gates G1-G7,
applies IAM Deny v2 changes, fires deduplicated webhooks, and prints one PII-free structured
JSON summary line to stdout for Cloud Logging.

Exit codes:
    0  Succeeded (applied, nothing to do, dry run, or degraded telemetry warning)
    1  Failed (safety gate G1/G2 hard abort, IAM change failure, or upstream error; Cloud Run marks execution failed)
    2  Configuration error (workspace unconfigured, invalid arguments, or missing GCS store on Cloud Run Job)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import threading
import time

from . import __version__, auth, config
from .app import App, _configure_logging
from .gcp import GcpError
from .httpkit import ApiError
from .services import base as svc_base, caps

LOG = logging.getLogger("usage_caps_api.enforce_job")

EXIT_OK, EXIT_FAILED, EXIT_CONFIG = 0, 1, 2
TRIGGERS = ("scheduler", "usage", "admin")

# Single-flight lease (WS3-07): every block / unblock starts an Enforcer Job execution, so several used to run at
# once, each planning from its own snapshot and racing on the same deny policies (412s, 'aborted', stale writes).
# Now one execution holds a lease document in the state bucket; an execution that finds it held sets `rerun` and
# exits 0, and the holder runs another cycle before releasing (coalescing: no request is lost, at most one runs).
# Both steps are one generation-checked write, so a rerun request is never lost between check and release.
LEASE_DOC = "enforcer_lease"
# Separate object for pending rerun marks so overlapping requests NEVER contend with the active holder's heartbeat
# renewals on `enforcer_lease` (G2E2-06). Legacy `enforcer_lease.rerun` written by v1.11.1 instances is still
# honoured on read during rolling upgrades / rollbacks.
RERUN_DOC = "enforcer_rerun"
LEASE_TTL_SECONDS = 660        # > Cloud Run Job task timeout (600 s): a crashed holder's lease expires on its own
LEASE_RENEW_INTERVAL_SECONDS = 60.0
DIRECT_LEASE_TTL_SECONDS = 90  # short lease for direct in-process cycles (<2 min crash recovery) with heartbeat
DIRECT_LEASE_RENEW_SECONDS = 25.0
MAX_CYCLES = 4                 # holder runs at most this many coalesced cycles per execution
MAX_ADMIN_DIRECT_CYCLES = 10   # admin changes are never dropped after non-admin MAX_DIRECT_CYCLES (3)
CRITICAL_GOVERNANCE_STEPS = ("model_rules", "project_caps")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


class _SkipLeaseWrite(Exception):
    """Internal sentinel used to abort `store.mutate` without writing when no lease update is needed."""


def scrub(text: str, limit: int = 300) -> str:
    return _EMAIL_RE.sub("<email>", str(text or ""))[:limit]


def parse_args(argv):
    parser = argparse.ArgumentParser(prog="python -m usage_caps_api.enforce_job",
                                     description="Run one GCP AI spend cap enforcement cycle.")
    parser.add_argument("--dry-run", action="store_true", help="Evaluate plan and gates without applying IAM changes")
    parser.add_argument("--trigger", choices=TRIGGERS, default="scheduler", help="Execution trigger label")
    return parser.parse_args(argv)


def job_caller() -> auth.Caller:
    return auth.Caller(
        id="enforcement-job",
        name="Cloud Run Enforcement Job",
        auth_type="job",
        scopes=frozenset(auth.ALL_SCOPES),
        rate_key="job:enforcer",
    )


def check_ready(app: App, environ: dict):
    if environ.get("CLOUD_RUN_JOB") and app.store.kind != "gcs":
        raise RuntimeError("SETTINGS_BUCKET (GCS storage) is required when running as a Cloud Run Job.")
    if not config.workspace_configured(app.config):
        raise RuntimeError("Workspace PROJECT_ID is not configured.")


def summarize(out: dict) -> dict:
    plan = out.get("plan") if isinstance(out.get("plan"), dict) else {}
    changes = [c for c in (out.get("changes") or []) if isinstance(c, dict)]

    def count_applied(action: str) -> int:
        return sum(1 for c in changes if c.get("action") == action and c.get("status") == "applied")

    return {
        "mode": out.get("mode"),
        "backend": out.get("backend"),
        "enforcementMode": out.get("enforcement_mode"),
        "executed": bool(out.get("executed")),
        "result": out.get("result") or "success",
        "suspended": count_applied("suspend"),
        "blocked": count_applied("block"),
        "restored": count_applied("restore"),
        "failed": sum(1 for c in changes if c.get("status") == "failed"),
        "deferred": len(plan.get("deferred") or []) + len(plan.get("capacity_held") or []),
        "review": len(plan.get("review") or []),
        "aborted": bool(plan.get("aborted")),
        "incompleteCoverage": bool(out.get("incomplete_coverage")),
        "omittedProjects": int(out.get("omitted_projects") or 0),
    }


def peek_rerun(store) -> dict:
    """Reads `enforcer_rerun` (fresh) without writing. Returns `{pending, admin, reason}`."""
    try:
        doc, _ = store.load(RERUN_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return {"pending": False, "admin": False, "reason": None}
    return {
        "pending": bool(doc.get("pending")),
        "admin": bool(doc.get("admin")),
        "reason": doc.get("reason"),
    }


def mark_rerun_once(store, *, now: float | None = None, admin: bool = False,
                    reason: str = "overlap") -> bool:
    """Marks `enforcer_rerun` pending with AT MOST ONE bounded GCS write (skips completely if already marked).

    Never touches `enforcer_lease`, eliminating write contention against the active holder's heartbeat renewals."""
    now = time.time() if now is None else now
    try:
        snap, _ = store.load(RERUN_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        snap = {}
    if snap.get("pending") and (not admin or snap.get("admin")):
        return False

    wrote = {"v": False}

    def _mut(doc):
        if doc.get("pending") and (not admin or doc.get("admin")):
            wrote["v"] = False
            raise _SkipLeaseWrite()
        doc.update(
            pending=True,
            admin=bool(doc.get("admin") or admin),
            requested_at=now,
            reason=reason,
        )
        wrote["v"] = True
        return doc

    try:
        store.mutate(RERUN_DOC, _mut)
    except _SkipLeaseWrite:
        return False
    return wrote["v"]


def consume_rerun_doc(store, *, now: float | None = None) -> dict | None:
    """Atomically clears `enforcer_rerun` if pending and returns its metadata; skips writes when idle."""
    try:
        snap, _ = store.load(RERUN_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return None
    if not snap.get("pending"):
        return None
    now = time.time() if now is None else now
    consumed: dict = {"info": None}

    def _mut(doc):
        if not doc.get("pending"):
            consumed["info"] = None
            raise _SkipLeaseWrite()
        consumed["info"] = {
            "admin": bool(doc.get("admin")),
            "reason": doc.get("reason"),
        }
        doc.update(pending=False, admin=False, cleared_at=now)
        return doc

    try:
        store.mutate(RERUN_DOC, _mut)
    except _SkipLeaseWrite:
        return None
    return consumed["info"]


def _holder_uses_legacy_rerun(snap: dict) -> bool:
    """True only when an active lease holder is a pre-1.12 Job that checks `enforcer_lease.rerun` rather than
    `enforcer_rerun`. v1.12+ Jobs always stamp `rerun_doc_at == acquired_at` so steady-state v1.12+ has zero
    extra writes to `enforcer_lease` (G2E3-02)."""
    if not isinstance(snap, dict) or not snap.get("holder"):
        return False
    acq = snap.get("acquired_at")
    if acq is None:
        return False
    return snap.get("rerun_doc_at") != acq


def _mark_legacy_lease_rerun_once(store, holder: str, snap: dict) -> bool:
    """During a rolling upgrade where a pre-1.12 Job holds `enforcer_lease`, sets `enforcer_lease.rerun = True`
    AT MOST ONCE (skips completely if already True or if the holder is v1.12+ or changed). Zero writes in v1.12+."""
    if not _holder_uses_legacy_rerun(snap) or snap.get("rerun"):
        return False
    wrote = {"v": False}

    def _mut(doc):
        if doc.get("holder") != holder or not _holder_uses_legacy_rerun(doc) or doc.get("rerun"):
            wrote["v"] = False
            raise _SkipLeaseWrite()
        doc["rerun"] = True
        wrote["v"] = True
        return doc

    try:
        store.mutate(LEASE_DOC, _mut)
    except _SkipLeaseWrite:
        return False
    return wrote["v"]


def acquire_lease(store, holder: str, *, now: float | None = None,
                  ttl_seconds: float | None = None, admin: bool = False,
                  reason: str = "overlap") -> bool:
    """Takes the lease (free, expired, or already ours) or, when another execution holds it, marks `enforcer_rerun`
    once without writing to `enforcer_lease` for v1.12+ holders (preventing heartbeat contention under load, G2E2-06).
    If the active holder is a pre-1.12 Job during a rolling upgrade, also sets `enforcer_lease.rerun` once (G2E3-02)."""
    now = time.time() if now is None else now
    ttl = float(LEASE_TTL_SECONDS if ttl_seconds is None else ttl_seconds)
    try:
        snap, _ = store.load(LEASE_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        snap = {}
    cur0 = snap.get("holder")
    exp0 = snap.get("expires_at") if isinstance(snap.get("expires_at"), (int, float)) else 0
    if cur0 and cur0 != holder and exp0 > now:
        mark_rerun_once(store, now=now, admin=admin, reason=reason)
        _mark_legacy_lease_rerun_once(store, str(cur0), snap)
        return False

    got = {"ok": False}
    seen_snap: dict = {}

    def _mut(doc):
        cur = doc.get("holder")
        exp = doc.get("expires_at") if isinstance(doc.get("expires_at"), (int, float)) else 0
        if not cur or cur == holder or exp <= now:
            # `version` tells the API which Job version really runs. A 1.8.x Job leaves it untouched but moves
            # `acquired_at`, so the two times differ and the stale version is not trusted. Similarly `rerun_doc_at`
            # tracks `acquired_at` so peers know this holder reads `enforcer_rerun` (G2E3-02).
            doc.update(holder=holder, expires_at=now + ttl, acquired_at=now, rerun=False,
                       version=__version__, version_at=now, rerun_doc_at=now)
            got["ok"] = True
            return doc
        seen_snap.clear()
        seen_snap.update(doc)
        got["ok"] = False
        raise _SkipLeaseWrite()

    try:
        store.mutate(LEASE_DOC, _mut)
    except _SkipLeaseWrite:
        mark_rerun_once(store, now=now, admin=admin, reason=reason)
        if seen_snap.get("holder"):
            _mark_legacy_lease_rerun_once(store, str(seen_snap["holder"]), seen_snap)
        return False
    return got["ok"]


def request_rerun_if_held(store, *, now: float | None = None, admin: bool = False,
                          reason: str = "overlap") -> str | None:
    """If an execution holds an active (unexpired) lease, marks `enforcer_rerun` once (without touching
    `enforcer_lease` for v1.12+ holders) and returns the holder id; otherwise returns None with zero writes
    (WS1-18 / G2E2-06 / G2E3-02)."""
    now = time.time() if now is None else now
    try:
        snap, _ = store.load(LEASE_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return None
    cur0 = snap.get("holder")
    exp0 = snap.get("expires_at") if isinstance(snap.get("expires_at"), (int, float)) else 0
    if not (cur0 and exp0 > now):
        return None
    try:
        mark_rerun_once(store, now=now, admin=admin, reason=reason)
        _mark_legacy_lease_rerun_once(store, str(cur0), snap)
    except Exception:  # pylint: disable=broad-except
        return None
    return str(cur0)


def _consume_rerun(store, holder: str, *, now: float | None = None,
                   ttl_seconds: float | None = None) -> bool:
    """If a rerun is pending in `enforcer_rerun` (or legacy `enforcer_lease.rerun` from a v1.11.1 peer during a
    rolling upgrade) while `holder` owns the lease, clears it and renews TTL. Zero writes when idle."""
    snap, _ = store.load(LEASE_DOC, fresh=True)
    if snap.get("holder") not in (holder, None, ""):
        return False
    legacy_rerun = bool(snap.get("rerun"))
    rr_info = consume_rerun_doc(store, now=now)
    if rr_info is None and not legacy_rerun:
        return False
    now = time.time() if now is None else now
    ttl = float(LEASE_TTL_SECONDS if ttl_seconds is None else ttl_seconds)
    again = {"v": False}

    def _mut(doc):
        if doc.get("holder") not in (holder, None, ""):
            again["v"] = False
            raise _SkipLeaseWrite()
        doc.update(holder=holder, expires_at=now + ttl, rerun=False)
        again["v"] = True
        return doc

    try:
        store.mutate(LEASE_DOC, _mut)
    except _SkipLeaseWrite:
        if rr_info is not None:
            mark_rerun_once(store, now=now, admin=bool(rr_info.get("admin")),
                            reason=str(rr_info.get("reason") or "overlap"))
        return False
    return again["v"]


def _governance_enforcement_failed(gov: dict | None) -> bool:
    if not isinstance(gov, dict):
        return False
    for name in CRITICAL_GOVERNANCE_STEPS:
        step = gov.get(name)
        if not isinstance(step, dict):
            continue
        if step.get("ok") is False or step.get("result") == "failed":
            return True
        failed = step.get("failed")
        if isinstance(failed, (int, float)) and not isinstance(failed, bool) and failed > 0:
            return True
    return False


def release_or_rerun(store, holder: str, *, now: float | None = None,
                     ttl_seconds: float | None = None) -> bool:
    """When a rerun was requested (in `enforcer_rerun` OR legacy `enforcer_lease.rerun` from a v1.11.1 peer),
    clears it and renews the lease (returns True = run again); otherwise releases the lease (returns False).
    Guards the two-object window by re-checking `enforcer_rerun` after release so no concurrent mark is lost."""
    now = time.time() if now is None else now
    ttl = float(LEASE_TTL_SECONDS if ttl_seconds is None else ttl_seconds)
    try:
        lease_snap, _ = store.load(LEASE_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        lease_snap = {}
    if lease_snap.get("holder") not in (holder, None, ""):
        return False

    rr_info = consume_rerun_doc(store, now=now)
    again = {"v": False}
    lost_owner = {"v": False}

    def _mut(doc):
        if doc.get("holder") not in (holder, None, ""):
            again["v"] = False       # lease expired and was taken over: the new holder owns the pending work
            lost_owner["v"] = True
            raise _SkipLeaseWrite()
        if rr_info is not None or doc.get("rerun"):
            doc.update(holder=holder, expires_at=now + ttl, rerun=False)
            again["v"] = True
        else:
            doc.update(holder=None, expires_at=0, released_at=now, rerun=False)
            again["v"] = False
        return doc

    try:
        store.mutate(LEASE_DOC, _mut)
    except _SkipLeaseWrite:
        if rr_info is not None and lost_owner["v"]:
            mark_rerun_once(store, now=now, admin=bool(rr_info.get("admin")),
                            reason=str(rr_info.get("reason") or "overlap"))
        return False

    if again["v"]:
        return True
    # Two-object race guard: if a rerun mark arrived between `consume_rerun_doc` and releasing `enforcer_lease`,
    # try to re-acquire the lease immediately so that rerun is never stranded.
    if peek_rerun(store).get("pending"):
        if acquire_lease(store, holder, now=now, ttl_seconds=ttl):
            consume_rerun_doc(store, now=now)
            return True
    return False


def renew_lease(store, holder: str, *, now: float | None = None,
                ttl_seconds: float | None = None) -> bool:
    """Extends the lease TTL only while `holder` still owns it. Returns False if the lease was lost/stolen."""
    now = time.time() if now is None else now
    ttl = float(LEASE_TTL_SECONDS if ttl_seconds is None else ttl_seconds)
    renewed = {"ok": False}

    def _mut(doc):
        if doc.get("holder") != holder:
            renewed["ok"] = False
            raise _SkipLeaseWrite()
        doc.update(expires_at=now + ttl, renewed_at=now)
        renewed["ok"] = True
        return doc

    try:
        store.mutate(LEASE_DOC, _mut)
    except _SkipLeaseWrite:
        return False
    return renewed["ok"]


class _LeaseHeartbeat:
    """Periodically renews `enforcer_lease` on a daemon thread so slow runs never lose their lease mid-write."""

    def __init__(self, store, holder: str, *, interval: float = LEASE_RENEW_INTERVAL_SECONDS,
                 ttl_seconds: float | None = None, enabled: bool = True):
        self.store = store
        self.holder = holder
        self.interval = max(0.05, float(interval))
        self.ttl_seconds = ttl_seconds
        self.enabled = bool(enabled)
        self.lost = threading.Event()
        self.renewals = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _run(self):
        while not self._stop.wait(self.interval):
            try:
                ok = renew_lease(self.store, self.holder, ttl_seconds=self.ttl_seconds)
                if ok:
                    self.renewals += 1
                else:
                    self.lost.set()
                    LOG.error("enforcer lease lost by holder=%s during execution; halting further writes", self.holder)
                    return
            except Exception as err:  # pylint: disable=broad-except
                LOG.warning("enforcer lease renewal transient failure holder=%s error=%s",
                            self.holder, type(err).__name__)

    def __enter__(self) -> "_LeaseHeartbeat":
        if self.enabled:
            self._thread = threading.Thread(target=self._run, name="caps-lease-hb", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *args) -> bool:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        return False


def release_lease(store, holder: str, *, now: float | None = None, retries: int = 3) -> bool:
    """Frees the lease unconditionally (keeps a pending `rerun` flag for whoever runs next). Retries transient
    store errors so a single GCS glitch never leaves a dangling lease."""
    now = time.time() if now is None else now

    def _mut(doc):
        if doc.get("holder") == holder:
            doc.update(holder=None, expires_at=0, released_at=now)
        return doc

    attempts = max(1, int(retries))
    for idx in range(attempts):
        try:
            store.mutate(LEASE_DOC, _mut)
            return True
        except Exception:  # pylint: disable=broad-except
            if idx + 1 < attempts:
                time.sleep(0.1 * (idx + 1))
    LOG.warning("enforcer lease release failed after %d attempts", attempts)
    return False


def _merge_summary(acc: dict | None, cur: dict) -> dict:
    if acc is None:
        return dict(cur)
    out = dict(cur)
    for k in ("suspended", "blocked", "restored", "failed", "deferred", "review"):
        out[k] = int(acc.get(k) or 0) + int(cur.get(k) or 0)
    out["executed"] = bool(acc.get("executed")) or bool(cur.get("executed"))
    out["aborted"] = bool(acc.get("aborted")) or bool(cur.get("aborted"))
    if acc.get("result") == "failed":
        out["result"] = "failed"
    elif acc.get("result") == "aborted" and out.get("result") != "failed":
        out["result"] = "aborted"
    return out


def main(argv=None, *, app: App | None = None, environ=None) -> int:
    started = time.monotonic()
    _configure_logging()
    env = os.environ if environ is None else environ
    try:
        args = parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        return EXIT_OK if not exc.code else EXIT_CONFIG

    summary: dict = {
        "trigger": args.trigger,
        "mode": "dry_run" if args.dry_run else "apply",
        "version": __version__,
        "execution": env.get("CLOUD_RUN_EXECUTION") or None,
    }
    try:
        app = app or App(environ=env)
        check_ready(app, env)
        ctx = svc_base.Ctx(app, app.config, job_caller())
        ctx.deny_quota_patience = True
        holder = env.get("CLOUD_RUN_EXECUTION") or ("local-%d-%d" % (os.getpid(), int(time.time() * 1000)))
        use_lease = not args.dry_run
        if use_lease and not acquire_lease(app.store, holder):
            # Another execution is running: it was asked to run one more cycle, which covers this trigger.
            summary.update(result="coalesced", executed=False, cycles=0)
            exit_code = EXIT_OK
        else:
            from .services import governance_cycle
            merged, cycles, released, gov = None, 0, not use_lease, {}
            lease_lost = False
            try:
                with _LeaseHeartbeat(app.store, holder, enabled=use_lease) as hb:
                    ctx.lease_lost = hb.lost
                    while True:
                        if hb.lost.is_set():
                            lease_lost = True
                            break
                        cycles += 1
                        app.store.clear_cache()
                        ctx.invalidate_tz_cache()
                        out = caps.enforce_cycle(ctx, trigger=args.trigger, dry_run=args.dry_run,
                                                 use_job_if_configured=False, skip_noop_audit=(cycles > 1),
                                                 lease_held=use_lease, lease_lost=hb.lost)
                        merged = _merge_summary(merged, summarize(out))
                        if hb.lost.is_set():
                            lease_lost = True
                            break
                        if released or cycles >= MAX_CYCLES:
                            gov = governance_cycle.run(ctx, dry_run=args.dry_run, trigger=args.trigger)
                            break
                        if _consume_rerun(app.store, holder):
                            continue
                        # Run governance enforcement inside the lease so a concurrent execution cannot race on IAM Deny
                        # or user_caps; then atomically release or loop if a trigger arrived during governance_cycle.
                        gov = governance_cycle.run(ctx, dry_run=args.dry_run, trigger=args.trigger)
                        if hb.lost.is_set():
                            lease_lost = True
                            break
                        if not release_or_rerun(app.store, holder):
                            released = True
                            break
            finally:
                ctx.lease_lost = None
                if not released:
                    # Crash or cycle limit: free the lease now (a pending rerun flag stays for the next execution /
                    # scheduler tick) instead of blocking every trigger until the lease expires.
                    release_lease(app.store, holder)
            summary.update(merged or {})
            summary["cycles"] = cycles
            summary["governance"] = gov
            if lease_lost:
                summary["result"] = "lease_lost"
            hard_aborted = (not args.dry_run) and (bool(summary.get("aborted")) or summary.get("result") == "aborted")
            if hard_aborted:
                LOG.warning("enforcement job aborted by safety gate: result=%s", summary.get("result"))
            exit_code = EXIT_FAILED if (
                lease_lost or summary.get("failed") or summary.get("result") == "failed" or hard_aborted
                or _governance_enforcement_failed(gov)
            ) else EXIT_OK
    except RuntimeError as err:
        summary.update(result="configuration_error", error=scrub(str(err)))
        exit_code = EXIT_CONFIG
    except ApiError as err:
        summary.update(result="error", error=scrub(err.message))
        exit_code = EXIT_CONFIG if err.code in ("bad_request", "not_configured") else EXIT_FAILED
    except GcpError as err:
        summary.update(result="error", error="GCP API error (%s)" % err.kind)
        exit_code = EXIT_FAILED
    except Exception as err:  # pylint: disable=broad-except
        LOG.exception("enforcement job crashed")
        summary.update(result="error", error=type(err).__name__)
        exit_code = EXIT_FAILED

    summary["exitCode"] = exit_code
    summary["durationMs"] = int((time.monotonic() - started) * 1000)
    summary["severity"] = "ERROR" if exit_code else ("WARNING" if (summary.get("aborted") or summary.get("incompleteCoverage")) else "INFO")
    summary["message"] = "GCP AI spend cap enforcement job finished: %s" % summary.get("result")
    sys.stdout.write(json.dumps(summary, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
