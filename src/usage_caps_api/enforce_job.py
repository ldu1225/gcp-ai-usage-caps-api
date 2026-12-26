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
LEASE_TTL_SECONDS = 660        # > Cloud Run Job task timeout (600 s): a crashed holder's lease expires on its own
MAX_CYCLES = 4                 # holder runs at most this many coalesced cycles per execution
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


def acquire_lease(store, holder: str, *, now: float | None = None) -> bool:
    """Takes the lease (free, expired, or already ours) or, when another execution holds it, asks it to rerun."""
    now = time.time() if now is None else now
    got = {"ok": False}

    def _mut(doc):
        cur = doc.get("holder")
        exp = doc.get("expires_at") if isinstance(doc.get("expires_at"), (int, float)) else 0
        if not cur or cur == holder or exp <= now:
            # `version` tells the API which Job version really runs. A 1.8.x Job leaves it untouched but moves
            # `acquired_at`, so the two times differ and the stale version is not trusted.
            doc.update(holder=holder, expires_at=now + LEASE_TTL_SECONDS, acquired_at=now, rerun=False,
                       version=__version__, version_at=now)
            got["ok"] = True
        else:
            doc["rerun"] = True
            doc["rerun_requested_at"] = now
            got["ok"] = False
        return doc

    store.mutate(LEASE_DOC, _mut)
    return got["ok"]


def request_rerun_if_held(store, *, now: float | None = None) -> str | None:
    """If an execution holds an active (unexpired) lease, atomically asks it to run one more cycle and returns the
    holder id; otherwise returns None without modifying the lease or performing a storage write (WS1-18)."""
    now = time.time() if now is None else now
    try:
        snap, _ = store.load(LEASE_DOC, fresh=True)
    except Exception:  # pylint: disable=broad-except
        return None
    cur0 = snap.get("holder")
    exp0 = snap.get("expires_at") if isinstance(snap.get("expires_at"), (int, float)) else 0
    if not (cur0 and exp0 > now):
        return None
    if snap.get("rerun"):
        return str(cur0)

    active: dict = {"holder": None}

    def _mut(doc):
        active["holder"] = None
        cur = doc.get("holder")
        exp = doc.get("expires_at") if isinstance(doc.get("expires_at"), (int, float)) else 0
        if not (cur and exp > now):
            raise _SkipLeaseWrite()
        active["holder"] = str(cur)
        if doc.get("rerun"):
            raise _SkipLeaseWrite()
        doc["rerun"] = True
        doc["rerun_requested_at"] = now
        return doc

    try:
        store.mutate(LEASE_DOC, _mut)
    except _SkipLeaseWrite:
        return active["holder"]
    except Exception:  # pylint: disable=broad-except
        return None
    return active["holder"]


def _consume_rerun(store, holder: str, *, now: float | None = None) -> bool:
    """If `rerun` is currently set while `holder` owns the lease, atomically clears it and renews TTL.
    Leaves the lease held when no rerun is pending (and skips storage writes when idle)."""
    snap, _ = store.load(LEASE_DOC, fresh=True)
    if snap.get("holder") not in (holder, None, "") or not snap.get("rerun"):
        return False
    now = time.time() if now is None else now
    again = {"v": False}

    def _mut(doc):
        if doc.get("holder") not in (holder, None, "") or not doc.get("rerun"):
            again["v"] = False
            raise _SkipLeaseWrite()
        doc.update(holder=holder, expires_at=now + LEASE_TTL_SECONDS, rerun=False)
        again["v"] = True
        return doc

    try:
        store.mutate(LEASE_DOC, _mut)
    except _SkipLeaseWrite:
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


def release_or_rerun(store, holder: str, *, now: float | None = None) -> bool:
    """Atomically: when a rerun was requested, clears it and renews the lease (returns True = run again); otherwise
    releases the lease (returns False)."""
    now = time.time() if now is None else now
    again = {"v": False}

    def _mut(doc):
        if doc.get("holder") not in (holder, None, ""):
            again["v"] = False       # lease expired and was taken over: the new holder owns the pending work
            return doc
        if doc.get("rerun"):
            doc.update(holder=holder, expires_at=now + LEASE_TTL_SECONDS, rerun=False)
            again["v"] = True
        else:
            doc.update(holder=None, expires_at=0, released_at=now, rerun=False)
            again["v"] = False
        return doc

    store.mutate(LEASE_DOC, _mut)
    return again["v"]


def release_lease(store, holder: str, *, now: float | None = None) -> None:
    """Frees the lease unconditionally (keeps a pending `rerun` flag for whoever runs next). Best effort."""
    now = time.time() if now is None else now

    def _mut(doc):
        if doc.get("holder") == holder:
            doc.update(holder=None, expires_at=0, released_at=now)
        return doc

    try:
        store.mutate(LEASE_DOC, _mut)
    except Exception:  # pylint: disable=broad-except
        LOG.warning("enforcer lease release failed; it expires in %ds", LEASE_TTL_SECONDS)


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
            try:
                while True:
                    cycles += 1
                    app.store.clear_cache()
                    ctx.invalidate_tz_cache()
                    out = caps.enforce_cycle(ctx, trigger=args.trigger, dry_run=args.dry_run,
                                             use_job_if_configured=False, skip_noop_audit=(cycles > 1))
                    merged = _merge_summary(merged, summarize(out))
                    if released or cycles >= MAX_CYCLES:
                        gov = governance_cycle.run(ctx, dry_run=args.dry_run, trigger=args.trigger)
                        break
                    if _consume_rerun(app.store, holder):
                        continue
                    # Run governance enforcement inside the lease so a concurrent execution cannot race on IAM Deny
                    # or user_caps; then atomically release or loop if a trigger arrived during governance_cycle.
                    gov = governance_cycle.run(ctx, dry_run=args.dry_run, trigger=args.trigger)
                    if not release_or_rerun(app.store, holder):
                        released = True
                        break
            finally:
                if not released:
                    # Crash or cycle limit: free the lease now (a pending rerun flag stays for the next execution /
                    # scheduler tick) instead of blocking every trigger until the lease expires.
                    release_lease(app.store, holder)
            summary.update(merged or {})
            summary["cycles"] = cycles
            summary["governance"] = gov
            hard_aborted = (not args.dry_run) and (bool(summary.get("aborted")) or summary.get("result") == "aborted")
            if hard_aborted:
                LOG.warning("enforcement job aborted by safety gate: result=%s", summary.get("result"))
            exit_code = EXIT_FAILED if (
                summary.get("failed") or summary.get("result") == "failed" or hard_aborted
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
