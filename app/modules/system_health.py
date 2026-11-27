"""
Health of the running NGCorion.

  GET /health              public liveness/readiness: the API answers and the
                           database is reachable (503 when it is not). Used by
                           the container healthcheck; reveals nothing internal.
  GET /api/system/health   admin detail: database, schema migrations,
                           background tasks (is each one running in some
                           worker?), overdue scheduled jobs, CVE database,
                           license, disk.
"""
import os
import shutil
import time
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal, get_db
from app.core.dependencies import require_admin
from app.core.singleton import lock_key
from app.models import User

public_router = APIRouter(tags=["Health"])
router = APIRouter(prefix="/api/system", tags=["Health"])

ALEMBIC_DIR = Path(__file__).resolve().parents[2] / "alembic"
OVERDUE_AFTER = timedelta(minutes=10)
LOW_DISK_BYTES = 2 * 1024 ** 3


def _ok(name, detail=None, **extra):
    return {"name": name, "status": "ok", "detail": detail, **extra}


def _warn(name, detail, **extra):
    return {"name": name, "status": "warning", "detail": detail, **extra}


def _fail(name, detail, **extra):
    return {"name": name, "status": "error", "detail": detail, **extra}


@public_router.get("/health")
def health():
    """Public liveness check for load balancers and the container healthcheck: the overall status,
    the product version and whether the database answers - nothing internal (workers, tasks, paths);
    that detail is admin-only at /api/system/health.
    """
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        database = "ok"
    except Exception:  # noqa: BLE001
        database = "unreachable"
    finally:
        db.close()
    body = {"status": "ok" if database == "ok" else "degraded", "version": settings.VERSION, "database": database}
    return JSONResponse(body, status_code=200 if database == "ok" else 503)


def _lock_held(db: Session, name: str) -> bool:
    """Whether some session holds the named advisory lock in this database.
    pg_locks lists every database of the server; advisory locks are per
    database, so another installation sharing the Postgres server (a second
    environment, a test run) must not count."""
    key = lock_key(name) & 0xFFFFFFFFFFFFFFFF
    return bool(db.execute(text(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted "
        "AND database = (SELECT oid FROM pg_database WHERE datname = current_database()) "
        "AND classid = :hi AND objid = :lo AND objsubid = 1"
    ), {"hi": key >> 32, "lo": key & 0xFFFFFFFF}).scalar())


def _noc_poller_progress(db: Session):
    """Whether the NOC poller's sweeps are actually advancing.

    Holding the singleton lock only says a worker claimed the task; it says nothing about the loop
    behind it. Every poll - successful or not - stamps the host's last_polled_at, so the newest stamp
    of the monitored hosts is the sweep's pulse. Older than three intervals means the loop is stuck
    even though the lock is held, which used to go unnoticed while every host's data froze.
    """
    from app.models.noc import AssetSnmpCredential, AssetSnmpStatus
    from app.modules.sysbackup.maintenance import state as maintenance_state

    if maintenance_state() is not None:
        return _ok("task:noc-poller-progress", "NOC poller paused for a system restore")

    monitored = db.query(func.count(AssetSnmpCredential.id)).scalar() or 0
    if not monitored:
        return _ok("task:noc-poller-progress", "No host has an SNMP credential")

    allowed = timedelta(seconds=settings.NOC_POLL_INTERVAL_SECONDS * 3)
    last = db.query(func.max(AssetSnmpStatus.last_polled_at)).scalar()
    if last is None:
        oldest = db.query(func.min(AssetSnmpCredential.created_at)).scalar()
        if oldest is not None and datetime.utcnow() - oldest > allowed:
            return _warn("task:noc-poller-progress",
                         "NOC poller holds its lock but has not polled the configured hosts yet")
        return _ok("task:noc-poller-progress", "NOC poller has just started")
    age = datetime.utcnow() - last
    if age > allowed:
        return _warn("task:noc-poller-progress",
                     f"NOC poller holds its lock but no host was polled for {int(age.total_seconds() // 60)} minutes")
    return _ok("task:noc-poller-progress", f"Last NOC poll {int(age.total_seconds())}s ago")


def _migrations(db: Session):
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    try:
        cfg = Config()
        cfg.set_main_option("script_location", str(ALEMBIC_DIR))
        heads = set(ScriptDirectory.from_config(cfg).get_heads())
        current = {r[0] for r in db.execute(text("SELECT version_num FROM alembic_version"))}
    except Exception as exc:  # noqa: BLE001
        return _warn("migrations", f"Could not read the schema version: {exc.__class__.__name__}")
    if current == heads:
        return _ok("migrations", f"Up to date ({', '.join(sorted(current))})")
    return _fail("migrations", "The database schema is not at the code's version - run `alembic upgrade head`.",
                 current=sorted(current), expected=sorted(heads))


@router.get("/health")
def health_detail(request: Request, current_user: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Admin readiness detail: database latency, migration head, whether each background task runs
    (and in which worker), overdue scheduled jobs, CVE database freshness and the license.
    """
    checks = []

    started = time.perf_counter()
    db.execute(text("SELECT 1"))
    checks.append(_ok("database", f"Reachable in {(time.perf_counter() - started) * 1000:.0f} ms",
                      size_bytes=db.execute(text("SELECT pg_database_size(current_database())")).scalar()))

    checks.append(_migrations(db))

    # Background tasks: each runs in one worker that holds its lock.
    mine = {t.name: t.leading for t in getattr(request.app.state, "singletons", [])}
    for name, label in (("job-scheduler", "Job scheduler"), ("noc-poller", "NOC poller"),
                        ("noc-metrics-retention", "NOC metrics rollup"), ("cve-auto-update", "CVE automatic update"),
                        ("alert-engine", "Alert engine"), ("syslog-intake", "Syslog intake")):
        if _lock_held(db, name):
            where = "this worker" if mine.get(name) else "another worker"
            checks.append(_ok(f"task:{name}", f"{label} running ({where})"))
        else:
            checks.append(_fail(f"task:{name}", f"{label} is not running in any worker"))

    # NOC poller: holding the lock is not proof that it is working. A loop that died (or a sweep
    # that hangs) keeps the lock while every host's last poll time stops advancing, so the sweep's
    # progress is checked separately - only when at least one asset has an SNMP credential.
    if _lock_held(db, "noc-poller"):
        checks.append(_noc_poller_progress(db))

    from app.models.scheduling import ScheduledJob
    overdue = db.query(ScheduledJob).filter(ScheduledJob.enabled.is_(True),
                                            ScheduledJob.next_run_at < datetime.utcnow() - OVERDUE_AFTER).count()
    checks.append(_warn("scheduled_jobs", f"{overdue} scheduled job(s) overdue by more than 10 minutes")
                  if overdue else _ok("scheduled_jobs", "No overdue scheduled job"))

    from app.modules.cve import settings as cve_settings
    from app.modules.cve.feeds import iso_to_dt
    watermark = iso_to_dt(cve_settings.get(db, cve_settings.WATERMARK))
    if watermark is None:
        checks.append(_warn("cve_database", "Not loaded - CVE findings are unavailable"))
    elif datetime.utcnow() - watermark > timedelta(days=7):
        checks.append(_warn("cve_database", f"Last updated {watermark:%Y-%m-%d} - more than 7 days ago"))
    else:
        checks.append(_ok("cve_database", f"Up to date as of {watermark:%Y-%m-%d %H:%M} UTC"))

    from app.core.license_state import get_license_state
    lic = get_license_state()
    checks.append(_ok("license", lic.message) if lic.valid else _fail("license", lic.message))

    from app.core.storage_guard import disk_paths, storage_state
    for label, path in zip(("disk_data", "disk_app"), disk_paths()):
        try:
            usage = shutil.disk_usage(path)
            detail = f"{usage.free / 1024 ** 3:.1f} GB free of {usage.total / 1024 ** 3:.1f} GB ({path})"
            checks.append(_warn(label, detail) if usage.free < LOW_DISK_BYTES else _ok(label, detail))
        except OSError as exc:
            checks.append(_warn(label, f"Cannot read {path}: {exc.strerror}"))
    guard = storage_state(force=True)
    checks.append(_fail("storage_guard", f"Less than {guard['limit'] // 1024 ** 2} MB free: changes are "
                                         "paused for everyone but system administrators")
                  if guard["critical"] else _ok("storage_guard", "Enough free disk for the audit trail"))
    sizes = db.execute(text("SELECT pg_database_size(current_database()), pg_total_relation_size('audit_logs'), "
                            "pg_total_relation_size('login_logs')")).one()
    checks.append(_ok("database_size", f"Database {sizes[0] / 1024 ** 3:.2f} GB, audit trail "
                                       f"{sizes[1] / 1024 ** 2:.0f} MB, sign-in history {sizes[2] / 1024 ** 2:.0f} MB"))

    worst = "error" if any(c["status"] == "error" for c in checks) else \
        "warning" if any(c["status"] == "warning" for c in checks) else "ok"
    return {"status": worst, "version": settings.VERSION, "checked_at": datetime.utcnow().isoformat() + "Z",
            "worker_pid": os.getpid(), "checks": checks}
