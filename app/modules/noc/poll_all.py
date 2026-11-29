"""
"Poll every host now", in the background.

A sweep of a few dozen devices takes far longer than an HTTP request should wait - each device gets
its own SNMP timeout and retries - so the button starts the sweep and the page follows its progress
instead of holding the request open (which used to end in a network error on a slow network while
the sweep kept running anyway).

The sweep is guarded by an advisory lock, so it never runs beside another sweep: not the background
poller's own round, not a second click, not one started in another worker. The lock lives on its own
connection and is released when the sweep ends - or, if the process dies, when that connection
drops.

Progress is read from the database (every poll stamps the host's last_polled_at), so the status
endpoint answers correctly whichever worker the request lands on.
"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from sqlalchemy import func, text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal, engine
from app.core.singleton import lock_is_held, lock_key
from app.models.noc import AssetSnmpCredential, AssetSnmpStatus

logger = logging.getLogger(__name__)

SWEEP_LOCK = "noc-sweep"

# A running sweep task is held here: asyncio keeps only a weak reference to a task, so without this
# a long sweep could be garbage-collected in the middle of its work.
_tasks: set = set()


def _spawn(coro) -> None:
    task = asyncio.create_task(coro, name="noc-poll-all")
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


def _try_lock():
    """A connection holding the sweep lock, or None when a sweep is already running somewhere."""
    conn = engine.connect()
    try:
        got = conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": lock_key(SWEEP_LOCK)}).scalar()
        conn.commit()
        if got:
            return conn
    except Exception:
        logger.exception("[NOC] Could not take the sweep lock")
    conn.close()
    return None


def _release(conn) -> None:
    try:
        conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": lock_key(SWEEP_LOCK)})
        conn.commit()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def is_running(db: Session) -> bool:
    """Whether a sweep is in progress in any worker."""
    return lock_is_held(db, SWEEP_LOCK)


async def sweep(db: Session, conn=None) -> Optional[int]:
    """One full sweep while holding the sweep lock.

    Returns how many hosts were polled, or None when another sweep already holds the lock (the
    caller skips this round instead of polling the same devices twice).
    """
    own = conn is None
    if own:
        conn = await asyncio.to_thread(_try_lock)
        if conn is None:
            return None
    try:
        from app.modules.noc.service import NocService
        return await NocService.poll_all(db)
    finally:
        if own:
            await asyncio.to_thread(_release, conn)


async def _run(conn) -> None:
    db = SessionLocal()
    try:
        count = await sweep(db, conn=conn)
        logger.info("[NOC] Manual sweep finished: %s host(s)", count)
    except Exception:
        logger.exception("[NOC] Manual sweep failed")
    finally:
        db.close()
        await asyncio.to_thread(_release, conn)


async def start() -> Optional[datetime]:
    """Start a sweep in the background; returns its start time, or None when one is already running."""
    conn = await asyncio.to_thread(_try_lock)
    if conn is None:
        return None
    started_at = datetime.utcnow()
    _spawn(_run(conn))
    return started_at


def status(db: Session, since: Optional[datetime] = None) -> Dict:
    """Whether a sweep is running and how far it got (read from the hosts' own stamps, so it answers
    the same in every worker).

    `since` is when the caller's sweep started: counting from there gives the number of hosts that
    sweep has polled, however long it takes. Without it the last poll interval is used.
    """
    if since is not None and since.tzinfo is not None:
        since = since.astimezone(timezone.utc).replace(tzinfo=None)
    monitored = db.query(func.count(AssetSnmpCredential.id)).scalar() or 0
    last = db.query(func.max(AssetSnmpStatus.last_polled_at)).scalar()
    window_start = since or (datetime.utcnow() - timedelta(seconds=settings.NOC_POLL_INTERVAL_SECONDS))
    polled_recently = db.query(func.count(AssetSnmpStatus.id)) \
        .filter(AssetSnmpStatus.last_polled_at >= window_start).scalar() or 0
    return {"running": is_running(db), "monitored": monitored, "polled_recently": polled_recently,
            "last_polled_at": last}
