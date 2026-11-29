"""
Running a sync in the background.

Reading a site's virtual machines takes far longer than an HTTP request should
wait (a thousand machines, a few calls each, over a vCenter that answers at its
own pace), so the endpoint starts the work and returns; the connection row
carries the progress (`last_sync_status`) and the screen follows it.

Each connection has its own lock: two workers, or a scheduled sync meeting a
manual one, must not read the same server twice at once - and a second sync of
another connection is fine.
"""
import asyncio
import logging
from datetime import datetime
from typing import Optional

from sqlalchemy import text

from app.core.database import SessionLocal, engine
from app.core.singleton import lock_is_held, lock_key

logger = logging.getLogger(__name__)

# asyncio keeps only a weak reference to a task; without this a long sync could
# be collected in the middle of its work.
_tasks: set = set()


def _lock_name(connection_id: int) -> str:
    return f"vmware-sync-{connection_id}"


def _try_lock(connection_id: int):
    conn = engine.connect()
    try:
        got = conn.execute(text("SELECT pg_try_advisory_lock(:k)"),
                           {"k": lock_key(_lock_name(connection_id))}).scalar()
        conn.commit()
        if got:
            return conn
    except Exception:
        logger.exception("[VMware] Could not take the sync lock of connection %s", connection_id)
    conn.close()
    return None


def _release(conn) -> None:
    if conn is None:
        return
    try:
        conn.execute(text("SELECT pg_advisory_unlock_all()"))
        conn.commit()
    except Exception:  # noqa: BLE001
        logger.exception("[VMware] Releasing a sync lock failed")
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


def is_running(connection_id: int) -> bool:
    """Whether any worker is syncing this connection, whichever worker this is."""
    db = SessionLocal()
    try:
        return lock_is_held(db, _lock_name(connection_id))
    finally:
        db.close()


def _spawn(coro) -> None:
    task = asyncio.create_task(coro, name="vmware-sync")
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def _run(connection_id: int, user_id: Optional[int]) -> None:
    from app.models.vmware import VmwareConnection
    from app.modules.vmware.service import SyncBlocked, VmwareService

    conn = await asyncio.to_thread(_try_lock, connection_id)
    if conn is None:
        return
    db = SessionLocal()
    try:
        connection = db.query(VmwareConnection).filter(VmwareConnection.id == connection_id).first()
        if connection is None:
            return
        result = await asyncio.to_thread(VmwareService.sync, db, connection, user_id)
        logger.info("[VMware] %s synced: %s", connection.name, result)
    except SyncBlocked as exc:
        logger.warning("[VMware] Sync of connection %s did not run: %s", connection_id, exc.reason)
    except Exception:
        logger.exception("[VMware] Sync of connection %s failed", connection_id)
    finally:
        db.close()
        await asyncio.to_thread(_release, conn)


async def start(connection_id: int, user_id: Optional[int] = None) -> bool:
    """Start a sync in the background; False when one is already running."""
    if is_running(connection_id):
        return False
    _spawn(_run(connection_id, user_id))
    return True


async def start_due(limit: int = 4) -> int:
    """Start a sync for every enabled connection whose interval has elapsed.

    A few at a time: each holds a session open on its own server, and a site
    with ten connections should not open ten at once on the same afternoon.
    """
    from datetime import timedelta

    from app.models.vmware import VmwareConnection

    db = SessionLocal()
    try:
        now = datetime.utcnow()
        started = 0
        rows = db.query(VmwareConnection).filter(VmwareConnection.enabled.is_(True)).all()
        for connection in rows:
            if started >= limit:
                break
            interval = connection.sync_interval_minutes or 0
            if interval <= 0:
                continue
            if connection.last_sync_at and now - connection.last_sync_at < timedelta(minutes=interval):
                continue
            if is_running(connection.id):
                continue
            if await start(connection.id):
                started += 1
        return started
    finally:
        db.close()
