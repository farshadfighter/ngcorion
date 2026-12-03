"""
Periodic rebuild of every limited user's asset scope.

A scope is materialised on purpose (app/models/asset_scope.py): a static group
whose membership changed, a zone an asset moved into, or a location that gained
assets do not change a delegation by themselves. This loop re-resolves the rules
every few hours so those changes do arrive - and so an expired rule disappears -
without waiting for an administrator to press "rebuild".

One worker (SingletonTask "asset-scope-rebuild" in app/main.py).
"""
import asyncio
import logging
from typing import Optional

from app.core.database import SessionLocal
from app.modules.asset_scope import service

logger = logging.getLogger(__name__)

INTERVAL_SECONDS = 6 * 3600


def run_once() -> int:
    db = SessionLocal()
    try:
        rows = service.rebuild_all_limited(db)
        if rows:
            logger.info("[asset-scope] rebuilt %s scope row(s)", rows)
        return rows
    except Exception:
        logger.exception("[asset-scope] rebuild failed")
        db.rollback()
        return 0
    finally:
        db.close()


class ScopeRebuildWorker:
    def __init__(self, interval: int = INTERVAL_SECONDS):
        self.interval = interval
        self._task: Optional[asyncio.Task] = None
        self._stop = asyncio.Event()

    async def _loop(self) -> None:
        while not self._stop.is_set():
            await asyncio.to_thread(run_once)
            try:
                await asyncio.wait_for(self._stop.wait(), timeout=self.interval)
            except asyncio.TimeoutError:
                pass

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._stop.clear()
            self._task = asyncio.create_task(self._loop(), name="asset-scope-rebuild")

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=5)
            except asyncio.TimeoutError:
                self._task.cancel()
            self._task = None


_worker: Optional[ScopeRebuildWorker] = None


def start_rebuild_worker() -> None:
    global _worker
    if _worker is None:
        _worker = ScopeRebuildWorker()
    _worker.start()


async def stop_rebuild_worker() -> None:
    global _worker
    if _worker is not None:
        await _worker.stop()
        _worker = None
