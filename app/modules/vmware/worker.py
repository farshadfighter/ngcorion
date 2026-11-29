"""
The background loop that syncs the VMware connections on their own schedule.

Runs under the `vmware-sync` singleton lock, like every other background task
(app/core/singleton.py): one worker loops, the others are idle. The loop only
starts the connections whose interval has elapsed; the reading itself happens in
its own task (app/modules/vmware/sync.py), so a slow vCenter never holds up the
next check.
"""
import asyncio
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# How often to look for connections that are due. Small enough that a
# 5-minute interval is honoured, large enough to be quiet.
CHECK_SECONDS = 60


class VmwareSyncer:

    def __init__(self, check_seconds: int = CHECK_SECONDS):
        self.check_seconds = check_seconds
        self._stop_event = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._stopped_on_purpose = True

    @property
    def stopped_on_purpose(self) -> bool:
        return self._stopped_on_purpose

    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def start(self) -> None:
        if self.is_running():
            return
        self._stop_event = asyncio.Event()
        self._stopped_on_purpose = False
        self._task = asyncio.create_task(self._loop(), name="vmware-syncer")

    async def stop(self) -> None:
        self._stopped_on_purpose = True
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self._task = None

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self._run_once()
            except asyncio.CancelledError:
                raise
            except BaseException:  # noqa: BLE001 - a dead loop would stop every sync
                logger.exception("[VMware] Sync sweep failed; the loop continues")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.check_seconds)
            except asyncio.TimeoutError:
                pass

    async def _run_once(self) -> None:
        from app.modules.vmware import sync as sync_jobs

        started = await sync_jobs.start_due()
        if started:
            logger.info("[VMware] Started %d scheduled sync(s)", started)


_syncer: Optional[VmwareSyncer] = None
_supervisor: Optional[asyncio.Task] = None

SUPERVISOR_INTERVAL_SECONDS = 60


async def _supervise() -> None:
    """Restart the loop if it ever stops without being asked to - the same guard
    the NOC poller got after a loop died while its lock stayed held."""
    while True:
        await asyncio.sleep(SUPERVISOR_INTERVAL_SECONDS)
        if _syncer is not None and not _syncer.stopped_on_purpose and not _syncer.is_running():
            logger.error("[VMware] Sync loop is not running; starting it again")
            _syncer.start()


def start_vmware_syncer() -> None:
    global _syncer, _supervisor
    if _syncer is None:
        _syncer = VmwareSyncer()
    if not _syncer.is_running():
        _syncer.start()
    if _supervisor is None or _supervisor.done():
        _supervisor = asyncio.create_task(_supervise(), name="vmware-syncer-supervisor")


async def stop_vmware_syncer() -> None:
    global _supervisor
    if _supervisor is not None:
        _supervisor.cancel()
        try:
            await _supervisor
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass
        _supervisor = None
    if _syncer is not None:
        await _syncer.stop()
