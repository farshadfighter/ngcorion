"""
Background SNMP poller.

Sweeps every asset with an SNMP credential on a fixed interval and persists
the result (AssetSnmpStatus / AssetSnmpInterface); after a sweep, reads the
ARP / MAC tables for unknown devices when that is due (endpoints.py). An asyncio task, not a
thread like app/core/heartbeat.py: SNMP polling here is I/O-bound over UDP
via `puresnmp`'s native async API, so a task on the existing event loop is
both simpler and cheaper than a second OS thread running its own loop.
"""
import asyncio
import logging
from typing import Optional

from app.core.config import settings
from app.core.database import SessionLocal
from app.modules.noc import endpoints as endpoint_discovery
from app.modules.noc import poll_all
from app.modules.noc import topology_discovery

logger = logging.getLogger(__name__)

# How often the supervisor checks that the sweep loop is still alive. The loop itself catches every
# error, so this only covers the loop task dying anyway (an error outside its try, a cancelled wait).
SUPERVISOR_INTERVAL_SECONDS = 60


class NocPoller:
    """Background loop polling every host with an SNMP credential each NOC_POLL_INTERVAL_SECONDS
    (leader worker only).
    """
    def __init__(self, interval_seconds: Optional[int] = None):
        self.interval_seconds = interval_seconds if interval_seconds is not None else settings.NOC_POLL_INTERVAL_SECONDS
        self._task: Optional[asyncio.Task] = None
        self._stop_event = asyncio.Event()
        # True between stop() and the next start(): the supervisor must not bring a loop back that
        # was stopped on purpose (a maintenance restore pauses every background task this way).
        self._stopped = True

    async def _run_once(self) -> None:
        db = SessionLocal()
        try:
            # Through the sweep lock, so a manual "poll all" running in another worker is not polled
            # over (and this round is skipped instead of hitting every device twice).
            count = await poll_all.sweep(db)
            if count is None:
                logger.info("[NOC] Sweep skipped: another sweep is running")
            elif count:
                logger.info("[NOC] Polled %d asset(s)", count)
        except Exception:
            logger.exception("[NOC] Poll sweep failed")
        try:
            # Unknown devices: ARP / MAC tables, on their own (longer) interval.
            await endpoint_discovery.run_if_due(db)
        except Exception:
            logger.exception("[NOC] Network discovery failed")
            db.rollback()
        try:
            # Topology: LLDP / CDP neighbour tables, on their own interval.
            await topology_discovery.run_if_due(db)
        except Exception:
            logger.exception("[NOC] Topology discovery failed")
            db.rollback()
        finally:
            db.close()

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await self._run_once()
            except asyncio.CancelledError:
                raise
            except BaseException:  # noqa: BLE001 - a dead loop would stop every host's polling for
                # the life of the process: the leader keeps its lock and nothing restarts the loop.
                logger.exception("[NOC] Poll sweep failed; the loop continues")
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.interval_seconds)
            except asyncio.TimeoutError:
                pass  # normal: interval elapsed, poll again

    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def stopped_on_purpose(self) -> bool:
        """True between stop() and the next start(): the supervisor leaves such a loop alone."""
        return self._stopped

    def start(self) -> None:
        """Start the loop (no-op if it is running)."""
        if self.is_running():
            return
        self._stopped = False
        self._stop_event.clear()
        self._task = asyncio.create_task(self._loop(), name="noc-poller")
        logger.info("[NOC] Poller started (interval: %ds)", self.interval_seconds)

    async def stop(self) -> None:
        """Stop the loop, waiting up to 5 seconds before cancelling it."""
        self._stopped = True
        if self._task is None:
            return
        self._stop_event.set()
        try:
            await asyncio.wait_for(self._task, timeout=5)
        except asyncio.TimeoutError:
            self._task.cancel()
        self._task = None
        logger.info("[NOC] Poller stopped")


_poller: Optional[NocPoller] = None
_supervisor: Optional[asyncio.Task] = None


async def _supervise() -> None:
    """Start the sweep loop again if it stopped without being asked to.

    The leader worker keeps the singleton lock while it runs the poller, and the lock holder never
    calls start() a second time - so a loop that died used to stay dead (every host's status frozen,
    while /api/system/health still said "NOC poller running"). A stop() from a maintenance restore
    sets stopped_on_purpose, which this leaves alone.
    """
    while True:
        await asyncio.sleep(SUPERVISOR_INTERVAL_SECONDS)
        if _poller is not None and not _poller.stopped_on_purpose and not _poller.is_running():
            logger.error("[NOC] Poller loop is not running; starting it again")
            _poller.start()


def start_noc_poller() -> None:
    """Start the poller and its supervisor (once per process)."""
    global _poller, _supervisor
    if _poller is None:
        _poller = NocPoller()
    if not _poller.is_running():
        _poller.start()
    if _supervisor is None or _supervisor.done():
        _supervisor = asyncio.create_task(_supervise(), name="noc-poller-supervisor")


async def stop_noc_poller() -> None:
    global _poller, _supervisor
    if _supervisor is not None:
        _supervisor.cancel()
        try:
            await _supervisor
        except asyncio.CancelledError:
            pass
        _supervisor = None
    if _poller is not None:
        await _poller.stop()
