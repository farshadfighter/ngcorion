"""
One hardening run, from arming the device to keeping or reverting the change.

The service exists so that "change the device" and "be able to undo it" cannot
be two separate code paths that drift apart. A caller does three things:

    run = HardeningRunSession(db, family=..., creds=..., ...)
    run.arm(executor)            # before anything is written; may raise GuardUnavailable
    ... send the hardening commands, no save ...
    final = run.settle(success=..., error=...)

``settle`` is the part that matters. It drops the session, opens a fresh one to
prove the access survived, and only then confirms the change; if the fresh
connection cannot be made, or the guard refuses, it reverts instead. A caller
that could not get through at all passes ``success=False`` and it reverts
immediately, waiting for the device to come back on its own.

Two rules the code keeps deliberately:

* nothing in ``settle`` disarms the guard on an unexpected exit. If this
  process dies mid-run the device must revert by itself, so the guard is only
  ever released on the one path that proved the change is safe.
* every message is redacted before it is stored: a rejected command can echo a
  line that carries a secret.
"""
import hashlib
import logging
from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from app.core.secret_redaction import redact_text
from app.models import HardeningRun
from app.models.hardening_run import GUARD_ARMED, GUARD_REFUSED, GUARD_UNAVAILABLE
from app.modules.backup.restore.drivers import Credentials
from app.modules.hardening_runs import guards
from app.modules.hardening_runs.guards import GuardUnavailable, clamp_minutes

logger = logging.getLogger(__name__)

# Attempts at a fresh connection before the run gives up and reverts.
PROBE_ATTEMPTS = 3
PROBE_DELAY_SECONDS = 10


class HardeningRunSession:
    """The record and the guard for one hardening run."""

    def __init__(
        self,
        db: Session,
        *,
        family: str,
        creds: Credentials,
        device_ip: str,
        asset_id: Optional[int] = None,
        asset_name: Optional[str] = None,
        user_id: Optional[int] = None,
        reason: str = "",
        minutes: Optional[int] = None,
        allow_without_auto_revert: bool = False,
    ):
        self.db = db
        self.family = (family or "").lower()
        self.creds = creds
        self.device_ip = device_ip
        self.asset_id = asset_id
        self.asset_name = asset_name
        self.user_id = user_id
        self.reason = reason or ""
        self.minutes = clamp_minutes(minutes)
        self.allow_without_auto_revert = allow_without_auto_revert

        self.run: Optional[HardeningRun] = None
        self.guard = guards.make_guard(self.family, creds)
        self.fingerprint_before: Optional[str] = None

    # -- record -------------------------------------------------------------

    def _secrets(self) -> dict:
        """Every secret the run holds, so nothing a guard echoes reaches the record.

        ``extra`` carries the database/API logins (Oracle, Sophos, WinRM) that the guard needs to
        reconnect; redact_text picks out the ones whose names say they are secret.
        """
        secrets = {"password": self.creds.password, "secret": self.creds.secret,
                   "sudo_password": self.creds.sudo_password}
        if self.creds.extra:
            secrets.update(self.creds.extra)
        return secrets

    def _event(self, step: str, status: str, message: str) -> None:
        if self.run is None:
            return
        events = list(self.run.events or [])
        events.append({
            "at": datetime.utcnow().isoformat() + "Z",
            "step": step,
            "status": status,
            "message": redact_text(message, self._secrets()),
        })
        self.run.events = events
        self.db.commit()

    def _finish(self, status: str, error: Optional[str] = None) -> str:
        if self.run is not None:
            self.run.status = status
            self.run.error = redact_text(error, self._secrets()) if error else None
            self.run.finished_at = datetime.utcnow()
            if status == "succeeded":
                self.run.confirmed_at = self.run.finished_at
            elif status == "reverted":
                self.run.reverted_at = self.run.finished_at
            self.db.commit()
        return status

    # -- before the change --------------------------------------------------

    def arm(self, executor=None, pre_backup_text: Optional[str] = None,
            pre_backup_id: Optional[int] = None, guard_applies: bool = True) -> None:
        """Create the run and arm the device's own rollback.

        ``guard_applies=False`` is for a control that does not change the configuration at all: there
        is nothing to undo, so the run is recorded without claiming a guard that never armed.

        Raises ``GuardUnavailable`` when this device cannot roll itself back and running anyway was
        not confirmed: in that case nothing has been changed and the run is recorded as failed.
        """
        if self.asset_id is None:
            raise GuardUnavailable(
                "This device is not in the inventory, so the run cannot be recorded or undone.")

        self.run = HardeningRun(
            asset_id=self.asset_id, asset_name=self.asset_name, device_type=self.family,
            device_ip=self.device_ip, requested_by=self.user_id, reason=self.reason,
            status="connecting", revert_minutes=self.minutes,
        )
        self.db.add(self.run)
        self.db.commit()
        self.guard.run_id = self.run.id
        self.run.started_at = datetime.utcnow()
        self.run.status = "arming"
        self.db.commit()
        self._event("connect", "done", f"Connected to {self.device_ip}")

        if pre_backup_text:
            self.fingerprint_before = hashlib.sha256(pre_backup_text.encode()).hexdigest()
            self.run.fingerprint_before = self.fingerprint_before
        if pre_backup_id:
            self.run.pre_backup_id = pre_backup_id
            self._event("backup", "done", f"Configuration before the change saved as backup #{pre_backup_id}")
        self.db.commit()

        if not guard_applies:
            # The control changes nothing that would survive, so there is nothing to undo and no
            # guard to claim.
            self.run.guard = GUARD_UNAVAILABLE
            self._event("arm", "info",
                        "This control does not change the device's configuration; no rollback needed")
            self.db.commit()
            return

        available, reason = self.guard.available(executor)
        if not available:
            self.run.guard = GUARD_UNAVAILABLE
            self._event("arm", "failed", reason)
            self._finish("failed", reason)
            if not self.allow_without_auto_revert:
                raise GuardUnavailable(reason)
            # Confirmed: the operator accepted a run with no rollback. Kept, and recorded as such.
            self._event("arm", "info",
                        "Running without a device-side rollback, as confirmed; the saved backup is "
                        "the only way back.")
            return

        try:
            self.guard.arm(executor, self.minutes)
        except Exception as exc:  # noqa: BLE001 - not armed means not safe to start
            self.run.guard = GUARD_REFUSED
            message = f"Could not arm the device's rollback: {exc}"
            self._event("arm", "failed", message)
            self._finish("failed", message)
            raise GuardUnavailable(message) from exc

        self.run.guard = GUARD_ARMED
        self.run.guard_method = self.guard.method
        self._event("arm", "done",
                    f"Rollback armed: {self.guard.method}" if self.family == "junos" else
                    f"Rollback armed: {self.guard.method}, {self.minutes} min unless confirmed")
        self.db.commit()

    # -- after the change ---------------------------------------------------

    def _probe(self) -> bool:
        """Is the device reachable on a new session? Retried: a device that just reloaded sshd can
        take a few seconds to come back.
        """
        import time

        for attempt in range(PROBE_ATTEMPTS):
            if self.guard.probe_access():
                return True
            if attempt < PROBE_ATTEMPTS - 1:
                time.sleep(PROBE_DELAY_SECONDS)
        return False

    def settle(self, *, success: bool, error: Optional[str] = None) -> str:
        """Keep the change or revert it. Returns the final run status.

        ``success`` is whether the run itself got through - not whether every check verified. A
        batch whose checks mostly failed still completed; its per-check verdicts are the record of
        what worked, and undoing the whole batch would also undo the fixes that did verify. What
        decides a revert is the access probe here, or a caller reporting that the apply raised.
        """
        if self.run is None:
            return "failed"

        armed = self.run.guard == GUARD_ARMED

        if success:
            self.run.status = "verifying"
            self.db.commit()
            if armed and not self._probe():
                return self._revert_after_lockout()

            if armed:
                try:
                    self.guard.confirm()
                except Exception as exc:  # noqa: BLE001 - confirmed means keep; if that fails, revert
                    self._event("save", "failed", f"Could not keep the change: {exc}")
                    return self._revert("Could not save and release the rollback; reverted.")
                self._event("save", "done", "Saved on the device; rollback released")
            else:
                self._event("save", "info",
                            "Not saved by NGCorion: this device has no rollback to release")
            return self._finish("succeeded")

        # The change failed. Revert it, whatever the caller's reason.
        if armed:
            return self._revert(error or "The change failed")
        self._finish("failed", error or "The change failed and this device has no rollback")
        return "failed"

    def _revert(self, why: str) -> str:
        self.run.status = "reverting"
        self.db.commit()
        self._event("revert", "running", f"Reverting: {why}")
        if self.guard.revert_now():
            self._event("revert", "done", "The device is back on its previous configuration")
            return self._finish("reverted", why)
        if self.family == "junos":
            self._event("revert", "failed", "Junos rollback could not be verified; review from the console")
            return self._finish("failed", f"{why}. Junos rollback was not verified; check the device.")
        minutes = self.run.revert_minutes if self.run else self.minutes
        self._event("revert", "info",
                    f"The device could not be reached; it reverts on its own within {minutes} min")
        return self._finish(
            "reverted",
            f"{why}. NGCorion could not undo it directly; the device reverts on its own within "
            f"{minutes} min.",
        )

    def _revert_after_lockout(self) -> str:
        """The fresh session failed: this change took the access away. Revert and wait."""
        self._event("verify", "failed", "Could not reconnect after the change")
        if not self.guard.revert_now():
            if self.family == "junos":
                self._event("revert", "failed", "Junos rollback could not be verified; review from the console")
                return self._finish("failed", "Access was lost; Junos rollback was not verified.")
            minutes = self.run.revert_minutes if self.run else self.minutes
            self.run.status = "reverting"
            self.db.commit()
            self._event("revert", "info", f"Waiting for the device to revert on its own ({minutes} min)")
            return self._finish(
                "reverted",
                f"Access was lost after the change. The device reverts on its own within {minutes} min; "
                f"check it from the console if it does not come back.",
            )
        self._event("revert", "done", "The device is back on its previous configuration")
        return self._finish("reverted", "Access was lost after the change; it was reverted.")
