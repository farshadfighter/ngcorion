"""
One hardening run on one device, and the guard that made it reversible.

A run exists because hardening used to change a device with nothing to undo it:
a backup was taken, but a backup cannot be restored without the access the
change may have just taken away. Every run now happens inside a dead-man
switch - the device-side revert is armed first, the changes are applied
unsaved, the session is dropped and reopened to prove access survived, and only
then are they kept.

The row is the record of that: which guard was armed, when, what the
verification found, and whether the device kept the change or went back.
``hardening_actions`` rows written by the run point here, so the control-level
detail and the run-level outcome are never two separate stories.

Status walk (any step may instead end the run):

    queued -> connecting -> backing_up -> arming -> applying -> verifying
           -> saving -> succeeded
    ... -> reverting -> reverted
    ... -> failed  (nothing was changed, or the outcome needs a human)
"""

from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.core.database import Base

RUN_ACTIVE_STATUSES = (
    "queued", "connecting", "backing_up", "arming", "applying", "verifying", "saving", "reverting",
)
RUN_FINAL_STATUSES = ("succeeded", "reverted", "failed")

# How the device's own rollback was arranged, so the run is readable after the fact.
GUARD_ARMED = "armed"           # the device reverts unless confirmed
GUARD_UNAVAILABLE = "unavailable"  # this family has no such mechanism
GUARD_REFUSED = "refused"       # armed was asked for and the device said no


class HardeningRun(Base):
    """A hardening run on one device, from the first connection to keep or revert."""

    __tablename__ = "hardening_runs"

    id = Column(Integer, primary_key=True)

    asset_id = Column(
        Integer, ForeignKey("asset_inventory.id", ondelete="CASCADE"), nullable=False, index=True,
        comment="The device the run touched",
    )
    asset_name = Column(String(255), nullable=True)
    device_type = Column(String(30), nullable=False)     # cisco / fortinet / linux / apache / mongodb
    device_ip = Column(String(50), nullable=False)
    requested_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    reason = Column(Text, nullable=False)

    status = Column(String(20), nullable=False, default="queued", index=True)
    revert_minutes = Column(Integer, nullable=False, default=10)
    guard = Column(String(20), nullable=False, default=GUARD_UNAVAILABLE)
    guard_method = Column(String(255), nullable=True)    # what the device does on its own

    pre_backup_id = Column(
        Integer, ForeignKey("device_backups.id", ondelete="SET NULL"), nullable=True,
        comment="The configuration before this run; the undo point",
    )
    fingerprint_before = Column(String(64), nullable=True)

    # [{"at": iso, "step": "...", "status": "done|running|failed|info", "message": "..."}]
    events = Column(JSON, nullable=False, default=list)
    error = Column(Text, nullable=True)

    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    # Set only once a fresh connection proved the change is safe to keep.
    confirmed_at = Column(DateTime, nullable=True)
    reverted_at = Column(DateTime, nullable=True)

    runner = Column(String(160), nullable=True)          # app/core/singleton.runner_tag()

    pre_backup = relationship("DeviceBackup", foreign_keys=[pre_backup_id])
    user = relationship("User")
