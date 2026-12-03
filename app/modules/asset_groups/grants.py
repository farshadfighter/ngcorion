"""
Which credential profiles a user may use.

A profile holds a device password the operator never sees; handing a limited
operator every profile would let them reach a device outside their asset scope
by signing in to it with an administrator's credential. So a limited operator
sees and uses only the profiles granted to them, and an administrator grants
them explicitly.

No grant for a user means no limit: every existing deployment and every
full-scope user keeps the old behaviour of seeing all profiles. The limit turns
on only for a limited user who has at least one grant.

Storage is a plain association table (credential_profile_grants) rather than a
new model module, because it carries no behaviour of its own.
"""
from typing import Iterable, List, Optional

from sqlalchemy import Column, DateTime, ForeignKey, Integer, MetaData, Table, UniqueConstraint, func, select
from sqlalchemy.orm import Session

from app.core.database import Base
from app.modules.asset_scope.enforcement import is_limited

_metadata = MetaData()

# Declared on Base.metadata through a Table so Alembic sees it and there is no model class to keep
# in step with the migration.
credential_profile_grants = Table(
    "credential_profile_grants", Base.metadata,
    Column("id", Integer, primary_key=True),
    Column("user_id", Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True),
    Column("profile_id", Integer, ForeignKey("credential_profiles.id", ondelete="CASCADE"),
           nullable=False, index=True),
    Column("granted_by", Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
    Column("granted_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("user_id", "profile_id", name="uq_credential_profile_grant"),
)


def _granted_ids(db: Session, user_id: int) -> List[int]:
    return [r[0] for r in db.execute(
        select(credential_profile_grants.c.profile_id)
        .where(credential_profile_grants.c.user_id == user_id)).all()]


def allowed_profile_ids(db: Session, user, profile_id: int) -> bool:
    """Whether `user` may use this profile. A full-scope user and an admin may use any."""
    if user is None or not is_limited(user):
        return True
    granted = _granted_ids(db, getattr(user, "id", None))
    return not granted or profile_id in granted


def visible_profile_ids(db: Session, user) -> Optional[List[int]]:
    """The profile ids `user` may see, or None for no limit."""
    if user is None or not is_limited(user):
        return None
    granted = _granted_ids(db, user.id)
    return granted or None


def grant(db: Session, user_id: int, profile_ids: Iterable[int], granted_by: Optional[int] = None) -> int:
    """Give a user these profiles (idempotent)."""
    have = set(_granted_ids(db, user_id))
    added = 0
    for pid in set(int(p) for p in profile_ids):
        if pid in have:
            continue
        db.execute(credential_profile_grants.insert().values(
            user_id=user_id, profile_id=pid, granted_by=granted_by))
        added += 1
    db.commit()
    return added


def revoke(db: Session, user_id: int, profile_id: int) -> bool:
    res = db.execute(credential_profile_grants.delete().where(
        (credential_profile_grants.c.user_id == user_id)
        & (credential_profile_grants.c.profile_id == profile_id)))
    db.commit()
    return bool(res.rowcount)
