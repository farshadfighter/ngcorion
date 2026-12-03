"""Delegated operators: the scope rules and the materialised scope.

These run against a migrated PostgreSQL in a transaction that is rolled back
(as test_hardening_runs.py does): what is under test is the resolution of rules
to asset ids and what ends up in asset_scope_assets.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.asset_scope import service as S
from app.modules.asset_scope.service import ScopeError


@pytest.fixture
def db():
    from sqlalchemy import event
    from sqlalchemy.orm import Session

    from app.core.database import engine

    connection = engine.connect()
    trans = connection.begin()
    session = Session(bind=connection)
    session.begin_nested()

    @event.listens_for(session, "after_transaction_end")
    def _restart_savepoint(sess, transaction):
        if transaction.nested and not transaction._parent.nested:
            sess.begin_nested()

    try:
        yield session
    finally:
        event.remove(session, "after_transaction_end", _restart_savepoint)
        session.close()
        trans.rollback()
        connection.close()


_seq = [0]


def _next() -> int:
    _seq[0] += 1
    return _seq[0]


@pytest.fixture
def user(db):
    from app.models.user import User

    row = User(username=f"scope_user_{_next()}", hashed_password="x")
    db.add(row)
    db.flush()
    return row


@pytest.fixture
def admin(db):
    from app.models.user import User, UserRole

    row = User(username=f"scope_admin_{_next()}", hashed_password="x", role=UserRole.ADMIN)
    db.add(row)
    db.flush()
    return row


def _asset(db, *, name=None, zone=None, location=None, owner=None):
    from app.models.asset import Asset
    from app.models.asset_types import AssetType

    kind = AssetType(type_name=f"scope_type_{_next()}", category="server")
    db.add(kind)
    db.flush()
    row = Asset(asset_name=name or f"scope-asset-{_next()}", asset_type_id=kind.id,
                ip_address=f"10.0.0.{_next() % 250 + 1}",
                asset_role=zone, location_id=location, owner_id=owner)
    db.add(row)
    db.flush()
    return row


def _location(db, user_id):
    from app.models.asset_locations import AssetLocation

    row = AssetLocation(site_name=f"site-{_next()}", user_id=user_id)
    db.add(row)
    db.flush()
    return row


def _owner(db, user_id):
    from app.models.asset_owners import AssetOwner

    row = AssetOwner(full_name=f"owner-{_next()}", user_id=user_id)
    db.add(row)
    db.flush()
    return row


def _static_group(db, assets):
    from app.models.asset_groups import AssetGroup, AssetGroupMember

    group = AssetGroup(name=f"group-{_next()}", kind="static")
    db.add(group)
    db.flush()
    for a in assets:
        db.add(AssetGroupMember(group_id=group.id, asset_id=a.id))
    db.flush()
    return group


def _dynamic_group(db):
    from app.models.asset_groups import AssetGroup

    group = AssetGroup(name=f"dyn-{_next()}", kind="dynamic", rules=[])
    db.add(group)
    db.flush()
    return group


def _limited(db, user):
    user.asset_scope_mode = "limited"
    db.flush()


# ======================================================================
# Rules
# ======================================================================

def test_a_single_asset_grant_is_materialised_for_a_limited_user(db, user):
    asset = _asset(db)
    _limited(db, user)
    S.add_grant(db, user.id, "asset", {"asset_id": asset.id})

    assert S.effective_ids(db, user.id) == [asset.id]


def test_a_dynamic_group_is_refused_because_it_would_grow_the_delegation(db, user):
    """A dynamic group adds new assets by itself as they match its rules; a delegated scope
    must stay what the administrator handed over."""
    group = _dynamic_group(db)
    with pytest.raises(ScopeError, match="static"):
        S.add_grant(db, user.id, "group", {"group_id": group.id})


def test_a_static_group_zone_location_and_owner_resolve_to_their_assets(db, user):
    site = _location(db, user.id)
    person = _owner(db, user.id)
    in_zone = _asset(db, zone="DMZ")
    at_site = _asset(db, location=site.id)
    owned = _asset(db, owner=person.id)
    grouped = _asset(db)
    group = _static_group(db, [grouped])
    _limited(db, user)

    S.add_grant(db, user.id, "zone", {"zone_name": "DMZ"})
    S.add_grant(db, user.id, "location", {"location_id": site.id})
    S.add_grant(db, user.id, "owner", {"owner_id": person.id})
    S.add_grant(db, user.id, "group", {"group_id": group.id})

    assert set(S.effective_ids(db, user.id)) == {in_zone.id, at_site.id, owned.id, grouped.id}


def test_a_duplicate_rule_is_refused(db, user):
    asset = _asset(db)
    S.add_grant(db, user.id, "asset", {"asset_id": asset.id})
    with pytest.raises(ScopeError, match="already"):
        S.add_grant(db, user.id, "asset", {"asset_id": asset.id})


def test_an_unknown_subject_is_refused(db, user):
    with pytest.raises(ScopeError):
        S.add_grant(db, user.id, "asset", {"asset_id": 999_999})
    with pytest.raises(ScopeError):
        S.add_grant(db, user.id, "zone", {"zone_name": "no-such-zone"})


def test_a_network_grant_is_normalised_and_carries_no_assets(db, user):
    grant = S.add_grant(db, user.id, "network", {"cidr": "10.20.0.0/16"})
    assert grant.cidr == "10.20.0.0/16"
    assert S.effective_ids(db, user.id) == []


def test_a_bad_network_is_refused(db, user):
    with pytest.raises(ScopeError, match="network"):
        S.add_grant(db, user.id, "network", {"cidr": "not-a-network"})


# ======================================================================
# Materialisation
# ======================================================================

def test_a_user_in_all_mode_keeps_no_rows(db, user):
    """The table is only consulted for limited users; stale rows would resurrect an old
    delegation when the user is switched back."""
    asset = _asset(db)
    S.add_grant(db, user.id, "asset", {"asset_id": asset.id})
    assert S.effective_ids(db, user.id) == []


def test_switching_to_limited_writes_the_scope_and_back_clears_it(db, user):
    asset = _asset(db)
    S.add_grant(db, user.id, "asset", {"asset_id": asset.id})

    S.set_mode(db, user.id, "limited")
    assert S.effective_ids(db, user.id) == [asset.id]

    S.set_mode(db, user.id, "all")
    assert S.effective_ids(db, user.id) == []


def test_removing_a_rule_removes_its_assets(db, user):
    a, b = _asset(db), _asset(db)
    _limited(db, user)
    first = S.add_grant(db, user.id, "asset", {"asset_id": a.id})
    S.add_grant(db, user.id, "asset", {"asset_id": b.id})
    assert set(S.effective_ids(db, user.id)) == {a.id, b.id}

    S.delete_grant(db, user.id, first.id)
    assert S.effective_ids(db, user.id) == [b.id]


def test_an_expired_rule_adds_nothing(db, user):
    asset = _asset(db)
    _limited(db, user)
    S.add_grant(db, user.id, "asset", {"asset_id": asset.id},
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    assert S.effective_ids(db, user.id) == []


def test_preview_counts_without_writing(db, user):
    a, b = _asset(db), _asset(db)
    _limited(db, user)
    S.add_grant(db, user.id, "asset", {"asset_id": a.id})

    # An unsaved rule the dialog is about to add.
    out = S.preview(db, user.id, extra=[{"kind": "asset", "asset_id": b.id}])
    assert out["assets"] == 2
    assert {row["kind"] for row in out["by_grant"]} == {"asset"}
    assert len(out["by_grant"]) == 2

    # Preview wrote nothing.
    assert S.effective_ids(db, user.id) == [a.id]


def test_rebuilding_picks_up_a_new_member_of_a_static_group(db, user):
    group = _static_group(db, [])
    _limited(db, user)
    S.add_grant(db, user.id, "group", {"group_id": group.id})
    assert S.effective_ids(db, user.id) == []

    from app.models.asset_groups import AssetGroupMember
    asset = _asset(db)
    db.add(AssetGroupMember(group_id=group.id, asset_id=asset.id))
    db.flush()

    # Materialised: the new member is not in the scope until a rebuild.
    assert S.effective_ids(db, user.id) == []
    S.rebuild(db, user.id)
    assert S.effective_ids(db, user.id) == [asset.id]


# ======================================================================
# Pure validation (no database)
# ======================================================================

def test_a_network_subject_is_normalised_and_validated():
    field, value = S._subject_given("network", {"cidr": "10.20.5.9/16"})
    assert field == "cidr" and value == "10.20.0.0/16"
    with pytest.raises(ScopeError, match="network"):
        S._subject_given("network", {"cidr": "not-a-network"})


def test_an_unknown_kind_is_refused():
    with pytest.raises(ScopeError, match="kind"):
        S._subject_given("everything", {})


def test_a_zone_subject_must_not_be_blank():
    with pytest.raises(ScopeError, match="zone"):
        S._subject_given("zone", {"zone_name": "   "})
