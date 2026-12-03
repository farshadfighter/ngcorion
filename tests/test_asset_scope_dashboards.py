"""The dashboards read through a limited operator's scope, against a real database.

Needs a migrated PostgreSQL; every test runs in a transaction that is rolled back.
"""
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models import Asset, AssetType, User, UserRole
from app.models.risk import AssetRiskScore
from app.modules.asset_scope import service as S
from app.modules.dashboard import assets_overview as A
from app.modules.dashboard import risk_overview as R
from app.modules.dashboard import security_score_router as SC
from app.modules.dashboard.scoping import ids_for

NOW = datetime(2099, 6, 1, 12, 0)


@pytest.fixture
def db():
    connection = engine.connect()
    trans = connection.begin()
    session = Session(bind=connection, join_transaction_mode="create_savepoint")
    try:
        yield session
    finally:
        session.close()
        trans.rollback()
        connection.close()


_seq = [0]


def _n():
    _seq[0] += 1
    return _seq[0]


def _user(db, role=UserRole.USER):
    u = User(username=f"scope_dash_{_n()}", email=f"sd{_seq[0]}@corp.example", hashed_password="x",
             role=role, is_active=True)
    db.add(u)
    db.flush()
    return u


def _asset(db, t, **kw):
    kw.setdefault("asset_name", f"sd-{_n()}")
    kw.setdefault("ip_address", f"10.77.{_seq[0] % 250}.1")
    a = Asset(asset_type_id=t.id, **kw)
    db.add(a)
    db.flush()
    return a


def _limited(db, asset):
    u = _user(db)
    S.add_grant(db, u.id, S.GRANT_ASSET, {"asset_id": asset.id})
    S.set_mode(db, u.id, S.SCOPE_MODE_LIMITED)
    return u


def test_the_assets_overview_counts_only_the_scope(db):
    t = AssetType(type_name=f"SD type {_n()}", category="server")
    db.add(t)
    db.flush()
    inside = _asset(db, t, manufacturer="Fortinet")
    _outside = _asset(db, t, manufacturer="Cisco")
    user = _limited(db, inside)

    admin = A.overview(db, _user(db, UserRole.ADMIN), now=NOW)
    limited = A.overview(db, user, now=NOW)

    assert limited["totals"]["total"] == len(ids_for(db, user)) == 1
    assert admin["totals"]["total"] == db.query(func.count(Asset.id)).scalar()
    # Every breakdown row is an in-scope asset; nothing of the other one leaks through.
    assert sum(r["count"] for r in limited["by_type"]) == 1
    assert sum(r["count"] for r in limited["by_vendor"]) == 1
    assert [r["name"] for r in limited["by_vendor"]] == ["Fortinet"]


def test_licence_use_stays_organization_wide(db):
    """A scoped licence count could hide that the licence is full."""
    t = AssetType(type_name=f"SD type {_n()}", category="server")
    db.add(t)
    db.flush()
    inside, _outside = _asset(db, t), _asset(db, t)
    user = _limited(db, inside)
    admin = _user(db, UserRole.ADMIN)

    assert A.overview(db, user, now=NOW)["license"] == A.overview(db, admin, now=NOW)["license"]


def test_the_risk_overview_counts_only_the_scope(db):
    t = AssetType(type_name=f"SD type {_n()}", category="server")
    db.add(t)
    db.flush()
    inside, outside = _asset(db, t), _asset(db, t)
    for a in (inside, outside):
        db.add(AssetRiskScore(asset_id=a.id, final_risk_score=40, risk_level="medium",
                              open_port_score=10, criticality_contribution=1, asset_risk_contribution=1,
                              zone_contribution=1, open_port_contribution=1, audit_contribution=1,
                              hardening_contribution=1, vulnerability_contribution=1))
    db.flush()
    user = _limited(db, inside)

    ids = ids_for(db, user)
    assert R.totals(db, ids)["scored"] == 1
    assert R.factors(db, ids)[0]["average"] == 1.0
    assert sum(z["total"] for z in R.matrix(db, ids)) == 1


def test_the_security_score_counts_only_the_scope(db):
    t = AssetType(type_name=f"SD type {_n()}", category="server")
    db.add(t)
    db.flush()
    inside, _outside = _asset(db, t), _asset(db, t)
    user = _limited(db, inside)

    score, reason, detail = SC._asset_health(db, ids_for(db, user))
    assert detail["total_assets"] == 1
    assert reason is None
