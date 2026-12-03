"""Dashboards and alerts read through a limited operator's asset scope.

The dashboards are the widest aggregate in the product: a figure over the whole
estate tells a delegated operator exactly how much exists beyond what they were
given. Each one therefore has to be asked for the scope, and the raw-SQL ones
have to carry the condition into the statement itself, not merely into a
Python-side filter.
"""
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from fastapi import HTTPException

from app.modules.dashboard import overview as O
from app.modules.dashboard.scoping import filtered, sql_condition


# ----------------------------------------------------------------------
# The shared helpers
# ----------------------------------------------------------------------

def test_no_scope_leaves_the_sql_alone():
    assert sql_condition("asset_id", None) == ("", {})


def test_an_empty_scope_matches_nothing():
    """A limited operator with no asset granted must see zero, not everything."""
    assert sql_condition("asset_id", []) == (" AND FALSE", {})


def test_a_scope_becomes_an_array_condition():
    condition, params = sql_condition("h.asset_id", [3, 5])
    assert condition == " AND h.asset_id = ANY(CAST(:scope_ids AS integer[]))"
    assert params == {"scope_ids": [3, 5]}


def test_no_scope_leaves_an_orm_query_alone():
    sentinel = object()
    assert filtered(sentinel, None, None) is sentinel


# ----------------------------------------------------------------------
# The raw-SQL trend
# ----------------------------------------------------------------------

class _Rows:
    def mappings(self):
        return []


class _DB:
    def __init__(self):
        self.sql = None
        self.params = None

    def execute(self, statement, params=None):
        self.sql, self.params = str(statement), params
        return _Rows()


def test_the_risk_trend_carries_the_scope_into_the_sql():
    db = _DB()
    out = O._series(db, O._RISK_TREND, [datetime(2026, 1, 1)], [3, 5])
    assert "asset_id = ANY(CAST(:scope_ids AS integer[]))" in db.sql
    assert db.params["scope_ids"] == [3, 5]
    assert out == {"points": [], "change": None}


def test_the_compliance_trend_carries_the_scope_into_the_sql():
    db = _DB()
    O._series(db, O._COMPLIANCE_TREND, [datetime(2026, 1, 1)], [7])
    assert "a.asset_id = ANY" not in db.sql          # the column is plain asset_id here
    assert "asset_id = ANY(CAST(:scope_ids AS integer[]))" in db.sql
    assert db.params["scope_ids"] == [7]


def test_an_unlimited_trend_has_no_scope_parameter():
    db = _DB()
    O._series(db, O._RISK_TREND, [datetime(2026, 1, 1)], None)
    assert "scope_ids" not in db.sql
    assert "scope_ids" not in db.params


# ----------------------------------------------------------------------
# Alerts
# ----------------------------------------------------------------------

class _Alert:
    module = "audit"

    def __init__(self, asset_id):
        self.asset_id = asset_id


class _User:
    id = 9


class _AlertDB:
    def __init__(self, alert):
        self.alert = alert

    def get(self, model, pk):
        return self.alert


def _router(monkeypatch, ids):
    from app.modules.alerts import router as R
    monkeypatch.setattr(R, "visible_modules", lambda db, user: ["audit"])
    monkeypatch.setattr(R, "scoped_asset_ids", lambda db, user: ids)
    return R


def test_an_alert_about_an_asset_outside_the_scope_is_a_404(monkeypatch):
    R = _router(monkeypatch, [1, 2])
    with pytest.raises(HTTPException) as err:
        R._own_alert(_AlertDB(_Alert(asset_id=5)), 1, _User())
    assert err.value.status_code == 404


def test_an_alert_without_an_asset_is_organization_wide(monkeypatch):
    R = _router(monkeypatch, [1, 2])
    with pytest.raises(HTTPException) as err:
        R._own_alert(_AlertDB(_Alert(asset_id=None)), 1, _User())
    assert err.value.status_code == 404


def test_an_alert_about_an_asset_in_scope_is_returned(monkeypatch):
    R = _router(monkeypatch, [1, 2])
    alert = _Alert(asset_id=2)
    assert R._own_alert(_AlertDB(alert), 1, _User()) is alert


def test_an_unlimited_user_keeps_every_alert(monkeypatch):
    R = _router(monkeypatch, None)
    alert = _Alert(asset_id=5)
    assert R._own_alert(_AlertDB(alert), 1, _User()) is alert


# ----------------------------------------------------------------------
# Reports
# ----------------------------------------------------------------------

def test_a_report_covers_only_the_scope_of_the_person_it_is_built_for(monkeypatch):
    """service.build passes the report's owner, so a scheduled report is scoped exactly
    like one run by hand."""
    from app.modules.reports import scope as RS
    monkeypatch.setattr(RS, "scoped_asset_ids", lambda db, user: [4, 5])

    class _Q:
        def __init__(self):
            self.filters = 0

        def options(self, *a):
            return self

        def filter(self, expr):
            self.filters += 1
            return self

        def order_by(self, *a):
            return self

        def all(self):
            return []

    class _DB:
        def query(self, *a):
            self.q = _Q()
            return self.q

    db = _DB()
    RS.assets(db, {"mode": "all"}, object())
    assert db.q.filters == 1

    db = _DB()
    RS.assets(db, {"mode": "all"}, None)
    assert db.q.filters == 0


# ----------------------------------------------------------------------
# Organization-wide pages
# ----------------------------------------------------------------------

def test_an_organization_page_is_refused_to_a_limited_operator():
    from app.modules.asset_scope.org_only import require_unlimited

    class _Role:
        value = "user"

    class _User:
        role = _Role()
        asset_scope_mode = "limited"

    with pytest.raises(HTTPException) as err:
        require_unlimited(_User())
    assert err.value.status_code == 403


def test_an_organization_page_stays_open_to_everyone_else():
    from app.modules.asset_scope.org_only import require_unlimited

    class _Role:
        value = "user"

    class _User:
        role = _Role()
        asset_scope_mode = "all"

    user = _User()
    assert require_unlimited(user) is user


def test_group_members_are_cut_to_the_scope(monkeypatch):
    from app.modules.asset_groups import router as R
    monkeypatch.setattr(R, "scoped_asset_ids", lambda db, user: [1, 3])
    assert R._scoped_ids(None, object(), [1, 2, 3, 4]) == [1, 3]

    monkeypatch.setattr(R, "scoped_asset_ids", lambda db, user: None)
    assert R._scoped_ids(None, object(), [1, 2, 3, 4]) == [1, 2, 3, 4]
