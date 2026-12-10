"""Enforcement of the asset scope: the write gates, the read filters and the
discovery range.

Pure helpers are tested without a database; the route-coverage test reads the
FastAPI application's own routes and fails when a route that takes an asset id
is added without being listed as covered. That list is the guard against a new
endpoint quietly bypassing the scope.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from fastapi import HTTPException

from app.modules.asset_scope import enforcement as E


class _Role:
    def __init__(self, value):
        self.value = value


class _User:
    def __init__(self, role="user", mode="all", uid=1):
        self.role = _Role(role)
        self.asset_scope_mode = mode
        self.id = uid


# ======================================================================
# Who is limited
# ======================================================================

def test_only_a_limited_non_admin_is_restricted():
    assert not E.is_limited(None)
    assert not E.is_limited(_User(mode="all"))
    assert not E.is_limited(_User(role="admin", mode="limited"))
    assert E.is_limited(_User(mode="limited"))


def test_an_unrestricted_user_needs_no_query(monkeypatch):
    """An "all" user and an admin must not pay for the scope at all."""
    def boom(*_a, **_k):
        raise AssertionError("the scope was consulted for an unrestricted user")
    monkeypatch.setattr(E.service, "effective_ids", boom)

    assert E.scoped_asset_ids(object(), _User(mode="all")) is None
    assert E.scoped_asset_ids(object(), _User(role="admin", mode="limited")) is None


# ======================================================================
# The gate
# ======================================================================

def _limited(monkeypatch, ids):
    monkeypatch.setattr(E.service, "effective_ids", lambda db, uid: list(ids))


def test_an_asset_outside_the_scope_is_404(monkeypatch):
    """404, not 403: a 403 would confirm the asset exists."""
    _limited(monkeypatch, [1, 2])
    E.require_asset_in_scope(object(), _User(mode="limited"), 2)      # inside: no raise
    with pytest.raises(HTTPException) as exc:
        E.require_asset_in_scope(object(), _User(mode="limited"), 3)
    assert exc.value.status_code == 404


def test_a_batch_with_one_asset_outside_the_scope_is_refused(monkeypatch):
    _limited(monkeypatch, [1, 2])
    E.require_assets_in_scope(object(), _User(mode="limited"), [1, 2])
    with pytest.raises(HTTPException) as exc:
        E.require_assets_in_scope(object(), _User(mode="limited"), [1, 3])
    assert exc.value.status_code == 404


def test_an_unrestricted_user_passes_every_gate(monkeypatch):
    def boom(*_a, **_k):
        raise AssertionError("the scope was consulted for an unrestricted user")
    monkeypatch.setattr(E.service, "effective_ids", boom)
    E.require_asset_in_scope(object(), _User(mode="all"), 999)
    E.require_assets_in_scope(object(), _User(mode="all"), [999, 1000])


# ======================================================================
# Discovery ranges
# ======================================================================

def test_a_scan_inside_a_granted_range_is_allowed(monkeypatch):
    monkeypatch.setattr(E, "network_ranges", lambda db, user: ["10.20.0.0/16"])
    E.require_target_in_scope(object(), _User(mode="limited"), "10.20.5.0/24")


def test_a_scan_outside_the_granted_range_is_refused(monkeypatch):
    monkeypatch.setattr(E, "network_ranges", lambda db, user: ["10.20.0.0/16"])
    with pytest.raises(HTTPException) as exc:
        E.require_target_in_scope(object(), _User(mode="limited"), "10.21.0.0/16")
    assert exc.value.status_code == 403


def test_a_scan_wider_than_the_granted_range_is_refused(monkeypatch):
    """Containment, not overlap: a /8 that contains the granted /24 would still reach
    every other address in it."""
    monkeypatch.setattr(E, "network_ranges", lambda db, user: ["10.20.5.0/24"])
    with pytest.raises(HTTPException) as exc:
        E.require_target_in_scope(object(), _User(mode="limited"), "10.0.0.0/8")
    assert exc.value.status_code == 403


def test_a_limited_user_without_a_network_grant_may_not_scan(monkeypatch):
    monkeypatch.setattr(E, "network_ranges", lambda db, user: [])
    with pytest.raises(HTTPException) as exc:
        E.require_target_in_scope(object(), _User(mode="limited"), "10.20.5.0/24")
    assert exc.value.status_code == 403


def test_an_unrestricted_user_may_scan_anywhere(monkeypatch):
    monkeypatch.setattr(E, "network_ranges", lambda db, user: None)
    E.require_target_in_scope(object(), _User(mode="all"), "10.0.0.0/8")


# ======================================================================
# The routes that must call the gate
# ======================================================================

# (path, method) of every route that acts on or returns assets, with the way it is
# covered. A route added later without an entry fails the test below.
COVERED = {
    ('/api/audit/active_directory/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/apache/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/cisco/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/dhcp_server/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/dns_server/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/exchange/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/docker/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/esxi/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/iis/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/bigip/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/gaia/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/h3c/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/huawei/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/junos/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/mikrotik/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/panos/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/kubernetes/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/iosxr/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/nxos/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/linux/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/mariadb/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/mongodb/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/mssql/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/mysql/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/sophos/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/pfsense/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/nginx/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/oracle/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/postgresql/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/sharepoint/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/tomcat/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/redis/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/audit/windows/asset/{asset_id}/history', 'GET'): 'session owner filter (assert_session_access)',
    ('/api/audit/vcenter/asset/{asset_id}/history', 'GET'): 'require_asset_in_scope + session owner filter',
    ('/api/asset-logs/asset/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/assets/', 'GET'): 'scope_query on the list',
    ('/api/assets/', 'POST'): 'new asset (nothing to scope yet)',
    ('/api/assets/export/excel', 'GET'): 'scope_query on the export',
    ('/api/assets/{asset_id}', 'DELETE'): 'require_asset_in_scope',
    ('/api/assets/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/assets/{asset_id}', 'PUT'): 'require_asset_in_scope',
    ('/api/assets/{asset_id}/360', 'GET'): 'require_asset_in_scope',
    ('/api/assets/{asset_id}/addresses', 'GET'): 'addresses_router._asset -> require_asset_in_scope',
    ('/api/assets/{asset_id}/addresses', 'POST'): 'addresses_router._asset -> require_asset_in_scope',
    ('/api/assets/{asset_id}/addresses/{address_id}', 'DELETE'): 'addresses_router._asset -> require_asset_in_scope',
    ('/api/audit-logs/asset/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/cve/assets/{asset_id}/software', 'POST'): 'require_asset_in_scope',
    ('/api/cve/assets/{asset_id}/software/{software_id}', 'DELETE'): 'require_asset_in_scope',
    ('/api/dependencies/asset/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/discovery/assets/{asset_id}/ports', 'GET'): 'require_asset_in_scope',
    ('/api/eol/assets/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/hardening-logs/asset/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/noc/hosts/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/noc/hosts/{asset_id}/credential', 'DELETE'): 'require_asset_in_scope',
    ('/api/noc/hosts/{asset_id}/credential', 'PUT'): 'require_asset_in_scope',
    ('/api/noc/hosts/{asset_id}/metrics', 'GET'): 'require_asset_in_scope',
    ('/api/noc/hosts/{asset_id}/poll', 'POST'): 'require_asset_in_scope',
    ('/api/risk/assets/{asset_id}', 'GET'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/risk/assets/{asset_id}/calculate', 'POST'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/risk/assets/{asset_id}/export/json', 'GET'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/risk/assets/{asset_id}/findings', 'GET'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/risk/assets/{asset_id}/history', 'GET'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/risk/assets/{asset_id}/ports', 'GET'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/risk/assets/{asset_id}/profile', 'GET'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/risk/assets/{asset_id}/profile', 'PUT'): '_get_asset_or_404 -> require_asset_in_scope',
    ('/api/security/asset/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/software/assets/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/software/assets/{asset_id}/changes', 'GET'): 'require_asset_in_scope',
    ('/api/software/assets/{asset_id}/collect', 'POST'): 'require_asset_in_scope',
    ('/api/software/assets/{asset_id}/updates', 'GET'): 'require_asset_in_scope',
    ('/api/tls/assets/{asset_id}', 'GET'): 'require_asset_in_scope',
    ('/api/topology/nodes/{asset_id}/position', 'PATCH'): 'require_asset_in_scope',
}


def _asset_routes(app):
    """Every route whose path names an asset, plus the asset list and export.

    FastAPI keeps an included router as one wrapper on app.routes, so the inner
    routes are read from the wrapper and the include prefix is put back.
    """
    out = set()

    def want(path, methods):
        for m in methods or ():
            if m in ("GET", "POST", "PUT", "PATCH", "DELETE") and (
                    "asset_id" in path or path.rstrip("/") in ("/api/assets", "/api/assets/export/excel")):
                out.add((path, m))

    for route in app.routes:
        if type(route).__name__ == "_IncludedRouter":
            prefix = getattr(route.include_context, "prefix", "") or ""
            for sub in route.original_router.routes:
                want(prefix + getattr(sub, "path", ""), getattr(sub, "methods", set()))
        else:
            want(getattr(route, "path", ""), getattr(route, "methods", set()))
    return out

def test_every_asset_route_is_accounted_for():
    """A new route that takes an asset id must be listed in COVERED, with how it
    enforces the scope - otherwise it silently bypasses it."""
    # Importing app.main creates the tables; the routes do not need a database. The real
    # engine is put back at once, or every test that runs after this one inherits the mock.
    import app.core.database as database
    from sqlalchemy import create_mock_engine
    real_engine = database.engine
    database.engine = create_mock_engine("postgresql+psycopg://unused/db", lambda *a, **k: None)
    try:
        from app.main import app
    finally:
        database.engine = real_engine

    uncovered = sorted(r for r in _asset_routes(app) if r not in COVERED)
    assert not uncovered, (
        "These routes act on an asset without a recorded scope check; add the gate and an "
        f"entry in COVERED: {uncovered}")
