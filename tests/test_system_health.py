"""Health endpoints: the public liveness check and the admin detail."""
import asyncio
import json
from types import SimpleNamespace

import pytest
from sqlalchemy.orm import Session

from app.core.database import engine
from app.core.singleton import SingletonTask
from app.models.user import User, UserRole
from app.modules import system_health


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


def test_public_health_reports_the_database():
    res = system_health.health()
    body = json.loads(res.body)
    assert res.status_code == 200 and body["status"] == "ok" and body["database"] == "ok"
    assert set(body) == {"status", "version", "database"}        # nothing internal


def test_public_health_is_503_without_the_database(monkeypatch):
    class Broken:
        def execute(self, *a):
            raise RuntimeError("down")

        def close(self):
            pass
    monkeypatch.setattr(system_health, "SessionLocal", lambda: Broken())
    res = system_health.health()
    assert res.status_code == 503 and json.loads(res.body)["database"] == "unreachable"


def test_noc_poller_progress_warns_when_the_lock_is_held_but_polls_stopped(db):
    """Holding the NOC poller's lock says a worker claimed the task, not that its loop is alive.
    Every poll stamps last_polled_at, so a stale stamp is the sweep's real pulse - this used to go
    unnoticed while every host's data froze."""
    from datetime import datetime, timedelta

    from app.models.asset import Asset
    from app.models.asset_types import AssetType
    from app.models.noc import AssetSnmpCredential, AssetSnmpStatus

    asset_type = AssetType(type_name="Health Switch", category="network")
    db.add(asset_type)
    db.flush()
    asset = Asset(asset_name="health-switch", asset_type_id=asset_type.id, ip_address="10.9.9.9")
    db.add(asset)
    db.flush()
    db.add(AssetSnmpCredential(asset_id=asset.id, version="v2c", port=161))
    status = AssetSnmpStatus(asset_id=asset.id, reachable=True,
                             last_polled_at=datetime.utcnow() - timedelta(minutes=10))
    db.add(status)
    db.flush()

    check = system_health._noc_poller_progress(db)
    assert check["name"] == "task:noc-poller-progress"
    assert check["status"] == "warning"
    assert "no host was polled" in check["detail"]

    status.last_polled_at = datetime.utcnow()
    db.flush()
    assert system_health._noc_poller_progress(db)["status"] == "ok"


def _request(singletons=()):
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(singletons=list(singletons))))


def test_detail_lists_every_check(db):
    admin = User(username="health_admin", hashed_password="x", role=UserRole.ADMIN)
    out = system_health.health_detail(_request(), admin, db)
    names = [c["name"] for c in out["checks"]]
    for expected in ("database", "migrations", "task:job-scheduler", "task:noc-poller",
                     "task:noc-metrics-retention", "task:cve-auto-update", "scheduled_jobs",
                     "cve_database", "license", "disk_data"):
        assert expected in names
    checks = {c["name"]: c for c in out["checks"]}
    assert checks["migrations"]["status"] == "ok", checks["migrations"]
    # No worker runs the background tasks in a test process.
    assert checks["task:job-scheduler"]["status"] == "error" and out["status"] == "error"


def test_detail_sees_a_running_background_task(db):
    admin = User(username="health_admin2", hashed_password="x", role=UserRole.ADMIN)

    async def scenario():
        async def stop():
            pass
        task = SingletonTask("job-scheduler", lambda: None, stop, retry_seconds=0.05)
        task.start()
        await asyncio.sleep(0.3)
        try:
            out = await asyncio.to_thread(system_health.health_detail, _request([task]), admin, db)
        finally:
            await task.stop()
        return {c["name"]: c for c in out["checks"]}["task:job-scheduler"]

    check = asyncio.run(scenario())
    assert check["status"] == "ok" and "this worker" in check["detail"]


def test_lock_in_another_database_does_not_count(db):
    """Advisory locks are per database: another installation on the same
    Postgres server holding the same key must not look like our task."""
    from sqlalchemy import create_engine, text

    from app.core.singleton import lock_key
    other = create_engine(engine.url.set(database="postgres"))
    try:
        conn = other.connect()
    except Exception:  # noqa: BLE001
        pytest.skip("cannot connect to the 'postgres' database")
    try:
        conn.execute(text("SELECT pg_advisory_lock(:k)"), {"k": lock_key("health-probe-other-db")})
        assert not system_health._lock_held(db, "health-probe-other-db")
        own = engine.connect()
        try:
            own.execute(text("SELECT pg_advisory_lock(:k)"), {"k": lock_key("health-probe-other-db")})
            assert system_health._lock_held(db, "health-probe-other-db")
        finally:
            # Session-level locks outlive close() on a pooled connection.
            own.execute(text("SELECT pg_advisory_unlock_all()"))
            own.close()
    finally:
        conn.execute(text("SELECT pg_advisory_unlock_all()"))
        conn.close()
        other.dispose()
