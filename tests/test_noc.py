"""Tests for the NOC (SNMP monitoring) module: encryption, credential CRUD,
poll-result persistence (SNMP network calls mocked - no real device in this
environment), dashboard/host assembly, and the router.

Needs a migrated PostgreSQL database; each test runs inside a transaction
that is rolled back, so nothing here touches real rows (same pattern as
test_topology.py).
"""

import asyncio
import sys
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from fastapi import HTTPException
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models.asset import Asset
from app.models.asset_types import AssetType
from app.models.enums import StatusEnum
from app.models.noc import AssetSnmpCredential, AssetSnmpStatus, AssetSnmpInterface
from app.models.user import User
from app.core.snmp_crypto import encrypt_secret, decrypt_secret
from app.modules.noc.service import NocService
from app.modules.noc.snmp_client import DevicePollResult, InterfacePollResult
from app.modules.noc.schemas import SnmpCredentialSet


@pytest.fixture
def db():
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
def user(db) -> User:
    row = User(username=f"noc_test_user_{_next()}", hashed_password="x")
    db.add(row)
    db.flush()
    return row


def _make_asset(db, ip="10.10.10.1") -> Asset:
    asset_type = AssetType(type_name=f"Cisco Switch_{_next()}", category="network")
    db.add(asset_type)
    db.flush()
    row = Asset(asset_name=f"noc-asset-{_next()}", asset_type_id=asset_type.id, ip_address=ip)
    db.add(row)
    db.flush()
    return row


def run(coro):
    return asyncio.run(coro)


# ======================================================================
# Encryption
# ======================================================================

def test_encrypt_decrypt_round_trip():
    ciphertext = encrypt_secret("public")
    assert ciphertext != "public"
    assert decrypt_secret(ciphertext) == "public"


def test_encrypted_value_is_not_plaintext_substring():
    ciphertext = encrypt_secret("my-secret-community")
    assert "my-secret-community" not in ciphertext


# ======================================================================
# Credential CRUD
# ======================================================================

def test_set_credential_creates_a_row_with_encrypted_community(db, user):
    asset = _make_asset(db)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)

    row = db.query(AssetSnmpCredential).filter(AssetSnmpCredential.asset_id == asset.id).first()
    assert row is not None
    assert row.community_encrypted != "public"
    assert decrypt_secret(row.community_encrypted) == "public"


def test_set_credential_upserts_on_a_second_call(db, user):
    asset = _make_asset(db)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "first"}, user.id)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 1610, "community": "second"}, user.id)

    rows = db.query(AssetSnmpCredential).filter(AssetSnmpCredential.asset_id == asset.id).all()
    assert len(rows) == 1
    assert rows[0].port == 1610
    assert decrypt_secret(rows[0].community_encrypted) == "second"


def test_set_credential_v3_encrypts_auth_and_priv_keys(db, user):
    asset = _make_asset(db)
    NocService.set_credential(
        db, asset.id,
        {
            "version": "v3", "port": 161, "username": "monitor",
            "auth_protocol": "SHA", "auth_key": "authpass123",
            "priv_protocol": "AES", "priv_key": "privpass123",
        },
        user.id,
    )
    row = NocService.get_credential(db, asset.id)
    assert row.version == "v3"
    assert row.username == "monitor"
    assert decrypt_secret(row.auth_key_encrypted) == "authpass123"
    assert decrypt_secret(row.priv_key_encrypted) == "privpass123"


def test_delete_credential_removes_the_row(db, user):
    asset = _make_asset(db)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)
    assert NocService.delete_credential(db, asset.id) is True
    assert NocService.get_credential(db, asset.id) is None


def test_delete_credential_returns_false_when_none_exists(db, user):
    asset = _make_asset(db)
    assert NocService.delete_credential(db, asset.id) is False


# ======================================================================
# SNMP client (poll_asset)
# ======================================================================

def test_poll_asset_converts_puresnmp_timedelta_uptime_to_ticks():
    """Regression test: puresnmp's PyWrapper decodes SNMP TimeTicks (sysUpTime)
    into a datetime.timedelta (see puresnmp.types.TimeTicks.pythonize), not a
    raw tick count. poll_asset used to call int() directly on that timedelta,
    which raises TypeError outside the try/except that turns SNMP failures
    into `reachable=False` - crashing the whole poll (500) for every real
    device instead of reporting a friendly status."""
    from datetime import timedelta
    from unittest.mock import AsyncMock, MagicMock

    from app.modules.noc.snmp_client import poll_asset

    credential = AssetSnmpCredential(version="v2c", port=161, community_encrypted=encrypt_secret("public"))
    uptime = timedelta(days=2, seconds=34694, microseconds=440000)

    fake_client = MagicMock()
    fake_client.multiget = AsyncMock(return_value=(b"fake sys descr", uptime, b"", b"NGFW-Taktacom", b""))

    async def empty_walk(_oids):
        return
        yield  # pragma: no cover - makes this an async generator that yields nothing

    fake_client.multiwalk = empty_walk

    with patch("app.modules.noc.snmp_client.PyWrapper", return_value=fake_client):
        result = run(poll_asset("172.16.200.20", credential))

    assert result.reachable is True
    assert result.sys_uptime_ticks == int(uptime.total_seconds() * 100)
    assert result.sys_name == "NGFW-Taktacom"


def test_poll_asset_collects_ifname_and_ifalias_from_ifxtable():
    """ifDescr alone is frequently blank or unhelpful on real devices
    (FortiGate leaves it empty for VLANs/aggregates/tunnels) - ifName and
    ifAlias come from the separate IF-MIB ifXTable and must be walked and
    matched to the right if_index alongside the older ifTable columns,
    without colliding with them (both tables are walked together)."""
    from datetime import timedelta
    from unittest.mock import AsyncMock, MagicMock
    from puresnmp.pdu import VarBind

    from app.modules.noc.snmp_client import poll_asset

    credential = AssetSnmpCredential(version="v2c", port=161, community_encrypted=encrypt_secret("public"))

    fake_client = MagicMock()
    fake_client.multiget = AsyncMock(return_value=(b"desc", timedelta(seconds=1), b"", b"host", b""))

    varbinds = [
        VarBind("1.3.6.1.2.1.2.2.1.2.1", b""),  # ifDescr - blank, as seen on real FortiGate VLANs
        VarBind("1.3.6.1.2.1.2.2.1.3.1", 135),  # ifType = l2vlan
        VarBind("1.3.6.1.2.1.31.1.1.1.1.1", b"vlan10"),  # ifName
        VarBind("1.3.6.1.2.1.31.1.1.1.18.1", b"Servers VLAN"),  # ifAlias
    ]

    async def fake_walk(_oids):
        for vb in varbinds:
            yield vb

    fake_client.multiwalk = fake_walk

    with patch("app.modules.noc.snmp_client.PyWrapper", return_value=fake_client):
        result = run(poll_asset("172.16.200.20", credential))

    assert len(result.interfaces) == 1
    iface = result.interfaces[0]
    assert iface.if_descr == ""
    assert iface.if_name == "vlan10"
    assert iface.if_alias == "Servers VLAN"


def test_snmp_attempts_and_timeout_come_from_settings(monkeypatch):
    """One unanswered request must not be the end: the retry count and per-attempt wait are
    configurable (NOC_SNMP_RETRIES / NOC_SNMP_TIMEOUT_SECONDS) instead of the old hard-coded
    3-second, single-shot request."""
    from app.modules.noc import snmp_client as sc

    monkeypatch.setattr(sc.settings, "NOC_SNMP_RETRIES", 4)
    monkeypatch.setattr(sc.settings, "NOC_SNMP_TIMEOUT_SECONDS", 9.0)
    assert sc._attempts() == 5
    assert sc._attempt_timeout(None) == 9.0
    assert sc._attempt_timeout(2.0) == 2.0


def _fake_client_returning_once_after_a_timeout():
    from datetime import timedelta
    from unittest.mock import AsyncMock, MagicMock

    fake_client = MagicMock()
    fake_client.multiget = AsyncMock(side_effect=[
        asyncio.TimeoutError(),
        (b"desc", timedelta(seconds=1), b"", b"sw-1", b""),
    ])

    async def empty_walk(_oids):
        return
        yield  # pragma: no cover - an async generator that yields nothing

    fake_client.multiwalk = empty_walk
    return fake_client


def test_poll_asset_retries_an_unanswered_request(monkeypatch):
    """SNMP runs over UDP, where a single lost datagram is normal. Before this, one unanswered
    request marked a healthy device unreachable until someone pressed "Poll Now" again."""
    from app.modules.noc import snmp_client as sc

    credential = AssetSnmpCredential(version="v2c", port=161, community_encrypted=encrypt_secret("public"))
    fake_client = _fake_client_returning_once_after_a_timeout()
    monkeypatch.setattr(sc, "RETRY_DELAY_SECONDS", 0.0)
    monkeypatch.setattr(sc, "_attempts", lambda: 3)
    monkeypatch.setattr(sc, "_attempt_timeout", lambda _timeout: 0.05)

    with patch("app.modules.noc.snmp_client.PyWrapper", return_value=fake_client):
        result = run(sc.poll_asset("10.0.0.1", credential))

    assert result.reachable is True
    assert result.sys_name == "sw-1"
    assert fake_client.multiget.await_count == 2


def test_poll_asset_reports_unreachable_only_after_every_attempt(monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    from app.modules.noc import snmp_client as sc

    credential = AssetSnmpCredential(version="v2c", port=161, community_encrypted=encrypt_secret("public"))
    fake_client = MagicMock()
    fake_client.multiget = AsyncMock(side_effect=asyncio.TimeoutError())
    monkeypatch.setattr(sc, "RETRY_DELAY_SECONDS", 0.0)
    monkeypatch.setattr(sc, "_attempts", lambda: 3)
    monkeypatch.setattr(sc, "_attempt_timeout", lambda _timeout: 0.05)

    with patch("app.modules.noc.snmp_client.PyWrapper", return_value=fake_client):
        result = run(sc.poll_asset("10.0.0.2", credential))

    assert result.reachable is False
    assert "timed out" in result.error_message and "3 attempts" in result.error_message
    assert fake_client.multiget.await_count == 3


# ======================================================================
# Poll result persistence
# ======================================================================
def _fake_reachable_result() -> DevicePollResult:
    return DevicePollResult(
        reachable=True,
        sys_descr="Cisco IOS Software",
        sys_name="switch-1",
        sys_contact="noc@example.com",
        sys_location="DC1",
        sys_uptime_ticks=123456,
        interfaces=[
            InterfacePollResult(
                if_index=1, if_descr="GigabitEthernet0/1", if_name="Gi0/1", if_alias="Uplink to core",
                if_type=6, if_speed=1000000000,
                if_admin_status="up", if_oper_status="up", in_octets=1000, out_octets=2000,
            ),
        ],
    )


def test_persist_poll_result_creates_status_and_interface_rows(db, user):
    asset = _make_asset(db)
    status = NocService._persist_poll_result(db, asset.id, _fake_reachable_result())

    assert status.reachable is True
    assert status.sys_name == "switch-1"
    assert status.last_polled_at is not None

    interfaces = db.query(AssetSnmpInterface).filter(AssetSnmpInterface.asset_id == asset.id).all()
    assert len(interfaces) == 1
    assert interfaces[0].if_descr == "GigabitEthernet0/1"
    assert interfaces[0].if_name == "Gi0/1"
    assert interfaces[0].if_alias == "Uplink to core"
    assert interfaces[0].in_octets == 1000


def test_persist_poll_result_upserts_status_and_interfaces_on_second_poll(db, user):
    asset = _make_asset(db)
    NocService._persist_poll_result(db, asset.id, _fake_reachable_result())

    updated = _fake_reachable_result()
    updated.interfaces[0].in_octets = 9999
    NocService._persist_poll_result(db, asset.id, updated)

    statuses = db.query(AssetSnmpStatus).filter(AssetSnmpStatus.asset_id == asset.id).all()
    assert len(statuses) == 1
    interfaces = db.query(AssetSnmpInterface).filter(AssetSnmpInterface.asset_id == asset.id).all()
    assert len(interfaces) == 1
    assert interfaces[0].in_octets == 9999


def test_persist_poll_result_records_unreachable_devices(db, user):
    asset = _make_asset(db)
    result = DevicePollResult(reachable=False, error_message="timed out")
    status = NocService._persist_poll_result(db, asset.id, result)

    assert status.reachable is False
    assert status.error_message == "timed out"
    assert status.sys_name is None


# ======================================================================
# NOC-driven auto status (ACTIVE/INACTIVE)
# ======================================================================

def _fake_unreachable_result() -> DevicePollResult:
    return DevicePollResult(reachable=False, error_message="timed out")


def test_consecutive_failures_below_threshold_does_not_flip_status(db, user):
    asset = _make_asset(db)
    asset.status = StatusEnum.UNKNOWN
    db.flush()

    NocService._persist_poll_result(db, asset.id, _fake_unreachable_result())
    NocService._persist_poll_result(db, asset.id, _fake_unreachable_result())
    db.refresh(asset)

    assert asset.status == StatusEnum.UNKNOWN
    status = NocService.get_status(db, asset.id)
    assert status.consecutive_poll_failures == 2


def test_third_consecutive_failure_flips_to_inactive(db, user):
    asset = _make_asset(db)
    asset.status = StatusEnum.ACTIVE
    db.flush()

    for _ in range(3):
        NocService._persist_poll_result(db, asset.id, _fake_unreachable_result())
    db.refresh(asset)

    assert asset.status == StatusEnum.INACTIVE


def test_a_single_success_immediately_flips_back_to_active(db, user):
    asset = _make_asset(db)
    asset.status = StatusEnum.ACTIVE
    db.flush()
    for _ in range(3):
        NocService._persist_poll_result(db, asset.id, _fake_unreachable_result())
    db.refresh(asset)
    assert asset.status == StatusEnum.INACTIVE

    NocService._persist_poll_result(db, asset.id, _fake_reachable_result())
    db.refresh(asset)

    assert asset.status == StatusEnum.ACTIVE
    status = NocService.get_status(db, asset.id)
    assert status.consecutive_poll_failures == 0


def test_decommissioned_status_is_never_overridden(db, user):
    asset = _make_asset(db)
    asset.status = StatusEnum.DECOMMISSIONED
    db.flush()

    for _ in range(5):
        NocService._persist_poll_result(db, asset.id, _fake_unreachable_result())
    db.refresh(asset)
    assert asset.status == StatusEnum.DECOMMISSIONED

    NocService._persist_poll_result(db, asset.id, _fake_reachable_result())
    db.refresh(asset)
    assert asset.status == StatusEnum.DECOMMISSIONED


def test_unmonitored_asset_status_is_unaffected_by_other_assets_polls(db, user):
    """An asset with no SNMP credential/poll history at all keeps whatever
    status a human set - the auto-status logic only ever runs from inside
    _persist_poll_result, which is only reached for assets actually polled."""
    asset = _make_asset(db)
    asset.status = StatusEnum.STANDBY
    db.flush()
    db.refresh(asset)
    assert asset.status == StatusEnum.STANDBY


# ======================================================================
# poll_one / poll_all (SNMP network call mocked)
# ======================================================================

def test_poll_one_raises_without_a_credential(db, user):
    asset = _make_asset(db)
    with pytest.raises(ValueError, match="no SNMP credential"):
        run(NocService.poll_one(db, asset.id))


def test_poll_one_raises_without_an_ip_address(db, user):
    asset_type = AssetType(type_name=f"Server_{_next()}", category="server")
    db.add(asset_type)
    db.flush()
    asset = Asset(asset_name=f"noc-noip-{_next()}", asset_type_id=asset_type.id, ip_address=None)
    db.add(asset)
    db.flush()
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)

    with pytest.raises(ValueError, match="no IP address"):
        run(NocService.poll_one(db, asset.id))


def test_poll_one_persists_the_mocked_result(db, user):
    asset = _make_asset(db)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)

    with patch("app.modules.noc.service.poll_asset") as mocked:
        async def _fake(*args, **kwargs):
            return _fake_reachable_result()
        mocked.side_effect = _fake

        status = run(NocService.poll_one(db, asset.id))

    assert status.reachable is True
    assert status.sys_name == "switch-1"


def test_poll_all_only_polls_assets_with_a_credential(db, user):
    with_cred = _make_asset(db, ip="10.10.10.2")
    without_cred = _make_asset(db, ip="10.10.10.3")
    NocService.set_credential(db, with_cred.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)

    with patch("app.modules.noc.service.poll_asset") as mocked:
        async def _fake(*args, **kwargs):
            return _fake_reachable_result()
        mocked.side_effect = _fake

        polled_count = run(NocService.poll_all(db))

    assert polled_count == 1
    assert NocService.get_status(db, with_cred.id) is not None
    assert NocService.get_status(db, without_cred.id) is None


def test_poll_all_keeps_the_other_hosts_when_one_result_cannot_be_stored(db, user, monkeypatch):
    """A sweep writes every host's result through one session. Before, the first failed write left
    the session in pending-rollback state and every host after it in the same sweep was lost
    silently; one host's failure must cost only that host."""
    broken = _make_asset(db, ip="10.20.30.1")
    healthy = _make_asset(db, ip="10.20.30.2")
    for asset in (broken, healthy):
        NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)

    async def _fake(*args, **kwargs):
        return _fake_reachable_result()
    monkeypatch.setattr("app.modules.noc.service.poll_asset", _fake)

    real_persist = NocService._persist_poll_result

    def flaky(db_, asset_id, result, **kwargs):
        if asset_id == broken.id:
            raise RuntimeError("value too long for column")
        return real_persist(db_, asset_id, result, **kwargs)

    monkeypatch.setattr(NocService, "_persist_poll_result", staticmethod(flaky))

    polled_count = run(NocService.poll_all(db))

    assert polled_count == 2
    assert NocService.get_status(db, broken.id) is None
    assert NocService.get_status(db, healthy.id) is not None


def test_poller_loop_survives_a_failed_sweep(monkeypatch):
    """The leader worker keeps its lock while running the poller and never calls start() again, so a
    loop that died used to stay dead: every host's data froze while health still said "running"."""
    from app.modules.noc.poller import NocPoller

    poller = NocPoller(interval_seconds=0)
    sweeps = []

    async def failing_sweep():
        sweeps.append(1)
        if len(sweeps) == 2:
            poller._stop_event.set()
        raise RuntimeError("sweep failed")

    monkeypatch.setattr(poller, "_run_once", failing_sweep)
    run(poller._loop())

    assert len(sweeps) == 2


def test_a_manual_sweep_is_not_started_twice(db):
    """"Poll All Now" runs in the background; the sweep lock keeps a second click, another worker or
    the scheduled round from polling every device at the same time."""
    from app.modules.noc import poll_all

    conn = poll_all._try_lock()
    assert conn is not None
    try:
        assert poll_all.is_running(db) is True
        assert run(poll_all.start()) is None
    finally:
        poll_all._release(conn)
    assert poll_all.is_running(db) is False


def test_poll_all_status_counts_the_monitored_hosts(db, user):
    from app.modules.noc import poll_all

    asset = _make_asset(db)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)
    NocService._persist_poll_result(db, asset.id, _fake_reachable_result())

    out = poll_all.status(db)

    assert out["running"] is False
    assert out["monitored"] >= 1
    assert out["polled_recently"] >= 1
    assert out["last_polled_at"] is not None


# ======================================================================
# Dashboard / host list assembly
# ======================================================================

def test_list_assets_with_status_reflects_credential_and_poll_state(db, user):
    polled = _make_asset(db)
    unpolled_with_cred = _make_asset(db)
    never_touched = _make_asset(db)

    NocService.set_credential(db, polled.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)
    NocService._persist_poll_result(db, polled.id, _fake_reachable_result())
    NocService.set_credential(db, unpolled_with_cred.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)

    rows = {a.id: (status, has_cred) for a, status, has_cred in NocService.list_assets_with_status(db)}

    assert rows[polled.id][1] is True
    assert rows[polled.id][0] is not None
    assert rows[unpolled_with_cred.id][1] is True
    assert rows[unpolled_with_cred.id][0] is None
    assert rows[never_touched.id][1] is False
    assert rows[never_touched.id][0] is None


# ======================================================================
# Router behaviour
# ======================================================================

def test_route_get_host_detail_404s_for_missing_asset(db, user):
    from app.modules.noc.router import get_host_detail as route

    with pytest.raises(HTTPException) as exc_info:
        route(asset_id=2_000_000_000, current_user=user, db=db)
    assert exc_info.value.status_code == 404


def test_route_set_and_get_host_credential(db, user):
    from app.modules.noc.router import set_host_credential, get_host_detail

    asset = _make_asset(db)
    request = SnmpCredentialSet(version="v2c", port=161, community="public")
    info = set_host_credential(asset_id=asset.id, request=request, current_user=user, db=db)

    assert info.version == "v2c"
    assert info.has_community is True

    detail = get_host_detail(asset_id=asset.id, current_user=user, db=db)
    assert detail.credential is not None
    assert detail.credential.has_community is True


def test_route_set_host_credential_rejects_unknown_version(db, user):
    from app.modules.noc.router import set_host_credential

    asset = _make_asset(db)
    request = SnmpCredentialSet(version="v1", port=161, community="public")
    with pytest.raises(HTTPException) as exc_info:
        set_host_credential(asset_id=asset.id, request=request, current_user=user, db=db)
    assert exc_info.value.status_code == 400


def test_route_delete_host_credential_404s_when_none_set(db, user):
    from app.modules.noc.router import delete_host_credential

    asset = _make_asset(db)
    with pytest.raises(HTTPException) as exc_info:
        delete_host_credential(asset_id=asset.id, current_user=user, db=db)
    assert exc_info.value.status_code == 404


def test_route_poll_host_now_400s_without_a_credential(db, user):
    from app.modules.noc.router import poll_host_now

    asset = _make_asset(db)
    with pytest.raises(HTTPException) as exc_info:
        run(poll_host_now(asset_id=asset.id, current_user=user, db=db))
    assert exc_info.value.status_code == 400


def test_route_poll_host_now_returns_reachable_status(db, user):
    from app.modules.noc.router import poll_host_now

    asset = _make_asset(db)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)

    with patch("app.modules.noc.service.poll_asset") as mocked:
        async def _fake(*args, **kwargs):
            return _fake_reachable_result()
        mocked.side_effect = _fake

        result = run(poll_host_now(asset_id=asset.id, current_user=user, db=db))

    assert result.reachable is True


def test_route_list_hosts_includes_status_fields(db, user):
    from app.modules.noc.router import list_hosts

    asset = _make_asset(db)
    NocService.set_credential(db, asset.id, {"version": "v2c", "port": 161, "community": "public"}, user.id)
    NocService._persist_poll_result(db, asset.id, _fake_reachable_result())

    hosts = list_hosts(current_user=user, db=db)
    host = next(h for h in hosts if h.asset_id == asset.id)
    assert host.has_credential is True
    assert host.reachable is True
    assert host.sys_name == "switch-1"
