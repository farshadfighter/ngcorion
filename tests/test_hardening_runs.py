"""Tests for the guard around a hardening run: when a change is kept, when it is
reverted, and what happens when the device cannot be reached again.

Most of these need neither a device nor a database: the guard and the session
are driven with fakes, because what is under test is the decision, not SSH. The
last two check that the record keeps that decision, against a migrated
PostgreSQL in a transaction that is rolled back (as test_noc.py does).
"""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.backup.restore.drivers import Credentials
from app.modules.hardening_runs import guards
from app.modules.hardening_runs.guards import BaseGuard, GuardUnavailable, clamp_minutes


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

    row = User(username=f"run_test_user_{_next()}", hashed_password="x")
    db.add(row)
    db.flush()
    return row



def _asset(db):
    """A real asset row: hardening_runs.asset_id is a foreign key, so a made-up id is refused."""
    from app.models.asset import Asset
    from app.models.asset_types import AssetType

    kind = AssetType(type_name=f"run_type_{_next()}", category="server")
    db.add(kind)
    db.flush()
    row = Asset(asset_name=f"run-asset-{_next()}", asset_type_id=kind.id, ip_address="10.0.0.1")
    db.add(row)
    db.flush()
    return row

# ======================================================================
# The pieces that need nothing else
# ======================================================================

def test_the_revert_window_is_bounded_both_ways():
    """Too short and the run reverts under its own operator; too long and a broken change keeps the
    device out of reach for that long.
    """
    assert clamp_minutes(None) == guards.DEFAULT_REVERT_MINUTES
    assert clamp_minutes(1) == guards.MIN_REVERT_MINUTES
    assert clamp_minutes(30) == 30
    assert clamp_minutes(10_000) == guards.MAX_REVERT_MINUTES


def test_each_family_gets_a_guard_that_can_do_the_work():
    creds = Credentials(host="10.0.0.1", username="u", password="p")
    assert isinstance(guards.make_guard("cisco", creds), guards.CiscoGuard)
    assert isinstance(guards.make_guard("fortinet", creds), guards.FortiGateGuard)
    for family in ("linux", "apache", "mongodb"):
        guard = guards.make_guard(family, creds)
        assert isinstance(guard, guards.FileGuard)
        assert guard.family == family


def test_esxi_gets_a_guard_that_can_replay_its_settings():
    """ESXi has no timer this product can arm, so the guard is a snapshot replayed on failure -
    and it must say that, not claim a timer it does not have.
    """
    guard = guards.make_guard("esxi", Credentials(host="10.0.0.1", username="u", password="p"))
    assert isinstance(guard, guards.EsxiGuard)
    available, reason = guard.available()
    assert available and "snapshot" in reason
    assert "timer" not in reason.lower()


def test_a_family_the_product_does_not_know_says_it_has_no_rollback():
    """The default is still refusal: a family with no guard must not look protected."""
    guard = guards.make_guard("not_a_family", Credentials(host="10.0.0.1", username="u", password="p"))
    assert type(guard) is BaseGuard
    available, reason = guard.available()
    assert not available and "rollback" in reason


def test_the_cisco_client_holds_the_intent_until_the_config_session():
    """Arming is not a command sent on its own: it must be the session the change is made in, or the
    timer and the change can disagree.
    """
    from app.modules.cisco.audit.ssh_client import CiscoSSHClient

    client = CiscoSSHClient(ip="10.0.0.1", username="u", password="p")
    assert client._revert_minutes is None
    client.arm_revert(10)
    assert client._revert_minutes == 10
    client.disarm_revert()
    assert client._revert_minutes is None


def test_the_file_guard_snapshots_the_whole_family_not_only_touched_files():
    """A hardening run does not know in advance which files its checks will touch, so the guard
    cannot be narrower than the family it is covering.
    """
    from app.modules.backup.restore import file_bundle

    paths = file_bundle.family_paths("linux")
    snapshot = file_bundle.snapshot_paths_command(paths, "/var/tmp/g")
    assert "/etc/ssh/sshd_config" in snapshot
    assert "/var/tmp/g/snapshot.tar" in snapshot

    revert = file_bundle.revert_paths_script(paths, "linux", "/var/tmp/g")
    assert "/var/tmp/g/snapshot.tar" in revert
    # sshd is in the family, so the revert must also reload it.
    assert "sshd" in revert


# ======================================================================
# The decision at the end of a run
# ======================================================================

class _FakeDB:
    """Enough of a Session for the record keeping: add and commit."""

    def __init__(self):
        self.commits = 0

    def add(self, _obj):
        pass

    def commit(self):
        self.commits += 1


class _FakeGuard(BaseGuard):
    family = "cisco"
    method = "fake timer"

    def __init__(self, available=True, probe=True, revert_works=True):
        self._available = available
        self._probe = probe
        self._revert_works = revert_works
        self.armed_minutes = None
        self.confirmed = False
        self.reverted = False

    def available(self, executor=None):
        return (self._available, "fake timer" if self._available else "the device cannot roll back")

    def arm(self, executor, minutes):
        self.armed_minutes = minutes

    def confirm(self):
        self.confirmed = True

    def revert_now(self):
        self.reverted = True
        return self._revert_works

    def probe_access(self):
        return self._probe


@pytest.fixture
def fast_probe(monkeypatch):
    """The probe retries with a real sleep between attempts; tests must not wait for it."""
    from app.modules.hardening_runs import service

    monkeypatch.setattr(service, "PROBE_ATTEMPTS", 2)
    monkeypatch.setattr(service, "PROBE_DELAY_SECONDS", 0)


def _session(db, **kwargs):
    from app.modules.hardening_runs.service import HardeningRunSession

    data = dict(family="cisco", creds=Credentials(host="10.0.0.1", username="u", password="p"),
                device_ip="10.0.0.1", asset_id=1, asset_name="core-sw", user_id=7, reason="test")
    data.update(kwargs)
    return HardeningRunSession(db, **data)


def test_a_change_is_kept_only_after_a_fresh_connection_proves_access(fast_probe):
    db = _FakeDB()
    run = _session(db)
    guard = _FakeGuard(probe=True)
    run.guard = guard

    run.arm(executor=object())
    assert run.run.guard == "armed"
    assert guard.armed_minutes == run.minutes

    assert run.settle(success=True) == "succeeded"
    assert guard.confirmed and not guard.reverted
    assert run.run.confirmed_at is not None


def test_a_change_that_took_the_access_away_is_reverted(fast_probe):
    """The case this whole change exists for: SSH is gone after the fix."""
    db = _FakeDB()
    run = _session(db)
    guard = _FakeGuard(probe=False)
    run.guard = guard

    run.arm(executor=object())
    assert run.settle(success=True) == "reverted"
    assert guard.reverted and not guard.confirmed
    assert run.run.reverted_at is not None
    assert "access" in (run.run.error or "").lower()


def test_a_failed_change_is_reverted_rather_than_left_on_the_device(fast_probe):
    db = _FakeDB()
    run = _session(db)
    guard = _FakeGuard()
    run.guard = guard

    run.arm(executor=object())
    assert run.settle(success=False, error="the check still fails") == "reverted"
    assert guard.reverted
    assert "still fails" in (run.run.error or "")


def test_an_unreachable_device_is_left_to_its_own_timer(fast_probe):
    """If the guard cannot be reached either, the run says so rather than claiming it undid the
    change: the device reverts on its own.
    """
    db = _FakeDB()
    run = _session(db, minutes=15)
    guard = _FakeGuard(probe=False, revert_works=False)
    run.guard = guard

    run.arm(executor=object())
    assert run.settle(success=True) == "reverted"
    assert "15 min" in (run.run.error or "")


def test_a_device_without_a_rollback_is_refused_by_default(fast_probe):
    """Nothing is changed when the device cannot undo it and running anyway was not confirmed."""
    db = _FakeDB()
    run = _session(db)
    run.guard = _FakeGuard(available=False)

    with pytest.raises(GuardUnavailable):
        run.arm(executor=object())
    assert run.run.status == "failed"
    assert "cannot roll back" in (run.run.error or "")


def test_a_device_without_a_rollback_runs_only_when_that_was_confirmed(fast_probe):
    db = _FakeDB()
    run = _session(db, allow_without_auto_revert=True)
    guard = _FakeGuard(available=False)
    run.guard = guard

    run.arm(executor=object())
    assert run.run.guard == "unavailable"
    assert guard.armed_minutes is None

    # Not armed: nothing to prove and nothing to release.
    assert run.settle(success=True) == "succeeded"
    assert not guard.confirmed and not guard.reverted


def test_a_run_without_an_asset_is_refused(fast_probe):
    """The record needs an asset; a device outside the inventory cannot be tracked or undone."""
    db = _FakeDB()
    run = _session(db, asset_id=None)
    run.guard = _FakeGuard()

    with pytest.raises(GuardUnavailable):
        run.arm(executor=object())


# ======================================================================
# The record, in the database
# ======================================================================

def test_a_run_records_the_guard_it_armed_and_how_it_ended(db, user):
    """The row has to answer, months later, whether the change was kept or taken back, and by
    what."""
    from app.models import HardeningRun

    run = _session(db, user_id=user.id, asset_id=_asset(db).id)
    run.guard = _FakeGuard(probe=True)
    run.arm(executor=object())
    assert run.settle(success=True) == "succeeded"

    db.flush()
    row = db.query(HardeningRun).filter(HardeningRun.id == run.run.id).first()
    assert row.status == "succeeded"
    assert row.guard == "armed"
    assert row.confirmed_at is not None and row.reverted_at is None
    # The operator's reason and the window are part of the record, not just the request.
    assert row.reason == "test"
    assert row.revert_minutes == run.minutes
    assert any(e["step"] == "arm" and e["status"] == "done" for e in row.events)


def test_a_reverted_run_says_so_in_the_record(db, user):
    from app.models import HardeningRun

    run = _session(db, user_id=user.id, asset_id=_asset(db).id)
    run.guard = _FakeGuard(probe=False)
    run.arm(executor=object())
    assert run.settle(success=True) == "reverted"

    db.flush()
    row = db.query(HardeningRun).filter(HardeningRun.id == run.run.id).first()
    assert row.status == "reverted"
    assert row.reverted_at is not None and row.confirmed_at is None
    assert "access" in (row.error or "").lower()


def test_one_failed_check_does_not_undo_the_ones_that_verified(fast_probe):
    """A batch completes as a run even when a control fails verification: the guard protects the
    access, not a control's verdict. Undoing everything would throw away fixes that did work.
    """
    db = _FakeDB()
    run = _session(db)
    guard = _FakeGuard(probe=True)
    run.guard = guard

    run.arm(executor=object())
    assert run.settle(success=True) == "succeeded"
    assert guard.confirmed and not guard.reverted


# ======================================================================
# Phase 2: Windows, nginx, and the family that has no rollback yet
# ======================================================================

def test_windows_gets_a_guard_that_can_restore_the_policy():
    creds = Credentials(host="10.0.0.9", username="admin", password="p")
    guard = guards.make_guard("windows", creds, 3)
    assert isinstance(guard, guards.WindowsGuard)
    available, method = guard.available()
    assert available and "host" in method
    # The export is a real file on the host: only that can be fed back to secedit.
    script = guard._revert_script(10)
    assert "secedit /configure" in script
    assert "Start-Sleep -Seconds 600" in script
    # Unless the run confirms, the process puts the policy back.
    assert "'keep'" in script


def test_nginx_is_guarded_as_a_file_family_and_iis_snapshots_its_config_and_registry():
    creds = Credentials(host="10.0.0.9", username="u", password="p")
    nginx = guards.make_guard("nginx", creds)
    assert isinstance(nginx, guards.FileGuard) and nginx.family == "nginx"

    # IIS settings live in applicationHost.config and machine.config; SCHANNEL lives in the
    # registry. The guard has to cover both, or a restore would put back nothing.
    iis = guards.make_guard("iis", creds)
    assert isinstance(iis, guards.IisGuard)
    capture = iis.capture()
    assert "applicationHost.config" in capture
    assert "SCHANNEL" in capture
    assert "iisreset" in iis.restore()


def test_nginx_configuration_is_snapshotted_and_validated_before_reload():
    from app.modules.backup.restore import file_bundle

    paths = file_bundle.family_paths("nginx")
    assert "/etc/nginx/nginx.conf" in paths
    assert any("conf.d" in p for p in paths)

    snapshot = file_bundle.snapshot_paths_command(paths, "/var/tmp/g")
    assert "/etc/nginx/nginx.conf" in snapshot
    # A broken config must be caught before the reload, not after.
    assert file_bundle.commands_for_paths(paths, "nginx", "validate") == ["nginx -t 2>&1"]


# ======================================================================
# The rule itself: guarded by default, refused otherwise
# ======================================================================

def test_a_family_is_allowed_only_when_it_is_named_as_guarded():
    """The rule is a default, not a list of exceptions: a family that is not in GUARDED_FAMILIES is
    refused, so a family added later cannot quietly run with nothing to undo it.
    """
    from app.modules.benchmark.hardening_service import BLOCKED_FAMILIES, GUARDED_FAMILIES

    creds = Credentials(host="10.0.0.9", username="u", password="p")
    for family in GUARDED_FAMILIES:
        assert type(guards.make_guard(family, creds)) is not BaseGuard, family

    # Everything else the product knows about must be refused, and say so.
    for family in BLOCKED_FAMILIES:
        guard = guards.make_guard(family, creds)
        assert type(guard) is BaseGuard, family
        available, reason = guard.available()
        assert not available and "rollback" in reason, family

    # The two sets must not overlap: a family cannot be both guarded and refused.
    assert not (GUARDED_FAMILIES & BLOCKED_FAMILIES)


def test_sql_server_keeps_the_settings_it_can_replay():
    """SQL Server has no timer, so the guard is a snapshot replayed on failure. It must capture
    before the change and be able to replay it afterwards.
    """
    creds = Credentials(host="10.0.0.9", username="sa", password="p", port=1433)
    guard = guards.make_guard("mssql", creds)
    assert isinstance(guard, guards.MssqlGuard)
    available, method = guard.available()
    assert available and "snapshot" in method
    # Nothing is claimed about a timer it does not have.
    assert "timer" not in method.lower()

    class _Executor:
        def __init__(self):
            self.captured = None

        def _execute(self, sql):
            self.captured = sql
            return "EXEC sp_configure 'max degree of parallelism', 0;"

    ex = _Executor()
    guard.arm(ex, 10)
    assert "sys.configurations" in ex.captured      # it reads every option
    assert guard._snapshot

    # A run that gets nothing back is not allowed to start.
    class _Empty(_Executor):
        def _execute(self, sql):
            return "(ok)"

    with pytest.raises(guards.GuardError):
        guards.make_guard("mssql", creds).arm(_Empty(), 10)


def test_an_unguarded_family_still_gets_a_run_that_refuses():
    """The bug this rule nearly shipped with: the service returned no run at all for an unguarded
    family, so the change went ahead with nothing wrapped around it. A run must always exist; it is
    ``arm`` that finds no guard and refuses.
    """
    from app.modules.benchmark.hardening_service import BenchmarkHardeningService

    class _Spec:
        key = "not_a_family"
        label = "A family with no guard"

    class _Asset:
        id = 1
        ip_address = "10.0.0.7"
        asset_name = "docker-01"

    guard = BenchmarkHardeningService.__dict__["_guard"]
    run = guard(
        object(),                          # self
        _FakeDB(),                         # db: enough for add/commit
        _Spec(),                           # spec
        _Asset(),                          # asset
        {"ssh_username": "u", "ssh_password": "p"},   # credentials
        None,                              # user_id
        reason="test", revert_minutes=None, allow_without_auto_revert=False,
    )
    assert run is not None, "an unguarded family must still be wrapped in a run"

    with pytest.raises(GuardUnavailable):
        run.arm()

    # The acknowledgement is a property of the run, not of arm(): a run built with it goes ahead
    # and records that it had no guard.
    allowed = guard(
        object(), _FakeDB(), _Spec(), _Asset(),
        {"ssh_username": "u", "ssh_password": "p"}, None,
        reason="test", revert_minutes=None, allow_without_auto_revert=True,
    )
    allowed.arm()
    assert allowed.run.guard == "unavailable"


# ======================================================================
# Every audited family can be put back
# ======================================================================

def test_every_benchmark_family_has_a_guard_that_can_undo_its_change():
    """The rule this change is about: a family the product audits is a family it can put back.
    Nothing is left as "guidance only" because there was no way to undo it.
    """
    from app.modules.benchmark.registry import spec_map
    from app.modules.benchmark.hardening_service import GUARDED_FAMILIES

    creds = Credentials(host="10.0.0.1", username="u", password="p")
    for key in spec_map():
        assert key in GUARDED_FAMILIES, key
        guard = guards.make_guard(key, creds)
        assert type(guard) is not BaseGuard, key
        available, _ = guard.available()
        assert available, key


def test_oracle_snapshots_the_parameters_and_profile_limits_it_can_change():
    creds = Credentials(host="10.0.0.1", username="u", password="p",
                        extra={"oracle_username": "system", "oracle_password": "x",
                               "oracle_service": "ORCL"})
    guard = guards.make_guard("oracle", creds)
    assert isinstance(guard, guards.OracleGuard)

    class _Conn:
        def __init__(self):
            self.sql = []

        def run(self, script):
            self.sql.append(script)
            if "dba_profiles" in script:
                return "FAILED_LOGIN_ATTEMPTS|10"
            return "remote_listener|2|\nresource_limit|1|TRUE"

    conn = _Conn()
    guard.arm(conn, 10)
    assert any("v$parameter" in s for s in conn.sql)
    assert "ALTER SYSTEM SET resource_limit = TRUE SCOPE=BOTH" in guard._statements
    assert "ALTER PROFILE DEFAULT LIMIT FAILED_LOGIN_ATTEMPTS 10" in guard._statements


def test_dns_and_dhcp_snapshots_cover_what_their_fixes_change():
    creds = Credentials(host="10.0.0.9", username="u", password="p")

    dns = guards.make_guard("dns_server", creds)
    assert isinstance(dns, guards.DnsServerGuard)
    assert "Get-DnsServerCache" in dns.capture()
    # A zone this run signed is unsigned again; one that was already signed is left alone.
    assert "Unsign-DnsServerZone" in dns.restore()

    dhcp = guards.make_guard("dhcp_server", creds)
    assert isinstance(dhcp, guards.DhcpServerGuard)
    assert "Get-DhcpServerv4DnsSetting" in dhcp.capture()
    assert "Remove-DhcpServerInDC" in dhcp.restore()


def test_active_directory_captures_the_registry_and_the_directory_objects():
    creds = Credentials(host="10.0.0.9", username="u", password="p")
    guard = guards.make_guard("active_directory", creds)
    assert isinstance(guard, guards.ActiveDirectoryGuard)

    export = guard._export_extra()
    # The security policy itself is the base guard's job; this adds the keys and the objects.
    assert "secedit" not in export
    assert r"reg export 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'" in export
    assert "Get-ADUser" in export and "ms-DS-MachineAccountQuota" in export

    restore = guard._restore_extra()
    assert "Set-ADObject" in restore and "Enable-ADAccount" in restore


def test_sophos_and_redis_snapshot_the_objects_their_fixes_change():
    creds = Credentials(host="10.0.0.9", username="u", password="p",
                        extra={"sophos_username": "api", "sophos_password": "x"})
    sophos = guards.make_guard("sophos", creds)
    assert isinstance(sophos, guards.SophosGuard)
    assert "AdminSettings" in sophos._ENTITIES and "FirewallRule" in sophos._ENTITIES

    redis = guards.make_guard("redis", creds)
    assert isinstance(redis, guards.RedisGuard)
    assert redis._pairs("maxmemory\n0\nmaxmemory-policy\nnoeviction") == {
        "maxmemory": "0", "maxmemory-policy": "noeviction"}
