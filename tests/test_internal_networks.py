"""
Targets inside NGCorion's own Docker network (app/core/internal_networks.py).

On a 2.5.0 appliance the "app" network was Docker's default 172.18.0.0/16. A device at 172.18.x.x
could never be reached: discovery listed it with no open port, a WinRM audit failed to connect, and
nothing said why. Discovery and the WinRM clients now refuse such a target with the reason, and a
refused WinRM password is no longer tried three times (account lockout).
"""
import ipaddress
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi import BackgroundTasks, HTTPException

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.core import internal_networks as inn  # noqa: E402

DOCKER_APP = [ipaddress.ip_network("172.18.0.0/16")]

# /proc/net/route of a container on the "app" network: the default route via 172.18.0.1 and the
# network itself (no gateway). Little-endian hex, as the kernel writes it.
ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0
"""


# ==================== which networks, which targets ====================

def test_attached_networks_read_from_the_routing_table(tmp_path):
    route = tmp_path / "route"
    route.write_text(ROUTES)
    assert inn.attached_networks(str(route)) == DOCKER_APP          # no default route, no loopback
    assert inn.attached_networks(str(tmp_path / "missing")) == []


@pytest.mark.parametrize("target,hit", [
    ("172.18.5.10", "172.18.0.0/16"),
    ("172.18.0.0/24", "172.18.0.0/16"),
    ("172.17.255.250-172.18.0.3", "172.18.0.0/16"),
    ("172.18.9.1-20", "172.18.0.0/16"),
    ("172.17.1.1", None),
    ("192.168.1.0/24", None),
    ("10.0.0.1-254", None),
    ("not an address", None),
])
def test_conflict(target, hit):
    assert inn.conflict(target, DOCKER_APP) == hit


def test_outside_a_container_nothing_is_refused(monkeypatch):
    # development: the attached networks are the host's own LANs, which are reachable
    monkeypatch.setattr(inn, "in_container", lambda: False)
    monkeypatch.setattr(inn, "attached_networks", lambda *a: DOCKER_APP)
    assert inn.conflict("172.18.5.10") is None


def test_the_message_names_the_target_the_network_and_the_way_out():
    text = inn.message("172.18.5.10", "172.18.0.0/16")
    assert text.startswith("172.18.5.10 is inside NGCorion's own internal Docker network (172.18.0.0/16)")
    assert "100.127.248.0/21" in text and "Docker's internal address range" in text


def test_the_error_is_both_a_connection_error_and_a_value_error(monkeypatch):
    monkeypatch.setattr(inn, "conflict", lambda target: "172.18.0.0/16")
    with pytest.raises(inn.InternalNetworkConflict) as err:
        inn.check("172.18.5.10")
    assert isinstance(err.value, ConnectionError) and isinstance(err.value, ValueError)


# ==================== discovery ====================

def test_discovery_refuses_the_target_at_once(monkeypatch):
    from app.modules.discovery import router
    from app.modules.discovery.schemas import ScanRequest
    monkeypatch.setattr(router, "check_discovery_permission", lambda *a, **k: None)
    monkeypatch.setattr(inn, "conflict", lambda target, networks=None: "172.18.0.0/16")
    started = MagicMock()
    monkeypatch.setattr(router.DiscoveryService, "start_scan", started)
    with pytest.raises(HTTPException) as err:
        router.start_scan(ScanRequest(target="172.18.5.10"), BackgroundTasks(), MagicMock(), SimpleNamespace(id=1))
    assert err.value.status_code == 400
    assert "internal Docker network (172.18.0.0/16)" in err.value.detail
    started.assert_not_called()                                        # no scan record, no nmap


def test_a_scheduled_scan_fails_with_the_reason_instead_of_finding_nothing(monkeypatch):
    from app.modules.discovery import service
    scan = SimpleNamespace(target="172.18.5.10", user_id=1, version_detection=0, status="pending",
                           started_at=None, error_message=None, completed_at=None)
    monkeypatch.setattr(service.DiscoveryService, "get_scan", staticmethod(lambda db, sid: scan))
    monkeypatch.setattr(inn, "conflict", lambda target, networks=None: "172.18.0.0/16")
    failed = MagicMock()
    monkeypatch.setattr(service, "log_scan_failed", failed)
    nmap = MagicMock()
    monkeypatch.setattr(service.NmapScanner, "scan_and_parse", nmap)
    result = service.DiscoveryService.execute_scan(MagicMock(), "s1")
    assert result["success"] is False and scan.status == "failed"
    assert "internal Docker network" in scan.error_message
    nmap.assert_not_called()
    failed.assert_called_once()


# ==================== WinRM ====================

class _Session:
    """Stands in for winrm.Session: counts sign-ins and fails as told."""
    created = 0
    fail_with = None

    def __init__(self, *a, **k):
        type(self).created += 1

    def run_ps(self, script):
        raise type(self).fail_with


def _clients():
    from app.modules.windows.audit.winrm_client import WindowsWinRMClient
    from app.modules.windows.hardening.winrm_executor import WindowsWinRMExecutor
    return [
        lambda: WindowsWinRMClient("10.0.0.5", "LAB\\audit", "wrong", max_retries=3)._connect(),
        lambda: WindowsWinRMExecutor("10.0.0.5", "LAB\\audit", "wrong", max_retries=3).connect(),
    ]


@pytest.fixture
def winrm_session(monkeypatch):
    import winrm
    _Session.created = 0
    monkeypatch.setattr(winrm, "Session", _Session)
    monkeypatch.setattr("time.sleep", lambda s: None)
    return _Session


@pytest.mark.parametrize("which", [0, 1])
def test_a_refused_password_is_tried_once(winrm_session, which):
    from winrm.exceptions import InvalidCredentialsError
    winrm_session.fail_with = InvalidCredentialsError("the specified credentials were rejected by the server")
    with pytest.raises(PermissionError):
        _clients()[which]()
    assert winrm_session.created == 1               # not 3: three failed sign-ins can lock the account


@pytest.mark.parametrize("which", [0, 1])
def test_a_network_error_is_still_retried(winrm_session, which):
    winrm_session.fail_with = ConnectionError("connection timed out")
    with pytest.raises(ConnectionError):
        _clients()[which]()
    assert winrm_session.created == 3


@pytest.mark.parametrize("which", [0, 1])
def test_winrm_to_an_internal_address_stops_before_connecting(winrm_session, which, monkeypatch):
    monkeypatch.setattr(inn, "conflict", lambda target, networks=None: "172.18.0.0/16")
    with pytest.raises(inn.InternalNetworkConflict, match="internal Docker network"):
        _clients()[which]()
    assert winrm_session.created == 0


@pytest.mark.parametrize("text,auth", [
    ("the specified credentials were rejected by the server", True),
    ("Access is denied.", True),
    ("401 Unauthorized", True),
    ("HTTPConnectionPool: Read timed out", False),
    ("connection refused", False),
])
def test_is_auth_failure(text, auth):
    from app.modules.windows.winrm_endpoint import is_auth_failure
    assert is_auth_failure(text) is auth
