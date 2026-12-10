"""Tests for the inventory agent: request signing, enrolment tokens, matching a
reported machine to an asset, and the port sync.

No real agent runs here: the signing half is exercised with the same functions
the agent would use, and the database half against a migrated PostgreSQL (each
test in a transaction that is rolled back, as test_noc.py does).
"""

import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.database import engine
from app.models.agent import Agent, AgentEnrollmentToken
from app.models.asset import Asset
from app.models.asset_types import AssetType
from app.models.risk import AssetOpenPort
from app.models.user import User
from app.modules.agent import auth
from app.modules.agent.service import AgentService, EnrollmentError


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
    row = User(username=f"agent_test_user_{_next()}", hashed_password="x")
    db.add(row)
    db.flush()
    return row


def _type(db, name="Server", virtual=False) -> AssetType:
    row = AssetType(type_name=f"{name}_{_next()}", category="server", is_virtual=virtual)
    db.add(row)
    db.flush()
    return row


# ======================================================================
# Signing - the part that has to be right for everything else to be safe
# ======================================================================

def test_a_signature_verifies_only_for_the_request_it_was_made_for():
    private, public = auth.new_keypair()
    body = b'{"ports":[{"port":22}]}'
    ts = str(int(time.time()))
    signature = auth.sign(private, ts, "POST", "/api/agent/report", body)

    assert auth.verify(public, ts, "POST", "/api/agent/report", body, signature)
    # A different body, method or path is a different request.
    assert not auth.verify(public, ts, "POST", "/api/agent/report", b'{"ports":[]}', signature)
    assert not auth.verify(public, ts, "PUT", "/api/agent/report", body, signature)
    assert not auth.verify(public, ts, "POST", "/api/agent/ping", body, signature)


def test_another_key_cannot_reuse_the_signature():
    private, _public = auth.new_keypair()
    _other_private, other_public = auth.new_keypair()
    ts = str(int(time.time()))
    body = b"{}"
    signature = auth.sign(private, ts, "POST", "/api/agent/report", body)
    assert not auth.verify(other_public, ts, "POST", "/api/agent/report", body, signature)


def test_an_old_request_is_not_replayed():
    private, public = auth.new_keypair()
    ts = str(int(time.time()) - auth.REPLAY_WINDOW_SECONDS - 5)
    body = b"{}"
    signature = auth.sign(private, ts, "POST", "/api/agent/report", body)
    assert not auth.verify(public, ts, "POST", "/api/agent/report", body, signature)


def test_a_future_timestamp_is_refused_too():
    private, public = auth.new_keypair()
    ts = str(int(time.time()) + auth.REPLAY_WINDOW_SECONDS + 5)
    signature = auth.sign(private, ts, "POST", "/api/agent/report", b"{}")
    assert not auth.verify(public, ts, "POST", "/api/agent/report", b"{}", signature)


def test_a_malformed_signature_is_a_no_not_an_error():
    _private, public = auth.new_keypair()
    ts = str(int(time.time()))
    assert not auth.verify(public, ts, "POST", "/api/agent/report", b"{}", "not-base64!!")
    assert not auth.verify(public, "not-a-number", "POST", "/api/agent/report", b"{}", "AAAA")


def test_the_fingerprint_is_stable_and_key_specific():
    _p1, public1 = auth.new_keypair()
    _p2, public2 = auth.new_keypair()
    assert auth.fingerprint(public1) == auth.fingerprint(public1)
    assert auth.fingerprint(public1) != auth.fingerprint(public2)
    assert len(auth.fingerprint(public1)) == 64


# ======================================================================
# Enrolment
# ======================================================================

def test_a_token_is_spent_once_and_the_key_works(db, user):
    created = AgentService.create_token(db, user.id, "rack A")
    result = AgentService.enroll(db, created["token"], {"name": "app-01", "hostname": "app-01.corp"})

    assert result["private_key"] and result["agent_uid"]
    signature = auth.sign(result["private_key"], str(int(time.time())), "GET",
                          "/api/agent/ping", b"")
    agent = AgentService.authenticate(db, result["agent_uid"], str(int(time.time())),
                                      signature, "GET", "/api/agent/ping", b"")
    assert agent.name == "app-01"

    # The same token cannot enrol a second machine.
    with pytest.raises(EnrollmentError):
        AgentService.enroll(db, created["token"], {"name": "app-02"})


def test_an_expired_token_is_refused(db, user):
    from datetime import datetime, timedelta

    created = AgentService.create_token(db, user.id, "old")
    row = db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.id == created["id"]).first()
    row.expires_at = datetime.utcnow() - timedelta(minutes=1)
    db.flush()
    with pytest.raises(EnrollmentError) as raised:
        AgentService.enroll(db, created["token"], {"name": "late"})
    assert "expired" in str(raised.value)


def test_a_wrong_token_is_refused(db):
    with pytest.raises(EnrollmentError):
        AgentService.enroll(db, "not-a-real-token-value", {"name": "x"})


def test_a_revoked_agent_cannot_authenticate(db, user):
    from app.modules.agent.service import AgentRevoked

    created = AgentService.create_token(db, user.id, "rack B")
    result = AgentService.enroll(db, created["token"], {"name": "rev-01"})
    agent = db.query(Agent).filter(Agent.agent_uid == result["agent_uid"]).first()
    AgentService.revoke(db, agent, user.id, "decommissioned")

    ts = str(int(time.time()))
    signature = auth.sign(result["private_key"], ts, "GET", "/api/agent/ping", b"")
    with pytest.raises(AgentRevoked):
        AgentService.authenticate(db, result["agent_uid"], ts, signature, "GET",
                                  "/api/agent/ping", b"")


# ======================================================================
# Matching a reported machine to an asset
# ======================================================================

def test_a_report_matches_the_asset_by_bios_uuid_first(db, user):
    asset_type = _type(db)
    asset = Asset(asset_name="renamed-long-ago", asset_type_id=asset_type.id,
                  ip_address="10.9.9.9", vm_bios_uuid="abcd-1234")
    db.add(asset)
    db.flush()

    created = AgentService.create_token(db, user.id, None)
    result = AgentService.enroll(db, created["token"],
                                 {"name": "other-name", "bios_uuid": "abcd-1234"})
    assert result["asset_id"] == asset.id


def test_a_report_matches_by_mac_when_there_is_no_uuid(db, user):
    asset_type = _type(db)
    asset = Asset(asset_name="by-hand", asset_type_id=asset_type.id,
                  mac_address="00:11:22:33:44:55")
    db.add(asset)
    db.flush()

    created = AgentService.create_token(db, user.id, None)
    result = AgentService.enroll(db, created["token"],
                                 {"name": "unknown-name",
                                  "mac_addresses": ["00:11:22:33:44:55"]})
    assert result["asset_id"] == asset.id


def test_an_unmatched_machine_is_left_unlinked_when_creating_is_off(db, user):
    created = AgentService.create_token(db, user.id, None)
    result = AgentService.enroll(db, created["token"], {"name": "brand-new"})
    assert result["asset_id"] is None


def test_an_unmatched_machine_is_created_when_the_settings_say_so(db, user):
    asset_type = _type(db)
    AgentService.update_settings(db, auto_create_assets=True, default_asset_type_id=asset_type.id)

    created = AgentService.create_token(db, user.id, None)
    result = AgentService.enroll(db, created["token"],
                                 {"name": "auto-01", "hostname": "auto-01.corp",
                                  "ip_addresses": ["10.1.2.3"]})
    assert result["asset_id"] is not None
    asset = db.query(Asset).filter(Asset.id == result["asset_id"]).first()
    assert asset.asset_name == "auto-01"
    assert asset.ip_address == "10.1.2.3"


def test_creating_an_asset_counts_against_the_license(db, user):
    """At the license's limit an agent-discovered machine is left unlinked with
    a logged reason, not forced in."""
    from app.core import license_state

    asset_type = _type(db)
    AgentService.update_settings(db, auto_create_assets=True, default_asset_type_id=asset_type.id)

    license_state.set_license_state({
        "valid": True, "message": "test", "plan_code": "one", "plan_name": "One",
        "is_pilot_mode": False, "limits": {"max_assets": 1, "addon_packs": 0},
    })
    existing = Asset(asset_name="only-one", asset_type_id=asset_type.id)
    db.add(existing)
    db.flush()

    created = AgentService.create_token(db, user.id, None)
    result = AgentService.enroll(db, created["token"], {"name": "over-the-line"})
    assert result["asset_id"] is None
    assert db.query(Asset).filter(Asset.asset_name == "over-the-line").first() is None


# ======================================================================
# What a report writes
# ======================================================================

def _enrolled_agent(db, user, **payload) -> Agent:
    created = AgentService.create_token(db, user.id, None)
    data = {"name": f"agent-{_next()}"}
    data.update(payload)
    result = AgentService.enroll(db, created["token"], data)
    return db.query(Agent).filter(Agent.agent_uid == result["agent_uid"]).first()


def test_a_report_refreshes_the_machine_fields_but_not_the_operator_fields(db, user):
    asset_type = _type(db)
    agent = _enrolled_agent(db, user, bios_uuid="uuid-7")
    asset = Asset(asset_name="name-set-by-hand", asset_type_id=asset_type.id,
                  vm_bios_uuid="uuid-7", ip_address="10.0.0.1", hostname="old.corp")
    db.add(asset)
    db.flush()
    agent.asset_id = asset.id
    db.flush()

    AgentService.ingest(db, agent, {
        "hostname": "new.corp", "os_name": "Ubuntu 22.04", "ip_addresses": ["10.0.0.2"],
        "mac_addresses": ["AA:BB:CC:DD:EE:FF"], "cpu_count": 4, "memory_mb": 8192,
        "cpu_percent": 12, "ports": [],
    })

    db.refresh(asset)
    assert asset.hostname == "new.corp"
    assert asset.os_name == "Ubuntu 22.04"
    assert asset.ip_address == "10.0.0.2"
    # The operator's name is not the machine's to change.
    assert asset.asset_name == "name-set-by-hand"


def test_ports_the_machine_listens_on_replace_the_agent_ports_only(db, user):
    asset_type = _type(db)
    agent = _enrolled_agent(db, user, bios_uuid="uuid-8")
    asset = Asset(asset_name="ports-01", asset_type_id=asset_type.id,
                  vm_bios_uuid="uuid-8", ip_address="10.0.0.5")
    db.add(asset)
    db.flush()
    agent.asset_id = asset.id
    # A port found by a scan must survive the agent's report.
    db.add(AssetOpenPort(asset_id=asset.id, ip_address="10.0.0.5", port=8080, protocol="tcp",
                         severity="medium", severity_score=3, status="open", source="discovery"))
    db.flush()

    AgentService.ingest(db, agent, {"ports": [{"port": 22, "protocol": "tcp", "service": "ssh"},
                                              {"port": 443, "protocol": "tcp"}]})
    db.flush()
    open_ports = {(p.port, p.source) for p in
                  db.query(AssetOpenPort).filter(AssetOpenPort.asset_id == asset.id,
                                                 AssetOpenPort.status == "open").all()}
    assert (22, "agent") in open_ports
    assert (443, "agent") in open_ports
    assert (8080, "discovery") in open_ports

    # Next report no longer has 22: it is closed, not deleted.
    AgentService.ingest(db, agent, {"ports": [{"port": 443, "protocol": "tcp"}]})
    db.flush()
    row = db.query(AssetOpenPort).filter(AssetOpenPort.asset_id == asset.id,
                                         AssetOpenPort.port == 22,
                                         AssetOpenPort.source == "agent").first()
    assert row.status == "closed"


def test_a_report_links_a_machine_that_was_not_matched_at_enrolment(db, user):
    asset_type = _type(db)
    asset = Asset(asset_name="appeared-later", asset_type_id=asset_type.id,
                  mac_address="DE:AD:BE:EF:00:01")
    db.add(asset)
    db.flush()

    agent = _enrolled_agent(db, user)
    assert agent.asset_id is None
    AgentService.ingest(db, agent, {"mac_addresses": ["DE:AD:BE:EF:00:01"], "ports": []})
    db.refresh(agent)
    assert agent.asset_id == asset.id


def test_a_report_records_when_the_agent_was_last_seen(db, user):
    agent = _enrolled_agent(db, user)
    assert agent.last_seen_at is None
    AgentService.ingest(db, agent, {"ports": []})
    assert agent.last_seen_at is not None


# ======================================================================
# The HTTP side: the signed dependency reads the raw body and the headers
# ======================================================================

def asgi_request(app, method: str, path: str, body: bytes = b"", headers=(), *, chunks=None):
    """Send one request straight through the ASGI app.

    The same minimal driver test_security_headers.py uses: starlette's
    TestClient wants httpx, which is not a dependency of this project.
    """
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "scheme": "http",
        "server": ("testserver", 80),
        "client": ("1.2.3.4", 1234),
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers],
    }
    captured = {"body": b""}
    pending = iter((body,) if chunks is None else chunks)

    async def receive():
        chunk = next(pending, None)
        if chunk is None:
            return {"type": "http.disconnect"}
        return {"type": "http.request", "body": chunk, "more_body": chunks is not None}

    async def send(message):
        if message["type"] == "http.response.start":
            captured["status"] = message["status"]
        elif message["type"] == "http.response.body":
            captured["body"] += message.get("body", b"")

    asyncio.run(app(scope, receive, send))
    return captured["status"], captured["body"]


def _agent_app():
    """A tiny app with only the agent router, over a stub database."""
    from fastapi import FastAPI

    from app.core.database import get_db
    from app.middleware.body_limit import BodySizeLimitMiddleware
    from app.modules.agent import router as agent_router

    app = FastAPI()
    app.add_middleware(BodySizeLimitMiddleware)
    app.include_router(agent_router.router)
    app.dependency_overrides[get_db] = lambda: None
    return app


def test_the_signed_endpoint_needs_the_three_headers(monkeypatch):
    """Without them the request is refused before any work; with them the exact
    path and the raw body the agent signed reach the verifier."""
    from app.modules.agent.service import AgentService

    class Dummy:
        agent_uid = "uid-1"
        status = "active"
        name = "dummy"
        asset_id = None

    seen = {}

    def fake_authenticate(db, uid, ts, sig, method, path, body):
        seen.update(uid=uid, method=method, path=path, body=body)
        return Dummy()

    monkeypatch.setattr(AgentService, "authenticate", staticmethod(fake_authenticate))
    monkeypatch.setattr(AgentService, "ingest",
                        staticmethod(lambda db, agent, report: {"asset_id": None, "linked": False,
                                                                "ports": len(report.get("ports") or [])}))

    app = _agent_app()

    status, _body = asgi_request(app, "POST", "/api/agent/report", b'{"ports": []}',
                                 headers=[("Content-Type", "application/json")])
    assert status == 401

    body = b'{"ports":[{"port":22}]}'
    status, response = asgi_request(app, "POST", "/api/agent/report", body, headers=[
        ("X-Agent-Id", "uid-1"), ("X-Agent-Timestamp", "123"), ("X-Agent-Signature", "sig"),
        ("Content-Type", "application/json")])
    assert status == 200
    assert b'"ports":1' in response
    # The path and the exact bytes the agent signed - not the parsed JSON.
    assert seen["path"] == "/api/agent/report"
    assert seen["body"] == body


def test_enrollment_check_does_not_enroll(monkeypatch):
    token = "fake-enrollment-token-for-test"
    checked = []

    def validate(db, candidate):
        checked.append(candidate)
        if candidate != token:
            raise EnrollmentError("This enrolment token is not valid")

    def unexpected(*_args, **_kwargs):
        pytest.fail("checking an enrollment token must not spend it")

    monkeypatch.setattr(AgentService, "enrollment_token", staticmethod(validate))
    monkeypatch.setattr(AgentService, "enroll", staticmethod(unexpected))
    app = _agent_app()
    path = "/api/agent/enroll/check"
    body = json.dumps({"token": token}).encode()
    assert asgi_request(app, "POST", path, body) == (204, b"")
    assert asgi_request(app, "POST", path, body) == (204, b"")
    assert checked == [token, token]
    assert asgi_request(app, "POST", path, b'{"token":"incorrect-demo-token"}')[0] == 401
    assert asgi_request(app, "POST", path, b'{}')[0] == 400


@pytest.mark.parametrize("endpoint", ["enroll", "enroll/check", "report", "ping"])
def test_agent_body_limit_applies_before_consuming_the_whole_request(endpoint):
    from app.middleware.body_limit import AGENT_BODY_LIMIT

    def chunks():
        yield b"x" * (AGENT_BODY_LIMIT // 2)
        yield b"x" * (AGENT_BODY_LIMIT // 2 + 1)
        pytest.fail("over-limit body must not be read further")

    app = _agent_app()
    path = f"/api/agent/{endpoint}"
    method = "GET" if endpoint == "ping" else "POST"
    headers = [("X-Agent-Id", "uid-1"), ("X-Agent-Timestamp", "123"), ("X-Agent-Signature", "sig")]
    status, body = asgi_request(app, method, path, headers=headers, chunks=chunks())
    assert status == 413 and b"256 KiB" in body

    def unread():
        pytest.fail("a request with an over-limit length must be rejected before reading")
        yield b""

    headers.append(("Content-Length", str(AGENT_BODY_LIMIT + 1)))
    assert asgi_request(app, method, path, headers=headers, chunks=unread())[0] == 413


@pytest.fixture
def scoped_agent_app():
    from app.core.database import get_db
    from app.core.dependencies import get_current_user

    class PermitAgentModule:
        def query(self, *_):
            return self

        def filter(self, *_):
            return self

        def first(self):
            return SimpleNamespace(can_read=True, can_write=True, can_delete=True)

    operator = SimpleNamespace(id=1, role=SimpleNamespace(value="manager"), asset_scope_mode="limited")
    app = _agent_app()
    app.dependency_overrides[get_current_user] = lambda: operator
    app.dependency_overrides[get_db] = PermitAgentModule
    return app


@pytest.mark.parametrize(("method", "path", "data"), [
    ("GET", "/tokens", None),
    ("POST", "/tokens", {"hours": 24}),
    ("DELETE", "/tokens/1", None),
    ("GET", "/settings", None),
    ("PUT", "/settings", {"auto_create_assets": False}),
])
def test_organization_agent_endpoints_require_full_asset_scope(scoped_agent_app, method, path, data):
    status, body = asgi_request(scoped_agent_app, method, "/api/agent" + path, json.dumps(data).encode(),
                                headers=[("Content-Type", "application/json")])
    assert status == 403 and b"limited operator" in body


@pytest.mark.parametrize(("method", "path", "data"), [
    ("POST", "/revoke", {"reason": "retired"}),
    ("DELETE", "", None),
    ("POST", "/link", {"asset_id": 10}),
])
def test_agent_mutations_require_an_existing_in_scope_link(scoped_agent_app, monkeypatch, method, path, data):
    from app.modules.asset_scope import enforcement

    monkeypatch.setattr(enforcement.service, "effective_ids", lambda db, uid: [10])
    for linked_asset in (None, 20):
        agent = SimpleNamespace(id=1, asset_id=linked_asset)
        monkeypatch.setattr(AgentService, "get_agent", lambda db, aid: agent)
        status, body = asgi_request(scoped_agent_app, method, "/api/agent/agents/1" + path,
                                    json.dumps(data).encode(), headers=[("Content-Type", "application/json")])
        assert status == 404 and json.loads(body) == {"detail": "Agent not found"}


def test_limited_operator_can_remove_an_agent_linked_in_scope(scoped_agent_app, monkeypatch):
    from app.modules.asset_scope import enforcement

    agent = SimpleNamespace(id=1, asset_id=10)
    deleted = []
    monkeypatch.setattr(enforcement.service, "effective_ids", lambda db, uid: [10])
    monkeypatch.setattr(AgentService, "get_agent", lambda db, aid: agent)
    monkeypatch.setattr(AgentService, "delete", lambda db, obj: deleted.append(obj.id))
    status, _body = asgi_request(scoped_agent_app, "DELETE", "/api/agent/agents/1")
    assert status == 204 and deleted == [1]


def test_limited_operator_cannot_unlink_an_agent(scoped_agent_app, monkeypatch):
    from app.modules.asset_scope import enforcement

    agent = SimpleNamespace(id=1, asset_id=10)
    monkeypatch.setattr(enforcement.service, "effective_ids", lambda db, uid: [10])
    monkeypatch.setattr(AgentService, "get_agent", lambda db, aid: agent)
    status, _body = asgi_request(scoped_agent_app, "POST", "/api/agent/agents/1/link", b'{"asset_id":null}',
                                headers=[("Content-Type", "application/json")])
    assert status == 403
    assert agent.asset_id == 10


# ======================================================================
# Handing the binary to the customer
# ======================================================================

def _fake_binaries(tmp_path, monkeypatch):
    """A directory that looks like a built deployment, with stand-in files."""
    from app.modules.agent import binaries

    (tmp_path / "ngcorion-agent").write_bytes(b"\x7fELF fake linux agent")
    (tmp_path / "ngcorion-agent-setup.exe").write_bytes(b"MZ fake windows setup")
    monkeypatch.setattr(binaries, "_CANDIDATES", (tmp_path,))
    monkeypatch.delenv("NGCORION_AGENT_DIR", raising=False)
    return binaries


def test_both_platforms_are_offered_when_they_were_built(tmp_path, monkeypatch):
    binaries = _fake_binaries(tmp_path, monkeypatch)
    assert sorted(binaries.available_platforms()) == ["linux", "windows"]
    linux = binaries.binary_path("linux")
    assert linux is not None and len(binaries.sha256_of(linux)) == 64
    assert binaries.binary_path("windows").name == "ngcorion-agent-setup.exe"


def test_a_raw_windows_binary_is_not_offered_as_an_installer(tmp_path, monkeypatch):
    binaries = _fake_binaries(tmp_path, monkeypatch)
    binaries.binary_path("windows").unlink()
    (tmp_path / "ngcorion-agent.exe").write_bytes(b"MZ fake windows agent")
    assert binaries.available_platforms() == ["linux"]


def test_an_install_without_a_build_says_so_instead_of_failing(tmp_path, monkeypatch):
    """A source checkout before a build is a normal state; the page says to build from source."""
    from app.modules.agent import binaries

    monkeypatch.setattr(binaries, "_CANDIDATES", (tmp_path / "absent",))
    monkeypatch.delenv("NGCORION_AGENT_DIR", raising=False)
    assert binaries.available_platforms() == []
    assert binaries.binary_path("linux") is None
    # An unknown platform is not an error to raise on; it is simply not carried.
    assert binaries.binary_path("solaris") is None


def test_the_binary_dir_can_be_pointed_elsewhere(tmp_path, monkeypatch):
    """The image places the files its own way; an operator can move them without a rebuild."""
    from app.modules.agent import binaries

    (tmp_path / "ngcorion-agent").write_bytes(b"x")
    monkeypatch.setenv("NGCORION_AGENT_DIR", str(tmp_path))
    assert binaries.binary_dir() == tmp_path
    assert binaries.available_platforms() == ["linux"]


def test_the_platform_name_cannot_escape_the_binary_directory(tmp_path, monkeypatch):
    """The path is built from a fixed platform table, never from what the caller sent: a download
    route that took a filename would be a file-read hole."""
    binaries = _fake_binaries(tmp_path, monkeypatch)
    for bad in ("../../etc/passwd", "/etc/shadow", "linux/../../etc/passwd", "LINUX", ""):
        assert binaries.binary_path(bad) is None
