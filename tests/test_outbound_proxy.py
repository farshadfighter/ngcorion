"""
The outbound proxy (app/core/outbound.py, System Configuration > Outbound proxy): which
connections use it, credentials and exceptions, the environment as before when nothing is set,
the settings API (administrators only, the password never returned) and the connection test.
A real proxy on 127.0.0.1 checks what actually goes through it.
"""
import base64
import inspect
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from pydantic import ValidationError
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core import outbound
from app.core.database import SessionLocal, engine
from app.models import User
from app.models.security_audit_log import AuditLog as SecurityAuditLog
from app.models.system_config import SystemConfigSetting
from app.modules.system_config import router as R
from app.modules.system_config.schemas import MASK, ProxyConfig


def cfg(**kw):
    base = {"enabled": True, "url": "http://proxy.example.local:3128", "username": None, "password": None,
            "no_proxy": [], "uses": {"feeds": True, "license": True, "updates": True}}
    base.update(kw)
    return base


# ── which connection goes where ─────────────────────────────────────────────

def test_without_a_setting_the_environment_decides_as_before():
    assert outbound.proxies_for(outbound.FEEDS, cfg={}) is None      # {}: nothing set here
    s = outbound.session(outbound.FEEDS, cfg={})
    assert s.trust_env is True and s.proxies == {}


def test_a_ticked_use_goes_through_the_proxy_with_its_credentials_and_exceptions():
    c = cfg(username="svc ngc", password="p@ss:w/rd", no_proxy=["localhost", ".corp.local", "10.0.0.0/8"])
    proxies = outbound.proxies_for(outbound.FEEDS, c)
    assert proxies["https"] == "http://svc%20ngc:p%40ss%3Aw%2Frd@proxy.example.local:3128"
    assert proxies["http"] == proxies["https"]
    assert proxies["no_proxy"] == "localhost,.corp.local,10.0.0.0/8"


def test_an_unticked_use_connects_directly_and_ignores_the_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://env-proxy:8080")
    c = cfg(uses={"feeds": True, "license": False, "updates": True})
    s = outbound.session(outbound.LICENSE, c)
    assert s.trust_env is False and s.proxies == {}
    assert outbound.session(outbound.FEEDS, c).proxies["https"].startswith("http://proxy.example.local")


def test_the_setting_wins_over_the_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://env-proxy:8080")
    s = outbound.session(outbound.UPDATES, cfg())
    assert s.trust_env is False
    settings = s.merge_environment_settings("https://git.ngcorion.com/", {}, None, None, None)
    assert settings["proxies"]["https"] == "http://proxy.example.local:3128"


def test_a_session_follows_a_removed_setting():
    s = outbound.apply(requests.Session(), outbound.LICENSE, cfg())
    assert s.trust_env is False
    outbound.apply(s, outbound.LICENSE, cfg={})            # {}: no setting
    assert s.trust_env is True and s.proxies == {}


def test_an_ipv6_proxy_address():
    assert outbound.proxy_url(cfg(url="http://[fd00::1]:3128")) == "http://[fd00::1]:3128"


def test_an_unknown_use_is_a_programming_error():
    with pytest.raises(ValueError):
        outbound.proxies_for("webhooks", cfg())


# ── a real proxy on 127.0.0.1 ───────────────────────────────────────────────

class _Proxy(BaseHTTPRequestHandler):
    """A forwarding HTTP proxy that records what reaches it and wants Basic credentials."""
    seen = []
    want = "Basic " + base64.b64encode(b"svc:s3cret").decode()

    def do_GET(self):  # noqa: N802
        _Proxy.seen.append((self.path, self.headers.get("Proxy-Authorization")))
        if self.headers.get("Proxy-Authorization") != _Proxy.want:
            self.send_response(407)
            self.send_header("Proxy-Authenticate", 'Basic realm="test"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"via proxy"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class _Target(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"direct"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def servers():
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), _Proxy)
    target = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
    for srv in (proxy, target):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    _Proxy.seen = []
    yield proxy.server_address[1], target.server_address[1]
    proxy.shutdown()
    target.shutdown()


def test_requests_really_go_through_the_proxy_with_credentials(servers):
    pport, tport = servers
    c = cfg(url=f"http://127.0.0.1:{pport}", username="svc", password="s3cret")
    resp = outbound.session(outbound.FEEDS, c).get(f"http://127.0.0.1:{tport}/x", timeout=5)
    assert resp.text == "via proxy"
    assert _Proxy.seen == [(f"http://127.0.0.1:{tport}/x", _Proxy.want)]


def test_wrong_credentials_are_reported_as_the_proxy_refusing(servers):
    pport, tport = servers
    c = cfg(url=f"http://127.0.0.1:{pport}", username="svc", password="wrong")
    resp = outbound.session(outbound.FEEDS, c).get(f"http://127.0.0.1:{tport}/x", timeout=5)
    assert resp.status_code == 407
    err = requests.exceptions.ProxyError("Tunnel connection failed: 407 Proxy Authentication Required")
    assert "407" in outbound.describe(err, True)


def test_an_exception_and_an_unticked_use_bypass_the_proxy(servers):
    pport, tport = servers
    c = cfg(url=f"http://127.0.0.1:{pport}", no_proxy=["127.0.0.1"])
    assert outbound.session(outbound.FEEDS, c).get(f"http://127.0.0.1:{tport}/x", timeout=5).text == "direct"
    c = cfg(url=f"http://127.0.0.1:{pport}", uses={"feeds": False, "license": True, "updates": True})
    assert outbound.session(outbound.FEEDS, c).get(f"http://127.0.0.1:{tport}/x", timeout=5).text == "direct"
    assert _Proxy.seen == []


def test_the_connection_test_reports_each_address(servers, monkeypatch):
    pport, tport = servers
    monkeypatch.setattr(outbound, "_targets", lambda: [
        ("NVD", outbound.FEEDS, f"http://127.0.0.1:{tport}/nvd", True),
        ("lic.ngcorion.com", outbound.LICENSE, "http://127.0.0.1:1/", False),
    ])
    c = cfg(url=f"http://127.0.0.1:{pport}", username="svc", password="s3cret",
            uses={"feeds": True, "license": False, "updates": True})
    out = outbound.check(c, timeout=3)
    assert out[0]["ok"] and out[0]["via"] == "proxy" and out[0]["status"] == 200
    assert not out[1]["ok"] and out[1]["via"] == "direct" and "connection failed" in out[1]["message"]


# ── the setting: validation, storage, API ───────────────────────────────────

@pytest.mark.parametrize("bad", [
    "ftp://proxy:21", "proxy:3128", "http://user:pw@proxy:3128", "http://proxy:3128/path",
    "http://proxy:99999", "http://pro xy:3128", "socks5://proxy:1080", "http://proxy:3128?x=1",
])
def test_a_wrong_proxy_address_is_refused(bad):
    with pytest.raises(ValidationError):
        ProxyConfig(url=bad)


def test_a_proxy_address_is_normalised():
    assert ProxyConfig(url="  http://Proxy.Local:3128/ ").url == "http://proxy.local:3128"
    assert ProxyConfig(url="https://[fd00::1]:8443").url == "https://[fd00::1]:8443"


@pytest.mark.parametrize("bad", ["a b", "http://x", "x;y", "*" * 300])
def test_a_wrong_exception_is_refused(bad):
    with pytest.raises(ValidationError):
        ProxyConfig(url="http://p:3128", no_proxy=[bad])


def test_exceptions_are_trimmed_and_unique():
    assert ProxyConfig(url="http://p:3128", no_proxy=[" localhost ", "", "localhost", ".corp.local",
                                                       "10.0.0.0/8", "*.example.com"]).no_proxy == \
        ["localhost", ".corp.local", "10.0.0.0/8", "*.example.com"]


def test_every_proxy_route_is_for_administrators_only():
    for fn in (R.get_proxy_config, R.update_proxy_config, R.test_proxy):
        deps = [p.default.dependency for p in inspect.signature(fn).parameters.values()
                if hasattr(p.default, "dependency")]
        assert R.require_admin in deps, fn.__name__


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

    yield session
    session.close()
    trans.rollback()
    connection.close()


@pytest.fixture
def admin(db):
    user = User(username=f"proxy_admin_{uuid.uuid4().hex[:8]}", hashed_password="x")
    db.add(user)
    db.flush()
    return user


def test_the_password_is_stored_encrypted_never_returned_and_kept_by_the_mask(db, admin):
    R.update_proxy_config(ProxyConfig(url="http://p.local:3128", username="svc", password="s3cret"),
                          current_user=admin, db=db)
    row = db.query(SystemConfigSetting).filter(SystemConfigSetting.section == "proxy").one()
    assert row.config_json["password"].startswith("enc:v1:") and "s3cret" not in str(row.config_json)
    got = R.get_proxy_config(_current_user=admin, db=db)
    assert got["config"]["password"] == MASK and got["config"]["username"] == "svc"
    R.update_proxy_config(ProxyConfig(url="http://p.local:8080", username="svc", password=MASK,
                                      no_proxy=["localhost"]), current_user=admin, db=db)
    assert R._load(db, "proxy")["password"] == "s3cret"
    # without a user name there is no password either
    R.update_proxy_config(ProxyConfig(url="http://p.local:8080", password=MASK), current_user=admin, db=db)
    assert R._load(db, "proxy")["password"] is None


def test_changes_and_tests_are_audited_without_the_password(db, admin, monkeypatch):
    R.update_proxy_config(ProxyConfig(url="http://p.local:3128", username="svc", password="s3cret",
                                      uses={"feeds": True, "license": False, "updates": True}),
                          current_user=admin, db=db)
    monkeypatch.setattr(outbound, "check", lambda c, timeout=15: [
        {"name": "NVD", "use": "feeds", "via": "proxy", "ok": True, "status": 200, "message": "Reached (HTTP 200)."}])
    out = R.test_proxy(ProxyConfig(url="http://p.local:3128", username="svc", password=MASK),
                       current_user=admin, db=db)
    assert out["success"] is True
    rows = db.query(SecurityAuditLog).filter(SecurityAuditLog.username == admin.username).all()
    actions = {r.action: r.detail for r in rows}
    assert "system_config.proxy.update" in actions and "system_config.proxy.test" in actions
    assert "used for feeds, updates" in actions["system_config.proxy.update"]
    assert all("s3cret" not in (r.detail or "") for r in rows)


def test_every_worker_reads_the_stored_setting():
    db = SessionLocal()
    try:
        db.query(SystemConfigSetting).filter(SystemConfigSetting.section == "proxy").delete()
        db.add(SystemConfigSetting(section="proxy", config_json=R._seal(cfg(username="svc", password="s3cret"))))
        db.commit()
        outbound.forget()
        stored = outbound.config()
        assert stored["password"] == "s3cret" and stored["url"] == "http://proxy.example.local:3128"
        db.query(SystemConfigSetting).filter(SystemConfigSetting.section == "proxy").delete()
        db.add(SystemConfigSetting(section="proxy", config_json=cfg(enabled=False)))
        db.commit()
        outbound.forget()
        assert outbound.config() is None              # switched off: as if nothing were set
    finally:
        db.query(SystemConfigSetting).filter(SystemConfigSetting.section == "proxy").delete()
        db.commit()
        db.close()
        outbound.forget()


def test_every_internet_caller_uses_the_outbound_session():
    """Feeds, the license client and software updates go through app/core/outbound.py."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1] / "app"
    for rel, use in [("modules/cve/feeds.py", "FEEDS"), ("modules/advisories/osv.py", "FEEDS"),
                     ("modules/eol/catalog.py", "FEEDS"), ("core/license_client.py", "LICENSE"),
                     ("modules/software_update/service.py", "UPDATES")]:
        text = (root / rel).read_text(encoding="utf-8")
        assert f"outbound.{use}" in text, rel
        if rel != "core/license_client.py":          # it builds sessions with retry adapters, then applies
            assert "requests.Session()" not in text and "requests.get(" not in text, rel
