"""
Software updates, the web application's side (app/modules/software_update).

Protected here: a package is accepted only when it is signed by a trusted key and complete and
unchanged; an upload is named by its signed version; the online check believes only signed
manifests, only from git.ngcorion.com, and lists only newer versions; an install is requested
only on an appliance whose installer runs, for a verified package, newer than the running
version and over one it supports, with a valid license, now or at a future time; cancel and
rollback only when there is something to cancel or go back to; the update alerts.
"""
import base64
import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core.config import settings
from app.modules.software_update import package as P
from app.modules.software_update import service as S

KEY = Ed25519PrivateKey.generate()
RAW = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
KEYS = {P.key_id(RAW): base64.b64encode(RAW).decode()}
ADMIN = SimpleNamespace(username="admin", id=1)


@pytest.fixture
def spool(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "UPDATES_DIR", tmp_path)
    monkeypatch.setattr(P, "TRUSTED_UPDATE_KEYS", KEYS)
    monkeypatch.setattr(settings, "VERSION", "2.4.0")
    monkeypatch.setenv("NGCORION_APPLIANCE", "1")
    monkeypatch.setattr(S, "verify_in_background", lambda path: S._verify_into_sidecar(path))
    return tmp_path


def alive(spool, **fields):
    (spool / "status.json").write_text(json.dumps({"beat": datetime.now(timezone.utc).isoformat(), **fields}))


def build(tmp: Path, version="2.4.1", min_from="2.4.0", key=KEY) -> Path:
    images, bundle = tmp / f"i-{version}", tmp / f"b-{version}"
    images.write_bytes(gzip.compress(b"images"))
    bundle.write_bytes(gzip.compress(b"bundle"))
    out = tmp / f"pkg-{version}.ngcupd"
    P.build(out, version=version, min_from=min_from, released="2026-11-20", notes="What is new",
            images=[{"ref": f"ngcorion/backend:{version}", "id": "sha256:x"}],
            members={"images.tar.gz": images, "bundle.tar.gz": bundle}, private_key=key)
    return out


# ── the package format ───────────────────────────────────────────────────

def test_a_package_verifies_and_reads(tmp_path):
    m = P.verify_package(build(tmp_path), KEYS)
    assert (m["version"], m["min_from"], m["notes"]) == ("2.4.1", "2.4.0", "What is new")


def test_a_package_by_another_key_or_changed_is_refused(tmp_path):
    with pytest.raises(P.PackageError, match="does not trust"):
        P.verify_package(build(tmp_path, key=Ed25519PrivateKey.generate()), KEYS)
    path = build(tmp_path, version="2.4.2")
    data = bytearray(path.read_bytes())
    data[data.index(gzip.compress(b"images")) + 11] ^= 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(P.PackageError, match="signed checksum"):
        P.verify_package(path, KEYS)
    m_data, sig = P.read_manifest(build(tmp_path, version="2.4.3"))
    edited = m_data.replace(b'"min_from": "2.4.0"', b'"min_from": "0.0.1"')
    with pytest.raises(P.PackageError, match="signature is not valid"):
        P.verify_manifest(edited, sig, KEYS)


def test_not_a_package(tmp_path):
    (tmp_path / "x.ngcupd").write_bytes(b"MZ not a tar")
    with pytest.raises(P.PackageError, match="not an NGCorion update package"):
        P.read_manifest(tmp_path / "x.ngcupd")


@pytest.mark.parametrize("current,valid,ok", [
    ("2.4.0", True, True), ("2.4.1", True, False), ("2.5.0", True, False), ("2.3.9", True, False),
    ("2.4.0", False, False),
])
def test_what_may_be_installed(current, valid, ok):
    checks = P.applicable({"version": "2.4.1", "min_from": "2.4.0"}, current, valid)
    assert all(c.status == "ok" for c in checks) == ok


def test_the_release_keys_are_the_owners():
    from app.core.update_keys import RELEASE_PAGE, TRUSTED_UPDATE_KEYS
    assert TRUSTED_UPDATE_KEYS == {"ad00eaa5146adde1": "ue4nm4pOxCLUWTlhEYP2btF9qLuSBekXAo37Urf5Ucs="}
    assert RELEASE_PAGE == "https://git.ngcorion.com/falizadeh/ngcorion-releases/releases"


# ── packages on the server ───────────────────────────────────────────────

def test_an_upload_is_named_by_its_signed_version_and_verified(spool, tmp_path):
    tmp = S.packages_dir() / ".upload-1.part"
    tmp.write_bytes(build(spool).read_bytes())
    out = S.receive_upload(tmp)
    assert out == {"name": "ngcorion-2.4.1.ngcupd", "version": "2.4.1"}
    info = S.package_info("ngcorion-2.4.1.ngcupd")
    assert info["state"] == "verified" and info["notes"] == "What is new"
    assert [p["name"] for p in S.list_packages()] == ["ngcorion-2.4.1.ngcupd"]


def test_a_foreign_upload_is_refused_and_removed(spool):
    tmp = S.packages_dir() / ".upload-2.part"
    tmp.write_bytes(build(spool, key=Ed25519PrivateKey.generate()).read_bytes())
    with pytest.raises(S.UpdateError, match="does not trust"):
        S.receive_upload(tmp)
    assert not tmp.exists() and S.list_packages() == []


def _uploaded(spool, version="2.4.1", min_from="2.4.0"):
    tmp = S.packages_dir() / f".upload-{version}.part"
    tmp.write_bytes(build(spool, version=version, min_from=min_from).read_bytes())
    return S.receive_upload(tmp)["name"]


# ── asking the installer ─────────────────────────────────────────────────

def test_an_install_is_requested(spool):
    name = _uploaded(spool)
    alive(spool, state="idle")
    req = S.request_install(name, None, ADMIN, license_valid=True)
    on_disk = json.loads((spool / "request.json").read_text())
    assert on_disk == req and req["action"] == "install" and req["version"] == "2.4.1" and req["at"] is None
    # the page shows it as waiting until the installer picks it up
    assert S.pending() == {"action": "install", "version": "2.4.1", "at": None,
                           "requested": req["requested"], "by": req["by"]}
    (spool / "request.json").unlink()
    assert S.pending() is None


def test_a_scheduled_install_needs_a_future_time(spool):
    name = _uploaded(spool)
    alive(spool, state="idle")
    with pytest.raises(S.UpdateError, match="future"):
        S.request_install(name, datetime.now(timezone.utc) - timedelta(minutes=5), ADMIN, True)
    at = datetime.now(timezone.utc) + timedelta(hours=3)
    assert S.request_install(name, at, ADMIN, True)["at"].startswith(at.strftime("%Y-%m-%dT%H"))


@pytest.mark.parametrize("why,setup,match", [
    ("no license", lambda s: alive(s), "valid license"),
    ("installer down", lambda s: (s / "status.json").write_text(json.dumps({"beat": "2020-01-01T00:00:00+00:00"})), "not running"),
    ("on docker", lambda s: None, "Docker"),
    ("busy", lambda s: alive(s, state="running"), "already running"),
])
def test_an_install_is_refused(spool, monkeypatch, why, setup, match):
    name = _uploaded(spool)
    setup(spool)
    if why == "on docker":
        monkeypatch.delenv("NGCORION_APPLIANCE")
        alive(spool)
    with pytest.raises(S.UpdateError, match=match):
        S.request_install(name, None, ADMIN, license_valid=why != "no license")
    assert not (spool / "request.json").exists()


def test_an_older_or_unverified_package_is_refused(spool):
    alive(spool)
    old = _uploaded(spool, version="2.3.9", min_from="2.0.0")
    with pytest.raises(S.UpdateError, match="not newer"):
        S.request_install(old, None, ADMIN, True)
    name = _uploaded(spool)
    (S.packages_dir() / (name + ".json")).write_text(json.dumps({"state": "invalid", "error": "x"}))
    with pytest.raises(S.UpdateError, match="not been verified"):
        S.request_install(name, None, ADMIN, True)


def test_cancel_and_rollback_need_something_to_act_on(spool):
    alive(spool, state="idle")
    with pytest.raises(S.UpdateError, match="No update is scheduled"):
        S.request_cancel(ADMIN)
    with pytest.raises(S.UpdateError, match="no earlier version"):
        S.request_rollback(ADMIN)
    alive(spool, state="scheduled")
    assert S.request_cancel(ADMIN)["action"] == "cancel"
    (spool / "request.json").unlink()
    alive(spool, state="done", rollback_to="2.3.1")
    assert S.request_rollback(ADMIN)["version"] == "2.3.1"


# ── the release server ───────────────────────────────────────────────────

class _Resp:
    def __init__(self, body=None, content=b"", status=200):
        self._body, self.content, self.status_code = body, content, status

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise S.requests.HTTPError(str(self.status_code))


def _server(spool, versions):
    files, releases = {}, []
    for v in versions:
        path = build(spool, version=v)
        data, sig = P.read_manifest(path)
        base = f"https://git.ngcorion.com/falizadeh/ngcorion-releases/releases/download/v{v}/ngcorion-{v}"
        files[f"{base}.manifest.json"], files[f"{base}.manifest.sig"] = data, sig
        releases.append({"tag_name": f"v{v}", "draft": False, "prerelease": False, "assets": [
            {"name": f"ngcorion-{v}.ngcupd", "browser_download_url": f"{base}.ngcupd", "size": path.stat().st_size},
            {"name": f"ngcorion-{v}.manifest.json", "browser_download_url": f"{base}.manifest.json"},
            {"name": f"ngcorion-{v}.manifest.sig", "browser_download_url": f"{base}.manifest.sig"},
        ]})
    calls = []

    def get(url, timeout=30, verify=True, **kw):
        calls.append((url, verify))
        if url.endswith("/releases?limit=20"):
            return _Resp(releases)
        return _Resp(content=files[url])
    return get, calls


def test_the_online_check_lists_newer_signed_versions(spool, monkeypatch):
    get, calls = _server(spool, ["2.3.9", "2.4.0", "2.4.2", "2.5.0"])
    monkeypatch.setattr(S, "_http_get", get)
    result = S.check_online(None)
    assert [v["version"] for v in result["versions"]] == ["2.5.0", "2.4.2"]
    assert result["error"] is None and json.loads((spool / "available.json").read_text())["versions"]
    assert all(url.startswith("https://git.ngcorion.com/") and verify is False for url, verify in calls)


def test_download_links_named_with_http_are_fetched_over_https(spool, monkeypatch):
    """Gitea writes download links from its own address, which is http here. 2.9.3 did not list
    2.9.4 because the http manifest link was refused; the same path over https must be fetched."""
    path = build(spool, version="2.4.1")
    data, sig = P.read_manifest(path)
    base = "http://git.ngcorion.com/falizadeh/ngcorion-releases/releases/download/v2.4.1/ngcorion-2.4.1"
    served = base.replace("http://", "https://")
    files = {f"{served}.manifest.json": data, f"{served}.manifest.sig": sig}
    releases = [{"tag_name": "v2.4.1", "draft": False, "prerelease": False, "assets": [
        {"name": "ngcorion-2.4.1.ngcupd", "browser_download_url": f"{base}.ngcupd", "size": path.stat().st_size},
        {"name": "ngcorion-2.4.1.manifest.json", "browser_download_url": f"{base}.manifest.json"},
        {"name": "ngcorion-2.4.1.manifest.sig", "browser_download_url": f"{base}.manifest.sig"},
    ]}]
    calls = []

    def get(url, **kw):
        calls.append(url)
        if url.endswith("/releases?limit=20"):
            return _Resp(releases)
        return _Resp(content=files[url])
    monkeypatch.setattr(S, "_http_get", get)
    result = S.check_online(None)
    assert [v["version"] for v in result["versions"]] == ["2.4.1"]
    assert result["versions"][0]["url"].startswith("https://git.ngcorion.com/")
    assert calls and all(u.startswith("https://git.ngcorion.com/") for u in calls)


def test_the_online_check_skips_a_release_whose_manifest_does_not_verify(spool, monkeypatch):
    get, _ = _server(spool, ["2.5.0"])

    def tampered(url, **kw):
        r = get(url, **kw)
        if url.endswith(".manifest.json"):
            r.content = r.content.replace(b"2.4.0", b"0.0.1")
        return r
    monkeypatch.setattr(S, "_http_get", tampered)
    assert S.check_online(None)["versions"] == []


def test_the_online_check_reports_an_unreachable_server(spool, monkeypatch):
    def down(url, **kw):
        raise S.requests.ConnectionError("no route to host")
    monkeypatch.setattr(S, "_http_get", down)
    result = S.check_online(None)
    assert result["versions"] == [] and "could not be reached" in result["error"]


def test_only_git_ngcorion_com_is_fetched():
    with pytest.raises(S.UpdateError, match="git.ngcorion.com"):
        S._get("https://evil.example/ngcorion-9.9.9.ngcupd")
    with pytest.raises(S.UpdateError):
        S._get("https://git.ngcorion.com.evil.example/x")


def test_a_download_is_started_only_for_a_listed_version(spool):
    with pytest.raises(S.UpdateError, match="Check for new versions first"):
        S.start_download("9.9.9")


# ── alerts ───────────────────────────────────────────────────────────────

def test_a_failed_update_raises_an_alert(spool):
    from app.modules.alerts.events import EVENTS
    ev = EVENTS["system.update_failed"]
    assert ev.evaluate(None, {}, None, None) == []
    (spool / "history.json").write_text(json.dumps([
        {"id": "r1", "action": "install", "result": "rolled_back", "message": "The new version did not become healthy."}]))
    problems = ev.evaluate(None, {}, None, None)
    assert problems and problems[0].title == "Software update failed" and problems[0].link == "/settings/software-update"


def test_a_new_version_raises_an_alert_on_an_appliance(spool, monkeypatch):
    from app.modules.alerts.events import EVENTS
    (spool / "available.json").write_text(json.dumps({"checked_at": datetime.now(timezone.utc).isoformat(),
                                                      "versions": [{"version": "2.5.0"}]}))
    monkeypatch.setattr(S, "get_settings", lambda db: {"auto_check": True})
    problems = EVENTS["system.update_available"].evaluate(None, {}, None, None)
    assert problems and problems[0].key == "update:2.5.0"


def test_every_fixed_update_message_is_translated_on_the_page():
    """The page shows the backend's and the installer's messages through tb(); each fixed one
    must be in front/src/i18n/backendText.js, or it shows in English."""
    import ast
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    listed = (root / "front/src/i18n/backendText.js").read_text(encoding="utf-8")
    texts = set()
    for rel in ("app/modules/software_update/package.py", "app/modules/software_update/service.py",
                "appliance/ngcorion_appliance/update.py"):
        for node in ast.walk(ast.parse((root / rel).read_text(encoding="utf-8"))):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            args = list(node.args) + [k.value for k in node.keywords if k.arg == "message"]
            if name in ("PackageError", "UpdateError"):
                args = args[:1]
            elif name == "Check":
                args = args[2:3]
            elif name != "set_status":
                continue
            texts |= {a.value for a in args if isinstance(a, ast.Constant) and isinstance(a.value, str)}
    missing = sorted(t for t in texts if f'msg("{t}")' not in listed)
    assert len(texts) > 30 and not missing, missing


def test_an_http_error_from_the_release_server_is_reported_plainly(spool, monkeypatch):
    def refused(url, **kw):
        r = S.requests.Response()
        r.status_code, r.url = 404, url
        return r
    monkeypatch.setattr(S, "_http_get", refused)
    assert S.check_online(None)["error"] == "The release server answered with an error (HTTP 404)."
