"""
The appliance's software update installer (appliance/ngcorion_appliance/update.py), on a fake
machine: real packages (signed with a test key, app/modules/software_update/package.py), real
openssl and tar; docker, PostgreSQL and systemd are recorded and answered.

Protected here: only a package signed by a trusted key, complete and unchanged, newer than the
installed version and over a version it supports, is installed; it may change only the files an
update may change; the database, /opt/ngcorion and the backend image are backed up first; a new
version that does not come up is replaced by the previous one, database included; a request is
taken once; a schedule waits for its time and can be cancelled; an interrupted update is undone
when the installer starts again; the administrator can go back to the version before the last
update.
"""
import base64
import gzip
import io
import json
import os
import subprocess
import sys
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "appliance"))

from app.modules.software_update import package as P  # noqa: E402
from ngcorion_appliance import update as U  # noqa: E402
from ngcorion_appliance.system import System  # noqa: E402

KEY = Ed25519PrivateKey.generate()
RAW = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
KEYS = {P.key_id(RAW): base64.b64encode(RAW).decode()}


class Machine:
    """Runs openssl and tar for real; answers docker, systemctl and the rest like a healthy host."""

    def __init__(self, root: Path):
        self.root = root
        self.calls = []
        self.healthy = True
        self.version = None                     # what /health reports; None: the VERSION file

    def __call__(self, args, input=None, capture_output=True, text=True, timeout=None):
        self.calls.append(list(args))
        if args[0] in ("openssl", "tar"):
            return subprocess.run(args, input=input, capture_output=True, text=True)
        out = ""
        if args[:2] == ["docker", "inspect"]:
            out = "healthy\n" if self.healthy else "unhealthy\n"
        elif args[:3] == ["docker", "exec", "backend"]:
            out = (self.version or (self.root / "opt/ngcorion/VERSION").read_text().strip()) + "\n"
        elif args[:2] == ["docker", "images"]:
            out = "latest\n2.4.0\n2.4.1\nbefore-update\n2.3.9\n"
        elif args[:2] == ["docker", "cp"] and args[2].startswith("postgres:"):
            Path(args[3]).write_bytes(b"PGDMP fake dump")
        return subprocess.CompletedProcess(args, 0, out, "")

    def ran(self, *prefix):
        return [c for c in self.calls if c[:len(prefix)] == list(prefix)]


@pytest.fixture
def machine(tmp_path):
    (tmp_path / "opt/ngcorion/appliance").mkdir(parents=True)
    (tmp_path / "opt/ngcorion/VERSION").write_text("2.4.0\n")
    (tmp_path / "opt/ngcorion/docker-compose.yml").write_text("old compose\n")
    (tmp_path / "opt/ngcorion/.env").write_text("SECRET_KEY=keep-me\n")
    (tmp_path / "var/lib/ngcorion-update/packages").mkdir(parents=True)
    (tmp_path / "var/lib/ngcorion-updater").mkdir(parents=True)
    m = Machine(tmp_path)
    updater = U.Updater(System(root=str(tmp_path), runner=m), keys=KEYS, sleep=lambda s: None, health_timeout=0.2)
    return updater, m, tmp_path


def make_package(tmp: Path, version="2.4.1", min_from="2.4.0", key=KEY, bundle_files=None, name=None,
                 tamper=False) -> str:
    work = tmp / f"build-{version}-{os.urandom(3).hex()}"
    work.mkdir()
    images = work / "images.tar.gz"
    images.write_bytes(gzip.compress(b"fake docker save"))
    bundle = work / "bundle.tar.gz"
    files = bundle_files if bundle_files is not None else {
        "VERSION": f"{version}\n", "docker-compose.yml": "new compose\n",
        "appliance/ngcorion_appliance/__init__.py": "# new\n",
        "rootfs/etc/systemd/system/ngcorion-updater.service": "[Unit]\n",
    }
    with tarfile.open(bundle, "w:gz") as tar:
        for rel, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(rel)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    name = name or f"ngcorion-{version}.ngcupd"
    out = tmp / "var/lib/ngcorion-update/packages" / name
    P.build(out, version=version, min_from=min_from, released="2026-11-20", notes="notes",
            images=[{"ref": f"ngcorion/backend:{version}", "id": "sha256:x"}],
            members={"images.tar.gz": images, "bundle.tar.gz": bundle}, private_key=key)
    if tamper:                                 # one byte of the images member, after signing
        data = bytearray(out.read_bytes())
        at = data.index(images.read_bytes()) + 12
        data[at] ^= 0xFF
        out.write_bytes(bytes(data))
    return name


def request(tmp: Path, **fields):
    req = {"id": os.urandom(8).hex(), "by": "admin", **fields}
    (tmp / "var/lib/ngcorion-update/request.json").write_text(json.dumps(req))
    return req


def status(tmp: Path):
    return json.loads((tmp / "var/lib/ngcorion-update/status.json").read_text())


def history(tmp: Path):
    return json.loads((tmp / "var/lib/ngcorion-update/history.json").read_text())


def test_a_package_is_installed(machine):
    updater, m, tmp = machine
    name = make_package(tmp)
    request(tmp, action="install", package=name, version="2.4.1")
    assert updater.tick() is True                              # installed: the installer restarts itself
    assert (tmp / "opt/ngcorion/VERSION").read_text() == "2.4.1\n"
    assert (tmp / "opt/ngcorion/docker-compose.yml").read_text() == "new compose\n"
    assert (tmp / "opt/ngcorion/.env").read_text() == "SECRET_KEY=keep-me\n"           # never touched
    assert (tmp / "etc/systemd/system/ngcorion-updater.service").read_text() == "[Unit]\n"
    assert m.ran("docker", "exec", "postgres", "pg_dump")                              # backed up first
    assert m.ran("docker", "load") and ["docker", "tag", "ngcorion/backend:2.4.1", "ngcorion/backend:latest"] in m.calls
    assert ["docker", "tag", "ngcorion/backend:latest", "ngcorion/backend:before-update"] in m.calls
    assert m.ran("openssl", "pkeyutl", "-verify")                                      # verified by the installer itself
    assert ["docker", "rmi", "ngcorion/backend:2.3.9"] in m.calls                       # old images pruned
    st = status(tmp)
    assert st["state"] == "done" and st["rollback_to"] == "2.4.0"
    assert all(st["steps"][k] == "done" for k in U.STEPS)
    assert history(tmp)[0]["result"] == "done" and history(tmp)[0]["to"] == "2.4.1"
    assert not (tmp / "var/lib/ngcorion-update/request.json").exists()                 # taken once
    assert not (tmp / "var/lib/ngcorion-update/packages" / name).exists()


@pytest.mark.parametrize("kind", ["foreign key", "tampered", "older", "needs a newer base"])
def test_a_package_that_must_not_install_changes_nothing(machine, kind):
    updater, m, tmp = machine
    kw = {"foreign key": {"key": Ed25519PrivateKey.generate()}, "tampered": {"tamper": True},
          "older": {"version": "2.3.5", "min_from": "2.0.0"}, "needs a newer base": {"version": "2.6.0", "min_from": "2.5.0"}}[kind]
    name = make_package(tmp, **kw)
    request(tmp, action="install", package=name)
    assert updater.tick() is False
    assert (tmp / "opt/ngcorion/VERSION").read_text() == "2.4.0\n"
    assert not m.ran("docker", "load") and not m.ran("docker", "exec", "postgres")
    st = status(tmp)
    assert st["state"] == "failed" and st["message"].startswith("Not installed")
    assert history(tmp)[0]["result"] == "failed"


def test_a_package_may_only_change_what_an_update_may(machine):
    updater, m, tmp = machine
    name = make_package(tmp, bundle_files={"VERSION": "2.4.1\n", ".env": "SECRET_KEY=stolen\n"})
    request(tmp, action="install", package=name)
    assert updater.tick() is False
    assert (tmp / "opt/ngcorion/.env").read_text() == "SECRET_KEY=keep-me\n"
    assert "may not" in status(tmp)["message"]


@pytest.mark.parametrize("rel,ok", [
    ("appliance/ngcorion_appliance/x.py", "opt"), ("docker-compose.yml", "opt"), ("data/cve/bundle.ngcve", "opt"),
    ("rootfs/usr/local/sbin/ngcorion-ssh-console", "rootfs"), ("rootfs/etc/sudoers.d/ngcorion-ssh", "rootfs"),
    (".env", None), ("traefik/certs/ngcorion.local.key", None), ("rootfs/etc/passwd", None),
    ("rootfs/etc/sudoers.d/evil", None), ("../etc/passwd", None), ("/etc/passwd", None),
])
def test_what_an_update_may_change(rel, ok):
    assert U.allowed(rel) == ok


def test_a_new_version_that_does_not_come_up_is_replaced_by_the_previous_one(machine):
    updater, m, tmp = machine
    m.version = "2.4.0"                       # the new containers keep reporting the old version
    name = make_package(tmp)
    request(tmp, action="install", package=name)
    assert updater.tick() is False
    assert (tmp / "opt/ngcorion/VERSION").read_text() == "2.4.0\n"                    # files back
    assert (tmp / "opt/ngcorion/docker-compose.yml").read_text() == "old compose\n"
    assert not (tmp / "etc/systemd/system/ngcorion-updater.service").exists()        # a new system file removed
    assert ["docker", "tag", "ngcorion/backend:before-update", "ngcorion/backend:latest"] in m.calls
    assert m.ran("docker", "exec", "postgres", "pg_restore")                         # database back too
    assert history(tmp)[0]["result"] == "rolled_back"
    assert status(tmp)["state"] == "failed"


def test_a_failed_rollback_is_reported(machine):
    updater, m, tmp = machine
    m.healthy = False
    name = make_package(tmp)
    request(tmp, action="install", package=name)
    assert updater.tick() is False
    assert history(tmp)[0]["result"] == "rollback_failed"
    assert "Restore NGCorion from a backup" in status(tmp)["message"]


def test_a_schedule_waits_and_can_be_cancelled(machine):
    updater, m, tmp = machine
    name = make_package(tmp)
    later = (datetime.now(timezone.utc) + timedelta(hours=2)).replace(microsecond=0).isoformat()
    request(tmp, action="install", package=name, version="2.4.1", at=later)
    assert updater.tick() is False
    assert status(tmp)["state"] == "scheduled" and status(tmp)["at"] == later
    assert not m.ran("docker", "load")
    request(tmp, action="cancel")
    updater.tick()
    assert status(tmp)["state"] == "idle"
    assert not (tmp / "var/lib/ngcorion-updater/scheduled.json").exists()


def test_a_schedule_that_is_due_installs(machine):
    updater, m, tmp = machine
    name = make_package(tmp)
    soon = (datetime.now(timezone.utc) + timedelta(hours=1)).replace(microsecond=0).isoformat()
    request(tmp, action="install", package=name, version="2.4.1", at=soon)
    updater.tick()
    sched = tmp / "var/lib/ngcorion-updater/scheduled.json"
    data = json.loads(sched.read_text())
    data["at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).replace(microsecond=0).isoformat()
    sched.write_text(json.dumps(data))
    assert updater.tick() is True
    assert (tmp / "opt/ngcorion/VERSION").read_text() == "2.4.1\n"


def test_going_back_after_an_update(machine):
    updater, m, tmp = machine
    request(tmp, action="install", package=make_package(tmp))
    assert updater.tick() is True
    request(tmp, action="rollback")
    updater.tick()
    assert (tmp / "opt/ngcorion/VERSION").read_text() == "2.4.0\n"
    assert m.ran("docker", "exec", "postgres", "pg_restore")
    assert history(tmp)[0]["action"] == "rollback" and history(tmp)[0]["result"] == "rolled_back"
    assert status(tmp)["rollback_to"] is None                                         # used up


def test_an_interrupted_update_is_undone_when_the_installer_starts(machine, monkeypatch):
    updater, m, tmp = machine
    request(tmp, action="install", package=make_package(tmp))
    monkeypatch.setattr(U.Updater, "running_version", lambda self: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):                     # the machine went down during the check
        updater.tick()
    assert status(tmp)["state"] == "running"
    monkeypatch.undo()
    fresh = U.Updater(updater.system, keys=KEYS, sleep=lambda s: (_ for _ in ()).throw(SystemExit()), health_timeout=0.2)
    with pytest.raises(SystemExit):
        fresh.run_forever()
    assert (tmp / "opt/ngcorion/VERSION").read_text() == "2.4.0\n"
    assert history(tmp)[0]["result"] == "rolled_back"


def test_requests_without_an_id_or_package_are_ignored(machine):
    updater, m, tmp = machine
    (tmp / "var/lib/ngcorion-update/request.json").write_text(json.dumps({"action": "install", "package": "x.ngcupd"}))
    updater.tick()
    request(tmp, action="install", package="../../etc/passwd")
    updater.tick()
    assert not m.ran("docker", "load") and not (tmp / "var/lib/ngcorion-update/request.json").exists()


def test_the_installer_and_the_application_trust_the_same_keys():
    from app.core.update_keys import TRUSTED_UPDATE_KEYS as app_keys
    from ngcorion_appliance.update_keys import TRUSTED_UPDATE_KEYS as appliance_keys, pem
    assert app_keys == appliance_keys and app_keys
    for kid, raw in app_keys.items():
        assert P.key_id(base64.b64decode(raw)) == kid
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pem(raw).encode(),
                             capture_output=True, check=True).stdout
        assert der[-32:] == base64.b64decode(raw)


def test_the_image_runs_the_installer():
    unit = (ROOT / "appliance/rootfs/etc/systemd/system/ngcorion-updater.service").read_text()
    assert "ExecStart=/usr/bin/python3 -m ngcorion_appliance updater" in unit and "Restart=always" in unit
    prov = (ROOT / "appliance/provision/20-ngcorion.sh").read_text()
    assert "ngcorion-updater.service" in prov and "-o 10001 -g 10001 -m 0750 /var/lib/ngcorion-update" in prov
    override = (ROOT / "appliance/rootfs/opt/ngcorion/docker-compose.appliance.yml").read_text()
    assert "/var/lib/ngcorion-update:/var/lib/ngcorion/updates" in override and 'NGCORION_APPLIANCE: "1"' in override


def test_a_package_or_request_that_is_a_link_is_never_followed(machine):
    """The web application can write in the spool; the installer runs as root, so a link there
    (to any file of the machine) is refused rather than read."""
    updater, m, tmp = machine
    secret = tmp / "root-only.ngcupd"
    secret.write_text("not for the web application")
    (tmp / "var/lib/ngcorion-update/packages/ngcorion-9.9.9.ngcupd").symlink_to(secret)
    request(tmp, action="install", package="ngcorion-9.9.9.ngcupd")
    assert updater.tick() is False
    assert status(tmp)["message"] == "Not installed: The package file is no longer there."
    assert not m.ran("openssl") and not m.ran("docker", "exec", "postgres")
    target = tmp / "elsewhere.json"
    target.write_text(json.dumps({"id": "abc123", "action": "rollback"}))
    (tmp / "var/lib/ngcorion-update/request.json").symlink_to(target)
    updater.tick()
    assert not (tmp / "var/lib/ngcorion-update/request.json").exists() and target.exists()
    assert history(tmp)[0]["action"] == "install"                  # no rollback was started
