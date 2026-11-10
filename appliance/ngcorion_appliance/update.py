"""
The software update installer of the appliance (ngcorion-updater.service, as root).

The web application never installs anything itself: it puts a package in the shared folder
SPOOL (mounted into the backend container) and writes a request there. This installer takes the
request, copies the package where only root can write, verifies it again with its own copy of the
signing keys (update_keys.py; nothing the web application says is trusted), and then:

  1. backs up the database and /opt/ngcorion, and keeps the running images under a rollback tag;
  2. loads the new container images and puts the new files in place;
  3. starts NGCorion and waits until it is healthy and reports the new version;
  4. if any of that fails: puts back the images, the files and the database, and starts the
     previous version again.

Its progress is in SPOOL/status.json (read by the web application, also while NGCorion restarts)
and every update in SPOOL/history.json. An administrator can also go back to the version before
the last update ("rollback"); the database returns to its state at that update.

Standard library and the system's tools only (openssl verifies the signature).
"""
import hashlib
import json
import os
import re
import shutil
import tarfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from . import APPLIANCE_DIR
from .system import COMPOSE, CommandFailed, System
from .update_keys import TRUSTED_UPDATE_KEYS, pem

SPOOL = "/var/lib/ngcorion-update"           # shared with the backend (UID 10001)
STATE = "/var/lib/ngcorion-updater"          # root only: work area, backups, schedule
MANIFEST, SIGNATURE = "manifest.json", "manifest.sig"
PAYLOAD = ("images.tar.gz", "bundle.tar.gz")
BACKEND_REPO = "ngcorion/backend"
ROLLBACK_TAG = f"{BACKEND_REPO}:before-update"
_VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_PACKAGE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,120}\.ngcupd$")
STEPS = ("verify", "backup", "load", "apply", "start", "check")

# What a package may change under /opt/ngcorion (relative paths), and on the system (bundle path
# rootfs/<path>). Never .env, the certificates, or anything else.
OPT_FILES = ("docker-compose.yml", "docker-compose.appliance.yml", "VERSION")
OPT_DIRS = ("db/", "traefik/dynamic/", "appliance/", "data/cve/")
ROOTFS = (
    re.compile(r"^etc/systemd/system/ngcorion(-[a-z0-9-]+)?\.(service|timer|path)$"),
    re.compile(r"^usr/local/sbin/ngcorion-[a-z0-9-]+$"),
    re.compile(r"^etc/sudoers\.d/ngcorion-ssh$"),
    re.compile(r"^etc/security/faillock\.conf$"),
)


class UpdateError(Exception):
    """The update could not be done; the message is for the administrator."""


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def version_tuple(value: str) -> Tuple[int, int, int]:
    if not isinstance(value, str) or not _VERSION.match(value):
        raise UpdateError(f"'{value}' is not a version number")
    a, b, c = value.split(".")
    return int(a), int(b), int(c)


def allowed(rel: str) -> Optional[str]:
    """Where a bundle file goes ("opt" or "rootfs"), or None when a package may not change it."""
    if rel.startswith("/") or ".." in rel.split("/") or not rel:
        return None
    if rel in OPT_FILES or any(rel.startswith(d) for d in OPT_DIRS):
        return "opt"
    if rel.startswith("rootfs/") and any(p.match(rel[len("rootfs/"):]) for p in ROOTFS):
        return "rootfs"
    return None


class Updater:
    def __init__(self, system: Optional[System] = None, keys: Optional[Dict[str, str]] = None,
                 sleep=time.sleep, health_timeout: int = 1500):
        self.system = system or System()
        self.keys = TRUSTED_UPDATE_KEYS if keys is None else keys
        self.sleep = sleep
        self.health_timeout = health_timeout      # migrations on a slow disk take long
        self.status: Dict = {}

    # ---------- files ----------

    def p(self, path: str) -> Path:
        return self.system.path(path)

    def _write_json(self, path: str, data, mode: int = 0o644) -> None:
        self.system.write(path, json.dumps(data, ensure_ascii=False, indent=1) + "\n", mode=mode)

    def _read_json(self, path: str, default=None):
        try:
            return json.loads(self.system.read(path) or "null") or default
        except ValueError:
            return default

    def set_status(self, **fields) -> None:
        self.status.update(fields)
        self.status["beat"] = _now()
        self.status["agent"] = self.current_version()
        # The version an administrator can go back to: the one before the last update.
        info = self._read_json(f"{STATE}/backup/info.json") or {}
        back = info.get("version")
        self.status["rollback_to"] = back if back and back != self.status["agent"] else None
        self._write_json(f"{SPOOL}/status.json", self.status)

    def step(self, name: str, state: str) -> None:
        steps = self.status.setdefault("steps", {})
        steps[name] = state
        self.set_status(step=name)

    def history(self) -> List[Dict]:
        return self._read_json(f"{STATE}/history.json", []) or []

    def add_history(self, entry: Dict) -> None:
        items = ([entry] + self.history())[:50]
        self._write_json(f"{STATE}/history.json", items, mode=0o600)
        self._write_json(f"{SPOOL}/history.json", items)

    def current_version(self) -> str:
        return (self.system.read(f"{APPLIANCE_DIR}/VERSION") or "").strip() or "unknown"

    # ---------- the loop ----------

    def run_forever(self) -> None:
        self.p(STATE).mkdir(parents=True, exist_ok=True)
        os.chmod(self.p(STATE), 0o700)
        last = self._read_json(f"{SPOOL}/status.json", {}) or {}
        self.status = {"state": "idle"} if last.get("state") == "running" else last
        if last.get("state") == "running":
            # The installer stopped in the middle of an update (power loss, reboot): put the
            # previous version back, if anything had been changed yet.
            steps = last.get("steps") or {}
            self.status = {k: last.get(k) for k in ("version_from", "version_to", "request", "by", "started")}
            self.status.update(state="running", steps=steps)
            reason = "The update was interrupted (the machine or the installer restarted during it)."
            if steps.get("backup") == "done":
                self._rollback_after_failure(reason, steps.get("start") is not None)
            else:
                self._finish("failed", f"Not installed: {reason}")
        while True:
            try:
                if self.tick():
                    return                          # updated: systemd starts the new installer
            except Exception as exc:                # never stop on an unexpected error
                self.set_status(message=f"Installer error: {exc}")
            self.sleep(5)

    def tick(self) -> bool:
        """One look at the requests and the schedule. True when an update was installed (the
        installer then exits so systemd starts the new one)."""
        if self.p(f"{SPOOL}/request.json").is_symlink():      # never read through a link (see install)
            self.p(f"{SPOOL}/request.json").unlink(missing_ok=True)
        req = self._read_json(f"{SPOOL}/request.json")
        if req:
            self.p(f"{SPOOL}/request.json").unlink(missing_ok=True)
            done = self.handle(req)
            if done:
                return True
        scheduled = self._read_json(f"{STATE}/scheduled.json")
        if scheduled and scheduled.get("at") and scheduled["at"] <= _now():
            self.p(f"{STATE}/scheduled.json").unlink(missing_ok=True)
            return self.install(scheduled)
        if not req:
            self.set_status()                       # heartbeat: the web application sees we run
        return False

    def handle(self, req: Dict) -> bool:
        action = req.get("action")
        if not _REQUEST_ID.match(str(req.get("id") or "")):
            self.set_status(message="A request without a valid id was ignored.")
            return False
        if action == "cancel":
            self.p(f"{STATE}/scheduled.json").unlink(missing_ok=True)
            self.status = {"state": "idle", "message": "The scheduled update was cancelled."}
            self.set_status()
            return False
        if action == "rollback":
            self.rollback(req)
            return False
        if action != "install":
            self.set_status(message=f"Unknown request '{action}' ignored.")
            return False
        if not _PACKAGE_NAME.match(str(req.get("package") or "")):
            self.set_status(message="The request names no valid package.")
            return False
        if req.get("at") and str(req["at"]) > _now():
            self._write_json(f"{STATE}/scheduled.json", req, mode=0o600)
            self.status = {"state": "scheduled", "at": req["at"], "package": req["package"],
                           "version_to": req.get("version"), "request": req["id"], "by": req.get("by")}
            self.set_status()
            return False
        return self.install(req)

    # ---------- verifying a package ----------

    def verify(self, package: Path, work: Path) -> Dict:
        """Check the package's signature with our own keys, then extract its payload into `work`,
        hashing every member against the signed manifest. Returns the manifest."""
        try:
            with tarfile.open(package, mode="r:") as tar:
                first, second = tar.next(), tar.next()
                if first is None or second is None or (first.name, second.name) != (MANIFEST, SIGNATURE) \
                        or not first.isfile() or not second.isfile() or first.size > 1024 * 1024 or second.size != 64:
                    raise UpdateError("This is not an NGCorion update package.")
                data, sig = tar.extractfile(first).read(), tar.extractfile(second).read()
                manifest = self._check_signature(data, sig, work)
                expected = manifest["members"]
                seen = []
                while True:
                    member = tar.next()
                    if member is None:
                        break
                    if member.name not in expected or member.name in seen or not member.isfile() \
                            or member.size != expected[member.name].get("size"):
                        raise UpdateError(f"The package holds something its manifest does not describe ({member.name}).")
                    seen.append(member.name)
                    digest = hashlib.sha256()
                    src = tar.extractfile(member)
                    with open(work / member.name, "wb") as out:
                        for chunk in iter(lambda: src.read(1024 * 1024), b""):
                            digest.update(chunk)
                            out.write(chunk)
                    if digest.hexdigest() != expected[member.name].get("sha256"):
                        raise UpdateError(f"{member.name} does not match its signed checksum; the package is damaged.")
                if sorted(seen) != sorted(expected):
                    raise UpdateError("The package is incomplete.")
        except tarfile.TarError:
            raise UpdateError("The package is damaged or incomplete.")
        return manifest

    def _check_signature(self, data: bytes, sig: bytes, work: Path) -> Dict:
        try:
            manifest = json.loads(data)
        except ValueError:
            raise UpdateError("The package's manifest is damaged.")
        if not isinstance(manifest, dict) or manifest.get("product") != "ngcorion" or manifest.get("format") != 1:
            raise UpdateError("This is not an NGCorion update package this installer can read.")
        raw = self.keys.get(str(manifest.get("key_id")))
        if not raw:
            raise UpdateError("The package is signed with a key this appliance does not trust.")
        (work / MANIFEST).write_bytes(data)
        (work / SIGNATURE).write_bytes(sig)
        (work / "key.pem").write_text(pem(raw))
        result = self.system.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(work / "key.pem"),
                                  "-rawin", "-in", str(work / MANIFEST), "-sigfile", str(work / SIGNATURE)],
                                 check=False)
        if result.returncode != 0:
            raise UpdateError("The package's signature is not valid; it was changed or not made by NGCorion.")
        version_tuple(manifest.get("version"))
        version_tuple(manifest.get("min_from"))
        members = manifest.get("members")
        if not isinstance(members, dict) or not members or any(m not in PAYLOAD for m in members):
            raise UpdateError("The package's manifest lists members an update cannot have.")
        return manifest

    # ---------- installing ----------

    def install(self, req: Dict) -> bool:
        """Install the requested package. True when the new version runs."""
        current = self.current_version()
        self.status = {"state": "running", "request": req.get("id"), "by": req.get("by"), "started": _now(),
                       "version_from": current, "version_to": req.get("version"), "steps": {}, "message": ""}
        self.set_status()
        work = self.p(f"{STATE}/work")
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        os.chmod(work, 0o700)
        started_new = False
        try:
            self.step("verify", "running")
            source = self.p(f"{SPOOL}/packages/{req['package']}")
            # The web application may write in the spool: never follow a link it put there (as root,
            # it could point at any file).
            if source.is_symlink() or not source.is_file():
                raise UpdateError("The package file is no longer there.")
            free = shutil.disk_usage(self.p(STATE)).free
            if free < 3 * source.stat().st_size + 2 * 1024 ** 3:
                raise UpdateError(f"Not enough free disk space ({free // 1024 ** 3} GB); "
                                  "enlarge the disk (console: Use the whole disk) and try again.")
            package = work / "package.ngcupd"
            shutil.copyfile(source, package)
            manifest = self.verify(package, work)
            new, low = version_tuple(manifest["version"]), version_tuple(manifest["min_from"])
            cur = version_tuple(current)
            if new <= cur:
                raise UpdateError(f"Version {manifest['version']} is not newer than the installed {current}.")
            if cur < low:
                raise UpdateError(f"Version {manifest['version']} needs {manifest['min_from']} or later installed first.")
            package.unlink()
            self.set_status(version_to=manifest["version"])
            self.step("verify", "done")

            self.step("backup", "running")
            self.backup(current)
            self.step("backup", "done")

            self.step("load", "running")
            self.load_images(work, manifest)
            self.step("load", "done")

            self.step("apply", "running")
            self.apply_bundle(work)
            self.step("apply", "done")

            self.step("start", "running")
            started_new = True
            self.system.run(COMPOSE + ["up", "-d", "--remove-orphans"], timeout=1800)
            self.step("start", "done")

            self.step("check", "running")
            if not self.system.wait_healthy(timeout=self.health_timeout, sleep=self.sleep):
                raise UpdateError("The new version did not become healthy in 25 minutes.")
            running = self.running_version()
            if running != manifest["version"]:
                raise UpdateError(f"The application reports version {running}, not {manifest['version']}.")
            self.step("check", "done")
        except (UpdateError, CommandFailed, OSError) as exc:
            if not self.status.get("steps", {}).get("backup") == "done":
                self._finish("failed", f"Not installed: {exc}", req)       # nothing was changed yet
                shutil.rmtree(work, ignore_errors=True)
                return False
            self._rollback_after_failure(str(exc), started_new)
            shutil.rmtree(work, ignore_errors=True)
            return False
        shutil.rmtree(work, ignore_errors=True)
        self.p(f"{SPOOL}/packages/{req['package']}").unlink(missing_ok=True)
        self.prune_images(manifest["version"])
        self._finish("done", f"Updated from {current} to {manifest['version']}.", req)
        return True

    def _finish(self, result: str, message: str, req: Optional[Dict] = None) -> None:
        state = {"done": "done", "rolled_back": "failed", "failed": "failed",
                 "rollback_failed": "rollback_failed"}[result]
        self.set_status(state=state, message=message, finished=_now())
        self.add_history({
            "id": self.status.get("request") or (req or {}).get("id"), "action": "install",
            "from": self.status.get("version_from"), "to": self.status.get("version_to"), "result": result,
            "message": message, "by": self.status.get("by"), "started": self.status.get("started"),
            "finished": self.status.get("finished"),
        })

    def backup(self, current: str) -> None:
        """The database, /opt/ngcorion, the system files a package may change, and the running
        backend image (tagged for rollback). One backup is kept: the version before the last update."""
        b = self.p(f"{STATE}/backup")
        shutil.rmtree(b, ignore_errors=True)
        b.mkdir(parents=True)
        os.chmod(b, 0o700)
        run = self.system.run
        run(["docker", "exec", "postgres", "pg_dump", "-U", "netease", "-Fc", "-f", "/tmp/ngcorion-update.dump",
             "netease_db"], timeout=3600)
        run(["docker", "cp", "postgres:/tmp/ngcorion-update.dump", str(b / "db.dump")], timeout=1800)
        run(["docker", "exec", "postgres", "rm", "-f", "/tmp/ngcorion-update.dump"], check=False)
        run(["tar", "-C", str(self.p(APPLIANCE_DIR).parent), "-cpf", str(b / "opt.tar"),
             self.p(APPLIANCE_DIR).name], timeout=1800)
        run(["docker", "tag", f"{BACKEND_REPO}:latest", ROLLBACK_TAG])
        self._write_json(f"{STATE}/backup/info.json", {"version": current, "at": _now(), "rootfs": {}}, mode=0o600)

    def load_images(self, work: Path, manifest: Dict) -> None:
        images = manifest.get("images") or []
        if not images:
            return
        self.system.run(["docker", "load", "-i", str(work / "images.tar.gz")], timeout=3600)
        for image in images:
            ref = str(image.get("ref"))
            self.system.run(["docker", "image", "inspect", ref])          # it is really there
            if ref.startswith(f"{BACKEND_REPO}:"):
                self.system.run(["docker", "tag", ref, f"{BACKEND_REPO}:latest"])
        (work / "images.tar.gz").unlink(missing_ok=True)

    def apply_bundle(self, work: Path) -> None:
        bundle = work / "bundle.tar.gz"
        if not bundle.exists():
            return
        staging = work / "bundle"
        staging.mkdir()
        with tarfile.open(bundle, mode="r:gz") as tar:
            members = []
            for m in tar.getmembers():
                rel = m.name.removeprefix("./")
                if m.isdir():
                    continue
                if not m.isfile() or allowed(rel) is None:
                    raise UpdateError(f"The package would change something it may not ({m.name}).")
                members.append(m)
            tar.extractall(staging, members=members, filter="data")
        info = self._read_json(f"{STATE}/backup/info.json", {}) or {}
        rootfs_changed = False
        for path in sorted(staging.rglob("*")):
            if not path.is_file():
                continue
            rel = str(path.relative_to(staging))
            where = allowed(rel)
            if where == "opt":
                target = self.p(f"{APPLIANCE_DIR}/{rel}")
                mode = 0o755 if rel.endswith(".sh") else 0o644
            else:
                sys_rel = rel[len("rootfs/"):]
                target = self.p(f"/{sys_rel}")
                mode = 0o755 if sys_rel.startswith("usr/local/sbin/") else 0o440 if "sudoers.d" in sys_rel else 0o644
                saved = self.p(f"{STATE}/backup/rootfs/{sys_rel}")
                if target.exists():
                    saved.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target, saved)
                info.setdefault("rootfs", {})[sys_rel] = target.exists()
                rootfs_changed = True
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.update")
            shutil.copyfile(path, tmp)
            os.chmod(tmp, mode)
            if "sudoers.d" in rel:
                self.system.run(["visudo", "-cf", str(tmp)])
            os.replace(tmp, target)
        self._write_json(f"{STATE}/backup/info.json", info, mode=0o600)
        if rootfs_changed:
            self.system.run(["systemctl", "daemon-reload"], check=False)

    def running_version(self) -> str:
        out = self.system.run(["docker", "exec", "backend", "python", "-c",
                               "import json,urllib.request;print(json.load(urllib.request.urlopen("
                               "'http://127.0.0.1:8000/health',timeout=10))['version'])"], check=False)
        return (out.stdout or "").strip()

    def prune_images(self, version: str) -> None:
        """Keep the new version, the rollback tag and the other services' images; drop older
        NGCorion backend images, which take over a gigabyte each."""
        out = self.system.run(["docker", "images", BACKEND_REPO, "--format", "{{.Tag}}"], check=False)
        for tag in (out.stdout or "").split():
            if tag not in ("latest", version, "before-update"):
                self.system.run(["docker", "rmi", f"{BACKEND_REPO}:{tag}"], check=False)
        self.system.run(["docker", "image", "prune", "-f"], check=False)

    # ---------- going back ----------

    def restore(self, restore_db: bool) -> None:
        """Put back what backup() saved: the backend image, /opt/ngcorion, the system files and
        (when the new version ran) the database. Then start NGCorion and wait for it."""
        b = self.p(f"{STATE}/backup")
        info = self._read_json(f"{STATE}/backup/info.json")
        if not info or not (b / "opt.tar").exists():
            raise UpdateError("There is no backup to go back to.")
        run = self.system.run
        run(["docker", "tag", ROLLBACK_TAG, f"{BACKEND_REPO}:latest"], check=False)
        opt = self.p(APPLIANCE_DIR)
        failed = opt.with_name(opt.name + ".failed")
        shutil.rmtree(failed, ignore_errors=True)
        if opt.exists():
            os.replace(opt, failed)
        run(["tar", "-C", str(opt.parent), "-xpf", str(b / "opt.tar")], timeout=1800)
        for sys_rel, existed in (info.get("rootfs") or {}).items():
            target = self.p(f"/{sys_rel}")
            saved = b / "rootfs" / sys_rel
            if existed and saved.exists():
                shutil.copy2(saved, target)
            elif not existed:
                target.unlink(missing_ok=True)
        if info.get("rootfs"):
            run(["systemctl", "daemon-reload"], check=False)
        if restore_db and (b / "db.dump").exists():
            run(["docker", "stop", "backend"], check=False, timeout=300)
            run(["docker", "cp", str(b / "db.dump"), "postgres:/tmp/ngcorion-restore.dump"], timeout=1800)
            run(["docker", "exec", "postgres", "psql", "-U", "netease", "-d", "postgres", "-v", "ON_ERROR_STOP=1",
                 "-c", "DROP DATABASE IF EXISTS netease_db WITH (FORCE)"], timeout=600)
            run(["docker", "exec", "postgres", "createdb", "-U", "netease", "-O", "netease", "netease_db"])
            run(["docker", "exec", "postgres", "pg_restore", "-U", "netease", "-d", "netease_db",
                 "/tmp/ngcorion-restore.dump"], timeout=3600)
            run(["docker", "exec", "postgres", "rm", "-f", "/tmp/ngcorion-restore.dump"], check=False)
        run(COMPOSE + ["up", "-d", "--remove-orphans"], timeout=1800)
        if not self.system.wait_healthy(timeout=self.health_timeout, sleep=self.sleep):
            raise UpdateError("The previous version did not become healthy again.")
        shutil.rmtree(failed, ignore_errors=True)

    def _rollback_after_failure(self, error: str, restore_db: bool) -> None:
        self.set_status(step="rollback", message=f"Going back to {self.status.get('version_from')}: {error}")
        try:
            self.restore(restore_db)
        except (UpdateError, CommandFailed, OSError) as exc:
            self._finish("rollback_failed", f"The update failed ({error}) and going back failed too ({exc}). "
                         "Restore NGCorion from a backup.")
            return
        self._finish("rolled_back", f"The update failed and {self.status.get('version_from')} runs again: {error}")

    def rollback(self, req: Dict) -> None:
        """The administrator goes back to the version before the last update."""
        info = self._read_json(f"{STATE}/backup/info.json")
        if not info:
            self.set_status(message="There is no earlier version to go back to.")
            return
        current = self.current_version()
        self.status = {"state": "running", "request": req.get("id"), "by": req.get("by"), "started": _now(),
                       "version_from": current, "version_to": info.get("version"), "steps": {"rollback": "running"},
                       "message": f"Going back to {info.get('version')}"}
        self.set_status(step="rollback")
        try:
            self.restore(restore_db=True)
        except (UpdateError, CommandFailed, OSError) as exc:
            self.set_status(state="rollback_failed", message=f"Going back failed: {exc}", finished=_now())
            result = "rollback_failed"
        else:
            self.set_status(state="done", message=f"Back to {info.get('version')}.", finished=_now())
            result = "rolled_back"
            shutil.rmtree(self.p(f"{STATE}/backup"), ignore_errors=True)    # used up
        self.add_history({"id": req.get("id"), "action": "rollback", "from": current, "to": info.get("version"),
                          "result": result, "message": self.status.get("message"), "by": req.get("by"),
                          "started": self.status.get("started"), "finished": self.status.get("finished")})
