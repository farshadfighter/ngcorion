"""
Software updates, the web application's side (Administration > Backup and software update > Software update).

The application finds, downloads, receives and verifies packages, and asks the appliance's
installer (appliance/ngcorion_appliance/update.py, root on the host) to install one; it never
installs anything itself. They share UPDATES_DIR (on the appliance /var/lib/ngcorion-update,
mounted into this container):

  packages/<name>.ngcupd       packages, downloaded or uploaded here
  packages/<name>.ngcupd.json  what verifying a package found (written here)
  available.json               the last online check (written here)
  download.json                a running download's progress (written here)
  request.json                 an install / rollback / cancel request (written here, taken by the installer)
  status.json, history.json    the installer's state and its updates (written by the installer)

Two kinds of customers: online appliances check git.ngcorion.com (the public release repository)
and download from there; offline ones download the package elsewhere and upload it here. From
there both are the same: verify, install now or at a time, the installer backs up and goes back
to the previous version if the new one does not come up.

A package installs only on an appliance with a valid license (updates are part of the license),
over a version it supports, and newer than the running one. git.ngcorion.com's certificate is
not checked (it sends an incomplete chain, product decision 2026-11-10); every manifest and
package is verified by its signature, with the keys in app/core/update_keys.py.
"""
import json
import logging
import os
import re
import threading
import time
import uuid
import warnings
from urllib.parse import urljoin
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import requests
from urllib3.exceptions import InsecureRequestWarning

from app.core.config import settings
from app.core import outbound
from app.core.update_keys import RELEASE_PAGE, RELEASE_REPOSITORY, RELEASE_SERVER
from app.modules.software_update import package as P

logger = logging.getLogger(__name__)

UPDATES_DIR = Path(os.getenv("NGCORION_UPDATES_DIR") or "/var/lib/ngcorion/updates")
SECTION = "software_update"
AGENT_ALIVE_SECONDS = 120
DOWNLOAD_STALE_SECONDS = 90
CHECK_EVERY = 23 * 3600
MAX_UPLOAD = 8 * 1024 ** 3
_NAME = re.compile(r"^ngcorion-\d{1,4}\.\d{1,4}\.\d{1,4}\.ngcupd$")
_HOST = re.compile(r"^https://git\.ngcorion\.com/")
# Gitea writes download links from its own configured address (ROOT_URL), which is http here while
# the site itself answers on https; the same path over https is what is fetched.
_PLAIN_ASSET = re.compile(r"^http://(git\.ngcorion\.com)(?::80)?(/.*)$", re.I)

# Only git.ngcorion.com is fetched without checking its certificate (_get); only its warnings are silenced.
warnings.filterwarnings("ignore", category=InsecureRequestWarning,
                        message=r"Unverified HTTPS request is being made to host 'git\.ngcorion\.com'")


class UpdateError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _read(path: Path, default=None):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def _write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1))
    os.replace(tmp, path)


def packages_dir() -> Path:
    d = UPDATES_DIR / "packages"
    d.mkdir(parents=True, exist_ok=True)
    return d


# ── settings ─────────────────────────────────────────────────────────────

def get_settings(db) -> Dict:
    from app.models.system_config import SystemConfigSetting
    row = db.query(SystemConfigSetting).filter(SystemConfigSetting.section == SECTION).first()
    data = dict(row.config_json or {}) if row else {}
    return {"auto_check": bool(data.get("auto_check", True))}


def put_settings(db, values: Dict, user_id: Optional[int]) -> Dict:
    from app.models.system_config import SystemConfigSetting
    row = db.query(SystemConfigSetting).filter(SystemConfigSetting.section == SECTION).first()
    if row is None:
        row = SystemConfigSetting(section=SECTION, config_json={})
        db.add(row)
    row.config_json = {**(row.config_json or {}), "auto_check": bool(values.get("auto_check", True))}
    row.updated_by = user_id
    db.commit()
    return get_settings(db)


# ── what the installer says ──────────────────────────────────────────────

def is_appliance() -> bool:
    return os.getenv("NGCORION_APPLIANCE") == "1"


def installer() -> Dict:
    """The installer's status, and whether it runs (it beats every few seconds)."""
    status = _read(UPDATES_DIR / "status.json", {}) or {}
    beat = status.get("beat")
    alive = False
    if beat:
        try:
            alive = (datetime.now(timezone.utc) - datetime.fromisoformat(beat)).total_seconds() < AGENT_ALIVE_SECONDS
        except ValueError:
            alive = False
    return {**status, "alive": alive}


def pending() -> Optional[Dict]:
    """A request the installer has not picked up yet (it looks every few seconds)."""
    req = _read(UPDATES_DIR / "request.json")
    return {k: req.get(k) for k in ("action", "version", "at", "requested", "by")} if isinstance(req, dict) else None


def history() -> List[Dict]:
    return _read(UPDATES_DIR / "history.json", []) or []


# ── packages on this server ──────────────────────────────────────────────

def package_info(name: str) -> Optional[Dict]:
    path = packages_dir() / name
    if not _NAME.match(name) or not path.is_file():
        return None
    info = _read(path.with_name(name + ".json"), {}) or {}
    return {"name": name, "size": path.stat().st_size, **info}


def list_packages() -> List[Dict]:
    out = []
    for path in sorted(packages_dir().glob("ngcorion-*.ngcupd")):
        info = package_info(path.name)
        if info:
            out.append(info)
    return sorted(out, key=lambda i: P.version_tuple(i["version"]) if i.get("version") else (0, 0, 0), reverse=True)


def delete_package(name: str) -> None:
    if not _NAME.match(name):
        raise UpdateError("Unknown package", 404)
    if installer().get("state") in ("running", "scheduled") and installer().get("package") == name:
        raise UpdateError("The package is about to be installed; cancel the schedule first.", 409)
    path = packages_dir() / name
    path.unlink(missing_ok=True)
    path.with_name(name + ".json").unlink(missing_ok=True)


def _verify_into_sidecar(path: Path) -> Dict:
    sidecar = path.with_name(path.name + ".json")
    _write(sidecar, {"state": "verifying", "progress": 0})

    def progress(done, total):
        if total and done % (64 * 1024 * 1024) < 1024 * 1024:
            _write(sidecar, {"state": "verifying", "progress": int(done * 100 / total)})
    try:
        manifest = P.verify_package(path, progress=progress)
    except P.PackageError as exc:
        info = {"state": "invalid", "error": str(exc), "verified_at": _now()}
        _write(sidecar, info)
        return info
    info = {"state": "verified", "verified_at": _now(), "version": manifest["version"],
            "min_from": manifest["min_from"], "released": manifest.get("released"),
            "notes": manifest.get("notes") or "", "images": [i.get("ref") for i in manifest.get("images") or []]}
    _write(sidecar, info)
    return info


def verify_in_background(path: Path) -> None:
    threading.Thread(target=_verify_into_sidecar, args=(path,), name="update-verify", daemon=True).start()


def receive_upload(tmp: Path) -> Dict:
    """An uploaded file: read and verify its manifest at once (a wrong file is refused right
    away), name it by its version, and verify the whole package in the background."""
    try:
        data, sig = P.read_manifest(tmp)
        manifest = P.verify_manifest(data, sig)
    except P.PackageError as exc:
        tmp.unlink(missing_ok=True)
        raise UpdateError(str(exc))
    name = f"ngcorion-{manifest['version']}{P.EXTENSION}"
    target = packages_dir() / name
    os.replace(tmp, target)
    target.with_name(name + ".json").unlink(missing_ok=True)
    verify_in_background(target)
    return {"name": name, "version": manifest["version"]}


# ── the release server (online appliances) ───────────────────────────────

def _https(url: str) -> str:
    """The same release file over https, when the server named it with http."""
    m = _PLAIN_ASSET.match(url or "")
    return f"https://{m.group(1)}{m.group(2)}" if m else url


def _get(url: str, **kw) -> requests.Response:
    url = _https(url)
    if not _HOST.match(url):
        raise UpdateError("Releases come only from git.ngcorion.com.")
    timeout = kw.pop("timeout", 30)
    # Redirects are followed by hand, and only within git.ngcorion.com: the server's certificate is
    # not checked, so an answer must not be able to send this server to another (internal) address.
    for _ in range(5):
        r = _http_get(url, timeout=timeout, verify=False, allow_redirects=False, **kw)
        location = getattr(r, "headers", {}).get("Location") if getattr(r, "is_redirect", False) else None
        if not location:
            return r
        r.close()
        url = _https(urljoin(url, location))
        if not _HOST.match(url):
            raise UpdateError("Releases come only from git.ngcorion.com.")
    raise UpdateError("The release server redirected too many times.")


def _http_get(url: str, **kw) -> requests.Response:
    """GET through the outbound proxy, when one is set for software updates."""
    return outbound.session(outbound.UPDATES).get(url, **kw)


def _server_error(exc: Exception) -> str:
    """What the page says when the release server did not answer usefully (details go to the log)."""
    if isinstance(exc, (requests.exceptions.ProxyError, requests.exceptions.SSLError)):
        return outbound.describe(exc, bool(outbound.proxies_for(outbound.UPDATES)))
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        return f"The release server answered with an error (HTTP {exc.response.status_code})."
    if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
        return ("The release server git.ngcorion.com could not be reached; "
                "check this server's access to the internet (DNS, proxy, firewall).")
    if isinstance(exc, ValueError):
        return "The release server's answer could not be read."
    return str(exc)


def check_online(db, current: Optional[str] = None) -> Dict:
    """Ask the release repository which versions exist; keep those newer than this one whose
    signed manifests verify. The result is cached in available.json."""
    current = current or settings.VERSION
    result = {"checked_at": _now(), "error": None, "versions": [], "release_page": RELEASE_PAGE}
    try:
        r = _get(f"{RELEASE_SERVER}/api/v1/repos/{RELEASE_REPOSITORY}/releases?limit=20")
        r.raise_for_status()
        releases = r.json()
    except (requests.RequestException, ValueError, UpdateError) as exc:
        logger.warning("Checking for new versions failed: %s", exc)
        result["error"] = _server_error(exc)
        _write(UPDATES_DIR / "available.json", result)
        return result
    for rel in releases if isinstance(releases, list) else []:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        assets = {a.get("name"): _https(a.get("browser_download_url")) for a in rel.get("assets") or []}
        pkg = next((n for n in assets if n and _NAME.match(n)), None)
        if not pkg:
            continue
        stem = pkg[:-len(P.EXTENSION)]
        try:
            data = _get(assets[f"{stem}.manifest.json"]).content
            sig = _get(assets[f"{stem}.manifest.sig"]).content
            manifest = P.verify_manifest(data, sig)
        except (KeyError, requests.RequestException, P.PackageError, UpdateError) as exc:
            logger.warning("Release %s skipped: %s", rel.get("tag_name"), exc)
            continue
        try:
            if P.version_tuple(manifest["version"]) <= P.version_tuple(current):
                continue
        except P.PackageError:
            continue
        size = next((a.get("size") for a in rel.get("assets") or [] if a.get("name") == pkg), None)
        result["versions"].append({
            "version": manifest["version"], "min_from": manifest["min_from"], "released": manifest.get("released"),
            "notes": manifest.get("notes") or "", "package": pkg, "url": assets[pkg], "size": size,
        })
    result["versions"].sort(key=lambda v: P.version_tuple(v["version"]), reverse=True)
    _write(UPDATES_DIR / "available.json", result)
    return result


def available() -> Dict:
    return _read(UPDATES_DIR / "available.json", {}) or {}


def maybe_check(db) -> Dict:
    """The daily automatic check (from the alert engine's update event), when it is on. Appliances
    only: an installation on Docker is updated from the code (admin guide, section 11)."""
    if not is_appliance() or not get_settings(db)["auto_check"]:
        return available()
    last = available().get("checked_at")
    try:
        due = not last or (datetime.now(timezone.utc) - datetime.fromisoformat(last)).total_seconds() > CHECK_EVERY
    except ValueError:
        due = True
    return check_online(db) if due else available()


def download_state() -> Dict:
    state = _read(UPDATES_DIR / "download.json", {}) or {}
    if state.get("state") == "running" and time.time() - float(state.get("beat") or 0) > DOWNLOAD_STALE_SECONDS:
        state["state"] = "interrupted"
    return state


def start_download(version: str) -> Dict:
    entry = next((v for v in available().get("versions") or [] if v["version"] == version), None)
    if entry is None:
        raise UpdateError("Check for new versions first; this version is not on the release server.", 404)
    if download_state().get("state") == "running":
        raise UpdateError("A download is already running.", 409)
    state = {"state": "running", "version": version, "package": entry["package"], "done": 0,
             "total": entry.get("size"), "beat": time.time(), "started": _now()}
    _write(UPDATES_DIR / "download.json", state)
    threading.Thread(target=_download, args=(entry,), name="update-download", daemon=True).start()
    return state


def _download(entry: Dict) -> None:
    target = packages_dir() / entry["package"]
    part = target.with_name(target.name + ".part")
    state = _read(UPDATES_DIR / "download.json", {}) or {}
    try:
        have = part.stat().st_size if part.exists() else 0
        headers = {"Range": f"bytes={have}-"} if have else {}
        with _get(entry["url"], stream=True, headers=headers, timeout=(30, 120)) as r:
            if r.status_code == 200:
                have = 0                                   # the server ignored the range: start again
            elif r.status_code != 206:
                r.raise_for_status()
            total = have + int(r.headers.get("Content-Length") or 0) or entry.get("size")
            last = 0.0
            with open(part, "ab" if have else "wb") as out:
                done = have
                for chunk in r.iter_content(1024 * 1024):
                    out.write(chunk)
                    done += len(chunk)
                    if time.time() - last > 2:
                        last = time.time()
                        _write(UPDATES_DIR / "download.json", {**state, "done": done, "total": total, "beat": last})
        os.replace(part, target)
        _write(UPDATES_DIR / "download.json", {**state, "state": "verifying", "done": done, "total": total,
                                               "beat": time.time()})
        info = _verify_into_sidecar(target)
        _write(UPDATES_DIR / "download.json", {**state, "state": "done" if info["state"] == "verified" else "failed",
                                               "error": info.get("error"), "done": done, "total": total,
                                               "beat": time.time(), "finished": _now()})
    except (requests.RequestException, OSError, UpdateError) as exc:
        logger.warning("Downloading %s failed: %s", entry.get("package"), exc)
        error = _server_error(exc) if isinstance(exc, requests.RequestException) else str(exc)
        _write(UPDATES_DIR / "download.json", {**state, "state": "failed", "error": error, "beat": time.time(),
                                               "done": part.stat().st_size if part.exists() else 0})


# ── asking the installer ─────────────────────────────────────────────────

def _request(action: str, user, **fields) -> Dict:
    if not is_appliance():
        raise UpdateError("Updates are installed by the appliance's installer; this installation runs on "
                          "Docker - update it with docker compose (admin guide, section 11).", 409)
    if not installer()["alive"]:
        raise UpdateError("The appliance's installer is not running (ngcorion-updater.service). "
                          "Restart the appliance from its console and try again.", 503)
    if (UPDATES_DIR / "request.json").exists():
        raise UpdateError("A request is already waiting for the installer.", 409)
    req = {"id": uuid.uuid4().hex, "action": action, "by": user.username, "requested": _now(), **fields}
    _write(UPDATES_DIR / "request.json", req)
    return req


def request_install(name: str, at: Optional[datetime], user, license_valid: bool) -> Dict:
    info = package_info(name)
    if info is None:
        raise UpdateError("Unknown package", 404)
    if info.get("state") != "verified":
        raise UpdateError("The package has not been verified (or did not verify); verify it first.")
    blocking = [c for c in P.applicable(info, settings.VERSION, license_valid) if c.status == "fail"]
    if blocking:
        raise UpdateError(" ".join(c.detail for c in blocking))
    state = installer().get("state")
    if state in ("running", "scheduled"):
        raise UpdateError("An update is already running or scheduled.", 409)
    when = None
    if at is not None:
        if at.tzinfo is None:
            at = at.replace(tzinfo=timezone.utc)
        if at <= datetime.now(timezone.utc):
            raise UpdateError("Choose a time in the future.")
        when = at.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    return _request("install", user, package=name, version=info["version"], at=when)


def request_cancel(user) -> Dict:
    if installer().get("state") != "scheduled":
        raise UpdateError("No update is scheduled.", 409)
    return _request("cancel", user)


def request_rollback(user) -> Dict:
    status = installer()
    if not status.get("rollback_to"):
        raise UpdateError("There is no earlier version to go back to.", 409)
    if status.get("state") in ("running", "scheduled"):
        raise UpdateError("An update is running or scheduled.", 409)
    return _request("rollback", user, version=status["rollback_to"])
