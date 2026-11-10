"""
NGCorion software update packages (.ngcupd).

A package is an uncompressed tar archive whose members are, in this order:

  manifest.json    what the package is (version, the versions it installs over, release notes,
                   the container images it carries) and the SHA-256 and size of every other member
  manifest.sig     Ed25519 signature (64 raw bytes) of manifest.json by a key in
                   app/core/update_keys.py
  images.tar.gz    the container images that changed (`docker save | gzip`)
  bundle.tar.gz    the files of /opt/ngcorion that changed (compose files, the appliance console
                   and installer, ...), relative to /opt/ngcorion

Nothing in a package is trusted before its signature checks out: the manifest is read only as
bytes to verify, and every member is hashed against it. The appliance's installer (appliance/
ngcorion_appliance/update.py) does the same checks again, with its own copy of the keys, before
it installs anything: a package the web application accepted is not trusted by that alone.

The manifest and its signature are also published next to the package (<name>.manifest.json,
<name>.manifest.sig), so an online appliance learns what a release is, verified, before it
downloads it.
"""
import base64
import hashlib
import io
import json
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.core.update_keys import TRUSTED_UPDATE_KEYS

FORMAT = 1
PRODUCT = "ngcorion"
EXTENSION = ".ngcupd"
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
PAYLOAD = ("images.tar.gz", "bundle.tar.gz")
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_MEMBER_BYTES = 8 * 1024 ** 3
_VERSION = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
_IMAGE_REF = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}:[A-Za-z0-9._-]{1,128}$")
_CHUNK = 1024 * 1024


class PackageError(ValueError):
    """Not a usable update package: not one, damaged, not signed by a trusted key, or not for this
    installation. The message is meant for the administrator."""


@dataclass
class Check:
    name: str
    status: str          # ok | warn | fail
    detail: str


@dataclass
class Verified:
    manifest: Dict
    checks: List[Check] = field(default_factory=list)

    @property
    def installable(self) -> bool:
        return all(c.status != "fail" for c in self.checks)


def version_tuple(value: str) -> Tuple[int, int, int]:
    if not isinstance(value, str) or not _VERSION.match(value):
        raise PackageError(f"'{value}' is not a version number (e.g. 2.4.1)")
    a, b, c = value.split(".")
    return int(a), int(b), int(c)


def key_id(raw_public: bytes) -> str:
    return hashlib.sha256(raw_public).hexdigest()[:16]


def _public(kid: str, keys: Dict[str, str]) -> Ed25519PublicKey:
    b64 = keys.get(kid)
    if not b64:
        raise PackageError("The package is signed with a key NGCorion does not trust; it was not made by NGCorion.")
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(b64))


# ── the manifest ──────────────────────────────────────────────────────────

def verify_manifest(data: bytes, signature: bytes, keys: Optional[Dict[str, str]] = None) -> Dict:
    """The manifest, once its signature and contents check out; PackageError otherwise."""
    keys = TRUSTED_UPDATE_KEYS if keys is None else keys
    if len(data) > MAX_MANIFEST_BYTES:
        raise PackageError("The package's manifest is too large.")
    try:
        manifest = json.loads(data)
    except ValueError:
        raise PackageError("The package's manifest is damaged.")
    if not isinstance(manifest, dict) or manifest.get("product") != PRODUCT:
        raise PackageError("This is not an NGCorion update package.")
    if manifest.get("format") != FORMAT:
        raise PackageError("The package has a format this version cannot read; install the versions in between.")
    try:
        _public(str(manifest.get("key_id") or ""), keys).verify(signature, data)
    except InvalidSignature:
        raise PackageError("The package's signature is not valid: it was changed after it was made, "
                           "or it was not made by NGCorion.")
    version_tuple(manifest.get("version"))
    version_tuple(manifest.get("min_from"))
    members = manifest.get("members")
    if not isinstance(members, dict) or not members or any(m not in PAYLOAD for m in members):
        raise PackageError("The package's manifest lists members an update cannot have.")
    for name, meta in members.items():
        if (not isinstance(meta, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(meta.get("sha256")))
                or not isinstance(meta.get("size"), int) or not 0 < meta["size"] <= MAX_MEMBER_BYTES):
            raise PackageError(f"The package's manifest describes {name} wrongly.")
    images = manifest.get("images") or []
    if not isinstance(images, list) or any(not isinstance(i, dict) or not _IMAGE_REF.match(str(i.get("ref")))
                                           for i in images):
        raise PackageError("The package's manifest lists container images wrongly.")
    if images and "images.tar.gz" not in members:
        raise PackageError("The package lists container images but does not carry them.")
    return manifest


def read_manifest(path: Path) -> Tuple[bytes, bytes]:
    """The manifest and signature bytes at the start of a package (not yet verified)."""
    try:
        with tarfile.open(path, mode="r:") as tar:
            first, second = tar.next(), tar.next()
            if first is None or second is None or (first.name, second.name) != (MANIFEST, SIGNATURE):
                raise PackageError("This is not an NGCorion update package (.ngcupd).")
            if not first.isfile() or not second.isfile() or first.size > MAX_MANIFEST_BYTES or second.size != 64:
                raise PackageError("The package's manifest or signature is damaged.")
            return tar.extractfile(first).read(), tar.extractfile(second).read()
    except tarfile.TarError:
        raise PackageError("This is not an NGCorion update package (.ngcupd), or it is incomplete.")


def applicable(manifest: Dict, current: str, license_valid: bool) -> List[Check]:
    """Whether this installation may install the package: a newer version, over a version it
    supports, with a valid license (updates are part of a valid license)."""
    checks = []
    try:
        cur = version_tuple(current)
    except PackageError:
        return [Check("version", "fail", f"The installed version ({current}) is not known.")]
    new, low = version_tuple(manifest["version"]), version_tuple(manifest["min_from"])
    if new <= cur:
        checks.append(Check("version", "fail", f"Version {manifest['version']} is not newer than the installed {current}."))
    elif cur < low:
        checks.append(Check("version", "fail", f"Version {manifest['version']} installs over {manifest['min_from']} "
                                               f"or later; install that version first (this is {current})."))
    else:
        checks.append(Check("version", "ok", f"{current} → {manifest['version']}"))
    checks.append(Check("license", "ok", "The license is valid.") if license_valid else
                  Check("license", "fail", "Updates need a valid license. Renew or activate the license first."))
    return checks


# ── the whole package ────────────────────────────────────────────────────

def verify_package(path: Path, keys: Optional[Dict[str, str]] = None,
                   progress: Optional[Callable[[int, int], None]] = None) -> Dict:
    """Verify a package file completely: signature, then every member against the manifest (no
    member missing, none extra). Returns the manifest; PackageError otherwise."""
    data, sig = read_manifest(path)
    manifest = verify_manifest(data, sig, keys)
    expected = manifest["members"]
    total = sum(m["size"] for m in expected.values())
    done, seen = 0, []
    try:
        with tarfile.open(path, mode="r:") as tar:
            tar.next(), tar.next()                      # the manifest and its signature
            while True:
                member = tar.next()
                if member is None:
                    break
                if member.name not in expected or member.name in seen or not member.isfile():
                    raise PackageError(f"The package holds something its manifest does not list ({member.name}).")
                seen.append(member.name)
                if member.size != expected[member.name]["size"]:
                    raise PackageError(f"{member.name} in the package has the wrong size; the file is damaged.")
                digest = hashlib.sha256()
                stream = tar.extractfile(member)
                while True:
                    chunk = stream.read(_CHUNK)
                    if not chunk:
                        break
                    digest.update(chunk)
                    done += len(chunk)
                    if progress:
                        progress(done, total)
                if digest.hexdigest() != expected[member.name]["sha256"]:
                    raise PackageError(f"{member.name} in the package does not match its signed checksum; "
                                       "the file is damaged or was changed.")
    except tarfile.TarError:
        raise PackageError("The package is incomplete or damaged.")
    missing = [m for m in expected if m not in seen]
    if missing:
        raise PackageError("The package is incomplete: " + ", ".join(missing) + " missing.")
    return manifest


# ── making a package (CI) ─────────────────────────────────────────────────

def _sha_size(path: Path) -> Tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def build(out: Path, *, version: str, min_from: str, released: str, notes: str, images: List[Dict],
          members: Dict[str, Path], private_key: Ed25519PrivateKey) -> Dict:
    """Write a signed package to `out` and return its manifest. `members` maps payload names
    (PAYLOAD) to files; `images` lists {"ref", "id"} of the images in images.tar.gz."""
    from cryptography.hazmat.primitives import serialization
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    manifest = {
        "format": FORMAT, "product": PRODUCT, "version": version, "min_from": min_from,
        "released": released, "notes": notes, "images": images, "key_id": key_id(raw),
        "members": {},
    }
    for name, path in members.items():
        if name not in PAYLOAD:
            raise PackageError(f"{name} cannot be part of an update package")
        sha, size = _sha_size(path)
        manifest["members"][name] = {"sha256": sha, "size": size}
    data = json.dumps(manifest, ensure_ascii=False, indent=1, sort_keys=True).encode()
    sig = private_key.sign(data)
    with tarfile.open(out, mode="w:", format=tarfile.PAX_FORMAT) as tar:
        for name, blob in ((MANIFEST, data), (SIGNATURE, sig)):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(blob), 0o644, 0
            tar.addfile(info, io.BytesIO(blob))
        for name, path in members.items():
            info = tar.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mode = 0o644
            with open(path, "rb") as f:
                tar.addfile(info, f)
    return manifest


def manifest_files(package: Path, out_dir: Path) -> Tuple[Path, Path]:
    """Write <name>.manifest.json and <name>.manifest.sig next to a package, for the release page:
    an online appliance reads these before it downloads the package."""
    data, sig = read_manifest(package)
    stem = package.name[:-len(EXTENSION)] if package.name.endswith(EXTENSION) else package.name
    m, s = out_dir / f"{stem}.manifest.json", out_dir / f"{stem}.manifest.sig"
    m.write_bytes(data)
    s.write_bytes(sig)
    return m, s
