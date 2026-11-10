"""
Make the signed software update package of a release (CI: appliance/build.sh).

    UPDATE_SIGNING_KEY="$(cat key.pem)" \
    python scripts/make_update_package.py --version 2.4.1 --min-from 2.4.0 \
        --images images.tar.gz --image ngcorion/backend:2.4.1 \
        --bundle stage/bundle --rootfs appliance/rootfs --out appliance/output/2.4.1

Writes <out>/ngcorion-<version>.ngcupd and, for the release page, its manifest and signature
(ngcorion-<version>.manifest.json / .manifest.sig): an online appliance reads those first.

The package carries the files of /opt/ngcorion (the staged bundle and the appliance's compose
override) and the system files a package may change (appliance/ngcorion_appliance/update.py,
ROOTFS), and the container images given with --image (saved in --images).

The private key comes only from the environment (the GitHub Actions secret UPDATE_SIGNING_KEY);
it is never written to disk. The release notes are the version's section of CHANGELOG.md.
"""
import argparse
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from datetime import date
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "appliance"))

from cryptography.hazmat.primitives import serialization  # noqa: E402

from app.modules.software_update import package as P  # noqa: E402
from ngcorion_appliance.update import allowed  # noqa: E402


def release_notes(version: str) -> str:
    text = (REPO / "CHANGELOG.md").read_text()
    match = re.search(rf"^## {re.escape(version)}\b.*?$(.*?)(?=^## |\Z)", text, flags=re.M | re.S)
    return match.group(1).strip() if match else ""


def image_id(ref: str) -> str:
    return subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", ref], check=True,
                          capture_output=True, text=True).stdout.strip()


def bundle(staged: Path, rootfs: Path, out: Path) -> int:
    """bundle.tar.gz: /opt/ngcorion files + rootfs/<path> for the system files; every name is one
    the installer accepts (update.allowed), so a package never fails on its own content."""
    count = 0
    with tarfile.open(out, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        def add(path: Path, name: str):
            nonlocal count
            if allowed(name) is None:
                raise SystemExit(f"{name}: not something an update may change (see update.allowed)")
            info = tar.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = 0
            with open(path, "rb") as f:
                tar.addfile(info, f)
            count += 1
        for path in sorted(staged.rglob("*")):
            rel = str(path.relative_to(staged))
            if path.is_file() and "__pycache__" not in rel and allowed(rel) == "opt":
                add(path, rel)
        override = rootfs / "opt/ngcorion/docker-compose.appliance.yml"
        add(override, "docker-compose.appliance.yml")
        for path in sorted(rootfs.rglob("*")):
            rel = str(path.relative_to(rootfs))
            if path.is_file() and allowed(f"rootfs/{rel}") == "rootfs":
                add(path, f"rootfs/{rel}")
    return count


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", required=True)
    ap.add_argument("--min-from", required=True)
    ap.add_argument("--images", type=Path, required=True, help="docker save | gzip of the --image refs")
    ap.add_argument("--image", action="append", default=[], help="an image ref in --images (repeat)")
    ap.add_argument("--bundle", type=Path, required=True, help="the staged /opt/ngcorion")
    ap.add_argument("--rootfs", type=Path, default=REPO / "appliance/rootfs")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    pem = os.environ.get("UPDATE_SIGNING_KEY", "")
    if not pem.strip():
        raise SystemExit("UPDATE_SIGNING_KEY is not set")
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    P.version_tuple(args.version)
    P.version_tuple(args.min_from)

    args.out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        b = Path(tmp) / "bundle.tar.gz"
        files = bundle(args.bundle, args.rootfs, b)
        images = [{"ref": ref, "id": image_id(ref)} for ref in args.image]
        target = args.out / f"ngcorion-{args.version}{P.EXTENSION}"
        manifest = P.build(target, version=args.version, min_from=args.min_from,
                           released=date.today().isoformat(), notes=release_notes(args.version),
                           images=images, members={"images.tar.gz": args.images, "bundle.tar.gz": b},
                           private_key=key)
    P.verify_package(target)                 # with the keys built into NGCorion: the key in CI is the right one
    P.manifest_files(target, args.out)
    print(f"{target.name}: {target.stat().st_size // 1024 ** 2} MB, {files} files, "
          f"images {', '.join(args.image) or 'none'}, installs over {manifest['min_from']} or later")


if __name__ == "__main__":
    main()
