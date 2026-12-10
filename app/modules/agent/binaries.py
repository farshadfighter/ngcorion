"""
Where the agent binaries live, and how the download endpoint finds them.

The agent is built by CI and copied into the image at ``agent-dist/`` beside the
application. Keeping the lookup here — and not in the route — means the tests
can point it at a temporary directory instead of the real image layout.
"""
import hashlib
import os
from pathlib import Path
from typing import Optional

# Platform name a client asks for -> the file the release and the image carry.
PLATFORMS = {
    "linux": "ngcorion-agent",
    "windows": "ngcorion-agent-setup.exe",
}

# The image puts them beside the application (Dockerfile.ngcorion). A source
# checkout has them in agent-dist/ at the repository root after a build.
_CANDIDATES = (
    Path("/app/agent-dist"),
    Path(__file__).resolve().parents[3] / "agent-dist",
)


def binary_dir() -> Optional[Path]:
    """The directory holding the built agents, or None when this deployment has none.

    A deployment without the binaries (a source checkout before a build) is a normal state, not an
    error: the page then says the agent can be built from source.
    """
    override = os.environ.get("NGCORION_AGENT_DIR")
    if override:
        path = Path(override)
        return path if path.is_dir() else None
    for candidate in _CANDIDATES:
        if candidate.is_dir():
            return candidate
    return None


def binary_path(platform: str) -> Optional[Path]:
    """The binary for one platform, if it was built into this deployment."""
    name = PLATFORMS.get(platform)
    if not name:
        return None
    folder = binary_dir()
    if folder is None:
        return None
    path = folder / name
    return path if path.is_file() else None


def available_platforms() -> list:
    """The platforms this deployment can serve, for the Agent page to show."""
    return [p for p in PLATFORMS if binary_path(p) is not None]


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
