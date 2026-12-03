"""The H3C Comware module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The configuration slices a hardening run would change, as they are now."""
    parts = ["##### Configuration before hardening #####"]
    for name, command in C.COMMANDS.items():
        if name in ("H3C_VERSION", "H3C_IFACES"):
            continue
        parts.append(f"# {command}\n" + C.redact(conn.run(command)))
    return "\n".join(parts) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.COMMANDS["H3C_VERSION"])
    m = re.search(r"Version\s+(\S+)", raw)
    if not m:
        return None
    return {"name": "H3C Comware", "version": m.group(1), "arch": None, "source": "service",
            "origin": None, "publisher": "H3C Technologies", "kind": "network_os",
            "source_package": None, "vkind": "os"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "h3c", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="h3c",
    label="H3C Comware",
    device_type=DeviceType.H3C,
    log_module="h3c_cis",
    connector="ssh_h3c",
    benchmark=R.BENCHMARK,
    collect=C.collect,
    rules_for=R.rules_for,
    all_rules=R.all_rules,
    templates=TEMPLATES,
    json_sections=R.JSON_SECTIONS,
    redact=C.redact,
    describe=R.describe,
    collect_software=collect_software,
    save_software=save_software,
    backup=_backup,
    backup_device_type="h3c",
    tags_audit=["Audit - H3C Comware"],
    tags_hardening=["Hardening - H3C Comware"],
)
