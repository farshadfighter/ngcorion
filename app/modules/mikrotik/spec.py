"""The MikroTik RouterOS module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The menus a hardening run would change, as they are now."""
    parts = ["##### Configuration before hardening #####"]
    for name, command in C.COMMANDS.items():
        if name in ("MIKROTIK_VERSION", "MIKROTIK_IFACES"):
            continue
        parts.append(f"# {command}\n" + conn.run(command))
    return "\n".join(parts) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.COMMANDS["MIKROTIK_VERSION"])
    m = re.search(r"version:\s*(\S+)", raw)
    if not m:
        return None
    return {"name": "MikroTik RouterOS", "version": m.group(1), "arch": None, "source": "service",
            "origin": None, "publisher": "MikroTik", "kind": "network_os",
            "source_package": None, "vkind": "os"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "mikrotik", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="mikrotik",
    label="MikroTik RouterOS",
    device_type=DeviceType.MIKROTIK,
    log_module="mikrotik_cis",
    connector="ssh_mikrotik",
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
    backup_device_type="mikrotik",
    tags_audit=["Audit - MikroTik RouterOS"],
    tags_hardening=["Hardening - MikroTik RouterOS"],
)
