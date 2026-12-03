"""The F5 BIG-IP module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The objects a hardening run would change, as they are now."""
    parts = ["##### Configuration before hardening #####"]
    for name, command in C.COMMANDS.items():
        if name in ("BIGIP_VERSION", "BIGIP_INTERFACES"):
            continue
        parts.append(f"# {command}\n" + C.redact(conn.run(command)))
    return "\n".join(parts) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.COMMANDS["BIGIP_VERSION"])
    m = re.search(r"Version\s+(\d+\.\d+\.\d+)", raw)
    if not m:
        return None
    return {"name": "F5 BIG-IP", "version": m.group(1), "arch": None, "source": "service",
            "origin": None, "publisher": "F5 Networks", "kind": "network_os",
            "source_package": None, "vkind": "os"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "bigip", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="bigip",
    label="F5 BIG-IP",
    device_type=DeviceType.BIGIP,
    log_module="bigip_cis",
    connector="ssh_bigip",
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
    backup_device_type="bigip",
    tags_audit=["Audit - F5 BIG-IP"],
    tags_hardening=["Hardening - F5 BIG-IP"],
)
