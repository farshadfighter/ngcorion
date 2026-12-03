"""The Palo Alto PAN-OS module's declaration for the benchmark engine."""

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
    conn.run("set cli config-output-format set")
    parts = ["##### Configuration before hardening #####"]
    for name, command in C.COMMANDS.items():
        if name in ("PANOS_VERSION",):
            continue
        parts.append(f"# {command}\n" + C.redact(conn.run(command)))
    return "\n".join(parts) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.COMMANDS["PANOS_VERSION"])
    m = re.search(r"sw-version:\s*(\S+)", raw)
    if not m:
        return None
    return {"name": "Palo Alto PAN-OS", "version": m.group(1), "arch": None, "source": "service",
            "origin": None, "publisher": "Palo Alto Networks", "kind": "network_os",
            "source_package": None, "vkind": "os"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "panos", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="panos",
    label="Palo Alto PAN-OS",
    device_type=DeviceType.PANOS,
    log_module="panos_cis",
    connector="ssh_panos",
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
    backup_device_type="panos",
    tags_audit=["Audit - Palo Alto PAN-OS"],
    tags_hardening=["Hardening - Palo Alto PAN-OS"],
)
