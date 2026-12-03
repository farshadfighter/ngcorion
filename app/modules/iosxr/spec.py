"""The Cisco IOS XR module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The configuration blocks a hardening run would change, as they are now."""
    parts = ["##### Running configuration before hardening #####"]
    for name, command in C.COMMANDS.items():
        if name in ("IOSXR_VERSION", "IOSXR_SESSIONS", "IOSXR_INTERFACES"):
            continue
        parts.append(f"# {command}\n" + C.redact(conn.run(command)))
    return "\n".join(parts) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.COMMANDS["IOSXR_VERSION"])
    m = re.search(r"IOS XR Software,?\s+Version\s+(\S+)", raw)
    if not m:
        return None
    return {"name": "Cisco IOS XR", "version": m.group(1).rstrip(","), "arch": None, "source": "service",
            "origin": None, "publisher": "Cisco Systems", "kind": "network_os",
            "source_package": None, "vkind": "os"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "iosxr", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="iosxr",
    label="Cisco IOS XR",
    device_type=DeviceType.CISCO_IOSXR,
    log_module="iosxr_cis",
    connector="ssh_iosxr",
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
    backup_device_type="iosxr",
    tags_audit=["Audit - Cisco IOS XR"],
    tags_hardening=["Hardening - Cisco IOS XR"],
)
