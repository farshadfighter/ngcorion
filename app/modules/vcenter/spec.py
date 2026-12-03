"""The VMware vCenter Server Appliance module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The configuration files a hardening run would change, as they are now."""
    parts = ["##### Appliance configuration before hardening #####"]
    for name in ("VC_SSHD", "VC_NTP", "VC_SYSLOG", "VC_VPXD", "VC_SSO"):
        parts.append(f"##### {name} #####\n" + conn.run(C.COMMANDS[name]))
    return "\n".join(parts) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.COMMANDS["VC_VERSION"])
    m = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?)", raw)
    if not m:
        return None
    return {"name": "VMware vCenter Server", "version": m.group(1), "arch": None, "source": "service",
            "origin": None, "publisher": "VMware", "kind": "service", "source_package": None,
            "vkind": "svc"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "vcenter", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="vcenter",
    label="VMware vCenter",
    device_type=DeviceType.VCENTER,
    log_module="vcenter_cis",
    connector="ssh",
    benchmark=f"{R.BENCHMARK} (appliance configuration)",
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
    backup_device_type="vcenter",
    tags_audit=["Audit - VMware vCenter"],
    tags_hardening=["Hardening - VMware vCenter"],
)
