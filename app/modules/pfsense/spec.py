"""The pfSense module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The configuration a hardening run would change, as it is now."""
    return "##### Configuration before hardening #####\n" + C.redact(conn.run(f"cat {C.CONFIG_PATH}")) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.VERSION_COMMAND)
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", raw)
    if not m:
        return None
    return {"name": "pfSense", "version": m.group(1), "arch": None, "source": "firmware",
            "origin": None, "publisher": "Netgate", "kind": "firmware",
            "source_package": None, "vkind": "fw"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "pfsense", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="pfsense",
    label="pfSense",
    device_type=DeviceType.PFSENSE,
    log_module="pfsense_cis",
    connector="ssh_pfsense",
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
    backup_device_type="pfsense",
    tags_audit=["Audit - pfSense"],
    tags_hardening=["Hardening - pfSense"],
)
