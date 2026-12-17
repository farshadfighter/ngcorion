"""The Juniper Junos module's declaration for the benchmark engine."""

from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import FIXES, TEMPLATES


def _backup(conn) -> str:
    """The configuration slices a hardening run would change, as they are now."""
    config = C.read_config(conn)
    paths = {command.split(" ", 1)[1] for command in FIXES.values()}
    paths.remove("system time-zone UTC")
    paths.add("system time-zone")
    # Record only setting names/presence here, not free-form values or unrelated configuration.
    lines = [path for path in sorted(paths) if any(
        line == f"set {path}" or line.startswith(f"set {path} ") for line in config.splitlines())]
    return "##### Active setting inventory before hardening (not restorable) #####\n" + "\n".join(lines) + "\n"


def collect_software(conn) -> Optional[dict]:
    raw = conn.run("show version")
    version = C.release(raw or "")
    if not version or C.rejected(raw):
        return None
    return {"name": "Juniper Junos", "version": version, "arch": None, "source": "service",
            "origin": None, "publisher": "Juniper Networks", "kind": "network_os",
            "source_package": None, "vkind": "os"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "junos", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="junos",
    label="Juniper Junos",
    device_type=DeviceType.JUNOS,
    log_module="junos_cis",
    connector="ssh_junos",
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
    backup_device_type="junos",
    tags_audit=["Audit - Juniper Junos"],
    tags_hardening=["Hardening - Juniper Junos"],
)
