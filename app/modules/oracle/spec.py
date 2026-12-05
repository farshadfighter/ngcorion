"""The Oracle Database module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The instance parameters, the profile limits and the file modes - what a
    hardening run is allowed to change."""
    params = conn.run("SQL:SELECT name || ' = ' || value FROM v$parameter ORDER BY name")
    profiles = conn.run("SQL:SELECT profile || '|' || resource_name || '|' || limit FROM dba_profiles")
    files = conn.run(C.SHELL_COMMANDS["ORA_FILES"])
    net = conn.run(C.SHELL_COMMANDS["ORA_NET"])
    return ("##### Instance parameters before hardening #####\n" + params + "\n"
            "##### Profile limits before hardening #####\n" + profiles + "\n"
            "##### Ownership and modes before hardening #####\n" + files + "\n"
            "##### Network configuration before hardening #####\n" + C.redact_option_files(net) + "\n")


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.SQL_COMMANDS["ORA_VERSION"]).strip()
    m = re.search(r"Release\s+(\d+\.\d+\.\d+\.\d+)", raw) or re.search(r"\b(\d{2}\.\d+)\b", raw)
    if not m:
        return None
    return {"name": "Oracle Database", "version": m.group(1), "arch": None, "source": "service",
            "origin": None, "publisher": "Oracle Corporation", "kind": "service",
            "source_package": None, "vkind": "svc"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "oracle", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="oracle",
    label="Oracle Database",
    device_type=DeviceType.ORACLE,
    log_module="oracle_cis",
    connector="ssh_oracle",
    benchmark=f"{R.BENCHMARK} (11g and newer)",
    benchmark_for=R.benchmark_for,
    editions=R.EDITIONS,
    release_of=R.release_of,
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
    backup_device_type="oracle",
    tags_audit=["Audit - Oracle Database"],
    tags_hardening=["Hardening - Oracle Database"],
)
