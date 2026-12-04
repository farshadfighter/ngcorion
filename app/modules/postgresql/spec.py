"""The PostgreSQL module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The settings ALTER SYSTEM can change, the file modes a fix can change, and
    pg_hba.conf - what a hardening run is allowed to touch."""
    settings = conn.run("SQL:SELECT name || ' = ' || setting FROM pg_settings "
                        "WHERE source = 'configuration file' OR source = 'default' ORDER BY name")
    files = conn.run(C.COLLECT_COMMANDS["PG_FILES"])
    hba = conn.run(C.COLLECT_COMMANDS["PG_HBA"])
    return ("##### Settings before hardening #####\n" + settings + "\n"
            "##### Ownership and modes before hardening #####\n" + files + "\n"
            "##### pg_hba.conf before hardening #####\n" + hba + "\n")


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.SQL_COMMANDS["PG_VERSION"]).strip()
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", raw)
    if not m:
        return None
    return {"name": "PostgreSQL", "version": m.group(1), "arch": None, "source": "service", "origin": None,
            "publisher": "PostgreSQL Global Development Group", "kind": "service",
            "source_package": None, "vkind": "svc"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "postgresql", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="postgresql",
    label="PostgreSQL",
    device_type=DeviceType.POSTGRESQL,
    log_module="postgresql_cis",
    connector="ssh_postgres",
    benchmark=f"{R.BENCHMARK} (PostgreSQL 15 and newer)",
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
    backup_device_type="postgresql",
    tags_audit=["Audit - PostgreSQL"],
    tags_hardening=["Hardening - PostgreSQL"],
)
