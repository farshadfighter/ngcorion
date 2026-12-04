"""The MariaDB module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.shared.hardening_backup import build_file_bundle_command, bundle_header
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES

MARIADB_OPTION_FILES = ["/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mariadb.cnf",
                        "/etc/mysql/conf.d/*.cnf", "/etc/mysql/mariadb.conf.d/*.cnf",
                        "/etc/my.cnf.d/*.cnf"]


def _backup(conn) -> str:
    """Option files (password values blanked), the settings a fix can change, and
    file ownership and modes - what a hardening run is allowed to touch."""
    files = C.redact_option_files(conn.run(build_file_bundle_command(MARIADB_OPTION_FILES)))
    variables = conn.run("SQL:SHOW GLOBAL VARIABLES")
    modes = conn.run(C.SHELL_COMMANDS["MDB_FILES"])
    return (bundle_header("mariadb", getattr(conn, "ip", None)) + files + "\n"
            "##### Global variables before hardening #####\n" + variables + "\n"
            "##### Ownership and modes before hardening #####\n" + modes + "\n")


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.SQL_COMMANDS["MDB_VERSION"]).strip()
    m = re.match(r"(\d+\.\d+\.\d+)", raw)
    if not m:
        return None
    return {"name": "MariaDB", "version": m.group(1), "arch": None, "source": "service", "origin": None,
            "publisher": "MariaDB Foundation", "kind": "service", "source_package": None, "vkind": "svc"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "mariadb", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="mariadb",
    label="MariaDB",
    device_type=DeviceType.MARIADB,
    log_module="mariadb_cis",
    connector="ssh_mariadb",
    benchmark=f"{R.BENCHMARK} (MariaDB 10.6 and newer)",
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
    backup_device_type="mariadb",
    tags_audit=["Audit - MariaDB"],
    tags_hardening=["Hardening - MariaDB"],
)
