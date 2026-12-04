"""The Redis module's declaration for the benchmark engine."""

import re
from typing import Optional

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import save_single

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The live settings, the configuration file and the file modes - what a
    hardening run is allowed to change."""
    settings = conn.run(C.REDIS_COMMANDS["REDIS_CONFIG"])
    conf = conn.run(C.SHELL_COMMANDS["REDIS_CONF"])
    files = conn.run(C.SHELL_COMMANDS["REDIS_FILES"])
    return ("##### Live configuration before hardening (CONFIG GET) #####\n" + settings + "\n"
            "##### Configuration file before hardening #####\n" + conf + "\n"
            "##### Ownership and modes before hardening #####\n" + files + "\n")


def collect_software(conn) -> Optional[dict]:
    raw = conn.run(C.REDIS_COMMANDS["REDIS_VERSION"])
    m = re.search(r"redis_version:(\d+\.\d+(?:\.\d+)?)", raw)
    if not m:
        return None
    return {"name": "Redis", "version": m.group(1), "arch": None, "source": "service", "origin": None,
            "publisher": "Redis Ltd.", "kind": "service", "source_package": None, "vkind": "svc"}


def save_software(db, asset_id, raw, *, audit_session_id=None, user_id=None):
    return save_single(db, asset_id, "redis", raw, audit_session_id=audit_session_id, user_id=user_id)


SPEC = ModuleSpec(
    key="redis",
    label="Redis",
    device_type=DeviceType.REDIS,
    log_module="redis_cis",
    connector="ssh_redis",
    benchmark=f"{R.BENCHMARK} (Redis 7 and newer)",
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
    backup_device_type="redis",
    tags_audit=["Audit - Redis"],
    tags_hardening=["Hardening - Redis"],
)
