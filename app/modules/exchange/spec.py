"""The Microsoft Exchange Server module's declaration for the benchmark engine."""

from app.models.audit import DeviceType
from app.modules.benchmark.spec import ModuleSpec
from app.modules.software.hooks import collect_windows, save_windows
from app.modules.windows.audit.winrm_client import redact_sensitive_windows_data

from . import collect as C
from . import rules as R
from .hardening import TEMPLATES


def _backup(conn) -> str:
    """The connector, virtual directory and audit settings a hardening run would
    change, as they are now."""
    parts = ["#### Exchange Server configuration snapshot ####"]
    for name, script in C.COMMANDS.items():
        if name in ("EX_VERSION", "EX_REGISTRY", "EX_SMB"):
            continue
        parts.append(f"##### {name} #####\n" + conn.run(script))
    return "\n".join(parts) + "\n"


SPEC = ModuleSpec(
    key="exchange",
    label="Microsoft Exchange Server",
    device_type=DeviceType.EXCHANGE,
    log_module="exchange_cis",
    connector="winrm",
    benchmark=R.BENCHMARK,
    collect=C.collect,
    rules_for=R.rules_for,
    all_rules=R.all_rules,
    templates=TEMPLATES,
    benchmark_for=R.benchmark_for,
    json_sections=R.JSON_SECTIONS,
    redact=redact_sensitive_windows_data,
    describe=R.describe,
    collect_software=collect_windows,
    save_software=save_windows,
    backup=_backup,
    backup_device_type="windows",
    tags_audit=["Audit - Microsoft Exchange Server"],
    tags_hardening=["Hardening - Microsoft Exchange Server"],
)
