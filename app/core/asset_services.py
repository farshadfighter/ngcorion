"""
The services an asset provides.

An asset is a machine; what it *does* is the set of services running on it -
IIS, DNS, Active Directory, SQL Server, a container platform. The operator
records those on the asset (`Asset.provided_services`), and the audit and
hardening pickers list the asset under each recorded service instead of
guessing it from the free-text name, model and OS
(app/utils/device_classification.py).

The list is not a second hand-kept list: it is the server-side targets of
app/core/target_catalog.py that run *on* a machine. A firewall or a switch is
the asset itself, not a service of it, so those targets are not offered here.

Stored values are the target ids, which are also the device families the
audit/hardening engine works with, so a recorded service needs no translation
anywhere downstream.
"""
from typing import Any, Dict, List, Optional, Tuple

from app.core.target_catalog import TARGETS, Target

# The server-side targets, in catalog order. A target's id is also its device
# family (iis -> "iis", dns_server -> "dns_server", ...).
SERVICE_TARGET_IDS: Tuple[str, ...] = (
    "iis",
    "active_directory",
    "dns_server",
    "dhcp_server",
    "exchange",
    "sharepoint",
    "mssql",
    "mysql",
    "mariadb",
    "oracle",
    "postgresql",
    "mongodb",
    "redis",
    "apache",
    "nginx",
    "tomcat",
    "docker",
    "kubernetes",
)

# What the picker groups them under (presentation only; the server sends it).
SERVICE_GROUPS: Tuple[Tuple[str, str], ...] = (
    ("windows_roles", "Windows Server roles"),
    ("databases", "Databases"),
    ("web", "Web & application servers"),
    ("platforms", "Containers & virtualisation"),
)

_GROUP_OF = {
    "iis": "web",
    "active_directory": "windows_roles",
    "dns_server": "windows_roles",
    "dhcp_server": "windows_roles",
    "exchange": "windows_roles",
    "sharepoint": "windows_roles",
    "mssql": "databases",
    "mysql": "databases",
    "mariadb": "databases",
    "oracle": "databases",
    "postgresql": "databases",
    "mongodb": "databases",
    "redis": "databases",
    "apache": "web",
    "nginx": "web",
    "tomcat": "web",
    "docker": "platforms",
    "kubernetes": "platforms",
}

SERVICE_IDS = frozenset(SERVICE_TARGET_IDS)


def service_target(target_id: str) -> Optional[Target]:
    """The catalog entry of one service, or None if it is not a service.

    Looked up by target id rather than by device type: a target with versions
    (SQL Server, MySQL) has no single device type, and its id is the family.
    """
    if target_id not in SERVICE_IDS:
        return None
    for target in TARGETS:
        if target.id == target_id:
            return target
    return None


def service_choices() -> List[Dict[str, Any]]:
    """Every service an asset can provide, with the text the picker shows."""
    choices = []
    for target_id in SERVICE_TARGET_IDS:
        target = service_target(target_id)
        if target is None:  # a service removed from the catalog is simply not offered
            continue
        choices.append({
            "id": target.id,
            "label": target.label,
            "description": target.description,
            "group": _GROUP_OF.get(target.id, "services"),
            "icon": target.icon,
            "monogram": target.monogram,
        })
    return choices


def service_groups() -> List[Dict[str, str]]:
    """The picker's groups, in display order."""
    return [{"id": group_id, "label": label} for group_id, label in SERVICE_GROUPS]


def normalize_services(values, strict: bool = True) -> List[str]:
    """Validate and clean a list of service ids.

    Strict (what a write does) raises ValueError for anything that is not a
    service the audit/hardening engine can run against, so a typo is refused at
    the door instead of silently producing an asset nothing can ever be audited
    on. Order is kept, duplicates dropped, blanks ignored.

    Not strict (what reading a stored row does) drops the unknown id instead:
    a service removed from the catalog in a later release must not make an
    asset unreadable.
    """
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple, set)):
        if strict:
            raise ValueError("Provided services must be a list of service ids")
        return []

    cleaned: List[str] = []
    for raw in values:
        if raw is None:
            continue
        service = str(raw).strip().lower()
        if not service:
            continue
        if service not in SERVICE_IDS:
            if strict:
                raise ValueError(f"'{service}' is not a service this platform can audit or harden")
            continue
        if service not in cleaned:
            cleaned.append(service)
    return cleaned


def families_of(services) -> set:
    """The device families the recorded services stand for.

    A service id is its family, so this is only the cleaning plus the set.
    """
    return set(normalize_services(services, strict=False))
