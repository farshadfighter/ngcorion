"""
Classification for asset types that must record which server hosts them:
a type marked virtual (AssetType.is_virtual - a virtual server, VM or
appliance runs on a physical server), and, for types created before that
flag, VM, Application and Database - keyword-matched against the free-text asset
type name, the same convention already used elsewhere in this app for
asset-type classification (e.g. the icon rules of app/core/asset_icons.py)
since asset types have no fixed code enum, just an operator-managed name.
"""
import re

# Letter-adjacency lookaround instead of \b: \b treats underscores/digits as
# word characters, so "VM_01" or "database2" would fail to match with \b at
# the boundary. Only an adjacent *letter* (e.g. "VMware", "application" is
# fine since "app" would still match earlier in a different word, but
# "grappler" must not match "app") should block a match.
_HOSTED_TYPE_PATTERN = re.compile(
    r"(?<![A-Za-z])(vm|virtual\s*machine|application|app|database|db)(?![A-Za-z])",
    re.IGNORECASE,
)

# Only a machine: narrower than _HOSTED_TYPE_PATTERN, which also covers applications and databases.
_VM_TYPE_PATTERN = re.compile(
    r"(?<![A-Za-z])(vm|virtual\s*machine|virtual\s*server)(?![A-Za-z])",
    re.IGNORECASE,
)


def is_virtual_asset(asset) -> bool:
    """True when the asset is a virtual machine: its type is marked virtual, its type name reads as
    one, or it carries the BIOS uuid of a machine read from a hypervisor
    (Asset.vm_bios_uuid, written by the VMware sync). Used by the audit/hardening target picker to
    offer the virtual-machine targets only the machines.
    """
    if getattr(asset, "vm_bios_uuid", None):
        return True
    asset_type = getattr(asset, "asset_type", None)
    if asset_type is None:
        return False
    if getattr(asset_type, "is_virtual", False):
        return True
    return bool(_VM_TYPE_PATTERN.search(getattr(asset_type, "type_name", "") or ""))


def requires_hosting(asset_type_name: str, is_virtual: bool = False) -> bool:
    """True when assets of this type must name their host: the type is
    virtual, or its name looks like a VM/Application/Database - something
    that necessarily runs inside a physical or virtual server, rather than
    being network/compute hardware itself."""
    if is_virtual:
        return True
    if not asset_type_name:
        return False
    return bool(_HOSTED_TYPE_PATTERN.search(asset_type_name))
