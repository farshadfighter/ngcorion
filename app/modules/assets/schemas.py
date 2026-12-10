"""
Pydantic request/response models of the asset inventory API: assets, asset
types, owners, locations, network zones, OS and vendor catalogs, dependencies
and security status. Validation of user input (IP/MAC formats, lengths) lives here.
"""
from pydantic import BaseModel, Field, field_validator, model_validator, EmailStr, ConfigDict, computed_field
from typing import Optional, Generic, TypeVar, List
import re

from datetime import date, datetime
from app.models.enums import StatusEnum, ConfidentialityLevelEnum, RiskLevelEnum
from app.models.enums import RelationTypeEnum
from app.core.asset_icons import ICON_KEYS, suggest_icon

# Generic type for pagination
T = TypeVar('T')

class PaginatedResponse(BaseModel, Generic[T]):
    """Generic paginated response"""
    items: List[T]
    total: int
    page: int
    page_size: int
    total_pages: int

def _validate_icon(v):
    """'' / None = automatic; anything else must be a known icon key."""
    if v is None or (isinstance(v, str) and v.strip() == ''):
        return None
    if v not in ICON_KEYS:
        raise ValueError(f"Unknown icon '{v}'")
    return v


class AssetTypeBase(BaseModel):
    """Fields shared by asset-type requests and responses."""
    type_name: str
    category: str
    description: Optional[str] = None
    # None = suggested from the type name (see app/core/asset_icons.py).
    icon: Optional[str] = None
    # Virtual (virtual server, VM): its assets name the physical server they run on.
    is_virtual: bool = False

class AssetTypeCreate(AssetTypeBase):
    """Body of creating or editing an asset type; the icon must be one of the known icon keys."""
    @field_validator('type_name', 'category')
    @classmethod
    def validate_strings(cls, v):
        """Trim the name and category and require at least two characters."""
        v = v.strip()
        if len(v) < 2:
            raise ValueError('Field must be at least 2 characters')
        return v

    @field_validator('icon', mode='before')
    @classmethod
    def validate_icon(cls, v):
        return _validate_icon(v)

class AssetTypeResponse(AssetTypeBase):
    """An asset type with the icon actually used (its own or the one suggested by its name)."""
    id: int

    model_config = ConfigDict(from_attributes=True)

    @computed_field
    @property
    def effective_icon(self) -> str:
        """The chosen icon, or the one suggested from the name."""
        return self.icon or suggest_icon(self.type_name)


def _blank_to_none(data):
    """An empty form field means "not set": a date, a number or the (unique) serial number sent as ""
    was refused (422) or, for the serial, stored as "" so the next asset without one collided with it.
    The name keeps its own check."""
    if isinstance(data, dict):
        return {k: (None if isinstance(v, str) and not v.strip() and k != "asset_name" else v)
                for k, v in data.items()}
    return data


def _clean_services(v, strict=True):
    """Validate the services an asset provides against the audit/hardening catalog
    (app/core/asset_services.py). A write is strict: an unknown id is refused here rather
    than stored as something no target can ever run against. A read drops it instead, so
    a service removed from the catalog later cannot make an asset unreadable."""
    from app.core.asset_services import normalize_services
    return normalize_services(v, strict=strict)


# Asset Schemas
class AssetBase(BaseModel):
    """Fields shared by asset requests and responses."""
    asset_name: str
    hostname: Optional[str] = None
    asset_type_id: int
    asset_role: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    serial_number: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    port_count: Optional[int] = None
    location_id: Optional[int] = None
    owner_id: Optional[int] = None
    hosted_on_asset_id: Optional[int] = None
    hosted_vlan: Optional[str] = None
    # The services this asset provides, as audit/hardening target ids. The operator records
    # them; the audit and hardening pickers list the asset under each one.
    provided_services: List[str] = Field(default_factory=list)
    # Per-asset icon override; None = the asset type's icon.
    icon: Optional[str] = None
    status: StatusEnum = StatusEnum.ACTIVE
    confidentiality_level: Optional[ConfidentialityLevelEnum] = None
    risk_level: Optional[RiskLevelEnum] = None
    last_audit_date: Optional[date] = None
    last_patch_date: Optional[date] = None
    asset_value: Optional[float] = None
    description: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def _empty_is_unset(cls, data):
        return _blank_to_none(data)

class AssetCreate(AssetBase):
    """Body of creating an asset; IP and MAC are format-checked, an admin may set the owner."""
    user_id: Optional[int] = None  # Admin specifies which user owns this

    @field_validator('provided_services', mode='before')
    @classmethod
    def validate_services(cls, v):
        """A service the engine cannot audit is refused when it is recorded."""
        return _clean_services(v, strict=True)

    @field_validator('ip_address')
    @classmethod
    def validate_ip(cls, v):
        """Accept an empty value or a dotted IPv4 address."""
        if v is None or v == '':
            return v
        # IPv4 validation
        pattern = r'^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        if not re.match(pattern, v):
            raise ValueError('Invalid IP address format')
        return v

    @field_validator('mac_address')
    @classmethod
    def validate_mac(cls, v):
        """Accept an empty value or a MAC address in colon, hyphen, Cisco-dot or plain form."""
        if v is None or v == '':
            return v
        # MAC address validation - supports multiple formats:
        # - XX:XX:XX:XX:XX:XX (colon separated)
        # - XX-XX-XX-XX-XX-XX (hyphen separated)
        # - XXXX.XXXX.XXXX (Cisco dot notation)
        # - XXXXXXXXXXXX (no separators)
        mac_patterns = [
            r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$',  # Colon or hyphen separated
            r'^([0-9A-Fa-f]{4}\.){2}([0-9A-Fa-f]{4})$',    # Cisco dot notation
            r'^[0-9A-Fa-f]{12}$'                             # No separators (compact)
        ]
        if not any(re.match(pattern, v) for pattern in mac_patterns):
            raise ValueError('Invalid MAC address format. Supported formats: XX:XX:XX:XX:XX:XX, XX-XX-XX-XX-XX-XX, XXXX.XXXX.XXXX, or XXXXXXXXXXXX')
        return v

    @field_validator('asset_value')
    @classmethod
    def validate_value(cls, v):
        if v is not None and v < 0:
            raise ValueError('Asset value must be positive')
        return v

    @field_validator('asset_name')
    @classmethod
    def validate_name(cls, v):
        if v is not None and len(v.strip()) < 2:
            raise ValueError('Asset name must be at least 2 characters')
        return v

    @field_validator('icon', mode='before')
    @classmethod
    def validate_icon(cls, v):
        return _validate_icon(v)

    @field_validator('port_count')
    @classmethod
    def validate_port_count(cls, v):
        if v is not None and not (0 < v <= 512):
            raise ValueError('Port count must be between 1 and 512')
        return v

class AssetUpdate(BaseModel):
    """Body of editing an asset; omitted fields stay as they are."""
    asset_name: Optional[str] = None
    hostname: Optional[str] = None
    asset_type_id: Optional[int] = None
    asset_role: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    serial_number: Optional[str] = None
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    port_count: Optional[int] = None
    location_id: Optional[int] = None
    owner_id: Optional[int] = None
    hosted_on_asset_id: Optional[int] = None
    hosted_vlan: Optional[str] = None
    # Omitted = unchanged; [] = the asset provides no recorded service any more.
    provided_services: Optional[List[str]] = None
    icon: Optional[str] = None
    status: Optional[StatusEnum] = None
    confidentiality_level: Optional[ConfidentialityLevelEnum] = None
    risk_level: Optional[RiskLevelEnum] = None
    last_audit_date: Optional[date] = None
    last_patch_date: Optional[date] = None
    asset_value: Optional[float] = None
    description: Optional[str] = None
    security_status: Optional[dict] = None

    @model_validator(mode="before")
    @classmethod
    def _empty_is_unset(cls, data):
        return _blank_to_none(data)

    @field_validator('provided_services', mode='before')
    @classmethod
    def validate_services(cls, v):
        """None stays "not sent" so the recorded services are kept."""
        return None if v is None else _clean_services(v, strict=True)

    @field_validator('ip_address')
    @classmethod
    def validate_ip(cls, v):
        """Accept an empty value or a dotted IPv4 address."""
        if v is None or v == '':
            return v
        # IPv4 validation
        pattern = r'^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        if not re.match(pattern, v):
            raise ValueError('Invalid IP address format')
        return v

    @field_validator('mac_address')
    @classmethod
    def validate_mac(cls, v):
        """Accept an empty value or a MAC address in colon, hyphen, Cisco-dot or plain form."""
        if v is None or v == '':
            return v
        # MAC address validation - supports multiple formats:
        # - XX:XX:XX:XX:XX:XX (colon separated)
        # - XX-XX-XX-XX-XX-XX (hyphen separated)
        # - XXXX.XXXX.XXXX (Cisco dot notation)
        # - XXXXXXXXXXXX (no separators)
        mac_patterns = [
            r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$',  # Colon or hyphen separated
            r'^([0-9A-Fa-f]{4}\.){2}([0-9A-Fa-f]{4})$',    # Cisco dot notation
            r'^[0-9A-Fa-f]{12}$'                             # No separators (compact)
        ]
        if not any(re.match(pattern, v) for pattern in mac_patterns):
            raise ValueError('Invalid MAC address format. Supported formats: XX:XX:XX:XX:XX:XX, XX-XX-XX-XX-XX-XX, XXXX.XXXX.XXXX, or XXXXXXXXXXXX')
        return v

    @field_validator('asset_value')
    @classmethod
    def validate_value(cls, v):
        if v is not None and v < 0:
            raise ValueError('Asset value must be positive')
        return v

    @field_validator('asset_name')
    @classmethod
    def validate_name(cls, v):
        if v is not None and len(v.strip()) < 2:
            raise ValueError('Asset name must be at least 2 characters')
        return v

    @field_validator('icon', mode='before')
    @classmethod
    def validate_icon(cls, v):
        return _validate_icon(v)

    @field_validator('port_count')
    @classmethod
    def validate_port_count(cls, v):
        if v is not None and not (0 < v <= 512):
            raise ValueError('Port count must be between 1 and 512')
        return v

class AssetResponse(AssetBase):
    """An asset as the API returns it, with its related names and the inferred device family."""
    id: int
    # Set on a create or update that saved with something to know (an IP another asset has too).
    warnings: List[str] = []
    # Set by NGCorion when a hardening change on the asset succeeds (not editable).
    last_hardening_date: Optional[date] = None
    # None once the user who owned it is deleted (the column is ON DELETE SET NULL).
    user_id: Optional[int] = None
    created_at: datetime
    updated_at: datetime
    # Best-effort device family (cisco/fortinet/linux/...) for filtering the
    # asset list by selected service. None = unknown (Other/Unknown group).
    inferred_device_type: Optional[str] = None
    # e.g. "linux-ubuntu-22" - lets the target picker mark version matches.
    inferred_device_variant: Optional[str] = None
    # A virtual machine (type marked virtual, a VM type name, or read from a hypervisor). The
    # audit/hardening picker's virtual-machine targets offer only these.
    is_virtual: bool = False
    # What the UI draws (override > type icon > keyword rules) and the short
    # vendor/OS label under it. Computed by app/core/asset_icons.py.
    resolved_icon: str = "other"
    auto_icon: str = "other"
    icon_badge: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)

    @field_validator('provided_services', mode='before')
    @classmethod
    def validate_services(cls, v):
        """A stored row may predate the column (NULL) or name a service this release no
        longer offers; neither may make the asset unreadable."""
        return _clean_services(v, strict=False)

# Owner/Location Schemas
class AssetOwnerCreate(BaseModel):
    """Body of creating an asset owner (the person responsible for assets)."""
    full_name: str
    department: Optional[str] = None
    role: Optional[str] = None
    email: Optional[EmailStr] = None
    phone: Optional[str] = None
    #responsibility_level: Optional[str] = None

    @field_validator('full_name')
    @classmethod
    def validate_full_name(cls, v):
        """Trim the name and require at least two characters."""
        v = v.strip()
        if len(v) < 2:
            raise ValueError('Full name must be at least 2 characters')
        return v

    @field_validator('phone')
    @classmethod
    def validate_phone(cls, v):
        """Accept an empty value or a phone number of at least seven characters."""
        if v is None or v == '':
            return v
        # Basic phone validation (allows various formats)
        v = v.strip()
        if len(v) < 7:
            raise ValueError('Phone number must be at least 7 characters')
        return v


class AssetOwnerResponse(AssetOwnerCreate):
    """An asset owner."""
    id: int
    user_id: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

class AssetLocationCreate(BaseModel):
    """Body of creating a location (site, room, rack)."""
    site_name: str
    rack_name: Optional[str] = None
    room: Optional[str] = None
    floor: Optional[str] = None
    unit: Optional[str] = None

    @field_validator('site_name')
    @classmethod
    def validate_site_name(cls, v):
        """Trim the site name and require at least two characters."""
        v = v.strip()
        if len(v) < 2:
            raise ValueError('Site name must be at least 2 characters')
        return v

class AssetLocationResponse(AssetLocationCreate):
    """A location."""
    id: int
    user_id: int
    
    model_config = ConfigDict(from_attributes=True)
                
# Network Zones
class NetworkZoneCreate(BaseModel):
    """Body of creating or changing a network zone. The score (0-100) is how exposed an asset in it is,
    for its risk score; a new zone without one gets the score of an asset with no zone."""
    zone_name: str = Field(..., min_length=1, max_length=100)
    description: Optional[str] = Field(None, max_length=500)
    score: Optional[float] = Field(None, ge=0, le=100)
    # Cisco SAFE place in the network (architecture_validation/places.py); "" = read from the name
    place: Optional[str] = None

    @field_validator("place")
    @classmethod
    def _known_place(cls, value):
        from app.modules.architecture_validation.places import PLACES
        if value not in (None, "") and value not in PLACES:
            raise ValueError(f"place is one of: {', '.join(PLACES)}")
        return value

class NetworkZoneResponse(BaseModel):
    """A network zone. `place` is the place chosen on it, `place_in_effect` the one Architecture
    Validation uses (the chosen one, else the one its name says)."""
    id: int
    zone_name: str
    description: Optional[str] = None
    score: float
    place: Optional[str] = None
    place_in_effect: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)

# OS Catalog
class OSCatalogCreate(BaseModel):
    """Body of adding an operating system to the catalog."""
    os_name: str
    os_version: Optional[str] = None

class OSCatalogResponse(OSCatalogCreate):
    """An operating system of the catalog."""
    id: int

    model_config = ConfigDict(from_attributes=True)

# Vendor Catalog
class VendorCatalogCreate(BaseModel):
    """Body of adding a vendor to the catalog."""
    vendor_name: str
    vendor_type: Optional[str] = None
    #website: Optional[str] = None
    #description: Optional[str] = None

class VendorCatalogResponse(VendorCatalogCreate):
    """A vendor of the catalog."""
    id: int

    model_config = ConfigDict(from_attributes=True)
    

# Asset Dependencies
class AssetDependencyCreate(BaseModel):
    """Body of recording that one asset depends on another."""
    asset_id: int
    depends_on_id: int
    relation_type: RelationTypeEnum
    description: Optional[str] = None

class AssetDependencyResponse(AssetDependencyCreate):
    """A dependency between two assets."""
    id: int
    
    model_config = ConfigDict(from_attributes=True)

# Asset Security Status
class AssetSecurityStatusCreate(BaseModel):
    """Body of recording an asset's security status (antivirus, firewall, patching, backup)."""
    asset_id: int
    antivirus_installed: bool = False
    antivirus_status: Optional[str] = None
    firewall_enabled: bool = False
    last_patch_date: Optional[date] = None
    backup_enabled: bool = False
    vulnerability_score: Optional[float] = None
    compliance_status: Optional[str] = None
    notes: Optional[str] = None

class AssetSecurityStatusResponse(AssetSecurityStatusCreate):
    """An asset's recorded security status."""
    id: int
    
    model_config = ConfigDict(from_attributes=True)