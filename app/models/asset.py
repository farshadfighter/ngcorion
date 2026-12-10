"""
Asset Inventory Model (Main Table)

This is the main table that stores all asset information.
Connects to all helper tables and contains 23+ columns.

This table represents the core asset data that users fill in through
the Asset Requirement form (5 pages) and view in Asset List.
"""

from sqlalchemy import Column, Integer, String, ForeignKey, Date, DateTime, Text, Enum, Numeric
from sqlalchemy.orm import relationship, backref, validates
from datetime import datetime, date, timezone
from typing import Optional, Dict, Any, List
import re
from app.core.database import Base
from app.models.enums import StatusEnum, ConfidentialityLevelEnum, RiskLevelEnum
from sqlalchemy.dialects.postgresql import JSON, JSONB

class Asset(Base):
    """
    Main Asset Inventory Table
    
    Stores complete information about each asset.
    Each user maintains their own asset inventory.
    
    Form Pages (Asset Requirement):
    -------------------------------
    Page 1: Basic Info
        - asset_name, hostname, asset_type, asset_role, manufacturer, model
    
    Page 2: Technical Details
        - serial_number, os_name, os_version, ip_address, mac_address
    
    Page 3: Location & Ownership
        - location, network_zone, owner, status
    
    Page 4: Network Ports
        - (handled separately in future table)
    
    Page 5: Security & Audit
        - confidentiality_level, risk_level, last_audit_date, 
          last_patch_date, asset_value, description

    """
    
    __tablename__ = "asset_inventory"
    

    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True,
        comment="Unique identifier (asset_id in forms)"
    )

    asset_name = Column(
        String(200),
        nullable=False,
        index=True,
        comment="Name of the asset (e.g., Core-Switch-01, FW-Main)"
    )
    
    hostname = Column(
        String(200),
        nullable=True,
        index=True,
        comment="Network hostname"
    )
    
    asset_type_id = Column(
        Integer,
        ForeignKey('asset_types.id', ondelete='RESTRICT'),
        nullable=False,
        index=True,
        comment="FK to asset_types (Firewall, Router, Switch, etc.)"
    )
    
    asset_role = Column(
        String(200),
        nullable=True,
        comment="Network zone the asset sits in, chosen from the zone register (e.g., DMZ, Core Network); risk scoring reads it as the zone"
    )
    
    manufacturer = Column(
        String(200),
        nullable=True,
        index=True,
        comment="Vendor/manufacturer name (e.g., Cisco, HP, Dell)"
    )
    
    model = Column(
        String(200),
        nullable=True,
        comment="Model name or number (e.g., Catalyst 9300, ProLiant DL380)"
    )

    
    serial_number = Column(
        String(200),
        nullable=True,
        unique=True,
        index=True,
        comment="Serial number (should be unique)"
    )

    vm_bios_uuid = Column(
        String(64),
        nullable=True,
        unique=True,
        index=True,
        comment="BIOS uuid of a virtual machine (the guest's product_uuid). The "
                "inventory sync in app/modules/vmware/ matches on it first: unlike "
                "serial_number, it is what vCenter and the guest both report, so a "
                "virtual machine renamed or moved to another host is still the same "
                "asset. NULL for physical assets."
    )
    
    os_name = Column(
        String(100),
        nullable=True,
        index=True,
        comment="Operating system name (e.g., Windows Server, Ubuntu, FortiOS)"
    )
    
    os_version = Column(
        String(50),
        nullable=True,
        comment="OS version (e.g., 2019, 22.04, 7.2)"
    )
    
    ip_address = Column(
        String(50),
        nullable=True,
        index=True,
        comment="IP address (e.g., 10.0.0.1, 192.168.1.100)"
    )
    
    mac_address = Column(
        String(50),
        nullable=True,
        index=True,
        comment="MAC address (e.g., 00:11:22:33:44:55)"
    )

    port_count = Column(
        Integer,
        nullable=True,
        comment="Number of physical ports this device actually has - drives "
                "how many port handles Topology/Design draw on its node. "
                "Null falls back to a keyword-guessed default (see "
                "front/src/utils/devicePorts.js)."
    )


    location_id = Column(
        Integer,
        ForeignKey('asset_locations.id', ondelete='SET NULL'),
        nullable=True,
        index=True,
        comment="FK to asset_locations (physical/logical location)"
    )

    hosted_on_asset_id = Column(
        Integer,
        ForeignKey('asset_inventory.id', ondelete='SET NULL'),
        nullable=True,
        index=True,
        comment="FK to the physical/logical server this asset runs on. "
                "Required (app-level, not a DB constraint) for asset types "
                "that look like VM/Application/Database - see "
                "app/modules/assets/hosting.py. Drives the dashed "
                "server-to-hosted-asset edges Topology draws."
    )

    hosted_vlan = Column(
        String(20),
        nullable=True,
        comment="VLAN this asset is logically reachable on relative to its "
                "hosting server, shown as a label on Topology's dashed "
                "hosted-on edge. Free text (e.g. '10', '110-VOICE')."
    )

    provided_services = Column(
        JSONB,
        nullable=False,
        default=list,
        server_default="[]",
        comment="Services this asset provides, as audit/hardening target ids "
                "(app/core/asset_services.py: iis, active_directory, "
                "dns_server, mssql, ...). The operator records them, and the "
                "audit/hardening picker lists the asset under each one instead "
                "of guessing the service from free text. JSONB, not JSON: it "
                "is indexed (GIN) and json has no operator class for that."
    )

    owner_id = Column(
        Integer,
        ForeignKey('asset_owners.id', ondelete='SET NULL'),
        nullable=True,
        index=True,
        comment="FK to asset_owners (person responsible for asset)"
    )
    
    status = Column(
        Enum(StatusEnum),
        nullable=False,
        default=StatusEnum.ACTIVE,
        index=True,
        comment="Asset status (active, standby, decommissioned, unknown)"
    )
    

    confidentiality_level = Column(
        Enum(ConfidentialityLevelEnum),
        nullable=True,
        index=True,
        comment="Data classification (public, internal, confidential, critical)"
    )
    
    risk_level = Column(
        Enum(RiskLevelEnum),
        nullable=True,
        index=True,
        comment="Risk assessment (low, medium, high, critical)"
    )
    
    last_audit_date = Column(
        Date,
        nullable=True,
        comment="Date of last audit or review; set when an audit of the asset completes"
    )

    last_hardening_date = Column(
        Date,
        nullable=True,
        comment="Date of the last successful hardening change (app/models/asset_dates.py)"
    )
    
    last_patch_date = Column(
        Date,
        nullable=True,
        comment="Date of last security patch or update"
    )
    
    asset_value = Column(
        Numeric(15, 2),
        nullable=True,
        comment="Financial value of the asset (with 2 decimal places)"
    )
    
    description = Column(
        Text,
        nullable=True,
        comment="Additional notes or description"
    )
    
    # Per-asset icon override (app.core.asset_icons.ICON_KEYS); NULL = the
    # asset type's icon or the keyword rules.
    icon = Column(
        String(32),
        nullable=True,
        comment="Icon key override for this asset"
    )

    discovered_fields = Column(
        JSON,
        nullable=True,
        comment="Fields populated by auto-discovery (JSON: {field_name: true})"
    )
    

    
    user_id = Column(
        Integer,
        ForeignKey('users.id', ondelete='SET NULL'),
        nullable=True,
        index=True,
        comment="FK to users - determines which user owns this asset"
    )

    
    created_at = Column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
        comment="Record creation timestamp"
    )
    
    updated_at = Column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        nullable=False,
        comment="Last update timestamp"
    )

    
    # Relationship to User
    user = relationship(
        "User",
        backref="assets"
    )
    
    # Relationship to AssetType
    asset_type = relationship(
        "AssetType",
        backref="assets"
    )
    
    # Relationship to AssetLocation
    location = relationship(
        "AssetLocation",
        backref="assets"
    )
    
    # Relationship to AssetOwner
    owner = relationship(
        "AssetOwner",
        backref="assets"
    )

    # Self-referential: the server this asset (a VM/Application/Database)
    # runs on. `hosted_assets` is the reverse - everything a server hosts.
    hosted_on = relationship(
        "Asset",
        remote_side=[id],
        foreign_keys=[hosted_on_asset_id],
        # The FK is ON DELETE SET NULL, so let the database null out
        # hosted_on_asset_id on the hosted assets instead of SQLAlchemy
        # loading every one of them to UPDATE it row by row.
        backref=backref("hosted_assets", passive_deletes=True),
    )

    # Relationship to Ports
    ports = relationship(
        "Port",
        back_populates="asset",
        cascade="all, delete-orphan",
        # The FK is ON DELETE CASCADE, so let the database remove the rows
        # instead of loading every port just to delete it one by one.
        passive_deletes=True,
        lazy="select"
    )

    # Note: Relationships with asset_dependencies and asset_security_status
    # are defined in those models using backref
    
    

    
    @property
    def resolved_icon(self) -> str:
        """The icon this asset is drawn with everywhere in the UI."""
        from app.core.asset_icons import resolve_icon
        return resolve_icon(self)

    @property
    def auto_icon(self) -> str:
        """The icon this asset gets when it has no override of its own."""
        from app.core.asset_icons import resolve_icon
        return resolve_icon(self, use_override=False)

    @property
    def icon_badge(self) -> Optional[str]:
        from app.core.asset_icons import icon_badge
        return icon_badge(self)

    @property
    def is_virtual(self) -> bool:
        """A virtual machine: its type is marked virtual, its type name reads as one, or it was read
        from a hypervisor (vm_bios_uuid). See app/modules/assets/hosting.py."""
        from app.modules.assets.hosting import is_virtual_asset
        return is_virtual_asset(self)

    @validates("serial_number")
    def _serial_blank_is_none(self, key, value):
        """An empty serial is "none": it is unique, so "" would make the next asset without one collide."""
        if isinstance(value, str):
            value = value.strip()
        return value or None

    def __repr__(self) -> str:
        """Developer-friendly representation: <Asset(id=1, name='...', type='...')>"""
        asset_type_name = self.asset_type.type_name if self.asset_type else 'Unknown'
        return f"<Asset(id={self.id}, name='{self.asset_name}', type='{asset_type_name}')>"

    def __str__(self) -> str:
        """User-friendly representation: Asset Name (Type)"""
        asset_type_name = self.asset_type.type_name if self.asset_type else 'Unknown Type'
        return f"{self.asset_name} ({asset_type_name})"
    
    
    def get_overview(self) -> Dict[str, Any]:
        """Returns overview information (Page 1): asset_id, name, hostname, type, role, vendor, model."""
        return {
            'asset_id': self.id,
            'asset_name': self.asset_name,
            'hostname': self.hostname,
            'asset_type': self.asset_type.type_name if self.asset_type else None,
            'role': self.asset_role,
            'vendor': self.manufacturer,
            'model': self.model
        }
    
    
    def get_network_system(self) -> Dict[str, Any]:
        """Returns network/system info (Page 2): asset_id, name, serial_number, os, ip_address, mac_address, ports, protocols."""
        os_full = f"{self.os_name} {self.os_version}" if self.os_name and self.os_version else self.os_name

        # Get ports information
        ports_data = []
        protocols_set = set()

        if hasattr(self, 'ports') and self.ports:
            for port in self.ports:
                if port.is_active:
                    ports_data.append({
                        'port_number': port.port_number,
                        'protocol': port.protocol.name if port.protocol else None,
                        'service': port.service_name
                    })
                    if port.protocol:
                        protocols_set.add(port.protocol.name)

        # Format ports display: "80(http), 443(https), 22(ssh)" etc
        ports_summary = ', '.join([f"{p['port_number']}/{p['protocol']}" for p in ports_data[:5]])
        if len(ports_data) > 5:
            ports_summary += f" +{len(ports_data) - 5} more"

        # Format protocols display: "TCP, UDP"
        protocols_summary = ', '.join(sorted(protocols_set)) if protocols_set else None

        return {
            'asset_id': self.id,
            'asset_name': self.asset_name,
            'hostname': self.hostname,
            'serial_number': self.serial_number,
            'os': os_full,
            'ip_address': self.ip_address,
            'mac_address': self.mac_address,
            'ports': ports_summary or None,
            'ports_count': len(ports_data),
            'protocols': protocols_summary
        }
    
    
    def get_location_ownership(self) -> Dict[str, Any]:
        """Returns location/ownership info (Page 3): asset_id, name, location, network_zone, owner, status."""
        return {
            'asset_id': self.id,
            'asset_name': self.asset_name,
            'location': self.location.site_name if self.location else None,
            'network_zone': self.location.network_zone if self.location else None,
            'owner': self.owner.full_name if self.owner else None,
            'status': self.status.value if self.status else None
        }
    
    
    def get_security_risk_audit(self) -> Dict[str, Any]:
        """Returns security/audit info (Page 5): asset_id, name, confidentiality, risk_level, audit/patch dates, value, description."""
        return {
            'asset_id': self.id,
            'asset_name': self.asset_name,
            'confidentiality': self.confidentiality_level.value if self.confidentiality_level else None,
            'risk_level': self.risk_level.value if self.risk_level else None,
            'last_audit_date': self.last_audit_date.strftime('%Y-%m-%d') if self.last_audit_date else None,
            'last_hardening_date': self.last_hardening_date.strftime('%Y-%m-%d') if self.last_hardening_date else None,
            'last_patch_date': self.last_patch_date.strftime('%Y-%m-%d') if self.last_patch_date else None,
            'asset_value': float(self.asset_value) if self.asset_value else None,
            'description': self.description
        }
    
    
    def is_active(self) -> bool:
        """Check if asset status is ACTIVE."""
        return self.status == StatusEnum.ACTIVE

    def needs_audit(self, days_threshold: int = 90) -> bool:
        """Check if audit needed (never audited or exceeds threshold days)."""
        if not self.last_audit_date:
            return True
        days_since_audit = (date.today() - self.last_audit_date).days
        return days_since_audit > days_threshold

    def needs_patching(self, days_threshold: int = 30) -> bool:
        """Check if patching needed (never patched or exceeds threshold days)."""
        if not self.last_patch_date:
            return True
        days_since_patch = (date.today() - self.last_patch_date).days
        return days_since_patch > days_threshold


    @staticmethod
    def validate_ip_address(ip_addr: str) -> bool:
        """Validate IPv4 address format."""
        if not ip_addr:
            return False
        ipv4_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
        return bool(re.match(ipv4_pattern, ip_addr))

    @staticmethod
    def validate_mac_address(mac_addr: str) -> bool:
        """Validate MAC address format (supports 00:11:22:33:44:55, 00-11-22-33-44-55, 0011.2233.4455, 001122334455)."""
        if not mac_addr:
            return False
        mac_patterns = [
            r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$',  # Colon or hyphen separated
            r'^([0-9A-Fa-f]{4}\.){2}([0-9A-Fa-f]{4})$',    # Cisco dot notation
            r'^[0-9A-Fa-f]{12}$'                             # No separators (compact)
        ]
        return any(re.match(pattern, mac_addr) for pattern in mac_patterns)

    def is_ip_valid(self) -> bool:
        """Check if asset's IP address is valid (None is considered valid)."""
        if not self.ip_address:
            return True
        return self.validate_ip_address(self.ip_address)

    def is_mac_valid(self) -> bool:
        """Check if asset's MAC address is valid (None is considered valid)."""
        if not self.mac_address:
            return True
        return self.validate_mac_address(self.mac_address)

    @property
    def full_os_string(self) -> Optional[str]:
        """Full OS string (name + version)."""
        if self.os_name and self.os_version:
            return f"{self.os_name} {self.os_version}"
        return self.os_name

    @property
    def inferred_device_type(self) -> Optional[str]:
        """Best-effort hardening/audit device family (cisco, fortinet, linux, ...).

        Heuristic over manufacturer/os_name/model/asset_type/name; None when it
        can't be determined. Used to filter the asset list by selected service.
        """
        from app.utils.device_classification import infer_device_family
        return infer_device_family(self)

    @property
    def inferred_device_variant(self) -> Optional[str]:
        """Best-effort version variant (linux-ubuntu-22, windows-2022, ...) for
        families the audit/hardening picker asks a version for; else None."""
        from app.utils.device_classification import infer_device_variant
        return infer_device_variant(self)

    @property
    def is_high_risk(self) -> bool:
        """True if risk level is high or critical."""
        if not self.risk_level:
            return False
        return self.risk_level in [RiskLevelEnum.HIGH, RiskLevelEnum.CRITICAL]

    @property
    def is_critical(self) -> bool:
        """True if confidentiality or risk level is critical."""
        confidentiality_critical = (
            self.confidentiality_level == ConfidentialityLevelEnum.CRITICAL
            if self.confidentiality_level else False
        )
        risk_critical = (
            self.risk_level == RiskLevelEnum.CRITICAL
            if self.risk_level else False
        )
        return confidentiality_critical or risk_critical

    @property
    def age_days(self) -> int:
        """Days since asset creation."""
        return (datetime.now(timezone.utc) - self.created_at).days

    @property
    def days_since_audit(self) -> Optional[int]:
        """Days since last audit (None if never audited)."""
        if not self.last_audit_date:
            return None
        return (date.today() - self.last_audit_date).days

    @property
    def days_since_patch(self) -> Optional[int]:
        """Days since last patch (None if never patched)."""
        if not self.last_patch_date:
            return None
        return (date.today() - self.last_patch_date).days



    def mark_field_discovered(self, field_name: str) -> None:
        """Mark a field as populated by auto-discovery."""
        if self.discovered_fields is None:
            self.discovered_fields = {}
        self.discovered_fields[field_name] = True

    def is_field_discovered(self, field_name: str) -> bool:
        """Check if field was auto-discovered."""
        if not self.discovered_fields:
            return False
        return self.discovered_fields.get(field_name, False)

    def get_discovered_fields(self) -> List[str]:
        """Get list of all auto-discovered fields."""
        if not self.discovered_fields:
            return []
        return [field for field, discovered in self.discovered_fields.items() if discovered]



    def to_dict(self, include_relationships: bool = True) -> Dict[str, Any]:
        """Convert asset to dictionary. Set include_relationships=False for IDs only."""
        data = {
            'id': self.id,
            'asset_name': self.asset_name,
            'hostname': self.hostname,
            'asset_type_id': self.asset_type_id,
            'asset_role': self.asset_role,
            'manufacturer': self.manufacturer,
            'model': self.model,
            'serial_number': self.serial_number,
            'os_name': self.os_name,
            'os_version': self.os_version,
            'ip_address': self.ip_address,
            'mac_address': self.mac_address,
            'location_id': self.location_id,
            'owner_id': self.owner_id,
            'status': self.status.value if self.status else None,
            'confidentiality_level': self.confidentiality_level.value if self.confidentiality_level else None,
            'risk_level': self.risk_level.value if self.risk_level else None,
            'last_audit_date': self.last_audit_date.isoformat() if self.last_audit_date else None,
            'last_hardening_date': self.last_hardening_date.isoformat() if self.last_hardening_date else None,
            'last_patch_date': self.last_patch_date.isoformat() if self.last_patch_date else None,
            'asset_value': float(self.asset_value) if self.asset_value else None,
            'description': self.description,
            'discovered_fields': self.discovered_fields,
            'user_id': self.user_id,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }

        if include_relationships:
            data['asset_type'] = self.asset_type.type_name if self.asset_type else None
            data['location'] = self.location.site_name if self.location else None
            data['owner'] = self.owner.full_name if self.owner else None
            data['user'] = self.user.username if self.user else None

        return data

    def to_json_safe(self) -> Dict[str, Any]:
        """Simplified JSON-safe dictionary for API responses."""
        return {
            'id': self.id,
            'name': self.asset_name,
            'hostname': self.hostname,
            'type': self.asset_type.type_name if self.asset_type else None,
            'role': self.asset_role,
            'manufacturer': self.manufacturer,
            'model': self.model,
            'ip_address': self.ip_address,
            'location': self.location.site_name if self.location else None,
            'owner': self.owner.full_name if self.owner else None,
            'status': self.status.value if self.status else None,
            'risk_level': self.risk_level.value if self.risk_level else None,
        }



    def __eq__(self, other: object) -> bool:
        """Compare assets by ID."""
        if not isinstance(other, Asset):
            return False
        return self.id == other.id

    def __hash__(self) -> int:
        """Hash based on ID."""
        return hash(self.id)

    def get_security_summary(self) -> Dict[str, Any]:
        """Comprehensive security summary with risk flags and maintenance status."""
        return {
            'asset_id': self.id,
            'asset_name': self.asset_name,
            'is_critical': self.is_critical,
            'is_high_risk': self.is_high_risk,
            'needs_audit': self.needs_audit(),
            'needs_patching': self.needs_patching(),
            'days_since_audit': self.days_since_audit,
            'days_since_patch': self.days_since_patch,
            'confidentiality_level': self.confidentiality_level.value if self.confidentiality_level else None,
            'risk_level': self.risk_level.value if self.risk_level else None,
        }

    def get_maintenance_status(self) -> Dict[str, Any]:
        """Maintenance status with audit/patch dates and requirements."""
        return {
            'asset_id': self.id,
            'asset_name': self.asset_name,
            'last_audit_date': self.last_audit_date.isoformat() if self.last_audit_date else None,
            'last_hardening_date': self.last_hardening_date.isoformat() if self.last_hardening_date else None,
            'needs_audit': self.needs_audit(),
            'days_since_audit': self.days_since_audit,
            'last_patch_date': self.last_patch_date.isoformat() if self.last_patch_date else None,
            'needs_patching': self.needs_patching(),
            'days_since_patch': self.days_since_patch,
            'age_days': self.age_days,
        }

