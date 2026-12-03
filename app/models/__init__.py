"""
Models Package
Import all models so Alembic can discover them
"""

# Import Base first
from app.core.database import Base

# Import ENUMs first
from app.models.enums import (
    StatusEnum,
    ConfidentialityLevelEnum,
    RiskLevelEnum,
    RelationTypeEnum,
    SnmpVersionEnum,
    SnmpAuthProtocolEnum,
    SnmpPrivProtocolEnum,
    SyslogProtocolEnum
)

# Import user models (no dependencies)
from app.models.user import User, UserRole
from app.models.login_log import LoginLog
from app.models.password_reset_token import PasswordResetToken
from app.models.revoked_token import RevokedToken
from app.models.user_session import UserSession
from app.models.user_mfa import UserMfa

# Import user permissions
from app.models.user_permission import UserPermission, ModuleEnum

# Import reference tables (no foreign keys to other tables)
from app.models.asset_types import AssetType
from app.models.os_catalog import OSCatalog
from app.models.vendor_catalog import VendorCatalog
from app.models.asset_owners import AssetOwner
from app.models.asset_locations import AssetLocation

# Import main asset table (depends on reference tables above)
from app.models.asset import Asset

# Import asset-related tables (depend on Asset)
from app.models.asset_dependencies import AssetDependency
from app.models.asset_security_status import AssetSecurityStatus

# Import port and protocol models (depend on Asset)
from app.models.port import Port, Protocol

# Import discovery models (depend on User and Asset)
from app.models.discovery import (
    DiscoveryScan,
    DiscoveredHost,
    DiscoveryApplication,
    DiscoveryAuditLog,
    log_scan_started,
    log_scan_completed,
    log_scan_failed,
    log_discovery_applied,
    log_scan_cancelled,
    log_scan_deleted,
    log_host_applied,
    log_bulk_application_started,
    log_bulk_application_completed,
    log_discovery_preview
)

# Import audit models (depend on User and Asset)
from app.models.audit import (
    DeviceType,
    CheckStatus,
    AuditTemplate,
    AuditCheck,
    AuditSession,
    AuditResult
)

# Import module-specific audit logs
from app.models.asset_requirement_log import (
    AssetRequirementLog,
    log_requirement_import,
    log_requirement_create,
    log_requirement_update,
    log_requirement_delete
)
from app.models.asset_log import (
    AssetLog,
    log_asset_created,
    log_asset_updated,
    log_asset_deleted,
    log_asset_import
)

# Import security audit log (system-wide action tracking)
from app.models.security_audit_log import (
    AuditLog,
    log_action,
    log_user_action,
    log_asset_action,
    log_discovery_action
)

# Import hardening models LAST (depend on Audit)
from app.models.hardening import HardeningAction

# Import hardening log model and helpers
from app.models.hardening_log import (
    HardeningLog,
    log_hardening_preview,
    log_hardening_execute,
    log_batch_hardening,
    log_auto_hardening
)

# Import backup model (depends on HardeningAction and Asset)
from app.models.backup import DeviceBackup
from app.models.backup_restore import BackupRestore

# Import CVE database models (local copy of NVD + KEV + EPSS; see app/models/cve.py)
from app.models.cve import (
    AssetSoftware, CveCpeMatch, CveEntry, CveSetting, CveTrustedKey, CveUpdateJob,
)

# Import topology models (depend on Asset and User)
from app.models.topology import TopologyCloud, TopologyCloudLink, TopologyCompareIgnore, TopologyLink, TopologyNodePosition

# Import NOC / SNMP monitoring models (depend on Asset and User)
from app.models.noc import (AssetSnmpCredential, AssetSnmpStatus, AssetSnmpInterface, DeviceReboot,
                            NetworkEndpoint, NetworkDiscoverySource, TopologyNeighbor, TopologyDiscoverySource)
from app.models.noc_metrics import AssetMetricSample, AssetMetricRollup

# Import VMware inventory-sync models (depend on Asset and User)
from app.models.vmware import VmwareConnection, VmwarePendingVm, VmwareVmLink

# Import inventory-agent models (depend on Asset and User)
from app.models.agent import Agent, AgentEnrollmentToken, AgentSettings

# Import IPAM models (depend on Asset and AssetLocation)
from app.models.ipam import IpReservation, IpSubnet

# Import the hardening-run record (depends on Asset, User and DeviceBackup)
from app.models.hardening_run import (  # noqa: F401 - registered for the metadata
    RUN_ACTIVE_STATUSES, RUN_FINAL_STATUSES, HardeningRun,
)
from app.models.topology_log import (
    TopologyLog,
    log_topology_link_created,
    log_topology_link_updated,
    log_topology_link_deleted,
)

# Import architecture validation findings (depend on Asset and User)
from app.models.architecture_finding import ArchitectureFinding

# Import design models (depend on Asset and User)
from app.models.design import (
    ArchitectureDesign,
    ArchitectureDesignVersion,
    DesignComponent,
    DesignRelationship,
    DesignAssetMapping,
)

# Import configuration models (depend on design models and Asset)
from app.models.configuration import ConfigurationJob, ConfigurationObject

# Import deployment models (depend on configuration models, Asset and DeviceBackup)
from app.models.deployment import DeploymentJob

# Import drift models (depend on Asset, DeviceBackup and User)
from app.models.drift import DriftRun, DriftResult

# Import risk models (depend on User and Asset)
from app.models.risk import (
    RiskSetting,
    RiskZone,
    AssetRiskProfile,
    AssetOpenPort,
    AssetRiskScore,
    AssetRiskHistory,
    RiskCalculationLog
)

# Import system configuration model (depends on User)
from app.models.system_config import SystemConfigSetting, CONFIG_SECTIONS

# Import scheduled jobs (depend on Asset and User)
from app.models.scheduling import ScheduledJob, ScheduledJobRun

# Alerts and notifications (see app/models/notification.py)
from app.models.notification import (
    Alert, AlertSeen, NotificationDelivery, NotificationRule, NotificationWebhook,
)

# Export all
__all__ = [
    "Base",
    # Enums
    "StatusEnum",
    "ConfidentialityLevelEnum",
    "RiskLevelEnum",
    "RelationTypeEnum",
    "SnmpVersionEnum",
    "SnmpAuthProtocolEnum",
    "SnmpPrivProtocolEnum",
    "SyslogProtocolEnum",
    # User models
    "User",
    "UserRole",
    "LoginLog",
    "PasswordResetToken",
    "RevokedToken",
    "UserSession",
    "UserMfa",
    "UserPermission",
    "ModuleEnum",
    # Reference tables
    "AssetType",
    "OSCatalog",
    "VendorCatalog",
    "AssetOwner",
    "AssetLocation",
    # Asset models
    "Asset",
    "AssetDependency",
    "AssetSecurityStatus",
    # Port and Protocol models
    "Port",
    "Protocol",
    # Discovery models
    "DiscoveryScan",
    "DiscoveredHost",
    "DiscoveryApplication",
    "DiscoveryAuditLog",
    "log_scan_started",
    "log_scan_completed",
    "log_scan_failed",
    "log_discovery_applied",
    "log_scan_cancelled",
    "log_scan_deleted",
    "log_host_applied",
    "log_bulk_application_started",
    "log_bulk_application_completed",
    "log_discovery_preview",
    # Audit models
    "DeviceType",
    "CheckStatus",
    "AuditTemplate",
    "AuditCheck",
    "AuditSession",
    "AuditResult",
    # Hardening models
    "HardeningAction",
    "HardeningLog",
    "DeviceBackup",
    "BackupRestore",
    # CVE
    "CveEntry",
    "CveCpeMatch",
    "AssetSoftware",
    "CveUpdateJob",
    "CveSetting",
    "CveTrustedKey",
    # Topology models
    "TopologyCloud",
    "TopologyCloudLink",
    "TopologyCompareIgnore",
    "TopologyLink",
    "TopologyNodePosition",
    "TopologyLog",
    "log_topology_link_created",
    "log_topology_link_updated",
    "log_topology_link_deleted",
    # NOC / SNMP monitoring
    "AssetSnmpCredential",
    "AssetSnmpStatus",
    "DeviceReboot",
    "NetworkEndpoint",
    "NetworkDiscoverySource",
    "TopologyNeighbor",
    "TopologyDiscoverySource",
    "AssetSnmpInterface",
    # Architecture Validation
    "ArchitectureFinding",
    # Design models
    "ArchitectureDesign",
    "ArchitectureDesignVersion",
    "DesignComponent",
    "DesignRelationship",
    "DesignAssetMapping",
    # Configuration models
    "ConfigurationJob",
    "ConfigurationObject",
    # Deployment models
    "DeploymentJob",
    # Drift models
    "DriftRun",
    "DriftResult",
    # Risk models
    "RiskSetting",
    "RiskZone",
    "AssetRiskProfile",
    "AssetOpenPort",
    "AssetRiskScore",
    "AssetRiskHistory",
    "RiskCalculationLog",
    # Scheduled jobs
    "ScheduledJob",
    "ScheduledJobRun",
    # System configuration
    "SystemConfigSetting",
    "CONFIG_SECTIONS",
    # CIS benchmark results
    "log_hardening_preview",
    "log_hardening_execute",
    "log_batch_hardening",
    "log_auto_hardening",
    # Module audit logs
    "AssetRequirementLog",
    "log_requirement_import",
    "log_requirement_create",
    "log_requirement_update",
    "log_requirement_delete",
    "AssetLog",
    "log_asset_created",
    "log_asset_updated",
    "log_asset_deleted",
    "log_asset_import",
    # Security audit log
    "AuditLog",
    "log_action",
    "log_user_action",
    "log_asset_action",
    "log_discovery_action",
    # NOC metrics, alerts and notifications
    "AssetMetricSample",
    "AssetMetricRollup",
    "Alert",
    "AlertSeen",
    "NotificationDelivery",
    "NotificationRule",
    "NotificationWebhook",
    # VMware inventory sync
    "VmwareConnection",
    "VmwarePendingVm",
    "VmwareVmLink",
    # Inventory agent
    "Agent",
    "AgentEnrollmentToken",
    "AgentSettings",
    # IPAM
    "IpSubnet",
    "IpReservation",
]

# Remediation tracking and risk acceptance (see app/models/remediation.py)
from app.models.remediation import RemediationEvent, RemediationItem, RiskAcceptance  # noqa: E402,F401

# Reports: built documents, their files and schedules (see app/models/report.py)
from app.models.report import Report, ReportFile, ReportSchedule  # noqa: E402,F401

# NGCorion self-backup: archive catalog, destinations, restores (see app/models/system_backup.py)
from app.models.system_backup import BackupDestination, SystemBackup, SystemRestore  # noqa: E402,F401

# Software inventory: installed packages / programs per asset (see app/models/software.py)
from app.models.software import (SoftwareChange, SoftwareCollection, SoftwareItem,  # noqa: E402,F401
                                 SoftwareProductMap)

# Distribution security advisories: fixed versions per package and release (see app/models/advisory.py)
from app.models.advisory import DistroFeed, DistroVuln  # noqa: E402,F401

# Tags, asset groups, credential profiles and group audit runs (see app/models/asset_groups.py)
from app.models.asset_groups import (AssetGroup, AssetGroupMember, AssetTag, CredentialProfile,  # noqa: E402,F401
                                     GroupRun, GroupRunItem)

# Syslog messages received from the assets (see app/models/syslog.py)
from app.models.syslog import ConfigChangeEvent, SyslogMessage, SyslogSource, SyslogStatus  # noqa: E402,F401

# Organisation policy on the audit benchmarks (see app/models/audit_policy.py)
from app.models.audit_policy import AuditPolicyRule  # noqa: E402,F401
from app.models.custom_benchmark import CustomBenchmark, CustomBenchmarkCheck  # noqa: E402,F401

# Compliance with standards (see app/models/compliance.py)
from app.models.compliance import (ComplianceAssessment, ComplianceCheckDomains,  # noqa: E402,F401
                                   ComplianceRequirement, ComplianceSection, ComplianceStandard)

# End of life of the software on the assets (see app/models/eol.py)
from app.models.eol import EolAssetEntry, EolProduct  # noqa: E402,F401

# TLS certificates of the services the assets run (see app/models/tls.py)
from app.models.tls import TlsEndpoint, TlsTrustedCa  # noqa: E402,F401

# API keys for other systems (see app/models/api_key.py)
from app.models.api_key import ApiKey  # noqa: E402,F401

# An asset's last audit and last hardening dates, kept from the audits and hardening that ran
# (see app/models/asset_dates.py)
from app.models import asset_dates  # noqa: E402,F401

# Other addresses of an asset (syslog from another interface; see app/models/asset_address.py)
from app.models.asset_address import AssetAddress  # noqa: E402,F401

# One list of network zones; an asset's zone kept in step between the asset and its risk profile
# (see app/models/asset_zone.py)
from app.models import asset_zone  # noqa: E402,F401

# Which assets a user may work on (delegated operators; see app/models/asset_scope.py)
from app.models.asset_scope import AssetScopeAsset, AssetScopeGrant  # noqa: E402,F401
