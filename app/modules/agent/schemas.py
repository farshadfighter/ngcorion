"""
Request and response shapes of the inventory agent.

The agent-facing requests are read from the raw body (the signature covers the
bytes), so the models here are parsed with `model_validate_json`.
"""
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class EnrollmentTokenIn(BaseModel):
    token: str = Field(min_length=10, max_length=200)


class EnrollIn(EnrollmentTokenIn):
    name: Optional[str] = Field(default=None, max_length=200)
    hostname: Optional[str] = Field(default=None, max_length=255)
    os_name: Optional[str] = Field(default=None, max_length=200)
    os_family: Optional[str] = Field(default=None, max_length=40)
    kernel: Optional[str] = Field(default=None, max_length=200)
    arch: Optional[str] = Field(default=None, max_length=40)
    bios_uuid: Optional[str] = Field(default=None, max_length=64)
    mac_addresses: List[str] = Field(default_factory=list)
    ip_addresses: List[str] = Field(default_factory=list)
    version: Optional[str] = Field(default=None, max_length=40)


class EnrollOut(BaseModel):
    agent_uid: str
    private_key: str = Field(description="Base64 raw Ed25519 key. Shown once; the agent keeps it.")
    fingerprint: str
    asset_id: Optional[int] = None


class PortIn(BaseModel):
    port: int
    protocol: str = "tcp"
    service: Optional[str] = None
    severity: Optional[str] = None


class ReportIn(BaseModel):
    version: Optional[str] = None
    hostname: Optional[str] = None
    os_name: Optional[str] = None
    os_family: Optional[str] = None
    kernel: Optional[str] = None
    arch: Optional[str] = None
    bios_uuid: Optional[str] = None
    mac_addresses: List[str] = Field(default_factory=list)
    ip_addresses: List[str] = Field(default_factory=list)
    cpu_count: Optional[int] = None
    memory_mb: Optional[int] = None
    disk_gb: Optional[int] = None
    cpu_percent: Optional[int] = None
    memory_percent: Optional[int] = None
    disk_percent: Optional[int] = None
    uptime_seconds: Optional[int] = None
    ports: List[PortIn] = Field(default_factory=list)


class ReportOut(BaseModel):
    asset_id: Optional[int] = None
    linked: bool
    ports: int


class PingOut(BaseModel):
    ok: bool = True
    server_time: datetime


class AgentOut(BaseModel):
    id: int
    agent_uid: str
    name: str
    asset_id: Optional[int] = None
    asset_name: Optional[str] = None
    key_fingerprint: str
    status: str
    version: Optional[str] = None
    hostname: Optional[str] = None
    os_name: Optional[str] = None
    os_family: Optional[str] = None
    kernel: Optional[str] = None
    arch: Optional[str] = None
    bios_uuid: Optional[str] = None
    mac_addresses: Optional[str] = None
    ip_addresses: Optional[str] = None
    cpu_count: Optional[int] = None
    memory_mb: Optional[int] = None
    disk_gb: Optional[int] = None
    cpu_percent: Optional[int] = None
    memory_percent: Optional[int] = None
    disk_percent: Optional[int] = None
    uptime_seconds: Optional[int] = None
    enrolled_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    last_report_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    revoke_reason: Optional[str] = None
    stale: bool = Field(default=False,
                        description="No report for longer than the agent's interval allows")

    model_config = {"from_attributes": True}


class TokenIn(BaseModel):
    label: Optional[str] = Field(default=None, max_length=200)
    hours: int = Field(default=24, ge=1, le=720)


class TokenCreated(BaseModel):
    id: int
    token: str = Field(description="Shown once; only its hash is stored")
    expires_at: datetime
    label: Optional[str] = None


class TokenOut(BaseModel):
    id: int
    label: Optional[str] = None
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    used_at: Optional[datetime] = None
    used_by_agent_id: Optional[int] = None

    model_config = {"from_attributes": True}


class SettingsIn(BaseModel):
    auto_create_assets: Optional[bool] = None
    default_asset_type_id: Optional[int] = None


class SettingsOut(BaseModel):
    auto_create_assets: bool
    default_asset_type_id: Optional[int] = None
    asset_type_name: Optional[str] = None
    capacity_left: Optional[int] = None
    unlimited: bool = False


class LinkIn(BaseModel):
    asset_id: Optional[int] = None


class RevokeIn(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=500)


class AgentError(BaseModel):
    detail: str
    agent: Optional[Dict[str, Any]] = None
