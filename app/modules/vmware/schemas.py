"""
Request and response shapes of the VMware inventory sync.
"""
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


class ConnectionIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    kind: str = Field(default="vcenter", description="vcenter or esxi")
    address: str = Field(min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    username: str = Field(min_length=1, max_length=200)
    password: Optional[str] = Field(default=None, description="Required when creating")
    verify_tls: bool = False
    enabled: bool = True
    sync_interval_minutes: int = Field(default=60, ge=0, le=10080,
                                       description="0 = sync only by hand")
    auto_approve: bool = False
    create_host_assets: bool = False
    default_asset_type_id: Optional[int] = None
    host_asset_type_id: Optional[int] = None


class ConnectionUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    kind: Optional[str] = None
    address: Optional[str] = Field(default=None, min_length=1, max_length=255)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    username: Optional[str] = Field(default=None, min_length=1, max_length=200)
    password: Optional[str] = Field(default=None, description="Only to replace it")
    verify_tls: Optional[bool] = None
    enabled: Optional[bool] = None
    sync_interval_minutes: Optional[int] = Field(default=None, ge=0, le=10080)
    auto_approve: Optional[bool] = None
    create_host_assets: Optional[bool] = None
    default_asset_type_id: Optional[int] = None
    host_asset_type_id: Optional[int] = None


class ConnectionOut(BaseModel):
    id: int
    name: str
    kind: str
    address: str
    port: int
    username: str
    verify_tls: bool
    tls_fingerprint: Optional[str] = None
    enabled: bool
    sync_interval_minutes: int
    auto_approve: bool
    create_host_assets: bool
    default_asset_type_id: Optional[int] = None
    host_asset_type_id: Optional[int] = None
    last_sync_at: Optional[datetime] = None
    last_sync_status: Optional[str] = None
    last_error: Optional[str] = None
    last_sync_seconds: Optional[int] = None
    last_sync_found: Optional[int] = None
    pending_count: int = 0
    syncing: bool = Field(default=False, description="A worker is syncing this connection now")

    model_config = {"from_attributes": True}


class ConnectionTest(BaseModel):
    """What a "test connection" reads: the server's own words about itself."""
    ok: bool
    product: Optional[str] = None
    version: Optional[str] = None
    reason: Optional[str] = None


class SyncResult(BaseModel):
    connection_id: int
    found: int
    matched: int
    queued: int
    added: int
    skipped: int
    missing: int
    hosts_created: int
    hosts_unresolved: int
    templates_skipped: int = 0
    version: Optional[str] = None


class SyncBlockedOut(BaseModel):
    """The sync did not run: nothing was written, and `reason` says why."""
    blocked: bool = True
    reason: str


class PendingVmOut(BaseModel):
    id: int
    connection_id: int
    connection_name: Optional[str] = None
    vm_moid: str
    name: str
    bios_uuid: Optional[str] = None
    instance_uuid: Optional[str] = None
    power_state: Optional[str] = None
    guest_os: Optional[str] = None
    guest_hostname: Optional[str] = None
    primary_ip: Optional[str] = None
    mac_address: Optional[str] = None
    host_name: Optional[str] = None
    host_moid: Optional[str] = None
    host_asset_id: Optional[int] = None
    cluster_name: Optional[str] = None
    datacenter: Optional[str] = None
    folder_path: Optional[str] = None
    host_asset_name: Optional[str] = None
    num_cpu: Optional[int] = None
    memory_mb: Optional[int] = None
    status: str
    asset_id: Optional[int] = None
    decision_note: Optional[str] = None
    decided_at: Optional[datetime] = None
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    data: Optional[Dict[str, Any]] = None

    model_config = {"from_attributes": True}

    @field_validator("data", mode="before")
    @classmethod
    def _snapshot_is_text(cls, value):
        """The column holds the collector's JSON snapshot as text; the queue shows
        it as an object. A row written before this parser existed, or by hand,
        must not take the whole queue down with it."""
        if isinstance(value, (str, bytes, bytearray)):
            try:
                return json.loads(value)
            except ValueError:
                return None
        return value


class ApprovalIn(BaseModel):
    asset_type_id: Optional[int] = Field(default=None,
                                         description="Defaults to the connection's asset type")
    host_asset_id: Optional[int] = Field(default=None,
                                         description="The server it runs on; defaults to the "
                                                     "host resolved during the sync")


class RejectIn(BaseModel):
    note: Optional[str] = Field(default=None, max_length=500)


class BulkApproveIn(BaseModel):
    ids: List[int]
    asset_type_id: Optional[int] = None


class BulkApproveOut(BaseModel):
    approved: int
    failed: List[Dict[str, Any]] = []


class PendingCount(BaseModel):
    pending: int
    gone: int


class FacetCount(BaseModel):
    """One value of a filter, with how many rows carry it."""
    value: str
    count: int


class QueueFacets(BaseModel):
    """What the queue's filter dropdowns offer, counted from the rows that are
    actually in the queue - not from every folder the connection has."""
    clusters: List[FacetCount] = []
    datacenters: List[FacetCount] = []
    folders: List[FacetCount] = []
    power_states: List[FacetCount] = []
