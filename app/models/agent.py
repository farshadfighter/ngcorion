"""
The inventory agent: the machines that report what they are from the inside.

An agent is enrolled once with a one-time token and keeps an Ed25519 key; every
request it makes is signed with that key, so the server knows which machine is
speaking without trusting a header or a TLS terminator. See
app/modules/agent/auth.py for the signature and app/modules/agent/service.py for
what a report does to the inventory.
"""
from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text

from app.core.database import Base


class Agent(Base):
    """One enrolled machine."""

    __tablename__ = "agents"

    id = Column(Integer, primary_key=True, index=True)
    agent_uid = Column(String(36), nullable=False, unique=True, index=True,
                       comment="Identity the agent sends in X-Agent-Id")
    name = Column(String(200), nullable=False)
    asset_id = Column(Integer, ForeignKey("asset_inventory.id", ondelete="SET NULL"),
                      nullable=True, index=True,
                      comment="The inventory asset this machine is; NULL until it is matched")

    public_key = Column(Text, nullable=False, comment="Raw Ed25519 public key, base64")
    key_fingerprint = Column(String(64), nullable=False, unique=True, index=True,
                             comment="SHA-256 of the raw key, hex - what the screen shows")

    status = Column(String(20), nullable=False, default="active", server_default="active",
                    index=True, comment="active | revoked")

    # What the last report said about the machine itself.
    version = Column(String(40), nullable=True, comment="Agent version")
    hostname = Column(String(255), nullable=True)
    os_name = Column(String(200), nullable=True)
    os_family = Column(String(40), nullable=True, comment="linux | windows")
    kernel = Column(String(200), nullable=True)
    arch = Column(String(40), nullable=True)
    bios_uuid = Column(String(64), nullable=True, index=True,
                       comment="The machine's product uuid - the same identifier vCenter reports")
    mac_addresses = Column(Text, nullable=True, comment="Comma-separated")
    ip_addresses = Column(Text, nullable=True, comment="Comma-separated")
    cpu_count = Column(Integer, nullable=True)
    memory_mb = Column(Integer, nullable=True)
    disk_gb = Column(Integer, nullable=True)
    cpu_percent = Column(Integer, nullable=True)
    memory_percent = Column(Integer, nullable=True)
    disk_percent = Column(Integer, nullable=True)
    uptime_seconds = Column(Integer, nullable=True)

    enrolled_at = Column(DateTime, default=datetime.utcnow)
    enrolled_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    token_id = Column(Integer, ForeignKey("agent_enrollment_tokens.id", ondelete="SET NULL"),
                      nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    last_report_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    revoke_reason = Column(String(500), nullable=True)

    @property
    def macs(self) -> list:
        return [m for m in (self.mac_addresses or "").split(",") if m]

    @property
    def ips(self) -> list:
        return [i for i in (self.ip_addresses or "").split(",") if i]


class AgentEnrollmentToken(Base):
    """A one-time token an installer uses to enrol a machine.

    Only the hash is stored: the token itself is shown once, when it is created.
    """

    __tablename__ = "agent_enrollment_tokens"

    id = Column(Integer, primary_key=True, index=True)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    label = Column(String(200), nullable=True, comment="Where this token goes, for the operator")
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    used_by_agent_id = Column(Integer, ForeignKey("agents.id", ondelete="SET NULL"), nullable=True)


class AgentSettings(Base):
    """The one row of agent-wide settings: what an agent-discovered machine
    becomes when it is not in the inventory yet."""

    __tablename__ = "agent_settings"

    id = Column(Integer, primary_key=True)
    auto_create_assets = Column(Boolean, nullable=False, default=False, server_default="false",
                                comment="Add a machine an agent reports without asking")
    default_asset_type_id = Column(Integer, ForeignKey("asset_types.id", ondelete="RESTRICT"),
                                   nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
