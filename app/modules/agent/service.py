"""
What an agent enrolment and report do.

An enrolment token is spent once and turns into an agent with its own Ed25519
key. A report is then applied to the inventory: the machine is matched to an
asset (the same order the VMware sync uses - product uuid, then MAC, address and
hostname), the fields the machine itself knows are refreshed, and its listening
ports replace the agent-sourced ones of that asset.

The agent is trusted because it proved possession of the key it was given at
enrolment, so a reported machine needs no approval - but it still counts against
the license, and a machine that does not fit is left unlinked with a reason
rather than dropped or forced in.
"""
import logging
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.asset_entitlement import AssetLimitExceeded, check_asset_capacity, remaining_capacity
from app.models.agent import Agent, AgentEnrollmentToken, AgentSettings
from app.models.asset import Asset
from app.models.asset_types import AssetType
from app.models.enums import StatusEnum
from app.models.risk import AssetOpenPort
from app.modules.agent import auth

logger = logging.getLogger(__name__)

TOKEN_LIFETIME_HOURS = 24

# Same points the discovery import uses, so an agent-found port weighs the same
# in the exposure factor as the same port found by a scan.
SEVERITY_SCORE = {"low": 1, "medium": 3, "high": 5, "critical": 10}


class EnrollmentError(Exception):
    """The token is wrong, spent or expired."""


class AgentRevoked(Exception):
    """The agent was revoked; its signature is not accepted."""


class AgentService:

    # ==========================================
    # Enrolment tokens
    # ==========================================

    @staticmethod
    def create_token(db: Session, user_id: Optional[int], label: Optional[str],
                     hours: int = TOKEN_LIFETIME_HOURS) -> Dict[str, Any]:
        """Create a token and return it once - only its hash is stored."""
        token = auth.new_enrollment_token()
        row = AgentEnrollmentToken(
            token_hash=auth.hash_token(token),
            label=(label or "")[:200] or None,
            created_by=user_id,
            expires_at=datetime.utcnow() + timedelta(hours=max(1, min(hours, 24 * 30))),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return {"id": row.id, "token": token, "expires_at": row.expires_at, "label": row.label}

    @staticmethod
    def list_tokens(db: Session) -> List[AgentEnrollmentToken]:
        return db.query(AgentEnrollmentToken).order_by(AgentEnrollmentToken.created_at.desc()).all()

    @staticmethod
    def delete_token(db: Session, token_id: int) -> bool:
        row = db.query(AgentEnrollmentToken).filter(AgentEnrollmentToken.id == token_id).first()
        if row is None:
            return False
        db.delete(row)
        db.commit()
        return True

    # ==========================================
    # Enrolment
    # ==========================================

    @staticmethod
    def enrollment_token(db: Session, token: str, *, for_update: bool = False) -> AgentEnrollmentToken:
        query = db.query(AgentEnrollmentToken).filter(
            AgentEnrollmentToken.token_hash == auth.hash_token(token))
        row = (query.with_for_update() if for_update else query).first()
        if row is None:
            raise EnrollmentError("This enrolment token is not valid")
        if row.used_at is not None:
            raise EnrollmentError("This enrolment token was already used")
        if row.expires_at and row.expires_at < datetime.utcnow():
            raise EnrollmentError("This enrolment token has expired")
        return row

    @staticmethod
    def enroll(db: Session, token: str, payload: Dict[str, Any],
               user_id: Optional[int] = None) -> Dict[str, Any]:
        """Spend a token: create the agent and hand it its key, once."""
        row = AgentService.enrollment_token(db, token, for_update=True)
        private_b64, public_b64 = auth.new_keypair()
        name = (payload.get("name") or payload.get("hostname") or "agent")[:200]
        agent = Agent(
            agent_uid=_uuid(),
            name=name,
            public_key=public_b64,
            key_fingerprint=auth.fingerprint(public_b64),
            status="active",
            version=(payload.get("version") or "")[:40] or None,
            hostname=(payload.get("hostname") or "")[:255] or None,
            os_name=(payload.get("os_name") or "")[:200] or None,
            os_family=(payload.get("os_family") or "")[:40] or None,
            kernel=(payload.get("kernel") or "")[:200] or None,
            arch=(payload.get("arch") or "")[:40] or None,
            bios_uuid=(payload.get("bios_uuid") or "")[:64] or None,
            mac_addresses=_join(payload.get("mac_addresses")),
            ip_addresses=_join(payload.get("ip_addresses")),
            enrolled_at=datetime.utcnow(),
            enrolled_by=user_id,
            token_id=row.id,
        )
        db.add(agent)
        db.flush()

        row.used_at = datetime.utcnow()
        row.used_by_agent_id = agent.id

        # Match at enrolment when the machine already says enough to be found, so
        # the first report does not have to be the one that links it.
        AgentService._link_to_asset(db, agent, create_if_missing=True)
        db.commit()
        db.refresh(agent)

        return {
            "agent_uid": agent.agent_uid,
            "private_key": private_b64,
            "fingerprint": agent.key_fingerprint,
            "asset_id": agent.asset_id,
        }

    # ==========================================
    # Authentication
    # ==========================================

    @staticmethod
    def authenticate(db: Session, agent_uid: str, timestamp: str, signature: str,
                     method: str, path: str, body: bytes) -> Agent:
        agent = db.query(Agent).filter(Agent.agent_uid == agent_uid).first()
        if agent is None:
            raise EnrollmentError("Unknown agent")
        if agent.status != "active":
            raise AgentRevoked("This agent was revoked")
        if not auth.verify(agent.public_key, timestamp, method, path, body, signature):
            raise EnrollmentError("The signature is not valid for this request")
        return agent

    # ==========================================
    # Reports
    # ==========================================

    @staticmethod
    def ingest(db: Session, agent: Agent, report: Dict[str, Any]) -> Dict[str, Any]:
        """Apply a report: refresh the machine's own fields, its ports and its link."""
        now = datetime.utcnow()
        agent.last_seen_at = now
        agent.last_report_at = now

        for field in ("version", "hostname", "os_name", "os_family", "kernel", "arch"):
            value = report.get(field)
            if value:
                setattr(agent, field, str(value)[:200])
        if report.get("bios_uuid"):
            agent.bios_uuid = str(report["bios_uuid"])[:64]
        agent.mac_addresses = _join(report.get("mac_addresses")) or agent.mac_addresses
        agent.ip_addresses = _join(report.get("ip_addresses")) or agent.ip_addresses
        for field in ("cpu_count", "memory_mb", "disk_gb", "uptime_seconds"):
            if report.get(field) is not None:
                setattr(agent, field, _int(report[field]))
        for field in ("cpu_percent", "memory_percent", "disk_percent"):
            if report.get(field) is not None:
                setattr(agent, field, _int(report[field]))

        linked = AgentService._link_to_asset(db, agent, create_if_missing=False)
        if linked is None and agent.asset_id is None:
            # Not in the inventory and not allowed to add it: try once more, this
            # time creating when the settings say so.
            AgentService._link_to_asset(db, agent, create_if_missing=True)

        if agent.asset_id:
            asset = db.query(Asset).filter(Asset.id == agent.asset_id).first()
            if asset is not None:
                AgentService._refresh_asset(asset, agent)
                AgentService._sync_ports(db, asset, report.get("ports") or [])

        db.commit()
        return {
            "asset_id": agent.asset_id,
            "linked": agent.asset_id is not None,
            "ports": len(report.get("ports") or []),
        }

    @staticmethod
    def _link_to_asset(db: Session, agent: Agent, create_if_missing: bool) -> Optional[Asset]:
        """Find (or, when the settings allow, create) the asset this machine is."""
        if agent.asset_id:
            asset = db.query(Asset).filter(Asset.id == agent.asset_id).first()
            if asset is not None:
                return asset

        asset = AgentService._match(db, agent)
        if asset is not None:
            agent.asset_id = asset.id
            if agent.bios_uuid and not asset.vm_bios_uuid:
                asset.vm_bios_uuid = agent.bios_uuid
            return asset

        if not create_if_missing:
            return None
        settings = AgentService.get_settings(db)
        if not settings.auto_create_assets or not settings.default_asset_type_id:
            return None
        try:
            check_asset_capacity(db)
        except AssetLimitExceeded as exc:
            logger.warning("[Agent] %s not added to the inventory: %s", agent.name, exc)
            return None

        asset = Asset(
            asset_name=agent.name,
            asset_type_id=settings.default_asset_type_id,
            hostname=agent.hostname or agent.name,
            ip_address=(agent.ips[0] if agent.ips else None),
            mac_address=(agent.macs[0] if agent.macs else None),
            os_name=agent.os_name,
            vm_bios_uuid=agent.bios_uuid,
            status=StatusEnum.ACTIVE,
        )
        db.add(asset)
        db.flush()
        agent.asset_id = asset.id
        return asset

    @staticmethod
    def _match(db: Session, agent: Agent) -> Optional[Asset]:
        """Product uuid first, then MAC, address and hostname - the order the
        VMware sync uses, for the same reason: the uuid survives a rename, a new
        address and a move."""
        if agent.bios_uuid:
            found = db.query(Asset).filter(Asset.vm_bios_uuid == agent.bios_uuid).first()
            if found is not None:
                return found
        for mac in agent.macs:
            found = db.query(Asset).filter(func.upper(Asset.mac_address) == mac.strip().upper()).first()
            if found is not None:
                return found
        for ip in agent.ips:
            found = db.query(Asset).filter(Asset.ip_address == ip.strip()).first()
            if found is not None:
                return found
        for label in (agent.hostname, agent.name):
            if not label:
                continue
            found = (db.query(Asset).filter(func.lower(Asset.hostname) == label.strip().lower()).first()
                     or db.query(Asset).filter(func.lower(Asset.asset_name) == label.strip().lower()).first())
            if found is not None:
                return found
        return None

    @staticmethod
    def _refresh_asset(asset: Asset, agent: Agent) -> None:
        """The fields the machine itself reports. Name, type, owner, location and
        risk stay as an operator set them."""
        asset.mac_address = (agent.macs[0] if agent.macs else asset.mac_address)
        asset.ip_address = (agent.ips[0] if agent.ips else asset.ip_address)
        asset.hostname = agent.hostname or asset.hostname
        asset.os_name = agent.os_name or asset.os_name
        if agent.bios_uuid and not asset.vm_bios_uuid:
            asset.vm_bios_uuid = agent.bios_uuid

    @staticmethod
    def _sync_ports(db: Session, asset: Asset, ports: List[Dict[str, Any]]) -> None:
        """The asset's agent-sourced ports become what the machine is listening on.

        Ports found by a scan or entered by hand are left alone: they are other
        evidence, and a machine cannot report a port a firewall closed anyway.
        """
        now = datetime.utcnow()
        seen = set()
        existing = {row.port: row for row in db.query(AssetOpenPort).filter(
            AssetOpenPort.asset_id == asset.id, AssetOpenPort.source == "agent").all()}

        for item in ports:
            try:
                number = int(item.get("port"))
            except (TypeError, ValueError):
                continue
            protocol = (item.get("protocol") or "tcp").lower()[:20]
            if protocol not in ("tcp", "udp"):
                protocol = "tcp"
            key = (number, protocol)
            if key in seen or not (0 < number < 65536):
                continue
            seen.add(key)
            severity = (item.get("severity") or "medium").lower()
            if severity not in SEVERITY_SCORE:
                severity = "medium"
            row = existing.get(number)
            if row is not None and (row.protocol or "").lower() != protocol:
                row = None
            if row is None:
                db.add(AssetOpenPort(
                    asset_id=asset.id,
                    ip_address=asset.ip_address or "",
                    port=number,
                    protocol=protocol,
                    service_name=(item.get("service") or None),
                    severity=severity,
                    severity_score=SEVERITY_SCORE[severity],
                    status="open",
                    source="agent",
                    first_seen_at=now,
                    last_seen_at=now,
                    is_approved=False,
                    is_included_in_risk=True,
                ))
            else:
                row.status = "open"
                row.last_seen_at = now
                if item.get("service"):
                    row.service_name = str(item["service"])[:100]

        # A port the machine no longer listens on is closed, not deleted: the
        # history of what was exposed is part of the record.
        for number, row in existing.items():
            if not any(key[0] == number for key in seen):
                row.status = "closed"
                row.last_seen_at = now

    # ==========================================
    # Listing and revoking
    # ==========================================

    @staticmethod
    def list_agents(db: Session) -> List[Agent]:
        return db.query(Agent).order_by(Agent.name).all()

    @staticmethod
    def get_agent(db: Session, agent_id: int) -> Optional[Agent]:
        return db.query(Agent).filter(Agent.id == agent_id).first()

    @staticmethod
    def revoke(db: Session, agent: Agent, user_id: Optional[int], reason: Optional[str] = None) -> None:
        agent.status = "revoked"
        agent.revoked_at = datetime.utcnow()
        agent.revoked_by = user_id
        agent.revoke_reason = (reason or "")[:500] or None
        db.commit()

    @staticmethod
    def delete(db: Session, agent: Agent) -> None:
        """Remove the agent; the asset it linked to stays."""
        db.delete(agent)
        db.commit()

    @staticmethod
    def link(db: Session, agent: Agent, asset_id: Optional[int]) -> Agent:
        """Point an agent at an asset by hand (the machine was not recognised)."""
        if asset_id is None:
            agent.asset_id = None
        else:
            asset = db.query(Asset).filter(Asset.id == asset_id).first()
            if asset is None:
                raise ValueError("Asset not found")
            agent.asset_id = asset.id
            if agent.bios_uuid and not asset.vm_bios_uuid:
                asset.vm_bios_uuid = agent.bios_uuid
        db.commit()
        return agent

    # ==========================================
    # Settings
    # ==========================================

    @staticmethod
    def get_settings(db: Session) -> AgentSettings:
        row = db.query(AgentSettings).first()
        if row is None:
            row = AgentSettings(auto_create_assets=False)
            db.add(row)
            db.commit()
            db.refresh(row)
        return row

    @staticmethod
    def update_settings(db: Session, auto_create_assets: Optional[bool],
                        default_asset_type_id: Optional[int]) -> AgentSettings:
        row = AgentService.get_settings(db)
        if auto_create_assets is not None:
            row.auto_create_assets = bool(auto_create_assets)
        if default_asset_type_id is not None:
            if default_asset_type_id == 0:
                row.default_asset_type_id = None
            else:
                if db.query(AssetType).filter(AssetType.id == default_asset_type_id).first() is None:
                    raise ValueError("Asset type not found")
                row.default_asset_type_id = default_asset_type_id
        db.commit()
        db.refresh(row)
        return row

    @staticmethod
    def capacity_left(db: Session) -> Optional[int]:
        return remaining_capacity(db)


def _uuid() -> str:
    import uuid
    return str(uuid.uuid4())


def _join(values) -> Optional[str]:
    if not values:
        return None
    items = [str(v).strip() for v in values if str(v).strip()]
    return ",".join(items)[:2000] or None


def _int(value) -> Optional[int]:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None
