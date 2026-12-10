"""
The inventory agent's endpoints.

Two halves:

* `/api/agent/enroll`, `/report`, `/ping` are called by the agent itself. They
  have no user session: an enrolled agent signs each request with its own key
  (app/modules/agent/auth.py), which is the whole of its authentication.
* Everything else manages the agents, the enrolment tokens and the settings, and
  needs the `agent` module's permission like any other page.
"""
import logging
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from sqlalchemy.orm import Session

from app.core.asset_entitlement import AssetLimitExceeded, entitlement
from app.core.database import get_db
from app.core.dependencies import require_permission
from app.middleware.body_limit import AGENT_BODY_LIMIT
from app.models import User
from app.models.agent import Agent
from app.models.asset import Asset
from app.models.asset_types import AssetType
from app.modules.agent import auth
from app.modules.agent.schemas import (
    AgentOut,
    EnrollIn,
    EnrollmentTokenIn,
    EnrollOut,
    LinkIn,
    PingOut,
    ReportIn,
    ReportOut,
    RevokeIn,
    SettingsIn,
    SettingsOut,
    TokenCreated,
    TokenIn,
    TokenOut,
)
from app.modules.agent.service import AgentRevoked, AgentService, EnrollmentError
from app.modules.asset_scope.enforcement import is_limited, require_asset_in_scope, scoped_asset_ids
from app.modules.asset_scope.org_only import require_unlimited

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/agent", tags=["Agent"])

# A fallback for callers that mount the router without the application middleware.
MAX_BODY_BYTES = AGENT_BODY_LIMIT

# An agent that has not reported for this long is shown as silent: three missed
# reports at the usual five-minute interval.
STALE_MINUTES = 15


async def _signed_agent(request: Request, db: Session = Depends(get_db),
                        agent_id: Optional[str] = Header(default=None, alias=auth.AGENT_HEADER),
                        timestamp: Optional[str] = Header(default=None, alias=auth.TIMESTAMP_HEADER),
                        signature: Optional[str] = Header(default=None, alias=auth.SIGNATURE_HEADER),
                        ) -> Agent:
    """The dependency that stands in for a user session on the agent's own endpoints."""
    if not agent_id or not timestamp or not signature:
        raise HTTPException(status_code=401, detail="This endpoint needs a signed agent request")
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Report too large")
    try:
        return AgentService.authenticate(db, agent_id, timestamp, signature,
                                         request.method, request.url.path, body)
    except AgentRevoked as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except EnrollmentError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


# ==========================================
# The agent itself
# ==========================================

@router.post("/enroll/check", status_code=204)
async def check_enrollment(request: Request, db: Session = Depends(get_db)):
    """Verify the installer can reach this appliance without spending its token."""
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Request too large")
    try:
        payload = EnrollmentTokenIn.model_validate_json(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Malformed enrolment check") from exc
    try:
        AgentService.enrollment_token(db, payload.token)
    except EnrollmentError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    return Response(status_code=204, headers={"X-NGCorion-Agent-Setup": "1"})


@router.post("/enroll", response_model=EnrollOut)
async def enroll(request: Request, db: Session = Depends(get_db)):
    """Spend an enrolment token and receive this machine's key.

    No signature: the token is the credential, and this is the one call that
    cannot be signed because the key does not exist yet.
    """
    body = await request.body()
    if len(body) > MAX_BODY_BYTES:
        raise HTTPException(status_code=413, detail="Request too large")
    try:
        payload = EnrollIn.model_validate_json(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Malformed enrolment request") from exc
    try:
        result = AgentService.enroll(db, payload.token, payload.model_dump(), user_id=None)
    except EnrollmentError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    return EnrollOut(**result)


@router.post("/report", response_model=ReportOut)
async def report(request: Request, db: Session = Depends(get_db),
                 agent: Agent = Depends(_signed_agent)):
    """The machine's current facts and listening ports."""
    body = await request.body()
    try:
        payload = ReportIn.model_validate_json(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Malformed report") from exc
    try:
        result = AgentService.ingest(db, agent, payload.model_dump())
    except AssetLimitExceeded as exc:
        raise HTTPException(status_code=403, detail=str(exc),
                            headers={"X-Asset-Limit": "true"}) from exc
    return ReportOut(**result)


@router.get("/ping", response_model=PingOut)
def ping(agent: Agent = Depends(_signed_agent)):
    """A signed heartbeat: proves the key still works without sending a report."""
    return PingOut(server_time=datetime.utcnow())


# ==========================================
# Managing the agents
# ==========================================

def _agent_in_scope(db: Session, current_user: User, agent_id: int) -> Agent:
    agent = AgentService.get_agent(db, agent_id)
    ids = scoped_asset_ids(db, current_user)
    if agent is None or (ids is not None and agent.asset_id not in ids):
        raise HTTPException(status_code=404, detail="Agent not found")
    return agent


@router.get("/agents", response_model=List[AgentOut])
def list_agents(db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("agent", "read"))):
    rows = AgentService.list_agents(db)
    ids = scoped_asset_ids(db, current_user)
    if ids is not None:
        # An agent that is not linked to an asset cannot be attributed to a scope.
        allowed = set(ids)
        rows = [r for r in rows if r.asset_id in allowed]
    names = {a.id: a.asset_name for a in
             db.query(Asset).filter(Asset.id.in_([r.asset_id for r in rows if r.asset_id])).all()} \
        if any(r.asset_id for r in rows) else {}
    now = datetime.utcnow()
    out = []
    for row in rows:
        item = AgentOut.model_validate(row)
        item.asset_name = names.get(row.asset_id)
        # One clock decides what "silent" means, and it is the server's: the
        # screen must not depend on the browser's time or timezone.
        item.stale = (row.status == "active"
                      and (row.last_seen_at is None
                           or now - row.last_seen_at > timedelta(minutes=STALE_MINUTES)))
        out.append(item)
    return out


@router.post("/agents/{agent_id}/revoke", response_model=AgentOut)
def revoke_agent(agent_id: int, data: RevokeIn, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("agent", "write"))):
    agent = _agent_in_scope(db, current_user, agent_id)
    AgentService.revoke(db, agent, current_user.id, data.reason)
    db.refresh(agent)
    return AgentOut.model_validate(agent)


@router.delete("/agents/{agent_id}", status_code=204)
def delete_agent(agent_id: int, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("agent", "delete"))):
    agent = _agent_in_scope(db, current_user, agent_id)
    AgentService.delete(db, agent)


@router.post("/agents/{agent_id}/link", response_model=AgentOut)
def link_agent(agent_id: int, data: LinkIn, db: Session = Depends(get_db),
               current_user: User = Depends(require_permission("agent", "write"))):
    """Point an agent at an asset by hand, for a machine the matching missed."""
    agent = _agent_in_scope(db, current_user, agent_id)
    if data.asset_id is None and is_limited(current_user):
        raise HTTPException(status_code=403, detail="A limited operator cannot unlink an agent")
    require_asset_in_scope(db, current_user, data.asset_id)
    try:
        AgentService.link(db, agent, data.asset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    db.refresh(agent)
    return AgentOut.model_validate(agent)


# ==========================================
# Enrolment tokens
# ==========================================

# These tokens are not bound to an asset or network grant.
@router.get("/tokens", response_model=List[TokenOut], dependencies=[Depends(require_unlimited)])
def list_tokens(db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("agent", "write"))):
    return [TokenOut.model_validate(t) for t in AgentService.list_tokens(db)]


@router.post("/tokens", response_model=TokenCreated, status_code=201, dependencies=[Depends(require_unlimited)])
def create_token(data: TokenIn, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("agent", "write"))):
    """A token to hand to one installer. It is shown here and never again."""
    return TokenCreated(**AgentService.create_token(db, current_user.id, data.label, data.hours))


@router.delete("/tokens/{token_id}", status_code=204, dependencies=[Depends(require_unlimited)])
def delete_token(token_id: int, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("agent", "write"))):
    if not AgentService.delete_token(db, token_id):
        raise HTTPException(status_code=404, detail="Token not found")


# ==========================================
# Settings
# ==========================================

def _settings_out(db: Session) -> SettingsOut:
    row = AgentService.get_settings(db)
    asset_type = (db.query(AssetType).filter(AssetType.id == row.default_asset_type_id).first()
                  if row.default_asset_type_id else None)
    licensed, limit = entitlement()
    return SettingsOut(
        auto_create_assets=row.auto_create_assets,
        default_asset_type_id=row.default_asset_type_id,
        asset_type_name=asset_type.type_name if asset_type else None,
        capacity_left=AgentService.capacity_left(db),
        unlimited=licensed and limit is None,
    )


@router.get("/settings", response_model=SettingsOut, dependencies=[Depends(require_unlimited)])
def get_settings(db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("agent", "read"))):
    return _settings_out(db)


@router.put("/settings", response_model=SettingsOut, dependencies=[Depends(require_unlimited)])
def update_settings(data: SettingsIn, db: Session = Depends(get_db),
                    current_user: User = Depends(require_permission("agent", "write"))):
    try:
        AgentService.update_settings(db, data.auto_create_assets, data.default_asset_type_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _settings_out(db)


# --------------------------------------------------------------------------- #
#  The agent binary itself                                                    #
# --------------------------------------------------------------------------- #

@router.get("/downloads")
def list_downloads(current_user: User = Depends(require_permission("agent", "read"))):
    """Which agent binaries this installation can hand out.

    A source checkout before a build answers with an empty list rather than an error: the page says
    the agent can be built from source, which is what the README already promises.
    """
    from app.modules.agent import binaries

    return {
        "platforms": [
            {"platform": platform, "filename": binaries.PLATFORMS[platform],
             "sha256": binaries.sha256_of(binaries.binary_path(platform))}
            for platform in binaries.available_platforms()
        ]
    }


@router.get("/download/{platform}")
def download_agent(platform: str,
                   current_user: User = Depends(require_permission("agent", "read"))):
    """Serve the agent binary so a customer never needs Go or this repository's CI artifacts.

    Offline sites matter here: the appliance is often the only reachable host, so the binary has to
    come from it rather than from a release page.
    """
    from fastapi.responses import FileResponse

    from app.modules.agent import binaries

    path = binaries.binary_path(platform)
    if path is None:
        raise HTTPException(
            status_code=404,
            detail=f"This installation does not carry an agent for '{platform}'. "
                   f"Build it from agent/ (see agent/README.md).",
        )
    filename = binaries.PLATFORMS[platform]
    return FileResponse(
        path, media_type="application/octet-stream", filename=filename,
        headers={"X-Checksum-SHA256": binaries.sha256_of(path)},
    )
