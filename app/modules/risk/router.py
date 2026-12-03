"""
Risk & Exposure Intelligence API Router

All routes require JWT authentication. Access is governed by the RISK
module permission (read/write/delete), matching the codebase-wide
require_permission(module, type) pattern:
  view/export endpoints  -> RISK read
  calculate/edit/create  -> RISK write
  zone delete            -> RISK delete
Admins bypass permission checks as everywhere else.
"""
import csv
from app.utils.excel_utils import neutralize_formula
import io
import logging
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, text
from sqlalchemy.orm import Session, joinedload

from app.core.database import SessionLocal, get_db
from app.core.dependencies import require_permission
from app.models import User, log_action, log_asset_updated
from app.models.asset import Asset
from app.models.asset_zone import find_zone
from app.models.audit import AuditResult, AuditSession, CheckStatus
from app.models.hardening import HardeningAction
from app.models.enums import ConfidentialityLevelEnum
from app.models.risk import (
    AssetOpenPort,
    AssetRiskHistory,
    AssetRiskProfile,
    AssetRiskScore,
    RiskSetting,
    RiskZone,
)
from .levels import (
    DEFAULT_THRESHOLDS,
    RISK_LEVELS,
    THRESHOLD_KEYS,
)
from .schemas import (
    CRITICALITY_LEVELS,
    PORT_SEVERITIES,
    PortUpdateRequest,
    ProfileUpdateRequest,
    ZoneCreateRequest,
    ZoneUpdateRequest,
)
from .service import (
    DEFAULT_SETTINGS,
    recalculate_all,
    risk_calculation_service,
)

logger = logging.getLogger(__name__)

router = APIRouter()

# The factor weights of the current formula; must keep summing to 100.
WEIGHT_KEYS = (
    "criticality_weight",     # AC
    "asset_risk_weight",      # AR
    "zone_weight",            # AZ
    "open_port_weight",       # OP
    "audit_weight",           # AF
    "hardening_weight",       # HF
    "vulnerability_weight",   # CV (known vulnerabilities, from the CVE module)
)

# Ordered low-to-high; each is the *inclusive* lower bound of the band it NAMES
# and they must stay strictly ascending so the bands never overlap (spec
# section 10): <=20 informational | 21-40 low | 41-60 medium | 61-80 high |
# >=81 critical.
#
# Imported from app/modules/risk/levels.py rather than restated here: the keys
# previously meant one thing in the calculation service and another in the rows
# risk_settings actually held, which is how one score ended up with two levels.
# `informational` is the floor and has no configurable bound, so there are
# four keys for five bands.

SORTABLE_COLUMNS = {
    "final_risk_score": AssetRiskScore.final_risk_score,
    "risk_level": AssetRiskScore.risk_level,
    "criticality_score": AssetRiskScore.criticality_score,
    "asset_risk_score": AssetRiskScore.asset_risk_score,
    "zone_score": AssetRiskScore.zone_score,
    "open_port_score": AssetRiskScore.open_port_score,
    "audit_risk_score": AssetRiskScore.audit_risk_score,
    "hardening_fix_score": AssetRiskScore.hardening_fix_score,
    "open_ports_count": AssetRiskScore.open_ports_count,
    "calculated_at": AssetRiskScore.calculated_at,
    "asset_name": Asset.asset_name,
}


# ======================================================================
# Helpers
# ======================================================================

def _num(value):
    """Numeric/Decimal column value -> float (None-safe) for JSON."""
    return float(value) if value is not None else None


def _dt(value):
    return value.isoformat() if value is not None else None


def _score_to_dict(score: AssetRiskScore) -> dict:
    return {
        "asset_id": score.asset_id,
        "criticality_level": score.criticality_level,
        "criticality_score": _num(score.criticality_score),
        "criticality_weight": _num(score.criticality_weight),
        "criticality_contribution": _num(score.criticality_contribution),
        "asset_risk_level": score.asset_risk_level,
        "asset_risk_score": _num(score.asset_risk_score),
        "asset_risk_weight": _num(score.asset_risk_weight),
        "asset_risk_contribution": _num(score.asset_risk_contribution),
        "zone_id": score.zone_id,
        "zone_name": score.zone_name,
        "zone_score": _num(score.zone_score),
        "zone_weight": _num(score.zone_weight),
        "zone_contribution": _num(score.zone_contribution),
        "open_port_raw_score": _num(score.open_port_raw_score),
        "open_port_score": _num(score.open_port_score),
        "open_port_weight": _num(score.open_port_weight),
        "open_port_contribution": _num(score.open_port_contribution),
        "audit_failed_weight": _num(score.audit_failed_weight),
        "audit_applicable_weight": _num(score.audit_applicable_weight),
        "audit_risk_score": _num(score.audit_risk_score),
        "audit_weight": _num(score.audit_weight),
        "audit_contribution": _num(score.audit_contribution),
        "hardening_fix_raw_score": _num(score.hardening_fix_raw_score),
        "hardening_applicable_weight": _num(score.hardening_applicable_weight),
        "hardening_fix_score": _num(score.hardening_fix_score),
        "hardening_weight": _num(score.hardening_weight),
        "hardening_contribution": _num(score.hardening_contribution),
        "vulnerability_score": _num(score.vulnerability_score),
        "vulnerability_weight": _num(score.vulnerability_weight),
        "vulnerability_contribution": _num(score.vulnerability_contribution),
        "cve_findings_count": score.cve_findings_count,
        "cve_kev_count": score.cve_kev_count,
        "final_risk_score": _num(score.final_risk_score),
        "risk_level": score.risk_level,
        "critical_findings_count": score.critical_findings_count,
        "high_findings_count": score.high_findings_count,
        "medium_findings_count": score.medium_findings_count,
        "low_findings_count": score.low_findings_count,
        "open_ports_count": score.open_ports_count,
        "risky_ports_count": score.risky_ports_count,
        "resolved_by_hardening_count": score.resolved_by_hardening_count,
        "active_audit_findings_count": score.active_audit_findings_count,
        "hardening_fixes_found_count": score.hardening_fixes_found_count,
        "incomplete_data": score.incomplete_data,
        "incomplete_reasons": score.incomplete_reasons_json or [],
        "audit_id": score.audit_id,
        "calculated_at": _dt(score.calculated_at),
    }


def _port_to_dict(port: AssetOpenPort) -> dict:
    return {
        "id": port.id,
        "asset_id": port.asset_id,
        "ip_address": port.ip_address,
        "port": port.port,
        "protocol": port.protocol,
        "service_name": port.service_name,
        "severity": port.severity,
        "severity_score": port.severity_score,
        "status": port.status,
        "source": port.source,
        "first_seen_at": _dt(port.first_seen_at),
        "last_seen_at": _dt(port.last_seen_at),
        "is_approved": port.is_approved,
        "is_included_in_risk": port.is_included_in_risk,
        "exclusion_reason": port.exclusion_reason,
    }


def _zone_to_dict(zone: RiskZone) -> dict:
    return {
        "id": zone.id,
        "name": zone.name,
        "description": zone.description,
        "score": _num(zone.score),
        "place": zone.place,
        "place_in_effect": zone.place_in_effect,
        "status": zone.status,
        "created_at": _dt(zone.created_at),
        "updated_at": _dt(zone.updated_at),
    }


def _profile_to_dict(profile: AssetRiskProfile) -> dict:
    return {
        "asset_id": profile.asset_id,
        "criticality_level": profile.criticality_level,
        "criticality_score": _num(profile.criticality_score),
        "zone_id": profile.zone_id,
        "criticality_is_default": profile.criticality_is_default,
        "zone_is_default": profile.zone_is_default,
        "updated_at": _dt(profile.updated_at),
    }


def _history_to_dict(row: AssetRiskHistory) -> dict:
    return {
        "id": row.id,
        "asset_id": row.asset_id,
        "risk_score": _num(row.risk_score),
        "risk_level": row.risk_level,
        "criticality_score": _num(row.criticality_score),
        "asset_risk_score": _num(row.asset_risk_score),
        "zone_score": _num(row.zone_score),
        "open_port_score": _num(row.open_port_score),
        "audit_risk_score": _num(row.audit_risk_score),
        "hardening_fix_score": _num(row.hardening_fix_score),
        "criticality_contribution": _num(row.criticality_contribution),
        "asset_risk_contribution": _num(row.asset_risk_contribution),
        "zone_contribution": _num(row.zone_contribution),
        "open_port_contribution": _num(row.open_port_contribution),
        "audit_contribution": _num(row.audit_contribution),
        "hardening_contribution": _num(row.hardening_contribution),
        "audit_id": row.audit_id,
        "reason": row.reason,
        "calculated_at": _dt(row.calculated_at),
    }


def _get_asset_or_404(db: Session, asset_id: int, user: User) -> Asset:
    """The asset, or 404 - including when it is outside a limited operator's scope
    (app/modules/asset_scope), so existence is not leaked either."""
    from app.modules.asset_scope.enforcement import require_asset_in_scope
    require_asset_in_scope(db, user, asset_id)
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


def _hardening_impact(
    db: Session, asset_id: int, score: Optional[AssetRiskScore]
) -> dict:
    """What hardening changed since the audit the score reads.

    Before = just after that audit, now = today:
      findings   failed applicable controls: before, those failing now plus
                 those a change was run for (a fix that set its finding to
                 PASS - Linux, Windows, ... - or a FortiGate/Cisco finding
                 that still reads FAIL until a re-audit);
      audit risk the AF formula on those findings (weights by severity);
      risk score the last score recorded before the first change, and now.
    Risk acceptances, NOT_APPLICABLE/ERROR and excluded controls are left
    out as in the score. `hardened` is False when nothing ran since the
    audit; `last_hardened_at` then still says when the asset last was.
    """
    from app.modules.remediation.service import accepted_refs, audit_ref
    from app.modules.risk.service import risk_calculation_service as calc

    session_id = score.audit_id if score else None
    last_ever = (
        db.query(func.max(HardeningAction.executed_at))
        .filter(HardeningAction.asset_id == asset_id, HardeningAction.action_type != "preview")
        .scalar()
    )
    out = {
        "audit_session_id": session_id,
        "hardened": False,
        "last_hardened_at": _dt(last_ever),
        "changes": 0, "verified": 0, "failed": 0, "awaiting_reaudit": 0,
        "first_change_at": None, "last_change_at": None,
        "findings_before": None, "findings_now": None,
        "audit_risk_before": None, "audit_risk_now": None,
        "risk_before": None, "risk_before_level": None, "risk_before_at": None,
        "risk_now": _num(score.final_risk_score) if score else None,
        "risk_now_level": score.risk_level if score else None,
    }
    if session_id is None:
        return out
    actions = (
        db.query(HardeningAction)
        .filter(HardeningAction.audit_session_id == session_id,
                HardeningAction.action_type != "preview",
                HardeningAction.executed_at.isnot(None))
        .all()
    )
    if not actions:
        return out

    settings = calc._load_settings(db)
    accepted = accepted_refs(db, asset_id, "audit")
    acted = {a.audit_result_id for a in actions}
    verified = {a.audit_result_id for a in actions if a.status == "success" and a.verification_passed is True}
    applicable = weight_before = weight_now = 0.0
    before = now = awaiting = 0
    for r in db.query(AuditResult).filter(AuditResult.session_id == session_id):
        if r.status in (CheckStatus.NOT_APPLICABLE, CheckStatus.ERROR) or r.policy == "excluded":
            continue
        weight = calc._severity_weight(r.severity, settings)
        applicable += weight
        if accepted and audit_ref(r.check_number, r.vdom) in accepted:
            continue
        failing = r.status == CheckStatus.FAIL
        if failing:
            now += 1
            weight_now += weight
            if r.id in verified:
                awaiting += 1
        if failing or r.id in acted:
            before += 1
            weight_before += weight

    first = min(a.executed_at for a in actions)
    baseline = (
        db.query(AssetRiskHistory)
        .filter(AssetRiskHistory.asset_id == asset_id, AssetRiskHistory.calculated_at < first)
        .order_by(AssetRiskHistory.calculated_at.desc())
        .first()
    )
    out.update(
        hardened=True,
        changes=len(actions),
        verified=len(verified),
        failed=sum(1 for a in actions if a.status == "failed"),
        awaiting_reaudit=awaiting,
        first_change_at=_dt(first),
        last_change_at=_dt(max(a.executed_at for a in actions)),
        findings_before=before,
        findings_now=now,
        audit_risk_before=round(100.0 * weight_before / applicable, 2) if applicable else None,
        audit_risk_now=round(100.0 * weight_now / applicable, 2) if applicable else None,
        risk_before=_num(baseline.risk_score) if baseline else None,
        risk_before_level=baseline.risk_level if baseline else None,
        risk_before_at=_dt(baseline.calculated_at) if baseline else None,
    )
    return out


def _settings_dict(db: Session) -> Dict[str, Any]:
    """All risk settings as {key: typed value}."""
    out = {}
    for row in db.query(RiskSetting).order_by(RiskSetting.setting_key).all():
        raw = row.setting_value
        try:
            if row.value_type == "bool":
                out[row.setting_key] = str(raw).strip().lower() in ("true", "1", "yes")
            elif row.value_type == "int":
                out[row.setting_key] = int(float(raw))
            elif row.value_type == "float":
                out[row.setting_key] = float(raw)
            else:
                out[row.setting_key] = raw
        except (TypeError, ValueError) as e:
            # Fall back to the raw string so a single bad row never breaks
            # the settings page.
            logger.warning(
                f"[Risk] setting {row.setting_key} has unparseable "
                f"{row.value_type} value {raw!r}, returning it as text: {e}"
            )
            out[row.setting_key] = raw
    return out


def _criticality_score_for_level(db: Session, level: str) -> float:
    settings = _settings_dict(db)
    return float(
        settings.get(
            f"criticality_{level}_score",
            DEFAULT_SETTINGS[f"criticality_{level}_score"],
        )
    )


def _severity_score_for(db: Session, severity: str) -> int:
    """Points an open port of this severity contributes to OP (port scale)."""
    settings = _settings_dict(db)
    return int(
        settings.get(
            f"port_severity_{severity}_weight",
            DEFAULT_SETTINGS[f"port_severity_{severity}_weight"],
        )
    )


def _build_scores_query(
    db: Session,
    search: Optional[str],
    risk_level: Optional[str],
    criticality: Optional[str],
    zone_id: Optional[int],
    min_score: Optional[float],
    max_score: Optional[float],
    incomplete_data: Optional[bool],
):
    """Shared filter logic for the list and CSV export endpoints."""
    rank = (
        func.row_number()
        .over(order_by=AssetRiskScore.final_risk_score.desc())
        .label("rank")
    )
    query = (
        db.query(AssetRiskScore, Asset, rank)
        .join(Asset, Asset.id == AssetRiskScore.asset_id)
        # Eager-load asset_type so the list/export don't fire an N+1 per row.
        .options(joinedload(Asset.asset_type))
    )
    if search:
        pattern = f"%{search}%"
        query = query.filter(
            or_(
                Asset.asset_name.ilike(pattern),
                Asset.hostname.ilike(pattern),
                Asset.ip_address.ilike(pattern),
            )
        )
    if risk_level:
        query = query.filter(AssetRiskScore.risk_level == risk_level)
    if criticality:
        query = query.filter(AssetRiskScore.criticality_level == criticality)
    if zone_id is not None:
        query = query.filter(AssetRiskScore.zone_id == zone_id)
    if min_score is not None:
        query = query.filter(AssetRiskScore.final_risk_score >= min_score)
    if max_score is not None:
        query = query.filter(AssetRiskScore.final_risk_score <= max_score)
    if incomplete_data is not None:
        query = query.filter(AssetRiskScore.incomplete_data.is_(incomplete_data))
    return query


def _list_item(score: AssetRiskScore, asset: Asset, rank: int) -> dict:
    return {
        "rank": rank,
        "asset_id": asset.id,
        "asset_name": asset.asset_name,
        "hostname": asset.hostname,
        "ip_address": asset.ip_address,
        "vendor": asset.manufacturer,
        "product": asset.os_name,
        "model": asset.model,
        "os_version": asset.os_version,
        "asset_type": asset.asset_type.type_name if asset.asset_type else None,
        "confidentiality_level": (
            asset.confidentiality_level.value
            if asset.confidentiality_level else None
        ),
        "criticality_level": score.criticality_level,
        "criticality_score": _num(score.criticality_score),
        "asset_risk_level": score.asset_risk_level,
        "asset_risk_score": _num(score.asset_risk_score),
        "zone_name": score.zone_name,
        "zone_score": _num(score.zone_score),
        "open_ports_count": score.open_ports_count,
        "open_port_score": _num(score.open_port_score),
        "audit_risk_score": _num(score.audit_risk_score),
        "hardening_fix_score": _num(score.hardening_fix_score),
        "hardening_fixes_found_count": score.hardening_fixes_found_count,
        "active_audit_findings_count": score.active_audit_findings_count,
        # Severity breakdown of the active findings; the UI's "Audit Risk" tab
        # lists them per asset. Already loaded on `score`, so no extra query.
        "critical_findings_count": score.critical_findings_count,
        "high_findings_count": score.high_findings_count,
        "medium_findings_count": score.medium_findings_count,
        "low_findings_count": score.low_findings_count,
        "final_risk_score": _num(score.final_risk_score),
        "risk_level": score.risk_level,
        "incomplete_data": score.incomplete_data,
        "calculated_at": _dt(score.calculated_at),
    }


def _recalculate_zone_assets_background(zone_id: int):
    """Recalculate every asset assigned to a zone; runs with its own session."""
    db = SessionLocal()
    try:
        asset_ids = [
            row[0]
            for row in db.query(AssetRiskProfile.asset_id)
            .filter(AssetRiskProfile.zone_id == zone_id)
            .all()
        ]
        for asset_id in asset_ids:
            try:
                risk_calculation_service.calculate(
                    asset_id, db,
                    trigger_type="zone_updated",
                    trigger_reference_id=zone_id,
                )
            except Exception as e:
                # Per-asset errors never abort the zone-wide recalculation.
                logger.warning(
                    f"[Risk] zone {zone_id} recalculation failed for asset "
                    f"{asset_id}: {e}"
                )
                continue
    finally:
        db.close()


async def _recalculate_all_background(trigger_type: str = "bulk_recalculation"):
    """Bulk recalculation with its own session (request session is closed)."""
    db = SessionLocal()
    try:
        await recalculate_all(db, trigger_type=trigger_type)
    finally:
        db.close()


# ======================================================================
# Dashboard summary / trend
# ======================================================================

# Canonical high-to-low ordering for the risk-level breakdown, so the
# frontend always receives every level in a stable order (zero-filled).
# Derived from RISK_LEVELS so it can never fall out of step with what the
# engine emits: a level missing here is dropped from the response entirely
# (its count never reaches the dashboard), and one listed here that the engine
# never emits shows up as a permanent zero.
_RISK_LEVEL_ORDER = tuple(reversed(RISK_LEVELS))

# Map stored enum member name (e.g. 'PUBLIC') back to its lowercase API value.
_CONFIDENTIALITY_BY_NAME = {e.name: e.value for e in ConfidentialityLevelEnum}


@router.get("/summary")
def risk_summary(
    _current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """Aggregate risk metrics for the dashboard (SQL-side aggregation)."""
    totals_row = db.execute(text("""
        SELECT
            COUNT(*) AS total_assets,
            ROUND(AVG(final_risk_score), 2) AS risk_score_average,
            SUM(CASE WHEN incomplete_data = true THEN 1 ELSE 0 END) AS incomplete_assets,
            SUM(open_ports_count) AS open_ports_total,
            SUM(CASE WHEN active_audit_findings_count > 0 THEN 1 ELSE 0 END) AS non_conformity_assets,
            SUM(resolved_by_hardening_count) AS fixed_by_hardening_total
        FROM asset_risk_scores
    """)).mappings().first()

    totals = {
        "total_assets": int(totals_row["total_assets"] or 0),
        "risk_score_average": (
            float(totals_row["risk_score_average"])
            if totals_row["risk_score_average"] is not None else 0.0
        ),
        "incomplete_assets": int(totals_row["incomplete_assets"] or 0),
        "open_ports_total": int(totals_row["open_ports_total"] or 0),
        "non_conformity_assets": int(totals_row["non_conformity_assets"] or 0),
        "fixed_by_hardening_total": int(totals_row["fixed_by_hardening_total"] or 0),
    }

    level_counts = {
        row["risk_level"]: int(row["count"])
        for row in db.execute(text("""
            SELECT risk_level, COUNT(*) AS count
            FROM asset_risk_scores
            GROUP BY risk_level
            ORDER BY count DESC
        """)).mappings()
    }
    by_risk_level = [
        {"level": level, "count": level_counts.get(level, 0)}
        for level in _RISK_LEVEL_ORDER
    ]

    by_zone = [
        {
            "zone_id": row["zone_id"],
            "zone_name": row["zone_name"],
            "count": int(row["count"]),
        }
        for row in db.execute(text("""
            SELECT z.id AS zone_id, z.name AS zone_name, COUNT(*) AS count
            FROM asset_risk_scores ars
            LEFT JOIN asset_risk_profiles arp ON arp.asset_id = ars.asset_id
            LEFT JOIN risk_zones z ON z.id = arp.zone_id
            GROUP BY z.id, z.name
            ORDER BY count DESC
        """)).mappings()
    ]

    by_confidentiality = [
        {
            "level": _CONFIDENTIALITY_BY_NAME.get(
                row["confidentiality_level"], row["confidentiality_level"]
            ),
            "count": int(row["count"]),
        }
        for row in db.execute(text("""
            SELECT a.confidentiality_level, COUNT(*) AS count
            FROM asset_risk_scores ars
            JOIN asset_inventory a ON a.id = ars.asset_id
            WHERE a.confidentiality_level IS NOT NULL
            GROUP BY a.confidentiality_level
            ORDER BY count DESC
        """)).mappings()
    ]

    return {
        "totals": totals,
        "by_risk_level": by_risk_level,
        "by_zone": by_zone,
        "by_confidentiality": by_confidentiality,
    }


@router.get("/trend")
def risk_trend(
    months: int = Query(12, ge=1, le=36),
    _current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """Monthly average risk score and asset coverage over the last N months."""
    rows = db.execute(text("""
        SELECT
            TO_CHAR(DATE_TRUNC('month', calculated_at), 'YYYY-MM') AS period,
            ROUND(AVG(risk_score)::numeric, 2) AS average_score,
            COUNT(DISTINCT asset_id) AS asset_count
        FROM asset_risk_history
        WHERE calculated_at >= NOW() - make_interval(months => :months)
        GROUP BY DATE_TRUNC('month', calculated_at)
        ORDER BY DATE_TRUNC('month', calculated_at) ASC
    """), {"months": months}).mappings()

    points = [
        {
            "period": row["period"],
            "average_score": (
                float(row["average_score"])
                if row["average_score"] is not None else 0.0
            ),
            "asset_count": int(row["asset_count"]),
        }
        for row in rows
    ]

    if not points:
        return {
            "points": [],
            "message": "No historical data yet. Run recalculate-all first.",
        }

    return {"points": points}


# ======================================================================
# Asset risk list / detail
# ======================================================================

@router.get("/assets")
def list_asset_risks(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None),
    criticality: Optional[str] = Query(None),
    zone_id: Optional[int] = Query(None),
    min_score: Optional[float] = Query(None, ge=0, le=100),
    max_score: Optional[float] = Query(None, ge=0, le=100),
    sort_by: str = Query("final_risk_score"),
    sort_order: str = Query("desc"),
    incomplete_data: Optional[bool] = Query(None),
    _current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """Paginated, filterable asset risk ranking."""
    if sort_by not in SORTABLE_COLUMNS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid sort_by; allowed: {', '.join(sorted(SORTABLE_COLUMNS))}",
        )
    query = _build_scores_query(
        db, search, risk_level, criticality, zone_id,
        min_score, max_score, incomplete_data,
    )
    total = query.count()

    column = SORTABLE_COLUMNS[sort_by]
    order = column.desc() if sort_order.lower() == "desc" else column.asc()
    rows = (
        query.order_by(order, AssetRiskScore.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [_list_item(score, asset, rank) for score, asset, rank in rows],
    }


@router.get("/assets/{asset_id}")
def get_asset_risk_detail(
    asset_id: int,
    current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """Full risk breakdown for one asset."""
    asset = _get_asset_or_404(db, asset_id, current_user)
    score = (
        db.query(AssetRiskScore)
        .filter(AssetRiskScore.asset_id == asset_id)
        .first()
    )

    ports = (
        db.query(AssetOpenPort)
        .filter(AssetOpenPort.asset_id == asset_id)
        .order_by(AssetOpenPort.severity_score.desc(), AssetOpenPort.port)
        .all()
    )
    history = (
        db.query(AssetRiskHistory)
        .filter(AssetRiskHistory.asset_id == asset_id)
        .order_by(AssetRiskHistory.calculated_at.desc())
        .limit(10)
        .all()
    )

    audit_summary = None
    if score is not None and score.audit_id is not None:
        applicable = (
            db.query(func.count(AuditResult.id))
            .filter(AuditResult.session_id == score.audit_id,
                    AuditResult.status.in_([CheckStatus.PASS, CheckStatus.FAIL]))
            .scalar()
        ) or 0
        passed = (
            db.query(func.count(AuditResult.id))
            .filter(AuditResult.session_id == score.audit_id,
                    AuditResult.status == CheckStatus.PASS)
            .scalar()
        ) or 0
        audit_summary = {
            "audit_session_id": score.audit_id,
            "total_applicable": applicable,
            "passed": passed,
            "active_failed": score.active_audit_findings_count,
            "resolved_by_hardening": score.resolved_by_hardening_count,
        }

    return {
        "asset": {
            "id": asset.id,
            "name": asset.asset_name,
            "hostname": asset.hostname,
            "ip_address": asset.ip_address,
            "vendor": asset.manufacturer,
            "product": asset.os_name,
            "model": asset.model,
            "os_version": asset.os_version,
            "status": asset.status.value if asset.status else None,
            # Shown in the detail page's Confidentiality & Zone block; the list
            # endpoint already returns it, so both views agree.
            "confidentiality_level": (
                asset.confidentiality_level.value
                if asset.confidentiality_level else None
            ),
        },
        "risk_score": _score_to_dict(score) if score else None,
        "open_ports": [_port_to_dict(p) for p in ports],
        "audit_summary": audit_summary,
        "hardening_impact": _hardening_impact(db, asset_id, score),
        "history": [_history_to_dict(h) for h in history],
        "incomplete_data": score.incomplete_data if score else True,
        "incomplete_reasons": (score.incomplete_reasons_json or []) if score
                              else ["not_calculated"],
    }


# ======================================================================
# Per-finding hardening status
# ======================================================================

@router.get("/assets/{asset_id}/findings")
def get_asset_findings(
    asset_id: int,
    current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """The findings of the audit the risk score reads (the latest audit when
    there is no score yet): the controls that failed in it - failing now, or
    fixed since by hardening - each with where its hardening stands.

    hardening_status   not_hardened | previewed | running | applied | failed
                       (the latest non-preview change; previews alone are
                       "previewed")
    verification_status
                       verified          the fix was checked and holds
                       awaiting_reaudit  checked and holds, but the finding
                                         reads FAIL until the next audit
                                         (Cisco, FortiGate)
                       not_verified      ran, nothing checked it afterwards
                       still_failing     ran, the check still fails
                       null              nothing ran, or it failed to run
    The actual value comes from the device's configuration: it is returned
    only to who may read the audit itself (Auditing read, and the session's
    owner or an admin), as GET /api/audit/sessions/{id}/results does.
    """
    from app.modules.remediation.service import accepted_refs, audit_ref
    from app.modules.reports.service import can_read

    _get_asset_or_404(db, asset_id, current_user)
    score = db.query(AssetRiskScore).filter(AssetRiskScore.asset_id == asset_id).first()
    session = (
        db.query(AuditSession).filter(AuditSession.id == score.audit_id).first()
        if score is not None and score.audit_id is not None else None
    ) or (
        db.query(AuditSession)
        .filter(AuditSession.asset_id == asset_id, AuditSession.status != "running")
        .order_by(AuditSession.started_at.desc())
        .first()
    )
    if session is None:
        return {"audit_session_id": None, "actual_value_shown": False, "findings": []}

    show_actual = can_read(db, current_user, "AUDITING") and (
        current_user.role.value == "admin" or session.user_id == current_user.id
    )
    results = (
        db.query(AuditResult)
        .filter(AuditResult.session_id == session.id)
        .order_by(AuditResult.id)
        .all()
    )
    actions_of: Dict[int, list] = {}
    if results:
        for action in (
            db.query(HardeningAction)
            .filter(HardeningAction.audit_result_id.in_([r.id for r in results]))
            .order_by(HardeningAction.created_at.desc(), HardeningAction.id.desc())
        ):
            actions_of.setdefault(action.audit_result_id, []).append(action)
    accepted = accepted_refs(db, asset_id, "audit")

    items = []
    for r in results:
        actions = actions_of.get(r.id, [])
        changes = [a for a in actions if a.action_type != "preview"]
        failing = r.status == CheckStatus.FAIL
        if not failing and not changes:
            continue
        latest = changes[0] if changes else None
        if latest is None:
            hardening = "previewed" if actions else "not_hardened"
            verification = None
        else:
            hardening = {"success": "applied", "failed": "failed", "blocked": "failed"}.get(latest.status, "running")
            if latest.verification_passed is False:
                verification = "still_failing"
            elif latest.status != "success":
                verification = None
            elif latest.verification_passed is None:
                verification = "not_verified"
            else:
                verification = "awaiting_reaudit" if failing else "verified"
        when = (latest.completed_at or latest.executed_at or latest.created_at) if latest else r.checked_at
        items.append({
            "id": r.id,
            "check_number": r.check_number,
            "check_title": r.check_title,
            "severity": r.severity,
            "level": r.level,
            "vdom": r.vdom,
            "audit_status": r.status.value if r.status else None,
            "actual_value": r.evidence_snippet if show_actual else None,
            "hardening_status": hardening,
            "verification_status": verification,
            "hardening_error": latest.error_message if latest is not None and hardening == "failed" else None,
            "risk_accepted": bool(accepted and audit_ref(r.check_number, r.vdom) in accepted),
            "last_update": _dt(when),
        })

    return {"audit_session_id": session.id, "actual_value_shown": show_actual, "findings": items}


# ======================================================================
# Calculation
# ======================================================================

@router.post("/assets/{asset_id}/calculate")
def calculate_asset_risk(
    asset_id: int,
    current_user: User = Depends(require_permission("RISK", "write")),
    db: Session = Depends(get_db),
):
    """Recalculate one asset's risk score now."""
    prev = (
        db.query(AssetRiskScore.risk_level)
        .filter(AssetRiskScore.asset_id == asset_id)
        .first()
    )
    old_level = prev[0] if prev else None
    try:
        score = risk_calculation_service.calculate(
            asset_id, db, trigger_type="manual", triggered_by=current_user.id
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.manual_calculate", module="risk", target_id=asset_id,
        detail=(
            f"old_value={old_level or 'none'}; "
            f"new_value={score.risk_level}; "
            f"score={_num(score.final_risk_score)}"
        ),
    )
    return _score_to_dict(score)


@router.post("/recalculate-all")
def recalculate_all_assets(
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_permission("RISK", "write")),
    db: Session = Depends(get_db),
):
    """Kick off a background recalculation for all active assets."""
    background_tasks.add_task(_recalculate_all_background)
    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.recalculate_all", module="risk", target_id=None,
        detail=(
            f"new_value=started; triggered_by={current_user.username}; "
            f"timestamp={datetime.utcnow().isoformat()}"
        ),
    )
    return {
        "status": "started",
        "message": "Recalculation started for all active assets",
    }


# ======================================================================
# Asset profile (criticality + zone)
# ======================================================================

@router.get("/assets/{asset_id}/profile")
def get_asset_profile(
    asset_id: int,
    current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """Asset risk profile; unsaved defaults when none exists yet."""
    _get_asset_or_404(db, asset_id, current_user)
    profile = (
        db.query(AssetRiskProfile)
        .filter(AssetRiskProfile.asset_id == asset_id)
        .first()
    )
    if profile is None:
        return {
            "asset_id": asset_id,
            "criticality_level": "medium",
            "criticality_score": 50.0,
            "zone_id": None,
            "criticality_is_default": True,
            "zone_is_default": True,
            "updated_at": None,
        }
    return _profile_to_dict(profile)


@router.put("/assets/{asset_id}/profile")
def update_asset_profile(
    asset_id: int,
    data: ProfileUpdateRequest,
    current_user: User = Depends(require_permission("RISK", "write")),
    db: Session = Depends(get_db),
):
    """Set criticality and/or zone, then recalculate the risk score."""
    asset = _get_asset_or_404(db, asset_id, current_user)

    if data.criticality_level is not None \
            and data.criticality_level not in CRITICALITY_LEVELS:
        raise HTTPException(
            status_code=400,
            detail=f"criticality_level must be one of: {', '.join(CRITICALITY_LEVELS)}",
        )
    if data.zone_id is not None:
        zone = db.query(RiskZone).filter(RiskZone.id == data.zone_id).first()
        if zone is None:
            raise HTTPException(status_code=400, detail="Zone not found")

    profile = (
        db.query(AssetRiskProfile)
        .filter(AssetRiskProfile.asset_id == asset_id)
        .first()
    )
    if profile is None:
        profile = AssetRiskProfile(
            asset_id=asset_id,
            criticality_level="medium",
            criticality_score=50,
            created_by=current_user.id,
        )
        db.add(profile)

    changes = {}
    if data.criticality_level is not None:
        changes["criticality_level"] = data.criticality_level
        profile.criticality_level = data.criticality_level
        profile.criticality_score = _criticality_score_for_level(
            db, data.criticality_level
        )
        profile.criticality_is_default = False
    if "zone_id" in data.model_fields_set:
        changes["zone_id"] = data.zone_id
        profile.zone_id = data.zone_id
        profile.zone_is_default = False
    if data.reason:
        changes["reason"] = data.reason

    profile.updated_by = current_user.id
    db.commit()

    log_asset_updated(
        db, current_user.id, asset_id, asset.asset_name,
        changes={f"risk_profile.{k}": v for k, v in changes.items()},
        ip_address=asset.ip_address,
    )

    score = risk_calculation_service.calculate(
        asset_id, db, trigger_type="profile_updated"
    )
    return {
        "profile": _profile_to_dict(profile),
        "risk_score": _score_to_dict(score),
    }


# ======================================================================
# Zones
# ======================================================================

@router.get("/zones")
def list_zones(
    _current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """All active zones ordered by score."""
    zones = (
        db.query(RiskZone)
        .filter(RiskZone.status == "active")
        .order_by(RiskZone.score)
        .all()
    )
    return [_zone_to_dict(z) for z in zones]


@router.post("/zones", status_code=201)
def create_zone(
    data: ZoneCreateRequest,
    current_user: User = Depends(require_permission("RISK", "write")),
    db: Session = Depends(get_db),
):
    """Create a risk zone (a network area with its exposure score)."""
    if find_zone(db, data.name) is not None:
        raise HTTPException(status_code=400, detail="Zone name already exists")

    zone = RiskZone(
        name=data.name,
        description=data.description,
        score=data.score,
        status="active",
        created_by=current_user.id,
        updated_by=current_user.id,
    )
    db.add(zone)
    db.commit()
    db.refresh(zone)
    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.zone.create", module="risk", target_id=zone.id,
        detail=f"Created zone '{zone.name}' (score={data.score})",
    )
    return _zone_to_dict(zone)


@router.put("/zones/{zone_id}")
def update_zone(
    zone_id: int,
    data: ZoneUpdateRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_permission("RISK", "write")),
    db: Session = Depends(get_db),
):
    """Change a zone; a score change recomputes the risk of its assets in the background."""
    zone = db.query(RiskZone).filter(RiskZone.id == zone_id).first()
    if zone is None:
        raise HTTPException(status_code=404, detail="Zone not found")

    if data.name is not None and data.name != zone.name:
        clash = find_zone(db, data.name)
        if clash is not None and clash.id != zone_id:
            raise HTTPException(status_code=400, detail="Zone name already exists")

    score_changed = (
        data.score is not None and float(zone.score) != float(data.score)
    )
    changes = {}
    if data.name is not None:
        changes["name"] = data.name
        zone.name = data.name
    if "description" in data.model_fields_set:
        changes["description"] = data.description
        zone.description = data.description
    if data.score is not None:
        changes["score"] = data.score
        zone.score = data.score

    zone.updated_by = current_user.id
    db.commit()
    db.refresh(zone)
    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.zone.update", module="risk", target_id=zone.id,
        detail=f"Updated zone '{zone.name}': {changes}",
    )

    if score_changed:
        background_tasks.add_task(_recalculate_zone_assets_background, zone_id)

    return {
        "zone": _zone_to_dict(zone),
        "recalculation_triggered": score_changed,
    }


@router.delete("/zones/{zone_id}")
def delete_zone(
    zone_id: int,
    current_user: User = Depends(require_permission("RISK", "delete")),
    db: Session = Depends(get_db),
):
    """Delete a zone that no asset is assigned to."""
    zone = db.query(RiskZone).filter(RiskZone.id == zone_id).first()
    if zone is None:
        raise HTTPException(status_code=404, detail="Zone not found")

    assigned = (
        db.query(func.count(AssetRiskProfile.id))
        .filter(AssetRiskProfile.zone_id == zone_id)
        .scalar()
    ) or 0
    if assigned > 0:
        raise HTTPException(
            status_code=400, detail="Cannot delete zone with assigned assets"
        )

    zone_name = zone.name
    db.delete(zone)
    db.commit()
    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.zone.delete", module="risk", target_id=zone_id,
        detail=f"Deleted zone '{zone_name}'",
    )
    return {"message": "Deleted successfully"}


# ======================================================================
# Ports
# ======================================================================

@router.get("/assets/{asset_id}/ports")
def list_asset_ports(
    asset_id: int,
    current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """An asset's open ports with their severity and whether they count towards risk."""
    _get_asset_or_404(db, asset_id, current_user)
    ports = (
        db.query(AssetOpenPort)
        .filter(AssetOpenPort.asset_id == asset_id)
        .order_by(AssetOpenPort.severity_score.desc(), AssetOpenPort.port)
        .all()
    )
    return [_port_to_dict(p) for p in ports]


@router.put("/ports/{port_id}")
def update_port(
    port_id: int,
    data: PortUpdateRequest,
    current_user: User = Depends(require_permission("RISK", "write")),
    db: Session = Depends(get_db),
):
    """Set a port's severity, approval or inclusion in the risk score; the asset's risk is recomputed.
    """
    port = db.query(AssetOpenPort).filter(AssetOpenPort.id == port_id).first()
    if port is None:
        raise HTTPException(status_code=404, detail="Port not found")

    if data.severity is not None and data.severity not in PORT_SEVERITIES:
        raise HTTPException(
            status_code=400,
            detail=f"severity must be one of: {', '.join(PORT_SEVERITIES)}",
        )

    # Excluding a port from risk requires a reason (spec section 7). Evaluate the
    # resulting state: excluding now, or already excluded and clearing the reason.
    resulting_included = (
        data.is_included_in_risk
        if data.is_included_in_risk is not None
        else port.is_included_in_risk
    )
    resulting_reason = (
        data.exclusion_reason
        if "exclusion_reason" in data.model_fields_set
        else port.exclusion_reason
    )
    if not resulting_included and not (resulting_reason or "").strip():
        raise HTTPException(
            status_code=400,
            detail="exclusion_reason is required when excluding a port from risk",
        )

    changes = {}
    if data.severity is not None:
        changes["severity"] = data.severity
        port.severity = data.severity
        port.severity_score = _severity_score_for(db, data.severity)
    if data.is_approved is not None:
        changes["is_approved"] = data.is_approved
        port.is_approved = data.is_approved
    if data.is_included_in_risk is not None:
        changes["is_included_in_risk"] = data.is_included_in_risk
        port.is_included_in_risk = data.is_included_in_risk
    if "exclusion_reason" in data.model_fields_set:
        changes["exclusion_reason"] = data.exclusion_reason
        port.exclusion_reason = data.exclusion_reason

    port.updated_by = current_user.id
    db.commit()
    db.refresh(port)

    asset = db.query(Asset).filter(Asset.id == port.asset_id).first()
    log_asset_updated(
        db, current_user.id, port.asset_id,
        asset.asset_name if asset else None,
        changes={f"risk_port_{port.port}/{port.protocol}.{k}": v
                 for k, v in changes.items()},
        ip_address=port.ip_address,
    )

    score = risk_calculation_service.calculate(
        port.asset_id, db, trigger_type="port_updated", trigger_reference_id=port_id
    )
    return {
        "port": _port_to_dict(port),
        "risk_score": _score_to_dict(score),
    }


# ======================================================================
# Settings
# ======================================================================

@router.get("/settings")
def get_settings(
    _current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """The risk-scoring weights and thresholds."""
    return _settings_dict(db)


@router.put("/settings")
def update_settings(
    updates: Dict[str, Any],
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_permission("RISK", "write")),
    db: Session = Depends(get_db),
):
    """Partial update of risk settings. Factor weights must keep summing to 100."""
    if not updates:
        raise HTTPException(status_code=400, detail="No settings provided")

    rows = {
        row.setting_key: row
        for row in db.query(RiskSetting).all()
    }
    unknown = [key for key in updates if key not in rows]
    if unknown:
        raise HTTPException(
            status_code=400, detail=f"Unknown settings: {', '.join(sorted(unknown))}"
        )
    readonly = [key for key in updates if not rows[key].is_editable]
    if readonly:
        raise HTTPException(
            status_code=400,
            detail=f"Settings not editable: {', '.join(sorted(readonly))}",
        )

    # Validate numeric/bool values parse according to their declared type
    for key, value in updates.items():
        value_type = rows[key].value_type
        try:
            if value_type in ("int", "float"):
                float(value)
            elif value_type == "bool" and not isinstance(value, bool):
                if str(value).strip().lower() not in ("true", "false", "0", "1"):
                    raise ValueError
        except (TypeError, ValueError):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid value for {key}: expected {value_type}",
            )

    # CRITICAL: the factor weights must sum to 100 after the update
    if any(key in WEIGHT_KEYS for key in updates):
        merged = {}
        for key in WEIGHT_KEYS:
            merged[key] = float(updates.get(key, rows[key].setting_value if key in rows else 0))
        total = sum(merged.values())
        if abs(total - 100.0) > 0.001:
            raise HTTPException(
                status_code=400,
                detail=f"Factor weights must sum to 100 (got {total:g}): {merged}",
            )

    # Risk-level thresholds must stay strictly ascending so the bands never
    # overlap (spec section 10). Validate the merged post-update values.
    if any(key in THRESHOLD_KEYS for key in updates):
        merged = [
            float(
                updates[key] if key in updates
                else rows[key].setting_value if key in rows
                else DEFAULT_THRESHOLDS[key]
            )
            for key in THRESHOLD_KEYS
        ]
        if any(t < 0 or t > 100 for t in merged):
            raise HTTPException(
                status_code=400,
                detail="Risk-level thresholds must be between 0 and 100",
            )
        if any(a >= b for a, b in zip(merged, merged[1:])):
            raise HTTPException(
                status_code=400,
                detail=(
                    "Risk-level thresholds must be strictly ascending "
                    "(low < medium < high < critical) so bands don't "
                    "overlap. Each key is the inclusive lower bound of the "
                    "band it names."
                ),
            )

    for key, value in updates.items():
        row = rows[key]
        row.setting_value = str(value).lower() if isinstance(value, bool) else str(value)
        row.updated_by = current_user.id
    db.commit()

    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.settings.update", module="risk",
        detail=f"Updated risk settings: {sorted(updates.keys())}",
    )

    # A change to any weight, normalization, or level-threshold setting alters
    # every asset's score or level, so recalculate all assets in the background.
    if any(
        ("weight" in key or "normalization" in key or "threshold" in key)
        for key in updates
    ):
        background_tasks.add_task(_recalculate_all_background, "settings_changed")

    return _settings_dict(db)


# ======================================================================
# History
# ======================================================================

@router.get("/assets/{asset_id}/history")
def get_asset_history(
    asset_id: int,
    limit: int = Query(30, ge=1, le=500),
    current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """An asset's risk scores over time, newest first."""
    _get_asset_or_404(db, asset_id, current_user)
    history = (
        db.query(AssetRiskHistory)
        .filter(AssetRiskHistory.asset_id == asset_id)
        .order_by(AssetRiskHistory.calculated_at.desc())
        .limit(limit)
        .all()
    )
    return [_history_to_dict(h) for h in history]


# ======================================================================
# Exports
# ======================================================================

CSV_COLUMNS = [
    "Rank", "Asset Name", "IP Address", "Asset Type", "Confidentiality Level",
    "Vendor", "Product", "Model", "Version",
    "Criticality", "Criticality Score", "Asset Risk Level", "Asset Risk Score",
    "Zone", "Zone Score", "Open Ports Count",
    "Open Port Score", "Critical Findings", "High Findings", "Medium Findings",
    "Low Findings", "Audit Risk Score", "Hardening Fixes Found",
    "Hardening Fix Score", "Risk Score", "Risk Level",
    "Last Audit Date", "Last Calculation Date", "Incomplete Data",
]


@router.get("/export/csv")
def export_csv(
    search: Optional[str] = Query(None),
    risk_level: Optional[str] = Query(None),
    criticality: Optional[str] = Query(None),
    zone_id: Optional[int] = Query(None),
    min_score: Optional[float] = Query(None, ge=0, le=100),
    max_score: Optional[float] = Query(None, ge=0, le=100),
    incomplete_data: Optional[bool] = Query(None),
    current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """CSV of the (filtered) full risk ranking."""
    rows = (
        _build_scores_query(
            db, search, risk_level, criticality, zone_id,
            min_score, max_score, incomplete_data,
        )
        .order_by(AssetRiskScore.final_risk_score.desc(), AssetRiskScore.id)
        .all()
    )

    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.export_csv", module="risk", target_id=None,
        detail=(
            f"rows={len(rows)}; filters=search={search},risk_level={risk_level},"
            f"criticality={criticality},zone_id={zone_id},min_score={min_score},"
            f"max_score={max_score},incomplete_data={incomplete_data}"
        ),
    )

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(CSV_COLUMNS)
    for score, asset, rank in rows:
        writer.writerow(neutralize_formula(v) for v in [
            rank,
            asset.asset_name,
            asset.ip_address,
            asset.asset_type.type_name if asset.asset_type else None,
            asset.confidentiality_level.value if asset.confidentiality_level else None,
            asset.manufacturer,
            asset.os_name,
            asset.model,
            asset.os_version,
            score.criticality_level,
            _num(score.criticality_score),
            score.asset_risk_level,
            _num(score.asset_risk_score),
            score.zone_name,
            _num(score.zone_score),
            score.open_ports_count,
            _num(score.open_port_score),
            score.critical_findings_count,
            score.high_findings_count,
            score.medium_findings_count,
            score.low_findings_count,
            _num(score.audit_risk_score),
            score.hardening_fixes_found_count,
            _num(score.hardening_fix_score),
            _num(score.final_risk_score),
            score.risk_level,
            _dt(asset.last_audit_date),
            _dt(score.calculated_at),
            score.incomplete_data,
        ])
    buffer.seek(0)


    filename = f"risk_export_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/assets/{asset_id}/export/json")
def export_asset_json(
    asset_id: int,
    current_user: User = Depends(require_permission("RISK", "read")),
    db: Session = Depends(get_db),
):
    """Single-asset risk export (spec section 27 structure)."""
    asset = _get_asset_or_404(db, asset_id, current_user)
    score = (
        db.query(AssetRiskScore)
        .filter(AssetRiskScore.asset_id == asset_id)
        .first()
    )
    if score is None:
        raise HTTPException(
            status_code=404, detail="Risk score not calculated for this asset"
        )

    log_action(
        db, user_id=current_user.id, username=current_user.username,
        action="risk.export_json", module="risk", target_id=asset_id,
        detail=f"Exported risk JSON for asset {asset_id} ('{asset.asset_name}')",
    )

    return {
        "asset": {
            "id": asset.id,
            "name": asset.asset_name,
            "ip_address": asset.ip_address,
            "vendor": asset.manufacturer,
            "product": asset.os_name,
        },
        "risk": {
            "score": _num(score.final_risk_score),
            "level": score.risk_level,
            "calculated_at": _dt(score.calculated_at),
            "incomplete_data": score.incomplete_data,
        },
        "components": {
            "criticality": {
                "level": score.criticality_level,
                "score": _num(score.criticality_score),
                "weight": _num(score.criticality_weight),
                "contribution": _num(score.criticality_contribution),
            },
            "asset_risk": {
                "level": score.asset_risk_level,
                "score": _num(score.asset_risk_score),
                "weight": _num(score.asset_risk_weight),
                "contribution": _num(score.asset_risk_contribution),
            },
            "zone": {
                "name": score.zone_name,
                "score": _num(score.zone_score),
                "weight": _num(score.zone_weight),
                "contribution": _num(score.zone_contribution),
            },
            "open_ports": {
                "count": score.open_ports_count,
                "raw_score": _num(score.open_port_raw_score),
                "score": _num(score.open_port_score),
                "weight": _num(score.open_port_weight),
                "contribution": _num(score.open_port_contribution),
            },
            "audit": {
                "applicable_weight": _num(score.audit_applicable_weight),
                "failed_weight": _num(score.audit_failed_weight),
                "score": _num(score.audit_risk_score),
                "weight": _num(score.audit_weight),
                "contribution": _num(score.audit_contribution),
            },
            "hardening": {
                "applicable_weight": _num(score.hardening_applicable_weight),
                "fixes_found_weight": _num(score.hardening_fix_raw_score),
                "fixes_found_count": score.hardening_fixes_found_count,
                "score": _num(score.hardening_fix_score),
                "weight": _num(score.hardening_weight),
                "contribution": _num(score.hardening_contribution),
            },
            "vulnerability": {
                "cve_findings": score.cve_findings_count,
                "exploited_in_the_wild": score.cve_kev_count,
                "score": _num(score.vulnerability_score),
                "weight": _num(score.vulnerability_weight),
                "contribution": _num(score.vulnerability_contribution),
            },
        },
    }
