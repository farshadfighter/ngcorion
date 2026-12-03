"""
Which assets a report covers: all of them, or those of some asset types,
sites, owners, risk zones, or a hand-picked list. One filter at a time, as
in the builder.
"""
from typing import Dict, List

from sqlalchemy.orm import Session, joinedload

from app.models import Asset
from app.models.asset_locations import AssetLocation
from app.models.asset_owners import AssetOwner
from app.models.asset_types import AssetType
from app.models.risk import AssetRiskProfile, RiskZone
from app.modules.asset_scope.enforcement import scoped_asset_ids

MODES = ("all", "types", "sites", "owners", "zones", "assets")


class ScopeError(ValueError):
    """The asset filter of a report is invalid."""
    pass


def normalize(scope: Dict) -> Dict:
    """Validate and normalise a report's asset filter (all, or by types, sites, owners, criticality or
    a list of assets).
    """
    scope = dict(scope or {})
    mode = scope.get("mode") or "all"
    if mode not in MODES:
        raise ScopeError("Unknown asset filter")
    values = scope.get("values") or []
    if mode != "all" and not values:
        raise ScopeError("Choose at least one item for the asset filter")
    if mode != "sites":
        try:
            values = [int(v) for v in values]
        except (TypeError, ValueError) as exc:
            raise ScopeError("Unknown asset filter") from exc
    else:
        values = [str(v) for v in values]
    return {"mode": mode, "values": values}


def assets(db: Session, scope: Dict, user=None) -> List[Asset]:
    """The assets a report covers under its filter.

    A limited operator's report is cut to their asset scope as well: the filter they
    chose can only narrow it further. The caller passes the person the report is
    built for (service.build takes it from report.created_by), so a scheduled report
    is scoped exactly like one run by hand.
    """
    scope = normalize(scope)
    q = db.query(Asset).options(joinedload(Asset.asset_type), joinedload(Asset.location))
    ids = scoped_asset_ids(db, user) if user is not None else None
    if ids is not None:
        q = q.filter(Asset.id.in_(ids))
    mode, values = scope["mode"], scope["values"]
    if mode == "types":
        q = q.filter(Asset.asset_type_id.in_(values))
    elif mode == "sites":
        q = q.join(AssetLocation, Asset.location_id == AssetLocation.id).filter(AssetLocation.site_name.in_(values))
    elif mode == "owners":
        q = q.filter(Asset.owner_id.in_(values))
    elif mode == "zones":
        q = q.join(AssetRiskProfile, AssetRiskProfile.asset_id == Asset.id).filter(AssetRiskProfile.zone_id.in_(values))
    elif mode == "assets":
        q = q.filter(Asset.id.in_(values))
    return q.order_by(Asset.asset_name).all()


def describe(db: Session, scope: Dict, count: int, tr) -> str:
    """"15 assets" or "Asset type: Firewall, Switch · 6 assets"."""
    scope = normalize(scope)
    n = tr("{count} assets", count=count) if count != 1 else tr("1 asset")
    mode, values = scope["mode"], scope["values"]
    if mode == "all":
        return n
    if mode == "types":
        names = [r[0] for r in db.query(AssetType.type_name).filter(AssetType.id.in_(values)).all()]
        label = tr("Asset type")
    elif mode == "sites":
        names, label = values, tr("Site")
    elif mode == "owners":
        names = [r[0] for r in db.query(AssetOwner.full_name).filter(AssetOwner.id.in_(values)).all()]
        label = tr("Owner")
    elif mode == "zones":
        names = [r[0] for r in db.query(RiskZone.name).filter(RiskZone.id.in_(values)).all()]
        label = tr("Zone")
    else:
        return tr("Selected assets") + " · " + n
    shown = "، ".join(names[:4]) if tr.lang == "fa" else ", ".join(names[:4])
    if len(names) > 4:
        shown += " …"
    return f"{label}: {shown} · {n}"


def options(db: Session, user=None) -> Dict:
    """What the builder offers in each filter.

    A limited operator is offered only what their scope holds: the full asset list, and
    the types, sites, owners and zones that their assets actually use. Offering the whole
    estate's owners or zones would say who and what exists outside the scope.
    """
    ids = scoped_asset_ids(db, user) if user is not None else None
    scoped = db.query(Asset) if ids is None else db.query(Asset).filter(Asset.id.in_(ids))
    total = scoped.count()
    asset_ids = None if ids is None else ids
    types_q = db.query(AssetType).order_by(AssetType.type_name)
    owners_q = db.query(AssetOwner).order_by(AssetOwner.full_name)
    zones_q = db.query(RiskZone).order_by(RiskZone.name)
    sites_q = (db.query(AssetLocation.site_name).filter(AssetLocation.site_name.isnot(None)))
    if asset_ids is not None:
        type_ids = {r[0] for r in db.query(Asset.asset_type_id).filter(Asset.id.in_(asset_ids)) if r[0]}
        owner_ids = {r[0] for r in db.query(Asset.owner_id).filter(Asset.id.in_(asset_ids)) if r[0]}
        zone_ids = {r[0] for r in db.query(AssetRiskProfile.zone_id)
                    .filter(AssetRiskProfile.asset_id.in_(asset_ids)) if r[0]}
        location_ids = {r[0] for r in db.query(Asset.location_id).filter(Asset.id.in_(asset_ids)) if r[0]}
        types_q = types_q.filter(AssetType.id.in_(type_ids or [-1]))
        owners_q = owners_q.filter(AssetOwner.id.in_(owner_ids or [-1]))
        zones_q = zones_q.filter(RiskZone.id.in_(zone_ids or [-1]))
        sites_q = sites_q.filter(AssetLocation.id.in_(location_ids or [-1]))
    sites = [r[0] for r in sites_q.distinct().order_by(AssetLocation.site_name).all() if r[0]]
    return {
        "total": total,
        "types": [{"id": t.id, "name": t.type_name} for t in types_q],
        "sites": [{"id": s, "name": s} for s in sites],
        "owners": [{"id": o.id, "name": o.full_name} for o in owners_q],
        "zones": [{"id": z.id, "name": z.name} for z in zones_q],
        "assets": [{"id": a.id, "name": a.asset_name, "ip": a.ip_address}
                   for a in scoped.order_by(Asset.asset_name)],
    }
