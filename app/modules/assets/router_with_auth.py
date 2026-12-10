"""
Asset Management Routers with Authentication
All routes require JWT authentication
Admin-only routes are protected with require_admin dependency
"""
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, UploadFile, File
from fastapi.responses import StreamingResponse
import logging

_logger = logging.getLogger(__name__)

# An .xlsx is a zip: a small upload can inflate enormously in openpyxl, and
# file.read() with no bound let any caller push arbitrarily large bodies into
# memory. Real asset/requirement workbooks are far below this.
MAX_IMPORT_BYTES = 10 * 1024 * 1024


async def _read_capped_upload(file: UploadFile) -> bytes:
    content = await file.read(MAX_IMPORT_BYTES + 1)
    if len(content) > MAX_IMPORT_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"File too large (max {MAX_IMPORT_BYTES // (1024 * 1024)} MB)",
        )
    return content
from sqlalchemy.orm import Session
from typing import List, Optional
from app.core.database import get_db
from .schemas import (
    AssetTypeCreate, AssetTypeResponse,
    AssetCreate, AssetUpdate, AssetResponse,
    AssetOwnerCreate, AssetOwnerResponse,
    AssetLocationCreate, AssetLocationResponse,
    NetworkZoneCreate, NetworkZoneResponse,
    OSCatalogCreate, OSCatalogResponse,
    VendorCatalogCreate, VendorCatalogResponse,
    AssetDependencyCreate, AssetDependencyResponse,
    AssetSecurityStatusCreate, AssetSecurityStatusResponse
)
from .service import AssetInUseError, AssetService
from .addresses import shared_warning, shared_with
from app.core.dependencies import get_current_user, require_admin, require_admin_or_manager, require_permission
from app.modules.asset_scope.enforcement import require_asset_in_scope, scoped_asset_ids, scope_query
from app.models import User
from app.models import (
    log_requirement_create, log_requirement_update, log_requirement_delete, log_requirement_import,
    log_asset_created, log_asset_updated, log_asset_deleted, log_asset_import
)


# === Asset Types Router ===
asset_types_router = APIRouter(prefix="/api/asset-types", tags=["Asset Types"])


@asset_types_router.get("/", response_model=List[AssetTypeResponse])
def get_asset_types(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get all asset types (authenticated users)"""
    return AssetService.get_all_asset_types(db)


@asset_types_router.post("/", response_model=AssetTypeResponse)
def create_asset_type(
    data: AssetTypeCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Create asset type (admin only)"""
    result = AssetService.create_asset_type(db, data)
    log_requirement_create(db, current_user.id, "asset_type", result.id, result.type_name)
    return result


@asset_types_router.get("/{type_id}", response_model=AssetTypeResponse)
def get_asset_type(
    type_id: int,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get asset type by id (authenticated users)"""
    asset_type = AssetService.get_asset_type(db, type_id)
    if not asset_type:
        raise HTTPException(status_code=404, detail="Asset type not found")
    return asset_type


@asset_types_router.put("/{type_id}", response_model=AssetTypeResponse)
def update_asset_type(
    type_id: int,
    data: AssetTypeCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Update asset type (admin only)"""
    # exclude_unset: an older client that does not send `icon` keeps the
    # type's chosen icon instead of resetting it.
    changes = data.model_dump(exclude_unset=True)
    asset_type = AssetService.update_asset_type(db, type_id, changes)
    if not asset_type:
        raise HTTPException(status_code=404, detail="Asset type not found")
    log_requirement_update(db, current_user.id, "asset_type", asset_type.id, asset_type.type_name, changes)
    return asset_type


@asset_types_router.delete("/{type_id}")
def delete_asset_type(
    type_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Delete asset type (admin only)"""
    # Get asset type info before deletion
    asset_type = AssetService.get_asset_type(db, type_id)
    if not asset_type:
        raise HTTPException(status_code=404, detail="Asset type not found")
    type_name = asset_type.type_name
    try:
        if not AssetService.delete_asset_type(db, type_id):
            raise HTTPException(status_code=404, detail="Asset type not found")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    log_requirement_delete(db, current_user.id, "asset_type", type_id, type_name)
    return {"message": "Deleted successfully"}


# === Assets Router ===
assets_router = APIRouter(prefix="/api/assets", tags=["Assets"])


@assets_router.get("/", response_model=List[AssetResponse])
def get_assets(
    page: Optional[int] = Query(None, ge=1, description="Page number (1-indexed)"),
    page_size: Optional[int] = Query(None, ge=1, le=100, description="Items per page"),
    device_type: Optional[str] = Query(
        None,
        description="Filter assets by hardening/audit device type (e.g. 'fortinet', "
                    "'linux-ubuntu-22', 'mssql-2019'). Matching assets and assets whose "
                    "type can't be determined (unknown) are returned; assets belonging to "
                    "a different known family are excluded.",
    ),
    virtual: Optional[bool] = Query(
        None,
        description="true: only virtual machines; false: only assets that are not. Omit for both. "
                    "Used by the audit/hardening picker's virtual-machine targets.",
    ),
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """
    Get assets (permission-based access)

    Supports optional pagination via page and page_size query parameters.
    If pagination params are omitted, returns all results (backward compatible).
    Optionally filters by device_type so hardening/audit flows only list assets
    matching the selected service/vendor (plus unknown-type assets), and by
    `virtual` so a virtual-machine target lists only virtual machines.
    Users with read permission for ASSET_LIST can see all assets.

    """
    from sqlalchemy.orm import joinedload
    from app.models import Asset
    from app.modules.assets.hosting import is_virtual_asset

    # Permission-based access, narrowed to the user's asset scope when they have one
    # (app/modules/asset_scope): a limited operator sees only the granted assets.
    # Sort by asset_name instead of ID (makes ID gaps invisible). The type is
    # eager-loaded because every row's resolved_icon reads it.
    query = db.query(Asset).options(joinedload(Asset.asset_type)).order_by(Asset.asset_name)
    query = scope_query(query, Asset.id, scoped_asset_ids(db, current_user))

    # Device-type filtering is a Python-side heuristic over free-text fields +
    # the asset_type relationship, so eager-load the type and filter in memory.
    # The virtual filter is one too (it reads the type and the BIOS uuid).
    if device_type or virtual is not None:
        from app.utils.device_classification import (
            normalize_device_type, infer_device_family, family_matches, provided_families
        )
        assets = query.all()
        if device_type:
            requested = normalize_device_type(device_type)
            assets = [a for a in assets
                      if family_matches(infer_device_family(a), requested, provided_families(a))]
        if virtual is not None:
            assets = [a for a in assets if is_virtual_asset(a) == virtual]
        if page is not None and page_size is not None:
            start = (page - 1) * page_size
            return assets[start:start + page_size]
        return assets

    # If pagination requested, return paginated results
    if page is not None and page_size is not None:
        items, total, total_pages = AssetService.paginate_query(query, page, page_size)
        # Return as PaginatedResponse in header but List in response for backward compatibility
        return items

    # Return all results (backward compatible)
    return query.all()


@assets_router.post("/", response_model=AssetResponse)
def create_asset(
    data: AssetCreate,
    current_user: User = Depends(require_permission("ASSET_LIST", "write")),
    db: Session = Depends(get_db),
):
    """Create asset (requires write permission). Not license-gated — Asset
    Management has no quota/entitlement of its own."""
    asset_data = data.model_dump()
    # Only an admin may assign an asset to another user; for everyone else a
    # client-supplied user_id is ignored rather than trusted.
    if not asset_data.get('user_id') or current_user.role.value != "admin":
        asset_data['user_id'] = current_user.id
    try:
        result = AssetService.create_asset(db, asset_data)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    log_asset_created(db, current_user.id, result.id, result.asset_name, result.ip_address)
    result.warnings = shared_warning(db, result.ip_address, result.id)
    return result


@assets_router.get("/ip-in-use")
def ip_in_use(
    ip: str = Query(..., max_length=64),
    exclude_id: Optional[int] = Query(None),
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db),
):
    """Other assets that already have this IP address (as theirs or as another address), for the asset
    forms' warning; saving is still allowed."""
    return {"assets": [{"id": a.id, "asset_name": a.asset_name} for a in shared_with(db, ip, exclude_id)]}


@assets_router.get("/{asset_id}/360")
def get_asset_360(asset_id: int, current_user: User = Depends(require_permission("ASSET_LIST", "read")),
                  db: Session = Depends(get_db)):
    """Everything about one asset on one page: identity, risk, audits, hardening, CVEs, remediation,
    backups, monitoring, alerts, topology, software and a timeline - each section only when the user
    may read its module (app/modules/assets/overview360.py)."""
    from app.models import Asset
    from app.modules.assets import overview360
    require_asset_in_scope(db, current_user, asset_id)
    asset = db.get(Asset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return overview360.build(db, asset, current_user)


@assets_router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(
    asset_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get asset by id (requires read permission; a limited operator only within their scope)"""
    require_asset_in_scope(db, current_user, asset_id)
    asset = AssetService.get_asset(db, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    return asset


@assets_router.put("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: int,
    data: AssetUpdate,
    current_user: User = Depends(require_permission("ASSET_LIST", "write")),
    db: Session = Depends(get_db)
):
    """Update asset (requires write permission and, for a limited operator, the asset in scope)"""
    require_asset_in_scope(db, current_user, asset_id)
    try:
        changes = data.dict(exclude_unset=True)
        asset, field_changes = AssetService.update_asset(db, asset_id, changes)
        if not asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        log_asset_updated(db, current_user.id, asset.id, asset.asset_name, field_changes, asset.ip_address)
        if "ip_address" in changes:
            asset.warnings = shared_warning(db, asset.ip_address, asset.id)
        return asset
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@assets_router.delete("/{asset_id}")
def delete_asset(
    asset_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "delete")),
    db: Session = Depends(get_db)
):
    """Delete asset (requires delete permission and, for a limited operator, the asset in scope)"""
    require_asset_in_scope(db, current_user, asset_id)
    # Read the identifying fields before deletion: the audit-log entry below
    # outlives the row, and the instance is expired once the delete commits.
    asset = AssetService.get_asset(db, asset_id)
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    asset_name = asset.asset_name
    ip_address = asset.ip_address
    try:
        deleted = AssetService.delete_asset(db, asset_id)
    except AssetInUseError as exc:
        # 409, not 500: the request was valid and the asset still exists.
        raise HTTPException(status_code=409, detail=str(exc))
    if not deleted:
        raise HTTPException(status_code=404, detail="Asset not found")
    log_asset_deleted(db, current_user.id, asset_id, asset_name, ip_address)
    return {"message": "Deleted successfully", "id": asset_id}


@assets_router.get("/export/excel")
def export_assets_excel(
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """
    Export assets to Excel file (requires read permission)

    Returns all assets that the user has permission to access
    """
    from app.models import Asset
    from app.utils.excel_utils import export_assets_to_excel
    from datetime import datetime

    # Permission-based access, narrowed to the caller's scope: an export must not carry
    # assets the asset list would not show.
    query = db.query(Asset).order_by(Asset.asset_name)
    query = scope_query(query, Asset.id, scoped_asset_ids(db, current_user))
    assets = query.all()

    # Generate Excel file
    excel_file = export_assets_to_excel(assets, include_data=True)

    # Generate filename with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"assets_export_{timestamp}.xlsx"

    # Return as downloadable file
    return StreamingResponse(
        excel_file,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@assets_router.get("/export/template")
def download_asset_template(
    _current_user: User = Depends(get_current_user)
):
    """
    Download empty Excel template for asset import

    Returns a template file with all required columns but no data
    """
    from app.utils.excel_utils import create_asset_template

    # Generate template
    excel_file = create_asset_template()

    # Return as downloadable file
    return StreamingResponse(
        excel_file,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=asset_import_template.xlsx"}
    )


@assets_router.post("/import/excel")
async def import_assets_excel(
    file: bytes = None,
    current_user: User = Depends(require_permission("ASSET_LIST", "write")),
    db: Session = Depends(get_db)
):
    """
    Import assets from Excel file

    Supports:
    - Adding new assets
    - Updating existing assets (matched by ID, asset_name, or IP)
    - Validation and error reporting

    **Request:** Upload Excel file as multipart/form-data with key 'file'

    **Returns:**
    - created: Number of new assets created
    - updated: Number of existing assets updated
    - skipped: Number of empty rows skipped
    - errors: List of error messages
    - details: Detailed results for each processed row
    """
    # This endpoint expects multipart/form-data
    # Redirect to the upload endpoint
    raise HTTPException(
        status_code=501,
        detail="Please use the /import/excel/upload endpoint instead"
    )


@assets_router.post("/import/excel/upload")
async def import_assets_excel_upload(
    file: UploadFile = File(...),
    current_user: User = Depends(require_admin_or_manager),
    db: Session = Depends(get_db)
):
    """
    Import assets from Excel file

    Supports:
    - Adding new assets
    - Updating existing assets (matched by ID, asset_name, or IP)
    - Validation and error reporting

    **Returns:**
    - created: Number of new assets created
    - updated: Number of existing assets updated
    - skipped: Number of empty rows skipped
    - errors: List of error messages
    - details: Detailed results for each processed row
    """
    from app.utils.excel_utils import import_assets_from_excel
    from io import BytesIO

    # Validate file type
    if not file.filename.endswith(('.xlsx', '.xls')):
        raise HTTPException(
            status_code=400,
            detail="Invalid file type. Please upload an Excel file (.xlsx or .xls)"
        )

    file_buffer = BytesIO(await _read_capped_upload(file))
    try:
        # Import assets
        results = import_assets_from_excel(file_buffer, db, current_user)

        # Log the import
        log_asset_import(db, current_user.id, results["created"], results["updated"], results["skipped"], results["errors"])

        return {
            "status": "success",
            "created": results["created"],
            "updated": results["updated"],
            "skipped": results["skipped"],
            "errors": results["errors"],
            "details": results["details"],
            "message": f"Import completed: {results['created']} created, {results['updated']} updated, {results['skipped']} skipped, {len(results['errors'])} errors"
        }

    except Exception:
        _logger.exception("Excel import failed")
        raise HTTPException(
            status_code=500,
            detail="Import failed: the file could not be processed. Check the server log for details."
        )


# === Owners Router ===
owners_router = APIRouter(prefix="/api/owners", tags=["Owners"])


@owners_router.get("/", response_model=List[AssetOwnerResponse])
def get_owners(
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get all owners (permission-based access)"""
    return AssetService.get_all_owners(db)


@owners_router.post("/", response_model=AssetOwnerResponse)
def create_owner(
    data: AssetOwnerCreate,
    current_user: User = Depends(require_permission("ASSET_LIST", "write")),
    db: Session = Depends(get_db)
):
    """Create owner (requires write permission) - uses current_user.id dynamically"""
    result = AssetService.create_owner(db, data.model_dump(), user_id=current_user.id)
    log_requirement_create(db, current_user.id, "owner", result.id, result.full_name)
    return result


@owners_router.get("/{owner_id}", response_model=AssetOwnerResponse)
def get_owner(
    owner_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get owner by id (requires read permission)"""
    owner = AssetService.get_owner(db, owner_id)
    if not owner:
        raise HTTPException(status_code=404, detail="Owner not found")

    return owner


@owners_router.put("/{owner_id}", response_model=AssetOwnerResponse)
def update_owner(
    owner_id: int,
    data: AssetOwnerCreate,
    current_user: User = Depends(require_permission("ASSET_LIST", "write")),
    db: Session = Depends(get_db)
):
    """Update owner (requires write permission)"""
    owner = AssetService.update_owner(db, owner_id, data.model_dump())
    if not owner:
        raise HTTPException(status_code=404, detail="Owner not found")
    log_requirement_update(db, current_user.id, "owner", owner.id, owner.full_name, data.model_dump())
    return owner


@owners_router.delete("/{owner_id}")
def delete_owner(
    owner_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "delete")),
    db: Session = Depends(get_db)
):
    """Delete owner (requires delete permission)"""
    # Get owner info before deletion
    owner = AssetService.get_owner(db, owner_id)
    if not owner:
        raise HTTPException(status_code=404, detail="Owner not found")
    owner_name = owner.full_name
    if not AssetService.delete_owner(db, owner_id):
        raise HTTPException(status_code=404, detail="Owner not found")
    log_requirement_delete(db, current_user.id, "owner", owner_id, owner_name)
    return {"message": "Deleted successfully"}


# === Locations Router ===
locations_router = APIRouter(prefix="/api/locations", tags=["Locations"])


@locations_router.get("/", response_model=List[AssetLocationResponse])
def get_locations(
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get all locations (permission-based access)"""
    return AssetService.get_all_locations(db)


@locations_router.post("/", response_model=AssetLocationResponse)
def create_location(
    data: AssetLocationCreate,
    current_user: User = Depends(require_permission("ASSET_LIST", "write")),
    db: Session = Depends(get_db)
):
    """Create location (requires write permission) - uses current_user.id dynamically"""
    result = AssetService.create_location(db, data.model_dump(), user_id=current_user.id)
    log_requirement_create(db, current_user.id, "location", result.id, result.site_name)
    return result


@locations_router.get("/{location_id}", response_model=AssetLocationResponse)
def get_location(
    location_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get location by id (requires read permission)"""
    location = AssetService.get_location(db, location_id)
    if not location:
        raise HTTPException(status_code=404, detail="Location not found")

    return location


@locations_router.put("/{location_id}", response_model=AssetLocationResponse)
def update_location(
    location_id: int,
    data: AssetLocationCreate,
    current_user: User = Depends(require_permission("ASSET_LIST", "write")),
    db: Session = Depends(get_db)
):
    """Update location (requires write permission)"""
    location = AssetService.update_location(db, location_id, data.model_dump())
    if not location:
        raise HTTPException(status_code=404, detail="Location not found")
    log_requirement_update(db, current_user.id, "location", location.id, location.site_name, data.model_dump())
    return location


@locations_router.delete("/{location_id}")
def delete_location(
    location_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "delete")),
    db: Session = Depends(get_db)
):
    """Delete location (requires delete permission)"""
    # Get location info before deletion
    location = AssetService.get_location(db, location_id)
    if not location:
        raise HTTPException(status_code=404, detail="Location not found")
    site_name = location.site_name
    if not AssetService.delete_location(db, location_id):
        raise HTTPException(status_code=404, detail="Location not found")
    log_requirement_delete(db, current_user.id, "location", location_id, site_name)
    return {"message": "Deleted successfully"}


# === Zones Router ===
zones_router = APIRouter(prefix="/api/zones", tags=["Zones"])


@zones_router.get("/", response_model=List[NetworkZoneResponse])
def get_zones(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get all zones (authenticated users)"""
    return AssetService.get_all_zones(db)


@zones_router.get("/{zone_id}", response_model=NetworkZoneResponse)
def get_zone(
    zone_id: int,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get zone by id (authenticated users)"""
    from app.models.risk import RiskZone
    zone = db.query(RiskZone).filter(RiskZone.id == zone_id).first()
    if not zone:
        raise HTTPException(status_code=404, detail="Zone not found")
    return zone


@zones_router.post("/", response_model=NetworkZoneResponse)
def create_zone(
    data: NetworkZoneCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Create zone (admin only). It is the zone Risk Intelligence scores (app/models/asset_zone.py)."""
    try:
        result = AssetService.create_zone(db, data.model_dump(), current_user.id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    log_requirement_create(db, current_user.id, "zone", result.id, result.zone_name)
    return result


@zones_router.put("/{zone_id}", response_model=NetworkZoneResponse)
def update_zone(
    zone_id: int,
    data: NetworkZoneCreate,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Update zone (admin only, matching create/delete on this router). A new score recalculates
    the risk of the zone's assets in the background."""
    from app.modules.risk.router import _recalculate_zone_assets_background
    try:
        result, score_changed = AssetService.update_zone(db, zone_id, data.model_dump(exclude_unset=True), current_user.id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not result:
        raise HTTPException(status_code=404, detail="Zone not found")
    log_requirement_update(
        db, current_user.id, "zone", result.id, result.zone_name,
        data.model_dump()
    )
    if score_changed:
        background_tasks.add_task(_recalculate_zone_assets_background, zone_id)
    return result


@zones_router.delete("/{zone_id}")
def delete_zone(
    zone_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Delete zone (admin only); a zone with assets in it stays."""
    from app.models.risk import RiskZone
    zone = db.query(RiskZone).filter(RiskZone.id == zone_id).first()
    if not zone:
        raise HTTPException(status_code=404, detail="Zone not found")
    zone_name = zone.zone_name
    try:
        if not AssetService.delete_zone(db, zone_id):
            raise HTTPException(status_code=404, detail="Zone not found")
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))
    log_requirement_delete(db, current_user.id, "zone", zone_id, zone_name)
    return {"message": "Deleted successfully"}


# === OS Catalog Router ===
os_router = APIRouter(prefix="/api/os-catalog", tags=["OS Catalog"])


@os_router.get("/", response_model=List[OSCatalogResponse])
def get_os_catalog(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get OS catalog (authenticated users)"""
    return AssetService.get_all_os(db)


@os_router.post("/", response_model=OSCatalogResponse)
def create_os(
    data: OSCatalogCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Create OS entry (admin only)"""
    result = AssetService.create_os(db, data.model_dump())
    log_requirement_create(db, current_user.id, "os_catalog", result.id, result.os_name)
    return result


@os_router.put("/{os_id}", response_model=OSCatalogResponse)
def update_os(
    os_id: int,
    data: OSCatalogCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Update os (admin only, matching create/delete on this router)."""
    result = AssetService.update_os(db, os_id, data.model_dump())
    if not result:
        raise HTTPException(status_code=404, detail="Os not found")
    log_requirement_update(
        db, current_user.id, "os", result.id, result.os_name,
        data.model_dump()
    )
    return result


@os_router.delete("/{os_id}")
def delete_os(
    os_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Delete OS entry (admin only)"""
    # Get OS info before deletion
    from app.models import OSCatalog
    os_entry = db.query(OSCatalog).filter(OSCatalog.id == os_id).first()
    if not os_entry:
        raise HTTPException(status_code=404, detail="OS not found")
    os_name = os_entry.os_name
    if not AssetService.delete_os(db, os_id):
        raise HTTPException(status_code=404, detail="OS not found")
    log_requirement_delete(db, current_user.id, "os_catalog", os_id, os_name)
    return {"message": "Deleted successfully"}


# === Vendors Router ===
vendors_router = APIRouter(prefix="/api/vendors", tags=["Vendors"])


@vendors_router.get("/", response_model=List[VendorCatalogResponse])
def get_vendors(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Get vendors (authenticated users)"""
    return AssetService.get_all_vendors(db)


@vendors_router.post("/", response_model=VendorCatalogResponse)
def create_vendor(
    data: VendorCatalogCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Create vendor (admin only)"""
    result = AssetService.create_vendor(db, data.model_dump())
    log_requirement_create(db, current_user.id, "vendor", result.id, result.vendor_name)
    return result


@vendors_router.put("/{vendor_id}", response_model=VendorCatalogResponse)
def update_vendor(
    vendor_id: int,
    data: VendorCatalogCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Update vendor (admin only, matching create/delete on this router)."""
    result = AssetService.update_vendor(db, vendor_id, data.model_dump())
    if not result:
        raise HTTPException(status_code=404, detail="Vendor not found")
    log_requirement_update(
        db, current_user.id, "vendor", result.id, result.vendor_name,
        data.model_dump()
    )
    return result


@vendors_router.delete("/{vendor_id}")
def delete_vendor(
    vendor_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Delete vendor (admin only)"""
    # Get vendor info before deletion
    from app.models import VendorCatalog
    vendor = db.query(VendorCatalog).filter(VendorCatalog.id == vendor_id).first()
    if not vendor:
        raise HTTPException(status_code=404, detail="Vendor not found")
    vendor_name = vendor.vendor_name
    if not AssetService.delete_vendor(db, vendor_id):
        raise HTTPException(status_code=404, detail="Vendor not found")
    log_requirement_delete(db, current_user.id, "vendor", vendor_id, vendor_name)
    return {"message": "Deleted successfully"}


# === Dependencies Router ===
dependencies_router = APIRouter(prefix="/api/dependencies", tags=["Dependencies"])


@dependencies_router.get("/asset/{asset_id}", response_model=List[AssetDependencyResponse])
def get_dependencies(
    asset_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get asset dependencies"""
    require_asset_in_scope(db, current_user, asset_id)
    return AssetService.get_asset_dependencies(db, asset_id)


@dependencies_router.post("/", response_model=AssetDependencyResponse)
def create_dependency(
    data: AssetDependencyCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Create dependency (admin only)"""
    return AssetService.create_dependency(db, data.model_dump())


@dependencies_router.delete("/{dep_id}")
def delete_dependency(
    dep_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Delete dependency (admin only)"""
    if not AssetService.delete_dependency(db, dep_id):
        raise HTTPException(status_code=404, detail="Dependency not found")
    return {"message": "Deleted successfully"}


# === Security Router ===
security_router = APIRouter(prefix="/api/security", tags=["Security"])


@security_router.get("/asset/{asset_id}", response_model=AssetSecurityStatusResponse)
def get_security(
    asset_id: int,
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get security status"""
    require_asset_in_scope(db, current_user, asset_id)
    status = AssetService.get_security_status(db, asset_id)
    if not status:
        raise HTTPException(status_code=404, detail="Security status not found")
    return status


@security_router.post("/", response_model=AssetSecurityStatusResponse)
def create_security(
    data: AssetSecurityStatusCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Create security status (admin only)"""
    return AssetService.create_security_status(db, data.model_dump())


@security_router.put("/{status_id}", response_model=AssetSecurityStatusResponse)
def update_security(
    status_id: int,
    data: AssetSecurityStatusCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    """Update security status (admin only)"""
    status = AssetService.update_security_status(db, status_id, data.model_dump())
    if not status:
        raise HTTPException(status_code=404, detail="Security status not found")
    return status


# === Asset Views Router ===
views_router = APIRouter(prefix="/api/asset-views", tags=["Asset Views"])


@views_router.get("/overview")
def get_overview(
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get overview view"""
    if current_user.role.value == "admin":
        return AssetService.get_assets_overview(db)
    else:
        return AssetService.get_assets_overview(db, current_user.id)


@views_router.get("/network-system")
def get_network_system(
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get network & system view"""
    if current_user.role.value == "admin":
        return AssetService.get_assets_network_system(db)
    else:
        return AssetService.get_assets_network_system(db, current_user.id)


@views_router.get("/location-ownership")
def get_location_ownership(
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get location & ownership view"""
    if current_user.role.value == "admin":
        return AssetService.get_assets_location_ownership(db)
    else:
        return AssetService.get_assets_location_ownership(db, current_user.id)


@views_router.get("/security-audit")
def get_security_audit(
    current_user: User = Depends(require_permission("ASSET_LIST", "read")),
    db: Session = Depends(get_db)
):
    """Get security/audit view"""
    if current_user.role.value == "admin":
        return AssetService.get_assets_security_audit(db)
    else:
        return AssetService.get_assets_security_audit(db, current_user.id)


# === Asset Requirements Import/Export Router ===
requirements_router = APIRouter(prefix="/api/asset-requirements", tags=["Asset Requirements"])


@requirements_router.get("/export/excel")
def export_requirements_excel(
    current_user: User = Depends(require_permission("ASSET_REQUIREMENT", "read")),
    db: Session = Depends(get_db)
):
    """
    Export all asset requirements to Excel file with multiple sheets (requires read permission)

    Returns a single Excel file with sheets for:
    - Asset Types
    - Owners
    - Locations
    - Network Zones
    - OS Catalog
    - Vendors
    - Dependencies

    All users with read permission see all data (permission-based access)
    """
    from app.utils.excel_utils import export_asset_requirements_to_excel
    from datetime import datetime

    # Gather all data - permission-based access, all users see all data
    data_dict = {}

    # All data is now available to users with read permission
    data_dict["asset_types"] = AssetService.get_all_asset_types(db)
    data_dict["owners"] = AssetService.get_all_owners(db)
    data_dict["locations"] = AssetService.get_all_locations(db)
    data_dict["zones"] = AssetService.get_all_zones(db)
    data_dict["os_catalog"] = AssetService.get_all_os(db)
    data_dict["vendors"] = AssetService.get_all_vendors(db)

    # Dependencies (all)
    from app.models import AssetDependency
    data_dict["dependencies"] = db.query(AssetDependency).all()

    # Generate Excel file
    excel_file = export_asset_requirements_to_excel(data_dict)

    # Generate filename with timestamp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"asset_requirements_export_{timestamp}.xlsx"

    # Return as downloadable file
    return StreamingResponse(
        excel_file,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@requirements_router.get("/export/template")
def download_requirements_template(
    _current_user: User = Depends(require_permission("ASSET_REQUIREMENT", "read"))
):
    """
    Download empty Excel template for asset requirements import (requires read permission)

    Returns a template file with all required sheets and columns but no data
    """
    from app.utils.excel_utils import create_asset_requirements_template

    # Generate template
    excel_file = create_asset_requirements_template()

    # Return as downloadable file
    return StreamingResponse(
        excel_file,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=asset_requirements_template.xlsx"}
    )


@requirements_router.post("/import/excel")
async def import_requirements_excel(
    file: UploadFile = File(...),
    current_user: User = Depends(require_permission("ASSET_REQUIREMENT", "write")),
    db: Session = Depends(get_db)
):
    """
    Import asset requirements from Excel file

    Supports importing:
    - Asset Types
    - Owners
    - Locations
    - Network Zones
    - OS Catalog
    - Vendors
    - Dependencies

    The Excel file should have separate sheets for each type of requirement.
    Supports both creating new items and updating existing ones (matched by ID or name).

    **Returns:**
    - Results for each sheet with counts of created, updated, and skipped items
    - List of errors if any occurred
    """
    from app.utils.excel_utils import import_asset_requirements_from_excel
    from io import BytesIO

    # Validate file type
    if not file.filename.endswith(('.xlsx', '.xls')):
        raise HTTPException(
            status_code=400,
            detail="Invalid file type. Please upload an Excel file (.xlsx or .xls)"
        )

    file_buffer = BytesIO(await _read_capped_upload(file))
    try:
        # Import requirements
        results = import_asset_requirements_from_excel(file_buffer, db, current_user)

        # Log the import
        log_requirement_import(db, current_user.id, results)

        # Calculate totals
        total_created = sum(r["created"] for r in results.values())
        total_updated = sum(r["updated"] for r in results.values())
        total_skipped = sum(r["skipped"] for r in results.values())
        total_errors = sum(len(r["errors"]) for r in results.values())

        return {
            "status": "success",
            "summary": {
                "created": total_created,
                "updated": total_updated,
                "skipped": total_skipped,
                "errors": total_errors
            },
            "details": results,
            "message": f"Import completed: {total_created} created, {total_updated} updated, {total_skipped} skipped, {total_errors} errors"
        }

    except Exception:
        _logger.exception("Excel import failed")
        raise HTTPException(
            status_code=500,
            detail="Import failed: the file could not be processed. Check the server log for details."
        )
