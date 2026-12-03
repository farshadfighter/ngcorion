"""
Organisation-defined benchmarks (app/models/custom_benchmark.py): the benchmarks a
national or sector requirement adds on top of the standard one, and the checks in
them. A benchmark belongs to one device family; a check is one regular expression
over one collected section, and its compliant state is the pattern being present
or absent.
"""

import re
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import require_permission
from app.models import CustomBenchmark, CustomBenchmarkCheck, User, log_action
from app.models.audit import DeviceType
from app.models.custom_benchmark import EXPECT_PRESENT, EXPECTATIONS, LEVELS, SEVERITIES
from app.modules.custom_benchmarks.service import CheckError, validate_check

router = APIRouter(prefix="/api/custom-benchmarks", tags=["Custom benchmarks"])

_DEVICE_TYPES = {d.value for d in DeviceType}
_CHECK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$")


class BenchmarkIn(BaseModel):
    name: str = Field(..., min_length=2, max_length=160)
    version: Optional[str] = Field(None, max_length=60)
    description: Optional[str] = Field(None, max_length=4000)
    device_type: str
    is_active: bool = True


class CheckIn(BaseModel):
    check_id: str = Field(..., max_length=60)
    title: str = Field(..., min_length=3, max_length=500)
    section: Optional[str] = Field(None, max_length=30)
    severity: str = "medium"
    level: str = "L1"
    section_name: str = Field(..., max_length=60)
    pattern: str = Field(..., max_length=4000)
    expectation: str = EXPECT_PRESENT
    remediation: Optional[str] = Field(None, max_length=4000)
    manual: bool = False


def _benchmark_or_404(db: Session, benchmark_id: int) -> CustomBenchmark:
    benchmark = db.query(CustomBenchmark).filter(CustomBenchmark.id == benchmark_id).first()
    if not benchmark:
        raise HTTPException(status_code=404, detail="Custom benchmark not found")
    return benchmark


def _out(benchmark: CustomBenchmark) -> dict:
    return {
        "id": benchmark.id,
        "name": benchmark.name,
        "version": benchmark.version,
        "description": benchmark.description,
        "device_type": benchmark.device_type,
        "is_active": benchmark.is_active,
        "created_at": benchmark.created_at.isoformat() if benchmark.created_at else None,
        "updated_at": benchmark.updated_at.isoformat() if benchmark.updated_at else None,
        "checks": [
            {
                "check_id": c.check_id, "title": c.title, "section": c.section,
                "severity": c.severity, "level": c.level, "section_name": c.section_name,
                "pattern": c.pattern, "expectation": c.expectation,
                "remediation": c.remediation, "manual": c.manual,
            }
            for c in benchmark.checks
        ],
    }


@router.get("")
def list_benchmarks(device_type: Optional[str] = None,
                    db: Session = Depends(get_db),
                    current_user: User = Depends(require_permission("AUDITING", "read"))):
    query = db.query(CustomBenchmark)
    if device_type:
        query = query.filter(CustomBenchmark.device_type == device_type)
    return [_out(b) for b in query.order_by(CustomBenchmark.name).all()]


@router.get("/meta")
def benchmark_meta(current_user: User = Depends(require_permission("AUDITING", "read"))):
    """What a check may be written against, for the form."""
    return {"device_types": sorted(_DEVICE_TYPES), "expectations": list(EXPECTATIONS),
            "severities": list(SEVERITIES), "levels": list(LEVELS)}


@router.post("", status_code=201)
def create_benchmark(body: BenchmarkIn, request: Request,
                     db: Session = Depends(get_db),
                     current_user: User = Depends(require_permission("AUDITING", "write"))):
    if body.device_type not in _DEVICE_TYPES:
        raise HTTPException(status_code=422, detail="Unknown device family")
    benchmark = CustomBenchmark(
        name=body.name.strip(), version=(body.version or "").strip() or None,
        description=body.description, device_type=body.device_type, is_active=body.is_active,
        created_by=current_user.id, created_at=datetime.utcnow())
    db.add(benchmark)
    db.commit()
    db.refresh(benchmark)
    log_action(db=db, user_id=current_user.id, action="create_custom_benchmark",
               module="custom_benchmarks", target_id=benchmark.id,
               ip_address=request.client.host if request.client else None,
               detail=f"Created custom benchmark '{benchmark.name}' for {benchmark.device_type}")
    return _out(benchmark)


@router.put("/{benchmark_id}")
def update_benchmark(benchmark_id: int, body: BenchmarkIn, request: Request,
                     db: Session = Depends(get_db),
                     current_user: User = Depends(require_permission("AUDITING", "write"))):
    benchmark = _benchmark_or_404(db, benchmark_id)
    if body.device_type not in _DEVICE_TYPES:
        raise HTTPException(status_code=422, detail="Unknown device family")
    if body.device_type != benchmark.device_type and benchmark.checks:
        raise HTTPException(status_code=409,
                            detail="Delete the checks before moving a benchmark to another family")
    benchmark.name = body.name.strip()
    benchmark.version = (body.version or "").strip() or None
    benchmark.description = body.description
    benchmark.device_type = body.device_type
    benchmark.is_active = body.is_active
    benchmark.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(benchmark)
    log_action(db=db, user_id=current_user.id, action="update_custom_benchmark",
               module="custom_benchmarks", target_id=benchmark.id,
               ip_address=request.client.host if request.client else None,
               detail=f"Updated custom benchmark '{benchmark.name}'")
    return _out(benchmark)


@router.delete("/{benchmark_id}", status_code=204)
def delete_benchmark(benchmark_id: int, request: Request,
                     db: Session = Depends(get_db),
                     current_user: User = Depends(require_permission("AUDITING", "write"))):
    benchmark = _benchmark_or_404(db, benchmark_id)
    name = benchmark.name
    db.delete(benchmark)
    db.commit()
    log_action(db=db, user_id=current_user.id, action="delete_custom_benchmark",
               module="custom_benchmarks", target_id=benchmark_id,
               ip_address=request.client.host if request.client else None,
               detail=f"Deleted custom benchmark '{name}'")
    return None


@router.post("/{benchmark_id}/checks", status_code=201)
def add_check(benchmark_id: int, body: CheckIn, request: Request,
              db: Session = Depends(get_db),
              current_user: User = Depends(require_permission("AUDITING", "write"))):
    benchmark = _benchmark_or_404(db, benchmark_id)
    if not _CHECK_ID.match(body.check_id or ""):
        raise HTTPException(status_code=422, detail="The check id may hold letters, digits, '.', '_' and '-'")
    if any(c.check_id == body.check_id for c in benchmark.checks):
        raise HTTPException(status_code=409, detail="This benchmark already has that check id")
    try:
        validate_check(section_name=body.section_name, pattern=body.pattern,
                       expectation=body.expectation, severity=body.severity, level=body.level)
    except CheckError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    benchmark.checks.append(CustomBenchmarkCheck(
        check_id=body.check_id, title=body.title, section=body.section, severity=body.severity,
        level=body.level, section_name=body.section_name, pattern=body.pattern,
        expectation=body.expectation, remediation=body.remediation, manual=body.manual))
    benchmark.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(benchmark)
    log_action(db=db, user_id=current_user.id, action="add_custom_check", module="custom_benchmarks",
               target_id=benchmark.id, ip_address=request.client.host if request.client else None,
               detail=f"Added check '{body.check_id}' to custom benchmark '{benchmark.name}'")
    return _out(benchmark)


@router.put("/{benchmark_id}/checks/{check_id}")
def update_check(benchmark_id: int, check_id: str, body: CheckIn, request: Request,
                 db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("AUDITING", "write"))):
    benchmark = _benchmark_or_404(db, benchmark_id)
    existing = next((c for c in benchmark.checks if c.check_id == check_id), None)
    if not existing:
        raise HTTPException(status_code=404, detail="Check not found in this benchmark")
    if body.check_id != check_id and any(c.check_id == body.check_id for c in benchmark.checks):
        raise HTTPException(status_code=409, detail="This benchmark already has that check id")
    try:
        validate_check(section_name=body.section_name, pattern=body.pattern,
                       expectation=body.expectation, severity=body.severity, level=body.level)
    except CheckError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    existing.check_id = body.check_id
    existing.title = body.title
    existing.section = body.section
    existing.severity = body.severity
    existing.level = body.level
    existing.section_name = body.section_name
    existing.pattern = body.pattern
    existing.expectation = body.expectation
    existing.remediation = body.remediation
    existing.manual = body.manual
    benchmark.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(benchmark)
    log_action(db=db, user_id=current_user.id, action="update_custom_check", module="custom_benchmarks",
               target_id=benchmark.id, ip_address=request.client.host if request.client else None,
               detail=f"Updated check '{body.check_id}' in custom benchmark '{benchmark.name}'")
    return _out(benchmark)


@router.delete("/{benchmark_id}/checks/{check_id}", status_code=204)
def delete_check(benchmark_id: int, check_id: str, request: Request,
                 db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("AUDITING", "write"))):
    benchmark = _benchmark_or_404(db, benchmark_id)
    existing = next((c for c in benchmark.checks if c.check_id == check_id), None)
    if not existing:
        raise HTTPException(status_code=404, detail="Check not found in this benchmark")
    benchmark.checks.remove(existing)
    benchmark.updated_at = datetime.utcnow()
    db.commit()
    log_action(db=db, user_id=current_user.id, action="delete_custom_check", module="custom_benchmarks",
               target_id=benchmark.id, ip_address=request.client.host if request.client else None,
               detail=f"Deleted check '{check_id}' from custom benchmark '{benchmark.name}'")
    return None
