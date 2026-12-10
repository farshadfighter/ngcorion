"""
Apache Tomcat Audit Service Layer

Runs the CIS benchmark that matches the Tomcat release on the host.  Tomcat is
read over SSH through the same Linux client the Linux audit uses; the edition
is chosen from the version the host reports, so a 9.0 host is scored against
the Tomcat 9 document and a 10.1 host against the 10.1 document.
"""

import logging
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models import AuditSession, AuditResult, Asset
from app.models.audit import DeviceType, CheckStatus
from app.modules.linux.common.ssh_client import LinuxSSHClient, redact_sensitive_linux_data
from app.modules.software.collect import tomcat_item
from app.modules.software.hooks import save_single
from app.core.dependencies import owned_sessions

from .audit_commands import get_tomcat_audit_commands
from .rules import (
    build_rules,
    benchmark_version_for,
    detect_gate,
    evaluate_compliance,
    filter_rules_by_profile,
)

logger = logging.getLogger(__name__)


class TomcatAuditError(Exception):
    """Base exception for Tomcat audit errors."""


class TomcatAuditConnectionError(TomcatAuditError):
    """Raised when SSH connection fails."""


class TomcatAuditNotInstalledError(TomcatAuditError):
    """Raised when no Tomcat installation is found on the target."""


def _env_from(data: Dict[str, str]) -> Dict[str, str]:
    env = {}
    for line in (data.get("tomcat_env") or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def _version_from(env: Dict[str, str]) -> str:
    """'Server version: Apache Tomcat/9.0.65' -> '9.0.65'."""
    raw = env.get("TOMCAT_VERSION", "")
    for token in raw.replace("/", " ").split():
        if token[:1].isdigit() and "." in token:
            return token.strip()
    return raw.strip()


class TomcatAuditService:
    """Service for executing and managing Tomcat CIS audits."""

    CACHE_TTL = 3600
    BATCH_SIZE = 100

    _rules_cache: Dict[str, List[Any]] = {}
    _cache_timestamp: Dict[str, float] = {}

    @staticmethod
    @contextmanager
    def _timed_operation(operation_name: str):
        start = time.time()
        logger.info("Starting: %s", operation_name)
        try:
            yield
        finally:
            logger.info("Completed: %s (%.2fs)", operation_name, time.time() - start)

    @staticmethod
    def _get_cached_rules(gate: str, profile: str) -> List[Any]:
        cache_key = f"tomcat_{gate}_{profile}"
        now = time.time()
        if cache_key in TomcatAuditService._rules_cache:
            age = now - TomcatAuditService._cache_timestamp.get(cache_key, 0)
            if age < TomcatAuditService.CACHE_TTL:
                return TomcatAuditService._rules_cache[cache_key]
        rules = filter_rules_by_profile(build_rules(gate), profile)
        TomcatAuditService._rules_cache[cache_key] = rules
        TomcatAuditService._cache_timestamp[cache_key] = now
        return rules

    @staticmethod
    def _bulk_insert_results(db: Session, session_id: int, findings: List[Dict],
                             batch_size: int = None):
        batch_size = batch_size or TomcatAuditService.BATCH_SIZE
        results = []
        for finding in findings:
            if finding.get("manual"):
                status = CheckStatus.NOT_APPLICABLE
            elif finding["compliant"]:
                status = CheckStatus.PASS
            else:
                status = CheckStatus.FAIL
            results.append(AuditResult(
                session_id=session_id,
                check_number=finding["id"],
                check_title=finding["title"],
                severity=finding["severity"],
                level=finding["level"],
                status=status,
                evidence_snippet=finding["evidence"],
            ))
            if len(results) >= batch_size:
                db.bulk_save_objects(results)
                db.commit()
                results = []
        if results:
            db.bulk_save_objects(results)
            db.commit()

    @staticmethod
    def execute_tomcat_audit(
        db: Session,
        asset_id: int,
        user_id: int,
        ssh_username: str,
        ssh_password: str,
        sudo_password: Optional[str] = None,
        profile: str = "L1",
        job_name: Optional[str] = None,
        ssh_port: int = 22,
    ) -> AuditSession:
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise ValueError(f"Asset ID {asset_id} not found")
        if not asset.ip_address:
            raise ValueError(f"Asset '{asset.asset_name}' has no IP address configured")

        target_ip = asset.ip_address
        session = AuditSession(
            template_id=None,
            user_id=user_id,
            asset_id=asset_id,
            target_ip=target_ip,
            device_type=DeviceType.TOMCAT,
            job_name=job_name,
            status="running",
            started_at=datetime.now(timezone.utc),
        )
        db.add(session)
        db.commit()
        db.refresh(session)

        try:
            with TomcatAuditService._timed_operation("SSH connection"):
                ssh_client = LinuxSSHClient(
                    ip=target_ip, username=ssh_username, password=ssh_password,
                    sudo_password=sudo_password, port=ssh_port,
                )
                ssh_client.connect()

            try:
                with TomcatAuditService._timed_operation("Collect Tomcat configuration"):
                    audit_data = ssh_client.collect_audit_data(get_tomcat_audit_commands())
                env = _env_from(audit_data)
                if not env.get("CATALINA_HOME"):
                    raise TomcatAuditNotInstalledError(
                        f"No Tomcat installation was found on {target_ip}: neither a "
                        "bin/catalina.sh under the usual prefixes nor a running JVM "
                        "with -Dcatalina.home. Confirm Tomcat is installed and running."
                    )
                audit_data["_distro_info"] = ssh_client.detect_distro()
            finally:
                ssh_client.disconnect()

            version = _version_from(env)
            gate = detect_gate(version)
            benchmark = benchmark_version_for(gate)

            redacted_dump = ""
            for key, value in audit_data.items():
                if key.startswith("_"):
                    continue
                redacted_dump += f"## {key}\n{redact_sensitive_linux_data(value)}\n\n"

            rules = TomcatAuditService._get_cached_rules(gate, profile)
            with TomcatAuditService._timed_operation(f"Evaluate {len(rules)} CIS rules"):
                report = evaluate_compliance(audit_data, rules, gate)

            summary = report["summary"]
            session.status = "completed"
            session.benchmark_version = benchmark
            session.completed_at = datetime.now(timezone.utc)
            session.total_checks = summary["total_rules_scored"]
            session.passed_checks = summary["passed_scored"]
            session.failed_checks = summary["failed_scored"]
            session.error_checks = 0
            session.compliance_pct = summary["compliance_pct"]
            session.weighted_compliance_pct = summary["weighted_compliance_pct"]
            session.turbo_dump = redacted_dump[:100000]
            db.commit()

            TomcatAuditService._bulk_insert_results(db, session.id, report["findings"])
            db.refresh(session)

            logger.info(
                "Tomcat audit completed for asset %s (%s) against %s: %s%% compliance",
                asset_id, target_ip, benchmark, summary["compliance_pct"],
            )

            save_single(db, asset_id, "tomcat",
                        tomcat_item(env.get("TOMCAT_VERSION", "")),
                        audit_session_id=session.id, user_id=user_id)

            try:
                from app.modules.risk.service import risk_calculation_service
                risk_calculation_service.calculate(
                    asset_id=asset_id, db=db, trigger_type="audit_completed",
                    trigger_reference_id=session.id,
                )
            except Exception as exc:  # noqa: BLE001 - never block the audit
                logger.warning("[Risk] recalculation after Tomcat audit failed for %s: %s",
                               asset_id, exc)

            return session

        except Exception as exc:
            session.status = "failed"
            session.completed_at = datetime.now(timezone.utc)
            message = str(exc)
            if "password" in message.lower() or "secret" in message.lower():
                message = f"{type(exc).__name__}: Authentication or connection error"
            else:
                message = f"{type(exc).__name__}: {message}"
            session.connection_error = message[:500] + ("..." if len(message) > 500 else "")
            db.commit()
            db.refresh(session)
            logger.error("Tomcat audit failed for asset %s (%s): %s",
                         asset_id, target_ip, type(exc).__name__)
            raise

    @staticmethod
    def get_audit_session(db: Session, session_id: int) -> Optional[AuditSession]:
        return db.query(AuditSession).filter(AuditSession.id == session_id).first()

    @staticmethod
    def get_audit_results(db: Session, session_id: int) -> List[AuditResult]:
        return db.query(AuditResult).filter(AuditResult.session_id == session_id).all()

    @staticmethod
    def get_tomcat_sessions(db: Session, limit: int = 50, offset: int = 0,
                            owner_id: Optional[int] = None) -> List[AuditSession]:
        return (
            owned_sessions(db.query(AuditSession), owner_id)
            .filter(AuditSession.device_type == DeviceType.TOMCAT)
            .order_by(AuditSession.started_at.desc())
            .offset(offset).limit(limit).all()
        )

    @staticmethod
    def get_tomcat_sessions_count(db: Session, owner_id: Optional[int] = None) -> int:
        return (owned_sessions(db.query(AuditSession), owner_id)
                .filter(AuditSession.device_type == DeviceType.TOMCAT).count())

    @staticmethod
    def get_asset_tomcat_history(db: Session, asset_id: int, limit: int = 10,
                                 owner_id: Optional[int] = None) -> List[AuditSession]:
        return (
            owned_sessions(db.query(AuditSession), owner_id)
            .filter(AuditSession.asset_id == asset_id,
                    AuditSession.device_type == DeviceType.TOMCAT)
            .order_by(AuditSession.started_at.desc()).limit(limit).all()
        )

    @staticmethod
    def get_session_summary(db: Session, session_id: int) -> Optional[Dict[str, Any]]:
        session = TomcatAuditService.get_audit_session(db, session_id)
        if not session:
            return None
        asset = db.query(Asset).filter(Asset.id == session.asset_id).first() if session.asset_id else None
        results = db.query(AuditResult).filter(AuditResult.session_id == session_id).all()

        passed = sum(1 for r in results if r.status == CheckStatus.PASS)
        failed = sum(1 for r in results if r.status == CheckStatus.FAIL)
        errors = sum(1 for r in results if r.status == CheckStatus.ERROR)
        skipped = sum(1 for r in results if r.status == CheckStatus.NOT_APPLICABLE)

        return {
            "session_id": session.id,
            "job_name": session.job_name,
            "asset_id": session.asset_id,
            "asset_name": asset.asset_name if asset else None,
            "target_ip": session.target_ip,
            "device_type": session.device_type.value,
            "status": session.status,
            "benchmark_version": session.benchmark_version,
            "started_at": session.started_at.isoformat() if session.started_at else None,
            "completed_at": session.completed_at.isoformat() if session.completed_at else None,
            "duration_seconds": (
                (session.completed_at - session.started_at).total_seconds()
                if session.completed_at and session.started_at else None
            ),
            "compliance": {
                "total_checks": session.total_checks,
                "passed": passed,
                "failed": failed,
                "errors": errors,
                "skipped": skipped,
                "compliance_pct": session.compliance_pct,
                "weighted_compliance_pct": session.weighted_compliance_pct,
            },
            "connection_error": session.connection_error,
        }

    @staticmethod
    def get_failed_checks(db: Session, session_id: int) -> List[Dict[str, Any]]:
        results = (
            db.query(AuditResult)
            .filter(AuditResult.session_id == session_id, AuditResult.status == CheckStatus.FAIL)
            .all()
        )
        return [
            {
                "id": r.id,
                "check_number": r.check_number,
                "check_title": r.check_title,
                "severity": r.severity,
                "level": r.level,
                "evidence_snippet": r.evidence_snippet,
            }
            for r in results
        ]

    @staticmethod
    def delete_audit_session(db: Session, session_id: int) -> bool:
        session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
        if not session:
            raise ValueError(f"Audit session {session_id} not found")
        db.delete(session)
        db.commit()
        return True

    @staticmethod
    def get_audit_statistics(db: Session, asset_id: Optional[int] = None,
                             owner_id: Optional[int] = None) -> Dict[str, Any]:
        query = owned_sessions(db.query(AuditSession), owner_id).filter(
            AuditSession.device_type == DeviceType.TOMCAT)
        if asset_id:
            query = query.filter(AuditSession.asset_id == asset_id)
        sessions = query.all()
        by_status: Dict[str, int] = {}
        for session in sessions:
            by_status[session.status] = by_status.get(session.status, 0) + 1
        completed = by_status.get("completed", 0)
        compliances = [s.compliance_pct for s in sessions if s.compliance_pct is not None]
        most_recent = query.order_by(AuditSession.started_at.desc()).first() if sessions else None
        return {
            "total_sessions": len(sessions),
            "by_status": by_status,
            "success_rate": round((completed / len(sessions) * 100) if sessions else 0.0, 2),
            "average_compliance": round(sum(compliances) / len(compliances), 2) if compliances else 0.0,
            "total_checks_run": sum(s.total_checks or 0 for s in sessions),
            "total_failures": sum(s.failed_checks or 0 for s in sessions),
            "most_recent_session": (
                {
                    "id": most_recent.id,
                    "status": most_recent.status,
                    "compliance_pct": most_recent.compliance_pct,
                    "started_at": most_recent.started_at.isoformat() if most_recent.started_at else None,
                }
                if most_recent else None
            ),
        }
