"""
Apache Tomcat Hardening Service Layer

High-level hardening operations for Tomcat: session parameters, automatic
fixes with the CIS values, batch fixes and single fixes.  A manual control is
returned with its procedure instead of being silently skipped.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models import AuditResult, AuditSession, Asset
from app.models.audit import CheckStatus, DeviceType
from app.modules.backup.restore.drivers import Credentials
from app.modules.hardening_runs import HardeningRunSession
from app.modules.shared.hardening_record import record_fix_results

from .command_templates import get_tomcat_hardening_template
from .parameter_metadata import (
    categorize_tomcat_checks_by_fixability,
    get_all_supported_checks,
    get_tomcat_auto_fix_preview,
    is_tomcat_check_auto_fixable,
)
from .ssh_executor import TomcatHardeningBatchExecutor

logger = logging.getLogger(__name__)


def _recompute_session_stats(db: Session, session_id: int) -> None:
    session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
    if not session:
        return
    results = db.query(AuditResult).filter(AuditResult.session_id == session_id).all()
    scored_rows = [r for r in results if (r.level or "L1") != "INFO"]
    passed = sum(1 for r in scored_rows if r.status == CheckStatus.PASS)
    failed = sum(1 for r in scored_rows if r.status == CheckStatus.FAIL)
    errors = sum(1 for r in scored_rows if r.status == CheckStatus.ERROR)
    session.passed_checks = passed
    session.failed_checks = failed
    session.error_checks = errors
    scored = passed + failed
    if scored > 0:
        session.compliance_pct = round(100.0 * passed / scored, 2)


class TomcatHardeningService:
    """Service for Tomcat CIS hardening operations."""

    @staticmethod
    def get_session_parameters(db: Session, session_id: int) -> Dict[str, Any]:
        session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
        if not session:
            raise ValueError(f"Session {session_id} not found")
        if session.device_type != DeviceType.TOMCAT:
            raise ValueError(f"Session {session_id} is not a Tomcat audit")

        failed_results = (
            db.query(AuditResult)
            .filter(AuditResult.session_id == session_id, AuditResult.status == CheckStatus.FAIL)
            .all()
        )
        failed_check_ids = [r.check_number for r in failed_results]
        categorized = categorize_tomcat_checks_by_fixability(failed_check_ids)

        failed_checks = []
        for row in failed_results:
            template = get_tomcat_hardening_template(row.check_number)
            failed_checks.append({
                "check_number": row.check_number,
                "check_title": row.check_title,
                "severity": row.severity,
                "level": row.level,
                "has_template": template is not None,
                "auto_fixable": is_tomcat_check_auto_fixable(row.check_number),
                "manual_only": bool(template and template.manual_only),
                "template_description": template.description if template else None,
                "manual_steps": template.manual_steps if template and template.manual_only else None,
            })

        return {
            "session_id": session_id,
            "total_failed": len(failed_check_ids),
            "parameters": {},
            "categorized_checks": categorized,
            "failed_checks": failed_checks,
        }

    @staticmethod
    def get_auto_harden_preview(db: Session, session_id: int) -> Dict[str, Any]:
        session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
        if not session:
            raise ValueError(f"Session {session_id} not found")

        failed_results = (
            db.query(AuditResult)
            .filter(AuditResult.session_id == session_id, AuditResult.status == CheckStatus.FAIL)
            .all()
        )
        failed_check_ids = [r.check_number for r in failed_results]
        categorized = categorize_tomcat_checks_by_fixability(failed_check_ids)

        preview = get_tomcat_auto_fix_preview(failed_check_ids)
        titles = {r.check_number: r.check_title for r in failed_results}
        for item in preview:
            item["check_title"] = titles.get(item["check_number"], "Unknown")

        return {
            "session_id": session_id,
            "total_failed": len(failed_check_ids),
            "auto_fixable_count": len(categorized["auto_fixable"]),
            "needs_params_count": 0,
            "manual_count": len(categorized["manual"]),
            "not_supported_count": len(categorized["not_supported"]),
            "preview": preview,
            "skipped": {
                "manual": categorized["manual"],
                "not_supported": categorized["not_supported"],
            },
        }

    @staticmethod
    def auto_harden_with_defaults(db: Session, session_id: int, asset_id: int,
                                  ssh_username: str, ssh_password: str, ssh_port: int = 22,
                                  sudo_password: Optional[str] = None) -> Dict[str, Any]:
        session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
        if not session:
            raise ValueError(f"Session {session_id} not found")
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise ValueError(f"Asset {asset_id} not found")
        if not asset.ip_address:
            raise ValueError(f"Asset '{asset.asset_name}' has no IP address")

        failed_results = (
            db.query(AuditResult)
            .filter(AuditResult.session_id == session_id, AuditResult.status == CheckStatus.FAIL)
            .all()
        )
        failed_check_ids = [r.check_number for r in failed_results]
        logger.info("Auto-hardening %s failed Tomcat checks on %s",
                    len(failed_check_ids), asset.ip_address)

        executor = TomcatHardeningBatchExecutor(
            ip=asset.ip_address, username=ssh_username, password=ssh_password,
            sudo_password=sudo_password, port=ssh_port,
        )
        result = executor.execute_auto_harden(failed_check_ids)

        for check_result in result.get("results", []):
            if check_result.get("success"):
                row = (
                    db.query(AuditResult)
                    .filter(AuditResult.session_id == session_id,
                            AuditResult.check_number == check_result.get("check_id"))
                    .first()
                )
                if row:
                    row.status = CheckStatus.PASS
                    row.evidence_snippet = check_result.get("verification_result") or ""
        _recompute_session_stats(db, session_id)
        db.commit()

        result.update({"session_id": session_id, "asset_id": asset_id,
                       "target_ip": asset.ip_address,
                       "executed_at": datetime.now(timezone.utc).isoformat()})
        return result

    @staticmethod
    def batch_execute_selected(db: Session, session_id: int, asset_id: int,
                               ssh_username: str, ssh_password: str, ssh_port: int = 22,
                               sudo_password: Optional[str] = None,
                               checks: List[Dict[str, Any]] = None,
                               create_backup: bool = False, user_id: Optional[int] = None,
                               reason: str = "", revert_minutes: Optional[int] = None,
                               allow_without_auto_revert: bool = False) -> Dict[str, Any]:
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise ValueError(f"Asset {asset_id} not found")
        if not asset.ip_address:
            raise ValueError(f"Asset '{asset.asset_name}' has no IP address")

        executor = TomcatHardeningBatchExecutor(
            ip=asset.ip_address, username=ssh_username, password=ssh_password,
            sudo_password=sudo_password, port=ssh_port,
        )

        run = HardeningRunSession(
            db, family="tomcat",
            creds=Credentials(host=asset.ip_address, username=ssh_username,
                              password=ssh_password, sudo_password=sudo_password,
                              port=ssh_port),
            device_ip=asset.ip_address, asset_id=asset.id, asset_name=asset.asset_name,
            user_id=user_id, reason=reason or "Batch hardening", minutes=revert_minutes,
            allow_without_auto_revert=allow_without_auto_revert,
        )
        run.arm()

        result = executor.execute_selected(checks or [], create_backup=True)
        created_run_id = run.run.id if run.run else None

        backup_content = result.pop("backup_content", None)
        backup_error = result.pop("backup_error", None)
        backup_id = None
        if backup_content:
            from app.modules.shared.hardening_backup import save_device_backup
            backup_id = save_device_backup(
                db, backup=backup_content, device_ip=asset.ip_address,
                device_type="tomcat", user_id=user_id, asset_id=asset_id,
            )
            result["backup_created"] = True
        else:
            result["backup_created"] = False
            result["backup_error"] = backup_error or "No backup content captured"

        if backup_id and run.run is not None:
            run.run.pre_backup_id = backup_id
            db.commit()

        final = run.settle(success=True)
        result["run_id"] = created_run_id
        result["run_status"] = final

        record_fix_results(db, session_id=session_id, asset_id=asset_id, user_id=user_id,
                           results=result.get("results", []),
                           parameters={c.get("check_id"): c.get("parameters") for c in checks or []})
        for check_result in result.get("results", []):
            if check_result.get("success"):
                row = (
                    db.query(AuditResult)
                    .filter(AuditResult.session_id == session_id,
                            AuditResult.check_number == check_result.get("check_id"))
                    .first()
                )
                if row:
                    row.status = CheckStatus.PASS
                    row.evidence_snippet = check_result.get("verification_result") or ""
        _recompute_session_stats(db, session_id)
        db.commit()

        result.update({"session_id": session_id, "asset_id": asset_id,
                       "target_ip": asset.ip_address,
                       "executed_at": datetime.now(timezone.utc).isoformat()})
        return result

    @staticmethod
    def execute_single_fix(db: Session, asset_id: int, ssh_username: str, ssh_password: str,
                           check_id: str, parameters: Dict[str, str] = None, ssh_port: int = 22,
                           sudo_password: Optional[str] = None, session_id: Optional[int] = None,
                           user_id: Optional[int] = None, reason: str = "",
                           revert_minutes: Optional[int] = None,
                           allow_without_auto_revert: bool = False) -> Dict[str, Any]:
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise ValueError(f"Asset {asset_id} not found")
        if not asset.ip_address:
            raise ValueError(f"Asset '{asset.asset_name}' has no IP address")

        template = get_tomcat_hardening_template(check_id)
        if template is not None and template.manual_only:
            result = {
                "check_id": check_id,
                "check_title": template.description,
                "success": False,
                "manual_only": True,
                "manual_steps": template.manual_steps,
                "error_message": ("Manual control: apply the steps on the host, then re-run "
                                  "the audit."),
                "asset_id": asset_id,
                "target_ip": asset.ip_address,
                "executed_at": datetime.now(timezone.utc).isoformat(),
            }
            return result

        run = HardeningRunSession(
            db, family="tomcat",
            creds=Credentials(host=asset.ip_address, username=ssh_username,
                              password=ssh_password, sudo_password=sudo_password,
                              port=ssh_port),
            device_ip=asset.ip_address, asset_id=asset.id, asset_name=asset.asset_name,
            user_id=user_id, reason=reason or f"Fix {check_id}", minutes=revert_minutes,
            allow_without_auto_revert=allow_without_auto_revert,
        )
        run.arm()

        executor = TomcatHardeningBatchExecutor(
            ip=asset.ip_address, username=ssh_username, password=ssh_password,
            sudo_password=sudo_password, port=ssh_port,
        )
        result = executor.execute_single(check_id, parameters)

        created_run_id = run.run.id if run.run else None
        final = run.settle(
            success=bool(result.get("success")),
            error=None if result.get("success") else (result.get("error_message")
                                                      or "The fix did not apply"),
        )
        if final != "succeeded":
            result["success"] = False
            result["error_message"] = result.get("error_message") or (
                "Reverted: the host went back to its previous configuration")
        result["run_id"] = created_run_id
        result["run_status"] = final

        record_fix_results(db, session_id=session_id, asset_id=asset_id, user_id=user_id,
                           results=[result], parameters={check_id: parameters})

        if result.get("success") and session_id is not None:
            row = (
                db.query(AuditResult)
                .filter(AuditResult.session_id == session_id,
                        AuditResult.check_number == check_id)
                .first()
            )
            if row:
                row.status = CheckStatus.PASS
                row.evidence_snippet = result.get("verification_result") or ""
                _recompute_session_stats(db, session_id)
                db.commit()

        result.update({"asset_id": asset_id, "target_ip": asset.ip_address,
                       "executed_at": datetime.now(timezone.utc).isoformat()})
        return result

    @staticmethod
    def get_supported_checks() -> Dict[str, Any]:
        checks_info = []
        for check_id in sorted(get_all_supported_checks()):
            template = get_tomcat_hardening_template(check_id)
            checks_info.append({
                "check_id": check_id,
                "description": template.description if template else None,
                "auto_fixable": is_tomcat_check_auto_fixable(check_id),
                "manual_only": bool(template and template.manual_only),
                "manual_steps": template.manual_steps if template and template.manual_only else None,
                "requires_service_restart": template.requires_service_restart if template else False,
                "default_parameters": {},
            })
        return {
            "total_supported": len(checks_info),
            "auto_fixable": sum(1 for c in checks_info if c["auto_fixable"]),
            "manual": sum(1 for c in checks_info if c["manual_only"]),
            "checks": checks_info,
        }
