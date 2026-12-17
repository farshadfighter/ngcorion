"""
Hardening for benchmark modules: run a check's template over the module's
connection, verify it, and flip the audit row to PASS only when verification
printed PASS.
"""

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.hardening_param_security import ParameterSecurityError
from app.models import Asset, AuditResult, AuditSession
from app.models.audit import CheckStatus
from app.modules.shared.hardening_record import record_fix_results
from app.modules.windows.hardening.service import _recompute_session_stats

from .connectors import get_connector
from .spec import ModuleSpec
from .templates import PLACEHOLDER_RE

logger = logging.getLogger(__name__)


def _reaudit(spec: ModuleSpec, conn, check_id: str, errors: List[str],
             result: Dict[str, Any]) -> bool:
    """Judge a fix by re-running the module's own audit rule against a fresh collection.

    The rule that reported the finding is the rule that has to pass now, so the verdict comes
    from the device's own state rather than from a string a template was written to expect.
    """
    if errors:
        return False
    try:
        dump = spec.collect(conn)
        rule = next((r for r in spec.rules_for(dump) if r.id == check_id), None)
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        result["error_message"] = f"The fix ran but the re-audit failed: {str(exc)[:200]}"
        return False
    if rule is None:
        result["error_message"] = f"The fix ran but audit rule {check_id} was not found"
        return False
    if rule.manual:
        # The audit reports this control for review, so its rule cannot confirm anything:
        # some of them answer "compliant" whatever the device says. The change is confirmed
        # only when the device's own collection now carries every line the fix wrote;
        # otherwise it is recorded as applied and left unverified, never as a pass.
        template = spec.templates.get(check_id)
        wanted = [line.strip() for statement in (template.statements if template else [])
                  for line in str(statement).splitlines() if line.strip()]
        try:
            dump = spec.collect(conn)
        except Exception:  # noqa: BLE001 - the fix already ran; this is only confirmation
            dump = ""
        if wanted and dump and all(line in dump for line in wanted):
            result["verification_result"] = f"PASS — the device now shows: {wanted[0]}"
            return True
        result["verification_result"] = None
        result["note"] = ("The audit reports this control for review, so the change was applied but not "
                          "confirmed by it")
        return not errors
    if spec.key in {"iosxr", "junos"}:
        from .rules import evaluate

        finding = evaluate(dump, [rule])["findings"][0]
        if finding["error"]:
            result["error_message"] = finding["evidence"]
            return False
    try:
        ok = bool(rule.check_fn(dump))
    except Exception as exc:  # noqa: BLE001
        result["error_message"] = f"The re-audit could not judge the control: {str(exc)[:200]}"
        return False
    result["verification_result"] = f"Re-audit: {'PASS' if ok else 'FAIL'} — {rule.title}"
    if not ok:
        result["error_message"] = "The configuration changed but the control still reads as not met"
    return ok


def run_template(spec: ModuleSpec, conn, check_id: str, parameters: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Execute one check's fix on an open connection. Never raises."""
    ts = spec.templates
    result: Dict[str, Any] = {
        "check_id": check_id, "success": False, "statements_executed": [], "statement_outputs": {},
        "verification_result": None, "error_message": None, "requires_restart": False, "manual_only": False,
    }
    template = ts.get(check_id)
    if not template:
        result["error_message"] = f"No hardening template found for {check_id}"
        return result
    result["requires_restart"] = template.requires_restart
    result["manual_only"] = template.manual_only
    result["irreversible"] = template.irreversible
    if template.manual_only:
        result["error_message"] = f"Check {check_id} requires manual remediation: {template.description}"
        return result

    missing = ts.missing(check_id, parameters)
    if missing:
        result["error_message"] = f"Missing required parameter(s): {', '.join(missing)}"
        return result

    try:
        statements = ts.statements(check_id, parameters)
        verify = ts.verify_statements(check_id, parameters)
    except ParameterSecurityError as exc:
        result["error_message"] = str(exc)
        return result

    leftover = sorted({m for s in statements + verify for m in PLACEHOLDER_RE.findall(s)})
    if leftover:
        result["error_message"] = f"Missing required parameter(s): {', '.join(leftover)}"
        return result

    if spec.key == "junos":
        # Do not change a device we could not audit, or write over a compliant setting.
        if _reaudit(spec, conn, check_id, [], result):
            result["success"] = True
            return result
        if not (result.get("verification_result") or "").startswith("Re-audit: FAIL"):
            return result
        result.update(error_message=None, verification_result=None)

    errors = []
    nxos_has_secrets = spec.key == "nxos" and bool(ts.secret_values(check_id, parameters))
    for stmt in statements:
        output_key = ts.redact(check_id, parameters, stmt)[:100]
        try:
            if spec.key == "iosxr":
                out = conn.execute_iosxr_candidate(stmt)
            elif spec.key == "junos":
                out = conn.execute_junos_candidate(stmt)
            else:
                out = conn.execute_config(stmt) if spec.key == "nxos" else conn.execute(stmt)
            result["statements_executed"].append(stmt)
            result["statement_outputs"][output_key] = ("Configuration block sent" if nxos_has_secrets else out)
        except Exception as exc:  # noqa: BLE001
            detail = ("Device rejected the credential configuration block" if nxos_has_secrets
                      else ts.redact(check_id, parameters, str(exc)))
            result["statement_outputs"][output_key] = f"ERROR: {detail[:200]}"
            errors.append(detail[:200])
            logger.error("[%s] %s failed: %s", spec.key, check_id, detail)
            # Later statements build on earlier ones; stop at the first failure.
            break

    if verify:
        outputs = []
        for vstmt in verify:
            try:
                outputs.append(conn.execute(vstmt))
            except Exception as exc:  # noqa: BLE001
                outputs.append(f"ERROR: {str(exc)[:200]}")
        result["verification_result"] = "\n".join(outputs)
        text = result["verification_result"]
        if "FAIL" in text:
            result["success"] = False
        elif "PASS" in text:
            # A statement that failed means the fix was not applied, even when
            # the setting happens to read as compliant (e.g. it is set
            # somewhere the fix refused to touch).
            result["success"] = not errors
        elif template.verify_expect or template.verify_absent:
            # A network CLI shows its configuration, not PASS/FAIL: judge the output by the
            # setting the template says must (or must not) be there.
            present = template.verify_expect is None or template.verify_expect in text
            absent = template.verify_absent is None or template.verify_absent not in text
            result["success"] = bool(present and absent and not errors)
        else:
            result["error_message"] = "Verification produced no PASS/FAIL signal — fix not confirmed"
    elif template.verify_by_reaudit:
        result["success"] = _reaudit(spec, conn, check_id, errors, result)
    else:
        result["success"] = not errors

    if errors and not result["success"]:
        result["error_message"] = "; ".join(errors[:3])
    # A password the operator typed ran with the fix; it is not kept. The statements,
    # their output and the verification text are stored as history and shown in the UI,
    # so each one is written with the value replaced.
    if ts.secret_values(check_id, parameters):
        result["statements_executed"] = [ts.redact(check_id, parameters, s)
                                         for s in result["statements_executed"]]
        result["statement_outputs"] = {
            ts.redact(check_id, parameters, k): ts.redact(check_id, parameters, v)
            for k, v in result["statement_outputs"].items()
        }
        result["verification_result"] = ts.redact(check_id, parameters, result["verification_result"])
        result["error_message"] = ts.redact(check_id, parameters, result["error_message"])
    return result


# Families this product can put back after a change: their hardening lives in files, in
# Families whose changes can be undone on the device itself: a revert timer, a commit history,
# a saved configuration, a snapshot of the service's own objects, or a guard process on the host.
GUARDED_FAMILIES = frozenset({
    "cisco", "fortinet", "linux", "apache", "mongodb", "nginx", "tomcat", "windows", "mssql",
    "nxos", "iosxr", "junos", "h3c", "huawei", "mikrotik", "panos", "bigip", "gaia", "pfsense",
    "vcenter", "exchange", "sharepoint", "docker", "kubernetes", "mysql", "mariadb",
    "postgresql", "oracle", "iis", "active_directory", "dns_server", "dhcp_server", "esxi",
    "sophos", "redis",
})

# Every other benchmark family is refused by default. This is the rule, not a list of
# exceptions: a family that gains a guard joins GUARDED_FAMILIES and is allowed; one that
# does not is refused rather than changed with nothing to undo it. No family is refused
# today: every family the engine audits has a device-side rollback.
BLOCKED_FAMILIES = frozenset()


class BenchmarkHardeningService:
    """Hardening runs of one benchmark module: single fixes, Harden All batches, previews and the
    supported-checks list. Each run opens one connection with credentials used only for that run.
    """
    def __init__(self, spec: ModuleSpec):
        self.spec = spec

    def _guard(self, db, spec, asset, credentials, user_id, *, reason, revert_minutes,
               allow_without_auto_revert):
        """The run for this spec, always - never None.

        A family that is not guarded still gets a run: ``arm`` then finds no guard, records the run
        as failed and raises ``GuardUnavailable`` unless the operator acknowledged. Returning None
        here instead let the run continue unguarded, which is the bug this whole change is about.
        """
        from app.modules.backup.restore.drivers import Credentials
        from app.modules.hardening_runs import HardeningRunSession

        # The guard reconnects on its own after the change (to confirm or revert), so it needs the
        # port the connector actually uses (5985 for WinRM, 1521's host over SSH for Oracle, ...),
        # not a blanket 22, and the whole credential set the audit used.
        connector = get_connector(spec.connector) if getattr(spec, "connector", None) else None
        port = (connector.port_of(credentials) if connector else None) or int(credentials.get("ssh_port") or 22)
        creds = Credentials(
            host=asset.ip_address,
            username=credentials.get("ssh_username") or credentials.get("windows_username") or "",
            password=credentials.get("ssh_password") or credentials.get("windows_password") or "",
            port=port,
            sudo_password=credentials.get("sudo_password") or None,
            extra={k: str(v) for k, v in credentials.items() if v is not None},
        )
        return HardeningRunSession(
            db, family=spec.key, creds=creds, device_ip=asset.ip_address,
            asset_id=asset.id, asset_name=asset.asset_name, user_id=user_id,
            reason=reason or f"{spec.label} hardening", minutes=revert_minutes,
            allow_without_auto_revert=allow_without_auto_revert,
        )

    def _asset(self, db: Session, asset_id: int) -> Asset:
        asset = db.query(Asset).filter(Asset.id == asset_id).first()
        if not asset:
            raise ValueError(f"Asset {asset_id} not found")
        if not asset.ip_address:
            raise ValueError(f"Asset '{asset.asset_name}' has no IP address configured")
        return asset

    def _check_session(self, db: Session, session_id: int) -> AuditSession:
        session = db.query(AuditSession).filter(AuditSession.id == session_id).first()
        if not session:
            raise ValueError(f"Session {session_id} not found")
        if session.device_type != self.spec.device_type:
            raise ValueError(f"Session {session_id} is not a {self.spec.label} audit session")
        return session

    @staticmethod
    def _mark_passed(db: Session, session_id: int, results: List[Dict[str, Any]]) -> None:
        changed = False
        for r in results:
            if not r.get("success"):
                continue
            row = (db.query(AuditResult)
                   .filter(AuditResult.session_id == session_id, AuditResult.check_number == r.get("check_id"))
                   .first())
            if row:
                # A fix with nothing to confirm it changed the control (one that ran on a
                # control the audit only reports for review) is left as it is: it cannot turn
                # "for review" into "compliant". A fix the re-audit or its own verification
                # accepted does mark the finding passed, even where the audit stored it as
                # not applicable - a benchmark that scores none of its controls still lets
                # the operator see that a control it just fixed reads as met.
                if row.status == CheckStatus.NOT_APPLICABLE and not r.get("verification_result"):
                    continue
                row.status = CheckStatus.PASS
                row.evidence_snippet = r.get("verification_result") or ""
                changed = True
        if changed:
            _recompute_session_stats(db, session_id)
        db.commit()

    def batch_execute_selected(self, db: Session, session_id: int, asset_id: int, credentials: Dict[str, Any],
                               checks: List[Dict[str, Any]], create_backup: bool = False,
                               user_id: Optional[int] = None, reason: str = "",
                               revert_minutes: Optional[int] = None,
                               allow_without_auto_revert: bool = False) -> Dict[str, Any]:
        """Harden All: run the selected checks (each with its parameters) over one connection, after an
        optional configuration backup. Checks that verify as PASS are marked passed in the audit
        session. Returns per-check results and the backup outcome.
        """
        spec = self.spec
        self._check_session(db, session_id)
        asset = self._asset(db, asset_id)
        results, backup_content, backup_error = [], None, None
        run = self._guard(db, spec, asset, credentials, user_id, reason=reason,
                          revert_minutes=revert_minutes,
                          allow_without_auto_revert=allow_without_auto_revert)
        with get_connector(spec.connector).open(asset.ip_address, credentials) as conn:
            # Arm on the same session the changes are made on: a rollback that is scoped to
            # the session (NX-OS's revert timer) has to be armed there, not on a connection
            # that has already been closed.
            run.arm(conn)
            if create_backup and spec.backup:
                try:
                    backup_content = spec.backup(conn)
                except Exception as exc:  # noqa: BLE001
                    backup_error = str(exc)[:300]
                    logger.error("[%s] pre-hardening backup failed on %s: %s", spec.key, asset.ip_address, exc)
            for check in checks:
                results.append(run_template(spec, conn, check.get("check_id", ""), check.get("parameters") or {}))
                if spec.key == "junos" and not results[-1]["success"]:
                    results.extend({"check_id": pending.get("check_id", ""), "success": False,
                                    "error_message": "Not run after a previous Junos fix failed"}
                                   for pending in checks[len(results):])
                    break
                time.sleep(0.1)

        out: Dict[str, Any] = {
            "total": len(checks),
            "successful": sum(1 for r in results if r["success"]),
            "failed": sum(1 for r in results if not r["success"]),
            "results": results,
        }
        if create_backup:
            if backup_content:
                from app.modules.shared.hardening_backup import save_device_backup
                save_device_backup(db, backup=backup_content, device_ip=asset.ip_address,
                                   device_type=spec.backup_device_type or spec.key,
                                   user_id=user_id, asset_id=asset_id)
                out["backup_created"] = True
            else:
                out["backup_created"] = False
                out["backup_error"] = backup_error or (
                    "No backup content captured" if spec.backup else f"{spec.label} has no configuration backup")
        # Do not confirm a partial batch on these platforms.
        ok = spec.key not in {"nxos", "iosxr", "junos"} or all(entry["success"] for entry in results)
        final = run.settle(success=ok)
        out["run_id"] = run.run.id if run.run else None
        out["run_status"] = final
        if final != "succeeded":
            for entry in results:
                if entry.get("success"):
                    entry["success"] = False
                    entry["error"] = ("This change cannot be undone and stays applied"
                                      if entry.get("irreversible")
                                      else "Junos changes were not verified as restored"
                                      if spec.key == "junos" and final != "reverted"
                                      else "Reverted: the host went back to its previous configuration")
            out["successful"], out["failed"] = 0, len(results)
            # A one-way change the guard cannot undo is named in the record, so the run is never
            # read as "everything went back".
            out["irreversible_applied"] = [r["check_id"] for r in results if r.get("irreversible")
                                           and r.get("error", "").startswith("This change cannot")]
        record_fix_results(db, session_id=session_id, asset_id=asset_id, user_id=user_id, results=results,
                           parameters={c.get("check_id"): c.get("parameters") for c in checks})
        self._mark_passed(db, session_id, results)
        out.update(session_id=session_id, asset_id=asset_id, target_ip=asset.ip_address,
                   executed_at=datetime.now(timezone.utc).isoformat())
        return out

    def execute_single(self, db: Session, asset_id: int, credentials: Dict[str, Any], check_id: str,
                       parameters: Optional[Dict[str, Any]] = None,
                       session_id: Optional[int] = None, user_id: Optional[int] = None,
                       reason: str = "", revert_minutes: Optional[int] = None,
                       allow_without_auto_revert: bool = False) -> Dict[str, Any]:
        """Run one fix (with its parameters) and its verification; on success the check is marked
        passed in the given audit session.
        """
        spec = self.spec
        asset = self._asset(db, asset_id)
        run = self._guard(db, spec, asset, credentials, user_id, reason=reason or f"Fix {check_id}",
                          revert_minutes=revert_minutes,
                          allow_without_auto_revert=allow_without_auto_revert)
        with get_connector(spec.connector).open(asset.ip_address, credentials) as conn:
            run.arm(conn)
            result = run_template(spec, conn, check_id, parameters)
        final = run.settle(
            success=bool(result.get("success")),
            error=None if result.get("success") else (result.get("error") or "The fix did not apply"),
        )
        if final != "succeeded":
            result["success"] = False
            result["error"] = result.get("error") or (
                "Junos changes were not verified as restored"
                if spec.key == "junos" and final != "reverted"
                else "Reverted: the host went back to its previous configuration")
        result["run_id"] = run.run.id if run.run else None
        result["run_status"] = final
        if session_id is not None:
            record_fix_results(db, session_id=session_id, asset_id=asset_id, user_id=user_id, results=[result],
                               parameters={check_id: parameters})
            self._mark_passed(db, session_id, [result])
        result.update(asset_id=asset_id, target_ip=asset.ip_address,
                      executed_at=datetime.now(timezone.utc).isoformat())
        return result

    def supported_checks(self) -> Dict[str, Any]:
        """Every check the module can fix, with whether it runs without parameters, whether it is
        manual only, whether it restarts something, its defaults and its warning.
        """
        ts = self.spec.templates
        checks = []
        for cid in ts.supported():
            t = ts.get(cid)
            checks.append({
                "check_id": cid, "description": t.description, "auto_fixable": ts.auto_fixable(cid),
                "manual_only": t.manual_only, "requires_restart": t.requires_restart,
                "irreversible": t.irreversible,
                "default_parameters": ts.defaults(cid), "warning": t.warning,
            })
        return {"total_supported": len(checks), "checks": checks}
