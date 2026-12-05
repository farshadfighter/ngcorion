"""
Apache Tomcat Hardening SSH Executor

Runs a template's commands as one shell session on the host (so the
CATALINA_HOME/CATALINA_BASE the preamble resolves stay in scope), restarts
Tomcat when the change needs it, and only then runs the verification.

A fix whose restart left Tomcat dead is reported as failed, not passed: the
audit row must keep its FAIL if the host is no longer serving.
"""

import logging
import shlex
import time
from typing import Any, Dict, List, Optional

from app.core.secret_redaction import redact_text
from app.modules.linux.common.fast_ssh_runner import HardeningSSHRunner

from ..audit.audit_commands import PREAMBLE
from .command_templates import (
    get_tomcat_hardening_template,
    get_tomcat_template_commands,
    get_tomcat_verify_commands,
)

logger = logging.getLogger(__name__)

# Config trees snapshotted before a change. The $CH/$CB variables are expanded
# by the remote shell, so the same list covers every installation layout.
TOMCAT_BACKUP_PATHS = [
    "$CH/conf/*.xml", "$CH/conf/*.properties", "$CH/conf/*.policy",
    "$CH/bin/*.sh",
    "$CB/conf/*.xml", "$CB/conf/*.properties", "$CB/conf/*.policy",
    "$CB/bin/*.sh",
    "$CB/conf/Catalina/localhost/*.xml",
]


class TomcatHardeningExecutionResult:
    """Result object for a single hardening operation."""

    def __init__(self, check_id: str):
        self.check_id = check_id
        self.check_title: str = ""
        self.success: bool = False
        self.commands_executed: List[str] = []
        self.command_outputs: Dict[str, str] = {}
        self.verification_result: Optional[str] = None
        self.error_message: Optional[str] = None
        self.requires_service_restart: bool = False
        self.service_restarted: bool = False
        self.manual_only: bool = False
        self.manual_steps: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check_id": self.check_id,
            "check_title": self.check_title,
            "success": self.success,
            "commands_executed": self.commands_executed,
            "command_outputs": self.command_outputs,
            "verification_result": self.verification_result,
            "error_message": self.error_message,
            "requires_service_restart": self.requires_service_restart,
            "service_restarted": self.service_restarted,
            "manual_only": self.manual_only,
            "manual_steps": self.manual_steps,
        }


class TomcatSSHExecutor:
    """Executes Tomcat hardening commands over SSH with sudo."""

    def __init__(self, ip: str, username: str, password: str,
                 sudo_password: Optional[str] = None, port: int = 22):
        self.ip = ip
        self.username = username
        self.password = password
        self.sudo_password = sudo_password or password
        self.port = port
        self.ssh_client: Optional[HardeningSSHRunner] = None
        self._connected = False

    def connect(self) -> None:
        if self._connected:
            return
        self.ssh_client = HardeningSSHRunner(
            ip=self.ip, username=self.username, password=self.password,
            sudo_password=self.sudo_password, port=self.port,
        )
        self.ssh_client.connect()
        self._connected = True

    def disconnect(self) -> None:
        if self.ssh_client:
            self.ssh_client.disconnect()
        self._connected = False

    def execute_command(self, command: str, use_sudo: bool = True, timeout: int = 120) -> str:
        if not self._connected:
            raise RuntimeError("Not connected to SSH")
        if use_sudo:
            command = f"sh -c {shlex.quote(command)}"
        return self.ssh_client.send_command(command, use_sudo=use_sudo, timeout=timeout)

    def backup_config(self) -> str:
        """Snapshot every Tomcat configuration file into one text bundle."""
        from app.modules.shared.hardening_backup import bundle_header, build_file_bundle_command

        if not self._connected:
            raise RuntimeError("Not connected to SSH")
        body = self.execute_command(
            PREAMBLE + "\n" + build_file_bundle_command(TOMCAT_BACKUP_PATHS), use_sudo=True)
        if not body or not body.strip():
            raise RuntimeError("Tomcat config backup returned no content")
        return bundle_header("tomcat", self.ip) + body

    def restart_tomcat(self) -> bool:
        """Restart the service, then confirm Tomcat is actually running."""
        script = PREAMBLE + """
unit=$(systemctl list-units --type=service --all --no-legend 2>/dev/null \
  | awk '{print $1}' | grep -i tomcat | head -1)
if [ -n "$unit" ]; then
  systemctl restart "$unit" >/dev/null 2>&1
  state=$(systemctl is-active "$unit" 2>/dev/null)
  [ "$state" = "active" ] && echo ACTIVE || echo "INACTIVE:$unit:$state"
else
  "$CH/bin/shutdown.sh" >/dev/null 2>&1 || true
  sleep 2
  "$CH/bin/startup.sh" >/dev/null 2>&1 || true
  sleep 4
  if ps -eo args= 2>/dev/null | grep -q '[c]atalina'; then echo ACTIVE; else echo INACTIVE:no-service; fi
fi
"""
        try:
            output = self.execute_command(script, use_sudo=True, timeout=180)
            ok = "ACTIVE" in (output or "") and "INACTIVE" not in (output or "")
            if ok:
                logger.info("Restarted Tomcat on %s", self.ip)
            else:
                logger.error("Tomcat did not come back on %s: %r", self.ip, output)
            return ok
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to restart Tomcat on %s: %s", self.ip, exc)
            return False

    def execute_hardening(self, check_id: str,
                          parameters: Optional[Dict[str, str]] = None) -> TomcatHardeningExecutionResult:
        result = TomcatHardeningExecutionResult(check_id)
        template = get_tomcat_hardening_template(check_id)
        if not template:
            result.error_message = f"No hardening template found for {check_id}"
            return result
        result.check_title = template.description

        if template.manual_only:
            result.manual_only = True
            result.manual_steps = template.manual_steps
            result.error_message = ("Manual control: apply the steps below on the host, "
                                    "then re-run the audit.")
            return result

        commands = get_tomcat_template_commands(check_id)
        if not commands:
            result.error_message = f"No commands generated for {check_id}"
            return result

        try:
            script = PREAMBLE + "\n" + "\n".join(commands)
            result.commands_executed = commands
            output = self.execute_command(script, use_sudo=True, timeout=180)
            result.command_outputs["script"] = output or "(no output)"
            logger.info("Applied %s on %s", check_id, self.ip)
        except Exception as exc:  # noqa: BLE001
            result.error_message = f"Command failed: {exc}"
            logger.error("Command failed on %s for %s: %s", self.ip, check_id, exc)
            return result

        result.requires_service_restart = template.requires_service_restart
        if template.requires_service_restart:
            result.service_restarted = self.restart_tomcat()

        verify_commands = get_tomcat_verify_commands(check_id)
        if verify_commands:
            try:
                vout = self.execute_command(
                    PREAMBLE + "\n" + "\n".join(verify_commands), use_sudo=True, timeout=120)
                result.verification_result = vout
                combined = (vout or "").upper()
                if "PASS" in combined and "FAIL" not in combined:
                    result.success = True
                elif "FAIL" in combined:
                    result.success = False
                    result.error_message = "Verification failed"
                else:
                    result.success = False
                    result.error_message = "Verification did not return an explicit PASS marker"
            except Exception as exc:  # noqa: BLE001
                result.success = False
                result.verification_result = f"VERIFY_ERROR: {exc}"
                result.error_message = "Verification command failed"
        else:
            result.success = True

        if template.requires_service_restart and not result.service_restarted:
            result.success = False
            if not result.error_message:
                result.error_message = ("Tomcat did not come back after the change - the "
                                        "configuration may be invalid; fix not confirmed")

        logger.info("Hardening %s %s on %s", check_id,
                    "succeeded" if result.success else "failed", self.ip)
        return result

    def execute_batch(self, checks: List[Dict[str, Any]]) -> List[TomcatHardeningExecutionResult]:
        results = []
        for check in checks:
            check_id = check.get("check_id")
            if not check_id:
                continue
            results.append(self.execute_hardening(check_id, check.get("parameters")))
            time.sleep(0.3)
        return results

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.disconnect()


class TomcatHardeningBatchExecutor:
    """High-level executor for batch hardening operations."""

    def __init__(self, ip: str, username: str, password: str,
                 sudo_password: Optional[str] = None, port: int = 22):
        self.ip = ip
        self.username = username
        self.password = password
        self.sudo_password = sudo_password or password
        self.port = port

    def _executor(self) -> TomcatSSHExecutor:
        return TomcatSSHExecutor(
            ip=self.ip, username=self.username, password=self.password,
            sudo_password=self.sudo_password, port=self.port,
        )

    def execute_checks(self, checks: List[Dict[str, Any]]) -> Dict[str, Any]:
        with self._executor() as executor:
            results = executor.execute_batch(checks)
        successful = sum(1 for r in results if r.success)
        return {
            "total": len(results),
            "successful": successful,
            "failed": len(results) - successful,
            "service_restarts": sum(1 for r in results if r.service_restarted),
            "results": [r.to_dict() for r in results],
        }

    def execute_auto_harden(self, check_ids: List[str],
                            default_parameters: Dict[str, str] = None) -> Dict[str, Any]:
        from .parameter_metadata import is_tomcat_check_auto_fixable

        auto_fixable = [cid for cid in check_ids if is_tomcat_check_auto_fixable(cid)]
        skipped = [cid for cid in check_ids if cid not in auto_fixable]

        results = []
        successful = failed = 0
        with self._executor() as executor:
            for check_id in auto_fixable:
                result = executor.execute_hardening(check_id, default_parameters)
                results.append(result.to_dict())
                if result.success:
                    successful += 1
                else:
                    failed += 1

        return {
            "total_requested": len(check_ids),
            "auto_fixable": len(auto_fixable),
            "skipped": skipped,
            "successful": successful,
            "failed": failed,
            "results": results,
        }

    def execute_selected(self, checks: List[Dict[str, Any]],
                         create_backup: bool = False) -> Dict[str, Any]:
        results = []
        successful = failed = 0
        backup_content = backup_error = None

        with self._executor() as executor:
            if create_backup:
                try:
                    backup_content = executor.backup_config()
                except Exception as exc:  # noqa: BLE001
                    backup_error = str(exc)
                    logger.error("Tomcat pre-hardening backup failed on %s: %s", self.ip, exc)

            for check in checks:
                check_id = check.get("check_id")
                result = executor.execute_hardening(check_id, check.get("parameters"))
                results.append(result.to_dict())
                if result.success:
                    successful += 1
                else:
                    failed += 1

        return {
            "total": len(checks),
            "successful": successful,
            "failed": failed,
            "results": results,
            "backup_content": backup_content,
            "backup_error": backup_error,
        }

    def execute_single(self, check_id: str,
                       parameters: Dict[str, str] = None) -> Dict[str, Any]:
        with self._executor() as executor:
            return executor.execute_hardening(check_id, parameters).to_dict()
