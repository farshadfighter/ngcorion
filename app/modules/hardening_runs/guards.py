"""
The device-side rollback a hardening run is wrapped in.

A backup taken before a change is not a rollback: putting it back needs the
access the change may have just taken away. What makes a hardening run
recoverable is the device's own dead-man switch - IOS's revert timer, FortiOS's
cfg-save revert, or a timer process on a Linux host - armed *before* anything
is written and released only once a fresh connection has proved the change is
safe to keep.

Each family arms differently:

* cisco     - IOS owns it. The intent is set on the client and the next config
              session is entered with ``configure terminal revert timer N``, so
              the change and its timer are one session. Confirming is
              ``configure confirm`` followed by the save; reverting is
              ``configure revert now``.
* fortinet  - a global setting, independent of the session: set ``cfg-save
              revert`` with a timeout, then change. Confirming saves and puts
              the original ``cfg-save`` mode back.
* linux/apache/mongodb
            - a guard process on the host: snapshot the family's files, then a
              ``nohup`` timer that puts them back unless it is killed. It
              survives the SSH session, which is the whole point - the change
              that locks us out is usually the one that reloads sshd.

Nothing here is specific to one check: hardening commands are produced as the
run goes, so the guard covers the family's whole backup path list, not only
the files a particular check touches.
"""
import logging
import re
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Tuple

from app.modules.backup.restore import file_bundle
from app.modules.backup.restore.drivers import Credentials

logger = logging.getLogger(__name__)

FAMILIES = ("cisco", "fortinet", "linux", "apache", "mongodb", "nginx", "tomcat", "windows",
            "mssql", "nxos", "iosxr", "junos", "h3c", "huawei", "mikrotik", "panos", "bigip",
            "gaia", "pfsense", "oracle", "iis", "active_directory", "dns_server", "dhcp_server", "esxi", "sophos", "redis")

# Below this, a run is more likely to be reverted by its own timer than to be
# finished and confirmed. Above it, a broken change keeps the device out of
# reach for that long. Ten minutes is the restore module's default too.
MIN_REVERT_MINUTES = 5
MAX_REVERT_MINUTES = 120
DEFAULT_REVERT_MINUTES = 10


class GuardError(RuntimeError):
    """The guard could not be armed, released or used; the run must not go on."""


class GuardUnavailable(GuardError):
    """This device cannot roll itself back, and running without it was not confirmed."""


def clamp_minutes(minutes: Optional[int]) -> int:
    if not minutes:
        return DEFAULT_REVERT_MINUTES
    return max(MIN_REVERT_MINUTES, min(MAX_REVERT_MINUTES, int(minutes)))


def _winrm_executor(creds: Credentials):
    """A connected WinRM executor with the settings the run itself connected with.

    WinRM can run on 5985 (HTTP) or 5986 (HTTPS), with NTLM, Kerberos, CredSSP or Basic, and the
    TLS certificate may or may not be validated. The run's connector carries those in
    ``creds.extra``; reconnecting with the defaults would fail on a 5986 or Kerberos listener,
    which is exactly the confirm/revert/probe session that has to work after the change.
    """
    from app.core.config import settings
    from app.modules.windows.hardening.winrm_executor import WindowsWinRMExecutor

    extra = creds.extra or {}
    verify = extra.get("verify_ssl")
    if isinstance(verify, str):
        verify = verify.strip()
        verify = None if not verify else verify.lower() not in ("false", "0", "no", "off")
    if verify is None:
        verify = settings.WINRM_VERIFY_SSL
    executor = WindowsWinRMExecutor(
        ip=creds.host, username=creds.username, password=creds.password,
        port=creds.port or 5985,
        transport=extra.get("transport") or "ntlm",
        verify_ssl=bool(verify),
    )
    executor.connect()
    return executor


class BaseGuard:
    """What the run service drives. One instance per run."""

    family = ""
    method = ""

    def __init__(self, creds: Credentials, run_id: int = 0):
        self.creds = creds
        self.run_id = run_id

    # -- before the change --------------------------------------------------

    def available(self, executor=None) -> Tuple[bool, str]:
        """(can the device roll itself back, why not). With no executor a family that always can
        answers without connecting.
        """
        return False, f"{self.family} has no device-side rollback"

    def arm(self, executor, minutes: int) -> None:
        """Arrange the rollback before anything is written."""
        raise GuardUnavailable(f"{self.family} cannot arm a rollback")

    # -- after the change ---------------------------------------------------

    def confirm(self) -> None:
        """Keep the change: save it and release the guard, over a fresh connection."""
        raise GuardError(f"{self.family} has no confirm")

    def revert_now(self) -> bool:
        """Undo the change immediately. False: the guard could not be reached and is left to fire on
        its own.
        """
        return False

    def probe_access(self) -> bool:
        """Open a fresh connection and close it again.

        This is the step a restore has and a hardening run did not: proving the change did not
        take the access away, on a new session rather than the one that made the change.
        """
        return False

    def close(self) -> None:
        """Drop whatever connection this guard still holds."""


# --------------------------------------------------------------------------- #
#  Cisco IOS                                                                  #
# --------------------------------------------------------------------------- #

class CiscoGuard(BaseGuard):
    """IOS's own revert timer. The archive feature is a precondition: without it
    ``configure terminal revert timer`` is refused, so the run must not start.
    """

    family = "cisco"
    method = "configure terminal revert timer"

    def available(self, executor=None) -> Tuple[bool, str]:
        if executor is None:
            return False, "IOS rollback needs a connection to check the archive feature"
        try:
            out = executor.ssh_client.send_command("show archive", timeout=30)
        except Exception as exc:  # noqa: BLE001 - an unreadable check is not a yes
            return False, f"Could not read 'show archive': {exc}"
        if re.search(r"not enabled|invalid input|% ?incomplete", out or "", re.I) \
                or "archive" not in (out or "").lower():
            return False, ("The device's archive feature is not configured, so IOS cannot roll "
                           "back on its own (configure 'archive' + 'path' to enable it).")
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        """Set the intent on the client. The next configuration session is entered with the
        timer, so the changes and their rollback are the same IOS session.
        """
        client = executor.ssh_client
        if client is None:
            raise GuardError("Not connected to the device")
        if not getattr(client, "_in_enable_mode", False) and not client._ensure_enable_mode():
            raise GuardError("Cannot enter privileged mode to arm the revert timer")
        client.arm_revert(minutes)

    def confirm(self) -> None:
        from app.modules.cisco.hardening.ssh_executor import CiscoHardeningExecutor

        with CiscoHardeningExecutor(
            ip=self.creds.host, username=self.creds.username, password=self.creds.password,
            secret=self.creds.secret, port=self.creds.port,
        ) as executor:
            if not getattr(executor.ssh_client, "_in_enable_mode", False):
                executor.ssh_client._ensure_enable_mode()
            executor.ssh_client.connection.send_command("configure confirm", expect_string=r"#")
            executor.save_config()

    def revert_now(self) -> bool:
        from app.modules.cisco.hardening.ssh_executor import CiscoHardeningExecutor

        try:
            with CiscoHardeningExecutor(
                ip=self.creds.host, username=self.creds.username, password=self.creds.password,
                secret=self.creds.secret, port=self.creds.port,
            ) as executor:
                executor.ssh_client.connection.send_command_timing("configure revert now")
            return True
        except Exception:  # noqa: BLE001 - the timer is still armed; it will fire
            logger.exception("[hardening-guard] Immediate revert on %s failed", self.creds.host)
            return False

    def probe_access(self) -> bool:
        from app.modules.cisco.hardening.ssh_executor import CiscoHardeningExecutor

        try:
            with CiscoHardeningExecutor(
                ip=self.creds.host, username=self.creds.username, password=self.creds.password,
                secret=self.creds.secret, port=self.creds.port,
            ) as executor:
                return bool(executor.test_connectivity())
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  FortiGate                                                                  #
# --------------------------------------------------------------------------- #

class FortiGateGuard(BaseGuard):
    """FortiOS's ``cfg-save revert``: unless the configuration is saved within the timeout, the
    device reloads the saved one.
    """

    family = "fortinet"
    method = "cfg-save revert"

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self.original_cfg_save = "automatic"
        self.vdom_mode = False
        self._armed = False

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def _global(self, lines):
        return ["config global", *lines, "end"] if self.vdom_mode else lines

    def _client(self):
        from app.modules.fortinet.hardening.ssh_executor import FortiGateHardeningExecutor

        executor = FortiGateHardeningExecutor(
            ip=self.creds.host, username=self.creds.username, password=self.creds.password,
            port=self.creds.port,
        ).__enter__()
        try:
            self.vdom_mode = bool(executor.ssh_client.is_vdom_enabled())
        except Exception:  # noqa: BLE001
            self.vdom_mode = False
        return executor

    def _send(self, client, cmd: str) -> str:
        from app.modules.backup.restore.drivers import _FORTI_BAD

        out = client._raw_send(cmd)
        if _FORTI_BAD.search(out or ""):
            bad = next((l for l in out.splitlines() if _FORTI_BAD.search(l)), (out or "").strip()[:200])
            raise GuardError(f"The device rejected '{cmd.strip()}': {bad.strip()}")
        return out

    def arm(self, executor, minutes: int) -> None:
        """A global setting, so it is armed on the live session before the change."""
        client = executor.ssh_client
        try:
            live = client.send_raw("show full-configuration")
            m = re.search(r"set cfg-save (\w+)", live or "")
            if m:
                self.original_cfg_save = m.group(1)
            self.vdom_mode = bool(client.is_vdom_enabled())
        except Exception:  # noqa: BLE001 - defaults are safe: automatic, no vdom
            pass
        for cmd in self._global([
            "config system global",
            f"set cfg-revert-timeout {int(minutes) * 60}",
            "set cfg-save revert",
            "end",
        ]):
            self._send(client, cmd)
        self._armed = True

    def confirm(self) -> None:
        executor = self._client()
        try:
            client = executor.ssh_client
            if self._armed:
                self._send(client, "execute cfg save")
            for cmd in self._global(["config system global",
                                     f"set cfg-save {self.original_cfg_save}", "end"]):
                self._send(client, cmd)
            if self.original_cfg_save != "automatic":
                self._send(client, "execute cfg save")
        finally:
            executor.__exit__(None, None, None)

    def revert_now(self) -> bool:
        try:
            executor = self._client()
            try:
                conn = executor.ssh_client._connection
                out = conn.send_command_timing("execute cfg reload", strip_prompt=False,
                                               strip_command=False)
                if re.search(r"\(y/n\)", out or "", re.I):
                    conn.send_command_timing("y", strip_prompt=False, strip_command=False)
            finally:
                executor.__exit__(None, None, None)
            return True
        except Exception:  # noqa: BLE001
            logger.exception("[hardening-guard] Immediate revert on %s failed", self.creds.host)
            return False

    def probe_access(self) -> bool:
        from app.modules.fortinet.hardening.ssh_executor import FortiGateHardeningExecutor

        try:
            with FortiGateHardeningExecutor(
                ip=self.creds.host, username=self.creds.username, password=self.creds.password,
                port=self.creds.port,
            ) as executor:
                return bool(executor.test_connectivity())
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  Linux / Apache / MongoDB                                                   #
# --------------------------------------------------------------------------- #

class FileGuard(BaseGuard):
    """A guard process on the host holding the files as they were.

    It is started with ``nohup`` so it outlives this SSH session: the check most
    likely to lock an operator out is the one that reloads sshd, and a timer
    living inside the session it just broke would be no use.
    """

    def __init__(self, creds: Credentials, run_id: int = 0, family: str = "linux"):
        super().__init__(creds, run_id)
        self.family = family
        self.method = "revert timer on the host"
        self.workdir = f"/var/tmp/ngcorion-hardening-{int(run_id) or 0}"
        self.timer_pid: Optional[str] = None
        self._runner = None

    def _open(self):
        from app.modules.linux.common.fast_ssh_runner import HardeningSSHRunner

        runner = HardeningSSHRunner(
            ip=self.creds.host, username=self.creds.username, password=self.creds.password,
            sudo_password=self.creds.sudo_password or self.creds.password, port=self.creds.port,
        )
        runner.connect()
        return runner

    def _sudo(self, runner, command: str, timeout: int = 120):
        import shlex

        return runner.send_command_with_status(f"sh -c {shlex.quote(command)}", use_sudo=True,
                                               timeout=timeout)

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        """Snapshot every file this family backs up, then start the timer that puts them back."""
        paths = file_bundle.family_paths(self.family)
        self._runner = self._open()
        try:
            out, status = self._sudo(self._runner,
                                     file_bundle.snapshot_paths_command(paths, self.workdir))
            if status != 0:
                raise GuardError(f"Could not save the files before changing them: "
                                 f"{(out or '').strip()[-300:]}")
            revert = file_bundle.revert_paths_script(paths, self.family, self.workdir)
            out, status = self._sudo(self._runner,
                                     file_bundle.arm_timer_command(self.workdir, minutes, revert))
            if status != 0:
                raise GuardError(f"Could not start the revert timer: {(out or '').strip()[-300:]}")
            self.timer_pid = (out or "").strip().splitlines()[-1].strip() if (out or "").strip() else None
        finally:
            self.close()

    def confirm(self) -> None:
        runner = self._open()
        try:
            out, status = self._sudo(runner, file_bundle.disarm_command(self.timer_pid, self.workdir))
            if status != 0:
                raise GuardError(f"Could not release the revert timer: {(out or '').strip()[-300:]}")
        finally:
            try:
                runner.disconnect()
            except Exception:  # noqa: BLE001
                pass

    def revert_now(self) -> bool:
        try:
            runner = self._open()
            try:
                paths = file_bundle.family_paths(self.family)
                revert = file_bundle.revert_paths_script(paths, self.family, self.workdir)
                out, status = self._sudo(runner, revert, timeout=180)
                if status != 0:
                    # Files are not proven back: keep the timer directory so the
                    # revert can be retried and report the failure.
                    logger.warning("[hardening-guard] Revert on %s failed (exit %s): %s",
                                   self.creds.host, status, (out or "").strip()[-200:])
                    return False
                out, status = self._sudo(
                    runner, file_bundle.disarm_command(self.timer_pid, self.workdir))
                if status != 0:
                    logger.warning("[hardening-guard] Could not release the revert timer on %s: %s",
                                   self.creds.host, (out or "").strip()[-200:])
                    return False
                for cmd in file_bundle.commands_for_paths(paths, self.family, "validate"):
                    out, status = self._sudo(runner, cmd)
                    if status != 0:
                        logger.warning("[hardening-guard] %s failed after the revert on %s: %s",
                                       cmd, self.creds.host, (out or "").strip()[-200:])
            finally:
                try:
                    runner.disconnect()
                except Exception:  # noqa: BLE001
                    pass
            return True
        except Exception:  # noqa: BLE001
            logger.exception("[hardening-guard] Immediate revert on %s failed", self.creds.host)
            return False

    def close(self) -> None:
        runner, self._runner = self._runner, None
        if runner is not None:
            try:
                runner.disconnect()
            except Exception:  # noqa: BLE001
                pass

    def probe_access(self) -> bool:
        try:
            runner = self._open()
            try:
                out, status = self._sudo(runner, "true", timeout=30)
                return status == 0
            finally:
                try:
                    runner.disconnect()
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001
            return False


class TomcatFileGuard(FileGuard):
    """The file guard for Tomcat, whose configuration lives wherever the host
    installed it.

    CATALINA_HOME/CATALINA_BASE are resolved on the host first and the concrete
    files are listed, so the snapshot covers a custom prefix (and the shell's
    quoting in the snapshot command, which does not expand globs, cannot miss
    them).
    """

    family = "tomcat"
    method = "revert timer on the host"

    _DISCOVER = (
        'CH=""; '
        'for p in /opt/tomcat /opt/tomcat* /usr/share/tomcat* /usr/local/tomcat* '
        '/var/lib/tomcat* /srv/tomcat*; do '
        '[ -f "$p/bin/catalina.sh" ] && CH="$p" && break; done; '
        '[ -z "$CH" ] && CH=$(ps -eo args= 2>/dev/null '
        "| grep -oE '\\-Dcatalina\\.home=[^ ]+' | head -1 | cut -d= -f2); "
        'CB=$(ps -eo args= 2>/dev/null '
        "| grep -oE '\\-Dcatalina\\.base=[^ ]+' | head -1 | cut -d= -f2); "
        '[ -z "$CB" ] && CB="$CH"; '
        'find "$CH/conf" "$CB/conf" "$CH/bin" "$CB/bin" '
        r'\( -name "*.xml" -o -name "*.properties" -o -name "*.policy" -o -name "*.sh" \) '
        "-type f 2>/dev/null | sort -u"
    )

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id, "tomcat")
        self.paths: List[str] = []

    def _snapshot_paths(self) -> List[str]:
        if not self.paths:
            raise GuardError("Tomcat configuration paths were not resolved before the change")
        return self.paths

    def arm(self, executor, minutes: int) -> None:
        self._runner = self._open()
        try:
            out, status = self._sudo(self._runner, self._DISCOVER, timeout=60)
            paths = [line.strip() for line in (out or "").splitlines()
                     if line.strip().startswith("/")]
            if status != 0 or not paths:
                raise GuardError("Could not locate the Tomcat configuration before changing it")
            self.paths = paths

            out, status = self._sudo(
                self._runner,
                file_bundle.snapshot_paths_command(self.paths, self.workdir))
            if status != 0:
                raise GuardError(f"Could not save the files before changing them: "
                                 f"{(out or '').strip()[-300:]}")
            revert = file_bundle.revert_paths_script(self.paths, self.family, self.workdir)
            out, status = self._sudo(
                self._runner, file_bundle.arm_timer_command(self.workdir, minutes, revert))
            if status != 0:
                raise GuardError(f"Could not start the revert timer: {(out or '').strip()[-300:]}")
            self.timer_pid = ((out or "").strip().splitlines()[-1].strip()
                              if (out or "").strip() else None)
        finally:
            self.close()

    def revert_now(self) -> bool:
        try:
            runner = self._open()
            try:
                revert = file_bundle.revert_paths_script(self._snapshot_paths(), self.family,
                                                         self.workdir)
                out, status = self._sudo(runner, revert, timeout=180)
                if status != 0:
                    logger.warning("[hardening-guard] Tomcat revert on %s failed (exit %s): %s",
                                   self.creds.host, status, (out or "").strip()[-200:])
                    return False
                out, status = self._sudo(
                    runner, file_bundle.disarm_command(self.timer_pid, self.workdir))
                if status != 0:
                    logger.warning("[hardening-guard] Could not release the Tomcat revert timer on "
                                   "%s: %s", self.creds.host, (out or "").strip()[-200:])
                    return False
            finally:
                try:
                    runner.disconnect()
                except Exception:  # noqa: BLE001
                    pass
            return True
        except Exception:  # noqa: BLE001
            logger.exception("[hardening-guard] Immediate revert on %s failed", self.creds.host)
            return False


# --------------------------------------------------------------------------- #
#  Windows Server                                                             #
# --------------------------------------------------------------------------- #

class WindowsGuard(BaseGuard):
    """A revert process on the host, holding an exported copy of the security policy.

    Windows has no revert timer of its own for the surface CIS hardening touches, so the guard is
    built the way the file families' is: the policy is exported to a directory on the host and a
    detached PowerShell process puts it back after the window unless NGCorion has written the
    "keep" marker by then.

    The export is a real ``secedit`` file, not the text snapshot stored in ``device_backups``: only
    the file itself can be fed back to ``secedit /configure``, and that is the whole point. The
    audit policy is backed up with ``auditpol /backup`` for the same reason.
    """

    family = "windows"
    method = "revert process on the host"

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self.workdir = rf"C:\ProgramData\Ngcorion\hardening-{int(run_id) or 0}"

    def _open(self):
        return _winrm_executor(self.creds)

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def _export_extra(self) -> str:
        """Extra state to capture in the same directory (a role's own objects, registry keys)."""
        return ""

    def _restore_extra(self) -> str:
        """The matching restore, run by the revert process and by an immediate revert."""
        return ""

    def _revert_script(self, minutes: int) -> str:
        """The script the detached process runs: wait, then restore unless the marker exists."""
        d = self.workdir
        return (
            f"$d = '{d}'\n"
            f"Start-Sleep -Seconds {int(minutes) * 60}\n"
            "if (Test-Path (Join-Path $d 'keep')) { exit 0 }\n"
            "$cfg = Join-Path $d 'policy.cfg'\n"
            "if (Test-Path $cfg) {\n"
            "  $db = Join-Path $d 'local.sdb'\n"
            "  secedit /configure /db $db /cfg $cfg /areas SECURITYPOLICY /quiet | Out-Null\n"
            "}\n"
            "$audit = Join-Path $d 'audit.csv'\n"
            "if (Test-Path $audit) { auditpol /restore /file:$audit | Out-Null }\n"
            + self._restore_extra()
        )

    @staticmethod
    def _run_raw(executor, ps: str) -> str:
        """Run raw PowerShell on the run's connection.

        The Windows module hands the guard its own executor (``_execute``); a benchmark module
        (Active Directory, DNS, DHCP, IIS) hands it the WinRM connection, whose ``execute`` is the
        same call. Without this the rollback could not be armed on those families at all.
        """
        run = getattr(executor, "_execute", None) or executor.execute
        return run(ps)

    def arm(self, executor, minutes: int) -> None:
        """Export the policy to the host and start the process that will put it back."""
        d = self.workdir
        # The script body is written with a here-string so PowerShell does not
        # interpret it while writing; the guard process then runs it from disk.
        script = self._revert_script(minutes)
        ps = (
            f"$d = '{d}'\n"
            "New-Item -ItemType Directory -Force -Path $d | Out-Null\n"
            f"secedit /export /cfg (Join-Path $d 'policy.cfg') /quiet | Out-Null\n"
            f"if (-not (Test-Path (Join-Path $d 'policy.cfg'))) "
            "{ throw 'secedit export produced no file' }\n"
            f"auditpol /backup /file:(Join-Path $d 'audit.csv') | Out-Null\n"
            + self._export_extra() +
            "$script = @'\n" + script + "\n'@\n"
            "Set-Content -Path (Join-Path $d 'revert.ps1') -Value $script -Encoding UTF8\n"
            "$args = @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden',"
            "'-File', (Join-Path $d 'revert.ps1'))\n"
            "Start-Process powershell -ArgumentList $args -WindowStyle Hidden\n"
            "if (-not (Test-Path (Join-Path $d 'revert.ps1'))) "
            "{ throw 'the revert script was not written' }\n"
            "Write-Output 'GUARD-ARMED'\n"
        )
        # The Windows module calls arm() before its executor has a connection to hand over; the
        # guard opens its own, as confirm and revert already do. Requiring an executor here made
        # every Windows run fail at the arm step.
        if executor is not None:
            out = self._run_raw(executor, ps)
        else:
            with self._open() as own:
                out = self._run_raw(own, ps)
        if "GUARD-ARMED" not in (out or ""):
            raise GuardError(
                f"The rollback was not armed on the host: {(out or 'no output')[-200:]}")

    def confirm(self) -> None:
        """Keep the change: leave the marker the revert process looks for."""
        with self._open() as executor:
            out = self._run_raw(
                executor,
                f"New-Item -ItemType File -Force -Path (Join-Path '{self.workdir}' 'keep') | Out-Null\n"
                f"if (-not (Test-Path (Join-Path '{self.workdir}' 'keep'))) "
                "{ throw 'the keep marker was not written' }\n"
                "Write-Output 'KEEP-OK'"
            )
        if "KEEP-OK" not in (out or ""):
            raise GuardError(
                f"The rollback could not be released: {(out or 'no output')[-200:]}")

    def revert_now(self) -> bool:
        try:
            with self._open() as executor:
                d = self.workdir
                out = self._run_raw(
                    executor,
                    f"$d = '{d}'\n"
                    "$failed = 0\n"
                    "if (Test-Path (Join-Path $d 'policy.cfg')) {\n"
                    "  secedit /configure /db (Join-Path $d 'local.sdb') "
                    "/cfg (Join-Path $d 'policy.cfg') /areas SECURITYPOLICY /quiet | Out-Null\n"
                    "  if ($LASTEXITCODE -ne 0) { $failed++ }\n"
                    "}\n"
                    "if (Test-Path (Join-Path $d 'audit.csv')) { "
                    "auditpol /restore /file:(Join-Path $d 'audit.csv') | Out-Null; "
                    "if ($LASTEXITCODE -ne 0) { $failed++ } }\n"
                    + self._restore_extra() +
                    "if ($failed -gt 0) { throw \"the policy could not be restored ($failed command(s) failed)\" }\n"
                    "New-Item -ItemType File -Force -Path (Join-Path $d 'keep') | Out-Null\n"
                    "Write-Output 'REVERT-OK'"
                )
            if "REVERT-OK" not in (out or ""):
                logger.warning("[hardening-guard] Immediate revert on %s did not complete: %s",
                               self.creds.host, (out or "")[-200:])
                return False
            return True
        except Exception:  # noqa: BLE001 - the revert process is still armed; it will fire
            logger.exception("[hardening-guard] Immediate revert on %s failed", self.creds.host)
            return False

    def probe_access(self) -> bool:
        try:
            with self._open() as executor:
                return bool(executor.is_connected())
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  Active Directory                                                           #
# --------------------------------------------------------------------------- #

class ActiveDirectoryGuard(WindowsGuard):
    """The security policy, the registry keys the AD fixes write, and the directory objects they
    change - captured before the run and put back by the same revert process.

    The directory side is a JSON snapshot of exactly the attributes the fixes touch (the account
    flags, the group membership, the domain quota, the tombstone lifetime, the Guest state, SMBv1)
    rather than every object: restoring attributes the operator changed on purpose would be worse
    than not restoring at all. Two changes are one-way and are recorded as such in the run:
    resetting the krbtgt password and enabling the Recycle Bin.
    """

    family = "active_directory"
    method = "security policy, registry and directory object snapshot with a revert process on the host"

    _REGISTRY = (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
        r"HKLM\SYSTEM\CurrentControlSet\Services\Kdc",
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters",
    )

    def _export_extra(self) -> str:
        regs = "".join(
            f"reg export '{key}' (Join-Path $d 'ad{i}.reg') /y 2>$null | Out-Null\n"
            for i, key in enumerate(self._REGISTRY))
        return regs + r"""
Import-Module ActiveDirectory
$snap = [ordered]@{}
$snap.users = @(Get-ADUser -Filter * -Properties AccountNotDelegated,DoesNotRequirePreAuth,AllowReversiblePasswordEncryption,UseDESKeyOnly,PasswordNotRequired,adminCount,userAccountControl |
  Where-Object { $_.AccountNotDelegated -or $_.DoesNotRequirePreAuth -or $_.AllowReversiblePasswordEncryption -or $_.UseDESKeyOnly -or $_.PasswordNotRequired -or $_.adminCount -eq 1 } |
  ForEach-Object { [pscustomobject]@{ dn=$_.DistinguishedName; and=$_.AccountNotDelegated; pna=$_.DoesNotRequirePreAuth; rpe=$_.AllowReversiblePasswordEncryption; des=$_.UseDESKeyOnly; pnr=$_.PasswordNotRequired } })
$sid = (Get-ADDomain).DomainSID.Value
$snap.guest = (Get-ADUser -Identity ($sid + '-501') -ErrorAction SilentlyContinue).Enabled
$snap.prewin = @((Get-ADGroup -Identity 'S-1-5-32-554' -Properties member -ErrorAction SilentlyContinue).member)
$snap.quota = (Get-ADObject (Get-ADDomain).DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
$snap.tombstone = (Get-ADObject ('CN=Directory Service,CN=Windows NT,CN=Services,' + (Get-ADRootDSE).configurationNamingContext) -Properties tombstoneLifetime).tombstoneLifetime
$snap.smb1 = (Get-SmbServerConfiguration).EnableSMB1Protocol
$snap | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $d 'ad.json') -Encoding UTF8
if (-not (Test-Path (Join-Path $d 'ad.json'))) { throw 'no AD snapshot' }
"""

    def _restore_extra(self) -> str:
        regs = "".join(
            f"$r = Join-Path $d 'ad{i}.reg'; if (Test-Path $r) {{ reg import $r 2>$null | Out-Null }}\n"
            for i in range(len(self._REGISTRY)))
        return regs + r"""
Import-Module ActiveDirectory
$ad = Join-Path $d 'ad.json'
if (Test-Path $ad) {
  $s = Get-Content $ad -Raw | ConvertFrom-Json
  foreach ($u in $s.users) {
    Set-ADUser -Identity $u.dn -AccountNotDelegated ([bool]$u.and) -AllowReversiblePasswordEncryption ([bool]$u.rpe) -PasswordNotRequired ([bool]$u.pnr) -ErrorAction SilentlyContinue
    Set-ADAccountControl -Identity $u.dn -DoesNotRequirePreAuth ([bool]$u.pna) -UseDESKeyOnly ([bool]$u.des) -ErrorAction SilentlyContinue
  }
  $sid = (Get-ADDomain).DomainSID.Value
  if ($s.guest -eq $true) { Enable-ADAccount -Identity ($sid + '-501') -ErrorAction SilentlyContinue }
  elseif ($s.guest -eq $false) { Disable-ADAccount -Identity ($sid + '-501') -ErrorAction SilentlyContinue }
  Set-ADGroup -Identity 'S-1-5-32-554' -Replace @{member = @($s.prewin)} -ErrorAction SilentlyContinue
  Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota' = [int]$s.quota} -ErrorAction SilentlyContinue
  Set-ADObject -Identity ('CN=Directory Service,CN=Windows NT,CN=Services,' + (Get-ADRootDSE).configurationNamingContext) -Replace @{tombstoneLifetime = [int]$s.tombstone} -ErrorAction SilentlyContinue
  Set-SmbServerConfiguration -EnableSMB1Protocol ([bool]$s.smb1) -Force -ErrorAction SilentlyContinue
}
"""


# --------------------------------------------------------------------------- #
#  SQL Server                                                                 #
# --------------------------------------------------------------------------- #

class MssqlGuard(BaseGuard):
    """A replayable snapshot of ``sp_configure``, captured before anything is changed.

    SQL Server has no revert timer of its own: nothing on the server will put the settings back if
    this process dies. So this guard is honest about being the weaker kind - it restores the
    captured values when the run asks it to, and on any failure the run does ask. What it cannot do
    is come back on its own after losing the connection, and that matters most for the one change
    that can cause it (turning SQL authentication off while connecting with it). The run records
    which kind of guard it had, so the record is not read as more than it is.
    """

    family = "mssql"
    method = "replay the sp_configure snapshot on failure"

    _CAPTURE_SQL = (
        "SELECT 'EXEC sp_configure ''' + name + ''', ' "
        "+ CONVERT(varchar(20), value_in_use) + ';' "
        "FROM sys.configurations ORDER BY name"
    )

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self._snapshot: Optional[str] = None

    def _open(self):
        from app.modules.mssql.hardening.tsql_executor import MSSQLTSQLExecutor

        executor = MSSQLTSQLExecutor(
            ip=self.creds.host, username=self.creds.username, password=self.creds.password,
            port=self.creds.port or 1433,
        )
        executor.connect()
        return executor

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        """Capture the settings now.

        ``minutes`` is deliberately unused: nothing here fires on a timer, and pretending
        otherwise would promise a revert this product cannot deliver.
        """
        if executor is None:
            # The caller hands over a batch wrapper, not a raw connection; open our own.
            with self._open() as own:
                text = own._execute(self._CAPTURE_SQL)
        else:
            text = executor._execute(self._CAPTURE_SQL)
        if not text or not text.strip() or text.strip() == "(ok)":
            raise GuardError("Reading the SQL Server configuration returned nothing; not starting")
        self._snapshot = text

    def confirm(self) -> None:
        """Nothing to release: the settings are already in effect, and the snapshot was only ever
        the way back."""
        self._snapshot = None

    def revert_now(self) -> bool:
        if not self._snapshot:
            return False
        try:
            with self._open() as executor:
                # Advanced options may be exactly what the run changed; enable them first so
                # the replay is accepted, then put every option back.
                executor._execute("EXEC sp_configure 'show advanced options', 1; RECONFIGURE;")
                executor._execute(self._snapshot)
                executor._execute("RECONFIGURE;")
            return True
        except Exception:  # noqa: BLE001 - the caller records the failure and says so
            logger.exception("[hardening-guard] Replaying the SQL Server snapshot on %s failed",
                             self.creds.host)
            return False

    def probe_access(self) -> bool:
        try:
            with self._open() as executor:
                return bool(executor.is_connected())
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  Oracle Database                                                            #
# --------------------------------------------------------------------------- #

class OracleGuard(BaseGuard):
    """A replayable snapshot of the instance parameters and DEFAULT profile limits.

    Oracle has no revert timer for ALTER SYSTEM/ALTER PROFILE, so this is the weaker kind of
    guard: the values are captured before anything is changed and replayed if the run fails.
    Only the parameters this product's fixes touch are captured - replaying every non-default
    parameter would push settings the operator changed on purpose back to an older value.
    """

    family = "oracle"
    method = "replay the instance parameter and profile snapshot on failure"

    # v$parameter.type: 1 Boolean, 2 String, 3 Integer, 6 Big integer.
    _PARAMS = (
        "local_listener", "remote_listener", "resource_limit",
        "sec_max_failed_login_attempts", "sec_protocol_error_further_action",
        "sec_protocol_error_trace_action", "sec_return_server_release_banner",
    )

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self._statements: List[str] = []

    def _open(self):
        from app.modules.benchmark.connectors import get_connector

        return get_connector("ssh_oracle").open(self.creds.host, dict(self.creds.extra or {}))

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    @staticmethod
    def _quote(value: str, kind: str) -> str:
        if kind == "2":
            return "'" + value.replace("'", "''") + "'"
        return value or "NULL"

    def arm(self, executor, minutes: int) -> None:
        """Capture the current values. ``minutes`` is unused: nothing here fires on its own."""
        from app.modules.benchmark.connectors import SQL_PREFIX

        names = ",".join("'" + p + "'" for p in self._PARAMS)
        params_sql = (SQL_PREFIX + "SELECT name || '|' || type || '|' || NVL(value, '') "
                      f"FROM v$parameter WHERE name IN ({names}) ORDER BY name")
        profile_sql = (SQL_PREFIX + "SELECT resource_name || '|' || limit FROM dba_profiles "
                       "WHERE profile = 'DEFAULT' ORDER BY resource_name")

        if executor is None:
            with self._open() as own:
                params_text, profile_text = own.run(params_sql), own.run(profile_sql)
        else:
            params_text, profile_text = executor.run(params_sql), executor.run(profile_sql)

        for label, text in (("instance parameters", params_text), ("profile limits", profile_text)):
            if not text or text.startswith(("CMD_ERROR", "SSH_ERROR")):
                raise GuardError(f"Reading the Oracle {label} failed: {(text or 'no output')[:200]}")

        statements: List[str] = []
        for line in params_text.splitlines():
            parts = line.strip().split("|", 2)
            if len(parts) != 3:
                continue
            name, kind, value = parts
            if name.lower() == "local_listener" and not value:
                # An empty local_listener is the default and cannot be set back with SET = ''.
                continue
            statements.append(f"ALTER SYSTEM SET {name} = {self._quote(value, kind)} SCOPE=BOTH")
        for line in profile_text.splitlines():
            parts = line.strip().split("|", 1)
            if len(parts) == 2 and parts[0] and parts[1]:
                statements.append(f"ALTER PROFILE DEFAULT LIMIT {parts[0]} {parts[1]}")

        if not statements:
            raise GuardError("The Oracle snapshot came back empty; not starting")
        self._statements = statements

    def confirm(self) -> None:
        # The values are already in effect; the snapshot was only the way back.
        self._statements = []

    def revert_now(self) -> bool:
        if not self._statements:
            return False
        from app.modules.benchmark.connectors import SQL_PREFIX

        failures = 0
        try:
            with self._open() as conn:
                for statement in self._statements:
                    try:
                        conn.execute(SQL_PREFIX + statement)
                    except Exception:  # noqa: BLE001 - one failed statement must not stop the rest
                        failures += 1
                        logger.warning("[hardening-guard] Oracle revert statement failed on %s: %s",
                                       self.creds.host, statement[:120])
        except Exception:  # noqa: BLE001 - the caller records the failure and says so
            logger.exception("[hardening-guard] Replaying the Oracle snapshot on %s failed", self.creds.host)
            return False
        if failures:
            logger.error("[hardening-guard] %s Oracle revert statement(s) failed on %s",
                         failures, self.creds.host)
        return failures == 0

    def probe_access(self) -> bool:
        from app.modules.benchmark.connectors import SQL_PREFIX

        try:
            with self._open() as conn:
                return conn.run(SQL_PREFIX + "SELECT 'OK' FROM dual").strip() == "OK"
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  VMware ESXi                                                                #
# --------------------------------------------------------------------------- #

class EsxiGuard(BaseGuard):
    """A snapshot of every setting the ESXi fixes change, replayed if the run fails.

    ESXi has no revert timer this product can arm, so this is the weaker kind of guard: the values
    are read before anything is written and set back on failure. What is captured is exactly the
    surface the templates touch - advanced settings, firewall and rulesets, vSwitch and port-group
    policies, NTP, SNMP, the encryption flags, the acceptance level, FIPS for SSH and the service
    start policies - not the whole host.
    """

    family = "esxi"
    method = "replay the ESXi settings snapshot on failure"

    # The advanced settings the templates write, with the type each one takes.
    _ADV_INT = (
        "/Config/HostAgent/plugins/solo/enableMob", "/Net/BlockGuestBPDU",
        "/Syslog/global/auditRecord/storageEnable", "/Syslog/global/auditRecord/remoteEnable",
        "/Syslog/global/logFilteringEnabled", "/Syslog/global/certificate/checkSSLCerts",
        "/Security/AccountLockFailures", "/Security/AccountUnlockTime", "/Security/PasswordHistory",
        "/Security/PasswordMaxDays", "/UserVars/DcuiTimeOut", "/UserVars/ESXiShellInteractiveTimeOut",
        "/UserVars/ESXiShellTimeOut", "/UserVars/HostClientSessionTimeout",
        "/UserVars/SuppressShellWarning", "/UserVars/SuppressHyperthreadWarning",
        "/Mem/ShareForceSalting",
    )
    _ADV_STR = (
        "/Net/DVFilterBindIpAddress", "/Config/HostAgent/log/level", "/Security/PasswordQualityControl",
        "/DCUI/Access", "/Annotations/WelcomeMessage", "/Config/Etc/issue",
        "/Syslog/global/logHost",
    )
    _SERVICES = ("slpd", "DCUI", "ntpd")

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self._snapshot: Dict[str, Any] = {}

    def _open(self):
        from app.modules.benchmark.connectors import get_connector

        return get_connector("ssh_esxi").open(self.creds.host, dict(self.creds.extra or {}))

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    @staticmethod
    def _fields(text: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for line in (text or "").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                out.setdefault(key.strip(), value.strip())
        return out

    @staticmethod
    def _running(run, service: str) -> bool:
        """Whether a service is running, by the process table (``[s]lpd`` does not match grep itself)."""
        pattern = f"[{service[0]}]{service[1:]}"
        try:
            return int((run(f"ps -c | grep -c '{pattern}' || true") or "0").strip() or 0) > 0
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _blocks(text: str) -> List[Dict[str, str]]:
        """Split ``esxcli ... list`` output into one dict per block."""
        blocks, current = [], {}
        for line in (text or "").splitlines():
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            if key.strip() == "Name" and current:
                blocks.append(current)
                current = {}
            current[key.strip()] = value.strip()
        if current:
            blocks.append(current)
        return blocks

    def _capture(self, run) -> None:
        snap: Dict[str, Any] = {"adv_int": {}, "adv_str": {}, "rulesets": {}, "vswitch": {}, "portgroup": {}}

        for path in self._ADV_INT:
            value = self._fields(run(f"esxcli system settings advanced list -o {path}")).get("Int Value")
            if value not in (None, ""):
                snap["adv_int"][path] = value
        for path in self._ADV_STR:
            value = self._fields(run(f"esxcli system settings advanced list -o {path}")).get("String Value")
            if value is not None:
                snap["adv_str"][path] = value

        firewall = self._fields(run("esxcli network firewall get"))
        snap["firewall"] = {"enabled": firewall.get("Enabled"), "action": firewall.get("Default Action")}
        for line in run("esxcli network firewall ruleset list").splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].lower() in ("true", "false"):
                snap["rulesets"][parts[0]] = parts[1].lower()

        from shlex import quote

        for block in self._blocks(run("esxcli network vswitch standard list")):
            name = block.get("Name")
            if name:
                snap["vswitch"][name] = self._fields(
                    run(f"esxcli network vswitch standard policy security get -v {quote(name)}"))
        for block in self._blocks(run("esxcli network vswitch standard portgroup list")):
            name = block.get("Name")
            if name:
                snap["portgroup"][name] = self._fields(
                    run(f"esxcli network vswitch standard portgroup policy security get -p {quote(name)}"))

        ntp = self._fields(run("esxcli system ntp get"))
        snap["ntp"] = {"enabled": ntp.get("Enabled"), "servers": ntp.get("Server") or ""}
        snap["snmp"] = self._fields(run("esxcli system snmp get")).get("Enable")
        snap["encryption"] = self._fields(run("esxcli system settings encryption get"))
        snap["acceptance"] = (run("esxcli software acceptance get") or "").strip().splitlines()
        snap["acceptance"] = snap["acceptance"][0].strip() if snap["acceptance"] else ""
        snap["fips"] = self._fields(run("esxcli system security fips140 ssh get")).get("Enabled")
        snap["chkconfig"] = {}
        for line in run("chkconfig --list").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] in ("on", "off"):
                snap["chkconfig"][parts[0]] = parts[1]
        snap["running"] = {svc: self._running(run, svc) for svc in self._SERVICES}
        snap["running"]["ESXShell"] = "running" in run("/etc/init.d/ESXShell status 2>&1").lower()
        self._snapshot = snap

    def arm(self, executor, minutes: int) -> None:
        """Read the settings now. ``minutes`` is unused: nothing here fires on its own."""
        if executor is None:
            with self._open() as own:
                self._capture(own.run)
        else:
            self._capture(executor.run)
        if not self._snapshot.get("adv_int") and not self._snapshot.get("adv_str"):
            raise GuardError("Reading the ESXi settings returned nothing; not starting")

    def confirm(self) -> None:
        self._snapshot = {}

    def revert_now(self) -> bool:
        if not self._snapshot:
            return False
        from shlex import quote

        snap = self._snapshot
        commands: List[str] = []
        for path, value in snap.get("adv_int", {}).items():
            commands.append(f"esxcli system settings advanced set -o {path} -i {int(value)}")
        for path, value in snap.get("adv_str", {}).items():
            commands.append(f"esxcli system settings advanced set -o {path} -s {quote(value)}")

        fw = snap.get("firewall") or {}
        if fw.get("enabled") is not None:
            action = "true" if (fw.get("action") or "").upper() == "ACCEPT" else "false"
            commands.append(f"esxcli network firewall set --enabled={fw['enabled'].lower()} "
                            f"--default-action={action}")
        for name, enabled in snap.get("rulesets", {}).items():
            commands.append(f"esxcli network firewall ruleset set -r {quote(name)} -e {enabled}")

        def policy(fields: Dict[str, str]) -> str:
            def flag(key: str, opt: str) -> str:
                value = (fields.get(key) or "").lower()
                return f"{opt}={value}" if value in ("true", "false") else ""
            return " ".join(f for f in (flag("Allow Forged Transmits", "--allow-forged-transmits"),
                                        flag("Allow MAC Address Changes", "--allow-mac-change"),
                                        flag("Allow Promiscuous", "--allow-promiscuous")) if f)

        for name, fields in snap.get("vswitch", {}).items():
            flags = policy(fields)
            if flags:
                commands.append(f"esxcli network vswitch standard policy security set -v {quote(name)} {flags}")
        for name, fields in snap.get("portgroup", {}).items():
            flags = policy(fields)
            if flags:
                commands.append(f"esxcli network vswitch standard portgroup policy security set "
                                f"-p {quote(name)} {flags}")

        ntp = snap.get("ntp") or {}
        servers = " ".join(f"-s {quote(s)}" for s in (ntp.get("servers") or "").split(",") if s.strip())
        if ntp.get("enabled") is not None:
            commands.append(f"esxcli system ntp set {servers} -e {ntp['enabled'].lower()}")
        if snap.get("snmp") is not None:
            commands.append(f"esxcli system snmp set --enable={snap['snmp'].lower()}")

        enc = snap.get("encryption") or {}
        for key, opt in (("Require Secure Boot", "--require-secure-boot"),
                         ("Require Executables Only From Installed VIBs", "--require-exec-installed-only")):
            value = (enc.get(key) or "").lower()
            if value in ("true", "false"):
                commands.append(f"esxcli system settings encryption set {opt}={'T' if value == 'true' else 'F'}")
        mode = enc.get("Mode")
        if mode:
            commands.append(f"esxcli system settings encryption set --mode={quote(mode)}")

        if snap.get("acceptance"):
            commands.append(f"esxcli software acceptance set --level={quote(snap['acceptance'])}")
        if snap.get("fips") is not None:
            commands.append(f"esxcli system security fips140 ssh set -e {snap['fips'].lower()}")

        for svc, state in snap.get("chkconfig", {}).items():
            if svc in self._SERVICES:
                commands.append(f"chkconfig {quote(svc)} {state}")
        for svc, was_running in (snap.get("running") or {}).items():
            commands.append(f"/etc/init.d/{svc} {'start' if was_running else 'stop'} 2>/dev/null")

        try:
            with self._open() as conn:
                for command in commands:
                    try:
                        conn.execute(command)
                    except Exception:  # noqa: BLE001 - one failed restore must not stop the rest
                        logger.warning("[hardening-guard] ESXi revert command failed on %s: %s",
                                       self.creds.host, command[:120])
        except Exception:  # noqa: BLE001 - the caller records the failure and says so
            logger.exception("[hardening-guard] Replaying the ESXi snapshot on %s failed", self.creds.host)
            return False
        return True

    def probe_access(self) -> bool:
        try:
            with self._open() as conn:
                return "VMware ESXi" in conn.run("vmware -v")
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  Sophos Firewall                                                            #
# --------------------------------------------------------------------------- #

class SophosGuard(BaseGuard):
    """A snapshot of the appliance objects the fixes change, sent back if the run fails.

    Every Sophos fix is a read-modify-write of one object, so the way back is the object as it was
    read: the guard captures the singleton settings, the zones and the firewall rules the templates
    can touch and replays them through the same XML API. Nothing on the appliance fires on its own,
    so this is the weaker kind of guard and the run records it as such.
    """

    family = "sophos"
    method = "replay the appliance object snapshot on failure"

    _ENTITIES = ("AdminSettings", "Hotfix", "PatternDownload", "ATP", "Zone", "FirewallRule")

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self._snapshot: Dict[str, List[str]] = {}

    def _open(self):
        from app.modules.benchmark.connectors import get_connector

        return get_connector("sophos_api").open(self.creds.host, dict(self.creds.extra or {}))

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        """Read the objects now. ``minutes`` is unused: nothing here fires on its own."""

        snap: Dict[str, List[str]] = {}
        own = None if executor is not None else self._open()
        if own is not None:
            executor = own.__enter__()
        try:
            self._read_entities(executor, snap)
        finally:
            if own is not None:
                own.__exit__(None, None, None)
        if not snap.get("AdminSettings"):
            raise GuardError("Reading the Sophos configuration returned nothing; not starting")
        self._snapshot = snap

    def _read_entities(self, executor, snap: Dict[str, List[str]]) -> None:
        from app.modules.sophos.api import strip_transaction, to_text

        for entity in self._ENTITIES:
            try:
                snap[entity] = [to_text(strip_transaction(el)) for el in executor.api.get(entity)]
            except Exception as exc:  # noqa: BLE001 - one unreadable entity must not stop the rest
                logger.warning("[hardening-guard] Reading %s from %s failed: %s", entity,
                               self.creds.host, str(exc)[:150])
                snap[entity] = []

    def confirm(self) -> None:
        self._snapshot = {}

    def revert_now(self) -> bool:
        if not self._snapshot:
            return False
        from xml.etree import ElementTree as ET

        failures = 0
        try:
            with self._open() as conn:
                for entity, items in self._snapshot.items():
                    for xml in items:
                        try:
                            conn.api.set(ET.fromstring(xml))
                        except Exception:  # noqa: BLE001 - one object must not stop the rest
                            failures += 1
                            logger.warning("[hardening-guard] Restoring %s on %s failed",
                                           entity, self.creds.host)
        except Exception:  # noqa: BLE001 - the caller records the failure and says so
            logger.exception("[hardening-guard] Replaying the Sophos snapshot on %s failed", self.creds.host)
            return False
        return failures == 0

    def probe_access(self) -> bool:
        try:
            with self._open() as conn:
                return bool(conn.api.api_version)
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  Redis                                                                      #
# --------------------------------------------------------------------------- #

class RedisGuard(BaseGuard):
    """A replayable ``CONFIG GET *`` snapshot, captured before anything is changed.

    Redis has no revert timer, so the way back is the captured configuration: every setting the
    run could change is read first and set back with ``CONFIG SET`` if the run fails. A setting
    the server does not accept at runtime (``daemonize``, ``dir``, ...) is skipped and logged; the
    run records that this is the weaker kind of guard.
    """

    family = "redis"
    method = "replay the CONFIG GET snapshot on failure"

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self._snapshot: Dict[str, str] = {}

    def _open(self):
        from app.modules.benchmark.connectors import get_connector

        return get_connector("ssh_redis").open(self.creds.host, dict(self.creds.extra or {}))

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    @staticmethod
    def _pairs(text: str) -> Dict[str, str]:
        lines = [line for line in (text or "").splitlines() if line.strip()]
        return {lines[i]: lines[i + 1] for i in range(0, len(lines) - 1, 2)}

    def arm(self, executor, minutes: int) -> None:
        """Read the configuration now. ``minutes`` is unused: nothing here fires on its own."""
        from app.modules.benchmark.connectors import REDIS_PREFIX

        if executor is None:
            with self._open() as own:
                text = own.run(REDIS_PREFIX + "CONFIG GET *")
        else:
            text = executor.run(REDIS_PREFIX + "CONFIG GET *")
        if not text or text.startswith(("CMD_ERROR", "SSH_ERROR")):
            raise GuardError(f"Reading the Redis configuration failed: {(text or 'no output')[:200]}")
        snapshot = self._pairs(text)
        if not snapshot:
            raise GuardError("The Redis configuration snapshot came back empty; not starting")
        self._snapshot = snapshot

    def confirm(self) -> None:
        self._snapshot = {}

    def revert_now(self) -> bool:
        if not self._snapshot:
            return False
        import json

        from app.modules.benchmark.connectors import REDIS_PREFIX

        failures = 0
        try:
            with self._open() as conn:
                for name, value in self._snapshot.items():
                    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
                        continue
                    command = f"CONFIG SET {name} {json.dumps(value)}"
                    try:
                        conn.execute(REDIS_PREFIX + command)
                    except Exception:  # noqa: BLE001 - a setting that cannot change at runtime
                        failures += 1
                        logger.warning("[hardening-guard] Redis CONFIG SET %s failed on %s",
                                       name, self.creds.host)
        except Exception:  # noqa: BLE001 - the caller records the failure and says so
            logger.exception("[hardening-guard] Replaying the Redis snapshot on %s failed", self.creds.host)
            return False
        return failures == 0

    def probe_access(self) -> bool:
        from app.modules.benchmark.connectors import REDIS_PREFIX

        try:
            with self._open() as conn:
                return "PONG" in conn.run(REDIS_PREFIX + "PING").upper()
        except Exception:  # noqa: BLE001
            return False


# --------------------------------------------------------------------------- #
#  Network operating systems                                                  #
# --------------------------------------------------------------------------- #

class NetCliGuard(BaseGuard):
    """A guard for a network OS driven over its own CLI.

    ``confirm`` and ``revert`` open a *fresh* session, so a change that broke the session it
    was made on can still be undone. Subclasses set the connector and the read-only command
    the access probe runs.
    """

    connector_key = ""
    probe_command = ""

    def _cred_dict(self) -> Dict[str, Any]:
        return {"ssh_username": self.creds.username, "ssh_password": self.creds.password,
                "ssh_port": self.creds.port or 22, "ssh_secret": self.creds.secret}

    @contextmanager
    def _session(self):
        from app.modules.benchmark.connectors import get_connector

        with get_connector(self.connector_key).open(self.creds.host, self._cred_dict()) as conn:
            yield conn

    def _with(self, executor, action):
        """Run ``action(conn)`` on the live connection when the caller passed one, else on a fresh
        one. The live connection is the one the change is being made on, so arming on it keeps a
        session-scoped rollback attached to the change.
        """
        if executor is not None:
            return action(executor)
        with self._session() as conn:
            return action(conn)

    def probe_access(self) -> bool:
        try:
            with self._session() as conn:
                conn.execute(self.probe_command)
            return True
        except Exception:  # noqa: BLE001
            return False


class NxosGuard(NetCliGuard):
    """NX-OS's own ``configure terminal revert timer``: the switch rolls the configuration back
    unless ``configure confirm`` arrives before the timer runs out.
    """

    family = "nxos"
    method = "configure terminal revert timer"
    connector_key = "ssh_nxos"
    probe_command = "show version"

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        self._minutes = int(minutes)
        self._with(executor, lambda c: c.execute(
            f"configure terminal revert timer {self._minutes}"))

    def confirm(self) -> None:
        def act(conn):
            conn.execute("configure confirm")
            conn.save()
        self._with(None, act)

    def revert_now(self) -> bool:
        try:
            self._with(None, lambda c: c.execute("configure revert now"))
            return True
        except Exception:  # noqa: BLE001 - the timer is still armed; it will fire
            logger.exception("[hardening-guard] Immediate revert on %s failed", self.creds.host)
            return False


class ComwareGuard(NetCliGuard):
    """Comware's ``configuration commit delay``: the change is rolled back after the delay unless
    ``configuration commit`` confirms it.
    """

    family = "h3c"
    method = "configuration commit delay"
    connector_key = "ssh_h3c"
    probe_command = "display version"

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        self._minutes = int(minutes)
        self._with(executor, lambda c: c.execute(
            f"configuration commit delay {self._minutes}"))

    def confirm(self) -> None:
        def act(conn):
            conn.execute("configuration commit")
            conn.save()
        self._with(None, act)

    def revert_now(self) -> bool:
        # The delay timer fires on its own; there is no command that reverts sooner.
        return False


class JunosGuard(NetCliGuard):
    """Restore the baseline only across commits tagged by this run."""

    family = "junos"
    method = "Junos tagged commit-history rollback (no device timer)"
    connector_key = "ssh_junos"
    probe_command = "show version"

    def __init__(self, creds: Credentials, run_id: int = 0):
        from uuid import uuid4

        super().__init__(creds, run_id)
        self._tag = f"noqte-hardening-{run_id}-{uuid4().hex[:12]}"
        self._baseline = None

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        self._baseline = self._with(executor, lambda c: c.arm_junos_candidate(self._tag))

    def confirm(self) -> None:
        return None

    def probe_access(self) -> bool:
        from app.modules.junos.collect import rejected, release

        try:
            with self._session() as conn:
                output = conn.run(self.probe_command)
                return bool(release(output or "")) and not rejected(output)
        except Exception:
            return False

    def revert_now(self) -> bool:
        if self._baseline is None:
            return False
        try:
            self._with(None, lambda c: c.revert_junos_candidate(self._baseline, self._tag))
            return True
        except Exception:  # noqa: BLE001
            logger.error("[hardening-guard] Junos could not safely restore the run baseline")
            return False


class IosXrGuard(NetCliGuard):
    """IOS XR keeps a numbered commit history: ``rollback configuration to <id>`` puts the
    configuration back exactly as it was before the run.
    """

    family = "iosxr"
    method = "rollback configuration to the previous commit"
    connector_key = "ssh_iosxr"
    probe_command = "show version brief"

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self._commit_id = ""

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        self._minutes = int(minutes)

        def act(conn):
            out = conn.execute("show configuration commit list")
            ids = re.findall(r"\b(\d{9,})\b", out or "")
            if not ids:
                raise GuardError("IOS XR reports no commit history to roll back to")
            self._commit_id = ids[0]

        self._with(executor, act)

    def confirm(self) -> None:
        # Every fix ends in its own commit; there is nothing to release.
        return None

    def revert_now(self) -> bool:
        if not self._commit_id:
            return False
        try:
            self._with(None, lambda c: c.execute_config(
                f"rollback configuration to {self._commit_id}\ncommit"))
            return True
        except Exception:  # noqa: BLE001
            logger.exception("[hardening-guard] Rollback on %s failed", self.creds.host)
            return False


class SnapshotCliGuard(NetCliGuard):
    """A device that has no revert timer but can save and load its own configuration.

    The snapshot is written by the device itself (a UCS archive, a RouterOS backup, a named
    configuration), not held in this process, so the way back survives the run.
    """

    capture_command = ""
    restore_command = ""
    confirm_prompt = "y"

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        self._minutes = int(minutes)

        def act(conn):
            out = conn.execute_timing(self.capture_command, self.confirm_prompt)
            if not out or "error" in out.lower() or "fail" in out.lower():
                raise GuardError(f"The device did not save a configuration snapshot: {out[:200]}")

        self._with(executor, act)

    def confirm(self) -> None:
        # The device keeps its own snapshot; nothing has to be released.
        return None

    def revert_now(self) -> bool:
        try:
            self._with(None, lambda c: c.execute_timing(self.restore_command, self.confirm_prompt))
            return True
        except Exception:  # noqa: BLE001
            logger.exception("[hardening-guard] Restore on %s failed", self.creds.host)
            return False


class MikrotikGuard(SnapshotCliGuard):
    family = "mikrotik"
    method = "RouterOS backup and restore"
    connector_key = "ssh_mikrotik"
    probe_command = "/system identity print"
    capture_command = "/system backup save name=ngcorion-before"
    restore_command = "/system backup load name=ngcorion-before"


class BigIpGuard(SnapshotCliGuard):
    family = "bigip"
    method = "UCS configuration archive"
    connector_key = "ssh_bigip"
    probe_command = "tmsh show sys version"
    capture_command = "tmsh save sys ucs ngcorion-before.ucs"
    restore_command = "tmsh load sys ucs ngcorion-before.ucs"


class GaiaGuard(SnapshotCliGuard):
    family = "gaia"
    method = "Gaia named configuration"
    connector_key = "ssh_gaia"
    probe_command = "show version"
    capture_command = "save config ngcorion-before"
    restore_command = "load config ngcorion-before"


class HuaweiGuard(SnapshotCliGuard):
    family = "huawei"
    method = "VRP configuration archive"
    connector_key = "ssh_huawei"
    probe_command = "display version"
    capture_command = "save configuration to ngcorion-before.zip"
    restore_command = "rollback configuration to ngcorion-before.zip"


class PanosGuard(SnapshotCliGuard):
    family = "panos"
    method = "PAN-OS saved configuration"
    connector_key = "ssh_panos"
    probe_command = "show system info"
    capture_command = "save config to ngcorion-before.xml"
    restore_command = "load config from ngcorion-before.xml"


class PfSenseGuard(BaseGuard):
    """pfSense is a FreeBSD shell: the whole configuration is ``/cf/conf/config.xml``."""

    family = "pfsense"
    method = "config.xml snapshot and reload"

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)

    def _open(self):
        from app.modules.benchmark.connectors import get_connector

        return get_connector("ssh_pfsense").open(self.creds.host, {
            "ssh_username": self.creds.username, "ssh_password": self.creds.password,
            "ssh_port": self.creds.port or 22})

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def _run(self, conn, command: str):
        return conn.execute(command)

    def arm(self, executor, minutes: int) -> None:
        self._minutes = int(minutes)

        def act(conn):
            out = conn.execute("cp -p /cf/conf/config.xml /cf/conf/config.xml.ngcorion-before "
                               "&& echo SNAPSHOT-OK")
            if "SNAPSHOT-OK" not in (out or ""):
                raise GuardError("Could not copy config.xml before the change")

        if executor is not None:
            act(executor)
        else:
            with self._open() as conn:
                act(conn)

    def confirm(self) -> None:
        return None

    def revert_now(self) -> bool:
        try:
            with self._open() as conn:
                conn.execute("cp -p /cf/conf/config.xml.ngcorion-before /cf/conf/config.xml "
                             "&& /etc/rc.reload_all")
            return True
        except Exception:  # noqa: BLE001
            logger.exception("[hardening-guard] Restore on %s failed", self.creds.host)
            return False

    def probe_access(self) -> bool:
        try:
            with self._open() as conn:
                conn.execute("echo PROBE-OK")
            return True
        except Exception:  # noqa: BLE001
            return False


class WinRmConfigGuard(BaseGuard):
    """A Windows service whose settings live in its own application configuration.

    The guard writes a JSON snapshot of the objects the fixes change to a directory on the
    host, and replays it if the run fails. It is the weaker kind of guard - nothing on the
    host fires on its own if this process dies - and the run records it as such.
    """

    family = ""
    method = "configuration snapshot on the host"

    def __init__(self, creds: Credentials, run_id: int = 0):
        super().__init__(creds, run_id)
        self.workdir = rf"C:\ProgramData\Ngcorion\hardening-{int(run_id) or 0}"

    def _open(self):
        return _winrm_executor(self.creds)

    def capture(self) -> str:
        raise GuardError(f"{self.family} has no configuration snapshot")

    def restore(self) -> str:
        raise GuardError(f"{self.family} has no configuration restore")

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        self._minutes = int(minutes)
        script = (f"$d = '{self.workdir}'\n"
                  "New-Item -ItemType Directory -Force -Path $d | Out-Null\n"
                  + self.capture())
        if executor is not None:
            out = executor.execute(script)
        else:
            with self._open() as own:
                out = own._execute(script)
        if "SNAPSHOT-OK" not in (out or ""):
            raise GuardError(f"The configuration snapshot was not written: {(out or '')[-200:]}")

    def confirm(self) -> None:
        # The snapshot is only the way back; there is nothing to release.
        return None

    def revert_now(self) -> bool:
        try:
            with self._open() as executor:
                executor._execute(self.restore())
            return True
        except Exception:  # noqa: BLE001 - the caller records the failure and says so
            logger.exception("[hardening-guard] Restore on %s failed", self.creds.host)
            return False

    def probe_access(self) -> bool:
        try:
            with self._open() as executor:
                return bool(executor.is_connected())
        except Exception:  # noqa: BLE001
            return False


class WindowsSnapshotGuard(WinRmConfigGuard):
    """A Windows service whose settings live in files and registry keys.

    The snapshot is written to a directory on the host and a detached PowerShell process puts it
    back after the window unless the keep marker exists - the same shape as ``WindowsGuard``,
    which is what makes the revert happen even when this process is gone. Subclasses name the
    files, the registry keys and the restart command; the snapshot and replay are the same.
    """

    method = "file and registry snapshot with a revert process on the host"
    restart_command = ""

    def files(self) -> List[str]:
        """PowerShell path expressions (double quotes expand ``$env:windir``)."""
        return []

    def registry_keys(self) -> List[str]:
        return []

    def _capture_script(self) -> str:
        d = self.workdir
        lines = [f"$d = '{d}'", "$map = [ordered]@{}"]
        for i, path in enumerate(self.files()):
            lines.append(f'$map["{path}"] = \'f{i}.bak\'')
        lines.append("foreach ($k in $map.Keys) { if (Test-Path -LiteralPath $k) "
                     "{ Copy-Item -LiteralPath $k -Destination (Join-Path $d $map[$k]) -Force } }")
        lines.append("$map | ConvertTo-Json | Set-Content -Path (Join-Path $d 'files.json') -Encoding UTF8")
        for i, key in enumerate(self.registry_keys()):
            lines.append(f"reg export '{key}' (Join-Path $d 'reg{i}.reg') /y 2>$null | Out-Null")
        lines.append("'SNAPSHOT-OK'")
        return "\n".join(lines)

    def _restore_script(self) -> str:
        d = self.workdir
        lines = [
            f"$d = '{d}'",
            "$files = Join-Path $d 'files.json'",
            "if (Test-Path $files) {",
            "  $map = Get-Content $files -Raw | ConvertFrom-Json",
            "  foreach ($p in $map.PSObject.Properties.Name) {",
            "    $b = Join-Path $d $map.$p",
            "    if (Test-Path -LiteralPath $b) { Copy-Item -LiteralPath $b -Destination $p -Force }",
            "  }",
            "}",
        ]
        for i, _key in enumerate(self.registry_keys()):
            lines.append(f"$r = Join-Path $d 'reg{i}.reg'; if (Test-Path $r) {{ reg import $r 2>$null | Out-Null }}")
        if self.restart_command:
            lines.append(self.restart_command)
        lines.append("'RESTORE-OK'")
        return "\n".join(lines)

    def capture(self) -> str:
        return self._capture_script()

    def restore(self) -> str:
        return self._restore_script()

    def _revert_process(self, minutes: int) -> str:
        return (f"$d = '{self.workdir}'\n"
                f"Start-Sleep -Seconds {int(minutes) * 60}\n"
                "if (Test-Path (Join-Path $d 'keep')) { exit 0 }\n"
                + self._restore_script())

    def arm(self, executor, minutes: int) -> None:
        super().arm(executor, minutes)
        script = (f"$d = '{self.workdir}'\n"
                  "$script = @'\n" + self._revert_process(minutes) + "\n'@\n"
                  "Set-Content -Path (Join-Path $d 'revert.ps1') -Value $script -Encoding UTF8\n"
                  "$a = @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File',"
                  "(Join-Path $d 'revert.ps1'))\n"
                  "Start-Process powershell -ArgumentList $a -WindowStyle Hidden\n")
        if executor is not None:
            executor.execute(script)
        else:
            with self._open() as own:
                own._execute(script)

    def confirm(self) -> None:
        with self._open() as executor:
            executor._execute(
                f"New-Item -ItemType File -Force -Path (Join-Path '{self.workdir}' 'keep') | Out-Null")

    def revert_now(self) -> bool:
        try:
            with self._open() as executor:
                executor._execute(self._restore_script())
                executor._execute(
                    f"New-Item -ItemType File -Force -Path (Join-Path '{self.workdir}' 'keep') | Out-Null")
            return True
        except Exception:  # noqa: BLE001 - the revert process is still armed; it will fire
            logger.exception("[hardening-guard] Immediate restore on %s failed", self.creds.host)
            return False


class IisGuard(WindowsSnapshotGuard):
    """IIS settings live in applicationHost.config, machine.config and the root web.config; the
    SCHANNEL fixes write registry keys. Snapshot all of them, restore the files and the keys.
    """

    family = "iis"
    method = "IIS configuration and SCHANNEL snapshot with a revert process on the host"
    restart_command = "iisreset /noforce 2>$null | Out-Null"

    def files(self) -> List[str]:
        return [
            "$env:windir\\System32\\inetsrv\\config\\applicationHost.config",
            "$env:windir\\Microsoft.NET\\Framework64\\v4.0.30319\\Config\\machine.config",
            "$env:windir\\Microsoft.NET\\Framework64\\v4.0.30319\\Config\\web.config",
            "$env:windir\\Microsoft.NET\\Framework\\v4.0.30319\\Config\\machine.config",
            "$env:windir\\Microsoft.NET\\Framework\\v4.0.30319\\Config\\web.config",
        ]

    def registry_keys(self) -> List[str]:
        return [r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL"]


class DnsServerGuard(WindowsSnapshotGuard):
    """The DNS server's own settings and every primary zone, captured with the DnsServer cmdlets.

    Restoring means setting the same values back and unsigning a zone this run signed: a zone that
    was already signed is left alone, because re-signing is not something to do twice.
    """

    family = "dns_server"
    method = "DNS server and zone snapshot with a revert process on the host"

    def _capture_script(self) -> str:
        return f"""$d = '{self.workdir}'
Import-Module DnsServer
$snap = [ordered]@{{}}
$snap.forwarder = Get-DnsServerForwarder | Select-Object -Property UseRootHint,IPAddress
$snap.cache = Get-DnsServerCache | Select-Object -Property LockingPercent,EnablePollutionProtection,MaxTtl
$snap.blocklist = Get-DnsServerGlobalQueryBlockList | Select-Object -Property Enable,List
$snap.rrl = Get-DnsServerResponseRateLimiting | Select-Object -Property Mode
$snap.recursion = Get-DnsServerRecursion | Select-Object -Property SecureResponse
$snap.diagnostics = Get-DnsServerDiagnostics | Select-Object -Property EventLogLevel
$snap.setting = Get-DnsServerSetting -All | Select-Object -Property EnableDnsSec
$snap.zones = @(Get-DnsServerZone | Where-Object {{ $_.ZoneType -eq 'Primary' }} | ForEach-Object {{
  [pscustomobject]@{{ name=$_.ZoneName; secure=[string]$_.SecureSecondaries;
                    update=[string]$_.DynamicUpdate; signed=$_.IsSigned }} }})
$snap.socket = (Get-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\DNS\\Parameters' -Name SocketPoolSize -ErrorAction SilentlyContinue).SocketPoolSize
$snap.service = [string](Get-Service DNS).StartType
$snap.auditLog = (Get-WinEvent -ListLog 'Microsoft-Windows-DNSServer/Audit').IsEnabled
$snap.dnsLog = (Get-WinEvent -ListLog 'DNS Server').MaximumSizeInBytes
$snap | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $d 'dns.json') -Encoding UTF8
if (-not (Test-Path (Join-Path $d 'dns.json'))) {{ throw 'no DNS snapshot' }}
'SNAPSHOT-OK'
"""

    def _restore_script(self) -> str:
        return f"""$d = '{self.workdir}'
Import-Module DnsServer
$s = Get-Content (Join-Path $d 'dns.json') -Raw | ConvertFrom-Json
Set-DnsServerForwarder -UseRootHint ([bool]$s.forwarder.UseRootHint) -ErrorAction SilentlyContinue
Set-DnsServerCache -LockingPercent ([int]$s.cache.LockingPercent) -EnablePollutionProtection ([bool]$s.cache.EnablePollutionProtection) -MaxTtl ([timespan]$s.cache.MaxTtl) -ErrorAction SilentlyContinue
Set-DnsServerGlobalQueryBlockList -Enable ([bool]$s.blocklist.Enable) -List @($s.blocklist.List) -ErrorAction SilentlyContinue
Set-DnsServerResponseRateLimiting -Mode ([string]$s.rrl.Mode) -Force -ErrorAction SilentlyContinue
Set-DnsServerRecursion -SecureResponse ([bool]$s.recursion.SecureResponse) -ErrorAction SilentlyContinue
Set-DnsServerDiagnostics -EventLogLevel ([int]$s.diagnostics.EventLogLevel) -ErrorAction SilentlyContinue
if ($s.setting.EnableDnsSec -eq $true) {{ dnscmd /config /enablednssec 1 | Out-Null }} else {{ dnscmd /config /enablednssec 0 | Out-Null }}
foreach ($z in $s.zones) {{
  Set-DnsServerPrimaryZone -Name $z.name -SecureSecondaries $z.secure -DynamicUpdate $z.update -ErrorAction SilentlyContinue
  if ($z.signed -eq $false) {{ Unsign-DnsServerZone -Name $z.name -Force -ErrorAction SilentlyContinue }}
}}
if ($null -ne $s.socket) {{ Set-ItemProperty -LiteralPath 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\DNS\\Parameters' -Name SocketPoolSize -Value ([int]$s.socket) -Type DWord -Force -ErrorAction SilentlyContinue }}
if ($s.service) {{ Set-Service -Name DNS -StartupType $s.service -ErrorAction SilentlyContinue }}
if ($s.auditLog -eq $true) {{ wevtutil sl Microsoft-Windows-DNSServer/Audit /e:true }} else {{ wevtutil sl Microsoft-Windows-DNSServer/Audit /e:false }}
if ($s.dnsLog) {{ wevtutil sl "DNS Server" /ms:([int64]$s.dnsLog) }}
'RESTORE-OK'
"""


class DhcpServerGuard(WindowsSnapshotGuard):
    """The DHCP server's settings, every scope's DNS setting, the audit log, the database backup
    interval, conflict detection, the service start type and whether the server is authorised.
    """

    family = "dhcp_server"
    method = "DHCP server and scope snapshot with a revert process on the host"

    def _capture_script(self) -> str:
        return f"""$d = '{self.workdir}'
Import-Module DhcpServer
$snap = [ordered]@{{}}
$snap.dnsServer = Get-DhcpServerv4DnsSetting | Select-Object -Property NameProtection,DeleteDnsRRonLeaseExpiry
$snap.scopes = @(Get-DhcpServerv4Scope | ForEach-Object {{
  $s = Get-DhcpServerv4DnsSetting -ScopeId $_.ScopeId
  [pscustomobject]@{{ id=[string]$_.ScopeId; np=$s.NameProtection; del=$s.DeleteDnsRRonLeaseExpiry }} }})
$snap.audit = Get-DhcpServerAuditLog | Select-Object -Property Enable,MaxLogFiles,DiskCheckInterval
$snap.db = Get-DhcpServerDatabase | Select-Object -Property BackupInterval
$snap.setting = Get-DhcpServerSetting | Select-Object -Property ConflictDetectionAttempts
$snap.service = [string](Get-Service DHCPServer).StartType
$fqdn = [System.Net.Dns]::GetHostEntry('').HostName
$snap.fqdn = $fqdn
try {{ $snap.authorized = @(Get-DhcpServerInDC -ErrorAction Stop | Where-Object {{ $_.DnsName -eq $fqdn }}).Count -gt 0 }} catch {{ $snap.authorized = $null }}
$snap | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $d 'dhcp.json') -Encoding UTF8
if (-not (Test-Path (Join-Path $d 'dhcp.json'))) {{ throw 'no DHCP snapshot' }}
'SNAPSHOT-OK'
"""

    def _restore_script(self) -> str:
        return f"""$d = '{self.workdir}'
Import-Module DhcpServer
$s = Get-Content (Join-Path $d 'dhcp.json') -Raw | ConvertFrom-Json
Set-DhcpServerv4DnsSetting -NameProtection ([bool]$s.dnsServer.NameProtection) -DeleteDnsRRonLeaseExpiry ([bool]$s.dnsServer.DeleteDnsRRonLeaseExpiry) -ErrorAction SilentlyContinue
foreach ($z in $s.scopes) {{
  Set-DhcpServerv4DnsSetting -ScopeId $z.id -NameProtection ([bool]$z.np) -DeleteDnsRRonLeaseExpiry ([bool]$z.del) -ErrorAction SilentlyContinue
}}
Set-DhcpServerAuditLog -Enable ([bool]$s.audit.Enable) -ErrorAction SilentlyContinue
Set-DhcpServerDatabase -BackupInterval ([timespan]$s.db.BackupInterval) -ErrorAction SilentlyContinue
Set-DhcpServerSetting -ConflictDetectionAttempts ([int]$s.setting.ConflictDetectionAttempts) -ErrorAction SilentlyContinue
if ($s.service) {{ Set-Service -Name DHCPServer -StartupType $s.service -ErrorAction SilentlyContinue }}
if ($null -ne $s.authorized) {{
  $nowAuthorized = @(Get-DhcpServerInDC -ErrorAction SilentlyContinue | Where-Object {{ $_.DnsName -eq $s.fqdn }}).Count -gt 0
  if ($s.authorized -eq $true -and -not $nowAuthorized) {{ Add-DhcpServerInDC -DnsName $s.fqdn -ErrorAction SilentlyContinue }}
  if ($s.authorized -eq $false -and $nowAuthorized) {{ Remove-DhcpServerInDC -DnsName $s.fqdn -ErrorAction SilentlyContinue }}
}}
'RESTORE-OK'
"""


class ExchangeGuard(WinRmConfigGuard):
    """Exchange cmdlets have no undo; the snapshot is the way back."""

    family = "exchange"
    method = "Exchange configuration snapshot on the host"

    _CAPTURE = r"""
$snap = [ordered]@{}
$snap.receive = @(Get-ReceiveConnector | ForEach-Object { [pscustomobject]@{
  Identity = $_.Identity; MaxMessageSize = $_.MaxMessageSize.ToBytes();
  AuthMechanism = [string]$_.AuthMechanism; ConnectionTimeout = [string]$_.ConnectionTimeout;
  Banner = [string]$_.Banner; ProtocolLoggingLevel = [string]$_.ProtocolLoggingLevel } })
$snap.send = @(Get-SendConnector | ForEach-Object { [pscustomobject]@{
  Identity = $_.Identity; MaxMessageSize = $_.MaxMessageSize.ToBytes();
  ConnectionInactivityTimeOut = [string]$_.ConnectionInactivityTimeOut;
  DNSRoutingEnabled = $_.DNSRoutingEnabled; IgnoreStartTLS = $_.IgnoreStartTLS;
  DomainSecureEnabled = $_.DomainSecureEnabled;
  ProtocolLoggingLevel = [string]$_.ProtocolLoggingLevel } })
$snap.transport = @(Get-TransportService | ForEach-Object { [pscustomobject]@{
  Identity = $_.Identity; PickupDirectoryPath = [string]$_.PickupDirectoryPath;
  PickupDirectoryMaxRecipientsPerMessage = $_.PickupDirectoryMaxRecipientsPerMessage;
  ConnectivityLogEnabled = $_.ConnectivityLogEnabled;
  MessageTrackingLogEnabled = $_.MessageTrackingLogEnabled } })
$snap.mailboxdb = @(Get-MailboxDatabase | ForEach-Object { [pscustomobject]@{
  Identity = $_.Identity; IssueWarningQuota = $_.IssueWarningQuota.ToBytes();
  ProhibitSendQuota = $_.ProhibitSendQuota.ToBytes();
  ProhibitSendReceiveQuota = $_.ProhibitSendReceiveQuota.ToBytes();
  DeletedItemRetention = [string]$_.DeletedItemRetention;
  MailboxRetention = [string]$_.MailboxRetention;
  RetainDeletedItemsUntilBackup = $_.RetainDeletedItemsUntilBackup } })
$snap.remotedomain = @(Get-RemoteDomain | ForEach-Object { [pscustomobject]@{
  Identity = $_.Identity; NDREnabled = $_.NDREnabled; AllowedOOFType = [string]$_.AllowedOOFType;
  AutoReplyEnabled = $_.AutoReplyEnabled; AutoForwardEnabled = $_.AutoForwardEnabled } })
$snap.mobile = @(Get-MobileDeviceMailboxPolicy | ForEach-Object { [pscustomobject]@{
  Identity = $_.Identity; AllowSimplePassword = $_.AllowSimplePassword;
  AllowNonProvisionableDevices = $_.AllowNonProvisionableDevices;
  PasswordHistory = $_.PasswordHistory; MinPasswordLength = $_.MinPasswordLength;
  MaxPasswordFailedAttempts = $_.MaxPasswordFailedAttempts;
  PasswordExpiration = [string]$_.PasswordExpiration;
  DevicePolicyRefreshInterval = [string]$_.DevicePolicyRefreshInterval;
  AlphanumericPasswordRequired = $_.AlphanumericPasswordRequired;
  RequireDeviceEncryption = $_.RequireDeviceEncryption;
  PasswordEnabled = $_.PasswordEnabled; MaxInactivityTimeLock = [string]$_.MaxInactivityTimeLock } })
$snap.owa = @(Get-OwaVirtualDirectory | ForEach-Object { [pscustomobject]@{
  Identity = $_.Identity; SMimeEnabled = $_.SMimeEnabled;
  BasicAuthentication = $_.BasicAuthentication } })
$snap.rpc = @(Get-RpcClientAccess | ForEach-Object { [pscustomobject]@{
  Server = $_.Server; EncryptionRequired = $_.EncryptionRequired } })
$snap.transportconfig = Get-TransportConfig | ForEach-Object { [pscustomobject]@{
  MaxSendSize = $_.MaxSendSize.ToBytes(); MaxReceiveSize = $_.MaxReceiveSize.ToBytes() } }
$snap.org = Get-OrganizationConfig | ForEach-Object { [pscustomobject]@{
  CustomerFeedbackEnabled = $_.CustomerFeedbackEnabled } }
$snap.audit = Get-AdminAuditLogConfig | ForEach-Object { [pscustomobject]@{
  AdminAuditLogEnabled = $_.AdminAuditLogEnabled } }
$snap | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $d 'exchange.json') -Encoding UTF8
if (Test-Path (Join-Path $d 'exchange.json')) { 'SNAPSHOT-OK' } else { throw 'no snapshot' }
"""

    _RESTORE = r"""
$s = Get-Content (Join-Path $d 'exchange.json') -Raw | ConvertFrom-Json
foreach ($c in $s.receive) { Set-ReceiveConnector -Identity $c.Identity -MaxMessageSize $c.MaxMessageSize -AuthMechanism $c.AuthMechanism -ConnectionTimeout $c.ConnectionTimeout -Banner $c.Banner -ProtocolLoggingLevel $c.ProtocolLoggingLevel }
foreach ($c in $s.send) { Set-SendConnector -Identity $c.Identity -MaxMessageSize $c.MaxMessageSize -ConnectionInactivityTimeOut $c.ConnectionInactivityTimeOut -DNSRoutingEnabled $c.DNSRoutingEnabled -IgnoreStartTLS $c.IgnoreStartTLS -DomainSecureEnabled $c.DomainSecureEnabled -ProtocolLoggingLevel $c.ProtocolLoggingLevel }
foreach ($c in $s.transport) { Set-TransportService -Identity $c.Identity -PickupDirectoryPath $c.PickupDirectoryPath -PickupDirectoryMaxRecipientsPerMessage $c.PickupDirectoryMaxRecipientsPerMessage -ConnectivityLogEnabled $c.ConnectivityLogEnabled -MessageTrackingLogEnabled $c.MessageTrackingLogEnabled }
foreach ($c in $s.mailboxdb) { Set-MailboxDatabase -Identity $c.Identity -IssueWarningQuota $c.IssueWarningQuota -ProhibitSendQuota $c.ProhibitSendQuota -ProhibitSendReceiveQuota $c.ProhibitSendReceiveQuota -DeletedItemRetention $c.DeletedItemRetention -MailboxRetention $c.MailboxRetention -RetainDeletedItemsUntilBackup $c.RetainDeletedItemsUntilBackup }
foreach ($c in $s.remotedomain) { Set-RemoteDomain -Identity $c.Identity -NDREnabled $c.NDREnabled -AllowedOOFType $c.AllowedOOFType -AutoReplyEnabled $c.AutoReplyEnabled -AutoForwardEnabled $c.AutoForwardEnabled }
foreach ($c in $s.mobile) { Set-MobileDeviceMailboxPolicy -Identity $c.Identity -AllowSimplePassword $c.AllowSimplePassword -AllowNonProvisionableDevices $c.AllowNonProvisionableDevices -PasswordHistory $c.PasswordHistory -MinPasswordLength $c.MinPasswordLength -MaxPasswordFailedAttempts $c.MaxPasswordFailedAttempts -PasswordExpiration $c.PasswordExpiration -DevicePolicyRefreshInterval $c.DevicePolicyRefreshInterval -AlphanumericPasswordRequired $c.AlphanumericPasswordRequired -RequireDeviceEncryption $c.RequireDeviceEncryption -PasswordEnabled $c.PasswordEnabled -MaxInactivityTimeLock $c.MaxInactivityTimeLock }
foreach ($c in $s.owa) { Set-OwaVirtualDirectory -Identity $c.Identity -SMimeEnabled $c.SMimeEnabled -BasicAuthentication $c.BasicAuthentication }
foreach ($c in $s.rpc) { Set-RpcClientAccess -Server $c.Server -EncryptionRequired $c.EncryptionRequired }
Set-TransportConfig -MaxSendSize $s.transportconfig.MaxSendSize -MaxReceiveSize $s.transportconfig.MaxReceiveSize
Set-OrganizationConfig -CustomerFeedbackEnabled $s.org.CustomerFeedbackEnabled
Set-AdminAuditLogConfig -AdminAuditLogEnabled $s.audit.AdminAuditLogEnabled
"""

    def capture(self) -> str:
        return self._CAPTURE

    def restore(self) -> str:
        return f"$d = '{self.workdir}'\n" + self._RESTORE


class SharePointGuard(WinRmConfigGuard):
    """SharePoint web-application settings have no undo; the snapshot is the way back."""

    family = "sharepoint"
    method = "SharePoint configuration snapshot on the host"

    _CAPTURE = r"""
$snap = @(Get-SPWebApplication | ForEach-Object { [pscustomobject]@{
  Url = $_.Url; BrowserFileHandling = [string]$_.BrowserFileHandling;
  Claims = $_.UseClaimsAuthentication;
  Anonymous = @($_.IisSettings.Values | ForEach-Object { $_.AllowAnonymous });
  ScanOnUpload = $_.AntivirusSettings.ScanOnUpload;
  ScanOnDownload = $_.AntivirusSettings.ScanOnDownload;
  AttemptToClean = $_.AntivirusSettings.AttemptToClean } })
$snap | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $d 'sharepoint.json') -Encoding UTF8
if (Test-Path (Join-Path $d 'sharepoint.json')) { 'SNAPSHOT-OK' } else { throw 'no snapshot' }
"""

    _RESTORE = r"""
$s = Get-Content (Join-Path $d 'sharepoint.json') -Raw | ConvertFrom-Json
foreach ($w in $s) {
  $app = Get-SPWebApplication -Identity $w.Url
  $app.BrowserFileHandling = [Microsoft.SharePoint.Administration.SPBrowserFileHandling]$w.BrowserFileHandling
  $app.UseClaimsAuthentication = $w.Claims
  $i = 0
  foreach ($z in $app.IisSettings.Values) { $z.AllowAnonymous = $w.Anonymous[$i]; $i++ }
  $app.AntivirusSettings.ScanOnUpload = $w.ScanOnUpload
  $app.AntivirusSettings.ScanOnDownload = $w.ScanOnDownload
  $app.AntivirusSettings.AttemptToClean = $w.AttemptToClean
  $app.Update()
}
"""

    def capture(self) -> str:
        return self._CAPTURE

    def restore(self) -> str:
        return f"$d = '{self.workdir}'\n" + self._RESTORE


def make_guard(family: str, creds: Credentials, run_id: int = 0) -> BaseGuard:
    """The guard for a device family. A family with no device-side rollback gets a guard that says
    so, so a caller can refuse the run instead of changing a device without one.
    """
    family = (family or "").lower()
    if family == "cisco":
        return CiscoGuard(creds, run_id)
    if family == "fortinet":
        return FortiGateGuard(creds, run_id)
    if family in ("linux", "apache", "mongodb", "nginx", "vcenter", "docker", "kubernetes",
                  "mysql", "mariadb", "postgresql"):
        return FileGuard(creds, run_id, family)
    if family == "tomcat":
        return TomcatFileGuard(creds, run_id)
    if family == "windows":
        return WindowsGuard(creds, run_id)
    if family == "mssql":
        return MssqlGuard(creds, run_id)
    if family == "oracle":
        return OracleGuard(creds, run_id)
    if family == "iis":
        return IisGuard(creds, run_id)
    if family == "active_directory":
        return ActiveDirectoryGuard(creds, run_id)
    if family == "dns_server":
        return DnsServerGuard(creds, run_id)
    if family == "dhcp_server":
        return DhcpServerGuard(creds, run_id)
    if family == "esxi":
        return EsxiGuard(creds, run_id)
    if family == "sophos":
        return SophosGuard(creds, run_id)
    if family == "redis":
        return RedisGuard(creds, run_id)
    if family == "nxos":
        return NxosGuard(creds, run_id)
    if family == "h3c":
        return ComwareGuard(creds, run_id)
    if family == "junos":
        return JunosGuard(creds, run_id)
    if family == "iosxr":
        return IosXrGuard(creds, run_id)
    if family == "mikrotik":
        return MikrotikGuard(creds, run_id)
    if family == "bigip":
        return BigIpGuard(creds, run_id)
    if family == "gaia":
        return GaiaGuard(creds, run_id)
    if family == "huawei":
        return HuaweiGuard(creds, run_id)
    if family == "panos":
        return PanosGuard(creds, run_id)
    if family == "pfsense":
        return PfSenseGuard(creds, run_id)
    if family == "exchange":
        return ExchangeGuard(creds, run_id)
    if family == "sharepoint":
        return SharePointGuard(creds, run_id)
    return BaseGuard(creds, run_id)
