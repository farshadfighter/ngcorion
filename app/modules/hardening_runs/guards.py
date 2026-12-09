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
from typing import Any, Dict, Optional, Tuple

from app.modules.backup.restore import file_bundle
from app.modules.backup.restore.drivers import Credentials

logger = logging.getLogger(__name__)

FAMILIES = ("cisco", "fortinet", "linux", "apache", "mongodb", "nginx", "tomcat", "windows",
            "mssql", "nxos", "iosxr", "junos", "h3c", "huawei", "mikrotik", "panos", "bigip",
            "gaia", "pfsense")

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
                self._sudo(runner, revert, timeout=180)
                self._sudo(runner, file_bundle.disarm_command(self.timer_pid, self.workdir))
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
                self._sudo(runner, revert, timeout=180)
                self._sudo(runner, file_bundle.disarm_command(self.timer_pid, self.workdir))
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
        from app.modules.windows.hardening.winrm_executor import WindowsWinRMExecutor

        executor = WindowsWinRMExecutor(
            ip=self.creds.host, username=self.creds.username, password=self.creds.password,
            port=self.creds.port,
        )
        executor.connect()
        return executor

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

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
        )

    def arm(self, executor, minutes: int) -> None:
        """Export the policy to the host and start the process that will put it back."""
        if executor is None:
            raise GuardError("Windows rollback needs a connection to the host")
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
            "$script = @'\n" + script + "\n'@\n"
            "Set-Content -Path (Join-Path $d 'revert.ps1') -Value $script -Encoding UTF8\n"
            "$args = @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden',"
            "'-File', (Join-Path $d 'revert.ps1'))\n"
            "Start-Process powershell -ArgumentList $args -WindowStyle Hidden\n"
        )
        executor._execute(ps)

    def confirm(self) -> None:
        """Keep the change: leave the marker the revert process looks for."""
        with self._open() as executor:
            executor._execute(
                f"New-Item -ItemType File -Force -Path (Join-Path '{self.workdir}' 'keep') | Out-Null"
            )

    def revert_now(self) -> bool:
        try:
            with self._open() as executor:
                d = self.workdir
                executor._execute(
                    f"$d = '{d}'\n"
                    "if (Test-Path (Join-Path $d 'policy.cfg')) {\n"
                    "  secedit /configure /db (Join-Path $d 'local.sdb') "
                    "/cfg (Join-Path $d 'policy.cfg') /areas SECURITYPOLICY /quiet | Out-Null\n"
                    "}\n"
                    "if (Test-Path (Join-Path $d 'audit.csv')) { "
                    "auditpol /restore /file:(Join-Path $d 'audit.csv') | Out-Null }\n"
                    f"New-Item -ItemType File -Force -Path (Join-Path $d 'keep') | Out-Null"
                )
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
    """Junos keeps every commit: the previous configuration is one ``rollback 1`` away."""

    family = "junos"
    method = "rollback 1 to the previous commit"
    connector_key = "ssh_junos"
    probe_command = "show version brief"

    def available(self, executor=None) -> Tuple[bool, str]:
        return True, self.method

    def arm(self, executor, minutes: int) -> None:
        self._minutes = int(minutes)

        def act(conn):
            out = conn.execute("show system commit")
            if not out or "commit" not in out.lower():
                raise GuardError("Junos reports no commit history to roll back to")

        self._with(executor, act)

    def confirm(self) -> None:
        # Every fix ends in its own commit; there is nothing to release.
        return None

    def revert_now(self) -> bool:
        try:
            self._with(None, lambda c: c.execute_config("rollback 1\ncommit"))
            return True
        except Exception:  # noqa: BLE001
            logger.exception("[hardening-guard] Rollback on %s failed", self.creds.host)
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
        from app.modules.windows.hardening.winrm_executor import WindowsWinRMExecutor

        executor = WindowsWinRMExecutor(
            ip=self.creds.host, username=self.creds.username, password=self.creds.password,
            port=self.creds.port or 5985,
        )
        executor.connect()
        return executor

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
