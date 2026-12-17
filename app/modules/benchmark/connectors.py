"""
How a benchmark module reaches its target.

A connector turns the credentials from a request into an open connection with
two calls:

    run(script)      audit path: never raises, returns the output or an
                     "<KIND>_ERROR: ..." marker the rule engine reports as
                     "not evaluated"
    execute(script)  hardening path: returns the output, raises on failure so
                     a fix is never reported as applied when it was not

Opening a connection raises PermissionError for rejected credentials and
ConnectionError when the host cannot be reached; the routers turn those into
401 / 503 the same way the older modules do. Credentials are used for the one
connection and never stored.
"""

import logging
import re
import shlex
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, Tuple

from pydantic import Field

from app.core.config import settings
from app.modules.hardening.harden_all.contract import CredentialField
from app.modules.windows.winrm_endpoint import DEFAULT_WINRM_PORT

logger = logging.getLogger(__name__)


class Connector:
    """Base class. Subclasses fill in the field sets and open()."""

    key: str = ""
    # pydantic field definitions merged into the execute / execute-single bodies
    request_fields: Dict[str, Tuple[Any, Any]] = {}
    # what the Harden All credentials step renders
    credential_fields: List[CredentialField] = []
    # names a scheduled audit must carry (stored encrypted by scheduling)
    required_for_schedule: frozenset = frozenset()

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]) -> Iterator[Any]:  # pragma: no cover - abstract
        raise NotImplementedError

    def port_of(self, creds: Dict[str, Any]) -> Optional[int]:
        return None


# ── WinRM (Windows Server roles: AD, DNS, DHCP, IIS) ───────────────────────

class WinRMConnection:
    """One WinRM session. Wraps the Windows hardening executor, which already
    has the connect/retry/auth handling the Windows module relies on."""

    def __init__(self, executor):
        self._ex = executor
        self.ip = executor.ip

    def execute(self, script: str) -> str:
        return self._ex._execute(script)

    def run(self, script: str) -> str:
        """Run one collection script; an error comes back as text ("PS_ERROR: ...") so that one failing
        section does not stop the audit.
        """
        try:
            out = self._ex._execute(script)
        except Exception as exc:  # noqa: BLE001 - reported per section
            return f"PS_ERROR: {str(exc)[:300]}"
        return "(no output)" if out == "(ok)" else out

    # The software inventory hook calls client._run_ps(...)
    _run_ps = run


class WinRMConnector(Connector):
    """Windows targets over WinRM (PowerShell): AD, DNS, DHCP, IIS. Credentials are request fields
    only, never stored.
    """
    key = "winrm"
    request_fields = {
        "windows_username": (str, Field(..., min_length=1, description="Windows admin account (DOMAIN\\user), not stored")),
        "windows_password": (str, Field(..., min_length=1, description="Password, not stored")),
        "winrm_port": (int, Field(DEFAULT_WINRM_PORT, ge=1, le=65535, description="5985 HTTP / 5986 HTTPS")),
        "transport": (str, Field("ntlm", pattern="^(ntlm|kerberos|credssp|basic)$")),
        "verify_ssl": (Optional[bool], Field(None, description="Validate the WinRM TLS certificate (server default when omitted)")),
    }
    credential_fields = [
        CredentialField(name="windows_username", label="Windows Username", type="text", required=True),
        CredentialField(name="windows_password", label="Windows Password", type="password", required=True),
        CredentialField(name="winrm_port", label="WinRM Port", type="number", default=str(DEFAULT_WINRM_PORT)),
        CredentialField(name="transport", label="Transport", type="select", default="ntlm",
                        options=["ntlm", "kerberos", "credssp", "basic"]),
    ]
    required_for_schedule = frozenset({"windows_username", "windows_password"})

    def port_of(self, creds):
        return int(creds.get("winrm_port") or DEFAULT_WINRM_PORT)

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over WinRM and yield a WinRMConnection; authentication and connection failures
        become PermissionError / ConnectionError for the routers.
        """
        from app.modules.windows.hardening.winrm_executor import WindowsWinRMExecutor
        verify = creds.get("verify_ssl")
        executor = WindowsWinRMExecutor(
            ip=ip,
            username=creds["windows_username"],
            password=creds["windows_password"],
            port=self.port_of(creds),
            transport=creds.get("transport") or "ntlm",
            verify_ssl=settings.WINRM_VERIFY_SSL if verify is None else bool(verify),
            # Directory queries over a large domain can take a while.
            timeout=120,
        )
        with executor:
            yield WinRMConnection(executor)


# ── SSH with sudo (Linux-hosted targets: Docker, ...) ─────────────────────

SUDO_REJECTED = ("incorrect password", "a password is required", "is not in the sudoers",
                 "may not run sudo", "not allowed to execute")


def _first_line(text: str) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return lines[-1][:300] if lines else ""


class SSHConnection:
    """One SSH session; every script runs as root (`sh -c` under sudo, or
    directly when the login is root) so redirections and pipes are root's too."""

    def __init__(self, runner, as_root: bool):
        self._runner = runner
        self._as_root = as_root
        self.ip = runner.ip

    def _exec(self, script: str, timeout: int = 120):
        command = f"sh -c {shlex.quote(script)}"
        if self._as_root:
            return self._runner.run_with_status(command, timeout=timeout)
        return self._runner.send_command_with_status(command, use_sudo=True, timeout=timeout)

    def run(self, script: str) -> str:
        """Run one collection command; SSH errors and non-zero exits come back as text ("SSH_ERROR:
        ...", "CMD_ERROR: ...") so the audit records them per section.
        """
        try:
            out, status = self._exec(script)
        except Exception as exc:  # noqa: BLE001 - reported per section
            return f"SSH_ERROR: {str(exc)[:300]}"
        if status != 0:
            return f"CMD_ERROR: exit {status}: {_first_line(out)}"
        return out if out.strip() else "(no output)"

    def execute(self, script: str) -> str:
        """Run one hardening statement; a non-zero exit raises, so the fix is reported as failed."""
        out, status = self._exec(script)
        if status != 0:
            raise RuntimeError(_first_line(out) or f"command exited with status {status}")
        return out if out.strip() else "(ok)"


class SSHConnector(Connector):
    """Linux-style targets over SSH with sudo (Docker, Kubernetes nodes). The SSH host key is pinned;
    the sudo password defaults to the SSH password. Nothing is stored.
    """
    key = "ssh"
    request_fields = {
        "ssh_username": (str, Field(..., min_length=1, description="SSH account with sudo, not stored")),
        "ssh_password": (str, Field(..., min_length=1, description="Password, not stored")),
        "ssh_port": (int, Field(22, ge=1, le=65535)),
        "sudo_password": (Optional[str], Field(None, description="Leave empty to reuse the SSH password")),
    }
    credential_fields = [
        CredentialField(name="ssh_username", label="SSH Username", type="text", required=True),
        CredentialField(name="ssh_password", label="SSH Password", type="password", required=True),
        CredentialField(name="ssh_port", label="SSH Port", type="number", default="22"),
        CredentialField(name="sudo_password", label="Sudo Password", type="password",
                        help="Leave empty to reuse the SSH password"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password"})

    def port_of(self, creds):
        return int(creds.get("ssh_port") or 22)

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over SSH and yield an SSHConnection (root or sudo); authentication and connection
        failures become PermissionError / ConnectionError.
        """
        from app.core.ssh_exceptions import SSHAuthenticationError, SSHConnectionError
        from app.modules.linux.common.fast_ssh_runner import HardeningSSHRunner
        runner = HardeningSSHRunner(
            ip=ip, username=creds["ssh_username"], password=creds["ssh_password"],
            sudo_password=creds.get("sudo_password") or None, port=self.port_of(creds), max_retries=2)
        try:
            runner.connect()
        except SSHAuthenticationError as exc:
            raise PermissionError(str(exc)) from exc
        except SSHConnectionError as exc:
            raise ConnectionError(str(exc)) from exc
        try:
            as_root = creds["ssh_username"] == "root"
            if not as_root:
                out, status = runner.send_command_with_status("true", use_sudo=True, timeout=30)
                if status != 0 or any(m in out.lower() for m in SUDO_REJECTED):
                    raise PermissionError(f"sudo was refused for {creds['ssh_username']}: {_first_line(out)}")
            yield SSHConnection(runner, as_root)
        finally:
            runner.disconnect()


# ── SSH + MySQL login (MySQL servers) ────────────────────────────────────

SQL_PREFIX = "SQL:"
# "SQL[ok=3529]:..." - SQL that may fail with the listed MySQL error codes
# (e.g. "already installed"); the fix's verification still decides.
_SQL_HEAD = re.compile(r"^SQL(?:\[ok=(\d+(?:,\d+)*)\])?:")
_MYSQL_ERROR = re.compile(r"ERROR (\d+) \(")


def split_sql(script: str) -> Tuple[Optional[str], Tuple[str, ...]]:
    """(SQL text, tolerated error codes), or (None, ()) for a shell script."""
    m = _SQL_HEAD.match(script)
    if not m:
        return None, ()
    return script[m.end():], tuple(m.group(1).split(",")) if m.group(1) else ()


def mysql_client_script(sql: str, user: str, port: int, password: str) -> Tuple[str, str]:
    """(shell script, stdin) running `sql` with the mysql client on the host.

    The password travels on stdin and reaches the client as an option file
    on file descriptor 3 (a here-document): it never appears in a command
    line, the process list, the environment or a file on disk."""
    client = (f"mysql --protocol=TCP -h 127.0.0.1 -P {int(port)} -u {shlex.quote(user)} -N -B -r "
              f"-e {shlex.quote(sql)}")
    if '"' not in password or "'" not in password:
        quote = '"' if '"' not in password else "'"
        script = ("IFS= read -r pw; " + client.replace("mysql ", "mysql --defaults-extra-file=/dev/fd/3 ", 1)
                  + f" 3<<EOF\n[client]\npassword={quote}$pw{quote}\nEOF")
        # Option files read \\ as one backslash.
        return script, password.replace("\\", "\\\\") + "\n"
    # Both quote characters: the option-file syntax cannot hold it; use the
    # client's environment variable, still never on a command line.
    return "IFS= read -r MYSQL_PWD; export MYSQL_PWD; " + client, password + "\n"


class MySQLConnection:
    """Shell scripts run as root through the SSH connection; scripts starting
    with "SQL:" run as SQL through the mysql client with the MySQL login."""

    def __init__(self, shell: SSHConnection, user: str, port: int, password: str):
        self._shell = shell
        self._user, self._port, self._password = user, port, password
        self.ip = shell.ip

    def _sql(self, sql: str):
        script, data = mysql_client_script(sql, self._user, self._port, self._password)
        return self._shell._runner.run_with_input(f"sh -c {shlex.quote(script)}", data, timeout=120)

    def run(self, script: str) -> str:
        """Run one collection script: SQL statements (SQL_PREFIX) go to the mysql client with the
        password passed on stdin, anything else to the shell. Errors come back as text.
        """
        text, _tolerated = split_sql(script)
        if text is None:
            return self._shell.run(script)
        try:
            out, status = self._sql(text)
        except Exception as exc:  # noqa: BLE001 - reported per section
            return f"SSH_ERROR: {str(exc)[:300]}"
        if status != 0:
            return f"CMD_ERROR: exit {status}: {_first_line(out)}"
        return out if out.strip() else "(no output)"

    def execute(self, script: str) -> str:
        """Run one hardening statement (SQL or shell). MySQL error codes the statement lists as
        tolerated (for example "already exists") count as success; any other error raises.
        """
        text, tolerated = split_sql(script)
        if text is None:
            return self._shell.execute(script)
        out, status = self._sql(text)
        m = _MYSQL_ERROR.search(out or "")
        if status != 0 and m and m.group(1) in tolerated:
            return f"(tolerated MySQL error {m.group(1)})"
        if status != 0:
            raise RuntimeError(_first_line(out) or f"mysql exited with status {status}")
        return out if out.strip() else "(ok)"


class MySQLConnector(SSHConnector):
    """MySQL over SSH: the mysql client runs on the database host, so the database port need not be
    reachable from NGCorion. Both the SSH and the MySQL credentials are request fields only.
    """
    key = "ssh_mysql"
    request_fields = {
        **SSHConnector.request_fields,
        "mysql_username": (str, Field("root", min_length=1, description="MySQL account, not stored")),
        "mysql_password": (str, Field(..., min_length=1, description="MySQL password, not stored")),
        "mysql_port": (int, Field(3306, ge=1, le=65535)),
    }
    credential_fields = SSHConnector.credential_fields + [
        CredentialField(name="mysql_username", label="MySQL Username", type="text", default="root"),
        CredentialField(name="mysql_password", label="MySQL Password", type="password", required=True),
        CredentialField(name="mysql_port", label="MySQL Port", type="number", default="3306"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password", "mysql_password"})

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over SSH, then prove the MySQL login with SELECT 1 before yielding the
        MySQLConnection; a rejected login becomes PermissionError.
        """
        if "\n" in (creds.get("mysql_password") or ""):
            raise PermissionError("The MySQL password cannot contain a line break")
        with SSHConnector.open(self, ip, creds) as shell:
            conn = MySQLConnection(shell, creds.get("mysql_username") or "root",
                                   int(creds.get("mysql_port") or 3306), creds["mysql_password"])
            probe = conn.run(SQL_PREFIX + "SELECT 1")
            if probe.strip() != "1":
                if "Access denied" in probe:
                    raise PermissionError(f"MySQL login rejected: {probe.split(':', 2)[-1].strip()}")
                if "not found" in probe:
                    raise ConnectionError("The mysql client is not installed on this host")
                raise ConnectionError(f"Cannot reach MySQL on 127.0.0.1:{conn._port}: {probe[:200]}")
            yield conn


class MariaDBConnector(MySQLConnector):
    """MariaDB over SSH: the same mysql client and the same password handling as
    MySQL, with the MariaDB account fields so the two logins are never mixed up."""
    key = "ssh_mariadb"
    request_fields = {
        **SSHConnector.request_fields,
        "mariadb_username": (str, Field("root", min_length=1, description="MariaDB account, not stored")),
        "mariadb_password": (str, Field(..., min_length=1, description="MariaDB password, not stored")),
        "mariadb_port": (int, Field(3306, ge=1, le=65535)),
    }
    credential_fields = SSHConnector.credential_fields + [
        CredentialField(name="mariadb_username", label="MariaDB Username", type="text", default="root"),
        CredentialField(name="mariadb_password", label="MariaDB Password", type="password", required=True),
        CredentialField(name="mariadb_port", label="MariaDB Port", type="number", default="3306"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password", "mariadb_password"})

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over SSH, then prove the MariaDB login before yielding."""
        if "\n" in (creds.get("mariadb_password") or ""):
            raise PermissionError("The MariaDB password cannot contain a line break")
        with SSHConnector.open(self, ip, creds) as shell:
            conn = MySQLConnection(shell, creds.get("mariadb_username") or "root",
                                   int(creds.get("mariadb_port") or 3306), creds["mariadb_password"])
            probe = conn.run(SQL_PREFIX + "SELECT 1")
            if probe.strip() != "1":
                if "Access denied" in probe:
                    raise PermissionError(f"MariaDB login rejected: {probe.split(':', 2)[-1].strip()}")
                if "not found" in probe:
                    raise ConnectionError("The mysql client is not installed on this host")
                raise ConnectionError(f"Cannot reach MariaDB on 127.0.0.1:{conn._port}: {probe[:200]}")
            yield conn


# ── SSH + sqlplus (Oracle Database) ─────────────────────────────────────

def oracle_client_script(sql: str, user: str, port: int, service: str, password: str) -> Tuple[str, str]:
    """(shell script, stdin) running `sql` with sqlplus on the host.

    sqlplus is started with /nolog; the CONNECT line is the first command and the
    password is the next line on standard input, where sqlplus reads it at its
    prompt. The password therefore never reaches a command line, the process
    list, an environment variable or a file, and needs no quoting inside the
    connect string.
    """
    connect = f"CONNECT {user}@//127.0.0.1:{int(port)}/{service}"
    rest = ("SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767 TRIMSPOOL ON\n"
            "WHENEVER SQLERROR EXIT SQL.SQLCODE\n"
            f"{sql}\n"
            "EXIT\n")
    script = ("IFS= read -r pw; "
              "{ printf '%s\\n' " + shlex.quote(connect) + "; printf '%s\\n' \"$pw\"; "
              "printf '%s\\n' " + shlex.quote(rest) + "; } | sqlplus -S -L /nolog")
    return script, (password or "") + "\n"


class OracleConnection:
    """Shell scripts run as root through SSH; scripts starting with "SQL:" run
    through sqlplus with the database login from the request."""

    def __init__(self, shell: "SSHConnection", user: str, port: int, service: str, password: str):
        self._shell = shell
        self._user, self._port, self._service, self._password = user, port, service, password
        self.ip = shell.ip

    @staticmethod
    def _clean(text: str) -> str:
        lines = []
        for line in (text or "").splitlines():
            stripped = line.strip()
            if stripped.startswith(("Enter password", "Connected.", "SQL>", "Disconnected.")):
                continue
            lines.append(line)
        return "\n".join(lines).strip()

    def _sql(self, sql: str):
        script, data = oracle_client_script(sql, self._user, self._port, self._service, self._password)
        return self._shell._runner.run_with_input(f"sh -c {shlex.quote(script)}", data, timeout=180)

    def run(self, script: str) -> str:
        text, _tolerated = split_sql(script)
        if text is None:
            return self._shell.run(script)
        try:
            out, status = self._sql(text)
        except Exception as exc:  # noqa: BLE001 - reported per section
            return f"SSH_ERROR: {str(exc)[:300]}"
        clean = self._clean(out)
        if status != 0:
            return f"CMD_ERROR: exit {status}: {_first_line(clean)}"
        # An empty result set is a valid answer for a query that lists rows
        # (no public links, no default passwords); "(no output)" would read as
        # a collection failure.
        return clean or "NO_ROWS"

    def execute(self, script: str) -> str:
        """Run one hardening statement (SQL or shell); a non-zero exit raises."""
        text, _tolerated = split_sql(script)
        if text is None:
            return self._shell.execute(script)
        out, status = self._sql(text)
        clean = self._clean(out)
        if status != 0:
            raise RuntimeError(_first_line(clean) or f"sqlplus exited with status {status}")
        return clean or "(ok)"


class OracleConnector(SSHConnector):
    """Oracle Database over SSH: sqlplus runs on the database host, so the
    listener port need not be reachable from NGCorion. The database password is a
    request field only."""
    key = "ssh_oracle"
    request_fields = {
        **SSHConnector.request_fields,
        "oracle_username": (str, Field(..., min_length=1, description="Oracle account, not stored")),
        "oracle_password": (str, Field(..., min_length=1, description="Oracle password, not stored")),
        "oracle_service": (str, Field("ORCL", min_length=1, max_length=64,
                                      description="Service name (or SID) to connect to")),
        "oracle_port": (int, Field(1521, ge=1, le=65535)),
    }
    credential_fields = SSHConnector.credential_fields + [
        CredentialField(name="oracle_username", label="Oracle Username", type="text", required=True),
        CredentialField(name="oracle_password", label="Oracle Password", type="password", required=True),
        CredentialField(name="oracle_service", label="Service Name", type="text", default="ORCL"),
        CredentialField(name="oracle_port", label="Listener Port", type="number", default="1521"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password", "oracle_password"})

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over SSH, then prove the database login before yielding."""
        if "\n" in (creds.get("oracle_password") or ""):
            raise PermissionError("The Oracle password cannot contain a line break")
        service = (creds.get("oracle_service") or "ORCL").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.$#-]+", service):
            raise PermissionError("The Oracle service name contains characters that are not allowed")
        with SSHConnector.open(self, ip, creds) as shell:
            conn = OracleConnection(shell, creds["oracle_username"], int(creds.get("oracle_port") or 1521),
                                    service, creds["oracle_password"])
            probe = conn.run(SQL_PREFIX + "SELECT 'OK' FROM dual")
            if probe.strip() != "OK":
                if "ORA-01017" in probe or "invalid username/password" in probe:
                    raise PermissionError(f"Oracle login rejected: {probe.split(':', 2)[-1].strip()[:200]}")
                if "ORA-12541" in probe or "ORA-12514" in probe:
                    raise ConnectionError(f"Cannot reach the Oracle listener on 127.0.0.1:{conn._port}: {probe[:200]}")
                if "not found" in probe:
                    raise ConnectionError("The sqlplus client is not installed on this host")
                raise ConnectionError(f"Oracle did not answer: {probe[:200]}")
            yield conn


# ── SSH + a network CLI (netmiko) ────────────────────────────────────────

# Errors a network CLI prints instead of exiting non-zero. A command that
# answers with one of these is a failed collection, not an empty section.
_CLI_ERRORS = ("% Invalid input", "% Incomplete command", "% Ambiguous command",
               "% Authorization failed", "syntax error", "unknown command",
               "Invalid input detected", "Incomplete command")


class NetCLIConnection:
    """One network CLI session. A command is a CLI command, not a shell script:
    run() reports a failure as text so one failing command does not stop the
    audit, execute() raises so a hardening step is never reported as applied."""

    def __init__(self, conn, platform: str):
        self._conn = conn
        self.platform = platform
        self.ip = getattr(conn, "host", "")

    def run(self, command: str) -> str:
        try:
            out = self._conn.send_command(command, read_timeout=90, cmd_verify=False)
        except Exception as exc:  # noqa: BLE001 - reported per section
            return f"SSH_ERROR: {str(exc)[:300]}"
        text = (out or "").strip()
        if any(marker.lower() in text.lower() for marker in _CLI_ERRORS):
            return f"CMD_ERROR: {text.splitlines()[0][:200] if text else 'command rejected'}"
        return text or "(no output)"

    def execute(self, command: str) -> str:
        if "\n" in command.strip():
            return self.execute_config(command)
        out = self.run(command)
        if out.startswith(("CMD_ERROR", "SSH_ERROR")):
            raise RuntimeError(out[:200])
        return out

    def execute_config(self, block: str) -> str:
        """Apply a configuration block: enter configuration mode, send each line, leave it.

        A statement with more than one line is a configuration block, so a template carries the
        exact CLI lines a fix needs and the engine never has to guess which commands change the
        device. netmiko's ``send_config_set`` is platform-aware, so the same call works on NX-OS,
        IOS XR, Junos, Comware and RouterOS.
        """
        lines = [line for line in block.splitlines() if line.strip()]
        try:
            out = self._conn.send_config_set(lines, read_timeout=180, cmd_verify=False)
        except Exception as exc:  # noqa: BLE001 - reported as a failed fix, never as applied
            raise RuntimeError(f"SSH_ERROR: {str(exc)[:200]}") from exc
        text = (out or "").strip()
        rejected = [line for line in text.splitlines()
                    if any(marker.lower() in line.lower() for marker in _CLI_ERRORS)]
        if rejected:
            raise RuntimeError(f"CMD_ERROR: {rejected[0][:200]}")
        return text or "(no output)"

    def execute_iosxr_candidate(self, block: str) -> str:
        """Stage the IOS XR template in an exclusive candidate, then commit it."""
        from app.modules.iosxr.candidate import apply_candidate

        return apply_candidate(self._conn, block)

    def arm_junos_candidate(self, tag: str):
        from app.modules.junos.candidate import history

        self._junos_baseline = history(self._conn)[0]
        self._junos_tag = tag
        return self._junos_baseline

    def execute_junos_candidate(self, block: str) -> str:
        from app.modules.junos.candidate import apply_candidate

        return apply_candidate(self._conn, block, getattr(self, "_junos_baseline", None),
                               getattr(self, "_junos_tag", None))

    def revert_junos_candidate(self, baseline, tag: str) -> None:
        from app.modules.junos.candidate import revert_candidate

        revert_candidate(self._conn, baseline, tag)

    def execute_timing(self, command: str, confirm: str = "") -> str:
        """Send a command that answers with a prompt (``[y/N]``, ``continue?``) and confirm it.

        Used for the device's own backup and restore commands, which netmiko's prompt
        matching cannot drive because they answer in more than one step.
        """
        try:
            out = self._conn.send_command_timing(command, read_timeout=180,
                                                 strip_prompt=False, strip_command=False)
            if confirm and re.search(r"\[y/n\]|\[y/N\]|\(y/n\)|continue\?|proceed\?", out or "", re.I):
                out += self._conn.send_command_timing(confirm, read_timeout=180,
                                                      strip_prompt=False, strip_command=False)
        except Exception as exc:  # noqa: BLE001 - reported as a failed fix, never as applied
            raise RuntimeError(f"SSH_ERROR: {str(exc)[:200]}") from exc
        return (out or "").strip() or "(no output)"

    def save(self) -> str:
        """Persist the running configuration with the platform's own save command."""
        try:
            self._conn.save_config()
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"The running configuration could not be saved: {str(exc)[:200]}") from exc
        return "saved"


class NetmikoConnector(Connector):
    """A network device reached with netmiko. Subclasses set `key` and
    `netmiko_device`; the credentials are request fields only."""

    key = ""
    netmiko_device = ""
    request_fields = {
        "ssh_username": (str, Field(..., min_length=1, description="SSH account, not stored")),
        "ssh_password": (str, Field(..., min_length=1, description="SSH password, not stored")),
        "ssh_port": (int, Field(22, ge=1, le=65535)),
        "ssh_secret": (Optional[str], Field(None, description="Enable secret (Cisco), not stored")),
    }
    credential_fields = [
        CredentialField(name="ssh_username", label="SSH Username", type="text", required=True),
        CredentialField(name="ssh_password", label="SSH Password", type="password", required=True),
        CredentialField(name="ssh_port", label="SSH Port", type="number", default="22"),
        CredentialField(name="ssh_secret", label="Enable Secret", type="password", required=False),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password"})

    def port_of(self, creds):
        return int(creds.get("ssh_port") or 22)

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Pin the host key, then open the CLI session and prove it answers."""
        from netmiko import ConnectHandler
        from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

        from app.core.ssh_host_keys import classify_netmiko_auth_failure, ensure_host_key_trusted, \
            netmiko_host_key_kwargs

        port = self.port_of(creds)
        try:
            ensure_host_key_trusted(ip, port, timeout=20)
        except Exception as exc:  # noqa: BLE001 - reported as a connection failure
            raise ConnectionError(f"The host key could not be verified: {str(exc)[:200]}") from exc
        try:
            conn = ConnectHandler(
                device_type=self.netmiko_device, ip=ip, port=port,
                username=creds["ssh_username"], password=creds["ssh_password"],
                secret=creds.get("ssh_secret") or None, fast_cli=True, timeout=30,
                global_delay_factor=2, session_timeout=60, banner_timeout=30, auth_timeout=30,
                **netmiko_host_key_kwargs(),
            )
        except NetmikoAuthenticationException as exc:
            host_key_error = classify_netmiko_auth_failure(exc, ip)
            if host_key_error:
                raise ConnectionError(str(host_key_error)) from exc
            raise PermissionError(f"SSH login rejected: {str(exc)[:200]}") from exc
        except NetmikoTimeoutException as exc:
            raise ConnectionError(f"Cannot reach {ip}:{port}: {str(exc)[:200]}") from exc
        except Exception as exc:  # noqa: BLE001
            raise ConnectionError(f"Cannot reach {ip}:{port}: {str(exc)[:200]}") from exc
        try:
            # Enter enable mode when a secret was given; a device already at the
            # top privilege level answers the same commands either way.
            if creds.get("ssh_secret"):
                try:
                    conn.enable()
                except Exception:  # noqa: BLE001 - read-only commands still work
                    pass
            yield NetCLIConnection(conn, self.netmiko_device)
        finally:
            try:
                conn.disconnect()
            except Exception:  # noqa: BLE001
                pass


class NXOSConnector(NetmikoConnector):
    key = "ssh_nxos"
    netmiko_device = "cisco_nxos"


class IOSXRConnector(NetmikoConnector):
    key = "ssh_iosxr"
    netmiko_device = "cisco_xr"


class JunosConnector(NetmikoConnector):
    key = "ssh_junos"
    netmiko_device = "juniper_junos"


class PANOSConnector(NetmikoConnector):
    key = "ssh_panos"
    netmiko_device = "paloalto_panos"


class BIGIPConnector(NetmikoConnector):
    key = "ssh_bigip"
    netmiko_device = "f5_linux"


class GaiaConnector(NetmikoConnector):
    key = "ssh_gaia"
    netmiko_device = "checkpoint_gaia"


class HuaweiConnector(NetmikoConnector):
    key = "ssh_huawei"
    netmiko_device = "huawei"


class H3CConnector(NetmikoConnector):
    key = "ssh_h3c"
    netmiko_device = "hp_comware"


class MikroTikConnector(NetmikoConnector):
    key = "ssh_mikrotik"
    netmiko_device = "mikrotik_routeros"


# ── SSH to an ESXi host (busybox shell, no sudo) ─────────────────────────

class ESXiConnector(SSHConnector):
    """ESXi has no sudo: the account itself needs the Administrator role
    (root, or a local user granted it), and scripts run directly."""
    key = "ssh_esxi"
    request_fields = {
        "ssh_username": (str, Field("root", min_length=1, description="ESXi account with the Administrator role, not stored")),
        "ssh_password": (str, Field(..., min_length=1, description="Password, not stored")),
        "ssh_port": (int, Field(22, ge=1, le=65535)),
    }
    credential_fields = [
        CredentialField(name="ssh_username", label="SSH Username", type="text", required=True, default="root"),
        CredentialField(name="ssh_password", label="SSH Password", type="password", required=True),
        CredentialField(name="ssh_port", label="SSH Port", type="number", default="22"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password"})

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect to an ESXi host over SSH as root or an Administrator-role account. ESXi has no sudo,
        so commands run as that account directly.
        """
        from app.core.ssh_exceptions import SSHAuthenticationError, SSHConnectionError
        from app.modules.linux.common.fast_ssh_runner import HardeningSSHRunner
        runner = HardeningSSHRunner(ip=ip, username=creds.get("ssh_username") or "root",
                                    password=creds["ssh_password"], port=self.port_of(creds), max_retries=2)
        try:
            runner.connect()
        except SSHAuthenticationError as exc:
            raise PermissionError(str(exc)) from exc
        except SSHConnectionError as exc:
            raise ConnectionError(str(exc)) from exc
        try:
            conn = SSHConnection(runner, as_root=True)
            version = conn.run("vmware -v")
            if "VMware ESXi" not in version:
                raise ConnectionError(f"{ip} is not an ESXi host: {_first_line(version)[:120]}")
            yield conn
        finally:
            runner.disconnect()


# ── SSH to a pfSense firewall (FreeBSD, no sudo) ─────────────────────────

class PfSenseConnector(SSHConnector):
    """pfSense gives the administrator account a FreeBSD shell; the account runs
    the read-only commands directly, so no sudo password is collected."""
    key = "ssh_pfsense"
    request_fields = {
        "ssh_username": (str, Field("admin", min_length=1,
                                    description="pfSense administrator account, not stored")),
        "ssh_password": (str, Field(..., min_length=1, description="Password, not stored")),
        "ssh_port": (int, Field(22, ge=1, le=65535)),
    }
    credential_fields = [
        CredentialField(name="ssh_username", label="SSH Username", type="text", required=True,
                        default="admin"),
        CredentialField(name="ssh_password", label="SSH Password", type="password", required=True),
        CredentialField(name="ssh_port", label="SSH Port", type="number", default="22"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password"})

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect to a pfSense firewall over SSH. SSH must be enabled in System >
        Advanced > Admin Access first; a host that does not answer with the pfSense
        configuration is refused rather than audited as an empty device."""
        from app.core.ssh_exceptions import SSHAuthenticationError, SSHConnectionError
        from app.modules.linux.common.fast_ssh_runner import HardeningSSHRunner
        runner = HardeningSSHRunner(ip=ip, username=creds.get("ssh_username") or "admin",
                                    password=creds["ssh_password"], port=self.port_of(creds),
                                    max_retries=2)
        try:
            runner.connect()
        except SSHAuthenticationError as exc:
            raise PermissionError(str(exc)) from exc
        except SSHConnectionError as exc:
            raise ConnectionError(str(exc)) from exc
        try:
            conn = SSHConnection(runner, as_root=True)
            probe = conn.run("head -3 /etc/version 2>/dev/null; uname -s")
            if "FreeBSD" not in probe and not re.search(r"\d+\.\d+", probe):
                raise ConnectionError(f"{ip} is not a pfSense firewall: {_first_line(probe)[:120]}")
            yield conn
        finally:
            runner.disconnect()


# ── SSH + nginx configuration edits ──────────────────────────────────────

class NginxConnector(SSHConnector):
    """SSH with sudo, like Linux; the connection also performs the "NGX:"
    configuration edits (app/modules/nginx/edit.py), writing files through
    stdin so their content never appears on a command line."""
    key = "ssh_nginx"

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over SSH and yield an NginxConnection that can also write configuration files:
        content is sent on stdin after a marker line (and after the sudo password when needed),
        never through the command line.
        """
        from app.modules.nginx.edit import MARK, NginxConnection, stdin_write_script
        with SSHConnector.open(self, ip, creds) as shell:
            runner = shell._runner

            def write(path: str, content: str) -> None:
                """Write one file on the target through stdin_write_script; raises when the write
                fails.
                """
                script = stdin_write_script(path)
                if shell._as_root:
                    command, data = f"sh -c {shlex.quote(script)}", f"{MARK}\n{content}"
                else:
                    # sudo reads the password line when it asks for one; the
                    # script drops everything up to MARK either way.
                    command = f"sudo -S -p '' sh -c {shlex.quote(script)}"
                    data = f"{runner.sudo_password}\n{MARK}\n{content}"
                out, status = runner.run_with_input(command, data, timeout=120)
                if status != 0:
                    raise RuntimeError(f"writing {path} failed: {_first_line(out)}")

            yield NginxConnection(shell, write)


# ── SSH + redis-cli (Redis servers) ─────────────────────────────────────

REDIS_PREFIX = "REDIS:"
# "REDIS_CHECK:name=value" - a verification that prints PASS or FAIL, so a fix
# is only counted when the setting really holds the new value.
REDIS_CHECK_PREFIX = "REDIS_CHECK:"
# "REDIS_ACLCHECK:name" - PASS when that ACL user is enabled, has a password and
# does not carry nopass. Used where the fix is an ACL change, which CONFIG GET
# cannot report on.
REDIS_ACL_CHECK_PREFIX = "REDIS_ACLCHECK:"
_REDIS_NAME = re.compile(r"^[a-z0-9\-]+$")
_REDIS_USER = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def redis_client_script(command: str, user: str, port: int, password: str) -> Tuple[str, str]:
    """(shell script, stdin) running `command` with redis-cli on the host.

    The password reaches redis-cli through REDISCLI_AUTH, read from stdin by the
    script, so it never appears in a command line or the process list. An empty
    password is sent when the request has none: the server then answers with its
    own NOAUTH error, which the audit reports per section.
    """
    client = f"redis-cli --no-auth-warning -h 127.0.0.1 -p {int(port)}"
    if user:
        client += f" --user {shlex.quote(user)}"
    script = ("IFS= read -r pw; REDISCLI_AUTH=\"$pw\" " + client + " " + shlex.quote(command))
    return script, (password or "") + "\n"


class RedisConnection:
    """Shell scripts run as root through SSH; scripts starting with "REDIS:" run
    through redis-cli with the login given in the request."""

    def __init__(self, shell: "SSHConnection", user: str, port: int, password: str):
        self._shell = shell
        self._user, self._port, self._password = user, port, password
        self.ip = shell.ip

    def _redis(self, command: str) -> Tuple[str, int]:
        script, data = redis_client_script(command, self._user, self._port, self._password)
        return self._shell._runner.run_with_input(f"sh -c {shlex.quote(script)}", data, timeout=120)

    def _check(self, spec: str) -> str:
        """PASS when CONFIG GET name returns exactly the expected value."""
        name, _, expected = spec.partition("=")
        if not _REDIS_NAME.match(name):
            raise ValueError("invalid Redis setting name in a verification")
        out, status = self._redis(f"CONFIG GET {name}")
        if status != 0:
            raise RuntimeError(_first_line(out) or f"redis-cli exited with status {status}")
        values = [ln.strip() for ln in out.splitlines() if ln.strip()]
        return "PASS" if values and values[-1] == expected else "FAIL"

    def _acl_check(self, user: str) -> str:
        """PASS when the user is on, has a password, and is not nopass."""
        if not _REDIS_USER.match(user):
            raise ValueError("invalid ACL user name in a verification")
        out, status = self._redis("ACL LIST")
        if status != 0:
            raise RuntimeError(_first_line(out) or f"redis-cli exited with status {status}")
        for line in out.splitlines():
            parts = line.split()
            if len(parts) > 2 and parts[0] == "user" and parts[1] == user:
                tokens = set(parts[2:])
                has_hash = any(t.startswith("#") for t in tokens)
                ok = "on" in tokens and "nopass" not in tokens and has_hash
                return "PASS" if ok else "FAIL"
        return "FAIL"

    def run(self, script: str) -> str:
        if script.startswith(REDIS_ACL_CHECK_PREFIX):
            try:
                return self._acl_check(script[len(REDIS_ACL_CHECK_PREFIX):])
            except Exception as exc:  # noqa: BLE001 - reported per section
                return f"SSH_ERROR: {str(exc)[:300]}"
        if script.startswith(REDIS_CHECK_PREFIX):
            try:
                return self._check(script[len(REDIS_CHECK_PREFIX):])
            except Exception as exc:  # noqa: BLE001 - reported per section
                return f"SSH_ERROR: {str(exc)[:300]}"
        if not script.startswith(REDIS_PREFIX):
            return self._shell.run(script)
        try:
            out, status = self._redis(script[len(REDIS_PREFIX):])
        except Exception as exc:  # noqa: BLE001 - reported per section
            return f"SSH_ERROR: {str(exc)[:300]}"
        if status != 0:
            return f"CMD_ERROR: exit {status}: {_first_line(out)}"
        return out if out.strip() else "(no output)"

    def execute(self, script: str) -> str:
        """Run one hardening statement; a non-zero exit raises."""
        if script.startswith(REDIS_ACL_CHECK_PREFIX):
            return self._acl_check(script[len(REDIS_ACL_CHECK_PREFIX):])
        if script.startswith(REDIS_CHECK_PREFIX):
            return self._check(script[len(REDIS_CHECK_PREFIX):])
        if not script.startswith(REDIS_PREFIX):
            return self._shell.execute(script)
        out, status = self._redis(script[len(REDIS_PREFIX):])
        if status != 0:
            raise RuntimeError(_first_line(out) or f"redis-cli exited with status {status}")
        return out if out.strip() else "(ok)"


class RedisConnector(SSHConnector):
    """Redis over SSH: redis-cli runs on the Redis host, so the port need not be
    reachable from NGCorion. The password is a request field only."""
    key = "ssh_redis"
    request_fields = {
        **SSHConnector.request_fields,
        "redis_username": (Optional[str], Field(None, description="ACL user (Redis 6+), not stored")),
        "redis_password": (Optional[str], Field(None, description="Redis password, not stored")),
        "redis_port": (int, Field(6379, ge=1, le=65535)),
    }
    credential_fields = SSHConnector.credential_fields + [
        CredentialField(name="redis_username", label="ACL User", type="text", required=False,
                        help="Leave empty for the default user (requirepass)."),
        CredentialField(name="redis_password", label="Redis Password", type="password", required=False),
        CredentialField(name="redis_port", label="Redis Port", type="number", default="6379"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password"})

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over SSH, then prove redis-cli answers before yielding."""
        if "\n" in (creds.get("redis_password") or ""):
            raise PermissionError("The Redis password cannot contain a line break")
        with SSHConnector.open(self, ip, creds) as shell:
            conn = RedisConnection(shell, creds.get("redis_username") or "",
                                   int(creds.get("redis_port") or 6379), creds.get("redis_password") or "")
            probe = conn.run(REDIS_PREFIX + "PING")
            if probe.strip().upper() != "PONG":
                if "NOAUTH" in probe or "WRONGPASS" in probe:
                    raise PermissionError(f"Redis login rejected: {probe.split(':', 2)[-1].strip()[:200]}")
                if "not found" in probe:
                    raise ConnectionError("The redis-cli client is not installed on this host")
                raise ConnectionError(f"Cannot reach Redis on 127.0.0.1:{conn._port}: {probe[:200]}")
            yield conn


# ── Sophos Firewall XML API (HTTPS) ──────────────────────────────────────

# ── SSH + PostgreSQL login (PostgreSQL servers) ──────────────────────────

def postgres_client_script(sql: str, user: str, port: int, password: str) -> Tuple[str, str]:
    """(shell script, stdin) running `sql` with psql on the host.

    The password reaches psql through PGPASSFILE, written to a file only the
    service account can read and removed in the same command; it never appears in
    a command line, the process list or the environment. The pgpass format escapes
    ':' and '\\' inside each field, which sed does here on the value read from
    stdin.
    """
    psql = (f"psql -X -q -A -t -v ON_ERROR_STOP=1 -h 127.0.0.1 -p {int(port)} "
            f"-U {shlex.quote(user)} -d postgres -c {shlex.quote(sql)}")
    script = (
        "umask 077; f=$(mktemp); trap 'rm -f \"$f\"' EXIT; "
        "IFS= read -r pw; "
        "esc=$(printf '%s' \"$pw\" | sed -e 's/\\\\/\\\\\\\\/g' -e 's/:/\\\\:/g'); "
        f"printf '%s\\n' \"127.0.0.1:{int(port)}:*:{user}:$esc\" > \"$f\"; "
        "PGPASSFILE=\"$f\" " + psql
    )
    return script, password + "\n"


class PostgresConnection:
    """Shell scripts run as root through SSH; scripts starting with "SQL:" run
    through psql with the database login."""

    def __init__(self, shell: "SSHConnection", user: str, port: int, password: str):
        self._shell = shell
        self._user, self._port, self._password = user, port, password
        self.ip = shell.ip

    def _sql(self, sql: str):
        script, data = postgres_client_script(sql, self._user, self._port, self._password)
        return self._shell._runner.run_with_input(f"sh -c {shlex.quote(script)}", data, timeout=120)

    def run(self, script: str) -> str:
        text, _tolerated = split_sql(script)
        if text is None:
            return self._shell.run(script)
        try:
            out, status = self._sql(text)
        except Exception as exc:  # noqa: BLE001 - reported per section
            return f"SSH_ERROR: {str(exc)[:300]}"
        if status != 0:
            return f"CMD_ERROR: exit {status}: {_first_line(out)}"
        return out if out.strip() else "(no output)"

    def execute(self, script: str) -> str:
        """Run one hardening statement (SQL or shell); a non-zero exit raises."""
        text, _tolerated = split_sql(script)
        if text is None:
            return self._shell.execute(script)
        out, status = self._sql(text)
        if status != 0:
            raise RuntimeError(_first_line(out) or f"psql exited with status {status}")
        return out if out.strip() else "(ok)"


class PostgresConnector(SSHConnector):
    """PostgreSQL over SSH: psql runs on the database host, so the database port
    need not be reachable from NGCorion. Both credentials are request fields only.
    """
    key = "ssh_postgres"
    request_fields = {
        **SSHConnector.request_fields,
        "pg_username": (str, Field("postgres", min_length=1, description="PostgreSQL role, not stored")),
        "pg_password": (str, Field(..., min_length=1, description="PostgreSQL password, not stored")),
        "pg_port": (int, Field(5432, ge=1, le=65535)),
    }
    credential_fields = SSHConnector.credential_fields + [
        CredentialField(name="pg_username", label="PostgreSQL Role", type="text", default="postgres"),
        CredentialField(name="pg_password", label="PostgreSQL Password", type="password", required=True),
        CredentialField(name="pg_port", label="PostgreSQL Port", type="number", default="5432"),
    ]
    required_for_schedule = frozenset({"ssh_username", "ssh_password", "pg_password"})

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Connect over SSH, then prove the database login before yielding."""
        if "\n" in (creds.get("pg_password") or ""):
            raise PermissionError("The PostgreSQL password cannot contain a line break")
        with SSHConnector.open(self, ip, creds) as shell:
            conn = PostgresConnection(shell, creds.get("pg_username") or "postgres",
                                      int(creds.get("pg_port") or 5432), creds["pg_password"])
            probe = conn.run(SQL_PREFIX + "SELECT 1")
            if probe.strip() != "1":
                if "password authentication failed" in probe or "no password supplied" in probe:
                    raise PermissionError(f"PostgreSQL login rejected: {probe.split(':', 2)[-1].strip()[:200]}")
                if "not found" in probe:
                    raise ConnectionError("The psql client is not installed on this host")
                raise ConnectionError(f"Cannot reach PostgreSQL on 127.0.0.1:{conn._port}: {probe[:200]}")
            yield conn


class SophosConnector(Connector):
    """The firewall's XML API: an API-enabled administrator account, and this
    server's address in the firewall's API allowed list. The certificate is
    pinned on first use (app/core/tls_pins.py)."""
    key = "sophos_api"
    request_fields = {
        "sophos_username": (str, Field(..., min_length=1, description="Administrator with API access, not stored")),
        "sophos_password": (str, Field(..., min_length=1, description="Password, not stored")),
        "sophos_port": (int, Field(4444, ge=1, le=65535, description="Web admin / API HTTPS port")),
    }
    credential_fields = [
        CredentialField(name="sophos_username", label="API Username", type="text", required=True),
        CredentialField(name="sophos_password", label="API Password", type="password", required=True),
        CredentialField(name="sophos_port", label="API Port", type="number", default="4444"),
    ]
    required_for_schedule = frozenset({"sophos_username", "sophos_password"})

    def port_of(self, creds):
        return int(creds.get("sophos_port") or 4444)

    @contextmanager
    def open(self, ip: str, creds: Dict[str, Any]):
        """Log in to the Sophos XML API (HTTPS, certificate pinned before the password is sent) and
        yield a SophosConnection.
        """
        from app.modules.sophos.api import SophosAPI, SophosAPIError
        from app.modules.sophos.edit import SophosConnection
        api = SophosAPI(ip, self.port_of(creds), creds["sophos_username"], creds["sophos_password"])
        try:
            api.login()
        except SophosAPIError as exc:
            raise ConnectionError(str(exc)) from exc
        yield SophosConnection(api)


CONNECTORS: Dict[str, Connector] = {"winrm": WinRMConnector(), "ssh": SSHConnector(), "ssh_mysql": MySQLConnector(),
                                    "ssh_postgres": PostgresConnector(), "ssh_redis": RedisConnector(),
                                    "ssh_mariadb": MariaDBConnector(), "ssh_oracle": OracleConnector(),
                                    "ssh_nxos": NXOSConnector(), "ssh_iosxr": IOSXRConnector(),
                                    "ssh_junos": JunosConnector(), "ssh_panos": PANOSConnector(),
                                    "ssh_bigip": BIGIPConnector(), "ssh_gaia": GaiaConnector(),
                                    "ssh_huawei": HuaweiConnector(), "ssh_h3c": H3CConnector(),
                                    "ssh_mikrotik": MikroTikConnector(),
                                    "ssh_esxi": ESXiConnector(), "ssh_pfsense": PfSenseConnector(),
                                    "ssh_nginx": NginxConnector(), "sophos_api": SophosConnector()}


def get_connector(key: str) -> Connector:
    return CONNECTORS[key]


def register_connector(connector: Connector) -> None:
    CONNECTORS[connector.key] = connector
