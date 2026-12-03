"""
Read-only collection for an Oracle Database audit.

`sqlplus` runs on the database host over SSH. The account and service come from
the request; the password is written to sqlplus's standard input at its prompt,
never to a command line, the process list or an environment variable.

The queries read the data dictionary, so the audit account needs SELECT on
`v$*` and `dba_*` (the SELECT_CATALOG_ROLE or DBA). A section the account cannot
read comes back as an error and is reported as not evaluated, never as compliant.

Sections
  ORA_VERSION   the first banner line (release)
  ORA_PARAMS    security-relevant instance parameters
  ORA_USERS     accounts, their status, profile and authentication type
  ORA_PROFILES  the password and session limits of every profile
  ORA_PRIVS     system privileges granted with ADMIN OPTION
  ORA_ROLES     roles granted to users
  ORA_WALLET    the TDE wallet state
  ORA_LISTENER  lsnrctl status (the listener's security settings)
  ORA_NET       sqlnet.ora and listener.ora (password values blanked)
  ORA_FILES     Oracle home, network admin files and data directory modes
  ORA_PROC      the oracle process owner and command line
"""

import re
from typing import Dict

from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.rules import assemble

NO_SQLPLUS = "NO_SQLPLUS"

# The instance parameters the checks judge. One query keeps the audit to a single
# round trip.
_PARAM_NAMES = (
    "audit_trail", "audit_sys_operations", "remote_os_authent", "os_authent_prefix",
    "remote_login_passwordfile", "sec_case_sensitive_logon", "sec_max_failed_login_attempts",
    "o7_dictionary_accessibility", "resource_limit", "unified_audit_system",
    "enable_ddl_logging", "sql92_security", "common_user_prefix", "local_listener",
    "encrypt_new_tablespaces", "tde_configuration", "deferred_segment_creation",
    "db_unique_name", "db_name", "processes", "sessions",
)
_PARAM_LIST = ", ".join(f"'{n}'" for n in _PARAM_NAMES)


def _sql(query: str) -> str:
    return SQL_PREFIX + query


SQL_COMMANDS: Dict[str, str] = {
    "ORA_VERSION": _sql("SELECT banner FROM v$version WHERE ROWNUM = 1"),
    "ORA_PARAMS": _sql(f"SELECT name || '|' || value FROM v$parameter WHERE name IN ({_PARAM_LIST})"),
    "ORA_USERS": _sql(
        "SELECT username || '|' || account_status || '|' || profile || '|' || "
        "authentication_type || '|' || NVL(default_tablespace, '-') FROM dba_users"),
    "ORA_PROFILES": _sql(
        "SELECT profile || '|' || resource_name || '|' || limit FROM dba_profiles "
        "WHERE resource_name IN ('FAILED_LOGIN_ATTEMPTS', 'PASSWORD_LIFE_TIME', 'PASSWORD_REUSE_MAX', "
        "'PASSWORD_REUSE_TIME', 'PASSWORD_VERIFY_FUNCTION', 'PASSWORD_LOCK_TIME', 'PASSWORD_GRACE_TIME', "
        "'SESSIONS_PER_USER', 'IDLE_TIME')"),
    "ORA_PRIVS": _sql(
        "SELECT grantee || '|' || privilege || '|' || admin_option FROM dba_sys_privs "
        "WHERE admin_option = 'YES'"),
    "ORA_ROLES": _sql(
        "SELECT grantee || '|' || granted_role || '|' || admin_option FROM dba_role_privs "
        "WHERE granted_role IN ('DBA', 'SYSDBA', 'SYSOPER', 'SELECT_CATALOG_ROLE', "
        "'EXECUTE_CATALOG_ROLE', 'DELETE_CATALOG_ROLE')"),
    "ORA_WALLET": _sql("SELECT NVL(MAX(wallet_type), 'NOT CONFIGURED') FROM v$encryption_wallet"),
}

_LISTENER = "lsnrctl status 2>/dev/null | head -80; echo END"

_NET = (
    "for f in \"$ORACLE_HOME/network/admin/sqlnet.ora\" \"$ORACLE_HOME/network/admin/listener.ora\" "
    "\"$ORACLE_HOME/network/admin/tnsnames.ora\" /etc/oracle/sqlnet.ora; do "
    "[ -f \"$f\" ] && { echo \"###FILE:$f\"; cat \"$f\"; }; done; echo END"
)

_FILES = (
    "for f in \"$ORACLE_HOME\" \"$ORACLE_HOME/bin/oracle\" \"$ORACLE_HOME/network/admin\" "
    "\"$ORACLE_HOME/network/admin/listener.ora\" \"$ORACLE_HOME/network/admin/sqlnet.ora\" "
    "\"$ORACLE_HOME/dbs\"; do "
    "[ -n \"$f\" ] && [ -e \"$f\" ] && echo \"$f|$(stat -c '%a|%U|%G' \"$f\" 2>/dev/null)\"; done; echo END"
)

_PROC = (
    "for d in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $d/cmdline 2>/dev/null); [ -n \"$c\" ] || continue; "
    "set -- $c; [ \"$(basename \"$1\")\" = oracle ] && echo \"$(stat -c %U $d)|$c\"; done; echo END"
)

SHELL_COMMANDS: Dict[str, str] = {
    "ORA_LISTENER": _LISTENER, "ORA_NET": _NET, "ORA_FILES": _FILES, "ORA_PROC": _PROC,
}

_PASSWORD_LINE = re.compile(r"^(\s*(?:password|wallet_password|proxy_password)\s*=\s*)(.*)$", re.I | re.M)


def redact_option_files(text: str) -> str:
    return _PASSWORD_LINE.sub(lambda m: m.group(1) + ("***" if m.group(2).strip() else ""), text)


def collect(conn) -> str:
    version = conn.run(SQL_COMMANDS["ORA_VERSION"])
    if "command not found" in version or version.startswith(("NO_SQLPLUS", "SSH_ERROR")):
        return assemble({"ORA_VERSION": NO_SQLPLUS})
    out = {"ORA_VERSION": version}
    for name, script in SQL_COMMANDS.items():
        if name != "ORA_VERSION":
            out[name] = conn.run(script)
    for name, script in SHELL_COMMANDS.items():
        text = conn.run(script)
        out[name] = redact_option_files(text) if name == "ORA_NET" else text
    return assemble(out)


def redact(dump: str) -> str:
    return redact_option_files(dump)
