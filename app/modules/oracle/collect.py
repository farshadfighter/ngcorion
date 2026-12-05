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
    "db_unique_name", "db_name", "processes", "sessions", "audit_file_dest",
    "remote_listener", "sec_protocol_error_trace_action", "sec_return_server_release_banner",
    "dispatchers", "global_names", "open_links", "open_links_per_instance",
    "utl_http_error", "java_pool_size", "sga_target", "memory_target",
    "background_core_dump", "shadow_core_dump", "allow_group_access_to_sga", "os_roles",
    "remote_os_roles", "sec_protocol_error_further_action",
    # Read by the 12c and 18c documents' controls.
    "utl_file_dir", "pdb_os_credential", "_trace_files_public", "global_names",
)
_PARAM_LIST = ", ".join(f"'{n}'" for n in _PARAM_NAMES)


def _sql(query: str) -> str:
    return SQL_PREFIX + query


SQL_COMMANDS: Dict[str, str] = {
    "ORA_VERSION": _sql("SELECT banner FROM v$version WHERE ROWNUM = 1"),
    "ORA_PARAMS": _sql(f"SELECT name || '|' || value FROM v$parameter WHERE name IN ({_PARAM_LIST})"),
    "ORA_USERS": _sql(
        "SELECT username || '|' || account_status || '|' || profile || '|' || "
        "authentication_type || '|' || NVL(default_tablespace, '-') || '|' || oracle_maintained "
        "FROM dba_users"),
    "ORA_PROFILES": _sql(
        "SELECT profile || '|' || resource_name || '|' || limit FROM dba_profiles "
        "WHERE resource_name IN ('FAILED_LOGIN_ATTEMPTS', 'PASSWORD_LIFE_TIME', 'PASSWORD_REUSE_MAX', "
        "'PASSWORD_REUSE_TIME', 'PASSWORD_VERIFY_FUNCTION', 'PASSWORD_LOCK_TIME', 'PASSWORD_GRACE_TIME', "
        "'SESSIONS_PER_USER', 'IDLE_TIME', 'PASSWORD_ROLLOVER_TIME', 'INACTIVE_ACCOUNT_TIME')"),
    "ORA_PRIVS": _sql(
        "SELECT grantee || '|' || privilege || '|' || admin_option FROM dba_sys_privs"),
    "ORA_ROLE_PRIVS": _sql(
        "SELECT grantee || '|' || granted_role || '|' || admin_option FROM dba_role_privs"),
    # Which roles Oracle ships and which the organisation created.
    "ORA_ROLES_INFO": _sql("SELECT role || '|' || oracle_maintained FROM dba_roles"),
    # Accounts Oracle ships (oracle_maintained) and the ones still on a default password.
    "ORA_DEFPWD": _sql("SELECT username FROM dba_users_with_defpwd"),
    "ORA_PASSWORD_VERSIONS": _sql("SELECT username || '|' || password_versions FROM dba_users"),
    "ORA_PWFILE_INFO": _sql("SELECT inst_id || '|' || format FROM gv$passwordfile_info"),
    "ORA_PWFILE_USERS": _sql(
        "SELECT inst_id || '|' || username || '|' || sysdba || '|' || sysoper FROM gv$pwfile_users"),
    "ORA_DB_LINKS": _sql(
        "SELECT owner || '|' || db_link || '|' || NVL(host, '-') || '|' || "
        "CASE WHEN password IS NULL THEN 'NO' ELSE 'YES' END FROM dba_db_links"),
    # Unified audit policies and how they are enabled.
    "ORA_AUDIT_POLICIES": _sql(
        "SELECT policy_name || '|' || audit_option || '|' || audit_option_type || '|' || "
        "NVL(object_schema, '-') || '|' || NVL(object_name, '-') FROM audit_unified_policies"),
    "ORA_AUDIT_ENABLED": _sql(
        "SELECT policy_name || '|' || enabled_option || '|' || entity_name || '|' || success || '|' || "
        "failure FROM audit_unified_enabled_policies"),
    "ORA_DIRECTORIES": _sql(
        "SELECT owner || '|' || directory_name || '|' || directory_path FROM dba_directories"),
    "ORA_PROXIES": _sql("SELECT client || '|' || proxy FROM dba_proxies"),
    # Privileges on the sensitive SYS tables.
    "ORA_TAB_PRIVS": _sql(
        "SELECT grantee || '|' || owner || '|' || table_name || '|' || privilege FROM dba_tab_privs "
        "WHERE owner = 'SYS'"),
    # Underscore parameters that are not at their default value.
    "ORA_UNDERSCORE": _sql(
        "SELECT name || '|' || value || '|' || default_value FROM v$parameter "
        "WHERE name LIKE '\\_%' ESCAPE '\\'"),
    "ORA_ROLES": _sql(
        "SELECT grantee || '|' || granted_role || '|' || admin_option FROM dba_role_privs "
        "WHERE granted_role IN ('DBA', 'SYSDBA', 'SYSOPER', 'SELECT_CATALOG_ROLE', "
        "'EXECUTE_CATALOG_ROLE', 'DELETE_CATALOG_ROLE')"),
    "ORA_WALLET": _sql("SELECT NVL(MAX(wallet_type), 'NOT CONFIGURED') FROM v$encryption_wallet"),
    # Default accounts Oracle ships: a locked one is a control that was applied.
    "ORA_DEFAULT_ACCOUNTS": _sql(
        "SELECT username || '|' || account_status FROM dba_users "
        "WHERE oracle_maintained = 'Y' ORDER BY username"),
    # Privileges handed to PUBLIC: the classic privilege-escalation path.
    "ORA_PUBLIC_GRANTS": _sql(
        "SELECT privilege || '|' || table_name FROM dba_tab_privs WHERE grantee = 'PUBLIC'"),
    # Accounts that may connect as SYSDBA or SYSOPER through the password file.
    "ORA_SYSDBA": _sql(
        "SELECT username || '|' || sysdba || '|' || sysoper FROM v$pwfile_users"),
    # Tablespaces that are not encrypted at rest.
    "ORA_TBS": _sql(
        "SELECT tablespace_name || '|' || encrypted FROM dba_tablespaces"),
    # SYS.USER$MIG, the pre-11g migration table the 12c/18c documents want dropped.
    "ORA_TABLE_EXISTS": _sql(
        "SELECT owner || '|' || table_name FROM dba_tables WHERE owner = 'SYS' AND table_name = 'USER$MIG'"),
    # Traditional statement and object auditing, which the 12c and 18c documents
    # assess control by control (the newer documents use unified audit policies).
    "ORA_STMT_AUDIT": _sql(
        "SELECT audit_option || '|' || success || '|' || failure || '|' || NVL(user_name, '-') || '|' || "
        "NVL(proxy_name, '-') FROM dba_stmt_audit_opts"),
    "ORA_OBJ_AUDIT": _sql(
        "SELECT owner || '|' || object_name || '|' || alt || '|' || aud || '|' || com || '|' || del || '|' || "
        "gra || '|' || ind || '|' || ins || '|' || loc || '|' || ren || '|' || sel || '|' || upd || '|' || fbk "
        "FROM dba_obj_audit_opts"),
    # Audit trail settings for unified and traditional auditing.
    "ORA_AUDIT_CONFIG": _sql(
        "SELECT param_name || '|' || value FROM dba_audit_mgmt_config_params "
        "WHERE param_name IN ('DB AUDIT STATUS', 'AUDIT TRAIL', 'DEFAULT AUDIT OPTIONS')"),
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

# extproc.ora: whether the external procedure agent is enabled at all.
_EXTPROC = (
    "for f in \"$ORACLE_HOME/hs/admin/extproc.ora\" \"$ORACLE_HOME/bin/extproc\" "
    "\"$ORACLE_HOME/network/admin/extproc.ora\"; do "
    "[ -f \"$f\" ] && { echo \"###FILE:$f\"; cat \"$f\"; }; done; echo END"
)

_PROC = (
    "for d in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $d/cmdline 2>/dev/null); [ -n \"$c\" ] || continue; "
    "set -- $c; [ \"$(basename \"$1\")\" = oracle ] && echo \"$(stat -c %U $d)|$c\"; done; echo END"
)

# The oracle account itself: its shell, home and the umask the profile sets.
_ACCOUNT = (
    "id oracle 2>/dev/null || echo 'no-oracle-account'; "
    "echo \"umask=$(su - oracle -c 'umask' 2>/dev/null)\"; "
    "echo \"home=$(getent passwd oracle | cut -d: -f6)\"; "
    "echo \"shell=$(getent passwd oracle | cut -d: -f7)\"; echo END"
)

# Data files and the audit trail's directory: modes and owners.
_DATA_FILES = (
    "d=$(psql -V >/dev/null 2>&1; echo); "
    "for f in $(ls -d /u0*/oradata/* /u01/app/oracle/oradata/* 2>/dev/null | head -40) "
    "$(find /u01/app/oracle/admin -maxdepth 3 -name '*.aud' 2>/dev/null | head -20) "
    "/u01/app/oracle/product/*/dbhome_*/dbs/orapw*; do "
    "[ -e \"$f\" ] && echo \"$f|$(stat -c '%a|%U|%G' \"$f\" 2>/dev/null)\"; done; echo END"
)

SHELL_COMMANDS: Dict[str, str] = {
    "ORA_LISTENER": _LISTENER, "ORA_NET": _NET, "ORA_FILES": _FILES, "ORA_PROC": _PROC,
    "ORA_ACCOUNT": _ACCOUNT, "ORA_DATA_FILES": _DATA_FILES, "ORA_EXTPROC": _EXTPROC,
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
