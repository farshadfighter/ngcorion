"""
Oracle Database remediation, one entry per control of the three CIS Oracle
Database documents (19c v2.0.1, 23ai v1.1.0, 26ai v1.0.0) and the 12c/18c
documents the same ids cover.

Every fix runs over the module's own connection (sqlplus for the database, the
host shell for the network configuration files) and is judged by re-running the
audit rule that reported the finding against a fresh read, so a change that did
not land is reported as not landed - never as a success.

A fix has two parts. What the benchmark dictates - the value of a parameter, a
profile limit, the privilege to revoke - is in the template. What only the
operator knows - which grantee, which account, which password, which listener -
is a required parameter with no default: the run form asks for it and the change
runs with the operator's answer. Nothing in this module picks an account, a
grantee or a password on its own.
"""

from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from . import rules as R
from .legacy import PUBLIC_PACKAGES

TEMPLATES = TemplateSet()


# ── What the operator decides ────────────────────────────────────────────
# A name the database already holds. The identifier rule keeps these safe to put
# into a statement unquoted (see ParamMeta.input_type).

TEMPLATES.param(ParamMeta(
    name="GRANTEE", input_type="identifier", label="Account or role",
    description="The account or role the change is made for. In a batch, every selected "
                "check uses this one name.",
    placeholder="APP_USER", required=True))
TEMPLATES.param(ParamMeta(
    name="ACCOUNT", input_type="identifier", label="Database account",
    description="The account the change is made for.", placeholder="APP_USER", required=True))
TEMPLATES.param(ParamMeta(
    name="PRIVILEGE", input_type="text", label="System privilege",
    description="The system privilege to revoke from that account, as the database names it.",
    placeholder="ALTER SYSTEM", required=True,
    validation=r"[A-Za-z][A-Za-z0-9_ $#.]{0,127}"))
TEMPLATES.param(ParamMeta(
    name="TABLE_NAME", input_type="identifier", label="Table",
    description="The SYS table the grant is on.", placeholder="DBA_USERS", required=True))
TEMPLATES.param(ParamMeta(
    name="LINK_NAME", input_type="identifier", label="Database link",
    description="The public database link to drop.", placeholder="LEGACY_LINK", required=True))
TEMPLATES.param(ParamMeta(
    name="DIRECTORY_NAME", input_type="identifier", label="Directory object",
    description="The directory object whose grant is removed.", placeholder="DATA_PUMP_DIR",
    required=True))
TEMPLATES.param(ParamMeta(
    name="PROFILE_NAME", input_type="identifier", label="Profile",
    description="The profile the account is moved to (with the limits the benchmark asks for).",
    placeholder="APP_PROFILE", required=True))
TEMPLATES.param(ParamMeta(
    name="LISTENER_NAME", input_type="identifier", label="Listener name",
    description="The listener the setting is written for, as listener.ora names it (LISTENER, "
                "LISTENER_TCPS, ...).", placeholder="LISTENER", required=True))
TEMPLATES.param(ParamMeta(
    name="PROXY", input_type="identifier", label="Proxy account",
    description="The proxy user removed from the client account.", placeholder="APP_PROXY",
    required=True))
TEMPLATES.param(ParamMeta(
    name="VERIFY_FUNCTION", input_type="identifier", label="Password verify function",
    description="The verify function assigned to every profile. ORA12C_VERIFY_FUNCTION and "
                "ORA12C_STRONG_VERIFY_FUNCTION ship with the database.",
    placeholder="ORA12C_VERIFY_FUNCTION", required=True))
TEMPLATES.param(ParamMeta(
    name="NEW_PASSWORD", input_type="password", label="New password",
    description="The new password for the account. It is sent to the database and never "
                "stored: the run keeps the fact that it was changed, not the value.",
    required=True))
TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' "
                "to apply it.",
    required=True, options=["yes"]))


# ── Helpers ──────────────────────────────────────────────────────────────

def _add(check_id: str, description: str, statements, *, parameters=(), warning=None,
         verify=None, restart=False):
    """A fix judged by the module's own audit rule unless it prints PASS itself."""
    TEMPLATES.add(HardeningTemplate(
        check_id=check_id, description=description, statements=list(statements),
        verify_statements=list(verify or []), parameters=list(parameters), warning=warning,
        requires_restart=restart, verify_by_reaudit=not verify))


def _revoke(check_id: str, description: str, privilege: str, *, warning: str = None):
    """REVOKE <privilege> FROM <the account the operator names>."""
    _add(check_id, description, [SQL_PREFIX + f"REVOKE {privilege} FROM {{GRANTEE}}"],
         parameters=["GRANTEE"], warning=warning)


def _plsql(body: str) -> str:
    """A PL/SQL block as sqlplus expects it: the block, then a line holding a slash."""
    return SQL_PREFIX + "BEGIN\n" + body + "\nEND;\n/"


def _profile_fix(check_id: str, description: str, limit_clause: str, *,
                 warning: str = None, parameters=()):
    """ALTER PROFILE for every profile the database has, including DEFAULT.

    The audit rule looks at every profile, so fixing one of them would leave the
    control failing on another. `limit_clause` is everything after LIMIT, so a rule
    that judges two limits together is fixed with one ALTER.
    """
    body = (
        "  FOR p IN (SELECT DISTINCT profile FROM dba_profiles) LOOP\n"
        "    EXECUTE IMMEDIATE 'ALTER PROFILE \"' || REPLACE(p.profile, '\"', '\"\"') || "
        f"'\" LIMIT {limit_clause}';\n"
        "  END LOOP;"
    )
    _add(check_id, description, [_plsql(body)], parameters=parameters,
         warning=warning or "The limit applies to every account on every profile at its next login.")


def _param_fix(check_id: str, description: str, name: str, value: str, *, warning: str = None,
               restart: bool = False):
    """ALTER SYSTEM, with the fallback a static parameter needs.

    A dynamic parameter takes the value at once (SCOPE=BOTH). A static one can only
    be written to the parameter file (SCOPE=SPFILE): ORA-02095 is that answer, not a
    failure, and the block retries with the scope the parameter accepts. The control
    then reads as met after the instance restarts, which the run reports as it is.
    """
    body = (
        "  BEGIN\n"
        f"    EXECUTE IMMEDIATE 'ALTER SYSTEM SET {name} = {value} SCOPE=BOTH';\n"
        "  EXCEPTION WHEN OTHERS THEN\n"
        "    IF SQLCODE = -2095 THEN\n"
        f"      EXECUTE IMMEDIATE 'ALTER SYSTEM SET {name} = {value} SCOPE=SPFILE';\n"
        "    ELSE RAISE;\n"
        "    END IF;\n"
        "  END;"
    )
    _add(check_id, description, [_plsql(body)], warning=warning, restart=restart)


def _reset_param(check_id: str, description: str, name: str, *, warning: str = None):
    body = (
        "  BEGIN\n"
        f"    EXECUTE IMMEDIATE 'ALTER SYSTEM RESET {name} SCOPE=BOTH';\n"
        "  EXCEPTION WHEN OTHERS THEN\n"
        "    IF SQLCODE = -2095 THEN\n"
        f"      EXECUTE IMMEDIATE 'ALTER SYSTEM RESET {name} SCOPE=SPFILE';\n"
        "    ELSE RAISE;\n"
        "    END IF;\n"
        "  END;"
    )
    _add(check_id, description, [_plsql(body)], warning=warning)


def _policy_statement(policy: str, actions: str, entities: str = "") -> str:
    """Create the unified audit policy and enable it for ALL USERS, both outcomes.

    An older policy of the same name is disabled and dropped first, so a second run
    of the same fix replaces what the first one left instead of failing on it.
    """
    enable = f"AUDIT POLICY {policy}" + (f" BY {entities}" if entities else "")
    body = (
        "  FOR e IN (SELECT policy_name FROM audit_unified_enabled_policies "
        f"WHERE policy_name = '{policy}') LOOP\n"
        f"    EXECUTE IMMEDIATE 'NOAUDIT POLICY {policy}';\n"
        "  END LOOP;\n"
        "  FOR p IN (SELECT policy_name FROM audit_unified_policies "
        f"WHERE policy_name = '{policy}') LOOP\n"
        f"    EXECUTE IMMEDIATE 'DROP AUDIT POLICY {policy}';\n"
        "  END LOOP;\n"
        f"  EXECUTE IMMEDIATE 'CREATE AUDIT POLICY {policy} {actions}';\n"
        f"  EXECUTE IMMEDIATE '{enable}';"
    )
    return _plsql(body)


def _policy_name(suffix: str) -> str:
    """A policy name of at most 30 characters, so the 12.2 releases accept it too."""
    name = "NGC_" + "".join(c if c.isalnum() else "_" for c in suffix.upper())
    return name[:30]


def _net_file_script(file_name: str, body: str, *, reload_listener: bool = False) -> str:
    """A shell statement that edits one network configuration file on the host.

    The file is the one the collector reads: the listener and sqlnet settings live in
    $ORACLE_HOME/network/admin, with /etc/oracle as the fallback a few installs use.
    A copy is kept next to the original before the first change.
    """
    script = (
        "for f in \"$ORACLE_HOME/network/admin/" + file_name + "\" \"/etc/oracle/" + file_name + "\"; do\n"
        "  [ -f \"$f\" ] || continue\n"
        "  [ -f \"$f.ngc.bak\" ] || cp -p \"$f\" \"$f.ngc.bak\"\n"
        + body +
        "\n  echo \"changed $f\"\n"
        "  found=1\n"
        "  break\n"
        "done\n"
        f"if [ \"${{found:-0}}\" != \"1\" ]; then echo \"{file_name} not found under "
        "ORACLE_HOME/network/admin or /etc/oracle\"; exit 1; fi"
    )
    if reload_listener:
        script += "\nlsnrctl reload >/dev/null 2>&1 || true"
    return script


def _net_check(key: str, *, present: bool = True, file_name: str) -> str:
    """A statement that prints PASS when the file does (or does not) set KEY to VALUE.

    The fix is judged by reading the file it wrote, so it counts for a control the
    audit reports for review just as well as for one it scores.
    """
    body = (
        "for f in \"$ORACLE_HOME/network/admin/" + file_name + "\" \"/etc/oracle/" + file_name + "\"; do\n"
        "  [ -f \"$f\" ] || continue\n"
        "  if grep -qiE '" + key + "' \"$f\"; then echo " + ("PASS" if present else "FAIL")
        + "; else echo " + ("FAIL" if present else "PASS") + "; fi\n"
        "  exit 0\n"
        "done\n"
        "echo FAIL"
    )
    return body


def _net_set(check_id: str, description: str, file_name: str, key: str, value: str, *,
             warning: str = None, reload_listener: bool = False):
    """Set KEY = value in the file, replacing a line that already sets it."""
    body = (
        "  if grep -qiE '^[[:space:]]*" + key.replace(".", "\\.") + "[[:space:]]*=' \"$f\"; then\n"
        "    sed -i -E 's|^[[:space:]]*" + key.replace(".", "\\.") + "[[:space:]]*=.*|" + key + " = "
        + value + "|I' \"$f\"\n"
        "  else\n"
        "    printf '\\n" + key + " = " + value + "\\n' >> \"$f\"\n"
        "  fi"
    )
    verify = _net_check(r"^[[:space:]]*" + key.replace(".", "\\.") + r"[[:space:]]*=[[:space:]]*"
                        + value.replace("(", "\\(").replace(")", "\\)") + r"([[:space:]]|$)",
                        file_name=file_name)
    _add(check_id, description, [_net_file_script(file_name, body, reload_listener=reload_listener)],
         verify=[verify], warning=warning)


def _net_set_listener(check_id: str, description: str, prefix: str, value: str, *,
                      warning: str = None):
    """Set <prefix><listener> = value for the listener the operator names.

    The three listener settings are keyed by the listener's own name, and only the
    operator knows which listeners a host defines.
    """
    key = prefix + "{LISTENER_NAME}"
    body = (
        "  if grep -qiE '^[[:space:]]*" + prefix + "{LISTENER_NAME}[[:space:]]*=' \"$f\"; then\n"
        "    sed -i -E 's|^[[:space:]]*" + prefix + "{LISTENER_NAME}[[:space:]]*=.*|" + key + " = "
        + value + "|I' \"$f\"\n"
        "  else\n"
        "    printf '\\n" + key + " = " + value + "\\n' >> \"$f\"\n"
        "  fi"
    )
    verify = _net_check("^[[:space:]]*" + prefix + "{LISTENER_NAME}[[:space:]]*=[[:space:]]*"
                        + value.replace("(", "\\(").replace(")", "\\)"),
                        file_name="listener.ora")
    _add(check_id, description, [_net_file_script("listener.ora", body, reload_listener=True)],
         parameters=["LISTENER_NAME"], verify=[verify], warning=warning)


def _net_remove(check_id: str, description: str, file_name: str, key: str, *,
                reload_listener: bool = False):
    """Remove every line that sets KEY."""
    body = ("  sed -i -E '/^[[:space:]]*" + key.replace(".", "\\.") + "[[:space:]]*=/Id' \"$f\"")
    verify = _net_check("^[[:space:]]*" + key.replace(".", "\\.") + "[[:space:]]*=",
                        present=False, file_name=file_name)
    _add(check_id, description, [_net_file_script(file_name, body, reload_listener=reload_listener)],
         verify=[verify])


def _listener_remove_extproc(check_id: str, description: str) -> None:
    """Delete the SID_DESC block that starts the external procedure agent, and only it.

    The extproc entry is one SID_DESC inside SID_LIST_LISTENER, next to the entry the
    database registers itself with. Deleting the whole list would take the listener's
    knowledge of the instance with it, so the block is matched by PROGRAM = extproc and
    removed with its parentheses; every other block is written back unchanged.
    """
    awk = (
        "awk '\n"
        "function depth_of(s,   a, b) { a = s; b = s; return gsub(/\\(/, \"\", a) - gsub(/\\)/, \"\", b) }\n"
        "/\\(SID_DESC[[:space:]]*=/ {\n"
        "  buf = $0 \"\\n\"; depth = depth_of($0); inblock = 1\n"
        "  if (depth <= 0) { if (buf !~ /extproc/) printf \"%s\", buf; inblock = 0 }\n"
        "  next\n"
        "}\n"
        "inblock {\n"
        "  buf = buf $0 \"\\n\"; depth += depth_of($0)\n"
        "  if (depth <= 0) { if (buf !~ /extproc/) printf \"%s\", buf; inblock = 0 }\n"
        "  next\n"
        "}\n"
        "{ print }\n"
        "'"
    )
    body = (
        "  awk_tmp=$(mktemp)\n"
        "  " + awk + " \"$f\" > \"$awk_tmp\" && cat \"$awk_tmp\" > \"$f\"\n"
        "  rm -f \"$awk_tmp\""
    )
    _add(check_id, description,
         [_net_file_script("listener.ora", body, reload_listener=True)],
         warning="The listener is reloaded. If any client uses the external procedure agent it "
                 "stops working; the database's own registration is left in place.")


def _set_password(check_id: str, description: str, account: str, *, warning: str = None):
    """ALTER USER <account> IDENTIFIED BY "<the operator's password>"."""
    _add(check_id, description,
         [SQL_PREFIX + f'ALTER USER {account} IDENTIFIED BY "{{NEW_PASSWORD}}"'],
         parameters=["NEW_PASSWORD"], warning=warning)


def _drop_user(check_id: str, description: str, account: str, warning: str = None):
    _add(check_id, description, [SQL_PREFIX + f"DROP USER {account} CASCADE"],
         parameters=["CONFIRM"],
         warning=warning or f"The schema {account} and everything it owns are removed. Export it "
                            f"first if anything still uses it.")


# ── Profile limits ───────────────────────────────────────────────────────

_profile_fix("ORA-3.1", "Lock an account after five failed logins.", "FAILED_LOGIN_ATTEMPTS 5")
_profile_fix("ORA-3.2", "Keep a locked account locked for a day.", "PASSWORD_LOCK_TIME 1")
_profile_fix("ORA-3.3", "Expire passwords within a year, with no grace period.",
             "PASSWORD_LIFE_TIME 365 PASSWORD_GRACE_TIME 0")
_profile_fix("ORA-3.4", "Never allow a password to be reused.", "PASSWORD_REUSE_MAX UNLIMITED")
_profile_fix("ORA-3.7", "Do not keep a previous password usable.", "PASSWORD_ROLLOVER_TIME 0")
_profile_fix("ORA-3.8", "Lock an account after 120 days without a login.", "INACTIVE_ACCOUNT_TIME 120")
_profile_fix("ORA-PROFILE-FAILED-LOGIN-ATTEMPTS", "Lock an account after five failed logins.",
             "FAILED_LOGIN_ATTEMPTS 5")
_profile_fix("ORA-PROFILE-PASSWORD-LOCK-TIME", "Keep a locked account locked for a day.",
             "PASSWORD_LOCK_TIME 1")
_profile_fix("ORA-PROFILE-PASSWORD-LIFE-TIME", "Expire passwords within 90 days.",
             "PASSWORD_LIFE_TIME 90")
_profile_fix("ORA-PROFILE-PASSWORD-GRACE-TIME", "Allow at most five days of grace.",
             "PASSWORD_GRACE_TIME 5")
_profile_fix("ORA-PROFILE-PASSWORD-REUSE-MAX", "Require 20 passwords before one is reused.",
             "PASSWORD_REUSE_MAX 20")
_profile_fix("ORA-PROFILE-PASSWORD-REUSE-TIME", "Require 365 days before a password is reused.",
             "PASSWORD_REUSE_TIME 365")
_profile_fix("ORA-PROFILE-SESSIONS-PER-USER", "Allow at most ten sessions per account.",
             "SESSIONS_PER_USER 10")
_profile_fix("ORA-PROFILE-INACTIVE-ACCOUNT-TIME", "Lock an account after 120 days without a login.",
             "INACTIVE_ACCOUNT_TIME 120")
_profile_fix("ORA-3.5", "Assign a password verify function to every profile.",
             "PASSWORD_VERIFY_FUNCTION {VERIFY_FUNCTION}", parameters=["VERIFY_FUNCTION"])
_profile_fix("ORA-PROFILE-PASSWORD-VERIFY-FUNCTION",
             "Assign a password verify function to every profile.",
             "PASSWORD_VERIFY_FUNCTION {VERIFY_FUNCTION}", parameters=["VERIFY_FUNCTION"])


# ── Instance parameters ──────────────────────────────────────────────────

_param_fix("ORA-PARAM-SEC-MAX-FAILED-LOGIN-ATTEMPTS", "Refuse the connection after three failed logins.",
           "sec_max_failed_login_attempts", "3")
_param_fix("ORA-PARAM-SEC-PROTOCOL-ERROR-FURTHER-ACTION",
           "Drop a client that keeps sending malformed packets, for three minutes.",
           "sec_protocol_error_further_action", "'(DROP,3)'")
_param_fix("ORA-PARAM-SEC-PROTOCOL-ERROR-TRACE-ACTION", "Record protocol errors in the trace file.",
           "sec_protocol_error_trace_action", "'LOG'")
_param_fix("ORA-PARAM-SEC-RETURN-SERVER-RELEASE-BANNER",
           "Do not disclose the server release to an unauthenticated client.",
           "sec_return_server_release_banner", "FALSE")
_param_fix("ORA-PARAM-REMOTE-LISTENER", "Unset REMOTE_LISTENER so the instance registers only with its "
           "local listener.", "remote_listener", "''",
           warning="A Data Guard or RAC standby that relies on the remote listener stops registering.")
_param_fix("ORA-PARAM-RESOURCE-LIMIT", "Apply the profile limits to the running instance.",
           "resource_limit", "TRUE")
_param_fix("ORA-PARAM-BACKGROUND-CORE-DUMP", "Do not write a full core dump of the background processes.",
           "background_core_dump", "LIGHT")
_param_fix("ORA-PARAM-SHADOW-CORE-DUMP", "Do not write a full core dump of the server processes.",
           "shadow_core_dump", "LIGHT")
_param_fix("ORA-PARAM-MLE-PROG-LANGUAGES", "Turn off the Multilingual Engine's JavaScript support.",
           "mle_prog_languages", "OFF")
_param_fix("ORA-PARAM-ALLOW-GROUP-ACCESS-TO-SGA", "Do not let the database group read the SGA.",
           "allow_group_access_to_sga", "FALSE")
_param_fix("ORA-PARAM-OS-ROLES", "Take roles from the database, not from the operating system.",
           "os_roles", "FALSE")
_param_fix("ORA-PARAM-REMOTE-OS-ROLES", "Do not take roles from a remote operating system login.",
           "remote_os_roles", "FALSE")
_param_fix("ORA-PARAM-REMOTE-LOGIN-PASSWORDFILE", "Let only SYSDBA use the password file.",
           "remote_login_passwordfile", "NONE",
           warning="A Data Guard primary needs EXCLUSIVE; set it back on that host.")
_param_fix("ORA-PARAM-REMOTE-OS-AUTHENT", "Do not authenticate users by their operating system login.",
           "remote_os_authent", "FALSE")
_param_fix("ORA-PARAM-SEC-CASE-SENSITIVE-LOGON", "Compare passwords case-sensitively.",
           "sec_case_sensitive_logon", "TRUE")
_param_fix("ORA-PARAM-O7-DICTIONARY-ACCESSIBILITY", "Do not expose the data dictionary through PUBLIC "
           "synonyms.", "o7_dictionary_accessibility", "FALSE")
_param_fix("ORA-PARAM-AUDIT-SYS-OPERATIONS", "Audit the operations SYSDBA and SYSOPER perform.",
           "audit_sys_operations", "TRUE")
_param_fix("ORA-PARAM-AUDIT-TRAIL", "Write the audit records to the database.", "audit_trail", "DB",
           warning="DB writes the trail into the database; the trail is lost with the database "
                   "unless it is exported. XML or OS keep it outside.")
_param_fix("ORA-PARAM-GLOBAL-NAMES", "Require fully qualified names for database links.",
           "global_names", "TRUE",
           warning="Every database link on this instance has to use the global name of its "
                   "target, or it stops resolving.")
_param_fix("ORA-PARAM-SQL92-SECURITY", "Apply SQL92 security for object privileges.", "sql92_security", "TRUE")
_param_fix("ORA-PARAM-TRACE-FILES-PUBLIC", "Keep the trace files out of reach of other accounts.",
           "_trace_files_public", "FALSE")
_reset_param("ORA-PARAM-PDB-OS-CREDENTIAL", "Remove the operating system credential from the PDB.",
             "pdb_os_credential")
_reset_param("ORA-PARAM-UTL-FILE-DIR", "Remove the UTL_FILE directory list so UTL_FILE cannot write "
             "anywhere on the host.", "utl_file_dir")
_param_fix("ORA-PARAM-LOCAL-LISTENER", "Register the instance with the local IPC listener only.",
           "local_listener", "'(DESCRIPTION=(ADDRESS=(PROTOCOL=IPC)(KEY=REGISTER)))'",
           warning="Clients that reach this instance through the TCP listener address need the "
                   "registration to stay; check the service is still registered afterwards.")


# ── Network configuration files ──────────────────────────────────────────

_net_set("ORA-2.2.4", "Reject clients older than 12a.",
         "sqlnet.ora", "SQLNET.ALLOWED_LOGON_VERSION_CLIENT", "12a")
_net_set("ORA-2.2.5", "Reject servers older than 12a.",
         "sqlnet.ora", "SQLNET.ALLOWED_LOGON_VERSION_SERVER", "12a")
_net_set("ORA-2.2.6", "Require encryption on the client side.", "sqlnet.ora",
         "SQLNET.ENCRYPTION_CLIENT", "required")
_net_set("ORA-2.2.7", "Require encryption on the server side.", "sqlnet.ora",
         "SQLNET.ENCRYPTION_SERVER", "required")
_net_set("ORA-2.2.8", "Use AES256 for client encryption.", "sqlnet.ora",
         "SQLNET.ENCRYPTION_TYPES_CLIENT", "AES256")
_net_set("ORA-2.2.9", "Use AES256 for server encryption.", "sqlnet.ora",
         "SQLNET.ENCRYPTION_TYPES_SERVER", "AES256")
_net_set("ORA-2.2.10", "Require a checksum on client traffic.", "sqlnet.ora",
         "SQLNET.CRYPTO_CHECKSUM_CLIENT", "required")
_net_set("ORA-2.2.11", "Require a checksum on server traffic.", "sqlnet.ora",
         "SQLNET.CRYPTO_CHECKSUM_SERVER", "required")
_net_set("ORA-2.2.12", "Check certificate revocation.", "sqlnet.ora", "SSL_CERT_REVOCATION", "required")
_net_remove("ORA-2.2.1", "Do not accept MD5 certificates.", "sqlnet.ora", "ACCEPT_MD5_CERTS")
_net_remove("ORA-2.2.2", "Do not accept SHA1 certificates.", "sqlnet.ora", "ACCEPT_SHA1_CERTS")
_net_remove("ORA-2.2.3", "Do not allow weak certificate algorithms.", "sqlnet.ora",
            "ALLOWED_WEAK_CERT_ALGORITHMS")
_net_remove("ORA-2.1.2", "Do not accept MD5 certificates on the listener.", "listener.ora",
            "ACCEPT_MD5_CERTS", reload_listener=True)
_net_remove("ORA-2.1.3", "Do not accept SHA1 certificates on the listener.", "listener.ora",
            "ACCEPT_SHA1_CERTS", reload_listener=True)
_net_remove("ORA-2.1.4", "Do not allow weak certificate algorithms on the listener.", "listener.ora",
            "ALLOWED_WEAK_CERT_ALGORITHMS", reload_listener=True)
_net_set("ORA-NET-ENCRYPTION-SERVER", "Require encryption on the server side.", "sqlnet.ora",
         "SQLNET.ENCRYPTION_SERVER", "required")
_net_set("ORA-NET-CRYPTO-CHECKSUM-SERVER", "Require a checksum on server traffic.", "sqlnet.ora",
         "SQLNET.CRYPTO_CHECKSUM_SERVER", "required")
_listener_remove_extproc("ORA-2.1.1", "Remove the external procedure entry from the listener "
                          "configuration.")
_listener_remove_extproc("ORA-LISTENER-EXTPROC", "Remove the external procedure entry from the "
                          "listener configuration.")
_net_set_listener("ORA-LISTENER-SECURE-CONTROL", "Restrict what the listener accepts to TCPS.",
                  "SECURE_CONTROL_", "TCPS",
                  warning="The listener is reloaded. Clients that still connect over plain TCP "
                          "stop being accepted on that listener.")
_net_set_listener("ORA-LISTENER-ADMIN-RESTRICTIONS", "Stop lsnrctl from changing the running "
                  "configuration.", "ADMIN_RESTRICTIONS_", "ON",
                  warning="From now on lsnrctl set/save/stop need the listener.ora file instead of "
                          "the running configuration.")
_net_set_listener("ORA-LISTENER-SECURE-REGISTER", "Only let the instance register over TCPS.",
                  "SECURE_REGISTER_", "(TCPS)")


# ── Auditing ─────────────────────────────────────────────────────────────

# One policy per action the document names. The action is the control's own name,
# so the policy covers exactly what the audit rule looks for.
_UNIFIED_ACTIONS = {
    "CREATE USER": "CREATE USER", "ALTER USER": "ALTER USER", "DROP USER": "DROP USER",
    "CREATE ROLE": "CREATE ROLE", "ALTER ROLE": "ALTER ROLE", "DROP ROLE": "DROP ROLE",
    "GRANT": "GRANT", "REVOKE": "REVOKE",
    "CREATE PROFILE": "CREATE PROFILE", "ALTER PROFILE": "ALTER PROFILE",
    "DROP PROFILE": "DROP PROFILE",
    "CREATE DATABASE LINK": "CREATE DATABASE LINK", "ALTER DATABASE LINK": "ALTER DATABASE LINK",
    "DROP DATABASE LINK": "DROP DATABASE LINK",
    "CREATE SYNONYM": "CREATE SYNONYM", "ALTER SYNONYM": "ALTER SYNONYM",
    "DROP SYNONYM": "DROP SYNONYM",
    "SELECT ANY DICTIONARY": "SELECT ANY DICTIONARY",
    "CREATE PROCEDURE": "CREATE PROCEDURE", "ALTER PROCEDURE": "ALTER PROCEDURE",
    "DROP PROCEDURE": "DROP PROCEDURE",
    "ALTER SYSTEM": "ALTER SYSTEM",
    "CREATE TRIGGER": "CREATE TRIGGER", "ALTER TRIGGER": "ALTER TRIGGER",
    "DROP TRIGGER": "DROP TRIGGER",
    "LOGON": "LOGON, LOGOFF",
    "AUD-UNIFIED": "EXECUTE ON AUDSYS.AUD$UNIFIED",
}

for _action, _clause in _UNIFIED_ACTIONS.items():
    _name = _policy_name(_action)
    _check_id = "ORA-UNIFIED-AUDIT-" + "".join(c if c.isalnum() else "-" for c in _action.upper())
    _check_id = _check_id.replace("--", "-").rstrip("-")
    TEMPLATES.add(HardeningTemplate(
        check_id=_check_id,
        description=f"Audit {_action.lower()} for every user, success and failure.",
        statements=[_policy_statement(_name, f"ACTIONS {_clause}")],
        verify_by_reaudit=True))

# The five aggregate questions the 19c/23ai/26ai documents ask.
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-AUDIT-LOGON-LOGOFF",
    description="Audit LOGON and LOGOFF for every user, success and failure.",
    statements=[_policy_statement(_policy_name("LOGON"), "ACTIONS LOGON, LOGOFF")],
    verify_by_reaudit=True))
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-AUDIT-CRITICAL-PACKAGES",
    description="Audit EXECUTE on the critical packages for every user.",
    statements=[_policy_statement(
        _policy_name("CRITICAL_PACKAGES"),
        "ACTIONS " + ", ".join(f"EXECUTE ON SYS.{pkg}" for pkg in R.CRITICAL_PACKAGES))],
    verify_by_reaudit=True))
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-AUDIT-EXPORT",
    description="Audit every datapump export.",
    statements=[_policy_statement(_policy_name("EXPORT"), "ACTIONS COMPONENT=DATAPUMP EXPORT")],
    verify_by_reaudit=True))
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-AUDIT-SYS-PRIVS",
    description="Audit every action of SYS, SYSBACKUP, SYSDG, SYSKM, SYSRAC and PUBLIC.",
    statements=[_policy_statement(_policy_name("SYS_PRIVS"), "ACTIONS ALL",
                                  ", ".join(R.AUDIT_ENTITIES))],
    verify_by_reaudit=True))
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-AUDIT-SYSTEM-ACTIONS",
    description="Audit every system privilege this database holds.",
    statements=[_plsql(
        "  FOR e IN (SELECT policy_name FROM audit_unified_enabled_policies "
        "WHERE policy_name = '" + _policy_name("SYSTEM_ACTIONS") + "') LOOP\n"
        "    EXECUTE IMMEDIATE 'NOAUDIT POLICY " + _policy_name("SYSTEM_ACTIONS") + "';\n"
        "  END LOOP;\n"
        "  FOR p IN (SELECT policy_name FROM audit_unified_policies "
        "WHERE policy_name = '" + _policy_name("SYSTEM_ACTIONS") + "') LOOP\n"
        "    EXECUTE IMMEDIATE 'DROP AUDIT POLICY " + _policy_name("SYSTEM_ACTIONS") + "';\n"
        "  END LOOP;\n"
        "  DECLARE\n"
        "    v_sql CLOB;\n"
        "    v_sep VARCHAR2(2) := '';\n"
        "  BEGIN\n"
        "    v_sql := 'CREATE AUDIT POLICY " + _policy_name("SYSTEM_ACTIONS") + " PRIVILEGES ';\n"
        "    FOR p IN (SELECT DISTINCT privilege FROM dba_sys_privs) LOOP\n"
        "      v_sql := v_sql || v_sep || p.privilege;\n"
        "      v_sep := ', ';\n"
        "    END LOOP;\n"
        "    EXECUTE IMMEDIATE v_sql;\n"
        "    EXECUTE IMMEDIATE 'AUDIT POLICY " + _policy_name("SYSTEM_ACTIONS") + "';\n"
        "  END;")],
    verify_by_reaudit=True))

# Traditional statement auditing (AUDIT_TRAIL=DB): one AUDIT ... BY ACCESS per option.
for _rule in R.all_rules():
    if _rule.id.startswith("ORA-STMT-AUDIT-") and _rule.id not in TEMPLATES.templates:
        _option = _rule.id[len("ORA-STMT-AUDIT-"):].replace("-", " ")
        TEMPLATES.add(HardeningTemplate(
            check_id=_rule.id, description=f"Audit {_option.lower()} for every session.",
            statements=[SQL_PREFIX + f"AUDIT {_option} BY ACCESS"], verify_by_reaudit=True))

TEMPLATES.add(HardeningTemplate(
    check_id="ORA-OBJ-AUDIT-AUD$", description="Audit every access to SYS.AUD$.",
    statements=[SQL_PREFIX + "AUDIT ALL ON SYS.AUD$ BY ACCESS"], verify_by_reaudit=True))


# ── Privileges and roles ─────────────────────────────────────────────────

# The privilege is part of the control, the account is the operator's decision.
for _check_id, _description, _privilege in (
    ("ORA-PRIV-SELECT-ANY-DICTIONARY", "Revoke SELECT ANY DICTIONARY from the account.",
     "SELECT ANY DICTIONARY"),
    ("ORA-PRIV-SELECT-ANY-TABLE", "Revoke SELECT ANY TABLE from the account.", "SELECT ANY TABLE"),
    ("ORA-PRIV-AUDIT-SYSTEM", "Revoke AUDIT SYSTEM from the account.", "AUDIT SYSTEM"),
    ("ORA-PRIV-EXEMPT-ACCESS-POLICY", "Revoke EXEMPT ACCESS POLICY from the account.",
     "EXEMPT ACCESS POLICY"),
    ("ORA-PRIV-BECOME-USER", "Revoke BECOME USER from the account.", "BECOME USER"),
    ("ORA-PRIV-CREATE-PROCEDURE", "Revoke CREATE PROCEDURE from the account.", "CREATE PROCEDURE"),
    ("ORA-PRIV-ALTER-SYSTEM", "Revoke ALTER SYSTEM from the account.", "ALTER SYSTEM"),
    ("ORA-PRIV-CREATE-ANY-LIBRARY", "Revoke CREATE ANY LIBRARY from the account.",
     "CREATE ANY LIBRARY"),
    ("ORA-PRIV-CREATE-LIBRARY", "Revoke CREATE LIBRARY from the account.", "CREATE LIBRARY"),
    ("ORA-PRIV-GRANT-ANY-OBJECT-PRIVILEGE", "Revoke GRANT ANY OBJECT PRIVILEGE from the account.",
     "GRANT ANY OBJECT PRIVILEGE"),
    ("ORA-PRIV-GRANT-ANY-ROLE", "Revoke GRANT ANY ROLE from the account.", "GRANT ANY ROLE"),
    ("ORA-PRIV-GRANT-ANY-PRIVILEGE", "Revoke GRANT ANY PRIVILEGE from the account.",
     "GRANT ANY PRIVILEGE"),
    ("ORA-PRIV-EXECUTE-ANY-PROCEDURE-OUTLN", "Revoke EXECUTE ANY PROCEDURE from the account.",
     "EXECUTE ANY PROCEDURE"),
    ("ORA-PRIV-EXECUTE-ANY-PROCEDURE-DBSNMP", "Revoke EXECUTE ANY PROCEDURE from the account.",
     "EXECUTE ANY PROCEDURE"),
):
    _revoke(_check_id, _description, _privilege,
            warning="The account loses the privilege at once. Check what it runs before revoking.")

for _role in ("DBA", "EXP_FULL_DATABASE", "IMP_FULL_DATABASE", "DATAPUMP_EXP_FULL_DATABASE",
              "DATAPUMP_IMP_FULL_DATABASE", "DV_ADMIN", "DV_AUDIT_CLEANUP", "OLAP_DBA", "LBAC_DBA",
              "JAVA_ADMIN", "JAVASYSPRIVS", "LOGSTDBY_ADMINISTRATOR", "SQL_FIREWALL_ADMIN",
              "MAINTPLAN_APP", "JAVADEBUGPRIV", "DV_PATCH_ADMIN", "DV_POLICY_OWNER", "AUDIT_ADMIN",
              "AUDIT_VIEWER", "PDB_DBA", "SELECT_CATALOG_ROLE", "EXECUTE_CATALOG_ROLE",
              "DELETE_CATALOG_ROLE", "TEXT DATASTORE ACCESS"):
    # A role id keeps the spaces and hyphens the rule set gives it: ORA-ROLE-TEXT DATASTORE
    # ACCESS, ORA-ROLE-DV-ADMIN.
    _revoke("ORA-ROLE-" + _role.upper().replace("_", "-"),
            f"Revoke the {_role} role from the account.", _role,
            warning="The account loses the role at once. Check what it runs before revoking.")

# The same revocations under the numbers the 19c document gives them. The newer
# documents number these controls by section instead of by name, and the audit rule
# that reported the finding is the one that has to pass afterwards.
for _check_id, _privileges, _description in (
    ("ORA-6.1.3", ("EXP_FULL_DATABASE", "IMP_FULL_DATABASE"),
     "Revoke the full-database export and import privileges from the account."),
    ("ORA-6.1.4", ("CREATE EXTERNAL JOB",), "Revoke CREATE EXTERNAL JOB from the account."),
    ("ORA-6.1.5", ("BECOME USER",), "Revoke BECOME USER from the account."),
    ("ORA-6.1.7", ("CREATE PUBLIC DATABASE LINK", "ALTER PUBLIC DATABASE LINK",
                   "DROP PUBLIC DATABASE LINK"),
     "Revoke the public database link privileges from the account."),
    ("ORA-6.1.8", ("LOGMINING",), "Revoke LOGMINING from the account."),
    ("ORA-6.1.9", ("ALTER SYSTEM",), "Revoke ALTER SYSTEM from the account."),
    ("ORA-6.1.10", ("CREATE LIBRARY",), "Revoke CREATE LIBRARY from the account."),
):
    TEMPLATES.add(HardeningTemplate(
        check_id=_check_id, description=_description,
        statements=[SQL_PREFIX + f"REVOKE {priv} FROM {{GRANTEE}}" for priv in _privileges],
        parameters=["GRANTEE"], verify_by_reaudit=True,
        warning="The account loses the privilege at once. Check what it runs before revoking."))

# The privilege is not part of the control: the operator names it. The 19c document
# numbers these two by section, the 12c/18c documents by the id the key produces.
for _check_id, _description in (
    ("ORA-PRIV-ANY", "Revoke a system privilege containing ANY from the account."),
    ("ORA-6.1.1", "Revoke a system privilege containing ANY from the account."),
    ("ORA-PRIV-ADMIN-OPTION", "Revoke a privilege granted WITH ADMIN OPTION from the account."),
    ("ORA-6.1.2", "Revoke a privilege granted WITH ADMIN OPTION from the account."),
):
    _add(_check_id, _description, [SQL_PREFIX + "REVOKE {PRIVILEGE} FROM {GRANTEE}"],
         parameters=["GRANTEE", "PRIVILEGE"],
         warning="The account loses the privilege at once. Check what it runs before revoking.")
# 6.1.11 carries no id of its own in the 19c document; its section is the key.
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-6.1.11", description="Revoke a system privilege from the account.",
    statements=[SQL_PREFIX + "REVOKE {PRIVILEGE} FROM {GRANTEE}"],
    parameters=["GRANTEE", "PRIVILEGE"], verify_by_reaudit=True,
    warning="The account loses the privilege at once. Check what it runs before revoking."))

# EXECUTE granted to PUBLIC on a group of packages: every package of the group is revoked.
for _family, _packages in PUBLIC_PACKAGES.items():
    _check_id = "ORA-PUBLIC-EXECUTE-" + _family
    TEMPLATES.add(HardeningTemplate(
        check_id=_check_id,
        description=f"Revoke EXECUTE on the {_family.lower().replace('-', ' ')} packages from PUBLIC.",
        statements=[SQL_PREFIX + "\n".join(f"REVOKE EXECUTE ON {pkg} FROM PUBLIC;" for pkg in _packages)],
        verify_by_reaudit=True,
        warning="An application that calls one of these packages through PUBLIC stops working. "
                "Grant it to the application account first."))

for _pkg in ("DBMS_ADVISOR", "DBMS_CRYPTO", "DBMS_JAVA", "DBMS_JAVA_TEST", "DBMS_JOB", "DBMS_LDAP",
             "DBMS_LOB", "DBMS_OBFUSCATION_TOOLKIT", "DBMS_RANDOM", "DBMS_SCHEDULER", "DBMS_SQL",
             "DBMS_XMLGEN", "DBMS_XMLQUERY", "UTL_FILE", "UTL_INADDR", "UTL_TCP", "UTL_MAIL",
             "UTL_SMTP", "UTL_DBWS", "UTL_ORAMTS", "UTL_HTTP", "HTTPURITYPE", "DBMS_SYS_SQL",
             "DBMS_BACKUP_RESTORE", "DBMS_AQADM_SYSCALLS", "DBMS_REPCAT_SQL_UTL",
             "INITJVMAUX", "DBMS_STREAMS_ADM_UTL", "DBMS_AQADM_SYS", "DBMS_STREAMS_RPC",
             "DBMS_PRVTAQIM", "LTADM", "WWV_DBMS_SQL", "WWV_EXECUTE_IMMEDIATE", "DBMS_IJOB",
             "DBMS_FILE_TRANSFER"):
    TEMPLATES.add(HardeningTemplate(
        check_id="ORA-PUBLIC-EXECUTE-" + _pkg.replace("_", "-"),
        description=f"Revoke EXECUTE on {_pkg} from PUBLIC.",
        statements=[SQL_PREFIX + f"REVOKE EXECUTE ON {_pkg} FROM PUBLIC"],
        verify_by_reaudit=True,
        warning="An application that calls the package through PUBLIC stops working. Grant it to "
                "the application account first."))
# The 18c document lists DBMS_AQADM_SYS twice; the second entry got the -2 suffix.
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-PUBLIC-EXECUTE-DBMS-AQADM-SYS-2",
    description="Revoke EXECUTE on DBMS_AQADM_SYS from PUBLIC.",
    statements=[SQL_PREFIX + "REVOKE EXECUTE ON DBMS_AQADM_SYS FROM PUBLIC"],
    verify_by_reaudit=True,
    warning="An application that calls the package through PUBLIC stops working. Grant it to the "
            "application account first."))

# Privileges on the SYS tables: the table is part of the control.
for _check_id, _table, _description in (
    ("ORA-TAB-PRIV-AUD", "AUD$", "Revoke ALL on SYS.AUD$ from the account."),
    ("ORA-TAB-PRIV-USER", "USER$", "Revoke ALL on SYS.USER$ from the account."),
    ("ORA-TAB-PRIV-USER-HISTORY", "USER_HISTORY$", "Revoke ALL on SYS.USER_HISTORY$ from the account."),
    ("ORA-TAB-PRIV-LINK", "LINK$", "Revoke ALL on SYS.LINK$ from the account."),
    ("ORA-TAB-PRIV-SCHEDULER-CREDENTIAL", "SCHEDULER$_CREDENTIAL",
     "Revoke ALL on SYS.SCHEDULER$_CREDENTIAL from the account."),
):
    _add(_check_id, _description, [SQL_PREFIX + f"REVOKE ALL ON SYS.{_table} FROM {{GRANTEE}}"],
         parameters=["GRANTEE"], warning="The account can no longer read this dictionary object.")

_add("ORA-SENSITIVE-TABLES", "Revoke ALL on a sensitive SYS table from the account.",
     [SQL_PREFIX + "REVOKE ALL ON SYS.{TABLE_NAME} FROM {GRANTEE}"],
     parameters=["GRANTEE", "TABLE_NAME"],
     warning="They hold password hashes and verifiers; the account can no longer read it.")
_add("ORA-TAB-PRIV-DBA", "Revoke ALL on a SYS.DBA_* view from the account.",
     [SQL_PREFIX + "REVOKE ALL ON SYS.{TABLE_NAME} FROM {GRANTEE}"],
     parameters=["GRANTEE", "TABLE_NAME"],
     warning="Grant SELECT on the views the account needs afterwards.")
_add("ORA-TAB-PRIV-SENSITIVE", "Revoke ALL on a sensitive SYS table from the account.",
     [SQL_PREFIX + "REVOKE ALL ON SYS.{TABLE_NAME} FROM {GRANTEE}"],
     parameters=["GRANTEE", "TABLE_NAME"],
     warning="They hold password hashes and verifiers; the account can no longer read it.")

# Directory objects and proxies: both names are the operator's.
_add("ORA-6.8.1", "Revoke READ on a directory object from the account.",
     [SQL_PREFIX + "REVOKE READ ON DIRECTORY {DIRECTORY_NAME} FROM {GRANTEE}"],
     parameters=["DIRECTORY_NAME", "GRANTEE"],
     verify=[SQL_PREFIX + "SELECT CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END FROM dba_tab_privs "
                           "WHERE grantee = '{GRANTEE}' AND table_name = '{DIRECTORY_NAME}' "
                           "AND privilege = 'READ'"],
     warning="An account that writes exports through this directory stops working.")
# The proxy control is one the audit reports for review, so the fix proves itself by
# reading the relationship back instead of waiting for a rule that never scores.
_add("ORA-6.6.1", "Remove a proxy relationship.",
     [SQL_PREFIX + "ALTER USER {ACCOUNT} DROP PROXY {PROXY}"],
     parameters=["ACCOUNT", "PROXY"],
     verify=[SQL_PREFIX + "SELECT CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END FROM dba_proxies "
                           "WHERE client = '{ACCOUNT}' AND proxy = '{PROXY}'"],
     warning="The client account can no longer connect as the proxy user.")
_add("ORA-PROXY-PRIVS", "Revoke a privilege held directly by the proxy account.",
     [SQL_PREFIX + "REVOKE {PRIVILEGE} FROM {GRANTEE}"],
     parameters=["GRANTEE", "PRIVILEGE"],
     verify=[SQL_PREFIX + "SELECT CASE WHEN COUNT(*) = 0 THEN 'PASS' ELSE 'FAIL' END FROM dba_sys_privs "
                           "WHERE grantee = '{GRANTEE}' AND privilege = '{PRIVILEGE}'"],
     warning="The proxy account loses the privilege at once. Check what it runs before revoking.")


# ── Accounts and database links ──────────────────────────────────────────

# The default accounts of the 18c document: one control per account.
_DEFAULT_PW_ACCOUNTS = {
    "APEX-040000": "APEX_040000", "APPQOSSYS": "APPQOSSYS", "CTXSYS": "CTXSYS",
    "DBSNMP": "DBSNMP", "DIP": "DIP", "EXFSYS": "EXFSYS", "MDDATA": "MDDATA", "MDSYS": "MDSYS",
    "LBACSYS": "LBACSYS", "OLAPSYS": "OLAPSYS", "ORACLE-OCM": "ORACLE_OCM", "ORDDATA": "ORDDATA",
    "ORDPLUGINS": "ORDPLUGINS", "ORDSYS": "ORDSYS", "OUTLN": "OUTLN",
    "OWBSYS-AUDIT": "OWBSYS_AUDIT", "OWBSYS": "OWBSYS",
    "SI-INFORMTN-SCHEMA": "SI_INFORMTN_SCHEMA",
    "SPATIAL-CSW-ADMIN-USR": "SPATIAL_CSW_ADMIN_USR",
    "SPATIAL-WFS-ADMIN-USR": "SPATIAL_WFS_ADMIN_USR", "SYS": "SYS", "SYSTEM": "SYSTEM",
    "WK-TEST": "WK_TEST", "WKPROXY": "WKPROXY", "WKSYS": "WKSYS", "WMSYS": "WMSYS", "XDB": "XDB",
}
for _slug, _account in _DEFAULT_PW_ACCOUNTS.items():
    _set_password("ORA-DEFAULT-PW-" + _slug, f"Change the default password of {_account}.",
                  _account,
                  warning="The password is changed at once. An application that still logs in as "
                          f"{_account} with the old one stops working.")

_set_password("ORA-DEFAULT-PASSWORDS", "Change the default password of an account.", "{ACCOUNT}")
TEMPLATES.get("ORA-DEFAULT-PASSWORDS").parameters = ["ACCOUNT", "NEW_PASSWORD"]
_set_password("ORA-4.1", "Change the default password of an account.", "{ACCOUNT}")
TEMPLATES.get("ORA-4.1").parameters = ["ACCOUNT", "NEW_PASSWORD"]
_set_password("ORA-EXTERNAL-AUTH", "Give an externally authenticated account a database password.",
              "{ACCOUNT}")
TEMPLATES.get("ORA-EXTERNAL-AUTH").parameters = ["ACCOUNT", "NEW_PASSWORD"]
_set_password("ORA-4.4", "Give an account on an old password version a new password.", "{ACCOUNT}")
TEMPLATES.get("ORA-4.4").parameters = ["ACCOUNT", "NEW_PASSWORD"]

# Sample accounts: the document names them.
for _slug, _account in (("BI", "BI"), ("HR", "HR"), ("IX", "IX"), ("OE", "OE"), ("PM", "PM"),
                        ("SCOTT", "SCOTT"), ("SH", "SH")):
    _drop_user("ORA-SAMPLE-" + _slug, f"Remove the sample account {_account}.", _account)
TEMPLATES.add(HardeningTemplate(
    check_id="ORA-SAMPLE-USERS", description="Remove a sample account.",
    statements=[SQL_PREFIX + "DROP USER {ACCOUNT} CASCADE"],
    parameters=["ACCOUNT", "CONFIRM"], verify_by_reaudit=True,
    warning="The schema and everything it owns are removed. Export it first if anything uses it."))
_add("ORA-USER-MIG", "Drop the pre-11g migration table.", [SQL_PREFIX + "DROP TABLE SYS.USER$MIG"],
     parameters=["CONFIRM"],
     warning="The table holds migration data from before 11g; a database still being migrated "
             "from an older release loses it.")
_add("ORA-4.7", "Drop a public database link.", [SQL_PREFIX + "DROP PUBLIC DATABASE LINK {LINK_NAME}"],
     parameters=["LINK_NAME", "CONFIRM"],
     warning="Everything that calls through the link stops resolving.")
_add("ORA-PUBLIC-DB-LINKS", "Drop a public database link.",
     [SQL_PREFIX + "DROP PUBLIC DATABASE LINK {LINK_NAME}"],
     parameters=["LINK_NAME", "CONFIRM"],
     warning="Everything that calls through the link stops resolving.")
_add("ORA-DEFAULT-PROFILE", "Move an account off the DEFAULT profile.",
     [SQL_PREFIX + "ALTER USER {ACCOUNT} PROFILE {PROFILE_NAME}"],
     parameters=["ACCOUNT", "PROFILE_NAME"],
     warning="The account takes the limits of the new profile at its next login.")


# ── What the product cannot decide for the operator ──────────────────────
# A review: the operator reads the state and decides, but no statement makes the
# control pass, so it is reported with its evidence instead of being changed.

_GUIDANCE = {
    "1.1": "Apply the current Oracle release update and the security patches for this release "
           "(opatch with the patch bundle from Oracle Support).",
    "PATCHES": "Apply the current Oracle release update and the security patches for this release.",
    "2.3.5": "Review every underscore parameter that is not at its default value and decide "
             "whether the database needs it.",
    "PARAM-UNDERSCORE": "Review every underscore parameter that is not at its default value.",
    "3.6": "Read the verify function's source and decide whether it enforces the site's "
           "password policy.",
    "4.2": "Recreate the account as an ordinary user (CREATE USER) so it is not "
           "ORACLE_MAINTAINED; the application has to be moved to it first.",
    "4.3": "Review the RAS users and their application roles in the application's schema.",
    "4.5": "Recreate the password file with orapwd (format 12.2) at the next maintenance "
           "window; the running instance keeps using the current one until then.",
    "4.6": "Recreate the password file on the instance that is out of step.",
    "4.8": "Recreate the link so its password is stored in the encrypted column.",
    "6.3.1": "Review CDB_SCHEMA_PRIVS and revoke the schema privileges no account needs.",
    "CDB-SCHEMA-PRIVS": "Review CDB_SCHEMA_PRIVS and revoke the schema privileges no account needs.",
    "6.5.1": "Review DBA_COL_PRIVS and revoke the column grants no account needs.",
    "6.7.1": "Review the DBMS_JAVA grants and revoke the custom ones.",
    "6.8.2": "Review the directory objects and who may read them.",
    "6.8.3": "Review the external tables that use a preprocessor.",
    "6.8.4": "Review the external tables and their access.",
    "2.1.1": "Remove the extproc entry from listener.ora by hand if the entry is not a SID_LIST "
             "block, and do not set EXTPROC_DLLS in extproc.ora.",
    "2.1.4": "Give the listener a non-default port in listener.ora and in every client's "
             "tnsnames.ora.",
    "DEFAULT-PORT": "Give the listener a non-default port in listener.ora and in every client's "
                    "tnsnames.ora.",
}

for _rule in R.all_rules():
    if _rule.id not in TEMPLATES.templates:
        _key = _rule.id[len("ORA-"):]
        TEMPLATES.manual(_rule.id, _GUIDANCE.get(_key, _GUIDANCE.get(_rule.section, _rule.remediation)))


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "ORA-4.2":
        "which ORACLE_MAINTAINED users are legitimate is the application owner's decision, and dropping one cannot be undone",
    "ORA-4.5":
        "recreating the password file stops every instance and runs ORAPWD on the host; this module reaches the database over SQL only",
    "ORA-4.6":
        "the password files of the RAC instances are host files that have to be identical; comparing and replacing them is a host operation",
    "ORA-4.8":
        "re-encrypting a database link's password needs the password itself, which the product does not hold",
    "ORA-DEFAULT-PORT":
        "the listener port every client and firewall rule is configured for; moving it is a migration",
}
