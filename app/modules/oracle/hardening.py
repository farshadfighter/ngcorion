"""
Oracle Database remediation, one entry per control of the three CIS Oracle
Database documents (19c v2.0.1, 23ai v1.1.0, 26ai v1.0.0).

The profile limits are changed with ALTER PROFILE and the dynamic instance
parameters with ALTER SYSTEM ... SCOPE=BOTH; each fix is verified by reading the
value back, so the hardening service counts only a fix that printed PASS.

Static parameters (the core dump settings, OS_ROLES, REMOTE_LOGIN_PASSWORDFILE,
ALLOW_GROUP_ACCESS_TO_SGA), the network configuration files, the verify
function, the password file, the audit policies, every privilege and role
revocation and the account changes are manual: each needs a restart, a file the
database does not own, or a decision about who may still connect.
"""

from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.templates import HardeningTemplate, TemplateSet

from . import rules as R

TEMPLATES = TemplateSet()


def _profile_fix(sec: str, resource: str, value: str, description: str, check_value: str = None) -> None:
    expected = check_value if check_value is not None else value
    TEMPLATES.add(HardeningTemplate(
        check_id=f"ORA-{sec}",
        description=description,
        statements=[SQL_PREFIX + f"ALTER PROFILE DEFAULT LIMIT {resource} {value}"],
        verify_statements=[SQL_PREFIX + "SELECT CASE WHEN (SELECT LIMIT FROM dba_profiles WHERE profile = "
                                        f"'DEFAULT' AND resource_name = '{resource}') = '{expected}' "
                                        "THEN 'PASS' ELSE 'FAIL' END FROM dual"],
        warning="The limit applies to every account on the DEFAULT profile at its next login.",
    ))


def _param_fix(sec_id: str, name: str, value: str, description: str, warning: str = None) -> None:
    TEMPLATES.add(HardeningTemplate(
        check_id=sec_id,
        description=description,
        statements=[SQL_PREFIX + f"ALTER SYSTEM SET {name} = {value} SCOPE=BOTH"],
        verify_statements=[SQL_PREFIX + "SELECT CASE WHEN (SELECT UPPER(value) FROM v$parameter WHERE "
                                        f"name = '{name.lower()}') = '{value.strip(chr(39)).upper()}' "
                                        "THEN 'PASS' ELSE 'FAIL' END FROM dual"],
        warning=warning,
    ))


# Profile limits ─────────────────────────────────────────────────────────

_profile_fix("3.1", "FAILED_LOGIN_ATTEMPTS", "5", "Lock an account after five failed logins.")
_profile_fix("3.2", "PASSWORD_LOCK_TIME", "1", "Keep a locked account locked for a day.")
_profile_fix("3.3", "PASSWORD_LIFE_TIME", "365", "Expire passwords after a year.")
_profile_fix("3.4", "PASSWORD_REUSE_MAX", "UNLIMITED", "Never allow a password to be reused.")
_profile_fix("3.7", "PASSWORD_ROLLOVER_TIME", "0", "Do not keep a previous password usable.")
_profile_fix("3.8", "INACTIVE_ACCOUNT_TIME", "120", "Lock an account after 120 days without a login.")

# Dynamic instance parameters ────────────────────────────────────────────

_param_fix("ORA-PARAM-SEC-MAX-FAILED-LOGIN-ATTEMPTS", "sec_max_failed_login_attempts", "3",
           "Refuse the connection after three failed logins.")
_param_fix("ORA-PARAM-SEC-PROTOCOL-ERROR-FURTHER-ACTION", "sec_protocol_error_further_action", "'(DROP,3)'",
           "Drop a client that keeps sending malformed packets, for three minutes.")
_param_fix("ORA-PARAM-SEC-PROTOCOL-ERROR-TRACE-ACTION", "sec_protocol_error_trace_action", "'LOG'",
           "Record protocol errors in the trace file.")
_param_fix("ORA-PARAM-SEC-RETURN-SERVER-RELEASE-BANNER", "sec_return_server_release_banner", "FALSE",
           "Do not disclose the server release to an unauthenticated client.")
_param_fix("ORA-PARAM-REMOTE-LISTENER", "remote_listener", "''",
           "Unset REMOTE_LISTENER so the instance registers only with its local listener.",
           warning="A Data Guard or RAC standby that relies on the remote listener stops registering.")
_param_fix("ORA-PARAM-RESOURCE-LIMIT", "resource_limit", "TRUE",
           "Apply the profile limits to the running instance.")

# Guidance only ──────────────────────────────────────────────────────────

_GUIDANCE = {
    "2.1.1": "Remove the extproc entry from listener.ora and do not set EXTPROC_DLLS in extproc.ora.",
    "2.1.2": "Remove ACCEPT_MD5_CERTS=TRUE from listener.ora and reload the listener.",
    "2.1.3": "Remove ACCEPT_SHA1_CERTS=TRUE from listener.ora and reload the listener.",
    "2.1.4": "Remove ALLOWED_WEAK_CERT_ALGORITHMS from listener.ora and reload the listener.",
    "2.2.1": "Remove ACCEPT_MD5_CERTS=TRUE from sqlnet.ora.",
    "2.2.2": "Remove ACCEPT_SHA1_CERTS=TRUE from sqlnet.ora.",
    "2.2.3": "Remove ALLOWED_WEAK_CERT_ALGORITHMS from sqlnet.ora.",
    "2.2.4": "Set SQLNET.ALLOWED_LOGON_VERSION_CLIENT = 12a in sqlnet.ora.",
    "2.2.5": "Set SQLNET.ALLOWED_LOGON_VERSION_SERVER = 12a in sqlnet.ora.",
    "2.2.6": "Set SQLNET.ENCRYPTION_CLIENT = required in sqlnet.ora.",
    "2.2.7": "Set SQLNET.ENCRYPTION_SERVER = required in sqlnet.ora.",
    "2.2.8": "Set SQLNET.ENCRYPTION_TYPES_CLIENT = AES256 in sqlnet.ora.",
    "2.2.9": "Set SQLNET.ENCRYPTION_TYPES_SERVER = AES256 in sqlnet.ora.",
    "2.2.10": "Set SQLNET.CRYPTO_CHECKSUM_CLIENT = required in sqlnet.ora.",
    "2.2.11": "Set SQLNET.CRYPTO_CHECKSUM_SERVER = required in sqlnet.ora.",
    "2.2.12": "Set SSL_CERT_REVOCATION = required in sqlnet.ora.",
    "4.1": "ALTER USER <name> IDENTIFIED BY '<new password>' (or lock the account).",
    "4.2": "Recreate the account as an ordinary user (CREATE USER) so it is not ORACLE_MAINTAINED.",
    "4.4": "ALTER USER <name> IDENTIFIED BY '<new password>'; the new hash is 12C.",
    "4.5": "Recreate the password file: orapwd file=orapw<SID> format=12.2.",
    "4.6": "Recreate the password file on the instance that is out of step.",
    "4.7": "DROP PUBLIC DATABASE LINK <name>;",
    "4.8": "Recreate the link so its password is stored in the encrypted column (12c and newer).",
    "5.1.1": "Create or enable a unified audit policy that covers every system privilege held here.",
    "5.1": "Create or enable a unified audit policy that covers every system privilege held here.",
    "5.1.2": "Audit LOGON and LOGOFF for ALL USERS, success and failure.",
    "5.2": "Audit LOGON and LOGOFF for ALL USERS, success and failure.",
    "5.1.3": "Audit EXECUTE on the critical packages for ALL USERS.",
    "5.3": "Audit EXECUTE on the critical packages for ALL USERS.",
    "5.1.4": "Audit the EXPORT datapump action for ALL USERS.",
    "5.4": "Audit the EXPORT datapump action for ALL USERS.",
    "5.1.5": "Audit ALL actions for SYS, SYSBACKUP, SYSDG, SYSKM, SYSRAC and PUBLIC.",
    "5.5": "Audit ALL actions for SYS, SYSBACKUP, SYSDG, SYSKM, SYSRAC and PUBLIC.",
    "6.1.11": "REVOKE the system privilege from the grantee after an impact analysis.",
    "6.3.1": "REVOKE ALL ON the SYS table from the grantee after an impact analysis.",
    "6.4.1": "REVOKE ALL ON the SYS table from the grantee after an impact analysis.",
}

# Controls the 12c and 18c documents carry, by the key their id names: the same
# control sits at another number in the newer documents, so the guidance follows
# the id rather than the section.
_GUIDANCE.update({
    "PUBLIC-EXECUTE-NETWORK": "REVOKE EXECUTE ON the listed network packages FROM PUBLIC; after an impact "
                              "analysis (applications that call them through PUBLIC stop working).",
    "PUBLIC-EXECUTE-FILE-SYSTEM": "REVOKE EXECUTE ON the listed file-system packages FROM PUBLIC; UTL_FILE and "
                                  "DBMS_LOB are the ones applications most often use.",
    "PUBLIC-EXECUTE-ENCRYPTION": "REVOKE EXECUTE ON the listed encryption packages FROM PUBLIC.",
    "PUBLIC-EXECUTE-JAVA": "REVOKE EXECUTE ON DBMS_JAVA and DBMS_JAVA_TEST FROM PUBLIC.",
    "PUBLIC-EXECUTE-JOB-SCHEDULER": "REVOKE EXECUTE ON DBMS_JOB and DBMS_SCHEDULER FROM PUBLIC.",
    "PUBLIC-EXECUTE-SQL-INJECTION-HELPER": "REVOKE EXECUTE ON the SQL-injection helper packages FROM PUBLIC.",
    "PUBLIC-EXECUTE-DBMS-CREDENTIAL": "REVOKE EXECUTE ON DBMS_CREDENTIAL FROM PUBLIC.",
    "PUBLIC-EXECUTE-NON-DEFAULT": "REVOKE EXECUTE ON the listed non-default packages FROM PUBLIC.",
    "TAB-PRIV-AUD$": "REVOKE ALL ON SYS.AUD$ FROM the grantee; only the audit administration needs it.",
    "TAB-PRIV-DBA_%": "REVOKE ALL ON the SYS.DBA_* views FROM the grantee; grant SELECT on the views it needs.",
    "TAB-PRIV-SENSITIVE": "REVOKE ALL ON the sensitive SYS tables (password hashes, verifiers, history) FROM the "
                          "grantee.",
    "PROFILE-FAILED-LOGIN-ATTEMPTS": "ALTER PROFILE <profile> LIMIT FAILED_LOGIN_ATTEMPTS 5;",
    "PROFILE-PASSWORD-LOCK-TIME": "ALTER PROFILE <profile> LIMIT PASSWORD_LOCK_TIME 1;",
    "PROFILE-PASSWORD-LIFE-TIME": "ALTER PROFILE <profile> LIMIT PASSWORD_LIFE_TIME 90;",
    "PROFILE-PASSWORD-REUSE-MAX": "ALTER PROFILE <profile> LIMIT PASSWORD_REUSE_MAX 20;",
    "PROFILE-PASSWORD-REUSE-TIME": "ALTER PROFILE <profile> LIMIT PASSWORD_REUSE_TIME 365;",
    "PROFILE-PASSWORD-GRACE-TIME": "ALTER PROFILE <profile> LIMIT PASSWORD_GRACE_TIME 5;",
    "PROFILE-PASSWORD-VERIFY-FUNCTION": "Attach a verify function: ALTER PROFILE <profile> LIMIT "
                                        "PASSWORD_VERIFY_FUNCTION <function>;",
    "PROFILE-SESSIONS-PER-USER": "ALTER PROFILE <profile> LIMIT SESSIONS_PER_USER 10;",
    "PROFILE-INACTIVE-ACCOUNT-TIME": "ALTER PROFILE <profile> LIMIT INACTIVE_ACCOUNT_TIME 120;",
    "LISTENER-SECURE-CONTROL": "Add SECURE_CONTROL_<listener> to listener.ora and reload the listener.",
    "LISTENER-ADMIN-RESTRICTIONS": "Add ADMIN_RESTRICTIONS_<listener>=ON to listener.ora and reload the listener.",
    "LISTENER-SECURE-REGISTER": "Add SECURE_REGISTER_<listener>=(TCPS) to listener.ora and reload the listener.",
    "LISTENER-EXTPROC": "Remove the extproc entry from listener.ora and restart the listener.",
    "NET-ENCRYPTION-SERVER": "Set SQLNET.ENCRYPTION_SERVER=REQUIRED in sqlnet.ora on both ends.",
    "NET-CRYPTO_CHECKSUM-SERVER": "Set SQLNET.CRYPTO_CHECKSUM_SERVER=REQUIRED in sqlnet.ora on both ends.",
    "CHECK-PATCHES": "Apply the current Oracle release update and its security patches.",
    "CHECK-DEFAULT-PASSWORDS": "Change the password of each listed account; lock the ones the application does "
                               "not use.",
    "CHECK-SAMPLE-USERS": "DROP USER <sample account>; after removing the sample schemas.",
    "CHECK-EXTERNAL-AUTH": "ALTER USER <account> IDENTIFIED BY <password>; so no account relies on OS "
                           "authentication.",
    "CHECK-DEFAULT-PROFILE": "Give each custom account its own profile with the required limits.",
    "CHECK-USER$MIG": "DROP TABLE SYS.USER$MIG; (it holds pre-11g migration data).",
    "CHECK-PUBLIC-DB-LINKS": "DROP PUBLIC DATABASE LINK <link>; and recreate it as a private link.",
    "CHECK-DEFAULT-PORT": "Give the listener a non-default port in listener.ora and in every client's "
                          "tnsnames.ora.",
    "CHECK-PROXY-PRIVS": "REVOKE the extra roles, privileges and object grants from the proxy accounts.",
    "PARAM-LOCAL-LISTENER": "ALTER SYSTEM SET local_listener='(DESCRIPTION=(ADDRESS=(PROTOCOL=IPC)"
                            "(KEY=REGISTER)))' SCOPE=BOTH; so no listener can be registered over TCP.",
})
for _rule in R.all_rules():
    if _rule.id not in TEMPLATES.templates:
        _key = _rule.id[len("ORA-"):]
        TEMPLATES.manual(_rule.id, _GUIDANCE.get(_key, _GUIDANCE.get(_rule.section, _rule.remediation)))
