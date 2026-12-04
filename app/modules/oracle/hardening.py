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

for _rule in R.all_rules():
    if _rule.id not in TEMPLATES.templates:
        TEMPLATES.manual(_rule.id, _GUIDANCE.get(_rule.section, _rule.remediation))
