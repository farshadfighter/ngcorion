"""
Oracle Database remediation.

The profile limits are changed with ALTER PROFILE and verified by reading the
limit back from dba_profiles; the hardening service counts only a fix that
printed PASS. Instance parameters that need a restart, the verify function, TDE
and the network settings are manual: each one either needs downtime or a file the
database does not own.
"""

from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.param(ParamMeta(
    name="ORA_SESSIONS_PER_USER", input_type="number", label="Sessions per account",
    description="The most simultaneous sessions one account may open. Size it to the application "
                "server's pool, with headroom for an administrator.",
    required=True, default="50", min_value=1, max_value=10000))


def _limit_check(resource: str, value: str) -> str:
    return (SQL_PREFIX + "SELECT CASE WHEN (SELECT LIMIT FROM dba_profiles WHERE profile = 'DEFAULT' "
            f"AND resource_name = '{resource}') = '{value}' THEN 'PASS' ELSE 'FAIL' END FROM dual")


def _profile_fix(sec: str, resource: str, value: str, description: str) -> None:
    TEMPLATES.add(HardeningTemplate(
        check_id=f"ORA-{sec}",
        description=description,
        statements=[SQL_PREFIX + f"ALTER PROFILE DEFAULT LIMIT {resource} {value}"],
        verify_statements=[_limit_check(resource, value)],
        warning="The limit applies to every account on the DEFAULT profile at its next login.",
    ))


_profile_fix("3.1", "FAILED_LOGIN_ATTEMPTS", "10", "Lock an account after ten failed logins.")
_profile_fix("3.2", "PASSWORD_LIFE_TIME", "365", "Expire passwords after a year.")
_profile_fix("3.3", "PASSWORD_REUSE_MAX", "5", "Refuse the last five passwords.")
_profile_fix("3.4", "PASSWORD_LOCK_TIME", "1", "Keep a locked account locked for a day.")
_profile_fix("3.6", "IDLE_TIME", "15", "Disconnect an idle session after fifteen minutes.")

TEMPLATES.add(HardeningTemplate(
    check_id="ORA-3.7",
    description="Limit simultaneous sessions per account.",
    statements=[SQL_PREFIX + "ALTER PROFILE DEFAULT LIMIT SESSIONS_PER_USER {ORA_SESSIONS_PER_USER}"],
    verify_statements=[_limit_check("SESSIONS_PER_USER", "{ORA_SESSIONS_PER_USER}")],
    parameters=["ORA_SESSIONS_PER_USER"],
    warning="A limit below the application's pool size refuses connections under load.",
))

TEMPLATES.manual("ORA-1.1", "Upgrade to a supported Oracle Database release (19c or newer).")
TEMPLATES.manual("ORA-1.2", "Run the Oracle processes as the oracle account, never root.")
TEMPLATES.manual("ORA-2.1", "REMOTE_OS_AUTHENT is deprecated in 19c and is always FALSE; confirm "
                            "no EXTERNAL-authenticated account exists instead.")
TEMPLATES.manual("ORA-2.2", "Set REMOTE_LOGIN_PASSWORDFILE = EXCLUSIVE in the parameter file and restart.")
TEMPLATES.manual("ORA-2.3", "Set O7_DICTIONARY_ACCESSIBILITY = FALSE and restart.")
TEMPLATES.manual("ORA-2.4", "SEC_CASE_SENSITIVE_LOGON is fixed at TRUE in 19c; confirm the value and "
                            "the client's password handling.")
TEMPLATES.manual("ORA-2.5", "Set SEC_MAX_FAILED_LOGIN_ATTEMPTS = 10 in the parameter file and restart.")
TEMPLATES.manual("ORA-3.5", "Create a password verify function (for example ORA12C_VERIFY_FUNCTION) and "
                            "assign it: ALTER PROFILE DEFAULT LIMIT PASSWORD_VERIFY_FUNCTION <name>;")
TEMPLATES.manual("ORA-4.1", "Set AUDIT_TRAIL = DB (or XML/OS) and restart, or enable unified auditing.")
TEMPLATES.manual("ORA-4.2", "Set AUDIT_SYS_OPERATIONS = TRUE and restart.")
TEMPLATES.manual("ORA-4.3", "Set ENABLE_DDL_LOGGING = TRUE and restart.")
TEMPLATES.manual("ORA-5.1", "REVOKE DBA FROM every account other than SYS and SYSTEM.")
TEMPLATES.manual("ORA-5.2", "Revoke ADMIN OPTION on GRANT ANY PRIVILEGE, GRANT ANY ROLE, ALTER SYSTEM, "
                            "BECOME USER, CREATE ANY JOB and EXECUTE ANY LIBRARY where it is not needed.")
TEMPLATES.manual("ORA-5.3", "Recreate EXTERNAL-authenticated accounts with password or directory "
                            "authentication.")
TEMPLATES.manual("ORA-6.1", "Configure the keystore and encrypt the tablespaces that hold sensitive data.")
TEMPLATES.manual("ORA-6.2", "Set SQLNET.ENCRYPTION_SERVER = required in sqlnet.ora and reload the listener.")
TEMPLATES.manual("ORA-6.3", "Set SQLNET.CRYPTO_CHECKSUM_SERVER = required in sqlnet.ora.")
TEMPLATES.manual("ORA-7.1", "chmod 750 the Oracle home.")
TEMPLATES.manual("ORA-7.2", "chmod 640 listener.ora, sqlnet.ora and tnsnames.ora.")
TEMPLATES.manual("ORA-8.1", "Set ADMIN_RESTRICTIONS_<listener> = ON in listener.ora and reload the listener.")
TEMPLATES.manual("ORA-8.2", "Bind the listener to the host's own addresses and firewall port 1521 to the "
                            "application hosts.")
