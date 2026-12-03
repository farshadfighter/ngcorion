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

# ── the settings and files the expanded rule set judges ──────────────────

TEMPLATES.manual("ORA-2.6", "Set RESOURCE_LIMIT = TRUE and restart, so the profile limits apply.")
TEMPLATES.manual("ORA-2.7", "Set SQL92_SECURITY = TRUE in the parameter file and restart.")
TEMPLATES.manual("ORA-2.8", "Set DEFERRED_SEGMENT_CREATION = FALSE in the parameter file and restart.")
TEMPLATES.manual("ORA-2.9", "Set COMMON_USER_PREFIX (C##) in the parameter file and restart.")
TEMPLATES.manual("ORA-2.10", "Unset REMOTE_LISTENER in the parameter file and restart.")
TEMPLATES.manual("ORA-2.11", "Set OPEN_LINKS to the small number of links the application needs.")
TEMPLATES.manual("ORA-2.12", "Set GLOBAL_NAMES = TRUE in the parameter file and restart.")
TEMPLATES.manual("ORA-2.13", "Set SEC_RETURN_SERVER_RELEASE_BANNER = FALSE.")
TEMPLATES.manual("ORA-3.8", "ALTER PROFILE <name> LIMIT FAILED_LOGIN_ATTEMPTS 10 for every profile.")
TEMPLATES.manual("ORA-3.9", "ALTER PROFILE <name> LIMIT PASSWORD_LIFE_TIME 365 for every profile.")
TEMPLATES.manual("ORA-3.10", "ALTER PROFILE <name> LIMIT PASSWORD_VERIFY_FUNCTION "
                             "ORA12C_VERIFY_FUNCTION for every profile.")
TEMPLATES.manual("ORA-4.4", "Set UNIFIED_AUDIT_SYSTEM = TRUE and define the audit policies the "
                            "organisation needs.")
TEMPLATES.manual("ORA-4.5", "Keep AUDIT_TRAIL in the database, or make AUDIT_FILE_DEST readable only "
                            "by the oracle account.")
TEMPLATES.manual("ORA-4.6", "chmod 640 the audit files and their directory.")
TEMPLATES.manual("ORA-5.4", "REVOKE the powerful privileges granted to PUBLIC and grant them to named "
                            "roles instead.")
TEMPLATES.manual("ORA-5.5", "ALTER USER <name> ACCOUNT LOCK for every shipped account the application "
                            "does not use.")
TEMPLATES.manual("ORA-5.6", "DROP USER SCOTT, HR, SH, BI, OE, IX, PM CASCADE.")
TEMPLATES.manual("ORA-5.7", "REVOKE SYSDBA from every account that does not administer the database.")
TEMPLATES.manual("ORA-6.4", "ALTER TABLESPACE <name> ENCRYPTION ONLINE USING AES256; for the "
                            "tablespaces that hold application data.")
TEMPLATES.manual("ORA-7.3", "chmod 640 the data files.")
TEMPLATES.manual("ORA-7.4", "chmod 640 the password file (orapw<SID>).")
TEMPLATES.manual("ORA-7.5", "Set umask 022 (or 027) in the oracle account's profile.")
TEMPLATES.manual("ORA-8.3", "Set PASSWORDS_<listener> or ADMIN_RESTRICTIONS_<listener> = ON in "
                            "listener.ora.")
TEMPLATES.manual("ORA-8.4", "Upgrade the listener with the database.")
