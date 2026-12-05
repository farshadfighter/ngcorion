"""
Rules for the Oracle 12c and 18c documents.

Both documents number ~100 controls that the 19c/23ai/26ai documents regrouped
entirely: a 18c control at 2.2.3 is a 19c control at 2.3.x, the audit trail is
judged option by option (6.1.x on DBA_STMT_AUDIT_OPTS, 6.2.x on the unified
audit policies) where the newer documents ask a handful of aggregate
questions. Each edition therefore has its own inventory (audit/cis_12c.py,
audit/cis_18c.py) whose ``key`` names what the control judges, and this module
turns each key into a rule:

    PARAM:AUDIT_TRAIL               an instance parameter's value
    NET:ENCRYPTION_SERVER           a sqlnet.ora setting
    LISTENER:SECURE_REGISTER        a listener.ora setting
    PROFILE:PASSWORD_LIFE_TIME      every profile's resource limit
    PRIV:SELECT ANY DICTIONARY      a system privilege held by a custom grantee
    ROLE:DBA                        a role granted to a custom grantee
    STMT:ALTER SYSTEM               a statement audit option (traditional audit)
    OBJ:AUD$                        an object audit option
    UNIFIED:CREATE USER:...         a unified audit policy enabled for all users
    CHECK:...                       the remaining, individual controls

The parameter and role keys are the ones the newer rule set uses, so their
hardening entry and their history are the same whichever document scored the
host.
"""

import re
from typing import Callable, Dict, List, Optional, Tuple

from app.modules.benchmark.rules import BenchmarkRule, section

from . import rules as R

_Entry = Tuple[str, Callable, Callable, str, Tuple[str, ...], Optional[Callable]]


def _new(severity, check, evidence, remediation, sections=(), unavailable=None) -> _Entry:
    return (severity, check, evidence, remediation, tuple(sections), unavailable)


def _get(name):
    def show(d):
        return f"{name} = {R._get(d, name)}"
    return show


def _upper(value) -> str:
    return str(value if value is not None else "").strip().upper()


# ── instance parameters ────────────────────────────────────────────────

def _param(name, ok, severity="medium", remediation=None):
    def check(d):
        return ok(R._get(d, name))
    return _new(severity, check, _get(name),
                remediation or f"Set {name} to the value the document asks for (ALTER SYSTEM SET ... SCOPE=BOTH).",
                ["ORA_PARAMS"])


def _one_of(*values):
    wanted = {v.upper() for v in values}
    return lambda v: _upper(v) in wanted


def _not_empty(v):
    return bool(_upper(v))


def _strategy(v):
    return re.sub(r"[\s()]", "", _upper(v)) in ("DROP,3",)


PARAMS: Dict[str, _Entry] = {
    "AUDIT_SYS_OPERATIONS": _param("AUDIT_SYS_OPERATIONS", lambda v: _upper(v) == "TRUE", "high"),
    "AUDIT_TRAIL": _param("AUDIT_TRAIL",
                          lambda v: _upper(v) in ("DB", "OS", "XML", "DB,EXTENDED", "XML,EXTENDED"), "high"),
    "GLOBAL_NAMES": _param("GLOBAL_NAMES", lambda v: _upper(v) == "TRUE"),
    "OS_ROLES": _param("OS_ROLES", lambda v: _upper(v) == "FALSE"),
    "REMOTE_LISTENER": _param("REMOTE_LISTENER", lambda v: not _upper(v)),
    "REMOTE_LOGIN_PASSWORDFILE": _param("REMOTE_LOGIN_PASSWORDFILE",
                                        lambda v: _upper(v) in ("NONE", "EXCLUSIVE")),
    "REMOTE_OS_AUTHENT": _param("REMOTE_OS_AUTHENT", lambda v: _upper(v) == "FALSE", "high"),
    "REMOTE_OS_ROLES": _param("REMOTE_OS_ROLES", lambda v: _upper(v) == "FALSE"),
    "SEC_CASE_SENSITIVE_LOGON": _param("SEC_CASE_SENSITIVE_LOGON", lambda v: _upper(v) == "TRUE", "high"),
    "SEC_MAX_FAILED_LOGIN_ATTEMPTS": _param("SEC_MAX_FAILED_LOGIN_ATTEMPTS",
                                            lambda v: _int(v) is not None and 0 < _int(v) <= 3, "high"),
    "SEC_PROTOCOL_ERROR_FURTHER_ACTION": _param("SEC_PROTOCOL_ERROR_FURTHER_ACTION", _strategy, "medium"),
    "SEC_PROTOCOL_ERROR_TRACE_ACTION": _param("SEC_PROTOCOL_ERROR_TRACE_ACTION",
                                              lambda v: _upper(v) == "LOG"),
    "SEC_RETURN_SERVER_RELEASE_BANNER": _param("SEC_RETURN_SERVER_RELEASE_BANNER",
                                               lambda v: _upper(v) == "FALSE"),
    "SQL92_SECURITY": _param("SQL92_SECURITY", lambda v: _upper(v) == "TRUE"),
    "_TRACE_FILES_PUBLIC": _param("_trace_files_public", lambda v: _upper(v) in ("", "FALSE")),
    "RESOURCE_LIMIT": _param("RESOURCE_LIMIT", lambda v: _upper(v) == "TRUE"),
    "PDB_OS_CREDENTIAL": _param("PDB_OS_CREDENTIAL", lambda v: not _upper(v),
                                "medium", "Remove the PDB_OS_CREDENTIAL parameter (ALTER SYSTEM RESET ...)."),
    "O7_DICTIONARY_ACCESSIBILITY": _param("O7_DICTIONARY_ACCESSIBILITY", lambda v: _upper(v) == "FALSE",
                                           "high"),
    "UTL_FILE_DIR": _param("UTL_FILE_DIR", lambda v: not _upper(v), "medium",
                            "Remove UTL_FILE_DIR from the parameter file and restart (it is static)."),
    # The 11g document: the listener must be reachable over IPC only, so a TNS
    # poisoning attack cannot register another listener over TCP.
    "LOCAL_LISTENER": _param("LOCAL_LISTENER", lambda v: "IPC" in _upper(v), "medium",
                             "ALTER SYSTEM SET local_listener='(DESCRIPTION=(ADDRESS=(PROTOCOL=IPC)"
                             "(KEY=REGISTER)))' SCOPE=BOTH;"),
}


def _int(value) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


# ── network settings ─────────────────────────────────────────────────

def _listener_secure_control(d):
    """Every listener defined in listener.ora carries a SECURE_CONTROL_ entry."""
    text = R._net_file(d, "listener.ora")
    listeners = {m.group(1).upper() for m in re.finditer(r"^\s*([A-Za-z0-9_]+)\s*=", text, re.M)
                 if not m.group(1).upper().startswith(("SECURE_CONTROL_", "SECURE_REGISTER_",
                                                      "ADMIN_RESTRICTIONS_"))}
    controlled = {m.group(1).upper() for m in re.finditer(r"^\s*SECURE_CONTROL_([A-Za-z0-9_]+)\s*=", text, re.M)}
    return sorted(listeners - controlled)


def _listener_secure_register(d):
    """SECURE_REGISTER_<listener> is TCPS, IPC or both."""
    text = R._net_file(d, "listener.ora")
    out = []
    for m in re.finditer(r"^\s*SECURE_REGISTER_([A-Za-z0-9_]+)\s*=\s*(.+)$", text, re.M):
        value = m.group(2).split("#", 1)[0].strip().strip("()").upper()
        if not ({"TCPS", "IPC"} & {p.strip() for p in value.split(",")}):
            out.append(f"{m.group(1)} ({value})")
    return out


def _listener_entries(d):
    """The listener names defined in listener.ora (its own settings excluded)."""
    return sorted({m.group(1).upper() for m in
                   re.finditer(r"^\s*([A-Za-z0-9_]+)\s*=", R._net_file(d, "listener.ora"), re.M)
                   if not m.group(1).upper().startswith(("SECURE_CONTROL_", "SECURE_REGISTER_",
                                                         "ADMIN_RESTRICTIONS_"))})


NET: Dict[str, _Entry] = {
    "ENCRYPTION_SERVER": _new(
        "high", lambda d: _upper(R._sqlnet(d, "SQLNET.ENCRYPTION_SERVER")
                                 or R._sqlnet(d, "ENCRYPTION_SERVER")) == "REQUIRED",
        lambda d: f"SQLNET.ENCRYPTION_SERVER = {R._sqlnet(d, 'SQLNET.ENCRYPTION_SERVER')}",
        "Set SQLNET.ENCRYPTION_SERVER=REQUIRED in sqlnet.ora (both ends need it before roll-out).",
        ("ORA_NET",)),
    "CRYPTO_CHECKSUM_SERVER": _new(
        "high", lambda d: _upper(R._sqlnet(d, "SQLNET.CRYPTO_CHECKSUM_SERVER")
                                 or R._sqlnet(d, "CRYPTO_CHECKSUM_SERVER")) == "REQUIRED",
        lambda d: f"SQLNET.CRYPTO_CHECKSUM_SERVER = {R._sqlnet(d, 'SQLNET.CRYPTO_CHECKSUM_SERVER')}",
        "Set SQLNET.CRYPTO_CHECKSUM_SERVER=REQUIRED in sqlnet.ora.", ("ORA_NET",)),
}

LISTENER: Dict[str, _Entry] = {
    "SECURE_CONTROL": _new(
        "medium",
        lambda d: not _listener_secure_control(d),
        lambda d: "listeners without SECURE_CONTROL_: " + (", ".join(_listener_secure_control(d)) or "none"),
        "Set SECURE_CONTROL_<listener>=<protocol>' for every listener in listener.ora.", ("ORA_NET",)),
    "EXTPROC": _new(
        "high",
        lambda d: "extproc" not in R._net_file(d, "listener.ora").lower(),
        lambda d: "listener.ora mentions extproc: "
                  + str("extproc" in R._net_file(d, "listener.ora").lower()),
        "Remove the extproc entry from listener.ora.", ("ORA_NET",)),
    "ADMIN_RESTRICTIONS": _new(
        "medium",
        lambda d: all(_upper(R._setting(R._net_file(d, "listener.ora"), f"ADMIN_RESTRICTIONS_{n}")) == "ON"
                      for n in _listener_entries(d)),
        lambda d: "ADMIN_RESTRICTIONS: " + ", ".join(
            f"{n}={R._setting(R._net_file(d, 'listener.ora'), f'ADMIN_RESTRICTIONS_{n}')}"
            for n in _listener_entries(d)) or "no listener",
        "Set ADMIN_RESTRICTIONS_<listener>=ON and reload the listener; lsnrctl set/stop then need the "
        "listener.ora file instead of the running configuration.", ("ORA_NET",)),
    "SECURE_REGISTER": _new(
        "high",
        lambda d: not _listener_secure_register(d),
        lambda d: "listeners without a TCPS/IPC SECURE_REGISTER_: "
                  + (", ".join(_listener_secure_register(d)) or "none"),
        "Set SECURE_REGISTER_<listener>=(TCPS) or (IPC) in listener.ora.", ("ORA_NET",)),
}

# ── profile resource limits ──────────────────────────────────────────

def _profile_value(d, resource, profile):
    """A profile's limit, resolving DEFAULT against the DEFAULT profile."""
    profiles = R._profiles(d)
    value = (profiles.get(profile) or {}).get(resource)
    if value is None or value.upper() == "DEFAULT":
        value = (profiles.get("default") or {}).get(resource)
    return value


def _profile_number(value) -> Optional[int]:
    if value is None:
        return None
    text = str(value).strip().upper()
    if text == "UNLIMITED":
        return 10 ** 9
    return _int(text)


def _profiles_of(d):
    return sorted(R._profiles(d))


def _profile_offenders(d, resource, ok):
    out = []
    for profile in _profiles_of(d):
        value = _profile_value(d, resource, profile)
        if not ok(value):
            out.append(f"{profile} ({value})")
    return out


PROFILES: Dict[str, _Entry] = {
    "FAILED_LOGIN_ATTEMPTS": _new(
        "high",
        lambda d: not _profile_offenders(d, "FAILED_LOGIN_ATTEMPTS",
                                         lambda v: (n := _profile_number(v)) is not None and n <= 5),
        lambda d: "profiles whose FAILED_LOGIN_ATTEMPTS allows more: "
                  + (", ".join(_profile_offenders(d, "FAILED_LOGIN_ATTEMPTS",
                                                  lambda v: (n := _profile_number(v)) is None or n > 5)) or "none"),
        "ALTER PROFILE <profile> LIMIT FAILED_LOGIN_ATTEMPTS 5;", ("ORA_PROFILES",)),
    "PASSWORD_LOCK_TIME": _new(
        "medium",
        lambda d: not _profile_offenders(d, "PASSWORD_LOCK_TIME",
                                         lambda v: (n := _profile_number(v)) is not None and n >= 1),
        lambda d: "profiles whose PASSWORD_LOCK_TIME is shorter: "
                  + (", ".join(_profile_offenders(d, "PASSWORD_LOCK_TIME",
                                                  lambda v: (n := _profile_number(v)) is None or n < 1)) or "none"),
        "ALTER PROFILE <profile> LIMIT PASSWORD_LOCK_TIME 1;", ("ORA_PROFILES",)),
    "PASSWORD_LIFE_TIME": _new(
        "high",
        lambda d: not _profile_offenders(d, "PASSWORD_LIFE_TIME",
                                         lambda v: (n := _profile_number(v)) is not None and 0 < n <= 90),
        lambda d: "profiles whose PASSWORD_LIFE_TIME is longer: "
                  + (", ".join(_profile_offenders(d, "PASSWORD_LIFE_TIME",
                                                  lambda v: (n := _profile_number(v)) is None or n > 90)) or "none"),
        "ALTER PROFILE <profile> LIMIT PASSWORD_LIFE_TIME 90;", ("ORA_PROFILES",)),
    "PASSWORD_REUSE_MAX": _new(
        "medium",
        lambda d: not _profile_offenders(d, "PASSWORD_REUSE_MAX",
                                         lambda v: (n := _profile_number(v)) is not None and n >= 20),
        lambda d: "profiles whose PASSWORD_REUSE_MAX is lower: "
                  + (", ".join(_profile_offenders(d, "PASSWORD_REUSE_MAX",
                                                  lambda v: (n := _profile_number(v)) is None or n < 20)) or "none"),
        "ALTER PROFILE <profile> LIMIT PASSWORD_REUSE_MAX 20;", ("ORA_PROFILES",)),
    "PASSWORD_REUSE_TIME": _new(
        "medium",
        lambda d: not _profile_offenders(d, "PASSWORD_REUSE_TIME",
                                         lambda v: (n := _profile_number(v)) is not None and n >= 365),
        lambda d: "profiles whose PASSWORD_REUSE_TIME is shorter: "
                  + (", ".join(_profile_offenders(d, "PASSWORD_REUSE_TIME",
                                                  lambda v: (n := _profile_number(v)) is None or n < 365)) or "none"),
        "ALTER PROFILE <profile> LIMIT PASSWORD_REUSE_TIME 365;", ("ORA_PROFILES",)),
    "PASSWORD_GRACE_TIME": _new(
        "medium",
        lambda d: not _profile_offenders(d, "PASSWORD_GRACE_TIME",
                                         lambda v: (n := _profile_number(v)) is not None and n <= 5),
        lambda d: "profiles whose PASSWORD_GRACE_TIME is longer: "
                  + (", ".join(_profile_offenders(d, "PASSWORD_GRACE_TIME",
                                                  lambda v: (n := _profile_number(v)) is None or n > 5)) or "none"),
        "ALTER PROFILE <profile> LIMIT PASSWORD_GRACE_TIME 5;", ("ORA_PROFILES",)),
    "PASSWORD_VERIFY_FUNCTION": _new(
        "high",
        lambda d: not _profile_offenders(d, "PASSWORD_VERIFY_FUNCTION",
                                         lambda v: bool(v) and _upper(v) != "NULL"),
        lambda d: "profiles without a verify function: "
                  + (", ".join(_profile_offenders(d, "PASSWORD_VERIFY_FUNCTION",
                                                  lambda v: not v or _upper(v) == "NULL")) or "none"),
        "Install a password verify function (ORA_COMPLEXITY_CHECK or the organisation's own) and attach it "
        "with ALTER PROFILE <profile> LIMIT PASSWORD_VERIFY_FUNCTION <function>.", ("ORA_PROFILES",)),
    "SESSIONS_PER_USER": _new(
        "medium",
        lambda d: not _profile_offenders(d, "SESSIONS_PER_USER",
                                         lambda v: (n := _profile_number(v)) is not None and n <= 10),
        lambda d: "profiles whose SESSIONS_PER_USER is higher: "
                  + (", ".join(_profile_offenders(d, "SESSIONS_PER_USER",
                                                  lambda v: (n := _profile_number(v)) is None or n > 10)) or "none"),
        "ALTER PROFILE <profile> LIMIT SESSIONS_PER_USER 10;", ("ORA_PROFILES",)),
    "INACTIVE_ACCOUNT_TIME": _new(
        "medium",
        lambda d: not _profile_offenders(d, "INACTIVE_ACCOUNT_TIME",
                                         lambda v: (n := _profile_number(v)) is not None and 0 < n <= 120),
        lambda d: "profiles whose INACTIVE_ACCOUNT_TIME is longer: "
                  + (", ".join(_profile_offenders(d, "INACTIVE_ACCOUNT_TIME",
                                                  lambda v: (n := _profile_number(v)) is None or n > 120)) or "none"),
        "ALTER PROFILE <profile> LIMIT INACTIVE_ACCOUNT_TIME 120;", ("ORA_PROFILES",)),
}

# ── privileges and roles ─────────────────────────────────────────────

def _holders(d, privilege, grantee=None):
    unauth = R._unauthorized(d)
    return [f"{g}: {p}" for g, p, _admin in R._sys_privs(d)
            if p.upper() == privilege.upper() and g.upper() in unauth
            and (grantee is None or g.upper() == grantee.upper())]


def _any_holders(d):
    unauth = R._unauthorized(d)
    return [f"{g}: {p}" for g, p, _admin in R._sys_privs(d)
            if re.search(r"ANY", p, re.I) and g.upper() in unauth]


def _admin_option_holders(d):
    unauth = R._unauthorized(d)
    return [f"{g}: {p}" for g, p, admin in R._sys_privs(d)
            if admin.upper() == "YES" and g.upper() in unauth]


def _proxies(d):
    return [(r[0], r[1]) for r in R._lines(d, "ORA_PROXIES") if len(r) >= 2]


def _role_holders(d, role):
    unauth = R._unauthorized(d)
    out = [f"{g}: {role}" for g, granted, _admin in R._role_privs(d)
           if granted.upper() == role.upper() and g.upper() in unauth]
    proxies = [f"proxy {p} for {c}" for c, p in _proxies(d) if c.upper() in unauth]
    return out + proxies


def _names(items, limit=15) -> str:
    items = list(items)
    if not items:
        return "none"
    return ", ".join(str(i) for i in items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


# ── auditing ─────────────────────────────────────────────────────────

def _stmt_audit(d) -> List[List[str]]:
    return R._lines(d, "ORA_STMT_AUDIT")


def _stmt_offenders(d, option):
    out = []
    for row in _stmt_audit(d):
        if len(row) >= 5 and row[0].upper() == option.upper():
            if row[1].upper() == "BY ACCESS" and row[2].upper() == "BY ACCESS" \
                    and row[3] in ("-", "") and row[4] in ("-", ""):
                return []
            out.append(f"{row[0]} ({row[1]}/{row[2]}, user {row[3]}, proxy {row[4]})")
    return out or [f"{option} (not audited)"]


def _obj_audit(d):
    rows = [r for r in R._lines(d, "ORA_OBJ_AUDIT") if len(r) >= 14 and r[1].upper() == "AUD$"]
    if not rows:
        return [f"AUD$ on {('SYS')} (not audited)"]
    out = []
    for row in rows:
        flags = row[2:14]
        if any(f.upper() != "A/A" for f in flags):
            out.append(f"AUD$ on {row[0]} ({'/'.join(flags)})")
    return out


def _unified_enabled(d) -> Dict[str, List[List[str]]]:
    out: Dict[str, List[List[str]]] = {}
    for row in R._lines(d, "ORA_AUDIT_ENABLED"):
        if len(row) >= 5:
            out.setdefault(row[0], []).append(row[1:])
    return out


def _unified_offenders(d, option, option_type, schema="-", obj="-"):
    enabled = _unified_enabled(d)
    for policy in R._audit_policies(d):
        if policy["option"].upper() != option.upper() or policy["type"].upper() != option_type.upper():
            continue
        if schema != "-" and policy["schema"].upper() != schema.upper():
            continue
        if obj != "-" and policy["object"].upper() != obj.upper():
            continue
        for enabled_option, entity, success, failure in enabled.get(policy["policy"], []):
            if enabled_option.upper() == "BY USER" and entity.upper() == "ALL USERS" \
                    and success.upper() == "YES" and failure.upper() == "YES":
                return []
    return [f"{option} ({option_type}) not audited for all users"]


# ── individual controls ──────────────────────────────────────────────

def _default_password_accounts(d):
    open_users = {u["user"].upper() for u in R._users(d) if u["status"].upper() == "OPEN"}
    return sorted(u.upper() for u in R._lines(d, "ORA_DEFPWD") if u and u[0].upper() in open_users)


# The package families the documents name, with the packages each one lists
# (5.1.1.x and 5.1.2.1 in the 12c and 18c documents).
PUBLIC_PACKAGES = {
    "NETWORK": ("DBMS_LDAP", "HTTPURITYPE", "UTL_DBWS", "UTL_HTTP", "UTL_INADDR", "UTL_MAIL", "UTL_SMTP",
                "UTL_TCP"),
    "FILE-SYSTEM": ("DBMS_ADVISOR", "DBMS_LOB", "UTL_FILE"),
    "ENCRYPTION": ("DBMS_CRYPTO", "DBMS_OBFUSCATION_TOOLKIT", "DBMS_RANDOM"),
    "JAVA": ("DBMS_JAVA", "DBMS_JAVA_TEST"),
    "JOB-SCHEDULER": ("DBMS_JOB", "DBMS_SCHEDULER"),
    "SQL-INJECTION-HELPER": ("DBMS_AW", "DBMS_SQL", "DBMS_XMLGEN", "DBMS_XMLQUERY", "DBMS_XMLSAVE",
                             "DBMS_XMLSTORE", "OWA_UTIL"),
    "DBMS-CREDENTIAL": ("DBMS_CREDENTIAL",),
    "NON-DEFAULT": ("DBMS_AQADM_SYS", "DBMS_BACKUP_RESTORE", "DBMS_FILE_TRANSFER", "DBMS_IJOB",
                    "DBMS_PDB_EXEC_SQL", "DBMS_PRVTAQIM", "DBMS_REPCAT_SQL_UTL", "DBMS_STREAMS_ADM_UTL",
                    "DBMS_STREAMS_RPC", "DBMS_SYS_SQL", "INITJVMAUX", "WWV_DBMS_SQL", "WWV_EXECUTE_IMMEDIATE"),
}


def _public_execute(d, packages):
    """EXECUTE granted to PUBLIC on the listed packages."""
    wanted = {p.upper() for p in packages}
    return [f"PUBLIC: {p['privilege']} on {p['owner']}.{p['table']}" for p in R._tab_privs(d)
            if p["grantee"].upper() == "PUBLIC" and p["privilege"] == "EXECUTE"
            and p["table"] in wanted]


def _table_priv_offenders(d, prefix=None, sensitive=False):
    unauth = R._unauthorized(d)
    out = []
    for p in R._tab_privs(d):
        if p["privilege"] != "ALL" or p["owner"].upper() != "SYS" or p["grantee"].upper() not in unauth:
            continue
        if sensitive and p["table"] in R.SENSITIVE_TABLES:
            out.append(f"{p['grantee']}: ALL on SYS.{p['table']}")
        elif prefix and p["table"].startswith(prefix):
            out.append(f"{p['grantee']}: ALL on SYS.{p['table']}")
    return out


SAMPLE_ACCOUNTS = ("BI", "HR", "IX", "OE", "PM", "SCOTT", "SH")

CHECKS: Dict[str, _Entry] = {
    "PATCHES": _new("high", lambda d: False,
                    lambda d: section(d, "ORA_VERSION").strip()[:120] or "no version",
                    "Apply the current Oracle release update and the security patches for this release.",
                    ("ORA_VERSION",)),
    "DEFAULT-PASSWORDS": _new(
        "high", lambda d: not _default_password_accounts(d),
        lambda d: "open accounts with a default password: " + _names(_default_password_accounts(d)),
        "Change the password of each listed account and lock the ones the application does not use.",
        ("ORA_DEFPWD", "ORA_USERS")),
    "SAMPLE-USERS": _new(
        "high",
        lambda d: not [u["user"].upper() for u in R._users(d) if u["user"].upper() in SAMPLE_ACCOUNTS],
        lambda d: "sample accounts: " + _names(
            u["user"] for u in R._users(d) if u["user"].upper() in SAMPLE_ACCOUNTS),
        "DROP USER <sample account>; (or lock it) after removing the sample schemas.",
        ("ORA_USERS",)),
    "EXTERNAL-AUTH": _new(
        "high",
        lambda d: not [u["user"] for u in R._users(d) if u["auth"] == "EXTERNAL"],
        lambda d: "accounts that authenticate externally: " + _names(
            u["user"] for u in R._users(d) if u["auth"] == "EXTERNAL"),
        "ALTER USER <account> IDENTIFIED BY <password>; so no account relies on OS authentication.",
        ("ORA_USERS",)),
    "DEFAULT-PROFILE": _new(
        "medium",
        lambda d: not [u["user"] for u in R._users(d)
                       if u["profile"] == "default" and u["maintained"] == "N" and u["status"] == "OPEN"],
        lambda d: "custom open accounts on the DEFAULT profile: " + _names(
            u["user"] for u in R._users(d)
            if u["profile"] == "default" and u["maintained"] == "N" and u["status"] == "OPEN"),
        "Give each account its own profile with the required limits.", ("ORA_USERS",)),
    "USER$MIG": _new(
        "medium",
        lambda d: not [r for r in R._lines(d, "ORA_TABLE_EXISTS") if r and r[0].upper() == "SYS"
                       and len(r) > 1 and r[1].upper() == "USER$MIG"],
        lambda d: "SYS.USER$MIG present: " + str(bool(
            [r for r in R._lines(d, "ORA_TABLE_EXISTS") if r and r[0].upper() == "SYS"
             and len(r) > 1 and r[1].upper() == "USER$MIG"])),
        "DROP TABLE SYS.USER$MIG; (it holds pre-11g migration data).", ("ORA_TABLE_EXISTS",)),
    "DEFAULT-PORT": _new(
        "medium", lambda d: not _default_port(d),
        lambda d: "listener.ora uses the default port 1521: " + str(_default_port(d)),
        "Give the listener a non-default port in listener.ora and in every client's tnsnames.ora.",
        ("ORA_NET",)),
    "PROXY-PRIVS": _new(
        "high", lambda d: not _proxy_privs(d),
        lambda d: "proxy accounts holding more than CONNECT/CREATE SESSION: " + _names(_proxy_privs(d)),
        "REVOKE the extra roles, privileges and object grants from the proxy accounts.",
        ("ORA_ROLE_PRIVS", "ORA_PRIVS", "ORA_TAB_PRIVS", "ORA_PROXIES")),
    "PUBLIC-DB-LINKS": _new(
        "medium",
        lambda d: not [r for r in R._lines(d, "ORA_DB_LINKS") if r and r[0].upper() == "PUBLIC"],
        lambda d: "public database links: " + _names(
            r[1] for r in R._lines(d, "ORA_DB_LINKS") if r and r[0].upper() == "PUBLIC"),
        "DROP PUBLIC DATABASE LINK <link>; and create it as a private link.", ("ORA_DB_LINKS",)),
}

def build_rules(edition) -> List[BenchmarkRule]:
    """One rule per control the edition's document carries, in its own numbering."""
    out: List[BenchmarkRule] = []
    for sec, key, manual, title in edition.CONTROLS:
        entry = _entry(key)
        severity, check, evidence, remediation, sections, unavailable = entry
        out.append(BenchmarkRule(
            id=_id(key), section=sec, title=title, severity=severity, level="L1",
            check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
            manual=manual, data_sections=list(sections), source="CIS", unavailable_fn=unavailable))
    return out


def _entry(key) -> _Entry:
    kind, _, arg = key.partition(":")
    if kind == "PARAM":
        return PARAMS[arg.upper()]
    if kind == "NET":
        return NET[arg.upper()]
    if kind == "LISTENER":
        return LISTENER[arg.upper()]
    if kind == "PROFILE":
        return PROFILES[arg.upper()]
    if kind == "CHECK":
        return CHECKS[arg.upper()]
    if kind == "PRIV":
        return _priv_entry(arg)
    if kind == "ROLE":
        return _role_entry(arg)
    if kind == "STMT":
        return _stmt_entry(arg)
    if kind == "OBJ":
        return _obj_entry(arg)
    if kind == "UNIFIED":
        option, _, option_type = arg.partition(":")
        return _unified_entry(option, option_type)
    if kind == "PUBLIC":
        return _public_entry(arg)
    if kind == "TAB":
        return _tab_entry(arg)
    if kind == "PKG":
        return _pkg_entry(arg)
    if kind == "DEFAULT-PW":
        return _default_pw_entry(arg)
    if kind == "SAMPLE":
        return _sample_entry(arg)
    raise KeyError(f"unknown control kind {key}")


def _slug(text) -> str:
    return re.sub(r"[^A-Z0-9]+", "-", text.upper()).strip("-")


def _id(key) -> str:
    kind, _, arg = key.partition(":")
    if kind == "PARAM":
        return f"ORA-PARAM-{_slug(arg)}"
    if kind == "ROLE":
        return f"ORA-ROLE-{_slug(arg)}"
    if kind == "PRIV":
        return f"ORA-PRIV-{_slug(arg)}"
    if kind == "PROFILE":
        return f"ORA-PROFILE-{_slug(arg)}"
    if kind == "STMT":
        return f"ORA-STMT-AUDIT-{_slug(arg)}"
    if kind == "OBJ":
        return f"ORA-OBJ-AUDIT-{arg.upper().replace('$', '$')}"
    if kind == "UNIFIED":
        option, _, option_type = arg.partition(":")
        return f"ORA-UNIFIED-AUDIT-{_slug(option)}"
    if kind == "LISTENER":
        return f"ORA-LISTENER-{_slug(arg)}"
    if kind == "NET":
        return f"ORA-NET-{_slug(arg)}"
    if kind == "PUBLIC":
        return f"ORA-PUBLIC-EXECUTE-{_slug(arg)}"
    if kind == "TAB":
        return f"ORA-TAB-PRIV-{_slug(arg)}"
    if kind == "PKG":
        return f"ORA-PUBLIC-EXECUTE-{_slug(arg)}"
    if kind == "DEFAULT-PW":
        return f"ORA-DEFAULT-PW-{_slug(arg)}"
    if kind == "SAMPLE":
        return f"ORA-SAMPLE-{_slug(arg)}"
    return f"ORA-{_slug(arg)}"


def _priv_entry(privilege) -> _Entry:
    name, _, grantee = privilege.partition(":")
    if name.upper() == "ANY":
        return _new("high", lambda d: not _any_holders(d),
                    lambda d: "system privileges containing ANY held by custom grantees: "
                              + _names(_any_holders(d)),
                    "REVOKE the privilege FROM <grantee>; after an impact analysis.",
                    ("ORA_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"))
    if name.upper() == "ADMIN-OPTION":
        return _new("high", lambda d: not _admin_option_holders(d),
                    lambda d: "privileges granted WITH ADMIN OPTION to custom grantees: "
                              + _names(_admin_option_holders(d)),
                    "REVOKE the privilege FROM <grantee>; and grant it without ADMIN OPTION.",
                    ("ORA_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"))
    return _new("high", lambda d: not _holders(d, name, grantee or None),
                lambda d: f"'{name}' held by: " + _names(_holders(d, name, grantee or None)),
                f"REVOKE {name} FROM <grantee>; after an impact analysis.",
                ("ORA_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"))


def _role_entry(role) -> _Entry:
    return _new("high", lambda d: not _role_holders(d, role),
                lambda d: f"'{role}' granted to: " + _names(_role_holders(d, role)),
                f"REVOKE {role} FROM <grantee>; after an impact analysis.",
                ("ORA_ROLE_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"))


def _package_public(d, package):
    """EXECUTE granted to PUBLIC on one package."""
    return [f"PUBLIC: EXECUTE on {p['owner']}.{p['table']}" for p in R._tab_privs(d)
            if p["grantee"].upper() == "PUBLIC" and p["privilege"] == "EXECUTE"
            and p["table"] == package.upper().replace("-2", "")]


def _pkg_entry(package) -> _Entry:
    return _new(
        "high", lambda d: not _package_public(d, package),
        lambda d: f"EXECUTE on {package} granted to: "
                  + (_names(_package_public(d, package)) if _package_public(d, package) else "PUBLIC: none"),
        f"REVOKE EXECUTE ON {package} FROM PUBLIC; after an impact analysis.", ("ORA_TAB_PRIVS",))


def _default_pw_accounts(d):
    """Accounts DBA_USERS_WITH_DEFPWD lists that are still open."""
    open_users = {u["user"].upper() for u in R._users(d) if u["status"].upper() == "OPEN"}
    return sorted(u[0].upper() for u in _rows(d, "ORA_DEFPWD") if u and u[0].upper() in open_users)


def _rows(d, name):
    return [r for r in R._lines(d, name) if r]


def _default_pw_entry(account) -> _Entry:
    def offenders(d):
        return [a for a in _default_pw_accounts(d) if a == account.upper()]

    def evidence(d):
        listed = account.upper() in {u.upper() for u in _default_pw_accounts(d)}
        return (f"{account}: " + ("open with a default password" if listed
                                  else "not listed as having a default password"))
    return _new("high", lambda d: not offenders(d), evidence,
                f"ALTER USER {account} IDENTIFIED BY <new password>; (or lock it if the application does "
                f"not use it).", ("ORA_DEFPWD", "ORA_USERS"))


def _sample_entry(user) -> _Entry:
    def present(d):
        return [u["user"] for u in R._users(d) if u["user"].upper() == user.upper()]

    def evidence(d):
        return f"{user}: " + ("present" if present(d) else "not present")
    return _new("high", lambda d: not present(d), evidence,
                f"DROP USER {user} CASCADE; (after removing the sample schemas).", ("ORA_USERS",))


def _default_port(d):
    return "1521" in R._net_file(d, "listener.ora")


def _proxy_privs(d):
    proxies = {p.upper() for _c, p in _proxies(d)}
    out = []
    for grantee, role, _admin in R._role_privs(d):
        if grantee.upper() in proxies and role.upper() != "CONNECT":
            out.append(f"{grantee}: role {role}")
    for grantee, privilege, _admin in R._sys_privs(d):
        if grantee.upper() in proxies and privilege.upper() != "CREATE SESSION":
            out.append(f"{grantee}: privilege {privilege}")
    for p in R._tab_privs(d):
        if p["grantee"].upper() in proxies:
            out.append(f"{p['grantee']}: {p['privilege']} on {p['owner']}.{p['table']}")
    return out


def _public_entry(family) -> _Entry:
    packages = PUBLIC_PACKAGES[family.upper()]
    return _new(
        "high", lambda d: not _public_execute(d, packages),
        lambda d: "EXECUTE granted to PUBLIC on: "
                  + (_names(_public_execute(d, packages)) if _public_execute(d, packages)
                     else f"none of {', '.join(packages)}"),
        "REVOKE EXECUTE ON <package> FROM PUBLIC; after an impact analysis (the application may rely on it).",
        ("ORA_TAB_PRIVS",))


def _tab_entry(which) -> _Entry:
    if which.upper() == "SENSITIVE":
        return _new(
            "high", lambda d: not _table_priv_offenders(d, sensitive=True),
            lambda d: "ALL on the sensitive SYS tables granted to: "
                      + _names(_table_priv_offenders(d, sensitive=True)),
            "REVOKE ALL ON SYS.<table> FROM <grantee>; (they hold password hashes and verifiers).",
            ("ORA_TAB_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"))
    prefix = "DBA_" if which.upper() == "DBA_%" else which.upper()
    return _new(
        "high", lambda d: not _table_priv_offenders(d, prefix=prefix),
        lambda d: f"ALL on SYS.{prefix}* granted to: " + _names(_table_priv_offenders(d, prefix=prefix)),
        f"REVOKE ALL ON SYS.<object> FROM <grantee>; (the data dictionary is not for application accounts).",
        ("ORA_TAB_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"))


def _stmt_entry(option) -> _Entry:
    return _new("medium", lambda d: not _stmt_audit_offenders(d, option),
                lambda d: "statement audit: " + _names(_stmt_audit_offenders(d, option)),
                f"AUDIT {option} BY ACCESS; (traditional auditing, AUDIT_TRAIL=DB).", ("ORA_STMT_AUDIT",))


def _stmt_audit_offenders(d, option):
    offenders = []
    for row in R._lines(d, "ORA_STMT_AUDIT"):
        if len(row) >= 5 and row[0].upper() == option.upper():
            if row[1].upper() == "BY ACCESS" and row[2].upper() == "BY ACCESS" \
                    and row[3] in ("-", "") and row[4] in ("-", ""):
                return []
            offenders.append(f"{row[0]} ({row[1]}/{row[2]})")
    return offenders or [f"{option} (not audited)"]


def _obj_entry(obj) -> _Entry:
    return _new("medium", lambda d: not _obj_audit(d),
                lambda d: "object audit: " + _names(_obj_audit(d)),
                "AUDIT ALL ON SYS.AUD$ BY ACCESS; (traditional auditing).", ("ORA_OBJ_AUDIT",))


def _unified_entry(option, option_type) -> _Entry:
    return _new("medium", lambda d: not _unified_offenders(d, option, option_type),
                lambda d: "unified audit: " + _names(_unified_offenders(d, option, option_type)),
                f"Create a unified audit policy for {option} and enable it for ALL USERS with SUCCESS and "
                f"FAILURE.", ("ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"))
