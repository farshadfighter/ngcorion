"""
Oracle Database audit rules after the CIS Oracle Database Benchmark.

Sections: 1 installation, 2 instance authentication, 3 profiles, 4 auditing,
5 privileges, 6 encryption, 7 file permissions, 8 the listener.

A check reads an instance parameter, a profile limit, the data dictionary, a file
mode or the process owner. A section the audit account could not read is reported
as not evaluated by the engine, never as compliant. Checks that need a decision
the dump cannot make (who may hold DBA, whether TDE is required) are manual.
"""

import re
from typing import Callable, Dict, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, section

BENCHMARK = "CIS Oracle Database Benchmark"
JSON_SECTIONS: frozenset = frozenset()


def _lines(dump: str, name: str) -> List[List[str]]:
    out = []
    for line in section(dump, name).splitlines():
        line = line.strip()
        if not line or line.startswith(("SQL>", "Enter password", "Connected.", "ORA-")):
            continue
        out.append([p.strip() for p in line.split("|")])
    return out


def _params(dump: str) -> Dict[str, str]:
    return {row[0].lower(): row[1] if len(row) > 1 else "" for row in _lines(dump, "ORA_PARAMS") if row}


def _get(dump: str, name: str) -> Optional[str]:
    return _params(dump).get(name.lower())


def _profiles(dump: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for row in _lines(dump, "ORA_PROFILES"):
        if len(row) >= 3:
            out.setdefault(row[0].lower(), {})[row[1].upper()] = row[2]
    return out


def _users(dump: str) -> List[dict]:
    out = []
    for row in _lines(dump, "ORA_USERS"):
        if len(row) >= 4:
            out.append({"user": row[0], "status": row[1], "profile": row[2].lower(), "auth": row[3].upper()})
    return out


def _admin_privs(dump: str) -> List[tuple]:
    return [(row[0], row[1]) for row in _lines(dump, "ORA_PRIVS") if len(row) >= 2]


def _roles(dump: str) -> List[tuple]:
    return [(row[0], row[1]) for row in _lines(dump, "ORA_ROLES") if len(row) >= 2]


def _files(dump: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for line in section(dump, "ORA_FILES").splitlines():
        if "|" not in line:
            continue
        path, _, rest = line.partition("|")
        parts = rest.split("|")
        if len(parts) == 3:
            out[path.strip()] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    return out


def _mode_ok(mode: Optional[str], max_mode: int) -> bool:
    try:
        return mode is not None and int(mode, 8) <= max_mode
    except (TypeError, ValueError):
        return False


def _procs(dump: str) -> List[str]:
    return [ln for ln in section(dump, "ORA_PROC").splitlines() if "|" in ln]


def _net(dump: str) -> str:
    return section(dump, "ORA_NET").upper()


def _profile_limit(dump: str, profile: str, resource: str) -> Optional[str]:
    profiles = _profiles(dump)
    value = profiles.get(profile.lower(), {}).get(resource.upper())
    if value is None:
        value = profiles.get("default", {}).get(resource.upper())
    return value


def _limit_at_most(dump: str, resource: str, maximum: int) -> bool:
    value = _profile_limit(dump, "default", resource)
    if value is None:
        return False
    if value.upper() in ("UNLIMITED", "DEFAULT"):
        return False
    try:
        return int(value) <= maximum
    except ValueError:
        return False


def _limit_at_least(dump: str, resource: str, minimum: int) -> bool:
    """A limit that must be a real number: UNLIMITED is the value the check exists
    to reject (no reuse limit, no lock time)."""
    value = _profile_limit(dump, "default", resource)
    if value is None:
        return False
    try:
        return int(value) >= minimum
    except ValueError:
        return False


def _verify_function(dump: str) -> bool:
    value = _profile_limit(dump, "default", "PASSWORD_VERIFY_FUNCTION")
    return bool(value) and value.upper() not in ("NULL", "DEFAULT", "")


def _version_ok(dump: str) -> bool:
    raw = section(dump, "ORA_VERSION")
    m = re.search(r"(?:Release|Version)\s+(\d+)\.", raw) or re.search(r"\b(1[89]c|2[0-9]c|1[89]|2[0-9])\b", raw)
    if not m:
        return False
    token = m.group(1)
    if token.endswith("c"):
        return int(token[:-1]) >= 19
    return int(token) >= 19


def _audit_on(dump: str) -> bool:
    value = (_get(dump, "audit_trail") or "NONE").upper()
    return value in ("DB", "XML", "OS", "DB,EXTENDED", "XML,EXTENDED")


def _yes(dump: str, name: str) -> bool:
    return (_get(dump, name) or "FALSE").upper() in ("TRUE", "YES", "ON")


def _no(dump: str, name: str) -> bool:
    return (_get(dump, name) or "FALSE").upper() in ("FALSE", "NO", "OFF")


def _sql_net_required(dump: str, key: str) -> bool:
    return bool(re.search(rf"^\s*{re.escape(key)}\s*=\s*required\b", _net(dump), re.M | re.I))


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"ORA-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []
    P = ["ORA_PARAMS"]

    _rule(rules, "1.1", "Oracle Database is a supported release (19c or newer)", "medium",
          _version_ok, lambda d: section(d, "ORA_VERSION").strip()[:160] or "no version",
          "Upgrade to a supported release; older releases no longer receive security patches.",
          ["ORA_VERSION"])
    _rule(rules, "1.2", "The Oracle process does not run as root", "high",
          lambda d: bool(_procs(d)) and _procs(d)[0].split("|")[0] != "root",
          lambda d: "process owner: " + (_procs(d)[0].split("|")[0] if _procs(d) else "not found"),
          "Run Oracle as the oracle account, never root.", ["ORA_PROC"])

    _rule(rules, "2.1", "Remote OS authentication is disabled", "high",
          lambda d: _no(d, "remote_os_authent"), lambda d: f"remote_os_authent = {_get(d, 'remote_os_authent')}",
          "Set REMOTE_OS_AUTHENT = FALSE.", P)
    _rule(rules, "2.2", "The password file is exclusive", "medium",
          lambda d: (_get(d, "remote_login_passwordfile") or "").upper() == "EXCLUSIVE",
          lambda d: f"remote_login_passwordfile = {_get(d, 'remote_login_passwordfile')}",
          "Set REMOTE_LOGIN_PASSWORDFILE = EXCLUSIVE so only named accounts can use SYSDBA remotely.", P)
    _rule(rules, "2.3", "O7 dictionary access is disabled", "high",
          lambda d: _no(d, "o7_dictionary_accessibility"),
          lambda d: f"o7_dictionary_accessibility = {_get(d, 'o7_dictionary_accessibility')}",
          "Set O7_DICTIONARY_ACCESSIBILITY = FALSE so ANY privileges do not reach SYS objects.", P)
    _rule(rules, "2.4", "Password comparison is case sensitive", "high",
          lambda d: _yes(d, "sec_case_sensitive_logon"),
          lambda d: f"sec_case_sensitive_logon = {_get(d, 'sec_case_sensitive_logon')}",
          "Set SEC_CASE_SENSITIVE_LOGON = TRUE.", P)
    _rule(rules, "2.5", "Repeated failed logins are limited", "medium",
          lambda d: _at_most(_get(d, "sec_max_failed_login_attempts"), 10),
          lambda d: f"sec_max_failed_login_attempts = {_get(d, 'sec_max_failed_login_attempts')}",
          "Set SEC_MAX_FAILED_LOGIN_ATTEMPTS to 10 or fewer.", P)

    _rule(rules, "3.1", "Failed login attempts are limited by the profile", "high",
          lambda d: _limit_at_most(d, "FAILED_LOGIN_ATTEMPTS", 10),
          lambda d: f"FAILED_LOGIN_ATTEMPTS = {_profile_limit(d, 'default', 'FAILED_LOGIN_ATTEMPTS')}",
          "ALTER PROFILE DEFAULT LIMIT FAILED_LOGIN_ATTEMPTS 10;", ["ORA_PROFILES"])
    _rule(rules, "3.2", "Passwords expire within a year", "medium",
          lambda d: _limit_at_most(d, "PASSWORD_LIFE_TIME", 365),
          lambda d: f"PASSWORD_LIFE_TIME = {_profile_limit(d, 'default', 'PASSWORD_LIFE_TIME')}",
          "ALTER PROFILE DEFAULT LIMIT PASSWORD_LIFE_TIME 365;", ["ORA_PROFILES"])
    _rule(rules, "3.3", "Password reuse is limited", "medium",
          lambda d: _limit_at_least(d, "PASSWORD_REUSE_MAX", 1),
          lambda d: f"PASSWORD_REUSE_MAX = {_profile_limit(d, 'default', 'PASSWORD_REUSE_MAX')}",
          "ALTER PROFILE DEFAULT LIMIT PASSWORD_REUSE_MAX 5;", ["ORA_PROFILES"])
    _rule(rules, "3.4", "An account locks after repeated failures", "medium",
          lambda d: _limit_at_least(d, "PASSWORD_LOCK_TIME", 1),
          lambda d: f"PASSWORD_LOCK_TIME = {_profile_limit(d, 'default', 'PASSWORD_LOCK_TIME')}",
          "ALTER PROFILE DEFAULT LIMIT PASSWORD_LOCK_TIME 1;", ["ORA_PROFILES"])
    _rule(rules, "3.5", "A password verify function is set", "high",
          _verify_function, lambda d: f"PASSWORD_VERIFY_FUNCTION = "
                                      f"{_profile_limit(d, 'default', 'PASSWORD_VERIFY_FUNCTION')}",
          "Create and assign a verify function (ORA12C_VERIFY_FUNCTION or the site's own).",
          ["ORA_PROFILES"])
    _rule(rules, "3.6", "Idle sessions are disconnected", "low",
          lambda d: _limit_at_most(d, "IDLE_TIME", 15),
          lambda d: f"IDLE_TIME = {_profile_limit(d, 'default', 'IDLE_TIME')}",
          "ALTER PROFILE DEFAULT LIMIT IDLE_TIME 15;", ["ORA_PROFILES"], level="L2")
    _rule(rules, "3.7", "Concurrent sessions per account are limited", "low",
          lambda d: True, lambda d: f"SESSIONS_PER_USER = {_profile_limit(d, 'default', 'SESSIONS_PER_USER')}",
          "Set SESSIONS_PER_USER for application profiles so one account cannot exhaust the "
          "connection pool.", ["ORA_PROFILES"], level="L2", manual=True)

    _rule(rules, "4.1", "Auditing is enabled", "high",
          _audit_on, lambda d: f"audit_trail = {_get(d, 'audit_trail')}",
          "Set AUDIT_TRAIL = DB (or XML/OS) and restart, or use unified auditing.", P)
    _rule(rules, "4.2", "SYS operations are audited", "medium",
          lambda d: _yes(d, "audit_sys_operations"),
          lambda d: f"audit_sys_operations = {_get(d, 'audit_sys_operations')}",
          "Set AUDIT_SYS_OPERATIONS = TRUE.", P)
    _rule(rules, "4.3", "DDL is logged", "low",
          lambda d: _yes(d, "enable_ddl_logging"),
          lambda d: f"enable_ddl_logging = {_get(d, 'enable_ddl_logging')}",
          "Set ENABLE_DDL_LOGGING = TRUE.", P, level="L2")

    _rule(rules, "5.1", "Only the administrative accounts hold DBA", "high",
          lambda d: not [g for g, r in _roles(d) if r.upper() == "DBA" and g.upper() not in ("SYS", "SYSTEM")],
          lambda d: "DBA holders: " + (", ".join(g for g, r in _roles(d) if r.upper() == "DBA") or "none"),
          "Revoke DBA from application and personal accounts; grant the specific system "
          "privileges they need.", ["ORA_ROLES"])
    _rule(rules, "5.2", "No account holds a powerful privilege with ADMIN OPTION", "medium",
          lambda d: not [p for g, p in _admin_privs(d)
                         if p.upper() in ("GRANT ANY PRIVILEGE", "GRANT ANY ROLE", "ALTER SYSTEM",
                                          "BECOME USER", "CREATE ANY JOB", "EXECUTE ANY LIBRARY")],
          lambda d: "admin-option privileges: " + (", ".join(sorted({p for _g, p in _admin_privs(d)})) or "none"),
          "Grant powerful privileges with ADMIN OPTION only where the role model requires it.",
          ["ORA_PRIVS"])
    _rule(rules, "5.3", "No account uses external OS authentication", "medium",
          lambda d: not [u for u in _users(d) if u["auth"] in ("EXTERNAL", "GLOBAL EXTERNAL")
                         and u["user"].upper() not in ("SYS", "SYSTEM")],
          lambda d: "external accounts: " + (", ".join(u["user"] for u in _users(d)
                                                       if u["auth"] in ("EXTERNAL", "GLOBAL EXTERNAL")) or "none"),
          "Use password or directory authentication instead of an OS account.", ["ORA_USERS"])

    _rule(rules, "6.1", "The TDE wallet is configured", "high",
          lambda d: "NOT CONFIGURED" not in section(d, "ORA_WALLET").upper(),
          lambda d: f"wallet = {section(d, 'ORA_WALLET').strip()[:80]}",
          "Configure the keystore (ADMINISTER KEY MANAGEMENT CREATE KEYSTORE ...) and encrypt "
          "tablespaces.", ["ORA_WALLET"])
    _rule(rules, "6.2", "The server requires network encryption", "high",
          lambda d: _sql_net_required(d, "SQLNET.ENCRYPTION_SERVER"),
          lambda d: "SQLNET.ENCRYPTION_SERVER" + (" = required" if _sql_net_required(d, "SQLNET.ENCRYPTION_SERVER")
                                                  else " not required"),
          "Set SQLNET.ENCRYPTION_SERVER = required (and the matching client setting).", ["ORA_NET"])
    _rule(rules, "6.3", "The server requires checksumming", "medium",
          lambda d: _sql_net_required(d, "SQLNET.CRYPTO_CHECKSUM_SERVER"),
          lambda d: "SQLNET.CRYPTO_CHECKSUM_SERVER" + (" = required"
                                                       if _sql_net_required(d, "SQLNET.CRYPTO_CHECKSUM_SERVER")
                                                       else " not required"),
          "Set SQLNET.CRYPTO_CHECKSUM_SERVER = required.", ["ORA_NET"], level="L2")

    _rule(rules, "7.1", "The Oracle home is not writable by others", "high",
          _home_mode_ok, lambda d: f"ORACLE_HOME mode {_home_mode(d)}",
          "chmod 750 the Oracle home; a writable binary directory is a path to code execution.",
          ["ORA_FILES"])
    _rule(rules, "7.2", "The network admin files are not readable by others", "high",
          lambda d: _network_files_ok(d),
          lambda d: _network_files_evidence(d),
          "chmod 640 listener.ora, sqlnet.ora and tnsnames.ora.", ["ORA_FILES"])

    _rule(rules, "8.1", "The listener restricts administration", "medium",
          lambda d: "ADMIN_RESTRICTIONS" in section(d, "ORA_NET").upper().replace(" ", "")
          or "ADMIN_RESTRICTIONS_LISTENER" in section(d, "ORA_LISTENER").upper().replace(" ", ""),
          lambda d: "listener admin restrictions "
                    + ("present" if "ADMIN_RESTRICTIONS" in section(d, "ORA_NET").upper().replace(" ", "")
                       else "not found"),
          "Set ADMIN_RESTRICTIONS_<listener> = ON in listener.ora and reload the listener.",
          ["ORA_NET", "ORA_LISTENER"], level="L2")
    _rule(rules, "8.2", "The listener does not accept every address", "high",
          lambda d: True, lambda d: section(d, "ORA_LISTENER").strip()[:200] or "no listener status",
          "Bind the listener to the database host's own addresses, and firewall port 1521 to the "
          "application hosts.", ["ORA_LISTENER"], manual=True)

    return rules


# ── helpers that need a file path from the dump ──────────────────────────

def _home_mode(dump: str) -> Optional[str]:
    """The first path in ORA_FILES is $ORACLE_HOME (the shell expands it in
    collection order)."""
    files = _files(dump)
    return next(iter(files.values()), {}).get("mode") if files else None


def _home_mode_ok(dump: str) -> bool:
    return _mode_ok(_home_mode(dump), 0o750)


def _network_files(dump: str) -> Dict[str, Dict[str, str]]:
    return {p: m for p, m in _files(dump).items() if p.endswith((".ora",))}


def _network_files_ok(dump: str) -> bool:
    files = _network_files(dump)
    return bool(files) and all(_mode_ok(meta.get("mode"), 0o640) for meta in files.values())


def _network_files_evidence(dump: str) -> str:
    files = _network_files(dump)
    if not files:
        return "no listener.ora / sqlnet.ora found"
    return ", ".join(f"{p} mode {m.get('mode')}" for p, m in files.items())


def _at_most(value: Optional[str], maximum: int) -> bool:
    try:
        return value is not None and int(value) <= maximum
    except ValueError:
        return False


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "ORA_VERSION")
    if raw.startswith(("NO_SQLPLUS", "CMD_ERROR", "SSH_ERROR")):
        raise ValueError("The sqlplus client did not answer on this host.")
    if not raw.strip():
        raise ValueError("Oracle could not be queried: no output from sqlplus")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return section(dump, "ORA_VERSION").strip().splitlines()[0][:80] if section(dump, "ORA_VERSION").strip() else "Oracle"
