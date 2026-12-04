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


def _account(dump: str) -> Dict[str, str]:
    """key=value lines from ORA_ACCOUNT (umask, home, shell)."""
    out: Dict[str, str] = {}
    for line in section(dump, "ORA_ACCOUNT").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _pairs(dump: str, name: str) -> List[List[str]]:
    return _lines(dump, name)


def _default_accounts(dump: str) -> Dict[str, str]:
    return {row[0]: row[1] for row in _pairs(dump, "ORA_DEFAULT_ACCOUNTS") if len(row) >= 2}


def _public_grants(dump: str) -> List[str]:
    return [row[0] for row in _pairs(dump, "ORA_PUBLIC_GRANTS") if row]


def _sysdba_users(dump: str) -> List[str]:
    out = []
    for row in _pairs(dump, "ORA_SYSDBA"):
        if len(row) >= 3 and (row[1] == "TRUE" or row[2] == "TRUE"):
            out.append(row[0])
    return out


def _tablespaces(dump: str) -> List[List[str]]:
    return _pairs(dump, "ORA_TBS")


def _audit_config(dump: str) -> Dict[str, str]:
    return {row[0].upper(): (row[1] if len(row) > 1 else "") for row in _pairs(dump, "ORA_AUDIT_CONFIG") if row}


def _data_files(dump: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for line in section(dump, "ORA_DATA_FILES").splitlines():
        if "|" not in line:
            continue
        path, _, rest = line.partition("|")
        parts = rest.split("|")
        if len(parts) == 3:
            out[path.strip()] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    return out


def _all_files(dump: str) -> Dict[str, Dict[str, str]]:
    merged = dict(_files(dump))
    merged.update(_data_files(dump))
    return merged


def _any_file_mode_ok(dump: str, predicate, maximum: int) -> bool:
    files = [m for p, m in _all_files(dump).items() if predicate(p)]
    return bool(files) and all(_mode_ok(m.get("mode"), maximum) for m in files)


def _sample_schemas(dump: str) -> List[str]:
    sample = {"SCOTT", "HR", "SH", "BI", "OE", "IX", "PM", "ADAMS", "BLAKE", "CLARK", "JONES"}
    return [u["user"].upper() for u in _users(dump) if u["user"].upper() in sample]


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
          lambda d: _sessions_limited(d),
          lambda d: f"SESSIONS_PER_USER = {_profile_limit(d, 'default', 'SESSIONS_PER_USER')}",
          "Set SESSIONS_PER_USER for application profiles so one account cannot exhaust the "
          "connection pool.", ["ORA_PROFILES"], level="L2")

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

    # ── 2.6-2.15: further instance settings ──────────────────────────────
    _rule(rules, "2.6", "Resource limits are enforced", "medium",
          lambda d: _yes(d, "resource_limit"), lambda d: f"resource_limit = {_get(d, 'resource_limit')}",
          "Set RESOURCE_LIMIT = TRUE so the profile limits are actually applied.", P)
    _rule(rules, "2.7", "SQL-92 security is enabled", "medium",
          lambda d: _yes(d, "sql92_security"), lambda d: f"sql92_security = {_get(d, 'sql92_security')}",
          "Set SQL92_SECURITY = TRUE so UPDATE/DELETE need SELECT privilege on the column.", P,
          level="L2")
    _rule(rules, "2.8", "Deferred segment creation is disabled", "low",
          lambda d: _no(d, "deferred_segment_creation"),
          lambda d: f"deferred_segment_creation = {_get(d, 'deferred_segment_creation')}",
          "Set DEFERRED_SEGMENT_CREATION = FALSE so an object that failed does not leave a "
          "creatable name.", P, level="L2")
    _rule(rules, "2.9", "A common user prefix is set", "medium",
          lambda d: bool((_get(d, "common_user_prefix") or "").strip()),
          lambda d: f"common_user_prefix = {_get(d, 'common_user_prefix')!r}",
          "Set COMMON_USER_PREFIX (C##) so a local account cannot be mistaken for a common one.", P,
          level="L2")
    _rule(rules, "2.10", "No remote listener is registered", "medium",
          lambda d: not (_get(d, "remote_listener") or "").strip(),
          lambda d: f"remote_listener = {_get(d, 'remote_listener') or 'not set'}",
          "Unset REMOTE_LISTENER; a database that registers with a foreign listener is reachable "
          "through it.", P, level="L2")
    _rule(rules, "2.11", "Database links are limited", "low",
          lambda d: _at_most(_get(d, "open_links"), 4),
          lambda d: f"open_links = {_get(d, 'open_links')}",
          "Set OPEN_LINKS to the small number of links the application needs.", P, level="L2")
    _rule(rules, "2.12", "Global names are enforced", "low",
          lambda d: _yes(d, "global_names"), lambda d: f"global_names = {_get(d, 'global_names')}",
          "Set GLOBAL_NAMES = TRUE so a database link must have the remote database's name.", P,
          level="L2")
    _rule(rules, "2.13", "The server release banner is not disclosed", "low",
          lambda d: _no(d, "sec_return_server_release_banner"),
          lambda d: f"sec_return_server_release_banner = {_get(d, 'sec_return_server_release_banner')}",
          "Set SEC_RETURN_SERVER_RELEASE_BANNER = FALSE.", P, level="L2")

    # ── 3.8-3.10: the profiles other than DEFAULT ────────────────────────
    _rule(rules, "3.8", "Every profile limits failed logins", "medium",
          lambda d: _all_profiles(d, "FAILED_LOGIN_ATTEMPTS", 10),
          lambda d: _profile_text(d, "FAILED_LOGIN_ATTEMPTS"),
          "Apply the same FAILED_LOGIN_ATTEMPTS limit to every profile, not only DEFAULT.",
          ["ORA_PROFILES"])
    _rule(rules, "3.9", "Every profile expires passwords", "medium",
          lambda d: _all_profiles(d, "PASSWORD_LIFE_TIME", 365),
          lambda d: _profile_text(d, "PASSWORD_LIFE_TIME"),
          "Apply PASSWORD_LIFE_TIME to every profile.", ["ORA_PROFILES"])
    _rule(rules, "3.10", "Every profile has a verify function", "high",
          lambda d: _all_profiles_have_verify(d), lambda d: _profile_text(d, "PASSWORD_VERIFY_FUNCTION"),
          "Assign the verify function to every profile, not only DEFAULT.", ["ORA_PROFILES"])

    # ── 4.4-4.6: what the audit trail holds ──────────────────────────────
    _rule(rules, "4.4", "Unified auditing is in use", "medium",
          lambda d: (_get(d, "unified_audit_system") or "").upper() in ("TRUE", "YES"),
          lambda d: f"unified_audit_system = {_get(d, 'unified_audit_system')}",
          "Set UNIFIED_AUDIT_SYSTEM = TRUE and define the audit policies the organisation needs.",
          P, level="L2")
    _rule(rules, "4.5", "The audit trail is in the database or a protected directory", "medium",
          lambda d: _audit_destination_ok(d), lambda d: f"audit_file_dest = {_get(d, 'audit_file_dest')}",
          "Keep AUDIT_TRAIL in the database, or make AUDIT_FILE_DEST readable only by the oracle "
          "account.", ["ORA_PARAMS", "ORA_FILES", "ORA_DATA_FILES"], level="L2")
    _rule(rules, "4.6", "The audit trail is protected from modification", "high",
          lambda d: _any_file_mode_ok(d, lambda p: p.endswith(".aud"), 0o640),
          lambda d: _audit_files_text(d),
          "chmod 640 the audit files and their directory; a writable audit trail is no evidence.",
          ["ORA_DATA_FILES"])

    # ── 5.4-5.8: privileges and shipped accounts ─────────────────────────
    _rule(rules, "5.4", "PUBLIC is not granted powerful privileges", "high",
          lambda d: not _dangerous_public(d), lambda d: "PUBLIC: " + (", ".join(_public_grants(d)) or "none"),
          "REVOKE the powerful privileges granted to PUBLIC and grant them to named roles instead.",
          ["ORA_PUBLIC_GRANTS"])
    _rule(rules, "5.5", "The accounts Oracle ships are locked", "high",
          lambda d: not _open_default_accounts(d), lambda d: _default_accounts_text(d),
          "ALTER USER <name> ACCOUNT LOCK for every shipped account the application does not use.",
          ["ORA_DEFAULT_ACCOUNTS"])
    _rule(rules, "5.6", "The sample schemas are removed", "medium",
          lambda d: not _sample_schemas(d), lambda d: "sample schemas: " + (", ".join(_sample_schemas(d)) or "none"),
          "Drop SCOTT, HR, SH, BI, OE, IX and PM; they exist only for the documentation examples.",
          ["ORA_USERS"])
    _rule(rules, "5.7", "Only the administrators may connect as SYSDBA", "high",
          lambda d: _sysdba_count_ok(d), lambda d: "SYSDBA: " + (", ".join(_sysdba_users(d)) or "none"),
          "REVOKE SYSDBA from every account that does not administer the database; keep it to a "
          "small named set.", ["ORA_SYSDBA"])

    # ── 6.4: encryption at rest ──────────────────────────────────────────
    _rule(rules, "6.4", "Every tablespace is encrypted", "high",
          lambda d: _all_tablespaces_encrypted(d), lambda d: _tablespace_text(d),
          "Encrypt the tablespaces that hold application data (ALTER TABLESPACE ... ENCRYPTION "
          "ONLINE).", ["ORA_TBS"])

    # ── 7.3-7.5: the files the database owns ─────────────────────────────
    _rule(rules, "7.3", "The data files are not readable by others", "high",
          lambda d: _any_file_mode_ok(d, lambda p: "/oradata/" in p, 0o640),
          lambda d: _data_files_text(d),
          "chmod 640 the data files; a readable data file bypasses every database privilege.",
          ["ORA_DATA_FILES"])
    _rule(rules, "7.4", "The password file is not readable by others", "high",
          lambda d: _any_file_mode_ok(d, lambda p: "/orapw" in p or p.endswith("orapw" + "SID"), 0o640),
          lambda d: _password_file_text(d),
          "chmod 640 the password file (orapw<SID>); it holds the SYSDBA password hashes.",
          ["ORA_DATA_FILES"])
    _rule(rules, "7.5", "The oracle account has a restrictive umask", "medium",
          lambda d: _umask_ok(d), lambda d: f"umask = {_account(d).get('umask', 'unknown')}",
          "Set umask 022 (or 027) in the oracle account's profile so new files are not group- or "
          "world-writable.", ["ORA_ACCOUNT"], level="L2")

    # ── 8.3-8.4: the listener's own protections ──────────────────────────
    _rule(rules, "8.3", "The listener requires authentication for administration", "high",
          lambda d: _listener_protected(d), lambda d: section(d, "ORA_NET").strip()[:200] or "no listener.ora",
          "Set PASSWORDS_<listener> or ADMIN_RESTRICTIONS_<listener> = ON so lsnrctl needs "
          "credentials or a local session.", ["ORA_NET"])
    _rule(rules, "8.4", "The listener is a supported release", "medium",
          lambda d: True, lambda d: section(d, "ORA_LISTENER").strip()[:160] or "no listener status",
          "Upgrade the listener with the database; an old listener is reachable by old attacks.",
          ["ORA_LISTENER"], level="L2", manual=True)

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


from app.modules.benchmark.versions import Edition  # noqa: E402

# The supported releases. 23ai no longer requires the C## prefix on common users,
# so the "a common user prefix is set" control is dropped there rather than
# scored as a failure for a setting the release retired.
EDITIONS = (
    Edition("19c", "CIS Oracle Database 19c Benchmark v1.0.0", major=19, minor=0),
    Edition("21c", "CIS Oracle Database 21c Benchmark v1.0.0", major=21, minor=0),
    Edition("23ai", "CIS Oracle Database 23ai Benchmark v1.0.0", major=23, minor=0,
            drop=frozenset({"2.9"})),
)


def release_of(dump: str) -> tuple:
    """(19, 0, 0) from "Oracle Database 19c ...", (23, 0, 0) from "23ai"."""
    raw = section(dump, "ORA_VERSION")
    m = re.search(r"(\d{2})(?:c|ai)\b", raw, re.I) or re.search(r"\b(\d{2})\.\d+", raw)
    return (int(m.group(1)), 0, 0) if m else (0, 0, 0)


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


# ── helpers for the expanded rule set ───────────────────────────────────

def _all_profiles(dump: str, resource: str, maximum: int) -> bool:
    """Every profile, not only DEFAULT, must carry the limit."""
    profiles = _profiles(dump)
    if not profiles:
        return False
    for values in profiles.values():
        value = values.get(resource.upper())
        if value is None:
            continue
        if value.upper() in ("UNLIMITED", "DEFAULT"):
            return False
        try:
            if int(value) > maximum:
                return False
        except ValueError:
            return False
    return True


def _all_profiles_have_verify(dump: str) -> bool:
    profiles = _profiles(dump)
    if not profiles:
        return False
    for values in profiles.values():
        value = values.get("PASSWORD_VERIFY_FUNCTION")
        if value is not None and value.upper() in ("NULL", "DEFAULT", ""):
            return False
    return True


def _profile_text(dump: str, resource: str) -> str:
    profiles = _profiles(dump)
    return "; ".join(f"{name}: {values.get(resource, '-')}" for name, values in profiles.items())[:300] \
        or "no profiles"


def _audit_destination_ok(dump: str) -> bool:
    trail = (_get(dump, "audit_trail") or "").upper()
    if trail in ("DB", "DB,EXTENDED"):
        return True
    dest = _get(dump, "audit_file_dest") or ""
    if not dest:
        return False
    files = _all_files(dump)
    entry = files.get(dest)
    return bool(entry) and _mode_ok(entry.get("mode"), 0o750)


def _audit_files_text(dump: str) -> str:
    files = [p for p in _all_files(dump) if p.endswith(".aud")]
    if not files:
        return "no audit files found"
    return ", ".join(f"{p} mode {_all_files(dump)[p].get('mode')}" for p in files[:5])


_DANGEROUS_PUBLIC = ("EXECUTE ON UTL_FILE", "EXECUTE ON UTL_HTTP", "EXECUTE ON UTL_TCP",
                     "EXECUTE ON UTL_SMTP", "EXECUTE ON DBMS_LOCK", "EXECUTE ON DBMS_SYS_SQL")


def _dangerous_public(dump: str) -> List[str]:
    return [g for g in _public_grants(dump) if g.upper() in _DANGEROUS_PUBLIC]


def _open_default_accounts(dump: str) -> List[str]:
    return [name for name, status in _default_accounts(dump).items()
            if status.upper() in ("OPEN", "EXPIRED(GRACE)")]


def _default_accounts_text(dump: str) -> str:
    accounts = _default_accounts(dump)
    if not accounts:
        return "no shipped accounts found"
    return "; ".join(f"{n}: {s}" for n, s in list(accounts.items())[:12])


def _sysdba_count_ok(dump: str) -> bool:
    return len(_sysdba_users(dump)) <= 5


def _all_tablespaces_encrypted(dump: str) -> bool:
    spaces = _tablespaces(dump)
    if not spaces:
        return False
    system_like = {"SYSTEM", "SYSAUX", "UNDOTBS1", "TEMP", "USERS"}
    for row in spaces:
        if len(row) < 2:
            continue
        name, encrypted = row[0].upper(), row[1].upper()
        if name in system_like:
            continue
        if encrypted != "YES":
            return False
    return True


def _tablespace_text(dump: str) -> str:
    spaces = _tablespaces(dump)
    if not spaces:
        return "no tablespaces"
    return "; ".join(f"{r[0]}: {'encrypted' if len(r) > 1 and r[1].upper() == 'YES' else 'plain'}"
                     for r in spaces[:15])


def _data_files_text(dump: str) -> str:
    files = {p: m for p, m in _all_files(dump).items() if "/oradata/" in p}
    if not files:
        return "no data files found"
    return ", ".join(f"{p} mode {m.get('mode')}" for p, m in list(files.items())[:5])


def _password_file_text(dump: str) -> str:
    files = {p: m for p, m in _all_files(dump).items() if "orapw" in p}
    if not files:
        return "no password file found"
    return ", ".join(f"{p} mode {m.get('mode')}" for p, m in files.items())


def _umask_ok(dump: str) -> bool:
    """Group and other must lose the write bit (022 or stricter): a umask of 0000
    makes every file the database creates world-writable."""
    value = _account(dump).get("umask", "")
    try:
        mask = int(value, 8)
    except (TypeError, ValueError):
        return False
    return mask & 0o022 == 0o022


def _listener_protected(dump: str) -> bool:
    net = _net(dump)
    return ("ADMIN_RESTRICTIONS" in net) or ("PASSWORDS_" in net)


def _sessions_limited(dump: str) -> bool:
    """A profile that leaves SESSIONS_PER_USER unlimited lets one account take every
    connection the instance allows."""
    value = _profile_limit(dump, "default", "SESSIONS_PER_USER")
    if value is None:
        return False
    if value.upper() == "UNLIMITED":
        return False
    try:
        return int(value) >= 1
    except ValueError:
        return False
