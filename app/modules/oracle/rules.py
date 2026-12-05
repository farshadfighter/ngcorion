"""
Oracle Database audit rules after the CIS Oracle Database Benchmark.

Sections: 1 installation, 2 instance and network settings, 3 profiles, 4
accounts and database links, 5 auditing, 6 privileges and roles.

The rule set is the 92 controls of the 19c v2.0.1 document and the 94 controls
of 23ai v1.1.0 and 26ai v1.0.0, numbered as those documents number them. A check
reads an instance parameter, a profile limit, the data dictionary, a file mode or
the network configuration files; a section the audit account could not read is
reported as not evaluated by the engine, never as compliant. A control the
document marks Manual is reported for review with the collected evidence.
"""

import re
from typing import Callable, Dict, List, Optional, Tuple

from app.modules.benchmark.rules import BenchmarkRule, section

BENCHMARK = "CIS Oracle Database Benchmark"
JSON_SECTIONS: frozenset = frozenset()

# The accounts Oracle ships. Anything else that is ORACLE_MAINTAINED is a custom
# account created through a shipped script (control 4.2).
DEFAULT_MAINTAINED = {
    "ANONYMOUS", "APPQOSSYS", "AUDSYS", "CTXSYS", "DBSFWUSER", "DBSNMP", "DIP", "DVF",
    "DVSYS", "GGSYS", "GSMADMIN_INTERNAL", "GSMCATUSER", "GSMROOTUSER", "GSMUSER",
    "LBACSYS", "MDDATA", "MDSYS", "OJVMSYS", "OLAPSYS", "ORACLE_OCM", "ORDDATA",
    "ORDPLUGINS", "ORDSYS", "OUTLN", "REMOTE_SCHEDULER_AGENT", "SI_INFORMTN_SCHEMA",
    "SYS", "SYS$UMF", "SYSBACKUP", "SYSDG", "SYSKM", "SYSRAC", "SYSTEM", "WMSYS", "XDB",
    "XS$NULL",
}

# The SYS tables whose contents (password hashes, verifiers, history) must not be
# readable by an application account (control 6.3.1 / 6.4.1).
SENSITIVE_TABLES = {
    "CDB_LOCAL_ADMINAUTH$", "DEFAULT_PWD$", "ENC$", "HISTGRM$", "HIST_HEAD$", "LINK$",
    "PDB_SYNC$", "SCHEDULER$_CREDENTIAL", "USER$", "USER_HISTORY$", "XS$VERIFIERS",
}

# The packages whose use must be audited (control 5.1.3).
CRITICAL_PACKAGES = (
    "DBMS_AW", "DBMS_CRYPTO", "DBMS_FGA", "DBMS_JAVA_TEST", "DBMS_JOB", "DBMS_LOGMNR",
    "DBMS_NETWORK_ACL_ADMIN", "DBMS_REDACT", "DBMS_REDEFINITION", "DBMS_RLS",
    "DBMS_SCHEDULER", "DBMS_SQL_TRANSLATOR", "DBMS_SYS_SQL", "DBMS_TSDP_MANAGE",
    "DBMS_TSDP_PROTECT", "DBMS_XMLGEN", "DBMS_XMLSTORE", "OWA_UTIL",
    "DBMS_OBFUSCATION_TOOLKIT",
)

# Privileges the audit does not have to cover: the ones every session uses.
AUDIT_EXEMPT = {"ALL", "SELECT", "DELETE", "INSERT", "UPDATE", "EXECUTE", "LOGON", "LOGOFF",
                "INHERIT ANY PRIVILEGES"}

AUDIT_ENTITIES = ("SYS", "SYSBACKUP", "SYSDG", "SYSKM", "SYSRAC", "PUBLIC")


# ── data access ──────────────────────────────────────────────────────────

def _lines(dump: str, name: str) -> List[List[str]]:
    out = []
    for line in section(dump, name).splitlines():
        line = line.strip()
        if not line or line == "NO_ROWS" or line.startswith(("SQL>", "Enter password", "Connected.", "ORA-")):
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
            out.append({"user": row[0], "status": row[1], "profile": row[2].lower(), "auth": row[3].upper(),
                        "tablespace": row[4] if len(row) > 4 else "-",
                        "maintained": (row[5] if len(row) > 5 else "").upper()})
    return out


def _sys_privs(dump: str) -> List[Tuple[str, str, str]]:
    return [(r[0], r[1], r[2] if len(r) > 2 else "NO") for r in _lines(dump, "ORA_PRIVS") if len(r) >= 2]


def _role_privs(dump: str) -> List[Tuple[str, str, str]]:
    return [(r[0], r[1], r[2] if len(r) > 2 else "NO") for r in _lines(dump, "ORA_ROLE_PRIVS") if len(r) >= 2]


def _role_info(dump: str) -> Dict[str, str]:
    return {r[0].upper(): (r[1] if len(r) > 1 else "").upper() for r in _lines(dump, "ORA_ROLES_INFO")}


def _unauthorized(dump: str) -> set:
    """Grantees Oracle does not maintain: the users and roles the organisation
    created, which the privilege controls have to check."""
    users = {u["user"].upper() for u in _users(dump) if u["maintained"] == "N"}
    roles = {name for name, maintained in _role_info(dump).items() if maintained == "N"}
    return users | roles


def _net_files(dump: str) -> Dict[str, str]:
    files: Dict[str, List[str]] = {}
    cur = None
    for line in section(dump, "ORA_NET").splitlines():
        if line.startswith("###FILE:"):
            cur = line[8:].strip()
            files[cur] = []
        elif cur is not None and line.strip() != "END":
            files[cur].append(line)
    return {k: "\n".join(v) for k, v in files.items()}


def _net_file(dump: str, suffix: str) -> str:
    return "\n".join(text for path, text in _net_files(dump).items() if path.endswith(suffix))


def _setting(text: str, name: str) -> Optional[str]:
    """The last value of a setting, ignoring commented lines."""
    found = None
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if "=" in clean:
            key, value = clean.split("=", 1)
            if key.strip().upper() == name.upper():
                found = value.strip().strip('"').strip("'")
    return found


def _sqlnet(dump: str, name: str) -> Optional[str]:
    return _setting(_net_file(dump, "sqlnet.ora"), name)


def _listener(dump: str, name: str) -> Optional[str]:
    return _setting(_net_file(dump, "listener.ora"), name)


def _audit_policies(dump: str) -> List[dict]:
    out = []
    for row in _lines(dump, "ORA_AUDIT_POLICIES"):
        if len(row) >= 3:
            out.append({"policy": row[0], "option": row[1], "type": row[2],
                        "schema": row[3] if len(row) > 3 else "-",
                        "object": row[4] if len(row) > 4 else "-"})
    return out


def _audit_enabled(dump: str) -> List[dict]:
    out = []
    for row in _lines(dump, "ORA_AUDIT_ENABLED"):
        if len(row) >= 5:
            out.append({"policy": row[0], "option": row[1], "entity": row[2],
                        "success": row[3], "failure": row[4]})
    return out


def _pwfile_users(dump: str) -> List[List[str]]:
    return [r for r in _lines(dump, "ORA_PWFILE_USERS") if len(r) >= 2]


def _pwfile_info(dump: str) -> List[List[str]]:
    return [r for r in _lines(dump, "ORA_PWFILE_INFO") if len(r) >= 2]


def _db_links(dump: str) -> List[dict]:
    out = []
    for row in _lines(dump, "ORA_DB_LINKS"):
        if len(row) >= 3:
            out.append({"owner": row[0], "link": row[1], "host": row[2],
                        "password": (row[3] if len(row) > 3 else "NO").upper()})
    return out


def _tab_privs(dump: str) -> List[dict]:
    out = []
    for row in _lines(dump, "ORA_TAB_PRIVS"):
        if len(row) >= 4:
            out.append({"grantee": row[0], "owner": row[1], "table": row[2].upper(), "privilege": row[3].upper()})
    return out


def _directories(dump: str) -> List[List[str]]:
    return [r for r in _lines(dump, "ORA_DIRECTORIES") if len(r) >= 2]


def _proxies(dump: str) -> List[List[str]]:
    return [r for r in _lines(dump, "ORA_PROXIES") if len(r) >= 2]


def _underscore(dump: str) -> List[List[str]]:
    return [r for r in _lines(dump, "ORA_UNDERSCORE") if r]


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
    out: Dict[str, str] = {}
    for line in section(dump, "ORA_ACCOUNT").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _yes(dump: str, name: str) -> bool:
    return (_get(dump, name) or "FALSE").upper() in ("TRUE", "YES", "ON")


def _no(dump: str, name: str) -> bool:
    return (_get(dump, name) or "FALSE").upper() in ("FALSE", "NO", "OFF")


def _version_ok(dump: str) -> bool:
    raw = section(dump, "ORA_VERSION")
    m = re.search(r"(?:Release|Version)\s+(\d+)\.", raw) or re.search(r"\b(1[89]c|2[0-9]c|1[89]|2[0-9])\b", raw)
    if not m:
        return False
    token = m.group(1)
    if token.endswith("c"):
        return int(token[:-1]) >= 19
    return int(token) >= 19


# ── profile limits ───────────────────────────────────────────────────────

def _limit(dump: str, profile: str, resource: str) -> Optional[str]:
    value = _profiles(dump).get(profile, {}).get(resource.upper())
    if value is None or value.upper() == "DEFAULT":
        value = _profiles(dump).get("default", {}).get(resource.upper())
    return value


def _all_profiles(dump: str, resource: str, ok: Callable[[str], bool]) -> bool:
    profiles = _profiles(dump)
    if not profiles:
        return False
    return all(ok(_limit(dump, name, resource) or "") for name in profiles)


def _number(value: str) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _failed_logins_ok(dump: str) -> bool:
    def ok(value):
        number = _number(value)
        return number is not None and number <= 5
    return _all_profiles(dump, "FAILED_LOGIN_ATTEMPTS", ok)


def _lock_time_ok(dump: str) -> bool:
    def ok(value):
        if value.upper() == "UNLIMITED":
            return True
        number = _number(value)
        return number is not None and number >= 1
    return _all_profiles(dump, "PASSWORD_LOCK_TIME", ok)


def _life_time_ok(dump: str) -> bool:
    def ok(value):
        number = _number(value)
        return number is not None and number <= 365
    for name in _profiles(dump):
        life = _number(_limit(dump, name, "PASSWORD_LIFE_TIME") or "")
        grace = _number(_limit(dump, name, "PASSWORD_GRACE_TIME") or "0") or 0
        if life is None or life + grace > 365:
            return False
    return bool(_profiles(dump))


def _reuse_max_unlimited(dump: str) -> bool:
    return _all_profiles(dump, "PASSWORD_REUSE_MAX", lambda v: v.upper() == "UNLIMITED")


def _verify_function(dump: str) -> bool:
    return _all_profiles(dump, "PASSWORD_VERIFY_FUNCTION",
                         lambda v: bool(v) and v.upper() not in ("NULL", "DEFAULT"))


def _rollover_ok(dump: str) -> bool:
    return _all_profiles(dump, "PASSWORD_ROLLOVER_TIME", lambda v: v.upper() in ("0", ""))


def _inactive_ok(dump: str) -> bool:
    def ok(value):
        number = _number(value)
        return number is not None and number <= 120
    return _all_profiles(dump, "INACTIVE_ACCOUNT_TIME", ok)


# ── auditing ─────────────────────────────────────────────────────────────

def _covered(dump: str, option: str, opt_type: str, entity: str = "ALL USERS",
             obj: Optional[str] = None) -> bool:
    """A policy audits this option (and object) and is enabled BY USER for the
    entity with both success and failure."""
    enabled = {(row["policy"], row["entity"].upper()) for row in _audit_enabled(dump)
               if row["option"].upper() == "BY USER" and row["success"].upper() == "YES"
               and row["failure"].upper() == "YES"}
    for policy in _audit_policies(dump):
        if policy["option"].upper() != option.upper() or policy["type"].upper() != opt_type.upper():
            continue
        if obj is not None and policy["object"].upper() != obj.upper():
            continue
        if (policy["policy"], entity.upper()) in enabled:
            return True
    return False


def _system_actions_audited(dump: str) -> bool:
    held = {priv.upper() for _g, priv, _a in _sys_privs(dump)} - AUDIT_EXEMPT
    if not held:
        return True
    return all(_covered(dump, priv, "SYSTEM PRIVILEGE") or _covered(dump, priv, "STANDARD ACTION")
               for priv in held)


def _logon_logoff_audited(dump: str) -> bool:
    return _covered(dump, "LOGON", "STANDARD ACTION") and _covered(dump, "LOGOFF", "STANDARD ACTION")


def _critical_packages_audited(dump: str) -> bool:
    return all(_covered(dump, "EXECUTE", "OBJECT ACTION", obj=name) for name in CRITICAL_PACKAGES)


def _export_audited(dump: str) -> bool:
    return _covered(dump, "EXPORT", "DATAPUMP ACTION")


def _sys_privileges_audited(dump: str) -> bool:
    return all(_covered(dump, "ALL", "STANDARD ACTION", entity=name) for name in AUDIT_ENTITIES)


# ── registration helper ──────────────────────────────────────────────────

def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False,
          rid: Optional[str] = None) -> None:
    rules.append(BenchmarkRule(
        id=rid or f"ORA-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def build_rules(edition: str = "19c") -> List[BenchmarkRule]:
    """The controls of the named document, numbered as that document numbers them."""
    if edition in LEGACY:
        from .legacy import build_rules as _legacy
        return _legacy(LEGACY[edition])
    rules: List[BenchmarkRule] = []
    P = ["ORA_PARAMS"]
    N = ["ORA_NET"]
    is19 = edition == "19c"

    def auto(sec, title, severity, check, evidence, remediation, sections, level="L1", rid=None):
        _rule(rules, sec, title, severity, check, evidence, remediation, sections, level=level, rid=rid)

    def man(sec, title, severity, guidance, evidence=None, sections=(), level="L1", rid=None):
        _rule(rules, sec, title, severity, lambda d: False,
              evidence or (lambda d: "Review on the server."), guidance, list(sections),
              level=level, manual=True, rid=rid)

    def param(sec, title, name, ok, remediation, severity="medium", level="L1"):
        """The instance parameters are numbered differently by each document, so
        their id names the parameter and the section carries the document's
        number."""
        auto(sec, title, severity, lambda d: ok(_get(d, name)),
             lambda d: f"{name} = {_get(d, name)}", remediation, P, level=level,
             rid="ORA-PARAM-" + name.upper().replace("_", "-"))

    def net(sec, title, name, ok, remediation, severity="medium", where="sqlnet"):
        getter = _sqlnet if where == "sqlnet" else _listener
        auto(sec, title, severity, lambda d: ok(getter(d, name)),
             lambda d: f"{name} = {getter(d, name)}", remediation, N)

    def priv_rule(sec, title, privileges, severity="high"):
        wanted = {p.upper() for p in privileges}

        def holders(d):
            unauth = _unauthorized(d)
            return [f"{grantee}: {priv}" for grantee, priv, _admin in _sys_privs(d)
                    if priv.upper() in wanted and grantee.upper() in unauth]

        auto(sec, title, severity, lambda d: not holders(d),
             lambda d: "unauthorized grantees: " + (", ".join(holders(d)) or "none"),
             "REVOKE <privilege> FROM <grantee>; after an impact analysis.",
             ["ORA_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"])

    def role_rule(sec, title, role, severity="high"):
        def holders(d):
            unauth = _unauthorized(d)
            return [f"{grantee}: {granted}" for grantee, granted, _admin in _role_privs(d)
                    if granted.upper() == role.upper() and grantee.upper() in unauth]

        auto(sec, title, severity, lambda d: not holders(d),
             lambda d: "unauthorized grantees: " + (", ".join(holders(d)) or "none"),
             f"REVOKE {role} FROM <grantee>; after an impact analysis.",
             ["ORA_ROLE_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"],
             rid="ORA-ROLE-" + role.upper().replace("_", "-"))

    # 1 Installation ──────────────────────────────────────────────────────
    man("1.1", "Ensure That Appropriate Version/Patches For Oracle Software Are Installed", "high",
        "Apply the current Oracle release update and the security patches for this release.",
        lambda d: section(d, "ORA_VERSION").strip()[:160] or "no version", ["ORA_VERSION"])

    # 2 Instance and network settings ─────────────────────────────────────
    def extproc_ok(d):
        listener = _net_file(d, "listener.ora").lower()
        sqlnet = _net_file(d, "sqlnet.ora").lower()
        dlls = [line.split("#", 1)[0].strip().upper()
                for line in section(d, "ORA_EXTPROC").splitlines()]
        return ("extproc" not in listener and "extproc_connection_data" not in sqlnet
                and not any(line.startswith("EXTPROC_DLLS") and "=" in line for line in dlls))

    auto("2.1.1", "Ensure 'extproc' Is Not Present In 'listener.ora'" if not is19
         else "Ensure 'extproc' Is Not Enabled", "high", extproc_ok,
         lambda d: "listener.ora mentions extproc: " + str("extproc" in _net_file(d, "listener.ora").lower()),
         "Remove the extproc entry from listener.ora and do not set EXTPROC_DLLS in extproc.ora.",
         N + ["ORA_EXTPROC"])

    def cert_ok(name, allow_absent=True):
        def check(d):
            value = _listener(d, name)
            if value is None:
                return True
            return value.upper() != "TRUE"
        return check

    net("2.1.2", "Ensure 'ACCEPT_MD5_CERTS' Is Configured Correctly", "ACCEPT_MD5_CERTS",
        cert_ok("ACCEPT_MD5_CERTS"), "Remove ACCEPT_MD5_CERTS=TRUE from listener.ora.", where="listener")
    net("2.1.3", "Ensure 'ACCEPT_SHA1_CERTS' Is Configured Correctly", "ACCEPT_SHA1_CERTS",
        cert_ok("ACCEPT_SHA1_CERTS"), "Remove ACCEPT_SHA1_CERTS=TRUE from listener.ora.", where="listener")
    net("2.1.4", "Ensure 'ALLOWED_WEAK_CERT_ALGORITHMS' Is NOT Set.",
        "ALLOWED_WEAK_CERT_ALGORITHMS", lambda v: v is None,
        "Remove ALLOWED_WEAK_CERT_ALGORITHMS from listener.ora.", where="listener")

    net("2.2.1", "Ensure 'ACCEPT_MD5_CERTS' Is NOT SET" if not is19
        else "Ensure 'ACCEPT_MD5_CERTS' Is NOT Set", "ACCEPT_MD5_CERTS",
        cert_ok("ACCEPT_MD5_CERTS"), "Remove ACCEPT_MD5_CERTS=TRUE from sqlnet.ora.")
    net("2.2.2", "Ensure 'ACCEPT_SHA1_CERTS' Is NOT Set", "ACCEPT_SHA1_CERTS",
        cert_ok("ACCEPT_SHA1_CERTS"), "Remove ACCEPT_SHA1_CERTS=TRUE from sqlnet.ora.")
    net("2.2.3", "Ensure 'ALLOWED_WEAK_CERT_ALGORITHMS' Is NOT Set", "ALLOWED_WEAK_CERT_ALGORITHMS",
        lambda v: v is None, "Remove ALLOWED_WEAK_CERT_ALGORITHMS from sqlnet.ora.")
    net("2.2.4", "Ensure 'SQLNET.ALLOWED_LOGON_VERSION_CLIENT' Is Set To 12a",
        "SQLNET.ALLOWED_LOGON_VERSION_CLIENT", lambda v: (v or "").upper() == "12A",
        "Set SQLNET.ALLOWED_LOGON_VERSION_CLIENT = 12a in sqlnet.ora.")
    net("2.2.5", "Ensure 'SQLNET.ALLOWED_LOGON_VERSION_SERVER' Is Set To 12a",
        "SQLNET.ALLOWED_LOGON_VERSION_SERVER", lambda v: (v or "").upper() == "12A",
        "Set SQLNET.ALLOWED_LOGON_VERSION_SERVER = 12a in sqlnet.ora.")
    net("2.2.6", "Ensure 'SQLNET.ENCRYPTION_CLIENT Is Set To 'REQUIRED'", "SQLNET.ENCRYPTION_CLIENT",
        lambda v: (v or "").upper() == "REQUIRED", "Set SQLNET.ENCRYPTION_CLIENT = required in sqlnet.ora.")
    net("2.2.7", "Ensure 'SQLNET.ENCRYPTION_SERVER' Is Set To 'REQUIRED'", "SQLNET.ENCRYPTION_SERVER",
        lambda v: (v or "").upper() == "REQUIRED", "Set SQLNET.ENCRYPTION_SERVER = required in sqlnet.ora.")
    net("2.2.8", "Ensure 'SQLNET.ENCRYPTION_TYPES_CLIENT' Is Set To 'AES256'",
        "SQLNET.ENCRYPTION_TYPES_CLIENT", lambda v: "AES256" in (v or "").upper().split(","),
        "Set SQLNET.ENCRYPTION_TYPES_CLIENT = AES256 in sqlnet.ora.")
    man("2.2.9", "Ensure 'SQLNET.ENCRYPTION_TYPES_SERVER' Is Set To AES256", "medium",
        "Set SQLNET.ENCRYPTION_TYPES_SERVER = AES256 in sqlnet.ora.",
        lambda d: f"SQLNET.ENCRYPTION_TYPES_SERVER = {_sqlnet(d, 'SQLNET.ENCRYPTION_TYPES_SERVER')}", N)
    net("2.2.10", "Ensure 'SQLNET.CRYPTO_CHECKSUM_CLIENT' Is Set To 'REQUIRED'",
        "SQLNET.CRYPTO_CHECKSUM_CLIENT", lambda v: (v or "").upper() == "REQUIRED",
        "Set SQLNET.CRYPTO_CHECKSUM_CLIENT = required in sqlnet.ora.")
    net("2.2.11", "Ensure 'SQLNET.CRYPTO_CHECKSUM_SERVER' Is Set To 'REQUIRED'",
        "SQLNET.CRYPTO_CHECKSUM_SERVER", lambda v: (v or "").upper() == "REQUIRED",
        "Set SQLNET.CRYPTO_CHECKSUM_SERVER = required in sqlnet.ora.")
    if not is19:
        net("2.2.12", "Ensure 'SSL_CERT_REVOCATION' Is Set To 'REQUIRED'", "SSL_CERT_REVOCATION",
            lambda v: (v or "").upper() == "REQUIRED", "Set SSL_CERT_REVOCATION = required in sqlnet.ora.")

    # 2.3 instance parameters
    param("2.3.1", "Ensure 'BACKGROUND_CORE_DUMP' Is Not Set To 'Full'", "background_core_dump",
          lambda v: (v or "LIGHT").upper() != "FULL", "Set BACKGROUND_CORE_DUMP = LIGHT (not FULL).")
    param("2.3.2", "Ensure 'SHADOW_CORE_DUMP' Is Not Set To 'Full'", "shadow_core_dump",
          lambda v: (v or "LIGHT").upper() != "FULL", "Set SHADOW_CORE_DUMP = LIGHT (not FULL).")
    if is19:
        param("2.3.3", "Ensure 'ALLOW_GROUP_ACCESS_TO_SGA' Is Set To `FALSE`", "allow_group_access_to_sga",
              lambda v: (v or "FALSE").upper() == "FALSE", "Set ALLOW_GROUP_ACCESS_TO_SGA = FALSE.")
        man("2.3.4", "Review Undocumented (Underscore) Parameters Not Set To 'DEFAULT' Values", "medium",
            "Review every underscore parameter that is not at its default value.",
            lambda d: "non-default: " + ", ".join(f"{r[0]}={r[1]}" for r in _underscore(d))[:400]
            if _underscore(d) else "none", ["ORA_UNDERSCORE"], rid="ORA-PARAM-UNDERSCORE")
        offset = 0
    else:
        param("2.3.3", "Ensure 'MLE_PROG_LANGUAGES' Is Set To 'OFF'", "mle_prog_languages",
              lambda v: (v or "OFF").upper() == "OFF", "Set MLE_PROG_LANGUAGES = OFF.")
        param("2.3.4", "Ensure 'ALLOW_GROUP_ACCESS_TO_SGA' Is Set To `FALSE`", "allow_group_access_to_sga",
              lambda v: (v or "FALSE").upper() == "FALSE", "Set ALLOW_GROUP_ACCESS_TO_SGA = FALSE.")
        man("2.3.5", "Review Undocumented (Underscore) Parameters Not Set To 'DEFAULT' Values", "medium",
            "Review every underscore parameter that is not at its default value.",
            lambda d: "non-default: " + ", ".join(f"{r[0]}={r[1]}" for r in _underscore(d))[:400]
            if _underscore(d) else "none", ["ORA_UNDERSCORE"], rid="ORA-PARAM-UNDERSCORE")
        offset = 1
    param(f"2.3.{5 + offset}", "Ensure 'OS_ROLES' Is Set To 'FALSE'", "os_roles",
          lambda v: (v or "FALSE").upper() == "FALSE", "Set OS_ROLES = FALSE.")
    param(f"2.3.{6 + offset}", "Ensure 'REMOTE_OS_ROLES' Is Set To 'FALSE'", "remote_os_roles",
          lambda v: (v or "FALSE").upper() == "FALSE", "Set REMOTE_OS_ROLES = FALSE.")
    param(f"2.3.{7 + offset}", "Ensure 'SEC_MAX_FAILED_LOGIN_ATTEMPTS' Is Set To '3' Or Less",
          "sec_max_failed_login_attempts",
          lambda v: (_number(v or "") is not None and _number(v or "") <= 3),
          "Set SEC_MAX_FAILED_LOGIN_ATTEMPTS = 3.")
    param(f"2.3.{8 + offset}", "Ensure 'SEC_PROTOCOL_ERROR_FURTHER_ACTION' Is Set To '(DROP,3)'",
          "sec_protocol_error_further_action",
          lambda v: re.sub(r"\s+", "", (v or "").upper()) in ("(DROP,3)", "DROP,3"),
          "Set SEC_PROTOCOL_ERROR_FURTHER_ACTION = (DROP,3).")
    param(f"2.3.{9 + offset}", "Ensure 'SEC_PROTOCOL_ERROR_TRACE_ACTION' Is Set To 'LOG'",
          "sec_protocol_error_trace_action", lambda v: (v or "NONE").upper() == "LOG",
          "Set SEC_PROTOCOL_ERROR_TRACE_ACTION = LOG.")
    param(f"2.3.{10 + offset}", "Ensure 'SEC_RETURN_SERVER_RELEASE_BANNER' Is Set To 'FALSE'",
          "sec_return_server_release_banner", lambda v: (v or "FALSE").upper() == "FALSE",
          "Set SEC_RETURN_SERVER_RELEASE_BANNER = FALSE.")
    param(f"2.3.{11 + offset}", "Ensure 'REMOTE_LOGIN_PASSWORDFILE' Is Set To 'NONE'",
          "remote_login_passwordfile", lambda v: (v or "NONE").upper() == "NONE",
          "Set REMOTE_LOGIN_PASSWORDFILE = NONE (EXCLUSIVE only on a Data Guard primary).")
    param(f"2.3.{12 + offset}", "Ensure 'REMOTE_LISTENER' Is Empty", "remote_listener",
          lambda v: not (v or "").strip(), "Unset REMOTE_LISTENER.")
    param(f"2.3.{13 + offset}", "Ensure 'RESOURCE_LIMIT' Is Set To 'TRUE'", "resource_limit",
          lambda v: (v or "FALSE").upper() == "TRUE", "Set RESOURCE_LIMIT = TRUE.")
    if is19:
        param("2.3.14", "Ensure 'REMOTE_OS_AUTHENT' Is Set to 'FALSE'", "remote_os_authent",
              lambda v: (v or "FALSE").upper() == "FALSE", "Set REMOTE_OS_AUTHENT = FALSE.")
        param("2.3.15", "Ensure 'SEC_CASE_SENSITIVE_LOGON' Is Set to 'TRUE'", "sec_case_sensitive_logon",
              lambda v: (v or "TRUE").upper() == "TRUE", "Set SEC_CASE_SENSITIVE_LOGON = TRUE.")

    # 3 Profiles ──────────────────────────────────────────────────────────
    auto("3.1", "Ensure 'FAILED_LOGIN_ATTEMPTS' Is Less Than Or Equal To '5'", "high",
         _failed_logins_ok, _profile_text("FAILED_LOGIN_ATTEMPTS"),
         "ALTER PROFILE <name> LIMIT FAILED_LOGIN_ATTEMPTS 5; for every profile.", ["ORA_PROFILES"])
    auto("3.2", "Ensure 'PASSWORD_LOCK_TIME' Is Greater Than Or Equal To '1'", "medium",
         _lock_time_ok, _profile_text("PASSWORD_LOCK_TIME"),
         "ALTER PROFILE <name> LIMIT PASSWORD_LOCK_TIME 1; for every profile.", ["ORA_PROFILES"])
    auto("3.3", "Ensure 'PASSWORD_LIFE_TIME + PASSWORD_GRACE_TIME' Is Less Than Or Equal To '365'",
         "medium", _life_time_ok, _profile_text("PASSWORD_LIFE_TIME"),
         "ALTER PROFILE <name> LIMIT PASSWORD_LIFE_TIME 365 PASSWORD_GRACE_TIME 0;", ["ORA_PROFILES"])
    auto("3.4", "Ensure 'PASSWORD_REUSE_MAX' Is Set To 'UNLIMITED'", "medium",
         _reuse_max_unlimited, _profile_text("PASSWORD_REUSE_MAX"),
         "ALTER PROFILE <name> LIMIT PASSWORD_REUSE_MAX UNLIMITED; for every profile.", ["ORA_PROFILES"])
    auto("3.5", "Ensure 'PASSWORD_VERIFY_FUNCTION' Is Set For All Profiles", "high",
         _verify_function, _profile_text("PASSWORD_VERIFY_FUNCTION"),
         "Create a verify function and assign it to every profile.", ["ORA_PROFILES"])
    man("3.6", "Ensure 'PASSWORD_VERIFY_FUNCTION' Is Configured Correctly", "medium",
        "Review the verify function's source against the site's password policy.",
        _profile_text("PASSWORD_VERIFY_FUNCTION"), ["ORA_PROFILES"])
    auto("3.7", "Ensure 'PASSWORD_ROLLOVER_TIME' Is set to '0'" if not is19
         else "Ensure 'PASSWORD_ROLLOVER_TIME' Is Set To '0'", "medium", _rollover_ok,
         _profile_text("PASSWORD_ROLLOVER_TIME"),
         "ALTER PROFILE <name> LIMIT PASSWORD_ROLLOVER_TIME 0;", ["ORA_PROFILES"])
    auto("3.8", "Ensure 'INACTIVE_ACCOUNT_TIME' Is Less than or Equal to '120'" if not is19
         else "Ensure 'INACTIVE_ACCOUNT_TIME' Is Less Than Or Equal To '120'", "medium", _inactive_ok,
         _profile_text("INACTIVE_ACCOUNT_TIME"),
         "ALTER PROFILE <name> LIMIT INACTIVE_ACCOUNT_TIME 120;", ["ORA_PROFILES"])

    # 4 Accounts and database links ───────────────────────────────────────
    auto("4.1", "Ensure All Default Passwords Are Changed", "high",
         lambda d: not _lines(d, "ORA_DEFPWD"),
         lambda d: "accounts with a default password: " + (", ".join(r[0] for r in _lines(d, "ORA_DEFPWD")) or "none"),
         "ALTER USER <name> IDENTIFIED BY '<new password>' (or lock the account).", ["ORA_DEFPWD"])
    def custom_maintained(d):
        return [u["user"] for u in _users(d) if u["maintained"] == "Y" and u["user"].upper() not in DEFAULT_MAINTAINED]
    auto("4.2", "Ensure No Custom 'ORACLE_MAINTAINED' Users Exist", "high",
         lambda d: not custom_maintained(d),
         lambda d: "custom ORACLE_MAINTAINED accounts: " + (", ".join(custom_maintained(d)) or "none"),
         "Recreate the account as an ordinary user (CREATE USER) so it is not ORACLE_MAINTAINED.",
         ["ORA_USERS"])
    man("4.3", "Review The Users Created Through Real Application Security", "medium",
        "Review the RAS users and their application roles in the application's schema.",
        lambda d: "accounts: " + ", ".join(u["user"] for u in _users(d))[:300], ["ORA_USERS"])
    def old_versions(d):
        out = []
        for row in _lines(d, "ORA_PASSWORD_VERSIONS"):
            if len(row) >= 2 and row[0].upper() != "SYS" and row[1].strip().upper() != "12C":
                out.append(f"{row[0]} ({row[1]})")
        return out
    auto("4.4", "Ensure Old Password Versions Are Not Used", "high",
         lambda d: not old_versions(d),
         lambda d: "accounts on an old password version: " + (", ".join(old_versions(d)) or "none"),
         "ALTER USER <name> IDENTIFIED BY '<new password>'; the new hash is 12C.", ["ORA_PASSWORD_VERSIONS"])
    auto("4.5", "Ensure The Latest Version of The Password File Is Used", "medium",
         lambda d: all(r[1].strip() == "12.2" for r in _pwfile_info(d)),
         lambda d: "password file format: " + (", ".join(r[1] for r in _pwfile_info(d)) or "not read"),
         "Recreate the password file with orapwd (format 12.2): orapwd file=orapw<SID> format=12.2.",
         ["ORA_PWFILE_INFO"])
    def pwfile_mismatch(d):
        rows = _pwfile_users(d)
        insts = {r[0] for r in rows}
        if len(insts) < 2:
            return []
        users = {r[1] for r in rows}
        return [u for u in users if {r[0] for r in rows if r[1] == u} != insts]
    auto("4.6", "Ensure That Users In Different RAC Instances Are Identical In PW Files", "medium",
         lambda d: not pwfile_mismatch(d),
         lambda d: "users missing from an instance: " + (", ".join(pwfile_mismatch(d)) or "none"),
         "Recreate the password file on the instance that is out of step.", ["ORA_PWFILE_USERS"])
    auto("4.7", "Ensure No Public Database Links Exist", "high",
         lambda d: not [link for link in _db_links(d) if link["owner"].upper() == "PUBLIC"],
         lambda d: "public links: " + (", ".join(l["link"] for l in _db_links(d)
                                                if l["owner"].upper() == "PUBLIC") or "none"),
         "DROP PUBLIC DATABASE LINK <name>;", ["ORA_DB_LINKS"])
    auto("4.8", "Ensure That Database Link Passwords Are Using The Latest Encryption", "medium",
         lambda d: not [l for l in _db_links(d) if l["password"] == "YES"],
         lambda d: "links with a password in the old column: " + (", ".join(
             l["link"] for l in _db_links(d) if l["password"] == "YES") or "none"),
         "Recreate the link so its password is stored in the encrypted column (12c and newer).",
         ["ORA_DB_LINKS"])

    # 5 Auditing ──────────────────────────────────────────────────────────
    if is19:
        auto("5.1.1", "Ensure All Auditable System Actions Commands Are Audited", "high",
             _system_actions_audited, _audit_text, "Create or enable a unified audit policy that covers "
             "every system privilege held in this database.", ["ORA_PRIVS", "ORA_AUDIT_POLICIES",
                                                               "ORA_AUDIT_ENABLED"])
        auto("5.1.2", "Ensure the 'LOGON' AND 'LOGOFF' Actions Audit Is Enabled", "high",
             _logon_logoff_audited, _audit_text, "Audit LOGON and LOGOFF for ALL USERS, success and failure.",
             ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])
        auto("5.1.3", "Ensure Critical Packages Are Audited", "medium",
             _critical_packages_audited, _audit_text, "Audit EXECUTE on the critical packages for ALL USERS.",
             ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])
        auto("5.1.4", "Ensure All Export Activities Are Audited", "medium",
             _export_audited, _audit_text, "Audit the EXPORT datapump action for ALL USERS.",
             ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])
        auto("5.1.5", "Ensure The Use Of SYS* Privileges Is Audited", "high",
             _sys_privileges_audited, _audit_text, "Audit ALL actions for SYS, SYSBACKUP, SYSDG, SYSKM, "
             "SYSRAC and PUBLIC.", ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])
    else:
        auto("5.1", "Ensure All Auditable System Actions Commands Are Audited", "high",
             _system_actions_audited, _audit_text, "Create or enable a unified audit policy that covers "
             "every system privilege held in this database.", ["ORA_PRIVS", "ORA_AUDIT_POLICIES",
                                                               "ORA_AUDIT_ENABLED"])
        auto("5.2", "Ensure the 'LOGON' AND 'LOGOFF' Actions Audit Is Enabled", "high",
             _logon_logoff_audited, _audit_text, "Audit LOGON and LOGOFF for ALL USERS, success and failure.",
             ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])
        auto("5.3", "Ensure Critical Packages Are Audited", "medium",
             _critical_packages_audited, _audit_text, "Audit EXECUTE on the critical packages for ALL USERS.",
             ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])
        auto("5.4", "Ensure All Export Activities Are Audited", "medium",
             _export_audited, _audit_text, "Audit the EXPORT datapump action for ALL USERS.",
             ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])
        auto("5.5", "Ensure The Use Of SYS* Privileges Is Audited", "high",
             _sys_privileges_audited, _audit_text, "Audit ALL actions for SYS, SYSBACKUP, SYSDG, SYSKM, "
             "SYSRAC and PUBLIC.", ["ORA_AUDIT_POLICIES", "ORA_AUDIT_ENABLED"])

    _audit_ids = {"5.1.1": "ORA-AUDIT-SYSTEM-ACTIONS", "5.1": "ORA-AUDIT-SYSTEM-ACTIONS",
                  "5.1.2": "ORA-AUDIT-LOGON-LOGOFF", "5.2": "ORA-AUDIT-LOGON-LOGOFF",
                  "5.1.3": "ORA-AUDIT-CRITICAL-PACKAGES", "5.3": "ORA-AUDIT-CRITICAL-PACKAGES",
                  "5.1.4": "ORA-AUDIT-EXPORT", "5.4": "ORA-AUDIT-EXPORT",
                  "5.1.5": "ORA-AUDIT-SYS-PRIVS", "5.5": "ORA-AUDIT-SYS-PRIVS"}
    for rule in rules:
        if rule.section in _audit_ids:
            rule.id = _audit_ids[rule.section]

    # 6 Privileges and roles ──────────────────────────────────────────────
    def any_priv_holders(d):
        unauth = _unauthorized(d)
        return [f"{grantee}: {priv}" for grantee, priv, _admin in _sys_privs(d)
                if "ANY" in priv.upper() and grantee.upper() in unauth]
    auto("6.1.1", "Ensure '%ANY%' Is Revoked from Unauthorized 'GRANTEE'" if not is19
         else "Ensure '%ANY%' Is Revoked From Unauthorized 'GRANTEE'", "high",
         lambda d: not any_priv_holders(d),
         lambda d: "unauthorized grantees: " + (", ".join(any_priv_holders(d)) or "none"),
         "REVOKE <privilege> FROM <grantee>; after an impact analysis.",
         ["ORA_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"])
    def admin_option_holders(d):
        unauth = _unauthorized(d)
        return [f"{grantee}: {priv}" for grantee, priv, admin in _sys_privs(d)
                if admin.upper() == "YES" and grantee.upper() in unauth]
    auto("6.1.2", "Ensure Admin Privileges Are Revoked from Unauthorized 'GRANTEE'" if not is19
         else "Ensure Admin Privileges Are Revoked From Unauthorized 'GRANTEE'", "high",
         lambda d: not admin_option_holders(d),
         lambda d: "unauthorized grantees with ADMIN OPTION: " + (", ".join(admin_option_holders(d)) or "none"),
         "REVOKE <privilege> FROM <grantee>; after an impact analysis.",
         ["ORA_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"])
    priv_rule("6.1.3", "Ensure 'IMPORT' And 'EXPORT' 'FULL DATABASE' Is Revoked From Unauthorized 'GRANTEE'",
              ("EXP_FULL_DATABASE", "IMP_FULL_DATABASE"))
    priv_rule("6.1.4", "Ensure 'CREATE EXTERNAL JOB' Is Revoked From Unauthorized 'GRANTEE'",
              ("CREATE EXTERNAL JOB",))
    priv_rule("6.1.5", "Ensure 'BECOME USER' Is Revoked From Unauthorized 'GRANTEE'", ("BECOME USER",))
    role_rule("6.1.6", "Ensure 'TEXT DATASTORE ACCESS' Is Revoked From Unauthorized 'GRANTEE'",
              "TEXT DATASTORE ACCESS")
    priv_rule("6.1.7", "Ensure 'CREATE', 'ALTER', And 'DROP' 'PUBLIC DATABASE LINK' Is Revoked From "
                       "Unauthorized 'GRANTEE'",
              ("CREATE PUBLIC DATABASE LINK", "ALTER PUBLIC DATABASE LINK", "DROP PUBLIC DATABASE LINK"))
    priv_rule("6.1.8", "Ensure 'LOGMINING' Is Revoked From Unauthorized 'GRANTEE'", ("LOGMINING",))
    priv_rule("6.1.9", "Ensure 'ALTER SYSTEM' Is Revoked From Unauthorized 'GRANTEE'", ("ALTER SYSTEM",))
    priv_rule("6.1.10", "Ensure 'CREATE LIBRARY' Is Revoked From Unauthorized 'GRANTEE'", ("CREATE LIBRARY",))
    def all_sys_privs(d):
        unauth = _unauthorized(d)
        return [f"{grantee}: {priv}" for grantee, priv, _admin in _sys_privs(d)
                if grantee.upper() in unauth]
    auto("6.1.11", "Ensure All `SYSTEM` Privileges Are Revoked from Unauthorized 'GRANTEE'" if not is19
         else "Ensure All `SYSTEM` Privileges Are Revoked From Unauthorized 'GRANTEE'", "high",
         lambda d: not all_sys_privs(d),
         lambda d: "unauthorized grantees with a system privilege: " + (", ".join(all_sys_privs(d)) or "none"),
         "REVOKE <privilege> FROM <grantee>; after an impact analysis.",
         ["ORA_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"])

    roles_19 = [
        ("6.2.1", "DBA"), ("6.2.2", "EXP_FULL_DATABASE"), ("6.2.3", "IMP_FULL_DATABASE"),
        ("6.2.4", "DATAPUMP_EXP_FULL_DATABASE"), ("6.2.5", "DATAPUMP_IMP_FULL_DATABASE"),
        ("6.2.6", "DV_ADMIN"), ("6.2.7", "DV_AUDIT_CLEANUP"), ("6.2.8", "OLAP_DBA"),
        ("6.2.9", "LBAC_DBA"), ("6.2.10", "JAVA_ADMIN"), ("6.2.11", "JAVASYSPRIVS"),
        ("6.2.12", "LOGSTDBY_ADMINISTRATOR"), ("6.2.13", "MAINTPLAN_APP"),
        ("6.2.14", "JAVADEBUGPRIV"), ("6.2.15", "DV_PATCH_ADMIN"), ("6.2.16", "DV_POLICY_OWNER"),
        ("6.2.17", "AUDIT_ADMIN"), ("6.2.18", "AUDIT_VIEWER"), ("6.2.19", "PDB_DBA"),
        ("6.2.20", "SELECT_CATALOG_ROLE"), ("6.2.21", "EXECUTE_CATALOG_ROLE"),
    ]
    roles_23 = [
        ("6.2.1", "DBA"), ("6.2.2", "EXP_FULL_DATABASE"), ("6.2.3", "IMP_FULL_DATABASE"),
        ("6.2.4", "DATAPUMP_EXP_FULL_DATABASE"), ("6.2.5", "DATAPUMP_IMP_FULL_DATABASE"),
        ("6.2.6", "DV_ADMIN"), ("6.2.7", "DV_AUDIT_CLEANUP"), ("6.2.8", "OLAP_DBA"),
        ("6.2.9", "LBAC_DBA"), ("6.2.10", "JAVA_ADMIN"), ("6.2.11", "JAVASYSPRIVS"),
        ("6.2.12", "LOGSTDBY_ADMINISTRATOR"), ("6.2.13", "SQL_FIREWALL_ADMIN"),
        ("6.2.14", "MAINTPLAN_APP"), ("6.2.15", "JAVADEBUGPRIV"), ("6.2.16", "DV_PATCH_ADMIN"),
        ("6.2.17", "DV_POLICY_OWNER"), ("6.2.18", "AUDIT_ADMIN"), ("6.2.19", "AUDIT_VIEWER"),
        ("6.2.20", "PDB_DBA"), ("6.2.21", "SELECT_CATALOG_ROLE"), ("6.2.22", "EXECUTE_CATALOG_ROLE"),
    ]
    for sec, role in (roles_19 if is19 else roles_23):
        role_rule(sec, f"Ensure '{role}' Is Revoked From Unauthorized 'GRANTEE'", role)

    def sensitive_all(d):
        unauth = _unauthorized(d)
        return [f"{p['grantee']}: ALL on {p['owner']}.{p['table']}" for p in _tab_privs(d)
                if p["table"] in SENSITIVE_TABLES and p["privilege"] == "ALL" and p["grantee"].upper() in unauth]
    sensitive_sec = "6.3.1" if is19 else "6.4.1"
    auto(sensitive_sec, "Ensure 'ALL' Is Revoked On 'Sensitive' Tables", "high",
         lambda d: not sensitive_all(d),
         lambda d: "unauthorized grantees: " + (", ".join(sensitive_all(d)) or "none"),
         "REVOKE ALL ON SYS.<table> FROM <grantee>;", ["ORA_TAB_PRIVS", "ORA_USERS", "ORA_ROLES_INFO"],
         rid="ORA-SENSITIVE-TABLES")
    if not is19:
        man("6.3.1", "Ensure 'CDB_SCHEMA_PRIVS' Does Not Have Unauthorized Privileges", "high",
            "Review CDB_SCHEMA_PRIVS and revoke the schema privileges no account needs.",
            rid="ORA-CDB-SCHEMA-PRIVS")
    man("6.5.1", "Ensure 'DBA_COL_PRIVS' Is Revoked from Unauthorized 'GRANTEE'" if not is19
        else "Ensure ‘DBA_COL_PRIVS’ Is Revoked from Unauthorized 'GRANTEE'", "high",
        "Review DBA_COL_PRIVS and revoke the column grants no account needs.")
    man("6.6.1", "Ensure Proxy User Privileges Are Revoked from Unauthorized 'GRANTEE'" if not is19
        else "Ensure Proxy User Privileges Are Revoked From Unauthorized 'GRANTEE'", "high",
        "ALTER USER <client> DROP PROXY <proxy>; for each proxy relationship that is not needed.",
        lambda d: "proxies: " + (", ".join(f"{r[0]} -> {r[1]}" for r in _proxies(d)) or "none"),
        ["ORA_PROXIES"])
    man("6.7.1", "Ensure Custom Java Privileges Are Revoked from Unauthorized 'GRANTEE'" if not is19
        else "Ensure Custom Java Privileges Are Revoked From Unauthorized 'GRANTEE'", "high",
        "Review DBMS_JAVA grants and revoke the custom ones.")
    man("6.8.1", "Ensure Directory Object Access Is Revoked From Unauthorized ‘GRANTEE’" if not is19
        else "Ensure Directory Object Access Is Revoked From Unauthorized ‘GRANTEE’", "medium",
        "REVOKE READ ON DIRECTORY <name> FROM <grantee>;",
        lambda d: "directories: " + (", ".join(f"{r[1]} ({r[2]})" for r in _directories(d)) or "none"),
        ["ORA_DIRECTORIES"])
    man("6.8.2", "Review Directory Objects Privileges", "medium",
        "Review the directory objects and who may read them.",
        lambda d: "directories: " + (", ".join(f"{r[1]} ({r[2]})" for r in _directories(d)) or "none"),
        ["ORA_DIRECTORIES"])
    man("6.8.3", "Review External Tables With Preprocessor", "medium",
        "Review the external tables that use a preprocessor.")
    man("6.8.4", "Review External Tables", "medium", "Review the external tables and their access.")

    rules.sort(key=lambda x: tuple(int(p) for p in x.section.split(".")))
    return rules


def _profile_text(resource: str) -> Callable[[str], str]:
    def evidence(dump: str) -> str:
        profiles = _profiles(dump)
        return "; ".join(f"{name}: {_limit(dump, name, resource) or '-'}" for name in profiles)[:300] \
            or "no profiles"
    return evidence


def _audit_text(dump: str) -> str:
    policies = _audit_policies(dump)
    enabled = _audit_enabled(dump)
    return (f"policies: {len(policies)}, enabled: "
            f"{', '.join(f'{r['policy']} {r['option']} {r['entity']}' for r in enabled[:8]) or 'none'}")[:400]


def build_rules_23() -> List[BenchmarkRule]:
    """CIS Oracle Database 23ai Benchmark v1.1.0 (94 controls)."""
    return build_rules("23ai")


def build_rules_26() -> List[BenchmarkRule]:
    """CIS Oracle Database 26ai Benchmark v1.0.0 (94 controls)."""
    return build_rules("26ai")


from app.modules.benchmark.versions import Edition  # noqa: E402

# The three documents that were loaded. 21c has no document here; it is scored
# against the 19c document and the session label says so.
EDITIONS = (
    Edition("11g", "CIS Oracle Database 11g R2 Benchmark v1.0.0", major=11, minor=2),
    Edition("12c", "CIS Oracle Database 12c Benchmark v3.0.0", major=12, minor=1),
    Edition("18c", "CIS Oracle Database 18c Benchmark v1.1.0", major=18, minor=0),
    Edition("19c", "CIS Oracle Database 19c Benchmark v2.0.1", major=19, minor=0),
    Edition("23ai", "CIS Oracle Database 23ai Benchmark v1.1.0", major=23, minor=0),
    Edition("26ai", "CIS Oracle Database 26ai Benchmark v1.0.0", major=26, minor=0),
)

# The 12c and 18c documents number their own controls; legacy.py builds them.
from .audit import cis_11g, cis_12c, cis_18c  # noqa: E402

LEGACY = {"11g": cis_11g, "12c": cis_12c, "18c": cis_18c}


def release_of(dump: str) -> tuple:
    raw = section(dump, "ORA_VERSION")
    m = re.search(r"(\d{2})ai\b", raw, re.I)
    if m:
        return (int(m.group(1)), 0, 0)
    m = re.search(r"(\d{2})c\b", raw, re.I) or re.search(r"Release\s+(\d+)\.", raw)
    return (int(m.group(1)), 0, 0) if m else (0, 0, 0)


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "ORA_VERSION")
    if raw.startswith(("NO_SQLPLUS", "CMD_ERROR", "SSH_ERROR")):
        raise ValueError("The sqlplus client did not answer on this host.")
    if not raw.strip():
        raise ValueError("Oracle could not be queried: no output from sqlplus")
    release = release_of(dump)
    if release[0] >= 26:
        return build_rules("26ai")
    if release[0] == 23:
        return build_rules("23ai")
    if release[0] >= 19:
        return build_rules("19c")
    if release[0] == 18:
        return build_rules("18c")
    if release[0] == 12:
        return build_rules("12c")
    if release[0] == 11:
        return build_rules("11g")
    raise ValueError(f"This benchmark covers Oracle Database 11g, 12c, 18c, 19c, 23ai and 26ai; the server "
                     f"reports {release[0]}.")


def benchmark_for(dump: str) -> str:
    """The document the host's own release is scored against."""
    release = release_of(dump)
    for edition, start in (("26ai", 26), ("23ai", 23), ("19c", 19), ("18c", 18), ("12c", 12), ("11g", 11)):
        if release[0] >= start:
            return next(e.label for e in EDITIONS if e.key == edition)
    return next(e.label for e in EDITIONS if e.key == "19c")


def all_rules() -> List[BenchmarkRule]:
    out: List[BenchmarkRule] = []
    seen = set()
    for edition in ("26ai", "23ai", "19c", "18c", "12c", "11g"):
        for rule in build_rules(edition):
            if rule.id not in seen:
                out.append(rule)
                seen.add(rule.id)
    return out


def describe(dump: str) -> str:
    return section(dump, "ORA_VERSION").strip().splitlines()[0][:80] if section(dump, "ORA_VERSION").strip() else "Oracle"
