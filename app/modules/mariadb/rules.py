"""
MariaDB audit rules after the CIS MariaDB 10.11 Benchmark v1.0.0.

Sections: 1 installation, 2 backups and TLS, 3 file permissions, 4 general
hardening, 5 privileges, 6 logging, 7 authentication, 8 transport security,
9 replication.

A check reads the global variables, the accounts, the plugin list, a file mode or
the process owner. A section that did not come back is reported as not evaluated
by the engine, never as compliant. A control the document marks Manual is
reported for review with the collected evidence and is never scored.
"""

import re
from typing import Callable, Dict, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, json_section, section

BENCHMARK = "CIS MariaDB Benchmark"
JSON_SECTIONS = frozenset({"MDB_VARS", "MDB_USERS", "MDB_PLUGINS", "MDB_DBS", "MDB_DB_PRIVS",
                           "MDB_EMPTY_PW", "MDB_ANON", "MDB_PW_LIFETIME", "MDB_ENCRYPTED"})


def _vars(dump: str) -> Dict[str, str]:
    data = json_section(dump, "MDB_VARS")
    return {str(k).lower(): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def _get(dump: str, name: str) -> Optional[str]:
    return _vars(dump).get(name.lower())


def _users(dump: str) -> List[dict]:
    data = json_section(dump, "MDB_USERS")
    return [u for u in data if isinstance(u, dict)] if isinstance(data, list) else []


def _plugins(dump: str) -> Dict[str, Dict[str, str]]:
    data = json_section(dump, "MDB_PLUGINS")
    if not isinstance(data, list):
        return {}
    return {str(p.get("name", "")).lower(): {"status": str(p.get("status", "")).upper(),
                                             "load": str(p.get("load_option", "")).upper()}
            for p in data if isinstance(p, dict)}


def _plugin_active(dump: str, name: str) -> bool:
    return (_plugins(dump).get(name) or {}).get("status") == "ACTIVE"


def _dbs(dump: str) -> List[str]:
    data = json_section(dump, "MDB_DBS")
    return [str(d) for d in data] if isinstance(data, list) else []


def _db_privs(dump: str) -> List[dict]:
    data = json_section(dump, "MDB_DB_PRIVS")
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _pw_lifetimes(dump: str) -> List[dict]:
    data = json_section(dump, "MDB_PW_LIFETIME")
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _encrypted_tables(dump: str) -> List[str]:
    data = json_section(dump, "MDB_ENCRYPTED")
    return [str(t) for t in data] if isinstance(data, list) else []


def _files(dump: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for line in section(dump, "MDB_FILES").splitlines():
        if "|" not in line:
            continue
        parts = line.split("|")
        if len(parts) < 6:
            continue
        out[parts[0].strip()] = {"path": parts[1], "owner": parts[2], "group": parts[3],
                                 "mode": parts[4], "type": parts[5]}
    return out


def _account(dump: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in section(dump, "MDB_ACCOUNT").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _procs(dump: str) -> List[str]:
    return [ln for ln in section(dump, "MDB_PROC").splitlines() if "|" in ln]


def _rows(dump: str, name: str) -> List[str]:
    return [ln.strip() for ln in section(dump, name).splitlines() if ln.strip() and ln.strip() != "END"]


# ── small judgments ──────────────────────────────────────────────────────

def _on(value: Optional[str]) -> bool:
    return (value or "").strip().upper() in ("ON", "1", "TRUE", "YES")


def _off(value: Optional[str]) -> bool:
    return (value or "").strip().upper() in ("OFF", "0", "FALSE", "NO")


def _mode_ok(mode: Optional[str], max_mode: int) -> bool:
    try:
        return mode is not None and int(mode, 8) <= max_mode
    except (TypeError, ValueError):
        return False


def _file_ok(dump: str, tag: str, max_mode: int) -> bool:
    """A file the server writes is owned by the service account and sets no
    permission bit the document's mode does not set (640 is more permissive than
    660 for a file only the group may read, so a numeric comparison is wrong). A
    file that is not in use on this host (the log is off, so it does not exist)
    does not fail the control."""
    info = _files(dump).get(tag)
    if info is None or info.get("type") == "missing":
        return True
    try:
        mode = int(str(info.get("mode")), 8)
    except (TypeError, ValueError):
        return False
    return (mode & ~max_mode) == 0 and info.get("owner") in ("mysql", "mariadb")


def _file_exact(dump: str, tag: str, allowed: set) -> Optional[bool]:
    """None when the file was not found: the caller decides whether absence is a
    failure (the plugin directory must exist; the key files must be configured)."""
    info = _files(dump).get(tag)
    if info is None or info.get("type") == "missing":
        return None
    try:
        return int(str(info.get("mode")), 8) in allowed and info.get("owner") in ("mysql", "mariadb")
    except (TypeError, ValueError):
        return False


def _file_text(dump: str, tag: str) -> str:
    info = _files(dump).get(tag)
    if info is None:
        return f"{tag}: not read"
    return f"{info.get('path')} {info.get('owner')}:{info.get('group')} {info.get('mode')}"


def _file_path(dump: str, tag: str) -> str:
    return str((_files(dump).get(tag) or {}).get("path") or "")


def _remote_users(dump: str) -> List[dict]:
    return [u for u in _users(dump) if str(u.get("host") or "") not in ("localhost", "127.0.0.1", "::1")]


def _ssl_type(dump: str) -> str:
    return "; ".join(f"{u.get('user')}@{u.get('host')}: {u.get('ssl_type') or 'NONE'}"
                     for u in _remote_users(dump))[:400] or "no remote accounts"


def _require_x509(dump: str) -> bool:
    return all(str(u.get("ssl_type") or "").upper() in ("ANY", "X509", "SPECIFIED")
               for u in _remote_users(dump))


def _require_ssl(dump: str) -> bool:
    return all(str(u.get("ssl_type") or "").upper() in ("ANY", "X509", "SPECIFIED", "SSL")
               for u in _remote_users(dump))


def _wildcard_users(dump: str) -> List[str]:
    return [f"{u.get('user')}@{u.get('host')}" for u in _users(dump)
            if str(u.get("host") or "") == "%"]


def _anonymous_users(dump: str) -> List[str]:
    return [f"{u.get('user')!r}@{u.get('host')}" for u in _users(dump) if not u.get("user")]


def _old_password_users(dump: str) -> List[str]:
    return [f"{u.get('user')}@{u.get('host')}" for u in _users(dump)
            if str(u.get("plugin") or "") == "mysql_old_password"]


def _weak_auth_users(dump: str) -> List[str]:
    """The document's own query: an account on mysql_native_password,
    mysql_old_password or no plugin fails, except the built-in root and mysql
    accounts that carry the 'invalid' placeholder password."""
    out = []
    for u in _users(dump):
        plugin = str(u.get("plugin") or "")
        user = str(u.get("user") or "")
        if plugin not in ("mysql_native_password", "mysql_old_password", ""):
            continue
        if user in ("root", "mysql") and u.get("invalid_pw"):
            continue
        out.append(f"{user}@{u.get('host')}")
    return out


def _holders(dump: str, priv: str) -> List[str]:
    return [f"{u.get('user')}@{u.get('host')}" for u in _users(dump)
            if (u.get("privs") or {}).get(priv)]


def _replication_users(dump: str) -> List[dict]:
    return [u for u in _users(dump) if (u.get("privs") or {}).get("repl_slave")]


def _version(dump: str) -> Optional[tuple]:
    m = re.match(r"(\d+)\.(\d+)", section(dump, "MDB_VERSION").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def _version_text(dump: str) -> str:
    return section(dump, "MDB_VERSION").strip().splitlines()[0][:120] if section(dump, "MDB_VERSION").strip() else "not read"


def _not_root(dump: str) -> bool:
    procs = _procs(dump)
    return bool(procs) and procs[0].split("|")[0] != "root"


def _bind_ok(dump: str) -> bool:
    if _on(_get(dump, "skip_networking")):
        return True
    value = (_get(dump, "bind_address") or "").strip()
    return value not in ("", "*", "::", "0.0.0.0")


def _tls_versions_ok(dump: str) -> bool:
    tokens = {t.strip().upper() for t in (_get(dump, "tls_version") or "").split(",") if t.strip()}
    return bool(tokens) and not tokens & {"TLSV1", "TLSV1.1"}


def _cipher_ok(dump: str) -> bool:
    value = (_get(dump, "ssl_cipher") or "").strip()
    if not value:
        return False
    weak = re.search(r"NULL|RC4|3DES|(^|[:,\s])DES|EXPORT|MD5|aNULL|eNULL", value, re.I)
    return not weak


def _local_infile_off(dump: str) -> bool:
    return _off(_get(dump, "local_infile"))


def _symlinks_off(dump: str) -> bool:
    return str(_get(dump, "have_symlink") or "").upper() == "DISABLED"


def _password_policy(dump: str) -> bool:
    if not _plugin_active(dump, "simple_password_check"):
        return False
    try:
        length = int(_get(dump, "simple_password_check_minimal_length") or 0)
    except ValueError:
        return False
    return length >= 14 and _on(_get(dump, "strict_password_validation"))


def _log_error_ok(dump: str) -> bool:
    value = (_get(dump, "log_error") or "").strip()
    return bool(value) and not value.endswith("stderr.err") and value.lower() != "stderr"


def _log_partition_ok(dump: str) -> bool:
    value = (_get(dump, "log_bin_basename") or "").strip()
    return bool(value) and not re.match(r"^(/var|/usr)(/|$)", value) and value != "/"


def _audit_logging(dump: str) -> bool:
    return _plugin_active(dump, "server_audit")


def _audit_permanent(dump: str) -> bool:
    return (_plugins(dump).get("server_audit") or {}).get("load") == "FORCE_PLUS_PERMANENT"


def _password_lifetime_ok(dump: str) -> bool:
    """The global lifetime must be at most 365; when it is 0 or unset each
    account's effective lifetime is checked, and 0 means the password never
    expires, which the document reports as a finding."""
    try:
        global_days = int(_get(dump, "default_password_lifetime") or 0)
    except ValueError:
        return False
    if global_days > 365:
        return False
    with_password = {f"{u.get('user')}@{u.get('host')}" for u in _users(dump) if u.get("has_password")}
    for row in _pw_lifetimes(dump):
        key = f"{row.get('user')}@{row.get('host')}"
        if key not in with_password:
            continue
        raw = row.get("lifetime")
        try:
            effective = int(raw) if raw not in (None, "") else global_days
        except (TypeError, ValueError):
            return False
        if effective == 0 or effective > 365:
            return False
    return True


def _secure_file_priv_ok(dump: str) -> bool:
    value = (_get(dump, "secure_file_priv") or "").strip()
    if value.upper() in ("NULL", "NONE"):
        return True
    if not value or value == "/":
        return False
    datadir = (_get(dump, "datadir") or "").rstrip("/")
    return not (datadir and (value == datadir or value.startswith(datadir + "/")))


def _encryption_on(dump: str) -> bool:
    return _plugin_active(dump, "file_key_management") and bool(_encrypted_tables(dump))


def _test_schema(dump: str) -> bool:
    return "test" not in _dbs(dump)


def _super_replication(dump: str) -> List[str]:
    return [f"{u.get('user')}@{u.get('host')}" for u in _replication_users(dump)
            if (u.get("privs") or {}).get("super")]


# ── registration helper ───────────────────────────────────────────────────

def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"MDB-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def build_rules() -> List[BenchmarkRule]:
    """The 75 controls of the CIS MariaDB 10.11 Benchmark v1.0.0, numbered as that
    document numbers them."""
    rules: List[BenchmarkRule] = []
    V = ["MDB_VARS"]

    def auto(sec, title, severity, check, evidence, remediation, sections, level="L1"):
        _rule(rules, sec, title, severity, check, evidence, remediation, sections, level=level)

    def man(sec, title, severity, guidance, evidence=None, sections=(), level="L1"):
        _rule(rules, sec, title, severity, lambda d: False,
              evidence or (lambda d: "Review on the server."), guidance, list(sections),
              level=level, manual=True)

    def var(name):
        return lambda d: f"{name} = {_get(d, name)}"

    def priv_manual(sec, title, priv, severity, level="L1"):
        man(sec, title, severity,
            f"REVOKE {priv.upper()} ON *.* FROM <account>; grant it only to the administrators.",
            lambda d: f"accounts with {priv.upper()}: " + (", ".join(_holders(d, priv)) or "none"),
            ["MDB_USERS"], level=level)

    # 1 Installation ──────────────────────────────────────────────────────
    man("1.1", "Place Databases on Non-System Partitions", "medium",
        "Move the data directory to its own volume so a full disk does not stop the system.",
        lambda d: "datadir = " + (_get(d, "datadir") or _file_path(d, "datadir")), ["MDB_VARS"])
    auto("1.2", "Use Dedicated Least Privileged Account for MariaDB Daemon/Service", "high",
         _not_root,
         lambda d: "process owner: " + (_procs(d)[0].split("|")[0] if _procs(d) else "not found"),
         "Run mariadbd as the dedicated mysql account.", ["MDB_PROC"])
    auto("1.3", "Disable MariaDB Command History", "medium",
         lambda d: not _rows(d, "MDB_HISTORY"),
         lambda d: "history files: " + (", ".join(_rows(d, "MDB_HISTORY")) or "none"),
         "Remove the client history files and set MYSQL_HISTFILE=/dev/null.", ["MDB_HISTORY"],
         level="L2")
    auto("1.4", "Verify That the MYSQL_PWD Environment Variable is Not in Use", "medium",
         lambda d: "MYSQL_PWD" not in section(d, "MDB_PROC"),
         lambda d: "MYSQL_PWD appears in the server command line"
         if "MYSQL_PWD" in section(d, "MDB_PROC") else "no command line carries MYSQL_PWD",
         "Do not start MariaDB or its jobs with MYSQL_PWD in the environment.", ["MDB_PROC"])
    auto("1.5", "Ensure Interactive Login is Disabled", "medium",
         lambda d: _account(d).get("shell", "") in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"),
         lambda d: f"mysql account shell = {_account(d).get('shell')}",
         "Set the mysql account's shell to /usr/sbin/nologin.", ["MDB_ACCOUNT"], level="L2")
    auto("1.6", "Verify That 'MYSQL_PWD' is Not Set in Users' Profiles", "medium",
         lambda d: not _rows(d, "MDB_ENV"),
         lambda d: "profile files setting MYSQL_PWD: " + (", ".join(_rows(d, "MDB_ENV")) or "none"),
         "Remove MYSQL_PWD from the shell profiles; use an option file with mode 600.", ["MDB_ENV"])
    man("1.7", "Ensure MariaDB is Run Under a Sandbox Environment", "low",
        "Run the server under a sandbox (container, systemd sandboxing or an AppArmor profile).",
        level="L2")

    # 2 Backup, hardening and TLS ─────────────────────────────────────────
    man("2.1.1", "Backup Policy in Place", "high", "Document and follow a backup policy.")
    man("2.1.2", "Verify Backups are Good", "high", "Restore a backup on a schedule and check it.")
    man("2.1.3", "Secure Backup Credentials", "high",
        "Use a dedicated backup account with an option file that only root can read.")
    man("2.1.4", "The Backups Should be Properly Secured", "high",
        "Encrypt the backups and keep them readable only by the backup account.")
    auto("2.1.5", "Point-in-Time Recovery", "medium",
         lambda d: _on(_get(d, "log_bin")) and bool(_get(d, "expire_logs_days")),
         lambda d: f"log_bin = {_get(d, 'log_bin')}, expire_logs_days = {_get(d, 'expire_logs_days')}",
         "Enable the binary log and keep enough days of it for point-in-time recovery.", V, level="L2")
    man("2.1.6", "Disaster Recovery (DR) Plan", "medium", "Keep a tested disaster recovery plan.")
    man("2.1.7", "Backup of Configuration and Related Files", "medium",
        "Include the option files and grants in the backup.")
    man("2.2", "Dedicate the Machine Running MariaDB", "medium",
        "Run the database on a host dedicated to it.")
    man("2.3", "Do Not Specify Passwords in the Command Line", "high",
        "Use an option file or a prompt, never a password on the command line.")
    man("2.4", "Do Not Reuse Usernames", "low", "Give each application its own account.")
    man("2.5", "Ensure Non-Default, Unique Cryptographic Material is in Use", "medium",
        "Generate a unique CA and certificates for this server.",
        lambda d: _file_text(d, "ssl_key"), ["MDB_FILES"])
    auto("2.6", "Ensure 'password_lifetime' is Less Than or Equal to '365'", "medium",
         _password_lifetime_ok,
         lambda d: f"default_password_lifetime = {_get(d, 'default_password_lifetime')}; accounts "
                   f"with an explicit lifetime: " + (", ".join(
                       f"{r.get('user')}@{r.get('host')}={r.get('lifetime')}"
                       for r in _pw_lifetimes(d)[:10]) or "none"),
         "SET GLOBAL default_password_lifetime = 365 (or less) and give each account a lifetime "
         "that is not 0.", V + ["MDB_PW_LIFETIME"])
    man("2.7", "Lock Out Accounts if Not Currently in Use", "medium",
        "ALTER USER <name> ACCOUNT LOCK for accounts that are not in use.",
        lambda d: "accounts: " + str(len(_users(d))), ["MDB_USERS"], level="L2")
    man("2.8", "Ensure Socket Peer-Credential Authentication is Used Appropriately", "medium",
        "Use unix_socket authentication for local administrative accounts.",
        lambda d: "plugins in use: " + ", ".join(sorted({str(u.get('plugin')) for u in _users(d)})[:8]),
        ["MDB_USERS"], level="L2")
    auto("2.9", "Ensure MariaDB is Bound to One or More Specific IP Addresses", "medium",
         _bind_ok,
         lambda d: f"bind_address = {_get(d, 'bind_address')}, "
                   f"skip_networking = {_get(d, 'skip_networking')}",
         "Set bind_address to the address the application uses, or skip_networking if nothing "
         "connects over TCP.", V, level="L2")
    auto("2.10", "Limit Accepted Transport Layer Security (TLS) Versions", "medium",
         _tls_versions_ok, var("tls_version"),
         "Set tls_version = TLSv1.2,TLSv1.3.", V, level="L2")
    auto("2.11", "Require Client-Side Certificates (X.509)", "medium",
         _require_x509, _ssl_type,
         "ALTER USER <name>@'<host>' REQUIRE X509 (or SUBJECT/ISSUER) for the accounts that connect "
         "over the network.", ["MDB_USERS"], level="L2")
    auto("2.12", "Ensure Only Approved Ciphers are Used", "medium",
         _cipher_ok, var("ssl_cipher"),
         "Set ssl_cipher to an approved list without NULL, RC4, 3DES, DES or EXPORT suites.", V,
         level="L2")

    # 3 File permissions ──────────────────────────────────────────────────
    auto("3.1", "Ensure 'datadir' Has Appropriate Permissions", "high",
         lambda d: _file_ok(d, "datadir", 0o750), lambda d: _file_text(d, "datadir"),
         "chmod 750 the data directory and make it mysql:mysql.", ["MDB_FILES"])
    auto("3.2", "Ensure 'log_bin_basename' Files Have Appropriate Permissions", "medium",
         lambda d: _file_ok(d, "binlog", 0o660), lambda d: _file_text(d, "binlog"),
         "chmod 660 the binary log files and make them mysql:mysql.", ["MDB_FILES"])
    auto("3.3", "Ensure 'log_error' Has Appropriate Permissions", "medium",
         lambda d: _file_ok(d, "error_log", 0o600), lambda d: _file_text(d, "error_log"),
         "chmod 600 the error log and make it mysql:mysql.", ["MDB_FILES"])
    auto("3.4", "Ensure 'slow_query_log' Has Appropriate Permissions", "medium",
         lambda d: _file_ok(d, "slow_log", 0o660), lambda d: _file_text(d, "slow_log"),
         "chmod 660 the slow query log and make it mysql:mysql.", ["MDB_FILES"])
    auto("3.5", "Ensure 'relay_log_basename' Files Have Appropriate Permissions", "medium",
         lambda d: _file_ok(d, "relay_log", 0o660), lambda d: _file_text(d, "relay_log"),
         "chmod 660 the relay log files and make them mysql:mysql.", ["MDB_FILES"])
    auto("3.6", "Ensure 'general_log_file' Has Appropriate Permissions", "medium",
         lambda d: _file_ok(d, "general_log", 0o600), lambda d: _file_text(d, "general_log"),
         "Turn the general log off, or chmod 600 it and make it mysql:mysql.", ["MDB_FILES"])
    auto("3.7", "Ensure SSL Key Files Have Appropriate Permissions", "high",
         lambda d: _file_ok(d, "ssl_key", 0o400), lambda d: _file_text(d, "ssl_key"),
         "chmod 400 the TLS private key and make it mysql:mysql.", ["MDB_FILES"])
    auto("3.8", "Ensure Plugin Directory Has Appropriate Permissions", "medium",
         lambda d: _file_exact(d, "plugin_dir", {0o550, 0o554}) is True,
         lambda d: _file_text(d, "plugin_dir"),
         "chmod 550 the plugin directory and make it mysql:mysql; the server must not write to it.",
         ["MDB_FILES"])
    auto("3.9", "Ensure 'server_audit_file_path' Has Appropriate Permissions", "medium",
         lambda d: _file_ok(d, "audit_file", 0o660), lambda d: _file_text(d, "audit_file"),
         "chmod 660 the server audit log and make it mysql:mysql.", ["MDB_FILES"])
    auto("3.10", "Ensure File Key Management Encryption Plugin files have appropriate permissions",
         "medium",
         lambda d: _file_exact(d, "keyfile", {0o750, 0o700, 0o600, 0o400}) is True
         and _file_exact(d, "keyfile_key", {0o750, 0o700, 0o600, 0o400}) is not False,
         lambda d: _file_text(d, "keyfile") + "; " + _file_text(d, "keyfile_key"),
         "chmod 750 the key file and the key, and make them mysql:mysql.", ["MDB_FILES"])

    # 4 General hardening ─────────────────────────────────────────────────
    man("4.1", "Ensure the Latest Security Patches are Applied", "high",
        "Upgrade to the current MariaDB minor release; minor releases carry security fixes.",
        _version_text, ["MDB_VERSION"])
    auto("4.2", "Ensure Example or Test Databases are Not Installed on Production Servers", "medium",
         _test_schema, lambda d: "schemas: " + ", ".join(_dbs(d)[:20]),
         "DROP DATABASE test; after checking that nothing uses it.", ["MDB_DBS"])
    auto("4.3", "Ensure 'allow-suspicious-udfs' is Set to 'OFF'", "medium",
         lambda d: _off(_get(d, "allow_suspicious_udfs"))
         and "allow-suspicious-udfs" not in section(d, "MDB_PROC"),
         lambda d: f"allow_suspicious_udfs = {_get(d, 'allow_suspicious_udfs')}",
         "Remove allow-suspicious-udfs from the option files and the start-up command.", V + ["MDB_PROC"],
         level="L2")
    auto("4.4", "Harden Usage for 'local_infile' on MariaDB Clients", "medium",
         _local_infile_off, var("local_infile"),
         "Set local_infile = 0 so a client cannot ask the server to read a file it controls.", V)
    auto("4.5", "Ensure mariadb is Not Started With 'skip-grant-tables'", "high",
         lambda d: not _on(_get(d, "skip_grant_tables"))
         and "skip-grant-tables" not in section(d, "MDB_CNF").lower()
         and "skip-grant-tables" not in section(d, "MDB_PROC").lower(),
         lambda d: f"skip_grant_tables = {_get(d, 'skip_grant_tables')}",
         "Remove skip-grant-tables from the option files and the start-up command.",
         V + ["MDB_CNF", "MDB_PROC"])
    auto("4.6", "Ensure Symbolic Links are Disabled", "medium",
         _symlinks_off, var("have_symlink"),
         "Set skip-symbolic-links so a database file cannot be a link outside the data directory.", V)
    auto("4.7", "Ensure the 'secure_file_priv' is Configured Correctly", "high",
         _secure_file_priv_ok, var("secure_file_priv"),
         "Set secure_file_priv to a directory only the server can write (never an empty value, / or "
         "the data directory), or to NULL to disable file import and export.", V)
    auto("4.8", "Ensure 'sql_mode' Contains 'STRICT_ALL_TABLES'", "medium",
         lambda d: "STRICT_ALL_TABLES" in (_get(d, "sql_mode") or "").upper(), var("sql_mode"),
         "Add STRICT_ALL_TABLES to sql_mode.", V, level="L2")
    auto("4.9", "Enable data-at-rest encryption in MariaDB", "medium",
         _encryption_on,
         lambda d: f"file_key_management active: {_plugin_active(d, 'file_key_management')}; "
                   f"encrypted tablespaces: {len(_encrypted_tables(d))}",
         "Load file_key_management with a key file and create the tables with ENCRYPTED=YES.", V
         + ["MDB_PLUGINS", "MDB_ENCRYPTED"], level="L2")

    # 5 Privileges (the document marks all ten Manual) ────────────────────
    man("5.1", "Ensure Only Administrative Users Have Full Database Access", "high",
        "Grant per-schema privileges instead of global ones.",
        lambda d: "accounts: " + ", ".join(f"{u.get('user')}@{u.get('host')}" for u in _users(d))[:300],
        ["MDB_USERS"])
    priv_manual("5.2", "Ensure 'FILE' is Not Granted to Non-Administrative Users", "file", "high")
    priv_manual("5.3", "Ensure 'PROCESS' is Not Granted to Non-Administrative Users", "process",
                "medium", level="L2")
    priv_manual("5.4", "Ensure 'SUPER' is Not Granted to Non-Administrative Users", "super", "high")
    priv_manual("5.5", "Ensure 'SHUTDOWN' is Not Granted to Non-Administrative Users", "shutdown",
                "high")
    priv_manual("5.6", "Ensure 'CREATE USER' is Not Granted to Non-Administrative Users",
                "create_user", "high")
    priv_manual("5.7", "Ensure 'GRANT OPTION' is Not Granted to Non-Administrative Users", "grant",
                "high")
    priv_manual("5.8", "Ensure 'REPLICATION SLAVE' is Not Granted to Non-Administrative Users",
                "repl_slave", "medium")
    man("5.9", "Ensure DML/DDL Grants are Limited to Specific Databases and Users", "high",
        "Grant DML/DDL per schema, not globally.",
        lambda d: "schema grants: " + str(len(_db_privs(d))), ["MDB_DB_PRIVS"])
    man("5.10", "Securely Define Stored Procedures and Functions DEFINER and INVOKER", "medium",
        "Use a dedicated, least-privileged definer for routines.")

    # 6 Logging ───────────────────────────────────────────────────────────
    auto("6.1", "Ensure 'log_error' is configured correctly", "medium",
         _log_error_ok, var("log_error"),
         "Set log_error to an absolute path the server can write.", V)
    auto("6.2", "Ensure Log Files are Stored on a Non-System Partition", "medium",
         _log_partition_ok, var("log_bin_basename"),
         "Set log_bin to a path outside /, /var and /usr.", V)
    auto("6.3", "Ensure 'log_warnings' is Set to '2'", "medium",
         lambda d: (_get(d, "log_warnings") or "") == "2", var("log_warnings"),
         "Set log_warnings = 2.", V, level="L2")
    auto("6.4", "Ensure Audit Logging Is Enabled", "medium",
         _audit_logging,
         lambda d: "plugins: " + ", ".join(sorted(_plugins(d))[:10]),
         "Install and enable the server_audit plugin.", ["MDB_PLUGINS"], level="L2")
    auto("6.5", "Ensure the Audit Plugin Can't be Unloaded", "medium",
         _audit_permanent,
         lambda d: f"server_audit load option = {(_plugins(d).get('server_audit') or {}).get('load')}",
         "Load server_audit with FORCE_PLUS_PERMANENT so it cannot be unloaded at run time.",
         ["MDB_PLUGINS"])
    auto("6.6", "Ensure Binary and Relay Logs are Encrypted", "medium",
         lambda d: _on(_get(d, "encrypt_binlog")), var("encrypt_binlog"),
         "Set encrypt_binlog = ON with the file key management plugin loaded.", V, level="L2")

    # 7 Authentication ────────────────────────────────────────────────────
    auto("7.1", "Disable use of the mysql_old_password plugin", "high",
         lambda d: not _old_password_users(d),
         lambda d: "accounts on mysql_old_password: " + (", ".join(_old_password_users(d)) or "none"),
         "ALTER USER <name> IDENTIFIED VIA mysql_native_password USING PASSWORD('<new>').",
         ["MDB_USERS"])
    auto("7.2", "Ensure Passwords are Not Stored in the Global Configuration", "high",
         lambda d: not re.search(r"^\s*password\s*=\s*\S", section(d, "MDB_CNF"), re.M | re.I),
         lambda d: "option files: a password value is present"
         if re.search(r"^\s*password\s*=\s*\S", section(d, "MDB_CNF"), re.M | re.I)
         else "no password value in the option files",
         "Remove password values from the option files; use a defaults file with mode 600.",
         ["MDB_CNF"])
    auto("7.3", "Ensure strong authentication is utilized for all accounts", "high",
         lambda d: not _weak_auth_users(d),
         lambda d: "accounts on a weak plugin: " + (", ".join(_weak_auth_users(d)) or "none"),
         "Move every account to unix_socket, ed25519 or another strong plugin.",
         ["MDB_USERS"])
    auto("7.4", "Ensure Password Complexity Policies are in Place", "medium",
         _password_policy,
         lambda d: f"simple_password_check active: {_plugin_active(d, 'simple_password_check')}; "
                   f"minimal_length = {_get(d, 'simple_password_check_minimal_length')}; "
                   f"strict_password_validation = {_get(d, 'strict_password_validation')}",
         "Load simple_password_check and cracklib_password_check with FORCE_PLUS_PERMANENT, set "
         "simple_password_check_minimal_length to 14 or more and strict_password_validation to ON.",
         ["MDB_PLUGINS"] + V)
    auto("7.5", "Ensure No Users Have Wildcard Hostnames", "high",
         lambda d: not _wildcard_users(d),
         lambda d: "accounts with '%': " + (", ".join(_wildcard_users(d)) or "none"),
         "Name the hosts an account connects from instead of '%'.", ["MDB_USERS"])
    auto("7.6", "Ensure No Anonymous Accounts Exist", "high",
         lambda d: not _anonymous_users(d),
         lambda d: "anonymous accounts: " + (", ".join(_anonymous_users(d)) or "none"),
         "DROP USER ''@'localhost' and every other account with an empty name.", ["MDB_USERS"])
    man("7.7", "Prevent Password Reuse", "medium",
        "Install password_reuse_check and set the history length.")

    # 8 Transport security ────────────────────────────────────────────────
    auto("8.1", "Ensure 'require_secure_transport' is Set to 'ON' and 'have_ssl' is Set to 'YES'",
         "high",
         lambda d: _on(_get(d, "require_secure_transport"))
         and str(_get(d, "have_ssl") or "").upper() == "YES",
         lambda d: f"require_secure_transport = {_get(d, 'require_secure_transport')}, "
                   f"have_ssl = {_get(d, 'have_ssl')}",
         "Configure the certificates, then SET GLOBAL require_secure_transport = ON.", V)
    auto("8.2", "Ensure 'ssl_type' is Set to 'ANY', 'X509', or 'SPECIFIED' for All Remote Users",
         "high",
         _require_ssl, _ssl_type,
         "ALTER USER <name>@'<host>' REQUIRE SSL for the accounts that connect over the network.",
         ["MDB_USERS"])
    man("8.3", "Set Maximum Connection Limits for Server and per User", "medium",
        "Set max_connections and a per-account MAX_USER_CONNECTIONS.",
        lambda d: f"max_connections = {_get(d, 'max_connections')}", V)

    # 9 Replication security ──────────────────────────────────────────────
    man("9.1", "Ensure Replication Traffic is Secured", "high",
        "Use TLS for replication (CHANGE MASTER TO ... MASTER_SSL=1).")
    auto("9.2", "Ensure 'MASTER_SSL_VERIFY_SERVER_CERT' is enabled", "medium",
         lambda d: _on(_get(d, "master_ssl_verify_server_cert")), var("master_ssl_verify_server_cert"),
         "CHANGE MASTER TO MASTER_SSL_VERIFY_SERVER_CERT = 1.", V)
    auto("9.3", "Ensure 'super_priv' is Not Set to 'Y' for Replication Users", "medium",
         lambda d: not _super_replication(d),
         lambda d: "replication users with SUPER: " + (", ".join(_super_replication(d)) or "none"),
         "REVOKE SUPER FROM the replication account; it needs only REPLICATION SLAVE.",
         ["MDB_USERS"])
    man("9.4", "Ensure only approved ciphers are used for Replication", "medium",
        "Restrict the replication TLS ciphers to the approved list.", level="L2")
    man("9.5", "Ensure mutual TLS is enabled", "high",
        "Require a client certificate from the replicas (MASTER_SSL_CA + REQUIRE X509).")

    return rules


from app.modules.benchmark.versions import Edition, release_numbers  # noqa: E402

# The two documents that were loaded: 10.6 v1.1.0 (74 controls, no 7.7) and
# 10.11 v1.0.0 (75). A release newer than the newest edition is scored against
# 10.11 and the session label says the host runs a newer release.
EDITIONS = (
    Edition("10.6", "CIS MariaDB 10.6 Benchmark v1.1.0", major=10, minor=6,
            drop=frozenset({"7.7"})),
    Edition("10.11", "CIS MariaDB 10.11 Benchmark v1.0.0", major=10, minor=11),
)


def release_of(dump: str) -> tuple:
    raw = section(dump, "MDB_VERSION").strip()
    return release_numbers(raw) if re.match(r"^\d+\.\d+", raw) else (0, 0, 0)


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "MDB_VERSION")
    if raw.startswith(("NO_MARIADB", "CMD_ERROR", "SSH_ERROR")):
        raise ValueError("The mysql client did not answer on this host.")
    if not re.match(r"\d+\.\d+", raw.strip()):
        raise ValueError(f"MariaDB could not be queried: "
                         f"{(raw or '').splitlines()[0][:200] if raw else 'no output'}")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    """Every rule the module knows, including the ones only an edition carries."""
    return build_rules()


def describe(dump: str) -> str:
    version = (section(dump, "MDB_VERSION").strip().splitlines() or ["unknown"])[0][:60]
    return f"MariaDB {version}"
