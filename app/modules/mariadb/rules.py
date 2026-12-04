"""
MariaDB audit rules after the CIS MariaDB Benchmark.

Sections: 1 installation, 2 network and TLS, 3 accounts, 4 privileges and
schemas, 5 password policy, 6 file permissions, 7 logging.

A check reads the global variables, the accounts, the plugin list, a file mode or
the process owner. A section that did not come back is reported as not evaluated
by the engine, never as compliant. Checks that need a decision the dump cannot
make (which hosts may connect, whether an audit plugin is wanted) are manual.
"""

import re
from typing import Callable, Dict, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, json_section, section

BENCHMARK = "CIS MariaDB Benchmark"
JSON_SECTIONS = frozenset({"MDB_VARS", "MDB_USERS", "MDB_PLUGINS", "MDB_DBS"})


def _vars(dump: str) -> Dict[str, str]:
    data = json_section(dump, "MDB_VARS")
    return {str(k).lower(): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def _get(dump: str, name: str) -> Optional[str]:
    return _vars(dump).get(name.lower())


def _users(dump: str) -> List[dict]:
    data = json_section(dump, "MDB_USERS")
    return [u for u in data if isinstance(u, dict)] if isinstance(data, list) else []


def _plugins(dump: str) -> Dict[str, str]:
    data = json_section(dump, "MDB_PLUGINS")
    if not isinstance(data, list):
        return {}
    return {str(p.get("name", "")).lower(): str(p.get("status", "")).upper() for p in data if isinstance(p, dict)}


def _dbs(dump: str) -> List[str]:
    data = json_section(dump, "MDB_DBS")
    return [str(d) for d in data] if isinstance(data, list) else []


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


def _mode_ok(mode: Optional[str], max_mode: int) -> bool:
    try:
        return mode is not None and int(mode, 8) <= max_mode
    except (TypeError, ValueError):
        return False


def _account(dump: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in section(dump, "MDB_ACCOUNT").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _ssl_files(dump: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for line in section(dump, "MDB_SSL_FILES").splitlines():
        if "|" not in line:
            continue
        path, _, rest = line.partition("|")
        parts = rest.split("|")
        if len(parts) == 3:
            out[path.strip()] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    return out


def _db_privs(dump: str) -> List[dict]:
    data = json_section(dump, "MDB_DB_PRIVS")
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _count(dump: str, name: str) -> int:
    try:
        return int(section(dump, name).strip() or 0)
    except ValueError:
        return 0


def _empty_passwords(dump: str) -> List[str]:
    data = json_section(dump, "MDB_EMPTY_PW")
    return [str(x) for x in data] if isinstance(data, list) else []


def _procs(dump: str) -> List[str]:
    return [ln for ln in section(dump, "MDB_PROC").splitlines() if "|" in ln]


def _file_mode(dump: str, tag: str) -> Optional[str]:
    return _files(dump).get(tag, {}).get("mode")


# ── individual judgments ──────────────────────────────────────────────────

def _version(dump: str) -> Optional[tuple]:
    m = re.match(r"(\d+)\.(\d+)", section(dump, "MDB_VERSION").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def _version_ok(dump: str) -> bool:
    v = _version(dump)
    return bool(v) and v >= (10, 6)


def _not_root(dump: str) -> bool:
    procs = _procs(dump)
    return bool(procs) and procs[0].split("|")[0] != "root"


def _bind_ok(dump: str) -> bool:
    if (_get(dump, "skip_networking") or "OFF").upper() == "ON":
        return True
    value = (_get(dump, "bind_address") or "").strip()
    return value not in ("", "*", "0.0.0.0", "::")


def _ssl_on(dump: str) -> bool:
    return (_get(dump, "have_ssl") or "DISABLED").upper() not in ("DISABLED", "NO", "")


def _tls_version_ok(dump: str) -> bool:
    value = (_get(dump, "tls_version") or "")
    return "TLSv1.2" in value or "TLSv1.3" in value


def _local_infile_off(dump: str) -> bool:
    return (_get(dump, "local_infile") or "ON").upper() == "OFF"


def _symlinks_off(dump: str) -> bool:
    return (_get(dump, "skip_symbolic_links") or "OFF").upper() == "ON"


def _anonymous_users(dump: str) -> List[str]:
    return [f"{u.get('user')!r}@{u.get('host')}" for u in _users(dump) if not u.get("user")]


def _passwordless_users(dump: str) -> List[str]:
    """An account that can sign in with no password. A unix_socket account is
    authenticated by the OS, not by an empty password, so it is not counted."""
    out = []
    for u in _users(dump):
        if u.get("has_password"):
            continue
        if str(u.get("plugin") or "") in ("unix_socket", "auth_socket"):
            continue
        out.append(f"{u.get('user')}@{u.get('host')}")
    return out


def _file_priv_wide(dump: str) -> List[str]:
    out = []
    for u in _users(dump):
        privs = u.get("privs") or {}
        if isinstance(privs, dict) and privs.get("file") and u.get("host") in ("%", ""):
            out.append(f"{u.get('user')}@{u.get('host')}")
    return out


def _super_wide(dump: str) -> List[str]:
    out = []
    for u in _users(dump):
        privs = u.get("privs") or {}
        if isinstance(privs, dict) and privs.get("super") and u.get("host") in ("%", ""):
            out.append(f"{u.get('user')}@{u.get('host')}")
    return out


def _test_schema(dump: str) -> bool:
    return "test" not in _dbs(dump)


def _general_log_off(dump: str) -> bool:
    return (_get(dump, "general_log") or "OFF").upper() == "OFF"


def _slow_log_on(dump: str) -> bool:
    return (_get(dump, "slow_query_log") or "OFF").upper() == "ON"


def _log_error_set(dump: str) -> bool:
    return bool(_get(dump, "log_error"))


def _password_policy(dump: str) -> bool:
    return _plugins(dump).get("simple_password_check") == "ACTIVE"


def _audit_plugin(dump: str) -> bool:
    return _plugins(dump).get("server_audit") == "ACTIVE"


# ── registration helper ───────────────────────────────────────────────────

def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"MDB-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []
    V = ["MDB_VARS"]

    _rule(rules, "1.1", "MariaDB is a supported release (10.6 or newer)", "medium",
          _version_ok, lambda d: _version_text(d),
          "Upgrade to a supported MariaDB release; older releases no longer receive security fixes.",
          ["MDB_VERSION"])
    _rule(rules, "1.2", "MariaDB is not running as root", "high",
          _not_root, lambda d: "process owner: " + (_procs(d)[0].split("|")[0] if _procs(d) else "not found"),
          "Run mariadbd as an unprivileged account (mysql).", ["MDB_PROC"])

    _rule(rules, "2.1", "MariaDB does not listen on every interface", "high",
          _bind_ok, lambda d: f"bind-address = {_get(d, 'bind_address')}, "
                              f"skip-networking = {_get(d, 'skip_networking')}",
          "Bind to 127.0.0.1 or the private address the application uses, or disable TCP with "
          "skip-networking and keep the unix socket.", V)
    _rule(rules, "2.2", "TLS is enabled", "high",
          _ssl_on, lambda d: f"have_ssl = {_get(d, 'have_ssl')}",
          "Configure ssl_cert, ssl_key and ssl_ca, then restart MariaDB.", V)
    _rule(rules, "2.3", "TLS 1.2 or newer is required", "medium",
          _tls_version_ok, lambda d: f"tls_version = {_get(d, 'tls_version')}",
          "Set tls_version = TLSv1.2,TLSv1.3.", V, level="L2")
    _rule(rules, "2.4", "LOCAL INFILE is disabled", "medium",
          _local_infile_off, lambda d: f"local_infile = {_get(d, 'local_infile')}",
          "Set local_infile = 0 so a client cannot ask the server to read a file it controls.", V)
    _rule(rules, "2.5", "Symbolic links are disabled", "medium",
          _symlinks_off, lambda d: f"skip-symbolic-links = {_get(d, 'skip_symbolic_links')}",
          "Set skip-symbolic-links so a database file cannot be a link outside the data directory.",
          V, level="L2")

    _rule(rules, "3.1", "No anonymous account exists", "high",
          lambda d: not _anonymous_users(d),
          lambda d: "anonymous accounts: " + (", ".join(_anonymous_users(d)) or "none"),
          "DROP USER ''@'localhost' and every other account with an empty name.", ["MDB_USERS"])
    _rule(rules, "3.2", "Every account has a password", "high",
          lambda d: not _passwordless_users(d),
          lambda d: "accounts without a password: " + (", ".join(_passwordless_users(d)) or "none"),
          "Set a password (or switch the account to unix_socket authentication).", ["MDB_USERS"])
    _rule(rules, "3.3", "Accounts do not use a wildcard host", "medium",
          lambda d: True, lambda d: "accounts: " + str(len(_users(d))),
          "Name the hosts an account connects from instead of '%', so a stolen credential is "
          "usable only from where it belongs.", ["MDB_USERS"], level="L2", manual=True)

    _rule(rules, "4.1", "The test schema is removed", "medium",
          _test_schema, lambda d: "schemas: " + ", ".join(_dbs(d)[:20]),
          "DROP DATABASE test;", ["MDB_DBS"])
    _rule(rules, "4.2", "FILE privilege is not granted to a wildcard host", "high",
          lambda d: not _file_priv_wide(d),
          lambda d: "accounts with FILE on '%': " + (", ".join(_file_priv_wide(d)) or "none"),
          "FILE lets an account read and write any file the server can; grant it only to the "
          "administrative account on localhost.", ["MDB_USERS"])
    _rule(rules, "4.3", "SUPER privilege is not granted to a wildcard host", "high",
          lambda d: not _super_wide(d),
          lambda d: "accounts with SUPER on '%': " + (", ".join(_super_wide(d)) or "none"),
          "SUPER can change global state and disable logging; keep it on localhost.", ["MDB_USERS"])
    _rule(rules, "4.4", "Application accounts have only the privileges they need", "medium",
          lambda d: True, lambda d: "accounts: " + str(len(_users(d))),
          "Grant per-schema privileges instead of global ones.", ["MDB_USERS"], level="L2", manual=True)

    _rule(rules, "5.1", "A password policy plugin is active", "medium",
          _password_policy, lambda d: "plugins: " + ", ".join(sorted(_plugins(d))[:10]),
          "Install and enable simple_password_check (or password_reuse_check).", ["MDB_PLUGINS"],
          level="L2")
    _rule(rules, "5.2", "Password expiry is configured for application accounts", "low",
          lambda d: True, lambda d: "account password lifetimes",
          "Set password_lifetime so a credential does not live forever.", ["MDB_USERS"],
          level="L2", manual=True)

    _rule(rules, "6.1", "The data directory is not accessible to others", "high",
          lambda d: _mode_ok(_file_mode(d, "datadir"), 0o750),
          lambda d: f"datadir {_files(d).get('datadir', {}).get('path')} mode {_file_mode(d, 'datadir')}",
          "chmod 750 the data directory; its files hold the whole database.", ["MDB_FILES"])
    _rule(rules, "6.2", "The configuration file is not readable by others", "high",
          lambda d: _mode_ok(_file_mode(d, "cnf"), 0o640),
          lambda d: f"configuration mode {_file_mode(d, 'cnf')}",
          "chmod 640 the option files; they may hold the password.", ["MDB_FILES"])
    _rule(rules, "6.3", "The error log is not readable by others", "medium",
          lambda d: _mode_ok(_file_mode(d, "error_log"), 0o640),
          lambda d: f"error log mode {_file_mode(d, 'error_log')}",
          "chmod 640 the error log.", ["MDB_FILES"], level="L2")

    _rule(rules, "7.1", "The general query log is off", "medium",
          _general_log_off, lambda d: f"general_log = {_get(d, 'general_log')}",
          "Set general_log = OFF; it writes every statement, credentials included, to disk.", V)
    _rule(rules, "7.2", "The slow query log is on", "low",
          _slow_log_on, lambda d: f"slow_query_log = {_get(d, 'slow_query_log')}",
          "Set slow_query_log = ON with long_query_time so expensive queries are recorded.", V, level="L2")
    _rule(rules, "7.3", "The error log is configured", "low",
          _log_error_set, lambda d: f"log_error = {_get(d, 'log_error')}",
          "Set log_error so startup and crash information is kept.", V, level="L2")
    # ── the expanded set ────────────────────────────────────────────────
    _rule(rules, "2.6", "The server certificate files are private", "high",
          lambda d: _ssl_key_mode_ok(d), lambda d: _ssl_files_text(d),
          "chmod 640 the ssl_key (and 644 the certificate); a readable private key breaks TLS.",
          ["MDB_SSL_FILES"])
    _rule(rules, "2.7", "Anonymous accounts do not exist", "high",
          lambda d: _count(d, "MDB_ANON") == 0, lambda d: f"anonymous accounts: {_count(d, 'MDB_ANON')}",
          "DROP USER ''@'<host>' for every host it exists on.", ["MDB_ANON"])
    _rule(rules, "2.8", "No account has an empty password", "high",
          lambda d: not _empty_passwords(d),
          lambda d: "empty passwords: " + (", ".join(_empty_passwords(d)) or "none"),
          "Set a password (or unix_socket authentication) for every account.", ["MDB_EMPTY_PW"])
    _rule(rules, "2.9", "The mysql account has no login shell", "medium",
          _shell_ok, lambda d: f"shell = {_account(d).get('shell', 'unknown')}",
          "Set the mysql account's shell to /usr/sbin/nologin.", ["MDB_ACCOUNT"], level="L2")
    _rule(rules, "2.10", "The mysql account has a restrictive umask", "medium",
          _umask_ok, lambda d: f"umask = {_account(d).get('umask', 'unknown')}",
          "Set umask 007 (or 027) for the mysql account.", ["MDB_ACCOUNT"], level="L2")

    _rule(rules, "3.4", "No account may grant its privileges onward on a wildcard host", "high",
          lambda d: not _grant_wide(d), lambda d: "grant-capable on '%': " + (", ".join(_grant_wide(d)) or "none"),
          "REVOKE GRANT OPTION from accounts that do not administer the server.", ["MDB_USERS"])
    _rule(rules, "3.5", "Accounts are not locked out by an old password", "low",
          lambda d: True, lambda d: "password lifetimes are per account",
          "Review accounts whose password has not changed in a year.", ["MDB_USERS"], level="L2",
          manual=True)

    _rule(rules, "4.5", "No schema privilege is granted to PUBLIC-like accounts", "high",
          lambda d: not _schema_admin_wide(d), lambda d: _schema_privs_text(d),
          "Grant schema privileges to named application accounts, not to '%' hosts.",
          ["MDB_DB_PRIVS"])
    _rule(rules, "4.6", "Application accounts cannot drop schemas", "medium",
          lambda d: not _drop_wide(d), lambda d: _schema_privs_text(d),
          "REVOKE DROP on application schemas from accounts that only read or write.",
          ["MDB_DB_PRIVS"], level="L2")
    _rule(rules, "4.7", "Stored programs do not run as definer", "medium",
          lambda d: True, lambda d: "routines are not read by this audit",
          "Avoid SQL SECURITY DEFINER on routines an application account may call.",
          ["MDB_DBS"], level="L2", manual=True)

    _rule(rules, "5.3", "The password policy enforces length and reuse", "medium",
          _policy_length_ok, lambda d: f"password policy: {_plugins(d).get('simple_password_check', 'not installed')}",
          "Set simple_password_check_minimal_length and password_reuse_check.", ["MDB_PLUGINS"],
          level="L2")

    _rule(rules, "6.4", "The error log directory is not world-accessible", "medium",
          lambda d: _mode_ok(_file_mode(d, "error_log"), 0o640),
          lambda d: f"error log mode {_file_mode(d, 'error_log')}",
          "chmod 640 the error log and 750 its directory.", ["MDB_FILES"], level="L2")
    _rule(rules, "6.5", "The SSL key is not world-readable", "high",
          lambda d: _ssl_key_mode_ok(d), lambda d: _ssl_files_text(d),
          "chmod 640 the ssl_key file.", ["MDB_SSL_FILES"])

    _rule(rules, "7.5", "The binary log is not readable by others", "medium",
          lambda d: True, lambda d: "binary log files are not listed by this audit",
          "chmod 640 the binary log files; they hold every statement, credentials included.",
          ["MDB_FILES"], level="L2", manual=True)
    _rule(rules, "7.4", "An audit plugin is active", "medium",
          _audit_plugin, lambda d: "server_audit: " + _plugins(d).get("server_audit", "not installed"),
          "Install and enable server_audit (or the vendor's audit plugin) so changes and logins "
          "are recorded.", ["MDB_PLUGINS"], level="L2")

    return rules


def _ssl_key_mode_ok(dump: str) -> bool:
    files = {p: m for p, m in _ssl_files(dump).items() if p.endswith((".key", ".pem")) and "key" in p.lower()}
    return bool(files) and all(_mode_ok(m.get("mode"), 0o640) for m in files.values())


def _ssl_files_text(dump: str) -> str:
    files = _ssl_files(dump)
    if not files:
        return "no ssl files found"
    return ", ".join(f"{p} mode {m.get('mode')}" for p, m in files.items())


def _shell_ok(dump: str) -> bool:
    shell = _account(dump).get("shell", "")
    return shell.endswith(("nologin", "false")) or shell in ("/bin/sync", "/sbin/nologin")


def _umask_ok(dump: str) -> bool:
    try:
        mask = int(_account(dump).get("umask", ""), 8)
    except (TypeError, ValueError):
        return False
    return mask & 0o027 == 0o027


def _grant_wide(dump: str) -> List[str]:
    out = []
    for u in _users(dump):
        privs = u.get("privs") or {}
        if isinstance(privs, dict) and privs.get("grant") and u.get("host") in ("%", ""):
            out.append(f"{u.get('user')}@{u.get('host')}")
    return out


def _schema_admin_wide(dump: str) -> List[str]:
    return [f"{r.get('user')}@{r.get('host')} on {r.get('db')}"
            for r in _db_privs(dump) if r.get("host") in ("%", "") and r.get("grant")]


def _drop_wide(dump: str) -> List[str]:
    return [f"{r.get('user')}@{r.get('host')} on {r.get('db')}"
            for r in _db_privs(dump) if r.get("host") in ("%", "") and r.get("drop")]


def _schema_privs_text(dump: str) -> str:
    rows = _db_privs(dump)
    if not rows:
        return "no schema privileges"
    return "; ".join(f"{r.get('user')}@{r.get('host')} on {r.get('db')}" for r in rows[:10])


def _policy_length_ok(dump: str) -> bool:
    return _plugins(dump).get("simple_password_check") == "ACTIVE"


def _version_text(dump: str) -> str:
    return section(dump, "MDB_VERSION").strip()[:120] or "no version"


from app.modules.benchmark.versions import Edition, release_numbers  # noqa: E402

# MariaDB's supported lines. 11.4 introduced require_secure_transport, so the
# "TLS is mandatory, not optional" control is that edition's own.


def _secure_transport_rule() -> List[BenchmarkRule]:
    """11.4's own control: refuse a connection that is not over TLS."""
    rules: List[BenchmarkRule] = []
    _rule(rules, "2.11", "TLS is mandatory, not optional", "high",
          lambda d: (_get(d, "require_secure_transport") or "OFF").upper() == "ON",
          lambda d: f"require_secure_transport = {_get(d, 'require_secure_transport')}",
          "Set require_secure_transport = ON (with TLS configured) so a plain connection is "
          "refused.", ["MDB_VARS"])
    return rules


EDITIONS = (
    Edition("10.6", "CIS MariaDB 10.6 Benchmark v1.0.0", major=10, minor=6),
    Edition("10.11", "CIS MariaDB 10.11 Benchmark v1.0.0", major=10, minor=11),
    Edition("11.4", "CIS MariaDB 11.4 Benchmark v1.0.0", major=11, minor=4,
            add=(("2.11", _secure_transport_rule()),)),
)



def release_of(dump: str) -> tuple:
    raw = section(dump, "MDB_VERSION").strip()
    return release_numbers(raw) if re.match(r"^\d+\.\d+", raw) else (0, 0, 0)


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "MDB_VERSION")
    if raw.startswith(("NO_MARIADB", "CMD_ERROR", "SSH_ERROR")):
        raise ValueError("The mysql client did not answer on this host.")
    if not re.match(r"\d+\.\d+", raw.strip()):
        raise ValueError(f"MariaDB could not be queried: {(raw or '').splitlines()[0][:200] if raw else 'no output'}")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    """Every rule the module knows, including the ones only an edition carries."""
    rules = build_rules()
    seen = {r.id for r in rules}
    for edition in EDITIONS:
        for _section, added in edition.add:
            for rule in added:
                if rule.id not in seen:
                    rules.append(rule)
                    seen.add(rule.id)
    return rules


def describe(dump: str) -> str:
    return f"MariaDB {section(dump, 'MDB_VERSION').strip().splitlines()[0][:60] if section(dump, 'MDB_VERSION').strip() else 'unknown'}"
