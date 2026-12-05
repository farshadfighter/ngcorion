"""
MySQL 8 rules after the CIS Oracle MySQL Community Server 8.0 Benchmark:
1 operating system, 2 installation and planning, 3 file permissions,
4 general, 5 MySQL permissions, 6 auditing and logging, 7 authentication,
8 network, 9 replication.

Server settings are read from the running server (performance_schema),
startup options from the mysqld command line and the option files. The
administrative accounts are root on the local host and MySQL's own system
accounts (mysql.session, mysql.sys, mysql.infoschema); every other account
holding an administrative privilege is a finding. Item numbers follow the
benchmark's content rather than a specific edition's PDF and can differ
slightly from the edition in use.
"""

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from app.modules.benchmark.rules import BenchmarkRule, json_section, section

from .collect import NO_MYSQL

JSON_SECTIONS = frozenset({"MYSQL_VARS", "MYSQL_USERS", "MYSQL_GLOBAL_GRANTS", "MYSQL_DB_PRIVS", "MYSQL_SCHEMAS",
                           "MYSQL_PLUGINS", "MYSQL_COMPONENTS", "MYSQL_ROUTINES", "MYSQL_REPLICATION"})
SYSTEM_ACCOUNTS = ("mysql.session", "mysql.sys", "mysql.infoschema")
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1")
SYSTEM_MOUNTS = ("/", "/var", "/usr")
PASSWORD_PLUGINS = ("caching_sha2_password", "mysql_native_password", "sha256_password")


# ── data access ──────────────────────────────────────────────────────────

def vars_(d) -> Dict[str, Any]:
    v = json_section(d, "MYSQL_VARS")
    return v if isinstance(v, dict) else {}


def var(d, name, default=None):
    return vars_(d).get(name, default)


def on(value) -> bool:
    return str(value).upper() in ("ON", "1", "YES", "TRUE")


def _list(d, name) -> List[Any]:
    v = json_section(d, name)
    return v if isinstance(v, list) else []


def users(d) -> List[Dict[str, Any]]:
    return [u for u in _list(d, "MYSQL_USERS") if isinstance(u, dict)]


def account(u) -> str:
    return f"'{u.get('user')}'@'{u.get('host')}'"


def is_admin(u) -> bool:
    return (u.get("user") == "root" and u.get("host") in LOCAL_HOSTS) or u.get("user") in SYSTEM_ACCOUNTS


def priv(u, name) -> bool:
    return bool((u.get("privs") or {}).get(name))


FULL_DATA = ("select", "insert", "update", "delete", "create", "drop")


def is_replication_account(u) -> bool:
    """An account for replication: REPLICATION SLAVE without full data access."""
    return priv(u, "repl_slave") and not all(priv(u, p) for p in FULL_DATA)


def non_admins_with(d, name) -> List[str]:
    return [account(u) for u in users(d) if not is_admin(u) and priv(u, name)]


def proc(d) -> Tuple[Optional[str], str]:
    """(owner, command line) of the running mysqld, or (None, "")."""
    for line in section(d, "MYSQLD_PROC").splitlines():
        if "|" in line and line != "END":
            owner, cmd = line.split("|", 1)
            return owner, cmd.strip()
    return None, ""


def option_files(d) -> Dict[str, str]:
    """The option files (my.cnf and its includes) by path."""
    out, cur, buf = {}, None, []
    for line in section(d, "MYCNF").split("\n"):
        if line.startswith("### "):
            if cur:
                out[cur] = "\n".join(buf)
            cur, buf = line[4:].strip(), []
        elif line != "END":
            buf.append(line)
    if cur:
        out[cur] = "\n".join(buf)
    return out


def _norm(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def startup_option(d, name) -> Optional[str]:
    """An option given on the mysqld command line or in an option file
    (the last occurrence; "" for a bare flag)."""
    name = _norm(name)
    found = None
    for text in option_files(d).values():
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith(("[", "!")):
                continue
            k, _, v = line.partition("=")
            if _norm(k) in (name, "loose-" + name):
                found = v.strip()
    for tok in proc(d)[1].split()[1:]:
        k, _, v = tok.lstrip("-").partition("=")
        if _norm(k) == name:
            found = v
    return found


def files(d) -> Dict[str, List[Tuple[str, str, str, str, str]]]:
    """The FILES section: per tag, (path, owner, group, mode, kind) of each file."""
    out: Dict[str, List[Tuple[str, str, str, str, str]]] = {}
    for line in section(d, "FILES").splitlines():
        parts = line.split("|")
        if len(parts) == 6:
            out.setdefault(parts[0], []).append(tuple(parts[1:]))
    return out


def mounts(d) -> Dict[str, Tuple[str, str]]:
    """Mount point and options of the data and log directories."""
    out = {}
    for line in section(d, "MOUNTS").splitlines():
        parts = line.split("|")
        if len(parts) == 3:
            out[parts[0]] = (parts[1], parts[2])
    return out


def host(d) -> Dict[str, List[str]]:
    """The HOST section: key -> values."""
    out: Dict[str, List[str]] = {}
    for line in section(d, "HOST").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


def plugins(d) -> Dict[str, Dict[str, str]]:
    """name -> {status, load}: the plugin's state and the option it was loaded with."""
    out: Dict[str, Dict[str, str]] = {}
    for p in _list(d, "MYSQL_PLUGINS"):
        if isinstance(p, dict):
            out[str(p.get("name"))] = {"status": str(p.get("status") or "").upper(),
                                       "load": str(p.get("load_option") or "").upper()}
    return out


def plugin_active(d, name) -> bool:
    return (plugins(d).get(name) or {}).get("status") == "ACTIVE"


def components(d) -> List[str]:
    return [str(c) for c in _list(d, "MYSQL_COMPONENTS")]


def _names(items, limit=15) -> str:
    items = list(items)
    if not items:
        return "none"
    return ", ".join(str(i) for i in items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _mode_ok(mode: str, maximum: int) -> bool:
    try:
        return int(mode, 8) & ~maximum & 0o7777 == 0
    except ValueError:
        return False


def _int(v, default=0) -> int:
    try:
        return int(str(v))
    except (TypeError, ValueError):
        return default


# ── rule builders ────────────────────────────────────────────────────────

def _rule(rules, sec, title, severity, check, evidence, remediation, sections, level="L1", manual=False,
          rid=None):
    rules.append(BenchmarkRule(
        id=rid or f"MYSQL-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _manual(rules, sec, title, severity, guidance, evidence=None, level="L1", sections=()):
    _rule(rules, sec, title, severity, lambda d: False, evidence or (lambda d: "Review with the database owner."),
          guidance, sections, level=level, manual=True)


def _var_rule(rules, sec, title, severity, name, ok, remediation, level="L1", default=None):
    _rule(rules, sec, title, severity, lambda d: ok(var(d, name, default)),
          lambda d: f"{name} = {var(d, name, default if default is not None else 'not set')!r}",
          remediation, ["MYSQL_VARS"], level=level)


def _priv_rule(rules, sec, title, severity, name, remediation):
    _rule(rules, sec, title, severity, lambda d: not non_admins_with(d, name),
          lambda d: f"Non-administrative accounts with {name.upper().replace('_', ' ')}: " + _names(non_admins_with(d, name)),
          remediation, ["MYSQL_USERS"])


FILE_RULES = (
    ("3.1", "datadir", "'datadir'", 0o750, "high"),
    ("3.2", "binlog", "'log_bin_basename' files", 0o660, "medium"),
    ("3.3", "error_log", "'log_error'", 0o600, "medium"),
    ("3.4", "slow_log", "'slow_query_log'", 0o660, "medium"),
    ("3.5", "relay_log", "'relay_log_basename' files", 0o660, "medium"),
    ("3.6", "general_log", "'general_log_file'", 0o600, "medium"),
    ("3.7", "ssl_key", "SSL key files", 0o400, "high"),
    ("3.8", "plugin_dir", "plugin directory", 0o550, "medium"),
    ("3.9", "audit_log", "'audit_log_file'", 0o660, "medium"),
)


def _file_rule(rules, sec, tag, label, mode, severity):
    def entries(d):
        return [e for e in files(d).get(tag, []) if e[4] != "missing"]

    def bad(d):
        """Files of this tag not owned by mysql:mysql, or with a bit the document's mode does not set."""
        out = []
        for path, o, g, m, _k in entries(d):
            if (o, g) != ("mysql", "mysql"):
                out.append(f"{path} ({o}:{g})")
            if not _mode_ok(m, mode):
                out.append(f"{path} ({m})")
        return out
    _rule(rules, sec, f"Ensure {label} has appropriate permissions", severity, lambda d: not bad(d),
          lambda d: (f"Not compliant: {_names(bad(d))}" if bad(d) else
                     f"Compliant ({mode:o} or stricter, mysql:mysql): {_names(e[0] for e in entries(d))}" if entries(d)
                     else f"{label}: not present on this host"),
          f"chown mysql:mysql and chmod {mode:o} (or more restrictive).", ["FILES"])


# ── judgments over the collected data ────────────────────────────────────

def _tablespaces(d) -> List[Dict[str, Any]]:
    return [t for t in _list(d, "MYSQL_TABLESPACES") if isinstance(t, dict)]


def _keyring_components(d) -> List[str]:
    return [str(c.get("component")) for c in _list(d, "MYSQL_KEYRING") if isinstance(c, dict)]


def _audit_filters(d) -> List[Dict[str, Any]]:
    return [x for x in _list(d, "MYSQL_AUDIT_FILTERS") if isinstance(x, dict)]


def _audit_users(d) -> List[Dict[str, Any]]:
    return [x for x in _list(d, "MYSQL_AUDIT_USERS") if isinstance(x, dict)]


def _remote_accounts(d) -> List[Dict[str, Any]]:
    return [u for u in users(d) if str(u.get("host")) not in LOCAL_HOSTS
            and u.get("user") not in SYSTEM_ACCOUNTS]


def _remote_ssl(d, allow_any: bool) -> bool:
    allowed = {"X509", "SPECIFIED"} | ({"ANY"} if allow_any else set())
    return all(str(u.get("ssl_type") or "").upper() in allowed for u in _remote_accounts(d))


def _remote_ssl_evidence(d) -> str:
    rows = _remote_accounts(d)
    if not rows:
        return "no remote accounts"
    return "; ".join(f"{u.get('user')}@{u.get('host')}: {u.get('ssl_type') or 'NONE'}" for u in rows)[:400]


def _lifetime_bad(u, d) -> bool:
    """The document flags an account whose own password_lifetime is 0 (never
    expires) or above 365 days; NULL means it inherits the global value."""
    if not u.get("has_password"):
        return False
    raw = u.get("password_lifetime")
    if raw in (None, ""):
        return False
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return True
    return value == 0 or value > 365


def _password_lifetime_ok(d) -> bool:
    if _int(var(d, "default_password_lifetime")) > 365:
        return False
    return not any(_lifetime_bad(u, d) for u in users(d))


def _bind_ok(d) -> bool:
    if on(var(d, "skip_networking")):
        return True
    value = str(var(d, "bind_address") or "").strip()
    return value not in ("", "*", "0.0.0.0", "::")


def _tls_ok(d) -> bool:
    tokens = {t.strip().upper() for t in str(var(d, "tls_version") or "").split(",") if t.strip()}
    return bool(tokens) and not tokens & {"TLSV1", "TLSV1.1"}


def _cipher_ok(d) -> bool:
    cipher = str(var(d, "ssl_cipher") or "").strip()
    if not cipher:
        return False
    return not re.search(r"NULL|RC4|3DES|(^|[:,\s])DES|EXPORT|MD5|aNULL|eNULL", cipher, re.I)


def _secure_file_priv_ok(d) -> bool:
    value = str(var(d, "secure_file_priv") or "").strip()
    if value.upper() in ("NULL", "NONE"):
        return True
    if not value or value == "/":
        return False
    datadir = str(var(d, "datadir") or "").rstrip("/")
    return not (datadir and (value == datadir or value.startswith(datadir + "/")))


def _sql_mode_ok(d) -> bool:
    return "STRICT_ALL_TABLES" in {m.strip().upper() for m in str(var(d, "sql_mode") or "").split(",")}


def _tde_ok(d) -> bool:
    if not (on(var(d, "innodb_redo_log_encrypt")) and on(var(d, "innodb_undo_log_encrypt"))):
        return False
    if str(var(d, "audit_log_encryption") or "").upper() not in ("AES", "ON", "YES"):
        return False
    if not on(var(d, "binlog_encryption")):
        return False
    return not [t for t in _tablespaces(d) if str(t.get("encryption")).upper() in ("N", "NO", "OFF")]


def _tde_evidence(d) -> str:
    unencrypted = [t.get("name") for t in _tablespaces(d)
                   if str(t.get("encryption")).upper() in ("N", "NO", "OFF")]
    return (f"innodb_redo_log_encrypt={var(d, 'innodb_redo_log_encrypt')}, "
            f"innodb_undo_log_encrypt={var(d, 'innodb_undo_log_encrypt')}, "
            f"binlog_encryption={var(d, 'binlog_encryption')}, "
            f"audit_log_encryption={var(d, 'audit_log_encryption')}; "
            f"unencrypted tablespaces: {_names(unencrypted)}")


def _connection_delay_ok(d) -> bool:
    if not (plugin_active(d, "connection_control")
            and plugin_active(d, "connection_control_failed_login_attempts")):
        return False
    return (_int(var(d, "connection_control_failed_connections_threshold")) >= 5
            and _int(var(d, "connection_control_min_connection_delay")) >= 60000
            and _int(var(d, "connection_control_max_connection_delay")) >= 1920000)


def _keyring_ok(d) -> bool:
    active = (bool(_keyring_components(d))
              or any(n.lower().startswith("keyring") and v.get("status") == "ACTIVE"
                     for n, v in plugins(d).items())
              or any("keyring" in c.lower() for c in components(d)))
    if not active:
        return False
    entries = [e for e in files(d).get("keyring", []) if e[4] != "missing"]
    return all(_mode_ok(m, 0o750) and (o, g) == ("mysql", "mysql") for _p, o, g, m, _k in entries)


def _keyring_evidence(d) -> str:
    entries = [e for e in files(d).get("keyring", []) if e[4] != "missing"]
    return (f"keyring components: {_names(_keyring_components(d))}; "
            f"keyring plugins: {_names(n for n, v in plugins(d).items() if n.lower().startswith('keyring'))}; "
            f"files: {_names(f'{e[0]} ({e[1]}:{e[2]} {e[3]})' for e in entries)}")


def _all_events_audited(d) -> bool:
    names = set()
    for row in _audit_filters(d):
        try:
            body = json.loads(str(row.get("filter") or "{}"))
        except ValueError:
            continue
        if isinstance(body, dict) and isinstance(body.get("filter"), dict) and body["filter"].get("log") is True:
            names.add(str(row.get("name")))
    if not names:
        return False
    return any(str(u.get("user")) == "%" and str(u.get("filter")) in names for u in _audit_users(d))


def _audit_evidence(d) -> str:
    filters = _audit_filters(d)
    return (f"filters: {_names(str(f.get('name')) for f in filters)}; "
            f"bindings: {_names(f"{u.get('user')}@{u.get('host')} -> {u.get('filter')}" for u in _audit_users(d))}")


def _auth_policy_ok(d) -> bool:
    parts = [p.strip() for p in str(var(d, "authentication_policy") or "").split(",") if p.strip()]
    if not parts:
        return False
    first = parts[0].lstrip("*:")
    if first not in ("caching_sha2_password", "sha256_password"):
        return False
    return not any(p.lstrip("*:").lower() == "mysql_native_password" for p in parts)


def build_rules(edition: str = "9.7") -> List[BenchmarkRule]:
    """The rule set of one document: the 8.0/8.4/9.7 set here (88, 86 and 91
    controls), the 5.6 and 5.7 documents through legacy.py (78 and 81)."""
    if edition in LEGACY:
        from .legacy import build_rules as _legacy
        return _legacy(LEGACY[edition])
    return base_rules(edition)


def base_rules(edition: str = "9.7") -> List[BenchmarkRule]:
    """The controls of the 8.0, 8.4 and 9.7 documents, numbered as that document
    numbers them: 8.0 v1.5.0 (88), 8.4 v1.1.0 (86) and 9.7 v1.0.0 (91)."""
    r: List[BenchmarkRule] = []
    V, U, H = ["MYSQL_VARS"], ["MYSQL_USERS"], ["HOST"]
    is80 = edition == "8.0"
    is97 = edition == "9.7"

    def auto(sec, title, severity, check, evidence, remediation, sections, level="L1", rid=None):
        _rule(r, sec, title, severity, check, evidence, remediation, sections, level=level, rid=rid)

    def man(sec, title, severity, guidance, evidence=None, sections=(), level="L1"):
        _manual(r, sec, title, severity, guidance, evidence, level=level, sections=sections)

    # 1 Operating system ──────────────────────────────────────────────────
    def datadir_mount(d):
        path, mp = mounts(d).get("datadir", ("", ""))
        return f"datadir {path} on {mp or 'unknown'}"
    man("1.1", "Place Databases on Non-System Partitions", "medium",
        "Move datadir to its own file system (stop MySQL, copy with permissions, update datadir, start).",
        datadir_mount, ["MOUNTS"])
    auto("1.2", "Use Dedicated Least Privileged Account for MySQL Daemon/Service", "high",
         lambda d: proc(d)[0] not in (None, "root"),
         lambda d: f"mysqld runs as {proc(d)[0] or 'not found'}",
         "Run mysqld as the mysql account (user=mysql).", ["MYSQLD_PROC"])
    auto("1.3", "Disable MySQL Command History", "medium",
         lambda d: all(h.split("|", 1)[1] == "/dev/null" for h in host(d).get("history", [])),
         lambda d: "history files: " + _names(host(d).get("history", [])),
         "ln -sf /dev/null ~/.mysql_history for each user (MYSQL_HISTFILE=/dev/null).", H, level="L2")
    auto("1.4", "Verify That the MYSQL_PWD Environment Variable is Not in Use", "medium",
         lambda d: (host(d).get("pwd_env") or ["0"])[0] == "0",
         lambda d: f"processes with MYSQL_PWD in their environment: {(host(d).get('pwd_env') or ['?'])[0]}",
         "Use option files or login paths instead of MYSQL_PWD.", H)
    auto("1.5", "Ensure Interactive Login is Disabled", "medium",
         lambda d: re.search(r":(/usr)?/s?bin/(nologin|false)$", (host(d).get("account") or [""])[0]) is not None,
         lambda d: f"mysql account: {(host(d).get('account') or ['?'])[0]}",
         "usermod -s /sbin/nologin mysql", H, level="L2")
    auto("1.6", "Verify That 'MYSQL_PWD' is Not Set in Users' Profiles", "medium",
         lambda d: not (host(d).get("pwd_profiles") or [""])[0].strip(),
         lambda d: "profiles setting MYSQL_PWD: " + ((host(d).get("pwd_profiles") or [""])[0].strip() or "none"),
         "Remove MYSQL_PWD from the profiles.", H)
    man("1.7", "Ensure MySQL is Run Under a Sandbox Environment", "low",
        "Run mysqld in a chroot, under systemd sandboxing or in a container.",
        lambda d: f"running in a container: {(host(d).get('container') or ['?'])[0]}", H, level="L2")

    # 2 Installation and planning ─────────────────────────────────────────
    man("2.1.1", "Backup Policy in Place", "high",
        "Back up the databases on a schedule (mysqldump, MySQL Enterprise Backup, xtrabackup).")
    man("2.1.2", "Verify Backups are Good", "high", "Restore backups regularly into a test server.")
    man("2.1.3", "Secure Backup Credentials", "high",
        "Keep backup account passwords in protected option files or a vault.")
    man("2.1.4", "The Backups Should Be Properly Secured" if is97 else "The Backups Should be Properly Secured",
        "high", "Encrypt backups and restrict who can read them.")
    auto("2.1.5", "Point-in-Time Recovery", "medium",
         lambda d: on(var(d, "log_bin")) and _int(var(d, "binlog_expire_logs_seconds")) > 0,
         lambda d: f"log_bin = {var(d, 'log_bin')}, "
                   f"binlog_expire_logs_seconds = {var(d, 'binlog_expire_logs_seconds')}",
         "Enable log_bin and set binlog_expire_logs_seconds to the retention window.", V, level="L2")
    man("2.1.6", "Disaster Recovery (DR) Plan", "medium",
        "Document and test a recovery plan (replica, off-site backups).")
    man("2.1.7", "Backup of Configuration and Related Files", "medium",
        "Back up option files, keys and certificates with the data.")
    auto("2.2.1", "Ensure Binary and Relay Logs are Encrypted", "medium",
         lambda d: on(var(d, "binlog_encryption")), lambda d: f"binlog_encryption = {var(d, 'binlog_encryption')}",
         "SET PERSIST binlog_encryption = ON (needs a keyring).", V, level="L2")
    man("2.3", "Dedicate the Machine Running MySQL", "medium", "Run no other services on the database host.")
    man("2.4", "Do Not Specify Passwords in the Command Line", "high",
        "Never pass -p<password> on the command line; use option files or login paths.")
    man("2.5", "Do Not Reuse Usernames", "medium", "Give each application and person its own account.",
        lambda d: "accounts: " + _names(account(u) for u in users(d)), U)
    man("2.6", "Ensure Non-Default, Unique Cryptographic Material is in Use", "medium",
        "Replace the auto-generated certificates with CA-issued ones for this server.",
        lambda d: f"ssl_cert = {var(d, 'ssl_cert')}, ssl_ca = {var(d, 'ssl_ca')}", V)
    auto("2.7", "Ensure 'password_lifetime' is Less Than or Equal to '365'", "medium",
         _password_lifetime_ok,
         lambda d: f"default_password_lifetime = {var(d, 'default_password_lifetime')}; accounts with "
                   "0 or above 365 days: " + _names(f"{u.get('user')}@{u.get('host')}={u.get('password_lifetime')}"
                                                    for u in users(d) if _lifetime_bad(u, d)),
         "SET PERSIST default_password_lifetime = 365; and for each account with an explicit lifetime of 0 "
         "or above 365 run ALTER USER ... PASSWORD EXPIRE INTERVAL 365 DAY.", U + V)
    auto("2.8", "Ensure Password Resets Require Strong Passwords", "medium",
         lambda d: _int(var(d, "password_history")) >= 5 and _int(var(d, "password_reuse_interval")) >= 365,
         lambda d: f"password_history = {var(d, 'password_history')}, "
                   f"password_reuse_interval = {var(d, 'password_reuse_interval')}",
         "SET PERSIST password_history = 5; SET PERSIST password_reuse_interval = 365;", V)
    auto("2.9", "Require Current Password for Password Reset", "medium",
         lambda d: on(var(d, "password_require_current")),
         lambda d: f"password_require_current = {var(d, 'password_require_current')}",
         "SET PERSIST password_require_current = ON;", V, level="L2")
    man("2.10", "Use Dual Passwords to Enable Higher Frequency Password Rotation", "low",
        "ALTER USER <name> IDENTIFIED BY '<new>' RETAIN CURRENT PASSWORD; rotate, then DISCARD OLD PASSWORD.",
        level="L2")
    man("2.11", "Lock Out Accounts if Not Currently in Use", "medium",
        "ALTER USER ... ACCOUNT LOCK for accounts that are not in use.",
        lambda d: "unlocked accounts: " + _names(account(u) for u in users(d) if not u.get("locked")),
        U, level="L2")
    auto("2.12", "Ensure AES Encryption Mode for AES_ENCRYPT/AES_DECRYPT is Configured Correctly", "medium",
         lambda d: str(var(d, "block_encryption_mode") or "").lower().startswith("aes-256-"),
         lambda d: f"block_encryption_mode = {var(d, 'block_encryption_mode')}",
         "SET PERSIST block_encryption_mode = 'aes-256-cbc';", V, level="L2")
    man("2.13", "Ensure Socket Peer-Credential Authentication is Used Appropriately", "medium",
        "Use auth_socket only for local administration accounts that map to OS users.",
        lambda d: "auth_socket accounts: " + _names(account(u) for u in users(d) if u.get("plugin") == "auth_socket"),
        U, level="L2")
    auto("2.14", "Ensure MySQL is Bound to an IP Address", "medium", _bind_ok,
         lambda d: f"bind_address = {var(d, 'bind_address')}, skip_networking = {var(d, 'skip_networking')}",
         "Set bind-address to the address the application uses (or skip-networking) and restart.", V,
         level="L2")
    auto("2.15", "Limit Accepted Transport Layer Security (TLS) Versions", "medium", _tls_ok,
         lambda d: f"tls_version = {var(d, 'tls_version')}", "SET PERSIST tls_version = 'TLSv1.2,TLSv1.3'.",
         V, level="L2")
    auto("2.16", "Require Client-Side Certificates (X.509)", "medium",
         lambda d: _remote_ssl(d, allow_any=True),
         _remote_ssl_evidence,
         "ALTER USER <name>@'<host>' REQUIRE X509 (or SUBJECT/ISSUER) for the accounts that connect over "
         "the network.", U, level="L2")
    auto("2.17", "Ensure Only Approved Ciphers are Used", "medium", _cipher_ok,
         lambda d: f"ssl_cipher = {var(d, 'ssl_cipher')!r}, tls_ciphersuites = {var(d, 'tls_ciphersuites')!r}",
         "Set ssl_cipher and tls_ciphersuites to approved AEAD suites without NULL, RC4, 3DES, DES or EXPORT.",
         V, level="L2")
    auto("2.18", "Implement Connection Delays to Limit Failed Login Attempts", "medium", _connection_delay_ok,
         lambda d: "connection_control: " + ", ".join(
             f"{n}={plugins(d).get(n, {}).get('status', 'not installed')}"
             for n in ("connection_control", "connection_control_failed_login_attempts"))
         + f"; threshold={var(d, 'connection_control_failed_connections_threshold')}, "
           f"min={var(d, 'connection_control_min_connection_delay')}, "
           f"max={var(d, 'connection_control_max_connection_delay')}",
         "INSTALL PLUGIN connection_control SONAME 'connection_control.so'; INSTALL PLUGIN "
         "connection_control_failed_login_attempts SONAME 'connection_control.so'; set the threshold and "
         "delays in [mysqld].", ["MYSQL_PLUGINS"] + V)
    fips = "Ensure FIPS 140-3 OpenSSL Cryptography Is Used" if is97 else "Ensure FIPS 140-2 OpenSSL Cryptography Is Used"
    man("2.19", fips, "medium", "Use a FIPS-validated OpenSSL build and run mysqld with --ssl-fips-mode=ON.")

    # 3 File permissions ──────────────────────────────────────────────────
    for sec, tag, label, mode, sev in FILE_RULES:
        _file_rule(r, sec, tag, label, mode, sev)
    auto("3.10", "Secure MySQL Keyring", "medium", _keyring_ok, _keyring_evidence,
         "Load a keyring component (component_keyring_file or component_keyring_encrypted_file) and set "
         "its data file to 750 mysql:mysql.", ["MYSQL_KEYRING", "MYSQL_COMPONENTS", "MYSQL_PLUGINS", "FILES"])

    # 4 General ───────────────────────────────────────────────────────────
    man("4.1", "Ensure the Latest Security Patches are Applied", "high",
        "Compare with the current MySQL release and the CVE findings for this asset.",
        lambda d: f"MySQL {section(d, 'MYSQL_VERSION').strip()}", ["MYSQL_VERSION"])
    auto("4.2", "Ensure Example or Test Databases are Not Installed on Production Servers", "medium",
         lambda d: not [s for s in _list(d, "MYSQL_SCHEMAS")
                        if str(s).lower() in ("test", "employees", "sakila", "world")],
         lambda d: "schemas: " + _names(_list(d, "MYSQL_SCHEMAS")),
         "DROP DATABASE test; (and the example schemas).", ["MYSQL_SCHEMAS"])
    auto("4.3", "Ensure 'allow-suspicious-udfs' is Set to 'OFF'", "medium",
         lambda d: startup_option(d, "allow-suspicious-udfs") in (None, "0", "OFF", "off", "FALSE", "false"),
         lambda d: f"allow-suspicious-udfs = {startup_option(d, 'allow-suspicious-udfs')}",
         "Remove allow-suspicious-udfs from the options.", ["MYCNF", "MYSQLD_PROC"], level="L2")
    auto("4.4", "Harden Usage for 'local_infile' on MySQL Clients", "medium",
         lambda d: not on(var(d, "local_infile")), lambda d: f"local_infile = {var(d, 'local_infile')}",
         "SET PERSIST local_infile = 0;", V)
    auto("4.5", "Ensure 'mysqld' is Not Started With '--skip-grant-tables'", "high",
         lambda d: startup_option(d, "skip-grant-tables") is None,
         lambda d: f"skip-grant-tables = {startup_option(d, 'skip-grant-tables')}",
         "Remove skip-grant-tables from the options.", ["MYCNF", "MYSQLD_PROC"])
    auto("4.6", "Ensure Symbolic Links are Disabled", "medium",
         lambda d: str(var(d, "have_symlink", "DISABLED")).upper() == "DISABLED",
         lambda d: f"have_symlink = {var(d, 'have_symlink')}",
         "Add skip-symbolic-links to [mysqld] and restart.", V)
    if is80:
        auto("4.7", "Ensure the 'daemon_memcached' Plugin is Disabled", "medium",
             lambda d: plugins(d).get("daemon_memcached", {}).get("status") != "ACTIVE",
             lambda d: f"daemon_memcached: {plugins(d).get('daemon_memcached', {}).get('status', 'not installed')}",
             "UNINSTALL PLUGIN daemon_memcached;", ["MYSQL_PLUGINS"], rid="MYSQL-4.7-MEMCACHED")
        auto("4.8", "Ensure the 'secure_file_priv' is Configured Correctly", "high", _secure_file_priv_ok,
             lambda d: f"secure_file_priv = {var(d, 'secure_file_priv')!r}",
             "Set secure_file_priv to a dedicated directory (or NULL) in [mysqld] and restart.", V,
             rid="MYSQL-4.8-SECURE-FILE-PRIV")
        auto("4.9", "Ensure 'sql_mode' Contains 'STRICT_ALL_TABLES'", "medium", _sql_mode_ok,
             lambda d: f"sql_mode = {var(d, 'sql_mode')}",
             "SET PERSIST sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES');", V, level="L2",
             rid="MYSQL-4.9-SQL-MODE")
        auto("4.10", "Use MySQL TDE for At-Rest Data Encryption", "medium", _tde_ok, _tde_evidence,
             "Install a keyring and set innodb_redo_log_encrypt and innodb_undo_log_encrypt to ON; encrypt "
             "the tablespaces.", V + ["MYSQL_TABLESPACES"], level="L2")
    else:
        auto("4.7", "Ensure the 'secure_file_priv' is Configured Correctly", "high", _secure_file_priv_ok,
             lambda d: f"secure_file_priv = {var(d, 'secure_file_priv')!r}",
             "Set secure_file_priv to a dedicated directory (or NULL) in [mysqld] and restart.", V)
        auto("4.8", "Ensure 'sql_mode' Contains 'STRICT_ALL_TABLES'", "medium", _sql_mode_ok,
             lambda d: f"sql_mode = {var(d, 'sql_mode')}",
             "SET PERSIST sql_mode = CONCAT(@@sql_mode, ',STRICT_ALL_TABLES');", V, level="L2")
        auto("4.9", "Use MySQL TDE for at rest data encryption" if is97
             else "Use MySQL TDE for At-Rest Data Encryption", "medium", _tde_ok, _tde_evidence,
             "Install a keyring and set innodb_redo_log_encrypt and innodb_undo_log_encrypt to ON; encrypt "
             "the tablespaces.", V + ["MYSQL_TABLESPACES"], level="L2")

    # 5 MySQL permissions (the document marks all twelve Manual) ──────────
    def full_access(d):
        out = [account(u) for u in users(d) if not is_admin(u) and all(priv(u, p) for p in FULL_DATA)]
        out += [f"'{p.get('user')}'@'{p.get('host')}' on {p.get('db')}" for p in _list(d, "MYSQL_DB_PRIVS")
                if isinstance(p, dict) and p.get("user") not in SYSTEM_ACCOUNTS and any((p.get("privs") or {}).values())
                and not (p.get("user") == "root" and p.get("host") in LOCAL_HOSTS)]
        return out
    man("5.1", "Ensure Only Administrative Users Have Full Database Access", "high",
        "REVOKE global and mysql.* privileges from application accounts; grant per schema.",
        lambda d: "Non-administrative accounts with full or mysql-schema access: " + _names(full_access(d)),
        ["MYSQL_USERS", "MYSQL_DB_PRIVS"])
    man("5.2", "Ensure 'FILE' is Not Granted to Non-Administrative Users", "high",
        "REVOKE FILE ON *.* FROM <account>;",
        lambda d: "Non-administrative accounts with FILE: " + _names(non_admins_with(d, "file")), U)
    man("5.3", "Ensure 'PROCESS' is Not Granted to Non-Administrative Users", "medium",
        "REVOKE PROCESS ON *.* FROM <account>;",
        lambda d: "Non-administrative accounts with PROCESS: " + _names(non_admins_with(d, "process")), U,
        level="L2")
    man("5.4", "Ensure 'SUPER' is Not Granted to Non-Administrative Users", "high",
        "REVOKE SUPER ON *.* FROM <account>; grant specific dynamic privileges instead.",
        lambda d: "Non-administrative accounts with SUPER: " + _names(non_admins_with(d, "super")), U)
    man("5.5", "Ensure 'SHUTDOWN' is Not Granted to Non-Administrative Users", "high",
        "REVOKE SHUTDOWN ON *.* FROM <account>;",
        lambda d: "Non-administrative accounts with SHUTDOWN: " + _names(non_admins_with(d, "shutdown")), U)
    man("5.6", "Ensure 'CREATE USER' is Not Granted to Non-Administrative Users", "high",
        "REVOKE CREATE USER ON *.* FROM <account>;",
        lambda d: "Non-administrative accounts with CREATE USER: " + _names(non_admins_with(d, "create_user")), U)
    man("5.7", "Ensure 'GRANT OPTION' is Not Granted to Non-Administrative Users", "high",
        "REVOKE GRANT OPTION ON *.* FROM <account>;",
        lambda d: "Non-administrative accounts with GRANT OPTION: " + _names(non_admins_with(d, "grant")), U)
    man("5.8", "Ensure 'REPLICATION SLAVE' is Not Granted to Non-Administrative Users", "high",
        "Grant REPLICATION SLAVE only to dedicated replication accounts.",
        lambda d: "accounts with REPLICATION SLAVE: " + _names(non_admins_with(d, "repl_slave")), U)
    man("5.9", "Ensure DML/DDL Grants are Limited to Specific Databases and Users", "high",
        "Grant data and schema privileges per schema, to the accounts that need them.",
        lambda d: "accounts with global DDL: " + _names(
            account(u) for u in users(d) if not is_admin(u) and (priv(u, "create") or priv(u, "drop") or priv(u, "alter"))),
        U)
    man("5.10", "Securely Define Stored Procedures and Functions DEFINER and INVOKER", "medium",
        "Use SQL SECURITY INVOKER unless DEFINER is needed, with a least-privileged definer.",
        lambda d: "DEFINER routines: " + _names(_list(d, "MYSQL_ROUTINES")), ["MYSQL_ROUTINES"])
    man("5.11", "Ensure Proper Use Of 'SET_ANY_DEFINER'", "medium",
        "SET PERSIST set_any_definer = OFF unless an administrative workflow needs it.",
        lambda d: f"set_any_definer = {var(d, 'set_any_definer')}", V)
    man("5.12", "Ensure Proper Use Of 'ALLOW_NONEXISTENT_DEFINER'", "medium",
        "SET PERSIST allow_nonexistent_definer = OFF unless restoring dumps with missing definers.",
        lambda d: f"allow_nonexistent_definer = {var(d, 'allow_nonexistent_definer')}", V)

    # 6 Auditing and logging ──────────────────────────────────────────────
    auto("6.1", "Ensure 'log_error' is configured correctly", "medium",
         lambda d: bool(str(var(d, "log_error") or "").strip()) and not str(var(d, "log_error")).endswith("stderr.err"),
         lambda d: f"log_error = {var(d, 'log_error')}", "Set log_error to a file in [mysqld].", V)
    auto("6.2", "Ensure Log Files are Stored on a Non-System Partition", "medium",
         lambda d: not any(mounts(d).get(t, ("", ""))[1] in SYSTEM_MOUNTS for t in ("error_log", "binlog")
                           if t in mounts(d)),
         lambda d: "; ".join(f"{t}: {mounts(d).get(t, ('', 'unknown'))[1]}"
                             for t in ("error_log", "binlog") if t in mounts(d)) or "logs go to stderr",
         "Point log_error and log_bin to a file system other than /, /var and /usr.", ["MOUNTS"])
    auto("6.3", "Ensure 'log_error_verbosity' is Set to '2'", "medium",
         lambda d: str(var(d, "log_error_verbosity")) == "2",
         lambda d: f"log_error_verbosity = {var(d, 'log_error_verbosity')}",
         "SET PERSIST log_error_verbosity = 2;", V, level="L2")
    auto("6.4", "Ensure 'log-raw' is Set to 'OFF'", "medium",
         lambda d: not on(var(d, "log_raw", startup_option(d, "log-raw") or "OFF")),
         lambda d: f"log_raw = {var(d, 'log_raw', startup_option(d, 'log-raw'))}",
         "Remove log-raw from the options (it writes passwords to the logs).", V + ["MYCNF"])
    man("6.5", "Ensure Audit Filters Capture Connection Attempts", "medium",
        "Add connect and connection-failure classes to the audit filter.")
    auto("6.6", "Ensure ALL Events are Audited", "medium", _all_events_audited, _audit_evidence,
         "Create a filter that logs everything and bind it to every user (mysql.audit_log_filter and "
         "mysql.audit_log_user).", ["MYSQL_AUDIT_FILTERS", "MYSQL_AUDIT_USERS"], level="L2")
    auto("6.7", "Set audit_log_strategy to SYNCHRONOUS or SEMISYNCRONOUS" if edition == "8.4"
         else "Set audit_log_strategy to SYNCHRONOUS or SEMISYNCHRONOUS", "medium",
         lambda d: str(var(d, "audit_log_strategy") or "").upper() in ("SYNCHRONOUS", "SEMISYNCHRONOUS"),
         lambda d: f"audit_log_strategy = {var(d, 'audit_log_strategy')}",
         "Set audit_log_strategy = SEMISYNCHRONOUS in [mysqld] and restart.", V, level="L2")
    auto("6.8", "Ensure the Audit Plugin Can't be Unloaded", "medium",
         lambda d: plugins(d).get("audit_log", {}).get("load") == "FORCE_PLUS_PERMANENT",
         lambda d: f"audit_log load option = {plugins(d).get('audit_log', {}).get('load', 'not installed')}",
         "Load the audit plugin with audit-log=FORCE_PLUS_PERMANENT and restart.", ["MYSQL_PLUGINS"])

    # 7 Authentication ────────────────────────────────────────────────────
    def auth_plugin(d):
        v = var(d, "default_authentication_plugin")
        if v:
            return v
        return str(var(d, "authentication_policy", "")).split(",")[0].lstrip("*:") or "caching_sha2_password"
    if is80:
        auto("7.1", "Ensure default_authentication_plugin is Set to a Secure Option", "high",
             lambda d: auth_plugin(d) in ("caching_sha2_password", "sha256_password"),
             lambda d: f"default_authentication_plugin = {auth_plugin(d)}",
             "Set default_authentication_plugin=caching_sha2_password and restart.", V)
    else:
        auto("7.1", "Ensure your 'authentication_policy' is Set to a Secure Option" if is97
             else "Ensure your authentication_policy is Set to a Secure Option", "high", _auth_policy_ok,
             lambda d: f"authentication_policy = {var(d, 'authentication_policy')}",
             "SET PERSIST authentication_policy = 'caching_sha2_password,,,'; move accounts off "
             "mysql_native_password.", V)
    def stored_passwords(d):
        return [f for f, text in option_files(d).items() if re.search(r"^\s*password\s*=\s*\S", text, re.M | re.I)]
    auto("7.2", "Ensure Passwords are Not Stored in the Global Configuration", "high",
         lambda d: not stored_passwords(d),
         lambda d: "option files containing a password: " + _names(stored_passwords(d)),
         "Remove password= lines from option files; use login paths (mysql_config_editor).", ["MYCNF"])
    def no_password(d):
        return [account(u) for u in users(d) if u.get("plugin") in PASSWORD_PLUGINS and not u.get("has_password")
                and not u.get("locked")]
    auto("7.3", "Ensure Passwords are Set for All MySQL Accounts", "high", lambda d: not no_password(d),
         lambda d: "accounts without a password: " + _names(no_password(d)),
         "ALTER USER <account> IDENTIFIED BY '...';", U)
    auto("7.4", "Set 'default_password_lifetime' to Require a Yearly Password Change", "medium",
         lambda d: 0 < _int(var(d, "default_password_lifetime")) <= 365,
         lambda d: f"default_password_lifetime = {var(d, 'default_password_lifetime')}",
         "SET PERSIST default_password_lifetime = 365;", V)
    def complexity(d):
        v = vars_(d)
        return {k: v.get(f"validate_password.{k}", v.get(f"validate_password_{k}")) for k in
                ("length", "mixed_case_count", "number_count", "special_char_count", "policy")}
    auto("7.5", "Ensure Password Complexity Policies are in Place", "medium",
         lambda d: _int(complexity(d)["length"]) >= 14 and _int(complexity(d)["mixed_case_count"]) >= 1
         and _int(complexity(d)["number_count"]) >= 1 and _int(complexity(d)["special_char_count"]) >= 1
         and str(complexity(d)["policy"]).upper() in ("MEDIUM", "STRONG", "1", "2"),
         lambda d: "validate_password: " + (", ".join(f"{k}={v}" for k, v in complexity(d).items())
                                            if any(complexity(d).values()) else "not installed"),
         "INSTALL COMPONENT 'file://component_validate_password'; set length 14 and policy MEDIUM.", V)
    auto("7.6", "Ensure No Users Have Wildcard Hostnames", "high",
         lambda d: not [u for u in users(d) if "%" in str(u.get("host"))],
         lambda d: "accounts with wildcard hosts: " + _names(account(u) for u in users(d) if "%" in str(u.get("host"))),
         "Recreate the accounts for the specific hosts they connect from.", U)
    auto("7.7", "Ensure No Anonymous Accounts Exist", "high",
         lambda d: not [u for u in users(d) if not u.get("user")],
         lambda d: "anonymous accounts: " + _names(account(u) for u in users(d) if not u.get("user")),
         "DROP USER ''@'<host>';", U)
    if is97:
        man("7.8", "Ensure 'caching_sha2_password' uses and enforces 'PBKDF2-SHA512' password storage",
            "medium", "Keep caching_sha2_password as the account plugin and do not lower the iteration count.")
        man("7.9", "Ensure 'activate_all_roles_on_login' is disabled and mandatory role activation is "
                   "explicitly controlled", "medium",
            "Leave activate_all_roles_on_login OFF and use SET DEFAULT ROLE for the roles each account needs.",
            lambda d: f"activate_all_roles_on_login = {var(d, 'activate_all_roles_on_login')}", V)
        man("7.10", "Ensure Dynamic Data Masking is configured for sensitive columns", "medium",
            "Add a MASKING policy to each sensitive column.", level="L2")
        man("7.11", "Ensure Multifactor Authentication is Required for Administrative and Other Designated "
                    "Accounts", "medium", "Require a second factor for the administrative accounts.", level="L2")
        man("7.12", "Ensure WebAuthn is Used for Phishing-Resistant Authentication Where Required", "medium",
            "Enroll a WebAuthn device for the accounts that need phishing-resistant authentication.",
            level="L2")

    # 8 Network ───────────────────────────────────────────────────────────
    auto("8.1", "Ensure 'require_secure_transport' is Set to 'ON'", "high",
         lambda d: on(var(d, "require_secure_transport")),
         lambda d: f"require_secure_transport = {var(d, 'require_secure_transport')}, "
                   f"have_ssl = {var(d, 'have_ssl')}",
         "SET PERSIST require_secure_transport = ON;", V)
    if is97:
        auto("8.2", "Ensure 'ssl_type' is set to 'X509' or 'SPECIFIED' for all remote users", "high",
             lambda d: _remote_ssl(d, allow_any=False), _remote_ssl_evidence,
             "ALTER USER <name>@'<host>' REQUIRE X509 for the accounts that connect over the network.", U)
    else:
        auto("8.2", "Ensure 'ssl_type' is Set to 'ANY', 'X509', or 'SPECIFIED' for All Remote Users", "high",
             lambda d: _remote_ssl(d, allow_any=True), _remote_ssl_evidence,
             "ALTER USER <name>@'<host>' REQUIRE SSL for the accounts that connect over the network.", U)
    man("8.3", "Set Maximum Connection Limits for Server and per User", "medium",
        "Set max_connections and a per-account MAX_USER_CONNECTIONS.",
        lambda d: f"max_connections = {var(d, 'max_connections')}, "
                  f"max_user_connections = {var(d, 'max_user_connections')}", V)

    # 9 Replication ───────────────────────────────────────────────────────
    def channels(d):
        return [c for c in _list(d, "MYSQL_REPLICATION") if isinstance(c, dict) and c.get("host")]
    man("9.1", "Ensure Replication Traffic is Secured", "high",
        "Run replication over TLS (SOURCE_SSL=1) or a private network.",
        lambda d: "replication channels: " + _names(f"{c.get('channel') or 'default'} from {c.get('host')}"
                                                    for c in channels(d)), ["MYSQL_REPLICATION"])
    auto("9.2", "Ensure 'SOURCE_SSL_VERIFY_SERVER_CERT' is Set to 'YES' or '1'", "high",
         lambda d: all(str(c.get("ssl_verify_server_cert")).upper() in ("YES", "1") for c in channels(d)),
         lambda d: ("channels: " + _names(f"{c.get('channel') or 'default'}: "
                                          f"verify={c.get('ssl_verify_server_cert')}" for c in channels(d)))
         if channels(d) else "not a replica",
         "CHANGE REPLICATION SOURCE TO SOURCE_SSL_VERIFY_SERVER_CERT=1;", ["MYSQL_REPLICATION"])
    def repl_super(d):
        return [account(u) for u in users(d) if is_replication_account(u) and priv(u, "super") and not is_admin(u)]
    if is80:
        auto("9.3", "Ensure 'master_info_repository' is Set to 'TABLE'", "medium",
             lambda d: str(var(d, "master_info_repository", "TABLE")).upper() == "TABLE",
             lambda d: f"master_info_repository = {var(d, 'master_info_repository')}",
             "SET PERSIST master_info_repository = 'TABLE';", V, level="L2", rid="MYSQL-9.3-MASTER-INFO")
        auto("9.4", "Ensure 'super_priv' is Not Set to 'Y' for Replication Users", "medium",
             lambda d: not repl_super(d),
             lambda d: "replication accounts with SUPER: " + _names(repl_super(d)),
             "REVOKE SUPER ON *.* FROM <account>;", U)
    else:
        auto("9.3", "Ensure 'super_priv' is Not Set to 'Y' for Replication Users", "medium",
             lambda d: not repl_super(d),
             lambda d: "replication accounts with SUPER: " + _names(repl_super(d)),
             "REVOKE SUPER ON *.* FROM <account>;", U)

    # 10 Group replication ────────────────────────────────────────────────
    man("10.1", "Ensure All Group Replication Traffic is Secured", "high",
        "Use TLS for group replication (group_replication_ssl_mode=REQUIRED).")
    man("10.2", "Allowlist Approved Servers Belonging to a MySQL InnoDB Cluster", "medium",
        "Set group_replication_ip_allowlist to the cluster's addresses.", level="L2")

    r.sort(key=lambda x: tuple(int(p) for p in x.section.split(".")))
    return r


def build_rules_80() -> List[BenchmarkRule]:
    """CIS Oracle MySQL Enterprise Edition 8.0 Benchmark v1.5.0 (88 controls)."""
    return build_rules("8.0")


def build_rules_84() -> List[BenchmarkRule]:
    """CIS Oracle MySQL Enterprise Edition 8.4 Benchmark v1.1.0 (86 controls)."""
    return build_rules("8.4")


from app.modules.benchmark.versions import Edition, release_numbers  # noqa: E402

# The three documents that were loaded. Each is scored with its own numbering:
# 8.0 numbers secure_file_priv 4.8, sql_mode 4.9 and TDE 4.10, 8.4 and 9.7 move
# them to 4.7, 4.8 and 4.9 and drop the daemon_memcached control; 8.0 also has
# master_info_repository at 9.3.
EDITIONS = (
    Edition("5.6", "CIS Oracle MySQL Enterprise Edition 5.6 Benchmark v2.0.0", major=5, minor=6),
    Edition("5.7", "CIS Oracle MySQL Enterprise Edition 5.7 Benchmark v2.0.0", major=5, minor=7),
    Edition("8.0", "CIS Oracle MySQL Enterprise Edition 8.0 Benchmark v1.5.0", major=8, minor=0),
    Edition("8.4", "CIS Oracle MySQL Enterprise Edition 8.4 Benchmark v1.1.0", major=8, minor=4),
    Edition("9.7", "CIS Oracle MySQL Enterprise Edition 9.7 Benchmark v1.0.0", major=9, minor=7),
)

# The two 5.x documents number their own controls and are built by legacy.py;
# the 8.0/8.4/9.7 documents share one builder (base_rules) with edition flags.
from .audit import cis_5_6, cis_5_7  # noqa: E402

LEGACY = {"5.6": cis_5_6, "5.7": cis_5_7}
_SUPPORTED = {(5, 6): "5.6", (5, 7): "5.7",
              (8, 0): "8.0", (8, 4): "8.4", (9, 7): "9.7"}


def release_of(dump: str) -> tuple:
    v = section(dump, "MYSQL_VERSION").strip()
    return release_numbers(v) if re.match(r"^\d+\.\d+", v) else (0, 0, 0)


def rules_for(dump: str) -> List[BenchmarkRule]:
    """The rules for this server's own document; ValueError when the mysql client
    is missing, the server did not answer, or its release has no document here."""
    v = section(dump, "MYSQL_VERSION").strip()
    if v == NO_MYSQL:
        raise ValueError("The mysql client was not found on this host.")
    m = re.match(r"(\d+)\.(\d+)", v)
    if not m:
        raise ValueError(f"MySQL could not be queried: {v.splitlines()[0][:200] if v else 'no output'}")
    key = (int(m.group(1)), int(m.group(2)))
    if key not in _SUPPORTED:
        raise ValueError(f"This benchmark covers MySQL 5.6, 5.7, 8.0, 8.4 and 9.7; the server "
                         f"reports {key[0]}.{key[1]}.")
    return build_rules(_SUPPORTED[key])


def all_rules() -> List[BenchmarkRule]:
    """Every rule any of the five editions carries."""
    out: List[BenchmarkRule] = []
    seen = set()
    for edition in ("9.7", "8.4", "8.0", "5.7", "5.6"):
        for rule in build_rules(edition):
            if rule.id not in seen:
                out.append(rule)
                seen.add(rule.id)
    return out


def describe(dump: str) -> str:
    return (f"MySQL {section(dump, 'MYSQL_VERSION').strip()}, {len(users(dump))} accounts, "
            f"{len([s for s in _list(dump, 'MYSQL_SCHEMAS') if s not in ('mysql', 'information_schema', 'performance_schema', 'sys')])} application schemas")
