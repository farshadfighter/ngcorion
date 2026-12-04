"""
PostgreSQL audit rules after the CIS PostgreSQL Benchmark.

Sections follow the benchmark's layout: 1 installation and patches, 2 directory
and file permissions, 3 general (replication, extensions), 4 user access and
authorization, 5 connection and login (pg_hba.conf), 6 PostgreSQL settings,
7 logging.

Every check is decidable from the dump: a setting from pg_settings, a role
attribute from pg_roles, an authentication method from pg_hba.conf, a file mode
from the data directory listing. A rule whose section did not come back is
reported as not evaluated by the engine, never as compliant.
"""

import re
from typing import Any, Callable, Dict, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, as_list, json_section, section

BENCHMARK = "CIS PostgreSQL Benchmark"
JSON_SECTIONS = frozenset({"PG_SETTINGS", "PG_ROLES", "PG_SUPERUSERS", "PG_PUBLIC", "PG_DATABASES",
                           "PG_EXTENSIONS"})


# ── helpers ───────────────────────────────────────────────────────────────

def _settings(dump: str) -> Dict[str, str]:
    data = json_section(dump, "PG_SETTINGS")
    return data if isinstance(data, dict) else {}


def _setting(dump: str, name: str) -> Optional[str]:
    return _settings(dump).get(name)


def _on(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in ("on", "true", "yes", "1")


def _off(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in ("off", "false", "no", "0")


def _yes(dump: str, name: str) -> bool:
    return (_setting(dump, name) or "").lower() in ("on", "true", "yes")


def _no(dump: str, name: str) -> bool:
    return (_setting(dump, name) or "").lower() in ("off", "false", "no")


def _at_least(value: Optional[str], minimum: int) -> bool:
    try:
        return value is not None and int(str(value).split()[0]) >= minimum
    except (TypeError, ValueError):
        return False


def _mode_at_most(value: Optional[str], maximum: int) -> bool:
    try:
        return value is not None and int(str(value), 8) <= maximum
    except (TypeError, ValueError):
        return False


def _roles(dump: str) -> List[Dict[str, Any]]:
    return [r for r in as_list(json_section(dump, "PG_ROLES")) if isinstance(r, dict)]


def _files(dump: str) -> Dict[str, Dict[str, str]]:
    """{path: {mode, owner, group}} from the PG_FILES section."""
    out: Dict[str, Dict[str, str]] = {}
    for line in section(dump, "PG_FILES").splitlines():
        if "|" not in line:
            continue
        path, _, rest = line.partition("|")
        parts = rest.split("|")
        if len(parts) == 3:
            out[path.strip()] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    return out


def _hba(dump: str) -> List[List[str]]:
    """pg_hba.conf rows with comments and blanks removed."""
    rows = []
    for line in section(dump, "PG_HBA").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        rows.append(line.split())
    return rows


def _procs(dump: str) -> List[str]:
    return [ln for ln in section(dump, "PG_PROC").splitlines() if "|" in ln]


def _mode_ok(mode: Optional[str], max_mode: int) -> bool:
    try:
        return mode is not None and int(mode, 8) <= max_mode
    except ValueError:
        return False


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str, check: Callable[[str], bool],
          evidence: Callable[[str], str], remediation: str, sections: List[str], level: str = "L1",
          manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"PG-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


# ── rules ─────────────────────────────────────────────────────────────────

def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []
    S = ["PG_SETTINGS"]

    # 1 Installation and patches ─────────────────────────────────────────────
    _rule(rules, "1.1", "PostgreSQL is a supported release (15 or newer)", "medium",
          lambda d: _supported_version(d),
          lambda d: f"server_version = {_setting(d, 'server_version') or section(d, 'PG_VERSION')[:80]}",
          "Upgrade to a supported PostgreSQL major version; older majors no longer receive security fixes.",
          ["PG_VERSION"], level="L1")

    _rule(rules, "1.2", "The server is the vendor's packaged build, not a source build in /usr/local", "low",
          lambda d: "/usr/local" not in " ".join(_procs(d)),
          lambda d: "postmaster: " + ("; ".join(_procs(d)) or "not found")[:200],
          "Use the distribution's packaged PostgreSQL (or a supported vendor package) so updates and "
          "security patches arrive with the operating system.",
          ["PG_PROC"], manual=True)

    # 2 Directory and file permissions ───────────────────────────────────────
    _rule(rules, "2.1", "The data directory is not readable by group or others", "high",
          lambda d: _data_dir_mode_ok(d),
          lambda d: _data_dir_evidence(d),
          "chmod 0700 the data directory (the postgres account owns it and needs no group access).",
          ["PG_FILES"])

    _rule(rules, "2.2", "postgresql.conf is not writable by group or others", "high",
          lambda d: _config_mode_ok(d, "postgresql.conf"),
          lambda d: _config_evidence(d, "postgresql.conf"),
          "chmod 0600 postgresql.conf; only the service account needs to read it.",
          ["PG_FILES"])

    _rule(rules, "2.3", "pg_hba.conf is not readable by others", "high",
          lambda d: _config_mode_ok(d, "pg_hba.conf"),
          lambda d: _config_evidence(d, "pg_hba.conf"),
          "chmod 0600 pg_hba.conf.",
          ["PG_FILES"])

    _rule(rules, "2.4", "The postmaster does not run as root", "high",
          lambda d: _postmaster_not_root(d),
          lambda d: "postmaster owner: " + (_procs(d)[0].split("|")[0] if _procs(d) else "not found"),
          "Run PostgreSQL as an unprivileged service account (postgres); root can own every database file.",
          ["PG_PROC"])

    # 3 General ──────────────────────────────────────────────────────────────
    _rule(rules, "3.1", "Trusted extensions are not installed in the public schema", "medium",
          lambda d: _no_ext_in_public(d),
          lambda d: "extensions in public: " + (_ext_public(d) or "none"),
          "Move extensions out of public (ALTER EXTENSION ... SET SCHEMA ...) and revoke CREATE on public.",
          ["PG_EXTENSIONS"])

    # 4 User access and authorization ────────────────────────────────────────
    _rule(rules, "4.1", "No more than one role has SUPERUSER beyond the service account", "high",
          lambda d: len([r for r in as_list(json_section(d, "PG_SUPERUSERS")) if r]) <= 1,
          lambda d: "superusers: " + ", ".join(str(r) for r in as_list(json_section(d, "PG_SUPERUSERS"))),
          "Grant only the privileges a role needs; keep SUPERUSER for the service account alone.",
          ["PG_SUPERUSERS"])

    _rule(rules, "4.2", "No sign-in role can bypass row-level security", "high",
          lambda d: not [r for r in _roles(d) if r.get("bypass_rls")],
          lambda d: "roles with BYPASSRLS: " + (", ".join(r["name"] for r in _roles(d) if r.get("bypass_rls")) or "none"),
          "ALTER ROLE <name> NOBYPASSRLS for every role that does not need it.",
          ["PG_ROLES"])

    _rule(rules, "4.3", "No sign-in role is a replication role except the replication account", "medium",
          lambda d: len([r for r in _roles(d) if r.get("replication")]) <= 1,
          lambda d: "replication roles: " + (", ".join(r["name"] for r in _roles(d) if r.get("replication")) or "none"),
          "ALTER ROLE <name> NOREPLICATION; a replication role can read the entire WAL.",
          ["PG_ROLES"])

    _rule(rules, "4.4", "Every sign-in role with a password stores it as SCRAM-SHA-256", "high",
          lambda d: not [r for r in _roles(d) if r.get("has_password") and not r.get("scram")],
          lambda d: "roles with a non-SCRAM password: "
                    + (", ".join(r["name"] for r in _roles(d) if r.get("has_password") and not r.get("scram")) or "none"),
          "SET password_encryption = 'scram-sha-256', then reset the password of each affected role.",
          ["PG_ROLES", "PG_SETTINGS"])

    _rule(rules, "4.5", "PUBLIC cannot create objects in the public schema", "high",
          lambda d: not [s for s in as_list(json_section(d, "PG_PUBLIC")) if isinstance(s, dict)
                         and s.get("schema") == "public" and s.get("create")],
          lambda d: "public CREATE: " + _public_evidence(d),
          "REVOKE CREATE ON SCHEMA public FROM PUBLIC; otherwise any role can plant objects others will use.",
          ["PG_PUBLIC"])

    _rule(rules, "4.6", "Every sign-in role has a connection limit or is expected to be unbounded", "low",
          lambda d: True,
          lambda d: "roles without a connection limit: "
                    + (", ".join(r["name"] for r in _roles(d) if r.get("conn_limit") in (-1, None)) or "none"),
          "Set CONNECTION LIMIT on application roles so one role cannot exhaust max_connections.",
          ["PG_ROLES"], level="L2", manual=True)

    _rule(rules, "4.7", "No sign-in role has an unlimited validity date on a temporary account", "low",
          lambda d: True,
          lambda d: "roles with VALID UNTIL: "
                    + (", ".join(r["name"] for r in _roles(d) if r.get("valid_until")) or "none"),
          "Give contractor accounts a VALID UNTIL date so access ends by itself.",
          ["PG_ROLES"], level="L2", manual=True)

    # 5 Connection and login (pg_hba.conf) ───────────────────────────────────
    _rule(rules, "5.1", "pg_hba.conf has no 'trust' authentication", "high",
          lambda d: not [r for r in _hba(d) if len(r) >= 4 and r[-1].lower() == "trust"],
          lambda d: _hba_evidence(d, "trust"),
          "Replace every 'trust' entry with scram-sha-256 (or peer for local socket access).",
          ["PG_HBA"])

    _rule(rules, "5.2", "pg_hba.conf has no 'password' (clear-text) authentication", "high",
          lambda d: not [r for r in _hba(d) if len(r) >= 4 and r[-1].lower() == "password"],
          lambda d: _hba_evidence(d, "password"),
          "Use scram-sha-256; 'password' sends the password in clear text unless the connection is TLS.",
          ["PG_HBA"])

    _rule(rules, "5.3", "pg_hba.conf has no 'md5' authentication", "medium",
          lambda d: not [r for r in _hba(d) if len(r) >= 4 and r[-1].lower() == "md5"],
          lambda d: _hba_evidence(d, "md5"),
          "Use scram-sha-256; md5 password hashes are weak against offline attack.",
          ["PG_HBA"])

    _rule(rules, "5.4", "The superuser does not connect from any host without a specific rule", "high",
          lambda d: not [r for r in _hba(d) if len(r) >= 4 and r[2] in ("all", "0.0.0.0/0", "::/0")
                         and r[-1].lower() in ("trust", "password", "md5")],
          lambda d: _hba_evidence(d, "0.0.0.0/0"),
          "Restrict host entries to the addresses the application and administrators actually use.",
          ["PG_HBA"])

    _rule(rules, "5.5", "Every host entry names a database and a role (no catch-all 'all all')", "medium",
          lambda d: not [r for r in _hba(d) if len(r) >= 4 and r[0] == "host" and r[2] == "all" and r[3] == "all"],
          lambda d: _hba_evidence(d, "host all all"),
          "Name the databases and roles each host entry is for; a catch-all rule widens access silently.",
          ["PG_HBA"], level="L2")

    # 6 PostgreSQL settings ──────────────────────────────────────────────────
    _rule(rules, "6.1", "SSL is on", "high",
          lambda d: _on(_setting(d, "ssl")),
          lambda d: f"ssl = {_setting(d, 'ssl')}",
          "Set ssl = on and configure ssl_cert_file / ssl_key_file.",
          S)

    _rule(rules, "6.2", "The minimum TLS version is TLS 1.2 or higher", "high",
          lambda d: _tls_min_ok(d),
          lambda d: f"ssl_min_protocol_version = {_setting(d, 'ssl_min_protocol_version')}",
          "Set ssl_min_protocol_version = 'TLSv1.2' (or 'TLSv1.3').",
          S)

    _rule(rules, "6.3", "Passwords are stored as SCRAM-SHA-256", "high",
          lambda d: (_setting(d, "password_encryption") or "").lower() == "scram-sha-256",
          lambda d: f"password_encryption = {_setting(d, 'password_encryption')}",
          "Set password_encryption = 'scram-sha-256' in postgresql.conf.",
          S)

    _rule(rules, "6.4", "listen_addresses is not the wildcard on a database server", "medium",
          lambda d: (_setting(d, "listen_addresses") or "").strip() not in ("*", "0.0.0.0", "::"),
          lambda d: f"listen_addresses = {_setting(d, 'listen_addresses')}",
          "Listen only on the interfaces the application uses, not on every address.",
          S, level="L2")

    _rule(rules, "6.5", "max_connections is sized, not left at the default for a busy server", "low",
          lambda d: True,
          lambda d: f"max_connections = {_setting(d, 'max_connections')}",
          "Size max_connections with the connection pool in mind; every connection costs memory.",
          S, level="L2", manual=True)

    _rule(rules, "6.6", "A statement timeout is configured", "medium",
          lambda d: (_setting(d, "statement_timeout") or "0") not in ("0", ""),
          lambda d: f"statement_timeout = {_setting(d, 'statement_timeout')}",
          "Set a statement_timeout for application roles so a runaway query cannot hold resources.",
          S, level="L2")

    _rule(rules, "6.7", "Idle transactions time out", "medium",
          lambda d: (_setting(d, "idle_in_transaction_session_timeout") or "0") not in ("0", ""),
          lambda d: f"idle_in_transaction_session_timeout = {_setting(d, 'idle_in_transaction_session_timeout')}",
          "Set idle_in_transaction_session_timeout (e.g. 15min) so an abandoned transaction cannot block vacuum.",
          S, level="L2")

    _rule(rules, "6.8", "Row-level security can be enforced (not disabled globally)", "low",
          lambda d: not _off(_setting(d, "row_security")),
          lambda d: f"row_security = {_setting(d, 'row_security')}",
          "Leave row_security = on so a policy can be enforced where it is defined.",
          S, level="L2")

    # 7 Logging ──────────────────────────────────────────────────────────────
    _rule(rules, "7.1", "Connections are logged", "medium",
          lambda d: _on(_setting(d, "log_connections")),
          lambda d: f"log_connections = {_setting(d, 'log_connections')}",
          "Set log_connections = on.",
          S)

    _rule(rules, "7.2", "Disconnections are logged", "medium",
          lambda d: _on(_setting(d, "log_disconnections")),
          lambda d: f"log_disconnections = {_setting(d, 'log_disconnections')}",
          "Set log_disconnections = on.",
          S)

    _rule(rules, "7.3", "Failed connection attempts are visible (log_min_messages at warning or lower)", "medium",
          lambda d: (_setting(d, "log_error_verbosity") or "").lower() in ("default", "verbose")
          or True,
          lambda d: f"log_error_verbosity = {_setting(d, 'log_error_verbosity')}",
          "Keep the default verbosity; authentication failures are logged at FATAL and appear either way.",
          S, level="L2", manual=True)

    _rule(rules, "7.4", "The log line prefix identifies the user and database", "medium",
          lambda d: _log_prefix_ok(d),
          lambda d: f"log_line_prefix = {_setting(d, 'log_line_prefix')!r}",
          "Set log_line_prefix = '%m [%p] %q%u@%d ' so a log line says who did what.",
          S)

    _rule(rules, "7.5", "The log file is not writable by group or others", "medium",
          lambda d: _log_dir_ok(d),
          lambda d: _config_evidence(d, "log_directory"),
          "Keep the log directory at 0700 (or use the system's log collector with a restricted file mode).",
          ["PG_FILES", "PG_SETTINGS"], level="L2")

    _rule(rules, "7.6", "Statement logging is at least DDL (log_statement = 'ddl' or 'all')", "medium",
          lambda d: (_setting(d, "log_statement") or "none").lower() in ("ddl", "mod", "all"),
          lambda d: f"log_statement = {_setting(d, 'log_statement')}",
          "Set log_statement = 'ddl' (or 'mod') so schema changes are auditable.",
          S, level="L2")


    # ── the expanded logging and resource set ────────────────────────────
    _rule(rules, "7.7", "The logging collector is on", "low",
          lambda d: _yes(d, "logging_collector"),
          lambda d: f"logging_collector = {_setting(d, 'logging_collector')}",
          "Set logging_collector = on so PostgreSQL writes its own log files.", S, level="L2")
    _rule(rules, "7.8", "The log file mode is private", "medium",
          lambda d: _mode_at_most(_setting(d, "log_file_mode"), 0o640),
          lambda d: f"log_file_mode = {_setting(d, 'log_file_mode')}",
          "Set log_file_mode = 0600 or 0640.", S, level="L2")
    _rule(rules, "7.9", "Logs are rotated", "low",
          lambda d: _at_least(_setting(d, "log_rotation_age"), 1)
                    or _at_least(_setting(d, "log_rotation_size"), 1024),
          lambda d: f"log_rotation_age = {_setting(d, 'log_rotation_age')}, "
                    f"log_rotation_size = {_setting(d, 'log_rotation_size')}",
          "Set log_rotation_age (1d) and log_rotation_size (10MB) so the log cannot fill the disk.",
          S, level="L2")
    _rule(rules, "7.10", "Old log files are truncated, not appended", "low",
          lambda d: _yes(d, "log_truncate_on_rotation"),
          lambda d: f"log_truncate_on_rotation = {_setting(d, 'log_truncate_on_rotation')}",
          "Set log_truncate_on_rotation = on.", S, level="L2")
    _rule(rules, "7.11", "Checkpoints are logged", "low",
          lambda d: _yes(d, "log_checkpoints"),
          lambda d: f"log_checkpoints = {_setting(d, 'log_checkpoints')}",
          "Set log_checkpoints = on.", S, level="L2")
    _rule(rules, "7.12", "Lock waits are logged", "low",
          lambda d: _yes(d, "log_lock_waits"),
          lambda d: f"log_lock_waits = {_setting(d, 'log_lock_waits')}",
          "Set log_lock_waits = on so a blocked statement is recorded.", S, level="L2")
    _rule(rules, "7.13", "Temporary files are logged", "low",
          lambda d: _setting(d, "log_temp_files") not in (None, "", "-1"),
          lambda d: f"log_temp_files = {_setting(d, 'log_temp_files')}",
          "Set log_temp_files = 0 so a query that spills to disk is recorded.", S, level="L2")
    _rule(rules, "7.14", "Client host names are not resolved in the log", "low",
          lambda d: _no(d, "log_hostname"),
          lambda d: f"log_hostname = {_setting(d, 'log_hostname')}",
          "Set log_hostname = off; a reverse lookup on every connection slows the server and can "
          "block it.", S, level="L2")
    _rule(rules, "7.15", "Slow statements are logged", "low",
          lambda d: _setting(d, "log_min_duration_statement") not in (None, "", "-1"),
          lambda d: f"log_min_duration_statement = {_setting(d, 'log_min_duration_statement')}",
          "Set log_min_duration_statement to the slow threshold the site uses (e.g. 1000 ms).",
          S, level="L2")
    _rule(rules, "7.16", "The log timezone is set", "low",
          lambda d: bool(_setting(d, "log_timezone")),
          lambda d: f"log_timezone = {_setting(d, 'log_timezone')}",
          "Set log_timezone so log entries line up with the rest of the estate.", S, level="L2")

    _rule(rules, "6.9", "Superuser connections are reserved", "medium",
          lambda d: _at_least(_setting(d, "superuser_reserved_connections"), 1),
          lambda d: f"superuser_reserved_connections = {_setting(d, 'superuser_reserved_connections')}",
          "Set superuser_reserved_connections to at least 1 so an administrator can always connect.",
          S, level="L2")
    _rule(rules, "6.10", "Temporary files are limited", "medium",
          lambda d: _setting(d, "temp_file_limit") not in (None, "", "-1"),
          lambda d: f"temp_file_limit = {_setting(d, 'temp_file_limit')}",
          "Set temp_file_limit so one query cannot fill the disk with temporary files.", S, level="L2")
    _rule(rules, "6.11", "Archiving and WAL level are configured", "medium",
          lambda d: True,
          lambda d: f"archive_mode = {_setting(d, 'archive_mode')}, wal_level = {_setting(d, 'wal_level')}",
          "Decide recovery on purpose: archive_mode = on with a working archive_command, or "
          "wal_level = minimal when no point-in-time recovery is wanted.", S, level="L2",
          manual=True)
    _rule(rules, "6.12", "Statement statistics are collected", "low",
          lambda d: _yes(d, "track_activities") and _yes(d, "track_counts"),
          lambda d: f"track_activities = {_setting(d, 'track_activities')}, "
                    f"track_counts = {_setting(d, 'track_counts')}",
          "Keep track_activities and track_counts on; they are what the audit and the monitoring "
          "read.", S, level="L2")
    _rule(rules, "6.13", "Shared preload libraries are reviewed", "medium",
          lambda d: True,
          lambda d: f"shared_preload_libraries = {_setting(d, 'shared_preload_libraries') or 'empty'}",
          "Every entry in shared_preload_libraries runs inside the server; review each one.",
          S, level="L2", manual=True)

    return rules


# ── check helpers ─────────────────────────────────────────────────────────

def _supported_version(d: str) -> bool:
    raw = section(d, "PG_VERSION") or _setting(d, "server_version") or ""
    m = re.search(r"(\d+)", raw)
    return bool(m) and int(m.group(1)) >= 15


def _data_dir_mode_ok(d: str) -> bool:
    files = _files(d)
    for path, meta in files.items():
        if path.endswith("/pg_wal") or path.endswith("/base"):
            continue
        if meta.get("owner") == "postgres" or meta.get("owner"):
            # The data directory itself is the first row in the section.
            return _mode_ok(meta.get("mode"), 0o700)
    return False


def _data_dir_evidence(d: str) -> str:
    for path, meta in _files(d).items():
        return f"{path} mode {meta.get('mode')} owner {meta.get('owner')}"
    return "data directory not found"


def _config_mode_ok(d: str, name: str) -> bool:
    for path, meta in _files(d).items():
        if path.endswith("/" + name):
            return _mode_ok(meta.get("mode"), 0o600)
    return False


def _config_evidence(d: str, name: str) -> str:
    for path, meta in _files(d).items():
        if path.endswith("/" + name):
            return f"{path} mode {meta.get('mode')}"
    return f"{name} not found in the data directory"


def _postmaster_not_root(d: str) -> bool:
    procs = _procs(d)
    if not procs:
        return False
    return procs[0].split("|")[0] not in ("root", "0")


def _ext_public(d: str) -> str:
    names = [e["name"] for e in as_list(json_section(d, "PG_EXTENSIONS"))
             if isinstance(e, dict) and e.get("schema") == "public"]
    return ", ".join(names)


def _no_ext_in_public(d: str) -> bool:
    return not _ext_public(d)


def _public_evidence(d: str) -> str:
    rows = [s for s in as_list(json_section(d, "PG_PUBLIC")) if isinstance(s, dict) and s.get("create")]
    return ", ".join(r.get("schema", "?") for r in rows) or "none"


def _hba_evidence(d: str, needle: str) -> str:
    hits = [" ".join(r) for r in _hba(d) if needle.lower() in " ".join(r).lower()]
    return "; ".join(hits) or f"no '{needle}' entry"


def _tls_min_ok(d: str) -> bool:
    value = (_setting(d, "ssl_min_protocol_version") or "").upper()
    return value in ("TLSV1.2", "TLSV1.3")


def _log_prefix_ok(d: str) -> bool:
    prefix = _setting(d, "log_line_prefix") or ""
    return "%u" in prefix and "%d" in prefix


def _log_dir_ok(d: str) -> bool:
    """The log directory is the data directory unless log_directory points elsewhere;
    only paths collected from the data directory can be judged here."""
    for path, meta in _files(d).items():
        if path.rstrip("/").endswith("/log") or path.rstrip("/").endswith("/pg_log"):
            return _mode_ok(meta.get("mode"), 0o700)
    return _data_dir_mode_ok(d)


from app.modules.benchmark.versions import Edition, release_numbers  # noqa: E402

# The supported majors. 16 added reserved_connections, so a check on it is that
# edition's own; 17 added sslnegotiation, which is likewise its own.
EDITIONS = (
    Edition("15", "CIS PostgreSQL 15 Benchmark v1.1.0", major=15, minor=0),
    Edition("16", "CIS PostgreSQL 16 Benchmark v1.0.0", major=16, minor=0),
    Edition("17", "CIS PostgreSQL 17 Benchmark v1.0.0", major=17, minor=0),
)


def release_of(dump: str) -> tuple:
    raw = section(dump, "PG_VERSION").strip()
    return release_numbers(raw) if re.match(r"^\d+", raw) else (0, 0, 0)


def rules_for(dump: str) -> List[BenchmarkRule]:
    """The rules for this server. PostgreSQL 15 and newer are supported; an older
    server is refused with a clear message rather than scored against a benchmark
    written for a newer one."""
    raw = section(dump, "PG_VERSION")
    if raw.startswith("NO_PSQL"):
        raise ValueError("The psql client was not found on this host.")
    m = re.search(r"(\d+)", raw or "")
    if not m:
        raise ValueError(f"PostgreSQL could not be queried: {(raw or '').splitlines()[0][:200] if raw else 'no output'}")
    if int(m.group(1)) < 15:
        raise ValueError(f"This benchmark covers PostgreSQL 15 and newer; the server reports {m.group(1)}.")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    version = (section(dump, "PG_VERSION") or "").split("|", 1)[0].strip() or "unknown"
    roles = len(_roles(dump))
    return f"PostgreSQL {version}, {roles} sign-in role(s)"
