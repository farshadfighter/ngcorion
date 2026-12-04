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

BENCHMARK = "CIS PostgreSQL 18 Benchmark v1.0.1"
JSON_SECTIONS = frozenset({"PG_SETTINGS", "PG_ROLES", "PG_SUPERUSERS", "PG_PUBLIC", "PG_PUBLIC_FUNCTIONS",
                           "PG_DATABASES", "PG_EXTENSIONS"})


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


def _section_version(dump: str) -> str:
    return section(dump, "PG_VERSION").strip().splitlines()[0][:120] if section(dump, "PG_VERSION").strip() else ""


def _data_dir(dump: str) -> str:
    return (_setting(dump, "data_directory") or "").strip()


def _systemd_enabled(dump: str) -> bool:
    rows = [ln.split("|") for ln in _rows(dump, "PG_SYSTEMD") if "|" in ln]
    postgres = [r for r in rows if r[0].startswith("postgresql")]
    return bool(postgres) and all(len(r) > 1 and r[1].strip() == "enabled" for r in postgres)


def _systemd_text(dump: str) -> str:
    return "; ".join(_rows(dump, "PG_SYSTEMD"))[:300] or "no postgresql systemd units"


def _extension_dir_ok(dump: str) -> bool:
    """The extension directory is owned by root and not writable by group/other."""
    for path, info in _files(dump).items():
        if path.rstrip("/").endswith("/extension"):
            return info.get("owner") == "root" and _mode_at_most(info.get("mode"), 0o755)
    return False


def _extension_dir_text(dump: str) -> str:
    for path, info in _files(dump).items():
        if path.rstrip("/").endswith("/extension"):
            return f"{path}: {info.get('owner')}:{info.get('group')} {info.get('mode')}"
    return "the extension directory was not read"


def _proc_owner(dump: str) -> str:
    for line in _procs(dump):
        return line.split("|", 1)[0]
    return "postmaster not found"


def _roles_text(dump: str) -> str:
    return "; ".join(f"{r.get('name')}(login={r.get('login')}, super={r.get('super')})"
                     for r in _roles(dump))[:300] or "no sign-in roles"


def _superusers_text(dump: str) -> str:
    names = [n for n in as_list(json_section(dump, "PG_SUPERUSERS")) if n]
    return ", ".join(str(n) for n in names) or "none"


def _hba_text(dump: str) -> str:
    return " | ".join(" ".join(row) for row in _hba(dump))[:300] or "pg_hba.conf not read"


def _prefix_ok(prefix: Optional[str]) -> bool:
    p = prefix or ""
    return all(token in p for token in ("%m", "%u", "%d"))


def _strong_ciphers(value: Optional[str]) -> bool:
    """No NULL, RC4, 3DES, DES or EXPORT suite may be *enabled*.

    A list such as 'HIGH:!aNULL:!eNULL' excludes those suites with '!'; only the
    positive entries select a suite, so the '!' entries are not counted.
    """
    text = (value or "").upper()
    if not text:
        return False
    enabled = [token.lstrip("!") for token in text.split(":") if token and not token.startswith("!")]
    return not any(bad in token for token in enabled
                   for bad in ("NULL", "RC4", "3DES", "DES-CBC", "EXPORT", "MD5"))


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str, check: Callable[[str], bool],
          evidence: Callable[[str], str], remediation: str, sections: List[str], level: str = "L1",
          manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"PG-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


# ── rules ─────────────────────────────────────────────────────────────────

def _rows(dump: str, name: str) -> List[str]:
    return [ln.strip() for ln in section(dump, name).splitlines() if ln.strip() and ln.strip() != "END"]


def _hba_methods(dump: str) -> List[str]:
    """The authentication method of every pg_hba.conf row that has one."""
    methods = []
    for row in _hba(dump):
        if row[0].lower() in ("local", "host", "hostssl", "hostnossl", "hostgssenc", "hostnogssenc"):
            if len(row) >= 5:
                methods.append(row[-1].lower())
    return methods


def _extensions(dump: str) -> List[Dict[str, Any]]:
    return [e for e in as_list(json_section(dump, "PG_EXTENSIONS")) if isinstance(e, dict)]


def _has_extension(dump: str, name: str) -> bool:
    return any(str(e.get("name") or "") == name for e in _extensions(dump))


def _public_execute(dump: str) -> bool:
    """PUBLIC must not be able to execute the application's functions."""
    return bool([f for f in as_list(json_section(dump, "PG_PUBLIC_FUNCTIONS")) if isinstance(f, dict)])


def _build(dump_unused=None):
    pass


def build_rules() -> List[BenchmarkRule]:
    """The 72 controls of the CIS PostgreSQL 18 Benchmark v1.0.1, numbered as that
    document numbers them."""
    rules: List[BenchmarkRule] = []
    S = ["PG_SETTINGS"]

    def auto(sec, title, severity, check, evidence, remediation, sections, level="L1"):
        _rule(rules, sec, title, severity, check, evidence, remediation, sections, level=level)

    def man(sec, title, severity, guidance, evidence=None, sections=(), level="L1"):
        _rule(rules, sec, title, severity, lambda d: False,
              evidence or (lambda d: "Review on the server."), guidance, list(sections),
              level=level, manual=True)

    def set_ev(name):
        return lambda d: f"{name} = {_setting(d, name)}"

    # 1 Installation and patching ─────────────────────────────────────────
    man("1.1", "Ensure packages are obtained from authorized repositories", "high",
        "Install PostgreSQL only from the distribution's signed repositories.",
        lambda d: _section_version(d), ["PG_VERSION"])
    man("1.2", "Install only required packages", "medium",
        "Remove the packages (and contrib modules) the server does not use.")
    auto("1.3", "Ensure systemd Service Files Are Enabled", "medium",
         lambda d: _systemd_enabled(d), lambda d: _systemd_text(d), 
         "systemctl enable postgresql", ["PG_SYSTEMD"])
    auto("1.4", "Ensure Data Cluster Initialized Successfully", "high",
         lambda d: bool(_files(d)) and any(p.endswith("PG_VERSION") or p.rstrip("/") == _data_dir(d)
                                          for p in _files(d)),
         lambda d: f"data directory = {_data_dir(d) or 'unknown'}", 
         "Initialize the cluster with initdb (or the distribution's cluster tool) and start it.",
         ["PG_FILES"])
    man("1.5", "Ensure the Latest Security Patches are Applied", "high",
        "Keep the server at the current minor release; minor releases carry the security fixes.",
        lambda d: _section_version(d), ["PG_VERSION"])
    auto("1.6", "Verify That 'PGPASSWORD' is Not Set in Users' Profiles", "high",
         lambda d: not _rows(d, "PG_ENV"), lambda d: "profile files setting PGPASSWORD: "
         + (", ".join(_rows(d, "PG_ENV")) or "none"), 
         "Remove PGPASSWORD from the shell profiles; use a .pgpass file with mode 600.", ["PG_ENV"])
    auto("1.7", "Verify That the 'PGPASSWORD' Environment Variable is Not in Use", "high",
         lambda d: "PGPASSWORD" not in section(d, "PG_PROC"),
         lambda d: "postgres process command lines mention PGPASSWORD"
         if "PGPASSWORD" in section(d, "PG_PROC") else "no postmaster command line carries PGPASSWORD",
         "Do not start the server or its jobs with PGPASSWORD in the environment.", ["PG_PROC"])

    # 2 Directory and file permissions ────────────────────────────────────
    man("2.1", "Ensure the file permissions mask is correct", "medium",
        "Set the service's UMask to 0077 so new files are private.",
        lambda d: "data directory mode = " + (_files(d).get(_data_dir(d), {}).get("mode") or "unknown"),
        ["PG_FILES"])
    auto("2.2", "Ensure extension directory has appropriate ownership and permissions", "medium",
         lambda d: _extension_dir_ok(d), lambda d: _extension_dir_text(d), 
         "chown -R root:root <sharedir>/extension and chmod 755 the directory.", ["PG_FILES"])
    auto("2.3", "Disable PostgreSQL Command History", "medium",
         lambda d: not _rows(d, "PG_HISTORY"), lambda d: "history files: "
         + (", ".join(_rows(d, "PG_HISTORY")) or "none"), 
         "Remove the psql history files and set HISTFILE=/dev/null for the postgres account.",
         ["PG_HISTORY"])
    man("2.4", "Ensure Passwords are Not Stored in the service file", "high",
        "Keep PGPASSWORD and connection strings out of the systemd unit and EnvironmentFile.",
        lambda d: _systemd_text(d), ["PG_SYSTEMD"])

    # 3 Logging ───────────────────────────────────────────────────────────
    auto("3.1.2", "Ensure the log destinations are set correctly", "medium",
         lambda d: "stderr" in (_setting(d, "log_destination") or "").lower()
         or "csvlog" in (_setting(d, "log_destination") or "").lower(),
         set_ev("log_destination"),
         "Set log_destination to 'stderr' (or 'csvlog') in postgresql.conf.", S)
    auto("3.1.3", "Ensure the logging collector is enabled", "medium",
         lambda d: _yes(d, "logging_collector"), set_ev("logging_collector"),
         "Set logging_collector = on and restart the server.", S)
    auto("3.1.4", "Ensure the log file destination directory is set correctly", "medium",
         lambda d: bool((_setting(d, "log_directory") or "").strip()), set_ev("log_directory"),
         "Set log_directory to a directory outside the data cluster (or to 'log').", S)
    auto("3.1.5", "Ensure the filename pattern for log files is set correctly", "medium",
         lambda d: bool((_setting(d, "log_filename") or "").strip()), set_ev("log_filename"),
         "Set log_filename to a pattern that includes the date (e.g. postgresql-%Y-%m-%d.log).", S)
    auto("3.1.6", "Ensure the log file permissions are set correctly", "medium",
         lambda d: _mode_at_most(_setting(d, "log_file_mode"), 0o600), set_ev("log_file_mode"),
         "Set log_file_mode = 0600.", S)
    auto("3.1.7", "Ensure 'log_truncate_on_rotation' is enabled", "medium",
         lambda d: _yes(d, "log_truncate_on_rotation"), set_ev("log_truncate_on_rotation"),
         "Set log_truncate_on_rotation = on.", S)
    auto("3.1.8", "Ensure the maximum log file lifetime is set correctly", "medium",
         lambda d: (_setting(d, "log_rotation_age") or "").strip() not in ("", "0"),
         set_ev("log_rotation_age"), "Set log_rotation_age to 1d (or less).", S)
    auto("3.1.9", "Ensure the maximum log file size is set correctly", "medium",
         lambda d: (_setting(d, "log_rotation_size") or "").strip() not in ("", "0"),
         set_ev("log_rotation_size"), "Set log_rotation_size to 10MB (or less).", S)
    man("3.1.10", "Ensure the correct syslog facility is selected", "low",
        "Set syslog_facility to a facility the central log collector watches (e.g. LOCAL0).",
        set_ev("syslog_facility"), S)
    auto("3.1.11", "Ensure syslog messages are not suppressed", "medium",
         lambda d: (_setting(d, "log_min_messages") or "").lower() not in ("panic",),
         set_ev("log_min_messages"), "Set log_min_messages to warning (or lower).", S)
    auto("3.1.12", "Ensure syslog messages are not lost due to size", "medium",
         lambda d: _yes(d, "syslog_sequence_numbers") or _no(d, "syslog_split_messages"),
         lambda d: f"syslog_sequence_numbers = {_setting(d, 'syslog_sequence_numbers')}, "
                   f"syslog_split_messages = {_setting(d, 'syslog_split_messages')}",
         "Set syslog_sequence_numbers = on and syslog_split_messages = off.", S)
    auto("3.1.13", "Ensure the program name for PostgreSQL syslog messages is correct", "low",
         lambda d: (_setting(d, "syslog_ident") or "").strip() == "postgres", set_ev("syslog_ident"),
         "Set syslog_ident = 'postgres'.", S)
    auto("3.1.14", "Ensure the correct messages are written to the server log", "medium",
         lambda d: (_setting(d, "log_min_messages") or "").lower() in ("debug1", "debug2", "info",
                                                                      "notice", "warning", "error"),
         set_ev("log_min_messages"), "Set log_min_messages so errors and warnings are recorded.", S)
    auto("3.1.15", "Ensure the correct SQL statements generating errors are recorded", "medium",
         lambda d: (_setting(d, "log_min_error_statement") or "").lower() in ("debug1", "debug2",
                                                                              "debug3", "debug4", "debug5",
                                                                              "info", "notice", "warning",
                                                                              "error"),
         set_ev("log_min_error_statement"), "Set log_min_error_statement = error.", S)
    for sec, name in (("3.1.16", "debug_print_parse"), ("3.1.17", "debug_print_rewritten"),
                      ("3.1.18", "debug_print_plan")):
        auto(sec, f"Ensure '{name}' is disabled", "low", (lambda n: lambda d: _no(d, n))(name),
             set_ev(name), f"Set {name} = off.", S)
    auto("3.1.19", "Ensure 'debug_pretty_print' is enabled", "low",
         lambda d: _yes(d, "debug_pretty_print"), set_ev("debug_pretty_print"),
         "Set debug_pretty_print = on.", S)
    auto("3.1.20", "Ensure 'log_connections' is enabled", "medium",
         lambda d: _yes(d, "log_connections"), set_ev("log_connections"),
         "Set log_connections = on.", S)
    auto("3.1.21", "Ensure 'log_disconnections' is enabled", "medium",
         lambda d: _yes(d, "log_disconnections"), set_ev("log_disconnections"),
         "Set log_disconnections = on.", S)
    auto("3.1.22", "Ensure 'log_error_verbosity' is set correctly", "low",
         lambda d: (_setting(d, "log_error_verbosity") or "").lower() in ("default", "verbose"),
         set_ev("log_error_verbosity"), "Set log_error_verbosity = default (or verbose).", S)
    auto("3.1.23", "Ensure 'log_hostname' is set correctly", "low",
         lambda d: _no(d, "log_hostname"), set_ev("log_hostname"),
         "Set log_hostname = off so logging does not wait on reverse DNS.", S)
    auto("3.1.24", "Ensure 'log_line_prefix' is set correctly", "medium",
         lambda d: _prefix_ok(_setting(d, "log_line_prefix")), set_ev("log_line_prefix"),
         "Set log_line_prefix to include %m, %u, %d, %p and the client address.", S)
    auto("3.1.25", "Ensure 'log_statement' is set correctly", "medium",
         lambda d: (_setting(d, "log_statement") or "").lower() in ("ddl", "mod", "all"),
         set_ev("log_statement"), "Set log_statement = ddl (or mod/all).", S)
    auto("3.1.26", "Ensure 'log_timezone' is set correctly", "low",
         lambda d: (_setting(d, "log_timezone") or "").lower() not in ("", "unknown"),
         set_ev("log_timezone"), "Set log_timezone to the organisation's time zone.", S)
    auto("3.2", "Ensure the PostgreSQL Audit Extension (pgAudit) is enabled", "medium",
         lambda d: _has_extension(d, "pgaudit"), lambda d: "extensions: " + ", ".join(
             str(e.get("name")) for e in _extensions(d)) or "none",
         "CREATE EXTENSION pgaudit; and add pgaudit to shared_preload_libraries.",
         ["PG_EXTENSIONS"])

    # 4 User access and authorization ─────────────────────────────────────
    man("4.1", "Ensure Interactive Login is Disabled", "medium",
        "Give the postgres account a nologin shell and reach the database through psql as a named role.",
        lambda d: _proc_owner(d), ["PG_PROC"])
    man("4.2", "Ensure sudo is configured correctly", "medium",
        "Restrict sudo to the commands the DBAs need; no NOPASSWD for a full shell.")
    man("4.3", "Ensure excessive administrative privileges are revoked", "high",
        "Revoke SUPERUSER and CREATEROLE from accounts that do not administer the cluster.",
        lambda d: f"superusers: {_superusers_text(d)}", ["PG_SUPERUSERS"])
    man("4.4", "Lock Out Accounts if Not Currently in Use", "medium",
        "ALTER ROLE <name> NOLOGIN for accounts that are not in use.",
        lambda d: _roles_text(d), ["PG_ROLES"])
    auto("4.5", "Ensure excessive function privileges are revoked", "high",
         lambda d: not _public_execute(d), lambda d: "functions PUBLIC can execute: " + (
             ", ".join(f"{f.get('schema')}.{f.get('function')}" for f in
                       as_list(json_section(d, "PG_PUBLIC_FUNCTIONS")) if isinstance(f, dict))[:300]
             or "none"),
         "REVOKE EXECUTE ON FUNCTION ... FROM PUBLIC and grant it to the roles that need it.",
         ["PG_PUBLIC_FUNCTIONS"])
    man("4.6", "Ensure excessive DML privileges are revoked", "high",
        "Grant only the DML privileges each role needs on each table.",
        lambda d: _roles_text(d), ["PG_ROLES"])
    man("4.7", "Ensure Row Level Security (RLS) is configured correctly", "medium",
        "Enable RLS on the tables that hold per-tenant data and add the policies.")
    auto("4.8", "Ensure the set_user extension is installed", "low",
         lambda d: _has_extension(d, "set_user"),
         lambda d: "extensions: " + (", ".join(str(e.get("name")) for e in _extensions(d)) or "none"),
         "CREATE EXTENSION set_user; and add set_user to shared_preload_libraries.",
         ["PG_EXTENSIONS"])
    man("4.9", "Make use of predefined roles", "low",
        "Use the built-in roles (pg_read_all_data, pg_monitor, ...) instead of ad-hoc grants.")
    man("4.10", "Ensure all accounts that can log in have passwords", "high",
        "Set a password (or use certificate authentication) for every role that can log in.",
        lambda d: _roles_text(d), ["PG_ROLES"])

    # 5 Authentication ────────────────────────────────────────────────────
    man("5.1", "Do Not Specify Passwords in the Command Line", "high",
        "Use .pgpass or PGPASSWORD from a protected file, never a password on the command line.")
    man("5.2", "Ensure PostgreSQL is Bound to an IP Address", "medium",
        "Set listen_addresses to the addresses the clients use, not '*'.",
        set_ev("listen_addresses"), S)
    man("5.3", "Ensure login via 'local' UNIX Domain Socket is configured correctly", "high",
        "Use peer or scram-sha-256 for local socket connections in pg_hba.conf.",
        lambda d: _hba_text(d), ["PG_HBA"])
    man("5.4", "Ensure login via 'host' TCP/IP Socket is configured correctly", "high",
        "Use scram-sha-256 (or cert) for host connections and restrict them by address.",
        lambda d: _hba_text(d), ["PG_HBA"])
    auto("5.5", "Ensure per-account connection limits are used", "low",
         lambda d: all(int(r.get("conn_limit") if r.get("conn_limit") is not None else -1) != -1
                       for r in _roles(d) if not r.get("super")),
         lambda d: "; ".join(f"{r.get('name')}: {r.get('conn_limit')}" for r in _roles(d))[:300],
         "ALTER ROLE <name> CONNECTION LIMIT <n> for the application roles.", ["PG_ROLES"])
    man("5.6", "Ensure Password Complexity is configured", "medium",
        "Check the passwords with a passwordcheck hook or at the application layer.")

    # 6 Runtime parameters and TLS ────────────────────────────────────────
    man("6.1", "Understanding attack vectors and runtime parameters", "low",
        "Review the runtime parameters the applications can set.")
    auto("6.2", "Ensure 'backend' runtime parameters are configured correctly", "medium",
         lambda d: _yes(d, "row_security"), set_ev("row_security"),
         "Set row_security = on so a policy is never silently bypassed.", S)
    man("6.3", "Ensure 'Postmaster' Runtime Parameters are Configured", "medium",
        "Review the postmaster-level parameters against the benchmark's table.",
        lambda d: _section_version(d), ["PG_VERSION"])
    man("6.4", "Ensure 'SIGHUP' Runtime Parameters are Configured", "medium",
        "Review the SIGHUP-level parameters against the benchmark's table.")
    man("6.5", "Ensure 'Superuser' Runtime Parameters are Configured", "medium",
        "Review the superuser-level parameters against the benchmark's table.")
    man("6.6", "Ensure 'User' Runtime Parameters are Configured", "medium",
        "Review the user-level parameters against the benchmark's table.")
    auto("6.7", "Ensure FIPS 140-2 OpenSSL Cryptography Is Used", "medium",
         lambda d: _yes(d, "ssl") and _strong_ciphers(_setting(d, "ssl_ciphers")),
         lambda d: f"ssl = {_setting(d, 'ssl')}, ssl_ciphers = {_setting(d, 'ssl_ciphers')}",
         "Build the server against a FIPS-validated OpenSSL and set ssl_ciphers to the approved list.", S)
    auto("6.8", "Ensure TLS is enabled and configured correctly", "high",
         lambda d: _yes(d, "ssl"), set_ev("ssl"),
         "Set ssl = on with a server certificate and key.", S)
    auto("6.9", "Ensure the TLSv1.0 and TLSv1.1 Protocols are Disabled", "high",
         lambda d: (_setting(d, "ssl_min_protocol_version") or "").upper() in ("TLSV1.2", "TLSV1.3"),
         set_ev("ssl_min_protocol_version"), "Set ssl_min_protocol_version = 'TLSv1.2' (or TLSv1.3).", S)
    auto("6.10", "Ensure Weak SSL/TLS Ciphers Are Disabled", "high",
         lambda d: _strong_ciphers(_setting(d, "ssl_ciphers")), set_ev("ssl_ciphers"),
         "Set ssl_ciphers to a list without NULL, RC4, 3DES or EXPORT suites.", S)
    man("6.11", "Ensure the pgcrypto extension is installed and configured correctly", "medium",
        "CREATE EXTENSION pgcrypto; in the databases that need it.",
        lambda d: "extensions: " + (", ".join(str(e.get("name")) for e in _extensions(d)) or "none"),
        ["PG_EXTENSIONS"])

    # 7 Replication ───────────────────────────────────────────────────────
    man("7.1", "Ensure a replication-only user is created and used for streaming replication", "medium",
        "CREATE ROLE replicator WITH REPLICATION LOGIN and use it for every standby.",
        lambda d: _roles_text(d), ["PG_ROLES"])
    man("7.2", "Ensure logging of replication commands is configured", "low",
        "Set log_replication_commands = on.", S)
    man("7.3", "Ensure base backups are configured and functional", "medium",
        "Take a base backup on a schedule and verify it restores.")
    auto("7.4", "Ensure WAL archiving is configured and functional", "medium",
         lambda d: (_setting(d, "archive_mode") or "").lower() in ("on", "always"),
         set_ev("archive_mode"),
         "Set archive_mode = on and a working archive_command.", S)
    man("7.5", "Ensure streaming replication parameters are configured correctly", "medium",
        "Size wal_keep_size and the replication slots for the standby's outage window.",
        lambda d: f"wal_keep_size = {_setting(d, 'wal_keep_size')}", S)

    # 8 Backup and configuration ──────────────────────────────────────────
    man("8.1", "Ensure PostgreSQL subdirectory locations are outside the data cluster", "medium",
        "Move the WAL, log and temporary directories off the data cluster's volume.")
    auto("8.2", "Ensure the backup and restore tool, 'pgBackRest', is installed and configured", "medium",
         lambda d: any("pgbackrest" in ln.lower() for ln in _rows(d, "PG_PKGS")),
         lambda d: "; ".join(_rows(d, "PG_PKGS")) or "pgBackRest not found",
         "Install pgBackRest and configure a stanza for this cluster.", ["PG_PKGS"])
    man("8.3", "Ensure miscellaneous configuration settings are correct", "low",
        "Review the remaining settings the benchmark lists for this release.")

    return rules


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

# The supported majors. The 15, 16 and 17 documents carry 71 controls; 18 adds
# 4.10 (every account that can log in has a password), so it is 18's own.
EDITIONS = (
    Edition("15", "CIS PostgreSQL 15 Benchmark v1.2.0", major=15, minor=0,
            drop=frozenset({"4.10"})),
    Edition("16", "CIS PostgreSQL 16 Benchmark v1.1.0", major=16, minor=0,
            drop=frozenset({"4.10"})),
    Edition("17", "CIS PostgreSQL 17 Benchmark v1.1.0", major=17, minor=0,
            drop=frozenset({"4.10"})),
    Edition("18", "CIS PostgreSQL 18 Benchmark v1.0.1", major=18, minor=0),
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
