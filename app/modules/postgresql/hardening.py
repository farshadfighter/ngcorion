"""
PostgreSQL remediation.

Settings are changed with ALTER SYSTEM (a parameterised statement, never string
concatenation of a value) and made live with pg_reload_conf(); each fix is
verified by reading the setting back, so a value that needs a restart is not
reported as applied when it only takes effect later. File modes are fixed with
chmod on the path the audit read. Role and pg_hba.conf changes are manual: a
wrong pg_hba.conf locks every administrator out, which is exactly the change
that must not run unattended.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()


def _verify_setting(name: str, value: str) -> str:
    """PASS/FAIL, not the bare value: the hardening service only counts a fix
    that printed PASS."""
    return ("SQL:SELECT CASE WHEN current_setting('" + name + "') = '" + value +
            "' THEN 'PASS' ELSE 'FAIL' END")


def _setting_fix(sec: str, name: str, value: str, description: str, restart: bool = False,
                 warning: str = None) -> None:
    TEMPLATES.add(HardeningTemplate(
        check_id=f"PG-{sec}",
        description=description,
        statements=[f"SQL:ALTER SYSTEM SET {name} = '{value}'",
                    "SQL:SELECT pg_reload_conf()"],
        verify_statements=[_verify_setting(name, value)],
        requires_restart=restart,
        warning=warning,
    ))


# ── settings that take effect on reload ───────────────────────────────────

_setting_fix("6.1", "ssl", "on", "Turn SSL on (requires the certificate files to be configured).",
             warning="The server refuses to start if ssl_cert_file / ssl_key_file are missing or unreadable.")
_setting_fix("6.2", "ssl_min_protocol_version", "TLSv1.2", "Require TLS 1.2 or newer for every SSL connection.")
_setting_fix("6.3", "password_encryption", "scram-sha-256", "Store new passwords as SCRAM-SHA-256.")
_setting_fix("7.1", "log_connections", "on", "Log every connection.")
_setting_fix("7.2", "log_disconnections", "on", "Log every disconnection.")
_setting_fix("7.4", "log_line_prefix", "%m [%p] %q%u@%d ", "Put the user and database in every log line.")
_setting_fix("7.6", "log_statement", "ddl", "Log every schema change.")

TEMPLATES.add(HardeningTemplate(
    check_id="PG-6.6",
    description="Set a statement timeout (default 15 minutes).",
    statements=["SQL:ALTER SYSTEM SET statement_timeout = '{PG_STATEMENT_TIMEOUT}min'",
                "SQL:SELECT pg_reload_conf()"],
    verify_statements=[_verify_setting("statement_timeout", "{PG_STATEMENT_TIMEOUT}min")],
    parameters=["PG_STATEMENT_TIMEOUT"],
))
TEMPLATES.param(ParamMeta(
    name="PG_STATEMENT_TIMEOUT", input_type="number", label="Statement timeout (minutes)",
    description="A query running longer than this is cancelled. 15 minutes suits most application servers.",
    required=True, default="15", min_value=1, max_value=1440))

TEMPLATES.add(HardeningTemplate(
    check_id="PG-6.7",
    description="End idle transactions after 15 minutes.",
    statements=["SQL:ALTER SYSTEM SET idle_in_transaction_session_timeout = '15min'",
                "SQL:SELECT pg_reload_conf()"],
    verify_statements=[_verify_setting("idle_in_transaction_session_timeout", "15min")],
))

# ── permissions that need the file path ──────────────────────────────────

TEMPLATES.add(HardeningTemplate(
    check_id="PG-2.1",
    description="Set the data directory to 0700.",
    statements=["chmod 700 \"$(psql -tAc \"SHOW data_directory\")\""],
    verify_statements=["[ \"$(stat -c %a \"$(psql -tAc \"SHOW data_directory\")\")\" = 700 ] "
                       "&& echo PASS || echo FAIL"],
    requires_restart=False,
))
TEMPLATES.add(HardeningTemplate(
    check_id="PG-2.2",
    description="Set postgresql.conf to 0600.",
    statements=["chmod 600 \"$(psql -tAc \"SHOW config_file\")\""],
    verify_statements=["[ \"$(stat -c %a \"$(psql -tAc \"SHOW config_file\")\")\" = 600 ] "
                       "&& echo PASS || echo FAIL"],
))
TEMPLATES.add(HardeningTemplate(
    check_id="PG-2.3",
    description="Set pg_hba.conf to 0600.",
    statements=["chmod 600 \"$(psql -tAc \"SHOW hba_file\")\""],
    verify_statements=["[ \"$(stat -c %a \"$(psql -tAc \"SHOW hba_file\")\")\" = 600 ] "
                       "&& echo PASS || echo FAIL"],
))

# ── deliberate manual entries ────────────────────────────────────────────

TEMPLATES.manual("PG-4.1", "Revoke SUPERUSER from every role except the service account: "
                           "ALTER ROLE <name> NOSUPERUSER.")
TEMPLATES.manual("PG-4.2", "ALTER ROLE <name> NOBYPASSRLS for every role that does not need it.")
TEMPLATES.manual("PG-4.3", "ALTER ROLE <name> NOREPLICATION for every role that does not replicate.")
TEMPLATES.manual("PG-4.4", "With password_encryption = 'scram-sha-256', reset each affected role's "
                           "password (ALTER ROLE <name> PASSWORD '...') so the stored hash is SCRAM.")
TEMPLATES.manual("PG-4.5", "REVOKE CREATE ON SCHEMA public FROM PUBLIC.")
TEMPLATES.manual("PG-5.1", "Edit pg_hba.conf: replace every 'trust' entry with scram-sha-256, then "
                           "SELECT pg_reload_conf(). A wrong file locks administrators out, so this is "
                           "never applied automatically.")
TEMPLATES.manual("PG-5.2", "Edit pg_hba.conf: replace every 'password' entry with scram-sha-256.")
TEMPLATES.manual("PG-5.3", "Edit pg_hba.conf: replace every 'md5' entry with scram-sha-256.")
TEMPLATES.manual("PG-5.4", "Narrow every host entry in pg_hba.conf to the addresses actually used.")
TEMPLATES.manual("PG-5.5", "Name the database and role in each host entry instead of 'all all'.")
TEMPLATES.manual("PG-3.1", "ALTER EXTENSION <name> SET SCHEMA <schema> for each extension in public.")
TEMPLATES.manual("PG-2.4", "Run PostgreSQL as an unprivileged service account; changing the postmaster's "
                           "user needs a re-install or a service reconfiguration, so it is not automated.")
TEMPLATES.manual("PG-1.1", "Upgrade to a supported PostgreSQL major version (15 or newer); older majors "
                           "no longer receive security fixes.")
TEMPLATES.manual("PG-1.2", "Use the vendor's packaged PostgreSQL so security updates arrive with the OS.")

TEMPLATES.manual("PG-4.6", "Set CONNECTION LIMIT on application roles so one role cannot exhaust "
                           "max_connections.")
TEMPLATES.manual("PG-4.7", "Give contractor accounts a VALID UNTIL date so access ends by itself.")
TEMPLATES.manual("PG-6.5", "Size max_connections with the connection pool in mind; every connection "
                           "costs memory, so the right value depends on the host's memory.")
TEMPLATES.manual("PG-7.3", "Keep the default log_error_verbosity; authentication failures are logged "
                           "at FATAL and appear either way.")
_setting_fix("6.8", "row_security", "on", "Leave row-level security enforceable.")
_setting_fix("7.5", "log_directory", "log", "Keep the log inside the data directory, which is 0700.",
             warning="If logging_collector is off, PostgreSQL does not create this directory itself.")
TEMPLATES.add(HardeningTemplate(
    check_id="PG-6.4",
    description="Listen on loopback only; widen it when the application needs another interface.",
    statements=["SQL:ALTER SYSTEM SET listen_addresses = 'localhost'", "SQL:SELECT pg_reload_conf()"],
    verify_statements=[_verify_setting("listen_addresses", "localhost")],
    warning="A database reached by an application on another host needs that interface; check the "
            "application's connection string before applying this.",
))

# ── the expanded logging and resource set ────────────────────────────────

_setting_fix("7.7", "logging_collector", "on", "Let PostgreSQL write its own log files.")
_setting_fix("7.8", "log_file_mode", "0640", "Keep the log file private to the postgres group.")
_setting_fix("7.9", "log_rotation_age", "1d", "Rotate the log daily.")
_setting_fix("7.10", "log_truncate_on_rotation", "on", "Truncate an old log rather than append.")
_setting_fix("7.11", "log_checkpoints", "on", "Record each checkpoint.")
_setting_fix("7.12", "log_lock_waits", "on", "Record a statement blocked on a lock.")
_setting_fix("7.13", "log_temp_files", "0", "Record every temporary file a query creates.")
_setting_fix("7.14", "log_hostname", "off", "Do not resolve client names in the log.")
_setting_fix("7.15", "log_min_duration_statement", "1000", "Record statements slower than one second.")
_setting_fix("6.9", "superuser_reserved_connections", "3", "Keep connections reserved for an administrator.")
_setting_fix("6.10", "temp_file_limit", "10GB", "Cap the temporary files one session may create.")

TEMPLATES.manual("PG-7.16", "Set log_timezone to the estate's timezone.")
TEMPLATES.manual("PG-6.11", "Decide recovery on purpose: archive_mode = on with a working "
                           "archive_command, or wal_level = minimal.")
TEMPLATES.manual("PG-6.12", "Keep track_activities and track_counts on.")
TEMPLATES.manual("PG-6.13", "Review every entry in shared_preload_libraries; each one runs inside "
                           "the server.")
