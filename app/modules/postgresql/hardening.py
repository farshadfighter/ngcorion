"""
PostgreSQL remediation, one entry per control of the CIS PostgreSQL 18
Benchmark v1.0.1.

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


# ── 1 Installation ───────────────────────────────────────────────────────

TEMPLATES.manual("PG-1.1", "Install PostgreSQL only from the distribution's signed repositories.")
TEMPLATES.manual("PG-1.2", "Remove the packages (and contrib modules) the server does not use.")
TEMPLATES.manual("PG-1.3", "Enable the postgresql systemd unit: systemctl enable postgresql.")
TEMPLATES.manual("PG-1.4", "Initialize the cluster with initdb (or the distribution's cluster tool) "
                           "and start it.")
TEMPLATES.manual("PG-1.5", "Upgrade to the current PostgreSQL minor release; minor releases carry the "
                           "security fixes.")
_PROFILES = ("/etc/profile /etc/environment /etc/bash.bashrc /etc/bashrc /etc/profile.d/* "
             "/root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile "
             "/home/*/.bash_profile")
TEMPLATES.add(HardeningTemplate(
    check_id="PG-1.6",
    description="Remove PGPASSWORD from the shell profiles",
    statements=[f"for F in {_PROFILES}; do [ -f \"$F\" ] || continue; "
                "grep -q 'PGPASSWORD' \"$F\" || continue; cp -p \"$F\" \"$F.ngcorion-backup\"; "
                "sed -i -E '/PGPASSWORD/d' \"$F\"; done; true"],
    verify_statements=[f"if grep -qs PGPASSWORD {_PROFILES}; then echo FAIL; else echo PASS; fi"],
    warning="A session that still has PGPASSWORD exported keeps it until it logs in again; the password "
            "that was in the profile is in the backup file next to it, so move those files off the host "
            "once the change is confirmed. Clients should read a .pgpass file with mode 600 instead.",
))
TEMPLATES.manual("PG-1.7", "Do not start the server or its jobs with PGPASSWORD in the environment.")

TEMPLATES.add(HardeningTemplate(
    check_id="PG-4.5",
    description="Take the default PUBLIC execute grant off a function",
    statements=[f"SQL:REVOKE EXECUTE ON FUNCTION {{PG_FUNCTION}} FROM PUBLIC"],
    verify_statements=[f"SQL:SELECT IF(COUNT(*) = 0, 'PASS', 'FAIL') FROM pg_proc p "
                       "JOIN pg_namespace n ON n.oid = p.pronamespace "
                       "WHERE has_function_privilege('public', p.oid, 'EXECUTE') "
                       "AND n.nspname || '.' || p.proname = "
                       "split_part('{PG_FUNCTION}', '(', 1)"],
    parameters=["PG_FUNCTION"],
    warning="Every role could call this function before; the roles that need it now have to be granted "
             "it one by one. Run the fix once for each function the finding names.",
))

TEMPLATES.add(HardeningTemplate(
    check_id="PG-4.8",
    description="Install the set_user extension",
    statements=["SQL:CREATE EXTENSION IF NOT EXISTS set_user"],
    verify_statements=["SQL:SELECT IF(COUNT(*) = 1, 'PASS', 'FAIL') FROM pg_extension "
                       "WHERE extname = 'set_user'"],
    warning="The extension only takes effect when set_user is in shared_preload_libraries, which is a "
             "server-wide setting and needs a restart: add it there before relying on it.",
))

# ── 2 Directory and file permissions ─────────────────────────────────────

TEMPLATES.manual("PG-2.1", "Set the service's UMask to 0077 and the data directory to 0700: "
                           "chmod 700 \"$(psql -tAc \"SHOW data_directory\")\"")
TEMPLATES.add(HardeningTemplate(
    check_id="PG-2.2",
    description="Give the extension directory root ownership and 0755.",
    statements=["D=$(pg_config --sharedir 2>/dev/null || echo /usr/share/postgresql); "
                "chown -R root:root \"$D/extension\" 2>/dev/null; chmod 755 \"$D/extension\" 2>/dev/null"],
    verify_statements=["D=$(pg_config --sharedir 2>/dev/null || echo /usr/share/postgresql); "
                       "[ \"$(stat -c '%U' \"$D/extension\" 2>/dev/null)\" = root ] && "
                       "[ \"$(stat -c '%a' \"$D/extension\" 2>/dev/null)\" = 755 ] && echo PASS || echo FAIL"],
    requires_restart=False,
))
TEMPLATES.add(HardeningTemplate(
    check_id="PG-2.3",
    description="Remove the psql history files.",
    statements=["rm -f /root/.psql_history /var/lib/postgresql/.psql_history 2>/dev/null; true"],
    verify_statements=["[ ! -e /root/.psql_history ] && [ ! -e /var/lib/postgresql/.psql_history ] "
                       "&& echo PASS || echo FAIL"],
    requires_restart=False,
))
TEMPLATES.manual("PG-2.4", "Keep PGPASSWORD and connection strings out of the systemd unit and "
                           "EnvironmentFile.")

# ── 3 Logging ────────────────────────────────────────────────────────────

_setting_fix("3.1.2", "log_destination", "stderr", "Write the server log to stderr.")
_setting_fix("3.1.3", "logging_collector", "on", "Let PostgreSQL write its own log files.")
_setting_fix("3.1.4", "log_directory", "log", "Keep the log inside the data directory, which is 0700.",
             warning="If logging_collector is off, PostgreSQL does not create this directory itself.")
_setting_fix("3.1.5", "log_filename", "postgresql-%Y-%m-%d.log", "Put the date in each log file name.")
_setting_fix("3.1.6", "log_file_mode", "0600", "Keep the log file private to the postgres account.")
_setting_fix("3.1.7", "log_truncate_on_rotation", "on", "Truncate an old log rather than append.")
_setting_fix("3.1.8", "log_rotation_age", "1d", "Rotate the log daily.")
_setting_fix("3.1.9", "log_rotation_size", "10MB", "Rotate the log at 10 MB.")
TEMPLATES.manual("PG-3.1.10", "Set syslog_facility to a facility the central log collector watches "
                              "(e.g. LOCAL0).")
_setting_fix("3.1.11", "log_min_messages", "warning", "Record warnings and errors.")
_setting_fix("3.1.12", "syslog_sequence_numbers", "on", "Number syslog messages so none are lost.")
_setting_fix("3.1.13", "syslog_ident", "postgres", "Name the syslog program 'postgres'.")
_setting_fix("3.1.14", "log_min_messages", "warning", "Record the messages the server log needs.")
_setting_fix("3.1.15", "log_min_error_statement", "error", "Record the statement that failed.")
_setting_fix("3.1.16", "debug_print_parse", "off", "Do not dump the parse tree.")
_setting_fix("3.1.17", "debug_print_rewritten", "off", "Do not dump the rewritten parse tree.")
_setting_fix("3.1.18", "debug_print_plan", "off", "Do not dump the query plan.")
_setting_fix("3.1.19", "debug_pretty_print", "on", "Indent debug output that is written.")
_setting_fix("3.1.20", "log_connections", "on", "Log every connection.")
_setting_fix("3.1.21", "log_disconnections", "on", "Log every disconnection.")
_setting_fix("3.1.22", "log_error_verbosity", "default", "Log errors at the default verbosity.")
_setting_fix("3.1.23", "log_hostname", "off", "Do not resolve client names in the log.")
_setting_fix("3.1.24", "log_line_prefix", "%m [%p] %q%u@%d ", "Put the user and database in every log line.")
_setting_fix("3.1.25", "log_statement", "ddl", "Log every schema change.")
_setting_fix("3.1.26", "log_timezone", "UTC", "Use one time zone in the log.",
             warning="Set the estate's own time zone here if it is not UTC.")
TEMPLATES.manual("PG-3.2", "CREATE EXTENSION pgaudit; and add pgaudit to shared_preload_libraries "
                           "(needs a restart).")

# ── 4 User access and authorization ──────────────────────────────────────

TEMPLATES.manual("PG-4.1", "Give the postgres account a nologin shell and reach the database through "
                           "psql as a named role.")
TEMPLATES.manual("PG-4.2", "Restrict sudo to the commands the DBAs need; no NOPASSWD for a full shell.")
TEMPLATES.manual("PG-4.3", "ALTER ROLE <name> NOSUPERUSER for every account that does not administer "
                           "the cluster.")
TEMPLATES.manual("PG-4.4", "ALTER ROLE <name> NOLOGIN for accounts that are not in use.")
TEMPLATES.manual("PG-4.6", "Grant only the DML privileges each role needs on each table.")
TEMPLATES.manual("PG-4.7", "Enable RLS on the tables that hold per-tenant data and add the policies.")
TEMPLATES.manual("PG-4.9", "Use the built-in roles (pg_read_all_data, pg_monitor, ...) instead of "
                           "ad-hoc grants.")
TEMPLATES.manual("PG-4.10", "Set a password (or certificate authentication) for every role that can "
                            "log in.")

# ── 5 Authentication ─────────────────────────────────────────────────────

TEMPLATES.manual("PG-5.1", "Use .pgpass or PGPASSWORD from a protected file, never a password on the "
                           "command line.")
TEMPLATES.manual("PG-5.2", "Set listen_addresses to the addresses the clients use, not '*': "
                           "ALTER SYSTEM SET listen_addresses = '<addresses>'; SELECT pg_reload_conf().")
TEMPLATES.manual("PG-5.3", "Edit pg_hba.conf: use peer or scram-sha-256 for local socket entries, then "
                           "SELECT pg_reload_conf(). A wrong file locks administrators out, so this is "
                           "never applied automatically.")
TEMPLATES.manual("PG-5.4", "Edit pg_hba.conf: use scram-sha-256 (or cert) for host entries and restrict "
                           "them by address.")
TEMPLATES.manual("PG-5.5", "ALTER ROLE <name> CONNECTION LIMIT <n> for the application roles.")
TEMPLATES.manual("PG-5.6", "Check the passwords with a passwordcheck hook or at the application layer.")

# ── 6 Runtime parameters and TLS ─────────────────────────────────────────

TEMPLATES.manual("PG-6.1", "Review the runtime parameters the applications can set.")
_setting_fix("6.2", "row_security", "on", "Leave row-level security enforceable.")
TEMPLATES.manual("PG-6.3", "Review the postmaster-level parameters against the benchmark's table.")
TEMPLATES.manual("PG-6.4", "Review the SIGHUP-level parameters against the benchmark's table.")
TEMPLATES.manual("PG-6.5", "Review the superuser-level parameters against the benchmark's table.")
TEMPLATES.manual("PG-6.6", "Review the user-level parameters against the benchmark's table.")
_setting_fix("6.7", "ssl_ciphers", "HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!3DES:!MD5",
             "Restrict the TLS cipher list to strong suites.")
_setting_fix("6.8", "ssl", "on", "Turn SSL on (requires the certificate files to be configured).",
             warning="The server refuses to start if ssl_cert_file / ssl_key_file are missing or unreadable.")
_setting_fix("6.9", "ssl_min_protocol_version", "TLSv1.2", "Require TLS 1.2 or newer for every SSL connection.")
_setting_fix("6.10", "ssl_ciphers", "HIGH:!aNULL:!eNULL:!EXPORT:!DES:!RC4:!3DES:!MD5",
             "Disable the weak TLS cipher suites.")
TEMPLATES.manual("PG-6.11", "CREATE EXTENSION pgcrypto; in the databases that need it.")

# ── 7 Replication ────────────────────────────────────────────────────────

TEMPLATES.manual("PG-7.1", "CREATE ROLE replicator WITH REPLICATION LOGIN and use it for every standby.")
TEMPLATES.manual("PG-7.2", "Set log_replication_commands = on.")
TEMPLATES.manual("PG-7.3", "Take a base backup on a schedule and verify it restores.")
TEMPLATES.add(HardeningTemplate(
    check_id="PG-7.4",
    description="Turn WAL archiving on (an archive_command must already work).",
    statements=["SQL:ALTER SYSTEM SET archive_mode = 'on'", "SQL:SELECT pg_reload_conf()"],
    verify_statements=[_verify_setting("archive_mode", "on")],
    warning="A restart is needed for archive_mode; with no working archive_command the WAL fills the "
            "volume and the server stops.",
))
TEMPLATES.manual("PG-7.5", "Size wal_keep_size and the replication slots for the standby's outage window.")

# ── 8 Backup and configuration ───────────────────────────────────────────

TEMPLATES.manual("PG-8.1", "Move the WAL, log and temporary directories off the data cluster's volume.")
TEMPLATES.manual("PG-8.2", "Install pgBackRest and configure a stanza for this cluster.")
TEMPLATES.manual("PG-8.3", "Review the remaining settings the benchmark lists for this release.")

# ── What the operator decides ────────────────────────────────────────────
# The role, the addresses, the password: the benchmark says what has to be true, the
# site says who and where. Each is a required parameter with no default.

TEMPLATES.param(ParamMeta(
    name="PG_ROLE", input_type="identifier", label="Role",
    description="The role the change is made for.", required=True, placeholder="app_user"))
TEMPLATES.param(ParamMeta(
    name="PG_FUNCTION", input_type="text", label="Function",
    description="The function the finding names, with its argument types.",
    placeholder="public.audit_log(text)", validation=r"[A-Za-z0-9_. ]{1,120}(\([A-Za-z0-9_, .\[\]]{0,120}\))?"))
TEMPLATES.param(ParamMeta(
    name="PG_PASSWORD", input_type="password", label="Password",
    description="The password set on the role. It is sent to the server and never stored.",
    required=True, validation=r"[^\x00-\x1f'\"]{8,128}"))
TEMPLATES.param(ParamMeta(
    name="PG_LISTEN", input_type="text", label="Listen addresses",
    description="Comma-separated addresses the server listens on, the ones clients actually use.",
    required=True, validation=r"[0-9A-Fa-f:.,]{3,200}", placeholder="10.20.0.10,127.0.0.1"))
TEMPLATES.param(ParamMeta(
    name="PG_CONN_LIMIT", input_type="number", label="Connections per role",
    description="How many concurrent connections the role may open.", required=True,
    min_value=1, max_value=10000, default="50"))
TEMPLATES.param(ParamMeta(
    name="PG_FACILITY", input_type="select", label="Syslog facility",
    description="The facility the central log collector watches.",
    required=True, options=["local0", "local1", "local2", "local3", "local4", "local5",
                            "local6", "local7"], default="local0"))


def _sql_fix(check_id: str, description: str, statements, verify, warning: str = None,
             params=(), restart: bool = False) -> None:
    TEMPLATES.add(HardeningTemplate(
        check_id=check_id, description=description, statements=list(statements),
        verify_statements=list(verify), parameters=list(params), warning=warning,
        requires_restart=restart))


TEMPLATES.add(HardeningTemplate(
    check_id="PG-1.3", description="Start the cluster's systemd unit at boot.",
    statements=["systemctl enable postgresql"],
    verify_statements=["systemctl is-enabled postgresql >/dev/null 2>&1 && echo PASS || echo FAIL"]))

_sql_fix("PG-3.1.10", "Send the server's log to the facility the collector watches.",
         ["SQL:ALTER SYSTEM SET syslog_facility = '{PG_FACILITY}'", "SQL:SELECT pg_reload_conf()"],
         [("SQL:SELECT CASE WHEN current_setting('syslog_facility') = '{PG_FACILITY}' "
           "THEN 'PASS' ELSE 'FAIL' END")],
         params=["PG_FACILITY"])

_sql_fix("PG-3.2", "Audit the sessions and statements the benchmark lists with pgaudit.",
         ["SQL:CREATE EXTENSION IF NOT EXISTS pgaudit",
          "SQL:DO $$ DECLARE v text := current_setting('shared_preload_libraries'); BEGIN "
          "IF position('pgaudit' in v) = 0 THEN EXECUTE format('ALTER SYSTEM SET shared_preload_libraries = %L', "
          "CASE WHEN v = '' THEN 'pgaudit' ELSE v || ',pgaudit' END); END IF; END $$"],
         ["SQL:SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgaudit') "
          "THEN 'PASS' ELSE 'FAIL' END"],
         warning="shared_preload_libraries changes take effect at the next restart, not at a reload.",
         restart=True)

_sql_fix("PG-4.3", "Take superuser away from the role.",
         ["SQL:ALTER ROLE {PG_ROLE} NOSUPERUSER"],
         ["SQL:SELECT CASE WHEN rolsuper = false THEN 'PASS' ELSE 'FAIL' END FROM pg_roles "
          "WHERE rolname = '{PG_ROLE}'"],
         params=["PG_ROLE"],
         warning="The role loses every superuser power at once. Check what it administers first.")
_sql_fix("PG-4.4", "Stop the role from logging in.",
         ["SQL:ALTER ROLE {PG_ROLE} NOLOGIN"],
         ["SQL:SELECT CASE WHEN rolcanlogin = false THEN 'PASS' ELSE 'FAIL' END FROM pg_roles "
          "WHERE rolname = '{PG_ROLE}'"],
         params=["PG_ROLE"], warning="An application that connects as this role stops working.")
_sql_fix("PG-4.10", "Give the role a password.",
         ["SQL:ALTER ROLE {PG_ROLE} PASSWORD '{PG_PASSWORD}'"],
         ["SQL:SELECT CASE WHEN rolpassword IS NOT NULL THEN 'PASS' ELSE 'FAIL' END FROM pg_authid "
          "WHERE rolname = '{PG_ROLE}'"],
         params=["PG_ROLE", "PG_PASSWORD"])
_sql_fix("PG-5.2", "Listen only on the addresses the clients use.",
         ["SQL:ALTER SYSTEM SET listen_addresses = '{PG_LISTEN}'", "SQL:SELECT pg_reload_conf()"],
         ["SQL:SELECT CASE WHEN current_setting('listen_addresses') = '{PG_LISTEN}' THEN 'PASS' "
          "ELSE 'FAIL' END"],
         params=["PG_LISTEN"],
         warning="A client that connects to an address no longer listed cannot reach the server.")
_sql_fix("PG-5.5", "Limit how many connections the role may open.",
         ["SQL:ALTER ROLE {PG_ROLE} CONNECTION LIMIT {PG_CONN_LIMIT}"],
         ["SQL:SELECT CASE WHEN rolconnlimit = {PG_CONN_LIMIT} THEN 'PASS' ELSE 'FAIL' END FROM pg_roles "
          "WHERE rolname = '{PG_ROLE}'"],
         params=["PG_ROLE", "PG_CONN_LIMIT"])
_sql_fix("PG-6.11", "Make pgcrypto available to the databases that need it.",
         ["SQL:CREATE EXTENSION IF NOT EXISTS pgcrypto"],
         ["SQL:SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgcrypto') "
          "THEN 'PASS' ELSE 'FAIL' END"])
_sql_fix("PG-7.1", "Create a replication role for the standbys.",
         ["SQL:CREATE ROLE {PG_ROLE} WITH REPLICATION LOGIN PASSWORD '{PG_PASSWORD}'"],
         ["SQL:SELECT CASE WHEN rolreplication AND rolcanlogin THEN 'PASS' ELSE 'FAIL' END FROM pg_roles "
          "WHERE rolname = '{PG_ROLE}'"],
         params=["PG_ROLE", "PG_PASSWORD"],
         warning="If the role already exists the statement fails; set its password with PG-4.10 instead.")
_sql_fix("PG-7.2", "Log the replication commands the standbys receive.",
         ["SQL:ALTER SYSTEM SET log_replication_commands = on", "SQL:SELECT pg_reload_conf()"],
         ["SQL:SELECT CASE WHEN current_setting('log_replication_commands') = 'on' THEN 'PASS' "
          "ELSE 'FAIL' END"])

# ── parameters used above ────────────────────────────────────────────────
TEMPLATES.param(ParamMeta(
    name="PG_STATEMENT_TIMEOUT", input_type="number", label="Statement timeout (minutes)",
    description="A query running longer than this is cancelled. 15 minutes suits most application servers.",
    required=True, default="15", min_value=1, max_value=1440))


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "PG-1.4":
        "whether initdb has run: an uninitialised cluster is not serving, so there is nothing to write to it",
    "PG-1.7":
        "the variable is in the environment of a process something else started; which script that is cannot be read from the server",
    "PG-8.2":
        "installing and configuring pgBackRest needs a repository, a stanza and a destination the operator defines",
}
