"""
Read-only collection for a PostgreSQL audit.

SQL (scripts starting with "SQL:") runs through psql with the database login
given in the request; everything else runs as root over SSH. Nothing secret is
collected: role passwords are never read (only whether a role can sign in and
whether its password is stored as SCRAM-SHA-256), and pg_hba.conf is read as a
file so the authentication methods can be judged without touching credentials.

Sections
  PG_VERSION     server_version and version()
  PG_SETTINGS    the settings the checks judge (JSON: name -> setting)
  PG_ROLES       sign-in roles and their attributes (JSON array)
  PG_SUPERUSERS  roles with SUPERUSER
  PG_PUBLIC      privileges granted to PUBLIC on schemas
  PG_PUBLIC_FUNCTIONS  functions PUBLIC can execute
  PG_DATABASES   databases with their public-schema grants
  PG_EXTENSIONS  installed extensions
  PG_HBA         pg_hba.conf, line by line
  PG_IDENT       pg_ident.conf
  PG_FILES       data directory, configuration and log file modes and owners
  PG_PROC        the postmaster process owner and command line
  PG_LISTEN      listen_addresses and ssl settings
  PG_SYSTEMD     the postgresql systemd units and their enablement
  PG_ENV         profile files that set PGPASSWORD
  PG_HISTORY     psql history files (mode and owner only)
  PG_PKGS        whether pgBackRest is installed
"""

import re
from typing import Dict

from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.rules import assemble

NO_PSQL = "NO_PSQL"


def _sql(query: str) -> str:
    return SQL_PREFIX + query


# One query per section: psql -A -t prints one value per line, so the JSON is
# assembled server-side and parsed here.
_SETTINGS = (
    "SELECT json_object_agg(name, setting) FROM pg_settings WHERE name IN ("
    "'ssl','ssl_min_protocol_version','password_encryption','log_connections','log_disconnections',"
    "'log_duration','log_error_verbosity','log_hostname','log_line_prefix','log_statement',"
    "'log_timezone','logging_collector','log_directory','log_file_mode','log_rotation_age',"
    "'log_truncate_on_rotation','log_min_duration_statement','log_checkpoints','log_lock_waits',"
    "'log_temp_files','data_directory','config_file','hba_file','ident_file','listen_addresses',"
    "'port','max_connections','superuser_reserved_connections','statement_timeout',"
    "'idle_in_transaction_session_timeout','row_security','temp_file_limit','shared_preload_libraries',"
    "'password_encryption','archive_mode','wal_level','track_activities','track_counts',"
    "'log_destination','log_filename','log_rotation_size','syslog_facility','syslog_ident',"
    "'syslog_sequence_numbers','syslog_split_messages','log_min_messages','log_min_error_statement',"
    "'debug_print_parse','debug_print_rewritten','debug_print_plan','debug_pretty_print',"
    "'ssl_ciphers','ssl','archive_command','archive_timeout','wal_keep_size')"
)

_ROLES = (
    "SELECT COALESCE(json_agg(json_build_object("
    "'name', rolname, 'super', rolsuper, 'create_db', rolcreatedb, 'create_role', rolcreaterole, "
    "'inherit', rolinherit, 'login', rolcanlogin, 'replication', rolreplication, "
    "'bypass_rls', rolbypassrls, 'conn_limit', rolconnlimit, 'valid_until', "
    "CASE WHEN rolvaliduntil IS NULL THEN NULL ELSE rolvaliduntil::text END, "
    "'has_password', (rolpassword IS NOT NULL), "
    "'scram', (rolpassword LIKE 'SCRAM-SHA-256%'), "
    "'md5', (rolpassword LIKE 'md5%')"
    ")), '[]') FROM pg_roles WHERE rolcanlogin"
)

_SUPERUSERS = _sql("SELECT COALESCE(json_agg(rolname), '[]') FROM pg_roles WHERE rolsuper AND rolcanlogin")

_PUBLIC = (
    "SELECT COALESCE(json_agg(json_build_object('schema', n.nspname, "
    "'create', has_schema_privilege('public', n.oid, 'CREATE'), "
    "'usage', has_schema_privilege('public', n.oid, 'USAGE'))), '[]') "
    "FROM pg_namespace n WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema'"
)

_PUBLIC_FUNCTIONS = (
    "SELECT COALESCE(json_agg(json_build_object('schema', n.nspname, 'function', p.proname)), '[]') "
    "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
    "WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' "
    "AND has_function_privilege('public', p.oid, 'EXECUTE')"
)

_DATABASES = (
    "SELECT COALESCE(json_agg(json_build_object('name', datname, 'allow_conn', datallowconn, "
    "'template', datistemplate, 'encoding', pg_encoding_to_char(encoding), "
    "'owner', pg_get_userbyid(datdba))), '[]') FROM pg_database"
)

_EXTENSIONS = (
    "SELECT COALESCE(json_agg(json_build_object('name', extname, 'schema', n.nspname, "
    "'version', extversion)), '[]') FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace"
)

SQL_COMMANDS: Dict[str, str] = {
    "PG_VERSION": _sql("SELECT current_setting('server_version') || '|' || version()"),
    "PG_SETTINGS": _sql(_SETTINGS),
    "PG_ROLES": _sql(_ROLES),
    "PG_SUPERUSERS": _SUPERUSERS,
    "PG_PUBLIC": _sql(_PUBLIC),
    "PG_PUBLIC_FUNCTIONS": _sql(_PUBLIC_FUNCTIONS),
    "PG_DATABASES": _sql(_DATABASES),
    "PG_EXTENSIONS": _sql(_EXTENSIONS),
}

# The files the checks judge: modes and owners, never content (pg_hba.conf is
# read separately because the authentication methods themselves are judged).
_PG_FILES_CMD = (
    "D=$(psql -tAc \"SHOW data_directory\" 2>/dev/null); "
    "for f in \"$D\" \"$D/pg_hba.conf\" \"$D/pg_ident.conf\" \"$D/postgresql.conf\" "
    "\"$D/postgresql.auto.conf\" \"$D/base\" \"$D/pg_wal\" \"/etc/postgresql\"; do "
    "[ -e \"$f\" ] && echo \"$f|$(stat -c '%a|%U|%G' \"$f\" 2>/dev/null)\"; done; echo END"
)

_PG_PROC_CMD = (
    "for d in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $d/cmdline 2>/dev/null); [ -n \"$c\" ] || continue; "
    "set -- $c; [ \"$(basename \"$1\")\" = postgres ] && echo \"$(stat -c %U $d)|$c\"; done; echo END"
)

_PG_HBA_CMD = "psql -tAc \"SHOW hba_file\" 2>/dev/null | head -1 | xargs -r cat 2>/dev/null; echo END"
_PG_IDENT_CMD = "psql -tAc \"SHOW ident_file\" 2>/dev/null | head -1 | xargs -r cat 2>/dev/null; echo END"

_PG_SYSTEMD_CMD = (
    "systemctl list-unit-files 'postgresql*' --no-legend --no-pager 2>/dev/null | "
    "awk '{print $1 \"|\" $2}'; echo END"
)
_PG_ENV_CMD = (
    "grep -rIl 'PGPASSWORD' /etc/profile /etc/profile.d /root/.bashrc /root/.profile "
    "/root/.bash_profile 2>/dev/null | head -20; echo END"
)
_PG_HISTORY_CMD = (
    "for f in /root/.psql_history /var/lib/postgresql/.psql_history /home/*/.psql_history; do "
    "[ -e \"$f\" ] && echo \"$f|$(stat -c '%a|%U|%G' \"$f\" 2>/dev/null)\"; done; echo END"
)
_PG_PKGS_CMD = (
    "pgbackrest --version 2>/dev/null | head -1; "
    "rpm -q pgbackrest 2>/dev/null; dpkg-query -W -f='${Status} ${Version}' pgbackrest 2>/dev/null; echo END"
)

COLLECT_COMMANDS: Dict[str, str] = {
    "PG_SYSTEMD": _PG_SYSTEMD_CMD,
    "PG_ENV": _PG_ENV_CMD,
    "PG_HISTORY": _PG_HISTORY_CMD,
    "PG_PKGS": _PG_PKGS_CMD,
    "PG_HBA": _PG_HBA_CMD,
    "PG_IDENT": _PG_IDENT_CMD,
    "PG_FILES": _PG_FILES_CMD,
    "PG_PROC": _PG_PROC_CMD,
}


def collect(conn) -> str:
    """Every section, in the format the rule engine reads."""
    sections = {name: conn.run(cmd) for name, cmd in SQL_COMMANDS.items()}
    sections.update({name: conn.run(cmd) for name, cmd in COLLECT_COMMANDS.items()})
    return assemble(sections)


def redact(dump: str) -> str:
    """Remove the roles' password hashes if a server ever prints one.

    pg_roles.rolpassword is only read as a LIKE test (scram/md5), never selected,
    but a future query change must not leak a hash into the stored dump.
    """
    return re.sub(r"(SCRAM-SHA-256\$[^\s\"']+|md5[0-9a-f]{32})", "[redacted]", dump)
