"""
Read-only collection for a MariaDB audit.

MariaDB speaks the MySQL protocol, so the audit reuses the `mysql` client on the
host (scripts starting with "SQL:") and reads everything else as root over SSH.
The queries are MariaDB's own: `information_schema.GLOBAL_VARIABLES` and
`mysql.user` with MariaDB's column names, so a MariaDB server is not asked for
the MySQL 8 tables it does not have.

Nothing secret is collected: a password is only recorded as present or absent,
and option-file password values are blanked before the dump is stored.

Sections
  MDB_VERSION  the server version and its compile line
  MDB_VARS     global variables (JSON: name -> value)
  MDB_USERS    accounts, their authentication plugin and whether a password is set
  MDB_PRIVS    each account's global privileges (JSON array)
  MDB_PLUGINS  installed plugins and their state
  MDB_DBS      schemas
  MDB_CNF      the option files (password values blanked)
  MDB_FILES    data directory, configuration, error log and key file modes
  MDB_PROC     the mariadbd process owner and command line
"""

import re
from typing import Dict

from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.rules import assemble

NO_MARIADB = "NO_MARIADB"

_GLOBAL_PRIVS = (
    "Select", "Insert", "Update", "Delete", "Create", "Drop", "Reload", "Shutdown", "Process",
    "File", "Grant", "References", "Index", "Alter", "Show_db", "Super", "Create_tmp_table",
    "Lock_tables", "Execute", "Repl_slave", "Repl_client", "Create_view", "Show_view",
    "Create_routine", "Alter_routine", "Create_user", "Event", "Trigger",
)


def _sql(query: str) -> str:
    return SQL_PREFIX + query


def _priv_json() -> str:
    return "JSON_OBJECT(" + ", ".join(f"'{p.lower()}', {p}_priv = 'Y'" for p in _GLOBAL_PRIVS) + ")"


SQL_COMMANDS: Dict[str, str] = {
    "MDB_VERSION": _sql("SELECT VERSION()"),
    # require_secure_transport exists from MariaDB 11.4; the query tolerates its
    # absence on older releases because the JSON is built from the rows present.
    "MDB_VARS": _sql("SELECT JSON_OBJECTAGG(VARIABLE_NAME, VARIABLE_VALUE) "
                     "FROM information_schema.GLOBAL_VARIABLES"),
    "MDB_USERS": _sql(
        "SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT("
        "'user', User, 'host', Host, 'plugin', plugin, "
        "'has_password', COALESCE(Password, '') <> '', "
        "'locked', COALESCE(account_locked, 'N'), 'privs', " + _priv_json() + ")), JSON_ARRAY()) "
        "FROM mysql.user"),
    "MDB_PLUGINS": _sql("SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT('name', PLUGIN_NAME, "
                        "'status', PLUGIN_STATUS)), JSON_ARRAY()) FROM information_schema.PLUGINS"),
    "MDB_DBS": _sql("SELECT COALESCE(JSON_ARRAYAGG(SCHEMA_NAME), JSON_ARRAY()) "
                    "FROM information_schema.SCHEMATA"),
    # Schema-level privileges: who may create, drop or grant inside a schema.
    "MDB_DB_PRIVS": _sql(
        "SELECT COALESCE(JSON_ARRAYAGG(JSON_OBJECT('user', User, 'host', Host, 'db', Db, "
        "'grant', Grant_priv = 'Y', 'drop', Drop_priv = 'Y', 'alter', Alter_priv = 'Y', "
        "'create', Create_priv = 'Y')), JSON_ARRAY()) FROM mysql.db"),
    # Anonymous accounts are a separate row with an empty user name.
    "MDB_ANON": _sql("SELECT COUNT(*) FROM mysql.user WHERE User = ''"),
    # Accounts whose password is empty (not unix_socket).
    "MDB_EMPTY_PW": _sql(
        "SELECT COALESCE(JSON_ARRAYAGG(CONCAT(User, '@', Host)), JSON_ARRAY()) FROM mysql.user "
        "WHERE COALESCE(Password, '') = '' AND plugin NOT IN ('unix_socket', 'auth_socket')"),
}

_CNF = (
    "for f in /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/mariadb.cnf /etc/mysql/mariadb.conf.d/*.cnf "
    "/etc/mysql/conf.d/*.cnf /etc/my.cnf.d/*.cnf; do "
    "[ -f \"$f\" ] && { echo \"### $f\"; cat \"$f\"; }; done; echo END"
)

_RESOLVE = (
    "h=$(mariadbd --verbose --help 2>/dev/null || mysqld --verbose --help 2>/dev/null); "
    "v() { echo \"$h\" | awk -v k=\"$1\" '$1==k { if ($2 !~ /^\\(No/) print $2; exit }'; }; "
    "dd=$(v datadir); dd=${dd%/}/; [ \"$dd\" = / ] && dd=/var/lib/mysql/; "
    "abs() { case \"$1\" in ''|stderr|ON|OFF|TRUE|FALSE) ;; /*) echo \"$1\" ;; *) echo \"$dd${1#./}\" ;; esac; }; "
)

_FILES = (
    _RESOLVE +
    "st() { tag=$1; shift; for f in \"$@\"; do [ -n \"$f\" ] || continue; "
    "if [ -e \"$f\" ]; then printf '%s|' \"$tag\"; stat -c '%n|%U|%G|%a|%F' \"$f\"; "
    "else echo \"$tag|$f|-|-|-|missing\"; fi; done; }; "
    "st datadir \"$dd\"; "
    "st cnf /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/mariadb.cnf; "
    "e=$(abs \"$(v log-error)\"); st error_log \"$e\"; "
    "k=$(abs \"$(v ssl-key)\"); st ssl_key \"$k\"; "
    "echo END"
)

_ACCOUNT = (
    "id mysql 2>/dev/null || echo 'no-mysql-account'; "
    "echo \"shell=$(getent passwd mysql | cut -d: -f7)\"; "
    "echo \"umask=$(su -s /bin/sh mysql -c umask 2>/dev/null)\"; echo END"
)

_SSL_FILES = (
    "h=$(mariadbd --verbose --help 2>/dev/null || mysqld --verbose --help 2>/dev/null); "
    "v() { echo \"$h\" | awk -v k=\"$1\" '$1==k { if ($2 !~ /^\\(No/) print $2; exit }'; }; "
    "for f in \"$(v ssl-ca)\" \"$(v ssl-cert)\" \"$(v ssl-key)\" \"$(v datadir)\"mysql\"\"; do "
    "[ -n \"$f\" ] && [ -e \"$f\" ] && echo \"$f|$(stat -c '%a|%U|%G' \"$f\" 2>/dev/null)\"; done; echo END"
)

_PROC = (
    "for d in /proc/[0-9]*; do c=$(tr '\\0' ' ' < $d/cmdline 2>/dev/null); [ -n \"$c\" ] || continue; "
    "set -- $c; b=$(basename \"$1\"); { [ \"$b\" = mariadbd ] || [ \"$b\" = mysqld ]; } && "
    "echo \"$(stat -c %U $d)|$c\"; done; echo END"
)

SHELL_COMMANDS: Dict[str, str] = {
    "MDB_CNF": _CNF, "MDB_FILES": _FILES, "MDB_PROC": _PROC,
    "MDB_ACCOUNT": _ACCOUNT, "MDB_SSL_FILES": _SSL_FILES,
}

_PASSWORD_LINE = re.compile(r"^(\s*(?:password|ssl[-_]?key[-_]?password)\s*=\s*)(.*)$", re.I | re.M)


def redact_option_files(text: str) -> str:
    """Keep that a password is set in an option file, never its value."""
    return _PASSWORD_LINE.sub(lambda m: m.group(1) + ("***" if m.group(2).strip() else ""), text)


def collect(conn) -> str:
    version = conn.run(SQL_COMMANDS["MDB_VERSION"])
    if "command not found" in version:
        return assemble({"MDB_VERSION": NO_MARIADB})
    out = {"MDB_VERSION": version}
    for name, script in SQL_COMMANDS.items():
        if name != "MDB_VERSION":
            out[name] = conn.run(script)
    for name, script in SHELL_COMMANDS.items():
        text = conn.run(script)
        out[name] = redact_option_files(text) if name == "MDB_CNF" else text
    return assemble(out)


def redact(dump: str) -> str:
    return redact_option_files(dump)
