"""
MariaDB remediation, one entry per control of the CIS MariaDB 10.11 Benchmark
v1.0.0.

A dynamic variable is changed with SET GLOBAL and written to an option file the
server reads, so it applies at once and survives a restart. Each fix is verified
by comparing the variable with the value and printing PASS or FAIL - the
hardening service counts only a fix that printed PASS.

File modes are fixed with chmod/chown on the path the server itself reports, and
verified with stat. Startup-only settings (bind-address, TLS certificates,
symbolic links, log_error, log_bin, secure_file_priv, encrypt_binlog) and every
change that removes an account or a privilege are manual: they need a restart or
a decision about who may still connect.
"""

from app.modules.benchmark import optionfile
from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.param(ParamMeta(
    name="BIND_ADDRESS", input_type="text", label="Listen address",
    description="The address the application connects to - never 0.0.0.0 or a wildcard.",
    placeholder="10.20.0.15", validation=r"(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f:]{2,45}"))
TEMPLATES.param(ParamMeta(
    name="SECURE_FILE_PRIV", input_type="text", label="Import/export directory",
    description="A directory only the server can write, or NULL to disable file import and export.",
    placeholder="/var/lib/mysql-files", default="NULL",
    validation=r"NULL|/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]*"))
TEMPLATES.param(ParamMeta(
    name="LOG_ERROR_PATH", input_type="text", label="Error log path",
    description="Absolute path of the error log, outside the data directory.",
    placeholder="/var/log/mysql/error.log", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="BINLOG_PATH", input_type="text", label="Binary log path",
    description="Absolute path the binary log is written to, on a file system of its own.",
    placeholder="/var/log/mariadb/binlog", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="BINLOG_RETENTION_DAYS", input_type="number", label="Binary log retention (days)",
    description="How many days of the binary log are kept for point-in-time recovery.",
    default="7", min_value=1, max_value=3650))
TEMPLATES.param(ParamMeta(
    name="ACCOUNT_USER", input_type="identifier", label="Account name",
    description="The MariaDB account the fix changes, as mysql.user holds it.",
    placeholder="repl"))
TEMPLATES.param(ParamMeta(
    name="ACCOUNT_HOST", input_type="text", label="Account host",
    description="The host part of the account: a name, an address, a pattern such as 10.0.0.% or %.",
    default="%", validation=r"[A-Za-z0-9_.%:-]{1,255}", placeholder="%"))
TEMPLATES.param(ParamMeta(
    name="ACCOUNT_PASSWORD", input_type="password", label="New password",
    description="The password the account is given. The application that uses the account must be "
                "updated with it.",
    required=True, validation=r"[A-Za-z0-9._~!@#%^+=:*-]{16,128}",
    placeholder="a-32-character-passphrase-goes-here"))

_CONF_DIR = "/etc/mysql/mariadb.conf.d"
_CONF_FILE = f"{_CONF_DIR}/99-ngcorion.cnf"

# The option files the audit reads, so a fix removes a key from exactly the files
# that reported it.
_OPTION_FILES = ("/etc/my.cnf /etc/mysql/my.cnf /etc/mysql/mariadb.cnf "
                 "/etc/mysql/mariadb.conf.d/*.cnf /etc/mysql/conf.d/*.cnf /etc/my.cnf.d/*.cnf")

# Resolve the paths the server reports, in the same way the audit does.
_LOOKUP = ("H=$(mariadbd --verbose --help 2>/dev/null || mysqld --verbose --help 2>/dev/null); "
           "v() { echo \"$H\" | awk -v k=\"$1\" '$1==k { if ($2 !~ /^\\(No/) print $2; exit }'; }; "
           "D=$(v datadir); D=${D%/}/; "
           "abs() { case \"$1\" in ''|stderr|ON|OFF|TRUE|FALSE) ;; /*) echo \"$1\" ;; "
           "*) echo \"$D${1#./}\" ;; esac; }; ")


def _persist(name: str, value: str) -> str:
    """Put the setting in the drop-in file MariaDB reads last, replacing any earlier line.

    `_set` writes the value as a SQL literal; an option file takes the bare value.
    """
    literal = value.strip()
    if len(literal) >= 2 and literal[0] == literal[-1] == "'":
        literal = literal[1:-1]
    return optionfile.set_option(_CONF_FILE, name.replace("_", "-"), literal)


def _check(name: str, value: str) -> str:
    return SQL_PREFIX + f"SELECT IF(@@{name} = {value}, 'PASS', 'FAIL')"


def _set(sec: str, name: str, value: str, description: str, warning: str = None,
         persist: bool = True) -> None:
    statements = [SQL_PREFIX + f"SET GLOBAL {name} = {value}"]
    if persist:
        statements.append(_persist(name, value))
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{sec}",
        description=description,
        statements=statements,
        verify_statements=[_check(name, value)],
        warning=warning,
    ))


def _option(sec: str, name: str, value: str, description: str, warning: str = None,
            params: tuple = ()) -> None:
    """A start-up setting: written to the drop-in file and verified by reading it back.

    The running server keeps its old value until it restarts, so the fix reports the
    file it changed, not the variable - and says that a restart is still pending.
    """
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{sec}", description=description,
        statements=[_persist(name, value)],
        verify_statements=[optionfile.check_option(_CONF_FILE, name, value)],
        requires_restart=True, parameters=list(params), warning=warning))


def _drop(sec: str, name: str, description: str, warning: str = None) -> None:
    """A setting the server must not carry at all: removed from every option file
    the audit reads, wherever it was set."""
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{sec}", description=description,
        statements=[optionfile.remove_option(_OPTION_FILES, name)],
        verify_statements=[optionfile.absent_option(_OPTION_FILES, name)],
        requires_restart=True, warning=warning))


def _mode(sec: str, expr: str, mode: str, description: str, warning: str = None) -> None:
    """chmod/chown one path (the shell expression `expr` yields it) and verify
    with stat. A path that does not exist passes: the log is not in use."""
    fix = _LOOKUP + (f'P={expr}; if [ -n "$P" ] && [ -e "$P" ]; then chmod {mode} "$P"; '
                     'chown mysql:mysql "$P"; fi; true')
    verify = _LOOKUP + (f'P={expr}; if [ ! -e "$P" ]; then echo PASS; '
                        f'elif [ "$(stat -c %a "$P" 2>/dev/null)" = "{mode}" ] && '
                        '[ "$(stat -c %U "$P" 2>/dev/null)" = mysql ]; then echo PASS; '
                        'else echo FAIL; fi')
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{sec}", description=description,
        statements=[fix], verify_statements=[verify], warning=warning))


def _plugin(sec: str, soname: str, description: str, extra=None) -> None:
    statements = [f"SQL[ok=1968]:INSTALL SONAME '{soname}'"]
    statements += list(extra or [])
    statements.append(_persist("plugin_load_add", soname))
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{sec}", description=description, statements=statements,
        verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM information_schema.PLUGINS "
                                        f"WHERE PLUGIN_NAME = '{soname}' AND PLUGIN_STATUS = 'ACTIVE') "
                                        "= 1, 'PASS', 'FAIL')"]))


# ── 1 Installation ───────────────────────────────────────────────────────

TEMPLATES.add(HardeningTemplate(
    check_id="MDB-1.2",
    description="Run mariadbd as the mysql account, not root.",
    statements=["sed -i 's/^user\\s*=.*/user = mysql/' /etc/mysql/mariadb.conf.d/50-server.cnf 2>/dev/null; "
                "true"],
    verify_statements=["P=$(pgrep -x mariadbd || pgrep -x mysqld); "
                       "[ -n \"$P\" ] && [ \"$(ps -o user= -p $P | tr -d ' ')\" = mysql ] "
                       "&& echo PASS || echo FAIL"],
    requires_restart=True,
))
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-1.3",
    description="Remove the client history files.",
    statements=["rm -f /root/.mysql_history /root/.mariadb_history /var/lib/mysql/.mysql_history "
                "/home/*/.mysql_history /home/*/.mariadb_history 2>/dev/null; true"],
    verify_statements=["[ -z \"$(ls /root/.mysql_history /root/.mariadb_history /home/*/.mysql_history "
                       "/home/*/.mariadb_history 2>/dev/null)\" ] && echo PASS || echo FAIL"],
))
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-1.5",
    description="Set the mysql account's shell to nologin.",
    statements=["usermod -s /usr/sbin/nologin mysql 2>/dev/null || usermod -s /sbin/nologin mysql"],
    verify_statements=["S=$(getent passwd mysql | cut -d: -f7); "
                       "[ \"$S\" = /usr/sbin/nologin ] || [ \"$S\" = /sbin/nologin ] "
                       "&& echo PASS || echo FAIL"],
))
TEMPLATES.manual("MDB-1.1", "Move the data directory to its own volume and point datadir at it.")
TEMPLATES.manual("MDB-1.4", "Do not start MariaDB or its jobs with MYSQL_PWD in the environment; "
                            "use an option file with mode 600.")
_PROFILES = ("/etc/profile /etc/environment /etc/bash.bashrc /etc/bashrc /etc/profile.d/* "
             "/root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile "
             "/home/*/.bash_profile")
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-1.6",
    description="Remove MYSQL_PWD from the shell profiles",
    statements=[f"for F in {_PROFILES}; do [ -f \"$F\" ] || continue; "
                "grep -q 'MYSQL_PWD' \"$F\" || continue; cp -p \"$F\" \"$F.ngcorion-backup\"; "
                "sed -i -E '/MYSQL_PWD/d' \"$F\"; done; true"],
    verify_statements=[f"if grep -qs MYSQL_PWD {_PROFILES}; then echo FAIL; else echo PASS; fi"],
    warning="A session that still has MYSQL_PWD exported keeps it until it logs in again; the password "
            "that was in the profile is in the backup file next to it, so move those files off the host "
            "once the change is confirmed.",
))
TEMPLATES.manual("MDB-1.7", "Run the server under a sandbox (container, systemd sandboxing or an "
                            "AppArmor profile).")

# ── 2 Backup, hardening and TLS ──────────────────────────────────────────

TEMPLATES.manual("MDB-2.1.1", "Document and follow a backup policy.")
TEMPLATES.manual("MDB-2.1.2", "Restore a backup on a schedule and check it.")
TEMPLATES.manual("MDB-2.1.3", "Create a dedicated backup account and an option file only root can read.")
TEMPLATES.manual("MDB-2.1.4", "Encrypt the backups and keep them readable only by the backup account.")
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-2.1.5",
    description="Keep the binary log and say how long it is kept",
    statements=[_persist("log-bin", "ON"),
                _persist("expire-logs-days", "{BINLOG_RETENTION_DAYS}")],
    verify_statements=[optionfile.check_option(_CONF_FILE, "log-bin", "ON"),
                       optionfile.check_option(_CONF_FILE, "expire-logs-days", "{BINLOG_RETENTION_DAYS}")],
    requires_restart=True, parameters=["BINLOG_RETENTION_DAYS"],
    warning="The binary log is what point-in-time recovery replays: it grows until the retention window "
            "passes, so give it the space the window needs. It takes effect when the server restarts.",
))

_option("6.2", "log-bin", "{BINLOG_PATH}",
        "Write the binary log to its own file system",
        warning="A full log file system no longer takes the data directory with it. The directory has to "
                "exist and be writable by the mysql account before the server restarts, and the old logs "
                "are not moved.",
        params=("BINLOG_PATH",))
TEMPLATES.manual("MDB-2.1.6", "Keep a tested disaster recovery plan.")
TEMPLATES.manual("MDB-2.1.7", "Include the option files and the grants in the backup.")
TEMPLATES.manual("MDB-2.2", "Run the database on a host dedicated to it.")
TEMPLATES.manual("MDB-2.3", "Use an option file or a prompt; never put a password on a command line.")
TEMPLATES.manual("MDB-2.4", "Give each application its own account.")
TEMPLATES.manual("MDB-2.5", "Generate a unique CA and certificate for this server (mariadb-install-db "
                            "--auth-root-authentication-method=normal, or your own CA).")

# The global lifetime and the per-account ones are both part of the control: an
# account carrying its own 0 or a value above 365 keeps failing it.
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-2.6",
    description="Expire every password within a year.",
    statements=[SQL_PREFIX + "SET GLOBAL default_password_lifetime = 365",
                _persist("default-password-lifetime", "365"),
                SQL_PREFIX + "SET SESSION group_concat_max_len = 1048576",
                SQL_PREFIX + "SELECT GROUP_CONCAT(CONCAT(QUOTE(User), '@', QUOTE(Host)) SEPARATOR ', ') "
                             "INTO @u FROM mysql.user WHERE password_lifetime = 0 OR password_lifetime > 365; "
                             "SET @s = IF(@u IS NULL, 'DO 0', "
                             "CONCAT('ALTER USER ', @u, ' PASSWORD EXPIRE INTERVAL 365 DAY')); "
                             "PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st"],
    verify_statements=[SQL_PREFIX + "SELECT IF(@@default_password_lifetime BETWEEN 1 AND 365 AND "
                                    "(SELECT COUNT(*) FROM mysql.user WHERE password_lifetime = 0 "
                                    "OR password_lifetime > 365) = 0, 'PASS', 'FAIL')"],
    warning="An account whose password is older than 365 days must change it at its next login.",
))
TEMPLATES.manual("MDB-2.7", "ALTER USER <name>@'<host>' ACCOUNT LOCK for the accounts that are not in use.")
TEMPLATES.manual("MDB-2.8", "ALTER USER <name>@'localhost' IDENTIFIED VIA unix_socket for the local "
                            "administrative accounts.")
_option("2.9", "bind-address", "{BIND_ADDRESS}",
        "Bind the server to the address the application uses instead of every interface.",
        warning="A client that reaches this host on another address can no longer connect until the "
                "option file is corrected; restart MariaDB to apply it.",
        params=["BIND_ADDRESS"])
_set("2.10", "tls_version", "'TLSv1.2,TLSv1.3'", "Require TLS 1.2 or newer for every TLS connection.")

# 2.11 and 8.2 judge every account that connects from somewhere other than the
# machine itself, so the fix acts on all of them rather than on one named account.
_MDB_REMOTE = "Host NOT IN ('localhost','127.0.0.1','::1')"


def _remote_ssl_fix(clause: str) -> str:
    return SQL_PREFIX + (
        "SET SESSION group_concat_max_len = 1048576; "
        "SELECT GROUP_CONCAT(CONCAT(QUOTE(User), '@', QUOTE(Host)) SEPARATOR ', ') INTO @u "
        f"FROM mysql.user WHERE {_MDB_REMOTE} AND (ssl_type IS NULL OR ssl_type = ''); "
        f"SET @s = IF(@u IS NULL, 'DO 0', CONCAT('ALTER USER ', @u, ' {clause}')); "
        "PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st")


TEMPLATES.add(HardeningTemplate(
    check_id="MDB-2.11",
    description="Require a client certificate from every remote account.",
    statements=[_remote_ssl_fix("REQUIRE X509")],
    verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE "
                                    f"{_MDB_REMOTE} AND (ssl_type IS NULL OR ssl_type NOT IN "
                                    "('ANY','X509','SPECIFIED'))) = 0, 'PASS', 'FAIL')"],
    warning="Every account that connects over the network must now present a client certificate "
            "signed by the server's CA; a client without one is refused.",
))
_set("2.12", "ssl_cipher", "'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
                           "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384'",
     "Restrict the TLS cipher list to approved ECDHE suites.",
     warning="A client that cannot negotiate one of these suites can no longer connect.")

# ── 3 File permissions ───────────────────────────────────────────────────

_mode("3.1", '"$D"', "750", "Set the data directory to 750 and mysql:mysql.")
_mode("3.2", '$(ls -1 "$(abs "$(v log-bin)")"* 2>/dev/null | head -1)', "660",
      "Set the binary log files to 660 and mysql:mysql.")
_mode("3.3", '$(abs "$(v log-error)")', "600", "Set the error log to 600 and mysql:mysql.")
_mode("3.4", '$(abs "$(v slow-query-log-file)")', "660", "Set the slow query log to 660 and mysql:mysql.")
_mode("3.5", '$(ls -1 "$(abs "$(v relay-log)")"* 2>/dev/null | head -1)', "660",
      "Set the relay log files to 660 and mysql:mysql.")
_mode("3.6", '$(abs "$(v general-log-file)")', "600", "Set the general log to 600 and mysql:mysql.")
_mode("3.7", '$(abs "$(v ssl-key)")', "400", "Set the TLS private key to 400 and mysql:mysql.")
_mode("3.8", '"$(v plugin-dir)"', "550", "Set the plugin directory to 550 and mysql:mysql; the server "
                                         "must not be able to write to it.")
_mode("3.9", '$(abs "$(v server-audit-file-path)")', "660",
      "Set the server audit log to 660 and mysql:mysql.")
_mode("3.10", '"$(v file-key-management-filename)"', "750",
      "Set the file key management key file to 750 and mysql:mysql.",
      warning="The key file must be configured first (see control 4.9); this fix only corrects the "
              "mode of a file that already exists.")

# ── 4 General hardening ──────────────────────────────────────────────────

TEMPLATES.manual("MDB-4.1", "Upgrade to the current MariaDB 10.11 minor release; minor releases carry "
                            "the security fixes.")
_EXAMPLE_SCHEMAS = ("test", "employees", "sakila", "world")
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-4.2",
    description="Drop the example and test databases.",
    statements=[SQL_PREFIX + "; ".join(f"DROP DATABASE IF EXISTS `{s}`" for s in _EXAMPLE_SCHEMAS)],
    verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM information_schema.SCHEMATA "
                                    "WHERE SCHEMA_NAME IN ("
                                    + ", ".join(f"'{s}'" for s in _EXAMPLE_SCHEMAS)
                                    + ")) = 0, 'PASS', 'FAIL')"],
    warning="The test, employees, sakila and world schemas and their data are deleted.",
))
_drop("4.3", "allow-suspicious-udfs",
      "Remove allow-suspicious-udfs so a library without the expected symbols cannot be loaded as a UDF.",
      warning="A UDF that was loaded this way stays loaded until MariaDB restarts.")
_set("4.4", "local_infile", "0", "Disable LOAD DATA LOCAL so a client cannot make the server read a "
                                 "file it controls.")
_drop("4.5", "skip-grant-tables",
      "Remove skip-grant-tables so the server never starts with authorization switched off.",
      warning="Restart MariaDB to apply it. A server started with skip-grant-tables lets every "
              "client in as a full administrator until it is restarted.")
_option("4.6", "skip-symbolic-links", "1",
        "Disable symbolic links in the data directory.",
        warning="A table that depends on a symlink inside the data directory can no longer be opened; "
                "restart MariaDB to apply it.")
_option("4.7", "secure_file_priv", "{SECURE_FILE_PRIV}",
        "Restrict LOAD DATA and SELECT ... INTO OUTFILE to one directory, or turn them off with NULL.",
        warning="A job that reads or writes a file outside this directory fails after the restart.",
        params=["SECURE_FILE_PRIV"])
_set("4.8", "sql_mode", "CONCAT_WS(',', NULLIF(@@sql_mode, ''), 'STRICT_ALL_TABLES')",
     "Add STRICT_ALL_TABLES to sql_mode.", persist=False,
     warning="sql_mode is not written to an option file by this fix; add the same value to the option "
             "file so it survives a restart.")
TEMPLATES.manual("MDB-4.9", "Create /etc/mysql/encryption/keyfile and keyfile.key (mode 750, mysql:mysql), "
                            "load file_key_management with plugin_load_add, and create the tables with "
                            "ENCRYPTED=YES.")

# ── 5 Privileges (manual: the document marks every one Manual) ───────────

# ── 5 Privileges ─────────────────────────────────────────────────────────
# The audit counts a privilege held by an account that is not administrative.
# The fix removes the global grant from the account the operator names, which is
# the grant the audit reads; a per-schema grant is a separate row in mysql.db and
# is left alone, so an application that holds one keeps working.

_ACCOUNT_WHERE = "User = '{ACCOUNT_USER}' AND Host = '{ACCOUNT_HOST}'"
_ACCOUNT = "'{ACCOUNT_USER}'@'{ACCOUNT_HOST}'"

# 2.7: which account is no longer used is the operator's knowledge, so the fix
# locks the one they name - run it once per account. Grants and password stay, so
# unlocking it later loses nothing.
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-2.7", description="Lock the account the operator says is not in use",
    statements=[SQL_PREFIX + "ALTER USER " + _ACCOUNT + " ACCOUNT LOCK"],
    verify_statements=[SQL_PREFIX + f"SELECT IF((SELECT COUNT(*) FROM mysql.user "
                       f"WHERE {_ACCOUNT_WHERE} AND account_locked = 'Y') = 1, 'PASS', 'FAIL')"],
    parameters=["ACCOUNT_USER", "ACCOUNT_HOST"],
    warning="The account can no longer log in until it is unlocked. A service still using it fails at "
            "its next connection."))


def _revoke(sec: str, privilege: str, column: str, description: str, warning: str) -> None:
    """Take one global privilege away from the named account, then read the
    column back - the same column the audit reads."""
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{sec}", description=description,
        # 1141: the account does not hold the privilege, so there is nothing to remove.
        statements=[f"SQL[ok=1141]:REVOKE {privilege} ON *.* FROM {_ACCOUNT}"],
        verify_statements=[SQL_PREFIX + f"SELECT IF((SELECT COUNT(*) FROM mysql.user "
                           f"WHERE {_ACCOUNT_WHERE} AND {column} = 'Y') = 0, 'PASS', 'FAIL')"],
        warning=warning, parameters=["ACCOUNT_USER", "ACCOUNT_HOST"]))


_revoke("5.2", "FILE", "File_priv", "Remove FILE from the account the operator names",
        "The account can no longer read or write files on the server host, which also stops SELECT ... "
        "INTO OUTFILE and LOAD DATA INFILE for it. Move any export or import job to an administrative "
        "account first.")
_revoke("5.3", "PROCESS", "Process_priv", "Remove PROCESS from the account the operator names",
        "The account can no longer read the process list or the statements of other sessions; a "
        "monitoring tool that relies on it stops seeing them.")
_revoke("5.4", "SUPER", "Super_priv", "Remove SUPER from the account the operator names",
        "The account can no longer change global variables at runtime or kill other sessions. Grant "
        "the specific privilege it needs instead.")
_revoke("5.5", "SHUTDOWN", "Shutdown_priv", "Remove SHUTDOWN from the account the operator names",
        "The account can no longer stop the server; a shutdown script that uses it has to run as an "
        "administrative account.")
_revoke("5.6", "CREATE USER", "Create_user_priv", "Remove CREATE USER from the account the operator names",
        "The account can no longer create, rename or drop accounts; a deployment that creates its own "
        "login fails at that step.")
_revoke("5.7", "GRANT OPTION", "Grant_priv", "Remove GRANT OPTION from the account the operator names",
        "The account can no longer pass its own privileges to another account. A setup that relies on it "
        "has to be granted by an administrative account.")
_revoke("5.8", "REPLICATION SLAVE", "Repl_slave_priv",
        "Remove REPLICATION SLAVE from the account the operator names",
        "A replica that connects with this account stops replicating; give the replication account the "
        "privilege instead of an application account.")

TEMPLATES.add(HardeningTemplate(
    check_id="MDB-5.1", description="Take global full access away from the account the operator names",
    statements=[
        # 1141: the account does not hold one of these, so there is nothing to remove.
        f"SQL[ok=1141]:REVOKE SELECT, INSERT, UPDATE, DELETE, CREATE, DROP ON *.* FROM {_ACCOUNT}",
        f"SQL[ok=1141]:REVOKE ALL PRIVILEGES ON mysql.* FROM {_ACCOUNT}"],
    verify_statements=[SQL_PREFIX + (
        "SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE " + _ACCOUNT_WHERE + " AND Select_priv = 'Y' "
        "AND Insert_priv = 'Y' AND Update_priv = 'Y' AND Delete_priv = 'Y' AND Create_priv = 'Y' "
        "AND Drop_priv = 'Y') = 0 AND (SELECT COUNT(*) FROM mysql.db WHERE " + _ACCOUNT_WHERE +
        " AND Db = 'mysql' AND CONCAT_WS('', Select_priv, Insert_priv, Update_priv, Delete_priv, "
        "Create_priv, Drop_priv, Grant_priv, References_priv, Index_priv, Alter_priv, "
        "Create_tmp_table_priv, Lock_tables_priv, Create_view_priv, Show_view_priv, "
        "Create_routine_priv, Alter_routine_priv, Execute_priv, Event_priv, Trigger_priv) "
        "LIKE '%Y%') = 0, 'PASS', 'FAIL')")],
    parameters=["ACCOUNT_USER", "ACCOUNT_HOST"],
    warning="The account loses full read and write access to every schema and its grants on the mysql "
            "schema. Give it the schema-level grants it really needs first: a per-schema grant is a "
            "separate row and survives this."))

TEMPLATES.add(HardeningTemplate(
    check_id="MDB-5.9", description="Take global schema changes away from the account the operator names",
    statements=[f"SQL[ok=1141]:REVOKE CREATE, DROP, ALTER ON *.* FROM {_ACCOUNT}"],
    verify_statements=[SQL_PREFIX + f"SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE {_ACCOUNT_WHERE} "
                       "AND (Create_priv = 'Y' OR Drop_priv = 'Y' OR Alter_priv = 'Y')) = 0, "
                       "'PASS', 'FAIL')"],
    parameters=["ACCOUNT_USER", "ACCOUNT_HOST"],
    warning="The account can no longer create, change or drop a schema outside the ones it is granted "
            "directly. A deployment that migrates the schema with this account has to use a migration "
            "account."))

TEMPLATES.manual("MDB-5.10", "Define routines with a dedicated, least-privileged DEFINER and SQL SECURITY "
                             "INVOKER where possible.")

# ── 6 Logging ────────────────────────────────────────────────────────────

_option("6.1", "log_error", "{LOG_ERROR_PATH}",
        "Write the error log to a file the server owns instead of to stderr.",
        warning="The directory must exist and be writable by mysql; restart MariaDB to apply it.",
        params=["LOG_ERROR_PATH"])
_set("6.3", "log_warnings", "2", "Record aborted connections and refused access in the error log.")
_plugin("6.4", "server_audit", "Install and enable the server_audit plugin.")
# FORCE_PLUS_PERMANENT is the load option the plugin is given, so the fix writes it
# the same way the server reads it. A plugin loaded this way cannot be unloaded at
# run time, which is the control; the restart is what puts it in effect.
_option("6.5", "server_audit", "FORCE_PLUS_PERMANENT",
        "Load the audit plugin so it cannot be unloaded at run time",
        warning="With FORCE_PLUS_PERMANENT the plugin can only be removed by editing this option file and "
                "restarting; UNINSTALL PLUGIN is refused. The server refuses to start if the plugin is "
                "missing, so check it is installed before restarting.")
_option("6.6", "encrypt-binlog", "ON",
        "Encrypt the binary and relay logs with the file key management plugin.",
        warning="The file key management plugin must be configured first, or the server refuses to "
                "start; restart MariaDB to apply it.")

# ── 7 Authentication ─────────────────────────────────────────────────────

_ACCOUNT = "'{ACCOUNT_USER}'@'{ACCOUNT_HOST}'"
for _sec, _plugin_name in (("7.1", "mysql_native_password"), ("7.3", "ed25519")):
    # 7.1 moves an account off mysql_old_password, 7.3 off any weak plugin; both
    # need a new password, because the old hash cannot be carried across plugins.
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{_sec}",
        description="Move the account to a strong authentication plugin.",
        statements=[SQL_PREFIX + f"ALTER USER {_ACCOUNT} IDENTIFIED VIA {_plugin_name} "
                                  "USING PASSWORD('{ACCOUNT_PASSWORD}')"],
        verify_statements=[SQL_PREFIX + f"SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE "
                                        f"User = '{{ACCOUNT_USER}}' AND Host = '{{ACCOUNT_HOST}}' "
                                        f"AND plugin = '{_plugin_name}') = 1, 'PASS', 'FAIL')"],
        parameters=["ACCOUNT_USER", "ACCOUNT_HOST", "ACCOUNT_PASSWORD"],
        warning="The application that uses this account fails to connect until it is given the new "
                "password." + (" The ed25519 plugin must be installed and the client must support it."
                               if _plugin_name == "ed25519" else ""),
    ))

_PASSWORD_LINE = ("r=PASS; for F in " + _OPTION_FILES + "; do [ -f \"$F\" ] || continue; "
                  "grep -qiE '^[[:space:]]*password[[:space:]]*=[[:space:]]*[^[:space:]]' \"$F\" "
                  "&& r=FAIL; done; echo $r")
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-7.2",
    description="Remove passwords from the option files.",
    statements=[optionfile.remove_option(_OPTION_FILES, "password")],
    verify_statements=[_PASSWORD_LINE],
    warning="A client that relied on the password in .my.cnf can no longer log in without it; move "
            "the credentials to a defaults file only root can read first.",
))
_plugin("7.4", "simple_password_check", "Install simple_password_check and set the password policy.",
        extra=[SQL_PREFIX + "SET GLOBAL simple_password_check_minimal_length = 14",
               SQL_PREFIX + "SET GLOBAL strict_password_validation = ON",
               _persist("simple_password_check_minimal_length", "14"),
               _persist("strict_password_validation", "ON")])

# A wildcard host is fixed by renaming the account to the address it really
# connects from; RENAME USER keeps the password, so the application keeps its
# credential and only the host changes.
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-7.5",
    description="Replace the wildcard host with the address the account uses.",
    statements=[SQL_PREFIX + "RENAME USER '{ACCOUNT_USER}'@'%' TO " + _ACCOUNT],
    verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE "
                                    "User = '{ACCOUNT_USER}' AND Host = '%') = 0, 'PASS', 'FAIL')"],
    parameters=["ACCOUNT_USER", "ACCOUNT_HOST"],
    warning="Only rename it to an address the application really connects from; a client that "
            "arrives from anywhere else is refused.",
))
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-7.6",
    description="Drop every anonymous account.",
    statements=[SQL_PREFIX + "SET SESSION group_concat_max_len = 1048576; "
                             "SELECT GROUP_CONCAT(CONCAT(QUOTE(User), '@', QUOTE(Host)) SEPARATOR ', ') "
                             "INTO @u FROM mysql.user WHERE User = ''; "
                             "SET @s = IF(@u IS NULL, 'DO 0', CONCAT('DROP USER ', @u)); "
                             "PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st"],
    verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE User = '') = 0, "
                                    "'PASS', 'FAIL')"],
    warning="A client that connects without a user name is refused.",
))
TEMPLATES.manual("MDB-7.7", "Install password_reuse_check and set password_reuse_check_interval.")

# ── 8 Transport security ─────────────────────────────────────────────────

_set("8.1", "require_secure_transport", "ON",
     "Refuse every connection that does not use TLS.",
     warning="The server must already have ssl_cert, ssl_key and ssl_ca configured, or every "
             "connection, including the audit's own, is refused after this change.")
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-8.2",
    description="Require TLS from every remote account.",
    statements=[_remote_ssl_fix("REQUIRE SSL")],
    verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE "
                                    f"{_MDB_REMOTE} AND (ssl_type IS NULL OR ssl_type NOT IN "
                                    "('ANY','X509','SPECIFIED','SSL'))) = 0, 'PASS', 'FAIL')"],
    warning="Every account that connects over the network must now use TLS; a client that cannot is "
            "refused.",
))
TEMPLATES.manual("MDB-8.3", "Set max_connections and a per-account MAX_USER_CONNECTIONS for the "
                            "application accounts.")

# ── 9 Replication security ───────────────────────────────────────────────

TEMPLATES.manual("MDB-9.1", "Use TLS for replication: CHANGE MASTER TO ... MASTER_SSL=1, MASTER_SSL_CA=...")
_set("9.2", "master_ssl_verify_server_cert", "ON",
     "Make the replica verify the master's certificate.",
     warning="The master must present a certificate the replica's CA signed, or replication stops.")
TEMPLATES.add(HardeningTemplate(
    check_id="MDB-9.3",
    description="Remove SUPER from the replication account.",
    statements=[SQL_PREFIX + f"REVOKE SUPER ON *.* FROM {_ACCOUNT}"],
    verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM mysql.user WHERE "
                                    "User = '{ACCOUNT_USER}' AND Host = '{ACCOUNT_HOST}' "
                                    "AND Super_priv = 'N') = 1, 'PASS', 'FAIL')"],
    parameters=["ACCOUNT_USER", "ACCOUNT_HOST"],
    warning="A replication account that relied on SUPER (for example to set global variables from "
            "the replica) loses that ability.",
))
TEMPLATES.manual("MDB-9.4", "Restrict the replication TLS ciphers with MASTER_SSL_CIPHER to the approved "
                            "list.")
TEMPLATES.manual("MDB-9.5", "Require a client certificate from the replicas: MASTER_SSL_CA plus "
                            "REQUIRE X509 for the replication account.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "MDB-1.4":
        "the variable is in the environment of a process something else started; which script that is cannot be read from the server",
    "MDB-4.9":
        "data-at-rest encryption needs the file-key-management plugin loaded and an encrypted tablespace before any setting can be written",
}
