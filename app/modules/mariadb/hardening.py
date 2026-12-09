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
TEMPLATES.manual("MDB-1.6", "Remove MYSQL_PWD from /etc/profile, /etc/profile.d and the root shell "
                            "profiles.")
TEMPLATES.manual("MDB-1.7", "Run the server under a sandbox (container, systemd sandboxing or an "
                            "AppArmor profile).")

# ── 2 Backup, hardening and TLS ──────────────────────────────────────────

TEMPLATES.manual("MDB-2.1.1", "Document and follow a backup policy.")
TEMPLATES.manual("MDB-2.1.2", "Restore a backup on a schedule and check it.")
TEMPLATES.manual("MDB-2.1.3", "Create a dedicated backup account and an option file only root can read.")
TEMPLATES.manual("MDB-2.1.4", "Encrypt the backups and keep them readable only by the backup account.")
TEMPLATES.manual("MDB-2.1.5", "Set log_bin in the option file and expire_logs_days to the retention "
                              "window; a restart is needed.")
TEMPLATES.manual("MDB-2.1.6", "Keep a tested disaster recovery plan.")
TEMPLATES.manual("MDB-2.1.7", "Include the option files and the grants in the backup.")
TEMPLATES.manual("MDB-2.2", "Run the database on a host dedicated to it.")
TEMPLATES.manual("MDB-2.3", "Use an option file or a prompt; never put a password on a command line.")
TEMPLATES.manual("MDB-2.4", "Give each application its own account.")
TEMPLATES.manual("MDB-2.5", "Generate a unique CA and certificate for this server (mariadb-install-db "
                            "--auth-root-authentication-method=normal, or your own CA).")
TEMPLATES.manual("MDB-2.6", "SET GLOBAL default_password_lifetime = 365, then for every account whose "
                            "password_lifetime is 0 or above 365 run ALTER USER <name>@'<host>' PASSWORD "
                            "EXPIRE INTERVAL 365 DAY. A per-account lifetime needs a decision about that "
                            "account, so this is not applied automatically.")
TEMPLATES.manual("MDB-2.7", "ALTER USER <name>@'<host>' ACCOUNT LOCK for the accounts that are not in use.")
TEMPLATES.manual("MDB-2.8", "ALTER USER <name>@'localhost' IDENTIFIED VIA unix_socket for the local "
                            "administrative accounts.")
_option("2.9", "bind-address", "{BIND_ADDRESS}",
        "Bind the server to the address the application uses instead of every interface.",
        warning="A client that reaches this host on another address can no longer connect until the "
                "option file is corrected; restart MariaDB to apply it.",
        params=["BIND_ADDRESS"])
_set("2.10", "tls_version", "'TLSv1.2,TLSv1.3'", "Require TLS 1.2 or newer for every TLS connection.")
TEMPLATES.manual("MDB-2.11", "ALTER USER <name>@'<host>' REQUIRE X509 (or SUBJECT/ISSUER) for the "
                             "accounts that connect over the network.")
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
TEMPLATES.manual("MDB-4.2", "DROP DATABASE test; after checking that nothing uses it.")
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

TEMPLATES.manual("MDB-5.1", "Grant per-schema privileges instead of global ones.")
TEMPLATES.manual("MDB-5.2", "REVOKE FILE ON *.* FROM <account>; grant it only to the administrators.")
TEMPLATES.manual("MDB-5.3", "REVOKE PROCESS ON *.* FROM <account>; grant it only to the administrators.")
TEMPLATES.manual("MDB-5.4", "REVOKE SUPER ON *.* FROM <account>; grant it only to the administrators.")
TEMPLATES.manual("MDB-5.5", "REVOKE SHUTDOWN ON *.* FROM <account>.")
TEMPLATES.manual("MDB-5.6", "REVOKE CREATE USER ON *.* FROM <account>.")
TEMPLATES.manual("MDB-5.7", "REVOKE GRANT OPTION ON *.* FROM <account>.")
TEMPLATES.manual("MDB-5.8", "REVOKE REPLICATION SLAVE ON *.* FROM the accounts that do not replicate.")
TEMPLATES.manual("MDB-5.9", "Grant DML/DDL per schema to named accounts, not globally.")
TEMPLATES.manual("MDB-5.10", "Define routines with a dedicated, least-privileged DEFINER and SQL SECURITY "
                             "INVOKER where possible.")

# ── 6 Logging ────────────────────────────────────────────────────────────

_option("6.1", "log_error", "{LOG_ERROR_PATH}",
        "Write the error log to a file the server owns instead of to stderr.",
        warning="The directory must exist and be writable by mysql; restart MariaDB to apply it.",
        params=["LOG_ERROR_PATH"])
TEMPLATES.manual("MDB-6.2", "Set log_bin to a path outside /, /var and /usr, then restart MariaDB.")
_set("6.3", "log_warnings", "2", "Record aborted connections and refused access in the error log.")
_plugin("6.4", "server_audit", "Install and enable the server_audit plugin.")
TEMPLATES.manual("MDB-6.5", "Load server_audit with FORCE_PLUS_PERMANENT (server_audit = "
                            "FORCE_PLUS_PERMANENT in the option file) and restart MariaDB.")
TEMPLATES.manual("MDB-6.6", "Set encrypt_binlog = ON with the file key management plugin loaded, then "
                            "restart MariaDB.")

# ── 7 Authentication ─────────────────────────────────────────────────────

TEMPLATES.manual("MDB-7.1", "ALTER USER <name> IDENTIFIED VIA mysql_native_password USING "
                            "PASSWORD('<new>') for every account on mysql_old_password.")
TEMPLATES.manual("MDB-7.2", "Remove password values from the option files; use a defaults file with mode "
                            "600 and pass it with --defaults-file.")
TEMPLATES.manual("MDB-7.3", "Move every account to unix_socket, ed25519 or another strong plugin: ALTER "
                            "USER <name>@'<host>' IDENTIFIED VIA ed25519 USING PASSWORD('<new>').")
_plugin("7.4", "simple_password_check", "Install simple_password_check and set the password policy.",
        extra=[SQL_PREFIX + "SET GLOBAL simple_password_check_minimal_length = 14",
               SQL_PREFIX + "SET GLOBAL strict_password_validation = ON",
               _persist("simple_password_check_minimal_length", "14"),
               _persist("strict_password_validation", "ON")])
TEMPLATES.manual("MDB-7.5", "ALTER USER <name>@'%' ... to a specific host, or DROP the account.")
TEMPLATES.manual("MDB-7.6", "DROP USER ''@'localhost' and every other account with an empty name.")
TEMPLATES.manual("MDB-7.7", "Install password_reuse_check and set password_reuse_check_interval.")

# ── 8 Transport security ─────────────────────────────────────────────────

_set("8.1", "require_secure_transport", "ON",
     "Refuse every connection that does not use TLS.",
     warning="The server must already have ssl_cert, ssl_key and ssl_ca configured, or every "
             "connection, including the audit's own, is refused after this change.")
TEMPLATES.manual("MDB-8.2", "ALTER USER <name>@'<host>' REQUIRE SSL for the accounts that connect over "
                            "the network.")
TEMPLATES.manual("MDB-8.3", "Set max_connections and a per-account MAX_USER_CONNECTIONS for the "
                            "application accounts.")

# ── 9 Replication security ───────────────────────────────────────────────

TEMPLATES.manual("MDB-9.1", "Use TLS for replication: CHANGE MASTER TO ... MASTER_SSL=1, MASTER_SSL_CA=...")
TEMPLATES.manual("MDB-9.2", "CHANGE MASTER TO MASTER_SSL_VERIFY_SERVER_CERT = 1 on the replica.")
TEMPLATES.manual("MDB-9.3", "REVOKE SUPER FROM the replication account; it needs only REPLICATION SLAVE.")
TEMPLATES.manual("MDB-9.4", "Restrict the replication TLS ciphers with MASTER_SSL_CIPHER to the approved "
                            "list.")
TEMPLATES.manual("MDB-9.5", "Require a client certificate from the replicas: MASTER_SSL_CA plus "
                            "REQUIRE X509 for the replication account.")
