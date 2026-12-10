"""
MySQL remediation, one entry per control of the three CIS Oracle MySQL
Enterprise Edition documents (8.0 v1.5.0, 8.4 v1.1.0, 9.7 v1.0.0).

Server settings are changed with SET PERSIST: they apply at once and are kept in
mysqld-auto.cnf across restarts, so no option file is edited and the server is
not restarted. File fixes find the paths the way the audit does
(`mysqld --verbose --help`) and only remove permission bits the benchmark
disallows. Changes that can break applications or clients (TLS-only
connections, strict SQL mode, LOAD DATA LOCAL, password expiry, dropping
schemas or accounts, the password policy) need an explicit confirmation.

Startup-only options (binary log, bind address, secure_file_priv, skip-symbolic-
links, log_error, the TLS cipher list, the authentication policy), privilege
findings (section 5), account hosts, the keyring and replication come with
guidance.
"""

from app.modules.benchmark import optionfile
from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from . import rules as R
from .collect import _RESOLVE, FILE_GROUPS

TEMPLATES = TemplateSet()
TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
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
    placeholder="/var/log/mysql/binlog", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="BINLOG_RETENTION_DAYS", input_type="number", label="Binary log retention (days)",
    description="How long the binary log is kept for point-in-time recovery.",
    default="7", min_value=1, max_value=3650))
TEMPLATES.param(ParamMeta(
    name="REPL_CHANNEL", input_type="text", label="Replication channel",
    description="The replication channel the fix changes. Leave it empty for the default channel.",
    default="", validation=r"[A-Za-z0-9_-]{0,64}"))
TEMPLATES.param(ParamMeta(
    name="SSL_CA", input_type="text", label="TLS CA certificate",
    description="The CA that signed the server certificate.",
    placeholder="/etc/mysql/tls/ca.pem", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="SSL_CERT", input_type="text", label="TLS server certificate",
    description="The certificate the server presents to its clients.",
    placeholder="/etc/mysql/tls/server-cert.pem", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="SSL_KEY", input_type="text", label="TLS server key",
    description="The private key of the server certificate.",
    placeholder="/etc/mysql/tls/server-key.pem", validation=r"/[A-Za-z0-9_./-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="ACCOUNT_USER", input_type="identifier", label="Account name",
    description="The MySQL account the fix changes, as mysql.user holds it. Leave the host empty "
                "for an account that connects from one address; '%' means every address.",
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
# 8.3: how many connections this server may hold is a fact about its memory and
# its clients, so neither number has a default.
TEMPLATES.param(ParamMeta(
    name="MAX_CONNECTIONS", input_type="number", label="Maximum connections",
    description="Connections the server accepts at once (its max_connections).",
    min_value=10, max_value=1000000, placeholder="500"))
TEMPLATES.param(ParamMeta(
    name="MAX_USER_CONNECTIONS", input_type="number", label="Maximum connections per account",
    description="Connections one account may hold at once (the server-wide max_user_connections). "
                "0 would mean no limit, which is what the control forbids.",
    min_value=1, max_value=1000000, placeholder="50"))


def _add(check_id, description, statements, verify, warning=None, params=(), restart=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=check_id, description=description, statements=statements, verify_statements=verify,
        parameters=list(params), warning=warning, requires_restart=restart))


def sql(text: str) -> str:
    return SQL_PREFIX + text


def check(condition: str) -> str:
    return sql(f"SELECT IF({condition}, 'PASS', 'FAIL')")


# Server settings ────────────────────────────────────────────────────────

_add("MYSQL-2.7", "Expire passwords after 365 days",
     [sql("SET PERSIST default_password_lifetime = 365")],
     [check("@@global.default_password_lifetime BETWEEN 1 AND 365 AND (SELECT COUNT(*) FROM mysql.user "
            "WHERE password_lifetime = 0 OR password_lifetime > 365) = 0")],
     warning="Accounts whose password is older than 365 days must change it at their next login; application "
             "accounts may need PASSWORD EXPIRE NEVER.", params=["CONFIRM"])
_add("MYSQL-2.8", "Restrict password reuse (5 previous passwords, 365 days)",
     [sql("SET PERSIST password_history = 5; SET PERSIST password_reuse_interval = 365")],
     [check("@@global.password_history >= 5 AND @@global.password_reuse_interval >= 365")])
_add("MYSQL-2.9", "Require the current password for a password reset",
     [sql("SET PERSIST password_require_current = ON")],
     [check("@@global.password_require_current = 1")],
     warning="A user who has forgotten the password can no longer reset it without an administrator.",
     params=["CONFIRM"])
_add("MYSQL-2.12", "Use AES-256 for AES_ENCRYPT/AES_DECRYPT",
     [sql("SET PERSIST block_encryption_mode = 'aes-256-cbc'")],
     [check("LOWER(@@global.block_encryption_mode) LIKE 'aes-256-%'")],
     warning="Data encrypted with the previous mode cannot be decrypted after this change; re-encrypt it "
             "first.", params=["CONFIRM"])
_add("MYSQL-2.15", "Allow only TLS 1.2 and 1.3",
     [sql("SET PERSIST tls_version = 'TLSv1.2,TLSv1.3'; ALTER INSTANCE RELOAD TLS")],
     [check("FIND_IN_SET('TLSv1', @@global.tls_version) = 0 AND FIND_IN_SET('TLSv1.1', @@global.tls_version) = 0")],
     warning="Clients that only speak TLS 1.0/1.1 can no longer connect.", params=["CONFIRM"])
_add("MYSQL-2.18", "Delay repeated failed logins (connection_control)",
     ["SQL[ok=1125,1968]:INSTALL PLUGIN connection_control SONAME 'connection_control.so'",
      "SQL[ok=1125,1968]:INSTALL PLUGIN connection_control_failed_login_attempts SONAME 'connection_control.so'",
      sql("SET PERSIST connection_control_failed_connections_threshold = 5; "
          "SET PERSIST connection_control_min_connection_delay = 60000; "
          "SET PERSIST connection_control_max_connection_delay = 1920000")],
     [check("(SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME IN "
            "('connection_control', 'connection_control_failed_login_attempts') AND PLUGIN_STATUS = 'ACTIVE') = 2 "
            "AND @@global.connection_control_failed_connections_threshold >= 5 "
            "AND @@global.connection_control_min_connection_delay >= 60000 "
            "AND @@global.connection_control_max_connection_delay >= 1920000")],
     warning="A client that keeps failing is delayed after the fifth failure in a row.", params=["CONFIRM"])
_EXAMPLE_SCHEMAS = ("test", "employees", "sakila", "world")
_add("MYSQL-4.2", "Drop the example and test databases",
     [sql("; ".join(f"DROP DATABASE IF EXISTS `{s}`" for s in _EXAMPLE_SCHEMAS))],
     [check("(SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME IN ("
            + ", ".join(f"'{s}'" for s in _EXAMPLE_SCHEMAS) + ")) = 0")],
     warning="The test, employees, sakila and world schemas and their data are deleted.", params=["CONFIRM"])
_add("MYSQL-4.4", "Disable LOAD DATA LOCAL", [sql("SET PERSIST local_infile = 0")], [check("@@global.local_infile = 0")],
     warning="Clients can no longer load files from their own machine with LOAD DATA LOCAL INFILE.", params=["CONFIRM"])
_SQL_MODE_FIX = "SET PERSIST sql_mode = CONCAT_WS(',', NULLIF(@@global.sql_mode, ''), 'STRICT_ALL_TABLES')"
_SQL_MODE_VERIFY = check("FIND_IN_SET('STRICT_ALL_TABLES', @@global.sql_mode) > 0")
_SQL_MODE_WARNING = ("Statements that today store truncated or invalid values with a warning fail instead; test "
                     "the applications first. Applies to new connections.")
_add("MYSQL-4.8", "Add STRICT_ALL_TABLES to sql_mode", [sql(_SQL_MODE_FIX)], [_SQL_MODE_VERIFY],
     warning=_SQL_MODE_WARNING, params=["CONFIRM"])
_add("MYSQL-4.9-SQL-MODE", "Add STRICT_ALL_TABLES to sql_mode (MySQL 8.0 numbering)", [sql(_SQL_MODE_FIX)],
     [_SQL_MODE_VERIFY], warning=_SQL_MODE_WARNING, params=["CONFIRM"])
_add("MYSQL-6.3", "Set log_error_verbosity to 2 (errors and warnings)",
     [sql("SET PERSIST log_error_verbosity = 2")], [check("@@global.log_error_verbosity = 2")])
_add("MYSQL-6.7", "Write the audit log synchronously",
     [sql("SET PERSIST audit_log_strategy = 'SEMISYNCHRONOUS'")],
     [check("@@global.audit_log_strategy IN ('SYNCHRONOUS', 'SEMISYNCHRONOUS')")],
     warning="Every audited event is flushed before the statement completes; this costs throughput. The audit "
             "plugin must already be installed.", params=["CONFIRM"])
_add("MYSQL-7.4", "Require a yearly password change",
     [sql("SET PERSIST default_password_lifetime = 365")],
     [check("@@global.default_password_lifetime BETWEEN 1 AND 365")],
     warning="Accounts whose password is older than 365 days must change it at their next login.",
     params=["CONFIRM"])
_add("MYSQL-7.5", "Install the password validation component (length 14, mixed case, digit, special character)",
     # 3529: already installed (INSTALL COMPONENT has no IF NOT EXISTS and is not
     # allowed in prepared statements); verification still decides.
     ["SQL[ok=3529]:INSTALL COMPONENT 'file://component_validate_password'",
      sql("SET PERSIST validate_password.length = 14; "
          "SET PERSIST validate_password.mixed_case_count = 1; SET PERSIST validate_password.number_count = 1; "
          "SET PERSIST validate_password.special_char_count = 1; SET PERSIST validate_password.policy = 'MEDIUM'")],
     [check("@@global.validate_password.length >= 14 AND @@global.validate_password.policy IN ('MEDIUM', 'STRONG')")],
     warning="New and changed passwords must meet the policy (existing passwords keep working); tools that set "
             "short passwords fail.", params=["CONFIRM"])
_add("MYSQL-7.7", "Drop anonymous accounts",
     [sql("SELECT GROUP_CONCAT(CONCAT(QUOTE(User), '@', QUOTE(Host))) INTO @u FROM mysql.user WHERE User = ''; "
          "SET @s = IF(@u IS NULL, 'DO 0', CONCAT('DROP USER ', @u)); PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st")],
     [check("(SELECT COUNT(*) FROM mysql.user WHERE User = '') = 0")],
     warning="Clients that connect without a user name are refused.", params=["CONFIRM"])
_add("MYSQL-8.1", "Require TLS for every connection", [sql("SET PERSIST require_secure_transport = ON")],
     [check("@@global.require_secure_transport = 1")],
     warning="Clients connecting without TLS (old drivers, sslmode=disable) are refused; local socket connections "
             "keep working.", params=["CONFIRM"])


# Files ──────────────────────────────────────────────────────────────────

for _sec, _tag, _label, _mode, _sev in R.FILE_RULES:
    _paths = FILE_GROUPS[_tag]
    _add(f"MYSQL-{_sec}", f"Set {_label} to mysql:mysql, {_mode:o} or more restrictive",
         [_RESOLVE + f"for f in {_paths}; do [ -e \"$f\" ] || continue; chown mysql:mysql \"$f\"; "
          f"m=$(stat -c %a \"$f\"); chmod $(printf '%o' $(( 0$m & 0{_mode:o} ))) \"$f\"; done; true"],
         [_RESOLVE + f"r=PASS; for f in {_paths}; do [ -e \"$f\" ] || continue; m=$(stat -c %a \"$f\"); "
          f"[ \"$(stat -c %U:%G \"$f\")\" = mysql:mysql ] && [ $(( 0$m & ~0{_mode:o} & 07777 )) -eq 0 ] || r=FAIL; "
          "done; echo $r"])

_HISTORY = "/root/.mysql_history /home/*/.mysql_history"
_add("MYSQL-1.3", "Point every .mysql_history at /dev/null",
     [f"for f in {_HISTORY}; do {{ [ -e \"$f\" ] || [ -L \"$f\" ]; }} || continue; rm -f \"$f\"; ln -s /dev/null \"$f\"; done; true"],
     [f"r=PASS; for f in {_HISTORY}; do {{ [ -e \"$f\" ] || [ -L \"$f\" ]; }} || continue; "
      "[ \"$(readlink \"$f\")\" = /dev/null ] || r=FAIL; done; echo $r"])
_add("MYSQL-1.5", "Disable interactive login for the mysql account",
     ["command -v usermod >/dev/null 2>&1 || { echo 'usermod is not installed on this host' >&2; exit 1; }; "
      "usermod -s \"$(command -v nologin || echo /bin/false)\" mysql"],
     ["getent passwd mysql | grep -qE ':(/usr)?/s?bin/(nologin|false)$' && echo PASS || echo FAIL"],
     warning="Scripts that run commands with su - mysql stop working; use sudo -u mysql instead.", params=["CONFIRM"])


# Guidance only ──────────────────────────────────────────────────────────

_GUIDANCE = {
    "1.1": "Move datadir to its own file system (stop MySQL, copy with permissions, update datadir, start).",
    "1.4": "Do not start MySQL or its jobs with MYSQL_PWD in the environment.",
    "1.7": "Run mysqld in a container, under systemd sandboxing or with an AppArmor profile.",
    "2.2.1": "Set binlog_encryption = ON with a keyring component loaded, then restart.",
    "2.14": "Set bind-address to the address the application uses (or skip-networking) and restart.",
    "2.16": "ALTER USER <account> REQUIRE X509 for each account that connects over the network.",
    "2.17": "Set ssl_cipher to the approved ECDHE suites in [mysqld] and restart.",
    "3.10": "Load a keyring component and set its data file to 750 mysql:mysql.",
    "4.3": "Remove allow-suspicious-udfs from the options and restart.",
    "4.5": "Remove skip-grant-tables from the options and restart.",
    "4.6": "Add skip-symbolic-links to [mysqld] and restart.",
    "4.7": "Set secure_file_priv to a dedicated directory in [mysqld] and restart.",
    "4.8-SECURE-FILE-PRIV": "Set secure_file_priv to a dedicated directory in [mysqld] and restart.",
    "4.7-MEMCACHED": "UNINSTALL PLUGIN daemon_memcached;",
    "4.9": "Install a keyring, set innodb_redo_log_encrypt and innodb_undo_log_encrypt to ON, and create the "
           "tablespaces with ENCRYPTION='Y'.",
    "4.10": "Install a keyring, set innodb_redo_log_encrypt and innodb_undo_log_encrypt to ON, and create the "
            "tablespaces with ENCRYPTION='Y'.",
    "6.1": "Set log_error to a file in [mysqld] and restart.",
    "6.4": "Remove log-raw from the options and restart.",
    "6.5": "Add connect and connection-failure classes to the audit filter.",
    "6.6": "Create a filter that logs everything and bind it to '%' in mysql.audit_log_user.",
    "6.8": "Load the audit plugin with audit-log=FORCE_PLUS_PERMANENT and restart.",
    "7.1": "Set authentication_policy = 'caching_sha2_password,,,' (default_authentication_plugin on 8.0) and move "
           "accounts to it with ALTER USER ... IDENTIFIED WITH caching_sha2_password.",
    "7.2": "Remove password= lines from option files; use mysql_config_editor login paths.",
    "7.3": "Set a password for each listed account or lock it.",
    "7.6": "Recreate each account for the hosts it connects from (CREATE USER 'app'@'10.0.0.%' ...) and drop the '%' account.",
    "8.2": "ALTER USER <account> REQUIRE X509 for each account that connects over the network.",
    "9.1": "Run replication over TLS (SOURCE_SSL=1) or a private network.",
    "9.3": "REVOKE SUPER ON *.* FROM <replication account>;",
    "9.3-MASTER-INFO": "SET PERSIST master_info_repository = 'TABLE'; (the default since 8.0.23)",
    "9.4": "REVOKE SUPER ON *.* FROM <replication account>;",
    "10.1": "Set group_replication_ssl_mode = REQUIRED.",
    "10.2": "Set group_replication_ip_allowlist to the cluster's addresses.",
    # Controls only the 5.6 and 5.7 documents carry.
    "5X-LOG-WARNINGS": "Set log_warnings=2 in [mysqld] and restart.",
    "5X-OLD-PASSWORDS": "Set old_passwords=0 in [mysqld] and restart.",
    "5X-SECURE-AUTH": "Set secure_auth=ON in [mysqld]; accounts still on the old hash cannot log in, so rotate "
                      "their passwords first.",
    "9.5": "Give each replication account the slave's own address instead of a '%' host.",
}
# ── Settings the server reads from an option file ────────────────────────
# Each is written to a drop-in file that is read last and verified by reading it
# back. The running server keeps its old value until it restarts, which the warning
# states, so the fix reports the file it changed and not the variable.

_OPTION_FILES = ("/etc/my.cnf /etc/mysql/my.cnf /etc/mysql/mysql.cnf /etc/mysql/conf.d/*.cnf "
                 "/etc/mysql/mysql.conf.d/*.cnf /etc/my.cnf.d/*.cnf /root/.my.cnf /home/*/.my.cnf")
_CONF_FILE = "/etc/mysql/mysql.conf.d/99-ngcorion.cnf"


def _option(check_id, name, value, description, warning=None, params=()):
    _add(check_id, description, [optionfile.set_option(_CONF_FILE, name, value)],
         [optionfile.check_option(_CONF_FILE, name, value)],
         warning=warning, params=params, restart=True)


def _drop(check_id, name, description, warning=None):
    """A setting the server must not carry at all, removed from every option file
    the audit reads."""
    _add(check_id, description, [optionfile.remove_option(_OPTION_FILES, name)],
         [optionfile.absent_option(_OPTION_FILES, name)], warning=warning, restart=True)


_option("MYSQL-2.14", "bind-address", "{BIND_ADDRESS}",
        "Bind the server to the address the application uses instead of every interface.",
        warning="A client that reaches this host on another address can no longer connect until the "
                "option file is corrected; restart MySQL to apply it.",
        params=["BIND_ADDRESS"])
_drop("MYSQL-4.3", "allow-suspicious-udfs",
      "Remove allow-suspicious-udfs so a library without the expected symbols cannot be loaded as a UDF.",
      warning="A UDF loaded this way stays loaded until MySQL restarts.")
_drop("MYSQL-4.5", "skip-grant-tables",
      "Remove skip-grant-tables so the server never starts with authorization switched off.",
      warning="Restart MySQL to apply it. A server started with skip-grant-tables lets every client in "
              "as a full administrator until it is restarted.")
_option("MYSQL-4.6", "skip-symbolic-links", "1",
        "Disable symbolic links in the data directory.",
        warning="A table that depends on a symlink inside the data directory can no longer be opened; "
                "restart MySQL to apply it.")
for _secure_file_priv_id in ("MYSQL-4.7", "MYSQL-4.8-SECURE-FILE-PRIV"):
    # The 8.0 document numbers this control 4.8, the later ones 4.7.
    _option(_secure_file_priv_id, "secure_file_priv", "{SECURE_FILE_PRIV}",
            "Restrict LOAD DATA and SELECT ... INTO OUTFILE to one directory, or turn them off with NULL.",
            warning="A job that reads or writes a file outside this directory fails after the restart.",
            params=["SECURE_FILE_PRIV"])
_option("MYSQL-6.1", "log_error", "{LOG_ERROR_PATH}",
        "Write the error log to a file the server owns instead of to stderr.",
        warning="The directory must exist and be writable by mysql; restart MySQL to apply it.",
        params=["LOG_ERROR_PATH"])
_drop("MYSQL-6.4", "log-raw",
      "Remove log-raw so statements written to the general log stay hashed.",
      warning="Restart MySQL to apply it.")

# ── settings and privileges that a live statement changes ────────────────

_add("MYSQL-2.2.1", "Encrypt the binary and relay logs",
     [sql("SET PERSIST binlog_encryption = ON")],
     [check("@@global.binlog_encryption = 1")],
     warning="The server needs a keyring component loaded, or the change is refused; without the key "
             "the logs cannot be read after a restart.", params=["CONFIRM"])

# 2.16 and 8.2 judge every account that connects from somewhere other than the
# machine itself, so the fix acts on all of them rather than on one named account.
_REMOTE = ("Host NOT IN ('localhost','127.0.0.1','::1') "
           "AND User NOT IN ('mysql.session','mysql.sys','mysql.infoschema')")
_remote_ssl_fix = sql(
    "SET SESSION group_concat_max_len = 1048576; "
    f"SELECT GROUP_CONCAT(CONCAT(QUOTE(User), '@', QUOTE(Host)) SEPARATOR ', ') INTO @u "
    f"FROM mysql.user WHERE {_REMOTE} AND (ssl_type IS NULL OR ssl_type = ''); "
    "SET @s = IF(@u IS NULL, 'DO 0', CONCAT('ALTER USER ', @u, ' REQUIRE X509')); "
    "PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st")
_remote_ssl_verify = check(
    f"(SELECT COUNT(*) FROM mysql.user WHERE {_REMOTE} "
    "AND (ssl_type IS NULL OR ssl_type NOT IN ('X509','SPECIFIED'))) = 0")
_remote_ssl_warning = ("Every account that connects over the network must now present a client "
                       "certificate signed by the server's CA; a client without one is refused.")
for _remote_ssl_id in ("MYSQL-2.16", "MYSQL-8.2"):
    _add(_remote_ssl_id, "Require a client certificate from every remote account",
         [_remote_ssl_fix], [_remote_ssl_verify],
         warning=_remote_ssl_warning, params=["CONFIRM"])

_ACCOUNT = "'{ACCOUNT_USER}'@'{ACCOUNT_HOST}'"

_add("MYSQL-7.3", "Give the account a password",
     [sql(f"ALTER USER {_ACCOUNT} IDENTIFIED BY '{{ACCOUNT_PASSWORD}}'")],
     [check(f"(SELECT COUNT(*) FROM mysql.user WHERE User = '{{ACCOUNT_USER}}' AND "
            f"Host = '{{ACCOUNT_HOST}}' AND (authentication_string <> '' "
            "OR plugin IN ('auth_socket','unix_socket'))) = 1")],
     warning="The application that uses this account fails to connect until it is given the new "
             "password. To keep an unused account instead, lock it with ACCOUNT LOCK.",
     params=["ACCOUNT_USER", "ACCOUNT_HOST", "ACCOUNT_PASSWORD"])

for _super_id in ("MYSQL-9.3", "MYSQL-9.4"):
    _add(_super_id, "Remove SUPER from the replication account",
         # 1141: the account does not hold SUPER, so there is nothing to remove.
         [f"SQL[ok=1141]:REVOKE SUPER ON *.* FROM {_ACCOUNT}"],
         [check(f"(SELECT COUNT(*) FROM mysql.user WHERE User = '{{ACCOUNT_USER}}' AND "
                f"Host = '{{ACCOUNT_HOST}}' AND Super_priv = 'N') = 1")],
         warning="A replication account that relied on SUPER (for example to set global variables "
                 "from the replica) loses that ability.",
         params=["ACCOUNT_USER", "ACCOUNT_HOST"])

_PASSWORD_LINE = ("r=PASS; for F in " + _OPTION_FILES + "; do [ -f \"$F\" ] || continue; "
                  "grep -qiE '^[[:space:]]*password[[:space:]]*=[[:space:]]*[^[:space:]]' \"$F\" "
                  "&& r=FAIL; done; echo $r")
_add("MYSQL-7.2", "Remove passwords from the option files",
     [optionfile.remove_option(_OPTION_FILES, "password")],
     [_PASSWORD_LINE],
     warning="A client that relied on the password in .my.cnf can no longer log in without it; move "
             "the credentials to a login path (mysql_config_editor) first.", params=["CONFIRM"])

# A wildcard host is fixed by renaming the account to the address it really
# connects from; RENAME USER keeps the password, so the application keeps its
# credential and only the host changes.
_WILDCARD = "'{ACCOUNT_USER}'@'%'"
for _wildcard_id in ("MYSQL-7.6", "MYSQL-9.5"):
    _add(_wildcard_id, "Replace the wildcard host with the address the account uses",
         [sql(f"RENAME USER {_WILDCARD} TO '{_ACCOUNT}'")],
         [check(f"(SELECT COUNT(*) FROM mysql.user WHERE User = '{{ACCOUNT_USER}}' "
                "AND Host = '%') = 0")],
         warning="Only rename it to an address the application really connects from; a client that "
                 "arrives from anywhere else is refused.",
         params=["ACCOUNT_USER", "ACCOUNT_HOST"])

_add("MYSQL-2.17", "Allow only the approved TLS ciphers",
     [sql("SET PERSIST ssl_cipher = 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
          "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
          "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305'")],
     [check("@@global.ssl_cipher <> '' AND @@global.ssl_cipher NOT REGEXP "
            "'NULL|RC4|3DES|EXPORT|MD5|aNULL|eNULL'")],
     warning="A client that can only negotiate an older cipher suite can no longer connect.",
     params=["CONFIRM"])

# master_info_repository was removed in 8.0.23, where TABLE is the only value and
# the check already reads as compliant; the fix only runs where it still exists.
_add("MYSQL-9.3-MASTER-INFO", "Keep the replication metadata in a table",
     [sql("SET PERSIST master_info_repository = 'TABLE'")],
     [check("IFNULL(@@global.master_info_repository, 'TABLE') = 'TABLE'")])

# The memcached plugin is unloaded and its options removed from the option files,
# so it does not come back at the next restart.
_add("MYSQL-4.7-MEMCACHED", "Unload the daemon_memcached plugin and stop it loading at startup",
     [sql("SET @s = IF((SELECT COUNT(*) FROM information_schema.PLUGINS "
          "WHERE PLUGIN_NAME = 'daemon_memcached') > 0, 'UNINSTALL PLUGIN daemon_memcached', 'DO 0'); "
          "PREPARE st FROM @s; EXECUTE st; DEALLOCATE PREPARE st")]
     + [optionfile.remove_option(_OPTION_FILES, _n) for _n in (
         "daemon_memcached_option", "daemon_memcached_enable_binary_protocol",
         "daemon_memcached_r_batch_size", "daemon_memcached_w_batch_size")],
     [check("(SELECT COUNT(*) FROM information_schema.PLUGINS "
            "WHERE PLUGIN_NAME = 'daemon_memcached' AND PLUGIN_STATUS = 'ACTIVE') = 0")],
     warning="A client that speaks the memcached protocol to this server loses it.")

# The audit plugin is loaded as a permanent plugin: it can then not be unloaded
# without restarting the server, which is what the control asks for.
_option("MYSQL-6.8", "audit-log", "FORCE_PLUS_PERMANENT",
        "Load the audit plugin so it cannot be unloaded at runtime",
        warning="If the audit plugin is not installed, MySQL refuses to start. Install it with "
                "INSTALL PLUGIN audit_log SONAME 'audit_log.so' first.")

# 7.1: the 8.0 documents name default_authentication_plugin and the 9.x documents
# authentication_policy. The fix sets the newer setting and takes the older one out
# of the option files, which satisfies both - and never writes the option the 9.x
# server no longer knows, which would stop it from starting.
_add("MYSQL-7.1", "Make caching_sha2_password the default authentication plugin",
     [sql("SET PERSIST authentication_policy = 'caching_sha2_password,,,'"),
      optionfile.remove_option(_OPTION_FILES, "default_authentication_plugin")],
     [check("IFNULL(@@global.authentication_policy, '') LIKE '%caching_sha2_password%'"),
      optionfile.absent_option(_OPTION_FILES, "default_authentication_plugin")],
     warning="A new account is created with caching_sha2_password: a client library too old to speak it can no "
             "longer log in, and a server that set default_authentication_plugin explicitly changes behaviour "
             "at its next restart.", params=["CONFIRM"], restart=True)

# The 5.6 and 5.7 documents' settings. They live in the option file, so the fix
# writes the file and the value applies at the next restart.
_option("MYSQL-5X-SECURE-AUTH", "secure_auth", "ON",
        "Refuse the pre-4.1 password format",
        warning="An account whose password was stored in the old format can no longer log in.")
_drop("MYSQL-5X-OLD-PASSWORDS", "old_passwords",
      "Stop forcing the old password hash (old_passwords=0 is the default)")
_option("MYSQL-5X-LOG-WARNINGS", "log_warnings", "2",
        "Log aborted connections and access-denied errors")

# ── the audit plugin's own settings ──────────────────────────────────────
# The audit_log variables exist only while the plugin is loaded. Without it the
# statement is refused, which the run reports as a failed fix rather than as a
# setting that took.
_add("MYSQL-5X-AUDIT-CONN", "Log every connection the audit plugin sees",
     [sql("SET PERSIST audit_log_connection_policy = 'ALL'")],
     [check("@@global.audit_log_connection_policy = 'ALL'")],
     warning="Every connection attempt is written to the audit log from now on, including the "
             "ones that fail. The log grows faster and its rotation has to keep up.")
_add("MYSQL-5X-AUDIT-EXCLUDE", "Remove the audit log's account exclusions",
     [sql("SET PERSIST audit_log_exclude_accounts = NULL")],
     [check("@@global.audit_log_exclude_accounts IS NULL")])
_add("MYSQL-5X-AUDIT-INCLUDE", "Remove the audit log's account include list",
     [sql("SET PERSIST audit_log_include_accounts = NULL")],
     [check("@@global.audit_log_include_accounts IS NULL")])
_add("MYSQL-5X-AUDIT-POLICY", "Audit logins",
     [sql("SET PERSIST audit_log_policy = 'LOGINS'")],
     [check("@@global.audit_log_policy = 'LOGINS'")])
_add("MYSQL-5X-AUDIT-ALL", "Audit statements as well as connections",
     [sql("SET PERSIST audit_log_policy = 'ALL'")],
     [check("@@global.audit_log_policy = 'ALL'")],
     warning="Every statement is written to the audit log, not just the logins: the volume is much "
             "larger and the log has to be rotated on a schedule.")
_add("MYSQL-6.6", "Log every event with an audit filter bound to all users",
     [sql("SELECT audit_log_filter_set_filter('log_all', '{ \"filter\": { \"log\": true } }')"),
      sql("SELECT audit_log_filter_set_user('%', 'log_all')")],
     [check("(SELECT COUNT(*) FROM mysql.audit_log_filter WHERE NAME = 'log_all') = 1 "
            "AND (SELECT COUNT(*) FROM mysql.audit_log_user "
            "WHERE USER = '%' AND FILTERNAME = 'log_all') = 1")],
     warning="The filter logs every event for every account, so the audit log grows with all the "
             "traffic the server sees.")


# ── The settings the server reads from its option file ───────────────────
# Each is a line the server reads at start-up. The fix writes it to a drop-in that
# is read last, and verifies it by reading that line back: a setting written and
# not yet applied is a correct fix with a restart pending, and the template says so.

_option("MYSQL-1.2", "user", "mysql",
        "Run mysqld as the mysql account instead of root",
        warning="The data directory has to be readable by mysql before the service restarts: mysqld refuses "
                "to start otherwise, and the database stays down until its ownership is corrected. Run "
                "'chown -R mysql:mysql <datadir>' first if the audit shows another owner.",
        params=["CONFIRM"])

_PROFILES = ("/etc/profile /etc/environment /etc/bash.bashrc /etc/bashrc /etc/profile.d/* "
             "/root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile "
             "/home/*/.bash_profile")
_add("MYSQL-1.6", "Remove MYSQL_PWD from the shell profiles",
     [f"for F in {_PROFILES}; do [ -f \"$F\" ] || continue; "
      "grep -q 'MYSQL_PWD' \"$F\" || continue; cp -p \"$F\" \"$F.ngcorion-backup\"; "
      "sed -i -E '/MYSQL_PWD/d' \"$F\"; done; true"],
     [f"if grep -qs MYSQL_PWD {_PROFILES}; then echo FAIL; else echo PASS; fi"],
     warning="A session that still has MYSQL_PWD exported keeps it until it logs in again; the password "
             "that was in the profile is in the backup file next to it, so move those files off the host "
             "once the change is confirmed.")

_add("MYSQL-2.1.5", "Keep the binary log and say how long it is kept",
     [optionfile.set_option(_CONF_FILE, "log_bin", "ON"),
      sql("SET PERSIST binlog_expire_logs_seconds = {BINLOG_RETENTION_DAYS} * 86400")],
     [optionfile.check_option(_CONF_FILE, "log_bin", "ON"),
      check("@@global.binlog_expire_logs_seconds >= {BINLOG_RETENTION_DAYS} * 86400")],
     warning="The binary log is what point-in-time recovery replays: it grows until the retention window "
             "passes, so give it the space the window needs. It takes effect when mysqld restarts.",
     params=["BINLOG_RETENTION_DAYS", "CONFIRM"], restart=True)

_add("MYSQL-6.2", "Write the error log and the binary log to their own file system",
     [optionfile.set_option(_CONF_FILE, "log_error", "{LOG_ERROR_PATH}"),
      optionfile.set_option(_CONF_FILE, "log_bin", "{BINLOG_PATH}")],
     [optionfile.check_option(_CONF_FILE, "log_error", "{LOG_ERROR_PATH}"),
      optionfile.check_option(_CONF_FILE, "log_bin", "{BINLOG_PATH}")],
     warning="A full log file system no longer takes the data directory with it. The paths have to exist "
             "and be writable by mysql before mysqld restarts, and the old logs are not moved.",
     params=["LOG_ERROR_PATH", "BINLOG_PATH", "CONFIRM"], restart=True)

_add("MYSQL-9.2", "Make the replica check the source's certificate",
     [sql("STOP REPLICA FOR CHANNEL '{REPL_CHANNEL}'"),
      sql("CHANGE REPLICATION SOURCE TO SOURCE_SSL_VERIFY_SERVER_CERT = 1 FOR CHANNEL '{REPL_CHANNEL}'"),
      sql("START REPLICA FOR CHANNEL '{REPL_CHANNEL}'")],
     [check("(SELECT COUNT(*) FROM performance_schema.replication_connection_configuration "
            "WHERE UPPER(SSL_VERIFY_SERVER_CERT) IN ('YES','1')) = "
            "(SELECT COUNT(*) FROM performance_schema.replication_connection_configuration)")],
     warning="Replication stops for a moment. It stays down if the source certificate is not signed by a CA "
             "the replica trusts, so set ssl_ca on the replica first.",
     params=["REPL_CHANNEL", "CONFIRM"])

_add("MYSQL-5X-PASSWORD", "Load validate_password and set the policy the document prints",
     ["SQL[ok=1125,1968,3529]:INSTALL COMPONENT 'file://component_validate_password'",
      "SQL[ok=1193,1125,1968]:INSTALL PLUGIN validate_password SONAME 'validate_password.so'",
      sql("SET PERSIST validate_password.length = 14; SET PERSIST validate_password.policy = 'STRONG'; "
          "SET PERSIST validate_password.mixed_case_count = 1; SET PERSIST validate_password.number_count = 1; "
          "SET PERSIST validate_password.special_char_count = 1")],
     [check("(SELECT COUNT(*) FROM information_schema.PLUGINS WHERE PLUGIN_NAME = 'validate_password' "
            "AND PLUGIN_STATUS = 'ACTIVE') = 1 OR (SELECT COUNT(*) FROM mysql.component "
            "WHERE component_urn LIKE '%validate_password%') = 1"),
      check("@@global.validate_password_length >= 14 AND @@global.validate_password_policy = 'STRONG' "
            "AND @@global.validate_password_mixed_case_count >= 1 "
            "AND @@global.validate_password_number_count >= 1 "
            "AND @@global.validate_password_special_char_count >= 1")],
     warning="Every account whose password does not meet the policy can no longer be created or changed "
             "until it does; application passwords are checked the next time they are set.")

_add("MYSQL-5X-SQL-MODE", "Add NO_AUTO_CREATE_USER to sql_mode",
     [sql("SET PERSIST sql_mode = IF(@@GLOBAL.sql_mode = '', 'NO_AUTO_CREATE_USER', "
          "IF(FIND_IN_SET('NO_AUTO_CREATE_USER', @@GLOBAL.sql_mode), @@GLOBAL.sql_mode, "
          "CONCAT(@@GLOBAL.sql_mode, ',NO_AUTO_CREATE_USER')))")],
     [check("FIND_IN_SET('NO_AUTO_CREATE_USER', @@GLOBAL.sql_mode) > 0")],
     warning="GRANT no longer creates an account that does not exist: a script that relies on it fails at "
             "the GRANT until it creates the account first.")

_add("MYSQL-5X-HAVE-SSL", "Serve TLS with the certificate the operator names",
     [optionfile.set_option(_CONF_FILE, "ssl_ca", "{SSL_CA}"),
      optionfile.set_option(_CONF_FILE, "ssl_cert", "{SSL_CERT}"),
      optionfile.set_option(_CONF_FILE, "ssl_key", "{SSL_KEY}")],
     [optionfile.check_option(_CONF_FILE, "ssl_ca", "{SSL_CA}"),
      optionfile.check_option(_CONF_FILE, "ssl_cert", "{SSL_CERT}"),
      optionfile.check_option(_CONF_FILE, "ssl_key", "{SSL_KEY}")],
     warning="TLS is offered only once mysqld restarts, and only if the key is readable by mysql. A client "
             "that requires TLS on a server without it could not connect before; nothing else changes.",
     params=["SSL_CA", "SSL_CERT", "SSL_KEY", "CONFIRM"], restart=True)


# ── 5 Permissions: the operator names the account that loses the grant ───
# The audit counts a privilege held by an account that is not administrative
# (root on the local host, or one of MySQL's own accounts). The fix removes the
# global grant from the account the operator names, which is the grant the audit
# reads. A per-schema grant is a separate row in mysql.db and is left alone, so
# an application that holds one keeps working after its global grant is taken
# away.

_ACCOUNT_WHERE = "User = '{ACCOUNT_USER}' AND Host = '{ACCOUNT_HOST}'"


def _revoke(check_id: str, privilege: str, description: str, column: str, warning: str) -> None:
    """Take one global privilege away from the named account, then read the
    column back - the same column the audit reads."""
    _add(check_id, description,
         # 1141: the account does not hold the privilege, so there is nothing to remove.
         ["SQL[ok=1141]:REVOKE " + privilege + " ON *.* FROM " + _ACCOUNT],
         [check(f"(SELECT COUNT(*) FROM mysql.user WHERE {_ACCOUNT_WHERE} AND {column} = 'Y') = 0")],
         warning=warning, params=["ACCOUNT_USER", "ACCOUNT_HOST"])


_revoke("MYSQL-5.2", "FILE", "Remove FILE from the account the operator names", "File_priv",
        "The account can no longer read or write files on the server host, which also stops SELECT ... "
        "INTO OUTFILE and LOAD DATA INFILE for it. Move any export or import job to an administrative "
        "account first.")
_revoke("MYSQL-5.3", "PROCESS", "Remove PROCESS from the account the operator names", "Process_priv",
        "The account can no longer read the process list or the statements of other sessions; a "
        "monitoring tool that relies on it stops seeing them.")
_revoke("MYSQL-5.4", "SUPER", "Remove SUPER from the account the operator names", "Super_priv",
        "The account can no longer change global variables at runtime, kill other sessions or read "
        "binary logs. Grant the specific dynamic privilege it needs instead.")
_revoke("MYSQL-5.5", "SHUTDOWN", "Remove SHUTDOWN from the account the operator names", "Shutdown_priv",
        "The account can no longer stop the server; a shutdown script that uses it has to run as an "
        "administrative account.")
_revoke("MYSQL-5.6", "CREATE USER", "Remove CREATE USER from the account the operator names",
        "Create_user_priv",
        "The account can no longer create, rename or drop accounts; a deployment that creates its own "
        "login fails at that step.")
_revoke("MYSQL-5.7", "GRANT OPTION", "Remove GRANT OPTION from the account the operator names", "Grant_priv",
        "The account can no longer pass its own privileges to another account. A setup that relies on it "
        "has to be granted by an administrative account.")
_revoke("MYSQL-5.8", "REPLICATION SLAVE", "Remove REPLICATION SLAVE from the account the operator names",
        "Repl_slave_priv",
        "A replica that connects with this account stops replicating; give the replication account the "
        "privilege instead of an application account.")

_add("MYSQL-5.1", "Take global full access away from the account the operator names",
     # 1141: the account does not hold one of these, so there is nothing to remove.
     ["SQL[ok=1141]:REVOKE SELECT, INSERT, UPDATE, DELETE, CREATE, DROP ON *.* FROM " + _ACCOUNT,
      "SQL[ok=1141]:REVOKE ALL PRIVILEGES ON mysql.* FROM " + _ACCOUNT],
     [check(f"(SELECT COUNT(*) FROM mysql.user WHERE {_ACCOUNT_WHERE} AND Select_priv = 'Y' "
            "AND Insert_priv = 'Y' AND Update_priv = 'Y' AND Delete_priv = 'Y' AND Create_priv = 'Y' "
            "AND Drop_priv = 'Y') = 0 "
            "AND (SELECT COUNT(*) FROM mysql.db WHERE " + _ACCOUNT_WHERE + " AND Db = 'mysql' "
            "AND CONCAT_WS('', Select_priv, Insert_priv, Update_priv, Delete_priv, Create_priv, "
            "Drop_priv, Grant_priv, References_priv, Index_priv, Alter_priv, Create_tmp_table_priv, "
            "Lock_tables_priv, Create_view_priv, Show_view_priv, Create_routine_priv, "
            "Alter_routine_priv, Execute_priv, Event_priv, Trigger_priv) LIKE '%Y%') = 0")],
     warning="The account loses full read and write access to every schema and its grants on the mysql "
             "schema. Give it the schema-level grants it really needs first: a per-schema grant is a "
             "separate row and survives this.",
     params=["ACCOUNT_USER", "ACCOUNT_HOST"])

_add("MYSQL-5.9", "Take global schema changes away from the account the operator names",
     ["SQL[ok=1141]:REVOKE CREATE, DROP, ALTER ON *.* FROM " + _ACCOUNT],
     [check(f"(SELECT COUNT(*) FROM mysql.user WHERE {_ACCOUNT_WHERE} "
            "AND (Create_priv = 'Y' OR Drop_priv = 'Y' OR Alter_priv = 'Y')) = 0")],
     warning="The account can no longer create, change or drop a schema outside the ones it is granted "
             "directly. A deployment that migrates the schema with this account has to use a migration "
             "account.",
     params=["ACCOUNT_USER", "ACCOUNT_HOST"])

# Both variables exist from MySQL 8.0.22. On an older server the statement is
# tolerated (1193, unknown system variable) and the check reads as compliant:
# there is nothing to turn off.
_add("MYSQL-5.11", "Turn set_any_definer off",
     ["SQL[ok=1193]:SET PERSIST set_any_definer = OFF"],
     [check("(SELECT COUNT(*) FROM performance_schema.global_variables "
            "WHERE VARIABLE_NAME = 'set_any_definer' AND VARIABLE_VALUE <> 'OFF') = 0")],
     warning="A definer other than the current user can no longer be set when a routine is created: a "
             "migration that restores routines owned by another account fails at that step.")
_add("MYSQL-5.12", "Turn allow_nonexistent_definer off",
     ["SQL[ok=1193]:SET PERSIST allow_nonexistent_definer = OFF"],
     [check("(SELECT COUNT(*) FROM performance_schema.global_variables "
            "WHERE VARIABLE_NAME = 'allow_nonexistent_definer' AND VARIABLE_VALUE <> 'OFF') = 0")],
     warning="A dump that names a definer which does not exist can no longer be restored; create the "
             "definer account first.")

# 2.11: which account is no longer used is the operator's knowledge, so the fix
# locks the one they name - run it once per account. The account keeps its grants
# and its password, so unlocking it later loses nothing.
_add("MYSQL-2.11", "Lock the account the operator says is not in use",
     [SQL_PREFIX + "ALTER USER " + _ACCOUNT + " ACCOUNT LOCK"],
     [check(f"(SELECT COUNT(*) FROM mysql.user WHERE {_ACCOUNT_WHERE} AND account_locked = 'Y') = 1")],
     warning="The account can no longer log in until it is unlocked. A service still using it fails at its "
             "next connection.",
     params=["ACCOUNT_USER", "ACCOUNT_HOST"])

# 7.9 and 8.3 are settings like any other: the first is a switch the benchmark
# names outright, the second takes two numbers the operator gives. Neither has a
# value the product could pick.
_add("MYSQL-7.9", "Turn activate_all_roles_on_login off so each account activates only its own roles",
     ["SQL[ok=1193]:SET PERSIST activate_all_roles_on_login = OFF"],
     [check("(SELECT COUNT(*) FROM performance_schema.global_variables "
            "WHERE VARIABLE_NAME = 'activate_all_roles_on_login' AND VARIABLE_VALUE <> 'OFF') = 0")],
     warning="A user no longer gets every granted role at login; an account that relied on that has to be "
             "given SET DEFAULT ROLE before it connects again.")
_add("MYSQL-8.3", "Cap the server's connections and each account's share of them",
     [sql("SET PERSIST max_connections = {MAX_CONNECTIONS}; "
          "SET PERSIST max_user_connections = {MAX_USER_CONNECTIONS}")],
     [check("@@global.max_connections = {MAX_CONNECTIONS} AND "
            "@@global.max_user_connections = {MAX_USER_CONNECTIONS}")],
     warning="A limit below what the applications need shows up as 'Too many connections' under load. "
             "Sessions already open keep running; only new ones are refused.",
     params=["MAX_CONNECTIONS", "MAX_USER_CONNECTIONS"])

# Four controls the product does not yet change. MYSQL-1.4 is not a setting at
# all: the variable is in the environment of a process something else started, and
# which script that is cannot be read from the server. MYSQL-3.10, 4.9 and 4.10 all
# need a keyring component installed first, and the component a release ships
# differs between 5.7 and 8.0 - a step that has to succeed before any of the three
# settings below it can be written. MYSQL-5.10 is the shape of every routine's
# DEFINER, and which definer is the right one is the schema owner's decision, not
# a value the product can write.

for _r in R.all_rules():
    if _r.id not in TEMPLATES.templates:
        TEMPLATES.manual(_r.id, _GUIDANCE.get(_r.id[len("MYSQL-"):], _GUIDANCE.get(_r.section, _r.remediation)))


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "MYSQL-1.4":
        "the variable is in the environment of a process something else started; which script that is cannot be read from the server",
    "MYSQL-3.10":
        "the keyring is a component that has to be installed and configured before the server can be told to use it",
    "MYSQL-4.9":
        "TDE needs a keyring component and an encrypted tablespace; the component a release ships differs between 5.7 and 8.0",
    "MYSQL-4.10":
        "TDE needs a keyring component and an encrypted tablespace; the component a release ships differs between 5.7 and 8.0",
}
