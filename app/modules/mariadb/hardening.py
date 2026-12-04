"""
MariaDB remediation.

A dynamic variable is changed with SET GLOBAL and written to an option file the
server reads, so it applies at once and survives a restart. Each fix is verified
by comparing the variable with the value and printing PASS or FAIL - the
hardening service counts only a fix that printed PASS.

Startup-only settings (bind-address, TLS certificates, symbolic links, log_error)
and changes that remove accounts or privileges are manual: they need a restart or
a decision about who may still connect.
"""

from app.modules.benchmark.connectors import SQL_PREFIX
from app.modules.benchmark.templates import HardeningTemplate, TemplateSet

TEMPLATES = TemplateSet()

_CONF_DIR = "/etc/mysql/mariadb.conf.d"
_CONF_FILE = f"{_CONF_DIR}/99-ngcorion.cnf"


def _persist(name: str, value: str) -> str:
    """Append the setting to the drop-in file MariaDB reads last."""
    return (f"mkdir -p {_CONF_DIR}; printf '[mysqld]\\n{name} = {value}\\n' >> {_CONF_FILE}")


def _check(name: str, value: str) -> str:
    return SQL_PREFIX + f"SELECT IF(@@{name} = {value}, 'PASS', 'FAIL')"


def _set(sec: str, name: str, value: str, description: str, warning: str = None) -> None:
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MDB-{sec}",
        description=description,
        statements=[SQL_PREFIX + f"SET GLOBAL {name} = {value}", _persist(name, value)],
        verify_statements=[_check(name, value)],
        warning=warning,
    ))


# ── dynamic settings ─────────────────────────────────────────────────────

_set("2.3", "tls_version", "'TLSv1.2,TLSv1.3'", "Require TLS 1.2 or newer for every TLS connection.")
_set("2.4", "local_infile", "0", "Disable LOAD DATA LOCAL so a client cannot make the server read "
                                  "a file it controls.")
_set("7.1", "general_log", "0", "Turn the general query log off; it writes every statement to disk.")
_set("7.2", "slow_query_log", "1", "Record slow queries.")
_set("7.3", "long_query_time", "2", "Define a slow query as one that runs longer than two seconds.",
     warning="A threshold that is too low fills the slow log on a busy server.")

TEMPLATES.add(HardeningTemplate(
    check_id="MDB-5.1",
    description="Install and enable the simple_password_check plugin.",
    statements=[SQL_PREFIX + "INSTALL SONAME 'simple_password_check'",
                SQL_PREFIX + "SET GLOBAL simple_password_check_minimal_length = 12",
                _persist("plugin_load_add", "simple_password_check")],
    verify_statements=[SQL_PREFIX + "SELECT IF((SELECT COUNT(*) FROM information_schema.PLUGINS "
                                    "WHERE PLUGIN_NAME = 'simple_password_check' AND PLUGIN_STATUS = 'ACTIVE') "
                                    "= 1, 'PASS', 'FAIL')"],
    warning="The plugin rejects new passwords shorter than the minimum; existing passwords are not "
            "changed, but a short one must be replaced at its next change.",
))

# ── deliberate manual entries ────────────────────────────────────────────

TEMPLATES.manual("MDB-1.1", "Upgrade to a supported MariaDB release (10.6 or newer).")
TEMPLATES.manual("MDB-1.2", "Run mariadbd as an unprivileged account, not root.")
TEMPLATES.manual("MDB-2.1", "Set bind-address to the address the application uses (or skip-networking "
                            "and keep the unix socket), then restart MariaDB.")
TEMPLATES.manual("MDB-2.2", "Configure ssl_cert, ssl_key and ssl_ca, set have_ssl, and restart MariaDB.")
TEMPLATES.manual("MDB-2.5", "Set skip-symbolic-links in the option file and restart MariaDB.")
TEMPLATES.manual("MDB-3.1", "DROP USER ''@'localhost' and every other account with an empty name.")
TEMPLATES.manual("MDB-3.2", "Set a password for each account that has none (ALTER USER ... IDENTIFIED BY) "
                            "or switch it to unix_socket authentication.")
TEMPLATES.manual("MDB-3.3", "Replace wildcard hosts ('%') with the addresses an account connects from.")
TEMPLATES.manual("MDB-4.1", "DROP DATABASE test;")
TEMPLATES.manual("MDB-4.2", "REVOKE FILE ON *.* FROM the accounts that hold it on a wildcard host.")
TEMPLATES.manual("MDB-4.3", "REVOKE SUPER ON *.* FROM the accounts that hold it on a wildcard host.")
TEMPLATES.manual("MDB-4.4", "Grant per-schema privileges instead of global ones.")
TEMPLATES.manual("MDB-5.2", "Set password_lifetime for application accounts so a credential expires.")
TEMPLATES.manual("MDB-6.1", "chmod 750 the data directory.")
TEMPLATES.manual("MDB-6.2", "chmod 640 the option files; they may hold the password.")
TEMPLATES.manual("MDB-6.3", "chmod 640 the error log.")
TEMPLATES.manual("MDB-7.3", "Set log_error in the option file and restart MariaDB.")
TEMPLATES.manual("MDB-7.4", "Install the server_audit plugin (INSTALL SONAME 'server_audit') and turn "
                            "its logging on.")

# ── the expanded rule set ────────────────────────────────────────────────

TEMPLATES.manual("MDB-2.6", "chmod 640 the ssl_key file (and 644 the certificate).")
TEMPLATES.manual("MDB-2.7", "DROP USER ''@'<host>' for every host it exists on.")
TEMPLATES.manual("MDB-2.8", "Set a password (or unix_socket authentication) for every account.")
TEMPLATES.manual("MDB-2.9", "Set the mysql account's shell to /usr/sbin/nologin.")
TEMPLATES.manual("MDB-2.10", "Set umask 007 (or 027) for the mysql account.")
TEMPLATES.manual("MDB-3.4", "REVOKE GRANT OPTION from accounts that do not administer the server.")
TEMPLATES.manual("MDB-3.5", "Review accounts whose password has not changed in a year.")
TEMPLATES.manual("MDB-4.5", "Grant schema privileges to named application accounts, not to '%' hosts.")
TEMPLATES.manual("MDB-4.6", "REVOKE DROP on application schemas from accounts that only read or "
                            "write.")
TEMPLATES.manual("MDB-4.7", "Avoid SQL SECURITY DEFINER on routines an application account may call.")
TEMPLATES.manual("MDB-5.3", "Set simple_password_check_minimal_length and enable "
                            "password_reuse_check.")
TEMPLATES.manual("MDB-6.4", "chmod 640 the error log and 750 its directory.")
TEMPLATES.manual("MDB-6.5", "chmod 640 the ssl_key file.")
TEMPLATES.manual("MDB-7.5", "chmod 640 the binary log files.")


# ── a control only MariaDB 11.4 carries ─────────────────────────────────

_set("2.11", "require_secure_transport", "ON", "Refuse any connection that is not over TLS.",
     warning="A client without TLS is refused outright; confirm every client supports TLS "
             "before applying this.")
