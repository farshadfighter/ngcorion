"""The MariaDB module: its rules, its version gate, its connector and its fixes.

The rule set is the 75 controls of the CIS MariaDB 10.11 Benchmark v1.0.0,
numbered as that document numbers them. The document's own levels and Manual
designations are held here so a control cannot quietly change category.
"""
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.mariadb import rules as R

DOCUMENT = [
    "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7",
    "2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6", "2.1.7",
    "2.2", "2.3", "2.4", "2.5", "2.6", "2.7", "2.8", "2.9", "2.10", "2.11", "2.12",
    "3.1", "3.2", "3.3", "3.4", "3.5", "3.6", "3.7", "3.8", "3.9", "3.10",
    "4.1", "4.2", "4.3", "4.4", "4.5", "4.6", "4.7", "4.8", "4.9",
    "5.1", "5.2", "5.3", "5.4", "5.5", "5.6", "5.7", "5.8", "5.9", "5.10",
    "6.1", "6.2", "6.3", "6.4", "6.5", "6.6",
    "7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7",
    "8.1", "8.2", "8.3",
    "9.1", "9.2", "9.3", "9.4", "9.5",
]
LEVEL2 = {"1.3", "1.5", "1.7", "2.1.5", "2.7", "2.8", "2.9", "2.10", "2.11", "2.12",
          "4.3", "4.8", "4.9", "5.3", "6.3", "6.4", "6.6", "9.4"}
MANUAL = {"1.1", "1.7", "2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.6", "2.1.7", "2.2", "2.3",
          "2.4", "2.5", "2.7", "2.8", "4.1", "5.1", "5.2", "5.3", "5.4", "5.5", "5.6", "5.7",
          "5.8", "5.9", "5.10", "7.7", "8.3", "9.1", "9.4", "9.5"}


def _vars(**overrides):
    base = {
        "bind_address": "127.0.0.1", "skip_networking": "OFF", "have_ssl": "YES",
        "tls_version": "TLSv1.2,TLSv1.3", "local_infile": "OFF", "have_symlink": "DISABLED",
        "allow_suspicious_udfs": "OFF", "skip_grant_tables": "OFF", "general_log": "OFF",
        "slow_query_log": "ON", "log_error": "/var/log/mysql/error.log",
        "log_bin": "ON", "log_bin_basename": "/srv/mysql/binlog", "expire_logs_days": "7",
        "log_warnings": "2", "encrypt_binlog": "ON", "require_secure_transport": "ON",
        "master_ssl_verify_server_cert": "ON", "default_password_lifetime": "90",
        "sql_mode": "STRICT_ALL_TABLES,ERROR_FOR_DIVISION_BY_ZERO",
        "secure_file_priv": "/var/lib/mysql-files", "datadir": "/var/lib/mysql/",
        "ssl_cipher": "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384",
        "simple_password_check_minimal_length": "14", "strict_password_validation": "ON",
        "max_connections": "151", "version": "10.11.6-MariaDB",
    }
    base.update(overrides)
    return json.dumps(base)


def _user(user="app", host="10.0.0.0/8", password=True, plugin="ed25519", ssl_type="X509",
          **privs):
    return {"user": user, "host": host, "plugin": plugin, "has_password": password,
            "invalid_pw": False, "ssl_type": ssl_type, "locked": "N",
            "privs": {"select": True, **privs}}


def _good_dump(**overrides):
    sections = dict(
        MDB_VERSION="10.11.6-MariaDB-0+deb12u1",
        MDB_VARS=_vars(),
        MDB_USERS=json.dumps([_user(), _user(user="root", host="localhost", plugin="unix_socket",
                                             password=False, ssl_type="")]),
        MDB_PW_LIFETIME=json.dumps([{"user": "app", "host": "10.0.0.0/8", "lifetime": 90},
                                    {"user": "root", "host": "localhost", "lifetime": None}]),
        MDB_PLUGINS=json.dumps([
            {"name": "simple_password_check", "status": "ACTIVE", "load_option": "FORCE_PLUS_PERMANENT"},
            {"name": "server_audit", "status": "ACTIVE", "load_option": "FORCE_PLUS_PERMANENT"},
            {"name": "file_key_management", "status": "ACTIVE", "load_option": "ON"},
        ]),
        MDB_ENCRYPTED=json.dumps(["app/orders"]),
        MDB_DBS=json.dumps(["mysql", "information_schema", "performance_schema", "sys", "app"]),
        MDB_FILES="datadir|/var/lib/mysql/|mysql|mysql|750|directory\n"
                  "error_log|/var/log/mysql/error.log|mysql|mysql|600|regular file\n"
                  "binlog|/srv/mysql/binlog.000001|mysql|mysql|660|regular file\n"
                  "slow_log|/var/log/mysql/slow.log|mysql|mysql|660|regular file\n"
                  "relay_log|/srv/mysql/relay-bin.000001|mysql|mysql|660|regular file\n"
                  "general_log|/var/lib/mysql/general.log|-|-|-|missing\n"
                  "ssl_key|/etc/mysql/ssl/server-key.pem|mysql|mysql|400|regular file\n"
                  "plugin_dir|/usr/lib/mysql/plugin|mysql|mysql|550|directory\n"
                  "audit_file|/var/log/mysql/server_audit.log|mysql|mysql|660|regular file\n"
                  "keyfile|/etc/mysql/encryption/keyfile.enc|mysql|mysql|750|regular file\n"
                  "keyfile_key|/etc/mysql/encryption/keyfile.key|mysql|mysql|750|regular file",
        MDB_PROC="mysql|/usr/sbin/mariadbd",
        MDB_CNF="### /etc/mysql/mariadb.cnf\n[mysqld]\nbind-address = 127.0.0.1\nEND",
        MDB_DB_PRIVS=json.dumps([{"user": "app", "host": "10.0.0.0/8", "db": "app",
                                  "grant": False, "drop": False, "alter": True, "create": False}]),
        MDB_ANON="0",
        MDB_EMPTY_PW=json.dumps([]),
        MDB_ACCOUNT="shell=/usr/sbin/nologin\numask=0027",
        MDB_ENV="END",
        MDB_HISTORY="END",
        MDB_SSL_FILES="/etc/mysql/ssl/server-key.pem|400|mysql|mysql",
    )
    sections.update(overrides)
    return assemble(sections)


def _findings(dump):
    report = evaluate(dump, R.build_rules(), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


# ── the rule set against the document ─────────────────────────────────────

def test_the_rule_set_is_the_documents_75_controls():
    assert [r.section for r in R.build_rules()] == DOCUMENT


def test_each_control_keeps_the_documents_level():
    for rule in R.build_rules():
        expected = "L2" if rule.section in LEVEL2 else "L1"
        assert rule.level == expected, rule.section


def test_each_control_keeps_the_documents_designation():
    for rule in R.build_rules():
        assert rule.manual is (rule.section in MANUAL), rule.section


def test_rule_ids_are_unique():
    ids = [r.id for r in R.build_rules()]
    assert len(ids) == len(set(ids))


# ── scoring ───────────────────────────────────────────────────────────────

def test_a_compliant_server_passes_every_automatic_check():
    findings = _findings(_good_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"]
              and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("setting,value,rule", [
    ("bind_address", "0.0.0.0", "MDB-2.9"),
    ("tls_version", "TLSv1,TLSv1.2", "MDB-2.10"),
    ("ssl_cipher", "AES128-SHA:RC4-SHA", "MDB-2.12"),
    ("local_infile", "ON", "MDB-4.4"),
    ("have_symlink", "ENABLED", "MDB-4.6"),
    ("secure_file_priv", "", "MDB-4.7"),
    ("secure_file_priv", "/var/lib/mysql/files", "MDB-4.7"),
    ("sql_mode", "NO_ENGINE_SUBSTITUTION", "MDB-4.8"),
    ("log_error", "./stderr.err", "MDB-6.1"),
    ("log_bin_basename", "/var/lib/mysql/binlog", "MDB-6.2"),
    ("log_warnings", "1", "MDB-6.3"),
    ("encrypt_binlog", "OFF", "MDB-6.6"),
    ("require_secure_transport", "OFF", "MDB-8.1"),
    ("master_ssl_verify_server_cert", "OFF", "MDB-9.2"),
])
def test_a_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(MDB_VARS=_vars(**{setting: value})))
    assert findings[rule]["compliant"] is False


def test_a_password_lifetime_above_365_fails():
    findings = _findings(_good_dump(MDB_VARS=_vars(default_password_lifetime="400")))
    assert findings["MDB-2.6"]["compliant"] is False


def test_an_account_that_never_expires_fails_the_lifetime_check():
    lifetime = json.dumps([{"user": "app", "host": "10.0.0.0/8", "lifetime": 0}])
    assert _findings(_good_dump(MDB_PW_LIFETIME=lifetime))["MDB-2.6"]["compliant"] is False


def test_a_wildcard_host_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(host="%")]))
    assert _findings(dump)["MDB-7.5"]["compliant"] is False


def test_an_anonymous_account_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(user="", host="localhost", ssl_type="")]))
    assert _findings(dump)["MDB-7.6"]["compliant"] is False


def test_an_old_password_plugin_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(plugin="mysql_old_password")]))
    assert _findings(dump)["MDB-7.1"]["compliant"] is False


def test_mysql_native_password_is_weak_in_this_document():
    """The document's own query treats mysql_native_password as weak."""
    dump = _good_dump(MDB_USERS=json.dumps([_user(plugin="mysql_native_password")]))
    assert _findings(dump)["MDB-7.3"]["compliant"] is False


def test_the_builtin_accounts_with_the_invalid_password_are_exempt():
    root = _user(user="root", host="localhost", plugin="mysql_native_password", ssl_type="")
    root["invalid_pw"] = True
    dump = _good_dump(MDB_USERS=json.dumps([_user(), root]))
    assert _findings(dump)["MDB-7.3"]["compliant"] is True


def test_a_remote_account_without_a_client_certificate_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(ssl_type="")]))
    assert _findings(dump)["MDB-2.11"]["compliant"] is False
    assert _findings(dump)["MDB-8.2"]["compliant"] is False


def test_a_replication_user_with_super_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(repl_slave=True, super=True)]))
    assert _findings(dump)["MDB-9.3"]["compliant"] is False


def test_a_password_in_the_option_file_is_flagged():
    cnf = "### /etc/mysql/mariadb.cnf\n[client]\npassword = hunter2\nEND"
    assert _findings(_good_dump(MDB_CNF=cnf))["MDB-7.2"]["compliant"] is False


def test_skip_grant_tables_is_flagged():
    dump = _good_dump(MDB_CNF="### /etc/mysql/mariadb.cnf\n[mysqld]\nskip-grant-tables\nEND")
    assert _findings(dump)["MDB-4.5"]["compliant"] is False


def test_a_profile_setting_mysql_pwd_is_flagged():
    dump = _good_dump(MDB_ENV="/root/.bashrc\nEND")
    assert _findings(dump)["MDB-1.6"]["compliant"] is False


def test_a_client_history_file_is_flagged():
    dump = _good_dump(MDB_HISTORY="/root/.mysql_history|600|root|root\nEND")
    assert _findings(dump)["MDB-1.3"]["compliant"] is False


def test_an_interactive_shell_is_flagged():
    dump = _good_dump(MDB_ACCOUNT="shell=/bin/bash\numask=0027")
    assert _findings(dump)["MDB-1.5"]["compliant"] is False


def test_the_test_schema_is_flagged():
    dump = _good_dump(MDB_DBS=json.dumps(["mysql", "test"]))
    assert _findings(dump)["MDB-4.2"]["compliant"] is False


def test_data_at_rest_encryption_needs_an_encrypted_tablespace():
    findings = _findings(_good_dump(MDB_ENCRYPTED=json.dumps([])))
    assert findings["MDB-4.9"]["compliant"] is False


def test_the_audit_plugin_must_be_forced_permanent():
    plugins = json.dumps([{"name": "server_audit", "status": "ACTIVE", "load_option": "ON"},
                          {"name": "simple_password_check", "status": "ACTIVE",
                           "load_option": "FORCE_PLUS_PERMANENT"},
                          {"name": "file_key_management", "status": "ACTIVE", "load_option": "ON"}])
    assert _findings(_good_dump(MDB_PLUGINS=plugins))["MDB-6.5"]["compliant"] is False


def test_the_password_policy_needs_a_minimum_length_of_fourteen():
    findings = _findings(_good_dump(MDB_VARS=_vars(simple_password_check_minimal_length="8")))
    assert findings["MDB-7.4"]["compliant"] is False


@pytest.mark.parametrize("tag,mode,rule", [
    ("datadir", "755", "MDB-3.1"),
    ("error_log", "644", "MDB-3.3"),
    ("binlog", "644", "MDB-3.2"),
    ("ssl_key", "644", "MDB-3.7"),
    ("plugin_dir", "755", "MDB-3.8"),
    ("audit_file", "644", "MDB-3.9"),
    ("keyfile", "644", "MDB-3.10"),
])
def test_a_loose_file_mode_fails_its_check(tag, mode, rule):
    dump = _good_dump().replace(f"{tag}|", f"{tag}|").split("\n")
    lines = []
    for line in dump:
        if line.startswith(tag + "|"):
            parts = line.split("|")
            parts[4] = mode
            line = "|".join(parts)
        lines.append(line)
    assert _findings("\n".join(lines))[rule]["compliant"] is False


def test_a_missing_file_does_not_fail_a_log_control():
    """general_log is off, so its file does not exist: that is not a finding."""
    assert _findings(_good_dump())["MDB-3.6"]["compliant"] is True


def test_a_manual_control_is_reported_for_review_and_not_scored():
    findings = _findings(_good_dump())
    for section in ("5.2", "5.4", "2.1.1"):
        finding = findings[f"MDB-{section}"]
        assert finding["manual"] is True
        assert finding["status"] == "skipped"


def test_a_missing_section_is_not_scored_as_compliant():
    findings = _findings(_good_dump(MDB_USERS=""))
    assert findings["MDB-7.5"]["error"] is True


# ── the version gate and the connector ────────────────────────────────────

def test_a_missing_client_is_named():
    with pytest.raises(ValueError, match="mysql client"):
        R.rules_for(assemble({"MDB_VERSION": "NO_MARIADB"}))


def test_a_supported_server_builds_the_rule_set():
    assert R.rules_for(assemble({"MDB_VERSION": "10.11.6-MariaDB"}))


def test_the_connector_is_registered():
    from app.modules.benchmark.connectors import get_connector

    conn = get_connector("ssh_mariadb")
    assert conn.key == "ssh_mariadb"
    assert "mariadb_password" in conn.request_fields
    assert conn.required_for_schedule == frozenset({"ssh_username", "ssh_password", "mariadb_password"})


def test_the_password_never_reaches_a_command_line():
    from app.modules.benchmark.connectors import mysql_client_script

    script, stdin = mysql_client_script("SELECT 1", "root", 3306, "s3cret pass")
    assert "s3cret" not in script
    assert stdin.strip().startswith("s3cret")


# ── hardening ─────────────────────────────────────────────────────────────

def test_every_rule_has_a_hardening_state():
    from app.modules.mariadb.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id


def test_a_manual_rule_may_still_carry_a_fix():
    """``manual`` is the document asking an auditor to decide the control, not a
    statement that the product cannot change it. Where the remediation names a
    concrete grant, the fix removes it; where it does not, the entry stays
    guidance. What a manual rule may never do is claim a fix that cannot be
    verified - that is the next test."""
    from app.modules.mariadb.hardening import TEMPLATES

    for rule in R.build_rules():
        template = TEMPLATES.get(rule.id)
        assert template is not None, rule.id
        if template.manual_only:
            continue
        assert template.verify_statements or template.verify_by_reaudit, rule.id


def test_every_automatic_fix_verifies_with_a_pass_or_fail_signal():
    from app.modules.mariadb.hardening import TEMPLATES

    for template in TEMPLATES.templates.values():
        if template.manual_only:
            continue
        joined = "\n".join(template.verify_statements)
        assert "PASS" in joined and "FAIL" in joined, template.check_id


def test_the_binary_log_and_the_audit_plugin_are_written_to_the_option_file():
    """6.2 moves the binary log off the system partition and 6.5 loads the audit
    plugin so it cannot be unloaded; both are start-up options, so both are written
    to the option file and report a restart, not a running server.

    6.2 used to be lost: a later ``TEMPLATES.manual("MDB-6.2", ...)`` replaced the
    fix that had already been registered for it.
    """
    from app.modules.mariadb.hardening import TEMPLATES

    binlog = TEMPLATES.get("MDB-6.2")
    assert binlog is not None and not binlog.manual_only
    assert binlog.requires_restart
    assert TEMPLATES.missing("MDB-6.2", {}) == ["BINLOG_PATH"]
    statement = TEMPLATES.statements("MDB-6.2", {"BINLOG_PATH": "/data/mysql-bin/log"})[0]
    assert "log-bin" in statement and "/data/mysql-bin/log" in statement

    audit = TEMPLATES.get("MDB-6.5")
    assert audit is not None and not audit.manual_only
    assert audit.requires_restart
    statement = TEMPLATES.statements("MDB-6.5", {})[0]
    assert "server-audit = FORCE_PLUS_PERMANENT" in statement


class TestPrivilegeRevokes:
    """Section 5: the operator names the account; the fix removes the global
    grant the audit counts and reads the same column back."""

    FIXED = ("MDB-5.1", "MDB-5.2", "MDB-5.3", "MDB-5.4", "MDB-5.5",
             "MDB-5.6", "MDB-5.7", "MDB-5.8", "MDB-5.9")

    @pytest.mark.parametrize("cid", FIXED)
    def test_the_operator_names_the_account(self, cid):
        from app.modules.mariadb.hardening import TEMPLATES
        assert TEMPLATES.missing(cid, {}) == ["ACCOUNT_USER"]

    @pytest.mark.parametrize("cid", FIXED)
    def test_the_statement_and_the_check_name_the_same_account(self, cid):
        from app.modules.mariadb.hardening import TEMPLATES
        params = {"ACCOUNT_USER": "app", "ACCOUNT_HOST": "%"}
        stmt = TEMPLATES.statements(cid, params)[0]
        assert "REVOKE" in stmt and "'app'@'%'" in stmt, cid
        verify = TEMPLATES.verify_statements(cid, params)[0]
        assert "User = 'app' AND Host = '%'" in verify, cid

    def test_an_account_name_cannot_leave_its_position(self):
        from app.core.hardening_param_security import ParameterSecurityError
        from app.modules.mariadb.hardening import TEMPLATES
        with pytest.raises(ParameterSecurityError):
            TEMPLATES.statements("MDB-5.2", {"ACCOUNT_USER": "app' OR '1'='1", "ACCOUNT_HOST": "%"})
