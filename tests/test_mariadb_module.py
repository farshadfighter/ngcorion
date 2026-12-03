"""The MariaDB module: its rules, its version gate, its connector and its fixes."""
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.mariadb import rules as R


def _vars(**overrides):
    base = {
        "bind_address": "127.0.0.1", "skip_networking": "OFF", "have_ssl": "YES",
        "tls_version": "TLSv1.2,TLSv1.3", "local_infile": "OFF", "skip_symbolic_links": "ON",
        "general_log": "OFF", "slow_query_log": "ON", "log_error": "/var/log/mysql/error.log",
        "version": "10.11.6-MariaDB",
    }
    base.update(overrides)
    return json.dumps(base)


def _user(user="app", host="10.0.0.0/8", password=True, plugin="mysql_native_password",
          file_priv=False, super_priv=False):
    return {"user": user, "host": host, "plugin": plugin, "has_password": password, "locked": "N",
            "privs": {"file": file_priv, "super": super_priv, "select": True}}


def _good_dump(**overrides):
    sections = dict(
        MDB_VERSION="10.11.6-MariaDB-0+deb12u1",
        MDB_VARS=_vars(),
        MDB_USERS=json.dumps([_user(), _user(user="root", host="localhost", super_priv=True)]),
        MDB_PLUGINS=json.dumps([{"name": "simple_password_check", "status": "ACTIVE"},
                                {"name": "server_audit", "status": "ACTIVE"}]),
        MDB_DBS=json.dumps(["mysql", "information_schema", "performance_schema", "sys", "app"]),
        MDB_FILES="datadir|/var/lib/mysql/|mysql|mysql|750|directory\n"
                  "cnf|/etc/mysql/my.cnf|root|root|640|regular file\n"
                  "error_log|/var/log/mysql/error.log|mysql|adm|640|regular file",
        MDB_PROC="mysql|/usr/sbin/mariadbd",
        MDB_DB_PRIVS=json.dumps([{"user": "app", "host": "10.0.0.0/8", "db": "app",
                                  "grant": False, "drop": False, "alter": True, "create": False}]),
        MDB_ANON="0",
        MDB_EMPTY_PW=json.dumps([]),
        MDB_ACCOUNT="shell=/usr/sbin/nologin\numask=0027",
        MDB_SSL_FILES="/etc/mysql/ssl/ca.pem|644|mysql|mysql\n"
                      "/etc/mysql/ssl/server-cert.pem|644|mysql|mysql\n"
                      "/etc/mysql/ssl/server-key.pem|640|mysql|mysql",
    )
    sections.update(overrides)
    return assemble(sections)


def _findings(dump):
    report = evaluate(dump, R.build_rules(), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


def test_a_compliant_server_passes_every_automatic_check():
    findings = _findings(_good_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("setting,value,rule", [
    ("bind_address", "0.0.0.0", "MDB-2.1"),
    ("have_ssl", "DISABLED", "MDB-2.2"),
    ("tls_version", "TLSv1.1", "MDB-2.3"),
    ("local_infile", "ON", "MDB-2.4"),
    ("skip_symbolic_links", "OFF", "MDB-2.5"),
    ("general_log", "ON", "MDB-7.1"),
    ("slow_query_log", "OFF", "MDB-7.2"),
])
def test_a_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(MDB_VARS=_vars(**{setting: value})))
    assert findings[rule]["compliant"] is False


def test_an_anonymous_account_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(user="", host="localhost")]))
    assert _findings(dump)["MDB-3.1"]["compliant"] is False


def test_a_passwordless_account_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(password=False)]))
    assert _findings(dump)["MDB-3.2"]["compliant"] is False


def test_a_unix_socket_account_needs_no_password():
    """unix_socket authentication is the OS identity, not an empty password."""
    dump = _good_dump(MDB_USERS=json.dumps([_user(user="root", host="localhost", password=False,
                                                 plugin="unix_socket")]))
    assert _findings(dump)["MDB-3.2"]["compliant"] is True


def test_file_privilege_on_a_wildcard_host_is_flagged():
    dump = _good_dump(MDB_USERS=json.dumps([_user(host="%", file_priv=True)]))
    assert _findings(dump)["MDB-4.2"]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("MDB_ANON", "2", "MDB-2.7"),
    ("MDB_EMPTY_PW", json.dumps(["app@%"]), "MDB-2.8"),
    ("MDB_ACCOUNT", "shell=/bin/bash\numask=0027", "MDB-2.9"),
    ("MDB_ACCOUNT", "shell=/usr/sbin/nologin\numask=0000", "MDB-2.10"),
    ("MDB_DB_PRIVS", json.dumps([{"user": "app", "host": "%", "db": "app", "grant": True,
                                  "drop": False}]), "MDB-4.5"),
    ("MDB_DB_PRIVS", json.dumps([{"user": "app", "host": "%", "db": "app", "grant": False,
                                  "drop": True}]), "MDB-4.6"),
    ("MDB_SSL_FILES", "/etc/mysql/ssl/server-key.pem|644|mysql|mysql", "MDB-6.5"),
])
def test_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


def test_the_test_schema_is_flagged():
    dump = _good_dump(MDB_DBS=json.dumps(["mysql", "test"]))
    assert _findings(dump)["MDB-4.1"]["compliant"] is False


def test_a_world_readable_data_directory_is_flagged():
    dump = _good_dump(MDB_FILES="datadir|/var/lib/mysql/|mysql|mysql|755|directory\n"
                                "cnf|/etc/mysql/my.cnf|root|root|640|regular file")
    assert _findings(dump)["MDB-6.1"]["compliant"] is False


def test_a_missing_section_is_not_scored_as_compliant():
    findings = _findings(_good_dump(MDB_USERS=""))
    assert findings["MDB-3.1"]["error"] is True


def test_an_older_server_is_refused_with_its_version():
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


def test_every_rule_has_a_hardening_state():
    from app.modules.mariadb.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id


def test_every_automatic_fix_verifies_with_a_pass_or_fail_signal():
    from app.modules.mariadb.hardening import TEMPLATES

    for template in TEMPLATES.templates.values():
        if template.manual_only:
            continue
        joined = "\n".join(template.verify_statements)
        assert "PASS" in joined and "FAIL" in joined, template.check_id
