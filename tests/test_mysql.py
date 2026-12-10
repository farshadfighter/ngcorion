"""
MySQL 8 module (CIS Oracle MySQL Community Server 8.0).

The rules run on output captured from a real MySQL 8.0.46 server (the
official image, tests/mock_data/mysql/mysql8_0_46_dump.txt) with typical
problems added: an application account with ALL ON *.* from '%', a
replication account from '%', a test schema, an anonymous account,
local_infile on, a backup password in an option file and a
.mysql_history file. Also: the password channel to the mysql client, the
tolerated-error SQL prefix, the connector's login probe, and the audit ->
fix flow through the engine against a simulated host.

TestLive runs collection and fixes against a real MySQL container and is
skipped unless NGCORION_MYSQL_CONTAINER names one (root password in
NGCORION_MYSQL_ROOT_PASSWORD).
"""
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.core.database import engine as db_engine
from app.models import Asset, AuditResult, User
from app.models.asset_types import AssetType
from app.models.audit import CheckStatus, DeviceType
from app.modules.benchmark import connectors
from app.modules.benchmark.audit_service import BenchmarkAuditService
from app.modules.benchmark.connectors import MySQLConnection, mysql_client_script, split_sql
from app.modules.benchmark.hardening_service import BenchmarkHardeningService, run_template
from app.modules.benchmark.rules import assemble, evaluate
from app.modules.benchmark.templates import PLACEHOLDER_RE
from app.modules.mysql import rules as R
from app.modules.mysql.collect import collect, mysql_commands, redact_option_files
from app.modules.mysql.hardening import TEMPLATES
from app.modules.mysql.spec import SPEC

sys.path.insert(0, str(Path(__file__).parent))
from benchmark_fakes import FakeHost, install  # noqa: E402

DUMP = (Path(__file__).parent / "mock_data" / "mysql" / "mysql8_0_46_dump.txt").read_text()


def sections(dump=DUMP):
    out, name = {}, None
    for line in dump.split("\n"):
        if line.startswith("===SECTION:") and line.endswith("==="):
            name = line[11:-3]
            out[name] = []
        elif name:
            out[name].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def changed(**new):
    s = sections()
    s.update({k: v if isinstance(v, str) else json.dumps(v) for k, v in new.items()})
    return assemble(s)


def run(dump=DUMP):
    report = evaluate(dump, R.rules_for(dump), R.JSON_SECTIONS)
    return report, {f["id"]: f["status"] for f in report["findings"]}


def evidence(dump, rid):
    return next(f["evidence"] for f in run(dump)[0]["findings"] if f["id"] == rid)


def mysql_vars(**fields):
    v = json.loads(sections()["MYSQL_VARS"])
    v.update(fields)
    return v


class TestRules:
    def test_rule_set(self):
        rules = R.all_rules()
        assert len({r.id for r in rules}) == len(rules) == 109
        assert sum(r.manual for r in rules) == 39

    def test_real_capture(self):
        report, _ = run()
        assert report["summary"]["error_checks"] == 0
        assert (report["summary"]["passed_scored"], report["summary"]["failed_scored"]) == (25, 29)
        assert R.describe(DUMP) == "MySQL 8.0.46, 9 accounts, 2 application schemas"

    @pytest.mark.parametrize("rid, expected", [
        ("MYSQL-1.2", "pass"), ("MYSQL-1.3", "fail"), ("MYSQL-1.5", "fail"),
        ("MYSQL-2.1.5", "pass"), ("MYSQL-2.7", "pass"), ("MYSQL-2.8", "fail"),
        ("MYSQL-3.1", "fail"), ("MYSQL-3.2", "pass"), ("MYSQL-3.7", "fail"), ("MYSQL-3.8", "fail"),
        ("MYSQL-4.2", "fail"), ("MYSQL-4.4", "fail"), ("MYSQL-4.6", "pass"),
        ("MYSQL-4.8-SECURE-FILE-PRIV", "pass"), ("MYSQL-4.9-SQL-MODE", "fail"),
        ("MYSQL-7.1", "pass"), ("MYSQL-7.2", "fail"), ("MYSQL-7.3", "fail"),
        ("MYSQL-7.6", "fail"), ("MYSQL-7.7", "fail"), ("MYSQL-8.1", "fail"), ("MYSQL-2.15", "pass"),
        ("MYSQL-9.2", "pass"), ("MYSQL-9.4", "pass"),
    ])
    def test_verdicts(self, rid, expected):
        assert run()[1][rid] == expected

    def test_local_root_is_administrative(self):
        ev = evidence(DUMP, "MYSQL-5.2")
        assert "'shop_app'@'%'" in ev and "'root'@'%'" in ev and "'root'@'localhost'" not in ev

    def test_replication_privilege_holders_are_listed(self):
        ev = evidence(DUMP, "MYSQL-5.8")
        assert "'repl'@'%'" in ev and "'root'@'%'" in ev and "'shop_app'@'%'" in ev

    def test_password_in_option_file_is_found_but_not_kept(self):
        assert "backup.cnf" in evidence(DUMP, "MYSQL-7.2")
        assert "Backup-Secret-9" not in DUMP and "password=***" in DUMP

    def test_tls_and_password_policy(self):
        _, st = run(changed(MYSQL_VARS=mysql_vars(tls_version="TLSv1.1,TLSv1.2", require_secure_transport="ON")))
        assert st["MYSQL-2.15"] == "fail" and st["MYSQL-8.1"] == "pass"
        v = mysql_vars(**{"validate_password.length": "14", "validate_password.mixed_case_count": "1",
                          "validate_password.number_count": "1", "validate_password.special_char_count": "1",
                          "validate_password.policy": "MEDIUM"})
        assert run(changed(MYSQL_VARS=v))[1]["MYSQL-7.5"] == "pass"

    def test_startup_options(self):
        d = changed(MYSQLD_PROC="mysql|/usr/sbin/mysqld --skip-grant-tables --allow-suspicious-udfs\nEND")
        _, st = run(d)
        assert st["MYSQL-4.5"] == st["MYSQL-4.3"] == "fail"
        d = changed(MYSQLD_PROC="root|/usr/sbin/mysqld\nEND")
        assert run(d)[1]["MYSQL-1.2"] == "fail"

    def test_replica_without_certificate_check(self):
        d = changed(MYSQL_REPLICATION=[{"channel": "", "host": "10.0.0.5", "user": "repl", "ssl_allowed": "YES",
                                        "ssl_verify_server_cert": "NO"}])
        assert run(d)[1]["MYSQL-9.2"] == "fail"

    def test_an_unreadable_version_is_refused(self):
        with pytest.raises(ValueError, match="could not be queried"):
            R.rules_for(changed(MYSQL_VERSION="CMD_ERROR: exit 1: ERROR 1045 (28000): Access denied"))


class TestEditions:
    """Each release is scored with its own document's numbering."""

    @pytest.mark.parametrize("version,count,manual,marker", [
        ("5.6.51", 78, 28, "MYSQL-5X-AUDIT-ALL"),
        ("5.7.44", 81, 30, "MYSQL-5X-PASSWORD"),
        ("8.0.46", 88, 34, "MYSQL-4.7-MEMCACHED"),
        ("8.4.2", 86, 34, "MYSQL-4.7"),
        ("9.7.0", 91, 39, "MYSQL-7.12"),
    ])
    def test_each_release_uses_its_own_document(self, version, count, manual, marker):
        rules = R.rules_for(changed(MYSQL_VERSION=version))
        assert len(rules) == count
        assert sum(r.manual for r in rules) == manual
        assert marker in {r.id for r in rules}

    def test_the_8_0_document_numbers_the_shifted_controls(self):
        sections = {r.section: r for r in R.rules_for(changed(MYSQL_VERSION="8.0.46"))}
        assert sections["4.7"].id == "MYSQL-4.7-MEMCACHED"
        assert sections["4.8"].id == "MYSQL-4.8-SECURE-FILE-PRIV"
        assert sections["4.9"].id == "MYSQL-4.9-SQL-MODE"
        assert sections["4.10"].id == "MYSQL-4.10"
        assert sections["9.3"].id == "MYSQL-9.3-MASTER-INFO"
        assert sections["9.4"].id == "MYSQL-9.4"

    def test_8_4_moves_them_and_drops_the_8_0_only_controls(self):
        sections = {r.section: r for r in R.rules_for(changed(MYSQL_VERSION="8.4.2"))}
        assert sections["4.7"].id == "MYSQL-4.7"
        assert sections["4.8"].id == "MYSQL-4.8"
        assert sections["4.9"].id == "MYSQL-4.9"
        assert "9.4" not in sections and sections["9.3"].id == "MYSQL-9.3"

    def test_9_7_adds_the_five_account_controls(self):
        rules = R.rules_for(changed(MYSQL_VERSION="9.7.0"))
        assert {r.section for r in rules} >= {"7.8", "7.9", "7.10", "7.11", "7.12"}

    def test_the_5_x_documents_renumber_sections_two_and_seven(self):
        for version in ("5.6.51", "5.7.44"):
            sections = {r.section: r for r in R.rules_for(changed(MYSQL_VERSION=version))}
            # 2.2 in the 5.x documents is the 8.0 document's 2.3 (dedicate the machine).
            assert sections["2.2"].id == "MYSQL-2.3"
            # 5.6 has one control fewer before this point than 5.7, so its 2.8 is the
            # socket peer-credential control and 5.7's 2.8 is the account lock-out one.
            assert sections["2.8"].id == ("MYSQL-2.13" if version == "5.6.51" else "MYSQL-2.11")
            # 5.7 carries an extra 7.1 (default_authentication_plugin) and no 7.1
            # old_passwords, so everything after it shifts by one.
            assert sections["7.5"].id == ("MYSQL-7.3" if version == "5.6.51" else "MYSQL-7.4")
        assert {r.section for r in R.rules_for(changed(MYSQL_VERSION="5.7.44"))} >= {"2.7", "7.3", "9.5"}

    def test_the_5_x_only_controls_are_scored_from_the_server(self):
        for version in ("5.6.51", "5.7.44"):
            st = run(changed(MYSQL_VERSION=version))[1]
            ids = ["MYSQL-5X-PASSWORD", "MYSQL-5X-SQL-MODE"]
            # old_passwords and secure_auth are 5.6 controls; 5.7 dropped both.
            ids += ["MYSQL-5X-OLD-PASSWORDS", "MYSQL-5X-SECURE-AUTH"] if version == "5.6.51" else []
            for rid in ids:
                assert st[rid] in ("pass", "fail"), (version, rid)

    def test_a_release_without_a_document_is_refused(self):
        with pytest.raises(ValueError, match="5.6, 5.7, 8.0, 8.4 and 9.7"):
            R.rules_for(changed(MYSQL_VERSION="8.2.0"))


class TestPrivacy:
    def test_no_password_or_hash_is_stored(self):
        for secret in ("App-Pass-1", "Rep-Pass-1", "Repl-Pass-1", "Root-Pass-1", "Backup-Secret-9", "$A$005$"):
            assert secret not in DUMP

    def test_collection_never_selects_password_hashes(self):
        sql = " ".join(mysql_commands().values())
        assert "authentication_string <> ''" in sql
        assert "'authentication_string', authentication_string" not in sql

    def test_redact_option_files(self):
        text = "[client]\nuser=a\npassword = s3cr3t\nssl-key-password=k3y\n[mysqld]\npassword=\n"
        out = redact_option_files(text)
        assert "s3cr3t" not in out and "k3y" not in out and "password = ***" in out and "password=\n" in out


class TestPasswordChannel:
    @pytest.mark.parametrize("pw", ['plain', 'a\\b"c', "x'y", "both\"'q", "sp ace $HOME `id`"])
    def test_password_never_in_the_script(self, pw):
        script, data = mysql_client_script("SELECT 1", "audit", 3306, pw)
        assert pw not in script and data.endswith("\n")
        assert ("MYSQL_PWD" in script) == ('"' in pw and "'" in pw)

    def test_user_and_sql_are_quoted(self):
        script, _ = mysql_client_script("SELECT 'x'; DROP TABLE t", "o'brien", 3307, "pw")
        assert "-P 3307" in script and "'o'\"'\"'brien'" in script

    def test_tolerated_error_codes(self):
        assert split_sql("SQL:SELECT 1") == ("SELECT 1", ())
        assert split_sql("SQL[ok=3529,1007]:INSTALL X") == ("INSTALL X", ("3529", "1007"))
        assert split_sql("echo hi") == (None, ())

    def _conn(self, outputs):
        class Runner:
            def run_with_input(self, command, data, timeout=120):
                assert "Secret" not in command
                return outputs.pop(0)

        class Shell:
            ip, _runner = "10.0.0.7", Runner()
        return MySQLConnection(Shell(), "root", 3306, "Secret-1")

    def test_tolerated_error_passes_others_raise(self):
        conn = self._conn([("ERROR 3529 (HY000) at line 1: Cannot load component", 1),
                           ("ERROR 1045 (28000): Access denied", 1)])
        assert "tolerated" in conn.execute("SQL[ok=3529]:INSTALL COMPONENT 'x'")
        with pytest.raises(RuntimeError, match="Access denied"):
            conn.execute("SQL[ok=3529]:SELECT 1")

    def test_login_probe(self, monkeypatch):
        replies = []

        @contextmanager
        def fake_ssh_open(self, ip, creds):
            class Runner:
                def run_with_input(self, command, data, timeout=120):
                    return replies.pop(0)

            class Shell:
                _runner = Runner()
            Shell.ip = ip
            yield Shell()
        monkeypatch.setattr(connectors.SSHConnector, "open", fake_ssh_open)
        creds = {"ssh_username": "u", "ssh_password": "p", "mysql_password": "m"}
        c = connectors.get_connector("ssh_mysql")
        replies.append(("ERROR 1045 (28000): Access denied for user 'root'@'127.0.0.1'", 1))
        with pytest.raises(PermissionError, match="MySQL login rejected"):
            with c.open("10.0.0.7", creds):
                pass
        replies.append(("sh: 1: mysql: not found", 127))
        with pytest.raises(ConnectionError, match="not installed"):
            with c.open("10.0.0.7", creds):
                pass
        replies.append(("1\n", 0))
        with c.open("10.0.0.7", creds) as conn:
            assert isinstance(conn, MySQLConnection)
        with pytest.raises(PermissionError, match="line break"):
            with c.open("10.0.0.7", dict(creds, mysql_password="a\nb")):
                pass


class TestTemplates:
    def test_every_rule_has_a_template(self):
        assert set(TEMPLATES.templates) == {r.id for r in R.all_rules()}
        # The eleven section-5 controls that name a grant are fixes too: the
        # operator names the account and the statement removes it.
        assert len([t for t in TEMPLATES.templates.values() if not t.manual_only]) == 77

    def test_parameters(self):
        for rid in ("MYSQL-2.7", "MYSQL-4.2", "MYSQL-4.4", "MYSQL-4.8", "MYSQL-4.9-SQL-MODE",
                    "MYSQL-7.5", "MYSQL-7.7", "MYSQL-8.1", "MYSQL-2.15", "MYSQL-1.5"):
            assert TEMPLATES.missing(rid, {}) == ["CONFIRM"], rid
        for cid, t in TEMPLATES.templates.items():
            leftovers = {m for s in t.statements + t.verify_statements for m in PLACEHOLDER_RE.findall(s)}
            assert leftovers <= {"{" + p + "}" for p in t.parameters}, cid

    def test_settings_use_set_persist(self):
        for rid in ("MYSQL-2.7", "MYSQL-4.4", "MYSQL-6.3", "MYSQL-7.4", "MYSQL-8.1", "MYSQL-2.15"):
            assert "SET PERSIST" in TEMPLATES.templates[rid].statements[0]

    def test_the_audit_plugin_settings_are_a_statement_not_a_sentence(self):
        """Each of these controls carried only a line of guidance, so the product
        could audit the setting but never apply it. The value the audit reads is
        the value the fix persists."""
        for rid, variable in (("MYSQL-5X-AUDIT-CONN", "audit_log_connection_policy"),
                              ("MYSQL-5X-AUDIT-EXCLUDE", "audit_log_exclude_accounts"),
                              ("MYSQL-5X-AUDIT-INCLUDE", "audit_log_include_accounts"),
                              ("MYSQL-5X-AUDIT-POLICY", "audit_log_policy"),
                              ("MYSQL-5X-AUDIT-ALL", "audit_log_policy")):
            template = TEMPLATES.get(rid)
            assert not template.manual_only, rid
            assert f"SET PERSIST {variable}" in TEMPLATES.statements(rid, {})[0], rid
            assert variable in TEMPLATES.verify_statements(rid, {})[0], rid

    def test_a_start_up_setting_is_written_where_the_server_reads_it(self):
        """The server reads these only at start-up, so the fix writes the line and
        reads it back: a setting written and not yet applied is a fix with a
        restart pending, not a failed run."""
        for rid, name, value in (("MYSQL-1.2", "user", "mysql"),
                                 ("MYSQL-5X-HAVE-SSL", "ssl_cert", "{SSL_CERT}")):
            template = TEMPLATES.get(rid)
            assert template.requires_restart and template.warning, rid
            statements = TEMPLATES.statements(rid, {"SSL_CA": "/a", "SSL_CERT": "/b", "SSL_KEY": "/c"})
            assert any(name in s for s in statements), rid
            # the option name is matched with either separator, as the server reads it
            verify = TEMPLATES.verify_statements(rid, {"SSL_CA": "/a", "SSL_CERT": "/b", "SSL_KEY": "/c"})
            assert any(name.replace("_", "[_-]") in v for v in verify), rid

    def test_the_binary_log_fix_keeps_the_retention_it_is_given(self):
        statements = TEMPLATES.statements("MYSQL-2.1.5", {"BINLOG_RETENTION_DAYS": 7})
        assert "log_bin" in statements[0]
        assert "binlog_expire_logs_seconds = 7 * 86400" in statements[1]
        verify = TEMPLATES.verify_statements("MYSQL-2.1.5", {"BINLOG_RETENTION_DAYS": 7})
        assert any("7 * 86400" in v for v in verify)

    def test_the_sql_mode_fix_adds_to_the_modes_the_server_has(self):
        statement = TEMPLATES.statements("MYSQL-5X-SQL-MODE", {})[0]
        assert "CONCAT(@@GLOBAL.sql_mode, ',NO_AUTO_CREATE_USER')" in statement
        # a server that already carries it is left alone rather than given a duplicate
        assert "FIND_IN_SET('NO_AUTO_CREATE_USER', @@GLOBAL.sql_mode)" in statement

    def test_the_replica_fix_stops_and_starts_the_channel_it_names(self):
        statements = TEMPLATES.statements("MYSQL-9.2", {"REPL_CHANNEL": ""})
        assert statements[0].endswith("STOP REPLICA FOR CHANNEL ''")
        assert "SOURCE_SSL_VERIFY_SERVER_CERT = 1" in statements[1]
        assert statements[2].endswith("START REPLICA FOR CHANNEL ''")

    def test_the_profile_fix_removes_the_variable_and_leaves_a_backup(self):
        statement = TEMPLATES.statements("MYSQL-1.6", {})[0]
        assert "sed -i -E '/MYSQL_PWD/d'" in statement
        assert ".ngcorion-backup" in statement
        verify = TEMPLATES.verify_statements("MYSQL-1.6", {})[0]
        assert "MYSQL_PWD" in verify and "PASS" in verify

    def test_the_audit_filter_fix_binds_the_filter_the_audit_reads(self):
        statements = TEMPLATES.statements("MYSQL-6.6", {})
        assert "audit_log_filter_set_filter" in statements[0]
        assert "audit_log_filter_set_user" in statements[1]
        verify = TEMPLATES.verify_statements("MYSQL-6.6", {})[0]
        assert "mysql.audit_log_filter" in verify and "mysql.audit_log_user" in verify


@pytest.fixture
def ctx(monkeypatch):
    connection = db_engine.connect()
    trans = connection.begin()
    db = Session(bind=connection, join_transaction_mode="create_savepoint")
    u = User(username="mysql-tester", email="mysql-tester@example.com", hashed_password="x", role="admin")
    t = AssetType(type_name="MySQL Server (test)", category="server")
    db.add_all([u, t])
    db.flush()
    a = Asset(asset_name="DB01", asset_type_id=t.id, ip_address="10.10.0.33", os_name="Oracle Linux 9")
    db.add(a)
    db.flush()
    host = install(monkeypatch, FakeHost(mysql_commands(), sections(), TEMPLATES, ip=a.ip_address),
                   connector_key="ssh_mysql", password_field="mysql_password", password="Db-Pass-1")
    monkeypatch.setattr(SPEC, "save_software", None)
    try:
        yield db, u, a, host
    finally:
        db.close()
        trans.rollback()
        connection.close()


CREDS = {"ssh_username": "dba", "ssh_password": "Ssh-Pass-1", "mysql_username": "root", "mysql_password": "Db-Pass-1"}


def test_audit_then_fix(ctx):
    db, user, asset, host = ctx
    session = BenchmarkAuditService(SPEC).execute(db, asset.id, user.id, dict(CREDS))
    assert session.status == "completed" and session.device_type == DeviceType.MYSQL
    assert session.passed_checks == 25 and session.failed_checks == 29
    out = BenchmarkHardeningService(SPEC).batch_execute_selected(db, session.id, asset.id, dict(CREDS), [
        {"check_id": "MYSQL-4.4", "parameters": {"CONFIRM": "yes"}}, {"check_id": "MYSQL-3.1", "parameters": {}},
        {"check_id": "MYSQL-8.3", "parameters": {}}, {"check_id": "MYSQL-7.6", "parameters": {}}],
        allow_without_auto_revert=True)
    assert out["successful"] == 2 and out["failed"] == 2
    rows = {r.check_number: r.status for r in db.query(AuditResult).filter_by(session_id=session.id)}
    assert rows["MYSQL-4.4"] == rows["MYSQL-3.1"] == CheckStatus.PASS
    assert rows["MYSQL-8.3"] == CheckStatus.NOT_APPLICABLE
    assert rows["MYSQL-7.6"] == CheckStatus.FAIL


def test_integration_and_classification():
    from app.core.target_catalog import target_for_device_type
    from app.modules.hardening.harden_all.families import get_family
    from app.modules.scheduling.audit_dispatch import REQUIRED_PARAMS, SUPPORTED_TECHNOLOGIES
    from app.utils.device_classification import family_matches, infer_device_family
    t = target_for_device_type("mysql")
    assert t.category == "databases" and t.connects_via == "SSH + MySQL login"
    fam = get_family(DeviceType.MYSQL)
    assert {f.name for f in fam.credential_fields} >= {"ssh_username", "sudo_password", "mysql_username", "mysql_password"}
    assert "mysql" in SUPPORTED_TECHNOLOGIES and REQUIRED_PARAMS["mysql"] == {"ssh_username", "ssh_password", "mysql_password"}

    def asset(name, os_name, type_name):
        return type("A", (), {"manufacturer": None, "os_name": os_name, "os_version": "", "model": None,
                              "asset_name": name, "asset_type": type("T", (), {"type_name": type_name})()})()
    assert infer_device_family(asset("db01", "Ubuntu 24.04", "MySQL Server")) == "mysql"
    assert infer_device_family(asset("sql01", "Windows Server 2022", "SQL Server")) == "mssql"
    assert family_matches("linux", "mysql")  # a Linux host may run MySQL


# ── live: a real MySQL server in a container ────────────────────────────

CONTAINER = os.environ.get("NGCORION_MYSQL_CONTAINER")


class _DockerRunner:
    def __init__(self, c):
        self.c, self.ip = c, c

    def run_with_input(self, command, data, timeout=120):
        p = subprocess.run(["docker", "exec", "-i", self.c, "sh", "-c", command], input=data, capture_output=True,
                           text=True, timeout=timeout)
        return p.stdout + (("\n" + p.stderr) if p.stderr.strip() else ""), p.returncode


class DockerShell:
    """The SSH connection's contract, run in the container as root."""

    def __init__(self, c):
        self.ip, self._runner = c, _DockerRunner(c)

    def run(self, script):
        out, rc = self._runner.run_with_input(script, "")
        if rc:
            return f"CMD_ERROR: exit {rc}: {out.strip().splitlines()[-1] if out.strip() else ''}"
        return out if out.strip() else "(no output)"

    def execute(self, script):
        out, rc = self._runner.run_with_input(script, "")
        if rc:
            raise RuntimeError(out.strip().splitlines()[-1] if out.strip() else f"exit {rc}")
        return out if out.strip() else "(ok)"


def live_connection():
    return MySQLConnection(DockerShell(CONTAINER), "root", 3306, os.environ.get("NGCORION_MYSQL_ROOT_PASSWORD", ""))


@pytest.mark.skipif(not CONTAINER, reason="set NGCORION_MYSQL_CONTAINER to a MySQL 8 container to run")
class TestLive:
    def test_collect_and_fix(self):
        conn = live_connection()
        dump = collect(conn)
        report, st = run(dump)
        assert report["summary"]["error_checks"] == 0
        before = conn.run("SQL:SELECT @@global.log_error_verbosity").strip()
        try:
            conn.execute("SQL:SET PERSIST log_error_verbosity = 3")
            assert run_template(SPEC, conn, "MYSQL-6.3", {})["success"]
            assert conn.run("SQL:SELECT @@global.log_error_verbosity").strip() == "2"
            assert run_template(SPEC, conn, "MYSQL-7.5", {"CONFIRM": "yes"})["success"]
            # Idempotent: the component is already installed the second time.
            assert run_template(SPEC, conn, "MYSQL-7.5", {"CONFIRM": "yes"})["success"]
        finally:
            conn.execute(f"SQL:SET PERSIST log_error_verbosity = {before}")


class TestServerSettingsFromTheFile:
    def test_the_memcached_plugin_is_unloaded_only_when_it_is_there(self):
        t = TEMPLATES.templates["MYSQL-4.7-MEMCACHED"]
        assert "information_schema.PLUGINS" in t.statements[0]
        assert "UNINSTALL PLUGIN daemon_memcached" in t.statements[0] and "DO 0" in t.statements[0]
        # the plugin and the four options that would load it again
        assert len(t.statements) == 5
        assert "PLUGIN_STATUS = 'ACTIVE'" in t.verify_statements[0]

    def test_the_default_authentication_plugin_is_removed_not_written(self):
        """9.x no longer knows the option, and a server that carries it does not start."""
        t = TEMPLATES.templates["MYSQL-7.1"]
        for statement in t.statements:
            assert "default_authentication_plugin =" not in statement, statement[:80]
        assert any("default[_-]authentication[_-]plugin" in s for s in t.statements)
        assert "caching_sha2_password" in t.statements[0]
        assert t.requires_restart and t.parameters == ["CONFIRM"]

    def test_the_audit_plugin_is_loaded_as_permanent(self):
        t = TEMPLATES.templates["MYSQL-6.8"]
        assert "audit-log = FORCE_PLUS_PERMANENT" in t.statements[0]
        assert t.requires_restart
        # a permanent plugin that is not installed stops the server from starting
        assert "INSTALL PLUGIN audit_log" in t.warning

    def test_the_legacy_settings_are_written_and_read_back(self):
        for cid, text in (("MYSQL-5X-SECURE-AUTH", "secure_auth = ON"),
                          ("MYSQL-5X-LOG-WARNINGS", "log_warnings = 2")):
            t = TEMPLATES.templates[cid]
            assert text in t.statements[0], cid
            assert t.requires_restart, cid
        # old_passwords is removed: its default is the value the control wants
        old = TEMPLATES.templates["MYSQL-5X-OLD-PASSWORDS"]
        assert "old[_-]passwords" in old.statements[0] and "printf '" not in old.statements[0]


class TestPrivilegeRevokes:
    """Section 5: the audit counts a privilege on an account that is not
    administrative. The fix removes the global grant from the account the
    operator names, and reads the same column back."""

    FIXED = ("MYSQL-5.1", "MYSQL-5.2", "MYSQL-5.3", "MYSQL-5.4", "MYSQL-5.5",
             "MYSQL-5.6", "MYSQL-5.7", "MYSQL-5.8", "MYSQL-5.9")

    @pytest.mark.parametrize("cid", FIXED)
    def test_the_operator_names_the_account_and_nothing_else(self, cid):
        # The host has a default ('%') because most accounts use it; the name
        # is the decision and has none.
        assert TEMPLATES.missing(cid, {}) == ["ACCOUNT_USER"]
        assert TEMPLATES.missing(cid, {"ACCOUNT_USER": "app"}) == []

    @pytest.mark.parametrize("cid", FIXED)
    def test_the_statement_names_the_account_and_reads_the_same_column(self, cid):
        stmt = TEMPLATES.statements(cid, {"ACCOUNT_USER": "app", "ACCOUNT_HOST": "%"})[0]
        assert "REVOKE" in stmt and "'app'@'%'" in stmt, cid
        verify = TEMPLATES.verify_statements(cid, {"ACCOUNT_USER": "app", "ACCOUNT_HOST": "%"})[0]
        assert "User = 'app' AND Host = '%'" in verify, cid
        assert "PASS" in verify and "FAIL" in verify, cid

    @pytest.mark.parametrize("cid", FIXED)
    def test_the_fix_is_not_run_by_a_harden_all(self, cid):
        """The account is a decision, so no defaults exist and the control is
        never applied on its own."""
        assert not TEMPLATES.auto_fixable(cid), cid
        assert TEMPLATES.get(cid).warning, cid

    def test_the_privilege_columns_match_what_the_audit_reads(self):
        """The audit's key (`file`) and the column the fix reads (`File_priv`)
        are the same privilege; the mapping is asserted here so a rename in one
        place cannot silently stop the fix from clearing the finding."""
        from app.modules.mysql.rules import non_admins_with
        dump = ('===SECTION:MYSQL_USERS===\n'
                '[{"user": "app", "host": "%", "privs": {"file": true}}]\n')
        assert non_admins_with(dump, "file") == ["'app'@'%'"]
        verify = TEMPLATES.verify_statements("MYSQL-5.2", {"ACCOUNT_USER": "app", "ACCOUNT_HOST": "%"})[0]
        assert "File_priv" in verify

    def test_an_account_name_cannot_leave_its_position(self):
        from app.core.hardening_param_security import ParameterSecurityError
        with pytest.raises(ParameterSecurityError):
            TEMPLATES.statements("MYSQL-5.2", {"ACCOUNT_USER": "app' OR '1'='1", "ACCOUNT_HOST": "%"})

    def test_the_two_definer_variables_are_turned_off(self):
        for cid, name in (("MYSQL-5.11", "set_any_definer"), ("MYSQL-5.12", "allow_nonexistent_definer")):
            stmt = TEMPLATES.statements(cid, {})[0]
            assert f"SET PERSIST {name} = OFF" in stmt, cid
            assert TEMPLATES.get(cid).warning, cid

    def test_the_definer_shape_of_a_routine_stays_a_decision(self):
        """Which definer a routine should carry is the schema owner's decision;
        the product cannot write it."""
        assert TEMPLATES.get("MYSQL-5.10").manual_only
