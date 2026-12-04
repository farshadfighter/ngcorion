"""The PostgreSQL module: its rules, its version gate and its connector contract.

The audit is scored from a dump; these tests build dumps by hand so the checks
are exercised without a database. The connector test covers the one thing that
must never leak: the password never reaches a command line.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.postgresql import rules as R


def _dump(**sections) -> str:
    return assemble(sections)


def _settings(**overrides):
    base = {
        "ssl": "on", "ssl_min_protocol_version": "TLSv1.2", "password_encryption": "scram-sha-256",
        "log_connections": "on", "log_disconnections": "on", "log_line_prefix": "%m [%p] %q%u@%d ",
        "log_statement": "ddl", "listen_addresses": "127.0.0.1", "statement_timeout": "15min",
        "idle_in_transaction_session_timeout": "15min", "row_security": "on",
        "max_connections": "100", "log_error_verbosity": "default", "log_directory": "log",
        "server_version": "16.2", "logging_collector": "on", "log_file_mode": "0640",
        "log_rotation_age": "1440", "log_rotation_size": "0", "log_truncate_on_rotation": "on",
        "log_checkpoints": "on", "log_lock_waits": "on", "log_temp_files": "0",
        "log_hostname": "off", "log_min_duration_statement": "1000", "log_timezone": "UTC",
        "superuser_reserved_connections": "3", "temp_file_limit": "10737418240",
        "track_activities": "on", "track_counts": "on", "shared_preload_libraries": "",
        "archive_mode": "off", "wal_level": "minimal",
    }
    base.update(overrides)
    import json
    return json.dumps(base)


def _roles(**overrides):
    import json
    base = [{"name": "postgres", "super": True, "create_db": True, "create_role": True, "inherit": True,
             "login": True, "replication": False, "bypass_rls": False, "conn_limit": -1,
             "valid_until": None, "has_password": True, "scram": True, "md5": False}]
    base[0].update(overrides)
    return json.dumps(base)


def _good_dump(**overrides):
    sections = dict(
        PG_VERSION="16.2|PostgreSQL 16.2 on x86_64",
        PG_SETTINGS=_settings(),
        PG_ROLES=_roles(),
        PG_SUPERUSERS='["postgres"]',
        PG_PUBLIC='[{"schema": "public", "create": false, "usage": true}]',
        PG_EXTENSIONS='[]',
        PG_HBA="local all postgres peer\nhost all app 10.0.0.0/8 scram-sha-256",
        PG_IDENT="",
        PG_FILES="/var/lib/postgresql/16/main|700|postgres|postgres\n"
                 "/var/lib/postgresql/16/main/pg_hba.conf|600|postgres|postgres\n"
                 "/var/lib/postgresql/16/main/postgresql.conf|600|postgres|postgres",
        PG_PROC="postgres|/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main",
    )
    sections.update(overrides)
    return _dump(**sections)


def _findings(dump):
    report = evaluate(dump, R.build_rules(), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


# ── the rules ─────────────────────────────────────────────────────────────

def test_a_compliant_server_passes_every_automatic_check():
    findings = _findings(_good_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("setting,value,rule", [
    ("ssl", "off", "PG-6.1"),
    ("ssl_min_protocol_version", "TLSv1", "PG-6.2"),
    ("password_encryption", "md5", "PG-6.3"),
    ("log_connections", "off", "PG-7.1"),
    ("log_statement", "none", "PG-7.6"),
    ("statement_timeout", "0", "PG-6.6"),
])
def test_a_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(PG_SETTINGS=_settings(**{setting: value})))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("setting,value,rule", [
    ("logging_collector", "off", "PG-7.7"),
    ("log_file_mode", "0666", "PG-7.8"),
    ("log_rotation_age", "0", "PG-7.9"),
    ("log_checkpoints", "off", "PG-7.11"),
    ("log_hostname", "on", "PG-7.14"),
    ("superuser_reserved_connections", "0", "PG-6.9"),
    ("temp_file_limit", "-1", "PG-6.10"),
    ("track_counts", "off", "PG-6.12"),
])
def test_an_expanded_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(PG_SETTINGS=_settings(**{setting: value})))
    assert findings[rule]["compliant"] is False


def test_trust_in_pg_hba_fails_the_authentication_check():
    findings = _findings(_good_dump(PG_HBA="host all all 0.0.0.0/0 trust"))
    assert findings["PG-5.1"]["compliant"] is False
    assert findings["PG-5.4"]["compliant"] is False


def test_md5_authentication_is_flagged():
    findings = _findings(_good_dump(PG_HBA="host all app 10.0.0.0/8 md5"))
    assert findings["PG-5.3"]["compliant"] is False
    assert findings["PG-5.1"]["compliant"] is True


def test_an_md5_password_hash_fails_the_scram_check():
    findings = _findings(_good_dump(PG_ROLES=_roles(has_password=True, scram=False, md5=True)))
    assert findings["PG-4.4"]["compliant"] is False


def test_bypassrls_is_flagged():
    findings = _findings(_good_dump(PG_ROLES=_roles(bypass_rls=True)))
    assert findings["PG-4.2"]["compliant"] is False


def test_a_world_writable_data_directory_is_flagged():
    dump = _good_dump(PG_FILES="/var/lib/postgresql/16/main|755|postgres|postgres")
    assert _findings(dump)["PG-2.1"]["compliant"] is False


def test_a_postmaster_running_as_root_is_flagged():
    dump = _good_dump(PG_PROC="root|/usr/lib/postgresql/16/bin/postgres -D /data")
    assert _findings(dump)["PG-2.4"]["compliant"] is False


def test_public_create_is_flagged():
    dump = _good_dump(PG_PUBLIC='[{"schema": "public", "create": true, "usage": true}]')
    assert _findings(dump)["PG-4.5"]["compliant"] is False


def test_a_missing_section_is_not_scored_as_compliant():
    """No pg_hba.conf means the authentication checks cannot be judged; the engine
    reports them as errors, never as passes."""
    dump = _good_dump(PG_HBA="")
    findings = _findings(dump)
    assert findings["PG-5.1"]["error"] is True


# ── the version gate ──────────────────────────────────────────────────────

def test_an_older_server_is_refused_with_its_version():
    with pytest.raises(ValueError, match="15"):
        R.rules_for(_dump(PG_VERSION="14.11|PostgreSQL 14.11"))


def test_a_missing_client_is_named():
    with pytest.raises(ValueError, match="psql"):
        R.rules_for(_dump(PG_VERSION="NO_PSQL"))


def test_a_supported_server_builds_the_rule_set():
    assert R.rules_for(_dump(PG_VERSION="16.2|PostgreSQL 16.2"))


# ── the connector ─────────────────────────────────────────────────────────

def test_the_password_never_reaches_a_command_line():
    from app.modules.benchmark.connectors import postgres_client_script

    script, stdin = postgres_client_script("SELECT 1", "postgres", 5432, "s3cret:pa\\ss")
    assert "s3cret" not in script
    assert stdin == "s3cret:pa\\ss\n"
    assert "PGPASSFILE" in script
    assert "mktemp" in script and "rm -f" in script


def test_the_connector_is_registered():
    from app.modules.benchmark.connectors import get_connector

    conn = get_connector("ssh_postgres")
    assert conn.key == "ssh_postgres"
    assert "pg_password" in conn.request_fields
    assert conn.required_for_schedule == frozenset({"ssh_username", "ssh_password", "pg_password"})


# ── hardening ─────────────────────────────────────────────────────────────

def test_every_automatic_rule_has_a_hardening_state():
    """Every check is either auto-fixable or explicitly manual - never unknown."""
    from app.modules.postgresql.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id


def test_pg_hba_is_never_fixed_automatically():
    """A wrong pg_hba.conf locks every administrator out."""
    from app.modules.postgresql.hardening import TEMPLATES

    for sec in ("5.1", "5.2", "5.3", "5.4", "5.5"):
        assert TEMPLATES.get(f"PG-{sec}").manual_only is True


def test_every_automatic_fix_verifies_with_a_pass_or_fail_signal():
    """The hardening service only counts a fix whose verification printed PASS;
    printing the raw value leaves the fix unconfirmed."""
    from app.modules.postgresql.hardening import TEMPLATES

    for template in TEMPLATES.templates.values():
        if template.manual_only:
            continue
        joined = "\n".join(template.verify_statements)
        assert "PASS" in joined and "FAIL" in joined, template.check_id
