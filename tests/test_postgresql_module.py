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
        "server_version": "16.2", "logging_collector": "on", "log_file_mode": "0600",
        "log_rotation_age": "1440", "log_rotation_size": "10MB", "log_truncate_on_rotation": "on",
        "log_checkpoints": "on", "log_lock_waits": "on", "log_temp_files": "0",
        "log_hostname": "off", "log_min_duration_statement": "1000", "log_timezone": "UTC",
        "log_destination": "stderr", "log_filename": "postgresql-%Y-%m-%d.log",
        "syslog_facility": "LOCAL0", "syslog_ident": "postgres", "syslog_sequence_numbers": "on",
        "syslog_split_messages": "off", "log_min_messages": "warning",
        "log_min_error_statement": "error", "debug_print_parse": "off",
        "debug_print_rewritten": "off", "debug_print_plan": "off", "debug_pretty_print": "on",
        "ssl_ciphers": "HIGH:!aNULL:!eNULL", "data_directory": "/var/lib/postgresql/16/main",
        "superuser_reserved_connections": "3", "temp_file_limit": "10737418240",
        "track_activities": "on", "track_counts": "on", "shared_preload_libraries": "",
        "archive_mode": "on", "wal_level": "replica", "wal_keep_size": "1GB",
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
    import json
    sections = dict(
        PG_VERSION="16.2|PostgreSQL 16.2 on x86_64",
        PG_SETTINGS=_settings(),
        PG_ROLES=_roles(),
        PG_SUPERUSERS='["postgres"]',
        PG_PUBLIC='[{"schema": "public", "create": false, "usage": true}]',
        PG_PUBLIC_FUNCTIONS='[]',
        PG_EXTENSIONS=json.dumps([{"name": "pgaudit", "schema": "public", "version": "16.0"},
                                  {"name": "set_user", "schema": "public", "version": "4.1"}]),
        PG_SYSTEMD="postgresql.service|enabled\n",
        PG_ENV="",
        PG_HISTORY="",
        PG_PKGS="pgbackrest 2.52\n",
        PG_HBA="local all postgres peer\nhost all app 10.0.0.0/8 scram-sha-256",
        PG_IDENT="",
        PG_FILES="/var/lib/postgresql/16/main|700|postgres|postgres\n"
                 "/usr/share/postgresql/16/extension|755|root|root",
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
    ("ssl", "off", "PG-6.8"),
    ("ssl_min_protocol_version", "TLSv1", "PG-6.9"),
    ("log_destination", "", "PG-3.1.2"),
    ("log_connections", "off", "PG-3.1.20"),
    ("log_statement", "none", "PG-3.1.25"),
    ("row_security", "off", "PG-6.2"),
])
def test_a_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(PG_SETTINGS=_settings(**{setting: value})))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("setting,value,rule", [
    ("logging_collector", "off", "PG-3.1.3"),
    ("log_file_mode", "0666", "PG-3.1.6"),
    ("log_rotation_age", "0", "PG-3.1.8"),
    ("log_rotation_size", "0", "PG-3.1.9"),
    ("log_hostname", "on", "PG-3.1.23"),
    ("log_error_verbosity", "terse", "PG-3.1.22"),
    ("syslog_ident", "postgresql", "PG-3.1.13"),
    ("log_min_error_statement", "panic", "PG-3.1.15"),
])
def test_an_expanded_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(PG_SETTINGS=_settings(**{setting: value})))
    assert findings[rule]["compliant"] is False


def test_the_authentication_controls_are_reported_for_review():
    """The 18 document calls the pg_hba.conf controls Manual, so a trust entry is
    never scored: the audit reports the file for review."""
    findings = _findings(_good_dump(PG_HBA="host all all 0.0.0.0/0 trust"))
    for sec in ("5.3", "5.4"):
        assert findings[f"PG-{sec}"]["manual"] is True
    assert "trust" in findings["PG-5.4"]["evidence"]


def test_a_world_readable_extension_directory_is_flagged():
    dump = _good_dump(PG_FILES="/usr/share/postgresql/16/extension|777|postgres|postgres")
    assert _findings(dump)["PG-2.2"]["compliant"] is False


def test_a_history_file_is_flagged():
    assert _findings(_good_dump(PG_HISTORY="/root/.psql_history|600|root|root\n"))["PG-2.3"]["compliant"] is False


def test_a_pgpassword_in_a_profile_is_flagged():
    assert _findings(_good_dump(PG_ENV="/root/.bashrc\n"))["PG-1.6"]["compliant"] is False


def test_public_execute_is_flagged():
    dump = _good_dump(PG_PUBLIC_FUNCTIONS='[{"schema": "public", "function": "f"}]')
    assert _findings(dump)["PG-4.5"]["compliant"] is False


def test_a_disabled_systemd_unit_is_flagged():
    assert _findings(_good_dump(PG_SYSTEMD="postgresql.service|disabled\n"))["PG-1.3"]["compliant"] is False


def test_a_missing_section_is_not_scored_as_compliant():
    """No settings means the parameter checks cannot be judged; the engine reports
    them as errors, never as passes."""
    findings = _findings(_good_dump(PG_SETTINGS=""))
    assert findings["PG-6.8"]["error"] is True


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

    for sec in ("5.3", "5.4"):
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
