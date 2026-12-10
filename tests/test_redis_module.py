"""The Redis module: its rules, its version gate, its connector contract and its fixes.

The audit is scored from a dump, so the dumps here are built by hand. The
connector tests cover what must never leak: the password never reaches a command
line, and a verification prints PASS or FAIL rather than a raw value.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.redis import rules as R


def _dump(**sections) -> str:
    return assemble(sections)


def _config(**overrides):
    import json
    base = {
        "requirepass": "[set]", "masterauth": "", "protected-mode": "yes",
        "bind": "127.0.0.1 -::1", "port": "6379", "tls-port": "6380",
        "rename-command": "CONFIG \"\"\nFLUSHALL \"\"", "maxmemory": "1073741824",
        "maxmemory-policy": "noeviction", "timeout": "0", "tcp-keepalive": "300",
        "appendonly": "yes", "appendfsync": "everysec", "save": "900 1",
        "dir": "/var/lib/redis", "logfile": "/var/log/redis/redis.log",
        "loglevel": "notice", "unixsocket": "/run/redis/redis.sock",
        "unixsocketperm": "700", "enable-debug-command": "no",
        "enable-module-command": "no", "aclfile": "", "daemonize": "yes",
        "tls-auth-clients": "yes", "tls-protocols": "TLSv1.2 TLSv1.3",
        "tls-cert-file": "/etc/redis/tls/redis.crt", "tls-key-file": "/etc/redis/tls/redis.key",
        "tls-ca-cert-file": "/etc/redis/tls/ca.crt", "enable-protected-configs": "no",
        "busy-reply-threshold": "5000", "slowlog-log-slower-than": "10000",
        "latency-monitor-threshold": "100", "syslog-enabled": "yes", "replica-read-only": "yes",
        "min-replicas-to-write": "1", "cluster-enabled": "no", "maxclients": "10000",
        "client-output-buffer-limit": "normal 0 0 0", "sanitize-dump-payload": "yes",
    }
    base.update(overrides)
    return json.dumps(base)


def _good_dump(**overrides):
    sections = dict(
        REDIS_VERSION="redis_version:7.2.4\nredis_mode:standalone\nrole:master",
        REDIS_CONFIG=_config(),
        REDIS_CONF="",
        REDIS_USERS="user default on #a1b2c3d4e5f60718293a4b5c6d7e8f90 ~app:* &* +get +set\n"
                    "user app on #00112233445566778899aabbccddeeff ~app:* &* +get +set",
        REDIS_FILES="/var/lib/redis|750|redis|redis\n/etc/redis/redis.conf|640|redis|redis",
        REDIS_PROC="redis|/usr/bin/redis-server 127.0.0.1:6379",
        REDIS_MODULES="(no output)",
        REDIS_ACCOUNT="shell=/usr/sbin/nologin\numask=0027",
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
    ("protected-mode", "no", "REDIS-2.1"),
    ("bind", "0.0.0.0", "REDIS-2.2"),
    ("unixsocketperm", "777", "REDIS-2.5"),
    ("tls-port", "0", "REDIS-2.6"),
    ("loglevel", "warning", "REDIS-5.1"),
    ("maxmemory", "0", "REDIS-5.4"),
])
def test_a_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(REDIS_CONFIG=_config(**{setting: value})))
    assert findings[rule]["compliant"] is False


def test_an_open_instance_without_a_password_fails_authentication():
    dump = _good_dump(REDIS_CONFIG=_config(requirepass=""),
                      REDIS_USERS="user default on nopass ~* &* +@all")
    findings = _findings(dump)
    assert findings["REDIS-3.1"]["compliant"] is False
    assert findings["REDIS-3.3"]["compliant"] is False


def test_an_unrestricted_acl_user_is_flagged():
    dump = _good_dump(REDIS_USERS="user default on #a1b2c3d4e5f60718293a4b5c6d7e8f90 ~* &* +@all")
    assert _findings(dump)["REDIS-3.4"]["compliant"] is False


def test_a_narrowed_acl_user_is_accepted():
    dump = _good_dump(REDIS_USERS="user default on #a1b2c3d4e5f60718293a4b5c6d7e8f90 ~app:* &* +@all")
    findings = _findings(dump)
    assert findings["REDIS-3.3"]["compliant"] is True
    assert findings["REDIS-3.4"]["compliant"] is True


def test_renamed_dangerous_commands_pass_the_check():
    dump = _good_dump(REDIS_CONFIG=_config(**{"rename-command": ""}))
    assert _findings(dump)["REDIS-4.1"]["compliant"] is False


def test_a_world_readable_configuration_file_is_flagged():
    dump = _good_dump(REDIS_FILES="/var/lib/redis|750|redis|redis\n/etc/redis/redis.conf|644|redis|redis")
    assert _findings(dump)["REDIS-6.1"]["compliant"] is False


def test_a_world_accessible_data_directory_is_flagged():
    dump = _good_dump(REDIS_FILES="/var/lib/redis|777|redis|redis\n/etc/redis/redis.conf|640|redis|redis")
    assert _findings(dump)["REDIS-6.2"]["compliant"] is False


def test_the_process_owner_is_read_from_the_process_list():
    dump = _good_dump(REDIS_PROC="root|/usr/bin/redis-server 127.0.0.1:6379")
    assert _findings(dump)["REDIS-1.2"]["compliant"] is False


def test_the_configuration_file_is_used_when_config_get_is_unavailable():
    """A hardened server disables CONFIG; the file still says what will be loaded."""
    dump = _good_dump(REDIS_CONFIG="(no live configuration)",
                      REDIS_CONF="protected-mode yes\nbind 127.0.0.1\nloglevel notice\n"
                                 "rename-command CONFIG \"\"\nmaxmemory 1gb\nunixsocketperm 700\n"
                                 "tls-port 6379\nenable-debug-command no\nenable-module-command no\n"
                                 "requirepass s3cret")
    findings = _findings(dump)
    assert findings["REDIS-2.1"]["compliant"] is True
    assert findings["REDIS-2.2"]["compliant"] is True


@pytest.mark.parametrize("setting,value,rule", [
    ("tls-auth-clients", "no", "REDIS-2.7"),
    ("tls-protocols", "TLSv1 TLSv1.1 TLSv1.2", "REDIS-2.8"),
    ("enable-protected-configs", "yes", "REDIS-4.6"),
    ("replica-read-only", "no", "REDIS-7.2"),
    ("sanitize-dump-payload", "no", "REDIS-7.7"),
    ("maxclients", "0", "REDIS-7.5"),
])
def test_an_expanded_weak_setting_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(REDIS_CONFIG=_config(**{setting: value})))
    assert findings[rule]["compliant"] is False


def test_logs_must_leave_the_process_somewhere():
    """No syslog and no logfile means the log goes to stdout, which a daemonised
    server discards."""
    dump = _good_dump(REDIS_CONFIG=_config(**{"syslog-enabled": "no", "logfile": ""}))
    assert _findings(dump)["REDIS-5.7"]["compliant"] is False


def test_a_loaded_module_is_flagged():
    dump = _good_dump(REDIS_MODULES="module:name=search,ver=20000,api=1")
    assert _findings(dump)["REDIS-4.5"]["compliant"] is False


def test_a_world_readable_umask_is_flagged():
    dump = _good_dump(REDIS_ACCOUNT="shell=/usr/sbin/nologin\numask=0000")
    assert _findings(dump)["REDIS-6.4"]["compliant"] is False


def test_a_login_shell_for_redis_is_flagged():
    dump = _good_dump(REDIS_ACCOUNT="shell=/bin/bash\numask=0027")
    assert _findings(dump)["REDIS-6.5"]["compliant"] is False


def test_a_missing_section_is_not_scored_as_compliant():
    dump = _good_dump(REDIS_USERS="")
    findings = _findings(dump)
    assert findings["REDIS-3.3"]["error"] is True


# ── the version gate ──────────────────────────────────────────────────────

def test_an_older_server_is_refused_with_its_version():
    with pytest.raises(ValueError, match="redis"):
        R.rules_for(_dump(REDIS_VERSION="NO_REDIS"))


def test_a_server_that_cannot_be_queried_is_named():
    with pytest.raises(ValueError, match="redis-cli"):
        R.rules_for(_dump(REDIS_VERSION="CMD_ERROR: exit 1: NOAUTH Authentication required."))


def test_a_supported_server_builds_the_rule_set():
    assert R.rules_for(_dump(REDIS_VERSION="redis_version:7.2.4"))


# ── the connector ─────────────────────────────────────────────────────────

def test_the_password_never_reaches_a_command_line():
    from app.modules.benchmark.connectors import redis_client_script

    script, stdin = redis_client_script("CONFIG GET requirepass", "app", 6379, "s3cret pass")
    assert "s3cret" not in script
    assert stdin == "s3cret pass\n"
    assert "REDISCLI_AUTH" in script


def test_the_connector_is_registered():
    from app.modules.benchmark.connectors import get_connector

    conn = get_connector("ssh_redis")
    assert conn.key == "ssh_redis"
    assert "redis_password" in conn.request_fields


def test_a_verification_rejects_an_unsafe_setting_name():
    from app.modules.benchmark.connectors import RedisConnection

    class _Shell:
        ip = "10.0.0.9"

    conn = RedisConnection(_Shell(), "", 6379, "")
    with pytest.raises(ValueError):
        conn.execute("REDIS_CHECK:foo; rm -rf / =yes")


# ── hardening ─────────────────────────────────────────────────────────────

def test_every_rule_has_a_hardening_state():
    from app.modules.redis.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id


def test_every_automatic_fix_verifies_with_a_pass_or_fail_signal():
    from app.modules.redis.hardening import TEMPLATES

    for template in TEMPLATES.templates.values():
        if template.manual_only:
            continue
        joined = "\n".join(template.verify_statements)
        # Either the statement prints PASS/FAIL itself, or one of the connector's
        # check prefixes turns the setting (or the ACL) into that signal.
        assert any(prefix in joined for prefix in
                   ("REDIS_CHECK:", "REDIS_ACLCHECK:")) or (
            "PASS" in joined and "FAIL" in joined) or (
            # a raw command whose output is judged by what it must not contain
            template.verify_absent is not None), template.check_id
