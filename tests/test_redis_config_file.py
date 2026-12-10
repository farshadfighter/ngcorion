"""The redis.conf primitive: write, replace, remove and read a directive back.

These are the statements that fix the settings Redis only reads at start-up, so
what they do to the file is what the fix means. The scripts are run for real
against a temporary file - the point is the shell, not the string.
"""
import subprocess

import pytest

from app.modules.redis import configfile


def _run(script: str) -> str:
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_a_written_directive_reads_back_as_written(tmp_path):
    path = tmp_path / "redis.conf"
    _run(configfile.set_directive(str(path), "tls-port", "6380"))
    assert _run(configfile.check_directive(str(path), "tls-port", "6380")) == "PASS"
    assert "tls-port 6380" in path.read_text()


def test_a_second_write_replaces_the_line_instead_of_duplicating_it(tmp_path):
    path = tmp_path / "redis.conf"
    _run(configfile.set_directive(str(path), "tls-port", "6380"))
    _run(configfile.set_directive(str(path), "tls-port", "6381"))
    text = path.read_text()
    assert text.count("tls-port") == 1
    assert _run(configfile.check_directive(str(path), "tls-port", "6380")) == "FAIL"


def test_a_vendor_directive_is_replaced_where_it_stands(tmp_path):
    path = tmp_path / "redis.conf"
    path.write_text("# vendor\nbind 127.0.0.1\ntls-port 0\nappendonly no\n")
    _run(configfile.set_directive(str(path), "tls-port", "6380"))
    text = path.read_text()
    assert text.count("tls-port") == 1
    assert "appendonly no" in text and "bind 127.0.0.1" in text


def test_redis_treats_dash_and_underscore_as_the_same_key(tmp_path):
    path = tmp_path / "redis.conf"
    _run(configfile.set_directive(str(path), "tls_port", "6380"))
    assert _run(configfile.check_directive(str(path), "tls-port", "6380")) == "PASS"


def test_a_repeating_directive_replaces_only_its_own_key(tmp_path):
    path = tmp_path / "redis.conf"
    path.write_text('rename-command FLUSHALL ""\nrename-command KEYS ""\n')
    _run(configfile.set_subdirective(str(path), "rename-command", "FLUSHALL", '""'))
    _run(configfile.set_subdirective(str(path), "rename-command", "CONFIG", '""'))
    assert _run(configfile.check_subdirective(str(path), "rename-command", "KEYS", '""')) == "PASS"
    assert _run(configfile.check_subdirective(str(path), "rename-command", "CONFIG", '""')) == "PASS"
    assert path.read_text().count("rename-command") == 3


def test_a_removed_directive_is_gone_and_the_rest_is_kept(tmp_path):
    path = tmp_path / "redis.conf"
    path.write_text("bind 127.0.0.1\nloadmodule /opt/mod.so\nappendonly no\n")
    assert _run(configfile.absent_directive(str(path), "loadmodule")) == "FAIL"
    _run(configfile.remove_directive(str(path), "loadmodule"))
    assert _run(configfile.absent_directive(str(path), "loadmodule")) == "PASS"
    assert "loadmodule" not in path.read_text()
    assert "appendonly no" in path.read_text()


def test_a_commented_directive_is_not_mistaken_for_a_setting(tmp_path):
    path = tmp_path / "redis.conf"
    path.write_text("# tls-port 6380\n")
    assert _run(configfile.absent_directive(str(path), "tls-port")) == "PASS"
    assert _run(configfile.check_directive(str(path), "tls-port", "6380")) == "FAIL"


def test_a_value_that_would_start_a_new_directive_is_refused():
    with pytest.raises(ValueError):
        configfile.set_directive("/etc/redis/redis.conf", "tls-port", "6380\nloadmodule /tmp/x.so")
    with pytest.raises(ValueError):
        configfile.set_subdirective("/etc/redis/redis.conf", "rename-command", "CONFIG", '""\nbind *')


def test_a_placeholder_is_kept_for_the_renderer():
    script = configfile.set_directive(configfile.DISCOVER, "tls-port", "{REDIS_TLS_PORT}")
    assert "{REDIS_TLS_PORT}" in script
    verify = configfile.check_directive(configfile.DISCOVER, "tls-port", "{REDIS_TLS_PORT}")
    assert "{REDIS_TLS_PORT}" in verify
