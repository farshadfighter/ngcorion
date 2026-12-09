"""The option-file primitive: it must write, replace, remove and read back a setting.

Every database family that fixes a start-up setting goes through these four
functions, so their behaviour is what a fix's PASS actually means. The scripts are
run for real against a temporary file - the point is the shell, not the string.
"""
import subprocess

import pytest

from app.modules.benchmark import optionfile


def _run(script: str) -> str:
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def test_a_written_setting_reads_back_as_written(tmp_path):
    path = tmp_path / "99-ngcorion.cnf"
    _run(optionfile.set_option(str(path), "bind-address", "10.20.0.15"))
    assert _run(optionfile.check_option(str(path), "bind-address", "10.20.0.15")) == "PASS"
    assert "bind-address = 10.20.0.15" in path.read_text()


def test_a_second_write_replaces_the_line_instead_of_duplicating_it(tmp_path):
    path = tmp_path / "99-ngcorion.cnf"
    _run(optionfile.set_option(str(path), "bind-address", "10.20.0.15"))
    _run(optionfile.set_option(str(path), "bind-address", "10.20.0.16"))
    text = path.read_text()
    assert text.count("bind-address") == 1
    assert "10.20.0.16" in text
    assert _run(optionfile.check_option(str(path), "bind-address", "10.20.0.16")) == "PASS"
    assert _run(optionfile.check_option(str(path), "bind-address", "10.20.0.15")) == "FAIL"


def test_the_section_header_is_written_once(tmp_path):
    path = tmp_path / "99-ngcorion.cnf"
    _run(optionfile.set_option(str(path), "bind-address", "10.20.0.15"))
    _run(optionfile.set_option(str(path), "secure-file-priv", "NULL"))
    assert path.read_text().count("[mysqld]") == 1


def test_the_server_treats_dash_and_underscore_as_the_same_key(tmp_path):
    path = tmp_path / "99-ngcorion.cnf"
    _run(optionfile.set_option(str(path), "secure-file-priv", "NULL"))
    assert _run(optionfile.check_option(str(path), "secure_file_priv", "NULL")) == "PASS"


def test_a_removed_setting_is_gone_bare_and_with_a_value(tmp_path):
    vendor = tmp_path / "50-server.cnf"
    vendor.write_text("[mysqld]\nskip-grant-tables\nallow_suspicious_udfs = ON\nbind-address = 0.0.0.0\n")
    _run(optionfile.remove_option(str(vendor), "skip-grant-tables"))
    _run(optionfile.remove_option(str(vendor), "allow-suspicious-udfs"))
    assert _run(optionfile.absent_option(str(vendor), "skip-grant-tables")) == "PASS"
    assert _run(optionfile.absent_option(str(vendor), "allow_suspicious_udfs")) == "PASS"
    text = vendor.read_text()
    assert "skip-grant-tables" not in text and "allow_suspicious_udfs" not in text
    # Everything else in the file is left alone.
    assert "bind-address = 0.0.0.0" in text


def test_a_setting_that_is_still_present_is_not_reported_absent(tmp_path):
    vendor = tmp_path / "50-server.cnf"
    vendor.write_text("[mysqld]\nskip-grant-tables = 1\n")
    assert _run(optionfile.absent_option(str(vendor), "skip-grant-tables")) == "FAIL"


def test_a_value_that_would_break_out_of_the_line_is_refused():
    with pytest.raises(ValueError):
        optionfile.set_option("/etc/mysql/my.cnf", "bind-address", "1.2.3.4\nlog-bin = /tmp/x")
    with pytest.raises(ValueError):
        optionfile.set_option("/etc/mysql/my.cnf", "bind-address", "1.2.3.4; rm -rf /")


def test_a_placeholder_is_accepted_and_substituted_before_the_run():
    script = optionfile.set_option("/etc/mysql/my.cnf", "bind-address", "{BIND_ADDRESS}")
    assert "{BIND_ADDRESS}" in script
    # The verify statement keeps the placeholder in its own case, so the renderer
    # finds and fills it.
    verify = optionfile.check_option("/etc/mysql/my.cnf", "bind-address", "{BIND_ADDRESS}")
    assert "{BIND_ADDRESS}" in verify
