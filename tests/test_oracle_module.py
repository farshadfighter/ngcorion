"""The Oracle Database module: its rules, its version gate, its connector and its fixes."""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.oracle import rules as R


def _params(**overrides):
    base = {
        "audit_trail": "DB", "audit_sys_operations": "TRUE", "remote_os_authent": "FALSE",
        "remote_login_passwordfile": "EXCLUSIVE", "sec_case_sensitive_logon": "TRUE",
        "sec_max_failed_login_attempts": "10", "o7_dictionary_accessibility": "FALSE",
        "enable_ddl_logging": "TRUE", "resource_limit": "TRUE", "sql92_security": "TRUE",
        "deferred_segment_creation": "FALSE", "common_user_prefix": "C##", "remote_listener": "",
        "open_links": "4", "global_names": "TRUE", "sec_return_server_release_banner": "FALSE",
        "unified_audit_system": "TRUE", "audit_file_dest": "/u01/app/oracle/admin/ORCL/adump",
    }
    base.update(overrides)
    return "\n".join(f"{k}|{v}" for k, v in base.items())


def _profiles(**overrides):
    base = {
        "FAILED_LOGIN_ATTEMPTS": "10", "PASSWORD_LIFE_TIME": "365", "PASSWORD_REUSE_MAX": "5",
        "PASSWORD_LOCK_TIME": "1", "PASSWORD_VERIFY_FUNCTION": "ORA12C_VERIFY_FUNCTION",
        "IDLE_TIME": "15", "SESSIONS_PER_USER": "UNLIMITED",
    }
    base.update(overrides)
    return "\n".join(f"DEFAULT|{k}|{v}" for k, v in base.items())


def _good_dump(**overrides):
    sections = dict(
        ORA_VERSION="Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production",
        ORA_PARAMS=_params(),
        ORA_USERS="SYS|OPEN|DEFAULT|PASSWORD\nSYSTEM|OPEN|DEFAULT|PASSWORD\nAPP|OPEN|DEFAULT|PASSWORD",
        ORA_PROFILES=_profiles(),
        ORA_PRIVS="SYSTEM|CREATE SESSION|YES",
        ORA_ROLES="SYS|DBA|YES\nSYSTEM|DBA|YES",
        ORA_WALLET="AUTOLOGIN",
        ORA_NET="###FILE:/u01/app/oracle/product/19.0.0/dbhome_1/network/admin/sqlnet.ora\n"
                "SQLNET.ENCRYPTION_SERVER = required\nSQLNET.CRYPTO_CHECKSUM_SERVER = required\n"
                "ADMIN_RESTRICTIONS_LISTENER = ON",
        ORA_FILES="/u01/app/oracle/product/19.0.0/dbhome_1|750|oracle|oinstall\n"
                  "/u01/app/oracle/product/19.0.0/dbhome_1/network/admin/listener.ora|640|oracle|oinstall\n"
                  "/u01/app/oracle/product/19.0.0/dbhome_1/network/admin/sqlnet.ora|640|oracle|oinstall",
        ORA_PROC="oracle|/u01/app/oracle/product/19.0.0/dbhome_1/bin/oracle",
        ORA_LISTENER="Service \"LISTENER\" has 1 instance(s).",
        ORA_DEFAULT_ACCOUNTS="ANONYMOUS|LOCKED\nAPPQOSSYS|LOCKED\nDBSNMP|EXPIRED & LOCKED",
        ORA_PUBLIC_GRANTS="EXECUTE|DBMS_REPCAT_AUTH",
        ORA_SYSDBA="SYS|TRUE|TRUE\nSYSTEM|FALSE|FALSE",
        ORA_TBS="SYSTEM|NO\nSYSAUX|NO\nUNDOTBS1|NO\nTEMP|NO\nUSERS|NO\nAPP|YES",
        ORA_AUDIT_CONFIG="DB AUDIT STATUS|TRUE",
        ORA_ACCOUNT="umask=0022\nhome=/home/oracle\nshell=/bin/bash",
        ORA_DATA_FILES="/u01/app/oracle/oradata/ORCL/system01.dbf|640|oracle|oinstall\n"
                       "/u01/app/oracle/product/19.0.0/dbhome_1/dbs/orapwORCL|640|oracle|oinstall\n"
                       "/u01/app/oracle/admin/ORCL/adump/ora_123.aud|640|oracle|oinstall",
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
    ("audit_trail", "NONE", "ORA-4.1"),
    ("audit_sys_operations", "FALSE", "ORA-4.2"),
    ("remote_login_passwordfile", "NONE", "ORA-2.2"),
    ("o7_dictionary_accessibility", "TRUE", "ORA-2.3"),
    ("sec_max_failed_login_attempts", "20", "ORA-2.5"),
])
def test_a_weak_parameter_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(ORA_PARAMS=_params(**{setting: value})))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("resource,value,rule", [
    ("FAILED_LOGIN_ATTEMPTS", "UNLIMITED", "ORA-3.1"),
    ("PASSWORD_LIFE_TIME", "UNLIMITED", "ORA-3.2"),
    ("PASSWORD_REUSE_MAX", "UNLIMITED", "ORA-3.3"),
    ("PASSWORD_LOCK_TIME", "UNLIMITED", "ORA-3.4"),
    ("PASSWORD_VERIFY_FUNCTION", "NULL", "ORA-3.5"),
    ("IDLE_TIME", "UNLIMITED", "ORA-3.6"),
])
def test_a_weak_profile_limit_fails_its_check(resource, value, rule):
    findings = _findings(_good_dump(ORA_PROFILES=_profiles(**{resource: value})))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("section,value,rule", [
    ("ORA_PARAMS", _params(resource_limit="FALSE"), "ORA-2.6"),
    ("ORA_PARAMS", _params(deferred_segment_creation="TRUE"), "ORA-2.8"),
    ("ORA_DEFAULT_ACCOUNTS", "SCOTT|OPEN\nDBSNMP|OPEN", "ORA-5.5"),
    ("ORA_PUBLIC_GRANTS", "EXECUTE ON UTL_FILE|", "ORA-5.4"),
    ("ORA_SYSDBA", "\n".join(f"APP{i}|TRUE|FALSE" for i in range(6)), "ORA-5.7"),
    ("ORA_TBS", "SYSTEM|NO\nAPP|NO", "ORA-6.4"),
    ("ORA_ACCOUNT", "umask=0000", "ORA-7.5"),
    ("ORA_USERS", "SYS|OPEN|DEFAULT|PASSWORD\nSCOTT|OPEN|DEFAULT|PASSWORD", "ORA-5.6"),
])
def test_an_expanded_weak_setting_fails_its_check(section, value, rule):
    findings = _findings(_good_dump(**{section: value}))
    assert findings[rule]["compliant"] is False


def test_dba_on_an_application_account_is_flagged():
    dump = _good_dump(ORA_ROLES="SYS|DBA|YES\nAPP|DBA|YES")
    assert _findings(dump)["ORA-5.1"]["compliant"] is False


def test_external_authentication_is_flagged():
    dump = _good_dump(ORA_USERS="SYS|OPEN|DEFAULT|PASSWORD\nAPP|OPEN|DEFAULT|EXTERNAL")
    assert _findings(dump)["ORA-5.3"]["compliant"] is False


def test_a_writable_oracle_home_is_flagged():
    dump = _good_dump(ORA_FILES="/u01/app/oracle/product/19.0.0/dbhome_1|777|oracle|oinstall")
    assert _findings(dump)["ORA-7.1"]["compliant"] is False


def test_a_world_readable_network_file_is_flagged():
    dump = _good_dump(ORA_FILES="/u01/app/oracle/product/19.0.0/dbhome_1|750|oracle|oinstall\n"
                                "/u01/app/oracle/product/19.0.0/dbhome_1/network/admin/sqlnet.ora|644|oracle|oinstall")
    assert _findings(dump)["ORA-7.2"]["compliant"] is False


def test_plaintext_network_is_flagged():
    dump = _good_dump(ORA_NET="###FILE:/u01/app/oracle/product/19.0.0/dbhome_1/network/admin/sqlnet.ora\n"
                              "SQLNET.ENCRYPTION_SERVER = accepted")
    findings = _findings(dump)
    assert findings["ORA-6.2"]["compliant"] is False


def test_an_unconfigured_wallet_is_flagged():
    dump = _good_dump(ORA_WALLET="NOT CONFIGURED")
    assert _findings(dump)["ORA-6.1"]["compliant"] is False


def test_a_missing_section_is_not_scored_as_compliant():
    findings = _findings(_good_dump(ORA_PROFILES=""))
    assert findings["ORA-3.1"]["error"] is True


def test_an_old_release_is_refused_with_its_version():
    with pytest.raises(ValueError, match="sqlplus"):
        R.rules_for(assemble({"ORA_VERSION": "NO_SQLPLUS"}))


def test_a_supported_release_builds_the_rule_set():
    assert R.rules_for(assemble({"ORA_VERSION": "Oracle Database 19c Enterprise Edition Release 19.0.0.0.0"}))


def test_the_connector_is_registered():
    from app.modules.benchmark.connectors import get_connector

    conn = get_connector("ssh_oracle")
    assert conn.key == "ssh_oracle"
    assert "oracle_password" in conn.request_fields
    assert conn.required_for_schedule == frozenset({"ssh_username", "ssh_password", "oracle_password"})


def test_the_password_never_reaches_a_command_line():
    from app.modules.benchmark.connectors import oracle_client_script

    script, stdin = oracle_client_script("SELECT 1 FROM dual", "audit", 1521, "ORCL", "s3cret:pa\\ss")
    assert "s3cret" not in script
    assert stdin.startswith("s3cret")


def test_a_service_name_with_shell_characters_is_refused():
    from app.modules.benchmark.connectors import OracleConnector

    with pytest.raises(PermissionError):
        with OracleConnector().open("10.0.0.9", {"oracle_service": "ORCL; rm -rf /"}):
            pass


def test_every_rule_has_a_hardening_state():
    from app.modules.oracle.hardening import TEMPLATES

    for rule in R.build_rules():
        assert rule.id in TEMPLATES.templates, rule.id


def test_every_automatic_fix_verifies_with_a_pass_or_fail_signal():
    from app.modules.oracle.hardening import TEMPLATES

    for template in TEMPLATES.templates.values():
        if template.manual_only:
            continue
        joined = "\n".join(template.verify_statements)
        assert "PASS" in joined and "FAIL" in joined, template.check_id
