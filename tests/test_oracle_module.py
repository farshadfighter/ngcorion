"""The Oracle Database module: its rules, its version gate, its connector and its fixes.

The rule set is the 92 controls of the CIS Oracle Database 19c Benchmark v2.0.1
and the 94 controls of the 23ai v1.1.0 and 26ai v1.0.0 documents, each numbered
as its own document numbers them.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.oracle import rules as R

SQ = "###FILE:/u01/app/oracle/product/19.0.0/dbhome_1/network/admin/sqlnet.ora"
LI = "###FILE:/u01/app/oracle/product/19.0.0/dbhome_1/network/admin/listener.ora"


def _params(**overrides):
    base = {
        "background_core_dump": "LIGHT", "shadow_core_dump": "LIGHT",
        "allow_group_access_to_sga": "FALSE", "os_roles": "FALSE", "remote_os_roles": "FALSE",
        "sec_max_failed_login_attempts": "3", "sec_protocol_error_further_action": "(DROP,3)",
        "sec_protocol_error_trace_action": "LOG", "sec_return_server_release_banner": "FALSE",
        "remote_login_passwordfile": "NONE", "remote_listener": "", "resource_limit": "TRUE",
        "remote_os_authent": "FALSE", "sec_case_sensitive_logon": "TRUE",
    }
    base.update(overrides)
    return "\n".join(f"{k}|{v}" for k, v in base.items())


def _profiles(**overrides):
    base = {
        "FAILED_LOGIN_ATTEMPTS": "5", "PASSWORD_LOCK_TIME": "1", "PASSWORD_LIFE_TIME": "365",
        "PASSWORD_GRACE_TIME": "0", "PASSWORD_REUSE_MAX": "UNLIMITED",
        "PASSWORD_VERIFY_FUNCTION": "ORA12C_VERIFY_FUNCTION", "PASSWORD_ROLLOVER_TIME": "0",
        "INACTIVE_ACCOUNT_TIME": "120",
    }
    base.update(overrides)
    return "\n".join(f"DEFAULT|{k}|{v}" for k, v in base.items())


def _net(**sqlnet):
    settings = {
        "SQLNET.ALLOWED_LOGON_VERSION_CLIENT": "12a", "SQLNET.ALLOWED_LOGON_VERSION_SERVER": "12a",
        "SQLNET.ENCRYPTION_CLIENT": "required", "SQLNET.ENCRYPTION_SERVER": "required",
        "SQLNET.ENCRYPTION_TYPES_CLIENT": "AES256", "SQLNET.ENCRYPTION_TYPES_SERVER": "AES256",
        "SQLNET.CRYPTO_CHECKSUM_CLIENT": "required", "SQLNET.CRYPTO_CHECKSUM_SERVER": "required",
        "SSL_CERT_REVOCATION": "required",
    }
    settings.update(sqlnet)
    lines = [f"{k} = {v}" for k, v in settings.items()]
    return f"{SQ}\n" + "\n".join(lines) + f"\n{LI}\n"


def _policies(**overrides):
    rows = [
        "CIS_SYS|ALTER SYSTEM|SYSTEM PRIVILEGE|-|-",
        "CIS_SYS|CREATE USER|SYSTEM PRIVILEGE|-|-",
        "CIS_LOGON|LOGON|STANDARD ACTION|-|-",
        "CIS_LOGON|LOGOFF|STANDARD ACTION|-|-",
        "CIS_EXPORT|EXPORT|DATAPUMP ACTION|-|-",
        "CIS_ALL|ALL|STANDARD ACTION|-|-",
    ]
    for name in R.CRITICAL_PACKAGES:
        rows.append(f"CIS_PKG|EXECUTE|OBJECT ACTION|SYS|{name}")
    rows.extend(overrides.get("rows", []))
    return "\n".join(rows)


def _enabled():
    rows = [f"{p}|BY USER|ALL USERS|YES|YES" for p in ("CIS_SYS", "CIS_LOGON", "CIS_PKG", "CIS_EXPORT")]
    rows += [f"CIS_ALL|BY USER|{entity}|YES|YES" for entity in R.AUDIT_ENTITIES]
    return "\n".join(rows)


def _good_dump(**overrides):
    sections = dict(
        ORA_VERSION="Oracle Database 19c Enterprise Edition Release 19.0.0.0.0 - Production",
        ORA_PARAMS=_params(),
        ORA_PROFILES=_profiles(),
        ORA_NET=_net(),
        ORA_EXTPROC="###FILE:/u01/app/oracle/product/19.0.0/dbhome_1/hs/admin/extproc.ora\n# EXTPROC_DLLS is not set\nEND",
        ORA_USERS="SYS|OPEN|DEFAULT|PASSWORD|-|Y\nSYSTEM|OPEN|DEFAULT|PASSWORD|-|Y\n"
                  "APP|OPEN|DEFAULT|PASSWORD|USERS|N",
        ORA_PRIVS="SYS|ALTER SYSTEM|YES\nSYS|CREATE USER|YES\nSYSTEM|CREATE USER|NO",
        ORA_ROLE_PRIVS="SYS|DBA|YES\nSYSTEM|DBA|NO",
        ORA_ROLES_INFO="DBA|Y\nSELECT_CATALOG_ROLE|Y\nEXECUTE_CATALOG_ROLE|Y",
        ORA_DEFPWD="",
        ORA_PASSWORD_VERSIONS="SYS|12C\nSYSTEM|12C\nAPP|12C",
        ORA_PWFILE_INFO="1|12.2",
        ORA_PWFILE_USERS="1|SYS|TRUE|TRUE\n1|SYSTEM|FALSE|FALSE",
        ORA_DB_LINKS="",
        ORA_AUDIT_POLICIES=_policies(),
        ORA_AUDIT_ENABLED=_enabled(),
        ORA_TAB_PRIVS="",
        ORA_DIRECTORIES="SYS|DATA_PUMP_DIR|/u01/app/oracle/admin/ORCL/dpdump",
        ORA_PROXIES="",
        ORA_UNDERSCORE="",
        ORA_DEFAULT_ACCOUNTS="ANONYMOUS|LOCKED\nDBSNMP|EXPIRED & LOCKED",
        ORA_SYSDBA="SYS|TRUE|TRUE\nSYSTEM|FALSE|FALSE",
        ORA_TBS="SYSTEM|YES\nAPP|YES",
        ORA_WALLET="AUTOLOGIN",
        ORA_LISTENER="Service \"LISTENER\" has 1 instance(s).",
        ORA_FILES="/u01/app/oracle/product/19.0.0/dbhome_1|750|oracle|oinstall",
        ORA_PROC="oracle|/u01/app/oracle/product/19.0.0/dbhome_1/bin/oracle",
        ORA_ACCOUNT="umask=0022\nhome=/home/oracle\nshell=/bin/bash",
        ORA_DATA_FILES="/u01/app/oracle/oradata/ORCL/system01.dbf|640|oracle|oinstall",
    )
    sections.update(overrides)
    return assemble(sections)


def _findings(dump, edition="19c"):
    report = evaluate(dump, R.build_rules(edition), R.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


# ── the rule set against the documents ────────────────────────────────────

def test_the_rule_sets_have_the_documents_control_counts():
    assert len(R.build_rules("19c")) == 92
    assert len(R.build_rules("23ai")) == 94
    assert len(R.build_rules("26ai")) == 94


def test_the_19c_set_keeps_the_documents_numbering():
    sections = [r.section for r in R.build_rules("19c")]
    assert sections[:3] == ["1.1", "2.1.1", "2.1.2"]
    assert sections[-1] == "6.8.4"
    assert "2.3.15" in sections and "5.1.5" in sections
    assert "6.3.1" in sections


def test_the_23ai_set_drops_the_19c_only_controls_and_adds_its_own():
    sections = {r.section for r in R.build_rules("23ai")}
    assert "2.3.15" not in sections and "5.1.1" not in sections
    assert {"2.2.12", "5.1", "5.2", "5.3", "5.4", "5.5", "6.2.22", "6.4.1"} <= sections


def test_a_control_keeps_the_documents_designation():
    manual = {r.section for r in R.build_rules("19c") if r.manual}
    assert manual == {"1.1", "2.3.4", "3.6", "4.3", "6.5.1", "6.6.1", "6.7.1",
                      "6.8.1", "6.8.2", "6.8.3", "6.8.4", "2.2.9"}


# ── scoring ───────────────────────────────────────────────────────────────

def test_a_compliant_server_passes_every_automatic_check():
    findings = _findings(_good_dump())
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, failed


@pytest.mark.parametrize("setting,value,rule", [
    ("sec_max_failed_login_attempts", "10", "ORA-PARAM-SEC-MAX-FAILED-LOGIN-ATTEMPTS"),
    ("resource_limit", "FALSE", "ORA-PARAM-RESOURCE-LIMIT"),
    ("remote_listener", "LISTENER_REMOTE", "ORA-PARAM-REMOTE-LISTENER"),
    ("remote_login_passwordfile", "EXCLUSIVE", "ORA-PARAM-REMOTE-LOGIN-PASSWORDFILE"),
    ("sec_return_server_release_banner", "TRUE", "ORA-PARAM-SEC-RETURN-SERVER-RELEASE-BANNER"),
    ("background_core_dump", "FULL", "ORA-PARAM-BACKGROUND-CORE-DUMP"),
])
def test_a_weak_parameter_fails_its_check(setting, value, rule):
    findings = _findings(_good_dump(ORA_PARAMS=_params(**{setting: value})))
    assert findings[rule]["compliant"] is False


@pytest.mark.parametrize("resource,value,rule", [
    ("FAILED_LOGIN_ATTEMPTS", "10", "ORA-3.1"),
    ("PASSWORD_LOCK_TIME", "0", "ORA-3.2"),
    ("PASSWORD_LIFE_TIME", "UNLIMITED", "ORA-3.3"),
    ("PASSWORD_REUSE_MAX", "5", "ORA-3.4"),
    ("PASSWORD_VERIFY_FUNCTION", "NULL", "ORA-3.5"),
    ("PASSWORD_ROLLOVER_TIME", "3", "ORA-3.7"),
    ("INACTIVE_ACCOUNT_TIME", "180", "ORA-3.8"),
])
def test_a_weak_profile_limit_fails_its_check(resource, value, rule):
    findings = _findings(_good_dump(ORA_PROFILES=_profiles(**{resource: value})))
    assert findings[rule]["compliant"] is False


def test_a_plaintext_network_is_flagged():
    dump = _good_dump(ORA_NET=_net(**{"SQLNET.ENCRYPTION_SERVER": "accepted"}))
    assert _findings(dump)["ORA-2.2.7"]["compliant"] is False


def test_extproc_in_the_listener_is_flagged():
    dump = _good_dump(ORA_NET=f"{SQ}\n{LI}\nSID_LIST_LISTENER =\n  (SID_DESC = (PROGRAM = extproc))\n")
    assert _findings(dump)["ORA-2.1.1"]["compliant"] is False


def test_a_default_password_is_flagged():
    assert _findings(_good_dump(ORA_DEFPWD="SCOTT"))["ORA-4.1"]["compliant"] is False


def test_a_custom_maintained_account_is_flagged():
    users = "SYS|OPEN|DEFAULT|PASSWORD|-|Y\nSYSTEM|OPEN|DEFAULT|PASSWORD|-|Y\nCUSTOM|OPEN|DEFAULT|PASSWORD|-|Y"
    assert _findings(_good_dump(ORA_USERS=users))["ORA-4.2"]["compliant"] is False


def test_an_old_password_version_is_flagged():
    versions = "SYS|12C\nSYSTEM|12C\nAPP|10G 12C"
    assert _findings(_good_dump(ORA_PASSWORD_VERSIONS=versions))["ORA-4.4"]["compliant"] is False


def test_a_public_database_link_is_flagged():
    assert _findings(_good_dump(ORA_DB_LINKS="PUBLIC|REMOTE|db.example.com|NO"))["ORA-4.7"]["compliant"] is False


def test_dba_on_an_application_account_is_flagged():
    roles = "SYS|DBA|YES\nSYSTEM|DBA|NO\nAPP|DBA|NO"
    assert _findings(_good_dump(ORA_ROLE_PRIVS=roles))["ORA-ROLE-DBA"]["compliant"] is False


def test_an_any_privilege_on_an_application_account_is_flagged():
    privs = "SYS|ALTER SYSTEM|YES\nSYS|CREATE USER|YES\nAPP|SELECT ANY TABLE|NO"
    assert _findings(_good_dump(ORA_PRIVS=privs))["ORA-6.1.1"]["compliant"] is False


def test_admin_option_on_an_application_account_is_flagged():
    privs = "SYS|ALTER SYSTEM|YES\nSYS|CREATE USER|YES\nAPP|CREATE USER|YES"
    assert _findings(_good_dump(ORA_PRIVS=privs))["ORA-6.1.2"]["compliant"] is False


def test_any_system_privilege_on_an_application_account_is_flagged():
    privs = "SYS|ALTER SYSTEM|YES\nSYS|CREATE USER|YES\nAPP|CREATE SESSION|NO"
    assert _findings(_good_dump(ORA_PRIVS=privs))["ORA-6.1.11"]["compliant"] is False


def test_all_on_a_sensitive_table_is_flagged():
    grants = "APP|SYS|USER$|ALL"
    assert _findings(_good_dump(ORA_TAB_PRIVS=grants))["ORA-SENSITIVE-TABLES"]["compliant"] is False


def test_missing_logon_auditing_is_flagged():
    enabled = "\n".join(row for row in _enabled().splitlines() if "CIS_LOGON" not in row)
    assert _findings(_good_dump(ORA_AUDIT_ENABLED=enabled))["ORA-AUDIT-LOGON-LOGOFF"]["compliant"] is False


def test_an_unaudited_system_privilege_is_flagged():
    policies = "\n".join(row for row in _policies().splitlines() if "CREATE USER" not in row)
    assert _findings(_good_dump(ORA_AUDIT_POLICIES=policies))["ORA-AUDIT-SYSTEM-ACTIONS"]["compliant"] is False


def test_a_manual_control_is_reported_for_review():
    findings = _findings(_good_dump())
    assert findings["ORA-1.1"]["manual"] is True
    assert findings["ORA-2.2.9"]["manual"] is True


def test_a_missing_section_is_not_scored_as_compliant():
    findings = _findings(_good_dump(ORA_PROFILES=""))
    assert findings["ORA-3.1"]["error"] is True


# ── the version gate ──────────────────────────────────────────────────────

def test_a_missing_client_is_named():
    with pytest.raises(ValueError, match="sqlplus"):
        R.rules_for(assemble({"ORA_VERSION": "NO_SQLPLUS"}))


def test_a_supported_release_builds_its_own_document():
    assert len(R.rules_for(assemble({"ORA_VERSION": "Oracle Database 11g Enterprise Edition Release 11.2.0.4.0"}))) == 159
    assert len(R.rules_for(assemble({"ORA_VERSION": "Oracle Database 12c Enterprise Edition Release 12.1.0.2.0"}))) == 113
    assert len(R.rules_for(assemble({"ORA_VERSION": "Oracle Database 18c Enterprise Edition Release 18.0.0.0.0"}))) == 115
    assert len(R.rules_for(assemble({"ORA_VERSION": "Oracle Database 19c Enterprise Edition Release 19.0.0.0.0"}))) == 92
    assert len(R.rules_for(assemble({"ORA_VERSION": "Oracle Database 23ai Enterprise Edition Release 23.0.0.0.0"}))) == 94
    assert len(R.rules_for(assemble({"ORA_VERSION": "Oracle Database 26ai Enterprise Edition Release 26.0.0.0.0"}))) == 94


def test_the_12c_and_18c_documents_keep_their_own_numbering():
    twelve = {r.section for r in R.rules_for(assemble({"ORA_VERSION": "Oracle Database 12c Release 12.1.0.2.0"}))}
    eighteen = {r.section for r in R.rules_for(assemble({"ORA_VERSION": "Oracle Database 18c Release 18.0.0.0.0"}))}
    assert {"2.2.4", "5.3.1", "6.1.14"} <= twelve and "2.2.17" in twelve
    # Both documents carry PDB_OS_CREDENTIAL; the 18c one numbers the instance
    # parameters from 2.3.
    assert "2.2.17" in eighteen and {"2.3.1", "2.3.2", "3.9"} <= eighteen
    # 5.1.1.x names the package families in both documents.
    assert {"5.1.1.1", "5.1.1.7", "5.1.3.3"} <= eighteen and "5.1.1.7" not in twelve


def test_a_session_names_the_document_of_the_hosts_release():
    assert R.benchmark_for(assemble({"ORA_VERSION": "Oracle Database 18c Release 18.0.0.0.0"})) == (
        "CIS Oracle Database 18c Benchmark v1.1.0")
    assert R.benchmark_for(assemble({"ORA_VERSION": "Oracle Database 12c Release 12.1.0.2.0"})) == (
        "CIS Oracle Database 12c Benchmark v3.0.0")


def test_the_11g_document_keeps_its_own_numbering():
    rules = R.rules_for(assemble({"ORA_VERSION": "Oracle Database 11g Release 11.2.0.4.0"}))
    sections = {r.section for r in rules}
    assert {"1.1.1", "1.2.7", "2.1.4", "2.20", "4.1.1", "4.2.15", "4.5.7", "5.28"} <= sections
    assert "6.1.1" not in sections  # the 11g document has no section 6
    assert len([r for r in rules if r.section.startswith("1.1.")]) == 27


def test_an_old_release_is_refused():
    with pytest.raises(ValueError, match="11g, 12c, 18c, 19c"):
        R.rules_for(assemble({"ORA_VERSION": "Oracle Database 10g Enterprise Edition Release 10.2.0.5.0"}))


# ── the connector ─────────────────────────────────────────────────────────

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


# ── hardening ─────────────────────────────────────────────────────────────

def test_every_rule_has_a_hardening_state():
    from app.modules.oracle.hardening import TEMPLATES

    for rule in R.all_rules():
        assert rule.id in TEMPLATES.templates, rule.id


def test_a_manual_rule_is_fixed_only_when_the_fix_can_verify_itself():
    """The audit reports these controls for review, so its rule never scores them: a fix
    on one has to print PASS/FAIL from the database itself, not wait for the re-audit."""
    from app.modules.oracle.hardening import TEMPLATES

    for rule in R.all_rules():
        if not rule.manual:
            continue
        template = TEMPLATES.get(rule.id)
        if template.manual_only:
            continue
        assert not template.verify_by_reaudit, rule.id
        joined = "\n".join(template.verify_statements)
        assert "PASS" in joined and "FAIL" in joined, rule.id


def test_every_fix_verifies_with_a_pass_or_fail_signal():
    from app.modules.oracle.hardening import TEMPLATES

    for template in TEMPLATES.templates.values():
        if template.manual_only:
            continue
        if template.verify_by_reaudit:
            continue
        joined = "\n".join(template.verify_statements)
        assert "PASS" in joined and "FAIL" in joined, template.check_id


def test_every_fix_belongs_to_a_control_the_document_carries():
    from app.modules.oracle.hardening import TEMPLATES

    ids = {rule.id for rule in R.all_rules()}
    assert not set(TEMPLATES.templates) - ids


def test_the_operator_supplies_the_name_and_the_fix_uses_it():
    from app.modules.oracle.hardening import TEMPLATES

    assert TEMPLATES.statements("ORA-PRIV-ALTER-SYSTEM", {"GRANTEE": "APP_USER"}) == [
        "SQL:REVOKE ALTER SYSTEM FROM APP_USER"]
    assert TEMPLATES.statements("ORA-6.1.3", {"GRANTEE": "REPORTING"}) == [
        "SQL:REVOKE EXP_FULL_DATABASE FROM REPORTING",
        "SQL:REVOKE IMP_FULL_DATABASE FROM REPORTING",
    ]


def test_a_name_that_could_leave_the_identifier_position_is_refused():
    from app.modules.benchmark.templates import ParameterSecurityError
    from app.modules.oracle.hardening import TEMPLATES

    for bad in ("APP; DROP USER SYS", "APP USER", "'APP'", "APP--"):
        with pytest.raises(ParameterSecurityError):
            TEMPLATES.statements("ORA-PRIV-ALTER-SYSTEM", {"GRANTEE": bad})
    # An empty name is not a name: the run refuses it before anything is rendered.
    assert TEMPLATES.missing("ORA-PRIV-ALTER-SYSTEM", {"GRANTEE": ""}) == ["GRANTEE"]


def test_a_fix_that_needs_the_operators_decision_asks_for_it():
    from app.modules.oracle.hardening import TEMPLATES

    # No default: the product never picks the account, the grantee or the password.
    for check_id in ("ORA-4.1", "ORA-6.1.1", "ORA-DEFAULT-PW-SYSTEM"):
        for meta in TEMPLATES.params_for(check_id):
            assert meta.default is None, (check_id, meta.name)
    assert TEMPLATES.missing("ORA-DEFAULT-PW-SYSTEM", {}) == ["NEW_PASSWORD"]


def test_the_default_password_fix_quotes_the_password_it_is_given():
    from app.modules.oracle.hardening import TEMPLATES

    assert TEMPLATES.statements("ORA-DEFAULT-PW-SYSTEM",
                                {"NEW_PASSWORD": "A-strong passphrase!"}) == [
        'SQL:ALTER USER SYSTEM IDENTIFIED BY "A-strong passphrase!"']
