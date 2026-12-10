"""The Group Policy security template: which value a control writes, and where.

On a domain controller the account policy and the user rights are owned by a
GPO, so the fix is a line in the GPO's GptTmpl.inf. The value is not a guess -
the CIS inventory states it - so these tests check the lookup against the
inventory, and that the generated PowerShell carries the right section, key and
value with the GPO name left as a placeholder for the run form.
"""
from app.modules.active_directory import gpo


def test_an_account_policy_control_lands_in_the_system_access_section():
    section, key, value = gpo.template_for("1.1.4")
    assert section == "System Access"
    assert key == "MinimumPasswordLength"
    assert value == "14"


def test_a_user_right_control_lands_in_the_privilege_rights_section():
    section, key, _value = gpo.template_for("2.2.1")
    assert section == "Privilege Rights"
    assert key == "SeTrustedCredManAccessPrivilege"


def test_a_right_no_one_holds_writes_an_empty_value():
    _section, _key, value = gpo.template_for("2.2.4")
    assert value == "''"


def test_named_principals_are_resolved_on_the_controller():
    _section, _key, value = gpo.template_for("2.2.2")
    assert "(S 'Administrators')" in value
    assert "ForEach-Object { '*' + $_ }" in value


def test_a_virtual_account_is_written_as_its_well_known_sid():
    value = gpo._sid_expression(("Guests", "Local account"))
    assert "'S-1-5-113'" in value
    assert "(S 'Guests')" in value


def test_a_control_with_no_inventory_entry_is_not_invented():
    assert gpo.template_for("2.3.10.6") is None


def test_the_fix_leaves_the_gpo_name_for_the_run_form():
    script = gpo.set_value("{GPO_NAME}", "System Access", "MinimumPasswordLength", "14")
    assert "{GPO_NAME}" in script
    assert "GptTmpl.inf" in script
    assert "$o.Add('MinimumPasswordLength = ' + $v)" in script
    assert "Set-Content" in script


def test_the_check_reads_the_line_back():
    script = gpo.check_value("{GPO_NAME}", "Privilege Rights", "SeTcbPrivilege", "''")
    assert "{GPO_NAME}" in script
    assert "if ($cur -eq $v) { 'PASS' } else { 'FAIL' }" in script


def test_the_file_is_written_as_utf16():
    """GptTmpl.inf is UTF-16; written as anything else the policy engine ignores it."""
    assert "-Encoding Unicode" in gpo.set_value("G", "System Access", "K", "1")
    assert "-Encoding Unicode" in gpo.check_value("G", "System Access", "K", "1")
