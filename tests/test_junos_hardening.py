"""
The Junos fixes, judged by the audit's own rules.

Each fix is a set/delete block that ends in its own commit. Here the block is
applied to a sample ``show configuration | display set`` and the rule that
reported the finding is run again over the result: a fix that does not turn its
own control from failing to passing is a fix that does not do what it says.
"""
import pytest

from app.modules.benchmark.rules import assemble
from app.modules.junos import hardening as H
from app.modules.junos import rules as R
from app.modules.junos.hardening import TEMPLATES

BASE = """\
set interfaces lo0 unit 0 family inet address 10.255.0.1/32
set interfaces lo0 unit 0 family inet address 10.255.0.2/32
set system archival configuration transfer-on-commit
set system archival configuration archive-sites "ftp://backup@10.0.0.9/config"
set system login user admin class superuser
set system login user admin authentication ssh-rsa "ssh-rsa AAAAB3Nza admin@host"
set system ntp server 10.0.0.1 key 1
set system ntp server 10.0.0.2 key 1
set system ntp authentication-key 1 type hmac-sha2-256 value "secret"
set system services web-management https interface ge-0/0/0
set system services rest https cipher-list [ rsa-with-aes-128-cbc-sha ]
set system services ssh root-login deny
"""

SECTIONS = ("JUNOS_INTERFACES", "JUNOS_PROTOCOLS", "JUNOS_ARCHIVAL", "JUNOS_LOGIN", "JUNOS_NTP",
            "JUNOS_SERVICES", "JUNOS_SYSTEM", "JUNOS_SNMP", "JUNOS_INTERNET", "JUNOS_RADIUS")


def dump(config: str) -> str:
    """Every section carries the same configuration: a rule reads the section it
    cares about, and this way one sample can stand in for all of them."""
    return assemble({name: config for name in SECTIONS})


def rule(check_id: str):
    return next(r for r in R.all_rules() if r.id == check_id)


def apply(config: str, block: str) -> str:
    """The configuration after the block: a set replaces the leaf it names and a
    delete removes the node it names, with everything below it."""
    lines = [line for line in config.splitlines() if line.strip()]
    for command in block.splitlines():
        tokens = command.split()
        if not tokens or tokens[0] == "commit":
            continue
        if tokens[0] == "delete":
            path = tokens[1:]
            lines = [line for line in lines if line.split()[1:1 + len(path)] != path]
            continue
        # A set replaces the leaf it names: the path is everything before the value,
        # and a bracketed list is one value however many words it holds.
        prefix = tokens[:tokens.index("[")] if "[" in tokens else tokens[:-1]
        lines = [line for line in lines
                 if not (line.split()[:len(prefix)] == prefix and len(line.split()) > len(prefix))]
        lines.append(command)
    return "\n".join(lines)


CASES = {
    "JUNOS-3.9": ({"LOOPBACK_ADDR": "10.255.0.1"}, ""),
    "JUNOS-4.6.1": ({"BFD_PATH": "protocols bgp group EBGP neighbor 10.0.0.1",
                     "BFD_KEYCHAIN": "BFD-KEYS", "BFD_ALGORITHM": "hmac-sha-256"},
                    "set protocols bgp group EBGP neighbor 10.0.0.1 "
                    "bfd-liveness-detection minimum-interval 300\n"),
    "JUNOS-4.6.2": ({"BFD_PATH": "protocols bgp group EBGP neighbor 10.0.0.2"},
                    "set protocols bgp group EBGP neighbor 10.0.0.2 "
                    "bfd-liveness-detection authentication loose-check\n"),
    "JUNOS-6.2.3": ({"PLAIN_ARCHIVE_SITE": "ftp://backup@10.0.0.9/config"}, ""),
    "JUNOS-6.6.6": ({"LOGIN_USER": "admin", "LOGIN_CLASS": "admins"}, ""),
    "JUNOS-6.6.7": ({"LOGIN_USER": "admin", "LOGIN_CLASS": "admins"}, ""),
    "JUNOS-6.6.13": ({"LOGIN_USER": "admin"}, ""),
    "JUNOS-6.7.6": ({"NTP_SERVER_1": "10.0.0.2", "NTP_KEY_ID": 2}, ""),
    "JUNOS-6.10.2.7": ({"MGMT_INTERFACE": "fxp0"}, ""),
    "JUNOS-6.10.5.6": ({}, ""),
    "JUNOS-6.14": ({}, ""),
}


@pytest.mark.parametrize("check_id", sorted(CASES))
def test_a_fix_turns_the_control_it_names_from_failing_to_passing(check_id):
    params, extra = CASES[check_id]
    config = BASE + extra
    r = rule(check_id)
    assert r.check_fn(dump(config)) is False, f"{check_id} does not fail on the sample"
    statements = TEMPLATES.statements(check_id, params)
    after = config
    for statement in statements:
        after = apply(after, statement)
    assert r.check_fn(dump(after)) is True, f"{check_id} still fails after its own fix"


@pytest.mark.parametrize("check_id", sorted(CASES))
def test_every_fix_is_a_committed_configuration_block(check_id):
    template = TEMPLATES.get(check_id)
    assert template.statements, check_id
    assert all(s.strip().splitlines()[-1].strip() == "commit" for s in template.statements), check_id
    assert template.verify_by_reaudit and not template.verify_statements, check_id
    assert template.warning, check_id


def test_the_loopback_fix_keeps_the_address_it_is_given():
    after = apply(BASE, TEMPLATES.statements("JUNOS-3.9", {"LOOPBACK_ADDR": "10.255.0.1"})[0])
    assert "set interfaces lo0 unit 0 family inet address 10.255.0.1/32" in after
    assert "10.255.0.2/32" not in after


def test_the_archive_fix_removes_only_the_site_it_names():
    after = apply(BASE, TEMPLATES.statements(
        "JUNOS-6.2.3", {"PLAIN_ARCHIVE_SITE": "ftp://backup@10.0.0.9/config"})[0])
    assert "ftp://" not in after and "transfer-on-commit" in after


def test_the_cipher_fix_names_only_suite_b_ciphers():
    block = TEMPLATES.statements("JUNOS-6.10.5.6", {})[0]
    listed = block.split("[", 1)[1].split("]", 1)[0].split()
    assert listed and all("aes-128-gcm" in c or "aes-256-gcm" in c for c in listed)


def test_the_encryption_fix_says_the_key_comes_first():
    template = TEMPLATES.get("JUNOS-6.14")
    assert "request system set-encryption-key" in template.warning
    assert "set system encrypt-configuration-files" in template.statements[0]


def test_the_scored_controls_left_without_a_fix_are_the_documented_ones():
    gaps = {r.id for r in R.all_rules() if not r.manual and not TEMPLATES.has_fix(r.id)}
    assert gaps == set(H.NOT_A_SETTING)


def test_the_operator_names_the_object_a_fix_changes():
    assert TEMPLATES.missing("JUNOS-4.6.1", {}) == ["BFD_PATH", "BFD_KEYCHAIN"]
    assert TEMPLATES.missing("JUNOS-6.10.2.7", {}) == ["MGMT_INTERFACE"]
    assert TEMPLATES.missing("JUNOS-6.7.6", {}) == ["NTP_SERVER_1"]
    # a value that is not a management interface is refused before it reaches the device
    with pytest.raises(Exception):
        TEMPLATES.statements("JUNOS-6.10.2.7", {"MGMT_INTERFACE": "ge-0/0/0"})
