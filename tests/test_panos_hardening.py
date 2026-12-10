"""A PAN-OS fix writes the configuration the audit reads.

Every scored control that has a fix is checked the same way: a firewall
configuration that fails the control, the fix's own `set` block applied to it,
and the rule re-run. The fix has to turn the control from failing to passing on
its own, which is the property the hardening run relies on when it reports a
control as fixed.

The configuration is in `set` format, the form `show config running` prints once
the CLI is switched to it, and it is split the way the collector splits it, so
the test exercises the real slicing as well as the real rules.
"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble
from app.modules.panos import collect as C
from app.modules.panos import rules as R
from app.modules.panos.hardening import NOT_A_SETTING, TEMPLATES

# One firewall that fails each control a fix is written for. The objects carry
# the names the parameters below pass in.
FIREWALL = """
set network profiles interface-management-profile MGMT ssh yes
set network profiles interface-management-profile MGMT http yes
set network profiles interface-management-profile MGMT telnet yes
set mgt-config password-profile OLD minimum-length 8
set shared authentication-profile LDAP-PROFILE lockout failed-attempts 0
set shared profiles virus strict decoders ftp action alert
set shared profiles spyware strict rules simple-critical severity critical
set shared profiles spyware strict rules simple-critical action alert
set shared profiles vulnerability strict rules simple-critical severity critical
set shared profiles vulnerability strict rules simple-critical action alert
set shared profiles url-filtering strict malware action allow
set network profiles zone-protection-profile PROTECT flood tcp-syn alert yes
set rulebase security rules allow-web action allow
set rulebase security rules allow-web application any
set rulebase security rules allow-web service any
"""

PARAMS = {
    "BANNER": "Authorized access only. All activity is logged.",
    "MGMT_PREFIX": "10.10.0.0/24", "MGMT_PROFILE": "MGMT", "PASSWORD_PROFILE": "OLD",
    "AUTH_PROFILE": "LDAP-PROFILE", "FAILED_ATTEMPTS": "5", "LOCKOUT_MINUTES": "30",
    "HA_PEER": "10.0.0.2", "SYSLOG_SERVER": "10.0.0.20", "ZONE_PROFILE": "PROTECT",
    "SNMP_USER": "monitor",
    "VIRUS_PROFILE": "strict", "SPYWARE_PROFILE": "strict", "VULN_PROFILE": "strict",
    "URL_PROFILE": "strict", "RULE_NAME": "allow-web", "APPLICATION": "web-browsing",
    "NTP_SERVER_1": "10.0.0.30", "NTP_SERVER_2": "10.0.0.31", "CONFIRM": "yes",
}


def _apply(config: str, statements):
    """The configuration after the statements: a set replaces the leaf it names, a
    delete removes the entry, and a commit changes nothing in the file."""
    lines = [line for line in config.splitlines() if line.strip()]
    for statement in statements:
        for command in statement.splitlines():
            tokens = command.split()
            if not tokens or tokens[0] == "commit":
                continue
            if tokens[0] == "delete":
                # `delete <path>` removes the `set <path> ...` lines that hold it.
                path = tokens[1:]
                lines = [line for line in lines
                         if line.split()[:1] != ["set"] or line.split()[1:1 + len(path)] != path]
                continue
            # The same path with a different value is the setting being replaced.
            path, width = tokens[:-1], len(tokens)
            lines = [line for line in lines
                     if not (line.split()[:len(path)] == path and len(line.split()) == width)]
            lines.append(command)
    return "\n".join(lines)


def _dump(config: str, version: str = "10.2.4") -> str:
    out = {"PANOS_VERSION": f"sw-version: {version}"}
    for name, prefixes in C.SECTIONS.items():
        out[name] = C.slice_config(config, prefixes)
    return assemble(out)


def _fixable():
    return {rule.id: rule for rule in R.all_rules()
            if rule.id in TEMPLATES.templates
            and not TEMPLATES.templates[rule.id].manual_only}


def test_every_scored_control_the_firewall_decides_has_a_fix():
    """What stays manual is what a `set` line cannot decide, and the module says
    which controls those are and why."""
    for rule in R.all_rules():
        if rule.manual or rule.id in NOT_A_SETTING:
            continue
        template = TEMPLATES.get(rule.id)
        assert template is not None, rule.id
        assert not template.manual_only, rule.id


def test_the_controls_left_without_a_fix_are_the_documented_ones():
    """The list can only shrink: a control that gains a fix leaves it, and a
    control that loses one fails here."""
    gaps = {rule.id for rule in R.all_rules()
            if not rule.manual and TEMPLATES.get(rule.id).manual_only}
    assert gaps == set(NOT_A_SETTING)


def test_every_fix_is_a_committed_configuration_block():
    for check_id, template in TEMPLATES.templates.items():
        if template.manual_only:
            continue
        assert len(template.statements) == 1, check_id
        lines = template.statements[0].splitlines()
        assert lines[-1] == "commit", check_id
        assert all(line.startswith(("set ", "delete ")) for line in lines[:-1]), check_id


@pytest.mark.parametrize("check_id", sorted(_fixable()))
def test_a_fix_turns_the_control_it_names_from_failing_to_passing(check_id):
    rule = _fixable()[check_id]
    before = _dump(FIREWALL)
    assert rule.check_fn(before) is False, f"{check_id} does not fail on the sample firewall"

    statements = TEMPLATES.statements(check_id, PARAMS)
    after = _dump(_apply(FIREWALL, statements))
    assert rule.check_fn(after) is True, f"{check_id} still fails after its own fix"


def test_a_fix_that_needs_a_name_refuses_a_value_that_would_split_the_command():
    assert TEMPLATES.validate("PANOS-1.2.2", {"MGMT_PROFILE": "MGMT PROFILE"})
    assert TEMPLATES.validate("PANOS-1.2.2", {"MGMT_PROFILE": "MGMT"}) is None
    # A peer address that is not an address cannot become one.
    assert TEMPLATES.validate("PANOS-3.1", {"HA_PEER": "not an address"})
    assert TEMPLATES.validate("PANOS-3.1", {"HA_PEER": "10.0.0.2"}) is None


def test_a_change_that_can_take_the_firewall_out_of_service_says_so():
    assert TEMPLATES.get("PANOS-3.1").warning
    assert "CONFIRM" in TEMPLATES.get("PANOS-3.1").parameters
    for check_id in ("PANOS-1.2.2", "PANOS-1.2.4", "PANOS-1.3.10", "PANOS-5.3", "PANOS-7.2"):
        assert TEMPLATES.get(check_id).warning, check_id


# ── the audits that could not read the firewall ──────────────────────────────

def test_snmp_traps_are_read_as_pan_os_writes_them():
    """The profile type is `snmp-trap` and the version is the value `v3`; the two
    never appear joined as "snmpv3"."""
    configured = _dump("set shared server-profile snmp-trap TRAPS server TRAP-1 "
                       "address 10.0.0.5\nset shared server-profile snmp-trap TRAPS "
                       "server TRAP-1 version v3")
    assert R._snmp_traps(configured) is True
    # v2c traps are not the control.
    v2 = _dump("set shared server-profile snmp-trap TRAPS server TRAP-1 "
               "address 10.0.0.5\nset shared server-profile snmp-trap TRAPS "
               "server TRAP-1 version v2c")
    assert R._snmp_traps(v2) is False


def test_a_spyware_rule_is_read_from_its_two_leaves():
    """`severity` and `action` are two leaves of the same rule entry, so the running
    configuration prints them on two lines. Reading them only when they were
    adjacent passed every profile, including one that allows everything."""
    allowed = _dump("set shared profiles spyware p rules r severity critical\n"
                    "set shared profiles spyware p rules r action allow")
    assert R._spyware_blocks(allowed) is False
    blocked = _dump("set shared profiles spyware p rules r severity critical\n"
                    "set shared profiles spyware p rules r action block\n"
                    "set shared profiles spyware p rules h severity high\n"
                    "set shared profiles spyware p rules h action reset-both")
    assert R._spyware_blocks(blocked) is True
    # A rule whose severity is `any` covers every level.
    assert R._spyware_blocks(_dump("set shared profiles spyware p rules r severity any\n"
                                   "set shared profiles spyware p rules r action block")) is True


def test_http_header_logging_is_the_logging_feature_not_header_insertion():
    inserted = _dump("set shared profiles url-filtering p http-header-insertion x-forwarded-for "
                     "enable yes")
    assert R._http_header_logging(inserted) is False
    logged = _dump("\n".join(
        f"set shared profiles url-filtering p http-header-logging {header} yes"
        for header in ("user-agent", "referer", "x-forwarded-for")))
    assert R._http_header_logging(logged) is True


def test_flood_protection_covers_every_flood_type():
    """A profile that only carries the SYN-cookie action has not tuned ICMP, UDP or
    other-IP floods."""
    syn_only = _dump("set network profiles zone-protection-profile P flood tcp-syn "
                     "action syn-cookies")
    assert R._flood_tuned(syn_only) is False
    tuned = _dump("\n".join(
        [f"set network profiles zone-protection-profile P flood {kind} enable yes"
         for kind in ("icmp", "udp", "other-ip")]))
    assert R._flood_tuned(tuned) is True


def test_a_profile_control_is_not_met_by_having_no_profile():
    """Nothing is protected by a profile that does not exist."""
    empty = _dump("")
    for check in (R._virus_reset_both, R._spyware_blocks, R._vulnerability_blocks,
                  R._spyware_sinkhole, R._http_header_logging, R._credential_enforcement,
                  R._flood_tuned):
        assert check(empty) is False, check.__name__
