"""
FortiGate CIS catalogue + evaluation tests (no DB required).

Covers:
  - the catalogue carries every CIS benchmark item of the 7.0.x document,
  - every control has a valid scope and unique id / CIS section,
  - cis_map stays 1:1 with the catalogue for each edition,
  - auto-remediation templates map to real Automated controls with valid params,
  - the "show omits defaults" evaluation idioms behave correctly.
"""

import re

import pytest

from app.modules.fortinet.audit.rules import (
    EDITIONS,
    FortiGateRule,
    controls_for_edition,
    edition_label,
    get_fortinet_controls,
    get_unique_commands,
    parse_release,
    resolve_edition,
)
from app.modules.fortinet.audit.ssh_client import SCOPE_GLOBAL, SCOPE_VDOM, SCOPE_VDOM_ROOT
from app.modules.fortinet.audit.cis_map import CIS_BENCHMARK_SECTIONS, CIS_BENCHMARK_SECTIONS_74
from app.modules.fortinet.audit.service import FortinetAuditService as Svc
from app.modules.fortinet.hardening.command_templates import FORTIGATE_COMMAND_TEMPLATES
from app.modules.fortinet.hardening.command_parser import FortiGateRemediationParser as Parser
from app.modules.fortinet.hardening.parameter_metadata import (
    FORTIGATE_CHECK_PARAMETER_MAP,
    FORTIGATE_PARAMETER_REGISTRY,
)

CONTROLS = get_fortinet_controls()
BY_ID = {c.id: c for c in CONTROLS}
VALID_SCOPES = {SCOPE_GLOBAL, SCOPE_VDOM, SCOPE_VDOM_ROOT}


# --------------------------------------------------------------------------
# Catalogue shape
# --------------------------------------------------------------------------
# The 7.0.x document has 56 sections; 3.1 and 3.3 (FG-POL-001/002, manual and
# VDOM-scoped) are disabled per client request, and one extra check (0.1) is
# this module's own.
def test_catalogue_covers_the_70_document():
    assert len(CONTROLS) == 55
    doc = {r["section"] for r in CIS_BENCHMARK_SECTIONS}
    assert {c.cis_id for c in CONTROLS} - doc == {"0.1"}
    assert doc - {c.cis_id for c in CONTROLS} == set()


def test_automated_manual_split():
    automated = [c for c in CONTROLS if c.cis_type == "Automated"]
    manual = [c for c in CONTROLS if c.cis_type == "Manual"]
    assert len(automated) == 28
    assert len(manual) == 27
    assert all(c.is_manual for c in manual)
    assert not any(c.is_manual for c in automated)


def test_unique_ids_and_sections():
    ids = [c.id for c in CONTROLS]
    secs = [c.cis_id for c in CONTROLS]
    assert len(set(ids)) == 55
    assert len(set(secs)) == 55


def test_every_control_has_valid_scope_and_section_name():
    for c in CONTROLS:
        assert c.scope in VALID_SCOPES, f"{c.id} bad scope {c.scope}"
        assert c.cis_section, f"{c.id} missing section name"
        assert c.rules, f"{c.id} has no rules"


def test_scope_distribution():
    from collections import Counter
    dist = Counter(c.scope for c in CONTROLS)
    assert dist[SCOPE_GLOBAL] == 33
    assert dist[SCOPE_VDOM] == 22
    assert dist[SCOPE_VDOM_ROOT] == 0


def test_cis_map_is_one_to_one_with_catalogue():
    map_secs = {r["section"] for r in CIS_BENCHMARK_SECTIONS}
    map_ids = {r["rule_id"] for r in CIS_BENCHMARK_SECTIONS}
    assert map_secs == {c.cis_id for c in CONTROLS} - {"0.1"}
    assert map_ids == set(BY_ID) - {"FG-USER-001"}


def test_the_74_map_matches_the_74_catalogue():
    edition = next(e for e in EDITIONS if e.key == "7.4")
    controls = controls_for_edition(CONTROLS, edition)
    by_sec = {c.cis_id: c for c in controls}
    assert len(controls) == 63
    assert {r["section"] for r in CIS_BENCHMARK_SECTIONS_74} == set(by_sec) - {"0.1"}
    for row in CIS_BENCHMARK_SECTIONS_74:
        assert row["rule_id"] == by_sec[row["section"]].id, row["section"]
        assert row["type"] == by_sec[row["section"]].cis_type, row["section"]


def test_the_two_documents_are_read_apart():
    """7.4 replaces the 7.0 application-control controls with a web filtering
    profile at 4.4.1 and the application controls at 4.5, and adds or renumbers fourteen."""
    seven_oh = {c.id for c in controls_for_edition(CONTROLS, EDITIONS[0])}
    seven_four = {c.id for c in controls_for_edition(CONTROLS, EDITIONS[1])}
    assert {"FG-APP-001", "FG-APP-002", "FG-APP-003", "FG-APP-004"} <= seven_oh
    assert not ({"FG-APP-001", "FG-APP-002", "FG-APP-003", "FG-APP-004"} & seven_four)
    assert {"FG-WEB-001", "FG-APP-006", "FG-APP-007", "FG-APP-008", "FG-APP-009",
            "FG-SYS-010", "FG-SNMP-003", "FG-SNMP-004", "FG-HA-007", "FG-AV-007",
            "FG-LOG-004", "FG-LOG-005"} <= seven_four
    assert seven_four - seven_oh == {"FG-WEB-001", "FG-APP-006", "FG-APP-007", "FG-APP-008",
                                     "FG-APP-009", "FG-SYS-010", "FG-SNMP-003", "FG-SNMP-004",
                                     "FG-HA-007", "FG-AV-007", "FG-FAZ-002", "FG-LOG-003",
                                     "FG-LOG-004", "FG-LOG-005"}
    assert seven_oh - seven_four == {"FG-APP-001", "FG-APP-002", "FG-APP-003", "FG-APP-004",
                                     "FG-LOG-002", "FG-FAZ-001"}


def test_a_release_selects_its_own_edition():
    assert resolve_edition(parse_release("7.0.12")).key == "7.0"
    assert resolve_edition(parse_release("7.4.4")).key == "7.4"
    assert resolve_edition(parse_release("7.2.8")).key == "7.0"
    assert resolve_edition(None).key == "7.0"          # unknown release: oldest edition
    label = edition_label(resolve_edition(parse_release("7.6.1")), parse_release("7.6.1"))
    assert "7.6" in label and "newer" in label


def test_unique_commands_are_command_scope_pairs():
    pairs = get_unique_commands(CONTROLS)
    assert all(isinstance(p, tuple) and len(p) == 2 for p in pairs)
    assert all(scope in VALID_SCOPES for _, scope in pairs)


# --------------------------------------------------------------------------
# Hardening templates ↔ catalogue ↔ params
# --------------------------------------------------------------------------
def test_templates_map_to_automated_controls():
    """A template belongs to a control of one of the editions, and only to an
    Automated one - a manual recommendation has no automatic fix."""
    every = {}
    for edition in EDITIONS:
        for c in controls_for_edition(CONTROLS, edition):
            every.setdefault(c.id, c)
    for cid in FORTIGATE_COMMAND_TEMPLATES:
        assert cid in every, f"template {cid} has no control"
        assert every[cid].cis_type == "Automated", f"template {cid} is not Automated"


def test_template_placeholders_resolve_and_are_registered():
    ph = re.compile(r"\{([A-Z_][A-Z0-9_]*)\}")
    for cid, tpl in FORTIGATE_COMMAND_TEMPLATES.items():
        used = set()
        for cmd in tpl["commands"]:
            used |= set(ph.findall(cmd))
        for p in used:
            assert p in FORTIGATE_PARAMETER_REGISTRY, f"{cid}:{p} not registered"
            assert p in FORTIGATE_CHECK_PARAMETER_MAP.get(cid, []), f"{cid}:{p} not in param map"
        # substituting defaults + dummy required values leaves no placeholders
        parsed = Parser.parse_remediation("", cid)
        params = dict(tpl["defaults"])
        for rp in tpl["required_params"]:
            params[rp] = "X"
        for c in Parser.substitute_parameters(parsed.commands, params):
            assert not ph.search(c), f"{cid} leftover placeholder in {c!r}"


# --------------------------------------------------------------------------
# Evaluation idioms (show omits defaults)
# --------------------------------------------------------------------------
def test_iface_allowaccess_excludes_cleartext():
    # FG-BL-002: parse `show system interface`; NON-COMPLIANT if any interface
    # exposes telnet/http in allowaccess.
    ctl = BY_ID["FG-BL-002"]
    clean = {r.cmd: 'config system interface\n edit "a"\n set allowaccess ping https ssh\n next\nend'
             for r in ctl.rules}
    assert Svc._evaluate_control(ctl, clean, None)["passed"] is True
    bad = {r.cmd: 'config system interface\n edit "a"\n set allowaccess https telnet\n next\nend'
           for r in ctl.rules}
    assert Svc._evaluate_control(ctl, bad, None)["passed"] is False


def test_numeric_default_admintimeout():
    # FG-BL-004: `get system global` admintimeout <= 10 (default 5 when absent).
    rule = BY_ID["FG-BL-004"].rules[0]
    assert Svc._evaluate_rule(rule, "") is True                  # default 5
    assert Svc._evaluate_rule(rule, "admintimeout : 30") is False
    assert Svc._evaluate_rule(rule, "admintimeout : 10") is True


def test_get_field_requires_explicit_enable():
    # FG-BL-090: `get system global` strong-crypto field must read enable.
    rule = BY_ID["FG-BL-090"].rules[0]
    assert Svc._evaluate_rule(rule, "") is False
    assert Svc._evaluate_rule(rule, "strong-crypto : disable") is False
    assert Svc._evaluate_rule(rule, "strong-crypto : enable") is True


def test_manual_control_excluded_from_score():
    manual = next(c for c in CONTROLS if c.is_manual)
    finding = Svc._evaluate_control(manual, {r.cmd: "" for r in manual.rules}, "root")
    assert finding["manual"] is True


# --------------------------------------------------------------------------
# Detection flow: SSH command output -> parsed value -> verdict (no presence/
# absence heuristics for definitive checks). Added with the get/diagnose rebuild.
# --------------------------------------------------------------------------
def test_no_definitive_check_uses_presence_heuristics():
    # Every non-review (definitive) control must parse a value, never just test
    # for the presence/absence of a config line.
    for c in CONTROLS:
        if c.needs_review:
            continue
        for r in c.rules:
            assert r.type not in ("regex_present", "regex_absent"), \
                f"{c.id} still uses {r.type}"


def test_all_controls_evaluate_without_crash():
    # Every control evaluates on a bare device (empty outputs) with no exception.
    outs = {}
    for c in CONTROLS:
        for r in c.rules:
            outs.setdefault(r.cmd, "")
    for c in CONTROLS:
        finding = Svc._evaluate_control(c, outs, None)
        assert set(finding) >= {"control_id", "passed", "needs_review", "evidence"}


def test_get_field_rule_types():
    eq = FortiGateRule(type="get_field_eq", cmd="x", key="strong-crypto", expected="enable")
    assert Svc._evaluate_rule(eq, "strong-crypto : enable") is True
    assert Svc._evaluate_rule(eq, "strong-crypto : disable") is False

    ne = FortiGateRule(type="get_field_ne", cmd="x", key="admin-sport", expected="443")
    assert Svc._evaluate_rule(ne, "admin-sport : 10443") is True
    assert Svc._evaluate_rule(ne, "admin-sport : 443") is False

    inn = FortiGateRule(type="get_field_in", cmd="x", key="ssl-min-proto-version",
                        expected=["tlsv1-2", "tlsv1-3"])
    assert Svc._evaluate_rule(inn, "ssl-min-proto-version : tlsv1-2") is True
    assert Svc._evaluate_rule(inn, "ssl-min-proto-version : tlsv1-0") is False

    ge = FortiGateRule(type="get_field_int_ge", cmd="x", key="auth-lockout-threshold",
                       expected=1, default=3)
    assert Svc._evaluate_rule(ge, "") is True                       # default 3
    assert Svc._evaluate_rule(ge, "auth-lockout-threshold : 0") is False


def test_table_rule_types():
    pol = ('config firewall policy\n edit 1\n set service "ALL"\n set logtraffic disable\n next\n'
           ' edit 2\n set service "HTTPS"\n set logtraffic all\n next\nend')
    none_all = FortiGateRule(type="table_none_match", cmd="x", key="service ALL",
                             pattern=r'set\s+service\s+"?ALL"?')
    assert Svc._evaluate_rule(none_all, pol) is False              # policy 1 violates
    any_av = FortiGateRule(type="table_any_match", cmd="x", key="av-profile",
                           pattern=r"set\s+av-profile\s+\S")
    assert Svc._evaluate_rule(any_av, pol) is False               # none apply av
    zones = 'config system zone\n edit "z1"\n set intrazone deny\n next\nend'
    all_intra = FortiGateRule(type="table_all_match", cmd="x", key="intrazone deny",
                              pattern=r"set\s+intrazone\s+deny")
    assert Svc._evaluate_rule(all_intra, zones) is True


def test_best_effort_checks_keep_review_flag():
    # 19 controls are best-effort (review_required) — their verdict isn't definitive.
    review = [c.id for c in CONTROLS if c.needs_review]
    assert "FG-BL-021" in review        # admin password — undetectable via CLI
    assert "FG-UTM-002" in review       # profile-applied — site-specific
    assert "FG-BL-080" not in review    # service ALL — definitive table parse
    assert all(BY_ID[i].needs_review for i in review)


# --------------------------------------------------------------------------
# Client-reported fixes (2026-06): FG-NET-002, FG-BL-082, FG-UTM-002/003,
# FG-APP-004 per-policy reporting, and FG-BL-040 NTP under VDOM.
# --------------------------------------------------------------------------
def test_fg_net_002_flags_wan_mgmt_services():
    # role==wan + any insecure service in allowaccess -> NON-COMPLIANT, naming the
    # interface and the exact services found.
    ctl = BY_ID["FG-NET-002"]
    bad = {r.cmd: 'config system interface\n edit "wan1"\n set allowaccess http https ssh telnet\n'
                  ' set role wan\n next\nend' for r in ctl.rules}
    f = Svc._evaluate_control(ctl, bad, None)
    assert f["passed"] is False
    assert "wan1" in f["evidence"]
    for svc in ("http", "https", "ssh", "telnet"):
        assert svc in f["evidence"]


def test_fg_net_002_compliant_when_wan_clean_or_absent():
    ctl = BY_ID["FG-NET-002"]
    clean = {r.cmd: 'config system interface\n edit "wan1"\n set allowaccess fgfm\n set role wan\n next\nend'
             for r in ctl.rules}
    assert Svc._evaluate_control(ctl, clean, None)["passed"] is True
    # No interface tagged role=wan -> nothing to expose -> compliant.
    no_wan = {r.cmd: 'config system interface\n edit "lan"\n set allowaccess https ssh\n set role lan\n next\nend'
              for r in ctl.rules}
    assert Svc._evaluate_control(ctl, no_wan, None)["passed"] is True


def test_fg_net_002_does_not_silently_pass_on_no_data():
    # The reported bug: empty/error interface output must NOT be a silent PASS.
    ctl = BY_ID["FG-NET-002"]
    for out in ("", "__ERROR__: FortiGateContextError: failed to enter global"):
        f = Svc._evaluate_control(ctl, {r.cmd: out for r in ctl.rules}, None)
        assert f["passed"] is False
        assert "unable to verify" in f["evidence"].lower()


def test_fg_net_002_ignores_ping_snmp_radius_but_flags_cleartext():
    # Per client scope: only http/https/ssh/telnet count; ping, snmp and
    # radius-acct on a WAN interface are NOT violations.
    ctl = BY_ID["FG-NET-002"]
    irrelevant = {r.cmd: 'config system interface\n edit "wan1"\n'
                         ' set allowaccess ping snmp radius-acct\n set role wan\n next\nend'
                  for r in ctl.rules}
    assert Svc._evaluate_control(ctl, irrelevant, None)["passed"] is True
    # ...but a single cleartext service alongside the ignored ones still fails,
    # and the evidence names only the offending service (not ping/snmp).
    mixed = {r.cmd: 'config system interface\n edit "wan1"\n'
                    ' set allowaccess ping snmp http\n set role wan\n next\nend'
             for r in ctl.rules}
    f = Svc._evaluate_control(ctl, mixed, None)
    assert f["passed"] is False
    assert "http" in f["evidence"]
    assert "snmp" not in f["evidence"] and "ping" not in f["evidence"]


def test_fg_bl_004_int_rule_noncompliant_evidence_renders():
    # Regression for the real-device crash: an int (get_field_int_le) rule that is
    # NON-COMPLIANT must render its expectation ("must be <= 10") without raising.
    # Previously the eager exp-dict ran map(str, <int expected>) -> TypeError.
    ctl = BY_ID["FG-BL-004"]
    out = {r.cmd: "get system global\nadmintimeout        : 30\n\nFG (global) # "
           for r in ctl.rules}
    f = Svc._evaluate_control(ctl, out, None)          # must not raise
    assert f["passed"] is False
    assert "admintimeout" in f["evidence"] and "must be <= 10" in f["evidence"]
    assert "evidence unavailable" not in f["evidence"].lower()  # not the placeholder path


def test_fg_vpn_ssl_001_matches_get_output_field_and_values():
    # `get vpn ssl settings` prints `ssl-min-proto-ver : tls1-2` — the check must
    # read THAT field/values, not the config spelling (ssl-min-proto-version/tlsv1-2)
    # which never appears in `get` output and made the check always NON-COMPLIANT.
    ctl = BY_ID["FG-VPN-SSL-001"]
    for good in ("ssl-min-proto-ver   : tls1-2", "ssl-min-proto-ver : tls1-3",
                 "ssl-min-proto-ver : tlsv1-2"):
        out = {r.cmd: f"get vpn ssl settings\n{good}\n\nFG (root) # " for r in ctl.rules}
        assert Svc._evaluate_control(ctl, out, "root")["passed"] is True, good
    weak = {r.cmd: "get vpn ssl settings\nssl-min-proto-ver   : tls1-1\n\nFG (root) # "
            for r in ctl.rules}
    assert Svc._evaluate_control(ctl, weak, "root")["passed"] is False


def test_fg_bl_030_password_policy_read_in_global_scope():
    # Admin password-policy is global in multi-VDOM (reading it in a VDOM errors),
    # so the control must be evaluated in GLOBAL scope.
    assert BY_ID["FG-BL-030"].scope == SCOPE_GLOBAL


def test_evidence_extraction_failure_does_not_crash_audit(monkeypatch):
    # A bug in evidence formatting for one control must NOT 500 the whole audit
    # (regression for the real-device TypeError). The finding is still produced,
    # the PASS/FAIL is preserved, and the evidence degrades to a placeholder.
    ctl = BY_ID["FG-NET-002"]

    def boom(*_a, **_k):
        raise TypeError("simulated evidence bug")

    monkeypatch.setattr(Svc, "_extract_evidence", staticmethod(boom))
    bad = {r.cmd: 'config system interface\n edit "wan1"\n'
                  ' set allowaccess http\n set role wan\n next\nend' for r in ctl.rules}
    f = Svc._evaluate_control(ctl, bad, None)          # must not raise
    assert f["control_id"] == "FG-NET-002"
    assert f["passed"] is False                        # PASS/FAIL still computed
    assert "evidence unavailable" in f["evidence"].lower()
    assert "TypeError" in f["evidence"]


def test_fg_bl_082_flags_each_policy_not_logtraffic_all():
    ctl = BY_ID["FG-BL-082"]
    pol = ('config firewall policy\n'
           ' edit 1\n set logtraffic all\n next\n'
           ' edit 3\n set logtraffic disable\n next\n'
           ' edit 7\n set logtraffic utm\n next\n'
           ' edit 9\n next\n'                      # unset -> default, not 'all'
           'end')
    f = Svc._evaluate_control(ctl, {r.cmd: pol for r in ctl.rules}, "root")
    assert f["passed"] is False
    ev = f["evidence"]
    assert "Policy ID 3" in ev and "disable" in ev
    assert "Policy ID 7" in ev and "utm" in ev
    assert "Policy ID 9" in ev                     # unset is flagged
    assert "Policy ID 1:" not in ev                # logtraffic all is compliant


def test_fg_bl_082_all_compliant_when_all_logtraffic_all():
    ctl = BY_ID["FG-BL-082"]
    pol = 'config firewall policy\n edit 1\n set logtraffic all\n next\n edit 2\n set logtraffic all\n next\nend'
    assert Svc._evaluate_control(ctl, {r.cmd: pol for r in ctl.rules}, "root")["passed"] is True


def test_policy_profile_checks_flag_accept_policies_only():
    # FG-UTM-002 (av-profile), FG-UTM-003 (ips-sensor), FG-APP-004 (application-list):
    # each accept policy must carry the profile; deny policies are out of scope; the
    # report lists each failing Policy ID.
    fields = {"FG-UTM-002": "av-profile", "FG-UTM-003": "ips-sensor", "FG-APP-004": "application-list"}
    for cid, key in fields.items():
        ctl = BY_ID[cid]
        pol = ('config firewall policy\n'
               f' edit 1\n set action accept\n set {key} "x"\n next\n'   # has it -> ok
               ' edit 2\n set action accept\n next\n'                    # missing -> flagged
               ' edit 5\n set action deny\n next\n'                      # deny -> skipped
               'end')
        f = Svc._evaluate_control(ctl, {r.cmd: pol for r in ctl.rules}, "root")
        assert f["passed"] is False, cid
        assert "Policy ID 2" in f["evidence"], cid
        assert "Policy ID 5" not in f["evidence"], cid     # deny out of scope
        assert "Policy ID 1:" not in f["evidence"], cid    # compliant policy not listed


def test_policy_profile_checks_pass_when_all_accept_have_profile():
    ctl = BY_ID["FG-UTM-002"]
    pol = ('config firewall policy\n'
           ' edit 1\n set action accept\n set av-profile "default"\n next\n'
           ' edit 5\n set action deny\n next\n'
           'end')
    assert Svc._evaluate_control(ctl, {r.cmd: pol for r in ctl.rules}, "root")["passed"] is True


def test_fg_bl_090_strong_crypto_parsing():
    # FG-BL-090: get system global / strong-crypto — enable passes, disable fails.
    rule = BY_ID["FG-BL-090"].rules[0]
    assert rule.cmd == "get system global"
    assert rule.key == "strong-crypto"
    # Realistic padded `get : value` lines, both verdicts.
    assert Svc._evaluate_rule(rule, "strong-crypto       : enable") is True
    assert Svc._evaluate_rule(rule, "strong-crypto       : disable") is False
    # Absent field (e.g. truncated capture) must NOT read as compliant.
    assert Svc._evaluate_rule(rule, "hostname : FGT-LAB") is False


def test_raw_send_drains_truncated_long_output():
    # Root cause of FG-BL-090: a timing-based read can return a long output (e.g.
    # `get system global`) before the device finishes streaming, dropping trailing
    # fields like strong-crypto. _raw_send must keep reading until the CLI prompt
    # reappears so the tail is recovered.
    from app.modules.fortinet.audit.ssh_client import FortiGateSSHClient

    head = "config global\nhostname : FGT\n"                 # truncated, no prompt
    tail = "strong-crypto : enable\nFGT (global) # "          # rest + prompt

    class Conn:
        def __init__(self):
            self.drain_calls = 0
        def send_command_timing(self, command, **kw):
            return head
        def read_channel_timing(self, **kw):
            self.drain_calls += 1
            return tail if self.drain_calls == 1 else ""

    c = FortiGateSSHClient("h", "u", "p")
    c._connection = Conn()
    out = c._raw_send("get system global")
    assert "strong-crypto" in out                  # tail recovered
    assert c._connection.drain_calls == 1

    # A complete read (already prompt-terminated) must NOT trigger extra drains.
    class Conn2:
        def __init__(self):
            self.drain_calls = 0
        def send_command_timing(self, command, **kw):
            return "strong-crypto : enable\nFGT # "
        def read_channel_timing(self, **kw):
            self.drain_calls += 1
            return ""

    c2 = FortiGateSSHClient("h", "u", "p")
    c2._connection = Conn2()
    c2._raw_send("get system global")
    assert c2._connection.drain_calls == 0


def test_operational_commands_run_inside_config_global_on_vdom():
    # FG-BL-040 root cause: on VDOM devices the post-login prompt is the
    # RESTRICTED inter-VDOM prompt — it rejects `diagnose sys ntp status` with
    # "8757: Unknown action 0". Per Fortinet's KB, global diagnostics must run
    # INSIDE `config global` there (top level is only correct on flat devices).
    from app.modules.fortinet.audit.ssh_client import FortiGateSSHClient, _is_operational_command

    assert _is_operational_command("diagnose sys ntp status") is True
    assert _is_operational_command("execute backup config") is True
    assert _is_operational_command("get system global") is False
    assert _is_operational_command("show system interface") is False

    class Fake(FortiGateSSHClient):
        def __init__(self, vdom_enabled):
            super().__init__("h", "u", "p")
            self.sent = []
            self._vdom_enabled = vdom_enabled
        def _raw_send(self, command):
            self.sent.append(command)
            return "synchronized: yes" if command.startswith("diagnose") else ""

    c = Fake(vdom_enabled=True)
    c.collect(["diagnose sys ntp status", "show system global"], scope=SCOPE_GLOBAL)
    # diagnose wrapped in its own config global block, closed before the config read.
    assert c.sent[:3] == ["config global", "diagnose sys ntp status", "end"]
    assert c.sent.index("show system global") > 2

    # Flat device: no `config global` exists — diagnose runs at the bare prompt.
    f = Fake(vdom_enabled=False)
    f.collect(["diagnose sys ntp status"], scope=SCOPE_GLOBAL)
    assert f.sent == ["diagnose sys ntp status"]


# ---------------------------------------------------------------------------
# FG-POL-001 (3.1): only deletion candidates appear in the evidence
#
# The control is disabled per client request (commit 539c240) - commented out
# of rules.py / cis_map.py - while its evaluator (_policy_unused_report) stays
# in service.py. These tests are kept, skipped, for when it is re-enabled.
# ---------------------------------------------------------------------------
_pol001_disabled = pytest.mark.skipif(
    "FG-POL-001" not in BY_ID, reason="FG-POL-001 is disabled per client request"
)

_POL001_TABLE = """config firewall policy
    edit 1
        set name "Allow-Web"
        set status enable
    next
    edit 2
        set name "Old-Rule"
        set status disable
    next
    edit 3
        set name "Never-Hit"
        set status enable
    next
    edit 4
        set name "Busy"
    next
end"""

# Policy 2 is disabled (unloaded from the kernel, hence absent here).
_POL001_STATS = """policy index=1
  pol_stats: bytes=99999(all) packets=120(all)
policy index=3
  pol_stats: bytes=0(all) packets=0(all)
policy index=4
  pol_stats: bytes=5000(all) packets=9(all)
"""


def _pol001(table=_POL001_TABLE, stats=_POL001_STATS):
    from app.modules.fortinet.audit.service import _policy_unused_report
    rule = BY_ID["FG-POL-001"].rules[0]
    return _policy_unused_report(rule, {rule.cmd: table, rule.aux_cmd: stats})


@_pol001_disabled
def test_fg_pol_001_lists_only_disabled_or_zero_byte_policies():
    passed, evidence = _pol001()
    assert passed is False
    # Failing: 2 (disabled) and 3 (enabled but 0 bytes).
    assert "Policy ID 2 (Old-Rule)" in evidence
    assert "Policy ID 3 (Never-Hit)" in evidence
    # Compliant (enabled + bytes > 0) must not appear ANYWHERE in the evidence —
    # the hardening UI turns these lines into the delete multi-select.
    assert "Allow-Web" not in evidence
    assert "Busy" not in evidence


@_pol001_disabled
def test_fg_pol_001_multiselect_offers_only_failing_policies():
    from app.modules.fortinet.hardening.manual_remediation import parse_evidence_options
    _, evidence = _pol001()
    assert parse_evidence_options("FG-POL-001", evidence) == {
        "POLICY_ID": ["2 (Old-Rule)", "3 (Never-Hit)"]
    }


@_pol001_disabled
def test_fg_pol_001_compliant_evidence_lists_no_policies():
    table = 'config firewall policy\n    edit 1\n        set name "Allow-Web"\n    next\nend'
    passed, evidence = _pol001(table=table)
    assert passed is True
    assert "Allow-Web" not in evidence
    assert "Policy ID" not in evidence


@_pol001_disabled
def test_fg_pol_001_unreadable_counters_flag_only_disabled_policies():
    # bytes == 0 is not assertable without counters: enabled policies are left
    # alone rather than recommended for deletion on a failed read.
    passed, evidence = _pol001(stats="__error__ command rejected")
    assert passed is False
    assert "Policy ID 2 (Old-Rule)" in evidence
    assert "Never-Hit" not in evidence
    assert "byte counters could not be read" in evidence
