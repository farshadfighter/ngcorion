"""Offline IOS XR CIS regressions, runnable without a database or pytest."""

import json
from pathlib import Path
import unittest
from unittest.mock import Mock

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.iosxr import collect as C, rules as R
from app.modules.iosxr.candidate import apply_candidate
from app.modules.iosxr.hardening import TEMPLATES
from tests.iosxr_sample import xr_good

RULES = {r.section: r for r in R.all_rules()}


def status(control, **sections):
    return evaluate(assemble(sections), [RULES[control]])["findings"][0]["status"]


class TestIOSXRBenchmark(unittest.TestCase):
    def test_inventory(self):
        path = Path(__file__).resolve().parents[1] / ".cis-extract/CIS_Cisco_IOS_XR_7.x_v1.0.1.json"
        reference = {row["section"]: (row["kind"] == "Manual", row["level"])
                     for row in json.loads(path.read_text())}
        # Six AAA headings in the PDF use a layout the JSON extractor missed.
        reference.update({s: (False, "L1") for s in (
            "1.1.2.1", "1.1.2.2", "1.1.4.1", "1.1.4.2", "1.1.4.3", "1.1.4.4")})
        self.assertEqual(len(reference), 53)
        self.assertEqual(reference, {s: (r.manual, r.level) for s, r in RULES.items() if r.source == "CIS"})
        self.assertEqual({r.id for r in RULES.values()}, set(TEMPLATES.templates))
        for rule in RULES.values():
            template = TEMPLATES.get(rule.id)
            if rule.manual:
                self.assertTrue(template.manual_only)
            if not template.manual_only:
                self.assertTrue(template.verify_by_reaudit)
                self.assertNotIn("commit", "\n".join(template.statements).splitlines())

    def test_compliant_sample_passes_all_automated_checks(self):
        dump = xr_good()
        report = evaluate(dump, R.rules_for(dump))
        self.assertEqual(report["summary"]["passed_scored"], 35,
                         [f["id"] for f in report["findings"] if f["status"] in {"fail", "error"}])
        self.assertEqual(report["summary"]["manual_checks"], 19)

    def test_missing_and_rejected_evidence_not_absence(self):
        for bad in ("", "(no output)", "SSH_ERROR: timeout", "Wed 12:00 UTC\n% Permission denied"):
            with self.subTest(bad=bad):
                self.assertEqual(status("1.6.1", IOSXR_TELNET=bad, IOSXR_VTY=C.ABSENT,
                                        IOSXR_LINES="line default\n transport input ssh"), "error")
        self.assertEqual(status("1.5.2", IOSXR_SNMP=C.ABSENT), "pass")
        self.assertEqual(status("1.5.2", IOSXR_SNMP="snmp-server community public RO"), "fail")

    def test_rejection_is_sanitized_and_collection_continues(self):
        def output(command):
            if command == C.COMMANDS["IOSXR_AAA"]:
                raise RuntimeError("synthetic-echo")
            if command == C.COMMANDS["IOSXR_TELNET"]:
                return "Wed 12:00 UTC\n% Invalid input: synthetic-echo"
            return "% No such configuration item(s)"

        dump = C.collect(Mock(run=output))
        self.assertNotIn("synthetic-echo", dump)
        self.assertIn(C.ABSENT, dump)
        self.assertEqual(dump.count("COLLECTION_ERROR:"), 2)

    def test_all_vty_pools_and_authentication_list_links(self):
        data = dict(IOSXR_VTY="vty-pool default 0 4 line-template default\n"
                    "vty-pool extra 5 10 line-template REMOTE", IOSXR_TELNET=C.ABSENT,
                    IOSXR_AAA="aaa authentication login local-login local",
                    IOSXR_LINES="line default\n login authentication local-login\n transport input ssh\n"
                    "line template REMOTE\n login authentication missing\n transport input ssh telnet")
        self.assertEqual(status("1.1.2.2", **data), "fail")
        self.assertEqual(status("1.6.1", **data), "fail")
        data["IOSXR_LINES"] = data["IOSXR_LINES"].replace("missing", "local-login").replace("ssh telnet", "ssh")
        self.assertEqual(status("1.1.2.2", **data), "pass")
        self.assertEqual(status("1.6.1", **data), "pass")
        del data["IOSXR_AAA"]
        self.assertEqual(status("1.1.2.2", **data), "error")

    def test_aaa_hosts_must_be_distinct_members_of_group(self):
        aaa = ("tacacs-server host 192.0.2.1\ntacacs-server host 192.0.2.2\n"
               "aaa group server tacacs+ AUTH\n server 192.0.2.1\n server 192.0.2.2")
        self.assertEqual(status("1.1.1.1", IOSXR_AAA=aaa), "pass")
        self.assertEqual(status("1.1.1.1", IOSXR_AAA=aaa.rsplit(" ", 1)[0] + " 192.0.2.1"), "fail")

    def test_console_timeout_boundary(self):
        for value, expected in (("0 0", "fail"), ("10 1", "fail"), ("10 0", "pass"), ("0 30", "pass")):
            self.assertEqual(status("1.6.3", IOSXR_LINES=f"line console\n exec-timeout {value}"), expected)
        self.assertEqual(status("1.6.3", IOSXR_LINES=C.ABSENT), "pass")

    def test_routes_need_a_usable_keychain(self):
        rip = "router rip\n interface Gi0\n  authentication keychain AUTH mode md5"
        self.assertEqual(status("2.1.5.1", IOSXR_RIP=rip, IOSXR_KEYCHAIN=C.ABSENT), "fail")
        self.assertEqual(status("2.1.5.1", IOSXR_RIP=rip), "error")
        self.assertEqual(status("2.1.5.1", IOSXR_RIP=rip,
                                IOSXR_KEYCHAIN="key chain AUTH\n key 1\n  key-string password ***"), "pass")

    def test_snmp_runtime_privacy_is_used(self):
        self.assertEqual(status("1.5.8", IOSXR_SNMP=C.ABSENT, IOSXR_SNMP_USER="User name: test\nPrivacy Protocol: DES"), "fail")
        self.assertEqual(status("1.5.8", IOSXR_SNMP=C.ABSENT, IOSXR_SNMP_USER="User name: test\nPrivacy Protocol: AES256"), "pass")
        self.assertEqual(status("1.5.8", IOSXR_SNMP=C.ABSENT, IOSXR_SNMP_USER="No SNMP users configured"), "pass")

    def test_redaction_preserves_directives(self):
        raw = '''username operator secret 10 "synthetic login"
 key 1
  key-string password synthetic-chain
radius-server host 192.0.2.1 auth-port 1812 key 7 synthetic-radius
snmp-server community "synthetic community" RO
snmp-server community public RO
snmp-server user test group v3 auth sha synthetic-auth priv aes 128 synthetic-priv
snmp-server host 192.0.2.2 traps version 2c synthetic-traps
ntp authentication-key 1 md5 synthetic-ntp
 neighbor 192.0.2.3
  password 7 synthetic-bgp
    text-authentication synthetic-vrrp
    authentication synthetic-hsrp
    authentication keychain AUTH mode md5'''
        redacted = C.redact(raw)
        self.assertNotIn("synthetic", redacted)
        for text in ("key 1", "community public RO", "priv aes 128 ***", "authentication keychain AUTH"):
            self.assertIn(text, redacted)
        self.assertEqual(redacted, C.redact(redacted))


class TestIOSXRCandidate(unittest.TestCase):
    def setUp(self):
        self.cli = Mock()
        self.cli.config_mode.return_value = "configuration mode"
        self.cli.check_config_mode.return_value = True
        self.cli.send_config_set.return_value = "accepted"
        self.cli.commit.return_value = "committed"

    def test_single_line_is_staged_then_committed(self):
        apply_candidate(self.cli, "ssh timeout 60")
        self.cli.config_mode.assert_called_once_with(config_command="configure exclusive")
        self.assertEqual(self.cli.send_config_set.call_args.args[0], ["ssh timeout 60"])
        self.assertFalse(self.cli.send_config_set.call_args.kwargs["exit_config_mode"])
        self.assertEqual([call[0] for call in self.cli.mock_calls], [
            "config_mode", "check_config_mode", "send_config_set", "commit", "exit_config_mode"])

    def test_rejected_line_is_aborted_without_commit(self):
        self.cli.send_config_set.return_value = "% Invalid input: synthetic-echo"
        with self.assertRaisesRegex(RuntimeError, "candidate configuration or commit failed"):
            apply_candidate(self.cli, "ssh timeout 60")
        self.cli.commit.assert_not_called()
        self.cli.send_command_timing.assert_called_once_with("abort")

    def test_commit_failure_is_not_reported_as_success(self):
        self.cli.commit.return_value = "% Failed to commit"
        with self.assertRaises(RuntimeError):
            apply_candidate(self.cli, "ssh timeout 60")
        self.cli.send_command_timing.assert_called_once_with("abort")
