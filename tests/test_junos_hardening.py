"""Offline Junos benchmark and exclusive candidate regressions."""

import json
from pathlib import Path
import unittest
from unittest.mock import Mock

from app.modules.benchmark.rules import assemble, evaluate, section
from app.modules.junos import collect as C, rules as R
from app.modules.junos.candidate import apply_candidate, history, revert_candidate
from app.modules.junos.hardening import FIXES, NOT_A_SETTING, TEMPLATES

RULES = {rule.section: rule for rule in R.all_rules()}
FIRST = "2026-03-01 10:11:12 UTC by user via cli"
SECOND = "2026-03-01 10:12:12 UTC by user via cli"
BASELINE = (FIRST, "before")
TAG = "noqte-hardening-123"
FIX = FIXES["6.22"]


def collected(config):
    return C.collect(Mock(run=Mock(side_effect=["Model: mx204\nJunos: 21.4R3.15", config])))


def status(control, dump):
    return evaluate(dump, [RULES[control]])["findings"][0]["status"]


def cli_for(log=f"0   {FIRST}\n    before", stage="set accepted", commit="commit complete"):
    cli = Mock()
    cli.check_config_mode.return_value = True
    cli.config_mode.return_value = "Entering configuration mode"
    cli.send_command.side_effect = lambda command, **_: {
        "show | compare": "", "run show system commit": log, "show system commit": log,
        "rollback 0": "load complete",
    }[command]
    cli.send_config_set.return_value = stage
    cli.commit.return_value = commit
    return cli


class JunosBench(unittest.TestCase):
    def test_inventory(self):
        path = (Path(__file__).resolve().parents[1] / ".cis-extract" /
                "CIS_Juniper_OS_Benchmark_v2.1.0-PDF.json")
        reference = {row["section"]: (row["kind"] == "Manual", row["level"])
                     for row in json.loads(path.read_text())}
        self.assertEqual(len(reference), 178)
        self.assertEqual(reference, {s: (r.manual, r.level) for s, r in RULES.items() if r.source == "CIS"})
        self.assertEqual(set(TEMPLATES.templates), {r.id for r in RULES.values()})
        self.assertEqual(set(NOT_A_SETTING), {r.id for r in RULES.values()
                                             if not r.manual and r.section not in FIXES})
        self.assertFalse(TEMPLATES.replaced)

    def test_failed_collection_is_not_absence(self):
        for bad in ("", "(no output)", "error: permission denied", "set system host-name x\nSSH_ERROR: timeout",
                    "set system services ACCESS-DENIED", "set groups lab system services telnet\nset apply-groups lab",
                    "set logical-systems lab system services telnet"):
            with self.subTest(bad=bad):
                self.assertEqual(status("6.10.6", collected(bad)), "error")
        self.assertEqual(status("6.10.6", collected("set system host-name x")), "pass")

    def test_inactive_paths_do_not_supply_evidence(self):
        dump = collected("set system services telnet\ndeactivate system services telnet\n"
                         "set system services ssh root-login deny\ndeactivate system services ssh\n"
                         "set system no-redirects-ipv6")
        self.assertEqual(status("6.10.6", dump), "pass")
        self.assertEqual(status("6.10.1.5", dump), "fail")
        self.assertEqual(status("6.21", dump), "fail")
        self.assertEqual(status("6.22", dump), "pass")

    def test_routing_instances_are_not_silently_ignored(self):
        dump = collected("set routing-instances blue protocols bgp group peers type external")
        self.assertEqual(status("4.1.1", dump), "error")

    def test_redact_quoted_and_prefixed_credentials(self):
        config = ('set snmp community "not public" authorization read-only\n'
                  'set snmp community "PUBLIC" authorization read-only\n'
                  'set snmp v3 usm local-engine user test authentication-sha authentication-password "private value"\n'
                  'set protocols isis hello-authentication-key "test \\"quoted\\" key"\n'
                  'set system ntp authentication-key 1 type md5 value "private ntp value"\n'
                  'set system archival configuration archive-sites "scp://test:private@server/path" password "private field"')
        dump = collected(config)
        for secret in ("not public", "private value", "quoted", "private ntp", "private@", "private field"):
            self.assertNotIn(secret, dump)
        self.assertEqual(status("5.1", dump), "fail")
        self.assertIn("authentication-key 1 type md5 value <configured>", section(dump, "JUNOS_NTP"))

    def test_ssh_limits_and_all_list_lines(self):
        base = "set system services ssh "
        for ctl, low, high in (("6.10.1.3", "connection-limit 10", "connection-limit 11"),
                               ("6.10.1.4", "rate-limit 4", "rate-limit 5")):
            self.assertEqual(status(ctl, collected(base + low)), "pass")
            self.assertEqual(status(ctl, collected(base + high)), "fail")
        self.assertEqual(status("6.10.1.2", collected(base + "protocol-version [ v2 v1 ]")), "fail")
        self.assertEqual(status("6.10.1.7", collected(base + "ciphers aes256-gcm@openssh.com\n" +
                                                      base + "ciphers aes256-ctr")), "fail")

    def test_every_bgp_peer_and_vrrp_group(self):
        good = 'set protocols bgp group external authentication-key "key"\n'
        self.assertEqual(status("4.1.1", collected(good + "set protocols bgp group external neighbor 192.0.2.1")), "pass")
        self.assertEqual(status("4.1.1", collected(good + "set protocols bgp group other neighbor 192.0.2.2")), "fail")
        prefix = "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24 vrrp-group 1 "
        self.assertEqual(status("3.2.1", collected(prefix + "virtual-address 192.0.2.2")), "fail")
        self.assertEqual(status("3.2.1", collected(prefix + 'authentication-key "key"')), "pass")

    def test_rest_requires_both_sections_and_matches_oob_address(self):
        rest = "set system services rest https addresses [ 192.0.2.1 ]"
        self.assertEqual(status("6.10.5.11", assemble({"JUNOS_SERVICES": rest})), "error")
        self.assertEqual(status("6.10.5.11", collected(rest)), "fail")
        self.assertEqual(status("6.10.5.11", collected(rest + "\nset interfaces fxp0 unit 0 family inet address 192.0.2.1/24")), "pass")

    def test_each_approved_fix_changes_failing_to_passing(self):
        for control, statement in FIXES.items():
            with self.subTest(control=control):
                template = TEMPLATES.get(f"JUNOS-{control}")
                self.assertTrue(template.verify_by_reaudit)
                self.assertEqual(template.statements, [statement])
                baseline = "set system host-name router\n"
                if statement.startswith("delete "):
                    before, after = baseline + "set " + statement.removeprefix("delete "), baseline
                else:
                    before, after = baseline, baseline + statement
                self.assertEqual(status(control, collected(before)), "fail")
                self.assertEqual(status(control, collected(after)), "pass")


class JunosCandidate(unittest.TestCase):
    def test_commit_only_after_staging(self):
        cli = cli_for()
        self.assertEqual(history(cli)[0], BASELINE)
        self.assertIn("committed", apply_candidate(cli, FIX, BASELINE, TAG))
        cli.commit.assert_called_once_with(comment=TAG, read_timeout=180)
        cli.exit_config_mode.assert_called_once()

    def test_rejected_command_or_commit(self):
        cli = cli_for(stage="error: syntax error")
        with self.assertRaises(RuntimeError):
            apply_candidate(cli, FIX, BASELINE, TAG)
        cli.commit.assert_not_called()
        self.assertEqual(cli.send_command.call_args.args[0], "rollback 0")
        with self.assertRaises(RuntimeError):
            apply_candidate(cli_for(commit="warning: commit pending"), FIX, BASELINE, TAG)

    def test_rollback_only_over_this_runs_commits(self):
        for comment in (TAG, "someone else"):
            log = f"0   {SECOND}\n    {TAG}\n1   {SECOND}\n    {comment}\n2   {FIRST}\n    before"
            cli = cli_for(log)
            if comment == TAG:
                revert_candidate(cli, BASELINE, TAG)
                self.assertEqual(cli.send_config_set.call_args.args[0], ["rollback 2"])
            else:
                with self.assertRaises(RuntimeError):
                    revert_candidate(cli, BASELINE, TAG)
                cli.commit.assert_not_called()
        cli = cli_for()
        revert_candidate(cli, BASELINE, TAG)
        cli.commit.assert_not_called()

    def test_pending_commit_refused(self):
        cli = cli_for(f"0   {FIRST}\n    commit confirmed, rollback in 5mins")
        with self.assertRaises(RuntimeError):
            history(cli)
        cli.commit.assert_not_called()
