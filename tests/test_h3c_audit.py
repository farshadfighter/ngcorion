"""Offline H3C Comware audit regression tests."""
import unittest
from unittest.mock import Mock

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.h3c import collect as C
from app.modules.h3c import rules as R
from app.modules.h3c.hardening import TEMPLATES


RULES = {r.section: r for r in R.all_rules()}


def finding(control, **sections):
    return evaluate(assemble(sections), [RULES[control]])["findings"][0]


def compliant(control, **sections):
    return finding(control, **sections)["compliant"]


class TestH3CAudit(unittest.TestCase):
    def test_undo_ssh_compatible_ssh1x_is_not_a_violation(self):
        self.assertTrue(compliant("2.2", H3C_SSH="undo ssh server compatible-ssh1x enable"))
        self.assertTrue(compliant("2.5", H3C_SSH="ssh server enable\n"
                                                  "undo ssh server compatible-ssh1x enable"))
        self.assertFalse(compliant("2.2", H3C_SSH="ssh server compatible-ssh1x enable"))

    def test_https_server_counts_as_http_surface(self):
        self.assertFalse(compliant("2.4", H3C_HTTP="ip https enable"))
        self.assertFalse(compliant("2.4", H3C_HTTP="ip http enable"))
        self.assertTrue(compliant("2.4", H3C_HTTP=C.ABSENT))
        # An unread section is not evidence of absence.
        self.assertEqual(finding("2.4", H3C_HTTP="(no output)")["status"], "error")

    def test_empty_config_slice_is_absence_not_collection_error(self):
        def output(command):
            if command == C.COMMANDS["H3C_HTTP"]:
                return "(no output)"
            return "some output"

        dump = C.collect(Mock(run=output))
        self.assertIn(C.ABSENT, dump)
        self.assertEqual(evaluate(dump, [RULES["2.4"]])["findings"][0]["status"], "pass")

    def test_local_user_attributes_span_several_lines(self):
        users = ("local-user jdoe class manage\n"
                 "local-user jdoe password cipher ***\n"
                 "local-user jdoe service-type ssh\n"
                 "local-user jdoe authorization-attribute user-role network-admin")
        self.assertTrue(compliant("3.2", H3C_USERS=users))
        without_password = ("local-user jdoe class manage\n"
                            "local-user jdoe service-type ssh")
        self.assertFalse(compliant("3.2", H3C_USERS=without_password))
        # One account without a password fails the whole check.
        self.assertFalse(compliant(
            "3.2", H3C_USERS=users + "\nlocal-user ops class manage"))

    def test_password_control_requires_enable(self):
        self.assertFalse(compliant("3.3", H3C_POLICY="password-control length 12"))
        self.assertTrue(compliant("3.3", H3C_POLICY="password-control enable\n"
                                                   "password-control length 12"))

    def test_zero_idle_timeout_is_no_timeout(self):
        self.assertFalse(compliant("6.2", H3C_VTY="user-interface vty 0 4\n idle-timeout 0 0"))
        self.assertFalse(compliant("3.7", H3C_VTY="user-interface vty 0 4\n idle-timeout 0 0"))
        self.assertTrue(compliant("6.2", H3C_VTY="user-interface vty 0 4\n idle-timeout 10 0"))
        self.assertFalse(compliant("6.2", H3C_VTY="user-interface vty 0 4\n idle-timeout 30 0"))

    def test_generic_account_is_flagged_when_split_across_lines(self):
        users = ("local-user admin class manage\nlocal-user admin password cipher ***")
        self.assertFalse(compliant("3.6", H3C_USERS=users))
        self.assertTrue(compliant("3.6", H3C_USERS="local-user jdoe password cipher ***"))

    def test_every_rule_has_a_hardening_state(self):
        self.assertEqual(set(TEMPLATES.templates), {r.id for r in RULES.values()})
        self.assertFalse(TEMPLATES.replaced)


if __name__ == "__main__":
    unittest.main()
