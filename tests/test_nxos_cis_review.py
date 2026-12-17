"""Offline NX-OS CIS regression tests; runnable with standard-library unittest."""
import json
from pathlib import Path
import unittest

from app.modules.benchmark.rules import assemble, evaluate
from app.modules.nxos import collect as C, rules as R
from app.modules.nxos.hardening import TEMPLATES


RULES = {r.section: r for r in R.all_rules()}


def finding(control, **sections):
    return evaluate(assemble(sections), [RULES[control]])['findings'][0]


def aaa(family):
    prefix = 'tacacs' if family == 'tacacs+' else 'radius'
    return {
        f'NXOS_{prefix.upper()}': (
            f'{prefix}-server host 192.0.2.1\n{prefix}-server host 192.0.2.2\n'
            f'aaa group server {family} auth\n  server 192.0.2.1\n  server 192.0.2.2'),
        'NXOS_FEATURES': f'feature {family}',
        'NXOS_AAA': ('aaa authentication login default group auth local\n'
                     'aaa authentication login console group auth local'),
    }


class TestNXOSBenchmark(unittest.TestCase):
    def test_inventory_matches_cis_extract(self):
        path = Path(__file__).resolve().parents[1] / '.cis-extract/CIS_Cisco_NX-OS_Benchmark_v1.2.1.json'
        reference = {row['section']: row for row in json.loads(path.read_text())}
        self.assertEqual(len(reference), 61)
        self.assertEqual(set(reference), {s for s, r in RULES.items() if r.source == 'CIS'})
        self.assertEqual(set(TEMPLATES.templates), {r.id for r in RULES.values()})
        self.assertFalse(TEMPLATES.replaced)
        for control, row in reference.items():
            with self.subTest(control=control):
                rule = RULES[control]
                manual = row['kind'] == 'Manual'
                self.assertEqual((rule.level, rule.manual), (row['level'], manual))
                self.assertTrue(set(rule.data_sections) <= C.COMMANDS.keys())
                if manual:
                    self.assertTrue(TEMPLATES.get(rule.id).manual_only)
                    self.assertEqual(finding(control)['status'], 'skipped')

    def test_every_automated_control_accepts_and_rejects(self):
        tacacs, radius = aaa('tacacs+'), aaa('radius')
        snmp = ('snmp-server user monitor network-operator auth sha *** priv aes-128 ***\n'
                'snmp-server globalEnforcePriv\n'
                'snmp-server host 192.0.2.3 traps version 3 priv monitor')
        cases = {
            '0.1': ({'NXOS_VERSION': 'system: version 10.2(4)'}, 'NXOS_VERSION', 'system: version 7.0(3)'),
            '1.1.1.1': (tacacs, 'NXOS_TACACS', tacacs['NXOS_TACACS'].replace('  server 192.0.2.2', '  server 192.0.2.1')),
            '1.1.1.2': ({'NXOS_USERS': 'username admin password ***', 'NXOS_SSHKEYS': 'username admin sshkey ***'}, 'NXOS_SSHKEYS', 'username other sshkey ***'),
            '1.1.1.3': (radius, 'NXOS_AAA', 'aaa authentication login default group auth local'),
            '1.1.2.1': (tacacs, 'NXOS_AAA', 'aaa authentication login default local'),
            '1.2.3': ({'NXOS_SSH': 'ssh login-attempts 3'}, 'NXOS_SSH', 'ssh login-attempts 4'),
            '1.2.4': ({'NXOS_LINES': 'line console\n  exec-timeout 10'}, 'NXOS_LINES', 'line console\n  exec-timeout 0 0'),
            '1.2.5': ({'NXOS_LINES': 'line vty\n  exec-timeout 9 59'}, 'NXOS_LINES', 'line vty\n  exec-timeout 10 1'),
            '1.2.6': ({'NXOS_LINES': 'line vty\n  session-limit 16'}, 'NXOS_LINES', 'line vty\n  session-limit 17'),
            '1.2.7': ({'NXOS_FEATURES': 'feature ssh', 'NXOS_TELNET': '(no output)'}, 'NXOS_FEATURES', 'feature telnet'),
            '1.3.1': ({'NXOS_BANNER': 'banner motd # Warning #'}, 'NXOS_BANNER', 'banner exec # Warning #'),
            '1.3.2': ({'NXOS_BANNER': 'banner exec # Warning #'}, 'NXOS_BANNER', 'banner motd # Warning #'),
            '1.4.1': ({'NXOS_PWSTRENGTH': 'Password strength check is enabled'}, 'NXOS_PWSTRENGTH', 'Password strength check is disabled'),
            '1.4.3': ({'NXOS_USERS': 'username admin password ***', 'NXOS_PASSLIFE': 'username admin passphrase lifetime 365 warntime 10 gracetime 10'}, 'NXOS_PASSLIFE', 'username other passphrase lifetime 365 warntime 10 gracetime 10'),
            '1.4.4': ({'NXOS_PASSLEN': 'Minimum passphrase length : 15'}, 'NXOS_PASSLEN', 'Minimum passphrase length : 14'),
            '1.5.1': ({'NXOS_LOGGING_SERVER': 'Logging server: enabled\n{192.0.2.4}'}, 'NXOS_LOGGING_SERVER', 'Logging server: disabled'),
            '1.5.2': ({'NXOS_AUTHPRIV': 'authpriv 3 6'}, 'NXOS_AUTHPRIV', 'authpriv 3 4'),
            '1.6.2': ({'NXOS_CLOCK': 'clock timezone UTC 0 0'}, 'NXOS_CLOCK', 'clock summer-time REGION 60'),
            '1.7.1': ({'NXOS_BOOT': 'Boot POAP Disabled'}, 'NXOS_BOOT', 'Boot POAP Disabled\nBoot POAP Enabled'),
            '1.7.2': ({'NXOS_BOOT_ORDER': 'BootOrder = Bootflash only\nBootOrder = Bootflash only'}, 'NXOS_BOOT_ORDER', 'BootOrder = Bootflash only\nBootOrder = PXE boot first'),
            '1.9.1': ({'NXOS_SNMP': snmp}, 'NXOS_SNMP', snmp + '\nsnmp-server community *** ro'),
            '1.9.2': ({'NXOS_SNMP': 'snmp-server enable traps link', 'NXOS_SNMP_TRAPS': 'link traps enabled'}, 'NXOS_SNMP', 'snmp-server disable traps link'),
            '3.2.2': ({'NXOS_L3': 'interface Ethernet1/1\n  no switchport\n  no ip redirects'}, 'NXOS_L3', 'interface Ethernet1/1\n  no switchport'),
            '3.2.3': ({'NXOS_L3': 'interface Vlan9\n  no ip proxy-arp'}, 'NXOS_L3', 'interface Vlan9\n  ip proxy-arp'),
            '3.2.5': ({'NXOS_L3': 'no ip source-route'}, 'NXOS_L3', 'ip source-route'),
        }
        self.assertEqual(set(cases), {s for s, r in RULES.items() if not r.manual})
        for control, (good, changed, bad) in cases.items():
            with self.subTest(control=control):
                self.assertEqual(finding(control, **good)['status'], 'pass')
                self.assertEqual(finding(control, **(good | {changed: bad}))['status'], 'fail')
                for name in RULES[control].data_sections:
                    broken = good | {name: 'CMD_ERROR: show rejected'}
                    self.assertEqual(finding(control, **broken)['status'], 'error')
                    self.assertFalse(RULES[control].check_fn(assemble(broken)))

    def test_collector_redacts_before_reporting(self):
        values = {
            'NXOS_TACACS': 'tacacs-server host 192.0.2.1 key 7 "sample one"',
            'NXOS_RADIUS': 'radius-server key sample-two',
            'NXOS_USERS': 'username admin password 5 sample-three role network-admin',
            'NXOS_NTP': 'ntp authentication-key 1 md5 sample-four',
            'NXOS_SNMP': ('snmp-server user mon network-operator auth sha sample-five priv aes-128 sample-six\n'
                          'snmp-server host 192.0.2.3 traps version 2c sample-seven'),
            'NXOS_BGP': '  password 7 sample-eight',
            'NXOS_OSPF': '  ip ospf message-digest-key 1 md5 7 sample-nine',
            'NXOS_HSRP': '  authentication md5 key-string sample-ten',
        }
        outputs = {C.COMMANDS[name]: value for name, value in values.items()}

        class Connection:
            def run(self, command):
                return outputs.get(command, '(no output)')

        dump = C.collect(Connection())
        self.assertNotIn('sample', dump)
        self.assertIn('auth sha *** priv aes-128 ***', dump)
        self.assertIn('username admin password *** role network-admin', dump)
        self.assertEqual(dump, C.redact(dump))

    def test_all_executable_templates_render_and_require_reaudit(self):
        for rule in RULES.values():
            template = TEMPLATES.get(rule.id)
            if template.manual_only:
                continue
            with self.subTest(control=rule.id):
                self.assertFalse(rule.manual)
                self.assertTrue(template.verify_by_reaudit)
                params = {}
                for param in TEMPLATES.params_for(rule.id):
                    if param.default is not None:
                        continue
                    params[param.name] = (param.placeholder or {
                        'SSH_PUBKEY': 'A' * 24,
                    }.get(param.name, 'mock-secret'))
                rendered = TEMPLATES.statements(rule.id, params)
                self.assertTrue(rendered)
                self.assertNotIn('{', '\n'.join(rendered))
                if TEMPLATES.secret_values(rule.id, params):
                    self.assertNotIn('mock-secret', TEMPLATES.redact(rule.id, params, '\n'.join(rendered)))


if __name__ == '__main__':
    unittest.main()
