"""
MikroTik RouterOS remediation.

Every fix is written out as the exact RouterOS command. None runs automatically:
this product has no guard that can roll a RouterOS change back yet, and a wrong
service or firewall change cuts off the administrator.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("MIKROTIK-1.1", "Upgrade to a supported RouterOS release (7.x or newer).")
TEMPLATES.manual("MIKROTIK-1.2", "Set a strong password for admin at first login.")
TEMPLATES.manual("MIKROTIK-2.1", "/ip service disable telnet")
TEMPLATES.manual("MIKROTIK-2.2", "/ip service disable ftp")
TEMPLATES.manual("MIKROTIK-2.3", "/ip service disable www; keep www-ssl if the GUI is needed.")
TEMPLATES.manual("MIKROTIK-2.4", "/ip service disable api,api-ssl unless a controller needs them.")
TEMPLATES.manual("MIKROTIK-2.5", "/ip service enable ssh")
TEMPLATES.manual("MIKROTIK-3.1", "Give operators the read or write group instead of full.")
TEMPLATES.manual("MIKROTIK-3.2", "/ip service set ssh address=<management prefix>")
TEMPLATES.manual("MIKROTIK-4.1", "/system logging action add name=remote target=remote "
                                "remote-address=<address>")
TEMPLATES.manual("MIKROTIK-4.2", "/system ntp client set enabled=yes servers=<address>")
TEMPLATES.manual("MIKROTIK-5.1", "/snmp community remove [find]; or disable SNMP.")
TEMPLATES.manual("MIKROTIK-5.2", "/snmp set v3-authentication=sha v3-encryption=aes")
TEMPLATES.manual("MIKROTIK-6.1", "/system note set show-at-login=yes note=\"Authorized access only\"")
TEMPLATES.manual("MIKROTIK-7.1", "/ip neighbor discovery-settings set discover-interface-list=LAN")
TEMPLATES.manual("MIKROTIK-7.2", "/interface disable <name> on every interface that is not in use.")
TEMPLATES.manual("MIKROTIK-8.1", "Add input-chain rules that accept management only from the "
                                 "management prefixes and drop the rest.")

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("MIKROTIK-2.6", "/ip service set ssh address=<management prefix>")
TEMPLATES.manual("MIKROTIK-2.7", "/ip service disable winbox unless it is needed, and restrict it by "
                                "address.")
TEMPLATES.manual("MIKROTIK-3.3", "Give each administrator their own account; remove generic ones.")
TEMPLATES.manual("MIKROTIK-3.4", "/user set <name> group=read (or write) instead of full.")
TEMPLATES.manual("MIKROTIK-3.5", "/radius add service=login address=<address> secret=<secret>")
TEMPLATES.manual("MIKROTIK-4.3", "/system logging add topics=critical,error,warning action=remote")
TEMPLATES.manual("MIKROTIK-4.4", "/system ntp client set enabled=yes servers=<address>")
TEMPLATES.manual("MIKROTIK-5.3", "/snmp set enabled=no, or enable SNMPv3 with authentication and "
                                "encryption.")
TEMPLATES.manual("MIKROTIK-5.4", "/snmp set trap-target=<address> trap-version=3")
TEMPLATES.manual("MIKROTIK-6.2", "/system note set show-at-login=yes note=\"Authorized access only\"")
TEMPLATES.manual("MIKROTIK-6.3", "/system security settings set min-password-length=12")
TEMPLATES.manual("MIKROTIK-7.3", "/ip neighbor discovery-settings set discover-interface-list=LAN")
TEMPLATES.manual("MIKROTIK-7.4", "/ipv6 nd set interface=<name> advertise=no on the untrusted "
                                "interfaces.")
TEMPLATES.manual("MIKROTIK-8.2", "Review every scheduled script; an unattended script is a "
                                "persistence path.")
TEMPLATES.manual("MIKROTIK-8.3", "/system backup save and /export, then copy the files to the "
                                "management server.")
TEMPLATES.manual("MIKROTIK-8.4", "Remove the packages the device does not use.")
