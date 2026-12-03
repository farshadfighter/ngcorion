"""
Palo Alto PAN-OS remediation.

Every fix is written out as the exact `set` commands. None runs automatically: a
PAN-OS change is a commit that takes effect at once, and this product has no guard
that can roll a commit back yet. A wrong permitted-ip or management-zone change
cuts off the administrator.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("PANOS-1.1", "Upgrade to a supported PAN-OS release (10.x or newer).")
TEMPLATES.manual("PANOS-1.2", "Change the default admin password at first login.")
TEMPLATES.manual("PANOS-2.1", "set deviceconfig system ssh version 2")
TEMPLATES.manual("PANOS-2.2", "set deviceconfig system ssh root-login no")
TEMPLATES.manual("PANOS-2.3", "set deviceconfig system permitted-ip <management prefix>")
TEMPLATES.manual("PANOS-3.1", "Give every administrator account a password.")
TEMPLATES.manual("PANOS-3.2", "set mgt-config password-complexity ... (length, character classes)")
TEMPLATES.manual("PANOS-3.3", "set deviceconfig system idle-timeout 10")
TEMPLATES.manual("PANOS-3.4", "Replace superuser with a role that fits the administrator's job.")
TEMPLATES.manual("PANOS-4.1", "Configure a syslog server profile and attach it to the log settings.")
TEMPLATES.manual("PANOS-4.2", "set deviceconfig system ntp-servers primary-ntp-server "
                              "ntp-server-address <address>")
TEMPLATES.manual("PANOS-4.3", "set deviceconfig system dns-setting servers primary <address>")
TEMPLATES.manual("PANOS-5.1", "Remove the SNMP community string; use SNMPv3 users instead.")
TEMPLATES.manual("PANOS-5.2", "Configure an SNMPv3 user with auth and priv.")
TEMPLATES.manual("PANOS-6.1", "set deviceconfig system login-banner \"Authorized access only\"")
TEMPLATES.manual("PANOS-7.1", "Keep the management interface in its own zone with no route to "
                              "untrusted networks.")
TEMPLATES.manual("PANOS-8.1", "Replace any/any/any allow rules with the specific addresses and "
                              "applications that are needed.")
TEMPLATES.manual("PANOS-8.2", "Review the rule base at least annually and remove rules that no "
                              "longer match traffic.")
