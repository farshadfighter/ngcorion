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

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("PANOS-2.4", "set deviceconfig system ssh session-timeout 15")
TEMPLATES.manual("PANOS-2.5", "Disable HTTP and telnet on the management interface; keep HTTPS and "
                              "SSH.")
TEMPLATES.manual("PANOS-2.6", "Set the management SSL/TLS profile to one that refuses TLS 1.0 and "
                              "1.1.")
TEMPLATES.manual("PANOS-3.5", "Give each administrator their own account; remove generic ones.")
TEMPLATES.manual("PANOS-3.6", "Replace the superuser role with a role that fits the administrator's "
                              "job.")
TEMPLATES.manual("PANOS-3.7", "Authenticate administrators against the directory (LDAP, RADIUS, "
                              "SAML).")
TEMPLATES.manual("PANOS-3.8", "Require MFA for every administrator through the authentication "
                              "profile.")
TEMPLATES.manual("PANOS-4.4", "Configure log settings that forward to the syslog server profile.")
TEMPLATES.manual("PANOS-4.5", "Schedule content, antivirus and threat updates daily.")
TEMPLATES.manual("PANOS-5.3", "Configure an SNMPv3 user with SHA authentication and AES privacy.")
TEMPLATES.manual("PANOS-6.2", "set deviceconfig system login-banner \"Authorized access only\"")
TEMPLATES.manual("PANOS-7.2", "Put the management interface on a dedicated VLAN with no route to "
                              "untrusted networks.")
TEMPLATES.manual("PANOS-7.3", "Attach a zone protection profile to every external zone.")
TEMPLATES.manual("PANOS-7.4", "Configure a DoS protection profile and policy for the exposed "
                              "services.")
TEMPLATES.manual("PANOS-8.3", "Attach antivirus, anti-spyware, vulnerability and URL filtering "
                              "profiles to every allow rule.")
TEMPLATES.manual("PANOS-8.4", "Configure SSL forward proxy decryption for outbound traffic where the "
                              "law allows it.")
TEMPLATES.manual("PANOS-8.5", "Review the rule base for shadowed and unused rules at least annually.")
TEMPLATES.manual("PANOS-9.1", "In an HA pair, configure active/passive HA and test a failover.")
TEMPLATES.manual("PANOS-9.2", "Export the configuration nightly to the management server.")
