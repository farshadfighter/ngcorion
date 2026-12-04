"""
H3C Comware remediation.

Every fix is written out as the exact Comware command. None runs automatically:
this product has no guard that can roll a Comware change back yet.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("H3C-1.1", "Upgrade to a supported Comware release (7.x or newer).")
TEMPLATES.manual("H3C-1.2", "Remove the factory account and set an administrative password at first "
                            "login.")
TEMPLATES.manual("H3C-2.1", "ssh server enable")
TEMPLATES.manual("H3C-2.2", "undo ssh server compatible-ssh1x enable")
TEMPLATES.manual("H3C-2.3", "undo telnet server enable")
TEMPLATES.manual("H3C-2.4", "undo ip http enable; undo ip https enable")
TEMPLATES.manual("H3C-3.1", "user-interface vty 0 4; authentication-mode scheme")
TEMPLATES.manual("H3C-3.2", "local-user <name> password simple|cipher <value>")
TEMPLATES.manual("H3C-3.3", "password-control enable; password-control length 12")
TEMPLATES.manual("H3C-3.4", "Set network-operator (level 1-14) for operators instead of "
                            "network-admin.")
TEMPLATES.manual("H3C-4.1", "info-center loghost <address>")
TEMPLATES.manual("H3C-4.2", "ntp-service unicast-server <address>")
TEMPLATES.manual("H3C-5.1", "undo snmp-agent community <name>; use SNMPv3 instead.")
TEMPLATES.manual("H3C-5.2", "snmp-agent sys-info version v3; snmp-agent usm-user v3 ...")
TEMPLATES.manual("H3C-6.1", "header login \"Authorized access only\"")
TEMPLATES.manual("H3C-6.2", "user-interface vty 0 4; idle-timeout 10 0")
TEMPLATES.manual("H3C-7.1", "undo lldp enable globally, or on the interfaces that do not need "
                            "discovery.")
TEMPLATES.manual("H3C-7.2", "shutdown every interface that is not in use.")
TEMPLATES.manual("H3C-8.1", "user-interface vty 0 4; acl <number> inbound")

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("H3C-2.5", "undo ssh server compatible-ssh1x enable")
TEMPLATES.manual("H3C-2.6", "user-interface vty 0 4; protocol inbound ssh")
TEMPLATES.manual("H3C-2.7", "undo ftp server enable; undo tftp server enable")
TEMPLATES.manual("H3C-3.5", "radius scheme <name>; primary authentication <address>")
TEMPLATES.manual("H3C-3.6", "Give each administrator their own account; remove generic ones.")
TEMPLATES.manual("H3C-3.7", "user-interface vty 0 4; idle-timeout 10 0")
TEMPLATES.manual("H3C-4.3", "clock timezone <zone> add 00:00:00")
TEMPLATES.manual("H3C-4.4", "info-center source default loglevel warning")
TEMPLATES.manual("H3C-5.3", "snmp-agent usm-user v3 <name> authentication-mode sha cipher <key> "
                            "privacy-mode aes128")
TEMPLATES.manual("H3C-5.4", "snmp-agent target-host trap address udp-domain <address> params "
                            "securityname <name> v3")
TEMPLATES.manual("H3C-6.3", "user-interface console 0; idle-timeout 10 0")
TEMPLATES.manual("H3C-6.4", "header login \"Authorized access only\"")
TEMPLATES.manual("H3C-7.3", "stp bpdu-protection; interface <name>: stp edged-port")
TEMPLATES.manual("H3C-7.4", "interface <name>: port-security enable; port-security max-mac-count 1")
TEMPLATES.manual("H3C-8.2", "Export the configuration to the management server nightly.")
TEMPLATES.manual("H3C-8.3", "Track H3C's security advisories for the installed Comware release.")
