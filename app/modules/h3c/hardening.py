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
