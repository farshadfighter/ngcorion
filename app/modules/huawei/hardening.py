"""
Huawei VRP remediation.

Every fix is written out as the exact VRP command. None runs automatically: this
product has no guard that can roll a VRP change back yet, and a wrong VTY or ACL
change cuts off the administrator.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("HUAWEI-1.1", "Upgrade to a supported VRP release.")
TEMPLATES.manual("HUAWEI-1.2", "Remove the factory account and set an administrative password at "
                               "first login.")
TEMPLATES.manual("HUAWEI-2.1", "stelnet server enable")
TEMPLATES.manual("HUAWEI-2.2", "undo ssh server compatible-ssh1x enable")
TEMPLATES.manual("HUAWEI-2.3", "undo telnet server enable")
TEMPLATES.manual("HUAWEI-2.4", "undo http server enable; undo http secure-server enable")
TEMPLATES.manual("HUAWEI-3.1", "user-interface vty 0 4; authentication-mode aaa")
TEMPLATES.manual("HUAWEI-3.2", "local-user <name> password irreversible-cipher <value>")
TEMPLATES.manual("HUAWEI-3.3", "local-aaa-user password policy administrator; password complexity ...")
TEMPLATES.manual("HUAWEI-3.4", "Set privilege level 1-14 for operators instead of 15.")
TEMPLATES.manual("HUAWEI-4.1", "info-center loghost <address>")
TEMPLATES.manual("HUAWEI-4.2", "ntp-service unicast-server <address>")
TEMPLATES.manual("HUAWEI-5.1", "undo snmp-agent community <name>; use SNMPv3 instead.")
TEMPLATES.manual("HUAWEI-5.2", "snmp-agent sys-info version v3; snmp-agent usm-user v3 ...")
TEMPLATES.manual("HUAWEI-6.1", "header login information \"Authorized access only\"")
TEMPLATES.manual("HUAWEI-6.2", "user-interface vty 0 4; idle-timeout 10 0")
TEMPLATES.manual("HUAWEI-7.1", "undo lldp enable globally, or on the interfaces that do not need "
                               "discovery.")
TEMPLATES.manual("HUAWEI-7.2", "shutdown every interface that is not in use.")
TEMPLATES.manual("HUAWEI-8.1", "user-interface vty 0 4; acl <number> inbound")

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("HUAWEI-2.5", "undo ssh server compatible-ssh1x enable")
TEMPLATES.manual("HUAWEI-2.6", "user-interface vty 0 4; protocol inbound ssh")
TEMPLATES.manual("HUAWEI-2.7", "undo ftp server enable; undo tftp server enable")
TEMPLATES.manual("HUAWEI-3.5", "radius-server template <name>; radius-server authentication "
                               "<address> 1812")
TEMPLATES.manual("HUAWEI-3.6", "Give each administrator their own account; remove generic ones.")
TEMPLATES.manual("HUAWEI-3.7", "user-interface vty 0 4; idle-timeout 10 0")
TEMPLATES.manual("HUAWEI-4.3", "clock timezone <zone> add 00:00:00")
TEMPLATES.manual("HUAWEI-4.4", "info-center source default channel 2 log level warning")
TEMPLATES.manual("HUAWEI-5.3", "snmp-agent usm-user v3 <name> authentication-mode sha cipher <key> "
                               "privacy-mode aes128")
TEMPLATES.manual("HUAWEI-5.4", "snmp-agent target-host trap address udp-domain <address> params "
                               "securityname <name> v3")
TEMPLATES.manual("HUAWEI-6.3", "user-interface console 0; idle-timeout 10 0")
TEMPLATES.manual("HUAWEI-6.4", "header login information \"Authorized access only\"")
TEMPLATES.manual("HUAWEI-7.3", "stp bpdu-protection; interface <name>: stp edged-port enable")
TEMPLATES.manual("HUAWEI-7.4", "interface <name>: port-security enable; port-security "
                               "max-mac-num 1")
TEMPLATES.manual("HUAWEI-8.2", "Export the configuration to the management server nightly.")
TEMPLATES.manual("HUAWEI-8.3", "Track Huawei's security advisories for the installed VRP release.")
