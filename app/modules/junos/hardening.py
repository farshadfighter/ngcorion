"""
Juniper Junos remediation.

Every fix is written out as the exact configuration commands. None runs
automatically: a Junos change is a commit that takes effect at once, and this
product has no guard that can roll a commit back yet.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("JUNOS-1.1", "Upgrade to a supported Junos release (20 or newer).")
TEMPLATES.manual("JUNOS-1.2", "Remove the factory account and set the root password at first login.")
TEMPLATES.manual("JUNOS-2.1", "set system services ssh")
TEMPLATES.manual("JUNOS-2.2", "delete system services telnet")
TEMPLATES.manual("JUNOS-2.3", "delete system services web-management")
TEMPLATES.manual("JUNOS-2.4", "set system services ssh root-login deny")
TEMPLATES.manual("JUNOS-3.1", "set system authentication-order [ tacplus password ]")
TEMPLATES.manual("JUNOS-3.2", "Give every account an encrypted password or an SSH key.")
TEMPLATES.manual("JUNOS-3.3", "set system login password minimum-length 12")
TEMPLATES.manual("JUNOS-3.4", "set system root-authentication encrypted-password <hash>")
TEMPLATES.manual("JUNOS-4.1", "set system syslog host <address> any any")
TEMPLATES.manual("JUNOS-4.2", "set system syslog host <address> any notice")
TEMPLATES.manual("JUNOS-4.3", "set system ntp server <address>")
TEMPLATES.manual("JUNOS-4.4", "set system ntp authentication-key <id> type md5 value <key>")
TEMPLATES.manual("JUNOS-5.1", "delete snmp community <name>; use SNMPv3 users instead.")
TEMPLATES.manual("JUNOS-5.2", "set snmp v3 usm local-engine user <name> authentication-sha ...")
TEMPLATES.manual("JUNOS-6.1", "set system login message \"Authorized access only\"")
TEMPLATES.manual("JUNOS-6.2", "set system login idle-timeout 10")
TEMPLATES.manual("JUNOS-7.1", "delete protocols lldp interface all; enable it only where discovery is "
                              "needed.")
TEMPLATES.manual("JUNOS-7.2", "set interfaces <name> disable on every port that is not in use.")
TEMPLATES.manual("JUNOS-8.1", "Apply an input filter to lo0 that permits management only from the "
                              "management prefixes.")
TEMPLATES.manual("JUNOS-8.2", "set system commit archive; set system archival configuration "
                              "transfer-on-commit")

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("JUNOS-2.5", "set system services ssh protocol-version v2")
TEMPLATES.manual("JUNOS-2.6", "set system services ssh no-tcp-forwarding")
TEMPLATES.manual("JUNOS-2.7", "set system services ssh max-sessions 5")
TEMPLATES.manual("JUNOS-2.8", "delete system services finger; delete system services rsh; delete "
                              "system services ftp")
TEMPLATES.manual("JUNOS-2.9", "delete system services web-management http; keep https.")
TEMPLATES.manual("JUNOS-3.5", "set system tacplus-server <address> secret <key>")
TEMPLATES.manual("JUNOS-3.6", "Define a login class with only the permissions an operator needs and "
                              "assign it.")
TEMPLATES.manual("JUNOS-3.7", "Confirm the root password was set at first boot and is held in the "
                              "password manager.")
TEMPLATES.manual("JUNOS-4.5", "set system syslog archive size 10m files 10")
TEMPLATES.manual("JUNOS-4.6", "set system time-zone <zone>")
TEMPLATES.manual("JUNOS-5.3", "set snmp v3 usm local-engine user <name> authentication-sha "
                              "authentication-password <key>")
TEMPLATES.manual("JUNOS-5.4", "set snmp trap-group <name> targets <address>")
TEMPLATES.manual("JUNOS-6.3", "set system login retry-options tries-before-disconnect 3 "
                              "lockout-period 5")
TEMPLATES.manual("JUNOS-6.4", "set system login idle-timeout 10")
TEMPLATES.manual("JUNOS-7.3", "set system internet-options tcp-drop-synfin-set; set system "
                              "internet-options no-tcp-reset drop-all-tcp")
TEMPLATES.manual("JUNOS-7.4", "Add authentication to OSPF, BGP and IS-IS.")
TEMPLATES.manual("JUNOS-7.5", "set security screen ids-option <name> icmp ping-death, tcp "
                              "syn-flood, ip source-route")
TEMPLATES.manual("JUNOS-8.3", "Put each interface in the zone that matches its trust level.")
TEMPLATES.manual("JUNOS-8.4", "In a chassis cluster, set commit synchronize.")
