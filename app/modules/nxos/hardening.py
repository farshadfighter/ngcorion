"""
Cisco NX-OS remediation.

Every fix is written out as the exact configuration commands. None runs
automatically: a wrong NX-OS change (an AAA line without a reachable server, an
access-group on the management interface) locks the operator out of the switch,
and this product has no guard that can undo a Nexus change yet.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("NXOS-1.1", "Upgrade to a supported NX-OS release (9.3 or newer).")
TEMPLATES.manual("NXOS-1.2", "Change the admin password from its default and remove the default "
                             "account where the platform allows it.")
TEMPLATES.manual("NXOS-2.1", "conf t; feature ssh; no ssh version 1")
TEMPLATES.manual("NXOS-2.2", "conf t; no feature telnet")
TEMPLATES.manual("NXOS-2.3", "conf t; no ip http server; no ip http secure-server")
TEMPLATES.manual("NXOS-3.1", "conf t; aaa authentication login default group <tacacs-group> local")
TEMPLATES.manual("NXOS-3.2", "Set a password for every local account: username <name> password 5 <hash>")
TEMPLATES.manual("NXOS-3.3", "Give operators role network-operator rather than network-admin.")
TEMPLATES.manual("NXOS-3.4", "Configure a password strength policy for local accounts.")
TEMPLATES.manual("NXOS-4.1", "conf t; ntp server <address>")
TEMPLATES.manual("NXOS-4.2", "conf t; ntp authentication-key <id> md5 <key>; ntp trusted-key <id>")
TEMPLATES.manual("NXOS-4.3", "conf t; logging server <address> 6 use-vrf management")
TEMPLATES.manual("NXOS-4.4", "conf t; logging level local7 5")
TEMPLATES.manual("NXOS-4.5", "conf t; logging timestamp milliseconds")
TEMPLATES.manual("NXOS-5.1", "conf t; no snmp-server community <name>; use SNMPv3 users instead.")
TEMPLATES.manual("NXOS-5.2", "conf t; snmp-server user <name> <group> auth sha <key> priv aes-128 <key>")
TEMPLATES.manual("NXOS-6.1", "conf t; banner motd # Authorized access only #")
TEMPLATES.manual("NXOS-6.2", "conf t; line console; exec-timeout 10; line vty; exec-timeout 10")
TEMPLATES.manual("NXOS-7.1", "conf t; interface <name>; no cdp enable")
TEMPLATES.manual("NXOS-7.2", "conf t; interface <name>; switchport access vlan <unused>; shutdown")
TEMPLATES.manual("NXOS-8.1", "Apply the platform's default CoPP policy to the control plane.")
TEMPLATES.manual("NXOS-8.2", "conf t; boot nxos bootflash:/<image>")
TEMPLATES.manual("NXOS-9.1", "Apply an access-list to the management interface and the VTY lines.")
TEMPLATES.manual("NXOS-9.2", "Put the management interface in a dedicated VRF with no route to the "
                             "data plane.")

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("NXOS-1.3", "conf t; boot nxos bootflash:/<image that runs>")
TEMPLATES.manual("NXOS-1.4", "Track the NX-OS security advisories for the installed release.")
TEMPLATES.manual("NXOS-2.4", "conf t; ssh key-exchange <modern set>; ssh cipher <modern set>")
TEMPLATES.manual("NXOS-2.5", "conf t; line vty; access-class <acl> in")
TEMPLATES.manual("NXOS-3.5", "conf t; tacacs-server host <address> key 7 <key>")
TEMPLATES.manual("NXOS-3.6", "conf t; aaa authentication login default group <group> local")
TEMPLATES.manual("NXOS-3.7", "Give each administrator their own account.")
TEMPLATES.manual("NXOS-4.6", "conf t; logging console 5")
TEMPLATES.manual("NXOS-4.7", "conf t; clock protocol ntp")
TEMPLATES.manual("NXOS-5.3", "conf t; snmp-server user <name> <group> auth sha <key> priv aes-128 <key>")
TEMPLATES.manual("NXOS-5.4", "conf t; snmp-server host <address> traps version 3 auth <user>")
TEMPLATES.manual("NXOS-6.3", "conf t; line console; exec-timeout 10")
TEMPLATES.manual("NXOS-6.4", "conf t; service password-encryption")
TEMPLATES.manual("NXOS-6.5", "Assign role-based accounts instead of giving every operator network-admin.")
TEMPLATES.manual("NXOS-7.3", "conf t; interface <name>; switchport port-security; switchport "
                             "port-security maximum 1")
TEMPLATES.manual("NXOS-7.4", "conf t; interface <name>; spanning-tree bpduguard enable")
TEMPLATES.manual("NXOS-7.5", "conf t; interface <name>; storm-control broadcast level 1")
TEMPLATES.manual("NXOS-7.6", "Put unused ports in a parking VLAN and shut them down.")
TEMPLATES.manual("NXOS-8.3", "Apply the platform's CoPP policy; confirm SSH, SNMP and NTP classes "
                             "are policed.")
TEMPLATES.manual("NXOS-8.4", "Keep the boot variable set and verify the image checksum after an "
                             "upgrade.")
TEMPLATES.manual("NXOS-9.3", "conf t; vrf context management; interface mgmt0; vrf member management")
TEMPLATES.manual("NXOS-9.4", "conf t; interface mgmt0; ip access-group <acl> in")
TEMPLATES.manual("NXOS-9.5", "conf t; line console; exec-timeout 10; line vty; exec-timeout 10")
