"""
Cisco NX-OS remediation, one entry per control of the CIS Cisco NX-OS
Benchmark v1.2.1.

Every fix is written out as the exact configuration commands and none runs
automatically: a wrong NX-OS change (an AAA line without a reachable server, an
access-class on the management interface) locks the operator out of the switch,
and this product has no guard that can undo a Nexus change yet.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

# Beyond the benchmark: the release gate this rule set adds.
TEMPLATES.manual("NXOS-0.1", "Upgrade to an NX-OS release the benchmark covers (9.3 or newer).")

# 1.1 authentication
TEMPLATES.manual("NXOS-1.1.1.1", "conf t; feature tacacs+; tacacs-server host <address> key <key> "
                                 "(two or more); aaa group server tacacs+ <group> with both servers; "
                                 "aaa authentication login default group <group> local")
TEMPLATES.manual("NXOS-1.1.1.2", "Copy each administrator's public key to bootflash and bind it: "
                                 "username <name> sshkey ssh-rsa <key>")
TEMPLATES.manual("NXOS-1.1.1.3", "conf t; radius-server host <address> key <key> authentication "
                                 "accounting (two or more); aaa group server radius <group>; "
                                 "aaa authentication login default group <group> local")
TEMPLATES.manual("NXOS-1.1.2.1", "conf t; aaa authentication login default group <group> local")
TEMPLATES.manual("NXOS-1.1.2.1", "conf t; aaa authentication login default group <group> local")

# 1.2 administrative access
TEMPLATES.manual("NXOS-1.2.1", "conf t; line vty; access-class <acl> in")
TEMPLATES.manual("NXOS-1.2.2", "Keep the login quiet-mode defaults (five failures in 120 seconds) "
                               "or tighten them.")
TEMPLATES.manual("NXOS-1.2.3", "conf t; ssh login-attempts 3")
TEMPLATES.manual("NXOS-1.2.4", "conf t; line console; exec-timeout 10")
TEMPLATES.manual("NXOS-1.2.5", "conf t; line vty; exec-timeout 10")
TEMPLATES.manual("NXOS-1.2.6", "conf t; line vty; session-limit 16")
TEMPLATES.manual("NXOS-1.2.7", "conf t; no feature telnet")

# 1.3 banners
TEMPLATES.manual("NXOS-1.3.1", "conf t; banner motd # Authorized access only. All activity is "
                               "logged. #")
TEMPLATES.manual("NXOS-1.3.2", "conf t; banner exec # Authorized access only. All activity is "
                               "logged. #")

# 1.4 local credentials
TEMPLATES.manual("NXOS-1.4.1", "conf t; password strength-check")
TEMPLATES.manual("NXOS-1.4.2", "conf t; service password-encryption")
TEMPLATES.manual("NXOS-1.4.3", "conf t; userpassphrase default-lifetime 365; "
                               "userpassphrase default-warntime 10; "
                               "userpassphrase default-gracetime 10")
TEMPLATES.manual("NXOS-1.4.4", "conf t; userpassphrase min-length 20 max-length 127")

# 1.5 logging
TEMPLATES.manual("NXOS-1.5.1", "conf t; logging server <address>; logging source-interface mgmt0")
TEMPLATES.manual("NXOS-1.5.2", "conf t; logging level authpriv 5")
TEMPLATES.manual("NXOS-1.5.3", "Configure a flow exporter, flow record and flow monitor, and apply "
                               "the monitor to the uplinks and strategic ports.")
TEMPLATES.manual("NXOS-1.5.4", "conf t; logging timestamp milliseconds")

# 1.6 time
TEMPLATES.manual("NXOS-1.6.1", "conf t; ntp server <address> use-vrf management (two or more)")
TEMPLATES.manual("NXOS-1.6.2", "conf t; clock timezone <name> <hours> <minutes>")
TEMPLATES.manual("NXOS-1.6.3", "conf t; clock summer-time <name> <offset> ... for your region's "
                               "dates.")
TEMPLATES.manual("NXOS-1.6.4", "conf t; ntp authentication-key <id> md5 <key>; ntp trusted-key <id>; "
                               "ntp authenticate")

# 1.7 boot
TEMPLATES.manual("NXOS-1.7.1", "conf t; no boot poap enable")
TEMPLATES.manual("NXOS-1.7.2", "conf t; boot order bootflash (or no boot order pxe bootflash)")
TEMPLATES.manual("NXOS-1.7.3", "conf t; ssh key rsa 2048 (or larger), then replace any key below "
                               "2048 bits.")
TEMPLATES.manual("NXOS-1.8.1", "Enable FIPS mode where the release supports it and the compliance "
                               "regime requires it.")

# 1.9 SNMP
TEMPLATES.manual("NXOS-1.9.1", "conf t; snmp-server user <name> <group> auth sha <key> priv "
                               "aes-128 <key> localizedkey; snmp-server globalEnforcePriv; "
                               "no snmp-server community <name>")
TEMPLATES.manual("NXOS-1.9.2", "conf t; snmp-server enable traps <feature> for the events your "
                               "monitoring needs.")
TEMPLATES.manual("NXOS-1.9.3", "conf t; snmp-server source-interface traps mgmt0")
TEMPLATES.manual("NXOS-1.9.4", "Use read-only SNMP groups (network-operator) only; remove every "
                               "read-write group.")

# 1.10 management plane
TEMPLATES.manual("NXOS-1.10", "conf t; vrf context management; interface mgmt0; vrf member "
                              "management; point snmp, ntp and logging at mgmt0.")

# 2 control plane
TEMPLATES.manual("NXOS-2.1.1", "Apply the platform's default CoPP policy and confirm SSH, SNMP and "
                               "NTP are policed.")

# 3.1 routing protocols
TEMPLATES.manual("NXOS-3.1.1.1", "Under the EIGRP address family: authentication mode md5 and a "
                                 "key-chain.")
TEMPLATES.manual("NXOS-3.1.1.2", "conf t; interface <name>; ip passive-interface eigrp <instance>")
TEMPLATES.manual("NXOS-3.1.1.3", "EIGRP logs adjacency changes by default; confirm no "
                                 "log-adjacency-changes is set.")
TEMPLATES.manual("NXOS-3.1.2.1", "conf t; router bgp <asn>; log-neighbor-changes")
TEMPLATES.manual("NXOS-3.1.2.2", "neighbor <peer>; address-family <af>; route-map <name> in with a "
                                 "prefix limit.")
TEMPLATES.manual("NXOS-3.1.2.3", "conf t; router bgp <asn>; neighbor <peer>; password <key>")
TEMPLATES.manual("NXOS-3.1.3.1", "conf t; interface <name>; ip ospf passive-interface")
TEMPLATES.manual("NXOS-3.1.3.2", "conf t; interface <name>; ip ospf authentication message-digest; "
                                 "ip ospf authentication key-chain <name>")
TEMPLATES.manual("NXOS-3.1.3.3", "conf t; router ospf <id>; log-adjacency-changes")
TEMPLATES.manual("NXOS-3.1.4.1", "conf t; interface <name>; ip verify unicast source reachable-via "
                                 "rx (or loose where the design needs it)")
TEMPLATES.manual("NXOS-3.1.4.2", "Create one loopback per router and peer the routing protocols "
                                 "over it.")
TEMPLATES.manual("NXOS-3.1.4.3", "Do not configure multicast groups in the routing protocols.")
TEMPLATES.manual("NXOS-3.1.4.4", "conf t; interface <name>; hsrp <group>; authentication md5 "
                                 "key-string <key>")

# 3.2 layer 3 hardening
TEMPLATES.manual("NXOS-3.2.1.1", "conf t; ipv6 nd raguard policy <name>; apply it to every routed "
                                 "VLAN.")
TEMPLATES.manual("NXOS-3.2.2", "conf t; interface <name>; no ip redirects")
TEMPLATES.manual("NXOS-3.2.3", "conf t; interface <name>; no ip proxy-arp")
TEMPLATES.manual("NXOS-3.2.4", "conf t; interface <name>; no ip directed-broadcast")
TEMPLATES.manual("NXOS-3.2.5", "conf t; no ip source-route")

# 3.3 layer 2
TEMPLATES.manual("NXOS-3.3.1", "conf t; ip dhcp snooping; ip dhcp snooping trust on the uplinks "
                               "only.")
TEMPLATES.manual("NXOS-3.3.2", "conf t; interface <name>; storm-control broadcast level 1; "
                               "storm-control action shutdown")

# 3.4 discovery
TEMPLATES.manual("NXOS-3.4.1", "conf t; feature lldp; keep it enabled only on the ports that need "
                               "discovery.")
TEMPLATES.manual("NXOS-3.4.2", "conf t; interface <name>; no cdp enable")

# 3.5 fibre channel
TEMPLATES.manual("NXOS-3.5.1", "Configure FCoE only where the SAN design needs it; keep the FCF "
                               "parameters explicit.")
TEMPLATES.manual("NXOS-3.5.2", "Define one VSAN per fabric and zone each host to its storage only.")

# 4 configuration backup
TEMPLATES.manual("NXOS-4.1", "conf t; scheduler job <name> with a daily configuration copy; "
                             "scheduler schedule <name>.")
TEMPLATES.manual("NXOS-4.2", "Schedule a copy of the running configuration to a remote repository.")
TEMPLATES.manual("NXOS-4.3", "Alert on every configuration change from the backup host that holds "
                             "the repository.")
