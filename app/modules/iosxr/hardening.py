"""
Cisco IOS XR remediation, one entry per control of the CIS Cisco IOS XR
Benchmark v1.0.1.

Every fix is written out as the exact configuration commands and none runs
automatically: an IOS XR change is applied in a commit that takes effect at
once, and this product has no guard that can roll a commit back yet. An AAA line
with an unreachable server or an access-group on the management interface locks
the operator out.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

# Beyond the benchmark: the release gate this rule set adds.
TEMPLATES.manual("IOSXR-0.1", "Upgrade to a supported IOS XR release (7.x or newer).")

# 1.1 authentication
TEMPLATES.manual("IOSXR-1.1.1.1", "tacacs-server host <address> (two or more); aaa group server "
                                  "tacacs+ <group> with both; aaa authentication login default "
                                  "group <group> local")
TEMPLATES.manual("IOSXR-1.1.1.2", "radius-server host <address> (two or more); aaa group server "
                                  "radius <group> with both; aaa authentication login default "
                                  "group <group> local")
TEMPLATES.manual("IOSXR-1.1.2.1", "line console login authentication default; "
                                  "aaa authentication login default group <group> local")
TEMPLATES.manual("IOSXR-1.1.2.2", "vty-pool default 0 4 line-template default; "
                                  "line default login authentication default")
TEMPLATES.manual("IOSXR-1.1.3.1", "aaa authorization commands default group <group> local; "
                                  "line default; authorization commands default")
TEMPLATES.manual("IOSXR-1.1.4.1", "aaa accounting exec default start-stop group <group>; "
                                  "line console accounting exec default; "
                                  "line default accounting exec default")
TEMPLATES.manual("IOSXR-1.1.4.2", "aaa accounting commands default start-stop group <group>; "
                                  "line console accounting commands default; "
                                  "line default accounting commands default")
TEMPLATES.manual("IOSXR-1.1.4.3", "aaa accounting network default start-stop group <group>")
TEMPLATES.manual("IOSXR-1.1.4.4", "aaa accounting system default start-stop group <group>")
TEMPLATES.manual("IOSXR-1.1.5", "Define a group with only the task IDs each role needs and put "
                                "every administrator in their own account.")

# 1.2 device name and SSH
TEMPLATES.manual("IOSXR-1.2.1", "hostname <name>")
TEMPLATES.manual("IOSXR-1.2.2", "crypto key generate rsa modulus 2048 (or larger).")
TEMPLATES.manual("IOSXR-1.2.3", "ssh timeout 60 (or less)")

# 1.3 discovery and small servers
TEMPLATES.manual("IOSXR-1.3.1", "no cdp (or cdp only on the interfaces that need discovery).")
TEMPLATES.manual("IOSXR-1.3.2", "Remove every tcp-small-servers and udp-small-servers directive.")

# 1.4 logging
TEMPLATES.manual("IOSXR-1.4.1", "logging trap informational")
TEMPLATES.manual("IOSXR-1.4.2", "logging buffered 64000 (or larger)")
TEMPLATES.manual("IOSXR-1.4.3", "logging console critical")
TEMPLATES.manual("IOSXR-1.4.4", "logging host <address> (or logging <address> vrf <vrf>)")
TEMPLATES.manual("IOSXR-1.4.5", "logging trap informational")
TEMPLATES.manual("IOSXR-1.4.6", "service timestamps log datetime msec")
TEMPLATES.manual("IOSXR-1.4.7", "logging source-interface <interface>")

# 1.5 SNMP
TEMPLATES.manual("IOSXR-1.5.1", "no snmp-server community private")
TEMPLATES.manual("IOSXR-1.5.2", "no snmp-server community public")
TEMPLATES.manual("IOSXR-1.5.3", "Give every community read-only access (RO), and prefer SNMPv3 "
                                "users.")
TEMPLATES.manual("IOSXR-1.5.4", "snmp-server community <name> RO <ipv4-acl>")
TEMPLATES.manual("IOSXR-1.5.5", "snmp-server host <address> traps version 3 priv <user>")
TEMPLATES.manual("IOSXR-1.5.6", "snmp-server traps snmp authentication")
TEMPLATES.manual("IOSXR-1.5.7", "snmp-server group <name> v3 priv")
TEMPLATES.manual("IOSXR-1.5.8", "snmp-server user <name> <group> v3 auth sha <key> priv aes 128 "
                                "<key>")

# 1.6 administrative access
TEMPLATES.manual("IOSXR-1.6.1", "telnet vrf default ipv4 server disable; line default; "
                                "transport input ssh")
TEMPLATES.manual("IOSXR-1.6.2", "line default; access-class <acl> ingress")
TEMPLATES.manual("IOSXR-1.6.3", "line console; exec-timeout 10 0")

# 1.7 banners
TEMPLATES.manual("IOSXR-1.7.1", "banner login ^ Authorized access only. All activity is logged. ^")
TEMPLATES.manual("IOSXR-1.7.2", "banner exec ^ Authorized access only. All activity is logged. ^")

# 1.8 local credentials
TEMPLATES.manual("IOSXR-1.8.1", "service password-encryption (AES); store every secret as type 10.")
TEMPLATES.manual("IOSXR-1.8.2", "username <name> group <group> secret 10 <hash> for every local "
                                "account.")
TEMPLATES.manual("IOSXR-1.8.3", "password-policy minimum-length 15, upper-case 1, lower-case 1, "
                                "digits 1, special-char 1.")

# 1.9 management plane
TEMPLATES.manual("IOSXR-1.9", "control-plane; management-plane; under each interface allow only "
                              "ssh and snmp from the management prefixes.")

# 2.1 routing protocol authentication
TEMPLATES.manual("IOSXR-2.1.1.1", "router eigrp <asn>; address-family ipv4; interface <name>; "
                                  "authentication keychain <chain>")
TEMPLATES.manual("IOSXR-2.1.2.1", "router ospf <id>; area <area> authentication keychain <chain>")
TEMPLATES.manual("IOSXR-2.1.3.1", "neighbor <peer>; password <key>")
TEMPLATES.manual("IOSXR-2.1.4.1", "router isis <id>; lsp-password keychain <chain>; interface "
                                  "<name>; hello-password keychain <chain>")
TEMPLATES.manual("IOSXR-2.1.5.1", "router rip; interface <name>; authentication keychain <chain> "
                                  "mode md5")
TEMPLATES.manual("IOSXR-2.1.6", "key chain <name>; key <id>; key-string <type> <value>")

# 2.2 NTP authentication
TEMPLATES.manual("IOSXR-2.2.1.1", "ntp authenticate")
TEMPLATES.manual("IOSXR-2.2.1.2", "ntp authentication-key <id> md5 <key>")
TEMPLATES.manual("IOSXR-2.2.1.3", "ntp trusted-key <id>")
TEMPLATES.manual("IOSXR-2.2.1.4", "ntp server <address> key <id>")
TEMPLATES.manual("IOSXR-2.2.2", "ntp server <address> (an address, not a name)")

# 2.3 and 2.4 first-hop redundancy
TEMPLATES.manual("IOSXR-2.3.1", "router vrrp; interface <name>; address-family ipv4; vrrp <id>; "
                                "text-authentication <password>")
TEMPLATES.manual("IOSXR-2.4.1", "router hsrp; interface <name>; address-family ipv4; hsrp "
                                "<group>; authentication <password>")

# 3 forwarding plane
TEMPLATES.manual("IOSXR-3.1", "interface <name>; ipv4 verify unicast source reachable-via rx (or "
                              "loose where the design needs it).")
