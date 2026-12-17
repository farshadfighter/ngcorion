"""Synthetic IOS XR configuration shared across regression tests."""

from app.modules.benchmark.rules import assemble


def xr_good(**overrides):
    sections = dict(
        IOSXR_VERSION="Cisco IOS XR Software, Version 7.5.2\nCopyright (c) 2023 by Cisco Systems",
        IOSXR_AAA="tacacs-server host 10.0.0.7 port 49\n key 7 ***\n"
                  "tacacs-server host 10.0.0.8 port 49\n key 7 ***\n"
                  "aaa group server tacacs+ TACACS\n server 10.0.0.7\n server 10.0.0.8\n"
                  "aaa authentication login default group TACACS local\n"
                  "aaa authorization commands default group TACACS local\n"
                  "aaa accounting exec default start-stop group TACACS\n"
                  "aaa accounting commands default start-stop group TACACS\n"
                  "aaa accounting network default start-stop group TACACS\n"
                  "aaa accounting system default start-stop group TACACS",
        IOSXR_USERS="username admin\n group root-lr\n secret 10 $6$abc\n!",
        IOSXR_HOSTNAME="hostname edge-rtr-1",
        IOSXR_SSH="ssh server v2\nssh timeout 60",
        IOSXR_CDP="no cdp",
        IOSXR_SMALL_SERVERS="(no output)",
        IOSXR_LOGGING="logging trap informational\nlogging buffered 64000\n"
                      "logging 10.0.0.5 vrf default severity informational\n"
                      "logging source-interface Loopback0",
        IOSXR_LOGGING_STATE="Syslog logging: enabled (0 messages dropped, 0 flushes, 0 overruns)",
        IOSXR_TIMESTAMPS="service timestamps log datetime msec",
        IOSXR_SNMP="snmp-server group NMS v3 priv\n"
                   "snmp-server user monitor NMS v3 auth sha *** priv aes 128 ***\n"
                   "snmp-server host 10.0.0.8 traps version 3 priv monitor\n"
                   "snmp-server traps snmp authentication",
        IOSXR_SNMP_USER="monitor\n  Engine ID: 8000000903000A0B0C0D\n"
                        "  auth protocol: sha\n  priv protocol: aes 128",
        IOSXR_TELNET="telnet vrf default ipv4 server disable",
        IOSXR_VTY="vty-pool default 0 99 line-template default",
        IOSXR_LINES="line console\n exec-timeout 10 0\n login authentication default\n"
                    " accounting exec default\n accounting commands default\n"
                    "line default\n exec-timeout 10 0\n login authentication default\n"
                    " accounting exec default\n accounting commands default\n"
                    " transport input ssh\n authorization commands default",
        IOSXR_BANNER="banner login ^ Authorized access only ^\n"
                     "banner exec ^ Authorized access only ^",
        IOSXR_PWDENC="service password-encryption",
        IOSXR_CONTROL="control-plane\n management-plane\n  inband\n   interface Loopback0\n"
                      "    allow SSH peer address ipv4 192.0.2.1\n  out-of-band\n   interface MgmtEth0/RP0/CPU0/0\n"
                      "    allow SNMP peer address ipv4 192.0.2.2",
        IOSXR_KEYCHAIN="key chain CHAIN\n key 1\n  key-string 7 ***",
        IOSXR_EIGRP="router eigrp 100\n address-family ipv4\n  interface Loopback1\n"
                    "   authentication keychain CHAIN",
        IOSXR_OSPF="router ospf 1\n address-family ipv4\n  area 0\n"
                   "   authentication keychain CHAIN",
        IOSXR_ISIS="router isis 1\n lsp-password keychain CHAIN\n interface Gi0/0/0/0\n"
                   "  hello-password keychain CHAIN",
        IOSXR_RIP="router rip\n interface Gi0/0/0/0\n  authentication keychain CHAIN mode md5",
        IOSXR_NTP="ntp server 10.0.0.5\nntp authentication-key 1 md5 ***",
        IOSXR_VRRP="router vrrp\n interface Gi0/0/0/0\n  address-family ipv4\n   vrrp 1\n"
                   "    text-authentication ***",
        IOSXR_HSRP="router hsrp\n interface Gi0/0/0/0\n  address-family ipv4\n   hsrp 1\n"
                   "    authentication ***",
        IOSXR_URPF='interface Gi0/0/0/0\n ipv4 verify unicast source reachable-via rx',
        IOSXR_INTERFACES="Gi0/0/0/0 up up",
        IOSXR_SESSIONS="admin vty0 10.0.0.9",
    )
    sections.update(overrides)
    return assemble(sections)
