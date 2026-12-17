"""The firewall and router modules: Junos, PAN-OS, BIG-IP, Gaia, VRP, Comware, RouterOS.

Each vendor's dump is built by hand from the commands its module runs, so the
checks are exercised without the device. Every module is also held to the same
two invariants: a compliant dump passes every automatic check, and every rule has
a hardening state.
"""
import sys
from importlib import import_module
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest

from app.modules.benchmark.rules import assemble, evaluate

MODULES = {
    "junos": "app.modules.junos",
    "panos": "app.modules.panos",
    "bigip": "app.modules.bigip",
    "gaia": "app.modules.gaia",
    "huawei": "app.modules.huawei",
    "h3c": "app.modules.h3c",
    "mikrotik": "app.modules.mikrotik",
}

def _panos_device(**changes):
    """The deviceconfig slice, with one setting changed or dropped (None)."""
    lines = {
        "banner": 'set deviceconfig system login-banner "Authorized access only"',
        "permitted-ip": "set deviceconfig system permitted-ip 10.0.0.0/8",
        "disable-http": "set deviceconfig system service disable-http yes",
        "disable-telnet": "set deviceconfig system service disable-telnet yes",
        "idle": "set deviceconfig system idle-timeout 10",
        "ssh": "set deviceconfig system ssh version 2\n"
               "set deviceconfig system ssh root-login no",
        "update-server": "set deviceconfig system update-server "
                         "verify-update-server-identity yes",
        "ntp": "set deviceconfig system ntp-servers primary-ntp-server "
               "ntp-server-address 10.0.0.5\n"
               "set deviceconfig system ntp-servers secondary-ntp-server "
               "ntp-server-address 10.0.0.6",
        "antivirus": "set deviceconfig system update-schedule antivirus recurring hourly",
        "threats": "set deviceconfig system update-schedule threats recurring daily",
        "wildfire": "set deviceconfig system update-schedule wildfire recurring real-time",
        "snmp": "set deviceconfig system snmp-setting access-setting version v3-users name monitor",
        "ha": "set deviceconfig high-availability enabled yes\n"
              "set deviceconfig high-availability peer-ip 10.0.0.2\n"
              "set deviceconfig high-availability link-monitoring",
    }
    for key, value in changes.items():
        if value is None:
            lines.pop(key, None)
        else:
            lines[key] = value
    return "\n".join(lines.values())


def _panos_profiles(**changes):
    # A spyware or vulnerability rule keeps `severity` and `action` as two leaves
    # of the same entry, so `show config running` prints one line for each. The
    # URL filtering profile logs headers with `http-header-logging`;
    # `http-header-insertion` is the different feature that adds them to the
    # request.
    lines = {
        "virus": "set shared profiles virus strict decoders ftp action reset-both",
        "ml": "set shared profiles virus strict inline-ml enabled",
        "spyware": "set shared profiles spyware strict rules simple-critical severity critical\n"
                   "set shared profiles spyware strict rules simple-critical action block\n"
                   "set shared profiles spyware strict rules simple-high severity high\n"
                   "set shared profiles spyware strict rules simple-high action block\n"
                   "set shared profiles spyware strict rules simple-critical dns-sinkhole yes\n"
                   "set shared profiles spyware strict cloud-inline-analysis yes",
        "vulnerability": "set shared profiles vulnerability strict rules crit severity critical\n"
                         "set shared profiles vulnerability strict rules crit action reset-both\n"
                         "set shared profiles vulnerability strict rules high severity high\n"
                         "set shared profiles vulnerability strict rules high action reset-both\n"
                         "set shared profiles vulnerability strict cloud-inline-analysis yes",
        "url": "set shared profiles url-filtering strict adult action block\n"
               "set shared profiles url-filtering strict http-header-logging user-agent yes\n"
               "set shared profiles url-filtering strict http-header-logging referer yes\n"
               "set shared profiles url-filtering strict http-header-logging x-forwarded-for yes\n"
               "set shared profiles url-filtering strict cloud-inline-analysis yes\n"
               "set shared profiles url-filtering strict credential-enforcement mode block",
        "data": "set shared profiles data-filtering strict alert-threshold 1",
        "wildfire": "set shared profiles wildfire strict cloud-inline-analysis yes",
    }
    for key, value in changes.items():
        if value is None:
            lines.pop(key, None)
        else:
            lines[key] = value
    return "\n".join(lines.values())


GOOD = {
    "junos": dict(
        JUNOS_VERSION="Junos: 21.4R3.15\nModel: mx204",
        JUNOS_INTERFACES="set interfaces ge-0/0/0 description uplink\n"
                         "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\n"
                         "set interfaces fxp0 unit 0 family inet address 192.0.2.10/24\n"
                         "set interfaces lo0 unit 0 family inet address 10.0.0.254/32\n"
                         "set interfaces lo0 unit 0 family inet filter input protect-re",
        JUNOS_PROTOCOLS="set protocols bgp group ibgp type internal\n"
                        "set protocols bgp group ibgp neighbor 10.0.0.2 authentication-key <configured>\n"
                        "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication "
                        "ipsec sa ospf-sa\n"
                        "set protocols isis interface ge-0/0/0.0 hello-authentication-type sha-1\n"
                        "set protocols isis interface ge-0/0/0.0 hello-authentication-key <configured>\n"
                        "set protocols rip group lan neighbor ge-0/0/0.0 authentication-type md5\n"
                        "set protocols rip group lan neighbor ge-0/0/0.0 check-zero",
        JUNOS_SNMP="set snmp community readonly authorization read-only\n"
                   "set snmp community readonly clients 10.0.0.0/8\n"
                   "set snmp client-list mgmt 10.0.0.0/8\n"
                   "set snmp client-list mgmt default restrict\n"
                   "set snmp v3 usm local-engine user monitor authentication-sha "
                   "authentication-password <configured>\n"
                   "set snmp v3 usm local-engine user monitor privacy-aes128 "
                   "privacy-password <configured>\n"
                   "set snmp interface fxp0.0",
        JUNOS_SYSTEM="set system authentication-order radius\n"
                     "set system authentication-order password\n"
                     "set system diag-port-authentication encrypted-password <configured>\n"
                     "set system pic-console-authentication encrypted-password <configured>\n"
                     "set system encrypt-configuration-files\n"
                     "set system time-zone UTC\n"
                     "set system host-name edge-rtr-1\n"
                     "set system default-address-selection\n"
                     "set system no-redirects\n"
                     "set system no-redirects-ipv6",
        JUNOS_LOGIN="set system login user ops class noc\n"
                    "set system login class noc permissions view\n"
                    "set system login class noc idle-timeout 10\n"
                    "set system login class noc deny-commands \"start shell\"\n"
                    "set system login retry-options tries-before-disconnect 3\n"
                    "set system login retry-options backoff-threshold 2\n"
                    "set system login retry-options backoff-factor 5\n"
                    "set system login retry-options minimum-time 20\n"
                    "set system login retry-options lockout-period 30\n"
                    "set system login message \"Authorized access only\"\n"
                    "set system login password change-type character-sets\n"
                    "set system login password minimum-changes 4\n"
                    "set system login password minimum-length 10\n"
                    "set system login password format sha512",
        JUNOS_NTP="set system ntp server 10.0.0.5 key 1\n"
                  "set system ntp server 10.0.0.6 key 2\n"
                  "set system ntp boot-server 10.0.0.5\n"
                  "set system ntp authentication-key 1 type sha1 value <configured>\n"
                  "set system ntp authentication-key 2 type sha1 value <configured>",
        JUNOS_SYSLOG="set system syslog host 10.0.0.9 any informational\n"
                     "set system syslog host 10.0.0.10 any informational\n"
                     "set system syslog file messages any any\n"
                     "set system syslog file messages firewall any\n"
                     "set system syslog file messages authorization any\n"
                     "set system syslog file messages interactive-commands any",
        JUNOS_SERVICES="set system services ssh root-login deny\n"
                       "set system services ssh connection-limit 10\n"
                       "set system services ssh rate-limit 4\n"
                       "set system services ssh ciphers [ aes128-gcm@openssh.com "
                       "aes256-gcm@openssh.com ]\n"
                       "set system services ssh macs [ hmac-sha2-256 hmac-sha2-512 ]\n"
                       "set system services ssh key-exchange [ ecdh-sha2-nistp256 "
                       "ecdh-sha2-nistp384 ecdh-sha2-nistp521 ]\n"
                       "set system services ssh hostkey-algorithm no-ssh-dss\n"
                       "set system services ssh hostkey-algorithm no-ssh-rsa\n"
                       "set system services ssh hostkey-algorithm no-ssh-ed25519\n"
                       "set system services web-management https pki-local-certificate "
                       "corp-cert idle-timeout 10 session-limit 5 interface fxp0.0\n"
                       "set system services netconf rate-limit 10\n"
                       "set system services netconf connection-limit 5\n"
                       "set system services xnm-ssl connection-limit 5\n"
                       "set system services xnm-ssl rate-limit 10\n"
                       "set system services rest https server-certificate corp-cert "
                       "mutual-authentication corp-ca cipher-list [ aes-128-gcm "
                       "aes-256-gcm ]\n"
                       "set system services rest https addresses 192.0.2.10\n"
                       "set system services rest control allowed-sources 192.0.2.0/24\n"
                       "set system services rest connection-limit 5",
        JUNOS_ACCOUNTING="set system accounting destination tacplus server 10.0.0.7 secret "
                         "<configured>\n"
                         "set system accounting events login\n"
                         "set system accounting events change-log\n"
                         "set system accounting events interactive-commands",
        JUNOS_ARCHIVAL="set system archival configuration transfer-on-commit\n"
                       "set system archival configuration archive-sites \"scp://backup@10.0.0.20/\"",
        JUNOS_RADIUS="set system radius-server 10.0.0.7 secret <configured> source-address "
                     "10.0.0.1\n"
                     "set system radius-options password-protocol mschap-v2",
        JUNOS_TACPLUS="set system tacplus-server 10.0.0.8 secret <configured> source-address "
                      "10.0.0.1",
        JUNOS_ROOT="set system root-authentication encrypted-password <configured>",
        JUNOS_PORTS="set system ports auxiliary disable\n"
                    "set system ports console disabled\n"
                    "set system ports console log-out-on-disconnect",
        JUNOS_INTERNET="set system internet-options icmpv4-rate-limit packet-rate 20\n"
                       "set system internet-options icmpv6-rate-limit packet-rate 20\n"
                       "set system internet-options no-ip-source-quench\n"
                       "set system internet-options tcp-drop-synfin-set\n"
                       "set system internet-options no-tcp-reset drop-all-tcp\n"
                       "set system internet-options no-multicast-echo\n"
                       "set system internet-options no-ping-record-route\n"
                       "set system internet-options no-ping-time-stamp",
        JUNOS_FIREWALL="set firewall filter protect-re term mgmt from source-address 10.0.0.0/8\n"
                       "set firewall filter protect-re term mgmt then accept",
        JUNOS_SECURITY="set security zones security-zone trust interfaces ge-0/0/0.0",
        JUNOS_CHASSIS="set chassis fpc 0 pic 0 console authentication encrypted-password "
                      "<configured>",
    ),
    "panos": dict(
        PANOS_VERSION="sw-version: 10.2.4\nmodel: PA-3220",
        PANOS_DEVICE=_panos_device(),
        PANOS_MGMT="set mgt-config users jdoe phash <configured>\n"
                   "set mgt-config password-complexity minimum-length 12\n"
                   "set mgt-config password-complexity minimum-uppercase-letters 1\n"
                   "set mgt-config password-complexity minimum-lowercase-letters 1\n"
                   "set mgt-config password-complexity minimum-numeric-letters 1\n"
                   "set mgt-config password-complexity minimum-special-characters 1\n"
                   "set mgt-config password-complexity password-change-period 90\n"
                   "set mgt-config password-complexity new-password-differs-by-characters 3\n"
                   "set mgt-config password-complexity password-reuse-limit 24",
        PANOS_NETPROFILES="set network profiles interface-management-profile mgmt "
                          "permitted-ip 10.0.0.0/8\n"
                          "set network profiles interface-management-profile mgmt ssh yes\n"
                          "set network profiles interface-management-profile mgmt https yes\n"
                          "set network profiles zone-protection-profile zp flood tcp-syn "
                          "action syn-cookies\n"
                          "set network profiles zone-protection-profile zp flood icmp enable yes\n"
                          "set network profiles zone-protection-profile zp flood udp enable yes\n"
                          "set network profiles zone-protection-profile zp flood other-ip enable yes\n"
                          "set network profiles zone-protection-profile zp scan-20 action block-ip\n"
                          "set network profiles zone-protection-profile zp discard-ip-spoof yes",
        PANOS_RULES="set rulebase security rules allow-web source 10.0.0.0/8\n"
                    "set rulebase security rules allow-web destination any\n"
                    "set rulebase security rules allow-web application web-browsing\n"
                    "set rulebase security rules allow-web service application-default\n"
                    "set rulebase security rules allow-web action allow\n"
                    "set rulebase security rules allow-web profile-setting group strict",
        PANOS_DECRYPT="set rulebase decryption rules ssl type forward-proxy",
        PANOS_PROFILES=_panos_profiles(),
        PANOS_SERVER_PROFILES="set shared server-profile syslog SYSLOG server s1 address 10.0.0.5 "
                              "port 514\n"
                              "set shared server-profile snmp-trap t1 address 10.0.0.6 "
                              "port 162\n"
                              "set shared server-profile snmp-trap t1 version v3",
        PANOS_LOGSET="set shared log-settings syslog to-syslog servers syslog",
        PANOS_CONTENT="set deviceconfig system content-id allow-forward-decrypted-content yes",
        PANOS_AUTH="set shared authentication-profile corp method ldap\n"
                   "set shared authentication-profile corp lockout failed-attempts 5\n"
                   "set shared authentication-profile corp lockout lockout-time 30",
        PANOS_USERID="set deviceconfig system user-id-agent enable-probing no",
    ),
    "bigip": dict(
        BIGIP_VERSION="Version 17.1.0",
        BIGIP_HTTPD="sys httpd {\n    inactivity-timeout 600\n    ssl-protocol "
                    "\"TLSv1.2 TLSv1.3\"\n    allow { 10.0.0.0/8 }\n}",
        BIGIP_REMOTE_USER="auth remote-user {\n    default-role no-access\n"
                          "    default-partition-access Common\n    terminal-access disabled\n}",
        BIGIP_AUTH_SOURCE="auth source {\n    type radius\n}",
        BIGIP_USERS="auth user jdoe {\n    encrypted-password <configured>\n}",
        BIGIP_POLICY="auth password-policy {\n    minimum-length 12\n    password-memory 24\n"
                     "    max-login-failures 3\n}",
        BIGIP_SSHD="sys sshd {\n    inactivity-timeout 600\n}",
        BIGIP_SYSLOG="sys syslog {\n    remote-servers {\n        mgmt { host 10.0.0.5 }\n    }\n}",
        BIGIP_NTP="sys ntp {\n    servers { 10.0.0.5 10.0.0.6 }\n}",
        BIGIP_SNMP="sys snmp {\n    users {\n        monitor { auth-protocol sha }\n    }\n}",
        BIGIP_GLOBAL='sys global-settings {\n    gui-setup {\n        banner-text '
                     '"Authorized access only"\n    }\n}',
        BIGIP_ROOT='sys db systemauth.disablerootlogin {\n    value "true"\n}',
        BIGIP_SELF="net self mgmt-ip {\n    allow-service default\n}",
        BIGIP_PROVISION="sys provision ltm {\n    level nominal\n}",
    ),
    "gaia": dict(
        GAIA_VERSION="Product version Check Point Gaia R81.20",
        GAIA_SSH="set ssh server enable\nset ssh server version v2\nset ssh server allow-root-login false\n"
                "set ssh server allowed-client 10.0.0.0/8",
        GAIA_TELNET="(no output)",
        GAIA_WEB="set web https enable",
        GAIA_USERS="set user jdoe password <configured>",
        GAIA_AUTH="set password-controls min-password-length 12",
        GAIA_SESSION="set session timeout 10",
        GAIA_SYSLOG="set syslog auditlogs add 10.0.0.5 logswitch on",
        GAIA_NTP="set ntp server primary 10.0.0.5 version 4\nset timezone UTC",
        GAIA_SNMP="set snmp agent version 3\nset snmp agent privacy\n"
                  "set snmp agent snmp-trap-receiver 10.0.0.5",
        GAIA_MESSAGE="set message Authorized access only",
        GAIA_IFACES="set interface eth1 state on",
        GAIA_RADIUS="set aaa tacacs-servers priority 1 10.0.0.7",
        GAIA_ROLES="set role adminRole",
        GAIA_LOGS="set syslog auditlogs add 10.0.0.5 logswitch on",
        GAIA_BACKUP="add backup local filename backup.tgz",
        GAIA_UPDATE="set installer download path /tmp",
    ),
    "huawei": dict(
        HUAWEI_VERSION="Huawei Versatile Routing Platform Software\n"
                       "VRP (R) software, Version 8.180 (AR6000 V300R019C10SPC200)",
        HUAWEI_SSH="stelnet server enable",
        HUAWEI_TELNET="(no output)",
        HUAWEI_HTTP="(no output)",
        HUAWEI_AAA="local-aaa-user password policy administrator",
        HUAWEI_USERS="local-user jdoe password irreversible-cipher ***",
        HUAWEI_SNMP="snmp-agent sys-info version v3\n"
                    "snmp-agent usm-user v3 monitor authentication-mode sha cipher *** privacy-mode aes128\n"
                    "snmp-agent target-host trap address udp-domain 10.0.0.8 params securityname monitor v3",
        HUAWEI_LOG="info-center loghost 10.0.0.5\ninfo-center source default channel 2 log level warning",
        HUAWEI_NTP="ntp-service unicast-server 10.0.0.5",
        HUAWEI_HEADER='header login information "Authorized access only"',
        HUAWEI_VTY="user-interface vty 0 4\n authentication-mode aaa\n idle-timeout 10 0\n acl 2000 inbound",
        HUAWEI_ACL="acl 2000",
        HUAWEI_LLDP="undo lldp enable",
        HUAWEI_IFACES="interface GigabitEthernet0/0/1\n shutdown\n port-security enable",
        HUAWEI_RADIUS="radius-server template corp",
        HUAWEI_BANNER="header login information \"Authorized access only\"",
        HUAWEI_STP="stp bpdu-protection",
        HUAWEI_NET="(no output)",
        HUAWEI_VTY2="protocol inbound ssh",
        HUAWEI_CLOCK="clock timezone UTC add 00:00:00",
    ),
    "h3c": dict(
        H3C_VERSION="H3C Comware Software, Version 7.1.070",
        H3C_SSH="ssh server enable",
        H3C_TELNET="(no output)",
        H3C_HTTP="(no output)",
        H3C_USERS="local-user jdoe password cipher ***",
        H3C_VTY="user-interface vty 0 4\n authentication-mode scheme\n idle-timeout 10 0\n acl 2000 inbound",
        H3C_POLICY="password-control enable",
        H3C_SNMP="snmp-agent sys-info version v3\n"
                 "snmp-agent usm-user v3 monitor authentication-mode sha cipher *** privacy-mode aes128\n"
                 "snmp-agent target-host trap address udp-domain 10.0.0.8 params securityname monitor v3",
        H3C_LOG="info-center loghost 10.0.0.5\ninfo-center source default loglevel warning",
        H3C_NTP="ntp-service unicast-server 10.0.0.5",
        H3C_HEADER='header login "Authorized access only"',
        H3C_LLDP="undo lldp enable",
        H3C_IFACES="interface GigabitEthernet1/0/1\n shutdown\n port-security enable",
        H3C_RADIUS="radius scheme corp",
        H3C_STP="stp bpdu-protection",
        H3C_NET="(no output)",
        H3C_CLOCK="clock timezone UTC add 00:00:00",
        H3C_VTY2="protocol inbound ssh",
    ),
    "mikrotik": dict(
        MIKROTIK_VERSION="uptime: 1d\nversion: 7.14.3\nboard-name: RB4011",
        MIKROTIK_SERVICES="Flags: X - disabled\n #   NAME     PORT\n 0 X telnet   23\n 1 X ftp      21\n"
                          " 2 X www      80\n 3   ssh      22    10.0.0.0/8\n 4 X api      8728\n 5 X api-ssl  8729\n"
                          " 6 X winbox   8291\n login-attempts: 3",
        MIKROTIK_USERS=" #   NAME    GROUP\n 0   jdoe    read",
        MIKROTIK_GROUPS=" #   NAME  POLICY",
        MIKROTIK_SNMP="enabled: no\ntrap-target: 10.0.0.5\ntrap-version: 3",
        MIKROTIK_SNMP_COMMUNITIES="(no output)",
        MIKROTIK_LOGGING="topics: info\ntopics: critical,error,warning",
        MIKROTIK_LOGGING_ACTIONS="name: remote\ntarget: remote\nremote-address: 10.0.0.5",
        MIKROTIK_NTP="enabled: yes\nservers: 10.0.0.5",
        MIKROTIK_NOTE="show-at-login: yes\nnote: Authorized access only",
        MIKROTIK_FIREWALL="chain=input action=drop",
        MIKROTIK_IFACES="0 X ether2",
        MIKROTIK_NEIGHBOR="discover-interface-list: LAN",
        MIKROTIK_DISCOVERY="discover-interface-list: LAN",
        MIKROTIK_BANDWIDTH="(no output)",
        MIKROTIK_DHCP="(no output)",
        MIKROTIK_IPV6="interface: ether1\nadvertise: no",
        MIKROTIK_SCHEDULER=" #   NAME  START",
        MIKROTIK_SCRIPTS="(no output)",
        MIKROTIK_PACKAGES="system",
    ),
}

WEAK = {
    "junos": [({"JUNOS_SNMP": "set snmp community public authorization read-only"}, "JUNOS-5.1"),
              ({"JUNOS_SNMP": "set snmp community ro authorization read-write"}, "JUNOS-5.2"),
              ({"JUNOS_SERVICES": "set system services ssh root-login allow"}, "JUNOS-6.10.1.5"),
              ({"JUNOS_SERVICES": "set system services telnet"}, "JUNOS-6.10.6"),
              ({"JUNOS_SERVICES": "set system services ftp"}, "JUNOS-6.10.8"),
              ({"JUNOS_LOGIN": "set system login password minimum-length 6"}, "JUNOS-6.6.11"),
              ({"JUNOS_LOGIN": "set system login password format md5"}, "JUNOS-6.6.12"),
              ({"JUNOS_SYSTEM": "set system time-zone Europe/Berlin"}, "JUNOS-6.18"),
              ({"JUNOS_NTP": "set system ntp server 10.0.0.5 key 1\n"
                             "set system ntp server 10.0.0.6 key 1"}, "JUNOS-6.7.6"),
              ({"JUNOS_INTERNET": "set system internet-options icmpv4-rate-limit packet-rate 20"},
               "JUNOS-6.5.4"),
              ({"JUNOS_ARCHIVAL": "set system archival configuration archive-sites \"ftp://x/\""},
               "JUNOS-6.2.3"),
              ({"JUNOS_SYSLOG": "set system syslog host 10.0.0.9 any informational"}, "JUNOS-6.12.2")],
    "panos": [({"PANOS_DEVICE": _panos_device(banner=None)}, "PANOS-1.1.2"),
              ({"PANOS_DEVICE": _panos_device(**{"permitted-ip": None})}, "PANOS-1.2.1"),
              ({"PANOS_DEVICE": _panos_device(**{"disable-http": None})}, "PANOS-1.2.3"),
              ({"PANOS_DEVICE": _panos_device(**{"disable-telnet": None})}, "PANOS-1.2.3"),
              ({"PANOS_MGMT": "set mgt-config password-complexity minimum-length 8"}, "PANOS-1.3.2"),
              ({"PANOS_DEVICE": _panos_device(idle="set deviceconfig system idle-timeout 30")},
               "PANOS-1.4.1"),
              ({"PANOS_DEVICE": _panos_device(snmp="set deviceconfig system snmp-setting "
                                                   "access-setting version v2c")}, "PANOS-1.5.1"),
              ({"PANOS_DEVICE": _panos_device(ntp="set deviceconfig system ntp-servers "
                                                   "primary-ntp-server ntp-server-address 10.0.0.5")},
               "PANOS-1.6.2"),
              ({"PANOS_DEVICE": _panos_device(antivirus="set deviceconfig system update-schedule "
                                                         "antivirus recurring daily")}, "PANOS-4.1"),
              ({"PANOS_PROFILES": _panos_profiles(virus="set shared profiles virus strict "
                                                         "decoders ftp action alert")}, "PANOS-6.1"),
              ({"PANOS_RULES": "set rulebase security rules allow-all source any\n"
                               "set rulebase security rules allow-all destination any\n"
                               "set rulebase security rules allow-all application any\n"
                               "set rulebase security rules allow-all action allow"}, "PANOS-7.1"),
              ({"PANOS_RULES": "set rulebase security rules allow-all source 10.0.0.0/8\n"
                               "set rulebase security rules allow-all destination any\n"
                               "set rulebase security rules allow-all application web-browsing\n"
                               "set rulebase security rules allow-all service any\n"
                               "set rulebase security rules allow-all action allow"}, "PANOS-7.2")],
    "bigip": [({"BIGIP_HTTPD": "sys httpd {\n    ssl-protocol \"TLSv1.0\"\n}"}, "BIGIP-3.2"),
              ({"BIGIP_HTTPD": "sys httpd {\n    allow { all }\n}"}, "BIGIP-3.3"),
              ({"BIGIP_HTTPD": "sys httpd {\n    inactivity-timeout 1800\n}"}, "BIGIP-3.1"),
              ({"BIGIP_AUTH_SOURCE": "auth source {\n    type ldap\n}"}, "BIGIP-2.1"),
              ({"BIGIP_REMOTE_USER": "auth remote-user {\n    default-role guest\n}"},
               "BIGIP-2.4"),
              ({"BIGIP_REMOTE_USER": "auth remote-user {\n    terminal-access enabled\n}"},
               "BIGIP-2.6"),
              ({"BIGIP_REMOTE_USER": "auth remote-user {\n    default-partition-access all\n}"},
               "BIGIP-2.5")],
    "gaia": [({"GAIA_TELNET": "set telnet server enable"}, "GAIA-2.2"),
             ({"GAIA_SSH": "set ssh server enable"}, "GAIA-2.5"),
             ({"GAIA_USERS": "set user admin password x"}, "GAIA-3.5"),
             ({"GAIA_RADIUS": "(no output)"}, "GAIA-3.4"),
             ({"GAIA_BACKUP": "(no output)"}, "GAIA-8.2"),
             ({"GAIA_WEB": "set web http enable"}, "GAIA-2.3"),
             ({"GAIA_SNMP": "set snmp community public"}, "GAIA-5.1")],
    "huawei": [({"HUAWEI_TELNET": "telnet server enable"}, "HUAWEI-2.3"),
               ({"HUAWEI_VTY2": "(no output)"}, "HUAWEI-2.6"),
               ({"HUAWEI_USERS": "local-user admin password irreversible-cipher x"}, "HUAWEI-3.6"),
               ({"HUAWEI_RADIUS": "(no output)"}, "HUAWEI-3.5"),
               ({"HUAWEI_NET": "ftp server enable"}, "HUAWEI-2.7"),
               ({"HUAWEI_SNMP": "snmp-agent community read cipher ***"}, "HUAWEI-5.1"),
               ({"HUAWEI_VTY": "user-interface vty 0 4\n authentication-mode password"}, "HUAWEI-3.1")],
    "h3c": [({"H3C_TELNET": "telnet server enable"}, "H3C-2.3"),
            ({"H3C_VTY2": "(no output)"}, "H3C-2.6"),
            ({"H3C_USERS": "local-user admin password cipher x"}, "H3C-3.6"),
            ({"H3C_RADIUS": "(no output)"}, "H3C-3.5"),
            ({"H3C_NET": "ftp server enable"}, "H3C-2.7"),
            ({"H3C_HTTP": "ip http enable"}, "H3C-2.4"),
            ({"H3C_SNMP": "snmp-agent community read cipher ***"}, "H3C-5.1")],
    "mikrotik": [({"MIKROTIK_SERVICES": " #   NAME  PORT\n 0   telnet 23\n 3   ssh 22"}, "MIKROTIK-2.1"),
                 ({"MIKROTIK_USERS": " #   NAME  GROUP\n 0   admin  full"}, "MIKROTIK-3.3"),
                 ({"MIKROTIK_DISCOVERY": "discover-interface-list: all"}, "MIKROTIK-7.3"),
                 ({"MIKROTIK_SCHEDULER": " #   NAME\n 0   backup"}, "MIKROTIK-8.2"),
                 ({"MIKROTIK_SNMP": "enabled: yes", "MIKROTIK_SNMP_COMMUNITIES": " 0   public"}, "MIKROTIK-5.1"),
                 ({"MIKROTIK_FIREWALL": "chain=input action=accept"}, "MIKROTIK-8.1")],
}


def _module(key):
    """The package with its rules, collect and hardening modules loaded."""
    package = MODULES[key]
    import_module(f"{package}.collect")
    import_module(f"{package}.hardening")
    return import_module(f"{package}.rules")


def _dump(key, **overrides):
    sections = dict(GOOD[key])
    sections.update(overrides)
    return assemble(sections)


def _findings(key, dump):
    rules = _module(key)
    report = evaluate(dump, rules.build_rules(), rules.JSON_SECTIONS)
    return {f["id"]: f for f in report["findings"]}


@pytest.mark.parametrize("key", sorted(MODULES))
def test_a_compliant_device_passes_every_automatic_check(key):
    findings = _findings(key, _dump(key))
    failed = [fid for fid, f in findings.items() if not f["manual"] and not f["error"] and not f["compliant"]]
    assert not failed, (key, failed)


@pytest.mark.parametrize("key", sorted(MODULES))
def test_each_weak_setting_fails_its_check(key):
    for overrides, rule_id in WEAK[key]:
        findings = _findings(key, _dump(key, **overrides))
        assert findings[rule_id]["compliant"] is False, (key, rule_id)


@pytest.mark.parametrize("key", sorted(MODULES))
def test_every_rule_has_a_hardening_state(key):
    rules = _module(key)
    templates = import_module(f"{MODULES[key]}.hardening").TEMPLATES
    for rule in rules.build_rules():
        assert rule.id in templates.templates, (key, rule.id)


def test_the_gaia_community_string_is_named_by_the_operator():
    """5.1 cannot be closed without knowing the string, so the fix takes it and
    deletes exactly that one; the audit still reports any community left."""
    from app.modules.gaia.hardening import TEMPLATES

    template = TEMPLATES.get("GAIA-5.1")
    assert not template.manual_only and template.verify_by_reaudit
    assert TEMPLATES.missing("GAIA-5.1", {}) == ["SNMP_COMMUNITY"]
    assert TEMPLATES.statements("GAIA-5.1", {"SNMP_COMMUNITY": "public"}) == [
        "delete snmp community public"]


@pytest.mark.parametrize("key", sorted(MODULES))
def test_a_rejected_command_is_not_scored(key):
    """The version section is the gate; a rejected command there is a failure to
    collect, not an empty device."""
    rules = _module(key)
    collect = import_module(f"{MODULES[key]}.collect")
    version_section = getattr(collect, "VERSION_SECTION", None) or next(iter(collect.COMMANDS))
    with pytest.raises(ValueError):
        rules.rules_for(assemble({version_section: "CMD_ERROR: % Invalid input"}))


@pytest.mark.parametrize("key", sorted(MODULES))
def test_the_description_names_the_release(key):
    assert "unknown" not in _module(key).describe(_dump(key))
