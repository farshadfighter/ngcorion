"""
Cisco IOS XR remediation.

Every fix is written out as the exact configuration commands. None runs
automatically: an IOS XR change is applied in a commit that takes effect at once,
and this product has no guard that can roll a commit back yet. An AAA line with an
unreachable server or an access-group on the management interface locks the
operator out.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("IOSXR-1.1", "Upgrade to a supported IOS XR release (7.x or newer).")
TEMPLATES.manual("IOSXR-1.2", "Change the default username and password at first login.")
TEMPLATES.manual("IOSXR-2.1", "ssh server v2")
TEMPLATES.manual("IOSXR-2.2", "telnet vrf default ipv4 server disable")
TEMPLATES.manual("IOSXR-2.3", "http server disable")
TEMPLATES.manual("IOSXR-3.1", "aaa authentication login default group <tacacs-group> local")
TEMPLATES.manual("IOSXR-3.2", "username <name> group <group> secret 10 <hash>")
TEMPLATES.manual("IOSXR-3.3", "Store secrets as type 10 (or 9); a type 7 secret is trivially "
                              "reversible.")
TEMPLATES.manual("IOSXR-4.1", "logging <address>")
TEMPLATES.manual("IOSXR-4.2", "logging trap informational")
TEMPLATES.manual("IOSXR-4.3", "ntp server <address>")
TEMPLATES.manual("IOSXR-4.4", "ntp authentication-key <id> md5 <key>")
TEMPLATES.manual("IOSXR-5.1", "no snmp-server community <name>; use SNMPv3 users instead.")
TEMPLATES.manual("IOSXR-5.2", "snmp-server user <name> <group> v3 auth sha <key> priv aes 128 <key>")
TEMPLATES.manual("IOSXR-6.1", "banner motd ^ Authorized access only ^")
TEMPLATES.manual("IOSXR-6.2", "line console; exec-timeout 10; line default; exec-timeout 10")
TEMPLATES.manual("IOSXR-7.1", "no cdp (or cdp on the specific interfaces that need it).")
TEMPLATES.manual("IOSXR-7.2", "shutdown every interface that is not in use.")
TEMPLATES.manual("IOSXR-8.1", "control-plane; management-plane; allow <peer> <protocol>")
TEMPLATES.manual("IOSXR-8.2", "vty-pool default 0 99 line-template default")
TEMPLATES.manual("IOSXR-9.1", "Apply an access-list to the management interfaces and the VTY lines.")
TEMPLATES.manual("IOSXR-9.2", "Keep the commit history and set a commit comment on every change; "
                              "enable auto-rollback.")
