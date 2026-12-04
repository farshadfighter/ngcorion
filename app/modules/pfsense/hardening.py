"""
pfSense remediation, one entry per control of the CIS pfSense Firewall
Benchmark v1.1.1.

Every fix is written out as the exact webConfigurator path or shell command.
None runs automatically: a pfSense change takes effect at once, and this product
has no guard that can roll a configuration back yet. A wrong rule change or an
HTTPS toggle cuts off the administrator.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

# Beyond the benchmark: the release gate this rule set adds.
TEMPLATES.manual("PFSENSE-0.1", "Upgrade to a supported pfSense release (2.5 or newer).")

TEMPLATES.manual("PFSENSE-1.1", "System > Advanced > Admin Access: set the SSH banner.")
TEMPLATES.manual("PFSENSE-1.2", "Services > Auto Config Backup: enable it and register the device.")
TEMPLATES.manual("PFSENSE-1.3", "System > General Setup: set a login message (MOTD).")
TEMPLATES.manual("PFSENSE-1.4", "System > General Setup: set a hostname that names the device's role.")
TEMPLATES.manual("PFSENSE-1.5", "System > General Setup: configure the DNS servers.")
TEMPLATES.manual("PFSENSE-1.6", "System > Advanced > Networking: disable IPv6 where it is not used.")
TEMPLATES.manual("PFSENSE-1.7", "System > Advanced > Admin Access: clear DNS Rebind Check when a "
                               "private resolver needs it.")
TEMPLATES.manual("PFSENSE-1.8", "System > Advanced > Admin Access: enable HTTPS for the "
                               "webConfigurator.")
TEMPLATES.manual("PFSENSE-1.9", "System > High Avail. Sync: configure the peer address.")
TEMPLATES.manual("PFSENSE-2.1", "System > User Manager > Settings: set Session Timeout to 10 "
                               "minutes or less.")
TEMPLATES.manual("PFSENSE-2.2", "System > User Manager > Authentication Servers: add the LDAP or "
                               "RADIUS server.")
TEMPLATES.manual("PFSENSE-2.3", "System > Advanced > Admin Access: enable the serial console menu "
                               "and disable the console.")
TEMPLATES.manual("PFSENSE-2.4", "System > User Manager: disable the default accounts or set strong "
                               "passwords.")
TEMPLATES.manual("PFSENSE-3.1", "System > User Manager: disable every account that is not an "
                               "active administrator.")
TEMPLATES.manual("PFSENSE-3.2", "System > Advanced > Admin Access: set the login protection "
                               "threshold to 30 or less.")
TEMPLATES.manual("PFSENSE-3.3", "System > Advanced > Admin Access: set the login protection block "
                               "time to 300 s or more.")
TEMPLATES.manual("PFSENSE-3.4", "Change the admin password from the default (admin/pfsense).")
TEMPLATES.manual("PFSENSE-4.1.1", "Firewall > Rules: replace Any in the destination with the "
                                 "networks the rule needs.")
TEMPLATES.manual("PFSENSE-4.1.2", "Firewall > Rules: replace Any in the source with the networks "
                                 "the rule needs.")
TEMPLATES.manual("PFSENSE-4.1.3", "Firewall > Rules: replace Any in the destination port with the "
                                 "ports the rule needs.")
TEMPLATES.manual("PFSENSE-4.1.4", "Review every rule's state counters and delete the rules that "
                                 "carry no traffic.")
TEMPLATES.manual("PFSENSE-4.1.5", "Firewall > Rules: enable logging on every rule.")
TEMPLATES.manual("PFSENSE-4.1.6", "Restrict the ICMP rules to the sources that need them and "
                                 "rate-limit echo requests.")
TEMPLATES.manual("PFSENSE-5.1.1", "Services > SNMP: add the trap receivers.")
TEMPLATES.manual("PFSENSE-5.1.2", "Services > SNMP: enable the trap sender.")
TEMPLATES.manual("PFSENSE-5.1.3", "Install NET-SNMP and configure SNMPv3 users; remove every "
                                 "v1/v2c community.")
TEMPLATES.manual("PFSENSE-5.2.1", "System > General Setup: set the local time zone.")
TEMPLATES.manual("PFSENSE-5.3.1", "Services > DNS Resolver: enable DNSSEC.")
TEMPLATES.manual("PFSENSE-5.4.1", "System > User Manager > Authentication Servers: authenticate "
                                 "VPN users against the directory.")
TEMPLATES.manual("PFSENSE-5.4.2", "VPN > OpenVPN: select a CA-signed certificate instead of the "
                                 "default one.")
TEMPLATES.manual("PFSENSE-5.4.3", "VPN > OpenVPN > Servers: enable TLS key and TLS crypt.")
TEMPLATES.manual("PFSENSE-5.5.1", "VPN > OpenVPN > Servers: use AES-GCM ciphers and SHA-256 or "
                                 "stronger digests.")
TEMPLATES.manual("PFSENSE-6.1", "Status > System Logs > Settings: enable remote logging and set "
                                "the server.")
