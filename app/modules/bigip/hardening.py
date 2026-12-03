"""
F5 BIG-IP remediation.

Every fix is written out as the exact `tmsh` command. None runs automatically:
this product has no guard that can roll a BIG-IP change back yet, and a wrong
management or packet-filter change cuts off the administrator.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("BIGIP-1.1", "Upgrade to a supported BIG-IP release (16.x or newer).")
TEMPLATES.manual("BIGIP-2.1", "tmsh modify sys sshd include")
TEMPLATES.manual("BIGIP-2.2", "tmsh modify sys httpd redirect-http-to-https enabled")
TEMPLATES.manual("BIGIP-2.3", "Restrict the management interface with a packet filter or a "
                              "management network.")
TEMPLATES.manual("BIGIP-3.1", "Give every account a password.")
TEMPLATES.manual("BIGIP-3.2", "tmsh modify auth password-policy minimum-length 12 "
                              "policy-enforcement enabled")
TEMPLATES.manual("BIGIP-3.3", "Use a role other than Administrator for accounts that only read or "
                              "operate.")
TEMPLATES.manual("BIGIP-4.1", "tmsh modify sys syslog remote-servers add { <name> { host <address> } }")
TEMPLATES.manual("BIGIP-4.2", "tmsh modify sys ntp servers add { <address> }")
TEMPLATES.manual("BIGIP-5.1", "Remove the SNMP community; use SNMPv3 users instead.")
TEMPLATES.manual("BIGIP-5.2", "tmsh create sys snmp users <name> auth-protocol sha ... "
                              "priv-protocol aes ...")
TEMPLATES.manual("BIGIP-6.1", "tmsh modify sys httpd inactivity-timeout 600")
TEMPLATES.manual("BIGIP-7.1", "tmsh modify net interface <name> disabled on every port that is not "
                              "in use.")
TEMPLATES.manual("BIGIP-7.2", "Keep the management interface on a dedicated VLAN with no route to "
                              "untrusted networks.")
TEMPLATES.manual("BIGIP-8.1", "tmsh modify sys db systemauth.disablerootlogin value true")
