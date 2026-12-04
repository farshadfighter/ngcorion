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

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("BIGIP-2.4", "Keep the management interface on its own VLAN and firewall the GUI "
                              "and SSH ports.")
TEMPLATES.manual("BIGIP-2.5", "Set sshd.maxcon and restrict SSH to the management network with a "
                              "packet filter.")
TEMPLATES.manual("BIGIP-3.4", "Give each administrator their own account; remove generic ones.")
TEMPLATES.manual("BIGIP-3.5", "tmsh modify auth source type ldap (or radius, tacacs)")
TEMPLATES.manual("BIGIP-3.6", "Set max-login-failures and password expiry in auth password-policy.")
TEMPLATES.manual("BIGIP-3.7", "Require MFA for every administrator through the authentication "
                              "source.")
TEMPLATES.manual("BIGIP-4.3", "tmsh modify sys dns name-servers add { <address> }")
TEMPLATES.manual("BIGIP-4.4", "Configure NTP authentication so a rogue time source cannot shift the "
                              "logs.")
TEMPLATES.manual("BIGIP-5.3", "tmsh create sys snmp users <name> auth-protocol sha priv-protocol aes")
TEMPLATES.manual("BIGIP-6.2", "tmsh modify sys global-settings gui-setup with the organisation's "
                              "banner text.")
TEMPLATES.manual("BIGIP-6.3", "tmsh modify sys httpd redirect-http-to-https enabled")
TEMPLATES.manual("BIGIP-7.3", "Provision only the modules the deployment uses.")
TEMPLATES.manual("BIGIP-7.4", "Put management and data self IPs on separate VLANs with strict packet "
                              "filters.")
TEMPLATES.manual("BIGIP-8.2", "tmsh modify sys db systemauth.disablerootlogin value true")
TEMPLATES.manual("BIGIP-8.3", "Schedule a UCS backup to the management server nightly.")
TEMPLATES.manual("BIGIP-8.4", "Track F5's release advisories and keep the version supported.")
