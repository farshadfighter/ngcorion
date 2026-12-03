"""
Check Point Gaia remediation.

Every fix is written out as the exact clish command. None runs automatically:
this product has no guard that can roll a Gaia change back yet.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("GAIA-1.1", "Upgrade to a supported Gaia release (R81 or newer).")
TEMPLATES.manual("GAIA-1.2", "Change the default admin password at first login and remove unused "
                             "accounts.")
TEMPLATES.manual("GAIA-2.1", "set ssh server enable; set ssh server version v2")
TEMPLATES.manual("GAIA-2.2", "set telnet server disable")
TEMPLATES.manual("GAIA-2.3", "set web https enable; set web http disable")
TEMPLATES.manual("GAIA-2.4", "Restrict management access in the firewall policy to the management "
                             "prefixes.")
TEMPLATES.manual("GAIA-3.1", "Give every account a password.")
TEMPLATES.manual("GAIA-3.2", "set password-controls ... (length, history, complexity)")
TEMPLATES.manual("GAIA-3.3", "set session timeout 10")
TEMPLATES.manual("GAIA-4.1", "set syslog auditlogs add <address> logswitch on")
TEMPLATES.manual("GAIA-4.2", "set ntp server primary <address> version 4")
TEMPLATES.manual("GAIA-5.1", "Remove the SNMP community; use SNMPv3 instead.")
TEMPLATES.manual("GAIA-5.2", "set snmp agent version 3; configure the v3 user with auth and priv.")
TEMPLATES.manual("GAIA-6.1", "set message \"Authorized access only\"")
TEMPLATES.manual("GAIA-7.1", "Disable every interface that is not in use.")
TEMPLATES.manual("GAIA-8.1", "Keep the Gaia and Check Point hotfix levels current; review "
                             "advisories monthly.")
