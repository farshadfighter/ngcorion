"""
VMware vCenter Server Appliance remediation.

Every fix is written out as the exact appliance command or VAMI step. None runs
automatically: this product has no guard that can roll an appliance change back
yet, and a wrong sshd or firewall change cuts off the administrator.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("VC-1.1", "Upgrade to a supported vCenter release (7.0 or newer).")
TEMPLATES.manual("VC-1.2", "Run shell.set --disabled when administration is done; the audit needs "
                           "the shell only while it runs.")
TEMPLATES.manual("VC-2.1", "Set PermitRootLogin prohibit-password in /etc/ssh/sshd_config and "
                           "restart sshd.")
TEMPLATES.manual("VC-2.2", "Set PasswordAuthentication no and use keys.")
TEMPLATES.manual("VC-2.3", "Restrict the management interfaces (5480, 443, 22) to the management "
                           "networks with the appliance's firewall.")
TEMPLATES.manual("VC-3.1", "Set the NTP servers in VAMI (Time) or in /etc/ntp.conf.")
TEMPLATES.manual("VC-3.2", "Configure a remote syslog host in VAMI (Syslog).")
TEMPLATES.manual("VC-4.1", "Read vpxd.cfg as root; a missing file means the audit cannot judge the "
                           "service.")
TEMPLATES.manual("VC-4.2", "chmod 640 /etc/vmware-vpx/vpxd.cfg")
TEMPLATES.manual("VC-4.3", "Set the STS session timeout to 15 minutes or less.")
TEMPLATES.manual("VC-5.1", "Review the SSO password and lockout policy in the vSphere Client "
                           "(Administration > Single Sign On > Configuration).")
TEMPLATES.manual("VC-5.2", "No shared or generic administrator accounts; each administrator has "
                           "their own.")
TEMPLATES.manual("VC-6.1", "Replace the machine SSL certificate before it expires.")
TEMPLATES.manual("VC-6.2", "Replace the VMware self-signed certificate with one from the "
                           "organisation's CA.")
TEMPLATES.manual("VC-7.1", "service-control --start --all, then find why a service stopped.")
TEMPLATES.manual("VC-8.1", "Configure the file-based backup in VAMI (Backup) and keep a copy off "
                           "the appliance.")
TEMPLATES.manual("VC-8.2", "Keep the appliance's update level current and review VMware advisories "
                           "monthly.")

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("VC-2.4", "Restrict port 5480 and 443 to the management networks with the appliance "
                           "firewall.")
TEMPLATES.manual("VC-2.5", "Disable SSH in VAMI (Access) when administration is done.")
TEMPLATES.manual("VC-2.6", "Require root credentials and a physical or out-of-band path for the "
                           "DCUI.")
TEMPLATES.manual("VC-3.3", "Configure at least two NTP sources in VAMI (Time).")
TEMPLATES.manual("VC-3.4", "Size /storage/log so at least 30 days of logs are kept, or forward "
                           "them off the appliance.")
TEMPLATES.manual("VC-4.4", "chown root:root /etc/vmware-vpx/vpxd.cfg")
TEMPLATES.manual("VC-4.5", "Keep 'System Configuration Administrators' to the named administrators "
                           "who need it.")
TEMPLATES.manual("VC-5.3", "Set the SSO password length, complexity and lockout in the vSphere "
                           "Client.")
TEMPLATES.manual("VC-5.4", "No shared or generic SSO accounts; each administrator has their own.")
TEMPLATES.manual("VC-5.5", "Add the directory as an identity source so administrators sign in with "
                           "their own accounts and MFA.")
TEMPLATES.manual("VC-6.3", "Set the TLS protocol list to TLSv1.2 and TLSv1.3 only.")
TEMPLATES.manual("VC-6.4", "Track the certificate expiry and replace each one a month before it "
                           "lapses.")
TEMPLATES.manual("VC-7.2", "Disable SNMP, or configure SNMPv3 users with authentication and privacy.")
TEMPLATES.manual("VC-7.3", "Review /etc/cron.* and remove a task the organisation did not add.")
TEMPLATES.manual("VC-8.3", "Configure the file-based backup in VAMI (Backup) and keep a copy off "
                           "the appliance.")
TEMPLATES.manual("VC-8.4", "Keep the appliance's update level current and review VMware advisories "
                           "monthly.")
TEMPLATES.manual("VC-8.5", "Enable lockdown mode so a compromised administrator cannot reach the "
                           "hosts directly.")
