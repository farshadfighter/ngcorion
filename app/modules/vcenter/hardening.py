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
