"""
F5 BIG-IP remediation, one entry per control of the CIS F5 Networks BIG-IP
Benchmark v1.0.0.

Every fix is written out as the exact tmsh or GUI step. None runs
automatically: a BIG-IP change takes effect at once, and this product has no
guard that can roll a configuration back yet.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual('BIGIP-0.1', 'Upgrade to a supported BIG-IP release; older ones no longer receive security fixes.')
TEMPLATES.manual('BIGIP-1.1.1', 'Set a unique root password from System > Platform > User Administration, and keep systemauth.disablerootlogin true.')
TEMPLATES.manual('BIGIP-1.1.2', 'Set a unique admin password from System > Platform > User Administration.')
TEMPLATES.manual('BIGIP-1.1.3', 'tmsh modify auth password-policy minimum-length 12 password-memory 24 max-login-failures 3')
TEMPLATES.manual('BIGIP-2.1', 'System > Users > Authentication: select Remote - RADIUS and enable it for authentication only.')
TEMPLATES.manual('BIGIP-2.2', 'Configure at least two RADIUS servers in the authentication source.')
TEMPLATES.manual('BIGIP-2.3', 'Clear Fallback to Local in the remote authentication settings.')
TEMPLATES.manual('BIGIP-2.4', 'tmsh modify auth remote-user default-role no-access')
TEMPLATES.manual('BIGIP-2.5', 'tmsh modify auth remote-user default-partition-access { <partition> }')
TEMPLATES.manual('BIGIP-2.6', 'tmsh modify auth remote-user terminal-access disabled')
TEMPLATES.manual('BIGIP-3.1', 'tmsh modify sys httpd inactivity-timeout 600')
TEMPLATES.manual('BIGIP-3.2', 'tmsh modify sys httpd ssl-protocol "TLSv1.2 TLSv1.3"')
TEMPLATES.manual('BIGIP-3.3', 'tmsh modify sys httpd allow replace-all-with { <management prefix> }')
TEMPLATES.manual('BIGIP-4.1', 'System > Configuration > Device > General: set the GUI setup banner text.')
TEMPLATES.manual('BIGIP-4.2', 'tmsh modify sys sshd inactivity-timeout 600')
TEMPLATES.manual('BIGIP-4.3', 'System > Preferences: set Idle Time Before Automatic Logout to 600 seconds.')
TEMPLATES.manual('BIGIP-4.4', 'Set the serial console idle timeout to 600 seconds.')
TEMPLATES.manual('BIGIP-4.5', 'Set the SSH ciphers to the modern set that includes aes128-cbc as the minimum.')
TEMPLATES.manual('BIGIP-4.6', 'Set the SSH MAC list to hmac-sha2-256 and stronger.')
TEMPLATES.manual('BIGIP-4.7', 'Set the SSH key exchange to the modern set (ecdh-sha2-nistp256 and stronger).')
TEMPLATES.manual('BIGIP-4.8', 'Restrict SSH to the management networks through the management interface firewall.')
TEMPLATES.manual('BIGIP-5.1', 'Configure at least two NTP servers.')
TEMPLATES.manual('BIGIP-5.2', 'Set the HTTP profile to exclude inode information from the ETag header.')
TEMPLATES.manual('BIGIP-5.3', 'tmsh modify net self <self> allow-service default (or the explicit service list).')
TEMPLATES.manual('BIGIP-5.4', 'tmsh modify sys provision <module> level none for every module the device does not use.')
TEMPLATES.manual('BIGIP-6.1', 'Set sys snmp allowed-addresses to the monitoring hosts.')
TEMPLATES.manual('BIGIP-6.2', 'Configure SNMPv3 users and remove every v1/v2c community.')
TEMPLATES.manual('BIGIP-6.3', 'Restrict the audit log to the Administrator, Resource Administrator and Auditor roles.')
TEMPLATES.manual('BIGIP-6.4', 'System > Logs > Configuration: enable MCP, tmsh and GUI audit logging.')
TEMPLATES.manual('BIGIP-6.5', "tmsh modify sys syslog include 'destination remote { <host>; };'")
