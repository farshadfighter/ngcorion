"""
Microsoft Exchange Server remediation.

Every fix is written out as the exact Exchange management shell command or
registry change. None runs automatically: this product has no guard that can roll
an Exchange change back yet, and a wrong receive connector or virtual directory
setting stops mail for the whole organisation.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.manual("EXCH-1.1", "Upgrade to a supported Exchange Server release (2016 or newer).")
TEMPLATES.manual("EXCH-1.2", "Disable TLS 1.0 on the server and client "
                              "(SCHANNEL\\Protocols\\TLS 1.0\\Server|Client, Enabled=0) and restart.")
TEMPLATES.manual("EXCH-1.3", "Disable TLS 1.1 on the server and client "
                              "(SCHANNEL\\Protocols\\TLS 1.1\\Server|Client, Enabled=0) and restart.")
TEMPLATES.manual("EXCH-1.4", "Enable TLS 1.2 on the server and client "
                              "(SCHANNEL\\Protocols\\TLS 1.2\\Server|Client, Enabled=1) and restart.")
TEMPLATES.manual("EXCH-2.1", "Set-ReceiveConnector <name> -RequireTLS $true")
TEMPLATES.manual("EXCH-2.2", "Remove the Anonymous permission group from connectors that do not "
                              "need relay, and restrict relay connectors by remote address.")
TEMPLATES.manual("EXCH-2.3", "Set-SendConnector <name> -RequireTLS $true (or a TlsAuthLevel).")
TEMPLATES.manual("EXCH-3.1", "Remove Anonymous from the OWA virtual directory's authentication "
                              "methods.")
TEMPLATES.manual("EXCH-3.2", "Remove Anonymous from the ECP virtual directory's authentication "
                              "methods.")
TEMPLATES.manual("EXCH-3.3", "Remove Anonymous from the ActiveSync virtual directory's "
                              "authentication methods.")
TEMPLATES.manual("EXCH-3.4", "Set the internal and external URLs of OWA, ECP and ActiveSync to "
                              "https://.")
TEMPLATES.manual("EXCH-4.1", "Enable-TransportAgent 'Malware Agent'")
TEMPLATES.manual("EXCH-4.2", "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true")
TEMPLATES.manual("EXCH-4.3", "Set-OrganizationConfig -AuditDisabled $false and enable mailbox audit "
                              "on every mailbox.")
TEMPLATES.manual("EXCH-5.1", "Keep Organization Management to the administrators who need it; use "
                              "narrower role groups for everything else.")
TEMPLATES.manual("EXCH-5.2", "No shared or generic administrator accounts; each administrator has "
                              "their own.")
TEMPLATES.manual("EXCH-6.1", "Set-SmbServerConfiguration -RequireSecuritySignature $true "
                              "-EnableSecuritySignature $true")

# ── the expanded set ────────────────────────────────────────────────────

TEMPLATES.manual("EXCH-3.5", "Set-OwaMailboxPolicy <name> -DirectFileAccessOnPublicComputersEnabled "
                             "$false")
TEMPLATES.manual("EXCH-3.6", "Set-MobileDeviceMailboxPolicy <name> -PasswordEnabled $true "
                             "-MinPasswordLength 8")
TEMPLATES.manual("EXCH-3.7", "Set-MobileDeviceMailboxPolicy <name> -RequireDeviceEncryption $true")
TEMPLATES.manual("EXCH-3.8", "Set-MobileDeviceMailboxPolicy <name> -AllowNonProvisionableDevices "
                             "$false")
TEMPLATES.manual("EXCH-3.9", "Set-MobileDeviceMailboxPolicy <name> -PasswordExpiration 90.00:00:00")
TEMPLATES.manual("EXCH-4.4", "Enable or remove a disabled transport rule.")
TEMPLATES.manual("EXCH-4.5", "Remove an accepted domain the organisation does not own.")
TEMPLATES.manual("EXCH-4.6", "Configure journaling or a retention policy if mail must be retained.")
TEMPLATES.manual("EXCH-5.3", "Keep Organization Management to the administrators who need it.")
TEMPLATES.manual("EXCH-5.4", "Set-OrganizationConfig -AuditDisabled $false and Set-Mailbox "
                             "-AuditEnabled $true.")
TEMPLATES.manual("EXCH-5.5", "Review FullAccess and SendAs delegations quarterly.")
TEMPLATES.manual("EXCH-6.2", "Enable DKIM signing and publish the selector in DNS.")
TEMPLATES.manual("EXCH-6.3", "Set-SmbServerConfiguration -RequireSecuritySignature $true")
TEMPLATES.manual("EXCH-6.4", "Keep the Exchange cumulative updates and the OS patches current.")
