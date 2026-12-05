"""
Microsoft Exchange remediation, one entry per control of the CIS Exchange
2019 and 2016 Benchmarks.

Each fix is the cmdlet the benchmark names, applied to every object of that
kind (every receive connector, every mailbox database, every mobile device
policy) rather than to a name an operator has to type. The fix is verified by
re-running the audit rule that reported it.

The run is wrapped in the Windows security-policy guard: the policy and audit
configuration are exported before the change and put back if the run fails.
"""

from app.modules.benchmark.templates import HardeningTemplate, TemplateSet

TEMPLATES = TemplateSet()

_LOOP = {
    "ReceiveConnector": ("Get-ReceiveConnector", "Set-ReceiveConnector"),
    "SendConnector": ("Get-SendConnector", "Set-SendConnector"),
    "TransportService": ("Get-TransportService", "Set-TransportService"),
    "MailboxDatabase": ("Get-MailboxDatabase", "Set-MailboxDatabase"),
    "RemoteDomain": ("Get-RemoteDomain", "Set-RemoteDomain"),
    "MobileDevice": ("Get-MobileDeviceMailboxPolicy", "Set-MobileDeviceMailboxPolicy"),
    "OwaVirtualDirectory": ("Get-OwaVirtualDirectory", "Set-OwaVirtualDirectory"),
    "RpcClientAccess": ("Get-RpcClientAccess", "Set-RpcClientAccess"),
    "UMService": ("Get-UMService", "Set-UMService"),
    "UMDialPlan": ("Get-UMDialPlan", "Set-UMDialPlan"),
    "UMMailboxPolicy": ("Get-UMMailboxPolicy", "Set-UMMailboxPolicy"),
}


def _every(kind: str, args: str) -> str:
    getter, setter = _LOOP[kind]
    identity = " -Server $_.Server" if kind == "RpcClientAccess" else " -Identity $_.Identity"
    return f"{getter} | ForEach-Object {{ {setter}{identity} {args} }}"


def _ps(check_id, description, script, warning=None):
    TEMPLATES.add(HardeningTemplate(
        check_id=check_id, description=description, statements=[script],
        warning=warning, verify_by_reaudit=True))


# ── CIS Exchange 2019 v1.0.1 ──────────────────────────────────────────────
_E2019 = [
    ("1.1", "Reject spoofed domains with Sender ID",
     "Set-SenderIdConfig -Enabled $true -SpoofedDomainAction Reject"),
    ("1.2", "Enable sender filtering", "Set-SenderFilterConfig -Enabled $true"),
    ("1.3", "Block senders by reputation",
     "Set-SenderReputationConfig -SenderBlockingEnabled $true "
     "-OpenProxyDetectionEnabled $true -SrlBlockThreshold 6"),
    ("1.4", "Reject messages with a blank sender",
     "Set-SenderFilterConfig -Action Reject -BlankSenderBlockingEnabled $true"),
    ("1.6", "Quarantine high-SCL messages",
     "Set-ContentFilterConfig -SCLQuarantineEnabled $true -SCLQuarantineThreshold 6"),
    ("1.8", "Enable attachment filtering",
     "Enable-TransportAgent -Identity 'Attachment Filtering Agent'\n"
     "foreach ($ext in @('exe','com','bat','scr','js','vbs','hta','pif','cmd','msi','ps1','jar')) { "
     "Add-AttachmentFilterEntry -Name \"*.$ext\" -Type FileName }"),
    ("1.9", "Cap the receive-connector message size",
     _every("ReceiveConnector", "-MaxMessageSize 25MB")),
    ("1.10", "Clear the pickup directory",
     _every("TransportService", "-PickupDirectoryPath $null")),
    ("1.11", "Enable recipient filtering", "Set-RecipientFilterConfig -Enabled $true"),
    ("1.12", "Require TLS authentication on the receive connectors",
     _every("ReceiveConnector",
            "-AuthMechanism Tls,BasicAuth,BasicAuthRequireTLS")),
    ("2.1.1", "Set the mailbox issue-warning quota",
     _every("MailboxDatabase", "-IssueWarningQuota 1991680KB")),
    ("2.1.2", "Retain deleted items for 14 days",
     _every("MailboxDatabase", "-DeletedItemRetention 14.00:00:00")),
    ("2.1.3", "Set the prohibit-send-and-receive quota",
     _every("MailboxDatabase", "-ProhibitSendReceiveQuota 2411520KB")),
    ("2.1.4", "Set the prohibit-send quota",
     _every("MailboxDatabase", "-ProhibitSendQuota 2097152KB")),
    ("2.1.5", "Keep deleted mailboxes for 30 days",
     _every("MailboxDatabase", "-MailboxRetention 30.00:00:00")),
    ("2.1.6", "Keep deleted items until the database is backed up",
     _every("MailboxDatabase", "-RetainDeletedItemsUntilBackup $true")),
    ("2.2.1", "Clear the pickup directory",
     _every("TransportService", "-PickupDirectoryPath $null")),
    ("2.2.2", "Cap the organisation send size",
     "Set-TransportConfig -MaxSendSize 25MB"),
    ("2.2.3", "Cap the organisation receive size",
     "Set-TransportConfig -MaxReceiveSize 25MB"),
    ("2.2.4", "Cap the send-connector message size",
     _every("SendConnector", "-MaxMessageSize 25MB")),
    ("2.2.5", "Cap the receive-connector message size",
     _every("ReceiveConnector", "-MaxMessageSize 25MB")),
    ("2.2.6", "Set the send-connector timeout",
     _every("SendConnector", "-ConnectionInactivityTimeOut 00:10:00")),
    ("2.2.7", "Set the receive-connector timeout",
     _every("ReceiveConnector", "-ConnectionTimeout 00:05:00")),
    ("2.2.8", "Use DNS routing on the send connectors",
     _every("SendConnector", "-DNSRoutingEnabled $true")),
    ("2.2.9", "Do not ignore STARTTLS",
     _every("SendConnector", "-IgnoreStartTLS $false")),
    ("2.2.10", "Require domain security on the send connectors",
     _every("SendConnector", "-DomainSecureEnabled $true")),
    ("2.3.1", "Stop non-delivery reports to remote domains",
     _every("RemoteDomain", "-NDREnabled $false")),
    ("2.3.2", "Stop out-of-office replies to remote domains",
     _every("RemoteDomain", "-AllowedOOFType None")),
    ("2.3.3", "Stop automatic replies to remote domains",
     _every("RemoteDomain", "-AutoReplyEnabled $false")),
    ("2.3.4", "Stop automatic forwards to remote domains",
     _every("RemoteDomain", "-AutoForwardEnabled $false")),
    ("2.3.5", "Enable S/MIME for OWA",
     _every("OwaVirtualDirectory", "-SMimeEnabled $true")),
    ("2.3.6", "Require MAPI encryption",
     _every("RpcClientAccess", "-EncryptionRequired $true")),
    ("2.4.1", "Disable the POP3 services",
     "Set-Service MSExchangePOP3 -StartupType Disabled\n"
     "Set-Service MSExchangePOP3BE -StartupType Disabled"),
    ("2.4.2", "Disable the IMAP4 services",
     "Set-Service MSExchangeImap4 -StartupType Disabled\n"
     "Set-Service MSExchangeIMAP4BE -StartupType Disabled"),
    ("2.4.4", "Stop sending customer-experience reports",
     "Set-OrganizationConfig -CustomerFeedbackEnabled $false"),
    ("2.4.5", "Set the SMTP banner",
     _every("ReceiveConnector", "-Banner '220 SMTP Server Ready'")),
    ("3.1", "Disallow simple mobile passwords",
     _every("MobileDevice", "-AllowSimplePassword $false")),
    ("3.2", "Disallow unmanaged mobile devices",
     _every("MobileDevice", "-AllowNonProvisionableDevices $false")),
    ("3.3", "Enforce a mobile password history of four",
     _every("MobileDevice", "-PasswordHistory 4")),
    ("3.4", "Require four-character mobile passwords",
     _every("MobileDevice", "-MinPasswordLength 4")),
    ("3.5", "Allow ten mobile password attempts",
     _every("MobileDevice", "-MaxPasswordFailedAttempts 10")),
    ("3.6", "Expire mobile passwords within a year",
     _every("MobileDevice", "-PasswordExpiration 365.00:00:00")),
    ("3.7", "Refresh the mobile device policy daily",
     _every("MobileDevice", "-DevicePolicyRefreshInterval 1.00:00:00")),
    ("3.8", "Require an alphanumeric mobile password",
     _every("MobileDevice", "-AlphanumericPasswordRequired $true")),
    ("3.9", "Require device encryption",
     _every("MobileDevice", "-RequireDeviceEncryption $true")),
    ("3.10", "Require a mobile password",
     _every("MobileDevice", "-PasswordEnabled $true")),
    ("3.11", "Lock the device after fifteen idle minutes",
     _every("MobileDevice", "-MaxInactivityTimeLock 00:15:00")),
    ("4.1", "Log the receive-connector protocol verbosely",
     _every("ReceiveConnector", "-ProtocolLoggingLevel Verbose")),
    ("4.2", "Turn on administrator audit logging",
     "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true"),
    ("4.3", "Turn on connectivity logging",
     _every("TransportService", "-ConnectivityLogEnabled $true")),
    ("4.4", "Log the send-connector protocol verbosely",
     _every("SendConnector", "-ProtocolLoggingLevel Verbose")),
    ("4.5", "Turn on message tracking",
     _every("TransportService", "-MessageTrackingLogEnabled $true")),
]

for _sec, _desc, _script in _E2019:
    _ps(f"EXCH-{_sec}", _desc, _script)

# ── CIS Exchange 2016 v1.0.0 ──────────────────────────────────────────────
_E2016 = [
    ("1.1", "Cap the send-connector message size",
     _every("SendConnector", "-MaxMessageSize 10240KB")),
    ("1.2", "Cap the organisation receive size",
     "Set-TransportConfig -MaxReceiveSize 10240KB"),
    ("1.3", "Enable Sender ID", "Set-SenderIdConfig -Enabled $true"),
    ("1.4", "Use DNS routing on the send connectors",
     _every("SendConnector", "-DNSRoutingEnabled $true")),
    ("1.5", "Enable sender filtering", "Set-SenderFilterConfig -Enabled $true"),
    ("1.6", "Block senders by reputation",
     "Set-SenderReputationConfig -SenderBlockingEnabled $true "
     "-OpenProxyDetectionEnabled $true"),
    ("1.7", "Cap the pickup-directory recipients",
     _every("TransportService", "-PickupDirectoryMaxRecipientsPerMessage 5000")),
    ("1.8", "Do not ignore STARTTLS",
     _every("SendConnector", "-IgnoreStartTLS $false")),
    ("1.9", "Require secure POP3 login", "Set-PopSettings -LoginType SecureLogin"),
    ("1.10", "Log the receive-connector protocol verbosely",
     _every("ReceiveConnector", "-ProtocolLoggingLevel Verbose")),
    ("1.11", "Log the send-connector protocol verbosely",
     _every("SendConnector", "-ProtocolLoggingLevel Verbose")),
    ("1.12", "Require domain security on the send connectors",
     _every("SendConnector", "-DomainSecureEnabled $true")),
    ("1.13", "Turn on message tracking",
     _every("TransportService", "-MessageTrackingLogEnabled $true")),
    ("1.14", "Turn on message tracking on the mailbox server",
     _every("TransportService", "-MessageTrackingLogEnabled $true")),
    ("1.15", "Require secure IMAP4 login", "Set-ImapSettings -LoginType SecureLogin"),
    ("1.16", "Turn on connectivity logging",
     _every("TransportService", "-ConnectivityLogEnabled $true")),
    ("1.17", "Cap the organisation send size",
     "Set-TransportConfig -MaxSendSize 10240KB"),
    ("1.18", "Cap the receive-connector message size",
     _every("ReceiveConnector", "-MaxMessageSize 10240KB")),
    ("2.1", "Set the mailbox issue-warning quota",
     _every("MailboxDatabase", "-IssueWarningQuota 1991680KB")),
    ("2.2", "Set the prohibit-send-and-receive quota",
     _every("MailboxDatabase", "-ProhibitSendReceiveQuota 2411520KB")),
    ("2.3", "Set the prohibit-send quota",
     _every("MailboxDatabase", "-ProhibitSendQuota 2097152KB")),
    ("2.4", "Keep deleted mailboxes for 30 days",
     _every("MailboxDatabase", "-MailboxRetention 30.00:00:00")),
    ("2.5", "Keep deleted items until the database is backed up",
     _every("MailboxDatabase", "-RetainDeletedItemsUntilBackup $true")),
    ("2.6", "Disallow simple mobile passwords",
     _every("MobileDevice", "-AllowSimplePassword $false")),
    ("2.7", "Enforce a mobile password history of four",
     _every("MobileDevice", "-PasswordHistory 4")),
    ("2.8", "Expire mobile passwords within 90 days",
     _every("MobileDevice", "-PasswordExpiration 90.00:00:00")),
    ("2.9", "Require four-character mobile passwords",
     _every("MobileDevice", "-MinPasswordLength 4")),
    ("2.10", "Require TLS for unified messaging",
     _every("UMService", "-UMStartUpMode TLS")),
    ("2.11", "Refresh the mobile device policy daily",
     _every("MobileDevice", "-DevicePolicyRefreshInterval 1.00:00:00")),
    ("2.12", "Secure the UM dial plan",
     _every("UMDialPlan", "-VoIPSecurity Secured")),
    ("2.13", "Require a PIN for voicemail",
     _every("UMMailboxPolicy", "-AllowPinlessVoiceMailAccess $false")),
    ("2.14", "Retain deleted items for 14 days",
     _every("MailboxDatabase", "-DeletedItemRetention 14.00:00:00")),
    ("2.15", "Disallow unmanaged mobile devices",
     _every("MobileDevice", "-AllowNonProvisionableDevices $false")),
    ("2.16", "Require device encryption",
     _every("MobileDevice", "-RequireDeviceEncryption $true")),
    ("2.17", "Lock the device after fifteen idle minutes",
     _every("MobileDevice", "-MaxInactivityTimeLock 00:15:00")),
    ("2.18", "Require an alphanumeric mobile password",
     _every("MobileDevice", "-AlphanumericPasswordRequired $true")),
    ("2.19", "Require MAPI encryption",
     _every("RpcClientAccess", "-EncryptionRequired $true")),
    ("2.20", "Allow ten mobile password attempts",
     _every("MobileDevice", "-MaxPasswordFailedAttempts 10")),
    ("2.21", "Require a mobile password",
     _every("MobileDevice", "-PasswordEnabled $true")),
    ("3.1", "Audit every administrator cmdlet",
     "Set-AdminAuditLogConfig -AdminAuditLogCmdlets *"),
    ("3.3", "Set the script execution policy", "Set-ExecutionPolicy RemoteSigned -Force"),
    ("3.4", "Turn on administrator audit logging",
     "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true"),
    ("3.5", "Stop automatic replies to remote domains",
     _every("RemoteDomain", "-AutoReplyEnabled $false")),
    ("3.6", "Disallow OWA basic authentication",
     _every("OwaVirtualDirectory", "-BasicAuthentication $false")),
    ("3.7", "Stop non-delivery reports to remote domains",
     _every("RemoteDomain", "-NDREnabled $false")),
    ("3.8", "Stop out-of-office replies to remote domains",
     _every("RemoteDomain", "-AllowedOOFType None")),
    ("3.9", "Stop automatic forwards to remote domains",
     _every("RemoteDomain", "-AutoForwardEnabled $false")),
    ("3.10", "Enable S/MIME for OWA",
     _every("OwaVirtualDirectory", "-SMimeEnabled $true")),
    ("3.11", "Turn on administrator audit logging",
     "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true"),
]

for _sec, _desc, _script in _E2016:
    _ps(f"EXCH16-{_sec}", _desc, _script)

# ── beyond a cmdlet ───────────────────────────────────────────────────────
TEMPLATES.manual("EXCH-1.5", "Create the spam quarantine mailbox and point the content filter "
                             "at it.")
TEMPLATES.manual("EXCH-1.7", "Reject messages to nonexistent recipients "
                             "(Set-RecipientFilterConfig -RecipientValidationEnabled $true).")
TEMPLATES.manual("EXCH-2.4.3", "Require TLS on the internet receive connector.")
TEMPLATES.manual("EXCH16-3.2", "Require client certificates for the Exchange services.")
