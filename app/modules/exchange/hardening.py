"""
Microsoft Exchange Server remediation, one entry per control of the CIS
Microsoft Exchange Server 2019 Benchmark v1.0.1.

Every fix is written out as the exact Exchange management shell command or
registry change. None runs automatically: this product has no guard that can roll
an Exchange change back yet, and a wrong receive connector or virtual directory
setting stops mail for the whole organisation.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

# 1 Anti-spam ─────────────────────────────────────────────────────────────
TEMPLATES.manual("EXCH-1.1", "Set-SenderIdConfig -Enabled $true -SpoofedDomainAction Reject")
TEMPLATES.manual("EXCH-1.2", "Set-SenderFilterConfig -Enabled $true")
TEMPLATES.manual("EXCH-1.3", "Set-SenderReputationConfig -SenderBlockingEnabled $true "
                              "-OpenProxyDetectionEnabled $true -SrlBlockThreshold 6")
TEMPLATES.manual("EXCH-1.4", "Set-SenderFilterConfig -Action Reject -BlankSenderBlockingEnabled $true")
TEMPLATES.manual("EXCH-1.5", "Set-ContentFilterConfig -QuarantineMailbox <SmtpAddress> and create the "
                              "mailbox.")
TEMPLATES.manual("EXCH-1.6", "Set-ContentFilterConfig -SCLQuarantineEnabled $true "
                              "-SCLQuarantineThreshold 6")
TEMPLATES.manual("EXCH-1.7", "Set-RecipientFilterConfig -RecipientValidationEnabled $true")
TEMPLATES.manual("EXCH-1.8", "Enable-TransportAgent 'Attachment Filtering Agent' and add the blocked "
                              "extensions with Add-AttachmentFilterEntry.")
TEMPLATES.manual("EXCH-1.9", "Set-ReceiveConnector <name> -MaxMessageSize 25MB")
TEMPLATES.manual("EXCH-1.10", "Set-TransportService <server> -PickupDirectoryPath $null")
TEMPLATES.manual("EXCH-1.11", "Set-RecipientFilterConfig -Enabled $true")
TEMPLATES.manual("EXCH-1.12", "Set-ReceiveConnector <name> -AuthMechanism Tls,BasicAuth,"
                               "BasicAuthRequireTLS")

# 2 Mailbox, transport and services ───────────────────────────────────────
TEMPLATES.manual("EXCH-2.1.1", "Set-MailboxDatabase <name> -IssueWarningQuota <value>")
TEMPLATES.manual("EXCH-2.1.2", "Set-MailboxDatabase <name> -DeletedItemRetention 14.00:00:00")
TEMPLATES.manual("EXCH-2.1.3", "Set-MailboxDatabase <name> -ProhibitSendReceiveQuota <value>")
TEMPLATES.manual("EXCH-2.1.4", "Set-MailboxDatabase <name> -ProhibitSendQuota <value>")
TEMPLATES.manual("EXCH-2.1.5", "Set-MailboxDatabase <name> -MailboxRetention 30.00:00:00")
TEMPLATES.manual("EXCH-2.1.6", "Set-MailboxDatabase <name> -RetainDeletedItemsUntilBackup $true")
TEMPLATES.manual("EXCH-2.2.1", "Set-TransportService <server> -PickupDirectoryPath $null")
TEMPLATES.manual("EXCH-2.2.2", "Set-TransportConfig -MaxSendSize 25MB")
TEMPLATES.manual("EXCH-2.2.3", "Set-TransportConfig -MaxReceiveSize 25MB")
TEMPLATES.manual("EXCH-2.2.4", "Set-SendConnector <name> -MaxMessageSize 25MB")
TEMPLATES.manual("EXCH-2.2.5", "Set-ReceiveConnector <name> -MaxMessageSize 25MB")
TEMPLATES.manual("EXCH-2.2.6", "Set-SendConnector <name> -ConnectionInactivityTimeOut 00:10:00")
TEMPLATES.manual("EXCH-2.2.7", "Set-ReceiveConnector <name> -ConnectionTimeout 00:05:00")
TEMPLATES.manual("EXCH-2.2.8", "Set-SendConnector <name> -DNSRoutingEnabled $true")
TEMPLATES.manual("EXCH-2.2.9", "Set-SendConnector <name> -IgnoreStartTLS $false")
TEMPLATES.manual("EXCH-2.2.10", "Set-SendConnector <name> -DomainSecureEnabled $true")
TEMPLATES.manual("EXCH-2.3.1", "Set-RemoteDomain <name> -NDREnabled $false")
TEMPLATES.manual("EXCH-2.3.2", "Set-RemoteDomain <name> -AllowedOOFType None")
TEMPLATES.manual("EXCH-2.3.3", "Set-RemoteDomain <name> -AutoReplyEnabled $false")
TEMPLATES.manual("EXCH-2.3.4", "Set-RemoteDomain <name> -AutoForwardEnabled $false")
TEMPLATES.manual("EXCH-2.3.5", "Set-OwaVirtualDirectory <name> -SMimeEnabled $true")
TEMPLATES.manual("EXCH-2.3.6", "Set-RpcClientAccess -Server <server> -EncryptionRequired $true")
TEMPLATES.manual("EXCH-2.4.1", "Set-Service MSExchangePOP3 -StartupType Disabled; Set-Service "
                               "MSExchangePOP3BE -StartupType Disabled")
TEMPLATES.manual("EXCH-2.4.2", "Set-Service MSExchangeImap4 -StartupType Disabled; Set-Service "
                               "MSExchangeIMAP4BE -StartupType Disabled")
TEMPLATES.manual("EXCH-2.4.3", "Set-ReceiveConnector <name> -RequireTLS $true -TlsCertificateName "
                               "'<cert>'")
TEMPLATES.manual("EXCH-2.4.4", "Set-OrganizationConfig -CustomerFeedbackEnabled $false")
TEMPLATES.manual("EXCH-2.4.5", "Set-ReceiveConnector <name> -Banner '220 SMTP Server Ready'")

# 3 ActiveSync device policies ────────────────────────────────────────────
TEMPLATES.manual("EXCH-3.1", "Set-MobileDeviceMailboxPolicy <name> -AllowSimplePassword $false")
TEMPLATES.manual("EXCH-3.2", "Set-MobileDeviceMailboxPolicy <name> -AllowNonProvisionableDevices "
                              "$false")
TEMPLATES.manual("EXCH-3.3", "Set-MobileDeviceMailboxPolicy <name> -PasswordHistory 4")
TEMPLATES.manual("EXCH-3.4", "Set-MobileDeviceMailboxPolicy <name> -MinPasswordLength 4")
TEMPLATES.manual("EXCH-3.5", "Set-MobileDeviceMailboxPolicy <name> -MaxPasswordFailedAttempts 10")
TEMPLATES.manual("EXCH-3.6", "Set-MobileDeviceMailboxPolicy <name> -PasswordExpiration 365.00:00:00")
TEMPLATES.manual("EXCH-3.7", "Set-MobileDeviceMailboxPolicy <name> -DevicePolicyRefreshInterval "
                              "1.00:00:00")
TEMPLATES.manual("EXCH-3.8", "Set-MobileDeviceMailboxPolicy <name> -AlphanumericPasswordRequired $true")
TEMPLATES.manual("EXCH-3.9", "Set-MobileDeviceMailboxPolicy <name> -RequireDeviceEncryption $true")
TEMPLATES.manual("EXCH-3.10", "Set-MobileDeviceMailboxPolicy <name> -PasswordEnabled $true")
TEMPLATES.manual("EXCH-3.11", "Set-MobileDeviceMailboxPolicy <name> -MaxInactivityTimeLock 00:15:00")

# 4 Logging ───────────────────────────────────────────────────────────────
TEMPLATES.manual("EXCH-4.1", "Set-ReceiveConnector <name> -ProtocolLoggingLevel Verbose")
TEMPLATES.manual("EXCH-4.2", "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true")
TEMPLATES.manual("EXCH-4.3", "Set-TransportService <server> -ConnectivityLogEnabled $true")
TEMPLATES.manual("EXCH-4.4", "Set-SendConnector <name> -ProtocolLoggingLevel Verbose")
TEMPLATES.manual("EXCH-4.5", "Set-TransportService <server> -MessageTrackingLogEnabled $true")

# ── Exchange Server 2016 (v1.0.0) ─────────────────────────────────────────
TEMPLATES.manual("EXCH16-1.1", "Set-SendConnector <name> -MaxMessageSize 10240KB")
TEMPLATES.manual("EXCH16-1.2", "Set-TransportConfig -MaxReceiveSize 10240KB")
TEMPLATES.manual("EXCH16-1.3", "Set-SenderIdConfig -Enabled $true")
TEMPLATES.manual("EXCH16-1.4", "Set-SendConnector <name> -DNSRoutingEnabled $true")
TEMPLATES.manual("EXCH16-1.5", "Set-SenderFilterConfig -Enabled $true")
TEMPLATES.manual("EXCH16-1.6", "Set-SenderReputationConfig -SenderBlockingEnabled $true "
                               "-OpenProxyDetectionEnabled $true")
TEMPLATES.manual("EXCH16-1.7", "Set-TransportService <server> "
                               "-PickupDirectoryMaxRecipientsPerMessage 5000")
TEMPLATES.manual("EXCH16-1.8", "Set-SendConnector <name> -IgnoreStartTLS $false")
TEMPLATES.manual("EXCH16-1.9", "Set-PopSettings -LoginType SecureLogin")
TEMPLATES.manual("EXCH16-1.10", "Set-ReceiveConnector <name> -ProtocolLoggingLevel Verbose")
TEMPLATES.manual("EXCH16-1.11", "Set-SendConnector <name> -ProtocolLoggingLevel Verbose")
TEMPLATES.manual("EXCH16-1.12", "Set-SendConnector <name> -DomainSecureEnabled $true")
TEMPLATES.manual("EXCH16-1.13", "Set-TransportService <server> -MessageTrackingLogEnabled $true")
TEMPLATES.manual("EXCH16-1.14", "Set-TransportService <mailbox server> "
                               "-MessageTrackingLogEnabled $true")
TEMPLATES.manual("EXCH16-1.15", "Set-ImapSettings -LoginType SecureLogin")
TEMPLATES.manual("EXCH16-1.16", "Set-TransportService <server> -ConnectivityLogEnabled $true")
TEMPLATES.manual("EXCH16-1.17", "Set-TransportConfig -MaxSendSize 10240KB")
TEMPLATES.manual("EXCH16-1.18", "Set-ReceiveConnector <name> -MaxMessageSize 10240KB")
TEMPLATES.manual("EXCH16-2.1", "Set-MailboxDatabase <name> -IssueWarningQuota 1991680KB")
TEMPLATES.manual("EXCH16-2.2", "Set-MailboxDatabase <name> -ProhibitSendReceiveQuota 2411520KB")
TEMPLATES.manual("EXCH16-2.3", "Set-MailboxDatabase <name> -ProhibitSendQuota 2097152KB")
TEMPLATES.manual("EXCH16-2.4", "Set-MailboxDatabase <name> -MailboxRetention 30.00:00:00")
TEMPLATES.manual("EXCH16-2.5", "Set-MailboxDatabase <name> -RetainDeletedItemsUntilBackup $true")
TEMPLATES.manual("EXCH16-2.6", "Set-MobileDeviceMailboxPolicy <name> -AllowSimplePassword $false")
TEMPLATES.manual("EXCH16-2.7", "Set-MobileDeviceMailboxPolicy <name> -PasswordHistory 4")
TEMPLATES.manual("EXCH16-2.8", "Set-MobileDeviceMailboxPolicy <name> "
                               "-PasswordExpiration 90.00:00:00")
TEMPLATES.manual("EXCH16-2.9", "Set-MobileDeviceMailboxPolicy <name> -MinPasswordLength 4")
TEMPLATES.manual("EXCH16-2.10", "Set-UMService <server> -UMStartUpMode TLS")
TEMPLATES.manual("EXCH16-2.11", "Set-MobileDeviceMailboxPolicy <name> "
                                "-DevicePolicyRefreshInterval 1.00:00:00")
TEMPLATES.manual("EXCH16-2.12", "Set-UMDialPlan <name> -VoIPSecurity Secured")
TEMPLATES.manual("EXCH16-2.13", "Set-UMMailboxPolicy <name> -AllowPinlessVoiceMailAccess $false")
TEMPLATES.manual("EXCH16-2.14", "Set-MailboxDatabase <name> -DeletedItemRetention 14.00:00:00")
TEMPLATES.manual("EXCH16-2.15", "Set-MobileDeviceMailboxPolicy <name> "
                                "-AllowNonProvisionableDevices $false")
TEMPLATES.manual("EXCH16-2.16", "Set-MobileDeviceMailboxPolicy <name> "
                                "-RequireDeviceEncryption $true")
TEMPLATES.manual("EXCH16-2.17", "Set-MobileDeviceMailboxPolicy <name> "
                                "-MaxInactivityTimeLock 00:15:00")
TEMPLATES.manual("EXCH16-2.18", "Set-MobileDeviceMailboxPolicy <name> "
                                "-AlphanumericPasswordRequired $true")
TEMPLATES.manual("EXCH16-2.19", "Set-RpcClientAccess -Server <server> -EncryptionRequired $true")
TEMPLATES.manual("EXCH16-2.20", "Set-MobileDeviceMailboxPolicy <name> "
                                "-MaxPasswordFailedAttempts 10")
TEMPLATES.manual("EXCH16-2.21", "Set-MobileDeviceMailboxPolicy <name> -PasswordEnabled $true")
TEMPLATES.manual("EXCH16-3.1", "Set-AdminAuditLogConfig -AdminAuditLogCmdlets *")
TEMPLATES.manual("EXCH16-3.2", "In IIS Manager require client certificates on the Exchange "
                               "virtual directories and publish the client CA.")
TEMPLATES.manual("EXCH16-3.3", "Set-ExecutionPolicy RemoteSigned")
TEMPLATES.manual("EXCH16-3.4", "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true")
TEMPLATES.manual("EXCH16-3.5", "Set-RemoteDomain <name> -AutoReplyEnabled $false")
TEMPLATES.manual("EXCH16-3.6", "Set-OwaVirtualDirectory <name> -BasicAuthentication $false")
TEMPLATES.manual("EXCH16-3.7", "Set-RemoteDomain <name> -NDREnabled $false")
TEMPLATES.manual("EXCH16-3.8", "Set-RemoteDomain <name> -AllowedOOFType None")
TEMPLATES.manual("EXCH16-3.9", "Set-RemoteDomain <name> -AutoForwardEnabled $false")
TEMPLATES.manual("EXCH16-3.10", "Set-OwaVirtualDirectory <name> -SMimeEnabled $true")
TEMPLATES.manual("EXCH16-3.11", "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true")
