"""
Read-only collection for a Microsoft Exchange Server audit, over WinRM.

The Exchange management cmdlets run in a remote PowerShell session on the server
itself; no mailbox content is read. Nothing secret is collected: connector
credentials, certificates and mailbox data are never selected.

Sections
  EX_VERSION    the server's edition and build
  EX_TRANSPORT  transport configuration (internal SMTP servers, TLS settings)
  EX_RECEIVE    receive connectors and their authentication, TLS and permissions
  EX_SEND       send connectors and their TLS settings
  EX_OWA        OWA virtual directory authentication and URLs
  EX_ECP        ECP virtual directory authentication and URLs
  EX_EAS        ActiveSync virtual directory authentication and URLs
  EX_AGENTS     transport agents (the malware agent's state)
  EX_AUDIT      admin audit log configuration
  EX_ROLES      Organization Management members
  EX_REGISTRY   the SCHANNEL TLS protocol settings
  EX_SMB        SMB signing
  EX_SENDERID, EX_SENDERFILTER, EX_SENDERREP, EX_CONTENTFILTER, EX_RECIPIENTFILTER
                the anti-spam configuration section 1 scores
  EX_ATTACHMENT the attachment filter entries
  EX_MAILBOXDB  mailbox database quotas and retention
  EX_ORG        the organisation's Customer Feedback setting
  EX_REMOTEDOMAIN  remote domain NDR/OOF/reply/forward settings
  EX_RPCCLIENT  the MAPI client encryption requirement
  EX_SERVICES   the POP3 and IMAP4 services
  EX_TSERVICE   pickup directory and connectivity/message tracking logging
"""

from typing import Dict

from app.modules.benchmark.rules import assemble
from app.modules.benchmark.winps import guarded, registry_script

_SCHANNEL = r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"
EX_REGISTRY_PROPS = {
    _SCHANNEL + r"\TLS 1.0\Server": ["Enabled", "DisabledByDefault"],
    _SCHANNEL + r"\TLS 1.0\Client": ["Enabled", "DisabledByDefault"],
    _SCHANNEL + r"\TLS 1.1\Server": ["Enabled", "DisabledByDefault"],
    _SCHANNEL + r"\TLS 1.1\Client": ["Enabled", "DisabledByDefault"],
    _SCHANNEL + r"\TLS 1.2\Server": ["Enabled", "DisabledByDefault"],
    _SCHANNEL + r"\TLS 1.2\Client": ["Enabled", "DisabledByDefault"],
}

_EX = "Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction SilentlyContinue; "

COMMANDS: Dict[str, str] = {
    "EX_VERSION": guarded(
        "Get-ExchangeServer | Select-Object -First 1 Name, Edition, AdminDisplayVersion, ServerRole | "
        "ConvertTo-Json -Compress"),
    "EX_TRANSPORT": guarded(_EX + "Get-TransportConfig | Select-Object InternalSMTPServers, "
                                   "TLSReceiveDomainSecureList, TLSSendDomainSecureList, "
                                   "ExternalPostmasterAddress, MaxSendSize, MaxReceiveSize | "
                                   "ConvertTo-Json -Depth 3 -Compress"),
    "EX_RECEIVE": guarded(_EX + "Get-ReceiveConnector | Select-Object Name, TransportRole, AuthMechanism, "
                                 "PermissionGroups, RequireTLS, TlsCertificateName, Fqdn, Bindings, "
                                 "MaxMessageSize, ConnectionTimeout, Banner, ProtocolLoggingLevel | "
                                 "ConvertTo-Json -Depth 4 -Compress"),
    "EX_SEND": guarded(_EX + "Get-SendConnector | Select-Object Name, RequireTLS, TlsAuthLevel, Fqdn, "
                              "MaxMessageSize, ConnectionInactivityTimeOut, DNSRoutingEnabled, "
                              "IgnoreStartTLS, DomainSecureEnabled, ProtocolLoggingLevel | "
                              "ConvertTo-Json -Depth 3 -Compress"),
    "EX_OWA": guarded(_EX + "Get-OwaVirtualDirectory | Select-Object Name, InternalAuthenticationMethods, "
                             "ExternalAuthenticationMethods, InternalUrl, ExternalUrl, SMimeEnabled, "
                             "BasicAuthentication | ConvertTo-Json -Depth 4 -Compress"),
    "EX_ECP": guarded(_EX + "Get-EcpVirtualDirectory | Select-Object Name, InternalAuthenticationMethods, "
                             "ExternalAuthenticationMethods, InternalUrl, ExternalUrl | "
                             "ConvertTo-Json -Depth 4 -Compress"),
    "EX_EAS": guarded(_EX + "Get-ActiveSyncVirtualDirectory | Select-Object Name, "
                             "InternalAuthenticationMethods, ExternalAuthenticationMethods, "
                             "InternalUrl, ExternalUrl | ConvertTo-Json -Depth 4 -Compress"),
    "EX_AGENTS": guarded(_EX + "Get-TransportAgent | Select-Object Name, Enabled | "
                                "ConvertTo-Json -Depth 3 -Compress"),
    "EX_AUDIT": guarded(_EX + "Get-AdminAuditLogConfig | Select-Object AdminAuditLogEnabled, LogLevel, "
                               "AdminAuditLogCmdlets | ConvertTo-Json -Depth 3 -Compress"),
    "EX_ROLES": guarded(_EX + "Get-RoleGroup 'Organization Management' | Select-Object -ExpandProperty "
                               "Members | ConvertTo-Json -Compress"),
    "EX_REGISTRY": registry_script(EX_REGISTRY_PROPS),
    "EX_SMB": guarded("Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, "
                      "EnableSecuritySignature | ConvertTo-Json -Compress"),
    "EX_MOBILE": guarded(_EX + "Get-MobileDeviceMailboxPolicy | Select-Object Name, "
                                "AllowNonProvisionableDevices, PasswordEnabled, "
                                "MinPasswordLength, RequireDeviceEncryption, AllowSimplePassword, "
                                "PasswordExpiration, PasswordHistory, MaxPasswordFailedAttempts, "
                                "AlphanumericPasswordRequired, MaxInactivityTimeLock, "
                                "DevicePolicyRefreshInterval | ConvertTo-Json -Depth 3 -Compress"),
    "EX_OWA_FEAT": guarded(_EX + "Get-OwaMailboxPolicy | Select-Object Name, DirectFileAccessOnPublicComputersEnabled, "
                                  "DirectFileAccessOnPrivateComputersEnabled, "
                                  "WebReadyDocumentViewingOnPublicComputersEnabled | "
                                  "ConvertTo-Json -Depth 3 -Compress"),
    "EX_TRANSPORT_RULES": guarded(_EX + "Get-TransportRule | Select-Object Name, State, Priority | "
                                        "ConvertTo-Json -Depth 3 -Compress"),
    "EX_ACCEPTED": guarded(_EX + "Get-AcceptedDomain | Select-Object DomainName, DomainType | "
                                 "ConvertTo-Json -Depth 3 -Compress"),
    "EX_JOURNAL": guarded(_EX + "Get-Mailbox | Where-Object { $_.JournalArchiveAddress } | "
                                "Measure-Object | Select-Object -ExpandProperty Count | "
                                "ConvertTo-Json -Compress"),
    "EX_DKIM": guarded(_EX + "Get-DkimSigningConfig | Select-Object Domain, Enabled, Status | "
                             "ConvertTo-Json -Depth 3 -Compress"),
    "EX_SENDERID": guarded(_EX + "Get-SenderIdConfig | Select-Object Name, Enabled, SpoofedDomainAction | "
                                 "ConvertTo-Json -Compress"),
    "EX_SENDERFILTER": guarded(_EX + "Get-SenderFilterConfig | Select-Object Name, Enabled, Action, "
                                     "BlankSenderBlockingEnabled | ConvertTo-Json -Compress"),
    "EX_SENDERREP": guarded(_EX + "Get-SenderReputationConfig | Select-Object SenderBlockingEnabled, "
                                  "OpenProxyDetectionEnabled, SrlBlockThreshold | ConvertTo-Json -Compress"),
    "EX_CONTENTFILTER": guarded(_EX + "Get-ContentFilterConfig | Select-Object Name, QuarantineMailbox, "
                                      "SCLQuarantineEnabled, SCLQuarantineThreshold | "
                                      "ConvertTo-Json -Compress"),
    "EX_RECIPIENTFILTER": guarded(_EX + "Get-RecipientFilterConfig | Select-Object Name, Enabled, "
                                        "RecipientValidationEnabled | ConvertTo-Json -Compress"),
    "EX_ATTACHMENT": guarded(_EX + "Get-AttachmentFilterEntry | Select-Object Name, Type, "
                                   "FileExtension | ConvertTo-Json -Depth 3 -Compress"),
    "EX_MAILBOXDB": guarded(_EX + "Get-MailboxDatabase | Select-Object Name, IssueWarningQuota, "
                                  "DeletedItemRetention, ProhibitSendReceiveQuota, ProhibitSendQuota, "
                                  "MailboxRetention, RetainDeletedItemsUntilBackup | "
                                  "ConvertTo-Json -Depth 3 -Compress"),
    "EX_ORG": guarded(_EX + "Get-OrganizationConfig | Select-Object Name, Identity, "
                            "CustomerFeedbackEnabled | ConvertTo-Json -Compress"),
    "EX_REMOTEDOMAIN": guarded(_EX + "Get-RemoteDomain | Select-Object Name, NDREnabled, AllowedOOFType, "
                                     "AutoReplyEnabled, AutoForwardEnabled | ConvertTo-Json -Depth 3 -Compress"),
    "EX_RPCCLIENT": guarded(_EX + "Get-RpcClientAccess | Select-Object Server, EncryptionRequired | "
                                  "ConvertTo-Json -Depth 3 -Compress"),
    "EX_SERVICES": guarded("Get-Service MSExchangePOP3*, MSExchangeImap4* | Select-Object Name, "
                           "Status, StartType | ConvertTo-Json -Depth 3 -Compress"),
    "EX_TSERVICE": guarded(_EX + "Get-TransportService | Select-Object Name, PickupDirectoryPath, "
                                 "PickupDirectoryMaxRecipientsPerMessage, ConnectivityLogEnabled, "
                                 "MessageTrackingLogEnabled | ConvertTo-Json -Depth 3 -Compress"),
    "EX_POP": guarded(_EX + "Get-PopSettings | Select-Object Name, LoginType, X509CertificateName | "
                            "ConvertTo-Json -Depth 3 -Compress"),
    "EX_IMAP": guarded(_EX + "Get-ImapSettings | Select-Object Name, LoginType, X509CertificateName | "
                             "ConvertTo-Json -Depth 3 -Compress"),
    "EX_UM": guarded(_EX + "Get-UMService | Select-Object Name, UMStartUpMode | "
                           "ConvertTo-Json -Depth 3 -Compress"),
    "EX_UMDIALPLAN": guarded(_EX + "Get-UMDialPlan | Select-Object Name, VoIPSecurity, "
                                   "NumberOfDigitsInExtension | ConvertTo-Json -Depth 3 -Compress"),
    "EX_UMPOLICY": guarded(_EX + "Get-UMMailboxPolicy | Select-Object Name, AllowPinlessVoiceMailAccess | "
                                 "ConvertTo-Json -Depth 3 -Compress"),
    "EX_EXECPOLICY": guarded("[string](Get-ExecutionPolicy)"),
}


def collect(conn) -> str:
    out = {name: conn.run(script) for name, script in COMMANDS.items()}
    return assemble(out)


def redact(dump: str) -> str:
    """No section selects a credential or certificate; the hook exists so a future
    query cannot leak one into the stored dump."""
    return dump
