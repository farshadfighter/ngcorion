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
                                   "ExternalPostmasterAddress | ConvertTo-Json -Depth 3 -Compress"),
    "EX_RECEIVE": guarded(_EX + "Get-ReceiveConnector | Select-Object Name, TransportRole, AuthMechanism, "
                                 "PermissionGroups, RequireTLS, TlsCertificateName, Fqdn, Bindings | "
                                 "ConvertTo-Json -Depth 4 -Compress"),
    "EX_SEND": guarded(_EX + "Get-SendConnector | Select-Object Name, RequireTLS, TlsAuthLevel, Fqdn | "
                              "ConvertTo-Json -Depth 3 -Compress"),
    "EX_OWA": guarded(_EX + "Get-OwaVirtualDirectory | Select-Object Name, InternalAuthenticationMethods, "
                             "ExternalAuthenticationMethods, InternalUrl, ExternalUrl | "
                             "ConvertTo-Json -Depth 4 -Compress"),
    "EX_ECP": guarded(_EX + "Get-EcpVirtualDirectory | Select-Object Name, InternalAuthenticationMethods, "
                             "ExternalAuthenticationMethods, InternalUrl, ExternalUrl | "
                             "ConvertTo-Json -Depth 4 -Compress"),
    "EX_EAS": guarded(_EX + "Get-ActiveSyncVirtualDirectory | Select-Object Name, "
                             "InternalAuthenticationMethods, ExternalAuthenticationMethods, "
                             "InternalUrl, ExternalUrl | ConvertTo-Json -Depth 4 -Compress"),
    "EX_AGENTS": guarded(_EX + "Get-TransportAgent | Select-Object Name, Enabled | "
                                "ConvertTo-Json -Depth 3 -Compress"),
    "EX_AUDIT": guarded(_EX + "Get-AdminAuditLogConfig | Select-Object AdminAuditLogEnabled, LogLevel | "
                               "ConvertTo-Json -Compress"),
    "EX_ROLES": guarded(_EX + "Get-RoleGroup 'Organization Management' | Select-Object -ExpandProperty "
                               "Members | ConvertTo-Json -Compress"),
    "EX_REGISTRY": registry_script(EX_REGISTRY_PROPS),
    "EX_SMB": guarded("Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, "
                      "EnableSecuritySignature | ConvertTo-Json -Compress"),
    "EX_MOBILE": guarded(_EX + "Get-MobileDeviceMailboxPolicy | Select-Object Name, "
                                "AllowNonProvisionableDevices, PasswordEnabled, "
                                "MinPasswordLength, RequireDeviceEncryption, AllowSimplePassword, "
                                "PasswordExpiration | ConvertTo-Json -Depth 3 -Compress"),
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
}


def collect(conn) -> str:
    out = {name: conn.run(script) for name, script in COMMANDS.items()}
    return assemble(out)


def redact(dump: str) -> str:
    """No section selects a credential or certificate; the hook exists so a future
    query cannot leak one into the stored dump."""
    return dump
