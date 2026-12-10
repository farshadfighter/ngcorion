"""
Read-only collection for a Microsoft SharePoint Server audit, over WinRM.

The SharePoint management snap-in runs in a remote PowerShell session on the
server; no document, list item or credential is read. Sections

  SP_FARM        the farm build and the account it runs as
  SP_WEBAPPS     each web application: claims, browser file handling, blocked
                 extensions, form-digest settings, antivirus settings
  SP_CA          the Central Administration site, its bindings and IP restrictions
  SP_SITES       each site collection's owner and secondary administrator
  SP_PROFILE     the User Profile service's My Site host (OneDrive redirection)
  SP_LOCALGROUPS the farm account's membership of the local WSS_* groups
  SP_IIS         each IIS site: bindings, Windows/anonymous authentication,
                 connection limits
  SP_WEBCONFIG   the SafeMode, PageParserPaths, WebPartLimits and SafeControls
                 entries of each site's web.config
  SP_ADMINPORT   the Central Administration port
  SP_ASMX        the ACL of SharePointEmailws.asmx
  SP_LOGLEVEL    the diagnostic log levels per category
"""

from typing import Dict

from app.modules.benchmark.rules import assemble
from app.modules.benchmark.winps import guarded, json_of

# The SharePoint hive is 16 for 2016 and 2019; discovered rather than assumed
# so a future release that keeps the same hive still resolves.
_HIVE = (
    "$hive = (Get-ChildItem \"$env:CommonProgramFiles\\Microsoft Shared\\Web Server Extensions\" "
    "-Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | "
    "Select-Object -First 1).FullName; "
)

_SP = "Add-PSSnapin Microsoft.SharePoint.PowerShell -ErrorAction SilentlyContinue; "

_WEBAPPS = _SP + """
Get-SPWebApplication | ForEach-Object {
  [pscustomobject]@{
    Name = $_.Name
    Url = $_.Url
    Claims = [bool]$_.UseClaimsAuthentication
    BrowserFileHandling = [string]$_.BrowserFileHandling
    BlockedFileExtensions = @($_.BlockedFileExtensions)
    FormDigestEnabled = [bool]$_.FormDigestSettings.Enabled
    FormDigestExpiresMinutes = if ($_.FormDigestSettings.Expires) { [int]$_.FormDigestSettings.Expires.TotalMinutes } else { $null }
    ScanOnUpload = [bool]$_.AntivirusSettings.ScanOnUpload
    ScanOnDownload = [bool]$_.AntivirusSettings.ScanOnDownload
    AttemptToClean = [bool]$_.AntivirusSettings.AttemptToClean
    IisSites = @($_.IisSettings.Values | ForEach-Object { $_.ServerComment })
  }
} | ConvertTo-Json -Depth 5 -Compress
"""

_CA = _SP + """
$ca = Get-SPWebApplication -IncludeCentralAdministration -ErrorAction SilentlyContinue |
      Where-Object { $_.IsAdministrationWebApplication } | Select-Object -First 1
$site = "SharePoint Central Administration v4"
$bindings = @(Get-WebBinding -Name $site -ErrorAction SilentlyContinue |
              ForEach-Object { $_.protocol + '|' + $_.bindingInformation })
$ip = @()
try {
  $ip = @(Get-WebConfiguration -PSPath "IIS:\\Sites\\$site" `
          -Filter 'system.webServer/security/ipSecurity' -ErrorAction SilentlyContinue |
          ForEach-Object { $_.ipAddress + '|' + $_.allowed })
} catch {}
[pscustomobject]@{
  Url = if ($ca) { $ca.Url } else { $null }
  Site = $site
  Bindings = $bindings
  IpRestrictions = $ip
} | ConvertTo-Json -Depth 4 -Compress
"""

_SITES = _SP + """
Get-SPSite -Limit 2000 -ErrorAction SilentlyContinue | ForEach-Object {
  [pscustomobject]@{
    Url = $_.Url
    Owner = if ($_.Owner) { $_.Owner.LoginName } else { $null }
    SecondaryContact = if ($_.SecondaryContact) { $_.SecondaryContact.LoginName } else { $null }
  }
} | ConvertTo-Json -Depth 3 -Compress
"""

_PROFILE = _SP + """
Get-SPProfileServiceApplication -ErrorAction SilentlyContinue |
  Select-Object Name, MySiteHostLocation, MySiteManagedPath |
  ConvertTo-Json -Depth 3 -Compress
"""

_LOCALGROUPS = _SP + """
$acct = (Get-SPFarm).DefaultServiceAccount.Name
# The WSS_* groups the farm account belongs to, and the privileged local groups it
# must not belong to: "minimum privileges" is decided by both.
$priv = @('Administrators', 'Backup Operators', 'Remote Desktop Users', 'Power Users',
          'Hyper-V Administrators', 'Distributed COM Users')
Get-LocalGroup -ErrorAction SilentlyContinue |
Where-Object { $_.Name -like 'WSS_*' -or $priv -contains $_.Name } |
ForEach-Object {
  $g = $_.Name
  try {
    Get-LocalGroupMember -Group $g -ErrorAction Stop |
      Where-Object { $_.Name -eq $acct } |
      ForEach-Object { $g }
  } catch {}
} | ConvertTo-Json -Compress
"""

_IIS = """
Get-Website | ForEach-Object {
  $n = $_.Name
  $providers = ''
  $winAuth = $null
  $anon = $null
  try {
    $w = Get-WebConfigurationProperty -PSPath "IIS:\\Sites\\$n" `
         -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled
    $winAuth = $w.Value
    $p = Get-WebConfigurationProperty -PSPath "IIS:\\Sites\\$n" `
         -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name providers
    if ($p -and $p.Value) { $providers = ($p.Value -join ',') }
  } catch {}
  try {
    $a = Get-WebConfigurationProperty -PSPath "IIS:\\Sites\\$n" `
         -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled
    $anon = $a.Value
  } catch {}
  $limits = $null
  try {
    $limits = Get-WebConfiguration -PSPath "IIS:\\Sites\\$n" `
              -Filter 'system.webServer/serverRuntime' |
              Select-Object connectionTimeout, maxBandwidth, maxConnections
  } catch {}
  [pscustomobject]@{
    Name = $n
    State = [string]$_.State
    PhysicalPath = $_.physicalPath
    Bindings = @($_.bindings.Collection | ForEach-Object { $_.protocol + '|' + $_.bindingInformation })
    WindowsAuthEnabled = $winAuth
    Providers = $providers
    AnonymousEnabled = $anon
    ConnectionTimeout = if ($limits) { $limits.connectionTimeout } else { $null }
    MaxBandwidth = if ($limits) { $limits.maxBandwidth } else { $null }
    MaxConnections = if ($limits) { $limits.maxConnections } else { $null }
  }
} | ConvertTo-Json -Depth 5 -Compress
"""

_WEBCONFIG = """
Get-Website | ForEach-Object {
  $path = Join-Path $_.physicalPath 'web.config'
  if (-not (Test-Path -LiteralPath $path)) { return }
  try {
    [xml]$x = Get-Content -LiteralPath $path -ErrorAction Stop
    $sp = $x.configuration.SharePoint
    [pscustomobject]@{
      Site = $_.Name
      CallStack = [string]$sp.SafeMode.CallStack
      AllowPageLevelTrace = [string]$sp.SafeMode.AllowPageLevelTrace
      MaxZoneParts = [string]$sp.WebPartLimits.MaxZoneParts
      PageParserPaths = @($sp.PageParserPaths.PageParserPath |
                          ForEach-Object { [string]$_.VirtualPath + '|' + [string]$_.AllowServerSideScript + '|' + [string]$_.CompilationMode })
      SafeControlCount = @($sp.SafeControls.SafeControl).Count
      SafeControlsRemote = @($sp.SafeControls.SafeControl |
                            Where-Object { [string]$_.AllowRemoteDesigner -eq 'True' }).Count
    }
  } catch {
    [pscustomobject]@{ Site = $_.Exception.Message; CallStack = $null }
  }
} | ConvertTo-Json -Depth 5 -Compress
"""

_ADMINPORT = _HIVE + """
if (-not $hive) { 'PS_ERROR: SharePoint hive not found' }
else {
  $stsadm = Join-Path $hive 'BIN\\stsadm.exe'
  if (-not (Test-Path $stsadm)) { 'PS_ERROR: stsadm.exe not found' }
  else { & $stsadm -o getadminport 2>&1 | Out-String }
}
"""

_ASMX = _HIVE + """
if (-not $hive) { 'PS_ERROR: SharePoint hive not found' }
else {
  $f = Join-Path $hive 'ISAPI\\SharePointEmailws.asmx'
  if (-not (Test-Path $f)) { 'PS_ERROR: SharePointEmailws.asmx not found' }
  else {
    (Get-Acl -LiteralPath $f).Access | ForEach-Object {
      [pscustomobject]@{
        Identity = [string]$_.IdentityReference.Value
        Rights = [string]$_.FileSystemRights
        Type = [string]$_.AccessControlType
      }
    } | ConvertTo-Json -Depth 3 -Compress
  }
}
"""

_LOGLEVEL = _SP + """
Get-SPLogLevel -ErrorAction SilentlyContinue |
  Group-Object TraceLevel | Select-Object Name, Count |
  ConvertTo-Json -Depth 3 -Compress
"""

COMMANDS: Dict[str, str] = {
    "SP_FARM": guarded(_SP + "Get-SPFarm | Select-Object BuildVersion, DefaultServiceAccount | "
                              "ConvertTo-Json -Depth 3 -Compress"),
    "SP_WEBAPPS": guarded(_WEBAPPS),
    "SP_CA": guarded(_CA),
    "SP_SITES": guarded(_SITES),
    "SP_PROFILE": guarded(_PROFILE),
    "SP_LOCALGROUPS": guarded(_LOCALGROUPS),
    "SP_IIS": guarded(_IIS),
    "SP_WEBCONFIG": guarded(_WEBCONFIG),
    "SP_ADMINPORT": guarded(_ADMINPORT),
    "SP_ASMX": guarded(_ASMX),
    "SP_LOGLEVEL": guarded(_LOGLEVEL),
}


def collect(conn) -> str:
    out = {name: conn.run(script) for name, script in COMMANDS.items()}
    return assemble(out)


def redact(dump: str) -> str:
    """No section selects a password, token or certificate; the hook exists so a
    future query cannot leak one into the stored dump."""
    return dump
