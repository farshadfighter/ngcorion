"""
Microsoft SharePoint remediation, one entry per control of the CIS SharePoint
2019 and 2016 Benchmarks.

A fix is a SharePoint PowerShell command applied to every web application or
site collection, verified by re-running the audit rule that reported it.

Most SharePoint controls are an IIS binding, a web.config section or a Central
Administration screen that the benchmark describes by hand; those carry the
benchmark's own remediation text and stay manual. The run is wrapped in the
Windows security-policy guard.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from .rules import EDITIONS, REMEDIATION

TEMPLATES = TemplateSet()

TEMPLATES.param(ParamMeta(
    name="SECONDARY_ADMIN", input_type="text", label="Secondary site collection administrator",
    description="The account added as secondary administrator to every site collection.",
    placeholder="DOMAIN\\sp-admin", validation=r"[A-Za-z0-9._\\@-]{1,128}", quoted=True))
TEMPLATES.param(ParamMeta(
    name="CERT_THUMBPRINT", input_type="text", label="Certificate thumbprint",
    description="Thumbprint of the certificate in the server's LocalMachine\\My store that the "
                "HTTPS binding uses. The certificate must already be installed with its private key.",
    placeholder="A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", validation=r"[0-9A-Fa-f]{40}"))
TEMPLATES.param(ParamMeta(
    name="CA_ALLOWED_RANGES", input_type="text", label="Addresses allowed to reach Central Administration",
    description="Comma-separated IPv4 addresses or ranges (10.0.0.0/24,10.1.1.5). Everything else "
                "is refused.",
    placeholder="10.0.0.0/24", validation=r"[0-9./]{1,18}(,[0-9./]{1,18})*"))
TEMPLATES.param(ParamMeta(
    name="CONNECTION_TIMEOUT_SECONDS", input_type="number", label="Connection timeout (seconds)",
    description="How long a request may take before IIS ends it (30-600).",
    required=True, min_value=30, max_value=600, default="120"))
TEMPLATES.param(ParamMeta(
    name="MAX_BANDWIDTH", input_type="number", label="Bandwidth limit (bytes per second)",
    description="The most a site may serve per second. 4294967295 is unlimited.",
    required=True, min_value=1, max_value=4294967295, default="10485760"))
TEMPLATES.param(ParamMeta(
    name="MAX_CONNECTIONS", input_type="number", label="Concurrent connection limit",
    description="The most simultaneous connections a site accepts. 4294967295 is unlimited.",
    required=True, min_value=1, max_value=4294967295, default="1000"))

_SP = "Add-PSSnapin Microsoft.SharePoint.PowerShell -ErrorAction SilentlyContinue; "
# The IIS sites that host a SharePoint web application, by the name IIS knows them by.
_SP_SITES = (_SP + "$sites = @(Get-SPWebApplication | ForEach-Object { $_.IisSettings.Values | "
             "ForEach-Object { $_.ServerComment } } | Sort-Object -Unique); "
             "if (-not $sites) { throw 'no SharePoint web application was found on this server' }; ")
# The hive holding SharePointEmailws.asmx and the stsadm tool.
_HIVE = ("$hive = (Get-ChildItem \"$env:CommonProgramFiles\\Microsoft Shared\\Web Server Extensions\" "
         "-Directory | Sort-Object Name -Descending | Select-Object -First 1).FullName; "
         "if (-not $hive) { throw 'the SharePoint hive was not found on this server' }; ")
# Every web.config of a SharePoint site, edited in place: the audit reads this file.
_WEBCONFIG = (_SP + "foreach ($w in @(Get-Website)) { $p = Join-Path $w.physicalPath 'web.config'; "
              "if (-not (Test-Path -LiteralPath $p)) { continue }; "
              "[xml]$x = Get-Content -LiteralPath $p; "
              "$sp = $x.configuration.SharePoint; if (-not $sp) { continue }; ")
_WEBCONFIG_END = " $x.Save($p) } "

_CERT = ("$cert = Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.Thumbprint -eq '{CERT_THUMBPRINT}' }; "
         "if (-not $cert) { throw 'no certificate with that thumbprint is installed in LocalMachine\\My' }; ")
_BIND_HTTPS = ("if (-not (Get-WebBinding -Name $n -Protocol https -ErrorAction SilentlyContinue)) { "
               "New-WebBinding -Name $n -Protocol https -Port 443 -IPAddress '*' -HostHeader '' }; "
               "(Get-WebBinding -Name $n -Protocol https).AddSslCertificate('{CERT_THUMBPRINT}', 'My'); ")

# key -> (description, script). Applied to every object of the kind, so the fix
# does not depend on a name an operator has to type.
_AUTOMATED = {
    "browser_file_handling": (
        "Set browser file handling to Strict on every web application",
        "Get-SPWebApplication | ForEach-Object { "
        "$_.BrowserFileHandling = [Microsoft.SharePoint.Administration.SPBrowserFileHandling]::Strict; "
        "$_.Update() }"),
    "anonymous": (
        "Deny anonymous authentication on every zone",
        "Get-SPWebApplication | ForEach-Object { "
        "foreach ($z in $_.IisSettings.Values) { $z.AllowAnonymous = $false }; $_.Update() }"),
    "claims": (
        "Use claims-based authentication on every web application",
        "Get-SPWebApplication | ForEach-Object { $_.UseClaimsAuthentication = $true; $_.Update() }"),
    "antivirus": (
        "Enable scan on upload, scan on download and attempt to clean",
        "Get-SPWebApplication | ForEach-Object { "
        "$_.AntivirusSettings.ScanOnUpload = $true; "
        "$_.AntivirusSettings.ScanOnDownload = $true; "
        "$_.AntivirusSettings.AttemptToClean = $true; $_.Update() }"),
    "secondary_admin": (
        "Give every site collection a secondary administrator",
        "Get-SPSite -Limit All | ForEach-Object { "
        "Set-SPSite -Identity $_.Url -SecondaryOwnerAlias '{SECONDARY_ADMIN}' }"),
    # ── the asmx endpoint ──────────────────────────────────────────────────
    "asmx_acl": (
        "Take write access to SharePointEmailws.asmx away from broad principals",
        _HIVE +
        "$f = Join-Path $hive 'ISAPI\\SharePointEmailws.asmx'; "
        "if (-not (Test-Path -LiteralPath $f)) { throw 'SharePointEmailws.asmx was not found' }; "
        "$acl = Get-Acl -LiteralPath $f; $n = 0; "
        "foreach ($ace in @($acl.Access)) { "
        "  if ($ace.AccessControlType -ne 'Allow') { continue }; "
        "  if ($ace.FileSystemRights -notmatch 'Modify|FullControl|Write') { continue }; "
        "  if ($ace.IdentityReference.Value -notmatch '(?i)(^|\\\\)(Everyone|Authenticated Users|Domain Users|Users)$') { continue }; "
        "  $acl.RemoveAccessRule($ace) | Out-Null; $n++ "
        "} "
        "if ($n -eq 0) { throw 'no broad allow entry on SharePointEmailws.asmx was found' }; "
        "Set-Acl -LiteralPath $f -AclObject $acl"),
    # ── Central Administration ─────────────────────────────────────────────
    "ca_tls": (
        "Serve Central Administration over HTTPS with the certificate the operator names",
        _SP + _CERT +
        "$n = 'SharePoint Central Administration v4'; " + _BIND_HTTPS),
    "ca_ip": (
        "Allow only the operator's addresses to reach Central Administration",
        _SP +
        "$n = 'SharePoint Central Administration v4'; "
        "$path = \"IIS:\\Sites\\$n\"; "
        "if (-not (Test-Path $path)) { throw 'the Central Administration site was not found in IIS' }; "
        "Clear-WebConfiguration -PSPath $path -Filter 'system.webServer/security/ipSecurity'; "
        "Set-WebConfigurationProperty -PSPath $path -Filter 'system.webServer/security/ipSecurity' "
        "-Name '.' -Value @{ allowUnlisted = $false }; "
        "foreach ($r in ('{CA_ALLOWED_RANGES}' -split ',')) { "
        "  Add-WebConfigurationProperty -PSPath $path -Filter 'system.webServer/security/ipSecurity' "
        "-Name '.' -Value @{ ipAddress = $r.Trim(); allowed = $true } }"),
    # ── IIS authentication ─────────────────────────────────────────────────
    "iis_auth": (
        "Require Windows authentication and refuse anonymous access on every SharePoint site",
        _SP_SITES +
        "foreach ($n in $sites) { "
        "  Set-WebConfigurationProperty -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled -Value $true; "
        "  Set-WebConfigurationProperty -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $false; "
        "  $p = Get-WebConfigurationProperty -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/security/authentication/windowsAuthentication' -Name providers; "
        "  if (-not $p -or -not $p.Value) { "
        "    Clear-WebConfiguration -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/security/authentication/windowsAuthentication/providers'; "
        "    Add-WebConfiguration -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/security/authentication/windowsAuthentication/providers' "
        "-Value @{ value = 'Negotiate' } "
        "  } "
        "}"),
    "kerberos": (
        "Offer Kerberos (Negotiate) only, so NTLM is not used",
        _SP_SITES +
        "foreach ($n in $sites) { "
        "  Clear-WebConfiguration -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/security/authentication/windowsAuthentication/providers'; "
        "  Add-WebConfiguration -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/security/authentication/windowsAuthentication/providers' "
        "-Value @{ value = 'Negotiate' } "
        "}"),
    # ── HTTPS and sessions ─────────────────────────────────────────────────
    "https": (
        "Give every SharePoint site an HTTPS binding with the certificate the operator names",
        _SP_SITES + _CERT +
        "foreach ($n in $sites) { " + _BIND_HTTPS + "}"),
    "session_timeout": (
        "Require a form digest and expire it after 15 minutes",
        _SP +
        "Get-SPWebApplication | ForEach-Object { "
        "$_.FormDigestSettings.Enabled = $true; "
        "$_.FormDigestSettings.Expires = [TimeSpan]::FromMinutes(15); $_.Update() }"),
    "farm_local_groups": (
        "Take the farm account out of the privileged local groups and keep it in the WSS ones",
        _SP +
        "$acct = (Get-SPFarm).DefaultServiceAccount.Name; "
        "$n = 0; "
        "foreach ($g in 'Administrators', 'Backup Operators', 'Remote Desktop Users', "
        "'Power Users', 'Hyper-V Administrators', 'Distributed COM Users') { "
        "  $m = Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Name -eq $acct }; "
        "  if ($m) { Remove-LocalGroupMember -Group $g -Member $acct; $n++ } "
        "} "
        "foreach ($g in 'WSS_ADMIN_WPG', 'WSS_WPG') { "
        "  if (-not (Get-LocalGroup -Name $g -ErrorAction SilentlyContinue)) { continue }; "
        "  $m = Get-LocalGroupMember -Group $g -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Name -eq $acct }; "
        "  if (-not $m) { Add-LocalGroupMember -Group $g -Member $acct } "
        "} "
        "if ($n -eq 0 -and -not (Get-LocalGroupMember -Group 'WSS_ADMIN_WPG' "
        "-ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $acct })) { "
        "  throw 'the farm account is in none of the privileged groups and in no WSS group either' "
        "}"),
    # ── web.config ─────────────────────────────────────────────────────────
    "maxzoneparts": (
        "Limit the number of web part zones a page may carry to 100",
        _WEBCONFIG +
        "if (-not $sp.WebPartLimits) { $sp.AppendChild($x.CreateElement('WebPartLimits')) | Out-Null }; "
        "$sp.WebPartLimits.SetAttribute('MaxZoneParts', '100');" + _WEBCONFIG_END),
    "pageparser": (
        "Remove every PageParserPath, so pages cannot be compiled or scripted from the database",
        _WEBCONFIG +
        "if ($sp.PageParserPaths) { $sp.PageParserPaths.RemoveAll() };" + _WEBCONFIG_END),
    "safemode": (
        "Turn off the SafeMode call stack and page-level trace in every web.config",
        _WEBCONFIG +
        "if ($sp.SafeMode) { $sp.SafeMode.SetAttribute('CallStack', 'false'); "
        "$sp.SafeMode.SetAttribute('AllowPageLevelTrace', 'false') };" + _WEBCONFIG_END),
    # ── traffic limits and OneDrive redirection ────────────────────────────
    "connection_limits": (
        "Set the connection timeout, bandwidth and connection limits on every SharePoint site",
        _SP_SITES +
        "foreach ($n in $sites) { "
        "  Set-WebConfigurationProperty -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/serverRuntime' -Name connectionTimeout "
        "-Value ([TimeSpan]::FromSeconds({CONNECTION_TIMEOUT_SECONDS})); "
        "  Set-WebConfigurationProperty -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/serverRuntime' -Name maxBandwidth -Value {MAX_BANDWIDTH}; "
        "  Set-WebConfigurationProperty -PSPath \"IIS:\\Sites\\$n\" "
        "-Filter 'system.webServer/serverRuntime' -Name maxConnections -Value {MAX_CONNECTIONS} "
        "}"),
    "onedrive": (
        "Clear the My Site host on every User Profile service application",
        _SP +
        "Get-SPProfileServiceApplication | ForEach-Object { "
        "$_.MySiteHostLocation = $null; $_.Update() }"),
}

_PARAMS = {
    "secondary_admin": ["SECONDARY_ADMIN"],
    "ca_tls": ["CERT_THUMBPRINT"],
    "ca_ip": ["CA_ALLOWED_RANGES"],
    "https": ["CERT_THUMBPRINT"],
    "connection_limits": ["CONNECTION_TIMEOUT_SECONDS", "MAX_BANDWIDTH", "MAX_CONNECTIONS"],
}

_WARNINGS = {
    "asmx_acl": "An account that was using the e-mail web service loses access to it. The farm "
                "account and the service accounts keep theirs.",
    "ca_ip": "Only the addresses in the list can reach Central Administration afterwards. Add the "
             "address you administer from before you run this, or the console is out of reach.",
    "https": "Each site needs a certificate whose name matches the address clients use, or browsers "
             "will refuse the connection. The HTTP binding is left in place; remove it once HTTPS works.",
    "kerberos": "Every client and the service accounts behind the site need the right service "
                "principal names. Without them, users who could log in with NTLM cannot log in at all.",
    "maxzoneparts": "A page that carries more zones than the limit stops rendering its web parts.",
    "pageparser": "Pages compiled from the content database stop working. Only run this where no "
                  "custom compiled page is in use.",
    "farm_local_groups": "The farm account loses its local administrator rights. An upgrade or a "
                         "configuration change may need them back for the length of the operation.",
    "connection_limits": "A limit that is too low ends real requests: a large upload or a slow client "
                         "is cut off. Choose the values against the traffic this farm carries.",
    "onedrive": "Users lose the OneDrive shortcut and My Site redirection. Existing My Sites are not "
                "deleted.",
}

for _gate, _edition in EDITIONS.items():
    for _sec, _key, _title, _scored in _edition["controls"]:
        _cid = f"SP-{_gate}-{_sec}"
        if _key in _AUTOMATED:
            _desc, _script = _AUTOMATED[_key]
            TEMPLATES.add(HardeningTemplate(
                check_id=_cid, description=_desc, statements=[_script],
                parameters=list(_PARAMS.get(_key, [])),
                warning=_WARNINGS.get(_key), verify_by_reaudit=True))
        else:
            TEMPLATES.manual(_cid, REMEDIATION.get(_key, _title))
