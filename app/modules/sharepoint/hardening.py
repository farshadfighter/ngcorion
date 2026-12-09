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
}

_PARAMS = {"secondary_admin": ["SECONDARY_ADMIN"]}

for _gate, _edition in EDITIONS.items():
    for _sec, _key, _title, _scored in _edition["controls"]:
        _cid = f"SP-{_gate}-{_sec}"
        if _key in _AUTOMATED:
            _desc, _script = _AUTOMATED[_key]
            TEMPLATES.add(HardeningTemplate(
                check_id=_cid, description=_desc, statements=[_script],
                parameters=list(_PARAMS.get(_key, [])), verify_by_reaudit=True))
        else:
            TEMPLATES.manual(_cid, REMEDIATION.get(_key, _title))
