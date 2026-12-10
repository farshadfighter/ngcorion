"""A control's value in the Group Policy security template.

On a domain controller the account policy and the user rights are owned by a
GPO: a change made with `net accounts` or `secedit` locally is put back at the
next policy refresh. The file that holds them is the GPO's `GptTmpl.inf` in
SYSVOL, with two sections:

    [System Access]     MinimumPasswordLength = 14
    [Privilege Rights]  SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11

The value to write is not a guess: the CIS inventory states it per control, and
this module reads it from there. Principals are resolved to SIDs on the domain
controller, because a name such as `Domain Admins` has a different SID in every
domain; a name Windows cannot resolve is written as it stands, which secedit
resolves when the policy applies.

The fix is verified by reading the line back from the file, not by asking the
domain controller what its policy is: the new value applies at the next refresh,
and a correct write that has not been applied yet must not read as a failure.
"""

from typing import Any, Dict, Optional, Tuple

from app.modules.windows.audit import (cis_2008r2, cis_2012r2, cis_2016, cis_2019, cis_2022,
                                       cis_2025)

SYSTEM_ACCESS = "System Access"
PRIVILEGE_RIGHTS = "Privilege Rights"

# Principals secedit knows by a name Windows cannot translate: the two virtual
# accounts a user right can name, and "No One", which is an empty list.
_NOBODY = "No One"
_WELL_KNOWN = {
    "Local account": "S-1-5-113",
    "Local account and member of Administrators group": "S-1-5-114",
}

_TABLES = (cis_2025, cis_2022, cis_2019, cis_2016, cis_2012r2, cis_2008r2)


def _inventory() -> Dict[str, Tuple[str, Any]]:
    """section -> (kind, spec), newest document first."""
    out: Dict[str, Tuple[str, Any]] = {}
    for module in _TABLES:
        for row in getattr(module, "CONTROLS", ()):
            section, _level, _scope, kind, _severity, _title, spec = row
            if kind in ("secpol", "right"):
                out.setdefault(section, (kind, spec))
    return out


INVENTORY = _inventory()


def _principals(spec) -> Tuple[str, Tuple[str, ...]]:
    privilege, mode, principals = spec
    if mode == "per_scope":
        # The 2012 R2 document states a different assignment for domain
        # controllers and member servers under one control number.
        _mode, principals = principals["DC"]
    return privilege, tuple(principals)


def _sid_expression(principals) -> str:
    """PowerShell that builds the comma-separated SID list secedit expects."""
    parts = []
    for name in principals:
        if name == _NOBODY:
            continue
        known = _WELL_KNOWN.get(name)
        if known:
            parts.append(f"'{known}'")
        else:
            parts.append(f"(S '{name}')")
    if not parts:
        return "''"
    return "( (@(" + ", ".join(parts) + ") | Where-Object { $_ } | ForEach-Object { '*' + $_ } ) -join ',' )"


_SID_FUNCTION = (
    "function S([string]$n) { try { (New-Object System.Security.Principal.NTAccount($n))"
    ".Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $n } }; "
)

_GPO_PATH = (
    "$g = Get-GPO -Name '@@GPO@@'; if (-not $g) { throw 'no GPO named @@GPO@@' }; "
    "$p = \"\\\\$($g.DomainName)\\SYSVOL\\$($g.DomainName)\\Policies\\$($g.Id)\\"
    "Machine\\microsoft\\windows nt\\SecEdit\\GptTmpl.inf\"; "
    "if (-not (Test-Path -LiteralPath $p)) { throw \"the GPO has no security template: $p\" }; "
)

_READ = (
    "$L = @(Get-Content -LiteralPath $p -Encoding Unicode); "
    "$in = $false; $cur = $null; "
    "foreach ($l in $L) { "
    "if ($l -match '^\\s*\\[(.+)\\]\\s*$') { $in = ($matches[1].Trim() -ieq '@@SECTION@@'); continue }; "
    "if ($in -and $l -match '^\\s*@@KEY@@\\s*=\\s*(.*)$') { $cur = $matches[1].Trim() } }; "
)


def template_for(section: str) -> Optional[Tuple[str, str, str]]:
    """(section in the file, key, PowerShell value expression) for a control."""
    entry = INVENTORY.get(section)
    if entry is None:
        return None
    kind, spec = entry
    if kind == "secpol":
        key, _op, target = spec
        return SYSTEM_ACCESS, key, str(int(target))
    privilege, principals = _principals(spec)
    return PRIVILEGE_RIGHTS, privilege, _sid_expression(principals)


def _fill(template: str, gpo: str, section: str, key: str, value: str) -> str:
    return (template.replace("@@GPO@@", gpo).replace("@@SECTION@@", section)
            .replace("@@KEY@@", key).replace("@@VALUE@@", value))


def set_value(gpo: str, section: str, key: str, value: str) -> str:
    """PowerShell that writes the value into the GPO's security template."""
    body = (
        "Import-Module GroupPolicy -ErrorAction Stop; " + _SID_FUNCTION + _GPO_PATH + _READ
        + "$v = @@VALUE@@; "
        "$o = New-Object System.Collections.Generic.List[string]; $done = $false; $seen = $false; "
        "foreach ($l in $L) { "
        "if ($l -match '^\\s*\\[(.+)\\]\\s*$') { "
        "if ($in -and -not $done) { $o.Add('@@KEY@@ = ' + $v); $done = $true }; "
        "$in = ($matches[1].Trim() -ieq '@@SECTION@@'); if ($in) { $seen = $true }; "
        "$o.Add($l); continue }; "
        "if ($in -and $l -match '^\\s*@@KEY@@\\s*=') { "
        "if (-not $done) { $o.Add('@@KEY@@ = ' + $v); $done = $true }; continue }; "
        "$o.Add($l) }; "
        "if (-not $done) { if (-not $seen) { $o.Add('[' + '@@SECTION@@' + ']') }; "
        "$o.Add('@@KEY@@ = ' + $v) }; "
        "Set-Content -LiteralPath $p -Value $o -Encoding Unicode -Force; "
        "gpupdate /force | Out-Null; 'APPLIED'"
    )
    return _fill(body, gpo, section, key, value)


def check_value(gpo: str, section: str, key: str, value: str) -> str:
    """PowerShell that prints PASS when the template holds the value."""
    body = (
        "Import-Module GroupPolicy -ErrorAction Stop; " + _SID_FUNCTION + _GPO_PATH + _READ
        + "$v = @@VALUE@@; "
        "if ($cur -eq $v) { 'PASS' } else { 'FAIL' }"
    )
    return _fill(body, gpo, section, key, value)
