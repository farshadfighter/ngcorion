"""
Active Directory remediation.

AD-CIS-* fixes reuse the Windows module's templates for the same control, so
an AD fix writes exactly what a Windows fix writes and what the audit reads.
Two kinds of CIS control are left manual on a DC:

* account policy (1.x): on a domain controller the Default Domain Policy GPO
  owns these, and writes made with `net accounts` are put back at the next
  policy refresh. The fix is a change to that GPO.
* the account-rename controls: Rename-LocalUser has no local account to act
  on on a DC.

AD-DOM-* fixes change the directory. Those with side effects an operator must
accept (a forest-wide change that cannot be undone, a credential reset,
legacy applications losing anonymous access) need an explicit confirmation
parameter, so Harden All never runs them on defaults alone. Fixes that need a
decision about specific accounts (who belongs in Domain Admins, which stale
account to disable) stay manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet
from app.modules.windows.hardening.command_templates import WINDOWS_HARDENING_TEMPLATES
from app.modules.windows.hardening.parameter_metadata import (
    WINDOWS_CHECK_PARAMETER_MAP,
    WINDOWS_PARAMETER_REGISTRY,
)

from .collect import KDC, LSA, NETLOGON, SRV
from . import gpo
from .rules import cis_rules

TEMPLATES = TemplateSet()

_CONFIRM = "CONFIRM"
TEMPLATES.param(ParamMeta(
    name=_CONFIRM, input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
TEMPLATES.param(ParamMeta(
    name="GPO_NAME", input_type="text", label="Group Policy object",
    description="The GPO the domain policy is written to. Account policy must live in the Default "
                "Domain Policy; user rights can live in any GPO linked at the domain root.",
    required=True, default="Default Domain Policy",
    validation=r"[A-Za-z0-9 ._()&-]{1,64}", placeholder="Default Domain Policy"))

for _name, _p in WINDOWS_PARAMETER_REGISTRY.items():
    TEMPLATES.param(ParamMeta(
        name=_p.name, input_type=_p.input_type, label=_p.label, description=_p.description,
        required=_p.required, default=_p.default, placeholder=_p.placeholder, validation=_p.validation,
        options=_p.options, min_value=_p.min_value, max_value=_p.max_value))

_GPO_ACCOUNT_POLICY = (
    "Edit the Default Domain Policy: Computer Configuration > Policies > Windows Settings > "
    "Security Settings > Account Policies. On a domain controller this GPO owns the setting.")
_MANUAL_ON_DC = {"2.3.1.3", "2.3.1.4"}


def _guard(stmt: str) -> str:
    return "Import-Module ActiveDirectory; " + stmt


def _ok(cond: str) -> str:
    return _guard(f"if ({cond}) {{ 'PASS' }} else {{ 'FAIL' }}")


def _reg_set(path: str, name: str, value, kind: str = "DWord") -> str:
    v = value if kind == "DWord" else value
    return (f"if (-not (Test-Path -LiteralPath '{path}')) {{ New-Item -Path '{path}' -Force | Out-Null }}; "
            f"Set-ItemProperty -LiteralPath '{path}' -Name '{name}' -Value {v} -Type {kind} -Force")


def _reg_ok(path: str, name: str, value) -> str:
    return (f"if ((Get-ItemProperty -LiteralPath '{path}' -Name '{name}' -ErrorAction SilentlyContinue).'{name}' "
            f"-eq {value}) {{ 'PASS' }} else {{ 'FAIL' }}")


# ── CIS (DC profile) ───────────────────────────────────────────────────────

_GPO_WARNING = (
    "The value is written into the GPO's security template and applies at the next Group Policy "
    "refresh; the domain controller keeps its current setting until then.")


def _gpo_fix(check_id: str, section: str, title: str) -> bool:
    """Write the control's value into a GPO, when the inventory states one.

    On a domain controller the account policy and the user rights belong to a
    GPO: a change made locally is put back at the next policy refresh, so the
    fix has to be a change to the GPO itself.
    """
    entry = gpo.template_for(section)
    if entry is None:
        return False
    file_section, key, value = entry
    TEMPLATES.add(HardeningTemplate(
        check_id=check_id, description=title,
        statements=[gpo.set_value("{GPO_NAME}", file_section, key, value)],
        verify_statements=[gpo.check_value("{GPO_NAME}", file_section, key, value)],
        parameters=["GPO_NAME", _CONFIRM], warning=_GPO_WARNING))
    return True


for _rule in cis_rules():
    _sec = _rule.section
    _cid = f"AD-CIS-{_sec}"
    if _sec in _MANUAL_ON_DC:
        TEMPLATES.manual(_cid, "Rename the account in Active Directory Users and Computers (no local account on a DC).")
        continue
    if _gpo_fix(_cid, _sec, _rule.title):
        continue
    _w = WINDOWS_HARDENING_TEMPLATES.get(f"WIN-2025-{_sec}")
    if _w is None:
        continue
    TEMPLATES.add(HardeningTemplate(
        check_id=_cid, description=_w.description, statements=list(_w.statements),
        verify_statements=list(_w.verify_statements), requires_restart=_w.requires_restart,
        manual_only=_w.manual_only, parameters=list(WINDOWS_CHECK_PARAMETER_MAP.get(f"WIN-2025-{_sec}", [])),
        warning=("A setting the Default Domain Controllers Policy also defines is put back at the next "
                 "policy refresh; change it in that GPO instead.")))

# The security options the Windows templates do not carry. Each is a registry
# value, so the fix writes exactly the value the audit reads.
_WINLOGON = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_WINREG = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg"
_SRV = r"HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters"
_GPOLICY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

_EXACT_PATHS = ("system\\currentcontrolset\\control\\productoptions",
                "system\\currentcontrolset\\control\\serverapplications",
                "software\\microsoft\\windowsnt\\currentversion")
_SUB_PATHS = ("system\\currentcontrolset\\control\\print\\printers",
              "system\\currentcontrolset\\services\\eventlog",
              "software\\microsoft\\olapserver",
              "software\\microsoft\\windowsnt\\currentversion\\print",
              "software\\microsoft\\windowsnt\\currentversion\\windows",
              "system\\currentcontrolset\\control\\contentindex",
              "system\\currentcontrolset\\control\\terminalserver",
              "system\\currentcontrolset\\control\\terminalserver\\userconfig",
              "system\\currentcontrolset\\control\\terminalserver\\defaultuserconfiguration",
              "software\\microsoft\\windowsnt\\currentversion\\perflib",
              "system\\currentcontrolset\\services\\sysmonlog",
              "system\\currentcontrolset\\services\\certsvc",
              "system\\currentcontrolset\\services\\wins")


def _absent(path: str, name: str) -> HardeningTemplate:
    return HardeningTemplate(
        check_id="", description="",
        statements=[f"Remove-ItemProperty -LiteralPath '{path}' -Name '{name}' "
                    "-ErrorAction SilentlyContinue"],
        verify_statements=[f"if (Get-ItemProperty -LiteralPath '{path}' -Name '{name}' "
                           "-ErrorAction SilentlyContinue) { 'FAIL' } else { 'PASS' }"])


def _multi(path: str, name: str, values) -> HardeningTemplate:
    literal = ",".join(f"'{v}'" for v in values)
    return HardeningTemplate(
        check_id="", description="",
        statements=[f"if (-not (Test-Path -LiteralPath '{path}')) {{ New-Item -Path '{path}' -Force | Out-Null }}; "
                    f"Set-ItemProperty -LiteralPath '{path}' -Name '{name}' -Value @({literal}) "
                    "-Type MultiString -Force"],
        verify_statements=[f"$v = @((Get-ItemProperty -LiteralPath '{path}' -Name '{name}' "
                           "-ErrorAction SilentlyContinue).'%s' | Where-Object { $_ }); "
                           "if ($v.Count -eq %d -and -not ($v | Where-Object { $_ -notin @(%s) })) "
                           "{ 'PASS' } else { 'FAIL' }" % (name, len(values), literal)])


def _registry_fix(check_id: str, description: str, template: HardeningTemplate,
                  warning: str = None) -> None:
    TEMPLATES.add(HardeningTemplate(
        check_id=check_id, description=description, statements=template.statements,
        verify_statements=template.verify_statements, warning=warning))


_registry_fix("AD-CIS-2.3.5.2",
              "Refuse Netlogon connections that use a vulnerable secure channel",
              _absent(r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters",
                      "VulnerableChannelAllowList"),
              warning="A domain member that still uses a vulnerable Netlogon channel can no longer "
                      "authenticate until it is patched.")
_registry_fix("AD-CIS-2.3.7.9",
              "Lock the workstation when the smart card is removed",
              HardeningTemplate(
                  check_id="", description="",
                  statements=[f"Set-ItemProperty -LiteralPath '{_WINLOGON}' -Name 'ScRemoveOption' "
                              "-Value '1' -Type String -Force"],
                  verify_statements=[f"if ((Get-ItemProperty -LiteralPath '{_WINLOGON}' "
                                     "-Name 'ScRemoveOption' -ErrorAction SilentlyContinue).'ScRemoveOption' "
                                     "-in '1','2','3') { 'PASS' } else { 'FAIL' }"]))
_registry_fix("AD-CIS-2.3.10.8",
              "Allow anonymous access to only the approved registry paths",
              _multi(rf"{_WINREG}\AllowedExactPaths", "Machine", _EXACT_PATHS))
_registry_fix("AD-CIS-2.3.10.9",
              "Allow anonymous access to only the approved registry paths and sub-paths",
              _multi(rf"{_WINREG}\AllowedPaths", "Machine", _SUB_PATHS))
_registry_fix("AD-CIS-2.3.10.12",
              "Share nothing anonymously",
              _multi(_SRV, "NullSessionShares", ()),
              warning="Applications that read a share without credentials lose that access.")
_registry_fix("AD-CIS-18.9.19.5",
              "Refresh Group Policy in the background",
              _absent(_GPOLICY, "DisableBkGndGroupPolicy"))
TEMPLATES.add(HardeningTemplate(
    check_id="AD-CIS-2.3.5.1", description="Disable 'Allow server operators to schedule tasks'",
    statements=[_reg_set(LSA, "SubmitControl", 0)], verify_statements=[_reg_ok(LSA, "SubmitControl", 0)]))
TEMPLATES.add(HardeningTemplate(
    check_id="AD-CIS-2.3.10.6", description="Limit anonymous named pipes to LSARPC, NETLOGON, SAMR",
    statements=[f"Set-ItemProperty -LiteralPath '{SRV}' -Name 'NullSessionPipes' "
                "-Value @('LSARPC','NETLOGON','SAMR') -Type MultiString -Force"],
    verify_statements=[f"$p = @((Get-ItemProperty -LiteralPath '{SRV}' -Name NullSessionPipes).NullSessionPipes | "
                       "Where-Object { $_ }); if (-not ($p | Where-Object { $_ -notin 'LSARPC','NETLOGON','SAMR','BROWSER' })) "
                       "{ 'PASS' } else { 'FAIL' }"]))
TEMPLATES.add(HardeningTemplate(
    check_id="AD-CIS-5.1", description="Stop and disable the Print Spooler on the domain controller",
    statements=["Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue; "
                "Set-Service -Name Spooler -StartupType Disabled"],
    verify_statements=["if ((Get-Service -Name Spooler).StartType -eq 'Disabled') { 'PASS' } else { 'FAIL' }"],
    warning="Printing from this domain controller stops."))


# ── Beyond CIS ─────────────────────────────────────────────────────────────

_SID = "(Get-ADDomain).DomainSID.Value"
_PRIV_USERS = ("Get-ADUser -LDAPFilter '(&(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
               "(!(sAMAccountName=krbtgt)))' -Properties AccountNotDelegated")


def _add(n, description, statements, verify, warning=None, confirm=False, irreversible=False,
         reaudit=False, params=()):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"AD-DOM-{n}", description=description,
        statements=[_guard(s) for s in statements], verify_statements=verify,
        parameters=list(params) + ([_CONFIRM] if confirm else []), warning=warning,
        irreversible=irreversible, verify_by_reaudit=reaudit))


_add("1.9", "Mark every privileged user account 'sensitive and cannot be delegated'",
     [f"{_PRIV_USERS} | Where-Object {{ -not $_.AccountNotDelegated }} | Set-ADUser -AccountNotDelegated $true"],
     [_ok(f"-not @({_PRIV_USERS} | Where-Object {{ -not $_.AccountNotDelegated }})")],
     warning="Services that impersonate these accounts through delegation stop working for them.", confirm=True)
_add("1.11", "Mark the built-in Administrator 'sensitive and cannot be delegated'",
     [f"Set-ADUser -Identity ({_SID} + '-500') -AccountNotDelegated $true"],
     [_ok(f"(Get-ADUser -Identity ({_SID} + '-500') -Properties AccountNotDelegated).AccountNotDelegated")])
_add("1.13", "Remove Everyone and Anonymous Logon from Pre-Windows 2000 Compatible Access",
     ["$dn = (Get-ADDomain).DistinguishedName; $g = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member; "
      "foreach ($s in 'S-1-1-0','S-1-5-7') { $m = \"CN=$s,CN=ForeignSecurityPrincipals,$dn\"; "
      "if ($g.member -contains $m) { Set-ADGroup -Identity 'S-1-5-32-554' -Remove @{member = $m} } }"],
     [_ok("-not (@((Get-ADGroup -Identity 'S-1-5-32-554' -Properties member).member) -match '^CN=S-1-(1-0|5-7),')")],
     warning="Legacy applications and NT4-era trusts that read the directory anonymously lose that access.",
     confirm=True)
_add("2.1", "Reset the krbtgt password once",
     ["$b = New-Object byte[] 48; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); "
      "$p = ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aA1!') -AsPlainText -Force; "
      "Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword $p"],
     [_ok("((Get-Date) - (Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet).TotalDays -lt 1")],
     warning=("Make sure replication is healthy first. Reset once, wait for replication and at least the "
              "maximum ticket lifetime (10 hours by default) before a second reset; resetting twice in a row "
              "invalidates every Kerberos ticket in the domain."), confirm=True, irreversible=True)
_add("2.2", "Require Kerberos pre-authentication on every account",
     ["Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' | Set-ADAccountControl -DoesNotRequirePreAuth $false"],
     [_ok("-not @(Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true')")],
     warning="Clients that cannot pre-authenticate (rare legacy UNIX Kerberos) stop authenticating.")
_add("2.3", "Clear 'Store password using reversible encryption' on every account",
     ["Get-ADUser -Filter 'AllowReversiblePasswordEncryption -eq $true' | Set-ADUser -AllowReversiblePasswordEncryption $false"],
     [_ok("-not @(Get-ADUser -Filter 'AllowReversiblePasswordEncryption -eq $true')")],
     warning="The stored reversible copy goes away only when each user next changes the password.")
_add("2.4", "Clear 'Use only Kerberos DES encryption types' on every account",
     ["Get-ADUser -Filter 'UseDESKeyOnly -eq $true' | Set-ADAccountControl -UseDESKeyOnly $false"],
     [_ok("-not @(Get-ADUser -Filter 'UseDESKeyOnly -eq $true')")])
_add("2.5", "Clear 'Password not required' on every enabled account",
     ["Get-ADUser -Filter 'PasswordNotRequired -eq $true -and Enabled -eq $true' | Set-ADUser -PasswordNotRequired $false"],
     [_ok("-not @(Get-ADUser -Filter 'PasswordNotRequired -eq $true -and Enabled -eq $true')")],
     warning="An account that has an empty password keeps it until it is changed; set real passwords too.")
_add("2.7", "Disable the domain Guest account",
     [f"Disable-ADAccount -Identity ({_SID} + '-501')"],
     [_ok(f"-not (Get-ADUser -Identity ({_SID} + '-501')).Enabled")])
_add("3.4", "Set ms-DS-MachineAccountQuota to 0",
     ["Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota' = '0'}"],
     [_ok("(Get-ADObject (Get-ADDomain).DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota' -eq 0")],
     warning="Ordinary users can no longer join computers; delegate joins to a group first.", confirm=True)
_add("4.4", "Enable the Active Directory Recycle Bin",
     ["Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet "
      "-Target (Get-ADForest).Name -Confirm:$false"],
     [_ok("@((Get-ADOptionalFeature -Filter \"Name -eq 'Recycle Bin Feature'\").EnabledScopes).Count -gt 0")],
     warning="Forest-wide and permanent: the Recycle Bin cannot be disabled again. Needs Enterprise Admin rights.",
     confirm=True, irreversible=True)
_add("4.5", "Set the tombstone lifetime to 180 days",
     ["Set-ADObject ('CN=Directory Service,CN=Windows NT,CN=Services,' + (Get-ADRootDSE).configurationNamingContext) "
      "-Replace @{tombstoneLifetime = 180}"],
     [_ok("(Get-ADObject ('CN=Directory Service,CN=Windows NT,CN=Services,' + (Get-ADRootDSE).configurationNamingContext) "
          "-Properties tombstoneLifetime).tombstoneLifetime -ge 180")],
     warning="Forest-wide. Needs Enterprise Admin rights.", confirm=True)


# ── Group membership and account flags ─────────────────────────────────────

_BUILTIN_ADMIN = "(Get-ADDomain).DomainSID.Value + '-500'"


def _empty_group(name: str, keep_builtin_admin: bool) -> str:
    """Remove every member, or every member except the built-in Administrator."""
    keep = (f"if ($o.objectSid.Value -ne {_BUILTIN_ADMIN}) {{ " if keep_builtin_admin else "")
    close = "}" if keep_builtin_admin else ""
    return (f"$g = Get-ADGroup -Identity '{name}' -Properties member; "
            f"foreach ($m in @($g.member)) {{ $o = Get-ADObject -Identity $m -Properties objectSid; "
            f"{keep}Remove-ADGroupMember -Identity '{name}' -Members $m -Confirm:$false{close} }}")


def _empty_ok(name: str, keep_builtin_admin: bool) -> str:
    cond = (f"-not @((Get-ADGroup -Identity '{name}' -Properties member).member | Where-Object {{ "
            f"(Get-ADObject -Identity $_ -Properties objectSid).objectSid.Value -ne {_BUILTIN_ADMIN} }})"
            if keep_builtin_admin
            else f"-not @((Get-ADGroup -Identity '{name}' -Properties member).member)")
    return _ok(cond)


for _n, _group in (("1.1", "Schema Admins"), ("1.2", "Enterprise Admins")):
    _add(_n, f"Remove every standing member of {_group} except the built-in Administrator",
         [_empty_group(_group, True)], [_empty_ok(_group, True)],
         warning=f"The accounts lose the right {_group} carries; grant it for the duration of a change "
                 "instead of permanently.", confirm=True)

_OPERATOR_GROUPS = ("Account Operators", "Server Operators", "Print Operators", "Backup Operators")
_add("1.4", "Empty the built-in operator groups",
     [_empty_group(g, False) for g in _OPERATOR_GROUPS],
     [_ok("(" + " + ".join(f"@((Get-ADGroup -Identity '{g}' -Properties member).member)"
                           for g in _OPERATOR_GROUPS) + ").Count -eq 0")],
     warning="Members of these groups can log on to a domain controller and take it over; whatever they "
             "were doing must be delegated elsewhere first.", confirm=True)
_add("1.5", "Remove every member of DnsAdmins",
     [_empty_group("DnsAdmins", False)], [_empty_ok("DnsAdmins", False)],
     warning="DnsAdmins can load a DLL into the DNS service on a domain controller; members lose that "
             "ability.", confirm=True)
_PRIV_GROUPS = ("'Domain Admins','Enterprise Admins','Schema Admins','Administrators',"
                "'Account Operators','Server Operators','Print Operators','Backup Operators',"
                "'Key Admins','Enterprise Key Admins'")
_add("1.6", "Remove disabled and inactive accounts from the privileged groups",
     [f"$cut = (Get-Date).AddDays(-90); "
      f"foreach ($g in {_PRIV_GROUPS}) {{ "
      "$grp = Get-ADGroup -Identity $g -Properties member -ErrorAction SilentlyContinue; if (-not $grp) { continue }; "
      "foreach ($m in @($grp.member)) { $o = Get-ADObject -Identity $m -Properties objectSid -ErrorAction SilentlyContinue; "
      "if (-not $o) { continue }; $u = Get-ADUser -Identity $m -Properties LastLogonDate,Enabled -ErrorAction SilentlyContinue; "
      "if (-not $u) { continue }; "
      "if ((-not $u.Enabled) -or (-not $u.LastLogonDate) -or ($u.LastLogonDate -lt $cut)) { "
      "Remove-ADGroupMember -Identity $g -Members $m -Confirm:$false -ErrorAction SilentlyContinue } } }"],
     # The same reading the audit makes: no disabled or stale account is left in a
     # privileged group.
     [_guard(f"$cut = (Get-Date).AddDays(-90); "
             f"$bad = @(foreach ($g in {_PRIV_GROUPS}) {{ "
             "$grp = Get-ADGroup -Identity $g -Properties member -ErrorAction SilentlyContinue; "
             "if (-not $grp) { continue }; foreach ($m in @($grp.member)) { "
             "$u = Get-ADUser -Identity $m -Properties LastLogonDate,Enabled -ErrorAction SilentlyContinue; "
             "if (-not $u) { continue }; "
             "if ((-not $u.Enabled) -or (-not $u.LastLogonDate) -or ($u.LastLogonDate -lt $cut)) { $g } } }); "
             "if ($bad.Count -eq 0) { 'PASS' } else { 'FAIL' }")],
     warning="A stale or disabled account that still needs its access must be re-enabled and added "
             "back deliberately.", confirm=True, reaudit=True)
_PRIV_PW = ("Get-ADUser -LDAPFilter '(&(adminCount=1)(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
            "(!(sAMAccountName=krbtgt)))' -Properties PasswordNeverExpires")
_add("1.7", "Clear 'Password never expires' on the privileged accounts",
     [f"{_PRIV_PW} | Where-Object {{ $_.PasswordNeverExpires }} | Set-ADUser -PasswordNeverExpires $false"],
     [_ok(f"-not @({_PRIV_PW} | Where-Object {{ $_.PasswordNeverExpires }})")],
     warning="The account's password now expires under the domain policy; a service using it stops when "
             "the password is not changed.", confirm=True)
_add("2.8", "Clear 'Password never expires' on every enabled account",
     ["Get-ADUser -Filter 'PasswordNeverExpires -eq $true -and Enabled -eq $true' "
      "| Set-ADUser -PasswordNeverExpires $false"],
     [_ok("-not @(Get-ADUser -Filter 'PasswordNeverExpires -eq $true -and Enabled -eq $true')")],
     warning="A service account that relies on a non-expiring password stops when the password expires.",
     confirm=True)
_add("3.1", "Clear unconstrained delegation on the computers that carry it",
     ["Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation "
      "| Where-Object { $_.DistinguishedName -notmatch 'OU=Domain Controllers' } "
      "| Set-ADAccountControl -TrustedForDelegation $false"],
     [_ok("-not @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation "
          "| Where-Object { $_.DistinguishedName -notmatch 'OU=Domain Controllers' })")],
     warning="A service that relies on unconstrained delegation stops impersonating users; move it to "
             "constrained delegation first.", confirm=True)
_add("3.2", "Clear unconstrained delegation on the user accounts that carry it",
     ["Get-ADUser -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation "
      "| Set-ADAccountControl -TrustedForDelegation $false"],
     [_ok("-not @(Get-ADUser -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation)")],
     warning="A service that relies on unconstrained delegation stops impersonating users.", confirm=True)
_add("4.6", "Set the seventh character of dSHeuristics to 0",
     ["$dn = 'CN=Directory Service,CN=Windows NT,CN=Services,' + (Get-ADRootDSE).configurationNamingContext; "
      "$h = (Get-ADObject $dn -Properties dsHeuristics).dsHeuristics; "
      "$h = if ([string]::IsNullOrEmpty($h)) { '0000000' } else { $h.PadRight(7, '0') }; "
      "Set-ADObject $dn -Replace @{dsHeuristics = ($h.Substring(0, 6) + '0' + $h.Substring(7))}"],
     [_ok("$dn = 'CN=Directory Service,CN=Windows NT,CN=Services,' + (Get-ADRootDSE).configurationNamingContext; "
          "$h = (Get-ADObject $dn -Properties dsHeuristics).dsHeuristics; "
          "[string]::IsNullOrEmpty($h) -or $h.Length -lt 7 -or $h.Substring(6, 1) -eq '0'")],
     warning="Anonymous LDAP binds stop working; an application that binds without credentials must be "
             "given one.", confirm=True)
_add("4.1", "Raise the domain functional level",
     ["Set-ADDomainMode -Identity (Get-ADDomain).DNSRoot -DomainMode Windows2016Domain"],
     [_ok("(Get-ADDomain).DomainMode -in 'Windows2016Domain','Windows2025Domain'")],
     warning="Permanent and forest-wide: the level cannot be lowered again, and every domain controller "
             "must already run Windows Server 2016 or later.", confirm=True, irreversible=True)
_add("4.2", "Raise the forest functional level",
     ["Set-ADForestMode -Identity (Get-ADForest).Name -ForestMode Windows2016Forest"],
     [_ok("(Get-ADForest).ForestMode -in 'Windows2016Forest','Windows2025Forest'")],
     warning="Permanent: the level cannot be lowered again, and every domain must already be at 2016 or "
             "later.", confirm=True, irreversible=True)

TEMPLATES.add(HardeningTemplate(
    check_id="AD-DOM-5.1", description="Disable SMBv1 on the domain controller",
    statements=["Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"],
    verify_statements=["if ((Get-SmbServerConfiguration).EnableSMB1Protocol -eq $false) { 'PASS' } else { 'FAIL' }"],
    warning="Clients that only speak SMBv1 (Windows XP / Server 2003, old NAS and printers) lose access."))
TEMPLATES.add(HardeningTemplate(
    check_id="AD-DOM-5.2", description="Enforce Netlogon secure channel protection",
    statements=[_reg_set(NETLOGON, "FullSecureChannelProtection", 1)],
    verify_statements=[_reg_ok(NETLOGON, "FullSecureChannelProtection", 1)]))
TEMPLATES.add(HardeningTemplate(
    check_id="AD-DOM-5.3", description="Enforce strong certificate binding on the KDC",
    statements=[_reg_set(KDC, "StrongCertificateBindingEnforcement", 2)],
    verify_statements=[_reg_ok(KDC, "StrongCertificateBindingEnforcement", 2)],
    warning="Certificate logons whose certificates are not strongly mapped to an account start failing.",
    parameters=[_CONFIRM]))
TEMPLATES.add(HardeningTemplate(
    check_id="AD-DOM-5.4", description="Prevent the DSRM administrator from logging on while AD DS runs",
    statements=[_reg_set(LSA, "DsrmAdminLogonBehavior", 0)],
    verify_statements=[_reg_ok(LSA, "DsrmAdminLogonBehavior", 0)]))

# ── The directory objects the audit counts ─────────────────────────────────
#
# Every control below is decided by the audit from a query over the directory,
# so the fix is a write to the same objects and is judged by re-running that
# query: the statement and the check cannot drift apart. What each one destroys
# is in its warning, and the ones with a side effect need an explicit
# confirmation, so Harden All never runs them on defaults alone.

TEMPLATES.param(ParamMeta(
    name="DOMAIN_ADMIN_KEEP", input_type="text",
    label="Accounts that stay in Domain Admins",
    description="Comma-separated sAMAccountNames of the accounts that keep Domain Admins. Every other "
                "direct member is removed.",
    required=True, placeholder="admin-a,admin-b",
    validation=r"[A-Za-z0-9_.$-]+(,[A-Za-z0-9_.$-]+)*"))

# The accounts the domain treats as privileged: adminCount is set on every
# account that has ever held a protected group, which is the set CIS means by
# "privileged", and krbtgt is handled by its own control.
_PRIV_ACCOUNTS = ("Get-ADUser -LDAPFilter '(&(adminCount=1)"
                  "(!(userAccountControl:1.2.840.113556.1.4.803:=2))(!(sAMAccountName=krbtgt)))'")

_add("1.3", "Remove every direct member of Domain Admins the operator does not keep",
     ["$keep = @('{DOMAIN_ADMIN_KEEP}' -split ','); $g = Get-ADGroup -Identity 'Domain Admins' -Properties member; "
      "foreach ($m in @($g.member)) { $o = Get-ADObject -Identity $m -Properties sAMAccountName "
      "-ErrorAction SilentlyContinue; if ($o -and ($keep -notcontains $o.sAMAccountName)) { "
      "Remove-ADGroupMember -Identity 'Domain Admins' -Members $m -Confirm:$false } }"],
     [], params=["DOMAIN_ADMIN_KEEP"], confirm=True, reaudit=True,
     warning="Every account not named loses Domain Admins at once. Delegate what it did to a group holding only "
             "the rights the job needs first. A group nested inside Domain Admins is not changed here.")
_add("1.8", "Rotate the password of every privileged account older than a year",
     [f"{_PRIV_ACCOUNTS} -Properties pwdLastSet | Where-Object {{ "
      "([DateTime]::FromFileTime([int64]$_.pwdLastSet)) -lt (Get-Date).AddDays(-365) } | "
      "ForEach-Object { $b = New-Object byte[] 32; "
      "[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); "
      "$p = ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aA1!') -AsPlainText -Force; "
      "Set-ADAccountPassword -Identity $_.DistinguishedName -Reset -NewPassword $p }"],
     [], confirm=True, reaudit=True,
     warning="Each of these accounts loses its current password immediately and has to be given the new one "
             "out of band; the password is never shown here or recorded. An account also used as a service "
             "stops until that service is updated.")
_add("1.10", "Add every privileged user account to Protected Users",
     ["$g = Get-ADGroup -Identity 'Protected Users' -Properties member -ErrorAction SilentlyContinue; "
      "if (-not $g) { throw 'The Protected Users group does not exist: the domain functional level is below "
      "Windows Server 2012 R2.' }; $sid = (Get-ADDomain).DomainSID.Value; "
      f"{_PRIV_ACCOUNTS} -Properties memberOf | "
      "Where-Object { $_.SID.Value -ne ($sid + '-500') -and $_.memberOf -notcontains $g.DistinguishedName } | "
      "ForEach-Object { Add-ADGroupMember -Identity $g -Members $_ }"],
     [], confirm=True, reaudit=True,
     warning="Protected Users refuses NTLM, Digest and CredSSP for these accounts and drops RC4 and DES from "
             "their Kerberos tickets. An account that signs in to a legacy system, or one that is used for "
             "delegation, stops working there; test each account's logon before adding it.")
_add("1.12", "Remove the service principal names from the privileged accounts",
     [f"{_PRIV_ACCOUNTS} -Properties servicePrincipalName | Where-Object {{ $_.servicePrincipalName }} | "
      "Set-ADUser -Clear servicePrincipalName"],
     [], confirm=True, reaudit=True,
     warning="Every service registered on these accounts stops authenticating. Move each one to a group "
             "Managed Service Account and register the SPN there first.")
_add("2.6", "Remove the service principal names from user accounts",
     ["Get-ADUser -LDAPFilter '(&(objectCategory=person)(objectClass=user)"
      "(!(userAccountControl:1.2.840.113556.1.4.803:=2))(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))' "
      "-Properties servicePrincipalName | Where-Object { $_.servicePrincipalName } | "
      "Set-ADUser -Clear servicePrincipalName"],
     [], confirm=True, reaudit=True,
     warning="Every service registered on a user account stops Kerberos authentication. Move each one to a "
             "group Managed Service Account, register the SPN there and confirm the service works before "
             "running this.")
_add("2.9", "Disable the enabled user accounts unused for 90 days",
     ["$cut = (Get-Date).AddDays(-90); "
      "Get-ADUser -Filter { Enabled -eq $true } -Properties lastLogonTimestamp,whenCreated | "
      "Where-Object { if ($_.lastLogonTimestamp) { $_.lastLogonTimestamp -lt $cut } "
      "else { $_.whenCreated -lt $cut } } | Disable-ADAccount"],
     [], confirm=True, reaudit=True,
     warning="Reversible with Enable-ADAccount, but an account used less often than every 90 days (a quarterly "
             "job, a break-glass account) is disabled too. Read the audit's list before confirming.")
_add("2.10", "Disable the enabled computer accounts unused for 90 days",
     ["$cut = (Get-Date).AddDays(-90); "
      "Get-ADComputer -Filter { Enabled -eq $true } -Properties lastLogonTimestamp,whenCreated | "
      "Where-Object { $_.DistinguishedName -notmatch 'OU=Domain Controllers' -and "
      "($(if ($_.lastLogonTimestamp) { $_.lastLogonTimestamp -lt $cut } else { $_.whenCreated -lt $cut })) } | "
      "Disable-ADAccount"],
     [], confirm=True, reaudit=True,
     warning="A machine switched off for a quarter loses its domain trust and needs Enable-ADAccount, or a "
             "rejoin, when it comes back.")
_add("3.3", "Clear protocol transition from the accounts trusted for it",
     ["Get-ADObject -LDAPFilter '(&(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
      "(userAccountControl:1.2.840.113556.1.4.803:=16777216))' | "
      "ForEach-Object { Set-ADAccountControl -Identity $_ -TrustedToAuthForDelegation $false }"],
     [], confirm=True, reaudit=True,
     warning="An application that delegates a logon it received without Kerberos (a web front end using "
             "S4U2Self) stops impersonating users. Constrained delegation that stays inside Kerberos keeps "
             "working.")
_add("4.7", "Extend the schema for Windows LAPS",
     ["if (-not (Get-Command Update-LapsADSchema -ErrorAction SilentlyContinue)) { throw 'The Windows LAPS "
      "PowerShell module is not installed on this domain controller.' }; Update-LapsADSchema -Confirm:$false"],
     [_guard("$s = (Get-ADRootDSE).schemaNamingContext; "
             "if (@(Get-ADObject -SearchBase $s "
             "-LDAPFilter '(lDAPDisplayName=msLAPS-PasswordExpirationTime)').Count -gt 0) "
             "{ 'PASS' } else { 'FAIL' }")],
     confirm=True, irreversible=True,
     warning="A schema extension cannot be undone and replicates to every domain controller in the forest. "
             "Needs Schema Admin rights, and every domain controller must replicate before the LAPS policy "
             "can be applied.")
_add("4.9", "Remove the stored password from the Group Policy Preferences files in SYSVOL",
     ["$dom = (Get-ADDomain).DNSRoot; "
      "$base = Join-Path (Get-SmbShare -Name SYSVOL).Path ($dom + '\\Policies'); "
      "$files = @(Get-ChildItem -Path $base -Recurse -File -ErrorAction SilentlyContinue "
      "-Include Groups.xml,Services.xml,ScheduledTasks.xml,DataSources.xml,Printers.xml,Drives.xml | "
      "Select-String -Pattern 'cpassword=\"[^\"]+\"' -List | ForEach-Object { $_.Path }); "
      "foreach ($f in $files) { $x = [xml](Get-Content -LiteralPath $f -Raw); "
      "$n = @($x.SelectNodes('//*[@cpassword]')); "
      "if ($n.Count -gt 0) { foreach ($i in $n) { $i.RemoveAttribute('cpassword') }; $x.Save($f) } }"],
     [], confirm=True, reaudit=True,
     warning="This removes the credential from the policy, not from history: cpassword decrypts with a "
             "published key, so anyone who could read SYSVOL already knows that password. Change it as well, "
             "and set the local account password again on the machines that relied on the preference item.")
_add("4.10", "Turn on SID filtering for every external trust",
     ["$d = (Get-ADDomain).DNSRoot; "
      "@(Get-ADTrust -Filter * | Where-Object { -not $_.IntraForest -and -not $_.ForestTransitive "
      "-and -not $_.SIDFilteringQuarantined }) | "
      "ForEach-Object { netdom trust $d /domain:$($_.Name) /quarantine:yes }"],
     [], confirm=True, reaudit=True,
     warning="SIDs from the trusted domain that fall outside its own domain SID are dropped; an application "
             "that authorises a migrated SID across that trust stops working.")
_add("4.11", "Stop forest trusts from forwarding TGTs",
     ["$d = (Get-ADDomain).DNSRoot; "
      "@(Get-ADTrust -Filter * | Where-Object { $_.ForestTransitive -and $_.TGTDelegation }) | "
      "ForEach-Object { netdom trust $d /domain:$($_.Name) /EnableTGTDelegation:No }"],
     [], confirm=True, reaudit=True,
     warning="A resource in the trusted forest that relies on the forwarded TGT (resource-based constrained "
             "delegation across the trust) stops impersonating users.")

# What no statement can decide: a version to replace, and a coverage the
# directory only reaches after every machine has refreshed policy and rotated.
_MANUAL = {
    "2.11": "Upgrade or retire computers on unsupported Windows.",
    "4.3": "Replace domain controllers older than Windows Server 2016.",
    "4.8": "Apply the Windows LAPS policy to every computer OU; coverage is what the machines report back, "
           "not a value written here.",
}
for _n, _desc in _MANUAL.items():
    TEMPLATES.manual(f"AD-DOM-{_n}", _desc)

# The CIS controls this module fixes with a registry value of its own instead of
# the Windows module's template. On a domain controller the audit reads the local
# registry, and these are the values it reads there, so the wording differs from
# the member-server template by design.
AD_SPECIFIC_FIXES = frozenset({
    "AD-CIS-2.3.5.1", "AD-CIS-2.3.5.2", "AD-CIS-2.3.7.9", "AD-CIS-2.3.10.6",
    "AD-CIS-2.3.10.8", "AD-CIS-2.3.10.9", "AD-CIS-2.3.10.12", "AD-CIS-18.9.19.5",
    "AD-CIS-5.1",
})
# These replace the member-server template from the Windows module on purpose, so
# the registry check that looks for a fix replaced by a later registration knows.
TEMPLATES.declared_replacements = set(AD_SPECIFIC_FIXES)


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "AD-DOM-2.11":
        "which computers run which Windows version is inventory the domain reports, not a value to write",
    "AD-DOM-4.3":
        "the Windows release of each domain controller: replacing or upgrading one is a migration",
    "AD-DOM-4.8":
        "LAPS coverage is what the machines report back after the policy reaches them; the product cannot make a machine report",
}
