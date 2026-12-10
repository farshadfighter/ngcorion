"""
Windows DHCP Server remediation. Server and scope settings are changed with
the DhcpServer cmdlets and read back. Authorising the server in AD starts it
leasing to the domain, so it needs a confirmation. Fixes that need a secret
or a design decision (DNS update account, failover partner and shared
secret, scope sizes, group membership) stay manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from .rules import MAX_LEASE_DAYS

TEMPLATES = TemplateSet()
TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))

_I = "Import-Module DhcpServer; "


def _ok(cond: str) -> str:
    return _I + f"if ({cond}) {{ 'PASS' }} else {{ 'FAIL' }}"


def _add(rid, description, statement, verify, warning=None, confirm=False, params=(), reaudit=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"DHCP-{rid}", description=description, statements=[_I + statement],
        verify_statements=[_ok(verify)] if verify else [],
        parameters=list(params) + (["CONFIRM"] if confirm else []), warning=warning,
        verify_by_reaudit=reaudit))


_add("AU-1", "Authorise this DHCP server in Active Directory", "Add-DhcpServerInDC",
     "(Get-DhcpServerSetting).IsAuthorized",
     warning="The server starts leasing addresses on every network it is bound to. Needs Enterprise Admin rights.",
     confirm=True)
_add("DN-2", "Enable DNS name protection on the server", "Set-DhcpServerv4DnsSetting -NameProtection $true",
     "(Get-DhcpServerv4DnsSetting).NameProtection",
     warning="A client can no longer register a name another client already holds in DNS.")
_add("DN-3", "Enable DNS name protection on every scope",
     "Get-DhcpServerv4Scope | ForEach-Object { Set-DhcpServerv4DnsSetting -ScopeId $_.ScopeId -NameProtection $true }",
     "-not @(Get-DhcpServerv4Scope | Where-Object { -not (Get-DhcpServerv4DnsSetting -ScopeId $_.ScopeId).NameProtection })",
     warning="A client can no longer register a name another client already holds in DNS.")
_add("DN-4", "Remove DNS records when leases expire", "Set-DhcpServerv4DnsSetting -DeleteDnsRRonLeaseExpiry $true",
     "(Get-DhcpServerv4DnsSetting).DeleteDnsRROnLeaseExpiry")
_add("LG-1", "Enable DHCP audit logging", "Set-DhcpServerAuditLog -Enable $true", "(Get-DhcpServerAuditLog).Enable")
_add("LG-2", "Back up the DHCP database every 60 minutes", "Set-DhcpServerDatabase -BackupInterval 60",
     "$b = (Get-DhcpServerDatabase).BackupInterval; $m = if ($b -is [TimeSpan]) { $b.TotalMinutes } else { $b }; $m -gt 0 -and $m -le 60")
_add("AV-5", "Enable conflict detection (one ping before leasing)", "Set-DhcpServerSetting -ConflictDetectionAttempts 1",
     "(Get-DhcpServerSetting).ConflictDetectionAttempts -ge 1",
     warning="Each new lease waits for one ping (about half a second).")
TEMPLATES.add(HardeningTemplate(
    check_id="DHCP-AV-6", description="Start the DHCP Server service and set it to start automatically",
    statements=["Set-Service -Name DHCPServer -StartupType Automatic; Start-Service -Name DHCPServer"],
    verify_statements=["$s = Get-Service DHCPServer; if ($s.Status -eq 'Running' -and [string]$s.StartType -eq 'Automatic') { 'PASS' } else { 'FAIL' }"]))

TEMPLATES.param(ParamMeta(
    name="DNS_UPDATE_USER", input_type="text", label="DNS update account",
    description="A dedicated, unprivileged domain account the server uses to register names, as "
                "DOMAIN\\account. It needs no rights beyond owning the records it creates.",
    required=True, quoted=True, validation=r"[A-Za-z0-9._-]{1,64}\\[A-Za-z0-9._$-]{1,64}", placeholder="CONTOSO\\svc-dhcp"))
TEMPLATES.param(ParamMeta(
    name="DNS_UPDATE_PASSWORD", input_type="password", label="DNS update account password",
    description="The password of that account. It is never shown again after the run.",
    required=True, quoted=True, validation=r"[^'\x00-\x1f\"]{8,128}"))
TEMPLATES.param(ParamMeta(
    name="FAILOVER_PARTNER", input_type="text", label="Failover partner",
    description="The other DHCP server in the relationship, by name or address.",
    required=True, validation=r"[A-Za-z0-9._-]{1,64}", placeholder="dhcp2.corp.example"))
TEMPLATES.param(ParamMeta(
    name="FAILOVER_NAME", input_type="text", label="Failover relationship name",
    description="The name of the relationship, as the partner knows it.",
    required=True, validation=r"[A-Za-z0-9 ._-]{1,64}", placeholder="dhcp1-dhcp2"))
TEMPLATES.param(ParamMeta(
    name="FAILOVER_SECRET", input_type="password", label="Failover shared secret",
    description="The secret the two servers authenticate their messages with. It must be set to the same "
                "value on the partner. It is never shown again after the run.",
    required=True, quoted=True, validation=r"[^'\x00-\x1f\"]{8,128}"))


def _drop_broad(group: str) -> str:
    """Remove every member whose bare name is one of the broad principals, from
    the local group or, on a domain controller, the domain local group the role
    creates. The audit reads the same two sources, so this removes exactly what
    it counts."""
    return (
        f"$g = '{group}'; "
        "$broad = 'everyone','authenticated users','domain users','users','interactive'; "
        "$members = @(try { Get-LocalGroupMember -Group $g -ErrorAction Stop } "
        "catch { Import-Module ActiveDirectory -ErrorAction Stop; Get-ADGroupMember -Identity $g }); "
        "foreach ($m in $members) { $n = [string]$m.Name; if (-not $n) { $n = [string]$m.SamAccountName }; "
        "$short = $n.Substring($n.LastIndexOf('\\') + 1).ToLower(); "
        "if ($broad -contains $short) { "
        "try { Remove-LocalGroupMember -Group $g -Member $n -ErrorAction Stop } "
        "catch { Remove-ADGroupMember -Identity $g -Members $m -Confirm:$false } } }"
    )


_add("AC-1", "Remove the broad groups from DHCP Administrators", _drop_broad("DHCP Administrators"), "",
     confirm=True, reaudit=True,
     warning="Everyone, Authenticated Users, Domain Users and INTERACTIVE lose the right to administer this "
             "DHCP server; whatever relied on that access has to be granted to a named group instead.")
_add("AC-2", "Remove the broad groups from DHCP Users", _drop_broad("DHCP Users"), "",
     confirm=True, reaudit=True,
     warning="Everyone, Authenticated Users, Domain Users and INTERACTIVE lose read access to the leases and "
             "scopes; whatever relied on it has to be granted to a named group instead.")
_add("AV-1", "Put the scopes in a failover relationship with the partner the operator names",
     "Add-DhcpServerv4Failover -ComputerName $env:COMPUTERNAME -PartnerServer '{FAILOVER_PARTNER}' "
     "-Name '{FAILOVER_NAME}' -SharedSecret '{FAILOVER_SECRET}' -Force",
     "", params=["FAILOVER_PARTNER", "FAILOVER_NAME", "FAILOVER_SECRET"], confirm=True, reaudit=True,
     warning="The partner must hold the same scopes and be reachable now: the relationship is created on both "
             "servers at once. Leases start replicating, and a partner that does not answer leaves the "
             "relationship in a broken state that has to be removed by hand.")
_add("AV-2", "Authenticate the failover relationships that have no shared secret",
     "Get-DhcpServerv4Failover | Where-Object { -not $_.EnableAuth } | "
     "ForEach-Object { Set-DhcpServerv4Failover -Name $_.Name -SharedSecret '{FAILOVER_SECRET}' }",
     "", params=["FAILOVER_SECRET"], confirm=True, reaudit=True,
     warning="The same secret has to be set on the partner, or replication between the two servers stops until "
             "it is.")
_add("DN-1", "Register DNS records with the dedicated account the operator names",
     "$p = ConvertTo-SecureString '{DNS_UPDATE_PASSWORD}' -AsPlainText -Force; "
     "$c = New-Object System.Management.Automation.PSCredential('{DNS_UPDATE_USER}', $p); "
     "Set-DhcpServerDnsCredential -Credential $c",
     "", params=["DNS_UPDATE_USER", "DNS_UPDATE_PASSWORD"], confirm=True, reaudit=True,
     warning="Records the server registered with its computer account stay owned by that account until they "
             "expire; the new account can only change records it created.")

# A nearly exhausted scope is enlarged to the end address the operator names.
# The address has to be inside the scope's own subnet: the cmdlet refuses one
# that is not, and the run then reports the refusal instead of a change.
TEMPLATES.param(ParamMeta(
    name="SCOPE_ID", input_type="text", label="Scope to enlarge",
    description="The address that identifies the scope, as Get-DhcpServerv4Scope prints its ScopeId.",
    required=True, validation=r"\d{1,3}(\.\d{1,3}){3}", placeholder="10.0.10.0"))
TEMPLATES.param(ParamMeta(
    name="END_RANGE", input_type="text", label="New last address",
    description="The new last address of that scope. It must lie in the scope's subnet and outside any "
                "exclusion range, or the server refuses it.",
    required=True, validation=r"\d{1,3}(\.\d{1,3}){3}", placeholder="10.0.10.200"))

_add("AV-3", "Enlarge the scope the operator names to the last address given",
     "Set-DhcpServerv4Scope -ScopeId '{SCOPE_ID}' -EndRange '{END_RANGE}'",
     "", params=["SCOPE_ID", "END_RANGE"], confirm=True, reaudit=True,
     warning="Every address between the old and the new end starts being leased at once, so this is only "
             "safe when that part of the subnet is free. A scope that sits inside a failover relationship "
             "has to be changed on the partner too, or the two servers hand out overlapping ranges.")

for _rid, _desc in {
    "AC-3": "Move the DHCP role off the domain controller; removing a role needs a restart and a decision about "
            "where the scopes go.",
    "AC-4": "Move the DHCP role to Windows Server 2016 or later.",
}.items():
    TEMPLATES.manual(f"DHCP-{_rid}", _desc)
for _n in range(1, 6):
    TEMPLATES.manual(f"DHCP-PR-{_n}", "Procedural requirement: verify and document it; nothing to change on the server.")

# A lease longer than the benchmark allows is shortened on every scope that has
# one; a scope already inside the limit is left alone.
_add("AV-4", f"Shorten every scope lease to {MAX_LEASE_DAYS} days or less",
     f"$limit = New-TimeSpan -Days {MAX_LEASE_DAYS}; "
     "Get-DhcpServerv4Scope | Where-Object { $_.LeaseDuration -gt $limit } | "
     "ForEach-Object { Set-DhcpServerv4Scope -ScopeId $_.ScopeId -LeaseDuration $limit }",
     f"$limit = New-TimeSpan -Days {MAX_LEASE_DAYS}; "
     "-not @(Get-DhcpServerv4Scope | Where-Object { $_.LeaseDuration -gt $limit })",
     warning="A device that is away longer than the new lease loses its address and may get a "
             "different one when it returns.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "DHCP-AC-3":
        "whether the DHCP role runs on a domain controller is how the server was deployed",
    "DHCP-AC-4":
        "the Windows release of the server: an upgrade, not a setting",
}
