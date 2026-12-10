"""
Windows DNS Server remediation.

Server-wide settings are changed with the DnsServer cmdlets and verified by
reading them back. Zone-wide fixes act on every zone that fails the check,
and those with side effects for clients (zone transfers, dynamic updates,
DNSSEC signing, the socket pool restart) need an explicit confirmation.
Host and procedural items (static addressing, file permissions, roles, key
handling) stay manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from .collect import DNS_PARAMS

TEMPLATES = TemplateSet()
_CONFIRM = "CONFIRM"
TEMPLATES.param(ParamMeta(
    name=_CONFIRM, input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))

_I = "Import-Module DnsServer; "
_PRIMARY = ("Get-DnsServerZone | Where-Object { $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated "
            "-and $_.ZoneName -ne 'TrustAnchors' }")


def _ok(cond: str) -> str:
    return _I + f"if ({cond}) {{ 'PASS' }} else {{ 'FAIL' }}"


def _add(rid, description, statements, verify, warning=None, confirm=False, restart=False,
         params=(), reaudit=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"DNS-{rid}", description=description, statements=[_I + s for s in statements],
        verify_statements=verify, parameters=list(params) + ([_CONFIRM] if confirm else []),
        warning=warning, requires_restart=restart, verify_by_reaudit=reaudit))


_add("AC-1", "Restrict zone transfers (none for AD-integrated zones, name servers only otherwise)",
     [f"{_PRIMARY} | Where-Object {{ $_.SecureSecondaries -eq 'TransferAnyServer' }} | ForEach-Object {{ "
      "if ($_.IsDsIntegrated) { Set-DnsServerPrimaryZone -Name $_.ZoneName -SecureSecondaries NoTransfer } "
      "else { Set-DnsServerPrimaryZone -Name $_.ZoneName -SecureSecondaries TransferToZoneNameServer } }"],
     [_ok(f"-not @({_PRIMARY} | Where-Object {{ $_.SecureSecondaries -eq 'TransferAnyServer' }})")],
     warning="Secondary servers that are not listed as name servers of a zone stop receiving its transfers.",
     confirm=True)
_add("AC-2", "Allow only secure dynamic updates",
     [f"{_PRIMARY} | Where-Object {{ $_.DynamicUpdate -eq 'NonsecureAndSecure' }} | ForEach-Object {{ "
      "if ($_.IsDsIntegrated) { Set-DnsServerPrimaryZone -Name $_.ZoneName -DynamicUpdate Secure } "
      "else { Set-DnsServerPrimaryZone -Name $_.ZoneName -DynamicUpdate None } }"],
     [_ok(f"-not @({_PRIMARY} | Where-Object {{ $_.DynamicUpdate -eq 'NonsecureAndSecure' }})")],
     warning="Clients and DHCP servers that register without domain credentials can no longer update their records.",
     confirm=True)
TEMPLATES.add(HardeningTemplate(
    check_id="DNS-AU-1", description="Enable the DNS Server audit event log",
    statements=["wevtutil sl Microsoft-Windows-DNSServer/Audit /e:true"],
    verify_statements=["if ((Get-WinEvent -ListLog 'Microsoft-Windows-DNSServer/Audit').IsEnabled) { 'PASS' } else { 'FAIL' }"]))
TEMPLATES.add(HardeningTemplate(
    check_id="DNS-AU-2", description="Set the DNS Server event log to 32 MB",
    statements=["wevtutil sl \"DNS Server\" /ms:33554432"],
    verify_statements=["if ((Get-WinEvent -ListLog 'DNS Server').MaximumSizeInBytes -ge 33554432) { 'PASS' } else { 'FAIL' }"]))
_add("AU-3", "Log errors, warnings and informational events",
     ["Set-DnsServerDiagnostics -EventLogLevel 4"],
     [_ok("(Get-DnsServerDiagnostics).EventLogLevel -eq 4")])
_add("CM-2", "Stop using root hints when forwarding",
     ["Set-DnsServerForwarder -UseRootHint $false"],
     [_ok("-not (Get-DnsServerForwarder).UseRootHint")],
     warning="If every forwarder is down, names outside your zones stop resolving instead of falling back to the root servers.")
_add("CM-4", "Raise the DNS socket pool to 10000 ports",
     [f"if (-not (Test-Path -LiteralPath '{DNS_PARAMS}')) {{ New-Item -Path '{DNS_PARAMS}' -Force | Out-Null }}; "
      f"Set-ItemProperty -LiteralPath '{DNS_PARAMS}' -Name SocketPoolSize -Value 10000 -Type DWord -Force; "
      "Restart-Service DNS"],
     [f"if ((Get-ItemProperty -LiteralPath '{DNS_PARAMS}' -Name SocketPoolSize).SocketPoolSize -ge 2500) {{ 'PASS' }} else {{ 'FAIL' }}"],
     warning="Restarts the DNS Server service: name resolution from this server pauses for a few seconds.",
     confirm=True)
_add("CM-5", "Set DNS cache locking to 100%", ["Set-DnsServerCache -LockingPercent 100"],
     [_ok("(Get-DnsServerCache).LockingPercent -eq 100")])
_add("CM-6", "Enable cache pollution protection", ["Set-DnsServerCache -EnablePollutionProtection $true"],
     [_ok("(Get-DnsServerCache).EnablePollutionProtection")])
_add("CM-7", "Enable the global query block list with wpad and isatap",
     ["$l = @(@((Get-DnsServerGlobalQueryBlockList).List) + 'wpad', 'isatap' | Where-Object { $_ } | Select-Object -Unique); "
      "Set-DnsServerGlobalQueryBlockList -Enable $true -List $l"],
     [_ok("$g = Get-DnsServerGlobalQueryBlockList; $g.Enable -and ($g.List -contains 'wpad') -and ($g.List -contains 'isatap')")],
     warning="Clients that find their web proxy through a 'wpad' DNS name stop finding it.")
_add("CM-8", "Enable response rate limiting", ["Set-DnsServerResponseRateLimiting -Mode Enable -Force"],
     [_ok("[string](Get-DnsServerResponseRateLimiting).Mode -eq 'Enable'")],
     warning="Clients sending very high query rates (some load testers, misconfigured resolvers) get truncated or dropped answers.")
_add("CM-9", "Return only secure responses from recursion", ["Set-DnsServerRecursion -SecureResponse $true"],
     [_ok("(Get-DnsServerRecursion).SecureResponse")])
_add("CM-10", "Limit cached records to one day", ["Set-DnsServerCache -MaxTtl 1.00:00:00"],
     [_ok("(Get-DnsServerCache).MaxTtl.TotalSeconds -le 86400")])
TEMPLATES.add(HardeningTemplate(
    check_id="DNS-CM-13", description="Start the DNS Server service and set it to start automatically",
    statements=["Set-Service -Name DNS -StartupType Automatic; Start-Service -Name DNS"],
    verify_statements=["$s = Get-Service DNS; if ($s.Status -eq 'Running' -and [string]$s.StartType -eq 'Automatic') { 'PASS' } else { 'FAIL' }"]))
_add("SC-1", "Sign every unsigned primary forward zone with the default DNSSEC parameters (NSEC3, RSA/SHA-256)",
     [f"{_PRIMARY} | Where-Object {{ -not $_.IsReverseLookupZone -and -not $_.IsSigned }} | "
      "ForEach-Object { Invoke-DnsServerZoneSign -ZoneName $_.ZoneName -SignWithDefault -Force }"],
     [_ok(f"-not @({_PRIMARY} | Where-Object {{ -not $_.IsReverseLookupZone -and -not $_.IsSigned }})")],
     warning=("Run it on the zone's key master. Delegated zones need their new DS records added at the parent, "
              "and validating resolvers reject the zone if keys are later lost or rolled incorrectly."),
     confirm=True)
TEMPLATES.add(HardeningTemplate(
    check_id="DNS-SC-5", description="Make the DNS server return DNSSEC records",
    statements=["dnscmd /config /enablednssec 1"],
    verify_statements=["Import-Module DnsServer; if ((Get-DnsServerSetting -All).EnableDnsSec) { 'PASS' } else { 'FAIL' }"]))

# ── The items the operator supplies a value for ────────────────────────────

TEMPLATES.param(ParamMeta(
    name="INTERFACE_ALIAS", input_type="text", label="Network interface",
    description="The interface whose DHCP-assigned address is replaced. Its alias as Get-NetIPInterface "
                "prints it, for example 'Ethernet'.",
    required=True, validation=r"[A-Za-z0-9 ._()#-]{1,64}", placeholder="Ethernet"))
TEMPLATES.param(ParamMeta(
    name="STATIC_ADDRESS", input_type="text", label="Static address",
    description="The address and prefix length to assign, for example 10.0.0.10/24. Use the address the "
                "server has now to keep the session alive.",
    required=True, validation=r"\d{1,3}(\.\d{1,3}){3}/\d{1,2}", placeholder="10.0.0.10/24"))
TEMPLATES.param(ParamMeta(
    name="GATEWAY", input_type="text", label="Default gateway",
    description="The gateway for that interface, for example 10.0.0.1.",
    required=True, validation=r"\d{1,3}(\.\d{1,3}){3}", placeholder="10.0.0.1"))
TEMPLATES.param(ParamMeta(
    name="SECOND_FORWARDER", input_type="text", label="Second forwarder",
    description="The address of the second DNS server this one forwards to.",
    required=True, validation=r"\d{1,3}(\.\d{1,3}){3}", placeholder="10.0.0.53"))

_add("AC-3", "Take write access to the DNS folder away from every other principal",
     ["$p = Join-Path $env:SystemRoot 'System32\\dns'; $acl = Get-Acl -LiteralPath $p; "
      "$keep = 'NT AUTHORITY\\SYSTEM','BUILTIN\\Administrators','NT SERVICE\\TrustedInstaller',"
      "'CREATOR OWNER','NT SERVICE\\DNS'; "
      "$bad = 'FullControl','Modify','Write','CreateFiles','AppendData','WriteData','ChangePermissions',"
      "'TakeOwnership','Delete'; "
      "foreach ($a in @($acl.Access)) { if ($a.AccessControlType -ne 'Allow') { continue }; "
      "$id = [string]$a.IdentityReference; "
      "if (($keep -contains $id) -or ($id -like '*\\DnsAdmins')) { continue }; "
      "$r = [string]$a.FileSystemRights; "
      "if (@($bad | Where-Object { $r -like \"*$_*\" }).Count -gt 0) { $acl.RemoveAccessRule($a) | Out-Null } }; "
      "Set-Acl -LiteralPath $p -AclObject $acl"],
     [], confirm=True, reaudit=True,
     warning="Only the explicit entries on that folder are removed; a grant inherited from a parent folder has "
             "to be changed where it is defined, and the verification says so if it is still there.")
_add("CM-1", "Give the interface the operator names a static address and turn DHCP off",
     ["$c = '{STATIC_ADDRESS}' -split '/'; "
      "New-NetIPAddress -InterfaceAlias '{INTERFACE_ALIAS}' -IPAddress $c[0] -PrefixLength ([int]$c[1]) "
      "-DefaultGateway '{GATEWAY}' -ErrorAction SilentlyContinue | Out-Null; "
      "Set-NetIPInterface -InterfaceAlias '{INTERFACE_ALIAS}' -Dhcp Disabled"],
     [], params=["INTERFACE_ALIAS", "STATIC_ADDRESS", "GATEWAY"], confirm=True, reaudit=True,
     warning="The address is replaced at once. An address other than the one the server holds now ends this "
             "session and the server is only reachable at the new one. Have console or out-of-band access "
             "before running it.")
_add("CM-3", "Add the second forwarder the operator names",
     ["$f = @((Get-DnsServerForwarder).IPAddress | Where-Object { $_ } | "
      "ForEach-Object { $_.IPAddressToString }); "
      "if ($f.Count -gt 0) { Set-DnsServerForwarder -IPAddress (@($f) + '{SECOND_FORWARDER}' | Select-Object -Unique) }"],
     [], params=["SECOND_FORWARDER"], reaudit=True,
     warning="This server now sends every name it cannot answer to the new address as well as the ones it "
             "already used; a resolver that logs its clients sees this server's queries.")
_add("SC-2", "Re-sign the signed zones so they use NSEC3",
     [f"{_PRIMARY} | Where-Object {{ $_.IsSigned -and (Get-DnsServerDnsSecZoneSetting -ZoneName $_.ZoneName)"
      ".DenialOfExistence -ne 'NSec3' }} | ForEach-Object { $n = $_.ZoneName; "
      "Unsign-DnsServerZone -ZoneName $n -Force; "
      "Invoke-DnsServerZoneSign -ZoneName $n -SignWithDefault -NSec3 -Force }"],
     [], confirm=True, reaudit=True,
     warning="Unsigning destroys the zone's keys, so the DS record published for it at the parent becomes "
             "stale and every validating resolver rejects the zone until the new one is published. Run it on "
             "the zone's key master with the parent's registrar at hand.")
_add("SC-3", "Re-sign the zones whose keys are weaker than RSA/SHA-256",
     [f"{_PRIMARY} | Where-Object {{ $_.IsSigned }} | ForEach-Object {{ $n = $_.ZoneName; "
      "$w = @(Get-DnsServerSigningKey -ZoneName $n | Where-Object { "
      "([string]$_.CryptoAlgorithm -notmatch 'RsaSha256|RsaSha512|ECDsaP256Sha256|ECDsaP384Sha384') -or "
      "($_.KeyLength -lt $(if ([string]$_.KeyType -eq 'KeySigningKey') { 2048 } else { 1024 })) }); "
      "if ($w.Count -gt 0) { Unsign-DnsServerZone -ZoneName $n -Force; "
      "Invoke-DnsServerZoneSign -ZoneName $n -SignWithDefault -Force } }}"],
     [], confirm=True, reaudit=True,
     warning="Re-signing replaces every key of the zone, so the DS record at the parent has to be published "
             "again before validating resolvers accept the zone. Run it on the zone's key master.")

for _rid, _desc in {
    "CM-11": "Move the DNS role to Windows Server 2016 or later.",
    "CM-12": "Move unrelated roles off the DNS server; removing a role needs a restart, and which roles this "
             "server should keep is a decision about the host, not a value to write.",
    "SC-4": "Enable automated rollover on every signing key (DNSSEC properties > KSK/ZSK > Enable automatic "
            "rollover).",
}.items():
    TEMPLATES.manual(f"DNS-{_rid}", _desc)
for _n in range(1, 9):
    TEMPLATES.manual(f"DNS-PR-{_n}", "Procedural requirement: verify and document it; nothing to change on the server.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "DNS-CM-11":
        "the Windows release of the server: an upgrade, not a setting",
    "DNS-CM-12":
        "which roles a server holds is how it was deployed; removing one is a migration",
    "DNS-SC-4":
        "the rollover schedule and key lifetime of a DNSSEC zone are the zone owner's policy",
}
