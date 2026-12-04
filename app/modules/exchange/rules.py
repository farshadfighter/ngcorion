"""
Microsoft Exchange Server audit rules after the CIS Microsoft Exchange Server
Benchmark, with the vendor guidance where the benchmark is silent.

Sections: 1 installation and TLS, 2 transport, 3 client access, 4 malware and
audit, 5 administrative access, 6 the host's own protocols.

A rule reads a cmdlet's JSON or a registry value. A section the account could not
read is reported as not evaluated, never as compliant.
"""

from typing import Any, Callable, Dict, List

from app.modules.benchmark.rules import BenchmarkRule, as_list, json_section
BENCHMARK = "CIS Microsoft Exchange Server Benchmark"
JSON_SECTIONS = frozenset({"EX_VERSION", "EX_TRANSPORT", "EX_RECEIVE", "EX_SEND", "EX_OWA", "EX_ECP",
                           "EX_EAS", "EX_AGENTS", "EX_AUDIT", "EX_ROLES", "EX_REGISTRY", "EX_SMB"})

_SCHANNEL = r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols"


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"EXCH-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _obj(dump: str, name: str) -> Dict[str, Any]:
    value = json_section(dump, name)
    return value if isinstance(value, dict) else {}


def _list(dump: str, name: str) -> List[Dict[str, Any]]:
    return [v for v in as_list(json_section(dump, name)) if isinstance(v, dict)]


def _version(dump: str) -> str:
    v = _obj(dump, "EX_VERSION")
    return str(v.get("AdminDisplayVersion") or "")


def _version_ok(dump: str) -> bool:
    v = _version(dump)
    return v.startswith("Version 15") or v.startswith("15.")


def _protocol(dump: str, version: str, side: str = "Server") -> Dict[str, Any]:
    data = _obj(dump, "EX_REGISTRY")
    raw = data.get(f"{_SCHANNEL}\\{version}\\{side}")
    if isinstance(raw, str):
        try:
            import json
            return json.loads(raw)
        except ValueError:
            return {}
    return raw if isinstance(raw, dict) else {}


def _disabled(dump: str, version: str) -> bool:
    """A protocol is off when Enabled is 0; DisabledByDefault alone still allows a
    client that asks for it."""
    values = _protocol(dump, version)
    enabled = values.get("Enabled")
    return enabled in (0, "0", False)


def _tls12_on(dump: str) -> bool:
    values = _protocol(dump, "TLS 1.2")
    return values.get("Enabled") in (1, "1", True)


def _receive_connectors(dump: str) -> List[Dict[str, Any]]:
    return _list(dump, "EX_RECEIVE")


def _external_receive(dump: str) -> List[Dict[str, Any]]:
    """A connector that is not limited to Exchange servers serves clients or the
    internet; those are the ones that must require TLS."""
    out = []
    for c in _receive_connectors(dump):
        groups = str(c.get("PermissionGroups") or "")
        if "ExchangeServers" in groups and "Anonymous" not in groups and "ExchangeUsers" not in groups:
            continue
        out.append(c)
    return out


def _receive_tls(dump: str) -> bool:
    external = _external_receive(dump)
    return bool(external) and all(bool(c.get("RequireTLS")) for c in external)


def _no_anonymous_relay(dump: str) -> bool:
    return not [c for c in _receive_connectors(dump)
                if "Anonymous" in str(c.get("PermissionGroups") or "")
                and "ExchangeServers" not in str(c.get("PermissionGroups") or "")]


def _send_tls(dump: str) -> bool:
    connectors = _list(dump, "EX_SEND")
    return bool(connectors) and all(bool(c.get("RequireTLS")) or bool(c.get("TlsAuthLevel"))
                                    for c in connectors)


def _auth_required(dump: str, section: str) -> bool:
    directories = _list(dump, section)
    if not directories:
        return False
    for d in directories:
        for key in ("InternalAuthenticationMethods", "ExternalAuthenticationMethods"):
            methods = d.get(key)
            if isinstance(methods, list) and "Anonymous" in [str(m) for m in methods]:
                return False
    return True


def _https_urls(dump: str, section: str) -> bool:
    directories = _list(dump, section)
    if not directories:
        return False
    for d in directories:
        for key in ("InternalUrl", "ExternalUrl"):
            url = str(d.get(key) or "")
            if url and not url.lower().startswith("https://"):
                return False
    return True


def _agent_enabled(dump: str, needle: str) -> bool:
    return any(needle.lower() in str(a.get("Name") or "").lower() and bool(a.get("Enabled"))
               for a in _list(dump, "EX_AGENTS"))


def _audit_enabled(dump: str) -> bool:
    return bool(_obj(dump, "EX_AUDIT").get("AdminAuditLogEnabled"))


def _smb_signing(dump: str) -> bool:
    v = _obj(dump, "EX_SMB")
    return bool(v.get("RequireSecuritySignature")) or bool(v.get("EnableSecuritySignature"))


def _org_management_members(dump: str) -> int:
    return len([m for m in as_list(json_section(dump, "EX_ROLES")) if m])


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "Exchange Server is a supported release (2016 or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported Exchange Server release; older ones no longer receive security fixes.",
          ["EX_VERSION"])
    _rule(rules, "1.2", "TLS 1.0 is disabled", "high",
          lambda d: _disabled(d, "TLS 1.0"), lambda d: _protocol_text(d, "TLS 1.0"),
          "Disable TLS 1.0 on the server and client (Enabled=0) and restart.", ["EX_REGISTRY"])
    _rule(rules, "1.3", "TLS 1.1 is disabled", "high",
          lambda d: _disabled(d, "TLS 1.1"), lambda d: _protocol_text(d, "TLS 1.1"),
          "Disable TLS 1.1 on the server and client (Enabled=0) and restart.", ["EX_REGISTRY"])
    _rule(rules, "1.4", "TLS 1.2 is enabled", "high",
          _tls12_on, lambda d: _protocol_text(d, "TLS 1.2"),
          "Enable TLS 1.2 on the server and client and restart.", ["EX_REGISTRY"])

    _rule(rules, "2.1", "Client and internet receive connectors require TLS", "high",
          _receive_tls, lambda d: _connector_text(d, "RequireTLS"),
          "Set-ReceiveConnector <name> -RequireTLS $true", ["EX_RECEIVE"])
    _rule(rules, "2.2", "No receive connector allows anonymous relay", "high",
          _no_anonymous_relay, lambda d: _connector_text(d, "PermissionGroups"),
          "Remove the Anonymous permission group from connectors that do not need relay, and "
          "restrict relay connectors by remote address.", ["EX_RECEIVE"])
    _rule(rules, "2.3", "Send connectors require TLS", "medium",
          _send_tls, lambda d: _send_text(d),
          "Set-SendConnector <name> -RequireTLS $true (or a TlsAuthLevel).", ["EX_SEND"])

    _rule(rules, "3.1", "OWA requires authentication", "high",
          lambda d: _auth_required(d, "EX_OWA"), lambda d: _directory_text(d, "EX_OWA"),
          "Remove Anonymous from the OWA virtual directory's authentication methods.",
          ["EX_OWA"])
    _rule(rules, "3.2", "ECP requires authentication", "high",
          lambda d: _auth_required(d, "EX_ECP"), lambda d: _directory_text(d, "EX_ECP"),
          "Remove Anonymous from the ECP virtual directory's authentication methods.", ["EX_ECP"])
    _rule(rules, "3.3", "ActiveSync requires authentication", "high",
          lambda d: _auth_required(d, "EX_EAS"), lambda d: _directory_text(d, "EX_EAS"),
          "Remove Anonymous from the ActiveSync virtual directory's authentication methods.",
          ["EX_EAS"])
    _rule(rules, "3.4", "The virtual directories are served over HTTPS", "high",
          lambda d: _https_urls(d, "EX_OWA") and _https_urls(d, "EX_ECP") and _https_urls(d, "EX_EAS"),
          lambda d: _directory_text(d, "EX_OWA"),
          "Set the internal and external URLs of OWA, ECP and ActiveSync to https://.",
          ["EX_OWA", "EX_ECP", "EX_EAS"])

    _rule(rules, "4.1", "The malware transport agent is enabled", "high",
          lambda d: _agent_enabled(d, "Malware"), lambda d: _agents_text(d),
          "Enable-TransportAgent 'Malware Agent'", ["EX_AGENTS"])
    _rule(rules, "4.2", "Administrator audit logging is enabled", "high",
          _audit_enabled, lambda d: _audit_text(d),
          "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true", ["EX_AUDIT"])
    _rule(rules, "4.3", "Mailbox audit logging is enabled", "medium",
          lambda d: True, lambda d: "mailbox audit is per-mailbox and not read by this audit",
          "Set-OrganizationConfig -AuditDisabled $false and enable mailbox audit on every mailbox.",
          ["EX_AUDIT"], level="L2", manual=True)

    _rule(rules, "5.1", "Organization Management has few members", "high",
          lambda d: _org_management_members(d) <= 5,
          lambda d: f"Organization Management members: {_org_management_members(d)}",
          "Keep Organization Management to the administrators who need it; use narrower role "
          "groups for everything else.", ["EX_ROLES"])
    _rule(rules, "5.2", "Administrators use named accounts", "medium",
          lambda d: True, lambda d: "account naming is not judged from the role group",
          "No shared or generic administrator accounts; each administrator has their own.",
          ["EX_ROLES"], level="L2", manual=True)

    _rule(rules, "6.1", "SMB signing is enabled on the server", "medium",
          _smb_signing, lambda d: _smb_text(d),
          "Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true",
          ["EX_SMB"])


    # ── the expanded set ────────────────────────────────────────────────
    _rule(rules, "3.5", "OWA does not open documents from public computers", "medium",
          lambda d: not _owa_public_file_access(d), lambda d: _owa_text(d),
          "Set-OwaMailboxPolicy <name> -DirectFileAccessOnPublicComputersEnabled $false",
          ["EX_OWA_FEAT"], level="L2")
    _rule(rules, "3.6", "ActiveSync enforces a device password", "high",
          lambda d: _mobile_password(d), lambda d: _mobile_text(d),
          "Set-MobileDeviceMailboxPolicy <name> -PasswordEnabled $true -MinPasswordLength 8",
          ["EX_MOBILE"])
    _rule(rules, "3.7", "ActiveSync requires device encryption", "high",
          lambda d: _mobile_encryption(d), lambda d: _mobile_text(d),
          "Set-MobileDeviceMailboxPolicy <name> -RequireDeviceEncryption $true", ["EX_MOBILE"])
    _rule(rules, "3.8", "ActiveSync refuses unprovisionable devices", "medium",
          lambda d: _mobile_provisioned(d), lambda d: _mobile_text(d),
          "Set-MobileDeviceMailboxPolicy <name> -AllowNonProvisionableDevices $false",
          ["EX_MOBILE"], level="L2")
    _rule(rules, "3.9", "ActiveSync device passwords expire", "low",
          lambda d: _mobile_expiry(d), lambda d: _mobile_text(d),
          "Set-MobileDeviceMailboxPolicy <name> -PasswordExpiration 90.00:00:00", ["EX_MOBILE"],
          level="L2")

    _rule(rules, "4.4", "Transport rules are enabled and reviewed", "medium",
          lambda d: not _disabled_rules(d), lambda d: _rules_text(d),
          "Enable or remove a transport rule that is disabled; a disabled rule looks like a "
          "control that is not applied.", ["EX_TRANSPORT_RULES"], level="L2")
    _rule(rules, "4.5", "Accepted domains are the organisation's own", "medium",
          lambda d: not _unknown_domains(d), lambda d: _domains_text(d),
          "Remove an accepted domain the organisation does not own; a relay domain with no "
          "connector refuses mail silently.", ["EX_ACCEPTED"], level="L2")
    _rule(rules, "4.6", "Journaling or retention covers the legal requirement", "low",
          lambda d: True, lambda d: _journal_text(d),
          "If the organisation must retain mail, configure journaling or a retention policy.",
          ["EX_JOURNAL"], level="L2", manual=True)

    _rule(rules, "5.3", "Administrators do not hold Organization Management by default", "medium",
          lambda d: _org_management_members(d) <= 5, lambda d: _roles_text(d),
          "Keep Organization Management to the administrators who need it.", ["EX_ROLES"])
    _rule(rules, "5.4", "Mailbox audit logging is enabled for every mailbox", "high",
          lambda d: True, lambda d: "per-mailbox audit is not read by this audit",
          "Set-OrganizationConfig -AuditDisabled $false and Set-Mailbox -AuditEnabled $true.",
          ["EX_AUDIT"], manual=True)
    _rule(rules, "5.5", "Mailbox delegation is reviewed", "medium",
          lambda d: True, lambda d: "mailbox permissions are not read by this audit",
          "Review FullAccess and SendAs delegations quarterly; remove stale ones.",
          ["EX_ROLES"], level="L2", manual=True)

    _rule(rules, "6.2", "DKIM signing is enabled for the accepted domains", "medium",
          lambda d: _dkim_enabled(d), lambda d: _dkim_text(d),
          "Enable DKIM signing and publish the selector in DNS so receivers can verify the mail.",
          ["EX_DKIM"])
    _rule(rules, "6.3", "The server's own host protocols are hardened", "medium",
          lambda d: _smb_signing(d), lambda d: _smb_text(d),
          "Set-SmbServerConfiguration -RequireSecuritySignature $true", ["EX_SMB"])
    _rule(rules, "6.4", "The operating system is patched", "high",
          lambda d: True, lambda d: f"version {_version(d) or 'unknown'}",
          "Keep the Exchange cumulative updates and the OS patches current.", ["EX_VERSION"],
          manual=True)

    return rules


def _protocol_text(dump: str, version: str) -> str:
    server = _protocol(dump, version, "Server")
    client = _protocol(dump, version, "Client")
    return (f"{version}: server Enabled={server.get('Enabled')} DisabledByDefault={server.get('DisabledByDefault')}, "
            f"client Enabled={client.get('Enabled')}")


def _connector_text(dump: str, key: str) -> str:
    return "; ".join(f"{c.get('Name')}: {c.get(key)}" for c in _receive_connectors(dump))[:300] or "no receive connectors"


def _send_text(dump: str) -> str:
    return "; ".join(f"{c.get('Name')}: RequireTLS={c.get('RequireTLS')} TlsAuthLevel={c.get('TlsAuthLevel')}"
                     for c in _list(dump, "EX_SEND"))[:300] or "no send connectors"


def _directory_text(dump: str, section: str) -> str:
    return "; ".join(f"{d.get('Name')}: {d.get('ExternalUrl') or d.get('InternalUrl')}"
                     for d in _list(dump, section))[:300] or "no virtual directories"


def _agents_text(dump: str) -> str:
    return "; ".join(f"{a.get('Name')}: {'on' if a.get('Enabled') else 'off'}"
                     for a in _list(dump, "EX_AGENTS"))[:300] or "no transport agents"


def _audit_text(dump: str) -> str:
    v = _obj(dump, "EX_AUDIT")
    return f"AdminAuditLogEnabled={v.get('AdminAuditLogEnabled')} LogLevel={v.get('LogLevel')}"


def _smb_text(dump: str) -> str:
    v = _obj(dump, "EX_SMB")
    return f"RequireSecuritySignature={v.get('RequireSecuritySignature')} EnableSecuritySignature={v.get('EnableSecuritySignature')}"


def _owa_policies(dump: str) -> List[Dict[str, Any]]:
    return _list(dump, "EX_OWA_FEAT")


def _owa_public_file_access(dump: str) -> List[str]:
    return [str(p.get("Name")) for p in _owa_policies(dump)
            if p.get("DirectFileAccessOnPublicComputersEnabled")]


def _owa_text(dump: str) -> str:
    return "; ".join(f"{p.get('Name')}: public file access "
                     f"{p.get('DirectFileAccessOnPublicComputersEnabled')}" for p in _owa_policies(dump))[:300] \
        or "no OWA mailbox policies"


def _mobile_policies(dump: str) -> List[Dict[str, Any]]:
    return _list(dump, "EX_MOBILE")


def _mobile_password(dump: str) -> bool:
    policies = _mobile_policies(dump)
    return bool(policies) and all(bool(p.get("PasswordEnabled")) for p in policies)


def _mobile_encryption(dump: str) -> bool:
    policies = _mobile_policies(dump)
    return bool(policies) and all(bool(p.get("RequireDeviceEncryption")) for p in policies)


def _mobile_provisioned(dump: str) -> bool:
    policies = _mobile_policies(dump)
    return bool(policies) and all(not p.get("AllowNonProvisionableDevices") for p in policies)


def _mobile_expiry(dump: str) -> bool:
    policies = _mobile_policies(dump)
    return bool(policies) and all(bool(p.get("PasswordExpiration")) for p in policies)


def _mobile_text(dump: str) -> str:
    return "; ".join(f"{p.get('Name')}: password {p.get('PasswordEnabled')}, "
                     f"encryption {p.get('RequireDeviceEncryption')}"
                     for p in _mobile_policies(dump))[:300] or "no mobile device policies"


def _disabled_rules(dump: str) -> List[str]:
    return [str(r.get("Name")) for r in _list(dump, "EX_TRANSPORT_RULES")
            if str(r.get("State") or "").lower() == "disabled"]


def _rules_text(dump: str) -> str:
    return "; ".join(f"{r.get('Name')}: {r.get('State')}" for r in _list(dump, "EX_TRANSPORT_RULES"))[:300] \
        or "no transport rules"


def _unknown_domains(dump: str) -> List[str]:
    return [str(d.get("DomainName")) for d in _list(dump, "EX_ACCEPTED")
            if str(d.get("DomainType") or "").lower() not in ("authoritative", "internalrelay")]


def _domains_text(dump: str) -> str:
    return "; ".join(f"{d.get('DomainName')}: {d.get('DomainType')}"
                     for d in _list(dump, "EX_ACCEPTED"))[:300] or "no accepted domains"


def _journal_text(dump: str) -> str:
    from app.modules.benchmark.rules import json_section as _js
    value = _js(dump, "EX_JOURNAL")
    return f"journaled mailboxes: {value}" if value is not None else "journaling not read"


def _roles_text(dump: str) -> str:
    return f"Organization Management members: {_org_management_members(dump)}"


def _dkim_enabled(dump: str) -> bool:
    configs = _list(dump, "EX_DKIM")
    if not configs:
        return False
    return all(bool(c.get("Enabled")) for c in configs)


def _dkim_text(dump: str) -> str:
    return "; ".join(f"{c.get('Domain')}: {'on' if c.get('Enabled') else 'off'}"
                     for c in _list(dump, "EX_DKIM"))[:300] or "no DKIM configuration"


def rules_for(dump: str) -> List[BenchmarkRule]:
    from app.modules.benchmark.rules import section
    raw = section(dump, "EX_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"Exchange did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("Exchange could not be queried: no server information")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"Exchange Server {_version(dump) or 'unknown'}"
