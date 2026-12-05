"""
Microsoft Exchange Server audit rules after the CIS Microsoft Exchange Server
2019 Benchmark v1.0.1 (55 controls).

Sections: 1 anti-spam and connector limits, 2 mailbox, transport and services,
3 ActiveSync device policies, 4 logging.

A rule reads a cmdlet's JSON or a registry value. A section the account could not
read is reported as not evaluated, never as compliant.
"""

import re
from typing import Any, Callable, Dict, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, as_list, json_section
BENCHMARK = "CIS Microsoft Exchange Server 2019 Benchmark v1.0.1"
JSON_SECTIONS = frozenset({"EX_VERSION", "EX_TRANSPORT", "EX_RECEIVE", "EX_SEND", "EX_OWA", "EX_ECP",
                           "EX_EAS", "EX_AGENTS", "EX_AUDIT", "EX_ROLES", "EX_REGISTRY", "EX_SMB",
                           "EX_MOBILE", "EX_OWA_FEAT", "EX_TRANSPORT_RULES", "EX_ACCEPTED", "EX_JOURNAL",
                           "EX_DKIM", "EX_SENDERID", "EX_SENDERFILTER", "EX_SENDERREP", "EX_CONTENTFILTER",
                           "EX_RECIPIENTFILTER", "EX_ATTACHMENT", "EX_MAILBOXDB", "EX_ORG",
                           "EX_REMOTEDOMAIN", "EX_RPCCLIENT", "EX_SERVICES", "EX_TSERVICE",
                           # read by the Exchange 2016 edition
                           "EX_POP", "EX_IMAP", "EX_UM", "EX_UMDIALPLAN", "EX_UMPOLICY", "EX_EXECPOLICY"})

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


def _int(value: Any) -> Optional[int]:
    """A number as JSON or text, or None."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _pickup_path(dump: str) -> str:
    """The transport service's pickup directory, or "" when it is not set."""
    values = [_obj(dump, "EX_TSERVICE")] + _list(dump, "EX_TSERVICE")
    for v in values:
        path = str(v.get("PickupDirectoryPath") or "").strip()
        if path:
            return path
    return ""


def _services(dump: str, prefix: str) -> List[Dict[str, Any]]:
    return [s for s in _list(dump, "EX_SERVICES") if str(s.get("Name") or "").lower().startswith(prefix.lower())]


def _services_disabled(dump: str, prefix: str) -> bool:
    """Every service of this family starts Disabled (both the client and the BE role)."""
    services = _services(dump, prefix)
    return len(services) >= 2 and all(str(s.get("StartType") or "") == "Disabled" for s in services)


def _services_text(dump: str, prefix: str) -> str:
    services = _services(dump, prefix)
    return "; ".join(f"{s.get('Name')}: {s.get('StartType')}" for s in services)[:300] or f"{prefix}: not installed"


def _days(value: Any) -> Optional[int]:
    """A PowerShell TimeSpan (d.hh:mm:ss) or ISO duration as whole days, or None."""
    text = str(value or "").strip()
    if not text:
        return None
    m = re.match(r"^(\d+)(?:\.\d+)?:(\d+):(\d+)$", text)
    if m:
        return int(m.group(1))
    m = re.match(r"^P(\d+)D", text, re.I)
    if m:
        return int(m.group(1))
    return None


def _minutes(value: Any) -> Optional[int]:
    """A PowerShell TimeSpan as whole minutes, or None."""
    text = str(value or "").strip()
    m = re.match(r"^(\d+)(?:\.(\d+))?:(\d+):(\d+)$", text)
    if m:
        return int(m.group(1)) * 1440 + int(m.group(2) or 0) * 60 + int(m.group(3))
    m = re.match(r"^PT(\d+)M", text, re.I)
    return int(m.group(1)) if m else None


def _bytes(value: Any) -> Optional[int]:
    """A byte count as PowerShell prints it ("25 MB (26,214,400 bytes)"), or None."""
    text = str(value or "")
    m = re.search(r"\(([\d,]+)\s*bytes\)", text)
    if m:
        return int(m.group(1).replace(",", ""))
    m = re.match(r"^([\d,]+)\s*bytes$", text.strip(), re.I)
    if m:
        return int(m.group(1).replace(",", ""))
    if text.strip().isdigit():
        return int(text.strip())
    m = re.match(r"^(\d+(?:\.\d+)?)\s*(KB|MB|GB)$", text.strip(), re.I)
    if m:
        factor = {"KB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3}[m.group(2).upper()]
        return int(float(m.group(1)) * factor)
    return None


LIMIT_25MB = 25 * 1024 * 1024


def _bool(value: Any) -> Optional[bool]:
    """A PowerShell boolean as JSON or text; None when the value is absent."""
    if isinstance(value, bool):
        return value
    text = str(value or "").strip().lower()
    if text in ("true", "$true", "1"):
        return True
    if text in ("false", "$false", "0"):
        return False
    return None


def _every(dump: str, section: str, ok) -> bool:
    """Every object of a section satisfies `ok`; a section that did not answer fails."""
    items = _list(dump, section)
    return bool(items) and all(ok(item) for item in items)


def _summary(dump: str, section: str, key: str) -> str:
    items = _list(dump, section)
    if not items:
        return f"{section}: no objects"
    return "; ".join(f"{i.get('Name') or i.get('Identity') or i.get('Server')}: {i.get(key)}"
                     for i in items)[:300]


def build_rules() -> List[BenchmarkRule]:
    """The 55 controls of the CIS Microsoft Exchange Server 2019 Benchmark v1.0.1,
    numbered as that document numbers them."""
    rules: List[BenchmarkRule] = []

    def auto(sec, title, severity, check, evidence, remediation, sections, level="L1"):
        _rule(rules, sec, title, severity, check, evidence, remediation, sections, level=level)

    def man(sec, title, severity, guidance, evidence, sections=(), level="L1"):
        _rule(rules, sec, title, severity, lambda d: False, evidence, guidance, list(sections),
              level=level, manual=True)

    def obj(key):
        return lambda d: _obj(d, key)

    # 1 Anti-spam ─────────────────────────────────────────────────────────
    auto("1.1", "Ensure 'Enable sender ID agent' is configured", "high",
         lambda d: _bool(obj("EX_SENDERID")(d).get("Enabled")) is True
         and str(obj("EX_SENDERID")(d).get("SpoofedDomainAction") or "") == "Reject",
         lambda d: f"SenderId: Enabled={obj('EX_SENDERID')(d).get('Enabled')}, "
                   f"SpoofedDomainAction={obj('EX_SENDERID')(d).get('SpoofedDomainAction')}",
         "Set-SenderIdConfig -Enabled $true -SpoofedDomainAction Reject", ["EX_SENDERID"])
    auto("1.2", "Ensure 'Configure sender filtering' is set to 'Enabled'", "high",
         lambda d: _bool(obj("EX_SENDERFILTER")(d).get("Enabled")) is True,
         lambda d: f"SenderFilter Enabled={obj('EX_SENDERFILTER')(d).get('Enabled')}",
         "Set-SenderFilterConfig -Enabled $true", ["EX_SENDERFILTER"])
    auto("1.3", "Ensure 'Sender reputation' is configured", "medium",
         lambda d: _bool(obj("EX_SENDERREP")(d).get("SenderBlockingEnabled")) is True
         and _bool(obj("EX_SENDERREP")(d).get("OpenProxyDetectionEnabled")) is True
         and (_int(obj("EX_SENDERREP")(d).get("SrlBlockThreshold")) or 99) <= 6,
         lambda d: f"SenderReputation: blocking={obj('EX_SENDERREP')(d).get('SenderBlockingEnabled')}, "
                   f"openProxy={obj('EX_SENDERREP')(d).get('OpenProxyDetectionEnabled')}, "
                   f"SrlBlockThreshold={obj('EX_SENDERREP')(d).get('SrlBlockThreshold')}",
         "Set-SenderReputationConfig -SenderBlockingEnabled $true -OpenProxyDetectionEnabled $true "
         "-SrlBlockThreshold 6", ["EX_SENDERREP"])
    auto("1.4", "Ensure 'Blank sender field' is configured", "medium",
         lambda d: str(obj("EX_SENDERFILTER")(d).get("Action") or "") == "Reject"
         and _bool(obj("EX_SENDERFILTER")(d).get("BlankSenderBlockingEnabled")) is True,
         lambda d: f"SenderFilter Action={obj('EX_SENDERFILTER')(d).get('Action')}, "
                   f"BlankSenderBlockingEnabled={obj('EX_SENDERFILTER')(d).get('BlankSenderBlockingEnabled')}",
         "Set-SenderFilterConfig -Action Reject -BlankSenderBlockingEnabled $true", ["EX_SENDERFILTER"])
    man("1.5", "Ensure 'Spam quarantine mailbox exists' is set to '<SmtpAddress>'", "medium",
        "Set-ContentFilterConfig -QuarantineMailbox <SmtpAddress> and create the mailbox.",
        lambda d: f"QuarantineMailbox={obj('EX_CONTENTFILTER')(d).get('QuarantineMailbox') or 'not set'}",
        ["EX_CONTENTFILTER"])
    auto("1.6", "Ensure 'SCL Quarantine' is 'Enabled'", "medium",
         lambda d: _bool(obj("EX_CONTENTFILTER")(d).get("SCLQuarantineEnabled")) is True
         and (_int(obj("EX_CONTENTFILTER")(d).get("SCLQuarantineThreshold")) or 99) <= 6,
         lambda d: f"SCLQuarantineEnabled={obj('EX_CONTENTFILTER')(d).get('SCLQuarantineEnabled')}, "
                   f"SCLQuarantineThreshold={obj('EX_CONTENTFILTER')(d).get('SCLQuarantineThreshold')}",
         "Set-ContentFilterConfig -SCLQuarantineEnabled $true -SCLQuarantineThreshold 6",
         ["EX_CONTENTFILTER"])
    man("1.7", "Ensure 'Nonexistent recipients' is set to 'True'", "medium",
        "Set-RecipientFilterConfig -RecipientValidationEnabled $true",
        lambda d: f"RecipientValidationEnabled={obj('EX_RECIPIENTFILTER')(d).get('RecipientValidationEnabled')}",
        ["EX_RECIPIENTFILTER"])
    auto("1.8", "Ensure 'Attachment Filtering Agent' is configured", "medium",
         lambda d: _agent_enabled(d, "Attachment Filtering")
         and bool(_list(d, "EX_ATTACHMENT")),
         lambda d: f"agent: {_agents_text(d)}; blocked entries: {len(_list(d, 'EX_ATTACHMENT'))}",
         "Enable-TransportAgent 'Attachment Filtering Agent' and add the blocked extensions with "
         "Add-AttachmentFilterEntry.", ["EX_AGENTS", "EX_ATTACHMENT"])
    auto("1.9", "Ensure 'Maximum receive size: Connector level' is set to '25'", "medium",
         lambda d: _every(d, "EX_RECEIVE", lambda c: _bytes(c.get("MaxMessageSize")) == LIMIT_25MB),
         lambda d: _summary(d, "EX_RECEIVE", "MaxMessageSize"),
         "Set-ReceiveConnector <name> -MaxMessageSize 25MB", ["EX_RECEIVE"])
    auto("1.10", "Ensure 'Transport Pickup Directory Path' is not set", "medium",
         lambda d: not _pickup_path(d), lambda d: f"PickupDirectoryPath={_pickup_path(d) or 'not set'}",
         "Set-TransportService <server> -PickupDirectoryPath $null", ["EX_TSERVICE"])
    auto("1.11", "Ensure 'Exchange recipient filter' is set to 'True'", "medium",
         lambda d: _bool(obj("EX_RECIPIENTFILTER")(d).get("Enabled")) is True,
         lambda d: f"RecipientFilter Enabled={obj('EX_RECIPIENTFILTER')(d).get('Enabled')}",
         "Set-RecipientFilterConfig -Enabled $true", ["EX_RECIPIENTFILTER"])
    auto("1.12", "Ensure 'Internet-facing receive connectors' are set to 'Tls, BasicAuth, BasicAuthRequireTLS'",
         "medium",
         lambda d: bool(_external_receive(d)) and all(
             "Tls" in str(c.get("AuthMechanism") or "") and "BasicAuth" in str(c.get("AuthMechanism") or "")
             for c in _external_receive(d)),
         lambda d: "; ".join(f"{c.get('Name')}: {c.get('AuthMechanism')}" for c in _external_receive(d))[:300]
         or "no internet-facing receive connectors",
         "Set-ReceiveConnector <name> -AuthMechanism Tls,BasicAuth,BasicAuthRequireTLS",
         ["EX_RECEIVE"])

    # 2 Mailbox, transport and services ───────────────────────────────────
    def db_ok(key, ok):
        return lambda d: _every(d, "EX_MAILBOXDB", lambda b: ok(b.get(key)))
    auto("2.1.1", "Ensure 'Mailbox quotas: Issue warning at' is set to '<value>'", "medium",
         db_ok("IssueWarningQuota", lambda v: (_bytes(v) or 0) > 0),
         lambda d: _summary(d, "EX_MAILBOXDB", "IssueWarningQuota"),
         "Set-MailboxDatabase <name> -IssueWarningQuota <value>", ["EX_MAILBOXDB"])
    auto("2.1.2", "Ensure 'Retain deleted items for the specified number of days' is set to '14'", "medium",
         db_ok("DeletedItemRetention", lambda v: _days(v) == 14),
         lambda d: _summary(d, "EX_MAILBOXDB", "DeletedItemRetention"),
         "Set-MailboxDatabase <name> -DeletedItemRetention 14.00:00:00", ["EX_MAILBOXDB"])
    auto("2.1.3", "Ensure 'Mailbox quotas: Prohibit send and receive at' is set to '<value>'", "medium",
         db_ok("ProhibitSendReceiveQuota", lambda v: (_bytes(v) or 0) > 0),
         lambda d: _summary(d, "EX_MAILBOXDB", "ProhibitSendReceiveQuota"),
         "Set-MailboxDatabase <name> -ProhibitSendReceiveQuota <value>", ["EX_MAILBOXDB"])
    auto("2.1.4", "Ensure 'Mailbox quotas: Prohibit send at' is set to '<value>'", "medium",
         db_ok("ProhibitSendQuota", lambda v: (_bytes(v) or 0) > 0),
         lambda d: _summary(d, "EX_MAILBOXDB", "ProhibitSendQuota"),
         "Set-MailboxDatabase <name> -ProhibitSendQuota <value>", ["EX_MAILBOXDB"])
    auto("2.1.5", "Ensure 'Keep deleted mailboxes for the specified number of days' is set to '30'", "medium",
         db_ok("MailboxRetention", lambda v: _days(v) == 30),
         lambda d: _summary(d, "EX_MAILBOXDB", "MailboxRetention"),
         "Set-MailboxDatabase <name> -MailboxRetention 30.00:00:00", ["EX_MAILBOXDB"])
    auto("2.1.6", "Ensure 'Do not permanently delete items until the database has been backed up' is set", "medium",
         db_ok("RetainDeletedItemsUntilBackup", lambda v: _bool(v) is True),
         lambda d: _summary(d, "EX_MAILBOXDB", "RetainDeletedItemsUntilBackup"),
         "Set-MailboxDatabase <name> -RetainDeletedItemsUntilBackup $true", ["EX_MAILBOXDB"])
    auto("2.2.1", "Ensure 'Transport Pickup Directory Path' is not set", "medium",
         lambda d: not _pickup_path(d), lambda d: f"PickupDirectoryPath={_pickup_path(d) or 'not set'}",
         "Set-TransportService <server> -PickupDirectoryPath $null", ["EX_TSERVICE"])
    auto("2.2.2", "Ensure 'Maximum send size: Organization level' is set to '25'", "medium",
         lambda d: _bytes(_obj(d, "EX_TRANSPORT").get("MaxSendSize")) == LIMIT_25MB,
         lambda d: f"MaxSendSize={_obj(d, 'EX_TRANSPORT').get('MaxSendSize')}",
         "Set-TransportConfig -MaxSendSize 25MB", ["EX_TRANSPORT"])
    auto("2.2.3", "Ensure 'Maximum receive size: Organization level' is set to '25'", "medium",
         lambda d: _bytes(_obj(d, "EX_TRANSPORT").get("MaxReceiveSize")) == LIMIT_25MB,
         lambda d: f"MaxReceiveSize={_obj(d, 'EX_TRANSPORT').get('MaxReceiveSize')}",
         "Set-TransportConfig -MaxReceiveSize 25MB", ["EX_TRANSPORT"])
    auto("2.2.4", "Ensure 'Maximum send size: Connector level' is set to '25'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _bytes(c.get("MaxMessageSize")) == LIMIT_25MB),
         lambda d: _summary(d, "EX_SEND", "MaxMessageSize"),
         "Set-SendConnector <name> -MaxMessageSize 25MB", ["EX_SEND"])
    auto("2.2.5", "Ensure 'Maximum receive size: Connector level' is set to '25'", "medium",
         lambda d: _every(d, "EX_RECEIVE", lambda c: _bytes(c.get("MaxMessageSize")) == LIMIT_25MB),
         lambda d: _summary(d, "EX_RECEIVE", "MaxMessageSize"),
         "Set-ReceiveConnector <name> -MaxMessageSize 25MB", ["EX_RECEIVE"])
    auto("2.2.6", "Ensure 'Send connector timeout' is set to '10'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _minutes(c.get("ConnectionInactivityTimeOut")) == 10),
         lambda d: _summary(d, "EX_SEND", "ConnectionInactivityTimeOut"),
         "Set-SendConnector <name> -ConnectionInactivityTimeOut 00:10:00", ["EX_SEND"])
    auto("2.2.7", "Ensure 'Receive connector timeout' is set to '5'", "medium",
         lambda d: _every(d, "EX_RECEIVE", lambda c: _minutes(c.get("ConnectionTimeout")) == 5),
         lambda d: _summary(d, "EX_RECEIVE", "ConnectionTimeout"),
         "Set-ReceiveConnector <name> -ConnectionTimeout 00:05:00", ["EX_RECEIVE"])
    auto("2.2.8", "Ensure 'External send connector authentication: DNS routing' is set to 'True'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _bool(c.get("DNSRoutingEnabled")) is True),
         lambda d: _summary(d, "EX_SEND", "DNSRoutingEnabled"),
         "Set-SendConnector <name> -DNSRoutingEnabled $true", ["EX_SEND"])
    auto("2.2.9", "Ensure 'External send connector authentication: IgnoreStartTLS' is set to 'False'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _bool(c.get("IgnoreStartTLS")) is False),
         lambda d: _summary(d, "EX_SEND", "IgnoreStartTLS"),
         "Set-SendConnector <name> -IgnoreStartTLS $false", ["EX_SEND"])
    auto("2.2.10", "Ensure 'External send connector authentication: Domain security' is set to 'True'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _bool(c.get("DomainSecureEnabled")) is True),
         lambda d: _summary(d, "EX_SEND", "DomainSecureEnabled"),
         "Set-SendConnector <name> -DomainSecureEnabled $true", ["EX_SEND"])
    auto("2.3.1", "Ensure 'Enable non-delivery reports to remote domains' is set to 'False'", "medium",
         lambda d: _every(d, "EX_REMOTEDOMAIN", lambda r: _bool(r.get("NDREnabled")) is False),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "NDREnabled"),
         "Set-RemoteDomain <name> -NDREnabled $false", ["EX_REMOTEDOMAIN"], level="L2")
    auto("2.3.2", "Ensure 'Enable OOF messages to remote domains' is set to 'None'", "medium",
         lambda d: _every(d, "EX_REMOTEDOMAIN", lambda r: str(r.get("AllowedOOFType") or "") == "None"),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "AllowedOOFType"),
         "Set-RemoteDomain <name> -AllowedOOFType None", ["EX_REMOTEDOMAIN"], level="L2")
    auto("2.3.3", "Ensure 'Enable automatic replies to remote domains' is set to 'False'", "medium",
         lambda d: _every(d, "EX_REMOTEDOMAIN", lambda r: _bool(r.get("AutoReplyEnabled")) is False),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "AutoReplyEnabled"),
         "Set-RemoteDomain <name> -AutoReplyEnabled $false", ["EX_REMOTEDOMAIN"])
    auto("2.3.4", "Ensure 'Enable automatic forwards to remote domains' is set to 'False'", "medium",
         lambda d: _every(d, "EX_REMOTEDOMAIN", lambda r: _bool(r.get("AutoForwardEnabled")) is False),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "AutoForwardEnabled"),
         "Set-RemoteDomain <name> -AutoForwardEnabled $false", ["EX_REMOTEDOMAIN"])
    auto("2.3.5", "Ensure 'Enable S/MIME for OWA' is set to 'True'", "medium",
         lambda d: _every(d, "EX_OWA", lambda o: _bool(o.get("SMimeEnabled")) is True),
         lambda d: _summary(d, "EX_OWA", "SMimeEnabled"),
         "Set-OwaVirtualDirectory <name> -SMimeEnabled $true", ["EX_OWA"])
    auto("2.3.6", "Ensure 'Require client MAPI encryption' is set to 'True'", "high",
         lambda d: _every(d, "EX_RPCCLIENT", lambda r: _bool(r.get("EncryptionRequired")) is True),
         lambda d: _summary(d, "EX_RPCCLIENT", "EncryptionRequired"),
         "Set-RpcClientAccess -Server <server> -EncryptionRequired $true", ["EX_RPCCLIENT"])
    auto("2.4.1", "Ensure 'POP3' Windows services are 'Disabled'", "medium",
         lambda d: _services_disabled(d, "MSExchangePOP3"),
         lambda d: _services_text(d, "MSExchangePOP3"),
         "Set-Service MSExchangePOP3 -StartupType Disabled; Set-Service MSExchangePOP3BE -StartupType Disabled",
         ["EX_SERVICES"])
    auto("2.4.2", "Ensure 'IMAP4' Windows services are 'Disabled'", "medium",
         lambda d: _services_disabled(d, "MSExchangeImap4"),
         lambda d: _services_text(d, "MSExchangeImap4"),
         "Set-Service MSExchangeImap4 -StartupType Disabled; Set-Service MSExchangeIMAP4BE -StartupType Disabled",
         ["EX_SERVICES"])
    man("2.4.3", "Ensure 'Receive connector' is set to 'TLS'", "medium",
        "Set-ReceiveConnector <name> -RequireTLS $true -TlsCertificateName '<cert>'",
        lambda d: _connector_text(d, "RequireTLS"), ["EX_RECEIVE"])
    auto("2.4.4", "Ensure 'Send Exchange Customer Experience reports' is set to 'False'", "low",
         lambda d: _bool(_obj(d, "EX_ORG").get("CustomerFeedbackEnabled")) is False,
         lambda d: f"CustomerFeedbackEnabled={_obj(d, 'EX_ORG').get('CustomerFeedbackEnabled')}",
         "Set-OrganizationConfig -CustomerFeedbackEnabled $false", ["EX_ORG"], level="L2")
    auto("2.4.5", "Ensure 'SMTP automated banner response' is set to '220 SMTP Server Ready'", "low",
         lambda d: _every(d, "EX_RECEIVE", lambda c: str(c.get("Banner") or "") == "220 SMTP Server Ready"),
         lambda d: _summary(d, "EX_RECEIVE", "Banner"),
         "Set-ReceiveConnector <name> -Banner '220 SMTP Server Ready'", ["EX_RECEIVE"])

    # 3 ActiveSync device policies ────────────────────────────────────────
    def mobile(key, ok):
        return lambda d: _every(d, "EX_MOBILE", lambda m: ok(m.get(key)))
    auto("3.1", "Ensure 'Allow simple passwords' is set to 'False'", "high",
         mobile("AllowSimplePassword", lambda v: _bool(v) is False),
         lambda d: _summary(d, "EX_MOBILE", "AllowSimplePassword"),
         "Set-MobileDeviceMailboxPolicy <name> -AllowSimplePassword $false", ["EX_MOBILE"])
    auto("3.2", "Ensure 'Allow unmanaged devices' is set to 'False'", "high",
         mobile("AllowNonProvisionableDevices", lambda v: _bool(v) is False),
         lambda d: _summary(d, "EX_MOBILE", "AllowNonProvisionableDevices"),
         "Set-MobileDeviceMailboxPolicy <name> -AllowNonProvisionableDevices $false", ["EX_MOBILE"])
    auto("3.3", "Ensure 'Enforce password history' is set to '4' or greater", "medium",
         mobile("PasswordHistory", lambda v: (_int(v) or 0) >= 4),
         lambda d: _summary(d, "EX_MOBILE", "PasswordHistory"),
         "Set-MobileDeviceMailboxPolicy <name> -PasswordHistory 4", ["EX_MOBILE"])
    auto("3.4", "Ensure 'Minimum password length' is set to '4' or more", "medium",
         mobile("MinPasswordLength", lambda v: (_int(v) or 0) >= 4),
         lambda d: _summary(d, "EX_MOBILE", "MinPasswordLength"),
         "Set-MobileDeviceMailboxPolicy <name> -MinPasswordLength 4", ["EX_MOBILE"])
    auto("3.5", "Ensure 'Number of attempts allowed' is set to '10'", "medium",
         mobile("MaxPasswordFailedAttempts", lambda v: 0 < (_int(v) or 99) <= 10),
         lambda d: _summary(d, "EX_MOBILE", "MaxPasswordFailedAttempts"),
         "Set-MobileDeviceMailboxPolicy <name> -MaxPasswordFailedAttempts 10", ["EX_MOBILE"])
    auto("3.6", "Ensure 'Password expiration' is set to '365' or less", "medium",
         mobile("PasswordExpiration", lambda v: 0 < (_days(v) or 10 ** 6) <= 365),
         lambda d: _summary(d, "EX_MOBILE", "PasswordExpiration"),
         "Set-MobileDeviceMailboxPolicy <name> -PasswordExpiration 365.00:00:00", ["EX_MOBILE"])
    auto("3.7", "Ensure 'Refresh interval' is set to '1'", "low",
         mobile("DevicePolicyRefreshInterval", lambda v: _days(v) == 1),
         lambda d: _summary(d, "EX_MOBILE", "DevicePolicyRefreshInterval"),
         "Set-MobileDeviceMailboxPolicy <name> -DevicePolicyRefreshInterval 1.00:00:00", ["EX_MOBILE"])
    auto("3.8", "Ensure 'Require alphanumeric password' is set to 'True'", "medium",
         mobile("AlphanumericPasswordRequired", lambda v: _bool(v) is True),
         lambda d: _summary(d, "EX_MOBILE", "AlphanumericPasswordRequired"),
         "Set-MobileDeviceMailboxPolicy <name> -AlphanumericPasswordRequired $true", ["EX_MOBILE"])
    auto("3.9", "Ensure 'Require encryption on device' is set to 'True'", "high",
         mobile("RequireDeviceEncryption", lambda v: _bool(v) is True),
         lambda d: _summary(d, "EX_MOBILE", "RequireDeviceEncryption"),
         "Set-MobileDeviceMailboxPolicy <name> -RequireDeviceEncryption $true", ["EX_MOBILE"])
    auto("3.10", "Ensure 'Require password' is set to 'True'", "high",
         mobile("PasswordEnabled", lambda v: _bool(v) is True),
         lambda d: _summary(d, "EX_MOBILE", "PasswordEnabled"),
         "Set-MobileDeviceMailboxPolicy <name> -PasswordEnabled $true", ["EX_MOBILE"])
    auto("3.11", "Ensure 'Time without user input before password must be re-entered' is set to '15'", "medium",
         mobile("MaxInactivityTimeLock", lambda v: _minutes(v) == 15),
         lambda d: _summary(d, "EX_MOBILE", "MaxInactivityTimeLock"),
         "Set-MobileDeviceMailboxPolicy <name> -MaxInactivityTimeLock 00:15:00", ["EX_MOBILE"])

    # 4 Logging ───────────────────────────────────────────────────────────
    auto("4.1", "Ensure 'Receive connector: Configure protocol logging' is set to 'Verbose'", "medium",
         lambda d: _every(d, "EX_RECEIVE", lambda c: str(c.get("ProtocolLoggingLevel") or "") == "Verbose"),
         lambda d: _summary(d, "EX_RECEIVE", "ProtocolLoggingLevel"),
         "Set-ReceiveConnector <name> -ProtocolLoggingLevel Verbose", ["EX_RECEIVE"])
    auto("4.2", "Ensure 'Turn on administrator audit logging' is set to 'True'", "high",
         _audit_enabled, lambda d: _audit_text(d),
         "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true", ["EX_AUDIT"])
    auto("4.3", "Ensure 'Turn on connectivity logging' is set to 'True'", "medium",
         lambda d: _every(d, "EX_TSERVICE", lambda t: _bool(t.get("ConnectivityLogEnabled")) is True),
         lambda d: _summary(d, "EX_TSERVICE", "ConnectivityLogEnabled"),
         "Set-TransportService <server> -ConnectivityLogEnabled $true", ["EX_TSERVICE"])
    auto("4.4", "Ensure 'Send connector: Configure protocol logging' is set to 'Verbose'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: str(c.get("ProtocolLoggingLevel") or "") == "Verbose"),
         lambda d: _summary(d, "EX_SEND", "ProtocolLoggingLevel"),
         "Set-SendConnector <name> -ProtocolLoggingLevel Verbose", ["EX_SEND"])
    auto("4.5", "Ensure 'Message tracking logging' is set to 'True'", "high",
         lambda d: _every(d, "EX_TSERVICE", lambda t: _bool(t.get("MessageTrackingLogEnabled")) is True),
         lambda d: _summary(d, "EX_TSERVICE", "MessageTrackingLogEnabled"),
         "Set-TransportService <server> -MessageTrackingLogEnabled $true", ["EX_TSERVICE"])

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



# ── Exchange Server 2016 ───────────────────────────────────────────────────

BENCHMARK_2016 = "CIS Microsoft Exchange Server 2016 Benchmark v1.0.0"
KB10 = 10 * 1024 * 1024          # 10240 KB, the size the 2016 document asks for


def build_rules_2016() -> List[BenchmarkRule]:
    """The 50 controls of the CIS Microsoft Exchange Server 2016 Benchmark
    v1.0.0, numbered as that document numbers them."""
    rules: List[BenchmarkRule] = []

    def add(sec, title, severity, check, evidence, remediation, sections, manual=False):
        rules.append(BenchmarkRule(
            id=f"EXCH16-{sec}", section=sec, title=title, severity=severity, level="L1",
            check_fn=check, evidence_fn=evidence, remediation=remediation,
            description=title, manual=manual, data_sections=list(sections), source="CIS"))

    def auto(sec, title, severity, check, evidence, remediation, sections):
        add(sec, title, severity, check, evidence, remediation, sections)

    def man(sec, title, severity, guidance, evidence, sections=()):
        add(sec, title, severity, lambda d: False, evidence, guidance, sections, manual=True)

    def obj(key):
        return lambda d: _obj(d, key)

    # 1 Transport and anti-spam ──────────────────────────────────────────
    auto("1.1", "Set 'Maximum send size - connector level' to '10240'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _bytes(c.get("MaxMessageSize")) == KB10),
         lambda d: _summary(d, "EX_SEND", "MaxMessageSize"),
         "Set-SendConnector <name> -MaxMessageSize 10240KB", ["EX_SEND"])
    auto("1.2", "Set 'Maximum receive size - organization level' to '10240'", "medium",
         lambda d: _bytes(obj("EX_TRANSPORT")(d).get("MaxReceiveSize")) == KB10,
         lambda d: f"MaxReceiveSize={obj('EX_TRANSPORT')(d).get('MaxReceiveSize')}",
         "Set-TransportConfig -MaxReceiveSize 10240KB", ["EX_TRANSPORT"])
    auto("1.3", "Set 'Enable Sender ID agent' to 'True'", "high",
         lambda d: _bool(obj("EX_SENDERID")(d).get("Enabled")) is True,
         lambda d: f"SenderId Enabled={obj('EX_SENDERID')(d).get('Enabled')}",
         "Set-SenderIdConfig -Enabled $true", ["EX_SENDERID"])
    auto("1.4", "Set 'External send connector authentication: DNS Routing' to 'True'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _bool(c.get("DNSRoutingEnabled")) is True),
         lambda d: _summary(d, "EX_SEND", "DNSRoutingEnabled"),
         "Set-SendConnector <name> -DNSRoutingEnabled $true", ["EX_SEND"])
    auto("1.5", "Set 'Configure Sender Filtering' to 'Enabled'", "high",
         lambda d: _bool(obj("EX_SENDERFILTER")(d).get("Enabled")) is True,
         lambda d: f"SenderFilter Enabled={obj('EX_SENDERFILTER')(d).get('Enabled')}",
         "Set-SenderFilterConfig -Enabled $true", ["EX_SENDERFILTER"])
    auto("1.6", "Set 'Enable Sender reputation' to 'True'", "high",
         lambda d: _bool(obj("EX_SENDERREP")(d).get("SenderBlockingEnabled")) is True
         and _bool(obj("EX_SENDERREP")(d).get("OpenProxyDetectionEnabled")) is True,
         lambda d: f"SenderReputation: blocking={obj('EX_SENDERREP')(d).get('SenderBlockingEnabled')}, "
                   f"openProxy={obj('EX_SENDERREP')(d).get('OpenProxyDetectionEnabled')}",
         "Set-SenderReputationConfig -SenderBlockingEnabled $true "
         "-OpenProxyDetectionEnabled $true", ["EX_SENDERREP"])
    auto("1.7", "Set 'Maximum number of recipients - organization level' to '5000'", "medium",
         lambda d: _every(d, "EX_TSERVICE",
                          lambda t: 0 < (_int(t.get("PickupDirectoryMaxRecipientsPerMessage")) or 0) <= 5000),
         lambda d: _summary(d, "EX_TSERVICE", "PickupDirectoryMaxRecipientsPerMessage"),
         "Set-TransportService <server> -PickupDirectoryMaxRecipientsPerMessage 5000", ["EX_TSERVICE"])
    auto("1.8", "Set 'External send connector authentication: Ignore Start TLS' to 'False'", "high",
         lambda d: _every(d, "EX_SEND", lambda c: _bool(c.get("IgnoreStartTLS")) is False),
         lambda d: _summary(d, "EX_SEND", "IgnoreStartTLS"),
         "Set-SendConnector <name> -IgnoreStartTLS $false", ["EX_SEND"])
    auto("1.9", "Set 'Configure login authentication for POP3' to 'SecureLogin'", "high",
         lambda d: _every(d, "EX_POP", lambda p: str(p.get("LoginType") or "") == "SecureLogin"),
         lambda d: _summary(d, "EX_POP", "LoginType"),
         "Set-PopSettings -LoginType SecureLogin", ["EX_POP"])
    auto("1.10", "Set receive connector 'Configure Protocol logging' to 'Verbose'", "medium",
         lambda d: _every(d, "EX_RECEIVE",
                          lambda c: str(c.get("ProtocolLoggingLevel") or "") == "Verbose"),
         lambda d: _summary(d, "EX_RECEIVE", "ProtocolLoggingLevel"),
         "Set-ReceiveConnector <name> -ProtocolLoggingLevel Verbose", ["EX_RECEIVE"])
    auto("1.11", "Set send connector 'Configure Protocol logging' to 'Verbose'", "medium",
         lambda d: _every(d, "EX_SEND",
                          lambda c: str(c.get("ProtocolLoggingLevel") or "") == "Verbose"),
         lambda d: _summary(d, "EX_SEND", "ProtocolLoggingLevel"),
         "Set-SendConnector <name> -ProtocolLoggingLevel Verbose", ["EX_SEND"])
    auto("1.12", "Set 'External send connector authentication: Domain Security' to 'True'", "medium",
         lambda d: _every(d, "EX_SEND", lambda c: _bool(c.get("DomainSecureEnabled")) is True),
         lambda d: _summary(d, "EX_SEND", "DomainSecureEnabled"),
         "Set-SendConnector <name> -DomainSecureEnabled $true", ["EX_SEND"])
    auto("1.13", "Set 'Message tracking logging - Transport' to 'True'", "medium",
         lambda d: _every(d, "EX_TSERVICE",
                          lambda t: _bool(t.get("MessageTrackingLogEnabled")) is True),
         lambda d: _summary(d, "EX_TSERVICE", "MessageTrackingLogEnabled"),
         "Set-TransportService <server> -MessageTrackingLogEnabled $true", ["EX_TSERVICE"])
    auto("1.14", "Set 'Message tracking logging - Mailbox' to 'True'", "medium",
         lambda d: _every(d, "EX_TSERVICE",
                          lambda t: _bool(t.get("MessageTrackingLogEnabled")) is True),
         lambda d: _summary(d, "EX_TSERVICE", "MessageTrackingLogEnabled"),
         "Set-TransportService <mailbox server> -MessageTrackingLogEnabled $true", ["EX_TSERVICE"])
    auto("1.15", "Set 'Configure login authentication for IMAP4' to 'SecureLogin'", "high",
         lambda d: _every(d, "EX_IMAP", lambda p: str(p.get("LoginType") or "") == "SecureLogin"),
         lambda d: _summary(d, "EX_IMAP", "LoginType"),
         "Set-ImapSettings -LoginType SecureLogin", ["EX_IMAP"])
    auto("1.16", "Set 'Turn on Connectivity logging' to 'True'", "medium",
         lambda d: _every(d, "EX_TSERVICE",
                          lambda t: _bool(t.get("ConnectivityLogEnabled")) is True),
         lambda d: _summary(d, "EX_TSERVICE", "ConnectivityLogEnabled"),
         "Set-TransportService <server> -ConnectivityLogEnabled $true", ["EX_TSERVICE"])
    auto("1.17", "Set 'Maximum send size - organization level' to '10240'", "medium",
         lambda d: _bytes(obj("EX_TRANSPORT")(d).get("MaxSendSize")) == KB10,
         lambda d: f"MaxSendSize={obj('EX_TRANSPORT')(d).get('MaxSendSize')}",
         "Set-TransportConfig -MaxSendSize 10240KB", ["EX_TRANSPORT"])
    auto("1.18", "Set 'Maximum receive size - connector level' to '10240'", "medium",
         lambda d: _every(d, "EX_RECEIVE", lambda c: _bytes(c.get("MaxMessageSize")) == KB10),
         lambda d: _summary(d, "EX_RECEIVE", "MaxMessageSize"),
         "Set-ReceiveConnector <name> -MaxMessageSize 10240KB", ["EX_RECEIVE"])

    # 2 Mailbox, mobile devices and UM ──────────────────────────────────
    auto("2.1", "Set 'Mailbox quotas: Issue warning at' to '1991680'", "low",
         lambda d: _every(d, "EX_MAILBOXDB",
                          lambda m: _bytes(m.get("IssueWarningQuota")) == 1991680 * 1024),
         lambda d: _summary(d, "EX_MAILBOXDB", "IssueWarningQuota"),
         "Set-MailboxDatabase <name> -IssueWarningQuota 1991680KB", ["EX_MAILBOXDB"])
    auto("2.2", "Set 'Mailbox quotas: Prohibit send and receive at' to '2411520'", "low",
         lambda d: _every(d, "EX_MAILBOXDB",
                          lambda m: _bytes(m.get("ProhibitSendReceiveQuota")) == 2411520 * 1024),
         lambda d: _summary(d, "EX_MAILBOXDB", "ProhibitSendReceiveQuota"),
         "Set-MailboxDatabase <name> -ProhibitSendReceiveQuota 2411520KB", ["EX_MAILBOXDB"])
    auto("2.3", "Set 'Mailbox quotas: Prohibit send at' to '2097152'", "low",
         lambda d: _every(d, "EX_MAILBOXDB",
                          lambda m: _bytes(m.get("ProhibitSendQuota")) == 2097152 * 1024),
         lambda d: _summary(d, "EX_MAILBOXDB", "ProhibitSendQuota"),
         "Set-MailboxDatabase <name> -ProhibitSendQuota 2097152KB", ["EX_MAILBOXDB"])
    auto("2.4", "Set 'Keep deleted mailboxes for the specified number of days' to '30'", "medium",
         lambda d: _every(d, "EX_MAILBOXDB", lambda m: _days(m.get("MailboxRetention")) == 30),
         lambda d: _summary(d, "EX_MAILBOXDB", "MailboxRetention"),
         "Set-MailboxDatabase <name> -MailboxRetention 30.00:00:00", ["EX_MAILBOXDB"])
    auto("2.5", "Set 'Do not permanently delete items until the database has been backed up' to 'True'",
         "medium",
         lambda d: _every(d, "EX_MAILBOXDB",
                          lambda m: _bool(m.get("RetainDeletedItemsUntilBackup")) is True),
         lambda d: _summary(d, "EX_MAILBOXDB", "RetainDeletedItemsUntilBackup"),
         "Set-MailboxDatabase <name> -RetainDeletedItemsUntilBackup $true", ["EX_MAILBOXDB"])
    auto("2.6", "Set 'Allow simple passwords' to 'False'", "high",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: _bool(p.get("AllowSimplePassword")) is False),
         lambda d: _summary(d, "EX_MOBILE", "AllowSimplePassword"),
         "Set-MobileDeviceMailboxPolicy <name> -AllowSimplePassword $false", ["EX_MOBILE"])
    auto("2.7", "Set 'Enforce Password History' to '4' or greater", "medium",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: (_int(p.get("PasswordHistory")) or 0) >= 4),
         lambda d: _summary(d, "EX_MOBILE", "PasswordHistory"),
         "Set-MobileDeviceMailboxPolicy <name> -PasswordHistory 4", ["EX_MOBILE"])
    auto("2.8", "Set 'Password Expiration' to '90' or less", "medium",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: 0 < (_days(p.get("PasswordExpiration")) or 9999) <= 90),
         lambda d: _summary(d, "EX_MOBILE", "PasswordExpiration"),
         "Set-MobileDeviceMailboxPolicy <name> -PasswordExpiration 90.00:00:00", ["EX_MOBILE"])
    auto("2.9", "Set 'Minimum password length' to '4' or greater", "medium",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: (_int(p.get("MinPasswordLength")) or 0) >= 4),
         lambda d: _summary(d, "EX_MOBILE", "MinPasswordLength"),
         "Set-MobileDeviceMailboxPolicy <name> -MinPasswordLength 4", ["EX_MOBILE"])
    auto("2.10", "Set 'Configure startup mode' to 'TLS'", "medium",
         lambda d: _every(d, "EX_UM", lambda u: str(u.get("UMStartUpMode") or "") == "TLS"),
         lambda d: _summary(d, "EX_UM", "UMStartUpMode"),
         "Set-UMService <server> -UMStartUpMode TLS", ["EX_UM"])
    auto("2.11", "Set 'Refresh interval' to '1'", "medium",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: _days(p.get("DevicePolicyRefreshInterval")) == 1),
         lambda d: _summary(d, "EX_MOBILE", "DevicePolicyRefreshInterval"),
         "Set-MobileDeviceMailboxPolicy <name> -DevicePolicyRefreshInterval 1.00:00:00", ["EX_MOBILE"])
    auto("2.12", "Set 'Configure dial plan security' to 'Secured'", "high",
         lambda d: _every(d, "EX_UMDIALPLAN",
                          lambda p: str(p.get("VoIPSecurity") or "") == "Secured"),
         lambda d: _summary(d, "EX_UMDIALPLAN", "VoIPSecurity"),
         "Set-UMDialPlan <name> -VoIPSecurity Secured", ["EX_UMDIALPLAN"])
    auto("2.13", "Set 'Allow access to voicemail without requiring a PIN' to 'False'", "medium",
         lambda d: _every(d, "EX_UMPOLICY",
                          lambda p: _bool(p.get("AllowPinlessVoiceMailAccess")) is False),
         lambda d: _summary(d, "EX_UMPOLICY", "AllowPinlessVoiceMailAccess"),
         "Set-UMMailboxPolicy <name> -AllowPinlessVoiceMailAccess $false", ["EX_UMPOLICY"])
    auto("2.14", "Set 'Retain deleted items for the specified number of days' to '14'", "medium",
         lambda d: _every(d, "EX_MAILBOXDB", lambda m: _days(m.get("DeletedItemRetention")) == 14),
         lambda d: _summary(d, "EX_MAILBOXDB", "DeletedItemRetention"),
         "Set-MailboxDatabase <name> -DeletedItemRetention 14.00:00:00", ["EX_MAILBOXDB"])
    auto("2.15", "Set 'Allow unmanaged devices' to 'False'", "high",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: _bool(p.get("AllowNonProvisionableDevices")) is False),
         lambda d: _summary(d, "EX_MOBILE", "AllowNonProvisionableDevices"),
         "Set-MobileDeviceMailboxPolicy <name> -AllowNonProvisionableDevices $false", ["EX_MOBILE"])
    auto("2.16", "Set 'Require encryption on device' to 'True'", "high",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: _bool(p.get("RequireDeviceEncryption")) is True),
         lambda d: _summary(d, "EX_MOBILE", "RequireDeviceEncryption"),
         "Set-MobileDeviceMailboxPolicy <name> -RequireDeviceEncryption $true", ["EX_MOBILE"])
    auto("2.17", "Set 'Time without user input before password must be re-entered' to '15'", "medium",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: _minutes(p.get("MaxInactivityTimeLock")) == 15),
         lambda d: _summary(d, "EX_MOBILE", "MaxInactivityTimeLock"),
         "Set-MobileDeviceMailboxPolicy <name> -MaxInactivityTimeLock 00:15:00", ["EX_MOBILE"])
    auto("2.18", "Set 'Require alphanumeric password' to 'True'", "medium",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: _bool(p.get("AlphanumericPasswordRequired")) is True),
         lambda d: _summary(d, "EX_MOBILE", "AlphanumericPasswordRequired"),
         "Set-MobileDeviceMailboxPolicy <name> -AlphanumericPasswordRequired $true", ["EX_MOBILE"])
    auto("2.19", "Set 'Require client MAPI encryption' to 'True'", "high",
         lambda d: _every(d, "EX_RPCCLIENT",
                          lambda c: str(c.get("EncryptionRequired") or "") == "True"),
         lambda d: _summary(d, "EX_RPCCLIENT", "EncryptionRequired"),
         "Set-RpcClientAccess -Server <server> -EncryptionRequired $true", ["EX_RPCCLIENT"])
    auto("2.20", "Set 'Number of attempts allowed' to '10'", "medium",
         lambda d: _every(d, "EX_MOBILE",
                          lambda p: 0 < (_int(p.get("MaxPasswordFailedAttempts")) or 999) <= 10),
         lambda d: _summary(d, "EX_MOBILE", "MaxPasswordFailedAttempts"),
         "Set-MobileDeviceMailboxPolicy <name> -MaxPasswordFailedAttempts 10", ["EX_MOBILE"])
    auto("2.21", "Set 'Require password' to 'True'", "high",
         lambda d: _every(d, "EX_MOBILE", lambda p: _bool(p.get("PasswordEnabled")) is True),
         lambda d: _summary(d, "EX_MOBILE", "PasswordEnabled"),
         "Set-MobileDeviceMailboxPolicy <name> -PasswordEnabled $true", ["EX_MOBILE"])

    # 3 Logging, authentication and remote domains ──────────────────────
    auto("3.1", "Set cmdlets 'Turn on Administrator Audit Logging' to 'True'", "high",
         lambda d: "*" in [str(c) for c in as_list(obj("EX_AUDIT")(d).get("AdminAuditLogCmdlets"))],
         lambda d: f"AdminAuditLogCmdlets={obj('EX_AUDIT')(d).get('AdminAuditLogCmdlets')}",
         "Set-AdminAuditLogConfig -AdminAuditLogCmdlets *", ["EX_AUDIT"])
    man("3.2", "Set 'Require Client Certificates' to 'Required'", "medium",
        "In IIS Manager require client certificates on the Exchange virtual directories and "
        "publish the client CA.",
        lambda d: "Reviewed in IIS Manager (no read-only section).")
    auto("3.3", "Set 'Turn on script execution' to 'RemoteSigned'", "medium",
         lambda d: str(json_section(d, "EX_EXECPOLICY") or "").strip() == "RemoteSigned",
         lambda d: f"ExecutionPolicy={json_section(d, 'EX_EXECPOLICY')}",
         "Set-ExecutionPolicy RemoteSigned", ["EX_EXECPOLICY"])
    auto("3.4", "Set 'Turn on Administrator Audit Logging' to 'True'", "high",
         lambda d: _bool(obj("EX_AUDIT")(d).get("AdminAuditLogEnabled")) is True,
         lambda d: f"AdminAuditLogEnabled={obj('EX_AUDIT')(d).get('AdminAuditLogEnabled')}",
         "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true", ["EX_AUDIT"])
    auto("3.5", "Set 'Enable automatic replies to remote domains' to 'False'", "medium",
         lambda d: _every(d, "EX_REMOTEDOMAIN",
                          lambda r: _bool(r.get("AutoReplyEnabled")) is False),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "AutoReplyEnabled"),
         "Set-RemoteDomain <name> -AutoReplyEnabled $false", ["EX_REMOTEDOMAIN"])
    auto("3.6", "Set 'Allow basic authentication' to 'False'", "high",
         lambda d: _every(d, "EX_OWA", lambda o: _bool(o.get("BasicAuthentication")) is False),
         lambda d: _summary(d, "EX_OWA", "BasicAuthentication"),
         "Set-OwaVirtualDirectory <name> -BasicAuthentication $false", ["EX_OWA"])
    auto("3.7", "Set 'Enable non-delivery reports to remote domains' to 'False'", "medium",
         lambda d: _every(d, "EX_REMOTEDOMAIN", lambda r: _bool(r.get("NDREnabled")) is False),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "NDREnabled"),
         "Set-RemoteDomain <name> -NDREnabled $false", ["EX_REMOTEDOMAIN"])
    auto("3.8", "Set 'Enable OOF messages to remote domains' to 'None'", "medium",
         lambda d: _every(d, "EX_REMOTEDOMAIN",
                          lambda r: str(r.get("AllowedOOFType") or "") == "None"),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "AllowedOOFType"),
         "Set-RemoteDomain <name> -AllowedOOFType None", ["EX_REMOTEDOMAIN"])
    auto("3.9", "Set 'Enable automatic forwards to remote domains' to 'False'", "high",
         lambda d: _every(d, "EX_REMOTEDOMAIN",
                          lambda r: _bool(r.get("AutoForwardEnabled")) is False),
         lambda d: _summary(d, "EX_REMOTEDOMAIN", "AutoForwardEnabled"),
         "Set-RemoteDomain <name> -AutoForwardEnabled $false", ["EX_REMOTEDOMAIN"])
    auto("3.10", "Set 'Enable S/MIME for OWA 2010' to 'True'", "medium",
         lambda d: _every(d, "EX_OWA", lambda o: _bool(o.get("SMimeEnabled")) is True),
         lambda d: _summary(d, "EX_OWA", "SMimeEnabled"),
         "Set-OwaVirtualDirectory <name> -SMimeEnabled $true", ["EX_OWA"])
    auto("3.11", "Set mailbox 'Turn on Administrator Audit Logging' to 'True'", "high",
         lambda d: _bool(obj("EX_AUDIT")(d).get("AdminAuditLogEnabled")) is True,
         lambda d: f"AdminAuditLogEnabled={obj('EX_AUDIT')(d).get('AdminAuditLogEnabled')}",
         "Set-AdminAuditLogConfig -AdminAuditLogEnabled $true", ["EX_AUDIT"])

    return rules


def rules_for(dump: str) -> List[BenchmarkRule]:
    from app.modules.benchmark.rules import section
    raw = section(dump, "EX_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"Exchange did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("Exchange could not be queried: no server information")
    version = _version(dump)
    # Exchange 2019 is 15.2; the 2016 document numbers a different checklist and
    # is not scored by this module.
    if version.startswith("Version 15.1") or version.startswith("15.1"):
        return build_rules_2016()
    if version.startswith("Version 15.2") or version.startswith("15.2"):
        return build_rules()
    raise ValueError(f"Unsupported Exchange Server version: {version or 'unknown'}")


def all_rules() -> List[BenchmarkRule]:
    return build_rules() + build_rules_2016()


def benchmark_for(dump: str) -> str:
    version = _version(dump)
    if version.startswith("Version 15.1") or version.startswith("15.1"):
        return BENCHMARK_2016
    return BENCHMARK


def describe(dump: str) -> str:
    return f"Exchange Server {_version(dump) or 'unknown'}"
