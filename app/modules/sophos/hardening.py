"""
Sophos Firewall remediation through the XML API ("SFOS:" statements, see
edit.py): the current object is read, only the named fields change, and it
is sent back with Set operation="update". Each fix is verified by running
its rule again on a fresh collection.

Changes that can cut off access - device access on the WAN zone, TLS for
syslog - need confirmation. The policy a rule runs is a name the operator
supplies (IPS, zero-day), so it is applied to the rules the audit counts;
multi-factor authentication, certificates, ports, SNMP, syslog servers and
backups need choices only the administrator can make and stay as guidance.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from . import rules as R

TEMPLATES = TemplateSet()
TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
TEMPLATES.param(ParamMeta(
    name="LOCKOUT_ATTEMPTS", input_type="number", label="Failed logins before blocking",
    description="Unsuccessful administrator logins from one address before it is blocked (1-5).", required=True,
    min_value=1, max_value=5, placeholder="5"))
TEMPLATES.param(ParamMeta(
    name="MIN_PASSWORD_LENGTH", input_type="number", label="Minimum administrator password length",
    description="Characters an administrator password needs at least (12-20).", required=True,
    min_value=12, max_value=20, placeholder="14"))

TEMPLATES.param(ParamMeta(
    name="HOSTNAME", input_type="text", label="Device host name",
    description="The name this firewall answers to, which says what it does rather than shipping with the "
                "default. A single DNS label or a fully qualified name.",
    required=True, validation=r"[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?", placeholder="edge-fw-01"))

WAN = "SFOS:zone type=WAN "
_ACCESS_WARNING = ("Applies to the WAN zone. If this server reaches the firewall's API through the WAN, the API "
                   "connection is cut too - make sure it comes from a LAN or management zone, or through a VPN.")


def _add(sec, description, statements, warning=None, params=()):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"SOPHOS-{sec}", description=description, statements=statements,
        verify_statements=[f"SFOS:check SOPHOS-{sec}"], parameters=list(params), warning=warning))


_add("1.1.1", "Log out idle administrator sessions after 10 minutes and block repeated failures",
     ["SFOS:set AdminSettings LoginSecurity LogoutSession=10 BlockLogin=Enable "
      "BlockLoginSettings/UnsucccessfulAttempt={LOCKOUT_ATTEMPTS} BlockLoginSettings/Duration=10 "
      "BlockLoginSettings/ForMinutes=15"],
     warning="An address with too many failed logins within 10 minutes is blocked for 15 minutes.",
     params=["LOCKOUT_ATTEMPTS"])
_add("1.1.2", "Show the login disclaimer", ["SFOS:set AdminSettings LoginDisclaimer .=Enable"])
_add("1.1.6", "Turn off web admin (HTTPS), SSH and the user portal on the WAN zone",
     [WAN + "ApplianceAccess/AdminServices/HTTPS=Disable ApplianceAccess/AdminServices/SSH=Disable "
            "ApplianceAccess/OtherServices/UserPortal=Disable"],
     warning="Administrators can no longer manage the firewall from the internet. Remove any WAN "
             "local-service ACL exception for HTTPS/SSH by hand as well. " + _ACCESS_WARNING,
     params=["CONFIRM"])
_add("1.1.5", "Require complex administrator passwords",
     ["SFOS:set AdminSettings PasswordComplexitySettings PasswordComplexityCheck=Enable "
      "PasswordComplexity/MinimumPasswordLength=Enable PasswordComplexity/MinimumPasswordLengthValue={MIN_PASSWORD_LENGTH} "
      "PasswordComplexity/IncludeAlphabeticCharacters=Enable PasswordComplexity/IncludeNumericCharacter=Enable "
      "PasswordComplexity/IncludeSpecialCharacter=Enable"],
     warning="Applies to new and changed administrator passwords; existing passwords keep working.",
     params=["MIN_PASSWORD_LENGTH"])
_add("3.2", "Update protection patterns automatically every 15 minutes",
     ["SFOS:set PatternDownload - AutoUpdate=On 'Interval=Every 15 minutes'"])
_add("3.3", "Install hotfixes automatically", ["SFOS:set Hotfix - AllowAutoInstallOfHotFixes=Enable"])
_add("3.7", "Log traffic on every allow rule", ["SFOS:rules-log"],
     warning="Log volume grows with the traffic those rules allow.")
_add("4.1", "Turn on Advanced Threat Protection", ["SFOS:set ATP - ThreatProtectionStatus=Enable"])

for _name, _label, _description, _example in (
        ("IPS_POLICY", "IPS policy", "The Intrusion Prevention policy the WAN-facing allow rules run, "
                                     "as it is named under Intrusion prevention > Policies.",
         "WAN to DMZ"),
        ("ZERO_DAY_POLICY", "Zero-day protection policy",
         "The zero-day protection policy every allow rule runs, as it is named under Rules and "
         "policies > Zero-day protection.", "DefaultProtection")):
    TEMPLATES.param(ParamMeta(
        name=_name, input_type="text", label=_label, description=_description, required=True,
        validation=r"[A-Za-z0-9 ._-]{1,64}", placeholder=_example))

# 5.4 and 4.2 are the same edit on a different field of the rule's NetworkPolicy:
# the policy the rule runs is the operator's choice, the rules that carry it are
# the ones the audit counts.
_add("5.4", "Give every enabled allow rule the IPS policy the operator names",
     ["SFOS:allow-rules NetworkPolicy/IntrusionPrevention '{IPS_POLICY}'"],
     params=["IPS_POLICY"],
     warning="Every rule that allows traffic now inspects it with this policy. A policy that is too "
             "strict for a protocol the network relies on drops that traffic.")
_add("4.2", "Give every enabled allow rule the zero-day protection policy the operator names",
     ["SFOS:allow-rules NetworkPolicy/ZeroDayProtection '{ZERO_DAY_POLICY}'"],
     params=["ZERO_DAY_POLICY"],
     warning="Every allow rule now runs zero-day inspection; traffic the policy treats as suspicious "
             "is held until it is scanned, which adds latency to the first request.")

# 1.1.10 is the name the device reports; the audit rejects the shipped default,
# so the operator supplies the name the firewall should carry.
_add("1.1.10", "Name the firewall",
     ["SFOS:set AdminSettings HostnameSettings HostName={HOSTNAME}"],
     params=["HOSTNAME"],
     warning="The appliance reports the new name in its logs, notifications, VPN and certificate requests; "
             "a monitoring system that finds it by the old name has to be told the new one.")

_GUIDANCE = {
    "1.1.3": "Administration > Time: synchronise with at least two NTP servers.",
    "1.1.4": "Remote access > SSL VPN: select a CA-signed certificate, not the appliance default.",
    "1.1.6": "Administration > Device access: clear HTTPS, SSH and the user portal for the WAN zone, and remove "
             "WAN local-service ACL exceptions.",
    "1.1.7": "Admin and user settings: select a certificate issued by your CA instead of the appliance "
             "certificate.",
    "1.1.8": "Authentication > One-time password: enable OTP for web admin and SSL VPN after issuing tokens to "
             "every administrator.",
    "1.1.9": "Give the built-in admin account a token, or disable it and use named accounts with MFA.",
    "1.2.1": "Administration > SNMP: remove v1/v2c communities; add SNMPv3 users with SHA and AES.",
    "1.2.2": "Administration > Notification settings: configure the mail server and administrator address.",
    "2.1": "Rules and policies: put a user or group match on the rules that grant access to sensitive networks.",
    "2.2": "Authentication > Servers: use LDAPS (636) or StartTLS, never plain LDAP.",
    "3.1": "Administration > High availability: pair the firewall and confirm the peer is fully synchronised.",
    "3.4": "Backup & firmware > Backup and restore: schedule an encrypted backup to a remote destination.",
    "3.5": "Administration > Licensing: renew or remove every expired subscription.",
    "3.6": "Site-to-site VPN > IPsec connections: use main mode / IKEv2, never aggressive mode.",
    "4.3": "Email > General settings: enable zero-day protection in MTA mode.",
    "4.4": "Rules and policies: require the Security Heartbeat on the rules that protect endpoints.",
    "4.5": "Active threat response: enable the MDR threat feeds where the subscription provides them.",
    "4.6": "Active threat response > Third-party feeds: enable the feeds your intelligence provider supplies.",
    "4.7": "Network > NDR: enable NDR Essentials and review its detections.",
    "5.1": "Web > General settings: block the malware, phishing and inappropriate content categories.",
    "5.2": "Rules and policies > SSL/TLS inspection: attach an inspection rule to every policy that carries web "
           "traffic.",
    "5.3": "Applications > Application filter: block risk level 4 and 5 categories.",
    "5.5": "Web > Protection: publish the servers behind a WAF policy.",
    "5.6": "Email > Policies: enable antivirus, spam and zero-day protection for the mail flow.",
    "5.7": "Intrusion prevention > DoS and spoof protection: enable it on the WAN zone.",
    "5.8": "Rules and policies: remove or restrict rules that allow SMB, NetBIOS and RDP across zones.",
    "5.9": "Wireless > Protection: enable WPA2/WPA3 and the wireless protection policies.",
    "5.10": "Replace any-to-any allow rules with rules naming zones, networks and services.",
    "5.11": "Administration > Firewall health: clear every warning the appliance reports.",
    "5.12": "Network > DNS: enable DNS protection and the DNS request policy.",
}
for _r in R.all_rules():
    if _r.id not in TEMPLATES.templates:
        TEMPLATES.manual(_r.id, _GUIDANCE.get(_r.section, _r.remediation))

# The v21 document numbers the same controls differently. A v21 host stores its
# results under the v21 numbering, so each of those ids gets the fix of the v22
# control that carries the same requirement.
for _v21, (_v22, _level, _manual) in R.SOPHOS_21_MAP.items():
    _source = TEMPLATES.templates.get(f"SOPHOS-{_v22}")
    if _source is not None and f"SOPHOS-{_v21}" not in TEMPLATES.templates:
        TEMPLATES.add(HardeningTemplate(
            check_id=f"SOPHOS-{_v21}", description=_source.description,
            statements=list(_source.statements), verify_statements=list(_source.verify_statements),
            parameters=list(_source.parameters), warning=_source.warning,
            manual_only=_source.manual_only or _manual))


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "SOPHOS-1.2.1":
        "the device's API exposes the community string but not an SNMPv3 user and its authentication and privacy secrets",
    "SOPHOS-5.10":
        "a rule that allows any source to any destination on any service is replaced by rules the topology defines",
}
