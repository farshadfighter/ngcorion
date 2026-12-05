"""
Microsoft SharePoint Server audit rules.

Two editions are carried, each numbered as its own document numbers it:

  SharePoint 2016 - CIS Microsoft SharePoint 2016 Benchmark v1.1.0 (38 controls)
  SharePoint 2019 - CIS Microsoft SharePoint 2019 Benchmark v1.0.0 (37 controls)

The section 2 numbering differs between them (2016 has a separate "prohibit the
transfer of unsanctioned content" control that 2019 dropped), so the inventory
is keyed by control, not by section number.

A rule reads the dump the collector builds over WinRM. A section the account
could not read is reported as not evaluated, never as compliant. Controls whose
compliance depends on the organisation's own baseline (the blocked-file-type
list, the diagnostic categories, the network architecture) are manual and carry
the evidence a reviewer needs.
"""

from typing import Any, Callable, Dict, List, Optional

from app.modules.benchmark.rules import BenchmarkRule, as_list, json_section

BENCHMARK_2016 = "CIS Microsoft SharePoint 2016 Benchmark v1.1.0"
BENCHMARK_2019 = "CIS Microsoft SharePoint 2019 Benchmark v1.0.0"
BENCHMARK = BENCHMARK_2019

JSON_SECTIONS = frozenset({"SP_FARM", "SP_WEBAPPS", "SP_CA", "SP_SITES", "SP_PROFILE",
                           "SP_LOCALGROUPS", "SP_IIS", "SP_WEBCONFIG", "SP_ASMX", "SP_LOGLEVEL"})

# (section, key, title, scored) per edition.
INVENTORY_2016 = (
    ("1.1", "asmx_acl", "Ensure access to SharePointEmailws.asmx is limited to only the server farm account", False),
    ("1.2", "ca_tls", "Ensure that the SharePoint Central Administration Site is TLS-enabled", False),
    ("1.3", "ca_ip", "Ensure specific whitelisted IP addresses, IP address ranges, and/or domains are used to access the Central Administration site", False),
    ("1.4", "iis_auth", "Ensure that the underlying Internet Information Services (IIS) Authentication Providers are configured securely", False),
    ("2.1", "blocked_types", "Ensure 'Block File Types' is configured to match the enterprise blacklist", True),
    ("2.2", "farm_local_groups", "Ensure the SharePoint farm service account is configured with the minimum privileges on the local server", True),
    ("2.3", "setup_ad_groups", "Ensure the SharePoint setup account is configured with the minimum privileges in Active Directory", False),
    ("2.4", "prohibit_transfer", "Ensure SharePoint provides the ability to prohibit the transfer of unsanctioned content", False),
    ("2.5", "setup_sql_roles", "Ensure the SharePoint setup account is configured with the minimum privileges on SQL Server", True),
    ("2.6", "farm_sql_roles", "Ensure the SharePoint farm service account is configured with the minimum privileges on SQL Server", True),
    ("2.7", "separate_ou", "Ensure a separate organizational unit (OU) in Active Directory exists for SharePoint objects", True),
    ("2.8", "ca_not_external", "Ensure the SharePoint Central Administration site is not accessible from external connections", True),
    ("2.9", "sql_roles_used", "Ensure Dbcreator and Securityadmin roles are only used as needed", False),
    ("2.10", "online_gallery", "Ensure that the SharePoint Online Web Part Gallery component is configured with the secure setting", True),
    ("3.1", "secondary_admin", "Ensure a secondary SharePoint site collection administrator has been defined on each site collection", True),
    ("3.2", "isolation_boundary", "Ensure SharePoint implements an information system isolation boundary", False),
    ("3.3", "layered_security", "Ensure SharePoint implements security functions as a layered structure", False),
    ("3.4", "irm", "Ensure SharePoint identifies data type, specification, and usage when transferring information", False),
    ("3.5", "antivirus", "Ensure SharePoint-specific malware protection is configured", True),
    ("3.6", "browser_file_handling", "Ensure SharePoint is configured with \"Strict\" browser file handling", True),
    ("3.7", "connection_limits", "Ensure SharePoint is set to reject or delay network traffic generated above acceptable limits", False),
    ("3.8", "onedrive", "Ensure On-Premise SharePoint servers are configured without OneDrive redirection", True),
    ("3.9", "reverse_proxy", "Ensure SharePoint application servers are protected by a reverse proxy", False),
    ("3.10", "db_segregation", "Ensure SharePoint database servers are segregated from application servers", False),
    ("3.11", "ca_not_dmz", "Ensure the SharePoint Central Administration interface is not hosted in the DMZ", True),
    ("4.1", "banner", "Ensure SharePoint displays an approved system use notification message or banner", True),
    ("4.2", "claims", "Ensure claims-based authentication is used for all web applications and zones", True),
    ("4.3", "kerberos", "Ensure Windows Authentication uses Kerberos and not NTLM", False),
    ("4.4", "anonymous", "Ensure Anonymous authentication is denied", False),
    ("5.1", "diagnostic_logging", "Ensure auditable events and diagnostic tracking settings are configured", True),
    ("5.2", "session_audit", "Ensure remote sessions for accessing security functions are audited", False),
    ("6.1", "sql_port", "Ensure the SQL Server component to SharePoint listens on a non-default port", False),
    ("6.2", "https", "Ensure SharePoint is configured with HTTPS connections", True),
    ("6.3", "session_timeout", "Ensure SharePoint user sessions are terminated on logoff and after idle time", False),
    ("7.1", "maxzoneparts", "Ensure that the MaxZoneParts setting for Web Part limits is set to 100", True),
    ("7.2", "safecontrols", "Ensure the SafeControls list is set to the minimum set of controls needed", True),
    ("7.3", "pageparser", "Ensure compilation or scripting of database pages via PageParserPaths is prevented", True),
    ("7.4", "safemode", "Ensure the SafeMode CallStack and AllowPageLevelTrace parameters are false", True),
)

INVENTORY_2019 = (
    ("1.1", "asmx_acl", "Ensure access to SharePointEmailws.asmx is limited to only the server farm account", False),
    ("1.2", "ca_tls", "Ensure that the SharePoint Central Administration Site is TLS-enabled", False),
    ("1.3", "ca_ip", "Ensure specific whitelisted IP addresses, IP address ranges, and/or domains are used to access the Central Administration site", False),
    ("1.4", "iis_auth", "Ensure that the underlying Internet Information Services (IIS) Authentication Providers are configured securely", False),
    ("2.1", "blocked_types", "Ensure 'Blocked File Types' is configured to match the enterprise blacklist", True),
    ("2.2", "farm_local_groups", "Ensure the SharePoint farm service account is configured with the minimum privileges on the local server", True),
    ("2.3", "setup_ad_groups", "Ensure the SharePoint setup account is configured with the minimum privileges in Active Directory", False),
    ("2.4", "setup_sql_roles", "Ensure the SharePoint setup account is configured with the minimum privileges on SQL Server", True),
    ("2.5", "farm_sql_roles", "Ensure the SharePoint farm service account is configured with the minimum privileges on SQL Server", True),
    ("2.6", "separate_ou", "Ensure a separate organizational unit (OU) in Active Directory exists for SharePoint objects", True),
    ("2.7", "ca_not_external", "Ensure the SharePoint Central Administration site is not accessible from external connections", True),
    ("2.8", "sql_roles_used", "Ensure Dbcreator and Securityadmin roles are only used as needed", False),
    ("2.9", "online_gallery", "Ensure that the SharePoint Online Web Part Gallery component is configured with the secure setting", True),
    ("3.1", "secondary_admin", "Ensure a secondary SharePoint site collection administrator has been defined on each site collection", True),
    ("3.2", "isolation_boundary", "Ensure SharePoint implements an information system isolation boundary", False),
    ("3.3", "layered_security", "Ensure SharePoint implements security functions as a layered structure", False),
    ("3.4", "irm", "Ensure SharePoint identifies data type, specification, and usage when transferring information", False),
    ("3.5", "antivirus", "Ensure SharePoint-specific malware protection is configured", True),
    ("3.6", "browser_file_handling", "Ensure SharePoint is configured with \"Strict\" browser file handling", True),
    ("3.7", "connection_limits", "Ensure SharePoint is set to reject or delay network traffic generated above acceptable limits", False),
    ("3.8", "onedrive", "Ensure On-Premise SharePoint servers are configured without OneDrive redirection", True),
    ("3.9", "reverse_proxy", "Ensure SharePoint application servers are protected by a reverse proxy", False),
    ("3.10", "db_segregation", "Ensure SharePoint database servers are segregated from application servers", False),
    ("3.11", "ca_not_dmz", "Ensure the SharePoint Central Administration interface is not hosted in the DMZ", True),
    ("4.1", "banner", "Ensure SharePoint displays an approved system use notification message or banner", True),
    ("4.2", "claims", "Ensure claims-based authentication is used for all web applications and zones", True),
    ("4.3", "kerberos", "Ensure Windows Authentication uses Kerberos and not NTLM", False),
    ("4.4", "anonymous", "Ensure Anonymous authentication is denied", False),
    ("5.1", "diagnostic_logging", "Ensure auditable events and diagnostic tracking settings are configured", True),
    ("5.2", "session_audit", "Ensure remote sessions for accessing security functions are audited", False),
    ("6.1", "sql_port", "Ensure the SQL Server component to SharePoint listens on a non-default port", False),
    ("6.2", "https", "Ensure SharePoint is configured with HTTPS connections", True),
    ("6.3", "session_timeout", "Ensure SharePoint user sessions are terminated on logoff and after idle time", False),
    ("7.1", "maxzoneparts", "Ensure that the MaxZoneParts setting for Web Parts is configured", False),
    ("7.2", "safecontrols", "Ensure the SafeControls list is set to the minimum set of controls needed", True),
    ("7.3", "pageparser", "Ensure compilation or scripting of database pages via PageParserPaths is prevented", True),
    ("7.4", "safemode", "Ensure the SafeMode CallStack and AllowPageLevelTrace parameters are false", True),
)

EDITIONS: Dict[str, Dict[str, Any]] = {
    "2016": {"label": BENCHMARK_2016, "controls": INVENTORY_2016},
    "2019": {"label": BENCHMARK_2019, "controls": INVENTORY_2019},
}


# ── data access ────────────────────────────────────────────────────────────

def _list(dump: str, name: str) -> List[Dict[str, Any]]:
    return [v for v in as_list(json_section(dump, name)) if isinstance(v, dict)]


def _obj(dump: str, name: str) -> Dict[str, Any]:
    value = json_section(dump, name)
    return value if isinstance(value, dict) else {}


def _truthy(value: Any) -> bool:
    return value in (True, 1, "1", "True", "true")


def _webapps(dump: str) -> List[Dict[str, Any]]:
    return _list(dump, "SP_WEBAPPS")


def _sites(dump: str) -> List[Dict[str, Any]]:
    return _list(dump, "SP_SITES")


def _iis(dump: str) -> List[Dict[str, Any]]:
    return _list(dump, "SP_IIS")


def _webconfig(dump: str) -> List[Dict[str, Any]]:
    return _list(dump, "SP_WEBCONFIG")


def _sharepoint_iis_sites(dump: str) -> List[Dict[str, Any]]:
    """The IIS sites that host a SharePoint web application (by server comment)."""
    names = set()
    for app in _webapps(dump):
        for name in as_list(app.get("IisSites")):
            if name:
                names.add(str(name))
    return [site for site in _iis(dump) if str(site.get("Name")) in names]


def _evidence_list(rows: List[Dict[str, Any]], fields: List[str], limit: int = 12) -> str:
    lines = []
    for row in rows[:limit]:
        lines.append(", ".join(f"{f}={row.get(f)}" for f in fields))
    return "\n".join(lines) or "(no rows collected)"


# ── checks ─────────────────────────────────────────────────────────────────

BROAD_PRINCIPALS = ("everyone", "authenticated users", "domain users", "users", "builtin\\users")


def _asmx_acl(dump: str) -> bool:
    entries = _list(dump, "SP_ASMX")
    if not entries:
        return False
    for entry in entries:
        identity = str(entry.get("Identity") or "").lower()
        rights = str(entry.get("Rights") or "").lower()
        if (str(entry.get("Type") or "").lower() == "allow"
                and any(p == identity or identity.endswith("\\" + p) for p in BROAD_PRINCIPALS)
                and any(r in rights for r in ("modify", "fullcontrol", "write"))):
            return False
    return True


def _ca_tls(dump: str) -> bool:
    bindings = as_list(_obj(dump, "SP_CA").get("Bindings"))
    return any(str(b).lower().startswith("https|") for b in bindings)


def _ca_ip(dump: str) -> bool:
    restrictions = as_list(_obj(dump, "SP_CA").get("IpRestrictions"))
    return any("|true" in str(r).lower() for r in restrictions)


def _iis_auth(dump: str) -> bool:
    sites = _sharepoint_iis_sites(dump)
    if not sites:
        return False
    for site in sites:
        if not _truthy(site.get("WindowsAuthEnabled")):
            return False
        if "negotiate" not in str(site.get("Providers") or "").lower():
            return False
    return True


def _farm_local_groups(dump: str) -> bool:
    groups = [str(g) for g in as_list(json_section(dump, "SP_LOCALGROUPS")) if isinstance(g, str)]
    allowed = {"WSS_RESTRICTED_WPG", "WSS_ADMIN_WPG", "WSS_WPG"}
    return bool(groups) and set(groups).issubset(allowed)


def _secondary_admin(dump: str) -> bool:
    sites = _sites(dump)
    if not sites:
        return False
    return all(str(site.get("SecondaryContact") or "").strip() for site in sites)


def _antivirus(dump: str) -> bool:
    apps = _webapps(dump)
    if not apps:
        return False
    return all(_truthy(a.get("ScanOnUpload")) and _truthy(a.get("ScanOnDownload"))
               and _truthy(a.get("AttemptToClean")) for a in apps)


def _browser_file_handling(dump: str) -> bool:
    apps = _webapps(dump)
    if not apps:
        return False
    return all(str(a.get("BrowserFileHandling") or "").lower() == "strict" for a in apps)


def _connection_limits(dump: str) -> bool:
    sites = _sharepoint_iis_sites(dump)
    if not sites:
        return False
    for site in sites:
        for field in ("ConnectionTimeout", "MaxBandwidth", "MaxConnections"):
            value = site.get(field)
            if value in (None, "", 0, "0"):
                return False
    return True


def _onedrive(dump: str) -> bool:
    from app.modules.benchmark.rules import section
    raw = section(dump, "SP_PROFILE")
    if not raw.strip() or raw.startswith(("CMD_ERROR", "PS_ERROR", "SSH_ERROR")):
        return False  # not collected: cannot be read as compliant
    profiles = _list(dump, "SP_PROFILE")
    if not profiles:
        return True  # no User Profile service application: nothing redirects to OneDrive
    return all(not str(p.get("MySiteHostLocation") or "").strip() for p in profiles)


def _claims(dump: str) -> bool:
    apps = _webapps(dump)
    if not apps:
        return False
    return all(_truthy(a.get("Claims")) for a in apps)


def _kerberos(dump: str) -> bool:
    sites = _sharepoint_iis_sites(dump)
    if not sites:
        return False
    for site in sites:
        providers = str(site.get("Providers") or "").lower()
        if "negotiate" not in providers or "ntlm" in providers:
            return False
    return True


def _anonymous(dump: str) -> bool:
    sites = _sharepoint_iis_sites(dump)
    if not sites:
        return False
    return all(not _truthy(site.get("AnonymousEnabled")) for site in sites)


def _https(dump: str) -> bool:
    sites = _sharepoint_iis_sites(dump)
    if not sites:
        return False
    return all(any(str(b).lower().startswith("https|") for b in as_list(site.get("Bindings")))
               for site in sites)


def _session_timeout(dump: str) -> bool:
    apps = _webapps(dump)
    if not apps:
        return False
    for app in apps:
        if not _truthy(app.get("FormDigestEnabled")):
            return False
        minutes = app.get("FormDigestExpiresMinutes")
        try:
            if minutes is None or int(minutes) > 15:
                return False
        except (TypeError, ValueError):
            return False
    return True


def _maxzoneparts(dump: str, gate: str) -> bool:
    rows = [r for r in _webconfig(dump) if r.get("MaxZoneParts")]
    if not rows:
        return False
    for row in rows:
        try:
            value = int(row["MaxZoneParts"])
        except (TypeError, ValueError):
            return False
        if value <= 0:
            return False
        if gate == "2016" and value > 100:
            return False
    return True


def _pageparser(dump: str) -> bool:
    rows = _webconfig(dump)
    if not rows:
        return False
    for row in rows:
        for entry in as_list(row.get("PageParserPaths")):
            parts = str(entry).split("|")
            virtual = parts[0] if parts else ""
            script = parts[1].lower() if len(parts) > 1 else ""
            if virtual.strip() == "*" or script == "true":
                return False
    return True


def _safemode(dump: str) -> bool:
    rows = _webconfig(dump)
    if not rows:
        return False
    for row in rows:
        if str(row.get("CallStack") or "").lower() not in ("false", ""):
            return False
        if str(row.get("AllowPageLevelTrace") or "").lower() not in ("false", ""):
            return False
    return True


# ── evidence ───────────────────────────────────────────────────────────────

def _ev_asmx(dump: str) -> str:
    return _evidence_list(_list(dump, "SP_ASMX"), ["Identity", "Rights", "Type"])


def _ev_ca(dump: str) -> str:
    ca = _obj(dump, "SP_CA")
    return f"URL: {ca.get('Url')}\nBindings: {as_list(ca.get('Bindings'))}\nIP restrictions: {as_list(ca.get('IpRestrictions'))}"


def _ev_iis(dump: str) -> str:
    return _evidence_list(_sharepoint_iis_sites(dump),
                          ["Name", "WindowsAuthEnabled", "Providers", "AnonymousEnabled"])


def _ev_groups(dump: str) -> str:
    return f"Farm account's WSS_* groups: {as_list(json_section(dump, 'SP_LOCALGROUPS'))}"


def _ev_webapps(dump: str, fields: List[str]) -> str:
    return _evidence_list(_webapps(dump), ["Name"] + fields)


def _ev_sites(dump: str) -> str:
    return _evidence_list(_sites(dump), ["Url", "Owner", "SecondaryContact"])


def _ev_profile(dump: str) -> str:
    return _evidence_list(_list(dump, "SP_PROFILE"), ["Name", "MySiteHostLocation"])


def _ev_webconfig(dump: str, fields: List[str]) -> str:
    return _evidence_list(_webconfig(dump), ["Site"] + fields)


def _ev_limits(dump: str) -> str:
    return _evidence_list(_sharepoint_iis_sites(dump),
                          ["Name", "ConnectionTimeout", "MaxBandwidth", "MaxConnections"])


# ── remediation ────────────────────────────────────────────────────────────

REMEDIATION: Dict[str, str] = {
    "asmx_acl": "On SharePointEmailws.asmx in the ISAPI folder, grant Modify only to the farm "
                "account / WSS_RESTRICTED_WPG and remove Everyone, Users and Authenticated Users.",
    "ca_tls": "In IIS Manager bind the SharePoint Central Administration v4 site to HTTPS with a "
              "valid certificate (Port, Host name and SSL certificate filled in).",
    "ca_ip": "In IIS Manager open IP Address and Domain Restrictions on the Central Administration "
             "site and add only the administration networks, with 'Deny' as the default.",
    "iis_auth": "In IIS Manager enable Windows Authentication on each SharePoint site and set the "
                "providers to Negotiate.",
    "blocked_types": "Central Administration > Security > Define blocked file types: add the "
                     "enterprise blacklist to every web application.",
    "farm_local_groups": "Make the farm service account a member of only WSS_RESTRICTED_WPG, "
                         "WSS_ADMIN_WPG and WSS_WPG on the SharePoint servers.",
    "setup_ad_groups": "Keep the SharePoint setup account a member of Domain Users only in Active "
                       "Directory.",
    "prohibit_transfer": "Enable the Information Rights Management / data-loss-prevention controls "
                         "the organisation requires for unsanctioned content transfer.",
    "setup_sql_roles": "On SQL Server give the setup account only dbcreator and securityadmin.",
    "farm_sql_roles": "On SQL Server give the farm account only dbcreator and securityadmin.",
    "separate_ou": "Create a dedicated OU for SharePoint objects and grant write access only to the "
                   "Directory Management Service account.",
    "ca_not_external": "Block the Central Administration port at the firewall and publish the site "
                       "only on the management network.",
    "sql_roles_used": "Review the members of the dbcreator and securityadmin fixed server roles and "
                      "remove every login that does not need them.",
    "online_gallery": "Central Administration > Security > Manage Web Part Security: enable "
                      "'Prevents users from accessing the Online Web Part Gallery' for every web "
                      "application.",
    "secondary_admin": "For each site collection set a Secondary Site Collection Administrator "
                       "(Application Management > Change Site Collection Administrators).",
    "isolation_boundary": "Place the farm in its own network boundary and document the boundary.",
    "layered_security": "Keep Central Administration and the servers on a management network that is "
                        "reached only through VPN.",
    "irm": "Central Administration > Security > Configure information rights management: enable IRM "
           "with the organisation's RMS server.",
    "antivirus": "Central Administration > Security > Manage antivirus settings: enable scan on "
                 "upload, scan on download and attempt to clean.",
    "browser_file_handling": "Central Administration > Application Management > Manage web "
                             "applications > General Settings: set Browser File Handling to Strict.",
    "connection_limits": "In IIS Manager set Connection Time-out, Maximum Bandwidth and Maximum "
                         "Concurrent Connections on every site.",
    "onedrive": "Central Administration > Configure OneDrive and Site links: leave the My Site URL "
                "empty on an on-premises farm.",
    "reverse_proxy": "Put the application servers behind a reverse proxy that terminates HTTPS.",
    "db_segregation": "Move the SharePoint databases to their own secured network zone.",
    "ca_not_dmz": "Host the Central Administration site on an internal server, never in the DMZ.",
    "banner": "Add the approved system-use notification to every web application.",
    "claims": "Set every web application's authentication provider to Claims Based Authentication.",
    "kerberos": "For every zone enable Integrated Windows authentication with Negotiate (Kerberos) "
                "and remove NTLM from the providers.",
    "anonymous": "Clear 'Enable anonymous access' on every zone of every web application.",
    "diagnostic_logging": "Central Administration > Monitoring > Configure Diagnostic Logging: match "
                          "the categories and trace levels in the system security plan.",
    "session_audit": "Enable the required events in each site collection's audit settings.",
    "sql_port": "Configure the SQL Server instance to listen on a non-default port and update the "
                "SharePoint farm's database connections.",
    "https": "Publish every web application over HTTPS and redirect HTTP to it.",
    "session_timeout": "Manage web applications > General Settings: set Web Page Security "
                       "Validation to On with an expiry of 15 minutes.",
    "maxzoneparts": "In each site's web.config set <WebPartLimits MaxZoneParts=\"100\" .../> and run "
                    "iisreset.",
    "safecontrols": "Remove SafeControl entries the farm does not need and set AllowRemoteDesigner "
                    "to False.",
    "pageparser": "Remove PageParserPath entries that use VirtualPath=\"*\" or "
                  "AllowServerSideScript=\"true\" from web.config.",
    "safemode": "In each site's web.config set <SafeMode CallStack=\"false\" "
                "AllowPageLevelTrace=\"false\" .../>.",
}


# ── build ──────────────────────────────────────────────────────────────────

DATA_SECTIONS: Dict[str, List[str]] = {
    "asmx_acl": ["SP_ASMX"],
    "ca_tls": ["SP_CA"],
    "ca_ip": ["SP_CA"],
    "iis_auth": ["SP_IIS", "SP_WEBAPPS"],
    "kerberos": ["SP_IIS", "SP_WEBAPPS"],
    "anonymous": ["SP_IIS", "SP_WEBAPPS"],
    "https": ["SP_IIS", "SP_WEBAPPS"],
    "connection_limits": ["SP_IIS", "SP_WEBAPPS"],
    "farm_local_groups": ["SP_LOCALGROUPS"],
    "secondary_admin": ["SP_SITES"],
    "antivirus": ["SP_WEBAPPS"],
    "claims": ["SP_WEBAPPS"],
    "browser_file_handling": ["SP_WEBAPPS"],
    "session_timeout": ["SP_WEBAPPS"],
    "onedrive": ["SP_PROFILE"],
    "pageparser": ["SP_WEBCONFIG"],
    "safemode": ["SP_WEBCONFIG"],
    "maxzoneparts": ["SP_WEBCONFIG"],
}


def _rule(sec: str, key: str, title: str, automated: bool, gate: str,
          check: Callable[[str], bool], evidence: Callable[[str], str]) -> BenchmarkRule:
    severity = "high" if key in ("asmx_acl", "ca_tls", "ca_ip", "kerberos", "anonymous", "https",
                                 "claims", "antivirus") else "medium"
    return BenchmarkRule(
        id=f"SP-{gate}-{sec}",
        section=sec,
        title=title,
        severity=severity,
        level="L1",
        check_fn=check,
        evidence_fn=evidence,
        remediation=REMEDIATION.get(key, "See the CIS benchmark."),
        description=title,
        manual=not automated,
        data_sections=list(DATA_SECTIONS.get(key, [])),
        source="CIS",
    )


def build_rules(gate: str = "2019") -> List[BenchmarkRule]:
    edition = EDITIONS.get(gate, EDITIONS["2019"])
    rules: List[BenchmarkRule] = []
    for sec, key, title, _document_status in edition["controls"]:
        # A control is scored only when the dump can decide it. The documents
        # mark some of these "Scored", but the decision needs the
        # organisation's own baseline (the blocked-file-type list, the SSP's
        # diagnostic categories) or a network fact the collector cannot see;
        # those are reported with their evidence for a reviewer, never scored.
        automated = key in _checks or key == "maxzoneparts"
        if key == "maxzoneparts":
            check = lambda d, g=gate: _maxzoneparts(d, g)
        else:
            check = _checks.get(key, lambda d: False)
        rules.append(_rule(sec, key, title, automated, gate, check,
                           _evidence.get(key, lambda d: "")))
    return rules


_checks: Dict[str, Callable[[str], bool]] = {
    "asmx_acl": _asmx_acl,
    "ca_tls": _ca_tls,
    "ca_ip": _ca_ip,
    "iis_auth": _iis_auth,
    "farm_local_groups": _farm_local_groups,
    "secondary_admin": _secondary_admin,
    "antivirus": _antivirus,
    "browser_file_handling": _browser_file_handling,
    "connection_limits": _connection_limits,
    "onedrive": _onedrive,
    "claims": _claims,
    "kerberos": _kerberos,
    "anonymous": _anonymous,
    "https": _https,
    "session_timeout": _session_timeout,
    "pageparser": _pageparser,
    "safemode": _safemode,
}

_evidence: Dict[str, Callable[[str], str]] = {
    "asmx_acl": _ev_asmx,
    "ca_tls": _ev_ca,
    "ca_ip": _ev_ca,
    "iis_auth": _ev_iis,
    "farm_local_groups": _ev_groups,
    "secondary_admin": _ev_sites,
    "antivirus": lambda d: _ev_webapps(d, ["ScanOnUpload", "ScanOnDownload", "AttemptToClean"]),
    "browser_file_handling": lambda d: _ev_webapps(d, ["BrowserFileHandling"]),
    "connection_limits": _ev_limits,
    "onedrive": _ev_profile,
    "claims": lambda d: _ev_webapps(d, ["Claims"]),
    "kerberos": _ev_iis,
    "anonymous": _ev_iis,
    "https": lambda d: _evidence_list(_sharepoint_iis_sites(d), ["Name", "Bindings"]),
    "session_timeout": lambda d: _ev_webapps(d, ["FormDigestEnabled", "FormDigestExpiresMinutes"]),
    "pageparser": lambda d: _ev_webconfig(d, ["PageParserPaths"]),
    "safemode": lambda d: _ev_webconfig(d, ["CallStack", "AllowPageLevelTrace"]),
    "maxzoneparts": lambda d: _ev_webconfig(d, ["MaxZoneParts"]),
}


def _gate_for_build(build: str) -> str:
    """16.0.10xxx and above is SharePoint 2019/Subscription Edition; the 4xxx-5xxx
    builds are SharePoint 2016."""
    parts = (build or "").split(".")
    if len(parts) >= 3:
        try:
            return "2019" if int(parts[2]) >= 10000 else "2016"
        except ValueError:
            pass
    return "2019"


def rules_for(dump: str) -> List[BenchmarkRule]:
    from app.modules.benchmark.rules import section
    raw = section(dump, "SP_FARM")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"SharePoint did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("SharePoint could not be queried: no farm information")
    build = str((json_section(dump, "SP_FARM") or {}).get("BuildVersion") or "")
    return build_rules(_gate_for_build(build))


def all_rules() -> List[BenchmarkRule]:
    return build_rules("2016") + build_rules("2019")


def benchmark_for(dump: str) -> str:
    farm = json_section(dump, "SP_FARM") or {}
    return EDITIONS[_gate_for_build(str(farm.get("BuildVersion") or ""))]["label"]


def describe(dump: str) -> str:
    farm = json_section(dump, "SP_FARM") or {}
    build = farm.get("BuildVersion") or "unknown"
    return f"SharePoint Server {_gate_for_build(str(build))} (build {build})"
