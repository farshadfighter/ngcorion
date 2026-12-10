"""
IIS rules after the CIS Microsoft IIS benchmarks: 1 basic configuration,
2 authentication and authorisation, 3 ASP.NET, 4 request filtering, 5 logging,
6 FTP, 7 transport encryption (SCHANNEL).

Three documents are carried - IIS 10 v1.2.1, IIS 8 v1.5.0 and IIS 7 v1.8.0 -
and the version the host reports in InetStp selects the one that applies, with
that document's own numbering, levels and Automated/Manual status. Sections 1
to 4 are numbered the same in all three; section 7 is not: the IIS 7 document
asks for TLS 1.0 and 1.1 to be enabled, carries separate cipher-ordering
controls for 7.0 and 7.5 and still counts RC2 and 3DES, and the IIS 10
document dropped RC2 and 3DES and moved the ordering control to 7.12.

Checks that the benchmark makes per site are evaluated on every site's
effective configuration (its own web.config included).
"""

import re
from typing import Any, Dict, List, Optional, Tuple

from app.modules.benchmark.rules import BenchmarkRule, as_list, json_section, section
from app.modules.windows.audit import rules as W

from .audit import iis7, iis8, iis10

JSON_SECTIONS = frozenset({"OS_VERSION", "IIS_SERVER", "IIS_SITES", "IIS_HOST", "SCHANNEL", "IIS_CRYPTO"})
STRONG_MACHINE_KEY = ("HMACSHA256", "HMACSHA384", "HMACSHA512")
# The .NET 3.5 document accepts SHA1 (its default) or a stronger method; only an
# unset/"Auto" value is a finding there.
MACHINE_KEY_35 = ("SHA1",) + STRONG_MACHINE_KEY
# Every RC4 suite the benchmark's single 7.9 control covers.
RC4_CIPHERS = ("RC4 40/128", "RC4 56/128", "RC4 64/128", "RC4 128/128")
# The RC2 suites the IIS 7 and IIS 8 documents ask to disable.
RC2_CIPHERS = ("RC2 40/128", "RC2 56/128", "RC2 128/128")
LOW_TRUST = ("Medium", "Low", "Minimal")


def server(d: str) -> Dict[str, Any]:
    v = json_section(d, "IIS_SERVER")
    return v if isinstance(v, dict) else {}


def sites(d: str) -> List[Dict[str, Any]]:
    v = json_section(d, "IIS_SITES")
    return [s for s in as_list((v or {}).get("Sites")) if isinstance(s, dict)] if isinstance(v, dict) else []


def pools(d: str) -> List[Dict[str, Any]]:
    v = json_section(d, "IIS_SITES")
    return [p for p in as_list((v or {}).get("Pools")) if isinstance(p, dict)] if isinstance(v, dict) else []


def host(d: str) -> Dict[str, Any]:
    v = json_section(d, "IIS_HOST")
    return v if isinstance(v, dict) else {}


def feature(d: str, name: str) -> bool:
    return bool((host(d).get("Features") or {}).get(name))


def schannel(d: str, key: str) -> Optional[Dict[str, Any]]:
    v = json_section(d, "SCHANNEL")
    return (v or {}).get(key) if isinstance(v, dict) else None


def true(v) -> bool:
    return str(v).strip().lower() == "true"


def false(v) -> bool:
    return str(v).strip().lower() == "false"


def num(v) -> Optional[int]:
    """An integer value, or None."""
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _names(items, limit=20) -> str:
    items = list(items)
    if not items:
        return "none"
    return ", ".join(str(i) for i in items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def https_sites(d):
    return [s for s in sites(d) if any(b.get("Protocol") == "https" for b in as_list(s.get("Bindings")))]


def _no_host(binding) -> bool:
    info = str(binding.get("Info") or "")
    return binding.get("Protocol") in ("http", "https") and info.rsplit(":", 1)[-1] == ""


def _on_system_drive(path: str, d: str) -> bool:
    drive = str(host(d).get("SystemDrive") or "C:").upper()
    p = str(path or "")
    return p.upper().startswith(drive) or p.upper().startswith("%SYSTEMDRIVE%")


# SCHANNEL ───────────────────────────────────────────────────────────────────

def protocol_disabled(d, name) -> bool:
    k = schannel(d, f"Protocols\\{name}\\Server") or {}
    return k.get("Enabled") == 0 and k.get("DisabledByDefault") == 1


def protocol_enabled(d, name) -> bool:
    k = schannel(d, f"Protocols\\{name}\\Server") or {}
    return k.get("Enabled") not in (None, 0) and k.get("DisabledByDefault") == 0


def cipher_disabled(d, name) -> bool:
    return (schannel(d, f"Ciphers\\{name}") or {}).get("Enabled") == 0


def cipher_enabled(d, name) -> bool:
    return (schannel(d, f"Ciphers\\{name}") or {}).get("Enabled") not in (None, 0)


def crypto_key_readers(d) -> List[str]:
    """The principals the ACL of the iisWasKey grants read access to."""
    v = json_section(d, "IIS_CRYPTO")
    return [str(x) for x in as_list(v)] if isinstance(v, list) else []


def _sch_ev(*keys):
    return lambda d: "; ".join(f"{k}: {schannel(d, k)}" for k in keys) + " (absent = Windows default)"


# rule builders ──────────────────────────────────────────────────────────────

# One entry per control, keyed by the number the IIS 10 document (v1.2.1)
# gives it. The key never changes; the report prints the number the edition in
# use actually prints, which is the same for most controls and different where
# the IIS 7 and IIS 8 documents number section 7 their own way.
SPECS: Dict[str, Dict[str, Any]] = {}


def _spec(key, severity, check, evidence, remediation, sections=(), unavailable=None):
    SPECS[key] = {"severity": severity, "check": check, "evidence": evidence,
                  "remediation": remediation, "sections": list(sections), "unavailable": unavailable}


def _manual(key, severity, guidance):
    """A control the audit cannot decide. It is reported for review, not scored
    as a failure: `check` never runs, and the manual flag is what keeps the
    report honest about a server that may well be compliant."""
    _spec(key, severity, lambda d: False, lambda d: f"Manual verification: {guidance}", guidance)
    SPECS[key]["manual"] = True


def _server_value(key, severity, field, ok, remediation, unavailable=True):
    _spec(key, severity, lambda d: ok(server(d).get(field)),
          lambda d: f"{field} = {server(d).get(field)!r}", remediation, ["IIS_SERVER"],
          unavailable=(lambda d: f"{field}: the section is not available on this server"
                       if server(d).get(field) == "N/A" else None) if unavailable else None)


def _server_and_sites(key, severity, field, bad, remediation):
    """A value checked at the server and in every site's effective configuration."""
    def offenders(d):
        """The server and sites whose setting is not acceptable."""
        out = []
        if bad(server(d).get(field)):
            out.append(f"server ({server(d).get(field)})")
        out += [f"{s.get('Name')} ({s.get(field)})" for s in sites(d) if bad(s.get(field))]
        return out
    _spec(key, severity, lambda d: not offenders(d),
          lambda d: f"{field} not compliant at: " + _names(offenders(d)), remediation,
          ["IIS_SERVER", "IIS_SITES"])


def _register_specs() -> None:
    S, ST, H = ["IIS_SERVER"], ["IIS_SITES"], ["IIS_HOST"]

    # 1 Basic configuration ───────────────────────────────────────────────
    _spec("1.1", "medium",
          lambda d: not [s for s in sites(d) if _on_system_drive(s.get("PhysicalPath"), d)],
          lambda d: "Sites on the system drive: " + _names(
              f"{s['Name']} ({s.get('PhysicalPath')})" for s in sites(d) if _on_system_drive(s.get("PhysicalPath"), d)),
          "Move site content to a separate data volume and update each site's physical path.", ST + H)
    _spec("1.2", "low",
          lambda d: not [s for s in sites(d) if any(_no_host(b) for b in as_list(s.get("Bindings")))],
          lambda d: "Bindings without a host name: " + _names(
              f"{s['Name']} {b.get('Protocol')} {b.get('Info')}" for s in sites(d)
              for b in as_list(s.get("Bindings")) if _no_host(b)),
          "Give every http/https binding a host name.", ST)
    _server_and_sites("1.3", "medium", "DirBrowse", true,
                      "Disable directory browsing at the server and in every site.")
    _spec("1.4", "medium",
          lambda d: all(p.get("Identity") == "ApplicationPoolIdentity" for p in pools(d)),
          lambda d: "Pools with another identity: " + _names(
              f"{p['Name']} ({p.get('Identity')})" for p in pools(d) if p.get("Identity") != "ApplicationPoolIdentity"),
          "Set processModel.identityType to ApplicationPoolIdentity.", ST)
    _spec("1.5", "medium",
          lambda d: len({s.get("AppPool") for s in sites(d)}) == len(sites(d)),
          lambda d: "Pools shared by several sites: " + _names(sorted(
              {s.get("AppPool") for s in sites(d) if [x.get("AppPool") for x in sites(d)].count(s.get("AppPool")) > 1})),
          "Give each site its own application pool.", ST)
    _server_value("1.6", "medium", "AnonymousUser", lambda v: v == "",
                  "Set the anonymous user identity to the application pool identity (userName \"\").")
    _spec("1.7", "medium",
          lambda d: not feature(d, "Web-DAV-Publishing"),
          lambda d: f"Web-DAV-Publishing installed = {feature(d, 'Web-DAV-Publishing')}",
          "Uninstall-WindowsFeature Web-DAV-Publishing", H)

    # 2 Authentication and authorisation ──────────────────────────────────
    _spec("2.1", "medium",
          lambda d: server(d).get("AuthorizationAllowAll") is False,
          lambda d: f"Server-level 'Allow All Users' rule present = {server(d).get('AuthorizationAllowAll')}",
          "Replace the server-wide 'Allow All Users' rule with rules for the roles that need access, set per site.", S)
    _manual("2.2", "high", "Require authentication on administrative and sensitive paths of each application.")
    _server_value("2.3", "medium", "FormsRequireSsl", true, "Set system.web/authentication/forms requireSSL = true.")
    _server_value("2.4", "medium", "FormsCookieless", lambda v: v == "UseCookies",
                  "Set system.web/authentication/forms cookieless = UseCookies.")
    _server_value("2.5", "medium", "FormsProtection", lambda v: v == "All",
                  "Set system.web/authentication/forms protection = All.")
    _spec("2.6", "high",
          lambda d: not true(server(d).get("BasicAuth")) or "Ssl" in str(server(d).get("AccessSslFlags") or ""),
          lambda d: f"Basic authentication = {server(d).get('BasicAuth')}, sslFlags = {server(d).get('AccessSslFlags')!r}",
          "Require SSL wherever basic authentication is enabled.", S)
    _server_value("2.7", "high", "PasswordFormat", lambda v: v != "Clear",
                  "Set system.web/authentication/forms/credentials passwordFormat to SHA1 or remove the credentials.")
    _spec("2.8", "high",
          lambda d: server(d).get("FormsCredentialUsers") is False,
          lambda d: f"Users stored in <credentials> = {server(d).get('FormsCredentialUsers')}",
          "Move users out of system.web/authentication/forms/credentials into a membership store.", S)

    # 3 ASP.NET ───────────────────────────────────────────────────────────
    _server_value("3.1", "medium", "Retail", true, "Set <deployment retail=\"true\" /> in machine.config.")
    _server_and_sites("3.2", "medium", "Debug", true,
                      "Set system.web/compilation debug = false at the server and in every site.")
    _server_and_sites("3.3", "medium", "CustomErrors", lambda v: v == "Off",
                      "Set system.web/customErrors mode to RemoteOnly or On.")
    _server_and_sites("3.4", "medium", "ErrorMode", lambda v: v == "Detailed",
                      "Set system.webServer/httpErrors errorMode to DetailedLocalOnly or Custom.")
    _server_and_sites("3.5", "medium", "Trace", true, "Set system.web/trace enabled = false.")
    _server_value("3.6", "medium", "SessionCookieless", lambda v: v == "UseCookies",
                  "Set system.web/sessionState cookieless = UseCookies.")
    _server_value("3.7", "medium", "HttpOnlyCookies", true, "Set system.web/httpCookies httpOnlyCookies = true.")
    _server_value("3.8", "medium", "MachineKeyValidation", lambda v: v in MACHINE_KEY_35,
                  "Set system.web/machineKey validation = SHA1 (or a stronger method) for .NET 3.5 applications.")
    _server_value("3.9", "medium", "MachineKeyValidation", lambda v: v in STRONG_MACHINE_KEY,
                  "Set system.web/machineKey validation = HMACSHA256.")
    _server_value("3.10", "medium", "TrustLevel", lambda v: v in LOW_TRUST,
                  "Set system.web/trust level to Medium (or lower) where applications allow it.")
    _server_value("3.11", "low", "XPoweredByHeader", lambda v: v is False, "Remove the X-Powered-By custom header.")
    _server_value("3.12", "low", "RemoveServerHeader", true,
                  "Set system.webServer/security/requestFiltering removeServerHeader = true.")
    # v1.8.0's 3.11 and v1.5.0's 3.11: revoke the IIS_IUSRS read access to the
    # iisWasKey. v1.2.1 replaced this control with the two header controls above.
    _spec("3.11enc", "medium",
          lambda d: not any("IIS_IUSRS" in reader for reader in crypto_key_readers(d)),
          lambda d: ("Readers of the iisWasKey: " + _names(crypto_key_readers(d))
                     if crypto_key_readers(d) else "The iisWasKey was not found on this host"),
          "Revoke IIS_IUSRS on the iisWasKey: aspnet_regiis.exe -pr iisWasKey IIS_IUSRS (for every .NET "
          "Framework version installed).", ["IIS_CRYPTO"],
          unavailable=lambda d: "IIS_CRYPTO: the key's access list could not be read"
          if section(d, "IIS_CRYPTO").startswith("PS_ERROR") else None)

    # 4 Request filtering ─────────────────────────────────────────────────
    _server_value("4.1", "medium", "MaxContentLength", lambda v: num(v) is not None and num(v) <= 30000000,
                  "Set requestLimits maxAllowedContentLength to 30000000 or less.")
    _server_value("4.2", "medium", "MaxUrl", lambda v: num(v) is not None and num(v) <= 4096,
                  "Set requestLimits maxUrl to 4096 or less.")
    _server_value("4.3", "medium", "MaxQueryString", lambda v: num(v) is not None and num(v) <= 2048,
                  "Set requestLimits maxQueryString to 2048 or less.")
    _server_value("4.4", "medium", "AllowHighBit", false, "Set requestFiltering allowHighBitCharacters = false.")
    _server_value("4.5", "medium", "AllowDoubleEscaping", false, "Set requestFiltering allowDoubleEscaping = false.")
    _spec("4.6", "medium",
          lambda d: false(server(d).get("TraceVerbAllowed")),
          lambda d: f"TRACE verb rule: allowed = {server(d).get('TraceVerbAllowed')!r} (N/A = no rule)",
          "Add a request-filtering verb rule TRACE allowed=false.", S)
    _server_value("4.7", "medium", "AllowUnlistedExt", false,
                  "Set fileExtensions allowUnlisted = false and list the extensions each application serves.")
    _spec("4.8", "high",
          lambda d: not ("Write" in str(server(d).get("HandlersAccessPolicy") or "") and re.search(
              r"Script|Execute", str(server(d).get("HandlersAccessPolicy") or ""))),
          lambda d: f"handlers accessPolicy = {server(d).get('HandlersAccessPolicy')!r}",
          "Set system.webServer/handlers accessPolicy to Read, Script.", S)
    _server_value("4.9", "high", "NotListedIsapis", false, "Set isapiCgiRestriction notListedIsapisAllowed = false.")
    _server_value("4.10", "high", "NotListedCgis", false, "Set isapiCgiRestriction notListedCgisAllowed = false.")
    _spec("4.11", "medium",
          lambda d: true(server(d).get("DynIpConcurrent")) or true(server(d).get("DynIpRate")),
          lambda d: (f"IP and Domain Restrictions installed = {feature(d, 'Web-IP-Security')}; denyByConcurrentRequests = "
                     f"{server(d).get('DynIpConcurrent')}, denyByRequestRate = {server(d).get('DynIpRate')}"),
          "Install Web-IP-Security and enable denyByConcurrentRequests / denyByRequestRate.", S + H)

    # 5 Logging ───────────────────────────────────────────────────────────
    _spec("5.1", "low",
          lambda d: not _on_system_drive(server(d).get("LogDirectory"), d),
          lambda d: f"Default log directory = {server(d).get('LogDirectory')}",
          "Point siteDefaults/logFile directory to a non-system volume.", S + H)
    _manual("5.2", "low", "Log the fields incident response needs (client IP, user, status, bytes, user agent, "
                          "X-Forwarded-For).")
    _server_value("5.3", "low", "LogTarget", lambda v: "ETW" in str(v or ""),
                  "Set siteDefaults/logFile logTargetW3C = File,ETW.")

    # 6 FTP ───────────────────────────────────────────────────────────────
    _spec("6.1", "high",
          lambda d: not feature(d, "Web-Ftp-Server") or (
              server(d).get("FtpControlChannel") == "SslRequire" and server(d).get("FtpDataChannel") == "SslRequire"),
          lambda d: (f"FTP installed = {feature(d, 'Web-Ftp-Server')}; control = {server(d).get('FtpControlChannel')}, "
                     f"data = {server(d).get('FtpDataChannel')}"),
          "Require SSL on the FTP control and data channels.", S + H)
    _spec("6.2", "medium",
          lambda d: not feature(d, "Web-Ftp-Server") or true(server(d).get("FtpDenyByFailure")),
          lambda d: f"FTP installed = {feature(d, 'Web-Ftp-Server')}; denyByFailure = {server(d).get('FtpDenyByFailure')}",
          "Enable FTP logon attempt restrictions (denyByFailure).", S + H)

    # 7 Transport encryption ──────────────────────────────────────────────
    _spec("7.1", "medium",
          lambda d: server(d).get("HstsHeader") is True or all(true(s.get("Hsts")) for s in https_sites(d)),
          lambda d: "HTTPS sites without HSTS: " + _names(s["Name"] for s in https_sites(d) if not true(s.get("Hsts"))),
          "Enable HSTS on every HTTPS site (max-age 31536000).", S + ST)
    for key, proto, sev in (("7.2", "SSL 2.0", "high"), ("7.3", "SSL 3.0", "high"),
                            ("7.4", "TLS 1.0", "medium"), ("7.5", "TLS 1.1", "medium")):
        _spec(key, sev, (lambda d, p=proto: protocol_disabled(d, p)), _sch_ev(f"Protocols\\{proto}\\Server"),
              f"Set SCHANNEL\\Protocols\\{proto}\\Server Enabled=0 and DisabledByDefault=1.", ["SCHANNEL"])
    # v1.8.0 asks for TLS 1.0 and 1.1 to be enabled (7.4, 7.6); v1.5.0 and v1.2.1
    # ask for them to be disabled.
    for key, proto in (("7.4E", "TLS 1.0"), ("7.5E", "TLS 1.1")):
        _spec(key, "medium", (lambda d, p=proto: protocol_enabled(d, p)), _sch_ev(f"Protocols\\{proto}\\Server"),
              f"Set SCHANNEL\\Protocols\\{proto}\\Server Enabled=1 and DisabledByDefault=0.", ["SCHANNEL"])
    _spec("7.6", "high", lambda d: protocol_enabled(d, "TLS 1.2"), _sch_ev("Protocols\\TLS 1.2\\Server"),
          "Set SCHANNEL\\Protocols\\TLS 1.2\\Server Enabled=1 and DisabledByDefault=0.", ["SCHANNEL"])
    for key, ciph in (("7.7", "NULL"), ("7.8", "DES 56/56")):
        _spec(key, "high", (lambda d, c=ciph: cipher_disabled(d, c)), _sch_ev(f"Ciphers\\{ciph}"),
              f"Set SCHANNEL\\Ciphers\\{ciph} Enabled=0.", ["SCHANNEL"])
    _spec("7.9", "high", lambda d: all(cipher_disabled(d, c) for c in RC4_CIPHERS),
          _sch_ev("Ciphers\\RC4"), "Set Enabled=0 for every SCHANNEL\\Ciphers\\RC4* entry.", ["SCHANNEL"])
    _spec("7.9RC2", "high", lambda d: all(cipher_disabled(d, c) for c in RC2_CIPHERS),
          _sch_ev("Ciphers\\RC2"), "Set Enabled=0 for every SCHANNEL\\Ciphers\\RC2* entry.", ["SCHANNEL"])
    _spec("7.10", "low", lambda d: cipher_disabled(d, "AES 128/128"), _sch_ev("Ciphers\\AES 128/128"),
          "Set SCHANNEL\\Ciphers\\AES 128/128 Enabled=0.", ["SCHANNEL"])
    _spec("7.11", "medium", lambda d: cipher_enabled(d, "AES 256/256"), _sch_ev("Ciphers\\AES 256/256"),
          "Set SCHANNEL\\Ciphers\\AES 256/256 Enabled=0xffffffff.", ["SCHANNEL"])
    _spec("7.11T3", "medium", lambda d: cipher_disabled(d, "Triple DES 168"), _sch_ev("Ciphers\\Triple DES 168"),
          "Set SCHANNEL\\Ciphers\\Triple DES 168 Enabled=0.", ["SCHANNEL"])
    for key in ("7.12", "7.14A", "7.15A"):
        _manual(key, "medium",
                "Order suites with ECDHE and AES-GCM first (Group Policy: SSL Cipher Suite Order).")


_register_specs()


# ── editions ─────────────────────────────────────────────────────────────

# The three documents uploaded for this family. The IIS 7 and IIS 8 documents
# are archives; they number section 7 differently and carry controls the IIS 10
# document dropped (RC2, 3DES, the separate ordering policies).
EDITIONS = {d.BENCHMARK: d for d in (iis7, iis8, iis10)}
NEWEST = iis10.BENCHMARK


def iis_version(dump: str) -> Tuple[int, int]:
    """"10.0" -> (10, 0); (0, 0) when the version could not be read."""
    m = re.match(r"(\d+)(?:\.(\d+))?", str(host(dump).get("IisVersion") or ""))
    return (int(m.group(1)), int(m.group(2) or 0)) if m else (0, 0)


def edition_for(version: Tuple[int, int]) -> Optional[str]:
    """The document for this IIS major version, or None when none covers it."""
    major = version[0]
    if major >= 10:
        return iis10.BENCHMARK
    if major == 8:
        return iis8.BENCHMARK
    if major == 7:
        return iis7.BENCHMARK
    return None


def benchmark_for(dump: str) -> str:
    return edition_for(iis_version(dump)) or NEWEST


def build_rules(edition: str = NEWEST) -> List[BenchmarkRule]:
    """The rules of one document: its own numbering, levels and assessment status."""
    doc = EDITIONS[edition]
    rules: List[BenchmarkRule] = []
    for key, sec, level, manual, title in doc.CONTROLS:
        spec = SPECS[key]
        rules.append(BenchmarkRule(
            id=f"IIS-{key}", section=sec, title=title, severity=spec["severity"],
            level=f"L{level}", check_fn=spec["check"], evidence_fn=spec["evidence"],
            remediation=spec["remediation"], description=title,
            manual=manual or bool(spec.get("manual")),
            data_sections=list(spec["sections"]), source="CIS",
            unavailable_fn=spec["unavailable"]))
    return rules


def all_rules() -> List[BenchmarkRule]:
    """Every control any of the three documents carries, in the newest one's order."""
    out = build_rules(NEWEST)
    seen = {r.id for r in out}
    for edition in (iis8.BENCHMARK, iis7.BENCHMARK):
        for rule in build_rules(edition):
            if rule.id not in seen:
                out.append(rule)
                seen.add(rule.id)
    return out


def rules_for(dump: str) -> List[BenchmarkRule]:
    """The rules for a dump; ValueError when IIS is not installed or its version has no document here."""
    raw = section(dump, "IIS_SERVER")
    if raw.startswith("PS_ERROR") and ("WebAdministration" in raw or "InetStp" in raw):
        raise ValueError("IIS is not installed on this host (the WebAdministration module is missing).")
    host_raw = section(dump, "IIS_HOST")
    if host_raw.startswith("PS_ERROR") and "InetStp" in host_raw:
        raise ValueError("IIS is not installed on this host.")
    version = iis_version(dump)
    edition = edition_for(version)
    if edition is None:
        raise ValueError(f"The IIS benchmarks here cover IIS 7, 8 and 10; this host reports IIS "
                         f"{'.'.join(str(n) for n in version) if version != (0, 0) else 'an unknown version'}.")
    return build_rules(edition)


def describe(dump: str) -> str:
    return f"IIS {host(dump).get('IisVersion')} on Windows Server {W._detect_version(dump)}, {len(sites(dump))} sites"
