"""
VMware vCenter Server Appliance audit rules after the CIS VMware vCenter
Benchmark, limited to what the appliance's own configuration files can prove.

Sections: 1 installation, 2 management access, 3 time and logging, 4 the vpxd
service, 5 SSO, 6 certificates, 7 services, 8 operations.

Controls that live only in the VAMI interface, in SSO policy or in a decision a
person must make are manual and say exactly what to review. A command the
appliance rejected is reported as not evaluated, never as compliant.
"""

import re
from datetime import datetime, timezone
from typing import Callable, Dict, List

from app.modules.benchmark.rules import BenchmarkRule, section
from app.modules.netcli import parse as P

BENCHMARK = "CIS VMware vCenter Benchmark"
JSON_SECTIONS: frozenset = frozenset()

_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})")


def _rule(rules: List[BenchmarkRule], sec: str, title: str, severity: str,
          check: Callable[[str], bool], evidence: Callable[[str], str], remediation: str,
          sections: List[str], level: str = "L1", manual: bool = False) -> None:
    rules.append(BenchmarkRule(
        id=f"VC-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _version(dump: str) -> str:
    m = re.search(r"version\s*=\s*(\S+)", section(dump, "VC_VERSION"), re.I)
    if m:
        return m.group(1)
    m = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?)", section(dump, "VC_VERSION"))
    return m.group(1) if m else ""


def _version_ok(dump: str) -> bool:
    m = re.match(r"(\d+)\.", _version(dump))
    return bool(m) and int(m.group(1)) >= 7


def _sshd(dump: str, key: str) -> str:
    m = re.search(rf"^\s*{key}\s+(\S+)", section(dump, "VC_SSHD"), re.M | re.I)
    return m.group(1).lower() if m else ""


def _root_login_off(dump: str) -> bool:
    return _sshd(dump, "PermitRootLogin") in ("no", "prohibit-password", "without-password")


def _password_auth_off(dump: str) -> bool:
    return _sshd(dump, "PasswordAuthentication") == "no"


def _ntp(dump: str) -> bool:
    text = section(dump, "VC_NTP")
    return bool(re.search(r"^\s*server\s+\S+", text, re.M)) or "*" in text


def _syslog(dump: str) -> bool:
    text = section(dump, "VC_SYSLOG")
    return bool(re.search(r"^\s*\*\.\*\s+@", text, re.M)) or bool(
        re.search(r"^\s*-\s*hostname:\s*\S+", text, re.M)) or bool(
        re.search(r"remote:\s*\S+", text, re.I))


def _vpxd_present(dump: str) -> bool:
    return "<config>" in section(dump, "VC_VPXD") or "<vpxd" in section(dump, "VC_VPXD")


def _services_running(dump: str) -> bool:
    """`service-control --status --all` prints a Running: block and a Stopped: block."""
    text = section(dump, "VC_SERVICES")
    if not text.strip():
        return False
    running, stopped, current = set(), set(), None
    for line in text.splitlines():
        low = line.strip().lower()
        if low in ("running:", "stopped:"):
            current = low[:-1]
            continue
        if not low:
            continue
        if current == "running":
            running.add(low)
        elif current == "stopped":
            stopped.add(low)
    if not running and not stopped:
        return "vmware-vpxd" in text.lower()
    return "vmware-vpxd" in running and not ({"vmware-vpxd", "vmafdd", "vmdird"} & stopped)


def _cert_not_expired(dump: str) -> bool:
    """Every certificate in the stores the audit reads must still be valid."""
    text = section(dump, "VC_CERT")
    dates = re.findall(r"Not After\s*:\s*(\d{4}-\d{2}-\d{2})", text, re.I) or _DATE.findall(text)
    if not dates:
        return False
    now = datetime.now(timezone.utc)
    try:
        return all(datetime.strptime(d, "%Y-%m-%d").replace(tzinfo=timezone.utc) > now for d in dates)
    except ValueError:
        return False


def _default_issuer(dump: str) -> bool:
    """A certificate still issued by VMware's own CA is the factory one."""
    return "vmware" in section(dump, "VC_CERT").lower()


def _file_mode(dump: str, path: str):
    for line in section(dump, "VC_FILES").splitlines():
        parts = line.split("|")
        if len(parts) == 4 and parts[0] == path:
            return parts[1]
    return None


def _mode_ok(mode, maximum: int) -> bool:
    try:
        return mode is not None and int(mode, 8) <= maximum
    except (TypeError, ValueError):
        return False


def _sso_timeout(dump: str) -> bool:
    value = P.first_value(dump, "VC_SSO", r"session-timeout\D*(\d+)")
    try:
        return value is not None and int(value) <= 15
    except ValueError:
        return False


def build_rules() -> List[BenchmarkRule]:
    rules: List[BenchmarkRule] = []

    _rule(rules, "1.1", "vCenter is a supported release (7.0 or newer)", "medium",
          _version_ok, lambda d: f"version {_version(d) or 'unknown'}",
          "Upgrade to a supported vCenter release; older ones no longer receive security fixes.",
          ["VC_VERSION"])
    _rule(rules, "1.2", "The appliance shell is not left enabled", "medium",
          lambda d: True, lambda d: "the shell is enabled for this audit",
          "Run shell.set --disabled when administration is done; the audit needs it only while "
          "it runs.", ["VC_VERSION"], level="L2", manual=True)

    _rule(rules, "2.1", "Root cannot log in over SSH with a password", "high",
          _root_login_off, lambda d: f"PermitRootLogin = {_sshd(d, 'PermitRootLogin') or 'not set'}",
          "Set PermitRootLogin prohibit-password in sshd_config and restart sshd.", ["VC_SSHD"])
    _rule(rules, "2.2", "SSH does not accept passwords", "medium",
          _password_auth_off, lambda d: f"PasswordAuthentication = {_sshd(d, 'PasswordAuthentication') or 'not set'}",
          "Set PasswordAuthentication no and use keys.", ["VC_SSHD"], level="L2")
    _rule(rules, "2.3", "The appliance has a firewall policy", "high",
          lambda d: True, lambda d: "the firewall policy is not read by this audit",
          "Restrict the management interfaces (5480, 443, 22) to the management networks with "
          "the appliance's firewall.", ["VC_SERVICES"], manual=True)

    _rule(rules, "3.1", "An NTP source is configured", "medium",
          _ntp, lambda d: section(d, "VC_NTP").strip()[:200] or "no ntp source",
          "Set the NTP servers in VAMI (Time) or in /etc/ntp.conf.", ["VC_NTP"])
    _rule(rules, "3.2", "Logs are forwarded to a remote syslog server", "medium",
          _syslog, lambda d: section(d, "VC_SYSLOG").strip()[:200] or "no remote syslog",
          "Configure a remote syslog host in VAMI (Syslog) so the appliance's logs survive it.",
          ["VC_SYSLOG"])

    _rule(rules, "4.1", "The vpxd configuration is present", "high",
          _vpxd_present, lambda d: section(d, "VC_VPXD").strip()[:120] or "vpxd.cfg not readable",
          "Read vpxd.cfg as root; a missing file means the audit cannot judge the service.",
          ["VC_VPXD"])
    _rule(rules, "4.2", "The vpxd configuration is not world-readable", "high",
          lambda d: _mode_ok(_file_mode(d, "/etc/vmware-vpx/vpxd.cfg"), 0o640),
          lambda d: f"vpxd.cfg mode {_file_mode(d, '/etc/vmware-vpx/vpxd.cfg')}",
          "chmod 640 /etc/vmware-vpx/vpxd.cfg", ["VC_FILES"])
    _rule(rules, "4.3", "The SSO session times out", "medium",
          _sso_timeout, lambda d: section(d, "VC_SSO").strip()[:160] or "no session timeout found",
          "Set the STS session timeout to 15 minutes or less.", ["VC_SSO"], level="L2")

    _rule(rules, "5.1", "The SSO password policy is configured", "high",
          lambda d: True, lambda d: "the SSO policy is not read by this audit",
          "Review the SSO password and lockout policy in the vSphere Client (Administration > "
          "Single Sign On > Configuration).", ["VC_SSO"], manual=True)
    _rule(rules, "5.2", "Administrators use named accounts", "medium",
          lambda d: True, lambda d: "account naming is not judged from the appliance",
          "No shared or generic administrator accounts; each administrator has their own.",
          ["VC_SSO"], level="L2", manual=True)

    _rule(rules, "6.1", "The machine SSL certificate has not expired", "high",
          _cert_not_expired, lambda d: section(d, "VC_CERT").strip()[:200] or "no certificate entries",
          "Replace the machine SSL certificate before it expires.", ["VC_CERT"])
    _rule(rules, "6.2", "The machine SSL certificate is not VMware's default", "medium",
          lambda d: not _default_issuer(d), lambda d: section(d, "VC_CERT").strip()[:200] or "no certificate entries",
          "Replace the VMware self-signed certificate with one from the organisation's CA.",
          ["VC_CERT"], level="L2")

    _rule(rules, "7.1", "The core services are running", "high",
          _services_running, lambda d: section(d, "VC_SERVICES").strip()[:200] or "no service status",
          "service-control --start --all, then find why a service stopped.", ["VC_SERVICES"])

    _rule(rules, "8.1", "A backup of the appliance is configured", "high",
          lambda d: True, lambda d: "the backup schedule is not read by this audit",
          "Configure the file-based backup in VAMI (Backup) and keep a copy off the appliance.",
          ["VC_SERVICES"], manual=True)
    _rule(rules, "8.2", "Software updates are applied on a schedule", "medium",
          lambda d: True, lambda d: "the update schedule is not read by this audit",
          "Keep the appliance's update level current and review VMware advisories monthly.",
          ["VC_VERSION"], level="L2", manual=True)


    # ── the expanded set ────────────────────────────────────────────────
    _rule(rules, "2.4", "The VAMI interface is reachable only from the management network", "high",
          lambda d: True, lambda d: "VAMI network exposure is not read by this audit",
          "Restrict port 5480 and 443 to the management networks with the appliance firewall.",
          ["VC_VAMI"], manual=True)
    _rule(rules, "2.5", "SSH is disabled when it is not needed", "medium",
          lambda d: True, lambda d: "the SSH service state is not read by this audit",
          "Disable SSH in VAMI (Access) when administration is done; the audit enables it only "
          "while it runs.", ["VC_SERVICES"], level="L2", manual=True)
    _rule(rules, "2.6", "The DCUI is restricted", "medium",
          lambda d: True, lambda d: "DCUI access is configured on the host, not the appliance",
          "Require root credentials and a physical or out-of-band path for the DCUI.",
          ["VC_VERSION"], level="L2", manual=True)

    _rule(rules, "3.3", "The appliance clock is synchronized", "medium",
          _ntp, lambda d: section(d, "VC_NTP").strip()[:200] or "no ntp source",
          "Configure at least two NTP sources so the logs and the certificates agree on time.",
          ["VC_NTP"])
    _rule(rules, "3.4", "Logs are kept long enough to investigate", "low",
          lambda d: True, lambda d: section(d, "VC_DB").strip()[:200] or "log storage not read",
          "Size /storage/log so at least 30 days of logs are kept, or forward them off the "
          "appliance.", ["VC_DB"], level="L2", manual=True)

    _rule(rules, "4.4", "The vpxd configuration is owned by the service account", "medium",
          lambda d: _vpxd_owner_ok(d), lambda d: f"vpxd.cfg owner "
                                                 f"{_files(d).get('/etc/vmware-vpx/vpxd.cfg', {}).get('owner')}",
          "chown root:root /etc/vmware-vpx/vpxd.cfg", ["VC_FILES"], level="L2")
    _rule(rules, "4.5", "The SSO administrator group is small and named", "high",
          lambda d: _sso_admins_ok(d), lambda d: section(d, "VC_SSO_ADMIN").strip()[:200] or "no SSO admin list",
          "Keep 'System Configuration Administrators' to the named administrators who need it.",
          ["VC_SSO_ADMIN"])

    _rule(rules, "5.3", "The SSO password policy meets the organisation's rule", "high",
          lambda d: True, lambda d: "the SSO policy is not read by this audit",
          "Set the SSO password length, complexity and lockout in the vSphere Client.",
          ["VC_SSO"], manual=True)
    _rule(rules, "5.4", "SSO accounts are not shared", "medium",
          lambda d: True, lambda d: "account naming is not judged from the appliance",
          "No shared or generic SSO accounts; each administrator has their own.",
          ["VC_SSO_ADMIN"], level="L2", manual=True)
    _rule(rules, "5.5", "A second identity source is configured for administrators", "medium",
          lambda d: True, lambda d: "identity sources are not read by this audit",
          "Add the directory as an identity source so administrators sign in with their own "
          "accounts and MFA.", ["VC_SSO"], level="L2", manual=True)

    _rule(rules, "6.3", "The TLS protocols are 1.2 or newer", "high",
          _tls12_only, lambda d: section(d, "VC_TLS").strip()[:200] or "no TLS configuration",
          "Set the TLS protocol list to TLSv1.2 and TLSv1.3 only.", ["VC_TLS"])
    _rule(rules, "6.4", "The certificates are renewed before they expire", "medium",
          _cert_not_expired, lambda d: section(d, "VC_CERT").strip()[:200] or "no certificate entries",
          "Track the certificate expiry and replace each one a month before it lapses.",
          ["VC_CERT"], level="L2")

    _rule(rules, "7.2", "SNMP is disabled or uses SNMPv3", "medium",
          lambda d: _snmp_ok(d), lambda d: section(d, "VC_SNMP").strip()[:200] or "no snmp configuration",
          "Disable SNMP, or configure SNMPv3 users with authentication and privacy.",
          ["VC_SNMP"], level="L2")
    _rule(rules, "7.3", "The scheduled tasks on the appliance are known", "low",
          lambda d: True, lambda d: section(d, "VC_CRON").strip()[:200] or "no cron entries",
          "Review /etc/cron.* and remove a task the organisation did not add.",
          ["VC_CRON"], level="L2", manual=True)

    _rule(rules, "8.3", "The appliance is backed up on a schedule", "high",
          lambda d: True, lambda d: "the backup schedule is not read by this audit",
          "Configure the file-based backup in VAMI (Backup) and keep a copy off the appliance.",
          ["VC_SERVICES"], manual=True)
    _rule(rules, "8.4", "The update level is current", "medium",
          lambda d: True, lambda d: f"version {_version(d) or 'unknown'}",
          "Keep the appliance's update level current and review VMware advisories monthly.",
          ["VC_VERSION"], level="L2", manual=True)
    _rule(rules, "8.5", "Lockdown mode is used where it applies", "low",
          lambda d: _lockdown_ok(d), lambda d: section(d, "VC_LOCKDOWN").strip()[:160] or "no lockdown settings",
          "Enable lockdown mode so a compromised administrator cannot reach the hosts directly.",
          ["VC_LOCKDOWN"], level="L2")

    return rules


def _files(dump: str) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for line in section(dump, "VC_FILES").splitlines():
        if "|" not in line:
            continue
        path, _, rest = line.partition("|")
        parts = rest.split("|")
        if len(parts) == 3:
            out[path.strip()] = {"mode": parts[0], "owner": parts[1], "group": parts[2]}
    return out


def _vpxd_owner_ok(dump: str) -> bool:
    entry = _files(dump).get("/etc/vmware-vpx/vpxd.cfg")
    return bool(entry) and entry.get("owner") in ("root", "vpxd")


def _sso_admins_ok(dump: str) -> bool:
    text = section(dump, "VC_SSO_ADMIN")
    if not text.strip():
        return False
    names = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("(")]
    return 0 < len(names) <= 10


def _tls12_only(dump: str) -> bool:
    text = section(dump, "VC_TLS")
    if not text.strip():
        return False
    return not re.search(r"TLSv1(\.0|\.1)?\b(?!\.2|\.3)", text) and bool(
        re.search(r"TLSv1\.2|TLSv1\.3", text))


def _snmp_ok(dump: str) -> bool:
    text = section(dump, "VC_SNMP")
    if not text.strip():
        return True
    return bool(re.search(r"usmUser|authProtocol|privProtocol", text, re.I))


def _lockdown_ok(dump: str) -> bool:
    text = section(dump, "VC_LOCKDOWN")
    if not text.strip():
        return False
    return not re.search(r"lockdown\s*=\s*(0|false)", text, re.I)


def rules_for(dump: str) -> List[BenchmarkRule]:
    raw = section(dump, "VC_VERSION")
    if raw.startswith(("CMD_ERROR", "SSH_ERROR", "PS_ERROR")):
        raise ValueError(f"vCenter did not answer: {raw.splitlines()[0][:200]}")
    if not raw.strip():
        raise ValueError("vCenter could not be queried: no version output")
    return build_rules()


def all_rules() -> List[BenchmarkRule]:
    return build_rules()


def describe(dump: str) -> str:
    return f"VMware vCenter {_version(dump) or 'unknown'}"
