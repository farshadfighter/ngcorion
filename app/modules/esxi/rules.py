"""
VMware ESXi rules.

Two rule builders serve four documents: the 8.0 and 9.0 documents carry the
same 134 controls (below, numbered as the 9.0 document numbers them), while
the 6.7 and 7.0 documents number their own ~90-control sets and are built
from their inventories in ``legacy.py``. ``rules_for`` routes a host to the
document that covers its release.

This module reaches the host over SSH, so the "SSH disabled" control fails
while the audit runs by design; disable SSH once auditing and hardening are
done.
"""

import re
from typing import Dict, List, Optional, Tuple

from app.modules.benchmark.rules import BenchmarkRule, section

from .collect import NOT_ESXI

PASSWORD_POLICY = "min=disabled,disabled,disabled,disabled,15"
RESERVED_VLANS = set(range(1001, 1025)) | set(range(3968, 4048)) | {4094}


# ── data access ──────────────────────────────────────────────────────────

def _blocks(d, name) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    cur = None
    for line in section(d, name).splitlines():
        if line.startswith("### "):
            cur = line[4:].strip()
            out[cur] = []
        elif cur is not None and line.strip() and line.strip() != "END":
            out[cur].append(line.strip())
    return out


def _kv(lines) -> Dict[str, str]:
    out = {}
    for line in lines:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def adv(d, path) -> Optional[str]:
    """An advanced option's value (int options as their number, strings as text)."""
    info = _kv(_blocks(d, "ADVANCED").get(path, []))
    if not info:
        return None
    if info.get("Type", "").lower() in ("string",):
        return info.get("String Value", "")
    return info.get("Int Value")


def adv_int(d, path) -> Optional[int]:
    """An advanced setting as an integer, or None."""
    try:
        return int(adv(d, path))
    except (TypeError, ValueError):
        return None


def kv_section(d, name) -> Dict[str, str]:
    return _kv(section(d, name).splitlines())


def services(d) -> Dict[str, Tuple[str, str]]:
    """Services by key: (running state, startup policy)."""
    out = {}
    for line in section(d, "SERVICES").splitlines():
        parts = line.split("|", 2)
        if len(parts) == 3:
            out[parts[0]] = (parts[1], parts[2])
    return out


def service_text(d, name) -> str:
    policy, status = services(d).get(name, ("unknown", "not reported"))
    return f"startup policy {policy}, {status}"


def service_off(d, name) -> bool:
    policy, status = services(d).get(name, ("unknown", ""))
    return policy == "off" and "not running" in status.lower()


def _table_rows(text):
    """The data rows of an esxcli table (header and dash rule dropped)."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    for i, line in enumerate(lines):
        if line.lstrip().startswith("---"):
            return lines[i + 1:]
    return lines


def firewall(d) -> Tuple[Dict[str, str], Dict[str, bool], Dict[str, str]]:
    """The firewall: global settings, enabled state per ruleset, allowed IPs per ruleset."""
    text = section(d, "FIREWALL")
    head, _, rest = text.partition("### rulesets")
    rulesets_text, _, allowed_text = rest.partition("### allowedip")
    enabled = {}
    for line in _table_rows(rulesets_text):
        parts = line.split()
        if len(parts) >= 2:
            enabled[parts[0]] = parts[-1] == "true"
    allowed = {}
    for line in _table_rows(allowed_text):
        parts = line.split(None, 1)
        if len(parts) == 2:
            allowed[parts[0]] = parts[1].strip()
    return _kv(head.splitlines()), enabled, allowed


def vswitch_policies(d) -> List[Tuple[str, str, Dict[str, str], Optional[int]]]:
    """(kind, name, policy, vlan) for each standard vSwitch and port group."""
    out = []
    for key, lines in _blocks(d, "VSWITCH").items():
        parts = key.split("|")
        if parts[0] == "vswitch" and len(parts) >= 2:
            out.append(("vSwitch", parts[1], _kv(lines), None))
        elif parts[0] == "portgroup" and len(parts) >= 4:
            vlan = int(parts[3]) if parts[3].isdigit() else None
            out.append(("port group", parts[1], _kv(lines), vlan))
    return out


def vms(d) -> Dict[str, Dict[str, str]]:
    """Per VM, its .vmx settings (lower-case keys)."""
    out = {}
    for name, lines in _blocks(d, "VMS").items():
        keys = {}
        for line in lines:
            if "=" in line:
                k, v = line.split("=", 1)
                keys[k.strip().lower()] = v.strip().strip('"')
        out[name] = keys
    return out


def version(d) -> str:
    return section(d, "ESXI_VERSION").strip().splitlines()[0] if section(d, "ESXI_VERSION").strip() else ""


def loghost(d) -> str:
    """The configured remote syslog host, or "" when none is set."""
    v = (adv(d, "/Syslog/global/logHost") or kv_section(d, "SYSLOG").get("Remote Host") or "").strip()
    return "" if v.lower() in ("<none>", "none") else v


def lockdown(d) -> str:
    """The host's lockdown mode as vim-cmd reports it."""
    m = re.search(r'"([A-Za-z]+)"', section(d, "LOCKDOWN"))
    return m.group(1) if m else "unknown"


def _names(items, limit=15) -> str:
    items = list(items)
    if not items:
        return "none"
    return ", ".join(str(i) for i in items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def _true(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "yes")


# ── rule builders ────────────────────────────────────────────────────────

def _rule(rules, sec, title, severity, check, evidence, remediation, sections, level="L1", manual=False):
    rules.append(BenchmarkRule(
        id=f"ESXI-{sec}", section=sec, title=title, severity=severity, level=level,
        check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
        manual=manual, data_sections=list(sections), source="CIS"))


def _manual(rules, sec, title, severity, guidance, evidence=None, level="L1", sections=()):
    _rule(rules, sec, title, severity, lambda d: False, evidence or (lambda d: "Review on the host or in vCenter."),
          guidance, sections, level=level, manual=True)


def _adv_rule(rules, sec, title, severity, path, ok, remediation, level="L1"):
    _rule(rules, sec, title, severity, lambda d: adv(d, path) is not None and ok(adv(d, path)),
          lambda d: f"{path.strip('/').replace('/', '.')} = "
          + (repr(adv(d, path)) if adv(d, path) is not None else "not present on this host"),
          remediation, ["ADVANCED"], level=level)


def _int_between(lo, hi):
    def ok(v):
        """Whether a setting value lies in the allowed range."""
        try:
            return lo <= int(v) <= hi
        except (TypeError, ValueError):
            return False
    return ok


def _vm_rule(rules, sec, title, severity, key, ok, default_ok, remediation, level="L1"):
    """A .vmx setting every VM must have; `default_ok` when the key is absent
    and VMware's default is already the secure value."""
    def offenders(d):
        """VMs whose setting is missing (when the default is not acceptable) or out of range."""
        out = []
        for name, keys in vms(d).items():
            v = keys.get(key.lower())
            if (v is None and not default_ok) or (v is not None and not ok(v)):
                out.append(f"{name} ({v if v is not None else 'not set'})")
        return out
    _rule(rules, sec, title, severity, lambda d: not offenders(d),
          lambda d: f"{len(vms(d))} VMs; not compliant: {_names(offenders(d))}"
          + ("; absent = VMware's secure default" if default_ok else ""), remediation, ["VMS"], level=level)


def _vm_true(v):
    return _true(v)


def _vm_false(v):
    return not _true(v)


def _policy_rule(rules, sec, title, field, remediation):
    def offenders(d):
        return [f"{kind} {name}" for kind, name, policy, _vlan in vswitch_policies(d)
                if _true(policy.get(field, "true"))]
    _rule(rules, sec, title, "high", lambda d: bool(vswitch_policies(d)) and not offenders(d),
          lambda d: f"{field} allowed on: {_names(offenders(d))}", remediation, ["VSWITCH"])


def build_rules() -> List[BenchmarkRule]:
    """All 134 controls of the CIS VMware ESXi 9.0 Benchmark (v1.0.0), numbered
    as that document numbers them. The 8.0 document carries the same list.

    A control the document calls Manual is reported for review (with the host's
    current value as evidence) and never scored; the rest are decided from the
    collected configuration.
    """
    r: List[BenchmarkRule] = []

    def man(sec, title, severity, guidance, evidence=None, level="L1", sections=()):
        _manual(r, sec, title, severity, guidance, evidence, level=level, sections=sections)

    def auto(sec, title, severity, check, evidence, remediation, level="L1", sections=()):
        _rule(r, sec, title, severity, check, evidence, remediation, sections, level=level)

    def av(sec, title, severity, path, ok, remediation, level="L1"):
        _adv_rule(r, sec, title, severity, path, ok, remediation, level=level)

    def show(name):
        return lambda d: section(d, name).strip().replace("\n", " · ") or "(no answer)"

    def adv_show(path):
        def evidence(d):
            v = adv(d, path)
            return f"{path.strip('/').replace('/', '.')} = " + (repr(v) if v is not None else "not present on this host")
        return evidence

    # 1 Host hardware ─────────────────────────────────────────────────────
    man("1.1", "Host hardware must have auditable, authentic, and up to date system & device firmware",
        "high", "Track firmware versions in the hardware inventory and update them with the vendor's tool.")
    man("1.2", "Host hardware must enable UEFI Secure Boot", "high",
        "Enable Secure Boot in the server firmware settings (requires UEFI boot).")
    man("1.3", "Host hardware must enable Intel TXT, if available", "medium",
        "Enable Intel TXT in the firmware settings where the CPU and firmware support it.")
    man("1.4", "Host hardware must enable and configure a TPM 2.0", "high",
        "Enable the TPM 2.0 in the firmware, clear it, and let ESXi take ownership.",
        show("ENCRYPTION"), sections=["ENCRYPTION"])
    man("1.5", "Host integrated hardware management controller must be secure", "high",
        "Change the BMC defaults, disable unused services and restrict the management network.")
    man("1.6", "Host integrated hardware management controller must enable time synchronization", "medium",
        "Point the BMC at the organisation's NTP servers.")
    man("1.7", "Host integrated hardware management controller must enable remote logging of events", "medium",
        "Configure the BMC to send its event log to the central syslog collector.")
    man("1.8", "Host integrated hardware management controller must secure authentication", "high",
        "Use named BMC accounts with strong authentication (LDAP/AD where supported) and no shared root.",
        level="L2")
    man("1.9", "Host hardware must enable AMD SEV-ES, if available", "medium",
        "Enable AMD SEV-ES in the firmware and in the VM's advanced settings where the CPU supports it.",
        level="L2")
    man("1.10", "Host hardware must enable Intel SGX, if available", "medium",
        "Enable Intel SGX in the firmware where the CPU supports it.", level="L2")
    man("1.11", "Host hardware must secure unused external hardware ports", "medium",
        "Disable or physically block unused USB and other external ports in the firmware.", level="L2")
    man("1.12", "Host integrated hardware management controller must deactivate internal networking", "medium",
        "Disable the BMC's internal/OS-to-BMC network interface where the firmware allows it.", level="L2")

    # 2 Software and services ─────────────────────────────────────────────
    man("2.1", "Host must run software that has not reached End of General Support status", "high",
        "Upgrade to a release VMware still supports (check the interoperability matrix).",
        lambda d: version(d) or "(version unknown)", sections=["ESXI_VERSION"])
    man("2.2", "Host must have all software updates installed", "high",
        "Apply the current ESXi patch release; compare the build with VMware's release notes.",
        lambda d: version(d) or "(version unknown)", sections=["ESXI_VERSION"])
    man("2.3", "Host must enable Secure Boot enforcement", "high",
        "esxcli system settings encryption set --require-secure-boot=T (needs UEFI Secure Boot and a TPM).",
        lambda d: f"Require Secure Boot = {kv_section(d, 'ENCRYPTION').get('Require Secure Boot')}",
        sections=["ENCRYPTION"])
    auto("2.4", "Host image profile acceptance level must be PartnerSupported or higher", "high",
         lambda d: section(d, "ACCEPTANCE").strip() in ("VMwareCertified", "VMwareAccepted", "PartnerSupported"),
         lambda d: f"acceptance level = {section(d, 'ACCEPTANCE').strip()}",
         "esxcli software acceptance set --level=PartnerSupported", sections=["ACCEPTANCE"])

    def community_vibs(d):
        return [ln.split("|")[0] for ln in section(d, "VIBS").splitlines()
                if ln.count("|") >= 3 and ln.split("|")[3] == "CommunitySupported"]
    man("2.5", "Host must only run binaries delivered via signed VIB", "high",
        "Remove community-supported VIBs and drivers that are not approved.",
        lambda d: "CommunitySupported VIBs: " + _names(community_vibs(d)), sections=["VIBS"])

    def ntp_servers(d):
        return [s for s in (kv_section(d, "NTP").get("Server") or "").split(",") if s.strip()]
    auto("2.6", "Host must have reliable time synchronization sources", "medium",
         lambda d: len(ntp_servers(d)) >= 2,
         lambda d: f"NTP servers = {_names(ntp_servers(d))}", 
         "esxcli system ntp set -s <server1> -s <server2> -e true", sections=["NTP"])
    man("2.7", "Host must have time synchronization services enabled and running", "medium",
        "esxcli system ntp set -e true; /etc/init.d/ntpd start",
        lambda d: f"NTP enabled = {kv_section(d, 'NTP').get('Enabled')}; ntpd: {service_text(d, 'ntpd')}",
        sections=["NTP", "SERVICES"])
    man("2.8", "Host must require TPM-based configuration encryption", "high",
        "esxcli system settings encryption set --mode=TPM (needs a TPM 2.0).",
        lambda d: f"configuration encryption mode = {kv_section(d, 'ENCRYPTION').get('Mode')}",
        sections=["ENCRYPTION"])
    man("2.9", "Host must not suppress warnings about unmitigated hyperthreading vulnerabilities", "medium",
        "esxcli system settings advanced set -o /UserVars/SuppressHyperthreadWarning -i 0",
        adv_show("/UserVars/SuppressHyperthreadWarning"), sections=["ADVANCED"])
    av("2.10", "Host must restrict inter-VM transparent page sharing", "medium", "/Mem/ShareForceSalting",
       lambda v: v == "2", "esxcli system settings advanced set -o /Mem/ShareForceSalting -i 2")
    man("2.11", "Host must use sufficient entropy for cryptographic operations", "medium",
        "Keep the host's entropy sources enabled; do not disable /dev/random hardware sources.")
    man("2.12", "Host must enable volatile key destruction", "medium",
        "Set the host's key-persistence policy so keys are not kept in memory after use.", level="L2")

    # 3 Access and authentication ─────────────────────────────────────────
    auto("3.1", "Host should deactivate SSH", "high", lambda d: service_off(d, "SSH"),
         lambda d: (f"SSH: {service_text(d, 'SSH')} (this audit connects over SSH; disable it once auditing "
                    "and hardening are done)"),
         "vim-cmd hostsvc/disable_ssh; vim-cmd hostsvc/stop_ssh", sections=["SERVICES"])
    auto("3.2", "Host must deactivate the ESXi shell", "high", lambda d: service_off(d, "ESXShell"),
         lambda d: f"ESXi shell: {service_text(d, 'ESXShell')}",
         "vim-cmd hostsvc/disable_esx_shell; vim-cmd hostsvc/stop_esx_shell", sections=["SERVICES"])
    av("3.3", "Host must deactivate the ESXi Managed Object Browser (MOB)", "medium",
       "/Config/HostAgent/plugins/solo/enableMob", lambda v: v == "0",
       "esxcli system settings advanced set -o /Config/HostAgent/plugins/solo/enableMob -i 0")
    man("3.4", "Host must deactivate SLP", "high",
        "/etc/init.d/slpd stop; chkconfig slpd off; esxcli network firewall ruleset set -r CIMSLP -e 0",
        lambda d: f"slpd: {service_text(d, 'slpd')}", sections=["SERVICES"])
    man("3.5", "Host must deactivate CIM", "medium",
        "Stop sfcbd-watchdog where CIM is not used (/etc/init.d/sfcbd-watchdog stop; chkconfig sfcbd-watchdog off).",
        lambda d: f"sfcbd-watchdog: {service_text(d, 'sfcbd-watchdog')}", sections=["SERVICES"])
    man("3.6", "Host should deactivate SNMP", "medium",
        "esxcli system snmp set --enable=false where SNMP is not required.",
        lambda d: f"SNMP enabled = {kv_section(d, 'SNMP').get('Enable')}, communities = "
                  f"{kv_section(d, 'SNMP').get('Communities') or 'none'}", sections=["SNMP"])
    av("3.7", "Host must automatically terminate idle DCUI sessions", "low", "/UserVars/DcuiTimeOut",
       _int_between(1, 600), "esxcli system settings advanced set -o /UserVars/DcuiTimeOut -i 600")
    av("3.8", "Host must automatically terminate idle shells", "medium", "/UserVars/ESXiShellInteractiveTimeOut",
       _int_between(1, 300), "esxcli system settings advanced set -o /UserVars/ESXiShellInteractiveTimeOut -i 300")
    av("3.9", "Host must automatically deactivate shell services", "medium", "/UserVars/ESXiShellTimeOut",
       _int_between(1, 3600), "esxcli system settings advanced set -o /UserVars/ESXiShellTimeOut -i 3600")
    man("3.10", "Host must not suppress warnings that the shell is enabled", "low",
        "esxcli system settings advanced set -o /UserVars/SuppressShellWarning -i 0",
        adv_show("/UserVars/SuppressShellWarning"), sections=["ADVANCED"])
    man("3.11", "Host must enforce password complexity", "high",
        f"esxcli system settings advanced set -o /Security/PasswordQualityControl -s 'retry=3 {PASSWORD_POLICY}'",
        adv_show("/Security/PasswordQualityControl"), sections=["ADVANCED"])
    av("3.12", "Host must lock an account after a specified number of failed login attempts", "medium",
       "/Security/AccountLockFailures", _int_between(1, 5),
       "esxcli system settings advanced set -o /Security/AccountLockFailures -i 5")
    av("3.13", "Host must unlock accounts after a specified timeout period", "medium", "/Security/AccountUnlockTime",
       _int_between(900, 10 ** 9), "esxcli system settings advanced set -o /Security/AccountUnlockTime -i 900")
    man("3.14", "Host must configure the password history setting to restrict the reuse of passwords", "medium",
        "esxcli system settings advanced set -o /Security/PasswordHistory -i 5",
        adv_show("/Security/PasswordHistory"), sections=["ADVANCED"])
    man("3.15", "Host must be configured with an appropriate maximum password age", "medium",
        "esxcli system settings advanced set -o /Security/PasswordMaxDays -i 90",
        adv_show("/Security/PasswordMaxDays"), sections=["ADVANCED"])
    man("3.16", "Host must configure a session timeout for the API", "medium",
        "Configure the vSphere API session timeout in vCenter (Administration > System Configuration).")
    man("3.17", "Host must automatically terminate idle host client sessions", "medium",
        "esxcli system settings advanced set -o /UserVars/HostClientSessionTimeout -i 900",
        adv_show("/UserVars/HostClientSessionTimeout"), sections=["ADVANCED"])
    man("3.18", "Host must have an accurate DCUI.Access list", "high",
        "esxcli system settings advanced set -o /DCUI/Access -s root (only accounts that may override lockdown).",
        adv_show("/DCUI/Access"), sections=["ADVANCED"])
    man("3.19", "Host must have an accurate Exception Users list", "high",
        "Keep lockdown-mode exception users to service accounts that need direct host access.")
    auto("3.20", "Host must enable lockdown mode", "high",
         lambda d: lockdown(d) in ("lockdownNormal", "lockdownStrict"), lambda d: f"lockdown mode = {lockdown(d)}",
         "Enable lockdown mode from vCenter (host > Configure > Security Profile).", sections=["LOCKDOWN"])
    auto("3.21", "Host should enable strict lockdown mode", "medium", lambda d: lockdown(d) == "lockdownStrict",
         lambda d: f"lockdown mode = {lockdown(d)}",
         "Enable strict lockdown mode from vCenter (host > Configure > Security Profile).",
         level="L2", sections=["LOCKDOWN"])
    man("3.22", "Host must deny shell access for the dcui account", "high",
        "Remove the dcui account's shell access (it must only run the DCUI).")
    man("3.23", "Host must deny shell access for the vpxuser account", "medium",
        "vpxuser is managed by vCenter; do not grant it shell access or use it for interactive logins.", level="L2")
    man("3.24", "Host must display a login banner for the DCUI and Host Client", "low",
        "esxcli system settings advanced set -o /Annotations/WelcomeMessage -s '<banner>'",
        adv_show("/Annotations/WelcomeMessage"), sections=["ADVANCED"])
    man("3.25", "Host must display a login banner for SSH connections", "low",
        "esxcli system settings advanced set -o /Config/Etc/issue -s '<banner>'",
        adv_show("/Config/Etc/issue"), sections=["ADVANCED"])
    man("3.26", "Host must enable the highest version of TLS supported", "medium",
        "Keep TLS 1.2 enabled (the highest ESXi supports) and do not lower the protocol set.")

    # 4 Logging ───────────────────────────────────────────────────────────
    man("4.1", "Host must configure a persistent log location for all locally stored system logs", "medium",
        "Point Syslog.global.logDir at a persistent datastore.",
        lambda d: (f"log directory = {kv_section(d, 'SYSLOG').get('Local Log Output')}, persistent = "
                   f"{kv_section(d, 'SYSLOG').get('Local Log Output Is Persistent')}"), sections=["SYSLOG"])
    auto("4.2", "Host must transmit system logs to a remote log collector", "high",
         lambda d: bool(loghost(d)), lambda d: f"remote syslog host = {loghost(d) or 'none'}",
         "esxcli system syslog config set --loghost=ssl://<collector>:1514; esxcli system syslog reload",
         sections=["ADVANCED", "SYSLOG"])
    man("4.3", "Host must log sufficient information for events", "medium",
        "Keep the default log levels for the host agent and the vmkernel.")
    man("4.4", "Host must set the logging informational level to info", "medium",
        "esxcli system settings advanced set -o /Config/HostAgent/log/level -s info",
        adv_show("/Config/HostAgent/log/level"), sections=["ADVANCED"])
    man("4.5", "Host must deactivate log filtering", "medium",
        "esxcli system settings advanced set -o /Syslog/global/logFilteringEnabled -i 0",
        adv_show("/Syslog/global/logFilteringEnabled"), sections=["ADVANCED"])
    man("4.6", "Host must enable audit record logging", "medium",
        "esxcli system auditrecords local enable",
        adv_show("/Syslog/global/auditRecord/storageEnable"), sections=["ADVANCED"])
    man("4.7", "Host must configure a persistent log location for all locally stored audit records", "medium",
        "Store audit records on a persistent datastore (esxcli system auditrecords local set --logdir).")
    man("4.8", "Host must store one week of audit records", "medium",
        "Size the audit record store (esxcli system auditrecords local set --logsize) for a week of records.")
    man("4.9", "Host must transmit audit records to a remote log collector", "medium",
        "esxcli system auditrecords remote enable",
        adv_show("/Syslog/global/auditRecord/remoteEnable"), sections=["ADVANCED"])
    man("4.10", "Host must verify certificates for TLS remote logging endpoints", "medium",
        "esxcli system settings advanced set -o /Syslog/global/certificate/checkSSLCerts -i 1",
        adv_show("/Syslog/global/certificate/checkSSLCerts"), sections=["ADVANCED"])
    man("4.11", "Host must use strict x509 verification for TLS-enabled remote logging endpoints", "medium",
        "Configure the log collector's CA chain so strict x509 verification succeeds.")

    # 5 Network ───────────────────────────────────────────────────────────
    def open_rulesets(d):
        _head, enabled, allowed = firewall(d)
        return [name for name, on in enabled.items() if on and allowed.get(name, "All") == "All"]
    man("5.1", "Host firewall must only allow traffic from authorized networks", "high",
        "esxcli network firewall ruleset allowedip add -r <ruleset> -i <network> for every enabled ruleset.",
        lambda d: "enabled rulesets open to all IP addresses: " + _names(open_rulesets(d)), sections=["FIREWALL"])
    man("5.2", "Host must block network traffic by default", "high",
        "esxcli network firewall set --default-action=false --enabled=true",
        lambda d: (f"default action = {firewall(d)[0].get('Default Action')}, "
                   f"enabled = {firewall(d)[0].get('Enabled')}"), sections=["FIREWALL"])
    man("5.3", "Host must restrict use of the dvFilter network API", "medium",
        "esxcli system settings advanced set -o /Net/DVFilterBindIpAddress -d (unless a dvFilter appliance needs it).",
        adv_show("/Net/DVFilterBindIpAddress"), sections=["ADVANCED"])
    man("5.4", "Host must filter Bridge Protocol Data Unit (BPDU) packets", "low",
        "esxcli system settings advanced set -o /Net/BlockGuestBPDU -i 1",
        adv_show("/Net/BlockGuestBPDU"), sections=["ADVANCED"])
    man("5.5", "Host should deactivate virtual hardware management network interfaces", "medium",
        "Remove the vmk interface that hardware management controllers use when it is not needed.", level="L2")
    _policy_rule(r, "5.6", "Host should reject forged transmits on standard virtual switches and port groups",
                 "Allow Forged Transmits",
                 "esxcli network vswitch standard policy security set -v <vSwitch> --allow-forged-transmits=false")
    _policy_rule(r, "5.7", "Host should reject MAC address changes on standard virtual switches and port groups",
                 "Allow MAC Address Changes",
                 "esxcli network vswitch standard policy security set -v <vSwitch> --allow-mac-change=false")
    _policy_rule(r, "5.8", "Host should reject promiscuous mode requests on standard virtual switches and port groups",
                 "Allow Promiscuous",
                 "esxcli network vswitch standard policy security set -v <vSwitch> --allow-promiscuous=false")

    def vlan_groups(d, bad):
        return [f"{name} (VLAN {vlan})" for kind, name, _p, vlan in vswitch_policies(d)
                if kind == "port group" and vlan is not None and bad(vlan)]
    auto("5.9", "Host must restrict access to a default or native VLAN on standard virtual switches", "medium",
         lambda d: not vlan_groups(d, lambda v: v == 1),
         lambda d: "port groups on VLAN 1: " + _names(vlan_groups(d, lambda v: v == 1)),
         "Move port groups off the native VLAN.", sections=["VSWITCH"])
    auto("5.10", "Host must restrict the use of Virtual Guest Tagging (VGT) on standard virtual switches", "medium",
         lambda d: not vlan_groups(d, lambda v: v == 4095),
         lambda d: "port groups on VLAN 4095: " + _names(vlan_groups(d, lambda v: v == 4095)),
         "Give each port group its own VLAN unless the guest does the tagging.", sections=["VSWITCH"])
    man("5.11", "Host must isolate management communications", "high",
        "Put management traffic on its own vSwitch and VLAN, separate from VM and storage traffic.")

    # 6 Services and daemons ──────────────────────────────────────────────
    man("6.1.1", "Host CIM services, if enabled, must limit access", "medium",
        "Give CIM-based tools a dedicated limited account; stop sfcbd-watchdog where CIM is not used.",
        lambda d: f"sfcbd-watchdog: {service_text(d, 'sfcbd-watchdog')}", sections=["SERVICES"])
    man("6.2.1", "Host must isolate storage communications", "high",
        "Put iSCSI/NFS traffic on dedicated vmk interfaces and separate VLANs.")
    man("6.2.2", "Host must ensure all datastores have unique names", "low",
        "Rename datastores so each name is unique across the environment.")

    def chap(d):
        """iSCSI adapters without mutual CHAP."""
        out = []
        for adapter, lines in _blocks(d, "ISCSI").items():
            info = _kv(lines)
            if info.get("Mutual Level", "prohibited").lower() not in ("required",):
                out.append(f"{adapter} (uni {info.get('Level')}, mutual {info.get('Mutual Level')})")
        return out
    auto("6.3.1", "Host iSCSI client, if enabled, must employ bidirectional/mutual CHAP authentication", "high",
         lambda d: not chap(d),
         lambda d: "iSCSI adapters without mutual CHAP: " + _names(chap(d))
         + ("" if _blocks(d, "ISCSI") else " (no iSCSI adapters)"),
         "esxcli iscsi adapter auth chap set -A <vmhba> -d mutual -l required -N <name> -S <secret>",
         sections=["ISCSI"])
    man("6.3.2", "Host iSCSI client, if enabled, must employ unique CHAP authentication secrets", "medium",
        "Use a different CHAP secret on each host and target.")
    man("6.4.1", "Host SNMP services, if enabled, must limit access", "medium",
        "Restrict SNMP to the monitoring network and prefer SNMPv3 users.",
        lambda d: f"SNMP enabled = {kv_section(d, 'SNMP').get('Enable')}, communities = "
                  f"{kv_section(d, 'SNMP').get('Communities') or 'none'}", sections=["SNMP"])

    ssh_daemon = (
        ("6.5.1", "must use FIPS 140-2/140-3 validated ciphers", "Set FipsModeCiphers in /etc/ssh/sshd_config."),
        ("6.5.2", "must use FIPS 140-2/140-3 validated cryptographic modules", "esxcli system security fips140 ssh set -e true"),
        ("6.5.3", "must not allow use of gateway ports", "Set GatewayPorts no in /etc/ssh/sshd_config."),
        ("6.5.4", "must not allow host-based authentication", "Set HostbasedAuthentication no in /etc/ssh/sshd_config."),
        ("6.5.5", "must set a timeout count on idle sessions", "Set ClientAliveCountMax 3 in /etc/ssh/sshd_config."),
        ("6.5.6", "must set a timeout interval on idle sessions", "Set ClientAliveInterval 200 in /etc/ssh/sshd_config."),
        ("6.5.7", "must display the system login banner before granting access", "Set Banner /etc/issue in /etc/ssh/sshd_config."),
        ("6.5.8", "must ignore .rhosts files", "Set IgnoreRhosts yes in /etc/ssh/sshd_config."),
        ("6.5.9", "must disable stream local forwarding", "Set AllowStreamLocalForwarding no in /etc/ssh/sshd_config."),
        ("6.5.10", "must disable TCP forwarding", "Set AllowTcpForwarding no in /etc/ssh/sshd_config."),
        ("6.5.11", "must not permit tunnels", "Set PermitTunnel no in /etc/ssh/sshd_config."),
        ("6.5.12", "must not permit user environment settings", "Set PermitUserEnvironment no in /etc/ssh/sshd_config."),
    )
    for sec, text, fix in ssh_daemon:
        man(sec, f"Host SSH daemon, if enabled, {text}", "medium", fix)

    # 7 Virtual machines ──────────────────────────────────────────────────
    def vm_devices(pattern):
        def offenders(d):
            return [f"{name} ({k})" for name, keys in vms(d).items() for k, v in keys.items()
                    if re.match(pattern, k) and _true(v)]
        return offenders

    man("7.1", "Virtual machines must enable Secure Boot", "medium",
        "Enable Secure Boot in the VM's firmware settings (requires an EFI firmware).", level="L2")
    man("7.2", "Virtual machines must require encryption for vMotion", "medium",
        "Set vmotion.encryption = required in the VM's advanced settings.")
    man("7.3", "Virtual machines must require encryption for Fault Tolerance", "medium",
        "Set ft.encrypt = true in the VM's advanced settings.")
    _vm_rule(r, "7.4", "Virtual machines should deactivate 3D graphics features when not required", "low",
             "mks.enable3d", _vm_false, True, "Set mks.enable3d = FALSE.", level="L2")
    man("7.5", "Virtual machines must be configured to lock when the last console connection is closed", "medium",
        "Set RemoteDisplay.vnc.enabled = FALSE and lock the console on disconnect.")
    _vm_rule(r, "7.6", "Virtual machines must limit console sharing", "medium",
             "RemoteDisplay.maxConnections", lambda v: v == "1", False, "Set RemoteDisplay.maxConnections = 1.")

    def passthrough(d):
        return [f"{name} ({k})" for name, keys in vms(d).items() for k, v in keys.items()
                if re.match(r"^pcipassthru\d+\.present$", k) and _true(v)]
    auto("7.7", "Virtual machines must limit PCI/PCIe device passthrough functionality", "medium",
         lambda d: not passthrough(d), lambda d: "VMs with passthrough devices: " + _names(passthrough(d)),
         "Remove passthrough devices that are not needed.", sections=["VMS"])
    _vm_rule(r, "7.8", "Ensure unauthorized modification and disconnection of devices is disabled", "medium",
             "isolation.device.edit.disable", _vm_true, False, "Set isolation.device.edit.disable = TRUE.")
    _vm_rule(r, "7.9", "Virtual machines must prevent unauthorized connection of devices", "medium",
             "isolation.device.connectable.disable", _vm_true, False,
             "Set isolation.device.connectable.disable = TRUE.")
    def device_rule(sec, title, pattern, fix, level="L1"):
        offenders = vm_devices(pattern)
        _rule(r, sec, title, "medium", lambda d: not offenders(d),
              lambda d: f"{len(vms(d))} VMs; devices present: {_names(offenders(d))}", fix, ["VMS"], level=level)
    # 7.10 and 7.23 stay Manual, as the document has them - whether a VM needs its
    # audio device, or can afford to lose page sharing, is the VM owner's call. The
    # evidence names the VMs either way, and the fix switches the setting.
    man("7.10", "Virtual machines must remove unnecessary audio devices", "low",
        "Remove sound/audio devices from the VMs unless they are required.",
        lambda d: "VMs with audio enabled: " + _names(
            name for name, keys in vms(d).items() for k, v in keys.items()
            if re.match(r"^(sound|hdaudio)\.present$", k) and _true(v)), sections=["VMS"])
    man("7.11", "Virtual machines must remove unnecessary AHCI devices", "low",
        "Remove AHCI controllers that no disk uses.")
    device_rule("7.12", "Virtual machines must remove unnecessary USB/XHCI devices",
                r"^(usb|usb_xhci|ehci)\.present$", "Remove USB/XHCI controllers (usb.present = FALSE).")
    device_rule("7.13", "Virtual machines must remove unnecessary serial port devices",
                r"^serial\d*\.present$", "Remove serial ports (serialX.present = FALSE).")
    device_rule("7.14", "Virtual machines must remove unnecessary parallel port devices",
                r"^parallel\d*\.present$", "Remove parallel ports (parallelX.present = FALSE).")
    device_rule("7.15", "Virtual machines must remove unnecessary CD/DVD devices",
                r"^(ide|sata)\d+:\d+\.present$", "Remove CD/DVD drives (ideX:Y.present = FALSE).", level="L2")
    device_rule("7.16", "Virtual machines must remove unnecessary floppy devices",
                r"^floppy\d*\.present$", "Remove floppy drives (floppyX.present = FALSE).")
    _vm_rule(r, "7.17", "Virtual machines must deactivate console drag and drop operations", "medium",
             "isolation.tools.dnd.disable", _vm_true, True, "Set isolation.tools.dnd.disable = TRUE.")
    _vm_rule(r, "7.18", "Virtual machines must deactivate console copy operations", "medium",
             "isolation.tools.copy.disable", _vm_true, True, "Set isolation.tools.copy.disable = TRUE.")
    _vm_rule(r, "7.19", "Virtual machines must deactivate console paste operations", "medium",
             "isolation.tools.paste.disable", _vm_true, True, "Set isolation.tools.paste.disable = TRUE.")
    man("7.20", "Virtual machines must limit access through the \"dvfilter\" network API", "medium",
        "Remove dvFilter filters the VM does not need.")
    _vm_rule(r, "7.21", "Virtual machines must deactivate virtual disk shrinking operations", "medium",
             "isolation.tools.diskShrink.disable", _vm_true, False, "Set isolation.tools.diskShrink.disable = TRUE.")
    _vm_rule(r, "7.22", "Virtual machines must deactivate virtual disk wiping operations", "medium",
             "isolation.tools.diskWiper.disable", _vm_true, False, "Set isolation.tools.diskWiper.disable = TRUE.")
    man("7.23", "Virtual machines must restrict sharing of memory pages with other VMs", "medium",
        "Set sched.mem.pshare.enable = FALSE in the VM's advanced settings.",
        lambda d: "VMs sharing memory pages: " + _names(
            name for name, keys in vms(d).items()
            if keys.get("sched.mem.pshare.enable") is None or _true(keys["sched.mem.pshare.enable"])),
        sections=["VMS"])
    _vm_rule(r, "7.24", "Virtual machines must not be able to obtain host information from the hypervisor", "medium",
             "tools.guestlib.enableHostInfo", _vm_false, True, "Set tools.guestlib.enableHostInfo = FALSE.")
    man("7.25", "Virtual machines must enable diagnostic logging", "low",
        "Keep the VM's diagnostic logging on (logging = TRUE, the default).",
        lambda d: "VMs with logging disabled: " + _names(
            name for name, keys in vms(d).items() if "log" in keys and not _true(keys["log"])), sections=["VMS"])
    _vm_rule(r, "7.26", "Virtual machines must limit the number of retained diagnostic logs", "low", "log.keepOld",
             lambda v: v.isdigit() and 0 < int(v) <= 10, False, "Set log.keepOld = 10.")
    _vm_rule(r, "7.27", "Virtual machines must limit the size of diagnostic logs", "low", "log.rotateSize",
             lambda v: v.isdigit() and 0 < int(v) <= 2048000, False, "Set log.rotateSize = 2048000.")
    man("7.28", "Virtual machines must limit informational messages from the virtual machine to the VMX file", "low",
        "Set tools.setInfo.sizeLimit = 1048576.",
        lambda d: "VMs with a larger info limit: " + _names(
            f"{name} ({keys['tools.setinfo.sizelimit']})" for name, keys in vms(d).items()
            if keys.get("tools.setinfo.sizelimit", "").isdigit() and int(keys["tools.setinfo.sizelimit"]) > 1048576),
        sections=["VMS"])
    man("7.29", "Virtual machines should have virtual machine hardware version 19 or newer", "low",
        "Upgrade the VM's hardware version (vmx-19 or newer) where the guest supports it.", level="L2")

    # 8 VMware Tools ──────────────────────────────────────────────────────
    tools = (
        ("8.1", "VMware Tools must be a version that has not reached End of General Support status", "high", "L1"),
        ("8.2", "VMware Tools must have all software updates installed", "high", "L1"),
        ("8.3", "VMware Tools should configure automatic upgrades as appropriate for the environment", "medium", "L1"),
        ("8.4", "VMware Tools on deployed virtual machines must prevent being recustomized", "medium", "L2"),
        ("8.5", "VMware Tools must limit the automatic addition of features", "medium", "L1"),
        ("8.6", "VMware Tools must limit the automatic removal of features", "medium", "L1"),
        ("8.7", "VMware Tools must deactivate GlobalConf unless required", "medium", "L1"),
        ("8.8", "VMware Tools must deactivate ContainerInfo unless required", "medium", "L2"),
        ("8.9", "VMware Tools must deactivate Appinfo information gathering unless required", "medium", "L2"),
        ("8.10", "VMware Tools must deactivate Guest Store Upgrade operations unless required", "medium", "L1"),
        ("8.11", "VMware Tools must deactivate Service Discovery unless required", "medium", "L2"),
        ("8.12", "VMware Tools must limit the use of MSI transforms when reconfiguring VMware Tools", "low", "L1"),
        ("8.13", "VMware Tools must enable VMware Tools logging", "medium", "L1"),
        ("8.14", "VMware Tools must send VMware Tools logs to the system log service", "medium", "L1"),
        ("8.15", "VMware Tools must deactivate Guest Operations unless required", "medium", "L2"),
    )
    for sec, title, sev, lvl in tools:
        man(sec, title, sev, "Review the VMware Tools configuration inside each guest (tools.conf).", level=lvl)

    r.sort(key=lambda x: tuple(int(p) for p in x.section.split(".")))
    return r


from app.modules.benchmark.versions import release_numbers  # noqa: E402

from .audit import cis_6_7, cis_7_0  # noqa: E402
from . import legacy as _legacy  # noqa: E402

# The documents the module scores, and the releases each one covers.
ESXI_9 = "CIS VMware ESXi 9.0 Benchmark v1.0.0"
ESXI_8 = "CIS VMware ESXi 8.0 Benchmark v1.4.0"
NEWEST = ESXI_9
COVERED = ((ESXI_9, (9, 0)), (ESXI_8, (8, 0)), (cis_7_0.BENCHMARK, (7, 0)), (cis_6_7.BENCHMARK, (6, 7)))
LEGACY_EDITIONS = {cis_7_0.BENCHMARK: cis_7_0, cis_6_7.BENCHMARK: cis_6_7}


def release_of(dump: str) -> tuple:
    """(major, minor, patch) of the host's ESXi release, or (0, 0, 0) when unknown."""
    v = version(dump)
    if not v or v == NOT_ESXI:
        return (0, 0, 0)
    return release_numbers(v)


def build_edition(edition: str) -> List[BenchmarkRule]:
    """The rule set of one document by its label."""
    if edition in LEGACY_EDITIONS:
        return _legacy.build_rules(LEGACY_EDITIONS[edition])
    return build_rules()


def edition_for(release: tuple) -> str:
    """The document that covers a host release, or "" when the module has none."""
    for label, start in COVERED:
        if tuple(release[:2]) >= start:
            return label
    return ""


def benchmark_for(dump: str) -> str:
    """The document the host's own release is scored against."""
    release = release_of(dump)
    edition = edition_for(release)
    if not edition:
        return NEWEST
    start = next(s for label, s in COVERED if label == edition)
    if release[:2] > start:
        return f"{edition}; the host runs {'.'.join(str(n) for n in release)}, newer than the document"
    return edition


def rules_for(dump: str) -> List[BenchmarkRule]:
    """The rules of the document that covers the host's release; ValueError when the
    host is not ESXi, or runs a release no document here covers."""
    v = version(dump)
    if not v or v == NOT_ESXI:
        raise ValueError("This host is not VMware ESXi (vmware -v did not answer).")
    edition = edition_for(release_of(dump))
    if not edition:
        raise ValueError(f"This benchmark covers ESXi 6.7, 7, 8 and 9; the host runs {v}.")
    return build_edition(edition)


def all_rules() -> List[BenchmarkRule]:
    """Every control any of the documents carries, in the newest one's order."""
    out = build_rules()
    seen = {r.id for r in out}
    for edition in (cis_7_0.BENCHMARK, cis_6_7.BENCHMARK):
        for rule in build_edition(edition):
            if rule.id not in seen:
                out.append(rule)
                seen.add(rule.id)
    return out


def describe(dump: str) -> str:
    kinds = [kind for kind, _n, _p, _v in vswitch_policies(dump)]
    return (f"{version(dump)}, {len(vms(dump))} VMs, {kinds.count('vSwitch')} standard vSwitches, "
            f"{kinds.count('port group')} port groups")
