"""
Rules for the ESXi 6.7 and 7.0 documents.

Those documents number about ninety controls that the 8.0 and 9.0 documents
do not carry: the newer documents regrouped the sections (section 8 is the
VMs' configuration there, VMware Tools here), renamed the checks and dropped
whole families (the Unity/Guest-Host-Interaction knobs, the DCUI service, the
kernel module list). Building them as a delta on the 9.0 list would misreport
both documents, so each edition has its own inventory (audit/cis_6_7.py,
audit/cis_7_0.py) and every control in it names a canonical key: the 9.0
number where the newer document carries the same control, otherwise a slug
(``VM-AUTOLOGON``, ``NON-ROOT-ADMIN``, ...). This module holds one check per
key and assembles the rule from the edition's own number, level and
Automated/Manual status.

A control the document calls Manual is reported for review with the host's
current value as evidence and never scored.
"""

import re
from typing import Callable, Dict, List, Optional, Tuple

from app.modules.benchmark.rules import BenchmarkRule, section

from . import rules as R

# key -> (severity, check, evidence, remediation, data sections, unavailable reason)
_Entry = Tuple[str, Callable, Callable, str, Tuple[str, ...], Optional[Callable]]

CATALOG: Dict[str, _Entry] = {}


def _c(key, severity, check, evidence, remediation, sections=(), unavailable=None):
    if key in CATALOG:
        raise ValueError(f"duplicate canonical key {key}")
    CATALOG[key] = (severity, check, evidence, remediation, tuple(sections), unavailable)


def _always_false(_d):
    return False


def _in_range(lo, hi):
    return R._int_between(lo, hi)


def _adv_show(path):
    def evidence(d):
        v = R.adv(d, path)
        return f"{path.strip('/').replace('/', '.')} = " + (repr(v) if v is not None else "not present on this host")
    return evidence


# ── VMs' .vmx settings ──────────────────────────────────────────────────

def _vm_offenders(key, default_ok=False, ok=None):
    """VMs whose .vmx setting is missing (unless the default already holds the
    value the document asks for) or does not hold it."""
    def offenders(d):
        out = []
        for name, keys in R.vms(d).items():
            v = keys.get(key.lower())
            if v is None:
                if not default_ok:
                    out.append(f"{name} (not set)")
            elif not (ok or R._true)(v):
                out.append(f"{name} ({v})")
        return out
    return offenders


def _vm_check(key, default_ok=False, ok=None):
    offenders = _vm_offenders(key, default_ok, ok)

    def check(d):
        return not offenders(d)

    def evidence(d):
        return (f"{len(R.vms(d))} VMs; not compliant: {R._names(offenders(d))}"
                + ("; absent = VMware's secure default" if default_ok else ""))
    return check, evidence


def _vm_flag(key, vmx_key, remediation, severity="medium", default_ok=False, want=True):
    """A .vmx on/off setting the document wants TRUE (FALSE when want=False)."""
    ok = R._true if want else (lambda v: not R._true(v))
    check, evidence = _vm_check(vmx_key, default_ok=default_ok, ok=ok)
    _c(key, severity, check, evidence, remediation, ("VMS",))


def _vm_devices(key, pattern, remediation, severity="medium"):
    def offenders(d):
        return [f"{name} ({k})" for name, keys in R.vms(d).items()
                for k, v in keys.items() if re.match(pattern, k) and R._true(v)]

    def check(d):
        return not offenders(d)

    def evidence(d):
        return f"{len(R.vms(d))} VMs; devices present: {R._names(offenders(d))}"
    _c(key, severity, check, evidence, remediation, ("VMS",))


# ── section 1: install ─────────────────────────────────────────────────

_c("2.2", "high", _always_false,
   lambda d: R.version(d) or "(version unknown)",
   "Apply the current ESXi patch release; compare the build with VMware's release notes.", ("ESXI_VERSION",))

_c("2.4", "high",
   lambda d: section(d, "ACCEPTANCE").strip() in ("VMwareCertified", "VMwareAccepted", "PartnerSupported"),
   lambda d: f"acceptance level = {section(d, 'ACCEPTANCE').strip()}",
   "esxcli software acceptance set --level=PartnerSupported", ("ACCEPTANCE",))

_c("KERNEL-MODULES", "medium", _always_false,
   lambda d: "Compare the loaded modules with the approved build: esxcli system module list; "
             "esxcli system module get -m <module>.",
   "Unload and disable unapproved modules (esxcli system module set --enabled=false -m <module>).")

_c("2.10", "medium",
   lambda d: R.adv(d, "/Mem/ShareForceSalting") == "2",
   _adv_show("/Mem/ShareForceSalting"),
   "esxcli system settings advanced set -o /Mem/ShareForceSalting -i 2", ("ADVANCED",))

# ── section 2: communication and services ──────────────────────────────

def _ntp_servers(d):
    return [s for s in (R.kv_section(d, "NTP").get("Server") or "").split(",") if s.strip()]


def _ntp_ok(d):
    info = R.kv_section(d, "NTP")
    _policy, status = R.services(d).get("ntpd", ("unknown", ""))
    return (bool(_ntp_servers(d)) and (info.get("Enabled") or "").lower() == "true"
            and "running" in status.lower() and "not running" not in status.lower())


_c("NTP", "high", _ntp_ok,
   lambda d: (f"NTP enabled = {R.kv_section(d, 'NTP').get('Enabled')}; servers = {R._names(_ntp_servers(d))}; "
              f"ntpd: {R.service_text(d, 'ntpd')}"),
   "esxcli system ntp set -s <server1> -s <server2> -e true; /etc/init.d/ntpd start", ("NTP", "SERVICES"))


def _open_rulesets(d):
    _head, enabled, allowed = R.firewall(d)
    return [name for name, on in enabled.items() if on and allowed.get(name, "All") == "All"]


_c("5.1", "high", _always_false,
   lambda d: "enabled rulesets open to all IP addresses: " + R._names(_open_rulesets(d)),
   "esxcli network firewall ruleset allowedip add -r <ruleset> -i <network> for every enabled ruleset.",
   ("FIREWALL",))

_c("3.3", "medium",
   lambda d: R.adv(d, "/Config/HostAgent/plugins/solo/enableMob") == "0",
   _adv_show("/Config/HostAgent/plugins/solo/enableMob"),
   "esxcli system settings advanced set -o /Config/HostAgent/plugins/solo/enableMob -i 0")

_c("HOST-CERT", "high", _always_false,
   lambda d: "Identify the certificate the host presents: "
             "openssl s_client -connect <host>:443 | openssl x509 -noout -issuer -subject",
   "Replace the default self-signed certificate with one from the organisation's CA "
   "(host > Configure > Certificates in vCenter).")

_c("SNMP", "medium", _always_false,
   lambda d: (f"SNMP enabled = {R.kv_section(d, 'SNMP').get('Enable')}, communities = "
              f"{R.kv_section(d, 'SNMP').get('Communities') or 'none'}, v3 users = "
              f"{R.kv_section(d, 'SNMP').get('Users') or 'none'}"),
   "Use SNMPv3 users with auth/priv, or leave SNMP disabled: esxcli system snmp set --enable=false", ("SNMP",))

_c("5.3", "medium", _always_false,
   _adv_show("/Net/DVFilterBindIpAddress"),
   "esxcli system settings advanced set -o /Net/DVFilterBindIpAddress -d (unless a dvFilter appliance needs it).")

_c("REVOKED-CERTS", "medium", _always_false,
   lambda d: "Compare the host's trust store (and the certificates vCenter presents) with the issuer's "
             "revocation list.",
   "Remove certificates the issuer has revoked or that have expired, and stop the services using them.")

_c("AUTH-PROXY", "medium", _always_false,
   lambda d: "Inspect how the host joined Active Directory (host > Configure > Authentication Services in vCenter).",
   "Join the host to Active Directory through the vSphere Authentication Proxy rather than with host credentials.")

_c("VDS-HEALTHCHECK", "medium", _always_false,
   lambda d: "Check the health check settings of each distributed switch in vCenter.",
   "Disable the VDS health check (vCenter > network > distributed switch > Configure > Health check).")

# ── section 3: logging ────────────────────────────────────────────────

def _coredump(d):
    info = R.kv_section(d, "COREDUMP")
    server = ((info.get("Network Dump Server IP") or "").strip()
              or (info.get("Host Vmware URL") or "").strip())
    return (info.get("Network Coredump Enabled") or "").lower() == "true" and bool(server)


_c("COREDUMP-NETWORK", "medium", _coredump,
   lambda d: (f"network coredump enabled = {R.kv_section(d, 'COREDUMP').get('Network Coredump Enabled')}; "
              f"dump server = {R.kv_section(d, 'COREDUMP').get('Network Dump Server IP') or '(none)'}"),
   "esxcli system coredump network set -i <collector> -p 6500 -v true; esxcli system coredump network check",
   ("COREDUMP",))

_c("4.1", "medium", _always_false,
   lambda d: (f"log directory = {R.kv_section(d, 'SYSLOG').get('Local Log Output') or '(not reported)'}, "
              f"persistent = {R.kv_section(d, 'SYSLOG').get('Local Log Output Is Persistent')}"),
   "Set Syslog.global.logDir to a directory on a persistent datastore.", ("SYSLOG",))

_c("4.2", "high", lambda d: bool(R.loghost(d)),
   lambda d: f"remote syslog host = {R.loghost(d) or 'none'}",
   "esxcli system syslog config set --loghost=ssl://<collector>:1514; esxcli system syslog reload",
   ("ADVANCED", "SYSLOG"))

# ── section 4: access and authentication ──────────────────────────────

def _accounts(d):
    return [line.split()[0] for line in section(d, "ACCOUNTS").splitlines() if line.strip()]


def _admin_accounts(d):
    return [a for a in _accounts(d) if a.lower() not in ("root", "dcui")]


_c("NON-ROOT-ADMIN", "high", lambda d: bool(_admin_accounts(d)),
   lambda d: f"local accounts = {R._names(_accounts(d))}; non-root = {R._names(_admin_accounts(d))}",
   "Create a named account for day-to-day administration and give it the Administrator role "
   "(Host Client > Manage > Security & Users); keep root for emergencies.", ("ACCOUNTS",))

_c("3.11", "high", _always_false,
   _adv_show("/Security/PasswordQualityControl"),
   f"esxcli system settings advanced set -o /Security/PasswordQualityControl -s 'retry=3 {R.PASSWORD_POLICY}'")

_c("3.12", "medium", lambda d: _in_range(1, 5)(R.adv(d, "/Security/AccountLockFailures")),
   _adv_show("/Security/AccountLockFailures"),
   "esxcli system settings advanced set -o /Security/AccountLockFailures -i 5")

_c("3.13", "medium", lambda d: _in_range(15 * 60, 10 ** 9)(R.adv(d, "/Security/AccountUnlockTime")),
   _adv_show("/Security/AccountUnlockTime"),
   "esxcli system settings advanced set -o /Security/AccountUnlockTime -i 900")

_c("3.14", "medium", _always_false,
   _adv_show("/Security/PasswordHistory"),
   "esxcli system settings advanced set -o /Security/PasswordHistory -i 5")

_c("AD-AUTH", "high", _always_false,
   lambda d: "Inspect the host's Authentication Services and how DCUI/Host Client logins are authenticated.",
   "Join the host to Active Directory and let named accounts authenticate against it.")

_c("ESX-ADMINS-GROUP", "high", _always_false,
   lambda d: "Review the members of esxAdminsGroup (host > Configure > Permissions in vCenter) and of the "
             "host's local groups.",
   "Keep only the authorised accounts in esxAdminsGroup and remove the rest.")

_c("3.19", "high", _always_false,
   lambda d: "Review the Exception Users list of the host (host > Configure > Security Profile in vCenter).",
   "Keep lockdown-mode exception users to service accounts that need direct host access.")

# ── section 5: console ────────────────────────────────────────────────

_c("3.7", "low", lambda d: _in_range(1, 600)(R.adv(d, "/UserVars/DcuiTimeOut")),
   _adv_show("/UserVars/DcuiTimeOut"),
   "esxcli system settings advanced set -o /UserVars/DcuiTimeOut -i 600")

_c("3.2", "high", lambda d: R.service_off(d, "ESXShell"),
   lambda d: f"ESXi shell: {R.service_text(d, 'ESXShell')}",
   "vim-cmd hostsvc/disable_esx_shell; vim-cmd hostsvc/stop_esx_shell", ("SERVICES",))

_c("3.1", "high", lambda d: R.service_off(d, "SSH"),
   lambda d: (f"SSH: {R.service_text(d, 'SSH')} (this audit connects over SSH; disable it once auditing and "
              "hardening are done)"),
   "vim-cmd hostsvc/disable_ssh; vim-cmd hostsvc/stop_ssh", ("SERVICES",))

_c("DCUI-DISABLED", "medium", lambda d: R.service_off(d, "DCUI"),
   lambda d: f"direct console UI: {R.service_text(d, 'DCUI')}",
   "Set the DCUI startup policy to 'Start and Stop Manually' (host > Configure > System > Security Profile > "
   "Services > Direct Console UI).", ("SERVICES",))

_c("6.1.1", "medium", _always_false,
   lambda d: f"sfcbd-watchdog: {R.service_text(d, 'sfcbd-watchdog')}",
   "Give CIM-based tools a dedicated limited account; stop sfcbd-watchdog where CIM is not used.", ("SERVICES",))

_c("3.20", "high", lambda d: R.lockdown(d) in ("lockdownNormal", "lockdownStrict"),
   lambda d: f"lockdown mode = {R.lockdown(d)}",
   "Enable lockdown mode from vCenter (host > Configure > System > Security Profile).", ("LOCKDOWN",))

_c("3.21", "medium", lambda d: R.lockdown(d) == "lockdownStrict",
   lambda d: f"lockdown mode = {R.lockdown(d)}",
   "Enable strict lockdown mode from vCenter (host > Configure > System > Security Profile).", ("LOCKDOWN",))

_c("SSH-AUTHORIZED-KEYS", "medium", _always_false,
   lambda d: f"root's authorized_keys holds {section(d, 'SSH_KEYS').strip() or '(unknown)'} key lines "
             "(the keys themselves are never read).",
   "Empty /etc/ssh/keys-root/authorized_keys, or keep only the keys an approved process needs.", ("SSH_KEYS",))

_c("3.8", "medium", lambda d: _in_range(1, 300)(R.adv(d, "/UserVars/ESXiShellInteractiveTimeOut")),
   _adv_show("/UserVars/ESXiShellInteractiveTimeOut"),
   "esxcli system settings advanced set -o /UserVars/ESXiShellInteractiveTimeOut -i 300")

_c("3.9", "medium", lambda d: _in_range(1, 3600)(R.adv(d, "/UserVars/ESXiShellTimeOut")),
   _adv_show("/UserVars/ESXiShellTimeOut"),
   "esxcli system settings advanced set -o /UserVars/ESXiShellTimeOut -i 3600")

_c("3.18", "high", _always_false,
   _adv_show("/DCUI/Access"),
   "esxcli system settings advanced set -o /DCUI/Access -s root (only accounts that may override lockdown).")

_c("EXPOSED-CONFIG", "medium", _always_false,
   lambda d: "Download the exposed configuration files (https://<host>/host, unavailable while MOB is disabled) "
             "and compare them with the approved baseline.",
   "Restore any modified configuration file from the approved baseline and find out how it changed.")

# ── section 6: storage ───────────────────────────────────────────────

def _chap(d):
    """iSCSI adapters without mutual CHAP."""
    out = []
    for adapter, lines in R._blocks(d, "ISCSI").items():
        info = R._kv(lines)
        if info.get("Mutual Level", "prohibited").lower() != "required":
            out.append(f"{adapter} (uni {info.get('Level')}, mutual {info.get('Mutual Level')})")
    return out


_c("6.3.1", "high", lambda d: not _chap(d),
   lambda d: "iSCSI adapters without mutual CHAP: " + R._names(_chap(d))
   + ("" if R._blocks(d, "ISCSI") else " (no iSCSI adapters)"),
   "esxcli iscsi adapter auth chap set -A <vmhba> -d mutual -l required -N <name> -S <secret>", ("ISCSI",))

_c("6.3.2", "medium", _always_false,
   lambda d: "Each target and adapter has its own CHAP secret; compare them in the array's management console.",
   "Use a different CHAP secret on each host and target.")

_c("6.2.1", "high", _always_false,
   lambda d: "Review the storage vmk interfaces and the physical switches behind them.",
   "Put iSCSI/NFS traffic on dedicated vmk interfaces and separate VLANs.")

# ── section 7: network ───────────────────────────────────────────────

def _policy_offenders(field):
    def offenders(d):
        return [f"{kind} {name}" for kind, name, policy, _v in R.vswitch_policies(d)
                if R._true(policy.get(field, "true"))]
    return offenders


def _policy(field, remediation):
    offenders = _policy_offenders(field)

    def check(d):
        return bool(R.vswitch_policies(d)) and not offenders(d)

    def evidence(d):
        return f"{field} allowed on: {R._names(offenders(d))}"
    return check, evidence, remediation


for _key, _field, _fix in (
        ("5.6", "Allow Forged Transmits",
         "esxcli network vswitch standard policy security set -v <vSwitch> --allow-forged-transmits=false"),
        ("5.7", "Allow MAC Address Changes",
         "esxcli network vswitch standard policy security set -v <vSwitch> --allow-mac-change=false"),
        ("5.8", "Allow Promiscuous",
         "esxcli network vswitch standard policy security set -v <vSwitch> --allow-promiscuous=false")):
    _c(_key, "high", *_policy(_field, _fix), sections=("VSWITCH",))


def _vlan_groups(d, bad):
    return [f"{name} (VLAN {vlan})" for kind, name, _p, vlan in R.vswitch_policies(d)
            if kind == "port group" and vlan is not None and bad(vlan)]


_c("5.9", "medium", lambda d: not _vlan_groups(d, lambda v: v == 1),
   lambda d: "port groups on VLAN 1: " + R._names(_vlan_groups(d, lambda v: v == 1)),
   "Move port groups off the native VLAN.", ("VSWITCH",))

_c("VLAN-RESERVED", "medium", _always_false,
   lambda d: "port groups on VLANs reserved upstream (1001-1024, 3968-4047, 4094): "
             + R._names(_vlan_groups(d, lambda v: v in R.RESERVED_VLANS)),
   "Move port groups off the VLANs the upstream physical switches reserve for their own use.", ("VSWITCH",))

# One rule for both documents: ESXi 6.7 names VLAN 4095, ESXi 7 adds VLAN 0.
# A port group left untagged lists VLAN 0, which is how the documents describe
# the second value; the audit text itself only spells out VLAN 4095.
_c("5.10", "medium", lambda d: not _vlan_groups(d, lambda v: v in (4095, 0)),
   lambda d: "port groups on VLAN 4095 or 0: " + R._names(_vlan_groups(d, lambda v: v in (4095, 0))),
   "Give each port group its own VLAN unless the guest does the tagging.", ("VSWITCH",))

_c("VDS-NETFLOW", "medium", _always_false,
   lambda d: "Review each distributed switch's NetFlow collector in vCenter.",
   "Send NetFlow only to an authorised collector, or disable it on the distributed switch.")

_c("VDS-PORT-OVERRIDE", "medium", _always_false,
   lambda d: "Distributed switch port groups hold their override policies in vCenter; this connector reads the "
             "host only.",
   "Disable 'Override port policies' on every port group of the distributed switches.",
   (), lambda d: "distributed switches are vCenter objects and are not readable over the host's SSH connection")

# ── section 8: virtual machines ─────────────────────────────────────

_c("7.6", "medium", *_vm_check("RemoteDisplay.maxConnections", ok=lambda v: v == "1"),
   "Set RemoteDisplay.maxConnections = 1.", ("VMS",))

_vm_devices("7.16", r"^floppy\d*\.present$", "Remove floppy drives (floppyX.present = FALSE).")
_vm_devices("7.15", r"^(ide|sata)\d+:\d+\.present$", "Remove CD/DVD drives (ideX:Y.present = FALSE).",
            severity="medium")
_vm_devices("7.14", r"^parallel\d*\.present$", "Remove parallel ports (parallelX.present = FALSE).")
_vm_devices("7.13", r"^serial\d*\.present$", "Remove serial ports (serialX.present = FALSE).")
_vm_devices("7.12", r"^(usb|usb_xhci|ehci)\.present$", "Remove USB/XHCI controllers (usb.present = FALSE).")
_vm_devices("7.7", r"^pcipassthru\d+\.present$", "Remove passthrough devices that are not needed.")

_c("VM-SUPERFLUOUS", "medium", _always_false,
   lambda d: "Review each VM's devices and guest software against its purpose.",
   "Remove or disable the guest features the VM does not need.")

_c("VM-CONSOLE-USE", "medium", _always_false,
   lambda d: "Review who may open a VM console and from where (vCenter permissions).",
   "Limit console access to the administrators who need it.")

_c("VM-SERIAL-SECURE", "medium", _always_false,
   lambda d: "Review each virtual serial port's backing (telnet:// or a named pipe) in the VM's settings.",
   "Use a secure transport for virtual serial ports (no plain telnet, no world-readable pipes).")

_c("VM-DEPLOY-STD", "medium", _always_false,
   lambda d: "Review how the VMs were deployed (templates, content library, cloning) and by whom.",
   "Deploy VMs from approved templates through a documented process.")

_c("7.20", "medium", _always_false,
   lambda d: "Review the dvFilter filters attached to the VMs.",
   "Remove dvFilter filters the VM does not need.")

for _key, _vmx, _want in (
        ("VM-AUTOLOGON", "isolation.tools.ghi.autologon.disable", True),
        ("VM-BIOS-BBS", "isolation.bios.bbs.disable", True),
        ("VM-GHI-PROTOCOL", "isolation.tools.ghi.protocolhandler.info.disable", True),
        ("VM-UNITY-TASKBAR", "isolation.tools.unity.taskbar.disable", True),
        ("VM-UNITY-ACTIVE", "isolation.tools.unityActive.disable", True),
        ("VM-UNITY-WINDOW", "isolation.tools.unity.windowContents.disable", True),
        ("VM-UNITY-PUSH", "isolation.tools.unity.push.update.disable", True),
        ("VM-DND-GET", "isolation.tools.vmxDnDVersionGet.disable", True),
        ("VM-DND-SET", "isolation.tools.guestDnDVersionSet.disable", True),
        ("VM-SHELL-ACTION", "isolation.ghi.host.shellAction.disable", True),
        ("VM-DISK-TOPO", "isolation.tools.dispTopoRequest.disable", True),
        ("VM-TRASH-FOLDER", "isolation.tools.trashFolderState.disable", True),
        ("VM-GHI-TRAYICON", "isolation.tools.ghi.trayicon.disable", True),
        ("VM-UNITY", "isolation.tools.unity.disable", True),
        ("VM-UNITY-INTERLOCK", "isolation.tools.unityInterlockOperation.disable", True),
        ("VM-GETCREDS", "isolation.tools.getCreds.disable", True),
        ("VM-HGFS", "isolation.tools.hgfsServerSet.disable", True),
        ("VM-GHI-LAUNCHMENU", "isolation.tools.ghi.launchmenu.change", False),
        ("VM-MEMSCHED-FAKE", "isolation.tools.memSchedFakeSampleStats.disable", True),
        ("VM-GUI-OPTIONS", "isolation.tools.setGUIOptions.enable", False),
        ("VM-VIX", "isolation.tools.vixMessage.disable", True),
        ("VM-VGA-ONLY", "svga.vgaOnly", True)):
    _vm_flag(_key, _vmx, f"Set {_vmx} = {'TRUE' if _want else 'FALSE'}.", want=_want)

_c("VM-LIMITS", "medium", _always_false,
   lambda d: "Review each VM's resource limits (CPU, memory, disk shares) in its settings.",
   "Set CPU, memory and disk limits so that one VM cannot exhaust the host.")

# The keys the 9.0 document still names behave the same way here: an absent
# setting counts as VMware's default, which already holds the value the
# document asks for.
for _key, _flag in (
        ("7.17", "isolation.tools.dnd.disable"),
        ("7.18", "isolation.tools.copy.disable"),
        ("7.19", "isolation.tools.paste.disable"),
        ("7.21", "isolation.tools.diskShrink.disable"),
        ("7.22", "isolation.tools.diskWiper.disable"),
        ("7.8", "isolation.device.edit.disable"),
        ("7.9", "isolation.device.connectable.disable")):
    check, evidence = _vm_check(_flag, default_ok=True)
    _c(_key, "medium", check, evidence, f"Set {_flag} = TRUE.", ("VMS",))

_c("7.4", "low", *_vm_check("mks.enable3d", default_ok=True, ok=lambda v: not R._true(v)),
   "Set mks.enable3d = FALSE.", ("VMS",))


def _scsi_nonpersistent(d):
    out = []
    for name, keys in R.vms(d).items():
        for k, v in keys.items():
            if re.match(r"^scsi\d+:\d+\.mode$", k) and "nonpersistent" in v.lower():
                out.append(f"{name} ({k})")
    return out


_c("VM-NONPERSISTENT", "medium", lambda d: not _scsi_nonpersistent(d),
   lambda d: f"{len(R.vms(d))} VMs; nonpersistent disks: {R._names(_scsi_nonpersistent(d))}",
   "Leave the disk mode persistent unless losing all the guest's stored data is acceptable.", ("VMS",))

_c("7.24", "medium", *_vm_check("tools.guestlib.enableHostInfo", default_ok=True,
                                 ok=lambda v: not R._true(v)),
   "Set tools.guestlib.enableHostInfo = FALSE.", ("VMS",))
_c("7.26", "low", *_vm_check("log.keepOld", ok=lambda v: v.isdigit() and 0 < int(v) <= 10),
   "Set log.keepOld = 10.", ("VMS",))
_c("7.27", "low", *_vm_check("log.rotateSize", ok=lambda v: v.isdigit() and 0 < int(v) <= 2048000),
   "Set log.rotateSize = 2048000.", ("VMS",))
_c("7.28", "low", *_vm_check("tools.setInfo.sizeLimit", default_ok=True,
                             ok=lambda v: v.isdigit() and int(v) <= 1048576),
   "Set tools.setInfo.sizeLimit = 1048576.", ("VMS",))
_c("VM-VNC", "medium", *_vm_check("RemoteDisplay.vnc.enabled", default_ok=True,
                                   ok=lambda v: not R._true(v)),
   "Set RemoteDisplay.vnc.enabled = FALSE.", ("VMS",))


# ── assembly ─────────────────────────────────────────────────────────

def build_rules(edition) -> List[BenchmarkRule]:
    """One rule per control the edition's document carries, in its own numbering."""
    out: List[BenchmarkRule] = []
    for sec, key, level, manual, title in edition.CONTROLS:
        if key not in CATALOG:
            raise KeyError(f"{edition.BENCHMARK} {sec} names key {key}, which has no check")
        severity, check, evidence, remediation, sections, unavailable = CATALOG[key]
        out.append(BenchmarkRule(
            id=f"ESXI-{key}", section=sec, title=title, severity=severity, level=level,
            check_fn=check, evidence_fn=evidence, remediation=remediation, description=title,
            manual=manual, data_sections=list(sections), source="CIS", unavailable_fn=unavailable))
    return out
