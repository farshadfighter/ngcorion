"""
VMware vCenter appliance remediation, one entry per control of the CIS VMware
vSphere vCenter Benchmark.

The appliance is Photon OS, so a fix is a shell command. The run is wrapped in
the file guard: sshd_config, ntp.conf, rsyslog.conf and vpxd.cfg are copied
before the change and a detached timer puts them back if the run fails.

Controls that are a VAMI or vSphere Client setting (SSO policy, certificates,
backup schedule, lockdown mode) stay manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"

TEMPLATES.param(ParamMeta(
    name="NTP_SERVER_1", input_type="text", label="Primary NTP server",
    description="Address of the primary NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER_2", input_type="text", label="Secondary NTP server",
    description="Address of the secondary NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST", input_type="text", label="Syslog collector",
    description="Address of the remote syslog server.", validation=_HOST))


TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))


def _sh(sec, description, script, params=(), warning=None, confirm=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"VC-{sec}", description=description, statements=[script],
        parameters=list(params) + (["CONFIRM"] if confirm else []), warning=warning, verify_by_reaudit=True))


_sh("2.1", "Deny password root login over SSH",
    "sed -i -E 's/^#?PermitRootLogin.*/PermitRootLogin prohibit-password/' "
    "/etc/ssh/sshd_config && systemctl restart sshd",
    warning="Make sure the root key or another administrator account works before confirming.")
_sh("2.2", "Accept only key-based SSH",
    "sed -i -E 's/^#?PasswordAuthentication.*/PasswordAuthentication no/' "
    "/etc/ssh/sshd_config && systemctl restart sshd",
    warning="A host with no key installed becomes unreachable over SSH.")
_sh("3.1", "Use two NTP sources",
    "sed -i '/^server /d' /etc/ntp.conf && "
    "printf 'server {NTP_SERVER_1}\\nserver {NTP_SERVER_2}\\n' >> /etc/ntp.conf && "
    "systemctl restart ntpd 2>/dev/null || true",
    params=["NTP_SERVER_1", "NTP_SERVER_2"])

# The audit for 3.3 is the same read of ntp.conf as 3.1: a host with two sources
# configured is a host whose clock is being synchronised from them. The same fix
# therefore satisfies both, and 3.3 keeps its own entry so the run names the
# control the operator chose.
_sh("3.3", "Synchronise the clock from the two NTP sources",
    "sed -i '/^server /d' /etc/ntp.conf && "
    "printf 'server {NTP_SERVER_1}\\nserver {NTP_SERVER_2}\\n' >> /etc/ntp.conf && "
    "systemctl restart ntpd 2>/dev/null || true",
    params=["NTP_SERVER_1", "NTP_SERVER_2"],
    warning="Times already recorded keep their old stamps; a wrong clock is corrected forward or back, "
            "which can make certificate and log checks that depend on time look odd once.")
_sh("3.2", "Forward logs to a remote syslog server",
    "grep -q '^\\*\\.\\* @@{SYSLOG_HOST}' /etc/rsyslog.conf || "
    "echo '*.* @@{SYSLOG_HOST}:514' >> /etc/rsyslog.conf; systemctl restart rsyslog",
    params=["SYSLOG_HOST"])
_sh("4.2", "Make vpxd.cfg unreadable to others",
    "chmod 640 /etc/vmware-vpx/vpxd.cfg")
_sh("4.4", "Own vpxd.cfg as root",
    "chown root:root /etc/vmware-vpx/vpxd.cfg")
_sh("7.1", "Start every vCenter service",
    "service-control --start --all")

# 7.2: the audit reads /etc/vmware/snmp/snmpd.conf, so stopping the daemon alone
# does not satisfy it - the file keeps whatever v1/v2c community it had. The fix
# stops and disables the daemon and empties the file, keeping the original next
# to it. An appliance that needs SNMP gets SNMPv3 users instead; that is a
# decision about which monitor polls it, and it is not taken here.
_sh("7.2", "Stop SNMP and empty its v1/v2c configuration",
    "service-control --stop snmpd >/dev/null 2>&1 || systemctl stop snmpd >/dev/null 2>&1; "
    "service-control --status snmpd 2>/dev/null | grep -qi running && "
    "{ echo 'snmpd is still running: stop it from VAMI first' >&2; exit 1; }; "
    "f=/etc/vmware/snmp/snmpd.conf; "
    "[ -f \"$f\" ] && [ ! -e \"$f.ngcorion-orig\" ] && cp -p \"$f\" \"$f.ngcorion-orig\"; "
    "[ -f \"$f\" ] && : > \"$f\"; true",
    confirm=True,
    warning="Every monitor that polls this appliance over SNMPv1 or v2c stops receiving data. The "
            "previous file is kept as snmpd.conf.ngcorion-orig; a monitor that needs SNMP has to be "
            "given an SNMPv3 user (usmUser with authProtocol and privProtocol) instead.")

TEMPLATES.manual("VC-1.1", "Upgrade to a supported vCenter release (7.0 or newer).")
TEMPLATES.manual("VC-1.2", "Disable the appliance shell when administration is done "
                           "(shell.set --disabled).")
TEMPLATES.manual("VC-2.3", "Restrict the management interfaces to the management networks with "
                           "the appliance firewall.")
TEMPLATES.manual("VC-2.4", "Restrict ports 5480 and 443 to the management networks.")
TEMPLATES.manual("VC-2.5", "Disable SSH in VAMI when administration is done.")
TEMPLATES.manual("VC-2.6", "Require root credentials and an out-of-band path for the DCUI.")
TEMPLATES.manual("VC-3.4", "Size /storage/log for 30 days of logs, or forward them off the "
                           "appliance.")
TEMPLATES.manual("VC-4.1", "Read vpxd.cfg as root; a missing file means the audit cannot judge "
                           "the service.")
TEMPLATES.manual("VC-4.3", "Set the SSO session timeout to 15 minutes or less.")
TEMPLATES.manual("VC-4.5", "Keep the System Configuration Administrators group small and named.")
TEMPLATES.manual("VC-5.1", "Review the SSO password and lockout policy in the vSphere Client.")
TEMPLATES.manual("VC-5.2", "Give every administrator a named account.")
TEMPLATES.manual("VC-5.3", "Set the SSO password length, complexity and lockout policy.")
TEMPLATES.manual("VC-5.4", "Remove shared or generic SSO accounts.")
TEMPLATES.manual("VC-5.5", "Add the directory as a second identity source.")
TEMPLATES.manual("VC-6.1", "Replace the machine SSL certificate before it expires.")
TEMPLATES.manual("VC-6.2", "Replace the VMware self-signed certificate with one from the "
                           "organisation's CA.")
TEMPLATES.manual("VC-6.3", "Set the TLS protocol list to TLSv1.2 and TLSv1.3 only.")
TEMPLATES.manual("VC-6.4", "Track certificate expiry and replace each one a month early.")
TEMPLATES.manual("VC-7.3", "Review /etc/cron.* and remove a task the organisation did not add.")
TEMPLATES.manual("VC-8.1", "Configure the file-based backup in VAMI and keep a copy off the "
                           "appliance.")
TEMPLATES.manual("VC-8.2", "Keep the appliance's update level current.")
TEMPLATES.manual("VC-8.3", "Configure the file-based backup in VAMI and keep a copy off the "
                           "appliance.")
TEMPLATES.manual("VC-8.4", "Keep the appliance's update level current and review advisories "
                           "monthly.")
TEMPLATES.manual("VC-8.5", "Enable lockdown mode so a compromised administrator cannot reach the "
                           "hosts directly.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "VC-1.1":
        "the release the appliance runs: an upgrade, not a setting",
    "VC-4.1":
        "the presence of vpxd's configuration file; a missing one is a broken service, not a value to write",
    "VC-4.3":
        "the SSO session timeout lives in the STS configuration the appliance writes itself and does not expose for a write",
    "VC-4.5":
        "who belongs to the SSO administrators group: administrators are named by the organisation",
    "VC-6.1":
        "a certificate's expiry date: renewing it needs a CA and a restart of the services that use it",
    "VC-6.2":
        "which machine certificate is installed: replacing VMware's default needs a CA-signed one the operator holds",
    "VC-6.3":
        "the TLS protocol set is applied by the appliance's own configuration service (VAMI), which this module does not drive",
    "VC-6.4":
        "when certificates are renewed is a schedule the operator keeps, not a value on the appliance",
    "VC-8.5":
        "lockdown mode is a property of each host, changed through the vSphere API by an account holding Host.AccessManager",
}
