"""
Cisco NX-OS remediation, one entry per control of the CIS Cisco NX-OS
Benchmark v1.2.1.

Every fix is a configuration block the switch applies itself. It is verified by
re-running the audit rule that reported the finding against a fresh collection,
so a fix counts only when the switch now reads as compliant.

The run is wrapped in NX-OS's own ``configure terminal revert timer``: unless
the change is confirmed within the window, the switch puts the previous
configuration back on its own.

CIS manual controls are exposed as guidance, not executable fixes.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

from .rules import all_rules

TEMPLATES = TemplateSet()

# ── parameters ────────────────────────────────────────────────────────────
_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_KEY = r"[A-Za-z0-9._+/,=@#%*-]{1,128}"

TEMPLATES.param(ParamMeta(
    name="TACACS_SERVER_1", input_type="text", label="First TACACS+ server",
    description="Address of the first TACACS+ server.", validation=_HOST,
    placeholder="10.10.0.11"))
TEMPLATES.param(ParamMeta(
    name="TACACS_SERVER_2", input_type="text", label="Second TACACS+ server",
    description="Address of the second TACACS+ server (the benchmark asks for two).",
    validation=_HOST, placeholder="10.10.0.12"))
TEMPLATES.param(ParamMeta(
    name="TACACS_KEY", input_type="password", label="TACACS+ shared secret",
    description="Shared secret the switch and both servers use.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="TACACS_GROUP", input_type="text", label="TACACS+ server group",
    description="Name of the AAA server group.", default="TACACS",
    validation=r"[A-Za-z0-9_-]{1,64}"))

TEMPLATES.param(ParamMeta(
    name="RADIUS_SERVER_1", input_type="text", label="First RADIUS server",
    description="Address of the first RADIUS server.", validation=_HOST,
    placeholder="10.10.0.21"))
TEMPLATES.param(ParamMeta(
    name="RADIUS_SERVER_2", input_type="text", label="Second RADIUS server",
    description="Address of the second RADIUS server (the benchmark asks for two).",
    validation=_HOST, placeholder="10.10.0.22"))
TEMPLATES.param(ParamMeta(
    name="RADIUS_KEY", input_type="password", label="RADIUS shared secret",
    description="Shared secret the switch and both servers use.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="RADIUS_GROUP", input_type="text", label="RADIUS server group",
    description="Name of the AAA server group.", default="RADIUS",
    validation=r"[A-Za-z0-9_-]{1,64}"))

TEMPLATES.param(ParamMeta(
    name="AAA_GROUP", input_type="text", label="AAA server group",
    description="The server group the default login method uses.", default="TACACS",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="SSH_USER", input_type="text", label="Administrator account",
    description="The local account the public key is bound to.", default="admin",
    validation=r"[A-Za-z0-9_.-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="SSH_PUBKEY", input_type="text", label="Public key (base64)",
    description="The ssh-rsa key body, without the leading 'ssh-rsa'.",
    validation=r"[A-Za-z0-9+/=]{20,4096}"))
TEMPLATES.param(ParamMeta(
    name="BANNER", input_type="text", label="Login banner",
    description="Warning shown before and after login.",
    default="Authorized access only. All activity is logged.",
    validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST", input_type="text", label="Syslog collector",
    description="Address of the remote syslog server.", validation=_HOST,
    placeholder="10.10.0.30"))
TEMPLATES.param(ParamMeta(
    name="TZ_NAME", input_type="text", label="Time zone name",
    description="The zone's name, as 'clock timezone' takes it.", default="UTC",
    validation=r"[A-Za-z0-9_/+-]{1,40}"))
TEMPLATES.param(ParamMeta(
    name="TZ_HOURS", input_type="number", label="Offset hours",
    description="Hours offset from UTC.", default="0", min_value=-12, max_value=14))
TEMPLATES.param(ParamMeta(
    name="TZ_MINUTES", input_type="number", label="Offset minutes",
    description="Minutes offset from UTC.", default="0", min_value=0, max_value=59))
TEMPLATES.param(ParamMeta(
    name="SNMP_USER", input_type="text", label="SNMPv3 user",
    description="The SNMPv3 monitoring account.", default="monitor",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_GROUP", input_type="text", label="SNMPv3 group",
    description="The read-only group the account belongs to.", default="network-operator",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_AUTH_KEY", input_type="password", label="SNMPv3 authentication key",
    description="Authentication passphrase (SHA).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_PRIV_KEY", input_type="password", label="SNMPv3 privacy key",
    description="Privacy passphrase (AES-128).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="INTERFACE", input_type="text", label="Interface",
    description="The interface the control applies to, as NX-OS names it.",
    placeholder="Ethernet1/1", validation=r"[A-Za-z0-9/._-]{1,64}"))

def _add(sec, description, block, params=(), warning=None, restart=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"NXOS-{sec}", description=description,
        statements=[block] if isinstance(block, str) else list(block),
        parameters=list(params), warning=warning, requires_restart=restart,
        verify_by_reaudit=True))

# ── 1.1 authentication ────────────────────────────────────────────────────
_add("1.1.1.1", "Use two TACACS+ servers for administrator authentication",
     "feature tacacs+\n"
     "tacacs-server key {TACACS_KEY}\n"
     "tacacs-server host {TACACS_SERVER_1}\n"
     "tacacs-server host {TACACS_SERVER_2}\n"
     "aaa group server tacacs+ {TACACS_GROUP}\n"
     "server {TACACS_SERVER_1}\n"
     "server {TACACS_SERVER_2}\n"
     "exit\n"
     "aaa authentication login default group {TACACS_GROUP} local\n"
     "aaa authentication login console group {TACACS_GROUP} local\n"
     "aaa accounting default group {TACACS_GROUP}",
     params=["TACACS_SERVER_1", "TACACS_SERVER_2", "TACACS_KEY", "TACACS_GROUP"],
     warning="Administrators authenticate against these servers; make sure both are reachable "
             "before confirming, or the local accounts are the only way back in.")
_add("1.1.1.2", "Bind an SSH public key to the administrator account",
     "username {SSH_USER} sshkey ssh-rsa {SSH_PUBKEY}", params=["SSH_USER", "SSH_PUBKEY"])
_add("1.1.1.3", "Use two RADIUS servers for administrator authentication",
     "radius-server key {RADIUS_KEY}\n"
     "radius-server host {RADIUS_SERVER_1} authentication accounting\n"
     "radius-server host {RADIUS_SERVER_2} authentication accounting\n"
     "aaa group server radius {RADIUS_GROUP}\n"
     "server {RADIUS_SERVER_1}\n"
     "server {RADIUS_SERVER_2}\n"
     "exit\n"
     "aaa authentication login default group {RADIUS_GROUP} local\n"
     "aaa authentication login console group {RADIUS_GROUP} local",
     params=["RADIUS_SERVER_1", "RADIUS_SERVER_2", "RADIUS_KEY", "RADIUS_GROUP"],
     warning="Administrators authenticate against these servers; keep a working local account "
             "before confirming.")
_add("1.1.2.1", "Authenticate VTY logins through the AAA server group",
     "aaa authentication login default group {AAA_GROUP} local", params=["AAA_GROUP"],
     warning="A wrong group name locks out remote administration; keep 'local' as the fallback.")

# ── 1.2 administrative access ─────────────────────────────────────────────

_add("1.2.3", "Limit SSH login attempts to three", "ssh login-attempts 3")
_add("1.2.4", "Set the console exec timeout to 10 minutes",
     "line console\nexec-timeout 10")
_add("1.2.5", "Set the VTY exec timeout to 10 minutes",
     "line vty\nexec-timeout 10")
_add("1.2.6", "Limit the number of concurrent VTY sessions",
     "line vty\nsession-limit 16")
_add("1.2.7", "Disable the Telnet server", "no feature telnet")

# ── 1.3 banners ───────────────────────────────────────────────────────────
_add("1.3.1", "Show a banner before login", "banner motd # {BANNER} #", params=["BANNER"])
_add("1.3.2", "Show a banner after login", "banner exec # {BANNER} #", params=["BANNER"])

# ── 1.4 local credentials ─────────────────────────────────────────────────
_add("1.4.1", "Enforce password complexity for local accounts", "password strength-check")

_add("1.4.3", "Set password lifetime, warning and grace time",
     "userpassphrase default-lifetime 365\n"
     "userpassphrase default-warntime 10\n"
     "userpassphrase default-gracetime 10")
_add("1.4.4", "Require a password length of at least 20",
     "userpassphrase min-length 20 max-length 127")

# ── 1.5 logging ───────────────────────────────────────────────────────────
_add("1.5.1", "Send logs to a remote syslog server",
     "logging server {SYSLOG_HOST}\nlogging source-interface mgmt0", params=["SYSLOG_HOST"])
_add("1.5.2", "Log successful and failed administrative logins",
     "logging level authpriv 5")

# ── 1.6 time ──────────────────────────────────────────────────────────────

_add("1.6.2", "Set the time zone", "clock timezone {TZ_NAME} {TZ_HOURS} {TZ_MINUTES}",
     params=["TZ_NAME", "TZ_HOURS", "TZ_MINUTES"])

# ── 1.7 boot ──────────────────────────────────────────────────────────────
_add("1.7.1", "Disable Power-on Auto Provisioning", "no boot poap enable")
_add("1.7.2", "Boot from the local bootflash only", "boot order bootflash")

# ── 1.9 SNMP ──────────────────────────────────────────────────────────────
_add("1.9.1", "Use SNMPv3 with authentication and privacy",
     "snmp-server user {SNMP_USER} {SNMP_GROUP} auth sha {SNMP_AUTH_KEY} "
     "priv aes-128 {SNMP_PRIV_KEY}\n"
     "snmp-server globalEnforcePriv",
     params=["SNMP_USER", "SNMP_GROUP", "SNMP_AUTH_KEY", "SNMP_PRIV_KEY"])
_add("1.9.2", "Enable SNMP traps", "snmp-server enable traps")

# ── 1.10 management plane ─────────────────────────────────────────────────

# ── 3.1 routing ───────────────────────────────────────────────────────────

# ── 3.2 layer 3 hardening ─────────────────────────────────────────────────

_add("3.2.2", "Disable ICMP redirects on the interface",
     "interface {INTERFACE}\nno ip redirects", params=["INTERFACE"])
_add("3.2.3", "Disable proxy ARP on the interface",
     "interface {INTERFACE}\nno ip proxy-arp", params=["INTERFACE"])

_add("3.2.5", "Disable IP source routing", "no ip source-route")

# ── 3.3 layer 2 hardening ─────────────────────────────────────────────────

# ── 3.4 discovery ─────────────────────────────────────────────────────────

# ── beyond a command ──────────────────────────────────────────────────────
TEMPLATES.manual("NXOS-0.1", "Upgrade to an NX-OS release the benchmark covers (9.3 or newer).")
TEMPLATES.manual("NXOS-1.5.3", "Configure a flow exporter, flow record and flow monitor, and "
                               "apply the monitor to the uplinks and strategic ports.")
TEMPLATES.manual("NXOS-1.6.3", "Configure daylight saving with the dates your region uses.")
TEMPLATES.manual("NXOS-1.7.3", "Regenerate the SSH host key at 2048 bits or larger "
                               "(ssh key rsa 2048) during a maintenance window.")
TEMPLATES.manual("NXOS-1.8.1", "Enable FIPS mode where the release supports it and the "
                               "compliance regime requires it.")
TEMPLATES.manual("NXOS-1.9.4", "Remove every read-write SNMP group; keep network-operator only.")
TEMPLATES.manual("NXOS-2.1.1", "Apply the platform's default CoPP policy and confirm SSH, SNMP "
                               "and NTP are policed.")
TEMPLATES.manual("NXOS-3.1.1.3", "EIGRP logs adjacency changes by default; confirm no "
                                 "log-adjacency-changes is set.")
TEMPLATES.manual("NXOS-3.1.4.2", "Create one loopback per router and peer the routing protocols "
                                 "over it.")
TEMPLATES.manual("NXOS-3.1.4.3", "Do not configure multicast groups in the routing protocols.")
TEMPLATES.manual("NXOS-3.5.1", "Configure FCoE only where the SAN design needs it; keep the FCF "
                               "parameters explicit.")
TEMPLATES.manual("NXOS-3.5.2", "Define one VSAN per fabric and zone each host to its storage only.")
TEMPLATES.manual("NXOS-4.1", "Schedule a daily local configuration backup (scheduler job and "
                             "schedule).")
TEMPLATES.manual("NXOS-4.2", "Schedule a copy of the running configuration to a remote "
                             "repository.")
TEMPLATES.manual("NXOS-4.3", "Alert on every configuration change from the backup host that "
                             "holds the repository.")

# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "NXOS-0.1":
        "the release the switch runs: an upgrade, not a setting",
}


# CIS manual controls require operator judgment; a command echo is not verification.
for rule in all_rules():
    if rule.manual and TEMPLATES.get(rule.id) is None:
        TEMPLATES.manual(rule.id, rule.remediation)
