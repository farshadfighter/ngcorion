"""
Huawei VRP remediation, one entry per control of the CIS Huawei VRP
Benchmark.

Every fix is a system-view block. The run is wrapped in VRP's configuration
archive: a copy of the configuration is saved to the device before the change
and put back if the run fails.

Controls that are a policy decision (factory accounts, privilege levels,
off-device backup, release tracking) stay manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_KEY = r"[A-Za-z0-9._+/,=@#%*-]{1,128}"
_IFACE = r"[A-Za-z0-9/._-]{1,64}"

TEMPLATES.param(ParamMeta(
    name="USER", input_type="text", label="Administrator account",
    description="The local account that receives the password.", default="admin",
    validation=r"[A-Za-z0-9_.-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="PASSWORD", input_type="text", label="Account password",
    description="Password for the local account (stored as an irreversible cipher).",
    validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST", input_type="text", label="Syslog collector",
    description="Address of the remote syslog server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER", input_type="text", label="NTP server",
    description="Address of the NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="SNMP_COMMUNITY", input_type="text", label="Legacy SNMP community",
    description="The v1/v2c community string to remove.", validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_USER", input_type="text", label="SNMPv3 user",
    description="The SNMPv3 monitoring account.", default="monitor",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_GROUP", input_type="text", label="SNMPv3 group",
    description="The read-only group the account belongs to.", default="monitor",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_KEY", input_type="text", label="SNMPv3 key",
    description="Authentication and privacy passphrase.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_HOST", input_type="text", label="SNMP trap receiver",
    description="Address of the trap collector.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="BANNER", input_type="text", label="Login header",
    description="Warning shown before login.",
    default="Authorized access only. All activity is logged.",
    validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"))
TEMPLATES.param(ParamMeta(
    name="ACL", input_type="number", label="Management ACL",
    description="Number of the ACL that limits VTY access.", default="2000",
    min_value=2000, max_value=3999))
TEMPLATES.param(ParamMeta(
    name="RADIUS_NAME", input_type="text", label="RADIUS template",
    description="Name of the RADIUS server template.", default="CORP",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="RADIUS_SERVER", input_type="text", label="RADIUS server",
    description="Address of the authentication server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="RADIUS_KEY", input_type="text", label="RADIUS secret",
    description="Shared secret for the server.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="TZ_NAME", input_type="text", label="Time zone name",
    description="The zone's name.", default="UTC", validation=r"[A-Za-z0-9_/+-]{1,40}"))
TEMPLATES.param(ParamMeta(
    name="TZ_OFFSET", input_type="text", label="Time zone offset",
    description="Offset from UTC as HH:MM.", default="00:00",
    validation=r"-?[0-9]{2}:[0-9]{2}"))
TEMPLATES.param(ParamMeta(
    name="INTERFACE", input_type="text", label="Interface",
    description="The interface the control applies to.", placeholder="GigabitEthernet0/0/1",
    validation=_IFACE))


def _add(sec, description, block, params=(), warning=None):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"HUAWEI-{sec}", description=description, statements=[block],
        parameters=list(params), warning=warning, verify_by_reaudit=True))


# ── 2. management services ────────────────────────────────────────────────
_add("2.1", "Enable the STelnet server", "stelnet server enable")
_add("2.2", "Refuse SSH version 1", "undo ssh server compatible-ssh1x enable")
_add("2.5", "Refuse SSH version 1", "undo ssh server compatible-ssh1x enable")
_add("2.3", "Disable Telnet", "undo telnet server enable")
_add("2.4", "Disable the HTTP servers", "undo http server enable\nundo http secure-server enable")
_add("2.6", "Accept only SSH on the VTY lines",
     "user-interface vty 0 4\nprotocol inbound ssh")
_add("2.7", "Disable FTP and TFTP",
     "undo ftp server enable\nundo tftp server enable")

# ── 3. accounts ───────────────────────────────────────────────────────────
_add("3.1", "Authenticate VTY logins through AAA",
     "user-interface vty 0 4\nauthentication-mode aaa",
     warning="The account must exist in the local or remote AAA database before confirming.")
_add("3.2", "Give the local account a password",
     "aaa\n"
     "local-user {USER} password irreversible-cipher {PASSWORD}\n"
     "local-user {USER} service-type ssh\n"
     "local-user {USER} privilege level 15",
     params=["USER", "PASSWORD"])
_add("3.3", "Enforce a password policy for administrators",
     "aaa\nlocal-aaa-user password policy administrator")
_add("3.5", "Authenticate administrators against a RADIUS server",
     "radius-server template {RADIUS_NAME}\n"
     "radius-server authentication {RADIUS_SERVER} 1812\n"
     "radius-server shared-key cipher {RADIUS_KEY}",
     params=["RADIUS_NAME", "RADIUS_SERVER", "RADIUS_KEY"])
_add("3.7", "Time out idle VTY sessions",
     "user-interface vty 0 4\nidle-timeout 10 0")

# ── 4. logging and time ───────────────────────────────────────────────────
_add("4.1", "Send logs to a remote syslog server",
     "info-center loghost {SYSLOG_HOST}", params=["SYSLOG_HOST"])
_add("4.2", "Use an NTP server", "ntp-service unicast-server {NTP_SERVER}",
     params=["NTP_SERVER"])
_add("4.3", "Set the time zone", "clock timezone {TZ_NAME} add {TZ_OFFSET}",
     params=["TZ_NAME", "TZ_OFFSET"])
_add("4.4", "Record warning-level security events",
     "info-center source default channel 2 log level warning")

# ── 5. SNMP ───────────────────────────────────────────────────────────────
_add("5.1", "Remove the SNMPv1/v2c community",
     "undo snmp-agent community {SNMP_COMMUNITY}", params=["SNMP_COMMUNITY"])
_add("5.2", "Use SNMPv3 only", "snmp-agent sys-info version v3")
_add("5.3", "Authenticate and encrypt the SNMPv3 user",
     "snmp-agent usm-user v3 {SNMP_USER} {SNMP_GROUP} authentication-mode sha cipher "
     "{SNMP_KEY} privacy-mode aes128",
     params=["SNMP_USER", "SNMP_GROUP", "SNMP_KEY"])
_add("5.4", "Send SNMPv3 traps to the collector",
     "snmp-agent target-host trap address udp-domain {SNMP_HOST} params securityname "
     "{SNMP_USER} v3", params=["SNMP_HOST", "SNMP_USER"])

# ── 6. login and sessions ─────────────────────────────────────────────────
_add("6.1", "Show a header before login", "header login information \"{BANNER}\"",
     params=["BANNER"])
_add("6.4", "Show a header before login", "header login information \"{BANNER}\"",
     params=["BANNER"])
_add("6.2", "Time out idle VTY sessions",
     "user-interface vty 0 4\nidle-timeout 10 0")
_add("6.3", "Time out the console session",
     "user-interface console 0\nidle-timeout 10 0")

# ── 7. layer 2 ────────────────────────────────────────────────────────────
_add("7.1", "Disable LLDP", "undo lldp enable")
_add("7.3", "Protect edge ports from BPDUs",
     "stp bpdu-protection\ninterface {INTERFACE}\nstp edged-port enable", params=["INTERFACE"])
_add("7.4", "Limit the MAC addresses on the port",
     "interface {INTERFACE}\nport-security enable\nport-security max-mac-num 1",
     params=["INTERFACE"])

# ── 8. management access ──────────────────────────────────────────────────
_add("8.1", "Limit VTY access with an ACL",
     "user-interface vty 0 4\nacl {ACL} inbound", params=["ACL"],
     warning="An ACL that does not include this session's source address ends it.")

# ── beyond a command ──────────────────────────────────────────────────────
TEMPLATES.manual("HUAWEI-1.1", "Upgrade to a supported VRP release.")
TEMPLATES.manual("HUAWEI-1.2", "Remove the factory account and set an administrative password.")
TEMPLATES.manual("HUAWEI-3.4", "Give operators privilege level 1-14 instead of 15.")
_add("3.6", "Remove an account every administrator shares",
     "undo local-user {USER}", params=["USER"],
     warning="The account is deleted from the device, with everything it owns. Create the individual accounts the administrators will use first, and check that this is not the account this run is using: removing it ends the session.")
TEMPLATES.manual("HUAWEI-7.2", "Shut down every interface that is not in use.")
TEMPLATES.manual("HUAWEI-8.2", "Export the configuration to the management server nightly.")
TEMPLATES.manual("HUAWEI-8.3", "Track Huawei's security advisories for the installed release.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "HUAWEI-1.1":
        "the release the device runs: an upgrade, not a setting",
}
