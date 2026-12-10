"""
MikroTik RouterOS remediation, one entry per control of the CIS MikroTik
RouterOS Benchmark.

RouterOS has no configuration mode: each fix is a menu command, run one at a
time. The run is wrapped in RouterOS's own backup: ``/system backup save``
before the change and ``/system backup load`` if the run fails.

Controls that are a policy decision (default password, group design, shared
accounts, off-device backup, package set) stay manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_PREFIX = r"[0-9./]{1,18}"
_IFACE = r"[A-Za-z0-9/._-]{1,64}"

TEMPLATES.param(ParamMeta(
    name="MGMT_PREFIX", input_type="text", label="Management prefix",
    description="The network management may reach the device from.",
    placeholder="10.10.0.0/24", validation=_PREFIX))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST", input_type="text", label="Syslog collector",
    description="Address of the remote syslog server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER", input_type="text", label="NTP server",
    description="Address of the NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="SNMP_HOST", input_type="text", label="SNMP trap receiver",
    description="Address of the trap collector.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="BANNER", input_type="text", label="Login note",
    description="Warning shown at login.",
    default="Authorized access only. All activity is logged.",
    validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"))
TEMPLATES.param(ParamMeta(
    name="USER", input_type="text", label="Account",
    description="The account whose group is set.", default="admin",
    validation=r"[A-Za-z0-9_.-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="GROUP", input_type="select", label="Account group",
    description="The group the account is moved to.", default="read",
    options=["read", "write", "full"]))
TEMPLATES.param(ParamMeta(
    name="SCHEDULER", input_type="text", label="Scheduled entry",
    description="The scheduler entry the finding names.",
    placeholder="backup-nightly", validation=r"[A-Za-z0-9_.-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="DISCOVERY_LIST", input_type="text", label="Discovery interface list",
    description="The interface list neighbour discovery is limited to.", default="LAN",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="INTERFACE", input_type="text", label="Interface",
    description="The untrusted interface that must not send router advertisements.",
    placeholder="ether2", validation=_IFACE))


def _cmds(sec, description, lines, params=(), warning=None):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"MIKROTIK-{sec}", description=description, statements=list(lines),
        parameters=list(params), warning=warning, verify_by_reaudit=True))


# ── 2. services ───────────────────────────────────────────────────────────
_cmds("2.1", "Disable Telnet", ["/ip service disable telnet"])
_cmds("2.2", "Disable FTP", ["/ip service disable ftp"])
_cmds("2.3", "Disable the plain HTTP web service", ["/ip service disable www"])
_cmds("2.4", "Disable the API services",
      ["/ip service disable api", "/ip service disable api-ssl"])
_cmds("2.5", "Enable the SSH server", ["/ip service enable ssh"])
_cmds("2.6", "Restrict management services to the management network",
      ["/ip service set ssh address={MGMT_PREFIX}",
       "/ip service set winbox address={MGMT_PREFIX}",
       "/ip service set www-ssl address={MGMT_PREFIX}"],
      params=["MGMT_PREFIX"],
      warning="An address that does not include this session's source ends it.")
_cmds("2.7", "Disable Winbox", ["/ip service disable winbox"])

# ── 3. accounts ───────────────────────────────────────────────────────────
_cmds("3.2", "Restrict SSH to the management prefix",
      ["/ip service set ssh address={MGMT_PREFIX}"], params=["MGMT_PREFIX"])
_cmds("3.4", "Give the account only the group it needs",
      ["/user set {USER} group={GROUP}"], params=["USER", "GROUP"],
      warning="Moving the last full-access account to read leaves no administrator.")

# ── 4. logging and time ───────────────────────────────────────────────────
_cmds("4.1", "Send logs to a remote syslog server",
      ["/system logging action add name=remote target=remote remote-address={SYSLOG_HOST}"],
      params=["SYSLOG_HOST"])
_cmds("4.2", "Enable the NTP client",
      ["/system ntp client set enabled=yes servers={NTP_SERVER}"], params=["NTP_SERVER"])
_cmds("4.3", "Log security events to the remote action",
      ["/system logging add topics=critical,error,warning action=remote"])
_cmds("4.4", "Follow NTP",
      ["/system ntp client set enabled=yes servers={NTP_SERVER}"], params=["NTP_SERVER"])

# ── 5. SNMP ───────────────────────────────────────────────────────────────
_cmds("5.1", "Remove the SNMP communities", ["/snmp community remove [find]"])
_cmds("5.3", "Disable SNMPv1/v2c", ["/snmp set enabled=no"])
_cmds("5.4", "Send SNMPv3 traps to the collector",
      ["/snmp set trap-target={SNMP_HOST} trap-version=3"], params=["SNMP_HOST"])

# ── 6. login ──────────────────────────────────────────────────────────────
_cmds("6.1", "Show a login note",
      ["/system note set show-at-login=yes note=\"{BANNER}\""], params=["BANNER"])
_cmds("6.2", "Show a login note",
      ["/system note set show-at-login=yes note=\"{BANNER}\""], params=["BANNER"])
_cmds("6.3", "Require twelve-character passwords",
      ["/system security settings set min-password-length=12"])

# ── 7. discovery ──────────────────────────────────────────────────────────
_cmds("7.3", "Limit neighbour discovery to the trusted list",
      ["/ip neighbor discovery-settings set discover-interface-list={DISCOVERY_LIST}"],
      params=["DISCOVERY_LIST"])
_cmds("7.4", "Stop router advertisements on the untrusted interface",
      ["/ipv6 nd set interface={INTERFACE} advertise=no"], params=["INTERFACE"])

# ── 8. firewall ───────────────────────────────────────────────────────────
_cmds("8.1", "Drop input by default and accept management from the management prefix",
      ["/ip firewall filter add chain=input src-address={MGMT_PREFIX} action=accept "
       "comment=\"management\"",
       "/ip firewall filter add chain=input action=drop comment=\"default deny\""],
      params=["MGMT_PREFIX"],
      warning="The accept rule is added after any existing rules; a drop above it would end "
              "this session. Review the input chain first.")

# ── 3. accounts ───────────────────────────────────────────────────────────
_cmds("3.3", "Remove an account every administrator shares",
      ["/user remove {USER}"], params=["USER"],
      warning="The account and everything it owns disappear from the device. Create the individual accounts "
             "the administrators will use first, and check that this is not the account this run is using: "
             "removing it ends the session.")

# ── 8. scheduled scripts ──────────────────────────────────────────────────
_cmds("8.2", "Stop a scheduled entry from running unattended",
      ["/system scheduler disable {SCHEDULER}"], params=["SCHEDULER"],
      warning="The task stops running until it is enabled again. Disabling keeps the script and its schedule "
             "so it can be reviewed, which removing them would not.")

# ── beyond a command ──────────────────────────────────────────────────────
TEMPLATES.manual("MIKROTIK-1.1", "Upgrade to a supported RouterOS release (7.x or newer).")
TEMPLATES.manual("MIKROTIK-1.2", "Set a strong password for admin at first login.")
TEMPLATES.manual("MIKROTIK-3.1", "Give operators the read or write group instead of full.")
TEMPLATES.manual("MIKROTIK-3.5", "Configure the remote authentication server.")
TEMPLATES.manual("MIKROTIK-5.2", "Enable SNMPv3 with SHA authentication and AES encryption.")
TEMPLATES.manual("MIKROTIK-7.1", "Limit neighbour discovery to the trusted interfaces.")
TEMPLATES.manual("MIKROTIK-7.2", "Disable every interface that is not in use.")
TEMPLATES.manual("MIKROTIK-8.3", "Run /system backup save and /export and copy the files off "
                                 "the device.")
TEMPLATES.manual("MIKROTIK-8.4", "Remove the packages the device does not use.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "MIKROTIK-1.1":
        "the release the device runs: an upgrade, not a setting",
}
