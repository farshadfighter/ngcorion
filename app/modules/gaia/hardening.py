"""
Check Point Gaia remediation, one entry per control of the CIS Check Point
Firewall Benchmark.

Each fix is a Gaia clish command. The run is wrapped in a named configuration
the device keeps itself: ``save config`` before the change and ``load config``
if the run fails.

The controls that stay manual are policy decisions (management network,
interface use, anti-spoofing, MFA, backup schedule) and the settings Gaia
only offers through the web interface.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_PREFIX = r"[0-9./]{1,18}"

TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST", input_type="text", label="Syslog collector",
    description="Address of the remote audit-log server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER", input_type="text", label="NTP server",
    description="Address of the NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="BANNER", input_type="text", label="Login message",
    description="Warning shown at login.",
    default="Authorized access only. All activity is logged.",
    validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"))
TEMPLATES.param(ParamMeta(
    name="MGMT_PREFIX", input_type="text", label="Management prefix",
    description="The network allowed to open SSH sessions.",
    placeholder="10.10.0.0/24", validation=_PREFIX))
TEMPLATES.param(ParamMeta(
    name="TACACS_SERVER", input_type="text", label="TACACS+ server",
    description="Address of the AAA server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="TIMEZONE", input_type="text", label="Time zone",
    description="The Gaia time zone name.", default="UTC",
    validation=r"[A-Za-z0-9_/+-]{1,40}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_TRAP_HOST", input_type="text", label="SNMP trap receiver",
    description="Address of the trap collector.", validation=_HOST))


def _cmds(sec, description, lines, params=(), warning=None):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"GAIA-{sec}", description=description, statements=list(lines),
        parameters=list(params), warning=warning, verify_by_reaudit=True))


_cmds("2.1", "Enable SSH version 2",
      ["set ssh server enable", "set ssh server version v2"])
_cmds("2.2", "Disable Telnet", ["set telnet server disable"])
_cmds("2.3", "Serve web management over HTTPS only",
      ["set web https enable", "set web http disable"])
_cmds("2.5", "Accept only SSH version 2", ["set ssh server version v2"])
_cmds("2.6", "Deny root login over SSH", ["set ssh server allow-root-login false"])
_cmds("2.7", "Restrict SSH to the management network",
      ["set ssh server allowed-client {MGMT_PREFIX}"], params=["MGMT_PREFIX"],
      warning="A prefix that does not include this session's source ends it.")
_cmds("3.3", "Time out idle sessions", ["set session timeout 10"])
# 3.2: the audit reads the password-controls lines, so the fix writes them. The
# length is the operator's decision; the rest are the values the benchmark asks
# for and do not depend on this site.
TEMPLATES.param(ParamMeta(
    name="MIN_PASSWORD_LENGTH", input_type="number", label="Minimum password length",
    description="Characters an administrator password needs at least (8-64). Individual users' "
                "existing passwords keep working until they are changed.",
    min_value=8, max_value=64, default="12"))
_cmds("3.2", "Configure the administrator password policy",
      ["set password-controls length {MIN_PASSWORD_LENGTH}",
       "set password-controls complexity 4",
       "set password-controls history 5"],
      params=["MIN_PASSWORD_LENGTH"],
      warning="Applies when a password is set or changed. Older Gaia builds name these "
              "sub-commands differently and reject them; the policy then stays as it was and the "
              "control reports that it did not land.")
_cmds("3.4", "Authenticate administrators against TACACS+",
      ["set aaa tacacs-servers priority 1 {TACACS_SERVER}"], params=["TACACS_SERVER"])
_cmds("4.1", "Send audit logs to a remote server",
      ["set syslog auditlogs add {SYSLOG_HOST} logswitch on"], params=["SYSLOG_HOST"])
_cmds("4.2", "Use an NTP server",
      ["set ntp server primary {NTP_SERVER} version 4"], params=["NTP_SERVER"])
_cmds("4.3", "Keep audit logs locally and remotely",
      ["set syslog auditlogs add {SYSLOG_HOST} logswitch on"], params=["SYSLOG_HOST"])
_cmds("4.4", "Set the time zone", ["set timezone {TIMEZONE}"], params=["TIMEZONE"])
_cmds("5.2", "Use SNMPv3", ["set snmp agent version 3"])
# 5.3: the audit wants the v3 user to authenticate and to encrypt, which means a
# user name and two secrets only the site has. The fix creates that user; the
# passwords are never echoed back, and the verdict comes from re-reading the
# device's configuration, so a build that rejects the sub-command reports that it
# did not land instead of claiming success.
TEMPLATES.param(ParamMeta(
    name="SNMP_USER", input_type="text", label="SNMPv3 user name",
    description="The user the monitoring station authenticates as.",
    required=True, validation=r"[A-Za-z0-9_.@-]{1,32}", placeholder="monitoring"))
TEMPLATES.param(ParamMeta(
    name="SNMP_AUTH_PASSWORD", input_type="password", label="Authentication password",
    description="The user's authentication secret. It is written to the device's configuration and never "
                "shown again.",
    required=True, validation=r"[A-Za-z0-9._~!@#%^+=:*-]{8,64}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_PRIV_PASSWORD", input_type="password", label="Privacy password",
    description="The user's encryption secret, for the encrypted SNMPv3 sessions the control asks for.",
    required=True, validation=r"[A-Za-z0-9._~!@#%^+=:*-]{8,64}"))
_cmds("5.3", "Create the SNMPv3 user that authenticates and encrypts",
      ["set snmp agent version 3",
       "add snmp usm user {SNMP_USER} authentication-method sha256 "
       "authentication-password {SNMP_AUTH_PASSWORD} privacy-method aes "
       "privacy-password {SNMP_PRIV_PASSWORD}"],
      params=["SNMP_USER", "SNMP_AUTH_PASSWORD", "SNMP_PRIV_PASSWORD"],
      warning="Adding the same user twice is refused by the device. Both secrets are stored in the "
              "device's configuration, so every configuration backup now holds them.")
# 5.1: the community string is a secret of the site, so the operator names it
# and the fix deletes that one. A device with several keeps failing the control
# until each is removed; the run says which are left.
TEMPLATES.param(ParamMeta(
    name="SNMP_COMMUNITY", input_type="text", label="SNMP community string",
    description="The v1/v2c community to remove, as the device has it configured. Run the fix once "
                "for each community the audit reports.",
    required=True, validation=r"[A-Za-z0-9_.@-]{1,32}", placeholder="public"))
_cmds("5.1", "Remove the SNMP community string the operator names",
      ["delete snmp community {SNMP_COMMUNITY}"], params=["SNMP_COMMUNITY"],
      warning="Every monitor that polls this device with that community string stops receiving data "
              "until it is moved to an SNMPv3 user.")
_cmds("5.4", "Send SNMP traps to the collector",
      ["set snmp agent snmp-trap-receiver {SNMP_TRAP_HOST}"], params=["SNMP_TRAP_HOST"])
_cmds("6.1", "Show a login message", ["set message \"{BANNER}\""], params=["BANNER"])
_cmds("6.2", "Time out the console session", ["set session timeout 10"])
_cmds("6.3", "Serve web management over HTTPS only",
      ["set web https enable", "set web http disable"])

TEMPLATES.manual("GAIA-1.1", "Upgrade to a supported Gaia release (R81 or newer).")
TEMPLATES.manual("GAIA-1.2", "Change the default admin password and remove unused accounts.")
TEMPLATES.manual("GAIA-2.4", "Restrict management access to the management prefixes in the "
                             "firewall policy.")
TEMPLATES.manual("GAIA-3.1", "Give every account a password.")
TEMPLATES.manual("GAIA-3.5", "Give each administrator their own account and remove generic ones.")
TEMPLATES.manual("GAIA-3.6", "Assign the adminRole or a narrower role.")
TEMPLATES.manual("GAIA-3.7", "Require MFA for every administrator through the AAA server.")
TEMPLATES.manual("GAIA-7.1", "Disable every interface that is not in use.")
TEMPLATES.manual("GAIA-7.2", "Keep the management interface on its own VLAN.")
TEMPLATES.manual("GAIA-7.3", "Enable anti-spoofing on every external interface.")
TEMPLATES.manual("GAIA-8.1", "Keep the Gaia and hotfix levels current; review advisories monthly.")
TEMPLATES.manual("GAIA-8.2", "Schedule a configuration backup and keep a copy off the server.")
TEMPLATES.manual("GAIA-8.3", "Keep the Gaia and Check Point hotfix level current.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "GAIA-1.1":
        "the release the appliance runs: an upgrade, not a setting",
    "GAIA-3.1":
        "which accounts exist and what their passwords are is the operator's; the product cannot set a password it does not hold",
    "GAIA-3.5":
        "whether an account is shared between people is a fact about the organisation",
    "GAIA-3.6":
        "the role an administrator needs follows from their job, which the device's configuration does not record",
    "GAIA-8.2":
        "the destination and schedule of a configuration backup are the site's own",
}
