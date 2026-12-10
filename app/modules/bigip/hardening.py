"""
F5 BIG-IP remediation, one entry per control of the CIS BIG-IP Benchmark.

Each fix is a ``tmsh modify`` command; BIG-IP applies it immediately. The run
is wrapped in a UCS archive the device writes itself: ``tmsh save sys ucs``
before the change and ``tmsh load sys ucs`` if the run fails.

The controls that stay manual are the ones the benchmark describes as a GUI
setting with no supported tmsh equivalent (RADIUS enrolment, SSH cipher
lists, the console idle timeout, audit logging) or a design decision (which
modules are provisioned, which partitions a remote user reaches).
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_PREFIX = r"[0-9./]{1,18}"
_PARTITION = r"[A-Za-z0-9_.-]{1,64}"

TEMPLATES.param(ParamMeta(
    name="MGMT_PREFIX", input_type="text", label="Management prefix",
    description="The network allowed to reach the configuration utility.",
    placeholder="10.10.0.0/24", validation=_PREFIX))
TEMPLATES.param(ParamMeta(
    name="PARTITION", input_type="text", label="Partition",
    description="The partition external users are limited to.", default="Common",
    validation=_PARTITION))
TEMPLATES.param(ParamMeta(
    name="SELF_IP", input_type="text", label="Self IP",
    description="The self IP whose port lockdown is set.", placeholder="10.0.0.10",
    validation=r"[0-9.]{1,15}"))
TEMPLATES.param(ParamMeta(
    name="MODULE", input_type="text", label="Provisioned module",
    description="The module to turn off.", default="asm",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="ROOT_PASSWORD", input_type="text", label="Root password",
    description="The new root password.", validation=r"[A-Za-z0-9._+/,=@#%*-]{12,128}"))


def _cmds(sec, description, lines, params=(), warning=None):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"BIGIP-{sec}", description=description, statements=list(lines),
        parameters=list(params), warning=warning, verify_by_reaudit=True))


_cmds("1.1.1", "Set a unique root password",
      ["tmsh modify auth user root password {ROOT_PASSWORD}"], params=["ROOT_PASSWORD"],
      warning="Store the password before confirming: root has no recovery from the CLI.")
_cmds("1.1.3", "Enforce a secure password policy",
      ["tmsh modify auth password-policy minimum-length 12 password-memory 24 "
       "max-login-failures 3"])
_cmds("2.4", "Give remote users no access by default",
      ["tmsh modify auth remote-user default-role no-access"])
_cmds("2.5", "Limit remote users to the needed partition",
      ["tmsh modify auth remote-user default-partition-access add { {PARTITION} }"],
      params=["PARTITION"])
_cmds("2.6", "Disable terminal access for remote users",
      ["tmsh modify auth remote-user terminal-access disabled"])
_cmds("3.1", "Time out idle configuration-utility sessions",
      ["tmsh modify sys httpd inactivity-timeout 600"])
_cmds("3.2", "Require TLS 1.2 or later on the configuration utility",
      ["tmsh modify sys httpd ssl-protocol \"TLSv1.2 TLSv1.3\""])
_cmds("3.3", "Restrict the configuration utility to the management prefix",
      ["tmsh modify sys httpd allow replace-all-with { {MGMT_PREFIX} }"],
      params=["MGMT_PREFIX"],
      warning="A prefix that does not include this session's source ends it.")
_cmds("4.2", "Time out idle SSH sessions",
      ["tmsh modify sys sshd inactivity-timeout 600"])
_cmds("5.3", "Lock down the self IP",
      ["tmsh modify net self {SELF_IP} allow-service default"], params=["SELF_IP"])
_cmds("5.4", "Turn off the module the device does not use",
      ["tmsh modify sys provision {MODULE} level none"], params=["MODULE"])

TEMPLATES.manual("BIGIP-0.1", "Upgrade to a supported BIG-IP release (16.x or newer).")
TEMPLATES.manual("BIGIP-1.1.2", "Set a unique admin password from User Administration.")
_cmds("2.1", "Authenticate administrators against RADIUS",
      ["tmsh modify auth source type radius"],
      warning="The RADIUS servers have to be configured before this is committed, or the next login fails: "
             "set them first (the finding for redundant servers names them). Keep a local account open in "
             "another session until a RADIUS login has been confirmed.")
TEMPLATES.manual("BIGIP-2.2", "Configure at least two RADIUS servers.")
TEMPLATES.manual("BIGIP-2.3", "Clear Fallback to Local in the remote authentication settings.")
TEMPLATES.manual("BIGIP-4.1", "Set the GUI pre-login banner text.")
TEMPLATES.manual("BIGIP-4.3", "Set the tmsh idle timeout to 600 seconds in Preferences.")
TEMPLATES.manual("BIGIP-4.4", "Set the serial console idle timeout to 600 seconds.")
TEMPLATES.manual("BIGIP-4.5", "Set the SSH cipher list with aes128-cbc as the minimum.")
TEMPLATES.manual("BIGIP-4.6", "Set the SSH MAC list to hmac-sha2-256 and stronger.")
TEMPLATES.manual("BIGIP-4.7", "Set the SSH key exchange to ecdh-sha2-nistp256 and stronger.")
TEMPLATES.manual("BIGIP-4.8", "Restrict SSH to the management networks.")
TEMPLATES.manual("BIGIP-5.1", "Configure at least two NTP servers.")
TEMPLATES.manual("BIGIP-5.2", "Exclude inode information from the ETag header.")
TEMPLATES.manual("BIGIP-6.1", "Set sys snmp allowed-addresses to the monitoring hosts.")
TEMPLATES.manual("BIGIP-6.2", "Configure SNMPv3 users and remove every v1/v2c community.")
TEMPLATES.manual("BIGIP-6.3", "Restrict the audit log to Administrator, Resource Administrator "
                              "and Auditor.")
TEMPLATES.manual("BIGIP-6.4", "Enable MCP, tmsh and GUI audit logging.")
TEMPLATES.manual("BIGIP-6.5", "Configure a remote syslog destination.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "BIGIP-0.1":
        "the release the device runs: an upgrade, not a setting",
}
