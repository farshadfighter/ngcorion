"""
pfSense remediation, one entry per control of the CIS pfSense Firewall
Benchmark v1.1.1.

A pfSense change is an edit of ``/cf/conf/config.xml``. The fixes here do that
the way the webConfigurator does: a small PHP program loads the configuration,
sets the one element the control names, and calls ``write_config()``. Every fix
is judged by re-running its own audit rule against a fresh read of config.xml,
so a change that did not land is reported as not landed - never as a success.

What stays manual is what needs a decision or a secret the product does not
hold: firewall rule design, directory and RADIUS accounts, VPN keys, SNMP
communities, default-account passwords, HA peering and AutoConfigBackup
registration. Those are named in the guidance below.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
TEMPLATES.param(ParamMeta(
    name="BANNER_TEXT", input_type="text", label="Login banner",
    description="Warning shown before an SSH login.", required=True,
    validation=r"[A-Za-z0-9 .,:;()/_-]{5,200}",
    placeholder="Authorized use only. Activity is monitored."))
TEMPLATES.param(ParamMeta(
    name="MOTD_TEXT", input_type="text", label="Message of the day",
    description="Message shown on the webConfigurator login page and the console.", required=True,
    validation=r"[A-Za-z0-9 .,:;()/_-]{5,200}",
    placeholder="Authorized use only. Activity is monitored."))
TEMPLATES.param(ParamMeta(
    name="HOSTNAME", input_type="text", label="Hostname",
    description="A name that says what the device does (not the default 'pfSense').", required=True,
    validation=r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", placeholder="edge-fw-01"))
TEMPLATES.param(ParamMeta(
    name="DNS_SERVERS", input_type="text", label="DNS servers",
    description="Comma-separated resolvers the firewall uses.", required=True,
    validation=r"[0-9A-Fa-f:.]{3,45}(,[0-9A-Fa-f:.]{3,45})*", placeholder="10.0.0.53,10.0.0.54"))
TEMPLATES.param(ParamMeta(
    name="TIMEZONE", input_type="text", label="Time zone",
    description="The zone the device's logs are stamped in.", required=True,
    validation=r"[A-Za-z]+/[A-Za-z_+-]+", placeholder="Europe/Berlin"))
TEMPLATES.param(ParamMeta(
    name="SESSION_TIMEOUT", input_type="number", label="Session timeout (minutes)",
    description="Minutes of inactivity before an administrator session ends (1-10).",
    required=True, min_value=1, max_value=10, default="10"))
TEMPLATES.param(ParamMeta(
    name="LOGIN_THRESHOLD", input_type="number", label="Failed logins before blocking",
    description="Unsuccessful logins from one address before it is blocked (1-30).",
    required=True, min_value=1, max_value=30, default="10"))
TEMPLATES.param(ParamMeta(
    name="LOGIN_BLOCKTIME", input_type="number", label="Block time (seconds)",
    description="How long a blocked address stays blocked (300-86400).",
    required=True, min_value=300, max_value=86400, default="600"))


def _php(lines, description: str, reload: bool = False) -> str:
    """A shell statement that writes and runs a PHP program against the live configuration.

    The program is written with a quoted here-document, so the parameter placeholders stay
    visible to the template renderer and are substituted before the device ever sees them.
    Parameter values have already passed the validation above, which rules out quotes,
    backslashes and shell metacharacters.
    """
    body = "\n".join(lines)
    command = (
        "cat > /tmp/ngcorion-fix.php <<'NGCORION_PHP'\n"
        "<?php\n"
        "require_once('config.inc');\n"
        "require_once('functions.inc');\n"
        "require_once('util.inc');\n"
        "global $config;\n"
        f"{body}\n"
        f"write_config('{description}');\n"
        "NGCORION_PHP\n"
        "/usr/local/bin/php -q /tmp/ngcorion-fix.php; rc=$?; rm -f /tmp/ngcorion-fix.php"
    )
    if reload:
        command += "; [ $rc -eq 0 ] && /etc/rc.reload_all >/dev/null 2>&1"
    return command + "; exit $rc"


def _add(sec, description, lines, warning=None, params=(), confirm=False, reload=False):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"PFSENSE-{sec}", description=description,
        statements=[_php(lines, f"CIS hardening: {sec}", reload=reload)],
        parameters=(["CONFIRM"] if confirm else []) + list(params),
        warning=warning, verify_by_reaudit=True))


_add("1.1", "Set the SSH login banner",
     ["$config['system']['ssh']['sshbanner'] = '{BANNER_TEXT}';"],
     params=["BANNER_TEXT"], reload=True)

_add("1.3", "Set the message of the day",
     ["$config['system']['motd'] = '{MOTD_TEXT}';"],
     params=["MOTD_TEXT"])

_add("1.4", "Set a hostname that names the device's role",
     ["$config['system']['hostname'] = '{HOSTNAME}';"],
     params=["HOSTNAME"], reload=True)

_add("1.5", "Configure the DNS servers the firewall uses",
     ["$config['system']['dnsserver'] = explode(',', '{DNS_SERVERS}');"],
     params=["DNS_SERVERS"], reload=True)

_add("1.8", "Serve the webConfigurator over HTTPS only",
     ["$config['system']['webgui']['protocol'] = 'https';"],
     warning="Plain HTTP is redirected to HTTPS. Make sure the certificate is valid before the "
             "change: a browser warning is what administrators will see from now on.",
     params=["CONFIRM"], confirm=True, reload=True)

_add("2.1", "End idle administrator sessions after 10 minutes",
     ["$config['system']['webgui']['session_timeout'] = {SESSION_TIMEOUT};"],
     params=["SESSION_TIMEOUT"])

_add("2.3", "Require the administrator password for the console menu",
     ["$config['system']['disableconsolemenu'] = true;"],
     warning="Anyone at the physical console must log in before they can use the menu.",
     params=["CONFIRM"], confirm=True)

_add("3.2", "Block an address after a small number of failed logins",
     ["$config['system']['webgui']['loginprotectionthreshold'] = {LOGIN_THRESHOLD};"],
     params=["LOGIN_THRESHOLD"])

_add("3.3", "Keep a blocked address blocked for at least five minutes",
     ["$config['system']['webgui']['loginprotectionblocktime'] = {LOGIN_BLOCKTIME};"],
     params=["LOGIN_BLOCKTIME"])

_add("4.1.5", "Log traffic on every firewall rule",
     ["foreach ($config['filter']['rule'] as &$rule) { $rule['log'] = true; }",
      "unset($rule);"],
     warning="Log volume grows with the traffic every rule carries.")

_add("5.2.1", "Set the device's time zone",
     ["$config['system']['timezone'] = '{TIMEZONE}';"],
     params=["TIMEZONE"], reload=True)

_add("5.3.1", "Enable DNSSEC validation in the DNS resolver",
     ["$config['unbound']['dnssec'] = 'on';"],
     reload=True)


# What cannot be done without a decision or a secret the product does not hold.
_GUIDANCE = {
    "0.1": "Upgrade to a supported pfSense release (2.5 or newer).",
    "1.2": "Services > Auto Config Backup: enable it and register the device (needs the ACB account).",
    "1.6": "System > Advanced > Networking: disable IPv6 where the network does not use it.",
    "1.7": "System > Advanced > Admin Access: clear DNS Rebind Check when a private resolver needs it.",
    "1.9": "System > High Avail. Sync: configure the peer address.",
    "2.2": "System > User Manager > Authentication Servers: add the LDAP or RADIUS server and its bind account.",
    "2.4": "System > User Manager: set strong passwords on the default accounts, or disable them.",
    "3.1": "System > User Manager: disable every account that is not an active administrator.",
    "3.4": "Change the admin password from the default (admin/pfsense).",
    "4.1.1": "Firewall > Rules: replace Any in the destination with the networks the rule needs.",
    "4.1.2": "Firewall > Rules: replace Any in the source with the networks the rule needs.",
    "4.1.3": "Firewall > Rules: replace Any in the destination port with the ports the rule needs.",
    "4.1.4": "Review every rule's state counters and delete the rules that carry no traffic.",
    "4.1.6": "Restrict the ICMP rules to the sources that need them and rate-limit echo requests.",
    "5.1.1": "Services > SNMP: add the trap receivers.",
    "5.1.2": "Services > SNMP: enable the trap sender.",
    "5.1.3": "Install NET-SNMP and configure SNMPv3 users; remove every v1/v2c community.",
    "5.4.1": "System > User Manager > Authentication Servers: authenticate VPN users against the directory.",
    "5.4.2": "VPN > OpenVPN: select a CA-signed certificate instead of the default one.",
    "5.4.3": "VPN > OpenVPN > Servers: enable TLS key and TLS crypt.",
    "5.5.1": "VPN > OpenVPN > Servers: use AES-GCM ciphers and SHA-256 or stronger digests.",
    "6.1": "Status > System Logs > Settings: enable remote logging and set the server.",
}

from . import rules as R  # noqa: E402 - the guidance follows the rule ids

for _rule in R.build_rules():
    if _rule.id not in TEMPLATES.templates:
        _key = _rule.id[len("PFSENSE-"):]
        TEMPLATES.manual(_rule.id, _GUIDANCE.get(_key, _rule.remediation))
