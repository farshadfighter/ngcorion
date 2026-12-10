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
TEMPLATES.param(ParamMeta(
    name="SYNC_PEER", input_type="text", label="High-availability peer address",
    description="The address of the other node in the pair, as this node reaches it.",
    required=True, validation=r"[0-9A-Fa-f:.]{3,45}", placeholder="10.0.0.2"))
TEMPLATES.param(ParamMeta(
    name="ACCOUNT", input_type="text", label="Local account",
    description="The account whose password is being set.", required=True,
    validation=r"[A-Za-z0-9][A-Za-z0-9._@-]{0,31}", placeholder="admin"))
TEMPLATES.param(ParamMeta(
    name="NEW_PASSWORD", input_type="password", label="New password",
    description="The password this account will have. It is never shown again.",
    required=True, validation=r"[^\x27\x5c]{8,128}"))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_SERVER", input_type="text", label="Remote syslog server",
    description="Where the firewall sends its logs.", required=True,
    validation=r"[0-9A-Fa-f:.]{3,45}", placeholder="10.0.0.20"))
TEMPLATES.param(ParamMeta(
    name="TRAP_SERVERS", input_type="text", label="SNMP trap receivers",
    description="Comma-separated addresses that receive the traps.", required=True,
    validation=r"[0-9A-Fa-f:.]{3,45}(,[0-9A-Fa-f:.]{3,45})*",
    placeholder="10.0.0.20,10.0.0.21"))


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

_add("1.2", "Register the device with AutoConfigBackup",
     ["if (!is_array($config['system']['acb'])) { $config['system']['acb'] = array(); }",
      "$config['system']['acb']['enable'] = '';"],
     reload=True,
     warning="The device uploads an encrypted copy of its configuration to Netgate's service on every "
             "change, so a copy of the firewall's configuration leaves the site. Check that this is allowed "
             "here before enabling it; the device has to be registered with the service afterwards.")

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

_add("1.7", "Turn off the DNS rebind check",
     ["unset($config['system']['dnsrebindcheck']);",
      "unset($config['system']['dnslocalhost']);"],
     warning="The resolver will then accept answers that point at private addresses. Only do this "
             "where a local DNS server legitimately answers for internal names: the rebind check "
             "is what stops a public name from resolving to an address inside your network.",
     params=["CONFIRM"], confirm=True, reload=True)

_add("1.9", "Point this node at its high-availability peer",
     ["if (!is_array($config['hasync'])) { $config['hasync'] = array(); }",
      "$config['hasync']['synctoip'] = '{SYNC_PEER}';"],
     warning="This sets the peer address only. The pfsync interface, the state synchronisation and "
             "the failover addresses have to be in place on both nodes already, or the two will "
             "not form a pair.",
     params=["SYNC_PEER"], reload=True)

_add("2.4", "Set a password on a local account that has none",
     ["$pw = '{NEW_PASSWORD}';",
      "$found = false;",
      "foreach ($config['system']['user'] as &$u) {",
      "  if ($u['name'] === '{ACCOUNT}') {",
      "    $u['bcrypt_hash'] = password_hash($pw, PASSWORD_BCRYPT);",
      "    unset($u['password']);",
      "    $found = true;",
      "  }",
      "}",
      "unset($u);",
      "if (!$found) { fwrite(STDERR, 'no local account is named {ACCOUNT}'); exit(1); }"],
     params=["ACCOUNT", "NEW_PASSWORD"])

_add("3.1", "Disable every local account that is not an administrator",
     ["$n = 0;",
      "foreach ($config['system']['user'] as &$u) {",
      "  if (isset($u['scope']) && $u['scope'] === 'user' && empty($u['disabled'])) {",
      "    $u['disabled'] = true; $n++;",
      "  }",
      "}",
      "unset($u);",
      "if ($n === 0) { fwrite(STDERR, 'no enabled local account with user scope was found'); exit(1); }"],
     warning="A local account with user scope loses its access, including VPN logins that use it. "
             "Check the account list before confirming.",
     params=["CONFIRM"], confirm=True)

_add("5.1.1", "Send SNMP traps to the named receivers",
     ["if (!is_array($config['snmpd'])) { $config['snmpd'] = array(); }",
      "$config['snmpd']['trap'] = explode(',', '{TRAP_SERVERS}');"],
     params=["TRAP_SERVERS"], reload=True)

_add("5.1.2", "Turn the SNMP trap sender on",
     ["if (!is_array($config['snmpd'])) { $config['snmpd'] = array(); }",
      "$config['snmpd']['enable'] = true;",
      "$config['snmpd']['trapenable'] = true;"],
     warning="This starts the SNMP service. Without an SNMPv3 user it answers with whatever "
             "community is configured, so set the users first (control 5.1.3).",
     params=["CONFIRM"], confirm=True, reload=True)

_add("5.5.1", "Use AES-GCM ciphers and a SHA-256 digest on every OpenVPN server",
     ["if (empty($config['openvpn']['openvpn-server'])) {",
      "  fwrite(STDERR, 'this device has no OpenVPN server to change'); exit(1);",
      "}",
      "foreach ($config['openvpn']['openvpn-server'] as &$s) {",
      "  $s['data_ciphers'] = 'AES-256-GCM:AES-128-GCM';",
      "  $s['data_ciphers_fallback'] = 'AES-256-GCM';",
      "  $s['digest'] = 'SHA256';",
      "}",
      "unset($s);"],
     warning="Every client must offer these ciphers too. A client still on AES-CBC or SHA-1 will "
             "not connect after this change.",
     params=["CONFIRM"], confirm=True, reload=True)

# 5.4.3: the audit looks for a TLS key on every OpenVPN server, so the fix has to
# put a real key there - a tls_type without a key makes the tunnel fail to start.
# The key is generated on the device, kept base64-encoded in config.xml the way
# pfSense stores it, and every client's configuration has to carry the same key.
_add("5.4.3", "Give every OpenVPN server a TLS key",
     ["if (empty($config['openvpn']['openvpn-server'])) {",
      "  fwrite(STDERR, 'this device has no OpenVPN server to change'); exit(1);",
      "}",
      "$n = 0;",
      "foreach ($config['openvpn']['openvpn-server'] as $i => $s) {",
      "  if (!empty($s['tls']) || !empty($s['tls_type'])) { continue; }",
      "  $f = tempnam('/tmp', 'ngcorion-tls');",
      "  exec('/usr/local/sbin/openvpn --genkey secret ' . escapeshellarg($f) . ' 2>&1', $out, $rc);",
      "  if ($rc !== 0 || !is_readable($f) || filesize($f) < 100) {",
      "    @unlink($f); fwrite(STDERR, 'openvpn --genkey failed: ' . implode(' ', $out)); exit(1);",
      "  }",
      "  $config['openvpn']['openvpn-server'][$i]['tls'] = base64_encode(file_get_contents($f));",
      "  $config['openvpn']['openvpn-server'][$i]['tls_type'] = 'auth';",
      "  unlink($f); $n++;",
      "}",
      "if ($n === 0) { echo 'every OpenVPN server already carries a TLS key'; }"],
     warning="Every client's configuration has to carry the same key, or its tunnel stops connecting "
             "as soon as this reloads. The key is stored in config.xml, so every backup of the "
             "configuration now holds a secret.",
     confirm=True, reload=True)

TEMPLATES.param(ParamMeta(
    name="CERT_REF", input_type="text", label="Certificate reference",
    description="The internal id of the CA-signed certificate the VPN portal should present, as the "
                "certificate's own page in certificate manager shows it in the URL.",
    required=True, validation=r"[A-Za-z0-9]{8,40}", placeholder="5f2a9c7d1e4b8a3c6d0f2b7e"))

# 5.4.2: the portal keeps presenting whatever certificate the server carries. The
# operator names the CA-signed one; every OpenVPN server is pointed at it.
_add("5.4.2", "Present the CA-signed certificate the operator names on every OpenVPN server",
     ["if (empty($config['openvpn']['openvpn-server'])) {",
      "  fwrite(STDERR, 'this device has no OpenVPN server to change'); exit(1);",
      "}",
      "$c = false;",
      "if (!empty($config['cert'])) {",
      "  foreach ($config['cert'] as $cert) { if ($cert['refid'] === '{CERT_REF}') { $c = true; } }",
      "}",
      "if (!$c) { fwrite(STDERR, 'no certificate with that reference is on this device'); exit(1); }",
      "foreach ($config['openvpn']['openvpn-server'] as &$s) { $s['certref'] = '{CERT_REF}'; }",
      "unset($s);"],
     params=["CERT_REF"], confirm=True, reload=True,
     warning="Every client of those VPN servers may be asked to trust the new certificate; a client "
             "that pinned the old one refuses to connect until it is updated. The certificate's key "
             "must match the CA the clients trust.")

# 2.2: the device has to bind to a directory, and everything a bind needs -
# the host, the base DN, the service account and its password - is the site's
# own fact, so each is a required parameter. The fix refuses to add a second
# entry with the same name; a device that already has one is left alone.
_SAFE = r"[A-Za-z0-9 .,=+_@:/-]{1,200}"
TEMPLATES.param(ParamMeta(
    name="LDAP_NAME", input_type="text", label="Name for this directory",
    description="How the directory appears in the device's list of authentication servers.",
    required=True, validation=r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,31}", placeholder="corp-ad"))
TEMPLATES.param(ParamMeta(
    name="LDAP_HOST", input_type="text", label="Directory server address",
    description="The LDAP server's address as the firewall reaches it.",
    required=True, validation=r"[A-Za-z0-9.:-]{3,253}", placeholder="10.0.0.10"))
TEMPLATES.param(ParamMeta(
    name="LDAP_PORT", input_type="number", label="Directory server port",
    description="636 for LDAPS and 389 for StartTLS. The fix never configures a plaintext "
                "connection: 389 is used with StartTLS.",
    required=True, min_value=389, max_value=636, default="636"))
TEMPLATES.param(ParamMeta(
    name="LDAP_BASE_DN", input_type="text", label="Base DN",
    description="The distinguished name the search starts from.", required=True,
    validation=_SAFE, placeholder="dc=corp,dc=example,dc=com"))
TEMPLATES.param(ParamMeta(
    name="LDAP_BIND_DN", input_type="text", label="Bind account",
    description="The distinguished name of the account the firewall binds as. Leave the "
                "password empty only when the directory allows anonymous bind.",
    required=True, validation=_SAFE, placeholder="cn=svc-firewall,dc=corp,dc=example,dc=com"))
TEMPLATES.param(ParamMeta(
    name="LDAP_BIND_PASSWORD", input_type="password", label="Bind account password",
    description="The password of that account. It is written to config.xml and never shown again.",
    required=True, validation=r"[^\x27\x5c{}<>&]{1,128}"))

_add("2.2", "Add the LDAP directory the operator names as an authentication server",
     ["if (!isset($config['system']['authserver'])) { $config['system']['authserver'] = array(); }",
      "if (isset($config['system']['authserver']['type'])) {",
      "  $config['system']['authserver'] = array($config['system']['authserver']);",
      "}",
      "foreach ($config['system']['authserver'] as $a) {",
      "  if (isset($a['name']) && $a['name'] === '{LDAP_NAME}') {",
      "    fwrite(STDERR, 'an authentication server named {LDAP_NAME} is already configured'); exit(1);",
      "  }",
      "}",
      "$config['system']['authserver'][] = array(",
      "  'refid' => substr(md5(uniqid('', true)), 0, 12),",
      "  'type' => 'ldap',",
      "  'name' => '{LDAP_NAME}',",
      "  'host' => '{LDAP_HOST}',",
      "  'ldap_port' => '{LDAP_PORT}',",
      "  'ldap_urltype' => ((int)'{LDAP_PORT}' === 636 ? 'encrypted' : 'starttls'),",
      "  'ldap_protver' => '3',",
      "  'ldap_scope' => 'subtree',",
      "  'ldap_basedn' => '{LDAP_BASE_DN}',",
      "  'ldap_authcn' => '{LDAP_BASE_DN}',",
      "  'ldap_binddn' => '{LDAP_BIND_DN}',",
      "  'ldap_bindpw' => '{LDAP_BIND_PASSWORD}',",
      ");"],
     params=["LDAP_NAME", "LDAP_HOST", "LDAP_PORT", "LDAP_BASE_DN", "LDAP_BIND_DN",
             "LDAP_BIND_PASSWORD"],
     warning="This adds an authentication server; it does not move anyone onto it. The bind "
             "account's password is stored in config.xml, so every backup of the configuration "
             "now holds it. Test the bind from System > User Manager > Authentication Servers "
             "before switching administrator logins to it.")

_add("6.1", "Send the logs to a remote syslog server",
     ["if (!is_array($config['syslog'])) { $config['syslog'] = array(); }",
      "$config['syslog']['enable'] = '';",
      "$config['syslog']['remoteserver'] = '{SYSLOG_SERVER}';",
      "$config['syslog']['remoteserver2'] = '';",
      "$config['syslog']['remoteserver3'] = '';"],
     params=["SYSLOG_SERVER"], reload=True,
     warning="The remote server receives every log pfSense writes, including the firewall and "
             "authentication logs; the local log stays where it is.")


# What cannot be done without a decision or a secret the product does not hold.
_GUIDANCE = {
    "0.1": "Upgrade to a supported pfSense release (2.5 or newer).",
    "1.2": "Services > Auto Config Backup: enable it and register the device (needs the ACB account).",
    "1.6": "System > Advanced > Networking: disable IPv6 where the network does not use it.",
    "3.4": "Change the admin password from the default (admin/pfsense).",
    "4.1.1": "Firewall > Rules: replace Any in the destination with the networks the rule needs.",
    "4.1.2": "Firewall > Rules: replace Any in the source with the networks the rule needs.",
    "4.1.3": "Firewall > Rules: replace Any in the destination port with the ports the rule needs.",
    "4.1.4": "Review every rule's state counters and delete the rules that carry no traffic.",
    "4.1.6": "Restrict the ICMP rules to the sources that need them and rate-limit echo requests.",
    "5.1.3": "Install NET-SNMP and configure SNMPv3 users; remove every v1/v2c community.",
    "5.4.1": "System > User Manager > Authentication Servers: authenticate VPN users against the directory.",
}

from . import rules as R  # noqa: E402 - the guidance follows the rule ids

for _rule in R.build_rules():
    if _rule.id not in TEMPLATES.templates:
        _key = _rule.id[len("PFSENSE-"):]
        TEMPLATES.manual(_rule.id, _GUIDANCE.get(_key, _rule.remediation))


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "PFSENSE-0.1":
        "the release the device runs: an upgrade, not a setting",
    "PFSENSE-4.1.1":
        "whether an allow rule may name `any` as its destination is a firewall design decision; the product cannot choose the network that should narrow it",
    "PFSENSE-4.1.2":
        "whether an allow rule may name `any` as its source is a firewall design decision; the product cannot choose the network that should narrow it",
    "PFSENSE-4.1.3":
        "whether an allow rule may name `any` as its service is a firewall design decision; the product cannot choose the ports that should narrow it",
    "PFSENSE-5.1.3":
        "installing the NET-SNMP package needs the device's own package manager and a repository the operator controls",
    "PFSENSE-5.4.1":
        "the audit reads whether an authentication server exists, the same thing 2.2 now writes; moving the VPN users onto it is a per-user decision",
}
