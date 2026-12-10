"""
Cisco IOS XR remediation, one entry per control of the CIS Cisco IOS XR
Benchmark.

Every fix is a configuration block that ends in its own ``commit``, so the
change is in the running configuration when the audit rule is re-read to verify
it. The run is wrapped in IOS XR's numbered commit history: on failure the
guard rolls the configuration back to the commit the host was on before.

Controls that are a design decision rather than a command (an upgrade, the
task groups a role needs, a keychain's key material, URPF mode) stay manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_KEY = r"[A-Za-z0-9._+/,=@#%*-]{1,128}"

TEMPLATES.param(ParamMeta(
    name="TACACS_SERVER_1", input_type="text", label="First TACACS+ server",
    description="Address of the first TACACS+ server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="TACACS_SERVER_2", input_type="text", label="Second TACACS+ server",
    description="Address of the second TACACS+ server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="TACACS_KEY", input_type="text", label="TACACS+ shared secret",
    description="Shared secret for both servers.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="TACACS_GROUP", input_type="text", label="TACACS+ server group",
    description="Name of the AAA server group.", default="TACACS",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="RADIUS_SERVER_1", input_type="text", label="First RADIUS server",
    description="Address of the first RADIUS server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="RADIUS_SERVER_2", input_type="text", label="Second RADIUS server",
    description="Address of the second RADIUS server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="RADIUS_KEY", input_type="text", label="RADIUS shared secret",
    description="Shared secret for both servers.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="RADIUS_GROUP", input_type="text", label="RADIUS server group",
    description="Name of the AAA server group.", default="RADIUS",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="AAA_GROUP", input_type="text", label="AAA server group",
    description="The server group the default login method uses.", default="TACACS",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="HOSTNAME", input_type="text", label="Hostname",
    description="The device's configured hostname.", placeholder="core-rtr-01",
    validation=r"[A-Za-z0-9.-]{1,63}"))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST", input_type="text", label="Syslog collector",
    description="Address of the remote syslog server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_SOURCE", input_type="text", label="Logging source interface",
    description="Interface the log packets leave from.", placeholder="GigabitEthernet0/0/0/0",
    validation=r"[A-Za-z0-9/._-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_COMMUNITY", input_type="text", label="SNMP community",
    description="Name of the read-only community.", default="monitor",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_ACL", input_type="text", label="SNMP community ACL",
    description="IPv4 ACL that limits who may use the community.", default="SNMP-ACL",
    validation=r"[A-Za-z0-9_.-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_HOST", input_type="text", label="SNMP trap receiver",
    description="Address of the trap collector.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="SNMP_USER", input_type="text", label="SNMPv3 user",
    description="The SNMPv3 monitoring account.", default="monitor",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_GROUP", input_type="text", label="SNMPv3 group",
    description="The group the account belongs to.", default="MONITOR",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_AUTH_KEY", input_type="text", label="SNMPv3 authentication key",
    description="Authentication passphrase (SHA).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_PRIV_KEY", input_type="text", label="SNMPv3 privacy key",
    description="Privacy passphrase (AES-128).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="BANNER", input_type="text", label="Login banner",
    description="Warning shown before and after login.",
    default="Authorized access only. All activity is logged.",
    validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER", input_type="text", label="NTP server",
    description="Address of the NTP server (an address, not a name).", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_KEY_ID", input_type="number", label="NTP key id",
    description="Identifier of the NTP authentication key.", default="1",
    min_value=1, max_value=65535))
TEMPLATES.param(ParamMeta(
    name="NTP_KEY", input_type="text", label="NTP key",
    description="The NTP authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="INTERFACE", input_type="text", label="Interface",
    description="The interface the control applies to.",
    placeholder="GigabitEthernet0/0/0/1", validation=r"[A-Za-z0-9/._-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="OSPF_ID", input_type="text", label="OSPF process",
    description="OSPF process tag.", default="1", validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="AREA_ID", input_type="text", label="OSPF area",
    description="Area the authentication is set in.", default="0",
    validation=r"[0-9.]{1,15}"))
TEMPLATES.param(ParamMeta(
    name="KEYCHAIN", input_type="text", label="Key chain",
    description="Name of the key chain the protocol authenticates with.",
    default="AUTH-KEYS", validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="KEYCHAIN_KEY", input_type="text", label="Key chain key",
    description="The key-string stored in the chain.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="KEY_ID", input_type="number", label="Key id",
    description="Identifier of the key in the chain.", default="1",
    min_value=1, max_value=2147483647))
TEMPLATES.param(ParamMeta(
    name="BGP_ASN", input_type="number", label="BGP AS number",
    description="The local autonomous system.", min_value=1, max_value=4294967295))
TEMPLATES.param(ParamMeta(
    name="BGP_PEER", input_type="text", label="BGP neighbor",
    description="The neighbor the password is set for.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="BGP_KEY", input_type="text", label="BGP password",
    description="TCP MD5 password for the session.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="VRRP_ID", input_type="number", label="VRRP group",
    description="The VRRP group number.", default="1", min_value=1, max_value=255))
TEMPLATES.param(ParamMeta(
    name="VRRP_PASSWORD", input_type="text", label="VRRP password",
    description="Text authentication string for the group.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="HSRP_GROUP", input_type="number", label="HSRP group",
    description="The HSRP group number.", default="1", min_value=0, max_value=4095))
TEMPLATES.param(ParamMeta(
    name="HSRP_PASSWORD", input_type="text", label="HSRP password",
    description="Authentication string for the group.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="EIGRP_ASN", input_type="number", label="EIGRP AS number",
    description="The EIGRP autonomous system.", min_value=1, max_value=65535))
TEMPLATES.param(ParamMeta(
    name="ISIS_ID", input_type="text", label="IS-IS instance",
    description="IS-IS process tag.", default="1", validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="RIP_ID", input_type="text", label="RIP instance",
    description="RIP process tag.", default="1", validation=r"[A-Za-z0-9_-]{1,32}"))


def _add(sec, description, block, params=(), warning=None):
    TEMPLATES.add(HardeningTemplate(
        check_id=f"IOSXR-{sec}", description=description, statements=[block],
        parameters=list(params), warning=warning, verify_by_reaudit=True))


# ── 1.1 authentication ────────────────────────────────────────────────────
_add("1.1.1.1", "Use two TACACS+ servers for administrator authentication",
     "tacacs-server host {TACACS_SERVER_1}\n"
     "tacacs-server host {TACACS_SERVER_2}\n"
     "tacacs-server key {TACACS_KEY}\n"
     "aaa group server tacacs+ {TACACS_GROUP}\n"
     " server {TACACS_SERVER_1}\n"
     " server {TACACS_SERVER_2}\n"
     "aaa authentication login default group {TACACS_GROUP} local\n"
     "commit",
     params=["TACACS_SERVER_1", "TACACS_SERVER_2", "TACACS_KEY", "TACACS_GROUP"],
     warning="Keep a working local account: the default method now asks these servers first.")
_add("1.1.1.2", "Use two RADIUS servers for administrator authentication",
     "radius-server host {RADIUS_SERVER_1} key {RADIUS_KEY}\n"
     "radius-server host {RADIUS_SERVER_2} key {RADIUS_KEY}\n"
     "aaa group server radius {RADIUS_GROUP}\n"
     " server {RADIUS_SERVER_1}\n"
     " server {RADIUS_SERVER_2}\n"
     "aaa authentication login default group {RADIUS_GROUP} local\n"
     "commit",
     params=["RADIUS_SERVER_1", "RADIUS_SERVER_2", "RADIUS_KEY", "RADIUS_GROUP"],
     warning="Keep a working local account: the default method now asks these servers first.")
_add("1.1.2.1", "Authenticate console logins through the AAA group",
     "line console\n"
     " login authentication default\n"
     "aaa authentication login default group {AAA_GROUP} local\n"
     "commit", params=["AAA_GROUP"])
_add("1.1.2.2", "Authenticate VTY logins through the AAA group",
     "line default\n"
     " login authentication default\n"
     "aaa authentication login default group {AAA_GROUP} local\n"
     "commit", params=["AAA_GROUP"])
_add("1.1.3.1", "Authorize administrative commands through the AAA group",
     "aaa authorization commands default group {AAA_GROUP} local\n"
     "line default\n"
     " authorization commands default\n"
     "commit", params=["AAA_GROUP"],
     warning="An unreachable server can block every command; keep 'local' in the method list.")
for _sec, _kind, _title in (
        ("1.1.4.1", "exec", "Account for administrator logins"),
        ("1.1.4.2", "commands", "Account for the commands administrators run"),
        ("1.1.4.3", "network", "Account for network service use"),
        ("1.1.4.4", "system", "Account for system-level events")):
    # The line template carries exec and command accounting; network and system
    # accounting is a single global statement.
    _add(_sec, _title,
         f"aaa accounting {_kind} default start-stop group {{AAA_GROUP}}\n"
         + (f"line default\n accounting {_kind} default\n" if _kind in ("exec", "commands") else "")
         + "commit",
         params=["AAA_GROUP"],
         warning="The accounting records go to the AAA group; an unreachable server drops them.")

# ── 1.2 management ────────────────────────────────────────────────────────
_add("1.2.1", "Set the device hostname", "hostname {HOSTNAME}\ncommit", params=["HOSTNAME"])
_add("1.2.3", "Limit the SSH session timeout", "ssh timeout 60\ncommit")

# ── 1.3 services ──────────────────────────────────────────────────────────
_add("1.3.2", "Disable the TCP and UDP small servers",
     "no service tcp-small-servers\nno service udp-small-servers\ncommit")

# ── 1.4 logging ───────────────────────────────────────────────────────────
_add("1.4.1", "Send informational logs to the remote server",
     "logging trap informational\ncommit")
_add("1.4.2", "Keep a large local log buffer", "logging buffered 64000\ncommit")
_add("1.4.4", "Send logs to a remote syslog server",
     "logging host {SYSLOG_HOST}\ncommit", params=["SYSLOG_HOST"])
_add("1.4.5", "Set the syslog severity sent to the server",
     "logging trap informational\ncommit")
_add("1.4.6", "Timestamp log entries to the millisecond",
     "service timestamps log datetime msec\ncommit")
_add("1.4.7", "Send logs from a fixed source interface",
     "logging source-interface {SYSLOG_SOURCE}\ncommit", params=["SYSLOG_SOURCE"])

# ── 1.5 SNMP ──────────────────────────────────────────────────────────────
_add("1.5.1", "Remove the default 'private' community",
     "no snmp-server community private\ncommit")
_add("1.5.2", "Remove the default 'public' community",
     "no snmp-server community public\ncommit")
_add("1.5.4", "Restrict the SNMP community to an ACL",
     "snmp-server community {SNMP_COMMUNITY} RO {SNMP_ACL}\ncommit",
     params=["SNMP_COMMUNITY", "SNMP_ACL"])
_add("1.5.5", "Send SNMPv3 traps to a collector",
     "snmp-server host {SNMP_HOST} traps version 3 priv {SNMP_USER}\ncommit",
     params=["SNMP_HOST", "SNMP_USER"])
_add("1.5.6", "Trap SNMP authentication failures",
     "snmp-server traps snmp authentication\ncommit")
_add("1.5.7", "Require privacy for the SNMPv3 group",
     "snmp-server group {SNMP_GROUP} v3 priv\ncommit", params=["SNMP_GROUP"])
_add("1.5.8", "Use SHA authentication and AES-128 privacy for the SNMPv3 user",
     "snmp-server user {SNMP_USER} {SNMP_GROUP} v3 auth sha {SNMP_AUTH_KEY} "
     "priv aes 128 {SNMP_PRIV_KEY}\ncommit",
     params=["SNMP_USER", "SNMP_GROUP", "SNMP_AUTH_KEY", "SNMP_PRIV_KEY"])

# ── 1.6 remote access ─────────────────────────────────────────────────────
_add("1.6.1", "Disable Telnet and allow SSH on the VTY lines",
     "telnet vrf default ipv4 server disable\n"
     "line default\n"
     " transport input ssh\n"
     "commit")
_add("1.6.3", "Set the console exec timeout", "line console\n exec-timeout 10 0\ncommit")

# ── 1.7 banners ───────────────────────────────────────────────────────────
_add("1.7.1", "Show a banner before login", "banner login ^ {BANNER} ^\ncommit",
     params=["BANNER"])
_add("1.7.2", "Show a banner after login", "banner exec ^ {BANNER} ^\ncommit",
     params=["BANNER"])

# ── 1.8 credentials ───────────────────────────────────────────────────────
_add("1.8.3", "Enforce a password policy for local accounts",
     "password-policy\n"
     " minimum-length 15\n"
     " upper-case 1\n"
     " lower-case 1\n"
     " digits 1\n"
     " special-char 1\n"
     "commit")

# ── 2.1 routing authentication ────────────────────────────────────────────
_add("2.1.1.1", "Authenticate EIGRP with a key chain",
     "router eigrp {EIGRP_ASN}\n"
     " address-family ipv4\n"
     "  interface {INTERFACE}\n"
     "   authentication keychain {KEYCHAIN}\n"
     "commit", params=["EIGRP_ASN", "INTERFACE", "KEYCHAIN"],
     warning="Every peer on the interface must use the same chain or the adjacency drops.")
_add("2.1.2.1", "Authenticate OSPF with a key chain",
     "router ospf {OSPF_ID}\n"
     " area {AREA_ID}\n"
     "  authentication keychain {KEYCHAIN}\n"
     "commit", params=["OSPF_ID", "AREA_ID", "KEYCHAIN"],
     warning="Every peer in the area must use the same chain or the adjacencies drop.")
_add("2.1.3.1", "Authenticate the BGP session",
     "router bgp {BGP_ASN}\n"
     " neighbor {BGP_PEER}\n"
     "  password {BGP_KEY}\n"
     "commit", params=["BGP_ASN", "BGP_PEER", "BGP_KEY"])
_add("2.1.4.1", "Authenticate IS-IS with a key chain",
     "router isis {ISIS_ID}\n"
     " lsp-password keychain {KEYCHAIN}\n"
     " interface {INTERFACE}\n"
     "  hello-password keychain {KEYCHAIN}\n"
     "commit", params=["ISIS_ID", "KEYCHAIN", "INTERFACE"])
_add("2.1.5.1", "Authenticate RIP with a key chain",
     "router rip\n"
     " interface {INTERFACE}\n"
     "  authentication keychain {KEYCHAIN} mode md5\n"
     "commit", params=["INTERFACE", "KEYCHAIN"])
_add("2.1.6", "Define the key chain the protocols authenticate with",
     "key chain {KEYCHAIN}\n"
     " key {KEY_ID}\n"
     "  key-string {KEYCHAIN_KEY}\n"
     "commit", params=["KEYCHAIN", "KEY_ID", "KEYCHAIN_KEY"])

# ── 2.2 time ──────────────────────────────────────────────────────────────
_add("2.2.1.1", "Require NTP authentication", "ntp authenticate\ncommit")
_add("2.2.1.2", "Define the NTP authentication key",
     "ntp authentication-key {NTP_KEY_ID} md5 {NTP_KEY}\ncommit",
     params=["NTP_KEY_ID", "NTP_KEY"])
_add("2.2.1.3", "Mark the NTP key as trusted", "ntp trusted-key {NTP_KEY_ID}\ncommit",
     params=["NTP_KEY_ID"])
_add("2.2.1.4", "Authenticate the NTP server with the key",
     "ntp server {NTP_SERVER} key {NTP_KEY_ID}\ncommit",
     params=["NTP_SERVER", "NTP_KEY_ID"])
_add("2.2.2", "Point NTP at an address", "ntp server {NTP_SERVER}\ncommit",
     params=["NTP_SERVER"])

# ── 2.3/2.4 first-hop redundancy ──────────────────────────────────────────
_add("2.3.1", "Authenticate the VRRP group",
     "router vrrp\n"
     " interface {INTERFACE}\n"
     "  address-family ipv4\n"
     "   vrrp {VRRP_ID}\n"
     "    text-authentication {VRRP_PASSWORD}\n"
     "commit", params=["INTERFACE", "VRRP_ID", "VRRP_PASSWORD"])
_add("2.4.1", "Authenticate the HSRP group",
     "router hsrp\n"
     " interface {INTERFACE}\n"
     "  address-family ipv4\n"
     "   hsrp {HSRP_GROUP}\n"
     "    authentication {HSRP_PASSWORD}\n"
     "commit", params=["INTERFACE", "HSRP_GROUP", "HSRP_PASSWORD"])

# ── 3.1 anti-spoofing ─────────────────────────────────────────────────────
_add("3.1", "Enable unicast RPF on the interface",
     "interface {INTERFACE}\n ipv4 verify unicast source reachable-via rx\ncommit",
     params=["INTERFACE"])

# ── beyond a command ──────────────────────────────────────────────────────
TEMPLATES.manual("IOSXR-0.1", "Upgrade to a supported IOS XR release (7.x or newer).")
TEMPLATES.manual("IOSXR-1.1.5", "Define a group with only the task IDs each role needs and give "
                             "every administrator their own account.")
TEMPLATES.manual("IOSXR-1.2.2", "Regenerate the SSH host key at 2048 bits or larger "
                             "(crypto key generate rsa modulus 2048).")
TEMPLATES.manual("IOSXR-1.3.1", "Disable CDP, or keep it only on the interfaces that need discovery.")
TEMPLATES.manual("IOSXR-1.4.3", "Set logging console critical.")
TEMPLATES.manual("IOSXR-1.5.3", "Give every SNMP community read-only access and prefer SNMPv3 users.")
TEMPLATES.manual("IOSXR-1.6.2", "Restrict VTY access with an access-class on the line template.")
TEMPLATES.manual("IOSXR-1.8.1", "Store every secret as type 10 (AES) and remove type 5 and 7.")
TEMPLATES.manual("IOSXR-1.8.2", "Set a secret for every local account (username ... secret 10 ...).")
TEMPLATES.manual("IOSXR-1.9", "Apply management-plane protection: allow only SSH and SNMP, only "
                           "from the management prefixes.")


# ── What is not a setting ────────────────────────────────────────────────
# A scored control with no fix is a gap, unless it is something the product
# cannot write: the release the device runs, a fact about the organisation, a
# step that has to happen on the host before the database will take a setting.
# Each entry says which, so the coverage test can tell an accounted-for gap
# from a defect.
NOT_A_SETTING = {
    "IOSXR-0.1":
        "the release the router runs: an upgrade, not a setting",
    "IOSXR-1.9":
        "management-plane protection allows the interfaces and protocols this topology uses; naming them is the network's decision",
}
