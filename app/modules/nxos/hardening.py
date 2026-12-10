"""
Cisco NX-OS remediation, one entry per control of the CIS Cisco NX-OS
Benchmark v1.2.1.

Every fix is a configuration block the switch applies itself. It is verified by
re-running the audit rule that reported the finding against a fresh collection,
so a fix counts only when the switch now reads as compliant.

The run is wrapped in NX-OS's own ``configure terminal revert timer``: unless
the change is confirmed within the window, the switch puts the previous
configuration back on its own.

The controls that stay manual are the ones a command cannot decide: an OS
upgrade, FIPS mode (a compliance-regime choice), the platform's CoPP policy,
FCoE/SAN design, the backup schedules, and SNMP read-write groups whose names
the benchmark does not fix.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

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
    name="TACACS_KEY", input_type="text", label="TACACS+ shared secret",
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
    name="RADIUS_KEY", input_type="text", label="RADIUS shared secret",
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
    name="MGMT_ACL", input_type="text", label="Management ACL",
    description="Name of the ACL that limits who may open a VTY session.",
    default="MGMT-ACCESS", validation=r"[A-Za-z0-9_.-]{1,64}"))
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
    name="NTP_SERVER_1", input_type="text", label="First NTP server",
    description="Address of the first NTP server.", validation=_HOST,
    placeholder="10.10.0.41"))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER_2", input_type="text", label="Second NTP server",
    description="Address of the second NTP server (the benchmark asks for two).",
    validation=_HOST, placeholder="10.10.0.42"))
TEMPLATES.param(ParamMeta(
    name="NTP_VRF", input_type="text", label="NTP VRF",
    description="VRF the NTP servers are reached through.", default="management",
    validation=r"[A-Za-z0-9_-]{1,64}"))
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
    name="NTP_KEY_ID", input_type="number", label="NTP key id",
    description="Identifier of the NTP authentication key.", default="1",
    min_value=1, max_value=65535))
TEMPLATES.param(ParamMeta(
    name="NTP_KEY", input_type="text", label="NTP key",
    description="The NTP authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_USER", input_type="text", label="SNMPv3 user",
    description="The SNMPv3 monitoring account.", default="monitor",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_GROUP", input_type="text", label="SNMPv3 group",
    description="The read-only group the account belongs to.", default="network-operator",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_AUTH_KEY", input_type="text", label="SNMPv3 authentication key",
    description="Authentication passphrase (SHA).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_PRIV_KEY", input_type="text", label="SNMPv3 privacy key",
    description="Privacy passphrase (AES-128).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="MGMT_VRF", input_type="text", label="Management VRF",
    description="VRF the management interface joins.", default="management",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="INTERFACE", input_type="text", label="Interface",
    description="The interface the control applies to, as NX-OS names it.",
    placeholder="Ethernet1/1", validation=r"[A-Za-z0-9/._-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="UPLINK", input_type="text", label="Uplink interface",
    description="The trusted uplink for DHCP snooping.", placeholder="Ethernet1/49",
    validation=r"[A-Za-z0-9/._-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="OSPF_ID", input_type="text", label="OSPF process",
    description="OSPF process tag.", default="1", validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="OSPF_KEY", input_type="text", label="OSPF key",
    description="Message-digest key for the OSPF peers.", validation=_KEY))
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
    name="BGP_MAX_PREFIX", input_type="number", label="Maximum prefixes",
    description="The most routes accepted from the neighbor.", default="1000",
    min_value=1, max_value=2000000))
TEMPLATES.param(ParamMeta(
    name="EIGRP_INSTANCE", input_type="text", label="EIGRP instance",
    description="EIGRP process tag.", default="1", validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="EIGRP_KEYCHAIN", input_type="text", label="EIGRP key chain",
    description="Name of the key chain the interface authenticates with.", default="EIGRP-KEYS",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="EIGRP_KEY", input_type="text", label="EIGRP key",
    description="The MD5 key-string in the chain.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="HSRP_GROUP", input_type="number", label="HSRP group",
    description="The HSRP group number.", default="1", min_value=0, max_value=4095))
TEMPLATES.param(ParamMeta(
    name="HSRP_KEY", input_type="text", label="HSRP key",
    description="MD5 key-string for the HSRP group.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="RAGUARD_POLICY", input_type="text", label="RA guard policy",
    description="Name of the IPv6 RA guard policy.", default="RAGUARD-HOSTS",
    validation=r"[A-Za-z0-9_-]{1,64}"))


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
     "aaa authentication login default group {TACACS_GROUP} local\n"
     "aaa accounting default group {TACACS_GROUP}",
     params=["TACACS_SERVER_1", "TACACS_SERVER_2", "TACACS_KEY", "TACACS_GROUP"],
     warning="Administrators authenticate against these servers; make sure both are reachable "
             "before confirming, or the local accounts are the only way back in.")
_add("1.1.1.2", "Bind an SSH public key to the administrator account",
     "username {SSH_USER} sshkey ssh-rsa {SSH_PUBKEY}", params=["SSH_USER", "SSH_PUBKEY"])
_add("1.1.1.3", "Use two RADIUS servers for administrator authentication",
     "feature radius\n"
     "radius-server key {RADIUS_KEY}\n"
     "radius-server host {RADIUS_SERVER_1} authentication accounting\n"
     "radius-server host {RADIUS_SERVER_2} authentication accounting\n"
     "aaa group server radius {RADIUS_GROUP}\n"
     "server {RADIUS_SERVER_1}\n"
     "server {RADIUS_SERVER_2}\n"
     "aaa authentication login default group {RADIUS_GROUP} local",
     params=["RADIUS_SERVER_1", "RADIUS_SERVER_2", "RADIUS_KEY", "RADIUS_GROUP"],
     warning="Administrators authenticate against these servers; keep a working local account "
             "before confirming.")
_add("1.1.2.1", "Authenticate VTY logins through the AAA server group",
     "aaa authentication login default group {AAA_GROUP} local", params=["AAA_GROUP"],
     warning="A wrong group name locks out remote administration; keep 'local' as the fallback.")

# ── 1.2 administrative access ─────────────────────────────────────────────
_add("1.2.1", "Limit VTY access to the management network",
     "line vty\naccess-class {MGMT_ACL} in", params=["MGMT_ACL"],
     warning="An ACL that does not include this session's source address ends it; verify the "
             "ACL contents first.")
_add("1.2.2", "Block a source after repeated failed logins",
     "login block-for 120 attempts 5 within 60")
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
_add("1.4.2", "Encrypt passwords stored in the configuration", "service password-encryption")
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
_add("1.5.4", "Timestamp log entries to the millisecond",
     "logging timestamp milliseconds")

# ── 1.6 time ──────────────────────────────────────────────────────────────
_add("1.6.1", "Use two external NTP servers",
     "ntp server {NTP_SERVER_1} use-vrf {NTP_VRF}\n"
     "ntp server {NTP_SERVER_2} use-vrf {NTP_VRF}",
     params=["NTP_SERVER_1", "NTP_SERVER_2", "NTP_VRF"])
_add("1.6.2", "Set the time zone", "clock timezone {TZ_NAME} {TZ_HOURS} {TZ_MINUTES}",
     params=["TZ_NAME", "TZ_HOURS", "TZ_MINUTES"])
_add("1.6.4", "Authenticate NTP",
     "ntp authentication-key {NTP_KEY_ID} md5 {NTP_KEY}\n"
     "ntp trusted-key {NTP_KEY_ID}\n"
     "ntp authenticate", params=["NTP_KEY_ID", "NTP_KEY"])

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
_add("1.9.3", "Send SNMP traps from the management interface",
     "snmp-server source-interface traps mgmt0")

# ── 1.10 management plane ─────────────────────────────────────────────────
_add("1.10", "Keep administrative services in the management VRF",
     "interface mgmt0\nvrf member {MGMT_VRF}", params=["MGMT_VRF"],
     warning="Moving mgmt0 to another VRF cuts the current session unless the VRF is already "
             "reachable; check the routing first.")

# ── 3.1 routing ───────────────────────────────────────────────────────────
_add("3.1.1.1", "Authenticate EIGRP with an MD5 key chain",
     "key chain {EIGRP_KEYCHAIN}\n"
     "key 1\n"
     "key-string {EIGRP_KEY}\n"
     "interface {INTERFACE}\n"
     "ip authentication mode eigrp {EIGRP_INSTANCE} md5\n"
     "ip authentication key-chain eigrp {EIGRP_INSTANCE} {EIGRP_KEYCHAIN}",
     params=["EIGRP_KEYCHAIN", "EIGRP_KEY", "INTERFACE", "EIGRP_INSTANCE"],
     warning="Every EIGRP peer on the interface must use the same key chain, or the adjacencies drop.")
_add("3.1.1.2", "Make EIGRP interfaces without peers passive",
     "interface {INTERFACE}\nip passive-interface eigrp {EIGRP_INSTANCE}",
     params=["INTERFACE", "EIGRP_INSTANCE"])
_add("3.1.2.1", "Log BGP neighbor changes",
     "router bgp {BGP_ASN}\nlog-neighbor-changes", params=["BGP_ASN"])
_add("3.1.2.2", "Limit the BGP routes accepted from a peer",
     "router bgp {BGP_ASN}\n"
     "neighbor {BGP_PEER} address-family ipv4 unicast\n"
     "maximum-prefix {BGP_MAX_PREFIX}",
     params=["BGP_ASN", "BGP_PEER", "BGP_MAX_PREFIX"])
_add("3.1.2.3", "Authenticate the BGP session",
     "router bgp {BGP_ASN}\nneighbor {BGP_PEER} password {BGP_KEY}",
     params=["BGP_ASN", "BGP_PEER", "BGP_KEY"])
_add("3.1.3.1", "Make OSPF interfaces without peers passive",
     "interface {INTERFACE}\nip ospf passive-interface", params=["INTERFACE"])
_add("3.1.3.2", "Authenticate OSPF peers with MD5",
     "interface {INTERFACE}\n"
     "ip ospf authentication message-digest\n"
     "ip ospf message-digest-key 1 md5 {OSPF_KEY}", params=["INTERFACE", "OSPF_KEY"],
     warning="Both ends must use the same key or the adjacency drops.")
_add("3.1.3.3", "Log OSPF adjacency changes",
     "router ospf {OSPF_ID}\nlog-adjacency-changes", params=["OSPF_ID"])
_add("3.1.4.1", "Enable unicast RPF on the interface",
     "interface {INTERFACE}\nip verify unicast source reachable-via rx", params=["INTERFACE"])
_add("3.1.4.4", "Authenticate HSRP",
     "interface {INTERFACE}\n"
     "hsrp {HSRP_GROUP}\n"
     "authentication md5 key-string {HSRP_KEY}", params=["INTERFACE", "HSRP_GROUP", "HSRP_KEY"],
     warning="Both HSRP peers must use the same key or the standby group splits.")

# ── 3.2 layer 3 hardening ─────────────────────────────────────────────────
_add("3.2.1.1", "Guard IPv6 router advertisements on host-facing ports",
     "ipv6 nd raguard policy {RAGUARD_POLICY}\n"
     "device-role host\n"
     "interface {INTERFACE}\n"
     "ipv6 nd raguard attach-policy {RAGUARD_POLICY}",
     params=["RAGUARD_POLICY", "INTERFACE"])
_add("3.2.2", "Disable ICMP redirects on the interface",
     "interface {INTERFACE}\nno ip redirects", params=["INTERFACE"])
_add("3.2.3", "Disable proxy ARP on the interface",
     "interface {INTERFACE}\nno ip proxy-arp", params=["INTERFACE"])
_add("3.2.4", "Disable IP directed broadcasts on the interface",
     "interface {INTERFACE}\nno ip directed-broadcast", params=["INTERFACE"])
_add("3.2.5", "Disable IP source routing", "no ip source-route")

# ── 3.3 layer 2 hardening ─────────────────────────────────────────────────
_add("3.3.1", "Enable DHCP snooping and trust only the uplink",
     "ip dhcp snooping\n"
     "interface {UPLINK}\n"
     "ip dhcp snooping trust", params=["UPLINK"],
     warning="Clients on untrusted ports with a DHCP server behind them lose address service.")
_add("3.3.2", "Enable storm control on the interface",
     "interface {INTERFACE}\n"
     "storm-control broadcast level 1\n"
     "storm-control action shutdown", params=["INTERFACE"],
     warning="A port that exceeds 1% broadcast is shut down until it is cleared.")

# ── 3.4 discovery ─────────────────────────────────────────────────────────
_add("3.4.1", "Enable LLDP", "feature lldp")
_add("3.4.2", "Disable CDP", "no cdp enable")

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
