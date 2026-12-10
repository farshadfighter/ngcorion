"""
Juniper Junos remediation, one entry per control of the CIS Juniper OS
Benchmark.

Every fix is a ``set``/``delete`` block that ends in its own ``commit``, so the
change is active when the audit rule is re-read to verify it. The run is
wrapped in Junos's commit history: on failure the guard rolls back to the
previous commit.

Controls that are a design decision (which interfaces are unused, bogon
filters, RPKI, MFA through an external server, a unique root password) stay
manual.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_KEY = r"[A-Za-z0-9._+/,=@#%*-]{1,128}"
_IFACE = r"[A-Za-z0-9/._:-]{1,64}"

TEMPLATES.param(ParamMeta(
    name="INTERFACE", input_type="text", label="Interface",
    description="The interface the control applies to.", placeholder="ge-0/0/1",
    validation=_IFACE))
TEMPLATES.param(ParamMeta(
    name="DESCRIPTION", input_type="text", label="Interface description",
    description="What the interface is for.", placeholder="uplink to core",
    validation=r"[A-Za-z0-9 .,:()/!_-]{1,120}"))
TEMPLATES.param(ParamMeta(
    name="LOOPBACK_ADDR", input_type="text", label="Loopback address",
    description="The router's loopback IPv4 address.", placeholder="10.255.0.1",
    validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="LOOPBACK_FILTER", input_type="text", label="Loopback filter",
    description="Name of the firewall filter applied inbound on lo0.",
    default="PROTECT-LO0", validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="VRRP_GROUP", input_type="number", label="VRRP group",
    description="The VRRP group number.", default="1", min_value=1, max_value=255))
TEMPLATES.param(ParamMeta(
    name="VRRP_KEY", input_type="text", label="VRRP key",
    description="Authentication key for the VRRP group.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="BGP_GROUP", input_type="text", label="BGP group",
    description="The BGP group the neighbor belongs to.", default="EBGP",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="BGP_PEER", input_type="text", label="BGP neighbor",
    description="The neighbor address.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="BGP_KEY", input_type="text", label="BGP key",
    description="MD5 authentication key for the session.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="ISIS_INTERFACE", input_type="text", label="IS-IS interface",
    description="The interface IS-IS runs on.", placeholder="ge-0/0/0",
    validation=_IFACE))
TEMPLATES.param(ParamMeta(
    name="ISIS_KEY", input_type="text", label="IS-IS key",
    description="Hello authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="OSPF_AREA", input_type="text", label="OSPF area",
    description="The OSPF area.", default="0.0.0.0", validation=r"[0-9.]{1,15}"))
TEMPLATES.param(ParamMeta(
    name="OSPF_INTERFACE", input_type="text", label="OSPF interface",
    description="The interface OSPF runs on.", placeholder="ge-0/0/0",
    validation=_IFACE))
TEMPLATES.param(ParamMeta(
    name="OSPF_KEY", input_type="text", label="OSPF key",
    description="MD5 authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="RIP_GROUP", input_type="text", label="RIP group",
    description="The RIP group name.", default="RIP", validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="RIP_NEIGHBOR", input_type="text", label="RIP neighbor",
    description="The neighbor interface name.", validation=_IFACE))
TEMPLATES.param(ParamMeta(
    name="RIP_KEY", input_type="text", label="RIP key",
    description="MD5 authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="LDP_INTERFACE", input_type="text", label="LDP interface",
    description="The interface LDP runs on.", placeholder="ge-0/0/0",
    validation=_IFACE))
TEMPLATES.param(ParamMeta(
    name="LDP_KEY", input_type="text", label="LDP key",
    description="MD5 authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="MSDP_PEER", input_type="text", label="MSDP peer",
    description="The MSDP peer address.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="MSDP_KEY", input_type="text", label="MSDP key",
    description="MD5 authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="RSVP_INTERFACE", input_type="text", label="RSVP interface",
    description="The interface RSVP runs on.", placeholder="ge-0/0/0",
    validation=_IFACE))
TEMPLATES.param(ParamMeta(
    name="RSVP_KEY", input_type="text", label="RSVP key",
    description="MD5 authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_COMMUNITY", input_type="text", label="SNMP community",
    description="A read-only community name that is not a default.",
    default="monitoring-only", validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_PREFIX", input_type="text", label="SNMP client prefix",
    description="The management prefix allowed to use SNMP.", placeholder="10.10.0.0/24",
    validation=r"[0-9./]{1,18}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_USER", input_type="text", label="SNMPv3 user",
    description="The SNMPv3 monitoring account.", default="monitor",
    validation=r"[A-Za-z0-9_-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_AUTH_KEY", input_type="text", label="SNMPv3 authentication key",
    description="Authentication passphrase (SHA1).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_PRIV_KEY", input_type="text", label="SNMPv3 privacy key",
    description="Privacy passphrase (AES128).", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="CLIENT_LIST", input_type="text", label="SNMP client list",
    description="Name of the SNMP client list.", default="MGMT-CLIENTS",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="SNMP_INTERFACE", input_type="text", label="SNMP interface",
    description="The management interface SNMP listens on.", placeholder="fxp0",
    validation=_IFACE))
TEMPLATES.param(ParamMeta(
    name="ACCOUNTING_SERVER", input_type="text", label="Accounting server",
    description="The RADIUS accounting server address.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="ACCOUNTING_KEY", input_type="text", label="Accounting secret",
    description="Shared secret for the accounting server.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="ARCHIVE_SITE", input_type="text", label="Archive site",
    description="SCP URL the configuration is copied to on commit.",
    placeholder="scp://backup@10.10.0.50/var/backups/junos",
    validation=r"scp://[A-Za-z0-9._-]+@[A-Za-z0-9.:\[\]-]+/[A-Za-z0-9._/-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="LOGIN_USER", input_type="text", label="User account",
    description="The local account.", default="admin", validation=r"[A-Za-z0-9_.-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="LOGIN_CLASS", input_type="text", label="Login class",
    description="The login class assigned to the account.", default="admins",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="BANNER", input_type="text", label="Login message",
    description="Warning shown at login.",
    default="Authorized access only. All activity is logged.",
    validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER_1", input_type="text", label="First NTP server",
    description="Address of the first NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER_2", input_type="text", label="Second NTP server",
    description="Address of the second NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_KEY_ID", input_type="number", label="NTP key id",
    description="Identifier of the NTP authentication key.", default="1",
    min_value=1, max_value=65535))
TEMPLATES.param(ParamMeta(
    name="NTP_KEY", input_type="text", label="NTP key",
    description="The NTP authentication key.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="RADIUS_SERVER", input_type="text", label="RADIUS server",
    description="Address of the external AAA server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="RADIUS_KEY", input_type="text", label="RADIUS secret",
    description="Shared secret for the AAA server.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="AAA_SOURCE", input_type="text", label="AAA source address",
    description="Source address the RADIUS packets leave from.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="ROOT_HASH", input_type="text", label="Root password hash",
    description="An encrypted root password ($6$...). The plain text is never sent.",
    # Every Junos hash starts with '$', which the unquoted denylist refuses, so an
    # unquoted parameter here can never be satisfied. The pattern is the allowlist:
    # it cannot produce a quote to end the literal the value is placed in.
    validation=r"\$[0-9][A-Za-z0-9./$]{10,200}", quoted=True))
TEMPLATES.param(ParamMeta(
    name="DIAG_HASH", input_type="text", label="Diagnostic port hash",
    description="An encrypted password for the diagnostic port.",
    validation=r"\$[0-9][A-Za-z0-9./$]{10,200}", quoted=True))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST_1", input_type="text", label="First syslog host",
    description="Address of the first syslog collector.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_HOST_2", input_type="text", label="Second syslog host",
    description="Address of the second syslog collector.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="HOSTNAME", input_type="text", label="Hostname",
    description="A name that describes the role, not the hardware.", placeholder="edge-rtr-01",
    validation=r"[A-Za-z0-9.-]{1,63}"))
TEMPLATES.param(ParamMeta(
    name="WEB_CERT", input_type="text", label="Web certificate",
    description="PKI certificate for HTTPS web management.", default="web-cert",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="REST_CERT", input_type="text", label="REST certificate",
    description="PKI certificate for the REST HTTPS service.", default="rest-cert",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="REST_CA", input_type="text", label="REST CA profile",
    description="CA profile for mutual authentication.", default="rest-ca",
    validation=r"[A-Za-z0-9_-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="REST_PREFIX", input_type="text", label="REST allowed sources",
    description="Management prefix allowed to reach the REST API.",
    placeholder="10.10.0.0/24", validation=r"[0-9./]{1,18}"))
TEMPLATES.param(ParamMeta(
    name="PIC_PASSWORD", input_type="text", label="PIC console password",
    description="Password for the PIC console authentication.", validation=_KEY))
TEMPLATES.param(ParamMeta(
    name="SNMP_COMMUNITY", input_type="text", label="SNMP community",
    description="The v1/v2 community the fix changes. Run the fix once per community the device has.",
    placeholder="monitoring", validation=r"[A-Za-z0-9_.-]{1,32}"))
TEMPLATES.param(ParamMeta(
    name="REST_ADDRESS", input_type="text", label="REST service address",
    description="The out-of-band management address the REST API binds to.",
    placeholder="10.10.0.5", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="PLAIN_ARCHIVE_SITE", input_type="text", label="Plain-text archive site",
    description="The ftp, file, tftp or http archive site the finding names.",
    placeholder="ftp://backup@10.10.0.50/config", validation=(
        r"(ftp|file|tftp|http)://[A-Za-z0-9._@:/-]{1,200}")))
TEMPLATES.param(ParamMeta(
    name="MGMT_INTERFACE", input_type="text", label="Out-of-band interface",
    description="The management interface the web UI is reachable on (fxp0, em0, me0 or vme).",
    placeholder="fxp0", validation=r"(fxp|em|me|mgmt|vme)[0-9]{1,2}"))
TEMPLATES.param(ParamMeta(
    name="BFD_PATH", input_type="text", label="BFD configuration path",
    description="The configuration path the finding names, without the bfd-liveness-detection part.",
    placeholder="protocols bgp group EBGP neighbor 10.0.0.1",
    validation=r"[A-Za-z0-9 ._:/@-]{1,200}"))
TEMPLATES.param(ParamMeta(
    name="BFD_KEYCHAIN", input_type="text", label="BFD key chain",
    description="The key chain the BFD session authenticates with.", placeholder="BFD-KEYS",
    validation=r"[A-Za-z0-9_.-]{1,64}"))
TEMPLATES.param(ParamMeta(
    name="BFD_ALGORITHM", input_type="select", label="BFD algorithm",
    description="The authentication algorithm the BFD session uses.",
    default="hmac-sha-256", options=["hmac-sha-256", "hmac-sha-1", "aes-128-cmac-96",
                                     "keyed-md5", "keyed-sha-1"]))


def _add(sec, description, lines, params=(), warning=None):
    block = "\n".join(list(lines) + ["commit"])
    TEMPLATES.add(HardeningTemplate(
        check_id=f"JUNOS-{sec}", description=description, statements=[block],
        parameters=list(params), warning=warning, verify_by_reaudit=True))


def _del(sec, description, lines):
    _add(sec, description, list(lines))


# ── 3. interfaces ─────────────────────────────────────────────────────────
_add("3.1.1", "Set the caller ID on the dialer interface",
     ["set interfaces {INTERFACE} dialer-options incoming-map caller "
      "{INTERFACE}"], params=["INTERFACE"])
_add("3.1.2", "Use CHAP for dial-in access",
     ["set interfaces {INTERFACE} ppp-options chap access-profile {INTERFACE}"],
     params=["INTERFACE"])
_add("3.1.3", "Forbid dial-in access",
     ["delete interfaces {INTERFACE} dialer-options incoming-map"], params=["INTERFACE"])
_add("3.2.1", "Authenticate the VRRP group",
     ["set protocols vrrp interface {INTERFACE} vrrp-group {VRRP_GROUP} "
      "authentication-key {VRRP_KEY}"], params=["INTERFACE", "VRRP_GROUP", "VRRP_KEY"])
_add("3.2.2", "Use MD5 for VRRP authentication",
     ["set protocols vrrp interface {INTERFACE} vrrp-group {VRRP_GROUP} "
      "authentication-type md5"], params=["INTERFACE", "VRRP_GROUP"])
_add("3.4", "Describe the interface",
     ["set interfaces {INTERFACE} description \"{DESCRIPTION}\""],
     params=["INTERFACE", "DESCRIPTION"])
_add("3.5", "Disable proxy ARP on the interface",
     ["delete interfaces {INTERFACE} proxy-arp"], params=["INTERFACE"])
_add("3.8", "Set the loopback address",
     ["set interfaces lo0 unit 0 family inet address {LOOPBACK_ADDR}/32"],
     params=["LOOPBACK_ADDR"])
_add("3.10", "Filter traffic to the loopback",
     ["set interfaces lo0 unit 0 family inet filter input {LOOPBACK_FILTER}"],
     params=["LOOPBACK_FILTER"])

# ── 4. routing authentication ─────────────────────────────────────────────
_add("4.1.1", "Authenticate the BGP peer",
     ["set protocols bgp group {BGP_GROUP} neighbor {BGP_PEER} authentication-key {BGP_KEY}"],
     params=["BGP_GROUP", "BGP_PEER", "BGP_KEY"])
_add("4.1.3", "Remove multihop from directly connected EBGP peers",
     ["delete protocols bgp group {BGP_GROUP} neighbor {BGP_PEER} multihop"],
     params=["BGP_GROUP", "BGP_PEER"])
_add("4.2.1", "Authenticate IS-IS hellos with MD5",
     ["set protocols isis interface {ISIS_INTERFACE} hello-authentication-type md5",
      "set protocols isis interface {ISIS_INTERFACE} hello-authentication-key {ISIS_KEY}"],
     params=["ISIS_INTERFACE", "ISIS_KEY"])
_add("4.2.2", "Authenticate IS-IS hellos with SHA-1",
     ["set protocols isis interface {ISIS_INTERFACE} hello-authentication-type sha-1"],
     params=["ISIS_INTERFACE"])
_del("4.2.3", "Do not suppress the IS-IS authentication check",
     ["delete protocols isis no-authentication-check"])
_del("4.2.4", "Do not use a loose IS-IS authentication check",
     ["delete protocols isis loose-authentication-check"])
_del("4.2.5", "Do not suppress the IS-IS hello authentication check",
     ["delete protocols isis no-hello-authentication"])
_del("4.2.6", "Do not suppress the IS-IS PSNP authentication check",
     ["delete protocols isis no-psnp-authentication"])
_del("4.2.7", "Do not suppress the IS-IS CSNP authentication check",
     ["delete protocols isis no-csnp-authentication"])
_add("4.3.1", "Authenticate OSPF with MD5",
     ["set protocols ospf area {OSPF_AREA} interface {OSPF_INTERFACE} authentication md5 "
      "authentication-key {OSPF_KEY}"],
     params=["OSPF_AREA", "OSPF_INTERFACE", "OSPF_KEY"])
_add("4.3.2", "Authenticate OSPF with an IPsec SA",
     ["set protocols ospf area {OSPF_AREA} interface {OSPF_INTERFACE} authentication ipsec sa "
      "{OSPF_KEY}"], params=["OSPF_AREA", "OSPF_INTERFACE", "OSPF_KEY"])
_add("4.4.1", "Authenticate OSPFv3 with an IPsec SA",
     ["set protocols ospf3 area {OSPF_AREA} interface {OSPF_INTERFACE} authentication ipsec sa "
      "{OSPF_KEY}"], params=["OSPF_AREA", "OSPF_INTERFACE", "OSPF_KEY"])
_add("4.5.1", "Authenticate RIP with MD5",
     ["set protocols rip group {RIP_GROUP} neighbor {RIP_NEIGHBOR} authentication-type md5",
      "set protocols rip group {RIP_GROUP} neighbor {RIP_NEIGHBOR} authentication-key {RIP_KEY}"],
     params=["RIP_GROUP", "RIP_NEIGHBOR", "RIP_KEY"])
_add("4.5.2", "Check reserved fields in RIP",
     ["set protocols rip group {RIP_GROUP} neighbor {RIP_NEIGHBOR} check-zero"],
     params=["RIP_GROUP", "RIP_NEIGHBOR"])
_add("4.7.1", "Authenticate LDP with MD5",
     ["set protocols ldp interface {LDP_INTERFACE} authentication-key {LDP_KEY}"],
     params=["LDP_INTERFACE", "LDP_KEY"])
_add("4.7.2", "Use AES-CMAC for LDP authentication",
     ["set protocols ldp interface {LDP_INTERFACE} authentication-algorithm aes-128-cmac-96"],
     params=["LDP_INTERFACE"])
_add("4.8.1", "Authenticate MSDP peers",
     ["set protocols msdp peer {MSDP_PEER} authentication-key {MSDP_KEY}"],
     params=["MSDP_PEER", "MSDP_KEY"])
_add("4.9.1", "Enable secure neighbor discovery",
     ["set protocols neighbor-discovery secure interface {INTERFACE}"], params=["INTERFACE"])
_del("4.10.1", "Disable ICMP router discovery", ["delete protocols router-discovery"])
_add("4.11.1", "Authenticate RSVP",
     ["set protocols rsvp interface {RSVP_INTERFACE} authentication-key {RSVP_KEY}"],
     params=["RSVP_INTERFACE", "RSVP_KEY"])

# ── 5. SNMP ───────────────────────────────────────────────────────────────
_add("5.1", "Replace default SNMP communities with SNMPv3",
     ["delete snmp community public", "delete snmp community private",
      "delete snmp community admin", "delete snmp community monitor",
      "delete snmp community security"])
_add("5.3", "Restrict the SNMP community to a client prefix",
     ["set snmp community {SNMP_COMMUNITY} clients {SNMP_PREFIX}"],
     params=["SNMP_COMMUNITY", "SNMP_PREFIX"])
_add("5.4", "Default-restrict every SNMP client list",
     ["set snmp client-list {CLIENT_LIST} default restrict"], params=["CLIENT_LIST"])
_add("5.6", "Use AES128 for the SNMPv3 user",
     ["set snmp v3 usm local-engine user {SNMP_USER} privacy-aes128 privacy-password "
      "{SNMP_PRIV_KEY}"], params=["SNMP_USER", "SNMP_PRIV_KEY"])
_add("5.7", "Use SHA1 for SNMPv3 authentication",
     ["set snmp v3 usm local-engine user {SNMP_USER} authentication-sha authentication-password "
      "{SNMP_AUTH_KEY}"], params=["SNMP_USER", "SNMP_AUTH_KEY"])
_add("5.8", "Restrict SNMP to the management interface",
     ["set snmp interface {SNMP_INTERFACE}"], params=["SNMP_INTERFACE"])
_add("5.9", "Bind SNMP to the out-of-band interface",
     ["set snmp interface {SNMP_INTERFACE}"], params=["SNMP_INTERFACE"])

# ── 6.1 accounting ────────────────────────────────────────────────────────
_add("6.1.1", "Send accounting records to the AAA server",
     ["set system accounting destination radius server {ACCOUNTING_SERVER} secret "
      "{ACCOUNTING_KEY}"], params=["ACCOUNTING_SERVER", "ACCOUNTING_KEY"])
_add("6.1.2", "Account for logins", ["set system accounting events login"])
_add("6.1.3", "Account for configuration changes", ["set system accounting events change-log"])
_add("6.1.4", "Account for interactive commands",
     ["set system accounting events interactive-commands"])

# ── 6.2 archival ──────────────────────────────────────────────────────────
_add("6.2.1", "Archive the configuration on every commit",
     ["set system archival configuration transfer-on-commit"])
_add("6.2.2", "Archive to an SCP site",
     ["set system archival configuration archive-sites \"{ARCHIVE_SITE}\""],
     params=["ARCHIVE_SITE"])
_add("6.2.3", "Remove a plain-text archive site",
     ['delete system archival configuration archive-sites "{PLAIN_ARCHIVE_SITE}"'],
     params=["PLAIN_ARCHIVE_SITE"],
     warning="The site named here stops receiving configuration archives, which it received in clear text. Run "
             "the fix once for each plain-text site the finding names.")

# ── 6.3 external AAA ──────────────────────────────────────────────────────
_add("6.3.1", "Authenticate against the external AAA server first",
     ["set system authentication-order radius", "set system authentication-order password"])
_add("6.3.2", "Use the local account only when the external AAA is unreachable",
     ["set system authentication-order password"])

# ── 6.4 diagnostic port ───────────────────────────────────────────────────
_add("6.4.1", "Authenticate the diagnostic port",
     ["set system diag-port-authentication encrypted-password \"{DIAG_HASH}\""],
     params=["DIAG_HASH"])

# ── 6.5 internet options ──────────────────────────────────────────────────
_add("6.5.1", "Rate-limit ICMPv4",
     ["set system internet-options icmpv4-rate-limit packet-rate 20 bucket-size 5"])
_add("6.5.2", "Rate-limit ICMPv6",
     ["set system internet-options icmpv6-rate-limit packet-rate 20 bucket-size 5"])
_add("6.5.3", "Disable ICMP source quench",
     ["set system internet-options no-ip-source-quench"])
_add("6.5.4", "Drop TCP packets with SYN and FIN set",
     ["set system internet-options tcp-drop-synfin-set"])
_add("6.5.5", "Drop TCP resets",
     ["set system internet-options no-tcp-reset drop-all-tcp"])

# ── 6.6 login ─────────────────────────────────────────────────────────────
_add("6.6.1.1", "Allow three failed logins",
     ["set system login retry-options tries-before-disconnect 3"])
_add("6.6.1.2", "Set the login backoff threshold",
     ["set system login retry-options backoff-threshold 2"])
_add("6.6.1.3", "Set the login backoff factor",
     ["set system login retry-options backoff-factor 5"])
_add("6.6.1.4", "Set the minimum login session time",
     ["set system login retry-options minimum-time 20"])
_add("6.6.1.5", "Lock an account out for at least 30 minutes",
     ["set system login retry-options lockout-period 30"])
_add("6.6.2", "Assign a login class to the account",
     ["set system login user {LOGIN_USER} class {LOGIN_CLASS}"],
     params=["LOGIN_USER", "LOGIN_CLASS"])
_add("6.6.3", "Set an idle timeout on the login class",
     ["set system login class {LOGIN_CLASS} idle-timeout 15"], params=["LOGIN_CLASS"])
_add("6.6.4", "Give the custom class explicit permissions",
     ["set system login class {LOGIN_CLASS} permissions view"], params=["LOGIN_CLASS"])
_add("6.6.5", "Forbid shell access in the custom class",
     ["set system login class {LOGIN_CLASS} deny-commands \"start shell\""],
     params=["LOGIN_CLASS"])
_add("6.6.8", "Show a login message", ["set system login message \"{BANNER}\""],
     params=["BANNER"])
_add("6.6.9", "Require multiple character sets in local passwords",
     ["set system login password change-type character-sets"])
_add("6.6.10", "Require four password changes",
     ["set system login password minimum-changes 4"])
_add("6.6.11", "Require ten-character local passwords",
     ["set system login password minimum-length 10"])
_add("6.6.12", "Hash local passwords with SHA512",
     ["set system login password format sha512"])

# ── 6.7 time ──────────────────────────────────────────────────────────────
_add("6.7.1", "Point NTP at an external server",
     ["set system ntp server {NTP_SERVER_1}"], params=["NTP_SERVER_1"])
_add("6.7.2", "Use at least two NTP servers",
     ["set system ntp server {NTP_SERVER_1}", "set system ntp server {NTP_SERVER_2}"],
     params=["NTP_SERVER_1", "NTP_SERVER_2"])
_add("6.7.3", "Set the NTP boot server",
     ["set system ntp boot-server {NTP_SERVER_1}"], params=["NTP_SERVER_1"])
_del("6.7.4", "Let NTP use version 4", ["delete system ntp server version"])
_add("6.7.5", "Authenticate the NTP server",
     ["set system ntp server {NTP_SERVER_1} key {NTP_KEY_ID}"],
     params=["NTP_SERVER_1", "NTP_KEY_ID"])
_add("6.7.7", "Use SHA1 for NTP authentication",
     ["set system ntp authentication-key {NTP_KEY_ID} type sha1 value {NTP_KEY}"],
     params=["NTP_KEY_ID", "NTP_KEY"])

# ── 6.8 RADIUS ────────────────────────────────────────────────────────────
_add("6.8.1", "Configure the external AAA server",
     ["set system radius-server {RADIUS_SERVER} secret {RADIUS_KEY}"],
     params=["RADIUS_SERVER", "RADIUS_KEY"])
_add("6.8.2", "Set the shared secret for the AAA server",
     ["set system radius-server {RADIUS_SERVER} secret {RADIUS_KEY}"],
     params=["RADIUS_SERVER", "RADIUS_KEY"])
_add("6.8.4", "Use MS-CHAPv2 for RADIUS",
     ["set system radius-options password-protocol mschap-v2"])
_add("6.8.5", "Set the source address for RADIUS",
     ["set system radius-server {RADIUS_SERVER} source-address {AAA_SOURCE}"],
     params=["RADIUS_SERVER", "AAA_SOURCE"])

# ── 6.9 root ──────────────────────────────────────────────────────────────
_del("6.9.3", "Remove SSH keys from root authentication",
     ["delete system root-authentication ssh-rsa",
      "delete system root-authentication ssh-dsa",
      "delete system root-authentication ssh-ecdsa",
      "delete system root-authentication ssh-ed25519"])
_add("6.9.1", "Set an encrypted root password",
     ["set system root-authentication encrypted-password \"{ROOT_HASH}\""],
     params=["ROOT_HASH"])

# ── 6.10 services ─────────────────────────────────────────────────────────
_add("6.10.1.2", "Restrict SSH to version 2",
     ["set system services ssh protocol-version v2"])
_add("6.10.1.3", "Limit concurrent SSH sessions",
     ["set system services ssh max-sessions 5"])
_add("6.10.1.4", "Rate-limit SSH connections",
     ["set system services ssh rate-limit 10"])
_add("6.10.1.5", "Deny root login over SSH",
     ["set system services ssh root-login deny"])
_add("6.10.1.6", "Use strong SSH ciphers",
     ["set system services ssh ciphers [ aes256-ctr aes192-ctr aes128-ctr ]"])
_add("6.10.1.7", "Use Suite B SSH ciphers",
     ["set system services ssh ciphers [ aes128-gcm@openssh.com aes256-gcm@openssh.com ]"])
_add("6.10.1.8", "Use strong SSH MACs",
     ["set system services ssh macs [ hmac-sha2-256 hmac-sha2-512 ]"])
_add("6.10.1.9", "Use strong SSH key exchange methods",
     ["set system services ssh key-exchange [ ecdh-sha2-nistp256 ecdh-sha2-nistp384 "
      "ecdh-sha2-nistp521 diffie-hellman-group14-sha256 ]"])
_add("6.10.1.10", "Use Suite B SSH key exchange methods",
     ["set system services ssh key-exchange [ ecdh-sha2-nistp256 ecdh-sha2-nistp384 "
      "ecdh-sha2-nistp521 ]"])
_add("6.10.1.11", "Disable DSA host keys",
     ["set system services ssh hostkey-algorithm no-ssh-dss"])
_add("6.10.1.12", "Use only Suite B host key algorithms",
     ["set system services ssh hostkey-algorithm no-ssh-dss",
      "set system services ssh hostkey-algorithm no-ssh-rsa",
      "set system services ssh hostkey-algorithm no-ssh-ed25519",
      "set system services ssh hostkey-algorithm ecdsa-sha2-nistp256"])
_del("6.10.2.1", "Disable HTTP web management", ["delete system services web-management http"])
_add("6.10.2.2", "Enable HTTPS web management",
     ["set system services web-management https system-generated-certificate"])
_add("6.10.2.3", "Use a PKI certificate for HTTPS",
     ["set system services web-management https pki-local-certificate {WEB_CERT}"],
     params=["WEB_CERT"])
_add("6.10.2.4", "Set the web-management idle timeout",
     ["set system services web-management https idle-timeout 10"])
_add("6.10.2.5", "Limit web-management sessions",
     ["set system services web-management https session-limit 5"])
_add("6.10.2.6", "Restrict web-management to the management interface",
     ["set system services web-management https interface {INTERFACE}"],
     params=["INTERFACE"])
_del("6.10.3.1", "Disable XNM clear text", ["delete system services xnm-clear-text"])
_add("6.10.3.2", "Limit XNM-SSL connections",
     ["set system services xnm-ssl connection-limit 5"])
_add("6.10.3.3", "Rate-limit XNM-SSL",
     ["set system services xnm-ssl rate-limit 10"])
_del("6.10.3.4", "Disable SSLv3 support", ["delete system services xnm-ssl sslv3-support"])
_add("6.10.4.1", "Rate-limit NETCONF", ["set system services netconf rate-limit 10"])
_add("6.10.4.2", "Limit NETCONF connections",
     ["set system services netconf connection-limit 5"])
_del("6.10.5.1", "Disable the REST HTTP service", ["delete system services rest http"])
_add("6.10.5.2", "Enable REST over HTTPS",
     ["set system services rest https server-certificate {REST_CERT}"],
     params=["REST_CERT"])
_add("6.10.5.3", "Use a PKI certificate for REST",
     ["set system services rest https server-certificate {REST_CERT}"],
     params=["REST_CERT"])
_add("6.10.5.4", "Require mutual authentication for REST",
     ["set system services rest https mutual-authentication {REST_CA}"], params=["REST_CA"])
_add("6.10.5.7", "Disable the REST API explorer",
     ["delete system services rest api-explorer"])
_add("6.10.5.8", "Restrict REST to the management prefix",
     ["set system services rest addresses {REST_PREFIX}"], params=["REST_PREFIX"])
_add("6.10.5.9", "Limit REST connections",
     ["set system services rest connection-limit 5"])
_del("6.10.6", "Disable Telnet", ["delete system services telnet"])
_del("6.10.7", "Disable reverse Telnet", ["delete system services reverse-telnet"])
_del("6.10.8", "Disable FTP", ["delete system services ftp"])
_del("6.10.9", "Disable finger", ["delete system services finger"])
_del("6.10.10", "Disable the DHCP service", ["delete system services dhcp"])

# ── 6.11 ports ────────────────────────────────────────────────────────────
_add("6.11.1", "Disable the auxiliary port", ["set system ports auxiliary disable"])
_add("6.11.2", "Mark the auxiliary port insecure",
     ["set system ports auxiliary insecure"])
_add("6.11.3", "Disable the console port", ["set system ports console disabled"])
_add("6.11.4", "Mark the console port insecure", ["set system ports console insecure"])
_add("6.11.5", "Log out on console disconnect",
     ["set system ports console log-out-on-disconnect"])

# ── 6.12 syslog ───────────────────────────────────────────────────────────
_add("6.12.1", "Send all facilities at informational to a syslog host",
     ["set system syslog host {SYSLOG_HOST_1} any informational"], params=["SYSLOG_HOST_1"])
_add("6.12.2", "Use at least two syslog hosts",
     ["set system syslog host {SYSLOG_HOST_1} any informational",
      "set system syslog host {SYSLOG_HOST_2} any informational"],
     params=["SYSLOG_HOST_1", "SYSLOG_HOST_2"])
_add("6.12.3", "Log firewall events locally",
     ["set system syslog file firewall firewall any"])
_add("6.12.4", "Log authorization events locally",
     ["set system syslog file authorization authorization any"])
_add("6.12.5", "Log interactive commands locally",
     ["set system syslog file interactive-commands interactive-commands any"])
_add("6.12.6", "Write all messages to the messages file",
     ["set system syslog file messages any any"])

# ── 6.13-6.23 system ──────────────────────────────────────────────────────
_del("6.13", "Disable autoinstallation", ["delete system autoinstallation"])
_add("6.15", "Disable multicast echo", ["set system internet-options no-multicast-echo"])
_add("6.16", "Disable ping record route",
     ["set system internet-options no-ping-record-route"])
_add("6.17", "Disable ping timestamps",
     ["set system internet-options no-ping-time-stamp"])
_add("6.18", "Set the time zone to UTC", ["set system time-zone UTC"])
_add("6.19", "Use a role-based hostname",
     ["set system host-name {HOSTNAME}"], params=["HOSTNAME"])
_add("6.20", "Enable default address selection",
     ["set system default-address-selection"])
_add("6.21", "Disable IPv4 ICMP redirects", ["set system no-redirects"])
_add("6.22", "Disable IPv6 ICMP redirects", ["set system no-redirects-ipv6"])
_add("6.23", "Set a PIC console password",
     ["set system pic-console-authentication password {PIC_PASSWORD}"],
     params=["PIC_PASSWORD"])

# ── beyond a command ──────────────────────────────────────────────────────
TEMPLATES.manual("JUNOS-0.1", "Upgrade to a supported Junos release (15.1 or newer).")
TEMPLATES.manual("JUNOS-3.3", "Disable every interface that carries no traffic.")
TEMPLATES.manual("JUNOS-3.6", "Disable IPv4 ICMP redirects on every untrusted interface.")
TEMPLATES.manual("JUNOS-3.7", "Disable IPv6 ICMP redirects on every untrusted interface.")
TEMPLATES.manual("JUNOS-4.1.2", "Use an IPsec SA for BGP peer authentication where supported.")
TEMPLATES.manual("JUNOS-4.1.4", "Apply a bogon filter inbound on every EBGP peer.")
TEMPLATES.manual("JUNOS-4.1.5", "Apply an ingress filter to every EBGP peer.")
TEMPLATES.manual("JUNOS-4.1.6", "Configure RPKI and validate origin on every EBGP peer.")
TEMPLATES.manual("JUNOS-4.12.1", "Disable LLDP where discovery is not needed.")
TEMPLATES.manual("JUNOS-4.12.2", "Disable LLDP-MED where media discovery is not needed.")
TEMPLATES.manual("JUNOS-5.2", "Set read-only authorization on every SNMPv1/v2 community.")
TEMPLATES.manual("JUNOS-5.5", "Remove every SNMP read-write authorization and write-view.")
TEMPLATES.manual("JUNOS-6.4.2", "Confirm the diagnostic port password meets the complexity policy.")
TEMPLATES.manual("JUNOS-6.6.14", "Require a second factor through the external AAA server.")
TEMPLATES.manual("JUNOS-6.8.3", "Give every external AAA server its own shared secret.")
TEMPLATES.manual("JUNOS-6.9.2", "Use a root password that is not used anywhere else.")
TEMPLATES.manual("JUNOS-6.10.1.1", "Confirm remote CLI is required and SSH is the only method.")
TEMPLATES.manual("JUNOS-6.10.1.13", "Disable key-based login where the policy requires MFA.")
TEMPLATES.manual("JUNOS-6.10.5.5", "Set the REST HTTPS cipher list explicitly.")

# ── settings the running configuration holds ──────────────────────────────

_add("5.2", "Make every SNMPv1/v2 community read-only",
     ["set snmp community {SNMP_COMMUNITY} authorization read-only"],
     params=["SNMP_COMMUNITY"],
     warning="A management station that writes through this community loses that ability.")
_add("5.5", "Remove write access from the SNMP community",
     ["delete snmp community {SNMP_COMMUNITY} authorization read-write"],
     params=["SNMP_COMMUNITY"])
_add("6.10.5.5", "Set the REST HTTPS cipher list",
     ["set system services rest https cipher-list [ ecdhe-rsa-with-aes-256-gcm-sha384 "
      "ecdhe-ecdsa-with-aes-256-gcm-sha384 ecdhe-rsa-with-aes-128-gcm-sha256 "
      "ecdhe-ecdsa-with-aes-128-gcm-sha256 ]"],
     warning="A client that cannot negotiate one of these suites can no longer reach the REST API.")
for _rest_sec in ("6.10.5.10", "6.10.5.11"):
    _add(_rest_sec, "Bind the REST service to the out-of-band management address",
         ["set system services rest address {REST_ADDRESS}"], params=["REST_ADDRESS"],
         warning="The REST API answers only on this address; a client that reaches the device on "
                 "another one loses access.")
# ── the remaining settings the benchmark names ────────────────────────────
# Each is a real configuration statement; where the control covers several
# objects, the operator names the one the finding lists and runs the fix again
# until the audit is clean.

_add("3.9", "Keep a single address on the loopback",
     ["delete interfaces lo0 unit 0 family inet address",
      "delete interfaces lo0 unit 0 family inet6 address",
      "set interfaces lo0 unit 0 family inet address {LOOPBACK_ADDR}/32"],
     params=["LOOPBACK_ADDR"],
     warning="Every other address on lo0 is removed, IPv6 included: a second address a protocol uses as a "
             "router ID, or an IPv6 loopback, stops working. The address given here is the one kept.")

_add("4.6.1", "Authenticate the BFD session",
     ["set {BFD_PATH} bfd-liveness-detection authentication key-chain {BFD_KEYCHAIN} "
      "algorithm {BFD_ALGORITHM}"],
     params=["BFD_PATH", "BFD_KEYCHAIN", "BFD_ALGORITHM"],
     warning="The key chain has to exist and hold a key of the algorithm chosen here; a session whose peer is "
             "not configured with the same key chain stops coming up. Run the fix once for each BFD session the "
             "finding names.")
_add("4.6.2", "Stop the BFD session from accepting an unauthenticated peer",
     ["delete {BFD_PATH} bfd-liveness-detection authentication loose-check"],
     params=["BFD_PATH"],
     warning="A peer that does not authenticate is no longer accepted, so the session goes down until the peer "
             "is configured with the same key chain. Run the fix once for each BFD session the finding names.")

_add("6.6.6", "Move a local account off a predefined login class",
     ["set system login class {LOGIN_CLASS} permissions view",
      "set system login user {LOGIN_USER} class {LOGIN_CLASS}"],
     params=["LOGIN_USER", "LOGIN_CLASS"],
     warning="The class named here is created, or narrowed, to the view permission, and the account is moved "
             "into it: what that account could do through superuser or operator it can no longer do. Run the "
             "fix once for each account the finding names.")
_add("6.6.7", "Give a remote account its own login class",
     ["set system login class {LOGIN_CLASS} permissions view",
      "set system login user {LOGIN_USER} class {LOGIN_CLASS}"],
     params=["LOGIN_USER", "LOGIN_CLASS"],
     warning="The class named here is created, or narrowed, to the view permission, and the account is moved "
             "into it. Run the fix once for each account the finding names.")
_add("6.6.13", "Take the SSH key out of a local account",
     ["delete system login user {LOGIN_USER} authentication ssh-rsa",
      "delete system login user {LOGIN_USER} authentication ssh-dsa",
      "delete system login user {LOGIN_USER} authentication ssh-ed25519"],
     params=["LOGIN_USER"],
     warning="The account can no longer log in with a key: make sure its password, or the external AAA server, "
             "still lets the operator in. Run the fix once for each account the finding names.")
_add("6.7.6", "Give an NTP server its own authentication key",
     ["set system ntp server {NTP_SERVER_1} key {NTP_KEY_ID}"],
     params=["NTP_SERVER_1", "NTP_KEY_ID"],
     warning="The key ID has to be one no other NTP server uses, and the key itself has to be configured and "
             "known to the server. Run the fix once for each server the finding names.")

_add("6.10.2.7", "Reach the web UI only on the out-of-band interface",
     ["delete system services web-management https interface",
      "set system services web-management https interface {MGMT_INTERFACE}"],
     params=["MGMT_INTERFACE"],
     warning="The web UI stops answering on every other interface, including the one an operator may be using "
             "right now.")
_add("6.10.5.6", "Offer only the Suite B ciphers on the REST API",
     ["set system services rest https cipher-list [ ecdhe-ecdsa-with-aes-128-gcm-sha256 "
      "ecdhe-ecdsa-with-aes-256-gcm-sha384 ecdhe-rsa-with-aes-128-gcm-sha256 "
      "ecdhe-rsa-with-aes-256-gcm-sha384 ]"],
     warning="A client that only speaks a cipher outside this list can no longer reach the REST API.")
_add("6.14", "Encrypt the configuration file",
     ["set system encrypt-configuration-files"],
     warning="The commit fails until the encryption key is set on the device: run 'request system "
             "set-encryption-key' in operational mode first. From then on the committed configuration is "
             "unreadable without that key, so record it where the site keeps its recovery secrets.")

# A release is not a setting: it is replaced by upgrading, not by a command.
NOT_A_SETTING = {
    "JUNOS-0.1": "the release the device runs: an upgrade, not a setting",
}

# ── 1 device lifecycle and 2 protect-RE ───────────────────────────────────
# These are not a setting on the device: a release choice, a physical control, a
# backup policy, or a firewall design that depends on which interfaces exist and
# what may reach the Routing Engine. Each is stated so the operator sees it.
TEMPLATES.manual("JUNOS-1.1", "Run a release on Juniper's Suggested Releases list and track SIRT advisories.")
TEMPLATES.manual("JUNOS-1.2", "Replace every device whose last software version is no longer supported.")
TEMPLATES.manual("JUNOS-1.3", "Restrict physical access to the chassis and its console port.")
TEMPLATES.manual("JUNOS-1.4", "set system archival configuration transfer-on-commit with an scp archive site.")
TEMPLATES.manual("JUNOS-1.5", "Store archives on an encrypted repository and transfer them over scp only.")
TEMPLATES.manual("JUNOS-1.6", "Install the maximum RAM the platform supports.")
TEMPLATES.manual("JUNOS-1.7", "Forward logs to the SIEM and alert on the events the policy names.")
TEMPLATES.manual("JUNOS-1.8", "Zeroise the storage before disposal: request system zeroize.")
TEMPLATES.manual("JUNOS-2.1", "Apply a protect-RE filter as filter input on every interface that reaches "
                             "the Routing Engine.")
TEMPLATES.manual("JUNOS-2.2", "Add explicit terms for SSH, NETCONF, SNMP and NTP to the protect-RE filter.")
TEMPLATES.manual("JUNOS-2.3", "Add policer rate limits to the management-service terms.")
TEMPLATES.manual("JUNOS-2.4", "Add a term for every protocol the Routing Engine must answer.")
TEMPLATES.manual("JUNOS-2.5", "Add policers for ICMP, TCP SYN and UDP floods.")
TEMPLATES.manual("JUNOS-2.6", "End every firewall filter with a deny term that logs.")
TEMPLATES.manual("JUNOS-2.7", "Add a term that drops RFC1918 and internal prefixes inbound on external links.")
