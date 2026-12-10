"""
Palo Alto PAN-OS remediation, one entry per control of the CIS PAN-OS
Benchmark.

A fix is a ``set`` block that ends in ``commit``. The run is wrapped in a
configuration snapshot the firewall keeps itself: ``save config to`` before the
change and ``load config from`` if the run fails.

Some controls are about an object the firewall holds several of - an interface
management profile, an authentication profile, a security profile, a rule. The
benchmark says what the object must contain; which object is the operator's
decision, so those fixes take the object's name as a required parameter and are
run once per object. Verification re-runs the audit, so a control that still has
an object left to fix keeps reporting FAIL until the last one is done: the run
never claims more than the configuration now shows.

What stays manual is what a ``set`` line cannot express: the release (0.1), a
review of something the configuration does not hold (2.2, 3.2, 6.4, 6.13,
6.17, 6.18, 6.21), and a rule that has to be designed rather than turned on
(8.1).
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_PREFIX = r"[0-9./]{1,18}"
# An object name the firewall already holds. A space would split the CLI
# arguments, so the allowlist refuses one.
_OBJECT = r"[A-Za-z0-9._-]{1,63}"
_IP = r"[0-9A-Fa-f:.]{3,45}"

TEMPLATES.param(ParamMeta(
    name="CONFIRM", input_type="select", label="Confirm the change",
    description="This change has side effects described in the check's warning. Choose 'yes' to apply it.",
    required=True, options=["yes"]))
TEMPLATES.param(ParamMeta(
    name="BANNER", input_type="text", label="Login banner",
    description="Warning shown on the management login page.",
    default="Authorized access only. All activity is logged.",
    validation=r"[A-Za-z0-9 .,:()/!-]{10,200}"))
TEMPLATES.param(ParamMeta(
    name="MGMT_PREFIX", input_type="text", label="Permitted management prefix",
    description="The only network allowed to reach the management interface.",
    placeholder="10.10.0.0/24", validation=_PREFIX))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER_1", input_type="text", label="Primary NTP server",
    description="Address of the primary NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="NTP_SERVER_2", input_type="text", label="Secondary NTP server",
    description="Address of the secondary NTP server.", validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="ZONE_PROFILE", input_type="text", label="Zone protection profile",
    description="The profile that gets the flood actions.",
    default="PROTECT", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="MGMT_PROFILE", input_type="text", label="Interface management profile",
    description="The interface management profile this run fixes. Run the fix again for each "
                "profile the firewall has.",
    placeholder="MGMT-PROFILE", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="PASSWORD_PROFILE", input_type="text", label="Password profile to remove",
    description="The password profile that relaxes the global policy. Accounts that use it "
                "fall back to the global policy.",
    placeholder="OLD-PROFILE", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="AUTH_PROFILE", input_type="text", label="Authentication profile",
    description="The authentication profile that gets the lockout. Run the fix again for each "
                "profile the firewall has.",
    placeholder="LDAP-PROFILE", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="FAILED_ATTEMPTS", input_type="number", label="Failed attempts before lockout",
    description="How many failed logins lock the account.", default="5",
    min_value=1, max_value=10))
TEMPLATES.param(ParamMeta(
    name="LOCKOUT_MINUTES", input_type="number", label="Lockout time (minutes)",
    description="How long the account stays locked after the last failed attempt.",
    default="30", min_value=1, max_value=1440))
TEMPLATES.param(ParamMeta(
    name="HA_PEER", input_type="text", label="High-availability peer address",
    description="Address of the other firewall in the pair, on the HA control link.",
    placeholder="10.0.0.2", validation=_IP))
TEMPLATES.param(ParamMeta(
    name="SNMP_USER", input_type="text", label="SNMPv3 user",
    description="The SNMPv3 user the monitoring system polls with. It must already exist on "
                "the firewall.",
    placeholder="monitor", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="SYSLOG_SERVER", input_type="text", label="Syslog server address",
    description="Where the firewall sends its logs.", placeholder="10.0.0.20",
    validation=_HOST))
TEMPLATES.param(ParamMeta(
    name="VIRUS_PROFILE", input_type="text", label="Antivirus profile",
    description="The antivirus profile attached to the rules that carry files.",
    placeholder="strict", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="SPYWARE_PROFILE", input_type="text", label="Anti-spyware profile",
    description="The anti-spyware profile attached to the Internet-bound rules.",
    placeholder="strict", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="VULN_PROFILE", input_type="text", label="Vulnerability protection profile",
    description="The vulnerability protection profile attached to the Internet-bound rules.",
    placeholder="strict", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="URL_PROFILE", input_type="text", label="URL filtering profile",
    description="The URL filtering profile attached to the Internet-bound rules.",
    placeholder="strict", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="RULE_NAME", input_type="text", label="Security rule",
    description="The rule this run fixes. Run the fix again for each rule the audit names.",
    placeholder="allow-web", validation=_OBJECT))
TEMPLATES.param(ParamMeta(
    name="APPLICATION", input_type="text", label="Application the rule allows",
    description="The application this rule exists for. The rule stops allowing 'any'.",
    placeholder="web-browsing", validation=_OBJECT))


def _add(sec, description, lines, params=(), warning=None, confirm=False):
    block = "\n".join(list(lines) + ["commit"])
    TEMPLATES.add(HardeningTemplate(
        check_id=f"PANOS-{sec}", description=description, statements=[block],
        parameters=(["CONFIRM"] if confirm else []) + list(params),
        warning=warning, verify_by_reaudit=True))


# ── 1.1 management plane ──────────────────────────────────────────────────
_add("1.1.1.1", "Send the firewall's logs to a syslog server",
     ["set shared server-profile syslog CIS-SYSLOG server SYSLOG-1 address {SYSLOG_SERVER}",
      "set shared server-profile syslog CIS-SYSLOG server SYSLOG-1 transport UDP",
      "set shared server-profile syslog CIS-SYSLOG server SYSLOG-1 port 514",
      "set shared server-profile syslog CIS-SYSLOG server SYSLOG-1 format BSD",
      "set shared log-settings syslog CIS-SYSLOG server SYSLOG-1",
      "set rulebase default-security-rules interzone-default log-setting CIS-SYSLOG",
      "set rulebase default-security-rules intrazone-default log-setting CIS-SYSLOG"],
     params=["SYSLOG_SERVER"],
     warning="A rule that already carries a log setting keeps it. The new setting forwards the "
             "traffic no rule matches, which is what the default rules carry.")
_add("1.1.2", "Show a login banner", ["set deviceconfig system login-banner \"{BANNER}\""],
     params=["BANNER"])
_add("1.2.1", "Limit management to the permitted network",
     ["set deviceconfig system permitted-ip {MGMT_PREFIX}"], params=["MGMT_PREFIX"],
     warning="A prefix that does not include this session's source ends it.")
_add("1.2.2", "Limit an interface management profile to the permitted network",
     ["set network profiles interface-management-profile {MGMT_PROFILE} permitted-ip {MGMT_PREFIX}"],
     params=["MGMT_PROFILE", "MGMT_PREFIX"],
     warning="A prefix that does not include the source of the session you administer the firewall "
             "from ends that session on this interface.")
_add("1.2.3", "Disable HTTP and Telnet on the management interface",
     ["set deviceconfig system service disable-http yes",
      "set deviceconfig system service disable-telnet yes"])
_add("1.2.4", "Disable HTTP and Telnet in an interface management profile",
     ["set network profiles interface-management-profile {MGMT_PROFILE} http no",
      "set network profiles interface-management-profile {MGMT_PROFILE} telnet no"],
     params=["MGMT_PROFILE"],
     warning="An administrator who reaches this interface over HTTP or Telnet loses that access.")

# ── 1.3 password policy ───────────────────────────────────────────────────
_add("1.3.1", "Enable password complexity",
     ["set mgt-config password-complexity minimum-length 12",
      "set mgt-config password-complexity minimum-uppercase-letters 1",
      "set mgt-config password-complexity minimum-lowercase-letters 1",
      "set mgt-config password-complexity minimum-numeric-letters 1",
      "set mgt-config password-complexity minimum-special-characters 1"])
_add("1.3.2", "Require twelve-character passwords",
     ["set mgt-config password-complexity minimum-length 12"])
_add("1.3.3", "Require an uppercase letter",
     ["set mgt-config password-complexity minimum-uppercase-letters 1"])
_add("1.3.4", "Require a lowercase letter",
     ["set mgt-config password-complexity minimum-lowercase-letters 1"])
_add("1.3.5", "Require a numeric character",
     ["set mgt-config password-complexity minimum-numeric-letters 1"])
_add("1.3.6", "Require a special character",
     ["set mgt-config password-complexity minimum-special-characters 1"])
_add("1.3.8", "Require three new characters",
     ["set mgt-config password-complexity new-password-differs-by-characters 3"])
_add("1.3.9", "Prevent reuse of the last 24 passwords",
     ["set mgt-config password-complexity password-reuse-limit 24"])
_add("1.3.10", "Remove a password profile that relaxes the global policy",
     ["delete mgt-config password-profile {PASSWORD_PROFILE}"], params=["PASSWORD_PROFILE"],
     warning="Every administrator whose account uses this profile falls back to the global "
             "complexity policy, so a weaker password may have to be changed at the next login.")

# ── 1.4 session ───────────────────────────────────────────────────────────
_add("1.4.1", "Time out idle management sessions",
     ["set deviceconfig system idle-timeout 10"])
_add("1.4.2", "Lock an account out after repeated failed logins",
     ["set shared authentication-profile {AUTH_PROFILE} lockout failed-attempts {FAILED_ATTEMPTS}",
      "set shared authentication-profile {AUTH_PROFILE} lockout lockout-time {LOCKOUT_MINUTES}"],
     params=["AUTH_PROFILE", "FAILED_ATTEMPTS", "LOCKOUT_MINUTES"])

# ── 1.5/1.6 management services ───────────────────────────────────────────
_add("1.5.1", "Allow only SNMPv3 polling",
     ["set deviceconfig system snmp-setting access-setting version v3-users name {SNMP_USER}"],
     params=["SNMP_USER"],
     warning="Only SNMPv3 users can poll the firewall after this. The user has to exist first, "
             "or the monitoring that polls it stops.")
_add("1.6.1", "Verify the update server identity",
     ["set deviceconfig system update-server verify-update-server-identity yes"])
_add("1.6.2", "Use a primary and a secondary NTP server",
     ["set deviceconfig system ntp-servers primary-ntp-server ntp-server-address "
      "{NTP_SERVER_1}",
      "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address "
      "{NTP_SERVER_2}"], params=["NTP_SERVER_1", "NTP_SERVER_2"])

# ── 3 high availability ───────────────────────────────────────────────────
_add("3.1", "Configure the high-availability peer",
     ["set deviceconfig high-availability enabled yes",
      "set deviceconfig high-availability peer-ip {HA_PEER}"],
     params=["HA_PEER"], confirm=True,
     warning="Only on a firewall that is cabled as one half of an HA pair. Enabling high "
             "availability on a standalone firewall takes it out of service.")

# ── 4. update schedule ────────────────────────────────────────────────────
_add("4.1", "Update antivirus signatures hourly",
     ["set deviceconfig system update-schedule antivirus recurring hourly"])
_add("4.2", "Update applications and threats daily",
     ["set deviceconfig system update-schedule threats recurring daily"])
_add("5.3", "Forward decrypted content to WildFire",
     ["set deviceconfig system content-id allow-forward-decrypted-content yes"],
     warning="Decrypted payloads of the sessions the decryption policy covers are sent to "
             "WildFire for analysis.")
_add("5.6", "Update WildFire signatures in real time",
     ["set deviceconfig system update-schedule wildfire recurring real-time"])

# ── 6 security profiles ───────────────────────────────────────────────────
_add("6.1", "Reset both directions on every antivirus decoder",
     [f"set shared profiles virus {{VIRUS_PROFILE}} decoders {decoder} action reset-both"
      for decoder in ("ftp", "http", "http2", "smtp", "smb")],
     params=["VIRUS_PROFILE"],
     warning="reset-both drops the session in both directions when a file matches a signature; "
             "the user sees a connection reset rather than the file.")
_add("6.3", "Block critical and high spyware",
     ["set shared profiles spyware {SPYWARE_PROFILE} rules CIS-CRITICAL severity critical",
      "set shared profiles spyware {SPYWARE_PROFILE} rules CIS-CRITICAL action block",
      "set shared profiles spyware {SPYWARE_PROFILE} rules CIS-HIGH severity high",
      "set shared profiles spyware {SPYWARE_PROFILE} rules CIS-HIGH action block"],
     params=["SPYWARE_PROFILE"])
_add("6.6", "Block critical and high vulnerability attacks",
     ["set shared profiles vulnerability {VULN_PROFILE} rules CIS-CRITICAL severity critical",
      "set shared profiles vulnerability {VULN_PROFILE} rules CIS-CRITICAL action block",
      "set shared profiles vulnerability {VULN_PROFILE} rules CIS-HIGH severity high",
      "set shared profiles vulnerability {VULN_PROFILE} rules CIS-HIGH action block"],
     params=["VULN_PROFILE"])
_add("6.9", "Block the URL categories the policy forbids",
     [f"set shared profiles url-filtering {{URL_PROFILE}} {category} action block"
      for category in ("malware", "phishing", "command-and-control", "hacking",
                       "proxy-avoidance-and-anonymizers")],
     params=["URL_PROFILE"],
     warning="These five categories are blocked for every user the profile applies to, whatever "
             "the profile said about them before.")
_add("6.11", "Log the user agent, referer and forwarded-for headers",
     [f"set shared profiles url-filtering {{URL_PROFILE}} http-header-logging {header} yes"
      for header in ("user-agent", "referer", "x-forwarded-for")],
     params=["URL_PROFILE"])
_add("6.15", "Answer a SYN flood with SYN cookies",
     ["set network profiles zone-protection-profile {ZONE_PROFILE} flood tcp-syn action "
      "syn-cookies"], params=["ZONE_PROFILE"])
_add("6.16", "Enable ICMP, UDP and other-IP flood protection",
     [f"set network profiles zone-protection-profile {{ZONE_PROFILE}} flood {kind} enable yes"
      for kind in ("icmp", "udp", "other-ip")],
     params=["ZONE_PROFILE"])
_add("6.19", "Submit credentials for inspection instead of passing them through",
     ["set shared profiles url-filtering {URL_PROFILE} credential-enforcement mode block"],
     params=["URL_PROFILE"],
     warning="A login that posts credentials to a category the profile blocks is stopped, so a "
             "user who typed the right password sees the block page instead of the site.")
_add("6.22", "Enable Inline Cloud Analysis on vulnerability protection",
     ["set shared profiles vulnerability {VULN_PROFILE} cloud-inline-analysis yes"],
     params=["VULN_PROFILE"])
_add("6.23", "Enable Cloud Inline Categorization on URL filtering",
     ["set shared profiles url-filtering {URL_PROFILE} cloud-inline-categorization yes"],
     params=["URL_PROFILE"])
_add("6.24", "Enable Inline Cloud Analysis on anti-spyware",
     ["set shared profiles spyware {SPYWARE_PROFILE} cloud-inline-analysis yes"],
     params=["SPYWARE_PROFILE"])

# ── 7 security policy ─────────────────────────────────────────────────────
_add("7.1", "Name the application a rule allows",
     ["set rulebase security rules {RULE_NAME} application {APPLICATION}"],
     params=["RULE_NAME", "APPLICATION"],
     warning="The rule allows only this application from now on. Traffic the firewall does not "
             "identify as it is dropped by this rule.")
_add("7.2", "Replace the 'any' service with the application's own ports",
     ["set rulebase security rules {RULE_NAME} service application-default"],
     params=["RULE_NAME"],
     warning="This is only valid once the rule names its applications: with application 'any' "
             "the firewall rejects application-default. Traffic on ports the application does "
             "not use is dropped.")

# ── beyond a command ──────────────────────────────────────────────────────
TEMPLATES.manual("PANOS-0.1", "Upgrade to a supported PAN-OS release (10.x or newer). The "
                              "configuration cannot change the release the firewall runs.")
TEMPLATES.manual("PANOS-1.1.1.2", "Configure an SNMP trap server profile with version V3 and the "
                                  "user the traps authenticate as.")
TEMPLATES.manual("PANOS-1.1.3", "Enable Log on High DP Load in the logging settings.")
TEMPLATES.manual("PANOS-1.2.5", "Apply a CA-signed certificate to the management interface.")
TEMPLATES.manual("PANOS-1.3.7", "Set the required password change period to 90 days or less.")
TEMPLATES.manual("PANOS-1.6.3", "Apply a valid certificate to the GlobalProtect portal and gateway.")
TEMPLATES.manual("PANOS-1.7.1", "Enable Post-Quantum pre-shared key protection on IKEv2 gateways.")
TEMPLATES.manual("PANOS-2.1", "Confirm Source User is populated in the traffic logs.")
TEMPLATES.manual("PANOS-2.2", "Disable WMI probing in User Mapping.")
TEMPLATES.manual("PANOS-2.3", "Enable User-ID only on internal trusted interface profiles.")
TEMPLATES.manual("PANOS-2.4", "Set Include/Exclude Networks for User-ID discovery.")
TEMPLATES.manual("PANOS-2.5", "Limit the User-ID service account to Event Log Readers and "
                              "Distributed COM Users.")
TEMPLATES.manual("PANOS-2.6", "Deny interactive logon to the User-ID service account.")
TEMPLATES.manual("PANOS-2.7", "Remove the User-ID account from VPN and wireless groups.")
TEMPLATES.manual("PANOS-2.8", "Deny User-ID agent traffic into untrusted zones.")
TEMPLATES.manual("PANOS-3.2", "Enable link monitoring or path monitoring in the HA settings, "
                              "with the link group or path group the pair fails over on.")
TEMPLATES.manual("PANOS-3.3", "Set passive link state and preemption for the failback policy.")
TEMPLATES.manual("PANOS-5.1", "Maximise the WildFire upload file size for every file type.")
TEMPLATES.manual("PANOS-5.2", "Attach a WildFire analysis profile to every allow rule.")
TEMPLATES.manual("PANOS-5.4", "Enable every WildFire session information setting.")
TEMPLATES.manual("PANOS-5.5", "Enable alerts for malicious files detected by WildFire.")
TEMPLATES.manual("PANOS-5.7", "Choose the WildFire cloud region that matches the data-residency "
                              "requirement.")
TEMPLATES.manual("PANOS-5.8", "Enable Cloud Inline Analysis on WildFire profiles.")
TEMPLATES.manual("PANOS-6.2", "Attach the antivirus profile to every rule that allows file "
                              "transfer.")
TEMPLATES.manual("PANOS-6.4", "Configure DNS sinkholing for critical and high spyware.")
TEMPLATES.manual("PANOS-6.5", "Attach the anti-spyware profile to every Internet-bound rule.")
TEMPLATES.manual("PANOS-6.7", "Attach the vulnerability protection profile to every "
                              "Internet-bound rule.")
TEMPLATES.manual("PANOS-6.8", "Select the PAN-DB URL filtering database.")
TEMPLATES.manual("PANOS-6.10", "Enable logging for every URL category.")
TEMPLATES.manual("PANOS-6.12", "Attach the URL filtering profile to every Internet-bound rule.")
TEMPLATES.manual("PANOS-6.13", "Configure a data filtering rule with the credit-card and "
                               "social-security patterns and an alert threshold.")
TEMPLATES.manual("PANOS-6.14", "Attach the data filtering profile to every Internet-bound rule.")
TEMPLATES.manual("PANOS-6.17", "Enable scan and host-sweep reconnaissance protection.")
TEMPLATES.manual("PANOS-6.18", "Discard spoofed and malformed packets in every zone profile.")
TEMPLATES.manual("PANOS-6.20", "Set the WildFire Inline ML action to reset-both.")
TEMPLATES.manual("PANOS-6.21", "Enable WildFire Inline ML for every file type.")
TEMPLATES.manual("PANOS-6.25", "Configure DNS policies where the DNS Security license is held.")
TEMPLATES.manual("PANOS-7.3", "Deny traffic to and from trusted threat-intelligence feeds.")
TEMPLATES.manual("PANOS-7.4", "Enable session-end logging on the default security rules.")
TEMPLATES.manual("PANOS-8.1", "Add a forward-proxy decryption rule for Internet-bound traffic.")
TEMPLATES.manual("PANOS-8.2", "Add inbound-inspection rules for servers that terminate TLS.")
TEMPLATES.manual("PANOS-8.3", "Import and trust the internal CA on every decrypting client.")

# The scored controls a `set` block cannot decide, and why. Each one is a
# decision the operator makes with information the firewall's configuration does
# not hold: an object that has to be designed, a credential, or a path this
# module cannot read back and therefore cannot verify a write to.
NOT_A_SETTING = frozenset({
    "PANOS-0.1",      # the release the firewall runs: an upgrade, not a setting
    "PANOS-1.1.1.2",  # the SNMPv3 user and its auth/priv passwords the traps use
    "PANOS-2.2",      # User-ID probing: the write is not readable back, so it could not be verified
    "PANOS-3.2",      # the link group or path group the pair fails over on
    "PANOS-6.4",      # DNS sinkhole: the sinkhole address and the DNS policy behind it
    "PANOS-6.13",     # a data filtering rule with the credit-card and SSN patterns
    "PANOS-6.17",     # reconnaissance thresholds that depend on the zone's traffic
    "PANOS-6.18",     # which malformed and spoofed packets this network actually sees
    "PANOS-6.21",     # Inline ML: the model and the file types it is enabled for
    "PANOS-8.1",      # a forward-proxy decryption rule: a rule to design, not a switch
})
