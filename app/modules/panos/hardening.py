"""
Palo Alto PAN-OS remediation, one entry per control of the CIS PAN-OS
Benchmark.

A fix is a ``set`` block that ends in ``commit``. The run is wrapped in a
configuration snapshot the firewall keeps itself: ``save config to`` before the
change and ``load config from`` if the run fails.

Most PAN-OS controls are profile or policy design (which security profile is
attached to which rule, WildFire settings, decryption rules, User-ID): those
stay manual because the benchmark itself describes them as a design review,
not a single setting.
"""

from app.modules.benchmark.templates import HardeningTemplate, ParamMeta, TemplateSet

TEMPLATES = TemplateSet()

_HOST = r"[A-Za-z0-9.:\[\]-]{1,253}"
_PREFIX = r"[0-9./]{1,18}"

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
    description="The profile that gets the SYN-cookie flood action.",
    default="PROTECT", validation=r"[A-Za-z0-9_-]{1,64}"))


def _add(sec, description, lines, params=(), warning=None):
    block = "\n".join(list(lines) + ["commit"])
    TEMPLATES.add(HardeningTemplate(
        check_id=f"PANOS-{sec}", description=description, statements=[block],
        parameters=list(params), warning=warning, verify_by_reaudit=True))


# ── 1.1 management plane ──────────────────────────────────────────────────
_add("1.1.2", "Show a login banner", ["set deviceconfig system login-banner \"{BANNER}\""],
     params=["BANNER"])
_add("1.2.1", "Limit management to the permitted network",
     ["set deviceconfig system permitted-ip {MGMT_PREFIX}"], params=["MGMT_PREFIX"],
     warning="A prefix that does not include this session's source ends it.")
_add("1.2.3", "Disable HTTP and Telnet on the management interface",
     ["set deviceconfig system service disable-http yes",
      "set deviceconfig system service disable-telnet yes"])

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

# ── 1.4 session ───────────────────────────────────────────────────────────
_add("1.4.1", "Time out idle management sessions",
     ["set deviceconfig system idle-timeout 10"])

# ── 1.5/1.6 management services ───────────────────────────────────────────
_add("1.6.1", "Verify the update server identity",
     ["set deviceconfig system update-server verify-update-server-identity yes"])
_add("1.6.2", "Use a primary and a secondary NTP server",
     ["set deviceconfig system ntp-servers primary-ntp-server ntp-server-address "
      "{NTP_SERVER_1}",
      "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address "
      "{NTP_SERVER_2}"], params=["NTP_SERVER_1", "NTP_SERVER_2"])

# ── 4. update schedule ────────────────────────────────────────────────────
_add("4.1", "Update antivirus signatures hourly",
     ["set deviceconfig system update-schedule antivirus recurring hourly"])
_add("4.2", "Update applications and threats daily",
     ["set deviceconfig system update-schedule threats recurring daily"])
_add("5.6", "Update WildFire signatures in real time",
     ["set deviceconfig system update-schedule wildfire recurring real-time"])

# ── 6. zone protection ────────────────────────────────────────────────────
_add("6.15", "Answer a SYN flood with SYN cookies",
     ["set network profiles zone-protection-profile {ZONE_PROFILE} flood tcp-syn action "
      "syn-cookies"], params=["ZONE_PROFILE"])

# ── beyond a command ──────────────────────────────────────────────────────
TEMPLATES.manual("PANOS-0.1", "Upgrade to a supported PAN-OS release (10.x or newer).")
TEMPLATES.manual("PANOS-1.1.1.1", "Configure a syslog server profile and a log setting that "
                                  "forwards to it.")
TEMPLATES.manual("PANOS-1.1.1.2", "Configure an SNMP trap server profile with version V3.")
TEMPLATES.manual("PANOS-1.1.3", "Enable Log on High DP Load in the logging settings.")
TEMPLATES.manual("PANOS-1.2.2", "Add permitted-ip to every interface management profile.")
TEMPLATES.manual("PANOS-1.2.4", "Disable HTTP and Telnet in every interface management profile.")
TEMPLATES.manual("PANOS-1.2.5", "Apply a CA-signed certificate to the management interface.")
TEMPLATES.manual("PANOS-1.3.7", "Set the required password change period to 90 days or less.")
TEMPLATES.manual("PANOS-1.3.10", "Remove password profiles weaker than the global policy.")
TEMPLATES.manual("PANOS-1.4.2", "Set lockout failed-attempts and lockout-time in every "
                                "authentication profile.")
TEMPLATES.manual("PANOS-1.5.1", "Select V3 users for SNMP polling.")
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
TEMPLATES.manual("PANOS-3.1", "Configure a fully synchronised high-availability peer.")
TEMPLATES.manual("PANOS-3.2", "Enable link or path monitoring in the HA settings.")
TEMPLATES.manual("PANOS-3.3", "Set passive link state and preemption for the failback policy.")
TEMPLATES.manual("PANOS-5.1", "Maximise the WildFire upload file size for every file type.")
TEMPLATES.manual("PANOS-5.2", "Attach a WildFire analysis profile to every allow rule.")
TEMPLATES.manual("PANOS-5.3", "Allow forwarding of decrypted content to WildFire.")
TEMPLATES.manual("PANOS-5.4", "Enable every WildFire session information setting.")
TEMPLATES.manual("PANOS-5.5", "Enable alerts for malicious files detected by WildFire.")
TEMPLATES.manual("PANOS-5.7", "Choose the WildFire cloud region that matches the data-residency "
                              "requirement.")
TEMPLATES.manual("PANOS-5.8", "Enable Cloud Inline Analysis on WildFire profiles.")
TEMPLATES.manual("PANOS-6.1", "Set every antivirus decoder except imap and pop3 to reset-both.")
TEMPLATES.manual("PANOS-6.2", "Attach the antivirus profile to every rule that allows file "
                              "transfer.")
TEMPLATES.manual("PANOS-6.3", "Block or reset critical and high spyware.")
TEMPLATES.manual("PANOS-6.4", "Configure DNS sinkholing for critical and high spyware.")
TEMPLATES.manual("PANOS-6.5", "Attach the anti-spyware profile to every Internet-bound rule.")
TEMPLATES.manual("PANOS-6.6", "Block critical and high vulnerability attacks.")
TEMPLATES.manual("PANOS-6.7", "Attach the vulnerability protection profile to every "
                              "Internet-bound rule.")
TEMPLATES.manual("PANOS-6.8", "Select the PAN-DB URL filtering database.")
TEMPLATES.manual("PANOS-6.9", "Block or override the URL categories the policy forbids.")
TEMPLATES.manual("PANOS-6.10", "Enable logging for every URL category.")
TEMPLATES.manual("PANOS-6.11", "Enable HTTP header logging in every URL filtering profile.")
TEMPLATES.manual("PANOS-6.12", "Attach the URL filtering profile to every Internet-bound rule.")
TEMPLATES.manual("PANOS-6.13", "Configure an alert threshold in every data filtering profile.")
TEMPLATES.manual("PANOS-6.14", "Attach the data filtering profile to every Internet-bound rule.")
TEMPLATES.manual("PANOS-6.16", "Tune ICMP, UDP and other-IP flood protection.")
TEMPLATES.manual("PANOS-6.17", "Enable scan and host-sweep reconnaissance protection.")
TEMPLATES.manual("PANOS-6.18", "Discard spoofed and malformed packets in every zone profile.")
TEMPLATES.manual("PANOS-6.19", "Set credential enforcement to block or continue.")
TEMPLATES.manual("PANOS-6.20", "Set the WildFire Inline ML action to reset-both.")
TEMPLATES.manual("PANOS-6.21", "Enable WildFire Inline ML for every file type.")
TEMPLATES.manual("PANOS-6.22", "Enable Inline Cloud Analysis in vulnerability protection profiles.")
TEMPLATES.manual("PANOS-6.23", "Enable Cloud Inline Categorization in URL filtering profiles.")
TEMPLATES.manual("PANOS-6.24", "Enable Inline Cloud Analysis in anti-spyware profiles.")
TEMPLATES.manual("PANOS-6.25", "Configure DNS policies where the DNS Security license is held.")
TEMPLATES.manual("PANOS-7.1", "Set the application on every allow rule instead of any.")
TEMPLATES.manual("PANOS-7.2", "Replace service any with the services the application needs.")
TEMPLATES.manual("PANOS-7.3", "Deny traffic to and from trusted threat-intelligence feeds.")
TEMPLATES.manual("PANOS-7.4", "Enable session-end logging on the default security rules.")
TEMPLATES.manual("PANOS-8.1", "Add a forward-proxy decryption rule for Internet-bound traffic.")
TEMPLATES.manual("PANOS-8.2", "Add inbound-inspection rules for servers that terminate TLS.")
TEMPLATES.manual("PANOS-8.3", "Import and trust the internal CA on every decrypting client.")
