"""
Palo Alto PAN-OS remediation, one entry per control of the CIS Palo Alto
Networks Firewall 10 Benchmark v1.3.0 and the 11 edition's added control.

Every fix is written out as the exact `set` commands. None runs automatically: a
PAN-OS change is a commit that takes effect at once, and this product has no guard
that can roll a commit back yet. A wrong permitted-ip or management-zone change
cuts off the administrator.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

# Beyond the benchmark: the release gate this rule set adds.
TEMPLATES.manual("PANOS-0.1", "Upgrade to a supported PAN-OS release (10.x or newer).")

# 1.1 device setup
TEMPLATES.manual("PANOS-1.1.1.1", "set shared server-profiles <profile> server <server> address "
                                  "<syslog-host>; set shared log-settings syslog <setting> servers "
                                  "<profile>")
TEMPLATES.manual("PANOS-1.1.1.2", "set shared server-profiles <profile> server <server> address "
                                  "<trap-host> port 162; snmpv3 users <user> with V3 selected")
TEMPLATES.manual("PANOS-1.1.2", 'set deviceconfig system login-banner "Authorized access only. '
                                 'All activity is logged."')
TEMPLATES.manual("PANOS-1.1.3", "Device > Setup > Management > Logging and Reporting Settings: "
                                "enable Log on High DP Load.")

# 1.2 management surface
TEMPLATES.manual("PANOS-1.2.1", "set deviceconfig system permitted-ip <management prefix>")
TEMPLATES.manual("PANOS-1.2.2", "Add permitted-ip to every interface management profile that "
                                "offers SSH, HTTPS or SNMP.")
TEMPLATES.manual("PANOS-1.2.3", "set deviceconfig system service disable-http yes; "
                                "set deviceconfig system service disable-telnet yes")
TEMPLATES.manual("PANOS-1.2.4", "In every interface management profile: http no; telnet no.")
TEMPLATES.manual("PANOS-1.2.5", "Apply a valid, CA-signed certificate to the management interface.")

# 1.3 password complexity
TEMPLATES.manual("PANOS-1.3.1", "set mgt-config password-complexity with non-zero minimums")
TEMPLATES.manual("PANOS-1.3.2", "set mgt-config password-complexity minimum-length 12")
TEMPLATES.manual("PANOS-1.3.3", "set mgt-config password-complexity minimum-uppercase-letters 1")
TEMPLATES.manual("PANOS-1.3.4", "set mgt-config password-complexity minimum-lowercase-letters 1")
TEMPLATES.manual("PANOS-1.3.5", "set mgt-config password-complexity minimum-numeric-letters 1")
TEMPLATES.manual("PANOS-1.3.6", "set mgt-config password-complexity minimum-special-characters 1")
TEMPLATES.manual("PANOS-1.3.7", "set mgt-config password-complexity password-change-period 90")
TEMPLATES.manual("PANOS-1.3.8", "set mgt-config password-complexity "
                                "new-password-differs-by-characters 3")
TEMPLATES.manual("PANOS-1.3.9", "set mgt-config password-complexity password-reuse-limit 24")
TEMPLATES.manual("PANOS-1.3.10", "Remove password profiles weaker than the global complexity "
                                 "policy.")

# 1.4 authentication
TEMPLATES.manual("PANOS-1.4.1", "set deviceconfig system idle-timeout 10")
TEMPLATES.manual("PANOS-1.4.2", "In every authentication profile: lockout failed-attempts 5; "
                                "lockout-time 30.")

# 1.5 and 1.6 SNMP and services
TEMPLATES.manual("PANOS-1.5.1", "set deviceconfig system snmp-setting access-setting version "
                                "v3-users name <user>")
TEMPLATES.manual("PANOS-1.6.1", "set deviceconfig system update-server "
                                "verify-update-server-identity yes")
TEMPLATES.manual("PANOS-1.6.2", "Configure both a primary and a secondary NTP server address.")
TEMPLATES.manual("PANOS-1.6.3", "Apply a valid, CA-signed certificate to the GlobalProtect portal "
                                "and gateway.")
TEMPLATES.manual("PANOS-1.7.1", "On every IKEv2 gateway enable Post-Quantum Pre-Shared Key "
                                "protection.")

# 2 User-ID
TEMPLATES.manual("PANOS-2.1", "Confirm in the traffic logs that Source User is populated for "
                              "trusted sources.")
TEMPLATES.manual("PANOS-2.2", "Device > User Identification > User Mapping: clear Enable Probing.")
TEMPLATES.manual("PANOS-2.3", "Enable userid-service only on interface management profiles of "
                              "internal trusted zones.")
TEMPLATES.manual("PANOS-2.4", "Set Discovery to include for trusted networks and exclude for "
                              "untrusted ones.")
TEMPLATES.manual("PANOS-2.5", "Limit the User-ID service account to Event Log Readers and "
                              "Distributed COM Users.")
TEMPLATES.manual("PANOS-2.6", "Deny interactive logon to the User-ID service account through Group "
                              "Policy.")
TEMPLATES.manual("PANOS-2.7", "Remove the account from every VPN and wireless access group.")
TEMPLATES.manual("PANOS-2.8", "Add a deny rule for User-ID agent traffic into untrusted zones.")

# 3 high availability
TEMPLATES.manual("PANOS-3.1", "Configure high-availability with the peer address and enable it.")
TEMPLATES.manual("PANOS-3.2", "Configure link monitoring or path monitoring in the HA settings.")
TEMPLATES.manual("PANOS-3.3", "Set Passive Link State to auto and Preemptive as your failback "
                              "policy requires.")

# 4 dynamic updates
TEMPLATES.manual("PANOS-4.1", "set deviceconfig system update-schedule antivirus recurring hourly")
TEMPLATES.manual("PANOS-4.2", "set deviceconfig system update-schedule threats recurring daily")

# 5 WildFire
TEMPLATES.manual("PANOS-5.1", "Device > Setup > WildFire: keep the maximum file size for every "
                              "file type.")
TEMPLATES.manual("PANOS-5.2", "Attach a WildFire analysis profile to every allow rule.")
TEMPLATES.manual("PANOS-5.3", "Device > Setup > Content-ID: enable Allow forwarding of decrypted "
                              "content.")
TEMPLATES.manual("PANOS-5.4", "Device > Setup > WildFire > Session Information Settings: enable "
                              "every option.")
TEMPLATES.manual("PANOS-5.5", "Configure the WildFire log type to generate alerts.")
TEMPLATES.manual("PANOS-5.6", "set deviceconfig system update-schedule wildfire recurring real-time")
TEMPLATES.manual("PANOS-5.7", "Choose the WildFire cloud region that matches your data-residency "
                              "requirement.")
TEMPLATES.manual("PANOS-5.8", "Objects > Security Profiles > Wildfire: enable Cloud Inline Analysis.")

# 6 security profiles
TEMPLATES.manual("PANOS-6.1", "Set the action of every decoder except imap and pop3 to reset-both.")
TEMPLATES.manual("PANOS-6.2", "Attach the antivirus profile to every rule that allows file "
                              "transfer.")
TEMPLATES.manual("PANOS-6.3", "Set the action for critical and high spyware to block or reset-both.")
TEMPLATES.manual("PANOS-6.4", "Use the sinkhole action (or DNS policies) for critical and high "
                              "spyware.")
TEMPLATES.manual("PANOS-6.5", "Attach the anti-spyware profile to every Internet-bound allow rule.")
TEMPLATES.manual("PANOS-6.6", "Set the action for critical and high vulnerabilities to block or "
                              "reset-both.")
TEMPLATES.manual("PANOS-6.7", "Attach the vulnerability protection profile to every Internet-bound "
                              "allow rule.")
TEMPLATES.manual("PANOS-6.8", "Device > Setup > Content-ID: select the PAN-DB URL filtering "
                              "database.")
TEMPLATES.manual("PANOS-6.9", "Set block or override on the URL categories your policy forbids.")
TEMPLATES.manual("PANOS-6.10", "Enable logging for every URL category in the URL filtering profile.")
TEMPLATES.manual("PANOS-6.11", "Enable user-agent, referer and X-Forwarded-For header logging in "
                               "every URL filtering profile.")
TEMPLATES.manual("PANOS-6.12", "Attach the URL filtering profile to every Internet-bound allow "
                               "rule.")
TEMPLATES.manual("PANOS-6.13", "Configure an alert threshold in every data filtering profile.")
TEMPLATES.manual("PANOS-6.14", "Attach the data filtering profile to every Internet-bound allow "
                               "rule.")
TEMPLATES.manual("PANOS-6.15", "set network profiles zone-protection-profile <name> flood tcp-syn "
                               "action syn-cookies")
TEMPLATES.manual("PANOS-6.16", "Tune ICMP, UDP and other-IP flood protection in every zone "
                               "protection profile.")
TEMPLATES.manual("PANOS-6.17", "Enable scan and host-sweep reconnaissance protection in every zone "
                               "protection profile.")
TEMPLATES.manual("PANOS-6.18", "Enable the discard options for spoofed and malformed packets.")
TEMPLATES.manual("PANOS-6.19", "Set credential enforcement to block or continue.")
TEMPLATES.manual("PANOS-6.20", "Set the WildFire Inline ML action to reset-both on every decoder.")
TEMPLATES.manual("PANOS-6.21", "Enable WildFire Inline ML for every file type.")
TEMPLATES.manual("PANOS-6.22", "Enable Inline Cloud Analysis in every vulnerability protection "
                               "profile.")
TEMPLATES.manual("PANOS-6.23", "Enable Cloud Inline Categorization in every URL filtering profile.")
TEMPLATES.manual("PANOS-6.24", "Enable Inline Cloud Analysis in every anti-spyware profile.")
TEMPLATES.manual("PANOS-6.25", "Configure DNS policies on every anti-spyware profile where the DNS "
                               "Security license is held.")

# 7 security policy
TEMPLATES.manual("PANOS-7.1", "Set the application on every allow rule instead of any.")
TEMPLATES.manual("PANOS-7.2", "Replace service any with the services the application needs.")
TEMPLATES.manual("PANOS-7.3", "Add a deny rule for the trusted threat-intelligence feeds.")
TEMPLATES.manual("PANOS-7.4", "Enable logging at session end on the interzone and intrazone "
                              "default rules.")

# 8 decryption
TEMPLATES.manual("PANOS-8.1", "Add a forward-proxy decryption rule for Internet-bound traffic.")
TEMPLATES.manual("PANOS-8.2", "Add inbound-inspection decryption rules for servers that terminate "
                              "TLS.")
TEMPLATES.manual("PANOS-8.3", "Import the internal CA and trust it on every client that must "
                              "accept the decrypted sessions.")
