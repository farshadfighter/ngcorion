"""
Microsoft SharePoint Server remediation, one entry per control of both carried
editions.

Every fix is written out as the exact Central Administration path or
SharePoint management shell command. None runs automatically: this product has
no guard that can roll a farm change back, and a wrong web-application or
authentication-provider setting takes every site down for the whole farm.
"""

from app.modules.benchmark.templates import TemplateSet

TEMPLATES = TemplateSet()

# 1 Central Administration and IIS ────────────────────────────────────────
TEMPLATES.manual("SP-2016-1.1", "On SharePointEmailws.asmx in "
                                 "%CommonProgramFiles%\\Microsoft Shared\\Web Server Extensions\\16\\ISAPI "
                                 "leave Modify to WSS_RESTRICTED_WPG only.")
TEMPLATES.manual("SP-2019-1.1", "On SharePointEmailws.asmx in "
                                 "%CommonProgramFiles%\\Microsoft Shared\\Web Server Extensions\\16\\ISAPI "
                                 "leave Modify to WSS_RESTRICTED_WPG only.")
for _ed in ("2016", "2019"):
    TEMPLATES.manual(f"SP-{_ed}-1.2", "IIS Manager > SharePoint Central Administration v4 > Bindings: "
                                      "bind HTTPS with a valid certificate.")
    TEMPLATES.manual(f"SP-{_ed}-1.3", "IIS Manager > Central Administration > IP Address and Domain "
                                      "Restrictions: allow only the administration networks.")
    TEMPLATES.manual(f"SP-{_ed}-1.4", "IIS Manager > each SharePoint site > Authentication: enable "
                                      "Windows Authentication and set providers to Negotiate.")

# 2 Accounts, SQL and farm configuration ──────────────────────────────────
for _ed in ("2016", "2019"):
    TEMPLATES.manual(f"SP-{_ed}-2.1", "Central Administration > Security > Define blocked file types: "
                                      "add the enterprise blacklist to every web application.")
    TEMPLATES.manual(f"SP-{_ed}-2.2", "Server Manager > Local Users and Groups: keep the farm account "
                                      "in WSS_RESTRICTED_WPG, WSS_ADMIN_WPG and WSS_WPG only.")
    TEMPLATES.manual(f"SP-{_ed}-2.3", "Active Directory: keep the setup account in Domain Users only.")

TEMPLATES.manual("SP-2016-2.4", "Enable the IRM / data-loss-prevention controls the organisation "
                                 "requires for unsanctioned content transfer.")
TEMPLATES.manual("SP-2016-2.5", "SQL Server > Security > Logins > the setup account > Server Roles: "
                                 "dbcreator and securityadmin only.")
TEMPLATES.manual("SP-2016-2.6", "SQL Server > Security > Logins > the farm account > Server Roles: "
                                 "dbcreator and securityadmin only.")
TEMPLATES.manual("SP-2016-2.7", "Active Directory: create a SharePoint-only OU and grant write access "
                                 "only to the Directory Management Service account.")
TEMPLATES.manual("SP-2016-2.8", "Block the Central Administration port at the firewall; publish it "
                                 "only on the management network.")
TEMPLATES.manual("SP-2016-2.9", "SQL Server: review the members of dbcreator and securityadmin and "
                                 "remove every login that does not need them.")
TEMPLATES.manual("SP-2016-2.10", "Central Administration > Security > Manage Web Part Security: enable "
                                  "'Prevents users from accessing the Online Web Part Gallery'.")

TEMPLATES.manual("SP-2019-2.4", "SQL Server > Security > Logins > the setup account > Server Roles: "
                                 "dbcreator and securityadmin only.")
TEMPLATES.manual("SP-2019-2.5", "SQL Server > Security > Logins > the farm account > Server Roles: "
                                 "dbcreator and securityadmin only.")
TEMPLATES.manual("SP-2019-2.6", "Active Directory: create a SharePoint-only OU and grant write access "
                                 "only to the Directory Management Service account.")
TEMPLATES.manual("SP-2019-2.7", "Block the Central Administration port at the firewall; publish it "
                                 "only on the management network.")
TEMPLATES.manual("SP-2019-2.8", "SQL Server: review the members of dbcreator and securityadmin and "
                                 "remove every login that does not need them.")
TEMPLATES.manual("SP-2019-2.9", "Central Administration > Security > Manage Web Part Security: enable "
                                 "'Prevents users from accessing the Online Web Part Gallery'.")

# 3 Architecture and site administration ─────────────────────────────────
for _ed in ("2016", "2019"):
    TEMPLATES.manual(f"SP-{_ed}-3.1", "Application Management > Change Site Collection Administrators: "
                                      "set a Secondary Site Collection Administrator on each site.")
    TEMPLATES.manual(f"SP-{_ed}-3.2", "Place the farm in its own network isolation boundary and "
                                      "document the boundary.")
    TEMPLATES.manual(f"SP-{_ed}-3.3", "Keep Central Administration and the servers on a management "
                                      "network reached only through VPN.")
    TEMPLATES.manual(f"SP-{_ed}-3.4", "Central Administration > Security > Configure information rights "
                                      "management: enable IRM with the organisation's RMS server.")
    TEMPLATES.manual(f"SP-{_ed}-3.5", "Central Administration > Security > Manage antivirus settings: "
                                      "enable scan on upload, scan on download and attempt to clean.")
    TEMPLATES.manual(f"SP-{_ed}-3.6", "Manage web applications > General Settings: set Browser File "
                                      "Handling to Strict.")
    TEMPLATES.manual(f"SP-{_ed}-3.7", "IIS Manager > each site > Advanced Settings > Connection Limits: "
                                      "set Connection Time-out, Maximum Bandwidth and Maximum "
                                      "Concurrent Connections.")
    TEMPLATES.manual(f"SP-{_ed}-3.8", "Central Administration > Configure OneDrive and Site links: leave "
                                      "the My Site URL empty on an on-premises farm.")
    TEMPLATES.manual(f"SP-{_ed}-3.9", "Put the application servers behind a reverse proxy that "
                                      "terminates HTTPS.")
    TEMPLATES.manual(f"SP-{_ed}-3.10", "Move the SharePoint databases to their own secured network zone.")
    TEMPLATES.manual(f"SP-{_ed}-3.11", "Host the Central Administration site on an internal server, "
                                       "never in the DMZ.")

# 4 Authentication and notifications ──────────────────────────────────────
for _ed in ("2016", "2019"):
    TEMPLATES.manual(f"SP-{_ed}-4.1", "Add the approved system-use notification to every web "
                                      "application.")
    TEMPLATES.manual(f"SP-{_ed}-4.2", "Manage web applications > Authentication Providers: set Claims "
                                      "Based Authentication on every zone.")
    TEMPLATES.manual(f"SP-{_ed}-4.3", "Authentication Providers > each zone: enable Integrated Windows "
                                      "authentication with Negotiate (Kerberos) and remove NTLM.")
    TEMPLATES.manual(f"SP-{_ed}-4.4", "Authentication Providers > each zone: clear 'Enable anonymous "
                                      "access'.")

# 5 Logging and audit ─────────────────────────────────────────────────────
for _ed in ("2016", "2019"):
    TEMPLATES.manual(f"SP-{_ed}-5.1", "Central Administration > Monitoring > Configure Diagnostic "
                                      "Logging: match the system security plan's categories and "
                                      "trace levels.")
    TEMPLATES.manual(f"SP-{_ed}-5.2", "Site Settings > Site collection audit settings: enable the "
                                      "events the organisation requires.")

# 6 SQL Server and transport ──────────────────────────────────────────────
for _ed in ("2016", "2019"):
    TEMPLATES.manual(f"SP-{_ed}-6.1", "SQL Server Configuration Manager > Network Configuration > "
                                      "TCP/IP > IP Addresses: listen on a non-default port and update "
                                      "the farm's database connections.")
    TEMPLATES.manual(f"SP-{_ed}-6.2", "Publish every web application over HTTPS and redirect HTTP to it.")
    TEMPLATES.manual(f"SP-{_ed}-6.3", "Manage web applications > General Settings: Web Page Security "
                                      "Validation On, expires 15 minutes.")

# 7 web.config ────────────────────────────────────────────────────────────
TEMPLATES.manual("SP-2016-7.1", "In each site's web.config set <WebPartLimits MaxZoneParts=\"100\" "
                                 "PropertySize=\"1048576\"/> and run iisreset.")
TEMPLATES.manual("SP-2019-7.1", "In each site's web.config set a minimum <WebPartLimits "
                                 "MaxZoneParts=\"...\"/> and run iisreset.")
for _ed in ("2016", "2019"):
    TEMPLATES.manual(f"SP-{_ed}-7.2", "Remove SafeControl entries the farm does not need and set "
                                      "AllowRemoteDesigner to False.")
    TEMPLATES.manual(f"SP-{_ed}-7.3", "Remove PageParserPath entries with VirtualPath=\"*\" or "
                                      "AllowServerSideScript=\"true\" from web.config.")
    TEMPLATES.manual(f"SP-{_ed}-7.4", "In each site's web.config set <SafeMode CallStack=\"false\" "
                                      "AllowPageLevelTrace=\"false\" .../>.")
