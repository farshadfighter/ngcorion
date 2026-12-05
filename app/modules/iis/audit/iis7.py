"""The control list of CIS Microsoft IIS 7 Benchmark v1.8.0.

The document was written for Windows Server 2008 / 2008 R2. Each entry is

    (canonical key, section as this document numbers it, level, manual, title)

The canonical key is the section the IIS 10 document (v1.2.1) gives the same
control, so a rule keeps one identity while the report shows the number the
edition in use actually prints. Section 7 is where the editions differ most:
the IIS 7 document asks for TLS 1.0 and 1.1 to be *enabled* (7.4-7.6), carries
separate cipher-ordering controls for 7.0 and 7.5 (7.14, 7.15) and still counts
RC2 and 3DES; the IIS 10 document dropped RC2 and 3DES and moved the ordering
control to 7.12.

v1.8.0 prints section 2.6 a second time as 3.1; the summary table lists it
once, so it is carried once here. Two controls print "Base Profile" instead of
a level; they carry Level 1 here, as the same controls do in v1.5.0.
"""

BENCHMARK = "CIS Microsoft IIS 7 Benchmark v1.8.0"

CONTROLS = (
    ("1.1", "1.1", "1", False, "Ensure web content is on non-system partition"),
    ("1.2", "1.2", "1", False, "Ensure 'host headers' are on all sites"),
    ("1.3", "1.3", "1", False, "Ensure 'directory browsing' is set to disabled"),
    ("1.4", "1.4", "1", False, "Ensure 'application pool identity' is configured for all application pools"),
    ("1.5", "1.5", "1", False, "Ensure 'unique application pools' is set for sites"),
    ("1.6", "1.6", "1", False, "Ensure 'application pool identity' is configured for anonymous user identity"),
    ("2.1", "2.1", "1", True, "Ensure 'global authorization rule' is set to restrict access"),
    ("2.2", "2.2", "1", True, "Ensure access to sensitive site features is restricted to authenticated principals only"),
    ("2.3", "2.3", "1", False, "Ensure 'forms authentication' require SSL"),
    ("2.4", "2.4", "2", False, "Ensure 'forms authentication' is set to use cookies"),
    ("2.5", "2.5", "1", False, "Ensure 'cookie protection mode' is configured for forms authentication"),
    ("2.6", "2.6", "1", False, "Ensure transport layer security for 'basic authentication' is configured"),
    ("2.7", "2.7", "1", False, "Ensure 'passwordFormat' is not set to clear"),
    ("2.8", "2.8", "2", False, "Ensure 'credentials' are not stored in configuration files"),
    ("3.1", "3.1", "1", False, "Ensure 'deployment method retail' is set"),
    ("3.2", "3.2", "2", False, "Ensure 'debug' is turned off"),
    ("3.3", "3.3", "2", False, "Ensure custom error messages are not off"),
    ("3.4", "3.4", "1", False, "Ensure IIS HTTP detailed errors are hidden from displaying remotely"),
    ("3.5", "3.5", "2", False, "Ensure ASP.NET stack tracing is not enabled"),
    ("3.6", "3.6", "2", False, "Ensure 'httpcookie' mode is configured for session state"),
    ("3.7", "3.7", "1", False, "Ensure 'cookies' are set with HttpOnly attribute"),
    ("3.8", "3.8", "2", False, "Ensure 'MachineKey validation method - .Net 3.5' is configured"),
    ("3.9", "3.9", "1", False, "Ensure 'MachineKey validation method - .Net 4.5' is configured"),
    ("3.10", "3.10", "1", False, "Ensure global .NET trust level is configured"),
    ("3.11enc", "3.11", "2", False, "Ensure 'encryption providers' are locked down"),
    ("4.1", "4.1", "2", True, "Ensure 'maxAllowedContentLength' is configured"),
    ("4.2", "4.2", "2", False, "Ensure 'maxURL request filter' is configured"),
    ("4.3", "4.3", "2", False, "Ensure 'MaxQueryString request filter' is configured"),
    ("4.4", "4.4", "2", False, "Ensure non-ASCII characters in URLs are not allowed"),
    ("4.5", "4.5", "1", False, "Ensure Double-Encoded requests will be rejected"),
    ("4.6", "4.6", "1", False, "Ensure 'HTTP Trace Method' is disabled"),
    ("4.7", "4.7", "1", False, "Ensure Unlisted File Extensions are not allowed"),
    ("4.8", "4.8", "1", False, "Ensure Handler is not granted Write and Script/Execute"),
    ("4.9", "4.9", "1", False, "Ensure 'notListedIsapisAllowed' is set to false"),
    ("4.10", "4.10", "1", False, "Ensure 'notListedCgisAllowed' is set to false"),
    ("4.11", "4.11", "1", True, "Ensure 'Dynamic IP Address Restrictions' is enabled"),
    ("5.1", "5.1", "1", False, "Ensure Default IIS web log location is moved"),
    ("5.2", "5.2", "1", False, "Ensure Advanced IIS logging is enabled"),
    ("6.1", "6.1", "1", False, "Ensure FTP requests are encrypted"),
    ("7.1", "7.1", "1", True, "Ensure HSTS Header is set"),
    ("7.2", "7.2", "1", False, "Ensure SSLv2 is disabled"),
    ("7.3", "7.3", "1", False, "Ensure SSLv3 is disabled"),
    ("7.4E", "7.4", "1", True, "Ensure TLS 1.0 is enabled"),
    ("7.4", "7.5", "2", True, "Ensure TLS 1.0 is disabled"),
    ("7.5E", "7.6", "1", True, "Ensure TLS 1.1 is enabled"),
    ("7.7", "7.7", "1", False, "Ensure NULL Cipher Suites is disabled"),
    ("7.8", "7.8", "1", False, "Ensure DES Cipher Suites is disabled"),
    ("7.9RC2", "7.9", "1", False, "Ensure RC2 Cipher Suites is disabled"),
    ("7.9", "7.10", "1", False, "Ensure RC4 Cipher Suites is disabled"),
    ("7.11T3", "7.11", "1", True, "Ensure Triple DES Cipher Suite is configured"),
    ("7.10", "7.12", "1", True, "Ensure AES 128/128 Cipher Suite is configured"),
    ("7.11", "7.13", "1", False, "Ensure AES 256/256 Cipher Suite is enabled"),
    ("7.14A", "7.14", "1", False, "Ensure TLS Cipher Suite ordering is configured (IIS7.0 only)"),
    ("7.15A", "7.15", "1", False, "Ensure TLS Cipher Suite ordering is configured (IIS7.5 only)"),
)
